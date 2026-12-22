//! Domain types shared by the Windows security descriptor boundary and request execution.

use crate::kernel::status::{DriverError, DriverResult};
use ext4_security::AccessDecision;

/// Immutable, owner-bound descriptor accepted by the native security reference monitor.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SecurityDescriptorRef<'a> {
    /// Complete self-relative image retained by its descriptor owner.
    #[cfg_attr(
        test,
        expect(
            dead_code,
            reason = "native SeAccessCheck is unavailable in the user-mode driver test executable"
        )
    )]
    bytes: &'a [u8],
    /// Validated POSIX policy underlying this immutable projection.
    #[cfg_attr(
        test,
        expect(
            dead_code,
            reason = "native token evaluation is unavailable in driver unit tests"
        )
    )]
    access: &'a ext4_core::Ext4Access,
    /// Operation-pinned identity interpretation.
    #[cfg_attr(
        test,
        expect(
            dead_code,
            reason = "native token evaluation is unavailable in driver unit tests"
        )
    )]
    map: &'a ext4_security::IdentityMap,
}

impl<'a> SecurityDescriptorRef<'a> {
    /// Borrows an already validated native descriptor image.
    ///
    /// # Safety
    ///
    /// `bytes` must be suitably aligned and encode a complete, valid self-relative security
    /// descriptor whose owner, group, ACLs, and referenced SIDs are contained in the slice. It must
    /// be the complete projection of `access` through `map`; all three remain immutable together.
    /// Native access checks may read the image but must not mutate it.
    #[expect(
        unsafe_code,
        reason = "descriptor encoders establish the native layout invariant once before creating this immutable view"
    )]
    pub(crate) unsafe fn from_validated_bytes(
        bytes: &'a [u8],
        access: &'a ext4_core::Ext4Access,
        map: &'a ext4_security::IdentityMap,
    ) -> Self {
        Self { bytes, access, map }
    }

    /// Prepares the exact request projection before native token evaluation.
    /// # Errors
    /// Returns descriptor allocation or length failure.
    #[cfg(not(test))]
    pub(crate) fn prepare(self, requested: u32) -> DriverResult<PreparedDescriptor<'a>> {
        if self.access.acl().is_some()
            && ext4_security::required_permissions(requested).count_ones() > 1
        {
            Ok(PreparedDescriptor::Encoded(
                ext4_security::Descriptor::for_request(self.access, self.map, requested)?,
            ))
        } else {
            Ok(PreparedDescriptor::Borrowed(self.bytes))
        }
    }
}

/// The access mask is checked in one call so a masked group cannot supply write
/// while another group supplies search. Traversal bypass is not deletion authority.
#[cfg(not(test))]
impl SecurityDescriptorRef<'_> {
    /// Checks the effective requestor against this directory. Removing an existing
    /// entry additionally requires matching an owner when the directory is sticky.
    /// # Safety
    /// The captured subject must stay live and unlocked for the duration of the call
    /// at PASSIVE_LEVEL. Both descriptors must come from the same mapping and epoch.
    /// # Errors
    /// Native monitor and token failures propagate independently of ordinary denial.
    #[expect(
        unsafe_code,
        reason = "the captured token is borrowed for a synchronous directory check with no privileges transferred"
    )]
    pub(crate) unsafe fn permits_directory_change(
        self,
        subject: *mut wdk_sys::SECURITY_SUBJECT_CONTEXT,
        removed: Option<SecurityDescriptorRef<'_>>,
    ) -> DriverResult<bool> {
        const REQUIRED: u32 = wdk_sys::FILE_ADD_FILE | wdk_sys::FILE_TRAVERSE;
        let descriptor = self.prepare(REQUIRED)?;
        let decision = unsafe {
            // SAFETY: The caller retains the unlocked subject beyond this statement-scoped lock.
            LockedSubject::lock(subject)
        }
        .check_user_access(&descriptor, REQUIRED, 0)?;
        if matches!(decision, AccessDecision::Denied(_)) {
            return Ok(false);
        }
        if let Some(child) = removed
            && self.access.security().permissions().as_u16() & 0o1000 != 0
        {
            let (user, _) = unsafe {
                // SAFETY: The monitor released the lock and the caller still owns the captured subject.
                subject_sids(subject)?
            };
            return Ok(
                user == self.map.user_sid(self.access.security().owner().uid())?
                    || user == self.map.user_sid(child.access.security().owner().uid())?,
            );
        }
        Ok(true)
    }
}

/// Shared lock on one captured subject, spanning checks that must observe the same token.
#[cfg(not(test))]
#[derive(Debug)]
pub(crate) struct LockedSubject {
    /// Subject whose owner outlives this lock.
    subject: *mut wdk_sys::SECURITY_SUBJECT_CONTEXT,
}

#[cfg(not(test))]
impl LockedSubject {
    /// Locks a captured subject until this value drops.
    /// # Safety
    /// The subject must be captured, not locked by this thread, and retained at PASSIVE_LEVEL
    /// until the returned lock drops.
    #[expect(
        unsafe_code,
        reason = "SeLockSubjectContext takes the raw captured context that the caller retains"
    )]
    pub(crate) unsafe fn lock(subject: *mut wdk_sys::SECURITY_SUBJECT_CONTEXT) -> Self {
        unsafe {
            // SAFETY: The caller retains this unlocked subject; Drop balances the acquisition.
            crate::kernel::ffi::SeLockSubjectContext(subject);
        }
        Self { subject }
    }

    /// Evaluates rights as a user-mode requestor, whatever mode issued the request.
    /// `wanted` must exclude `MAXIMUM_ALLOWED`; `previous` is access that is already authorized.
    /// # Errors
    /// Returns monitor execution failures. An ordinary refusal is a denied decision.
    #[expect(
        unsafe_code,
        reason = "SeAccessCheck reads the prepared descriptor and locked token and may return an owned privilege set"
    )]
    pub(crate) fn check_user_access(
        &self,
        descriptor: &PreparedDescriptor<'_>,
        wanted: u32,
        previous: u32,
    ) -> DriverResult<AccessDecision> {
        use crate::kernel::ffi;
        let mode = wdk_sys::KPROCESSOR_MODE::try_from(wdk_sys::_MODE::UserMode)
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        let mapping = unsafe {
            // SAFETY: The I/O Manager owns the immutable file mapping at PASSIVE_LEVEL.
            ffi::IoGetFileObjectGenericMapping()
        };
        let mut privileges = core::ptr::null_mut();
        let mut granted = 0;
        let mut status = wdk_sys::STATUS_ACCESS_DENIED;
        let allowed = unsafe {
            // SAFETY: This value holds the subject lock, the projected descriptor owns its bytes
            // and all outputs are private.
            ffi::SeAccessCheck(
                descriptor.as_ptr(),
                self.subject,
                1,
                wanted,
                previous,
                &raw mut privileges,
                mapping,
                mode,
                &raw mut granted,
                &raw mut status,
            )
        };
        if !privileges.is_null() {
            unsafe {
                // SAFETY: SeAccessCheck returned this set. The check authorizes one operation and
                // never transfers privileges to a handle.
                ffi::SeFreePrivileges(privileges);
            }
        }
        access_decision(allowed != 0, status, granted, wanted)
    }
}

#[cfg(not(test))]
impl Drop for LockedSubject {
    #[expect(
        unsafe_code,
        reason = "SeUnlockSubjectContext takes the raw context that construction locked"
    )]
    fn drop(&mut self) {
        unsafe {
            // SAFETY: Construction acquired this lock and its caller still retains the subject.
            crate::kernel::ffi::SeUnlockSubjectContext(self.subject);
        }
    }
}

/// Separates an ordinary refusal, which permits an alternative rule, from a failed evaluation.
/// # Errors
/// Returns the monitor's failure status, or an invariant violation when the monitor reports
/// neither a complete grant nor a failure.
fn access_decision(
    allowed: bool,
    status: wdk_sys::NTSTATUS,
    granted: u32,
    wanted: u32,
) -> DriverResult<AccessDecision> {
    if allowed && granted & wanted == wanted {
        Ok(AccessDecision::Granted(granted))
    } else if !allowed
        && matches!(
            status,
            wdk_sys::STATUS_ACCESS_DENIED | wdk_sys::STATUS_PRIVILEGE_NOT_HELD
        )
    {
        Ok(AccessDecision::Denied(status))
    } else if status < 0 {
        Err(DriverError::SecurityCheckFailed(status))
    } else {
        Err(DriverError::InternalInvariantViolation)
    }
}

/// Reads both token SIDs without requiring either one to have a configured ext4 mapping.
/// # Safety
/// The caller retains the unlocked captured subject at PASSIVE_LEVEL.
/// # Errors
/// Propagates token query errors and rejects invalid lengths or SID encodings.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the native token adapter bounds each output by SECURITY_MAX_SID_SIZE and returns the initialized lengths"
)]
pub(crate) unsafe fn subject_sids(
    subject: *mut wdk_sys::SECURITY_SUBJECT_CONTEXT,
) -> DriverResult<(ext4_security::Sid, ext4_security::Sid)> {
    let mut user = [0_u8; 68];
    let mut group = [0_u8; 68];
    let mut user_len = 0;
    let mut group_len = 0;
    let status = unsafe {
        // SAFETY: The caller retains the subject. Both fixed output buffers and lengths are exclusive.
        crate::kernel::ffi::ext4win_creator_sids(
            subject,
            user.as_mut_ptr(),
            &raw mut user_len,
            group.as_mut_ptr(),
            &raw mut group_len,
        )
    };
    if status < 0 {
        return Err(DriverError::SecurityCheckFailed(status));
    }
    let parse = |bytes: &[u8], len: u32| -> DriverResult<ext4_security::Sid> {
        let length = usize::try_from(len).map_err(|_| DriverError::InternalInvariantViolation)?;
        Ok(ext4_security::Sid::parse(
            bytes
                .get(..length)
                .ok_or(DriverError::InternalInvariantViolation)?,
        )?)
    };
    Ok((parse(&user, user_len)?, parse(&group, group_len)?))
}

/// Byte ownership retained through one native check.
#[cfg(not(test))]
pub(crate) enum PreparedDescriptor<'a> {
    /// Existing complete projection for a single-class check.
    Borrowed(&'a [u8]),
    /// Composite-request native image with explicitly aligned owned storage.
    Encoded(ext4_security::Descriptor),
}
#[cfg(not(test))]
impl PreparedDescriptor<'_> {
    /// Native input pointer, valid while this owner remains retained.
    pub(crate) fn as_ptr(&self) -> wdk_sys::PSECURITY_DESCRIPTOR {
        let bytes = match self {
            Self::Borrowed(bytes) => bytes,
            Self::Encoded(image) => image.bytes(),
        };
        bytes.as_ptr().cast_mut().cast()
    }
}

/// Selection state for one self-relative security descriptor component.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SecurityComponentSelection {
    /// Component was not selected by this IRP.
    Omitted,
    /// Component was selected by this IRP.
    Selected,
}

/// Security descriptor components accepted by the POSIX owner/mode boundary.
///
/// DACL inheritance-control flags are intentionally outside this type because ext4 owner and mode
/// bits have no state capable of representing Windows ACL inheritance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SecuritySelection {
    /// Owner SID selection.
    owner: SecurityComponentSelection,
    /// Group SID selection.
    group: SecurityComponentSelection,
    /// DACL selection.
    dacl: SecurityComponentSelection,
}

impl SecuritySelection {
    /// Builds a security selection from already-decoded component states.
    pub(crate) const fn from_components(
        owner: SecurityComponentSelection,
        group: SecurityComponentSelection,
        dacl: SecurityComponentSelection,
    ) -> Self {
        Self { owner, group, dacl }
    }

    /// Converts raw `SECURITY_INFORMATION` bits into supported component state.
    /// # Errors
    ///
    /// Returns an error when SACL access is requested or when unsupported information, including
    /// DACL inheritance-control state, is present.
    pub(crate) fn from_raw(value: wdk_sys::SECURITY_INFORMATION) -> DriverResult<Self> {
        let supported = wdk_sys::OWNER_SECURITY_INFORMATION
            | wdk_sys::GROUP_SECURITY_INFORMATION
            | wdk_sys::DACL_SECURITY_INFORMATION;
        if value == 0 {
            return Err(DriverError::InvalidParameter);
        }
        if value & wdk_sys::SACL_SECURITY_INFORMATION != 0 {
            return Err(DriverError::AccessDenied);
        }
        if value & !supported != 0 {
            return Err(DriverError::NotSupported);
        }

        Ok(Self::from_components(
            security_component(value, wdk_sys::OWNER_SECURITY_INFORMATION),
            security_component(value, wdk_sys::GROUP_SECURITY_INFORMATION),
            security_component(value, wdk_sys::DACL_SECURITY_INFORMATION),
        ))
    }

    /// Reconstructs the validated `SECURITY_INFORMATION` mask for native validation.
    pub(crate) const fn required_information(self) -> wdk_sys::SECURITY_INFORMATION {
        let mut information = 0;
        if matches!(self.owner, SecurityComponentSelection::Selected) {
            information |= wdk_sys::OWNER_SECURITY_INFORMATION;
        }
        if matches!(self.group, SecurityComponentSelection::Selected) {
            information |= wdk_sys::GROUP_SECURITY_INFORMATION;
        }
        if matches!(self.dacl, SecurityComponentSelection::Selected) {
            information |= wdk_sys::DACL_SECURITY_INFORMATION;
        }
        information
    }
}

/// Converts one security bit into component selection.
const fn security_component(
    value: wdk_sys::SECURITY_INFORMATION,
    bit: wdk_sys::SECURITY_INFORMATION,
) -> SecurityComponentSelection {
    if value & bit == 0 {
        SecurityComponentSelection::Omitted
    } else {
        SecurityComponentSelection::Selected
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::{SecuritySelection, access_decision};
    use crate::kernel::status::DriverError;
    use ext4_security::AccessDecision;

    #[test]
    fn only_an_ordinary_refusal_is_a_denial() {
        for refusal in [
            wdk_sys::STATUS_ACCESS_DENIED,
            wdk_sys::STATUS_PRIVILEGE_NOT_HELD,
        ] {
            assert_eq!(
                access_decision(false, refusal, 0, 2),
                Ok(AccessDecision::Denied(refusal))
            );
        }
        let failure = wdk_sys::STATUS_INSUFFICIENT_RESOURCES;
        assert_eq!(
            access_decision(false, failure, 0, 2),
            Err(DriverError::SecurityCheckFailed(failure))
        );
    }

    #[test]
    fn an_incomplete_grant_is_not_authority() {
        assert_eq!(
            access_decision(true, wdk_sys::STATUS_SUCCESS, 0x22, 0x22),
            Ok(AccessDecision::Granted(0x22))
        );
        assert_eq!(
            access_decision(true, wdk_sys::STATUS_SUCCESS, 0x20, 0x22),
            Err(DriverError::InternalInvariantViolation)
        );
    }

    #[test]
    fn required_information_round_trips_supported_bits() {
        let information = wdk_sys::OWNER_SECURITY_INFORMATION
            | wdk_sys::GROUP_SECURITY_INFORMATION
            | wdk_sys::DACL_SECURITY_INFORMATION;
        let selection = SecuritySelection::from_raw(information);
        assert!(selection.is_ok());
        if let Ok(selection) = selection {
            assert_eq!(selection.required_information(), information);
        }
    }

    #[test]
    fn rejects_an_empty_security_information_mask() {
        assert_eq!(
            SecuritySelection::from_raw(0)
                .err()
                .map(crate::kernel::status::DriverError::ntstatus),
            Some(wdk_sys::STATUS_INVALID_PARAMETER)
        );
    }

    #[test]
    fn rejects_dacl_inheritance_control_bits() {
        const UNPROTECTED_DACL_SECURITY_INFORMATION: wdk_sys::SECURITY_INFORMATION = 0x2000_0000;
        const PROTECTED_DACL_SECURITY_INFORMATION: wdk_sys::SECURITY_INFORMATION = 0x8000_0000;

        for information in [
            wdk_sys::DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
            wdk_sys::DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        ] {
            assert_eq!(
                SecuritySelection::from_raw(information)
                    .err()
                    .map(crate::kernel::status::DriverError::ntstatus),
                Some(wdk_sys::STATUS_NOT_SUPPORTED)
            );
        }
    }
}
