//! Domain types shared by the Windows security descriptor boundary and request execution.

use crate::kernel::status::{DriverError, DriverResult};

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
        use crate::kernel::ffi;
        const REQUIRED: u32 = wdk_sys::FILE_ADD_FILE | wdk_sys::FILE_TRAVERSE;
        let descriptor = self.prepare(REQUIRED)?;
        let mode = wdk_sys::KPROCESSOR_MODE::try_from(wdk_sys::_MODE::UserMode)
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        let mut privileges = core::ptr::null_mut();
        let mut granted = 0;
        let mut status = wdk_sys::STATUS_ACCESS_DENIED;
        let mapping = unsafe {
            // SAFETY: The I/O Manager owns the immutable file mapping at PASSIVE_LEVEL.
            ffi::IoGetFileObjectGenericMapping()
        };
        let allowed = unsafe {
            // SAFETY: The caller retains the unlocked subject, the projected descriptor owns
            // its bytes and all outputs are private. SeAccessCheck acquires its own subject lock.
            ffi::SeAccessCheck(
                descriptor.as_ptr(),
                subject,
                0,
                REQUIRED,
                0,
                &raw mut privileges,
                mapping,
                mode,
                &raw mut granted,
                &raw mut status,
            )
        };
        if !privileges.is_null() {
            unsafe {
                // SAFETY: No directory permission here is a privilege grant to the target handle.
                ffi::SeFreePrivileges(privileges);
            }
        }
        if allowed == 0
            && matches!(
                status,
                wdk_sys::STATUS_ACCESS_DENIED | wdk_sys::STATUS_PRIVILEGE_NOT_HELD
            )
        {
            return Ok(false);
        }
        if status < 0 {
            return Err(DriverError::SecurityCheckFailed(status));
        }
        if allowed == 0 || granted & REQUIRED != REQUIRED {
            return Err(DriverError::InternalInvariantViolation);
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
    use super::SecuritySelection;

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
