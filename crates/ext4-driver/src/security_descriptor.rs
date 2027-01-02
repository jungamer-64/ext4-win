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
    /// Rules that the image alone cannot express.
    #[cfg_attr(
        test,
        expect(
            dead_code,
            reason = "native token evaluation is unavailable in driver unit tests"
        )
    )]
    policy: DescriptorPolicy<'a>,
}

/// Authority behind one descriptor image.
#[derive(Clone, Copy, Debug)]
enum DescriptorPolicy<'a> {
    /// Projection of a POSIX policy, whose group classes and sticky bit need further rules.
    #[cfg_attr(
        test,
        expect(
            dead_code,
            reason = "native token evaluation is unavailable in driver unit tests"
        )
    )]
    Posix {
        /// Validated policy underlying this immutable projection.
        access: &'a ext4_core::Ext4Access,
        /// Operation-pinned identity interpretation.
        map: &'a ext4_security::IdentityMap,
    },
    /// Stored or inherited Windows descriptor; the image is the complete policy.
    Nt,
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
        Self {
            bytes,
            policy: DescriptorPolicy::Posix { access, map },
        }
    }

    /// Borrows a Windows descriptor, whose owner validated its layout and alignment.
    pub(crate) fn from_nt(descriptor: &'a ext4_security::NtDescriptor) -> Self {
        Self {
            bytes: descriptor.bytes(),
            policy: DescriptorPolicy::Nt,
        }
    }

    /// Whether one native check resolves every requested right, including the maximum.
    #[cfg(not(test))]
    pub(crate) const fn is_complete_policy(self) -> bool {
        matches!(self.policy, DescriptorPolicy::Nt)
    }

    /// Prepares the exact request projection before native token evaluation.
    /// # Errors
    /// Returns descriptor allocation or length failure.
    #[cfg(not(test))]
    pub(crate) fn prepare(self, requested: u32) -> DriverResult<PreparedDescriptor<'a>> {
        match self.policy {
            DescriptorPolicy::Posix { access, map }
                if access.acl().is_some()
                    && ext4_security::required_permissions(requested).count_ones() > 1 =>
            {
                Ok(PreparedDescriptor::Encoded(
                    ext4_security::Descriptor::for_request(access, map, requested)?,
                ))
            }
            DescriptorPolicy::Posix { .. } | DescriptorPolicy::Nt => {
                Ok(PreparedDescriptor::Borrowed(self.bytes))
            }
        }
    }
}

#[cfg(not(test))]
impl SecurityDescriptorRef<'_> {
    /// Checks the effective requestor's authority to add an entry to this directory.
    /// # Safety
    /// The captured subject must stay live and unlocked for the duration of the call
    /// at PASSIVE_LEVEL.
    /// # Errors
    /// Native monitor failures propagate independently of ordinary denial.
    #[expect(
        unsafe_code,
        reason = "the captured token is borrowed for a synchronous directory check with no privileges transferred"
    )]
    pub(crate) unsafe fn permits_insertion(
        self,
        subject: *mut wdk_sys::SECURITY_SUBJECT_CONTEXT,
        directory: bool,
    ) -> DriverResult<bool> {
        let required = match self.policy {
            DescriptorPolicy::Posix { .. } => wdk_sys::FILE_ADD_FILE | wdk_sys::FILE_TRAVERSE,
            DescriptorPolicy::Nt if directory => wdk_sys::FILE_ADD_SUBDIRECTORY,
            DescriptorPolicy::Nt => wdk_sys::FILE_ADD_FILE,
        };
        unsafe {
            // SAFETY: The caller's subject contract covers this single check.
            self.permits(subject, required)
        }
    }

    /// Returns the rights to `child` that this containing directory grants for the link.
    /// # Safety
    /// The captured subject must stay live and unlocked for the duration of the call
    /// at PASSIVE_LEVEL. Both descriptors must come from the same authority and epoch.
    /// # Errors
    /// Native monitor and token failures propagate independently of ordinary denial.
    #[expect(
        unsafe_code,
        reason = "the captured token is borrowed for synchronous directory checks with no privileges transferred"
    )]
    pub(crate) unsafe fn link_rights(
        self,
        subject: *mut wdk_sys::SECURITY_SUBJECT_CONTEXT,
        child: SecurityDescriptorRef<'_>,
        desired: u32,
    ) -> DriverResult<u32> {
        let wanted = |right| desired & (right | wdk_sys::MAXIMUM_ALLOWED) != 0;
        let mut rights = 0;
        match self.policy {
            DescriptorPolicy::Posix { .. } => {
                if wanted(wdk_sys::DELETE)
                    && unsafe {
                        // SAFETY: The caller's subject and descriptor contract is unchanged.
                        self.permits_removal(subject, child)?
                    }
                {
                    rights |= wdk_sys::DELETE;
                }
            }
            DescriptorPolicy::Nt => {
                for (right, source) in [
                    (wdk_sys::DELETE, wdk_sys::FILE_DELETE_CHILD),
                    (wdk_sys::FILE_READ_ATTRIBUTES, wdk_sys::FILE_LIST_DIRECTORY),
                ] {
                    if wanted(right)
                        && unsafe {
                            // SAFETY: The caller's subject contract covers each single check.
                            self.permits(subject, source)?
                        }
                    {
                        rights |= right;
                    }
                }
            }
        }
        Ok(rights)
    }

    /// Checks the effective requestor's authority to remove `child` from this directory. A
    /// POSIX directory decides alone, and a sticky one also requires a matching owner.
    /// # Safety
    /// The captured subject must stay live and unlocked for the duration of the call
    /// at PASSIVE_LEVEL. Both descriptors must come from the same authority and epoch.
    /// # Errors
    /// Native monitor and token failures propagate independently of ordinary denial.
    #[expect(
        unsafe_code,
        reason = "the captured token is borrowed for synchronous directory checks with no privileges transferred"
    )]
    pub(crate) unsafe fn permits_removal(
        self,
        subject: *mut wdk_sys::SECURITY_SUBJECT_CONTEXT,
        child: SecurityDescriptorRef<'_>,
    ) -> DriverResult<bool> {
        let (access, map) = match self.policy {
            DescriptorPolicy::Posix { access, map } => (access, map),
            DescriptorPolicy::Nt => {
                let own = unsafe {
                    // SAFETY: The caller's subject contract covers this single check.
                    child.permits(subject, wdk_sys::DELETE)?
                };
                return Ok(own
                    || unsafe {
                        // SAFETY: The first check released its lock and the caller still owns
                        // the captured subject.
                        self.permits(subject, wdk_sys::FILE_DELETE_CHILD)?
                    });
            }
        };
        if !unsafe {
            // SAFETY: The caller's subject contract covers this single check.
            self.permits(subject, wdk_sys::FILE_ADD_FILE | wdk_sys::FILE_TRAVERSE)?
        } {
            return Ok(false);
        }
        if access.security().permissions().as_u16() & 0o1000 == 0 {
            return Ok(true);
        }
        let DescriptorPolicy::Posix { access: child, .. } = child.policy else {
            return Err(DriverError::InternalInvariantViolation);
        };
        let (user, _) = unsafe {
            // SAFETY: The monitor released the lock and the caller still owns the captured subject.
            subject_sids(subject)?
        };
        Ok(user == map.user_sid(access.security().owner().uid())?
            || user == map.user_sid(child.security().owner().uid())?)
    }

    /// Requires all rights in one check, so a masked group cannot supply write while another
    /// group supplies search. Traversal bypass is not authority over a directory.
    /// # Safety
    /// The captured subject must stay live and unlocked for the duration of the call
    /// at PASSIVE_LEVEL.
    /// # Errors
    /// Native monitor failures propagate independently of ordinary denial.
    #[expect(
        unsafe_code,
        reason = "the captured token is borrowed for one synchronous check with no privileges transferred"
    )]
    unsafe fn permits(
        self,
        subject: *mut wdk_sys::SECURITY_SUBJECT_CONTEXT,
        required: u32,
    ) -> DriverResult<bool> {
        let descriptor = self.prepare(required)?;
        let decision = unsafe {
            // SAFETY: The caller retains the unlocked subject beyond this statement-scoped lock.
            LockedSubject::lock(subject)
        }
        .check_user_access(&descriptor, required, 0)?;
        Ok(matches!(decision, AccessDecision::Granted(_)))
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
    /// A POSIX projection must exclude `MAXIMUM_ALLOWED` from `wanted`. `previous` is access that
    /// is already authorized.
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
    // A maximum request names no right of its own.
    let explicit = wanted & !wdk_sys::MAXIMUM_ALLOWED;
    if allowed && granted & explicit == explicit {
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

/// Security information selected by one IRP.
///
/// The selection keeps every component Windows defines. Each access model admits the subset
/// that its policy can hold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SecuritySelection(wdk_sys::SECURITY_INFORMATION);

impl SecuritySelection {
    /// Owner, group, access list and system list: the components a modification may carry.
    const DESCRIPTOR: wdk_sys::SECURITY_INFORMATION = wdk_sys::OWNER_SECURITY_INFORMATION
        | wdk_sys::GROUP_SECURITY_INFORMATION
        | wdk_sys::DACL_SECURITY_INFORMATION
        | wdk_sys::SACL_SECURITY_INFORMATION;
    /// Whether a replaced list keeps receiving entries from the containing directory.
    const INHERITANCE: wdk_sys::SECURITY_INFORMATION = 0xF000_0000;
    /// Integrity label, resource attributes, central policy, trust label and access filter all
    /// live in the system list.
    const SYSTEM_PARTS: wdk_sys::SECURITY_INFORMATION = 0x0000_01F0;
    /// Mandatory integrity label. Query needs `READ_CONTROL`; set needs `WRITE_OWNER`.
    const LABEL: wdk_sys::SECURITY_INFORMATION = 0x0000_0010;
    /// Resource attributes stored as SACL entries. Set needs `WRITE_DAC`.
    const ATTRIBUTE: wdk_sys::SECURITY_INFORMATION = 0x0000_0020;
    /// Central-access-policy identifier stored as a SACL entry.
    const SCOPE: wdk_sys::SECURITY_INFORMATION = 0x0000_0040;
    /// Trust label and access filter, both stored in the system list.
    const TRUST_AND_FILTER: wdk_sys::SECURITY_INFORMATION = 0x0000_0180;
    /// Every component at once.
    const BACKUP: wdk_sys::SECURITY_INFORMATION = 0x0001_0000;
    /// `PROTECTED_DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION`.
    const DACL_INHERITANCE: wdk_sys::SECURITY_INFORMATION = 0xA000_0000;
    /// `PROTECTED_SACL_SECURITY_INFORMATION | UNPROTECTED_SACL_SECURITY_INFORMATION`.
    const SACL_INHERITANCE: wdk_sys::SECURITY_INFORMATION = 0x5000_0000;

    /// Validates raw `SECURITY_INFORMATION` bits independently of the access model.
    /// # Errors
    ///
    /// Rejects an empty selection and bits that Windows does not define.
    pub(crate) fn from_raw(value: wdk_sys::SECURITY_INFORMATION) -> DriverResult<Self> {
        if value == 0 {
            return Err(DriverError::InvalidParameter);
        }
        if value & !(Self::DESCRIPTOR | Self::INHERITANCE | Self::SYSTEM_PARTS | Self::BACKUP) != 0
        {
            return Err(DriverError::NotSupported);
        }
        Ok(Self(value))
    }

    /// Returns the components representable by inode ownership and mode.
    /// # Errors
    ///
    /// Denies system-list access and rejects inheritance control, which ext4 owner and mode bits
    /// cannot hold.
    pub(crate) fn posix_components(self) -> DriverResult<ext4_security::Components> {
        if self.0 & wdk_sys::SACL_SECURITY_INFORMATION != 0 {
            return Err(DriverError::AccessDenied);
        }
        ext4_security::Components::new(self.0).map_err(|_| DriverError::NotSupported)
    }

    /// Returns the complete selection for the native security runtime.
    pub(crate) const fn information(self) -> wdk_sys::SECURITY_INFORMATION {
        self.0
    }

    /// Returns the components that the captured modification must contain. Labels, attributes
    /// and policies are entries of the system list.
    pub(crate) const fn required_information(self) -> wdk_sys::SECURITY_INFORMATION {
        if self.0 & Self::BACKUP != 0 {
            return Self::DESCRIPTOR;
        }
        let system = if self.0 & Self::SYSTEM_PARTS == 0 {
            0
        } else {
            wdk_sys::SACL_SECURITY_INFORMATION
        };
        self.0 & Self::DESCRIPTOR | system
    }

    /// Whether the modification replaces the access list.
    pub(crate) const fn replaces_access_list(self) -> bool {
        self.required_information() & wdk_sys::DACL_SECURITY_INFORMATION != 0
    }

    /// Handle rights `QuerySecurityAccessMask` requires before this selection can be read.
    ///
    /// The mapping uses the raw selection. `LABEL_SECURITY_INFORMATION` is not a SACL request
    /// for this check, even though the label itself lives in the system list.
    pub(crate) const fn query_access(self) -> u32 {
        if self.0 & Self::BACKUP != 0 {
            return wdk_sys::READ_CONTROL | wdk_sys::ACCESS_SYSTEM_SECURITY;
        }
        let mut access = 0;
        if self.0
            & (wdk_sys::OWNER_SECURITY_INFORMATION
                | wdk_sys::GROUP_SECURITY_INFORMATION
                | wdk_sys::DACL_SECURITY_INFORMATION
                | Self::LABEL
                | Self::ATTRIBUTE
                | Self::SCOPE
                | Self::TRUST_AND_FILTER
                | Self::DACL_INHERITANCE)
            != 0
        {
            access |= wdk_sys::READ_CONTROL;
        }
        if self.0 & (wdk_sys::SACL_SECURITY_INFORMATION | Self::SACL_INHERITANCE) != 0 {
            access |= wdk_sys::ACCESS_SYSTEM_SECURITY;
        }
        if access == 0 {
            wdk_sys::READ_CONTROL
        } else {
            access
        }
    }

    /// Handle rights `SetSecurityAccessMask` requires before this selection can be written.
    ///
    /// The mapping uses the raw selection. A label change needs `WRITE_OWNER`, matching NTFS,
    /// and does not demand `ACCESS_SYSTEM_SECURITY`.
    pub(crate) const fn set_access(self) -> u32 {
        if self.0 & Self::BACKUP != 0 {
            return wdk_sys::WRITE_OWNER | wdk_sys::WRITE_DAC | wdk_sys::ACCESS_SYSTEM_SECURITY;
        }
        let mut access = 0;
        if self.0
            & (wdk_sys::OWNER_SECURITY_INFORMATION
                | wdk_sys::GROUP_SECURITY_INFORMATION
                | Self::LABEL)
            != 0
        {
            access |= wdk_sys::WRITE_OWNER;
        }
        if self.0 & (wdk_sys::DACL_SECURITY_INFORMATION | Self::ATTRIBUTE | Self::DACL_INHERITANCE)
            != 0
        {
            access |= wdk_sys::WRITE_DAC;
        }
        if self.0
            & (wdk_sys::SACL_SECURITY_INFORMATION
                | Self::SCOPE
                | Self::TRUST_AND_FILTER
                | Self::SACL_INHERITANCE)
            != 0
        {
            access |= wdk_sys::ACCESS_SYSTEM_SECURITY;
        }
        access
    }
}

/// Captured set-security input borrowed from its queued request.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SetSecurityInput<'a> {
    /// Selected components.
    pub(crate) selection: SecuritySelection,
    /// Validated self-relative modification.
    pub(crate) descriptor: &'a [u8],
    /// Status of the security runtime's decision, taken while the issuing thread was current.
    pub(crate) requestor: wdk_sys::NTSTATUS,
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
    fn each_access_model_admits_its_own_components() {
        use wdk_sys::{
            DACL_SECURITY_INFORMATION as DACL, GROUP_SECURITY_INFORMATION as GROUP,
            OWNER_SECURITY_INFORMATION as OWNER, SACL_SECURITY_INFORMATION as SACL,
        };
        const PROTECTED_DACL: u32 = 0x8000_0000;
        const LABEL: u32 = 0x10;
        const BACKUP: u32 = 0x0001_0000;
        for (raw, posix, required) in [
            (
                OWNER | GROUP | DACL,
                Ok(OWNER | GROUP | DACL),
                OWNER | GROUP | DACL,
            ),
            (DACL | SACL, Err(DriverError::AccessDenied), DACL | SACL),
            (DACL | PROTECTED_DACL, Err(DriverError::NotSupported), DACL),
            (LABEL, Err(DriverError::NotSupported), SACL),
            (
                BACKUP,
                Err(DriverError::NotSupported),
                OWNER | GROUP | DACL | SACL,
            ),
        ] {
            let selection = SecuritySelection::from_raw(raw);
            assert_eq!(
                selection.and_then(|selection| Ok(selection.posix_components()?.bits())),
                posix
            );
            assert_eq!(selection.map(SecuritySelection::information), Ok(raw));
            assert_eq!(
                selection.map(SecuritySelection::required_information),
                Ok(required)
            );
            assert_eq!(
                selection.map(SecuritySelection::replaces_access_list),
                Ok(required & DACL != 0)
            );
        }
    }

    #[test]
    fn descriptor_operations_need_the_matching_handle_rights() {
        use wdk_sys::{
            ACCESS_SYSTEM_SECURITY, DACL_SECURITY_INFORMATION as DACL,
            GROUP_SECURITY_INFORMATION as GROUP, OWNER_SECURITY_INFORMATION as OWNER, READ_CONTROL,
            SACL_SECURITY_INFORMATION as SACL, WRITE_DAC, WRITE_OWNER,
        };
        const LABEL: u32 = 0x10;
        const ATTRIBUTE: u32 = 0x20;
        const SCOPE: u32 = 0x40;
        const BACKUP: u32 = 0x0001_0000;
        const PROTECTED_DACL: u32 = 0x8000_0000;
        const UNPROTECTED_SACL: u32 = 0x1000_0000;
        // Authenticated Users `MODIFY` on a data volume: includes `READ_CONTROL`, not `WRITE_DAC`.
        const MODIFY: u32 = 0x0013_01BF;
        for (raw, query, set) in [
            (OWNER | GROUP | DACL, READ_CONTROL, WRITE_OWNER | WRITE_DAC),
            (DACL, READ_CONTROL, WRITE_DAC),
            (LABEL, READ_CONTROL, WRITE_OWNER),
            (SACL, ACCESS_SYSTEM_SECURITY, ACCESS_SYSTEM_SECURITY),
            (ATTRIBUTE, READ_CONTROL, WRITE_DAC),
            (SCOPE, READ_CONTROL, ACCESS_SYSTEM_SECURITY),
            (DACL | PROTECTED_DACL, READ_CONTROL, WRITE_DAC),
            (
                UNPROTECTED_SACL,
                ACCESS_SYSTEM_SECURITY,
                ACCESS_SYSTEM_SECURITY,
            ),
            (
                BACKUP,
                READ_CONTROL | ACCESS_SYSTEM_SECURITY,
                WRITE_OWNER | WRITE_DAC | ACCESS_SYSTEM_SECURITY,
            ),
        ] {
            let selection = SecuritySelection::from_raw(raw);
            assert_eq!(selection.map(SecuritySelection::query_access), Ok(query));
            assert_eq!(selection.map(SecuritySelection::set_access), Ok(set));
        }
        assert_eq!(MODIFY & READ_CONTROL, READ_CONTROL);
        assert_eq!(MODIFY & WRITE_DAC, 0);
        assert_eq!(MODIFY & WRITE_OWNER, 0);
    }

    #[test]
    fn rejects_empty_and_undefined_security_information() {
        assert_eq!(
            SecuritySelection::from_raw(0),
            Err(DriverError::InvalidParameter)
        );
        assert_eq!(
            SecuritySelection::from_raw(0x0000_0200),
            Err(DriverError::NotSupported)
        );
    }
}
