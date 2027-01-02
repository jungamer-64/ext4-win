//! Native inheritance, modification and selection of stored security descriptors.
//!
//! The security runtime alone decides which entries a child receives and how a modification
//! combines with the current descriptor. Every result is copied into a validated owner.

use crate::kernel::status::{DriverError, DriverResult};
use ext4_security::NtDescriptor;

/// Auto-inheritance of access entries: children record which entries came from the parent.
const INHERIT: u32 = wdk_sys::SEF_DACL_AUTO_INHERIT | wdk_sys::SEF_SACL_AUTO_INHERIT;
/// Identity and privilege decisions were made elsewhere or do not apply to a default.
const TRUSTED: u32 = wdk_sys::SEF_AVOID_OWNER_CHECK | wdk_sys::SEF_AVOID_PRIVILEGE_CHECK;

/// Computes the descriptor that an existing child without a stored one receives from its
/// containing directory. Owner and group follow the directory, so no caller token takes part.
/// # Errors
/// Preserves the native failure and reports allocation failure.
pub(crate) fn inherit(parent: &NtDescriptor, directory: bool) -> DriverResult<NtDescriptor> {
    native::with_own_subject(|subject| {
        native::assign(
            parent,
            core::ptr::null_mut(),
            directory,
            INHERIT
                | TRUSTED
                | wdk_sys::SEF_DEFAULT_OWNER_FROM_PARENT
                | wdk_sys::SEF_DEFAULT_GROUP_FROM_PARENT,
            subject,
        )
    })
}

/// Assigns the descriptor of a new child from the directory, the creator's explicit descriptor
/// and the creator's token.
/// # Safety
/// `explicit` is null or a captured descriptor, and `subject` is a captured unlocked subject.
/// Both stay live for the call at PASSIVE_LEVEL.
/// # Errors
/// Preserves the native refusal of an owner or system access list that the creator cannot assign.
#[expect(
    unsafe_code,
    reason = "the create IRP lends its captured subject and optional descriptor to the security runtime"
)]
#[cfg(not(test))]
pub(crate) unsafe fn create(
    parent: &NtDescriptor,
    explicit: wdk_sys::PSECURITY_DESCRIPTOR,
    directory: bool,
    subject: *mut wdk_sys::SECURITY_SUBJECT_CONTEXT,
) -> DriverResult<NtDescriptor> {
    native::assign(parent, explicit, directory, INHERIT, subject)
}

/// Applies the selected components of a captured modification to the current descriptor.
/// Dispatch already checked the requestor's handle rights and its authority over a new owner.
/// # Errors
/// Preserves native composition failure and reports allocation failure.
pub(crate) fn modify(
    current: &NtDescriptor,
    information: wdk_sys::SECURITY_INFORMATION,
    modification: &[u8],
) -> DriverResult<NtDescriptor> {
    native::modify(current, information, modification, TRUSTED)
}

/// Copies the selected components as one self-relative descriptor.
/// # Errors
/// Preserves native selection failure and reports allocation failure.
pub(crate) fn select(
    current: &NtDescriptor,
    information: wdk_sys::SECURITY_INFORMATION,
) -> DriverResult<alloc::vec::Vec<u8>> {
    native::select(current, information)
}

/// Converts a native status into the security-monitor failure domain.
/// # Errors
/// Wraps every failing status unchanged.
fn succeed(status: wdk_sys::NTSTATUS) -> DriverResult<()> {
    if status < 0 {
        Err(DriverError::SecurityCheckFailed(status))
    } else {
        Ok(())
    }
}

/// Kernel security runtime.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the Se and Rtl descriptor routines exchange raw descriptors with matching pool release"
)]
mod native {
    use super::succeed;
    use crate::kernel::ffi;
    use crate::kernel::status::{DriverError, DriverResult};
    use ext4_security::NtDescriptor;

    /// Opaque token context accepted by descriptor assignment.
    pub(super) type Subject = *mut wdk_sys::SECURITY_SUBJECT_CONTEXT;

    /// Runs `operation` with the filesystem actor's own token.
    /// # Errors
    /// Propagates the operation's failure after releasing the token.
    pub(super) fn with_own_subject<R>(
        operation: impl FnOnce(Subject) -> DriverResult<R>,
    ) -> DriverResult<R> {
        let mut subject = wdk_sys::SECURITY_SUBJECT_CONTEXT::default();
        unsafe {
            // SAFETY: The actor runs at PASSIVE_LEVEL and owns this uninitialized context.
            ffi::SeCaptureSubjectContext(&raw mut subject);
        }
        let result = operation(&raw mut subject);
        unsafe {
            // SAFETY: Balances the capture above; no lock is held.
            ffi::SeReleaseSubjectContext(&raw mut subject);
        }
        result
    }

    /// Copies a completed native descriptor into its validated owner.
    /// # Errors
    /// Reports allocation failure or an image that RTL itself rejects.
    fn adopt(descriptor: wdk_sys::PSECURITY_DESCRIPTOR) -> DriverResult<NtDescriptor> {
        let length = unsafe {
            // SAFETY: The security runtime returned a complete self-relative descriptor.
            ffi::RtlLengthSecurityDescriptor(descriptor)
        };
        let bytes = unsafe {
            // SAFETY: The reported length covers the initialized allocation, which outlives this
            // borrow.
            core::slice::from_raw_parts(
                descriptor.cast::<u8>(),
                usize::try_from(length).map_err(|_| DriverError::InvalidBufferSize)?,
            )
        };
        Ok(NtDescriptor::parse(bytes)?)
    }

    /// Assigns a descriptor and releases the native allocation.
    /// # Errors
    /// Preserves the native status and reports copy failure.
    pub(super) fn assign(
        parent: &NtDescriptor,
        explicit: wdk_sys::PSECURITY_DESCRIPTOR,
        directory: bool,
        flags: u32,
        subject: Subject,
    ) -> DriverResult<NtDescriptor> {
        let mut assigned = core::ptr::null_mut();
        succeed(unsafe {
            // SAFETY: The parent owns a validated aligned image. The caller retains the explicit
            // descriptor and subject; the output is a private local.
            ffi::SeAssignSecurityEx(
                parent.bytes().as_ptr().cast_mut().cast(),
                explicit,
                &raw mut assigned,
                core::ptr::null_mut(),
                u8::from(directory),
                flags,
                subject,
                ffi::IoGetFileObjectGenericMapping(),
                wdk_sys::_POOL_TYPE::PagedPool,
            )
        })?;
        let result = adopt(assigned);
        unsafe {
            // SAFETY: Assignment transferred this pool allocation exactly once.
            let _status = ffi::SeDeassignSecurity(&raw mut assigned);
        }
        result
    }

    /// Composes a modification with the current descriptor.
    /// # Errors
    /// Preserves the native status and reports copy failure.
    pub(super) fn modify(
        current: &NtDescriptor,
        mut information: wdk_sys::SECURITY_INFORMATION,
        modification: &[u8],
        flags: u32,
    ) -> DriverResult<NtDescriptor> {
        // The runtime reads this private copy and returns a separate allocation.
        let original = NtDescriptor::parse(current.bytes())?;
        let source: wdk_sys::PSECURITY_DESCRIPTOR = original.bytes().as_ptr().cast_mut().cast();
        let mut object = source;
        succeed(unsafe {
            // SAFETY: Both descriptors are validated, aligned and retained for the call.
            ffi::SeSetSecurityDescriptorInfoEx(
                core::ptr::null_mut(),
                &raw mut information,
                modification.as_ptr().cast_mut().cast(),
                &raw mut object,
                flags,
                wdk_sys::_POOL_TYPE::PagedPool,
                ffi::IoGetFileObjectGenericMapping(),
            )
        })?;
        let result = adopt(object);
        if object != source {
            unsafe {
                // SAFETY: A replaced pointer is a new pool allocation owned by this caller.
                let _status = ffi::SeDeassignSecurity(&raw mut object);
            }
        }
        result
    }

    /// Measures and copies the selected components.
    /// # Errors
    /// Preserves the native status and reports allocation failure.
    pub(super) fn select(
        current: &NtDescriptor,
        mut information: wdk_sys::SECURITY_INFORMATION,
    ) -> DriverResult<alloc::vec::Vec<u8>> {
        // Any selection fits in the complete image.
        let mut output = crate::memory::try_zeroed_bytes(current.bytes().len())?;
        let mut length = u32::try_from(output.len()).map_err(|_| DriverError::InvalidBufferSize)?;
        let mut object: wdk_sys::PSECURITY_DESCRIPTOR = current.bytes().as_ptr().cast_mut().cast();
        succeed(unsafe {
            // SAFETY: The descriptor is validated and aligned; the output is writable for its
            // complete declared length.
            ffi::SeQuerySecurityDescriptorInfo(
                &raw mut information,
                output.as_mut_ptr().cast(),
                &raw mut length,
                &raw mut object,
            )
        })?;
        output.truncate(usize::try_from(length).map_err(|_| DriverError::InvalidBufferSize)?);
        Ok(output)
    }
}

/// User-mode counterpart used by host tests. ntdll implements the same inheritance rules.
#[cfg(test)]
#[expect(
    unsafe_code,
    reason = "ntdll security objects exchange raw descriptors with matching heap release"
)]
mod native {
    use super::succeed;
    use crate::kernel::status::{DriverError, DriverResult};
    use core::ffi::c_void;
    use ext4_security::NtDescriptor;

    /// Handle of the token used for defaults.
    pub(super) type Subject = *mut c_void;

    #[link(name = "ntdll")]
    unsafe extern "system" {
        /// Assigns a heap-owned descriptor.
        fn RtlNewSecurityObjectEx(
            parent: *const c_void,
            creator: *const c_void,
            assigned: *mut *mut c_void,
            object_type: *const c_void,
            directory: u8,
            flags: u32,
            token: *mut c_void,
            mapping: *const wdk_sys::GENERIC_MAPPING,
        ) -> i32;
        /// Replaces selected components of a heap-owned descriptor.
        fn RtlSetSecurityObjectEx(
            information: u32,
            modification: *const c_void,
            object: *mut *mut c_void,
            flags: u32,
            mapping: *const wdk_sys::GENERIC_MAPPING,
            token: *mut c_void,
        ) -> i32;
        /// Copies selected components.
        fn RtlQuerySecurityObject(
            object: *const c_void,
            information: u32,
            result: *mut c_void,
            length: u32,
            returned: *mut u32,
        ) -> i32;
        /// Releases a heap-owned descriptor.
        fn RtlDeleteSecurityObject(object: *mut *mut c_void) -> i32;
        /// Measures a complete descriptor.
        fn RtlLengthSecurityDescriptor(descriptor: *const c_void) -> u32;
    }

    /// File object mapping fixed by the Windows file access rights.
    static MAPPING: wdk_sys::GENERIC_MAPPING = wdk_sys::GENERIC_MAPPING {
        GenericRead: wdk_sys::FILE_GENERIC_READ,
        GenericWrite: wdk_sys::FILE_GENERIC_WRITE,
        GenericExecute: wdk_sys::FILE_GENERIC_EXECUTE,
        GenericAll: wdk_sys::FILE_ALL_ACCESS,
    };

    /// Runs `operation` with the pseudo-handle of the test process token.
    /// # Errors
    /// Propagates the operation's failure.
    pub(super) fn with_own_subject<R>(
        operation: impl FnOnce(Subject) -> DriverResult<R>,
    ) -> DriverResult<R> {
        operation(core::ptr::without_provenance_mut(
            usize::MAX.wrapping_sub(3),
        ))
    }

    /// Copies and releases a heap-owned descriptor.
    /// # Errors
    /// Reports allocation failure or a rejected image.
    fn adopt(mut object: *mut c_void) -> DriverResult<NtDescriptor> {
        let bytes = unsafe {
            // SAFETY: The security runtime returned a complete descriptor of this length.
            core::slice::from_raw_parts(
                object.cast::<u8>(),
                usize::try_from(RtlLengthSecurityDescriptor(object))
                    .map_err(|_| DriverError::InvalidBufferSize)?,
            )
        };
        let result = NtDescriptor::parse(bytes);
        unsafe {
            // SAFETY: This function owns the heap allocation.
            RtlDeleteSecurityObject(&raw mut object);
        }
        Ok(result?)
    }

    /// Assigns a descriptor.
    /// # Errors
    /// Preserves the native status.
    pub(super) fn assign(
        parent: &NtDescriptor,
        explicit: *mut c_void,
        directory: bool,
        flags: u32,
        subject: Subject,
    ) -> DriverResult<NtDescriptor> {
        let mut assigned = core::ptr::null_mut();
        succeed(unsafe {
            // SAFETY: Inputs are validated descriptors and the output is a private local.
            RtlNewSecurityObjectEx(
                parent.bytes().as_ptr().cast(),
                explicit,
                &raw mut assigned,
                core::ptr::null(),
                u8::from(directory),
                flags,
                subject,
                &raw const MAPPING,
            )
        })?;
        adopt(assigned)
    }

    /// Composes a modification with a heap-owned copy of the current descriptor.
    /// # Errors
    /// Preserves the native status.
    pub(super) fn modify(
        current: &NtDescriptor,
        information: u32,
        modification: &[u8],
        flags: u32,
    ) -> DriverResult<NtDescriptor> {
        with_own_subject(|subject| {
            let mut object = core::ptr::null_mut();
            succeed(unsafe {
                // SAFETY: The current descriptor is validated; assignment copies it verbatim.
                RtlNewSecurityObjectEx(
                    core::ptr::null(),
                    current.bytes().as_ptr().cast(),
                    &raw mut object,
                    core::ptr::null(),
                    1,
                    flags,
                    subject,
                    &raw const MAPPING,
                )
            })?;
            let composed = succeed(unsafe {
                // SAFETY: The heap object is owned here and the modification outlives the call.
                RtlSetSecurityObjectEx(
                    information,
                    modification.as_ptr().cast(),
                    &raw mut object,
                    flags,
                    &raw const MAPPING,
                    subject,
                )
            });
            let result = adopt(object);
            composed.and(result)
        })
    }

    /// Copies the selected components.
    /// # Errors
    /// Preserves the native status.
    pub(super) fn select(
        current: &NtDescriptor,
        information: u32,
    ) -> DriverResult<alloc::vec::Vec<u8>> {
        let mut output = crate::memory::try_zeroed_bytes(current.bytes().len())?;
        let mut length = 0;
        succeed(unsafe {
            // SAFETY: The output is writable for its complete declared length.
            RtlQuerySecurityObject(
                current.bytes().as_ptr().cast(),
                information,
                output.as_mut_ptr().cast(),
                u32::try_from(output.len()).map_err(|_| DriverError::InvalidBufferSize)?,
                &raw mut length,
            )
        })?;
        output.truncate(usize::try_from(length).map_err(|_| DriverError::InvalidBufferSize)?);
        Ok(output)
    }
}
