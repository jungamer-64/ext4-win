//! Effective requestor tokens retained through queued authorization or FsRtl watch ownership.

use crate::kernel::status::{DriverError, DriverResult};
use crate::security_descriptor::SecurityDescriptorRef;
use crate::state::KernelDevice;
use core::ptr::NonNull;

/// Traversal authority captured from the active IRP before notification queueing.
#[derive(Debug)]
pub(crate) struct NotificationSubject {
    /// Native capture establishes authority from the IRP's requestor.
    #[cfg(not(test))]
    authority: NotificationTraversalAuthority,
}

/// Captured bypass and retained-token checks are mutually exclusive.
#[derive(Debug)]
#[cfg(not(test))]
enum NotificationTraversalAuthority {
    /// The original subject has traversal bypass authority.
    Bypass,
    /// Tokens remain owned through cancellation or consuming FsRtl registration.
    Traverse(RequestorSubject),
}

impl NotificationSubject {
    /// Captures traversal authority before queueing. A successful null context means bypass,
    /// not a missing or failed token capture.
    /// # Safety
    /// The active dispatch must retain the device and IRP through this call.
    /// # Errors
    /// Preserves a failed native status in `SecurityCheckFailed`. Host tests cannot capture a
    /// requestor and return `NotSupported`.
    #[expect(
        unsafe_code,
        reason = "the native notification helper borrows the live IRP and device and returns either a token context or a null bypass marker"
    )]
    pub(crate) unsafe fn capture(
        device: KernelDevice,
        irp: NonNull<wdk_sys::IRP>,
    ) -> DriverResult<Self> {
        #[cfg(not(test))]
        {
            let mut native = core::ptr::null_mut();
            let status = unsafe {
                // SAFETY: Active dispatch retains the device and IRP. The output is local.
                super::ffi::ext4win_notification_subject_capture(
                    device.as_ptr(),
                    irp.as_ptr(),
                    &raw mut native,
                )
            };
            if status < 0 {
                return Err(DriverError::SecurityCheckFailed(status));
            }
            Ok(Self {
                authority: match NonNull::new(native) {
                    Some(native) => {
                        NotificationTraversalAuthority::Traverse(RequestorSubject { native })
                    }
                    None => NotificationTraversalAuthority::Bypass,
                },
            })
        }
        #[cfg(test)]
        {
            core::hint::black_box((device, irp));
            Err(DriverError::NotSupported)
        }
    }

    /// Returns null for bypass. Otherwise transfers the tokens and allocation to FsRtl at
    /// `PASSIVE_LEVEL`, leaving no Rust owner to release them.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "consuming notification authority withdraws Rust cleanup before FsRtl can complete synchronously"
    )]
    pub(crate) fn into_fsrtl(self) -> *mut wdk_sys::SECURITY_SUBJECT_CONTEXT {
        match self.authority {
            NotificationTraversalAuthority::Bypass => core::ptr::null_mut(),
            NotificationTraversalAuthority::Traverse(subject) => {
                let subject = core::mem::ManuallyDrop::new(subject);
                unsafe {
                    // SAFETY: This consumes the sole native owner; C removes its worker and
                    // returns the allocation prefix that FsRtl releases and pool-frees once.
                    super::ffi::ext4win_subject_transfer_notification(subject.native.as_ptr())
                }
            }
        }
    }
}

/// The original requestor's token references, retained until authorization or cancellation.
/// Native release owns a device-referenced work item when cancellation runs above PASSIVE_LEVEL.
#[derive(Debug)]
pub(crate) struct RequestorSubject {
    /// Unique native context for bounded namespace checks and consuming release.
    #[cfg(not(test))]
    native: core::ptr::NonNull<core::ffi::c_void>,
}

impl RequestorSubject {
    /// Captures the active IRP's effective subject before queue handoff.
    /// # Safety
    /// The active dispatch must retain the device and IRP through this call.
    /// # Errors
    /// A native failure becomes `SecurityCheckFailed`. Unlike notification bypass, a successful
    /// null output violates this capture contract. The host stub returns `NotSupported`.
    #[expect(
        unsafe_code,
        reason = "native capture retains tokens and a device-referenced release work item"
    )]
    pub(crate) unsafe fn capture(
        _device: KernelDevice,
        _irp: NonNull<wdk_sys::IRP>,
    ) -> DriverResult<Self> {
        #[cfg(not(test))]
        {
            let mut native = core::ptr::null_mut();
            let status = unsafe {
                // SAFETY: Active dispatch retains the device and IRP. The output is local.
                super::ffi::ext4win_subject_capture(
                    _device.as_ptr(),
                    _irp.as_ptr(),
                    &raw mut native,
                )
            };
            if status < 0 {
                return Err(DriverError::SecurityCheckFailed(status));
            }
            Ok(Self {
                native: NonNull::new(native).ok_or(DriverError::InternalInvariantViolation)?,
            })
        }
        #[cfg(test)]
        Err(DriverError::NotSupported)
    }

    /// Evaluates the captured token as a user, independently of the rights requested at open.
    /// # Errors
    /// Ordinary denials remove candidates; a final denial yields a zero mask. Descriptor or
    /// monitor failures and inconsistent grant results fail the query. The host stub cannot
    /// probe captured tokens.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the captured native context owns a SECURITY_SUBJECT_CONTEXT prefix for the entire locked probe sequence"
        )
    )]
    pub(crate) fn effective_access(
        &self,
        _descriptor: SecurityDescriptorRef<'_>,
        _parent: Option<SecurityDescriptorRef<'_>>,
    ) -> DriverResult<u32> {
        #[cfg(test)]
        {
            Err(DriverError::NotSupported)
        }
        #[cfg(not(test))]
        {
            use super::ffi;
            use ext4_security::AccessDecision;
            let user = wdk_sys::KPROCESSOR_MODE::try_from(wdk_sys::_MODE::UserMode)
                .map_err(|_| DriverError::InternalInvariantViolation)?;
            let mapping = unsafe {
                // SAFETY: The kernel owns this immutable file mapping throughout stat evaluation.
                ffi::IoGetFileObjectGenericMapping()
            };
            let context = self
                .native
                .as_ptr()
                .cast::<wdk_sys::SECURITY_SUBJECT_CONTEXT>();
            let link_rights = match _parent {
                Some(parent) if self.permits_change(parent, Some(_descriptor))? => wdk_sys::DELETE,
                _ => 0,
            };
            unsafe {
                // SAFETY: The native subject begins with this context, retained until this request drops.
                ffi::SeLockSubjectContext(context);
            }
            let result = ext4_security::evaluate_access(
                ext4_security::MAXIMUM_ALLOWED,
                link_rights,
                |wanted, previous| {
                    let prepared = _descriptor.prepare(wanted)?;
                    let mut granted = 0;
                    let mut status = wdk_sys::STATUS_ACCESS_DENIED;
                    let mut privileges = core::ptr::null_mut();
                    let allowed = unsafe {
                        // SAFETY: The descriptor owner, locked subject and private outputs remain live for this probe.
                        ffi::SeAccessCheck(
                            prepared.as_ptr(),
                            context,
                            1,
                            wanted,
                            previous,
                            &raw mut privileges,
                            mapping,
                            user,
                            &raw mut granted,
                            &raw mut status,
                        )
                    };
                    if !privileges.is_null() {
                        unsafe {
                            // SAFETY: SeAccessCheck returned this set. A query never transfers privileges to a handle.
                            ffi::SeFreePrivileges(privileges);
                        }
                    }
                    if allowed != 0 && granted & wanted == wanted {
                        Ok(AccessDecision::Granted(granted))
                    } else if allowed == 0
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
                },
            );
            unsafe {
                // SAFETY: All candidate paths converge here while the retained subject is still owned.
                ffi::SeUnlockSubjectContext(context);
            }
            Ok(match result? {
                AccessDecision::Granted(mask) => mask,
                AccessDecision::Denied(_) => 0,
            })
        }
    }

    /// Requires the captured requestor to be able to add a name in the actual target directory.
    /// # Errors
    /// Denies insertion if write and search are not granted together. Native failures propagate.
    pub(crate) fn require_insertion(&self, parent: SecurityDescriptorRef<'_>) -> DriverResult<()> {
        #[cfg(not(test))]
        {
            if self.permits_change(parent, None)? {
                Ok(())
            } else {
                Err(DriverError::AccessDenied)
            }
        }
        #[cfg(test)]
        {
            core::hint::black_box(parent);
            Err(DriverError::NotSupported)
        }
    }

    /// Evaluates the retained subject, independent of the file object's original open grant.
    /// # Errors
    /// Propagates descriptor, SID and access monitor failures.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the captured native allocation retains its subject prefix until RequestorSubject drops"
    )]
    fn permits_change(
        &self,
        parent: SecurityDescriptorRef<'_>,
        child: Option<SecurityDescriptorRef<'_>>,
    ) -> DriverResult<bool> {
        unsafe {
            // SAFETY: This synchronous actor turn owns the captured subject, with no native lock held.
            parent.permits_directory_change(self.native.as_ptr().cast(), child)
        }
    }

    /// Requires attribute-write access to the exact replacement descriptor using the captured subject.
    /// # Errors
    /// Propagates descriptor preparation or native access-check failure before namespace changes.
    /// Host fixtures return `NotSupported`.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the request retains the subject and immutable descriptor through the check"
        )
    )]
    pub(crate) fn require_write_attributes(
        &self,
        _descriptor: SecurityDescriptorRef<'_>,
    ) -> DriverResult<()> {
        #[cfg(not(test))]
        {
            let prepared = _descriptor.prepare(wdk_sys::FILE_WRITE_ATTRIBUTES)?;
            let status = unsafe {
                // SAFETY: This owner retains its native subject; the descriptor owner retains all encoded bytes.
                super::ffi::ext4win_subject_write_attributes(
                    self.native.as_ptr(),
                    prepared.as_ptr(),
                )
            };
            if status < 0 {
                Err(DriverError::SecurityCheckFailed(status))
            } else {
                Ok(())
            }
        }
        #[cfg(test)]
        Err(DriverError::NotSupported)
    }
}

#[cfg(not(test))]
impl RequestorSubject {
    /// Requires deletion authority for the different inode selected for namespace replacement.
    /// Same-inode link operations do not consume this authority.
    /// # Errors
    /// Returns descriptor preparation failure or the captured subject's native denial.
    #[expect(
        unsafe_code,
        reason = "the replacement check passes the retained native subject and raw security descriptors to the native access-check boundary"
    )]
    pub(crate) fn require_replacement(
        &self,
        target: SecurityDescriptorRef<'_>,
        parent: SecurityDescriptorRef<'_>,
    ) -> DriverResult<()> {
        let target_image = target.prepare(wdk_sys::DELETE)?;
        let parent_image = parent.prepare(wdk_sys::FILE_DELETE_CHILD)?;
        let status = unsafe {
            // SAFETY: This owner retains the original tokens and both immutable descriptor
            // owners remain live through the synchronous native check.
            super::ffi::ext4win_subject_replace(
                self.native.as_ptr(),
                target_image.as_ptr(),
                parent_image.as_ptr(),
            )
        };
        if matches!(
            status,
            wdk_sys::STATUS_ACCESS_DENIED | wdk_sys::STATUS_PRIVILEGE_NOT_HELD
        ) && self.permits_change(parent, Some(target))?
        {
            return Ok(());
        }
        if status < 0 {
            Err(DriverError::SecurityCheckFailed(status))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
impl RequestorSubject {
    /// Host fixtures cannot grant kernel token authority.
    /// # Errors
    /// Always returns not-supported.
    pub(crate) fn require_replacement(
        &self,
        _target: SecurityDescriptorRef<'_>,
        _parent: SecurityDescriptorRef<'_>,
    ) -> DriverResult<()> {
        Err(DriverError::NotSupported)
    }
}

#[cfg(not(test))]
impl Drop for RequestorSubject {
    #[expect(
        unsafe_code,
        reason = "the native subject context is released through the native boundary, which defers token retirement to its work item"
    )]
    fn drop(&mut self) {
        unsafe {
            // SAFETY: This sole owner consumes its token context. Native code owns PASSIVE_LEVEL retirement.
            super::ffi::ext4win_subject_release(self.native.as_ptr());
        }
    }
}

#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "captured token references are locked by native checks and uniquely owned by the queued request"
)]
// SAFETY: Moves do not change token identity; every check runs at PASSIVE_LEVEL and release is IRQL-safe.
unsafe impl Send for RequestorSubject {}
