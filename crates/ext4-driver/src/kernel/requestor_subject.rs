//! Effective requestor tokens retained through queued authorization or FsRtl watch ownership.

use crate::kernel::status::{DriverError, DriverResult};
#[cfg(not(test))]
use crate::security_descriptor::LockedSubject;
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
    Traverse(CapturedSubject),
}

impl NotificationSubject {
    /// Captures traversal authority before queueing. A requestor holding the change-notify
    /// privilege, as every kernel requestor does, bypasses traversal; any other keeps its tokens.
    /// # Safety
    /// The active dispatch must retain the device and IRP through this call.
    /// # Errors
    /// Preserves a failed native status in `SecurityCheckFailed`; a check that did not complete
    /// never grants bypass. Host tests cannot capture a requestor and return `NotSupported`.
    #[expect(
        unsafe_code,
        reason = "the native privilege check and token capture borrow the live IRP and device"
    )]
    pub(crate) unsafe fn capture(
        device: KernelDevice,
        irp: NonNull<wdk_sys::IRP>,
    ) -> DriverResult<Self> {
        #[cfg(not(test))]
        {
            let status = unsafe {
                // SAFETY: Active dispatch retains the IRP on its issuing thread.
                super::ffi::ext4win_require_requestor_privilege(
                    irp.as_ptr(),
                    wdk_sys::SE_CHANGE_NOTIFY_PRIVILEGE,
                )
            };
            let authority = match status {
                wdk_sys::STATUS_PRIVILEGE_NOT_HELD => {
                    NotificationTraversalAuthority::Traverse(unsafe {
                        // SAFETY: The caller retains the device and IRP through this call.
                        CapturedSubject::capture(device, irp)
                    }?)
                }
                status if status < 0 => return Err(DriverError::SecurityCheckFailed(status)),
                _ => NotificationTraversalAuthority::Bypass,
            };
            Ok(Self { authority })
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

/// Unique owner of captured token references.
/// Native release owns a device-referenced work item when cancellation runs above PASSIVE_LEVEL.
#[cfg(not(test))]
#[derive(Debug)]
struct CapturedSubject {
    /// Native allocation that begins with its `SECURITY_SUBJECT_CONTEXT`.
    native: NonNull<core::ffi::c_void>,
}

#[cfg(not(test))]
impl CapturedSubject {
    /// Retains the effective tokens of the IRP's requestor.
    /// # Safety
    /// The active dispatch must retain the device and IRP through this call.
    /// # Errors
    /// Preserves a failed native status in `SecurityCheckFailed`. Success without a context is
    /// an `InternalInvariantViolation`.
    #[expect(
        unsafe_code,
        reason = "native capture retains tokens and a device-referenced release work item"
    )]
    unsafe fn capture(device: KernelDevice, irp: NonNull<wdk_sys::IRP>) -> DriverResult<Self> {
        let mut native = core::ptr::null_mut();
        let status = unsafe {
            // SAFETY: Active dispatch retains the device and IRP. The output is local.
            super::ffi::ext4win_subject_capture(device.as_ptr(), irp.as_ptr(), &raw mut native)
        };
        if status < 0 {
            return Err(DriverError::SecurityCheckFailed(status));
        }
        Ok(Self {
            native: NonNull::new(native).ok_or(DriverError::InternalInvariantViolation)?,
        })
    }

    /// Borrows the context prefix, which stays valid until this owner drops.
    const fn context(&self) -> *mut wdk_sys::SECURITY_SUBJECT_CONTEXT {
        self.native.as_ptr().cast()
    }
}

/// Mode that issued the request, which decides whether replacing a target needs token rights.
#[cfg(not(test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RequestorTrust {
    /// A kernel component may replace any target that the namespace operation resolved.
    Kernel,
    /// The captured token must hold the rights to remove and modify the target.
    User,
}

/// The original requestor's token references, retained until authorization or cancellation.
#[derive(Debug)]
pub(crate) struct RequestorSubject {
    /// Tokens for bounded namespace checks.
    #[cfg(not(test))]
    subject: CapturedSubject,
    /// Mode of the IRP from which the tokens were captured.
    #[cfg(not(test))]
    trust: RequestorTrust,
}

impl RequestorSubject {
    /// Captures the active IRP's effective subject before queue handoff.
    /// # Safety
    /// The active dispatch must retain the device and IRP through this call.
    /// # Errors
    /// Propagates token capture failure. The host stub returns `NotSupported`.
    #[expect(
        unsafe_code,
        reason = "token capture and the requestor-mode read both borrow the IRP retained by dispatch"
    )]
    pub(crate) unsafe fn capture(
        _device: KernelDevice,
        _irp: NonNull<wdk_sys::IRP>,
    ) -> DriverResult<Self> {
        #[cfg(not(test))]
        {
            let subject = unsafe {
                // SAFETY: The caller retains the device and IRP through this call.
                CapturedSubject::capture(_device, _irp)
            }?;
            let kernel = wdk_sys::KPROCESSOR_MODE::try_from(wdk_sys::_MODE::KernelMode)
                .map_err(|_| DriverError::InternalInvariantViolation)?;
            let mode = unsafe {
                // SAFETY: Active dispatch retains this IRP, and its requestor mode is stable.
                (*_irp.as_ptr()).RequestorMode
            };
            Ok(Self {
                subject,
                trust: if mode == kernel {
                    RequestorTrust::Kernel
                } else {
                    RequestorTrust::User
                },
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
            use ext4_security::AccessDecision;
            let link_rights = match _parent {
                Some(parent) => unsafe {
                    // SAFETY: This synchronous actor turn owns the captured subject, with no
                    // native lock held.
                    parent.link_rights(
                        self.subject.context(),
                        _descriptor,
                        wdk_sys::MAXIMUM_ALLOWED,
                    )?
                },
                None => 0,
            };
            let locked = unsafe {
                // SAFETY: This request retains the subject beyond the probe sequence, and the
                // directory check above released its own lock.
                LockedSubject::lock(self.subject.context())
            };
            let check = |wanted, previous| {
                locked.check_user_access(&_descriptor.prepare(wanted)?, wanted, previous)
            };
            let decision = if _descriptor.is_complete_policy() {
                check(ext4_security::MAXIMUM_ALLOWED, link_rights)?
            } else {
                ext4_security::evaluate_access(ext4_security::MAXIMUM_ALLOWED, link_rights, check)?
            };
            Ok(match decision {
                AccessDecision::Granted(mask) => mask,
                AccessDecision::Denied(_) => 0,
            })
        }
    }

    /// Requires the captured requestor to be able to add a name in the actual target directory.
    /// The check is independent of the file object's original open grant.
    /// # Errors
    /// Denies insertion when the directory withholds it. Native failures propagate.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the captured native allocation retains its subject prefix until RequestorSubject drops"
        )
    )]
    pub(crate) fn require_insertion(
        &self,
        parent: SecurityDescriptorRef<'_>,
        directory: bool,
    ) -> DriverResult<()> {
        #[cfg(not(test))]
        {
            if unsafe {
                // SAFETY: This synchronous actor turn owns the captured subject, with no native
                // lock held.
                parent.permits_insertion(self.subject.context(), directory)?
            } {
                Ok(())
            } else {
                Err(DriverError::AccessDenied)
            }
        }
        #[cfg(test)]
        {
            core::hint::black_box((parent, directory));
            Err(DriverError::NotSupported)
        }
    }

    /// Requires attribute-write access to the exact replacement descriptor using the captured
    /// subject. A kernel requestor is not constrained.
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
            use ext4_security::AccessDecision;
            if self.trust == RequestorTrust::Kernel {
                return Ok(());
            }
            let prepared = _descriptor.prepare(wdk_sys::FILE_WRITE_ATTRIBUTES)?;
            let decision = unsafe {
                // SAFETY: This request retains its unlocked subject beyond the statement-scoped lock.
                LockedSubject::lock(self.subject.context())
            }
            .check_user_access(&prepared, wdk_sys::FILE_WRITE_ATTRIBUTES, 0)?;
            match decision {
                AccessDecision::Granted(_) => Ok(()),
                AccessDecision::Denied(status) => Err(DriverError::SecurityCheckFailed(status)),
            }
        }
        #[cfg(test)]
        Err(DriverError::NotSupported)
    }

    /// Requires authority to remove the different inode selected for namespace replacement.
    /// Same-inode link operations do not consume this authority.
    ///
    /// A kernel requestor is not constrained.
    /// # Errors
    /// Denies a user without removal authority under the volume's access model. Native failures
    /// propagate. Host fixtures return `NotSupported`.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the captured native allocation retains its subject prefix until RequestorSubject drops"
        )
    )]
    pub(crate) fn require_replacement(
        &self,
        target: SecurityDescriptorRef<'_>,
        parent: SecurityDescriptorRef<'_>,
    ) -> DriverResult<()> {
        #[cfg(not(test))]
        {
            if self.trust == RequestorTrust::Kernel
                || unsafe {
                    // SAFETY: This synchronous actor turn owns the captured subject, with no
                    // native lock held.
                    parent.permits_removal(self.subject.context(), target)?
                }
            {
                Ok(())
            } else {
                Err(DriverError::AccessDenied)
            }
        }
        #[cfg(test)]
        {
            core::hint::black_box((target, parent));
            Err(DriverError::NotSupported)
        }
    }
}

#[cfg(not(test))]
impl Drop for CapturedSubject {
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
    reason = "captured token references are locked during checks and uniquely owned by the queued request"
)]
// SAFETY: Moves do not change token identity; every check runs at PASSIVE_LEVEL and release is IRQL-safe.
unsafe impl Send for CapturedSubject {}
