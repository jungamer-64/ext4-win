//! Requestor-context handle references for physical cluster controls.

use super::*;

/// A referenced native object owns lifetime, while the decoded kind limits its admitted use.
#[derive(Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code,
        reason = "the host capture stub returns NotSupported before decoding a move or mark request"
    )
)]
pub(crate) enum PreparedClusterControl {
    /// Exact regular-file movement request selected through a privileged direct-volume handle.
    Move {
        /// Reference captured in the issuing process and retained through terminal acknowledgment.
        file: CapturedFileReference,
        /// File-relative virtual cluster coordinate.
        vcn: u64,
        /// Allocation-origin-relative physical destination.
        lcn: ext4_core::ClusterAddress,
        /// Nonzero allocation cluster count.
        count: ext4_core::ClusterCount,
        /// Granted rights are relevant for encrypted-file handle admission.
        granted: u32,
    },
    /// FILE_OBJECT marking whose effect selects the VolumeHandle authority it requires.
    Mark(MarkHandleEffect),
}

/// Supported `MARK_HANDLE_INFO.HandleInfo` effect and its VolumeHandle requirement.
#[derive(Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code,
        reason = "only native capture constructs the marking effect, and an unchanged mark may omit the volume handle"
    )
)]
pub(crate) enum MarkHandleEffect {
    /// Zero HandleInfo; a supplied VolumeHandle must still name the same mounted volume.
    Unchanged {
        /// Optional same-volume DASD handle reference.
        volume: Option<CapturedFileReference>,
    },
    /// Protects clusters through FILE_OBJECT cleanup. Unlike a zero marking, this requires
    /// both the volume handle and volume-management authorization.
    ProtectClusters {
        /// Required same-volume DASD handle reference.
        volume: CapturedFileReference,
    },
}

impl MarkHandleEffect {
    /// Borrows the supplied volume reference, if any, for the same-volume check.
    pub(crate) const fn volume(&self) -> Option<&CapturedFileReference> {
        match self {
            Self::Unchanged { volume } => volume.as_ref(),
            Self::ProtectClusters { volume } => Some(volume),
        }
    }
}

impl PreparedClusterControl {
    /// Movement and cluster protection change physical-map authority, so both require the
    /// requestor's volume-management privilege; a zero marking does not.
    pub(crate) const fn requires_volume_management(&self) -> bool {
        matches!(
            self,
            Self::Move { .. } | Self::Mark(MarkHandleEffect::ProtectClusters { .. })
        )
    }
}

/// Object Manager reference whose handle was resolved in its original process.
#[derive(Debug)]
pub(crate) struct CapturedFileReference {
    /// Stable native identity; Drop owns the corresponding reference release.
    file: KernelFileObject,
}

impl CapturedFileReference {
    /// Restricts native field access to the explicit object reference's borrow lifetime.
    pub(crate) fn with_file<R>(
        &self,
        operation: impl for<'view> FnOnce(super::super::super::ActiveFileObject<'view>) -> R,
    ) -> R {
        operation(super::super::super::ActiveFileObject {
            address: self.file,
            owner: core::marker::PhantomData,
        })
    }
}

#[cfg(not(test))]
impl Drop for CapturedFileReference {
    /// The request completes on the reactor, and user mode may already have closed the handle,
    /// leaving this as the last reference. Deleting the object here would send IRP_MJ_CLOSE
    /// through every filter of its volume, which need not be this one, and stall the reactor
    /// until they return. The deletion runs on a system worker instead.
    #[expect(
        unsafe_code,
        reason = "deferred dereference keeps the close path of other drivers off the reactor when the captured file reference is last"
    )]
    fn drop(&mut self) {
        unsafe {
            // SAFETY: Native capture transferred one successful FILE_OBJECT reference to this value.
            ffi::ObDereferenceObjectDeferDelete(self.file.as_ptr().cast());
        }
    }
}

#[expect(
    unsafe_code,
    reason = "the captured reference moves with the owner and keeps the FILE_OBJECT alive without transferring borrows"
)]
// SAFETY: The owning value moves without native field access; every observation is lifetime bounded.
unsafe impl Send for CapturedFileReference {}

impl PreparedClusterControl {
    /// Decodes move or mark input in the requestor process and retains any supplied file reference.
    /// # Errors
    ///
    /// Rejects invalid fields, unsupported marks or codes, missing required handles, and native
    /// capture or reference failures. The host stub returns `NotSupported`.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "native capture borrows the IRP and fills scalar outputs; only a supplied handle proceeds to the reference call"
        )
    )]
    pub(super) fn capture(
        target: &ActiveIrp<'_>,
        code: super::super::super::FsControlCode,
    ) -> DriverResult<Self> {
        #[cfg(not(test))]
        {
            let mut handle = core::ptr::null_mut();
            let (mut vcn, mut lcn) = (0, 0);
            let (mut count, mut source_info, mut flags, mut granted) = (0, 0, 0, 0);
            let status = unsafe {
                // SAFETY: Capture runs synchronously in the requestor process. Outputs are uniquely
                // borrowed stack storage; the captured handle is not used outside this dispatch context.
                ffi::ext4win_capture_cluster_control(
                    target.irp.as_ptr(),
                    &raw mut handle,
                    &raw mut vcn,
                    &raw mut lcn,
                    &raw mut count,
                    &raw mut source_info,
                    &raw mut flags,
                )
            };
            if status < wdk_sys::STATUS_SUCCESS {
                return Err(DriverError::ClusterControlCaptureFailed(status));
            }
            let protect = match code {
                super::super::super::FsControlCode::MarkHandle => {
                    let protect = mark_protection(source_info, flags)?;
                    if protect && handle.is_null() {
                        return Err(DriverError::InvalidParameter);
                    }
                    protect
                }
                super::super::super::FsControlCode::MoveFile => false,
                _ => return Err(DriverError::InvalidDeviceRequest),
            };
            let mut file = core::ptr::null_mut();
            if !handle.is_null() {
                let status = unsafe {
                    // SAFETY: Dispatch retains the IRP and the admitted handle came from its
                    // captured input. Native code checks the process before referencing it.
                    ffi::ext4win_reference_cluster_file(
                        target.irp.as_ptr(),
                        handle,
                        &raw mut file,
                        &raw mut granted,
                    )
                };
                if status < wdk_sys::STATUS_SUCCESS {
                    return Err(DriverError::ClusterControlCaptureFailed(status));
                }
            }
            let file = unsafe {
                // SAFETY: Success transferred the reference; a null identity means optional MARK volume.
                KernelFileObject::from_raw(file)
            }
            .map(|file| CapturedFileReference { file });
            match code {
                super::super::super::FsControlCode::MoveFile => Ok(Self::Move {
                    file: file.ok_or(DriverError::InvalidParameter)?,
                    vcn,
                    lcn: ext4_core::ClusterAddress::new(lcn),
                    count: ext4_core::ClusterCount::new(u64::from(count))?,
                    granted,
                }),
                super::super::super::FsControlCode::MarkHandle => Ok(Self::Mark(if protect {
                    MarkHandleEffect::ProtectClusters {
                        volume: file.ok_or(DriverError::InternalInvariantViolation)?,
                    }
                } else {
                    MarkHandleEffect::Unchanged { volume: file }
                })),
                _ => Err(DriverError::InvalidDeviceRequest),
            }
        }
        #[cfg(test)]
        {
            let _input = (target, code);
            Err(DriverError::NotSupported)
        }
    }
}

/// Selects supported marking semantics independently from ABI capture and handle retention.
/// # Errors
/// Returns not-supported for USN source annotations, which have no change journal to record
/// them, and invalid-parameter for any HandleInfo flag other than cluster protection: MS-FSA
/// 2.1.5.10.19 assigns that status to a store that does not support the read-copy flags.
fn mark_protection(source_info: u32, flags: u32) -> DriverResult<bool> {
    if source_info != 0 {
        return Err(DriverError::NotSupported);
    }
    if flags & !wdk_sys::MARK_HANDLE_PROTECT_CLUSTERS != 0 {
        return Err(DriverError::InvalidParameter);
    }
    Ok(flags & wdk_sys::MARK_HANDLE_PROTECT_CLUSTERS != 0)
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::*;

    #[test]
    fn supported_marking_requires_complete_semantic_admission() {
        assert_eq!(mark_protection(0, 0), Ok(false));
        assert_eq!(
            mark_protection(0, wdk_sys::MARK_HANDLE_PROTECT_CLUSTERS),
            Ok(true)
        );
        assert_eq!(mark_protection(1, 0), Err(DriverError::NotSupported));
        for flags in [
            wdk_sys::MARK_HANDLE_READ_COPY,
            wdk_sys::MARK_HANDLE_NOT_READ_COPY,
            wdk_sys::MARK_HANDLE_PROTECT_CLUSTERS | wdk_sys::MARK_HANDLE_READ_COPY,
            u32::MAX,
        ] {
            assert_eq!(
                mark_protection(0, flags),
                Err(DriverError::InvalidParameter)
            );
        }
    }
}
