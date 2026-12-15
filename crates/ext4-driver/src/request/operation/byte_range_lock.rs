//! Byte-range locks and unlocks using the stream’s native delegation authority.

use super::*;

/// An oplock check can return the IRP to the reactor. Successful file-lock delegation
/// instead retires this operation without waiting for the IRP to return.
#[derive(Debug)]
enum ByteRangeLockOperationState {
    /// The driver owns the IRP and its prevalidated stream oplock check.
    CheckingOplock {
        /// Unique top-level completion authority.
        owned: OwnedIrp,
        /// Stream lifetime and normalized FsRtl check flags.
        check: OplockCheck,
    },
    /// The check holds the IRP until the oplock continuation receives it and its status.
    OplockDelegated,
    /// A successful status permits file-lock delegation. A failed check completes locally.
    OplockReady {
        /// IRP retained for an unlock or retry, or returned from an oplock check.
        owned: OwnedIrp,
        /// Check result, or success when unlocking or retrying file-lock admission.
        status: wdk_sys::NTSTATUS,
    },
    /// FsRtl file-lock ownership or terminal completion consumed the IRP.
    Terminal,
}

/// One lock-control request delegated to FsRtl; unlocks use independent release admission.
#[derive(Debug)]
struct ByteRangeLockOperation {
    /// Finite pre-effect main-resource admission policy.
    admission: crate::irp::NativeAdmissionBudget,
    /// Deferral restores `OplockReady` so retrying does not issue another oplock check.
    state: ByteRangeLockOperationState,
}

impl ByteRangeLockOperation {
    /// Allocates a lock operation only after validating its regular-file stream and lease.
    /// # Errors
    ///
    /// Returns the still-owned IRP when the target is malformed, stream retention fails, or
    /// operation storage cannot be allocated.
    fn try_new(
        mut owned: OwnedIrp,
        access: &MountedVolumeAccess<'_>,
    ) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
        let check = match owned.request().with_active(|active| {
            let _file_control_block = crate::request::file_info::lock_control(active)?;
            let stack = active.current_stack()?;
            if stack.releases_byte_range_lock() {
                return Ok(None);
            }
            let file_object = stack.file_object()?;
            access
                .acquire_oplock_stream_lease(file_object)
                .map(|stream| Some(OplockCheck::ordinary(stream)))
        }) {
            Ok(check) => check,
            Err(error) => return Err(AdmitOperationError::new(error, owned)),
        };
        match memory::boxed_try_map((owned, check), |(owned, check)| Self {
            state: match check {
                Some(check) => ByteRangeLockOperationState::CheckingOplock { owned, check },
                None => ByteRangeLockOperationState::OplockReady {
                    owned,
                    status: STATUS_SUCCESS,
                },
            },
            admission: crate::irp::NativeAdmissionBudget::new(),
        }) {
            Ok(operation) => Ok(operation),
            Err(error) => {
                let (error, (owned, _check)) = error.into_parts();
                Err(AdmitOperationError::new(error, owned))
            }
        }
    }

    /// Completes and consumes one lock-control IRP inside driver ownership.
    fn complete(owned: OwnedIrp, result: DriverResult<IrpCompletion>) -> OperationTransition {
        OperationTransition::Complete(owned.prepare_result(result))
    }

    /// Revalidates the live FILE_OBJECT identity and transfers terminal ownership to FsRtl.
    fn delegate(mut self: Box<Self>, mut owned: OwnedIrp) -> OperationTransition {
        let file_control_block = match owned
            .request()
            .with_active(crate::request::file_info::lock_control)
        {
            Ok(file_control_block) => file_control_block,
            Err(error) => return Self::complete(owned, Err(error)),
        };
        match owned.delegate_byte_range_lock(file_control_block) {
            Ok(_) => OperationTransition::Retired,
            Err(owned) if self.admission.defer().is_ok() => {
                self.state = ByteRangeLockOperationState::OplockReady {
                    owned,
                    status: STATUS_SUCCESS,
                };
                OperationTransition::DeferOperation { suspended: self }
            }
            Err(owned) => Self::complete(
                owned,
                Err(DriverError::OplockFailure(wdk_sys::STATUS_IO_TIMEOUT)),
            ),
        }
    }
}

impl OplockContinuation for ByteRangeLockOperation {
    fn resume_after_oplock(
        mut self: Box<Self>,
        owned: OwnedIrp,
        status: wdk_sys::NTSTATUS,
    ) -> Box<dyn CompletionOperation> {
        let state = core::mem::replace(&mut self.state, ByteRangeLockOperationState::Terminal);
        let ByteRangeLockOperationState::OplockDelegated = state else {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        };
        self.state = ByteRangeLockOperationState::OplockReady { owned, status };
        self
    }
}

impl MountedVolumeOperation for ByteRangeLockOperation {
    fn advance_mounted(
        mut self: Box<Self>,
        event: CompletionEvent,
        _access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let event = event.into_core();
        let state = core::mem::replace(&mut self.state, ByteRangeLockOperationState::Terminal);
        match (state, event) {
            (
                ByteRangeLockOperationState::CheckingOplock { owned, check },
                OperationEvent::Admitted,
            ) => {
                self.state = ByteRangeLockOperationState::OplockDelegated;
                OperationTransition::CheckOplock {
                    check,
                    owned,
                    suspended: self,
                }
            }
            (
                ByteRangeLockOperationState::OplockReady { owned, status },
                OperationEvent::Admitted,
            ) if status >= STATUS_SUCCESS => self.delegate(owned),
            (
                ByteRangeLockOperationState::OplockReady { owned, status },
                OperationEvent::Admitted,
            ) => Self::complete(owned, Err(DriverError::OplockFailure(status))),
            (
                ByteRangeLockOperationState::CheckingOplock { owned, .. }
                | ByteRangeLockOperationState::OplockReady { owned, .. },
                OperationEvent::CancelRequested,
            ) => Self::complete(owned, Err(DriverError::from(Error::OperationCancelled))),
            (
                ByteRangeLockOperationState::CheckingOplock { owned, .. }
                | ByteRangeLockOperationState::OplockReady { owned, .. },
                OperationEvent::TimerElapsed
                | OperationEvent::StorageCompleted(_)
                | OperationEvent::DeviceWriteAccessCompleted(_)
                | OperationEvent::DeviceLengthCompleted(_)
                | OperationEvent::IntentGranted(_)
                | OperationEvent::CommitGranted(_)
                | OperationEvent::VisibilityGranted(_)
                | OperationEvent::CheckpointGranted(_),
            ) => Self::complete(owned, Err(DriverError::InternalInvariantViolation)),
            (ByteRangeLockOperationState::OplockDelegated, _)
            | (ByteRangeLockOperationState::Terminal, _) => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
        }
    }

    fn record_mounted_storage_failure(
        &mut self,
        _failure: StorageFailureClass,
        _access: &mut MountedVolumeAccess<'_>,
    ) {
        crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
            .bugcheck();
    }
}

#[expect(
    unsafe_code,
    reason = "the deferred stream lease and IRP move only through the reactor oplock envelope"
)]
// SAFETY: The stream lease retains its ledger-owned FCB through any FsRtl wait, the mounted VCB is
// stable until reactor drain, and the operation is reclaimed before the sole reactor advances it.
unsafe impl Send for ByteRangeLockOperation {}

impl_mounted_operation_adapter!(ByteRangeLockOperation);

/// Allocates byte-range lock delegation with independent admission for unlocks.
/// # Errors
///
/// Returns the still-owned IRP when target validation, stream retention, or allocation fails.
pub(crate) fn byte_range_lock(
    owned: OwnedIrp,
    access: &MountedVolumeAccess<'_>,
) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
    ByteRangeLockOperation::try_new(owned, access)
}
