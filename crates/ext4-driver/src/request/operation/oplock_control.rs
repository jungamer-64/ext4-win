//! Stream oplock control and break acknowledgments delegated to FsRtl.

use super::*;

/// Keeps the captured FCB and grant or break action with the IRP until delegation or local
/// completion. Each delegation attempt checks that the stream still matches.
#[derive(Debug)]
enum OplockControlOperationState {
    /// The reactor still owns the initial request or a deferred delegation attempt.
    Ready {
        /// Unique top-level completion authority.
        owned: OwnedIrp,
        /// FCB identity captured from the queued request at operation construction.
        file_control_block: core::ptr::NonNull<crate::state::FileControlBlock>,
        /// Grant-versus-break semantics captured from the exact queued FSCTL.
        action: crate::irp::OplockControlAction,
    },
    /// FsRtl or terminal completion consumed the IRP.
    Terminal,
}

/// One oplock FSCTL delegated to FsRtl; break responses use independent release admission.
#[derive(Debug)]
struct OplockControlOperation {
    /// Finite pre-effect main-resource admission policy.
    admission: crate::irp::NativeAdmissionBudget,
    /// Only a deferred attempt restores `Ready`; successful delegation retires the operation.
    state: OplockControlOperationState,
}

impl OplockControlOperation {
    /// Allocates one operation after validating the namespace stream selected by the live request.
    /// # Errors
    ///
    /// Returns the still-owned IRP when the target is malformed or operation allocation fails.
    fn try_new(
        mut owned: OwnedIrp,
        control: PreparedOplockControl,
    ) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
        let target = match owned
            .request()
            .with_active(crate::request::file_info::oplock_control)
        {
            Ok(target) => target,
            Err(error) => return Err(AdmitOperationError::new(error, owned)),
        };
        match memory::boxed_try_map((owned, target), |(owned, target)| Self {
            admission: crate::irp::NativeAdmissionBudget::new(),
            state: OplockControlOperationState::Ready {
                owned,
                file_control_block: target,
                action: control.action(),
            },
        }) {
            Ok(operation) => Ok(operation),
            Err(error) => {
                let (error, (owned, _target)) = error.into_parts();
                Err(AdmitOperationError::new(error, owned))
            }
        }
    }

    /// Completes one request still owned by the reactor.
    fn complete(owned: OwnedIrp, error: DriverError) -> OperationTransition {
        OperationTransition::Complete(owned.prepare_result(Err(error)))
    }

    /// Revalidates the live stream identity and consumes the IRP into FsRtl.
    fn delegate(
        mut self: Box<Self>,
        mut owned: OwnedIrp,
        expected: core::ptr::NonNull<crate::state::FileControlBlock>,
        action: crate::irp::OplockControlAction,
        access: &MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let observed = match owned
            .request()
            .with_active(crate::request::file_info::oplock_control)
        {
            Ok(observed) => observed,
            Err(error) => return Self::complete(owned, error),
        };
        if observed != expected {
            return Self::complete(owned, DriverError::InternalInvariantViolation);
        }
        if action == crate::irp::OplockControlAction::Grant
            && !access.oplock_grant_available(expected)
        {
            return Self::complete(owned, DriverError::OplockNotGranted);
        }
        match owned.delegate_oplock_control(expected) {
            Ok(_) => OperationTransition::Retired,
            Err(owned) if self.admission.defer().is_ok() => {
                self.state = OplockControlOperationState::Ready {
                    owned,
                    file_control_block: expected,
                    action,
                };
                OperationTransition::DeferOperation { suspended: self }
            }
            Err(owned) => Self::complete(
                owned,
                DriverError::OplockFailure(wdk_sys::STATUS_IO_TIMEOUT),
            ),
        }
    }
}

impl MountedVolumeOperation for OplockControlOperation {
    fn advance_mounted(
        mut self: Box<Self>,
        event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let event = event.into_core();
        let state = core::mem::replace(&mut self.state, OplockControlOperationState::Terminal);
        match (state, event) {
            (
                OplockControlOperationState::Ready {
                    owned,
                    file_control_block,
                    action,
                },
                OperationEvent::Admitted,
            ) => self.delegate(owned, file_control_block, action, access),
            (OplockControlOperationState::Ready { owned, .. }, OperationEvent::CancelRequested) => {
                Self::complete(owned, DriverError::from(Error::OperationCancelled))
            }
            (
                OplockControlOperationState::Ready { owned, .. },
                OperationEvent::TimerElapsed
                | OperationEvent::StorageCompleted(_)
                | OperationEvent::DeviceWriteAccessCompleted(_)
                | OperationEvent::DeviceLengthCompleted(_)
                | OperationEvent::IntentGranted(_)
                | OperationEvent::CommitGranted(_)
                | OperationEvent::VisibilityGranted(_)
                | OperationEvent::CheckpointGranted(_),
            ) => Self::complete(owned, DriverError::InternalInvariantViolation),
            (OplockControlOperationState::Terminal, _) => {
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
    reason = "the queued IRP and stable FCB identity move only through the sole reactor"
)]
// SAFETY: The handle admission lane retains the FILE_OBJECT and FCB until this operation either
// completes the IRP or consumes it into the stream-owned FsRtl package.
unsafe impl Send for OplockControlOperation {}

impl_mounted_operation_adapter!(OplockControlOperation);

/// Allocates stream oplock delegation with independent admission for break responses.
/// # Errors
///
/// Returns the still-owned IRP when target validation or allocation fails.
pub(crate) fn oplock_control(
    owned: OwnedIrp,
    control: PreparedOplockControl,
) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
    OplockControlOperation::try_new(owned, control)
}
