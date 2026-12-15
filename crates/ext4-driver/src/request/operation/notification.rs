//! Delegates directory-change notifications to the filesystem runtime.

use super::*;

/// Admission hands the IRP to directory notification handling. Cancellation before that
/// handoff completes it locally without registering a notification.
#[derive(Debug)]
enum NotificationOperationState {
    /// The reactor owns the IRP until it takes the first event.
    Ready(OwnedIrp),
    /// FsRtl or terminal completion owns the IRP.
    Terminal,
}

/// One directory notification with no return path from a successful FsRtl delegation.
#[derive(Debug)]
struct NotificationOperation {
    /// Taking the ready IRP leaves `Terminal` on both the admission and cancellation paths.
    state: NotificationOperationState,
}

impl NotificationOperation {
    /// Allocates the delegation state without dropping the unique IRP on OOM.
    /// # Errors
    ///
    /// Returns the still-owned IRP when operation storage cannot be allocated.
    fn try_new(owned: OwnedIrp) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
        match memory::boxed_try_map(owned, |owned| Self {
            state: NotificationOperationState::Ready(owned),
        }) {
            Ok(operation) => Ok(operation),
            Err(error) => {
                let (error, owned) = error.into_parts();
                Err(AdmitOperationError::new(error, owned))
            }
        }
    }
}

impl MountedVolumeOperation for NotificationOperation {
    fn advance_mounted(
        mut self: Box<Self>,
        event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let event = event.into_core();
        let state = core::mem::replace(&mut self.state, NotificationOperationState::Terminal);
        let NotificationOperationState::Ready(owned) = state else {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        };
        match event {
            OperationEvent::Admitted => {
                crate::request::file_info::notify_change_directory(owned, access)
            }
            OperationEvent::CancelRequested => OperationTransition::Complete(
                owned.prepare_result(Err(DriverError::from(Error::OperationCancelled))),
            ),
            OperationEvent::TimerElapsed
            | OperationEvent::StorageCompleted(_)
            | OperationEvent::DeviceWriteAccessCompleted(_)
            | OperationEvent::DeviceLengthCompleted(_)
            | OperationEvent::IntentGranted(_)
            | OperationEvent::CommitGranted(_)
            | OperationEvent::VisibilityGranted(_)
            | OperationEvent::CheckpointGranted(_) => OperationTransition::Complete(
                owned.prepare_result(Err(DriverError::InternalInvariantViolation)),
            ),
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
    reason = "the notification IRP moves only from the reactor into the FsRtl ownership boundary"
)]
// SAFETY: Unique IRP authority moves only on the sole reactor thread until it is consumed by the
// FsRtl notification package.
unsafe impl Send for NotificationOperation {}

impl_mounted_operation_adapter!(NotificationOperation);

/// Allocates one directory-change notification delegation.
/// # Errors
///
/// Returns the still-owned IRP when notification operation allocation fails.
pub(crate) fn notification(
    owned: OwnedIrp,
) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
    NotificationOperation::try_new(owned)
}
