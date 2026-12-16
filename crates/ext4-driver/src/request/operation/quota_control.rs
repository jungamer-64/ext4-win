//! A quota setting owns the volume handle lane until the registry worker drains.
use super::*;
use crate::irp::PassiveWork;

/// Only the admitted request can start persistence. The worker owns reconciliation.
#[derive(Debug)]
enum ControlOperation {
    /// Awaiting handle order and revalidation.
    Ready(OwnedIrp),
    /// The suspended operation retains the IRP while the worker owns the prepared save.
    Saving(OwnedIrp),
}

/// Allocates the ready state before handle admission can start a registry save.
///
/// # Errors
/// Returns the owned IRP if the operation cannot be allocated.
pub(crate) fn set_quota_control(
    owned: OwnedIrp,
) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
    memory::boxed_try_map(owned, ControlOperation::Ready)
        .map(|operation| -> Box<dyn CompletionOperation> { operation })
        .map_err(|failure| {
            let (error, owned) = failure.into_parts();
            AdmitOperationError::new(error, owned)
        })
}

impl MountedVolumeOperation for ControlOperation {
    fn advance_mounted(
        mut self: Box<Self>,
        event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        match (*self, event) {
            (Self::Ready(mut owned), CompletionEvent::Dispatch(DispatchEvent::Admitted)) => {
                let work =
                    match crate::request::volume_info::prepare_control(owned.request(), access) {
                        Ok(work) => work,
                        Err(error) => {
                            return OperationTransition::Complete(owned.prepare_result(Err(error)));
                        }
                    };
                *self = Self::Saving(owned);
                OperationTransition::SubmitPassiveWork {
                    work: PassiveWork::QuotaControl(work),
                    suspended: self,
                }
            }
            (
                Self::Saving(owned),
                CompletionEvent::PassiveCompleted(PassiveWorkCompletion::QuotaControl(result)),
            ) => OperationTransition::Complete(
                owned.prepare_result(result.map(|()| IrpCompletion::EMPTY)),
            ),
            (
                Self::Ready(owned) | Self::Saving(owned),
                CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
            ) => OperationTransition::Complete(
                owned.prepare_result(Err(Error::OperationCancelled.into())),
            ),
            _ => {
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

impl_mounted_operation_adapter!(ControlOperation);
