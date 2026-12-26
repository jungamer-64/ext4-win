//! Reusable reclamation of cancelled opens, whose share claims must go before Close completes.
use super::*;
use crate::irp::{FinalizationOperation, FinalizationRequest};

/// The reserved continuation retains the IRP until the scheduler grants its Close turn.
#[derive(Debug)]
enum CloseState {
    /// The reactor owns an idle preallocated continuation.
    Dormant,
    /// Prior handle work must finish before contexts can be released.
    Ready(OwnedIrp),
}

/// Sole owner of context reclamation; it has no epoch or mutation admission dependency.
#[derive(Debug)]
struct CloseOperation {
    /// Taking the state restores `Dormant`; the slot is returned for reuse with completion.
    state: CloseState,
}

/// Allocates before device publication, so subsequent Close cannot fail allocation.
/// # Errors
/// Returns allocation failure while initialization still owns rollback.
pub(super) fn prepare() -> DriverResult<Box<dyn FinalizationOperation>> {
    memory::boxed_try_with(|| {
        Ok(CloseOperation {
            state: CloseState::Dormant,
        })
    })
    .map(|operation| -> Box<dyn FinalizationOperation> { operation })
}

impl FinalizationOperation for CloseOperation {
    fn activate(mut self: Box<Self>, owned: OwnedIrp) -> Box<dyn CompletionOperation> {
        if !matches!(self.state, CloseState::Dormant) {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        }
        self.state = CloseState::Ready(owned);
        self
    }
    fn kind(&self) -> FinalizationRequest {
        FinalizationRequest::Close
    }
}

impl MountedVolumeOperation for CloseOperation {
    fn advance_mounted(
        mut self: Box<Self>,
        event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let state = core::mem::replace(&mut self.state, CloseState::Dormant);
        match (state, event) {
            (
                CloseState::Ready(mut owned),
                CompletionEvent::HandleDrained(crate::irp::FinalizationRequest::Close),
            ) => {
                let result = owned.request().with_active(|active| {
                    crate::request::file_info::close_cancelled_open(active, access)
                });
                OperationTransition::CompleteFinalization {
                    completion: owned.prepare_result(result),
                    reusable: self,
                }
            }
            _ => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
        }
    }
}
