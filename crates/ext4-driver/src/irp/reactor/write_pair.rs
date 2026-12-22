//! Two physical transfers join on the actor. Parent admission, handle ordering,
//! attribution and publication authority never move into a child.

use super::*;
use ext4_core::StorageCompletion;

/// Identifies the completion that will resume the original state machine.
#[derive(Debug)]
enum Member {
    First,
    Partner,
}

/// One lower lifetime, including verification and retry, under a parked parent.
#[derive(Debug)]
pub(crate) struct WriteChild {
    /// Identity cannot be reused until the group has drained.
    parent: SlotId,
    /// Assignment fixed before either request is submitted.
    member: Member,
    /// Terminal device classification delivered to the original owner.
    failure: Option<StorageFailureClass>,
}

impl CompletionOperation for WriteChild {
    #[cfg(not(test))]
    fn write_parent(&self) -> Option<SlotId> {
        Some(self.parent)
    }

    fn record_storage_failure(
        &mut self,
        failure: StorageFailureClass,
        _target: &mut ReactorTarget,
    ) {
        self.failure = Some(failure);
    }

    fn advance(
        self: Box<Self>,
        event: CompletionEvent,
        _target: &mut ReactorTarget,
    ) -> OperationTransition {
        let CompletionEvent::Dispatch(DispatchEvent::StorageCompleted(completion)) = event else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        OperationTransition::ReturnWrite {
            child: self,
            completion,
        }
    }
}

/// Exactly one arrival exposes the other outstanding member.
enum Outstanding {
    Both,
    First(StorageCompletion),
    Partner(StorageCompletion),
}

/// One parked logical operation retains every grant until the last child returns.
pub(super) struct Join {
    /// Only this owner can validate completions and advance the phase.
    operation: SuspendedOperation,
    /// The primary completion remains owned until the partner has been checked.
    outstanding: Outstanding,
}

impl Outstanding {
    /// Both outcomes must return before the parent observes either completion.
    /// Preserve the submission identities independently of callback order.
    fn accept(
        &mut self,
        member: Member,
        completion: StorageCompletion,
    ) -> Option<(StorageCompletion, StorageCompletion)> {
        match (member, core::mem::replace(self, Self::Both)) {
            (Member::First, Self::Both) => {
                *self = Self::Partner(completion);
                None
            }
            (Member::Partner, Self::Both) => {
                *self = Self::First(completion);
                None
            }
            (Member::First, Self::First(partner)) => Some((completion, partner)),
            (Member::Partner, Self::Partner(first)) => Some((first, completion)),
            (Member::First, Self::Partner(_)) | (Member::Partner, Self::First(_)) => {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            }
        }
    }
}

/// Fallible reservations precede splitting. A full reactor still makes serial progress.
struct Owners {
    /// Ordinary execution slots without native cancellation authority.
    slots: (SlotId, SlotId),
    /// Lower owners preallocated before either command leaves the parent.
    children: (Box<WriteChild>, Box<WriteChild>),
}

impl CompletionReactor {
    fn reserve_writes(&self, parent: SlotId) -> Option<Owners> {
        let child = |member| {
            crate::memory::boxed_try_with(|| {
                Ok(WriteChild {
                    parent,
                    member,
                    failure: None,
                })
            })
            .ok()
        };
        let children = (child(Member::First)?, child(Member::Partner)?);
        let slots = self.with_scheduler(Scheduler::reserve_write_pair)?;
        Some(Owners { slots, children })
    }

    /// Use ordinary single-transfer submission unless independent writes and
    /// both child lifetimes are available. The parent consumes cancellation once.
    pub(super) fn submit_mounted(
        &self,
        index: usize,
        devices: MountedStorageRoute,
        request: StorageRequest,
        mut operation: SuspendedOperation,
    ) {
        let sector = devices.filesystem_sector_size().as_u32();
        if let Some(writes) = operation.parallel_writes()
            && writes.can_pair(sector)
            && let Some(parent) = self.with_scheduler(|scheduler| scheduler.identity(index))
            && let Some(owners) = self.reserve_writes(parent)
        {
            let (first, second) = owners.slots;
            if self.consume_cancellation_before_effect(index) {
                self.with_scheduler(|scheduler| {
                    if !scheduler.complete(first) || !scheduler.complete(second) {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    }
                });
                self.set_ready_operation_event(
                    index,
                    operation,
                    CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
                );
                return;
            }
            let Some(partner) = writes.issue_partner(sector) else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            };
            self.publish_slot(
                parent,
                Phase::JoiningWrites,
                SlotPayload::JoiningWrites(Join {
                    operation,
                    outstanding: Outstanding::Both,
                }),
            );
            for (slot, write, child) in [
                (first, request, owners.children.0),
                (second, partner, owners.children.1),
            ] {
                self.submit_storage(
                    slot.index(),
                    devices,
                    write,
                    child,
                    StorageSubmission::Mounted(EffectCancellation::ContinueClosing),
                );
            }
            return;
        }
        self.submit_storage(
            index,
            devices,
            request,
            operation,
            StorageSubmission::Mounted(EffectCancellation::AbortBeforeEffect),
        );
    }

    /// Completion of either physical lifetime is delivered by the sole actor.
    pub(super) fn return_write(
        &self,
        index: usize,
        child: WriteChild,
        completion: StorageCompletion,
    ) {
        let parent = child.parent;
        let ready = self.with_slots(|slots| {
            let Some(id) = slots.scheduler.identity(index) else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            };
            if !slots.scheduler.complete(id) {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
            let SlotPayload::JoiningWrites(join) = &mut slots.slot_mut(parent).payload else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            };
            if let Some(failure) = child.failure {
                self.with_target(|target| join.operation.record_storage_failure(failure, target));
            }
            let (first, partner) = join.outstanding.accept(child.member, completion)?;
            let Some(writes) = join.operation.parallel_writes() else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            };
            writes.join_partner(partner);
            if !slots
                .scheduler
                .reclaim_phase(parent, |phase| matches!(phase, Phase::JoiningWrites))
            {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
            let SlotPayload::JoiningWrites(join) =
                core::mem::replace(&mut slots.slot_mut(parent).payload, SlotPayload::Empty)
            else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            };
            Some((join.operation, first))
        });
        if let Some((operation, first)) = ready {
            self.set_ready_operation_event(
                parent.index(),
                operation,
                CompletionEvent::Dispatch(DispatchEvent::StorageCompleted(first)),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Member, Outstanding, StorageCompletion};
    use ext4_core::{ByteOffset, CompletedStorageTransfer, Error, StorageRequest, StorageTarget};

    /// # Panics
    /// A failure must wait for its successful peer without changing which transfer failed.
    #[test]
    fn failed_write_drains_peer_in_both_completion_orders() {
        let transfer = |offset| {
            CompletedStorageTransfer::from_request(StorageRequest::Write {
                target: StorageTarget::Filesystem,
                offset: ByteOffset::new(offset),
                buffer: alloc::vec![0;512],
            })
        };
        for first_arrives_first in [true, false] {
            let mut waiting = Outstanding::Both;
            let first = (Member::First, StorageCompletion::success(transfer(0), 512));
            let partner = (
                Member::Partner,
                StorageCompletion::failure(transfer(512), Error::DeviceIo),
            );
            let (early, late) = if first_arrives_first {
                (first, partner)
            } else {
                (partner, first)
            };
            assert!(waiting.accept(early.0, early.1).is_none());
            let pair = waiting.accept(late.0, late.1);
            assert!(pair.is_some_and(
                |(a, b)| a.into_parts().2.is_ok() && b.into_parts().2 == Err(Error::DeviceIo)
            ));
        }
    }
}
