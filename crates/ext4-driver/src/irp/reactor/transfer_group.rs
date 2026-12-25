//! Several physical transfers join on the actor. Parent admission, handle ordering,
//! attribution and publication authority never move into a child.

use super::*;
use crate::irp::scheduler::GroupEffect;
use crate::memory::DriverVec;
use ext4_core::{StorageCompletion, TransferPeer};

/// Identifies the completion that will resume the original state machine.
#[derive(Debug)]
enum Member {
    /// Its completion resumes the parent once every peer has returned.
    First,
    /// Its completion returns to this place in the parent's group.
    Peer(TransferPeer),
}

/// One lower lifetime, including verification and retry, under a parked parent.
#[derive(Debug)]
pub(crate) struct TransferChild {
    /// Identity cannot be reused until the group has drained.
    parent: SlotId,
    /// Assignment fixed before either request is submitted.
    member: Member,
    /// Terminal device classification delivered to the original owner.
    failure: Option<StorageFailureClass>,
}

impl CompletionOperation for TransferChild {
    #[cfg(not(test))]
    fn transfer_parent(&self) -> Option<SlotId> {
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
        OperationTransition::ReturnTransfer {
            child: self,
            completion,
        }
    }
}

/// One parked logical operation retains every grant until the last child returns.
pub(super) struct Join {
    /// Only this owner can validate completions and advance the phase.
    operation: SuspendedOperation,
    /// The first member's completion waits here for the peers still in flight.
    first: Option<StorageCompletion>,
}

/// Slot and completion envelope owner of one lower transfer.
struct Owner {
    /// Ordinary execution slot without native cancellation authority.
    slot: SlotId,
    /// Lower owner allocated before any command leaves the parent.
    child: Box<TransferChild>,
}

/// Fallible reservations precede splitting. A full reactor still makes serial progress.
struct Owners {
    /// Carries the request that already left the sequence.
    first: Owner,
    /// At least one owner, each of which must receive an issued peer.
    peers: DriverVec<Owner>,
    /// Empty storage for every peer, so that issuing one cannot fail.
    issued: DriverVec<(Owner, StorageRequest)>,
}

impl CompletionReactor {
    fn reserve_owner(&self, parent: SlotId, effect: GroupEffect) -> Option<Owner> {
        let child = crate::memory::boxed_try_with(|| {
            Ok(TransferChild {
                parent,
                member: Member::First,
                failure: None,
            })
        })
        .ok()?;
        let slot = self.with_scheduler(|scheduler| scheduler.reserve_group_transfer(effect))?;
        Some(Owner { slot, child })
    }

    /// Takes as many owners as are available, or none when no peer could be issued.
    fn reserve_group(&self, parent: SlotId, peers: usize, effect: GroupEffect) -> Option<Owners> {
        if peers == 0 {
            return None;
        }
        let mut reserved = DriverVec::try_with_capacity(peers).ok()?;
        let issued = DriverVec::try_with_capacity(peers).ok()?;
        let first = self.reserve_owner(parent, effect)?;
        while reserved.len() < peers
            && let Some(owner) = self.reserve_owner(parent, effect)
        {
            if reserved.push_reserved_owned(owner).is_err() {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
        }
        if reserved.is_empty() {
            self.release_owner(&first);
            return None;
        }
        Some(Owners {
            first,
            peers: reserved,
            issued,
        })
    }

    /// Returns the slot of an owner that never received a request.
    fn release_owner(&self, owner: &Owner) {
        if !self.with_scheduler(|scheduler| scheduler.complete(owner.slot)) {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
    }

    /// Use ordinary single-transfer submission unless independent transfers and their child
    /// lifetimes are available. A group cannot be interrupted once submitted. Writes consume
    /// cancellation with their first effect; reads leave it pending for the next submission.
    pub(super) fn submit_mounted(
        &self,
        index: usize,
        devices: MountedStorageRoute,
        request: StorageRequest,
        mut operation: SuspendedOperation,
    ) {
        let sector = devices.filesystem_sector_size().as_u32();
        let effect = match request {
            StorageRequest::Read { .. } => GroupEffect::Read,
            StorageRequest::Write { .. } | StorageRequest::Flush { .. } => GroupEffect::Write,
        };
        if let Some(group) = operation.parallel_transfers()
            && let Some(parent) = self.with_scheduler(|scheduler| scheduler.identity(index))
            && let Some(mut owners) =
                self.reserve_group(parent, group.reserve_peers(sector), effect)
        {
            let cancelled = match effect {
                GroupEffect::Read => self.cancellation_is_pending(index),
                GroupEffect::Write => self.consume_cancellation_before_effect(index),
            };
            if cancelled {
                self.release_owner(&owners.first);
                for owner in owners.peers.iter() {
                    self.release_owner(owner);
                }
                self.set_ready_operation_event(
                    index,
                    operation,
                    CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
                );
                return;
            }
            for mut owner in owners.peers {
                let Some((peer, transfer)) = group.issue_peer(sector) else {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                };
                owner.child.member = Member::Peer(peer);
                if owners
                    .issued
                    .push_reserved_owned((owner, transfer))
                    .is_err()
                {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                }
            }
            self.publish_slot(
                parent,
                Phase::JoiningTransfers,
                SlotPayload::JoiningTransfers(Join {
                    operation,
                    first: None,
                }),
            );
            for (owner, transfer) in core::iter::once((owners.first, request)).chain(owners.issued)
            {
                self.submit_storage(
                    owner.slot.index(),
                    devices,
                    transfer,
                    owner.child,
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

    /// Completion of every physical lifetime is delivered by the sole actor. The parent
    /// observes the first member's outcome only after the last member has returned.
    pub(super) fn return_transfer(
        &self,
        index: usize,
        child: TransferChild,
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
            let SlotPayload::JoiningTransfers(join) = &mut slots.slot_mut(parent).payload else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            };
            if let Some(failure) = child.failure {
                self.with_target(|target| join.operation.record_storage_failure(failure, target));
            }
            let Some(group) = join.operation.parallel_transfers() else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            };
            match child.member {
                Member::First => {
                    if join.first.replace(completion).is_some() {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    }
                }
                Member::Peer(peer) => group.join_peer(peer, completion),
            }
            if !group.peers_returned() {
                return None;
            }
            let first = join.first.take()?;
            if !slots
                .scheduler
                .reclaim_phase(parent, |phase| matches!(phase, Phase::JoiningTransfers))
            {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
            let SlotPayload::JoiningTransfers(join) =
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
