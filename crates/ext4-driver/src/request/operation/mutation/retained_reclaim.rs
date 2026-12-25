//! Quiescent Windows streams are reclaimed by the mounted actor, not by an IRP or a destructor.

use super::durability::DurabilityStep;
use super::*;
use crate::kernel::fatal::KernelWideInconsistency;
use crate::state::{
    PreparedStreamPublication, StreamMetadataUpdates, StreamPublicationPreparation,
};
use ext4_core::{Ext4Timestamp, MutationResolution, RetainedNodeReclaim, StorageCompletion};

/// Only these phases still have a reclaim authority that may rebuild an unstarted mutation.
#[derive(Debug)]
enum BeforeEffect {
    Fresh,
    Resolving {
        epoch: EpochLease,
        resolve: MutationResolveOperation,
    },
    Intent(ResolvedMutation, Option<RetainedNodeReclaim>),
    Commit {
        /// Distinguishes a normal stale reservation from an error at an unchanged epoch.
        reserved_epoch: EpochLease,
        reserved: ReservedMutation,
        publication: ReclaimPublication,
    },
}

/// The two ordinary epoch slots and exact retired-inode projection.
#[derive(Debug)]
struct ReclaimPublication {
    slots: EpochPublicationSlots,
    streams: PreparedStreamPublication,
    next: Option<RetainedNodeReclaim>,
}

/// Taking Ready transfers responsibility to exactly one live Device slot until checkpoint.
#[derive(Debug)]
enum ReclaimState {
    BeforeEffect {
        owner: RetainedNodeReclaim,
        phase: BeforeEffect,
    },
    CommitIo {
        phase: CommitIoPhase,
        publication: ReclaimPublication,
    },
    Visibility {
        durable: DurableMutation,
        publication: ReclaimPublication,
    },
    PublishDurable {
        durable: DurableMutation,
        publication: ReclaimPublication,
        visibility: ext4_core::VisibilityLease,
    },
    AwaitingCheckpoint(PendingCheckpoint),
    CheckpointIo {
        phase: CheckpointIoPhase,
        slot: EpochPublicationSlot,
        epoch: ext4_core::EpochSequence,
    },
    PublishCheckpoint {
        durable: CheckpointPublication,
        slot: EpochPublicationSlot,
        epoch: ext4_core::EpochSequence,
    },
    Terminal,
}

#[derive(Debug)]
struct RetainedReclaimOperation {
    ticket: u64,
    /// Held through checkpoint so close cannot declare the session physically drained first.
    _activity: MutationActivityLease,
    crypto: CngOperation,
    now: Ext4Timestamp,
    devices: MountedStorageRoute,
    state: ReclaimState,
}

/// Prepares a real no-IRP operation in a reactor-reserved slot before taking one Ready owner.
/// # Errors
/// Returns a clock, allocation, mounted admission or ownership failure without issuing I/O.
/// A failed conversion after Ready take leaves the dispatched exclusion for durable replay.
pub(crate) fn prepare_retained_reclaim(
    access: &mut MountedVolumeAccess<'_>,
    timestamp: impl FnOnce() -> DriverResult<Ext4Timestamp>,
) -> DriverResult<Box<dyn CompletionOperation>> {
    // boxed_try_with reserves the continuation allocation before invoking this closure.
    let operation = memory::boxed_try_with(|| {
        let now = timestamp()?;
        let crypto = access.new_crypto_operation()?;
        let devices = access.storage_route();
        let (ticket, activity) = access.admit_mutation()?;
        let owner = access.take_retained_reclaim()?;
        Ok(RetainedReclaimOperation {
            ticket,
            _activity: activity,
            crypto,
            now,
            devices,
            state: ReclaimState::BeforeEffect {
                owner,
                phase: BeforeEffect::Fresh,
            },
        })
    })?;
    Ok(operation)
}

impl RetainedReclaimOperation {
    /// No caller awaits this reply. The mounted reliability state owns failure and the original
    /// durable orphan stays the authority for a fresh mount. No path- or inode-ID retry is done.
    fn fail_before_effect(access: &mut MountedVolumeAccess<'_>) -> OperationTransition {
        access.record_durable_abort();
        OperationTransition::Retired
    }

    /// This path has issued a journal or home command; the next mount, not this slot, reconciles it.
    fn fail_after_effect(access: &mut MountedVolumeAccess<'_>) -> OperationTransition {
        access.record_durability_unknown();
        OperationTransition::Retired
    }

    /// Repeated healthy epoch churn only delays exact reclamation; it cannot fault the volume.
    /// The actor returns any unused grants and yields before rebuilding the next transcript.
    fn retry(mut self: Box<Self>, owner: RetainedNodeReclaim) -> OperationTransition {
        self.state = ReclaimState::BeforeEffect {
            owner,
            phase: BeforeEffect::Fresh,
        };
        OperationTransition::RestartUnpublishedMutation { suspended: self }
    }

    fn submit(self: Box<Self>, request: StorageRequest) -> OperationTransition {
        OperationTransition::SubmitLower {
            devices: self.devices,
            request,
            suspended: self,
        }
    }

    #[inline(never)]
    fn resolve(
        mut self: Box<Self>,
        owner: RetainedNodeReclaim,
        mut epoch: EpochLease,
        resolve: MutationResolveOperation,
        event: DispatchEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let Ok(mut ready) = resolve.accept(event.into_storage()) else {
            return Self::fail_before_effect(access);
        };
        if !access.is_current_epoch(&epoch) {
            // Completed reads that still describe the current epoch stay in the resolver.
            let Ok(current) = access.acquire_epoch() else {
                return Self::fail_before_effect(access);
            };
            epoch = current;
        }
        let mut next = None;
        let result = access.with_metadata_cache(|cache, actor| {
            let context = actor.mutation_context(cache.access(epoch.epoch()))?;
            let mut pass = ready.begin_pass(context, self.now, &mut self.crypto)?;
            let result = pass.reclaim_retained_node(&owner).and_then(|successor| {
                let resolved = actor.resolve_mutation(pass, self.ticket)?;
                next = successor;
                Ok(resolved)
            });
            Ok::<_, DriverError>(ready.finish(result))
        });
        match result {
            Ok(MutationResolveTransition::SubmitLower { request, suspended }) => {
                self.state = ReclaimState::BeforeEffect {
                    owner,
                    phase: BeforeEffect::Resolving {
                        epoch,
                        resolve: suspended,
                    },
                };
                self.submit(request)
            }
            Ok(MutationResolveTransition::Complete(Ok(MutationResolution::Changed(resolved)))) => {
                let intent = match Self::intent_request(self.ticket, &resolved) {
                    Ok(intent) => intent,
                    Err(_error) => return Self::fail_before_effect(access),
                };
                self.state = ReclaimState::BeforeEffect {
                    owner,
                    phase: BeforeEffect::Intent(resolved, next),
                };
                OperationTransition::RequestIntent {
                    request: intent,
                    suspended: self,
                }
            }
            _ => Self::fail_before_effect(access),
        }
    }

    /// Copies the exact observed resource set into the scheduler-owned intent.
    /// # Errors
    /// Returns allocation failure before the scheduler accepts any inode or bitmap intent.
    fn intent_request(ticket: u64, resolved: &ResolvedMutation) -> DriverResult<IntentRequest> {
        let resources = resolved.observed_resources().resources();
        let mut requested = memory::DriverVec::try_with_capacity(resources.len())?;
        for resource in resources {
            requested.try_push(resource)?;
        }
        Ok(IntentRequest::new(ticket, requested))
    }

    /// Builds the ordinary retired-stream projection before the serialized commit is requested.
    /// # Errors
    /// Returns projection/storage reservation failure or an unexpected live size-change target.
    fn prepare_publication(
        access: &mut MountedVolumeAccess<'_>,
        reserved: &mut ReservedMutation,
        next: Option<RetainedNodeReclaim>,
    ) -> DriverResult<ReclaimPublication> {
        let metadata = StreamMetadataUpdates::try_new(
            reserved.node_metadata_updates(),
            access.volume_geometry().cluster_size(),
        )?;
        reserved.discard_node_metadata_updates();
        let StreamPublicationPreparation::Ready(streams) =
            access.prepare_stream_publication(metadata, None, None, None, None, || Ok(None))?
        else {
            // A quiescent detached stream cannot require a new native size-change worker.
            return Err(DriverError::InternalInvariantViolation);
        };
        Ok(ReclaimPublication {
            next,
            slots: access.reserve_epoch_publication()?,
            streams,
        })
    }

    #[inline(never)]
    fn advance_before_effect(
        mut self: Box<Self>,
        owner: RetainedNodeReclaim,
        phase: BeforeEffect,
        event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        if !access.retained_reclaim_may_prepare() {
            return Self::fail_before_effect(access);
        }
        match (phase, event) {
            (BeforeEffect::Fresh, CompletionEvent::Dispatch(DispatchEvent::Admitted)) => {
                let Ok(epoch) = access.acquire_epoch() else {
                    return Self::fail_before_effect(access);
                };
                let resolve = MutationResolveOperation::new(access.mounted_profile());
                self.resolve(owner, epoch, resolve, DispatchEvent::Admitted, access)
            }
            (
                BeforeEffect::Resolving { epoch, resolve },
                CompletionEvent::Dispatch(event @ DispatchEvent::StorageCompleted(_)),
            ) => self.resolve(owner, epoch, resolve, event, access),
            (
                BeforeEffect::Intent(resolved, next),
                CompletionEvent::Dispatch(DispatchEvent::IntentGranted(intent)),
            ) => {
                let mut reserved = match access.reserve_mutation(resolved, intent) {
                    Ok(reserved) => reserved,
                    Err(Error::ClusterReferenceConflict) => return self.retry(owner),
                    Err(_error) => return Self::fail_before_effect(access),
                };
                let publication = match Self::prepare_publication(access, &mut reserved, next) {
                    Ok(publication) => publication,
                    Err(_error) => return Self::fail_before_effect(access),
                };
                let Ok(reserved_epoch) = access.acquire_epoch() else {
                    return Self::fail_before_effect(access);
                };
                let ticket = self.ticket;
                self.state = ReclaimState::BeforeEffect {
                    owner,
                    phase: BeforeEffect::Commit {
                        reserved_epoch,
                        reserved,
                        publication,
                    },
                };
                OperationTransition::RequestCommit {
                    ticket,
                    suspended: self,
                }
            }
            (
                BeforeEffect::Commit {
                    reserved_epoch,
                    reserved,
                    publication,
                },
                CompletionEvent::Dispatch(DispatchEvent::CommitGranted(commit)),
            ) => {
                let prepared =
                    match access.prepare_mutation_commit(reserved, commit, &publication.streams) {
                        Ok(prepared) => prepared,
                        Err(Error::ClusterReferenceConflict)
                            if !access.is_current_epoch(&reserved_epoch) =>
                        {
                            return self.retry(owner);
                        }
                        Err(_error) => return Self::fail_before_effect(access),
                    };
                // No retry can reconstruct this exact reclaim authority beyond the first
                // issued commit request, even if its lower status later reports failure.
                let _consumed_reclaim = owner;
                let (request, phase) = CommitIoPhase::precommit(prepared.start());
                self.state = ReclaimState::CommitIo { phase, publication };
                self.submit(request)
            }
            (
                _,
                CompletionEvent::VolumeFailed(_)
                | CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
            ) => Self::fail_before_effect(access),
            _ => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
        }
    }

    fn advance_commit(
        mut self: Box<Self>,
        phase: CommitIoPhase,
        publication: ReclaimPublication,
        completion: StorageCompletion,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        match phase.complete(completion) {
            Ok(DurabilityStep::Submit(request, phase)) => {
                self.state = ReclaimState::CommitIo { phase, publication };
                self.submit(request)
            }
            Ok(DurabilityStep::Finished(durable)) => {
                let ticket = self.ticket;
                self.state = ReclaimState::Visibility {
                    durable,
                    publication,
                };
                OperationTransition::Wait {
                    condition: WaitCondition::Visibility { ticket },
                    suspended: self,
                }
            }
            Err(_error) => Self::fail_after_effect(access),
        }
    }

    fn advance_checkpoint(
        mut self: Box<Self>,
        phase: CheckpointIoPhase,
        slot: EpochPublicationSlot,
        epoch: ext4_core::EpochSequence,
        completion: StorageCompletion,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        match phase.complete(completion) {
            Ok(DurabilityStep::Submit(request, phase)) => {
                self.state = ReclaimState::CheckpointIo { phase, slot, epoch };
                self.submit(request)
            }
            Ok(DurabilityStep::Finished(durable)) => {
                self.state = ReclaimState::PublishCheckpoint {
                    durable,
                    slot,
                    epoch,
                };
                OperationTransition::Publish { publication: self }
            }
            Err(_error) => Self::fail_after_effect(access),
        }
    }
}

impl MountedVolumeOperation for RetainedReclaimOperation {
    fn advance_mounted(
        mut self: Box<Self>,
        event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let state = core::mem::replace(&mut self.state, ReclaimState::Terminal);
        match (state, event) {
            (ReclaimState::BeforeEffect { owner, phase }, event) => {
                self.advance_before_effect(owner, phase, event, access)
            }
            (
                ReclaimState::CommitIo { phase, publication },
                CompletionEvent::Dispatch(DispatchEvent::StorageCompleted(completion)),
            ) => self.advance_commit(phase, publication, completion, access),
            (
                ReclaimState::Visibility {
                    durable,
                    publication,
                },
                CompletionEvent::Dispatch(DispatchEvent::VisibilityGranted(visibility)),
            ) => {
                self.state = ReclaimState::PublishDurable {
                    durable,
                    publication,
                    visibility,
                };
                OperationTransition::Publish { publication: self }
            }
            (
                ReclaimState::AwaitingCheckpoint(pending),
                CompletionEvent::Dispatch(DispatchEvent::Admitted),
            ) => {
                let epoch = pending.epoch();
                self.state = ReclaimState::AwaitingCheckpoint(pending);
                OperationTransition::Wait {
                    condition: WaitCondition::Checkpoint { epoch },
                    suspended: self,
                }
            }
            (
                ReclaimState::AwaitingCheckpoint(pending),
                CompletionEvent::Dispatch(DispatchEvent::CheckpointGranted(lease)),
            ) => {
                let (operation, slot, epoch) = pending.into_parts();
                match access.start_checkpoint(operation, lease) {
                    Ok(sequence) => {
                        let (request, phase) = CheckpointIoPhase::home(sequence);
                        self.state = ReclaimState::CheckpointIo { phase, slot, epoch };
                        self.submit(request)
                    }
                    Err((_error, _checkpoint)) => Self::fail_after_effect(access),
                }
            }
            (
                ReclaimState::CheckpointIo { phase, slot, epoch },
                CompletionEvent::Dispatch(DispatchEvent::StorageCompleted(completion)),
            ) => self.advance_checkpoint(phase, slot, epoch, completion, access),
            (ReclaimState::Terminal, CompletionEvent::Dispatch(DispatchEvent::Admitted)) => {
                OperationTransition::Retired
            }
            (
                _,
                CompletionEvent::VolumeFailed(_)
                | CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
            ) => Self::fail_after_effect(access),
            _ => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
        }
    }

    fn record_mounted_storage_failure(
        &mut self,
        failure: StorageFailureClass,
        access: &mut MountedVolumeAccess<'_>,
    ) {
        if failure == StorageFailureClass::ReadUnreliable {
            access.record_read_unreliable();
        }
        // The matching storage result observes failure before dropping any operation authority.
    }
}

impl PreparedPublication for RetainedReclaimOperation {
    fn authority(&self) -> PublicationAuthority {
        match self.state {
            ReclaimState::PublishDurable { .. } => PublicationAuthority::Mutation {
                ticket: self.ticket,
            },
            ReclaimState::PublishCheckpoint { epoch, .. } => {
                PublicationAuthority::Checkpoint { epoch }
            }
            _ => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
        }
    }

    fn publish(mut self: Box<Self>, access: &mut MountedVolumeAccess<'_>) -> PublicationOutcome {
        let state = core::mem::replace(&mut self.state, ReclaimState::Terminal);
        match state {
            ReclaimState::PublishDurable {
                durable,
                publication,
                visibility,
            } => {
                let ReclaimPublication {
                    slots,
                    mut streams,
                    next,
                } = publication;
                let (durable_slot, checkpoint_slot) = slots.into_parts();
                let Ok(outcome) = access.publish_durable(
                    durable,
                    visibility,
                    durable_slot,
                    checkpoint_slot,
                    &mut streams,
                    // The commit that removed the last link already published its names.
                    crate::namespace::NameChange::Links(&[]),
                ) else {
                    return PublicationOutcome::Rejected(Self::fail_after_effect(access));
                };
                let (checkpoint, projection) = outcome.into_parts();
                if let StreamProjectionOutcome::Incomplete(failure) = projection {
                    let (error, published_streams, unexamined_updates) = failure.into_parts();
                    access.record_publication_failure(
                        error.ntstatus(),
                        published_streams,
                        unexamined_updates,
                    );
                }
                if let Some(next) = next {
                    access.resume_retained_reclaim(next);
                }
                self.state = ReclaimState::AwaitingCheckpoint(checkpoint);
            }
            ReclaimState::PublishCheckpoint { durable, slot, .. } => {
                if access.publish_checkpoint(durable, slot).is_err() {
                    return PublicationOutcome::Rejected(Self::fail_after_effect(access));
                }
            }
            _ => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
        }
        PublicationOutcome::Published {
            operation: self,
            completion: None,
        }
    }
}
