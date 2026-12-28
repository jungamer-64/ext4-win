//! Quiescent Windows streams are reclaimed by the mounted actor, not by an IRP or a destructor.

use super::*;
use crate::kernel::fatal::KernelWideInconsistency;
use crate::state::{
    PreparedStreamPublication, StreamMetadataUpdates, StreamPublicationPreparation,
};
use ext4_core::{Ext4Timestamp, MutationResolution, RetainedNodeReclaim};

/// What the running transaction publishes together with one reclaim step.
#[derive(Debug)]
struct ReclaimPublication {
    slot: EpochPublicationSlot,
    streams: PreparedStreamPublication,
    /// Remaining work on the same inode.
    next: Option<RetainedNodeReclaim>,
}

/// Every state before acceptance can still fail without an effect on storage.
#[derive(Debug)]
enum ReclaimState {
    Fresh {
        owner: RetainedNodeReclaim,
    },
    Resolving {
        owner: RetainedNodeReclaim,
        epoch: EpochLease,
        resolve: MutationResolveOperation,
    },
    Intent {
        owner: RetainedNodeReclaim,
        resolved: ResolvedMutation,
        next: Option<RetainedNodeReclaim>,
    },
    /// The running transaction may first have to be sealed to make room.
    Accepting {
        written: WrittenMutation,
        lease: DataWriteLease,
        publication: ReclaimPublication,
    },
    Terminal,
}

#[derive(Debug)]
struct RetainedReclaimOperation {
    ticket: u64,
    /// Held until acceptance. The journal then keeps close from finishing first.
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
            state: ReclaimState::Fresh { owner },
        })
    })?;
    Ok(operation)
}

impl RetainedReclaimOperation {
    /// No caller awaits this reply. The mounted reliability state owns failure and the original
    /// durable orphan stays the authority for a fresh mount. No path- or inode-ID retry is done.
    fn fail(access: &mut MountedVolumeAccess<'_>) -> OperationTransition {
        access.record_abandoned_reclaim();
        OperationTransition::Retired
    }

    /// Repeated healthy epoch churn only delays exact reclamation; it cannot fault the volume.
    /// The actor returns any unused grants and yields before rebuilding the next transcript.
    fn retry(mut self: Box<Self>, owner: RetainedNodeReclaim) -> OperationTransition {
        self.state = ReclaimState::Fresh { owner };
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
            return Self::fail(access);
        };
        if !access.is_current_epoch(&epoch) {
            // Completed reads that still describe the current epoch stay in the resolver.
            let Ok(current) = access.acquire_epoch() else {
                return Self::fail(access);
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
                self.state = ReclaimState::Resolving {
                    owner,
                    epoch,
                    resolve: suspended,
                };
                self.submit(request)
            }
            Ok(MutationResolveTransition::Complete(Ok(MutationResolution::Changed(resolved)))) => {
                let intent = match Self::intent_request(self.ticket, &resolved) {
                    Ok(intent) => intent,
                    Err(_error) => return Self::fail(access),
                };
                self.state = ReclaimState::Intent {
                    owner,
                    resolved,
                    next,
                };
                OperationTransition::RequestIntent {
                    request: intent,
                    suspended: self,
                }
            }
            _ => Self::fail(access),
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

    /// Builds the ordinary retired-stream projection before acceptance.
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
        let StreamPublicationPreparation::Ready(streams) = access.prepare_stream_publication(
            metadata,
            None,
            None,
            crate::state::StreamSizeIntent::Projected,
            None,
            || Ok(None),
        )?
        else {
            // A quiescent detached stream cannot require a new native size-change worker.
            return Err(DriverError::InternalInvariantViolation);
        };
        Ok(ReclaimPublication {
            next,
            slot: access.reserve_epoch_publication()?,
            streams,
        })
    }

    /// Prepares acceptance while the intent keeps the resolved plan current.
    #[inline(never)]
    fn reserve(
        mut self: Box<Self>,
        owner: RetainedNodeReclaim,
        resolved: ResolvedMutation,
        next: Option<RetainedNodeReclaim>,
        intent: ext4_core::MutationLease,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let mut reserved = match access.reserve_mutation(resolved, intent) {
            Ok(reserved) => reserved,
            Err(Error::ClusterReferenceConflict) => return self.retry(owner),
            Err(_error) => return Self::fail(access),
        };
        let Ok(publication) = Self::prepare_publication(access, &mut reserved, next) else {
            return Self::fail(access);
        };
        // Reclaim changes metadata only, so no data write can precede or delay acceptance.
        let Ok(WriteAdmission::Prepared { sequence, lease }) =
            access.prepare_mutation_writes(reserved, &publication.streams)
        else {
            return Self::fail(access);
        };
        let StorageRequestSequenceStep::Finished(written) = sequence.advance() else {
            access.abandon_writes(lease);
            return Self::fail(access);
        };
        self.state = ReclaimState::Accepting {
            written,
            lease,
            publication,
        };
        OperationTransition::Publish { publication: self }
    }
}

impl MountedVolumeOperation for RetainedReclaimOperation {
    fn advance_mounted(
        mut self: Box<Self>,
        event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let state = core::mem::replace(&mut self.state, ReclaimState::Terminal);
        let failed = matches!(
            event,
            CompletionEvent::VolumeFailed(_)
                | CompletionEvent::Dispatch(DispatchEvent::CancelRequested)
        ) || !access.retained_reclaim_may_prepare();
        if failed {
            if let ReclaimState::Accepting { lease, .. } = state {
                access.abandon_writes(lease);
            }
            return Self::fail(access);
        }
        match (state, event) {
            (ReclaimState::Fresh { owner }, CompletionEvent::Dispatch(DispatchEvent::Admitted)) => {
                let Ok(epoch) = access.acquire_epoch() else {
                    return Self::fail(access);
                };
                let resolve = MutationResolveOperation::new(access.mounted_profile());
                self.resolve(owner, epoch, resolve, DispatchEvent::Admitted, access)
            }
            (
                ReclaimState::Resolving {
                    owner,
                    epoch,
                    resolve,
                },
                CompletionEvent::Dispatch(event @ DispatchEvent::StorageCompleted(_)),
            ) => self.resolve(owner, epoch, resolve, event, access),
            (
                ReclaimState::Intent {
                    owner,
                    resolved,
                    next,
                },
                CompletionEvent::Dispatch(DispatchEvent::IntentGranted(intent)),
            ) => self.reserve(owner, resolved, next, intent, access),
            (state @ ReclaimState::Accepting { .. }, CompletionEvent::BarrierReleased(permit)) => {
                if !matches!(
                    permit.into_barrier(),
                    Barrier::Journal(JournalGoal::Sealed(_))
                ) {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                }
                self.state = state;
                OperationTransition::Publish { publication: self }
            }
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
    fn ticket(&self) -> u64 {
        self.ticket
    }

    fn publish(mut self: Box<Self>, access: &mut MountedVolumeAccess<'_>) -> PublicationOutcome {
        let ReclaimState::Accepting {
            written,
            lease,
            publication,
        } = core::mem::replace(&mut self.state, ReclaimState::Terminal)
        else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        let ReclaimPublication {
            slot,
            mut streams,
            next,
        } = publication;
        let accepted = access.accept_mutation(
            written,
            lease,
            slot,
            &mut streams,
            // The mutation that removed the last link already published its names.
            crate::namespace::NameChange::Links(&[]),
        );
        match accepted {
            Ok(MutationAcceptance::Accepted(projection)) => {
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
                PublicationOutcome::Published(OperationTransition::Retired)
            }
            Ok(MutationAcceptance::Full {
                mutation,
                lease,
                slot,
            }) => {
                self.state = ReclaimState::Accepting {
                    written: mutation,
                    lease,
                    publication: ReclaimPublication {
                        slot,
                        streams,
                        next,
                    },
                };
                PublicationOutcome::Rejected(OperationTransition::Wait {
                    condition: WaitCondition::Barrier(Barrier::Journal(JournalGoal::Sealed(
                        access.current_epoch_sequence(),
                    ))),
                    suspended: self,
                })
            }
            Err(_error) => PublicationOutcome::Rejected(Self::fail(access)),
        }
    }
}
