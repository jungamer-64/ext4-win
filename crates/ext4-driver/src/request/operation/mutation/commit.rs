//! Ordered data, journal and home-checkpoint I/O for the active mutation.

use super::*;

impl MutationRequestOperation {
    /// Starts checkpoint I/O only after the durable commit receives its checkpoint grant.
    pub(super) fn await_checkpoint(
        mut self: Box<Self>,
        pending: PendingCheckpoint,
        event: DispatchEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        match event {
            DispatchEvent::Admitted => MutationStep::Transition(OperationTransition::Wait {
                condition: WaitCondition::Checkpoint {
                    epoch: pending.epoch(),
                },
                suspended: {
                    self.state = MutationOperationState::AwaitingCheckpoint(pending);
                    self
                },
            }),
            DispatchEvent::CheckpointGranted(checkpoint) => {
                let (operation, publication, epoch) = pending.into_parts();
                let sequence = match access.start_checkpoint(operation, checkpoint) {
                    Ok(sequence) => sequence,
                    Err((Error::MmpOwnershipLost, _checkpoint)) => {
                        return MutationStep::Transition(self.fail_checkpoint(publication,
                            StorageFailureClass::DurabilityUnknown { completed: 0 }, access));
                    }
                    Err(_) => crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
                };
                MutationStep::Transition(self.drive_checkpoint_home(sequence, publication, epoch))
            }
            DispatchEvent::TimerElapsed
            | DispatchEvent::StorageCompleted(_)
            | DispatchEvent::DeviceWriteAccessCompleted(_)
            | DispatchEvent::DeviceLengthCompleted(_)
            | DispatchEvent::CancelRequested
            | DispatchEvent::IntentGranted(_)
            | DispatchEvent::CommitGranted(_)
            | DispatchEvent::VisibilityGranted(_) => {
                let (_, publication, _) = pending.into_parts();
                MutationStep::Transition(self.fail_checkpoint(
                    publication,
                    StorageFailureClass::DurabilityUnknown { completed: 0 },
                    access,
                ))
            }
        }
    }

    /// Submits one commit-phase request after storing its exact expected completion identity.
    fn submit_commit_request(
        mut self: Box<Self>,
        context: CommitContext,
        phase: CommitIoPhase,
        request: StorageRequest,
    ) -> OperationTransition {
        self.state = MutationOperationState::CommitIo { context, phase };
        OperationTransition::SubmitLower {
            devices: self.devices,
            request,
            suspended: self,
        }
    }

    /// Emits the next ordered-data request or its required filesystem flush.
    fn drive_ordered(
        self: Box<Self>,
        context: CommitContext,
        sequence: StorageRequestSequence<OrderedDataDurability>,
    ) -> OperationTransition {
        match sequence.advance() {
            StorageRequestSequenceStep::Submit { request, suspended } => self
                .submit_commit_request(
                    context,
                    CommitIoPhase::OrderedWrite { pending: suspended },
                    request,
                ),
            StorageRequestSequenceStep::Finished(next) => {
                let (request, pending) = next.submit();
                self.submit_commit_request(
                    context,
                    CommitIoPhase::OrderedFlush { pending },
                    request,
                )
            }
        }
    }

    /// Emits the next journal payload write or its pre-commit durability flush.
    fn drive_journal(
        self: Box<Self>,
        context: CommitContext,
        sequence: StorageRequestSequence<JournalPayloadDurability>,
    ) -> OperationTransition {
        match sequence.advance() {
            StorageRequestSequenceStep::Submit { request, suspended } => self
                .submit_commit_request(
                    context,
                    CommitIoPhase::JournalWrite { pending: suspended },
                    request,
                ),
            StorageRequestSequenceStep::Finished(next) => {
                let (request, pending) = next.submit();
                self.submit_commit_request(
                    context,
                    CommitIoPhase::JournalFlush { pending },
                    request,
                )
            }
        }
    }

    /// Submits the single commit record after journal payload durability.
    fn submit_commit_record(
        self: Box<Self>,
        context: CommitContext,
        payload: CommitRecordPhase,
    ) -> OperationTransition {
        let (request, pending) = payload.submit();
        self.submit_commit_request(context, CommitIoPhase::CommitWrite { pending }, request)
    }

    /// Submits the flush that makes the commit record durable.
    fn submit_commit_flush(
        self: Box<Self>,
        context: CommitContext,
        next: CommitDurability,
    ) -> OperationTransition {
        let (request, pending) = next.submit();
        self.submit_commit_request(context, CommitIoPhase::CommitFlush { pending }, request)
    }

    /// Converts a commit-path lower failure into a recovery-required terminal result.
    pub(super) fn fail_commit_path(
        self: Box<Self>,
        context: CommitContext,
        error: DriverError,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        if self.write_effect_observed {
            access.record_durability_unknown();
        } else {
            // The started core plan has consumed its acquisition. A terminal transfer cannot
            // recreate that authority, so queued mutation/durability waits must observe failure.
            access.record_durable_abort();
        }
        let CommitContext {
            owned, publication, ..
        } = context;
        self.abort_create(
            owned,
            Some(publication),
            CreateAbortContinuation::Complete(error),
        )
    }

    /// Records one successfully completed pre-visibility write.
    fn observed_write(mut self: Box<Self>) -> Box<Self> {
        self.write_effect_observed = true;
        if let Some(deletion) = self.cleanup_deletion.as_mut() {
            deletion.preserve_pending_after_uncertain_effect();
        }
        self
    }

    /// Integrates one matching commit-phase completion and advances only that phase.
    pub(super) fn advance_commit_io(
        self: Box<Self>,
        context: CommitContext,
        phase: CommitIoPhase,
        event: DispatchEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let DispatchEvent::StorageCompleted(completion) = event else {
            return self.fail_commit_path(context, Error::DeviceIo.into(), access);
        };
        match phase {
            CommitIoPhase::OrderedWrite { pending } => match pending.complete(completion) {
                Ok(remaining) => self.observed_write().drive_ordered(context, remaining),
                Err(error) => self.fail_commit_path(context, error.into(), access),
            },
            CommitIoPhase::OrderedFlush { pending } => match pending.complete(completion) {
                Ok(next) => self.drive_journal(context, next),
                Err(error) => self.fail_commit_path(context, error.into(), access),
            },
            CommitIoPhase::JournalWrite { pending } => match pending.complete(completion) {
                Ok(remaining) => self.observed_write().drive_journal(context, remaining),
                Err(error) => self.fail_commit_path(context, error.into(), access),
            },
            CommitIoPhase::JournalFlush { pending } => match pending.complete(completion) {
                Ok(next) => self.submit_commit_record(context, next),
                Err(error) => self.fail_commit_path(context, error.into(), access),
            },
            CommitIoPhase::CommitWrite { pending } => match pending.complete(completion) {
                Ok(next) => self.observed_write().submit_commit_flush(context, next),
                Err(error) => self.fail_commit_path(context, error.into(), access),
            },
            CommitIoPhase::CommitFlush { pending } => match pending.complete(completion) {
                Ok(durable) => {
                    let ticket = self.ticket;
                    let mut this = self;
                    this.state = MutationOperationState::AwaitingVisibility { context, durable };
                    OperationTransition::Wait {
                        condition: WaitCondition::Visibility { ticket },
                        suspended: this,
                    }
                }
                Err(error) => self.fail_commit_path(context, error.into(), access),
            },
        }
    }

    /// Submits one checkpoint request after storing its expected identity.
    fn submit_checkpoint_request(
        mut self: Box<Self>,
        phase: CheckpointIoPhase,
        publication: EpochPublicationSlot,
        epoch: ext4_core::EpochSequence,
        request: StorageRequest,
    ) -> OperationTransition {
        self.state = MutationOperationState::CheckpointIo {
            phase,
            publication,
            epoch,
        };
        OperationTransition::SubmitLower {
            devices: self.devices,
            request,
            suspended: self,
        }
    }

    /// Emits the next home-block write or its filesystem durability flush.
    pub(super) fn drive_checkpoint_home(
        self: Box<Self>,
        sequence: StorageRequestSequence<HomeBlockDurability>,
        publication: EpochPublicationSlot,
        epoch: ext4_core::EpochSequence,
    ) -> OperationTransition {
        match sequence.advance() {
            StorageRequestSequenceStep::Submit { request, suspended } => self
                .submit_checkpoint_request(
                    CheckpointIoPhase::HomeWrite { pending: suspended },
                    publication,
                    epoch,
                    request,
                ),
            StorageRequestSequenceStep::Finished(next) => {
                let (request, pending) = next.submit();
                self.submit_checkpoint_request(
                    CheckpointIoPhase::HomeFlush { pending },
                    publication,
                    epoch,
                    request,
                )
            }
        }
    }

    /// Submits the clean journal-superblock write after home-block durability.
    fn submit_clean_record(
        self: Box<Self>,
        next: CleanJournalRecordPhase,
        publication: EpochPublicationSlot,
        epoch: ext4_core::EpochSequence,
    ) -> OperationTransition {
        let (request, pending) = next.submit();
        self.submit_checkpoint_request(
            CheckpointIoPhase::CleanWrite { pending },
            publication,
            epoch,
            request,
        )
    }

    /// Submits the flush that establishes a clean journal state.
    fn submit_clean_flush(
        self: Box<Self>,
        next: CleanJournalDurability,
        publication: EpochPublicationSlot,
        epoch: ext4_core::EpochSequence,
    ) -> OperationTransition {
        let (request, pending) = next.submit();
        self.submit_checkpoint_request(
            CheckpointIoPhase::CleanFlush { pending },
            publication,
            epoch,
            request,
        )
    }

    /// Ends a failed detached checkpoint while retaining the already published overlay.
    pub(super) fn fail_checkpoint(
        mut self: Box<Self>,
        publication: EpochPublicationSlot,
        failure: StorageFailureClass,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        drop(publication);
        match failure {
            StorageFailureClass::Terminal => access.record_durable_abort(),
            StorageFailureClass::ReadUnreliable => {
                access.record_read_unreliable();
            }
            StorageFailureClass::DurabilityUnknown { .. } => {
                access.record_durability_unknown();
            }
        }
        if let Some(acknowledgment) = self.checkpoint_acknowledgment.take() {
            return self.fail_acknowledgment(acknowledgment, Error::DeviceIo.into());
        }
        OperationTransition::Retired
    }

    /// A failed checkpoint never advances a paging setup's known durable prefix.
    pub(super) fn fail_acknowledgment(
        mut self: Box<Self>,
        acknowledgment: CheckpointAcknowledgment,
        error: DriverError,
    ) -> OperationTransition {
        match acknowledgment {
            CheckpointAcknowledgment::Terminal {
                owned, completion, ..
            } => OperationTransition::Complete(self.prepare_committed_acknowledgment(
                owned,
                completion,
                Some(error),
            )),
            CheckpointAcknowledgment::Paging { owned, .. } => {
                self.write_effect_observed = true;
                self.complete_error(owned, error)
            }
        }
    }

    /// Starts the next bounded transaction only after the preceding home checkpoint completes.
    pub(super) fn continue_paging_checkpoint(
        mut self: Box<Self>,
        mut owned: OwnedIrp,
        storage: Option<ext4_core::ContiguousFileStorage>,
        failure: Option<DriverError>,
        access: &mut MountedVolumeAccess<'_>,
    ) -> PublicationOutcome {
        // The matching physical checkpoint has succeeded. Any subsequent preparation failure
        // has a known outcome, even when a preceding stream projection failed.
        self.write_effect_observed = false;
        if let Some(storage) = storage {
            let complete = match self.paging.as_mut() {
                Some(paging) => paging.checkpointed(storage),
                None => Err(DriverError::InternalInvariantViolation),
            };
            if let Some(error) = failure {
                return PublicationOutcome::Rejected(self.complete_error(owned, error));
            }
            match complete {
                Err(error) => {
                    return PublicationOutcome::Rejected(self.complete_error(owned, error));
                }
                Ok(true) => {
                    let Some(paging) = self.paging.take() else {
                        return PublicationOutcome::Rejected(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    };
                    if let Err(error) = paging.activate(storage, self.devices) {
                        return PublicationOutcome::Rejected(self.complete_error(owned, error));
                    }
                    let completion = match self.paging_create.take() {
                        Some(effect) => effect.publish(owned.request(), access, |access| {
                            crate::request::create::publish_existing_mutation(
                                &mut self.pending_existing_create,
                                self.write_open.as_ref(),
                                access,
                            )
                        }),
                        None => TopLevelCompletion::Normal(IrpCompletion::EMPTY),
                    };
                    drop(self.write_open.take());
                    self.state = MutationOperationState::Terminal;
                    let completion = self.prepare_success(owned, completion);
                    return PublicationOutcome::Published {
                        operation: self,
                        completion: Some(completion),
                    };
                }
                Ok(false) => {}
            }
        } else if let Some(error) = failure {
            return PublicationOutcome::Rejected(self.complete_error(owned, error));
        }
        let (ticket, activity) = match access.admit_mutation() {
            Ok(admission) => admission,
            Err(error) => return PublicationOutcome::Rejected(self.complete_error(owned, error)),
        };
        let epoch = match access.acquire_epoch() {
            Ok(epoch) => epoch,
            Err(error) => return PublicationOutcome::Rejected(self.complete_error(owned, error)),
        };
        self.ticket = ticket;
        self._activity = activity;
        self.write_effect_observed = false;
        self.completion_durability = ext4_core::MutationCompletionDurability::JournalCommit;
        self.state = MutationOperationState::Resolving {
            owned,
            epoch,
            resolve: MutationResolveOperation::new(access.mounted_profile()),
            size_changes: None,
            deletion: None,
        };
        PublicationOutcome::Published {
            operation: self,
            completion: None,
        }
    }

    /// Integrates one matching detached-checkpoint completion.
    pub(super) fn advance_checkpoint_io(
        self: Box<Self>,
        phase: CheckpointIoPhase,
        publication: EpochPublicationSlot,
        epoch: ext4_core::EpochSequence,
        event: DispatchEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let DispatchEvent::StorageCompleted(completion) = event else {
            return self.fail_checkpoint(
                publication,
                StorageFailureClass::DurabilityUnknown { completed: 0 },
                access,
            );
        };
        match phase {
            CheckpointIoPhase::HomeWrite { pending } => match pending.complete(completion) {
                Ok(remaining) => self.drive_checkpoint_home(remaining, publication, epoch),
                Err(_) => self.fail_checkpoint(publication, StorageFailureClass::Terminal, access),
            },
            CheckpointIoPhase::HomeFlush { pending } => match pending.complete(completion) {
                Ok(next) => self.submit_clean_record(next, publication, epoch),
                Err(_) => self.fail_checkpoint(publication, StorageFailureClass::Terminal, access),
            },
            CheckpointIoPhase::CleanWrite { pending } => match pending.complete(completion) {
                Ok(next) => self.submit_clean_flush(next, publication, epoch),
                Err(_) => self.fail_checkpoint(
                    publication,
                    StorageFailureClass::DurabilityUnknown { completed: 0 },
                    access,
                ),
            },
            CheckpointIoPhase::CleanFlush { pending } => match pending.complete(completion) {
                Ok(next) => {
                    let mut this = self;
                    this.state = MutationOperationState::PublishingCheckpoint {
                        durability: next,
                        publication,
                        epoch,
                    };
                    OperationTransition::Publish { publication: this }
                }
                Err(_) => self.fail_checkpoint(
                    publication,
                    StorageFailureClass::DurabilityUnknown { completed: 0 },
                    access,
                ),
            },
        }
    }

    /// Revalidates an intent grant and prepares native gates and epoch publication storage.
    /// Preparation scratch is released before the executor dispatches the next phase.
    #[inline(never)]
    pub(super) fn reserve_mutation(
        mut self: Box<Self>,
        event: DispatchEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        let MutationOperationState::AwaitingIntent {
            mut owned,
            resolved,
            publication,
            size_changes,
            deletion,
        } = core::mem::replace(&mut self.state, MutationOperationState::Terminal)
        else {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        };
        let intent = match event {
            DispatchEvent::IntentGranted(intent) => intent,
            DispatchEvent::CancelRequested => {
                return MutationStep::Transition(
                    self.complete_error(owned, DriverError::from(Error::OperationCancelled)),
                );
            }
            _ => {
                return MutationStep::Transition(
                    self.complete_error(owned, DriverError::InvalidDeviceRequest),
                );
            }
        };
        let reserved = access.reserve_mutation(resolved, intent);
        let mut reserved = match reserved {
            Ok(reserved) => reserved,
            Err(Error::ClusterReferenceConflict) => {
                drop(publication);
                return self.restart_resolution(owned, size_changes, deletion, access);
            }
            Err(error) => {
                drop(publication);
                return MutationStep::Transition(
                    self.complete_error(owned, DriverError::from(error)),
                );
            }
        };
        let stream_metadata = match crate::state::StreamMetadataUpdates::try_new(
            reserved.node_metadata_updates(),
            access.volume_geometry().cluster_size(),
        ) {
            Ok(stream_metadata) => stream_metadata,
            Err(error) => {
                return MutationStep::Transition(self.complete_error(owned, error));
            }
        };
        reserved.discard_node_metadata_updates();
        if let Some(prepared) = deletion.as_ref()
            && !self.cleanup_deletion.as_ref().is_some_and(|cleanup| {
                prepared.authorizes(cleanup.file_control_block(), cleanup.node())
            })
        {
            return MutationStep::Transition(
                self.complete_error(owned, DriverError::InternalInvariantViolation),
            );
        }
        if deletion.is_none()
            && let Some(cleanup) = self.cleanup_deletion.as_ref()
        {
            let stream = match access
                .prepare_stream_deletion(cleanup.file_control_block(), cleanup.node())
            {
                Ok(stream) => stream,
                Err(error) => {
                    return MutationStep::Transition(self.complete_error(owned, error));
                }
            };
            if let Some(stream) = stream {
                drop(stream_metadata);
                drop(publication);
                drop(reserved);
                self.state = MutationOperationState::PreparingDeletion {
                    owned,
                    size_changes,
                };
                return MutationStep::Transition(OperationTransition::SubmitPassiveWork {
                    work: crate::irp::PassiveWork::prepare_deletion(stream, self.purge_policy),
                    suspended: self,
                });
            }
        }
        let reset_node = if self.paging.is_none() {
            self.pending_existing_create
                .as_ref()
                .and_then(|pending| pending.reset_target().map(|(node, _)| node))
        } else {
            None
        };
        let streams = match access.prepare_stream_publication(
            stream_metadata,
            size_changes,
            deletion,
            reset_node,
            reserved.retained_origin(),
            || requester_size_exclusion(&mut owned),
        ) {
            Ok(crate::state::StreamPublicationPreparation::Ready(streams)) => streams,
            Ok(crate::state::StreamPublicationPreparation::SizeChange {
                stream,
                plan,
                deletion,
            }) => {
                drop(publication);
                drop(reserved);
                self.state = MutationOperationState::PreparingSizeChange {
                    owned,
                    plan,
                    deletion,
                };
                return MutationStep::Transition(OperationTransition::SubmitPassiveWork {
                    work: crate::irp::PassiveWork::prepare_size_change(stream, self.purge_policy),
                    suspended: self,
                });
            }
            Err(error) => return MutationStep::Transition(self.complete_error(owned, error)),
        };
        let publication = match publication.prepare(access) {
            Ok(publication) => publication,
            Err(error) => return MutationStep::Transition(self.complete_error(owned, error)),
        };
        let slots = {
            let reservations = access.reserve_epoch_publication();
            match reservations {
                Ok(slots) => slots,
                Err(error) => {
                    return MutationStep::Transition(self.complete_error(owned, error));
                }
            }
        };
        self.state = MutationOperationState::AwaitingCommit {
            owned,
            reserved,
            publication,
            slots,
            streams,
        };
        MutationStep::Transition(OperationTransition::RequestCommit {
            ticket: self.ticket,
            suspended: self,
        })
    }

    /// Consumes the commit grant and serializes every write before returning its first request.
    /// Preparation scratch is released before the executor dispatches the next phase.
    #[inline(never)]
    pub(super) fn prepare_commit(
        mut self: Box<Self>,
        event: DispatchEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        let MutationOperationState::AwaitingCommit {
            owned,
            reserved,
            publication,
            slots,
            streams,
        } = core::mem::replace(&mut self.state, MutationOperationState::Terminal)
        else {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        };
        let commit = match event {
            DispatchEvent::CommitGranted(commit) => commit,
            DispatchEvent::CancelRequested => {
                return MutationStep::Transition(
                    self.complete_error(owned, DriverError::from(Error::OperationCancelled)),
                );
            }
            _ => {
                return MutationStep::Transition(
                    self.complete_error(owned, DriverError::InvalidDeviceRequest),
                );
            }
        };
        let mut publication = publication;
        if let Some((fcb, open_count)) = publication.oplock_reservation_target() {
            if !access.oplock_grant_available(fcb) {
                return MutationStep::Transition(
                    self.complete_error(owned, DriverError::OplockNotGranted),
                );
            }
            let stream = match access.acquire_claimed_oplock_stream_lease(fcb) {
                Ok(stream) => stream,
                Err(error) => {
                    return MutationStep::Transition(self.complete_error(owned, error));
                }
            };
            let reservation = match AtomicOplockReservation::acquire(stream, open_count, &owned) {
                Ok(reservation) => reservation,
                Err(error) => {
                    return MutationStep::Transition(self.complete_error(owned, error));
                }
            };
            publication.accept_oplock_reservation(reservation);
        }
        let ready: Result<CommitReadyMutation, Error> =
            access.prepare_mutation_commit(reserved, commit, &streams);
        let ready = match ready {
            Ok(ready) => ready,
            Err(error) => {
                return MutationStep::Transition(
                    self.complete_error(owned, DriverError::from(error)),
                );
            }
        };
        let (durable_slot, checkpoint_slot) = slots.into_parts();
        let context = CommitContext {
            owned,
            publication,
            durable_slot,
            checkpoint_slot,
            streams,
        };
        MutationStep::Transition(self.drive_ordered(context, ready.start()))
    }
}
