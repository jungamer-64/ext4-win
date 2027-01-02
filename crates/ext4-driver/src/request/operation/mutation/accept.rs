//! Entry of a resolved mutation into the running transaction, and the acknowledgments that wait
//! for its home blocks.

use super::*;

/// Continuation after a mutation could not join the running transaction. A plan that another
/// publication superseded is resolved again; every other reason ends the request.
pub(super) fn rejection(error: DriverError) -> CreateAbortContinuation {
    match error {
        DriverError::Core(Error::ClusterReferenceConflict) => CreateAbortContinuation::Restart,
        error => CreateAbortContinuation::Complete(error),
    }
}

impl MutationRequestOperation {
    /// Backs out every native claim of a mutation that was not accepted.
    pub(super) fn reject_mutation(
        self: Box<Self>,
        context: AcceptanceContext,
        error: DriverError,
    ) -> OperationTransition {
        let AcceptanceContext {
            owned, publication, ..
        } = context;
        self.abort_create(owned, Some(publication), rejection(error))
    }

    /// Also returns the write permission of a mutation whose data writes have all returned.
    pub(super) fn reject_written(
        self: Box<Self>,
        context: AcceptanceContext,
        lease: DataWriteLease,
        error: DriverError,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        access.abandon_writes(lease);
        self.reject_mutation(context, error)
    }

    /// Submits the next ordered data write, or asks the reactor to publish the mutation.
    fn write_data(
        mut self: Box<Self>,
        context: AcceptanceContext,
        sequence: StorageRequestSequence<WrittenMutation>,
        lease: DataWriteLease,
    ) -> OperationTransition {
        match sequence.advance() {
            StorageRequestSequenceStep::Submit { request, suspended } => {
                self.state = MutationOperationState::WritingData {
                    context,
                    pending: suspended.into(),
                    lease,
                };
                OperationTransition::SubmitLower {
                    devices: self.devices,
                    request,
                    suspended: self,
                }
            }
            StorageRequestSequenceStep::Finished(written) => {
                self.state = MutationOperationState::Accepting {
                    context,
                    written,
                    lease,
                };
                OperationTransition::Publish { publication: self }
            }
        }
    }

    /// Integrates one returned data write. No transfer of the group is still outstanding.
    pub(super) fn advance_data(
        self: Box<Self>,
        context: AcceptanceContext,
        pending: PendingWrites<WrittenMutation>,
        lease: DataWriteLease,
        event: DispatchEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let error = match event {
            DispatchEvent::StorageCompleted(completion) => match pending.complete(completion) {
                Ok(sequence) => return self.write_data(context, sequence, lease),
                Err(error) => error,
            },
            DispatchEvent::CancelRequested => Error::OperationCancelled,
            _ => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
        };
        self.reject_written(context, lease, error.into(), access)
    }

    /// Waits once for a checkpoint if clusters freed by earlier changes would then satisfy a
    /// request that ran out of space. Every other failure completes the request.
    pub(super) fn complete_resolution_error(
        mut self: Box<Self>,
        owned: OwnedIrp,
        error: DriverError,
        access: &MountedVolumeAccess<'_>,
    ) -> MutationStep {
        if error != DriverError::Core(Error::NoSpace)
            || self.awaited_releases
            || !access.has_pending_releases()
        {
            return MutationStep::Transition(self.complete_error(owned, error));
        }
        self.awaited_releases = true;
        self.state = MutationOperationState::AwaitingReleases { owned };
        MutationStep::Transition(OperationTransition::Wait {
            condition: WaitCondition::Barrier(Barrier::Journal(JournalGoal::Checkpointed(
                access.current_epoch_sequence(),
            ))),
            suspended: self,
        })
    }

    /// Completes a request whose accepted mutation can no longer reach its home blocks.
    /// A paging setup does not count that mutation as initialized progress.
    pub(super) fn fail_acknowledgment(
        mut self: Box<Self>,
        acknowledgment: DurabilityAcknowledgment,
        error: DriverError,
    ) -> OperationTransition {
        match acknowledgment {
            DurabilityAcknowledgment::Terminal {
                owned, completion, ..
            } => OperationTransition::Complete(self.prepare_committed_acknowledgment(
                owned,
                completion,
                Some(error),
            )),
            DurabilityAcknowledgment::Paging { owned, .. } => {
                self.checkpoint_uncertain = true;
                self.complete_error(owned, error)
            }
        }
    }

    /// Resumes a request after the home blocks of its accepted mutation became durable.
    pub(super) fn advance_acknowledgment(
        self: Box<Self>,
        acknowledgment: DurabilityAcknowledgment,
        access: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        match acknowledgment {
            DurabilityAcknowledgment::Terminal {
                owned,
                completion,
                publication_failure,
            } => MutationStep::Transition(OperationTransition::Complete(
                self.prepare_committed_acknowledgment(owned, completion, publication_failure),
            )),
            DurabilityAcknowledgment::Paging {
                owned,
                storage,
                publication_failure,
            } => self.continue_paging(owned, storage, publication_failure, access),
        }
    }

    /// Admits another mutation of a request whose previous one is already published.
    /// # Errors
    /// Returns a revoked or exhausted mutation admission, and keeps the previous one.
    pub(super) fn readmit(&mut self, access: &mut MountedVolumeAccess<'_>) -> DriverResult<()> {
        let (ticket, activity) = access.admit_mutation()?;
        self.ticket = ticket;
        self._activity = activity;
        // The new mutation may have to wait for freed clusters again.
        self.awaited_releases = false;
        Ok(())
    }

    /// Starts the next bounded paging step only after the preceding one reached its home blocks.
    fn continue_paging(
        mut self: Box<Self>,
        mut owned: OwnedIrp,
        storage: Option<ext4_core::ContiguousFileStorage>,
        failure: Option<DriverError>,
        access: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        if let Some(storage) = storage {
            let complete = match self.paging.as_mut() {
                Some(paging) => paging.checkpointed(storage),
                None => Err(DriverError::InternalInvariantViolation),
            };
            if let Some(error) = failure {
                return MutationStep::Transition(self.complete_error(owned, error));
            }
            match complete {
                Err(error) => {
                    return MutationStep::Transition(self.complete_error(owned, error));
                }
                Ok(true) => {
                    let Some(paging) = self.paging.take() else {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    };
                    if let Err(error) = paging.activate(storage, self.devices) {
                        return MutationStep::Transition(self.complete_error(owned, error));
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
                    return MutationStep::Transition(OperationTransition::Complete(
                        self.prepare_success(owned, completion),
                    ));
                }
                Ok(false) => {}
            }
        } else if let Some(error) = failure {
            return MutationStep::Transition(self.complete_error(owned, error));
        }
        if let Err(error) = self.readmit(access) {
            return MutationStep::Transition(self.complete_error(owned, error));
        }
        let epoch = match access.acquire_epoch() {
            Ok(epoch) => epoch,
            Err(error) => return MutationStep::Transition(self.complete_error(owned, error)),
        };
        let resolve = MutationResolveOperation::new(access.mounted_profile());
        self.prepare_resolution(
            owned,
            ResolutionAttempt {
                epoch,
                resolve,
                size_changes: None,
                deletion: None,
            },
            access,
        )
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
            obligations,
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
            access.attribute_source(),
        ) {
            Ok(stream_metadata) => stream_metadata,
            Err(error) => {
                return MutationStep::Transition(self.complete_error(owned, error));
            }
        };
        reserved.discard_node_metadata_updates();
        let retained_origin = reserved.retained_origin();
        if let Some(cleanup) = self.cleanup_deletion.as_ref() {
            if (!cleanup.retains_stream() && retained_origin.is_some())
                || (cleanup.retains_stream() && deletion.is_some())
            {
                return MutationStep::Transition(
                    self.complete_error(owned, DriverError::InternalInvariantViolation),
                );
            }
            if let Err(error) = cleanup.require_retained_profile(access) {
                return MutationStep::Transition(self.complete_error(owned, error));
            }
        }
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
            && retained_origin.is_none()
            && let Some(cleanup) = self.cleanup_deletion.as_ref()
            && !cleanup.retains_stream()
        {
            let stream = match access.prepare_stream_deletion(
                cleanup.file_control_block(),
                cleanup.node(),
                crate::kernel::section::DeletionCheck::Full,
            ) {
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
        let intent = match &publication.effect {
            PendingDriverEffect::WriteGrowth(growth) => {
                crate::state::StreamSizeIntent::CachedGrowth {
                    node: growth.node,
                    appends: growth.appends,
                }
            }
            _ if let Some(node) = publication.stopped_appends => {
                crate::state::StreamSizeIntent::Settled(node)
            }
            _ if self.paging.is_none() => self
                .pending_existing_create
                .as_ref()
                .and_then(|pending| pending.reset_target())
                .map_or(crate::state::StreamSizeIntent::Projected, |(node, _)| {
                    crate::state::StreamSizeIntent::Reset(node)
                }),
            _ => crate::state::StreamSizeIntent::Projected,
        };
        let streams = match access.prepare_stream_publication(
            stream_metadata,
            size_changes,
            deletion,
            intent,
            retained_origin,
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
        let publication = match publication.prepare(access, obligations) {
            Ok(publication) => publication,
            Err(error) => return MutationStep::Transition(self.complete_error(owned, error)),
        };
        let slot = match access.reserve_epoch_publication() {
            Ok(slot) => slot,
            Err(error) => return MutationStep::Transition(self.complete_error(owned, error)),
        };
        self.state = MutationOperationState::Reserved {
            context: AcceptanceContext {
                owned,
                publication,
                slot,
                streams,
            },
            reserved,
        };
        MutationStep::PrepareWrites { operation: self }
    }

    /// Prepares the ordered data writes of a mutation that holds its intent and native gates.
    /// Preparation scratch is released before the executor dispatches the next phase.
    #[inline(never)]
    pub(super) fn prepare_writes(
        mut self: Box<Self>,
        access: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        let MutationOperationState::Reserved {
            mut context,
            reserved,
        } = core::mem::replace(&mut self.state, MutationOperationState::Terminal)
        else {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        };
        if let Some(cleanup) = self.cleanup_deletion.as_ref()
            && let Err(error) = cleanup.require_retained_profile(access)
        {
            return MutationStep::Transition(self.reject_mutation(context, error));
        }
        if let Err(error) = Self::reserve_new_oplock(&mut context, access) {
            return MutationStep::Transition(self.reject_mutation(context, error));
        }
        match access.prepare_mutation_writes(reserved, &context.streams) {
            Ok(WriteAdmission::Prepared { sequence, lease }) => {
                MutationStep::Transition(self.write_data(context, sequence, lease))
            }
            Ok(WriteAdmission::AwaitCheckpoint(reserved)) => {
                self.state = MutationOperationState::Reserved { context, reserved };
                MutationStep::Transition(OperationTransition::Wait {
                    condition: WaitCondition::Barrier(Barrier::Journal(JournalGoal::Checkpointed(
                        access.current_epoch_sequence(),
                    ))),
                    suspended: self,
                })
            }
            Err(error) => MutationStep::Transition(self.reject_mutation(context, error)),
        }
    }

    /// Establishes the atomic oplock that a staged create asked for. A reservation from an
    /// earlier attempt of the same create stays in place.
    /// # Errors
    /// Returns a refused grant, or a stream lease or native reservation failure.
    fn reserve_new_oplock(
        context: &mut AcceptanceContext,
        access: &MountedVolumeAccess<'_>,
    ) -> DriverResult<()> {
        let Some((fcb, open_count)) = context.publication.oplock_reservation_target() else {
            return Ok(());
        };
        if !access.oplock_grant_available(fcb) {
            return Err(DriverError::OplockNotGranted);
        }
        let stream = access.acquire_claimed_oplock_stream_lease(fcb)?;
        let reservation = AtomicOplockReservation::acquire(stream, open_count, &context.owned)?;
        context.publication.accept_oplock_reservation(reservation);
        Ok(())
    }
}
