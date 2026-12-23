//! Driver-side state publication at the durable filesystem epoch boundary.

use super::*;

/// Driver-visible values produced by one successful mutation resolve pass.
#[derive(Debug)]
pub(super) enum PendingDriverEffect {
    /// Final cleanup committed release of its unused allocation reservation.
    ReleaseAllocation,
    /// One initialized prefix awaits its matching home checkpoint before setup can continue.
    PagingStep(ext4_core::ContiguousFileStorage),
    /// Create must acquire its FCB/share claim before the first write.
    Create(Box<crate::request::create::PendingCreatePublication>),
    /// Existing-create reset retains its sole claim in the logical operation across all retries.
    ExistingCreate,
    /// Write position was fully validated and prepared by resolve.
    Write(crate::request::file_info::PreparedWritePublication),
    /// Set-information driver state was fully allocated by resolve.
    SetFile(crate::request::file_info::SetFilePublication),
    /// Cleanup deletion notification and target were fully prepared by resolve.
    Cleanup(Box<crate::request::file_info::PreparedCleanupPublication>),
    /// Prevalidated VPB label publication.
    VolumeLabel(crate::request::volume_info::PreparedVolumeLabelPublication),
    /// The node's kind or its children's comparison changed under unchanged names.
    Reinterpreted(IrpCompletion),
    /// Mutation has no additional driver state to publish.
    Normal(IrpCompletion),
}

/// Owns each mutation's effect and preallocated notification paths until commit publication.
#[derive(Debug)]
pub(super) struct PendingDriverPublication {
    /// Operation-specific driver state.
    pub(super) effect: PendingDriverEffect,
    /// Actual metadata changes prepared from the same restart-local epoch.
    pub(super) changes: crate::memory::DriverVec<crate::state::DirectoryChange>,
}

/// Both the success barrier and quota events are specific to the accepted postimages.
#[derive(Debug)]
pub(super) struct CommitObligations {
    /// Windows can require stronger durability than the filesystem minimum.
    durability: ext4_core::MutationCompletionDurability,
    /// Crossings are emitted only when this attempt becomes visible.
    crossings: crate::memory::DriverVec<ext4_core::UserQuotaEvent>,
}

impl CommitObligations {
    /// A discarded pass owns no delivery. Only durable publication consumes its
    /// crossings and releases the success barrier for that same pass.
    fn publish(
        self,
        mut report: impl FnMut(ext4_core::UserQuotaEvent),
    ) -> ext4_core::MutationCompletionDurability {
        for crossing in self.crossings {
            report(crossing);
        }
        self.durability
    }

    /// An unreadable write-through flag cannot authorize an early acknowledgement.
    pub(super) fn for_attempt(
        minimum: ext4_core::MutationCompletionDurability,
        through: DriverResult<bool>,
        paging: bool,
        crossings: crate::memory::DriverVec<ext4_core::UserQuotaEvent>,
    ) -> Self {
        let durability = if !paging && matches!(through, Ok(false)) {
            minimum
        } else {
            ext4_core::MutationCompletionDurability::HomeCheckpoint
        };
        Self {
            durability,
            crossings,
        }
    }
}

/// Post-commit driver publication whose durable path cannot allocate or fail.
#[derive(Debug)]
pub(super) struct PreparedDriverPublication {
    /// Travels with the preallocated effects until publication or abort.
    obligations: CommitObligations,
    /// Handle, cursor, notification, or volume state published after stream metadata.
    effect: PreparedDriverEffect,
    /// Prepared notifications become observable only after durable epoch publication.
    changes: crate::memory::DriverVec<crate::state::DirectoryChange>,
}

impl PreparedDriverPublication {
    /// A request requiring home writes cannot join an open journal batch.
    pub(super) fn allows_journal_acknowledgment(&self) -> bool {
        self.obligations.durability == ext4_core::MutationCompletionDurability::JournalCommit
    }

    /// Returns the exact staged-new stream whose create IRP must establish an atomic oplock.
    pub(super) fn oplock_reservation_target(
        &self,
    ) -> Option<(
        core::ptr::NonNull<crate::state::FileControlBlock>,
        core::num::NonZeroU32,
    )> {
        match &self.effect {
            PreparedDriverEffect::Create(publication) => publication.oplock_reservation_target(),
            PreparedDriverEffect::PagingStep(_)
            | PreparedDriverEffect::ReleaseAllocation
            | PreparedDriverEffect::ExistingCreate
            | PreparedDriverEffect::Write(_)
            | PreparedDriverEffect::SetFile(_)
            | PreparedDriverEffect::Cleanup(_)
            | PreparedDriverEffect::VolumeLabel(_)
            | PreparedDriverEffect::Reinterpreted(_)
            | PreparedDriverEffect::Normal(_) => None,
        }
    }

    /// Seals one atomic oplock reservation for the matching staged-new create publication.
    pub(super) fn accept_oplock_reservation(&mut self, reservation: AtomicOplockReservation) {
        let PreparedDriverEffect::Create(publication) = &mut self.effect else {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        };
        publication.accept_oplock_reservation(reservation);
    }

    /// Consumes any atomic create backout authority before a failed top-level completion.
    /// # Errors
    ///
    /// Denied admission retains publication state for retry; native failure consumes its
    /// backout authority and must not cause a second native submission.
    pub(super) fn abort(&mut self, owned: &OwnedIrp) -> DriverResult<()> {
        match &mut self.effect {
            PreparedDriverEffect::Create(publication) => publication.abort(owned),
            PreparedDriverEffect::PagingStep(_)
            | PreparedDriverEffect::ReleaseAllocation
            | PreparedDriverEffect::ExistingCreate
            | PreparedDriverEffect::Write(_)
            | PreparedDriverEffect::SetFile(_)
            | PreparedDriverEffect::Cleanup(_)
            | PreparedDriverEffect::VolumeLabel(_)
            | PreparedDriverEffect::Reinterpreted(_)
            | PreparedDriverEffect::Normal(_) => Ok(()),
        }
    }
}

/// Operation-specific state prepared before any irreversible lower write.
#[derive(Debug)]
pub(super) enum PreparedDriverEffect {
    /// Clears only the reservation obligation consumed by this durable cleanup.
    ReleaseAllocation,
    /// Provisional initialized prefix; its setup owner consumes it after home checkpointing.
    PagingStep(ext4_core::ContiguousFileStorage),
    /// Fully claimed create handle state.
    Create(Box<crate::request::create::PreparedCreatePublication>),
    /// Durable reset publication consumes the operation-owned existing claim.
    ExistingCreate,
    /// Checked write cursor and completion.
    Write(crate::request::file_info::PreparedWritePublication),
    /// Set-information publication.
    SetFile(crate::request::file_info::SetFilePublication),
    /// Cleanup deletion publication.
    Cleanup(Box<crate::request::file_info::PreparedCleanupPublication>),
    /// Volume-label publication.
    VolumeLabel(crate::request::volume_info::PreparedVolumeLabelPublication),
    /// The node's kind or its children's comparison changed under unchanged names.
    Reinterpreted(IrpCompletion),
    /// No driver-side mutation publication.
    Normal(IrpCompletion),
}

impl PendingDriverPublication {
    /// Begins a publication before restart-local metadata observations are attached.
    pub(super) fn new(effect: PendingDriverEffect) -> Self {
        Self {
            effect,
            changes: crate::memory::DriverVec::new(),
        }
    }

    /// Consumes speculative notification paths without granting publication.
    /// Only the requesting IRP receives an acknowledgement.
    /// # Errors
    /// A create, transfer or retirement needs its corresponding committed
    /// resource change. Acknowledging one here would strand its claim.
    pub(super) fn finish_unchanged(self) -> DriverResult<IrpCompletion> {
        match self.effect {
            PendingDriverEffect::Reinterpreted(completion)
            | PendingDriverEffect::Normal(completion) => Ok(completion),
            PendingDriverEffect::SetFile(_) | PendingDriverEffect::VolumeLabel(_) => {
                Ok(IrpCompletion::EMPTY)
            }
            PendingDriverEffect::Create(_)
            | PendingDriverEffect::ExistingCreate
            | PendingDriverEffect::ReleaseAllocation
            | PendingDriverEffect::PagingStep(_)
            | PendingDriverEffect::Write(_)
            | PendingDriverEffect::Cleanup(_) => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Completes every fallible driver-side acquisition before commit I/O can start.
    /// # Errors
    ///
    /// Returns an error when sizes cannot be represented or create cannot acquire its FCB/share
    /// state. No partially prepared value has publication authority on failure.
    pub(super) fn prepare(
        self,
        operations: &MountedVolumeAccess<'_>,
        obligations: CommitObligations,
    ) -> DriverResult<PreparedDriverPublication> {
        let effect = match self.effect {
            PendingDriverEffect::ReleaseAllocation => PreparedDriverEffect::ReleaseAllocation,
            PendingDriverEffect::PagingStep(storage) => PreparedDriverEffect::PagingStep(storage),
            PendingDriverEffect::Create(publication) => {
                let publication = (*publication).prepare(operations)?;
                PreparedDriverEffect::Create(memory::boxed_try_with(move || Ok(publication))?)
            }
            PendingDriverEffect::ExistingCreate => PreparedDriverEffect::ExistingCreate,
            PendingDriverEffect::Write(publication) => PreparedDriverEffect::Write(publication),
            PendingDriverEffect::SetFile(publication) => PreparedDriverEffect::SetFile(publication),
            PendingDriverEffect::Cleanup(publication) => PreparedDriverEffect::Cleanup(publication),
            PendingDriverEffect::VolumeLabel(publication) => {
                PreparedDriverEffect::VolumeLabel(publication)
            }
            PendingDriverEffect::Reinterpreted(completion) => {
                PreparedDriverEffect::Reinterpreted(completion)
            }
            PendingDriverEffect::Normal(completion) => PreparedDriverEffect::Normal(completion),
        };
        Ok(PreparedDriverPublication {
            obligations,
            effect,
            changes: self.changes,
        })
    }
}

impl PreparedDriverEffect {
    /// Selects what this commit does to the mount's name projections. Requests outside the
    /// namespace paths can edit neither directory entries nor the private alias attribute.
    fn name_change(&self) -> crate::namespace::NameChange<'_> {
        use crate::namespace::NameChange;
        match self {
            Self::Create(created) => NameChange::Links(core::slice::from_ref(&created.link)),
            Self::SetFile(publication) => NameChange::Links(publication.link_changes()),
            Self::Cleanup(publication) => NameChange::Links(publication.link_changes()),
            Self::ExistingCreate
            | Self::Write(_)
            | Self::ReleaseAllocation
            | Self::VolumeLabel(_)
            | Self::PagingStep(_)
            | Self::Normal(_) => NameChange::Links(&[]),
            Self::Reinterpreted(_) => NameChange::Invalidate,
        }
    }

    /// Applies only moves and prevalidated pointer/state updates after commit durability.
    pub(super) fn publish(
        self,
        request: PendingIrpLease<'_>,
        operations: &mut crate::state::MountedVolumeAccess<'_>,
        existing: impl FnOnce(&mut crate::state::MountedVolumeAccess<'_>) -> CreateCompletion,
    ) -> TopLevelCompletion {
        match self {
            Self::ReleaseAllocation => {
                crate::request::file_info::publish_allocation_release(request);
                TopLevelCompletion::Normal(IrpCompletion::EMPTY)
            }
            Self::PagingStep(_) => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
            Self::Create(publication) => {
                TopLevelCompletion::Create((*publication).publish(operations))
            }
            Self::ExistingCreate => TopLevelCompletion::Create(existing(operations)),
            Self::Write(publication) => TopLevelCompletion::Normal(publication.publish()),
            Self::SetFile(publication) => {
                publication.publish(request, operations);
                TopLevelCompletion::Normal(IrpCompletion::EMPTY)
            }
            Self::Cleanup(publication) => {
                TopLevelCompletion::Normal((*publication).publish(operations))
            }
            Self::VolumeLabel(publication) => {
                publication.publish();
                TopLevelCompletion::Normal(IrpCompletion::EMPTY)
            }
            Self::Reinterpreted(completion) | Self::Normal(completion) => {
                TopLevelCompletion::Normal(completion)
            }
        }
    }
}

impl PreparedPublication for MutationRequestOperation {
    fn authority(&self) -> PublicationAuthority {
        match &self.state {
            MutationOperationState::PublishingDurable { .. } => PublicationAuthority::Mutation {
                ticket: self.ticket,
            },
            MutationOperationState::PublishingCheckpoint { epoch, .. } => {
                PublicationAuthority::Checkpoint { epoch: *epoch }
            }
            MutationOperationState::AbortingCreate { .. }
            | MutationOperationState::VerifyingCreateAdmission { .. }
            | MutationOperationState::RestartingAfterAbort { .. }
            | MutationOperationState::CacheWriting { .. }
            | MutationOperationState::CheckingOplock { .. }
            | MutationOperationState::OplockDelegated { .. }
            | MutationOperationState::OplockReady { .. }
            | MutationOperationState::CachePurging { .. }
            | MutationOperationState::MetadataFlushing { .. }
            | MutationOperationState::PreparingSizeChange { .. }
            | MutationOperationState::PreparingDeletion { .. }
            | MutationOperationState::PreparingWriteOpen { .. }
            | MutationOperationState::PreparingRelocation { .. }
            | MutationOperationState::FreezingStream { .. }
            | MutationOperationState::AwaitingHandleRelease { .. }
            | MutationOperationState::Resolving { .. }
            | MutationOperationState::AwaitingIntent { .. }
            | MutationOperationState::AwaitingCommit { .. }
            | MutationOperationState::CommitIo { .. }
            | MutationOperationState::AwaitingVisibility { .. }
            | MutationOperationState::AwaitingCheckpoint(_)
            | MutationOperationState::CheckpointIo { .. }
            | MutationOperationState::Terminal => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
        }
    }

    fn publish(mut self: Box<Self>, access: &mut MountedVolumeAccess<'_>) -> PublicationOutcome {
        let state = core::mem::replace(&mut self.state, MutationOperationState::Terminal);
        let completion = match state {
            MutationOperationState::PublishingDurable {
                context,
                durable,
                visibility,
            } => {
                let CommitContext {
                    mut owned,
                    publication: driver_publication,
                    durable_slot,
                    checkpoint_slot,
                    mut streams,
                } = context;
                let publication = match access.publish_durable(
                    durable,
                    visibility,
                    durable_slot,
                    checkpoint_slot,
                    &mut streams,
                    driver_publication.effect.name_change(),
                ) {
                    Ok(publication) => publication,
                    Err(error) => {
                        access.record_durability_unknown();
                        return PublicationOutcome::Rejected(self.abort_create(
                            owned,
                            Some(driver_publication),
                            CreateAbortContinuation::Complete(error),
                        ));
                    }
                };
                let PreparedDriverPublication {
                    effect,
                    mut changes,
                    obligations,
                } = driver_publication;
                let durability = obligations.publish(|crossing| access.report_user_quota(crossing));
                let (pending, stream_projection) = publication.into_parts();
                while let Some(change) = changes.pop() {
                    access.report_directory_change(change);
                }
                let publication_failure = match stream_projection {
                    StreamProjectionOutcome::Complete => None,
                    StreamProjectionOutcome::Incomplete(failure) => {
                        let (error, published_streams, unexamined_updates) = failure.into_parts();
                        access.record_publication_failure(
                            error.ntstatus(),
                            published_streams,
                            unexamined_updates,
                        );
                        Some(error)
                    }
                };
                let acknowledgment = match effect {
                    PreparedDriverEffect::PagingStep(storage) => CheckpointAcknowledgment::Paging {
                        owned,
                        storage: Some(storage),
                        publication_failure,
                    },
                    PreparedDriverEffect::Create(mut publication) => {
                        if let Some(paging) = publication.take_paging() {
                            publication.publish_namespace(access);
                            self.paging = Some(paging);
                            self.paging_create = Some(PreparedDriverEffect::Create(publication));
                            CheckpointAcknowledgment::Paging {
                                owned,
                                storage: None,
                                publication_failure,
                            }
                        } else {
                            let completion =
                                TopLevelCompletion::Create((*publication).publish(access));
                            CheckpointAcknowledgment::Terminal {
                                owned,
                                completion,
                                publication_failure,
                            }
                        }
                    }
                    PreparedDriverEffect::ExistingCreate => {
                        if let Some(paging) = self
                            .pending_existing_create
                            .as_mut()
                            .and_then(|pending| pending.take_paging())
                        {
                            self.paging = Some(paging);
                            self.paging_create = Some(PreparedDriverEffect::ExistingCreate);
                            CheckpointAcknowledgment::Paging {
                                owned,
                                storage: None,
                                publication_failure,
                            }
                        } else {
                            let completion = TopLevelCompletion::Create(
                                crate::request::create::publish_existing_mutation(
                                    &mut self.pending_existing_create,
                                    self.write_open.as_ref(),
                                    access,
                                ),
                            );
                            CheckpointAcknowledgment::Terminal {
                                owned,
                                completion,
                                publication_failure,
                            }
                        }
                    }
                    effect => {
                        let completion = effect.publish(owned.request(), access, |access| {
                            crate::request::create::publish_existing_mutation(
                                &mut self.pending_existing_create,
                                self.write_open.as_ref(),
                                access,
                            )
                        });
                        CheckpointAcknowledgment::Terminal {
                            owned,
                            completion,
                            publication_failure,
                        }
                    }
                };
                if self.paging_create.is_none() {
                    drop(self.write_open.take());
                }
                drop(streams);
                drop(self.oplock_mutation.take());
                drop(self.create_oplock.take());
                while self.cleanup_parent_oplock.pop().is_some() {}
                drop(self.namespace_oplocks.take());
                drop(self.descendant_oplocks.take());
                while self.metadata_oplocks.pop().is_some() {}
                if let PreparedMutationRequest::Frozen { preparation, .. } = &mut self.request {
                    drop(core::mem::replace(
                        preparation,
                        FreezePreparation::Published,
                    ));
                }
                if let PreparedMutationRequest::Relocation(relocation) = &mut self.request {
                    relocation.publish();
                }
                self.state = MutationOperationState::AwaitingCheckpoint(pending);
                match (durability, acknowledgment) {
                    (
                        ext4_core::MutationCompletionDurability::JournalCommit,
                        CheckpointAcknowledgment::Terminal {
                            owned,
                            completion,
                            publication_failure,
                        },
                    ) => {
                        if publication_failure.is_none() {
                            access.offer_checkpoint();
                        } else {
                            access.seal_checkpoint();
                        }
                        Some(self.prepare_committed_acknowledgment(
                            owned,
                            completion,
                            publication_failure,
                        ))
                    }
                    (_, acknowledgment) => {
                        access.seal_checkpoint();
                        self.checkpoint_acknowledgment = Some(acknowledgment);
                        None
                    }
                }
            }
            MutationOperationState::PublishingCheckpoint {
                durability,
                publication,
                ..
            } => {
                if access.publish_checkpoint(durability, publication).is_err() {
                    access.record_durability_unknown();
                    if let Some(acknowledgment) = self.checkpoint_acknowledgment.take() {
                        return PublicationOutcome::Rejected(
                            self.fail_acknowledgment(acknowledgment, Error::DeviceIo.into()),
                        );
                    }
                    return PublicationOutcome::Rejected(OperationTransition::Retired);
                }
                self.state = MutationOperationState::Terminal;
                match self.checkpoint_acknowledgment.take() {
                    Some(CheckpointAcknowledgment::Terminal {
                        owned,
                        completion,
                        publication_failure,
                    }) => Some(self.prepare_committed_acknowledgment(
                        owned,
                        completion,
                        publication_failure,
                    )),
                    Some(CheckpointAcknowledgment::Paging {
                        owned,
                        storage,
                        publication_failure,
                    }) => {
                        return self.continue_paging_checkpoint(
                            owned,
                            storage,
                            publication_failure,
                            access,
                        );
                    }
                    None => None,
                }
            }
            MutationOperationState::AbortingCreate { .. }
            | MutationOperationState::VerifyingCreateAdmission { .. }
            | MutationOperationState::RestartingAfterAbort { .. }
            | MutationOperationState::CacheWriting { .. }
            | MutationOperationState::CheckingOplock { .. }
            | MutationOperationState::OplockDelegated { .. }
            | MutationOperationState::OplockReady { .. }
            | MutationOperationState::CachePurging { .. }
            | MutationOperationState::MetadataFlushing { .. }
            | MutationOperationState::PreparingSizeChange { .. }
            | MutationOperationState::PreparingDeletion { .. }
            | MutationOperationState::PreparingWriteOpen { .. }
            | MutationOperationState::PreparingRelocation { .. }
            | MutationOperationState::FreezingStream { .. }
            | MutationOperationState::AwaitingHandleRelease { .. }
            | MutationOperationState::Resolving { .. }
            | MutationOperationState::AwaitingIntent { .. }
            | MutationOperationState::AwaitingCommit { .. }
            | MutationOperationState::CommitIo { .. }
            | MutationOperationState::AwaitingVisibility { .. }
            | MutationOperationState::AwaitingCheckpoint(_)
            | MutationOperationState::CheckpointIo { .. }
            | MutationOperationState::Terminal => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
        };
        PublicationOutcome::Published {
            operation: self,
            completion,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// A journal-only acknowledgement requires both filesystem and Windows admission.
    #[test]
    fn request_barriers_can_only_strengthen_the_resolved_minimum() {
        use ext4_core::MutationCompletionDurability::{HomeCheckpoint, JournalCommit};
        let barrier = |minimum, through, paging| {
            CommitObligations::for_attempt(
                minimum,
                through,
                paging,
                crate::memory::DriverVec::new(),
            )
            .durability
        };
        assert_eq!(barrier(JournalCommit, Ok(false), false), JournalCommit);
        assert_eq!(barrier(HomeCheckpoint, Ok(false), false), HomeCheckpoint);
        assert_eq!(barrier(JournalCommit, Ok(true), false), HomeCheckpoint);
        assert_eq!(barrier(JournalCommit, Ok(false), true), HomeCheckpoint);
        assert_eq!(
            barrier(JournalCommit, Err(DriverError::InvalidDeviceRequest), false),
            HomeCheckpoint
        );
    }

    /// # Panics
    /// Fails if an abandoned quota charge leaks or the accepted write-through attempt
    /// inherits the previous journal acknowledgment.
    #[test]
    fn retry_publishes_only_its_own_crossing_and_barrier() {
        use ext4_core::{
            Ext4Uid,
            MutationCompletionDurability::{HomeCheckpoint, JournalCommit},
            UserQuotaEvent::{Limit, Threshold},
        };
        let attempt = |through, event| {
            let mut crossings = crate::memory::DriverVec::new();
            assert!(crossings.try_push(event).is_ok());
            CommitObligations::for_attempt(JournalCommit, Ok(through), false, crossings)
        };
        let earlier = Threshold(Ext4Uid::from_u32(41));
        let accepted = Limit(Ext4Uid::from_u32(42));
        let mut events = crate::memory::DriverVec::new();
        drop(attempt(false, earlier));
        let barrier =
            attempt(true, accepted).publish(|event| assert!(events.try_push(event).is_ok()));
        assert_eq!(barrier, HomeCheckpoint);
        assert_eq!(events.as_slice(), &[accepted]);
    }

    /// # Panics
    /// Fails if a no-op loses the native status or acknowledges an outstanding create claim.
    #[test]
    fn unchanged_acknowledgement_preserves_only_completed_request_effects() {
        let completion = IrpCompletion::native_status(wdk_sys::STATUS_BUFFER_OVERFLOW);
        let finish = |effect| PendingDriverPublication::new(effect).finish_unchanged();
        assert_eq!(
            finish(PendingDriverEffect::Normal(completion)),
            Ok(completion)
        );
        assert_eq!(
            finish(PendingDriverEffect::SetFile(
                crate::request::file_info::SetFilePublication::None
            )),
            Ok(IrpCompletion::EMPTY)
        );
        assert_eq!(
            finish(PendingDriverEffect::ExistingCreate),
            Err(DriverError::InternalInvariantViolation)
        );
    }
}
