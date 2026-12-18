//! Consume preallocated storage phases in barrier order. Only a confirmed
//! journal flush can produce a publication, and only a confirmed clean
//! checkpoint can return the journal to admission.

use super::*;

mod prepare;

/// All lower-write, epoch-publication, version, and checkpoint allocations prepared up front.
#[derive(Debug)]
pub struct CommitReadyMutation {
    /// Scheduler ticket whose commit and visibility grants protect this publication.
    claim: CommitAcquisition,
    /// Ordered data writes before journal descriptor/data records.
    ordered_data_writes: Vec<crate::StorageRequest>,
    /// Dirty-superblock, descriptor, and journal payload writes.
    journal_writes: Vec<crate::StorageRequest>,
    /// Commit record written after the first journal durability flush.
    commit_write: crate::StorageRequest,
    /// Journal device whose flush establishes commit durability.
    journal_target: crate::StorageTarget,
    /// Immutable overlay epoch moved at visibility publication.
    durable_epoch: CommittedEpoch,
    /// Preallocated checkpoint and overlay-free epoch detached from visibility.
    checkpoint: CheckpointOperation,
    /// Complete next resource-version table.
    version_publication: ResourceVersionPublication,
    /// Orphan ownership is not yet valid for stream I/O.
    retained_file: Option<Box<RetainedPublication>>,
}

/// Commit whose record and required flush are durable but not yet visible to readers.
#[derive(Debug)]
pub struct DurableMutation(PreparedMutationPublication);

/// Preallocated successor whose publication authority still depends on commit durability.
#[derive(Debug)]
struct PreparedMutationPublication {
    /// Epoch authority independent of the output receiver.
    epoch: PreparedEpochPublication,
    /// Orphan ownership waits for this exact durable mutation's visibility.
    retained_file: Option<Box<RetainedPublication>>,
}

/// Durable successor and detached checkpoint shared by independent output receivers.
#[derive(Debug)]
struct PreparedEpochPublication {
    /// Scheduler ticket whose commit and visibility grants protect this publication.
    claim: CommitAcquisition,
    /// Overlay epoch ready for an allocation-free swap.
    durable_epoch: CommittedEpoch,
    /// Independent checkpoint work and overlay-free epoch.
    checkpoint: CheckpointOperation,
    /// Preallocated increments for the exact changed resource-version slots.
    version_publication: ResourceVersionPublication,
}

/// Durable exact-owner output not yet visible to committed readers.
#[derive(Debug)]
pub struct DurableRetainedMutation {
    /// Independently prepared epoch and checkpoint authority.
    epoch: PreparedEpochPublication,
    /// Matched unique owner, not available for I/O until this epoch is visible.
    file: RetainedFile,
}

/// Internal output of the visibility transition before delivery to its receiver.
struct DurablePublicationOutput {
    /// Epoch and independent checkpoint shared by both receivers.
    published: PublishedMutation,
    /// Rare preallocated owner passed through without growing the ordinary result type.
    owner: Option<Box<RetainedPublication>>,
}

/// Visibility publication result containing the new epoch and detached checkpoint operation.
#[derive(Debug)]
pub struct PublishedMutation {
    /// Committed overlay epoch swapped into the bounded epoch registry.
    epoch: CommittedEpoch,
    /// Checkpoint work that does not retain the visibility grant.
    checkpoint: CheckpointOperation,
}

impl PublishedMutation {
    /// Consumes publication into the new epoch and independent checkpoint operation.
    #[must_use]
    pub fn into_parts(self) -> (CommittedEpoch, CheckpointOperation) {
        (self.epoch, self.checkpoint)
    }
}

/// Home-block checkpoint and clean-journal publication prepared before the commit started.
#[derive(Debug)]
pub struct CheckpointOperation {
    /// Preallocated filesystem home writes.
    home_writes: Vec<crate::StorageRequest>,
    /// Preallocated clean journal-superblock write.
    clean_write: crate::StorageRequest,
    /// Clean journal state installed after the final flush.
    clean_journal: PreparedCleanJournal,
    /// Overlay-free epoch installed after the final flush.
    checkpointed_epoch: CommittedEpoch,
}

/// Allocation-free iterator over one prebuilt storage-request sequence.
#[derive(Debug)]
pub struct StorageRequestSequence<Next> {
    /// Remaining requests moved one at a time into lower-I/O ownership.
    remaining: alloc::vec::IntoIter<crate::StorageRequest>,
    /// Continuation revealed only after the sequence is exhausted.
    next: Next,
}

/// Consuming transition from a prebuilt storage-request sequence.
#[derive(Debug)]
pub enum StorageRequestSequenceStep<Next> {
    /// Submit one owned request and retain the remaining sequence as suspended operation state.
    Submit {
        /// Owned request transferred into the lower completion envelope.
        request: crate::StorageRequest,
        /// Suspended sequence resumed only by that request's completion.
        suspended: crate::PendingStorageTransfer<StorageRequestSequence<Next>>,
    },
    /// Every request completed and the next typestate is available.
    Finished(Next),
}

impl<Next> StorageRequestSequence<Next> {
    /// Persists preallocated home images without claiming journal atomicity. A failed transfer
    /// leaves recovery incomplete; the mount owner must not retry or publish the continuation.
    /// # Errors
    /// Returns allocation or coordinate failure before the first media effect.
    pub(in crate::volume) fn home_updates(
        images: Vec<JournalBlock>,
        block_size: BlockSize,
        next: Next,
    ) -> Result<Self> {
        let mut requests = Vec::new();
        requests
            .try_reserve_exact(
                images
                    .len()
                    .checked_add(1)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::OutOfMemory)?;
        for image in images {
            requests.try_push(crate::StorageRequest::Write {
                target: crate::StorageTarget::Filesystem,
                offset: block_size.offset_of(image.block())?,
                buffer: image.into_bytes(),
            })?;
        }
        requests.try_push(crate::StorageRequest::Flush {
            target: crate::StorageTarget::Filesystem,
        })?;
        Ok(Self::new(requests, next))
    }

    /// Builds a consuming sequence from fully preallocated requests.
    fn new(requests: Vec<crate::StorageRequest>, next: Next) -> Self {
        Self {
            remaining: requests.into_iter(),
            next,
        }
    }

    /// Completes a full commit, home checkpoint and journal retirement after required device barriers.
    /// # Errors
    /// Returns pre-effect request allocation or checked-size failure.
    pub(in crate::volume) fn checkpoint(
        prepared: crate::disk_format::journal::PreparedJournalCommit,
        flush_before: &[crate::StorageTarget],
        next: impl FnOnce(PreparedCleanJournal) -> Next,
    ) -> Result<Self> {
        let (precommit, commit, target, _overlay, checkpoint) = prepared.into_parts();
        let (homes, clean, journal) = checkpoint.into_parts();
        let capacity = precommit
            .len()
            .checked_add(homes.len())
            .and_then(|count| count.checked_add(6))
            .and_then(|count| count.checked_add(flush_before.len()))
            .ok_or(Error::ArithmeticOverflow)?;
        let mut requests = Vec::new();
        requests
            .try_reserve_exact(capacity)
            .map_err(|_| Error::OutOfMemory)?;
        for target in flush_before {
            requests.try_push(crate::StorageRequest::Flush { target: *target })?;
        }
        for request in precommit {
            requests.try_push(request)?;
        }
        requests.try_push(crate::StorageRequest::Flush { target })?;
        requests.try_push(commit.into_request())?;
        requests.try_push(crate::StorageRequest::Flush { target })?;
        for request in homes {
            requests.try_push(request)?;
        }
        requests.try_push(crate::StorageRequest::Flush {
            target: crate::StorageTarget::Filesystem,
        })?;
        requests.try_push(clean.into_request())?;
        requests.try_push(crate::StorageRequest::Flush { target })?;
        Ok(Self::new(requests, next(journal)))
    }

    /// Transfers one request; its remaining sequence requires that exact completion.
    #[must_use]
    pub fn advance(mut self) -> StorageRequestSequenceStep<Next> {
        if let Some(request) = self.remaining.next() {
            if self.remaining.as_slice().is_empty() {
                // The final request already owns its payload; drop the drained backing array
                // before the lower transfer, without exposing the continuation early.
                self.remaining = Vec::new().into_iter();
            }
            let (request, suspended) = crate::PendingStorageTransfer::submit(request, self);
            StorageRequestSequenceStep::Submit { request, suspended }
        } else {
            StorageRequestSequenceStep::Finished(self.next)
        }
    }
}

/// Continuation that requires filesystem durability after ordered data writes.
#[derive(Debug)]
pub struct OrderedDataDurability {
    /// Journal payload requests submitted after the filesystem flush.
    journal_writes: Vec<crate::StorageRequest>,
    /// State following journal payload writes.
    next: JournalPayloadDurability,
}

impl OrderedDataDurability {
    /// Issues the filesystem durability barrier before any journal payload write.
    #[must_use]
    pub fn submit(
        self,
    ) -> (
        crate::StorageRequest,
        crate::PendingStorageTransfer<StorageRequestSequence<JournalPayloadDurability>>,
    ) {
        let request = crate::StorageRequest::Flush {
            target: crate::StorageTarget::Filesystem,
        };
        crate::PendingStorageTransfer::submit(
            request,
            StorageRequestSequence::new(self.journal_writes, self.next),
        )
    }
}

/// Continuation that requires journal durability after descriptor and payload writes.
#[derive(Debug)]
pub struct JournalPayloadDurability {
    /// Journal device flushed before the commit record is issued.
    journal_target: crate::StorageTarget,
    /// Preallocated commit record.
    commit_write: crate::StorageRequest,
    /// Sealed state revealed after commit durability.
    durable: PreparedMutationPublication,
}

impl JournalPayloadDurability {
    /// Issues the journal barrier protecting the descriptor and payloads before commit.
    #[must_use]
    pub fn submit(
        self,
    ) -> (
        crate::StorageRequest,
        crate::PendingStorageTransfer<CommitRecordPhase>,
    ) {
        let request = crate::StorageRequest::Flush {
            target: self.journal_target,
        };
        let next = CommitRecordPhase {
            request: self.commit_write,
            journal_target: self.journal_target,
            durable: self.durable,
        };
        crate::PendingStorageTransfer::submit(request, next)
    }
}

/// Single commit-record write preceding the commit durability flush.
#[derive(Debug)]
pub struct CommitRecordPhase {
    /// Owned commit-record request.
    request: crate::StorageRequest,
    /// Journal device flushed after the commit record.
    journal_target: crate::StorageTarget,
    /// Sealed durable mutation state.
    durable: PreparedMutationPublication,
}

impl CommitRecordPhase {
    /// Transfers the commit record; its flush continuation requires successful write completion.
    #[must_use]
    pub fn submit(
        self,
    ) -> (
        crate::StorageRequest,
        crate::PendingStorageTransfer<CommitDurability>,
    ) {
        let next = CommitDurability {
            journal_target: self.journal_target,
            durable: self.durable,
        };
        crate::PendingStorageTransfer::submit(self.request, next)
    }
}

/// Continuation awaiting the flush that makes a commit record durable.
#[derive(Debug)]
pub struct CommitDurability {
    /// Journal device selected for the final commit flush.
    journal_target: crate::StorageTarget,
    /// Mutation revealed only after the flush succeeds.
    durable: PreparedMutationPublication,
}

impl CommitDurability {
    /// Issues the barrier whose successful completion establishes commit durability.
    #[must_use]
    pub fn submit(self) -> (crate::StorageRequest, PendingCommitDurability) {
        let request = crate::StorageRequest::Flush {
            target: self.journal_target,
        };
        let (request, pending) = crate::PendingStorageTransfer::submit(request, self.durable);
        (request, PendingCommitDurability(pending))
    }
}

/// Outstanding commit flush and the only continuation that can make the commit visible.
#[derive(Debug)]
pub struct PendingCommitDurability(crate::PendingStorageTransfer<PreparedMutationPublication>);

impl PendingCommitDurability {
    /// Constructs durable publication authority from the completed commit flush.
    /// # Errors
    /// A failed or mismatched completion consumes the continuation.
    pub fn complete(self, completion: crate::StorageCompletion) -> Result<DurableMutation> {
        self.0.complete(completion).map(DurableMutation)
    }
}

/// Continuation requiring a filesystem flush after all home blocks complete.
#[derive(Debug)]
pub struct HomeBlockDurability {
    /// Clean journal-superblock request issued after home-block durability.
    clean_write: crate::StorageRequest,
    /// Journal target flushed after the clean write.
    journal_target: crate::StorageTarget,
    /// Clean publication state.
    clean_journal: PreparedCleanJournal,
    /// Overlay-free epoch publication state.
    checkpointed_epoch: CommittedEpoch,
}

impl HomeBlockDurability {
    /// Issues the home-block durability barrier before the clean journal record.
    #[must_use]
    pub fn submit(
        self,
    ) -> (
        crate::StorageRequest,
        crate::PendingStorageTransfer<CleanJournalRecordPhase>,
    ) {
        let request = crate::StorageRequest::Flush {
            target: crate::StorageTarget::Filesystem,
        };
        let next = CleanJournalRecordPhase {
            request: self.clean_write,
            journal_target: self.journal_target,
            clean_journal: self.clean_journal,
            checkpointed_epoch: self.checkpointed_epoch,
        };
        crate::PendingStorageTransfer::submit(request, next)
    }
}

/// Single clean-journal superblock write.
#[derive(Debug)]
pub struct CleanJournalRecordPhase {
    /// Owned clean-superblock request.
    request: crate::StorageRequest,
    /// Journal device flushed after this request.
    journal_target: crate::StorageTarget,
    /// Clean journal coordinator state.
    clean_journal: PreparedCleanJournal,
    /// Overlay-free committed epoch.
    checkpointed_epoch: CommittedEpoch,
}

impl CleanJournalRecordPhase {
    /// Transfers the clean record while retaining its final durability barrier.
    #[must_use]
    pub fn submit(
        self,
    ) -> (
        crate::StorageRequest,
        crate::PendingStorageTransfer<CleanJournalDurability>,
    ) {
        let next = CleanJournalDurability {
            journal_target: self.journal_target,
            clean_journal: self.clean_journal,
            checkpointed_epoch: self.checkpointed_epoch,
        };
        crate::PendingStorageTransfer::submit(self.request, next)
    }
}

/// Continuation awaiting the flush that makes the clean journal state durable.
#[derive(Debug)]
pub struct CleanJournalDurability {
    /// Journal device selected for the clean-state flush.
    journal_target: crate::StorageTarget,
    /// Clean journal coordinator state.
    clean_journal: PreparedCleanJournal,
    /// Overlay-free epoch publication state.
    checkpointed_epoch: CommittedEpoch,
}

impl CleanJournalDurability {
    /// Issues the final journal barrier; publication becomes available only after completion.
    #[must_use]
    pub fn submit(self) -> (crate::StorageRequest, PendingCleanJournalDurability) {
        let request = crate::StorageRequest::Flush {
            target: self.journal_target,
        };
        let (request, pending) = crate::PendingStorageTransfer::submit(request, self);
        (request, PendingCleanJournalDurability(pending))
    }
}

/// Outstanding clean-journal flush and its overlay-free successor.
#[derive(Debug)]
pub struct PendingCleanJournalDurability(crate::PendingStorageTransfer<CleanJournalDurability>);

impl PendingCleanJournalDurability {
    /// Constructs the clean publication only after the matching journal flush.
    /// # Errors
    /// A failed or mismatched completion consumes the continuation.
    pub fn complete(self, completion: crate::StorageCompletion) -> Result<CheckpointPublication> {
        let prepared = self.0.complete(completion)?;
        Ok(CheckpointPublication {
            clean_journal: prepared.clean_journal.into_clean(),
            checkpointed_epoch: prepared.checkpointed_epoch,
        })
    }
}

/// Checkpoint whose home blocks and clean journal record have completed all durability barriers.
#[derive(Debug)]
pub struct CheckpointPublication {
    /// Journal space released only by publication into its owning coordinator.
    clean_journal: Journal<CleanJournal>,
    /// Overlay-free epoch corresponding to the completed home-block checkpoint.
    checkpointed_epoch: CommittedEpoch,
}

impl CommitReadyMutation {
    /// Consumes an unstarted write plan and releases its journal acquisition and cache fence.
    /// Dropping the plan alone retains the acquisition, so forgotten cleanup cannot admit a second commit.
    /// # Errors
    /// A foreign or superseded claim returns the error and the unstarted plan. The cache
    /// fence is released only after the coordinator accepts the abort.
    #[expect(
        clippy::result_large_err,
        reason = "rejected abort retains the owned write plan without allocating"
    )]
    pub fn abort(
        self,
        coordinator: &mut MutationCoordinatorState,
        cache: &mut crate::MetadataCache,
    ) -> core::result::Result<(), (Error, Self)> {
        if let Err(error) = coordinator.abort_prepared(self.durable_epoch.mount, self.claim) {
            return Err((error, self));
        }
        cache.abandon_mutation();
        Ok(())
    }

    /// Starts ordered data I/O while sealing all later commit and publication states.
    /// Transfer failure or abandoned continuation retains the acquisition: the mount owner must
    /// retire mutation admission and recover the journal before admitting another commit.
    #[must_use]
    pub fn start(self) -> StorageRequestSequence<OrderedDataDurability> {
        let durable = PreparedMutationPublication {
            epoch: PreparedEpochPublication {
                claim: self.claim,
                durable_epoch: self.durable_epoch,
                checkpoint: self.checkpoint,
                version_publication: self.version_publication,
            },
            retained_file: self.retained_file,
        };
        StorageRequestSequence::new(
            self.ordered_data_writes,
            OrderedDataDurability {
                journal_writes: self.journal_writes,
                next: JournalPayloadDurability {
                    journal_target: self.journal_target,
                    commit_write: self.commit_write,
                    durable,
                },
            },
        )
    }
}

impl DurableMutation {
    /// Publishes the epoch and detached checkpoint for an ordinary receiver.
    /// # Errors
    /// Refuses a retained owner without publishing. Revoked authority, an invalid visibility
    /// lease or an unexpected successor also return the still-owned durable mutation.
    /// Refusal does not restore visibility admission or undo durable journal writes.
    #[expect(
        clippy::result_large_err,
        reason = "rejection returns owned durable state without allocating after commit"
    )]
    pub fn publish(
        self,
        visibility: super::super::VisibilityLease,
        coordinator: &mut MutationCoordinatorState,
    ) -> core::result::Result<PublishedMutation, (Error, Self)> {
        if self.0.retained_file.is_some() {
            return Err((Error::UnsupportedWriteFeature, self));
        }
        self.publish_output(visibility, coordinator)
            .map(|output| output.published)
    }

    /// Publishes using a receiver capable of accepting the sole retained file, when present.
    /// The owner is moved out exactly once and only after the matching epoch becomes visible.
    /// A mutation that does not retain a new file returns no owner, including a reclaim.
    /// # Errors
    /// Revoked authority, an invalid visibility lease or an unexpected successor leave the
    /// still-owned durable mutation available for the caller's recovery policy.
    #[expect(
        clippy::result_large_err,
        reason = "the receiver must not allocate to recover rejected durable state"
    )]
    pub fn publish_retaining(
        self,
        visibility: super::super::VisibilityLease,
        coordinator: &mut MutationCoordinatorState,
    ) -> core::result::Result<(PublishedMutation, Option<RetainedFile>), (Error, Self)> {
        self.publish_output(visibility, coordinator).map(|output| {
            let retained = output
                .owner
                .and_then(|publication| (*publication).into_owner());
            (output.published, retained)
        })
    }

    /// Binds an exact retained receiver without making the durable transaction visible.
    /// # Errors
    ///
    /// Missing or mismatched ownership returns the unchanged durable state without consuming
    /// a visibility grant. The journal is already durable and cannot be rolled back.
    #[expect(
        clippy::result_large_err,
        reason = "a receiver mismatch must return the existing durable authority without allocation"
    )]
    pub fn bind_retained_receiver(
        self,
        origin: &RetainedLinkIdentity,
    ) -> core::result::Result<DurableRetainedMutation, (Error, Self)> {
        let PreparedMutationPublication {
            epoch,
            retained_file,
        } = self.0;
        let Some(publication) = retained_file else {
            return Err((
                Error::UnsupportedWriteFeature,
                Self(PreparedMutationPublication {
                    epoch,
                    retained_file: None,
                }),
            ));
        };
        match *publication {
            RetainedPublication::Owner { file, .. } if file.matches_origin(origin) => {
                Ok(DurableRetainedMutation { epoch, file })
            }
            _ => Err((
                Error::StaleReadContext,
                Self(PreparedMutationPublication {
                    epoch,
                    retained_file: Some(publication),
                }),
            )),
        }
    }

    /// Installs the same version table and epoch regardless of the caller's output receiver.
    /// # Errors
    /// Preserves durable state on ownership, visibility grant or successor rejection.
    #[expect(
        clippy::result_large_err,
        reason = "visibility refusal returns the already-preallocated mutation unchanged"
    )]
    fn publish_output(
        self,
        visibility: super::super::VisibilityLease,
        coordinator: &mut MutationCoordinatorState,
    ) -> core::result::Result<DurablePublicationOutput, (Error, Self)> {
        let PreparedMutationPublication {
            epoch,
            retained_file,
        } = self.0;
        match epoch.publish(visibility, coordinator) {
            Ok(published) => Ok(DurablePublicationOutput {
                published,
                owner: retained_file,
            }),
            Err((error, epoch)) => Err((
                error,
                Self(PreparedMutationPublication {
                    epoch,
                    retained_file,
                }),
            )),
        }
    }
}

impl DurableRetainedMutation {
    /// Publishes the matched epoch and returns its unique owner with no optional outcome.
    /// # Errors
    ///
    /// Revoked ownership or refused visibility returns the still-owned exact durable mutation.
    #[expect(
        clippy::result_large_err,
        reason = "rejected visibility must preserve exact durable state without allocating"
    )]
    pub fn publish(
        self,
        visibility: super::super::VisibilityLease,
        coordinator: &mut MutationCoordinatorState,
    ) -> core::result::Result<(PublishedMutation, RetainedFile), (Error, Self)> {
        let Self { epoch, file } = self;
        match epoch.publish(visibility, coordinator) {
            Ok(published) => Ok((published, file)),
            Err((error, epoch)) => Err((error, Self { epoch, file })),
        }
    }
}

impl PreparedEpochPublication {
    /// Applies the preallocated version table and durable overlay together.
    /// # Errors
    /// Returns the exact prepared epoch and checkpoint on refused coordinator authority.
    #[expect(
        clippy::result_large_err,
        reason = "an unaccepted epoch must be returned without a later allocation"
    )]
    fn publish(
        self,
        visibility: super::super::VisibilityLease,
        coordinator: &mut MutationCoordinatorState,
    ) -> core::result::Result<PublishedMutation, (Error, Self)> {
        if let Err((error, version_publication)) = coordinator.publish_durable(
            visibility,
            self.claim,
            &self.durable_epoch,
            self.version_publication,
        ) {
            return Err((
                error,
                Self {
                    version_publication,
                    ..self
                },
            ));
        }
        Ok(PublishedMutation {
            epoch: self.durable_epoch,
            checkpoint: self.checkpoint,
        })
    }
}

impl CheckpointOperation {
    /// Starts checkpoint home-block I/O while sealing clean publication state.
    /// # Errors
    /// Consumes the supplied lease on either outcome. Rejection returns the checkpoint, which can
    /// start only if its matching acquisition still has unissued checkpoint authority; otherwise
    /// the mount owner must recover.
    #[expect(
        clippy::result_large_err,
        reason = "rejection preserves owned checkpoint authority without allocating after commit"
    )]
    pub fn start(
        self,
        checkpoint: super::super::CheckpointLease,
        coordinator: &MutationCoordinatorState,
    ) -> core::result::Result<StorageRequestSequence<HomeBlockDurability>, (Error, Self)> {
        if let Err(error) = coordinator.authorize_checkpoint(checkpoint, &self.checkpointed_epoch) {
            return Err((error, self));
        }
        let journal_target = self.clean_write.target();
        Ok(StorageRequestSequence::new(
            self.home_writes,
            HomeBlockDurability {
                clean_write: self.clean_write,
                journal_target,
                clean_journal: self.clean_journal,
                checkpointed_epoch: self.checkpointed_epoch,
            },
        ))
    }
}

impl CheckpointPublication {
    /// Publishes prebuilt clean journal and overlay-free epoch after the final flush.
    ///
    /// This transition performs no allocation. Rejection retains the completed checkpoint proof.
    /// # Errors
    /// Revoked authority or an unmatched checkpoint returns the error with the completed
    /// publication, including the clean journal.
    #[expect(
        clippy::result_large_err,
        reason = "rejection preserves completed checkpoint state without allocating after durability"
    )]
    pub fn publish(
        self,
        coordinator: &mut MutationCoordinatorState,
    ) -> core::result::Result<CommittedEpoch, (Error, Self)> {
        if let Err((error, clean_journal)) =
            coordinator.publish_checkpoint(&self.checkpointed_epoch, self.clean_journal)
        {
            return Err((
                error,
                Self {
                    clean_journal,
                    ..self
                },
            ));
        }
        Ok(self.checkpointed_epoch)
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures describe which storage transfer diverged from the fixture"
)]
mod storage_request_sequence_tests {
    use super::{StorageRequestSequence, StorageRequestSequenceStep};
    use crate::{
        ByteOffset, CompletedStorageTransfer, Error, Result, StorageCompletion, StorageRequest,
        StorageTarget,
    };
    use alloc::vec;

    /// Drives the same journal write with and without a preceding filesystem barrier.
    /// # Errors
    /// Returns an error if submission is missing or the exact completion is rejected.
    /// # Panics
    /// Fails if the barrier, write range, owned payload or checkpoint continuation changes.
    #[test]
    fn sequence_moves_its_final_request_before_revealing_the_continuation() -> Result<()> {
        for with_prefix in [false, true] {
            let target = StorageTarget::ExternalJournal;
            let offset = ByteOffset::new(4096);
            let buffer = vec![0x51_u8; 512];
            let payload = buffer.as_ptr();
            let terminal = StorageRequest::Write {
                target,
                offset,
                buffer,
            };
            let requests = if with_prefix {
                vec![
                    StorageRequest::Flush {
                        target: StorageTarget::Filesystem,
                    },
                    terminal,
                ]
            } else {
                vec![terminal]
            };
            let mut sequence = StorageRequestSequence::new(requests, "checkpoint");
            if with_prefix {
                let StorageRequestSequenceStep::Submit { request, suspended } = sequence.advance()
                else {
                    return Err(Error::DeviceIo);
                };
                assert!(matches!(
                    request,
                    StorageRequest::Flush {
                        target: StorageTarget::Filesystem
                    }
                ));
                sequence = suspended.complete(StorageCompletion::success(
                    CompletedStorageTransfer::from_request(request),
                    0,
                ))?;
            }
            let StorageRequestSequenceStep::Submit { request, suspended } = sequence.advance()
            else {
                return Err(Error::DeviceIo);
            };
            let StorageRequest::Write { buffer, .. } = &request else {
                return Err(Error::DeviceIo);
            };
            assert_eq!((request.target(), request.offset()), (target, Some(offset)));
            assert_eq!(buffer.as_ptr(), payload);
            assert_eq!(buffer.as_slice(), &[0x51_u8; 512]);
            let sequence = suspended.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                512,
            ))?;
            assert!(matches!(
                sequence.advance(),
                StorageRequestSequenceStep::Finished("checkpoint")
            ));
        }
        Ok(())
    }
}
