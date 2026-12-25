//! The volume's only journal writer. It commits accepted mutations and checkpoints their images,
//! independently of the requests that accepted or await them.

use super::*;
use crate::kernel::fatal::KernelWideInconsistency;
use ext4_core::{
    CheckpointPublication, CleanJournalDurability, CommitDurability, CommitRecordPhase,
    CommittedTransaction, HomeBlockCompletion, HomeBlockDurability, JournalGoal,
    JournalPayloadDurability, JournalWork, PendingStorageTransfer, StorageCompletion,
    StorageRequestSequence, StorageRequestSequenceStep,
};

/// The exact next media command or the independently verified durability result.
enum DurabilityStep<Phase, Done> {
    /// Command to submit, and the phase that owns its completion.
    Submit(StorageRequest, Phase),
    /// Every ordered transfer returned.
    Finished(Done),
}

/// Outstanding transfer of a commit. Each phase retains the next one until all of its own
/// transfers return.
#[derive(Debug)]
enum CommitPhase {
    /// Log blocks before the payload barrier.
    PayloadWrite {
        /// Every lower owner must return before continuing to any intervening fence.
        pending: ext4_core::PendingWrites<JournalPayloadDurability>,
    },
    /// Fences the filesystem before an external log or protects a relocated replay tail.
    PayloadFence {
        /// Transfers admitted only once this fence is durable.
        pending: PendingStorageTransfer<StorageRequestSequence<JournalPayloadDurability>>,
    },
    /// The payload must be durable before the commit record is written.
    PayloadFlush {
        /// Commit record released for submission by this flush.
        pending: PendingStorageTransfer<CommitRecordPhase>,
    },
    /// The commit record is being written, but is not yet durable.
    RecordWrite {
        /// Journal flush to issue once the record write completes.
        pending: PendingStorageTransfer<CommitDurability>,
    },
    /// The final flush makes the transaction survive a crash.
    RecordFlush {
        /// Proof of durability becomes available only on successful completion.
        pending: ext4_core::PendingCommitDurability,
    },
}

impl CommitPhase {
    /// Explicit fences in the payload plan separate independent write groups.
    fn payload(
        sequence: StorageRequestSequence<JournalPayloadDurability>,
    ) -> (StorageRequest, Self) {
        match sequence.advance() {
            StorageRequestSequenceStep::Submit { request, suspended } => {
                let phase = if matches!(request, StorageRequest::Flush { .. }) {
                    Self::PayloadFence { pending: suspended }
                } else {
                    Self::PayloadWrite {
                        pending: suspended.into(),
                    }
                };
                (request, phase)
            }
            StorageRequestSequenceStep::Finished(next) => {
                let (request, pending) = next.submit();
                (request, Self::PayloadFlush { pending })
            }
        }
    }

    /// Consumes exactly one matching transfer and advances the ordered journal protocol.
    /// # Errors
    /// Rejects a foreign/short transfer or a failed write or barrier.
    fn complete(
        self,
        completion: StorageCompletion,
    ) -> ext4_core::Result<DurabilityStep<Self, CommittedTransaction>> {
        let (request, phase) = match self {
            Self::PayloadWrite { pending } => Self::payload(pending.complete(completion)?),
            Self::PayloadFence { pending } => Self::payload(pending.complete(completion)?),
            Self::PayloadFlush { pending } => {
                let (request, pending) = pending.complete(completion)?.submit();
                (request, Self::RecordWrite { pending })
            }
            Self::RecordWrite { pending } => {
                let (request, pending) = pending.complete(completion)?.submit();
                (request, Self::RecordFlush { pending })
            }
            Self::RecordFlush { pending } => {
                return Ok(DurabilityStep::Finished(pending.complete(completion)?));
            }
        };
        Ok(DurabilityStep::Submit(request, phase))
    }
}

/// Outstanding transfer of a checkpoint. The logged images stay replayable until the last one.
#[derive(Debug)]
enum CheckpointPhase {
    /// Logged blocks are being copied to their home locations.
    HomeWrite {
        /// Remaining home writes and the filesystem barrier that follows them.
        pending: ext4_core::PendingWrites<HomeBlockDurability>,
    },
    /// The filesystem must make all home writes durable before the journal can be cleared.
    HomeFlush {
        /// Publication or retirement is sealed until the filesystem confirms home writes.
        pending: PendingStorageTransfer<HomeBlockCompletion>,
    },
    /// The clean journal superblock is being written.
    CleanWrite {
        /// Final journal flush to submit after the clean record is accepted.
        pending: PendingStorageTransfer<CleanJournalDurability>,
    },
    /// The journal flush must complete before the log can be reused.
    CleanFlush {
        /// Successful completion yields the checkpoint publication, not another write.
        pending: ext4_core::PendingCleanJournalDurability,
    },
}

impl CheckpointPhase {
    /// Writes every pending home block before asking for filesystem durability.
    fn home(sequence: StorageRequestSequence<HomeBlockDurability>) -> (StorageRequest, Self) {
        match sequence.advance() {
            StorageRequestSequenceStep::Submit { request, suspended } => (
                request,
                Self::HomeWrite {
                    pending: suspended.into(),
                },
            ),
            StorageRequestSequenceStep::Finished(next) => {
                let (request, pending) = next.submit();
                (request, Self::HomeFlush { pending })
            }
        }
    }

    /// Whether the log still holds every image that this checkpoint writes home.
    const fn log_is_intact(&self) -> bool {
        matches!(self, Self::HomeWrite { .. } | Self::HomeFlush { .. })
    }

    /// Consumes one exact home or journal-clear completion.
    /// # Errors
    /// A wrong, short or failed transfer cannot retire the logged images.
    fn complete(
        self,
        completion: StorageCompletion,
    ) -> ext4_core::Result<DurabilityStep<Self, CheckpointPublication>> {
        let (request, phase) = match self {
            Self::HomeWrite { pending } => Self::home(pending.complete(completion)?),
            Self::HomeFlush { pending } => {
                let retire = match pending.complete(completion)? {
                    HomeBlockCompletion::Checkpointed(publication) => {
                        return Ok(DurabilityStep::Finished(publication));
                    }
                    HomeBlockCompletion::Retire(retire) => retire,
                };
                let (request, pending) = retire.submit();
                (request, Self::CleanWrite { pending })
            }
            Self::CleanWrite { pending } => {
                let (request, pending) = pending.complete(completion)?.submit();
                (request, Self::CleanFlush { pending })
            }
            Self::CleanFlush { pending } => {
                return Ok(DurabilityStep::Finished(pending.complete(completion)?));
            }
        };
        Ok(DurabilityStep::Submit(request, phase))
    }
}

/// Progress of the one step that owns the journal lane.
#[derive(Debug)]
enum JournalState {
    /// Prepared step whose first command has not been issued.
    Prepared(JournalWork),
    /// A commit transfer is outstanding.
    Commit(CommitPhase),
    /// A checkpoint transfer is outstanding.
    Checkpoint(CheckpointPhase),
    /// The checkpoint is durable, but its epoch needs memory that was not available.
    Publishing(CheckpointPublication),
    /// The lane has been returned, or the volume state records why it cannot be.
    Terminal,
}

/// One journal step without a request of its own.
#[derive(Debug)]
struct JournalOperation {
    /// Validated mounted lower devices.
    devices: MountedStorageRoute,
    /// Sole owner of the current transfer and its successor.
    state: JournalState,
}

/// Takes the journal lane for the next step towards an unmet goal.
/// # Errors
/// Exhausted memory leaves the lane free for another attempt. Any other failure means that
/// accepted changes cannot reach storage.
pub(crate) fn prepare_journal_step(
    goal: JournalGoal,
    access: &mut MountedVolumeAccess<'_>,
) -> DriverResult<Box<dyn CompletionOperation>> {
    // The allocation precedes the closure, so nothing can fail after the lane is taken.
    let operation = memory::boxed_try_with(|| {
        let devices = access.storage_route();
        match access.advance_journal(goal)? {
            work @ (JournalWork::Commit(_) | JournalWork::Checkpoint(_)) => Ok(JournalOperation {
                devices,
                state: JournalState::Prepared(work),
            }),
            // The caller chose an unmet goal while no other step was outstanding.
            JournalWork::Reached | JournalWork::Busy => {
                Err(DriverError::InternalInvariantViolation)
            }
        }
    })?;
    Ok(operation)
}

impl JournalOperation {
    /// Stores the phase that owns a command and issues it.
    fn submit(
        mut self: Box<Self>,
        request: StorageRequest,
        state: JournalState,
    ) -> OperationTransition {
        self.state = state;
        OperationTransition::SubmitLower {
            devices: self.devices,
            request,
            suspended: self,
        }
    }

    /// Advances a commit by one returned transfer.
    fn advance_commit(
        self: Box<Self>,
        phase: CommitPhase,
        completion: StorageCompletion,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let published = match phase.complete(completion) {
            Ok(DurabilityStep::Submit(request, phase)) => {
                return self.submit(request, JournalState::Commit(phase));
            }
            Ok(DurabilityStep::Finished(transaction)) => access.publish_commit(transaction),
            Err(error) => Err(error.into()),
        };
        if published.is_err() {
            // Whether recovery finds this transaction depends on writes that did not return.
            access.record_durability_unknown();
        }
        OperationTransition::Retired
    }

    /// Advances a checkpoint by one returned transfer.
    fn advance_checkpoint(
        self: Box<Self>,
        phase: CheckpointPhase,
        completion: StorageCompletion,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let intact = phase.log_is_intact();
        match phase.complete(completion) {
            Ok(DurabilityStep::Submit(request, phase)) => {
                self.submit(request, JournalState::Checkpoint(phase))
            }
            Ok(DurabilityStep::Finished(checkpoint)) => self.publish_checkpoint(checkpoint, access),
            Err(_) if intact => {
                // Recovery replays the images, so committed data stays readable. Changes that
                // were accepted after the last commit cannot follow them any more.
                access.record_durable_abort();
                OperationTransition::Retired
            }
            Err(_) => {
                access.record_durability_unknown();
                OperationTransition::Retired
            }
        }
    }

    /// Returns the lane once the epoch without logged images can be allocated.
    fn publish_checkpoint(
        mut self: Box<Self>,
        checkpoint: CheckpointPublication,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        match access.publish_checkpoint(checkpoint) {
            Ok(None) => OperationTransition::Retired,
            Ok(Some(checkpoint)) => {
                self.state = JournalState::Publishing(checkpoint);
                OperationTransition::DeferOperation { suspended: self }
            }
            Err(_) => {
                access.record_durability_unknown();
                OperationTransition::Retired
            }
        }
    }
}

impl MountedVolumeOperation for JournalOperation {
    fn mounted_transfers(&mut self) -> Option<&mut dyn ext4_core::TransferGroup> {
        match &mut self.state {
            JournalState::Commit(CommitPhase::PayloadWrite { pending }) => Some(pending),
            JournalState::Checkpoint(CheckpointPhase::HomeWrite { pending }) => Some(pending),
            _ => None,
        }
    }

    fn advance_mounted(
        mut self: Box<Self>,
        event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let state = core::mem::replace(&mut self.state, JournalState::Terminal);
        match (state, event.into_dispatch()) {
            (JournalState::Prepared(JournalWork::Commit(sequence)), DispatchEvent::Admitted) => {
                let (request, phase) = CommitPhase::payload(sequence);
                self.submit(request, JournalState::Commit(phase))
            }
            (
                JournalState::Prepared(JournalWork::Checkpoint(sequence)),
                DispatchEvent::Admitted,
            ) => {
                let (request, phase) = CheckpointPhase::home(sequence);
                self.submit(request, JournalState::Checkpoint(phase))
            }
            (JournalState::Commit(phase), DispatchEvent::StorageCompleted(completion)) => {
                self.advance_commit(phase, completion, access)
            }
            (JournalState::Checkpoint(phase), DispatchEvent::StorageCompleted(completion)) => {
                self.advance_checkpoint(phase, completion, access)
            }
            (JournalState::Publishing(checkpoint), DispatchEvent::Admitted) => {
                self.publish_checkpoint(checkpoint, access)
            }
            // This operation has no request to cancel and asks for no grant.
            _ => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
        }
    }

    fn record_mounted_storage_failure(
        &mut self,
        failure: StorageFailureClass,
        access: &mut MountedVolumeAccess<'_>,
    ) {
        match failure {
            StorageFailureClass::ReadUnreliable => access.record_read_unreliable(),
            StorageFailureClass::DurabilityUnknown { .. } => access.record_durability_unknown(),
            // The completion that follows knows whether the log is still intact.
            StorageFailureClass::Terminal => {}
        }
    }
}
