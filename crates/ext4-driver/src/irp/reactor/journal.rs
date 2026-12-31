//! Turns the needs of suspended requests into steps of the one journal writer.

use super::{
    AdmittedOperation, Barrier, CompletionReactor, OperationAdmission, ReactorState, ReactorTarget,
    WaitCondition,
};
use crate::irp::scheduler::Scheduler;
use crate::kernel::fatal::KernelWideInconsistency;
use crate::kernel::status::DriverError;
use ext4_core::{EpochSequence, Error, JournalGoal};

/// Journal progress without which a wait cannot end. `current` is the last visible epoch, which
/// a drain has to write back completely.
fn required_goal(condition: WaitCondition, current: EpochSequence) -> Option<JournalGoal> {
    match condition {
        WaitCondition::Barrier(Barrier::Journal(goal)) => Some(goal),
        WaitCondition::Barrier(
            Barrier::CheckpointDrain | Barrier::SnapshotDrain | Barrier::TrimAvailable,
        ) => Some(JournalGoal::Checkpointed(current)),
        WaitCondition::Barrier(
            Barrier::SessionDrain | Barrier::MmpRelease | Barrier::HandleRelease { .. },
        )
        | WaitCondition::SnapshotOpen => None,
    }
}

impl CompletionReactor {
    /// Starts at most one journal step. Mutations that became ready in the same turn have
    /// already joined the transaction that it commits.
    pub(super) fn maintain_journal(&self) -> bool {
        if !self.with_target(|target| matches!(target, ReactorTarget::MountedVolume(_)))
            || !self.with_scheduler(|scheduler| scheduler.journal_idle())
        {
            return false;
        }
        let draining = self.state() == ReactorState::Draining;
        let goal = self.with_scheduler(|scheduler| {
            self.with_mounted_access(|access| {
                let current = access.current_epoch_sequence();
                let waits = scheduler
                    .waiting_indices()
                    .filter_map(|index| required_goal(scheduler.wait_condition(index)?, current));
                access.next_journal_goal(waits, draining)
            })
        });
        let Some(goal) = goal else {
            return false;
        };
        let step = self.with_mounted_access(|access| {
            crate::request::operation::prepare_journal_step(goal, access)
        });
        match step {
            Ok(operation) => {
                let Some(slot) = self.with_scheduler(Scheduler::reserve_journal) else {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                };
                self.install_admitted_at(
                    slot.index(),
                    AdmittedOperation::new(operation, OperationAdmission::Device),
                );
            }
            Err(DriverError::InsufficientResources | DriverError::Core(Error::OutOfMemory)) => {
                self.with_mounted_access(|access| access.defer_journal());
                return false;
            }
            Err(_error) => {
                // The accepted changes can no longer become durable. Every waiter observes the
                // recorded volume state instead of this step's reason.
                self.with_mounted_access(|access| access.record_durability_unknown());
            }
        }
        // A started commit makes room in the running transaction, and a failure ends every wait.
        self.grant_all_available_waits();
        true
    }

    /// Whether the reactor can stop without losing an accepted change that storage could take.
    #[cfg(not(test))]
    pub(super) fn journal_settled(&self) -> bool {
        self.with_target(|target| match target {
            ReactorTarget::ControlDevice(_) => true,
            ReactorTarget::MountedVolume(binding) => {
                binding.with_access(|access| access.journal_settled())
            }
        })
    }

    /// Milliseconds until the journal needs a step that no event announces. The end of a
    /// running step is such an event.
    #[cfg(not(test))]
    pub(super) fn journal_wait(&self) -> Option<u64> {
        if !self.with_scheduler(|scheduler| scheduler.journal_idle()) {
            return None;
        }
        self.with_target(|target| match target {
            ReactorTarget::ControlDevice(_) => None,
            ReactorTarget::MountedVolume(binding) => {
                binding.with_access(|access| access.journal_wait())
            }
        })
    }
}
