//! Acceptance of mutations, and the choice of when the journal makes them durable.

use super::{EpochPublicationSlot, VolumeRuntime};
use crate::kernel::fatal::KernelWideInconsistency;
use crate::kernel::status::DriverResult;
use crate::kernel::time::monotonic_millis;
use ext4_core::{
    Acceptance, CheckpointPublication, CommittedTransaction, DataWriteLease, EpochSequence, Error,
    JournalGoal, JournalWork, ReservedMutation, RetainedLinkIdentity, RetainedNode, WriteAdmission,
    WrittenMutation,
};

/// Clock of the journal writer. Waiting callers and a large transaction do not wait for it.
#[derive(Debug)]
pub(super) enum JournalSchedule {
    /// Accepted changes still reach the journal.
    Running {
        /// Boot-relative time of the next step that nobody asked for.
        deadline_ms: Option<u64>,
        /// End of the pause after a step found no memory.
        retry_ms: Option<u64>,
    },
    /// The state of the medium is unknown, so writing more of the log could hide a lost change
    /// from recovery.
    Halted,
}

impl JournalSchedule {
    /// A change that nobody waits for reaches the journal within this time.
    const INTERVAL_MS: u64 = 5000;
    /// Exhausted kernel memory needs time to return, and other work must run meanwhile.
    const RETRY_MS: u64 = 10;

    /// Starts without accepted changes.
    pub(super) const fn new() -> Self {
        Self::Running {
            deadline_ms: None,
            retry_ms: None,
        }
    }

    /// The first change fixes the deadline for all that follow it.
    fn arm(&mut self, now_ms: u64) {
        if let Self::Running { deadline_ms, .. } = self
            && deadline_ms.is_none()
        {
            *deadline_ms = Some(now_ms.saturating_add(Self::INTERVAL_MS));
        }
    }

    /// Ends the current interval because no accepted change depends on it any more.
    fn disarm(&mut self) {
        if let Self::Running { deadline_ms, .. } = self {
            *deadline_ms = None;
        }
    }

    /// Delays the next step.
    fn defer(&mut self, now_ms: u64) {
        if let Self::Running { retry_ms, .. } = self {
            *retry_ms = Some(now_ms.saturating_add(Self::RETRY_MS));
        }
    }

    /// Whether a step may start now, and whether the interval has ended. An elapsed pause is
    /// cleared, so [`Self::wait`] cannot keep returning zero for it.
    fn poll(&mut self, now_ms: u64) -> Option<bool> {
        let Self::Running {
            deadline_ms,
            retry_ms,
        } = self
        else {
            return None;
        };
        if retry_ms.is_some_and(|retry| now_ms < retry) {
            return None;
        }
        *retry_ms = None;
        Some(deadline_ms.is_some_and(|deadline| deadline <= now_ms))
    }

    /// Time until the next poll can choose a step on its own.
    fn wait(&self, now_ms: u64) -> Option<u64> {
        match self {
            Self::Running {
                deadline_ms,
                retry_ms,
            } => retry_ms
                .or(*deadline_ms)
                .map(|wakeup| wakeup.saturating_sub(now_ms)),
            Self::Halted => None,
        }
    }
}

/// Earliest epochs that suspended callers still need.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct JournalDemand {
    /// Epoch that must survive a crash.
    committed: Option<EpochSequence>,
    /// Epoch whose home blocks must be current.
    checkpointed: Option<EpochSequence>,
}

impl JournalDemand {
    /// Adds one unmet goal.
    fn add(&mut self, goal: JournalGoal) {
        let (field, epoch) = match goal {
            // Only the start of a commit empties the running transaction.
            JournalGoal::Sealed(epoch) | JournalGoal::Committed(epoch) => {
                (&mut self.committed, epoch)
            }
            JournalGoal::Checkpointed(epoch) => (&mut self.checkpointed, epoch),
        };
        *field = Some(field.map_or(epoch, |earliest| earliest.min(epoch)));
    }

    /// The checkpoint goes first. New changes would otherwise let commits postpone it forever,
    /// whereas a checkpoint of later epochs has to commit them on its way.
    fn goal(self) -> Option<JournalGoal> {
        self.checkpointed
            .map(JournalGoal::Checkpointed)
            .or(self.committed.map(JournalGoal::Committed))
    }
}

/// Outcome of joining the running transaction.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "a mutation refused for lack of room must be returned whole, and boxing it could itself run out of memory"
)]
pub(crate) enum MutationAcceptance<T> {
    /// The successor epoch is current.
    Accepted(T),
    /// Another commit has to start before the transaction has room.
    Full {
        /// Unchanged mutation.
        mutation: WrittenMutation,
        /// Permission that the finished data writes still hold.
        lease: DataWriteLease,
        /// Unused epoch storage.
        slot: EpochPublicationSlot,
    },
}

impl VolumeRuntime {
    /// Prepares ordered data writes of a mutation that holds all of its intents.
    /// # Errors
    /// Rejects lost ownership, an unreliable volume, a plan superseded since resolution, a
    /// foreign receiver, or exhausted memory. No failure leaves an effect on the medium.
    pub(crate) fn prepare_mutation_writes(
        &mut self,
        reserved: ReservedMutation,
        receiver: Option<&RetainedLinkIdentity>,
    ) -> DriverResult<WriteAdmission> {
        self.require_media_ownership()?;
        self.failure.authorize_mutation()?;
        Ok(reserved.prepare_writes(
            receiver,
            &mut self.coordinator,
            self.epochs.current(),
            &mut self.metadata_cache,
        )?)
    }

    /// Returns the permission of data writes that no accepted mutation will describe.
    pub(crate) fn abandon_writes(&mut self, lease: DataWriteLease) {
        if self.coordinator.abandon_writes(lease).is_err() {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
    }

    /// Makes a mutation visible and puts it into the running transaction.
    /// # Errors
    /// Rejects lost ownership, an unreliable volume, changed dependencies, or exhausted memory
    /// and accounting. The current epoch then stays in place, and the lease is returned.
    pub(crate) fn accept_mutation(
        &mut self,
        mutation: WrittenMutation,
        lease: DataWriteLease,
        slot: EpochPublicationSlot,
    ) -> DriverResult<MutationAcceptance<Option<RetainedNode>>> {
        let authority = self
            .require_media_ownership()
            .and_then(|()| self.failure.authorize_mutation());
        if let Err(error) = authority {
            self.abandon_writes(lease);
            return Err(error);
        }
        let accepted = match mutation.accept(lease, &mut self.coordinator, self.epochs.current())? {
            Acceptance::Accepted(accepted) => accepted,
            Acceptance::Full { mutation, lease } => {
                return Ok(MutationAcceptance::Full {
                    mutation,
                    lease,
                    slot,
                });
            }
        };
        self.metadata_cache.publish(&accepted.epoch);
        self.epochs.publish(slot, accepted.epoch);
        self.journal.arm(monotonic_millis());
        Ok(MutationAcceptance::Accepted(accepted.retained))
    }

    /// Whether storage already holds what a goal asks for.
    pub(crate) fn has_reached(&self, goal: JournalGoal) -> bool {
        self.coordinator.has_reached(goal)
    }

    /// Goal that covers every change accepted so far.
    fn checkpoint_everything(&self) -> JournalGoal {
        JournalGoal::Checkpointed(self.epochs.current().sequence())
    }

    /// Whether no accepted change waits for storage, or none can reach it any more.
    pub(crate) fn journal_settled(&self) -> bool {
        matches!(self.journal, JournalSchedule::Halted)
            || self.authorize_ownership().is_err()
            || self.has_reached(self.checkpoint_everything())
    }

    /// Chooses what the idle journal writer has to work towards now. `draining` requests a
    /// checkpoint of everything because the volume is about to stop.
    pub(crate) fn next_journal_goal(
        &mut self,
        waits: impl Iterator<Item = JournalGoal>,
        draining: bool,
    ) -> Option<JournalGoal> {
        if self.journal_settled() {
            return None;
        }
        let due = self.journal.poll(monotonic_millis())?;
        let mut demand = JournalDemand::default();
        for goal in waits.filter(|goal| !self.coordinator.has_reached(*goal)) {
            demand.add(goal);
        }
        let everything = self.checkpoint_everything();
        demand
            .goal()
            .or(draining.then_some(everything))
            .or_else(|| self.coordinator.journal_pressure(self.epochs.current()))
            .or_else(|| {
                let current = self.epochs.current().sequence();
                due.then(|| {
                    if self.has_reached(JournalGoal::Sealed(current)) {
                        everything
                    } else {
                        JournalGoal::Committed(current)
                    }
                })
            })
            .filter(|goal| !self.has_reached(*goal))
    }

    /// Takes the journal lane for the next step towards a goal from
    /// [`Self::next_journal_goal`].
    /// # Errors
    /// Exhausted memory leaves the lane available. Every other failure ends the journal.
    pub(crate) fn advance_journal(&mut self, goal: JournalGoal) -> DriverResult<JournalWork> {
        self.require_media_ownership()?;
        let work = self
            .coordinator
            .advance_journal(goal, self.epochs.current())?;
        if self.has_reached(JournalGoal::Sealed(self.epochs.current().sequence())) {
            self.journal.disarm();
        }
        Ok(work)
    }

    /// Pauses the journal writer after memory was exhausted.
    pub(crate) fn defer_journal(&mut self) {
        self.journal.defer(monotonic_millis());
    }

    /// Time until the idle journal writer has to choose a step again.
    #[cfg(not(test))]
    pub(crate) fn journal_wait(&self) -> Option<u64> {
        if self.journal_settled() {
            return None;
        }
        self.journal.wait(monotonic_millis())
    }

    /// Lets waiting callers rely on a durable commit record.
    /// # Errors
    /// Returns lost ownership; recovery still finds the transaction.
    pub(crate) fn publish_commit(&mut self, transaction: CommittedTransaction) -> DriverResult<()> {
        self.require_media_ownership()?;
        if let Err(error) = transaction.publish(&mut self.coordinator) {
            return Err(self.reject_publication(error).into());
        }
        self.journal.arm(monotonic_millis());
        Ok(())
    }

    /// Installs an epoch without the images and releases that reached their homes. Exhausted
    /// memory returns the checkpoint for another attempt.
    /// # Errors
    /// Returns lost ownership without retiring any image.
    pub(crate) fn publish_checkpoint(
        &mut self,
        checkpoint: CheckpointPublication,
    ) -> DriverResult<Option<CheckpointPublication>> {
        self.require_media_ownership()?;
        let Ok(slot) = self.epochs.reserve_slot() else {
            return Ok(Some(checkpoint));
        };
        let epoch = match checkpoint.publish(&mut self.coordinator, self.epochs.current()) {
            Ok(epoch) => epoch,
            Err((Error::OutOfMemory, checkpoint)) => return Ok(Some(checkpoint)),
            Err((error, _checkpoint)) => return Err(self.reject_publication(error).into()),
        };
        self.metadata_cache.publish(&epoch);
        self.epochs.publish(slot, epoch);
        if self.has_reached(self.checkpoint_everything()) {
            self.journal.disarm();
        }
        Ok(None)
    }

    /// Publishes mount keys without waiting for the journal, which never contains them.
    /// # Errors
    /// Rejects lost ownership, an unreliable volume, a changed key set or exhausted memory
    /// without changing the visible keys.
    pub(crate) fn publish_keys(
        &mut self,
        change: ext4_core::ReservedKeyChange,
        slot: EpochPublicationSlot,
    ) -> DriverResult<()> {
        self.require_media_ownership()?;
        self.failure.authorize_mutation()?;
        let epoch = change.publish(&mut self.coordinator, self.epochs.current())?;
        self.metadata_cache.publish(&epoch);
        self.names.publish(crate::namespace::NameChange::Invalidate);
        self.epochs.publish(slot, epoch);
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "each test below reports a wrong schedule decision to the harness, which is its only caller"
)]
mod tests {
    use super::JournalSchedule;

    #[test]
    fn later_changes_do_not_postpone_the_first_one() {
        let mut schedule = JournalSchedule::new();
        assert_eq!(schedule.wait(0), None);
        schedule.arm(10);
        let due = 10 + JournalSchedule::INTERVAL_MS;
        schedule.arm(due - 1);
        assert_eq!(schedule.wait(due - 1), Some(1));
        assert_eq!(schedule.poll(due - 1), Some(false));
        assert_eq!(schedule.poll(due), Some(true));
        schedule.disarm();
        assert_eq!(schedule.poll(due), Some(false));
        assert_eq!(schedule.wait(due), None);
    }

    #[test]
    fn exhausted_memory_delays_even_a_due_step() {
        let mut schedule = JournalSchedule::new();
        schedule.arm(0);
        let due = JournalSchedule::INTERVAL_MS;
        schedule.defer(due);
        assert_eq!(schedule.poll(due), None);
        assert_eq!(schedule.wait(due), Some(JournalSchedule::RETRY_MS));
        assert_eq!(schedule.poll(due + JournalSchedule::RETRY_MS), Some(true));
        schedule = JournalSchedule::Halted;
        schedule.arm(due);
        assert_eq!(schedule.poll(u64::MAX), None);
        assert_eq!(schedule.wait(due), None);
    }
}
