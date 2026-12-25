//! The journal lane of one mount. Accepted mutations gather in the running transaction, one
//! owner at a time logs them, and a checkpoint moves the logged images to their homes.

use super::super::pending_home::{PendingHomes, PendingImage};
use super::super::transaction::{
    CommittedTransaction, HomeBlockDurability, JournalPayloadDurability, StorageRequestSequence,
};
use super::{CommittedEpoch, EpochSequence, MountIdentity, MutationCoordinatorState};
use crate::disk_format::journal::{Checkpointed, Journal, JournalCapacity, Logged};
use crate::memory::FallibleVec;
use crate::{Error, Result};
use alloc::vec::Vec;

/// How far accepted changes must get.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JournalGoal {
    /// The running transaction no longer holds those changes, so it has room again.
    Sealed(EpochSequence),
    /// A crash keeps every change up to this epoch.
    Committed(EpochSequence),
    /// Home blocks also hold those changes, and clusters freed by them can be reused.
    Checkpointed(EpochSequence),
}

/// Next step towards a journal goal.
#[derive(Debug)]
pub enum JournalWork {
    /// The goal needs no further step.
    Reached,
    /// The owner of the previous step must publish its result first.
    Busy,
    /// The caller owns the lane and must drive this commit to its publication.
    Commit(StorageRequestSequence<JournalPayloadDurability>),
    /// The caller owns the lane and must drive this checkpoint to its publication.
    Checkpoint(StorageRequestSequence<HomeBlockDurability>),
}

/// State of the log, and the owner of the next journal write.
#[derive(Debug)]
enum JournalLane {
    /// The mount has no media write authority.
    Absent,
    /// Lost media ownership ends every publication of this session.
    Fenced,
    /// Homes hold every committed change.
    Checkpointed(Journal<Checkpointed>),
    /// One transaction is on its way to the log.
    Committing {
        /// Last epoch of that transaction.
        through: EpochSequence,
    },
    /// Committed images still await their home writes.
    Logged {
        /// Log that holds them.
        journal: Journal<Logged>,
        /// Latest committed image of each block.
        homes: PendingHomes,
    },
    /// Every logged image is on its way home.
    Checkpointing {
        /// Last epoch covered by those images.
        through: EpochSequence,
    },
}

/// Journal lane and the progress of accepted epochs through it. An epoch without block images
/// counts towards none of the marks, so waiting for it means waiting for its predecessors.
#[derive(Debug)]
pub(super) struct JournalState {
    /// Sole owner of the log cursor.
    lane: JournalLane,
    /// Transaction limits of the log; absent without media write authority.
    capacity: Option<JournalCapacity>,
    /// Last epoch that installed block images.
    accepted: EpochSequence,
    /// Last epoch of the newest transaction that left memory. Later images are still running.
    sealed: EpochSequence,
    /// Last epoch whose commit record is durable.
    committed: EpochSequence,
    /// Last epoch whose homes are durable.
    checkpointed: EpochSequence,
    /// Distinct blocks of the running transaction.
    running: usize,
}

impl JournalState {
    /// Separate freed runs that a checkpoint should clear before their list becomes costly to
    /// extend.
    const RELEASED_RUNS: usize = 4096;

    /// Starts with every mounted home current.
    /// # Errors
    /// Returns invalid ring or descriptor geometry.
    pub(super) fn new(journal: Option<Journal<Checkpointed>>, at: EpochSequence) -> Result<Self> {
        Ok(Self {
            capacity: journal.as_ref().map(Journal::capacity).transpose()?,
            lane: journal.map_or(JournalLane::Absent, JournalLane::Checkpointed),
            accepted: at,
            sealed: at,
            committed: at,
            checkpointed: at,
            running: 0,
        })
    }

    /// Ends every publication of this session.
    pub(super) fn fence(&mut self) {
        self.lane = JournalLane::Fenced;
    }

    /// Whether media ownership was lost.
    pub(super) const fn is_fenced(&self) -> bool {
        matches!(self.lane, JournalLane::Fenced)
    }

    /// Last epoch that belongs to a sealed transaction.
    pub(super) const fn sealed(&self) -> EpochSequence {
        self.sealed
    }

    /// Transaction limits of a writable session.
    /// # Errors
    /// Returns write protection for a session without a journal.
    pub(super) fn capacity(&self) -> Result<JournalCapacity> {
        self.capacity.ok_or(Error::ReadOnlyFilesystem)
    }

    /// Whether no accepted change awaits a commit or a checkpoint.
    pub(super) fn is_idle(&self) -> bool {
        self.accepted <= self.checkpointed
            && matches!(
                self.lane,
                JournalLane::Absent | JournalLane::Checkpointed(_)
            )
    }

    /// Whether a goal is already met.
    fn has_reached(&self, goal: JournalGoal) -> bool {
        match goal {
            JournalGoal::Sealed(epoch) => epoch.min(self.accepted) <= self.sealed,
            JournalGoal::Committed(epoch) => epoch.min(self.accepted) <= self.committed,
            JournalGoal::Checkpointed(epoch) => epoch.min(self.accepted) <= self.checkpointed,
        }
    }

    /// Size of the running transaction after more images join it. `None` asks for a commit
    /// first. A mutation above the shared limit still gets a transaction of its own.
    /// # Errors
    /// Rejects a mutation that no transaction of this log can hold.
    pub(super) fn joined_size(
        &self,
        current: &CommittedEpoch,
        blocks: impl ExactSizeIterator<Item = crate::disk::block::BlockAddress>,
    ) -> Result<Option<usize>> {
        let capacity = self.capacity()?;
        capacity.require_transaction(blocks.len())?;
        let added = blocks
            .filter(|block| {
                current
                    .homes
                    .get(*block)
                    .is_none_or(|image| image.since() <= self.sealed)
            })
            .count();
        let joined = self
            .running
            .checked_add(added)
            .ok_or(Error::ArithmeticOverflow)?;
        Ok(
            (self.running == 0 || joined <= capacity.shared_transaction_images()?)
                .then_some(joined),
        )
    }

    /// Records the images of one accepted epoch.
    pub(super) fn accept(&mut self, epoch: EpochSequence, running: usize) {
        self.accepted = epoch;
        self.running = running;
    }

    /// Goal that size alone justifies, without any waiting caller. A commit starts at half of
    /// the shared limit, so that mutations can keep joining the next transaction meanwhile.
    /// # Errors
    /// Returns invalid block geometry.
    fn pressure(&self, current: &CommittedEpoch) -> Result<Option<JournalGoal>> {
        let Some(capacity) = self.capacity else {
            return Ok(None);
        };
        if current.releases.len() >= Self::RELEASED_RUNS {
            return Ok(Some(JournalGoal::Checkpointed(self.accepted)));
        }
        Ok(
            (self.running >= capacity.shared_transaction_images()?.div_ceil(2)
                && self.running != 0)
                .then_some(JournalGoal::Committed(self.accepted)),
        )
    }

    /// Prepares the next step and hands the lane to it. A failure leaves the lane unchanged.
    /// # Errors
    /// Returns an unwritable session, invalid geometry, serialization or allocation failures.
    fn advance(&mut self, goal: JournalGoal, current: &CommittedEpoch) -> Result<JournalWork> {
        let checkpoint = match goal {
            JournalGoal::Sealed(_) | JournalGoal::Committed(_) => false,
            JournalGoal::Checkpointed(epoch) => epoch.min(self.accepted) <= self.committed,
        };
        let (prepared, homes) = match &self.lane {
            JournalLane::Absent => return Err(Error::ReadOnlyFilesystem),
            JournalLane::Fenced => return Err(Error::MmpOwnershipLost),
            JournalLane::Committing { .. } | JournalLane::Checkpointing { .. } => {
                return Ok(JournalWork::Busy);
            }
            JournalLane::Checkpointed(journal) => {
                let images = self.running_images(current)?;
                (
                    journal.prepare_commit(&images)?,
                    PendingHomes::settled(self.checkpointed).with_installed(images)?,
                )
            }
            JournalLane::Logged { journal, homes } => {
                let images = if checkpoint {
                    Vec::new()
                } else {
                    self.running_images(current)?
                };
                let extended = if checkpoint {
                    None
                } else {
                    journal.extend(&images)?
                };
                let Some(prepared) = extended else {
                    let through = self.committed;
                    let sequence = StorageRequestSequence::home_checkpoint(
                        journal.prepare_checkpoint(homes.iter())?,
                        current.mount,
                        through,
                    );
                    self.lane = JournalLane::Checkpointing { through };
                    return Ok(JournalWork::Checkpoint(sequence));
                };
                (prepared, homes.with_installed(images)?)
            }
        };
        let through = self.accepted;
        let sequence = StorageRequestSequence::log_commit(prepared, homes, current.mount, through)?;
        self.lane = JournalLane::Committing { through };
        self.sealed = through;
        self.running = 0;
        Ok(JournalWork::Commit(sequence))
    }

    /// Shares the current images of the running transaction in address order.
    /// # Errors
    /// Returns allocation or reference exhaustion.
    fn running_images(&self, current: &CommittedEpoch) -> Result<Vec<PendingImage>> {
        let mut images = Vec::new();
        images
            .try_reserve_exact(self.running)
            .map_err(|_| Error::OutOfMemory)?;
        for image in current
            .homes
            .iter()
            .filter(|image| image.since() > self.sealed)
        {
            images.try_push(image.acquire()?)?;
        }
        Ok(images)
    }

    /// Installs the log state of a durable commit record.
    /// # Errors
    /// Rejects a transaction that does not own the lane.
    fn finish_commit(
        &mut self,
        through: EpochSequence,
        journal: Journal<Logged>,
        homes: PendingHomes,
    ) -> Result<()> {
        if !matches!(self.lane, JournalLane::Committing { through: owner } if owner == through) {
            return Err(Error::ClusterReferenceConflict);
        }
        self.lane = JournalLane::Logged { journal, homes };
        self.committed = through;
        Ok(())
    }

    /// Whether this checkpoint still owns the lane.
    fn is_checkpointing(&self, through: EpochSequence) -> bool {
        matches!(self.lane, JournalLane::Checkpointing { through: owner } if owner == through)
    }

    /// Copies the cursor of a drained log.
    /// # Errors
    /// Returns a conflict while any change awaits storage, or snapshot allocation failure.
    fn drained(&self) -> Result<Journal<Checkpointed>> {
        match &self.lane {
            JournalLane::Checkpointed(journal) if self.is_idle() => journal.try_clone(),
            _ => Err(Error::ClusterReferenceConflict),
        }
    }
}

impl MutationCoordinatorState {
    /// Prepares the next step towards a goal and gives the caller the journal lane for it.
    /// Reaching a goal can take several steps. If the caller drops a step or its transfer
    /// fails, no later change of this session can become durable; the mount must recover.
    /// # Errors
    /// Rejects lost media ownership, a read-only session or an epoch that is not current.
    /// Serialization and allocation can also fail; the lane then stays available.
    pub fn advance_journal(
        &mut self,
        goal: JournalGoal,
        current: &CommittedEpoch,
    ) -> Result<JournalWork> {
        self.require_session_authority()?;
        if self.epoch != current.publication_id() {
            return Err(Error::StaleReadContext);
        }
        if self.journal.has_reached(goal) {
            return Ok(JournalWork::Reached);
        }
        self.journal.advance(goal, current)
    }

    /// Whether storage already holds what a goal asks for.
    #[must_use]
    pub fn has_reached(&self, goal: JournalGoal) -> bool {
        self.journal.has_reached(goal)
    }

    /// Goal that the amount of accepted work alone justifies.
    /// # Errors
    /// Returns invalid block geometry.
    pub fn journal_pressure(&self, current: &CommittedEpoch) -> Result<Option<JournalGoal>> {
        self.journal.pressure(current)
    }

    /// Whether no accepted change, data write or journal step is outstanding.
    #[must_use]
    pub fn publication_is_idle(&self) -> bool {
        self.writers == 0 && self.journal.is_idle()
    }

    /// Snapshots the idle journal for an operation whose host has drained the session.
    /// # Errors
    /// Returns revoked ownership, a busy or absent journal, or snapshot allocation failure.
    pub(in crate::volume) fn drained_journal(&self) -> Result<Journal<Checkpointed>> {
        self.require_session_authority()?;
        if self.writers != 0 {
            return Err(Error::ClusterReferenceConflict);
        }
        self.journal.drained()
    }

    /// Makes a durable transaction the replay predecessor of the next one.
    /// # Errors
    /// Rejects lost ownership and a transaction that does not own this lane.
    pub(in crate::volume) fn publish_commit(
        &mut self,
        transaction: CommittedTransaction,
    ) -> Result<()> {
        self.require_session_authority()?;
        let (mount, through, journal, homes) = transaction.into_parts();
        if self.mount() != mount {
            return Err(Error::ClusterReferenceConflict);
        }
        self.journal.finish_commit(through, journal, homes)
    }

    /// Checks that a completed checkpoint owns the lane and that its successor can follow.
    /// # Errors
    /// Rejects lost ownership, a foreign checkpoint or an epoch that is not current.
    pub(in crate::volume) fn require_checkpoint(
        &self,
        mount: MountIdentity,
        through: EpochSequence,
        current: &CommittedEpoch,
    ) -> Result<()> {
        self.require_session_authority()?;
        if self.mount() != mount || !self.journal.is_checkpointing(through) {
            return Err(Error::ClusterReferenceConflict);
        }
        if self.epoch != current.publication_id() {
            return Err(Error::StaleReadContext);
        }
        Ok(())
    }

    /// Installs a checkpoint that passed [`Self::require_checkpoint`] in the same step.
    pub(in crate::volume) fn publish_checkpoint(
        &mut self,
        through: EpochSequence,
        journal: Journal<Checkpointed>,
        successor: &CommittedEpoch,
    ) {
        self.journal.lane = JournalLane::Checkpointed(journal);
        self.journal.checkpointed = through;
        self.epoch = successor.publication_id();
        // The checkpoint lets the allocator hand the tail block to another owner.
        self.ordered_tail = None;
    }
}
