//! The journal lane of one mount. Accepted mutations gather in the running transaction, one
//! owner at a time logs them, and a checkpoint moves the logged images to their homes.

use super::super::pending_home::{PendingHomes, PendingImage};
use super::super::transaction::{
    CommittedTransaction, HomeBlockDurability, JournalPayloadDurability, StorageRequestSequence,
};
use super::{CommittedEpoch, EpochSequence, MountIdentity, MutationCoordinatorState};
use crate::disk_format::journal::fast_commit::DeltaBatch;
use crate::disk_format::journal::{Checkpointed, Journal, JournalCapacity, LoggedJournal};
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
        journal: LoggedJournal,
        /// Latest committed image of each block.
        homes: PendingHomes,
    },
    /// Every logged image is on its way home.
    Checkpointing {
        /// Last epoch covered by those images.
        through: EpochSequence,
    },
}

/// The same sealing boundary consumes the full-image budget and delta candidate.
#[derive(Debug)]
struct RunningTransaction {
    /// Unique addresses changed since the preceding seal.
    images: usize,
    /// A non-replayable change invalidates the candidate through the next seal.
    deltas: DeltaBatch,
}

impl RunningTransaction {
    /// Begins at a boundary at which every preceding effect has a journal owner.
    const fn empty() -> Self {
        Self {
            images: 0,
            deltas: DeltaBatch::empty(),
        }
    }
}

/// Journal lane and the progress of accepted epochs through it. Epochs that no mutation
/// produced count towards none of the marks, so waiting for one means waiting for the mutations
/// before it.
#[derive(Debug)]
pub(super) struct JournalState {
    /// Sole owner of the log cursor.
    lane: JournalLane,
    /// Transaction limits of the log; absent without media write authority.
    capacity: Option<JournalCapacity>,
    /// Epoch of the last accepted mutation.
    accepted: EpochSequence,
    /// Last epoch of the newest transaction that left memory. Later images are still running.
    sealed: EpochSequence,
    /// Last epoch whose commit record is durable.
    committed: EpochSequence,
    /// Last epoch whose homes are durable.
    checkpointed: EpochSequence,
    /// Images and replayable changes are sealed together at one epoch.
    running: RunningTransaction,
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
            running: RunningTransaction::empty(),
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
        // At a seal every pending image belongs to an older transaction. There
        // is nothing in the running set to deduplicate against until the first join.
        if self.running.images == 0 {
            return Ok(Some(blocks.len()));
        }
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
            .images
            .checked_add(added)
            .ok_or(Error::ArithmeticOverflow)?;
        Ok((joined <= capacity.shared_transaction_images()).then_some(joined))
    }

    /// Records the images of one accepted epoch.
    pub(super) fn accept(&mut self, epoch: EpochSequence, running: usize, deltas: DeltaBatch) {
        self.accepted = epoch;
        self.running.images = running;
        self.running.deltas.join(
            deltas,
            self.capacity.map_or(0, |capacity| capacity.delta_bytes()),
        );
    }

    /// Goal that size alone justifies, without any waiting caller. A commit starts at half of
    /// the shared limit, so that mutations can keep joining the next transaction meanwhile.
    fn pressure(&self, current: &CommittedEpoch) -> Option<JournalGoal> {
        let capacity = self.capacity?;
        if current.releases.len() >= Self::RELEASED_RUNS {
            return Some(JournalGoal::Checkpointed(self.accepted));
        }
        (self.running.images != 0
            && self.running.images >= capacity.shared_transaction_images().div_ceil(2))
        .then_some(if capacity.delta_bytes() == 0 {
            JournalGoal::Committed(self.accepted)
        } else {
            JournalGoal::Checkpointed(self.accepted)
        })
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
                if !checkpoint {
                    let images = self.running_images(current)?;
                    if let Some(prepared) = journal.extend(&images)? {
                        return self.start_commit(
                            prepared,
                            homes.with_installed(images)?,
                            self.accepted,
                            current,
                        );
                    }
                    if matches!(goal, JournalGoal::Committed(_))
                        && (journal.has_deltas()
                            || matches!(self.running.deltas, DeltaBatch::Records(_)))
                    {
                        let merged = homes.with_installed(images)?;
                        if let Some(prepared) = journal.append_deltas(
                            homes.iter(),
                            &self.running.deltas,
                            merged.len(),
                        )? {
                            return self.start_commit(prepared, merged, self.accepted, current);
                        }
                        if journal.has_deltas() && journal.fits_replacement(merged.len())? {
                            let prepared = Self::consolidate(journal, &merged)?;
                            return self.start_commit(prepared, merged, self.accepted, current);
                        }
                    }
                }
                // A checkpoint may race later acceptances. Promote only the durable
                // snapshot when a new transaction cannot share its reservation.
                let through = self.committed;
                if journal.has_deltas() {
                    let prepared = Self::consolidate(journal, homes)?;
                    let snapshot = homes.with_installed(Vec::new())?;
                    return self.start_commit(prepared, snapshot, through, current);
                }
                let sequence = StorageRequestSequence::home_checkpoint(
                    journal.prepare_checkpoint(homes.iter())?,
                    current.mount,
                    through,
                );
                self.lane = JournalLane::Checkpointing { through };
                return Ok(JournalWork::Checkpoint(sequence));
            }
        };
        self.start_commit(prepared, homes, self.accepted, current)
    }

    /// # Errors
    /// Returns a reference, allocation or encoding failure before consuming any live log.
    fn consolidate(
        journal: &LoggedJournal,
        homes: &PendingHomes,
    ) -> Result<crate::disk_format::journal::PreparedJournalCommit> {
        let mut images = Vec::new();
        images
            .try_reserve_exact(homes.len())
            .map_err(|_| Error::OutOfMemory)?;
        for image in homes.iter() {
            images.try_push(image.acquire()?)?;
        }
        journal.replace_deltas(&images)
    }

    /// # Errors
    /// Failure to allocate the request sequence leaves all changes with the current owner.
    fn start_commit(
        &mut self,
        prepared: crate::disk_format::journal::PreparedJournalCommit,
        homes: PendingHomes,
        through: EpochSequence,
        current: &CommittedEpoch,
    ) -> Result<JournalWork> {
        let sequence = StorageRequestSequence::log_commit(prepared, homes, current.mount, through)?;
        self.lane = JournalLane::Committing { through };
        if through > self.sealed {
            self.sealed = through;
            self.running = RunningTransaction::empty();
        }
        Ok(JournalWork::Commit(sequence))
    }

    /// Shares the current images of the running transaction in address order.
    /// # Errors
    /// Returns allocation or reference exhaustion.
    fn running_images(&self, current: &CommittedEpoch) -> Result<Vec<PendingImage>> {
        let mut images = Vec::new();
        images
            .try_reserve_exact(self.running.images)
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
        journal: LoggedJournal,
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
    #[must_use]
    pub fn journal_pressure(&self, current: &CommittedEpoch) -> Option<JournalGoal> {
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
