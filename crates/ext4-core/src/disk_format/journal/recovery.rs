//! Scanning, validating and replaying committed journal records into the selected mount view.

use super::record::JournalTag;
use super::*;
use crate::disk_format::superblock::FilesystemErrorRecord;
use alloc::boxed::Box;

#[cfg(test)]
mod tests;

/// Mount publication cannot receive a clean journal while an authenticated program remains.
#[derive(Debug)]
pub(crate) enum JournalRecoveryCompletion {
    /// No remaining semantic replay obligation exists.
    Clean(Journal<Checkpointed>),
    /// The original delta area remains durable until conversion into a complete full commit.
    Deltas(DeltaRecoverySeed),
}

/// The immutable program and its checkpointed journal cannot be repacked into a foreign pair.
#[derive(Debug)]
pub(crate) struct DeltaRecoverySeed {
    /// Checkpointed full prefix and the cursor whose TID owns the pending delta log.
    base: JournalData,
    /// Reauthenticated operands from that exact full-journal scan.
    program: DeltaProgram,
}
impl DeltaRecoverySeed {
    /// Fresh metadata must still belong to the physical domain that admitted journal recovery.
    /// # Errors
    /// Rejects identity, block-width, physical bound or independently owned record substitution.
    pub(crate) fn require_filesystem(&self, superblock: &Superblock) -> Result<()> {
        if self.base.home_space != FilesystemHomeSpace::from_superblock(superblock) {
            return Err(Error::JournalCorrupt);
        }
        Ok(())
    }
    /// Borrows operands without granting an independent journal or publication capability.
    pub(crate) fn program(&self) -> &DeltaProgram {
        &self.program
    }

    /// Releases decoded operands after they have produced complete prospective images.
    pub(crate) fn into_candidate_journal(self) -> DeltaCandidateJournal {
        let Self { base, program } = self;
        drop(program);
        DeltaCandidateJournal { base }
    }
}

/// The original journal remains authoritative while the prospective images are validated.
#[derive(Debug)]
pub(crate) struct DeltaCandidateJournal {
    /// The checkpointed journal and its unchanged pending-delta cursor.
    base: JournalData,
}
impl DeltaCandidateJournal {
    /// Full-commit conversion preserves the original delta log until the new commit is durable.
    /// Recovery completes the checkpoint before publishing any epoch.
    /// # Errors
    /// Returns serialization, physical target or pre-effect allocation failure; no request was sent.
    pub(crate) fn prepare_checkpoint_commit(
        self,
        block_size: BlockSize,
        blocks: Vec<JournalBlock>,
    ) -> Result<PreparedCheckpointCommit> {
        if block_size != self.base.geometry.block_size {
            return Err(Error::InvalidWriteRange);
        }
        self.base
            .prepare_checkpointed_commit(blocks, ReplayTail::Convert)
    }
}

/// Bounded three-pass recovery that owns every lower transfer until completion.
#[derive(Debug)]
pub(crate) struct JournalRecoveryOperation {
    /// Loaded journal whose wire profile and geometry were validated before recovery.
    journal: Journal<LoadedJournal>,
    /// Whether committed payloads are replayed or only discarded as stale records.
    policy: RecoveryPolicy,
    /// Current pass or durability boundary.
    phase: RecoveryPhase,
    /// Cursor and transaction-local state for the active pass.
    walk: RecoveryWalk,
    /// Committed-prefix boundary and allocation maxima established by the scan pass.
    summary: RecoverySummary,
    /// Preallocated tags for at most one transaction.
    tags: Vec<RecoveryTag>,
    /// Latest revoke sequence for each encountered home block.
    revokes: Vec<RecoveryRevoke>,
    /// One reusable journal payload/control buffer.
    buffer: Option<Vec<u8>>,
    /// Pre-serialized clean journal superblock write image.
    clean_write: Option<Vec<u8>>,
    /// Successor encoding prepared before the first home write.
    clean_journal: Option<PreparedCleanJournal>,
    /// Genuine absence means there is no semantic delta program to transfer after checkpoint.
    deltas: Option<DeltaProgram>,
    /// Exact request identity and semantic continuation owned by the operation.
    in_flight: Option<RecoveryInFlight>,
    /// Pending control, payload, or home-write action in the active pass.
    pending: RecoveryPending,
    /// Whether replay issued at least one home-block write.
    wrote_home: bool,
    /// Proof that a checksum-invalid primary block has a committed, independently validated
    /// replacement before any journal-clean transition can begin.
    primary_repair: PrimaryRepairValidation,
    /// Error evidence that replay of an older primary image must preserve.
    primary_errors: PrimaryErrors,
}

/// Error evidence of an authenticated primary that the committed log overwrites.
#[derive(Debug)]
enum PrimaryErrors {
    /// No validated payload targets an authenticated primary.
    Untouched,
    /// The current primary must be read before the first home write.
    Unread,
    /// Record merged into every replayed primary image.
    Retained(Box<FilesystemErrorRecord>),
}

/// Recovery action selected from the primary ext4 recovery marker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecoveryPolicy {
    /// Replay the validated committed prefix into filesystem home blocks.
    Replay,
    /// Treat committed records as stale and recover only the next journal cursor.
    Discard,
}

/// Validation state for journal-authoritative primary-superblock repair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PrimaryRepairValidation {
    /// Ordinary recovery began from a checksum-valid primary superblock.
    NotRequired,
    /// Recovery bootstrap used provisional geometry; no committed replacement has been validated.
    Required {
        /// Filesystem block containing the primary superblock.
        home: BlockAddress,
        /// Feature policy that must accept the committed primary.
        access: crate::MountAccess,
    },
    /// A committed JBD2 payload carries a checksum-valid replacement primary superblock.
    Validated {
        /// Filesystem block containing the primary superblock.
        home: BlockAddress,
        /// Feature policy that every later primary postimage must satisfy.
        access: crate::MountAccess,
        /// Transaction whose payload established repair authority.
        sequence: JournalSequence,
    },
}

/// Recovery pass and durability state.
#[derive(Debug)]
enum RecoveryPhase {
    /// Locate the continuous committed prefix and compute allocation maxima.
    Scan(RecoveryScan),
    /// Authenticate delta records before any full-journal replay or clean-tail write.
    InspectFastCommit {
        /// Independent logical area cursor; it never wraps through descriptor records.
        logical: u32,
        /// Framing/CRC observation grants no metadata write permission.
        authenticator: FrameAuthenticator,
    },
    /// Retains an owned, bounded decode continuation until the whole prefix is reauthenticated.
    DecodeFastCommit(ProgramDecoder),
    /// A failed consuming transition cannot issue another physical request.
    Failed,
    /// Revalidate every committed structure, payload, address, and revoke before writes.
    Validate,
    /// Read the error evidence of the primary that replay is about to overwrite.
    ReadPrimaryErrors,
    /// Re-read and replay one payload buffer at a time.
    Replay,
    /// Flush replayed home blocks before invalidating the journal tail.
    FlushFilesystem,
    /// Persist the clean journal cursor.
    WriteCleanJournal,
    /// Make the clean journal cursor durable.
    FlushJournal,
    /// Recovery is complete and the clean journal may be published.
    Complete,
}

/// Evidence used to locate the end of the committed prefix.
#[derive(Debug)]
enum RecoveryScan {
    /// Record lengths locate subsequent journal control blocks.
    FollowRecords,
    /// Check whether a damaged control block belongs to a committed transaction.
    FindCommitAfterDamage(Error),
}

/// Cursor and transaction-local counters reused by each recovery pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecoveryWalk {
    /// Next logical journal block to inspect.
    cursor: u32,
    /// Transaction sequence expected at `cursor`.
    sequence: JournalSequence,
    /// Ring blocks consumed by this pass.
    consumed: u32,
    /// Tags observed in the scan pass's current transaction.
    scan_transaction_tags: usize,
    /// Revoke records observed in the scan pass's current transaction.
    scan_transaction_revokes: usize,
}

/// Bounds and end cursor established without retaining payload bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecoverySummary {
    /// Logical block where the first candidate transaction begins.
    start_cursor: u32,
    /// First transaction sequence expected in the journal.
    start_sequence: JournalSequence,
    /// Logical block immediately after the last committed transaction.
    end_cursor: u32,
    /// First sequence not contained in the committed prefix.
    next_sequence: JournalSequence,
    /// Maximum tag count in any one committed transaction.
    max_transaction_tags: usize,
    /// Total revoke record count in the committed prefix.
    revoke_records: usize,
    /// Number of complete committed transactions.
    transactions: u32,
    /// Seconds recorded by the last authenticated commit in this scan.
    last_commit_seconds: u64,
}

/// One validated descriptor tag retained only for the active transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecoveryTag {
    /// Filesystem home block.
    home: BlockAddress,
    /// Logical journal block containing the payload.
    journal_block: u32,
    /// Transaction sequence used by checksum and revoke decisions.
    sequence: JournalSequence,
    /// Descriptor flags controlling escape and deletion semantics.
    flags: u32,
    /// Expected v2/v3 payload checksum.
    checksum: u32,
}

/// Latest sequence that revoked one filesystem home block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecoveryRevoke {
    /// Revoked filesystem home block.
    block: BlockAddress,
    /// Latest transaction sequence carrying its revoke record.
    sequence: JournalSequence,
}

/// Local action waiting to be submitted after the previous completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecoveryPending {
    /// Read the next descriptor, revoke, or commit block.
    Control,
    /// Read descriptor payloads in the half-open tag range.
    Payload {
        /// Next tag whose payload must be read.
        next: usize,
        /// Exclusive tag-range end for this descriptor.
        end: usize,
    },
    /// Move the returned payload buffer into one filesystem home write.
    HomeWrite {
        /// Filesystem block selected by the validated tag.
        home: BlockAddress,
        /// Next tag after this home write completes.
        next: usize,
        /// Exclusive descriptor tag range end.
        end: usize,
    },
}

/// Request continuation retained while the buffer belongs to the lower stack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecoveryInFlight {
    /// Exact physical transfer identity.
    identity: StorageRequestIdentity,
    /// Operation-specific meaning of the transfer.
    action: RecoveryIoAction,
}

/// Semantic meaning of one recovery transfer completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecoveryIoAction {
    /// Journal control block read.
    ControlRead,
    /// One complete block of the separately bounded delta-record area.
    FastCommitRead,
    /// Second-pass operand read is joined to its unique decoder owner.
    FastCommitDecodeRead,
    /// Journal payload read for the specified prevalidated tag.
    PayloadRead {
        /// Tag whose payload owns the returned buffer.
        index: usize,
        /// Exclusive descriptor tag-range end.
        end: usize,
    },
    /// Read of the primary home block before replay overwrites it.
    PrimaryErrorsRead,
    /// Filesystem home-block write.
    HomeWrite {
        /// Next tag after the completed home write.
        next: usize,
        /// Exclusive descriptor tag-range end.
        end: usize,
    },
    /// Filesystem durability barrier after replay.
    FilesystemFlush,
    /// Clean journal-superblock write.
    CleanJournalWrite,
    /// Journal durability barrier after the clean write.
    JournalFlush,
}

impl JournalRecoveryOperation {
    /// Ordinary read-only mounting follows the filesystem recovery marker. A clean filesystem
    /// can discard an old log but cannot replay it as new recovery authority.
    /// # Errors
    /// Returns journal-buffer admission or allocation failure before any effect.
    pub(crate) fn read_only_mount(
        journal: Journal<LoadedJournal>,
        state: RecoveryState,
    ) -> Result<Self> {
        Self::new_with_primary_repair(
            journal,
            match state {
                RecoveryState::Clean => RecoveryPolicy::Discard,
                RecoveryState::NeedsRecovery => RecoveryPolicy::Replay,
            },
            PrimaryRepairValidation::NotRequired,
        )
    }
    /// Starts bounded recovery from a fully validated loaded journal.
    /// # Errors
    ///
    /// Requires a representable block width. A dirty journal also needs a scan buffer;
    /// a clean journal starts in the completed phase without that allocation.
    pub(crate) fn new(
        journal: Journal<LoadedJournal>,
        recovery_state: RecoveryState,
    ) -> Result<Self> {
        // A committed session close can clear RECOVER in its home image before the journal
        // checkpoint is retired. A nonempty full log still owns recovery, including on media
        // without superblock checksums. Clean sessions must not resurrect stale fast commits
        // from an empty full log.
        let policy = match (recovery_state, journal.data.superblock.start()) {
            (RecoveryState::Clean, 0) => RecoveryPolicy::Discard,
            (RecoveryState::Clean | RecoveryState::NeedsRecovery, _) => RecoveryPolicy::Replay,
        };
        Self::new_with_primary_repair(journal, policy, PrimaryRepairValidation::NotRequired)
    }

    /// Starts replay only after a committed payload proves it can replace the invalid primary
    /// superblock used for journal discovery.
    /// # Errors
    ///
    /// A clean journal cannot supply a replacement and yields `ChecksumMismatch`. Block
    /// width conversion and allocation of the scan buffer can also fail.
    pub(crate) fn repairing_primary(
        journal: Journal<LoadedJournal>,
        access: crate::MountAccess,
    ) -> Result<Self> {
        let home = Superblock::primary_block(journal.data.geometry.block_size);
        Self::new_with_primary_repair(
            journal,
            RecoveryPolicy::Replay,
            PrimaryRepairValidation::Required { home, access },
        )
    }

    /// Builds the common bounded recovery state with an explicit primary-repair contract.
    /// # Errors
    ///
    /// Rejects primary repair without a dirty journal. Checks the block width for both
    /// paths, but allocates a scan buffer only when the journal needs inspection.
    fn new_with_primary_repair(
        journal: Journal<LoadedJournal>,
        policy: RecoveryPolicy,
        primary_repair: PrimaryRepairValidation,
    ) -> Result<Self> {
        let block_bytes = usize::try_from(journal.data.geometry.block_size.bytes())
            .map_err(|_| Error::ArithmeticOverflow)?;
        let start_cursor = journal.data.cursor.head;
        let start_sequence = journal.data.cursor.sequence;
        let already_clean = journal.data.superblock.start() == 0;
        if already_clean && primary_repair != PrimaryRepairValidation::NotRequired {
            return Err(Error::ChecksumMismatch);
        }
        let (phase, buffer) = if already_clean {
            (RecoveryPhase::Complete, None)
        } else {
            (
                RecoveryPhase::Scan(RecoveryScan::FollowRecords),
                Some(memory::repeated_vec(0_u8, block_bytes)?),
            )
        };
        Ok(Self {
            journal,
            policy,
            phase,
            walk: RecoveryWalk {
                cursor: start_cursor,
                sequence: start_sequence,
                consumed: 0,
                scan_transaction_tags: 0,
                scan_transaction_revokes: 0,
            },
            summary: RecoverySummary {
                start_cursor,
                start_sequence,
                end_cursor: start_cursor,
                next_sequence: start_sequence,
                max_transaction_tags: 0,
                revoke_records: 0,
                transactions: 0,
                last_commit_seconds: 0,
            },
            tags: Vec::new(),
            revokes: Vec::new(),
            buffer,
            clean_write: None,
            clean_journal: None,
            deltas: None,
            in_flight: None,
            pending: RecoveryPending::Control,
            wrote_home: false,
            primary_repair,
            primary_errors: PrimaryErrors::Untouched,
        })
    }

    /// Returns the next owned lower request, or `None` when recovery is complete.
    /// # Errors
    ///
    /// Returns an error for an invalid operation state, address arithmetic failure, or a corrupt
    /// committed prefix discovered before the first home write.
    pub(crate) fn next_request(&mut self) -> Result<Option<StorageRequest>> {
        if self.in_flight.is_some() {
            return Err(Error::DeviceIo);
        }
        self.advance_pass_boundary()?;
        let (request, action) = match self.phase {
            RecoveryPhase::Complete => return Ok(None),
            RecoveryPhase::Failed => return Err(Error::JournalCorrupt),
            RecoveryPhase::DecodeFastCommit(ref decoder) => {
                let area = self
                    .journal
                    .data
                    .geometry
                    .fast_commits()?
                    .ok_or(Error::JournalCorrupt)?;
                let logical = area.block_at(decoder.next_block_index()?)?;
                (
                    StorageRequest::Read {
                        scope: crate::StorageReadScope::Required,
                        target: self.journal.data.location.storage_target(),
                        offset: self
                            .journal
                            .data
                            .offset_of(logical, self.journal.data.geometry.block_size)?,
                        buffer: self.buffer.take().ok_or(Error::DeviceIo)?,
                    },
                    RecoveryIoAction::FastCommitDecodeRead,
                )
            }
            RecoveryPhase::InspectFastCommit { logical, .. } => (
                StorageRequest::Read {
                    scope: crate::StorageReadScope::Required,
                    target: self.journal.data.location.storage_target(),
                    offset: self
                        .journal
                        .data
                        .offset_of(logical, self.journal.data.geometry.block_size)?,
                    buffer: self.buffer.take().ok_or(Error::DeviceIo)?,
                },
                RecoveryIoAction::FastCommitRead,
            ),
            RecoveryPhase::ReadPrimaryErrors => (
                StorageRequest::Read {
                    scope: crate::StorageReadScope::Required,
                    target: StorageTarget::Filesystem,
                    offset: self
                        .journal
                        .data
                        .geometry
                        .block_size
                        .offset_of(self.primary_home())?,
                    buffer: self.buffer.take().ok_or(Error::DeviceIo)?,
                },
                RecoveryIoAction::PrimaryErrorsRead,
            ),
            RecoveryPhase::FlushFilesystem => (
                StorageRequest::Flush {
                    target: StorageTarget::Filesystem,
                },
                RecoveryIoAction::FilesystemFlush,
            ),
            RecoveryPhase::WriteCleanJournal => {
                let offset = self
                    .journal
                    .data
                    .location
                    .superblock_offset(self.journal.data.geometry.block_size)?;
                let buffer = self.clean_write.take().ok_or(Error::JournalCorrupt)?;
                (
                    StorageRequest::Write {
                        target: self.journal.data.location.storage_target(),
                        offset,
                        buffer,
                    },
                    RecoveryIoAction::CleanJournalWrite,
                )
            }
            RecoveryPhase::FlushJournal => (
                StorageRequest::Flush {
                    target: self.journal.data.location.storage_target(),
                },
                RecoveryIoAction::JournalFlush,
            ),
            RecoveryPhase::Scan(_) | RecoveryPhase::Validate | RecoveryPhase::Replay => {
                match self.pending {
                    RecoveryPending::Control => {
                        let offset = self
                            .journal
                            .data
                            .offset_of(self.walk.cursor, self.journal.data.geometry.block_size)?;
                        let buffer = self.buffer.take().ok_or(Error::DeviceIo)?;
                        (
                            StorageRequest::Read {
                                scope: crate::StorageReadScope::Required,
                                target: self.journal.data.location.storage_target(),
                                offset,
                                buffer,
                            },
                            RecoveryIoAction::ControlRead,
                        )
                    }
                    RecoveryPending::Payload { next, end } => {
                        let tag = *self.tags.get(next).ok_or(Error::JournalCorrupt)?;
                        let offset = self
                            .journal
                            .data
                            .offset_of(tag.journal_block, self.journal.data.geometry.block_size)?;
                        let buffer = self.buffer.take().ok_or(Error::DeviceIo)?;
                        (
                            StorageRequest::Read {
                                scope: crate::StorageReadScope::Required,
                                target: self.journal.data.location.storage_target(),
                                offset,
                                buffer,
                            },
                            RecoveryIoAction::PayloadRead { index: next, end },
                        )
                    }
                    RecoveryPending::HomeWrite { home, next, end } => {
                        let offset = self.journal.data.geometry.block_size.offset_of(home)?;
                        let buffer = self.buffer.take().ok_or(Error::DeviceIo)?;
                        (
                            StorageRequest::Write {
                                target: StorageTarget::Filesystem,
                                offset,
                                buffer,
                            },
                            RecoveryIoAction::HomeWrite { next, end },
                        )
                    }
                }
            }
        };
        self.in_flight = Some(RecoveryInFlight {
            identity: StorageRequestIdentity::from_request(&request),
            action,
        });
        Ok(Some(request))
    }

    /// Consumes the exact completion for the request returned by [`Self::next_request`].
    /// # Errors
    ///
    /// Returns an error for mismatched transfers, I/O failures, checksum failures, or committed
    /// journal corruption.
    pub(crate) fn complete(&mut self, completion: StorageCompletion) -> Result<()> {
        let in_flight = self.in_flight.take().ok_or(Error::DeviceIo)?;
        let transfer = in_flight.identity.complete_transfer(completion)?;
        match in_flight.action {
            RecoveryIoAction::FastCommitDecodeRead => {
                let CompletedStorageTransfer::Read { buffer, .. } = transfer else {
                    return Err(Error::DeviceIo);
                };
                let RecoveryPhase::DecodeFastCommit(mut decoder) =
                    core::mem::replace(&mut self.phase, RecoveryPhase::Failed)
                else {
                    return Err(Error::JournalCorrupt);
                };
                if decoder.accept(&buffer)? {
                    self.accept_delta_program(decoder.finish()?)?;
                } else {
                    self.phase = RecoveryPhase::DecodeFastCommit(decoder);
                }
                self.buffer = Some(buffer);
            }

            RecoveryIoAction::FastCommitRead => {
                let CompletedStorageTransfer::Read { buffer, .. } = transfer else {
                    return Err(Error::DeviceIo);
                };
                let RecoveryPhase::InspectFastCommit {
                    logical,
                    mut authenticator,
                } = self.phase
                else {
                    return Err(Error::JournalCorrupt);
                };
                let area = self
                    .journal
                    .data
                    .geometry
                    .fast_commits()?
                    .ok_or(Error::JournalCorrupt)?;
                match authenticator.inspect(&buffer)? {
                    ScanStep::Finished(prefix) => self.finish_fast_scan(prefix)?,
                    ScanStep::Continue => {
                        let next = logical.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                        if next == area.end {
                            self.finish_fast_scan(authenticator.finish())?;
                        } else {
                            self.phase = RecoveryPhase::InspectFastCommit {
                                logical: next,
                                authenticator,
                            };
                        }
                    }
                }
                self.buffer = Some(buffer);
            }
            RecoveryIoAction::ControlRead => {
                let CompletedStorageTransfer::Read { buffer, .. } = transfer else {
                    return Err(Error::DeviceIo);
                };
                self.process_control_block(&buffer)?;
                self.buffer = Some(buffer);
            }
            RecoveryIoAction::PrimaryErrorsRead => {
                let CompletedStorageTransfer::Read { buffer, .. } = transfer else {
                    return Err(Error::DeviceIo);
                };
                self.primary_errors = PrimaryErrors::Retained(memory::try_box(
                    FilesystemErrorRecord::from_primary_block(
                        &buffer,
                        self.journal.data.geometry.block_size,
                    )?,
                )?);
                self.buffer = Some(buffer);
                self.phase = RecoveryPhase::Replay;
            }
            RecoveryIoAction::PayloadRead { index, end } => {
                let CompletedStorageTransfer::Read { mut buffer, .. } = transfer else {
                    return Err(Error::DeviceIo);
                };
                let tag = *self.tags.get(index).ok_or(Error::JournalCorrupt)?;
                self.journal.data.verify_tag_checksum(
                    tag.sequence,
                    &tag.as_journal_tag(),
                    &buffer,
                )?;
                // The tag checksum authenticates the escaped on-disk bytes. Restore the semantic
                // payload only after that check and before any ext4 structure validates it.
                if tag.flags & JBD2_TAG_FLAG_ESCAPE != 0 {
                    if be_u32(&buffer, disk_offset(0))? != 0 {
                        return Err(Error::JournalCorrupt);
                    }
                    put_be_u32(&mut buffer, disk_offset(0), JBD2_MAGIC)?;
                }
                self.validate_primary_repair_payload(tag, &buffer)?;
                self.preserve_primary_errors(tag, &mut buffer)?;
                let next = index.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                if matches!(self.phase, RecoveryPhase::Replay)
                    && tag.flags & JBD2_TAG_FLAG_DELETED == 0
                    && !self.is_revoked(tag.home, tag.sequence)
                {
                    self.buffer = Some(buffer);
                    self.pending = RecoveryPending::HomeWrite {
                        home: tag.home,
                        next,
                        end,
                    };
                    self.wrote_home = true;
                } else {
                    self.buffer = Some(buffer);
                    self.pending = if next < end {
                        RecoveryPending::Payload { next, end }
                    } else {
                        RecoveryPending::Control
                    };
                }
            }
            RecoveryIoAction::HomeWrite { next, end } => {
                let CompletedStorageTransfer::Write { buffer, .. } = transfer else {
                    return Err(Error::DeviceIo);
                };
                self.buffer = Some(buffer);
                self.pending = if next < end {
                    RecoveryPending::Payload { next, end }
                } else {
                    RecoveryPending::Control
                };
            }
            RecoveryIoAction::FilesystemFlush => {
                let CompletedStorageTransfer::Flush { .. } = transfer else {
                    return Err(Error::DeviceIo);
                };
                self.phase = self.after_home_checkpoint();
            }
            RecoveryIoAction::CleanJournalWrite => {
                let CompletedStorageTransfer::Write { .. } = transfer else {
                    return Err(Error::DeviceIo);
                };
                self.phase = RecoveryPhase::FlushJournal;
            }
            RecoveryIoAction::JournalFlush => {
                let CompletedStorageTransfer::Flush { .. } = transfer else {
                    return Err(Error::DeviceIo);
                };
                self.phase = RecoveryPhase::Complete;
            }
        }
        Ok(())
    }

    /// Separates completed full recovery from any still-owned semantic replay obligation.
    /// # Errors
    ///
    /// Returns an error when lower I/O is still outstanding or the durability sequence has not
    /// reached its terminal state.
    pub(crate) fn into_recovered(self) -> Result<JournalRecoveryCompletion> {
        if !matches!(self.phase, RecoveryPhase::Complete) || self.in_flight.is_some() {
            return Err(Error::DeviceIo);
        }
        let data = match self.clean_journal {
            Some(prepared) => prepared.0,
            None if self.journal.data.superblock.start() == 0 => self.journal.data,
            None => return Err(Error::JournalCorrupt),
        };
        Ok(match self.deltas {
            None => JournalRecoveryCompletion::Clean(Journal {
                data,
                state: PhantomData,
            }),
            Some(program) => JournalRecoveryCompletion::Deltas(DeltaRecoverySeed {
                base: data,
                program,
            }),
        })
    }

    /// Advances pass boundaries that require no lower I/O.
    /// # Errors
    ///
    /// Returns an error for inconsistent committed-prefix cursors or failed pre-write allocation.
    fn advance_pass_boundary(&mut self) -> Result<()> {
        loop {
            if matches!(self.phase, RecoveryPhase::Scan(_))
                && self.walk.consumed >= self.journal.data.usable_log_blocks()?
            {
                self.finish_scan()?;
                continue;
            }
            let at_validated_end =
                matches!(self.phase, RecoveryPhase::Validate | RecoveryPhase::Replay)
                    && self.pending == RecoveryPending::Control
                    && self.walk.sequence == self.summary.next_sequence;
            if !at_validated_end {
                return Ok(());
            }
            if self.walk.cursor != self.summary.end_cursor {
                return Err(Error::JournalCorrupt);
            }
            match self.phase {
                RecoveryPhase::Validate => self.prepare_replay_and_clean()?,
                RecoveryPhase::Replay => {
                    self.release_pass_storage();
                    self.phase = if self.wrote_home {
                        RecoveryPhase::FlushFilesystem
                    } else {
                        self.after_home_checkpoint()
                    };
                }
                _ => return Ok(()),
            }
        }
    }

    /// Releases scan and replay allocations once only durability requests remain.
    fn release_pass_storage(&mut self) {
        drop(self.buffer.take());
        drop(core::mem::take(&mut self.tags));
        drop(core::mem::take(&mut self.revokes));
    }

    /// Keep the on-disk log discoverable while its fast commits still own recovery.
    fn after_home_checkpoint(&self) -> RecoveryPhase {
        if self.deltas.is_some() {
            RecoveryPhase::Complete
        } else {
            RecoveryPhase::WriteCleanJournal
        }
    }

    /// Processes one completed journal control-block read according to the active pass.
    /// # Errors
    ///
    /// Returns an error for an invalid phase or committed control-block corruption.
    fn process_control_block(&mut self, block: &[u8]) -> Result<()> {
        match self.phase {
            RecoveryPhase::Scan(RecoveryScan::FollowRecords) => self.scan_control_block(block),
            RecoveryPhase::Scan(RecoveryScan::FindCommitAfterDamage(error)) => {
                if self
                    .journal
                    .data
                    .parse_commit_block(block, self.walk.sequence)
                    .is_ok()
                {
                    return Err(error);
                }
                self.advance_walk_blocks(1)
            }
            RecoveryPhase::Validate | RecoveryPhase::Replay => {
                self.validate_or_replay_control_block(block)
            }
            _ => Err(Error::DeviceIo),
        }
    }

    /// Performs the allocation-free committed-prefix scan pass.
    /// # Errors
    ///
    /// Returns an error for corrupt commits, malformed control blocks or arithmetic overflow.
    fn scan_control_block(&mut self, block: &[u8]) -> Result<()> {
        let Ok(header) = Jbd2Header::parse(block) else {
            return self.finish_scan();
        };
        if header.sequence() != self.walk.sequence.get() {
            return self.finish_scan();
        }
        match header.block_type() {
            JBD2_DESCRIPTOR_BLOCK => {
                let tag_count = match self.journal.data.for_each_descriptor_tag(block, |_| Ok(())) {
                    Ok(count) => count,
                    Err(error) => return self.scan_after_damaged_control(error),
                };
                self.walk.scan_transaction_tags = self
                    .walk
                    .scan_transaction_tags
                    .checked_add(tag_count)
                    .ok_or(Error::ArithmeticOverflow)?;
                self.advance_walk_blocks(
                    u32::try_from(tag_count)
                        .map_err(|_| Error::ArithmeticOverflow)?
                        .checked_add(1)
                        .ok_or(Error::ArithmeticOverflow)?,
                )?;
            }
            JBD2_REVOKE_BLOCK => {
                // Linux can log revokes before the superblock on disk declares the revoke
                // feature, so the block itself is the only evidence that they exist.
                let revoke_count = match self.journal.data.revoke_count_for_scan(block) {
                    Ok(count) => count,
                    Err(error) => return self.scan_after_damaged_control(error),
                };
                self.walk.scan_transaction_revokes = self
                    .walk
                    .scan_transaction_revokes
                    .checked_add(revoke_count)
                    .ok_or(Error::ArithmeticOverflow)?;
                self.advance_walk_blocks(1)?;
            }
            JBD2_COMMIT_BLOCK => {
                let seconds = be_u64(block, disk_offset(JOURNAL_COMMIT_SECONDS_OFFSET))?;
                if let Err(error) = self
                    .journal
                    .data
                    .parse_commit_block(block, self.walk.sequence)
                {
                    // A clean read-only mount can discard the log. During replay, an earlier
                    // timestamp identifies stale ring contents even if the sequence was reused.
                    if self.policy == RecoveryPolicy::Discard
                        || seconds < self.summary.last_commit_seconds
                    {
                        return self.finish_scan();
                    }
                    return Err(error);
                }
                self.advance_walk_blocks(1)?;
                self.summary.max_transaction_tags = self
                    .summary
                    .max_transaction_tags
                    .max(self.walk.scan_transaction_tags);
                self.summary.revoke_records = self
                    .summary
                    .revoke_records
                    .checked_add(self.walk.scan_transaction_revokes)
                    .ok_or(Error::ArithmeticOverflow)?;
                self.summary.transactions = self
                    .summary
                    .transactions
                    .checked_add(1)
                    .ok_or(Error::ArithmeticOverflow)?;
                self.walk.sequence = self.walk.sequence.next();
                self.summary.end_cursor = self.walk.cursor;
                self.summary.next_sequence = self.walk.sequence;
                self.summary.last_commit_seconds = seconds;
                self.walk.scan_transaction_tags = 0;
                self.walk.scan_transaction_revokes = 0;
                if self.walk.consumed >= self.journal.data.usable_log_blocks()? {
                    self.finish_scan()?;
                }
            }
            _ => self.finish_scan()?,
        }
        Ok(())
    }

    /// An interrupted write can leave an invalid control block. Its length cannot locate the
    /// commit, so search the remaining ring block by block before deciding to discard the suffix.
    /// # Errors
    /// Returns checked cursor failures or scan finalization failures in discard mode.
    fn scan_after_damaged_control(&mut self, error: Error) -> Result<()> {
        if self.policy == RecoveryPolicy::Discard {
            return self.finish_scan();
        }
        self.phase = RecoveryPhase::Scan(RecoveryScan::FindCommitAfterDamage(error));
        self.advance_walk_blocks(1)
    }

    /// Finishes pass one and reserves all address memory before any home write.
    /// # Errors
    ///
    /// Tag and revoke reservations can fail with [`Error::OutOfMemory`]. Deriving the
    /// fast-commit area and initializing its replay authenticator can also fail.
    fn finish_scan(&mut self) -> Result<()> {
        self.tags
            .try_reserve_exact(self.summary.max_transaction_tags)
            .map_err(|_| Error::OutOfMemory)?;
        self.revokes
            .try_reserve_exact(self.summary.revoke_records)
            .map_err(|_| Error::OutOfMemory)?;
        self.phase = match (self.policy, self.journal.data.geometry.fast_commits()?) {
            (RecoveryPolicy::Replay, Some(area)) if area.first < area.end => {
                RecoveryPhase::InspectFastCommit {
                    logical: area.first,
                    authenticator: FrameAuthenticator::new(
                        self.summary.next_sequence,
                        self.journal.data.geometry.block_size,
                    )?,
                }
            }
            _ => RecoveryPhase::Validate,
        };
        self.reset_walk();
        Ok(())
    }

    /// Authenticated nonempty deltas require semantic replay before a clean cursor can be issued.
    /// # Errors
    /// Rejects an unsupported semantic program before full-journal home writes or tail cleanup.
    fn finish_fast_scan(&mut self, prefix: Option<fast_commit::AuthenticatedPrefix>) -> Result<()> {
        if let Some(prefix) = prefix {
            let area = self
                .journal
                .data
                .geometry
                .fast_commits()?
                .ok_or(Error::JournalCorrupt)?;
            let capacity = u64::from(
                area.end
                    .checked_sub(area.first)
                    .ok_or(Error::JournalCorrupt)?,
            )
            .checked_mul(u64::from(self.journal.data.geometry.block_size.bytes()))
            .ok_or(Error::ArithmeticOverflow)?;
            if prefix.end > capacity {
                return Err(Error::JournalCorrupt);
            }
            if prefix.records != 0 {
                self.phase = RecoveryPhase::DecodeFastCommit(ProgramDecoder::new(
                    self.summary.next_sequence,
                    self.journal.data.geometry.block_size,
                    prefix,
                )?);
                return Ok(());
            }
        }
        self.phase = RecoveryPhase::Validate;
        self.reset_walk();
        Ok(())
    }

    /// Retains the owned program while full-journal records are validated and checkpointed.
    /// No caller receives mount admission until the subsequent semantic replay is complete.
    /// # Errors
    /// Rejects a duplicate delta program in one recovery operation.
    fn accept_delta_program(&mut self, program: DeltaProgram) -> Result<()> {
        if self.deltas.is_some() {
            return Err(Error::JournalCorrupt);
        }
        self.deltas = Some(program);
        self.phase = RecoveryPhase::Validate;
        self.reset_walk();
        Ok(())
    }

    /// Revalidates or replays one control block inside the pass-one committed boundary.
    /// # Errors
    ///
    /// Returns an error for sequence, checksum, UUID, address, or structure corruption.
    fn validate_or_replay_control_block(&mut self, block: &[u8]) -> Result<()> {
        let header = Jbd2Header::parse(block)?;
        if header.sequence() != self.walk.sequence.get() {
            return Err(Error::JournalCorrupt);
        }
        match header.block_type() {
            JBD2_DESCRIPTOR_BLOCK => self.process_descriptor(block),
            JBD2_REVOKE_BLOCK => self.process_revoke(block),
            JBD2_COMMIT_BLOCK => {
                self.journal
                    .data
                    .parse_commit_block(block, self.walk.sequence)?;
                self.advance_walk_blocks(1)?;
                self.walk.sequence = self.walk.sequence.next();
                self.tags.clear();
                Ok(())
            }
            _ => Err(Error::JournalCorrupt),
        }
    }

    /// Parses descriptor tags into the transaction-bounded preallocated address vector.
    /// One transaction can log a home block more than once, for example through its file and
    /// device mappings under data journaling. Replay writes homes in log order, so the last
    /// image wins.
    /// # Errors
    ///
    /// Returns an error for invalid tags, targets, capacity, or ring arithmetic.
    fn process_descriptor(&mut self, block: &[u8]) -> Result<()> {
        let descriptor_cursor = self.journal.data.next_logical(self.walk.cursor)?;
        let start = self.tags.len();
        let sequence = self.walk.sequence;
        let journal = &self.journal;
        let tags = &mut self.tags;
        let mut payload_cursor = descriptor_cursor;
        journal.data.for_each_descriptor_tag(block, |tag| {
            journal.data.validate_replay_target(tag.block)?;
            let recovery_tag = RecoveryTag {
                home: tag.block,
                journal_block: payload_cursor,
                sequence,
                flags: tag.flags,
                checksum: tag.checksum,
            };
            tags.push_within_capacity(recovery_tag)
                .map_err(|_tag| Error::JournalCorrupt)?;
            payload_cursor = journal.data.next_logical(payload_cursor)?;
            Ok(())
        })?;
        let end = self.tags.len();
        if start == end {
            return Err(Error::JournalCorrupt);
        }
        let consumed_payloads = end.checked_sub(start).ok_or(Error::ArithmeticOverflow)?;
        self.advance_walk_blocks(
            u32::try_from(consumed_payloads)
                .map_err(|_| Error::ArithmeticOverflow)?
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?,
        )?;
        self.pending = RecoveryPending::Payload { next: start, end };
        Ok(())
    }

    /// Validates revoke structure and builds the latest-sequence table during pass two.
    /// # Errors
    ///
    /// Returns an error for a malformed revoke block, checksum mismatch, invalid target, or exhausted reservation.
    fn process_revoke(&mut self, block: &[u8]) -> Result<()> {
        let validating = matches!(self.phase, RecoveryPhase::Validate);
        let sequence = self.walk.sequence;
        let journal = &self.journal;
        let revokes = &mut self.revokes;
        journal.data.for_each_revoke(block, |revoked| {
            journal.data.validate_replay_target(revoked)?;
            if validating {
                if let Some(existing) = revokes.iter_mut().find(|entry| entry.block == revoked) {
                    if sequence.is_after(existing.sequence) {
                        existing.sequence = sequence;
                    }
                } else {
                    revokes
                        .push_within_capacity(RecoveryRevoke {
                            block: revoked,
                            sequence,
                        })
                        .map_err(|_entry| Error::JournalCorrupt)?;
                }
            }
            Ok(())
        })?;
        self.advance_walk_blocks(1)
    }

    /// Prepares replay and clean publication after every committed byte has been validated.
    /// # Errors
    ///
    /// Returns an error when the clean superblock or typestate cannot be allocated and encoded.
    fn prepare_replay_and_clean(&mut self) -> Result<()> {
        match self.primary_repair {
            PrimaryRepairValidation::NotRequired => {}
            PrimaryRepairValidation::Required { .. } => return Err(Error::ChecksumMismatch),
            PrimaryRepairValidation::Validated { home, sequence, .. } => {
                if self.is_revoked(home, sequence) {
                    return Err(Error::JournalCorrupt);
                }
            }
        }
        let cursor = JournalCursor {
            sequence: self.summary.next_sequence,
            head: self.summary.end_cursor,
        };
        let (clean_write, clean_journal) = if self.deltas.is_some() {
            // The delta log stays discoverable until its replacement commit is durable.
            (None, self.journal.data.prepare_clean_successor(cursor)?)
        } else {
            let (write, successor) = self.journal.data.prepare_clean(cursor)?;
            (Some(write), successor)
        };
        self.clean_write = clean_write;
        self.clean_journal = Some(clean_journal);
        self.tags.clear();
        self.reset_walk();
        self.phase = if self.policy == RecoveryPolicy::Replay && self.summary.transactions != 0 {
            match self.primary_errors {
                PrimaryErrors::Unread => RecoveryPhase::ReadPrimaryErrors,
                PrimaryErrors::Untouched | PrimaryErrors::Retained(_) => RecoveryPhase::Replay,
            }
        } else {
            self.release_pass_storage();
            self.after_home_checkpoint()
        };
        Ok(())
    }

    /// Promotes one committed journal payload into primary-superblock repair authority.
    /// # Errors
    ///
    /// Returns an error when a payload targeting the primary block does not itself contain a
    /// checksum-valid superblock in the original journal ownership domain.
    fn validate_primary_repair_payload(&mut self, tag: RecoveryTag, payload: &[u8]) -> Result<()> {
        if !matches!(self.phase, RecoveryPhase::Validate) || tag.flags & JBD2_TAG_FLAG_DELETED != 0
        {
            return Ok(());
        }
        let (home, access) = match self.primary_repair {
            PrimaryRepairValidation::NotRequired => return Ok(()),
            PrimaryRepairValidation::Required { home, access }
            | PrimaryRepairValidation::Validated { home, access, .. } => (home, access),
        };
        if tag.home != home {
            return Ok(());
        }
        let replacement = Superblock::parse_primary_block(
            payload,
            self.journal.data.geometry.block_size,
            access,
        )?;
        if FilesystemHomeSpace::from_superblock(&replacement) != self.journal.data.home_space {
            return Err(Error::InvalidSuperblock);
        }
        self.primary_repair = PrimaryRepairValidation::Validated {
            home,
            access,
            sequence: tag.sequence,
        };
        Ok(())
    }

    /// Home block of the primary superblock.
    const fn primary_home(&self) -> BlockAddress {
        Superblock::primary_block(self.journal.data.geometry.block_size)
    }

    /// Finds primary images while validating and merges the retained errors while replaying.
    /// A primary that needs repair is not authentic evidence, so its errors are not retained.
    /// # Errors
    ///
    /// Returns an error when the payload does not cover the primary superblock.
    fn preserve_primary_errors(&mut self, tag: RecoveryTag, payload: &mut [u8]) -> Result<()> {
        if tag.home != self.primary_home()
            || tag.flags & JBD2_TAG_FLAG_DELETED != 0
            || self.primary_repair != PrimaryRepairValidation::NotRequired
        {
            return Ok(());
        }
        match (&self.phase, &self.primary_errors) {
            (RecoveryPhase::Validate, _) => {
                self.primary_errors = PrimaryErrors::Unread;
                Ok(())
            }
            (RecoveryPhase::Replay, PrimaryErrors::Retained(errors)) => {
                errors.carry_into(payload, self.journal.data.geometry.block_size)
            }
            _ => Err(Error::JournalCorrupt),
        }
    }

    /// Resets a bounded pass to the committed prefix start.
    fn reset_walk(&mut self) {
        self.walk = RecoveryWalk {
            cursor: self.summary.start_cursor,
            sequence: self.summary.start_sequence,
            consumed: 0,
            scan_transaction_tags: 0,
            scan_transaction_revokes: 0,
        };
        self.pending = RecoveryPending::Control;
    }

    /// Advances the active walk with circular ring semantics and a hard geometry bound.
    /// # Errors
    ///
    /// Returns an error when consumption exceeds the ring or cursor arithmetic fails.
    fn advance_walk_blocks(&mut self, count: u32) -> Result<()> {
        let next_consumed = self
            .walk
            .consumed
            .checked_add(count)
            .ok_or(Error::ArithmeticOverflow)?;
        if next_consumed > self.journal.data.usable_log_blocks()? {
            return Err(Error::JournalCorrupt);
        }
        for _index in 0..count {
            self.walk.cursor = self.journal.data.next_logical(self.walk.cursor)?;
        }
        self.walk.consumed = next_consumed;
        Ok(())
    }

    /// Returns whether a same-or-later transaction revoked this payload's home block.
    fn is_revoked(&self, block: BlockAddress, sequence: JournalSequence) -> bool {
        self.revokes.iter().any(|revoked| {
            revoked.block == block
                && (revoked.sequence == sequence || revoked.sequence.is_after(sequence))
        })
    }
}

impl RecoveryTag {
    /// Projects the validated recovery address into the checksum parser's wire tag view.
    const fn as_journal_tag(self) -> JournalTag {
        JournalTag {
            block: self.home,
            flags: self.flags,
            checksum: self.checksum,
        }
    }
}
