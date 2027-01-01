//! JBD2 journal loading, replay, checkpointing, and commit construction.
//!
//! The journal code is modeled as typestates: loaded journals must be replayed
//! into a clean state before write transactions can commit, dirty transactions
//! must become durable before checkpoint, and checkpointed transactions can then
//! advance the superblock tail. This keeps crash-ordering rules out of ad hoc
//! booleans in the volume layer.

use alloc::vec::Vec;
use core::{marker::PhantomData, num::NonZeroU32};

use crate::disk::block::{BlockAddress, BlockSize, ByteOffset};
use crate::disk::endian::{
    DiskOffset, be_u16, be_u32, be_u64, le_u16, le_u32, put_be_u16, put_be_u32,
};
use crate::disk::storage::{
    CompletedStorageTransfer, OperationDevice, StorageCompletion, StorageRequest,
    StorageRequestIdentity, StorageTarget,
};
use crate::disk_format::extent::{ExtentInitialization, ExtentTree, ExtentTreeContext};
use crate::disk_format::inode::Inode;
use crate::disk_format::superblock::{FilesystemUuid, JournalUuid, RecoveryState, Superblock};
use crate::error::{Error, Result};
use crate::memory::{self, FallibleVec};
use ext4_checksum::crc32c;

mod backing;
mod commit;
mod overlay;
mod record;
mod recovery;
mod superblock;
#[cfg(test)]
mod tests;

use backing::{JournalLocation, JournalRing};
pub(crate) use overlay::{JournalOverlay, patch_postimage};
pub(crate) use record::Jbd2Header;
pub(crate) use recovery::{
    DeltaCandidateJournal, DeltaRecoverySeed, JournalRecoveryCompletion, JournalRecoveryOperation,
};
pub(crate) use superblock::JournalSuperblock;
use superblock::JournalSuperblockVersion;
pub(crate) mod fast_commit;
use fast_commit::{DeltaProgram, FrameAuthenticator, ProgramDecoder, ScanStep};

// Common JBD2 block header fields. JBD2 stores its control structures big-endian.
const JBD2_MAGIC: u32 = 0xC03B_3998;
const JBD2_DESCRIPTOR_BLOCK: u32 = 1;
const JBD2_COMMIT_BLOCK: u32 = 2;
const JBD2_SUPERBLOCK_V1: u32 = 3;
const JBD2_SUPERBLOCK_V2: u32 = 4;
const JBD2_REVOKE_BLOCK: u32 = 5;

/// Legacy transaction checksums use the compatible feature mask.
const JBD2_FEATURE_COMPAT_CHECKSUM: u32 = 0x0001;

const fn disk_offset(offset: usize) -> DiskOffset {
    DiskOffset::new(offset)
}

// Incompatible feature bits are validated before replay because unsupported
// features can change transaction interpretation.
const JBD2_FEATURE_INCOMPAT_REVOKE: u32 = 0x0001;
const JBD2_FEATURE_INCOMPAT_64BIT: u32 = 0x0002;
const JBD2_FEATURE_INCOMPAT_ASYNC_COMMIT: u32 = 0x0004;
const JBD2_FEATURE_INCOMPAT_CSUM_V2: u32 = 0x0008;
const JBD2_FEATURE_INCOMPAT_CSUM_V3: u32 = 0x0010;
const JBD2_FEATURE_INCOMPAT_FAST_COMMIT: u32 = 0x0020;
const JBD2_SUPPORTED_INCOMPAT: u32 = JBD2_FEATURE_INCOMPAT_REVOKE
    | JBD2_FEATURE_INCOMPAT_64BIT
    | JBD2_FEATURE_INCOMPAT_CSUM_V2
    | JBD2_FEATURE_INCOMPAT_CSUM_V3
    | JBD2_FEATURE_INCOMPAT_FAST_COMMIT;

// Descriptor tags. Escaping protects a payload whose first word matches JBD2_MAGIC.
const JBD2_TAG_FLAG_ESCAPE: u32 = 0x0001;
const JBD2_TAG_FLAG_SAME_UUID: u32 = 0x0002;
const JBD2_TAG_FLAG_DELETED: u32 = 0x0004;
const JBD2_TAG_FLAG_LAST_TAG: u32 = 0x0008;

// JBD2 checksum and layout constants used by both replay and new commits.
const JBD2_CHECKSUM_CRC32C: u8 = 4;
const JOURNAL_HEADER_BYTES: usize = 12;
/// Byte offset of the checksum that authenticates a metadata-checksummed commit block.
const JOURNAL_COMMIT_CHECKSUM_OFFSET: usize = 0x10;
/// Offset of the big-endian commit time in seconds.
const JOURNAL_COMMIT_SECONDS_OFFSET: usize = 0x30;
/// Full commit-header storage, including the trailing alignment bytes before block padding.
const JOURNAL_COMMIT_HEADER_BYTES: usize = 0x40;
const JOURNAL_SUPERBLOCK_BYTES: usize = 1024;
/// One descriptor block and one commit block are the minimum transaction overhead.
const JOURNAL_MIN_TRANSACTION_BLOCKS: u32 = 2;

// An external journal device carries an ext superblock in addition to its JBD2 superblock.
const EXTERNAL_EXT_SUPERBLOCK_OFFSET: u64 = 1024;
const EXTERNAL_EXT_SUPERBLOCK_BYTES: usize = 1024;
const EXT4_SUPER_MAGIC: u16 = 0xEF53;
const EXT4_FEATURE_INCOMPAT_JOURNAL_DEV: u32 = 0x0008;

/// Complete replacement contents of one filesystem block, whoever owns the bytes.
pub(crate) trait Postimage {
    /// Home address on the filesystem device.
    fn block(&self) -> BlockAddress;
    /// Bytes of the complete block.
    fn bytes(&self) -> &[u8];
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Complete filesystem block participating in a journal transaction.
pub(crate) struct JournalBlock {
    block: BlockAddress,
    bytes: Vec<u8>,
}

impl JournalBlock {
    /// Transfers the complete image into one owned home-block write.
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
    /// Creates a complete filesystem block image for a journal transaction.
    pub(crate) fn new(block: BlockAddress, bytes: Vec<u8>) -> Self {
        Self { block, bytes }
    }

    /// Returns the filesystem block address.
    pub(crate) const fn block(&self) -> BlockAddress {
        self.block
    }

    /// Returns the full block bytes.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns mutable full block bytes before commit encoding.
    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

impl Postimage for JournalBlock {
    fn block(&self) -> BlockAddress {
        self.block
    }
    fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// One fully allocated storage write in a journal or checkpoint phase.
#[derive(Debug)]
pub(crate) struct PlannedStorageWrite {
    /// Device that receives this write.
    target: StorageTarget,
    /// Starting device byte offset.
    offset: ByteOffset,
    /// Complete owned write image.
    bytes: Vec<u8>,
}

impl PlannedStorageWrite {
    /// Builds one fully owned write plan.
    pub(crate) const fn new(target: StorageTarget, offset: ByteOffset, bytes: Vec<u8>) -> Self {
        Self {
            target,
            offset,
            bytes,
        }
    }

    /// Converts this plan into the concrete storage request submitted by the reactor.
    pub(crate) fn into_request(self) -> StorageRequest {
        StorageRequest::Write {
            target: self.target,
            offset: self.offset,
            buffer: self.bytes,
        }
    }
}

/// The last home barrier either leaves the checkpointed interval replayable on disk or
/// releases the clean-marker write for explicit journal retirement.
#[derive(Debug)]
pub(crate) enum JournalRetirement {
    /// Only a session-owned internal journal can carry a durable tail forward.
    Retain(PreparedReplayableJournal),
    /// An external log requires the durable empty marker.
    Clear {
        /// Owned write that removes the replay starting point.
        write: PlannedStorageWrite,
        /// Successor available after that write and its device barrier.
        successor: PreparedCleanJournal,
    },
}

/// Log cursor after a transaction whose commit record is not yet durable.
#[derive(Debug)]
pub(crate) struct PreparedLoggedJournal(LoggedJournal);

impl PreparedLoggedJournal {
    /// Transfers the cursor once the commit record has reached storage.
    pub(crate) fn into_logged(self) -> LoggedJournal {
        self.0
    }
}

/// Prepared internal cursor. The descriptor it still references must survive
/// until a successor tail has reached storage.
#[derive(Debug)]
pub(crate) struct PreparedReplayableJournal(JournalData);

impl PreparedReplayableJournal {
    /// Sealed inside the home flush continuation until its matching completion.
    pub(crate) fn into_checkpointed(self) -> Journal<Checkpointed> {
        Journal {
            data: self.0,
            state: PhantomData,
        }
    }
}

/// Home writes of every logged image. Their completion determines when the journal tail may
/// be replaced.
#[derive(Debug)]
pub(crate) struct PreparedJournalCheckpoint {
    /// Preallocated filesystem home-block writes.
    home_writes: Vec<StorageRequest>,
    /// Journal obligation sealed behind the home barrier.
    retirement: JournalRetirement,
}

impl PreparedJournalCheckpoint {
    /// Consumes the checkpoint into its preallocated parts.
    pub(crate) fn into_parts(self) -> (Vec<StorageRequest>, JournalRetirement) {
        (self.home_writes, self.retirement)
    }
}

/// Journal transaction serialized completely before its first lower write.
#[derive(Debug)]
pub(crate) struct PreparedJournalCommit {
    /// Tail publication and journal payload requests, with any required intervening barrier.
    pub(crate) precommit: Vec<StorageRequest>,
    /// Commit-record write issued after precommit writes are durable.
    pub(crate) commit_write: PlannedStorageWrite,
    /// Journal device whose flush establishes commit durability.
    pub(crate) journal_target: StorageTarget,
    /// Log state that the durable commit record establishes.
    pub(crate) logged: PreparedLoggedJournal,
}

/// One transaction with its own checkpoint, for recovery and session boundaries that publish
/// nothing between the commit and the home writes.
#[derive(Debug)]
pub(crate) struct PreparedCheckpointCommit {
    /// Tail publication and journal payload requests, with any required intervening barrier.
    pub(crate) precommit: Vec<StorageRequest>,
    /// Commit-record write issued after precommit writes are durable.
    pub(crate) commit_write: PlannedStorageWrite,
    /// Filesystem home writes issued after the commit record is durable.
    pub(crate) home_writes: Vec<StorageRequest>,
    /// Clean marker written after the home writes are durable.
    pub(crate) clean_write: PlannedStorageWrite,
    /// Journal available after the clean marker is durable.
    pub(crate) successor: PreparedCleanJournal,
}

/// How a transaction becomes reachable from the durable replay origin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplayTail {
    /// Earlier transactions still need replay, so the origin stays where it is.
    Keep,
    /// Every earlier transaction is checkpointed, so the origin moves to this one.
    Advance,
    /// A complete replacement fits outside the live interval and its end marker.
    Replace {
        /// First block of the contiguous transaction hidden until publication.
        start: u32,
    },
    /// Recovery has installed the ordinary prefix and must keep its deltas readable.
    Convert,
}

/// Replay authority advertised by the journal superblock, independent of the
/// space reserved for future fast commits in the mounted ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplayFormat {
    /// Only complete ordinary transactions are discoverable.
    Full,
    /// A delta area belongs to the first uncommitted ordinary transaction.
    Deltas,
}

/// Transaction capacity of the ordinary log, independent of its cursor.
#[derive(Clone, Copy, Debug)]
pub(crate) struct JournalCapacity {
    /// Tags that fit one descriptor block.
    descriptor_tags: usize,
    /// Ring blocks available to records.
    usable_blocks: u32,
    /// Images that one transaction may gather from several mutations.
    shared_images: usize,
    /// Unpadded records beyond the reservation cannot be useful to any commit.
    delta_bytes: usize,
}

/// Transaction checksum profile selected by validated JBD2 features.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum JournalChecksumProfile {
    /// Descriptor, payload, and commit checksums are absent.
    None,
    /// Descriptor tails and truncated 16-bit payload checksums are present.
    V2,
    /// Descriptor tails and full 32-bit payload checksums are present.
    V3,
}

/// Validated JBD2 interpretation policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct JournalProfile {
    /// Payload and control-block checksum representation.
    checksum: JournalChecksumProfile,
    /// Whether tags and revoke records carry 64-bit filesystem block addresses.
    block_numbers_64bit: bool,
}

impl JournalProfile {
    /// Validates feature bits that change JBD2 record interpretation.
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedJournal`] for any ambiguous or unsupported wire profile.
    fn from_superblock(superblock: &JournalSuperblock) -> Result<Self> {
        if superblock.compat & JBD2_FEATURE_COMPAT_CHECKSUM != 0
            || superblock.compat & !JBD2_FEATURE_COMPAT_CHECKSUM != 0
            || superblock.ro_compat != 0
            || superblock.incompat & JBD2_FEATURE_INCOMPAT_ASYNC_COMMIT != 0
            || superblock.incompat & !JBD2_SUPPORTED_INCOMPAT != 0
        {
            return Err(Error::UnsupportedJournal);
        }
        let v2 = superblock.incompat & JBD2_FEATURE_INCOMPAT_CSUM_V2 != 0;
        let v3 = superblock.incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3 != 0;
        let checksum = match (v2, v3) {
            (false, false) => JournalChecksumProfile::None,
            (true, false) => JournalChecksumProfile::V2,
            (false, true) => JournalChecksumProfile::V3,
            (true, true) => return Err(Error::UnsupportedJournal),
        };
        if checksum != JournalChecksumProfile::None
            && superblock.checksum_type != JBD2_CHECKSUM_CRC32C
        {
            return Err(Error::UnsupportedJournal);
        }
        Ok(Self {
            checksum,
            block_numbers_64bit: superblock.incompat & JBD2_FEATURE_INCOMPAT_64BIT != 0,
        })
    }

    /// Returns whether descriptor, payload, revoke, and commit checksums are present.
    const fn has_metadata_checksums(self) -> bool {
        !matches!(self.checksum, JournalChecksumProfile::None)
    }

    /// Returns whether descriptor tags carry full-width v3 checksums.
    const fn has_csum_v3(self) -> bool {
        matches!(self.checksum, JournalChecksumProfile::V3)
    }

    /// Returns whether block addresses carry a high 32-bit word.
    const fn has_64bit(self) -> bool {
        self.block_numbers_64bit
    }
}

/// Validated physical and circular JBD2 address domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct JournalGeometry {
    /// Block size shared by the filesystem and journal device.
    block_size: BlockSize,
    /// Circular range containing transaction records.
    ring: JournalRing,
    /// An additional upper boundary exists only for a separately reserved delta-record area.
    fast_record_end: Option<NonZeroU32>,
}

/// Physical logical-block count, independent of circular record addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct JournalBackingLength(u32);

/// Half-open logical range of delta records; the preceding separator belongs to neither log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FastCommitArea {
    /// First record block after the separator.
    first: u32,
    /// Exclusive backing boundary shared with the complete journal allocation.
    end: u32,
}

impl FastCommitArea {
    /// Converts a zero-based delta-area index into an absolute journal logical block.
    /// # Errors
    /// Rejects arithmetic overflow and an index outside the validated half-open area.
    fn block_at(self, index: u32) -> Result<u32> {
        let logical = self.first.checked_add(index).ok_or(Error::JournalCorrupt)?;
        if logical >= self.end {
            return Err(Error::JournalCorrupt);
        }
        Ok(logical)
    }
}

impl JournalGeometry {
    /// Complete allocation length includes the separator and delta area, independently of the ring.
    const fn backing(self) -> JournalBackingLength {
        JournalBackingLength(match self.fast_record_end {
            Some(end) => end.get(),
            None => self.ring.maxlen,
        })
    }
    /// The fixed separator is never interpreted as either a full or delta journal record.
    /// # Errors
    /// Rejects an overflowing separator boundary before any native offset can be produced.
    fn fast_commits(self) -> Result<Option<FastCommitArea>> {
        self.fast_record_end
            .map(|end| {
                Ok(FastCommitArea {
                    first: self
                        .ring
                        .maxlen
                        .checked_add(1)
                        .ok_or(Error::UnsupportedJournal)?,
                    end: end.get(),
                })
            })
            .transpose()
    }

    /// Checks the physical capacity and selects the ordinary journal ring. If fast commits
    /// are enabled, the separator and reserved tail are excluded from the ordinary ring.
    ///
    /// # Errors
    /// Rejects inconsistent block size, capacity or first block, a reservation that leaves
    /// no ordinary ring, or a nonzero replay start outside that ring.
    fn from_superblock(
        superblock: &JournalSuperblock,
        block_size: BlockSize,
        capacity_blocks: u32,
        expected_first: u32,
    ) -> Result<Self> {
        if superblock.block_size != block_size.bytes() {
            return Err(Error::UnsupportedJournal);
        }
        let maxlen = superblock.maxlen();
        if maxlen == 0 || maxlen > capacity_blocks || superblock.first() != expected_first {
            return Err(Error::UnsupportedJournal);
        }
        let (record_end, fast_commits) =
            if superblock.incompat & JBD2_FEATURE_INCOMPAT_FAST_COMMIT != 0 {
                // Zero selects the format's 256-block reservation. Its first block separates the logs.
                let reserved = if superblock.fast_commit_blocks == 0 {
                    256
                } else {
                    superblock.fast_commit_blocks
                };
                let separator = maxlen
                    .checked_sub(reserved)
                    .ok_or(Error::UnsupportedJournal)?;
                let first = separator.checked_add(1).ok_or(Error::UnsupportedJournal)?;
                if first > maxlen {
                    return Err(Error::UnsupportedJournal);
                }
                (separator, Some(FastCommitArea { first, end: maxlen }))
            } else {
                (maxlen, None)
            };
        if expected_first >= record_end
            || (superblock.start() != 0
                && (superblock.start() < expected_first || superblock.start() >= record_end))
        {
            return Err(Error::UnsupportedJournal);
        }
        Ok(Self {
            block_size,
            ring: JournalRing {
                first: expected_first,
                maxlen: record_end,
            },
            fast_record_end: fast_commits.and_then(|area| NonZeroU32::new(area.end)),
        })
    }
}

/// Next sequence and append position used by all Journal typestates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct JournalCursor {
    /// Sequence expected for the next committed transaction.
    sequence: JournalSequence,
    /// Logical ring block where the next transaction begins.
    head: u32,
}

impl JournalCursor {
    /// Recovers the next transaction sequence and head from clean or dirty superblock state.
    ///
    /// A never-started v2 journal can retain zero in the later-added `s_head` field. Zero is not a
    /// ring address, so only that clean initial state is canonicalized to the first usable block.
    /// # Errors
    ///
    /// Returns [`Error::JournalCorrupt`] when the selected head is outside the validated ring.
    fn from_superblock(superblock: &JournalSuperblock, ring: JournalRing) -> Result<Self> {
        let (sequence, head) = if superblock.start != 0 {
            (superblock.sequence, superblock.start)
        } else {
            let clean_head = match superblock.version {
                JournalSuperblockVersion::V1 => ring.first,
                JournalSuperblockVersion::V2 if superblock.head == 0 => ring.first,
                JournalSuperblockVersion::V2 => superblock.head,
            };
            (superblock.sequence.next(), clean_head)
        };
        if head < ring.first || head >= ring.maxlen {
            return Err(Error::JournalCorrupt);
        }
        Ok(Self { sequence, head })
    }
}

/// Immutable filesystem coordinates and blocks owned by a protocol outside the journal.
/// Replay, commit and checkpoint share this restriction; a journal record cannot manufacture
/// permission to replace the MMP owner's independently updated physical record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FilesystemHomeSpace {
    /// Filesystem identity is distinct from the external journal's own UUID.
    uuid: FilesystemUuid,
    /// Filesystem and journal byte geometry, selected from the primary filesystem.
    block_size: BlockSize,
    /// Exclusive filesystem home-block upper bound.
    block_count: u64,
    /// A declared ownership record is reserved even when absent from all inode mappings.
    mmp: Option<BlockAddress>,
}
impl FilesystemHomeSpace {
    /// Captures validated geometry and ownership placement before journal discovery or replay.
    pub(crate) const fn from_superblock(superblock: &Superblock) -> Self {
        Self {
            uuid: superblock.uuid(),
            block_size: superblock.block_size(),
            block_count: superblock.block_count().as_u64(),
            mmp: match superblock.mmp() {
                Some(parameters) => Some(parameters.block),
                None => None,
            },
        }
    }
    /// Required block width for an independently located journal device.
    pub(crate) const fn block_size(self) -> BlockSize {
        self.block_size
    }
    /// Rejects format-invalid or independently owned journal destinations before effects.
    /// # Errors
    /// Returns journal corruption for out-of-range destinations or ownership-record aliases.
    fn validate(self, block: BlockAddress) -> Result<()> {
        if block.get() >= self.block_count || self.mmp == Some(block) {
            return Err(Error::JournalCorrupt);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// JBD2 journal with typestate-tracked replay and commit phases.
pub(crate) struct Journal<State = Checkpointed> {
    /// Encoding and cursor shared by the distinct journal protocol states.
    data: JournalData,
    /// Distinguishes the operations permitted by this journal.
    state: PhantomData<State>,
}

/// Validated JBD2 encoding and cursor shared across protocol states.
#[derive(Clone, Debug, Eq, PartialEq)]
struct JournalData {
    /// Physical location of the journal blocks.
    location: JournalLocation,
    /// Parsed journal superblock kept as the mutable journal metadata source.
    superblock: JournalSuperblock,
    /// Feature-dependent wire interpretation.
    profile: JournalProfile,
    /// Validated block and circular-log geometry.
    geometry: JournalGeometry,
    /// Append position after the most recent commit, independent of the replay tail.
    cursor: JournalCursor,
    /// Authoritative geometry and independent protocol exclusions for every home write.
    home_space: FilesystemHomeSpace,
}

/// Journal loaded from disk but not yet replayed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LoadedJournal;

/// Result of probing one external-journal candidate by its expected UUID.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "UUID-first probing returns one owning journal payload; indirection adds allocation without a distinct lifetime"
)]
pub(crate) enum ExternalJournalLoad {
    /// Candidate UUID differs and discovery may continue.
    Mismatch,
    /// Candidate exactly matches and carries a fully validated loaded journal.
    Match(Journal<LoadedJournal>),
}

/// All referenced transactions have durable homes. A nonzero replay tail
/// still protects the interval up to the append cursor against premature reuse.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Checkpointed;

/// A full transaction anchors the replay interval. A delta suffix cannot be
/// checkpointed until another full transaction supersedes its last durable tail.
#[derive(Debug)]
pub(crate) struct LoggedJournal {
    /// Cursor for the next ordinary transaction, also the TID of all appended deltas.
    data: JournalData,
    /// Number of durable blocks in the current TID's append-only fast commit area.
    delta_blocks: u32,
}

/// Journal encoding prepared for the successor cursor, before its final flush.
#[derive(Debug)]
pub(crate) struct PreparedCleanJournal(JournalData);

impl PreparedCleanJournal {
    /// Transfers the prepared cursor after the checkpoint's final flush succeeds.
    pub(crate) fn into_clean(self) -> Journal<Checkpointed> {
        Journal {
            data: self.0,
            state: PhantomData,
        }
    }
}

/// Wrapping JBD2 transaction sequence number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct JournalSequence(u32);

impl JournalSequence {
    /// Creates a sequence number from an on-disk or freshly allocated value.
    const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Returns the raw sequence number for block encoding.
    const fn get(self) -> u32 {
        self.0
    }

    /// Returns the next sequence with JBD2 wrapping semantics.
    const fn next(self) -> Self {
        Self(self.0.wrapping_add(1))
    }

    /// Returns the preceding sequence for clean-superblock encoding.
    const fn previous(self) -> Self {
        Self(self.0.wrapping_sub(1))
    }

    /// Compares two wrapping sequence numbers using half-range ordering.
    const fn is_after(self, other: Self) -> bool {
        let distance = self.0.wrapping_sub(other.0);
        distance != 0 && distance < 0x8000_0000
    }
}

impl<State> Journal<State> {
    /// Physical device selected by the validated journal placement.
    pub(crate) const fn storage_target(&self) -> StorageTarget {
        self.data.location.storage_target()
    }

    /// Whether an aborted journal left an error that the filesystem has not recorded yet.
    pub(crate) const fn has_recorded_error(&self) -> bool {
        self.data.superblock.errno != 0
    }
}

impl Journal<Checkpointed> {
    /// Copies encoding state for finalization after the host has drained all journal users.
    /// The snapshot supplies no independent admission or media ownership authority.
    /// # Errors
    /// Returns allocation failure before any close effect is issued.
    pub(crate) fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            data: self.data.try_clone()?,
            state: PhantomData,
        })
    }

    /// A clean journal can omit the feature bit even when ext4 reserves a suffix.
    /// Repartition only after recovery has consumed the original ring.
    /// # Errors
    /// Rejects reservations that would consume the ring or a live replay origin.
    pub(crate) fn reserve_fast_commits(&mut self) -> Result<()> {
        let data = &mut self.data;
        if data.geometry.fast_commits()?.is_some() {
            return Ok(());
        }
        let sb = &mut data.superblock;
        if sb.version != JournalSuperblockVersion::V2 || sb.start() != 0 {
            return Err(Error::UnsupportedJournal);
        }
        sb.incompat |= JBD2_FEATURE_INCOMPAT_FAST_COMMIT;
        let geometry = JournalGeometry::from_superblock(
            sb,
            data.geometry.block_size,
            data.geometry.backing().0,
            data.geometry.ring.first,
        )?;
        if data.cursor.head >= geometry.ring.maxlen {
            data.cursor.head = geometry.ring.first;
        }
        data.geometry = geometry;
        Ok(())
    }

    /// Prepares the first transaction after a checkpoint.
    /// # Errors
    /// Checks block width, replay interval, target identity and log capacity. Serializing the
    /// requests can also fail to allocate before I/O.
    pub(crate) fn prepare_commit(
        &self,
        images: &[impl Postimage],
    ) -> Result<PreparedJournalCommit> {
        self.data.prepare_logged_commit(images, ReplayTail::Advance)
    }

    /// Prepares a transaction that goes straight to checkpoint without a published overlay.
    /// # Errors
    /// Checks the journal, targets and log capacity as for `prepare_commit`. Request encoding
    /// and checkpoint storage allocation can fail before I/O.
    pub(crate) fn prepare_checkpoint_commit(
        &self,
        block_size: BlockSize,
        blocks: Vec<JournalBlock>,
    ) -> Result<PreparedCheckpointCommit> {
        if block_size != self.data.geometry.block_size {
            return Err(Error::InvalidWriteRange);
        }
        self.data
            .prepare_checkpointed_commit(blocks, ReplayTail::Advance)
    }

    /// Prepares the transaction that moves the recorded error into the filesystem. Every earlier
    /// journal superblock write keeps the error; only the final retirement, after the home images
    /// are durable, clears it.
    /// # Errors
    /// Returns the errors of `prepare_checkpoint_commit`.
    pub(crate) fn prepare_error_checkpoint_commit(
        &self,
        block_size: BlockSize,
        blocks: Vec<JournalBlock>,
    ) -> Result<PreparedCheckpointCommit> {
        let mut prepared = self.prepare_checkpoint_commit(block_size, blocks)?;
        let mut acknowledged = self.data.try_clone()?;
        acknowledged.superblock.clear_error()?;
        (prepared.clean_write, prepared.successor) =
            acknowledged.prepare_retirement(prepared.successor.0.cursor)?;
        Ok(prepared)
    }

    /// Transaction capacity that stays valid while commits and checkpoints advance the cursor.
    /// # Errors
    /// Returns invalid descriptor or ring geometry.
    pub(crate) fn capacity(&self) -> Result<JournalCapacity> {
        self.data.capacity()
    }
}

impl JournalData {
    /// Retains the validated fields while cloning the owned backing and encoding.
    /// # Errors
    /// Returns a pre-effect allocation failure.
    fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            location: self.location.try_clone()?,
            superblock: self.superblock.try_clone()?,
            ..*self
        })
    }

    /// Rejects targets outside the journal's home space or inside its own physical storage.
    /// # Errors
    ///
    /// Returns corruption when the destination overlaps independent ownership or journal storage.
    fn validate_replay_target(&self, block: BlockAddress) -> Result<()> {
        self.home_space.validate(block)?;
        if self.location.contains_home_block(block)? {
            return Err(Error::JournalCorrupt);
        }
        Ok(())
    }

    /// Advances a logical journal block with ring wraparound.
    /// # Errors
    ///
    /// Returns an error when the logical block is outside the validated journal ring.
    fn next_logical(&self, logical: u32) -> Result<u32> {
        self.geometry.ring.next(logical)
    }

    /// Maps a logical journal block to a byte offset for this journal.
    /// # Errors
    ///
    /// Returns an error when the journal location cannot map `logical` to a device offset.
    fn offset_of(&self, logical: u32, block_size: BlockSize) -> Result<ByteOffset> {
        self.location.offset_of(logical, block_size)
    }
}
