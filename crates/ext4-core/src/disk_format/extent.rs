//! Extent tree parsing, mapping, and mutation serialization.

use alloc::vec::Vec;
use core::num::NonZeroU64;

use crate::disk::block::{BlockAddress, BlockSize, ByteOffset};
use crate::disk::endian::{DiskOffset, le_u16, le_u32, put_le_u16, put_le_u32};
use crate::disk::storage::OperationDevice;
use crate::disk_format::inode::{InodeExtentRoot, InodeId};
use crate::error::{Error, Result};
use crate::memory::{self, FallibleVec};
use ext4_checksum::crc32c;

mod leaf_cache;
pub(crate) use leaf_cache::LeafCache;
mod tail;
pub(crate) use tail::{
    ExtentAllocation, ExtentAllocationCursor, ExtentMappingCursor, ExtentTail, visit_allocations,
};

/// Magic value stored at the start of every ext4 extent header.
const EXTENT_MAGIC: u16 = 0xF30A;
/// Size of an extent or index header in bytes.
const EXTENT_HEADER_SIZE: usize = 12;

/// Narrow synchronous reader used only while walking external extent-tree nodes.
///
/// The two concrete implementations are the operation device and a mutation-local view that
/// overlays already staged extent blocks.
pub(crate) trait ExtentNodeReader {
    /// Only readers that can account for every overlay may lend a whole block.
    /// A mutation-local reader can have newer staged bytes than the volume cache.
    fn resident_extent_block(&self, _block: BlockAddress, _size: BlockSize) -> Option<&[u8]> {
        None
    }

    /// Reads one exact extent-node range.
    /// # Errors
    ///
    /// Returns an error when the backing operation requests storage or the range is invalid.
    fn read_extent_bytes(&mut self, offset: ByteOffset, out: &mut [u8]) -> Result<()>;
}

impl ExtentNodeReader for OperationDevice<'_> {
    fn resident_extent_block(&self, block: BlockAddress, size: BlockSize) -> Option<&[u8]> {
        self.resident_metadata_block(block, size)
    }

    fn read_extent_bytes(&mut self, offset: ByteOffset, out: &mut [u8]) -> Result<()> {
        self.read_metadata_exact_at(offset, out)
    }
}
/// Size of one extent leaf or index entry in bytes.
const EXTENT_ENTRY_SIZE: usize = 12;
/// Maximum initialized extent length and bias applied to uninitialized lengths in `ee_len`.
const EXTENT_LEN_INITIALIZED_MAX: u16 = 0x8000;
/// Maximum initialized extent length widened for normalization arithmetic.
const EXTENT_LEN_INITIALIZED_MAX_U32: u32 = 0x8000;
/// Maximum uninitialized extent length widened for normalization arithmetic.
const EXTENT_LEN_UNINITIALIZED_MAX_U32: u32 = 0x7FFF;
/// Bytes available in an inode `i_block` extent root.
const INODE_ROOT_BYTES: usize = 60;
/// Maximum entries that fit in the inode root.
const INODE_ROOT_ENTRY_CAPACITY: usize = 4;
/// Checksum tail bytes reserved at the end of external extent blocks.
const EXTENT_TAIL_SIZE: usize = 4;
/// ext4 extent trees are bounded; deeper trees are rejected before recursion.
pub(crate) const MAX_EXTENT_DEPTH: u16 = 5;
/// Depths zero through four can lie below the deepest inode root.
const MAX_EXTERNAL_LEVELS: usize = 5;
/// Exclusive end of ext4 payload blocks; the final u32 value is reserved as a sentinel.
pub(crate) const LOGICAL_BLOCK_EXCLUSIVE_END: u64 = 0xffff_ffff;

/// Builds an extent-tree field offset.
const fn disk_offset(offset: usize) -> DiskOffset {
    DiskOffset::new(offset)
}

/// Logical block address inside a file.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct LogicalBlock(u32);

impl LogicalBlock {
    /// Creates a logical block address from an on-disk extent field.
    #[must_use]
    pub const fn from_u32(value: u32) -> Self {
        Self(value)
    }

    /// Returns the logical block value for on-disk encoding.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    /// Returns the logical block value widened for arithmetic.
    #[must_use]
    pub fn as_u64(self) -> u64 {
        u64::from(self.0)
    }
}

impl TryFrom<u64> for LogicalBlock {
    type Error = Error;

    fn try_from(value: u64) -> Result<Self> {
        Ok(Self(
            u32::try_from(value).map_err(|_| Error::ArithmeticOverflow)?,
        ))
    }
}

/// Non-zero length of an extent in blocks.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ExtentLength(u16);

impl ExtentLength {
    /// Creates an extent length.
    ///
    /// # Errors
    /// Returns an error when the extent length is zero or exceeds ext4's initialized-extent
    /// maximum.
    pub fn new(value: u16) -> Result<Self> {
        if value == 0 || value > EXTENT_LEN_INITIALIZED_MAX {
            Err(Error::InvalidExtentTree)
        } else {
            Ok(Self(value))
        }
    }

    /// Returns the length in blocks.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    /// Returns the length widened for arithmetic.
    #[must_use]
    pub fn as_u32(self) -> u32 {
        u32::from(self.0)
    }

    /// Returns the length widened for arithmetic.
    #[must_use]
    pub fn as_u64(self) -> u64 {
        u64::from(self.0)
    }
}

/// Result of mapping a logical file block through an extent tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockMapping {
    /// The logical block is backed by this physical block.
    Physical(BlockAddress),
    /// The logical block is backed by an uninitialized extent and reads as zero.
    Uninitialized,
    /// The logical block is a sparse hole.
    Hole,
}

/// Maximal homogeneous extent-tree run beginning at one logical block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtentBlockRun {
    /// Initialized blocks backed by consecutive physical blocks.
    Initialized {
        /// First physical block corresponding to the requested logical start.
        physical_start: BlockAddress,
        /// Non-zero consecutive block count.
        blocks: NonZeroU64,
    },
    /// Consecutive allocated blocks whose contents must read as zero.
    Uninitialized {
        /// First physical block, retained independently of zero-read semantics.
        physical_start: BlockAddress,
        /// Non-zero consecutive block count.
        blocks: NonZeroU64,
    },
    /// Consecutive sparse logical blocks before the next allocated extent.
    Hole {
        /// Non-zero consecutive block count.
        blocks: NonZeroU64,
    },
}

impl ExtentBlockRun {
    /// Number of logical blocks covered by this run.
    #[must_use]
    pub const fn blocks(self) -> NonZeroU64 {
        match self {
            Self::Initialized { blocks, .. }
            | Self::Uninitialized { blocks, .. }
            | Self::Hole { blocks } => blocks,
        }
    }
}

/// Initialization state encoded in an ext4 leaf extent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtentInitialization {
    /// Extent payload contains initialized file data.
    Initialized,
    /// Extent payload is allocated but must read as zero until initialized.
    Uninitialized,
}

impl ExtentInitialization {
    /// Largest block count encodable for this initialization state.
    pub(crate) const fn maximum_length(self) -> u32 {
        match self {
            Self::Initialized => EXTENT_LEN_INITIALIZED_MAX_U32,
            Self::Uninitialized => EXTENT_LEN_UNINITIALIZED_MAX_U32,
        }
    }
}

/// Checksum context required for external extent blocks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtentTreeContext {
    /// Metadata checksum fields when the volume advertises metadata checksums.
    checksum: Option<ExtentBlockChecksum>,
}

impl ExtentTreeContext {
    /// Creates a context for a filesystem without external extent checksums.
    #[must_use]
    pub const fn none() -> Self {
        Self { checksum: None }
    }

    /// Creates a metadata-checksum context for one inode extent tree.
    #[must_use]
    pub const fn metadata_csum(seed: u32, inode_id: InodeId, generation: u32) -> Self {
        Self {
            checksum: Some(ExtentBlockChecksum {
                seed,
                inode_id,
                generation,
            }),
        }
    }
}

/// Metadata checksum fields for one inode extent tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ExtentBlockChecksum {
    /// Filesystem checksum seed.
    seed: u32,
    /// Inode number owning the extent tree.
    inode_id: InodeId,
    /// Inode generation owning the extent tree.
    generation: u32,
}

/// A leaf extent mapping a logical block run to a physical block run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extent {
    /// First logical file block covered by this run.
    logical_start: LogicalBlock,
    /// Non-zero number of logical blocks in this run.
    len: ExtentLength,
    /// First physical filesystem block backing this run.
    physical_start: BlockAddress,
    /// Initialization state encoded in `ee_len`.
    initialization: ExtentInitialization,
}

impl Extent {
    /// Creates an initialized extent after callers have validated fields.
    pub(crate) fn initialized(
        logical_start: LogicalBlock,
        len: ExtentLength,
        physical_start: BlockAddress,
    ) -> Self {
        Self::from_parts(
            logical_start,
            len,
            physical_start,
            ExtentInitialization::Initialized,
        )
    }

    /// Creates an uninitialized extent after callers have validated fields.
    pub(crate) fn uninitialized(
        logical_start: LogicalBlock,
        len: ExtentLength,
        physical_start: BlockAddress,
    ) -> Self {
        Self::from_parts(
            logical_start,
            len,
            physical_start,
            ExtentInitialization::Uninitialized,
        )
    }

    /// Creates a typed extent from fully validated parts.
    const fn from_parts(
        logical_start: LogicalBlock,
        len: ExtentLength,
        physical_start: BlockAddress,
        initialization: ExtentInitialization,
    ) -> Self {
        Self {
            logical_start,
            len,
            physical_start,
            initialization,
        }
    }

    /// Logical first file block covered by this extent.
    #[must_use]
    pub const fn logical_start(self) -> LogicalBlock {
        self.logical_start
    }

    /// Number of blocks covered by this extent.
    #[must_use]
    pub const fn len(self) -> ExtentLength {
        self.len
    }

    /// First physical block covered by this extent.
    #[must_use]
    pub const fn physical_start(self) -> BlockAddress {
        self.physical_start
    }

    /// Initialization state of this extent.
    #[must_use]
    pub const fn initialization(self) -> ExtentInitialization {
        self.initialization
    }

    /// Returns the exclusive logical end for range validation.
    #[must_use]
    pub(crate) fn end_logical(self) -> u64 {
        self.logical_start
            .as_u64()
            .saturating_add(self.len.as_u64())
    }

    /// Converts a covered logical coordinate to its allocated physical coordinate.
    /// # Errors
    /// Returns invalid-extent-tree for an uncovered coordinate or physical overflow.
    fn physical_at(self, logical: LogicalBlock) -> Result<BlockAddress> {
        if logical.as_u64() >= self.end_logical() {
            return Err(Error::InvalidExtentTree);
        }
        let delta = logical
            .as_u64()
            .checked_sub(self.logical_start.as_u64())
            .ok_or(Error::InvalidExtentTree)?;
        Ok(BlockAddress::new(
            self.physical_start
                .get()
                .checked_add(delta)
                .ok_or(Error::InvalidExtentTree)?,
        ))
    }

    /// Constructs the next size-limited piece on one side of an initialization boundary.
    /// # Errors
    /// Rejects an invalid address, length or physical displacement before replacing a run.
    fn initialization_piece(self, start: u64, end: u64, blocks: u64) -> Result<(Self, u64)> {
        let initialized = start < blocks;
        let boundary = if initialized { end.min(blocks) } else { end };
        let count = boundary
            .checked_sub(start)
            .ok_or(Error::ArithmeticOverflow)?
            .min(u64::from(EXTENT_LEN_UNINITIALIZED_MAX_U32));
        let logical = LogicalBlock::try_from(start)?;
        let physical = self.physical_at(logical)?;
        let len = ExtentLength::new(u16::try_from(count).map_err(|_| Error::ArithmeticOverflow)?)?;
        let piece = if initialized {
            Self::initialized(logical, len, physical)
        } else {
            Self::uninitialized(logical, len, physical)
        };
        Ok((piece, count))
    }

    /// Selects a nonempty logical subrange, keeping its physical displacement and state.
    /// # Errors
    /// Rejects empty, reversed or uncovered ranges, unrepresentable lengths and overflow when
    /// translating the first logical block to its physical address.
    pub(crate) fn subrange(self, first: u64, end: u64) -> Result<Self> {
        if first >= end || end > self.end_logical() {
            return Err(Error::InvalidExtentTree);
        }
        let logical = LogicalBlock::try_from(first)?;
        let len = u16::try_from(end.checked_sub(first).ok_or(Error::InvalidExtentTree)?)
            .map_err(|_| Error::InvalidExtentTree)?;
        Ok(Self::from_parts(
            logical,
            ExtentLength::new(len)?,
            self.physical_at(logical)?,
            self.initialization,
        ))
    }

    /// Maps a logical block if it falls inside this extent.
    #[must_use]
    pub fn map_logical(self, logical_block: LogicalBlock) -> BlockMapping {
        let start = self.logical_start.as_u64();
        let end = match start.checked_add(self.len.as_u64()) {
            Some(end) => end,
            None => return BlockMapping::Hole,
        };
        if logical_block.as_u64() < start || logical_block.as_u64() >= end {
            return BlockMapping::Hole;
        }
        let Some(logical_offset) = logical_block.as_u64().checked_sub(start) else {
            return BlockMapping::Hole;
        };
        let Some(physical) = self.physical_start.get().checked_add(logical_offset) else {
            return BlockMapping::Hole;
        };
        match self.initialization {
            ExtentInitialization::Initialized => {
                BlockMapping::Physical(BlockAddress::new(physical))
            }
            ExtentInitialization::Uninitialized => BlockMapping::Uninitialized,
        }
    }
}

/// Parsed extent tree from an inode's `i_block` and external extent blocks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtentTree {
    /// Leaf extents collected in on-disk traversal order.
    extents: Vec<Extent>,
    /// External metadata blocks from the leaves upward, each level in logical order.
    metadata_blocks: Vec<BlockAddress>,
}

impl ExtentTree {
    /// Loads an extent tree, following external index blocks up to the ext4 depth limit.
    ///
    /// # Errors
    /// Propagates node reads, depth and routing checks and checksum verification failures.
    /// Collecting metadata addresses and leaf runs, then normalizing them, can also fail.
    pub fn load_inode_tree(
        root: &InodeExtentRoot,
        block_size: BlockSize,
        reader: &mut impl ExtentNodeReader,
        context: ExtentTreeContext,
    ) -> Result<Self> {
        let mut extents = Vec::new();
        let mut metadata_levels = MetadataLevels::default();
        load_external_extent_nodes(
            root.bytes(),
            block_size,
            reader,
            context,
            &mut extents,
            &mut metadata_levels,
        )?;
        normalize_extents(&mut extents)?;
        Ok(Self {
            extents,
            metadata_blocks: metadata_levels.into_serialization_order()?,
        })
    }

    /// Leaf extents in normalized logical order.
    #[must_use]
    pub fn extents(&self) -> &[Extent] {
        &self.extents
    }
}

/// Three replacement pieces and the run on either side of them.
const REPLACEMENT_WINDOW_RUNS: usize = 5;

/// Mutable extent tree used by write transactions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MutableExtentTree {
    /// Leaf extents in logical order, none overlapping or mergeable with its neighbor.
    /// Every constructor and edit establishes this, so no reader or edit rechecks the list.
    extents: Vec<Extent>,
    /// External blocks reserved for serialization, which fills them from the leaves upward.
    /// A loaded tree keeps this order, so a node whose entries did not change keeps its block.
    metadata_blocks: Vec<BlockAddress>,
}

impl MutableExtentTree {
    /// Sorts and normalizes the supplied extents to build a mutable tree.
    ///
    /// # Errors
    /// Rejects overlap or a run beyond the logical address domain. Sorting, checking
    /// adjacency and allocating the normalized list can fail; runs too long to combine
    /// remain separate.
    pub fn from_extents(mut extents: Vec<Extent>) -> Result<Self> {
        normalize_extents(&mut extents)?;
        Ok(Self {
            extents,
            metadata_blocks: Vec::new(),
        })
    }

    /// Loads a mutable extent tree from an inode root.
    ///
    /// # Errors
    /// Returns an error when loading the backing immutable tree fails.
    pub fn load_inode_tree(
        root: &InodeExtentRoot,
        block_size: BlockSize,
        reader: &mut impl ExtentNodeReader,
        context: ExtentTreeContext,
    ) -> Result<Self> {
        let tree = ExtentTree::load_inode_tree(root, block_size, reader, context)?;
        Ok(Self {
            extents: tree.extents,
            metadata_blocks: tree.metadata_blocks,
        })
    }

    /// Maps a logical file block to a physical block, uninitialized extent, or sparse hole.
    #[must_use]
    pub fn map_logical(&self, logical_block: LogicalBlock) -> BlockMapping {
        map_extents(self.extents.as_slice(), logical_block)
    }

    /// Normalized leaf extents.
    #[must_use]
    pub fn extents(&self) -> &[Extent] {
        self.extents.as_slice()
    }

    /// Replaces the leaf extents and restores normalized order.
    ///
    /// # Errors
    /// Normalization rejects overlap and out-of-domain runs and can fail arithmetic or
    /// allocation. The existing leaves are replaced only after normalization succeeds.
    pub(crate) fn replace_extents(&mut self, mut extents: Vec<Extent>) -> Result<()> {
        normalize_extents(&mut extents)?;
        self.extents = extents;
        Ok(())
    }

    /// Returns true when any leaf extent is uninitialized.
    #[must_use]
    pub fn contains_uninitialized(&self) -> bool {
        self.extents
            .iter()
            .any(|extent| extent.initialization() == ExtentInitialization::Uninitialized)
    }

    /// Inserts one initialized logical block mapping, extending adjacent extents when possible.
    ///
    /// # Errors
    /// Rejects overlapping or out-of-range mappings and reports failure to grow the run list.
    pub fn insert_or_extend_initialized(
        &mut self,
        logical_block: LogicalBlock,
        physical_block: BlockAddress,
    ) -> Result<()> {
        self.insert_extent(Extent::initialized(
            logical_block,
            ExtentLength::new(1)?,
            physical_block,
        ))
    }

    /// Observes allocated storage independently of its zero-read initialization state.
    /// # Errors
    /// Returns invalid-extent-tree for a physical-coordinate overflow.
    pub(crate) fn allocated_block(&self, logical: LogicalBlock) -> Result<Option<BlockAddress>> {
        let Some((_, extent)) = covering_extent(&self.extents, logical) else {
            return Ok(None);
        };
        extent.physical_at(logical).map(Some)
    }

    /// Reserves one zero-readable block without claiming initialized disk contents.
    /// # Errors
    /// Rejects overlapping or out-of-range mappings and reports failure to grow the run list.
    pub(crate) fn insert_uninitialized(
        &mut self,
        logical: LogicalBlock,
        physical: BlockAddress,
    ) -> Result<()> {
        self.insert_extent(Extent::uninitialized(
            logical,
            ExtentLength::new(1)?,
            physical,
        ))
    }

    /// Adds one run to a hole, joining it with adjacent compatible runs.
    /// # Errors
    /// Rejects overlapping or out-of-range mappings and reports failure to grow the run list.
    /// The tree is unchanged on failure.
    pub(crate) fn insert_extent(&mut self, extent: Extent) -> Result<()> {
        let index = self
            .extents
            .partition_point(|run| run.logical_start <= extent.logical_start);
        self.replace_runs(index, 0, &[extent])
    }

    /// Replaces `removed` runs at `index` with at most three ordered pieces.
    ///
    /// Only the two surrounding runs can merge with the pieces. Joining a piece keeps the outer
    /// bound of such a run and lengthens it, so it still cannot merge with the run beyond it.
    /// # Errors
    /// Rejects overlap, a piece past the logical domain and physical overflow, and reports
    /// failure to grow the run list. The tree is unchanged on failure.
    fn replace_runs(&mut self, index: usize, removed: usize, pieces: &[Extent]) -> Result<()> {
        let first = index.saturating_sub(1);
        let end = index
            .checked_add(removed)
            .ok_or(Error::ArithmeticOverflow)?;
        let beyond = end.saturating_add(1).min(self.extents.len());
        let before = self
            .extents
            .get(first..index)
            .ok_or(Error::InvalidExtentTree)?;
        let after = self
            .extents
            .get(end..beyond)
            .ok_or(Error::InvalidExtentTree)?;
        let mut merged = [None; REPLACEMENT_WINDOW_RUNS];
        let mut slots = merged.iter_mut();
        let mut pending: Option<Extent> = None;
        for run in before.iter().chain(pieces).chain(after).copied() {
            if run.end_logical() > LOGICAL_BLOCK_EXCLUSIVE_END {
                return Err(Error::InvalidExtentTree);
            }
            pending = Some(match pending {
                Some(last) => match merge_adjacent_extents(last, run)? {
                    Some(joined) => joined,
                    None => {
                        *slots.next().ok_or(Error::InvalidExtentTree)? = Some(last);
                        run
                    }
                },
                None => run,
            });
        }
        if let Some(last) = pending {
            *slots.next().ok_or(Error::InvalidExtentTree)? = Some(last);
        }

        let growth = merged
            .iter()
            .flatten()
            .count()
            .saturating_sub(beyond.saturating_sub(first));
        self.extents
            .try_reserve(growth)
            .map_err(|_| Error::OutOfMemory)?;
        let mut position = first;
        for run in merged.into_iter().flatten() {
            if position < beyond {
                *self
                    .extents
                    .get_mut(position)
                    .ok_or(Error::InvalidExtentTree)? = run;
            } else {
                self.extents.try_insert(position, run)?;
            }
            position = position.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        }
        for _ in position..beyond {
            self.extents.try_remove_at(position)?;
        }
        Ok(())
    }

    /// Encodes visible initialized blocks and an unwritten allocation tail without payload I/O.
    /// The owning transaction must independently establish initialization before exposing blocks.
    /// # Errors
    /// Preserves allocation, extent-length and coordinate overflow failures before publication.
    pub(crate) fn set_initialized_prefix(&mut self, blocks: u64) -> Result<()> {
        if self.try_set_initialized_prefix_in_place(blocks)? {
            return Ok(());
        }
        let mut replacement = Vec::new();
        for extent in &self.extents {
            let mut start = extent.logical_start().as_u64();
            let end = extent.end_logical();
            while start < end {
                let (piece, count) = extent.initialization_piece(start, end, blocks)?;
                replacement.try_push(piece)?;
                start = start.checked_add(count).ok_or(Error::ArithmeticOverflow)?;
            }
        }
        normalize_extents(&mut replacement)?;
        self.extents = replacement;
        Ok(())
    }

    /// Changes a bounded singleton run without reallocating, leaving the tree untouched on a miss.
    /// # Errors
    /// Preserves checked logical and physical coordinates and the extent length before replacement.
    pub(crate) fn try_set_initialized_prefix_in_place(&mut self, blocks: u64) -> Result<bool> {
        if self.extents.capacity() <= INODE_ROOT_ENTRY_CAPACITY
            && let [extent] = self.extents.as_mut_slice()
        {
            let start = extent.logical_start().as_u64();
            let end = extent.end_logical();
            let changes_whole_run = (blocks <= start
                && extent.initialization() == ExtentInitialization::Initialized)
                || (blocks >= end
                    && extent.initialization() == ExtentInitialization::Uninitialized);
            // A whole run within either encoding limit needs neither a split nor a merge.
            if changes_whole_run
                && end <= LOGICAL_BLOCK_EXCLUSIVE_END
                && extent.len().as_u32() <= EXTENT_LEN_UNINITIALIZED_MAX_U32
            {
                let (piece, count) = extent.initialization_piece(start, end, blocks)?;
                if start.checked_add(count).ok_or(Error::ArithmeticOverflow)? == end {
                    *extent = piece;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Splits an unwritten run to initialize exactly one block. The owning transaction stages
    /// a complete initialized block before publishing this tree; failure discards the staged tree.
    /// # Errors
    /// Rejects a block outside unwritten storage and coordinate overflow, and reports failure to
    /// grow the run list.
    pub(crate) fn initialize_block(&mut self, logical: LogicalBlock) -> Result<BlockAddress> {
        let (index, extent) = covering_extent(&self.extents, logical)
            .filter(|(_, extent)| extent.initialization == ExtentInitialization::Uninitialized)
            .ok_or(Error::InvalidExtentTree)?;
        let physical = extent.physical_at(logical)?;
        let prefix = logical
            .as_u64()
            .checked_sub(extent.logical_start.as_u64())
            .ok_or(Error::InvalidExtentTree)?;
        let suffix = extent
            .len
            .as_u64()
            .checked_sub(prefix)
            .and_then(|value| value.checked_sub(1))
            .ok_or(Error::InvalidExtentTree)?;
        let piece = |start: LogicalBlock, blocks: u64| -> Result<Extent> {
            Ok(Extent::uninitialized(
                start,
                ExtentLength::new(u16::try_from(blocks).map_err(|_| Error::ArithmeticOverflow)?)?,
                extent.physical_at(start)?,
            ))
        };
        let initialized = Extent::initialized(logical, ExtentLength::new(1)?, physical);
        let following = || -> Result<Extent> {
            let next = logical
                .as_u64()
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?;
            piece(LogicalBlock::try_from(next)?, suffix)
        };
        match (prefix, suffix) {
            (0, 0) => self.replace_runs(index, 1, &[initialized])?,
            (0, _) => self.replace_runs(index, 1, &[initialized, following()?])?,
            (_, 0) => self.replace_runs(
                index,
                1,
                &[piece(extent.logical_start, prefix)?, initialized],
            )?,
            (_, _) => self.replace_runs(
                index,
                1,
                &[
                    piece(extent.logical_start, prefix)?,
                    initialized,
                    following()?,
                ],
            )?,
        }
        Ok(physical)
    }

    /// External extent metadata blocks currently reserved for this tree.
    #[must_use]
    pub fn metadata_blocks(&self) -> &[BlockAddress] {
        self.metadata_blocks.as_slice()
    }

    /// Transfers the ordered reservations to staging for adjustment before serialization.
    #[must_use]
    pub(crate) fn take_metadata_blocks(&mut self) -> Vec<BlockAddress> {
        core::mem::take(&mut self.metadata_blocks)
    }

    /// Replaces external extent metadata block reservations.
    pub fn set_metadata_blocks(&mut self, metadata_blocks: Vec<BlockAddress>) {
        self.metadata_blocks = metadata_blocks;
    }

    /// Computes the number of external extent metadata blocks required to serialize this tree.
    ///
    /// # Errors
    /// Returns an error when the tree would exceed the ext4 maximum depth.
    pub fn required_metadata_blocks(&self, block_size: BlockSize) -> Result<usize> {
        required_metadata_blocks(self.extents.len(), block_size)
    }

    /// Serializes this tree into an inode root plus external extent metadata blocks.
    ///
    /// # Errors
    /// Requires the exact metadata block count for the tree shape. Depth and layout checks,
    /// node encoding, checksums and retaining external images can also fail.
    pub fn serialize(
        &self,
        block_size: BlockSize,
        context: ExtentTreeContext,
    ) -> Result<SerializedExtentTree> {
        let required = self.required_metadata_blocks(block_size)?;
        if self.metadata_blocks.len() != required {
            return Err(Error::InvalidExtentTree);
        }
        if self.extents.len() <= INODE_ROOT_ENTRY_CAPACITY {
            return Ok(SerializedExtentTree {
                inode_root: serialize_extent_root(self.extents.as_slice())?,
                external_blocks: Vec::new(),
            });
        }

        let capacity = external_entry_capacity(block_size)?;
        let mut block_index = 0_usize;
        let mut external_blocks = Vec::new();
        let mut nodes = Vec::new();

        let mut remaining_extents = self.extents.as_slice();
        while !remaining_extents.is_empty() {
            let chunk_len = core::cmp::min(capacity, remaining_extents.len());
            let (chunk, remainder) = remaining_extents
                .split_at_checked(chunk_len)
                .ok_or(Error::InvalidExtentTree)?;
            let block = *self
                .metadata_blocks
                .get(block_index)
                .ok_or(Error::InvalidExtentTree)?;
            block_index = block_index
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?;
            let bytes = serialize_external_extent_node(block_size, 0, chunk, context)?;
            external_blocks.try_push(SerializedExtentBlock { block, bytes })?;
            let node = SerializedNode {
                first_logical: chunk
                    .first()
                    .ok_or(Error::InvalidExtentTree)?
                    .logical_start(),
                depth: 0,
                block,
            };
            // With one external block, this leaf is the root's only child.
            if required == 1 {
                return Ok(SerializedExtentTree {
                    inode_root: serialize_index_root(1, core::slice::from_ref(&node))?,
                    external_blocks,
                });
            }
            nodes.try_push(node)?;
            remaining_extents = remainder;
        }

        while nodes.len() > INODE_ROOT_ENTRY_CAPACITY {
            let child_depth = nodes.first().ok_or(Error::InvalidExtentTree)?.depth;
            let parent_depth = child_depth
                .checked_add(1)
                .ok_or(Error::UnsupportedExtentDepth)?;
            if parent_depth >= MAX_EXTENT_DEPTH {
                return Err(Error::UnsupportedExtentDepth);
            }
            let mut parents = Vec::new();
            let mut remaining_nodes = nodes.as_slice();
            while !remaining_nodes.is_empty() {
                let chunk_len = core::cmp::min(capacity, remaining_nodes.len());
                let (chunk, remainder) = remaining_nodes
                    .split_at_checked(chunk_len)
                    .ok_or(Error::InvalidExtentTree)?;
                let block = *self
                    .metadata_blocks
                    .get(block_index)
                    .ok_or(Error::InvalidExtentTree)?;
                block_index = block_index
                    .checked_add(1)
                    .ok_or(Error::ArithmeticOverflow)?;
                let bytes =
                    serialize_external_index_node(block_size, parent_depth, chunk, context)?;
                external_blocks.try_push(SerializedExtentBlock { block, bytes })?;
                parents.try_push(SerializedNode {
                    first_logical: chunk.first().ok_or(Error::InvalidExtentTree)?.first_logical,
                    depth: parent_depth,
                    block,
                })?;
                remaining_nodes = remainder;
            }
            nodes = parents;
        }

        let child_depth = nodes.first().ok_or(Error::InvalidExtentTree)?.depth;
        let root_depth = child_depth
            .checked_add(1)
            .ok_or(Error::UnsupportedExtentDepth)?;
        if root_depth > MAX_EXTENT_DEPTH {
            return Err(Error::UnsupportedExtentDepth);
        }
        Ok(SerializedExtentTree {
            inode_root: serialize_index_root(root_depth, nodes.as_slice())?,
            external_blocks,
        })
    }
}

/// Serialized extent tree ready to stage in a transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SerializedExtentTree {
    /// Inode `i_block` extent root bytes.
    inode_root: [u8; INODE_ROOT_BYTES],
    /// External extent metadata block images.
    external_blocks: Vec<SerializedExtentBlock>,
}

impl SerializedExtentTree {
    /// Inode `i_block` extent root bytes.
    #[must_use]
    pub const fn inode_root(&self) -> &[u8; INODE_ROOT_BYTES] {
        &self.inode_root
    }

    /// External extent metadata block images.
    #[cfg(test)]
    #[must_use]
    pub fn external_blocks(&self) -> &[SerializedExtentBlock] {
        self.external_blocks.as_slice()
    }

    /// Transfers the encoded external blocks to a staging consumer.
    pub(crate) fn into_external_blocks(self) -> Vec<SerializedExtentBlock> {
        self.external_blocks
    }
}

/// Serialized external extent metadata block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SerializedExtentBlock {
    /// Physical block that stores this extent metadata node.
    block: BlockAddress,
    /// Full block image.
    bytes: Vec<u8>,
}

impl SerializedExtentBlock {
    /// Physical block that stores this extent metadata node.
    #[cfg(test)]
    #[must_use]
    pub const fn block(&self) -> BlockAddress {
        self.block
    }

    /// Full block image.
    #[cfg(test)]
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Transfers the physical identity and full encoded byte allocation together.
    pub(crate) fn into_parts(self) -> (BlockAddress, Vec<u8>) {
        (self.block, self.bytes)
    }
}

/// Serialized external node used while building parent indexes.
#[derive(Clone, Debug, Eq, PartialEq)]
struct SerializedNode {
    /// First logical block covered by this child node.
    first_logical: LogicalBlock,
    /// Node depth, where leaf nodes are zero.
    depth: u16,
    /// Physical block containing this node.
    block: BlockAddress,
}

/// External extent node waiting to be read in depth-first disk order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingExtentNode {
    /// Physical block containing the child node.
    block: BlockAddress,
    /// Depth required by the parent index entry.
    expected_depth: u16,
    /// Logical interval the parent index routes to this child.
    route: NodeRoute,
}

/// Logical-block interval that the parent index routes to one extent-tree node.
///
/// Lookup descends through the last index entry whose `ei_block` does not exceed the target,
/// so a child is reachable only for `[ei_block, next ei_block)`, bounded by its own parent. A
/// node whose entries leave that interval, or whose first entry does not begin at `ei_block`,
/// maps blocks differently from routed lookup and is malformed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct NodeRoute {
    /// Required first entry key; the inode root has none.
    start: Option<u32>,
    /// Exclusive logical end inherited from the next sibling or an ancestor.
    end: u64,
}

impl NodeRoute {
    /// The inode-resident root covers every payload block.
    pub(super) const ROOT: Self = Self {
        start: None,
        end: LOGICAL_BLOCK_EXCLUSIVE_END,
    };

    /// Interval routed by an index entry keyed at `start`.
    pub(super) const fn indexed(start: u32, end: u64) -> Self {
        Self {
            start: Some(start),
            end,
        }
    }

    /// Exclusive logical end of this interval.
    pub(super) const fn end(self) -> u64 {
        self.end
    }

    /// Interval of the child selected by entry `index` of an index node already validated
    /// against this route.
    /// # Errors
    /// Returns an error when `index` is not a live entry.
    pub(super) fn child(self, raw: &[u8], index: usize) -> Result<Self> {
        let entries = header_entries(raw)?;
        if index >= entries {
            return Err(Error::InvalidExtentTree);
        }
        let next = index.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        let end = if next < entries {
            u64::from(le_u32(raw, disk_offset(entry_offset(next)?))?)
        } else {
            self.end
        };
        Ok(Self::indexed(
            le_u32(raw, disk_offset(entry_offset(index)?))?,
            end,
        ))
    }
}

/// External node blocks grouped by their depth, each level in logical order.
#[derive(Default)]
struct MetadataLevels([Vec<BlockAddress>; MAX_EXTERNAL_LEVELS]);

impl MetadataLevels {
    /// Admits one node block at its depth.
    /// # Errors
    /// Rejects a block already owned by this tree or a depth no external node can have, and
    /// reports allocation failure.
    fn admit(&mut self, depth: u16, block: BlockAddress) -> Result<()> {
        if self.0.iter().any(|level| level.contains(&block)) {
            return Err(Error::InvalidExtentTree);
        }
        self.0
            .get_mut(usize::from(depth))
            .ok_or(Error::InvalidExtentTree)?
            .try_push(block)
    }

    /// Joins the levels in the order in which serialization consumes blocks.
    /// # Errors
    /// Reports allocation failure when index levels follow the leaves.
    fn into_serialization_order(self) -> Result<Vec<BlockAddress>> {
        let [mut blocks, indexes @ ..] = self.0;
        for block in indexes.into_iter().flatten() {
            blocks.try_push(block)?;
        }
        Ok(blocks)
    }
}

/// Walks an extent node and all index children, collecting leaf extents.
/// # Errors
///
/// Returns an error when the current node is malformed, an index child cannot be read, a child
/// checksum fails, or recursive parsing rejects a child node.
fn load_external_extent_nodes(
    raw: &[u8],
    block_size: BlockSize,
    reader: &mut impl ExtentNodeReader,
    context: ExtentTreeContext,
    extents: &mut Vec<Extent>,
    metadata_levels: &mut MetadataLevels,
) -> Result<()> {
    let depth = parse_node(raw, None, NodeRoute::ROOT, |extent| {
        extents.try_push(extent)
    })?;
    if depth == 0 {
        return Ok(());
    }
    // A completely parsed depth-one singleton has only one pending record and no
    // descendants to enqueue: the existing child parser requires a depth-zero leaf.
    if depth == 1 && header_entries(raw)? == 1 {
        let mut bytes = Vec::new();
        return visit_index_children(raw, depth, NodeRoute::ROOT, |child| {
            load_pending_extent_node(
                child,
                block_size,
                reader,
                context,
                extents,
                metadata_levels,
                &mut bytes,
            )
            .map(|_| ())
        });
    }
    let mut pending = Vec::new();
    visit_index_children(raw, depth, NodeRoute::ROOT, |child| pending.try_push(child))?;
    let mut bytes = Vec::new();
    while let Some(child) = pending.pop() {
        let child_depth = load_pending_extent_node(
            child,
            block_size,
            reader,
            context,
            extents,
            metadata_levels,
            &mut bytes,
        )?;
        if child_depth > 0 {
            visit_index_children(bytes.as_slice(), child_depth, child.route, |next| {
                pending.try_push(next)
            })?;
        }
    }
    Ok(())
}

/// Loads one pending child into the shared exact-width scratch buffer and collects its leaves.
/// # Errors
/// Rejects a repeated block and propagates scratch allocation, storage, checksum and node errors.
fn load_pending_extent_node(
    child: PendingExtentNode,
    block_size: BlockSize,
    reader: &mut impl ExtentNodeReader,
    context: ExtentTreeContext,
    extents: &mut Vec<Extent>,
    metadata_levels: &mut MetadataLevels,
    bytes: &mut Vec<u8>,
) -> Result<u16> {
    metadata_levels.admit(child.expected_depth, child.block)?;
    // Each exact read replaces the whole block; only decoded entries survive it.
    if bytes.is_empty() {
        *bytes = memory::repeated_vec(
            0_u8,
            usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?,
        )?;
    }
    reader.read_extent_bytes(block_size.offset_of(child.block)?, bytes)?;
    verify_external_extent_block_checksum(context, bytes.as_slice())?;
    parse_node(
        bytes.as_slice(),
        Some(child.expected_depth),
        child.route,
        |extent| extents.try_push(extent),
    )
}

/// Visits validated index children in reverse so a pending stack preserves disk order.
/// # Errors
/// Rejects invalid depth, missing or zero children and bad routes, or propagates a visitor error.
fn visit_index_children(
    raw: &[u8],
    depth: u16,
    route: NodeRoute,
    mut visit: impl FnMut(PendingExtentNode) -> Result<()>,
) -> Result<()> {
    let entries = header_entries(raw)?;
    let expected_depth = depth.checked_sub(1).ok_or(Error::InvalidExtentTree)?;
    for entry_index in (0..entries).rev() {
        visit(PendingExtentNode {
            block: index_child(raw, entry_index)?,
            expected_depth,
            route: route.child(raw, entry_index)?,
        })?;
    }
    Ok(())
}

/// Reads one index entry's external child block.
/// # Errors
/// Rejects a missing entry, a truncated address, or the zero block.
pub(super) fn index_child(raw: &[u8], index: usize) -> Result<BlockAddress> {
    if index >= header_entries(raw)? {
        return Err(Error::InvalidExtentTree);
    }
    let offset = entry_offset(index)?;
    let low = u64::from(le_u32(
        raw,
        disk_offset(offset.checked_add(4).ok_or(Error::ArithmeticOverflow)?),
    )?);
    let high = u64::from(le_u16(
        raw,
        disk_offset(offset.checked_add(8).ok_or(Error::ArithmeticOverflow)?),
    )?);
    let block = BlockAddress::new((high << 32) | low);
    if block.get() == 0 {
        return Err(Error::InvalidExtentTree);
    }
    Ok(block)
}

/// Parses one extent tree node against the interval its parent routes to it, delivering leaf
/// entries directly to their consumer.
///
/// Capacity is the number of entries the node storage holds: four in the inode root and
/// `(block - header) / entry` in an external block. Entries are ordered without overlap and
/// lie in the routed interval, and a non-root node begins exactly at its index key.
/// # Errors
///
/// Rejects invalid header, depth, capacity or count fields, an empty index, unordered or
/// out-of-route entries, and malformed extents. The first error from the leaf visitor
/// stops parsing.
fn parse_node(
    raw: &[u8],
    expected_depth: Option<u16>,
    route: NodeRoute,
    mut visit: impl FnMut(Extent) -> Result<()>,
) -> Result<u16> {
    if le_u16(raw, disk_offset(0))? != EXTENT_MAGIC {
        return Err(Error::InvalidExtentTree);
    }
    let entries = header_entries(raw)?;
    let max_entries = usize::from(le_u16(raw, disk_offset(4))?);
    let depth = le_u16(raw, disk_offset(6))?;
    if depth > MAX_EXTENT_DEPTH {
        return Err(Error::UnsupportedExtentDepth);
    }
    if let Some(expected) = expected_depth
        && depth != expected
    {
        return Err(Error::InvalidExtentTree);
    }
    let (slots, _) = raw
        .get(EXTENT_HEADER_SIZE..)
        .ok_or(Error::InvalidExtentTree)?
        .as_chunks::<EXTENT_ENTRY_SIZE>();
    if max_entries == 0 || max_entries > slots.len() || entries > max_entries {
        return Err(Error::InvalidExtentTree);
    }
    if depth != 0 && entries == 0 {
        return Err(Error::InvalidExtentTree);
    }
    // First logical block the next entry may claim.
    let mut admissible = route.start.map_or(0, u64::from);
    let occupied = slots.get(..entries).ok_or(Error::InvalidExtentTree)?;
    for (entry_index, entry) in occupied.iter().enumerate() {
        let start = le_u32(entry, disk_offset(0))?;
        if entry_index == 0 && route.start.is_some_and(|required| required != start) {
            return Err(Error::InvalidExtentTree);
        }
        if u64::from(start) < admissible || u64::from(start) >= route.end {
            return Err(Error::InvalidExtentTree);
        }
        if depth == 0 {
            let extent = parse_extent(entry, 0)?;
            if extent.end_logical() > route.end {
                return Err(Error::InvalidExtentTree);
            }
            admissible = extent.end_logical();
            visit(extent)?;
        } else {
            admissible = u64::from(start)
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?;
        }
    }
    Ok(depth)
}

/// Proves the only allocation is one initialized inode-leaf run covering exactly logical zero
/// through the requested block count. Inconclusive roots keep the ordinary allocation walk.
pub(crate) fn exact_initialized_single_root_origin(
    root: &InodeExtentRoot,
    blocks: u64,
) -> Option<BlockAddress> {
    let bytes = root.bytes();
    if header_entries(bytes).ok()? != 1 {
        return None;
    }
    let mut origin = None;
    parse_node(bytes, Some(0), NodeRoute::ROOT, |extent| {
        if extent.logical_start().as_u64() == 0
            && extent.initialization() == ExtentInitialization::Initialized
            && extent.len().as_u64() == blocks
        {
            origin = Some(extent.physical_start());
        }
        Ok(())
    })
    .ok()?;
    origin
}

/// Checks initialized coverage using only the inode-resident extent root.
/// An indexed root requires a resolved mapping and is unsuitable for an allocation-free proof.
/// # Errors
/// Returns an error when the root's depth, extent entries or ordering are inconsistent.
pub(crate) fn inode_root_covers_initialized(root: &InodeExtentRoot, blocks: u64) -> Result<bool> {
    let mut end = 0;
    let depth = parse_node(root.bytes(), None, NodeRoute::ROOT, |extent| {
        if extent.logical_start().as_u64() == end
            && extent.initialization() == ExtentInitialization::Initialized
        {
            end = extent.end_logical();
        }
        Ok(())
    })?;
    Ok(depth == 0 && end >= blocks)
}

/// Parses one leaf extent entry from `raw`.
/// # Errors
///
/// Returns an error when any extent field is outside `raw` or the encoded extent length is zero.
#[inline]
pub(super) fn parse_extent(raw: &[u8], offset: usize) -> Result<Extent> {
    let logical_start = LogicalBlock::from_u32(le_u32(raw, disk_offset(offset))?);
    let raw_len = le_u16(
        raw,
        disk_offset(offset.checked_add(4).ok_or(Error::ArithmeticOverflow)?),
    )?;
    let (len, initialization) = parse_extent_length(raw_len)?;
    let start_hi = u64::from(le_u16(
        raw,
        disk_offset(offset.checked_add(6).ok_or(Error::ArithmeticOverflow)?),
    )?);
    let start_lo = u64::from(le_u32(
        raw,
        disk_offset(offset.checked_add(8).ok_or(Error::ArithmeticOverflow)?),
    )?);
    let physical_start = BlockAddress::new((start_hi << 32) | start_lo);
    let extent = match initialization {
        ExtentInitialization::Initialized => {
            Extent::initialized(logical_start, len, physical_start)
        }
        ExtentInitialization::Uninitialized => {
            Extent::uninitialized(logical_start, len, physical_start)
        }
    };
    if extent.end_logical() > LOGICAL_BLOCK_EXCLUSIVE_END {
        return Err(Error::InvalidExtentTree);
    }
    Ok(extent)
}

/// Decodes ext4's asymmetric initialized/uninitialized `ee_len` domain.
/// # Errors
///
/// Returns an error when the on-disk length is zero.
fn parse_extent_length(raw: u16) -> Result<(ExtentLength, ExtentInitialization)> {
    if raw <= EXTENT_LEN_INITIALIZED_MAX {
        Ok((ExtentLength::new(raw)?, ExtentInitialization::Initialized))
    } else {
        let length = raw
            .checked_sub(EXTENT_LEN_INITIALIZED_MAX)
            .ok_or(Error::InvalidExtentTree)?;
        Ok((
            ExtentLength::new(length)?,
            ExtentInitialization::Uninitialized,
        ))
    }
}

/// Reads the extent-header entry count after validating header size.
/// # Errors
///
/// Returns an error when the node is smaller than an ext4 extent header.
fn header_entries(raw: &[u8]) -> Result<usize> {
    if raw.len() < EXTENT_HEADER_SIZE {
        return Err(Error::InvalidExtentTree);
    }
    Ok(usize::from(le_u16(raw, disk_offset(2))?))
}

/// Computes the byte offset of one extent or index entry.
/// # Errors
///
/// Returns an error when multiplying the entry index by the on-disk entry size overflows.
fn entry_offset(entry_index: usize) -> Result<usize> {
    EXTENT_HEADER_SIZE
        .checked_add(
            entry_index
                .checked_mul(EXTENT_ENTRY_SIZE)
                .ok_or(Error::ArithmeticOverflow)?,
        )
        .ok_or(Error::ArithmeticOverflow)
}

/// Normalized runs are disjoint, so only the last start at or before the block can cover it.
fn covering_extent(extents: &[Extent], logical: LogicalBlock) -> Option<(usize, Extent)> {
    let index = extents
        .partition_point(|extent| extent.logical_start <= logical)
        .checked_sub(1)?;
    let extent = *extents.get(index)?;
    (logical.as_u64() < extent.end_logical()).then_some((index, extent))
}

/// Maps a logical block through a normalized extent list.
pub(crate) fn map_extents(extents: &[Extent], logical_block: LogicalBlock) -> BlockMapping {
    covering_extent(extents, logical_block).map_or(BlockMapping::Hole, |(_, extent)| {
        extent.map_logical(logical_block)
    })
}

/// Restores logical order, merges adjacent compatible extents, and rejects overlaps.
/// # Errors
///
/// Rejects overlapping or out-of-domain runs. Sorting, adjacency arithmetic and allocating
/// the replacement list can fail. A combined length above the format limit leaves two
/// valid runs separate.
fn normalize_extents(extents: &mut Vec<Extent>) -> Result<()> {
    crate::order::heap_sort_by(extents, |left, right| {
        left.logical_start().cmp(&right.logical_start())
    })?;
    // Keep a reasonably sized allocation only when no entries need merging. Otherwise the
    // existing owned pass preserves both its validation order and its ability to release capacity.
    if !extents.is_empty()
        && extents.capacity() <= extents.len().saturating_mul(2).max(4)
        && already_normalized(extents)
    {
        return Ok(());
    }
    let mut normalized: Vec<Extent> = Vec::new();
    for extent in extents.iter().copied() {
        if extent.end_logical() > LOGICAL_BLOCK_EXCLUSIVE_END {
            return Err(Error::InvalidExtentTree);
        }
        if let Some(last) = normalized.last_mut()
            && let Some(merged) = merge_adjacent_extents(*last, extent)?
        {
            *last = merged;
            continue;
        }
        normalized.try_push(extent)?;
    }
    *extents = normalized;
    Ok(())
}

/// Recognizes sorted runs that pass normalization without merging or changing any entry.
fn already_normalized(extents: &[Extent]) -> bool {
    let mut previous = None;
    extents.iter().copied().all(|extent| {
        let valid = extent.end_logical() <= LOGICAL_BLOCK_EXCLUSIVE_END
            && previous.is_none_or(|last| matches!(merge_adjacent_extents(last, extent), Ok(None)));
        previous = Some(extent);
        valid
    })
}

/// Checks overlap and computes a merge only for adjacent runs with the same initialization state.
/// # Errors
/// Rejects overlap or arithmetic overflow. If the combined length exceeds the limit for
/// its initialization state, returns `None` rather than rejecting the two runs.
fn merge_adjacent_extents(last: Extent, extent: Extent) -> Result<Option<Extent>> {
    let last_end = last.end_logical();
    if extent.logical_start().as_u64() < last_end {
        return Err(Error::InvalidExtentTree);
    }
    if extent.logical_start().as_u64() == last_end
        && extent.initialization() == last.initialization()
        && last
            .physical_start()
            .get()
            .checked_add(last.len().as_u64())
            .ok_or(Error::ArithmeticOverflow)?
            == extent.physical_start().get()
    {
        let combined = last
            .len()
            .as_u32()
            .checked_add(extent.len().as_u32())
            .ok_or(Error::ArithmeticOverflow)?;
        if combined <= last.initialization().maximum_length() {
            let len =
                ExtentLength::new(u16::try_from(combined).map_err(|_| Error::ArithmeticOverflow)?)?;
            return Ok(Some(Extent::from_parts(
                last.logical_start(),
                len,
                last.physical_start(),
                last.initialization(),
            )));
        }
    }
    Ok(None)
}

/// Computes external extent metadata block count for a normalized leaf count.
/// # Errors
///
/// Returns an error when node fan-out arithmetic overflows or the serialized tree would exceed the
/// supported ext4 depth.
fn required_metadata_blocks(extent_count: usize, block_size: BlockSize) -> Result<usize> {
    if extent_count <= INODE_ROOT_ENTRY_CAPACITY {
        return Ok(0);
    }
    let capacity = external_entry_capacity(block_size)?;
    let mut level_nodes = round_up_div_usize(extent_count, capacity)?;
    let mut total = level_nodes;
    let mut root_depth = 1_u16;
    while level_nodes > INODE_ROOT_ENTRY_CAPACITY {
        level_nodes = round_up_div_usize(level_nodes, capacity)?;
        total = total
            .checked_add(level_nodes)
            .ok_or(Error::ArithmeticOverflow)?;
        root_depth = root_depth
            .checked_add(1)
            .ok_or(Error::UnsupportedExtentDepth)?;
        if root_depth > MAX_EXTENT_DEPTH {
            return Err(Error::UnsupportedExtentDepth);
        }
    }
    Ok(total)
}

/// Number of extent/index entries that fit in one external extent block.
/// # Errors
///
/// Returns an error when the block size cannot hold an extent header, checksum tail, and at least
/// one entry.
fn external_entry_capacity(block_size: BlockSize) -> Result<usize> {
    let bytes = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
    let payload = bytes
        .checked_sub(EXTENT_HEADER_SIZE)
        .and_then(|value| value.checked_sub(EXTENT_TAIL_SIZE))
        .ok_or(Error::InvalidExtentTree)?;
    let capacity = payload
        .checked_div(EXTENT_ENTRY_SIZE)
        .ok_or(Error::ArithmeticOverflow)?;
    if capacity == 0 {
        Err(Error::InvalidExtentTree)
    } else {
        Ok(capacity)
    }
}

/// Integer ceiling division for tree packing.
/// # Errors
///
/// Returns an error when the divisor is zero or rounded addition overflows.
fn round_up_div_usize(value: usize, divisor: usize) -> Result<usize> {
    if divisor == 0 {
        return Err(Error::ArithmeticOverflow);
    }
    let adjusted = value
        .checked_add(divisor.checked_sub(1).ok_or(Error::ArithmeticOverflow)?)
        .ok_or(Error::ArithmeticOverflow)?;
    adjusted
        .checked_div(divisor)
        .ok_or(Error::ArithmeticOverflow)
}

/// Serializes a root containing leaf extent entries.
/// # Errors
///
/// Returns an error when the root header cannot represent the entry count or an extent entry would
/// exceed the fixed inode root bytes.
fn serialize_extent_root(extents: &[Extent]) -> Result<[u8; INODE_ROOT_BYTES]> {
    let mut raw = [0_u8; INODE_ROOT_BYTES];
    write_header(&mut raw, extents.len(), INODE_ROOT_ENTRY_CAPACITY, 0)?;
    for (entry_index, extent) in extents.iter().copied().enumerate() {
        write_extent_entry(&mut raw, entry_offset(entry_index)?, extent)?;
    }
    Ok(raw)
}

/// Serializes a root containing index entries.
/// # Errors
///
/// Returns an error when the root header cannot represent the index count or an index entry would
/// exceed the fixed inode root bytes.
fn serialize_index_root(depth: u16, nodes: &[SerializedNode]) -> Result<[u8; INODE_ROOT_BYTES]> {
    let mut raw = [0_u8; INODE_ROOT_BYTES];
    write_header(&mut raw, nodes.len(), INODE_ROOT_ENTRY_CAPACITY, depth)?;
    for (entry_index, node) in nodes.iter().enumerate() {
        write_index_entry(&mut raw, entry_offset(entry_index)?, node)?;
    }
    Ok(raw)
}

/// Serializes an external leaf extent node.
/// # Errors
///
/// Returns an error when the block cannot hold the leaf entries, a field write exceeds the block, or
/// checksum refresh fails.
fn serialize_external_extent_node(
    block_size: BlockSize,
    depth: u16,
    extents: &[Extent],
    context: ExtentTreeContext,
) -> Result<Vec<u8>> {
    let capacity = external_entry_capacity(block_size)?;
    let mut raw = memory::repeated_vec(
        0_u8,
        usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?,
    )?;
    write_header(raw.as_mut_slice(), extents.len(), capacity, depth)?;
    for (entry_index, extent) in extents.iter().copied().enumerate() {
        write_extent_entry(raw.as_mut_slice(), entry_offset(entry_index)?, extent)?;
    }
    refresh_external_extent_block_checksum(context, raw.as_mut_slice())?;
    Ok(raw)
}

/// Serializes an external index node.
/// # Errors
///
/// Returns an error when the block cannot hold the child index entries, a field write exceeds the
/// block, or checksum refresh fails.
fn serialize_external_index_node(
    block_size: BlockSize,
    depth: u16,
    nodes: &[SerializedNode],
    context: ExtentTreeContext,
) -> Result<Vec<u8>> {
    let capacity = external_entry_capacity(block_size)?;
    let mut raw = memory::repeated_vec(
        0_u8,
        usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?,
    )?;
    write_header(raw.as_mut_slice(), nodes.len(), capacity, depth)?;
    for (entry_index, node) in nodes.iter().enumerate() {
        write_index_entry(raw.as_mut_slice(), entry_offset(entry_index)?, node)?;
    }
    refresh_external_extent_block_checksum(context, raw.as_mut_slice())?;
    Ok(raw)
}

/// Writes a common extent header.
/// # Errors
///
/// Returns an error when `entries` exceeds `max_entries` or either count cannot be encoded as an
/// ext4 header field.
fn write_header(raw: &mut [u8], entries: usize, max_entries: usize, depth: u16) -> Result<()> {
    if entries > max_entries {
        return Err(Error::InvalidExtentTree);
    }
    put_le_u16(raw, disk_offset(0), EXTENT_MAGIC)?;
    put_le_u16(
        raw,
        disk_offset(2),
        u16::try_from(entries).map_err(|_| Error::ArithmeticOverflow)?,
    )?;
    put_le_u16(
        raw,
        disk_offset(4),
        u16::try_from(max_entries).map_err(|_| Error::ArithmeticOverflow)?,
    )?;
    put_le_u16(raw, disk_offset(6), depth)?;
    put_le_u32(raw, disk_offset(8), 0)
}

/// Writes one leaf extent entry.
/// # Errors
///
/// Returns an error when the entry would exceed `raw` or the physical block address cannot be split
/// into ext4 low/high fields.
pub(super) fn write_extent_entry(raw: &mut [u8], offset: usize, extent: Extent) -> Result<()> {
    let end = offset
        .checked_add(EXTENT_ENTRY_SIZE)
        .ok_or(Error::ArithmeticOverflow)?;
    if end > raw.len() {
        return Err(Error::InvalidExtentTree);
    }
    let len = match extent.initialization() {
        ExtentInitialization::Initialized => extent.len().as_u16(),
        ExtentInitialization::Uninitialized => extent
            .len()
            .as_u16()
            .checked_add(EXTENT_LEN_INITIALIZED_MAX)
            .ok_or(Error::InvalidExtentTree)?,
    };
    put_le_u32(raw, disk_offset(offset), extent.logical_start().as_u32())?;
    put_le_u16(
        raw,
        disk_offset(offset.checked_add(4).ok_or(Error::ArithmeticOverflow)?),
        len,
    )?;
    put_le_u16(
        raw,
        disk_offset(offset.checked_add(6).ok_or(Error::ArithmeticOverflow)?),
        u16::try_from(extent.physical_start().get() >> 32)
            .map_err(|_| Error::ArithmeticOverflow)?,
    )?;
    put_le_u32(
        raw,
        disk_offset(offset.checked_add(8).ok_or(Error::ArithmeticOverflow)?),
        u32::try_from(extent.physical_start().get() & u64::from(u32::MAX))
            .map_err(|_| Error::ArithmeticOverflow)?,
    )
}

/// Writes one index entry.
/// # Errors
///
/// Returns an error when the entry would exceed `raw` or the child block address cannot be split
/// into ext4 low/high fields.
fn write_index_entry(raw: &mut [u8], offset: usize, node: &SerializedNode) -> Result<()> {
    let end = offset
        .checked_add(EXTENT_ENTRY_SIZE)
        .ok_or(Error::ArithmeticOverflow)?;
    if end > raw.len() {
        return Err(Error::InvalidExtentTree);
    }
    put_le_u32(raw, disk_offset(offset), node.first_logical.as_u32())?;
    put_le_u32(
        raw,
        disk_offset(offset.checked_add(4).ok_or(Error::ArithmeticOverflow)?),
        u32::try_from(node.block.get() & u64::from(u32::MAX))
            .map_err(|_| Error::ArithmeticOverflow)?,
    )?;
    put_le_u16(
        raw,
        disk_offset(offset.checked_add(8).ok_or(Error::ArithmeticOverflow)?),
        u16::try_from(node.block.get() >> 32).map_err(|_| Error::ArithmeticOverflow)?,
    )?;
    put_le_u16(
        raw,
        disk_offset(offset.checked_add(10).ok_or(Error::ArithmeticOverflow)?),
        0,
    )
}

/// Verifies an external extent block checksum when metadata checksums are enabled.
/// # Errors
///
/// Returns an error when the block is too small for a checksum tail or the stored checksum differs
/// from the computed CRC32C.
fn verify_external_extent_block_checksum(context: ExtentTreeContext, raw: &[u8]) -> Result<()> {
    let Some(checksum) = context.checksum else {
        return Ok(());
    };
    let offset = extent_checksum_offset(raw)?;
    let expected = le_u32(raw, disk_offset(offset))?;
    if extent_block_checksum(checksum, raw, offset)? == expected {
        Ok(())
    } else {
        Err(Error::ChecksumMismatch)
    }
}

/// Refreshes an external extent block checksum when metadata checksums are enabled.
/// # Errors
///
/// Returns an error when the header's entry capacity places the checksum outside the block.
fn refresh_external_extent_block_checksum(
    context: ExtentTreeContext,
    raw: &mut [u8],
) -> Result<()> {
    let Some(checksum) = context.checksum else {
        return Ok(());
    };
    let offset = extent_checksum_offset(raw)?;
    let checksum = extent_block_checksum(checksum, raw, offset)?;
    put_le_u32(raw, disk_offset(offset), checksum)
}

/// Locates the tail after all `eh_max` entry slots, including unused slots. Any remaining block
/// padding follows the tail and is not covered by the extent checksum.
/// # Errors
///
/// Returns an error when the header is truncated or its capacity leaves no room for the tail.
fn extent_checksum_offset(raw: &[u8]) -> Result<usize> {
    let capacity = usize::from(le_u16(raw, disk_offset(4))?);
    let offset = entry_offset(capacity)?;
    let end = offset
        .checked_add(EXTENT_TAIL_SIZE)
        .ok_or(Error::ArithmeticOverflow)?;
    if capacity == 0 || end > raw.len() {
        return Err(Error::InvalidExtentTree);
    }
    Ok(offset)
}

/// Covers the inode identity and the extent block prefix ending immediately before the tail.
/// Unlike inode checksums, the extent checksum does not include a zeroed checksum field.
/// # Errors
///
/// Returns an error when the checksum offset is outside `raw`.
fn extent_block_checksum(
    checksum: ExtentBlockChecksum,
    raw: &[u8],
    checksum_offset: usize,
) -> Result<u32> {
    let mut seed = crc32c(checksum.seed, &checksum.inode_id.as_u32().to_le_bytes());
    seed = crc32c(seed, &checksum.generation.to_le_bytes());
    Ok(crc32c(
        seed,
        raw.get(..checksum_offset)
            .ok_or(Error::TruncatedStructure)?,
    ))
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
mod tests {
    use super::{
        EXTENT_LEN_INITIALIZED_MAX, Extent, ExtentInitialization, ExtentLength, ExtentTree,
        ExtentTreeContext, LogicalBlock, MutableExtentTree, SerializedExtentBlock,
        parse_extent_length, refresh_external_extent_block_checksum,
        verify_external_extent_block_checksum,
    };
    use crate::disk::block::{BlockAddress, BlockSize, ByteOffset};
    use crate::disk::endian::{put_le_u16, put_le_u32};
    use crate::disk_format::inode::{InodeExtentRoot, InodeId};
    use crate::error::Error;
    use crate::memory::FallibleVec;
    use alloc::vec::Vec;

    #[test]
    fn initialized_single_root_origin_requires_the_exact_complete_run() -> crate::Result<()> {
        let root = |extents: &[Extent]| -> crate::Result<InodeExtentRoot> {
            Ok(InodeExtentRoot::from_bytes(super::serialize_extent_root(
                extents,
            )?))
        };
        let origin = BlockAddress::new(300);
        let first = LogicalBlock::from_u32(0);
        for count in [1, 2, 512] {
            let extent = Extent::initialized(first, ExtentLength::new(count)?, origin);
            let root = root(&[extent])?;
            assert_eq!(
                super::exact_initialized_single_root_origin(&root, u64::from(count)),
                Some(origin),
            );
            assert_eq!(
                super::exact_initialized_single_root_origin(&root, u64::from(count - 1)),
                None,
            );
            assert_eq!(
                super::exact_initialized_single_root_origin(&root, u64::from(count + 1)),
                None,
            );
        }

        let two = ExtentLength::new(2)?;
        let sparse = Extent::initialized(LogicalBlock::from_u32(1), two, origin);
        let unwritten = Extent::uninitialized(first, two, origin);
        let mapped = Extent::initialized(first, two, origin);
        let next = Extent::initialized(LogicalBlock::from_u32(2), two, BlockAddress::new(500));
        for extents in [&[][..], &[sparse], &[unwritten], &[mapped, next]] {
            let root = root(extents)?;
            assert_eq!(super::exact_initialized_single_root_origin(&root, 2), None);
        }
        Ok(())
    }

    /// Each edit looks only at neighboring runs, so its result is compared with a full
    /// normalization of the individual blocks. A refused edit must not change the list.
    /// # Errors
    /// Propagates a rejected legal edit or an invalid coordinate.
    /// # Panics
    /// Fails when a list differs from the normalized blocks or a refused edit altered it.
    #[test]
    fn neighboring_edits_match_a_full_normalization() -> crate::Result<()> {
        const BLOCKS: u32 = 48;
        let mut random = 0x9E37_79B9_u32;
        let mut next = |bound: u32| {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            random % bound
        };
        for _ in 0..64 {
            let mut tree = MutableExtentTree::from_extents(Vec::new())?;
            let mut blocks: Vec<Extent> = Vec::new();
            for _ in 0..160 {
                let logical = LogicalBlock::from_u32(next(BLOCKS));
                // Two origins make neighbors sometimes contiguous and sometimes separate.
                let origin = if next(4) == 0 { 5_000 } else { 1_000 };
                let physical = BlockAddress::new(origin + logical.as_u64());
                let before = crate::memory::copied_slice(tree.extents())?;
                let index = blocks
                    .iter()
                    .position(|block| block.logical_start() == logical);
                let accepted = match (index, next(3)) {
                    (None, 0) => {
                        tree.insert_or_extend_initialized(logical, physical)?;
                        blocks.try_push(Extent::initialized(
                            logical,
                            ExtentLength::new(1)?,
                            physical,
                        ))?;
                        true
                    }
                    (None, 1) => {
                        tree.insert_uninitialized(logical, physical)?;
                        blocks.try_push(Extent::uninitialized(
                            logical,
                            ExtentLength::new(1)?,
                            physical,
                        ))?;
                        true
                    }
                    (Some(_), 0) => tree.insert_uninitialized(logical, physical).is_ok(),
                    (None, _) => tree.initialize_block(logical).is_ok(),
                    (Some(index), _) => {
                        let block = blocks.get_mut(index).ok_or(Error::InvalidExtentTree)?;
                        let unwritten =
                            block.initialization() == ExtentInitialization::Uninitialized;
                        let result = tree.initialize_block(logical);
                        assert_eq!(result.is_ok(), unwritten);
                        if let Ok(address) = result {
                            assert_eq!(address, block.physical_start());
                            *block = Extent::initialized(logical, block.len(), address);
                        }
                        unwritten
                    }
                };
                if accepted {
                    let expected =
                        MutableExtentTree::from_extents(crate::memory::copied_slice(&blocks)?)?;
                    assert_eq!(tree.extents(), expected.extents());
                } else {
                    assert_eq!(tree.extents(), before.as_slice());
                }
            }
        }
        Ok(())
    }

    #[test]
    fn whole_initialized_prefix_reuses_one_run_at_the_logical_limit() -> crate::Result<()> {
        use super::BlockMapping;

        let logical = LogicalBlock::from_u32(u32::MAX - 32_767);
        let last = LogicalBlock::from_u32(u32::MAX - 1);
        let physical = BlockAddress::new(100);
        let last_physical = BlockAddress::new(32_866);
        let len = ExtentLength::new(32_767)?;
        let unwritten = Extent::uninitialized(logical, len, physical);
        let mut tree = MutableExtentTree::from_extents(alloc::vec![unwritten])?;
        let original = tree.extents().as_ptr();
        let capacity = tree.extents.capacity();

        tree.set_initialized_prefix(u64::from(u32::MAX))?;
        assert_eq!(tree.extents().as_ptr(), original);
        assert_eq!(tree.extents.capacity(), capacity);
        assert_eq!(
            tree.extents(),
            [Extent::initialized(logical, len, physical)]
        );
        assert_eq!(tree.map_logical(logical), BlockMapping::Physical(physical));
        assert_eq!(
            tree.map_logical(last),
            BlockMapping::Physical(last_physical)
        );

        tree.set_initialized_prefix(logical.as_u64())?;
        assert_eq!(tree.extents().as_ptr(), original);
        assert_eq!(tree.extents.capacity(), capacity);
        assert_eq!(tree.extents(), [unwritten]);
        assert_eq!(tree.map_logical(last), BlockMapping::Uninitialized);
        assert_eq!(tree.allocated_block(last)?, Some(last_physical));
        assert_eq!(
            tree.map_logical(LogicalBlock::from_u32(u32::MAX)),
            BlockMapping::Hole
        );
        Ok(())
    }

    #[test]
    fn initialized_prefix_rebuilds_splits_and_releases_oversized_storage() -> crate::Result<()> {
        let logical = LogicalBlock::from_u32;
        let physical = BlockAddress::new;
        let two = ExtentLength::new(2)?;
        let four = ExtentLength::new(4)?;
        let unwritten = Extent::uninitialized(logical(0), four, physical(100));
        let mut split = MutableExtentTree::from_extents(alloc::vec![unwritten])?;
        let original = split.extents().as_ptr();
        split.set_initialized_prefix(2)?;
        assert_ne!(split.extents().as_ptr(), original);
        assert_eq!(
            split.extents(),
            [
                Extent::initialized(logical(0), two, physical(100)),
                Extent::uninitialized(logical(2), two, physical(102)),
            ]
        );

        let mut oversized = MutableExtentTree::from_extents(alloc::vec![unwritten])?;
        oversized
            .extents
            .try_reserve_exact(8)
            .map_err(|_| Error::OutOfMemory)?;
        oversized.set_initialized_prefix(4)?;
        assert!(oversized.extents.capacity() <= super::INODE_ROOT_ENTRY_CAPACITY);
        assert_eq!(
            oversized.extents(),
            [Extent::initialized(logical(0), four, physical(100))]
        );

        let max = Extent::initialized(
            logical(0),
            ExtentLength::new(EXTENT_LEN_INITIALIZED_MAX)?,
            physical(100),
        );
        let mut max = MutableExtentTree::from_extents(alloc::vec![max])?;
        max.set_initialized_prefix(0)?;
        assert_eq!(
            max.extents(),
            [
                Extent::uninitialized(logical(0), ExtentLength::new(32_767)?, physical(100)),
                Extent::uninitialized(logical(32_767), ExtentLength::new(1)?, physical(32_867)),
            ]
        );
        Ok(())
    }

    #[test]
    fn contiguous_insert_reuses_the_tail_up_to_each_encoded_limit() -> crate::Result<()> {
        for (state, before, limit) in [
            (ExtentInitialization::Initialized, 32_767_u16, 32_768_u16),
            (ExtentInitialization::Uninitialized, 32_766, 32_767),
        ] {
            let mut extents = Vec::new();
            extents
                .try_reserve_exact(2)
                .map_err(|_| Error::OutOfMemory)?;
            extents.try_push(Extent::from_parts(
                LogicalBlock::from_u32(0),
                ExtentLength::new(before)?,
                BlockAddress::new(100),
                state,
            ))?;
            let mut tree = MutableExtentTree::from_extents(extents)?;
            let storage = tree.extents().as_ptr();
            for offset in [before, limit] {
                let logical = LogicalBlock::from_u32(u32::from(offset));
                let physical = BlockAddress::new(
                    u64::from(offset)
                        .checked_add(100)
                        .ok_or(Error::ArithmeticOverflow)?,
                );
                match state {
                    ExtentInitialization::Initialized => {
                        tree.insert_or_extend_initialized(logical, physical)?
                    }
                    ExtentInitialization::Uninitialized => {
                        tree.insert_uninitialized(logical, physical)?
                    }
                }
                if offset == before {
                    assert_eq!(tree.extents().as_ptr(), storage);
                    assert_eq!(tree.extents().len(), 1);
                }
            }
            let [first, last] = tree.extents() else {
                return Err(Error::InvalidExtentTree);
            };
            assert_eq!(first.len().as_u16(), limit);
            assert_eq!(first.initialization(), state);
            assert_eq!(last.logical_start().as_u32(), u32::from(limit));
            assert_eq!(last.len().as_u16(), 1);
            assert_eq!(last.initialization(), state);
        }
        Ok(())
    }

    #[test]
    fn out_of_order_insert_bridges_runs_then_extends_to_the_final_legal_block() -> crate::Result<()>
    {
        let mut tree = MutableExtentTree::from_extents(Vec::new())?;
        for (logical, physical) in [
            (0xffff_fffb, 14),
            (0xffff_fffd, 16),
            (0xffff_fffc, 15),
            (0xffff_fffe, 17),
        ] {
            tree.insert_or_extend_initialized(
                LogicalBlock::from_u32(logical),
                BlockAddress::new(physical),
            )?;
        }
        assert_eq!(
            tree.extents(),
            [Extent::initialized(
                LogicalBlock::from_u32(0xffff_fffb),
                ExtentLength::new(4)?,
                BlockAddress::new(14)
            )]
        );
        Ok(())
    }

    #[test]
    fn fragmented_normalization_reuses_storage_at_extent_length_limits() -> crate::Result<()> {
        let one = ExtentLength::new(1)?;
        let expected = [
            Extent::initialized(
                LogicalBlock::from_u32(0),
                ExtentLength::new(EXTENT_LEN_INITIALIZED_MAX)?,
                BlockAddress::new(1_000),
            ),
            Extent::initialized(
                LogicalBlock::from_u32(32_768),
                one,
                BlockAddress::new(33_768),
            ),
            Extent::uninitialized(
                LogicalBlock::from_u32(32_769),
                ExtentLength::new(32_767)?,
                BlockAddress::new(33_769),
            ),
            Extent::uninitialized(
                LogicalBlock::from_u32(65_536),
                one,
                BlockAddress::new(66_536),
            ),
            Extent::initialized(
                LogicalBlock::from_u32(65_539),
                one,
                BlockAddress::new(80_000),
            ),
        ];
        let [first, second, third, fourth, fifth] = expected;
        let mut extents = alloc::vec![third, first, fifth, fourth, second];
        let allocation = extents.as_ptr();

        super::normalize_extents(&mut extents)?;

        assert_eq!(extents.as_ptr(), allocation);
        assert_eq!(extents, expected);
        Ok(())
    }

    #[test]
    fn random_extent_lookups_match_linear_mapping() -> crate::Result<()> {
        let mut runs = Vec::new();
        let len = ExtentLength::new(2)?;
        for i in 0_u32..257 {
            let start = LogicalBlock::from_u32(i * 4 + 1);
            let block = BlockAddress::new(1000 + u64::from(i) * 3);
            runs.try_push(if i % 2 == 0 {
                Extent::initialized(start, len, block)
            } else {
                Extent::uninitialized(start, len, block)
            })?;
        }
        for n in 0_u32..1031 {
            let logical = LogicalBlock::from_u32((n * 317) % 1031);
            let expected = runs
                .iter()
                .map(|run| run.map_logical(logical))
                .find(|mapping| *mapping != super::BlockMapping::Hole)
                .unwrap_or(super::BlockMapping::Hole);
            assert_eq!(super::map_extents(&runs, logical), expected);
        }
        Ok(())
    }

    #[test]
    fn normalization_still_merges_and_releases_oversized_storage() -> crate::Result<()> {
        let one = ExtentLength::new(1)?;
        let first = Extent::initialized(LogicalBlock::from_u32(2), one, BlockAddress::new(100));
        let adjacent = Extent::initialized(LogicalBlock::from_u32(3), one, BlockAddress::new(101));
        let isolated = Extent::initialized(LogicalBlock::from_u32(7), one, BlockAddress::new(102));

        let mut needs_merge = alloc::vec![adjacent, first];
        super::normalize_extents(&mut needs_merge)?;
        assert_eq!(
            needs_merge,
            [Extent::initialized(
                first.logical_start(),
                ExtentLength::new(2)?,
                first.physical_start()
            )]
        );
        let mut oversized = Vec::new();
        oversized
            .try_reserve_exact(64)
            .map_err(|_| Error::OutOfMemory)?;
        oversized.try_push(isolated)?;
        oversized.try_push(first)?;
        let capacity = oversized.capacity();
        super::normalize_extents(&mut oversized)?;
        assert_eq!(oversized, [first, isolated]);
        assert!(oversized.capacity() < capacity);
        Ok(())
    }

    /// Read the freshly serialized external blocks by their physical addresses.
    struct SerializedExtentReader<'a> {
        /// Filesystem block geometry used by each exact request.
        block_size: BlockSize,
        /// Independently owned source images for exact reads.
        images: &'a [SerializedExtentBlock],
        /// Last destination address and source image, never a borrow of the scratch buffer.
        previous: Option<(usize, &'a [u8])>,
    }

    impl super::ExtentNodeReader for SerializedExtentReader<'_> {
        fn read_extent_bytes(&mut self, offset: ByteOffset, out: &mut [u8]) -> crate::Result<()> {
            let image = self
                .images
                .iter()
                .find(|image| self.block_size.offset_of(image.block()).ok() == Some(offset))
                .ok_or(Error::DeviceIo)?;
            if let Some((address, previous)) = self.previous {
                assert_eq!(out.as_ptr().addr(), address);
                // Reallocating a zeroed block could return the same address.
                assert!(out == previous);
            }
            self.previous = Some((out.as_ptr().addr(), image.bytes()));
            crate::memory::copy_exact(out, image.bytes())
        }
    }

    /// A single checksummed external leaf retains the exact inode root and on-disk block.
    #[test]
    fn single_external_leaf_preserves_root_and_block_bytes() -> crate::Result<()> {
        let entries = [(3, 2001), (7, 2111), (11, 2259), (15, 2395), (19, 2490)];
        let mut extents = Vec::new();
        for (logical, physical) in entries {
            extents.try_push(Extent::initialized(
                LogicalBlock::from_u32(logical),
                ExtentLength::new(1)?,
                BlockAddress::new(u64::from(physical)),
            ))?;
        }
        let mut tree = MutableExtentTree::from_extents(extents)?;
        tree.set_metadata_blocks(alloc::vec![BlockAddress::new(111)]);
        let context = ExtentTreeContext::metadata_csum(0x37aa_851a, InodeId::try_from(12)?, 4);

        let mut expected_root = [0; 60];
        put_header(&mut expected_root, 1, 4, 1)?;
        put_index(&mut expected_root, 0, 3, 111)?;
        // Known CRC32C answers include inode 12, generation 4, and each block prefix.
        for (log, size, capacity, tail, checksum) in [
            (0, 1024, 84, 1020, 0xaabd_02eb),
            (2, 4096, 340, 4092, 0x9e4a_db3a),
        ] {
            let block_size = BlockSize::from_superblock_log(log)?;
            assert_eq!(tree.required_metadata_blocks(block_size)?, 1);
            let serialized = tree.serialize(block_size, context)?;
            assert_eq!(serialized.inode_root(), &expected_root);
            let [image] = serialized.external_blocks() else {
                return Err(Error::InvalidExtentTree);
            };
            let mut expected_leaf = alloc::vec![0; size];
            put_header(&mut expected_leaf, 5, capacity, 0)?;
            for (index, (logical, physical)) in entries.into_iter().enumerate() {
                put_leaf(&mut expected_leaf, index, logical, 1, physical)?;
            }
            put_le_u32(&mut expected_leaf, super::disk_offset(tail), checksum)?;
            assert_eq!(image.block(), BlockAddress::new(111));
            assert_eq!(image.bytes(), expected_leaf);

            let mut reader = SerializedExtentReader {
                block_size,
                images: serialized.external_blocks(),
                previous: None,
            };
            let root = InodeExtentRoot::from_bytes(*serialized.inode_root());
            let loaded = ExtentTree::load_inode_tree(&root, block_size, &mut reader, context)?;
            assert_eq!(loaded.extents(), tree.extents());
            assert_eq!(loaded.metadata_blocks, [BlockAddress::new(111)]);
        }
        Ok(())
    }

    #[test]
    fn checksummed_multilevel_extent_tree_round_trips_owned_images() -> crate::Result<()> {
        let block_size = BlockSize::from_superblock_log(0)?;
        let context = ExtentTreeContext::metadata_csum(0x37aa_851a, InodeId::try_from(12)?, 4);
        let len = ExtentLength::new(1)?;
        let mut extents = Vec::new();
        for logical in (0..680_u64).step_by(2) {
            let physical =
                BlockAddress::new(logical.checked_add(2000).ok_or(Error::ArithmeticOverflow)?);
            let first = LogicalBlock::try_from(logical)?;
            extents.try_push(if logical.is_multiple_of(4) {
                Extent::initialized(first, len, physical)
            } else {
                Extent::uninitialized(first, len, physical)
            })?;
        }
        let mut tree = MutableExtentTree::from_extents(extents)?;
        assert_eq!(tree.required_metadata_blocks(block_size)?, 6);
        let mut reserved = Vec::new();
        for block in 100..106 {
            reserved.try_push(BlockAddress::new(block))?;
        }
        let allocation = reserved.as_ptr();
        tree.set_metadata_blocks(reserved);
        let reservations = tree.take_metadata_blocks();
        assert!(tree.metadata_blocks().is_empty());
        assert_eq!(reservations.as_ptr(), allocation);
        tree.set_metadata_blocks(reservations);
        let serialized = tree.serialize(block_size, context)?;
        assert!(
            serialized
                .external_blocks()
                .iter()
                .map(|image| image.block().get())
                .eq(100..106)
        );
        let root = InodeExtentRoot::from_bytes(*serialized.inode_root());
        let mut reader = SerializedExtentReader {
            block_size,
            images: serialized.external_blocks(),
            previous: None,
        };
        let parsed = ExtentTree::load_inode_tree(&root, block_size, &mut reader, context)?;
        assert_eq!(parsed.extents(), tree.extents());
        assert!(
            parsed
                .metadata_blocks
                .iter()
                .map(|block| block.get())
                .eq(100..106)
        );
        // Reloading keeps every node in its block, including the index above the leaves.
        let mut reader = SerializedExtentReader {
            block_size,
            images: serialized.external_blocks(),
            previous: None,
        };
        let reloaded = MutableExtentTree::load_inode_tree(&root, block_size, &mut reader, context)?;
        assert_eq!(reloaded.serialize(block_size, context)?, serialized);

        let first = serialized
            .external_blocks()
            .first()
            .ok_or(Error::DeviceIo)?
            .bytes()
            .as_ptr();
        let (block, bytes) = serialized
            .into_external_blocks()
            .into_iter()
            .next()
            .ok_or(Error::DeviceIo)?
            .into_parts();
        assert_eq!(block.get(), 100);
        assert_eq!(bytes.as_ptr(), first);
        Ok(())
    }

    /// Independently encoded 1 KiB external leaves at blocks 10 and 11.
    struct ExternalNodes {
        /// Block 10.
        left: [u8; 1024],
        /// Block 11.
        right: [u8; 1024],
    }

    impl super::ExtentNodeReader for ExternalNodes {
        fn read_extent_bytes(&mut self, offset: ByteOffset, out: &mut [u8]) -> crate::Result<()> {
            match offset.get() {
                10_240 => crate::memory::copy_exact(out, &self.left),
                11_264 => crate::memory::copy_exact(out, &self.right),
                _ => Err(Error::DeviceIo),
            }
        }
    }

    /// Writes `eh_magic`, `eh_entries`, `eh_max` and `eh_depth`.
    /// # Errors
    /// Returns an error when the header does not fit in `raw`.
    fn put_header(raw: &mut [u8], entries: u16, max: u16, depth: u16) -> crate::Result<()> {
        put_le_u16(raw, super::disk_offset(0), 0xf30a)?;
        put_le_u16(raw, super::disk_offset(2), entries)?;
        put_le_u16(raw, super::disk_offset(4), max)?;
        put_le_u16(raw, super::disk_offset(6), depth)
    }

    /// Writes an initialized leaf entry: `ee_block`, `ee_len`, `ee_start_hi` zero, `ee_start_lo`.
    /// # Errors
    /// Returns an error when the entry does not fit in `raw`.
    fn put_leaf(
        raw: &mut [u8],
        index: usize,
        logical: u32,
        len: u16,
        physical: u32,
    ) -> crate::Result<()> {
        let offset = super::disk_offset(super::entry_offset(index)?);
        put_le_u32(raw, offset, logical)?;
        put_le_u16(raw, offset.checked_add_bytes(4)?, len)?;
        put_le_u32(raw, offset.checked_add_bytes(8)?, physical)
    }

    /// Writes an index entry: `ei_block`, then `ei_leaf_lo` with a zero high half.
    /// # Errors
    /// Returns an error when the entry does not fit in `raw`.
    fn put_index(raw: &mut [u8], index: usize, logical: u32, child: u32) -> crate::Result<()> {
        let offset = super::disk_offset(super::entry_offset(index)?);
        put_le_u32(raw, offset, logical)?;
        put_le_u32(raw, offset.checked_add_bytes(4)?, child)
    }

    #[test]
    fn cached_overwrite_proof_requires_initialized_coverage() -> crate::Result<()> {
        let mut root = [0; 60];
        put_header(&mut root, 2, 4, 0)?;
        put_leaf(&mut root, 0, 0, 1, 100)?;
        put_leaf(&mut root, 1, 1, 1, 300)?;
        assert!(super::inode_root_covers_initialized(
            &InodeExtentRoot::from_bytes(root),
            2
        )?);
        assert!(!super::inode_root_covers_initialized(
            &InodeExtentRoot::from_bytes(root),
            3
        )?);
        put_leaf(&mut root, 1, 2, 1, 300)?;
        assert!(!super::inode_root_covers_initialized(
            &InodeExtentRoot::from_bytes(root),
            2
        )?);
        put_leaf(&mut root, 1, 1, 0x8001, 300)?;
        assert!(!super::inode_root_covers_initialized(
            &InodeExtentRoot::from_bytes(root),
            2
        )?);
        Ok(())
    }

    /// A depth-one tree routing `[0, 50)` to block 10 and `[50, end)` to block 11.
    /// # Errors
    /// Returns fixture encoding failures.
    fn routed_tree() -> crate::Result<([u8; 60], ExternalNodes)> {
        let mut root = [0_u8; 60];
        put_header(&mut root, 2, 4, 1)?;
        put_index(&mut root, 0, 0, 10)?;
        put_index(&mut root, 1, 50, 11)?;
        let mut left = [0_u8; 1024];
        put_header(&mut left, 1, 84, 0)?;
        put_leaf(&mut left, 0, 0, 5, 100)?;
        let mut right = [0_u8; 1024];
        put_header(&mut right, 1, 84, 0)?;
        put_leaf(&mut right, 0, 50, 5, 200)?;
        Ok((root, ExternalNodes { left, right }))
    }

    /// Runs both readers against the same nodes, even if the allocation walk fails.
    /// The pair preserves each result so tests can compare their acceptance of the tree.
    fn load_both(
        root: [u8; 60],
        block_size: BlockSize,
        mut nodes: ExternalNodes,
    ) -> (crate::Result<()>, crate::Result<super::ExtentTree>) {
        let root = InodeExtentRoot::from_bytes(root);
        let walked = super::visit_allocations(
            &root,
            block_size,
            &mut nodes,
            ExtentTreeContext::none(),
            |_| Ok(()),
        );
        let loaded = super::ExtentTree::load_inode_tree(
            &root,
            block_size,
            &mut nodes,
            ExtentTreeContext::none(),
        );
        (walked, loaded)
    }

    #[test]
    fn load_two_external_leaves_in_root_order() -> crate::Result<()> {
        let block_size = BlockSize::from_superblock_log(0)?;
        let (root, nodes) = routed_tree()?;
        let (walked, loaded) = load_both(root, block_size, nodes);
        assert_eq!(walked, Ok(()));
        let tree = loaded?;
        assert_eq!(
            tree.metadata_blocks,
            [BlockAddress::new(10), BlockAddress::new(11)]
        );
        let [left, right] = tree.extents() else {
            return Err(Error::InvalidExtentTree);
        };
        assert_eq!(
            (left.logical_start().as_u32(), left.physical_start().get()),
            (0, 100)
        );
        assert_eq!(
            (right.logical_start().as_u32(), right.physical_start().get()),
            (50, 200)
        );
        assert_eq!((left.len().as_u64(), right.len().as_u64()), (5, 5));
        Ok(())
    }

    #[test]
    fn extent_nodes_must_match_their_routed_interval() -> crate::Result<()> {
        let block_size = BlockSize::from_superblock_log(0)?;
        let (root, nodes) = routed_tree()?;
        let (walked, loaded) = load_both(root, block_size, nodes);
        assert_eq!(walked, Ok(()));
        let tree = loaded?;
        assert_eq!(
            super::map_extents(tree.extents(), super::LogicalBlock::from_u32(52)),
            super::BlockMapping::Physical(BlockAddress::new(202))
        );
        assert_eq!(
            super::map_extents(tree.extents(), super::LogicalBlock::from_u32(7)),
            super::BlockMapping::Hole
        );

        type Corruption = fn(&mut [u8; 60], &mut [u8; 1024], &mut [u8; 1024]) -> crate::Result<()>;
        let corruptions: [(&str, Corruption); 9] = [
            ("children swapped across routes", |_, left, right| {
                put_leaf(left, 0, 100, 5, 100)?;
                put_leaf(right, 0, 0, 5, 200)
            }),
            ("child begins after its key", |_, left, _| {
                put_leaf(left, 0, 1, 5, 100)
            }),
            ("child crosses the next key", |_, left, _| {
                put_leaf(left, 0, 0, 51, 100)
            }),
            ("overlapping leaf entries", |_, _, right| {
                put_header(right, 2, 84, 0)?;
                put_leaf(right, 1, 54, 3, 300)
            }),
            ("repeated index key", |root, _, right| {
                put_index(root, 1, 0, 11)?;
                put_leaf(right, 0, 0, 5, 200)
            }),
            ("empty index node", |root, _, _| put_header(root, 0, 4, 1)),
            ("root capacity above four", |root, _, _| {
                put_header(root, 2, 5, 1)
            }),
            ("zero external capacity", |_, left, _| {
                put_header(left, 0, 0, 0)
            }),
            ("external capacity above block", |_, left, _| {
                put_header(left, 1, 85, 0)
            }),
        ];
        for (case, corrupt) in corruptions {
            let (mut root, mut nodes) = routed_tree()?;
            corrupt(&mut root, &mut nodes.left, &mut nodes.right)?;
            let (walked, loaded) = load_both(root, block_size, nodes);
            assert_eq!(walked, Err(Error::InvalidExtentTree), "{case}");
            assert_eq!(loaded.err(), Some(Error::InvalidExtentTree), "{case}");
        }
        Ok(())
    }

    #[test]
    fn extent_ranges_end_before_reserved_logical_block() -> crate::Result<()> {
        let mut raw = [0xfe, 0xff, 0xff, 0xff, 1, 0, 0, 0, 17, 0, 0, 0];
        let last = super::parse_extent(&raw, 0)?;
        assert_eq!(last.end_logical(), 0xffff_ffff);
        assert!(
            super::MutableExtentTree::from_extents(crate::memory::copied_slice(&[last])?).is_ok()
        );
        let outside = super::Extent::initialized(
            last.logical_start(),
            ExtentLength::new(2)?,
            last.physical_start(),
        );
        assert!(matches!(
            super::MutableExtentTree::from_extents(crate::memory::copied_slice(&[outside])?),
            Err(Error::InvalidExtentTree)
        ));
        crate::disk::endian::put_le_u16(&mut raw, super::disk_offset(4), 2)?;
        assert!(matches!(
            super::parse_extent(&raw, 0),
            Err(Error::InvalidExtentTree)
        ));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::expect_used,
        reason = "fixture inode identifiers are nonzero literals, so `InodeId` construction cannot fail"
    )]
    #[expect(
        clippy::indexing_slicing,
        reason = "every vector's block size and tail offset lie within the 4096-byte storage"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "each copied field range has exactly the width of its encoded source"
    )]
    fn external_extent_checksum_matches_independent_crc32c_vectors() {
        // Known answers from bitwise CRC32C (reflected polynomial 0x82f63b78), with no final xor.
        // The 2 KiB block and reduced capacity distinguish the tail from end-of-block padding.
        let context = ExtentTreeContext::metadata_csum(
            0x1234_5678,
            InodeId::try_from(0x1234).expect("nonzero fixture inode"),
            0x0102_0304,
        );
        for (size, capacity, tail, expected) in [
            (1024, 84_u16, 1020, 0x992a_6622_u32),
            (2048, 169, 2040, 0x0de5_c751),
            (4096, 340, 4092, 0x7a50_ae35),
            (4096, 1, 24, 0xb6cf_3f8e),
        ] {
            let mut storage = [0_u8; 4096];
            let raw = &mut storage[..size];
            raw[..4].copy_from_slice(&[0x0a, 0xf3, 1, 0]);
            raw[4..6].copy_from_slice(&capacity.to_le_bytes());
            raw[16..24].copy_from_slice(&[3, 0, 0, 0, 3, 2, 1, 0]);
            raw[tail..tail + 4].copy_from_slice(&expected.to_le_bytes());
            raw[tail + 4..].fill(0xa5);
            assert_eq!(verify_external_extent_block_checksum(context, raw), Ok(()));
            raw[tail..tail + 4].fill(0xff);
            assert_eq!(refresh_external_extent_block_checksum(context, raw), Ok(()));
            assert_eq!(&raw[tail..tail + 4], &expected.to_le_bytes());
            assert!(raw[tail + 4..].iter().all(|byte| *byte == 0xa5));
            raw[20] ^= 1;
            assert_eq!(
                verify_external_extent_block_checksum(context, raw),
                Err(Error::ChecksumMismatch)
            );
        }
    }

    #[test]
    #[expect(
        clippy::expect_used,
        reason = "fixture inode identifiers are nonzero literals, so `InodeId` construction cannot fail"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "the capacity field range has exactly the width of its little-endian encoding"
    )]
    fn external_extent_checksum_rejects_invalid_tail_bounds() {
        let context = ExtentTreeContext::metadata_csum(
            0,
            InodeId::try_from(8).expect("nonzero fixture inode"),
            0,
        );
        for capacity in [0_u16, 1, u16::MAX] {
            let mut raw = [0_u8; 24];
            raw[4..6].copy_from_slice(&capacity.to_le_bytes());
            let original = raw;
            assert_eq!(
                verify_external_extent_block_checksum(context, &raw),
                Err(Error::InvalidExtentTree)
            );
            assert_eq!(
                refresh_external_extent_block_checksum(context, &mut raw),
                Err(Error::InvalidExtentTree)
            );
            assert_eq!(raw, original);
        }
        assert_eq!(
            verify_external_extent_block_checksum(context, &[0; 5]),
            Err(Error::TruncatedStructure)
        );
    }

    #[test]
    fn extent_length_decodes_initialized_maximum_and_uninitialized_minimum() {
        assert_eq!(
            parse_extent_length(EXTENT_LEN_INITIALIZED_MAX),
            Ok((
                ExtentLength(EXTENT_LEN_INITIALIZED_MAX),
                ExtentInitialization::Initialized,
            ))
        );
        assert_eq!(
            parse_extent_length(EXTENT_LEN_INITIALIZED_MAX.saturating_add(1)),
            Ok((ExtentLength(1), ExtentInitialization::Uninitialized,))
        );
    }

    #[test]
    fn extent_length_rejects_zero_and_values_above_the_ext4_domain() {
        assert_eq!(parse_extent_length(0), Err(Error::InvalidExtentTree));
        assert_eq!(
            ExtentLength::new(EXTENT_LEN_INITIALIZED_MAX.saturating_add(1)),
            Err(Error::InvalidExtentTree)
        );
    }

    #[test]
    fn sequential_initialization_advances_a_sparse_tail_in_place() -> crate::Result<()> {
        use super::BlockMapping;

        let logical = LogicalBlock::from_u32;
        let block = BlockAddress::new;
        let one = ExtentLength::new(1)?;
        let isolated = Extent::initialized(logical(0), one, block(20));
        let mut tree = MutableExtentTree::from_extents(alloc::vec![
            isolated,
            Extent::initialized(logical(4), one, block(100)),
            Extent::uninitialized(logical(5), ExtentLength::new(3)?, block(101)),
        ])?;
        let storage = tree.extents().as_ptr();
        for (index, physical) in [(5, 101), (6, 102)] {
            assert_eq!(tree.initialize_block(logical(index))?, block(physical));
            assert_eq!(tree.extents().as_ptr(), storage);
            assert_eq!(
                tree.map_logical(logical(index)),
                BlockMapping::Physical(block(physical))
            );
        }
        assert_eq!(tree.map_logical(logical(3)), BlockMapping::Hole);
        assert_eq!(tree.map_logical(logical(7)), BlockMapping::Uninitialized);
        assert_eq!(tree.allocated_block(logical(7))?, Some(block(103)));
        assert_eq!(tree.initialize_block(logical(7))?, block(103));
        assert_eq!(tree.extents().as_ptr(), storage);
        assert_eq!(
            tree.extents(),
            [
                isolated,
                Extent::initialized(logical(4), ExtentLength::new(4)?, block(100))
            ]
        );
        Ok(())
    }

    #[test]
    fn final_singleton_merge_reaches_the_maximum_initialized_length() -> crate::Result<()> {
        let logical = LogicalBlock::from_u32;
        let block = BlockAddress::new;
        let one = ExtentLength::new(1)?;
        let isolated = Extent::initialized(logical(0), one, block(20));
        let left = Extent::initialized(logical(4), ExtentLength::new(32_767)?, block(100));
        let last = Extent::uninitialized(logical(32_771), one, block(32_867));
        let mut tree = MutableExtentTree::from_extents(alloc::vec![isolated, left, last])?;
        let storage = tree.extents().as_ptr();
        assert_eq!(tree.initialize_block(logical(32_771))?, block(32_867));
        assert_eq!(
            tree.extents(),
            [
                isolated,
                Extent::initialized(logical(4), ExtentLength::new(32_768)?, block(100))
            ]
        );
        assert_eq!(tree.extents().as_ptr(), storage);
        Ok(())
    }

    #[test]
    fn unwritten_split_fallback_preserves_run_order_and_sparse_gaps() -> crate::Result<()> {
        use super::BlockMapping;

        let logical = LogicalBlock::from_u32;
        let block = BlockAddress::new;
        let one = ExtentLength::new(1)?;
        let two = ExtentLength::new(2)?;
        let three = ExtentLength::new(3)?;
        let left = Extent::initialized(logical(0), two, block(40));
        let reserved = Extent::uninitialized(logical(4), three, block(200));
        let right = Extent::initialized(logical(9), two, block(70));
        let tail = Extent::uninitialized(logical(12), two, block(500));

        for (selected, physical, pieces) in [
            (
                4,
                200,
                [
                    Extent::initialized(logical(4), one, block(200)),
                    Extent::uninitialized(logical(5), two, block(201)),
                ]
                .as_slice(),
            ),
            (
                5,
                201,
                [
                    Extent::uninitialized(logical(4), one, block(200)),
                    Extent::initialized(logical(5), one, block(201)),
                    Extent::uninitialized(logical(6), one, block(202)),
                ]
                .as_slice(),
            ),
            (
                6,
                202,
                [
                    Extent::uninitialized(logical(4), two, block(200)),
                    Extent::initialized(logical(6), one, block(202)),
                ]
                .as_slice(),
            ),
        ] {
            let mut tree =
                MutableExtentTree::from_extents(alloc::vec![left, reserved, right, tail])?;
            assert_eq!(tree.initialize_block(logical(selected))?, block(physical));
            assert!(
                tree.extents()
                    .iter()
                    .eq(core::iter::once(&left).chain(pieces).chain([&right, &tail]))
            );

            for (index, physical) in [(4, 200), (5, 201), (6, 202)] {
                assert_eq!(tree.allocated_block(logical(index))?, Some(block(physical)));
                let expected = if index == selected {
                    BlockMapping::Physical(block(physical))
                } else {
                    BlockMapping::Uninitialized
                };
                assert_eq!(tree.map_logical(logical(index)), expected);
            }
            for gap in [2, 3, 7, 8, 11, 14] {
                assert_eq!(tree.map_logical(logical(gap)), BlockMapping::Hole);
                assert_eq!(tree.allocated_block(logical(gap))?, None);
            }
        }
        Ok(())
    }

    #[test]
    fn isolated_singleton_initializes_in_place_without_changing_neighbors() -> crate::Result<()> {
        use super::BlockMapping;

        let logical = LogicalBlock::from_u32;
        let block = BlockAddress::new;
        let one = ExtentLength::new(1)?;
        let left = Extent::initialized(logical(0), one, block(100));
        let right = Extent::initialized(logical(2), one, block(300));
        let mut tree = MutableExtentTree::from_extents(alloc::vec![
            left,
            Extent::uninitialized(logical(1), one, block(200)),
            right,
        ])?;
        let storage = tree.extents().as_ptr();
        let capacity = tree.extents.capacity();
        assert_eq!(tree.map_logical(logical(1)), BlockMapping::Uninitialized);
        assert_eq!(tree.initialize_block(logical(1))?, block(200));
        assert_eq!(tree.extents().as_ptr(), storage);
        assert_eq!(tree.extents.capacity(), capacity);
        assert_eq!(
            tree.extents(),
            [
                left,
                Extent::initialized(logical(1), one, block(200)),
                right
            ]
        );
        for (index, physical) in [(0, 100), (1, 200), (2, 300)] {
            assert_eq!(
                tree.map_logical(logical(index)),
                BlockMapping::Physical(block(physical))
            );
        }

        let mut adjoining = MutableExtentTree::from_extents(alloc::vec![
            left,
            Extent::uninitialized(logical(1), one, block(299)),
            right,
        ])?;
        assert_eq!(adjoining.initialize_block(logical(1))?, block(299));
        assert_eq!(
            adjoining.extents(),
            [
                left,
                Extent::initialized(logical(1), ExtentLength::new(2)?, block(299))
            ]
        );
        Ok(())
    }

    #[test]
    fn singleton_cannot_merge_with_maximum_initialized_length() -> crate::Result<()> {
        let logical = LogicalBlock::from_u32;
        let block = BlockAddress::new;
        let one = ExtentLength::new(1)?;
        let maximum = ExtentLength::new(32_768)?;
        let left = Extent::initialized(logical(0), maximum, block(100));
        let mut tree = MutableExtentTree::from_extents(alloc::vec![
            left,
            Extent::uninitialized(logical(32_768), one, block(32_868)),
        ])?;
        let storage = tree.extents().as_ptr();
        assert_eq!(tree.initialize_block(logical(32_768))?, block(32_868));
        assert_eq!(tree.extents().as_ptr(), storage);
        assert_eq!(
            tree.extents(),
            [
                left,
                Extent::initialized(logical(32_768), one, block(32_868))
            ]
        );
        Ok(())
    }

    #[test]
    fn nonfinal_unwritten_run_reuses_storage_when_shortened() -> crate::Result<()> {
        use super::BlockMapping;

        let logical = LogicalBlock::from_u32;
        let block = BlockAddress::new;
        let one = ExtentLength::new(1)?;
        let right = Extent::uninitialized(logical(5), ExtentLength::new(2)?, block(200));
        let mut tree = MutableExtentTree::from_extents(alloc::vec![
            Extent::initialized(logical(0), one, block(100)),
            Extent::uninitialized(logical(1), ExtentLength::new(4)?, block(101)),
            right,
        ])?;
        let storage = tree.extents().as_ptr();
        let capacity = tree.extents.capacity();
        for filled in 1_u16..=3 {
            let index = u32::from(filled);
            let physical = block(100 + u64::from(filled));
            assert_eq!(tree.initialize_block(logical(index))?, physical);
            assert_eq!(tree.extents().as_ptr(), storage);
            assert_eq!(tree.extents.capacity(), capacity);
            assert_eq!(
                tree.extents(),
                [
                    Extent::initialized(logical(0), ExtentLength::new(filled + 1)?, block(100)),
                    Extent::uninitialized(
                        logical(index + 1),
                        ExtentLength::new(4 - filled)?,
                        block(101 + u64::from(filled))
                    ),
                    right
                ]
            );
            assert_eq!(
                tree.map_logical(logical(index)),
                BlockMapping::Physical(physical)
            );
            assert_eq!(
                tree.map_logical(logical(index + 1)),
                BlockMapping::Uninitialized
            );
            assert_eq!(tree.allocated_block(logical(5))?, Some(block(200)));
        }
        Ok(())
    }

    #[test]
    fn shortening_a_nonfinal_unwritten_run_can_allow_a_right_merge() -> crate::Result<()> {
        let logical = LogicalBlock::from_u32;
        let block = BlockAddress::new;
        let one = ExtentLength::new(1)?;
        let max = ExtentLength::new(32_767)?;
        let mut tree = MutableExtentTree::from_extents(alloc::vec![
            Extent::initialized(logical(0), one, block(100)),
            Extent::uninitialized(logical(1), max, block(101)),
            Extent::uninitialized(logical(32_768), one, block(32_868)),
        ])?;
        assert_eq!(tree.initialize_block(logical(1))?, block(101));
        assert_eq!(
            tree.extents(),
            [
                Extent::initialized(logical(0), ExtentLength::new(2)?, block(100)),
                Extent::uninitialized(logical(2), max, block(102)),
            ]
        );
        Ok(())
    }

    #[test]
    fn reserved_block_initialization_preserves_zero_read_neighbors() {
        let result = (|| -> crate::Result<()> {
            let extent = super::Extent::uninitialized(
                super::LogicalBlock::from_u32(7),
                ExtentLength::new(4)?,
                super::BlockAddress::new(100),
            );
            let mut tree = super::MutableExtentTree::from_extents(alloc::vec![extent])?;
            assert_eq!(
                tree.initialize_block(super::LogicalBlock::from_u32(9))?,
                super::BlockAddress::new(102)
            );
            for (logical, physical, initialized) in [
                (7, 100, false),
                (8, 101, false),
                (9, 102, true),
                (10, 103, false),
            ] {
                let logical = super::LogicalBlock::from_u32(logical);
                assert_eq!(
                    tree.allocated_block(logical)?,
                    Some(super::BlockAddress::new(physical))
                );
                assert_eq!(
                    tree.map_logical(logical),
                    if initialized {
                        super::BlockMapping::Physical(super::BlockAddress::new(physical))
                    } else {
                        super::BlockMapping::Uninitialized
                    }
                );
            }
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }
}
