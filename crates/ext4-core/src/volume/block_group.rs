//! Block-group allocation bitmaps and mounted cluster-reference accounting.

use crate::disk::block::{BlockAddress, ByteOffset};
use crate::disk::endian::{DiskOffset, le_u32};
use crate::disk::storage::{OperationDevice, StorageTranscript};
use crate::disk_format::group::BlockGroupDescriptor;
use crate::disk_format::inode::InodeId;
use crate::disk_format::superblock::{
    BackupPlacement, BlockGroupId, ClusterAddress, FreeSpace, Superblock,
};
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use alloc::vec::Vec;

mod index;
pub(super) use index::AllocationIndexBuild;

/// Resumable free-space count for a mount that needs no allocation index.
#[derive(Debug)]
pub(super) struct FreeSpaceCount {
    /// First group whose descriptor has not been counted.
    next: u32,
    /// Totals of all earlier groups.
    free: FreeSpace,
}

impl FreeSpaceCount {
    /// Begins before the first group.
    pub(super) const fn new() -> Self {
        Self {
            next: 0,
            free: FreeSpace::NONE,
        }
    }

    /// Counts the remaining descriptors of one immutable recovered filesystem.
    /// # Errors
    /// Returns suspended I/O with all earlier groups retained, or a descriptor or total that
    /// cannot be valid.
    pub(super) fn advance(
        &mut self,
        transcript: &mut StorageTranscript,
        superblock: &Superblock,
    ) -> Result<FreeSpace> {
        while self.next < superblock.block_group_count().as_u32() {
            let descriptor = BlockGroupDescriptor::read_from(
                &mut OperationDevice::new(transcript),
                superblock,
                BlockGroupId::from_u32(self.next),
            )?;
            self.free = self.free.including(
                descriptor.free_clusters_count(),
                descriptor.free_inodes_count(),
            )?;
            self.next = self.next.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
            // Adjacent descriptors share the latest completed block.
            transcript.retire_decoded_stage(1)?;
        }
        Ok(self.free)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Static metadata locations selected by one block-group descriptor.
pub(super) struct GroupMetadataLayout {
    /// Block group whose descriptor selected these locations.
    group: BlockGroupId,
    /// Block allocation bitmap block.
    block_bitmap: BlockAddress,
    /// Inode allocation bitmap block.
    inode_bitmap: BlockAddress,
    /// First inode-table block.
    inode_table: BlockAddress,
}

impl GroupMetadataLayout {
    /// Captures the static layout fields from a verified descriptor.
    fn from_descriptor(group: BlockGroupId, descriptor: &BlockGroupDescriptor) -> Self {
        Self {
            group,
            block_bitmap: descriptor.block_bitmap(),
            inode_bitmap: descriptor.inode_bitmap(),
            inode_table: descriptor.inode_table(),
        }
    }
}

mod deltas;
mod references;
pub(super) use deltas::ClusterReferenceDeltas;
pub(super) use references::ClusterReferenceIndex;

/// Reads all static group layouts without treating bitmap contents as authoritative.
/// # Errors
///
/// Returns an error when block-group geometry, descriptor validation, or allocation fails.
pub(super) fn read_group_metadata_layouts(
    reader: &mut OperationDevice<'_>,
    superblock: &Superblock,
) -> Result<Vec<GroupMetadataLayout>> {
    let group_count = superblock.block_group_count();
    let mut layouts = Vec::new();
    for group in 0..group_count.as_u32() {
        let group = BlockGroupId::from_u32(group);
        let descriptor = BlockGroupDescriptor::read_from(reader, superblock, group)?;
        layouts.try_push(GroupMetadataLayout::from_descriptor(group, &descriptor))?;
    }
    Ok(layouts)
}

/// Derives the semantic contents of a block bitmap whose descriptor carries `BLOCK_UNINIT`.
///
/// An uninitialized on-disk block is not an all-free bitmap. ext4 derives its used clusters from
/// the superblock copies, descriptor tables and every descriptor-selected bitmap and inode table.
/// # Errors
///
/// Returns an error when metadata geometry is outside the filesystem or bitmap construction fails.
pub(super) fn materialize_uninitialized_block_bitmap(
    superblock: &Superblock,
    group: BlockGroupId,
    layouts: &[GroupMetadataLayout],
) -> Result<Vec<u8>> {
    let mut bytes = empty_allocation_bitmap(superblock)?;
    let clusters_in_group = superblock.clusters_in_group(group)?;
    reserve_bitmap_padding(&mut bytes, clusters_in_group)?;

    if group_has_superblock(superblock, group) {
        let superblock_block = group_start_block(superblock, group)?;
        let metadata_blocks = 1_u64
            .checked_add(descriptor_table_blocks(superblock)?)
            .and_then(|count| count.checked_add(superblock.reserved_gdt_blocks().as_u64()))
            .ok_or(Error::ArithmeticOverflow)?;
        mark_metadata_range(
            &mut bytes,
            superblock,
            group,
            superblock_block,
            metadata_blocks,
        )?;
    }

    for layout in layouts {
        for block in [layout.block_bitmap, layout.inode_bitmap] {
            mark_metadata_range(&mut bytes, superblock, group, block, 1)?;
        }
        mark_metadata_range(
            &mut bytes,
            superblock,
            group,
            layout.inode_table,
            inode_table_blocks(superblock)?,
        )?;
    }
    Ok(bytes)
}

/// Derives the semantic contents of an inode bitmap whose descriptor carries `INODE_UNINIT`.
/// # Errors
///
/// Returns an error when inode geometry or bitmap construction is invalid.
pub(super) fn materialize_uninitialized_inode_bitmap(
    superblock: &Superblock,
    group: BlockGroupId,
) -> Result<Vec<u8>> {
    let mut bytes = empty_allocation_bitmap(superblock)?;
    let inodes_in_group = superblock.inodes_per_group().as_u32();
    reserve_bitmap_padding(&mut bytes, inodes_in_group)?;
    if group.as_u32() == 0 {
        let reserved = superblock
            .first_inode()
            .as_u32()
            .checked_sub(1)
            .ok_or(Error::InvalidSuperblock)?;
        for bit in 0..core::cmp::min(reserved, inodes_in_group) {
            set_bitmap_bit(&mut bytes, bit, BitmapBitState::Used)?;
        }
    }
    Ok(bytes)
}

/// Marks only the intersection of a physical metadata range and one allocation bitmap.
/// Other groups' inode tables are rejected by range arithmetic, without visiting their blocks.
/// # Errors
/// Returns an error for out-of-volume metadata, arithmetic, or invalid bitmap geometry.
fn mark_metadata_range(
    bytes: &mut [u8],
    superblock: &Superblock,
    bitmap_group: BlockGroupId,
    first: BlockAddress,
    blocks: u64,
) -> Result<()> {
    let last = first
        .get()
        .checked_add(blocks.checked_sub(1).ok_or(Error::InvalidSuperblock)?)
        .ok_or(Error::ArithmeticOverflow)?;
    let start = superblock.cluster_of_block(first)?.get();
    let end = superblock
        .cluster_of_block(BlockAddress::new(last))?
        .get()
        .checked_add(1)
        .ok_or(Error::ArithmeticOverflow)?;
    let group_start = u64::from(bitmap_group.as_u32())
        .checked_mul(u64::from(superblock.clusters_per_group().as_u32()))
        .ok_or(Error::ArithmeticOverflow)?;
    let group_end = group_start
        .checked_add(u64::from(superblock.clusters_in_group(bitmap_group)?))
        .ok_or(Error::ArithmeticOverflow)?;
    for cluster in core::cmp::max(start, group_start)..core::cmp::min(end, group_end) {
        let bit = u32::try_from(
            cluster
                .checked_sub(group_start)
                .ok_or(Error::ArithmeticOverflow)?,
        )
        .map_err(|_| Error::ArithmeticOverflow)?;
        set_bitmap_bit(bytes, bit, BitmapBitState::Used)?;
    }
    Ok(())
}

/// Marks every stored bit beyond the group's populated domain as unavailable.
/// # Errors
///
/// Returns an error when the bitmap domain exceeds its allocated byte image.
fn reserve_bitmap_padding(bytes: &mut [u8], populated: u32) -> Result<()> {
    let complete_bytes = usize::try_from(
        populated
            .checked_div(u8::BITS)
            .ok_or(Error::ArithmeticOverflow)?,
    )
    .map_err(|_| Error::ArithmeticOverflow)?;
    let partial_bits = populated
        .checked_rem(u8::BITS)
        .ok_or(Error::ArithmeticOverflow)?;
    let (_, padding) = bytes
        .split_at_mut_checked(complete_bytes)
        .ok_or(Error::InvalidSuperblock)?;
    if partial_bits == 0 {
        padding.fill(u8::MAX);
    } else {
        let (partial, padding) = padding.split_first_mut().ok_or(Error::InvalidSuperblock)?;
        *partial |= u8::MAX << partial_bits;
        padding.fill(u8::MAX);
    }
    Ok(())
}

/// Allocates one zero-filled bitmap block.
/// # Errors
///
/// Returns an error when the block byte count cannot be represented or allocated.
fn empty_allocation_bitmap(superblock: &Superblock) -> Result<Vec<u8>> {
    memory::repeated_vec(
        0_u8,
        usize::try_from(superblock.block_size().bytes()).map_err(|_| Error::ArithmeticOverflow)?,
    )
}

/// Converts a resize-inode pointer block into its nonzero physical block addresses.
/// # Errors
///
/// Returns an error when the byte length is not divisible by the 32-bit pointer width.
fn parse_resize_pointer_block(bytes: &[u8]) -> Result<Vec<BlockAddress>> {
    let pointer_bytes = core::mem::size_of::<u32>();
    if bytes
        .len()
        .checked_rem(pointer_bytes)
        .ok_or(Error::ArithmeticOverflow)?
        != 0
    {
        return Err(Error::UnsupportedBlockMap);
    }
    let entries = bytes
        .len()
        .checked_div(pointer_bytes)
        .ok_or(Error::ArithmeticOverflow)?;
    let mut blocks = Vec::new();
    for index in 0..entries {
        let offset = index
            .checked_mul(pointer_bytes)
            .ok_or(Error::ArithmeticOverflow)?;
        let block = le_u32(bytes, DiskOffset::new(offset))?;
        if block != 0 {
            blocks.try_push(BlockAddress::new(u64::from(block)))?;
        }
    }
    Ok(blocks)
}

/// Clusters in which one physical block range owns the same number of blocks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ClusterCoverage {
    /// First covered cluster.
    pub(super) start: ClusterAddress,
    /// First cluster beyond the coverage.
    pub(super) end: ClusterAddress,
    /// Positive number of range blocks inside each covered cluster.
    pub(super) blocks: u32,
}

/// Splits a physical block range by per-cluster block count, in ascending order. At most the
/// first and last cluster are partial, so whole clusters always form one interval.
/// # Errors
/// Rejects an empty range, blocks outside the filesystem and address or count overflow.
pub(super) fn cluster_coverage(
    superblock: &Superblock,
    blocks: core::ops::Range<BlockAddress>,
) -> Result<impl Iterator<Item = ClusterCoverage> + use<>> {
    if blocks.start >= blocks.end {
        return Err(Error::InvalidClusterGeometry);
    }
    let last_block = BlockAddress::new(
        blocks
            .end
            .get()
            .checked_sub(1)
            .ok_or(Error::ArithmeticOverflow)?,
    );
    let first = superblock.cluster_of_block(blocks.start)?;
    let last = superblock.cluster_of_block(last_block)?;
    let next = |cluster: ClusterAddress| {
        cluster
            .get()
            .checked_add(1)
            .map(ClusterAddress::new)
            .ok_or(Error::ArithmeticOverflow)
    };
    let width = |from: u64, to: u64| {
        to.checked_sub(from)
            .and_then(|width| u32::try_from(width).ok())
            .ok_or(Error::ArithmeticOverflow)
    };
    let end = next(last)?;
    if first == last {
        let whole = ClusterCoverage {
            start: first,
            end,
            blocks: width(blocks.start.get(), blocks.end.get())?,
        };
        return Ok([Some(whole), None, None].into_iter().flatten());
    }
    let full = superblock.blocks_per_cluster().as_u32();
    let after_first = next(first)?;
    let head = ClusterCoverage {
        start: first,
        end: after_first,
        blocks: width(
            blocks.start.get(),
            superblock.first_block_of_cluster(after_first)?.get(),
        )?,
    };
    let tail = ClusterCoverage {
        start: last,
        end,
        blocks: width(
            superblock.first_block_of_cluster(last)?.get(),
            blocks.end.get(),
        )?,
    };
    let interior = ClusterCoverage {
        start: if head.blocks == full {
            first
        } else {
            after_first
        },
        end: if tail.blocks == full { end } else { last },
        blocks: full,
    };
    Ok([
        (head.blocks != full).then_some(head),
        (interior.start < interior.end).then_some(interior),
        (tail.blocks != full).then_some(tail),
    ]
    .into_iter()
    .flatten())
}

/// Position of one allocation cluster bit inside a block-group bitmap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ClusterBitmapPosition {
    /// Block group owning the bitmap.
    group: BlockGroupId,
    /// Group-local cluster bit.
    bit: u32,
}

impl ClusterBitmapPosition {
    /// Creates a bitmap position for a validated group-local cluster bit.
    pub(super) const fn new(group: BlockGroupId, bit: u32) -> Self {
        Self { group, bit }
    }

    /// Computes the cluster bitmap position for an absolute cluster address.
    /// # Errors
    ///
    /// Returns an error when `cluster` is outside the filesystem or its group-local bit cannot be
    /// derived.
    pub(super) fn from_cluster(superblock: &Superblock, cluster: ClusterAddress) -> Result<Self> {
        let group = superblock.cluster_group_of(cluster)?;
        Ok(Self {
            group,
            bit: superblock.cluster_bit_in_group(cluster, group)?,
        })
    }

    /// Converts a group-local bit into a filesystem cluster, excluding group padding.
    /// # Errors
    /// Rejects nonexistent groups and bits beyond the last (possibly short) group.
    pub(super) fn cluster(self, superblock: &Superblock) -> Result<ClusterAddress> {
        if self.bit >= superblock.clusters_in_group(self.group)? {
            return Err(Error::InvalidClusterGeometry);
        }
        u64::from(self.group.as_u32())
            .checked_mul(u64::from(superblock.clusters_per_group().as_u32()))
            .and_then(|start| start.checked_add(u64::from(self.bit)))
            .map(ClusterAddress::new)
            .ok_or(Error::ArithmeticOverflow)
    }

    /// Block group owning the bitmap.
    pub(super) const fn group(self) -> BlockGroupId {
        self.group
    }

    /// Group-local cluster bit.
    pub(super) const fn bit(self) -> u32 {
        self.bit
    }
}

/// Position of one inode bit inside a block-group bitmap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct InodeBitmapPosition {
    /// Block group owning the bitmap.
    group: BlockGroupId,
    /// Group-local inode bit.
    bit: u32,
}

impl InodeBitmapPosition {
    /// Creates a bitmap position for a validated group-local inode bit.
    pub(super) const fn new(group: BlockGroupId, bit: u32) -> Self {
        Self { group, bit }
    }

    /// Computes the inode bitmap position for an absolute inode id.
    /// # Errors
    ///
    /// Returns an error when `inode_id` is outside the filesystem inode range or group arithmetic is
    /// invalid.
    pub(super) fn from_inode(superblock: &Superblock, inode_id: InodeId) -> Result<Self> {
        if inode_id.as_u32() > superblock.inode_count().as_u32() {
            return Err(Error::InvalidInode);
        }
        let zero_based = inode_id
            .as_u32()
            .checked_sub(1)
            .ok_or(Error::InvalidInode)?;
        let group = zero_based
            .checked_div(superblock.inodes_per_group().as_u32())
            .ok_or(Error::InvalidSuperblock)?;
        let bit = zero_based
            .checked_rem(superblock.inodes_per_group().as_u32())
            .ok_or(Error::InvalidSuperblock)?;
        Ok(Self {
            group: BlockGroupId::from_u32(group),
            bit,
        })
    }

    /// Converts this bitmap position into its absolute inode id.
    /// # Errors
    ///
    /// Returns an error when group-local inode arithmetic overflows or produces inode number zero.
    pub(super) fn inode_id(self, superblock: &Superblock) -> Result<InodeId> {
        let zero_based = self
            .group
            .as_u32()
            .checked_mul(superblock.inodes_per_group().as_u32())
            .ok_or(Error::ArithmeticOverflow)?
            .checked_add(self.bit)
            .ok_or(Error::ArithmeticOverflow)?;
        InodeId::try_from(zero_based.checked_add(1).ok_or(Error::ArithmeticOverflow)?)
    }

    /// Block group owning the bitmap.
    pub(super) const fn group(self) -> BlockGroupId {
        self.group
    }

    /// Group-local inode bit.
    pub(super) const fn bit(self) -> u32 {
        self.bit
    }

    /// Resolves this slot in the inode table of its authenticated group descriptor.
    /// # Errors
    /// Returns inode-table address or offset arithmetic failures.
    pub(super) fn offset_in_table(
        self,
        superblock: &Superblock,
        table: BlockAddress,
    ) -> Result<ByteOffset> {
        let inode_size = u64::from(superblock.inode_size().as_u16());
        let offset = superblock
            .block_size()
            .offset_of(table)?
            .get()
            .checked_add(
                u64::from(self.bit())
                    .checked_mul(inode_size)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .ok_or(Error::ArithmeticOverflow)?;
        Ok(ByteOffset::new(offset))
    }
}

/// Allocation bitmap bit state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BitmapBitState {
    /// The represented inode or cluster is allocated.
    Used,
    /// The represented inode or cluster is free.
    Free,
}

/// Enumerates clear bits in allocation order. Bitmap padding is never a candidate,
/// even when its on-disk value is zero. Other owners and exclusions are checked at claim time.
/// # Errors
/// Returns an error when the bitmap is too short for the group.
pub(super) fn free_bitmap_bits(
    bytes: &[u8],
    range: core::ops::Range<u32>,
) -> Result<impl Iterator<Item = u32> + '_> {
    Ok(free_bitmap_runs(bytes, range, 1)?.flatten())
}

/// A bit in `blocked` rules out a run starting there. Each shift extends
/// the checked span by at most its current length. Zero fill leaves runs
/// reaching the next word eligible, and bit zero can extend a preceding run.
fn free_run_starts(free: u64, valid_bits: u32, minimum: u64) -> u64 {
    let starts = free & !(free << 1);
    if minimum <= 1 || starts <= 1 {
        return starts;
    }
    // Padding cannot break a run that may continue in the next group.
    let padding = u64::MAX.checked_shl(valid_bits).unwrap_or(0);
    let mut blocked = !(free | padding);
    let mut span = 1_u64;
    while span < minimum && span < u64::from(u64::BITS) {
        let extra = span.min(minimum.saturating_sub(span));
        blocked |= blocked >> extra;
        span = span.saturating_add(extra);
    }
    starts & (!blocked | 1)
}

/// Skips interior runs shorter than `minimum` and combines consecutive clear
/// words only until a request can fit. A one-bit search needs no lookahead.
/// # Errors
/// Rejects a bitmap shorter than the requested group prefix.
pub(super) fn free_bitmap_runs(
    bytes: &[u8],
    range: core::ops::Range<u32>,
    minimum: u64,
) -> Result<impl Iterator<Item = core::ops::Range<u32>> + '_> {
    let count = range.end;
    // Seek to the cursor's word before constructing the iterator. Repeated
    // first-fit claims must not walk the group's occupied prefix each time.
    let start = range.start.min(count);
    let first_bit = start & !(u64::BITS - 1);
    let first_byte =
        usize::try_from(first_bit / u8::BITS).map_err(|_| Error::ArithmeticOverflow)?;
    let len = usize::try_from(count.div_ceil(8)).map_err(|_| Error::ArithmeticOverflow)?;
    let (mut words, tail) = bytes
        .get(first_byte..len)
        .ok_or(Error::InvalidSuperblock)?
        .as_chunks::<8>();
    let mut last = [u8::MAX; 8];
    if !tail.is_empty() {
        memory::copy_exact(
            last.get_mut(..tail.len()).ok_or(Error::InvalidSuperblock)?,
            tail,
        )?;
    }
    let mut next = first_bit;
    let mut base = first_bit;
    let mut free = 0_u64;
    let mut starts = 0_u64;
    Ok(core::iter::from_fn(move || {
        while starts == 0 {
            if next >= count {
                return None;
            }
            base = next;
            next = base.saturating_add(u64::BITS);
            let word = words.split_off_first().copied().unwrap_or(last);
            free = !u64::from_le_bytes(word) & (u64::MAX << start.saturating_sub(base));
            starts = free_run_starts(free, count.saturating_sub(base), minimum);
        }
        let offset = starts.trailing_zeros();
        starts &= starts.wrapping_sub(1);
        let first = base | offset;
        if first >= count {
            return None;
        }
        // Saturation only clips the exclusive end of the final word to the
        // largest representable group bound. Mixed words retain their own starts.
        let mut end = first.saturating_add((free >> offset).trailing_ones());
        if end == next {
            while u64::from(end.saturating_sub(first)) < minimum
                && let Some((word, rest)) = words.split_first()
                && *word == [0; 8]
            {
                words = rest;
                end = end.saturating_add(u64::BITS);
            }
            next = end;
        }
        Some(first..end.min(count))
    }))
}

/// Reads one allocation bitmap bit.
/// # Errors
///
/// Returns an error when `bit` points beyond `bytes` or bit-index arithmetic fails.
pub(super) fn bitmap_bit_state(bytes: &[u8], bit: u32) -> Result<BitmapBitState> {
    let byte_index = usize::try_from(bit.checked_div(8).ok_or(Error::ArithmeticOverflow)?)
        .map_err(|_| Error::ArithmeticOverflow)?;
    let bit_index = bit.checked_rem(8).ok_or(Error::ArithmeticOverflow)?;
    let byte = bytes.get(byte_index).ok_or(Error::InvalidSuperblock)?;
    if byte & (1_u8 << bit_index) != 0 {
        Ok(BitmapBitState::Used)
    } else {
        Ok(BitmapBitState::Free)
    }
}

/// Reads one typed allocation-cluster bitmap bit.
/// # Errors
///
/// Returns an error when the cluster bitmap position falls outside `bytes`.
pub(super) fn cluster_bitmap_bit_state(
    bytes: &[u8],
    position: ClusterBitmapPosition,
) -> Result<BitmapBitState> {
    bitmap_bit_state(bytes, position.bit())
}

/// Reads one typed inode bitmap bit.
/// # Errors
///
/// Returns an error when the inode bitmap position falls outside `bytes`.
pub(super) fn inode_bitmap_bit_state(
    bytes: &[u8],
    position: InodeBitmapPosition,
) -> Result<BitmapBitState> {
    bitmap_bit_state(bytes, position.bit())
}

/// Writes one allocation bitmap bit.
/// # Errors
///
/// Returns an error when `bit` points beyond `bytes` or bit-index arithmetic fails.
pub(super) fn set_bitmap_bit(bytes: &mut [u8], bit: u32, state: BitmapBitState) -> Result<()> {
    let byte_index = usize::try_from(bit.checked_div(8).ok_or(Error::ArithmeticOverflow)?)
        .map_err(|_| Error::ArithmeticOverflow)?;
    let bit_index = bit.checked_rem(8).ok_or(Error::ArithmeticOverflow)?;
    let byte = bytes.get_mut(byte_index).ok_or(Error::InvalidSuperblock)?;
    match state {
        BitmapBitState::Used => *byte |= 1_u8 << bit_index,
        BitmapBitState::Free => *byte &= !(1_u8 << bit_index),
    }
    Ok(())
}

/// Writes one typed allocation-cluster bitmap bit.
/// # Errors
///
/// Returns an error when the cluster bitmap position falls outside `bytes`.
pub(super) fn set_cluster_bitmap_bit(
    bytes: &mut [u8],
    position: ClusterBitmapPosition,
    state: BitmapBitState,
) -> Result<()> {
    set_bitmap_bit(bytes, position.bit(), state)
}

/// Writes one typed inode bitmap bit.
/// # Errors
///
/// Returns an error when the inode bitmap position falls outside `bytes`.
pub(super) fn set_inode_bitmap_bit(
    bytes: &mut [u8],
    position: InodeBitmapPosition,
    state: BitmapBitState,
) -> Result<()> {
    set_bitmap_bit(bytes, position.bit(), state)
}

/// Locates the bytes holding the half-open bit interval `first..end`.
/// # Errors
/// Rejects empty/reversed intervals.
fn bitmap_byte_range(first: u32, end: u32) -> Result<core::ops::Range<usize>> {
    if first >= end {
        return Err(Error::InvalidClusterGeometry);
    }
    let first_byte = usize::try_from(first / 8).map_err(|_| Error::ArithmeticOverflow)?;
    let end_byte = usize::try_from(end.div_ceil(8)).map_err(|_| Error::ArithmeticOverflow)?;
    Ok(first_byte..end_byte)
}

/// Selects the bits of `first..end` within one byte of its `len`-byte range.
/// # Errors
/// Reports a shift outside the byte width.
fn bitmap_byte_mask(offset: usize, len: usize, first: u32, end: u32) -> Result<u8> {
    let mut mask = u8::MAX;
    if offset == 0 {
        mask &= u8::MAX
            .checked_shl(first % 8)
            .ok_or(Error::ArithmeticOverflow)?;
    }
    if offset.checked_add(1) == Some(len) && !end.is_multiple_of(8) {
        mask &= u8::MAX
            .checked_shr(
                8_u32
                    .checked_sub(end % 8)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .ok_or(Error::ArithmeticOverflow)?;
    }
    Ok(mask)
}

/// Validates exactly the requested half-open bit interval, including partial edge bytes.
/// # Errors
/// Rejects empty/reversed ranges, truncated bitmaps, and any free covered bit.
pub(super) fn require_used_bitmap_range(bytes: &[u8], first: u32, end: u32) -> Result<()> {
    let selected = bytes
        .get(bitmap_byte_range(first, end)?)
        .ok_or(Error::InvalidClusterGeometry)?;
    for (offset, byte) in selected.iter().copied().enumerate() {
        let mask = bitmap_byte_mask(offset, selected.len(), first, end)?;
        if byte & mask != mask {
            return Err(Error::ClusterReferenceConflict);
        }
    }
    Ok(())
}

/// Frees a half-open bit interval that is entirely used; a rejected interval is unchanged.
/// # Errors
/// Rejects empty/reversed ranges, truncated bitmaps, and any bit that is already free.
pub(super) fn free_used_bitmap_range(bytes: &mut [u8], first: u32, end: u32) -> Result<()> {
    require_used_bitmap_range(bytes, first, end)?;
    let selected = bytes
        .get_mut(bitmap_byte_range(first, end)?)
        .ok_or(Error::InvalidClusterGeometry)?;
    let len = selected.len();
    for (offset, byte) in selected.iter_mut().enumerate() {
        *byte &= !bitmap_byte_mask(offset, len, first, end)?;
    }
    Ok(())
}

/// Returns the first physical block in a block group.
/// # Errors
///
/// Returns an error when multiplying `group` by blocks-per-group or adding the first data block
/// overflows.
pub(super) fn group_start_block(
    superblock: &Superblock,
    group: BlockGroupId,
) -> Result<BlockAddress> {
    Ok(BlockAddress::new(
        superblock
            .first_data_block()
            .get()
            .checked_add(
                u64::from(group.as_u32())
                    .checked_mul(u64::from(superblock.blocks_per_group().as_u32()))
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .ok_or(Error::ArithmeticOverflow)?,
    ))
}

/// Returns whether a group carries a superblock and descriptor-table copy.
pub(super) fn group_has_superblock(superblock: &Superblock, group: BlockGroupId) -> bool {
    let value = group.as_u32();
    if value == 0 {
        return true;
    }
    match superblock.backup_placement() {
        BackupPlacement::EveryGroup => true,
        BackupPlacement::SparseGroups => {
            value == 1 || is_power_of(value, 3) || is_power_of(value, 5) || is_power_of(value, 7)
        }
        BackupPlacement::ChosenGroups(groups) => groups.contains(&group),
    }
}

/// Returns true when `value` is an exact positive power of `base`.
pub(super) fn is_power_of(mut value: u32, base: u32) -> bool {
    if value < base {
        return false;
    }
    while value.checked_rem(base) == Some(0) {
        value = value.checked_div(base).unwrap_or(0);
    }
    value == 1
}

/// Returns the number of blocks occupied by one descriptor-table copy.
/// # Errors
///
/// Returns an error when descriptor byte count multiplication or rounded block division overflows.
pub(super) fn descriptor_table_blocks(superblock: &Superblock) -> Result<u64> {
    let descriptor_bytes = u64::from(superblock.block_group_count().as_u32())
        .checked_mul(u64::from(superblock.descriptor_size().as_u16()))
        .ok_or(Error::ArithmeticOverflow)?;
    round_up_div(descriptor_bytes, u64::from(superblock.block_size().bytes()))
}

/// Returns the number of blocks occupied by every group's inode table; superblock admission
/// makes the table an exact multiple of whole blocks.
/// # Errors
///
/// Returns an error when inode-table byte arithmetic overflows.
pub(super) fn inode_table_blocks(superblock: &Superblock) -> Result<u64> {
    u64::from(superblock.inodes_per_group().as_u32())
        .checked_mul(u64::from(superblock.inode_size().as_u16()))
        .ok_or(Error::ArithmeticOverflow)?
        .checked_div(u64::from(superblock.block_size().bytes()))
        .ok_or(Error::ArithmeticOverflow)
}

/// Computes the absolute device offset of an inode record.
/// # Errors
///
/// Returns an error when `inode_id` cannot be mapped to a group, the descriptor cannot be read, or
/// inode-table offset arithmetic overflows.
pub(super) fn inode_offset_on_device(
    reader: &mut OperationDevice<'_>,
    superblock: &Superblock,
    inode_id: InodeId,
) -> Result<ByteOffset> {
    let position = InodeBitmapPosition::from_inode(superblock, inode_id)?;
    let group = position.group();
    let descriptor = BlockGroupDescriptor::read_from(reader, superblock, group)?;
    position.offset_in_table(superblock, descriptor.inode_table())
}

/// Divides with upward rounding and overflow checking.
/// # Errors
///
/// Returns an error when `divisor` is zero or the rounded numerator overflows.
pub(super) fn round_up_div(value: u64, divisor: u64) -> Result<u64> {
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

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{
        free_bitmap_bits, free_bitmap_runs, group_has_superblock, parse_resize_pointer_block,
        reserve_bitmap_padding,
    };
    use crate::disk::block::BlockAddress;
    use crate::disk::endian::{DiskOffset, put_le_u16, put_le_u32};
    use crate::disk_format::superblock::{BlockGroupId, Superblock};
    use crate::error::{Error, Result};

    /// Lists the groups with metadata copies in an independently encoded ten-group filesystem.
    /// # Errors
    /// Returns field encoding or superblock admission failures.
    fn backup_groups(compat: u32, ro_compat: u32, chosen: [u32; 2]) -> Result<Vec<u32>> {
        let mut primary = [0_u8; 1024];
        for (offset, value) in [
            (0, 1280),
            (4, 81_921),
            (20, 1),
            (32, 8192),
            (36, 8192),
            (40, 128),
            (76, 1),
            (84, 11),
            (92, 4 | compat),
            (96, 0x42),
            (100, ro_compat),
            (224, 8),
            (0x24c, chosen[0]),
            (0x250, chosen[1]),
        ] {
            put_le_u32(&mut primary, DiskOffset::new(offset), value)?;
        }
        for (offset, value) in [(56, 0xef53), (58, 1), (88, 256)] {
            put_le_u16(&mut primary, DiskOffset::new(offset), value)?;
        }
        let superblock = Superblock::parse_read_write(&primary)?;
        Ok((0..superblock.block_group_count().as_u32())
            .filter(|&group| group_has_superblock(&superblock, BlockGroupId::from_u32(group)))
            .collect())
    }

    #[test]
    fn backup_placement_follows_the_declared_sparse_profile() {
        for (compat, ro_compat, chosen, expected) in [
            (0, 0, [2, 8], (0..10).collect()),
            (0, 1, [2, 8], vec![0, 1, 3, 5, 7, 9]),
            (0x200, 1, [2, 8], vec![0, 2, 8]),
            (0x200, 0, [1, 0], vec![0, 1]),
            (0x200, 1, [0, 0], vec![0]),
            (0x800, 1, [0, 0], vec![0, 1, 3, 5, 7, 9]),
        ] {
            assert_eq!(backup_groups(compat, ro_compat, chosen), Ok(expected));
        }
    }

    #[test]
    fn free_bits_skip_occupied_words_and_ignore_group_padding() {
        let mut bytes = [u8::MAX; 17];
        bytes[0] = 0x7e;
        bytes[7] = 0x7f;
        bytes[16] = 0xf0;
        for (range, expected) in [
            (0..0, &[][..]),
            (0..64, &[0, 7, 63]),
            (0..130, &[0, 7, 63, 128, 129]),
            (8..130, &[63, 128, 129]),
            (64..130, &[128, 129]),
            (129..130, &[129]),
            (130..130, &[]),
        ] {
            assert!(
                free_bitmap_bits(&bytes, range).is_ok_and(|bits| bits.eq(expected.iter().copied()))
            );
        }
        assert!(matches!(
            free_bitmap_bits(&bytes, 0..137),
            Err(Error::InvalidSuperblock)
        ));
        for start in [130, 192, u32::MAX] {
            assert!(
                free_bitmap_bits(&bytes, start..130).is_ok_and(|mut bits| bits.next().is_none())
            );
        }
    }

    #[test]
    fn free_bits_match_individual_masks_at_word_and_padding_boundaries() {
        for byte in 0..=u8::MAX {
            let mut bytes = [byte; 17];
            bytes[7] = !byte;
            bytes[8] = byte.reverse_bits();
            for range in [0..136, 1..135, 57..69, 63..128, 65..129] {
                let clear = bytes
                    .iter()
                    .flat_map(|value| (0..8).map(move |bit| value & (1 << bit) == 0));
                let expected = (0..)
                    .zip(clear)
                    .filter_map(|(bit, free)| (free && range.contains(&bit)).then_some(bit));
                assert!(
                    free_bitmap_bits(&bytes, range.clone()).is_ok_and(|bits| bits.eq(expected))
                );
            }
        }
    }

    #[test]
    fn short_bitmap_suffix_can_continue_in_the_next_group() {
        let mut bitmap = [u8::MAX; 9];
        // A single interior hole precedes the two clear bits at the end of the group.
        for padding in [0, 0x80] {
            bitmap[8] = padding | 0b0001_1011;
            assert!(
                free_bitmap_runs(&bitmap, 65..71, 96).is_ok_and(|runs| runs.flatten().eq(69..71))
            );
        }
    }

    #[test]
    fn allocation_bitmap_padding_preserves_populated_bits() {
        for (populated, expected) in [
            (0, [0xff, 0xff]),
            (3, [0xfd, 0xff]),
            (8, [0xa5, 0xff]),
            (16, [0xa5, 0x5a]),
        ] {
            let mut bytes = [0xa5, 0x5a];
            assert_eq!(reserve_bitmap_padding(&mut bytes, populated), Ok(()));
            assert_eq!(bytes, expected);
        }
        let mut bytes = [0xa5, 0x5a];
        assert_eq!(
            reserve_bitmap_padding(&mut bytes, 17),
            Err(Error::InvalidSuperblock)
        );
        assert_eq!(bytes, [0xa5, 0x5a]);
        assert_eq!(reserve_bitmap_padding(&mut [], 0), Ok(()));
    }

    #[test]
    fn resize_pointer_block_keeps_only_nonzero_addresses() {
        let mut bytes = [0_u8; 12];
        assert_eq!(put_le_u32(&mut bytes, DiskOffset::new(4), 17_432), Ok(()));
        assert_eq!(put_le_u32(&mut bytes, DiskOffset::new(8), 65_537), Ok(()));
        assert_eq!(
            parse_resize_pointer_block(&bytes),
            Ok(vec![BlockAddress::new(17_432), BlockAddress::new(65_537)])
        );
    }

    #[test]
    fn resize_pointer_block_rejects_partial_pointer_tail() {
        assert_eq!(
            parse_resize_pointer_block(&[0_u8; 5]),
            Err(Error::UnsupportedBlockMap)
        );
    }
}
