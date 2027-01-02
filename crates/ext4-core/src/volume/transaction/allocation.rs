//! Cluster, inode, bitmap, and block-group allocation transitions.

use crate::disk::block::BlockAddress;
#[cfg(test)]
use crate::disk::block::ByteOffset;
#[cfg(test)]
use crate::disk::block::DeviceLength;
#[cfg(test)]
use crate::disk::endian::DiskOffset;
#[cfg(test)]
use crate::disk::endian::put_le_u16;
#[cfg(test)]
use crate::disk::endian::put_le_u32;
#[cfg(test)]
use crate::disk_format::extent::ExtentLength;
use crate::disk_format::extent::{Extent, LogicalBlock, MutableExtentTree};
use crate::disk_format::group::{
    AllocationBitmapInitialization, AllocationBitmapKind, BlockGroupDescriptor,
};
#[cfg(test)]
use crate::disk_format::inode::Ext4Owner;
#[cfg(test)]
use crate::disk_format::inode::Ext4Permissions;
#[cfg(test)]
use crate::disk_format::inode::Ext4Timestamp;
#[cfg(test)]
use crate::disk_format::inode::InodeFlags;
#[cfg(test)]
use crate::disk_format::inode::NewFileMetadata;
use crate::disk_format::inode::{FileDataPersistence, Inode, InodeId, InodeMode, InodeStorage};
use crate::disk_format::superblock::{BlockGroupId, ClusterAddress, FreeClusterDelta, Superblock};
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
#[cfg(test)]
use crate::protection::fscrypt::FscryptKeySet;
use crate::volume::block_group::{
    BitmapBitState, ClusterBitmapPosition, InodeBitmapPosition, cluster_bitmap_bit_state,
    cluster_coverage, free_bitmap_bits, free_bitmap_runs, free_used_bitmap_range,
    inode_bitmap_bit_state, materialize_uninitialized_block_bitmap,
    materialize_uninitialized_inode_bitmap, read_group_metadata_layouts, set_cluster_bitmap_bit,
    set_inode_bitmap_bit,
};
use crate::volume::block_group::{ClusterReferenceDeltas, ClusterReferenceIndex};
use crate::volume::inode_record::{AllocatedInodeRecord, FreeInodeContents, RawInodeRecord};
#[cfg(test)]
use crate::volume::session::CommittedEpoch;
use crate::volume::transaction::fast_commit::SupersededInode;
#[cfg(test)]
use crate::volume::view::EpochReadView;
use alloc::borrow::Cow;
use alloc::vec::Vec;

use super::*;
mod accounting;
mod bitmap;
mod ownership;
use crate::disk_format::journal::fast_commit::{DeltaProgram, ParsedDelta};

/// All positions up to and including this first-fit claim are unavailable until a bit
/// is freed. Claimed images stay in the append-only staging list for the rest of the pass.
#[derive(Clone, Copy)]
pub(super) struct AllocationCursor {
    /// Last successful ordinary claim, never a caller-selected destination.
    claimed: ClusterBitmapPosition,
    /// Index of the retained image for that group.
    bitmap_index: usize,
}

/// Locates the claimed image of one group in the append-only staging list, so consecutive
/// placements need not decode that group's descriptor again.
#[derive(Clone, Copy)]
pub(super) struct PlacementGroup {
    /// Group described by the image.
    group: BlockGroupId,
    /// Index of the retained image for that group.
    bitmap_index: usize,
}

/// An exclusion snapshot observes reserved space; it cannot create allocation ownership.
#[derive(Debug)]
pub(super) enum AllocationExclusionSource {
    /// A mounted discard retains its independently completed lower-device reservation.
    Discard(super::super::trim::AllocationExclusions),
    /// A lone admitted physical ADD needs no heap-backed range table.
    RecoverySingle(ProtectedClusters),
    /// Every recorded physical ADD remains protected before any recovery metadata allocation.
    Recovery(Vec<ProtectedClusters>),
}
/// Sorted, disjoint allocation intervals derived from an immutable authenticated program.
#[derive(Clone, Copy, Debug)]
pub(super) struct ProtectedClusters {
    /// Inclusive cluster coordinate.
    first: ClusterAddress,
    /// Exclusive allocation boundary, never dereferenced as a physical cluster.
    end: ClusterAddress,
}
impl AllocationExclusionSource {
    /// All physical operands are admitted before selecting any new recovery metadata block.
    /// # Errors
    /// Rejects out-of-filesystem extents, coordinate overflow or pre-effect allocation failure.
    pub(super) fn recovery(superblock: Superblock, program: &DeltaProgram) -> Result<Self> {
        Self::recovery_records(superblock, program.records())
    }

    /// Scans the complete decoded recovery program, keeping the first range inline until a second.
    /// # Errors
    /// Returns range-admission, coordinate or range-table allocation failures.
    fn recovery_records(superblock: Superblock, records: &[ParsedDelta]) -> Result<Self> {
        let mut single = None;
        let mut ranges: Vec<ProtectedClusters> = Vec::new();
        for record in records {
            if let ParsedDelta::AddRange { extent, .. } = record {
                let end = extent
                    .physical_start()
                    .get()
                    .checked_add(extent.len().as_u64())
                    .ok_or(Error::InvalidExtentTree)?;
                if end > superblock.block_count().as_u64() {
                    return Err(Error::InvalidExtentTree);
                }
                let first = superblock.cluster_of_block(extent.physical_start())?;
                let last = superblock.cluster_of_block(BlockAddress::new(
                    end.checked_sub(1).ok_or(Error::InvalidExtentTree)?,
                ))?;
                let range = ProtectedClusters {
                    first,
                    end: ClusterAddress::new(
                        last.get().checked_add(1).ok_or(Error::ArithmeticOverflow)?,
                    ),
                };
                if let Some(first) = single.take() {
                    ranges.try_push(first)?;
                } else if ranges.is_empty() {
                    single = Some(range);
                    continue;
                }
                ranges.try_push(range)?;
            }
        }
        match single {
            Some(range) => Ok(Self::RecoverySingle(range)),
            None => Self::coalesce_recovery_ranges(ranges),
        }
    }

    /// Canonicalizes the admitted, push-grown physical protections without changing membership.
    /// # Errors
    /// Returns a checked sort or merge allocation failure.
    fn coalesce_recovery_ranges(mut ranges: Vec<ProtectedClusters>) -> Result<Self> {
        crate::order::heap_sort_by(&mut ranges, |a, b| a.first.cmp(&b.first))?;
        // Without a merge the output would grow by the same pushes as the input.
        if ranges
            .array_windows::<2>()
            .all(|[previous, next]| previous.end < next.first)
        {
            return Ok(Self::Recovery(ranges));
        }
        let mut merged: Vec<ProtectedClusters> = Vec::new();
        for range in ranges {
            if let Some(previous) = merged.last_mut()
                && range.first <= previous.end
            {
                previous.end = previous.end.max(range.end);
            } else {
                merged.try_push(range)?;
            }
        }
        Ok(Self::Recovery(merged))
    }
    /// First protected interval containing or following this candidate.
    fn next_range(&self, cluster: ClusterAddress) -> Option<core::ops::Range<ClusterAddress>> {
        match self {
            Self::Discard(snapshot) => snapshot.next_range(cluster),
            Self::RecoverySingle(range) => (cluster < range.end).then_some(range.first..range.end),
            Self::Recovery(ranges) => {
                let index = ranges.partition_point(|range| range.end <= cluster);
                ranges.get(index).map(|range| range.first..range.end)
            }
        }
    }
}

/// Immutable constraints on clear bitmap bits, independent of the device
/// supplying the bitmap and of the mutable claim operation.
struct ClusterAvailability<'a> {
    /// Committed owners remain unavailable until retirement is published.
    committed: &'a ClusterReferenceIndex,
    /// Staged owners must agree with the private bitmap.
    staged: &'a ClusterReferenceDeltas,
    /// Independent reservations can exclude otherwise free clusters.
    exclusions: &'a AllocationExclusionSource,
}

impl ClusterAvailability<'_> {
    /// Extends the last candidate across adjacent words and groups. Bitmap gaps
    /// break the run but do not invalidate ownership or reservation boundaries.
    /// # Errors
    /// Rejects invalid group geometry, short bitmaps and conflicting staged owners.
    fn scan_group(
        &self,
        geometry: &Superblock,
        bitmap: &[u8],
        group: BlockGroupId,
        start: u32,
        count: crate::ClusterCount,
        run: &mut core::ops::Range<ClusterAddress>,
    ) -> Result<Option<ClusterAddress>> {
        let origin = ClusterBitmapPosition::new(group, 0).cluster(geometry)?;
        let address = |bit: u32| {
            origin
                .get()
                .checked_add(u64::from(bit))
                .map(ClusterAddress::new)
                .ok_or(Error::ArithmeticOverflow)
        };
        let limit = geometry.full_cluster_end()?;
        let (mut until, mut available) = (origin, false);
        let end_bit = geometry.clusters_in_group(group)?;
        // A short clear run can still reveal a conflicting staged owner before
        // the first fit. Only prune when this scan has no reference changes.
        let mut minimum = count.as_u64();
        if minimum > 1 && !self.staged.is_empty() {
            let end = address(end_bit)?;
            if self.staged.segment(address(start)?, end) != (end, 0) {
                minimum = 1;
            }
        }
        for bits in free_bitmap_runs(bitmap, start..end_bit, minimum)? {
            let mut cluster = address(bits.start)?;
            let end = address(bits.end)?.min(limit);
            while cluster < end {
                if cluster >= until {
                    (until, available) = self.allocation_segment(cluster, limit)?;
                }
                let stop = until.min(end);
                if available {
                    if run.end != cluster {
                        run.start = cluster;
                    }
                    run.end = stop;
                    if stop
                        .get()
                        .checked_sub(run.start.get())
                        .ok_or(Error::ArithmeticOverflow)?
                        >= count.as_u64()
                    {
                        return Ok(Some(run.start));
                    }
                }
                cluster = stop;
            }
        }
        Ok(None)
    }

    /// Selects an interval for a run of `count` clusters, using only resident ownership.
    /// The first sufficient interval wins; without one, the widest interval limits how many
    /// pieces the run is split into. The bitmap still decides whether its clusters are free.
    /// # Errors
    /// Reports an interval width that cannot be represented.
    fn placement_interval(
        &self,
        from: ClusterAddress,
        limit: ClusterAddress,
        count: crate::ClusterCount,
    ) -> Result<Option<core::ops::Range<ClusterAddress>>> {
        let mut widest = None;
        let mut widest_len = 0;
        for gap in self.committed.unowned_gaps(from, limit) {
            let mut cluster = gap.start;
            // Reservations can only narrow a gap, so a gap this narrow cannot improve the choice.
            while interval_width(cluster, gap.end)? > widest_len {
                let (end, available) = self.unreserved_segment(cluster, gap.end);
                let len = interval_width(cluster, end)?;
                if available && len > widest_len {
                    (widest, widest_len) = (Some(cluster..end), len);
                    if len >= count.as_u64() {
                        return Ok(widest);
                    }
                }
                cluster = end;
            }
        }
        Ok(widest)
    }

    /// Whether neither this transaction nor an independent reservation touches a cluster
    /// without a committed owner, and where, no later than `end`, that answer may change.
    fn unreserved_segment(
        &self,
        cluster: ClusterAddress,
        end: ClusterAddress,
    ) -> (ClusterAddress, bool) {
        let (end, delta) = self.staged.segment(cluster, end);
        match self.exclusions.next_range(cluster) {
            Some(reserved) if reserved.start <= cluster => (end.min(reserved.end), false),
            Some(reserved) => (end.min(reserved.start), delta == 0),
            None => (end, delta == 0),
        }
    }

    /// For full clusters with clear bitmap bits, returns the exclusive end of the
    /// first interval with uniform availability. A committed owner still prevents
    /// reuse when this transaction has staged its retirement.
    /// # Errors
    /// Rejects a staged owner on an otherwise free cluster.
    fn allocation_segment(
        &self,
        cluster: ClusterAddress,
        mut end: ClusterAddress,
    ) -> Result<(ClusterAddress, bool)> {
        if let Some(reserved) = self.exclusions.next_range(cluster) {
            if reserved.start <= cluster {
                return Ok((end.min(reserved.end), false));
            }
            end = end.min(reserved.start);
        }
        let (end, count) = self.committed.segment(cluster, end);
        if count != 0 {
            return Ok((end, false));
        }
        let (end, delta) = self.staged.segment(cluster, end);
        if delta != 0 {
            return Err(Error::ClusterReferenceConflict);
        }
        Ok((end, true))
    }
}

/// Number of clusters in an ordered half-open interval.
/// # Errors
/// Rejects a reversed interval.
fn interval_width(start: ClusterAddress, end: ClusterAddress) -> Result<u64> {
    end.get()
        .checked_sub(start.get())
        .ok_or(Error::ArithmeticOverflow)
}

impl MetadataMutation<'_, '_> {
    /// Allocates an unmapped logical block in its extent stream's physical cluster.
    /// Existing mappings in the same logical cluster select both the physical cluster and the
    /// offset within it. The caller records the extent's initialized or unwritten state.
    ///
    /// `upcoming` counts the consecutive logical blocks the caller is about to map, starting
    /// with this one. It only guides placement and reserves nothing.
    /// # Errors
    /// Returns invalid geometry, reference-accounting, arithmetic, or cluster-allocation failures.
    pub(super) fn allocate_extent_block(
        &mut self,
        tree: &MutableExtentTree,
        logical_block: LogicalBlock,
        upcoming: u64,
    ) -> Result<BlockAddress> {
        let blocks_per_cluster = u64::from(self.volume.superblock.blocks_per_cluster().as_u32());
        let logical = logical_block.as_u64();
        let cluster_offset = logical
            .checked_rem(blocks_per_cluster)
            .ok_or(Error::InvalidClusterGeometry)?;
        let logical_cluster_start = logical
            .checked_sub(cluster_offset)
            .ok_or(Error::ArithmeticOverflow)?;
        for offset in 0..blocks_per_cluster {
            let probe = logical_cluster_start
                .checked_add(offset)
                .ok_or(Error::ArithmeticOverflow)?;
            if probe > u64::from(u32::MAX) {
                break;
            }
            let Some(physical) = tree.allocated_block(LogicalBlock::try_from(probe)?)? else {
                continue;
            };
            let cluster = self.volume.superblock.cluster_of_block(physical)?;
            let physical = self.physical_block_in_cluster(cluster, cluster_offset)?;
            self.record_cluster_reference_delta(cluster, 1)?;
            return Ok(physical);
        }
        let successor = match logical_cluster_start.checked_sub(1) {
            Some(previous) => tree
                .allocated_block(LogicalBlock::try_from(previous)?)?
                .map(|physical| self.volume.superblock.cluster_of_block(physical))
                .transpose()?
                .map(|cluster| {
                    cluster
                        .get()
                        .checked_add(1)
                        .map(ClusterAddress::new)
                        .ok_or(Error::ArithmeticOverflow)
                })
                .transpose()?,
            None => None,
        };
        let clusters = crate::ClusterCount::new(
            cluster_offset
                .checked_add(upcoming)
                .ok_or(Error::ArithmeticOverflow)?
                .div_ceil(blocks_per_cluster),
        )?;
        let first_block = match self.place_cluster(successor, clusters)? {
            Some(block) => block,
            None => self.allocate_cluster()?,
        };
        let cluster = self.volume.superblock.cluster_of_block(first_block)?;
        self.physical_block_in_cluster(cluster, cluster_offset)
    }

    /// Claims the cluster that continues a stream's preceding extent, or else the start of a
    /// free run chosen for the `count` clusters still to be mapped. Searching onward from the
    /// preceding extent keeps a growing file from rescanning the fragmented space below it.
    /// Returns `None` when ordinary first-fit allocation should decide instead.
    ///
    /// Once a complete search finds no sufficient interval, later searches of this pass accept
    /// the widest one it saw. Splitting a run over fragmented space then costs one complete
    /// search per distinct interval width, not one per piece.
    /// # Errors
    /// Returns metadata reads, inconsistent ownership or accounting failures.
    fn place_cluster(
        &mut self,
        successor: Option<ClusterAddress>,
        count: crate::ClusterCount,
    ) -> Result<Option<BlockAddress>> {
        let limit = self.volume.superblock.full_cluster_end()?;
        let successor = successor.filter(|cluster| *cluster < limit);
        if let Some(successor) = successor {
            let availability = self.cluster_availability()?;
            if availability.committed.count(successor) == 0
                && availability.unreserved_segment(successor, limit).1
                && let Some(block) = self.claim_placement(successor)?
            {
                return Ok(Some(block));
            }
        }
        let count = self
            .widest_placement
            .map_or(count, |widest| widest.min(count));
        // First fit already finds the lowest free cluster, which is all a single one needs.
        if count.as_u64() == 1 {
            return Ok(None);
        }
        let availability = self.cluster_availability()?;
        if let Some(successor) = successor
            && let Some(onward) = availability.placement_interval(successor, limit, count)?
            && interval_width(onward.start, onward.end)? >= count.as_u64()
        {
            return self.claim_placement(onward.start);
        }
        let Some(interval) =
            availability.placement_interval(ClusterAddress::new(0), limit, count)?
        else {
            return Ok(None);
        };
        let found = crate::ClusterCount::new(interval_width(interval.start, interval.end)?)?;
        if found < count {
            self.widest_placement = Some(found);
        }
        self.claim_placement(interval.start)
    }

    /// Claims one chosen cluster, leaving no staged image behind when its bitmap bit is used.
    /// # Errors
    /// Returns metadata reads, inconsistent ownership or accounting failures.
    fn claim_placement(&mut self, cluster: ClusterAddress) -> Result<Option<BlockAddress>> {
        let position = ClusterBitmapPosition::from_cluster(&self.volume.superblock, cluster)?;
        let group = position.group();
        if let Some(placed) = self.placement_group.filter(|placed| placed.group == group) {
            return self.claim_cluster(cluster, position, placed.bitmap_index);
        }
        let descriptor = BlockGroupDescriptor::read_from(
            &mut self.volume.device,
            &self.volume.superblock,
            group,
        )?;
        let prior_bitmap_updates = self.block_bitmap_updates.len();
        let bitmap_index = self.ensure_block_bitmap_update(group, &descriptor)?;
        let claimed = self.claim_cluster(cluster, position, bitmap_index)?;
        if claimed.is_some() {
            self.placement_group = Some(PlacementGroup {
                group,
                bitmap_index,
            });
        } else {
            self.discard_unclaimed_bitmap(&descriptor, prior_bitmap_updates, bitmap_index)?;
        }
        Ok(claimed)
    }

    /// Withdraws an image staged only to examine an initialized bitmap. The examined block
    /// stays a dependency of this pass, but an unchanged image is not journaled.
    /// # Errors
    /// Reports failure to retain the dependency.
    fn discard_unclaimed_bitmap(
        &mut self,
        descriptor: &BlockGroupDescriptor,
        prior_bitmap_updates: usize,
        bitmap_index: usize,
    ) -> Result<()> {
        if bitmap_index == prior_bitmap_updates
            && descriptor.block_bitmap_initialization()
                == AllocationBitmapInitialization::Initialized
        {
            let bitmap = descriptor.block_bitmap();
            if !self.unchanged_block_dependencies.contains(&bitmap) {
                self.unchanged_block_dependencies.try_push(bitmap)?;
            }
            self.block_bitmap_updates.truncate(prior_bitmap_updates);
        }
        Ok(())
    }

    /// Converts a cluster-relative block offset within the mounted geometry.
    /// # Errors
    /// Returns invalid geometry for an absent offset, or physical-address overflow.
    fn physical_block_in_cluster(
        &self,
        cluster: ClusterAddress,
        offset: u64,
    ) -> Result<BlockAddress> {
        if offset >= u64::from(self.volume.superblock.blocks_in_cluster(cluster)?) {
            return Err(Error::InvalidClusterGeometry);
        }
        Ok(BlockAddress::new(
            self.volume
                .superblock
                .first_block_of_cluster(cluster)?
                .get()
                .checked_add(offset)
                .ok_or(Error::ArithmeticOverflow)?,
        ))
    }

    /// Releases payload and extent metadata ownership without inventing blocks for inline storage.
    /// # Errors
    /// Rejects unsupported storage and inconsistent allocation references.
    pub(super) fn release_inode_data(&mut self, inode: &Inode) -> Result<()> {
        let retirement_tree = self.register_zero_on_deallocation_tree(inode, true)?;
        self.release_inode_storage(inode, retirement_tree)
    }

    /// Releases payload and extent-node references, reusing a tree the caller already loaded.
    /// # Errors
    /// Rejects unsupported storage and inconsistent allocation references.
    fn release_inode_storage(
        &mut self,
        inode: &Inode,
        loaded: Option<MutableExtentTree>,
    ) -> Result<()> {
        match inode.storage() {
            InodeStorage::FastSymlink(_) | InodeStorage::InlineData(_) => Ok(()),
            InodeStorage::UnsupportedBlockMap => Err(Error::UnsupportedBlockMap),
            InodeStorage::Extents(_) => {
                let tree = match loaded {
                    Some(tree) => tree,
                    None => self.mutable_extent_tree(inode)?,
                };
                for extent in tree.extents().iter().copied() {
                    self.free_extent(extent, 0)?;
                }
                for block in tree.metadata_blocks().iter().copied() {
                    self.release_cluster_reference(block)?;
                }
                Ok(())
            }
        }
    }

    /// Releases the storage of an object whose inode number already belongs to a staged successor.
    /// The caller keeps the number allocated and owns the directory count.
    /// # Errors
    /// Rejects unsupported storage, invalid attribute ownership or inconsistent references.
    pub(super) fn release_superseded_inode(&mut self, object: &SupersededInode) -> Result<()> {
        match object {
            SupersededInode::Stream(record) => {
                self.register_zero_on_deallocation_for_staging(record)?;
                self.release_inode_storage(&record.parse()?, None)?;
                self.release_inode_attributes(record.raw())
            }
            SupersededInode::Special(raw) => self.release_inode_attributes(raw),
        }
    }

    /// Releases terminal inode ownership after all data and extent-node references are staged away.
    /// # Errors
    /// Returns an error for invalid xattr ownership, allocation bitmaps, or directory accounting.
    pub(super) fn reclaim_inode(&mut self, raw: &RawInodeRecord<Vec<u8>>) -> Result<()> {
        self.release_inode_attributes(raw)?;
        self.free_inode(raw.id())?;
        if InodeMode::selects_directory(raw.mode()?) {
            let group = InodeBitmapPosition::from_inode(&self.volume.superblock, raw.id())?.group();
            self.record_group_used_dirs_delta(group, -1)?;
        }
        Ok(())
    }

    /// Releases inline attribute values and the shared external attribute block.
    /// # Errors
    /// Returns an error for malformed attributes or inconsistent value and block references.
    fn release_inode_attributes(&mut self, raw: &RawInodeRecord<Vec<u8>>) -> Result<()> {
        self.release_inline_attribute_values(raw)?;
        if let Some(block) = raw.xattr_block()? {
            if raw.flags()?.zero_on_deallocation() {
                self.protect_zero_retirement(block)?;
            }
            self.release_xattr_block_ref(block)?;
        }
        Ok(())
    }

    /// Allocates the first free allocation cluster visible in group bitmaps, reading only groups
    /// that committed ownership does not already fill.
    /// # Errors
    ///
    /// Returns an error when no full free cluster is available, bitmap state conflicts with staged
    /// references, or cluster/group accounting cannot be updated.
    pub(super) fn allocate_cluster(&mut self) -> Result<BlockAddress> {
        let mut from = if let Some(cursor) = self.allocation_cursor {
            let group = cursor.claimed.group();
            let next = cursor
                .claimed
                .bit()
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?;
            if let Some(block) = self.claim_first_available(group, cursor.bitmap_index, next)? {
                return Ok(block);
            }
            self.group_cluster_end(group)?
        } else {
            ClusterAddress::new(0)
        };
        while let Some(position) = self.next_unowned_position(from)? {
            let group = position.group();
            let descriptor = BlockGroupDescriptor::read_from(
                &mut self.volume.device,
                &self.volume.superblock,
                group,
            )?;
            let prior_bitmap_updates = self.block_bitmap_updates.len();
            let bitmap_index = self.ensure_block_bitmap_update(group, &descriptor)?;
            if let Some(block) = self.claim_first_available(group, bitmap_index, position.bit())? {
                return Ok(block);
            }
            self.discard_unclaimed_bitmap(&descriptor, prior_bitmap_updates, bitmap_index)?;
            from = self.group_cluster_end(group)?;
        }
        Err(Error::NoSpace)
    }

    /// Finds the next cluster that committed ownership leaves available, without any I/O.
    /// Groups between `from` and the result are fully owned, and an owned cluster stays
    /// unavailable until its retirement commits. The bitmap still decides whether the
    /// returned cluster and those after it are free.
    /// # Errors
    /// Returns missing ownership authority or malformed geometry.
    fn next_unowned_position(&self, from: ClusterAddress) -> Result<Option<ClusterBitmapPosition>> {
        let cluster = self.volume.committed_clusters()?.first_unowned(from);
        if cluster.get() >= self.volume.superblock.cluster_count().as_u64() {
            return Ok(None);
        }
        ClusterBitmapPosition::from_cluster(&self.volume.superblock, cluster).map(Some)
    }

    /// Returns the exclusive cluster boundary of one group.
    /// # Errors
    /// Rejects a nonexistent group or an unrepresentable boundary.
    fn group_cluster_end(&self, group: BlockGroupId) -> Result<ClusterAddress> {
        ClusterBitmapPosition::new(group, 0)
            .cluster(&self.volume.superblock)?
            .get()
            .checked_add(u64::from(self.volume.superblock.clusters_in_group(group)?))
            .map(ClusterAddress::new)
            .ok_or(Error::ArithmeticOverflow)
    }

    /// Continue within a staged group. Even a clear bit can be excluded by committed
    /// ownership, a discard reservation or a recovery range.
    /// # Errors
    /// Propagates malformed group geometry, inconsistent ownership or failed staging.
    fn claim_first_available(
        &mut self,
        group: BlockGroupId,
        bitmap_index: usize,
        start: u32,
    ) -> Result<Option<BlockAddress>> {
        let bitmap = self
            .block_bitmap_updates
            .get(bitmap_index)
            .ok_or(Error::InvalidSuperblock)?;
        let mut run = ClusterAddress::new(0)..ClusterAddress::new(0);
        let Some(cluster) = self.cluster_availability()?.scan_group(
            &self.volume.superblock,
            &bitmap.bytes,
            group,
            start,
            crate::ClusterCount::new(1)?,
            &mut run,
        )?
        else {
            return Ok(None);
        };
        let claimed = ClusterBitmapPosition::from_cluster(&self.volume.superblock, cluster)?;
        let block = self
            .claim_cluster(cluster, claimed, bitmap_index)?
            .ok_or(Error::NoSpace)?;
        self.allocation_cursor = Some(AllocationCursor {
            claimed,
            bitmap_index,
        });
        Ok(Some(block))
    }

    /// Claims one requested cluster through the same bitmap and reference authority as ordinary
    /// allocation. A bitmap observation never reserves its destination for a later relocation.
    /// # Errors
    /// Returns range, allocation exclusion, occupied destination or accounting failures.
    pub(super) fn allocate_cluster_at(&mut self, cluster: ClusterAddress) -> Result<BlockAddress> {
        let position = ClusterBitmapPosition::from_cluster(&self.volume.superblock, cluster)?;
        let descriptor = BlockGroupDescriptor::read_from(
            &mut self.volume.device,
            &self.volume.superblock,
            position.group(),
        )?;
        let bitmap = self.ensure_block_bitmap_update(position.group(), &descriptor)?;
        self.claim_cluster(cluster, position, bitmap)?
            .ok_or(Error::NoSpace)
    }

    /// Selects a full free run without granting allocation ownership. Later exact claims recheck
    /// the same bitmap, committed references and independent allocation exclusions.
    /// # Errors
    /// Returns finite-space exhaustion, malformed geometry or metadata/reference failures.
    pub(super) fn find_free_cluster_run(
        &mut self,
        count: crate::ClusterCount,
    ) -> Result<ClusterAddress> {
        let mut run = ClusterAddress::new(0)..ClusterAddress::new(0);
        // Only static descriptor locations are shared. A suspended scan drops this snapshot.
        let mut layouts = None;
        let mut from = ClusterAddress::new(0);
        let availability = ClusterAvailability {
            committed: self.volume.committed_clusters()?,
            staged: &self.cluster_deltas,
            exclusions: &self.allocation,
        };
        while let Some(position) = self.next_unowned_position(from)? {
            let group = position.group();
            from = self.group_cluster_end(group)?;
            let descriptor = BlockGroupDescriptor::read_from(
                &mut self.volume.device,
                &self.volume.superblock,
                group,
            )?;
            // Candidate exploration owns no bitmap update or allocation authority. Only the
            // subsequently claimed chunk contributes group writes to mutation admission.
            let bitmap = if let Some(staged) = self
                .block_bitmap_updates
                .iter()
                .find(|image| image.block == descriptor.block_bitmap())
            {
                Cow::Borrowed(staged.bytes.as_slice())
            } else {
                match descriptor.block_bitmap_initialization() {
                    AllocationBitmapInitialization::Initialized => descriptor.read_bitmap(
                        &mut self.volume.device,
                        &self.volume.superblock,
                        AllocationBitmapKind::Block,
                    )?,
                    AllocationBitmapInitialization::Uninitialized => {
                        if layouts.is_none() {
                            layouts = Some(read_group_metadata_layouts(
                                &mut self.volume.device,
                                &self.volume.superblock,
                            )?);
                        }
                        Cow::Owned(materialize_uninitialized_block_bitmap(
                            &self.volume.superblock,
                            group,
                            layouts.as_deref().ok_or(Error::InvalidSuperblock)?,
                        )?)
                    }
                }
            };
            if let Some(first) = availability.scan_group(
                &self.volume.superblock,
                &bitmap,
                group,
                position.bit(),
                count,
                &mut run,
            )? {
                return Ok(first);
            }
        }
        Err(Error::NoSpace)
    }

    /// Allocates a logical block at an exact physical coordinate, sharing only its own already
    /// mapped logical cluster. Exact placement never silently falls back to another free cluster.
    /// # Errors
    /// Returns occupied destination, inconsistent cluster origin or allocation failures.
    pub(super) fn allocate_extent_block_at(
        &mut self,
        tree: &MutableExtentTree,
        logical: LogicalBlock,
        physical: BlockAddress,
    ) -> Result<()> {
        let superblock = self.volume.superblock;
        let cluster = superblock.cluster_of_block(physical)?;
        let width = u64::from(superblock.blocks_per_cluster().as_u32());
        let within = logical
            .as_u64()
            .checked_rem(width)
            .ok_or(Error::InvalidClusterGeometry)?;
        if self.physical_block_in_cluster(cluster, within)? != physical {
            return Err(Error::InvalidClusterGeometry);
        }
        let start = logical
            .as_u64()
            .checked_sub(within)
            .ok_or(Error::ArithmeticOverflow)?;
        for offset in 0..width {
            let probe = start.checked_add(offset).ok_or(Error::ArithmeticOverflow)?;
            if probe > u64::from(u32::MAX) {
                break;
            }
            if let Some(mapped) = tree.allocated_block(LogicalBlock::try_from(probe)?)? {
                if superblock.cluster_of_block(mapped)? != cluster {
                    return Err(Error::ClusterReferenceConflict);
                }
                return self.record_cluster_reference_delta(cluster, 1);
            }
        }
        self.allocate_cluster_at(cluster).map(|_| ())
    }

    /// A free observation is provisional; only `claim_cluster` publishes staged ownership.
    /// # Errors
    /// Returns malformed geometry or inconsistent committed/staged reference accounting.
    fn cluster_available(
        &self,
        cluster: ClusterAddress,
        position: ClusterBitmapPosition,
        bitmap: &[u8],
    ) -> Result<bool> {
        let end = self.volume.superblock.full_cluster_end()?;
        if cluster >= end || cluster_bitmap_bit_state(bitmap, position)? == BitmapBitState::Used {
            return Ok(false);
        }
        Ok(self
            .cluster_availability()?
            .allocation_segment(cluster, end)?
            .1)
    }

    /// # Errors
    /// Fails if recovery has not established committed cluster ownership.
    fn cluster_availability(&self) -> Result<ClusterAvailability<'_>> {
        Ok(ClusterAvailability {
            committed: self.volume.committed_clusters()?,
            staged: &self.cluster_deltas,
            exclusions: &self.allocation,
        })
    }

    /// Claims a full unowned cluster, or reports a destination unavailable without changing it.
    /// # Errors
    /// Returns malformed geometry, inconsistent staged ownership or accounting/allocation failure.
    fn claim_cluster(
        &mut self,
        cluster: ClusterAddress,
        position: ClusterBitmapPosition,
        bitmap_index: usize,
    ) -> Result<Option<BlockAddress>> {
        let first_block = self.volume.superblock.first_block_of_cluster(cluster)?;
        // Ordered home writes cannot reuse an owner retired by this uncommitted transaction.
        let bitmap = self
            .block_bitmap_updates
            .get(bitmap_index)
            .ok_or(Error::InvalidSuperblock)?;
        if !self.cluster_available(cluster, position, &bitmap.bytes)? {
            return Ok(None);
        }
        // Staged frees and claims share the transaction's accounting. Ordinary mutation has no
        // authority to consume the reserved pool, including exact-placement allocation.
        let mut superblock = self.volume.superblock;
        superblock.apply_free_cluster_delta(self.primary.clusters)?;
        let remaining = match self.attribute_space {
            super::AttributeSpace::Available => superblock.available_cluster_count(),
            super::AttributeSpace::Reserved => superblock.free_cluster_count(),
        };
        if remaining.as_u64() == 0 {
            return Err(Error::NoSpace);
        }
        let bitmap = self
            .block_bitmap_updates
            .get_mut(bitmap_index)
            .ok_or(Error::InvalidSuperblock)?;
        set_cluster_bitmap_bit(bitmap.bytes.as_mut_slice(), position, BitmapBitState::Used)?;
        self.record_group_free_clusters_delta(position.group(), FreeClusterDelta::from_i64(-1))?;

        self.record_cluster_reference_delta(cluster, 1)?;
        self.stage_cluster_zeroes(cluster)?;
        Ok(Some(first_block))
    }

    /// Stages zeroes for every block covered by a newly allocated cluster.
    /// # Errors
    ///
    /// Rejects invalid cluster geometry or an unrepresentable block offset or width.
    /// Allocating and staging each zero-filled image can also fail.
    pub(super) fn stage_cluster_zeroes(&mut self, cluster: ClusterAddress) -> Result<()> {
        let first_block = self.volume.superblock.first_block_of_cluster(cluster)?;
        let blocks = self.volume.superblock.blocks_in_cluster(cluster)?;
        let block_size = self.volume.superblock.block_size();
        let bytes = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        for index in 0..blocks {
            let block = BlockAddress::new(
                first_block
                    .get()
                    .checked_add(u64::from(index))
                    .ok_or(Error::ArithmeticOverflow)?,
            );
            self.stage_file_write(
                FileDataPersistence::Ordered,
                RangeWrite {
                    offset: block_size.offset_of(block)?,
                    bytes: memory::repeated_vec(0_u8, bytes)?,
                },
            )?;
        }
        Ok(())
    }

    /// Allocates the first free inode not already represented by this transaction.
    /// Deleted records retain their identities until the transaction is consumed, so an
    /// earlier typed selection cannot silently bind to a new inode within the same pass.
    /// # Errors
    ///
    /// Returns no-free-inode when no unreserved identity remains, or an error when bitmap staging,
    /// the previous-generation read or inode accounting fails. Retirement reservations do not
    /// survive publication or abandonment.
    pub(super) fn allocate_inode(&mut self) -> Result<AllocatedInodeRecord> {
        let groups = self.volume.superblock.block_group_count();
        for group in 0..groups.as_u32() {
            let group = BlockGroupId::from_u32(group);
            let descriptor = BlockGroupDescriptor::read_from(
                &mut self.volume.device,
                &self.volume.superblock,
                group,
            )?;
            if descriptor.free_inodes_count() == 0 {
                continue;
            }
            let bitmap_index = self.ensure_inode_bitmap_update(group, &descriptor)?;
            let inodes_in_group = self.inodes_in_group(group)?;
            let bitmap = self
                .inode_bitmap_updates
                .get_mut(bitmap_index)
                .ok_or(Error::InvalidSuperblock)?;
            let mut selected = None;
            for bit in free_bitmap_bits(&bitmap.bytes, 0..inodes_in_group)? {
                let position = InodeBitmapPosition::new(group, bit);
                let inode_id = position.inode_id(&self.volume.superblock)?;
                if inode_id.as_u32() >= self.volume.superblock.first_inode().as_u32()
                    && self.inode_updates.find(inode_id).is_none()
                {
                    selected = Some((inode_id, position));
                    break;
                }
            }
            if let Some((inode_id, position)) = selected {
                set_inode_bitmap_bit(&mut bitmap.bytes, position, BitmapBitState::Used)?;
                self.record_group_free_inodes_delta(group, -1)?;
                let (record, contents) = self
                    .empty_allocated_inode_record(inode_id, position, &descriptor)?
                    .with_next_generation(&mut self.volume.device)?;
                // A fast commit leaves i_block to range replay and omits the
                // inline xattr area. Only a full image clears both on reuse.
                if matches!(contents, FreeInodeContents::Residual) {
                    self.bindings = None;
                }
                return Ok(record);
            }
        }
        Err(Error::NoFreeInode)
    }

    /// Marks a used inode free and increments the counters only if its bit was set.
    /// # Errors
    ///
    /// Rejects the root inode. Mapping the inode, reading the descriptor, staging the bitmap
    /// or updating the group and superblock counts can also fail.
    pub(super) fn free_inode(&mut self, inode_id: InodeId) -> Result<()> {
        if inode_id == InodeId::ROOT {
            return Err(Error::CannotRemoveRoot);
        }
        let position = InodeBitmapPosition::from_inode(&self.volume.superblock, inode_id)?;
        let group = position.group();
        let descriptor = BlockGroupDescriptor::read_from(
            &mut self.volume.device,
            &self.volume.superblock,
            group,
        )?;
        let bitmap_index = self.ensure_inode_bitmap_update(group, &descriptor)?;
        let bitmap = self
            .inode_bitmap_updates
            .get_mut(bitmap_index)
            .ok_or(Error::InvalidSuperblock)?;
        if inode_bitmap_bit_state(bitmap.bytes.as_slice(), position)? == BitmapBitState::Used {
            set_inode_bitmap_bit(bitmap.bytes.as_mut_slice(), position, BitmapBitState::Free)?;
            self.record_group_free_inodes_delta(group, 1)?;
        }
        Ok(())
    }

    /// Uses the same verified descriptor that selected the claimed inode bitmap.
    /// # Errors
    ///
    /// Rejects mismatched slot or group coordinates, offset overflow and allocation failure.
    pub(super) fn empty_allocated_inode_record(
        &self,
        inode_id: InodeId,
        position: InodeBitmapPosition,
        descriptor: &BlockGroupDescriptor,
    ) -> Result<AllocatedInodeRecord> {
        let superblock = &self.volume.superblock;
        if InodeBitmapPosition::from_inode(superblock, inode_id)? != position {
            return Err(Error::InvalidInode);
        }
        let table = descriptor.inode_table_for_group(superblock, position.group())?;
        Ok(RawInodeRecord {
            id: inode_id,
            offset: position.offset_in_table(superblock, table)?,
            bytes: memory::repeated_vec(0_u8, usize::from(superblock.inode_size().as_u16()))?,
            encoding: superblock.inode_data_encoding(),
        }
        .into_allocated())
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the harness while fallible fixture setup propagates"
)]
mod tests {
    use super::*;
    use crate::disk::storage::{OperationDevice, StorageTranscript};
    use crate::{CompletedStorageTransfer, StorageCompletion, StorageRequest, StorageTarget};

    /// Compares a sort-only recovery list with lists that need overlapping or touching
    /// ranges merged.
    ///
    /// # Errors
    /// Propagates allocation and canonicalization failures and rejects the wrong exclusion
    /// source variant.
    ///
    /// # Panics
    /// Fails if the ranges, cluster membership or reuse of the original storage differ.
    #[test]
    fn recovery_exclusions_preserve_disjoint_gaps_and_merge_touching_ranges() -> Result<()> {
        type Ranges = &'static [(u64, u64)];
        let cases: [(Ranges, Ranges); 6] = [
            (&[], &[]),
            (&[(4, 7)], &[(4, 7)]),
            (
                &[(19, 21), (4, 6), (13, 16), (8, 9), (23, 24)],
                &[(4, 6), (8, 9), (13, 16), (19, 21), (23, 24)],
            ),
            (&[(6, 8), (4, 6), (20, 21)], &[(4, 8), (20, 21)]),
            (&[(7, 12), (4, 8), (20, 21)], &[(4, 12), (20, 21)]),
            (&[(4, 10), (4, 6), (20, 21)], &[(4, 10), (20, 21)]),
        ];
        for (source, expected) in cases {
            let mut ranges = Vec::new();
            for &(first, end) in source {
                ranges.try_push(ProtectedClusters {
                    first: ClusterAddress::new(first),
                    end: ClusterAddress::new(end),
                })?;
            }
            let source_capacity = ranges.capacity();
            let source_storage = ranges.as_ptr();
            let exclusion = AllocationExclusionSource::coalesce_recovery_ranges(ranges)?;
            let AllocationExclusionSource::Recovery(canonical) = &exclusion else {
                return Err(Error::ClusterReferenceConflict);
            };
            assert!(
                canonical
                    .iter()
                    .map(|range| (range.first.get(), range.end.get()))
                    .eq(expected.iter().copied())
            );
            if source.len() == expected.len() {
                assert_eq!(canonical.capacity(), source_capacity);
                assert_eq!(canonical.as_ptr(), source_storage);
            } else {
                assert_ne!(canonical.as_ptr(), source_storage);
            }
            for cluster in 0..=25 {
                assert_eq!(
                    exclusion.next_range(ClusterAddress::new(cluster)),
                    expected
                        .iter()
                        .find(|&&(_, end)| cluster < end)
                        .map(|&(first, end)| ClusterAddress::new(first)..ClusterAddress::new(end))
                );
            }
        }
        Ok(())
    }

    /// # Errors
    /// Propagates fixture geometry and checked operand construction or admission failures.
    /// # Panics
    /// Fails if the lone physical operand loses its inline representation or exact cluster bounds.
    #[test]
    fn single_recovery_add_protects_only_the_intersecting_clusters() -> Result<()> {
        use crate::disk_format::journal::fast_commit::LogicalRange;
        let ordinary = two_group_epoch(0, &[])?.superblock;
        let bigalloc = super::super::allocation_range_tests::bigalloc_geometry()?;
        let inode = InodeId::try_from(12)?;
        for (superblock, physical, length, first, end) in [
            (ordinary, 5, 3, 4, 7),
            // The ADD ends at the filesystem boundary in a short final BIGALLOC cluster.
            (bigalloc, 4090, 5, 1022, 1024),
        ] {
            let exclusion = AllocationExclusionSource::recovery_records(
                superblock,
                &[
                    ParsedDelta::RemoveRange {
                        inode,
                        range: LogicalRange::new(120, 2)?,
                    },
                    ParsedDelta::AddRange {
                        inode,
                        extent: Extent::initialized(
                            LogicalBlock::from_u32(0),
                            ExtentLength::new(length)?,
                            BlockAddress::new(physical),
                        ),
                    },
                    ParsedDelta::RemoveRange {
                        inode,
                        range: LogicalRange::new(32, 1)?,
                    },
                ],
            )?;
            let AllocationExclusionSource::RecoverySingle(range) = &exclusion else {
                return Err(Error::InvalidExtentTree);
            };
            assert_eq!(range.first, ClusterAddress::new(first));
            assert_eq!(range.end, ClusterAddress::new(end));
            for cluster in (first - 1)..end {
                assert_eq!(
                    exclusion.next_range(ClusterAddress::new(cluster)),
                    Some(range.first..range.end)
                );
            }
            assert_eq!(exclusion.next_range(ClusterAddress::new(end)), None);
        }
        Ok(())
    }

    /// Observe descriptor lookups even when the transcript already has the full block.
    #[derive(Debug, Default)]
    struct DescriptorReads(core::cell::Cell<usize>);

    impl crate::disk::storage::StorageReadOverlay for DescriptorReads {
        fn read(&self, _: StorageTarget, offset: ByteOffset, _: &mut [u8]) -> Result<bool> {
            if offset.get() == 2048 {
                self.0.set(self.0.get().saturating_add(1));
            }
            Ok(false)
        }

        fn apply(&self, _: StorageTarget, _: ByteOffset, _: &mut [u8]) -> Result<()> {
            Ok(())
        }
    }

    /// Checks that one contiguous search can reuse flex-group layouts, but the next search
    /// starts a fresh scan.
    ///
    /// # Errors
    /// Propagates epoch setup, geometry, descriptor encoding, replay and search failures.
    ///
    /// # Panics
    /// Fails if a search selects reserved metadata or repeats the layout walk.
    #[test]
    fn contiguous_search_reuses_flex_layouts_only_within_one_scan() -> Result<()> {
        let mut primary = [0_u8; 1024];
        for (offset, value) in [
            (0, 384),
            (4, 24577),
            (12, 16312),
            (20, 1),
            (32, 8192),
            (36, 8192),
            (40, 128),
            (76, 1),
            (84, 11),
            (92, 4),
            (96, 0x242),
            (100, 0x10),
            (224, 8),
            (372, 2),
        ] {
            put_le_u32(&mut primary, DiskOffset::new(offset), value)?;
        }
        for (offset, value) in [(56, 0xef53), (58, 1), (88, 256)] {
            put_le_u16(&mut primary, DiskOffset::new(offset), value)?;
        }
        let superblock = Superblock::parse_read_write(&primary)?;
        let epoch = CommittedEpoch::initial(
            superblock,
            FscryptKeySet::empty(),
            Some(
                ext4_shared::Shared::try_new(ClusterReferenceIndex::empty_fixture())
                    .map_err(memory::shared_failure)?,
            ),
            crate::MountAccess::ReadWrite,
            super::super::super::session::MountIdentity::new()?,
            None,
        );
        let mut transcript = StorageTranscript::new(
            StorageTarget::Filesystem,
            DeviceLength::from_bytes(24577 * 1024),
        );
        let reads = DescriptorReads::default();
        let scan = |transcript: &mut StorageTranscript, count| {
            reads.0.set(0);
            let device = OperationDevice::with_overlay(transcript, &reads, None);
            let mut mutation = MetadataMutation::begin(
                EpochReadView::committed(device, &epoch),
                AllocationExclusionSource::Discard(
                    super::super::super::trim::AllocationExclusions::unreserved(),
                ),
            );
            let result = mutation.find_free_cluster_run(crate::ClusterCount::new(count)?);
            assert!(mutation.block_bitmap_updates.is_empty());
            assert!(mutation.cluster_deltas.is_empty());
            result
        };
        // A single descriptor block and the full initialized first group are the only I/O.
        for expected in [2048, 3072] {
            assert_eq!(scan(&mut transcript, 8140), Err(Error::OperationSuspended));
            let mut request = transcript.take_pending_request()?;
            let StorageRequest::Read { offset, buffer, .. } = &mut request else {
                return Err(Error::DeviceIo);
            };
            assert_eq!(offset.get(), expected);
            assert_eq!(buffer.len(), 1024);
            if expected == 2048 {
                // Both uninitialized groups' bitmaps and tables reside in group one.
                for ((group, bitmap, inodes, table, free, flags), entry) in [
                    (0, 3, 4, 5, 0, 0),
                    (1, 8195, 8196, 8197, 8122, 3),
                    (2, 8229, 8230, 8231, 8190, 3),
                ]
                .into_iter()
                .zip(buffer.as_chunks_mut::<32>().0)
                {
                    put_le_u32(entry, DiskOffset::new(0), bitmap)?;
                    put_le_u32(entry, DiskOffset::new(4), inodes)?;
                    put_le_u32(entry, DiskOffset::new(8), table)?;
                    put_le_u16(entry, DiskOffset::new(12), free)?;
                    put_le_u16(entry, DiskOffset::new(18), flags)?;
                    crate::disk_format::group::write_block_group_descriptor_checksum(
                        &superblock,
                        BlockGroupId::from_u32(group),
                        entry,
                    )?;
                }
            } else {
                buffer.fill(0xff);
            }
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                1024,
            ))?;
        }
        // Every visited group still gets its own descriptor, plus one three-group layout walk.
        assert_eq!(scan(&mut transcript, 8140)?, ClusterAddress::new(16386));
        assert_eq!(reads.0.get(), 6);
        assert_eq!(scan(&mut transcript, 8122)?, ClusterAddress::new(8262));
        assert_eq!(reads.0.get(), 5);
        Ok(())
    }

    /// Builds a writable two-group epoch with `free_inodes` advertised in the superblock.
    /// `owned` lists committed `start..end` cluster intervals with their reference counts.
    ///
    /// # Errors
    /// Returns geometry encoding or admission errors, or failure to create the index or mount ID.
    fn two_group_epoch(free_inodes: u32, owned: &[(u64, u64, i32)]) -> Result<CommittedEpoch> {
        let mut clusters = ClusterReferenceIndex::empty_fixture();
        for (start, end, count) in owned.iter().copied() {
            let mut added = ClusterReferenceDeltas::new();
            added.record(
                &clusters,
                ClusterAddress::new(start),
                ClusterAddress::new(end),
                count,
            )?;
            clusters = clusters.with_deltas(&added)?;
        }
        let mut primary = [0_u8; 1024];
        for (offset, value) in [
            (0, 256),
            (4, 16385),
            (12, 8155),
            (16, free_inodes),
            (20, 1),
            (32, 8192),
            (36, 8192),
            (40, 128),
            (76, 1),
            (84, 11),
            (92, 4),
            (96, 0x42),
            (224, 8),
        ] {
            put_le_u32(&mut primary, DiskOffset::new(offset), value)?;
        }
        for (offset, value) in [(56, 0xef53), (58, 1), (88, 256)] {
            put_le_u16(&mut primary, DiskOffset::new(offset), value)?;
        }
        let superblock = Superblock::parse_read_write(&primary)?;
        Ok(CommittedEpoch::initial(
            superblock,
            FscryptKeySet::empty(),
            Some(ext4_shared::Shared::try_new(clusters).map_err(memory::shared_failure)?),
            crate::MountAccess::ReadWrite,
            super::super::super::session::MountIdentity::new()?,
            None,
        ))
    }

    /// Drives `run` over the two-group volume, answering descriptor and bitmap reads.
    /// Bitmaps are fully used except for the listed free clusters. Returns the pass result
    /// and the offsets of the lower reads.
    ///
    /// # Errors
    /// Propagates fixture encoding and transcript failures; the outcome of `run` is returned
    /// separately.
    fn drive_two_groups(
        epoch: &CommittedEpoch,
        free: &[u64],
        mut run: impl FnMut(&mut MetadataMutation<'_, '_>) -> Result<()>,
    ) -> Result<(Result<()>, Vec<u64>)> {
        let mut transcript = StorageTranscript::new(
            StorageTarget::Filesystem,
            DeviceLength::from_bytes(16385 * 1024),
        );
        let mut reads = Vec::new();
        loop {
            let view = EpochReadView::committed(OperationDevice::new(&mut transcript), epoch);
            let mut mutation = MetadataMutation::begin(
                view,
                AllocationExclusionSource::Discard(
                    super::super::super::trim::AllocationExclusions::unreserved(),
                ),
            );
            let result = run(&mut mutation);
            drop(mutation);
            if result != Err(Error::OperationSuspended) {
                return Ok((result, reads));
            }
            let mut request = transcript.take_pending_request()?;
            let StorageRequest::Read { offset, buffer, .. } = &mut request else {
                return Err(Error::DeviceIo);
            };
            reads.try_push(offset.get())?;
            let group = match offset.get() {
                2048 => {
                    for (at, block) in [(0, 3), (4, 4), (8, 5), (32, 8195), (36, 8196), (40, 8197)]
                    {
                        put_le_u32(buffer, DiskOffset::new(at), block)?;
                    }
                    None
                }
                3072 => Some(0),
                GROUP_ONE_BITMAP => Some(1),
                _ => return Err(Error::DeviceIo),
            };
            if let Some(group) = group {
                buffer.fill(0xff);
                for cluster in free.iter().copied() {
                    let position = ClusterBitmapPosition::from_cluster(
                        &epoch.superblock,
                        ClusterAddress::new(cluster),
                    )?;
                    if position.group().as_u32() == group {
                        set_cluster_bitmap_bit(buffer, position, BitmapBitState::Free)?;
                    }
                }
            }
            let count = request.byte_count();
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                count,
            ))?;
        }
    }

    /// Byte offset of the second group's block bitmap in the two-group volume.
    const GROUP_ONE_BITMAP: u64 = 8195 * 1024;

    /// # Errors
    /// Propagates fixture, bitmap replay and reference staging failures.
    /// # Panics
    /// Fails if the first fitting physical interval changes with word or group
    /// alignment, or a short preceding hole hides a staged owner.
    #[test]
    fn fragmented_search_matches_first_fit_across_words_and_groups() -> Result<()> {
        let epoch = two_group_epoch(0, &[])?;
        let holes = [
            3_u64..4,
            8..10,
            13..16,
            27..32,
            60..68,
            173..185,
            255..288,
            510..574,
            8184..8249,
            8529..8677,
            8801..9150,
            9151..9512,
        ];
        let mut free = Vec::new();
        for cluster in holes.iter().cloned().flatten() {
            free.try_push(cluster)?;
        }
        let (result, _) = drive_two_groups(&epoch, &free, |mutation| {
            for length in 1..=362 {
                let expected = holes
                    .iter()
                    .find(|hole| hole.end.saturating_sub(hole.start) >= length)
                    .map(|hole| ClusterAddress::new(hole.start))
                    .ok_or(Error::NoSpace);
                let found = mutation.find_free_cluster_run(crate::ClusterCount::new(length)?);
                if found == Err(Error::OperationSuspended) {
                    return Err(Error::OperationSuspended);
                }
                assert_eq!(found, expected, "requested {length} clusters");
            }
            mutation.record_cluster_reference_delta(ClusterAddress::new(8), 1)?;
            assert_eq!(
                mutation.find_free_cluster_run(crate::ClusterCount::new(3)?),
                Err(Error::ClusterReferenceConflict)
            );
            Ok(())
        })?;
        result
    }

    /// # Errors
    /// Propagates geometry, ownership staging and bitmap I/O failures.
    /// # Panics
    /// Fails if first fit crosses a protected or committed interval, or a conflicting
    /// staged reference is ignored or reported before the search reaches it.
    #[test]
    fn contiguous_candidates_stop_at_ownership_and_exclusion_boundaries() -> Result<()> {
        let epoch = two_group_epoch(0, &[(81, 94, 1)])?;
        let mut free = Vec::new();
        for cluster in 51..211 {
            free.try_push(cluster)?;
        }
        let (result, _) = drive_two_groups(&epoch, &free, |mutation| {
            let cluster = ClusterAddress::new;
            mutation.allocation = AllocationExclusionSource::RecoverySingle(ProtectedClusters {
                first: cluster(65),
                end: cluster(78),
            });
            mutation.record_cluster_reference_delta(cluster(129), 1)?;
            for (length, expected) in [(14, 51), (15, 94), (35, 94)] {
                assert_eq!(
                    mutation.find_free_cluster_run(crate::ClusterCount::new(length)?)?,
                    cluster(expected)
                );
            }
            assert_eq!(
                mutation.find_free_cluster_run(crate::ClusterCount::new(36)?),
                Err(Error::ClusterReferenceConflict)
            );
            mutation.record_cluster_reference_delta(cluster(129), -1)?;
            assert_eq!(
                mutation.find_free_cluster_run(crate::ClusterCount::new(117)?)?,
                cluster(94)
            );
            assert_eq!(
                mutation.allocate_cluster_at(cluster(77)),
                Err(Error::NoSpace)
            );
            assert_eq!(
                mutation.allocate_cluster_at(cluster(82)),
                Err(Error::NoSpace)
            );
            Ok(())
        })?;
        result
    }

    /// # Errors
    /// Propagates BIGALLOC fixture setup and allocation scan errors.
    /// # Panics
    /// Fails if a clear bit for the short last cluster satisfies a whole-cluster request.
    #[test]
    fn contiguous_search_excludes_the_partial_bigalloc_tail() -> Result<()> {
        let geometry = super::super::allocation_range_tests::bigalloc_geometry()?;
        let epoch = CommittedEpoch::initial(
            geometry,
            FscryptKeySet::empty(),
            Some(
                ext4_shared::Shared::try_new(ClusterReferenceIndex::empty_fixture())
                    .map_err(memory::shared_failure)?,
            ),
            crate::MountAccess::ReadWrite,
            super::super::super::session::MountIdentity::new()?,
            None,
        );
        let (result, _) = drive_two_groups(&epoch, &[1022, 1023], |mutation| {
            let first = mutation.find_free_cluster_run(crate::ClusterCount::new(1)?)?;
            assert_eq!(first, ClusterAddress::new(1022));
            assert_eq!(
                mutation.find_free_cluster_run(crate::ClusterCount::new(2)?),
                Err(Error::NoSpace)
            );
            assert_eq!(
                mutation.allocate_cluster_at(ClusterAddress::new(1023)),
                Err(Error::NoSpace)
            );
            Ok(())
        })?;
        result
    }

    /// Releases an extent suffix across a group boundary while other owners keep a middle
    /// interval, then releases those owners and compares each bitmap bit.
    ///
    /// # Errors
    /// Propagates fixture, storage replay and release failures.
    ///
    /// # Panics
    /// Fails if a retained cluster is freed, a released one stays used or a counter differs.
    #[test]
    fn extent_release_frees_each_unshared_cluster_across_groups() -> Result<()> {
        // Block N belongs to cluster N - 1 in this volume.
        let epoch = two_group_epoch(0, &[(8000, 8400, 1), (8100, 8110, 1)])?;
        let release = |mutation: &mut MetadataMutation<'_, '_>, first, len, keep| {
            mutation.free_extent(
                Extent::initialized(
                    LogicalBlock::try_from(0_u64)?,
                    ExtentLength::new(len)?,
                    BlockAddress::new(first),
                ),
                keep,
            )
        };
        let (result, reads) = drive_two_groups(&epoch, &[], |mutation| {
            release(mutation, 8051, 300, 10)?;
            for (shared_released, freed) in [(false, 280), (true, 290)] {
                if shared_released {
                    release(mutation, 8101, 10, 0)?;
                }
                assert_eq!(mutation.primary.clusters.as_i64(), freed);
                for cluster in 0..16384_u64 {
                    let position = ClusterBitmapPosition::from_cluster(
                        &epoch.superblock,
                        ClusterAddress::new(cluster),
                    )?;
                    let bitmap = mutation
                        .block_bitmap_updates
                        .iter()
                        .find(|image| image.block.get() == if cluster < 8192 { 3 } else { 8195 })
                        .ok_or(Error::InvalidSuperblock)?;
                    let released = (8060..8350).contains(&cluster)
                        && (shared_released || !(8100..8110).contains(&cluster));
                    let expected = if released {
                        BitmapBitState::Free
                    } else {
                        BitmapBitState::Used
                    };
                    assert_eq!(cluster_bitmap_bit_state(&bitmap.bytes, position)?, expected);
                }
            }
            assert_eq!(mutation.cluster_deltas.touched_clusters()?, 290);
            // The last reference is gone, so releasing any part again must not underflow.
            assert_eq!(
                release(mutation, 8101, 1, 0),
                Err(Error::ClusterReferenceConflict)
            );
            Ok(())
        })?;
        result?;
        assert_eq!(reads, [2048, 3072, GROUP_ONE_BITMAP]);
        Ok(())
    }

    /// A committed owner whose bitmap bit is already free contradicts the mounted ownership.
    ///
    /// # Errors
    /// Propagates fixture and storage replay failures.
    ///
    /// # Panics
    /// Fails if the inconsistent interval is accepted.
    #[test]
    fn extent_release_rejects_a_cluster_already_free_in_the_bitmap() -> Result<()> {
        let epoch = two_group_epoch(0, &[(8180, 8210, 1)])?;
        let (result, _) = drive_two_groups(&epoch, &[8200], |mutation| {
            mutation.free_extent(
                Extent::initialized(
                    LogicalBlock::try_from(0_u64)?,
                    ExtentLength::new(30)?,
                    BlockAddress::new(8181),
                ),
                0,
            )
        })?;
        assert_eq!(result, Err(Error::ClusterReferenceConflict));
        Ok(())
    }

    /// Fully owned groups need no reads; bitmap-only occupancy still excludes a cluster.
    ///
    /// # Errors
    /// Propagates fixture, storage replay and allocation failures.
    ///
    /// # Panics
    /// Fails if a filled group is read or a used, owned or disconnected cluster is selected.
    #[test]
    fn allocation_reads_only_groups_with_an_unowned_cluster() -> Result<()> {
        // Clusters 8300..8310 have no owner, but their bitmap bits are used.
        let filled = two_group_epoch(0, &[(0, 8300, 1)])?;
        let (result, reads) = drive_two_groups(&filled, &[8310, 8311, 8313, 8314], |mutation| {
            let pair = mutation.find_free_cluster_run(crate::ClusterCount::new(2)?)?;
            assert_eq!(pair, ClusterAddress::new(8310));
            for cluster in [8310, 8311, 8313, 8314] {
                assert_eq!(mutation.allocate_cluster()?.get(), cluster + 1);
            }
            assert!(mutation.unchanged_block_dependencies.is_empty());
            assert_eq!(mutation.allocate_cluster(), Err(Error::NoSpace));
            Ok(())
        })?;
        result?;
        assert_eq!(reads, [2048, GROUP_ONE_BITMAP]);

        // An owned gap separates cluster 8188 from the pair joined across the group boundary.
        let bridged = two_group_epoch(0, &[(0, 8188, 1), (8189, 8191, 2)])?;
        let (result, reads) = drive_two_groups(&bridged, &[8188, 8191, 8192], |mutation| {
            let pair = mutation.find_free_cluster_run(crate::ClusterCount::new(2)?)?;
            assert_eq!(pair, ClusterAddress::new(8191));
            for cluster in [8188, 8191, 8192] {
                assert_eq!(mutation.allocate_cluster()?.get(), cluster + 1);
            }
            Ok(())
        })?;
        result?;
        assert_eq!(reads, [2048, 3072, GROUP_ONE_BITMAP]);

        let full = two_group_epoch(0, &[(0, 16384, 1)])?;
        let (result, reads) =
            drive_two_groups(&full, &[], |mutation| mutation.allocate_cluster().map(drop))?;
        assert_eq!(result, Err(Error::NoSpace));
        assert!(reads.is_empty());
        Ok(())
    }

    /// Resident ownership alone decides where a run starts, so only its group is read.
    ///
    /// # Errors
    /// Propagates fixture, storage replay and allocation failures.
    ///
    /// # Panics
    /// Fails if a placement leaves its stream, picks a narrower interval than needed or reads
    /// the bitmap of a group it did not select.
    #[test]
    fn placement_continues_a_stream_then_selects_a_sufficient_interval() -> Result<()> {
        let count = crate::ClusterCount::new;
        let cluster = ClusterAddress::new;
        let epoch = two_group_epoch(0, &[(0, 100, 1), (102, 110, 1), (115, 8300, 1)])?;
        let free = [
            100, 101, 110, 111, 112, 113, 114, 8300, 8301, 8302, 8303, 8304,
        ];
        let (result, reads) = drive_two_groups(&epoch, &free, |mutation| {
            assert_eq!(mutation.place_cluster(None, count(1)?)?, None);
            for (successor, wanted, expected) in [
                (None, 4, 110),
                (Some(111), 3, 111),
                // The clusters staged above leave exactly three in this interval.
                (Some(102), 3, 112),
                // An insufficient interval ahead does not hide a sufficient one behind.
                (None, 2, 100),
            ] {
                assert_eq!(
                    mutation.place_cluster(successor.map(cluster), count(wanted)?)?,
                    Some(BlockAddress::new(expected + 1))
                );
            }
            Ok(())
        })?;
        result?;
        assert_eq!(reads, [2048, 3072]);

        let (result, reads) = drive_two_groups(&epoch, &free, |mutation| {
            let block = mutation.place_cluster(Some(cluster(115)), count(5)?)?;
            assert_eq!(block, Some(BlockAddress::new(8301)));
            Ok(())
        })?;
        result?;
        assert_eq!(reads, [2048, GROUP_ONE_BITMAP]);

        let crowded = two_group_epoch(0, &[(0, 100, 1), (102, 110, 1), (115, 16384, 1)])?;
        let (result, _) = drive_two_groups(&crowded, &free, |mutation| {
            // Each complete search lowers the accepted width until single clusters remain.
            for (wanted, expected, widest) in [
                (8, Some(111), Some(5)),
                (7, Some(112), Some(4)),
                (3, Some(113), Some(4)),
                (2, Some(101), Some(4)),
                (2, Some(114), Some(4)),
                (2, Some(102), Some(1)),
                (2, None, Some(1)),
            ] {
                let block = mutation.place_cluster(None, count(wanted)?)?;
                assert_eq!(block, expected.map(BlockAddress::new));
                assert_eq!(mutation.widest_placement, widest.map(count).transpose()?);
            }
            Ok(())
        })?;
        result
    }

    /// A used bitmap bit without a known owner still rejects the chosen placement.
    ///
    /// # Errors
    /// Propagates fixture, storage replay and allocation failures.
    ///
    /// # Panics
    /// Fails if the used cluster is claimed or its unchanged bitmap would be journaled.
    #[test]
    fn placement_leaves_no_image_when_the_bitmap_rejects_its_start() -> Result<()> {
        let epoch = two_group_epoch(0, &[(0, 100, 1)])?;
        let (result, _) = drive_two_groups(&epoch, &[140], |mutation| {
            let count = crate::ClusterCount::new(4)?;
            assert_eq!(mutation.place_cluster(None, count)?, None);
            assert!(mutation.block_bitmap_updates.is_empty());
            assert!(mutation.cluster_deltas.is_empty());
            assert_eq!(
                mutation.unchanged_block_dependencies,
                [BlockAddress::new(3)]
            );
            assert_eq!(mutation.allocate_cluster()?.get(), 141);
            Ok(())
        })?;
        result
    }

    /// Reservations held outside this transaction split an ownerless interval.
    ///
    /// # Errors
    /// Propagates count construction and interval arithmetic failures.
    ///
    /// # Panics
    /// Fails if a selected interval overlaps the reservation.
    #[test]
    fn placement_intervals_exclude_independent_reservations() -> Result<()> {
        let cluster = ClusterAddress::new;
        let availability = ClusterAvailability {
            committed: &ClusterReferenceIndex::empty_fixture(),
            staged: &ClusterReferenceDeltas::new(),
            exclusions: &AllocationExclusionSource::RecoverySingle(ProtectedClusters {
                first: cluster(10),
                end: cluster(20),
            }),
        };
        for (count, expected) in [(4, 0..10), (10, 0..10), (11, 20..40), (90, 20..40)] {
            assert_eq!(
                availability.placement_interval(
                    cluster(0),
                    cluster(40),
                    crate::ClusterCount::new(count)?
                )?,
                Some(cluster(expected.start)..cluster(expected.end))
            );
        }
        Ok(())
    }

    /// Allocates consecutive inodes from one group and verifies their generation reads.
    ///
    /// # Errors
    /// Propagates fixture, allocation, inode initialization and storage replay failures.
    ///
    /// # Panics
    /// Fails if the descriptor reads, generations or staged claims differ from the plan.
    #[test]
    fn consecutive_inode_allocations_use_the_selected_groups_table() -> Result<()> {
        const BITMAP: u64 = 8196 * 1024;
        const TABLE: u64 = 8197 * 1024;
        let epoch = two_group_epoch(128, &[])?;
        let reads = DescriptorReads::default();
        let mut transcript = StorageTranscript::new(
            StorageTarget::Filesystem,
            DeviceLength::from_bytes(16385 * 1024),
        );
        let allocate = |transcript: &mut StorageTranscript| -> Result<()> {
            reads.0.set(0);
            let device = OperationDevice::with_overlay(transcript, &reads, None);
            let mut mutation = MetadataMutation::begin(
                EpochReadView::committed(device, &epoch),
                AllocationExclusionSource::Discard(
                    super::super::super::trim::AllocationExclusions::unreserved(),
                ),
            );
            for (id, offset, generation) in [(129, TABLE, 42), (130, TABLE + 256, 82)] {
                let record = mutation.allocate_inode()?.initialize_file(
                    NewFileMetadata::new(
                        Ext4Owner::new(
                            crate::Ext4Uid::from_u32(1000),
                            crate::Ext4Gid::from_u32(1000),
                        ),
                        Ext4Permissions::new(0o644)?,
                    ),
                    InodeFlags::from_u32(0),
                    Ext4Timestamp::from_seconds(0),
                    epoch.superblock.block_size(),
                    epoch.superblock.inode_timestamp_encoding(),
                )?;
                assert_eq!(record.id().as_u32(), id);
                assert_eq!(record.raw().offset().get(), offset);
                assert_eq!(record.parse()?.generation().as_u32(), generation);
            }
            let [bitmap] = mutation.inode_bitmap_updates.as_slice() else {
                return Err(Error::InvalidSuperblock);
            };
            assert_eq!(bitmap.block.get(), 8196);
            assert_eq!(bitmap.bytes.first(), Some(&3));
            assert_eq!(mutation.primary.inodes, -2);
            Ok(())
        };
        for (expected, size) in [
            (2048, 1024),
            (BITMAP, 1024),
            (TABLE, 256),
            (TABLE + 256, 256),
        ] {
            assert_eq!(allocate(&mut transcript), Err(Error::OperationSuspended));
            let mut request = transcript.take_pending_request()?;
            let StorageRequest::Read { offset, buffer, .. } = &mut request else {
                return Err(Error::DeviceIo);
            };
            assert_eq!(offset.get(), expected);
            assert_eq!(buffer.len(), size);
            match expected {
                2048 => {
                    for (at, block) in [(0, 3), (4, 4), (8, 5), (32, 8195), (36, 8196), (40, 8197)]
                    {
                        put_le_u32(buffer, DiskOffset::new(at), block)?;
                    }
                    put_le_u16(buffer, DiskOffset::new(44), 8155)?;
                    put_le_u16(buffer, DiskOffset::new(46), 128)?;
                }
                BITMAP => buffer.fill(0),
                TABLE => put_le_u32(buffer, DiskOffset::new(100), 41)?,
                _ => put_le_u32(buffer, DiskOffset::new(100), 81)?,
            }
            let count = request.byte_count();
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                count,
            ))?;
        }
        allocate(&mut transcript)?;
        // Each claim visits both groups; neither rereads the selected descriptor.
        assert_eq!(reads.0.get(), 4);
        Ok(())
    }

    /// Scans past a full group, then checks how staged cluster claims affect the next scan.
    ///
    /// # Errors
    /// Propagates fixture, storage replay and allocation failures.
    ///
    /// # Panics
    /// Fails if the skipped bitmap is staged, a claimed cluster is offered again or the
    /// recorded dependencies differ.
    #[test]
    fn allocation_past_full_initialized_group_keeps_only_a_dependency() -> Result<()> {
        const NEXT_BITMAP_OFFSET: u64 = 8195 * 1024;
        let epoch = two_group_epoch(0, &[])?;
        let mut transcript = StorageTranscript::new(
            StorageTarget::Filesystem,
            DeviceLength::from_bytes(16385 * 1024),
        );
        let mut lower_reads = Vec::new();
        for _ in 0..4 {
            let result = {
                let view = EpochReadView::committed(OperationDevice::new(&mut transcript), &epoch);
                let mut mutation = MetadataMutation::begin(
                    view,
                    AllocationExclusionSource::Discard(
                        super::super::super::trim::AllocationExclusions::unreserved(),
                    ),
                );
                (|| -> Result<()> {
                    let width = crate::ClusterCount::new(3)?;
                    let first = mutation.find_free_cluster_run(width)?;
                    assert_eq!(epoch.superblock.first_block_of_cluster(first)?.get(), 8230);
                    assert!(mutation.block_bitmap_updates.is_empty());
                    assert_eq!(mutation.allocate_cluster()?.get(), 8230);
                    assert_eq!(mutation.allocate_cluster()?.get(), 8231);
                    let prior_bitmap = mutation.block_bitmap_updates.clone();
                    let next = mutation.find_free_cluster_run(width)?;
                    assert_eq!(epoch.superblock.first_block_of_cluster(next)?.get(), 8232);
                    assert_eq!(mutation.block_bitmap_updates, prior_bitmap);
                    assert_eq!(mutation.primary.clusters.as_i64(), -2);
                    assert_eq!(mutation.cluster_deltas.touched_clusters()?, 2);
                    assert_eq!(mutation.file_writes.len(), 2);
                    assert_eq!(mutation.allocate_cluster_at(next)?.get(), 8232);
                    let next = mutation.find_free_cluster_run(width)?;
                    assert_eq!(epoch.superblock.first_block_of_cluster(next)?.get(), 8233);
                    let gap = epoch.superblock.cluster_of_block(BlockAddress::new(8234))?;
                    mutation.allocate_cluster_at(gap)?;
                    let after_gap = mutation.find_free_cluster_run(width)?;
                    assert_eq!(
                        epoch.superblock.first_block_of_cluster(after_gap)?.get(),
                        8235
                    );
                    assert_eq!(mutation.allocate_cluster()?.get(), 8233);
                    assert_eq!(mutation.allocate_cluster()?.get(), 8235);
                    mutation.release_cluster_reference(BlockAddress::new(8231))?;
                    assert_eq!(mutation.allocate_cluster()?.get(), 8231);
                    assert_eq!(mutation.allocate_cluster()?.get(), 8236);
                    assert_eq!(mutation.block_bitmap_updates.len(), 1);
                    let image = mutation
                        .block_bitmap_updates
                        .first()
                        .ok_or(Error::DeviceIo)?;
                    assert_eq!(image.block.get(), 8195);
                    assert_eq!(
                        mutation.unchanged_block_dependencies,
                        [BlockAddress::new(3)]
                    );
                    Ok(())
                })()
            };
            match result {
                Ok(()) => {
                    assert_eq!(
                        lower_reads,
                        [(2048, 1024), (3072, 1024), (NEXT_BITMAP_OFFSET, 1024)]
                    );
                    return Ok(());
                }
                Err(Error::OperationSuspended) => {}
                Err(error) => return Err(error),
            }
            let mut request = transcript.take_pending_request()?;
            let StorageRequest::Read { offset, buffer, .. } = &mut request else {
                return Err(Error::DeviceIo);
            };
            lower_reads.push((offset.get(), buffer.len()));
            match offset.get() {
                2048 => {
                    for (offset, value) in
                        [(0, 3), (4, 4), (8, 5), (32, 8195), (36, 8196), (40, 8197)]
                    {
                        put_le_u32(buffer, DiskOffset::new(offset), value)?;
                    }
                    put_le_u16(buffer, DiskOffset::new(44), 8155)?;
                }
                3072 => buffer.fill(0xff),
                NEXT_BITMAP_OFFSET => memory::copy_exact(
                    buffer.get_mut(..5).ok_or(Error::DeviceRange)?,
                    &[0xff, 0xff, 0xff, 0xff, 0x1f],
                )?,
                _ => return Err(Error::DeviceIo),
            }
            let count = request.byte_count();
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                count,
            ))?;
        }
        Err(Error::DeviceIo)
    }
}
