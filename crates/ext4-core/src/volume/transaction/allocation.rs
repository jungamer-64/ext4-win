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
use crate::disk_format::inode::{
    FileDataPersistence, Inode, InodeId, InodeKind, InodeMode, InodeStorage,
};
use crate::disk_format::superblock::{BlockGroupId, ClusterAddress, FreeClusterDelta, Superblock};
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
#[cfg(test)]
use crate::protection::fscrypt::FscryptKeySet;
#[cfg(test)]
use crate::volume::block_group::ClusterReferenceIndex;
use crate::volume::block_group::{
    BitmapBitState, ClusterBitmapPosition, ClusterReferenceDelta, InodeBitmapPosition,
    cluster_bitmap_bit_state, inode_bitmap_bit_state, materialize_uninitialized_block_bitmap,
    materialize_uninitialized_inode_bitmap, read_group_metadata_layouts, set_cluster_bitmap_bit,
    set_inode_bitmap_bit,
};
use crate::volume::inode_record::{AllocatedInodeRecord, RawInodeRecord};
#[cfg(test)]
use crate::volume::session::CommittedEpoch;
#[cfg(test)]
use crate::volume::view::EpochReadView;
use alloc::vec::Vec;

use super::*;
use crate::disk_format::journal::fast_commit::{DeltaProgram, ParsedDelta};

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
    /// Membership does not mutate a bitmap, reference count or reservation owner.
    fn contains(&self, cluster: ClusterAddress) -> bool {
        match self {
            Self::Discard(snapshot) => snapshot.contains(cluster),
            Self::RecoverySingle(range) => range.first <= cluster && cluster < range.end,
            Self::Recovery(ranges) => {
                let index = ranges.partition_point(|range| range.end <= cluster);
                ranges
                    .get(index)
                    .is_some_and(|range| range.first <= cluster)
            }
        }
    }
}

impl MetadataMutation<'_, '_> {
    /// Allocates an unmapped logical block in its extent stream's physical cluster.
    /// Existing mappings in the same logical cluster select both the physical cluster and the
    /// offset within it. The caller records the extent's initialized or unwritten state.
    /// # Errors
    /// Returns invalid geometry, reference-accounting, arithmetic, or cluster-allocation failures.
    pub(super) fn allocate_extent_block(
        &mut self,
        tree: &MutableExtentTree,
        logical_block: LogicalBlock,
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
        let first_block = self.allocate_cluster()?;
        let cluster = self.volume.superblock.cluster_of_block(first_block)?;
        self.physical_block_in_cluster(cluster, cluster_offset)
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
        match inode.storage() {
            InodeStorage::FastSymlink(_) | InodeStorage::InlineData(_) => Ok(()),
            InodeStorage::UnsupportedBlockMap => Err(Error::UnsupportedBlockMap),
            InodeStorage::Extents(_) => {
                let tree = match retirement_tree {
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
    /// Releases terminal inode ownership after all data and extent-node references are staged away.
    /// # Errors
    /// Returns an error for invalid xattr ownership, allocation bitmaps, or directory accounting.
    pub(super) fn reclaim_inode(&mut self, raw: &RawInodeRecord<Vec<u8>>) -> Result<()> {
        self.release_inline_attribute_values(raw)?;
        if let Some(block) = raw.xattr_block()? {
            if raw.flags()?.zero_on_deallocation() {
                self.protect_zero_retirement(block)?;
            }
            self.release_xattr_block_ref(block)?;
        }
        self.free_inode(raw.id())?;
        if InodeMode::from_disk(raw.mode()?)?.kind() == InodeKind::Directory {
            let group = InodeBitmapPosition::from_inode(&self.volume.superblock, raw.id())?.group();
            self.record_group_used_dirs_delta(group, -1)?;
        }
        Ok(())
    }

    /// Allocates the first free allocation cluster visible in group bitmaps.
    /// # Errors
    ///
    /// Returns an error when no full free cluster is available, bitmap state conflicts with staged
    /// references, or cluster/group accounting cannot be updated.
    pub(super) fn allocate_cluster(&mut self) -> Result<BlockAddress> {
        let groups = self.volume.superblock.block_group_count();
        for group in 0..groups.as_u32() {
            let group = BlockGroupId::from_u32(group);
            let descriptor = BlockGroupDescriptor::read_from(
                &mut self.volume.device,
                &self.volume.superblock,
                group,
            )?;
            let prior_bitmap_updates = self.block_bitmap_updates.len();
            let bitmap_index = self.ensure_block_bitmap_update(group, &descriptor)?;
            let clusters_in_group = self.volume.superblock.clusters_in_group(group)?;
            for bit in 0..clusters_in_group {
                let position = ClusterBitmapPosition::new(group, bit);
                let cluster = ClusterAddress::new(
                    u64::from(group.as_u32())
                        .checked_mul(u64::from(
                            self.volume.superblock.clusters_per_group().as_u32(),
                        ))
                        .and_then(|start| start.checked_add(u64::from(bit)))
                        .ok_or(Error::ArithmeticOverflow)?,
                );
                if let Some(block) = self.claim_cluster(cluster, position, bitmap_index)? {
                    return Ok(block);
                }
            }
            if bitmap_index == prior_bitmap_updates
                && descriptor.block_bitmap_initialization()
                    == AllocationBitmapInitialization::Initialized
            {
                // Keep the former journal-block dependency without journaling an unchanged image.
                let bitmap = descriptor.block_bitmap();
                if !self.unchanged_block_bitmap_dependencies.contains(&bitmap) {
                    self.unchanged_block_bitmap_dependencies.try_push(bitmap)?;
                }
                self.block_bitmap_updates.truncate(prior_bitmap_updates);
            }
        }
        Err(Error::NoSpace)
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
        let mut run = 0_u64;
        let mut first = ClusterAddress::new(0);
        // Only static descriptor locations are shared. A suspended scan drops this snapshot.
        let mut layouts = None;
        for group in 0..self.volume.superblock.block_group_count().as_u32() {
            let group = BlockGroupId::from_u32(group);
            let descriptor = BlockGroupDescriptor::read_from(
                &mut self.volume.device,
                &self.volume.superblock,
                group,
            )?;
            // Candidate exploration owns no bitmap update or allocation authority. Only the
            // subsequently claimed chunk contributes group writes to mutation admission.
            let owned_bitmap;
            let bitmap = if let Some(staged) = self
                .block_bitmap_updates
                .iter()
                .find(|image| image.block == descriptor.block_bitmap())
            {
                staged.bytes.as_slice()
            } else {
                owned_bitmap = match descriptor.block_bitmap_initialization() {
                    AllocationBitmapInitialization::Initialized => descriptor
                        .read_mutation_bitmap(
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
                        materialize_uninitialized_block_bitmap(
                            &self.volume.superblock,
                            group,
                            layouts.as_deref().ok_or(Error::InvalidSuperblock)?,
                        )?
                    }
                };
                owned_bitmap.as_slice()
            };
            for bit in 0..self.volume.superblock.clusters_in_group(group)? {
                let cluster = ClusterAddress::new(
                    u64::from(group.as_u32())
                        .checked_mul(u64::from(
                            self.volume.superblock.clusters_per_group().as_u32(),
                        ))
                        .and_then(|base| base.checked_add(u64::from(bit)))
                        .ok_or(Error::ArithmeticOverflow)?,
                );
                if self.cluster_available(
                    cluster,
                    ClusterBitmapPosition::new(group, bit),
                    bitmap,
                )? {
                    if run == 0 {
                        first = cluster;
                    }
                    run = run.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                    if run == count.as_u64() {
                        return Ok(first);
                    }
                } else {
                    run = 0;
                }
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
        if self.volume.superblock.blocks_in_cluster(cluster)?
            != self.volume.superblock.blocks_per_cluster().as_u32()
        {
            return Ok(false);
        }
        if cluster_bitmap_bit_state(bitmap, position)? == BitmapBitState::Used
            || self.allocation.contains(cluster)
            || self.volume.committed_clusters()?.count(cluster) != 0
        {
            return Ok(false);
        }
        if self.staged_cluster_reference_count(cluster)? != 0 {
            return Err(Error::ClusterReferenceConflict);
        }
        Ok(true)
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
        if superblock.available_cluster_count().as_u64() == 0 {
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

    /// Records one staged cluster-reference delta after checking underflow.
    /// # Errors
    ///
    /// Rejects missing committed ownership, count or delta overflow, and a negative result.
    /// Recording a new cluster can require allocation.
    pub(super) fn record_cluster_reference_delta(
        &mut self,
        cluster: ClusterAddress,
        delta: i32,
    ) -> Result<()> {
        let updated = self
            .staged_cluster_reference_count(cluster)?
            .checked_add(delta)
            .ok_or(Error::ArithmeticOverflow)?;
        if updated < 0 {
            return Err(Error::ClusterReferenceConflict);
        }
        if let Some(entry) = self
            .cluster_deltas
            .iter_mut()
            .find(|entry| entry.cluster == cluster)
        {
            entry.delta = entry
                .delta
                .checked_add(delta)
                .ok_or(Error::ArithmeticOverflow)?;
        } else {
            self.cluster_deltas
                .try_push(ClusterReferenceDelta { cluster, delta })?;
        }
        Ok(())
    }

    /// Returns mounted plus staged references for one cluster.
    /// # Errors
    ///
    /// Returns an error when mounted or staged reference counts cannot be represented as signed
    /// arithmetic.
    pub(super) fn staged_cluster_reference_count(&self, cluster: ClusterAddress) -> Result<i32> {
        let mut count = i32::try_from(self.volume.committed_clusters()?.count(cluster))
            .map_err(|_| Error::ArithmeticOverflow)?;
        for delta in self
            .cluster_deltas
            .iter()
            .filter(|delta| delta.cluster == cluster)
        {
            count = count
                .checked_add(delta.delta)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        Ok(count)
    }

    /// Releases a block-owned cluster reference and frees the cluster if no references remain.
    /// # Errors
    ///
    /// Propagates mapping and reference-delta failures. Releasing the final reference can
    /// also fail while staging the bitmap and updating free-space accounting.
    pub(super) fn release_cluster_reference(&mut self, block: BlockAddress) -> Result<()> {
        let cluster = self.volume.superblock.cluster_of_block(block)?;
        self.record_cluster_reference_delta(cluster, -1)?;
        self.release_block_images(block);
        if self.staged_cluster_reference_count(cluster)? == 0 {
            self.free_cluster(cluster)?;
        }
        Ok(())
    }

    /// Clears one cluster bitmap bit and records the affected accounting deltas.
    /// # Errors
    ///
    /// Returns an error when the cluster is not currently allocated, its bitmap cannot be staged, or
    /// free-cluster counters overflow.
    pub(super) fn free_cluster(&mut self, cluster: ClusterAddress) -> Result<()> {
        let position = ClusterBitmapPosition::from_cluster(&self.volume.superblock, cluster)?;
        let group = position.group();
        let descriptor = BlockGroupDescriptor::read_from(
            &mut self.volume.device,
            &self.volume.superblock,
            group,
        )?;
        let bitmap_index = self.ensure_block_bitmap_update(group, &descriptor)?;
        let bitmap = self
            .block_bitmap_updates
            .get_mut(bitmap_index)
            .ok_or(Error::InvalidSuperblock)?;
        if cluster_bitmap_bit_state(bitmap.bytes.as_slice(), position)? == BitmapBitState::Used {
            set_cluster_bitmap_bit(bitmap.bytes.as_mut_slice(), position, BitmapBitState::Free)?;
            self.record_group_free_clusters_delta(group, FreeClusterDelta::from_i64(1))?;

            self.zero_retired_cluster(cluster)?;
            Ok(())
        } else {
            Err(Error::ClusterReferenceConflict)
        }
    }

    /// Frees the suffix of an extent after `keep_len` blocks.
    /// # Errors
    ///
    /// Returns an error when the suffix block range overflows or any released cluster reference is
    /// inconsistent.
    pub(super) fn free_extent(&mut self, extent: Extent, keep_len: u16) -> Result<()> {
        let start = u64::from(keep_len);
        let len = extent.len().as_u64();
        let physical_start = extent
            .physical_start()
            .get()
            .checked_add(start)
            .ok_or(Error::ArithmeticOverflow)?;
        for offset in start..len {
            let block = BlockAddress::new(
                extent
                    .physical_start()
                    .get()
                    .checked_add(offset)
                    .ok_or(Error::ArithmeticOverflow)?,
            );
            self.release_cluster_reference(block)?;
        }
        if physical_start > extent.physical_start().get() || keep_len == 0 {
            Ok(())
        } else {
            Err(Error::ArithmeticOverflow)
        }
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
            for bit in 0..inodes_in_group {
                let position = InodeBitmapPosition::new(group, bit);
                let inode_id = position.inode_id(&self.volume.superblock)?;
                if inode_id.as_u32() < self.volume.superblock.first_inode().as_u32() {
                    continue;
                }
                let bitmap = self
                    .inode_bitmap_updates
                    .get_mut(bitmap_index)
                    .ok_or(Error::InvalidSuperblock)?;
                if inode_bitmap_bit_state(bitmap.bytes.as_slice(), position)?
                    == BitmapBitState::Free
                    && self.inode_updates.find(inode_id).is_none()
                {
                    set_inode_bitmap_bit(
                        bitmap.bytes.as_mut_slice(),
                        position,
                        BitmapBitState::Used,
                    )?;
                    self.record_group_free_inodes_delta(group, -1)?;
                    return self
                        .empty_allocated_inode_record(inode_id, position, &descriptor)?
                        .with_next_generation(&mut self.volume.device);
                }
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

    /// Reuses a staged block bitmap, reads an initialized one or builds it from the group
    /// metadata layouts and records the initialization.
    /// # Errors
    ///
    /// Propagates bitmap reads, layout discovery, construction and allocation failures,
    /// including failure to stage the group update or retain the new image.
    pub(super) fn ensure_block_bitmap_update(
        &mut self,
        group: BlockGroupId,
        descriptor: &BlockGroupDescriptor,
    ) -> Result<usize> {
        let bitmap_block = descriptor.block_bitmap();
        if let Some(index) = self
            .block_bitmap_updates
            .iter()
            .position(|image| image.block == bitmap_block)
        {
            return Ok(index);
        }
        let bytes = match descriptor.block_bitmap_initialization() {
            AllocationBitmapInitialization::Initialized => descriptor.read_mutation_bitmap(
                &mut self.volume.device,
                &self.volume.superblock,
                AllocationBitmapKind::Block,
            )?,
            AllocationBitmapInitialization::Uninitialized => {
                let layouts =
                    read_group_metadata_layouts(&mut self.volume.device, &self.volume.superblock)?;
                let bytes = materialize_uninitialized_block_bitmap(
                    &self.volume.superblock,
                    group,
                    &layouts,
                )?;
                self.record_group_block_bitmap_initialization(group)?;
                bytes
            }
        };
        self.block_bitmap_updates.try_push(BlockImage {
            block: bitmap_block,
            bytes,
        })?;
        self.block_bitmap_updates
            .len()
            .checked_sub(1)
            .ok_or(Error::ArithmeticOverflow)
    }

    /// Reuses a staged inode bitmap, reads an initialized one or derives it from the inode
    /// geometry and records the initialization.
    /// # Errors
    ///
    /// Propagates bitmap reads, geometry and construction errors. Recording initialization
    /// or retaining the staged image can require allocation.
    pub(super) fn ensure_inode_bitmap_update(
        &mut self,
        group: BlockGroupId,
        descriptor: &BlockGroupDescriptor,
    ) -> Result<usize> {
        let bitmap_block = descriptor.inode_bitmap();
        if let Some(index) = self
            .inode_bitmap_updates
            .iter()
            .position(|image| image.block == bitmap_block)
        {
            return Ok(index);
        }
        let bytes = match descriptor.inode_bitmap_initialization() {
            AllocationBitmapInitialization::Initialized => descriptor.read_mutation_bitmap(
                &mut self.volume.device,
                &self.volume.superblock,
                AllocationBitmapKind::Inode,
            )?,
            AllocationBitmapInitialization::Uninitialized => {
                let bytes = materialize_uninitialized_inode_bitmap(&self.volume.superblock, group)?;
                self.record_group_inode_bitmap_initialization(group)?;
                bytes
            }
        };
        self.inode_bitmap_updates.try_push(BlockImage {
            block: bitmap_block,
            bytes,
        })?;
        self.inode_bitmap_updates
            .len()
            .checked_sub(1)
            .ok_or(Error::ArithmeticOverflow)
    }

    /// Returns the inode count actually present in a possibly partial group.
    /// # Errors
    ///
    /// Returns an error when group inode arithmetic overflows or the group starts past the inode
    /// count.
    pub(super) fn inodes_in_group(&self, group: BlockGroupId) -> Result<u32> {
        let group_start = u64::from(group.as_u32())
            .checked_mul(u64::from(
                self.volume.superblock.inodes_per_group().as_u32(),
            ))
            .ok_or(Error::ArithmeticOverflow)?;
        let remaining = u64::from(self.volume.superblock.inode_count().as_u32())
            .checked_sub(group_start)
            .ok_or(Error::InvalidSuperblock)?;
        Ok(core::cmp::min(
            self.volume.superblock.inodes_per_group().as_u32(),
            u32::try_from(remaining).unwrap_or(u32::MAX),
        ))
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

    /// Returns the mutable delta accumulator for a block group.
    /// # Errors
    ///
    /// Growing the staging vector can fail. An inconsistent index or missing newly inserted
    /// element is reported as `InvalidSuperblock`.
    pub(super) fn group_delta_mut(&mut self, group: BlockGroupId) -> Result<&mut GroupDelta> {
        if let Some(index) = self
            .group_deltas
            .iter()
            .position(|entry| entry.group == group)
        {
            return self
                .group_deltas
                .get_mut(index)
                .ok_or(Error::InvalidSuperblock);
        }
        self.group_deltas.try_push(GroupDelta::new(group))?;
        self.group_deltas.last_mut().ok_or(Error::InvalidSuperblock)
    }

    /// Records a free-cluster count delta for one block group.
    /// # Errors
    ///
    /// Propagates group staging errors and rejects overflow of the group's cluster delta.
    pub(super) fn record_group_free_clusters_delta(
        &mut self,
        group: BlockGroupId,
        delta: FreeClusterDelta,
    ) -> Result<()> {
        let entry = self.group_delta_mut(group)?;
        entry.free_clusters_delta = entry.free_clusters_delta.checked_add(delta.as_i64())?;
        self.primary.clusters = self.primary.clusters.checked_add(delta.as_i64())?;
        Ok(())
    }

    /// Records that this transaction will persist a formerly derived block bitmap.
    /// # Errors
    ///
    /// Returns an error when the group delta cannot be staged.
    pub(super) fn record_group_block_bitmap_initialization(
        &mut self,
        group: BlockGroupId,
    ) -> Result<()> {
        self.group_delta_mut(group)?.block_bitmap_initialization =
            BitmapInitializationTransition::Initialize;
        Ok(())
    }

    /// Records that this transaction will persist a formerly derived inode bitmap.
    /// # Errors
    ///
    /// Returns an error when the group delta cannot be staged.
    pub(super) fn record_group_inode_bitmap_initialization(
        &mut self,
        group: BlockGroupId,
    ) -> Result<()> {
        self.group_delta_mut(group)?.inode_bitmap_initialization =
            BitmapInitializationTransition::Initialize;
        Ok(())
    }

    /// Records a free-inode count delta for one block group and the superblock.
    /// # Errors
    ///
    /// Propagates group staging errors and rejects overflow of either counter. The group
    /// delta is updated before the superblock delta.
    pub(super) fn record_group_free_inodes_delta(
        &mut self,
        group: BlockGroupId,
        delta: i64,
    ) -> Result<()> {
        let entry = self.group_delta_mut(group)?;
        entry.free_inodes_delta = entry
            .free_inodes_delta
            .checked_add(delta)
            .ok_or(Error::ArithmeticOverflow)?;
        self.primary.inodes = self
            .primary
            .inodes
            .checked_add(delta)
            .ok_or(Error::ArithmeticOverflow)?;
        Ok(())
    }

    /// Records a used-directory count delta for one block group.
    /// # Errors
    ///
    /// Propagates group staging errors and rejects overflow of the directory delta.
    pub(super) fn record_group_used_dirs_delta(
        &mut self,
        group: BlockGroupId,
        delta: i64,
    ) -> Result<()> {
        let entry = self.group_delta_mut(group)?;
        entry.used_dirs_delta = entry
            .used_dirs_delta
            .checked_add(delta)
            .ok_or(Error::ArithmeticOverflow)?;
        Ok(())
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
                    exclusion.contains(ClusterAddress::new(cluster)),
                    expected
                        .iter()
                        .any(|&(first, end)| first <= cluster && cluster < end)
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
        let ordinary = two_group_epoch(0)?.superblock;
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
            assert!(!exclusion.contains(ClusterAddress::new(first - 1)));
            for cluster in first..end {
                assert!(exclusion.contains(ClusterAddress::new(cluster)));
            }
            assert!(!exclusion.contains(ClusterAddress::new(end)));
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
    /// The shared cluster index starts empty so the scan has no prior file charges.
    ///
    /// # Errors
    /// Returns geometry encoding or admission errors, or failure to create the index or mount ID.
    fn two_group_epoch(free_inodes: u32) -> Result<CommittedEpoch> {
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
            Some(
                ext4_shared::Shared::try_new(ClusterReferenceIndex::empty_fixture())
                    .map_err(memory::shared_failure)?,
            ),
            crate::MountAccess::ReadWrite,
            super::super::super::session::MountIdentity::new()?,
            None,
        ))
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
        let epoch = two_group_epoch(128)?;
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
        let epoch = two_group_epoch(0)?;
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
                    assert_eq!(mutation.cluster_deltas.len(), 2);
                    assert_eq!(mutation.file_writes.len(), 2);
                    assert_eq!(mutation.allocate_cluster_at(next)?.get(), 8232);
                    let next = mutation.find_free_cluster_run(width)?;
                    assert_eq!(epoch.superblock.first_block_of_cluster(next)?.get(), 8233);
                    assert_eq!(mutation.block_bitmap_updates.len(), 1);
                    let image = mutation
                        .block_bitmap_updates
                        .first()
                        .ok_or(Error::DeviceIo)?;
                    assert_eq!(image.block.get(), 8195);
                    assert_eq!(
                        mutation.unchanged_block_bitmap_dependencies,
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
