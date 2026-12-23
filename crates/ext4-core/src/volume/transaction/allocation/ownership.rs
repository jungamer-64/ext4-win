//! Reference deltas and the final release of a shared allocation cluster.

use super::*;

impl MetadataMutation<'_, '_> {
    /// Records one staged cluster-reference delta after checking underflow.
    /// # Errors
    ///
    /// Rejects missing committed ownership, count or delta overflow, and a negative result.
    /// Recording a new cluster can require allocation.
    pub(in crate::volume::transaction) fn record_cluster_reference_delta(
        &mut self,
        cluster: ClusterAddress,
        delta: i32,
    ) -> Result<()> {
        let end = ClusterAddress::new(
            cluster
                .get()
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?,
        );
        self.cluster_deltas
            .record(self.volume.committed_clusters()?, cluster, end, delta)
    }

    /// Returns mounted plus staged references for one cluster.
    /// # Errors
    ///
    /// Returns an error when mounted or staged reference counts cannot be represented as signed
    /// arithmetic.
    pub(in crate::volume::transaction) fn staged_cluster_reference_count(
        &self,
        cluster: ClusterAddress,
    ) -> Result<i32> {
        let committed = self.volume.committed_clusters()?.count(cluster);
        let staged = self.cluster_deltas.delta(cluster);
        i32::try_from(committed)
            .map_err(|_| Error::ArithmeticOverflow)?
            .checked_add(staged)
            .ok_or(Error::ArithmeticOverflow)
    }

    /// Releases a block-owned cluster reference and frees the cluster if no references remain.
    /// # Errors
    ///
    /// Propagates mapping and reference-delta failures. Releasing the final reference can
    /// also fail while staging the bitmap and updating free-space accounting.
    pub(in crate::volume::transaction) fn release_cluster_reference(
        &mut self,
        block: BlockAddress,
    ) -> Result<()> {
        let end = block
            .get()
            .checked_add(1)
            .ok_or(Error::ArithmeticOverflow)?;
        self.release_blocks(block..BlockAddress::new(end))
    }

    /// Releases one reference per block and frees every cluster left without an owner.
    /// The cost follows ownership intervals and block groups, not the number of blocks.
    /// # Errors
    ///
    /// Rejects an empty or out-of-volume range, missing ownership and a cluster whose bitmap bit
    /// is already free. Bitmap reads, accounting overflow and allocation can also fail.
    pub(in crate::volume::transaction) fn release_blocks(
        &mut self,
        blocks: core::ops::Range<BlockAddress>,
    ) -> Result<()> {
        for coverage in cluster_coverage(&self.volume.superblock, blocks.clone())? {
            let count = i32::try_from(coverage.blocks).map_err(|_| Error::ArithmeticOverflow)?;
            self.cluster_deltas.record(
                self.volume.committed_clusters()?,
                coverage.start,
                coverage.end,
                count.checked_neg().ok_or(Error::ArithmeticOverflow)?,
            )?;
        }
        self.release_block_images(&blocks);
        for coverage in cluster_coverage(&self.volume.superblock, blocks)? {
            let mut cluster = coverage.start;
            while cluster < coverage.end {
                let (stop, staged) = self.cluster_deltas.segment(cluster, coverage.end);
                let (stop, committed) = self.volume.committed_clusters()?.segment(cluster, stop);
                let remaining = i32::try_from(committed)
                    .map_err(|_| Error::ArithmeticOverflow)?
                    .checked_add(staged)
                    .ok_or(Error::ArithmeticOverflow)?;
                if remaining == 0 {
                    self.free_clusters(cluster, stop)?;
                }
                cluster = stop;
            }
        }
        Ok(())
    }

    /// Clears a cluster interval in each group bitmap and records its accounting deltas.
    /// # Errors
    ///
    /// Returns an error when any cluster is not currently allocated, a bitmap cannot be staged, or
    /// free-cluster counters overflow.
    fn free_clusters(&mut self, start: ClusterAddress, end: ClusterAddress) -> Result<()> {
        self.released_storage = true;
        self.allocation_cursor = None;
        let mut cluster = start;
        while cluster < end {
            let position = ClusterBitmapPosition::from_cluster(&self.volume.superblock, cluster)?;
            let group = position.group();
            let in_group = self
                .volume
                .superblock
                .clusters_in_group(group)?
                .checked_sub(position.bit())
                .ok_or(Error::InvalidClusterGeometry)?;
            let remaining = end
                .get()
                .checked_sub(cluster.get())
                .ok_or(Error::ArithmeticOverflow)?;
            // A remainder too wide for a group-local count is bounded by the group itself.
            let count = u32::try_from(remaining).map_or(in_group, |count| count.min(in_group));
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
            let bit_end = position
                .bit()
                .checked_add(count)
                .ok_or(Error::ArithmeticOverflow)?;
            free_used_bitmap_range(&mut bitmap.bytes, position.bit(), bit_end)?;
            self.record_group_free_clusters_delta(
                group,
                FreeClusterDelta::from_i64(i64::from(count)),
            )?;
            let stop = ClusterAddress::new(
                cluster
                    .get()
                    .checked_add(u64::from(count))
                    .ok_or(Error::ArithmeticOverflow)?,
            );
            self.zero_retired_clusters(cluster, stop)?;
            cluster = stop;
        }
        Ok(())
    }

    /// Frees the suffix of an extent after `keep_len` blocks.
    /// # Errors
    ///
    /// Returns an error when the suffix block range overflows or any released cluster reference is
    /// inconsistent.
    pub(in crate::volume::transaction) fn free_extent(
        &mut self,
        extent: Extent,
        keep_len: u16,
    ) -> Result<()> {
        let physical = extent.physical_start().get();
        let start = physical
            .checked_add(u64::from(keep_len))
            .ok_or(Error::ArithmeticOverflow)?;
        let end = physical
            .checked_add(extent.len().as_u64())
            .ok_or(Error::ArithmeticOverflow)?;
        if start >= end {
            return Ok(());
        }
        self.release_blocks(BlockAddress::new(start)..BlockAddress::new(end))
    }
}
