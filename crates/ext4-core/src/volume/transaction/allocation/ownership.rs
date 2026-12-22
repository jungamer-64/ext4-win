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
    pub(in crate::volume::transaction) fn staged_cluster_reference_count(
        &self,
        cluster: ClusterAddress,
    ) -> Result<i32> {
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
    pub(in crate::volume::transaction) fn release_cluster_reference(
        &mut self,
        block: BlockAddress,
    ) -> Result<()> {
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
    pub(in crate::volume::transaction) fn free_cluster(
        &mut self,
        cluster: ClusterAddress,
    ) -> Result<()> {
        self.released_storage = true;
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
            self.allocation_cursor = None;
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
    pub(in crate::volume::transaction) fn free_extent(
        &mut self,
        extent: Extent,
        keep_len: u16,
    ) -> Result<()> {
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
}
