//! Apply each free-space transition to its group and primary counters together.

use super::*;

impl MetadataMutation<'_, '_> {
    /// Returns the mutable delta accumulator for a block group.
    /// # Errors
    ///
    /// Growing the staging vector can fail. An inconsistent index or missing newly inserted
    /// element is reported as `InvalidSuperblock`.
    pub(in crate::volume::transaction) fn group_delta_mut(
        &mut self,
        group: BlockGroupId,
    ) -> Result<&mut GroupDelta> {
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
    pub(in crate::volume::transaction) fn record_group_free_clusters_delta(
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
    pub(in crate::volume::transaction) fn record_group_block_bitmap_initialization(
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
    pub(in crate::volume::transaction) fn record_group_inode_bitmap_initialization(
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
    pub(in crate::volume::transaction) fn record_group_free_inodes_delta(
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
    pub(in crate::volume::transaction) fn record_group_used_dirs_delta(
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
