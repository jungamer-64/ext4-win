//! Load or derive each allocation bitmap once and retain its initialization state.

use super::*;

impl MetadataMutation<'_, '_> {
    /// Reuses a staged block bitmap, reads an initialized one or builds it from the group
    /// metadata layouts and records the initialization.
    /// # Errors
    ///
    /// Propagates bitmap reads, layout discovery, construction and allocation failures,
    /// including failure to stage the group update or retain the new image.
    pub(in crate::volume::transaction) fn ensure_block_bitmap_update(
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
            AllocationBitmapInitialization::Initialized => {
                memory::owned_bytes(descriptor.read_bitmap(
                    &mut self.volume.device,
                    &self.volume.superblock,
                    AllocationBitmapKind::Block,
                )?)?
            }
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
    pub(in crate::volume::transaction) fn ensure_inode_bitmap_update(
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
            AllocationBitmapInitialization::Initialized => {
                memory::owned_bytes(descriptor.read_bitmap(
                    &mut self.volume.device,
                    &self.volume.superblock,
                    AllocationBitmapKind::Inode,
                )?)?
            }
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
    pub(in crate::volume::transaction) fn inodes_in_group(
        &self,
        group: BlockGroupId,
    ) -> Result<u32> {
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
}
