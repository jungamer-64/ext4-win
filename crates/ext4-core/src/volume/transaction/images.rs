//! Full-block postimages shared by ordinary resolution, orphan processing and replay.

use super::*;
use crate::disk_format::group::BlockGroupDescriptor;
use crate::volume::metadata_image::MetadataImages;
use core::borrow::Borrow;

/// Select the source of the event clock and the treatment of pending data.
#[derive(Clone, Copy)]
pub(super) enum ImagePurpose {
    /// Live data follows its inode persistence policy.
    Mutation(Ext4Timestamp),
    /// Preserve replayed timestamps and journal allocator writes together.
    Recovery,
}

impl<'storage, 'epoch> MetadataMutation<'storage, 'epoch> {
    /// Separates the backing view from the borrowed block images in commit order.
    fn staged_metadata_blocks(
        &mut self,
    ) -> (&mut EpochReadView<'storage, 'epoch>, [&[BlockImage]; 5]) {
        (
            &mut self.volume,
            [
                &self.block_bitmap_updates,
                &self.inode_bitmap_updates,
                self.directory_updates.images(),
                self.extent_updates.images(),
                self.xattr_updates.images(),
            ],
        )
    }

    /// Checks staged block offsets before serializing the derived metadata ranges.
    /// # Errors
    /// Returns address conversion, read, layout, allocation or checksum failures.
    fn metadata_range_writes(&mut self, purpose: ImagePurpose) -> Result<Vec<RangeWrite>> {
        let block_size = self.volume.superblock.block_size();
        for image in self.staged_metadata_blocks().1.into_iter().flatten() {
            block_size.offset_of(image.block)?;
        }
        let mut writes = Vec::new();
        for delta in &self.group_deltas {
            let mut descriptor = BlockGroupDescriptor::read_from(
                &mut self.volume.device,
                &self.volume.superblock,
                delta.group,
            )?;
            if !delta.free_clusters_delta.is_zero() {
                descriptor.apply_free_clusters_delta(
                    delta.free_clusters_delta,
                    &self.volume.superblock,
                    delta.group,
                )?;
            }
            if delta.free_inodes_delta != 0 {
                descriptor.apply_free_inodes_delta(
                    delta.free_inodes_delta,
                    &self.volume.superblock,
                    delta.group,
                )?;
            }
            if delta.used_dirs_delta != 0 {
                descriptor.apply_used_dirs_delta(
                    delta.used_dirs_delta,
                    &self.volume.superblock,
                    delta.group,
                )?;
            }
            if delta.block_bitmap_initialization == BitmapInitializationTransition::Initialize {
                descriptor.initialize_block_bitmap(&self.volume.superblock, delta.group)?;
            }
            if delta.inode_bitmap_initialization == BitmapInitializationTransition::Initialize {
                descriptor.initialize_inode_bitmap(&self.volume.superblock, delta.group)?;
            }
            if let Some(bitmap) = self
                .block_bitmap_updates
                .iter()
                .find(|bitmap| bitmap.block == descriptor.block_bitmap())
            {
                descriptor.refresh_block_bitmap_checksum(
                    &self.volume.superblock,
                    delta.group,
                    bitmap.bytes.as_slice(),
                )?;
            }
            if let Some(bitmap) = self
                .inode_bitmap_updates
                .iter()
                .find(|bitmap| bitmap.block == descriptor.inode_bitmap())
            {
                descriptor.refresh_inode_bitmap_metadata(
                    &self.volume.superblock,
                    delta.group,
                    bitmap.bytes.as_slice(),
                )?;
            }
            let (offset, bytes) = descriptor.into_write_parts();
            writes.try_push(RangeWrite { offset, bytes })?;
        }
        if self.primary.required() {
            writes.try_push(RangeWrite {
                offset: ByteOffset::new(crate::ExtVolumeSignature::BYTE_OFFSET),
                bytes: self.updated_superblock_bytes(purpose)?,
            })?;
        }
        for inode in self.inode_updates.resolved()? {
            let mut inode = inode.try_clone()?;
            inode.refresh_checksum(&self.volume.superblock)?;
            let (offset, bytes) = inode.into_write_parts();
            writes.try_push(RangeWrite { offset, bytes })?;
        }
        Ok(writes)
    }

    /// Applies staged blocks in commit order, accepting both owned and borrowed sources.
    /// # Errors
    /// Propagates address conversion, source reads and block patch failures.
    fn patch_block_images(
        volume: &mut EpochReadView<'storage, 'epoch>,
        images: &mut MetadataImages,
        block_size: BlockSize,
        staged: impl IntoIterator<Item = impl Borrow<BlockImage>>,
    ) -> Result<()> {
        for source in staged {
            let image = source.borrow();
            images.patch(volume, block_size.offset_of(image.block)?, &image.bytes)?;
        }
        Ok(())
    }

    /// Applies the derived descriptor, superblock and inode patches after the full blocks.
    /// # Errors
    /// Propagates source reads and range patch failures.
    fn patch_range_writes(
        volume: &mut EpochReadView<'storage, 'epoch>,
        images: &mut MetadataImages,
        ranges: Vec<RangeWrite>,
    ) -> Result<()> {
        for write in ranges {
            images.patch(volume, write.offset, &write.bytes)?;
        }
        Ok(())
    }

    /// Recovery includes allocator zeroes in the redo image. Live operations
    /// release final bitmaps and directory images as soon as their checksums
    /// have been collected, keeping extent and xattr images for projection.
    /// # Errors
    /// Allocation, validation, encoding and reads can fail. A suspended pass
    /// discards all partial images and reconstructs them from its transcript.
    pub(super) fn metadata_images(&mut self, purpose: ImagePurpose) -> Result<MetadataImages> {
        let block_size = self.volume.superblock.block_size();
        let mut images = MetadataImages::new(block_size);
        if let ImagePurpose::Recovery = purpose {
            for write in &self.file_writes {
                images.patch(&mut self.volume, write.write.offset, &write.write.bytes)?;
            }
        }
        let ranges = self.metadata_range_writes(purpose)?;
        if let ImagePurpose::Mutation(_) = purpose {
            let [blocks, inodes, directories] = [
                core::mem::take(&mut self.block_bitmap_updates),
                core::mem::take(&mut self.inode_bitmap_updates),
                self.directory_updates.take(),
            ];
            Self::patch_block_images(
                &mut self.volume,
                &mut images,
                block_size,
                blocks.into_iter().chain(inodes),
            )?;
            for BlockImage { block, bytes } in directories {
                images.patch_owned_directory_block(&mut self.volume, block, bytes)?;
            }
        }
        let (volume, staged) = self.staged_metadata_blocks();
        Self::patch_block_images(
            volume,
            &mut images,
            block_size,
            staged.into_iter().flatten(),
        )?;
        Self::patch_range_writes(volume, &mut images, ranges)?;
        Ok(images)
    }

    /// Stamps ordinary superblock writes without adding a shared block to inode-only commits.
    /// Recovery preserves the replayed event clock instead of inventing a new write time.
    /// # Errors
    ///
    /// Propagates image allocation and primary read errors, invalid free counters, and
    /// failures encoding the label, error flag, write time or final checksum.
    fn updated_superblock_bytes(&mut self, purpose: ImagePurpose) -> Result<Vec<u8>> {
        let offset = ByteOffset::new(crate::ExtVolumeSignature::BYTE_OFFSET);
        let mut bytes = match purpose {
            ImagePurpose::Mutation(_) => self
                .volume
                .device
                .read_copied_exact_unstamped(crate::ExtVolumeSignature::BYTE_LEN, || Ok(offset))?,
            ImagePurpose::Recovery => {
                let mut bytes = memory::repeated_vec(0_u8, crate::ExtVolumeSignature::BYTE_LEN)?;
                self.volume.device.read_exact_at(offset, &mut bytes)?;
                bytes
            }
        };
        self.primary.encode(
            self.volume.superblock,
            &mut bytes,
            match purpose {
                ImagePurpose::Recovery => None,
                ImagePurpose::Mutation(now) => Some(u64::try_from(now.seconds()).unwrap_or(0)),
            },
        )?;
        Ok(bytes)
    }
}
