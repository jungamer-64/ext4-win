//! Unique full-block postimages assembled before journal publication.

use crate::disk::block::{BlockAddress, BlockSize, ByteOffset};
use crate::disk_format::journal::JournalBlock;
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use crate::volume::view::EpochReadView;
use alloc::vec::Vec;

/// Coalesces byte-range edits under one block-coordinate conversion and one authoritative image.
#[derive(Debug)]
pub(super) struct MetadataImages {
    /// Byte width shared by every admitted postimage.
    block_size: BlockSize,
    /// No block address occurs twice; later patches replace bytes in the same owned image.
    blocks: Vec<JournalBlock>,
}
impl MetadataImages {
    /// Starts an effect-free image set.
    pub(super) const fn new(block_size: BlockSize) -> Self {
        Self {
            block_size,
            blocks: Vec::new(),
        }
    }

    /// Reads a containing block at most once and applies one admitted, non-crossing edit.
    /// # Errors
    /// Returns suspended I/O, allocation, coordinate, or range failure without device writes.
    pub(super) fn patch(
        &mut self,
        volume: &mut EpochReadView<'_, '_>,
        offset: ByteOffset,
        bytes: &[u8],
    ) -> Result<()> {
        let size = volume.superblock.block_size();
        if size != self.block_size {
            return Err(Error::InvalidWriteRange);
        }
        let width = u64::from(size.bytes());
        let block = BlockAddress::new(
            offset
                .get()
                .checked_div(width)
                .ok_or(Error::InvalidSuperblock)?,
        );
        let within = usize::try_from(
            offset
                .get()
                .checked_rem(width)
                .ok_or(Error::InvalidSuperblock)?,
        )
        .map_err(|_| Error::ArithmeticOverflow)?;
        let end = within
            .checked_add(bytes.len())
            .ok_or(Error::ArithmeticOverflow)?;
        let block_bytes = usize::try_from(size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        if end > block_bytes {
            return Err(Error::InvalidWriteRange);
        }
        let index = if let Some(index) = self.blocks.iter().position(|image| image.block() == block)
        {
            index
        } else {
            let mut original = memory::repeated_vec(0, block_bytes)?;
            volume
                .device
                .read_metadata_exact_at(size.offset_of(block)?, &mut original)?;
            self.blocks.try_push(JournalBlock::new(block, original))?;
            self.blocks
                .len()
                .checked_sub(1)
                .ok_or(Error::ArithmeticOverflow)?
        };
        memory::copy_exact(
            self.blocks
                .get_mut(index)
                .ok_or(Error::InvalidWriteRange)?
                .bytes_mut()
                .get_mut(within..end)
                .ok_or(Error::InvalidWriteRange)?,
            bytes,
        )
    }

    /// Moves a new full directory postimage only where the original read would just copy
    /// an exact resident block. An existing image or unproved read uses the ordinary merger.
    /// # Errors
    /// Returns address, allocation, or fallback range and storage errors.
    pub(super) fn patch_owned_directory_block(
        &mut self,
        volume: &mut EpochReadView<'_, '_>,
        block: BlockAddress,
        bytes: Vec<u8>,
    ) -> Result<()> {
        let size = volume.superblock.block_size();
        let offset = size.offset_of(block)?;
        if size == self.block_size
            && usize::try_from(size.bytes()).ok() == Some(bytes.len())
            && bytes.capacity() == bytes.len()
            && !self.blocks.iter().any(|image| image.block() == block)
            && volume.device.resident_metadata_block(block, size).is_some()
        {
            // The validated cached read has no effects, and a full replacement never
            // needs any of its old bytes. Keep the staged allocation as the sole image.
            return self.blocks.try_push(JournalBlock::new(block, bytes));
        }
        self.patch(volume, offset, &bytes)
    }

    /// Whether no block has a postimage yet.
    pub(super) const fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Transfers the sole postimages to a journal planner after resolution has completed.
    pub(super) fn into_blocks(self) -> Vec<JournalBlock> {
        self.blocks
    }
}

impl crate::disk::storage::StorageReadOverlay for MetadataImages {
    fn read(
        &self,
        target: crate::StorageTarget,
        offset: ByteOffset,
        out: &mut [u8],
    ) -> Result<bool> {
        crate::disk_format::journal::JournalOverlay::new(self.block_size, &self.blocks)
            .read(target, offset, out)
    }
    fn apply(
        &self,
        target: crate::StorageTarget,
        offset: ByteOffset,
        out: &mut [u8],
    ) -> Result<()> {
        crate::disk_format::journal::JournalOverlay::new(self.block_size, &self.blocks)
            .apply(target, offset, out)
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "the merge test asserts retained allocations and byte ranges while fixture admission remains fallible"
)]
mod tests {
    use super::*;
    use crate::disk::block::DeviceLength;
    use crate::disk::block_cache::{BlockCacheAccess, CacheReadStamp, CacheReuse, CacheStorage};
    use crate::disk::storage::{OperationDevice, StorageTranscript};
    use crate::disk_format::superblock::Superblock;
    use crate::volume::session::{CommittedEpoch, MountIdentity};
    use crate::{FscryptKeySet, MountAccess, ReadOnlyRecovery, StorageTarget};

    /// Exercises borrowed directory cache entries through new and overlapping metadata images.
    /// # Errors
    /// Propagates fixture admission, allocation, cache and metadata image failures.
    /// # Panics
    /// Panics if staging loses the existing buffer ownership or changes bytes outside a merge.
    #[test]
    fn owned_directory_images_retain_new_resident_bytes_and_merge_existing_ranges() -> Result<()> {
        let fixture = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/xtask/fixtures/journal/external-4k-v3-64.filesystem.img"
        ));
        let superblock =
            Superblock::parse_read_only(fixture.get(1024..2048).ok_or(Error::InvalidSuperblock)?)?;
        let size = superblock.block_size();
        let width = usize::try_from(size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        let epoch = CommittedEpoch::initial(
            superblock,
            FscryptKeySet::empty(),
            None,
            MountAccess::ReadOnly {
                recovery: ReadOnlyRecovery::NoLoad,
            },
            MountIdentity::new()?,
            None,
        );
        let first = BlockAddress::new(4);
        let existing = BlockAddress::new(5);
        let mut storage = CacheStorage::try_new(size, 32 * 1024)?;
        let stamp = CacheReadStamp::new(1, 2, 3);
        let mut cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, size);
        let resident = memory::repeated_vec(0x11, width)?;
        cache.insert(first, &resident, stamp);
        cache.insert(existing, &resident, stamp);
        let mut transcript = StorageTranscript::new(
            StorageTarget::Filesystem,
            DeviceLength::from_bytes(
                u64::try_from(fixture.len()).map_err(|_| Error::ArithmeticOverflow)?,
            ),
        );
        let mut images = MetadataImages::new(size);
        let older = memory::repeated_vec(0x22, width)?;
        let older_ptr = older.as_ptr();
        images.blocks.try_push(JournalBlock::new(existing, older))?;
        let fresh = memory::repeated_vec(0x33, width)?;
        let fresh_ptr = fresh.as_ptr();
        {
            let device = OperationDevice::with_overlay(&mut transcript, &epoch, Some(cache));
            assert!(device.resident_metadata_block(first, size).is_some());
            assert!(device.resident_metadata_block(existing, size).is_some());
            let mut volume = EpochReadView::committed(device, &epoch);
            images.patch_owned_directory_block(&mut volume, first, fresh)?;
            images.patch_owned_directory_block(
                &mut volume,
                existing,
                memory::repeated_vec(0x44, width)?,
            )?;
            images.patch_owned_directory_block(
                &mut volume,
                existing,
                memory::repeated_vec(0x55, 3)?,
            )?;
            let offset = size
                .offset_of(existing)?
                .get()
                .checked_add(4)
                .ok_or(Error::ArithmeticOverflow)?;
            images.patch(&mut volume, ByteOffset::new(offset), &[0x66, 0x77])?;
        }
        assert!(matches!(
            transcript.take_pending_request(),
            Err(Error::DeviceIo)
        ));
        assert_eq!(images.blocks.len(), 2);
        let merged = images.blocks.first().ok_or(Error::InvalidWriteRange)?;
        assert_eq!(merged.block(), existing);
        assert_eq!(merged.bytes().as_ptr(), older_ptr);
        assert_eq!(
            merged.bytes().get(..6),
            Some([0x55, 0x55, 0x55, 0x44, 0x66, 0x77].as_slice())
        );
        assert!(
            merged
                .bytes()
                .get(6..)
                .ok_or(Error::InvalidWriteRange)?
                .iter()
                .all(|byte| *byte == 0x44)
        );
        let transferred = images.blocks.get(1).ok_or(Error::InvalidWriteRange)?;
        assert_eq!(transferred.block(), first);
        assert_eq!(transferred.bytes().as_ptr(), fresh_ptr);
        assert!(transferred.bytes().iter().all(|byte| *byte == 0x33));
        Ok(())
    }
}
