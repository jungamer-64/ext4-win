//! Block group descriptor parsing, accounting updates, and bitmap allocation.
//!
//! Group descriptors are the boundary between global superblock geometry and
//! per-group allocation state. This module keeps raw descriptor layout details
//! here so volume transactions can work with typed block addresses and counts.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use crate::disk::block::{BlockAddress, BlockSize, ByteOffset};
use crate::disk::endian::{DiskOffset, le_u16, le_u32, put_le_u16};
use crate::disk::storage::OperationDevice;
use crate::disk_format::superblock::{
    BlockGroupDescriptorChecksum, BlockGroupDescriptorLayout, BlockGroupDescriptorSize,
    BlockGroupId, FilesystemUuid, FreeClusterDelta, Superblock,
};
use crate::error::{Error, Result};
use crate::memory;
use ext4_checksum::{crc16, crc32c};

// Low 32-bit descriptor fields are present in both 32-byte and 64-byte layouts.
/// Offset of `bg_block_bitmap_lo` in a block group descriptor.
const BG_BLOCK_BITMAP_LO_OFFSET: usize = 0;
/// Offset of `bg_inode_bitmap_lo` in a block group descriptor.
const BG_INODE_BITMAP_LO_OFFSET: usize = 4;
/// Offset of `bg_inode_table_lo` in a block group descriptor.
const BG_INODE_TABLE_LO_OFFSET: usize = 8;
/// Offset of `bg_free_blocks_count_lo` in a block group descriptor.
const BG_FREE_BLOCKS_LO_OFFSET: usize = 12;
/// Offset of `bg_free_inodes_count_lo` in a block group descriptor.
const BG_FREE_INODES_LO_OFFSET: usize = 14;
/// Offset of `bg_used_dirs_count_lo` in a block group descriptor.
const BG_USED_DIRS_LO_OFFSET: usize = 16;
/// Offset of `bg_flags` in a block group descriptor.
const BG_FLAGS_OFFSET: usize = 18;
/// The inode bitmap has not yet been initialized on disk.
const BG_INODE_UNINIT: u16 = 0x0001;
/// The block bitmap has not yet been initialized on disk.
const BG_BLOCK_UNINIT: u16 = 0x0002;
/// The inode table has been zeroed.
const BG_INODE_ZEROED: u16 = 0x0004;
/// Descriptor flags understood by the read-write implementation.
const BG_KNOWN_FLAGS: u16 = BG_INODE_UNINIT | BG_BLOCK_UNINIT | BG_INODE_ZEROED;
/// Offset of the low block bitmap checksum field.
const BG_BLOCK_BITMAP_CSUM_LO_OFFSET: usize = 24;
/// Offset of the low inode bitmap checksum field.
const BG_INODE_BITMAP_CSUM_LO_OFFSET: usize = 26;
/// Offset of `bg_itable_unused_lo` in a block group descriptor.
const BG_ITABLE_UNUSED_LO_OFFSET: usize = 28;
// High 32-bit fields exist only when the validated descriptor layout is 64-bit.
/// Offset of `bg_block_bitmap_hi` in a 64-bit block group descriptor.
const BG_BLOCK_BITMAP_HI_OFFSET: usize = 32;
/// Offset of `bg_inode_bitmap_hi` in a 64-bit block group descriptor.
const BG_INODE_BITMAP_HI_OFFSET: usize = 36;
/// Offset of `bg_inode_table_hi` in a 64-bit block group descriptor.
const BG_INODE_TABLE_HI_OFFSET: usize = 40;
/// Offset of `bg_free_blocks_count_hi` in a 64-bit block group descriptor.
const BG_FREE_BLOCKS_HI_OFFSET: usize = 44;
/// Offset of `bg_free_inodes_count_hi` in a 64-bit block group descriptor.
const BG_FREE_INODES_HI_OFFSET: usize = 46;
/// Offset of `bg_used_dirs_count_hi` in a 64-bit block group descriptor.
const BG_USED_DIRS_HI_OFFSET: usize = 48;
/// Offset of `bg_itable_unused_hi` in a 64-bit block group descriptor.
const BG_ITABLE_UNUSED_HI_OFFSET: usize = 50;
/// Offset of the high block bitmap checksum field.
const BG_BLOCK_BITMAP_CSUM_HI_OFFSET: usize = 56;
/// Offset of the high inode bitmap checksum field.
const BG_INODE_BITMAP_CSUM_HI_OFFSET: usize = 58;

/// Builds a block-group descriptor field offset.
const fn disk_offset(offset: usize) -> DiskOffset {
    DiskOffset::new(offset)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Whether an allocation bitmap has an authoritative on-disk image.
pub(crate) enum AllocationBitmapInitialization {
    /// The bitmap block is authoritative and must be read from disk.
    Initialized,
    /// The bitmap must be derived from block-group geometry before it is used.
    Uninitialized,
}

/// Allocation domain whose address, checksum fields and bit count belong to a descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AllocationBitmapKind {
    /// Allocation clusters.
    Block,
    /// Inode slots.
    Inode,
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Decoded block group descriptor backed by its writable raw bytes.
pub(crate) struct BlockGroupDescriptor {
    /// Absolute byte offset of this descriptor in the descriptor table.
    offset: ByteOffset,
    /// Raw descriptor bytes kept as the single writable representation.
    bytes: Vec<u8>,
    /// Block bitmap address decoded from the descriptor layout.
    block_bitmap: BlockAddress,
    /// Inode bitmap address decoded from the descriptor layout.
    inode_bitmap: BlockAddress,
    /// First inode-table block decoded from the descriptor layout.
    inode_table: BlockAddress,
    /// Free cluster count materialized from low/high descriptor fields.
    free_clusters_count: u32,
    /// Free inode count materialized from low/high descriptor fields.
    free_inodes_count: u32,
    /// Directory inode count used by allocation policy.
    used_dirs_count: u32,
    /// Unused inode-table tail count mirrored into the descriptor.
    itable_unused_count: u32,
    /// Initialization state of the block allocation bitmap.
    block_bitmap_initialization: AllocationBitmapInitialization,
    /// Initialization state of the inode allocation bitmap.
    inode_bitmap_initialization: AllocationBitmapInitialization,
}

impl BlockGroupDescriptor {
    /// Reads and authenticates one initialized bitmap before its bits can grant allocation.
    /// Uninitialized bitmaps must instead be derived from filesystem geometry.
    /// # Errors
    /// Returns I/O, allocation, invalid initialization, or checksum failures.
    pub(crate) fn read_bitmap<'read>(
        &self,
        reader: &'read mut OperationDevice<'_>,
        superblock: &Superblock,
        kind: AllocationBitmapKind,
    ) -> Result<Cow<'read, [u8]>> {
        self.read_bitmap_with(superblock, kind, |block, _| {
            reader.read_metadata_block(block, superblock.block_size())
        })
    }

    /// Verifies a complete initialized allocation bitmap before a read-only inspection.
    /// The inspector cannot retain a borrow of the completed bytes.
    /// # Errors
    /// Propagates bitmap admission, storage, checksum or inspection failures.
    pub(crate) fn inspect_bitmap<T>(
        &self,
        reader: &mut OperationDevice<'_>,
        superblock: &Superblock,
        kind: AllocationBitmapKind,
        inspect: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        let bytes = self.read_bitmap_with(superblock, kind, move |block, length| {
            reader.read_metadata_for_inspection(length, || superblock.block_size().offset_of(block))
        })?;
        inspect(bytes.as_ref())
    }

    /// Fills one full allocation bitmap in scratch usable only after successful verification.
    /// # Errors
    /// Returns size, bitmap admission, storage, suspension or checksum failures.
    pub(crate) fn read_block_bitmap_into(
        &self,
        reader: &mut OperationDevice<'_>,
        superblock: &Superblock,
        output: &mut [u8],
    ) -> Result<()> {
        self.read_bitmap_with(superblock, AllocationBitmapKind::Block, |block, length| {
            if output.len() != length {
                return Err(Error::DeviceRange);
            }
            reader.read_metadata_uncached(superblock.block_size().offset_of(block)?, output)?;
            Ok(output)
        })?;
        Ok(())
    }

    /// The mount scan needs a private copy only once the exact lower read has completed.
    /// # Errors
    /// Returns bitmap admission, storage, suspension, allocation or checksum failures.
    pub(crate) fn read_mount_bitmap(
        &self,
        reader: &mut OperationDevice<'_>,
        superblock: &Superblock,
        kind: AllocationBitmapKind,
    ) -> Result<Vec<u8>> {
        self.read_bitmap_with(superblock, kind, |block, length| {
            reader.read_copied_mount_window(superblock.block_size().offset_of(block)?, length)
        })
    }

    /// Admits the descriptor-selected bitmap and verifies it after the full-block read.
    /// # Errors
    /// Rejects uninitialized images and propagates read and checksum failures.
    fn read_bitmap_with<B: AsRef<[u8]>>(
        &self,
        superblock: &Superblock,
        kind: AllocationBitmapKind,
        read: impl FnOnce(BlockAddress, usize) -> Result<B>,
    ) -> Result<B> {
        let (block, initialization, bits, low, high) = match kind {
            AllocationBitmapKind::Block => (
                self.block_bitmap,
                self.block_bitmap_initialization,
                superblock.clusters_per_group().as_u32(),
                BG_BLOCK_BITMAP_CSUM_LO_OFFSET,
                BG_BLOCK_BITMAP_CSUM_HI_OFFSET,
            ),
            AllocationBitmapKind::Inode => (
                self.inode_bitmap,
                self.inode_bitmap_initialization,
                superblock.inodes_per_group().as_u32(),
                BG_INODE_BITMAP_CSUM_LO_OFFSET,
                BG_INODE_BITMAP_CSUM_HI_OFFSET,
            ),
        };
        if initialization != AllocationBitmapInitialization::Initialized {
            return Err(Error::InvalidSuperblock);
        }
        let length = usize::try_from(superblock.block_size().bytes())
            .map_err(|_| Error::ArithmeticOverflow)?;
        let image = read(block, length)?;
        let bytes = image.as_ref();
        if bytes.len() != length {
            return Err(Error::DeviceIo);
        }
        if superblock.descriptor_checksum() == BlockGroupDescriptorChecksum::MetadataCrc32c {
            let mut actual = bitmap_checksum(superblock, bytes, bits)?;
            let mut expected = u32::from(le_u16(&self.bytes, disk_offset(low))?);
            if superblock.descriptor_layout().has_high_fields() {
                expected |= u32::from(le_u16(&self.bytes, disk_offset(high))?) << 16;
            } else {
                actual &= u32::from(u16::MAX);
            }
            if actual != expected {
                return Err(Error::ChecksumMismatch);
            }
        }
        Ok(image)
    }

    /// Reads, verifies, and decodes a descriptor for one block group.
    /// # Errors
    ///
    /// Returns an error when the group is outside the mounted geometry, descriptor I/O fails, the
    /// descriptor checksum is invalid, or any descriptor field is truncated.
    pub(crate) fn read_from(
        reader: &mut OperationDevice<'_>,
        superblock: &Superblock,
        group: BlockGroupId,
    ) -> Result<Self> {
        if group.as_u32() >= superblock.block_group_count().as_u32() {
            return Err(Error::InvalidSuperblock);
        }
        let offset =
            descriptor_offset(superblock.block_size(), superblock.descriptor_size(), group)?;
        // A filesystem block contains multiple descriptors. Retaining that completed read in
        // the operation transcript lets sequential scans reuse it without changing checksum scope.
        let block_bytes = u64::from(superblock.block_size().bytes());
        let within_block = offset
            .get()
            .checked_rem(block_bytes)
            .ok_or(Error::InvalidSuperblock)?;
        let block_offset = ByteOffset::new(
            offset
                .get()
                .checked_sub(within_block)
                .ok_or(Error::ArithmeticOverflow)?,
        );
        let start = usize::try_from(within_block).map_err(|_| Error::ArithmeticOverflow)?;
        let end = start
            .checked_add(usize::from(superblock.descriptor_size().as_u16()))
            .ok_or(Error::ArithmeticOverflow)?;
        let bytes = if let Some(bytes) =
            reader.read_descriptor_range(block_offset, superblock.block_size(), start..end)?
        {
            bytes
        } else {
            let mut block = memory::repeated_vec(
                0_u8,
                usize::try_from(block_bytes).map_err(|_| Error::ArithmeticOverflow)?,
            )?;
            reader.read_metadata_exact_at(block_offset, &mut block)?;
            memory::copied_slice(block.get(start..end).ok_or(Error::InvalidSuperblock)?)?
        };
        verify_block_group_descriptor_checksum(superblock, group, &bytes)?;
        let block_bitmap = descriptor_block_address(
            &bytes,
            BG_BLOCK_BITMAP_LO_OFFSET,
            BG_BLOCK_BITMAP_HI_OFFSET,
            superblock.descriptor_layout(),
        )?;
        let inode_bitmap = descriptor_block_address(
            &bytes,
            BG_INODE_BITMAP_LO_OFFSET,
            BG_INODE_BITMAP_HI_OFFSET,
            superblock.descriptor_layout(),
        )?;
        let inode_table = descriptor_block_address(
            &bytes,
            BG_INODE_TABLE_LO_OFFSET,
            BG_INODE_TABLE_HI_OFFSET,
            superblock.descriptor_layout(),
        )?;
        let free_clusters_count = descriptor_count(
            &bytes,
            BG_FREE_BLOCKS_LO_OFFSET,
            BG_FREE_BLOCKS_HI_OFFSET,
            superblock.descriptor_layout(),
        )?;
        let free_inodes_count = descriptor_count(
            &bytes,
            BG_FREE_INODES_LO_OFFSET,
            BG_FREE_INODES_HI_OFFSET,
            superblock.descriptor_layout(),
        )?;
        let used_dirs_count = descriptor_count(
            &bytes,
            BG_USED_DIRS_LO_OFFSET,
            BG_USED_DIRS_HI_OFFSET,
            superblock.descriptor_layout(),
        )?;
        let itable_unused_count = descriptor_count(
            &bytes,
            BG_ITABLE_UNUSED_LO_OFFSET,
            BG_ITABLE_UNUSED_HI_OFFSET,
            superblock.descriptor_layout(),
        )?;
        let flags = le_u16(&bytes, disk_offset(BG_FLAGS_OFFSET))?;
        if flags & !BG_KNOWN_FLAGS != 0 {
            return Err(Error::InvalidSuperblock);
        }
        Ok(Self {
            offset,
            bytes,
            block_bitmap,
            inode_bitmap,
            inode_table,
            free_clusters_count,
            free_inodes_count,
            used_dirs_count,
            itable_unused_count,
            block_bitmap_initialization: bitmap_initialization(superblock, flags, BG_BLOCK_UNINIT),
            inode_bitmap_initialization: bitmap_initialization(superblock, flags, BG_INODE_UNINIT),
        })
    }

    /// Moves the descriptor-table offset and mutated bytes into the write plan.
    pub(crate) fn into_write_parts(self) -> (ByteOffset, Vec<u8>) {
        (self.offset, self.bytes)
    }

    /// Returns the descriptor-table offset that must be rewritten after mutation.
    #[cfg(test)]
    pub(crate) const fn offset(&self) -> ByteOffset {
        self.offset
    }

    /// Returns raw descriptor bytes with all in-memory mutations applied.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the block bitmap address.
    pub(crate) const fn block_bitmap(&self) -> BlockAddress {
        self.block_bitmap
    }

    /// Returns the inode bitmap address.
    pub(crate) const fn inode_bitmap(&self) -> BlockAddress {
        self.inode_bitmap
    }

    /// Returns the first inode table block address.
    pub(crate) const fn inode_table(&self) -> BlockAddress {
        self.inode_table
    }

    /// Reuses a verified descriptor for a slot selected by its inode bitmap.
    /// # Errors
    /// Rejects a group outside the geometry or a different descriptor-table entry.
    pub(crate) fn inode_table_for_group(
        &self,
        superblock: &Superblock,
        group: BlockGroupId,
    ) -> Result<BlockAddress> {
        if group.as_u32() >= superblock.block_group_count().as_u32()
            || self.offset
                != descriptor_offset(superblock.block_size(), superblock.descriptor_size(), group)?
        {
            return Err(Error::InvalidSuperblock);
        }
        Ok(self.inode_table)
    }

    /// Returns whether the block allocation bitmap is authoritative on disk.
    pub(crate) const fn block_bitmap_initialization(&self) -> AllocationBitmapInitialization {
        self.block_bitmap_initialization
    }

    /// Returns whether the inode allocation bitmap is authoritative on disk.
    pub(crate) const fn inode_bitmap_initialization(&self) -> AllocationBitmapInitialization {
        self.inode_bitmap_initialization
    }

    /// Returns the decoded free cluster count.
    pub(crate) const fn free_clusters_count(&self) -> u32 {
        self.free_clusters_count
    }

    /// Returns the decoded free inode count.
    pub(crate) const fn free_inodes_count(&self) -> u32 {
        self.free_inodes_count
    }

    /// Applies a free-cluster accounting delta and refreshes the descriptor checksum.
    /// # Errors
    ///
    /// Returns an error when the delta underflows or overflows the free-cluster count, the count
    /// fields cannot be written, or checksum refresh fails.
    pub(crate) fn apply_free_clusters_delta(
        &mut self,
        delta: FreeClusterDelta,
        superblock: &Superblock,
        group: BlockGroupId,
    ) -> Result<()> {
        let raw_delta = i32::try_from(delta.as_i64()).map_err(|_| Error::ArithmeticOverflow)?;
        let updated = if raw_delta.is_negative() {
            self.free_clusters_count
                .checked_sub(raw_delta.unsigned_abs())
                .ok_or(Error::InvalidSuperblock)?
        } else {
            self.free_clusters_count
                .checked_add(u32::try_from(raw_delta).map_err(|_| Error::ArithmeticOverflow)?)
                .ok_or(Error::ArithmeticOverflow)?
        };
        write_descriptor_count(
            &mut self.bytes,
            BG_FREE_BLOCKS_LO_OFFSET,
            BG_FREE_BLOCKS_HI_OFFSET,
            updated,
            superblock.descriptor_layout(),
        )?;
        self.free_clusters_count = updated;
        write_block_group_descriptor_checksum(superblock, group, &mut self.bytes)?;
        Ok(())
    }

    /// Applies a free-inode accounting delta and refreshes the descriptor checksum.
    /// # Errors
    ///
    /// Returns an error when the delta underflows or overflows the free-inode count, the count fields
    /// cannot be written, or checksum refresh fails.
    pub(crate) fn apply_free_inodes_delta(
        &mut self,
        delta: i64,
        superblock: &Superblock,
        group: BlockGroupId,
    ) -> Result<()> {
        let updated = apply_u32_delta(self.free_inodes_count, delta)?;
        write_descriptor_count(
            &mut self.bytes,
            BG_FREE_INODES_LO_OFFSET,
            BG_FREE_INODES_HI_OFFSET,
            updated,
            superblock.descriptor_layout(),
        )?;
        self.free_inodes_count = updated;
        write_block_group_descriptor_checksum(superblock, group, &mut self.bytes)
    }

    /// Applies a directory-count delta and refreshes the descriptor checksum.
    /// # Errors
    ///
    /// Returns an error when the delta underflows or overflows the used-directory count, the count
    /// fields cannot be written, or checksum refresh fails.
    pub(crate) fn apply_used_dirs_delta(
        &mut self,
        delta: i64,
        superblock: &Superblock,
        group: BlockGroupId,
    ) -> Result<()> {
        let updated = apply_u32_delta(self.used_dirs_count, delta)?;
        write_descriptor_count(
            &mut self.bytes,
            BG_USED_DIRS_LO_OFFSET,
            BG_USED_DIRS_HI_OFFSET,
            updated,
            superblock.descriptor_layout(),
        )?;
        self.used_dirs_count = updated;
        write_block_group_descriptor_checksum(superblock, group, &mut self.bytes)
    }

    /// Recomputes the block bitmap checksum fields for this group.
    /// # Errors
    ///
    /// Returns an error when the block bitmap checksum fields or descriptor checksum cannot be
    /// rewritten.
    pub(crate) fn refresh_block_bitmap_checksum(
        &mut self,
        superblock: &Superblock,
        group: BlockGroupId,
        bitmap: &[u8],
    ) -> Result<()> {
        self.refresh_bitmap_checksum(
            superblock,
            group,
            bitmap,
            superblock.clusters_per_group().as_u32(),
            BG_BLOCK_BITMAP_CSUM_LO_OFFSET,
            BG_BLOCK_BITMAP_CSUM_HI_OFFSET,
        )
    }

    /// Whether a verified, unchanged inode bitmap would preserve the descriptor's unused tail.
    /// Keep the ordinary refresh path if the comparison cannot be established.
    pub(crate) fn inode_bitmap_tail_matches(&self, superblock: &Superblock, bitmap: &[u8]) -> bool {
        unused_inode_tail(superblock, bitmap).is_ok_and(|unused| unused == self.itable_unused_count)
    }

    /// Recomputes inode-bitmap-derived descriptor metadata for this group.
    /// # Errors
    ///
    /// Returns an error when the inode bitmap is truncated or the unused-tail count, bitmap
    /// checksum, or descriptor checksum cannot be rewritten.
    pub(crate) fn refresh_inode_bitmap_metadata(
        &mut self,
        superblock: &Superblock,
        group: BlockGroupId,
        bitmap: &[u8],
    ) -> Result<()> {
        let unused = unused_inode_tail(superblock, bitmap)?;
        write_descriptor_count(
            &mut self.bytes,
            BG_ITABLE_UNUSED_LO_OFFSET,
            BG_ITABLE_UNUSED_HI_OFFSET,
            unused,
            superblock.descriptor_layout(),
        )?;
        self.itable_unused_count = unused;
        self.refresh_bitmap_checksum(
            superblock,
            group,
            bitmap,
            superblock.inodes_per_group().as_u32(),
            BG_INODE_BITMAP_CSUM_LO_OFFSET,
            BG_INODE_BITMAP_CSUM_HI_OFFSET,
        )?;
        write_block_group_descriptor_checksum(superblock, group, &mut self.bytes)
    }

    /// Clears `BG_BLOCK_UNINIT` in the staged descriptor and refreshes its checksum. An
    /// already initialized block bitmap needs no descriptor edit here.
    /// # Errors
    ///
    /// Clearing the flag can fail. The byte image and in-memory state are updated before
    /// checksum refresh, so a checksum error does not roll back that change.
    pub(crate) fn initialize_block_bitmap(
        &mut self,
        superblock: &Superblock,
        group: BlockGroupId,
    ) -> Result<()> {
        if self.block_bitmap_initialization == AllocationBitmapInitialization::Initialized {
            return Ok(());
        }
        clear_descriptor_flag(&mut self.bytes, BG_BLOCK_UNINIT)?;
        self.block_bitmap_initialization = AllocationBitmapInitialization::Initialized;
        write_block_group_descriptor_checksum(superblock, group, &mut self.bytes)
    }

    /// Clears `BG_INODE_UNINIT` in the staged descriptor and refreshes its checksum. An
    /// already initialized inode bitmap needs no descriptor edit here.
    /// # Errors
    ///
    /// Clearing the flag can fail. The byte image and in-memory state are updated before
    /// checksum refresh, so a checksum error does not roll back that change.
    pub(crate) fn initialize_inode_bitmap(
        &mut self,
        superblock: &Superblock,
        group: BlockGroupId,
    ) -> Result<()> {
        if self.inode_bitmap_initialization == AllocationBitmapInitialization::Initialized {
            return Ok(());
        }
        clear_descriptor_flag(&mut self.bytes, BG_INODE_UNINIT)?;
        self.inode_bitmap_initialization = AllocationBitmapInitialization::Initialized;
        write_block_group_descriptor_checksum(superblock, group, &mut self.bytes)
    }

    /// Writes a metadata CRC32C bitmap checksum and refreshes the descriptor checksum.
    /// # Errors
    ///
    /// Returns an error when the checksum cannot be split into descriptor fields or the descriptor
    /// checksum cannot be refreshed.
    fn refresh_bitmap_checksum(
        &mut self,
        superblock: &Superblock,
        group: BlockGroupId,
        bitmap: &[u8],
        bitmap_bits: u32,
        lo_offset: usize,
        hi_offset: usize,
    ) -> Result<()> {
        if superblock.descriptor_checksum() != BlockGroupDescriptorChecksum::MetadataCrc32c {
            return Ok(());
        }
        let checksum = bitmap_checksum(superblock, bitmap, bitmap_bits)?;
        put_le_u16(
            &mut self.bytes,
            disk_offset(lo_offset),
            u16::try_from(checksum & u32::from(u16::MAX)).map_err(|_| Error::ArithmeticOverflow)?,
        )?;
        if superblock.descriptor_layout().has_high_fields() {
            put_le_u16(
                &mut self.bytes,
                disk_offset(hi_offset),
                u16::try_from(checksum >> 16).map_err(|_| Error::ArithmeticOverflow)?,
            )?;
        }
        write_block_group_descriptor_checksum(superblock, group, &mut self.bytes)
    }
}

/// Decodes one bitmap's initialization state from the shared descriptor flags. The flags are defined
/// only alongside descriptor checksums; without them the stored bitmap is the sole record of which
/// slots are in use.
fn bitmap_initialization(
    superblock: &Superblock,
    flags: u16,
    uninitialized_flag: u16,
) -> AllocationBitmapInitialization {
    if flags & uninitialized_flag == 0
        || superblock.descriptor_checksum() == BlockGroupDescriptorChecksum::None
    {
        AllocationBitmapInitialization::Initialized
    } else {
        AllocationBitmapInitialization::Uninitialized
    }
}

/// Clears one descriptor flag while preserving all unrelated descriptor state.
/// # Errors
///
/// Returns an error when the descriptor flag field is truncated.
fn clear_descriptor_flag(bytes: &mut [u8], flag: u16) -> Result<()> {
    let flags = le_u16(bytes, disk_offset(BG_FLAGS_OFFSET))?;
    put_le_u16(bytes, disk_offset(BG_FLAGS_OFFSET), flags & !flag)
}

/// Writes the active block group descriptor checksum into the raw descriptor.
/// # Errors
///
/// Returns an error when the descriptor checksum cannot be computed or written to the checksum
/// field.
pub(crate) fn write_block_group_descriptor_checksum(
    superblock: &Superblock,
    group: BlockGroupId,
    bytes: &mut [u8],
) -> Result<()> {
    if superblock.descriptor_checksum() == BlockGroupDescriptorChecksum::None {
        return Ok(());
    }
    let checksum = block_group_descriptor_checksum(superblock, group, bytes)?;
    put_le_u16(bytes, disk_offset(DescriptorChecksumSeed::OFFSET), checksum)
}

/// Verifies the block group descriptor checksum selected by the superblock.
/// # Errors
///
/// Returns an error when the stored checksum field cannot be read or the computed checksum does not
/// match it.
fn verify_block_group_descriptor_checksum(
    superblock: &Superblock,
    group: BlockGroupId,
    bytes: &[u8],
) -> Result<()> {
    if superblock.descriptor_checksum() == BlockGroupDescriptorChecksum::None {
        return Ok(());
    }
    let expected = le_u16(bytes, disk_offset(DescriptorChecksumSeed::OFFSET))?;
    if block_group_descriptor_checksum(superblock, group, bytes)? == expected {
        Ok(())
    } else {
        Err(Error::ChecksumMismatch)
    }
}

/// Value of `bg_itable_unused` for one inode bitmap. The field is defined only alongside descriptor
/// checksums; without them a nonzero value marks the descriptor as inconsistent.
/// # Errors
/// Returns an error when the bitmap is shorter than the group's inode count.
fn unused_inode_tail(superblock: &Superblock, bitmap: &[u8]) -> Result<u32> {
    if superblock.descriptor_checksum() == BlockGroupDescriptorChecksum::None {
        return Ok(0);
    }
    trailing_unused_inode_count(bitmap, superblock.inodes_per_group().as_u32())
}

/// Seed selected from the filesystem features before checking one complete group descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescriptorChecksumSeed {
    /// Legacy descriptors omit the checksum field from CRC16.
    Gdt(FilesystemUuid),
    /// Metadata checksums cover two zero bytes in place of the stored value.
    Metadata(u32),
}

impl DescriptorChecksumSeed {
    /// Start of the little-endian checksum in both descriptor widths.
    pub const OFFSET: usize = 30;

    /// Covers exactly one descriptor, including any extended fields.
    /// # Errors
    /// Rejects a descriptor truncated before the end of its checksum field.
    pub fn compute(self, group: BlockGroupId, descriptor: &[u8]) -> Result<u16> {
        let (head, rest) = descriptor
            .split_at_checked(Self::OFFSET)
            .ok_or(Error::TruncatedStructure)?;
        let tail = rest.get(2..).ok_or(Error::TruncatedStructure)?;
        let number = group.as_u32().to_le_bytes();
        Ok(match self {
            Self::Gdt(uuid) => {
                let parts: [&[u8]; 4] = [&uuid.bytes(), &number, head, tail];
                parts.into_iter().fold(u16::MAX, crc16)
            }
            Self::Metadata(seed) => {
                let parts: [&[u8]; 4] = [&number, head, &[0; 2], tail];
                let [low, high, ..] = parts.into_iter().fold(seed, crc32c).to_le_bytes();
                u16::from_le_bytes([low, high])
            }
        })
    }
}

/// Computes the descriptor checksum using the validated checksum mode.
/// # Errors
///
/// Returns an error when the selected checksum algorithm cannot slice the descriptor around the
/// checksum field.
fn block_group_descriptor_checksum(
    superblock: &Superblock,
    group: BlockGroupId,
    bytes: &[u8],
) -> Result<u16> {
    match superblock.descriptor_checksum() {
        BlockGroupDescriptorChecksum::None => Ok(0),
        BlockGroupDescriptorChecksum::GdtCrc16 => {
            DescriptorChecksumSeed::Gdt(superblock.uuid()).compute(group, bytes)
        }
        BlockGroupDescriptorChecksum::MetadataCrc32c => {
            DescriptorChecksumSeed::Metadata(superblock.checksum_seed().as_u32())
                .compute(group, bytes)
        }
    }
}

/// Computes the absolute byte offset of one descriptor table entry.
/// # Errors
///
/// Returns an error when the descriptor table byte offset overflows the device offset range.
fn descriptor_offset(
    block_size: BlockSize,
    descriptor_size: BlockGroupDescriptorSize,
    group: BlockGroupId,
) -> Result<ByteOffset> {
    let bgdt_start_block = Superblock::primary_block(block_size)
        .get()
        .checked_add(1)
        .ok_or(Error::ArithmeticOverflow)?;
    let table_offset = block_size
        .offset_of(BlockAddress::new(bgdt_start_block))?
        .get();
    let descriptor_offset = u64::from(group.as_u32())
        .checked_mul(u64::from(descriptor_size.as_u16()))
        .ok_or(Error::ArithmeticOverflow)?;
    Ok(ByteOffset::new(
        table_offset
            .checked_add(descriptor_offset)
            .ok_or(Error::ArithmeticOverflow)?,
    ))
}

/// Combines low and optional high descriptor fields into a block address.
/// # Errors
///
/// Returns an error when either block-address field is outside the supplied descriptor bytes.
fn descriptor_block_address(
    bytes: &[u8],
    lo_offset: usize,
    hi_offset: usize,
    layout: BlockGroupDescriptorLayout,
) -> Result<BlockAddress> {
    let low = u64::from(le_u32(bytes, disk_offset(lo_offset))?);
    let high = if layout.has_high_fields() {
        u64::from(le_u32(bytes, disk_offset(hi_offset))?)
    } else {
        0
    };
    Ok(BlockAddress::new((high << 32) | low))
}

/// Combines low and optional high descriptor fields into a 32-bit count.
/// # Errors
///
/// Returns an error when either count field is outside the supplied descriptor bytes.
fn descriptor_count(
    bytes: &[u8],
    lo_offset: usize,
    hi_offset: usize,
    layout: BlockGroupDescriptorLayout,
) -> Result<u32> {
    let low = u32::from(le_u16(bytes, disk_offset(lo_offset))?);
    let high = if layout.has_high_fields() {
        u32::from(le_u16(bytes, disk_offset(hi_offset))?)
    } else {
        0
    };
    Ok((high << 16) | low)
}

/// Splits a 32-bit count across the low and optional high descriptor fields.
/// # Errors
///
/// Returns an error when the layout cannot record `value` or either count field cannot be written
/// to the supplied descriptor bytes; the descriptor bytes are unchanged on a range failure.
fn write_descriptor_count(
    bytes: &mut [u8],
    lo_offset: usize,
    hi_offset: usize,
    value: u32,
    layout: BlockGroupDescriptorLayout,
) -> Result<()> {
    if value > layout.max_group_count() {
        return Err(Error::ArithmeticOverflow);
    }
    put_le_u16(
        bytes,
        disk_offset(lo_offset),
        u16::try_from(value & u32::from(u16::MAX)).map_err(|_| Error::ArithmeticOverflow)?,
    )?;
    if layout.has_high_fields() {
        put_le_u16(
            bytes,
            disk_offset(hi_offset),
            u16::try_from(value >> 16).map_err(|_| Error::ArithmeticOverflow)?,
        )?;
    }
    Ok(())
}

/// Applies a signed accounting delta without underflowing the descriptor count.
/// # Errors
///
/// Returns an error when `delta` is outside `u32` bounds or applying it would underflow or overflow
/// the descriptor count.
fn apply_u32_delta(current: u32, delta: i64) -> Result<u32> {
    if delta.is_negative() {
        current
            .checked_sub(
                u32::try_from(delta.unsigned_abs()).map_err(|_| Error::ArithmeticOverflow)?,
            )
            .ok_or(Error::InvalidSuperblock)
    } else {
        current
            .checked_add(u32::try_from(delta).map_err(|_| Error::ArithmeticOverflow)?)
            .ok_or(Error::ArithmeticOverflow)
    }
}

/// Computes the metadata checksum over the bitmap's semantic byte domain.
/// # Errors
///
/// Propagates the range and byte-alignment checks of `bitmap_payload`. Padding beyond
/// that payload is not included in the CRC32C.
fn bitmap_checksum(superblock: &Superblock, bitmap: &[u8], bitmap_bits: u32) -> Result<u32> {
    let payload = bitmap_payload(bitmap, bitmap_bits)?;
    Ok(crc32c(superblock.checksum_seed().as_u32(), payload))
}

/// Returns the authoritative bytes for one allocation bitmap's semantic bit domain.
/// # Errors
///
/// Requires a whole number of bytes representable as `usize` and a bitmap containing
/// at least that many bytes.
fn bitmap_payload(bitmap: &[u8], bitmap_bits: u32) -> Result<&[u8]> {
    if bitmap_bits.checked_rem(8) != Some(0) {
        return Err(Error::InvalidSuperblock);
    }
    let bitmap_bytes = usize::try_from(
        bitmap_bits
            .checked_div(8)
            .ok_or(Error::ArithmeticOverflow)?,
    )
    .map_err(|_| Error::ArithmeticOverflow)?;
    bitmap.get(..bitmap_bytes).ok_or(Error::TruncatedStructure)
}

/// Counts free inode slots after the highest allocated inode in a group.
/// # Errors
///
/// Returns an error when the inode bitmap's semantic byte domain is invalid or truncated.
fn trailing_unused_inode_count(bitmap: &[u8], bitmap_bits: u32) -> Result<u32> {
    let payload = bitmap_payload(bitmap, bitmap_bits)?;
    for bit in (0..bitmap_bits).rev() {
        let byte_index = usize::try_from(bit / 8).map_err(|_| Error::ArithmeticOverflow)?;
        let byte = *payload.get(byte_index).ok_or(Error::TruncatedStructure)?;
        if byte & (1_u8 << (bit % 8)) != 0 {
            return bitmap_bits
                .checked_sub(bit.checked_add(1).ok_or(Error::ArithmeticOverflow)?)
                .ok_or(Error::ArithmeticOverflow);
        }
    }
    Ok(bitmap_bits)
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
        AllocationBitmapInitialization, BG_BLOCK_UNINIT, BG_FLAGS_OFFSET, BG_INODE_UNINIT,
        BG_ITABLE_UNUSED_LO_OFFSET, BlockGroupDescriptor, write_block_group_descriptor_checksum,
    };
    use super::{
        BG_FREE_INODES_HI_OFFSET, BG_FREE_INODES_LO_OFFSET, BlockGroupDescriptorLayout,
        descriptor_count, write_descriptor_count,
    };
    use crate::disk::block::{BlockAddress, ByteOffset, DeviceLength};
    use crate::disk::endian::{DiskOffset, le_u16, put_le_u16, put_le_u32};
    use crate::disk::storage::{OperationDevice, StorageTranscript};
    use crate::disk_format::superblock::{BlockGroupId, Superblock};
    use crate::error::{Error, Result};
    use crate::{CompletedStorageTransfer, StorageCompletion, StorageRequest, StorageTarget};

    #[test]
    fn descriptor_crc_covers_extensions_and_skips_the_stored_value() {
        let group = BlockGroupId::from_u32(5);
        let gdt = super::DescriptorChecksumSeed::Gdt(crate::FilesystemUuid::from_bytes([3; 16]));
        let metadata = super::DescriptorChecksumSeed::Metadata(0x1234_5678);
        assert_eq!(gdt.compute(group, &[9; 32]), Ok(0xcfb8));
        assert_eq!(gdt.compute(group, &[9; 64]), Ok(0x50f0));
        assert_eq!(metadata.compute(group, &[9; 32]), Ok(0x990c));
        assert_eq!(metadata.compute(group, &[9; 64]), Ok(0xdf99));
        assert_eq!(gdt.compute(group, &[9; 31]), Err(Error::TruncatedStructure));
    }

    /// Two 8 MiB groups of 1 KiB blocks, each with 128 inodes, whose descriptors start at byte 2048.
    /// # Errors
    /// Propagates field encoding and superblock admission failures.
    fn two_group_superblock(read_only_compatible: u32) -> Result<Superblock> {
        let mut primary = [0_u8; 1024];
        for (offset, value) in [
            (0, 256),
            (4, 16385),
            (20, 1),
            (32, 8192),
            (36, 8192),
            (40, 128),
            (76, 1),
            (84, 11),
            (96, 0x42),
            (100, read_only_compatible),
        ] {
            put_le_u32(&mut primary, DiskOffset::new(offset), value)?;
        }
        for (offset, value) in [(56, 0xef53), (58, 1), (88, 256)] {
            put_le_u16(&mut primary, DiskOffset::new(offset), value)?;
        }
        Superblock::parse_read_only(&primary)
    }

    #[test]
    fn stored_bitmaps_are_authoritative_without_descriptor_checksums() -> Result<()> {
        const TABLE: u64 = 2048;
        let group = BlockGroupId::from_u32(1);
        for (read_only_compatible, expected) in [
            (0, AllocationBitmapInitialization::Initialized),
            (0x10, AllocationBitmapInitialization::Uninitialized),
        ] {
            let superblock = two_group_superblock(read_only_compatible)?;
            let mut transcript = StorageTranscript::new(
                StorageTarget::Filesystem,
                DeviceLength::from_bytes(16385 * 1024),
            );
            let read = |transcript: &mut StorageTranscript| {
                BlockGroupDescriptor::read_from(
                    &mut OperationDevice::new(transcript),
                    &superblock,
                    group,
                )
            };
            assert_eq!(read(&mut transcript), Err(Error::OperationSuspended));
            let mut request = transcript.take_pending_request()?;
            let StorageRequest::Read { offset, buffer, .. } = &mut request else {
                return Err(Error::DeviceIo);
            };
            assert_eq!(offset.get(), TABLE);
            let entry = buffer.get_mut(32..64).ok_or(Error::DeviceRange)?;
            put_le_u16(
                entry,
                DiskOffset::new(BG_FLAGS_OFFSET),
                BG_INODE_UNINIT | BG_BLOCK_UNINIT,
            )?;
            write_block_group_descriptor_checksum(&superblock, group, entry)?;
            let size = request.byte_count();
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                size,
            ))?;
            let descriptor = read(&mut transcript)?;
            assert_eq!(descriptor.block_bitmap_initialization(), expected);
            assert_eq!(descriptor.inode_bitmap_initialization(), expected);
        }
        Ok(())
    }

    #[test]
    fn unused_inode_tails_are_recorded_only_alongside_descriptor_checksums() -> Result<()> {
        // 128 inodes per group with the first eleven allocated leave a tail of 117.
        for (read_only_compatible, tail) in [(0, 0), (0x10, 117)] {
            let superblock = two_group_superblock(read_only_compatible)?;
            let mut bitmap = [0xff_u8; 1024];
            for (byte, bits) in bitmap
                .iter_mut()
                .zip([0xff, 0x07].into_iter().chain([0; 14]))
            {
                *byte = bits;
            }
            for recorded in [0, 5, 117] {
                let mut bytes = alloc::vec![0; 32];
                put_le_u16(
                    &mut bytes,
                    DiskOffset::new(BG_ITABLE_UNUSED_LO_OFFSET),
                    recorded,
                )?;
                let mut descriptor = BlockGroupDescriptor {
                    offset: ByteOffset::new(2048),
                    bytes,
                    block_bitmap: BlockAddress::new(3),
                    inode_bitmap: BlockAddress::new(4),
                    inode_table: BlockAddress::new(5),
                    free_clusters_count: 0,
                    free_inodes_count: 117,
                    used_dirs_count: 0,
                    itable_unused_count: u32::from(recorded),
                    block_bitmap_initialization: AllocationBitmapInitialization::Initialized,
                    inode_bitmap_initialization: AllocationBitmapInitialization::Initialized,
                };
                assert_eq!(
                    descriptor.inode_bitmap_tail_matches(&superblock, &bitmap),
                    recorded == tail
                );
                descriptor.refresh_inode_bitmap_metadata(
                    &superblock,
                    BlockGroupId::from_u32(0),
                    &bitmap,
                )?;
                assert!(descriptor.inode_bitmap_tail_matches(&superblock, &bitmap));
                let (_, bytes) = descriptor.into_write_parts();
                assert_eq!(
                    le_u16(&bytes, DiskOffset::new(BG_ITABLE_UNUSED_LO_OFFSET))?,
                    tail
                );
            }
        }
        Ok(())
    }

    #[test]
    fn counts_beyond_the_descriptor_fields_are_refused_unchanged() -> Result<()> {
        for (layout, count, accepted) in [
            (BlockGroupDescriptorLayout::Standard32, 65535, true),
            (BlockGroupDescriptorLayout::Standard32, 65536, false),
            (BlockGroupDescriptorLayout::SixtyFourBit, 65536, true),
            (BlockGroupDescriptorLayout::SixtyFourBit, u32::MAX, true),
        ] {
            let mut bytes = [0x5a_u8; 64];
            let result = write_descriptor_count(
                &mut bytes,
                BG_FREE_INODES_LO_OFFSET,
                BG_FREE_INODES_HI_OFFSET,
                count,
                layout,
            );
            if accepted {
                assert_eq!(result, Ok(()));
                assert_eq!(
                    descriptor_count(
                        &bytes,
                        BG_FREE_INODES_LO_OFFSET,
                        BG_FREE_INODES_HI_OFFSET,
                        layout
                    )?,
                    count
                );
            } else {
                assert_eq!(result, Err(Error::ArithmeticOverflow));
                assert!(bytes.iter().all(|byte| *byte == 0x5a));
            }
        }
        Ok(())
    }
}
