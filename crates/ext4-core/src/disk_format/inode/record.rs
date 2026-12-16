//! Inode wire fields shared by parsing, replay and mutation.

use super::{Ext4Timestamp, InodeId, InodeRecordLayout};
use crate::disk::checksum::ext4_crc32c;
use crate::disk::endian::{DiskOffset, le_u16, le_u32, put_le_u16, put_le_u32};
use crate::disk_format::superblock::{MetadataChecksum, Superblock};
use crate::{Error, Result};

/// Offset of `i_mode` in an inode record.
pub(crate) const INODE_MODE_OFFSET: usize = 0;
/// Offset of `i_uid_lo` in an inode record.
pub(crate) const INODE_UID_LO_OFFSET: usize = 2;
/// Offset of `i_size_lo` in an inode record.
pub(crate) const INODE_SIZE_LO_OFFSET: usize = 4;
/// Offset of `i_atime` in an inode record.
pub(crate) const INODE_ATIME_OFFSET: usize = 8;
/// Offset of `i_ctime` in an inode record.
pub(crate) const INODE_CTIME_OFFSET: usize = 12;
/// Offset of `i_mtime` in an inode record.
pub(crate) const INODE_MTIME_OFFSET: usize = 16;
/// Offset of `i_dtime` in an inode record.
pub(crate) const INODE_DTIME_OFFSET: usize = 20;
/// Offset of `i_gid_lo` in an inode record.
pub(crate) const INODE_GID_LO_OFFSET: usize = 24;
/// Offset of `i_links_count` in an inode record.
pub(crate) const INODE_LINKS_COUNT_OFFSET: usize = 26;
/// Offset of `i_blocks_lo` in an inode record.
pub(crate) const INODE_BLOCKS_LO_OFFSET: usize = 28;
/// Offset of `i_flags` in an inode record.
pub(crate) const INODE_FLAGS_OFFSET: usize = 32;
/// Offset of `i_block` in an inode record.
pub(crate) const INODE_BLOCK_OFFSET: usize = 40;
/// Offset of `i_generation` in an inode record.
pub(crate) const INODE_GENERATION_OFFSET: usize = 100;
/// Offset of `i_file_acl_lo` in an inode record.
pub(crate) const INODE_FILE_ACL_LO_OFFSET: usize = 104;
/// Offset of `i_size_high` in an inode record.
pub(crate) const INODE_SIZE_HIGH_OFFSET: usize = 108;
/// Offset of `i_blocks_high` in an inode record.
pub(crate) const INODE_BLOCKS_HIGH_OFFSET: usize = 116;
/// Offset of `i_file_acl_high` in an inode record.
pub(crate) const INODE_FILE_ACL_HI_OFFSET: usize = 118;
/// Offset of `i_checksum_lo` in an inode record.
pub(crate) const INODE_CHECKSUM_LO_OFFSET: usize = 124;
/// Offset of `i_extra_isize` in an inode record.
pub(crate) const INODE_EXTRA_ISIZE_OFFSET: usize = 128;
/// Offset of `i_ctime_extra` in an inode record.
pub(crate) const INODE_CTIME_EXTRA_OFFSET: usize = 132;
/// Offset of `i_mtime_extra` in an inode record.
pub(crate) const INODE_MTIME_EXTRA_OFFSET: usize = 136;
/// Offset of `i_atime_extra` in an inode record.
pub(crate) const INODE_ATIME_EXTRA_OFFSET: usize = 140;
/// Offset of `i_crtime` in an inode record.
pub(crate) const INODE_CRTIME_OFFSET: usize = 144;
/// Offset of `i_crtime_extra` in an inode record.
pub(crate) const INODE_CRTIME_EXTRA_OFFSET: usize = 148;
/// Offset of i_projid in the declared extended inode fields.
pub(crate) const INODE_PROJECT_ID_OFFSET: usize = 156;
/// Offset of `i_uid_high` in an inode record.
pub(crate) const INODE_UID_HI_OFFSET: usize = 120;
/// Offset of `i_gid_high` in an inode record.
pub(crate) const INODE_GID_HI_OFFSET: usize = 122;
/// Offset of `i_checksum_hi` in an inode record.
pub(crate) const INODE_CHECKSUM_HI_OFFSET: usize = 130;
/// Minimum ext4 extra inode size required for checksum and creation-time fields.
pub(crate) const EXT4_INODE_MIN_EXTRA_ISIZE: u16 = 32;
/// Attribute inodes store the low reference count in the version word.
pub(crate) const INODE_VERSION_LO_OFFSET: usize = 36;
/// Each base field selects its own optional epoch extension.
#[derive(Clone, Copy)]
pub(crate) struct TimestampField {
    /// Signed seconds in the base inode or creation-time extension.
    base: usize,
    /// Optional epoch and nanoseconds.
    extra: usize,
}

impl TimestampField {
    /// Shares its base word with the value hash on EA inodes.
    pub(crate) const ACCESS: Self = Self {
        base: INODE_ATIME_OFFSET,
        extra: INODE_ATIME_EXTRA_OFFSET,
    };
    /// Content modification time, independent of metadata changes.
    pub(crate) const MODIFICATION: Self = Self {
        base: INODE_MTIME_OFFSET,
        extra: INODE_MTIME_EXTRA_OFFSET,
    };
    /// Inode status change time, including namespace and permission updates.
    pub(crate) const CHANGE: Self = Self {
        base: INODE_CTIME_OFFSET,
        extra: INODE_CTIME_EXTRA_OFFSET,
    };
    /// Both seconds and extension require space beyond the base inode.
    pub(crate) const CREATION: Self = Self {
        base: INODE_CRTIME_OFFSET,
        extra: INODE_CRTIME_EXTRA_OFFSET,
    };

    /// Never treats attribute bytes as an epoch extension.
    /// # Errors
    /// Rejects truncated seconds and invalid nanoseconds.
    pub(super) fn read(self, raw: &[u8], layout: InodeRecordLayout) -> Result<Ext4Timestamp> {
        let extension = layout
            .contains(self.extra, 4)
            .then(|| le_u32(raw, DiskOffset::new(self.extra)))
            .transpose()?;
        Ext4Timestamp::decode(le_u32(raw, DiskOffset::new(self.base))?, extension)
    }

    /// Creation time may be absent even on records with other extended fields.
    /// # Errors
    /// Rejects malformed layouts and seconds outside the available epoch range.
    pub(crate) fn write(self, raw: &mut [u8], time: Ext4Timestamp) -> Result<()> {
        let layout = InodeRecordLayout::parse(raw)?;
        if self.base >= INODE_EXTRA_ISIZE_OFFSET && !layout.contains(self.base, 4) {
            return Ok(());
        }
        let (seconds, extension) = time.encode(layout.contains(self.extra, 4))?;
        put_le_u32(raw, DiskOffset::new(self.base), seconds)?;
        if let Some(extension) = extension {
            put_le_u32(raw, DiskOffset::new(self.extra), extension)?;
        }
        Ok(())
    }
}
/// Calculates the inode CRC with only checksum fields excluded, preserving extra-isize.
/// # Errors
/// Returns an error for a truncated or out-of-range extra-inode layout.
fn checksum(raw: &[u8], id: InodeId, superblock: &Superblock) -> Result<(u32, bool)> {
    let high = InodeRecordLayout::parse(raw)?.contains(INODE_CHECKSUM_HI_OFFSET, 2);
    let seed = ext4_crc32c(
        superblock.checksum_seed().as_u32(),
        &id.as_u32().to_le_bytes(),
    );
    let seed = ext4_crc32c(
        seed,
        &le_u32(raw, DiskOffset::new(INODE_GENERATION_OFFSET))?.to_le_bytes(),
    );
    let mut checksum = ext4_crc32c(
        seed,
        raw.get(..INODE_CHECKSUM_LO_OFFSET)
            .ok_or(Error::TruncatedStructure)?,
    );
    checksum = ext4_crc32c(checksum, &[0, 0]);
    if high {
        checksum = ext4_crc32c(
            checksum,
            raw.get(INODE_CHECKSUM_LO_OFFSET + 2..INODE_CHECKSUM_HI_OFFSET)
                .ok_or(Error::TruncatedStructure)?,
        );
        checksum = ext4_crc32c(checksum, &[0, 0]);
        checksum = ext4_crc32c(
            checksum,
            raw.get(INODE_CHECKSUM_HI_OFFSET + 2..)
                .ok_or(Error::TruncatedStructure)?,
        );
    } else {
        checksum = ext4_crc32c(
            checksum,
            raw.get(INODE_CHECKSUM_LO_OFFSET + 2..)
                .ok_or(Error::TruncatedStructure)?,
        );
    }
    Ok((checksum, high))
}

/// Authenticates persisted inode bytes before interpreting ownership or storage.
/// # Errors
/// Returns a checksum mismatch or a malformed record error; no bytes are modified.
pub(crate) fn verify_checksum(raw: &[u8], id: InodeId, superblock: &Superblock) -> Result<()> {
    if superblock.metadata_checksum() != MetadataChecksum::Crc32c {
        return Ok(());
    }
    let (mut expected, high) = checksum(raw, id, superblock)?;
    let mut stored = u32::from(le_u16(raw, DiskOffset::new(INODE_CHECKSUM_LO_OFFSET))?);
    if high {
        stored |= u32::from(le_u16(raw, DiskOffset::new(INODE_CHECKSUM_HI_OFFSET))?) << 16;
    } else {
        expected &= u32::from(u16::MAX);
    }
    if stored == expected {
        Ok(())
    } else {
        Err(Error::ChecksumMismatch)
    }
}

/// Recomputes inode checksum fields when metadata checksums are enabled.
/// # Errors
///
/// Returns an error when checksum fields cannot be cleared or rewritten, or the generation seed
/// field is truncated.
pub(crate) fn refresh_checksum(raw: &mut [u8], id: InodeId, superblock: &Superblock) -> Result<()> {
    if superblock.metadata_checksum() != MetadataChecksum::Crc32c {
        return Ok(());
    }
    let (checksum, high) = checksum(raw, id, superblock)?;
    put_le_u16(
        raw,
        DiskOffset::new(INODE_CHECKSUM_LO_OFFSET),
        u16::try_from(checksum & u32::from(u16::MAX)).map_err(|_| Error::ArithmeticOverflow)?,
    )?;
    if high {
        put_le_u16(
            raw,
            DiskOffset::new(INODE_CHECKSUM_HI_OFFSET),
            u16::try_from(checksum >> 16).map_err(|_| Error::ArithmeticOverflow)?,
        )?;
    }
    Ok(())
}
