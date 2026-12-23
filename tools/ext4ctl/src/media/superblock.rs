//! Superblock fields as stored, with only the checks needed to locate other structures.
use super::{Media, damaged, field, join, le16, le32};
use core::num::NonZeroU32;
use std::io;

/// Size of the on-disk record.
const BYTES: usize = 1024;
/// Declares backups in at most two chosen groups.
pub const COMPAT_SPARSE_SUPER2: u32 = 0x200;
/// Declares a journal device instead of a filesystem.
pub const INCOMPAT_JOURNAL_DEV: u32 = 0x8;
/// Spreads group descriptors over their own groups.
const INCOMPAT_META_BG: u32 = 0x10;
/// Widens block numbers and permits larger descriptors.
const INCOMPAT_64BIT: u32 = 0x80;
/// Stores the checksum seed instead of deriving it from the UUID.
const INCOMPAT_CSUM_SEED: u32 = 0x2000;
/// Limits backups to group one and powers of three, five and seven.
const RO_SPARSE_SUPER: u32 = 0x1;
/// Checksums descriptors with the original CRC-16.
const RO_GDT_CSUM: u32 = 0x10;
/// Allocates clusters instead of single blocks.
const RO_BIGALLOC: u32 = 0x200;
/// Checksums every metadata structure.
const RO_METADATA_CSUM: u32 = 0x400;

/// One superblock copy with validated geometry. Every other field is reported as stored.
#[derive(Clone, Debug)]
pub struct Superblock {
    /// Complete on-disk record.
    raw: Vec<u8>,
    /// Block that holds this copy.
    location: u64,
    /// Filesystem block size in bytes.
    pub block_size: u32,
    /// Total filesystem blocks.
    pub blocks: u64,
    /// First block of the first group.
    pub first_data_block: u64,
    /// Blocks in every group except possibly the last.
    pub blocks_per_group: u32,
    /// Bits of one block bitmap in use.
    pub clusters_per_group: u32,
    /// Blocks for each block-bitmap bit.
    pub cluster_blocks: u32,
    /// Inodes in every group.
    pub inodes_per_group: u32,
    /// Inode record size in bytes.
    pub inode_size: u32,
    /// Group descriptor size in bytes.
    pub descriptor_size: u32,
    /// Number of groups.
    pub groups: u32,
}

/// Explicit copy selected by an operator.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Selection {
    /// Block number of the copy.
    pub block: Option<u64>,
    /// Block size used to interpret that number.
    pub block_size: Option<u32>,
}

impl Superblock {
    /// Reads the primary copy, or a backup whose block size is found by trial when omitted.
    /// # Errors
    /// Reports media without a superblock at the selected location and impossible geometry.
    pub fn read(media: &Media, selection: Selection) -> io::Result<Self> {
        let Some(block) = selection.block else {
            return Self::parse(media.read(1024, BYTES)?, None, selection.block_size);
        };
        let sizes = match selection.block_size {
            Some(size) => size..=size,
            None => 1024..=65536,
        };
        let mut size = *sizes.start();
        loop {
            let parsed = block
                .checked_mul(size.into())
                .ok_or_else(|| damaged("superblock location is out of range"))
                .and_then(|offset| media.read(offset, BYTES))
                .and_then(|raw| Self::parse(raw, Some(block), Some(size)));
            match (parsed, size.checked_mul(2)) {
                (Ok(superblock), _) => return Ok(superblock),
                (Err(_), Some(next)) if next <= *sizes.end() => size = next,
                (Err(error), _) => return Err(error),
            }
        }
    }

    /// # Errors
    /// Rejects a wrong magic number and any geometry that cannot address the groups.
    fn parse(raw: Vec<u8>, location: Option<u64>, expected: Option<u32>) -> io::Result<Self> {
        if le16(&raw, 0x38)? != 0xef53 {
            return Err(damaged("no ext4 superblock found"));
        }
        let block_size = match le32(&raw, 0x18)? {
            log @ 0..=6 => 1024_u32 << log,
            _ => return Err(damaged("invalid block size")),
        };
        if expected.is_some_and(|size| size != block_size) {
            return Err(damaged("superblock declares another block size"));
        }
        let incompatible = le32(&raw, 0x60)?;
        let wide = incompatible & INCOMPAT_64BIT != 0;
        let blocks = join(le32(&raw, 4)?, if wide { le32(&raw, 0x150)? } else { 0 });
        let first_data_block = u64::from(le32(&raw, 0x14)?);
        let blocks_per_group = le32(&raw, 0x20)?;
        let bigalloc = le32(&raw, 0x64)? & RO_BIGALLOC != 0;
        let cluster_blocks = match le32(&raw, 0x1c)?.checked_sub(le32(&raw, 0x18)?) {
            Some(ratio @ 0..=20) if bigalloc => 1_u32 << ratio,
            Some(0) => 1,
            _ if !bigalloc => 1,
            _ => return Err(damaged("invalid cluster size")),
        };
        let clusters_per_group = if bigalloc {
            le32(&raw, 0x24)?
        } else {
            blocks_per_group
        };
        let dynamic = le32(&raw, 0x4c)? != 0;
        let inode_size = if dynamic {
            u32::from(le16(&raw, 0x58)?)
        } else {
            128
        };
        let descriptor_size = if wide {
            u32::from(le16(&raw, 0xfe)?)
        } else {
            32
        };
        let journal_device = incompatible & INCOMPAT_JOURNAL_DEV != 0;
        let bits = block_size.saturating_mul(8);
        let covered = blocks
            .checked_sub(first_data_block)
            .filter(|covered| *covered != 0)
            .ok_or_else(|| damaged("invalid block count"))?;
        let groups = u64::from(blocks_per_group)
            .checked_sub(1)
            .and_then(|rounding| covered.checked_add(rounding))
            .and_then(|covered| covered.checked_div(blocks_per_group.into()))
            .and_then(|groups| u32::try_from(groups).ok())
            .ok_or_else(|| damaged("invalid group size"))?;
        if !journal_device
            && (clusters_per_group == 0
                || clusters_per_group > bits
                || clusters_per_group.checked_mul(cluster_blocks) != Some(blocks_per_group)
                || !inode_size.is_power_of_two()
                || !(128..=block_size).contains(&inode_size)
                || !descriptor_size.is_power_of_two()
                || !(32..=block_size).contains(&descriptor_size))
        {
            return Err(damaged("invalid group, inode or descriptor size"));
        }
        Ok(Self {
            location: location.unwrap_or_else(|| (block_size == 1024).into()),
            block_size,
            blocks,
            first_data_block,
            blocks_per_group,
            clusters_per_group,
            cluster_blocks,
            inodes_per_group: le32(&raw, 0x28)?,
            inode_size,
            descriptor_size,
            groups,
            raw,
        })
    }

    /// Reads one unscaled field at its format offset.
    /// # Errors
    /// Reports an offset outside the record.
    pub fn u16(&self, offset: usize) -> io::Result<u16> {
        le16(&self.raw, offset)
    }

    /// Reads one unscaled field at its format offset.
    /// # Errors
    /// Reports an offset outside the record.
    pub fn u32(&self, offset: usize) -> io::Result<u32> {
        le32(&self.raw, offset)
    }

    /// Reads one byte string at its format offset.
    /// # Errors
    /// Reports an offset outside the record.
    pub fn bytes<const N: usize>(&self, offset: usize) -> io::Result<[u8; N]> {
        field(&self.raw, offset)
    }

    /// Compatible, incompatible and read-only compatible feature bits, in this order.
    /// # Errors
    /// Reports a truncated record.
    pub fn features(&self) -> io::Result<[u32; 3]> {
        Ok([self.u32(0x5c)?, self.u32(0x60)?, self.u32(0x64)?])
    }

    /// Selects 64-bit block numbers.
    /// # Errors
    /// Reports a truncated record.
    pub fn wide(&self) -> io::Result<bool> {
        Ok(self.u32(0x60)? & INCOMPAT_64BIT != 0)
    }

    /// Selects metadata checksums and returns their seed.
    /// # Errors
    /// Reports a truncated record.
    pub fn checksum_seed(&self) -> io::Result<Option<u32>> {
        if self.u32(0x64)? & RO_METADATA_CSUM == 0 {
            return Ok(None);
        }
        let derived = ext4_checksum::crc32c(u32::MAX, &self.bytes::<16>(0x68)?);
        Ok(Some(self.stored_seed()?.unwrap_or(derived)))
    }

    /// Reports whether group descriptors carry a checksum of either kind.
    /// # Errors
    /// Reports a truncated record.
    pub fn descriptor_checksums(&self) -> io::Result<bool> {
        Ok(self.u32(0x64)? & (RO_METADATA_CSUM | RO_GDT_CSUM) != 0)
    }

    /// Seed stored independently of the UUID.
    /// # Errors
    /// Reports a truncated record.
    pub fn stored_seed(&self) -> io::Result<Option<u32>> {
        if self.u32(0x60)? & INCOMPAT_CSUM_SEED == 0 {
            return Ok(None);
        }
        self.u32(0x270).map(Some)
    }

    /// Reports whether bitmaps and free counts use clusters.
    /// # Errors
    /// Reports a truncated record.
    pub fn bigalloc(&self) -> io::Result<bool> {
        Ok(self.u32(0x64)? & RO_BIGALLOC != 0)
    }

    /// Compares the record with its own checksum. Without metadata checksums it has none.
    /// # Errors
    /// Reports a truncated record.
    pub fn checksum_matches(&self) -> io::Result<bool> {
        let covered = self
            .raw
            .get(..0x3fc)
            .ok_or_else(|| damaged("truncated superblock"))?;
        Ok(self.checksum_seed()?.is_none()
            || ext4_checksum::crc32c(u32::MAX, covered) == self.u32(0x3fc)?)
    }

    /// Reads a filesystem block.
    /// # Errors
    /// Reports a block outside the filesystem or the media.
    pub fn read_block(&self, media: &Media, block: u64) -> io::Result<Vec<u8>> {
        let length = usize::try_from(self.block_size).map_err(|_| damaged("invalid block size"))?;
        block
            .checked_mul(self.block_size.into())
            .filter(|_| block < self.blocks)
            .ok_or_else(|| damaged(format!("block {block} is outside the filesystem")))
            .and_then(|offset| media.read(offset, length))
    }

    /// First and last blocks of one group.
    pub fn group_blocks(&self, group: u32) -> (u64, u64) {
        let size = u64::from(self.blocks_per_group);
        let first = u64::from(group)
            .saturating_mul(size)
            .saturating_add(self.first_data_block);
        let end = first.saturating_add(size).min(self.blocks);
        (first, end.saturating_sub(1))
    }

    /// Reports whether one group starts with a superblock copy.
    /// # Errors
    /// Reports a truncated record.
    pub fn has_superblock(&self, group: u32) -> io::Result<bool> {
        if group == 0 {
            return Ok(true);
        }
        if self.u32(0x5c)? & COMPAT_SPARSE_SUPER2 != 0 {
            return Ok(group == self.u32(0x24c)? || group == self.u32(0x250)?);
        }
        let power = |base: u32| {
            let mut value = 1_u32;
            while value < group {
                value = value.saturating_mul(base);
            }
            value == group
        };
        Ok(self.u32(0x64)? & RO_SPARSE_SUPER == 0 || power(3) || power(5) || power(7))
    }

    /// Superblock copy at the start of one group.
    /// # Errors
    /// Reports a truncated record.
    pub fn superblock_copy(&self, group: u32) -> io::Result<Option<u64>> {
        let (first, _) = self.group_blocks(group);
        // The primary copy starts at byte 1024 even when its group starts at block zero.
        let first = if group == 0 {
            u64::from(self.block_size == 1024)
        } else {
            first
        };
        Ok(self.has_superblock(group)?.then_some(first))
    }

    /// Descriptors stored in each block.
    fn descriptors_per_block(&self) -> NonZeroU32 {
        self.block_size
            .checked_div(self.descriptor_size)
            .and_then(NonZeroU32::new)
            .unwrap_or(NonZeroU32::MIN)
    }

    /// Groups before the first one whose descriptors live in their own meta group.
    /// # Errors
    /// Reports a truncated record.
    fn contiguous_descriptor_blocks(&self) -> io::Result<u32> {
        let all = self.groups.div_ceil(self.descriptors_per_block().get());
        if self.u32(0x60)? & INCOMPAT_META_BG != 0 {
            Ok(self.u32(0x104)?.min(all))
        } else {
            Ok(all)
        }
    }

    /// Descriptor blocks stored in one group and whether they form the contiguous table.
    /// # Errors
    /// Reports a truncated record.
    pub fn descriptor_blocks(&self, group: u32) -> io::Result<Option<(u64, u64, bool)>> {
        let per_block = self.descriptors_per_block();
        let contiguous = self.contiguous_descriptor_blocks()?;
        let copy = self.superblock_copy(group)?;
        let after = copy.map_or_else(
            || self.group_blocks(group).0,
            |block| block.saturating_add(1),
        );
        if group / per_block < contiguous || self.u32(0x60)? & INCOMPAT_META_BG == 0 {
            return Ok(copy.filter(|_| contiguous != 0).map(|_| {
                let last = after.saturating_add(contiguous.saturating_sub(1).into());
                (after, last, true)
            }));
        }
        let position = group % per_block;
        Ok(
            (position <= 1 || position == per_block.get().saturating_sub(1))
                .then_some((after, after, false)),
        )
    }

    /// Block of one part of the descriptor table, taken from the table of the selected copy.
    /// # Errors
    /// Reports a truncated record.
    pub fn descriptor_block(&self, index: u32) -> io::Result<u64> {
        if index < self.contiguous_descriptor_blocks()? {
            return Ok(self.location.saturating_add(1).saturating_add(index.into()));
        }
        let group = index.saturating_mul(self.descriptors_per_block().get());
        self.descriptor_blocks(group)?
            .map(|(first, ..)| first)
            .ok_or_else(|| damaged("missing descriptor block"))
    }

    /// Descriptor table block and byte offset of one group.
    /// # Errors
    /// Reports a truncated record.
    pub(super) fn descriptor_location(&self, group: u32) -> io::Result<(u64, usize)> {
        let per_block = self.descriptors_per_block();
        let offset = (group % per_block).saturating_mul(self.descriptor_size);
        Ok((
            self.descriptor_block(group / per_block)?,
            usize::try_from(offset).map_err(|_| damaged("invalid descriptor size"))?,
        ))
    }
}
