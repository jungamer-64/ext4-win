//! Group descriptors and allocation bitmaps.
use super::{Media, damaged, join, le16, le32, superblock::Superblock};
use std::io;

/// The inode bitmap and table were never written.
pub const INODE_UNINIT: u16 = 1;
/// The block bitmap was never written.
pub const BLOCK_UNINIT: u16 = 2;
/// The unused part of the inode table was zeroed.
pub const ITABLE_ZEROED: u16 = 4;

/// Offset of the descriptor checksum, which covers everything around itself.
const CHECKSUM: usize = 0x1e;

/// One descriptor with both halves of its split fields joined.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Group {
    /// Position in the descriptor table.
    pub number: u32,
    /// Block bitmap location.
    pub block_bitmap: u64,
    /// Inode bitmap location.
    pub inode_bitmap: u64,
    /// First inode table block.
    pub inode_table: u64,
    /// Free allocation units.
    pub free_clusters: u32,
    /// Free inodes.
    pub free_inodes: u32,
    /// Directories.
    pub directories: u32,
    /// Initialization state.
    pub flags: u16,
    /// Inodes never used at the end of the table.
    pub unused_inodes: u32,
    /// Stored descriptor checksum.
    pub checksum: u16,
    /// Checksum of the stored descriptor contents, when the filesystem uses one.
    pub expected_checksum: Option<u16>,
    /// Stored block bitmap checksum.
    pub block_bitmap_checksum: u32,
    /// Stored inode bitmap checksum.
    pub inode_bitmap_checksum: u32,
}

/// Reads descriptors in group order, one table block at a time.
/// # Errors
/// Each item reports an unreadable or truncated part of the descriptor table.
pub fn groups<'a>(
    media: &'a Media,
    superblock: &'a Superblock,
) -> impl Iterator<Item = io::Result<Group>> + 'a {
    let mut table: Option<(u64, Vec<u8>)> = None;
    (0..superblock.groups).map(move |number| {
        let (block, offset) = superblock.descriptor_location(number)?;
        if table.as_ref().is_none_or(|(loaded, _)| *loaded != block) {
            table = Some((block, superblock.read_block(media, block)?));
        }
        table
            .as_ref()
            .and_then(|(_, bytes)| bytes.get(offset..))
            .ok_or_else(|| damaged("truncated descriptor table"))
            .and_then(|bytes| Group::parse(superblock, number, bytes))
    })
}

impl Group {
    /// Reads one descriptor without scanning the preceding ones.
    /// # Errors
    /// Reports a group outside the filesystem and an unreadable table.
    pub fn read(media: &Media, superblock: &Superblock, number: u32) -> io::Result<Self> {
        if number >= superblock.groups {
            return Err(damaged(format!("group {number} is outside the filesystem")));
        }
        let (block, offset) = superblock.descriptor_location(number)?;
        let bytes = superblock.read_block(media, block)?;
        Self::parse(superblock, number, bytes.get(offset..).unwrap_or_default())
    }

    /// # Errors
    /// Reports a truncated descriptor.
    fn parse(superblock: &Superblock, number: u32, bytes: &[u8]) -> io::Result<Self> {
        let wide = superblock.descriptor_size >= 64;
        let high = |offset| if wide { le32(bytes, offset) } else { Ok(0) };
        let high16 = |offset| if wide { le16(bytes, offset) } else { Ok(0) };
        let count = |low, upper| {
            Ok::<_, io::Error>(u32::from(high16(upper)?) << 16 | u32::from(le16(bytes, low)?))
        };
        Ok(Self {
            number,
            block_bitmap: join(le32(bytes, 0)?, high(0x20)?),
            inode_bitmap: join(le32(bytes, 4)?, high(0x24)?),
            inode_table: join(le32(bytes, 8)?, high(0x28)?),
            free_clusters: count(0xc, 0x2c)?,
            free_inodes: count(0xe, 0x2e)?,
            directories: count(0x10, 0x30)?,
            flags: le16(bytes, 0x12)?,
            block_bitmap_checksum: count(0x18, 0x38)?,
            inode_bitmap_checksum: count(0x1a, 0x3a)?,
            unused_inodes: count(0x1c, 0x32)?,
            checksum: le16(bytes, CHECKSUM)?,
            expected_checksum: expected_checksum(superblock, number, bytes)?,
        })
    }

    /// Lists free blocks as inclusive ranges, each bound naming the first block of its cluster.
    /// # Errors
    /// Reports an unreadable bitmap. An uninitialized one is derived from the group's layout.
    pub fn free_blocks(
        &self,
        media: &Media,
        superblock: &Superblock,
    ) -> io::Result<Vec<(u64, u64)>> {
        let (first, last) = superblock.group_blocks(self.number);
        let ratio = u64::from(superblock.cluster_blocks);
        let clusters = last
            .saturating_sub(first)
            .checked_div(ratio)
            .unwrap_or_default()
            .saturating_add(1);
        let ranges = if self.flags & BLOCK_UNINIT != 0 {
            let used = self.own_metadata(superblock)?;
            clear_ranges(clusters, |cluster| {
                let start = cluster.saturating_mul(ratio).saturating_add(first);
                let end = start.saturating_add(ratio.saturating_sub(1));
                used.iter().any(|(from, to)| *from <= end && *to >= start)
            })
        } else {
            let bitmap = superblock.read_block(media, self.block_bitmap)?;
            clear_ranges(clusters, |bit| bit_set(&bitmap, bit))
        };
        let block = |cluster: u64| cluster.saturating_mul(ratio).saturating_add(first);
        Ok(ranges
            .into_iter()
            .map(|(from, to)| (block(from), block(to)))
            .collect())
    }

    /// Lists free inode numbers as inclusive ranges.
    /// # Errors
    /// Reports an unreadable bitmap. An uninitialized one has no allocated inode.
    pub fn free_inodes(
        &self,
        media: &Media,
        superblock: &Superblock,
    ) -> io::Result<Vec<(u64, u64)>> {
        let count = u64::from(superblock.inodes_per_group);
        let ranges = if self.flags & INODE_UNINIT != 0 {
            clear_ranges(count, |_| false)
        } else {
            let bitmap = superblock.read_block(media, self.inode_bitmap)?;
            clear_ranges(count, |bit| bit_set(&bitmap, bit))
        };
        let base = u64::from(self.number)
            .saturating_mul(count)
            .saturating_add(1);
        Ok(ranges
            .into_iter()
            .map(|(from, to)| (from.saturating_add(base), to.saturating_add(base)))
            .collect())
    }

    /// Inclusive block ranges that this group's own metadata occupies anywhere.
    /// # Errors
    /// Reports a truncated superblock.
    fn own_metadata(&self, superblock: &Superblock) -> io::Result<Vec<(u64, u64)>> {
        let table_blocks = inode_table_blocks(superblock);
        let mut used = vec![
            (self.block_bitmap, self.block_bitmap),
            (self.inode_bitmap, self.inode_bitmap),
            (
                self.inode_table,
                self.inode_table
                    .saturating_add(table_blocks.saturating_sub(1)),
            ),
        ];
        used.extend(
            superblock
                .superblock_copy(self.number)?
                .map(|block| (block, block)),
        );
        if let Some((from, to, contiguous)) = superblock.descriptor_blocks(self.number)? {
            let reserved = if contiguous {
                superblock.u16(0xce)?.into()
            } else {
                0
            };
            used.push((from, to.saturating_add(reserved)));
        }
        Ok(used)
    }
}

/// Computes the checksum kind that the features select. It also covers the filesystem UUID and
/// the group number, so a descriptor copied elsewhere does not verify.
/// # Errors
/// Reports a truncated descriptor.
fn expected_checksum(
    superblock: &Superblock,
    number: u32,
    bytes: &[u8],
) -> io::Result<Option<u16>> {
    let truncated = || damaged("truncated group descriptor");
    let size = usize::try_from(superblock.descriptor_size).map_err(|_| truncated())?;
    let descriptor = bytes.get(..size).ok_or_else(truncated)?;
    let head = descriptor.get(..CHECKSUM).ok_or_else(truncated)?;
    let tail = descriptor.get(0x20..).ok_or_else(truncated)?;
    let group = number.to_le_bytes();
    if let Some(seed) = superblock.checksum_seed()? {
        let covered: [&[u8]; 4] = [&group, head, &[0; 2], tail];
        let sum = covered.into_iter().fold(seed, ext4_checksum::crc32c);
        let [low, high, ..] = sum.to_le_bytes();
        return Ok(Some(u16::from_le_bytes([low, high])));
    }
    if !superblock.descriptor_checksums()? {
        return Ok(None);
    }
    let uuid = superblock.bytes::<16>(0x68)?;
    let covered: [&[u8]; 4] = [&uuid, &group, head, tail];
    Ok(Some(
        covered.into_iter().fold(u16::MAX, ext4_checksum::crc16),
    ))
}

/// Blocks of each group's inode table.
pub fn inode_table_blocks(superblock: &Superblock) -> u64 {
    u64::from(superblock.inodes_per_group)
        .saturating_mul(superblock.inode_size.into())
        .div_ceil(superblock.block_size.into())
}

/// Reads one allocation bit. Bits past the bitmap count as allocated.
fn bit_set(bitmap: &[u8], bit: u64) -> bool {
    usize::try_from(bit / 8)
        .ok()
        .and_then(|byte| bitmap.get(byte))
        .is_none_or(|byte| byte >> (bit % 8) & 1 != 0)
}

/// Collects inclusive runs of positions that are not in use.
fn clear_ranges(count: u64, used: impl Fn(u64) -> bool) -> Vec<(u64, u64)> {
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for position in (0..count).filter(|position| !used(*position)) {
        match ranges.last_mut() {
            Some((_, last)) if last.checked_add(1) == Some(position) => *last = position,
            _ => ranges.push((position, position)),
        }
    }
    ranges
}
