//! Inode records and their block mappings.
use super::{
    Media, attributes, damaged,
    group::{Group, INODE_UNINIT, groups, inode_table_blocks},
    join, le16, le32,
    superblock::Superblock,
};
use std::io;

/// The mapping area holds an extent tree instead of block pointers.
pub const EXTENTS: u32 = 0x0008_0000;
/// The mapping area holds file data.
pub const INLINE_DATA: u32 = 0x1000_0000;
/// Longest extent whose blocks are initialized.
const INITIALIZED_BLOCKS: u16 = 0x8000;
/// Record size of the original format, before any extra fields.
const BASE_BYTES: u32 = 128;

/// File type stored in the mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Named pipe.
    Fifo,
    /// Character device.
    Character,
    /// Directory.
    Directory,
    /// Block device.
    Block,
    /// Regular file.
    Regular,
    /// Symbolic link.
    Symlink,
    /// Socket.
    Socket,
    /// A value that the format does not define, including an unused inode.
    Unknown,
}

/// One inode record as stored.
#[derive(Clone, Debug)]
pub struct Inode {
    /// Complete on-disk record.
    raw: Vec<u8>,
    /// Inode number.
    pub number: u32,
}

/// What one mapped range holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Content {
    /// File data.
    Written,
    /// Allocated blocks that read as zero.
    Unwritten,
    /// Extent tree block referenced from this level.
    ExtentTree(u16),
    /// Indirect block with this many levels of pointers below it.
    Indirect(u32),
}

/// Contiguous mapping in the order in which a tree walk finds it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mapping {
    /// First logical block. For tree blocks, the first one that they can map.
    pub logical: u64,
    /// First physical block.
    pub physical: u64,
    /// Mapped blocks.
    pub blocks: u64,
    /// Role of the physical blocks.
    pub content: Content,
}

/// One extent tree entry with its position in the tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extent {
    /// Levels above this entry.
    pub level: u16,
    /// Levels in the whole tree.
    pub depth: u16,
    /// Position in its node from 1.
    pub index: u16,
    /// Entries in its node.
    pub entries: u16,
    /// Last logical block that the entry can cover.
    pub last: u64,
    /// Blocks and their role.
    pub mapping: Mapping,
}

/// Bounds a mapping walk by the blocks that a valid tree can occupy.
struct Walk<'a> {
    /// Source of tree blocks.
    media: &'a Media,
    /// Geometry of the filesystem.
    superblock: &'a Superblock,
    /// Tree blocks that may still be read before a cycle is certain.
    budget: u64,
}

impl Inode {
    /// Finds the block and byte offset of an inode record.
    /// # Errors
    /// Reports numbers outside the filesystem and unreadable group descriptors.
    pub fn location(
        media: &Media,
        superblock: &Superblock,
        number: u32,
    ) -> io::Result<(u32, u64, u64)> {
        let outside = || damaged(format!("inode {number} is outside the filesystem"));
        let index = number.checked_sub(1).ok_or_else(outside)?;
        let group = index
            .checked_div(superblock.inodes_per_group)
            .filter(|group| *group < superblock.groups)
            .ok_or_else(outside)?;
        let table = Group::read(media, superblock, group)?.inode_table;
        let slot = index
            .checked_rem(superblock.inodes_per_group)
            .map(u64::from)
            .and_then(|slot| slot.checked_mul(superblock.inode_size.into()))
            .ok_or_else(outside)?;
        let block_size = u64::from(superblock.block_size);
        let block = slot
            .checked_div(block_size)
            .and_then(|block| block.checked_add(table))
            .ok_or_else(outside)?;
        let offset = slot.checked_rem(block_size).ok_or_else(outside)?;
        Ok((group, block, offset))
    }

    /// Reads one inode by number.
    /// # Errors
    /// Reports numbers outside the filesystem and unreadable inode tables.
    pub fn read(media: &Media, superblock: &Superblock, number: u32) -> io::Result<Self> {
        let (_, block, offset) = Self::location(media, superblock, number)?;
        let length = usize::try_from(superblock.inode_size)
            .map_err(|_| damaged("invalid inode record size"))?;
        let start = usize::try_from(offset).map_err(|_| damaged("invalid inode offset"))?;
        let raw = superblock
            .read_block(media, block)?
            .into_iter()
            .skip(start)
            .take(length)
            .collect();
        Ok(Self { raw, number })
    }

    /// Reads one field at its format offset.
    /// # Errors
    /// Reports an offset outside the record.
    pub fn u16(&self, offset: usize) -> io::Result<u16> {
        le16(&self.raw, offset)
    }

    /// Reads one field at its format offset.
    /// # Errors
    /// Reports an offset outside the record.
    pub fn u32(&self, offset: usize) -> io::Result<u32> {
        le32(&self.raw, offset)
    }

    /// Size declared for fields after the original record, when the record has room for them.
    /// # Errors
    /// Reports a truncated record.
    pub fn extra_size(&self) -> io::Result<Option<u16>> {
        if self.raw.len() <= 128 {
            return Ok(None);
        }
        self.u16(0x80).map(Some)
    }

    /// Reads a 32-bit field that the declared extra size may not cover.
    /// # Errors
    /// Reports a truncated record.
    pub fn extra(&self, offset: u32) -> io::Result<Option<u32>> {
        let end = u32::from(self.extra_size()?.unwrap_or_default()).saturating_add(BASE_BYTES);
        if offset.saturating_add(4) > end {
            return Ok(None);
        }
        let offset = usize::try_from(offset).map_err(|_| damaged("invalid field offset"))?;
        self.u32(offset).map(Some)
    }

    /// Seconds since 1970 from a signed base field and its two extra epoch bits.
    /// # Errors
    /// Reports a truncated record.
    pub fn time(&self, base: usize, extra: u32) -> io::Result<i64> {
        let epoch = i64::from(self.extra(extra)?.unwrap_or_default() & 3) << 32;
        Ok(i64::from(self.u32(base)?.cast_signed()).saturating_add(epoch))
    }

    /// Record contents after the original fields, starting with the extra size.
    pub fn extension(&self) -> &[u8] {
        self.raw.get(128..).unwrap_or_default()
    }

    /// Direct mapping area.
    /// # Errors
    /// Reports a truncated record.
    pub fn mapping_area(&self) -> io::Result<&[u8]> {
        self.raw
            .get(0x28..0x64)
            .ok_or_else(|| damaged("truncated inode"))
    }

    /// Type and permission bits.
    /// # Errors
    /// Reports a truncated record.
    pub fn mode(&self) -> io::Result<u16> {
        self.u16(0)
    }

    /// Decodes the file type.
    /// # Errors
    /// Reports a truncated record.
    pub fn kind(&self) -> io::Result<Kind> {
        Ok(match self.mode()? >> 12 {
            1 => Kind::Fifo,
            2 => Kind::Character,
            4 => Kind::Directory,
            6 => Kind::Block,
            8 => Kind::Regular,
            10 => Kind::Symlink,
            12 => Kind::Socket,
            _ => Kind::Unknown,
        })
    }

    /// Behavior and layout flags.
    /// # Errors
    /// Reports a truncated record.
    pub fn flags(&self) -> io::Result<u32> {
        self.u32(0x20)
    }

    /// Numeric owner.
    /// # Errors
    /// Reports a truncated record.
    pub fn owner(&self) -> io::Result<u32> {
        Ok(u32::from(self.u16(0x78)?) << 16 | u32::from(self.u16(2)?))
    }

    /// Numeric group.
    /// # Errors
    /// Reports a truncated record.
    pub fn group(&self) -> io::Result<u32> {
        Ok(u32::from(self.u16(0x7a)?) << 16 | u32::from(self.u16(0x18)?))
    }

    /// Logical length in bytes.
    /// # Errors
    /// Reports a truncated record.
    pub fn size(&self) -> io::Result<u64> {
        Ok(join(self.u32(4)?, self.u32(0x6c)?))
    }

    /// Allocation count in the unit selected by the inode flags.
    /// # Errors
    /// Reports a truncated record.
    pub fn sectors(&self) -> io::Result<u64> {
        Ok(join(self.u32(0x1c)?, self.u16(0x74)?.into()))
    }

    /// Extended attribute block, or zero.
    /// # Errors
    /// Reports a truncated record.
    pub fn attribute_block(&self) -> io::Result<u64> {
        Ok(join(self.u32(0x68)?, self.u16(0x76)?.into()))
    }

    /// Reports whether the mapping area itself holds a symbolic link target.
    /// # Errors
    /// Reports a truncated record.
    pub fn is_fast_symlink(&self) -> io::Result<bool> {
        Ok(self.kind()? == Kind::Symlink
            && self.flags()? & (EXTENTS | INLINE_DATA) == 0
            && self.size()? < 60)
    }

    /// Reports whether the mapping area refers to blocks.
    /// # Errors
    /// Reports a truncated record.
    pub fn has_blocks(&self) -> io::Result<bool> {
        let mapped = matches!(
            self.kind()?,
            Kind::Regular | Kind::Directory | Kind::Symlink | Kind::Unknown
        );
        Ok(mapped && self.flags()? & INLINE_DATA == 0 && !self.is_fast_symlink()?)
    }

    /// Lists every extent tree entry, parents first.
    /// # Errors
    /// Reports inodes without an extent tree, malformed trees, cycles and unreadable blocks.
    pub fn extents(&self, media: &Media, superblock: &Superblock) -> io::Result<Vec<Extent>> {
        if self.flags()? & EXTENTS == 0 {
            return Err(damaged("does not use extents"));
        }
        let area = self.mapping_area()?;
        let last = self
            .size()?
            .div_ceil(superblock.block_size.into())
            .saturating_sub(1);
        let mut found = Vec::new();
        Walk::new(media, superblock).extent_node(area, 0, le16(area, 6)?, last, &mut found)?;
        Ok(found)
    }

    /// Lists data ranges and mapping blocks. Inodes without block mappings have none.
    /// # Errors
    /// Reports malformed trees, cycles and unreadable mapping blocks.
    pub fn mappings(&self, media: &Media, superblock: &Superblock) -> io::Result<Vec<Mapping>> {
        if !self.has_blocks()? {
            return Ok(Vec::new());
        }
        if self.flags()? & EXTENTS != 0 {
            let extents = self.extents(media, superblock)?;
            return Ok(extents.into_iter().map(|extent| extent.mapping).collect());
        }
        let mut found = Vec::new();
        Walk::new(media, superblock).block_pointers(self.mapping_area()?, &mut found)?;
        Ok(found)
    }

    /// Resolves one logical block to a physical block and whether it was written.
    /// # Errors
    /// Inline data has no physical block; only block-mapped files can have holes.
    /// Also reports malformed mapping metadata.
    pub fn map(
        &self,
        media: &Media,
        superblock: &Superblock,
        logical: u64,
    ) -> io::Result<Option<(u64, bool)>> {
        if self.flags()? & INLINE_DATA != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "inline data has no physical block",
            ));
        }
        Ok(self
            .mappings(media, superblock)?
            .into_iter()
            .filter(|mapping| mapping.is_data())
            .find_map(|mapping| {
                let offset = logical.checked_sub(mapping.logical)?;
                (offset < mapping.blocks).then(|| {
                    (
                        mapping.physical.saturating_add(offset),
                        mapping.content == Content::Written,
                    )
                })
            }))
    }

    /// Reads inline contents up to their capacity, ignoring the declared length.
    /// # Errors
    /// Reports malformed attributes, which hold everything after the mapping area.
    pub fn inline_data(&self, media: &Media, superblock: &Superblock) -> io::Result<Vec<u8>> {
        let mut data = self.mapping_area()?.to_vec();
        if let Some(rest) = attributes::read(media, superblock, self)?
            .into_iter()
            .find(|attribute| attribute.name == b"system.data")
        {
            data.extend(rest.value(media, superblock)?);
        }
        Ok(data)
    }

    /// Passes the complete contents to `write` in order, with zeros for holes.
    /// # Errors
    /// Reports malformed mappings, unreadable data and any error from `write`. Data already
    /// passed on precedes the failure.
    pub fn read_all(
        &self,
        media: &Media,
        superblock: &Superblock,
        write: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let size = self.size()?;
        if self.flags()? & INLINE_DATA != 0 || self.is_fast_symlink()? {
            let mut data = if self.flags()? & INLINE_DATA != 0 {
                self.inline_data(media, superblock)?
            } else {
                self.mapping_area()?.to_vec()
            };
            let length = usize::try_from(size).map_err(|_| damaged("invalid inline length"))?;
            if length > data.len() {
                return Err(damaged("inline data is shorter than the file"));
            }
            data.truncate(length);
            return write(&data);
        }
        let block_size = u64::from(superblock.block_size);
        let zeros =
            vec![0; usize::try_from(block_size).map_err(|_| damaged("invalid block size"))?];
        let mut position = 0;
        let mut emit = |bytes: &[u8]| {
            let length = u64::try_from(bytes.len())
                .unwrap_or(u64::MAX)
                .min(size.saturating_sub(position));
            position = position.saturating_add(length);
            write(
                bytes
                    .get(..usize::try_from(length).unwrap_or_default())
                    .unwrap_or_default(),
            )
        };
        let end = size.div_ceil(block_size);
        let mut next = 0;
        for mapping in self.mappings(media, superblock)? {
            if mapping.content != Content::Written || mapping.logical >= end {
                continue;
            }
            if mapping.logical < next {
                return Err(damaged("overlapping block mappings"));
            }
            for _ in next..mapping.logical {
                emit(&zeros)?;
            }
            next = mapping.logical.saturating_add(mapping.blocks).min(end);
            for offset in 0..next.saturating_sub(mapping.logical) {
                emit(&superblock.read_block(media, mapping.physical.saturating_add(offset))?)?;
            }
        }
        for _ in next..end {
            emit(&zeros)?;
        }
        Ok(())
    }
}

impl Mapping {
    /// Distinguishes file contents from the blocks that locate them.
    pub fn is_data(&self) -> bool {
        matches!(self.content, Content::Written | Content::Unwritten)
    }
}

impl<'a> Walk<'a> {
    /// Starts a walk that may visit each filesystem block once.
    fn new(media: &'a Media, superblock: &'a Superblock) -> Self {
        Self {
            media,
            superblock,
            budget: superblock.blocks,
        }
    }

    /// # Errors
    /// Reports blocks outside the filesystem and more tree blocks than it contains.
    fn block(&mut self, block: u64) -> io::Result<Vec<u8>> {
        self.budget = self
            .budget
            .checked_sub(1)
            .ok_or_else(|| damaged("block mapping contains a cycle"))?;
        self.superblock.read_block(self.media, block)
    }

    /// Visits one extent tree node, whose remaining depth must decrease on every level.
    /// # Errors
    /// Reports malformed headers and entries.
    fn extent_node(
        &mut self,
        node: &[u8],
        level: u16,
        depth: u16,
        last: u64,
        found: &mut Vec<Extent>,
    ) -> io::Result<()> {
        let below = le16(node, 6)?;
        if le16(node, 0)? != 0xf30a || depth > 5 || level.checked_add(below) != Some(depth) {
            return Err(damaged("invalid extent node"));
        }
        let entries = le16(node, 2)?;
        let table = node
            .get(12..)
            .unwrap_or_default()
            .as_chunks::<12>()
            .0
            .get(..usize::from(entries))
            .ok_or_else(|| damaged("too many extent entries"))?;
        let mut following = table.iter().skip(1);
        for (index, entry) in (1..=entries).zip(table) {
            let logical = u64::from(le32(entry, 0)?);
            let next = following
                .next()
                .map(|entry| le32(entry, 0).map(|next| u64::from(next).saturating_sub(1)))
                .transpose()?;
            if below == 0 {
                let length = le16(entry, 4)?;
                let (blocks, content) = if length <= INITIALIZED_BLOCKS {
                    (length, Content::Written)
                } else {
                    (
                        length.saturating_sub(INITIALIZED_BLOCKS),
                        Content::Unwritten,
                    )
                };
                found.push(Extent {
                    level,
                    depth,
                    index,
                    entries,
                    last: logical.saturating_add(blocks.into()).saturating_sub(1),
                    mapping: Mapping {
                        logical,
                        physical: join(le32(entry, 8)?, le16(entry, 6)?.into()),
                        blocks: blocks.into(),
                        content,
                    },
                });
                continue;
            }
            let physical = join(le32(entry, 4)?, le16(entry, 8)?.into());
            let last = next.unwrap_or(last).max(logical);
            found.push(Extent {
                level,
                depth,
                index,
                entries,
                last,
                mapping: Mapping {
                    logical,
                    physical,
                    blocks: 1,
                    content: Content::ExtentTree(level),
                },
            });
            let bytes = self.block(physical)?;
            self.extent_node(&bytes, level.saturating_add(1), depth, last, found)?;
        }
        Ok(())
    }

    /// Visits the direct pointers and the three indirection trees.
    /// # Errors
    /// Reports unreadable indirect blocks.
    fn block_pointers(&mut self, area: &[u8], found: &mut Vec<Mapping>) -> io::Result<()> {
        let mut logical = 0;
        for (slot, pointer) in area.as_chunks::<4>().0.iter().enumerate() {
            let level = u32::try_from(slot.saturating_sub(11)).unwrap_or(u32::MAX);
            logical = self.pointer(u32::from_le_bytes(*pointer), level, logical, found)?;
        }
        Ok(())
    }

    /// Visits one pointer and returns the logical block after everything below it.
    /// # Errors
    /// Reports unreadable indirect blocks and unrepresentable logical addresses.
    fn pointer(
        &mut self,
        pointer: u32,
        level: u32,
        logical: u64,
        found: &mut Vec<Mapping>,
    ) -> io::Result<u64> {
        let end = u64::from(self.superblock.block_size / 4)
            .checked_pow(level)
            .and_then(|span| logical.checked_add(span))
            .ok_or_else(|| damaged("block mapping is out of range"))?;
        if pointer == 0 {
            return Ok(end);
        }
        let physical = u64::from(pointer);
        if let Some(below) = level.checked_sub(1) {
            found.push(Mapping {
                logical,
                physical,
                blocks: 1,
                content: Content::Indirect(level),
            });
            let bytes = self.block(physical)?;
            let mut next = logical;
            for child in bytes.as_chunks::<4>().0 {
                next = self.pointer(u32::from_le_bytes(*child), below, next, found)?;
            }
            return Ok(end);
        }
        match found.last_mut() {
            Some(last)
                if last.content == Content::Written
                    && last.logical.saturating_add(last.blocks) == logical
                    && last.physical.saturating_add(last.blocks) == physical =>
            {
                last.blocks = last.blocks.saturating_add(1);
            }
            _ => found.push(Mapping {
                logical,
                physical,
                blocks: 1,
                content: Content::Written,
            }),
        }
        Ok(end)
    }
}

/// Visits every linked inode in number order, one inode-table block at a time.
/// # Errors
/// Reports unreadable tables and any error from `visit`.
pub fn visit_linked(
    media: &Media,
    superblock: &Superblock,
    visit: &mut dyn FnMut(&Inode) -> io::Result<()>,
) -> io::Result<()> {
    let length =
        usize::try_from(superblock.inode_size).map_err(|_| damaged("invalid inode record size"))?;
    for group in groups(media, superblock) {
        let group = group?;
        if group.flags & INODE_UNINIT != 0 {
            continue;
        }
        let first = group.number.saturating_mul(superblock.inodes_per_group);
        let used = superblock
            .inodes_per_group
            .saturating_sub(group.unused_inodes);
        let mut slots = 1..=used;
        for index in 0..inode_table_blocks(superblock) {
            if slots.is_empty() {
                break;
            }
            let block = group.inode_table.saturating_add(index);
            let mut bytes = superblock.read_block(media, block)?.into_iter();
            while bytes.len() >= length
                && let Some(slot) = slots.next()
            {
                let inode = Inode {
                    raw: bytes.by_ref().take(length).collect(),
                    number: first.saturating_add(slot),
                };
                if inode.u16(0x1a)? != 0 {
                    visit(&inode)?;
                }
            }
        }
    }
    Ok(())
}
