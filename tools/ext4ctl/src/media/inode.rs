//! Inode records and their block mappings.
use super::{Media, damaged, group::Group, join, le16, le32, superblock::Superblock};
use std::io;

/// The mapping area holds an extent tree instead of block pointers.
const EXTENTS: u32 = 0x0008_0000;
/// The mapping area holds file data.
const INLINE_DATA: u32 = 0x1000_0000;
/// Longest extent whose blocks are initialized.
const INITIALIZED_BLOCKS: u16 = 0x8000;

/// One inode record as stored.
#[derive(Clone, Debug)]
pub struct Inode {
    /// Complete on-disk record.
    raw: Vec<u8>,
}

/// Contiguous mapping of logical blocks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extent {
    /// First logical block.
    pub logical: u64,
    /// First physical block.
    pub physical: u64,
    /// Mapped blocks.
    pub blocks: u64,
    /// Whether the blocks hold written data.
    pub initialized: bool,
}

/// Bounds a mapping walk by the blocks that a valid tree can occupy.
struct Walk<'a> {
    /// Source of tree blocks.
    media: &'a Media,
    /// Geometry of the filesystem.
    superblock: &'a Superblock,
    /// Tree blocks that may still be read before a cycle is certain.
    budget: u64,
    /// Mappings found in logical order.
    extents: Vec<Extent>,
}

impl Inode {
    /// Reads one inode by number.
    /// # Errors
    /// Reports numbers outside the filesystem and unreadable inode tables.
    pub fn read(media: &Media, superblock: &Superblock, number: u32) -> io::Result<Self> {
        let index = number
            .checked_sub(1)
            .ok_or_else(|| damaged("inode zero does not exist"))?;
        let group = index
            .checked_div(superblock.inodes_per_group)
            .ok_or_else(|| damaged("the filesystem has no inodes"))?;
        let table = Group::read(media, superblock, group)?.inode_table;
        let offset = index
            .checked_rem(superblock.inodes_per_group)
            .map(u64::from)
            .and_then(|slot| slot.checked_mul(superblock.inode_size.into()))
            .and_then(|slot| {
                table
                    .checked_mul(superblock.block_size.into())?
                    .checked_add(slot)
            })
            .ok_or_else(|| damaged(format!("inode {number} is out of range")))?;
        let length = usize::try_from(superblock.inode_size)
            .map_err(|_| damaged("invalid inode record size"))?;
        media.read(offset, length).map(|raw| Self { raw })
    }

    /// Logical length in bytes.
    /// # Errors
    /// Reports a truncated record.
    pub fn size(&self) -> io::Result<u64> {
        Ok(join(le32(&self.raw, 4)?, le32(&self.raw, 0x6c)?))
    }

    /// Resolves every mapped data block.
    /// # Errors
    /// Reports inline data, malformed trees, cycles and unreadable tree blocks.
    pub fn extents(&self, media: &Media, superblock: &Superblock) -> io::Result<Vec<Extent>> {
        let flags = le32(&self.raw, 0x20)?;
        let area = self
            .raw
            .get(0x28..0x64)
            .ok_or_else(|| damaged("truncated inode"))?;
        let mut walk = Walk {
            media,
            superblock,
            budget: superblock.blocks,
            extents: Vec::new(),
        };
        if flags & INLINE_DATA != 0 {
            return Err(damaged("inode stores its data inline"));
        }
        if flags & EXTENTS != 0 {
            walk.extent_node(area, None)?;
        } else {
            walk.block_pointers(area)?;
        }
        Ok(walk.extents)
    }
}

impl Walk<'_> {
    /// # Errors
    /// Reports blocks outside the filesystem and more tree blocks than it contains.
    fn block(&mut self, block: u64) -> io::Result<Vec<u8>> {
        self.budget = self
            .budget
            .checked_sub(1)
            .ok_or_else(|| damaged("block mapping contains a cycle"))?;
        self.superblock.read_block(self.media, block)
    }

    /// Visits one extent tree node, whose depth must decrease on every level.
    /// # Errors
    /// Reports malformed headers and entries.
    fn extent_node(&mut self, node: &[u8], expected: Option<u16>) -> io::Result<()> {
        let depth = le16(node, 6)?;
        if le16(node, 0)? != 0xf30a || depth > 5 || expected.is_some_and(|depth_| depth_ != depth) {
            return Err(damaged("invalid extent node"));
        }
        let entries = node
            .get(12..)
            .unwrap_or_default()
            .as_chunks::<12>()
            .0
            .get(..usize::from(le16(node, 2)?))
            .ok_or_else(|| damaged("too many extent entries"))?;
        for entry in entries {
            match depth.checked_sub(1) {
                Some(child) => {
                    let block = join(le32(entry, 4)?, le16(entry, 8)?.into());
                    let bytes = self.block(block)?;
                    self.extent_node(&bytes, Some(child))?;
                }
                None => {
                    let length = le16(entry, 4)?;
                    let initialized = length <= INITIALIZED_BLOCKS;
                    self.extents.push(Extent {
                        logical: le32(entry, 0)?.into(),
                        physical: join(le32(entry, 8)?, le16(entry, 6)?.into()),
                        blocks: if initialized {
                            length.into()
                        } else {
                            length.saturating_sub(INITIALIZED_BLOCKS).into()
                        },
                        initialized,
                    });
                }
            }
        }
        Ok(())
    }

    /// Visits the direct pointers and the three indirection trees.
    /// # Errors
    /// Reports unreadable indirect blocks.
    fn block_pointers(&mut self, area: &[u8]) -> io::Result<()> {
        let per_block = u64::from(self.superblock.block_size / 4);
        let mut logical = 0;
        for (slot, pointer) in area.as_chunks::<4>().0.iter().enumerate() {
            let level = u32::try_from(slot.saturating_sub(11)).unwrap_or(u32::MAX);
            logical = self.pointer(u32::from_le_bytes(*pointer), level, logical, per_block)?;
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
        per_block: u64,
    ) -> io::Result<u64> {
        let end = per_block
            .checked_pow(level)
            .and_then(|span| logical.checked_add(span))
            .ok_or_else(|| damaged("block mapping is out of range"))?;
        if pointer == 0 {
            return Ok(end);
        }
        if let Some(below) = level.checked_sub(1) {
            let bytes = self.block(pointer.into())?;
            let mut next = logical;
            for child in bytes.as_chunks::<4>().0 {
                next = self.pointer(u32::from_le_bytes(*child), below, next, per_block)?;
            }
            return Ok(end);
        }
        let physical = u64::from(pointer);
        match self.extents.last_mut() {
            Some(last)
                if last.logical.saturating_add(last.blocks) == logical
                    && last.physical.saturating_add(last.blocks) == physical =>
            {
                last.blocks = last.blocks.saturating_add(1);
            }
            _ => self.extents.push(Extent {
                logical,
                physical,
                blocks: 1,
                initialized: true,
            }),
        }
        Ok(end)
    }
}
