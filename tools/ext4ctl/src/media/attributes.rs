//! Extended attributes in inode records, attribute blocks and value inodes.
use super::{Media, damaged, inode::Inode, le16, le32, superblock::Superblock};
use std::io;

/// Marks both kinds of attribute storage.
const MAGIC: u32 = 0xea02_0000;
/// Fixed part of one entry before its name.
const ENTRY_BYTES: usize = 16;

/// One attribute with its complete name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attribute {
    /// Namespace prefix and suffix.
    pub name: Vec<u8>,
    /// Declared value length.
    pub length: u32,
    /// Location of the value.
    source: Source,
}

/// Where the format stores one value.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Source {
    /// Copied from the same storage as the entry.
    Stored(Vec<u8>),
    /// Contents of a separate inode.
    Inode(u32),
}

impl Attribute {
    /// Reads the value.
    /// # Errors
    /// Reports an unreadable or truncated value inode.
    pub fn value(&self, media: &Media, superblock: &Superblock) -> io::Result<Vec<u8>> {
        let number = match &self.source {
            Source::Stored(value) => return Ok(value.clone()),
            Source::Inode(number) => *number,
        };
        let mut value = Vec::new();
        let limit = usize::try_from(self.length).unwrap_or(usize::MAX);
        Inode::read(media, superblock, number)?.read_all(media, superblock, &mut |bytes| {
            value.extend_from_slice(bytes);
            if value.len() > limit {
                return Err(damaged("attribute value inode exceeds its length"));
            }
            Ok(())
        })?;
        Ok(value)
    }
}

/// Lists the attributes of an inode in storage order, the record before the block.
/// # Errors
/// Reports malformed headers, entries and values outside their storage.
pub fn read(media: &Media, superblock: &Superblock, inode: &Inode) -> io::Result<Vec<Attribute>> {
    let mut found = Vec::new();
    if let Some(extra) = inode.extra_size()? {
        let body = inode
            .extension()
            .get(usize::from(extra)..)
            .unwrap_or_default();
        if body.len() >= 4 && le32(body, 0)? == MAGIC {
            let entries = body.get(4..).unwrap_or_default();
            parse(entries, entries, &mut found)?;
        }
    }
    let block = inode.attribute_block()?;
    if block != 0 {
        let bytes = superblock.read_block(media, block)?;
        if le32(&bytes, 0)? != MAGIC {
            return Err(damaged("attribute block magic number is invalid"));
        }
        parse(bytes.get(32..).unwrap_or_default(), &bytes, &mut found)?;
    }
    Ok(found)
}

/// Reads entries until the terminator. Value offsets are relative to `values`.
/// # Errors
/// Reports entries and values outside their storage.
fn parse(mut entries: &[u8], values: &[u8], found: &mut Vec<Attribute>) -> io::Result<()> {
    let outside = || damaged("extended attribute is outside its storage");
    while entries.get(..4).is_some_and(|head| head != [0; 4]) {
        let [name_length, prefix] = super::field(entries, 0)?;
        let end = ENTRY_BYTES.saturating_add(name_length.into());
        let suffix = entries.get(ENTRY_BYTES..end).ok_or_else(outside)?;
        let mut name = namespace(prefix)?.to_vec();
        name.extend_from_slice(suffix);
        let length = le32(entries, 8)?;
        let source = match le32(entries, 4)? {
            0 => {
                let start = usize::from(le16(entries, 2)?);
                let size = usize::try_from(length).map_err(|_| outside())?;
                let value = values.get(start..).and_then(|values| values.get(..size));
                Source::Stored(value.ok_or_else(outside)?.to_vec())
            }
            inode => Source::Inode(inode),
        };
        found.push(Attribute {
            name,
            length,
            source,
        });
        entries = entries.get(end.next_multiple_of(4)..).ok_or_else(outside)?;
    }
    Ok(())
}

/// Expands a namespace index.
/// # Errors
/// Rejects an index that the format does not define.
fn namespace(index: u8) -> io::Result<&'static [u8]> {
    Ok(match index {
        0 => b"",
        1 => b"user.",
        2 => b"system.posix_acl_access",
        3 => b"system.posix_acl_default",
        4 => b"trusted.",
        6 => b"security.",
        7 => b"system.",
        8 => b"system.richacl",
        _ => {
            return Err(damaged(format!(
                "unknown extended attribute namespace {index}"
            )));
        }
    })
}
