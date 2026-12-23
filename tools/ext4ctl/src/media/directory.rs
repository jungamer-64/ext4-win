//! Directory entries and path lookup.
use super::{
    Media, damaged,
    inode::{INLINE_DATA, Inode, Kind},
    le16, le32,
    superblock::Superblock,
};
use std::io;

/// Longest chain of symbolic links in one lookup.
const LINK_LIMIT: u32 = 40;
/// Root directory number fixed by the format.
pub const ROOT: u32 = 2;

/// One directory entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    /// Target inode.
    pub inode: u32,
    /// Bytes from this entry to the next one.
    pub length: u16,
    /// Stored type code, or zero when the filesystem does not store one.
    pub kind: u8,
    /// Name bytes, which are ciphertext in an encrypted directory.
    pub name: Vec<u8>,
}

/// Lists a directory in storage order, including the entries for itself and its parent.
/// # Errors
/// Reports inodes that are not directories and malformed blocks.
pub fn entries(media: &Media, superblock: &Superblock, inode: &Inode) -> io::Result<Vec<Entry>> {
    if inode.kind()? != Kind::Directory {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "not a directory",
        ));
    }
    let mut found = Vec::new();
    if inode.flags()? & INLINE_DATA != 0 {
        let data = inode.inline_data(media, superblock)?;
        for (number, name) in [(inode.number, b".".as_slice()), (le32(&data, 0)?, b"..")] {
            found.push(Entry {
                inode: number,
                length: 12,
                kind: 0,
                name: name.to_vec(),
            });
        }
        // Entries never cross from the mapping area into the attribute value.
        scan(data.get(4..60).unwrap_or_default(), &mut found)?;
        scan(data.get(60..).unwrap_or_default(), &mut found)?;
        return Ok(found);
    }
    let size = usize::try_from(superblock.block_size).map_err(|_| damaged("invalid block size"))?;
    let mut block = Vec::new();
    inode.read_all(media, superblock, &mut |bytes| {
        block.extend_from_slice(bytes);
        if block.len() >= size {
            scan(&block, &mut found)?;
            block.clear();
        }
        Ok(())
    })?;
    if block.is_empty() {
        Ok(found)
    } else {
        Err(damaged(
            "directory length is not a multiple of the block size",
        ))
    }
}

/// Collects the used entries of one block. Index nodes look like one unused entry.
/// # Errors
/// Reports entry lengths that leave the block.
fn scan(mut block: &[u8], found: &mut Vec<Entry>) -> io::Result<()> {
    while block.len() >= 8 {
        let malformed = || damaged("malformed directory entry");
        let inode = le32(block, 0)?;
        let length = le16(block, 4)?;
        let [name_length, kind] = super::field(block, 6)?;
        // A 64 KiB block needs a length that 16 bits cannot hold.
        let bytes = match length {
            0 | u16::MAX if block.len() == 65536 => block.len(),
            length => usize::from(length),
        };
        let name_end = 8_usize.saturating_add(name_length.into());
        if bytes % 4 != 0 || bytes < name_end || bytes < 12 {
            return Err(malformed());
        }
        let rest = block.get(bytes..).ok_or_else(malformed)?;
        if inode != 0 {
            found.push(Entry {
                inode,
                length,
                kind,
                name: block.get(8..name_end).ok_or_else(malformed)?.to_vec(),
            });
        }
        block = rest;
    }
    Ok(())
}

/// Resolves a path, following a symbolic link only when a slash follows its name.
/// `<N>` names an inode directly.
/// # Errors
/// Reports missing names, files used as directories and chains of too many links.
pub fn lookup(
    media: &Media,
    superblock: &Superblock,
    root: u32,
    current: u32,
    path: &str,
) -> io::Result<u32> {
    let missing = || io::Error::new(io::ErrorKind::NotFound, "file not found");
    if let Some(number) = path
        .strip_prefix('<')
        .and_then(|path| path.strip_suffix('>'))
    {
        return number
            .parse()
            .ok()
            .filter(|number| *number != 0)
            .ok_or_else(missing);
    }
    let mut position = if path.starts_with('/') { root } else { current };
    let mut pending: Vec<_> = components(path.as_bytes()).collect();
    let mut links = 0;
    while let Some(step) = pending.pop() {
        let PathStep::Name(name) = step else { continue };
        if position == root && name == b".." {
            continue;
        }
        let directory = Inode::read(media, superblock, position)?;
        let next = entries(media, superblock, &directory)?
            .into_iter()
            .find(|entry| entry.name == name)
            .ok_or_else(missing)?
            .inode;
        if !pending.is_empty() {
            let inode = Inode::read(media, superblock, next)?;
            if inode.kind()? == Kind::Symlink {
                if links == LINK_LIMIT {
                    return Err(damaged("too many levels of symbolic links"));
                }
                links = links.saturating_add(1);
                let mut target = Vec::new();
                inode.read_all(media, superblock, &mut |bytes| {
                    target.extend_from_slice(bytes);
                    Ok(())
                })?;
                if target.first() == Some(&b'/') {
                    position = root;
                }
                pending.extend(components(&target));
                continue;
            }
        }
        position = next;
    }
    Ok(position)
}

/// The end of a slash-terminated path still requires following the preceding link.
enum PathStep {
    /// Look up these bytes in the current directory. An empty interior name does not exist.
    Name(Vec<u8>),
    /// There is no further name to look up after the last slash.
    End,
}

/// Reverses the path for the lookup stack. The caller selects the root for an absolute path.
fn components(path: &[u8]) -> impl Iterator<Item = PathStep> + '_ {
    path.strip_prefix(b"/")
        .unwrap_or(path)
        .rsplit(|byte| *byte == b'/')
        .enumerate()
        .map(|(index, name)| {
            if index == 0 && name.is_empty() {
                PathStep::End
            } else {
                PathStep::Name(name.to_vec())
            }
        })
}

/// Rebuilds the absolute path of a directory from its parent entries.
/// # Errors
/// Reports directories that no parent lists and parent cycles.
pub fn directory_path(media: &Media, superblock: &Superblock, number: u32) -> io::Result<String> {
    let mut names = Vec::new();
    let mut position = number;
    while position != ROOT {
        if names.len() > 4096 {
            return Err(damaged("directory parents form a cycle"));
        }
        let missing = || damaged("directory is not listed by its parent");
        let listed = entries(
            media,
            superblock,
            &Inode::read(media, superblock, position)?,
        )?;
        let parent = listed
            .iter()
            .find(|entry| entry.name == b"..")
            .ok_or_else(missing)?
            .inode;
        let name = entries(media, superblock, &Inode::read(media, superblock, parent)?)?
            .into_iter()
            .find(|entry| entry.inode == position && entry.name != b"." && entry.name != b"..")
            .ok_or_else(missing)?
            .name;
        names.push(String::from_utf8_lossy(&name).into_owned());
        position = parent;
    }
    let mut path = String::new();
    while let Some(name) = names.pop() {
        path.push('/');
        path.push_str(&name);
    }
    if path.is_empty() {
        path.push('/');
    }
    Ok(path)
}
