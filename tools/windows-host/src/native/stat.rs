//! Linux stat fields from the driver, on the handle that may later change the inode.
use super::{FileHandle, completed};
use crate::{LinkMode, PosixStat};
use ext4_control::stat::{
    MAX_LINK_TARGET_BYTES, POSIX_STAT_BYTES, QUERY_POSIX_STAT_FSCTL, StatQuery,
};
use std::{io, path::Path};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
};

/// Reads the selected link or its target without permission to read its contents.
/// # Errors
/// Rejects a foreign volume, an invalid record or failed handle release.
pub fn posix_stat(path: &Path, links: LinkMode) -> io::Result<PosixStat> {
    let file = open(path, links)?;
    completed(query(&file), file.close())
}

/// Reads fields and, only for a native ext4 symlink, its original target bytes on the same handle.
/// # Errors
/// A rejected readlink selector, oversized target or short reply cannot stand in for a target.
pub fn posix_stat_with_target(
    path: &Path,
    links: LinkMode,
) -> io::Result<(PosixStat, Option<Vec<u8>>)> {
    let file = open(path, links)?;
    let observed = query(&file).and_then(|stat| {
        let target = if stat.mode & 0o170000 == 0o120000 {
            let size = usize::try_from(stat.size).map_err(io::Error::other)?;
            if size > MAX_LINK_TARGET_BYTES {
                return Err(io::Error::other(
                    "ext4 symlink exceeds one filesystem block",
                ));
            }
            let mut target = vec![0; size];
            let count = super::control::exchange(
                &file,
                QUERY_POSIX_STAT_FSCTL,
                StatQuery::LinkTarget.input(),
                &mut target,
            )?;
            if count != size {
                return Err(io::Error::other("short ext4 symlink target reply"));
            }
            Some(target)
        } else {
            None
        };
        Ok((stat, target))
    });
    completed(observed, file.close())
}

/// # Errors
/// Opening a link itself must not traverse or require access to its referent.
fn open(path: &Path, links: LinkMode) -> io::Result<FileHandle> {
    let flags = FILE_FLAG_BACKUP_SEMANTICS
        | match links {
            LinkMode::Follow => 0,
            LinkMode::Itself => FILE_FLAG_OPEN_REPARSE_POINT,
        };
    FileHandle::open(path, FILE_READ_ATTRIBUTES, flags)
}

/// Reads the security state from the very handle on which a mode may be changed.
/// # Errors
/// Propagates control failures and rejects an invalid record.
pub(super) fn query(file: &FileHandle) -> io::Result<PosixStat> {
    let mut bytes = [0; POSIX_STAT_BYTES];
    let length = file.control(QUERY_POSIX_STAT_FSCTL, &mut bytes)?;
    PosixStat::decode(bytes.get(..length).unwrap_or_default())
        .map_err(|_| io::Error::other("invalid ext4 stat reply"))
}
