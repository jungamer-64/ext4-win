//! Linux stat fields from the driver, on the handle that may later change the inode.
use super::{FileHandle, completed};
use crate::{LinkMode, PosixStat};
use ext4_control::stat::{POSIX_STAT_BYTES, QUERY_POSIX_STAT_FSCTL};
use std::{io, path::Path};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
};

/// Reads the selected link or its target without permission to read its contents.
/// # Errors
/// Rejects a foreign volume, an invalid record or failed handle release.
pub fn posix_stat(path: &Path, links: LinkMode) -> io::Result<PosixStat> {
    let flags = FILE_FLAG_BACKUP_SEMANTICS
        | match links {
            LinkMode::Follow => 0,
            LinkMode::Itself => FILE_FLAG_OPEN_REPARSE_POINT,
        };
    let file = FileHandle::open(path, FILE_READ_ATTRIBUTES, flags)?;
    completed(query(&file), file.close())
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
