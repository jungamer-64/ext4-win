//! Coherent ID, mode and size fields from the driver's FILE_STAT_LX_INFORMATION reply.
use super::{FileHandle, completed};
use crate::{LinkMode, PosixStat};
use std::{io, path::Path};
use windows_sys::{
    Wdk::Storage::FileSystem::{
        FILE_STAT_LX_INFORMATION, FileStatLxInformation, NtQueryInformationFile,
    },
    Win32::{
        Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        },
        System::IO::IO_STATUS_BLOCK,
    },
};

/// Reads Linux IDs without inverting ACLs or racing two path opens.
/// # Errors
/// Rejects a foreign volume, missing Linux fields, truncated record or failed handle release.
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
/// Propagates identity, record-length, Linux field availability and conversion failures.
pub(super) fn query(file: &FileHandle) -> io::Result<PosixStat> {
    let mut identity = [0; 16];
    if file.control(ext4_security::QUERY_VOLUME_IDENTITY_FSCTL, &mut identity)? != identity.len() {
        return Err(io::Error::other("invalid ext4 volume identity"));
    }
    let mut info = FILE_STAT_LX_INFORMATION::default();
    let mut iosb = IO_STATUS_BLOCK::default();
    let size = u32::try_from(size_of::<FILE_STAT_LX_INFORMATION>()).map_err(io::Error::other)?;
    let handle = file.raw()?;
    let status = unsafe {
        // SAFETY: The unshared synchronous handle and both aligned output records remain
        // live through completion. The class and capacity describe exactly this structure.
        NtQueryInformationFile(
            handle,
            &mut iosb,
            (&raw mut info).cast(),
            size,
            FileStatLxInformation,
        )
    };
    if status != 0
        || iosb.Information != size_of::<FILE_STAT_LX_INFORMATION>()
        || info.LxFlags & 7 != 7
    {
        return Err(io::Error::other(format!(
            "incomplete ext4 stat (status {status:#010x})"
        )));
    }
    let [a, b, c, d, _, _, _, _] = info.FileId.to_le_bytes();
    Ok(PosixStat {
        inode: u32::from_le_bytes([a, b, c, d]),
        mode: u16::try_from(info.LxMode).map_err(io::Error::other)?,
        uid: info.LxUid,
        gid: info.LxGid,
        links: info.NumberOfLinks,
        size: u64::try_from(info.EndOfFile).map_err(io::Error::other)?,
        allocation: u64::try_from(info.AllocationSize).map_err(io::Error::other)?,
        accessed: unix_seconds(info.LastAccessTime),
        changed: unix_seconds(info.ChangeTime),
        modified: unix_seconds(info.LastWriteTime),
        created: unix_seconds(info.CreationTime),
    })
}

/// Floor before the epoch shift so negative fractional Unix seconds round down.
fn unix_seconds(ticks: i64) -> i64 {
    ticks.div_euclid(10_000_000).saturating_sub(11_644_473_600)
}
