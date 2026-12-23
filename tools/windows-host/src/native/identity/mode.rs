//! Inode-relative security changes preserve ACLs and do not round-trip Windows ACEs.
use super::super::{control, stat};
use super::{FileHandle, completed, invalid};
use crate::LinkMode;
use ext4_core::{Ext4Gid, Ext4Owner, Ext4Permissions, Ext4Security, Ext4Uid};
use ext4_security::{Ownership, SET_POSIX_SECURITY_FSCTL, SecurityEdit};
use std::{io, path::Path};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, WRITE_DAC,
    WRITE_OWNER,
};

/// Returns the old and acknowledged twelve-bit modes from a conditional update.
/// # Errors
/// Rejects links, file-type bits, stale starting security, missing grants or a failed close.
pub fn change_permissions(
    path: &Path,
    links: LinkMode,
    select: impl FnOnce(u16, bool) -> u16,
) -> Result<(u16, u16), InodeChangeError> {
    change(path, links, WRITE_DAC, |current| {
        let directory = match current.mode & 0o170000 {
            0o040000 => true,
            0o100000 => false,
            _ => return Err(io::Error::other("unsupported chmod file type")),
        };
        let bits = current.mode & 0o7777;
        let permissions = |value| {
            Ext4Permissions::new(value).map_err(|_| io::Error::other("invalid permission bits"))
        };
        let owner = Ext4Owner::new(
            Ext4Uid::from_u32(current.uid),
            Ext4Gid::from_u32(current.gid),
        );
        let expected = Ext4Security::new(owner, permissions(bits)?);
        let requested = permissions(select(bits, directory))?;
        Ok((
            SecurityEdit::Mode {
                expected,
                requested,
            },
            (bits, requested.as_u16()),
        ))
    })
}

/// Changes only the named components. SID resolution happens in the mounted operation.
/// # Errors
/// Propagates open, identity, authorization, journal or release failures.
pub fn change_ownership(
    path: &Path,
    links: LinkMode,
    ownership: Ownership,
) -> Result<(), InodeChangeError> {
    change(path, links, WRITE_OWNER, |_| {
        Ok((SecurityEdit::Ownership(ownership), ()))
    })
}
