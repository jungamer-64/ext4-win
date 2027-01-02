//! Inode-relative security changes preserve ACLs and do not round-trip Windows ACEs.
use super::super::{
    attributes::{ChangeError, Edit, change, managed, managed_if_held},
    stat,
};
use super::invalid;
use crate::{LinkMode, PosixStat};
use ext4_core::{Ext4Gid, Ext4Owner, Ext4Permissions, Ext4Security, Ext4Uid};
use ext4_security::{Ownership, SecurityEdit};
use std::{io, path::Path};

/// Calculates a conditional edit from the security observed on one open.
/// # Errors
/// Rejects links, special files and values outside the twelve permission bits.
fn mode_edit(
    current: PosixStat,
    select: impl Fn(u16, bool) -> u16,
) -> io::Result<(SecurityEdit, (u16, u16))> {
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
    let edit = SecurityEdit::Mode {
        expected,
        requested,
    };
    Ok((edit, (bits, requested.as_u16())))
}

/// Returns the old and acknowledged twelve-bit modes from a conditional update.
///
/// An edit that grants setid execution enables the caller's volume-management privilege. Another
/// edit never does, so a file changed in between is denied instead of gaining that execution.
/// # Errors
/// Rejects links, file-type bits, stale starting security, missing grants or a failed close.
pub fn change_permissions(
    path: &Path,
    links: LinkMode,
    select: impl Fn(u16, bool) -> u16 + Send,
) -> Result<(u16, u16), ChangeError> {
    let observed = stat::posix_stat(path, links).map_err(ChangeError::Preparation)?;
    let (planned, _) = mode_edit(observed, &select).map_err(ChangeError::Preparation)?;
    let work = move || {
        change(path, links, Edit::Mode, |_, current| {
            let (edit, modes) = mode_edit(current, select)?;
            Ok((edit.encode().map_err(invalid)?, modes))
        })
    };
    if planned.requires_management() {
        managed(work)
    } else {
        work()
    }
}

/// Changes only the named components. SID resolution happens in the mounted operation.
///
/// A volume with stored Windows access lists requires the volume-management privilege, because
/// its `WRITE_OWNER` right covers the Windows owner alone.
/// # Errors
/// Propagates open, identity, authorization, journal or release failures.
pub fn change_ownership(
    path: &Path,
    links: LinkMode,
    ownership: Ownership,
) -> Result<(), ChangeError> {
    managed_if_held(|| {
        change(path, links, Edit::Ownership, |_, _| {
            Ok((
                SecurityEdit::Ownership(ownership)
                    .encode()
                    .map_err(invalid)?,
                (),
            ))
        })
    })
}
