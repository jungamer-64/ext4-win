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

/// The last acknowledged stage determines whether another command can safely retry.
#[derive(Debug)]
pub enum SecurityChangeError {
    /// No security control was submitted.
    Preparation(io::Error),
    /// Re-query the target before retrying an edit.
    Unacknowledged {
        /// Submission diagnostic.
        source: io::Error,
        /// A separate failure releasing this handle.
        release: Option<io::Error>,
    },
    /// Security change completed but the handle could not be released.
    Release(io::Error),
}
impl core::fmt::Display for SecurityChangeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Preparation(error) => write!(f, "security change not submitted: {error}"),
            Self::Unacknowledged { source, release } => {
                write!(
                    f,
                    "security change not acknowledged: {source}. Check stat before retrying"
                )?;
                if let Some(error) = release {
                    write!(f, ". Handle release failed: {error}")?;
                }
                Ok(())
            }
            Self::Release(error) => {
                write!(f, "security changed but handle release failed: {error}")
            }
        }
    }
}
impl core::error::Error for SecurityChangeError {}

/// Retains the target over observation, edit construction, and synchronous submission.
/// # Errors
/// A failed control may have committed. Handle release cannot erase an acknowledged edit.
fn change<T>(
    path: &Path,
    links: LinkMode,
    access: u32,
    prepare: impl FnOnce(crate::PosixStat) -> io::Result<(SecurityEdit, T)>,
) -> Result<T, SecurityChangeError> {
    let flags = FILE_FLAG_BACKUP_SEMANTICS
        | match links {
            LinkMode::Itself => FILE_FLAG_OPEN_REPARSE_POINT,
            LinkMode::Follow => 0,
        };
    let file = FileHandle::open(path, FILE_READ_ATTRIBUTES | access, flags)
        .map_err(SecurityChangeError::Preparation)?;
    let result = stat::query(&file)
        .and_then(prepare)
        .and_then(|(edit, output)| {
            let bytes = edit.encode().map_err(invalid)?;
            Ok((bytes, output))
        });
    let (bytes, output) = match result {
        Ok(value) => value,
        Err(error) => {
            return completed(Err(error), file.close()).map_err(SecurityChangeError::Preparation);
        }
    };
    if let Err(source) = control::exchange(&file, SET_POSIX_SECURITY_FSCTL, &bytes, &mut []) {
        return Err(SecurityChangeError::Unacknowledged {
            source,
            release: file.close().err(),
        });
    }
    file.close().map_err(SecurityChangeError::Release)?;
    Ok(output)
}

/// Returns the old and acknowledged twelve-bit modes from a conditional update.
/// # Errors
/// Rejects links, file-type bits, stale starting security, missing grants or a failed close.
pub fn change_permissions(
    path: &Path,
    links: LinkMode,
    select: impl FnOnce(u16, bool) -> u16,
) -> Result<(u16, u16), SecurityChangeError> {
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
) -> Result<(), SecurityChangeError> {
    change(path, links, WRITE_OWNER, |_| {
        Ok((SecurityEdit::Ownership(ownership), ()))
    })
}
