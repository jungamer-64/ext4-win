//! Inode controls retain the same handle through preparation and acknowledgement.
use super::{FileHandle, completed, control, stat};
use crate::LinkMode;
use ext4_control::attributes::*;
use ext4_core::{AclKind, XattrValue};
use ext4_security::{PrincipalQuery, RESOLVE_PRINCIPAL_FSCTL};
use std::{io, path::Path};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_EA,
    FILE_WRITE_EA, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
/// The last acknowledged stage determines whether another command can safely retry.
#[derive(Debug)]
pub enum InodeChangeError {
    /// No inode control was submitted.
    Preparation(io::Error),
    /// Re-query the target before retrying an edit.
    Unacknowledged {
        /// Submission diagnostic.
        source: io::Error,
        /// A separate failure releasing this handle.
        release: Option<io::Error>,
    },
    /// Inode change completed but the handle could not be released.
    Release(io::Error),
}
impl core::fmt::Display for InodeChangeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Preparation(error) => write!(f, "inode change not submitted: {error}"),
            Self::Unacknowledged { source, release } => {
                write!(
                    f,
                    "inode change not acknowledged: {source}. Re-query the inode before retrying"
                )?;
                if let Some(error) = release {
                    write!(f, ". Handle release failed: {error}")?;
                }
                Ok(())
            }
            Self::Release(error) => {
                write!(f, "inode changed but handle release failed: {error}")
            }
        }
    }
}
impl core::error::Error for InodeChangeError {}

/// A mutation selects its handle grant together with the protocol to be submitted.
pub(super) enum Edit {
    /// Apply a conditional mode change.
    Mode,
    /// Change the selected ownership components.
    Ownership,
    /// Apply a conditional access or default ACL edit.
    Acl,
    /// Set or remove a public user value.
    User,
}

/// # Errors
/// Returns failure to acquire the selected grant on the link or its target.
fn open(path: &Path, links: LinkMode, access: u32) -> io::Result<FileHandle> {
    let flags = FILE_FLAG_BACKUP_SEMANTICS
        | match links {
            LinkMode::Itself => FILE_FLAG_OPEN_REPARSE_POINT,
            LinkMode::Follow => 0,
        };
    FileHandle::open(path, access | FILE_READ_ATTRIBUTES, flags)
}

/// # Errors
/// Preparation is side-effect free. A transport failure may follow a committed change.
/// A release failure after acknowledgement never reopens the submission.
pub(super) fn change<T>(
    path: &Path,
    links: LinkMode,
    kind: Edit,
    prepare: impl FnOnce(&FileHandle, crate::PosixStat) -> io::Result<(Vec<u8>, T)>,
) -> Result<T, InodeChangeError> {
    let (access, code) = match kind {
        Edit::Mode => (WRITE_DAC, ext4_security::SET_POSIX_SECURITY_FSCTL),
        Edit::Ownership => (WRITE_OWNER, ext4_security::SET_POSIX_SECURITY_FSCTL),
        Edit::Acl => (WRITE_DAC | READ_CONTROL, SET_POSIX_ACL_FSCTL),
        Edit::User => (FILE_WRITE_EA, SET_USER_XATTR_FSCTL),
    };
    let file = open(path, links, access).map_err(InodeChangeError::Preparation)?;
    let (bytes, output) = match stat::query(&file).and_then(|current| prepare(&file, current)) {
        Ok(value) => value,
        Err(error) => {
            return completed(Err(error), file.close()).map_err(InodeChangeError::Preparation);
        }
    };
    if let Err(source) = control::exchange(&file, code, &bytes, &mut []) {
        return Err(InodeChangeError::Unacknowledged {
            source,
            release: file.close().err(),
        });
    }
    file.close().map_err(InodeChangeError::Release)?;
    Ok(output)
}

/// # Errors
/// Missing attributes are errors. An empty stored value is a successful zero-length reply.
fn user_query(file: &FileHandle, local: &[u8]) -> io::Result<Vec<u8>> {
    let mut bytes = vec![
        0;
        if local.is_empty() {
            LIST_BYTES
        } else {
            XattrValue::MAX_BYTES
        }
    ];
    let n = control::exchange(file, QUERY_USER_XATTR_FSCTL, local, &mut bytes)?;
    bytes.truncate(n);
    Ok(bytes)
}

/// Records from one open. A concurrent writer can change a value between list and fetch.
#[derive(Debug)]
pub struct UserAttribute {
    /// Qualified ext4 name including the user prefix.
    pub name: Vec<u8>,
    /// Present for a value request or a dump.
    pub value: Option<Vec<u8>>,
}

/// # Errors
/// Propagates namespace, resolution and per-value failures without reporting a partial dump.
pub fn user_attributes(
    path: &Path,
    links: LinkMode,
    local: Option<&[u8]>,
    dump: bool,
) -> io::Result<Vec<UserAttribute>> {
    let file = open(path, links, FILE_READ_EA)?;
    let result = (|| {
        if let Some(local) = local {
            if !public_user_name(local) {
                return Err(io::Error::other("invalid user attribute"));
            }
            return Ok(vec![UserAttribute {
                name: [b"user.".as_slice(), local].concat(),
                value: Some(user_query(&file, local)?),
            }]);
        }
        let names = user_query(&file, &[])?;
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let names = names
            .strip_suffix(&[0])
            .ok_or_else(|| io::Error::other("unterminated attribute list"))?;
        names
            .split(|v| *v == 0)
            .map(|name| {
                let local = name
                    .strip_prefix(b"user.")
                    .filter(|part| public_user_name(part))
                    .ok_or_else(|| io::Error::other("invalid attribute name"))?;
                let value = dump.then(|| user_query(&file, local)).transpose()?;
                Ok(UserAttribute {
                    name: name.to_vec(),
                    value,
                })
            })
            .collect()
    })();
    completed(result, file.close())
}

/// # Errors
/// Rejects reserved names and oversized payloads before submitting a change.
pub fn change_user_attribute(
    path: &Path,
    links: LinkMode,
    edit: &UserEdit<'_>,
) -> Result<(), InodeChangeError> {
    let bytes = edit
        .encode()
        .map_err(|_| InodeChangeError::Preparation(io::Error::other("invalid user attribute")))?
        .collect();
    change(path, links, Edit::User, |_, _| Ok((bytes, ())))
}

/// ACLs and inode security from one committed epoch, on the handle that may later edit them.
#[derive(Debug)]
pub struct AclObservation<'a> {
    /// Handle whose filesystem interprets Windows principals.
    file: &'a FileHandle,
    /// Complete state on which an edit is conditional.
    pub snapshot: AclSnapshot<'a>,
    /// Only directories can hold an inheritance ACL.
    pub directory: bool,
}

impl AclObservation<'_> {
    /// Interprets a Windows account through the identity table of this filesystem.
    /// # Errors
    /// Reports an account without a configured number and native control failures.
    pub fn resolve(&self, query: PrincipalQuery) -> io::Result<u32> {
        let input = query
            .encode()
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let mut id = [0; 4];
        let length = control::exchange(self.file, RESOLVE_PRINCIPAL_FSCTL, &input, &mut id)
            .map_err(|error| match error.kind() {
                io::ErrorKind::PermissionDenied => {
                    io::Error::other("Windows account has no numeric ID on this filesystem")
                }
                _ => error,
            })?;
        if length != id.len() {
            return Err(io::Error::other("invalid principal reply"));
        }
        Ok(u32::from_le_bytes(id))
    }
}

/// # Errors
/// Both ACL payloads must fit the returned frame exactly.
fn acl<T>(
    file: &FileHandle,
    mode: u16,
    read: impl FnOnce(&AclObservation<'_>) -> io::Result<T>,
) -> io::Result<T> {
    let mut bytes = vec![0; ACL_BYTES];
    let n = file.control(QUERY_POSIX_ACL_FSCTL, &mut bytes)?;
    bytes.truncate(n);
    let (snapshot, tail) =
        AclSnapshot::split(&bytes).map_err(|_| io::Error::other("invalid ACL snapshot"))?;
    if !tail.is_empty() {
        return Err(io::Error::other("trailing ACL data"));
    }
    read(&AclObservation {
        file,
        snapshot,
        directory: mode & 0o170000 == 0o040000,
    })
}

/// # Errors
/// Propagates READ_CONTROL denial, missing ext4 support, decoding or close failure.
pub fn read_acl<T>(
    path: &Path,
    links: LinkMode,
    read: impl FnOnce(&AclObservation<'_>) -> io::Result<T>,
) -> io::Result<T> {
    let file = open(path, links, READ_CONTROL)?;
    let result = stat::query(&file).and_then(|current| acl(&file, current.mode, read));
    completed(result, file.close())
}

/// # Errors
/// The kernel rechecks the entire snapshot before applying the selected slot.
pub fn change_acl(
    path: &Path,
    links: LinkMode,
    kind: AclKind,
    select: impl FnOnce(&AclObservation<'_>) -> io::Result<Vec<u8>>,
) -> Result<(), InodeChangeError> {
    change(path, links, Edit::Acl, |file, current| {
        acl(file, current.mode, |start| {
            let replacement = select(start)?;
            if !(4..=XattrValue::MAX_BYTES).contains(&replacement.len()) {
                return Err(io::Error::other("invalid replacement length"));
            }
            let mut bytes: Vec<_> = start
                .snapshot
                .encode()
                .map_err(|_| io::Error::other("invalid ACL snapshot"))?
                .collect();
            bytes.push(acl_tag(kind));
            bytes.extend(replacement);
            Ok((bytes, ()))
        })
    })
}
