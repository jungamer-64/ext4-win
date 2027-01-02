//! Inode controls retain the same handle through preparation and acknowledgement.
use super::identity::{ManagementFailure, with_volume_management};
use super::{FileHandle, completed, control, stat};
use crate::LinkMode;
use ext4_control::attributes::*;
use ext4_core::{AclKind, ProjectEdit, XattrValue};
use ext4_security::{PrincipalQuery, RESOLVE_PRINCIPAL_FSCTL};
use std::{io, path::Path};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_EA,
    FILE_WRITE_EA, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
/// Diagnostic for a name without a stored value.
const NO_ATTRIBUTE: &str = "no such attribute";

/// The last acknowledged stage determines whether another command can safely retry.
#[derive(Debug)]
pub enum ChangeError {
    /// No change was submitted.
    Preparation(io::Error),
    /// The attribute to remove does not exist, so nothing changed.
    Absent,
    /// Re-query the target before retrying an edit.
    Unacknowledged {
        /// Submission diagnostic.
        source: io::Error,
        /// A separate failure releasing this handle.
        release: Option<io::Error>,
    },
    /// The change completed but the handle could not be released.
    Release(io::Error),
}
impl core::fmt::Display for ChangeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Preparation(error) => write!(f, "change not submitted: {error}"),
            Self::Absent => f.write_str(NO_ATTRIBUTE),
            Self::Unacknowledged { source, release } => {
                write!(
                    f,
                    "change not acknowledged: {source}. Query the current state before retrying"
                )?;
                if let Some(error) = release {
                    write!(f, ". Handle release failed: {error}")?;
                }
                Ok(())
            }
            Self::Release(error) => {
                write!(f, "change applied but handle release failed: {error}")
            }
        }
    }
}
impl core::error::Error for ChangeError {}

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
    /// Move the inode between projects.
    Project,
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
) -> Result<T, ChangeError> {
    let (access, code) = match kind {
        Edit::Mode => (WRITE_DAC, ext4_security::SET_POSIX_SECURITY_FSCTL),
        Edit::Ownership => (WRITE_OWNER, ext4_security::SET_POSIX_SECURITY_FSCTL),
        Edit::Acl => (WRITE_DAC | READ_CONTROL, SET_POSIX_ACL_FSCTL),
        Edit::User => (FILE_WRITE_EA, SET_USER_XATTR_FSCTL),
        Edit::Project => (WRITE_DAC, ext4_control::quota::SET_PROJECT_FSCTL),
    };
    let file = open(path, links, access).map_err(ChangeError::Preparation)?;
    let (bytes, output) = match stat::query(&file).and_then(|current| prepare(&file, current)) {
        Ok(value) => value,
        Err(error) => {
            return completed(Err(error), file.close()).map_err(ChangeError::Preparation);
        }
    };
    submit(file, code, &bytes)?;
    Ok(output)
}

/// Runs one change with the caller's volume-management privilege enabled on a private thread.
/// # Errors
/// A token without the privilege submits nothing. A lost thread leaves the outcome unknown.
pub(super) fn managed<T: Send>(
    work: impl FnOnce() -> Result<T, ChangeError> + Send,
) -> Result<T, ChangeError> {
    managed_outcome(with_volume_management(work))
}

/// Runs one change with the volume-management privilege when the caller holds it, and with the
/// caller's ordinary rights otherwise. The volume's access model decides whether those suffice.
/// # Errors
/// A lost thread leaves the outcome unknown. Otherwise returns the change's own failure.
pub(super) fn managed_if_held<T: Send>(
    work: impl Fn() -> Result<T, ChangeError> + Sync,
) -> Result<T, ChangeError> {
    match with_volume_management(&work) {
        // The privilege is enabled before the change starts, so nothing ran.
        Err(ManagementFailure::Preparation(_)) => work(),
        outcome => managed_outcome(outcome),
    }
}

/// Combines the change's own result with the end of its impersonation.
/// # Errors
/// Returns the failed stage in order: privilege, lost thread, change, reversion.
fn managed_outcome<T>(
    outcome: Result<(Result<T, ChangeError>, io::Result<()>), ManagementFailure>,
) -> Result<T, ChangeError> {
    let (result, reversion) = outcome.map_err(|failure| match failure {
        ManagementFailure::Preparation(error) => ChangeError::Preparation(error),
        ManagementFailure::Unacknowledged(source) => ChangeError::Unacknowledged {
            source,
            release: None,
        },
    })?;
    let output = result?;
    reversion.map_err(ChangeError::Release)?;
    Ok(output)
}

/// Submits one change and consumes its handle.
/// # Errors
/// Reports a missing attribute as no change. Any other transport failure leaves the outcome
/// unknown, because the driver may have committed.
pub(super) fn submit(file: FileHandle, code: u32, bytes: &[u8]) -> Result<(), ChangeError> {
    match control::attribute_exchange(&file, code, bytes, &mut []) {
        Ok(Some(_)) => file.close().map_err(ChangeError::Release),
        Ok(None) => {
            completed(Ok(()), file.close()).map_err(ChangeError::Preparation)?;
            Err(ChangeError::Absent)
        }
        Err(source) => Err(ChangeError::Unacknowledged {
            source,
            release: file.close().err(),
        }),
    }
}

/// Changes the named inode's project, its inheritance, or both.
/// # Errors
/// Refuses inheritance on anything but a directory before submitting the change.
pub fn change_project(path: &Path, edit: ProjectEdit) -> Result<(), ChangeError> {
    change(path, LinkMode::Itself, Edit::Project, |_, current| {
        if edit.inherit == Some(true) && current.mode & 0o170000 != 0o040000 {
            return Err(io::Error::other(
                "only a directory passes its project to new children",
            ));
        }
        Ok((ext4_control::quota::encode_project_edit(edit).to_vec(), ()))
    })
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
    let n = control::attribute_exchange(file, QUERY_USER_XATTR_FSCTL, local, &mut bytes)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, NO_ATTRIBUTE))?;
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
) -> Result<(), ChangeError> {
    let bytes = edit
        .encode()
        .map_err(|_| ChangeError::Preparation(io::Error::other("invalid user attribute")))?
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
        resolve(self.file, query)?
            .ok_or_else(|| io::Error::other("Windows account has no numeric ID on this filesystem"))
    }
}

/// Interprets an account on the filesystem of an open handle. An unmapped account has no number.
/// # Errors
/// Reports allocation, transport and reply failures.
pub(super) fn resolve(file: &FileHandle, query: PrincipalQuery) -> io::Result<Option<u32>> {
    let input = query
        .encode()
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut id = [0; 4];
    match control::exchange(file, RESOLVE_PRINCIPAL_FSCTL, &input, &mut id) {
        Ok(length) if length == id.len() => Ok(Some(u32::from_le_bytes(id))),
        Ok(_) => Err(io::Error::other("invalid principal reply")),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(None),
        Err(error) => Err(error),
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
) -> Result<(), ChangeError> {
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
