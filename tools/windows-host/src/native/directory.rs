//! Directory-bound comparison controls with explicit transport and release outcomes.
use super::{FileHandle, control};
use crate::DirectoryCaseSensitivity;
use ext4_core::DirectoryCasefold;
use std::{io, path::Path};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_CASE_SENSITIVE_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
    FILE_WRITE_ATTRIBUTES, FileCaseSensitiveInfo, GetFileInformationByHandleEx,
    SetFileInformationByHandle,
};

/// Windows `FILE_CS_FLAG_CASE_SENSITIVE_DIR`.
const FILE_CS_FLAG_CASE_SENSITIVE_DIR: u32 = 0x0000_0001;

/// Directory state controlled through one directory handle.
pub trait DirectoryControlState: Copy + core::fmt::Debug {
    /// Command that observes this state before a retry.
    const OBSERVE_COMMAND: &'static str;
}

impl DirectoryControlState for DirectoryCasefold {
    const OBSERVE_COMMAND: &'static str = "lsattr -d";
}

impl DirectoryControlState for DirectoryCaseSensitivity {
    const OBSERVE_COMMAND: &'static str = "ext4ctl case-sensitive show";
}

/// Directory control failures retain whether a journaled transition may have completed.
#[derive(Debug)]
pub enum DirectoryControlError<S> {
    /// No request was submitted.
    Preparation(io::Error),
    /// No authoritative observation arrived; release failure is retained independently.
    Query {
        /// Transport or reply validation failure.
        source: io::Error,
        /// Native release failure after the failed observation.
        release: Option<io::Error>,
    },
    /// A submitted transition may have committed; observe the directory before retrying.
    Unacknowledged {
        /// Requested state.
        requested: S,
        /// Transport failure after submission.
        source: io::Error,
        /// Native release failure after the unacknowledged submission.
        release: Option<io::Error>,
    },
    /// A successful observation or durable transition preceded release failure.
    Release {
        /// Authoritative acknowledged state.
        state: S,
        /// Native release diagnostic; it does not revoke the acknowledgement.
        source: io::Error,
    },
}
impl<S: DirectoryControlState> core::fmt::Display for DirectoryControlError<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Preparation(source) => write!(f, "directory control was not submitted: {source}"),
            Self::Query { source, release } => {
                write!(f, "directory state query failed: {source}")?;
                if let Some(release) = release {
                    write!(f, "; handle release also failed: {release}")?;
                }
                Ok(())
            }
            Self::Unacknowledged {
                source, release, ..
            } => {
                write!(
                    f,
                    "directory state outcome unknown; use {} before retrying: {source}",
                    S::OBSERVE_COMMAND
                )?;
                if let Some(release) = release {
                    write!(f, "; handle release also failed: {release}")?;
                }
                Ok(())
            }
            Self::Release { source, .. } => write!(
                f,
                "directory state acknowledged, then handle release failed: {source}"
            ),
        }
    }
}
impl<S: DirectoryControlState> core::error::Error for DirectoryControlError<S> {}

/// Selects access and effect classification before any native submission.
#[derive(Clone, Copy, Debug)]
enum DirectoryControl<S> {
    /// Read current committed metadata.
    Query,
    /// Change the directory state through a journaled transition.
    Set(S),
}

/// Runs one synchronous directory-bound control and explicitly observes native handle release.
/// # Errors
/// An open failure is `Preparation`. A failed exchange retains any close error alongside
/// `Query` or the unacknowledged requested state. After a successful exchange, a close
/// failure carries the observed state instead.
fn request<S: DirectoryControlState>(
    path: &Path,
    links: crate::LinkMode,
    action: DirectoryControl<S>,
    exchange: impl FnOnce(&FileHandle, DirectoryControl<S>) -> io::Result<S>,
) -> Result<S, DirectoryControlError<S>> {
    let access = match action {
        DirectoryControl::Query => FILE_READ_ATTRIBUTES,
        DirectoryControl::Set(_) => FILE_WRITE_ATTRIBUTES,
    };
    let file = FileHandle::open(
        path,
        access,
        FILE_FLAG_BACKUP_SEMANTICS
            | match links {
                crate::LinkMode::Follow => 0,
                crate::LinkMode::Itself => {
                    windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT
                }
            },
    )
    .map_err(DirectoryControlError::Preparation)?;
    let result = exchange(&file, action);
    let close = file.close();
    match result {
        Ok(state) => match close {
            Ok(()) => Ok(state),
            Err(source) => Err(DirectoryControlError::Release { state, source }),
        },
        Err(source) => Err(match action {
            DirectoryControl::Query => DirectoryControlError::Query {
                source,
                release: close.err(),
            },
            DirectoryControl::Set(requested) => DirectoryControlError::Unacknowledged {
                requested,
                source,
                release: close.err(),
            },
        }),
    }
}

/// Reads inode attributes without dereferencing a final reparse point.
/// # Errors
/// Reports an inaccessible object, unsupported control, malformed reply or close failure.
pub fn inode_attributes(path: &Path) -> io::Result<ext4_core::InodeAttributes> {
    let file = FileHandle::open(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_FLAG_BACKUP_SEMANTICS
            | windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
    )?;
    let mut bytes = [0; ext4_control::INODE_ATTRIBUTES_BYTES];
    let result = file
        .control(ext4_control::QUERY_INODE_ATTRIBUTES_FSCTL, &mut bytes)
        .and_then(|length| {
            let reply = bytes
                .get(..length)
                .ok_or_else(|| io::Error::other("invalid attribute reply length"))?;
            ext4_control::decode_inode_attributes(reply)
                .map_err(|error| io::Error::other(format!("invalid inode attributes: {error:?}")))
        });
    super::completed(result, file.close())
}

/// Exchanges Windows case sensitivity through `FileCaseSensitiveInfo`.
/// # Errors
/// Returns native failures or a reply carrying undefined flags.
fn case_sensitivity_exchange(
    file: &FileHandle,
    action: DirectoryControl<DirectoryCaseSensitivity>,
) -> io::Result<DirectoryCaseSensitivity> {
    let handle = file.raw()?;
    let size = u32::try_from(size_of::<FILE_CASE_SENSITIVE_INFO>()).map_err(io::Error::other)?;
    match action {
        DirectoryControl::Query => {
            let mut info = FILE_CASE_SENSITIVE_INFO::default();
            let success = unsafe {
                // SAFETY: The retained handle and the initialized record outlive this
                // synchronous call, and `size` is the record's exact byte length.
                GetFileInformationByHandleEx(
                    handle,
                    FileCaseSensitiveInfo,
                    (&raw mut info).cast(),
                    size,
                )
            };
            if success == 0 {
                return Err(io::Error::last_os_error());
            }
            match info.Flags {
                0 => Ok(DirectoryCaseSensitivity::Disabled),
                FILE_CS_FLAG_CASE_SENSITIVE_DIR => Ok(DirectoryCaseSensitivity::Enabled),
                flags => Err(io::Error::other(format!(
                    "invalid case-sensitivity reply flags {flags:#x}"
                ))),
            }
        }
        DirectoryControl::Set(state) => {
            let info = FILE_CASE_SENSITIVE_INFO {
                Flags: match state {
                    DirectoryCaseSensitivity::Disabled => 0,
                    DirectoryCaseSensitivity::Enabled => FILE_CS_FLAG_CASE_SENSITIVE_DIR,
                },
            };
            let success = unsafe {
                // SAFETY: The retained handle and the initialized record outlive this
                // synchronous call, and `size` is the record's exact byte length.
                SetFileInformationByHandle(
                    handle,
                    FileCaseSensitiveInfo,
                    (&raw const info).cast(),
                    size,
                )
            };
            if success == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(state)
        }
    }
}

/// Changes comparison state through a retained attribute-write handle; no automatic retry occurs.
/// The filesystem must declare casefold and the directory must be empty at commit preparation.
/// # Errors
/// An open failure precedes the request. Exchange failure retains the requested casefold
/// state and any close error. A release error holds the acknowledged state.
pub fn set_directory_casefold(
    path: &Path,
    state: DirectoryCasefold,
) -> Result<DirectoryCasefold, DirectoryControlError<DirectoryCasefold>> {
    request(
        path,
        crate::LinkMode::Itself,
        DirectoryControl::Set(state),
        |file, _| {
            control::exchange(
                file,
                ext4_control::SET_DIRECTORY_CASEFOLD_FSCTL,
                &ext4_control::encode_casefold(state),
                &mut [],
            )
            .map(|_| state)
        },
    )
}

/// Observes the Windows case sensitivity of the directory selected by `path`.
/// # Errors
/// Reports failure to open or query the directory. A query error also retains any close
/// failure. If only closing fails, the error holds the observed case-sensitivity state.
pub fn query_directory_case_sensitivity(
    path: &Path,
) -> Result<DirectoryCaseSensitivity, DirectoryControlError<DirectoryCaseSensitivity>> {
    request(
        path,
        crate::LinkMode::Follow,
        DirectoryControl::Query,
        case_sensitivity_exchange,
    )
}
/// Changes Windows case sensitivity through a retained attribute-write handle; no automatic retry
/// occurs. The directory must be empty unless it already has the requested state.
/// # Errors
/// An open failure precedes the request. Exchange failure retains the requested sensitivity
/// and any close error. A release error holds the acknowledged state.
pub fn set_directory_case_sensitivity(
    path: &Path,
    state: DirectoryCaseSensitivity,
) -> Result<DirectoryCaseSensitivity, DirectoryControlError<DirectoryCaseSensitivity>> {
    request(
        path,
        crate::LinkMode::Follow,
        DirectoryControl::Set(state),
        case_sensitivity_exchange,
    )
}
