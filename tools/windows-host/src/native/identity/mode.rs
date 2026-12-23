//! Handle-bound ext4 permission inspection and DACL replacement.
use super::{FileHandle, completed, file_security::descriptor_words, invalid};
use ext4_security::{MAX_DESCRIPTOR_BYTES, ProjectedMode, QUERY_VOLUME_IDENTITY_FSCTL};
use std::{io, path::Path};
use windows_sys::Win32::{
    Security::{DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, SetKernelObjectSecurity},
    Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_READ_ATTRIBUTES, FileBasicInfo, GetFileInformationByHandleEx, READ_CONTROL, WRITE_DAC,
    },
};

/// The setter can fail after submission or the handle can fail to close after acknowledgement.
#[derive(Debug)]
pub enum ChmodError {
    /// No DACL replacement was submitted.
    Preparation(io::Error),
    /// Query the mode before deciding whether to repeat a symbolic change.
    Unacknowledged {
        /// Complete requested rwx bits.
        requested: u16,
        /// Native setter failure.
        source: io::Error,
        /// Additional close failure, if any.
        release: Option<io::Error>,
    },
    /// Windows acknowledged the mode before handle release failed.
    Release {
        /// Acknowledged rwx bits.
        mode: u16,
        /// Failure consuming the file handle.
        source: io::Error,
    },
}

impl core::fmt::Display for ChmodError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Preparation(source) => write!(f, "chmod was not submitted: {source}"),
            Self::Unacknowledged {
                requested,
                source,
                release,
            } => {
                write!(
                    f,
                    "chmod {requested:03o} outcome unknown: {source}. Check stat -c %a before retrying"
                )?;
                if let Some(error) = release {
                    write!(f, ". Handle release failed: {error}")?;
                }
                Ok(())
            }
            Self::Release { mode, source } => write!(
                f,
                "chmod {mode:03o} succeeded but closing the handle failed: {source}"
            ),
        }
    }
}
impl core::error::Error for ChmodError {}

/// Require the ext4 control on this handle, including after path redirection. Only a plain
/// owner/group/other projection can be rewritten without losing named ACL entries.
/// # Errors
/// Returns native query failures or a descriptor outside the ext4 mode contract.
fn query(file: &FileHandle) -> io::Result<ProjectedMode> {
    let mut uuid = [0; 16];
    let size = file
        .control(QUERY_VOLUME_IDENTITY_FSCTL, &mut uuid)
        .map_err(|error| {
            if error.raw_os_error() == Some(1) {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "chmod requires an ext4-win file or directory",
                )
            } else {
                error
            }
        })?;
    if size != uuid.len() {
        return Err(io::Error::other("invalid ext4 volume identity reply"));
    }
    let handle = file.raw()?;
    let mut words = descriptor_words(MAX_DESCRIPTOR_BYTES)?;
    let capacity = u32::try_from(MAX_DESCRIPTOR_BYTES).map_err(io::Error::other)?;
    let mut length = 0;
    let ok = unsafe {
        // SAFETY: The handle is retained and the initialized DWORD buffer covers capacity bytes.
        // The synchronous query writes its returned length to a separate live slot.
        GetKernelObjectSecurity(
            handle,
            ext4_security::Components::ALL.bits(),
            words.as_mut_ptr().cast(),
            capacity,
            &mut length,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let length = usize::try_from(length).map_err(io::Error::other)?;
    if length > MAX_DESCRIPTOR_BYTES {
        return Err(io::Error::other("invalid security descriptor length"));
    }
    let bytes = unsafe {
        // SAFETY: The native query has ended. The initialized allocation remains immutable
        // while the bounded descriptor is parsed and its principal SIDs are copied.
        core::slice::from_raw_parts(words.as_ptr().cast::<u8>(), length)
    };
    ProjectedMode::decode(bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("expected a plain ext4 mode without an extended ACL ({error:?})"),
        )
    })
}

/// Reads the nine rwx bits for a file or directory, following the selected path.
/// # Errors
/// Returns open, ext4 identity, security query, representation or release failures.
pub fn file_mode(path: &Path) -> io::Result<u16> {
    let file = FileHandle::open(path, READ_CONTROL, FILE_FLAG_BACKUP_SEMANTICS)?;
    completed(query(&file).map(ProjectedMode::bits), file.close())
}

/// Calculates a replacement from the observed rwx bits and directory status. Query and
/// publication share one opened object. Concurrent DACL writers can replace each other's
/// changes, so callers must serialize edits that depend on a particular starting mode.
/// # Errors
/// Preserves whether submission occurred and whether Windows acknowledged the replacement.
pub fn change_file_mode(
    path: &Path,
    links: crate::LinkMode,
    change: impl FnOnce(u16, bool) -> u16,
) -> Result<u16, ChmodError> {
    let file = FileHandle::open(
        path,
        READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
        FILE_FLAG_BACKUP_SEMANTICS
            | match links {
                crate::LinkMode::Follow => 0,
                crate::LinkMode::Itself => {
                    windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT
                }
            },
    )
    .map_err(ChmodError::Preparation)?;
    let prepared = (|| {
        let current = query(&file)?;
        let handle = file.raw()?;
        let mut info = FILE_BASIC_INFO::default();
        let size = u32::try_from(size_of::<FILE_BASIC_INFO>()).map_err(io::Error::other)?;
        let ok = unsafe {
            // SAFETY: The retained file has attribute-read rights and info is writable for
            // the complete FileBasicInfo record during this synchronous query.
            GetFileInformationByHandleEx(handle, FileBasicInfo, (&raw mut info).cast(), size)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if links == crate::LinkMode::Itself
            && info.FileAttributes
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                != 0
        {
            return Err(io::Error::other(
                "refusing to change a redirected entry during traversal",
            ));
        }
        let requested = change(
            current.bits(),
            info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0,
        );
        let descriptor = current.replacement(requested).map_err(invalid)?;
        Ok((handle, requested, descriptor))
    })();
    let (handle, requested, descriptor) = match prepared {
        Ok(value) => value,
        Err(error) => return completed(Err(error), file.close()).map_err(ChmodError::Preparation),
    };
    let ok = unsafe {
        // SAFETY: RTL built the complete aligned self-relative image. The synchronous
        // setter reads only the DACL and both image and WRITE_DAC handle stay live.
        SetKernelObjectSecurity(
            handle,
            DACL_SECURITY_INFORMATION,
            descriptor.bytes().as_ptr().cast_mut().cast(),
        )
    };
    if ok == 0 {
        return Err(ChmodError::Unacknowledged {
            requested,
            source: io::Error::last_os_error(),
            release: file.close().err(),
        });
    }
    file.close().map_err(|source| ChmodError::Release {
        mode: requested,
        source,
    })?;
    Ok(requested)
}
