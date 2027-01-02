//! Exclusive owner of user-mode Windows ABI calls, checked buffers and native release.
use core::ptr;
use std::{
    ffi::{OsStr, OsString},
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, IntoRawHandle},
    },
    path::{Path, PathBuf},
    time::Instant,
};
use windows_sys::{
    Wdk::Storage::FileSystem::{
        FileCaseSensitiveInformation, FileNamesInformation, NtQueryDirectoryFile,
        NtQueryDirectoryFileEx, NtQueryInformationFile, NtQueryVolumeInformationFile,
    },
    Win32::{
        Devices::DeviceAndDriverInstallation::SetupGetInfDriverStoreLocationW,
        Foundation::{
            CloseHandle, ERROR_SHARING_VIOLATION, HANDLE, INVALID_HANDLE_VALUE, UNICODE_STRING,
        },
        Security::{CheckTokenMembership, CreateWellKnownSid, WinBuiltinAdministratorsSid},
        Storage::FileSystem::*,
        System::{
            IO::{DeviceIoControl, IO_STATUS_BLOCK},
            Registry::*,
            Services::*,
        },
    },
};

/// Observes bytes available on a borrowed child-output pipe without blocking for EOF.
///
/// Closing a requester need not close pipe handles inherited by another process. Callers can
/// therefore drain currently available diagnostics and finalize without waiting on descendants.
/// # Errors
/// Returns native observation failures; a broken pipe has no remaining available bytes.
pub fn pipe_bytes_available(pipe: &impl AsRawHandle) -> io::Result<u32> {
    let mut available = 0;
    let success = unsafe {
        // SAFETY: the handle is borrowed for the synchronous call; only the initialized
        // scalar output is supplied, and no buffer or pointer is retained.
        windows_sys::Win32::System::Pipes::PeekNamedPipe(
            pipe.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &mut available,
            ptr::null_mut(),
        )
    };
    if success != 0 {
        Ok(available)
    } else {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(109) {
            Ok(0)
        } else {
            Err(error)
        }
    }
}

/// Encodes one NUL-terminated Windows boundary string, rejecting embedded NULs.
/// # Errors
/// Returns invalid input when the string contains an embedded NUL.
pub(crate) fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut value: Vec<_> = value.encode_wide().collect();
    if value.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "embedded NUL in Windows path",
        ));
    }
    value.push(0);
    Ok(value)
}
/// Decodes the initialized prefix of a NUL-terminated Windows output buffer.
pub(crate) fn decode(value: &[u16]) -> OsString {
    OsString::from_wide(
        &value
            .iter()
            .copied()
            .take_while(|unit| *unit != 0)
            .collect::<Vec<_>>(),
    )
}
/// Preserves a Win32 error code in the OS error representation.
/// # Errors
/// Returns the native error for a nonzero status.
pub(crate) fn win32(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code.cast_signed()))
    }
}
/// Validates a fixed output record field.
/// # Errors
/// Returns truncated or overflowing native output errors.
fn field<const N: usize>(bytes: &[u8], offset: usize) -> io::Result<[u8; N]> {
    let end = offset
        .checked_add(N)
        .ok_or_else(|| io::Error::other("native field overflow"))?;
    bytes
        .get(offset..end)
        .ok_or_else(|| io::Error::other("truncated native output"))?
        .try_into()
        .map_err(io::Error::other)
}

/// An exclusively owned synchronous file/device handle; no raw handle escapes this crate.
#[derive(Debug)]
struct FileHandle {
    /// Native handle not yet consumed by explicit close.
    raw: Option<HANDLE>,
}
impl FileHandle {
    /// Opens exactly the requested access domain with shared read/write/delete.
    /// # Errors
    /// Returns invalid path or Windows open errors.
    fn open(path: &Path, access: u32, flags: u32) -> io::Result<Self> {
        Self::open_sharing(
            path,
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            flags,
        )
    }
    /// Opens an existing object while permitting other handles only the access in `sharing`.
    /// # Errors
    /// Returns invalid path or Windows open errors, including a sharing violation against the
    /// handles that are already open.
    fn open_sharing(path: &Path, access: u32, sharing: u32, flags: u32) -> io::Result<Self> {
        let path = wide(path.as_os_str())?;
        let raw = unsafe {
            // SAFETY: path is NUL-terminated and alive for this synchronous call; no borrowed
            // security, template, or overlapped storage is supplied.
            CreateFileW(
                path.as_ptr(),
                access,
                sharing,
                ptr::null(),
                OPEN_EXISTING,
                flags,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self { raw: Some(raw) })
        }
    }
    /// Opens an existing object by the 64-bit file ID that `peer`'s volume assigned to it, so the
    /// handle selects no directory entry.
    /// # Errors
    /// Returns an unavailable peer handle or Windows open errors.
    fn open_by_id(peer: &Self, id: i64, access: u32, sharing: u32) -> io::Result<Self> {
        let descriptor = FILE_ID_DESCRIPTOR {
            dwSize: u32::try_from(core::mem::size_of::<FILE_ID_DESCRIPTOR>())
                .map_err(io::Error::other)?,
            Type: FileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 { FileId: id },
        };
        let raw = unsafe {
            // SAFETY: The peer handle and the descriptor, whose type selects its initialized
            // 64-bit member, live through this synchronous call; no security storage is supplied.
            OpenFileById(
                peer.raw()?,
                &descriptor,
                access,
                sharing,
                ptr::null(),
                FILE_FLAG_BACKUP_SEMANTICS,
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self { raw: Some(raw) })
        }
    }
    /// Requests DELETE with backup intent so an enabled restore privilege can authorize
    /// namespace changes even when the inode's mode alone does not grant DELETE.
    /// # Errors
    /// Returns invalid paths or Windows open errors.
    fn open_namespace_link(path: &Path) -> io::Result<Self> {
        Self::open(
            path,
            DELETE | FILE_READ_ATTRIBUTES,
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    }
    /// Opens the filesystem root with attribute access, forcing filesystem routing without raw I/O authority.
    /// A direct volume open with only attribute access can bypass the filesystem entirely.
    /// # Errors
    /// Returns invalid paths, mount failures or filesystem root admission errors.
    fn open_volume_root(volume: &str) -> io::Result<Self> {
        let root = format!("{}\\", volume.trim_end_matches('\\'));
        Self::open(
            Path::new(&root),
            FILE_READ_ATTRIBUTES,
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    }
    /// Borrows the live native handle for a synchronous call in this module.
    /// # Errors
    /// Returns an error after close has consumed the handle.
    fn raw(&self) -> io::Result<HANDLE> {
        self.raw
            .ok_or_else(|| io::Error::other("file handle already closed"))
    }
    /// Observes native release failure at the operation's explicit completion boundary.
    /// # Errors
    /// Returns a close failure; the old authority has been consumed even on failure.
    fn close(mut self) -> io::Result<()> {
        if let Some(raw) = self.raw.take() {
            let success = unsafe {
                // SAFETY: this owner uniquely consumes a live CreateFile handle.
                CloseHandle(raw)
            };
            if success == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
    /// Executes a payload-free or bounded-output synchronous device control operation.
    /// # Errors
    /// Returns Windows control failure, length overflow, or invalid returned length.
    fn control(&self, code: u32, output: &mut [u8]) -> io::Result<usize> {
        let length = u32::try_from(output.len()).map_err(io::Error::other)?;
        let raw = self.raw()?;
        let mut returned = 0;
        let buffer = if output.is_empty() {
            ptr::null_mut()
        } else {
            output.as_mut_ptr().cast()
        };
        let success = unsafe {
            // SAFETY: the exclusively borrowed output is valid for length bytes, the handle
            // remains alive, and this synchronous request retains no pointers after return.
            DeviceIoControl(
                raw,
                code,
                ptr::null(),
                0,
                buffer,
                length,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        let returned = usize::try_from(returned).map_err(io::Error::other)?;
        if returned > output.len() {
            return Err(io::Error::other(
                "native control returned an excessive length",
            ));
        }
        Ok(returned)
    }
}
impl Drop for FileHandle {
    /// Releases an abandoned handle; normal operation observes close through the explicit method.
    fn drop(&mut self) {
        if let Some(raw) = self.raw.take() {
            let success = unsafe {
                // SAFETY: take consumes this owner's only live handle.
                CloseHandle(raw)
            };
            if success == 0 {
                eprintln!(
                    "fallback handle close failed: {}",
                    io::Error::last_os_error()
                );
            }
        }
    }
}
/// Checks that reading offset zero through a retained file handle reports a dismounted volume.
/// # Errors
/// Returns the unexpected Windows error or a successful read through the retired handle.
pub fn require_dismounted_file_read(file: &std::fs::File) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    use windows_sys::Win32::Foundation::{RtlNtStatusToDosError, STATUS_VOLUME_DISMOUNTED};

    let expected = unsafe {
        // SAFETY: The conversion accepts a status value without borrowing any process memory.
        RtlNtStatusToDosError(STATUS_VOLUME_DISMOUNTED)
    };
    match file.seek_read(&mut [0_u8; 1], 0) {
        Err(error)
            if error
                .raw_os_error()
                .is_some_and(|code| code.cast_unsigned() == expected) =>
        {
            Ok(())
        }
        Err(error) => Err(io::Error::other(format!(
            "retired handle read returned {error}, expected Win32 error {expected}"
        ))),
        Ok(bytes) => Err(io::Error::other(format!(
            "retired handle read succeeded with {bytes} bytes"
        ))),
    }
}

/// Combines a native operation with its required handle release.
/// # Errors
/// Preserves both failures if the operation and close fail.
fn completed<T>(result: io::Result<T>, close: io::Result<()>) -> io::Result<T> {
    match (result, close) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(operation), Err(close)) => Err(io::Error::other(format!(
            "operation: {operation}; close: {close}"
        ))),
    }
}

/// One read-only native volume information result, including failure status and exact bytes.
#[derive(Debug)]
pub struct VolumeQuery {
    /// File-system information class name.
    pub name: &'static str,
    /// Native information class value.
    pub number: i32,
    /// Native status; a failed class does not erase successful preceding classes.
    pub status: i32,
    /// Initialized bytes returned by Windows.
    pub data: Vec<u8>,
    /// Synchronous call latency; there is no kernel-operation cancellation claim.
    pub milliseconds: f64,
}
/// Reads identity, allocation and sector classes with one attribute-only handle. Each
/// record carries the returned status and bytes, even when the class query fails.
/// # Errors
/// Opening or accessing the handle, checking a returned byte count against its buffer or
/// closing the handle can fail. A negative class status alone is not a transport error.
pub fn volume_information(path: &Path) -> io::Result<Vec<VolumeQuery>> {
    let file = FileHandle::open(path, 0x80, FILE_FLAG_BACKUP_SEMANTICS)?;
    let result = (|| {
        let mut records = Vec::new();
        for (name, number) in [
            ("volume", 1),
            ("size", 3),
            ("device", 4),
            ("attributes", 5),
            ("full-size", 7),
            ("sector-size", 11),
        ] {
            let mut data = vec![0_u8; 4096];
            let mut status_block = IO_STATUS_BLOCK::default();
            let raw = file.raw()?;
            let start = Instant::now();
            let status = unsafe {
                // SAFETY: the synchronous attribute handle and both output buffers outlive the
                // query; ntdll writes at most the supplied 4096 bytes.
                NtQueryVolumeInformationFile(
                    raw,
                    &mut status_block,
                    data.as_mut_ptr().cast(),
                    4096,
                    number,
                )
            };
            if status_block.Information > data.len() {
                return Err(io::Error::other("native volume length exceeds buffer"));
            }
            data.truncate(status_block.Information);
            records.push(VolumeQuery {
                name,
                number,
                status,
                data,
                milliseconds: start.elapsed().as_secs_f64() * 1000.0,
            });
        }
        Ok(records)
    })();
    completed(result, file.close())
}

/// Configured service facts; these identify the image on disk, not kernel memory.
#[derive(Debug)]
pub struct ServiceConfiguration {
    /// Service type from the registry.
    pub kind: u32,
    /// Configured start policy.
    pub start: u32,
    /// Raw explicit ImagePath, retained for identity comparison.
    pub image: String,
}
/// Reads one service registry field with native type checking and without environment expansion.
/// # Errors
/// Returns registry lookup, data type, or output-boundary errors.
fn registry(key: &[u16], name: &str, flags: u32) -> io::Result<Vec<u8>> {
    let name = wide(OsStr::new(name))?;
    let mut size = 0;
    let status = unsafe {
        // SAFETY: key/name remain terminated and valid; null output requests size only.
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            flags | RRF_NOEXPAND,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut size,
        )
    };
    win32(status)?;
    let mut bytes = vec![0_u8; usize::try_from(size).map_err(io::Error::other)?];
    let status = unsafe {
        // SAFETY: output storage has the queried size and exclusive mutation authority.
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            flags | RRF_NOEXPAND,
            ptr::null_mut(),
            bytes.as_mut_ptr().cast(),
            &mut size,
        )
    };
    win32(status)?;
    if usize::try_from(size).map_err(io::Error::other)? > bytes.len() {
        return Err(io::Error::other("registry length exceeded allocation"));
    }
    bytes.truncate(usize::try_from(size).map_err(io::Error::other)?);
    Ok(bytes)
}
/// Reads an explicit, type-checked service ImagePath and policy.
/// # Errors
/// Returns malformed names, absent services, registry errors or invalid UTF-16.
pub fn service_configuration(name: &str) -> io::Result<ServiceConfiguration> {
    let key = service_key(name)?;
    let kind = u32::from_le_bytes(field(&registry(&key, "Type", RRF_RT_REG_DWORD)?, 0)?);
    let start = u32::from_le_bytes(field(&registry(&key, "Start", RRF_RT_REG_DWORD)?, 0)?);
    let bytes = registry(&key, "ImagePath", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ)?;
    if bytes.len() % 2 != 0 {
        return Err(io::Error::other("malformed registry UTF-16"));
    }
    let units: Vec<_> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let image = decode(&units)
        .into_string()
        .map_err(|_| io::Error::other("service ImagePath is not valid Unicode"))?;
    if image.is_empty() {
        return Err(io::Error::other("driver has no explicit ImagePath"));
    }
    Ok(ServiceConfiguration { kind, start, image })
}

/// Establishes one service-key name without permitting arbitrary registry traversal.
/// # Errors
/// Returns empty, malformed or NUL-containing service names.
fn service_key(name: &str) -> io::Result<Vec<u16>> {
    if name.is_empty()
        || !name
            .chars()
            .all(|character| character.is_alphanumeric() || matches!(character, '_' | '.' | '-'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected one service name",
        ));
    }
    wide(OsStr::new(&format!(
        "SYSTEM\\CurrentControlSet\\Services\\{name}"
    )))
}

/// Distinguishes registry-key absence from an incomplete service or a failed observation.
/// # Errors
/// Returns access, native open or close failures; only key-not-found establishes absence.
pub fn service_registered(name: &str) -> io::Result<bool> {
    let key = service_key(name)?;
    let mut handle = ptr::null_mut();
    let status = unsafe {
        // SAFETY: the key is terminated and valid for the synchronous call and output
        // handle storage is exclusively borrowed. No callback or data is retained.
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut handle,
        )
    };
    if matches!(status, 2 | 3) {
        return Ok(false);
    }
    win32(status)?;
    let status = unsafe {
        // SAFETY: this function uniquely consumes the successful RegOpenKeyExW handle.
        RegCloseKey(handle)
    };
    win32(status)?;
    Ok(true)
}

/// Resolves the explicit native/system-root service spelling into an absolute Windows path.
/// # Errors
/// Returns missing variables, ambiguous relative paths, or invalid input.
pub fn driver_path(raw: &str) -> io::Result<PathBuf> {
    let mut expanded = String::new();
    let mut remaining = raw.trim().trim_matches('"');
    while let Some((before, tail)) = remaining.split_once('%') {
        expanded.push_str(before);
        let (variable, rest) = tail
            .split_once('%')
            .ok_or_else(|| io::Error::other("unclosed ImagePath environment variable"))?;
        expanded.push_str(&std::env::var(variable).map_err(io::Error::other)?);
        remaining = rest;
    }
    expanded.push_str(remaining);
    let root =
        std::env::var_os("SystemRoot").ok_or_else(|| io::Error::other("SystemRoot absent"))?;
    let path = if expanded.to_ascii_lowercase().starts_with("\\systemroot\\") {
        PathBuf::from(root).join(
            expanded
                .get(12..)
                .ok_or_else(|| io::Error::other("invalid SystemRoot path"))?,
        )
    } else if let Some(value) = expanded.strip_prefix("\\??\\") {
        PathBuf::from(value)
    } else if expanded.to_ascii_lowercase().starts_with("system32\\") {
        PathBuf::from(root).join(expanded)
    } else {
        PathBuf::from(expanded)
    };
    if !path.is_absolute() {
        return Err(io::Error::other(
            "driver ImagePath must resolve to an absolute path",
        ));
    }
    Ok(path)
}

/// Reports whether a kernel image with this base name is currently loaded.
///
/// Windows can return a successful enumeration with all image addresses redacted if the
/// caller lacks enabled SeDebugPrivilege. A negative observation requires a readable inventory.
/// # Errors
/// Returns privilege, enumeration, name lookup or incomplete inventory failures.
pub fn driver_image_loaded(base_name: &str) -> io::Result<bool> {
    identity::with_debug_privilege(|| observe_driver_image(base_name))
}

/// Enumerates image bases and resolves them while the caller retains its observation privilege.
/// # Errors
/// Returns native enumeration, unreadable inventory or name lookup failures.
fn observe_driver_image(base_name: &str) -> io::Result<bool> {
    let entry_size = core::mem::size_of::<*mut core::ffi::c_void>();
    let mut images: Vec<*mut core::ffi::c_void> = vec![ptr::null_mut(); 1024];
    loop {
        let capacity = images
            .len()
            .checked_mul(entry_size)
            .and_then(|bytes| u32::try_from(bytes).ok())
            .ok_or_else(|| io::Error::other("loaded-driver list capacity overflow"))?;
        let mut needed = 0;
        let success = unsafe {
            // SAFETY: the writable image array has the advertised byte capacity.
            windows_sys::Win32::System::ProcessStatus::K32EnumDeviceDrivers(
                images.as_mut_ptr(),
                capacity,
                &mut needed,
            )
        };
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        if needed <= capacity {
            let needed = usize::try_from(needed).map_err(io::Error::other)?;
            let count = needed
                .checked_div(entry_size)
                .filter(|_| needed.is_multiple_of(entry_size))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "loaded-driver list contains a partial entry",
                    )
                })?;
            images.truncate(count);
            break;
        }
        let grown = images
            .len()
            .checked_mul(2)
            .ok_or_else(|| io::Error::other("loaded-driver list capacity overflow"))?;
        images.resize(grown, ptr::null_mut());
    }
    contains_driver_image(&images, base_name)
}

/// Determines presence in a snapshot whose image bases must all be visible.
/// # Errors
/// Returns incomplete inventory or name lookup failures.
fn contains_driver_image(images: &[*mut core::ffi::c_void], base_name: &str) -> io::Result<bool> {
    if images.is_empty() || images.iter().any(|image| image.is_null()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "loaded-driver list is empty or contains redacted image addresses",
        ));
    }
    let mut name = [0_u16; 260];
    for &image in images {
        let length = unsafe {
            // SAFETY: the writable name buffer has the advertised UTF-16 capacity.
            windows_sys::Win32::System::ProcessStatus::K32GetDeviceDriverBaseNameW(
                image,
                name.as_mut_ptr(),
                u32::try_from(name.len()).map_err(io::Error::other)?,
            )
        };
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        let length = usize::try_from(length).map_err(io::Error::other)?;
        let observed = name
            .get(..length)
            .filter(|_| length < name.len().saturating_sub(1))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "loaded-driver base name may be truncated",
                )
            })?;
        if String::from_utf16_lossy(observed).eq_ignore_ascii_case(base_name) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Queries SCM state; absence is distinct from a failed query.
/// # Errors
/// Returns native manager, service-query, or handle-release failures.
pub fn service_state(name: &str) -> io::Result<Option<u32>> {
    let name = wide(OsStr::new(name))?;
    let manager = unsafe {
        // SAFETY: null local-machine/database selectors need no storage, query-only access.
        OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT)
    };
    if manager.is_null() {
        return Err(io::Error::last_os_error());
    }
    let service = unsafe {
        // SAFETY: manager remains live and the terminated service name outlives the call.
        OpenServiceW(manager, name.as_ptr(), SERVICE_QUERY_STATUS)
    };
    let open_error = if service.is_null() {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    let closed = unsafe {
        // SAFETY: this function exclusively owns and consumes the manager handle.
        CloseServiceHandle(manager)
    };
    if service.is_null() {
        if closed == 0 {
            return Err(io::Error::last_os_error());
        }
        return match open_error {
            Some(error) if error.raw_os_error() == Some(1060) => Ok(None),
            Some(error) => Err(error),
            None => Err(io::Error::other("missing SCM outcome")),
        };
    }
    let mut status = SERVICE_STATUS::default();
    let queried = unsafe {
        // SAFETY: service is live, query-only, and status is fully writable native layout.
        QueryServiceStatus(service, &mut status)
    };
    let result = if queried == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(Some(status.dwCurrentState))
    };
    let closed_service = unsafe {
        // SAFETY: this function exclusively owns and consumes the service handle.
        CloseServiceHandle(service)
    };
    let close = if closed_service == 0 {
        Err(io::Error::last_os_error())
    } else if closed == 0 {
        Err(io::Error::other("SCM manager close failed"))
    } else {
        Ok(())
    };
    completed(result, close)
}

/// Confirms effective administrator membership before lifecycle or storage mutation.
/// # Errors
/// Returns native membership failure or permission denial.
pub fn require_administrator() -> io::Result<()> {
    let mut sid = [0_u64; 16];
    let mut size = 128;
    let created = unsafe {
        // SAFETY: aligned writable SID storage has the supplied size; no domain SID is used.
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if created == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut member = 0;
    let checked = unsafe {
        // SAFETY: a complete well-known SID was constructed; null token selects the current token.
        CheckTokenMembership(ptr::null_mut(), sid.as_ptr().cast_mut().cast(), &mut member)
    };
    if checked == 0 {
        return Err(io::Error::last_os_error());
    }
    if member == 0 {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "an elevated administrator process is required",
        ))
    } else {
        Ok(())
    }
}

/// Publishes a previously flushed phase file with the Windows write-through move boundary.
/// # Errors
/// Returns a publication failure. Recovery must inspect committed phase files; an error alone
/// does not establish that the filename was never published.
pub fn publish_phase(staged: &Path, final_path: &Path) -> io::Result<()> {
    let staged = wide(staged.as_os_str())?;
    let final_path = wide(final_path.as_os_str())?;
    let moved = unsafe {
        // SAFETY: both independent terminated paths outlive the synchronous call; no replacement is requested.
        MoveFileExW(staged.as_ptr(), final_path.as_ptr(), MOVEFILE_WRITE_THROUGH)
    };
    if moved == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Resolves an OEM INF to its authoritative DriverStore directory through SetupAPI.
/// # Errors
/// Returns malformed OEM names or native mapping failures.
pub fn driver_store_image(oem: &str) -> io::Result<PathBuf> {
    let number = oem
        .strip_prefix("oem")
        .and_then(|value| value.strip_suffix(".inf"))
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or_else(|| io::Error::other("invalid OEM INF name"))?;
    let _validated_number = number;
    let root =
        std::env::var_os("SystemRoot").ok_or_else(|| io::Error::other("SystemRoot absent"))?;
    let inf = wide(PathBuf::from(root).join("INF").join(oem).as_os_str())?;
    let mut output = vec![0_u16; 32768];
    let mut required = 0;
    let success = unsafe {
        // SAFETY: terminated INF and exclusive UTF-16 output remain live; no optional platform pointers are supplied.
        SetupGetInfDriverStoreLocationW(
            inf.as_ptr(),
            ptr::null(),
            ptr::null(),
            output.as_mut_ptr(),
            32768,
            &mut required,
        )
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    let path = PathBuf::from(decode(&output));
    if !path
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("ext4win.inf"))
    {
        return Err(io::Error::other(
            "OEM INF resolves to a different original INF",
        ));
    }
    Ok(path
        .parent()
        .ok_or_else(|| io::Error::other("DriverStore INF has no directory"))?
        .join("ext4win.sys"))
}

/// Observable control-retirement acknowledgement; absence requires separate SCM reconciliation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Retirement {
    /// The control request completed and the alias was withdrawn.
    Retired,
    /// A prior request may have retired the endpoint; this does not prove driver unload.
    EndpointAbsent,
}

/// Closes mount intake and waits for the driver to acknowledge that no mounts remain in progress.
/// # Errors
/// Returns native control or handle-release failures. A busy reply means intake has closed and
/// previously admitted mounts are still in progress. Other failures may leave intake closed.
pub fn quiesce_mounts(path: &Path, code: u32) -> io::Result<()> {
    empty_lifecycle_control(
        FileHandle::open(path, 0x4000_0000, FILE_ATTRIBUTE_NORMAL)?,
        code,
    )
}

/// Sends a payload-free lifecycle request and observes handle release.
/// # Errors
/// Returns native control or release errors, or a protocol error on unexpected output.
fn empty_lifecycle_control(file: FileHandle, code: u32) -> io::Result<()> {
    let result = file.control(code, &mut []).and_then(|returned| {
        if returned == 0 {
            Ok(())
        } else {
            Err(io::Error::other("lifecycle control returned a payload"))
        }
    });
    completed(result, file.close())
}

/// Consumes the secured control endpoint's payload-free prepare-unload request.
/// # Errors
/// Returns native request/release or alias-withdrawal errors. The request may already have
/// committed when an error is observed; callers reconcile through SCM before retry or removal.
pub fn prepare_unload(path: &Path, code: u32) -> io::Result<Retirement> {
    let file = match FileHandle::open(path, 0x4000_0000, FILE_ATTRIBUTE_NORMAL) {
        Ok(file) => file,
        Err(error) if matches!(error.raw_os_error(), Some(2 | 3)) => {
            return Ok(Retirement::EndpointAbsent);
        }
        Err(error) => return Err(error),
    };
    empty_lifecycle_control(file, code)?;
    let path = path
        .as_os_str()
        .to_str()
        .and_then(|path| path.strip_prefix("\\\\.\\"))
        .ok_or_else(|| io::Error::other("invalid control device path"))?;
    let path = wide(OsStr::new(path))?;
    let mut buffer = vec![0_u16; 32768];
    let length = unsafe {
        // SAFETY: input and writable output have the supplied native lifetime and capacity.
        QueryDosDeviceW(path.as_ptr(), buffer.as_mut_ptr(), 32768)
    };
    if length != 0 {
        return Err(io::Error::other(
            "prepare-unload left the control alias published",
        ));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(2) {
        return Err(error);
    }
    Ok(Retirement::Retired)
}

/// Independent GPT identity and byte extent used to constrain volume discovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PartitionIdentity {
    /// Current Windows disk number, revalidated against the disk unique ID by the owner.
    pub disk: u32,
    /// Byte offset of the session partition.
    pub offset: u64,
    /// Byte length of the session partition.
    pub length: u64,
    /// Native-layout GUID bytes of the independently recorded GPT partition ID.
    pub guid: [u8; 16],
}
/// Parses a canonical GUID into Windows native field byte order.
/// # Errors
/// Returns invalid GUID syntax or overflowing fields.
pub fn guid_bytes(value: &str) -> io::Result<[u8; 16]> {
    let value = value.trim_matches(['{', '}']);
    let components: Vec<_> = value.split('-').collect();
    let [a, b, c, d, e] = components.as_slice() else {
        return Err(io::Error::other("invalid GUID"));
    };
    if [a.len(), b.len(), c.len(), d.len(), e.len()] != [8, 4, 4, 4, 12] {
        return Err(io::Error::other("invalid GUID"));
    }
    let mut result = Vec::new();
    result.extend(
        u32::from_str_radix(a, 16)
            .map_err(io::Error::other)?
            .to_le_bytes(),
    );
    result.extend(
        u16::from_str_radix(b, 16)
            .map_err(io::Error::other)?
            .to_le_bytes(),
    );
    result.extend(
        u16::from_str_radix(c, 16)
            .map_err(io::Error::other)?
            .to_le_bytes(),
    );
    let tail = format!("{d}{e}");
    for pair in tail.as_bytes().as_chunks::<2>().0 {
        result.push(
            u8::from_str_radix(core::str::from_utf8(pair).map_err(io::Error::other)?, 16)
                .map_err(io::Error::other)?,
        );
    }
    result
        .try_into()
        .map_err(|_| io::Error::other("invalid GUID byte length"))
}

/// Mount state observed independently during interrupted-session recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MountState {
    /// Device path has retired.
    Absent,
    /// Identifiable device rejects mounted access.
    Dismounted,
    /// Filesystem is currently mounted.
    Mounted,
}
/// Maps only the native states establishing absence or logical dismount.
/// # Errors
/// Returns all other native failures unchanged.
fn mount_error(error: io::Error) -> io::Result<MountState> {
    match error.raw_os_error() {
        Some(2 | 3) => Ok(MountState::Absent),
        Some(21 | 1005) => Ok(MountState::Dismounted),
        _ => Err(error),
    }
}
/// Queries mounted state rather than assuming a failed repeated dismount means success.
/// # Errors
/// Returns unmodeled native states, invalid control output, or close failures.
pub fn mount_state(volume: &str) -> io::Result<MountState> {
    let file = match FileHandle::open(Path::new(volume.trim_end_matches('\\')), 0x8000_0000, 0) {
        Ok(file) => file,
        Err(error) => return mount_error(error),
    };
    let state = match file.control(0x0009_0028, &mut []) {
        Ok(0) => Ok(MountState::Mounted),
        Ok(_) => Err(io::Error::other("mounted-state control returned a payload")),
        Err(error) => mount_error(error),
    };
    completed(state, file.close())
}

/// Enumerates volume names while owning the native enumeration handle through explicit finish.
/// # Errors
/// Returns native enumeration or release errors.
pub fn volume_names() -> io::Result<Vec<String>> {
    let mut buffer = vec![0_u16; 1024];
    let search = unsafe {
        // SAFETY: the output buffer is exclusive and has 1024 initialized UTF-16 units.
        FindFirstVolumeW(buffer.as_mut_ptr(), 1024)
    };
    if search == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let result = (|| {
        let mut names = Vec::new();
        loop {
            names.push(
                decode(&buffer)
                    .into_string()
                    .map_err(|_| io::Error::other("invalid volume name"))?,
            );
            let more = unsafe {
                // SAFETY: the live search handle and exclusive buffer retain the enumeration contract.
                FindNextVolumeW(search, buffer.as_mut_ptr(), 1024)
            };
            if more == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(18) {
                    return Err(error);
                }
                return Ok(names);
            }
        }
    })();
    let closed = unsafe {
        // SAFETY: enumeration has ended and this function uniquely consumes the search handle.
        FindVolumeClose(search)
    };
    completed(
        result,
        if closed == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        },
    )
}
/// Observes whether a volume GUID path still resolves to a device, without mounting its filesystem.
/// Mount Manager's names and symbolic links can outlive the target. A zero-access direct open
/// acquires no filesystem or raw-data authority; only native device absence returns false.
/// # Errors
/// Returns invalid GUID paths, native errors other than device absence, or handle-release failures.
pub fn volume_device_present(volume: &str) -> io::Result<bool> {
    let name = volume
        .strip_prefix("\\\\?\\Volume{")
        .and_then(|value| value.strip_suffix("}\\"))
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "expected a volume GUID path")
        })?;
    guid_bytes(name)?;
    match FileHandle::open(Path::new(volume.trim_end_matches('\\')), 0, 0) {
        Ok(file) => completed(Ok(true), file.close()),
        Err(error) if matches!(error.raw_os_error(), Some(2 | 3 | 433)) => Ok(false),
        Err(error) => Err(error),
    }
}
/// Observes the drive letters and directory mount points assigned to a volume GUID path.
/// # Errors
/// Returns native lookup failure or malformed/ungrowing buffer-length responses.
pub fn volume_mount_paths(volume: &str) -> io::Result<Vec<PathBuf>> {
    let volume = wide(OsStr::new(volume))?;
    let mut buffer = vec![0_u16; 256];
    loop {
        let capacity = u32::try_from(buffer.len()).map_err(io::Error::other)?;
        let mut required = 0;
        let success = unsafe {
            // SAFETY: The terminated input and exclusive initialized output remain live for
            // the synchronous call. The supplied capacity is the actual allocation length.
            GetVolumePathNamesForVolumeNameW(
                volume.as_ptr(),
                buffer.as_mut_ptr(),
                capacity,
                &mut required,
            )
        };
        if success == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(234) || required <= capacity {
                return Err(error);
            }
            buffer.resize(usize::try_from(required).map_err(io::Error::other)?, 0);
            continue;
        }
        let paths = buffer
            .get(..usize::try_from(required).map_err(io::Error::other)?)
            .filter(|paths| paths.last() == Some(&0))
            .ok_or_else(|| io::Error::other("invalid volume mount-path response"))?;
        return Ok(paths
            .split(|unit| *unit == 0)
            .take_while(|path| !path.is_empty())
            .map(|path| PathBuf::from(OsString::from_wide(path)))
            .collect());
    }
}

/// Finds a unique volume by its exact disk extent and GPT identity without mounting it.
///
/// Volumes whose identity controls cannot be queried are not admitted. `None` means no fully
/// checked candidate was observed; it does not establish device absence or authorize detachment.
/// # Errors
/// Returns enumeration, conflicting identity, or native release errors.
pub fn find_volume(identity: &PartitionIdentity) -> io::Result<Option<String>> {
    let mut found = None;
    for name in volume_names()? {
        let file = match FileHandle::open(Path::new(name.trim_end_matches('\\')), 0, 0) {
            Ok(file) => file,
            Err(_) => continue,
        };
        let matched = (|| {
            let mut extents = [0_u8; 32];
            if file.control(0x0056_0000, &mut extents).ok() != Some(32) {
                return Ok(false);
            }
            if u32::from_le_bytes(field(&extents, 0)?) != 1
                || u32::from_le_bytes(field(&extents, 8)?) != identity.disk
                || u64::from_le_bytes(field(&extents, 16)?) != identity.offset
                || u64::from_le_bytes(field(&extents, 24)?) != identity.length
            {
                return Ok(false);
            }
            let mut partition = [0_u8; 144];
            if file.control(0x0007_0048, &mut partition).ok() != Some(144) {
                return Ok(false);
            }
            Ok(u32::from_le_bytes(field(&partition, 0)?) == 1
                && field::<16>(&partition, 48)? == identity.guid)
        })();
        if completed(matched, file.close())? {
            if found.is_some() {
                return Err(io::Error::other(
                    "multiple volume names match the session partition",
                ));
            }
            found = Some(name);
        }
    }
    Ok(found)
}

/// Reads the exact Mount Manager target of a drive root or directory mount point.
/// # Errors
/// Returns Windows lookup or invalid output errors.
pub fn volume_at_mount(path: &Path) -> io::Result<String> {
    let path = wide(path.as_os_str())?;
    let mut buffer = vec![0_u16; 1024];
    let success = unsafe {
        // SAFETY: the terminated mount path and exclusive output remain live synchronously.
        GetVolumeNameForVolumeMountPointW(path.as_ptr(), buffer.as_mut_ptr(), 1024)
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    decode(&buffer)
        .into_string()
        .map_err(|_| io::Error::other("invalid volume name"))
}

/// Verifies allocation reservation, cluster-rounded shrink and last-handle release.
/// The supplied fixture must be an empty regular file. Its non-data storage charge can remain
/// after data allocation is released; each release must return to that same observed charge.
/// # Errors
/// Returns native allocation/write/query/flush failures, contract disagreement, or close failure.
pub fn verify_allocation_control(path: &Path) -> io::Result<()> {
    let file = FileHandle::open(path, 0x4000_0080, 0)?;
    let result = (|| {
        set_file_allocation(&file, 0)?;
        let standard = file_information_query(&file, 5, 24, 0)?;
        let baseline = i64::from_le_bytes(field(&standard, 0)?);
        if baseline < 0 || i64::from_le_bytes(field(&standard, 8)?) != 0 {
            return Err(io::Error::other(
                "allocation fixture is not an empty regular file",
            ));
        }
        for bound in [32_768, 0] {
            set_file_allocation(&file, bound)?;
            let standard = file_information_query(&file, 5, 24, 0)?;
            let allocation = i64::from_le_bytes(field(&standard, 0)?);
            let eof = i64::from_le_bytes(field(&standard, 8)?);
            let minimum = baseline
                .checked_add(bound)
                .ok_or_else(|| io::Error::other("allocation fixture charge overflow"))?;
            if eof != 0 || allocation < minimum || (bound == 0 && allocation != baseline) {
                return Err(io::Error::other(format!(
                    "allocation reservation changed EOF or failed to resize: bound={bound}, baseline={baseline}, allocation={allocation}, EOF={eof}",
                )));
            }
        }
        std::fs::write(path, [0x5a; 6000])?;
        set_file_allocation(&file, 5999)?;
        let standard = file_information_query(&file, 5, 24, 0)?;
        if i64::from_le_bytes(field(&standard, 8)?) != 6000 || std::fs::read(path)? != [0x5a; 6000]
        {
            return Err(io::Error::other(
                "allocation rounding truncated visible file data",
            ));
        }
        set_file_allocation(&file, 0)?;
        let standard = file_information_query(&file, 5, 24, 0)?;
        if i64::from_le_bytes(field(&standard, 0)?) != baseline
            || i64::from_le_bytes(field(&standard, 8)?) != 0
        {
            return Err(io::Error::other(
                "allocation below EOF did not truncate and release storage",
            ));
        }
        Ok(())
    })();
    completed(result, file.close())?;
    verify_allocation_lifetime(path)
}

/// Two FILE_OBJECTs share one reservation; only the final cleanup releases its unused tail.
/// # Errors
/// Returns native allocation, query, close failures or disagreement with last-handle lifetime.
fn verify_allocation_lifetime(path: &Path) -> io::Result<()> {
    let first = FileHandle::open(path, 0x4000_0080, 0)?;
    let peer = FileHandle::open(path, FILE_READ_ATTRIBUTES, 0)?;
    let result = (|| {
        set_file_allocation(&first, 0)?;
        let baseline = file_information_query(&first, 5, 24, 0)?;
        let baseline = i64::from_le_bytes(field(&baseline, 0)?);
        set_file_allocation(&first, 32_768)?;
        Ok(baseline)
    })();
    let baseline = match completed(result, first.close()) {
        Ok(baseline) => baseline,
        Err(error) => return completed(Err(error), peer.close()),
    };
    let held = (|| {
        let standard = file_information_query(&peer, 5, 24, 0)?;
        let minimum = baseline
            .checked_add(32_768)
            .ok_or_else(|| io::Error::other("allocation fixture charge overflow"))?;
        if i64::from_le_bytes(field(&standard, 0)?) < minimum {
            return Err(io::Error::other(
                "allocation was released while a peer handle remained active",
            ));
        }
        Ok(())
    })();
    completed(held, peer.close())?;
    let reopened = FileHandle::open(path, FILE_READ_ATTRIBUTES, 0)?;
    let observed = (|| {
        let standard = file_information_query(&reopened, 5, 24, 0)?;
        if i64::from_le_bytes(field(&standard, 0)?) != baseline
            || i64::from_le_bytes(field(&standard, 8)?) != 0
        {
            return Err(io::Error::other(
                "final cleanup retained unused file allocation",
            ));
        }
        Ok(())
    })();
    completed(observed, reopened.close())
}

/// Native create dispositions and Rust file-reset contracts.
mod file_reset;
pub use file_reset::verify_existing_file_reset;

/// End-of-file changes observed through an established cache map.
mod cached_resize;
pub use cached_resize::verify_cached_resize;

/// User-mapped data sections and their file-system size and paging requests.
mod mapped_file;
pub use mapped_file::{verify_mapped_file_lifecycle, verify_posix_namespace};

/// Checks synchronous transfer cursors and explicit positioning of an overlapped handle.
/// The caller owns the disposable regular file and its overwritten contents.
/// # Errors
/// Returns native transfer, position, query, or close failures, or contract disagreement.
pub fn verify_file_positions(path: &Path) -> io::Result<()> {
    std::fs::write(path, [0x5a_u8; 512])?;
    let file = FileHandle::open(path, 0xc000_0000, 0)?;
    let result = (|| {
        let raw = file.raw()?;
        let mut bytes = [0_u8; 32];
        for expected in [32, 64] {
            let mut transferred = 0;
            let success = unsafe {
                // SAFETY: This synchronous handle and exclusive output live through ReadFile.
                ReadFile(
                    raw,
                    bytes.as_mut_ptr(),
                    32,
                    &mut transferred,
                    ptr::null_mut(),
                )
            };
            if success == 0 {
                return Err(io::Error::last_os_error());
            }
            if transferred != 32 || bytes != [0x5a; 32] {
                return Err(io::Error::other(
                    "sequential read returned an incorrect range",
                ));
            }
            verify_file_position(&file, expected)?;
        }
        for expected in [96, 128] {
            let mut transferred = 0;
            let success = unsafe {
                // SAFETY: Synchronous write borrows the retained handle and initialized input.
                WriteFile(raw, bytes.as_ptr(), 32, &mut transferred, ptr::null_mut())
            };
            if success == 0 {
                return Err(io::Error::last_os_error());
            }
            if transferred != 32 {
                return Err(io::Error::other(
                    "sequential write returned a short transfer",
                ));
            }
            verify_file_position(&file, expected)?;
        }
        Ok(())
    })();
    completed(result, file.close())?;
    let file = FileHandle::open(path, 0xc000_0000, FILE_FLAG_OVERLAPPED)?;
    let result = (|| {
        let raw = file.raw()?;
        for position in [7, 11] {
            let success = unsafe {
                // SAFETY: Setting a scalar position retains no asynchronous request storage.
                SetFilePointerEx(raw, position, ptr::null_mut(), FILE_BEGIN)
            };
            if success == 0 {
                return Err(io::Error::last_os_error());
            }
            verify_file_position(&file, position)?;
        }
        Ok(())
    })();
    completed(result, file.close())
}

/// Observes FilePositionInformation independently from the setter's success acknowledgement.
/// # Errors
/// Returns native query failure or an unexpected current position.
fn verify_file_position(file: &FileHandle, expected: i64) -> io::Result<()> {
    let record = file_information_query(file, 14, 8, 0)?;
    if i64::from_le_bytes(field(&record, 0)?) != expected {
        return Err(io::Error::other(
            "file position differs from completed transfer or explicit set",
        ));
    }
    Ok(())
}

/// Sets the requested signed Windows byte allocation on one retained synchronous handle.
/// # Errors
/// Returns native set-information failures.
fn set_file_allocation(file: &FileHandle, bound: i64) -> io::Result<()> {
    let raw = file.raw()?;
    let info = FILE_ALLOCATION_INFO {
        AllocationSize: bound,
    };
    let size =
        u32::try_from(core::mem::size_of::<FILE_ALLOCATION_INFO>()).map_err(io::Error::other)?;
    let success = unsafe {
        // SAFETY: The retained synchronous handle and fully initialized record remain live until
        // Windows copies the allocation request; no pointer or callback is retained.
        SetFileInformationByHandle(
            raw,
            FileAllocationInfo,
            core::ptr::from_ref(&info).cast(),
            size,
        )
    };
    if success == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Renames the link selected by `file` using a counted UTF-16 path and the requested
/// replacement flag. Only the populated prefix of the rename record is submitted.
///
/// # Errors
/// Rejects an unavailable handle, paths over 512 UTF-16 units and size conversion failures;
/// otherwise reports a failed native rename.
fn rename_file_link(file: &FileHandle, target: &Path, replace: bool) -> io::Result<()> {
    #[repr(C)]
    struct RenameRecord {
        replace: u32,
        root: HANDLE,
        length: u32,
        name: [u16; 512],
    }
    let name: Vec<_> = target.as_os_str().encode_wide().collect();
    let length =
        u32::try_from(core::mem::size_of_val(name.as_slice())).map_err(io::Error::other)?;
    let mut record = RenameRecord {
        replace: u32::from(replace),
        root: ptr::null_mut(),
        length,
        name: [0; 512],
    };
    let output = record
        .name
        .get_mut(..name.len())
        .ok_or_else(|| io::Error::other("oracle rename path is too long"))?;
    for (destination, unit) in output.iter_mut().zip(name) {
        *destination = unit;
    }
    let size = u32::try_from(core::mem::offset_of!(RenameRecord, name))
        .map_err(io::Error::other)?
        .checked_add(length)
        .ok_or_else(|| io::Error::other("rename length overflow"))?;
    let success = unsafe {
        // SAFETY: The aligned complete record and counted UTF-16 path remain live throughout
        // this synchronous call; the retained handle permits DELETE and shares it with peers.
        SetFileInformationByHandle(
            file.raw()?,
            FileRenameInfo,
            core::ptr::from_ref(&record).cast(),
            size,
        )
    };
    if success == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Sets the Windows disposition of the selected link through a retained native handle.
/// # Errors
/// Rejects a consumed handle or propagates the last OS error from setting the disposition.
fn delete_file_link(file: &FileHandle) -> io::Result<()> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    let raw = file.raw()?;
    let success = unsafe {
        // SAFETY: The retained handle and fixed initialized input live through the synchronous call.
        SetFileInformationByHandle(
            raw,
            FileDispositionInfo,
            core::ptr::from_ref(&info).cast(),
            u32::try_from(core::mem::size_of_val(&info)).map_err(io::Error::other)?,
        )
    };
    if success == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Authority used to admit namespace operations in the native filesystem scenario.
#[derive(Clone, Copy, Debug)]
pub enum NamespaceAccess {
    /// Requests rights from the filesystem's descriptor under the caller's token.
    Descriptor,
    /// Enables SeRestorePrivilege on a private thread and requests backup-intent handles.
    RestorePrivilege,
}

/// Exercises independent hard-link dispositions and coalescing renames on disposable files.
/// # Errors
/// Returns token admission, native I/O, namespace or link-information disagreement, including
/// explicit close and impersonation-reversion failure. RestorePrivilege requires an elevated
/// token containing SeRestorePrivilege; it does not change the caller's effective token.
pub fn verify_hard_link_lifecycle(directory: &Path, access: NamespaceAccess) -> io::Result<()> {
    match access {
        NamespaceAccess::Descriptor => hard_link_lifecycle(directory),
        NamespaceAccess::RestorePrivilege => {
            identity::with_restore_privilege(|| hard_link_lifecycle(directory))
        }
    }
}

/// Renames `source` to `target` through a fresh DELETE handle.
/// # Errors
/// Returns open, rename or close failure.
fn rename_with_handle(source: &Path, target: &Path, replace: bool) -> io::Result<()> {
    let file = FileHandle::open_namespace_link(source)?;
    completed(rename_file_link(&file, target, replace), file.close())
}

/// Removes one namespace link with explicitly requested backup-intent deletion authority.
/// # Errors
/// Returns open, disposition or explicit close failure.
fn remove_namespace_link(path: &Path) -> io::Result<()> {
    let file = FileHandle::open_namespace_link(path)?;
    completed(delete_file_link(&file), file.close())
}

/// Checks that delete access conflicts only between handles of the same link, whichever of the
/// deleting and the restricting handle was opened first.
/// # Errors
/// Returns fixture, open or close failure, a conflict across the two links, or a missing conflict
/// within one link.
fn link_delete_sharing(first: &Path, second: &Path) -> io::Result<()> {
    const WITHOUT_DELETE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;
    const WITH_DELETE: u32 = WITHOUT_DELETE | FILE_SHARE_DELETE;
    let restrict = |path: &Path| {
        FileHandle::open_sharing(
            path,
            FILE_READ_DATA,
            WITHOUT_DELETE,
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    };
    let delete = |path: &Path| {
        FileHandle::open_sharing(
            path,
            DELETE | FILE_READ_ATTRIBUTES,
            WITH_DELETE,
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    };
    let conflicts = |result: io::Result<FileHandle>, case: &str| match result {
        Err(error)
            if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_SHARING_VIOLATION) =>
        {
            Ok(())
        }
        Err(error) => Err(io::Error::other(format!("{case}: {error}"))),
        Ok(file) => completed(
            Err(io::Error::other(format!("{case}: no sharing violation"))),
            file.close(),
        ),
    };
    let holder = restrict(first)?;
    let result = conflicts(delete(first), "delete access to a restricted link")
        .and_then(|()| delete(second)?.close());
    completed(result, holder.close())?;
    let holder = delete(first)?;
    let result = conflicts(restrict(first), "restriction of a link being deleted")
        .and_then(|()| restrict(second)?.close());
    completed(result, holder.close())
}

/// Checks that deletion follows one link while another stays open, then renames a
/// coalesced link through each of its original handles with and without replacement.
///
/// # Errors
/// Reports I/O, explicit close or cleanup failures and mismatches in link counts,
/// pending disposition, surviving names or file contents.
fn hard_link_lifecycle(directory: &Path) -> io::Result<()> {
    let root = directory.join("link-contract");
    std::fs::create_dir(&root)?;
    let a = root.join("a");
    let b = root.join("b");
    let c = root.join("c");
    let d = root.join("d");
    let operation = (|| {
        println!("hard-link lifecycle: create links for independent cleanup");
        std::fs::write(&a, b"surviving link")?;
        std::fs::hard_link(&a, &b)?;
        println!("hard-link lifecycle: restrict delete access through one link");
        link_delete_sharing(&a, &b)?;
        let first = FileHandle::open_namespace_link(&a)?;
        let second = FileHandle::open(&b, 0x80, 0)?;
        println!("hard-link lifecycle: delete one link with another handle retained");
        let result = completed(delete_file_link(&first), first.close());
        let result = result.and_then(|()| {
            if a.try_exists()? || std::fs::read(&b)? != b"surviving link" {
                return Err(io::Error::other(
                    "another hard-link handle delayed link cleanup",
                ));
            }
            Ok(())
        });
        completed(result, second.close())?;
        println!("hard-link lifecycle: delete the final surviving link");
        remove_namespace_link(&b)?;
        println!("hard-link lifecycle: verify independent pending dispositions");
        std::fs::write(&a, b"retained hard link")?;
        std::fs::hard_link(&a, &b)?;
        let first = FileHandle::open_namespace_link(&a)?;
        let result = (|| {
            let second = FileHandle::open_namespace_link(&b)?;
            let result = (|| {
                delete_file_link(&first)?;
                let other = FileHandle::open(&b, 0x80, 0)?;
                let result = (|| {
                    let standard = file_information_query(&other, 5, 24, 0)?;
                    let links = file_information_query(&other, 54, 12, 0)?;
                    let standard_links = u32::from_le_bytes(field(&standard, 16)?);
                    let standard_pending = standard.get(20);
                    let accessible_links = u32::from_le_bytes(field(&links, 0)?);
                    let total_links = u32::from_le_bytes(field(&links, 4)?);
                    let link_pending = links.get(8);
                    if standard_links != 1
                        || standard_pending != Some(&0)
                        || accessible_links != 1
                        || total_links != 2
                        || link_pending != Some(&0)
                    {
                        return Err(io::Error::other(format!(
                            "deletion leaked to another hard link: standard links={standard_links}, \
                             pending={standard_pending:?}; accessible={accessible_links}, \
                             total={total_links}, pending={link_pending:?}"
                        )));
                    }
                    Ok(())
                })()
                .inspect_err(|error| {
                    eprintln!("hard-link lifecycle: pending-link query failed: {error}");
                });
                completed(result, other.close())?;
                delete_file_link(&second)
            })()
            .inspect_err(|error| {
                eprintln!("hard-link lifecycle: independent disposition failed: {error}");
            });
            completed(result, second.close())
        })()
        .inspect_err(|error| {
            eprintln!("hard-link lifecycle: pending disposition finalization failed: {error}");
        });
        completed(result, first.close())?;
        if a.try_exists()? || b.try_exists()? {
            return Err(io::Error::other(
                "accepted hard-link deletion left a namespace entry",
            ));
        }
        for replace in [false, true] {
            println!("hard-link lifecycle: coalesce and rename shared handles, replace={replace}");
            std::fs::write(&a, b"retained hard link")?;
            std::fs::hard_link(&a, &b)?;
            let first = FileHandle::open_namespace_link(&a)?;
            let result = (|| {
                let second = FileHandle::open_namespace_link(&b)?;
                let result = (|| {
                    rename_file_link(&first, &b, replace)?;
                    if a.try_exists()? || !b.try_exists()? {
                        return Err(io::Error::other(
                            "rename did not coalesce existing hard links",
                        ));
                    }
                    rename_file_link(&second, &c, false)?;
                    rename_file_link(&first, &d, false)?;
                    if b.try_exists()?
                        || c.try_exists()?
                        || std::fs::read(&d)? != b"retained hard link"
                    {
                        return Err(io::Error::other(
                            "coalesced handles lost their surviving link",
                        ));
                    }
                    Ok(())
                })();
                completed(result, second.close())
            })();
            completed(result, first.close())?;
            remove_namespace_link(&d)?;
        }
        Ok(())
    })()
    .inspect_err(|error| {
        eprintln!("hard-link lifecycle: verification failed before namespace cleanup: {error}");
    });
    let cleanup = (|| {
        println!("hard-link lifecycle: remove scenario namespace");
        for path in [&a, &b, &c, &d] {
            match remove_namespace_link(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        remove_namespace_link(&root)
    })();
    completed(operation, cleanup)
}

/// Exercises archive restoration, handle-local time policy, and assignment after cached writes.
/// # Errors
/// Returns native set/write/query/flush failures, timestamp disagreement, or explicit close failure.
pub fn verify_timestamp_suppression(path: &Path) -> io::Result<()> {
    const FIXED_TIME: i64 = 125_911_584_000_000_000;
    let file = FileHandle::open(path, 0x4000_0080, 0)
        .inspect_err(|error| eprintln!("timestamp contract initial open: {error}"))?;
    let result = (|| {
        write_byte(&file)?;
        let old_change = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: FIXED_TIME,
            FileAttributes: 0,
        };
        set_basic_information(&file, &old_change)?;
        // Repeating an explicit assignment must succeed when no on-disk field changes.
        set_basic_information(&file, &old_change)?;
        set_basic_information(
            &file,
            &FILE_BASIC_INFO {
                ChangeTime: -2,
                ..old_change
            },
        )?;
        let previous = file_information_query(&file, 4, 40, 0)?;
        let attributes = u32::from_le_bytes(field(&previous, 32)?) ^ FILE_ATTRIBUTE_HIDDEN;
        set_basic_information(
            &file,
            &FILE_BASIC_INFO {
                ChangeTime: 0,
                FileAttributes: attributes,
                ..old_change
            },
        )?;
        let changed = file_information_query(&file, 4, 40, 0)?;
        if i64::from_le_bytes(field(&changed, 24)?) == FIXED_TIME {
            return Err(io::Error::other(
                "attribute mutation did not advance automatic change time",
            ));
        }
        let original = file_information_query(&file, 4, 40, 0)?;
        let attributes = u32::from_le_bytes(field(&original, 32)?) & !FILE_ATTRIBUTE_ARCHIVE;
        let explicit = FILE_BASIC_INFO {
            CreationTime: FIXED_TIME,
            LastAccessTime: FIXED_TIME,
            LastWriteTime: FIXED_TIME,
            ChangeTime: FIXED_TIME,
            FileAttributes: if attributes == 0 {
                FILE_ATTRIBUTE_NORMAL
            } else {
                attributes
            },
        };
        set_basic_information(&file, &explicit)?;
        let cleared = file_information_query(&file, 4, 40, 0)?;
        if u32::from_le_bytes(field(&cleared, 32)?) & FILE_ATTRIBUTE_ARCHIVE != 0 {
            return Err(io::Error::other(
                "explicit attributes did not clear archive",
            ));
        }
        write_and_flush_byte(&file)?;
        let retained = file_information_query(&file, 4, 40, 0)?;
        for offset in [8, 16, 24] {
            if i64::from_le_bytes(field(&retained, offset)?) != FIXED_TIME {
                return Err(io::Error::other(
                    "write replaced an explicitly assigned timestamp",
                ));
            }
        }
        if u32::from_le_bytes(field(&retained, 32)?) & FILE_ATTRIBUTE_ARCHIVE == 0 {
            return Err(io::Error::other("write did not restore archive"));
        }
        let suppressed = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: -1,
            LastWriteTime: -1,
            ChangeTime: -1,
            FileAttributes: 0,
        };
        set_basic_information(&file, &suppressed)?;
        write_and_flush_byte(&file)?;
        let retained = file_information_query(&file, 4, 40, 0)?;
        for offset in [8, 16, 24] {
            if i64::from_le_bytes(field(&retained, offset)?) != FIXED_TIME {
                return Err(io::Error::other("suppressed handle changed a timestamp"));
            }
        }
        let other = FileHandle::open(path, 0x4000_0080, 0)
            .inspect_err(|error| eprintln!("timestamp contract independent open: {error}"))?;
        let changed = (|| {
            write_and_flush_byte(&other)?;
            let observed = file_information_query(&other, 4, 40, 0)?;
            if i64::from_le_bytes(field(&observed, 16)?) == FIXED_TIME {
                return Err(io::Error::other(
                    "suppression leaked to an independent handle",
                ));
            }
            Ok(())
        })();
        completed(changed, other.close())?;
        set_basic_information(&file, &explicit)?;
        let resumed = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: -2,
            LastWriteTime: -2,
            ChangeTime: -2,
            FileAttributes: 0,
        };
        set_basic_information(&file, &resumed)?;
        write_and_flush_byte(&file)?;
        let observed = file_information_query(&file, 4, 40, 0)?;
        if i64::from_le_bytes(field(&observed, 16)?) == FIXED_TIME {
            return Err(io::Error::other(
                "resumed handle did not update its write timestamp",
            ));
        }
        let raw = file.raw()?;
        let positioned = unsafe {
            // SAFETY: The retained synchronous handle remains live while its cursor is reset.
            // No output position is requested or retained.
            SetFilePointerEx(raw, 0, ptr::null_mut(), FILE_BEGIN)
        };
        if positioned == 0 {
            let error = io::Error::last_os_error();
            eprintln!("timestamp contract SetFilePointerEx: {error}");
            return Err(error);
        }
        write_byte(&file)?;
        // The in-EOF write may still be cached. Explicit assignment must follow its writeback.
        set_basic_information(&file, &explicit)?;
        flush_file(&file)?;
        let assigned = file_information_query(&file, 4, 40, 0)?;
        for offset in [8, 16, 24] {
            if i64::from_le_bytes(field(&assigned, offset)?) != FIXED_TIME {
                return Err(io::Error::other(
                    "cached writeback replaced a subsequent explicit timestamp",
                ));
            }
        }
        Ok(())
    })();
    completed(result, file.close())
}

/// Sets one fixed basic-information record on a retained synchronous handle.
/// # Errors
/// Returns native set-information failures.
fn set_basic_information(file: &FileHandle, info: &FILE_BASIC_INFO) -> io::Result<()> {
    let raw = file.raw()?;
    let size = u32::try_from(core::mem::size_of::<FILE_BASIC_INFO>()).map_err(io::Error::other)?;
    let success = unsafe {
        // SAFETY: The handle and fully initialized fixed record remain live throughout this
        // synchronous call; Windows copies the input without retaining it.
        SetFileInformationByHandle(raw, FileBasicInfo, core::ptr::from_ref(info).cast(), size)
    };
    if success == 0 {
        let error = io::Error::last_os_error();
        eprintln!("SetFileInformationByHandle(FileBasicInfo): {error}");
        Err(error)
    } else {
        Ok(())
    }
}

/// Writes one byte at the handle cursor without requiring Cache Manager writeback.
/// # Errors
/// Returns short-write or native write failures.
fn write_byte(file: &FileHandle) -> io::Result<()> {
    let raw = file.raw()?;
    let byte = [0xAC_u8];
    let mut written = 0;
    let success = unsafe {
        // SAFETY: This synchronous handle retains the one-byte input and fixed output until
        // WriteFile completes; no overlapped operation or deferred pointer is supplied.
        WriteFile(raw, byte.as_ptr(), 1, &mut written, ptr::null_mut())
    };
    if success == 0 {
        let error = io::Error::last_os_error();
        eprintln!("timestamp contract WriteFile: {error}");
        return Err(error);
    }
    if written != 1 {
        return Err(io::Error::other("native timestamp fixture short write"));
    }
    Ok(())
}

/// Writes one byte and observes durable completion before querying metadata.
/// # Errors
/// Returns short-write, native write or flush failures.
fn write_and_flush_byte(file: &FileHandle) -> io::Result<()> {
    write_byte(file)?;
    flush_file(file)
}

/// Observes durable completion on a retained synchronous file handle.
/// # Errors
/// Returns native flush failure without claiming whether prior data reached storage.
fn flush_file(file: &FileHandle) -> io::Result<()> {
    let raw = file.raw()?;
    let flushed = unsafe {
        // SAFETY: This borrowed handle remains live through synchronous flush completion.
        FlushFileBuffers(raw)
    };
    if flushed == 0 {
        let error = io::Error::last_os_error();
        eprintln!("FlushFileBuffers: {error}");
        Err(error)
    } else {
        Ok(())
    }
}

/// Exercises metadata-only, zero-access and data handle lifetimes, aggregate information, and
/// complete and truncated root-relative name records against the supplied fixture facts.
/// # Errors
/// Returns opening, native metadata, identity or explicit release failures.
pub fn verify_metadata(path: &Path, relative_name: &str, eof: u64) -> io::Result<()> {
    let first = FileHandle::open(path, 0x80, 0).inspect_err(|error| {
        eprintln!("file metadata: attribute-handle open failed: {error}");
    })?;
    let result = (|| {
        let second = FileHandle::open(path, 0, 0).inspect_err(|error| {
            eprintln!("file metadata: zero-access open failed: {error}");
        })?;
        let mut label = [0_u16; 261];
        let mut filesystem = [0_u16; 261];
        let mut serial = 0;
        let mut maximum = 0;
        let mut flags = 0;
        let raw = second.raw()?;
        let queried = unsafe {
            // SAFETY: both native string buffers and scalar outputs are writable for the advertised capacities.
            GetVolumeInformationByHandleW(
                raw,
                label.as_mut_ptr(),
                261,
                &mut serial,
                &mut maximum,
                &mut flags,
                filesystem.as_mut_ptr(),
                261,
            )
        };
        let result = if queried == 0 {
            Err(io::Error::last_os_error())
        } else if decode(&filesystem) != "EXT4" || maximum != 255 {
            Err(io::Error::other(
                "volume identity from metadata handle differs",
            ))
        } else {
            Ok(())
        };
        let result = result.inspect_err(|error| {
            eprintln!("file metadata: zero-access volume identity query failed: {error}");
        });
        completed(result, second.close())?;
        let [logical, _, _, effective, ..] = sector_information(&first).inspect_err(|error| {
            eprintln!("file metadata: sector information query failed: {error}");
        })?;
        if logical != effective {
            return Err(io::Error::other(
                "filesystem effective sector differs from its transfer unit",
            ));
        }
        let data = FileHandle::open(path, 0x8000_0000, 0).inspect_err(|error| {
            eprintln!("file metadata: data-handle open failed: {error}");
        })?;
        completed(
            verify_file_information(&data, relative_name, eof).inspect_err(|error| {
                eprintln!("file metadata: file information query failed: {error}");
            }),
            data.close(),
        )
    })();
    completed(result, first.close())
}

/// Checks the exact expected volume status and returns just the reported bytes.
/// # Errors
/// Rejects an unavailable handle, a capacity that cannot fit `usize`, a status different
/// from `expected` or a byte count exceeding the buffer.
fn volume_information_query(
    file: &FileHandle,
    class: i32,
    capacity: u32,
    expected: u32,
) -> io::Result<Vec<u8>> {
    let mut output = vec![0xA5; usize::try_from(capacity).map_err(io::Error::other)?];
    let mut io_status = IO_STATUS_BLOCK::default();
    let status = unsafe {
        // SAFETY: The synchronous handle and owned output/status buffers remain live until the
        // native query returns. The native routine receives their actual buffer capacity.
        NtQueryVolumeInformationFile(
            file.raw()?,
            &mut io_status,
            output.as_mut_ptr().cast(),
            capacity,
            class,
        )
    };
    if status.cast_unsigned() != expected || io_status.Information > output.len() {
        return Err(io::Error::other(format!(
            "volume information class {class}: status {:08X}, expected {expected:08X}, returned {}",
            status.cast_unsigned(),
            io_status.Information
        )));
    }
    output.truncate(io_status.Information);
    Ok(output)
}

/// Observes sector information and checks its agreement with independent allocation queries.
/// # Errors
/// Returns native failures, incorrect fixed-record lengths or inconsistent sector units.
fn sector_information(file: &FileHandle) -> io::Result<[u32; 7]> {
    let bytes = volume_information_query(file, 11, 28, 0)?;
    if bytes.len() != 28 || !volume_information_query(file, 11, 27, 0xC000_0004)?.is_empty() {
        return Err(io::Error::other(
            "sector information length contract differs",
        ));
    }
    let mut sector = [0_u32; 7];
    for (value, bytes) in sector.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *value = u32::from_le_bytes(*bytes);
    }
    let [logical, atomic, performance, effective, ..] = sector;
    if !logical.is_power_of_two()
        || atomic < logical
        || performance < logical
        || effective < logical
    {
        return Err(io::Error::other("invalid native sector geometry"));
    }
    for (class, length, sectors_offset, bytes_offset) in [(3, 24, 16, 20), (7, 32, 24, 28)] {
        let allocation = volume_information_query(file, class, length, 0)?;
        if allocation.len() != usize::try_from(length).map_err(io::Error::other)?
            || u32::from_le_bytes(field(&allocation, bytes_offset)?) != logical
            || u32::from_le_bytes(field(&allocation, sectors_offset)?) == 0
        {
            return Err(io::Error::other(
                "allocation and sector information disagree",
            ));
        }
    }
    Ok(sector)
}

/// Queries one native information class with an exact expected status and bounded output.
/// # Errors
/// Rejects an unavailable handle, a capacity outside `u32` or a byte count beyond the
/// buffer. A native failure status is accepted only when it equals `expected`.
fn file_information_query(
    file: &FileHandle,
    class: i32,
    capacity: usize,
    expected: u32,
) -> io::Result<Vec<u8>> {
    let mut output = vec![0xA5_u8; capacity];
    let mut io_status = IO_STATUS_BLOCK::default();
    let raw = file.raw()?;
    let capacity = u32::try_from(capacity).map_err(io::Error::other)?;
    let status = unsafe {
        // SAFETY: The synchronous file handle and exclusive status/output buffers remain live
        // until the query returns. No callback or overlapped lifetime is established.
        NtQueryInformationFile(
            raw,
            &mut io_status,
            output.as_mut_ptr().cast(),
            capacity,
            class,
        )
    };
    if status.cast_unsigned() != expected || io_status.Information > output.len() {
        return Err(io::Error::other(format!(
            "file information class {class}: status {:08X}, expected {expected:08X}, returned {}",
            status.cast_unsigned(),
            io_status.Information,
        )));
    }
    output.truncate(io_status.Information);
    Ok(output)
}

/// Checks a specification-defined name record against independently supplied UTF-16 units.
/// # Errors
/// Returns a header, payload, or initialized-prefix length mismatch.
fn file_name_record(
    output: &[u8],
    offset: usize,
    expected: &[u16],
    returned_units: usize,
) -> io::Result<()> {
    let record = output
        .get(offset..)
        .ok_or_else(|| io::Error::other("missing file name record"))?;
    let expected_bytes = expected
        .len()
        .checked_mul(2)
        .ok_or_else(|| io::Error::other("file name length overflow"))?;
    if usize::try_from(u32::from_le_bytes(field(record, 0)?)).map_err(io::Error::other)?
        != expected_bytes
    {
        return Err(io::Error::other("file name required length differs"));
    }
    let payload = record
        .get(4..)
        .ok_or_else(|| io::Error::other("missing file name payload"))?;
    let expected = expected
        .get(..returned_units)
        .ok_or_else(|| io::Error::other("invalid expected name prefix"))?;
    let (pairs, remainder) = payload.as_chunks::<2>();
    if !remainder.is_empty()
        || pairs.len() != expected.len()
        || !pairs
            .iter()
            .zip(expected)
            .all(|(bytes, expected)| u16::from_le_bytes(*bytes) == *expected)
    {
        return Err(io::Error::other("file name payload differs"));
    }
    Ok(())
}

/// Verifies the aggregate layout using separate information classes and fixture EOF/name facts.
/// # Errors
/// Returns native query or observable information-contract mismatches.
fn verify_file_information(file: &FileHandle, relative_name: &str, eof: u64) -> io::Result<()> {
    let expected: Vec<_> = relative_name.encode_utf16().collect();
    if expected.len() < 3 || expected.first() != Some(&0x005C) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "fixture requires a root-relative name longer than two WCHARs",
        ));
    }
    for class in [9, 48] {
        let complete = file_information_query(file, class, 4096, 0)?;
        file_name_record(&complete, 0, &expected, expected.len())?;
        let prefix = file_information_query(file, class, 9, 0x8000_0005)?;
        file_name_record(&prefix, 0, &expected, 2)?;
        if !file_information_query(file, class, 7, 0xC000_0004)?.is_empty() {
            return Err(io::Error::other("short name query returned bytes"));
        }
    }
    let all = file_information_query(file, 18, 4096, 0)?;
    file_name_record(&all, 96, &expected, expected.len())?;
    if u64::from_le_bytes(field(&all, 48)?) != eof {
        return Err(io::Error::other(
            "aggregate EOF differs from fixture content",
        ));
    }
    for (class, offset, size) in [
        (4, 0_usize, 40_usize),
        (5, 40, 24),
        (6, 64, 8),
        (7, 72, 4),
        (8, 76, 4),
        (14, 80, 8),
        (16, 88, 4),
        (17, 92, 4),
    ] {
        let separate = file_information_query(file, class, size, 0)?;
        let end = offset
            .checked_add(size)
            .ok_or_else(|| io::Error::other("aggregate field overflow"))?;
        if all.get(offset..end) != Some(separate.as_slice()) {
            return Err(io::Error::other(format!(
                "aggregate field for class {class} differs from separate query"
            )));
        }
    }
    let partial = file_information_query(file, 18, 105, 0x8000_0005)?;
    file_name_record(&partial, 96, &expected, 2)?;
    if partial.get(..100) != all.get(..100) {
        return Err(io::Error::other("truncated aggregate lost fixed metadata"));
    }
    if !file_information_query(file, 18, 103, 0xC000_0004)?.is_empty() {
        return Err(io::Error::other("short aggregate query returned bytes"));
    }
    Ok(())
}

/// Consumes a Rust file at a live operation's explicit native close boundary.
/// # Errors
/// Returns CloseHandle failure after consuming ownership; callers must not retry the old handle.
pub fn close_file(file: std::fs::File) -> io::Result<()> {
    FileHandle {
        raw: Some(file.into_raw_handle()),
    }
    .close()
}

/// Enumerates files using the native pattern-bearing query path, without filtering a broader scan.
/// # Errors
/// Returns native enumeration, output or explicit search-release failures.
pub fn pattern_files(pattern: &Path) -> io::Result<Vec<OsString>> {
    let pattern = wide(pattern.as_os_str())?;
    let mut data = WIN32_FIND_DATAW::default();
    let search = unsafe {
        // SAFETY: terminated input and writable native record remain alive through this synchronous call.
        FindFirstFileW(pattern.as_ptr(), &mut data)
    };
    if search == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let result = (|| {
        let mut names = Vec::new();
        loop {
            names.push(decode(&data.cFileName));
            let next = unsafe {
                // SAFETY: search is live and data is an exclusively writable native record.
                FindNextFileW(search, &mut data)
            };
            if next == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(18) {
                    return Err(error);
                }
                return Ok(names);
            }
        }
    })();
    let closed = unsafe {
        // SAFETY: this function uniquely consumes its completed native file search.
        FindClose(search)
    };
    completed(
        result,
        if closed == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        },
    )
}

/// Native directory scans used by the live fixture.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DirectoryQuery {
    /// Pack all complete entries that fit.
    Batch,
    /// Return one entry from the current position.
    Single,
    /// Restart the handle scan and return one entry.
    Restart,
    /// Return one entry using a request-local expression and position.
    Independent,
}

/// Queries the native directory cursor with precisely controlled buffer and pattern semantics.
/// # Errors
/// Returns unexpected native status, invalid length, or malformed input.
fn directory_query(
    file: &FileHandle,
    pattern: Option<&str>,
    capacity: usize,
    query: DirectoryQuery,
    class: i32,
    expected: u32,
) -> io::Result<Vec<u8>> {
    let mut expression = pattern.map(|value| wide(OsStr::new(value))).transpose()?;
    let unicode = expression
        .as_mut()
        .map(|value| {
            let length = value
                .len()
                .checked_sub(1)
                .and_then(|size| size.checked_mul(2))
                .and_then(|size| u16::try_from(size).ok())
                .ok_or_else(|| io::Error::other("directory pattern exceeds native length"))?;
            Ok::<_, io::Error>(UNICODE_STRING {
                Length: length,
                MaximumLength: length
                    .checked_add(2)
                    .ok_or_else(|| io::Error::other("directory pattern length overflow"))?,
                Buffer: value.as_mut_ptr(),
            })
        })
        .transpose()?;
    let pattern_pointer = unicode.as_ref().map_or(ptr::null(), ptr::from_ref);
    let mut bytes = vec![0_u8; capacity];
    let mut io_status = IO_STATUS_BLOCK::default();
    let raw = file.raw()?;
    let capacity = u32::try_from(capacity).map_err(io::Error::other)?;
    let status = match query {
        DirectoryQuery::Independent => {
            const SINGLE_WITHOUT_CURSOR_UPDATE: u32 = 0x02 | 0x10;
            unsafe {
                // SAFETY: The synchronous handle and its exclusive status and name buffers live
                // through this call. No completion callback or deferred buffer is registered.
                NtQueryDirectoryFileEx(
                    raw,
                    ptr::null_mut(),
                    None,
                    ptr::null(),
                    &mut io_status,
                    bytes.as_mut_ptr().cast(),
                    capacity,
                    class,
                    SINGLE_WITHOUT_CURSOR_UPDATE,
                    pattern_pointer,
                )
            }
        }
        DirectoryQuery::Batch | DirectoryQuery::Single | DirectoryQuery::Restart => unsafe {
            // SAFETY: The synchronous handle, optional counted pattern, and exclusive status and
            // output buffers are retained across the call, including a partial-name result.
            NtQueryDirectoryFile(
                raw,
                ptr::null_mut(),
                None,
                ptr::null(),
                &mut io_status,
                bytes.as_mut_ptr().cast(),
                capacity,
                class,
                u8::from(query != DirectoryQuery::Batch),
                pattern_pointer,
                u8::from(query == DirectoryQuery::Restart),
            )
        },
    };
    if status.cast_unsigned() != expected || io_status.Information > bytes.len() {
        return Err(io::Error::other(format!(
            "directory status {:08X}, expected {expected:08X}, returned {}",
            status.cast_unsigned(),
            io_status.Information
        )));
    }
    bytes.truncate(io_status.Information);
    Ok(bytes)
}
/// Requires exactly one complete native file-name record.
/// # Errors
/// Returns a record-layout or name mismatch.
fn single_name(bytes: &[u8], expected: &OsStr) -> io::Result<()> {
    if directory_name(bytes)? != expected {
        return Err(io::Error::other(
            "single FILE_NAMES_INFORMATION name mismatch",
        ));
    }
    Ok(())
}

/// Decodes one complete native name record without treating record length as cursor identity.
/// # Errors
/// Returns malformed offsets, counted UTF-16 length or incomplete record storage.
fn directory_name(bytes: &[u8]) -> io::Result<OsString> {
    let name_bytes = u32::from_le_bytes(field(bytes, 8)?);
    let payload = bytes
        .get(12..)
        .ok_or_else(|| io::Error::other("truncated name record"))?;
    if payload.len() % 2 != 0 {
        return Err(io::Error::other("odd native name length"));
    }
    let units: Vec<_> = payload
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| field(pair, 0).map(u16::from_le_bytes))
        .collect::<io::Result<_>>()?;
    if u32::from_le_bytes(field(bytes, 0)?) != 0
        || usize::try_from(name_bytes).map_err(io::Error::other)? != payload.len()
    {
        return Err(io::Error::other(
            "single FILE_NAMES_INFORMATION record mismatch",
        ));
    }
    Ok(OsString::from_wide(&units))
}
/// Exercises directory search publication, retry, and name record alignment on a fixture.
/// # Errors
/// Returns native query, record, cursor semantics or explicit release failures.
pub fn verify_directory(directory: &Path) -> io::Result<()> {
    use DirectoryQuery::{Batch, Independent, Restart, Single};

    let file = FileHandle::open(directory, 0x0010_0001, FILE_FLAG_BACKUP_SEMANTICS)?;
    let result = (|| {
        single_name(
            &directory_query(
                &file,
                Some("entry-000001"),
                256,
                Independent,
                FileNamesInformation,
                0,
            )?,
            OsStr::new("entry-000001"),
        )?;
        let prefix = directory_query(
            &file,
            Some("entry-000000"),
            16,
            Single,
            FileNamesInformation,
            0x8000_0005,
        )?;
        if prefix.len() != 16 || u32::from_le_bytes(field(&prefix, 8)?) != 24 {
            return Err(io::Error::other("initial overflow prefix mismatch"));
        }
        single_name(
            &directory_query(
                &file,
                Some("ignored-later-expression"),
                256,
                Single,
                FileNamesInformation,
                0,
            )?,
            OsStr::new("entry-000000"),
        )?;
        directory_query(&file, None, 256, Single, FileNamesInformation, 0x8000_0006)?;
        single_name(
            &directory_query(
                &file,
                Some("entry-000001"),
                256,
                Restart,
                FileNamesInformation,
                0,
            )?,
            OsStr::new("entry-000001"),
        )?;
        directory_query(&file, None, 256, Single, FileNamesInformation, 0x8000_0006)?;
        single_name(
            &directory_query(&file, None, 256, Restart, FileNamesInformation, 0)?,
            OsStr::new("entry-000001"),
        )
    })();
    completed(result, file.close())?;

    let file = FileHandle::open(directory, 0x0010_0001, FILE_FLAG_BACKUP_SEMANTICS)?;
    let result = (|| {
        directory_query(
            &file,
            Some("no-such-entry"),
            256,
            Single,
            FileNamesInformation,
            0xc000_000f,
        )?;
        directory_query(&file, None, 256, Single, FileNamesInformation, 0x8000_0006)?;
        Ok(())
    })();
    completed(result, file.close())?;

    let file = FileHandle::open(directory, 0x0010_0001, FILE_FLAG_BACKUP_SEMANTICS)?;
    let result = (|| {
        let bytes = directory_query(&file, Some("entry-*"), 76, Batch, FileNamesInformation, 0)?;
        if bytes.len() != 76
            || u32::from_le_bytes(field(&bytes, 0)?) != 40
            || u32::from_le_bytes(field(&bytes, 40)?) != 0
            || u32::from_le_bytes(field(&bytes, 8)?) != 24
            || u32::from_le_bytes(field(&bytes, 48)?) != 24
        {
            return Err(io::Error::other(
                "small-buffer record alignment or final link mismatch",
            ));
        }
        let reference = FileHandle::open(directory, 0x0010_0001, FILE_FLAG_BACKUP_SEMANTICS)?;
        let compared = (|| {
            let initial = directory_query(
                &reference,
                Some("entry-*"),
                76,
                Batch,
                FileNamesInformation,
                0,
            )?;
            if initial != bytes {
                return Err(io::Error::other(
                    "independent directory cursors started at different entries",
                ));
            }
            let expected = directory_query(&reference, None, 256, Single, FileNamesInformation, 0)?;
            single_name(
                &directory_query(
                    &file,
                    Some("entry-000000"),
                    256,
                    Independent,
                    FileNamesInformation,
                    0,
                )?,
                OsStr::new("entry-000000"),
            )?;
            let prefix =
                directory_query(&file, None, 16, Single, FileNamesInformation, 0x8000_0005)?;
            if prefix.len() != 16 || prefix.get(8..) != expected.get(8..16) {
                return Err(io::Error::other("continuation overflow prefix mismatch"));
            }
            single_name(
                &directory_query(&file, None, 256, Single, FileNamesInformation, 0)?,
                &directory_name(&expected)?,
            )
        })();
        completed(compared, reference.close())
    })();
    completed(result, file.close())?;
    verify_regular_file_case_flags(&directory.join("entry-000000"))
}

/// Checks the directory-only flag's wire value on an ordinary file with attribute-read access.
/// # Errors
/// Returns native query, unexpected flags or explicit release failures.
fn verify_regular_file_case_flags(path: &Path) -> io::Result<()> {
    let file = FileHandle::open(path, FILE_READ_ATTRIBUTES, 0)?;
    let result = (|| {
        let flags = file_information_query(&file, FileCaseSensitiveInformation, 4, 0)?;
        if flags != [0; 4] {
            return Err(io::Error::other(
                "file case flag query did not return four zero bytes",
            ));
        }
        Ok(())
    })();
    completed(result, file.close())
}

/// Compares extended information with existing native queries on the same mounted fixture.
/// # Errors
/// Returns native query failures, incompatible lengths or fields, or explicit close failures.
pub fn verify_extended_information(directory: &Path) -> io::Result<()> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FileFsFullSizeInformationEx, FileFsSizeInformation, FileIdInformation,
        FileInternalInformation, FileStandardInformation,
    };

    // FILE_INFORMATION_CLASS values introduced after the windows-sys declarations used here.
    const FILE_STAT_BASIC_INFORMATION_CLASS: i32 = 77;
    const FILE_ID_ALL_EXTD_DIRECTORY_INFORMATION_CLASS: i32 = 80;
    const FILE_ID_ALL_EXTD_BOTH_DIRECTORY_INFORMATION_CLASS: i32 = 81;

    let name = "entry-000000";
    file_controls::verify_access(directory, name)?;
    let file = FileHandle::open(&directory.join(name), FILE_READ_ATTRIBUTES, 0)?;
    let observation = (|| {
        let stat = file_information_query(&file, FILE_STAT_BASIC_INFORMATION_CLASS, 104, 0)?;
        let ordinary = file_information_query(&file, 68, 72, 0)?;
        let copies = volume_information_query(&file, 12, 4, 0)?;
        if copies != 1_u32.to_le_bytes() || ordinary.get(..68) != stat.get(..68) {
            return Err(io::Error::other(
                "stat prefix or filesystem data copy count mismatch",
            ));
        }
        let internal = file_information_query(&file, FileInternalInformation, 8, 0)?;
        let id = file_information_query(&file, FileIdInformation, 24, 0)?;
        let standard = file_information_query(&file, FileStandardInformation, 24, 0)?;
        if stat.len() != 104
            || stat.get(..8) != Some(internal.as_slice())
            || stat.get(80..) != Some(id.as_slice())
            || stat.get(40..56) != standard.get(..16)
            || stat.get(64..68) != standard.get(16..20)
            || field::<4>(&stat, 76)? != [0; 4]
        {
            return Err(io::Error::other(
                "basic stat disagrees with file identity or standard information",
            ));
        }

        let full = volume_information_query(&file, FileFsFullSizeInformationEx, 96, 0)?;
        let size = volume_information_query(&file, FileFsSizeInformation, 24, 0)?;
        let total = u64::from_le_bytes(field(&full, 0)?);
        let available = u64::from_le_bytes(field(&full, 8)?);
        let used = u64::from_le_bytes(field(&full, 48)?);
        let reserved = u64::from_le_bytes(field(&full, 56)?);
        if full.len() != 96
            || full.get(..8) != size.get(..8)
            || full.get(88..) != size.get(16..24)
            || full.get(..16) != full.get(24..40)
            || used
                .checked_add(reserved)
                .and_then(|value| value.checked_add(available))
                != Some(total)
        {
            return Err(io::Error::other(
                "extended volume size disagrees with allocation accounting",
            ));
        }
        Ok::<_, io::Error>((internal, id))
    })();
    let (internal, id) = completed(observation, file.close())?;

    let dir = FileHandle::open(directory, 0x0010_0001, FILE_FLAG_BACKUP_SEMANTICS)?;
    let result = (|| {
        let expected: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        for (class, name_offset) in [
            (FILE_ID_ALL_EXTD_DIRECTORY_INFORMATION_CLASS, 96),
            (FILE_ID_ALL_EXTD_BOTH_DIRECTORY_INFORMATION_CLASS, 122),
        ] {
            let record = directory_query(&dir, Some(name), 256, DirectoryQuery::Restart, class, 0)?;
            if field::<4>(&record, 0)? != [0; 4]
                || u32::from_le_bytes(field(&record, 60)?) != 24
                || record.get(72..80) != Some(internal.as_slice())
                || record.get(80..96) != id.get(8..24)
                || record.get(name_offset..) != Some(expected.as_slice())
            {
                return Err(io::Error::other(format!(
                    "directory class {class} disagrees with the opened file name or references"
                )));
            }
        }
        Ok(())
    })();
    completed(result, dir.close())
}

/// Fills an exact owned host buffer from the operating system's cryptographic random source.
/// # Errors
/// Returns a native RNG failure or an unrepresentable native buffer length.
pub fn secure_random(output: &mut [u8]) -> io::Result<()> {
    let length = u32::try_from(output.len())
        .map_err(|_error| io::Error::other("random buffer too large"))?;
    let status = unsafe {
        // SAFETY: The system-preferred provider needs no handle; the exclusive slice remains live
        // for this synchronous call, whose native byte count was checked above.
        windows_sys::Win32::Security::Cryptography::BCryptGenRandom(
            core::ptr::null_mut(),
            output.as_mut_ptr(),
            length,
            windows_sys::Win32::Security::Cryptography::BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(io::Error::other(format!(
            "system random source failed: {status:#x}"
        )));
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
mod tests {
    use super::*;

    #[test]
    fn redacted_driver_addrs_cannot_establish_image_absence() {
        for images in [&[][..], &[ptr::null_mut(); 2][..]] {
            assert!(matches!(
                contains_driver_image(images, "ext4win.sys"),
                Err(error) if error.kind() == io::ErrorKind::InvalidData
            ));
        }
    }

    #[test]
    #[ignore = "requires an elevated Windows token containing SeDebugPrivilege"]
    fn native_loaded_driver_observation_contract() -> io::Result<()> {
        assert!(driver_image_loaded("ntoskrnl.exe")?);
        let absent = format!("ext4win-absent-{}.sys", std::process::id());
        assert!(!driver_image_loaded(&absent)?);
        Ok(())
    }

    #[test]
    fn native_directory_search_matches_the_live_fixture_contract() -> io::Result<()> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("ext4win-directory-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&root)?;
        let paths: Vec<_> = (0..4)
            .map(|index| root.join(format!("entry-{index:06}")))
            .collect();
        let operation = (|| {
            for path in &paths {
                std::fs::write(path, [])?;
            }
            verify_directory(&root)
        })();
        let cleanup = (|| {
            for path in &paths {
                match std::fs::remove_file(path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
            std::fs::remove_dir(&root)
        })();
        completed(operation, cleanup)?;
        // Equal encoded lengths cannot make a different cursor identity acceptable.
        let name = "entry-000002";
        let mut record = vec![0_u8; 8];
        record.extend_from_slice(&24_u32.to_le_bytes());
        for unit in name.encode_utf16() {
            record.extend_from_slice(&unit.to_le_bytes());
        }
        single_name(&record, OsStr::new(name))?;
        assert!(single_name(&record, OsStr::new("entry-000003")).is_err());
        Ok(())
    }

    #[test]
    fn stale_volume_binding_does_not_establish_device_presence() -> io::Result<()> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let alias = format!(
            "Volume{{00000000-0000-0000-0000-{:012x}}}",
            nonce & 0xffff_ffff_ffff
        );
        let volume = format!("\\\\?\\{alias}\\");
        let name = wide(OsStr::new(&alias))?;
        let target = wide(OsStr::new(&format!("\\Device\\ext4win-absent-{nonce}")))?;
        let mut observed = [0_u16; 1024];
        let existing = unsafe {
            // SAFETY: The terminated name and exclusive initialized output are live synchronously.
            QueryDosDeviceW(name.as_ptr(), observed.as_mut_ptr(), 1024)
        };
        if existing != 0 || io::Error::last_os_error().raw_os_error() != Some(2) {
            return Err(io::Error::other(
                "fixture alias is not independently absent",
            ));
        }
        let created = unsafe {
            // SAFETY: The independently absent, unique alias targets no device. Both terminated
            // inputs are retained until return; no arrival notification is broadcast.
            DefineDosDeviceW(
                DDD_RAW_TARGET_PATH | DDD_NO_BROADCAST_SYSTEM,
                name.as_ptr(),
                target.as_ptr(),
            )
        };
        if created == 0 {
            return Err(io::Error::last_os_error());
        }
        let result = (|| {
            let count = unsafe {
                // SAFETY: The acquired alias and initialized output are live during observation.
                QueryDosDeviceW(name.as_ptr(), observed.as_mut_ptr(), 1024)
            };
            if count == 0 {
                return Err(io::Error::last_os_error());
            }
            volume_device_present(&volume)
        })();
        let removed = unsafe {
            // SAFETY: This function owns this exact alias/target pair; exact-match removal cannot
            // consume a different mapping. Both terminated inputs are still live.
            DefineDosDeviceW(
                DDD_RAW_TARGET_PATH
                    | DDD_NO_BROADCAST_SYSTEM
                    | DDD_REMOVE_DEFINITION
                    | DDD_EXACT_MATCH_ON_REMOVE,
                name.as_ptr(),
                target.as_ptr(),
            )
        };
        let present = completed(
            result,
            if removed == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            },
        )?;
        assert!(!present);
        Ok(())
    }

    #[test]
    fn filesystem_volume_observation_contract() -> io::Result<()> {
        let executable = std::env::current_exe()?;
        let root = executable
            .ancestors()
            .last()
            .ok_or_else(|| io::Error::other("executable lacks a volume root"))?;
        let volume = volume_at_mount(root)?;
        assert!(volume_device_present(&volume)?);
        let paths = volume_mount_paths(&volume)?;
        assert!(paths.iter().any(|path| path == root));
        for path in paths {
            assert_eq!(volume_at_mount(&path)?, volume);
        }
        assert!(
            volume_mount_paths("\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\").is_err()
        );
        assert!(!volume_device_present(
            "\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\"
        )?);
        assert!(volume_device_present("C:\\").is_err());
        let drive = root
            .to_str()
            .ok_or_else(|| io::Error::other("volume root is not Unicode"))?
            .trim_end_matches('\\');
        for path in [&volume, drive] {
            let file = FileHandle::open_volume_root(path)?;
            let query = (|| {
                let mut filesystem = [0_u16; 64];
                let success = unsafe {
                    // SAFETY: The root handle and exclusive initialized name buffer remain live;
                    // all unrequested output fields are null and no pointers are retained.
                    GetVolumeInformationByHandleW(
                        file.raw()?,
                        ptr::null_mut(),
                        0,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                        filesystem.as_mut_ptr(),
                        64,
                    )
                };
                if success == 0 {
                    return Err(io::Error::last_os_error());
                }
                assert!(!decode(&filesystem).is_empty());
                Ok(())
            })();
            completed(query, file.close())?;
        }
        Ok(())
    }

    #[test]
    fn aggregate_handle_fields_match_native_queries() {
        let result = (|| {
            let file = FileHandle::open(&std::env::current_exe()?, 0x8000_0000, 0)?;
            let observed = (|| {
                let all = file_information_query(&file, 18, 4096, 0)?;
                for (class, offset) in [(8, 76_usize), (16, 88), (17, 92)] {
                    let separate = file_information_query(&file, class, 4, 0)?;
                    let end = offset
                        .checked_add(4)
                        .ok_or_else(|| io::Error::other("field overflow"))?;
                    if all.get(offset..end) != Some(separate.as_slice()) {
                        return Err(io::Error::other(format!(
                            "native aggregate class {class} field differs"
                        )));
                    }
                }
                Ok(())
            })();
            completed(observed, file.close())
        })();
        assert!(result.is_ok(), "{result:?}");
    }
    #[test]
    fn native_file_reset_allocation_and_timestamp_contracts() {
        let result = (|| {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos();
            let directory = std::env::temp_dir()
                .join(format!("ext4win-times-{}-{nonce}.bin", std::process::id()));
            std::fs::create_dir(&directory)?;
            let path = directory.join("reset.bin");
            let result = (|| {
                verify_existing_file_reset(&path)?;
                verify_allocation_control(&path)?;
                verify_timestamp_suppression(&path)?;
                verify_file_positions(&path)
            })();
            completed(
                result,
                completed(std::fs::remove_file(&path), std::fs::remove_dir(&directory)),
            )
        })();
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn native_cached_resize_contract() {
        let result = (|| {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("ext4win-resize-{}-{nonce}.bin", std::process::id()));
            let result = verify_cached_resize(&path);
            let removed = if path.exists() {
                std::fs::remove_file(&path)
            } else {
                Ok(())
            };
            completed(result, removed)
        })();
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn native_mapped_section_contract() {
        let result = (|| {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos();
            let directory =
                std::env::temp_dir().join(format!("ext4win-mapped-{}-{nonce}", std::process::id()));
            std::fs::create_dir(&directory)?;
            let path = directory.join("mapped.bin");
            let result = verify_mapped_file_lifecycle(&path);
            let removed = if path.exists() {
                std::fs::remove_file(&path)
            } else {
                Ok(())
            };
            completed(result, completed(removed, std::fs::remove_dir(&directory)))
        })();
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn native_shared_link_handles_follow_cross_directory_rename() {
        let result = (|| {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos();
            let root =
                std::env::temp_dir().join(format!("ext4win-links-{}-{nonce}", std::process::id()));
            std::fs::create_dir(&root)?;
            let sub = root.join("sub");
            let a = root.join("a");
            let b = sub.join("b");
            let c = root.join("c");
            let other = root.join("other");
            let result = (|| {
                std::fs::create_dir(&sub)?;
                std::fs::write(&a, b"retained inode")?;
                std::fs::hard_link(&a, &other)?;
                let first = FileHandle::open(&a, 0x0001_0080, 0)?;
                let result = (|| {
                    let second = FileHandle::open(&a, 0x0001_0080, 0)?;
                    let result = (|| {
                        rename_file_link(&first, &b, false)?;
                        rename_file_link(&second, &c, false)?;
                        if a.exists()
                            || b.exists()
                            || std::fs::read(&c)? != b"retained inode"
                            || std::fs::read(&other)? != b"retained inode"
                        {
                            return Err(io::Error::other("rename changed the wrong selected link"));
                        }
                        Ok(())
                    })();
                    completed(result, second.close())
                })();
                completed(result, first.close())
            })();
            let cleanup = (|| {
                for path in [&a, &b, &c, &other] {
                    match std::fs::remove_file(path) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                }
                if sub.exists() {
                    std::fs::remove_dir(&sub)?;
                }
                std::fs::remove_dir(&root)
            })();
            completed(result, cleanup)
        })();
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn native_hard_link_deletion_and_coalescing_rename_contract() {
        let result = (|| {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "ext4win-link-contract-{}-{nonce}",
                std::process::id()
            ));
            std::fs::create_dir(&root)?;
            let result = verify_hard_link_lifecycle(&root, NamespaceAccess::Descriptor)
                .and_then(|()| verify_posix_namespace(&root));
            completed(result, std::fs::remove_dir(&root))
        })();
        assert!(result.is_ok(), "{result:?}");
    }

    /// Runs the descriptor-based namespace denial and name syntax scenarios in the host temporary
    /// directory.
    ///
    /// # Panics
    /// Fails on setup or cleanup errors or when the host filesystem disagrees with the scenario.
    #[test]
    fn native_open_namespace_and_name_syntax_contract() {
        let result = (|| {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "ext4win-open-namespace-{}-{nonce}",
                std::process::id()
            ));
            std::fs::create_dir(&root)?;
            let result = verify_open_namespace_denial(&root, NamespaceAccess::Descriptor)
                .and_then(|()| verify_component_names(&root, NamespaceAccess::Descriptor))
                .and_then(|()| verify_opened_names(&root, NamespaceAccess::Descriptor));
            completed(result, std::fs::remove_dir(&root))
        })();
        assert!(result.is_ok(), "{result:?}");
    }

    /// Checks real attribute-only volume queries, exact service absence and native GUID encoding.
    #[test]
    fn host_observation_contract() -> io::Result<()> {
        let path = std::env::temp_dir();
        let queries = volume_information(&path)?;
        assert_eq!(queries.len(), 6);
        assert!(queries.iter().all(|query| query.data.len() <= 4096));
        let file = FileHandle::open(&path, 0x80, FILE_FLAG_BACKUP_SEMANTICS)?;
        let sector = completed(sector_information(&file), file.close())?;
        assert!(sector.first().is_some_and(|logical| *logical >= 512));
        let name = format!("ext4win-absent-{}", std::process::id());
        assert!(!service_registered(&name)?);
        assert!(service_state(&name)?.is_none());
        assert!(service_configuration(&name).is_err());
        assert!(service_registered("EventLog")?);
        assert!(!service_configuration("EventLog")?.image.is_empty());
        assert_eq!(
            guid_bytes("0fc63daf-8483-4772-8e79-3d69d8477de4")?,
            [
                0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47,
                0x7d, 0xe4
            ]
        );
        assert!(guid_bytes("0fc63daf-8483-4772-8e79-3d69d8477de").is_err());
        assert!(driver_path("C:relative.sys").is_err());
        Ok(())
    }
}

/// ETW consumer ownership and typed fixed-scalar event records.
mod trace;
pub use trace::{
    ThreadSample, TraceEvent, TraceSession, performance_counter, performance_frequency,
};

/// Effective token identity and UUID-scoped administrator control.
mod control;
pub use control::ControlError;
mod policy;
pub use policy::{query_policy, replace_policy};
mod identity;
pub use identity::*;

mod attributes;
pub use attributes::{
    AclObservation, ChangeError, UserAttribute, change_acl, change_project, change_user_attribute,
    read_acl, user_attributes,
};
mod stat;
pub use stat::{posix_stat, posix_stat_with_target};
mod directory;
pub use directory::{
    DirectoryControlError, DirectoryControlState, inode_attributes,
    query_directory_case_sensitivity, set_directory_case_sensitivity, set_directory_casefold,
};
mod file_controls;
pub use file_controls::{dense_file_runs, verify_handle_reopen, verify_mutable_file_controls};
mod short_names;
pub use short_names::{verify_opened_names, verify_short_name_lifecycle};

mod component_names;
pub use component_names::verify_component_names;
mod windows_security;
pub use windows_security::verify_windows_security;

mod open_namespace;
pub use open_namespace::verify_open_namespace_denial;

mod reparse;
pub use reparse::verify_reparse_point_lifecycle;

mod trim;
pub use trim::{TrimError, TrimSubmission, trim_volume};
/// Local calendar conversion.
mod clock;
pub use clock::{LocalTime, local_time};
/// Mounted filesystem selection shared by volume administration.
mod volume;
pub use volume::VolumeTarget;
/// Quota observation and administration.
mod quota;
pub use quota::{
    QuotaListing, change_quota, list_quotas, query_own_quota, query_quota, resolve_principal,
};

mod features;
pub use features::{FeaturesQueryError, query_volume_features};
