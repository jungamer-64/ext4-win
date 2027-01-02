//! Windows account resolution and bounded identity-control requests.
use super::control::{self, ControlError, Submission};
use super::{FileHandle, completed, volume_names, wide};
use core::ptr;
use ext4_core::FilesystemUuid;
use ext4_security::{
    CONTROL_REPLY_BYTES, MAX_MAPPING_BYTES, MappingState, QUERY_IDENTITY_IOCTL,
    QUERY_VOLUME_IDENTITY_FSCTL, REPLACE_IDENTITY_IOCTL, Replacement, Sid,
};
use std::{
    ffi::OsStr,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::Path,
};
use windows_sys::Win32::{
    Security::*,
    System::Threading::{
        GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken, SetThreadToken,
    },
};

/// Effective token principals used for new inode UID/GID assignment.
#[derive(Clone, Copy, Debug)]
pub struct EffectiveIdentity {
    /// Effective token's user, including thread impersonation.
    pub user: Sid,
    /// Effective token's primary group.
    pub primary_group: Sid,
}
/// Converts portable validation failures only at the host presentation boundary.
fn invalid(error: ext4_security::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{error:?}"))
}
/// Opens the effective token, preserving impersonation and native query errors.
/// # Errors
/// Returns native token-open failures.
fn effective_token() -> io::Result<OwnedHandle> {
    let mut token = ptr::null_mut();
    let thread = unsafe {
        // SAFETY: GetCurrentThread returns a borrowed pseudo handle requiring no release.
        GetCurrentThread()
    };
    let opened = unsafe {
        // SAFETY: Pseudo thread handle is borrowed; native output is initialized writable storage.
        OpenThreadToken(thread, TOKEN_QUERY, 1, &mut token)
    };
    if opened == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(1008) {
            return Err(error);
        }
        let process = unsafe {
            // SAFETY: GetCurrentProcess returns a borrowed pseudo handle requiring no release.
            GetCurrentProcess()
        };
        let opened = unsafe {
            // SAFETY: No thread token exists; the process pseudo handle is borrowed synchronously.
            OpenProcessToken(process, TOKEN_QUERY, &mut token)
        };
        if opened == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if token.is_null() {
        return Err(io::Error::other("native token open returned no handle"));
    }
    Ok(unsafe {
        // SAFETY: Successful native open transfers exactly one live handle to this unique owner.
        OwnedHandle::from_raw_handle(token)
    })
}
/// One complete token information reply, whose embedded pointers address its own bytes.
struct TokenInformation {
    /// Aligned storage retained while pointers into it are interpreted.
    storage: Vec<u64>,
    /// Initialized reply length in bytes.
    length: usize,
}

impl TokenInformation {
    /// # Errors
    /// Preserves native query failure, including growth between the size and data queries.
    fn query(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> io::Result<Self> {
        let mut length = 0;
        unsafe {
            // SAFETY: A null buffer of zero length only requests the required size.
            GetTokenInformation(
                token.as_raw_handle(),
                class,
                ptr::null_mut(),
                0,
                &mut length,
            );
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(122) {
            return Err(error);
        }
        let words = usize::try_from(length)
            .map_err(io::Error::other)?
            .div_ceil(8);
        let mut storage = vec![0_u64; words];
        let success = unsafe {
            // SAFETY: Storage is aligned and writable for at least `length` bytes; the token
            // remains retained.
            GetTokenInformation(
                token.as_raw_handle(),
                class,
                storage.as_mut_ptr().cast(),
                length,
                &mut length,
            )
        };
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        let length = usize::try_from(length).map_err(io::Error::other)?;
        if length.div_ceil(8) > words {
            return Err(io::Error::other("token reply exceeded its buffer"));
        }
        Ok(Self { storage, length })
    }

    /// Borrows the reply bytes.
    fn bytes(&self) -> &[u8] {
        unsafe {
            // SAFETY: The constructor bounds `length` by the initialized storage, which no native
            // call accesses after construction.
            core::slice::from_raw_parts(self.storage.as_ptr().cast::<u8>(), self.length)
        }
    }

    /// Copies the SID addressed by the pointer field at one offset.
    /// # Errors
    /// Rejects a pointer outside the reply and malformed SIDs.
    fn sid(&self, field: usize) -> io::Result<Sid> {
        let bytes = self.bytes();
        let address = usize::from_ne_bytes(super::field(bytes, field)?);
        let sid = address
            .checked_sub(bytes.as_ptr().addr())
            .and_then(|offset| bytes.get(offset..))
            .ok_or_else(|| io::Error::other("SID outside token buffer"))?;
        let length = sid
            .get(1)
            .and_then(|count| usize::from(*count).checked_mul(4))
            .and_then(|bytes| bytes.checked_add(8))
            .ok_or_else(|| io::Error::other("truncated token SID"))?;
        Sid::parse(
            sid.get(..length)
                .ok_or_else(|| io::Error::other("truncated token SID"))?,
        )
        .map_err(invalid)
    }
}

/// Lists the groups that currently grant access through the effective token.
/// # Errors
/// Returns native token failures and rejects malformed replies.
pub fn effective_groups() -> io::Result<Vec<Sid>> {
    let token = effective_token()?;
    let groups = TokenInformation::query(&token, TokenGroups)?;
    let bytes = groups.bytes();
    let count =
        usize::try_from(u32::from_ne_bytes(super::field(bytes, 0)?)).map_err(io::Error::other)?;
    let (entries, _) = bytes
        .get(core::mem::offset_of!(TOKEN_GROUPS, Groups)..)
        .ok_or_else(|| io::Error::other("truncated token groups"))?
        .as_chunks::<{ size_of::<SID_AND_ATTRIBUTES>() }>();
    if entries.len() < count {
        return Err(io::Error::other("truncated token groups"));
    }
    let attributes = core::mem::offset_of!(SID_AND_ATTRIBUTES, Attributes);
    let base = bytes.as_ptr().addr();
    let mut sids = Vec::new();
    for entry in entries.iter().take(count) {
        let flags = u32::from_ne_bytes(super::field(entry, attributes)?);
        // SE_GROUP_ENABLED without SE_GROUP_USE_FOR_DENY_ONLY.
        if flags & 0x14 == 0x4 {
            sids.push(groups.sid(entry.as_ptr().addr().saturating_sub(base))?);
        }
    }
    Ok(sids)
}
/// Returns effective user and primary group, suitable for explicit administrator mappings.
/// # Errors
/// Returns native token or SID-validation failures.
pub fn effective_identity() -> io::Result<EffectiveIdentity> {
    let token = effective_token()?;
    Ok(EffectiveIdentity {
        user: TokenInformation::query(&token, TokenUser)?.sid(0)?,
        primary_group: TokenInformation::query(&token, TokenPrimaryGroup)?.sid(0)?,
    })
}
/// Resolves account names in user mode; textual SIDs require no account lookup.
/// # Errors
/// Preserves account lookup errors and rejects invalid SID syntax/length.
pub fn resolve_identity(account: &str) -> io::Result<Sid> {
    if account.starts_with("S-") {
        return account.parse().map_err(invalid);
    }
    let account = wide(OsStr::new(account))?;
    let mut sid_len = 0;
    let mut domain_len = 0;
    let mut kind = 0;
    unsafe {
        // SAFETY: Null output buffers request required sizes; account is retained and terminated.
        LookupAccountNameW(
            ptr::null(),
            account.as_ptr(),
            ptr::null_mut(),
            &mut sid_len,
            ptr::null_mut(),
            &mut domain_len,
            &mut kind,
        );
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(122) {
        return Err(error);
    }
    if !(8..=68).contains(&sid_len) {
        return Err(io::Error::other("account returned invalid SID length"));
    }
    let mut sid = [0_u32; 17];
    let mut domain = Vec::new();
    let count = usize::try_from(domain_len).map_err(io::Error::other)?;
    domain.try_reserve_exact(count).map_err(io::Error::other)?;
    domain.resize(count, 0_u16);
    let success = unsafe {
        // SAFETY: Aligned SID and domain storage are exclusive and sized by the native size query.
        LookupAccountNameW(
            ptr::null(),
            account.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    let length = usize::try_from(sid_len).map_err(io::Error::other)?;
    if length > 68 {
        return Err(io::Error::other("account SID exceeded supplied buffer"));
    }
    let bytes = unsafe {
        // SAFETY: Native output was written into this aligned initialized array and is bounded above.
        core::slice::from_raw_parts(sid.as_ptr().cast::<u8>(), length)
    };
    Sid::parse(bytes).map_err(invalid)
}

/// Queries an ext4 filesystem's core UUID through its root, with attribute-only access.
/// # Errors
/// Returns native mount/control errors or an invalid UUID payload.
pub fn volume_identity(path: &str) -> io::Result<FilesystemUuid> {
    let file = FileHandle::open_volume_root(path)?;
    let mut bytes = [0_u8; 16];
    let result = file
        .control(QUERY_VOLUME_IDENTITY_FSCTL, &mut bytes)
        .and_then(|length| {
            if length == 16 {
                Ok(FilesystemUuid::from_bytes(bytes))
            } else {
                Err(io::Error::other("invalid filesystem UUID reply"))
            }
        });
    completed(result, file.close())
}
/// Lists mounted ext4 UUIDs with their Windows volume names.
/// # Errors
/// Returns volume enumeration errors; non-ext4 and unavailable volumes are omitted.
pub fn identity_volumes() -> io::Result<Vec<(String, FilesystemUuid)>> {
    let mut volumes = Vec::new();
    for name in volume_names()? {
        if let Ok(uuid) = volume_identity(&name) {
            volumes.push((name, uuid));
        }
    }
    Ok(volumes)
}
/// Allocates the maximum complete control reply before any replacement submission.
/// # Errors
/// Rejects overflow when adding the reply header to the mapping budget and propagates
/// failure to reserve the complete output buffer.
fn reply_buffer() -> io::Result<Vec<u8>> {
    let length = MAX_MAPPING_BYTES
        .checked_add(CONTROL_REPLY_BYTES)
        .ok_or_else(|| io::Error::other("identity reply bound overflow"))?;
    let mut output = Vec::new();
    output.try_reserve_exact(length).map_err(io::Error::other)?;
    output.resize(length, 0);
    Ok(output)
}
/// Queries saved and applied generations without inferring a failed replacement's outcome.
/// # Errors
/// Preserves preparation, query and post-reply native release failures.
pub fn query_identity(uuid: FilesystemUuid) -> Result<MappingState, ControlError<MappingState>> {
    let mut output = reply_buffer().map_err(ControlError::Preparation)?;
    control::request(
        QUERY_IDENTITY_IOCTL,
        &uuid.bytes(),
        &mut output,
        Submission::Query,
        |bytes| {
            let state = MappingState::decode(bytes).map_err(invalid)?;
            if state.active.uuid != uuid {
                return Err(invalid(ext4_security::Error::InvalidEncoding));
            }
            Ok(state)
        },
    )
}
/// Replaces the complete table using a generation CAS; no automatic retry is performed.
/// # Errors
/// Encoding, reply reservation and opening the control device can fail before submission.
/// Exchange or decode failure leaves the replacement uncertain; query before retrying.
/// A close failure after decoding retains the acknowledged mapping state.
pub fn replace_identity(
    replacement: Replacement,
) -> Result<MappingState, ControlError<MappingState>> {
    let bytes = replacement
        .encode()
        .map_err(|error| ControlError::Preparation(invalid(error)))?;
    let mut output = reply_buffer().map_err(ControlError::Preparation)?;
    control::request(
        REPLACE_IDENTITY_IOCTL,
        &bytes,
        &mut output,
        Submission::Replacement {
            uuid: replacement.next().uuid,
            expected_generation: replacement.expected_generation(),
        },
        |bytes| replacement.decode_reply(bytes).map_err(invalid),
    )
}

/// Opens the process token with authority to derive a private impersonation token.
/// # Errors
/// Returns native token admission failure.
fn process_token() -> io::Result<OwnedHandle> {
    let process = unsafe {
        // SAFETY: The current-process pseudo handle is borrowed and never closed.
        GetCurrentProcess()
    };
    let mut token = ptr::null_mut();
    let success = unsafe {
        // SAFETY: Output is initialized writable handle storage.
        OpenProcessToken(process, TOKEN_QUERY | TOKEN_DUPLICATE, &mut token)
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe {
        // SAFETY: Success transfers one uniquely owned native token handle.
        OwnedHandle::from_raw_handle(token)
    })
}
/// Derives a private token whose privileges can change without altering the process token.
/// # Errors
/// Returns a native duplication failure.
fn impersonation(token: &OwnedHandle) -> io::Result<OwnedHandle> {
    let mut result = ptr::null_mut();
    let success = unsafe {
        // SAFETY: Input is retained; output receives a distinct owned token.
        DuplicateTokenEx(
            token.as_raw_handle(),
            TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_ADJUST_PRIVILEGES,
            ptr::null(),
            SecurityImpersonation,
            TokenImpersonation,
            &mut result,
        )
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe {
        // SAFETY: Successful duplication transfers one owned handle.
        OwnedHandle::from_raw_handle(result)
    })
}
/// Selects enabled state for exactly one privilege on a private duplicated token.
/// # Errors
/// Returns lookup, adjustment or privilege-not-assigned failure.
fn set_privilege(token: &OwnedHandle, name: &str, enabled: bool) -> io::Result<()> {
    let name = wide(OsStr::new(name))?;
    let mut luid = windows_sys::Win32::Foundation::LUID::default();
    let found = unsafe {
        // SAFETY: The terminated privilege name and writable LUID live throughout the call.
        LookupPrivilegeValueW(ptr::null(), name.as_ptr(), &mut luid)
    };
    if found == 0 {
        return Err(io::Error::last_os_error());
    }
    let privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: if enabled { SE_PRIVILEGE_ENABLED } else { 0 },
        }],
    };
    unsafe {
        // SAFETY: Clears this thread's last-error observation before the adjustment API.
        windows_sys::Win32::Foundation::SetLastError(0);
    }
    let adjusted = unsafe {
        // SAFETY: Only the private duplicate token is adjusted; input includes its one complete privilege.
        AdjustTokenPrivileges(
            token.as_raw_handle(),
            0,
            &privileges,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    let error = io::Error::last_os_error();
    if adjusted == 0 || error.raw_os_error() == Some(1300) {
        Err(error)
    } else {
        Ok(())
    }
}
/// Runs synchronous filesystem work with SeRestorePrivilege on a private, joined thread.
///
/// The process token is duplicated before enabling the privilege. The caller's token is never
/// replaced. Explicit reversion precedes success; thread termination also ends impersonation
/// when the operation panics or reversion fails.
/// # Errors
/// Returns token admission, absent privilege, operation, reversion or thread failure.
pub(super) fn with_restore_privilege<T: Send>(
    work: impl FnOnce() -> io::Result<T> + Send,
) -> io::Result<T> {
    with_thread_privileges(&[("SeRestorePrivilege", true)], work)
}

/// Queries kernel module residency with SeDebugPrivilege on a private, joined thread.
/// # Errors
/// Returns privilege admission, observation, reversion or thread failure.
pub(super) fn with_debug_privilege<T: Send>(
    work: impl FnOnce() -> io::Result<T> + Send,
) -> io::Result<T> {
    with_thread_privileges(&[("SeDebugPrivilege", true)], work)
}

/// Runs symbolic-link operations with a private token that has the required privilege enabled.
/// # Errors
/// Returns privilege admission, operation, reversion or thread failure.
pub(super) fn with_create_symbolic_link_privilege<T: Send>(
    work: impl FnOnce() -> io::Result<T> + Send,
) -> io::Result<T> {
    with_thread_privileges(&[("SeCreateSymbolicLinkPrivilege", true)], work)
}

/// Runs synchronous work on a private impersonation token with each listed privilege set to the
/// given enabled state; unlisted privileges keep the process token's state.
/// # Errors
/// Returns privilege admission, operation, reversion or thread failure.
fn with_thread_privileges<T: Send>(
    privileges: &[(&str, bool)],
    work: impl FnOnce() -> io::Result<T> + Send,
) -> io::Result<T> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .spawn_scoped(scope, || {
                let source = process_token()?;
                let token = impersonation(&source)?;
                for &(privilege, enabled) in privileges {
                    set_privilege(&token, privilege, enabled)?;
                }
                let assigned = unsafe {
                    // SAFETY: This newly created thread has no earlier impersonation; the private
                    // token remains retained through explicit reversion and thread completion.
                    SetThreadToken(ptr::null(), token.as_raw_handle())
                };
                if assigned == 0 {
                    return Err(io::Error::last_os_error());
                }
                let result = work();
                let reverted = unsafe {
                    // SAFETY: Only this private thread's preceding impersonation is removed.
                    SetThreadToken(ptr::null(), ptr::null_mut())
                };
                let reversion = if reverted == 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                };
                completed(result, reversion)
            })?
            .join()
            .map_err(|_| io::Error::other("privilege-scoped thread panicked"))?
    })
}

/// A private privileged thread distinguishes admission failure from loss of its operation outcome.
#[derive(Debug)]
pub(super) enum ManagementFailure {
    /// No filesystem work ran.
    Preparation(io::Error),
    /// The joined thread terminated without delivering its filesystem outcome.
    Unacknowledged(io::Error),
}

/// Runs volume administration on a joined private thread without changing the caller's token.
/// Successful work remains available even if explicit impersonation reversion fails.
/// # Errors
/// Distinguishes failed privilege admission from a thread that lost an operation outcome.
pub(super) fn with_volume_management<T: Send>(
    work: impl FnOnce() -> T + Send,
) -> Result<(T, io::Result<()>), ManagementFailure> {
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new()
            .spawn_scoped(scope, || {
                let prepare = || -> io::Result<_> {
                    let source = process_token()?;
                    let token = impersonation(&source)?;
                    set_privilege(&token, "SeManageVolumePrivilege", true)?;
                    let assigned = unsafe {
                        // SAFETY: This new thread has no prior impersonation; the private token is
                        // retained through work, explicit reversion and thread completion.
                        SetThreadToken(ptr::null(), token.as_raw_handle())
                    };
                    if assigned == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(token)
                };
                let _token = prepare().map_err(ManagementFailure::Preparation)?;
                let result = work();
                let reverted = unsafe {
                    // SAFETY: Only this private thread's preceding impersonation is removed.
                    SetThreadToken(ptr::null(), ptr::null_mut())
                };
                let reversion = if reverted == 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                };
                Ok((result, reversion))
            })
            .map_err(ManagementFailure::Preparation)?;
        thread.join().map_err(|_| {
            ManagementFailure::Unacknowledged(io::Error::other(
                "volume-management thread terminated without its outcome",
            ))
        })?
    })
}

mod file_security;
pub(super) use file_security::selected_security;
pub use file_security::{file_security, set_file_dacl};
mod mode;
pub use mode::{change_ownership, change_permissions};

#[cfg(test)]
mod access_tests;
