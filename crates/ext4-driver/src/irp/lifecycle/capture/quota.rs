//! Captures the selectors, effective token authority, and output lifetime of a quota query.

use super::*;
use crate::irp::{IrpBufferLength, QueryVolumeInformationClass};
use crate::quota_control::decode_limit;
use crate::wire::{LittleEndianInput, WireOffset};
#[cfg(test)]
use ext4_core::QuotaBlocks;
use ext4_core::QuotaSpaceLimits;
use ext4_security::Sid;

/// Independently captured extents of the I/O Manager's native QueryQuota parameters.
pub(crate) struct QuotaQueryStack {
    /// Bytes available for quota records.
    pub(crate) length: IrpBufferLength,
    /// Byte length of the explicit SID list, which takes precedence over StartSid.
    pub(crate) list_length: IrpBufferLength,
    /// Whether there is a StartSid to snapshot when the list is absent.
    pub(crate) has_start: bool,
    /// Discards the previous enumeration position before this query.
    pub(crate) restart: bool,
    /// At most one record may be returned.
    pub(crate) single: bool,
}

/// Bounds a restartable enumeration page; callers can resume on the same FILE_OBJECT.
const MAX_SCAN_REPLY: usize = 8192;
/// Maximum owned snapshot of an explicit list sent through the native API.
const MAX_SID_LIST: usize = 65536;
/// Bounds the complete quota update snapshot processed by one journal transaction.
const MAX_QUOTA_UPDATE: usize = 65536;
/// Maximum serialized Windows SID size, including its subauthorities.
const MAX_SID: usize = 68;
/// Bytes before the SID in FILE_GET_QUOTA_INFORMATION.
const SID_LIST_HEADER: usize = core::mem::offset_of!(wdk_sys::FILE_GET_QUOTA_INFORMATION, Sid);
/// Upper bound for a complete eight-byte-aligned FILE_QUOTA_INFORMATION entry.
const MAX_REPLY_RECORD: usize = 112;

/// Quota limit settings captured after requestor-context privilege admission.
#[derive(Debug)]
pub(crate) struct PreparedSetQuota {
    /// Decoded SID and space limits for every complete input record.
    entries: DriverVec<(Sid, QuotaSpaceLimits)>,
}

impl PreparedSetQuota {
    /// Borrows changes while the IRP retains the original authorization.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (Sid, QuotaSpaceLimits)> + '_ {
        self.entries.as_slice().iter().copied()
    }

    /// Captures the complete native buffer while its requestor context is still available.
    /// # Errors
    /// Returns privilege, buffer capture, record or allocation failure before the request is queued.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "native quota input capture writes only the owned initialized bounded snapshot"
        )
    )]
    pub(super) fn capture(target: &ActiveIrp<'_>) -> Result<Self, IrpCompletion> {
        super::authorize_volume_management(target)?;
        let length = target
            .current_stack()
            .and_then(|stack| stack.set_quota_length())
            .map_err(IrpCompletion::from_error)?
            .as_usize();
        if length == 0 || length > MAX_QUOTA_UPDATE {
            return Err(invalid_list());
        }
        let mut snapshot =
            DriverVec::try_with_capacity(length).map_err(IrpCompletion::from_error)?;
        snapshot
            .try_resize_copy(length, 0)
            .map_err(IrpCompletion::from_error)?;
        #[cfg(not(test))]
        {
            let capacity = u32::try_from(length).map_err(|_| invalid_list())?;
            let status = unsafe {
                // SAFETY: The dispatch view retains the original IRP and the snapshot has the complete extent.
                ffi::ext4win_capture_quota_changes(
                    target.irp.as_ptr(),
                    snapshot.as_mut_slice().as_mut_ptr(),
                    capacity,
                )
            };
            ensure_native_success(status)?;
        }
        decode_changes(snapshot.as_slice()).map(|entries| Self { entries })
    }
}

/// Interprets a FILE_QUOTA_INFORMATION chain once, with byte-to-KiB conversion at this boundary.
/// # Errors
/// Rejects malformed record lengths, SIDs, limits, or memory growth.
fn decode_changes(mut bytes: &[u8]) -> Result<DriverVec<(Sid, QuotaSpaceLimits)>, IrpCompletion> {
    use wdk_sys::FILE_QUOTA_INFORMATION as Entry;
    const SID: usize = core::mem::offset_of!(Entry, Sid);
    let mut changes = DriverVec::new();
    loop {
        let input = LittleEndianInput::new(bytes);
        let next = input
            .read_u32(WireOffset::new(core::mem::offset_of!(
                Entry,
                NextEntryOffset
            )))
            .ok()
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(invalid_list)?;
        let sid_length = input
            .read_u32(WireOffset::new(core::mem::offset_of!(Entry, SidLength)))
            .ok()
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(invalid_list)?;
        let end = SID.checked_add(sid_length).ok_or_else(invalid_list)?;
        let sid = decode_sid(bytes.get(SID..end).ok_or_else(invalid_list)?)?;
        let soft = decode_limit(
            input
                .read_i64(WireOffset::new(core::mem::offset_of!(
                    Entry,
                    QuotaThreshold
                )))
                .map_err(IrpCompletion::from_error)?,
        )
        .map_err(IrpCompletion::from_error)?;
        let hard = decode_limit(
            input
                .read_i64(WireOffset::new(core::mem::offset_of!(Entry, QuotaLimit)))
                .map_err(IrpCompletion::from_error)?,
        )
        .map_err(IrpCompletion::from_error)?;
        changes
            .try_push((sid, QuotaSpaceLimits { soft, hard }))
            .map_err(IrpCompletion::from_error)?;
        if next == 0 {
            return Ok(changes);
        }
        if next < end || next & 7 != 0 {
            return Err(invalid_list());
        }
        bytes = bytes.get(next..).ok_or_else(invalid_list)?;
    }
}

/// Query scope established on the issuing thread.
#[derive(Clone, Copy, Debug)]
pub(crate) enum QuotaQueryAuthority {
    /// The issuing subject held SeManageVolumePrivilege.
    Volume,
    /// Only records for this effective token user's SID are visible.
    Own(Sid),
}

/// Selection independent of the caller's memory lifetime.
#[derive(Debug)]
pub(crate) enum QuotaSelection {
    /// Ordered explicit SID list. It does not read or update the enumeration cursor.
    List(DriverVec<Sid>),
    /// Scan beginning at this SID inclusive.
    Start(Sid),
    /// Scan from the beginning or resume the FILE_OBJECT cursor.
    Scan {
        /// Whether to begin again at the first record.
        restart: bool,
    },
}

/// Fully captured quota query retained by the queued IRP.
#[derive(Debug)]
pub(crate) struct PreparedQueryQuota {
    /// No token or raw selector pointer crosses into the actor.
    pub(crate) authority: QuotaQueryAuthority,
    /// The normalized caller selection.
    pub(crate) selection: QuotaSelection,
    /// Native single-entry flag.
    pub(crate) single: bool,
    /// Exact bound used for reply construction.
    pub(crate) capacity: usize,
    /// Only METHOD_NEITHER output needs a separate lock; the IRP owns other output mappings.
    pub(super) locked_output: Option<CapturedRequestorOutput>,
}

impl PreparedQueryQuota {
    /// Copies a complete validated reply before the actor advances its cursor.
    ///
    /// # Errors
    /// Rejects excess output or an invalidated native mapping before cursor publication.
    pub(crate) fn publish(&mut self, active: &mut ActiveIrp<'_>, bytes: &[u8]) -> DriverResult<()> {
        if bytes.len() > self.capacity {
            return Err(DriverError::InternalInvariantViolation);
        }
        if bytes.is_empty() {
            return Ok(());
        }
        if let Some(locked) = &mut self.locked_output {
            return locked.copy_from_owned(bytes);
        }
        let length = IrpBufferLength::from_ulong(
            u32::try_from(bytes.len()).map_err(|_| DriverError::InvalidBufferSize)?,
        )?;
        let (mut output, _) = active.requestor_output_with_file_object(length)?;
        output.copy_from(0, bytes)
    }
    /// Snapshots the quota selectors and ties the destination to the retained IRP.
    ///
    /// # Errors
    /// Preserves native capture errors and malformed SID chains before any record is read.
    pub(super) fn capture(target: &ActiveIrp<'_>) -> Result<Self, IrpCompletion> {
        let stack = target
            .current_stack()
            .and_then(|stack| stack.query_quota())
            .map_err(IrpCompletion::from_error)?;
        let authority = query_authority(target)?;
        let selection = capture_selection(target, &stack)?;
        let reply_bound = match &selection {
            QuotaSelection::List(list) if !stack.single => list
                .len()
                .checked_mul(MAX_REPLY_RECORD)
                .ok_or_else(invalid_list)?,
            _ if stack.single => MAX_REPLY_RECORD,
            _ => MAX_SCAN_REPLY,
        };
        let capacity = stack.length.as_usize().min(reply_bound);
        let locked_output = if target.has_managed_output() {
            None
        } else {
            Some(CapturedRequestorOutput::capture(target, capacity)?)
        };
        Ok(Self {
            authority,
            selection,
            single: stack.single,
            capacity,
            locked_output,
        })
    }
}

/// Grants volume-wide visibility only to a requestor that holds the volume-management privilege,
/// as every kernel requestor does. Anyone else sees the record of their own SID.
///
/// # Errors
/// Propagates a privilege check that could not complete and any failure to read the SID.
fn query_authority(target: &ActiveIrp<'_>) -> Result<QuotaQueryAuthority, IrpCompletion> {
    match requestor_privilege_status(target, wdk_sys::SE_MANAGE_VOLUME_PRIVILEGE) {
        wdk_sys::STATUS_PRIVILEGE_NOT_HELD => {
            requestor_user_sid(target).map(QuotaQueryAuthority::Own)
        }
        status => ensure_native_success(status).map(|()| QuotaQueryAuthority::Volume),
    }
}

/// Admits a numeric quota query only for the requestor's own user or one of its enabled groups.
/// # Errors
/// Denies any other SID and propagates a token that could not be read.
pub(super) fn authorize_own_principal(
    target: &ActiveIrp<'_>,
    query: ext4_security::PrincipalQuery,
) -> Result<(), IrpCompletion> {
    let held = match query {
        ext4_security::PrincipalQuery::User(sid) => requestor_user_sid(target)? == sid,
        ext4_security::PrincipalQuery::Group(sid) => requestor_holds_group(target, sid)?,
    };
    if held {
        Ok(())
    } else {
        Err(IrpCompletion::from_error(DriverError::AccessDenied))
    }
}

/// Checks the issuing thread's effective token before dispatch returns.
/// # Errors
/// Propagates native token failure separately from a group that is absent or disabled.
#[cfg_attr(
    not(test),
    expect(
        unsafe_code,
        reason = "the issuing IRP and the borrowed SID outlive the synchronous native token comparison"
    )
)]
fn requestor_holds_group(_target: &ActiveIrp<'_>, sid: Sid) -> Result<bool, IrpCompletion> {
    #[cfg(not(test))]
    {
        let mut held = 0;
        let status = unsafe {
            // SAFETY: The active IRP retains the dispatch context. `Sid` always holds one complete
            // native SID, and the routine writes only the local flag.
            ffi::ext4win_requestor_holds_group(
                _target.irp.as_ptr(),
                sid.bytes().as_ptr(),
                &raw mut held,
            )
        };
        ensure_native_success(status)?;
        Ok(held != 0)
    }
    #[cfg(test)]
    Ok(Sid::unix(2, 1000).is_ok_and(|group| group == sid))
}

/// Reads the issuing thread's effective user SID before dispatch returns.
///
/// # Errors
/// Propagates native token failure and rejects an incomplete SID, including an empty one.
#[cfg_attr(
    not(test),
    expect(
        unsafe_code,
        reason = "the issuing IRP and two output buffers remain owned until the native token snapshot returns"
    )
)]
fn requestor_user_sid(_target: &ActiveIrp<'_>) -> Result<Sid, IrpCompletion> {
    #[cfg(not(test))]
    {
        let mut sid = [0; MAX_SID];
        let mut length = 0;
        let status = unsafe {
            // SAFETY: The active IRP retains the dispatch context, and the native routine
            // may write at most MAX_SID bytes and one ULONG to local driver storage.
            ffi::ext4win_requestor_user_sid(_target.irp.as_ptr(), sid.as_mut_ptr(), &raw mut length)
        };
        ensure_native_success(status)?;
        let length = usize::try_from(length).map_err(|_| invalid_sid())?;
        decode_sid(sid.get(..length).ok_or_else(invalid_sid)?)
    }
    #[cfg(test)]
    Sid::unix(1, 1000).map_err(|_| invalid_sid())
}

/// Retains the requestor SID only for capacity queries that use a per-user quota.
/// Kernel requestors and queries unrelated to space accounting need no SID. A user is held to their
/// own quota here even with the volume-management privilege.
///
/// # Errors
/// Returns query class, volume dispatch or requestor token capture failures.
pub(super) fn capacity_subject(target: &ActiveIrp<'_>) -> Result<Option<Sid>, IrpCompletion> {
    let class = target
        .current_stack()
        .and_then(|stack| stack.query_volume())
        .map_err(IrpCompletion::from_error)?
        .information_class();
    if !matches!(
        class,
        QueryVolumeInformationClass::Size
            | QueryVolumeInformationClass::FullSize
            | QueryVolumeInformationClass::FullSizeEx
    ) || !crate::state::MountedVolumeDevice::captures_quota_capacity(target.device())
        .map_err(IrpCompletion::from_error)?
    {
        return Ok(None);
    }
    if target
        .is_kernel_requestor()
        .map_err(IrpCompletion::from_error)?
    {
        return Ok(None);
    }
    requestor_user_sid(target).map(Some)
}

/// Snapshots the selected I/O Manager-owned selector before it leaves the dispatch stack.
///
/// # Errors
/// Rejects oversized SID lists and any inconsistency between the reported length and copied bytes.
#[cfg_attr(
    not(test),
    expect(
        unsafe_code,
        reason = "native capture copies the quota stack selectors into exclusively initialized driver memory under SEH"
    )
)]
fn capture_selection(
    _target: &ActiveIrp<'_>,
    stack: &QuotaQueryStack,
) -> Result<QuotaSelection, IrpCompletion> {
    let list_length = stack.list_length.as_usize();
    if list_length > MAX_SID_LIST {
        return Err(invalid_list());
    }
    if list_length == 0 && !stack.has_start {
        return Ok(QuotaSelection::Scan {
            restart: stack.restart,
        });
    }
    let length = if list_length == 0 {
        MAX_SID
    } else {
        list_length
    };
    let mut owned = DriverVec::try_with_capacity(length).map_err(IrpCompletion::from_error)?;
    owned
        .try_resize_copy(length, 0_u8)
        .map_err(IrpCompletion::from_error)?;
    #[cfg(not(test))]
    let copied = {
        let capacity = wdk_sys::ULONG::try_from(length).map_err(|_| invalid_list())?;
        let mut copied = 0;
        let status = unsafe {
            // SAFETY: Dispatch retains the QueryQuota stack; the native copier only writes
            // the established capacity of the driver vector and one initialized ULONG.
            ffi::ext4win_copy_quota_selectors(
                _target.irp.as_ptr(),
                owned.as_mut_slice().as_mut_ptr(),
                capacity,
                &raw mut copied,
            )
        };
        ensure_native_success(status)?;
        usize::try_from(copied).map_err(|_| invalid_list())?
    };
    #[cfg(test)]
    let copied = 0;
    let bytes = owned.as_slice().get(..copied).ok_or_else(invalid_list)?;
    if list_length == 0 {
        decode_sid(bytes).map(QuotaSelection::Start)
    } else if copied == list_length {
        decode_list(bytes).map(QuotaSelection::List)
    } else {
        Err(invalid_list())
    }
}

/// Parses the linked FILE_GET_QUOTA_INFORMATION entries after the complete snapshot exists.
///
/// # Errors
/// Rejects unaligned, truncated and overlapping entries; malformed SIDs retain their own status.
fn decode_list(mut bytes: &[u8]) -> Result<DriverVec<Sid>, IrpCompletion> {
    let mut entries = DriverVec::new();
    loop {
        let input = LittleEndianInput::new(bytes);
        let next = input
            .read_u32(WireOffset::new(0))
            .ok()
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(invalid_list)?;
        let length = input
            .read_u32(WireOffset::new(4))
            .ok()
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(invalid_list)?;
        let end = SID_LIST_HEADER
            .checked_add(length)
            .ok_or_else(invalid_list)?;
        let sid = decode_sid(bytes.get(SID_LIST_HEADER..end).ok_or_else(invalid_list)?)?;
        entries.try_push(sid).map_err(IrpCompletion::from_error)?;
        if next == 0 {
            return Ok(entries);
        }
        if next < end || next & 3 != 0 {
            return Err(invalid_list());
        }
        bytes = bytes.get(next..).ok_or_else(invalid_list)?;
    }
}

/// Converts invalid SID data into its native zero-output status.
///
/// # Errors
/// A SID must be exact length, revision one, and within the subauthority limit.
fn decode_sid(bytes: &[u8]) -> Result<Sid, IrpCompletion> {
    Sid::parse(bytes).map_err(|_| invalid_sid())
}

/// A malformed native SID selector failed before data could be returned.
const fn invalid_sid() -> IrpCompletion {
    IrpCompletion::native_status(wdk_sys::STATUS_INVALID_SID)
}

/// A linked selector buffer could not be walked within its captured byte extent.
const fn invalid_list() -> IrpCompletion {
    IrpCompletion::native_status(wdk_sys::STATUS_QUOTA_LIST_INCONSISTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::LittleEndianOutput;

    /// A linked selector cannot skip SID bounds or cross the captured list extent.
    /// # Panics
    /// Panics if valid entries are rejected or an overlapping chain is accepted.
    #[test]
    fn decodes_only_complete_aligned_quota_sid_chains() {
        let list = [
            20, 0, 0, 0, 12, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0,
            1, 1, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0,
        ];
        assert_eq!(decode_list(&list).map(|sids| sids.len()), Ok(2));
        assert_eq!(
            decode_list(list.get(..39).unwrap_or_default()).err(),
            Some(invalid_list())
        );
        let mut overlapping = list;
        if let Some(next_offset) = overlapping.first_mut() {
            *next_offset = 12;
        }
        assert_eq!(decode_list(&overlapping).err(), Some(invalid_list()));
    }

    /// # Errors
    /// Returns a fixture encoding failure before decoding its native record chain.
    /// # Panics
    /// Panics if a later malformed entry can pass batch validation or a limit changes units.
    #[expect(
        clippy::panic_in_result_fn,
        reason = "assertions distinguish native batch validation from a fixture buffer encoding error"
    )]
    #[test]
    fn validates_all_native_set_quota_entries() -> DriverResult<()> {
        let mut bytes = [0; 108];
        for (start, next, sid, soft, hard) in [(0, 56, 18, 1024, 2048), (56, 0, 19, -1, 4096)] {
            let mut output = LittleEndianOutput::new(
                bytes
                    .get_mut(start..)
                    .ok_or(DriverError::InvalidBufferSize)?,
            );
            output.write_u32(WireOffset::new(0), next)?;
            output.write_u32(WireOffset::new(4), 12)?;
            output.write_i64(WireOffset::new(24), soft)?;
            output.write_i64(WireOffset::new(32), hard)?;
            output.write_bytes(WireOffset::new(40), &[1, 1, 0, 0, 0, 0, 0, 5, sid, 0, 0, 0])?;
        }
        assert_eq!(
            decode_changes(&bytes).map(|entries| entries
                .as_slice()
                .iter()
                .map(|(_, limits)| (
                    limits.soft.map(QuotaBlocks::as_u64),
                    limits.hard.map(QuotaBlocks::as_u64)
                ))
                .collect::<alloc::vec::Vec<_>>()),
            Ok(alloc::vec![(Some(1), Some(2)), (None, Some(4))])
        );
        assert_eq!(
            decode_changes(bytes.get(..107).unwrap_or_default()).err(),
            Some(invalid_list())
        );
        LittleEndianOutput::new(&mut bytes).write_i64(WireOffset::new(88), 4097)?;
        assert_eq!(
            decode_changes(&bytes).err(),
            Some(IrpCompletion::from_error(DriverError::InvalidParameter))
        );
        assert!(decode_limit(0).is_err());
        assert!(decode_limit(-2).is_err());
        Ok(())
    }
}
