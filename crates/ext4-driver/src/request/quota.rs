//! Native per-user quota queries translated from the committed ext4 user quota tree.

use crate::irp::{
    ActorRequest, IrpCompletion, OwnedIrp, PendingIrpLease, PreparedQueryQuota, PreparedRequest,
    QuotaQueryAuthority, QuotaSelection,
};
use crate::kernel::status::{DriverError, DriverResult};
use crate::memory::DriverVec;
use crate::quota_control::byte_limit;
use crate::state::{MountedVolumeAccess, OpenedFileObject};
use crate::wire::{LittleEndianOutput, WireOffset};
use ext4_core::{EpochReadPass, Ext4Uid, QuotaRecord, QuotaSpaceLimits, QuotaSubject};
use ext4_security::{IdentityMap, Sid};
use wdk_sys::FILE_QUOTA_INFORMATION;

/// Offsets are owned by the WDK FILE_QUOTA_INFORMATION definition.
const SID_OFFSET: usize = core::mem::offset_of!(FILE_QUOTA_INFORMATION, Sid);
/// Subsequent FILE_QUOTA_INFORMATION records begin on an eight-byte boundary.
const ALIGNMENT: usize = 8;
/// Granularity of the optional reserve hint after a record fits. The next boundary is clipped
/// to the caller's limit; the reply still initializes only the records and padding it emits.
const REPLY_RESERVE_WINDOW: usize = 1024;
/// UID at which a restarted scan begins.
const FIRST_USER: Ext4Uid = Ext4Uid::from_u32(0);

/// Resolves the full native quota batch against one identity snapshot before mutation admission.
///
/// # Errors
/// Rejects stale handles, missing quotas, protected media, unmapped SIDs or duplicate UIDs.
pub(crate) fn prepare_set(
    owned: &mut OwnedIrp,
    access: &MountedVolumeAccess<'_>,
) -> DriverResult<DriverVec<(QuotaSubject, QuotaSpaceLimits)>> {
    super::file_system_control::authorize_path_handle(&mut owned.request(), access)?;
    if !access.mounted_profile().has_user_quotas() {
        return Err(DriverError::InvalidDeviceRequest);
    }
    if access.mounted_profile().access() != ext4_core::MediaAccess::ReadWrite {
        return Err(ext4_core::Error::ReadOnlyFilesystem.into());
    }
    let snapshot = access.identity_snapshot()?;
    let ActorRequest::Captured(PreparedRequest::SetQuota(captured)) = owned.actor_request() else {
        return Err(DriverError::InternalInvariantViolation);
    };
    let mut entries = DriverVec::new();
    for (sid, limits) in captured.entries() {
        let subject = QuotaSubject::User(snapshot.get().map.uid(sid)?);
        if entries
            .as_slice()
            .iter()
            .any(|(current, _)| *current == subject)
        {
            return Err(DriverError::InvalidParameter);
        }
        entries.try_push((subject, limits))?;
    }
    Ok(entries)
}

/// The three accounting fields representable in the Windows ABI.
#[derive(Clone, Copy)]
struct NativeAccounting {
    /// Allocated space in bytes.
    used: i64,
    /// Soft limit in bytes or -1.
    threshold: i64,
    /// Hard limit in bytes or -1.
    limit: i64,
}

impl TryFrom<QuotaRecord> for NativeAccounting {
    type Error = DriverError;

    fn try_from(record: QuotaRecord) -> DriverResult<Self> {
        Ok(Self {
            used: i64::try_from(record.space_used.as_u64())
                .map_err(|_| DriverError::InvalidBufferSize)?,
            threshold: byte_limit(record.space_soft_limit)?,
            limit: byte_limit(record.space_hard_limit)?,
        })
    }
}

/// Native query reply under construction. Intermediate bytes stay driver-owned until all
/// lookups complete, including when the core suspends to read additional quota pages.
struct Reply {
    /// Only complete native records and their alignment padding.
    bytes: DriverVec<u8>,
    /// Last record start; its next offset is zero until a successor fits.
    last: Option<usize>,
    /// Determined at dispatch, independently of allocation success.
    capacity: usize,
}

impl Reply {
    /// Adds a full record, or reports its required size without advancing the cursor.
    ///
    /// # Errors
    /// Rejects unrepresentable Windows lengths or quota counts and propagates allocation failure.
    fn append(&mut self, sid: Sid, record: NativeAccounting) -> DriverResult<Option<usize>> {
        let length = SID_OFFSET
            .checked_add(sid.bytes().len())
            .ok_or(DriverError::InvalidBufferSize)?;
        let old_len = self.bytes.len();
        let offset = old_len
            .checked_next_multiple_of(ALIGNMENT)
            .ok_or(DriverError::InvalidBufferSize)?;
        let end = offset
            .checked_add(length)
            .ok_or(DriverError::InvalidBufferSize)?;
        if end > self.capacity {
            return Ok(Some(length));
        }
        self.bytes.try_resize_copy(end, 0)?;
        let bytes = self.bytes.as_mut_slice();
        if let Some(previous) = self.last {
            let distance = offset
                .checked_sub(previous)
                .ok_or(DriverError::InternalInvariantViolation)?;
            let header = bytes
                .get_mut(previous..offset)
                .ok_or(DriverError::InternalInvariantViolation)?;
            LittleEndianOutput::new(header).write_u32(
                WireOffset::new(0),
                u32::try_from(distance).map_err(|_| DriverError::InvalidBufferSize)?,
            )?;
        }
        let output = bytes
            .get_mut(offset..end)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let mut output = LittleEndianOutput::new(output);
        output.write_u32(
            WireOffset::new(core::mem::offset_of!(FILE_QUOTA_INFORMATION, SidLength)),
            u32::try_from(sid.bytes().len()).map_err(|_| DriverError::InvalidBufferSize)?,
        )?;
        // The ext4 quota record supplies grace deadlines but no last-change timestamp.
        output.write_i64(
            WireOffset::new(core::mem::offset_of!(FILE_QUOTA_INFORMATION, QuotaUsed)),
            record.used,
        )?;
        output.write_i64(
            WireOffset::new(core::mem::offset_of!(
                FILE_QUOTA_INFORMATION,
                QuotaThreshold
            )),
            record.threshold,
        )?;
        output.write_i64(
            WireOffset::new(core::mem::offset_of!(FILE_QUOTA_INFORMATION, QuotaLimit)),
            record.limit,
        )?;
        output.write_bytes(WireOffset::new(SID_OFFSET), sid.bytes())?;
        let second_record = self.last == Some(0);
        self.last = Some(offset);
        // Only reserve ahead after a complete record is admitted; the next resize still
        // owns required allocation and zeroes only the bytes actually published.
        if (second_record || old_len / REPLY_RESERVE_WINDOW != end / REPLY_RESERVE_WINDOW)
            && let Some(boundary) = end.checked_next_multiple_of(REPLY_RESERVE_WINDOW)
            && let Some(spare) = boundary.min(self.capacity).checked_sub(end)
            && spare != 0
        {
            let _hint = self.bytes.try_reserve_exact(spare);
        }
        Ok(None)
    }

    /// Builds the terminal status after selecting as many whole records as fit.
    ///
    /// # Errors
    /// The native information field must represent the produced or required length.
    fn completion(
        &self,
        required: Option<usize>,
        empty_status: wdk_sys::NTSTATUS,
    ) -> DriverResult<IrpCompletion> {
        if !self.bytes.is_empty() {
            IrpCompletion::from_usize(self.bytes.len())
        } else if let Some(required) = required {
            IrpCompletion::buffer_too_small(required)
        } else {
            Ok(IrpCompletion::native_status(empty_status))
        }
    }
}

/// Queries the quota ledger on the current committed view.
///
/// # Errors
/// Rejects an unauthorized SID, stale accounting, malformed quota metadata, and invalid output.
pub(crate) fn query(
    mut request: PendingIrpLease<'_>,
    read: &mut EpochReadPass<'_, '_, '_>,
    mapping: &IdentityMap,
) -> DriverResult<IrpCompletion> {
    let (prepared, mut active) = request.quota_query_parts()?;
    let opened = OpenedFileObject::decode(active.current_stack()?.file_object()?)?;
    let mut reply = Reply {
        bytes: DriverVec::new(),
        last: None,
        capacity: prepared.capacity,
    };
    let (completion, continuation) = match &prepared.selection {
        QuotaSelection::List(sids) => (
            query_list(prepared, sids.as_slice(), mapping, read, &mut reply)?,
            None,
        ),
        QuotaSelection::Start(sid) => {
            require_sid(prepared.authority, *sid)?;
            let minimum = mapping.uid(*sid).ok();
            let (completion, next) = scan(prepared, minimum, mapping, read, &mut reply)?;
            (completion, Some(next))
        }
        QuotaSelection::Scan { restart } => {
            if !matches!(prepared.authority, QuotaQueryAuthority::Volume) {
                return Err(DriverError::AccessDenied);
            }
            let minimum = if *restart {
                Some(FIRST_USER)
            } else {
                opened.quota_position()
            };
            let (completion, next) = scan(prepared, minimum, mapping, read, &mut reply)?;
            (completion, Some(next))
        }
    };
    // Do not retire even the first record of a short-buffer request.
    prepared.publish(&mut active, reply.bytes.as_slice())?;
    if let Some(next) = continuation
        && (!reply.bytes.is_empty() || next.is_none())
    {
        let opened = OpenedFileObject::decode(active.current_stack()?.file_object()?)?;
        opened.publish_quota_position(next);
    }
    Ok(completion)
}

/// Checks the requested SID before mapping or reading the corresponding on-disk record.
///
/// # Errors
/// A caller without volume-management privilege can read only its own effective SID.
fn require_sid(authority: QuotaQueryAuthority, sid: Sid) -> DriverResult<()> {
    match authority {
        QuotaQueryAuthority::Own(owner) if owner != sid => Err(DriverError::AccessDenied),
        _ => Ok(()),
    }
}

/// Reads an explicit list in caller order without inspecting or advancing the scan cursor.
///
/// # Errors
/// Rejects any unauthorized target before reading the list; propagates quota and wire failures.
fn query_list(
    prepared: &PreparedQueryQuota,
    sids: &[Sid],
    mapping: &IdentityMap,
    read: &mut EpochReadPass<'_, '_, '_>,
    reply: &mut Reply,
) -> DriverResult<IrpCompletion> {
    for &sid in sids {
        require_sid(prepared.authority, sid)?;
    }
    for &sid in sids {
        let Ok(uid) = mapping.uid(sid) else {
            continue;
        };
        let Some(record) = read.quota_record(QuotaSubject::User(uid))? else {
            continue;
        };
        if let Some(required) = reply.append(sid, record.try_into()?)? {
            return reply.completion(Some(required), wdk_sys::STATUS_NO_QUOTAS_FOR_ACCOUNT);
        }
        if prepared.single {
            break;
        }
    }
    reply.completion(None, wdk_sys::STATUS_NO_QUOTAS_FOR_ACCOUNT)
}

/// Scans sparse numeric identities. A short page retries the first record that did not fit;
/// exhaustion clears the continuation. The caller publishes it only after copying the reply.
///
/// # Errors
/// Propagates validation and storage failures without publishing an intermediate cursor.
fn scan(
    prepared: &PreparedQueryQuota,
    mut next: Option<Ext4Uid>,
    mapping: &IdentityMap,
    read: &mut EpochReadPass<'_, '_, '_>,
    reply: &mut Reply,
) -> DriverResult<(IrpCompletion, Option<Ext4Uid>)> {
    let mut short = None;
    while let Some(minimum) = next {
        let Some((uid, sid, record)) =
            record_at_or_after(prepared.authority, minimum, mapping, read)?
        else {
            next = None;
            break;
        };
        short = reply.append(sid, record.try_into()?)?;
        if short.is_some() {
            next = Some(uid);
            break;
        }
        next = uid.as_u32().checked_add(1).map(Ext4Uid::from_u32);
        if prepared.single {
            break;
        }
    }
    Ok((
        reply.completion(short, wdk_sys::STATUS_NO_MORE_ENTRIES)?,
        next,
    ))
}

/// Selects one visible record without walking another user's quota metadata for an own-SID scan.
///
/// # Errors
/// Propagates ledger and identity projection errors.
fn record_at_or_after(
    authority: QuotaQueryAuthority,
    minimum: Ext4Uid,
    mapping: &IdentityMap,
    read: &mut EpochReadPass<'_, '_, '_>,
) -> DriverResult<Option<(Ext4Uid, Sid, QuotaRecord)>> {
    match authority {
        QuotaQueryAuthority::Volume => {
            let Some((uid, record)) = read.next_user_quota(minimum)? else {
                return Ok(None);
            };
            Ok(Some((uid, mapping.user_sid(uid)?, record)))
        }
        QuotaQueryAuthority::Own(sid) => {
            let Ok(uid) = mapping.uid(sid) else {
                return Ok(None);
            };
            if uid.as_u32() < minimum.as_u32() {
                return Ok(None);
            }
            Ok(read
                .quota_record(QuotaSubject::User(uid))?
                .map(|record| (uid, sid, record)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::LittleEndianInput;

    /// Exercises ABI alignment and continuation when the next SID does not fit.
    /// # Errors
    /// Returns fixture setup, allocation, or wire decoding failures.
    /// # Panics
    /// Panics if a short page consumes the next record or emits a partial native entry.
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the assertions distinguish ABI layout defects from fallible fixture serialization"
    )]
    #[test]
    fn native_quota_records_link_only_complete_aligned_entries() -> DriverResult<()> {
        let sid: Sid = "S-1-5-18".parse()?;
        let next: Sid = "S-1-22-1-1000".parse()?;
        let accounting = NativeAccounting {
            used: 4096,
            threshold: 8192,
            limit: -1,
        };
        let mut reply = Reply {
            bytes: DriverVec::new(),
            last: None,
            capacity: 100,
        };
        assert_eq!(reply.append(sid, accounting)?, None);
        assert_eq!(reply.append(next, accounting)?, Some(56));
        assert_eq!(reply.last, Some(0));
        let first = LittleEndianInput::new(reply.bytes.as_slice());
        assert_eq!(first.read_u32(WireOffset::new(0))?, 0);
        assert_eq!(first.read_u32(WireOffset::new(4))?, 12);
        assert_eq!(first.read_i64(WireOffset::new(16))?, 4096);
        assert_eq!(first.read_i64(WireOffset::new(24))?, 8192);
        assert_eq!(first.read_i64(WireOffset::new(32))?, -1);
        reply.capacity = 112;
        assert_eq!(reply.append(next, accounting)?, None);
        let bytes = reply.bytes.as_slice();
        assert_eq!(
            LittleEndianInput::new(bytes).read_u32(WireOffset::new(0))?,
            56
        );
        assert_eq!(bytes.get(52..56), Some([0_u8; 4].as_slice()));
        let tail = bytes.get(56..).ok_or(DriverError::InvalidBufferSize)?;
        assert_eq!(
            LittleEndianInput::new(tail).read_u32(WireOffset::new(0))?,
            0
        );
        assert_eq!(tail.get(40..), Some(next.bytes()));
        Ok(())
    }

    /// Exercises a multi-window quota reply and both empty and nonempty short pages.
    /// # Errors
    /// Returns fixture SID, allocation, or wire decoding failures.
    /// # Panics
    /// Panics if record limits, padding, terminal offsets or completion information change.
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the assertions distinguish wire layout defects from fallible fixture setup"
    )]
    #[test]
    fn quota_reply_preserves_large_aligned_pages_and_first_unfitted_sid() -> DriverResult<()> {
        const COUNT: usize = 1024;
        const LENGTH: usize = 68;
        const STRIDE: usize = 72;
        let sid = |user| alloc::format!("S-1-5-21-1-2-3-{user}").parse::<Sid>();
        let accounting = NativeAccounting {
            used: 4096,
            threshold: 8192,
            limit: -1,
        };
        let mut reply = Reply {
            bytes: DriverVec::new(),
            last: None,
            capacity: LENGTH - 1,
        };
        let required = reply.append(sid(1000)?, accounting)?;
        assert_eq!(required, Some(LENGTH));
        assert_eq!(reply.last, None);
        assert!(reply.bytes.is_empty());
        assert_eq!(
            reply.completion(required, wdk_sys::STATUS_NO_MORE_ENTRIES)?,
            IrpCompletion::buffer_too_small(LENGTH)?
        );

        reply.capacity = (COUNT - 1) * STRIDE + LENGTH;
        for user in 1000..1000 + COUNT {
            assert_eq!(reply.append(sid(user)?, accounting)?, None);
        }
        let required = reply.append(sid(1000 + COUNT)?, accounting)?;
        assert_eq!(required, Some(LENGTH));
        assert_eq!(reply.last, Some((COUNT - 1) * STRIDE));
        assert_eq!(reply.bytes.len(), reply.capacity);
        assert_eq!(
            reply.completion(required, wdk_sys::STATUS_NO_MORE_ENTRIES)?,
            IrpCompletion::from_usize(reply.capacity)?
        );
        let (full, tail) = reply.bytes.as_slice().as_chunks::<STRIDE>();
        assert_eq!(full.len(), COUNT - 1);
        assert_eq!(tail.len(), LENGTH);
        for (index, wire) in full
            .iter()
            .map(|row| row.as_slice())
            .chain(core::iter::once(tail))
            .enumerate()
        {
            let terminal = index + 1 == COUNT;
            let record = LittleEndianInput::new(wire);
            assert_eq!(
                record.read_u32(WireOffset::new(0))?,
                if terminal { 0 } else { 72 }
            );
            assert_eq!(record.read_u32(WireOffset::new(4))?, 28);
            assert_eq!(record.read_i64(WireOffset::new(16))?, 4096);
            let expected = sid(1000 + index)?;
            assert_eq!(wire.get(SID_OFFSET..LENGTH), Some(expected.bytes()));
            let padding = if terminal {
                &[][..]
            } else {
                &[0; STRIDE - LENGTH][..]
            };
            assert_eq!(wire.get(LENGTH..), Some(padding));
        }
        Ok(())
    }

    /// Own-SID authority is bound to the issuing token and independent of numeric UID aliases.
    /// # Errors
    /// Propagates invalid binary SID fixture construction.
    /// # Panics
    /// Panics if the scope authorizes another SID or denies the retained SID.
    #[expect(
        clippy::panic_in_result_fn,
        reason = "an unexpected authorization result must fail the test rather than be confused with SID fixture setup"
    )]
    #[test]
    fn own_sid_authority_cannot_query_another_sid() -> DriverResult<()> {
        let owner: Sid = "S-1-5-18".parse()?;
        let other: Sid = "S-1-5-19".parse()?;
        assert_eq!(
            require_sid(QuotaQueryAuthority::Own(owner), other),
            Err(DriverError::AccessDenied)
        );
        assert_eq!(require_sid(QuotaQueryAuthority::Own(owner), owner), Ok(()));
        assert_eq!(require_sid(QuotaQueryAuthority::Volume, other), Ok(()));
        Ok(())
    }
}
