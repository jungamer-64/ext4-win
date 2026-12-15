//! Handle authorization and cache exclusion for sparse file controls.

use super::{
    DriverError, DriverResult, FreezePreparation, FrozenOperation, PreparedMutationRequest,
};
use crate::irp::{
    ByteRangeLockKey, FsControlCode, IrpCompletion, PendingIrpLease, RegularFileWriteAccess,
};
use crate::state::{FrozenStream, MountedVolumeAccess, OpenedObject, OpenedRegularFile};
use crate::wire::{LittleEndianInput, WireOffset};
use ext4_core::{FileOffset, NodeId, ZeroRangeAllocation};

/// Decode signed byte coordinates before admitting native cache work.
/// # Errors
/// Rejects negative or reversed bounds and flags requiring privileged cache retention.
fn zero_interval(bytes: &[u8]) -> DriverResult<FrozenOperation> {
    if bytes.len() < 16 || (17..20).contains(&bytes.len()) {
        return Err(DriverError::InvalidParameter);
    }
    let input = LittleEndianInput::new(bytes);
    let start = input.read_i64(WireOffset::new(0))?;
    let end = input.read_i64(WireOffset::new(8))?;
    if start < 0 || end < start || (bytes.len() >= 20 && input.read_u32(WireOffset::new(16))? != 0)
    {
        return Err(DriverError::InvalidParameter);
    }
    Ok(FrozenOperation::Zero {
        start: FileOffset::from_bytes(start.unsigned_abs()),
        end: FileOffset::from_bytes(end.unsigned_abs()),
    })
}

/// Retains the target stream for passive writeback and mapped-section exclusion.
/// # Errors
/// Rejects an invalid request or file handle, a paging file, or insufficient access. Zeroing
/// requires positional writes; changing sparse policy also accepts write-attributes access.
/// Propagates input decoding and stream-freeze preparation failures.
pub(super) fn prepare(
    mut request: PendingIrpLease<'_>,
    access: &MountedVolumeAccess<'_>,
) -> DriverResult<PreparedMutationRequest> {
    request.with_active(|active| {
        let current = active.current_stack()?;
        let object = current.file_object()?;
        let stack = current.file_system_control()?;
        let opened = OpenedRegularFile::decode(object)?;
        access.authorize_handle(opened.file_object())?;
        if opened.file_control_block().is_paging_file() {
            return Err(DriverError::AccessDenied);
        }
        let writable = opened.write_access() == RegularFileWriteAccess::Positional;
        let length = stack.input_buffer_length();
        let operation = match stack.fs_control_code() {
            FsControlCode::SetSparse => {
                if !writable
                    && OpenedObject::decode(object)?.file_attributes_write_access()
                        != crate::irp::FileAttributesWriteAccess::Granted
                {
                    return Err(DriverError::AccessDenied);
                }
                FrozenOperation::Sparse(
                    length.is_empty()
                        || active
                            .buffered_input(length)?
                            .first()
                            .copied()
                            .ok_or(DriverError::InvalidParameter)?
                            != 0,
                )
            }
            FsControlCode::SetZeroData => {
                if !writable {
                    return Err(DriverError::AccessDenied);
                }
                zero_interval(active.buffered_input(length)?)?
            }
            _ => return Err(DriverError::InvalidDeviceRequest),
        };
        let stream = access.prepare_stream_freeze(
            core::ptr::NonNull::from(opened.file_control_block()),
            opened.id(),
        )?;
        Ok(PreparedMutationRequest::Frozen {
            operation,
            preparation: FreezePreparation::Required(stream),
        })
    })
}

/// Recheck byte locks after suspension. Clearing sparse reserves the holes before removing
/// the marker, so admission failure leaves the original policy visible.
/// # Errors
/// Returns stale handle, lock, allocation or staged data failures before publication.
pub(super) fn apply(
    mut request: PendingIrpLease<'_>,
    mutation: &mut crate::request::DriverMutationPass<'_, '_, '_>,
    operation: &FrozenOperation,
    prepared: &FrozenStream,
) -> DriverResult<IrpCompletion> {
    let id = request.with_active(|active| {
        let opened = OpenedRegularFile::decode(active.current_stack()?.file_object()?)?;
        if !prepared.authorizes(opened.id()) {
            return Err(DriverError::FileClosed);
        }
        if let FrozenOperation::Zero { start, end } = operation {
            let bytes = end
                .bytes()
                .checked_sub(start.bytes())
                .ok_or(DriverError::InvalidParameter)?;
            let count = usize::try_from(bytes).map_err(|_| DriverError::InvalidParameter)?;
            if count != 0
                && !opened.file_control_block().permits_byte_range_write(
                    active.requestor_process()?,
                    opened.file_object(),
                    *start,
                    count,
                    ByteRangeLockKey::UNKEYED,
                )?
            {
                return Err(DriverError::FileLockConflict);
            }
        }
        Ok(opened.id())
    })?;
    let metadata = crate::metadata::load_node_metadata(mutation, NodeId::File(id))?;
    let sparse = metadata.windows_file_attributes() & wdk_sys::FILE_ATTRIBUTE_SPARSE_FILE != 0;
    let file = mutation.file(id)?;
    match *operation {
        FrozenOperation::Sparse(enabled) => {
            if !enabled && sparse {
                mutation.reserve_file_allocation(
                    file,
                    ext4_core::FileAllocationSize::from_bytes(metadata.size().bytes()),
                )?;
            }
            crate::metadata::set_sparse(mutation, id, enabled)?;
        }
        FrozenOperation::Zero { start, end } => {
            let policy = if sparse {
                ZeroRangeAllocation::Release
            } else {
                ZeroRangeAllocation::Retain
            };
            mutation.zero_file_range(file, start, end, policy)?;
        }
        FrozenOperation::EnableVerity => return Err(DriverError::InternalInvariantViolation),
    }
    Ok(IrpCompletion::EMPTY)
}

/// # Panics
/// Fails if an invalid signed interval or unsupported extended flag is admitted.
#[test]
fn zero_data_rejects_negative_reversed_and_partial_coordinates() {
    assert!(zero_interval(&[0; 15]).is_err());
    assert!(zero_interval(&[0; 16]).is_ok());
    assert!(zero_interval(&[0xff; 16]).is_err());
    let mut bytes = [0; 24];
    bytes[0] = 4;
    assert!(zero_interval(&bytes).is_err());
    bytes[8] = 5;
    assert!(zero_interval(&bytes).is_ok());
    bytes[16] = 1;
    assert!(zero_interval(&bytes).is_err());
}
