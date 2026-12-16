//! Test image mounted through the ordinary device and probe protocols.

use crate::kernel::status::DriverError;
use alloc::boxed::Box;

/// Completes only filesystem reads; read-only noload mount must not issue media effects.
/// # Errors
/// Returns unexpected storage operations, target mismatches or malformed read ranges.
pub(crate) fn complete_geometry_read(
    mut request: ext4_core::StorageRequest,
    filesystem: &[u8],
) -> Result<ext4_core::StorageCompletion, DriverError> {
    if request.target() != ext4_core::StorageTarget::Filesystem {
        return Err(DriverError::InternalInvariantViolation);
    }
    let ext4_core::StorageRequest::Read { offset, buffer, .. } = &mut request else {
        return Err(DriverError::InternalInvariantViolation);
    };
    let start = usize::try_from(offset.get()).map_err(|_| DriverError::InvalidParameter)?;
    let end = start
        .checked_add(buffer.len())
        .ok_or(DriverError::InvalidParameter)?;
    crate::memory::copy_exact(
        buffer,
        filesystem
            .get(start..end)
            .ok_or(DriverError::InvalidParameter)?,
    )?;
    let length = request.byte_count();
    Ok(ext4_core::StorageCompletion::success(
        ext4_core::CompletedStorageTransfer::from_request(request),
        length,
    ))
}

/// Mounts the independent filesystem fixture using the ordinary read-only path.
/// # Errors
/// Returns read-only mount or storage validation failure.
pub(crate) fn mount_fixture(
    filesystem: &[u8],
) -> Result<Box<ext4_core::CompletedMount>, DriverError> {
    use ext4_core::*;
    let length = DeviceLength::from_bytes(
        u64::try_from(filesystem.len()).map_err(|_| DriverError::InvalidParameter)?,
    );
    let mut probe = Box::try_new(MountProbeOperation::new(length))
        .map_err(|_| DriverError::InsufficientResources)?
        .advance(StorageEvent::Admitted);
    let prepared = loop {
        probe = match probe {
            MountProbeTransition::SubmitLower { request, suspended } => suspended.advance(
                StorageEvent::StorageCompleted(complete_geometry_read(request, filesystem)?),
            ),
            MountProbeTransition::Complete(result) => break result?,
        };
    };
    let now = MmpTime::new(0, 0);
    let mut step = Box::try_new(prepared.start(
        FscryptKeySet::empty(),
        MountAccess::ReadOnly {
            recovery: ReadOnlyRecovery::NoLoad,
        },
        DeviceWriteAccess::ReadOnly,
        MmpOwner::new([0x35; 16])?,
        now,
    )?)
    .map_err(|_| DriverError::InsufficientResources)?
    .advance(ext4_core::MountEvent::Admitted, now);
    loop {
        step = match step {
            MountTransition::SubmitLower { request, suspended } => suspended.advance(
                ext4_core::MountEvent::StorageCompleted(complete_geometry_read(
                    request, filesystem,
                )?),
                now,
            ),
            MountTransition::Complete(result) => return result.map_err(DriverError::from),
            _ => return Err(DriverError::InternalInvariantViolation),
        };
    }
}
