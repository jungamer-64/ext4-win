//! Completion-driven lower-storage geometry, commands, retry policy, and mount-length probes.

use core::mem::size_of;
use core::ptr::NonNull;

use ext4_core::{
    ByteOffset, CompletedStorageTransfer, DeviceLength, Error, StorageCompletion, StorageRequest,
    StorageTarget,
};
use wdk_sys::NTSTATUS;

use crate::irp::lower::{
    AlignedTransferBuffer, CompletedLowerIrp, LowerBuffer, LowerOperation, LowerPayload,
    LowerTransferMethod,
};
#[cfg(not(test))]
use crate::irp::lower::{
    CompletionRundownLease, LowerBuildError, LowerCompletionRoute, LowerIrpTransfer,
    PreparedLowerIrp, StorageIrps,
};
use crate::kernel::status::{DriverError, DriverResult, STATUS_RETRY};
use crate::memory;
use crate::state::{KernelDevice, TransferSectorSize};

#[cfg(not(test))]
use crate::kernel::ffi::ZwClose as close_journal_handle;
#[cfg(test)]
#[expect(
    unsafe_code,
    reason = "host tests use native Object Manager handles through the user-mode close entry point"
)]
#[link(name = "ntdll")]
unsafe extern "system" {
    /// Host counterpart of ZwClose for real native handle and sharing tests.
    #[link_name = "NtClose"]
    fn close_journal_handle(handle: wdk_sys::HANDLE) -> NTSTATUS;
}

mod control;
#[cfg(not(test))]
pub(crate) use control::ControlTransfer;
pub(crate) use control::{DeviceControlCommand, DeviceControlCompletion, DeviceControlKind};

/// Retryable lower status `STATUS_DEVICE_BUSY`.
const STATUS_DEVICE_BUSY: NTSTATUS = i32::from_ne_bytes(0x8000_0011_u32.to_ne_bytes());
/// Retryable lower status `STATUS_DEVICE_NOT_READY`.
const STATUS_DEVICE_NOT_READY: NTSTATUS = i32::from_ne_bytes(0xC000_00A3_u32.to_ne_bytes());
/// Read-retryable but write-ambiguous status `STATUS_IO_TIMEOUT`.
const STATUS_IO_TIMEOUT: NTSTATUS = i32::from_ne_bytes(0xC000_00B5_u32.to_ne_bytes());
/// Lower medium returned a CRC failure.
const STATUS_CRC_ERROR: NTSTATUS = i32::from_ne_bytes(0xC000_003F_u32.to_ne_bytes());
/// Lower medium reported data it cannot reliably recover.
const STATUS_DEVICE_DATA_ERROR: NTSTATUS = i32::from_ne_bytes(0xC000_009C_u32.to_ne_bytes());
/// Lower device stack reported a terminal I/O device failure.
const STATUS_IO_DEVICE_ERROR: NTSTATUS = i32::from_ne_bytes(0xC000_0185_u32.to_ne_bytes());
/// Requested medium sector no longer exists.
const STATUS_NONEXISTENT_SECTOR: NTSTATUS = i32::from_ne_bytes(0xC000_0015_u32.to_ne_bytes());

/// A referenced real-device capability consumed by one passive sector query.
/// Reference acquisition precedes queueing, and every build failure or completed worker releases
/// it. The capability permits observation only; it does not grant storage mutation authority.
#[derive(Debug)]
pub(crate) struct SectorSizeQuery {
    /// Independently retained I/O Manager device, including across mounted-state transitions.
    device: KernelDevice,
}

impl SectorSizeQuery {
    /// References a real device while its mounted VPB association is still retained.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the mounted VPB lease establishes liveness before Object Manager reference acquisition"
        )
    )]
    pub(crate) fn reference(device: KernelDevice) -> Self {
        #[cfg(not(test))]
        unsafe {
            // SAFETY: The mounted-device boundary holds the VPB lock and retains this real device.
            let _references = crate::kernel::ffi::ObfReferenceObject(device.as_ptr().cast());
        }
        Self { device }
    }

    /// Executes the read-only native query outside the actor at PASSIVE_LEVEL.
    /// # Errors
    ///
    /// Preserves the native failure status. Invalid sizes or a changed logical transfer unit
    /// fail with STATUS_BAD_DEVICE_TYPE, without publishing any output or claiming a media verify.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the owned device reference and initialized record span the synchronous FsRtl call"
        )
    )]
    pub(crate) fn execute(
        self,
        logical: TransferSectorSize,
    ) -> DriverResult<SectorSizeInformation> {
        #[cfg(not(test))]
        {
            let mut record = wdk_sys::FILE_FS_SECTOR_SIZE_INFORMATION::default();
            let status = unsafe {
                // SAFETY: The worker runs at PASSIVE_LEVEL, the capability retains the real
                // device, and FsRtl writes only to this exclusively owned initialized record.
                crate::kernel::ffi::FsRtlGetSectorSizeInformation(
                    self.device.as_ptr(),
                    &raw mut record,
                )
            };
            if status < wdk_sys::STATUS_SUCCESS {
                return Err(DriverError::SectorQueryFailure(status));
            }
            SectorSizeInformation::from_record(record, logical)
        }
        #[cfg(test)]
        {
            let _retained = (self.device, logical);
            // User-mode fixtures cannot execute a kernel storage query.
            Err(DriverError::SectorQueryFailure(
                wdk_sys::STATUS_INVALID_DEVICE_REQUEST,
            ))
        }
    }
}

impl Drop for SectorSizeQuery {
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "this owner balances its single Object Manager acquisition after native work or unsubmitted failure"
        )
    )]
    fn drop(&mut self) {
        #[cfg(not(test))]
        unsafe {
            // SAFETY: This unique capability acquired one reference and releases it exactly once.
            let _references = crate::kernel::ffi::ObfDereferenceObject(self.device.as_ptr().cast());
        }
    }
}

/// Validated storage information with the filesystem's actual transfer unit established.
#[derive(Debug)]
pub(crate) struct SectorSizeInformation {
    /// Native layout has no independent serialization or storage authority.
    record: wdk_sys::FILE_FS_SECTOR_SIZE_INFORMATION,
}

impl SectorSizeInformation {
    /// Establishes agreement between the native result and mount-owned transfer geometry.
    /// # Errors
    ///
    /// Rejects invalid physical sizes or a logical sector different from the mounted unit.
    pub(crate) fn from_record(
        mut record: wdk_sys::FILE_FS_SECTOR_SIZE_INFORMATION,
        logical: TransferSectorSize,
    ) -> DriverResult<Self> {
        if record.LogicalBytesPerSector != logical.as_u32()
            || !record.PhysicalBytesPerSectorForAtomicity.is_power_of_two()
            || record.PhysicalBytesPerSectorForAtomicity < logical.as_u32()
            || !record
                .PhysicalBytesPerSectorForPerformance
                .is_power_of_two()
            || record.PhysicalBytesPerSectorForPerformance < logical.as_u32()
        {
            return Err(DriverError::SectorQueryFailure(i32::from_ne_bytes(
                0xC000_00CB_u32.to_ne_bytes(),
            )));
        }
        // Lower transfers cover logical sectors, including read-modify-write for a partial core
        // range. The filesystem does not require alignment to the device's larger physical unit.
        record.FileSystemEffectivePhysicalBytesPerSectorForAtomicity = logical.as_u32();
        Ok(Self { record })
    }

    /// Returns the established native record for bounded Windows output encoding.
    pub(crate) const fn record(&self) -> &wdk_sys::FILE_FS_SECTOR_SIZE_INFORMATION {
        &self.record
    }
}

/// Physical lower-device transfer constraints fixed at mount.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LowerStorageDevice {
    /// Kernel lower device identity.
    device: KernelDevice,
    /// Validated device byte length.
    length: DeviceLength,
    /// Logical-sector lower transfer unit.
    sector_size: TransferSectorSize,
    /// Required virtual-address alignment.
    buffer_alignment: usize,
    /// Buffer representation consumed by the stack.
    transfer_method: LowerTransferMethod,
}

impl LowerStorageDevice {
    /// Captures immutable lower transfer geometry after the length query completes.
    /// # Errors
    ///
    /// Returns an error when device flags, sector size, alignment, or length are invalid.
    #[expect(
        unsafe_code,
        reason = "the transfer constraint is read from the I/O Manager-owned lower DEVICE_OBJECT through its raw pointer"
    )]
    pub fn from_device(device: KernelDevice, length: DeviceLength) -> DriverResult<Self> {
        let alignment_requirement = unsafe {
            // SAFETY: The mounted lower device retains this stable transfer constraint; the
            // scalar read leaves independently mutable native queue and lifecycle fields alone.
            (*device.as_ptr()).AlignmentRequirement
        };
        let flags = device.flags();
        let sector_size = device.transfer_sector_size()?;
        let alignment_mask =
            usize::try_from(alignment_requirement).map_err(|_| DriverError::InvalidParameter)?;
        let buffer_alignment = alignment_mask
            .checked_add(1)
            .ok_or(DriverError::InvalidParameter)?;
        if length.is_empty() || !buffer_alignment.is_power_of_two() {
            return Err(DriverError::InvalidParameter);
        }
        Ok(Self {
            device,
            length,
            sector_size,
            buffer_alignment,
            transfer_method: LowerTransferMethod::from_device_flags(flags)?,
        })
    }

    /// Covers one arbitrary core byte range with whole logical sectors.
    /// # Errors
    ///
    /// Returns an error when the requested or covering range overflows, exceeds the device, or
    /// cannot be represented in the host length domain.
    fn cover(self, offset: ByteOffset, byte_count: usize) -> DriverResult<CoveredTransfer> {
        let byte_count = u64::try_from(byte_count).map_err(|_| DriverError::InvalidBufferSize)?;
        let requested_end = offset
            .get()
            .checked_add(byte_count)
            .ok_or(DriverError::InvalidParameter)?;
        if requested_end > self.length.bytes() {
            return Err(DriverError::InvalidParameter);
        }
        let sector_size = u64::from(self.sector_size.as_u32());
        let sector_mask = sector_size
            .checked_sub(1)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let lower_start = offset.get() & !sector_mask;
        let lower_end = requested_end
            .checked_add(sector_mask)
            .ok_or(DriverError::InvalidParameter)?
            & !sector_mask;
        if lower_end > self.length.bytes() {
            return Err(DriverError::InvalidParameter);
        }
        let transfer_len = usize::try_from(
            lower_end
                .checked_sub(lower_start)
                .ok_or(DriverError::InternalInvariantViolation)?,
        )
        .map_err(|_| DriverError::InvalidBufferSize)?;
        let requested_start = usize::try_from(
            offset
                .get()
                .checked_sub(lower_start)
                .ok_or(DriverError::InternalInvariantViolation)?,
        )
        .map_err(|_| DriverError::InvalidParameter)?;
        let requested_end = usize::try_from(
            requested_end
                .checked_sub(lower_start)
                .ok_or(DriverError::InternalInvariantViolation)?,
        )
        .map_err(|_| DriverError::InvalidParameter)?;
        Ok(CoveredTransfer {
            lower_offset: ByteOffset::new(lower_start),
            transfer_len,
            requested_start,
            requested_end,
        })
    }
}

/// Copyable request route into mount-owned lower devices.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MountedStorageRoute {
    /// Driver-owned device whose image pins completion routine code.
    completion_owner: KernelDevice,
    /// Filesystem lower device.
    filesystem: LowerStorageDevice,
    /// External journal lower device when the superblock selects one.
    external_journal: Option<LowerStorageDevice>,
}

impl MountedStorageRoute {
    /// Physical alignment for an inward-only filesystem discard projection.
    /// # Errors
    /// Rejects unsupported lower block granularity before reservation or device effects.
    pub(crate) fn trim_alignment(self) -> DriverResult<ext4_core::TrimAlignment> {
        Ok(ext4_core::TrimAlignment::new(
            self.filesystem.sector_size.as_u32(),
        )?)
    }

    /// Builds the immutable lower device set.
    #[must_use]
    pub const fn new(
        completion_owner: KernelDevice,
        filesystem: LowerStorageDevice,
        external_journal: Option<LowerStorageDevice>,
    ) -> Self {
        Self {
            completion_owner,
            filesystem,
            external_journal,
        }
    }

    /// Selects an external journal for a transient discovery or exclusive-validation route.
    #[must_use]
    pub const fn with_external(self, external_journal: LowerStorageDevice) -> Self {
        Self {
            completion_owner: self.completion_owner,
            filesystem: self.filesystem,
            external_journal: Some(external_journal),
        }
    }

    /// Selects one concrete lower device from an owned core request target.
    /// # Errors
    ///
    /// Returns an error when an external-journal request has no mounted journal device.
    fn select(self, target: StorageTarget) -> DriverResult<LowerStorageDevice> {
        match target {
            StorageTarget::Filesystem => Ok(self.filesystem),
            StorageTarget::ExternalJournal => {
                self.external_journal.ok_or(DriverError::InvalidParameter)
            }
        }
    }

    /// Ownership-record updates run independently of journal writes. A record's filesystem block
    /// must cover whole lower logical sectors so read-modify-write cannot overwrite a neighbor.
    /// # Errors
    /// Returns unsupported storage before a claim when ownership blocks split a lower sector.
    pub(crate) fn require_ownership_blocks(
        self,
        block_size: ext4_core::BlockSize,
    ) -> DriverResult<()> {
        if !block_size
            .bytes()
            .is_multiple_of(self.filesystem.sector_size.as_u32())
        {
            return Err(DriverError::NotSupported);
        }
        Ok(())
    }

    /// Returns the mounted partition target for volume DeviceControl delegation.
    pub(crate) const fn filesystem_control_device(self) -> KernelDevice {
        self.filesystem.device
    }

    /// Returns the complete lower partition length for direct-volume bounds validation.
    pub(crate) const fn filesystem_device_length(self) -> DeviceLength {
        self.filesystem.length
    }

    /// Returns the logical sector unit required for file and direct-volume transfers.
    pub(crate) const fn filesystem_sector_size(self) -> TransferSectorSize {
        self.filesystem.sector_size
    }
}

/// Referenced journal device lifetime, independent of its session's exclusive handle.
/// Closing the handle permits a successor mount while this reference keeps copied lower
/// routes valid until all operations and old FILE_OBJECTs have retired.
#[derive(Debug)]
pub struct ExternalJournalStorage {
    /// Present until final filesystem/MMP durability transfers the handle to its close worker.
    exclusion: Option<ExternalJournalExclusion>,
    /// Object Manager reference retaining the related device independently of handle cleanup.
    file_object: NonNull<wdk_sys::FILE_OBJECT>,
}

impl ExternalJournalStorage {
    /// Takes the exclusive handle and its independently acquired FILE_OBJECT reference.
    /// # Safety
    /// Both inputs must be live, uniquely owned acquisitions for the same journal device.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "mount transfers both successful native acquisitions into separate lifetime owners"
    )]
    pub(crate) unsafe fn from_exclusive(
        handle: wdk_sys::HANDLE,
        file_object: NonNull<wdk_sys::FILE_OBJECT>,
    ) -> Self {
        Self {
            exclusion: Some(ExternalJournalExclusion {
                handle: Some(handle),
            }),
            file_object,
        }
    }
}

impl Drop for ExternalJournalStorage {
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the unique reference remains until all copied lower routes have retired"
        )
    )]
    fn drop(&mut self) {
        drop(self.exclusion.take());
        #[cfg(not(test))]
        unsafe {
            // SAFETY: This owner balances exactly one reference acquired at exclusive open.
            crate::kernel::ffi::ObfDereferenceObject(self.file_object.as_ptr().cast());
        }
        #[cfg(test)]
        let _reference = self.file_object;
    }
}

/// Unique share-zero handle authority; it grants no access to the retained journal device.
#[derive(Debug)]
pub(crate) struct ExternalJournalExclusion {
    /// A successful explicit close consumes the handle before fallback destruction.
    handle: Option<wdk_sys::HANDLE>,
}

impl ExternalJournalExclusion {
    /// Releases sharing outside actor ownership. Rejected closes retain the same handle;
    /// the caller must retain it and must not publish remount permission after failure.
    /// # Errors
    /// Returns the exact close failure with reusable handle ownership.
    #[expect(
        unsafe_code,
        reason = "the sole native handle owner closes synchronously at PASSIVE_LEVEL or in its native host oracle"
    )]
    pub(crate) fn close(mut self) -> Result<(), (DriverError, Self)> {
        let status = unsafe {
            // SAFETY: Only exclusive open constructs this owner; no other path closes its handle.
            close_journal_handle(self.handle.unwrap_or_else(|| {
                crate::kernel::fatal::KernelWideInconsistency::mounted_volume_state_corruption()
                    .bugcheck()
            }))
        };
        if status < wdk_sys::STATUS_SUCCESS {
            return Err((DriverError::ExternalJournalCloseFailed(status), self));
        }
        self.handle = None;
        Ok(())
    }
}

impl Drop for ExternalJournalExclusion {
    #[expect(
        unsafe_code,
        reason = "unpublished mounts and terminal failed-close teardown retain sole fallback handle ownership"
    )]
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            unsafe {
                // SAFETY: No caller can observe remount success on this rollback/teardown path.
                // A rejected native close has no accepted effect; final destruction owns cleanup.
                let _status = close_journal_handle(handle);
            }
        }
    }
}

#[expect(
    unsafe_code,
    reason = "native references and kernel handles may transfer between passive workers; their owners release them once"
)]
// SAFETY: The mount and worker retain separate native acquisitions; neither is thread-affine.
unsafe impl Send for ExternalJournalStorage {}
#[expect(
    unsafe_code,
    reason = "this unique kernel handle moves from the actor to one passive close worker"
)]
// SAFETY: No borrowed device or thread-owned resource accompanies the kernel handle.
unsafe impl Send for ExternalJournalExclusion {}

/// Non-copy mounted storage lifetime owner.
#[derive(Debug)]
pub struct MountedStorage {
    /// Copyable request route borrowed by individual operations.
    route: MountedStorageRoute,
    /// Journal-device lifetime and any unreleased session exclusion.
    external_journal: Option<ExternalJournalStorage>,
}

impl MountedStorage {
    /// Creates primary-filesystem storage before journal placement is known.
    #[must_use]
    pub const fn primary(completion_owner: KernelDevice, filesystem: LowerStorageDevice) -> Self {
        Self {
            route: MountedStorageRoute::new(completion_owner, filesystem, None),
            external_journal: None,
        }
    }

    /// Installs journal-device lifetime and its initial session exclusion.
    #[must_use]
    pub fn with_external(
        self,
        external: LowerStorageDevice,
        storage: ExternalJournalStorage,
    ) -> Self {
        Self {
            route: MountedStorageRoute::new(
                self.route.completion_owner,
                self.route.filesystem,
                Some(external),
            ),
            external_journal: Some(storage),
        }
    }

    /// Transfers only sharing exclusion after filesystem/MMP completion; device references stay live.
    pub(crate) fn take_external_journal_exclusion(&mut self) -> Option<ExternalJournalExclusion> {
        self.external_journal
            .as_mut()
            .and_then(|journal| journal.exclusion.take())
    }

    /// Restores the unique handle after a rejected or unsubmitted close, without restoring ext4 I/O.
    pub(crate) fn retain_external_journal_exclusion(
        &mut self,
        exclusion: ExternalJournalExclusion,
    ) {
        let journal = self.external_journal.as_mut().unwrap_or_else(|| {
            crate::kernel::fatal::KernelWideInconsistency::mounted_volume_state_corruption()
                .bugcheck()
        });
        if journal.exclusion.is_some() {
            crate::kernel::fatal::KernelWideInconsistency::mounted_volume_state_corruption()
                .bugcheck();
        }
        journal.exclusion = Some(exclusion);
    }

    /// Returns a copyable route without transferring lifetime ownership.
    #[must_use]
    pub const fn route(&self) -> MountedStorageRoute {
        self.route
    }
}

/// Sector-aligned lower range covering one exact core request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CoveredTransfer {
    /// Sector-aligned lower byte offset.
    lower_offset: ByteOffset,
    /// Whole-sector byte count.
    transfer_len: usize,
    /// Requested subrange start in the lower buffer.
    requested_start: usize,
    /// Requested subrange end in the lower buffer.
    requested_end: usize,
}

impl CoveredTransfer {
    /// Whether the core range exactly equals the whole-sector lower range.
    const fn is_complete_sector_range(self) -> bool {
        self.requested_start == 0 && self.requested_end == self.transfer_len
    }

    /// Checked requested subrange.
    fn requested_range(self) -> core::ops::Range<usize> {
        self.requested_start..self.requested_end
    }
}

/// A fresh mount may issue recovery I/O while ordinary volume access is blocked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VolumeIo {
    /// Live volume, subject to lower media verification.
    Mounted,
    /// Recognition and recovery on the control device.
    MountRecovery,
}

/// Verification can only construct a physical read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StorageOrigin {
    /// Filesystem operation authorized for this session.
    Volume(VolumeIo),
    /// One-shot physical observation outside ordinary retry policy.
    VerifyMedia,
}

/// Session health needed to resume the logical request after media verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StorageRequirement {
    /// No write can follow this read within the same command.
    MediaRead,
    /// Includes the sector read preceding a partial write.
    Durability,
}

/// Logical bytes and their checked subrange within the aligned lower transfer.
#[derive(Debug)]
struct SectorData {
    /// Device selected by the core.
    target: StorageTarget,
    /// Logical starting byte, independent of the aligned IRP offset.
    offset: ByteOffset,
    /// Original allocation returned to the core on every outcome.
    buffer: alloc::vec::Vec<u8>,
    /// Sector span computed while the logical range is immutable.
    coverage: CoveredTransfer,
    /// Absent only for an exact sector range whose original allocation meets the device mask.
    scratch: Option<AlignedTransferBuffer>,
}

impl SectorData {
    /// The allocation belongs to the pending core request and stays nonpaged until
    /// native release. Address alignment is independent of logical sector coverage.
    /// # Errors
    /// Returns the unmodified source on an invalid device span or failed scratch allocation.
    fn prepare(
        device: LowerStorageDevice,
        target: StorageTarget,
        offset: ByteOffset,
        buffer: alloc::vec::Vec<u8>,
    ) -> Result<Self, (DriverError, alloc::vec::Vec<u8>)> {
        let coverage = match device.cover(offset, buffer.len()) {
            Ok(span) => span,
            Err(error) => return Err((error, buffer)),
        };
        let scratch = if coverage.is_complete_sector_range()
            && buffer
                .as_ptr()
                .addr()
                .is_multiple_of(device.buffer_alignment)
        {
            None
        } else {
            match AlignedTransferBuffer::try_zeroed(coverage.transfer_len, device.buffer_alignment)
            {
                Ok(storage) => Some(storage),
                Err(error) => return Err((error, buffer)),
            }
        };
        Ok(Self {
            target,
            offset,
            buffer,
            coverage,
            scratch,
        })
    }

    /// # Errors
    /// A mismatched issued span cannot be patched for write submission.
    fn stage_write(&mut self) -> DriverResult<()> {
        if let Some(image) = &mut self.scratch {
            let destination = image
                .as_mut_slice()
                .get_mut(self.coverage.requested_range())
                .ok_or(DriverError::InternalInvariantViolation)?;
            memory::copy_exact(destination, &self.buffer)?;
        }
        Ok(())
    }
}

/// A successful pre-read replaces only the requested subrange before submission.
#[derive(Clone, Copy, Debug)]
enum WritePhase {
    /// Surrounding sector bytes have not been observed yet.
    ReadSectors,
    /// The entire aligned image is ready for the device.
    SubmitImage,
}

/// The lower opcode, effect policy and expected completion length follow this phase.
#[derive(Debug)]
enum TransferPhase {
    /// The read origin also selects whether a failed observation may be retried.
    Read {
        /// Physical verification or filesystem read.
        origin: StorageOrigin,
        /// A covering read cannot identify which payload or gap caused a medium error.
        scope: ext4_core::StorageReadScope,
        /// Destination for the requested subrange.
        data: SectorData,
    },
    /// Both phases retain the original write image and its session authority.
    Write {
        /// Only recovery may override the lower verification flag.
        authority: VolumeIo,
        /// Source bytes for the logical write.
        data: SectorData,
        /// Physical operation still required.
        phase: WritePhase,
    },
    /// A durability barrier has no aligned sector range.
    Flush {
        /// Determines whether a mounted association exists to revalidate.
        authority: VolumeIo,
        /// Device whose preceding effects are being committed.
        target: StorageTarget,
    },
}

impl TransferPhase {
    /// Full-sector writes can be issued immediately even when virtual address
    /// alignment requires a separate image. Partial writes must read the edges first.
    /// # Errors
    /// An invalid origin, span or unavailable backing returns the unsubmitted request.
    fn prepare(
        device: LowerStorageDevice,
        request: StorageRequest,
        origin: StorageOrigin,
    ) -> Result<Self, (DriverError, StorageRequest)> {
        match (origin, request) {
            (
                origin,
                StorageRequest::Read {
                    scope,
                    target,
                    offset,
                    buffer,
                },
            ) => {
                let data = SectorData::prepare(device, target, offset, buffer).map_err(
                    |(error, buffer)| {
                        (
                            error,
                            StorageRequest::Read {
                                scope,
                                target,
                                offset,
                                buffer,
                            },
                        )
                    },
                )?;
                Ok(Self::Read {
                    origin,
                    scope,
                    data,
                })
            }
            (
                StorageOrigin::Volume(authority),
                StorageRequest::Write {
                    target,
                    offset,
                    buffer,
                },
            ) => {
                let reject = |(error, buffer)| {
                    (
                        error,
                        StorageRequest::Write {
                            target,
                            offset,
                            buffer,
                        },
                    )
                };
                let mut data =
                    SectorData::prepare(device, target, offset, buffer).map_err(reject)?;
                let phase = if data.coverage.is_complete_sector_range() {
                    if let Err(error) = data.stage_write() {
                        return Err(reject((error, data.buffer)));
                    }
                    WritePhase::SubmitImage
                } else {
                    WritePhase::ReadSectors
                };
                Ok(Self::Write {
                    authority,
                    data,
                    phase,
                })
            }
            (StorageOrigin::Volume(authority), StorageRequest::Flush { target }) => {
                Ok(Self::Flush { authority, target })
            }
            (StorageOrigin::VerifyMedia, request) => {
                Err((DriverError::InvalidDeviceRequest, request))
            }
        }
    }

    /// Maps the retained authority to the native stack flags on every submission.
    const fn operation(&self) -> LowerOperation {
        match self {
            Self::Read {
                origin: StorageOrigin::Volume(VolumeIo::Mounted),
                ..
            }
            | Self::Write {
                authority: VolumeIo::Mounted,
                phase: WritePhase::ReadSectors,
                ..
            } => LowerOperation::Read,
            Self::Read { .. }
            | Self::Write {
                phase: WritePhase::ReadSectors,
                ..
            } => LowerOperation::VerifyRead,
            Self::Write {
                authority: VolumeIo::Mounted,
                ..
            } => LowerOperation::Write,
            Self::Write {
                authority: VolumeIo::MountRecovery,
                ..
            } => LowerOperation::MountWrite,
            Self::Flush { .. } => LowerOperation::Flush,
        }
    }

    /// Only mounted filesystem I/O can enter the mounted association's verification gate.
    fn can_verify(&self) -> bool {
        match self {
            Self::Read {
                origin: StorageOrigin::Volume(VolumeIo::Mounted),
                data,
                ..
            }
            | Self::Write {
                authority: VolumeIo::Mounted,
                data,
                ..
            } => data.target == StorageTarget::Filesystem,
            Self::Flush {
                authority: VolumeIo::Mounted,
                target: StorageTarget::Filesystem,
            } => true,
            _ => false,
        }
    }

    /// Byte offset and exact success count for the physical IRP.
    const fn lower_range(&self) -> (ByteOffset, usize) {
        match self {
            Self::Read { data, .. } | Self::Write { data, .. } => {
                (data.coverage.lower_offset, data.coverage.transfer_len)
            }
            Self::Flush { .. } => (ByteOffset::new(0), 0),
        }
    }

    /// Returns the original logical allocation even when the physical pre-read failed.
    fn into_request(self) -> StorageRequest {
        match self {
            Self::Read { scope, data, .. } => StorageRequest::Read {
                scope,
                target: data.target,
                offset: data.offset,
                buffer: data.buffer,
            },
            Self::Write { data, .. } => StorageRequest::Write {
                target: data.target,
                offset: data.offset,
                buffer: data.buffer,
            },
            Self::Flush { target, .. } => StorageRequest::Flush { target },
        }
    }
}

/// Timed retries and verification share one budget per physical transfer.
#[derive(Clone, Copy, Debug)]
enum Attempt {
    /// A newly prepared transfer or the write half after a successful sector read.
    Initial,
    /// One retry remains.
    Second,
    /// The outcome must be reported without resubmission.
    Final,
}

impl Attempt {
    /// Reserves the next attempt before the command can leave failure handling.
    const fn next(self) -> Option<(Self, StorageRetryDelay)> {
        match self {
            Self::Initial => Some((Self::Second, StorageRetryDelay::TenMilliseconds)),
            Self::Second => Some((Self::Final, StorageRetryDelay::HundredMilliseconds)),
            Self::Final => None,
        }
    }
}

/// Sole owner of a suspended operation and its current physical transfer.
#[derive(Debug)]
pub struct StorageCommand<O> {
    /// Driver-owned device pinning the completion callback.
    completion_owner: KernelDevice,
    /// Route selected before lower allocation.
    device: LowerStorageDevice,
    /// Operation resumed once the logical transfer terminates.
    suspended: O,
    /// Retains the core buffer across physical completions.
    phase: TransferPhase,
    /// Exhaustion applies to this phase alone.
    attempt: Attempt,
}

#[expect(
    unsafe_code,
    reason = "lower transfers retain a pointer to the command's nonpaged allocation"
)]
// SAFETY: SectorData owns both the core Vec and any covering image in the driver
// allocator. Only scheduler state is examined during authorization, and neither
// buffer is read, reallocated or freed until the private IRP is retired.
unsafe impl<O> LowerPayload for StorageCommand<O> {
    fn lower_buffer(&mut self) -> LowerBuffer<'_> {
        match &mut self.phase {
            TransferPhase::Read { data, .. } | TransferPhase::Write { data, .. } => {
                match &mut data.scratch {
                    None => LowerBuffer::Direct(&mut data.buffer),
                    Some(image) => LowerBuffer::Aligned(image),
                }
            }
            TransferPhase::Flush { .. } => LowerBuffer::Empty,
        }
    }
}

impl<O> StorageCommand<O> {
    /// Borrows scheduler metadata without exposing the transfer or its mutable bytes.
    pub(crate) const fn suspended(&self) -> &O {
        &self.suspended
    }

    /// The read half of a partial write cannot have committed device effects.
    const fn is_read_phase(&self) -> bool {
        matches!(
            self.phase.operation(),
            LowerOperation::Read | LowerOperation::VerifyRead
        )
    }

    /// Releases the suspended operation together with the core request for failure delivery.
    pub(crate) fn into_parts(self) -> (O, StorageRequest) {
        (self.suspended, self.phase.into_request())
    }
}

/// Initial storage-command preparation failure preserving operation and core request.
#[derive(Debug)]
pub struct StorageCommandBuildError<O> {
    /// Driver-domain preparation failure.
    error: DriverError,
    /// Suspended operation that was never submitted.
    suspended: O,
    /// Original core request that was never submitted.
    request: StorageRequest,
}

impl<O> StorageCommandBuildError<O> {
    /// Separates the error and both ownership-bearing values.
    pub fn into_parts(self) -> (DriverError, O, StorageRequest) {
        (self.error, self.suspended, self.request)
    }
}

impl<O> StorageCommand<O> {
    /// Only the actual write or flush crosses the effect cancellation boundary.
    pub(crate) const fn is_effect_bearing(&self) -> bool {
        !self.is_read_phase()
    }

    /// # Errors
    /// A rejected route, invalid origin or range, or failed allocation returns the original
    /// operation and core allocation. No lower submission has been attempted.
    pub(crate) fn prepare(
        devices: MountedStorageRoute,
        origin: StorageOrigin,
        request: StorageRequest,
        suspended: O,
    ) -> Result<Self, StorageCommandBuildError<O>> {
        let device = match devices.select(request.target()) {
            Ok(device) => device,
            Err(error) => {
                return Err(StorageCommandBuildError {
                    error,
                    request,
                    suspended,
                });
            }
        };
        match TransferPhase::prepare(device, request, origin) {
            Ok(phase) => Ok(Self {
                completion_owner: devices.completion_owner,
                device,
                suspended,
                phase,
                attempt: Attempt::Initial,
            }),
            Err((error, request)) => Err(StorageCommandBuildError {
                error,
                request,
                suspended,
            }),
        }
    }

    /// Builds a private IRP from the prepared transfer and an already acquired rundown lease.
    /// # Errors
    ///
    /// Returns the command with its suspended operation on length conversion, IRP, stack, MDL or
    /// envelope setup failure. No completion routine has been registered.
    #[cfg(not(test))]
    #[expect(
        clippy::result_large_err,
        reason = "lower preparation failure returns the exact suspended command without allocating its recovery path"
    )]
    pub fn build_lower<R>(
        self,
        destination: R,
        rundown: CompletionRundownLease,
        reserve: &StorageIrps,
        priority: crate::irp::priority::IoPriority,
    ) -> Result<PreparedLowerIrp<StorageCommand<O>, R>, LowerBuildError<StorageCommand<O>>>
    where
        O: Send + 'static,
        R: LowerCompletionRoute<StorageCommand<O>>,
    {
        let device = self.device;
        let (offset, _) = self.phase.lower_range();
        PreparedLowerIrp::try_new(
            self.completion_owner,
            LowerIrpTransfer::new(
                device.device,
                self.phase.operation(),
                device.transfer_method,
                offset,
                priority,
            ),
            self,
            destination,
            rundown,
            Some(reserve),
        )
    }
}

/// Retry timer delay selected from the fixed lower-storage policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageRetryDelay {
    /// First delayed retry.
    TenMilliseconds,
    /// Final delayed retry.
    HundredMilliseconds,
}

/// Reason a storage failure cannot simply complete or retry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageFailureClass {
    /// Read/preparation failure with no durable ambiguity.
    Terminal,
    /// A lower read reported a medium/device failure that invalidates future committed reads.
    ReadUnreliable,
    /// A write or flush may have taken effect and journal abort/recovery is required.
    DurabilityUnknown {
        /// Lower-reported byte progress retained for operation-specific recovery policy.
        completed: usize,
    },
}

impl StorageFailureClass {
    /// Returns whether a write or flush crossed a boundary with an uncertain effect.
    pub(crate) const fn is_durability_unknown(self) -> bool {
        matches!(self, Self::DurabilityUnknown { .. })
    }
}

/// Caller-owned effect semantics select whether a classified retry is permitted at all.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageRetryPolicy {
    /// Apply bounded native status and completed-byte classification.
    Classified,
    /// The caller must reconcile the first outcome before any new device command.
    Never,
}

/// Failed completed command retaining ownership for retry or abort handling.
#[derive(Debug)]
pub struct FailedStorageCommand<O> {
    /// Original command and suspended operation.
    command: StorageCommand<O>,
    /// Raw lower status.
    status: NTSTATUS,
    /// Raw lower information length.
    information: usize,
}

impl<O> FailedStorageCommand<O> {
    /// Preserves the lower device's guaranteed zero-progress verification gate.
    pub(crate) fn domain_error(&self) -> Error {
        if self.status == wdk_sys::STATUS_VERIFY_REQUIRED && self.information == 0 {
            Error::MediaVerificationRequired
        } else {
            Error::DeviceIo
        }
    }
    /// Observes the caller's effect policy before retry selection consumes the failed request.
    #[cfg(not(test))]
    pub(crate) const fn suspended(&self) -> &O {
        self.command.suspended()
    }

    /// Converts a non-retryable failure into its operation, request, and durability class.
    pub fn into_failure(self) -> (O, StorageRequest, StorageFailureClass) {
        let effect_free_write_failure = self.transient() && self.information == 0
            || self.domain_error() == Error::MediaVerificationRequired;
        // The resolver isolates a failed covering read with required reads. Only those
        // failures can establish that file data is unreadable and fence the volume.
        let read_unreliable = self.command.is_read_phase()
            && !matches!(
                self.command.phase,
                TransferPhase::Read {
                    scope: ext4_core::StorageReadScope::WithGaps,
                    ..
                }
            )
            && matches!(
                self.status,
                STATUS_CRC_ERROR
                    | STATUS_DEVICE_DATA_ERROR
                    | STATUS_IO_DEVICE_ERROR
                    | STATUS_NONEXISTENT_SECTOR
            );
        let class = if read_unreliable {
            StorageFailureClass::ReadUnreliable
        } else if self.command.is_read_phase() || effect_free_write_failure {
            StorageFailureClass::Terminal
        } else {
            StorageFailureClass::DurabilityUnknown {
                completed: self.information,
            }
        };
        let (suspended, request) = self.command.into_parts();
        (suspended, request, class)
    }

    /// Busy and not-ready are only safe to replay on a write with zero reported progress.
    const fn transient(&self) -> bool {
        matches!(
            self.status,
            STATUS_DEVICE_BUSY | STATUS_RETRY | STATUS_DEVICE_NOT_READY
        )
    }

    /// Reserves the attempt before parking. Neither a timer nor verification can consume a
    /// second attempt or reconstruct the write image from a partially completed device buffer.
    pub fn into_retry(mut self, policy: StorageRetryPolicy) -> StorageRetryDecision<O> {
        if policy == StorageRetryPolicy::Never
            || matches!(
                self.command.phase,
                TransferPhase::Read {
                    origin: StorageOrigin::VerifyMedia,
                    ..
                }
            )
        {
            return StorageRetryDecision::Terminal(self);
        }
        let Some((attempt, delay)) = self.command.attempt.next() else {
            return StorageRetryDecision::Terminal(self);
        };
        let verify = self.domain_error() == Error::MediaVerificationRequired
            && self.command.phase.can_verify();
        let read = self.command.is_read_phase();
        let timed = if read {
            self.transient() || self.status == STATUS_IO_TIMEOUT
        } else {
            self.transient() && self.information == 0
        };
        if !verify && !timed {
            return StorageRetryDecision::Terminal(self);
        }
        self.command.attempt = attempt;
        let prepared = self.command;
        if verify {
            StorageRetryDecision::Verify(VerifyingStorageCommand { prepared })
        } else {
            StorageRetryDecision::Retry(RetryingStorageCommand { prepared, delay })
        }
    }
}

/// Explicit retry-policy outcome retaining exactly one command owner.
#[derive(Debug)]
pub enum StorageRetryDecision<O> {
    /// A guaranteed pre-I/O gate must verify this mounted association before any resubmission.
    Verify(VerifyingStorageCommand<O>),
    /// A fixed timer must issue one permit before another private IRP can be submitted.
    Retry(RetryingStorageCommand<O>),
    /// Retry is forbidden or exhausted; failure classification owns the command.
    Terminal(FailedStorageCommand<O>),
}

/// Exactly one zero-progress command frozen until same-media verification completes.
///
/// This retains its original transfer phase and logical commit owner, but owns no lower IRP,
/// native resource or actor borrow. It cannot resume through a timer or ordinary native work.
#[derive(Debug)]
pub struct VerifyingStorageCommand<O> {
    /// Retained transfer awaiting same-media confirmation and current session admission.
    prepared: StorageCommand<O>,
}

impl<O> VerifyingStorageCommand<O> {
    /// Revalidate the logical operation even if the failed IRP was only its sector pre-read.
    pub(crate) const fn requirement(&self) -> StorageRequirement {
        match self.prepared.phase {
            TransferPhase::Read { .. } => StorageRequirement::MediaRead,
            TransferPhase::Write { .. } | TransferPhase::Flush { .. } => {
                StorageRequirement::Durability
            }
        }
    }

    /// Recovery after cancellation or failed verification consumes the pending retry.
    pub(crate) fn into_parts(self) -> (O, StorageRequest) {
        self.prepared.into_parts()
    }

    /// Releases the reserved attempt after the mounted association has been revalidated.
    pub(crate) fn verified(self) -> StorageCommand<O> {
        self.prepared
    }
}

/// Storage command waiting for its one-use retry timer permit.
#[derive(Debug)]
pub struct RetryingStorageCommand<O> {
    /// Scratch reads are cleared before parking. Writes preserve the complete sector image.
    prepared: StorageCommand<O>,
    /// Delay for this attempt, including earlier verification attempts in the budget.
    delay: StorageRetryDelay,
}

impl<O> RetryingStorageCommand<O> {
    /// Timer delay to arm.
    pub const fn delay(&self) -> StorageRetryDelay {
        self.delay
    }

    /// Borrows scheduler metadata retained with the suspended operation.
    #[cfg(not(test))]
    pub(crate) const fn suspended(&self) -> &O {
        self.prepared.suspended()
    }

    /// Cancels an unsubmitted retry while preserving the suspended operation.
    pub(crate) fn into_parts(self) -> (O, StorageRequest) {
        self.prepared.into_parts()
    }

    /// Releases the reserved attempt after the matching timer has fired.
    pub(crate) fn permitted(self) -> StorageCommand<O> {
        self.prepared
    }
}

/// Reactor action produced by one lower-storage completion.
#[derive(Debug)]
pub enum StorageCommandStep<O> {
    /// Submit the write half of a successful read-modify-write command immediately.
    SubmitNext(StorageCommand<O>),
    /// Deliver one concrete successful core completion to the suspended operation.
    Complete {
        /// Suspended operation.
        suspended: O,
        /// Owned core completion.
        completion: StorageCompletion,
    },
    /// Apply retry, terminal error, or durability-unknown policy.
    Failed(FailedStorageCommand<O>),
}

impl<O> CompletedLowerIrp<StorageCommand<O>> {
    /// A short or failed completion retains the entire command for failure classification.
    /// # Errors
    /// An inconsistent covered subrange prevents exact extraction or patching of the sector image.
    pub fn advance(self) -> DriverResult<StorageCommandStep<O>> {
        let Self {
            suspended: mut command,
            status,
            information,
        } = self;
        // IRP_MJ_FLUSH_BUFFERS defines no output parameters; only its status is meaningful.
        let information = match command.phase {
            TransferPhase::Flush { .. } => 0,
            TransferPhase::Read { .. } | TransferPhase::Write { .. } => information,
        };
        if status < wdk_sys::STATUS_SUCCESS || information != command.phase.lower_range().1 {
            // A failed or short read can have modified the original allocation.
            // Retain the physical progress count but expose no unverified bytes to
            // either retry or terminal recovery. A sector pre-read clears scratch only.
            if command.is_read_phase() {
                command.lower_buffer().into_bytes().fill(0);
            }
            return Ok(StorageCommandStep::Failed(FailedStorageCommand {
                command,
                status,
                information,
            }));
        }
        match &mut command.phase {
            TransferPhase::Read { data, .. } => {
                if let Some(transfer) = &data.scratch {
                    let source = transfer
                        .as_slice()
                        .get(data.coverage.requested_range())
                        .ok_or(DriverError::InternalInvariantViolation)?;
                    memory::copy_exact(&mut data.buffer, source)?;
                }
            }
            TransferPhase::Write { data, phase, .. }
                if matches!(phase, WritePhase::ReadSectors) =>
            {
                data.stage_write()?;
                *phase = WritePhase::SubmitImage;
                command.attempt = Attempt::Initial;
                return Ok(StorageCommandStep::SubmitNext(command));
            }
            TransferPhase::Write { .. } | TransferPhase::Flush { .. } => {}
        }
        let (suspended, request) = command.into_parts();
        let logical_bytes = request.byte_count();
        Ok(StorageCommandStep::Complete {
            suspended,
            completion: StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                logical_bytes,
            ),
        })
    }
}

/// Converts one never-submitted core request into a normal core completion.
pub fn failed_unsubmitted_request(request: StorageRequest, error: Error) -> StorageCompletion {
    StorageCompletion::failure(CompletedStorageTransfer::from_request(request), error)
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
    use crate::irp::lower::LowerPayload;
    #[expect(
        unsafe_code,
        reason = "the native handle oracle changes only close protection on its uniquely retained test handle"
    )]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        /// Native close-protection control used to observe a rejected close without consuming it.
        fn SetHandleInformation(handle: wdk_sys::HANDLE, mask: u32, flags: u32) -> i32;
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "scoped fixtures retain native device storage and own the real user-mode handle"
    )]
    fn journal_close_releases_sharing_while_old_routes_remain_live() -> std::io::Result<()> {
        use std::os::windows::{fs::OpenOptionsExt as _, io::IntoRawHandle as _};
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(std::io::Error::other)?
            .as_nanos();
        let path = std::env::temp_dir().join(std::format!(
            "ext4-journal-close-{}-{stamp}",
            std::process::id()
        ));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(&path)?;
        let result = (|| {
            let mut native = wdk_sys::DEVICE_OBJECT {
                SectorSize: 512,
                Flags: wdk_sys::DO_DIRECT_IO,
                ..Default::default()
            };
            let mut referenced_file = wdk_sys::FILE_OBJECT::default();
            // SAFETY: The scoped native device remains allocated until storage and every copied route drop.
            let device = unsafe { KernelDevice::from_raw(&mut native) }
                .ok_or_else(|| std::io::Error::other("missing native fixture"))?;
            let lower =
                super::LowerStorageDevice::from_device(device, DeviceLength::from_bytes(4096))
                    .map_err(|error| std::io::Error::other(std::format!("{error:?}")))?;
            let handle = file.into_raw_handle();
            let mut storage = super::MountedStorage::primary(device, lower).with_external(
                lower,
                super::ExternalJournalStorage {
                    exclusion: Some(super::ExternalJournalExclusion {
                        handle: Some(handle),
                    }),
                    file_object: core::ptr::NonNull::from(&mut referenced_file),
                },
            );
            let old_route = storage.route();
            let open_successor = || {
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .share_mode(0)
                    .open(&path)
            };
            assert_eq!(
                open_successor()
                    .err()
                    .and_then(|error| error.raw_os_error()),
                Some(32)
            );
            let exclusion = storage
                .take_external_journal_exclusion()
                .ok_or_else(|| std::io::Error::other("missing journal exclusion"))?;
            storage.retain_external_journal_exclusion(exclusion);
            // SAFETY: Storage still owns this real handle; protection changes do not transfer ownership.
            assert_ne!(unsafe { SetHandleInformation(handle, 2, 2) }, 0);
            let exclusion = storage
                .take_external_journal_exclusion()
                .ok_or_else(|| std::io::Error::other("missing restored handle"))?;
            let rejected = exclusion.close();
            // SAFETY: A protected handle cannot have been consumed by the rejected native close.
            assert_ne!(unsafe { SetHandleInformation(handle, 2, 0) }, 0);
            let Err((error, exclusion)) = rejected else {
                return Err(std::io::Error::other(
                    "protected close unexpectedly succeeded",
                ));
            };
            assert_eq!(
                error,
                DriverError::ExternalJournalCloseFailed(i32::from_ne_bytes(
                    0xC000_0235_u32.to_ne_bytes()
                ))
            );
            storage.retain_external_journal_exclusion(exclusion);
            assert_eq!(
                open_successor()
                    .err()
                    .and_then(|error| error.raw_os_error()),
                Some(32)
            );
            let exclusion = storage
                .take_external_journal_exclusion()
                .ok_or_else(|| std::io::Error::other("missing retained handle"))?;
            exclusion
                .close()
                .map_err(|(error, _exclusion)| std::io::Error::other(std::format!("{error:?}")))?;
            assert!(storage.take_external_journal_exclusion().is_none());
            assert_eq!(storage.route(), old_route);
            let successor = open_successor()?;
            drop(successor);
            drop(storage);
            Ok(())
        })();
        let cleanup = std::fs::remove_file(path);
        result?;
        cleanup
    }

    use alloc::boxed::Box;
    use alloc::vec;

    use super::{
        DeviceControlCommand, DeviceControlCompletion, FailedStorageCommand, LowerStorageDevice,
        MountedStorageRoute, STATUS_CRC_ERROR, STATUS_DEVICE_BUSY, STATUS_IO_TIMEOUT,
        StorageCommand, StorageCommandStep, StorageFailureClass, StorageOrigin, StorageRequirement,
        StorageRetryDecision, StorageRetryDelay, StorageRetryPolicy, VolumeIo,
        failed_unsubmitted_request,
    };
    use crate::irp::lower::{CompletedLowerIrp, LowerOperation};
    use crate::kernel::status::DriverError;
    use crate::memory;
    use crate::state::KernelDevice;
    use ext4_core::{ByteOffset, DeviceLength, Error, StorageRequest, StorageTarget};

    #[test]
    fn sector_observation_rejects_changed_or_invalid_device_units() -> Result<(), DriverError> {
        let logical = crate::state::TransferSectorSize::from_bytes(512)?;
        let valid = wdk_sys::FILE_FS_SECTOR_SIZE_INFORMATION {
            LogicalBytesPerSector: 512,
            PhysicalBytesPerSectorForAtomicity: 4096,
            PhysicalBytesPerSectorForPerformance: 4096,
            ..Default::default()
        };
        for record in [
            wdk_sys::FILE_FS_SECTOR_SIZE_INFORMATION {
                LogicalBytesPerSector: 4096,
                ..valid
            },
            wdk_sys::FILE_FS_SECTOR_SIZE_INFORMATION {
                PhysicalBytesPerSectorForAtomicity: 0,
                ..valid
            },
            wdk_sys::FILE_FS_SECTOR_SIZE_INFORMATION {
                PhysicalBytesPerSectorForPerformance: 768,
                ..valid
            },
            wdk_sys::FILE_FS_SECTOR_SIZE_INFORMATION {
                PhysicalBytesPerSectorForAtomicity: 256,
                ..valid
            },
        ] {
            let observed = super::SectorSizeInformation::from_record(record, logical);
            assert!(
                matches!(observed, Err(DriverError::SectorQueryFailure(status)) if status == i32::from_ne_bytes(0xC000_00CB_u32.to_ne_bytes()))
            );
        }
        let status = wdk_sys::STATUS_IO_DEVICE_ERROR;
        assert_eq!(DriverError::SectorQueryFailure(status).ntstatus(), status);
        Ok(())
    }

    struct StorageFixture {
        _owner: Box<wdk_sys::DEVICE_OBJECT>,
        _lower: Box<wdk_sys::DEVICE_OBJECT>,
        devices: MountedStorageRoute,
    }

    /// Retains immutable geometry and one externally updated native flag word.
    struct SharedFlagDevice {
        /// Scoped workers access Flags atomically; every other field remains immutable.
        device: core::cell::UnsafeCell<wdk_sys::DEVICE_OBJECT>,
    }

    #[expect(
        unsafe_code,
        reason = "the fixture shares only atomic flag access and immutable geometry until scoped workers join"
    )]
    // SAFETY: Initialization precedes sharing. Only Flags is modified, through native/atomic
    // operations; no Rust reference borrows the DEVICE_OBJECT while workers run.
    unsafe impl Sync for SharedFlagDevice {}

    impl SharedFlagDevice {
        /// Returns storage retained until all scoped atomic accesses have ended.
        fn as_ptr(&self) -> *mut wdk_sys::DEVICE_OBJECT {
            self.device.get()
        }
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the scoped fixture retains native storage while production C reads race only with atomic lifecycle updates"
    )]
    fn transfer_capture_tolerates_concurrent_native_lifecycle_updates() -> Result<(), DriverError> {
        use core::sync::atomic::{AtomicU32, Ordering};

        let stable = wdk_sys::DO_DIRECT_IO | wdk_sys::DO_POWER_PAGABLE;
        let shared = SharedFlagDevice {
            device: core::cell::UnsafeCell::new(wdk_sys::DEVICE_OBJECT {
                Flags: stable,
                SectorSize: 512,
                AlignmentRequirement: wdk_sys::FILE_512_BYTE_ALIGNMENT,
                ..wdk_sys::DEVICE_OBJECT::default()
            }),
        };
        // SAFETY: The cell retains initialized native storage through all scoped worker joins.
        let device = unsafe { KernelDevice::from_raw(shared.as_ptr()) }
            .ok_or(DriverError::InternalInvariantViolation)?;
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| -> Result<(), DriverError> {
            let lifecycle = scope.spawn(|| {
                // SAFETY: The cell remains live; only this naturally aligned scalar is modified.
                let flags = unsafe { core::ptr::addr_of_mut!((*shared.as_ptr()).Flags) };
                // SAFETY: Native observation and this writer both access only the same ULONG
                // atomically. Geometry is immutable and no whole-object reference exists.
                let flags = unsafe { AtomicU32::from_ptr(flags) };
                start.wait();
                for _ in 0..16_384 {
                    flags.fetch_or(wdk_sys::DO_VERIFY_VOLUME, Ordering::Relaxed);
                    flags.fetch_and(!wdk_sys::DO_VERIFY_VOLUME, Ordering::Relaxed);
                }
            });
            start.wait();
            for _ in 0..16_384 {
                let captured =
                    LowerStorageDevice::from_device(device, DeviceLength::from_bytes(4096))?;
                assert_eq!(captured.transfer_method, super::LowerTransferMethod::Direct);
                assert_eq!(captured.buffer_alignment, 512);
                assert_eq!(captured.sector_size.as_u32(), 512);
            }
            lifecycle
                .join()
                .map_err(|_| DriverError::InternalInvariantViolation)?;
            assert_eq!(device.flags(), stable);
            Ok(())
        })
    }

    #[expect(
        unsafe_code,
        reason = "the fixture wraps boxed DEVICE_OBJECT fixtures as the raw kernel devices that storage construction consumes"
    )]
    fn storage_fixture() -> Option<StorageFixture> {
        let Ok(mut owner) = memory::boxed_try_with(|| Ok(wdk_sys::DEVICE_OBJECT::default())) else {
            return None;
        };
        let Ok(mut lower) = memory::boxed_try_with(|| {
            Ok(wdk_sys::DEVICE_OBJECT {
                SectorSize: 512,
                AlignmentRequirement: wdk_sys::FILE_512_BYTE_ALIGNMENT,
                ..wdk_sys::DEVICE_OBJECT::default()
            })
        }) else {
            return None;
        };
        let completion_owner = unsafe {
            // SAFETY: The fixture Box retains this device for the returned storage fixture.
            KernelDevice::from_raw(core::ptr::from_mut(owner.as_mut()))?
        };
        let target = unsafe {
            // SAFETY: The fixture Box retains this lower device for the returned storage fixture.
            KernelDevice::from_raw(core::ptr::from_mut(lower.as_mut()))?
        };
        let filesystem =
            LowerStorageDevice::from_device(target, DeviceLength::from_bytes(4096)).ok()?;
        Some(StorageFixture {
            _owner: owner,
            _lower: lower,
            devices: MountedStorageRoute::new(completion_owner, filesystem, None),
        })
    }

    #[test]
    fn ownership_admission_requires_whole_logical_sectors() -> Result<(), DriverError> {
        let mut fixture = storage_fixture().ok_or(DriverError::InsufficientResources)?;
        for (sector, block_log, admitted) in [(512, 0, true), (4096, 0, false), (4096, 2, true)] {
            fixture._lower.SectorSize = sector;
            let filesystem = LowerStorageDevice::from_device(
                fixture.devices.filesystem.device,
                DeviceLength::from_bytes(4096),
            )?;
            let route =
                MountedStorageRoute::new(fixture.devices.completion_owner, filesystem, None);
            let width = ext4_core::BlockSize::from_superblock_log(block_log)?;
            assert_eq!(
                route.require_ownership_blocks(width),
                if admitted {
                    Ok(())
                } else {
                    Err(DriverError::NotSupported)
                }
            );
        }
        Ok(())
    }

    fn failed_command(
        prepared: StorageCommand<u64>,
        status: wdk_sys::NTSTATUS,
        information: usize,
    ) -> Option<FailedStorageCommand<u64>> {
        let command = prepared;
        let completed = CompletedLowerIrp {
            suspended: command,
            status,
            information,
        };
        match completed.advance().ok()? {
            StorageCommandStep::Failed(failed) => Some(failed),
            StorageCommandStep::SubmitNext(_) | StorageCommandStep::Complete { .. } => None,
        }
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the test wraps a stack-local DEVICE_OBJECT as the raw kernel device whose sector coverage is checked"
    )]
    fn sector_coverage_is_checked_and_exact() {
        let mut raw = wdk_sys::DEVICE_OBJECT {
            SectorSize: 512,
            AlignmentRequirement: wdk_sys::FILE_512_BYTE_ALIGNMENT,
            ..wdk_sys::DEVICE_OBJECT::default()
        };
        let Some(device) = (unsafe {
            // SAFETY: The stack-local device remains live throughout this test.
            KernelDevice::from_raw(core::ptr::addr_of_mut!(raw))
        }) else {
            return;
        };
        let geometry = LowerStorageDevice::from_device(device, DeviceLength::from_bytes(4096));
        assert!(geometry.is_ok());
        let Ok(geometry) = geometry else {
            return;
        };
        let coverage = geometry.cover(ext4_core::ByteOffset::new(513), 510);
        assert!(coverage.is_ok());
        if let Ok(coverage) = coverage {
            assert_eq!(coverage.lower_offset.get(), 512);
            assert_eq!(coverage.transfer_len, 512);
            assert_eq!(coverage.requested_start, 1);
            assert_eq!(coverage.requested_end, 511);
        }
    }

    #[test]
    fn verification_reads_never_retry_or_acquire_write_failure_semantics() {
        let Some(fixture) = storage_fixture() else {
            return;
        };
        for (status, expected) in [
            (STATUS_IO_TIMEOUT, StorageFailureClass::Terminal),
            (STATUS_DEVICE_BUSY, StorageFailureClass::Terminal),
            (STATUS_CRC_ERROR, StorageFailureClass::ReadUnreliable),
        ] {
            let request = StorageRequest::Read {
                scope: ext4_core::StorageReadScope::Required,
                target: StorageTarget::Filesystem,
                offset: ByteOffset::new(1024),
                buffer: vec![0; 1024],
            };
            let prepared = StorageCommand::prepare(
                fixture.devices,
                StorageOrigin::VerifyMedia,
                request,
                9_u64,
            );
            assert!(prepared.is_ok());
            let Ok(prepared) = prepared else {
                return;
            };
            assert!(!prepared.is_effect_bearing());
            assert_eq!(prepared.phase.operation(), LowerOperation::VerifyRead);
            let Some(failed) = failed_command(prepared, status, 0) else {
                return;
            };
            let decision = failed.into_retry(StorageRetryPolicy::Classified);
            assert!(matches!(decision, StorageRetryDecision::Terminal(_)));
            let StorageRetryDecision::Terminal(terminal) = decision else {
                return;
            };
            assert_eq!(terminal.into_failure().2, expected);
        }
    }

    #[test]
    #[expect(
        clippy::panic,
        clippy::disallowed_macros,
        reason = "the test must stop if a fixture cannot produce the expected verification gate or terminal write outcome"
    )]
    fn zero_progress_media_gate_requires_verification_and_preserves_the_exact_phase() {
        let Some(fixture) = storage_fixture() else {
            return;
        };
        let request = StorageRequest::Write {
            target: StorageTarget::Filesystem,
            offset: ByteOffset::new(0),
            buffer: vec![0x5a; 512],
        };
        let prepared = StorageCommand::prepare(
            fixture.devices,
            StorageOrigin::Volume(VolumeIo::Mounted),
            request,
            41_u64,
        );
        assert!(prepared.is_ok());
        let Ok(mut prepared) = prepared else {
            return;
        };
        for _ in 0..2 {
            let Some(failed) = failed_command(prepared, wdk_sys::STATUS_VERIFY_REQUIRED, 0) else {
                panic!("expected failed write gate");
            };
            assert_eq!(failed.domain_error(), Error::MediaVerificationRequired);
            let decision = failed.into_retry(StorageRetryPolicy::Classified);
            assert!(matches!(decision, StorageRetryDecision::Verify(_)));
            let StorageRetryDecision::Verify(gate) = decision else {
                return;
            };
            assert_eq!(gate.requirement(), StorageRequirement::Durability);
            let mut next = gate.verified();
            assert_eq!(next.phase.operation(), LowerOperation::Write);
            assert!(
                next.lower_buffer()
                    .into_bytes()
                    .iter()
                    .all(|byte| *byte == 0x5a)
            );
            prepared = next;
        }
        let Some(failed) = failed_command(prepared, wdk_sys::STATUS_VERIFY_REQUIRED, 0) else {
            panic!("expected exhausted gate");
        };
        let decision = failed.into_retry(StorageRetryPolicy::Classified);
        assert!(matches!(decision, StorageRetryDecision::Terminal(_)));
        let StorageRetryDecision::Terminal(failed) = decision else {
            return;
        };
        assert_eq!(failed.into_failure().2, StorageFailureClass::Terminal);

        let request = StorageRequest::Write {
            target: StorageTarget::Filesystem,
            offset: ByteOffset::new(0),
            buffer: vec![0x7f; 512],
        };
        let Ok(prepared) = StorageCommand::prepare(
            fixture.devices,
            StorageOrigin::Volume(VolumeIo::Mounted),
            request,
            42_u64,
        ) else {
            panic!("invalid fixture");
        };
        let Some(failed) = failed_command(prepared, wdk_sys::STATUS_VERIFY_REQUIRED, 1) else {
            panic!("expected partial write failure");
        };
        assert_eq!(failed.domain_error(), Error::DeviceIo);
        let decision = failed.into_retry(StorageRetryPolicy::Classified);
        assert!(matches!(decision, StorageRetryDecision::Terminal(_)));
        let StorageRetryDecision::Terminal(failed) = decision else {
            return;
        };
        assert_eq!(
            failed.into_failure().2,
            StorageFailureClass::DurabilityUnknown { completed: 1 }
        );

        let request = StorageRequest::Read {
            scope: ext4_core::StorageReadScope::Required,
            target: StorageTarget::Filesystem,
            offset: ByteOffset::new(0),
            buffer: vec![0; 512],
        };
        let Ok(prepared) = StorageCommand::prepare(
            fixture.devices,
            StorageOrigin::Volume(VolumeIo::Mounted),
            request,
            43_u64,
        ) else {
            panic!("invalid read fixture");
        };
        let Some(failed) = failed_command(prepared, wdk_sys::STATUS_VERIFY_REQUIRED, 0) else {
            panic!("expected read gate");
        };
        let StorageRetryDecision::Verify(gate) = failed.into_retry(StorageRetryPolicy::Classified)
        else {
            panic!("missing verification gate");
        };
        assert_eq!(gate.requirement(), StorageRequirement::MediaRead);
        let (owner, request) = gate.into_parts();
        assert_eq!(owner, 43);
        assert!(matches!(request, StorageRequest::Read { .. }));
    }

    #[test]
    #[expect(
        clippy::panic,
        clippy::disallowed_macros,
        reason = "the recovery fixture must yield SubmitNext after the sector read so the test can inspect the write override"
    )]
    fn mount_recovery_override_follows_the_exact_read_modify_write_phase() {
        let Some(fixture) = storage_fixture() else {
            return;
        };
        let request = StorageRequest::Read {
            scope: ext4_core::StorageReadScope::Required,
            target: StorageTarget::Filesystem,
            offset: ByteOffset::new(1024),
            buffer: vec![0; 1024],
        };
        let prepared = StorageCommand::prepare(
            fixture.devices,
            StorageOrigin::Volume(VolumeIo::MountRecovery),
            request,
            44_u64,
        );
        assert!(prepared.is_ok());
        let Ok(prepared) = prepared else {
            return;
        };
        assert_eq!(prepared.phase.operation(), LowerOperation::VerifyRead);
        let Some(failed) = failed_command(prepared, wdk_sys::STATUS_VERIFY_REQUIRED, 0) else {
            panic!("missing recovery read failure");
        };
        assert!(matches!(
            failed.into_retry(StorageRetryPolicy::Classified),
            StorageRetryDecision::Terminal(_)
        ));
        let request = StorageRequest::Write {
            target: StorageTarget::Filesystem,
            offset: ByteOffset::new(1),
            buffer: vec![0x33; 7],
        };
        let Ok(prepared) = StorageCommand::prepare(
            fixture.devices,
            StorageOrigin::Volume(VolumeIo::MountRecovery),
            request,
            45_u64,
        ) else {
            panic!("invalid recovery fixture");
        };
        assert_eq!(prepared.phase.operation(), LowerOperation::VerifyRead);
        let mut command = prepared;
        command.lower_buffer().into_bytes().fill(0x55);
        let completed = CompletedLowerIrp {
            suspended: command,
            status: wdk_sys::STATUS_SUCCESS,
            information: 512,
        };
        let Ok(StorageCommandStep::SubmitNext(mut next)) = completed.advance() else {
            panic!("missing recovery write phase");
        };
        assert_eq!(next.phase.operation(), LowerOperation::MountWrite);
        assert!(next.is_effect_bearing());
        assert_eq!(next.lower_buffer().into_bytes().first(), Some(&0x55));
        assert_eq!(
            next.lower_buffer().into_bytes().get(1..8),
            Some([0x33; 7].as_slice())
        );
        assert_eq!(next.lower_buffer().into_bytes().get(8), Some(&0x55));
    }

    fn aligned_write() -> StorageRequest {
        StorageRequest::Write {
            target: StorageTarget::Filesystem,
            offset: ByteOffset::new(512),
            buffer: vec![0xc3; 512],
        }
    }

    fn aligned_read() -> StorageRequest {
        StorageRequest::Read {
            scope: ext4_core::StorageReadScope::Required,
            target: StorageTarget::Filesystem,
            offset: ByteOffset::new(512),
            buffer: vec![0; 512],
        }
    }

    #[test]
    fn exact_sector_transfers_return_the_original_allocation() -> Result<(), DriverError> {
        let mut fixture = storage_fixture().ok_or(DriverError::InsufficientResources)?;
        for alignment in [1, 512] {
            fixture.devices.filesystem.buffer_alignment = alignment;
            for request in [aligned_read(), aligned_write()] {
                let (original, read) = match &request {
                    StorageRequest::Read { buffer, .. } => (buffer.as_ptr(), true),
                    StorageRequest::Write { buffer, .. } => (buffer.as_ptr(), false),
                    StorageRequest::Flush { .. } => {
                        return Err(DriverError::InternalInvariantViolation);
                    }
                };
                let mut command = StorageCommand::prepare(
                    fixture.devices,
                    StorageOrigin::Volume(VolumeIo::Mounted),
                    request,
                    19_u64,
                )
                .map_err(|failure| failure.into_parts().0)?;
                let image = command.lower_buffer().into_bytes();
                assert_eq!(image.len(), 512);
                assert!(image.as_ptr().addr().is_multiple_of(alignment));
                assert_eq!(
                    image.as_ptr() == original,
                    original.addr().is_multiple_of(alignment)
                );
                if read {
                    image.fill(0xc3);
                } else {
                    assert_eq!(image, &[0xc3; 512]);
                }
                let completed = CompletedLowerIrp {
                    suspended: command,
                    status: wdk_sys::STATUS_SUCCESS,
                    information: 512,
                };
                let StorageCommandStep::Complete {
                    suspended,
                    completion,
                } = completed.advance()?
                else {
                    return Err(DriverError::InternalInvariantViolation);
                };
                assert_eq!(suspended, 19);
                let (transfer, count, result) = completion.into_parts();
                assert_eq!(count, 512);
                assert!(result.is_ok());
                let buffer = match (transfer, read) {
                    (ext4_core::CompletedStorageTransfer::Read { buffer, .. }, true)
                    | (ext4_core::CompletedStorageTransfer::Write { buffer, .. }, false) => buffer,
                    _ => return Err(DriverError::InternalInvariantViolation),
                };
                assert_eq!(buffer.as_ptr(), original);
                assert_eq!(buffer, [0xc3; 512]);
            }
        }
        Ok(())
    }

    #[test]
    fn short_direct_read_reports_progress_without_returning_unverified_bytes()
    -> Result<(), DriverError> {
        let mut fixture = storage_fixture().ok_or(DriverError::InsufficientResources)?;
        fixture.devices.filesystem.buffer_alignment = 1;
        let mut command = StorageCommand::prepare(
            fixture.devices,
            StorageOrigin::Volume(VolumeIo::Mounted),
            aligned_read(),
            12_u64,
        )
        .map_err(|failure| failure.into_parts().0)?;
        command.lower_buffer().into_bytes().fill(0x55);
        let failed = failed_command(command, wdk_sys::STATUS_SUCCESS, 7)
            .ok_or(DriverError::InternalInvariantViolation)?;
        assert_eq!(failed.information, 7);
        let (owner, request, class) = failed.into_failure();
        assert_eq!(owner, 12);
        assert_eq!(class, StorageFailureClass::Terminal);
        let StorageRequest::Read { buffer, .. } = request else {
            return Err(DriverError::InternalInvariantViolation);
        };
        assert_eq!(buffer, [0; 512]);
        Ok(())
    }

    fn failed_transfer(
        fixture: &StorageFixture,
        request: StorageRequest,
        status: wdk_sys::NTSTATUS,
        information: usize,
    ) -> Result<FailedStorageCommand<u64>, DriverError> {
        let prepared = StorageCommand::prepare(
            fixture.devices,
            StorageOrigin::Volume(VolumeIo::Mounted),
            request,
            23_u64,
        )
        .map_err(|error| error.into_parts().0)?;
        failed_command(prepared, status, information).ok_or(DriverError::InternalInvariantViolation)
    }

    #[test]
    fn effect_free_failures_retry_the_owned_transfer() -> Result<(), DriverError> {
        let fixture = storage_fixture().ok_or(DriverError::InsufficientResources)?;
        for status in [
            wdk_sys::STATUS_DEVICE_BUSY,
            wdk_sys::STATUS_RETRY,
            wdk_sys::STATUS_DEVICE_NOT_READY,
        ] {
            for request in [
                aligned_read(),
                aligned_write(),
                StorageRequest::Flush {
                    target: StorageTarget::Filesystem,
                },
            ] {
                let kind = core::mem::discriminant(&request);
                let offset = request.offset();
                let bytes = request.byte_count();
                let failure = failed_transfer(&fixture, request, status, 0)?;
                let StorageRetryDecision::Retry(retry) =
                    failure.into_retry(StorageRetryPolicy::Classified)
                else {
                    return Err(DriverError::InternalInvariantViolation);
                };
                assert_eq!(retry.delay(), StorageRetryDelay::TenMilliseconds);
                let (owner, returned) = retry.into_parts();
                assert_eq!(owner, 23);
                assert_eq!(core::mem::discriminant(&returned), kind);
                assert_eq!(returned.target(), StorageTarget::Filesystem);
                assert_eq!(returned.offset(), offset);
                assert_eq!(returned.byte_count(), bytes);
                if let StorageRequest::Write { buffer, .. } = returned {
                    assert_eq!(buffer.as_slice(), &[0xc3; 512]);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn partial_write_revalidates_durability_and_retries_each_physical_phase()
    -> Result<(), DriverError> {
        let fixture = storage_fixture().ok_or(DriverError::InsufficientResources)?;
        let request = StorageRequest::Write {
            target: StorageTarget::Filesystem,
            offset: ByteOffset::new(513),
            buffer: vec![0x42; 2],
        };
        let mut read = StorageCommand::prepare(
            fixture.devices,
            StorageOrigin::Volume(VolumeIo::Mounted),
            request,
            17_u64,
        )
        .map_err(|error| error.into_parts().0)?;
        read.lower_buffer().into_bytes().fill(0xa1);
        let failure = failed_command(read, wdk_sys::STATUS_VERIFY_REQUIRED, 0)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let StorageRetryDecision::Verify(gate) = failure.into_retry(StorageRetryPolicy::Classified)
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        assert_eq!(gate.requirement(), StorageRequirement::Durability);
        let mut read = gate.verified();
        assert!(!read.is_effect_bearing());
        assert_eq!(read.lower_buffer().into_bytes(), &[0; 512]);
        read.lower_buffer().into_bytes().fill(0x17);
        let failure = failed_command(read, STATUS_IO_TIMEOUT, 7)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let StorageRetryDecision::Retry(timer) = failure.into_retry(StorageRetryPolicy::Classified)
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        assert_eq!(timer.delay(), StorageRetryDelay::HundredMilliseconds);
        let mut command = timer.permitted();
        assert_eq!(command.phase.operation(), LowerOperation::Read);
        assert_eq!(command.lower_buffer().into_bytes(), &[0; 512]);
        command.lower_buffer().into_bytes().fill(0x71);
        let completed = CompletedLowerIrp {
            suspended: command,
            status: wdk_sys::STATUS_SUCCESS,
            information: 512,
        };
        let StorageCommandStep::SubmitNext(write) = completed.advance()? else {
            return Err(DriverError::InternalInvariantViolation);
        };
        let failure = failed_command(write, STATUS_DEVICE_BUSY, 0)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let StorageRetryDecision::Retry(timer) = failure.into_retry(StorageRetryPolicy::Classified)
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        assert_eq!(timer.delay(), StorageRetryDelay::TenMilliseconds);
        let mut write = timer.permitted();
        assert!(write.is_effect_bearing());
        assert_eq!(write.phase.operation(), LowerOperation::Write);
        let mut image = [0x71; 512];
        image[1] = 0x42;
        image[2] = 0x42;
        assert_eq!(write.lower_buffer().into_bytes(), &image);
        let failure = failed_command(write, STATUS_IO_TIMEOUT, 7)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let StorageRetryDecision::Terminal(failure) =
            failure.into_retry(StorageRetryPolicy::Classified)
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        let (owner, request, outcome) = failure.into_failure();
        assert_eq!(owner, 17);
        assert_eq!(request.offset(), Some(ByteOffset::new(513)));
        assert_eq!(request.byte_count(), 2);
        assert_eq!(
            outcome,
            StorageFailureClass::DurabilityUnknown { completed: 7 }
        );
        Ok(())
    }

    #[test]
    fn mount_flush_cannot_reenter_mounted_verification() -> Result<(), DriverError> {
        let fixture = storage_fixture().ok_or(DriverError::InsufficientResources)?;
        let flush = || StorageRequest::Flush {
            target: StorageTarget::Filesystem,
        };
        let mount = StorageCommand::prepare(
            fixture.devices,
            StorageOrigin::Volume(VolumeIo::MountRecovery),
            flush(),
            5_u64,
        )
        .map_err(|error| error.into_parts().0)?;
        let failure = failed_command(mount, wdk_sys::STATUS_VERIFY_REQUIRED, 0)
            .ok_or(DriverError::InternalInvariantViolation)?;
        assert!(matches!(
            failure.into_retry(StorageRetryPolicy::Classified),
            StorageRetryDecision::Terminal(_)
        ));
        let failure = failed_transfer(&fixture, flush(), wdk_sys::STATUS_VERIFY_REQUIRED, 0)?;
        let StorageRetryDecision::Verify(gate) = failure.into_retry(StorageRetryPolicy::Classified)
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        assert_eq!(gate.requirement(), StorageRequirement::Durability);
        assert_eq!(gate.verified().phase.operation(), LowerOperation::Flush);
        Ok(())
    }

    #[test]
    fn verification_rejects_effects_before_submission_and_returns_both_owners()
    -> Result<(), DriverError> {
        let fixture = storage_fixture().ok_or(DriverError::InsufficientResources)?;
        for request in [
            aligned_write(),
            StorageRequest::Flush {
                target: StorageTarget::Filesystem,
            },
        ] {
            let kind = core::mem::discriminant(&request);
            let Err(error) = StorageCommand::prepare(
                fixture.devices,
                StorageOrigin::VerifyMedia,
                request,
                43_u64,
            ) else {
                return Err(DriverError::InternalInvariantViolation);
            };
            let (error, owner, request) = error.into_parts();
            assert_eq!(error, DriverError::InvalidDeviceRequest);
            assert_eq!(owner, 43);
            assert_eq!(core::mem::discriminant(&request), kind);
            if let StorageRequest::Write { buffer, .. } = request {
                assert_eq!(buffer.as_slice(), &[0xc3; 512]);
            }
        }
        Ok(())
    }

    #[test]
    fn reads_retry_only_on_two_explicit_timer_permits() -> Result<(), DriverError> {
        let fixture = storage_fixture().ok_or(DriverError::InsufficientResources)?;
        let mut attempt = StorageCommand::prepare(
            fixture.devices,
            StorageOrigin::Volume(VolumeIo::Mounted),
            aligned_read(),
            7_u64,
        )
        .map_err(|error| error.into_parts().0)?;
        for delay in [
            StorageRetryDelay::TenMilliseconds,
            StorageRetryDelay::HundredMilliseconds,
        ] {
            assert!(!attempt.is_effect_bearing());
            assert_eq!(attempt.completion_owner, fixture.devices.completion_owner);
            assert_eq!(
                attempt.device.device,
                fixture.devices.filesystem_control_device()
            );
            let (offset, _) = attempt.phase.lower_range();
            assert_eq!(offset, ByteOffset::new(512));
            let failed = failed_command(attempt, wdk_sys::STATUS_IO_TIMEOUT, 0)
                .ok_or(DriverError::InternalInvariantViolation)?;
            let StorageRetryDecision::Retry(retry) =
                failed.into_retry(StorageRetryPolicy::Classified)
            else {
                return Err(DriverError::InternalInvariantViolation);
            };
            assert_eq!(retry.delay(), delay);
            attempt = retry.permitted();
        }
        let failed = failed_command(attempt, wdk_sys::STATUS_IO_TIMEOUT, 0)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let StorageRetryDecision::Terminal(terminal) =
            failed.into_retry(StorageRetryPolicy::Classified)
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        let (owner, request, class) = terminal.into_failure();
        assert_eq!(owner, 7);
        assert!(matches!(request, StorageRequest::Read { .. }));
        assert_eq!(class, StorageFailureClass::Terminal);

        let crc = failed_transfer(&fixture, aligned_read(), wdk_sys::STATUS_CRC_ERROR, 0)?;
        let StorageRetryDecision::Terminal(crc) = crc.into_retry(StorageRetryPolicy::Classified)
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        assert_eq!(crc.into_failure().2, StorageFailureClass::ReadUnreliable);
        Ok(())
    }

    #[test]
    fn covering_medium_error_returns_to_the_resolver_before_fencing() -> Result<(), DriverError> {
        use ext4_core::StorageReadScope;

        let fixture = storage_fixture().ok_or(DriverError::InsufficientResources)?;
        for (scope, expected) in [
            (StorageReadScope::WithGaps, StorageFailureClass::Terminal),
            (
                StorageReadScope::Required,
                StorageFailureClass::ReadUnreliable,
            ),
        ] {
            let request = StorageRequest::Read {
                scope,
                target: StorageTarget::Filesystem,
                offset: ByteOffset::new(512),
                buffer: vec![0; 1536],
            };
            let failure = failed_transfer(&fixture, request, STATUS_CRC_ERROR, 0)?;
            let StorageRetryDecision::Terminal(failed) =
                failure.into_retry(StorageRetryPolicy::Classified)
            else {
                return Err(DriverError::InternalInvariantViolation);
            };
            assert_eq!(failed.domain_error(), Error::DeviceIo);
            let (_, returned, class) = failed.into_failure();
            assert_eq!(class, expected);
            assert!(
                matches!(returned, StorageRequest::Read { scope: returned_scope, .. } if returned_scope == scope)
            );
        }
        Ok(())
    }

    #[test]
    fn flush_outcome_ignores_the_undefined_information_length() -> Result<(), DriverError> {
        let fixture = storage_fixture().ok_or(DriverError::InsufficientResources)?;
        let complete = |status| {
            let suspended = StorageCommand::prepare(
                fixture.devices,
                StorageOrigin::Volume(VolumeIo::Mounted),
                StorageRequest::Flush {
                    target: StorageTarget::Filesystem,
                },
                29_u64,
            )
            .map_err(|error| error.into_parts().0)?;
            CompletedLowerIrp {
                suspended,
                status,
                information: 512,
            }
            .advance()
        };
        let StorageCommandStep::Complete {
            suspended,
            completion,
        } = complete(wdk_sys::STATUS_SUCCESS)?
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        assert_eq!(suspended, 29);
        let (_, transferred, result) = completion.into_parts();
        assert_eq!(transferred, 0);
        assert_eq!(result, Ok(()));

        let StorageCommandStep::Failed(failure) = complete(wdk_sys::STATUS_VERIFY_REQUIRED)? else {
            return Err(DriverError::InternalInvariantViolation);
        };
        assert!(matches!(
            failure.into_retry(StorageRetryPolicy::Classified),
            StorageRetryDecision::Verify(_)
        ));
        Ok(())
    }

    #[test]
    fn uncertain_writes_and_flushes_preserve_progress_without_retry() -> Result<(), DriverError> {
        let fixture = storage_fixture().ok_or(DriverError::InsufficientResources)?;
        for (request, status, completed) in [
            (aligned_write(), wdk_sys::STATUS_IO_TIMEOUT, 0),
            (
                StorageRequest::Flush {
                    target: StorageTarget::Filesystem,
                },
                wdk_sys::STATUS_IO_TIMEOUT,
                0,
            ),
            (aligned_write(), wdk_sys::STATUS_DEVICE_BUSY, 1),
            (aligned_write(), wdk_sys::STATUS_SUCCESS, 511),
        ] {
            let kind = core::mem::discriminant(&request);
            let failure = failed_transfer(&fixture, request, status, completed)?;
            let StorageRetryDecision::Terminal(terminal) =
                failure.into_retry(StorageRetryPolicy::Classified)
            else {
                return Err(DriverError::InternalInvariantViolation);
            };
            let (owner, request, class) = terminal.into_failure();
            assert_eq!(owner, 23);
            assert_eq!(core::mem::discriminant(&request), kind);
            assert_eq!(class, StorageFailureClass::DurabilityUnknown { completed });
        }
        Ok(())
    }

    #[test]
    fn reconciliation_policy_retains_the_first_failed_effect() -> Result<(), DriverError> {
        let fixture = storage_fixture().ok_or(DriverError::InsufficientResources)?;
        let failed = failed_transfer(&fixture, aligned_write(), wdk_sys::STATUS_DEVICE_BUSY, 0)?;
        let StorageRetryDecision::Terminal(failed) = failed.into_retry(StorageRetryPolicy::Never)
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        let (owner, request, class) = failed.into_failure();
        assert_eq!(owner, 23);
        assert!(matches!(request, StorageRequest::Write { .. }));
        assert_eq!(class, StorageFailureClass::Terminal);
        Ok(())
    }

    #[test]
    fn unaligned_transfers_complete_through_owned_buffers() {
        let Some(fixture) = storage_fixture() else {
            return;
        };
        let read = StorageRequest::Read {
            scope: ext4_core::StorageReadScope::Required,
            target: StorageTarget::Filesystem,
            offset: ByteOffset::new(513),
            buffer: vec![0_u8; 2],
        };
        let Ok(mut prepared) = StorageCommand::prepare(
            fixture.devices,
            StorageOrigin::Volume(VolumeIo::Mounted),
            read,
            31_u64,
        ) else {
            return;
        };
        let (_, range) = prepared.phase.lower_range();
        assert_eq!(range, 512);
        let Some(destination) = prepared.lower_buffer().into_bytes().get_mut(1..3) else {
            return;
        };
        assert_eq!(
            crate::memory::copy_exact(destination, &[0x11, 0x22]),
            Ok(())
        );
        let command = prepared;
        let completed = CompletedLowerIrp {
            suspended: command,
            status: wdk_sys::STATUS_SUCCESS,
            information: 512,
        };
        let Ok(StorageCommandStep::Complete {
            suspended,
            completion,
        }) = completed.advance()
        else {
            return;
        };
        assert_eq!(suspended, 31);
        let (transfer, information, result) = completion.into_parts();
        assert_eq!(information, 2);
        assert!(result.is_ok());
        let ext4_core::CompletedStorageTransfer::Read { buffer, .. } = transfer else {
            return;
        };
        assert_eq!(buffer, [0x11, 0x22]);

        let write = StorageRequest::Write {
            target: StorageTarget::Filesystem,
            offset: ByteOffset::new(513),
            buffer: vec![0x33, 0x44],
        };
        let Ok(prepared) = StorageCommand::prepare(
            fixture.devices,
            StorageOrigin::Volume(VolumeIo::Mounted),
            write,
            32_u64,
        ) else {
            return;
        };
        assert_eq!(prepared.phase.operation(), LowerOperation::Read);
        assert!(!prepared.is_effect_bearing());
        let command = prepared;
        let read_half = CompletedLowerIrp {
            suspended: command,
            status: wdk_sys::STATUS_SUCCESS,
            information: 512,
        };
        let Ok(StorageCommandStep::SubmitNext(mut write_half)) = read_half.advance() else {
            return;
        };
        assert_eq!(write_half.phase.operation(), LowerOperation::Write);
        assert!(write_half.is_effect_bearing());
        assert_eq!(
            write_half.lower_buffer().into_bytes().get(1..3),
            Some([0x33, 0x44].as_slice())
        );
    }

    #[test]
    fn mount_probe_and_unsubmitted_failure_are_owned_completions() {
        let transfer = crate::irp::lower::AlignedTransferBuffer::try_zeroed(
            core::mem::size_of::<i64>(),
            core::mem::align_of::<i64>(),
        );
        assert!(transfer.is_ok());
        let Ok(mut transfer) = transfer else {
            return;
        };
        assert_eq!(
            crate::memory::copy_exact(transfer.as_mut_slice(), &4096_i64.to_ne_bytes()),
            Ok(())
        );
        let completed = CompletedLowerIrp {
            suspended: super::control::ControlTransfer {
                command: DeviceControlCommand::Length { suspended: 77_u64 },
                transfer,
            },
            status: wdk_sys::STATUS_SUCCESS,
            information: core::mem::size_of::<i64>(),
        };
        assert!(
            matches!(completed.finish_control(), DeviceControlCompletion::Length {
            suspended: 77, result: Ok(length),
        } if length == DeviceLength::from_bytes(4096))
        );

        let request = StorageRequest::Flush {
            target: StorageTarget::Filesystem,
        };
        let completion = failed_unsubmitted_request(request, Error::DeviceIo);
        let (_, information, result) = completion.into_parts();
        assert_eq!(information, 0);
        assert_eq!(result, Err(Error::DeviceIo));
    }

    #[test]
    fn preparation_failure_preserves_both_owned_values() {
        let Some(fixture) = storage_fixture() else {
            return;
        };
        let request = StorageRequest::Flush {
            target: StorageTarget::ExternalJournal,
        };
        let result = StorageCommand::prepare(
            fixture.devices,
            StorageOrigin::Volume(VolumeIo::Mounted),
            request,
            91_u64,
        );
        assert!(result.is_err());
        let Err(error) = result else {
            return;
        };
        let (driver_error, suspended, request) = error.into_parts();
        assert_eq!(driver_error, DriverError::InvalidParameter);
        assert_eq!(suspended, 91);
        assert!(matches!(
            request,
            StorageRequest::Flush {
                target: StorageTarget::ExternalJournal
            }
        ));

        let request = StorageRequest::Flush {
            target: StorageTarget::Filesystem,
        };
        let Ok(prepared) = StorageCommand::prepare(
            fixture.devices,
            StorageOrigin::Volume(VolumeIo::Mounted),
            request,
            92_u64,
        ) else {
            return;
        };
        let (suspended, request) = prepared.into_parts();
        assert_eq!(suspended, 92);
        assert!(matches!(request, StorageRequest::Flush { .. }));
    }
}
