//! Volume information query and mutation boundary.

use alloc::boxed::Box;
use ext4_core::{Ext4VolumeLabel, VolumeGeometry};
use wdk_sys::{
    FILE_CASE_PRESERVED_NAMES, FILE_CASE_SENSITIVE_SEARCH, FILE_FS_ATTRIBUTE_INFORMATION,
    FILE_FS_DEVICE_INFORMATION, FILE_FS_FULL_SIZE_INFORMATION, FILE_FS_LABEL_INFORMATION,
    FILE_FS_SIZE_INFORMATION, FILE_FS_VOLUME_INFORMATION, FILE_SUPPORTS_EXTENDED_ATTRIBUTES,
    FILE_SUPPORTS_HARD_LINKS, FILE_SUPPORTS_REPARSE_POINTS, FILE_UNICODE_ON_DISK,
};

use crate::{
    irp::{
        IrpBufferLength, IrpCompletion, OwnedIrp, PassiveWork, PassiveWorkCompletion,
        PendingIrpLease, QueryVolumeInformationClass, SetVolumeInformationClass,
    },
    kernel::{
        operational_trace::{OperationalOutcome, OperationalPath},
        status::{DriverError, DriverResult},
        storage::{SectorSizeInformation, StorageFailureClass},
    },
    memory,
    state::{
        MountedVolumeAccess, MountedVolumeDevice, OpenedVolume, PreparedVpbLabelPublication,
        TransferSectorSize, VolumeSerialNumber,
    },
    volume_label::WindowsVolumeLabel,
    wire::{LittleEndianInput, LittleEndianOutput, WireOffset, WireRange},
};

use super::{DriverMutationPass, operation::AdmitOperationError};
use crate::irp::reactor::{
    CompletionEvent, CompletionOperation, MountedVolumeOperation, OperationTransition,
    ReactorTarget,
};
use crate::quota_control::{QuotaControl, byte_limit};

/// Ownership phase of a volume query; native work can outlive the actor's mounted-state borrow.
#[derive(Debug)]
enum VolumeQueryState {
    /// No native work has been queued.
    Ready(OwnedIrp),
    /// The referenced device transfers to a passive worker at queueing. Cancellation before
    /// queueing consumes this state; queued work drains and returns its exact native result.
    SectorSize {
        /// Retains the FILE_OBJECT and output mapping until worker completion.
        owned: OwnedIrp,
        /// Caller capacity captured before leaving actor ownership.
        length: IrpBufferLength,
    },
    /// Completion ownership has been consumed.
    Terminal,
}

/// Queries committed filesystem information or delegates blocking storage observation.
#[derive(Debug)]
struct VolumeQueryOperation {
    /// Exclusive IRP ownership and current completion protocol.
    state: VolumeQueryState,
}

/// Admits one volume query without losing completion authority on allocation failure.
/// # Errors
///
/// Returns the still-owned IRP when operation allocation fails.
pub(crate) fn query(owned: OwnedIrp) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
    memory::boxed_try_map(owned, |owned| VolumeQueryOperation {
        state: VolumeQueryState::Ready(owned),
    })
    .map(|operation| -> Box<dyn CompletionOperation> { operation })
    .map_err(|failure| {
        let (error, owned) = failure.into_parts();
        AdmitOperationError::new(error, owned)
    })
}

/// Prepared effect selected while mounted access is available.
enum VolumeQueryPlan {
    /// No blocking work is required for this class.
    Complete(IrpCompletion),
    /// Native observation holds its own lifetime authority.
    SectorSize {
        /// Native call with independently retained device lifetime.
        work: PassiveWork,
        /// Output capacity retained by the suspended IRP.
        length: IrpBufferLength,
    },
}

impl MountedVolumeOperation for VolumeQueryOperation {
    fn advance_mounted(
        mut self: Box<Self>,
        event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let state = core::mem::replace(&mut self.state, VolumeQueryState::Terminal);
        let (owned, result) = match (state, event) {
            (
                VolumeQueryState::Ready(mut owned),
                CompletionEvent::Dispatch(crate::irp::reactor::DispatchEvent::Admitted),
            ) => {
                access.operational_trace().record(
                    OperationalPath::VolumeQuery,
                    wdk_sys::STATUS_SUCCESS,
                    OperationalOutcome::Selected,
                );
                match prepare_query(owned.request(), access) {
                    Ok(VolumeQueryPlan::Complete(completion)) => (owned, Ok(completion)),
                    Ok(VolumeQueryPlan::SectorSize { work, length }) => {
                        access.operational_trace().record(
                            OperationalPath::VolumeSectorQuery,
                            wdk_sys::STATUS_SUCCESS,
                            OperationalOutcome::Selected,
                        );
                        self.state = VolumeQueryState::SectorSize { owned, length };
                        return OperationTransition::SubmitPassiveWork {
                            work,
                            suspended: self,
                        };
                    }
                    Err(error) => (owned, Err(error)),
                }
            }
            (
                VolumeQueryState::Ready(owned) | VolumeQueryState::SectorSize { owned, .. },
                CompletionEvent::Dispatch(crate::irp::reactor::DispatchEvent::CancelRequested),
            ) => (
                owned,
                Err(DriverError::from(ext4_core::Error::OperationCancelled)),
            ),
            (
                VolumeQueryState::SectorSize { mut owned, length },
                CompletionEvent::PassiveCompleted(PassiveWorkCompletion::SectorSize(result)),
            ) => {
                access
                    .operational_trace()
                    .record_result(OperationalPath::VolumeSectorQuery, &result);
                let result = result.and_then(|information| {
                    let mut request = owned.request();
                    super::file_system_control::authorize_path_handle(&mut request, access)?;
                    request.with_active(|active| {
                        let output = active.buffered_output(length)?;
                        pack_sector_size_information(&information, output)
                    })
                });
                (owned, result)
            }
            _ => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
        };
        access
            .operational_trace()
            .record_result(OperationalPath::VolumeQuery, &result);
        OperationTransition::Complete(owned.prepare_result(result))
    }

    fn record_mounted_storage_failure(
        &mut self,
        _failure: StorageFailureClass,
        _access: &mut MountedVolumeAccess<'_>,
    ) {
        crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
            .bugcheck();
    }
}

impl CompletionOperation for VolumeQueryOperation {
    fn advance(
        self: Box<Self>,
        event: CompletionEvent,
        target: &mut ReactorTarget,
    ) -> OperationTransition {
        target.with_mounted_access(|access| self.advance_mounted(event, access))
    }

    fn record_storage_failure(&mut self, failure: StorageFailureClass, target: &mut ReactorTarget) {
        target.with_mounted_access(|access| self.record_mounted_storage_failure(failure, access));
    }
}

#[expect(
    unsafe_code,
    reason = "unique IRP authority moves only through the reactor and an owned work envelope"
)]
// SAFETY: The suspended operation retains the IRP and its FILE_OBJECT; no borrowed actor state
// crosses worker execution. Every native result returns to the unique reactor completion owner.
unsafe impl Send for VolumeQueryOperation {}

/// Filesystem name exposed through `FileFsAttributeInformation`.
const FILE_SYSTEM_NAME: &[u16] = &[0x0045, 0x0058, 0x0054, 0x0034];

/// Packs committed classes or captures a referenced-device query before actor suspension.
/// # Errors
///
/// Rejects closed/dismounted handles, malformed stacks, insufficient output, or missing device
/// associations before queueing native work. Packing failures also retain sole IRP ownership.
fn prepare_query(
    mut request: PendingIrpLease<'_>,
    operations: &MountedVolumeAccess<'_>,
) -> DriverResult<VolumeQueryPlan> {
    super::file_system_control::authorize_path_handle(&mut request, operations)?;
    let stack = request.with_active(|active| active.current_stack()?.query_volume())?;
    let sector = operations.storage_route().filesystem_sector_size();
    if stack.information_class() == QueryVolumeInformationClass::SectorSize {
        if stack.length().as_usize()
            < core::mem::size_of::<wdk_sys::FILE_FS_SECTOR_SIZE_INFORMATION>()
        {
            return Err(DriverError::InfoLengthMismatch);
        }
        let query = request.with_active(|active| {
            let _output = active.buffered_output(stack.length())?;
            MountedVolumeDevice::prepare_sector_query(active.device())
        })?;
        return Ok(VolumeQueryPlan::SectorSize {
            work: PassiveWork::SectorSize {
                storage: operations.storage_access(),
                query,
                logical: sector,
            },
            length: stack.length(),
        });
    }
    request
        .with_active(|active| {
            let length = stack.length();
            let output = active.buffered_output(length)?;
            let identity = operations.volume_identity();
            let geometry = operations.volume_geometry();
            match stack.information_class() {
                QueryVolumeInformationClass::DataCopy => {
                    fixed_record_writer(output, 4)?.write_u32(WireOffset::new(0), 1)?;
                    IrpCompletion::from_usize(4)
                }
                QueryVolumeInformationClass::Volume => pack_volume_information(
                    VolumeSerialNumber::from_uuid(identity.uuid()),
                    identity.label(),
                    output,
                ),
                QueryVolumeInformationClass::Size
                | QueryVolumeInformationClass::FullSize
                | QueryVolumeInformationClass::FullSizeEx => pack_capacity(
                    stack.information_class(),
                    geometry,
                    CallerCapacity::physical(geometry),
                    sector,
                    output,
                ),
                QueryVolumeInformationClass::Device => pack_device_information(
                    operations
                        .storage_route()
                        .filesystem_control_device()
                        .volume_device_information(),
                    output,
                ),
                QueryVolumeInformationClass::Attribute => {
                    let profile = operations.mounted_profile();
                    pack_attribute_information(output, profile.access(), profile.has_user_quotas())
                }
                QueryVolumeInformationClass::Control => {
                    let profile = operations.mounted_profile();
                    pack_control_information(output, profile.access(), operations.quota_control()?)
                }
                QueryVolumeInformationClass::SectorSize => {
                    Err(DriverError::InternalInvariantViolation)
                }
            }
        })
        .map(VolumeQueryPlan::Complete)
}

/// Projects one calling UID's usable space from the same committed view as the volume counters.
/// # Errors
/// Returns stale authority, quota metadata, clock or output failures. Quota reads can suspend.
pub(crate) fn query_quota_capacity(
    mut request: PendingIrpLease<'_>,
    access: &MountedVolumeAccess<'_>,
    read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
    uid: Option<ext4_core::Ext4Uid>,
) -> DriverResult<IrpCompletion> {
    super::file_system_control::authorize_path_handle(&mut request, access)?;
    let geometry = access.volume_geometry();
    let sector = access.storage_route().filesystem_sector_size();
    let mut capacity = CallerCapacity::physical(geometry);
    if let Some(uid) = uid
        && let Some(control) = access.quota_control()?
        && control.policy.mode == ext4_core::QuotaMode::Enforce
    {
        if let Some(record) = read.quota_record(ext4_core::QuotaSubject::User(uid))? {
            let now = u64::try_from(crate::kernel::time::current_ext4_timestamp()?.seconds())
                .map_err(|_| DriverError::InvalidParameter)?;
            capacity.apply_quota(geometry, record, now)?;
        } else if let Some(limit) = control.policy.defaults.hard {
            capacity.apply_space_limit(geometry, limit, 0)?;
        }
    }
    request.with_active(|active| {
        let stack = active.current_stack()?.query_volume()?;
        pack_capacity(
            stack.information_class(),
            geometry,
            capacity,
            sector,
            active.buffered_output(stack.length())?,
        )
    })
}

/// Caller-visible capacity in the allocation-unit domain, independent of physical free space.
#[derive(Clone, Copy)]
struct CallerCapacity {
    /// Total units available to the caller under the effective limit.
    total: u64,
    /// Units available for an additional allocation.
    available: u64,
}

impl CallerCapacity {
    /// Usable geometry when there is no effective limit.
    fn physical(geometry: VolumeGeometry) -> Self {
        Self {
            total: geometry.cluster_count().as_u64(),
            available: geometry.available_cluster_count().as_u64(),
        }
    }

    /// Intersects physical capacity with the hard limit and any expired soft limit.
    /// # Errors
    /// Propagates allocation-unit conversion errors only when a limit applies. Without a hard limit
    /// or expired soft limit, capacity is unchanged.
    fn apply_quota(
        &mut self,
        geometry: VolumeGeometry,
        record: ext4_core::QuotaRecord,
        now: u64,
    ) -> DriverResult<()> {
        let expired_soft = record.space_soft_limit.filter(|_| {
            record
                .space_deadline
                .is_some_and(|deadline| now >= deadline.get())
        });
        let effective = [record.space_hard_limit, expired_soft]
            .into_iter()
            .flatten()
            .min_by_key(|limit| limit.as_u64());
        let Some(limit) = effective else {
            return Ok(());
        };
        self.apply_space_limit(geometry, limit, record.space_used.as_u64())
    }

    /// Converts the effective byte allowance to whole physical allocation units.
    /// # Errors
    /// A zero cluster width or failed conversion back to `u64` is an invariant violation. Counts
    /// are capped by the existing physical totals before narrowing; over-quota usage leaves zero
    /// available units.
    fn apply_space_limit(
        &mut self,
        geometry: VolumeGeometry,
        limit: ext4_core::QuotaBlocks,
        used_bytes: u64,
    ) -> DriverResult<()> {
        // The vfsv1 limit is wider than byte usage after scaling by 1024.
        let byte_limit = u128::from(limit.as_u64()) << 10;
        let width = u128::from(geometry.cluster_size().bytes());
        let total = byte_limit
            .checked_div(width)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let available = byte_limit
            .saturating_sub(u128::from(used_bytes))
            .checked_div(width)
            .ok_or(DriverError::InternalInvariantViolation)?;
        self.total = u64::try_from(total.min(u128::from(self.total)))
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        self.available = u64::try_from(available.min(u128::from(self.available)))
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        Ok(())
    }
}

/// Selects the capacity record without recomputing the caller's effective quota.
///
/// # Errors
/// Rejects other query classes, inconsistent geometry, unrepresentable counts or a short record.
fn pack_capacity(
    class: QueryVolumeInformationClass,
    geometry: VolumeGeometry,
    caller: CallerCapacity,
    sector: TransferSectorSize,
    output: &mut [u8],
) -> DriverResult<IrpCompletion> {
    match class {
        QueryVolumeInformationClass::Size => {
            pack_size_information(geometry, caller, sector, output)
        }
        QueryVolumeInformationClass::FullSize => {
            pack_full_size_information(geometry, caller, sector, output)
        }
        QueryVolumeInformationClass::FullSizeEx => {
            pack_full_size_information_ex(geometry, caller, sector, output)
        }
        _ => Err(DriverError::InvalidInfoClass),
    }
}

/// Completes an unchanged label or stages a change with its pending VPB publication.
/// # Errors
///
/// A live direct-volume open with `FILE_WRITE_DATA` on this mount is required even for an
/// unchanged label. Propagates label decoding, mutation staging and VPB preparation failures.
pub(crate) fn set(
    mut request: PendingIrpLease<'_>,
    operations: &MountedVolumeAccess<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
) -> DriverResult<SetVolumeResolution> {
    let (device, label) = request.with_active(|active| {
        prepare_label_change(active, operations).map(|label| (active.device(), label))
    })?;
    if operations.volume_identity().label() == label {
        return Ok(SetVolumeResolution::Complete(IrpCompletion::EMPTY));
    }
    mutation.set_volume_label(label)?;
    let publication = MountedVolumeDevice::prepare_vpb_label_publication(device, label)?;
    Ok(SetVolumeResolution::Mutation(
        PreparedVolumeLabelPublication { publication },
    ))
}

/// Confirms that the request targets this mount through an active direct-volume open.
///
/// # Errors
/// Rejects a non-volume open, a foreign mount, a stale handle or missing data-write access.
fn authorize_volume_change(
    active: &crate::irp::ActiveIrp<'_>,
    operations: &MountedVolumeAccess<'_>,
) -> DriverResult<()> {
    let current = active.current_stack()?;
    let opened = OpenedVolume::decode(current.file_object()?).map_err(|error| match error {
        DriverError::ObjectTypeMismatch => DriverError::AccessDenied,
        error => error,
    })?;
    if !operations.owns_volume(opened.volume()) {
        return Err(DriverError::InvalidDeviceRequest);
    }
    operations.authorize_handle(opened.file_object())?;
    opened.require_data_write()?;
    Ok(())
}

/// Captured privilege and a live writable handle are both required before registry admission.
/// # Errors
/// Rejects a foreign handle, wrong class, malformed settings or unavailable ledger.
pub(super) fn prepare_control(
    mut request: PendingIrpLease<'_>,
    access: &MountedVolumeAccess<'_>,
) -> DriverResult<Box<crate::quota_control::Save>> {
    request.with_active(|active| {
        authorize_volume_change(active, access)?;
        let stack = active.current_stack()?.set_volume()?;
        if stack.information_class() != SetVolumeInformationClass::Control {
            return Err(DriverError::InvalidInfoClass);
        }
        let next = decode_control_information(active.buffered_input(stack.length())?)?;
        access.prepare_quota_control(next)
    })
}

/// Reads the default quota threshold, limit and control flags from the fixed volume record.
///
/// # Errors
/// Rejects a truncated record, nonzero free-space filtering fields or unsupported quota settings.
fn decode_control_information(bytes: &[u8]) -> DriverResult<QuotaControl> {
    use wdk_sys::FILE_FS_CONTROL_INFORMATION as Control;
    if bytes.len() < core::mem::size_of::<Control>() {
        return Err(DriverError::InfoLengthMismatch);
    }
    let input = LittleEndianInput::new(bytes);
    for offset in [
        core::mem::offset_of!(Control, FreeSpaceStartFiltering),
        core::mem::offset_of!(Control, FreeSpaceThreshold),
        core::mem::offset_of!(Control, FreeSpaceStopFiltering),
    ] {
        if input.read_i64(WireOffset::new(offset))? != 0 {
            return Err(DriverError::NotSupported);
        }
    }
    QuotaControl::decode(
        input.read_i64(WireOffset::new(core::mem::offset_of!(
            Control,
            DefaultQuotaThreshold
        )))?,
        input.read_i64(WireOffset::new(core::mem::offset_of!(
            Control,
            DefaultQuotaLimit
        )))?,
        input.read_u32(WireOffset::new(core::mem::offset_of!(
            Control,
            FileSystemControlFlags
        )))?,
    )
}

/// Authorizes the direct-volume handle before interpreting any label bytes.
/// # Errors
/// Returns a handle, mount admission, write access or native input failure.
fn prepare_label_change(
    active: &crate::irp::ActiveIrp<'_>,
    operations: &MountedVolumeAccess<'_>,
) -> DriverResult<Ext4VolumeLabel> {
    authorize_volume_change(active, operations)?;
    let current = active.current_stack()?;
    let stack = current.set_volume()?;
    match stack.information_class() {
        SetVolumeInformationClass::Control => Err(DriverError::InvalidInfoClass),
        SetVolumeInformationClass::Label => {
            volume_label_from_file_fs_label(active.buffered_input(stack.length())?)
        }
    }
}

/// Result of one restartable volume-label resolve pass.
#[derive(Debug)]
pub(crate) enum SetVolumeResolution {
    /// The requested label was already committed.
    Complete(IrpCompletion),
    /// Label storage and VPB publication require journal commit.
    Mutation(PreparedVolumeLabelPublication),
}

/// Allocation-free VPB publication paired with the committed ext4 label.
#[derive(Debug)]
pub(crate) struct PreparedVolumeLabelPublication {
    /// Prevalidated mounted VPB update.
    publication: PreparedVpbLabelPublication,
}

impl PreparedVolumeLabelPublication {
    /// Publishes the pre-encoded VPB label without allocation or ordinary failure.
    pub(crate) fn publish(self) {
        self.publication.publish();
    }
}

/// Decodes a Windows label information buffer into an ext4 volume label.
/// # Errors
///
/// Returns an error when the label buffer is truncated, has odd UTF-16 byte length, or does not
/// encode as a valid UTF-8 ext4 label.
fn volume_label_from_file_fs_label(input: &[u8]) -> DriverResult<Ext4VolumeLabel> {
    let header = core::mem::offset_of!(FILE_FS_LABEL_INFORMATION, VolumeLabel);
    if input.len() < header {
        return Err(DriverError::BufferTooSmall);
    }
    let input = LittleEndianInput::new(input);
    let label_length = usize::try_from(input.read_u32(WireOffset::new(0))?)
        .map_err(|_| DriverError::InvalidParameter)?;
    if !label_length.is_multiple_of(core::mem::size_of::<u16>()) {
        return Err(DriverError::InvalidParameter);
    }
    let end = header
        .checked_add(label_length)
        .ok_or(DriverError::InvalidParameter)?;
    let label_input = input.range(WireRange::span(
        WireOffset::new(header),
        WireOffset::new(end),
    )?)?;
    let (chunks, remainder) = label_input.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(DriverError::InvalidParameter);
    }
    WindowsVolumeLabel::to_ext4(chunks.iter().copied().map(u16::from_le_bytes))
}

/// Writes the serial and full UTF-16 label length, then copies the label bytes that fit.
/// A truncated label returns a buffer-overflow completion with the initialized byte count.
///
/// # Errors
/// Returns `InfoLengthMismatch` below the eight-byte-aligned header minimum. Label
/// projection and checked length or field encoding can also fail.
fn pack_volume_information(
    serial_number: VolumeSerialNumber,
    label: Ext4VolumeLabel,
    output: &mut [u8],
) -> DriverResult<IrpCompletion> {
    let label = WindowsVolumeLabel::from_ext4(label)?;
    let header = core::mem::offset_of!(FILE_FS_VOLUME_INFORMATION, VolumeLabel);
    let label_len = usize::from(label.byte_len());
    let required = header
        .checked_add(label_len)
        .ok_or(DriverError::InvalidParameter)?;
    // Windows requires the fixed header rounded to an eight-byte boundary.
    if output.len() < header.next_multiple_of(8) {
        return Err(DriverError::InfoLengthMismatch);
    }
    let information = required.min(output.len());
    let output = output
        .get_mut(..information)
        .ok_or(DriverError::InternalInvariantViolation)?;
    output.fill(0);
    let mut writer = LittleEndianOutput::new(output);
    writer.write_bytes(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_VOLUME_INFORMATION,
            VolumeCreationTime
        )),
        0_i64.to_le_bytes().as_slice(),
    )?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_VOLUME_INFORMATION,
            VolumeSerialNumber
        )),
        serial_number.as_u32(),
    )?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_VOLUME_INFORMATION,
            VolumeLabelLength
        )),
        u32::try_from(label_len).map_err(|_| DriverError::InvalidParameter)?,
    )?;
    writer.write_u8(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_VOLUME_INFORMATION,
            SupportsObjects
        )),
        0,
    )?;

    let label_output = writer.range_mut(WireRange::span(
        WireOffset::new(header),
        WireOffset::new(information),
    )?)?;
    for (destination, byte) in label_output
        .iter_mut()
        .zip(label.units().iter().flat_map(|unit| unit.to_le_bytes()))
    {
        *destination = byte;
    }
    if information == required {
        information_length(information)
    } else {
        IrpCompletion::buffer_overflow(information)
    }
}

/// Reports caller-visible total and available units together with the cluster-to-sector ratio.
/// # Errors
///
/// Returns an error when ext4 cluster geometry cannot be represented in `FILE_FS_SIZE_INFORMATION`
/// or the output buffer is too small.
fn pack_size_information(
    geometry: VolumeGeometry,
    caller: CallerCapacity,
    sector: TransferSectorSize,
    output: &mut [u8],
) -> DriverResult<IrpCompletion> {
    let size = core::mem::size_of::<FILE_FS_SIZE_INFORMATION>();
    let mut writer = fixed_record_writer(output, size)?;
    writer.write_i64(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_SIZE_INFORMATION,
            TotalAllocationUnits
        )),
        i64::try_from(caller.total).map_err(|_| DriverError::InvalidParameter)?,
    )?;
    writer.write_i64(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_SIZE_INFORMATION,
            AvailableAllocationUnits
        )),
        i64::try_from(caller.available).map_err(|_| DriverError::InvalidParameter)?,
    )?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_SIZE_INFORMATION,
            SectorsPerAllocationUnit
        )),
        sector.sectors_per_cluster(geometry.cluster_size())?,
    )?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_SIZE_INFORMATION,
            BytesPerSector
        )),
        sector.as_u32(),
    )?;
    information_length(size)
}

/// Copies the storage device type and characteristics into `FILE_FS_DEVICE_INFORMATION`.
///
/// # Errors
/// Returns `InfoLengthMismatch` if the fixed device record will not fit.
fn pack_device_information(
    device: FILE_FS_DEVICE_INFORMATION,
    output: &mut [u8],
) -> DriverResult<IrpCompletion> {
    let size = core::mem::size_of::<FILE_FS_DEVICE_INFORMATION>();
    let mut writer = fixed_record_writer(output, size)?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_DEVICE_INFORMATION,
            DeviceType
        )),
        device.DeviceType,
    )?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_DEVICE_INFORMATION,
            Characteristics
        )),
        device.Characteristics,
    )?;
    information_length(size)
}

/// Reports caller-limited space and the full free cluster count in separate fields.
/// Unlike the extended record, actual availability here includes reserved free clusters.
///
/// # Errors
/// Rejects counts outside the signed fields, invalid sector geometry or a short fixed record.
fn pack_full_size_information(
    geometry: VolumeGeometry,
    caller: CallerCapacity,
    sector: TransferSectorSize,
    output: &mut [u8],
) -> DriverResult<IrpCompletion> {
    let total = i64::try_from(caller.total).map_err(|_| DriverError::InvalidParameter)?;
    let available = i64::try_from(caller.available).map_err(|_| DriverError::InvalidParameter)?;
    let free = i64::try_from(geometry.free_cluster_count().as_u64())
        .map_err(|_| DriverError::InvalidParameter)?;
    let size = core::mem::size_of::<FILE_FS_FULL_SIZE_INFORMATION>();
    let mut writer = fixed_record_writer(output, size)?;
    writer.write_i64(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_FULL_SIZE_INFORMATION,
            TotalAllocationUnits
        )),
        total,
    )?;
    writer.write_i64(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_FULL_SIZE_INFORMATION,
            CallerAvailableAllocationUnits
        )),
        available,
    )?;
    writer.write_i64(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_FULL_SIZE_INFORMATION,
            ActualAvailableAllocationUnits
        )),
        free,
    )?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_FULL_SIZE_INFORMATION,
            SectorsPerAllocationUnit
        )),
        sector.sectors_per_cluster(geometry.cluster_size())?,
    )?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_FULL_SIZE_INFORMATION,
            BytesPerSector
        )),
        sector.as_u32(),
    )?;
    information_length(size)
}

/// Packs the extended allocation breakdown from one committed filesystem geometry.
///
/// ext4 reserves part of its free-space pool for privileged allocation. The Windows driver
/// offers no access to that reserve. Physical availability excludes reserved units, and the
/// caller's effective quota can further reduce the caller-specific fields.
/// # Errors
/// Returns inconsistent cluster counts, unrepresentable sector geometry, or a short buffer.
fn pack_full_size_information_ex(
    geometry: VolumeGeometry,
    caller: CallerCapacity,
    sector: TransferSectorSize,
    output: &mut [u8],
) -> DriverResult<IrpCompletion> {
    use wdk_sys::FILE_FS_FULL_SIZE_INFORMATION_EX as FullSize;

    let total = geometry.cluster_count().as_u64();
    let free = geometry.free_cluster_count().as_u64();
    let available = geometry.available_cluster_count().as_u64();
    let used = total
        .checked_sub(free)
        .ok_or(DriverError::InternalInvariantViolation)?;
    let reserved = free
        .checked_sub(available)
        .ok_or(DriverError::InternalInvariantViolation)?;
    let sectors_per_cluster = sector.sectors_per_cluster(geometry.cluster_size())?;

    let size = core::mem::size_of::<FullSize>();
    let mut writer = fixed_record_writer(output, size)?;
    for (offset, value) in [
        (
            core::mem::offset_of!(FullSize, ActualTotalAllocationUnits),
            total,
        ),
        (
            core::mem::offset_of!(FullSize, ActualAvailableAllocationUnits),
            available,
        ),
        (
            core::mem::offset_of!(FullSize, CallerTotalAllocationUnits),
            caller.total,
        ),
        (
            core::mem::offset_of!(FullSize, CallerAvailableAllocationUnits),
            caller.available,
        ),
        (core::mem::offset_of!(FullSize, UsedAllocationUnits), used),
        (
            core::mem::offset_of!(FullSize, TotalReservedAllocationUnits),
            reserved,
        ),
    ] {
        writer.write_u64(WireOffset::new(offset), value)?;
    }
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(FullSize, SectorsPerAllocationUnit)),
        sectors_per_cluster,
    )?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(FullSize, BytesPerSector)),
        sector.as_u32(),
    )?;
    information_length(size)
}

/// Combines mounted feature flags with the component limit and filesystem name. A short
/// name area returns a buffer-overflow completion but still reports the full name length.
///
/// # Errors
/// Returns `InfoLengthMismatch` if the fixed header does not fit, or an error if the
/// name length or field ranges cannot be represented.
fn pack_attribute_information(
    output: &mut [u8],
    access: ext4_core::MediaAccess,
    has_user_quotas: bool,
) -> DriverResult<IrpCompletion> {
    let header = core::mem::offset_of!(FILE_FS_ATTRIBUTE_INFORMATION, FileSystemName);
    let name_len = FILE_SYSTEM_NAME
        .len()
        .checked_mul(core::mem::size_of::<u16>())
        .ok_or(DriverError::InvalidParameter)?;
    let required = header
        .checked_add(name_len)
        .ok_or(DriverError::InvalidParameter)?;
    if output.len() < header {
        return Err(DriverError::InfoLengthMismatch);
    }
    let information = required.min(output.len());
    let output = output
        .get_mut(..information)
        .ok_or(DriverError::InternalInvariantViolation)?;
    output.fill(0);
    let mut writer = LittleEndianOutput::new(output);
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_ATTRIBUTE_INFORMATION,
            FileSystemAttributes
        )),
        FILE_CASE_SENSITIVE_SEARCH
            | FILE_CASE_PRESERVED_NAMES
            | FILE_UNICODE_ON_DISK
            | wdk_sys::FILE_SUPPORTS_SPARSE_FILES
            | FILE_SUPPORTS_REPARSE_POINTS
            | FILE_SUPPORTS_EXTENDED_ATTRIBUTES
            | FILE_SUPPORTS_HARD_LINKS
            | wdk_sys::FILE_SUPPORTS_OPEN_BY_FILE_ID
            | if has_user_quotas {
                wdk_sys::FILE_VOLUME_QUOTAS
            } else {
                0
            }
            | match access {
                ext4_core::MediaAccess::ReadWrite => 0,
                ext4_core::MediaAccess::ReadOnly => wdk_sys::FILE_READ_ONLY_VOLUME,
            },
    )?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_ATTRIBUTE_INFORMATION,
            MaximumComponentNameLength
        )),
        255,
    )?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(
            FILE_FS_ATTRIBUTE_INFORMATION,
            FileSystemNameLength
        )),
        u32::try_from(name_len).map_err(|_| DriverError::InvalidParameter)?,
    )?;

    let name_output = writer.range_mut(WireRange::span(
        WireOffset::new(header),
        WireOffset::new(information),
    )?)?;
    for (destination, byte) in name_output
        .iter_mut()
        .zip(FILE_SYSTEM_NAME.iter().flat_map(|unit| unit.to_le_bytes()))
    {
        *destination = byte;
    }
    if information == required {
        information_length(information)
    } else {
        IrpCompletion::buffer_overflow(information)
    }
}

/// Reports the default quota thresholds and mount policy, not an individual user's usage.
/// A read-only mount with quota settings reports tracking rather than enforcement.
///
/// # Errors
/// Rejects a short control record or a configured limit outside the signed byte range.
fn pack_control_information(
    output: &mut [u8],
    access: ext4_core::MediaAccess,
    control: Option<QuotaControl>,
) -> DriverResult<IrpCompletion> {
    use wdk_sys::FILE_FS_CONTROL_INFORMATION as Control;
    let size = core::mem::size_of::<Control>();
    let mut writer = fixed_record_writer(output, size)?;
    let flags = control.map_or(0, |mut settings| {
        if access == ext4_core::MediaAccess::ReadOnly {
            settings.policy.mode = ext4_core::QuotaMode::Track;
        }
        settings.flags()
    });
    let defaults = control.unwrap_or_default().policy.defaults;
    writer.write_i64(
        WireOffset::new(core::mem::offset_of!(Control, DefaultQuotaThreshold)),
        byte_limit(defaults.soft)?,
    )?;
    writer.write_i64(
        WireOffset::new(core::mem::offset_of!(Control, DefaultQuotaLimit)),
        byte_limit(defaults.hard)?,
    )?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(Control, FileSystemControlFlags)),
        flags,
    )?;
    information_length(size)
}

/// Encodes logical and physical sector sizes, flags and alignment offsets as seven `ULONG`s.
/// # Errors
///
/// Returns information length mismatch for fewer than 28 output bytes.
fn pack_sector_size_information(
    information: &SectorSizeInformation,
    output: &mut [u8],
) -> DriverResult<IrpCompletion> {
    let record = information.record();
    let fields = [
        record.LogicalBytesPerSector,
        record.PhysicalBytesPerSectorForAtomicity,
        record.PhysicalBytesPerSectorForPerformance,
        record.FileSystemEffectivePhysicalBytesPerSectorForAtomicity,
        record.Flags,
        record.ByteOffsetForSectorAlignment,
        record.ByteOffsetForPartitionAlignment,
    ];
    let required = core::mem::size_of_val(&fields);
    let output = output
        .get_mut(..required)
        .ok_or(DriverError::InfoLengthMismatch)?;
    for (bytes, field) in output.as_chunks_mut::<4>().0.iter_mut().zip(fields) {
        memory::copy_exact(bytes, &field.to_le_bytes())?;
    }
    information_length(required)
}

/// Converts a byte count to `IO_STATUS_BLOCK::Information`.
/// # Errors
///
/// Returns an error when `value` cannot be represented in the IRP information field.
fn information_length(value: usize) -> DriverResult<IrpCompletion> {
    IrpCompletion::from_usize(value)
}

/// Clears one fixed-size WDK information record before its fields are encoded.
/// # Errors
///
/// Returns `InfoLengthMismatch` before clearing any bytes if the record will not fit.
fn fixed_record_writer(output: &mut [u8], size: usize) -> DriverResult<LittleEndianOutput<'_>> {
    let record = output
        .get_mut(..size)
        .ok_or(DriverError::InfoLengthMismatch)?;
    record.fill(0);
    Ok(LittleEndianOutput::new(record))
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
    use alloc::{boxed::Box, vec, vec::Vec};

    use crate::{
        irp::IrpCompletion,
        kernel::status::DriverError,
        wire::{LittleEndianInput, WireOffset},
    };

    use super::{
        pack_attribute_information, pack_control_information, pack_device_information,
        volume_label_from_file_fs_label,
    };
    use ext4_core::{Ext4VolumeLabel, FilesystemUuid};

    #[test]
    fn native_volume_information_reports_read_only_user_quota_support() -> Result<(), DriverError> {
        let mut attributes = [0_u8; 32];
        pack_attribute_information(&mut attributes, ext4_core::MediaAccess::ReadOnly, true)?;
        let writer = LittleEndianInput::new(&attributes);
        assert_ne!(
            writer.read_u32(WireOffset::new(0))? & wdk_sys::FILE_VOLUME_QUOTAS,
            0
        );
        let mut control = [0_u8; core::mem::size_of::<wdk_sys::FILE_FS_CONTROL_INFORMATION>()];
        pack_control_information(
            &mut control,
            ext4_core::MediaAccess::ReadOnly,
            Some(super::QuotaControl::default()),
        )?;
        let input = LittleEndianInput::new(&control);
        assert_eq!(input.read_i64(WireOffset::new(24))?, -1);
        assert_eq!(input.read_i64(WireOffset::new(32))?, -1);
        assert_eq!(
            input.read_u32(WireOffset::new(40))?,
            wdk_sys::FILE_VC_QUOTA_TRACK
        );
        pack_control_information(
            &mut control,
            ext4_core::MediaAccess::ReadWrite,
            Some(super::QuotaControl::default()),
        )?;
        assert_eq!(
            LittleEndianInput::new(&control).read_u32(WireOffset::new(40))?,
            wdk_sys::FILE_VC_QUOTA_ENFORCE
        );
        Ok(())
    }

    #[test]
    fn quota_control_round_trips_native_flags_and_rejects_disabling_tracking()
    -> Result<(), DriverError> {
        let mut bytes = [0; 48];
        let flags = wdk_sys::FILE_VC_QUOTA_TRACK | wdk_sys::FILE_VC_LOG_QUOTA_LIMIT;
        let policy = super::QuotaControl::decode(1024, 4096, flags)?;
        pack_control_information(&mut bytes, ext4_core::MediaAccess::ReadWrite, Some(policy))?;
        assert_eq!(super::decode_control_information(&bytes)?, policy);
        assert_eq!(
            super::decode_control_information(bytes.get(..47).unwrap_or_default()),
            Err(DriverError::InfoLengthMismatch)
        );
        let mut writer = super::LittleEndianOutput::new(&mut bytes);
        writer.write_u32(WireOffset::new(40), 0)?;
        assert_eq!(
            super::decode_control_information(&bytes),
            Err(DriverError::InvalidParameter)
        );
        assert_eq!(
            super::QuotaControl::decode(-1, -1, 3),
            Err(DriverError::InvalidParameter)
        );
        assert_eq!(
            super::QuotaControl::decode(1025, -1, flags),
            Err(DriverError::InvalidParameter)
        );
        Ok(())
    }

    /// Completes only filesystem reads; read-only noload mount must not issue media effects.
    /// # Errors
    /// Returns unexpected storage operations, target mismatches or malformed read ranges.
    fn complete_geometry_read(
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
    fn mount_fixture(filesystem: &[u8]) -> Result<Box<ext4_core::CompletedMount>, DriverError> {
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

    /// Keeps the synthetic device and backing bytes alive throughout a mounted actor turn.
    ///
    /// # Errors
    /// Propagates image I/O, device construction, mount and test-closure failures.
    #[expect(
        unsafe_code,
        reason = "the synthetic device is retained beyond the lifetime of the mounted binding"
    )]
    fn with_read_only_mount(
        test: impl FnOnce(
            &mut super::MountedVolumeAccess<'_>,
            crate::state::KernelDevice,
            &[u8],
        ) -> Result<(), DriverError>,
    ) -> Result<(), DriverError> {
        use crate::kernel::storage::{LowerStorageDevice, MountedStorage};
        use crate::state::{KernelDevice, MountedVolumeBinding};

        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tools/xtask/fixtures/journal/external-4k-v3-64.filesystem.img");
        let filesystem = std::fs::read(path).map_err(|_| DriverError::InvalidParameter)?;
        let mut device = wdk_sys::DEVICE_OBJECT {
            SectorSize: 512,
            Flags: wdk_sys::DO_DIRECT_IO,
            ..Default::default()
        };
        // SAFETY: The local device outlives the mounted binding and every request using it.
        let target = unsafe { KernelDevice::from_raw(&raw mut device) }
            .ok_or(DriverError::InvalidParameter)?;
        let length = ext4_core::DeviceLength::from_bytes(
            u64::try_from(filesystem.len()).map_err(|_| DriverError::InvalidParameter)?,
        );
        let mut catalog = crate::administration::ControlCatalog::empty();
        let mut binding = MountedVolumeBinding::from_completed_mount(
            *mount_fixture(&filesystem)?,
            MountedStorage::primary(target, LowerStorageDevice::from_device(target, length)?),
            crate::kernel::operational_trace::OperationalTrace::host_test(),
            &mut catalog.mount_directory(),
        )?;
        binding.with_access(|access| test(access, target, &filesystem))
    }

    #[test]
    fn read_only_open_retains_drain_ownership_across_committed_metadata_reads()
    -> Result<(), DriverError> {
        use ext4_core::{
            CommittedReadPass, DirectoryNodeId, MutationResolveOperation,
            MutationResolveTransition, StorageEvent,
        };
        with_read_only_mount(|access, _target, filesystem| {
            let denied = DriverError::from(ext4_core::Error::ReadOnlyFilesystem);
            assert_eq!(access.admit_mutation().err(), Some(denied));
            assert!(access.publication_is_idle());
            let (_ticket, activity) = access.admit_read_only_open()?;
            let epoch = access.acquire_epoch()?;
            let mut crypto = access.new_crypto_operation()?;
            let mut operation = MutationResolveOperation::new(access.mounted_profile());
            let mut event = StorageEvent::Admitted;
            loop {
                assert!(!access.publication_is_idle());
                assert!(access.is_current_epoch(&epoch));
                let mut ready = operation.accept(event)?;
                let result = access.with_metadata_cache(|cache, access| {
                    access.authorize_create()?;
                    let context = access.committed_open_context(cache.access(epoch.epoch()))?;
                    Ok::<_, DriverError>(ready.with_committed_open(
                        context,
                        &mut crypto,
                        |pass| pass.load_directory(DirectoryNodeId::ROOT),
                    )?)
                })?;
                match result {
                    Ok(root) => {
                        assert_eq!(root.id(), DirectoryNodeId::ROOT);
                        break;
                    }
                    Err(ext4_core::Error::OperationSuspended) => {
                        let MutationResolveTransition::SubmitLower { request, suspended } =
                            ready.finish(Err(ext4_core::Error::OperationSuspended))
                        else {
                            return Err(DriverError::InternalInvariantViolation);
                        };
                        event = StorageEvent::StorageCompleted(complete_geometry_read(
                            request, filesystem,
                        )?);
                        operation = suspended;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            drop(epoch);
            drop(activity);
            assert!(access.publication_is_idle());
            assert_eq!(access.admit_mutation().err(), Some(denied));
            Ok(())
        })
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the native fixtures and pinned volume outlive each synchronous IRP view"
    )]
    fn label_change_requires_a_writable_direct_volume_open() -> Result<(), DriverError> {
        use crate::state::{OpenedVolumeHandle, RawVolumeAccess};

        with_read_only_mount(|access, target, _filesystem| {
            let owner = access.file_object_owner();
            // SAFETY: The mounted access retains this exact pinned volume and its stream.
            let volume = unsafe { owner.as_ref() };
            let mut input = label_information_bytes(b"EXT4");
            let label = Ext4VolumeLabel::new(b"EXT4")?;
            for (flags, rights, expected) in [
                (0, RawVolumeAccess::Write, Err(DriverError::AccessDenied)),
                (
                    wdk_sys::FO_VOLUME_OPEN,
                    RawVolumeAccess::Read,
                    Err(DriverError::AccessDenied),
                ),
                (wdk_sys::FO_VOLUME_OPEN, RawVolumeAccess::Write, Ok(label)),
            ] {
                let mut handle = OpenedVolumeHandle::new(rights);
                let mut file = wdk_sys::FILE_OBJECT {
                    FsContext: volume.stream_header().as_ptr(),
                    FsContext2: (&raw mut handle).cast(),
                    SectionObjectPointer: volume.stream_section_objects()?.as_ptr(),
                    Flags: flags,
                    ..Default::default()
                };
                let mut stack = wdk_sys::IO_STACK_LOCATION {
                    MajorFunction: wdk_sys::IRP_MJ_SET_VOLUME_INFORMATION
                        .try_into()
                        .map_err(|_| DriverError::InvalidParameter)?,
                    FileObject: &raw mut file,
                    ..Default::default()
                };
                stack.Parameters.SetVolume =
                    wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_14 {
                        Length: u32::try_from(input.len())
                            .map_err(|_| DriverError::InvalidParameter)?,
                        FsInformationClass: wdk_sys::_FSINFOCLASS::FileFsLabelInformation,
                        ..Default::default()
                    };
                let mut irp = wdk_sys::IRP::default();
                irp.AssociatedIrp.SystemBuffer = input.as_mut_ptr().cast();
                irp.Tail
                    .Overlay
                    .__bindgen_anon_2
                    .__bindgen_anon_1
                    .CurrentStackLocation = &raw mut stack;
                // SAFETY: The IRP, FILE_OBJECT, buffer and native stack remain live for the test.
                let mut received =
                    unsafe { crate::irp::ReceivedIrp::decode(target.as_ptr(), &raw mut irp) }?;
                assert_eq!(
                    received.with_active(|active| super::prepare_label_change(active, access)),
                    expected
                );
            }
            Ok(())
        })
    }

    #[test]
    fn size_information_distinguishes_reserved_and_physical_free_space() -> Result<(), DriverError>
    {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tools/xtask/fixtures/journal/external-4k-v3-64.filesystem.img");
        let filesystem = std::fs::read(path).map_err(|_| DriverError::InvalidParameter)?;
        let disk = LittleEndianInput::new(&filesystem);
        let reserved = u64::from(disk.read_u32(WireOffset::new(1032))?)
            | (u64::from(disk.read_u32(WireOffset::new(1364))?) << 32);
        let free = u64::from(disk.read_u32(WireOffset::new(1036))?)
            | (u64::from(disk.read_u32(WireOffset::new(1368))?) << 32);
        let available = free
            .checked_sub(reserved)
            .ok_or(DriverError::InvalidParameter)?;
        assert!(reserved > 0);
        let geometry = mount_fixture(&filesystem)?.into_parts().1.geometry();
        assert_eq!(geometry.cluster_size().bytes(), 4096);
        let caller = super::CallerCapacity::physical(geometry);
        let sector = crate::state::TransferSectorSize::from_bytes(512)?;
        let mut size = [0xA5; 24];
        assert_eq!(
            super::pack_size_information(geometry, caller, sector, &mut size)?,
            IrpCompletion::from_usize(24)?
        );
        let record = LittleEndianInput::new(&size);
        assert_eq!(record.read_u64(WireOffset::new(8))?, available);
        assert_eq!(record.read_u32(WireOffset::new(16))?, 8);
        assert_eq!(record.read_u32(WireOffset::new(20))?, 512);
        let mut full = [0xA5; 32];
        assert_eq!(
            super::pack_full_size_information(geometry, caller, sector, &mut full)?,
            IrpCompletion::from_usize(32)?
        );
        let record = LittleEndianInput::new(&full);
        assert_eq!(record.read_u64(WireOffset::new(8))?, available);
        assert_eq!(record.read_u64(WireOffset::new(16))?, free);
        assert_eq!(record.read_u32(WireOffset::new(24))?, 8);
        assert_eq!(record.read_u32(WireOffset::new(28))?, 512);
        let total = u64::from(disk.read_u32(WireOffset::new(1028))?)
            | (u64::from(disk.read_u32(WireOffset::new(1360))?) << 32);
        assert_eq!(disk.read_u32(WireOffset::new(1044))?, 0);
        let used = total
            .checked_sub(free)
            .ok_or(DriverError::InvalidParameter)?;
        let mut extended = [0xA5; 104];
        assert_eq!(
            super::pack_full_size_information_ex(geometry, caller, sector, &mut extended)?,
            IrpCompletion::from_usize(96)?
        );
        let reply = LittleEndianInput::new(&extended);
        for (offset, expected) in [
            (0, total),
            (8, available),
            (16, 0),
            (24, total),
            (32, available),
            (40, 0),
            (48, used),
            (56, reserved),
            (64, 0),
            (72, 0),
            (80, 0),
        ] {
            assert_eq!(reply.read_u64(WireOffset::new(offset))?, expected);
        }
        assert_eq!(reply.read_u32(WireOffset::new(88))?, 8);
        assert_eq!(reply.read_u32(WireOffset::new(92))?, 512);
        assert_eq!(extended.get(96..), Some([0xA5; 8].as_slice()));

        let mut short_extended = [0xA5; 95];
        assert_eq!(
            super::pack_full_size_information_ex(geometry, caller, sector, &mut short_extended),
            Err(DriverError::InfoLengthMismatch)
        );
        assert_eq!(short_extended, [0xA5; 95]);
        let mut short_size = [0xA5; 23];
        assert_eq!(
            super::pack_size_information(geometry, caller, sector, &mut short_size),
            Err(DriverError::InfoLengthMismatch)
        );
        assert_eq!(short_size, [0xA5; 23]);
        let mut short_full = [0xA5; 31];
        assert_eq!(
            super::pack_full_size_information(geometry, caller, sector, &mut short_full),
            Err(DriverError::InfoLengthMismatch)
        );
        assert_eq!(short_full, [0xA5; 31]);

        let mut limited = caller;
        let limit =
            core::num::NonZeroU64::new(40).ok_or(DriverError::InternalInvariantViolation)?;
        limited.apply_space_limit(
            geometry,
            ext4_core::QuotaBlocks::from_nonzero_kib(limit),
            21 * 1024,
        )?;
        super::pack_size_information(geometry, limited, sector, &mut size)?;
        let record = LittleEndianInput::new(&size);
        assert_eq!(record.read_u64(WireOffset::new(0))?, 10);
        assert_eq!(record.read_u64(WireOffset::new(8))?, 4);
        super::pack_full_size_information(geometry, limited, sector, &mut full)?;
        let record = LittleEndianInput::new(&full);
        assert_eq!(record.read_u64(WireOffset::new(0))?, 10);
        assert_eq!(record.read_u64(WireOffset::new(8))?, 4);
        assert_eq!(record.read_u64(WireOffset::new(16))?, free);
        super::pack_full_size_information_ex(geometry, limited, sector, &mut extended)?;
        let record = LittleEndianInput::new(&extended);
        assert_eq!(record.read_u64(WireOffset::new(0))?, total);
        assert_eq!(record.read_u64(WireOffset::new(8))?, available);
        assert_eq!(record.read_u64(WireOffset::new(24))?, 10);
        assert_eq!(record.read_u64(WireOffset::new(32))?, 4);
        Ok(())
    }

    #[test]
    fn volume_information_returns_fixed_fields_and_label_prefixes() -> Result<(), DriverError> {
        let label = Ext4VolumeLabel::new(b"EXT4LAB")?;
        let serial = crate::state::VolumeSerialNumber::from_uuid(FilesystemUuid::from_bytes([
            0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]));
        let mut complete = [0xA5; 40];
        assert_eq!(
            super::pack_volume_information(serial, label, &mut complete)?,
            IrpCompletion::from_usize(32)?
        );
        let fields = LittleEndianInput::new(&complete);
        assert_eq!(fields.read_u32(WireOffset::new(8))?, 0x12345678);
        assert_eq!(fields.read_u32(WireOffset::new(12))?, 14);
        assert_eq!(
            complete.get(18..32),
            Some(
                [
                    b'E', 0, b'X', 0, b'T', 0, b'4', 0, b'L', 0, b'A', 0, b'B', 0
                ]
                .as_slice()
            )
        );
        assert_eq!(complete.get(32..), Some([0xA5; 8].as_slice()));
        for length in [24, 25, 31, 32] {
            let mut output = vec![0xA5; length];
            let expected = if length < 32 {
                IrpCompletion::buffer_overflow(length)?
            } else {
                IrpCompletion::from_usize(32)?
            };
            assert_eq!(
                super::pack_volume_information(serial, label, &mut output)?,
                expected
            );
            assert_eq!(complete.get(..length), Some(output.as_slice()));
        }
        let mut missing_header = [0xA5; 23];
        assert_eq!(
            super::pack_volume_information(serial, label, &mut missing_header),
            Err(DriverError::InfoLengthMismatch)
        );
        assert_eq!(missing_header, [0xA5; 23]);
        Ok(())
    }

    #[test]
    fn sector_information_preserves_physical_geometry_and_unknown_offsets()
    -> Result<(), DriverError> {
        for (logical, physical, performance) in [(512, 4096, 65536), (4096, 4096, 4096)] {
            let information = super::SectorSizeInformation::from_record(
                wdk_sys::FILE_FS_SECTOR_SIZE_INFORMATION {
                    LogicalBytesPerSector: logical,
                    PhysicalBytesPerSectorForAtomicity: physical,
                    PhysicalBytesPerSectorForPerformance: performance,
                    FileSystemEffectivePhysicalBytesPerSectorForAtomicity: 0,
                    Flags: 0x0C,
                    ByteOffsetForSectorAlignment: u32::MAX,
                    ByteOffsetForPartitionAlignment: u32::MAX,
                },
                crate::state::TransferSectorSize::from_bytes(logical)?,
            )?;
            let mut output = [0xA5_u8; 32];
            assert_eq!(
                super::pack_sector_size_information(&information, &mut output)?,
                IrpCompletion::from_usize(28)?
            );
            let input = LittleEndianInput::new(&output);
            for (offset, value) in [
                (0, logical),
                (4, physical),
                (8, performance),
                (12, logical),
                (16, 0x0C),
                (20, u32::MAX),
                (24, u32::MAX),
            ] {
                assert_eq!(input.read_u32(WireOffset::new(offset))?, value);
            }
            assert_eq!(output.get(28..), Some([0xA5; 4].as_slice()));
            let mut short = [0xA5; 27];
            assert_eq!(
                super::pack_sector_size_information(&information, &mut short),
                Err(DriverError::InfoLengthMismatch)
            );
            assert_eq!(short, [0xA5; 27]);
        }
        Ok(())
    }

    #[test]
    fn file_fs_label_information_decodes_utf16_as_utf8() {
        let input = label_information_bytes(b"EXT4");
        let label = volume_label_from_file_fs_label(input.as_slice());
        assert!(label.is_ok());
        if let Ok(label) = label {
            assert_eq!(label.bytes(), b"EXT4");
        }
        let units: Vec<u16> = "ラベル".encode_utf16().collect();
        let label = volume_label_from_file_fs_label(&label_information_units(&units));
        assert!(label.is_ok());
        if let Ok(label) = label {
            assert_eq!(label.bytes(), "ラベル".as_bytes());
        }
    }

    #[test]
    fn file_fs_label_information_rejects_odd_label_byte_length() {
        let input = vec![1, 0, 0, 0, b'E'];
        assert_eq!(
            volume_label_from_file_fs_label(input.as_slice()),
            Err(DriverError::InvalidParameter)
        );
    }

    #[test]
    fn file_fs_label_information_rejects_unpaired_surrogate() {
        let input = vec![2, 0, 0, 0, 0x00, 0xD8];
        assert_eq!(
            volume_label_from_file_fs_label(input.as_slice()),
            Err(DriverError::InvalidParameter)
        );
    }

    #[test]
    fn file_fs_label_information_rejects_ext4_invalid_label() {
        let input = label_information_bytes(&[0]);
        assert_eq!(
            volume_label_from_file_fs_label(input.as_slice()),
            Err(DriverError::InvalidParameter)
        );
    }

    #[test]
    fn generated_file_fs_labels_obey_utf16_and_ext4_boundaries() {
        let maximum_plus_one = Ext4VolumeLabel::MAX_BYTES.checked_add(1);
        assert!(maximum_plus_one.is_some());
        let Some(maximum_plus_one) = maximum_plus_one else {
            return;
        };
        for length in 0..=maximum_plus_one {
            let label = vec![b'A'; length];
            assert_eq!(
                volume_label_from_file_fs_label(&label_information_bytes(&label)).is_ok(),
                length <= Ext4VolumeLabel::MAX_BYTES
            );
        }

        for unit in (1..=u16::from(u8::MAX)).chain([0x0100, 0xd7ff, 0xe000, 0xffff]) {
            let decoded = volume_label_from_file_fs_label(&label_information_units(&[unit]));
            let expected = char::from_u32(u32::from(unit));
            assert!(expected.is_some());
            if let (Ok(decoded), Some(expected)) = (decoded, expected) {
                let mut encoded = [0_u8; 4];
                assert_eq!(
                    decoded.bytes(),
                    expected.encode_utf8(&mut encoded).as_bytes()
                );
            } else {
                assert!(decoded.is_ok());
            }
        }

        for unit in [0xd800_u16, 0xdbff, 0xdc00, 0xdfff] {
            assert_eq!(
                volume_label_from_file_fs_label(&label_information_units(&[unit])),
                Err(DriverError::InvalidParameter)
            );
        }

        for odd_length in (1_u32..=33).step_by(2) {
            let mut input = label_information_bytes(b"0123456789abcdef");
            let mut output = crate::wire::LittleEndianOutput::new(input.as_mut_slice());
            assert_eq!(output.write_u32(WireOffset::new(0), odd_length), Ok(()));
            assert_eq!(
                volume_label_from_file_fs_label(input.as_slice()),
                Err(DriverError::InvalidParameter)
            );
        }
    }

    #[test]
    fn device_information_preserves_underlying_media_characteristics() {
        let mut buffer = vec![0xA5; core::mem::size_of::<wdk_sys::FILE_FS_DEVICE_INFORMATION>()];
        let written = pack_device_information(
            wdk_sys::FILE_FS_DEVICE_INFORMATION {
                DeviceType: wdk_sys::FILE_DEVICE_DISK,
                Characteristics: wdk_sys::FILE_REMOVABLE_MEDIA | wdk_sys::FILE_READ_ONLY_DEVICE,
            },
            buffer.as_mut_slice(),
        );
        assert!(written.is_ok());
        if let Ok(written) = written {
            assert_eq!(IrpCompletion::from_usize(buffer.len()), Ok(written));
            let output = LittleEndianInput::new(buffer.as_slice());
            assert_eq!(
                output.read_u32(WireOffset::new(0)),
                Ok(wdk_sys::FILE_DEVICE_DISK)
            );
            assert_eq!(
                output.read_u32(WireOffset::new(4)),
                Ok(wdk_sys::FILE_REMOVABLE_MEDIA | wdk_sys::FILE_READ_ONLY_DEVICE)
            );
            assert!(buffer.iter().all(|byte| *byte != 0xA5));
        }
    }

    #[test]
    fn attribute_information_reports_read_only_media() {
        let mut buffer = [0; 128];
        assert!(
            pack_attribute_information(&mut buffer, ext4_core::MediaAccess::ReadOnly, false)
                .is_ok()
        );
        let attributes = LittleEndianInput::new(&buffer).read_u32(WireOffset::new(
            core::mem::offset_of!(wdk_sys::FILE_FS_ATTRIBUTE_INFORMATION, FileSystemAttributes),
        ));
        assert!(matches!(attributes, Ok(flags) if flags & wdk_sys::FILE_READ_ONLY_VOLUME != 0));
    }

    #[test]
    fn attribute_information_reports_ext4_hard_links_and_file_id_opens() {
        let mut buffer = vec![0xA5; 128];
        let written = pack_attribute_information(
            buffer.as_mut_slice(),
            ext4_core::MediaAccess::ReadWrite,
            false,
        );
        assert_eq!(written, IrpCompletion::from_usize(20));
        let attributes = LittleEndianInput::new(buffer.as_slice()).read_u32(WireOffset::new(
            core::mem::offset_of!(wdk_sys::FILE_FS_ATTRIBUTE_INFORMATION, FileSystemAttributes),
        ));
        assert!(attributes.is_ok());
        if let Ok(attributes) = attributes {
            assert_ne!(attributes & wdk_sys::FILE_SUPPORTS_HARD_LINKS, 0);
            assert_ne!(attributes & wdk_sys::FILE_SUPPORTS_OPEN_BY_FILE_ID, 0);
        }
        assert_eq!(
            LittleEndianInput::new(buffer.as_slice()).read_u32(WireOffset::new(8)),
            Ok(8)
        );
        assert_eq!(
            buffer.get(12..20),
            Some([b'E', 0, b'X', 0, b'T', 0, b'4', 0].as_slice())
        );
        let prefix = buffer.get(..20);
        let tail = buffer.get(20..);
        assert!(prefix.is_some_and(|bytes| bytes.iter().all(|byte| *byte != 0xA5)));
        assert!(tail.is_some_and(|bytes| bytes.iter().all(|byte| *byte == 0xA5)));

        let mut exact = [0xA5; 20];
        assert_eq!(
            pack_attribute_information(&mut exact, ext4_core::MediaAccess::ReadWrite, false),
            IrpCompletion::from_usize(20)
        );
        assert_eq!(buffer.get(..20), Some(exact.as_slice()));

        let mut short = [0xA5; 19];
        assert_eq!(
            pack_attribute_information(&mut short, ext4_core::MediaAccess::ReadWrite, false),
            IrpCompletion::buffer_overflow(19)
        );
        assert_eq!(buffer.get(..19), Some(short.as_slice()));
        let mut header_only = [0xA5; 12];
        assert_eq!(
            pack_attribute_information(&mut header_only, ext4_core::MediaAccess::ReadWrite, false),
            IrpCompletion::buffer_overflow(12)
        );
        assert_eq!(buffer.get(..12), Some(header_only.as_slice()));
        let mut missing_header = [0xA5; 11];
        assert_eq!(
            pack_attribute_information(
                &mut missing_header,
                ext4_core::MediaAccess::ReadWrite,
                false
            ),
            Err(DriverError::InfoLengthMismatch)
        );
        assert_eq!(missing_header, [0xA5; 11]);
    }

    /// Builds FILE_FS_LABEL_INFORMATION by widening each byte to one UTF-16 unit, not by
    /// decoding a UTF-8 string.
    /// # Panics
    ///
    /// Panics if doubling the byte count overflows `usize` or the widened length exceeds
    /// the `u32` length field.
    fn label_information_bytes(label: &[u8]) -> alloc::vec::Vec<u8> {
        let label_bytes = label.len().checked_mul(2);
        assert!(label_bytes.is_some());
        let Some(label_bytes) = label_bytes else {
            return Vec::new();
        };
        let mut input = Vec::new();
        let label_len = u32::try_from(label_bytes);
        assert!(label_len.is_ok());
        if let Ok(label_len) = label_len {
            input.extend_from_slice(label_len.to_le_bytes().as_slice());
            for byte in label {
                input.extend_from_slice(u16::from(*byte).to_le_bytes().as_slice());
            }
        }
        input
    }

    /// Builds a FILE_FS_LABEL_INFORMATION byte image from raw UTF-16 units.
    /// # Panics
    ///
    /// Panics if the UTF-16 byte count overflows `usize` or the `u32` length field.
    fn label_information_units(units: &[u16]) -> alloc::vec::Vec<u8> {
        let label_bytes = units.len().checked_mul(core::mem::size_of::<u16>());
        assert!(label_bytes.is_some());
        let Some(label_bytes) = label_bytes else {
            return Vec::new();
        };
        let label_len = u32::try_from(label_bytes);
        assert!(label_len.is_ok());
        let Ok(label_len) = label_len else {
            return Vec::new();
        };
        let mut input = Vec::new();
        input.extend_from_slice(label_len.to_le_bytes().as_slice());
        for unit in units {
            input.extend_from_slice(unit.to_le_bytes().as_slice());
        }
        input
    }
}
