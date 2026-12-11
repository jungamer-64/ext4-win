//! Requests completed within a single mounted reactor transition.

use super::*;

/// Synchronous request kinds that require no lower-storage state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ImmediateRequestKind {
    /// Persistent filesystem-check health from the current committed superblock.
    IsVolumeDirty,
    /// FILE_OBJECT-owned movement protection with captured optional volume reference.
    MarkHandle,
    /// Counted Windows pathname validation without namespace mutation.
    IsPathnameValid,
    /// Privileged allocation-origin query, with requestor authority sealed before queueing.
    GetRetrievalPointerBase,
    /// Cc notification of already initialized data, including after handle cleanup.
    AdvanceValidDataLength,
    /// Explicit VDL assignment using initial-open privilege authority.
    ValidDataLength,
    /// Mounted ext4 UUID independent of a Windows volume path.
    QueryVolumeIdentity,
    /// Declared format bits and immutable session media policy from one committed view.
    QueryFeatures,
    /// Fscrypt key-status query from the committed epoch snapshot.
    GetEncryptionKeyStatus,
    /// Native set-quota request subject to the mounted ledger's write authority.
    SetQuota,
}

/// Explicit state of one immediate top-level operation.
#[derive(Debug)]
enum ImmediateOperationState {
    /// IRP is available for its sole admitted event.
    Ready(OwnedIrp),
    /// IRP completion was consumed.
    Terminal,
}

/// One request that completes in a single reactor transition.
#[derive(Debug)]
struct ImmediateRequestOperation {
    /// Concrete request semantics.
    kind: ImmediateRequestKind,
    /// Explicit ownership phase.
    state: ImmediateOperationState,
}

impl ImmediateRequestOperation {
    /// Allocates an immediate operation without losing IRP completion authority on OOM.
    /// # Errors
    ///
    /// Returns the still-owned IRP when operation storage cannot be allocated.
    fn try_new(
        owned: OwnedIrp,
        kind: ImmediateRequestKind,
    ) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
        match memory::boxed_try_map(owned, |owned| Self {
            kind,
            state: ImmediateOperationState::Ready(owned),
        }) {
            Ok(operation) => Ok(operation),
            Err(error) => {
                let (error, owned) = error.into_parts();
                Err(AdmitOperationError::new(error, owned))
            }
        }
    }
}

impl MountedVolumeOperation for ImmediateRequestOperation {
    fn advance_mounted(
        mut self: Box<Self>,
        event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let event = event.into_core();
        let state = core::mem::replace(&mut self.state, ImmediateOperationState::Terminal);
        let ImmediateOperationState::Ready(mut owned) = state else {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        };
        let result = match event {
            OperationEvent::Admitted => match self.kind {
                ImmediateRequestKind::SetQuota => {
                    crate::request::quota::set(owned.request(), access)
                }
                ImmediateRequestKind::MarkHandle => {
                    crate::request::cluster_control::mark_handle(owned.request(), access)
                }
                ImmediateRequestKind::IsVolumeDirty => {
                    crate::request::volume_health::query(owned.request(), access)
                }
                ImmediateRequestKind::IsPathnameValid => {
                    let mut request = owned.request();
                    crate::request::file_system_control::authorize_path_handle(&mut request, access)
                        .and_then(|()| crate::request::fsctl::is_pathname_valid(request))
                }
                ImmediateRequestKind::GetRetrievalPointerBase => (|| {
                    let origin = access.volume_geometry().allocation_start()?.get();
                    let sector =
                        u64::from(access.storage_route().filesystem_sector_size().as_u32());
                    let base = origin
                        .checked_div(sector)
                        .filter(|_| origin.is_multiple_of(sector))
                        .ok_or(DriverError::NotSupported)?;
                    let base = i64::try_from(base).map_err(|_| DriverError::InvalidParameter)?;
                    owned.request().with_active(|active| {
                        let current = active.current_stack()?;
                        let opened = crate::state::OpenedVolume::decode(current.file_object()?)?;
                        if !access.owns_volume(opened.volume()) {
                            return Err(DriverError::InvalidDeviceRequest);
                        }
                        access.authorize_handle(opened.file_object())?;
                        let control = current.file_system_control()?;
                        if !control.input_buffer_length().is_empty() {
                            return Err(DriverError::InvalidParameter);
                        }
                        let output =
                            active.buffered_output(control.output_buffer_length().prefix(8)?)?;
                        crate::wire::LittleEndianOutput::new(output)
                            .write_i64(crate::wire::WireOffset::new(0), base)?;
                        IrpCompletion::from_usize(8)
                    })
                })(),
                ImmediateRequestKind::AdvanceValidDataLength => {
                    crate::request::file_info::advance_valid_data_length(owned.request())
                }
                ImmediateRequestKind::ValidDataLength => {
                    crate::request::file_info::set_valid_data_length(owned.request())
                }
                ImmediateRequestKind::QueryVolumeIdentity => {
                    owned.request().with_active(|active| {
                        let stack = active.current_stack()?.file_system_control()?;
                        if !stack.input_buffer_length().is_empty() {
                            return Err(DriverError::InvalidParameter);
                        }
                        let output =
                            active.buffered_output(stack.output_buffer_length().prefix(16)?)?;
                        output
                            .iter_mut()
                            .zip(access.volume_identity().uuid().bytes())
                            .for_each(|(target, value)| *target = value);
                        Ok(IrpCompletion::with_information(
                            crate::irp::InformationLength::from_usize(16)?,
                        ))
                    })
                }
                ImmediateRequestKind::QueryFeatures => (|| {
                    crate::request::file_system_control::authorize_path_handle(
                        &mut owned.request(),
                        access,
                    )?;
                    let epoch = access.acquire_epoch()?;
                    let bytes = ext4_control::FeaturesState {
                        uuid: epoch.epoch().identity().uuid(),
                        admitted_access: match access.mounted_profile().access() {
                            ext4_core::MediaAccess::ReadWrite => {
                                ext4_control::AccessMode::ReadWrite
                            }
                            ext4_core::MediaAccess::ReadOnly => ext4_control::AccessMode::ReadOnly,
                        },
                        declared: epoch.epoch().features(),
                    }
                    .encode();
                    owned.request().with_active(|active| {
                        let control = active.current_stack()?.file_system_control()?;
                        if !control.input_buffer_length().is_empty() {
                            return Err(DriverError::InvalidParameter);
                        }
                        let output = active.buffered_output(
                            control
                                .output_buffer_length()
                                .prefix(ext4_control::FEATURES_REPLY_BYTES)?,
                        )?;
                        memory::copy_exact(output, &bytes)?;
                        Ok(IrpCompletion::with_information(
                            crate::irp::InformationLength::from_usize(
                                ext4_control::FEATURES_REPLY_BYTES,
                            )?,
                        ))
                    })
                })(),
                ImmediateRequestKind::GetEncryptionKeyStatus => (|| {
                    let mut request = owned.request();
                    crate::request::file_system_control::authorize_path_handle(
                        &mut request,
                        access,
                    )?;
                    let stack = request
                        .with_active(|active| active.current_stack()?.file_system_control())?;
                    crate::request::fsctl::get_encryption_key_status(&mut request, stack, access)
                })(),
            },
            OperationEvent::CancelRequested => Err(DriverError::from(Error::OperationCancelled)),
            OperationEvent::TimerElapsed
            | OperationEvent::StorageCompleted(_)
            | OperationEvent::DeviceWriteAccessCompleted(_)
            | OperationEvent::DeviceLengthCompleted(_)
            | OperationEvent::IntentGranted(_)
            | OperationEvent::CommitGranted(_)
            | OperationEvent::VisibilityGranted(_)
            | OperationEvent::CheckpointGranted(_) => Err(DriverError::InternalInvariantViolation),
        };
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

#[expect(
    unsafe_code,
    reason = "the immediate operation's unique IRP authority moves only on the reactor thread"
)]
// SAFETY: Unique IRP authority is moved only by the reactor thread.
unsafe impl Send for ImmediateRequestOperation {}

impl_mounted_operation_adapter!(ImmediateRequestOperation);

/// Allocates one concrete single-transition operation.
/// # Errors
///
/// Returns the still-owned IRP when immediate operation allocation fails.
pub(crate) fn immediate(
    owned: OwnedIrp,
    kind: ImmediateRequestKind,
) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
    ImmediateRequestOperation::try_new(owned, kind)
}
