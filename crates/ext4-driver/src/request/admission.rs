//! Actor admission from a retained IRP. Device selection precedes operation construction.
//! Only handle identity and ordering cross the boundary into the scheduler.

use super::operation::{
    self, AdmitOperationError, ImmediateRequestKind, MutationRequestKind, ReadRequestKind,
};
use crate::{
    irp::{
        ActorRequest, ExecutionClass, FinalizationPool, FinalizationRequest, OwnedIrp,
        PreparedDirectoryControl, PreparedFsControl, PreparedOplockControl, PreparedRequest,
        PreparedSetInformation,
        reactor::{
            AdmittedOperation, CompletionOperation, HandleOperationLane, OperationAdmission,
            ReactorTarget, StreamId,
        },
    },
    kernel::{
        operational_trace::OperationalTrace,
        status::{DriverError, DriverResult},
    },
    state::{
        HandleLifecycleState, MountedVolumeAccess, MountedVolumeDevice, OpenedFileObject,
        RawVolumeOperationKind,
    },
};
use alloc::boxed::Box;

/// Only the IRP and its ordering identity survive the wait. Ticket, epoch, key exclusion
/// and mutation activity are acquired together on the granted turn.
#[derive(Debug)]
pub(crate) struct OrderedMutation {
    /// Original captured request and cancellation owner.
    pub(crate) owned: OwnedIrp,
    /// Operation selected by the issuing thread's captures.
    pub(crate) kind: MutationRequestKind,
    /// Identity kept live by the IRP until terminal completion.
    pub(crate) file_object: crate::state::KernelFileObject,
}

/// Work the scheduler owns after admission.
#[derive(Debug)]
pub(crate) enum AdmittedRequest {
    /// The scheduler must grant this handle before filesystem admission.
    OrderedMutation(OrderedMutation),
    /// An opened handle or device request retains its operation and scheduler lane.
    Operation(AdmittedOperation),
}

/// Finalization bypasses snapshot, storage and media admission so a failed volume cannot strand a FILE_OBJECT.
/// # Errors
/// Selection failures return the original completion owner.
pub(crate) fn admit_owned(
    owned: OwnedIrp,
    target: &mut ReactorTarget,
    trace: OperationalTrace,
    finalization: &mut FinalizationPool,
) -> Result<AdmittedRequest, AdmitOperationError> {
    let request = match owned.actor_request() {
        ActorRequest::Finalize(kind) => return finalize(owned, kind, finalization),
        ActorRequest::Captured(request) => request,
    };
    match target {
        ReactorTarget::ControlDevice(catalog) => {
            let operation = match request {
                PreparedRequest::Administration(_) => {
                    super::administration_control::admit(owned, catalog)
                }
                PreparedRequest::Mount(Ok(mount)) => {
                    let mount = *mount;
                    operation::mount(owned, mount, trace)
                }
                PreparedRequest::Mount(Err(error)) => Err(AdmitOperationError::new(*error, owned)),
                _ => Err(AdmitOperationError::new(
                    DriverError::InvalidDeviceRequest,
                    owned,
                )),
            }?;
            Ok(AdmittedRequest::device(operation))
        }
        ReactorTarget::MountedVolume(binding) => {
            binding.with_access(|access| admit_mounted(owned, access))
        }
    }
}

/// The reserve is already owned when the CCB gate closes. Only infallible moves remain
/// after publication. No context pointer can escape the active IRP borrow.
/// # Errors
/// Missing cleanup context, malformed handle or closed admission returns both the IRP and
/// the unused continuation to their respective owners.
fn finalize(
    mut owned: OwnedIrp,
    kind: FinalizationRequest,
    pool: &mut FinalizationPool,
) -> Result<AdmittedRequest, AdmitOperationError> {
    let reserved = pool.take(kind);
    let result = owned.request().with_active(|active| {
        let file = active.current_stack()?.file_object()?;
        let opened = OpenedFileObject::decode(file)?;
        opened.begin_finalization(kind)?;
        let share = opened
            .removed_share()
            .map(|stream| StreamId::from_address(stream.addr().get()));
        Ok((file.address(), share))
    });
    match result {
        Ok((file_object, share)) => Ok(AdmittedRequest::Operation(AdmittedOperation::new(
            reserved.activate(owned),
            OperationAdmission::Handle {
                file_object,
                lane: HandleOperationLane::Finalize { kind, share },
            },
        ))),
        Err(error) => {
            pool.restore(reserved);
            Err(AdmitOperationError::new(error, owned))
        }
    }
}

/// Media verification can reenter the actor. It spends its budget before a worker is queued,
/// without retaining a handle turn or a provisional filesystem mutation.
/// # Errors
/// Returns the owned request if storage, verification, decoding or allocation fails.
fn admit_mounted(
    mut owned: OwnedIrp,
    access: &mut MountedVolumeAccess<'_>,
) -> Result<AdmittedRequest, AdmitOperationError> {
    if operation::snapshot_should_wait(&owned, access.storage_access().snapshot_phase()) {
        return operation::wait_for_snapshot(owned).map(AdmittedRequest::device);
    }
    if let Err(error) = access.authorize_storage() {
        return Err(AdmitOperationError::new(error, owned));
    }
    if owned.allows_media_verification()
        && !matches!(
            owned.actor_request(),
            ActorRequest::Captured(PreparedRequest::QueryRemove)
        )
    {
        let device = owned.request().with_active(|active| active.device());
        match MountedVolumeDevice::prepare_verify_work(device) {
            Ok(Some(query)) => {
                if let Err(error) = owned.claim_media_verification() {
                    return Err(AdmitOperationError::new(error, owned));
                }
                return operation::verify_before_admission(owned, query)
                    .map(AdmittedRequest::device);
            }
            Ok(None) => {}
            Err(error) => return Err(AdmitOperationError::new(error, owned)),
        }
    }
    let (request, lane) = match plan_mounted(&mut owned) {
        Ok(plan) => plan,
        Err(error) => return Err(AdmitOperationError::new(error, owned)),
    };
    let operation = match request {
        MountedRequest::Snapshot => operation::snapshot(owned, access),
        MountedRequest::QueryRemove => operation::query_remove(owned),
        MountedRequest::Mdl(action) => operation::mdl(owned, action, access),
        MountedRequest::Verify(verify) => operation::verify_volume(owned, verify, access),
        MountedRequest::Directory => operation::query_directory(owned, access),
        MountedRequest::Read(kind) => operation::read(owned, kind, access),
        MountedRequest::Raw(kind) => operation::raw_volume(owned, kind, access),
        MountedRequest::Mutation(kind) => match lane {
            OperationAdmission::Handle {
                file_object,
                lane: HandleOperationLane::Ordinary,
            } => {
                return Ok(AdmittedRequest::OrderedMutation(OrderedMutation {
                    owned,
                    kind,
                    file_object,
                }));
            }
            OperationAdmission::Device => operation::mutation(owned, kind, access),
            OperationAdmission::Handle { .. } => {
                return Err(AdmitOperationError::new(
                    DriverError::InternalInvariantViolation,
                    owned,
                ));
            }
        },
        MountedRequest::Flush => operation::flush(owned, access),
        MountedRequest::VolumeClose(kind) => operation::volume_close(owned, kind, access),
        MountedRequest::Immediate(kind) => operation::immediate(owned, kind),
        MountedRequest::SetQuotaControl => operation::set_quota_control(owned),
        MountedRequest::VolumeQuery => super::volume_info::query(owned),
        MountedRequest::Notification => operation::notification(owned),
        MountedRequest::ByteRangeLock => operation::byte_range_lock(owned, access),
        MountedRequest::OplockControl(control) => operation::oplock_control(owned, control),
        MountedRequest::Trim => operation::trim(owned, access),
        MountedRequest::VolumeControl(kind) => operation::volume_control(owned, kind),
    }?;
    Ok(AdmittedRequest::Operation(AdmittedOperation::new(
        operation, lane,
    )))
}

/// Paging already owns section synchronization and must not queue behind a handle operation
/// that needs it. The captured execution class also selects the independent paging reserve.
/// # Errors
/// Rejects malformed requests and non-live handles before starting filesystem work.
fn plan_mounted(owned: &mut OwnedIrp) -> DriverResult<(MountedRequest, OperationAdmission)> {
    let ActorRequest::Captured(capture) = owned.actor_request() else {
        return Err(DriverError::InternalInvariantViolation);
    };
    let request = classify(capture)?;
    let execution = owned.execution_class();
    if execution == ExecutionClass::Paging
        || matches!(
            request,
            MountedRequest::Snapshot
                | MountedRequest::QueryRemove
                | MountedRequest::Verify(_)
                | MountedRequest::Mutation(MutationRequestKind::Create)
                | MountedRequest::Read(ReadRequestKind::QueryOpen)
                | MountedRequest::Immediate(ImmediateRequestKind::AdvanceValidDataLength)
                | MountedRequest::VolumeClose(operation::VolumeCloseRequest::Shutdown)
        )
    {
        return Ok((request, OperationAdmission::Device));
    }
    owned.request().with_active(|active| {
        let file = active.current_stack()?.file_object()?;
        let opened = OpenedFileObject::decode(file)?;
        let state = opened.admission_state();
        let lane = match request {
            MountedRequest::Flush => flush_lane(state)?,
            _ => open_handle_lane(state, execution)?,
        };
        let request = match (request, opened) {
            (MountedRequest::Read(ReadRequestKind::Read), OpenedFileObject::Volume(_)) => {
                MountedRequest::Raw(RawVolumeOperationKind::Read)
            }
            (MountedRequest::Mutation(MutationRequestKind::Write), OpenedFileObject::Volume(_)) => {
                MountedRequest::Raw(RawVolumeOperationKind::Write)
            }
            (request, _) => request,
        };
        Ok((
            request,
            OperationAdmission::Handle {
                file_object: file.address(),
                lane,
            },
        ))
    })
}

/// Selects open-handle ordering from the captured progress class, retaining cleanup admission.
/// Releases may unblock an earlier request on this same FILE_OBJECT and cannot join its FIFO.
/// # Errors
/// Returns `FileClosed` after cleanup admission, or a misclassified open-handle request.
fn open_handle_lane(
    state: HandleLifecycleState,
    execution: ExecutionClass,
) -> DriverResult<HandleOperationLane> {
    if state != HandleLifecycleState::OpenHandle {
        return Err(DriverError::FileClosed);
    }
    match execution {
        ExecutionClass::Ordinary | ExecutionClass::Writeback => Ok(HandleOperationLane::Ordinary),
        ExecutionClass::Release => Ok(HandleOperationLane::Release),
        ExecutionClass::Paging | ExecutionClass::Verification | ExecutionClass::Finalization => {
            Err(DriverError::InternalInvariantViolation)
        }
    }
}

/// Selects the scheduler lane shared by requests that remain legal across CLEANUP.
/// # Errors
///
/// Returns `FileClosed` after CLOSE has begun consuming the handle lane.
fn flush_lane(state: HandleLifecycleState) -> DriverResult<HandleOperationLane> {
    match state {
        HandleLifecycleState::OpenHandle
        | HandleLifecycleState::CleanupDraining
        | HandleLifecycleState::CleanedHandle => Ok(HandleOperationLane::Flush),
        HandleLifecycleState::ClosingHandle | HandleLifecycleState::ClosedHandle => {
            Err(DriverError::FileClosed)
        }
    }
}

/// Concrete operation selected after request decoding and target validation.
#[derive(Clone, Copy, Debug)]
enum MountedRequest {
    /// Holds writes for a volume snapshot until the consistency barrier can be released.
    Snapshot,
    /// Discards free space on the mounted volume after requestor authorization.
    Trim,
    /// Drains device work for removal without committing to final device deletion.
    QueryRemove,
    /// Acquires cache pages; the corresponding MDL return does not enter this actor.
    Mdl(crate::irp::MdlTransfer),
    /// Verifies media against the captured device association.
    Verify(crate::irp::VerifyVolumeTarget),
    /// Reads committed data or metadata, including caller-specific quota capacity.
    Read(ReadRequestKind),
    /// Enumerates matching directory entries rather than registering a change notification.
    Directory,
    /// Routes a direct-volume handle separately from file stream reads and writes.
    Raw(crate::state::RawVolumeOperationKind),
    /// Runs the selected change through the mutation protocol, including mounted creates.
    Mutation(MutationRequestKind),
    /// Drives a file or volume flush without closing the mounted session.
    Flush,
    /// Begins terminal close for a dismount or shutdown.
    VolumeClose(operation::VolumeCloseRequest),
    /// Executes an admitted control or metadata operation without starting a mutation.
    Immediate(ImmediateRequestKind),
    /// Registers the captured subject for directory changes instead of enumerating entries.
    Notification,
    /// Delegates locking or unlocking with the original IRP parameters.
    ByteRangeLock,
    /// Retains the distinction between new grants, break observations and acknowledgments.
    OplockControl(PreparedOplockControl),
    /// Changes or checks volume-handle state without starting a dismount.
    VolumeControl(operation::VolumeControlRequestKind),
    /// Answers a volume query that does not require a user quota record read.
    VolumeQuery,
    /// Privileged live quota configuration uses the passive registry worker.
    SetQuotaControl,
}

/// # Errors
/// Returns the captured stack failure or rejects control-device and unsupported operations.
fn classify(request: &PreparedRequest) -> DriverResult<MountedRequest> {
    Ok(match request {
        PreparedRequest::Administration(_) | PreparedRequest::Mount(Ok(_)) => {
            return Err(DriverError::InvalidDeviceRequest);
        }
        PreparedRequest::Mount(Err(error)) => return Err(*error),
        PreparedRequest::Snapshot => MountedRequest::Snapshot,
        PreparedRequest::VerifyVolume(verify) => MountedRequest::Verify(*verify),
        PreparedRequest::Mdl(action) => MountedRequest::Mdl(*action),
        PreparedRequest::Read(_) => MountedRequest::Read(ReadRequestKind::Read),
        PreparedRequest::QueryInformation(_) | PreparedRequest::StatInformation { .. } => {
            MountedRequest::Read(ReadRequestKind::QueryInformation)
        }
        PreparedRequest::DirectoryControl(PreparedDirectoryControl::QueryDirectory(_)) => {
            MountedRequest::Directory
        }
        PreparedRequest::QueryEa(_) => MountedRequest::Read(ReadRequestKind::QueryEa),
        PreparedRequest::QueryQuota(_) => MountedRequest::Read(ReadRequestKind::QueryQuota),
        PreparedRequest::SetQuota(_) => MountedRequest::Mutation(MutationRequestKind::SetQuota),
        PreparedRequest::QuerySecurity { .. } => {
            MountedRequest::Read(ReadRequestKind::QuerySecurity)
        }
        PreparedRequest::QueryVolumeInformation(Some(_)) => {
            MountedRequest::Read(ReadRequestKind::QuotaCapacity)
        }
        PreparedRequest::QueryVolumeInformation(None) => MountedRequest::VolumeQuery,
        PreparedRequest::QueryOpen(_) => MountedRequest::Read(ReadRequestKind::QueryOpen),
        PreparedRequest::Create => MountedRequest::Mutation(MutationRequestKind::Create),
        PreparedRequest::Write(_) => MountedRequest::Mutation(MutationRequestKind::Write),
        PreparedRequest::SetInformation(kind) => match kind {
            PreparedSetInformation::AdvanceValidDataLength => {
                MountedRequest::Immediate(ImmediateRequestKind::AdvanceValidDataLength)
            }
            PreparedSetInformation::ValidDataLength => {
                MountedRequest::Immediate(ImmediateRequestKind::ValidDataLength)
            }
            PreparedSetInformation::Mutation => {
                MountedRequest::Mutation(MutationRequestKind::SetInformation)
            }
            PreparedSetInformation::Rejected(error) => {
                return Err(*error);
            }
        },
        PreparedRequest::NamespaceInformation(_) | PreparedRequest::SectionEndOfFile(_) => {
            MountedRequest::Mutation(MutationRequestKind::SetInformation)
        }
        PreparedRequest::SetEa => MountedRequest::Mutation(MutationRequestKind::SetEa),
        PreparedRequest::SetSecurity { .. } => MountedRequest::Mutation(
            MutationRequestKind::SetSecurity(crate::request::security::SecuritySource::Descriptor),
        ),
        PreparedRequest::SetQuotaControl => MountedRequest::SetQuotaControl,
        PreparedRequest::SetVolumeInformation => {
            MountedRequest::Mutation(MutationRequestKind::SetVolumeInformation)
        }
        PreparedRequest::FlushBuffers => MountedRequest::Flush,
        PreparedRequest::Shutdown => {
            MountedRequest::VolumeClose(operation::VolumeCloseRequest::Shutdown)
        }
        PreparedRequest::QueryRemove => MountedRequest::QueryRemove,
        PreparedRequest::DirectoryControl(PreparedDirectoryControl::NotifyChangeDirectory(_)) => {
            MountedRequest::Notification
        }
        PreparedRequest::LockControl { .. } => MountedRequest::ByteRangeLock,
        PreparedRequest::AllocationQuery { start, .. } => MountedRequest::Read(match start {
            crate::irp::AllocationStart::Pointers(_)
            | crate::irp::AllocationStart::Count(_)
            | crate::irp::AllocationStart::Ranges { .. } => ReadRequestKind::FileAllocation,
            crate::irp::AllocationStart::VolumeCluster(_) => ReadRequestKind::GetVolumeBitmap,
        }),
        PreparedRequest::OplockControl(control) => MountedRequest::OplockControl(*control),
        PreparedRequest::FileSystemControl(code) => match code {
            PreparedFsControl::QueryVolumeIdentity => {
                MountedRequest::Immediate(ImmediateRequestKind::QueryVolumeIdentity)
            }
            PreparedFsControl::QueryFeatures => {
                MountedRequest::Immediate(ImmediateRequestKind::QueryFeatures)
            }
            PreparedFsControl::QueryFileRegions => {
                MountedRequest::Read(ReadRequestKind::QueryFileRegions)
            }
            PreparedFsControl::ResolvePrincipal => {
                MountedRequest::Immediate(ImmediateRequestKind::ResolvePrincipal)
            }
            PreparedFsControl::QueryUserXattr => {
                MountedRequest::Read(ReadRequestKind::QueryUserXattr)
            }
            PreparedFsControl::ListQuota => MountedRequest::Read(ReadRequestKind::ListQuota),
            PreparedFsControl::QueryOwnQuota => {
                MountedRequest::Read(ReadRequestKind::QueryOwnQuota)
            }
            PreparedFsControl::SetQuotaPolicy => {
                MountedRequest::Mutation(MutationRequestKind::SetQuotaPolicy)
            }
            PreparedFsControl::SetProject => {
                MountedRequest::Mutation(MutationRequestKind::SetProject)
            }
            PreparedFsControl::QueryPosixAcl => {
                MountedRequest::Read(ReadRequestKind::QueryPosixAcl)
            }
            PreparedFsControl::SetUserXattr => {
                MountedRequest::Mutation(MutationRequestKind::SetUserXattr)
            }
            PreparedFsControl::SetPosixAcl => MountedRequest::Mutation(
                MutationRequestKind::SetSecurity(crate::request::security::SecuritySource::Acl),
            ),
            PreparedFsControl::QueryInodeAttributes => {
                MountedRequest::Read(ReadRequestKind::QueryInodeAttributes)
            }
            PreparedFsControl::QueryPosixStat => {
                MountedRequest::Read(ReadRequestKind::QueryPosixStat)
            }
            PreparedFsControl::SetPosixSecurity { management } => MountedRequest::Mutation(
                MutationRequestKind::SetSecurity(crate::request::security::SecuritySource::Posix {
                    management: *management,
                }),
            ),
            PreparedFsControl::SetDirectoryCasefold => {
                MountedRequest::Mutation(MutationRequestKind::SetDirectoryCasefold)
            }
            PreparedFsControl::IsVolumeDirty => {
                MountedRequest::Immediate(ImmediateRequestKind::IsVolumeDirty)
            }
            PreparedFsControl::SetSparse => {
                MountedRequest::Mutation(MutationRequestKind::SetSparse)
            }
            PreparedFsControl::SetZeroData => {
                MountedRequest::Mutation(MutationRequestKind::SetZeroData)
            }
            PreparedFsControl::SetZeroOnDeallocation => {
                MountedRequest::Mutation(MutationRequestKind::SetZeroOnDeallocation)
            }
            PreparedFsControl::Unsupported => return Err(DriverError::InvalidDeviceRequest),
            PreparedFsControl::GetReparsePoint => {
                MountedRequest::Read(ReadRequestKind::GetReparsePoint)
            }
            PreparedFsControl::SetReparsePoint => {
                MountedRequest::Mutation(MutationRequestKind::SetReparsePoint)
            }
            PreparedFsControl::DeleteReparsePoint => {
                MountedRequest::Mutation(MutationRequestKind::DeleteReparsePoint)
            }
            PreparedFsControl::EnableVerity => {
                MountedRequest::Mutation(MutationRequestKind::EnableVerity)
            }
            PreparedFsControl::GetEncryptionKeyStatus => {
                MountedRequest::Immediate(ImmediateRequestKind::GetEncryptionKeyStatus)
            }
            PreparedFsControl::LockVolume => {
                MountedRequest::VolumeControl(operation::VolumeControlRequestKind::Lock)
            }
            PreparedFsControl::UnlockVolume => {
                MountedRequest::VolumeControl(operation::VolumeControlRequestKind::Unlock)
            }
            PreparedFsControl::DismountVolume => {
                MountedRequest::VolumeClose(operation::VolumeCloseRequest::Dismount)
            }
            PreparedFsControl::IsVolumeMounted => {
                MountedRequest::VolumeControl(operation::VolumeControlRequestKind::IsMounted)
            }
            PreparedFsControl::IsPathnameValid => {
                MountedRequest::Immediate(ImmediateRequestKind::IsPathnameValid)
            }
            PreparedFsControl::AllowExtendedDasdIo => MountedRequest::VolumeControl(
                operation::VolumeControlRequestKind::AllowExtendedDasdIo,
            ),
        },
        PreparedRequest::ClusterControl(control) => match control {
            crate::irp::PreparedClusterControl::Move { .. } => {
                MountedRequest::Mutation(MutationRequestKind::MoveFile)
            }
            crate::irp::PreparedClusterControl::Mark(_) => {
                MountedRequest::Immediate(ImmediateRequestKind::MarkHandle)
            }
        },
        PreparedRequest::MarkVolumeDirty => {
            MountedRequest::Mutation(MutationRequestKind::MarkVolumeDirty)
        }
        PreparedRequest::Trim => MountedRequest::Trim,
        PreparedRequest::RetrievalPointerBase => {
            MountedRequest::Immediate(ImmediateRequestKind::GetRetrievalPointerBase)
        }
        PreparedRequest::KeyControl(control) => MountedRequest::Mutation(match control {
            crate::irp::PreparedKeyControl::Add => MutationRequestKind::AddEncryptionKey,
            crate::irp::PreparedKeyControl::Remove => MutationRequestKind::RemoveEncryptionKey,
        }),
    })
}

impl AdmittedRequest {
    /// Device-scoped requests and preflight workers own no FILE_OBJECT turn.
    fn device(operation: Box<dyn CompletionOperation>) -> Self {
        Self::Operation(AdmittedOperation::new(
            operation,
            OperationAdmission::Device,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Fails if an unlock can be queued behind ordinary work or accepted after cleanup.
    #[test]
    fn open_handle_admission_preserves_release_progress_and_lifecycle() {
        assert_eq!(
            open_handle_lane(HandleLifecycleState::OpenHandle, ExecutionClass::Ordinary),
            Ok(HandleOperationLane::Ordinary)
        );
        assert_eq!(
            open_handle_lane(HandleLifecycleState::OpenHandle, ExecutionClass::Release),
            Ok(HandleOperationLane::Release)
        );
        for state in [
            HandleLifecycleState::CleanupDraining,
            HandleLifecycleState::CleanedHandle,
            HandleLifecycleState::ClosingHandle,
            HandleLifecycleState::ClosedHandle,
        ] {
            assert_eq!(
                open_handle_lane(state, ExecutionClass::Release),
                Err(DriverError::FileClosed)
            );
        }
    }

    /// The issuer's FILE_OBJECT has no context, so ordering by handle would reject every query.
    /// # Errors
    /// Propagates fixture initialization, capture and planning failures.
    /// # Panics
    /// Fails if an attribute query by name is ordered by a handle.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the selected lane is the property under test; setup errors propagate separately"
    )]
    fn a_query_by_name_is_admitted_without_a_handle() -> DriverResult<()> {
        let plan = crate::irp::reactor::inspect_open_query(plan_mounted)??;
        assert!(matches!(
            plan,
            (
                MountedRequest::Read(ReadRequestKind::QueryOpen),
                OperationAdmission::Device
            )
        ));
        Ok(())
    }

    /// # Panics
    /// Fails if cleanup can reject a live flush or a flush can overtake close.
    #[test]
    fn flush_remains_ordered_until_close_starts() {
        for state in [
            HandleLifecycleState::OpenHandle,
            HandleLifecycleState::CleanupDraining,
            HandleLifecycleState::CleanedHandle,
        ] {
            assert!(matches!(flush_lane(state), Ok(HandleOperationLane::Flush)));
        }
        for state in [
            HandleLifecycleState::ClosingHandle,
            HandleLifecycleState::ClosedHandle,
        ] {
            assert!(matches!(flush_lane(state), Err(DriverError::FileClosed)));
        }
    }
}
