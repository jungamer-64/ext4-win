#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;

use crate::irp::reactor::DispatchEvent;

use crate::kernel::operational_trace::OperationalTrace;
use crate::kernel::status::DriverError;
use crate::kernel::storage::StorageFailureClass;
use crate::memory;
use crate::state::{KernelDevice, KernelFileObject};

use super::{
    ActorTimerState, AdmittedOperation, CompletionEvent, CompletionOperation, CompletionReactor,
    ExecutionClass, HandleOperationLane, MAX_OPERATIONS, OperationAdmission, OperationTransition,
    PendingIrpSelection, PreparedPublication, PublicationAuthority, SlotPayload,
    SuspendedOperation, driver_error_to_core, initialize_list_head, insert_tail_list,
    list_is_empty, remove_head_list, slot_bit,
};

#[test]
fn verification_worker_completion_preserves_cancellation_and_media_failure() {
    use crate::irp::PassiveWorkCompletion;
    let completed =
        |result| CompletionEvent::PassiveCompleted(PassiveWorkCompletion::VerifyVolume(result));
    for (event, expected) in [
        (completed(Ok(())), Ok(())),
        (
            completed(Err(DriverError::MediaVerificationFailed(
                wdk_sys::STATUS_VERIFY_REQUIRED,
            ))),
            Err(DriverError::MediaVerificationFailed(
                wdk_sys::STATUS_VERIFY_REQUIRED,
            )),
        ),
        (
            CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
            Err(DriverError::from(ext4_core::Error::OperationCancelled)),
        ),
        (
            completed(Err(DriverError::WrongVolume)).prefer_cancellation(true),
            Err(DriverError::WrongVolume),
        ),
    ] {
        assert_eq!(super::verification_completion_result(event), expected);
    }
}

#[test]
fn cancellation_preserves_native_completion() {
    let event = CompletionEvent::PassiveCompleted(crate::irp::PassiveWorkCompletion::Flush(Err(
        DriverError::DeviceBusy,
    )));
    assert!(matches!(
        event.prefer_cancellation(true),
        CompletionEvent::PassiveCompleted(crate::irp::PassiveWorkCompletion::Flush(Err(
            DriverError::DeviceBusy
        )))
    ));
    assert!(matches!(
        CompletionEvent::Dispatch(DispatchEvent::Admitted).prefer_cancellation(true),
        CompletionEvent::Dispatch(DispatchEvent::CancelRequested)
    ));
}

#[test]
#[expect(
    unsafe_code,
    reason = "the fixture owns final-address reactor, FILE_OBJECT and IRP storage through queue release"
)]
#[expect(
    clippy::expect_used,
    reason = "the saturation test needs live objects and decoded create, cleanup and close requests before queue admission"
)]
fn terminal_queue_survives_normal_budget_exhaustion_and_cleanup_cancellation() {
    let mut raw_device = wdk_sys::DEVICE_OBJECT::default();
    let mut raw_file = wdk_sys::FILE_OBJECT::default();
    let device = unsafe {
        // SAFETY: This fixture retains its live device through reactor destruction.
        KernelDevice::from_raw(core::ptr::from_mut(&mut raw_device))
    }
    .expect("the queue fixture owns a non-null device");
    let file = unsafe {
        // SAFETY: All queued IRPs refer to this fixture until their completion owners release.
        KernelFileObject::from_raw(core::ptr::from_mut(&mut raw_file))
    }
    .expect("the queued IRPs share a live file object");
    let storage = UnsafeCell::new(MaybeUninit::<CompletionReactor>::uninit());
    let result = unsafe {
        // SAFETY: The fixture holds reactor storage at this address until final release.
        CompletionReactor::initialize_at(
            storage.get().cast(),
            device,
            super::ReactorTarget::ControlDevice(crate::administration::ControlCatalog::empty()),
            OperationalTrace::host_test(),
        )
    };
    assert!(result.is_ok());
    if result.is_err() {
        return;
    }
    let reactor = unsafe {
        // SAFETY: Successful initialization wrote every field in final-address storage.
        &*storage.get().cast::<CompletionReactor>()
    };
    let mut irps = [wdk_sys::IRP::default(); MAX_OPERATIONS + 3];
    let mut stacks = [wdk_sys::IO_STACK_LOCATION::default(); MAX_OPERATIONS + 3];
    for (index, (irp, stack)) in irps.iter_mut().zip(stacks.iter_mut()).enumerate() {
        stack.FileObject = file.as_ptr();
        let major = if index < MAX_OPERATIONS + 1 {
            super::DispatchMajor::Create
        } else if index == MAX_OPERATIONS + 1 {
            super::DispatchMajor::Cleanup
        } else {
            super::DispatchMajor::Close
        };
        stack.MajorFunction = u8::try_from(major.table_index())
            .expect("create, cleanup and close codes fit the major byte");
        irp.Tail
            .Overlay
            .__bindgen_anon_2
            .__bindgen_anon_1
            .CurrentStackLocation = core::ptr::from_mut(stack);
        let received = unsafe {
            // SAFETY: Reactor dispatch receives unique IRP ownership; fixture storage remains live.
            super::ReceivedIrp::decode(device.as_ptr(), core::ptr::from_mut(irp))
        }
        .expect("the queue fixture supplies a live device and IRP");
        let status = reactor.receive(received, major);
        if index == MAX_OPERATIONS {
            assert_eq!(status, DriverError::DeviceBusy.ntstatus());
        } else {
            assert_eq!(status, wdk_sys::STATUS_PENDING);
        }
    }
    assert_eq!(
        reactor.ordinary_pending.load(Ordering::Acquire),
        MAX_OPERATIONS
    );
    assert_eq!(reactor.terminal_pending.load(Ordering::Acquire), 2);
    reactor.cancel_pending_ordinary(file);
    assert_eq!(reactor.terminal_pending.load(Ordering::Acquire), 2);
    // Create is device-scoped and remains queued; teardown owns cancellation of that queue.
    for kind in [
        crate::irp::FinalizationRequest::Cleanup,
        crate::irp::FinalizationRequest::Close,
    ] {
        let raw = reactor.remove_terminal_irp();
        assert!(!raw.is_null());
        let owned = unsafe {
            // SAFETY: FIFO removal transfers the unique terminal completion owner.
            super::OwnedIrp::from_queued_raw(device, raw)
        };
        assert!(matches!(
            (kind, owned.actor_request()),
            (
                crate::irp::FinalizationRequest::Cleanup,
                crate::irp::ActorRequest::Cleanup
            ) | (
                crate::irp::FinalizationRequest::Close,
                crate::irp::ActorRequest::Close
            )
        ));
        super::release_operation_reservation(&reactor.terminal_pending);
        let _status = owned
            .prepare_result(Ok(crate::irp::IrpCompletion::EMPTY))
            .notify();
    }
    assert!(reactor.remove_terminal_irp().is_null());
    // Exercise execution selection under the same production queue traversal.
    let selection = PendingIrpSelection::Execution(ExecutionClass::Paging);
    assert!(reactor.remove_next_irp(Some(&selection)).is_null());
    unsafe {
        // SAFETY: Terminal FIFO is empty; teardown cancels the remaining normal queue and joins owners.
        CompletionReactor::release_at(storage.get().cast());
    }
}

#[test]
#[expect(
    unsafe_code,
    reason = "the fixture retains the IRP, stack, device and FILE_OBJECT until notification and actor release"
)]
#[expect(
    clippy::expect_used,
    reason = "the label update must wait behind the first slot, then resume after the snapshot gate reopens"
)]
fn ordered_mutation_keeps_only_its_capture_through_volume_drain_and_snapshot() {
    use crate::irp::scheduler::{Admission, AdmissionStart, HandleId, Phase, WaitCondition};
    use crate::request::dispatch::AdmittedRequest;
    use crate::request::operation::MutationRequestKind;
    let mut raw_device = wdk_sys::DEVICE_OBJECT::default();
    let mut raw_file = wdk_sys::FILE_OBJECT::default();
    let device = unsafe {
        // SAFETY: The fixture owns the device until actor release.
        KernelDevice::from_raw(&raw mut raw_device)
    }
    .expect("the ordered mutation fixture owns a live device");
    let file_object = unsafe {
        // SAFETY: Both slots retain this same stable identity through completion.
        KernelFileObject::from_raw(&raw mut raw_file)
    }
    .expect("both operations share a live file object");
    let storage = UnsafeCell::new(MaybeUninit::<CompletionReactor>::uninit());
    unsafe {
        // SAFETY: The model needs only initialized scheduler storage. No mounted access is
        // available while the update is waiting, and release consumes this exact actor.
        CompletionReactor::initialize_at(
            storage.get().cast(),
            device,
            super::ReactorTarget::ControlDevice(crate::administration::ControlCatalog::empty()),
            OperationalTrace::host_test(),
        )
        .expect("the control reactor must initialize before reserving handle slots");
    }
    let reactor = unsafe {
        // SAFETY: Initialization succeeded in this retained storage.
        &*storage.get().cast::<CompletionReactor>()
    };
    for condition in [WaitCondition::JournalClean, WaitCondition::SessionDrain] {
        let major = super::DispatchMajor::SetVolumeInformation;
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            MajorFunction: u8::try_from(major.table_index())
                .expect("SetVolumeInformation fits the major byte"),
            FileObject: file_object.as_ptr(),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        stack.Parameters.SetVolume.FsInformationClass =
            wdk_sys::_FSINFOCLASS::FileFsLabelInformation;
        let mut irp = wdk_sys::IRP::default();
        irp.Tail
            .Overlay
            .__bindgen_anon_2
            .__bindgen_anon_1
            .CurrentStackLocation = &raw mut stack;
        let received = unsafe {
            // SAFETY: The device and IRP remain live until the test completes this request.
            super::ReceivedIrp::decode(device.as_ptr(), &raw mut irp)
                .expect("the label update has a live device and IRP")
        };
        let pending = super::PendingIrp::capture(received, major)
            .expect("the stack describes a file system label update");
        let owned = unsafe {
            // SAFETY: The queue transfer and reclamation are synchronous with the fixture's sole owner.
            super::OwnedIrp::from_queued_raw(device, pending.publish())
        };
        let prior = reactor.with_scheduler(|scheduler| {
            let prior = scheduler
                .reserve(ExecutionClass::Ordinary)
                .expect("the preceding handle operation needs an ordinary slot");
            let admission = Admission::Handle {
                handle: HandleId::from_address(file_object.as_ptr().addr()),
                lane: HandleOperationLane::Ordinary,
            };
            assert_eq!(
                scheduler.install(prior, admission, false),
                Some(AdmissionStart::Admitted)
            );
            assert_eq!(scheduler.take_ready(), Some(prior));
            assert!(scheduler.set_phase(prior, Phase::Passive));
            prior
        });
        let index = reactor
            .reserve_active_slot(ExecutionClass::Ordinary)
            .expect("the label update needs a separate ordinary slot");
        let mut target =
            super::ReactorTarget::ControlDevice(crate::administration::ControlCatalog::empty());
        let admitted = AdmittedRequest::mutation(
            owned,
            MutationRequestKind::SetVolumeInformation,
            OperationAdmission::Handle {
                file_object,
                lane: HandleOperationLane::Ordinary,
            },
            &mut target,
        )
        .expect("admission must capture the ordered label update without a mounted session");
        assert!(matches!(admitted, AdmittedRequest::OrderedMutation(_)));
        let AdmittedRequest::OrderedMutation(request) = admitted else {
            return;
        };
        reactor.install_ordered_mutation(index, request);
        reactor.with_scheduler(|scheduler| {
            assert!(scheduler.reclaim_phase(prior, |phase| matches!(phase, Phase::Passive)));
            assert!(scheduler.request_wait(prior, condition));
            assert!(scheduler.take_ready().is_none());
            assert_eq!(scheduler.grant_wait(prior.index()), Some(prior));
            assert!(scheduler.complete(prior));
        });
        reactor.grant_all_handle_turns();
        let (identity, payload) = reactor
            .with_slots(super::ActorSlots::take_ready)
            .expect("completing the preceding operation must unblock the label update");
        assert_eq!(identity.index(), index);
        reactor.publish_slot(
            identity,
            Phase::Waiting(WaitCondition::SnapshotOpen),
            payload,
        );
        assert!(reactor.with_slots(super::ActorSlots::take_ready).is_none());
        reactor.resume_after_snapshot(index);
        let (resumed, payload) = reactor
            .with_slots(super::ActorSlots::take_ready)
            .expect("reopening the snapshot gate must reschedule the same update");
        assert_eq!(identity, resumed);
        assert!(matches!(payload, SlotPayload::OrderedMutation(_)));
        let SlotPayload::OrderedMutation(request) = payload else {
            return;
        };
        assert_eq!(request.kind, MutationRequestKind::SetVolumeInformation);
        assert_eq!(request.file_object, file_object);
        assert_eq!(
            request.owned.prepare_cancelled().notify(),
            wdk_sys::STATUS_CANCELLED
        );
        assert!(reactor.with_scheduler(|scheduler| scheduler.complete(identity)));
    }
    unsafe {
        // SAFETY: All captures have completed and neither slot retains any callback.
        CompletionReactor::release_at(storage.get().cast());
    }
}

#[test]
#[expect(
    unsafe_code,
    reason = "the local CSQ and scheduler jointly retain all native fixtures through cancellation and retirement"
)]
#[expect(
    clippy::expect_used,
    reason = "each synthetic IRP and the reserved writeback capacity must be available to exercise the saturated queue"
)]
fn oplock_saturation_preserves_runnable_writeback_and_file_order() {
    use crate::irp::scheduler::{Admission, AdmissionStart, HandleId, Phase};
    let mut raw_device = wdk_sys::DEVICE_OBJECT::default();
    let device = unsafe {
        // SAFETY: The device outlives every IRP and the initialized actor.
        KernelDevice::from_raw(&raw mut raw_device)
    }
    .expect("the saturated queue needs a live device");
    let storage = UnsafeCell::new(MaybeUninit::<CompletionReactor>::uninit());
    unsafe {
        // SAFETY: This actor stays in final-address storage until the queue and scheduler are empty.
        CompletionReactor::initialize_at(
            storage.get().cast(),
            device,
            super::ReactorTarget::ControlDevice(crate::administration::ControlCatalog::empty()),
            OperationalTrace::host_test(),
        )
        .expect("the control reactor must initialize before saturating the queue");
    }
    let reactor = unsafe {
        // SAFETY: The previous call initialized this exact storage.
        &*storage.get().cast::<CompletionReactor>()
    };
    let mut active = wdk_sys::FILE_OBJECT::default();
    let mut queued = wdk_sys::FILE_OBJECT::default();
    let mut owner = wdk_sys::FILE_OBJECT::default();
    let blocked = HandleId::from_address((&raw mut active).addr());
    let mut irps = [wdk_sys::IRP::default(); 4];
    let mut stacks = [wdk_sys::IO_STACK_LOCATION::default(); 4];
    let mut runnable = core::ptr::null_mut();
    for ((irp, stack), (major, file)) in irps.iter_mut().zip(&mut stacks).zip([
        (super::DispatchMajor::FlushBuffers, &raw mut active),
        (super::DispatchMajor::SetVolumeInformation, &raw mut queued),
        (super::DispatchMajor::FlushBuffers, &raw mut queued),
        (super::DispatchMajor::FlushBuffers, &raw mut owner),
    ]) {
        stack.MajorFunction = u8::try_from(major.table_index())
            .expect("flush and volume update codes fit the major byte");
        stack.FileObject = file;
        if matches!(major, super::DispatchMajor::SetVolumeInformation) {
            stack.Parameters.SetVolume.FsInformationClass =
                wdk_sys::_FSINFOCLASS::FileFsLabelInformation;
        }
        irp.Tail
            .Overlay
            .__bindgen_anon_2
            .__bindgen_anon_1
            .CurrentStackLocation = core::ptr::from_mut(stack);
        runnable = core::ptr::from_mut(irp);
        let received = unsafe {
            // SAFETY: The arrays retain distinct requests and stack locations through actor release.
            super::ReceivedIrp::decode(device.as_ptr(), runnable)
        }
        .expect("every queued request has its own live IRP and a shared device");
        assert_eq!(reactor.receive(received, major), wdk_sys::STATUS_PENDING);
    }
    assert_eq!(reactor.writeback_pending.load(Ordering::Acquire), 3);
    assert_eq!(reactor.ordinary_pending.load(Ordering::Acquire), 1);
    assert!(
        reactor
            .remove_for_execution(ExecutionClass::Writeback)
            .is_null()
    );
    reactor.with_scheduler(|scheduler| {
        for index in ExecutionClass::Ordinary.slots() {
            let waiting = scheduler
                .reserve(ExecutionClass::Ordinary)
                .expect("each simulated oplock wait requires an ordinary slot");
            let admission = if index == 0 {
                Admission::Handle {
                    handle: blocked,
                    lane: HandleOperationLane::Ordinary,
                }
            } else {
                Admission::Device
            };
            assert_eq!(
                scheduler.install(waiting, admission, false),
                Some(AdmissionStart::Admitted)
            );
            assert_eq!(scheduler.take_ready(), Some(waiting));
            assert!(scheduler.set_phase(waiting, Phase::Oplock));
        }
        assert!(!scheduler.available(ExecutionClass::Ordinary));
        assert!(scheduler.available(ExecutionClass::Writeback));
        assert!(scheduler.available(ExecutionClass::Release));
    });
    let raw = reactor.remove_for_execution(ExecutionClass::Writeback);
    assert_eq!(raw, runnable);
    let owned = unsafe {
        // SAFETY: The synchronous traversal removed only the owner's independent flush.
        super::OwnedIrp::from_queued_raw(device, raw)
    };
    super::release_operation_reservation(reactor.pending_budget(owned.execution_class()));
    let reserve = reactor
        .with_scheduler(|scheduler| scheduler.reserve(ExecutionClass::Writeback))
        .expect("an independent flush must retain writeback capacity under saturation");
    assert!(
        reactor
            .remove_for_execution(ExecutionClass::Writeback)
            .is_null()
    );
    assert_eq!(
        owned
            .prepare_result(Ok(crate::irp::IrpCompletion::EMPTY))
            .notify(),
        wdk_sys::STATUS_SUCCESS
    );
    reactor.with_scheduler(|scheduler| {
        assert!(scheduler.complete(reserve));
        for index in ExecutionClass::Ordinary.slots() {
            let waiting = scheduler
                .identity(index)
                .expect("each ordinary slot must retain its identity across the oplock wait");
            assert!(scheduler.reclaim_oplock(waiting));
            assert!(scheduler.complete(waiting));
        }
    });
    let raw = reactor.remove_for_execution(ExecutionClass::Ordinary);
    assert!(!raw.is_null());
    let owned = unsafe {
        // SAFETY: The head of the shared FIFO has one completion owner after removal.
        super::OwnedIrp::from_queued_raw(device, raw)
    };
    assert_eq!(owned.execution_class(), ExecutionClass::Writeback);
    super::release_operation_reservation(reactor.pending_budget(owned.execution_class()));
    assert_eq!(
        owned.prepare_cancelled().notify(),
        wdk_sys::STATUS_CANCELLED
    );
    assert_eq!(reactor.writeback_pending.load(Ordering::Acquire), 1);
    assert_eq!(reactor.ordinary_pending.load(Ordering::Acquire), 1);
    unsafe {
        // SAFETY: Teardown cancels the last two pending requests with their fixtures still live.
        CompletionReactor::release_at(storage.get().cast());
    }
}

#[derive(Debug)]
struct TestOperation;

#[test]
fn delayed_close_timer_has_one_explicit_arming_obligation() {
    let armed = ActorTimerState::Idle.arm(());
    assert_eq!(armed, ActorTimerState::Armed(()));
    assert_eq!(armed.disarm(), ActorTimerState::Idle);
}

#[test]
fn durability_wait_distinguishes_pending_grant_and_volume_failure() {
    assert!(matches!(
        CompletionEvent::SnapshotCompleted(wdk_sys::STATUS_SUCCESS).prefer_cancellation(true),
        CompletionEvent::SnapshotCompleted(wdk_sys::STATUS_SUCCESS)
    ));
    assert!(CompletionEvent::durability_wait(1, Ok(false)).is_none());
    let released = CompletionEvent::durability_wait(1, Ok(true));
    assert!(matches!(
        &released,
        Some(CompletionEvent::BarrierReleased(_))
    ));
    let Some(CompletionEvent::BarrierReleased(permit)) = released else {
        return;
    };
    assert_eq!(permit.into_identity(), 1);
    let error = DriverError::CacheManagerFailure(wdk_sys::STATUS_IO_DEVICE_ERROR);
    assert!(matches!(
        CompletionEvent::durability_wait(1, Err(error)),
        Some(CompletionEvent::VolumeFailed(failure)) if failure == error
    ));
}

impl CompletionOperation for TestOperation {
    fn advance(
        self: Box<Self>,
        _event: CompletionEvent,
        _target: &mut super::ReactorTarget,
    ) -> OperationTransition {
        OperationTransition::Retired
    }

    fn record_storage_failure(
        &mut self,
        _failure: StorageFailureClass,
        _target: &mut super::ReactorTarget,
    ) {
    }
}

macro_rules! test_operation {
    () => {
        match memory::boxed_try_with(|| Ok(TestOperation)) {
            Ok(operation) => {
                let operation: SuspendedOperation = operation;
                operation
            }
            Err(_) => return,
        }
    };
}

fn advance_concrete_event(
    mut operation: SuspendedOperation,
    failure: StorageFailureClass,
    event: CompletionEvent,
) -> OperationTransition {
    let mut target =
        super::ReactorTarget::ControlDevice(crate::administration::ControlCatalog::empty());
    operation.record_storage_failure(failure, &mut target);
    operation.advance(event, &mut target)
}

fn publish_prebuilt_value(
    publication: alloc::boxed::Box<dyn PreparedPublication>,
    access: &mut crate::state::MountedVolumeAccess<'_>,
) -> PublicationAuthority {
    let authority = publication.authority();
    match publication.publish(access) {
        super::PublicationOutcome::Published {
            operation,
            completion,
        } => {
            if let Some(completion) = completion {
                let _status = completion.notify();
            }
            drop(operation);
        }
        super::PublicationOutcome::Rejected(next) => {
            consume_transition(next);
        }
    }
    authority
}

fn consume_transition(transition: OperationTransition) {
    match transition {
        OperationTransition::WaitForTimer {
            seconds: _seconds,
            suspended,
        } => drop(suspended),
        OperationTransition::ForwardQueryRemove(forwarding) => forwarding.queue(),
        OperationTransition::SubmitDeviceControl {
            query: _query,
            completion_owner: _completion_owner,
            target: _target,
            suspended,
        } => {
            drop(suspended);
        }
        OperationTransition::CheckOplock {
            check,
            owned,
            suspended,
        } => {
            drop(check);
            drop(owned);
            drop(suspended);
        }
        OperationTransition::SubmitTrim {
            devices: _devices,
            request,
            suspended,
            ..
        } => {
            drop(request);
            drop(suspended);
        }
        OperationTransition::ReadmitCaptured { owned } => {
            let _status = owned.prepare_cancelled().notify();
        }
        OperationTransition::SubmitLower {
            devices: _devices,
            request,
            suspended,
        }
        | OperationTransition::SubmitVerificationRead {
            devices: _devices,
            request,
            suspended,
        }
        | OperationTransition::SubmitMountLower {
            devices: _devices,
            request,
            suspended,
        }
        | OperationTransition::SubmitOwnershipLower {
            devices: _devices,
            request,
            suspended,
        } => {
            drop(request);
            drop(suspended);
        }
        OperationTransition::VerifyMedia { device, suspended } => {
            let _result = device.execute();
            drop(suspended);
        }
        OperationTransition::SubmitPassiveWork { work, suspended } => {
            let _failed_boundary: fn(
                crate::irp::PassiveWork,
                DriverError,
            ) -> crate::irp::PassiveWorkCompletion = crate::irp::PassiveWork::failed;
            let completion = work.execute();
            let event = CompletionEvent::PassiveCompleted(completion);
            let CompletionEvent::PassiveCompleted(completion) = event else {
                return;
            };
            match completion {
                crate::irp::PassiveWorkCompletion::CloseExternalJournal(result) => {
                    drop(result);
                }
                crate::irp::PassiveWorkCompletion::VerifyVolume(result) => {
                    let _result = result;
                }
                crate::irp::PassiveWorkCompletion::Retry(work)
                | crate::irp::PassiveWorkCompletion::MediaVerificationRequired(work) => {
                    drop(work);
                }
                crate::irp::PassiveWorkCompletion::OpenExternalJournal(result) => {
                    drop(result);
                }
                crate::irp::PassiveWorkCompletion::Identity(bytes) => {
                    let _bytes = bytes;
                }
                crate::irp::PassiveWorkCompletion::Policy(bytes) => {
                    let _bytes = bytes;
                }
                crate::irp::PassiveWorkCompletion::SectorSize(result) => {
                    let _result = result;
                }
                crate::irp::PassiveWorkCompletion::Read { owned, result } => {
                    let _owned = owned;
                    let _result = result;
                }
                crate::irp::PassiveWorkCompletion::Write { owned, result } => {
                    let _owned = owned;
                    let _result = result;
                }
                crate::irp::PassiveWorkCompletion::Mdl { owned, result } => {
                    let _owned = owned;
                    let _result = result;
                }
                crate::irp::PassiveWorkCompletion::QuotaControl(result)
                | crate::irp::PassiveWorkCompletion::Flush(result)
                | crate::irp::PassiveWorkCompletion::CloseWriteback(result)
                | crate::irp::PassiveWorkCompletion::Purge(result)
                | crate::irp::PassiveWorkCompletion::CleanupOplock(result) => {
                    let _result = result;
                }
                crate::irp::PassiveWorkCompletion::NotifyVolume { owned, result }
                | crate::irp::PassiveWorkCompletion::Uninitialize { owned, result } => {
                    let _owned = owned;
                    let _result = result;
                }
                crate::irp::PassiveWorkCompletion::DrainForVolumeLock(result) => {
                    let _result = result;
                }
                crate::irp::PassiveWorkCompletion::PrepareSizeChange(result) => {
                    let _result = result;
                }
                crate::irp::PassiveWorkCompletion::PrepareDeletion(result) => {
                    let _result = result;
                }
                crate::irp::PassiveWorkCompletion::PrepareWriteOpen(result) => {
                    let _result = result;
                }
                crate::irp::PassiveWorkCompletion::FreezeStream(result) => {
                    let _result = result;
                }
                crate::irp::PassiveWorkCompletion::PrepareRelocation(result) => {
                    let _result = result;
                }
            }
            drop(suspended);
        }
        OperationTransition::SubmitClosingLower {
            devices: _devices,
            request,
            suspended,
        } => {
            drop(request);
            drop(suspended);
        }
        OperationTransition::RequestIntent { request, suspended } => {
            let _ticket = request.ticket();
            let _resources = request.resources();
            drop(request);
            drop(suspended);
        }
        OperationTransition::RequestCommit {
            ticket: _ticket,
            suspended,
        } => {
            drop(suspended);
        }
        OperationTransition::Wait {
            condition: _condition,
            suspended,
        } => {
            drop(suspended);
        }
        OperationTransition::WaitForClosingDrain {
            condition: _condition,
            suspended,
        } => {
            drop(suspended);
        }
        OperationTransition::Publish { publication } => drop(publication),
        OperationTransition::CompleteFinalization {
            completion,
            reusable,
        } => {
            let _status = completion.notify();
            drop(reusable);
        }
        OperationTransition::ContinueAfterFinalization { reusable, next } => {
            drop(reusable);
            drop(next);
        }
        OperationTransition::Complete(completion) => {
            let _status = completion.notify();
        }
        OperationTransition::DeferOperation { suspended } => drop(suspended),
        OperationTransition::Retired => {}
    }
}

/// Keeps both consuming trait-object transitions in the unit-test production graph.
#[test]
fn consuming_operation_boundaries_remain_linked() {
    let _advance: fn(
        SuspendedOperation,
        StorageFailureClass,
        CompletionEvent,
    ) -> OperationTransition = advance_concrete_event;
    let _publish: fn(
        alloc::boxed::Box<dyn PreparedPublication>,
        &mut crate::state::MountedVolumeAccess<'_>,
    ) -> PublicationAuthority = publish_prebuilt_value;
    let _consume: fn(OperationTransition) = consume_transition;
}

#[test]
#[expect(
    unsafe_code,
    reason = "the test wraps a stack-local FILE_OBJECT fixture as the raw kernel handle that handle admission consumes"
)]
fn handle_admission_and_terminal_barriers_are_typed() {
    let mut raw_file = wdk_sys::FILE_OBJECT::default();
    let Some(file_object) = (unsafe {
        // SAFETY: The stack-local FILE_OBJECT remains live throughout this test.
        KernelFileObject::from_raw(core::ptr::addr_of_mut!(raw_file))
    }) else {
        return;
    };
    let ordinary = OperationAdmission::Handle {
        file_object,
        lane: HandleOperationLane::Ordinary,
    };
    let cleanup = OperationAdmission::Handle {
        file_object,
        lane: HandleOperationLane::Cleanup,
    };
    assert_ne!(ordinary, cleanup);

    let selection = PendingIrpSelection::cleanup(file_object);
    assert!(matches!(selection, PendingIrpSelection::Cleanup(selected) if selected == file_object));

    let admitted = AdmittedOperation::new(test_operation!(), cleanup);
    let (operation, admission) = admitted.into_parts();
    assert_eq!(admission, cleanup);
    let mut target =
        super::ReactorTarget::ControlDevice(crate::administration::ControlCatalog::empty());
    assert!(matches!(
        operation.advance(
            CompletionEvent::Dispatch(DispatchEvent::Admitted),
            &mut target
        ),
        OperationTransition::Retired
    ));
}

#[test]
#[expect(
    unsafe_code,
    reason = "the test initializes, quiesces and releases a reactor in place in stable stack storage, as the device extension does"
)]
fn active_cancel_is_consumed_by_one_exact_slot() {
    let mut raw_device = wdk_sys::DEVICE_OBJECT::default();
    let Some(device) = (unsafe {
        // SAFETY: The stack-local device remains live until reactor release.
        KernelDevice::from_raw(core::ptr::addr_of_mut!(raw_device))
    }) else {
        return;
    };
    let storage = UnsafeCell::new(MaybeUninit::<CompletionReactor>::uninit());
    let initialized = unsafe {
        // SAFETY: Stack storage stays fixed until `release_at` destroys the reactor in place.
        CompletionReactor::initialize_at(
            storage.get().cast(),
            device,
            super::ReactorTarget::ControlDevice(crate::administration::ControlCatalog::empty()),
            OperationalTrace::host_test(),
        )
    };
    assert!(initialized.is_ok());
    if initialized.is_err() {
        return;
    }
    let reactor = unsafe {
        // SAFETY: Initialization wrote a complete reactor value.
        &*storage.get().cast::<CompletionReactor>()
    };
    let index = reactor.reserve_active_slot(ExecutionClass::Ordinary);
    assert_eq!(index, Ok(0));
    let Ok(index) = index else {
        return;
    };
    reactor
        .cancel_ready
        .store(slot_bit(index), Ordering::Release);
    assert!(reactor.cancellation_is_pending(index));
    assert_eq!(reactor.cancel_ready.load(Ordering::Acquire), 0);
    let resumed = reactor.resume_cancel_if_requested(index, test_operation!());
    assert!(resumed.is_none());
    let Some((identity, payload)) = reactor.with_slots(super::ActorSlots::take_ready) else {
        return;
    };
    let SlotPayload::Ready { operation, event } = payload else {
        return;
    };
    assert!(matches!(
        event,
        CompletionEvent::Dispatch(DispatchEvent::CancelRequested)
    ));
    drop(operation);
    reactor.retire_cancel_slot(index);
    assert!(reactor.with_scheduler(|scheduler| scheduler.release_intent(identity)));
    assert!(
        reactor
            .with_scheduler(|scheduler| scheduler.abandon_commit(identity))
            .is_none()
    );
    assert!(reactor.with_scheduler(|scheduler| scheduler.release_handle_lane(identity)));
    assert!(reactor.with_scheduler(|scheduler| scheduler.complete(identity)));

    let mut raw_file = wdk_sys::FILE_OBJECT::default();
    let Some(file_object) = (unsafe {
        // SAFETY: The stack-local FILE_OBJECT remains live through reactor release.
        KernelFileObject::from_raw(core::ptr::addr_of_mut!(raw_file))
    }) else {
        return;
    };
    reactor.cancel_pending_ordinary(file_object);
    unsafe {
        // SAFETY: No pending, active, or completion-owned work remains, and the stable test
        // storage remains live after this quiesce boundary.
        CompletionReactor::quiesce_at(storage.get().cast());
    }
    let target = unsafe {
        // SAFETY: The preceding transition quiesced the reactor at this stable address.
        CompletionReactor::release_quiesced_at(storage.get().cast())
    };
    assert!(matches!(target, super::ReactorTarget::ControlDevice(_)));
}

#[test]
#[expect(
    unsafe_code,
    reason = "the test drives the intrusive LIST_ENTRY inbox primitives on stack-local nodes"
)]
fn intrusive_inbox_and_error_mapping_are_exact() {
    let mut head = wdk_sys::LIST_ENTRY::default();
    let mut first = wdk_sys::LIST_ENTRY::default();
    let mut second = wdk_sys::LIST_ENTRY::default();
    unsafe {
        // SAFETY: This test exclusively owns the live head before any insertion.
        initialize_list_head(core::ptr::addr_of_mut!(head));
    }
    unsafe {
        // SAFETY: This test exclusively owns the initialized head and unlinked first node.
        insert_tail_list(
            core::ptr::addr_of_mut!(head),
            core::ptr::addr_of_mut!(first),
        );
    }
    unsafe {
        // SAFETY: This test exclusively owns the initialized head and unlinked second node.
        insert_tail_list(
            core::ptr::addr_of_mut!(head),
            core::ptr::addr_of_mut!(second),
        );
    }
    let removed = unsafe {
        // SAFETY: The test exclusively owns the initialized nonempty list.
        remove_head_list(core::ptr::addr_of_mut!(head))
    };
    assert_eq!(removed, NonNull::new(core::ptr::addr_of_mut!(first)));
    let removed = unsafe {
        // SAFETY: The test still exclusively owns the initialized nonempty list.
        remove_head_list(core::ptr::addr_of_mut!(head))
    };
    assert_eq!(removed, NonNull::new(core::ptr::addr_of_mut!(second)));
    assert!(unsafe {
        // SAFETY: The test exclusively owns the initialized list head.
        list_is_empty(core::ptr::addr_of_mut!(head))
    });

    assert_eq!(
        driver_error_to_core(DriverError::InsufficientResources),
        ext4_core::Error::OutOfMemory
    );
    assert_eq!(
        driver_error_to_core(DriverError::InvalidParameter),
        ext4_core::Error::DeviceIo
    );
    assert_eq!(slot_bit(MAX_OPERATIONS - 1), 1_u64 << 63);
}
