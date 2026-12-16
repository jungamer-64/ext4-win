#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;
use std::sync::mpsc::{self, Sender};

use crate::irp::reactor::DispatchEvent;

use crate::kernel::operational_trace::OperationalTrace;
use crate::kernel::status::DriverError;
use crate::kernel::storage::StorageFailureClass;
use crate::memory;
use crate::state::{KernelDevice, KernelFileObject};

use super::{
    ActorTimerState, AdmittedOperation, CompletionEvent, CompletionOperation, CompletionReactor,
    ExecutionClass, HandleOperationLane, MAX_OPERATIONS, OperationAdmission, OperationTransition,
    PendingIrpSelection, SlotPayload, SuspendedOperation, driver_error_to_core,
    initialize_list_head, insert_tail_list, list_is_empty, remove_head_list, slot_bit,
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

#[derive(Debug, Eq, PartialEq)]
enum Observed {
    Admitted,
    Cancelled,
    Released(u64),
    Failure(StorageFailureClass),
    ReturnedWrite,
}

#[derive(Debug)]
struct ObservingOperation {
    events: Sender<Observed>,
    barrier: Option<u64>,
}

impl ObservingOperation {
    /// # Errors
    /// Fails if the suspended operation cannot be allocated before reserving its actor slot.
    fn boxed(
        events: &Sender<Observed>,
        barrier: Option<u64>,
    ) -> Result<SuspendedOperation, DriverError> {
        Ok(memory::boxed_try_with(|| {
            Ok(Self {
                events: events.clone(),
                barrier,
            })
        })?)
    }

    fn observe(&self, event: Observed) {
        assert!(self.events.send(event).is_ok());
    }
}

impl CompletionOperation for ObservingOperation {
    fn advance(
        self: Box<Self>,
        event: CompletionEvent,
        _target: &mut super::ReactorTarget,
    ) -> OperationTransition {
        match event {
            CompletionEvent::Dispatch(DispatchEvent::Admitted) => {
                self.observe(Observed::Admitted);
                return match self.barrier {
                    Some(identity) => OperationTransition::Wait {
                        condition: super::WaitCondition::Barrier { identity },
                        suspended: self,
                    },
                    None => OperationTransition::WaitForTimer {
                        seconds: 1,
                        suspended: self,
                    },
                };
            }
            CompletionEvent::Dispatch(DispatchEvent::CancelRequested) => {
                self.observe(Observed::Cancelled)
            }
            CompletionEvent::BarrierReleased(permit) => {
                self.observe(Observed::Released(permit.into_identity()))
            }
            CompletionEvent::Dispatch(DispatchEvent::StorageCompleted(completion)) => {
                let (transfer, information, result) = completion.into_parts();
                assert_eq!(result, Err(ext4_core::Error::DeviceIo));
                assert_eq!(information, 0);
                assert!(
                    matches!(transfer, ext4_core::CompletedStorageTransfer::Write {
                    target: ext4_core::StorageTarget::Filesystem, offset, buffer
                } if offset == ext4_core::ByteOffset::new(512) && buffer == [0x35; 512])
                );
                self.observe(Observed::ReturnedWrite);
            }
            unexpected => super::unexpected_actor_action(format_args!(
                "unexpected reactor event {unexpected:?}"
            )),
        }
        OperationTransition::Retired
    }

    fn record_storage_failure(
        &mut self,
        failure: StorageFailureClass,
        _target: &mut super::ReactorTarget,
    ) {
        self.observe(Observed::Failure(failure));
    }
}

/// # Errors
/// Propagates control-device initialization and scenario failures after checking that no slot remains active.
#[expect(
    clippy::panic_in_result_fn,
    reason = "teardown requires a drained actor and must reject a fixture that strands a suspended operation"
)]
#[expect(
    unsafe_code,
    reason = "the device and reactor remain in their final stack locations until the synchronous actor has drained and returned its target"
)]
fn with_actor(
    run: impl FnOnce(&CompletionReactor) -> Result<(), DriverError>,
) -> Result<(), DriverError> {
    let mut raw_device = wdk_sys::DEVICE_OBJECT::default();
    let device = unsafe {
        // SAFETY: The stack-local device remains live until reactor release.
        KernelDevice::from_raw(core::ptr::from_mut(&mut raw_device))
    }
    .ok_or(DriverError::InvalidParameter)?;
    let storage = UnsafeCell::new(MaybeUninit::<CompletionReactor>::uninit());
    unsafe {
        // SAFETY: Stack storage stays fixed until release destroys the reactor in place.
        CompletionReactor::initialize_at(
            storage.get().cast(),
            device,
            super::ReactorTarget::ControlDevice(crate::administration::ControlCatalog::empty()),
            OperationalTrace::host_test(),
        )?;
    }
    let reactor = unsafe {
        // SAFETY: Initialization wrote a complete reactor value.
        &*storage.get().cast::<CompletionReactor>()
    };
    let result = run(reactor);
    assert!(!reactor.has_active());
    let target = unsafe {
        // SAFETY: All operations retired and no native work was submitted by the host actor.
        CompletionReactor::release_at(storage.get().cast())
    };
    assert!(matches!(target, super::ReactorTarget::ControlDevice(_)));
    result
}

/// # Errors
/// Propagates failure to reserve the ordinary operation or either terminal admission.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "the event sequence must show cancellation before the cleanup permit and then an independent close permit"
)]
#[expect(
    unsafe_code,
    reason = "one FILE_OBJECT supplies a stable handle identity across the suspended request, cleanup and close"
)]
fn cleanup_cancels_observation_before_terminal_barriers_release() -> Result<(), DriverError> {
    let mut raw_file = wdk_sys::FILE_OBJECT::default();
    let file_object = unsafe {
        // SAFETY: This stack fixture outlives the actor and all handle admissions.
        KernelFileObject::from_raw(core::ptr::from_mut(&mut raw_file))
    }
    .ok_or(DriverError::InvalidParameter)?;
    with_actor(|reactor| {
        let (events, observed) = mpsc::channel();
        let install = |class, lane, barrier| {
            let operation = ObservingOperation::boxed(&events, barrier)?;
            let index = reactor.reserve_active_slot(class)?;
            reactor.install_admitted_at(
                index,
                AdmittedOperation::new(operation, OperationAdmission::Handle { file_object, lane }),
            );
            Ok::<_, DriverError>(())
        };
        install(
            ExecutionClass::Ordinary,
            HandleOperationLane::Ordinary,
            None,
        )?;
        assert!(reactor.drive_ready_operations());
        assert!(!reactor.drive_ready_operations());
        assert_eq!(observed.try_recv(), Ok(Observed::Admitted));
        install(
            ExecutionClass::Finalization,
            HandleOperationLane::Cleanup,
            Some(super::CLEANUP_HANDLE_BARRIER),
        )?;
        assert!(reactor.drive_ready_operations());
        assert_eq!(observed.try_recv(), Ok(Observed::Cancelled));
        assert_eq!(observed.try_recv(), Ok(Observed::Admitted));
        assert_eq!(
            observed.try_recv(),
            Ok(Observed::Released(super::CLEANUP_HANDLE_BARRIER))
        );
        assert!(!reactor.has_active());
        install(
            ExecutionClass::Finalization,
            HandleOperationLane::PostCleanup(super::PostCleanupRequest::Close),
            Some(super::CLOSE_HANDLE_BARRIER),
        )?;
        assert!(reactor.drive_ready_operations());
        assert_eq!(observed.try_recv(), Ok(Observed::Admitted));
        assert_eq!(
            observed.try_recv(),
            Ok(Observed::Released(super::CLOSE_HANDLE_BARRIER))
        );
        assert_eq!(observed.try_recv(), Err(mpsc::TryRecvError::Empty));
        Ok(())
    })
}

/// # Errors
/// Propagates allocation and slot reservation failures before publishing cancellation.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "the actor must consume a pre-admission cancel exactly once and deliver no normal admission event"
)]
fn active_cancel_is_consumed_by_one_exact_slot() -> Result<(), DriverError> {
    with_actor(|reactor| {
        let (events, observed) = mpsc::channel();
        let (peer_events, peer_observed) = mpsc::channel();
        let peer = ObservingOperation::boxed(&peer_events, None)?;
        let operation = ObservingOperation::boxed(&events, None)?;
        let peer_index = reactor.reserve_active_slot(ExecutionClass::Ordinary)?;
        let index = reactor.reserve_active_slot(ExecutionClass::Ordinary)?;
        reactor
            .cancel_ready
            .store(slot_bit(index), Ordering::Release);
        reactor.install_admitted_at(
            peer_index,
            AdmittedOperation::new(peer, OperationAdmission::Device),
        );
        reactor.install_admitted_at(
            index,
            AdmittedOperation::new(operation, OperationAdmission::Device),
        );
        assert_eq!(reactor.cancel_ready.load(Ordering::Acquire), 0);
        assert!(reactor.drive_ready_operations());
        assert_eq!(observed.try_recv(), Ok(Observed::Cancelled));
        assert_eq!(observed.try_recv(), Err(mpsc::TryRecvError::Empty));
        assert_eq!(peer_observed.try_recv(), Ok(Observed::Admitted));
        assert_eq!(peer_observed.try_recv(), Err(mpsc::TryRecvError::Empty));
        reactor.request_active_cancel(peer_index);
        assert!(reactor.drive_ready_operations());
        assert_eq!(peer_observed.try_recv(), Ok(Observed::Cancelled));
        Ok(())
    })
}

/// # Errors
/// Returns preparation failures before the terminal write completion can be delivered.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "the operation must see uncertain progress before regaining the failed write buffer"
)]
fn failed_write_reports_progress_before_returning_the_buffer() -> Result<(), DriverError> {
    with_actor(|reactor| {
        let (events, observed) = mpsc::channel();
        let operation = ObservingOperation::boxed(&events, None)?;
        let index = reactor.reserve_active_slot(ExecutionClass::Ordinary)?;
        let failure = StorageFailureClass::DurabilityUnknown { completed: 128 };
        let request = ext4_core::StorageRequest::Write {
            target: ext4_core::StorageTarget::Filesystem,
            offset: ext4_core::ByteOffset::new(512),
            buffer: alloc::vec![0x35; 512],
        };
        reactor.resume_storage_failure(
            index,
            operation,
            request,
            ext4_core::Error::DeviceIo,
            failure,
        );
        assert_eq!(observed.try_recv(), Ok(Observed::Failure(failure)));
        assert!(reactor.drive_ready_operations());
        assert_eq!(observed.try_recv(), Ok(Observed::ReturnedWrite));
        assert_eq!(observed.try_recv(), Err(mpsc::TryRecvError::Empty));
        Ok(())
    })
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
