#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::Ordering;
use std::sync::mpsc::{self, Sender};

use crate::irp::FinalizationRequest;
use crate::irp::reactor::{Barrier, BarrierPermit, DispatchEvent};
use crate::irp::tests::irp_status;

use crate::kernel::operational_trace::OperationalTrace;
use crate::kernel::status::DriverError;
use crate::kernel::storage::StorageFailureClass;
use crate::memory;
use crate::state::{KernelDevice, KernelFileObject};

use super::{
    ActorTimerState, AdmittedOperation, CompletionEvent, CompletionOperation, CompletionReactor,
    ExecutionClass, HandleOperationLane, MAX_OPERATIONS, OperationAdmission, OperationTransition,
    SlotPayload, SuspendedOperation, driver_error_to_core, slot_bit,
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

/// Queues a request with a sentinel status so an untouched IRP cannot look successful.
/// # Safety
/// The caller must keep the file, IRP and stack at their current addresses until completion
/// and give the actor exclusive access to the queued IRP.
/// # Errors
/// Propagates a malformed dispatch pair or an unrepresentable major code.
#[expect(
    unsafe_code,
    reason = "the test lends stable native request storage to the synchronous actor"
)]
unsafe fn queue_request(
    reactor: &CompletionReactor,
    irp: &mut wdk_sys::IRP,
    stack: &mut wdk_sys::IO_STACK_LOCATION,
    file: wdk_sys::PFILE_OBJECT,
    major: super::DispatchMajor,
) -> Result<wdk_sys::NTSTATUS, DriverError> {
    stack.FileObject = file;
    stack.MajorFunction =
        u8::try_from(major.table_index()).map_err(|_| DriverError::InvalidParameter)?;
    irp.IoStatus.__bindgen_anon_1.Status = wdk_sys::STATUS_PENDING;
    irp.Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = core::ptr::from_mut(stack);
    let received = unsafe {
        // SAFETY: The caller retains the unique IRP, its stack and file through actor completion.
        super::ReceivedIrp::decode(reactor.device.as_ptr(), core::ptr::from_mut(irp))
    }?;
    Ok(reactor.receive(received, major))
}

/// # Errors
/// Propagates fixture initialization and request decoding failures.
#[test]
#[expect(
    unsafe_code,
    reason = "the host actor borrows the distinct IRPs, their stacks and one file until cancellation or teardown"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "an omitted release or write cancellation and a prematurely cancelled flush are cleanup contract failures"
)]
fn cleanup_cancels_release_and_write_without_ordinary_backlog() -> Result<(), DriverError> {
    use super::DispatchMajor;
    let mut file = wdk_sys::FILE_OBJECT::default();
    let mut irps = [wdk_sys::IRP::default(); 3];
    let mut stacks = [wdk_sys::IO_STACK_LOCATION::default(); 3];
    with_actor(|reactor| {
        let opened = unsafe {
            // SAFETY: The file stays at this address through the actor's final drain.
            KernelFileObject::from_raw(&raw mut file)
        }
        .ok_or(DriverError::InvalidParameter)?;
        reactor.cancel_pending_ordinary(opened);
        for ((irp, stack), (major, minor)) in irps.iter_mut().zip(&mut stacks).zip([
            (DispatchMajor::LockControl, 2),
            (DispatchMajor::Write, 0),
            (DispatchMajor::FlushBuffers, 0),
        ]) {
            stack.MinorFunction = minor;
            let status = unsafe {
                // SAFETY: Each queued fixture owns independent storage until actor teardown.
                queue_request(reactor, irp, stack, opened.as_ptr(), major)
            }?;
            assert_eq!(status, wdk_sys::STATUS_PENDING);
            reactor.cancel_pending_ordinary(opened);
        }
        assert_eq!(reactor.release_pending.load(Ordering::Acquire), 0);
        assert_eq!(reactor.writeback_pending.load(Ordering::Acquire), 1);
        let [release, write, _flush] = &irps;
        assert_eq!(irp_status(release), wdk_sys::STATUS_CANCELLED);
        assert_eq!(irp_status(write), wdk_sys::STATUS_CANCELLED);
        Ok(())
    })
}

/// # Errors
/// Propagates failure to initialize the actor or capture a pending create.
#[test]
#[expect(
    unsafe_code,
    reason = "the pending creates borrow separate stable request stacks and files through reactor drain"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "slot exhaustion, cancellation and the surviving FIFO order are the assertions of this scenario"
)]
fn cancelled_create_retires_between_fifo_batches_without_a_free_slot() -> Result<(), DriverError> {
    let mut irps = [wdk_sys::IRP::default(); 3];
    let mut files = [wdk_sys::FILE_OBJECT::default(); 3];
    let mut stacks = [wdk_sys::IO_STACK_LOCATION::default(); 3];
    let addresses = irps.each_mut().map(core::ptr::from_mut);
    let [first, _, last] = addresses;
    with_actor(|reactor| {
        reactor.with_scheduler(|scheduler| {
            for _ in ExecutionClass::Ordinary.slots() {
                assert!(scheduler.reserve(ExecutionClass::Ordinary).is_some());
            }
            assert!(!scheduler.available(ExecutionClass::Ordinary));
        });
        for (index, ((irp, stack), file)) in
            irps.iter_mut().zip(&mut stacks).zip(&mut files).enumerate()
        {
            irp.Cancel = u8::from(index == 1);
            // SAFETY: These fixtures outlive the actor and no queued IRP is reused.
            let status =
                unsafe { queue_request(reactor, irp, stack, file, super::DispatchMajor::Create) }?;
            assert_eq!(status, wdk_sys::STATUS_PENDING);
            if index == 1 {
                // The sweep must run even though neither request can be admitted.
                reactor.admit_pending_requests();
                assert_eq!(reactor.ordinary_pending.load(Ordering::Acquire), 1);
                assert_eq!(irp_status(irp), wdk_sys::STATUS_CANCELLED);
            }
        }
        assert_eq!(reactor.ordinary_pending.load(Ordering::Acquire), 2);
        for expected in [first, last] {
            let raw = reactor.remove_for_execution(ExecutionClass::Ordinary);
            assert_eq!(raw, expected);
            // SAFETY: Removal uniquely transfers this fixture's queued capture.
            let owned = unsafe { super::OwnedIrp::from_queued_raw(reactor.device, raw) };
            super::retire_pending(reactor.waiting(owned.execution_class()));
            assert_eq!(
                owned.prepare_cancelled().notify(),
                wdk_sys::STATUS_CANCELLED
            );
        }
        reactor.with_scheduler(|scheduler| {
            for index in ExecutionClass::Ordinary.slots() {
                assert!(
                    scheduler
                        .identity(index)
                        .is_some_and(|id| scheduler.complete(id))
                );
            }
        });
        Ok(())
    })
}

/// # Errors
/// Propagates actor initialization and dispatch fixture failures.
#[test]
#[expect(
    unsafe_code,
    reason = "all queued requests and their file objects outlive actor teardown"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "an accepted ordinary backlog and the status of every terminal IRP are test assertions"
)]
fn terminal_queue_survives_deep_ordinary_backlog_and_cleanup_cancellation()
-> Result<(), DriverError> {
    use super::DispatchMajor;

    // Waiting is not limited by the number of execution slots.
    const BACKLOG: usize = MAX_OPERATIONS + 6;
    // Creates carry a FILE_OBJECT cancellation key. Use unrelated files so cleanup
    // cannot remove any of them before we exercise the terminal queue.
    let mut opening = [wdk_sys::FILE_OBJECT::default(); BACKLOG];
    let mut creates = [wdk_sys::IRP::default(); BACKLOG];
    let mut create_stacks = [wdk_sys::IO_STACK_LOCATION::default(); BACKLOG];
    let mut first = wdk_sys::FILE_OBJECT::default();
    let mut second = wdk_sys::FILE_OBJECT::default();
    let mut terminal = [wdk_sys::IRP::default(); 4];
    let mut stacks = [wdk_sys::IO_STACK_LOCATION::default(); 4];
    with_actor(|reactor| {
        for ((irp, stack), file) in creates.iter_mut().zip(&mut create_stacks).zip(&mut opening) {
            let status = unsafe {
                // SAFETY: Teardown drains the pending creates before any array leaves scope.
                queue_request(
                    reactor,
                    irp,
                    stack,
                    core::ptr::from_mut(file),
                    DispatchMajor::Create,
                )
            }?;
            assert_eq!(status, wdk_sys::STATUS_PENDING);
        }
        let file = unsafe {
            // SAFETY: The first file is retained through both queue selection and teardown.
            KernelFileObject::from_raw(&raw mut first)
        }
        .ok_or(DriverError::InvalidParameter)?;
        let requests = [file.as_ptr(), &raw mut second]
            .into_iter()
            .flat_map(|object| {
                [
                    (object, DispatchMajor::Cleanup),
                    (object, DispatchMajor::Close),
                ]
            });
        for ((irp, stack), (object, major)) in terminal.iter_mut().zip(&mut stacks).zip(requests) {
            let status = unsafe {
                // SAFETY: Each request has distinct storage retained through the terminal pass.
                queue_request(reactor, irp, stack, object, major)
            }?;
            // Neither file has contexts, so its Close owes the actor nothing.
            let expected = if major == DispatchMajor::Close {
                wdk_sys::STATUS_SUCCESS
            } else {
                wdk_sys::STATUS_PENDING
            };
            assert_eq!(status, expected);
        }
        assert_eq!(reactor.terminal_pending.load(Ordering::Acquire), 2);
        reactor.cancel_pending_ordinary(file);
        assert_eq!(reactor.terminal_pending.load(Ordering::Acquire), 2);
        assert_eq!(reactor.ordinary_pending.load(Ordering::Acquire), BACKLOG);

        // During drain only the terminal lane can run. Each rejected Cleanup must
        // free the reserve and slot for the next one in this pass.
        reactor.with_scheduler(super::Scheduler::begin_drain);
        assert!(reactor.admit_pending_requests());
        assert!(!reactor.admit_pending_requests());
        assert_eq!(reactor.terminal_pending.load(Ordering::Acquire), 0);
        assert_eq!(reactor.ordinary_pending.load(Ordering::Acquire), BACKLOG);
        assert_eq!(
            terminal.each_ref().map(irp_status),
            [
                wdk_sys::STATUS_INVALID_PARAMETER,
                wdk_sys::STATUS_SUCCESS,
                wdk_sys::STATUS_INVALID_PARAMETER,
                wdk_sys::STATUS_SUCCESS,
            ]
        );
        assert!(reactor.finalization_queue.pop().is_none());
        assert!(
            reactor
                .remove_for_execution(ExecutionClass::Paging)
                .is_null()
        );
        Ok(())
    })?;
    assert!(
        creates
            .iter()
            .all(|irp| irp_status(irp) == wdk_sys::STATUS_CANCELLED)
    );
    Ok(())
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
    use crate::request::admission::OrderedMutation;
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
    for condition in [
        WaitCondition::Barrier(Barrier::CheckpointDrain),
        WaitCondition::Barrier(Barrier::SessionDrain),
    ] {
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
        let request = OrderedMutation {
            owned,
            kind: MutationRequestKind::SetVolumeInformation,
            file_object,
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
    reason = "the local FIFO and scheduler jointly retain all native fixtures through cancellation and retirement"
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
    super::retire_pending(reactor.waiting(owned.execution_class()));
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
    super::retire_pending(reactor.waiting(owned.execution_class()));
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

/// # Errors
/// Propagates actor initialization and dispatch fixture failures.
#[test]
#[expect(
    unsafe_code,
    reason = "every file, request and stack outlives the actor that cancels them during teardown"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "selecting any write that would overtake its own handle is the failure this scenario detects"
)]
fn deep_backlog_never_lets_writeback_overtake_its_handle() -> Result<(), DriverError> {
    use super::DispatchMajor;
    use crate::irp::scheduler::{Admission, AdmissionStart, Phase};

    // More handles than one traversal examines, and more than the actor has execution slots.
    const BLOCKED: usize = MAX_OPERATIONS + 6;
    let mut files = [wdk_sys::FILE_OBJECT::default(); BLOCKED];
    let mut earlier = [wdk_sys::IRP::default(); BLOCKED];
    let mut earlier_stacks = [wdk_sys::IO_STACK_LOCATION::default(); BLOCKED];
    let mut flushes = [wdk_sys::IRP::default(); BLOCKED];
    let mut flush_stacks = [wdk_sys::IO_STACK_LOCATION::default(); BLOCKED];
    let mut owner = wdk_sys::FILE_OBJECT::default();
    let mut runnable = wdk_sys::IRP::default();
    let mut runnable_stack = wdk_sys::IO_STACK_LOCATION::default();
    with_actor(|reactor| {
        for (irps, stacks, major) in [
            (&mut earlier, &mut earlier_stacks, DispatchMajor::Create),
            (&mut flushes, &mut flush_stacks, DispatchMajor::FlushBuffers),
        ] {
            for ((irp, stack), file) in irps.iter_mut().zip(stacks).zip(&mut files) {
                let status = unsafe {
                    // SAFETY: Each request keeps its own storage until the final drain.
                    queue_request(reactor, irp, stack, core::ptr::from_mut(file), major)
                }?;
                assert_eq!(status, wdk_sys::STATUS_PENDING);
            }
        }
        let waiting = reactor
            .with_scheduler(|scheduler| {
                let waiting = scheduler.reserve(ExecutionClass::Ordinary)?;
                assert_eq!(
                    scheduler.install(waiting, Admission::Device, false),
                    Some(AdmissionStart::Admitted)
                );
                assert_eq!(scheduler.take_ready(), Some(waiting));
                assert!(scheduler.set_phase(waiting, Phase::Oplock));
                Some(waiting)
            })
            .ok_or(DriverError::InvalidParameter)?;
        assert!(
            reactor
                .remove_for_execution(ExecutionClass::Writeback)
                .is_null()
        );
        let status = unsafe {
            // SAFETY: This independent flush also outlives the actor.
            queue_request(
                reactor,
                &mut runnable,
                &mut runnable_stack,
                &raw mut owner,
                DispatchMajor::FlushBuffers,
            )
        }?;
        assert_eq!(status, wdk_sys::STATUS_PENDING);
        let raw = reactor.remove_for_execution(ExecutionClass::Writeback);
        assert_eq!(raw, &raw mut runnable);
        // SAFETY: Removal uniquely transfers this fixture's queued capture.
        let owned = unsafe { super::OwnedIrp::from_queued_raw(reactor.device, raw) };
        super::retire_pending(reactor.waiting(owned.execution_class()));
        assert_eq!(
            owned.prepare_cancelled().notify(),
            wdk_sys::STATUS_CANCELLED
        );
        reactor.with_scheduler(|scheduler| {
            assert!(scheduler.reclaim_oplock(waiting));
            assert!(scheduler.complete(waiting));
        });
        Ok(())
    })
}

#[test]
fn delayed_close_timer_has_one_explicit_arming_obligation() {
    let armed = ActorTimerState::Idle.arm(());
    assert_eq!(armed, ActorTimerState::Armed(()));
    assert_eq!(armed.disarm(), ActorTimerState::Idle);
}

#[test]
fn drain_wait_distinguishes_pending_grant_and_volume_failure() {
    assert!(matches!(
        CompletionEvent::SnapshotCompleted(wdk_sys::STATUS_SUCCESS).prefer_cancellation(true),
        CompletionEvent::SnapshotCompleted(wdk_sys::STATUS_SUCCESS)
    ));
    let error = DriverError::CacheManagerFailure(wdk_sys::STATUS_IO_DEVICE_ERROR);
    for barrier in [Barrier::CheckpointDrain, Barrier::SnapshotDrain] {
        assert!(BarrierPermit::resolve(barrier, Ok(false)).is_none());
        assert!(matches!(
            BarrierPermit::resolve(barrier, Ok(true)),
            Some(CompletionEvent::BarrierReleased(BarrierPermit(released))) if released == barrier
        ));
        assert!(matches!(
            BarrierPermit::resolve(barrier, Err(error)),
            Some(CompletionEvent::VolumeFailed(failure)) if failure == error
        ));
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Observed {
    Admitted,
    Granted,
    Published,
    Cancelled,
    Finalized(FinalizationRequest),
    Failure(StorageFailureClass),
    ReturnedWrite,
}

#[derive(Debug)]
struct ObservingOperation {
    events: Sender<Observed>,
}

impl ObservingOperation {
    /// # Errors
    /// Fails if the suspended operation cannot be allocated before reserving its actor slot.
    fn boxed(events: &Sender<Observed>) -> Result<SuspendedOperation, DriverError> {
        Ok(memory::boxed_try_with(|| {
            Ok(Self {
                events: events.clone(),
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
                return OperationTransition::WaitForTimer {
                    seconds: 1,
                    suspended: self,
                };
            }
            CompletionEvent::HandleDrained(kind) => self.observe(Observed::Finalized(kind)),
            CompletionEvent::Dispatch(DispatchEvent::CancelRequested) => {
                self.observe(Observed::Cancelled)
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
/// Propagates reactor initialization or failure to create the flush capture.
#[test]
#[expect(
    unsafe_code,
    reason = "the exclusive flush fixture outlives the actor and its synchronous completion"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "the admission and retirement of a lone flush are the properties under test"
)]
fn ordinary_fifo_admits_a_lone_writeback_without_oplock_pressure() -> Result<(), DriverError> {
    let mut file = wdk_sys::FILE_OBJECT::default();
    let mut irp = wdk_sys::IRP::default();
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    with_actor(|reactor| {
        assert!(!reactor.admit_pending_requests());
        let status = unsafe {
            // SAFETY: These distinct fixtures remain in place through actor teardown.
            queue_request(
                reactor,
                &mut irp,
                &mut stack,
                &raw mut file,
                super::DispatchMajor::FlushBuffers,
            )
        }?;
        assert_eq!(status, wdk_sys::STATUS_PENDING);
        assert_eq!(reactor.ordinary_pending.load(Ordering::Acquire), 0);
        assert_eq!(reactor.writeback_pending.load(Ordering::Acquire), 1);
        assert!(reactor.admit_pending_requests());
        assert_eq!(reactor.writeback_pending.load(Ordering::Acquire), 0);
        assert!(!reactor.admit_pending_requests());
        if reactor.has_active() {
            assert!(reactor.drive_ready_operations());
        }
        Ok(())
    })
}

/// Initializes the real scheduler and an empty host control catalog.
/// # Errors
/// Propagates reactor allocation or the scenario's assertion-independent setup failure.
fn with_actor(
    run: impl FnOnce(&CompletionReactor) -> Result<(), DriverError>,
) -> Result<(), DriverError> {
    with_host_actor(
        super::ReactorTarget::ControlDevice(crate::administration::ControlCatalog::empty()),
        run,
    )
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
fn with_host_actor(
    target: super::ReactorTarget,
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
            target,
            OperationalTrace::host_test(),
        )?;
    }
    let reactor = unsafe {
        // SAFETY: Initialization wrote a complete reactor value.
        &*storage.get().cast::<CompletionReactor>()
    };
    let result = run(reactor);
    assert!(!reactor.has_active());
    let _target = unsafe {
        // SAFETY: All operations retired and no native work was submitted by the host actor.
        CompletionReactor::release_at(storage.get().cast())
    };
    result
}

/// # Errors
/// Propagates failure to reserve the ordinary operation or either terminal admission.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "the actor must deliver cancellation before cleanup and a separate non-cancellable close turn"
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
        let install = |class, lane| {
            let operation = ObservingOperation::boxed(&events)?;
            let index = reactor.reserve_active_slot(class)?;
            reactor.install_admitted_at(
                index,
                AdmittedOperation::new(operation, OperationAdmission::Handle { file_object, lane }),
            );
            Ok::<_, DriverError>(())
        };
        install(ExecutionClass::Ordinary, HandleOperationLane::Ordinary)?;
        assert!(reactor.drive_ready_operations());
        assert!(!reactor.drive_ready_operations());
        assert_eq!(observed.try_recv(), Ok(Observed::Admitted));
        for kind in [FinalizationRequest::Cleanup, FinalizationRequest::Close] {
            install(
                ExecutionClass::Finalization,
                HandleOperationLane::Finalize { kind, share: None },
            )?;
            assert!(reactor.drive_ready_operations());
            if kind == FinalizationRequest::Cleanup {
                assert_eq!(observed.try_recv(), Ok(Observed::Cancelled));
            }
            assert_eq!(observed.try_recv(), Ok(Observed::Finalized(kind)));
            assert!(!reactor.has_active());
        }
        assert_eq!(observed.try_recv(), Err(mpsc::TryRecvError::Empty));
        Ok(())
    })
}

/// The host owns the directory's contexts. Exercise their actual lifecycle without calling
/// FsRtl, removing native share claims or freeing the fixture's stack-owned CCB.
/// # Errors
/// Propagates stack and handle decoding failures.
#[expect(
    clippy::panic_in_result_fn,
    reason = "the captured request, scheduler turn and CCB transition must agree"
)]
fn release_directory(
    owned: &mut super::OwnedIrp,
    kind: FinalizationRequest,
) -> Result<(), DriverError> {
    use crate::state::{CleanupStart, OpenedObject};

    assert!(matches!(
        owned.actor_request(),
        crate::irp::ActorRequest::Finalize(captured) if captured == kind
    ));
    owned.request().with_active(|active| {
        let file = active.current_stack()?.file_object()?;
        let opened = OpenedObject::decode(file)?;
        match kind {
            FinalizationRequest::Cleanup => {
                assert_eq!(opened.begin_cleanup(), CleanupStart::First);
                opened.finish_cleanup();
                file.mark_cleanup_complete();
            }
            FinalizationRequest::Close => {
                opened.finish_cancelled_close();
                let _contexts = opened.take_node_contexts();
            }
        }
        Ok(())
    })
}

/// # Errors
/// Propagates reactor, directory, IRP and preceding flush setup failures.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "each handle must receive one cleanup turn, then surrender its contexts to one release"
)]
#[expect(
    unsafe_code,
    reason = "the synchronous actor returns every fixture IRP before its file and stack are released"
)]
fn cleanup_waits_for_flush_and_cleaned_close_completes_without_the_actor() -> Result<(), DriverError>
{
    use super::DispatchMajor;
    with_actor(|reactor| {
        let pool = crate::irp::FinalizationPool::for_test(release_directory)?;
        reactor.with_finalization(|current| *current = pool);
        for _ in 0..2 {
            crate::state::with_test_directory(|file| {
                let file_object = unsafe {
                    // SAFETY: The directory fixture retains both contexts through Close.
                    KernelFileObject::from_raw(core::ptr::from_mut(file))
                }
                .ok_or(DriverError::InvalidParameter)?;
                let (events, observed) = mpsc::channel();
                let flush = reactor.reserve_active_slot(ExecutionClass::Ordinary)?;
                reactor.install_admitted_at(
                    flush,
                    AdmittedOperation::new(
                        ObservingOperation::boxed(&events)?,
                        OperationAdmission::Handle {
                            file_object,
                            lane: HandleOperationLane::Flush,
                        },
                    ),
                );
                assert!(reactor.drive_ready_operations());
                assert_eq!(observed.try_recv(), Ok(Observed::Admitted));

                let mut irps = [wdk_sys::IRP::default(); 3];
                let mut stacks = [wdk_sys::IO_STACK_LOCATION::default(); 3];
                let mut requests = irps.iter_mut().zip(&mut stacks).zip([
                    DispatchMajor::SetEa,
                    DispatchMajor::Cleanup,
                    DispatchMajor::Cleanup,
                ]);
                let mut close_irp = wdk_sys::IRP::default();
                let mut close_stack = wdk_sys::IO_STACK_LOCATION::default();
                let mut close = || unsafe {
                    // SAFETY: The Close IRP has distinct storage and completes before returning.
                    queue_request(
                        reactor,
                        &mut close_irp,
                        &mut close_stack,
                        file_object.as_ptr(),
                        DispatchMajor::Close,
                    )
                };
                let mut queue = |count| {
                    for ((irp, stack), major) in requests.by_ref().take(count) {
                        let status = unsafe {
                            // SAFETY: Every request has distinct storage retained through Close.
                            queue_request(reactor, irp, stack, file_object.as_ptr(), major)
                        }?;
                        assert_eq!(status, wdk_sys::STATUS_PENDING);
                    }
                    Ok::<_, DriverError>(())
                };
                queue(2)?;
                // Cleanup cancels queued ordinary work, but cannot preempt the preceding flush.
                assert!(reactor.admit_pending_requests());
                assert_eq!(reactor.ordinary_pending.load(Ordering::Acquire), 0);
                assert_eq!(reactor.terminal_pending.load(Ordering::Acquire), 0);
                assert!(!reactor.admit_pending_requests());
                assert!(!reactor.drive_ready_operations());
                assert_eq!(file.Flags & wdk_sys::FO_CLEANUP_COMPLETE, 0);

                reactor.request_active_cancel(flush);
                assert!(reactor.drive_ready_operations());
                assert_eq!(observed.try_recv(), Ok(Observed::Cancelled));
                assert_ne!(file.Flags & wdk_sys::FO_CLEANUP_COMPLETE, 0);
                assert!(!file.FsContext2.is_null());
                assert!(!reactor.has_active());

                // A repeated Cleanup is rejected inline and returns its continuation.
                queue(1)?;
                assert!(reactor.admit_pending_requests());
                assert_eq!(reactor.terminal_pending.load(Ordering::Acquire), 0);
                assert!(!reactor.has_active());

                // Close finishes in its dispatch and leaves the contexts to the actor.
                let contexts = file.FsContext2;
                assert_eq!(close()?, wdk_sys::STATUS_SUCCESS);
                assert_eq!(reactor.terminal_pending.load(Ordering::Acquire), 0);
                assert!(!reactor.has_active());
                assert!(file.FsContext.is_null());
                assert!(file.FsContext2.is_null());
                assert!(file.SectionObjectPointer.is_null());
                let mut released = reactor.closed_handles.take();
                assert!(matches!(
                    released.next(),
                    Some(crate::state::ClosedHandle::Node { handle, .. })
                        if handle.as_ptr().cast() == contexts
                ));
                assert!(released.next().is_none());
                assert!(!reactor.release_closed_handles());
                assert_eq!(
                    irps.each_ref().map(irp_status),
                    [
                        wdk_sys::STATUS_CANCELLED,
                        wdk_sys::STATUS_SUCCESS,
                        DriverError::FileClosed.ntstatus(),
                    ]
                );
                assert_eq!(irp_status(&close_irp), wdk_sys::STATUS_SUCCESS);
                Ok(())
            })?;
        }
        Ok(())
    })
}

/// # Errors
/// Propagates reactor, directory and IRP setup failures.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "the FILE_OBJECT address must stay reserved until the actor removes the share claim"
)]
#[expect(
    unsafe_code,
    reason = "the synchronous actor returns the fixture IRP before its file and stack are released"
)]
fn cancelled_open_keeps_its_file_object_until_the_actor_releases_the_share()
-> Result<(), DriverError> {
    use super::DispatchMajor;
    with_actor(|reactor| {
        let pool = crate::irp::FinalizationPool::for_test(release_directory)?;
        reactor.with_finalization(|current| *current = pool);
        // More rounds than finalization slots, so every continuation must return to its reserve.
        for _ in 0..8 {
            crate::state::with_test_directory(|file| {
                file.Flags |= wdk_sys::FO_FILE_OPEN_CANCELLED;
                let mut irp = wdk_sys::IRP::default();
                let mut stack = wdk_sys::IO_STACK_LOCATION::default();
                let status = unsafe {
                    // SAFETY: The file, IRP and stack outlive the actor turn that completes them.
                    queue_request(
                        reactor,
                        &mut irp,
                        &mut stack,
                        core::ptr::from_mut(file),
                        DispatchMajor::Close,
                    )
                }?;
                assert_eq!(status, wdk_sys::STATUS_PENDING);
                assert!(reactor.closed_handles.is_empty());
                assert!(!file.FsContext2.is_null());
                assert!(reactor.admit_pending_requests());
                assert!(reactor.drive_ready_operations());
                assert!(!reactor.has_active());
                assert!(file.FsContext2.is_null());
                assert_eq!(irp_status(&irp), wdk_sys::STATUS_SUCCESS);
                Ok(())
            })?;
        }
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
        let peer = ObservingOperation::boxed(&peer_events)?;
        let operation = ObservingOperation::boxed(&events)?;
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

/// Publishes nothing, but takes the same path to publication as a mutation.
#[derive(Debug)]
struct PublishingOperation {
    ticket: u64,
    events: Sender<Observed>,
}

impl CompletionOperation for PublishingOperation {
    fn advance(
        self: Box<Self>,
        event: CompletionEvent,
        _target: &mut super::ReactorTarget,
    ) -> OperationTransition {
        match event {
            CompletionEvent::Dispatch(DispatchEvent::IntentGranted(_)) => {
                assert!(self.events.send(Observed::Granted).is_ok());
                OperationTransition::Publish { publication: self }
            }
            CompletionEvent::Dispatch(DispatchEvent::CancelRequested) => {
                assert!(self.events.send(Observed::Cancelled).is_ok());
                OperationTransition::Retired
            }
            unexpected => super::unexpected_actor_action(format_args!(
                "unexpected publication event {unexpected:?}"
            )),
        }
    }

    fn record_storage_failure(
        &mut self,
        failure: StorageFailureClass,
        _target: &mut super::ReactorTarget,
    ) {
        super::unexpected_actor_action(format_args!(
            "a publication issued no storage request, but observed {failure:?}"
        ));
    }
}

impl super::PreparedPublication for PublishingOperation {
    fn ticket(&self) -> u64 {
        self.ticket
    }

    fn publish(
        self: Box<Self>,
        _access: &mut crate::state::MountedVolumeAccess<'_>,
    ) -> super::PublicationOutcome {
        assert!(self.events.send(Observed::Published).is_ok());
        super::PublicationOutcome::Published(OperationTransition::Retired)
    }
}

/// # Errors
/// Propagates mount, handle and IRP setup failures.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "a dismounted volume must outlive every closed handle and retire after the last one"
)]
#[expect(
    unsafe_code,
    reason = "the fixture files and IRP outlive the one actor pass that uses their addresses"
)]
fn admission_releases_closed_handles_that_retain_a_dismounted_volume() -> Result<(), DriverError> {
    use crate::state::{StorageSubmissionSource, VolumeCloseTarget, VolumeRetirement};
    crate::state::with_mounted_volume(|mounted| {
        with_mounted_host_actor(mounted, |MountedHostActor(reactor)| {
            let mut file = wdk_sys::FILE_OBJECT::default();
            let owner = unsafe {
                // SAFETY: The local FILE_OBJECT outlives every use of its address here.
                super::KernelFileObject::from_raw(core::ptr::from_mut(&mut file))
            }
            .ok_or(DriverError::InvalidParameter)?;
            let closed = reactor.with_mounted_access(|access| {
                let closed = crate::state::closed_volume_handle(access)?;
                // An unhealthy session ends without the lower writes of a clean close.
                access.record_durability_unknown();
                let preparation =
                    access.prepare_volume_close(VolumeCloseTarget::Dismount(owner))?;
                let transition = access.seal_volume_close(preparation)?;
                access.abandon_session();
                assert!(access.finish_abandoned_session().is_none());
                let ended =
                    access.finish_volume_close(transition, Err(DriverError::VolumeDismounted));
                assert_eq!(ended.result, Err(DriverError::VolumeDismounted));
                assert!(
                    access
                        .authorize_storage_submission(StorageSubmissionSource::Filesystem)
                        .is_err()
                );
                Ok::<_, DriverError>(closed)
            })?;
            reactor.closed_handles.push(closed);
            let retirement =
                || reactor.with_mounted_access(|access| access.recheck_terminal_retirement());
            assert_eq!(retirement(), VolumeRetirement::Retained);

            // The next admitted request finds the handle gone, whatever that request does.
            let mut next = wdk_sys::FILE_OBJECT::default();
            let mut irp = wdk_sys::IRP::default();
            let mut stack = wdk_sys::IO_STACK_LOCATION::default();
            let status = unsafe {
                // SAFETY: The file, IRP and stack outlive the admission pass that completes them.
                queue_request(
                    reactor,
                    &mut irp,
                    &mut stack,
                    core::ptr::from_mut(&mut next),
                    super::DispatchMajor::Cleanup,
                )
            }?;
            assert_eq!(status, wdk_sys::STATUS_PENDING);
            assert!(reactor.admit_pending_requests());
            assert_eq!(irp_status(&irp), wdk_sys::STATUS_INVALID_PARAMETER);
            assert!(reactor.closed_handles.is_empty());
            assert_eq!(retirement(), VolumeRetirement::Start);
            assert_eq!(retirement(), VolumeRetirement::Retained);
            Ok(())
        })
    })
}

/// # Errors
/// Requires a mounted actor with a free slot for each cancellation ordering.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "the observed events must agree on whether the publication or the cancellation won"
)]
fn cancellation_wins_only_before_publication() -> Result<(), DriverError> {
    crate::state::with_mounted_volume(|mounted| {
        with_mounted_host_actor(mounted, |MountedHostActor(reactor)| {
            for expected in [Observed::Published, Observed::Cancelled] {
                let (ticket, _activity) =
                    reactor.with_mounted_access(|access| access.admit_mutation())?;
                let (events, observed) = mpsc::channel();
                let operation =
                    memory::boxed_try_with(|| Ok(PublishingOperation { ticket, events }))?;
                let resources = ext4_core::MutationIntents::collect(core::iter::once(
                    ext4_core::MutationIntent::Update(ext4_core::MutationResource::VOLUME_METADATA),
                ))?;
                let index = reactor.reserve_active_slot(ExecutionClass::Ordinary)?;
                reactor.apply_transition(
                    index,
                    OperationTransition::RequestIntent {
                        request: super::IntentRequest::mutation(ticket, resources),
                        suspended: operation,
                    },
                );
                assert!(reactor.dispatch_ready_operations(|slot, transition| {
                    let publishes = matches!(transition, OperationTransition::Publish { .. });
                    if publishes && expected == Observed::Cancelled {
                        reactor
                            .cancel_ready
                            .fetch_or(slot_bit(slot), Ordering::Release);
                    }
                    reactor.apply_transition(slot, transition);
                }));
                assert_eq!(observed.try_recv(), Ok(Observed::Granted));
                assert_eq!(observed.try_recv(), Ok(expected));
                assert!(observed.try_recv().is_err());
            }
            Ok(())
        })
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
        let operation = ObservingOperation::boxed(&events)?;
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
fn driver_failures_and_high_slot_are_exact() {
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

/// Waits like a request that depends on the journal, and reports how the reactor ends the wait.
#[derive(Debug)]
struct WaitingOperation {
    barrier: Barrier,
    ended: Sender<Result<(), DriverError>>,
}

impl CompletionOperation for WaitingOperation {
    fn advance(
        self: Box<Self>,
        event: CompletionEvent,
        _target: &mut super::ReactorTarget,
    ) -> OperationTransition {
        let outcome = match event {
            CompletionEvent::Dispatch(DispatchEvent::Admitted) => {
                return OperationTransition::Wait {
                    condition: super::WaitCondition::Barrier(self.barrier),
                    suspended: self,
                };
            }
            CompletionEvent::BarrierReleased(permit) => {
                assert_eq!(permit.into_barrier(), self.barrier);
                Ok(())
            }
            CompletionEvent::VolumeFailed(error) => Err(error),
            unexpected => super::unexpected_actor_action(format_args!(
                "unexpected end of a journal wait {unexpected:?}"
            )),
        };
        assert!(self.ended.send(outcome).is_ok());
        OperationTransition::Retired
    }

    fn record_storage_failure(
        &mut self,
        failure: StorageFailureClass,
        _target: &mut super::ReactorTarget,
    ) {
        super::unexpected_actor_action(format_args!(
            "a journal wait issued no storage request, but observed {failure:?}"
        ));
    }
}

/// Lower commands that the actor issued.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct LowerTraffic {
    pub(crate) writes: u32,
    pub(crate) flushes: u32,
}

/// Host ownership of a real mounted scheduler; only lower transfers are adapted to RAM.
pub(crate) struct MountedHostActor<'actor>(&'actor CompletionReactor);

impl MountedHostActor<'_> {
    /// Enters the same exclusive mounted callback used for production event dispatch.
    pub(crate) fn with_access<R>(
        &self,
        work: impl FnOnce(&mut crate::state::MountedVolumeAccess<'_>) -> R,
    ) -> R {
        self.0.with_mounted_access(work)
    }

    /// Observes one idle signal even if two out-of-actor stream releases coalesce before waiting.
    /// # Errors
    /// Returns a scenario invariant failure for an unexpected pending event, missing terminal
    /// signal, producer failure or duplicate wake without another publication.
    pub(crate) fn await_retained_release(
        &self,
        release: impl FnOnce() + Send,
    ) -> Result<(), DriverError> {
        let reactor = self.0;
        let timestamp = || Ok(ext4_core::Ext4Timestamp::from_seconds(10));
        let wake = reactor.wake_event.get();
        let scan = wake.begin_scan();
        if reactor.has_active() || reactor.maintain_retained_reclaim(timestamp) {
            return Err(DriverError::InternalInvariantViolation);
        }
        // Releases race the end of the idle scan. No foreground request or
        // timer can restart reclamation on this path.
        let released = std::thread::scope(|scope| scope.spawn(release).join()).is_ok();
        if !released || !scan.wait_if_idle(Some(0)) || wake.begin_scan().wait_if_idle(Some(0)) {
            return Err(DriverError::InternalInvariantViolation);
        }
        Ok(())
    }

    /// Runs every expected no-IRP admission after a single wake, through the real scheduler.
    /// # Errors
    /// Returns a storage adapter failure or a wrong slot, snapshot, drain or media-phase outcome.
    pub(crate) fn reclaim_ready(
        &self,
        mut complete: impl FnMut(
            ext4_core::StorageRequest,
        ) -> ext4_core::Result<ext4_core::StorageCompletion>,
    ) -> Result<(), DriverError> {
        let reactor = self.0;
        let timestamp = || Ok(ext4_core::Ext4Timestamp::from_seconds(10));
        let freeze =
            reactor.with_mounted_access(|access| access.storage_access().begin_snapshot())?;
        let admitted_during_freeze = reactor.maintain_retained_reclaim(timestamp);
        drop(freeze);
        if admitted_during_freeze {
            return Err(DriverError::InternalInvariantViolation);
        }
        // A single stream may require several mutations depending on extent fragmentation and
        // external attributes. None of them writes anything before the journal's turn.
        self.reclaim_one(&mut complete)?;
        while self.with_access(|access| access.retained_reclaim_ready()) {
            self.reclaim_one(&mut complete)?;
        }
        let traffic = self.wait_for(Barrier::CheckpointDrain, |_request| false, &mut complete)?;
        if traffic.writes == 0
            || traffic.flushes == 0
            || !self.0.barrier_ready(Barrier::SnapshotDrain)?
            || !self.0.barrier_ready(Barrier::SessionDrain)?
        {
            return Err(DriverError::InternalInvariantViolation);
        }
        Ok(())
    }

    /// Lets one waiting request drive the journal until its wait ends. `refuse` selects commands
    /// that the lower device fails without a known effect.
    /// # Errors
    /// Returns the volume failure that ended the wait, a transport failure, or a wait that no
    /// journal step serves.
    pub(crate) fn wait_for(
        &self,
        barrier: Barrier,
        mut refuse: impl FnMut(&ext4_core::StorageRequest) -> bool,
        mut complete: impl FnMut(
            ext4_core::StorageRequest,
        ) -> ext4_core::Result<ext4_core::StorageCompletion>,
    ) -> Result<LowerTraffic, DriverError> {
        let reactor = self.0;
        let (ended, end) = mpsc::channel();
        let waiting = memory::boxed_try_with(|| Ok(WaitingOperation { barrier, ended }))?;
        let index = reactor.reserve_active_slot(ExecutionClass::Ordinary)?;
        reactor.install_admitted_at(
            index,
            AdmittedOperation::new(waiting, OperationAdmission::Device),
        );
        let mut traffic = LowerTraffic::default();
        loop {
            let dispatched = self.dispatch(&mut traffic, &mut refuse, &mut complete)?;
            if let Ok(outcome) = end.try_recv() {
                return outcome.map(|()| traffic);
            }
            if !reactor.maintain_journal() && !dispatched {
                return Err(DriverError::InternalInvariantViolation);
            }
        }
    }

    /// Runs every ready operation, replacing only lower storage submission.
    /// # Errors
    /// Returns a failure of the replacement transport after retiring the affected operation.
    fn dispatch(
        &self,
        traffic: &mut LowerTraffic,
        refuse: &mut impl FnMut(&ext4_core::StorageRequest) -> bool,
        complete: &mut impl FnMut(
            ext4_core::StorageRequest,
        ) -> ext4_core::Result<ext4_core::StorageCompletion>,
    ) -> Result<bool, DriverError> {
        let reactor = self.0;
        let mut transport_error = None;
        let progressed = reactor.dispatch_ready_operations(|index, transition| {
            let OperationTransition::SubmitLower {
                request, suspended, ..
            } = transition
            else {
                reactor.apply_transition(index, transition);
                return;
            };
            match request {
                ext4_core::StorageRequest::Write { .. } => {
                    traffic.writes = traffic.writes.saturating_add(1);
                }
                ext4_core::StorageRequest::Flush { .. } => {
                    traffic.flushes = traffic.flushes.saturating_add(1);
                }
                ext4_core::StorageRequest::Read { .. } => {}
            }
            if refuse(&request) {
                reactor.resume_storage_failure(
                    index,
                    suspended,
                    request,
                    ext4_core::Error::DeviceIo,
                    StorageFailureClass::DurabilityUnknown { completed: 0 },
                );
                return;
            }
            match complete(request) {
                Ok(transfer) => reactor.set_ready_operation_event(
                    index,
                    suspended,
                    CompletionEvent::Dispatch(DispatchEvent::StorageCompleted(transfer)),
                ),
                Err(error) => {
                    transport_error = Some(error);
                    drop(suspended);
                    reactor.retire_operation(index);
                }
            }
        });
        match transport_error {
            Some(error) => Err(error.into()),
            None => Ok(progressed),
        }
    }

    /// Drives one real operation, replacing only lower storage submission.
    /// # Errors
    /// Returns a fixture transfer failure, an unexpected concurrent slot, a lower write, or a
    /// change that is already durable.
    fn reclaim_one(
        &self,
        mut complete: impl FnMut(
            ext4_core::StorageRequest,
        ) -> ext4_core::Result<ext4_core::StorageCompletion>,
    ) -> Result<(), DriverError> {
        let reactor = self.0;
        let timestamp = || Ok(ext4_core::Ext4Timestamp::from_seconds(10));
        if !reactor.admit_pending_requests_at(timestamp)
            || !reactor.has_active()
            || reactor.maintain_retained_reclaim(timestamp)
            || reactor.barrier_ready(Barrier::SnapshotDrain)?
            || reactor.barrier_ready(Barrier::SessionDrain)?
        {
            return Err(DriverError::InternalInvariantViolation);
        }
        let mut traffic = LowerTraffic::default();
        let progressed = self.dispatch(&mut traffic, &mut |_request| false, &mut complete)?;
        if !progressed
            || reactor.has_active()
            || traffic != LowerTraffic::default()
            || reactor.barrier_ready(Barrier::SnapshotDrain)?
        {
            return Err(DriverError::InternalInvariantViolation);
        }
        Ok(())
    }
}

/// Runs a real initialized, mounted reactor with host-only lower transport.
/// # Errors
/// Propagates startup allocation or an observed fixture failure before reactor teardown.
pub(crate) fn with_mounted_host_actor(
    mounted: crate::state::MountedVolumeBinding,
    run: impl FnOnce(MountedHostActor<'_>) -> Result<(), DriverError>,
) -> Result<(), DriverError> {
    with_host_actor(super::ReactorTarget::MountedVolume(mounted), |reactor| {
        run(MountedHostActor(reactor))
    })
}

impl MountedHostActor<'_> {
    /// Drives one request and the journal until its IRP completes, and returns the IRP status.
    /// # Errors
    /// Propagates request setup and transport failures, or reports a request that no journal
    /// step advances.
    pub(crate) fn run_request(
        &self,
        start: impl FnOnce(
            super::OwnedIrp,
            &mut crate::state::MountedVolumeAccess<'_>,
        ) -> Result<
            OperationTransition,
            crate::request::operation::AdmitOperationError,
        >,
        complete: &mut dyn FnMut(
            ext4_core::StorageRequest,
        ) -> ext4_core::Result<ext4_core::StorageCompletion>,
    ) -> Result<wdk_sys::NTSTATUS, DriverError> {
        let reactor = self.0;
        with_flush_irp(reactor, |owned| {
            let transition = started(reactor.with_mounted_access(|access| start(owned, access)))?;
            let index = reactor.reserve_active_slot(ExecutionClass::Ordinary)?;
            reactor.apply_transition(index, transition);
            while reactor.has_active() {
                let dispatched = self.dispatch(
                    &mut LowerTraffic::default(),
                    &mut |_request| false,
                    &mut |request| complete(request),
                )?;
                if reactor.has_active() && !reactor.maintain_journal() && !dispatched {
                    return Err(DriverError::InternalInvariantViolation);
                }
            }
            Ok(())
        })
    }
}

impl MountedHostActor<'_> {
    /// Runs an attribute query for `name` after its media admission. Returns the final IRP
    /// status with the issuer's record.
    /// # Errors
    /// Propagates request setup and transport failures, or reports a query that stops early.
    pub(crate) fn query_open(
        &self,
        name: &str,
        desired_access: wdk_sys::ACCESS_MASK,
        complete: &mut dyn FnMut(
            ext4_core::StorageRequest,
        ) -> ext4_core::Result<ext4_core::StorageCompletion>,
    ) -> Result<(wdk_sys::NTSTATUS, wdk_sys::FILE_NETWORK_OPEN_INFORMATION), DriverError> {
        let reactor = self.0;
        with_open_query(reactor, name, desired_access, |owned| {
            let operation = started(reactor.with_mounted_access(|access| {
                crate::request::operation::read(
                    owned,
                    crate::request::operation::ReadRequestKind::QueryOpen,
                    access,
                )
            }))?;
            let index = reactor.reserve_active_slot(ExecutionClass::Ordinary)?;
            reactor.install_admitted_at(
                index,
                AdmittedOperation::new(operation, OperationAdmission::Device),
            );
            while reactor.has_active() {
                let progressed = self.dispatch(
                    &mut LowerTraffic::default(),
                    &mut |_request| false,
                    &mut |request| complete(request),
                )?;
                if reactor.has_active() && !progressed {
                    return Err(DriverError::InternalInvariantViolation);
                }
            }
            Ok(())
        })
    }
}

/// Lends one captured attribute query for the volume root to `inspect`, then completes it.
/// # Errors
/// Propagates actor initialization and capture failures.
pub(crate) fn inspect_open_query<R>(
    inspect: impl FnOnce(&mut super::OwnedIrp) -> R,
) -> Result<R, DriverError> {
    let mut outcome = None;
    with_actor(|reactor| {
        with_open_query(reactor, "\\", wdk_sys::FILE_READ_ATTRIBUTES, |mut owned| {
            outcome = Some(inspect(&mut owned));
            owned
                .prepare_result(Err(DriverError::NotSupported))
                .notify();
            Ok(())
        })
        .map(|_answer| ())
    })?;
    outcome.ok_or(DriverError::InternalInvariantViolation)
}

/// Lends one captured attribute query, and returns its final status with the issuer's record.
/// `run` must complete the request before it returns.
/// # Errors
/// Propagates capture failures and those of `run`, or reports an invariant violation when the
/// query changed the issuer's FILE_OBJECT or access state.
#[expect(
    unsafe_code,
    reason = "the IRP, its create parameters and record stay in this frame until completion"
)]
fn with_open_query(
    reactor: &CompletionReactor,
    name: &str,
    desired_access: wdk_sys::ACCESS_MASK,
    run: impl FnOnce(super::OwnedIrp) -> Result<(), DriverError>,
) -> Result<(wdk_sys::NTSTATUS, wdk_sys::FILE_NETWORK_OPEN_INFORMATION), DriverError> {
    let mut units = name.encode_utf16().collect::<alloc::vec::Vec<_>>();
    let length =
        u16::try_from(size_of_val(units.as_slice())).map_err(|_| DriverError::InvalidParameter)?;
    let mut file = wdk_sys::FILE_OBJECT {
        FileName: wdk_sys::UNICODE_STRING {
            Length: length,
            MaximumLength: length,
            Buffer: units.as_mut_ptr(),
        },
        ..Default::default()
    };
    let mut state = wdk_sys::ACCESS_STATE {
        RemainingDesiredAccess: desired_access,
        ..Default::default()
    };
    let mut security = wdk_sys::IO_SECURITY_CONTEXT {
        AccessState: &raw mut state,
        DesiredAccess: desired_access,
        ..Default::default()
    };
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        FileObject: &raw mut file,
        ..Default::default()
    };
    stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
        SecurityContext: &raw mut security,
        Options: wdk_sys::FILE_OPEN << 24,
        ..Default::default()
    };
    let mut record = wdk_sys::FILE_NETWORK_OPEN_INFORMATION::default();
    let mut irp = wdk_sys::IRP {
        UserBuffer: (&raw mut record).cast(),
        ..Default::default()
    };
    irp.IoStatus.__bindgen_anon_1.Status = wdk_sys::STATUS_PENDING;
    irp.Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = &raw mut stack;
    let received = unsafe {
        // SAFETY: This frame retains every request object until `run` has completed the IRP.
        super::ReceivedIrp::decode(reactor.device.as_ptr(), &raw mut irp)
    }?;
    let pending = super::PendingIrp::capture(received, super::RequestEntry::OpenQuery)
        .map_err(|_| DriverError::InvalidParameter)?;
    run(unsafe {
        // SAFETY: Publication returned the sole pointer to this never-enqueued IRP.
        super::OwnedIrp::from_queued_raw(reactor.device, pending.publish())
    })?;
    // The issuer can still open this FILE_OBJECT with the same access state.
    if !file.FsContext.is_null()
        || !file.FsContext2.is_null()
        || !file.Vpb.is_null()
        || state.PreviouslyGrantedAccess != 0
        || state.RemainingDesiredAccess != desired_access
    {
        return Err(DriverError::InternalInvariantViolation);
    }
    Ok((irp_status(&irp), record))
}

/// Completes the IRP of a request that could not start.
/// # Errors
/// Returns the reason after its IRP has completed with it.
fn started<T>(
    outcome: Result<T, crate::request::operation::AdmitOperationError>,
) -> Result<T, DriverError> {
    outcome.map_err(|failure| {
        let (error, owned) = failure.into_parts();
        owned.prepare_result(Err(error)).notify();
        error
    })
}

/// Lends one captured flush IRP without a FILE_OBJECT, and returns the status that it completed
/// with. `run` must complete the request before it succeeds.
/// # Errors
/// Propagates capture failures and those of `run`.
#[expect(
    unsafe_code,
    reason = "the IRP and its stack stay in this frame until the actor has completed the request"
)]
fn with_flush_irp(
    reactor: &CompletionReactor,
    run: impl FnOnce(super::OwnedIrp) -> Result<(), DriverError>,
) -> Result<wdk_sys::NTSTATUS, DriverError> {
    let major = super::DispatchMajor::FlushBuffers;
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        MajorFunction: u8::try_from(major.table_index())
            .map_err(|_| DriverError::InvalidParameter)?,
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    let mut irp = wdk_sys::IRP::default();
    irp.IoStatus.__bindgen_anon_1.Status = wdk_sys::STATUS_PENDING;
    irp.Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = &raw mut stack;
    let received = unsafe {
        // SAFETY: This frame retains the IRP and stack through completion.
        super::ReceivedIrp::decode(reactor.device.as_ptr(), &raw mut irp)
    }?;
    let pending =
        super::PendingIrp::capture(received, major).map_err(|_| DriverError::InvalidParameter)?;
    run(unsafe {
        // SAFETY: Publication returned the sole pointer to this never-enqueued IRP.
        super::OwnedIrp::from_queued_raw(reactor.device, pending.publish())
    })?;
    Ok(irp_status(&irp))
}

/// Cancels one mounted request whose native work was prepared but never queued, and returns the
/// status its IRP completed with.
///
/// `suspend` places the request in the state that retains the IRP during that work.
/// # Errors
/// Propagates mount, capture, slot and operation setup failures.
pub(crate) fn cancel_before_native_work(
    suspend: impl FnOnce(
        super::OwnedIrp,
        &mut crate::state::MountedVolumeAccess<'_>,
    )
        -> Result<SuspendedOperation, crate::request::operation::AdmitOperationError>,
) -> Result<wdk_sys::NTSTATUS, DriverError> {
    let mut status = wdk_sys::STATUS_PENDING;
    crate::state::with_mounted_volume(|mounted| {
        with_mounted_host_actor(mounted, |MountedHostActor(reactor)| {
            status = with_flush_irp(reactor, |owned| {
                let operation =
                    started(reactor.with_mounted_access(|access| suspend(owned, access)))?;
                let index = reactor.reserve_active_slot(ExecutionClass::Ordinary)?;
                reactor.set_ready_operation_event(
                    index,
                    operation,
                    CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
                );
                reactor.drive_ready_operations();
                Ok(())
            })?;
            Ok(())
        })
    })?;
    Ok(status)
}
