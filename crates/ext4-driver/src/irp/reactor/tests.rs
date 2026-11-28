use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;

use ext4_core::OperationEvent;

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

/// # Panics
/// Fails if an unqueued native verify cancellation becomes an unexpected event, or if a
/// confirmed media mismatch is discarded when cancellation also becomes pending.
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
            CompletionEvent::Core(OperationEvent::CancelRequested),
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

/// # Panics
/// Native completion remains deliverable even when cancellation wins a concurrent race.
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
        CompletionEvent::Core(OperationEvent::Admitted).prefer_cancellation(true),
        CompletionEvent::Core(OperationEvent::CancelRequested)
    ));
}

/// # Panics
/// Panics if normal queue exhaustion refuses terminal release or cancellation removes it.
#[test]
#[expect(
    unsafe_code,
    reason = "the fixture owns final-address reactor, FILE_OBJECT and IRP storage through queue release"
)]
#[expect(
    clippy::expect_used,
    reason = "fixture-owned pointers and decoded request stacks are required test preconditions"
)]
fn terminal_queue_survives_normal_budget_exhaustion_and_cleanup_cancellation() {
    let mut raw_device = wdk_sys::DEVICE_OBJECT::default();
    let mut raw_file = wdk_sys::FILE_OBJECT::default();
    let device = unsafe {
        // SAFETY: This fixture retains its live device through reactor destruction.
        KernelDevice::from_raw(core::ptr::from_mut(&mut raw_device))
    }
    .expect("fixture owns a non-null kernel identity");
    let file = unsafe {
        // SAFETY: All queued IRPs refer to this fixture until their completion owners release.
        KernelFileObject::from_raw(core::ptr::from_mut(&mut raw_file))
    }
    .expect("fixture owns a non-null kernel identity");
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
        stack.MajorFunction =
            u8::try_from(major.table_index()).expect("fixture supplies a valid request stack");
        irp.Tail
            .Overlay
            .__bindgen_anon_2
            .__bindgen_anon_1
            .CurrentStackLocation = core::ptr::from_mut(stack);
        let received = unsafe {
            // SAFETY: Reactor dispatch receives unique IRP ownership; fixture storage remains live.
            super::ReceivedIrp::decode(device.as_ptr(), core::ptr::from_mut(irp))
        }
        .expect("fixture supplies a valid request stack");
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

#[derive(Debug)]
struct TestOperation;

/// # Panics
///
/// Panics if the shared delayed-close timer loses its one-obligation state transition.
#[test]
fn delayed_close_timer_has_one_explicit_arming_obligation() {
    let armed = ActorTimerState::Idle.arm(());
    assert_eq!(armed, ActorTimerState::Armed(()));
    assert_eq!(armed.disarm(), ActorTimerState::Idle);
}

/// # Panics
///
/// Panics when a failed volume wait produces a success permit or loses the native status.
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
                crate::irp::PassiveWorkCompletion::Flush(result)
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
                crate::irp::PassiveWorkCompletion::PrepareVerity(result) => {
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
///
/// # Panics
///
/// This test has no runtime failure path. Compilation fails if operations stop consuming one
/// concrete event or durable publication gains a second construction path.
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

/// # Panics
///
/// Panics if typed handle lanes lose their admission, cancellation, or terminal-barrier
/// distinctions.
#[test]
#[expect(
    unsafe_code,
    reason = "this audited kernel or raw-memory item documents each unsafe operation with a local SAFETY invariant"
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
        operation.advance(CompletionEvent::Core(OperationEvent::Admitted), &mut target),
        OperationTransition::Retired
    ));
}

/// # Panics
///
/// Panics if callback publication is lost before, or remains legal after, the exact
/// effect-bearing write boundary.
#[test]
#[expect(
    unsafe_code,
    reason = "this audited kernel or raw-memory item documents each unsafe operation with a local SAFETY invariant"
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
        CompletionEvent::Core(OperationEvent::CancelRequested)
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

/// # Panics
///
/// Panics if intrusive completion inbox removal or error-domain mapping changes silently.
#[test]
#[expect(
    unsafe_code,
    reason = "this audited kernel or raw-memory item documents each unsafe operation with a local SAFETY invariant"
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
