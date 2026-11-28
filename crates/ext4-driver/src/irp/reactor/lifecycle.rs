//! Stable-address reactor initialization, expanded-stack startup and rundown.

use super::*;
use crate::kernel::operational_trace::{OperationalOutcome, OperationalPath};
use crate::memory::InPlaceInitialization;

#[cfg(not(test))]
use super::pending_irps::{
    csq_acquire_lock, csq_complete_canceled_irp, csq_insert_irp, csq_peek_next_irp,
    csq_release_lock, csq_remove_irp, initialize_list_head,
};

/// Stack bytes guaranteed to every reactor actor turn.
///
/// Each actor turn runs ext4 resolution, journal preparation and publication to completion on
/// one stack, then calls lower drivers, Cache Manager, FsRtl and pool routines from that depth.
/// The reactor therefore runs its whole lifetime inside one expanded-stack callout of the largest
/// size the kernel supports. `production-reachability` reads this argument from the emitted call
/// and requires the deepest Rust frame chain reachable from the callout to leave one standard
/// kernel stack for those foreign callouts.
#[cfg(not(test))]
const REACTOR_STACK_BYTES: u32 = wdk_sys::MAXIMUM_EXPANSION_SIZE;

/// Proof that the current thread executes inside the reactor's expanded-stack callout.
///
/// Only [`completion_reactor_on_expanded_stack`] constructs it, so operation execution cannot be
/// started on a standard-size system-thread stack.
#[cfg(not(test))]
pub(super) struct ExpandedReactorStack(());

/// The only two outcomes a starting reactor thread may publish.
#[cfg(not(test))]
#[derive(Clone, Copy, Debug)]
enum StartOutcome {
    /// The expanded stack is active and the actor loop follows.
    Running,
    /// The kernel refused the expanded stack; no actor work will execute.
    Refused,
}

/// Dedicated PASSIVE_LEVEL reactor thread entry.
/// # Safety
///
/// `context` must be the stable reactor address passed to `PsCreateSystemThread`.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "this audited kernel or raw-memory item documents each unsafe operation with a local SAFETY invariant"
)]
unsafe extern "C" fn completion_reactor_thread(context: PVOID) {
    let Some(reactor) = NonNull::new(context.cast::<CompletionReactor>()) else {
        let _status = unsafe {
            // SAFETY: This callback is a system thread and cannot return to a caller.
            ffi::PsTerminateSystemThread(DriverError::InternalInvariantViolation.ntstatus())
        };
        return;
    };
    let status = unsafe {
        // SAFETY: The callout receives the same stable reactor address. The kernel returns only
        // after the callout has returned, or without calling it when the stack is unavailable.
        ffi::KeExpandKernelStackAndCalloutEx(
            Some(completion_reactor_on_expanded_stack),
            reactor.as_ptr().cast::<c_void>(),
            wdk_sys::SIZE_T::from(REACTOR_STACK_BYTES),
            0,
            core::ptr::null_mut(),
        )
    };
    if status < STATUS_SUCCESS {
        unsafe {
            // SAFETY: Initialization waits on this startup report and joins this thread before
            // releasing the storage; the reactor is not accessed after the report.
            reactor.as_ref()
        }
        .publish_start(StartOutcome::Refused);
        let _status = unsafe {
            // SAFETY: No expanded-stack callout is active on this thread.
            ffi::PsTerminateSystemThread(status)
        };
        return;
    }
    let _status = unsafe {
        // SAFETY: The callout returned after the reactor published Stopped.
        ffi::PsTerminateSystemThread(STATUS_SUCCESS)
    };
}

/// Runs the whole reactor lifetime on the expanded stack provided by the kernel.
/// # Safety
///
/// `parameter` must be the stable reactor address passed by [`completion_reactor_thread`].
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "this audited kernel or raw-memory item documents each unsafe operation with a local SAFETY invariant"
)]
unsafe extern "C" fn completion_reactor_on_expanded_stack(parameter: PVOID) {
    let Some(reactor) = NonNull::new(parameter.cast::<CompletionReactor>()) else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    let reactor = unsafe {
        // SAFETY: Thread creation passed the stable reactor address and teardown joins this thread.
        reactor.as_ref()
    };
    reactor.publish_start(StartOutcome::Running);
    reactor.run(&ExpandedReactorStack(()));
}

impl CompletionReactor {
    /// Initializes one reactor directly in stable device-extension storage.
    /// # Safety
    ///
    /// `reactor` must remain at this address through [`Self::release_at`]. Its owner must close
    /// and drain every dispatch borrow before beginning release.
    /// # Errors
    ///
    /// Returns an error when native queue, event, timer, cancel, or worker-thread initialization
    /// cannot be completed.
    #[expect(
        unsafe_code,
        reason = "this audited kernel or raw-memory item documents each unsafe operation with a local SAFETY invariant"
    )]
    pub(crate) unsafe fn initialize_at(
        reactor: *mut Self,
        device: KernelDevice,
        target: ReactorTarget,
        trace: OperationalTrace,
    ) -> DriverResult<()> {
        let reactor_storage = NonNull::new(reactor).ok_or(DriverError::InvalidParameter)?;
        let completion_rundown = CompletionRundown::try_new()?;
        #[cfg(not(test))]
        let notifications =
            crate::irp::notification::NotificationPool::try_new(device, reactor_storage)?;
        let finalization = crate::request::operation::prepare_finalization()?;
        #[cfg(not(test))]
        let finalization_work = PassiveWorkEnvelope::prepare_reserve(
            device,
            completion_rundown
                .acquire()?
                .ok_or(DriverError::InvalidDeviceRequest)?,
        )?;
        #[cfg(not(test))]
        let mut target = target;
        #[cfg(not(test))]
        let journal_close_work = match &mut target {
            ReactorTarget::MountedVolume(binding) => binding.with_access(|access| {
                if access.mounted_profile().journal_target()
                    == Some(ext4_core::StorageTarget::ExternalJournal)
                {
                    PassiveWorkEnvelope::prepare_request(
                        device,
                        completion_rundown
                            .acquire()?
                            .ok_or(DriverError::InvalidDeviceRequest)?,
                    )
                    .map(Some)
                } else {
                    Ok(None)
                }
            })?,
            ReactorTarget::ControlDevice(_) => None,
        };
        // Complete fallible preparation before moving resource owners into raw fields. Every
        // remaining field constructor is infallible; native setup below is guarded as one value.
        let destination = unsafe {
            // SAFETY: This field belongs to exclusive final-address initialization.
            core::ptr::addr_of_mut!((*reactor).paging_pending)
        };
        unsafe {
            // SAFETY: The projected destination is initialized once before reactor publication.
            destination.write(AtomicUsize::new(0));
        };
        let destination = unsafe {
            // SAFETY: This field belongs to exclusive final-address initialization.
            core::ptr::addr_of_mut!((*reactor).terminal_pending)
        };
        unsafe {
            // SAFETY: The projected destination is initialized once before reactor publication.
            destination.write(AtomicUsize::new(0));
        };
        let destination = unsafe {
            // SAFETY: This field belongs to exclusive final-address initialization.
            core::ptr::addr_of_mut!((*reactor).deferred_notification_head)
        };
        unsafe {
            // SAFETY: The projected destination is initialized once before reactor publication.
            destination.write(UnsafeCell::new(LIST_ENTRY::default()));
        };
        let destination = unsafe {
            // SAFETY: This field belongs to exclusive final-address initialization.
            core::ptr::addr_of_mut!((*reactor).terminal_head)
        };
        unsafe {
            // SAFETY: The projected destination is initialized once before reactor publication.
            destination.write(UnsafeCell::new(LIST_ENTRY::default()));
        };
        let destination = unsafe {
            // SAFETY: This field belongs to exclusive final-address initialization.
            core::ptr::addr_of_mut!((*reactor).finalization)
        };
        unsafe {
            // SAFETY: The projected destination is initialized once before reactor publication.
            destination.write(UnsafeCell::new(finalization));
        };
        #[cfg(not(test))]
        let destination = unsafe {
            // SAFETY: This field belongs to exclusive final-address initialization.
            core::ptr::addr_of_mut!((*reactor).finalization_work)
        };
        #[cfg(not(test))]
        unsafe {
            // SAFETY: The projected destination is initialized once before reactor publication.
            destination.write(UnsafeCell::new(Some(finalization_work)));
        };
        #[cfg(not(test))]
        let destination = unsafe {
            // SAFETY: Mount initialization exclusively owns this disjoint field's storage.
            core::ptr::addr_of_mut!((*reactor).journal_close_work)
        };
        #[cfg(not(test))]
        unsafe {
            // SAFETY: This disjoint field is initialized once before any actor or device observer.
            destination.write(UnsafeCell::new(journal_close_work));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).csq)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(wdk_sys::IO_CSQ::default());
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).lock)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(UnsafeCell::new(0));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).pending_head)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(UnsafeCell::new(LIST_ENTRY::default()));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).completion_head)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(UnsafeCell::new(LIST_ENTRY::default()));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).control_completion_head)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(UnsafeCell::new(LIST_ENTRY::default()));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).passive_completion_head)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(UnsafeCell::new(LIST_ENTRY::default()));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).oplock_completion_head)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(UnsafeCell::new(LIST_ENTRY::default()));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).ordinary_pending)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(AtomicUsize::new(0));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).release_pending)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(AtomicUsize::new(0));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).verification_pending)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(AtomicUsize::new(0));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).wake_event)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(UnsafeCell::new(wdk_sys::KEVENT::default()));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).startup_event)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(UnsafeCell::new(wdk_sys::KEVENT::default()));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).timer_ready)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(AtomicU64::new(0));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).delayed_close_ready)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(AtomicU8::new(0));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).cancel_ready)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(AtomicU64::new(0));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).lifecycle)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(AtomicU8::new(ReactorState::Starting.as_raw()));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).completion_rundown)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(completion_rundown);
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).thread_handle)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(AtomicPtr::new(core::ptr::null_mut()));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).delayed_close_timer)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(ActorTimerEnvelope::inert(ActorTimerPurpose::DelayedClose));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).delayed_close_timer_state)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(UnsafeCell::new(ActorTimerState::Idle));
        }
        let destination = unsafe {
            // SAFETY: Exclusive final-address initialization owns this disjoint native timer.
            core::ptr::addr_of_mut!((*reactor).ownership_timer)
        };
        unsafe {
            // SAFETY: No callback exists until the subsequent final-address timer initialization.
            destination.write(ActorTimerEnvelope::inert(ActorTimerPurpose::Ownership));
        }
        let destination = unsafe {
            // SAFETY: Exclusive initialization owns the actor's timer obligation and observation.
            core::ptr::addr_of_mut!((*reactor).ownership_timer_state)
        };
        unsafe {
            // SAFETY: This field is initialized once before actor or callback publication.
            destination.write(UnsafeCell::new(ActorTimerState::Idle));
        }
        let destination = unsafe {
            // SAFETY: Exclusive initialization owns this callback publication atomic.
            core::ptr::addr_of_mut!((*reactor).ownership_timer_ready)
        };
        unsafe {
            // SAFETY: No DPC or actor can observe this field before initialization completes.
            destination.write(AtomicU8::new(0));
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).device)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(device);
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).trace)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(trace);
        }
        let destination = unsafe {
            // SAFETY: Raw projection into the caller's exclusive, final-address reactor storage.
            core::ptr::addr_of_mut!((*reactor).target)
        };
        unsafe {
            // SAFETY: This field is initialized exactly once before any reactor observer exists.
            destination.write(UnsafeCell::new(target));
        }
        let actor_slots = unsafe {
            // SAFETY: The unpublished reactor owns the uninitialized slot registry.
            core::ptr::addr_of_mut!((*reactor).slots)
        };
        let actor_slots = UnsafeCell::raw_get(actor_slots);
        let destination = unsafe {
            // SAFETY: Project the disjoint array without borrowing the registry.
            core::ptr::addr_of_mut!((*actor_slots).payloads)
        };
        let slots = unsafe {
            // SAFETY: UnsafeCell and MaybeUninit preserve layout; every slot is exclusively owned.
            &mut *destination.cast::<[core::mem::MaybeUninit<ShellSlot>; MAX_OPERATIONS]>()
        };
        for slot in slots {
            slot.write(ShellSlot::vacant());
        }
        let destination = unsafe {
            // SAFETY: Project the uninitialized array without borrowing the complete reactor.
            core::ptr::addr_of_mut!((*reactor).operation_timers)
        };
        let slots = unsafe {
            // SAFETY: MaybeUninit preserve layout; every slot is exclusively owned.
            &mut *destination
                .cast::<[core::mem::MaybeUninit<OperationTimerEnvelope>; MAX_OPERATIONS]>()
        };
        for (index, slot) in slots.iter_mut().enumerate() {
            slot.write(OperationTimerEnvelope::inert(index));
        }
        let destination = unsafe {
            // SAFETY: Project the uninitialized array without borrowing the complete reactor.
            core::ptr::addr_of_mut!((*reactor).cancel_envelopes)
        };
        let slots = unsafe {
            // SAFETY: MaybeUninit preserve layout; every slot is exclusively owned.
            &mut *destination
                .cast::<[core::mem::MaybeUninit<ActiveCancelEnvelope>; MAX_OPERATIONS]>()
        };
        for (index, slot) in slots.iter_mut().enumerate() {
            slot.write(ActiveCancelEnvelope::inert(index));
        }
        let scheduler = unsafe {
            // SAFETY: The scheduler field is still uninitialized and exclusively owned.
            core::ptr::addr_of_mut!((*actor_slots).scheduler)
        };
        let scheduler = unsafe {
            // SAFETY: UnsafeCell and MaybeUninit preserve Scheduler layout and alignment.
            &mut *scheduler.cast::<core::mem::MaybeUninit<Scheduler>>()
        };
        Scheduler::initialize(scheduler);
        #[cfg(not(test))]
        let notification_destination = unsafe {
            // SAFETY: This final-address field is uninitialized and uniquely owned; the pool
            // finished all fallible construction before other fields moved into this storage.
            core::ptr::addr_of_mut!((*reactor).notifications)
        };
        #[cfg(not(test))]
        unsafe {
            // SAFETY: The projected field has not been initialized and remains exclusively owned.
            notification_destination.write(notifications);
        }
        let initialization = unsafe {
            // SAFETY: Every field and array element now holds a valid value at its final address.
            InPlaceInitialization::assume_init(reactor_storage)
        };
        #[cfg(not(test))]
        {
            let csq = unsafe {
                // SAFETY: Initialization exclusively owns this field before any shared reactor
                // reference or native callback is published.
                core::ptr::addr_of_mut!((*reactor_storage.as_ptr()).csq)
            };
            let status = unsafe {
                // SAFETY: The CSQ field is exclusively writable. Registration installs callbacks
                // without invoking them; no request can reach this unpublished device yet.
                ffi::IoCsqInitialize(
                    csq,
                    Some(csq_insert_irp),
                    Some(csq_remove_irp),
                    Some(csq_peek_next_irp),
                    Some(csq_acquire_lock),
                    Some(csq_release_lock),
                    Some(csq_complete_canceled_irp),
                )
            };
            if status < STATUS_SUCCESS {
                return Err(DriverError::InsufficientResources);
            }
        }
        let reactor = unsafe {
            // SAFETY: Initialization is complete for every non-interior-mutable field. From this
            // point native setup and callbacks share the original allocation pointer; no exclusive
            // reactor reborrow may invalidate their retained pointers. Guard rollback still owns
            // destruction until the infallible handoff after successful thread creation.
            reactor_storage.as_ref()
        };
        // Keep this check exhaustive: new fields need an explicit initialization proof above.
        let Self {
            csq: _,
            lock: _,
            pending_head: _,
            completion_head: _,
            control_completion_head: _,
            passive_completion_head: _,
            oplock_completion_head: _,
            ordinary_pending: _,
            release_pending: _,
            verification_pending: _,
            paging_pending: _,
            terminal_pending: _,
            terminal_head: _,
            deferred_notification_head: _,
            finalization: _,
            #[cfg(not(test))]
                finalization_work: _,
            #[cfg(not(test))]
                journal_close_work: _,
            wake_event: _,
            startup_event: _,
            timer_ready: _,
            delayed_close_ready: _,
            cancel_ready: _,
            lifecycle: _,
            completion_rundown: _,
            #[cfg(not(test))]
                notifications: _,
            thread_handle: _,
            delayed_close_timer: _,
            delayed_close_timer_state: _,
            ownership_timer: _,
            ownership_timer_state: _,
            ownership_timer_ready: _,
            device: _,
            trace: _,
            target: _,
            slots: _,
            operation_timers: _,
            cancel_envelopes: _,
        } = reactor;
        unsafe {
            // SAFETY: This is an exclusive, final-address list head before reactor publication.
            initialize_list_head(reactor.pending_head.get());
        }
        unsafe {
            // SAFETY: Exclusive final-address initialization owns the terminal FIFO head.
            initialize_list_head(reactor.terminal_head.get());
        }
        unsafe {
            // SAFETY: Exclusive final-address initialization owns the completion backlog head.
            initialize_list_head(reactor.deferred_notification_head.get());
        }
        unsafe {
            // SAFETY: This is an exclusive, final-address list head before reactor publication.
            initialize_list_head(reactor.completion_head.get());
        }
        unsafe {
            // SAFETY: This is an exclusive, final-address list head before reactor publication.
            initialize_list_head(reactor.control_completion_head.get());
        }
        unsafe {
            // SAFETY: This is an exclusive, final-address list head before reactor publication.
            initialize_list_head(reactor.passive_completion_head.get());
        }
        unsafe {
            // SAFETY: This is an exclusive, final-address list head before reactor publication.
            initialize_list_head(reactor.oplock_completion_head.get());
        }
        #[cfg(not(test))]
        for timer in &reactor.operation_timers {
            unsafe {
                // SAFETY: Every timer and the reactor itself are now at their final addresses.
                timer.initialize(reactor_storage);
            }
        }
        #[cfg(not(test))]
        unsafe {
            // SAFETY: The shared timer and reactor have both reached their final addresses.
            reactor.delayed_close_timer.initialize(reactor_storage);
        }
        #[cfg(not(test))]
        unsafe {
            // SAFETY: This independently routed timer shares the same final-address owner lifetime.
            reactor.ownership_timer.initialize(reactor_storage);
        }
        #[cfg(not(test))]
        for envelope in &reactor.cancel_envelopes {
            let destination = unsafe {
                // SAFETY: Reactor storage is now final-address and remains live through drain.
                ActiveCancelDestination::new(
                    reactor_storage.cast::<c_void>(),
                    publish_active_cancel,
                )
            };
            unsafe {
                // SAFETY: Each fixed envelope is initialized exactly once before device exposure.
                envelope.initialize(destination);
            }
        }

        #[cfg(not(test))]
        {
            unsafe {
                // SAFETY: Stable reactor-owned spin-lock storage.
                ffi::KeInitializeSpinLock(reactor.lock.get());
            }
            unsafe {
                // SAFETY: Stable event storage initialized before thread publication.
                ffi::KeInitializeEvent(
                    reactor.wake_event.get(),
                    wdk_sys::_EVENT_TYPE::SynchronizationEvent,
                    0,
                );
            }
            unsafe {
                // SAFETY: Stable event storage initialized before thread publication.
                ffi::KeInitializeEvent(
                    reactor.startup_event.get(),
                    wdk_sys::_EVENT_TYPE::NotificationEvent,
                    0,
                );
            }
            let mut attributes = wdk_sys::OBJECT_ATTRIBUTES {
                Length: u32::try_from(core::mem::size_of::<wdk_sys::OBJECT_ATTRIBUTES>())
                    .map_err(|_| DriverError::InvalidParameter)?,
                Attributes: wdk_sys::OBJ_KERNEL_HANDLE,
                ..wdk_sys::OBJECT_ATTRIBUTES::default()
            };
            let mut thread_handle = core::ptr::null_mut();
            let status = unsafe {
                // SAFETY: Teardown joins this thread before releasing reactor storage.
                ffi::PsCreateSystemThread(
                    core::ptr::addr_of_mut!(thread_handle),
                    wdk_sys::SYNCHRONIZE,
                    core::ptr::addr_of_mut!(attributes),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    Some(completion_reactor_thread),
                    reactor_storage.as_ptr().cast::<c_void>(),
                )
            };
            if status < STATUS_SUCCESS {
                if !thread_handle.is_null() {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                }
                return Err(DriverError::InsufficientResources);
            }
            if thread_handle.is_null() {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
            reactor
                .thread_handle
                .store(thread_handle.cast::<c_void>(), Ordering::Release);
            if let Err(error) = reactor.await_start() {
                unsafe {
                    // SAFETY: The refused thread no longer touches reactor storage; joining it
                    // precedes guard rollback of the unpublished reactor.
                    reactor.join_refused_thread();
                }
                return Err(error);
            }
        }
        // Host tests drive the actor directly on their own stack.
        #[cfg(test)]
        reactor
            .lifecycle
            .store(ReactorState::Running.as_raw(), Ordering::Release);
        initialization.publish();
        Ok(())
    }

    /// Waits until the new thread reports whether it entered its expanded stack.
    /// # Errors
    ///
    /// Returns resource exhaustion when the kernel refused the expanded stack. The thread then
    /// terminates without having executed any reactor work.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "initialization is the sole waiter on its own startup notification event"
    )]
    fn await_start(&self) -> DriverResult<()> {
        let status = unsafe {
            // SAFETY: The initialized notification event remains in unpublished stable storage.
            ffi::KeWaitForSingleObject(
                self.startup_event.get().cast::<c_void>(),
                wdk_sys::_KWAIT_REASON::Executive,
                i8::try_from(wdk_sys::_MODE::KernelMode).unwrap_or(0),
                0,
                core::ptr::null_mut(),
            )
        };
        if status < STATUS_SUCCESS {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        match self.state() {
            ReactorState::Running => Ok(()),
            ReactorState::StartRefused => Err(DriverError::InsufficientResources),
            ReactorState::Starting | ReactorState::Draining | ReactorState::Stopped => {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            }
        }
    }

    /// Joins and releases the handle of a thread that refused to start.
    /// # Safety
    ///
    /// The thread must have published `StartRefused`; the reactor must still be unpublished.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "joining the sole refused system thread before unpublished storage rollback"
    )]
    unsafe fn join_refused_thread(&self) {
        let thread_handle = self
            .thread_handle
            .swap(core::ptr::null_mut(), Ordering::AcqRel);
        if thread_handle.is_null() {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        let wait_status = unsafe {
            // SAFETY: Initialization stored the sole system-thread kernel handle.
            ffi::ZwWaitForSingleObject(thread_handle, 0, core::ptr::null_mut())
        };
        if wait_status < STATUS_SUCCESS {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        let close_status = unsafe {
            // SAFETY: The joined thread can no longer use this handle.
            ffi::ZwClose(thread_handle)
        };
        if close_status < STATUS_SUCCESS {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
    }

    /// Publishes the thread's startup outcome; nothing else may follow `StartRefused`.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the startup event is initialized before thread creation and outlives this call"
    )]
    fn publish_start(&self, outcome: StartOutcome) {
        let next = match outcome {
            StartOutcome::Running => ReactorState::Running,
            StartOutcome::Refused => ReactorState::StartRefused,
        };
        if self
            .lifecycle
            .compare_exchange(
                ReactorState::Starting.as_raw(),
                next.as_raw(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        unsafe {
            // SAFETY: Initialization keeps the storage live until it observes this event and,
            // for a refusal, joins the terminating thread.
            let _previous = ffi::KeSetEvent(self.startup_event.get(), 0, 0);
        }
    }

    /// Closes admission, drains every operation, and joins the reactor without destroying it.
    /// # Safety
    ///
    /// This transition may be called exactly once. The device extension and target must remain live
    /// until [`Self::release_quiesced_at`] consumes the stopped reactor.
    #[expect(
        unsafe_code,
        reason = "this audited kernel or raw-memory item documents each unsafe operation with a local SAFETY invariant"
    )]
    pub(super) unsafe fn quiesce_at(reactor: *mut Self) {
        let reactor_address = NonNull::new(reactor).unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        let reactor = unsafe {
            // SAFETY: Device teardown retains the stable extension through this method.
            reactor_address.as_ref()
        };
        reactor.trace.record(
            OperationalPath::ReactorRetirement,
            wdk_sys::STATUS_SUCCESS,
            OperationalOutcome::Selected,
        );
        reactor.begin_drain();
        loop {
            let irp = reactor.remove_next_irp(None);
            if irp.is_null() {
                break;
            }
            let owned = unsafe {
                // SAFETY: Drain removed this live IRP exclusively from the CSQ.
                OwnedIrp::from_queued_raw(
                    reactor.device,
                    irp,
                    #[cfg(not(test))]
                    crate::irp::notification::IrpNotification::Dispatch,
                )
            };
            release_operation_reservation(reactor.pending_budget(owned.execution_class()));
            let _status = owned.prepare_cancelled().notify();
        }
        reactor.wake();

        #[cfg(not(test))]
        {
            let thread_handle = reactor.thread_handle.load(Ordering::Acquire);
            if thread_handle.is_null() {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
            let wait_status = unsafe {
                // SAFETY: Initialization stored the sole system-thread kernel handle.
                ffi::ZwWaitForSingleObject(thread_handle, 0, core::ptr::null_mut())
            };
            if wait_status < STATUS_SUCCESS {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
            let close_status = unsafe {
                // SAFETY: The joined thread can no longer use this handle.
                ffi::ZwClose(thread_handle)
            };
            if close_status < STATUS_SUCCESS {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
        }
        #[cfg(test)]
        reactor
            .lifecycle
            .store(ReactorState::Stopped.as_raw(), Ordering::Release);

        #[cfg(not(test))]
        unsafe {
            // SAFETY: Every reactor timer is expired or cancelled and the actor is joined. A DPC
            // may have published its final event immediately before the join, so global DPC drain
            // is required before the device-extension timer envelopes can be destroyed.
            ffi::KeFlushQueuedDpcs();
        }

        #[cfg(not(test))]
        unsafe {
            // SAFETY: Actor join proves no request or native callback owns the finalization reserve.
            drop((&mut *reactor.finalization_work.get()).take());
        }
        #[cfg(not(test))]
        unsafe {
            // SAFETY: Actor join proves the journal close worker is dormant or already reclaimed.
            drop((&mut *reactor.journal_close_work.get()).take());
        }
        unsafe {
            // SAFETY: The thread is joined and every completion can still reach this empty inbox.
            reactor.completion_rundown.close_and_wait();
        }
        let completion_list_empty = unsafe {
            // SAFETY: The worker is joined and teardown exclusively owns this initialized list.
            list_is_empty(reactor.completion_head.get())
        };
        let length_completion_list_empty = unsafe {
            // SAFETY: The worker is joined and teardown exclusively owns this initialized list.
            list_is_empty(reactor.control_completion_head.get())
        };
        let passive_completion_list_empty = unsafe {
            // SAFETY: The worker is joined and teardown exclusively owns this initialized list.
            list_is_empty(reactor.passive_completion_head.get())
        };
        let oplock_completion_list_empty = unsafe {
            // SAFETY: Rundown is closed and teardown exclusively owns this initialized list.
            list_is_empty(reactor.oplock_completion_head.get())
        };
        if reactor.state() != ReactorState::Stopped
            || reactor.ordinary_pending.load(Ordering::Acquire) != 0
            || reactor.release_pending.load(Ordering::Acquire) != 0
            || reactor.verification_pending.load(Ordering::Acquire) != 0
            || reactor.paging_pending.load(Ordering::Acquire) != 0
            || reactor.terminal_pending.load(Ordering::Acquire) != 0
            || reactor.has_active()
            || reactor.delayed_close_timer_state() != ActorTimerState::Idle
            || reactor.delayed_close_ready.load(Ordering::Acquire) != 0
            || reactor.ownership_timer_state() != ActorTimerState::Idle
            || reactor.ownership_timer_ready.load(Ordering::Acquire) != 0
            || !completion_list_empty
            || !length_completion_list_empty
            || !passive_completion_list_empty
            || !oplock_completion_list_empty
        {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        reactor
            .thread_handle
            .store(core::ptr::null_mut(), Ordering::Release);
        reactor.trace.record(
            OperationalPath::ReactorRetirement,
            wdk_sys::STATUS_SUCCESS,
            OperationalOutcome::Completed,
        );
    }

    /// Destroys a reactor after its quiesce transition and returns its target authority.
    /// # Safety
    ///
    /// [`Self::quiesce_at`] must have completed exactly once for this reactor. No dispatch callback
    /// may still access the containing device extension.
    #[expect(
        unsafe_code,
        reason = "this audited kernel or raw-memory item documents each unsafe operation with a local SAFETY invariant"
    )]
    pub(super) unsafe fn release_quiesced_at(reactor: *mut Self) -> ReactorTarget {
        let mut reactor_address = NonNull::new(reactor).unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        let reactor = unsafe {
            // SAFETY: The completed quiesce transition grants exclusive teardown access.
            reactor_address.as_mut()
        };
        if reactor.state() != ReactorState::Stopped
            || !reactor.thread_handle.load(Ordering::Acquire).is_null()
            || reactor.ordinary_pending.load(Ordering::Acquire) != 0
            || reactor.release_pending.load(Ordering::Acquire) != 0
            || reactor.verification_pending.load(Ordering::Acquire) != 0
            || reactor.paging_pending.load(Ordering::Acquire) != 0
            || reactor.terminal_pending.load(Ordering::Acquire) != 0
            || reactor.has_active()
            || reactor.delayed_close_timer_state() != ActorTimerState::Idle
            || reactor.delayed_close_ready.load(Ordering::Acquire) != 0
            || reactor.ownership_timer_state() != ActorTimerState::Idle
            || reactor.ownership_timer_ready.load(Ordering::Acquire) != 0
        {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        let target = core::mem::replace(
            unsafe {
                // SAFETY: Join and rundown closure grant terminal exclusive shell access.
                &mut *reactor.target.get()
            },
            ReactorTarget::ControlDevice(crate::administration::ControlCatalog::empty()),
        );
        unsafe {
            // SAFETY: Rust-owned fields are released exactly once before extension bytes vanish.
            core::ptr::drop_in_place(reactor);
        }
        target
    }

    /// Quiesces and destroys one reactor when no external lifecycle boundary separates the phases.
    /// # Safety
    ///
    /// No new dispatch callback may enter this device extension. The mounted state and completion
    /// destination must remain live until this method joins the reactor and drains rundown.
    #[expect(
        unsafe_code,
        reason = "this audited kernel or raw-memory item documents each unsafe operation with a local SAFETY invariant"
    )]
    pub(crate) unsafe fn release_at(reactor: *mut Self) -> ReactorTarget {
        unsafe {
            // SAFETY: The caller grants the complete single-phase teardown contract.
            Self::quiesce_at(reactor);
        }
        unsafe {
            // SAFETY: The preceding transition completed quiescence for the same stable address.
            Self::release_quiesced_at(reactor)
        }
    }
}
