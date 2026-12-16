//! Retry, delayed-close and ownership deadlines published by native timer callbacks.

use super::*;

/// Native relative timer units selected before arming an address-stable envelope.
pub(super) enum TimerDelay {
    /// Bounded storage/native admission retry.
    Retry(StorageRetryDelay),
    /// Ownership or other complete observation interval.
    ObservationSeconds(u32),
}
/// Address-stable timer and DPC for one operation slot, shared by retry and observation delays.
#[repr(C)]
pub(super) struct OperationTimerEnvelope {
    /// Native one-shot timer.
    pub(super) timer: UnsafeCell<wdk_sys::KTIMER>,
    /// Native DPC that signals the slot index; the actor reads the generation separately.
    pub(super) dpc: UnsafeCell<wdk_sys::KDPC>,
    /// Stable owning reactor, null only before final-address initialization.
    reactor: AtomicPtr<CompletionReactor>,
    /// Fixed bounded slot index.
    index: usize,
    /// Active slot generation captured when the timer was armed.
    generation: AtomicU64,
}

impl OperationTimerEnvelope {
    /// Creates inert storage completed by final-address initialization.
    pub(super) fn inert(index: usize) -> Self {
        Self {
            timer: UnsafeCell::new(wdk_sys::KTIMER::default()),
            dpc: UnsafeCell::new(wdk_sys::KDPC::default()),
            reactor: AtomicPtr::new(core::ptr::null_mut()),
            index,
            generation: AtomicU64::new(0),
        }
    }

    /// Initializes native timer state and binds this envelope to its stable reactor.
    /// # Safety
    ///
    /// The envelope and `reactor` must both be at their final nonpaged addresses and remain live
    /// until every armed timer and DPC has drained.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the DPC retains the final envelope address as its raw context and loads the reactor through that envelope"
    )]
    pub(super) unsafe fn initialize(&self, reactor: NonNull<CompletionReactor>) {
        unsafe {
            // SAFETY: The timer field is in final-address nonpaged device-extension storage.
            ffi::KeInitializeTimer(self.timer.get());
        }
        unsafe {
            // SAFETY: The DPC context points to this final-address envelope until teardown drains.
            ffi::KeInitializeDpc(
                self.dpc.get(),
                Some(operation_timer_dpc),
                core::ptr::from_ref(self).cast_mut().cast::<c_void>(),
            );
        }
        self.reactor.store(reactor.as_ptr(), Ordering::Release);
    }

    /// Records the slot generation and arms a one-shot retry or observation interval.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "arming calls KeSetTimer on the address-stable native timer and DPC"
        )
    )]
    pub(super) fn arm(&self, generation: u64, delay: TimerDelay) {
        let hundred_nanoseconds = match delay {
            TimerDelay::Retry(StorageRetryDelay::TenMilliseconds) => -100_000_i64,
            TimerDelay::Retry(StorageRetryDelay::HundredMilliseconds) => -1_000_000_i64,
            TimerDelay::ObservationSeconds(seconds) => i64::from(seconds)
                .saturating_mul(10_000_000)
                .saturating_neg(),
        };
        #[cfg(test)]
        let already_armed = {
            if hundred_nanoseconds >= 0 {
                unexpected_actor_action(format_args!(
                    "expected a relative timer for slot {}",
                    self.index
                ));
            }
            self.generation.swap(generation, Ordering::AcqRel)
        };
        #[cfg(not(test))]
        self.generation.store(generation, Ordering::Release);
        #[cfg(not(test))]
        let already_armed = unsafe {
            // SAFETY: This one-shot timer is armed only while its slot is in `Retry`.
            ffi::KeSetTimer(
                self.timer.get(),
                wdk_sys::LARGE_INTEGER {
                    QuadPart: hundred_nanoseconds,
                },
                self.dpc.get(),
            )
        };
        if already_armed != 0 {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
    }
    /// Removes an unexpired observation timer; a false result leaves the queued DPC as sole owner.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the actor cancels the exact address-stable one-shot timer"
        )
    )]
    pub(super) fn cancel(&self) -> bool {
        #[cfg(test)]
        {
            // No DPC races the host actor for the armed generation.
            self.generation.swap(0, Ordering::AcqRel) != 0
        }
        #[cfg(not(test))]
        unsafe {
            // SAFETY: The slot and reactor remain owned until cancellation succeeds or the DPC drains.
            ffi::KeCancelTimer(self.timer.get()) != 0
        }
    }
}

#[expect(
    unsafe_code,
    reason = "the native timer and DPC have fixed addresses; the callback reads the slot index and signals it atomically without borrowing the operation"
)]
// SAFETY: Native timer/DPC state is initialized once at a stable address; callbacks publish only
// atomics and the reactor thread exclusively owns operation payloads.
unsafe impl Sync for OperationTimerEnvelope {}

/// Actor-owned arming state for delayed close or a media-ownership deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ActorTimerState<D> {
    /// No timer or DPC event remains outstanding.
    Idle,
    /// Native ownership and the exact actor observation persist until cancellation or DPC drain.
    Armed(D),
}

impl<D> ActorTimerState<D> {
    /// Consumes the idle state when the actor sets the native one-shot timer.
    pub(super) fn arm(self, deadline: D) -> Self {
        match self {
            Self::Idle => Self::Armed(deadline),
            Self::Armed(_) => {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            }
        }
    }

    /// Consumes one cancelled or DPC-published native timer obligation.
    pub(super) fn disarm(self) -> Self {
        match self {
            Self::Armed(_) => Self::Idle,
            Self::Idle => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
        }
    }
}

/// Each independently owned timer publishes only its own actor event.
#[derive(Clone, Copy, Debug)]
pub(super) enum ActorTimerPurpose {
    /// Rechecks due handle-free native streams.
    DelayedClose,
    /// Drives record heartbeat or revokes an outstanding operation at its acknowledgement deadline.
    Ownership,
}

/// Address-stable timer/DPC envelope whose immutable purpose selects an actor-owned continuation.
#[repr(C)]
pub(super) struct ActorTimerEnvelope {
    /// Immutable callback route established before timer initialization or publication.
    purpose: ActorTimerPurpose,
    /// Native one-shot timer.
    pub(super) timer: UnsafeCell<wdk_sys::KTIMER>,
    /// Native DPC that publishes only the timer-expired event.
    pub(super) dpc: UnsafeCell<wdk_sys::KDPC>,
    /// Stable owning reactor, null only before final-address initialization.
    reactor: AtomicPtr<CompletionReactor>,
}

impl ActorTimerEnvelope {
    /// Creates inert storage completed after the containing reactor reaches its final address.
    pub(super) fn inert(purpose: ActorTimerPurpose) -> Self {
        Self {
            purpose,
            timer: UnsafeCell::new(wdk_sys::KTIMER::default()),
            dpc: UnsafeCell::new(wdk_sys::KDPC::default()),
            reactor: AtomicPtr::new(core::ptr::null_mut()),
        }
    }

    /// Initializes native timer state and binds this envelope to its stable reactor.
    /// # Safety
    ///
    /// Both addresses must remain live until reactor teardown has cancelled the timer and flushed
    /// every queued DPC.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "stable nonpaged reactor storage owns the native timer and DPC"
    )]
    pub(super) unsafe fn initialize(&self, reactor: NonNull<CompletionReactor>) {
        unsafe {
            // SAFETY: This timer is in final-address nonpaged device-extension storage.
            ffi::KeInitializeTimer(self.timer.get());
        }
        unsafe {
            // SAFETY: The DPC context remains bound to this stable envelope through DPC flush.
            ffi::KeInitializeDpc(
                self.dpc.get(),
                Some(actor_timer_dpc),
                core::ptr::from_ref(self).cast_mut().cast::<c_void>(),
            );
        }
        self.reactor.store(reactor.as_ptr(), Ordering::Release);
    }

    /// Arms a nonzero relative millisecond delay for the exact idle-to-armed transition.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the actor exclusively owns the timer's idle-to-armed transition"
    )]
    pub(super) fn arm(&self, delay_millis: u32) {
        let already_armed = unsafe {
            // SAFETY: Actor state proves this timer is idle before the one-shot set operation.
            ffi::KeSetTimer(
                self.timer.get(),
                wdk_sys::LARGE_INTEGER {
                    QuadPart: i64::from(delay_millis.max(1))
                        .saturating_mul(10_000)
                        .saturating_neg(),
                },
                self.dpc.get(),
            )
        };
        if already_armed != 0 {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
    }

    /// Cancels a delayed-close or ownership timer if its DPC has not already been queued.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "only the actor cancels its armed timer; it must retain the obligation when the DPC wins"
    )]
    pub(super) fn cancel(&self) -> bool {
        unsafe {
            // SAFETY: The actor calls this only for its own initialized armed timer.
            ffi::KeCancelTimer(self.timer.get()) != 0
        }
    }
}

#[expect(
    unsafe_code,
    reason = "the actor owns timer transitions; the DPC reads the fixed purpose, sets its atomic ready flag and wakes the reactor"
)]
// SAFETY: Initialization fixes the envelope address before publication. Only the reactor actor
// arms/cancels it, and the DPC touches atomic callback state until terminal DPC flush.
unsafe impl Sync for ActorTimerEnvelope {}

/// DPC callback publishing only the initialized timer purpose, without consuming actor authority.
/// # Safety
///
/// `context` must point to the address-stable [`ActorTimerEnvelope`] installed in the
/// reactor whose teardown flushes queued DPCs before releasing the containing extension.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the native DPC context identifies one stable reactor-owned timer envelope"
)]
unsafe extern "C" fn actor_timer_dpc(
    _dpc: *mut wdk_sys::KDPC,
    context: PVOID,
    _argument_one: PVOID,
    _argument_two: PVOID,
) {
    let Some(timer) = NonNull::new(context.cast::<ActorTimerEnvelope>()) else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    let timer = unsafe {
        // SAFETY: Initialization bound this stable nonpaged envelope as the DPC context.
        timer.as_ref()
    };
    let Some(reactor) = NonNull::new(timer.reactor.load(Ordering::Acquire)) else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    let reactor = unsafe {
        // SAFETY: Reactor teardown cancels the timer and flushes DPCs before storage is released.
        reactor.as_ref()
    };
    let ready = match timer.purpose {
        ActorTimerPurpose::DelayedClose => &reactor.delayed_close_ready,
        ActorTimerPurpose::Ownership => &reactor.ownership_timer_ready,
    };
    if ready
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    }
    reactor.wake();
}

/// Sets the slot-ready bit and wakes the actor, which matches the armed generation to its payload.
/// # Safety
///
/// `context` must point to the address-stable [`OperationTimerEnvelope`] installed in the reactor.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the kernel invokes this DPC with the raw envelope context bound at initialization"
)]
unsafe extern "C" fn operation_timer_dpc(
    _dpc: *mut wdk_sys::KDPC,
    context: PVOID,
    _argument_one: PVOID,
    _argument_two: PVOID,
) {
    let Some(timer) = NonNull::new(context.cast::<OperationTimerEnvelope>()) else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    let timer = unsafe {
        // SAFETY: Native DPC context was bound to this stable envelope during initialization.
        timer.as_ref()
    };
    let Some(reactor) = NonNull::new(timer.reactor.load(Ordering::Acquire)) else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    let shift = match u32::try_from(timer.index) {
        Ok(shift) => shift,
        Err(_) => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
    };
    let Some(mask) = 1_u64.checked_shl(shift) else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    let reactor = unsafe {
        // SAFETY: Device teardown joins the reactor after every active timer has fired.
        reactor.as_ref()
    };
    if reactor.timer_ready.fetch_or(mask, Ordering::AcqRel) & mask != 0 {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    }
    reactor.wake();
}

impl CompletionReactor {
    /// Returns the shared delayed-close timer state owned by this actor thread.
    #[expect(
        unsafe_code,
        reason = "the sole reactor actor owns this interior mutable timer state"
    )]
    pub(super) fn delayed_close_timer_state(&self) -> ActorTimerState<()> {
        unsafe {
            // SAFETY: Production callers are the sole reactor actor. Host tests remain
            // single-threaded while inspecting initialized reactor storage.
            *self.delayed_close_timer_state.get()
        }
    }

    /// Publishes one shared delayed-close timer transition from the sole actor thread.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the sole reactor actor owns this interior mutable timer state"
    )]
    fn set_delayed_close_timer_state(&self, state: ActorTimerState<()>) {
        unsafe {
            // SAFETY: Only the dedicated reactor actor mutates this field after publication.
            *self.delayed_close_timer_state.get() = state;
        }
    }

    /// Cancels delayed close during drain or when no pending resident remains. A queued DPC wins.
    #[cfg(not(test))]
    pub(super) fn cancel_delayed_close_timer(&self) -> bool {
        if self.delayed_close_timer_state() == ActorTimerState::Idle {
            return false;
        }
        if self.delayed_close_timer.cancel() {
            self.set_delayed_close_timer_state(self.delayed_close_timer_state().disarm());
            true
        } else {
            false
        }
    }

    /// Consumes a timer event, rechecks due native residents once, and maintains one shared timer.
    #[cfg(not(test))]
    pub(super) fn maintain_delayed_close(&self) -> bool {
        let mut progressed = false;
        if self.delayed_close_ready.swap(0, Ordering::AcqRel) != 0 {
            if self.delayed_close_timer_state() != ActorTimerState::Armed(()) {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
            self.set_delayed_close_timer_state(self.delayed_close_timer_state().disarm());
            let retirement = self.with_target(ReactorTarget::expire_delayed_close_timer);
            if retirement == VolumeRetirement::Start {
                MountedVolumeDevice::schedule_retirement(self.device);
            }
            progressed = true;
        }

        let pending = self.with_target(ReactorTarget::delayed_close_pending);
        if !pending && self.delayed_close_timer_state() == ActorTimerState::Armed(()) {
            progressed |= self.cancel_delayed_close_timer();
        }
        if self.state() == ReactorState::Draining {
            if pending {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
            return progressed;
        }
        if pending && self.delayed_close_timer_state() == ActorTimerState::Idle {
            self.delayed_close_timer.arm(100);
            self.set_delayed_close_timer_state(self.delayed_close_timer_state().arm(()));
            progressed = true;
        }
        progressed
    }

    /// Reads actor-owned state on its dedicated thread, after join, or in isolated host fixtures.
    #[expect(
        unsafe_code,
        reason = "actor ownership or completed thread join excludes every timer-state writer"
    )]
    pub(super) fn ownership_timer_state(&self) -> ActorTimerState<ext4_core::MmpDeadline> {
        unsafe {
            // SAFETY: DPCs publish only atomics; the actor or post-join owner has exclusive state access.
            *self.ownership_timer_state.get()
        }
    }
    /// Transfers the one timer obligation with its exact deadline on the sole actor.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the dedicated actor exclusively owns its native timer obligation"
    )]
    fn set_ownership_timer_state(&self, state: ActorTimerState<ext4_core::MmpDeadline>) {
        unsafe {
            // SAFETY: Only the actor mutates this field; callbacks never borrow it.
            *self.ownership_timer_state.get() = state;
        }
    }
    /// Cancellation either retires this native obligation or leaves its queued DPC as sole owner.
    #[cfg(not(test))]
    fn cancel_ownership_timer(&self) -> bool {
        if self.ownership_timer_state() == ActorTimerState::Idle {
            return false;
        }
        if !self.ownership_timer.cancel() {
            return false;
        }
        self.set_ownership_timer_state(self.ownership_timer_state().disarm());
        true
    }
    /// Drives due record work and watches its previously acknowledged deadline while I/O is pending.
    /// No ordinary request, cache worker, intent or journal commit lane is held by this protocol.
    #[cfg(not(test))]
    pub(super) fn maintain_media_ownership(&self) -> bool {
        let mut progressed = false;
        if self.ownership_timer_ready.swap(0, Ordering::AcqRel) != 0 {
            if self.ownership_timer_state() == ActorTimerState::Idle {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
            self.set_ownership_timer_state(self.ownership_timer_state().disarm());
            progressed = true;
        }
        if self.state() == ReactorState::Draining {
            if self.with_target(ReactorTarget::mmp_wakeup).is_some() {
                self.with_mounted_access(|access| {
                    access.fail_mmp(ext4_core::Error::OperationCancelled)
                });
                progressed = true;
            }
        } else if self.with_scheduler(|scheduler| scheduler.ownership_available()) {
            match self.with_target(ReactorTarget::start_mmp_action) {
                Ok(Some(operation)) => {
                    match crate::memory::boxed_try_with(|| Ok(operation)) {
                        Ok(operation) => {
                            if let Some(identity) =
                                self.with_scheduler(Scheduler::reserve_ownership)
                            {
                                self.install_admitted_at(
                                    identity.index(),
                                    AdmittedOperation::new(operation, OperationAdmission::Device),
                                );
                            } else {
                                self.with_mounted_access(|access| {
                                    access.fail_mmp(ext4_core::Error::MmpOwnershipLost)
                                });
                            }
                        }
                        Err(_error) => self.with_mounted_access(|access| {
                            access.fail_mmp(ext4_core::Error::OutOfMemory)
                        }),
                    }
                    progressed = true;
                }
                Ok(None) => {}
                Err(_error) => {
                    progressed = true;
                }
            }
        }
        let next = if self.state() == ReactorState::Running {
            self.with_target(ReactorTarget::mmp_wakeup)
        } else {
            None
        };
        if let ActorTimerState::Armed(deadline) = self.ownership_timer_state()
            && Some(deadline) != next
        {
            progressed |= self.cancel_ownership_timer();
        }
        if self.ownership_timer_state() == ActorTimerState::Idle
            && let Some(deadline) = next
        {
            let now = ext4_core::MmpTime::new(crate::kernel::time::monotonic_millis(), 0);
            match u32::try_from(deadline.remaining_millis(now).max(1)) {
                Ok(delay) => {
                    self.ownership_timer.arm(delay);
                    self.set_ownership_timer_state(self.ownership_timer_state().arm(deadline));
                }
                Err(_error) => self.with_mounted_access(|access| {
                    access.fail_mmp(ext4_core::Error::InvalidTimestamp)
                }),
            }
            progressed = true;
        }
        if progressed {
            self.grant_available_commit();
            self.grant_all_available_waits();
        }
        progressed
    }

    /// Retains one retry command until its concrete fixed-delay timer event arrives.
    #[cfg(not(test))]
    pub(super) fn arm_retry(
        &self,
        index: usize,
        retry: RetryingStorageCommand<ScheduledStorageOperation>,
    ) {
        if retry.suspended().cancellation == EffectCancellation::AbortBeforeEffect
            && self.cancellation_is_pending(index)
        {
            let (scheduled, _request) = retry.into_parts();
            self.set_ready_operation_event(
                index,
                scheduled.into_operation(),
                CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
            );
            return;
        }
        let delay = retry.delay();
        let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index)) else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        self.publish_slot(identity, Phase::Retry, SlotPayload::Retry(retry));
        let Some(timer) = self.operation_timers.get(index) else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        timer.arm(identity.generation(), TimerDelay::Retry(delay));
    }

    /// Resumes the retry, wait or observation for each ready slot. Only a permitted storage
    /// retry builds a fresh private IRP here.
    #[cfg(not(test))]
    pub(super) fn drain_retry_events(&self) -> bool {
        let mut ready = self.timer_ready.swap(0, Ordering::AcqRel);
        if ready == 0 {
            return false;
        }
        while ready != 0 {
            let index = match usize::try_from(ready.trailing_zeros()) {
                Ok(index) => index,
                Err(_) => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
            };
            let shift = match u32::try_from(index) {
                Ok(shift) => shift,
                Err(_) => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
            };
            let Some(mask) = 1_u64.checked_shl(shift) else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            };
            ready &= !mask;
            let generation = match self.operation_timers.get(index) {
                Some(timer) => timer.generation.load(Ordering::Acquire),
                None => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
            };
            let identity = SlotId::from_parts(index, generation);
            let payload = self.with_slots(|slots| slots.take_retry(identity));
            let retry = match payload {
                SlotPayload::OplockRetry(envelope) => {
                    if self.cancellation_is_pending(index) {
                        let (_check, owned, suspended) =
                            OplockEnvelope::cancel_before_submit(envelope);
                        self.restore_oplock_operation(index, owned, suspended, STATUS_SUCCESS);
                    } else {
                        self.submit_prepared_oplock(index, envelope);
                    }
                    continue;
                }
                SlotPayload::Waiting(operation) => {
                    self.set_ready_operation_event(
                        index,
                        operation,
                        CompletionEvent::Dispatch(DispatchEvent::Admitted),
                    );
                    continue;
                }
                SlotPayload::Observation(operation) => {
                    self.set_ready_operation_event(
                        index,
                        operation,
                        CompletionEvent::Dispatch(DispatchEvent::TimerElapsed),
                    );
                    continue;
                }
                SlotPayload::Retry(retry) => retry,
                SlotPayload::PassiveRetry(envelope) => {
                    if self.cancellation_is_pending(index) {
                        let (work, suspended) = PassiveWorkEnvelope::cancel_before_queue(envelope);
                        self.set_ready_continuation(
                            index,
                            suspended,
                            work.cancel_before_execution(),
                        );
                    } else {
                        self.publish_slot(identity, Phase::Passive, SlotPayload::Empty);
                        PassiveWorkEnvelope::queue(envelope);
                    }
                    continue;
                }
                _ => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
            };
            if retry.suspended().cancellation == EffectCancellation::AbortBeforeEffect
                && self.cancellation_is_pending(index)
            {
                let (scheduled, _request) = retry.into_parts();
                self.set_ready_operation_event(
                    index,
                    scheduled.into_operation(),
                    CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
                );
                continue;
            }
            let prepared = match retry.permitted() {
                Ok(prepared) => prepared,
                Err(_) => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
            };
            self.submit_prepared_storage(index, prepared);
        }
        true
    }
}
