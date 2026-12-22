//! Callback-published cancellation and its arbitration with active reactor effects.

use super::*;

/// Signals the destination selected by one atomic cancellation handoff.
/// # Safety
/// The final-address reactor must survive until cancel registration rundown.
#[expect(
    unsafe_code,
    reason = "the native callback receives the stable reactor address captured before device publication"
)]
pub(super) unsafe fn publish_cancel(context: NonNull<c_void>, target: CancelTarget) {
    let reactor = unsafe {
        // SAFETY: Queued or active ownership pins the device until cancellation is withdrawn.
        context.cast::<CompletionReactor>().as_ref()
    };
    match target {
        CancelTarget::Pending => reactor.pending_cancel_ready.store(true, Ordering::Release),
        CancelTarget::Active(index) => {
            reactor
                .cancel_ready
                .fetch_or(slot_bit(index), Ordering::Release);
        }
    }
    reactor.wake();
}

impl CompletionReactor {
    /// Publishes cancellation to every active ordinary operation preceding one CLEANUP barrier.
    pub(super) fn cancel_active_ordinary_for_cleanup(
        &self,
        cleanup_index: usize,
        file_object: KernelFileObject,
    ) {
        let handle = HandleId::from_address(file_object.as_ptr().addr());
        let mut targets = self.with_scheduler(|scheduler| {
            scheduler.handle_cleanup_cancel_mask(cleanup_index, handle)
        });
        while targets != 0 {
            let index = match usize::try_from(targets.trailing_zeros()) {
                Ok(index) => index,
                Err(_) => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
            };
            targets &= !slot_bit(index);
            self.request_active_cancel(index);
        }
    }

    /// Clears cancellation bookkeeping after terminal IRP authority has been consumed.
    pub(super) fn retire_cancel_slot(&self, index: usize) {
        let _was_pending = self.take_cancel_bit(index);
        if !self.with_scheduler(|scheduler| scheduler.retire_cancel(index)) {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
    }

    /// Replaces the operation's next action with its already-published cancel event when legal.
    pub(super) fn resume_cancel_if_requested(
        &self,
        index: usize,
        suspended: SuspendedOperation,
    ) -> Option<SuspendedOperation> {
        if !self.cancellation_is_pending(index) {
            return Some(suspended);
        }
        let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index)) else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        self.publish_slot(
            identity,
            Phase::Ready,
            SlotPayload::Ready {
                operation: suspended,
                event: CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
            },
        );
        None
    }

    /// Closes cancellation before consuming a commit grant or issuing an independent effect.
    ///
    /// A callback publication observed by the atomic exchange wins the boundary. A publication
    /// after that exchange is ordered after effect authority was consumed and is retired later.
    pub(super) fn consume_cancellation_before_effect(&self, index: usize) -> bool {
        let published = self.take_cancel_bit(index);
        self.with_scheduler(|scheduler| scheduler.consume_cancel_before_effect(index, published))
    }

    /// Folds callback publication into the reactor-owned slot and reports one legal cancel event.
    pub(super) fn cancellation_is_pending(&self, index: usize) -> bool {
        let published = self.take_cancel_bit(index);
        self.with_scheduler(|scheduler| scheduler.cancellation_is_pending(index, published))
    }

    /// Atomically consumes this fixed slot's callback-published cancel bit.
    pub(super) fn take_cancel_bit(&self, index: usize) -> bool {
        let mask = slot_bit(index);
        self.cancel_ready.fetch_and(!mask, Ordering::AcqRel) & mask != 0
    }

    /// Consumes callback-published active cancels without touching unrelated operations.
    #[cfg(not(test))]
    pub(super) fn drain_active_cancels(&self) -> bool {
        let mut ready = self.cancel_ready.swap(0, Ordering::AcqRel);
        if ready == 0 {
            return false;
        }
        while ready != 0 {
            let index = match usize::try_from(ready.trailing_zeros()) {
                Ok(index) => index,
                Err(_) => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
            };
            let mask = slot_bit(index);
            ready &= !mask;
            self.request_active_cancel(index);
        }
        true
    }

    /// Requests cancellation once for every interruptible operation retained during drain.
    #[cfg(not(test))]
    pub(super) fn cancel_active_for_drain(&self) -> bool {
        let mut targets = self.with_scheduler(|scheduler| scheduler.drain_cancel_mask());
        if targets == 0 {
            return false;
        }
        while targets != 0 {
            let index = match usize::try_from(targets.trailing_zeros()) {
                Ok(index) => index,
                Err(_) => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
            };
            targets &= !slot_bit(index);
            self.request_active_cancel(index);
        }
        true
    }

    /// Publishes cancellation into one active slot or its exact published lower request.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "active cancellation calls IoCancelIrp or FsRtl oplock cancellation on raw identities that the active phase retains"
        )
    )]
    pub(super) fn request_active_cancel(&self, index: usize) {
        let disposition = self.with_slots(|slots| {
            let disposition = slots.scheduler.request_cancel(index);
            if matches!(disposition, CancelDisposition::ResumeOperation) {
                let identity = slots.scheduler.identity(index).unwrap_or_else(|| {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
                });
                let slot = slots.slot_mut(identity);
                let replace = |event: &mut CompletionEvent| {
                    let previous = core::mem::replace(
                        event,
                        CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
                    );
                    *event = previous.prefer_cancellation(true);
                };
                match &mut slot.payload {
                    SlotPayload::Ready { event, .. } => replace(event),
                    #[cfg(not(test))]
                    SlotPayload::Verification { event, .. } => replace(event),
                    // The first turn reads the scheduler's sticky cancellation before admission.
                    SlotPayload::OrderedMutation(_) => {}
                    SlotPayload::Waiting(_) => {
                        let SlotPayload::Waiting(operation) =
                            core::mem::replace(&mut slot.payload, SlotPayload::Empty)
                        else {
                            KernelWideInconsistency::completion_reactor_state_corruption()
                                .bugcheck();
                        };
                        slot.payload = SlotPayload::Ready {
                            operation,
                            event: CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
                        };
                    }
                    _ => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
                }
            }
            disposition
        });
        match disposition {
            CancelDisposition::Ignored | CancelDisposition::AwaitRegistration => {}
            CancelDisposition::AwaitRetry => {
                let observation = self.with_slots(|slots| {
                    let payloads = &mut slots.payloads;
                    payloads
                        .get(index)
                        .is_some_and(|slot| matches!(slot.payload, SlotPayload::Observation(_)))
                });
                if observation
                    && self
                        .operation_timers
                        .get(index)
                        .is_some_and(OperationTimerEnvelope::cancel)
                {
                    let identity = self
                        .with_scheduler(|scheduler| scheduler.identity(index))
                        .unwrap_or_else(|| {
                            KernelWideInconsistency::completion_reactor_state_corruption()
                                .bugcheck()
                        });
                    let SlotPayload::Observation(operation) =
                        self.with_slots(|slots| slots.take_retry(identity))
                    else {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    };
                    self.set_ready_operation_event(
                        index,
                        operation,
                        CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
                    );
                }
            }
            CancelDisposition::ResumeOperation => {}
            #[cfg(test)]
            CancelDisposition::CancelLower | CancelDisposition::CancelOplock => {
                unexpected_actor_action(format_args!(
                    "a host slot cannot own a pending native IRP"
                ));
            }
            #[cfg(not(test))]
            CancelDisposition::CancelLower => {
                self.with_slots(|slots| {
                    let payloads = &mut slots.payloads;
                    let Some(slot) = payloads.get(index) else {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    };
                    let SlotPayload::Lower(lower) = &slot.payload else {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    };
                    unsafe {
                        // SAFETY: This active phase retains the exact published lower identity.
                        lower.cancel();
                    }
                });
            }
            #[cfg(not(test))]
            CancelDisposition::CancelOplock => {
                self.with_slots(|slots| {
                    let payloads = &mut slots.payloads;
                    let Some(slot) = payloads.get(index) else {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    };
                    let SlotPayload::Oplock(oplock) = &slot.payload else {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    };
                    unsafe {
                        // SAFETY: Phase::Oplock retains this exact FsRtl publication until callback
                        // reclamation detaches the slot.
                        (*oplock).cancel();
                    }
                });
            }
        }
    }
}
