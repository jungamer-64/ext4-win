//! Ownership handoffs to passive workers and native oplock callbacks.

use super::*;

/// The actor-side owner that consumes one native worker result.
#[cfg(not(test))]
#[derive(Debug)]
pub(in crate::irp) enum PassiveContinuation {
    /// An operation receives the result as its next event.
    Operation(SuspendedOperation),
    /// The reactor resolves its own media verification.
    Verification(Box<MediaVerification>),
}

impl CompletionReactor {
    /// Allocates and queues one PASSIVE_LEVEL native call outside actor ownership.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the sole actor transfers its preallocated finalization worker reserve"
        )
    )]
    pub(super) fn submit_passive_work(
        &self,
        index: usize,
        work: crate::irp::PassiveWork,
        suspended: SuspendedOperation,
    ) {
        if let Err(error) =
            work.authorize_storage(|| self.with_mounted_access(|access| access.authorize_storage()))
        {
            self.set_ready_operation_event(
                index,
                suspended,
                CompletionEvent::PassiveCompleted(work.failed(error)),
            );
            return;
        }
        #[cfg(test)]
        match work.execute() {
            crate::irp::PassiveWorkCompletion::Retry(work) => unexpected_actor_action(
                format_args!("host actor cannot schedule a worker retry for {work:?}"),
            ),
            crate::irp::PassiveWorkCompletion::MediaVerificationRequired(work) => {
                unexpected_actor_action(format_args!(
                    "host actor cannot verify cached work {work:?}"
                ))
            }
            completion => self.set_ready_operation_event(
                index,
                suspended,
                CompletionEvent::PassiveCompleted(completion),
            ),
        }
        #[cfg(not(test))]
        {
            let suspended = PassiveContinuation::Operation(suspended);
            let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index)) else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            };
            if matches!(work, crate::irp::PassiveWork::CloseExternalJournal(_)) {
                let prepared = unsafe {
                    // SAFETY: Only the actor's unique terminal close may consume this mount-time reserve.
                    (&mut *self.journal_close_work.get()).take()
                }
                .unwrap_or_else(|| {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
                });
                let prepared = prepared.bind(NonNull::from(self), identity, work, suspended);
                self.publish_slot(identity, Phase::Passive, SlotPayload::Empty);
                PassiveWorkEnvelope::queue(prepared);
                return;
            }
            if ExecutionClass::Finalization.slots().contains(&index) {
                let reserve = unsafe {
                    // SAFETY: The sole finalization slot and actor own this preallocated worker reserve.
                    (&mut *self.finalization_work.get()).take()
                }
                .unwrap_or_else(|| {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
                });
                let prepared = reserve.bind(NonNull::from(self), identity, work, suspended);
                self.publish_slot(identity, Phase::Passive, SlotPayload::Empty);
                PassiveWorkEnvelope::queue(prepared);
                return;
            }
            let rundown = match self.completion_rundown.acquire() {
                Ok(Some(rundown)) => rundown,
                Ok(None) => {
                    self.set_ready_continuation(
                        index,
                        suspended,
                        CompletionEvent::PassiveCompleted(
                            work.failed(DriverError::InvalidDeviceRequest),
                        ),
                    );
                    return;
                }
                Err(error) => {
                    self.set_ready_continuation(
                        index,
                        suspended,
                        CompletionEvent::PassiveCompleted(work.failed(error)),
                    );
                    return;
                }
            };
            let prepared = match PassiveWorkEnvelope::prepare_request(self.device, rundown) {
                Ok(prepared) => prepared,
                Err(error) => {
                    self.set_ready_continuation(
                        index,
                        suspended,
                        CompletionEvent::PassiveCompleted(work.failed(error)),
                    );
                    return;
                }
            };
            let prepared = prepared.bind(NonNull::from(self), identity, work, suspended);
            if self.cancellation_is_pending(index) {
                let (work, suspended) = PassiveWorkEnvelope::cancel_before_queue(prepared);
                self.set_ready_continuation(index, suspended, work.cancel_before_execution());
                return;
            }
            self.publish_slot(identity, Phase::Passive, SlotPayload::Empty);
            PassiveWorkEnvelope::queue(prepared);
        }
    }

    /// Allocates one stable continuation and delegates an IRP without retaining driver completion
    /// authority while FsRtl owns an oplock-break wait.
    pub(super) fn submit_oplock_check(
        &self,
        index: usize,
        check: OplockCheck,
        owned: OwnedIrp,
        suspended: Box<dyn OplockContinuation>,
    ) {
        let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index)) else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        let rundown = match self.completion_rundown.acquire() {
            Ok(Some(rundown)) => rundown,
            Ok(None) => {
                let operation = suspended
                    .resume_after_oplock(owned, DriverError::InvalidDeviceRequest.ntstatus());
                self.set_ready_operation_event(
                    index,
                    operation,
                    CompletionEvent::Dispatch(DispatchEvent::Admitted),
                );
                return;
            }
            Err(error) => {
                let operation = suspended.resume_after_oplock(owned, error.ntstatus());
                self.set_ready_operation_event(
                    index,
                    operation,
                    CompletionEvent::Dispatch(DispatchEvent::Admitted),
                );
                return;
            }
        };
        #[cfg(test)]
        unexpected_actor_action(format_args!(
            "unexpected oplock check {check:?} for {identity:?} with {rundown:?}"
        ));
        #[cfg(not(test))]
        {
            let prepared = match OplockEnvelope::try_new(
                NonNull::from(self),
                identity,
                check,
                owned,
                suspended,
                rundown,
            ) {
                Ok(prepared) => prepared,
                Err(failure) => {
                    let (error, _check, owned, suspended) = failure.into_parts();
                    let operation = suspended.resume_after_oplock(owned, error.ntstatus());
                    self.set_ready_operation_event(
                        index,
                        operation,
                        CompletionEvent::Dispatch(DispatchEvent::Admitted),
                    );
                    return;
                }
            };
            // FsRtl delegation starts a cancellable wait, not an effect-bearing write. Observing no
            // cancellation now must leave later cancellation enabled until the IRP is returned.
            if self.cancellation_is_pending(index) {
                let (_check, owned, suspended) = OplockEnvelope::cancel_before_submit(prepared);
                let operation = suspended.resume_after_oplock(owned, STATUS_SUCCESS);
                self.set_ready_operation_event(
                    index,
                    operation,
                    CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
                );
                return;
            }
            self.submit_prepared_oplock(index, prepared);
        }
    }

    /// Delegates only after restoring exact slot and cancellation ownership.
    #[cfg(not(test))]
    pub(super) fn submit_prepared_oplock(&self, index: usize, prepared: Box<OplockEnvelope>) {
        let identity = prepared.identity();
        let publication = prepared.publication();
        self.publish_slot(identity, Phase::Oplock, SlotPayload::Oplock(publication));
        match OplockEnvelope::submit(prepared) {
            OplockSubmission::Immediate { envelope, status } => {
                self.take_oplock_slot(identity, NonNull::from(envelope.as_ref()));
                let (owned, suspended, status) =
                    OplockEnvelope::reclaim_immediate(envelope, status);
                self.restore_oplock_operation(index, owned, suspended, status);
            }
            OplockSubmission::Deferred(mut envelope) => {
                self.take_oplock_slot(identity, NonNull::from(envelope.as_ref()));
                envelope.restore_cancellation(NonNull::from(
                    self.cancel_envelopes.get(index).unwrap_or_else(|| {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
                    }),
                ));
                self.publish_slot(identity, Phase::Retry, SlotPayload::OplockRetry(envelope));
                self.operation_timers
                    .get(index)
                    .unwrap_or_else(|| {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
                    })
                    .arm(
                        identity.generation(),
                        TimerDelay::Retry(StorageRetryDelay::TenMilliseconds),
                    );
            }
            OplockSubmission::Pending => {
                // The snapshot may already be waiting when an admitted operation reaches FsRtl.
                // Re-evaluate before sleeping, without cancelling the delegated request.
                if let Some(waiter) = self.with_scheduler(|scheduler| scheduler.snapshot_waiter()) {
                    self.grant_available_wait(waiter);
                }
                if self.cancellation_is_pending(index) {
                    self.request_active_cancel(index);
                }
            }
        }
    }

    /// Reinstalls driver cancellation only after FsRtl has returned the exact IRP.
    #[cfg(not(test))]
    pub(super) fn restore_oplock_operation(
        &self,
        index: usize,
        mut owned: OwnedIrp,
        suspended: Box<dyn OplockContinuation>,
        status: NTSTATUS,
    ) {
        let envelope = self.cancel_envelopes.get(index).unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        owned.install_active_cancellation(NonNull::from(envelope));
        let operation = suspended.resume_after_oplock(owned, status);
        self.set_ready_operation_event(
            index,
            operation,
            CompletionEvent::Dispatch(DispatchEvent::Admitted),
        );
    }

    /// Links one completed native work envelope into its type-separated inbox.
    /// # Safety
    ///
    /// `envelope` must be uniquely worker-owned, unlinked, nonpaged, and protected by this
    /// reactor's completion rundown lease.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the work callback transfers one completed intrusive envelope under the reactor lock"
    )]
    pub(in crate::irp) unsafe fn enqueue_passive_completion(
        reactor: NonNull<Self>,
        envelope: NonNull<PassiveWorkEnvelope>,
    ) {
        let reactor = unsafe {
            // SAFETY: The incoming, still unlinked envelope retains this exact destination.
            reactor.as_ref()
        };
        // Acquire before the actor can reclaim the envelope and release its lease. Each retained
        // reference requires distinct live envelope or callback storage, so this private gate
        // cannot reach usize::MAX references. Shutdown cannot close acquisition while an
        // unpublished envelope remains.
        let publication = reactor
            .completion_rundown
            .acquire()
            .unwrap_or_else(|_| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            })
            .unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            });
        let queue_lock = reactor.lock_queues();
        let node = PassiveWorkEnvelope::node_ptr(envelope);
        unsafe {
            // SAFETY: The reactor lock is held and `node` is live and unlinked.
            insert_tail_list(reactor.passive_completion_head.get(), node);
        }
        drop(queue_lock);
        reactor.wake();
        // The actor may already have reclaimed the envelope. Release only after the last
        // destination access; teardown waits for this independent publication lease.
        drop(publication);
    }

    /// Removes one completed passive work envelope, if present.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the reactor lock protects the typed passive-completion intrusive list"
    )]
    fn pop_passive_completion(&self) -> Option<NonNull<PassiveWorkEnvelope>> {
        let queue_lock = self.lock_queues();
        let node = unsafe {
            // SAFETY: The reactor lock is held for this initialized completion list.
            remove_head_list(self.passive_completion_head.get())
        };
        drop(queue_lock);
        node.map(|node| unsafe {
            // SAFETY: The passive envelope's node is its first field.
            PassiveWorkEnvelope::from_node(node)
        })
    }

    /// Reclaims and routes every completed native work item.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "inbox removal grants unique ownership of the completed passive envelope"
    )]
    pub(super) fn drain_passive_completions(&self) -> bool {
        let mut progressed = false;
        while let Some(envelope) = self.pop_passive_completion() {
            progressed = true;
            let identity = unsafe {
                // SAFETY: Inbox ownership retains the complete envelope through this observation.
                envelope.as_ref().identity()
            };
            let index = identity.index();
            self.with_slots(|slots| {
                if !matches!(slots.slot_mut(identity).payload, SlotPayload::Empty)
                    || !slots.scheduler.reclaim_phase(identity, |phase| {
                        matches!(phase, Phase::Passive | Phase::Verifying)
                    })
                {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                }
            });
            let envelope = unsafe {
                // SAFETY: Inbox removal and exact slot-generation validation grant unique ownership.
                Box::from_raw(envelope.as_ptr())
            };
            let (suspended, completion, reserve) = match PassiveWorkEnvelope::reclaim(envelope) {
                crate::irp::passive::PassiveReclaim::Completed {
                    continuation,
                    completion,
                    reserve,
                } => (continuation, completion, reserve),
                crate::irp::passive::PassiveReclaim::Deferred(envelope) => {
                    self.publish_slot(identity, Phase::Retry, SlotPayload::PassiveRetry(envelope));
                    self.operation_timers
                        .get(index)
                        .unwrap_or_else(|| {
                            KernelWideInconsistency::completion_reactor_state_corruption()
                                .bugcheck()
                        })
                        .arm(
                            identity.generation(),
                            TimerDelay::Retry(StorageRetryDelay::TenMilliseconds),
                        );
                    continue;
                }
            };
            if let Some(reserve) = reserve {
                unsafe {
                    // SAFETY: The sole actor reclaims its finalization reserve after exact generation validation.
                    if (&mut *self.finalization_work.get())
                        .replace(reserve)
                        .is_some()
                    {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    }
                }
            }
            if let crate::irp::PassiveWorkCompletion::MediaVerificationRequired(work) = completion {
                // Only cached transfers request verification; verification work never does.
                let PassiveContinuation::Operation(suspended) = suspended else {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                };
                self.submit_cache_verification(index, work, suspended);
                continue;
            }
            self.set_ready_continuation(
                index,
                suspended,
                CompletionEvent::PassiveCompleted(completion),
            );
        }
        progressed
    }

    /// Links one completed oplock wait into its type-separated inbox.
    /// # Safety
    ///
    /// `envelope` must be uniquely callback-owned, unlinked, nonpaged, and protected by this
    /// reactor's completion rundown lease.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the FsRtl callback transfers one completed intrusive envelope under the reactor lock"
    )]
    pub(in crate::irp) unsafe fn enqueue_oplock_completion(
        reactor: NonNull<Self>,
        envelope: NonNull<OplockEnvelope>,
    ) {
        let reactor = unsafe {
            // SAFETY: The incoming, still unlinked envelope retains this exact destination.
            reactor.as_ref()
        };
        // Acquire before the actor can reclaim the envelope and release its lease. Each retained
        // reference requires distinct live envelope or callback storage, so this private gate
        // cannot reach usize::MAX references. Shutdown cannot close acquisition while an
        // unpublished envelope remains.
        let publication = reactor
            .completion_rundown
            .acquire()
            .unwrap_or_else(|_| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            })
            .unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            });
        let queue_lock = reactor.lock_queues();
        let node = OplockEnvelope::node_ptr(envelope);
        unsafe {
            // SAFETY: The reactor lock is held and `node` is live and unlinked.
            insert_tail_list(reactor.oplock_completion_head.get(), node);
        }
        drop(queue_lock);
        reactor.wake();
        // The actor may already have reclaimed the envelope. Release only after the last
        // destination access; teardown waits for this independent publication lease.
        drop(publication);
    }

    /// Removes one completed oplock envelope, if present.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the reactor lock protects the typed oplock-completion intrusive list"
    )]
    fn pop_oplock_completion(&self) -> Option<NonNull<OplockEnvelope>> {
        let queue_lock = self.lock_queues();
        let node = unsafe {
            // SAFETY: The reactor lock is held for this initialized completion list.
            remove_head_list(self.oplock_completion_head.get())
        };
        drop(queue_lock);
        node.map(|node| unsafe {
            // SAFETY: The oplock envelope's node is its first field.
            OplockEnvelope::from_node(node)
        })
    }

    /// Restores actor ownership and detaches the exact FsRtl publication before envelope reclaim.
    /// Immediate returns and queued completions must cross this same boundary before resumption.
    #[cfg(not(test))]
    fn take_oplock_slot(&self, identity: SlotId, envelope: NonNull<OplockEnvelope>) {
        self.with_slots(|slots| {
            let identifies = matches!(
                &slots.slot_mut(identity).payload,
                SlotPayload::Oplock(publication) if publication.identifies(envelope)
            );
            if !identifies || !slots.scheduler.reclaim_oplock(identity) {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
            slots.slot_mut(identity).payload = SlotPayload::Empty;
        });
    }

    /// Reclaims every completed FsRtl wait and restores driver IRP/cancel ownership.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "inbox removal grants unique ownership of the completed oplock envelope"
    )]
    pub(super) fn drain_oplock_completions(&self) -> bool {
        let mut progressed = false;
        while let Some(envelope) = self.pop_oplock_completion() {
            progressed = true;
            let identity = unsafe {
                // SAFETY: Inbox ownership retains the complete envelope through this observation.
                envelope.as_ref().identity()
            };
            let index = identity.index();
            self.take_oplock_slot(identity, envelope);
            let envelope = unsafe {
                // SAFETY: Inbox removal and generation validation grant unique box ownership.
                Box::from_raw(envelope.as_ptr())
            };
            let (owned, suspended, status) = OplockEnvelope::reclaim_completed(envelope);
            self.restore_oplock_operation(index, owned, suspended, status);
        }
        progressed
    }
}
