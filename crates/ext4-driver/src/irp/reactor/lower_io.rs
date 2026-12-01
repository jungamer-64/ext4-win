//! Private lower IRP submission and reclamation through typed completion inboxes.

use super::*;

#[cfg(not(test))]
use super::pending_irps::{insert_tail_list, remove_head_list};

/// Scheduler metadata retained with an operation through lower phases and retries.
#[cfg(not(test))]
#[derive(Debug)]
pub(crate) struct ScheduledStorageOperation {
    /// Suspended filesystem operation that consumes the lower completion.
    pub(super) operation: SuspendedOperation,
    /// Cancellation policy fixed when the durability-changing effect was scheduled.
    pub(super) cancellation: EffectCancellation,
}

#[cfg(not(test))]
impl ScheduledStorageOperation {
    /// Recovers the suspended filesystem operation after lower-command ownership ends.
    pub(super) fn into_operation(self) -> SuspendedOperation {
        self.operation
    }
}

/// One concrete storage command captured by a private lower IRP.
#[cfg(not(test))]
type ReactorStorageCommand = StorageCommand<ScheduledStorageOperation>;
/// Stable completion envelope type linked into this reactor's storage inbox.
#[cfg(not(test))]
type ReactorStorageEnvelope =
    LowerCompletionEnvelope<ReactorStorageCommand, StorageCompletionRoute>;
/// Driver-specific length query retaining one suspended mount operation.
#[cfg(not(test))]
type ReactorDeviceControlCommand = DeviceControlCommand<SuspendedOperation>;
/// Stable completion envelope linked into the separate length-query inbox.
#[cfg(not(test))]
type ReactorDeviceControlEnvelope =
    LowerCompletionEnvelope<ReactorDeviceControlCommand, DeviceControlCompletionRoute>;

/// Stable, statically dispatched destination for storage-command completions.
#[cfg(not(test))]
#[derive(Clone, Copy)]
pub(super) struct StorageCompletionRoute {
    /// Reactor retained live by the envelope's rundown lease.
    reactor: NonNull<CompletionReactor>,
}

/// Stable, statically dispatched destination for device-length completions.
#[cfg(not(test))]
#[derive(Clone, Copy)]
pub(super) struct DeviceControlCompletionRoute {
    /// Reactor retained live by the envelope's rundown lease.
    reactor: NonNull<CompletionReactor>,
}

#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the route copies a raw reactor address, so sending it to completion threads needs an explicit Send assertion backed by the rundown lease"
)]
// SAFETY: The completion rundown lease keeps the immutable reactor address live across threads.
unsafe impl Send for StorageCompletionRoute {}
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "completion routines share the raw reactor address, and the reactor spin lock serializes every inbox mutation it reaches"
)]
// SAFETY: Callback publication serializes reactor inbox mutation with its spin lock.
unsafe impl Sync for StorageCompletionRoute {}
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the route copies a raw reactor address, so sending it to completion threads needs an explicit Send assertion backed by the rundown lease"
)]
// SAFETY: The completion rundown lease keeps the immutable reactor address live across threads.
unsafe impl Send for DeviceControlCompletionRoute {}
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "completion routines share the raw reactor address, and the reactor spin lock serializes every inbox mutation it reaches"
)]
// SAFETY: Callback publication serializes reactor inbox mutation with its spin lock.
unsafe impl Sync for DeviceControlCompletionRoute {}

#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "storage completion publishes raw envelopes into the reactor inbox, implementing the unsafe one-publication route contract"
)]
// SAFETY: Publication retains a separate rundown lease through the final wakeup and locks
// every inbox mutation; copying this identity does not confer envelope ownership.
unsafe impl LowerCompletionRoute<ReactorStorageCommand> for StorageCompletionRoute {
    #[expect(
        unsafe_code,
        reason = "publication receives the raw storage envelope the completion routine hands over exactly once"
    )]
    unsafe fn publish(self, envelope: NonNull<ReactorStorageEnvelope>) {
        unsafe {
            // SAFETY: The unlinked envelope retains its destination until publication takes its
            // own lease; this copied route does not borrow storage the actor can reclaim.
            CompletionReactor::enqueue_storage(self.reactor, envelope);
        }
    }
}

#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "device-control completion publishes raw envelopes into the reactor inbox, implementing the unsafe one-publication route contract"
)]
// SAFETY: Publication retains a separate rundown lease through the final wakeup and locks
// every inbox mutation; copying this identity does not confer envelope ownership.
unsafe impl LowerCompletionRoute<ReactorDeviceControlCommand> for DeviceControlCompletionRoute {
    #[expect(
        unsafe_code,
        reason = "publication receives the raw device-control envelope the completion routine hands over exactly once"
    )]
    unsafe fn publish(self, envelope: NonNull<ReactorDeviceControlEnvelope>) {
        unsafe {
            // SAFETY: The unlinked envelope retains its destination until publication takes its
            // own lease; this copied route does not borrow storage the actor can reclaim.
            CompletionReactor::enqueue_device_control(self.reactor, envelope);
        }
    }
}

/// Published lower cancellation identity without erasing the concrete envelope payload type.
#[cfg(not(test))]
pub(super) enum PublishedReactorLower {
    /// Core read/write/flush request.
    Storage {
        /// Published private lower IRP identity.
        lower: PublishedLowerRequest<ReactorStorageCommand, StorageCompletionRoute>,
        /// Whether top-level cancellation may propagate to this private lower IRP.
        cancellation: EffectCancellation,
    },
    /// One-shot length observation or effect-bearing discard.
    DeviceControl(PublishedLowerRequest<ReactorDeviceControlCommand, DeviceControlCompletionRoute>),
}

/// Cancellation semantics at an effect-bearing lower-storage boundary.
#[cfg(not(test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EffectCancellation {
    /// Ownership operations retain cancellation and reconcile failed effects without blind retries.
    Ownership,
    /// Cancellation wins until the first write or flush is submitted.
    AbortBeforeEffect,
    /// One-way closing already began, so durability must continue to a known outcome.
    ContinueClosing,
}

#[cfg(not(test))]
impl fmt::Debug for PublishedReactorLower {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage { .. } => formatter.write_str("Storage"),
            Self::DeviceControl(_) => formatter.write_str("DeviceControl"),
        }
    }
}

#[cfg(not(test))]
impl PublishedReactorLower {
    /// Propagates cancellation to the published lower IRP without taking release authority.
    /// # Safety
    ///
    /// The active slot must still retain this exact published lower identity.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "cancels the in-flight private IRP through its raw envelope, which only the caller's active slot keeps live"
    )]
    pub(super) unsafe fn cancel(&self) {
        match self {
            Self::Storage {
                lower,
                cancellation: EffectCancellation::AbortBeforeEffect | EffectCancellation::Ownership,
            } => unsafe {
                // SAFETY: The active slot retains the storage envelope identity through this call.
                lower.cancel();
            },
            Self::Storage {
                lower: _,
                cancellation: EffectCancellation::ContinueClosing,
            } => {}
            Self::DeviceControl(lower) => unsafe {
                // SAFETY: The active slot retains the length envelope identity through this call.
                lower.cancel();
            },
        }
    }
}

impl CompletionReactor {
    /// Enters the non-interruptible lower-registration phase with no shell payload retained.
    #[cfg(not(test))]
    pub(super) fn begin_registering(&self, index: usize) {
        let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index)) else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        self.publish_slot(identity, Phase::Registering, SlotPayload::Empty);
    }

    /// Publishes a registered lower identity into the WDK shell.
    #[cfg(not(test))]
    pub(super) fn finish_registering_lower(&self, index: usize, lower: PublishedReactorLower) {
        self.with_slots(|slots| {
            let Some(identity) = slots
                .scheduler
                .enter_phase(index, |phase| matches!(phase, Phase::Registering))
            else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            };
            slots.publish(identity, |scheduler| {
                scheduler
                    .set_phase(identity, Phase::Lower)
                    .then_some(SlotPayload::Lower(lower))
            });
        });
        if self.cancellation_is_pending(index) {
            self.request_active_cancel(index);
        }
    }

    /// Returns a failed lower registration to actor ownership.
    #[cfg(not(test))]
    pub(super) fn recover_registering(&self, index: usize) {
        if self
            .with_scheduler(|scheduler| {
                scheduler.enter_phase(index, |phase| matches!(phase, Phase::Registering))
            })
            .is_none()
        {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
    }

    /// Builds, registers, and submits one lower storage command with ownership-preserving errors.
    #[cfg(not(test))]
    pub(super) fn submit_storage(
        &self,
        index: usize,
        devices: MountedStorageRoute,
        request: StorageRequest,
        suspended: SuspendedOperation,
        cancellation: EffectCancellation,
    ) {
        let scheduled = ScheduledStorageOperation {
            operation: suspended,
            cancellation,
        };
        let prepared = match PreparedStorageCommand::try_new(devices, request, scheduled) {
            Ok(prepared) => prepared,
            Err(error) => {
                let (error, scheduled, request) = error.into_parts();
                self.set_ready_storage_failure(index, scheduled.into_operation(), request, error);
                return;
            }
        };
        self.submit_prepared_storage(index, prepared);
    }

    /// Submits only the fresh mount's core-authorized recognition or recovery effect.
    #[cfg(not(test))]
    pub(super) fn submit_mount_storage(
        &self,
        index: usize,
        devices: MountedStorageRoute,
        request: StorageRequest,
        suspended: SuspendedOperation,
    ) {
        let scheduled = ScheduledStorageOperation {
            operation: suspended,
            cancellation: EffectCancellation::AbortBeforeEffect,
        };
        let prepared = match PreparedStorageCommand::mount_io(devices, request, scheduled) {
            Ok(prepared) => prepared,
            Err(error) => {
                let (error, scheduled, request) = error.into_parts();
                self.set_ready_storage_failure(index, scheduled.into_operation(), request, error);
                return;
            }
        };
        self.submit_prepared_storage(index, prepared);
    }

    /// Submits a physical verification read through the normal retained completion owner.
    /// It holds no actor borrow or native resource while the lower driver owns the request.
    #[cfg(not(test))]
    pub(super) fn submit_verification_read(
        &self,
        index: usize,
        devices: MountedStorageRoute,
        request: StorageRequest,
        suspended: SuspendedOperation,
    ) {
        let scheduled = ScheduledStorageOperation {
            operation: suspended,
            cancellation: EffectCancellation::AbortBeforeEffect,
        };
        let prepared = match PreparedStorageCommand::verify_read(devices, request, scheduled) {
            Ok(prepared) => prepared,
            Err(error) => {
                let (error, scheduled, request) = error.into_parts();
                self.set_ready_storage_failure(index, scheduled.into_operation(), request, error);
                return;
            }
        };
        self.submit_prepared_storage(index, prepared);
    }

    /// Builds, registers, and submits the private mount-time length query.
    #[cfg(not(test))]
    pub(super) fn submit_device_control(
        &self,
        index: usize,
        query: crate::kernel::storage::DeviceControlKind,
        completion_owner: KernelDevice,
        target: KernelDevice,
        suspended: SuspendedOperation,
    ) {
        let rundown = match self.completion_rundown.acquire() {
            Ok(Some(rundown)) => rundown,
            Ok(None) => {
                self.set_ready_control_completion(
                    index,
                    match query {
                        crate::kernel::storage::DeviceControlKind::SnapshotHold => {
                            DeviceControlCommand::SnapshotHold { suspended }
                        }
                        crate::kernel::storage::DeviceControlKind::Length => {
                            DeviceControlCommand::Length { suspended }
                        }
                        crate::kernel::storage::DeviceControlKind::WriteAccess => {
                            DeviceControlCommand::WriteAccess { suspended }
                        }
                    }
                    .unsubmitted(DriverError::InvalidDeviceRequest),
                );
                return;
            }
            Err(error) => {
                self.set_ready_control_completion(
                    index,
                    match query {
                        crate::kernel::storage::DeviceControlKind::SnapshotHold => {
                            DeviceControlCommand::SnapshotHold { suspended }
                        }
                        crate::kernel::storage::DeviceControlKind::Length => {
                            DeviceControlCommand::Length { suspended }
                        }
                        crate::kernel::storage::DeviceControlKind::WriteAccess => {
                            DeviceControlCommand::WriteAccess { suspended }
                        }
                    }
                    .unsubmitted(error),
                );
                return;
            }
        };
        let destination = DeviceControlCompletionRoute {
            reactor: NonNull::from(self),
        };
        let lower = match DeviceControlCommand::prepare(
            query,
            completion_owner,
            target,
            suspended,
            destination,
            rundown,
        ) {
            Ok(lower) => lower,
            Err(error) => {
                let (error, probe) = error.into_parts();
                self.set_ready_control_completion(index, probe.unsubmitted(error));
                return;
            }
        };
        let cancellation = lower.cancellation_identity();
        self.begin_registering(index);
        match lower.register_and_submit(
            |probe| self.acquire_operation_submission(probe.suspended().as_ref()),
            |transfer| self.record_physical_io(index, transfer),
        ) {
            Ok(()) => {
                self.finish_registering_lower(
                    index,
                    PublishedReactorLower::DeviceControl(cancellation),
                );
            }
            Err(error) => {
                let (error, probe) = error.into_parts();
                self.recover_registering(index);
                self.set_ready_control_completion(index, probe.unsubmitted(error));
            }
        }
    }

    /// Samples operation expiration after private IRP allocation and native submission-gate acquisition.
    /// # Errors
    /// Returns ownership expiration, media removal or gate acquisition failure before submission.
    #[cfg(not(test))]
    fn acquire_operation_submission(
        &self,
        operation: &dyn CompletionOperation,
    ) -> DriverResult<Option<crate::kernel::stream::storage::StorageSubmissionLease>> {
        let permit = self.with_target(|target| {
            target.acquire_storage_submission(operation.storage_submission_source())
        })?;
        if let Some(deadline) = operation.lower_deadline() {
            let now = ext4_core::MmpTime::new(crate::kernel::time::monotonic_millis(), 0);
            if deadline.remaining_millis(now) == 0 {
                return Err(ext4_core::Error::MmpOwnershipLost.into());
            }
        }
        Ok(permit)
    }

    /// Submits one discard or returns its physical owner with a provably unsubmitted outcome.
    #[cfg(not(test))]
    pub(super) fn submit_trim(
        &self,
        index: usize,
        devices: MountedStorageRoute,
        request: ext4_core::TrimRequest,
        suspended: SuspendedOperation,
    ) {
        let command = DeviceControlCommand::Trim { request, suspended };
        if self.consume_cancellation_before_effect(index) {
            self.set_ready_control_completion(
                index,
                command.unsubmitted(DriverError::Core(ext4_core::Error::OperationCancelled)),
            );
            return;
        }
        let rundown = match self.completion_rundown.acquire() {
            Ok(Some(rundown)) => rundown,
            Ok(None) => {
                self.set_ready_control_completion(
                    index,
                    command.unsubmitted(DriverError::InvalidDeviceRequest),
                );
                return;
            }
            Err(error) => {
                self.set_ready_control_completion(index, command.unsubmitted(error));
                return;
            }
        };
        let DeviceControlCommand::Trim { request, suspended } = command else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        let destination = DeviceControlCompletionRoute {
            reactor: NonNull::from(self),
        };
        let lower =
            match DeviceControlCommand::trim(devices, request, suspended, destination, rundown) {
                Ok(lower) => lower,
                Err(error) => {
                    let (error, command) = error.into_parts();
                    self.set_ready_control_completion(index, command.unsubmitted(error));
                    return;
                }
            };
        let cancellation = lower.cancellation_identity();
        self.begin_registering(index);
        match lower.register_and_submit(
            |command| self.acquire_operation_submission(command.suspended().as_ref()),
            |transfer| self.record_physical_io(index, transfer),
        ) {
            Ok(()) => self.finish_registering_lower(
                index,
                PublishedReactorLower::DeviceControl(cancellation),
            ),
            Err(error) => {
                let (error, command) = error.into_parts();
                self.recover_registering(index);
                self.set_ready_control_completion(index, command.unsubmitted(error));
            }
        }
    }

    /// Sends one completely prepared command through a fresh private IRP.
    #[cfg(not(test))]
    pub(super) fn submit_prepared_storage(
        &self,
        index: usize,
        prepared: PreparedStorageCommand<ScheduledStorageOperation>,
    ) {
        let cancellation = prepared.suspended().cancellation;
        if cancellation == EffectCancellation::AbortBeforeEffect
            && prepared.is_effect_bearing()
            && self.consume_cancellation_before_effect(index)
        {
            let (scheduled, _request) = prepared.into_command().into_parts();
            self.set_ready_operation_event(
                index,
                scheduled.into_operation(),
                CompletionEvent::Core(OperationEvent::CancelRequested),
            );
            return;
        }
        let rundown = match self.completion_rundown.acquire() {
            Ok(Some(rundown)) => rundown,
            Ok(None) => {
                let command = prepared.into_command();
                let (scheduled, request) = command.into_parts();
                self.set_ready_storage_failure(
                    index,
                    scheduled.into_operation(),
                    request,
                    DriverError::InvalidDeviceRequest,
                );
                return;
            }
            Err(error) => {
                let command = prepared.into_command();
                let (scheduled, request) = command.into_parts();
                self.set_ready_storage_failure(index, scheduled.into_operation(), request, error);
                return;
            }
        };
        let destination = StorageCompletionRoute {
            reactor: NonNull::from(self),
        };
        let lower = match prepared.build_lower(destination, rundown) {
            Ok(lower) => lower,
            Err(error) => {
                let (error, command) = error.into_parts();
                let (scheduled, request) = command.into_parts();
                self.set_ready_storage_failure(index, scheduled.into_operation(), request, error);
                return;
            }
        };
        let cancellation_identity = lower.cancellation_identity();
        self.begin_registering(index);
        match lower.register_and_submit(
            |command| self.acquire_operation_submission(command.suspended().operation.as_ref()),
            |transfer| self.record_physical_io(index, transfer),
        ) {
            Ok(()) => {
                self.finish_registering_lower(
                    index,
                    PublishedReactorLower::Storage {
                        lower: cancellation_identity,
                        cancellation,
                    },
                );
            }
            Err(error) => {
                let (error, command) = error.into_parts();
                let (scheduled, request) = command.into_parts();
                self.recover_registering(index);
                self.set_ready_storage_failure(index, scheduled.into_operation(), request, error);
            }
        }
    }

    /// Converts a never-submitted driver error into one concrete core completion event.
    #[cfg(not(test))]
    pub(super) fn set_ready_storage_failure(
        &self,
        index: usize,
        suspended: SuspendedOperation,
        request: StorageRequest,
        error: DriverError,
    ) {
        let error = driver_error_to_core(error);
        self.set_ready_operation_event(
            index,
            suspended,
            CompletionEvent::Core(OperationEvent::StorageCompleted(
                failed_unsubmitted_request(request, error),
            )),
        );
    }

    /// Converts an unsubmitted length-query failure into its concrete mount event.
    #[cfg(not(test))]
    fn set_ready_length_failure(
        &self,
        index: usize,
        suspended: SuspendedOperation,
        error: DriverError,
    ) {
        self.set_ready_operation_event(
            index,
            suspended,
            CompletionEvent::Core(OperationEvent::DeviceLengthCompleted(Err(
                driver_error_to_core(error),
            ))),
        );
    }

    /// Routes a returned native command without dropping effect-bearing completion ownership.
    #[cfg(not(test))]
    fn set_ready_control_completion(
        &self,
        index: usize,
        completed: DeviceControlCompletion<SuspendedOperation>,
    ) {
        match completed {
            DeviceControlCompletion::SnapshotHold { suspended, status } => self
                .set_ready_operation_event(
                    index,
                    suspended,
                    CompletionEvent::SnapshotCompleted(status),
                ),
            DeviceControlCompletion::WriteAccess { suspended, result } => self
                .set_ready_operation_event(
                    index,
                    suspended,
                    CompletionEvent::Core(OperationEvent::DeviceWriteAccessCompleted(
                        result.map_err(driver_error_to_core),
                    )),
                ),
            DeviceControlCompletion::Length { suspended, result } => match result {
                Ok(length) => self.set_ready_operation_event(
                    index,
                    suspended,
                    CompletionEvent::Core(OperationEvent::DeviceLengthCompleted(Ok(length))),
                ),
                Err(error) => self.set_ready_length_failure(index, suspended, error),
            },
            DeviceControlCompletion::Trim {
                suspended,
                completion,
                status,
            } => {
                self.set_ready_operation_event(
                    index,
                    suspended,
                    CompletionEvent::TrimCompleted { completion, status },
                );
            }
        }
    }

    /// Links one completed envelope into the allocation-free storage inbox.
    /// # Safety
    ///
    /// `envelope` must be uniquely completion-owned, unlinked, nonpaged, and protected by this
    /// reactor's completion rundown lease.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "links a raw storage envelope into the reactor's intrusive inbox under its spin lock from completion context"
    )]
    unsafe fn enqueue_storage(reactor: NonNull<Self>, envelope: NonNull<ReactorStorageEnvelope>) {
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
        let old_irql = unsafe {
            // SAFETY: Stable reactor lock serializes completion callbacks and inbox removal.
            ffi::KeAcquireSpinLockRaiseToDpc(reactor.lock.get())
        };
        let node = ReactorStorageEnvelope::node_ptr(envelope);
        unsafe {
            // SAFETY: The reactor lock is held and `node` is live and unlinked.
            insert_tail_list(reactor.completion_head.get(), node);
        }
        unsafe {
            // SAFETY: Releases the exact acquisition above.
            ffi::KeReleaseSpinLock(reactor.lock.get(), old_irql);
        }
        reactor.wake();
        // The actor may already have reclaimed the envelope. Release only after the last
        // destination access; teardown waits for this independent publication lease.
        drop(publication);
    }

    /// Removes one completed storage envelope, if present.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "unlinks a raw storage envelope from the reactor's intrusive inbox under its spin lock"
    )]
    fn pop_storage_completion(&self) -> Option<NonNull<ReactorStorageEnvelope>> {
        let old_irql = unsafe {
            // SAFETY: Stable reactor lock serializes completion list access.
            ffi::KeAcquireSpinLockRaiseToDpc(self.lock.get())
        };
        let node = unsafe {
            // SAFETY: The reactor lock is held for this initialized completion list.
            remove_head_list(self.completion_head.get())
        };
        unsafe {
            // SAFETY: Releases the exact acquisition above.
            ffi::KeReleaseSpinLock(self.lock.get(), old_irql);
        }
        node.map(|node| unsafe {
            // SAFETY: The envelope's node is its first field.
            LowerCompletionEnvelope::from_node(node)
        })
    }

    /// Reclaims and routes all lower completions currently published to this reactor.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "draining reclaims raw storage envelopes that completion published, restoring their unique ownership"
    )]
    pub(super) fn drain_storage_completions(&self) -> bool {
        let mut progressed = false;
        while let Some(envelope) = self.pop_storage_completion() {
            progressed = true;
            let index = self.take_completed_lower_slot(envelope);
            let envelope = unsafe {
                // SAFETY: Inbox removal and slot detachment grant unique envelope ownership.
                Box::from_raw(envelope.as_ptr())
            };
            let completed = unsafe {
                // SAFETY: Completion publication proves lower buffer use and cancel races ended.
                LowerCompletionEnvelope::reclaim(envelope)
            };
            match completed.advance() {
                Ok(StorageCommandStep::SubmitNext(prepared)) => {
                    self.submit_prepared_storage(index, prepared);
                }
                Ok(StorageCommandStep::Complete {
                    suspended: scheduled,
                    completion,
                }) => {
                    self.set_ready_operation_event(
                        index,
                        scheduled.into_operation(),
                        CompletionEvent::Core(OperationEvent::StorageCompleted(completion)),
                    );
                }
                Ok(StorageCommandStep::Failed(failed)) => {
                    // Raw volume I/O cannot verify or recover an ended ext4 session, and a
                    // failed physical operation returns its outcome without automatic replay.
                    let policy = if failed.suspended().cancellation == EffectCancellation::Ownership
                        || matches!(
                            failed.suspended().operation.storage_submission_source(),
                            crate::state::StorageSubmissionSource::RawVolume { .. }
                        ) {
                        StorageRetryPolicy::Never
                    } else {
                        StorageRetryPolicy::Classified
                    };
                    match failed.into_retry(policy) {
                        StorageRetryDecision::Verify(command) => {
                            self.submit_storage_verification(index, command)
                        }
                        StorageRetryDecision::Retry(retry) => {
                            self.apply_transition(index, OperationTransition::ArmRetry { retry })
                        }
                        StorageRetryDecision::Terminal(failed) => {
                            let domain_error = failed.domain_error();
                            let (scheduled, request, class) = failed.into_failure();
                            let mut suspended = scheduled.into_operation();
                            self.with_target(|target| {
                                suspended.record_storage_failure(class, target)
                            });
                            self.set_ready_operation_event(
                                index,
                                suspended,
                                CompletionEvent::Core(OperationEvent::StorageCompleted(
                                    failed_unsubmitted_request(request, domain_error),
                                )),
                            );
                        }
                    }
                }
                Err(_error) => {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                }
            }
        }
        progressed
    }

    /// Links one completed device-control envelope into its type-separated inbox.
    /// # Safety
    ///
    /// `envelope` must be uniquely completion-owned, unlinked, nonpaged, and protected by this
    /// reactor's completion rundown lease.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "links a raw device-control envelope into the reactor's intrusive inbox under its spin lock from completion context"
    )]
    unsafe fn enqueue_device_control(
        reactor: NonNull<Self>,
        envelope: NonNull<ReactorDeviceControlEnvelope>,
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
        let old_irql = unsafe {
            // SAFETY: Stable reactor lock serializes completion callbacks and inbox removal.
            ffi::KeAcquireSpinLockRaiseToDpc(reactor.lock.get())
        };
        let node = ReactorDeviceControlEnvelope::node_ptr(envelope);
        unsafe {
            // SAFETY: The reactor lock is held and `node` is live and unlinked.
            insert_tail_list(reactor.control_completion_head.get(), node);
        }
        unsafe {
            // SAFETY: Releases the exact acquisition above.
            ffi::KeReleaseSpinLock(reactor.lock.get(), old_irql);
        }
        reactor.wake();
        // The actor may already have reclaimed the envelope. Release only after the last
        // destination access; teardown waits for this independent publication lease.
        drop(publication);
    }

    /// Removes one completed device-control envelope, if present.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "unlinks a raw device-control envelope from the reactor's intrusive inbox under its spin lock"
    )]
    fn pop_device_control_completion(&self) -> Option<NonNull<ReactorDeviceControlEnvelope>> {
        let old_irql = unsafe {
            // SAFETY: Stable reactor lock serializes completion list access.
            ffi::KeAcquireSpinLockRaiseToDpc(self.lock.get())
        };
        let node = unsafe {
            // SAFETY: The reactor lock is held for this initialized completion list.
            remove_head_list(self.control_completion_head.get())
        };
        unsafe {
            // SAFETY: Releases the exact acquisition above.
            ffi::KeReleaseSpinLock(self.lock.get(), old_irql);
        }
        node.map(|node| unsafe {
            // SAFETY: The envelope's node is its first field.
            LowerCompletionEnvelope::from_node(node)
        })
    }

    /// Reclaims and routes every completed one-shot device control.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "draining reclaims raw device-control envelopes that completion published, restoring their unique ownership"
    )]
    pub(super) fn drain_device_control_completions(&self) -> bool {
        let mut progressed = false;
        while let Some(envelope) = self.pop_device_control_completion() {
            progressed = true;
            let index = self.take_completed_device_control_slot(envelope);
            let envelope = unsafe {
                // SAFETY: Inbox removal and slot detachment grant unique envelope ownership.
                Box::from_raw(envelope.as_ptr())
            };
            let completed = unsafe {
                // SAFETY: Completion publication proves lower buffer use and cancel races ended.
                LowerCompletionEnvelope::reclaim(envelope)
            };
            self.set_ready_control_completion(index, completed.finish_control());
        }
        progressed
    }

    /// Detaches the active lower cancellation identity before reclaim can free the envelope.
    #[cfg(not(test))]
    fn take_completed_lower_slot(&self, envelope: NonNull<ReactorStorageEnvelope>) -> usize {
        self.take_lower_slot(|published| {
            matches!(
                published,
                PublishedReactorLower::Storage { lower, .. } if lower.identifies(envelope)
            )
        })
    }

    /// Detaches the matching device-control carrier before freeing its envelope.
    #[cfg(not(test))]
    fn take_completed_device_control_slot(
        &self,
        envelope: NonNull<ReactorDeviceControlEnvelope>,
    ) -> usize {
        self.take_lower_slot(|published| {
            matches!(
                published,
                PublishedReactorLower::DeviceControl(lower) if lower.identifies(envelope)
            )
        })
    }

    /// Exact envelope identity selects the live generation before returning to actor ownership.
    #[cfg(not(test))]
    fn take_lower_slot(&self, identifies: impl Fn(&PublishedReactorLower) -> bool) -> usize {
        self.with_slots(|slots| {
            let index = slots
                .payloads
                .iter()
                .position(
                    |slot| matches!(&slot.payload, SlotPayload::Lower(lower) if identifies(lower)),
                )
                .unwrap_or_else(|| {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
                });
            let Some(identity) = slots
                .scheduler
                .enter_phase(index, |phase| matches!(phase, Phase::Lower))
            else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            };
            slots.slot_mut(identity).payload = SlotPayload::Empty;
            identity.index()
        })
    }
}
