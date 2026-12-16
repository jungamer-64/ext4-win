//! Native media verification and revalidation before an interrupted operation resumes.

use super::*;

/// Reactor-owned media verification that freezes one operation's exact zero-progress phase.
///
/// Verification is a reactor protocol, not an operation: it is never stored as a
/// [`CompletionOperation`], so an operation can never be nested inside another verification.
#[cfg(not(test))]
#[derive(Debug)]
pub(in crate::irp) enum MediaVerification {
    /// A zero-progress lower gate keeps the exact operation frozen through native verification.
    Storage {
        /// Only this typed command may be resubmitted after same-media confirmation.
        command: VerifyingStorageCommand<ScheduledStorageOperation>,
        /// Original VPB relation must still be current after I/O Manager reentry.
        association: crate::state::MediaVerificationAssociation,
    },
    /// The exact denied cached work resumes only after its original mounted association is confirmed.
    Cache {
        /// Retains FILE_OBJECT, stream lease, original captures and exact transfer parameters.
        work: crate::irp::PassiveWork,
        /// Caller state (including its handle lane and prepared publication) remains unchanged.
        suspended: SuspendedOperation,
        /// No native VPB or resource borrow crosses native verification.
        association: crate::state::MediaVerificationAssociation,
    },
}

#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "active reactor rundown retains its original mounted VPB and native identities through worker completion"
)]
// SAFETY: The queued verification owns only a real-device reference. The worker moves only owned
// commands, the original work with its stream lease, and scalar retained association identities.
// VPB access occurs under its global lock after return to the sole mounted actor, without
// cross-thread borrows, and only the actor consumes the continuation.
unsafe impl Send for MediaVerification {}

/// Interprets the native verification worker protocol, including cancellation before queueing.
/// # Errors
/// Returns the worker's exact failure or a zero-effect cancellation; no result grants replay
/// without the caller's separate original-association and current-health checks.
pub(super) fn verification_completion_result(event: CompletionEvent) -> DriverResult<()> {
    match event {
        CompletionEvent::PassiveCompleted(crate::irp::PassiveWorkCompletion::VerifyVolume(
            result,
        )) => result,
        CompletionEvent::Dispatch(DispatchEvent::CancelRequested) => {
            Err(DriverError::from(ext4_core::Error::OperationCancelled))
        }
        _ => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
    }
}

#[cfg(not(test))]
impl MediaVerification {
    /// Resolves the verification outcome into the original operation's next step.
    pub(super) fn resolve(
        self,
        event: CompletionEvent,
        target: &mut ReactorTarget,
    ) -> OperationTransition {
        let result = verification_completion_result(event);
        match self {
            Self::Cache {
                work,
                suspended,
                association,
            } => {
                let result = target.with_mounted_access(|access| {
                    // Revocation outranks the association outcome it caused.
                    access.authorize_storage()?;
                    result.and_then(|()| association.confirmed())?;
                    work.authorize_media_resumption(access)
                });
                match result {
                    Ok(()) => OperationTransition::SubmitPassiveWork { work, suspended },
                    Err(error) => OperationTransition::DeliverEvent {
                        operation: suspended,
                        event: CompletionEvent::PassiveCompleted(work.failed(error)),
                    },
                }
            }
            Self::Storage {
                command,
                association,
            } => {
                let ReactorTarget::MountedVolume(binding) = target else {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                };
                let result = binding.with_access(|access| {
                    // Revocation outranks the association outcome it caused.
                    access.authorize_storage()?;
                    result.and_then(|()| association.confirmed())?;
                    access.authorize_storage_resumption(command.request())
                });
                let (scheduled, request, error) = match result {
                    Ok(()) => match command.verified() {
                        Ok(prepared) => {
                            return OperationTransition::ResumeVerifiedStorage { prepared };
                        }
                        Err(error) => {
                            let (error, scheduled, request) = error.into_parts();
                            (scheduled, request, error)
                        }
                    },
                    Err(error) => {
                        let (scheduled, request) = command.into_parts();
                        (scheduled, request, error)
                    }
                };
                OperationTransition::DeliverEvent {
                    operation: scheduled.into_operation(),
                    event: CompletionEvent::Dispatch(DispatchEvent::StorageCompleted(
                        failed_unsubmitted_request(request, driver_error_to_core(error)),
                    )),
                }
            }
        }
    }
}

impl CompletionReactor {
    /// Freezes only a typed zero-progress command while I/O Manager verification reenters.
    /// Unlike Cache Manager suspension, this phase retains its logical grant and resource intent;
    /// the worker owns no native stream resource and raw verification needs neither grant.
    #[cfg(not(test))]
    pub(super) fn submit_storage_verification(
        &self,
        index: usize,
        command: VerifyingStorageCommand<ScheduledStorageOperation>,
    ) {
        let captured = MountedVolumeDevice::prepare_storage_verification(self.device);
        let (association, query) = match captured {
            Ok(captured) => captured,
            Err(error) => {
                let (scheduled, request) = command.into_parts();
                self.set_ready_storage_failure(index, scheduled.into_operation(), request, error);
                return;
            }
        };
        let suspended =
            match crate::memory::boxed_try_map((command, association), |(command, association)| {
                MediaVerification::Storage {
                    command,
                    association,
                }
            }) {
                Ok(operation) => operation,
                Err(error) => {
                    let (error, (command, _association)) = error.into_parts();
                    let (scheduled, request) = command.into_parts();
                    self.set_ready_storage_failure(
                        index,
                        scheduled.into_operation(),
                        request,
                        error,
                    );
                    return;
                }
            };
        self.submit_native_verification(index, query, PassiveContinuation::Verification(suspended));
    }

    /// Issues verification without occupying the work queue that may be needed during a mount.
    #[cfg(not(test))]
    pub(super) fn submit_native_verification(
        &self,
        index: usize,
        query: VerificationDevice,
        continuation: PassiveContinuation,
    ) {
        let phase = match &continuation {
            PassiveContinuation::Verification(verification)
                if matches!(verification.as_ref(), MediaVerification::Storage { .. }) =>
            {
                Phase::Verifying
            }
            _ => Phase::Passive,
        };
        let admission = self.with_mounted_access(|access| access.authorize_storage());
        let rundown = admission.and_then(|()| {
            if matches!(phase, Phase::Passive) && self.cancellation_is_pending(index) {
                return Err(ext4_core::Error::OperationCancelled.into());
            }
            self.completion_rundown
                .acquire()?
                .ok_or(DriverError::InvalidDeviceRequest)
        });
        let identity = self
            .with_scheduler(|scheduler| scheduler.identity(index))
            .unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            });
        let prepared = match rundown {
            Ok(rundown) => PassiveWorkEnvelope::prepare_verification(
                self.device,
                rundown,
                NonNull::from(self),
                identity,
                query,
                continuation,
            ),
            Err(error) => Err((error, continuation)),
        };
        match prepared {
            Ok(prepared) => {
                self.publish_slot(identity, phase, SlotPayload::Empty);
                PassiveWorkEnvelope::start_verification(prepared);
                self.grant_available_intents();
            }
            Err((error, continuation)) => self.set_ready_continuation(
                index,
                continuation,
                CompletionEvent::PassiveCompleted(crate::irp::PassiveWorkCompletion::VerifyVolume(
                    Err(error),
                )),
            ),
        }
    }

    /// Verifies one pre-Cc denial while retaining the same handle lane and captured work.
    /// Ordinary Passive admission releases provisional intent and rejects a held commit.
    #[cfg(not(test))]
    pub(super) fn submit_cache_verification(
        &self,
        index: usize,
        mut work: crate::irp::PassiveWork,
        suspended: SuspendedOperation,
    ) {
        if self.cancellation_is_pending(index) {
            self.set_ready_operation_event(index, suspended, work.cancel_before_execution());
            return;
        }
        if let Err(error) = work.claim_media_verification() {
            self.set_ready_operation_event(
                index,
                suspended,
                CompletionEvent::PassiveCompleted(work.failed(error)),
            );
            return;
        }
        let (association, query) =
            match MountedVolumeDevice::prepare_storage_verification(self.device) {
                Ok(captured) => captured,
                Err(error) => {
                    self.set_ready_operation_event(
                        index,
                        suspended,
                        CompletionEvent::PassiveCompleted(work.failed(error)),
                    );
                    return;
                }
            };
        let verified = match crate::memory::boxed_try_map(
            (work, suspended, association),
            |(work, suspended, association)| MediaVerification::Cache {
                work,
                suspended,
                association,
            },
        ) {
            Ok(operation) => operation,
            Err(error) => {
                let (error, (work, suspended, _association)) = error.into_parts();
                self.set_ready_operation_event(
                    index,
                    suspended,
                    CompletionEvent::PassiveCompleted(work.failed(error)),
                );
                return;
            }
        };
        self.submit_native_verification(index, query, PassiveContinuation::Verification(verified));
    }
}
