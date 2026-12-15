//! Direct-volume lower transfers retaining raw access through completion.

use super::*;

/// A prepared raw transfer can wait for session close before lower submission. A
/// write-through request also waits for a distinct flush before publishing success.
#[derive(Debug)]
enum RawVolumeOperationState {
    /// IRP target and request parameters have not yet been admitted.
    Ready(OwnedIrp),
    /// Buffers and publication data are ready. The caller carries the IRP separately through
    /// any required close and returns it at submission.
    Prepared(crate::request::file_info::PreparedRawVolumeTransfer),
    /// One whole-sector read or write is owned by the lower completion envelope.
    Transferring {
        /// Unique top-level completion authority.
        owned: OwnedIrp,
        /// Direct-volume handle whose policy authorized the request.
        target: RawVolumeTarget,
        /// Position and completion payload prepared before lower I/O.
        publication: crate::request::file_info::RawVolumeTransferPublication,
        /// Exact lower completion identity.
        expected: StorageRequestIdentity,
        /// Whether the completed write requires a following device flush.
        write_through: bool,
    },
    /// A completed raw write waits for its required lower-device flush.
    Flushing {
        /// Unique top-level completion authority.
        owned: OwnedIrp,
        /// Direct-volume handle whose write retry authority may be consumed.
        target: RawVolumeTarget,
        /// Position and completion payload retained until the flush succeeds.
        publication: crate::request::file_info::RawVolumeTransferPublication,
        /// Bytes already written before this durability barrier.
        completed: usize,
        /// Exact lower flush completion identity.
        expected: StorageRequestIdentity,
    },
    /// Terminal completion consumed the IRP.
    Terminal,
}

/// Lower-storage operation for direct-volume reads and dismounted raw writes.
#[derive(Debug)]
pub(super) struct RawVolumeOperation {
    /// Data operation selected from the captured major function.
    kind: RawVolumeOperationKind,
    /// Mounted lower device route retained independently from the ext4 epoch.
    devices: MountedStorageRoute,
    /// Write-only operational event capability inherited from the mounted volume.
    trace: OperationalTrace,
    /// Machine-readable failure selected before the synthetic failed completion arrives.
    lower_failure: Option<StorageFailureClass>,
    /// Tracks the expected lower request separately for the transfer and any following flush.
    state: RawVolumeOperationState,
}

impl RawVolumeOperation {
    /// Allocates one raw-volume operation while preserving IRP completion ownership on OOM.
    /// # Errors
    ///
    /// Returns the still-owned IRP when operation allocation fails.
    pub(super) fn try_new(
        owned: OwnedIrp,
        kind: RawVolumeOperationKind,
        access: &MountedVolumeAccess<'_>,
    ) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
        let devices = access.storage_route();
        let trace = access.operational_trace();
        let path = match kind {
            RawVolumeOperationKind::Read => OperationalPath::RawRead,
            RawVolumeOperationKind::Write => OperationalPath::RawWrite,
        };
        match memory::boxed_try_map((owned, kind), |(owned, kind)| Self {
            kind,
            devices,
            trace,
            lower_failure: None,
            state: RawVolumeOperationState::Ready(owned),
        }) {
            Ok(operation) => {
                trace.record(path, STATUS_SUCCESS, OperationalOutcome::Selected);
                Ok(operation)
            }
            Err(error) => {
                let (error, (owned, _kind)) = error.into_parts();
                Err(AdmitOperationError::new(error, owned))
            }
        }
    }

    /// Session termination borrows the identity already sealed in the prepared transfer.
    pub(super) fn prepared_target(&self) -> RawVolumeTarget {
        match &self.state {
            RawVolumeOperationState::Prepared(prepared) => prepared.target(),
            _ => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
        }
    }

    /// Submits an already allocated transfer after its required session handoff.
    pub(super) fn submit_prepared(mut self: Box<Self>, owned: OwnedIrp) -> OperationTransition {
        let RawVolumeOperationState::Prepared(prepared) =
            core::mem::replace(&mut self.state, RawVolumeOperationState::Terminal)
        else {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        };
        let (target, request, publication, write_through) = prepared.into_parts();
        let expected = StorageRequestIdentity::from_request(&request);
        self.state = RawVolumeOperationState::Transferring {
            owned,
            target,
            publication,
            expected,
            write_through,
        };
        OperationTransition::SubmitLower {
            devices: self.devices,
            request,
            suspended: self,
        }
    }

    /// Completes and consumes one terminal raw-volume IRP.
    fn complete(
        &self,
        owned: OwnedIrp,
        result: DriverResult<IrpCompletion>,
    ) -> OperationTransition {
        self.trace.record_result(
            match self.kind {
                RawVolumeOperationKind::Read => OperationalPath::RawRead,
                RawVolumeOperationKind::Write => OperationalPath::RawWrite,
            },
            &result,
        );
        OperationTransition::Complete(owned.prepare_result(result))
    }

    /// Completes an IRP whose committed-progress wrapper does not expose its terminal status.
    fn complete_with_status(
        &self,
        owned: OwnedIrp,
        result: DriverResult<IrpCompletion>,
        status: wdk_sys::NTSTATUS,
    ) -> OperationTransition {
        self.trace.record_status(
            match self.kind {
                RawVolumeOperationKind::Read => OperationalPath::RawRead,
                RawVolumeOperationKind::Write => OperationalPath::RawWrite,
            },
            status,
        );
        OperationTransition::Complete(owned.prepare_result(result))
    }

    /// Completes a failed transfer while preserving lower-reported partial write progress.
    fn complete_transfer_failure(&mut self, owned: OwnedIrp, error: Error) -> OperationTransition {
        match self.lower_failure.take() {
            Some(StorageFailureClass::DurabilityUnknown { completed }) => {
                match IrpCompletion::from_usize(completed) {
                    Ok(completion) => self.complete_with_status(
                        owned,
                        Ok(completion.committed_failure(DriverError::RawOutcomeUncertain)),
                        DriverError::RawOutcomeUncertain.ntstatus(),
                    ),
                    Err(error) => self.complete(owned, Err(error)),
                }
            }
            Some(StorageFailureClass::Terminal | StorageFailureClass::ReadUnreliable) | None => {
                self.complete(owned, Err(DriverError::from(error)))
            }
        }
    }
}

impl MountedVolumeOperation for RawVolumeOperation {
    #[cfg(not(test))]
    fn storage_submission_source(&self) -> crate::state::StorageSubmissionSource {
        match self.state {
            RawVolumeOperationState::Transferring { target, .. }
            | RawVolumeOperationState::Flushing { target, .. } => {
                crate::state::StorageSubmissionSource::RawVolume {
                    target,
                    kind: self.kind,
                }
            }
            _ => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
        }
    }
    fn advance_mounted(
        mut self: Box<Self>,
        event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let event = event.into_core();
        let state = core::mem::replace(&mut self.state, RawVolumeOperationState::Terminal);
        match state {
            RawVolumeOperationState::Ready(mut owned) => match event {
                OperationEvent::Admitted => {
                    let prepared = match crate::request::file_info::prepare_raw_volume_transfer(
                        owned.request(),
                        self.kind,
                        access,
                    ) {
                        Ok(prepared) => prepared,
                        Err(error) => return self.complete(owned, Err(error)),
                    };
                    let Some(prepared) = prepared else {
                        return self.complete(owned, Ok(IrpCompletion::EMPTY));
                    };
                    let target = prepared.target();
                    let close = self.kind == RawVolumeOperationKind::Write
                        && access.raw_write_requires_close(target.owner());
                    self.state = RawVolumeOperationState::Prepared(prepared);
                    if close {
                        volume_close::before_raw_write(owned, self, access)
                    } else {
                        self.submit_prepared(owned)
                    }
                }
                OperationEvent::CancelRequested => {
                    self.complete(owned, Err(DriverError::from(Error::OperationCancelled)))
                }
                OperationEvent::TimerElapsed
                | OperationEvent::StorageCompleted(_)
                | OperationEvent::DeviceWriteAccessCompleted(_)
                | OperationEvent::DeviceLengthCompleted(_)
                | OperationEvent::IntentGranted(_)
                | OperationEvent::CommitGranted(_)
                | OperationEvent::VisibilityGranted(_)
                | OperationEvent::CheckpointGranted(_) => {
                    self.complete(owned, Err(DriverError::InternalInvariantViolation))
                }
            },
            RawVolumeOperationState::Transferring {
                mut owned,
                target,
                publication,
                expected,
                write_through,
            } => {
                if matches!(event, OperationEvent::CancelRequested) {
                    return self.complete(owned, Err(DriverError::from(Error::OperationCancelled)));
                }
                let OperationEvent::StorageCompleted(completion) = event else {
                    return self.complete(owned, Err(DriverError::InternalInvariantViolation));
                };
                let transfer = match expected.complete_transfer(completion) {
                    Ok(transfer) => transfer,
                    Err(error) => {
                        return self.complete_transfer_failure(owned, error);
                    }
                };
                match (self.kind, transfer) {
                    (
                        RawVolumeOperationKind::Read,
                        CompletedStorageTransfer::Read { buffer, .. },
                    ) => {
                        let completion = crate::request::file_info::finish_raw_volume_read(
                            owned.request(),
                            publication,
                            &buffer,
                        );
                        self.complete(owned, completion)
                    }
                    (
                        RawVolumeOperationKind::Write,
                        CompletedStorageTransfer::Write { buffer, .. },
                    ) if write_through => {
                        let completed = buffer.len();
                        let request = StorageRequest::Flush {
                            target: ext4_core::StorageTarget::Filesystem,
                        };
                        let expected = StorageRequestIdentity::from_request(&request);
                        self.trace.record(
                            OperationalPath::RawFlush,
                            STATUS_SUCCESS,
                            OperationalOutcome::Selected,
                        );
                        self.state = RawVolumeOperationState::Flushing {
                            owned,
                            target,
                            publication,
                            completed,
                            expected,
                        };
                        OperationTransition::SubmitLower {
                            devices: self.devices,
                            request,
                            suspended: self,
                        }
                    }
                    (RawVolumeOperationKind::Write, CompletedStorageTransfer::Write { .. }) => {
                        self.complete(owned, Ok(publication.publish()))
                    }
                    (RawVolumeOperationKind::Read, CompletedStorageTransfer::Write { .. })
                    | (RawVolumeOperationKind::Write, CompletedStorageTransfer::Read { .. })
                    | (_, CompletedStorageTransfer::Flush { .. }) => {
                        self.complete(owned, Err(DriverError::InternalInvariantViolation))
                    }
                }
            }
            RawVolumeOperationState::Flushing {
                owned,
                target,
                publication,
                completed,
                expected,
            } => {
                let OperationEvent::StorageCompleted(completion) = event else {
                    target.mark_write_uncertain(completed);
                    self.trace.record_status(
                        OperationalPath::RawFlush,
                        DriverError::RawOutcomeUncertain.ntstatus(),
                    );
                    return self.complete_with_status(
                        owned,
                        Ok(publication.committed_failure(DriverError::RawOutcomeUncertain)),
                        DriverError::RawOutcomeUncertain.ntstatus(),
                    );
                };
                match expected.complete(completion) {
                    Ok(()) => {
                        self.trace
                            .record_status(OperationalPath::RawFlush, STATUS_SUCCESS);
                        self.complete(owned, Ok(publication.publish()))
                    }
                    Err(_error) => {
                        target.mark_write_uncertain(completed);
                        self.trace.record_status(
                            OperationalPath::RawFlush,
                            DriverError::RawOutcomeUncertain.ntstatus(),
                        );
                        self.complete_with_status(
                            owned,
                            Ok(publication.committed_failure(DriverError::RawOutcomeUncertain)),
                            DriverError::RawOutcomeUncertain.ntstatus(),
                        )
                    }
                }
            }
            RawVolumeOperationState::Prepared(_) => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
            RawVolumeOperationState::Terminal => OperationTransition::Retired,
        }
    }

    fn record_mounted_storage_failure(
        &mut self,
        failure: StorageFailureClass,
        access: &mut MountedVolumeAccess<'_>,
    ) {
        self.lower_failure = Some(failure);
        match failure {
            StorageFailureClass::ReadUnreliable => access.record_read_unreliable(),
            StorageFailureClass::DurabilityUnknown { completed } => match &self.state {
                RawVolumeOperationState::Transferring { target, .. } => {
                    target.mark_write_uncertain(completed);
                }
                RawVolumeOperationState::Flushing {
                    target, completed, ..
                } => {
                    target.mark_write_uncertain(*completed);
                }
                RawVolumeOperationState::Ready(_)
                | RawVolumeOperationState::Prepared(_)
                | RawVolumeOperationState::Terminal => {
                    access.record_durability_unknown();
                }
            },
            StorageFailureClass::Terminal => {}
        }
    }
}

#[expect(
    unsafe_code,
    reason = "the raw operation moves through the reactor while its FILE_OBJECT CCB remains live"
)]
// SAFETY: The top-level IRP retains the direct-volume FILE_OBJECT and its CCB until completion;
// operation state moves only through the sole reactor and stable lower completion envelopes.
unsafe impl Send for RawVolumeOperation {}

impl_mounted_operation_adapter!(RawVolumeOperation);

/// Allocates one direct-volume lower I/O operation without acquiring an ext4 epoch.
/// # Errors
///
/// Returns the still-owned IRP when operation allocation fails.
#[inline(never)]
pub(crate) fn raw_volume(
    owned: OwnedIrp,
    kind: RawVolumeOperationKind,
    access: &MountedVolumeAccess<'_>,
) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
    RawVolumeOperation::try_new(owned, kind, access)
}
