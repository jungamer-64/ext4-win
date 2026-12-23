//! Cache writeback and physical durability barriers for filesystem flush requests.

use super::*;

/// A file-specific oplock check can temporarily take the IRP. Cache writeback and lower
/// flushes keep it here, alongside the scope needed to interpret completion.
#[derive(Debug)]
enum FlushOperationState {
    /// IRP target has not yet been validated on the reactor thread.
    Ready(OwnedIrp),
    /// FsRtl owns the file-specific flush IRP during an oplock break wait.
    OplockDelegated {
        /// Validated durability scope retained without IRP completion authority.
        scope: crate::state::VolumeFlushScope,
    },
    /// The reactor restored the file-specific flush IRP after FsRtl completion.
    OplockReady {
        owned: OwnedIrp,
        /// Exact immediate or callback-published oplock status.
        status: wdk_sys::NTSTATUS,
        /// Validated durability scope retained across the oplock wait.
        scope: crate::state::VolumeFlushScope,
    },
    /// One file stream is flushing dirty Cache Manager pages outside the actor.
    CacheFlushing {
        owned: OwnedIrp,
        /// Validated durability scope resumed after successful cache writeback.
        scope: crate::state::VolumeFlushScope,
    },
    /// Filesystem scope waits for volume durability. Raw-device flushes bypass this wait.
    Waiting { owned: OwnedIrp },
    /// A lower flush is outstanding; the operation retains the original upper IRP.
    InFlight {
        owned: OwnedIrp,
        /// Identity of the exact lower flush.
        expected: StorageRequestIdentity,
        /// Distinguishes filesystem errors from failures attributed to a raw-volume target.
        scope: crate::state::VolumeFlushScope,
    },
    /// Terminal completion consumed the IRP.
    Terminal,
}

/// Validated flush target plus the stream check required before file-specific cache writeback.
struct PreparedFlushTarget {
    /// Journal or raw-device durability scope selected by the opened target.
    scope: crate::state::VolumeFlushScope,
    /// Node-stream oplock check; absent for shutdown, raw-volume, and device-level flushes.
    oplock: Option<OplockCheck>,
}

/// One non-retrying-at-the-domain-level device flush operation.
#[derive(Debug)]
struct FlushRequestOperation {
    /// Mounted lower devices.
    devices: MountedStorageRoute,
    /// Current consuming state.
    state: FlushOperationState,
}

impl FlushRequestOperation {
    /// Allocates one flush operation while preserving the top-level IRP on OOM.
    /// # Errors
    ///
    /// Returns the still-owned IRP when mounted-state lookup or operation allocation fails.
    fn try_new(
        owned: OwnedIrp,
        access: &MountedVolumeAccess<'_>,
    ) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
        let devices = access.storage_route();
        match memory::boxed_try_map(owned, |owned| Self {
            devices,
            state: FlushOperationState::Ready(owned),
        }) {
            Ok(operation) => Ok(operation),
            Err(error) => {
                let (error, owned) = error.into_parts();
                Err(AdmitOperationError::new(error, owned))
            }
        }
    }

    /// Validates the FILE_OBJECT or device-level flush target and captures any stream oplock.
    /// # Errors
    ///
    /// Returns an error when identity, lifecycle, raw access, or volume health rejects the flush.
    fn prepare_target(
        &self,
        owned: &mut OwnedIrp,
        access: &MountedVolumeAccess<'_>,
    ) -> DriverResult<PreparedFlushTarget> {
        owned.request().with_active(|active| {
            let stack = active.current_stack()?;
            match stack.file_object() {
                Ok(file_object) => match crate::state::OpenedFileObject::decode(file_object)? {
                    crate::state::OpenedFileObject::Node(opened) => {
                        if !access.owns_volume(opened.volume()) {
                            return Err(DriverError::InvalidDeviceRequest);
                        }
                        access.authorize_handle(opened.file_object())?;
                        access.authorize_durability()?;
                        let oplock = access
                            .acquire_oplock_stream_lease(file_object)
                            .map(OplockCheck::ordinary)?;
                        Ok(PreparedFlushTarget {
                            scope: crate::state::VolumeFlushScope::Filesystem,
                            oplock: Some(oplock),
                        })
                    }
                    crate::state::OpenedFileObject::Volume(opened) => access
                        .volume_flush_scope(opened.raw_target())
                        .map(|scope| PreparedFlushTarget {
                            scope,
                            oplock: None,
                        }),
                },
                Err(DriverError::InvalidParameter) => {
                    access.authorize_durability()?;
                    Ok(PreparedFlushTarget {
                        scope: crate::state::VolumeFlushScope::Filesystem,
                        oplock: None,
                    })
                }
                Err(error) => Err(error),
            }
        })
    }

    /// Captures a node stream lease for file-specific `FlushBuffers` requests.
    /// # Errors
    ///
    /// Returns a FILE_OBJECT, stream-identity, or lease failure before worker submission.
    fn prepare_cache_flush(
        &self,
        owned: &mut OwnedIrp,
        access: &MountedVolumeAccess<'_>,
    ) -> DriverResult<Option<crate::irp::PassiveWork>> {
        owned.request().with_active(|active| {
            let file_object = match active.current_stack()?.file_object() {
                Ok(file_object) => file_object,
                Err(DriverError::InvalidParameter) => return Ok(None),
                Err(error) => return Err(error),
            };
            match crate::state::OpenedFileObject::decode(file_object)? {
                crate::state::OpenedFileObject::Node(_) => access
                    .acquire_file_object_cache_lease(file_object)
                    .map(crate::state::FileObjectCacheLease::into_stream)
                    .map(crate::irp::PassiveWork::flush)
                    .map(Some),
                crate::state::OpenedFileObject::Volume(_) => Ok(None),
            }
        })
    }

    /// Completes and consumes the top-level flush IRP.
    fn complete(owned: OwnedIrp, result: DriverResult<IrpCompletion>) -> OperationTransition {
        OperationTransition::Complete(owned.prepare_result(result))
    }

    /// Starts file-cache writeback after the file-specific oplock check has completed.
    fn begin_cache_flush(
        mut self: Box<Self>,
        mut owned: OwnedIrp,
        scope: crate::state::VolumeFlushScope,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        if access.mounted_profile().access() == ext4_core::MediaAccess::ReadOnly {
            return Self::complete(owned, Ok(IrpCompletion::EMPTY));
        }
        let work = match self.prepare_cache_flush(&mut owned, access) {
            Ok(work) => work,
            Err(error) => return Self::complete(owned, Err(error)),
        };
        if let Some(work) = work {
            self.state = FlushOperationState::CacheFlushing { owned, scope };
            OperationTransition::SubmitPassiveWork {
                work,
                suspended: self,
            }
        } else {
            self.continue_after_cache_flush(owned, scope, access)
        }
    }

    /// Continues the journal and lower-device durability sequence after cache writeback.
    fn continue_after_cache_flush(
        mut self: Box<Self>,
        owned: OwnedIrp,
        scope: crate::state::VolumeFlushScope,
        _access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        if let crate::state::VolumeFlushScope::RawDevice(_) = scope {
            let request = StorageRequest::Flush {
                target: ext4_core::StorageTarget::Filesystem,
            };
            let expected = StorageRequestIdentity::from_request(&request);
            self.state = FlushOperationState::InFlight {
                owned,
                expected,
                scope,
            };
            return OperationTransition::SubmitLower {
                devices: self.devices,
                request,
                suspended: self,
            };
        }
        self.state = FlushOperationState::Waiting { owned };
        OperationTransition::Wait {
            condition: WaitCondition::Barrier(Barrier::VolumeDurability),
            suspended: self,
        }
    }
}

impl OplockContinuation for FlushRequestOperation {
    fn resume_after_oplock(
        mut self: Box<Self>,
        owned: OwnedIrp,
        status: wdk_sys::NTSTATUS,
    ) -> Box<dyn CompletionOperation> {
        let state = core::mem::replace(&mut self.state, FlushOperationState::Terminal);
        let FlushOperationState::OplockDelegated { scope } = state else {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        };
        self.state = FlushOperationState::OplockReady {
            owned,
            status,
            scope,
        };
        self
    }
}

impl MountedVolumeOperation for FlushRequestOperation {
    #[cfg(not(test))]
    fn storage_submission_source(&self) -> crate::state::StorageSubmissionSource {
        match self.state {
            FlushOperationState::InFlight {
                scope: crate::state::VolumeFlushScope::RawDevice(target),
                ..
            } => crate::state::StorageSubmissionSource::RawVolume {
                target,
                kind: RawVolumeOperationKind::Write,
            },
            FlushOperationState::InFlight {
                scope: crate::state::VolumeFlushScope::Filesystem,
                ..
            } => crate::state::StorageSubmissionSource::Filesystem,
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
        let event = match event {
            CompletionEvent::Dispatch(event) => event,
            CompletionEvent::BarrierReleased(permit) => {
                let state = core::mem::replace(&mut self.state, FlushOperationState::Terminal);
                let FlushOperationState::Waiting { owned } = state else {
                    crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                };

                if permit.into_barrier() != Barrier::VolumeDurability {
                    return Self::complete(owned, Err(DriverError::InternalInvariantViolation));
                }
                let request = StorageRequest::Flush {
                    target: ext4_core::StorageTarget::Filesystem,
                };
                let expected = StorageRequestIdentity::from_request(&request);
                self.state = FlushOperationState::InFlight {
                    owned,
                    expected,
                    scope: crate::state::VolumeFlushScope::Filesystem,
                };
                return OperationTransition::SubmitLower {
                    devices: self.devices,
                    request,
                    suspended: self,
                };
            }
            CompletionEvent::PassiveCompleted(completion) => {
                let state = core::mem::replace(&mut self.state, FlushOperationState::Terminal);
                let (
                    FlushOperationState::CacheFlushing { owned, scope },
                    crate::irp::PassiveWorkCompletion::Flush(result),
                ) = (state, completion)
                else {
                    crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                        .bugcheck()
                };
                return match result {
                    Ok(()) => self.continue_after_cache_flush(owned, scope, access),
                    Err(error) => {
                        record_cache_coherency_failure(error, access);
                        Self::complete(owned, Err(error))
                    }
                };
            }
            CompletionEvent::HandleDrained(_)
            | CompletionEvent::SnapshotCompleted(_)
            | CompletionEvent::TrimCompleted { .. } => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption(
                )
                .bugcheck();
            }
            CompletionEvent::VolumeFailed(error) => {
                let state = core::mem::replace(&mut self.state, FlushOperationState::Terminal);
                let FlushOperationState::Waiting { owned } = state else {
                    crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                };
                return Self::complete(owned, Err(error));
            }
        };
        let state = core::mem::replace(&mut self.state, FlushOperationState::Terminal);
        match state {
            FlushOperationState::Ready(mut owned) => match event {
                DispatchEvent::Admitted => {
                    let target = match self.prepare_target(&mut owned, access) {
                        Ok(target) => target,
                        Err(error) => return Self::complete(owned, Err(error)),
                    };
                    if let Some(check) = target.oplock {
                        self.state = FlushOperationState::OplockDelegated {
                            scope: target.scope,
                        };
                        OperationTransition::CheckOplock {
                            check,
                            owned,
                            suspended: self,
                        }
                    } else {
                        self.begin_cache_flush(owned, target.scope, access)
                    }
                }
                DispatchEvent::CancelRequested => {
                    Self::complete(owned, Err(DriverError::from(Error::OperationCancelled)))
                }
                DispatchEvent::TimerElapsed
                | DispatchEvent::StorageCompleted(_)
                | DispatchEvent::DeviceWriteAccessCompleted(_)
                | DispatchEvent::DeviceLengthCompleted(_)
                | DispatchEvent::IntentGranted(_)
                | DispatchEvent::CommitGranted(_)
                | DispatchEvent::VisibilityGranted(_)
                | DispatchEvent::CheckpointGranted(_) => {
                    Self::complete(owned, Err(DriverError::InternalInvariantViolation))
                }
            },
            FlushOperationState::OplockReady {
                owned,
                status,
                scope,
            } => match event {
                DispatchEvent::Admitted if status >= STATUS_SUCCESS => {
                    self.begin_cache_flush(owned, scope, access)
                }
                DispatchEvent::Admitted => {
                    Self::complete(owned, Err(DriverError::OplockFailure(status)))
                }
                DispatchEvent::CancelRequested => {
                    Self::complete(owned, Err(DriverError::from(Error::OperationCancelled)))
                }
                DispatchEvent::TimerElapsed
                | DispatchEvent::StorageCompleted(_)
                | DispatchEvent::DeviceWriteAccessCompleted(_)
                | DispatchEvent::DeviceLengthCompleted(_)
                | DispatchEvent::IntentGranted(_)
                | DispatchEvent::CommitGranted(_)
                | DispatchEvent::VisibilityGranted(_)
                | DispatchEvent::CheckpointGranted(_) => {
                    Self::complete(owned, Err(DriverError::InternalInvariantViolation))
                }
            },
            FlushOperationState::OplockDelegated { .. } => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
            FlushOperationState::CacheFlushing { owned, .. }
            | FlushOperationState::Waiting { owned } => match event {
                DispatchEvent::CancelRequested => {
                    Self::complete(owned, Err(DriverError::from(Error::OperationCancelled)))
                }
                DispatchEvent::Admitted
                | DispatchEvent::TimerElapsed
                | DispatchEvent::StorageCompleted(_)
                | DispatchEvent::DeviceWriteAccessCompleted(_)
                | DispatchEvent::DeviceLengthCompleted(_)
                | DispatchEvent::IntentGranted(_)
                | DispatchEvent::CommitGranted(_)
                | DispatchEvent::VisibilityGranted(_)
                | DispatchEvent::CheckpointGranted(_) => {
                    Self::complete(owned, Err(DriverError::InternalInvariantViolation))
                }
            },
            FlushOperationState::InFlight {
                owned,
                expected,
                scope,
            } => {
                if matches!(event, DispatchEvent::CancelRequested) {
                    return Self::complete(
                        owned,
                        Err(DriverError::from(Error::OperationCancelled)),
                    );
                }
                let DispatchEvent::StorageCompleted(completion) = event else {
                    return Self::complete(owned, Err(DriverError::InternalInvariantViolation));
                };
                match expected.complete(completion) {
                    Ok(()) => Self::complete(owned, Ok(IrpCompletion::EMPTY)),
                    Err(error) => {
                        let error = match scope {
                            crate::state::VolumeFlushScope::Filesystem => DriverError::from(error),
                            crate::state::VolumeFlushScope::RawDevice(target) => {
                                target.mark_write_uncertain(0);
                                DriverError::RawOutcomeUncertain
                            }
                        };
                        Self::complete(owned, Err(error))
                    }
                }
            }
            FlushOperationState::Terminal => OperationTransition::Retired,
        }
    }

    fn record_mounted_storage_failure(
        &mut self,
        failure: StorageFailureClass,
        access: &mut MountedVolumeAccess<'_>,
    ) {
        if !failure.is_durability_unknown() {
            return;
        }
        access.record_durability_unknown();
    }
}

#[expect(
    unsafe_code,
    reason = "the flush operation moves through the reactor while its VCB and top-level IRP remain live"
)]
// SAFETY: The mounted VCB and top-level IRP remain live through reactor drain; the operation moves
// only by value between the reactor and stable completion envelopes.
unsafe impl Send for FlushRequestOperation {}

/// Allocates one concrete durability-barrier and lower-flush operation.
/// # Errors
///
/// Returns the still-owned IRP when flush admission or operation allocation fails.
pub(crate) fn flush(
    owned: OwnedIrp,
    access: &MountedVolumeAccess<'_>,
) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
    FlushRequestOperation::try_new(owned, access)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Errors
    /// Propagates mounted fixture and operation allocation failures.
    /// # Panics
    /// Fails if a flush cancelled before its cache writeback was queued reports another status.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the completed IRP status is the property under test; setup errors propagate separately"
    )]
    fn cancelled_cache_flush_completes_its_retained_irp() -> DriverResult<()> {
        let status = crate::irp::reactor::cancel_before_native_work(|owned, access| {
            let devices = access.storage_route();
            memory::boxed_try_map(owned, |owned| FlushRequestOperation {
                devices,
                state: FlushOperationState::CacheFlushing {
                    owned,
                    scope: crate::state::VolumeFlushScope::Filesystem,
                },
            })
            .map(|operation| -> Box<dyn CompletionOperation> { operation })
            .map_err(|failure| {
                let (error, owned) = failure.into_parts();
                AdmitOperationError::new(error, owned)
            })
        })?;
        assert_eq!(status, wdk_sys::STATUS_CANCELLED);
        Ok(())
    }
}
