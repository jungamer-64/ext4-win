//! Volume lock and dismount transitions gated by cache and request drainage.

use super::*;

/// Volume lifecycle semantics selected from one payload-free standard FSCTL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VolumeControlRequestKind {
    /// Flushes a clean journal before publishing an exclusive volume lock.
    Lock,
    /// Releases a lock already owned by this direct-volume handle.
    Unlock,
    /// Observes whether the volume remains logically mounted.
    IsMounted,
    /// Expands only this handle's raw extent bound to the complete lower partition.
    AllowExtendedDasdIo,
}

/// A volume lock first hands the IRP to the announcement worker. After the worker returns
/// it, the operation retains the IRP while draining caches and waiting for durability.
#[derive(Debug)]
enum VolumeControlOperationState {
    /// IRP target and lifecycle transition have not yet been decoded.
    Ready(OwnedIrp),
    /// The native worker owns the IRP while announcing exclusive-lock intent.
    Announcing(crate::request::file_system_control::DirectVolumeTarget),
    /// The lock operation retains the remaining leases while a worker drains one stream.
    CacheDraining {
        /// Unique top-level completion authority.
        owned: OwnedIrp,
        /// Stable direct-volume identities.
        target: crate::request::file_system_control::DirectVolumeTarget,
        /// Reversible lock publication retained through the full durability sequence.
        transition: VolumeLockTransition,
        /// Concrete lower devices already selected from the mounted runtime.
        devices: MountedStorageRoute,
        /// Remaining preallocated shared-stream cache leases.
        drain: crate::state::PreparedStreamCacheDrain,
    },
    /// A prevalidated state transition waits until checkpointing leaves a clean journal.
    Waiting {
        /// Unique top-level completion authority.
        owned: OwnedIrp,
        /// Stable direct-volume identities.
        target: crate::request::file_system_control::DirectVolumeTarget,
        /// State publication prepared before suspension.
        transition: VolumeLockTransition,
        /// Concrete lower devices already selected from the mounted runtime.
        devices: MountedStorageRoute,
    },
    /// The clean-journal barrier released and one lower device flush is in flight.
    Flushing {
        /// Unique top-level completion authority.
        owned: OwnedIrp,
        /// Stable direct-volume identities.
        target: crate::request::file_system_control::DirectVolumeTarget,
        /// State publication prepared before suspension.
        transition: VolumeLockTransition,
        /// Exact lower completion identity.
        expected: StorageRequestIdentity,
    },
    /// Terminal completion consumed the IRP.
    Terminal,
}

/// Barrier-driven direct-volume lifecycle operation.
#[derive(Debug)]
struct VolumeControlOperation {
    /// Requested lifecycle semantics.
    kind: VolumeControlRequestKind,
    /// The announcement holds only the target here; the lock transition is prepared afterward.
    state: VolumeControlOperationState,
}

impl VolumeControlOperation {
    /// Allocates one lifecycle operation while preserving IRP completion ownership on OOM.
    /// # Errors
    ///
    /// Returns the still-owned IRP when operation storage cannot be allocated.
    fn try_new(
        owned: OwnedIrp,
        kind: VolumeControlRequestKind,
    ) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
        match memory::boxed_try_map((owned, kind), |(owned, kind)| Self {
            kind,
            state: VolumeControlOperationState::Ready(owned),
        }) {
            Ok(operation) => Ok(operation),
            Err(error) => {
                let (error, (owned, _kind)) = error.into_parts();
                Err(AdmitOperationError::new(error, owned))
            }
        }
    }

    /// Completes and consumes the lifecycle IRP.
    fn complete(mut owned: OwnedIrp, result: DriverResult<IrpCompletion>) -> OperationTransition {
        let failed_lock = if result.is_err() {
            // A malformed rejected request has no event target; its original failure remains
            // authoritative and advisory observation has no independent recovery owner.
            owned
                .request()
                .with_active(|active| -> DriverResult<_> {
                    let stack = active.current_stack()?;
                    if stack.file_system_control()?.fs_control_code()
                        == crate::irp::FsControlCode::LockVolume
                    {
                        Ok(Some(stack.file_object()?.address()))
                    } else {
                        Ok(None)
                    }
                })
                .unwrap_or_default()
        } else {
            None
        };
        let mut completion = owned.prepare_result(result);
        if let Some(file) = failed_lock {
            completion = completion
                .with_volume_event(file, crate::kernel::volume_event::VolumeEvent::LockFailed);
        }
        OperationTransition::Complete(completion)
    }

    /// Publishes the volume lock after successful lower flush.
    fn publish_lock(
        owned: OwnedIrp,
        target: crate::request::file_system_control::DirectVolumeTarget,
        transition: VolumeLockTransition,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        if let Err(error) = access.finish_volume_lock(transition) {
            return Self::complete(owned, Err(error));
        }
        MountedVolumeDevice::publish_volume_lock(target.device(), true);
        Self::complete(owned, Ok(IrpCompletion::EMPTY))
    }

    /// Ends a failed attempt, reopening admission only for a reversible volume lock.
    fn fail_transition(
        owned: OwnedIrp,
        transition: VolumeLockTransition,
        error: DriverError,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        access.abort_volume_lock(transition);
        Self::complete(owned, Err(error))
    }

    /// Submits the next shared-stream drain or advances a completed plan to journal durability.
    fn continue_lock_cache_drain(
        mut self: Box<Self>,
        owned: OwnedIrp,
        target: crate::request::file_system_control::DirectVolumeTarget,
        transition: VolumeLockTransition,
        devices: MountedStorageRoute,
        mut drain: crate::state::PreparedStreamCacheDrain,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        if let Some(stream) = drain.next() {
            self.state = VolumeControlOperationState::CacheDraining {
                owned,
                target,
                transition,
                devices,
                drain,
            };
            return OperationTransition::SubmitPassiveWork {
                work: crate::irp::PassiveWork::drain_for_volume_lock(stream),
                suspended: self,
            };
        }
        let completed = match drain.into_completed() {
            Ok(completed) => completed,
            Err(error) => return Self::fail_lock_cache_drain(owned, transition, error, access),
        };
        if let Err(error) = access.finish_volume_lock_cache_drain(completed) {
            return Self::fail_lock_cache_drain(owned, transition, error, access);
        }
        self.state = VolumeControlOperationState::Waiting {
            owned,
            target,
            transition,
            devices,
        };
        OperationTransition::Wait {
            condition: WaitCondition::JournalClean,
            suspended: self,
        }
    }

    /// Distinguishes an ordinary mapped-section lock conflict from terminal cache writeback
    /// failure before aborting the reversible volume-lock attempt.
    fn fail_lock_cache_drain(
        owned: OwnedIrp,
        transition: VolumeLockTransition,
        error: DriverError,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        record_cache_coherency_failure(error, access);
        Self::fail_transition(owned, transition, error, access)
    }
}

impl MountedVolumeOperation for VolumeControlOperation {
    fn advance_mounted(
        mut self: Box<Self>,
        event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        if let CompletionEvent::PassiveCompleted(
            crate::irp::PassiveWorkCompletion::NotifyVolume { owned, result },
        ) = event
        {
            let VolumeControlOperationState::Announcing(target) =
                core::mem::replace(&mut self.state, VolumeControlOperationState::Terminal)
            else {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption(
                )
                .bugcheck();
            };
            if let Err(error) = result {
                return Self::complete(owned, Err(error));
            }
            let prepared = match access.prepare_lock_volume(target.owner()) {
                Ok(prepared) => prepared,
                Err(error) => return Self::complete(owned, Err(error)),
            };
            let (transition, drain) = prepared.into_parts();
            let devices = access.storage_route();
            return self
                .continue_lock_cache_drain(owned, target, transition, devices, drain, access);
        }
        let event = match event {
            CompletionEvent::Core(event) => event,
            CompletionEvent::BarrierReleased(permit) => {
                let state =
                    core::mem::replace(&mut self.state, VolumeControlOperationState::Terminal);
                let VolumeControlOperationState::Waiting {
                    owned,
                    target,
                    transition,
                    devices,
                } = state
                else {
                    crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                };

                if permit.into_identity() != 1 {
                    return Self::fail_transition(
                        owned,
                        transition,
                        DriverError::InternalInvariantViolation,
                        access,
                    );
                }
                if access.mounted_profile().access() == ext4_core::MediaAccess::ReadOnly {
                    return Self::publish_lock(owned, target, transition, access);
                }
                let request = StorageRequest::Flush {
                    target: ext4_core::StorageTarget::Filesystem,
                };
                let expected = StorageRequestIdentity::from_request(&request);
                self.state = VolumeControlOperationState::Flushing {
                    owned,
                    target,
                    transition,
                    expected,
                };
                return OperationTransition::SubmitLower {
                    devices,
                    request,
                    suspended: self,
                };
            }
            CompletionEvent::PassiveCompleted(completion) => {
                let state =
                    core::mem::replace(&mut self.state, VolumeControlOperationState::Terminal);
                let (
                    VolumeControlOperationState::CacheDraining {
                        owned,
                        target,
                        transition,
                        devices,
                        drain,
                    },
                    crate::irp::PassiveWorkCompletion::DrainForVolumeLock(result),
                ) = (state, completion)
                else {
                    crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                        .bugcheck()
                };
                return match result {
                    Ok(completed) => {
                        let mut drain = drain;
                        if let Err(error) = drain.record_completion(completed) {
                            return Self::fail_lock_cache_drain(owned, transition, error, access);
                        }
                        self.continue_lock_cache_drain(
                            owned, target, transition, devices, drain, access,
                        )
                    }
                    Err(error) => Self::fail_lock_cache_drain(owned, transition, error, access),
                };
            }
            CompletionEvent::SnapshotCompleted(_) | CompletionEvent::TrimCompleted { .. } => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption(
                )
                .bugcheck();
            }
            CompletionEvent::VolumeFailed(error) => {
                let state =
                    core::mem::replace(&mut self.state, VolumeControlOperationState::Terminal);
                let VolumeControlOperationState::Waiting {
                    owned, transition, ..
                } = state
                else {
                    crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                };
                return Self::fail_transition(owned, transition, error, access);
            }
        };
        let state = core::mem::replace(&mut self.state, VolumeControlOperationState::Terminal);
        match state {
            VolumeControlOperationState::Ready(mut owned) => match event {
                OperationEvent::Admitted => {
                    let target = match crate::request::file_system_control::direct_volume_target(
                        &mut owned.request(),
                    ) {
                        Ok(target) => target,
                        Err(error) => return Self::complete(owned, Err(error)),
                    };
                    if !access.owns_volume(target.volume()) {
                        return Self::complete(owned, Err(DriverError::InvalidDeviceRequest));
                    }
                    match self.kind {
                        VolumeControlRequestKind::Unlock => {
                            let result = access.unlock_volume(target.owner());
                            if result.is_ok() {
                                MountedVolumeDevice::publish_volume_lock(target.device(), false);
                            }
                            if result.is_ok() {
                                OperationTransition::Complete(
                                    owned
                                        .prepare_completion(IrpCompletion::EMPTY)
                                        .with_volume_event(
                                            target.owner(),
                                            crate::kernel::volume_event::VolumeEvent::Unlock,
                                        ),
                                )
                            } else {
                                Self::complete(owned, result.map(|()| IrpCompletion::EMPTY))
                            }
                        }
                        VolumeControlRequestKind::IsMounted => {
                            let result = access.ensure_mounted();
                            Self::complete(owned, result.map(|()| IrpCompletion::EMPTY))
                        }
                        VolumeControlRequestKind::AllowExtendedDasdIo => {
                            let result =
                                crate::request::file_system_control::allow_extended_dasd_io(
                                    &mut owned.request(),
                                    access,
                                );
                            Self::complete(owned, result.map(|()| IrpCompletion::EMPTY))
                        }
                        VolumeControlRequestKind::Lock => {
                            self.state = VolumeControlOperationState::Announcing(target);
                            OperationTransition::SubmitPassiveWork {
                                work: crate::irp::PassiveWork::NotifyVolume {
                                    owned,
                                    file: target.owner(),
                                    event: crate::kernel::volume_event::VolumeEvent::Lock,
                                },
                                suspended: self,
                            }
                        }
                    }
                }
                OperationEvent::CancelRequested => {
                    Self::complete(owned, Err(DriverError::from(Error::OperationCancelled)))
                }
                OperationEvent::TimerElapsed
                | OperationEvent::StorageCompleted(_)
                | OperationEvent::DeviceWriteAccessCompleted(_)
                | OperationEvent::DeviceLengthCompleted(_)
                | OperationEvent::IntentGranted(_)
                | OperationEvent::CommitGranted(_)
                | OperationEvent::VisibilityGranted(_)
                | OperationEvent::CheckpointGranted(_) => {
                    Self::complete(owned, Err(DriverError::InternalInvariantViolation))
                }
            },
            VolumeControlOperationState::Waiting {
                owned, transition, ..
            } => match event {
                OperationEvent::CancelRequested => Self::fail_transition(
                    owned,
                    transition,
                    DriverError::from(Error::OperationCancelled),
                    access,
                ),
                OperationEvent::Admitted
                | OperationEvent::TimerElapsed
                | OperationEvent::StorageCompleted(_)
                | OperationEvent::DeviceWriteAccessCompleted(_)
                | OperationEvent::DeviceLengthCompleted(_)
                | OperationEvent::IntentGranted(_)
                | OperationEvent::CommitGranted(_)
                | OperationEvent::VisibilityGranted(_)
                | OperationEvent::CheckpointGranted(_) => Self::fail_transition(
                    owned,
                    transition,
                    DriverError::InternalInvariantViolation,
                    access,
                ),
            },
            VolumeControlOperationState::Flushing {
                owned,
                target,
                transition,
                expected,
            } => {
                if matches!(event, OperationEvent::CancelRequested) {
                    return Self::fail_transition(
                        owned,
                        transition,
                        DriverError::from(Error::OperationCancelled),
                        access,
                    );
                }
                let OperationEvent::StorageCompleted(completion) = event else {
                    return Self::fail_transition(
                        owned,
                        transition,
                        DriverError::InternalInvariantViolation,
                        access,
                    );
                };
                match expected.complete(completion) {
                    Ok(()) => Self::publish_lock(owned, target, transition, access),
                    Err(error) => {
                        Self::fail_transition(owned, transition, DriverError::from(error), access)
                    }
                }
            }
            VolumeControlOperationState::CacheDraining {
                owned, transition, ..
            } => match event {
                OperationEvent::CancelRequested => Self::fail_transition(
                    owned,
                    transition,
                    DriverError::from(Error::OperationCancelled),
                    access,
                ),
                OperationEvent::Admitted
                | OperationEvent::TimerElapsed
                | OperationEvent::StorageCompleted(_)
                | OperationEvent::DeviceWriteAccessCompleted(_)
                | OperationEvent::DeviceLengthCompleted(_)
                | OperationEvent::IntentGranted(_)
                | OperationEvent::CommitGranted(_)
                | OperationEvent::VisibilityGranted(_)
                | OperationEvent::CheckpointGranted(_) => Self::fail_transition(
                    owned,
                    transition,
                    DriverError::InternalInvariantViolation,
                    access,
                ),
            },
            VolumeControlOperationState::Announcing(_) => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
            VolumeControlOperationState::Terminal => OperationTransition::Retired,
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
        let _target = match &self.state {
            VolumeControlOperationState::Flushing { target, .. } => *target,
            VolumeControlOperationState::Ready(_)
            | VolumeControlOperationState::Announcing(_)
            | VolumeControlOperationState::CacheDraining { .. }
            | VolumeControlOperationState::Waiting { .. }
            | VolumeControlOperationState::Terminal => return,
        };
        access.record_durability_unknown();
    }
}

#[expect(
    unsafe_code,
    reason = "the volume-control operation moves through the reactor while mounted identities stay pinned"
)]
// SAFETY: Stable VCB/FILE_OBJECT identities remain pinned by the IRP and mounted device; state
// moves only by value between the sole reactor thread and stable lower envelopes.
unsafe impl Send for VolumeControlOperation {}

impl_mounted_operation_adapter!(VolumeControlOperation);

/// Allocates one barrier-driven direct-volume lifecycle operation.
/// # Errors
///
/// Returns the still-owned IRP when lifecycle operation allocation fails.
pub(crate) fn volume_control(
    owned: OwnedIrp,
    kind: VolumeControlRequestKind,
) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
    VolumeControlOperation::try_new(owned, kind)
}
