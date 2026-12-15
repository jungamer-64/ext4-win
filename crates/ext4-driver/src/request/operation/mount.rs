//! Mount admission, internal or external journal discovery and device publication.

use super::*;

/// Retains the mount IRP across the primary probe and any external-journal discovery.
/// Shared candidate probes and exclusive revalidation use separate device contexts.
#[derive(Debug)]
enum MountRequestState {
    /// Independent physical write observation after primary geometry, before UUID policy selection.
    QueryPrimaryWriteAccess {
        /// Top-level completion authority.
        owned: OwnedIrp,
        /// Stable native identities.
        admission: MountAdmission,
        /// Primary storage retained through the query.
        devices: MountedStorage,
    },
    /// Exclusive journal access is observed before its bytes can authorize recovery.
    QueryExternalWriteAccess {
        /// Geometry already observed from this exclusively opened device.
        length: ext4_core::DeviceLength,
        /// Unique mount/discovery ownership.
        context: ExclusiveExternalProbeContext,
        /// Exact journal identity being revalidated.
        requirement: ExternalJournalRequirement,
    },
    /// The mount IRP retains its VPB while a private length query is constructed.
    QueryLength {
        /// Unique top-level completion authority.
        owned: OwnedIrp,
        /// Stable kernel identities captured from the mount stack.
        admission: MountAdmission,
    },
    /// Primary reads precede UUID-scoped policy selection and any recovery effect.
    Probing {
        /// Physical primary availability, independent of the selected mount policy.
        device_access: ext4_core::DeviceWriteAccess,
        /// Unique mount completion owner.
        owned: OwnedIrp,
        /// Stable kernel identities.
        admission: MountAdmission,
        /// Lower primary geometry.
        devices: MountedStorage,
        /// Read-only admission continuation.
        probe: Box<MountProbeOperation>,
    },
    /// Core mount resolution or recovery I/O owns the next concrete event.
    Mounting {
        /// Unique top-level completion authority.
        owned: OwnedIrp,
        /// Stable kernel identities captured from the mount stack.
        admission: MountAdmission,
        /// Concrete lower storage geometry used by core requests.
        devices: MountedStorage,
        /// Suspended consuming core mount operation.
        mount: Box<MountOperation>,
    },
    /// One shared candidate awaits its device-length completion.
    DiscoveringCandidateLength {
        /// Discovery ownership shared by every candidate phase.
        context: ExternalMountContext,
    },
    /// Core validation of one shared candidate owns the next lower completion.
    DiscoveringCandidateProbe {
        /// Discovery ownership shared by every candidate phase.
        context: ExternalMountContext,
        /// Candidate geometry used only for this shared probe.
        candidate: LowerStorageDevice,
        /// Suspended core candidate validator.
        probe: Box<ExternalJournalProbeOperation>,
    },
    /// Mount authority retained while a native worker opens the unique journal.
    OpeningExternalJournal {
        /// Unique mount completion owner.
        owned: OwnedIrp,
        /// Stable mount admission identities.
        admission: MountAdmission,
        /// Primary storage owner.
        devices: MountedStorage,
        /// Core operation awaiting the external journal.
        mount: Box<MountOperation>,
        /// Required journal identity and format.
        requirement: ExternalJournalRequirement,
    },
    /// The unique matching interface has been reopened exclusively and awaits its length.
    QueryExclusiveJournalLength {
        /// Top-level mount IRP.
        owned: OwnedIrp,
        /// Stable mount admission identities.
        admission: MountAdmission,
        /// Primary storage owner, not yet carrying the external lease.
        devices: MountedStorage,
        /// Core mount suspended in `AwaitingExternal`.
        mount: Box<MountOperation>,
        /// Exact filesystem-derived validation requirement.
        requirement: ExternalJournalRequirement,
        /// Exclusive handle and referenced file object.
        external: ExclusiveExternalJournal,
    },
    /// The exclusive device is being revalidated before its token may enter the mount.
    ProbingExclusiveJournal {
        /// Complete ownership suspended across exclusive core validation.
        context: ExclusiveExternalProbeContext,
        /// Suspended core validator over the exclusive device.
        probe: Box<ExternalJournalProbeOperation>,
    },
    /// Terminal completion consumed the mount IRP.
    Terminal,
}

/// Shared ownership carried while all distinct volume candidates are probed.
#[derive(Debug)]
struct ExternalMountContext {
    /// Unique top-level mount completion authority.
    owned: OwnedIrp,
    /// Stable filesystem device and VPB identities.
    admission: MountAdmission,
    /// Primary storage lifetime owner.
    devices: MountedStorage,
    /// Core mount suspended at external-journal discovery.
    mount: Box<MountOperation>,
    /// Exact filesystem-derived UUID/profile/user requirement.
    requirement: ExternalJournalRequirement,
    /// Deduplicated shared-open candidate set.
    candidates: ExternalJournalCandidates,
    /// Candidate whose length or core probe is currently active.
    candidate_index: usize,
}

/// Ownership retained while the unique share-zero journal is revalidated by core.
#[derive(Debug)]
struct ExclusiveExternalProbeContext {
    /// Actual write availability of the exclusively opened journal.
    device_access: ext4_core::DeviceWriteAccess,
    /// Unique top-level mount completion authority.
    owned: OwnedIrp,
    /// Stable filesystem device and VPB identities.
    admission: MountAdmission,
    /// Primary storage lifetime owner, not yet carrying the external lease.
    devices: MountedStorage,
    /// Core mount suspended at external-journal discovery.
    mount: Box<MountOperation>,
    /// Lower route with an already validated device length.
    external: LowerStorageDevice,
    /// Unique share-zero handle and referenced FILE_OBJECT.
    lease: ExternalJournalStorage,
}

/// Mount admission resumes on lower completions and, for an external journal, on the
/// worker result from opening the selected candidate.
#[derive(Debug)]
struct MountRequestOperation {
    /// Retains the mount IRP while the open worker handles only the selected journal.
    state: MountRequestState,
    /// Mount admission retained across lower I/O until publication transfers census membership.
    reservation: crate::state::MountReservation<'static>,
    /// Driver-lifetime event capability propagated into the mounted VCB and its streams.
    trace: crate::kernel::operational_trace::MountTrace,
}

impl MountRequestOperation {
    /// Allocates one mount state machine without dropping the IRP on allocation failure.
    /// # Errors
    ///
    /// Returns the still-owned IRP when mount intake is closed or resources are exhausted.
    fn try_new(
        owned: OwnedIrp,
        admission: MountAdmission,
        trace: OperationalTrace,
    ) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
        let reservation = match crate::state::MOUNTED_VOLUMES.reserve_mount() {
            Ok(reservation) => reservation,
            Err(error) => return Err(AdmitOperationError::new(error, owned)),
        };
        match memory::boxed_try_map((owned, reservation), |(owned, reservation)| Self {
            state: MountRequestState::QueryLength { owned, admission },
            reservation,
            trace: crate::kernel::operational_trace::MountTrace::new(trace),
        }) {
            Ok(operation) => {
                operation.trace.record(
                    OperationalPath::MountQueued,
                    STATUS_SUCCESS,
                    OperationalOutcome::Selected,
                );
                Ok(operation)
            }
            Err(error) => {
                let (error, (owned, _reservation)) = error.into_parts();
                Err(AdmitOperationError::new(error, owned))
            }
        }
    }

    /// Completes and consumes the top-level mount IRP.
    fn fail(
        trace: crate::kernel::operational_trace::MountTrace,
        owned: OwnedIrp,
        error: DriverError,
    ) -> OperationTransition {
        trace.record_status(OperationalPath::MountRequest, error.ntstatus());
        OperationTransition::Complete(owned.prepare_result(Err(error)))
    }

    /// Resolves primary identity before selecting immutable mount authority.
    fn drive_probe(
        mut self: Box<Self>,
        owned: OwnedIrp,
        admission: MountAdmission,
        devices: MountedStorage,
        device_access: ext4_core::DeviceWriteAccess,
        transition: MountProbeTransition,
        catalog: &mut crate::administration::MountDirectory<'_>,
    ) -> OperationTransition {
        match transition {
            MountProbeTransition::SubmitLower { request, suspended } => {
                let route = devices.route();
                self.state = MountRequestState::Probing {
                    device_access,
                    owned,
                    admission,
                    devices,
                    probe: suspended,
                };
                OperationTransition::SubmitMountLower {
                    devices: route,
                    request,
                    suspended: self,
                }
            }
            MountProbeTransition::Complete(Err(error)) => {
                Self::fail(self.trace, owned, error.into())
            }
            MountProbeTransition::Complete(Ok(prepared)) => {
                let policy = match catalog.policies.select(prepared.uuid()) {
                    Ok(policy) => policy,
                    Err(error) => return Self::fail(self.trace, owned, error),
                };
                let now = match crate::kernel::time::mmp_time() {
                    Ok(now) => now,
                    Err(error) => return Self::fail(self.trace, owned, error),
                };
                let mount = match memory::boxed_try_with(|| {
                    let mut entropy = [0; 16];
                    crate::kernel::cng::random_bytes(&mut entropy)?;
                    Ok(prepared.start(
                        FscryptKeySet::empty(),
                        policy.policy,
                        device_access,
                        ext4_core::MmpOwner::new(entropy)?,
                        now,
                    )?)
                }) {
                    Ok(mount) => mount,
                    Err(error) => return Self::fail(self.trace, owned, error),
                };
                if let Some(width) = mount.ownership_block_size()
                    && let Err(error) = devices.route().require_ownership_blocks(width)
                {
                    return Self::fail(self.trace, owned, error);
                }
                self.trace
                    .record_status(OperationalPath::MountProbe, STATUS_SUCCESS);
                let transition = mount.advance(OperationEvent::Admitted, now);
                self.drive_mount(owned, admission, devices, transition, catalog)
            }
        }
    }

    /// Converts a core mount transition into its matching reactor action.
    fn drive_mount(
        mut self: Box<Self>,
        owned: OwnedIrp,
        admission: MountAdmission,
        devices: MountedStorage,
        transition: MountTransition,
        catalog: &mut crate::administration::MountDirectory<'_>,
    ) -> OperationTransition {
        match transition {
            MountTransition::WaitForTimer { seconds, suspended } => {
                self.state = MountRequestState::Mounting {
                    owned,
                    admission,
                    devices,
                    mount: suspended,
                };
                OperationTransition::WaitForTimer {
                    seconds,
                    suspended: self,
                }
            }
            MountTransition::SubmitOwnership { request, suspended } => {
                let route = devices.route();
                self.state = MountRequestState::Mounting {
                    owned,
                    admission,
                    devices,
                    mount: suspended,
                };
                OperationTransition::SubmitOwnershipLower {
                    devices: route,
                    request,
                    suspended: self,
                }
            }
            MountTransition::SubmitLower { request, suspended } => {
                let route = devices.route();
                self.state = MountRequestState::Mounting {
                    owned,
                    admission,
                    devices,
                    mount: suspended,
                };
                OperationTransition::SubmitMountLower {
                    devices: route,
                    request,
                    suspended: self,
                }
            }
            MountTransition::DiscoverExternalJournal {
                requirement,
                suspended,
            } => {
                let candidates =
                    match ExternalJournalCandidates::enumerate(admission.target_device()) {
                        Ok(candidates) => candidates,
                        Err(error) => return Self::fail(self.trace, owned, error),
                    };
                let context = ExternalMountContext {
                    owned,
                    admission,
                    devices,
                    mount: suspended,
                    requirement,
                    candidates,
                    candidate_index: 0,
                };
                self.query_next_external_candidate(context)
            }
            MountTransition::Complete(Ok(completed)) => {
                self.trace.record(
                    OperationalPath::MountPublication,
                    STATUS_SUCCESS,
                    OperationalOutcome::Selected,
                );
                let published = Self::publish_mount(
                    admission,
                    self.reservation,
                    devices,
                    completed,
                    self.trace.provider(),
                    catalog,
                );
                let status = published
                    .as_ref()
                    .map_or_else(|error| error.ntstatus(), |_| STATUS_SUCCESS);
                self.trace
                    .record_status(OperationalPath::MountPublication, status);
                match published {
                    Ok(device) => OperationTransition::Complete(
                        owned
                            .prepare_completion(IrpCompletion::EMPTY)
                            .with_mount_event(device, self.trace),
                    ),
                    Err(error) => Self::fail(self.trace, owned, error),
                }
            }
            MountTransition::Complete(Err(ext4_core::MountFailure {
                reason: Error::InvalidMagic | Error::InvalidSuperblock,
                media: ext4_core::MountMediaOutcome::Unchanged,
            })) => Self::fail(self.trace, owned, DriverError::UnrecognizedVolume),
            MountTransition::Complete(Err(error)) => {
                Self::fail(self.trace, owned, DriverError::from(error))
            }
        }
    }

    /// Starts the next shared probe, or converts the unique shared match into an exclusive reopen.
    fn query_next_external_candidate(
        mut self: Box<Self>,
        context: ExternalMountContext,
    ) -> OperationTransition {
        if context.candidate_index < context.candidates.len() {
            let Some(target) = context.candidates.device(context.candidate_index) else {
                return Self::fail(
                    self.trace,
                    context.owned,
                    DriverError::InternalInvariantViolation,
                );
            };
            let completion_owner = context.admission.file_system_device();
            self.state = MountRequestState::DiscoveringCandidateLength { context };
            OperationTransition::SubmitDeviceControl {
                query: crate::kernel::storage::DeviceControlKind::Length,
                completion_owner,
                target,
                suspended: self,
            }
        } else {
            let ExternalMountContext {
                owned,
                admission,
                devices,
                mount,
                requirement,
                candidates,
                candidate_index: _,
            } = context;
            let selected = match candidates.into_selected() {
                Ok(selected) => selected,
                Err(error) => return Self::fail(self.trace, owned, error),
            };
            let access = mount.external_write_access();
            self.state = MountRequestState::OpeningExternalJournal {
                owned,
                admission,
                devices,
                mount,
                requirement,
            };
            OperationTransition::SubmitPassiveWork {
                work: crate::irp::PassiveWork::OpenExternalJournal { selected, access },
                suspended: self,
            }
        }
    }

    /// Converts one shared core-probe transition into a lower request or the next candidate.
    fn drive_shared_external_probe(
        mut self: Box<Self>,
        mut context: ExternalMountContext,
        candidate: LowerStorageDevice,
        transition: ExternalJournalProbeTransition,
    ) -> OperationTransition {
        match transition {
            ExternalJournalProbeTransition::SubmitLower { request, suspended } => {
                let route = context.devices.route().with_external(candidate);
                self.state = MountRequestState::DiscoveringCandidateProbe {
                    context,
                    candidate,
                    probe: suspended,
                };
                OperationTransition::SubmitMountLower {
                    devices: route,
                    request,
                    suspended: self,
                }
            }
            ExternalJournalProbeTransition::Complete(Ok(outcome)) => {
                let record_result = match outcome {
                    ExternalJournalProbeOutcome::Match(_) => {
                        context.candidates.record_match(context.candidate_index)
                    }
                    ExternalJournalProbeOutcome::Mismatch => Ok(()),
                };
                if let Err(error) = record_result {
                    return Self::fail(self.trace, context.owned, error);
                }
                context.candidate_index = match context.candidate_index.checked_add(1) {
                    Some(next) => next,
                    None => {
                        return Self::fail(
                            self.trace,
                            context.owned,
                            DriverError::InternalInvariantViolation,
                        );
                    }
                };
                self.query_next_external_candidate(context)
            }
            ExternalJournalProbeTransition::Complete(Err(error)) => {
                Self::fail(self.trace, context.owned, DriverError::from(error))
            }
        }
    }

    /// Converts the exclusive revalidation transition into mount attachment or a lower request.
    fn drive_exclusive_external_probe(
        mut self: Box<Self>,
        context: ExclusiveExternalProbeContext,
        transition: ExternalJournalProbeTransition,
        catalog: &mut crate::administration::MountDirectory<'_>,
    ) -> OperationTransition {
        match transition {
            ExternalJournalProbeTransition::SubmitLower { request, suspended } => {
                let route = context.devices.route().with_external(context.external);
                self.state = MountRequestState::ProbingExclusiveJournal {
                    context,
                    probe: suspended,
                };
                OperationTransition::SubmitMountLower {
                    devices: route,
                    request,
                    suspended: self,
                }
            }
            ExternalJournalProbeTransition::Complete(Ok(ExternalJournalProbeOutcome::Match(
                validated,
            ))) => {
                let devices = context
                    .devices
                    .with_external(context.external, context.lease);
                let now = match crate::kernel::time::mmp_time() {
                    Ok(now) => now,
                    Err(error) => return Self::fail(self.trace, context.owned, error),
                };
                let transition =
                    context
                        .mount
                        .attach_external_journal(validated, context.device_access, now);
                self.drive_mount(
                    context.owned,
                    context.admission,
                    devices,
                    transition,
                    catalog,
                )
            }
            ExternalJournalProbeTransition::Complete(Ok(ExternalJournalProbeOutcome::Mismatch)) => {
                Self::fail(
                    self.trace,
                    context.owned,
                    DriverError::ExternalJournalExclusiveOpenFailed,
                )
            }
            ExternalJournalProbeTransition::Complete(Err(error)) => {
                Self::fail(self.trace, context.owned, DriverError::from(error))
            }
        }
    }

    /// Publishes a fully mounted VCB and device after every core recovery action is complete.
    /// # Errors
    ///
    /// Returns an error when VCB/provider allocation, notifier or device initialization, or WDK
    /// publication fails.
    fn publish_mount(
        admission: MountAdmission,
        reservation: crate::state::MountReservation<'static>,
        devices: MountedStorage,
        completed: Box<ext4_core::CompletedMount>,
        trace: OperationalTrace,
        catalog: &mut crate::administration::MountDirectory<'_>,
    ) -> DriverResult<crate::state::KernelDevice> {
        let _output_buffer_length = admission.output_buffer_length().as_usize();
        let Some(driver_object) = admission.file_system_device().driver_object() else {
            return Err(DriverError::InvalidParameter);
        };
        let binding = crate::state::MountedVolumeBinding::from_completed_mount(
            *completed, devices, trace, catalog,
        )?;

        let device = MountedVolumeDevice::publish_mount(
            driver_object,
            binding,
            admission.vpb(),
            admission.target_device(),
        )?;
        reservation.publish();
        Ok(device)
    }
}

impl ControlDeviceOperation for MountRequestOperation {
    fn advance_control(
        mut self: Box<Self>,
        event: OperationEvent,
        catalog: &mut crate::administration::MountDirectory<'_>,
    ) -> OperationTransition {
        let state = core::mem::replace(&mut self.state, MountRequestState::Terminal);
        match state {
            MountRequestState::QueryLength { owned, admission } => match event {
                OperationEvent::Admitted => {
                    self.trace.record(
                        OperationalPath::MountRequest,
                        STATUS_SUCCESS,
                        OperationalOutcome::Selected,
                    );
                    self.state = MountRequestState::QueryLength { owned, admission };
                    OperationTransition::SubmitDeviceControl {
                        query: crate::kernel::storage::DeviceControlKind::Length,
                        completion_owner: admission.file_system_device(),
                        target: admission.target_device(),
                        suspended: self,
                    }
                }
                OperationEvent::DeviceLengthCompleted(Ok(length)) => {
                    let filesystem =
                        match LowerStorageDevice::from_device(admission.target_device(), length) {
                            Ok(filesystem) => filesystem,
                            Err(error) => return Self::fail(self.trace, owned, error),
                        };
                    let devices =
                        MountedStorage::primary(admission.file_system_device(), filesystem);
                    self.state = MountRequestState::QueryPrimaryWriteAccess {
                        owned,
                        admission,
                        devices,
                    };
                    OperationTransition::SubmitDeviceControl {
                        query: crate::kernel::storage::DeviceControlKind::WriteAccess,
                        completion_owner: admission.file_system_device(),
                        target: admission.target_device(),
                        suspended: self,
                    }
                }
                OperationEvent::DeviceLengthCompleted(Err(error)) => {
                    Self::fail(self.trace, owned, DriverError::from(error))
                }
                OperationEvent::CancelRequested => Self::fail(
                    self.trace,
                    owned,
                    DriverError::from(Error::OperationCancelled),
                ),
                OperationEvent::DeviceWriteAccessCompleted(_)
                | OperationEvent::TimerElapsed
                | OperationEvent::StorageCompleted(_)
                | OperationEvent::IntentGranted(_)
                | OperationEvent::CommitGranted(_)
                | OperationEvent::VisibilityGranted(_)
                | OperationEvent::CheckpointGranted(_) => {
                    Self::fail(self.trace, owned, DriverError::InternalInvariantViolation)
                }
            },
            MountRequestState::QueryPrimaryWriteAccess {
                owned,
                admission,
                devices,
            } => match event {
                OperationEvent::DeviceWriteAccessCompleted(Ok(device_access)) => {
                    let length = devices.route().filesystem_device_length();
                    let probe =
                        match memory::boxed_try_with(|| Ok(MountProbeOperation::new(length))) {
                            Ok(probe) => probe,
                            Err(error) => return Self::fail(self.trace, owned, error),
                        };
                    let transition = probe.advance(OperationEvent::Admitted);
                    self.drive_probe(
                        owned,
                        admission,
                        devices,
                        device_access,
                        transition,
                        catalog,
                    )
                }
                OperationEvent::DeviceWriteAccessCompleted(Err(error)) => {
                    Self::fail(self.trace, owned, error.into())
                }
                OperationEvent::CancelRequested => {
                    Self::fail(self.trace, owned, Error::OperationCancelled.into())
                }
                _ => Self::fail(self.trace, owned, DriverError::InternalInvariantViolation),
            },
            MountRequestState::QueryExternalWriteAccess {
                mut context,
                requirement,
                length,
            } => match event {
                OperationEvent::DeviceWriteAccessCompleted(Ok(device_access)) => {
                    context.device_access = device_access;
                    let probe = match memory::boxed_try_with(|| {
                        Ok(ExternalJournalProbeOperation::new(requirement, length))
                    }) {
                        Ok(probe) => probe,
                        Err(error) => return Self::fail(self.trace, context.owned, error),
                    };
                    let transition = probe.advance(OperationEvent::Admitted);
                    self.drive_exclusive_external_probe(context, transition, catalog)
                }
                OperationEvent::DeviceWriteAccessCompleted(Err(error)) => {
                    Self::fail(self.trace, context.owned, error.into())
                }
                OperationEvent::CancelRequested => {
                    Self::fail(self.trace, context.owned, Error::OperationCancelled.into())
                }
                _ => Self::fail(
                    self.trace,
                    context.owned,
                    DriverError::InternalInvariantViolation,
                ),
            },
            MountRequestState::Probing {
                owned,
                admission,
                devices,
                device_access,
                probe,
            } => {
                let transition = probe.advance(event);
                self.drive_probe(
                    owned,
                    admission,
                    devices,
                    device_access,
                    transition,
                    catalog,
                )
            }
            MountRequestState::Mounting {
                owned,
                admission,
                devices,
                mount,
            } => {
                let now = match crate::kernel::time::mmp_time() {
                    Ok(now) => now,
                    Err(error) => return Self::fail(self.trace, owned, error),
                };
                let transition = mount.advance(event, now);
                self.drive_mount(owned, admission, devices, transition, catalog)
            }
            MountRequestState::DiscoveringCandidateLength { context } => match event {
                OperationEvent::DeviceLengthCompleted(Ok(length)) => {
                    let Some(device) = context.candidates.device(context.candidate_index) else {
                        return Self::fail(
                            self.trace,
                            context.owned,
                            DriverError::InternalInvariantViolation,
                        );
                    };
                    let candidate = match LowerStorageDevice::from_device(device, length) {
                        Ok(candidate) => candidate,
                        Err(error) => return Self::fail(self.trace, context.owned, error),
                    };
                    let probe = match memory::boxed_try_with(|| {
                        Ok(ExternalJournalProbeOperation::new(
                            context.requirement,
                            length,
                        ))
                    }) {
                        Ok(probe) => probe,
                        Err(error) => return Self::fail(self.trace, context.owned, error),
                    };
                    let transition = probe.advance(OperationEvent::Admitted);
                    self.drive_shared_external_probe(context, candidate, transition)
                }
                OperationEvent::DeviceLengthCompleted(Err(error)) => {
                    Self::fail(self.trace, context.owned, DriverError::from(error))
                }
                OperationEvent::CancelRequested => Self::fail(
                    self.trace,
                    context.owned,
                    DriverError::from(Error::OperationCancelled),
                ),
                _ => Self::fail(
                    self.trace,
                    context.owned,
                    DriverError::InternalInvariantViolation,
                ),
            },
            MountRequestState::DiscoveringCandidateProbe {
                context,
                candidate,
                probe,
            } => {
                let transition = probe.advance(event);
                self.drive_shared_external_probe(context, candidate, transition)
            }
            MountRequestState::OpeningExternalJournal { owned, .. } => {
                let error = if matches!(event, OperationEvent::CancelRequested) {
                    DriverError::from(Error::OperationCancelled)
                } else {
                    DriverError::InternalInvariantViolation
                };
                Self::fail(self.trace, owned, error)
            }
            MountRequestState::QueryExclusiveJournalLength {
                owned,
                admission,
                devices,
                mount,
                requirement,
                external,
            } => match event {
                OperationEvent::DeviceLengthCompleted(Ok(length)) => {
                    let (external_device, lease) = external.into_parts();
                    let external = match LowerStorageDevice::from_device(external_device, length) {
                        Ok(external) => external,
                        Err(error) => return Self::fail(self.trace, owned, error),
                    };
                    let target = external_device;
                    self.state = MountRequestState::QueryExternalWriteAccess {
                        context: ExclusiveExternalProbeContext {
                            owned,
                            admission,
                            devices,
                            mount,
                            external,
                            lease,
                            device_access: ext4_core::DeviceWriteAccess::ReadOnly,
                        },
                        requirement,
                        length,
                    };
                    OperationTransition::SubmitDeviceControl {
                        query: crate::kernel::storage::DeviceControlKind::WriteAccess,
                        completion_owner: admission.file_system_device(),
                        target,
                        suspended: self,
                    }
                }
                OperationEvent::DeviceLengthCompleted(Err(error)) => {
                    Self::fail(self.trace, owned, DriverError::from(error))
                }
                OperationEvent::CancelRequested => Self::fail(
                    self.trace,
                    owned,
                    DriverError::from(Error::OperationCancelled),
                ),
                _ => Self::fail(self.trace, owned, DriverError::InternalInvariantViolation),
            },
            MountRequestState::ProbingExclusiveJournal { context, probe } => {
                let transition = probe.advance(event);
                self.drive_exclusive_external_probe(context, transition, catalog)
            }
            MountRequestState::Terminal => OperationTransition::Retired,
        }
    }

    fn record_control_storage_failure(&mut self, _failure: StorageFailureClass) {}
}

impl CompletionOperation for MountRequestOperation {
    fn advance(
        mut self: Box<Self>,
        event: CompletionEvent,
        target: &mut ReactorTarget,
    ) -> OperationTransition {
        target.require_control_device();
        if let CompletionEvent::PassiveCompleted(
            crate::irp::PassiveWorkCompletion::OpenExternalJournal(result),
        ) = event
        {
            let state = core::mem::replace(&mut self.state, MountRequestState::Terminal);
            let MountRequestState::OpeningExternalJournal {
                owned,
                admission,
                devices,
                mount,
                requirement,
            } = state
            else {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption(
                )
                .bugcheck();
            };
            let external = match result {
                Ok(external) => external,
                Err(error) => return Self::fail(self.trace, owned, error),
            };
            let completion_owner = admission.file_system_device();
            let target = external.device();
            self.state = MountRequestState::QueryExclusiveJournalLength {
                owned,
                admission,
                devices,
                mount,
                requirement,
                external,
            };
            OperationTransition::SubmitDeviceControl {
                query: crate::kernel::storage::DeviceControlKind::Length,
                completion_owner,
                target,
                suspended: self,
            }
        } else {
            self.advance_control(
                event.into_core(),
                &mut target.control_catalog().mount_directory(),
            )
        }
    }

    #[cfg(not(test))]
    fn lower_deadline(&self) -> Option<ext4_core::MmpDeadline> {
        let mount = match &self.state {
            MountRequestState::Mounting { mount, .. }
            | MountRequestState::OpeningExternalJournal { mount, .. }
            | MountRequestState::QueryExclusiveJournalLength { mount, .. } => mount,
            MountRequestState::DiscoveringCandidateLength { context }
            | MountRequestState::DiscoveringCandidateProbe { context, .. } => &context.mount,
            MountRequestState::ProbingExclusiveJournal { context, .. } => &context.mount,
            _ => return None,
        };
        mount.submission_deadline()
    }

    fn record_storage_failure(&mut self, failure: StorageFailureClass, target: &mut ReactorTarget) {
        target.require_control_device();
        self.record_control_storage_failure(failure);
    }
}

#[expect(
    unsafe_code,
    reason = "the mount operation moves only through the reactor while its IRP pins kernel identities"
)]
// SAFETY: Stable kernel identities are pinned by the top-level mount IRP; the core operation and
// IRP move only by value between the reactor and nonpaged completion envelopes.
unsafe impl Send for MountRequestOperation {}

/// Allocates one completion-driven mount operation.
/// # Errors
///
/// Returns the still-owned IRP when mount intake is closed or resources are exhausted.
pub(crate) fn mount(
    owned: OwnedIrp,
    admission: MountAdmission,
    trace: OperationalTrace,
) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
    MountRequestOperation::try_new(owned, admission, trace)
}
