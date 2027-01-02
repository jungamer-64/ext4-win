//! Read admission and epoch validation until a top-level read can complete.

use super::*;
use crate::request::file_info::DirectReadScratch;
use crate::request::retrieval::AllocationQueryScratch;

/// Read-only request retaining handle authority through current committed read admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReadRequestKind {
    /// Regular file data read.
    Read,
    /// File information query.
    QueryInformation,
    /// Attribute query by create name, which owns no handle.
    QueryOpen,
    /// Extended-attribute query.
    QueryEa,
    /// Native per-user quota query.
    QueryQuota,
    /// Free-space request that captured the effective user on a quota-enforced mount.
    QuotaCapacity,
    /// Security descriptor query.
    QuerySecurity,
    /// Committed payload allocation query.
    FileAllocation,
    /// Committed volume allocation bitmap.
    GetVolumeBitmap,
    /// Reparse-point FSCTL query.
    GetReparsePoint,
    /// Committed inode attribute query.
    QueryInodeAttributes,
    /// Committed Linux stat fields.
    QueryPosixStat,
    /// Public user attribute value or name list.
    QueryUserXattr,
    /// Numeric quota page for an administrator.
    ListQuota,
    /// Numeric quota record of a SID already matched against the issuing token.
    QueryOwnQuota,
    /// Access and default ACL observation.
    QueryPosixAcl,
    /// Buffered file data usage query.
    QueryFileRegions,
}

/// Read request after data-stream authority has been fixed at actor admission.
#[derive(Debug)]
enum PreparedReadRequest {
    /// Descriptor query pins one immutable UUID mapping before metadata reads can suspend.
    Security(crate::access_authority::AccessSnapshot),
    /// Traversal and access checks of a create name share one mapping across metadata reads.
    Open(crate::access_authority::AccessSnapshot),
    /// Ownership and access checks share a mapping across suspended metadata reads.
    Stat(crate::access_authority::AccessSnapshot),
    /// Quota selectors and emitted SIDs share this immutable mapping across I/O.
    Quota(crate::identity::IdentitySnapshot),
    /// The admitted SID is interpreted through one mapping across I/O.
    OwnQuota(crate::identity::IdentitySnapshot),
    /// UID resolved once from the issuing token, when its SID has an ext4 identity.
    Capacity(Option<ext4_core::Ext4Uid>),
    /// Regular-file data read with handle or paging stream authority.
    Data(crate::request::file_info::RegularFileDataAuthority),
    /// Non-data read class whose existing handle/device authority remains sufficient.
    Other(ReadRequestKind),
}

impl PreparedReadRequest {
    /// Captures a paging stream lease before the operation may suspend or outlive CCB cleanup.
    /// # Errors
    ///
    /// Returns a stream-identity or lease failure for paging data reads.
    fn prepare(
        kind: ReadRequestKind,
        owned: &mut OwnedIrp,
        access: &MountedVolumeAccess<'_>,
    ) -> DriverResult<Self> {
        if kind == ReadRequestKind::Read {
            crate::request::file_info::prepare_regular_file_data_authority(owned.request(), access)
                .map(Self::Data)
        } else if matches!(
            owned.actor_request(),
            crate::irp::ActorRequest::Captured(crate::irp::PreparedRequest::StatInformation { .. })
        ) {
            access.access_snapshot().map(Self::Stat)
        } else if kind == ReadRequestKind::QueryOpen {
            access.access_snapshot().map(Self::Open)
        } else if kind == ReadRequestKind::QuerySecurity {
            access.access_snapshot().map(Self::Security)
        } else if kind == ReadRequestKind::QueryQuota {
            access.identity_snapshot().map(Self::Quota)
        } else if kind == ReadRequestKind::QueryOwnQuota {
            access.identity_snapshot().map(Self::OwnQuota)
        } else if kind == ReadRequestKind::QuotaCapacity {
            let crate::irp::ActorRequest::Captured(
                crate::irp::PreparedRequest::QueryVolumeInformation(Some(sid)),
            ) = owned.actor_request()
            else {
                return Err(DriverError::InternalInvariantViolation);
            };
            let snapshot = access.identity_snapshot()?;
            match snapshot.get().map.uid(*sid) {
                Ok(uid) => Ok(Self::Capacity(Some(uid))),
                Err(ext4_security::Error::UnmappedIdentity) => Ok(Self::Capacity(None)),
                Err(error) => Err(error.into()),
            }
        } else {
            Ok(Self::Other(kind))
        }
    }

    /// Reports whether the operation owns cleanup-independent paging stream authority.
    const fn is_paging(&self) -> bool {
        matches!(self, Self::Data(authority) if authority.is_paging())
    }
}

/// An oplock check takes the IRP but leaves the read transcript here. A cached read
/// instead gives the worker the IRP and keeps the range needed to publish its result.
#[derive(Debug)]
enum ReadOperationState {
    /// A non-paging data read is ready to transfer its IRP to the stream oplock package.
    CheckingOplock {
        owned: OwnedIrp,
        /// Operation-owned storage transcript that has not observed an epoch.
        read: EpochReadOperation,
        /// Stream lease and normalized check flags.
        check: OplockCheck,
    },
    /// FsRtl owns the data-read IRP during an oplock break wait.
    OplockDelegated {
        /// Operation-owned storage transcript retained without IRP completion authority.
        read: EpochReadOperation,
    },
    /// The reactor restored the data-read IRP after FsRtl completion.
    OplockReady {
        owned: OwnedIrp,
        /// Operation-owned storage transcript that has not observed an epoch.
        read: EpochReadOperation,
        /// Exact immediate or callback-published oplock status.
        status: wdk_sys::NTSTATUS,
    },
    /// IRP and transcript are available for one concrete event.
    Running {
        owned: OwnedIrp,
        read: EpochReadOperation,
    },
    /// The cached-read worker owns the IRP; the actor retains only its publication range.
    Cached {
        /// Validated start for synchronous position publication.
        start: ext4_core::FileOffset,
        /// Maximum Cache Manager transfer selected before submission.
        requested: usize,
    },
    /// Dirty in-EOF writes can occupy an ext4 hole before paging writeback creates its extent.
    FlushingRanges {
        /// Retained range input and pinned output.
        owned: OwnedIrp,
        /// No mapping read may precede writeback.
        read: EpochReadOperation,
    },
    /// Direct read waits for Cache Manager coherency before entering the ext4 read path.
    Purging {
        owned: OwnedIrp,
        /// Immutable read transcript retained without being advanced.
        read: EpochReadOperation,
    },
    /// Terminal completion consumed the IRP; only the box remains to be dropped.
    Terminal,
}

/// One completion-driven read whose core transcript revalidates committed inode dependencies.
#[derive(Debug)]
struct ReadRequestOperation {
    /// Concrete mounted lower devices.
    devices: MountedStorageRoute,
    /// Request semantics plus any paging stream lease captured at admission.
    request: PreparedReadRequest,
    /// Mutable CNG objects and work buffers owned across every read suspension.
    crypto: CngOperation,
    /// Direct-read window and progress, valid only for the core read in `state`.
    direct_scratch: DirectReadScratch,
    /// One lazy output buffer for this operation's bitmap, retrieval, or range query.
    allocation_scratch: AllocationQueryScratch,
    /// Range writeback and purge retain both the IRP and the transcript across the wait.
    state: ReadOperationState,
}

impl ReadRequestOperation {
    /// Captures the stream check required by a non-paging data read.
    /// # Errors
    ///
    /// Returns a FILE_OBJECT identity or finite stream-lease failure before the oplock package is
    /// invoked. Paging reads already own a cleanup-independent stream lease and do not break
    /// handle oplocks.
    fn prepare_oplock_check(
        request: &PreparedReadRequest,
        owned: &mut OwnedIrp,
        access: &MountedVolumeAccess<'_>,
    ) -> DriverResult<Option<OplockCheck>> {
        match request {
            PreparedReadRequest::Data(authority) if !authority.is_paging() => {
                owned.request().with_active(|active| {
                    let file_object = active.current_stack()?.file_object()?;
                    access
                        .acquire_oplock_stream_lease(file_object)
                        .map(OplockCheck::ordinary)
                        .map(Some)
                })
            }
            PreparedReadRequest::Data(_)
            | PreparedReadRequest::Other(_)
            | PreparedReadRequest::Quota(_)
            | PreparedReadRequest::Capacity(_)
            | PreparedReadRequest::Open(_)
            | PreparedReadRequest::Stat(_)
            | PreparedReadRequest::OwnQuota(_)
            | PreparedReadRequest::Security(_) => Ok(None),
        }
    }

    /// Allocates and initializes one read operation while preserving IRP ownership on failure.
    /// # Errors
    ///
    /// Returns the IRP to the caller if request preparation, the initial oplock lease,
    /// crypto acquisition or operation allocation fails. FsRtl has not taken the IRP.
    fn try_new(
        mut owned: OwnedIrp,
        kind: ReadRequestKind,
        access: &mut MountedVolumeAccess<'_>,
    ) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
        let request = match PreparedReadRequest::prepare(kind, &mut owned, access) {
            Ok(request) => request,
            Err(error) => return Err(AdmitOperationError::new(error, owned)),
        };
        let oplock = match Self::prepare_oplock_check(&request, &mut owned, access) {
            Ok(oplock) => oplock,
            Err(error) => return Err(AdmitOperationError::new(error, owned)),
        };
        let paging = request.is_paging();
        let trace = access.operational_trace();
        let crypto = match access.new_crypto_operation() {
            Ok(crypto) => crypto,
            Err(error) => return Err(AdmitOperationError::new(error, owned)),
        };
        let read = EpochReadOperation::new(access.mounted_profile());
        let devices = access.storage_route();
        match memory::boxed_try_map(
            (owned, crypto, request, oplock),
            |(owned, crypto, request, oplock)| {
                let state = match oplock {
                    Some(check) => ReadOperationState::CheckingOplock { owned, read, check },
                    None => ReadOperationState::Running { owned, read },
                };
                Self {
                    devices,
                    request,
                    crypto,
                    direct_scratch: DirectReadScratch::new(),
                    allocation_scratch: AllocationQueryScratch::new(),
                    state,
                }
            },
        ) {
            Ok(operation) => {
                if paging {
                    trace.record(
                        OperationalPath::PagingRead,
                        STATUS_SUCCESS,
                        OperationalOutcome::Selected,
                    );
                }
                Ok(operation)
            }
            Err(error) => {
                let (error, (owned, _crypto, _request, _oplock)) = error.into_parts();
                Err(AdmitOperationError::new(error, owned))
            }
        }
    }

    /// Executes the driver read surface for one ephemeral committed pass.
    /// # Errors
    ///
    /// Returns an error from request decoding, ext4 reads, output serialization, or control-plane
    /// validation for the selected request kind.
    fn execute_pass(
        request: &PreparedReadRequest,
        owned: &mut OwnedIrp,
        access: &MountedVolumeAccess<'_>,
        read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
        direct_scratch: &mut DirectReadScratch,
        allocation_scratch: &mut AllocationQueryScratch,
    ) -> DriverResult<IrpCompletion> {
        match request {
            PreparedReadRequest::Data(authority) => crate::request::file_info::read(
                owned.request(),
                read,
                authority,
                direct_scratch,
                access,
            ),
            PreparedReadRequest::Stat(snapshot) => crate::request::file_info::query_stat(
                owned.request(),
                read,
                access,
                snapshot.authority(),
            ),
            PreparedReadRequest::Open(snapshot) => crate::request::create::query_open(
                owned.request(),
                access,
                read,
                snapshot.authority(),
            ),
            PreparedReadRequest::Other(ReadRequestKind::QueryInformation) => {
                crate::request::file_info::query(
                    owned.request(),
                    read,
                    access,
                    crate::state::VolumeSerialNumber::from_uuid(access.volume_identity().uuid()),
                    || {
                        access
                            .storage_route()
                            .filesystem_control_device()
                            .volume_device_information()
                    },
                )
            }
            PreparedReadRequest::Other(ReadRequestKind::QueryEa) => {
                crate::request::ea::query(owned.request(), read, access)
            }
            PreparedReadRequest::Quota(mapping) => {
                let mut request = owned.request();
                crate::request::file_system_control::authorize_path_handle(&mut request, access)?;
                if !access.mounted_profile().has_user_quotas() {
                    return Err(DriverError::InvalidDeviceRequest);
                }
                crate::request::quota::query(request, read, &mapping.get().map)
            }
            PreparedReadRequest::Capacity(uid) => {
                crate::request::volume_info::query_quota_capacity(
                    owned.request(),
                    access,
                    read,
                    *uid,
                )
            }
            PreparedReadRequest::Security(snapshot) => {
                crate::request::security::query(owned.request(), read, access, snapshot.authority())
            }
            PreparedReadRequest::Other(ReadRequestKind::FileAllocation) => {
                let mut request = owned.request();
                crate::request::file_system_control::authorize_path_handle(&mut request, access)?;
                crate::request::retrieval::query(
                    request,
                    read,
                    access.volume_geometry(),
                    allocation_scratch,
                )
            }
            PreparedReadRequest::Other(ReadRequestKind::GetVolumeBitmap) => {
                let mut request = owned.request();
                request.with_active(|active| {
                    let opened =
                        crate::state::OpenedVolume::decode(active.current_stack()?.file_object()?)?;
                    if !access.owns_volume(opened.volume()) {
                        return Err(DriverError::InvalidDeviceRequest);
                    }
                    access.authorize_handle(opened.file_object())
                })?;
                crate::request::retrieval::volume_bitmap(
                    request,
                    read,
                    access.volume_geometry(),
                    allocation_scratch,
                )
            }
            PreparedReadRequest::Other(ReadRequestKind::QueryFileRegions) => {
                let mut request = owned.request();
                crate::request::file_system_control::authorize_path_handle(&mut request, access)?;
                crate::request::retrieval::regions(request)
            }
            PreparedReadRequest::Other(ReadRequestKind::QueryUserXattr) => {
                crate::request::attributes::query_user(owned.request(), read, access)
            }
            PreparedReadRequest::OwnQuota(mapping) => {
                crate::request::quota::query_own(owned.request(), read, access, &mapping.get().map)
            }
            PreparedReadRequest::Other(ReadRequestKind::ListQuota) => {
                crate::request::quota::list(owned.request(), read, access)
            }
            PreparedReadRequest::Other(ReadRequestKind::QueryPosixAcl) => {
                crate::request::attributes::query_acl(owned.request(), read, access)
            }
            PreparedReadRequest::Other(ReadRequestKind::QueryInodeAttributes) => {
                let mut request = owned.request();
                crate::request::file_system_control::authorize_path_handle(&mut request, access)?;
                crate::request::fsctl::query_inode_attributes(request, read)
            }
            PreparedReadRequest::Other(ReadRequestKind::QueryPosixStat) => {
                let mut request = owned.request();
                crate::request::file_system_control::authorize_path_handle(&mut request, access)?;
                crate::request::file_info::query_posix_stat(request, read, access)
            }
            PreparedReadRequest::Other(ReadRequestKind::GetReparsePoint) => {
                let mut request = owned.request();
                crate::request::file_system_control::authorize_path_handle(&mut request, access)?;
                crate::request::reparse::get_reparse_point(request, read)
            }
            PreparedReadRequest::Other(
                ReadRequestKind::Read
                | ReadRequestKind::QueryOpen
                | ReadRequestKind::QuerySecurity
                | ReadRequestKind::QueryQuota
                | ReadRequestKind::QueryOwnQuota
                | ReadRequestKind::QuotaCapacity,
            ) => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
        }
    }

    /// Completes and consumes one terminal top-level IRP.
    fn complete(owned: OwnedIrp, result: DriverResult<IrpCompletion>) -> OperationTransition {
        OperationTransition::Complete(owned.prepare_result(result))
    }

    /// Discards stale observations and the prefix copied under them, while retaining the same
    /// handle or paging-stream authority.
    /// No file position has been published. The next admission selects the current epoch.
    fn restart_current_read(&mut self, owned: OwnedIrp, access: &mut MountedVolumeAccess<'_>) {
        self.direct_scratch.restart();
        self.state = ReadOperationState::Running {
            owned,
            read: EpochReadOperation::new(access.mounted_profile()),
        };
    }
}

impl OplockContinuation for ReadRequestOperation {
    fn resume_after_oplock(
        mut self: Box<Self>,
        owned: OwnedIrp,
        status: wdk_sys::NTSTATUS,
    ) -> Box<dyn CompletionOperation> {
        let state = core::mem::replace(&mut self.state, ReadOperationState::Terminal);
        let ReadOperationState::OplockDelegated { read } = state else {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        };
        self.state = ReadOperationState::OplockReady {
            owned,
            read,
            status,
        };
        self
    }
}

impl MountedVolumeOperation for ReadRequestOperation {
    fn mounted_transfers(&mut self) -> Option<&mut dyn ext4_core::TransferGroup> {
        match &mut self.state {
            ReadOperationState::Running { read, .. } => Some(read),
            ReadOperationState::CheckingOplock { .. }
            | ReadOperationState::OplockDelegated { .. }
            | ReadOperationState::OplockReady { .. }
            | ReadOperationState::Cached { .. }
            | ReadOperationState::FlushingRanges { .. }
            | ReadOperationState::Purging { .. }
            | ReadOperationState::Terminal => None,
        }
    }

    fn advance_mounted(
        mut self: Box<Self>,
        mut event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        loop {
            let state = core::mem::replace(&mut self.state, ReadOperationState::Terminal);
            let (mut owned, read, core_event, cache_prepared) = match (state, event) {
                (ReadOperationState::CheckingOplock { owned, read, check }, event) => {
                    return match event.into_dispatch() {
                        DispatchEvent::Admitted => {
                            self.state = ReadOperationState::OplockDelegated { read };
                            OperationTransition::CheckOplock {
                                check,
                                owned,
                                suspended: self,
                            }
                        }
                        DispatchEvent::CancelRequested => {
                            Self::complete(owned, Err(DriverError::from(Error::OperationCancelled)))
                        }
                        DispatchEvent::TimerElapsed
                        | DispatchEvent::StorageCompleted(_)
                        | DispatchEvent::DeviceWriteAccessCompleted(_)
                        | DispatchEvent::DeviceLengthCompleted(_)
                        | DispatchEvent::IntentGranted(_) => {
                            Self::complete(owned, Err(DriverError::InternalInvariantViolation))
                        }
                    };
                }
                (ReadOperationState::OplockReady { owned, read, status }, event) => match event.into_dispatch() {
                        DispatchEvent::Admitted if status >= STATUS_SUCCESS => {
                            (owned, read, DispatchEvent::Admitted, false)
                        }
                        DispatchEvent::Admitted => {
                            return Self::complete(owned, Err(DriverError::OplockFailure(status)));
                        }
                        DispatchEvent::CancelRequested => {
                            return Self::complete(owned, Err(Error::OperationCancelled.into()));
                        }
                        DispatchEvent::TimerElapsed
                        | DispatchEvent::StorageCompleted(_)
                        | DispatchEvent::DeviceWriteAccessCompleted(_)
                        | DispatchEvent::DeviceLengthCompleted(_)
                        | DispatchEvent::IntentGranted(_) => {
                            return Self::complete(owned, Err(DriverError::InternalInvariantViolation));
                        }
                },
                (
                    ReadOperationState::Cached { start, requested },
                    CompletionEvent::PassiveCompleted(PassiveWorkCompletion::Read {
                        mut owned,
                        result,
                    }),
                ) => {
                    if result == Err(DriverError::PlanRevalidationRequired) {
                        self.restart_current_read(owned, access);
                        event = CompletionEvent::Dispatch(DispatchEvent::Admitted);
                        continue;
                    }
                    let result = crate::request::file_info::finish_cached_read(
                        owned.request(),
                        start,
                        requested,
                        result,
                    );
                    return Self::complete(owned, result);
                }
                (
                    ReadOperationState::Purging { owned, read },
                    CompletionEvent::PassiveCompleted(PassiveWorkCompletion::Purge(result)),
                ) | (
                    ReadOperationState::FlushingRanges { owned, read },
                    CompletionEvent::PassiveCompleted(PassiveWorkCompletion::Flush(result)),
                ) => match result {
                    Ok(()) => (owned, read, DispatchEvent::Admitted, true),
                    Err(DriverError::PlanRevalidationRequired) => {
                        self.restart_current_read(owned, access);
                        event = CompletionEvent::Dispatch(DispatchEvent::Admitted);
                        continue;
                    }
                    Err(error) => {
                        record_cache_coherency_failure(error, access);
                        return Self::complete(owned, Err(error));
                    }
                },
                (
                    ReadOperationState::Purging { owned, .. }
                    | ReadOperationState::FlushingRanges { owned, .. },
                    CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
                ) => return Self::complete(owned, Err(Error::OperationCancelled.into())),
                (ReadOperationState::Running { owned, read }, event) => {
                    (owned, read, event.into_dispatch(), false)
                }
                _ => {
                    crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                        .bugcheck()
                }
            };
            if !cache_prepared
                && matches!(core_event, DispatchEvent::Admitted)
                && matches!(owned.actor_request(), crate::irp::ActorRequest::Captured(
                    crate::irp::PreparedRequest::AllocationQuery {
                        start: crate::irp::AllocationStart::Ranges { start, end }, ..
                    }) if start < end)
            {
                let mut request = owned.request();
                if let Err(error) =
                    crate::request::file_system_control::authorize_path_handle(&mut request, access)
                {
                    return Self::complete(owned, Err(error));
                }
                let lease = request.with_active(|active| {
                    let object = active.current_stack()?.file_object()?;
                    let _file = crate::state::OpenedRegularFile::decode(object)?;
                    access.acquire_file_object_cache_lease(object)
                });
                let stream = match lease {
                    Ok(file) => file.into_stream(),
                    Err(error) => return Self::complete(owned, Err(error)),
                };
                self.state = ReadOperationState::FlushingRanges { owned, read };
                return OperationTransition::SubmitPassiveWork {
                    work: crate::irp::PassiveWork::flush(stream),
                    suspended: self,
                };
            }
            if !cache_prepared
                && matches!(core_event, DispatchEvent::Admitted)
                && matches!(self.request, PreparedReadRequest::Data(_))
            {
                let PreparedReadRequest::Data(authority) = &self.request else {
                    crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
                };
                let plan = match crate::request::file_info::prepare_read_cache_plan(
                    owned.request(),
                    authority,
                    access,
                ) {
                    Ok(plan) => plan,
                    Err(error) => return Self::complete(owned, Err(error)),
                };
                match plan {
                    crate::request::file_info::ReadCachePlan::Cached {
                        file_object,
                        offset,
                        start,
                        requested,
                    } => {
                        self.direct_scratch.release();
                        self.state = ReadOperationState::Cached { start, requested };
                        return OperationTransition::SubmitPassiveWork {
                            work: crate::irp::PassiveWork::Read {
                                file_object,
                                owned,
                                offset,
                                length: requested,
                            },
                            suspended: self,
                        };
                    }
                    crate::request::file_info::ReadCachePlan::PurgeBeforeDirect(work) => {
                        self.state = ReadOperationState::Purging { owned, read };
                        return OperationTransition::SubmitPassiveWork {
                            work,
                            suspended: self,
                        };
                    }
                    crate::request::file_info::ReadCachePlan::Direct => {}
                }
            }
            let request = &self.request;
            let direct_scratch = &mut self.direct_scratch;
            let allocation_scratch = &mut self.allocation_scratch;
            let transition = access.with_metadata_cache(|cache, access| {
                read.run(
                    core_event.into_storage(),
                    match access.committed_read(cache) {
                        Ok(context) => context,
                        Err(error) => return ReadTransition::Complete(Ok(Err(error))),
                    },
                    &mut self.crypto,
                    |pass| match Self::execute_pass(
                        request,
                        &mut owned,
                        access,
                        pass,
                        direct_scratch,
                        allocation_scratch,
                    ) {
                        Err(DriverError::Core(Error::OperationSuspended)) => {
                            Err(Error::OperationSuspended)
                        }
                        result => Ok(result),
                    },
                )
            });
            return match transition {
                ReadTransition::SubmitLower { request, suspended } => {
                    self.state = ReadOperationState::Running {
                        owned,
                        read: suspended,
                    };
                    OperationTransition::SubmitLower {
                        devices: self.devices,
                        request,
                        suspended: self,
                    }
                }
                ReadTransition::Complete(Ok(result)) => {
                    if self.request.is_paging() {
                        access
                            .operational_trace()
                            .record_result(OperationalPath::PagingRead, &result);
                    }
                    Self::complete(owned, result)
                }
                ReadTransition::Complete(Err(error)) => {
                    if error == Error::ReadConflict {
                        // Only a direct handle read can reach this path with data.
                        // Paging must remain free to reenter from Cc/MM. Recheck
                        // coherency on admission; entering Passive releases the
                        // slot's claim before any potentially reentrant work.
                        if let PreparedReadRequest::Data(
                            crate::request::file_info::RegularFileDataAuthority::Handle,
                        ) = &self.request
                        {
                            let intent = owned.request().with_active(|active| {
                                let file = active.current_stack()?.file_object()?;
                                let opened = crate::state::OpenedRegularFile::decode(file)?;
                                access.read_retry_intent(opened.id())
                            });
                            let request = match intent {
                                Ok(request) => request,
                                Err(error) => return Self::complete(owned, Err(error)),
                            };
                            self.restart_current_read(owned, access);
                            return OperationTransition::RequestIntent {
                                request,
                                suspended: self,
                            };
                        }
                        self.restart_current_read(owned, access);
                        event = CompletionEvent::Dispatch(DispatchEvent::Admitted);
                        continue;
                    }
                    let result = Err(DriverError::from(error));
                    if self.request.is_paging() {
                        access
                            .operational_trace()
                            .record_result::<IrpCompletion>(OperationalPath::PagingRead, &result);
                    }
                    Self::complete(owned, result)
                }
            };
        }
    }

    fn record_mounted_storage_failure(
        &mut self,
        failure: StorageFailureClass,
        access: &mut MountedVolumeAccess<'_>,
    ) {
        match failure {
            StorageFailureClass::ReadUnreliable => access.record_read_unreliable(),
            StorageFailureClass::DurabilityUnknown { .. } => access.record_durability_unknown(),
            StorageFailureClass::Terminal => {}
        }
    }
}

#[expect(
    unsafe_code,
    reason = "the read operation moves only through the reactor while its VCB and owned buffers stay retained"
)]
// SAFETY: The VCB remains stable until reactor drain, and the unique IRP moves only
// between this box and completion envelopes.
unsafe impl Send for ReadRequestOperation {}

/// Allocates one concrete read operation.
/// # Errors
///
/// Returns the still-owned IRP when read admission or operation allocation fails.
pub(crate) fn read(
    owned: OwnedIrp,
    kind: ReadRequestKind,
    access: &mut MountedVolumeAccess<'_>,
) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
    ReadRequestOperation::try_new(owned, kind, access)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Errors
    /// Propagates mounted fixture, crypto and operation allocation failures.
    /// # Panics
    /// Fails if a read cancelled before its purge or range writeback was queued reports another
    /// status.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the completed IRP status is the property under test; setup errors propagate separately"
    )]
    fn cancelled_cache_preparation_completes_the_retained_read() -> DriverResult<()> {
        let waits: [fn(OwnedIrp, EpochReadOperation) -> ReadOperationState; 2] = [
            |owned, read| ReadOperationState::Purging { owned, read },
            |owned, read| ReadOperationState::FlushingRanges { owned, read },
        ];
        for wait in waits {
            let status = crate::irp::reactor::cancel_before_native_work(|owned, access| {
                let crypto = match access.new_crypto_operation() {
                    Ok(crypto) => crypto,
                    Err(error) => return Err(AdmitOperationError::new(error, owned)),
                };
                let devices = access.storage_route();
                let read = EpochReadOperation::new(access.mounted_profile());
                memory::boxed_try_map((owned, crypto), |(owned, crypto)| ReadRequestOperation {
                    devices,
                    request: PreparedReadRequest::Other(ReadRequestKind::QueryFileRegions),
                    crypto,
                    direct_scratch: DirectReadScratch::new(),
                    allocation_scratch: AllocationQueryScratch::new(),
                    state: wait(owned, read),
                })
                .map(|operation| -> Box<dyn CompletionOperation> { operation })
                .map_err(|failure| {
                    let (error, (owned, _crypto)) = failure.into_parts();
                    AdmitOperationError::new(error, owned)
                })
            })?;
            assert_eq!(status, wdk_sys::STATUS_CANCELLED);
        }
        Ok(())
    }
}
