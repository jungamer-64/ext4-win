//! Native stream state, cache publication, byte-range locks, and deletion state.

use super::*;

/// Ledger-owned file control block for one mounted inode stream.
pub(crate) struct FileControlBlock {
    /// Mounted volume that owns this file.
    volume: NonNull<VolumeControlBlock>,
    /// Ledger that owns this FCB allocation and every open-state transition.
    owner: NonNull<FileControlBlockLedger>,
    /// Ext4 node opened by this FCB.
    pub(super) node: NodeId,
    /// Authenticated allocation incarnation; never changes while this FCB remains resident.
    generation: ext4_core::InodeGeneration,
    /// Windows advanced-header stream identity shared by every FILE_OBJECT for this inode.
    ///
    /// This field precedes the lock package so native callbacks are withdrawn before their bound
    /// FILE_LOCK storage is uninitialized during terminal FCB destruction.
    pub(super) stream_context: NodeStream,
    /// FsRtl-owned byte-range lock state for this opened inode identity.
    byte_range_locks: FileByteRangeLocks,
    /// Ledger-owned mutable state, borrowed only through the guarded registry that holds this FCB.
    pub(super) open_state: UnsafeCell<FileControlBlockOpenState>,
    /// Prevents the native owner and FILE_LOCK addresses from being invalidated by a safe move.
    _pin: PhantomPinned,
}

#[expect(
    unsafe_code,
    reason = "FsRtl and the owner ledger share the FCB through raw pointers; its native lock package and resource-guarded state serialize every interior field"
)]
// SAFETY: The volume, ledger owner, and allocation identity are immutable. FsRtl synchronizes its
// opaque byte-range lock package, while `open_state` is accessed only under the owner ledger's
// exclusive executive resource. Selected-link leases never leave the serialized volume reactor;
// native callbacks touch only the stream and disjoint handle timestamp atomics, not link contents.
unsafe impl Sync for FileControlBlock {}

impl fmt::Debug for FileControlBlock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FileControlBlock")
            .field("volume", &self.volume)
            .field("owner", &self.owner)
            .field("node", &self.node)
            .field("byte_range_locks", &self.byte_range_locks)
            .field("open_state", &"FileControlBlockOpenState(..)")
            .finish()
    }
}

impl FileControlBlock {
    /// Immutable allocation generation of this exact resident inode stream.
    pub(super) const fn allocation_generation(&self) -> ext4_core::InodeGeneration {
        self.generation
    }

    /// Publishes the Windows reservation obligation after its matching allocation commit.
    #[expect(
        unsafe_code,
        reason = "the live FCB retains its ledger through this serialized reservation publication"
    )]
    pub(crate) fn publish_allocation_reservation(&self, reserved: bool) {
        let owner = unsafe {
            // SAFETY: This live FCB is retained by its FILE_OBJECT or publication owner.
            self.owner.as_ref()
        };
        owner.set_allocation_reservation(NonNull::from(self), reserved);
    }

    /// Observes whether final active cleanup must release storage reserved beyond EOF.
    #[expect(
        unsafe_code,
        reason = "the cleanup FILE_OBJECT retains the FCB and its ledger"
    )]
    pub(crate) fn allocation_release_needed(&self) -> bool {
        let owner = unsafe {
            // SAFETY: Cleanup retains this FCB until the original IRP completes.
            self.owner.as_ref()
        };
        owner.allocation_release_needed(NonNull::from(self))
    }

    /// Observes whether final active cleanup must commit the end of file that cached appends
    /// reached. Until the next writeback, nothing else would bring it to the inode.
    #[expect(
        unsafe_code,
        reason = "the cleanup FILE_OBJECT retains the FCB and its ledger"
    )]
    pub(crate) fn append_commit_needed(&self) -> bool {
        let owner = unsafe {
            // SAFETY: Cleanup retains this FCB until the original IRP completes.
            self.owner.as_ref()
        };
        owner.stream_open_count(NonNull::from(self)) == 0
            && self
                .observed_stream_sizes()
                .is_ok_and(|sizes| !matches!(sizes.uncommitted_end(), Ok(None)))
    }

    /// Counts a qualified active share only after its exact native CCB contexts were published.
    #[expect(
        unsafe_code,
        reason = "the attached FILE_OBJECT pins its FCB and owning share ledger"
    )]
    pub(crate) fn publish_share_attachment(&self, share: RetainedShareClass) {
        if share == RetainedShareClass::Stream {
            // SAFETY: The installed FILE_OBJECT retains this FCB and its owning ledger.
            unsafe { self.owner.as_ref() }.publish_retained_share_attachment(NonNull::from(self));
        }
    }
    /// Updates a native scan-section observation without taking the ledger or stream resources.
    /// # Errors
    /// Returns an unmatched release or section-reference budget exhaustion.
    pub(crate) fn change_scan_section(
        &self,
        change: crate::kernel::section::ScanSectionChange,
    ) -> DriverResult<()> {
        self.stream_context.change_scan_section(change)
    }

    /// Creates an FCB boundary value for a mounted node with one open reference.
    /// # Errors
    ///
    /// Returns an error if the native header or its synchronization resources cannot be allocated.
    pub(super) fn try_new_staged(
        volume: NonNull<VolumeControlBlock>,
        owner: NonNull<FileControlBlockLedger>,
        stream: StagedNodeStreamMetadata,
        trace: OperationalTrace,
    ) -> DriverResult<Self> {
        let node = stream.node();
        let sizes = stream.sizes();
        Ok(Self {
            volume,
            owner,
            node,
            generation: stream.generation,
            stream_context: NodeStream::try_new_staged_node(sizes, trace)?,
            byte_range_locks: FileByteRangeLocks::new(),
            open_state: UnsafeCell::new(FileControlBlockOpenState::new()),
            _pin: PhantomPinned,
        })
    }

    /// Creates an FCB with one epoch-tagged committed metadata projection.
    /// # Errors
    ///
    /// Returns an error if the native header or its synchronization resources cannot be allocated.
    pub(super) fn try_new_committed(
        volume: NonNull<VolumeControlBlock>,
        owner: NonNull<FileControlBlockLedger>,
        stream: CommittedNodeStreamMetadata,
        trace: OperationalTrace,
    ) -> DriverResult<Self> {
        Ok(Self {
            volume,
            owner,
            node: stream.node(),
            generation: stream.snapshot().allocation_generation(),
            stream_context: NodeStream::try_new_committed_node(
                stream.sizes(),
                stream.snapshot(),
                stream.epoch(),
                trace,
            )?,
            byte_range_locks: FileByteRangeLocks::new(),
            open_state: UnsafeCell::new(FileControlBlockOpenState::new()),
            _pin: PhantomPinned,
        })
    }

    /// Binds the pinned native header to the owning volume stream. The VCB retains this stream
    /// until its ledger has destroyed every FCB and native-residency lease.
    /// # Errors
    ///
    /// Returns an invariant error on repeated binding or malformed native ownership.
    #[expect(
        unsafe_code,
        reason = "Pin and private construction establish the native FCB and FILE_LOCK lifetime"
    )]
    pub(super) fn bind_stream_owner(self: Pin<&Self>, volume: &VolumeStream) -> DriverResult<()> {
        let fcb = self.get_ref();
        unsafe {
            // SAFETY: `PhantomPinned` prevents safe relocation after this call. Field declaration
            // order keeps the native stream alive until after its bound FILE_LOCK is withdrawn.
            fcb.stream_context.bind_node_owner(
                NonNull::from(fcb),
                fcb.byte_range_locks.native_pointer(),
                volume,
            )
        }
    }

    /// Returns the advanced-header pointer installed in every FILE_OBJECT for this inode.
    pub(crate) fn stream_header(&self) -> NonNull<c_void> {
        self.stream_context.header()
    }

    /// Returns the inode stream's shared cache and mapped-section authority.
    /// # Errors
    ///
    /// Returns an invariant error if the inode's native header is malformed.
    pub(crate) fn stream_section_objects(
        &self,
    ) -> DriverResult<NonNull<wdk_sys::SECTION_OBJECT_POINTERS>> {
        self.stream_context.section_objects()
    }

    /// Reads the sole Windows-visible size authority from the advanced header.
    /// # Errors
    ///
    /// Returns an invariant error if the native header cannot provide a coherent snapshot.
    pub(crate) fn stream_sizes(&self) -> DriverResult<StreamSizes> {
        self.stream_context.sizes()
    }

    /// Observes bytes that cached appends added since the published epoch.
    /// # Errors
    ///
    /// Returns an invariant error if this is not a live node stream.
    pub(crate) fn appended_data(
        &self,
    ) -> DriverResult<Option<crate::request::file_info::AppendedData>> {
        Ok(self.observed_stream_sizes()?.uncommitted_end()?.map(|end| {
            crate::request::file_info::AppendedData {
                end,
                modified: self.stream_context.cached_write_time(),
            }
        }))
    }

    /// Ends cached appends, so that a mutation can publish the end of file that it reads now,
    /// and observes the bytes that they added since the published epoch.
    /// # Errors
    ///
    /// Returns an invariant error if this is not a live node stream.
    pub(crate) fn stop_cached_appends(
        &self,
    ) -> DriverResult<Option<crate::request::file_info::AppendedData>> {
        self.stream_context.close_append_window()?;
        self.appended_data()
    }

    /// Reads the header sizes beside the end of file of the published epoch.
    /// # Errors
    ///
    /// Returns an invariant error if this is not a live node stream.
    pub(crate) fn observed_stream_sizes(
        &self,
    ) -> DriverResult<crate::kernel::stream::ObservedStreamSizes> {
        self.stream_context.observed_sizes()
    }

    /// Reports the FCB's immutable paging-file allocation policy.
    pub(crate) fn is_paging_file(&self) -> bool {
        self.stream_context.is_paging_file()
    }

    /// Returns the fixed prefix acknowledged to Memory Manager; preparation exposes zero.
    pub(crate) fn paging_file_length(&self) -> u64 {
        self.stream_context.paging_file_length()
    }

    /// Retains the core-issued raw initialization fact while this FCB excludes mapping changes.
    /// Its logical size is an issuance-time observation; current EOF comes from core revalidation.
    #[expect(
        unsafe_code,
        reason = "the retained FCB owns its ledger and the exclusive ledger resource protects its initialization observation"
    )]
    pub(crate) fn paging_storage(&self) -> Option<ext4_core::ContiguousFileStorage> {
        // SAFETY: The retaining FILE_OBJECT/deferred lease keeps this ledger owner live.
        unsafe { self.owner.as_ref() }.paging_storage(NonNull::from(self))
    }

    /// Publishes a home-checkpointed raw initialization observation without changing native bounds.
    #[expect(
        unsafe_code,
        reason = "the exclusive ledger resource serializes the retained initialization fact"
    )]
    pub(super) fn publish_paging_storage(&self, storage: ext4_core::ContiguousFileStorage) {
        // SAFETY: The live FCB retains its immutable ledger identity.
        unsafe { self.owner.as_ref() }.publish_paging_storage(NonNull::from(self), storage);
    }

    /// Checks the committed stream projection before selecting a data-only cache write.
    pub(crate) fn cached_write_ready(&self) -> bool {
        self.stream_context.cached_write_ready()
    }

    /// Rules out native residency without waiting for a Cc/MM owner.
    /// # Errors
    ///
    /// Returns an invariant error if native stream metadata is malformed.
    pub(super) fn may_have_native_stream_residency(&self) -> DriverResult<bool> {
        self.stream_context.may_have_native_residency()
    }

    /// Returns the mounted VCB pointer that owns this open node.
    pub(crate) const fn volume(&self) -> NonNull<VolumeControlBlock> {
        self.volume
    }

    /// Returns the ledger that owns this FCB without borrowing the enclosing VCB.
    pub(super) const fn owner(&self) -> NonNull<FileControlBlockLedger> {
        self.owner
    }

    /// Returns the ext4 node identity opened by this FCB.
    pub(crate) const fn node(&self) -> NodeId {
        self.node
    }

    /// Retains control-call ownership when the main resource cannot be acquired immediately.
    /// # Errors
    /// Returns the unconsumed input on resource contention.
    pub(crate) fn with_control_resource<T, R>(
        &self,
        input: T,
        action: impl FnOnce(T) -> R,
    ) -> Result<R, T> {
        self.stream_context.with_control_resource(input, action)
    }

    /// Transfers one validated lock-control IRP to the FsRtl lock package.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "consuming the dispatch target removes the driver completion owner before the native lock package takes the IRP and its file-lock completion context"
        )
    )]
    pub(crate) fn process_byte_range_lock(
        &self,
        target: DispatchTarget,
        #[cfg(not(test))] completion: crate::irp::FileLockCompletion,
    ) -> wdk_sys::NTSTATUS {
        #[cfg(not(test))]
        {
            let raw_irp = target.into_raw_irp();
            let Some(irp) = NonNull::new(raw_irp) else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            };
            unsafe {
                // SAFETY: `target` was consumed and no driver completion owner remains.
                self.stream_context.process_file_lock(irp, completion)
            }
        }
        #[cfg(test)]
        {
            let _target = target;
            wdk_sys::STATUS_SUCCESS
        }
    }

    /// Transfers one validated oplock FSCTL to the stream-owned FsRtl oplock package.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the live file retains the ledger while the FCB samples its open count, then the consumed target transfers the IRP to the stream oplock package"
        )
    )]
    pub(crate) fn process_oplock_fsctrl(&self, target: DispatchTarget) -> wdk_sys::NTSTATUS {
        #[cfg(not(test))]
        {
            let open_count = unsafe {
                // SAFETY: This FILE_OBJECT retains the FCB and therefore its ledger owner.
                self.owner.as_ref()
            }
            .stream_open_count(NonNull::from(self));
            let raw_irp = target.into_raw_irp();
            let Some(irp) = NonNull::new(raw_irp) else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            };
            unsafe {
                // SAFETY: `target` was consumed and no driver completion owner remains.
                self.stream_context
                    .process_oplock_fsctrl(irp, open_count, 0)
            }
        }
        #[cfg(test)]
        {
            let _target = target;
            wdk_sys::STATUS_SUCCESS
        }
    }

    /// Returns whether the requestor may read one fully resolved file byte range.
    /// # Errors
    ///
    /// Returns an error when the resolved range cannot be represented by FsRtl.
    pub(crate) fn permits_byte_range_read(
        &self,
        requestor: RequestorProcess,
        file_object: KernelFileObject,
        start: FileOffset,
        length: usize,
        key: ByteRangeLockKey,
    ) -> DriverResult<bool> {
        self.byte_range_locks
            .permits_read(requestor, file_object, start, length, key)
    }

    /// Returns whether the requestor may write one fully resolved file byte range.
    /// # Errors
    ///
    /// Returns an error when the resolved range cannot be represented by FsRtl.
    pub(crate) fn permits_byte_range_write(
        &self,
        requestor: RequestorProcess,
        file_object: KernelFileObject,
        start: FileOffset,
        length: usize,
        key: ByteRangeLockKey,
    ) -> DriverResult<bool> {
        self.byte_range_locks
            .permits_write(requestor, file_object, start, length, key)
    }
}

/// Complete identity-bound Windows stream projection derived from one coherent core snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NodeStreamMetadata {
    /// Inode metadata that owns every projected Windows field.
    snapshot: WindowsNodeMetadata,
    /// Native section and allocation sizes derived from `snapshot`.
    sizes: StreamSizes,
}

impl NodeStreamMetadata {
    /// Converts one coherent core observation without granting publication authority.
    /// # Errors
    ///
    /// Returns an error when the observed sizes exceed Windows' signed size domain.
    pub(crate) fn try_from_snapshot(
        snapshot: WindowsNodeMetadata,
        cluster_size: ClusterSize,
    ) -> DriverResult<Self> {
        Ok(Self {
            snapshot,
            sizes: StreamSizes::try_from_ext4(
                snapshot.size(),
                snapshot.allocation_size(),
                cluster_size,
            )?,
        })
    }

    /// Identity bound to this coherent projection.
    pub(crate) const fn node(self) -> NodeId {
        self.snapshot.node()
    }

    /// Complete coherent core metadata represented by this projection.
    pub(crate) const fn snapshot(self) -> WindowsNodeMetadata {
        self.snapshot
    }

    /// Complete native size tuple for this stream state.
    pub(crate) const fn sizes(self) -> StreamSizes {
        self.sizes
    }
}

/// One complete node metadata observation bound to its exact committed epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CommittedNodeStreamMetadata {
    /// Complete coherent inode and Windows projection.
    metadata: NodeStreamMetadata,
    /// Committed epoch from which `metadata` was observed.
    epoch: ext4_core::EpochSequence,
}

impl CommittedNodeStreamMetadata {
    /// Binds one complete observation to the immutable epoch that supplied it.
    pub(crate) const fn new(metadata: NodeStreamMetadata, epoch: ext4_core::EpochSequence) -> Self {
        Self { metadata, epoch }
    }

    /// Identity bound to this committed observation.
    pub(crate) const fn node(self) -> NodeId {
        self.metadata.node()
    }

    /// Complete coherent core metadata represented by this observation.
    pub(crate) const fn snapshot(self) -> WindowsNodeMetadata {
        self.metadata.snapshot()
    }

    /// Complete native size tuple for this observation.
    pub(crate) const fn sizes(self) -> StreamSizes {
        self.metadata.sizes()
    }

    /// Immutable committed epoch that owns this observation.
    pub(crate) const fn epoch(self) -> ext4_core::EpochSequence {
        self.epoch
    }
}

/// Transaction-local stream identity whose query metadata remains hidden until commit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StagedNodeStreamMetadata {
    /// Inode identity allocated by the transaction.
    pub(super) node: NodeId,
    /// Allocation generation produced by the same staging operation.
    pub(super) generation: ext4_core::InodeGeneration,
    /// Native sizes used for cache and mapped-section admission before acceptance.
    pub(super) sizes: StreamSizes,
}

impl StagedNodeStreamMetadata {
    /// Converts transaction-local metadata while keeping it unqueryable until commit.
    /// # Errors
    ///
    /// Returns an error when the observed sizes exceed Windows' signed size domain.
    pub(crate) fn try_from_staged_snapshot(
        snapshot: WindowsNodeMetadata,
        cluster_size: ClusterSize,
    ) -> DriverResult<Self> {
        Ok(Self {
            node: snapshot.node(),
            generation: snapshot.allocation_generation(),
            sizes: StreamSizes::try_from_ext4(
                snapshot.size(),
                snapshot.allocation_size(),
                cluster_size,
            )?,
        })
    }

    /// Identity bound to this coherent projection.
    pub(crate) const fn node(self) -> NodeId {
        self.node
    }

    /// Complete native size tuple for this stream state.
    pub(crate) const fn sizes(self) -> StreamSizes {
        self.sizes
    }
}

/// Metadata converted from the reserved mutation before admitting native size gates.
///
/// Preparation does not snapshot FCB addresses: publication resolves inode identities under the
/// ledger guard after epoch visibility. Future opens initialize from that current epoch.
#[derive(Debug)]
pub(crate) struct StreamMetadataUpdates {
    /// One final metadata projection per live inode changed by the reserved mutation.
    pub(super) nodes: DriverVec<NodeStreamMetadata>,
    /// Freed inode allocations whose current stream bindings must end at epoch visibility.
    pub(super) retired: DriverVec<InodeId>,
}

impl StreamMetadataUpdates {
    /// Prepares all conversions and storage before the first lower write.
    /// # Errors
    ///
    /// Returns an error on allocation failure or a size outside the Windows domain.
    pub(crate) fn try_new(
        snapshots: &[ext4_core::NodeMetadataUpdate],
        cluster_size: ClusterSize,
        source: crate::metadata::AttributeSource,
    ) -> DriverResult<Self> {
        let retired_count = snapshots
            .iter()
            .filter(|snapshot| matches!(snapshot, ext4_core::NodeMetadataUpdate::Retired { .. }))
            .count();
        let live_count = snapshots
            .iter()
            .filter(|snapshot| matches!(snapshot, ext4_core::NodeMetadataUpdate::Live { .. }))
            .count();
        let mut nodes = DriverVec::try_with_capacity(live_count)?;
        let mut retired = DriverVec::try_with_capacity(retired_count)?;
        for snapshot in snapshots {
            match snapshot {
                ext4_core::NodeMetadataUpdate::Live { metadata, xattrs } => {
                    nodes.try_push(NodeStreamMetadata::try_from_snapshot(
                        WindowsNodeMetadata::from_ext4(*metadata, xattrs, source)?,
                        cluster_size,
                    )?)?;
                }
                ext4_core::NodeMetadataUpdate::Retired { inode } => retired.try_push(*inode)?,
            }
        }
        Ok(Self { nodes, retired })
    }
}

/// Machine-readable progress when Windows stream projection cannot finish after ext4 commit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StreamProjectionFailure {
    /// First exact failure in publication order.
    pub(super) error: DriverError,
    /// Number of live native stream headers that reached the new epoch.
    pub(super) published_streams: usize,
    /// Number of update records not yet examined after a pre-header-commit failure.
    pub(super) unexamined_updates: usize,
}

impl StreamProjectionFailure {
    /// Separates the exact failure from the progress needed for reconciliation.
    pub(crate) const fn into_parts(self) -> (DriverError, usize, usize) {
        (self.error, self.published_streams, self.unexamined_updates)
    }
}

/// Result of projecting an accepted ext4 epoch into every live Windows stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StreamProjectionOutcome {
    /// Every live stream header and present Cache Manager map accepted the new epoch.
    Complete,
    /// Native publication made the explicitly recorded progress before terminal failure.
    Incomplete(StreamProjectionFailure),
}

/// One FILE_OBJECT admitted to a stream and to the link that it selected.
#[derive(Debug)]
pub(crate) struct AdmittedShare {
    /// User-handle count after this claim was recorded.
    pub(crate) open_count: NonZeroU32,
    /// Selected link and its active-open obligation, transferred to the prepared handle.
    pub(crate) location: OpenedLocationLease,
    /// Rolls the recorded share back even when handle preparation has consumed `location`.
    pub(crate) link: LinkLease,
}

/// Mutable FCB lifecycle state owned exclusively by `FileControlBlockLedger`.
pub(super) struct FileControlBlockOpenState {
    /// A committed Windows allocation request requires reconciliation on final active cleanup.
    /// Foreign ext4 preallocation has no Windows lifetime obligation.
    pub(super) allocation_reserved: bool,
    /// Raw payload initialization retained independently of ext4 unwritten visibility beyond EOF.
    pub(super) paging_storage: Option<ext4_core::ContiguousFileStorage>,
    /// Handle-owned protection is mutually exclusive with a retained physical relocation.
    pub(super) cluster_mobility: ClusterMobility,
    /// Active FILE_OBJECT opens and their separate native sharing constraints.
    pub(super) shares: FileObjectShares,
    /// Subset of active shares whose attached CCB is qualified, never provisional or cached.
    ready_retained_shares: u32,
    /// Explicit stream lifetime across handle and cache/mapping residency domains.
    pub(super) lifetime: StreamLifetimeState,
    /// Current selected-link identities, interned while the ledger resource is held.
    pub(super) locations: OpenedLocations,
}

impl FileControlBlockOpenState {
    /// Creates empty share accounting for the first FILE_OBJECT reference.
    pub(super) const fn new() -> Self {
        Self {
            allocation_reserved: false,
            paging_storage: None,
            cluster_mobility: ClusterMobility::Movable,
            shares: FileObjectShares::new(),
            ready_retained_shares: 0,
            lifetime: StreamLifetimeState::OpenHandles {
                handles: NonZeroU32::MIN,
                deferred_leases: 0,
            },
            locations: OpenedLocations::new(),
        }
    }

    /// Paging-file storage belongs to the Memory Manager's fixed-map lifetime.
    pub(super) fn allocation_release_needed(&self) -> bool {
        self.allocation_reserved
            && self.paging_storage.is_none()
            && self.shares.active_handle_count() == 0
    }

    /// Keeps the share set stable during the journaled removal.
    /// # Errors
    /// Returns DeletePending until a claimed unlink publishes or aborts.
    pub(super) fn require_new_share_admission(&self) -> DriverResult<()> {
        if self.locations.removing_retained_link() {
            return Err(DriverError::DeletePending);
        }
        Ok(())
    }

    /// Selects the opened link, checks existing-node operation access against it, then admits the
    /// FILE_OBJECT share claim on that link and the stream together.
    /// # Errors
    /// An existing handle excludes a reserve-filter open. The link can await deletion or fail to
    /// allocate. Operation or handle sharing can conflict, and the active-handle count can be
    /// exhausted. Claimed POSIX cleanup also seals the stream before either native preflight.
    /// Every failure leaves both sharing records unchanged.
    pub(super) fn record_share_access(
        &mut self,
        claim: ShareClaim<'_>,
        share_check: FileControlBlockShareCheck,
    ) -> DriverResult<AdmittedShare> {
        self.require_new_share_admission()?;
        if let FileControlBlockShareCheck::ExistingNode(policy) = share_check
            && matches!(policy.oplock_policy, OplockCreatePolicy::ReserveFilter)
            && self.shares.active_handle_count() != 0
        {
            return Err(DriverError::OplockNotGranted);
        }
        let location = self.locations.acquire(claim.location)?;
        let link = location.pin_link()?;
        if let FileControlBlockShareCheck::ExistingNode(policy) = share_check {
            link.with_delete_sharing(|sharing| {
                self.shares.check_operation(
                    claim.file,
                    policy.operation_access,
                    claim.sharing,
                    sharing,
                )
            })?;
        }
        let open_count = link.with_delete_sharing(|sharing| {
            self.shares
                .open(claim.file, claim.access, claim.sharing, sharing)
        })?;
        Ok(AdmittedShare {
            open_count,
            location,
            link,
        })
    }

    /// A prepared share becomes ready only once its qualified CCB has been attached.
    pub(super) fn publish_retained_share_attachment(&mut self) {
        self.ready_retained_shares = self
            .ready_retained_shares
            .checked_add(1)
            .filter(|ready| *ready <= self.shares.active_handle_count())
            .unwrap_or_else(|| {
                KernelWideInconsistency::file_object_lifecycle_corruption().bugcheck()
            });
    }

    /// Only qualified attached shares may remain; an uncleaned provisional share is not ready.
    pub(super) const fn retained_cohort_ready(&self) -> bool {
        self.shares
            .all_ready_for_retained_unlink(self.ready_retained_shares)
    }

    /// Removes the exact attached entitlement or an unqualified/unpublished share.
    pub(super) fn retire_retained_share(&mut self, share: RetainedShareClass) {
        if share == RetainedShareClass::Stream {
            self.ready_retained_shares =
                self.ready_retained_shares
                    .checked_sub(1)
                    .unwrap_or_else(|| {
                        KernelWideInconsistency::file_object_lifecycle_corruption().bugcheck()
                    });
        }
    }

    /// Consumes one FILE_OBJECT's unique active-open cleanup obligation.
    pub(super) fn remove_share_access(
        &mut self,
        file_object: KernelFileObject,
        release: HandleRelease,
        retained_share: RetainedShareClass,
        link: &LinkLease,
    ) {
        self.cluster_mobility.cleanup(file_object);
        self.retire_retained_share(retained_share);
        link.with_delete_sharing(|sharing| self.shares.cleanup(file_object, release, sharing));
    }

    /// Returns whether one active handle still owns share-access authority for this stream.
    pub(super) const fn has_active_handle(&self) -> bool {
        self.shares.active_handle_count() != 0
    }

    /// Returns whether lock-time cache draining has removed every non-handle resident.
    pub(super) const fn volume_lock_ready(&self) -> bool {
        matches!(
            self.lifetime,
            StreamLifetimeState::OpenHandles {
                deferred_leases: 0,
                ..
            }
        )
    }

    /// Computes one additional FILE_OBJECT reference without mutating state.
    /// # Errors
    ///
    /// Returns an error when the FCB open-reference counter cannot be incremented.
    pub(super) fn next_file_object_reference(&self) -> DriverResult<StreamLifetimeState> {
        self.lifetime.with_additional_handle()
    }

    /// Acquires one explicit lease for work that must outlive the ledger guard.
    /// # Errors
    ///
    /// Returns insufficient resources when the finite lease count is exhausted.
    pub(super) fn acquire_deferred_lease(&mut self) -> DriverResult<()> {
        self.lifetime = self.lifetime.with_additional_deferred_lease()?;
        Ok(())
    }

    /// Makes a previously observed native resident eligible for one actor-owned recheck pass.
    pub(super) fn mark_native_residency_recheck_due(&mut self) -> bool {
        let (lifetime, changed) = self.lifetime.with_due_native_residency_recheck();
        self.lifetime = lifetime;
        changed
    }

    /// Acquires one explicit lease for a due native-residency observation.
    ///
    /// Counter exhaustion leaves the due obligation intact so a later actor pass can retry after
    /// another deferred operation releases its lease.
    pub(super) fn try_acquire_native_residency_recheck(&mut self) -> bool {
        let (lifetime, acquired) = self.lifetime.with_native_residency_recheck_lease();
        self.lifetime = lifetime;
        acquired
    }

    /// Returns whether the stream requires delayed native-residency maintenance.
    pub(super) const fn native_residency_recheck_pending(&self) -> bool {
        self.lifetime.native_residency_recheck_pending()
    }
}

/// Actor-owned progress of one native cache/section residency observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NativeResidencyRecheck {
    /// The last observation found a native resident; wait before polling Cc/MM again.
    Waiting,
    /// The shared delayed-close timer fired and one fresh observation is due.
    Due,
}

/// Lifetime of one inode stream independent of any particular handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StreamLifetimeState {
    /// At least one FILE_OBJECT owns the stream; native residents may coexist.
    OpenHandles {
        /// Exact number of FILE_OBJECT close obligations.
        handles: NonZeroU32,
        /// Oplock continuations, paging operations, or workers retaining the stream.
        deferred_leases: u32,
    },
    /// No FILE_OBJECT or native section remains, but explicit work retains the stream.
    DeferredOnly {
        /// Nonzero worker/oplock/paging lease count.
        deferred_leases: NonZeroU32,
    },
    /// No FILE_OBJECT remains, but a native cache map or section still retains the stream.
    NativeResident {
        /// Explicit worker/oplock/paging leases that coexist with native residency.
        deferred_leases: u32,
        /// Delayed-close polling progress owned by the volume reactor actor.
        recheck: NativeResidencyRecheck,
    },
    /// No handle or resident lease remains and the ledger may destroy the stream.
    Reclaimable,
}

impl StreamLifetimeState {
    /// Computes the state after admitting one additional FILE_OBJECT.
    /// # Errors
    ///
    /// Returns too-many-open-references without consuming the existing state on counter overflow.
    pub(super) fn with_additional_handle(self) -> DriverResult<Self> {
        match self {
            Self::OpenHandles {
                handles,
                deferred_leases,
            } => Ok(Self::OpenHandles {
                handles: handles
                    .get()
                    .checked_add(1)
                    .and_then(NonZeroU32::new)
                    .ok_or(DriverError::TooManyOpenReferences)?,
                deferred_leases,
            }),
            Self::DeferredOnly { deferred_leases } => Ok(Self::OpenHandles {
                handles: NonZeroU32::MIN,
                deferred_leases: deferred_leases.get(),
            }),
            Self::NativeResident {
                deferred_leases, ..
            } => Ok(Self::OpenHandles {
                handles: NonZeroU32::MIN,
                deferred_leases,
            }),
            Self::Reclaimable => {
                KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
            }
        }
    }

    /// Computes the state after one FILE_OBJECT close from a fresh native residency observation.
    pub(super) fn without_handle(self, native_resident: bool) -> Self {
        match self {
            Self::OpenHandles {
                handles,
                deferred_leases,
            } if handles.get() > 1 => Self::OpenHandles {
                handles: NonZeroU32::new(handles.get() - 1).unwrap_or_else(|| {
                    KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
                }),
                deferred_leases,
            },
            Self::OpenHandles {
                handles,
                deferred_leases,
            } if handles == NonZeroU32::MIN => {
                if native_resident {
                    Self::NativeResident {
                        deferred_leases,
                        recheck: NativeResidencyRecheck::Waiting,
                    }
                } else if let Some(deferred_leases) = NonZeroU32::new(deferred_leases) {
                    Self::DeferredOnly { deferred_leases }
                } else {
                    Self::Reclaimable
                }
            }
            Self::OpenHandles { .. }
            | Self::DeferredOnly { .. }
            | Self::NativeResident { .. }
            | Self::Reclaimable => {
                KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
            }
        }
    }

    /// Adds one non-handle lease without changing handle or native residency authority.
    /// # Errors
    ///
    /// Returns insufficient resources when the finite lease count is exhausted.
    pub(super) fn with_additional_deferred_lease(self) -> DriverResult<Self> {
        match self {
            Self::OpenHandles {
                handles,
                deferred_leases,
            } => Ok(Self::OpenHandles {
                handles,
                deferred_leases: deferred_leases
                    .checked_add(1)
                    .ok_or(DriverError::InsufficientResources)?,
            }),
            Self::DeferredOnly { deferred_leases } => Ok(Self::DeferredOnly {
                deferred_leases: deferred_leases
                    .get()
                    .checked_add(1)
                    .and_then(NonZeroU32::new)
                    .ok_or(DriverError::InsufficientResources)?,
            }),
            Self::NativeResident {
                deferred_leases,
                recheck,
            } => Ok(Self::NativeResident {
                deferred_leases: deferred_leases
                    .checked_add(1)
                    .ok_or(DriverError::InsufficientResources)?,
                recheck,
            }),
            Self::Reclaimable => {
                KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
            }
        }
    }

    /// Removes one non-handle lease and selects reclamation only after native residency drains.
    pub(super) fn without_deferred_lease(self, native_resident: bool) -> Self {
        match self {
            Self::OpenHandles {
                handles,
                deferred_leases,
            } if deferred_leases != 0 => Self::OpenHandles {
                handles,
                deferred_leases: deferred_leases.checked_sub(1).unwrap_or_else(|| {
                    KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
                }),
            },
            Self::DeferredOnly { deferred_leases } => {
                let remaining = deferred_leases.get() - 1;
                if native_resident {
                    Self::NativeResident {
                        deferred_leases: remaining,
                        recheck: NativeResidencyRecheck::Waiting,
                    }
                } else if let Some(deferred_leases) = NonZeroU32::new(remaining) {
                    Self::DeferredOnly { deferred_leases }
                } else {
                    Self::Reclaimable
                }
            }
            Self::NativeResident {
                deferred_leases,
                recheck: _,
            } if deferred_leases != 0 => {
                let remaining = deferred_leases.checked_sub(1).unwrap_or_else(|| {
                    KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
                });
                if native_resident {
                    Self::NativeResident {
                        deferred_leases: remaining,
                        recheck: NativeResidencyRecheck::Waiting,
                    }
                } else if let Some(deferred_leases) = NonZeroU32::new(remaining) {
                    Self::DeferredOnly { deferred_leases }
                } else {
                    Self::Reclaimable
                }
            }
            Self::OpenHandles { .. } | Self::NativeResident { .. } | Self::Reclaimable => {
                KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
            }
        }
    }

    /// Makes one waiting native resident eligible for a new Cc/MM observation.
    pub(super) const fn with_due_native_residency_recheck(self) -> (Self, bool) {
        match self {
            Self::NativeResident {
                deferred_leases,
                recheck: NativeResidencyRecheck::Waiting,
            } => (
                Self::NativeResident {
                    deferred_leases,
                    recheck: NativeResidencyRecheck::Due,
                },
                true,
            ),
            Self::OpenHandles { .. }
            | Self::DeferredOnly { .. }
            | Self::NativeResident { .. }
            | Self::Reclaimable => (self, false),
        }
    }

    /// Adds the lease that pins one FCB while its due Cc/MM observation runs outside the ledger.
    pub(super) const fn with_native_residency_recheck_lease(self) -> (Self, bool) {
        match self {
            Self::NativeResident {
                deferred_leases,
                recheck: NativeResidencyRecheck::Due,
            } => match deferred_leases.checked_add(1) {
                Some(deferred_leases) => (
                    Self::NativeResident {
                        deferred_leases,
                        recheck: NativeResidencyRecheck::Waiting,
                    },
                    true,
                ),
                None => (self, false),
            },
            Self::OpenHandles { .. }
            | Self::DeferredOnly { .. }
            | Self::NativeResident { .. }
            | Self::Reclaimable => (self, false),
        }
    }

    /// Returns whether native cache/section residency still owns delayed-close maintenance.
    pub(super) const fn native_residency_recheck_pending(self) -> bool {
        matches!(self, Self::NativeResident { .. })
    }
}

/// Opaque FsRtl byte-range lock state owned by one FCB.
///
/// FsRtl synchronizes concurrent access to this state internally. `UnsafeCell` only permits the
/// native routines to mutate their opaque storage through the FCB's shared reference; it does not
/// expose Rust-side mutable access.
struct FileByteRangeLocks {
    /// Native lock package storage, initialized exactly once for this FCB.
    #[cfg(not(test))]
    native: UnsafeCell<wdk_sys::FILE_LOCK>,
}

/// Signed native range passed to FsRtl after file-position resolution.
#[cfg_attr(
    test,
    expect(
        dead_code,
        reason = "native FsRtl byte-range checks are compiled out in unit tests"
    )
)]
pub(super) struct NativeFileByteRange {
    /// Non-negative starting byte.
    start: LARGE_INTEGER,
    /// Non-negative range length.
    length: LARGE_INTEGER,
}

impl NativeFileByteRange {
    /// Converts a core file range to the signed Windows lock domain.
    /// # Errors
    ///
    /// Returns an error when either endpoint exceeds the signed Windows file-offset range.
    pub(super) fn new(start: FileOffset, length: usize) -> DriverResult<Self> {
        let end = start.checked_add_len(length)?;
        let _end = i64::try_from(end.bytes()).map_err(|_| DriverError::InvalidParameter)?;
        Ok(Self {
            start: LARGE_INTEGER {
                QuadPart: i64::try_from(start.bytes())
                    .map_err(|_| DriverError::InvalidParameter)?,
            },
            length: LARGE_INTEGER {
                QuadPart: i64::try_from(length).map_err(|_| DriverError::InvalidParameter)?,
            },
        })
    }
}

impl FileByteRangeLocks {
    /// Initializes FsRtl state for a newly allocated FCB.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the FsRtl FILE_LOCK is initialized in place in storage the new FCB owns"
        )
    )]
    fn new() -> Self {
        #[cfg(not(test))]
        {
            let locks = Self {
                native: UnsafeCell::new(wdk_sys::FILE_LOCK::default()),
            };
            unsafe {
                // SAFETY: `native` points to uninitialized FILE_LOCK storage
                // owned exclusively by this newly created FCB.
                ffi::FsRtlInitializeFileLock(
                    locks.native.get(),
                    Some(crate::irp::ext4win_complete_file_lock),
                    None,
                );
            }
            locks
        }
        #[cfg(test)]
        {
            Self {}
        }
    }

    /// Returns the stable FCB-owned FILE_LOCK address bound into the native stream header.
    fn native_pointer(&self) -> NonNull<wdk_sys::FILE_LOCK> {
        #[cfg(not(test))]
        {
            // `UnsafeCell::get` is non-null and the enclosing FCB is already in stable storage.
            NonNull::new(self.native.get()).unwrap_or_else(|| {
                KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
            })
        }
        #[cfg(test)]
        {
            NonNull::dangling()
        }
    }

    /// Checks one resolved read range against this FCB's byte-range locks.
    /// # Errors
    ///
    /// Returns an error when the resolved range cannot be represented by FsRtl.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "read admission calls FsRtl byte-range checks with the native lock state and the raw FILE_OBJECT and requestor"
        )
    )]
    fn permits_read(
        &self,
        requestor: RequestorProcess,
        file_object: KernelFileObject,
        start: FileOffset,
        length: usize,
        key: ByteRangeLockKey,
    ) -> DriverResult<bool> {
        let range = NativeFileByteRange::new(start, length)?;
        #[cfg(not(test))]
        {
            let mut range = range;
            Ok(unsafe {
                // SAFETY: FsRtl receives initialized lock state, checked signed
                // range values, the live FILE_OBJECT, and the IRP requestor.
                ffi::FsRtlFastCheckLockForRead(
                    self.native.get(),
                    core::ptr::addr_of_mut!(range.start),
                    core::ptr::addr_of_mut!(range.length),
                    key.as_ulong(),
                    file_object.as_ptr(),
                    requestor.as_ptr(),
                ) != 0
            })
        }
        #[cfg(test)]
        {
            let _requestor = requestor;
            let _file_object = file_object;
            let _key = key;
            let _range = range;
            Ok(true)
        }
    }

    /// Checks one resolved write range against this FCB's byte-range locks.
    /// # Errors
    ///
    /// Returns an error when the resolved range cannot be represented by FsRtl.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "write admission calls FsRtl byte-range checks with the native lock state and the raw FILE_OBJECT and requestor"
        )
    )]
    fn permits_write(
        &self,
        requestor: RequestorProcess,
        file_object: KernelFileObject,
        start: FileOffset,
        length: usize,
        key: ByteRangeLockKey,
    ) -> DriverResult<bool> {
        let range = NativeFileByteRange::new(start, length)?;
        #[cfg(not(test))]
        {
            let mut range = range;
            Ok(unsafe {
                // SAFETY: FsRtl receives initialized lock state, checked signed
                // range values, the live FILE_OBJECT, and the IRP requestor.
                ffi::FsRtlFastCheckLockForWrite(
                    self.native.get(),
                    core::ptr::addr_of_mut!(range.start),
                    core::ptr::addr_of_mut!(range.length),
                    key.as_ulong(),
                    file_object.as_ptr().cast::<c_void>(),
                    requestor.as_ptr(),
                ) != 0
            })
        }
        #[cfg(test)]
        {
            let _requestor = requestor;
            let _file_object = file_object;
            let _key = key;
            let _range = range;
            Ok(true)
        }
    }
}

impl Drop for FileByteRangeLocks {
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the FsRtl FILE_LOCK is uninitialized through its native routine when the FCB is destroyed"
        )
    )]
    fn drop(&mut self) {
        #[cfg(not(test))]
        unsafe {
            // SAFETY: This FCB initialized `native` once and cannot be
            // dropped until its final FILE_OBJECT reference is released.
            ffi::FsRtlUninitializeFileLock(self.native.get());
        }
    }
}

impl fmt::Debug for FileByteRangeLocks {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileByteRangeLocks(..)")
    }
}
