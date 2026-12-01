//! Shared stream registry, share-access accounting, and child-creation admission.

use super::*;

/// Pinned FCB ownership and its inode and address indexes.
mod registry;
/// Executive resource that serializes ledger access.
mod resource;
/// Section exclusion and durable stream projection.
mod sections;
pub(crate) use sections::{
    PreparedStreamDeletion, PreparedStreamPublication, PreparedStreamSizeChange,
    PreparedStreamSizeChanges, PreparedStreamWriteOpen, StreamDeletionLease,
    StreamPublicationPreparation, StreamSizeChangeLease, StreamSizeChangePlan,
    StreamWriteOpenLease,
};

use registry::FcbRegistry;
use resource::FileControlBlockLedgerLock;

/// Admission condition for the retained-stream snapshot.
#[derive(Clone, Copy, Eq, PartialEq)]
enum StreamCacheSnapshotPurpose {
    /// Exclusive lock requires all user handles to have cleaned up.
    VolumeLock,
    /// Terminal close writes back caches while handles remain open.
    CloseWriteback,
}

/// VCB-owned FCB table and share accounting protected by one concrete executive resource.
pub(super) struct FileControlBlockLedger {
    /// Mutable ledger state reachable only while `lock` is held.
    pub(super) table: UnsafeCell<FcbRegistry>,
    /// Node-keyed mutation reservations that remain authoritative without a resident FCB.
    oplock_mutations: UnsafeCell<DriverVec<OplockMutationEntry>>,
    /// Stable-address executive resource for every table/share/reference transition.
    lock: FileControlBlockLedgerLock,
}

/// One node-keyed oplock mutation reservation entry owned by the ledger resource.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct OplockMutationEntry {
    /// Namespace node whose new oplock grants are prohibited.
    node: NodeId,
    /// Number of active mutation authorities for the same node.
    count: NonZeroU32,
}

/// Ledger-owned retention shared by the narrow stream authorities that may outlive its resource.
#[derive(Debug)]
struct DeferredStreamLease {
    /// Ledger that granted and must release this lease.
    owner: NonNull<FileControlBlockLedger>,
    /// Exact FCB retained by the ledger-owned deferred lease count.
    fcb: NonNull<FileControlBlock>,
}

/// Node-kind constraint established before a deferred stream lease can inspect native sections.
#[derive(Clone, Copy, Debug)]
enum DeferredStreamTarget {
    /// Paging I/O is valid only for a regular-file stream.
    RegularFile,
    /// Cache-map lifetime applies to any namespace-node FILE_OBJECT.
    Node,
}

/// One regular-file stream retained independently from a user-handle CCB for paging I/O.
#[derive(Debug)]
pub(crate) struct PagingStreamLease {
    /// Sole retention authority for this paging operation.
    retained: DeferredStreamLease,
    /// FILE_OBJECT whose FsContext and shared section identity granted this lease.
    file_object: KernelFileObject,
}

/// Node reached through a namespace link that has an active handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OpenNamespaceLink {
    /// Inode opened through the link.
    pub(crate) node: NodeId,
    /// Directory that contains the link.
    pub(crate) parent: DirectoryNodeId,
}

/// One node stream retained across an FsRtl oplock operation.
#[derive(Debug)]
pub(crate) struct OplockStreamLease {
    /// Sole retention authority spanning synchronous reservation/backout or an asynchronous break.
    retained: DeferredStreamLease,
}

/// One stream mutation authority that prevents new oplock grants until terminal release.
#[derive(Debug)]
pub(crate) struct OplockMutationLease {
    /// Ledger that owns the node-keyed reservation.
    owner: NonNull<FileControlBlockLedger>,
    /// Exact node whose reservation must be released.
    node: NodeId,
}

impl OplockMutationLease {
    /// Whether this operation is the sole mutation that can authorize an atomic create grant.
    #[expect(
        unsafe_code,
        reason = "the live lease retains its owning mounted ledger"
    )]
    pub(crate) fn is_exclusive(&self) -> bool {
        let owner = unsafe {
            // SAFETY: This lease's mounted operation retains the ledger through release.
            self.owner.as_ref()
        };
        let _guard = owner.lock.acquire();
        let mutations = unsafe {
            // SAFETY: The ledger resource protects the node reservation registry.
            &*owner.oplock_mutations.get()
        };
        mutations
            .iter()
            .any(|entry| entry.node == self.node && entry.count == NonZeroU32::MIN)
    }

    /// Whether this grant exclusion covers the exact stream being checked or mutated.
    pub(crate) fn covers_node(&self, node: NodeId) -> bool {
        self.node == node
    }
}

impl OplockStreamLease {
    /// Reports whether this lease retains the exact provisional create claim's FCB.
    pub(crate) fn identifies(&self, fcb: NonNull<FileControlBlock>) -> bool {
        self.retained.fcb == fcb
    }

    /// Returns the retained stream boundary containing the FsRtl oplock package.
    #[expect(
        unsafe_code,
        reason = "the deferred ledger lease retains the exact FCB behind this raw stable identity"
    )]
    pub(crate) fn stream_context(&self) -> &NodeStream {
        let fcb = unsafe {
            // SAFETY: This deferred lease prevents ledger removal of the exact retained FCB.
            self.retained.fcb.as_ref()
        };
        &fcb.stream_context
    }
}

impl Drop for OplockMutationLease {
    #[expect(
        unsafe_code,
        reason = "the node reservation is released in the ledger reached through the raw owner pointer the mounted operation keeps live"
    )]
    fn drop(&mut self) {
        let owner = unsafe {
            // SAFETY: The mounted operation retains the VCB and its ledger through lease release.
            self.owner.as_ref()
        };
        owner.release_oplock_mutation(self.node);
    }
}

/// One shared stream cache retained while a PASSIVE_LEVEL worker calls Cc/MM outside the actor.
#[derive(Debug)]
pub(crate) struct StreamCacheLease {
    /// Sole retention authority for shared cache flush/purge work.
    retained: DeferredStreamLease,
}

/// Setup admission retains its exact FCB even before a create attaches its FILE_OBJECT.
#[derive(Debug)]
pub(crate) struct PagingFileSetupLease {
    /// Drops native reservation before releasing the deferred stream owner below.
    native: crate::kernel::paging_file::PagingFileReservation,
    /// Explicit nonpaged FCB lifetime through activation, abort, or checkpoint failure.
    stream: StreamCacheLease,
}

impl PagingFileSetupLease {
    /// Borrows the old active map's core initialization observation under the ledger resource.
    pub(crate) fn storage(&self) -> Option<ext4_core::ContiguousFileStorage> {
        self.stream.stream().paging_storage()
    }
    /// Returns the fixed old prefix whose direct paging I/O remains admitted during extension.
    pub(crate) const fn claim(&self) -> crate::kernel::paging_file::PagingFileClaim {
        self.native.claim()
    }

    /// Identifies the retained regular-file inode for initialization transactions.
    /// # Errors
    /// Returns an invariant violation if the retained setup identity is not a regular file.
    pub(crate) fn file(&self) -> DriverResult<ext4_core::FileNodeId> {
        match self.stream.stream().node {
            NodeId::File(file) => Ok(file),
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Consumes setup after home durability has established the complete initialized prefix.
    /// # Errors
    /// Returns invalid geometry or revoked native admission without widening the old map.
    pub(crate) fn activate(
        self,
        storage: ext4_core::ContiguousFileStorage,
        route: crate::kernel::storage::MountedStorageRoute,
    ) -> DriverResult<()> {
        self.native.activate(
            storage,
            route.filesystem_control_device(),
            route.filesystem_sector_size(),
        )?;
        self.stream.stream().publish_paging_storage(storage);
        Ok(())
    }
}

/// One FILE_OBJECT cache identity retained while a PASSIVE_LEVEL worker calls Cc/MM.
#[derive(Debug)]
pub(crate) struct FileObjectCacheLease {
    /// Attenuated shared-stream authority used by every cache operation.
    stream: StreamCacheLease,
    /// FILE_OBJECT whose private cache map participates in the operation.
    file_object: KernelFileObject,
}

/// Preallocated volume-lock cache drain whose leases cover every current namespace stream.
#[derive(Debug)]
pub(crate) struct PreparedStreamCacheDrain {
    /// Exact ledger whose streams were captured by this plan.
    owner: NonNull<FileControlBlockLedger>,
    /// Remaining shared streams; each lease is consumed by exactly one cache work item.
    remaining: DriverVec<StreamCacheLease>,
    /// Number of native drain calls that returned success to the actor.
    completed: usize,
    /// Immutable number of streams captured before the lock transition was published.
    total: usize,
}

impl PreparedStreamCacheDrain {
    /// Selects one shared stream for coherency flush/purge.
    pub(crate) fn next(&mut self) -> Option<VolumeLockStreamDrainLease> {
        self.remaining
            .pop()
            .map(|stream| VolumeLockStreamDrainLease { stream })
    }

    /// Consumes one successful native drain result.
    /// # Errors
    ///
    /// Returns an invariant error if the result belongs to another ledger or exceeds the captured
    /// stream count.
    pub(crate) fn record_completion(
        &mut self,
        completed: CompletedVolumeLockStreamDrain,
    ) -> DriverResult<()> {
        if completed.owner() != self.owner || self.completed >= self.total {
            return Err(DriverError::InternalInvariantViolation);
        }
        self.completed = self
            .completed
            .checked_add(1)
            .ok_or(DriverError::InternalInvariantViolation)?;
        drop(completed);
        Ok(())
    }

    /// Converts an exhausted plan into authority for the final ledger readiness check.
    /// # Errors
    ///
    /// Returns an invariant error unless every captured stream completed its native drain.
    pub(crate) fn into_completed(self) -> DriverResult<CompletedStreamCacheDrain> {
        if !self.remaining.is_empty() || self.completed != self.total {
            return Err(DriverError::InternalInvariantViolation);
        }
        Ok(CompletedStreamCacheDrain { owner: self.owner })
    }
}

/// One stream selected from a volume-lock drain plan but not yet accepted by Cc/MM.
#[derive(Debug)]
pub(crate) struct VolumeLockStreamDrainLease {
    /// Shared-stream retention spanning the native call.
    stream: StreamCacheLease,
}

impl VolumeLockStreamDrainLease {
    /// Executes the native cache and section drain, returning success authority to the actor.
    /// # Errors
    ///
    /// Returns the exact cache failure or mapped-section conflict status.
    pub(crate) fn execute(self) -> DriverResult<CompletedVolumeLockStreamDrain> {
        self.stream.drain_for_volume_lock()?;
        Ok(CompletedVolumeLockStreamDrain {
            stream: self.stream,
        })
    }
}

/// Successful native drain for one stream, still retained until the actor records it.
#[derive(Debug)]
pub(crate) struct CompletedVolumeLockStreamDrain {
    /// Lease proving which captured ledger accepted the drain.
    stream: StreamCacheLease,
}

impl CompletedVolumeLockStreamDrain {
    /// Returns the ledger identity carried by the retained stream.
    fn owner(&self) -> NonNull<FileControlBlockLedger> {
        self.stream.retained.owner
    }
}

/// Authority proving every stream captured for one volume lock completed its native drain.
#[derive(Debug)]
pub(crate) struct CompletedStreamCacheDrain {
    /// Exact ledger for which completion was established.
    owner: NonNull<FileControlBlockLedger>,
}

/// Regular-file retention before any potentially blocking verity coherence work.
#[derive(Debug)]
pub(crate) struct StreamVerityLease {
    /// Retains stream allocation independently from the requesting handle.
    stream: StreamCacheLease,
    /// Hashing may address only this file.
    node: ext4_core::FileNodeId,
}

/// Ledger-owned movement admission; the enclosing stream lease retains this exact FCB.
#[derive(Debug)]
struct ClusterMoveLease {
    /// Sole protection/movement state owner.
    owner: NonNull<FileControlBlockLedger>,
    /// Stable stream whose relocation admission must be consumed on release.
    fcb: NonNull<FileControlBlock>,
}

impl Drop for ClusterMoveLease {
    #[expect(
        unsafe_code,
        reason = "the cluster-move permit is returned to UnsafeCell FCB state through the raw FCB pointer under the ledger's executive resource"
    )]
    fn drop(&mut self) {
        let owner = unsafe {
            // SAFETY: The enclosing stream lease drops after this admission permit.
            self.owner.as_ref()
        };
        let _guard = owner.lock.acquire();
        let table = unsafe {
            // SAFETY: The ledger resource serializes its registry and FCB state.
            &*owner.table.get()
        };
        let mut state = ledger_file_control_block_open_state(table, self.fcb);
        unsafe {
            // SAFETY: Exact FCB retention and the ledger resource grant this state mutation.
            state.as_mut()
        }
        .cluster_mobility
        .finish_move();
    }
}

/// Retained physical-movement admission before blocking cache and section preparation.
#[derive(Debug)]
pub(crate) struct StreamRelocationLease {
    /// Must drop before the stream retention lease.
    admission: ClusterMoveLease,
    /// Retains the stream independently from the target FILE_OBJECT's cleanup.
    stream: StreamCacheLease,
    /// Logical payload identity whose physical map may change.
    node: ext4_core::FileNodeId,
}

impl StreamRelocationLease {
    /// Drains cache and paging before sealing every data-changing native route.
    /// # Errors
    /// Returns mapped-file, scan, storage or exact cache failure before relocation staging.
    pub(crate) fn execute(self) -> DriverResult<PreparedStreamRelocation> {
        let section = self
            .stream
            .stream()
            .stream_context
            .prepare_section_mutation(
                crate::kernel::section::SectionMutationOperation::Relocate,
                crate::kernel::section::PurgeFailurePolicy::WaitForScans,
            )?;
        Ok(PreparedStreamRelocation {
            _section: section,
            _admission: self.admission,
            stream: self.stream,
            node: self.node,
        })
    }
}

/// Frozen stream and movement admission retained until physical-map publication.
#[derive(Debug)]
pub(crate) struct PreparedStreamRelocation {
    /// Release native exclusion before ledger movement admission and stream retention.
    _section: crate::kernel::section::SealedSectionMutation,
    /// Consumes movement admission before the retained stream can disappear.
    _admission: ClusterMoveLease,
    /// Exact retained FCB.
    stream: StreamCacheLease,
    /// Logical identity preserved by relocation.
    node: ext4_core::FileNodeId,
}

impl PreparedStreamRelocation {
    /// Revalidates the captured file against the retained frozen stream.
    pub(crate) fn authorizes(&self, file: ext4_core::FileNodeId) -> bool {
        self.node == file && self.stream.stream().node == NodeId::File(file)
    }
}

impl StreamVerityLease {
    /// Flushes and purges old data, excludes mappings and returns frozen-data authority.
    /// # Errors
    /// Returns mapped-file conflict or exact cache/writeback failure before hashing.
    pub(crate) fn execute(self) -> DriverResult<PreparedStreamVerity> {
        let section = self
            .stream
            .stream()
            .stream_context
            .prepare_section_mutation(
                crate::kernel::section::SectionMutationOperation::EnableVerity,
                crate::kernel::section::PurgeFailurePolicy::WaitForScans,
            )?;
        Ok(PreparedStreamVerity {
            _section: section,
            stream: self.stream,
            node: self.node,
        })
    }
}

/// Frozen data survives resolve retries and is released after committed protection publication.
#[derive(Debug)]
pub(crate) struct PreparedStreamVerity {
    /// Release before stream retention, so no callback can outlive its synchronization allocation.
    _section: crate::kernel::section::SealedSectionMutation,
    /// Keeps the frozen stream alive independently from cleanup of the requesting handle.
    stream: StreamCacheLease,
    /// Exact file whose disk payload may be hashed.
    node: ext4_core::FileNodeId,
}

impl PreparedStreamVerity {
    /// Confirms hashing addresses the retained frozen stream.
    pub(crate) fn authorizes(&self, file: ext4_core::FileNodeId) -> bool {
        self.node == file && self.stream.stream().node == NodeId::File(file)
    }
}

impl Drop for DeferredStreamLease {
    #[expect(
        unsafe_code,
        reason = "the deferred lease releases its FCB entry in the ledger reached through the raw owner pointer"
    )]
    fn drop(&mut self) {
        let owner = unsafe {
            // SAFETY: An FCB cannot outlive its VCB-owned ledger; this lease retains an FCB entry.
            self.owner.as_ref()
        };
        owner.release_deferred_stream_lease(self.fcb);
    }
}

impl PagingStreamLease {
    /// Revalidates the retained allocation before addressing ext4 from a resumed paging request.
    /// # Errors
    ///
    /// Returns file-closed after allocation retirement, or an invariant error for another IRP.
    #[expect(
        unsafe_code,
        reason = "the deferred lease retains the exact FCB and its owning ledger through validation"
    )]
    pub(crate) fn file(&self, file_object: ActiveFileObject<'_>) -> DriverResult<FileNodeId> {
        if file_object.address() != self.file_object {
            return Err(DriverError::InternalInvariantViolation);
        }
        let owner = unsafe {
            // SAFETY: The deferred stream lease retains its owning ledger and exact FCB.
            self.retained.owner.as_ref()
        };
        let _guard = owner.lock.acquire();
        let table = unsafe {
            // SAFETY: The ledger resource serializes current allocation lookup.
            &*owner.table.get()
        };
        match table.current_node(self.retained.fcb)? {
            NodeId::File(file) => Ok(file),
            NodeId::Directory(_) | NodeId::Symlink(_) => {
                Err(DriverError::from(ext4_core::Error::WrongInodeKind))
            }
        }
    }
}

impl StreamCacheLease {
    /// Returns the retained stream after the ledger has released its lifetime resource.
    #[expect(
        unsafe_code,
        reason = "the worker reaches the native stream through the raw FCB pointer that the retained table entry keeps live"
    )]
    fn stream(&self) -> &FileControlBlock {
        unsafe {
            // SAFETY: `retained` keeps this exact table entry alive through the worker call.
            self.retained.fcb.as_ref()
        }
    }

    /// Flushes every dirty page in the shared stream cache.
    /// # Errors
    ///
    /// Returns the exact Cache Manager flush status.
    pub(crate) fn flush(&self) -> DriverResult<()> {
        self.stream().stream_context.flush_cache()
    }

    /// Writes back a retained stream during terminal close.
    /// # Errors
    /// Returns a native writeback or mapped-section conflict.
    pub(crate) fn close_writeback(&self) -> DriverResult<()> {
        self.stream().stream_context.close_cache_writeback()
    }

    /// Flushes and purges the shared cache before direct or size-changing I/O.
    /// # Errors
    ///
    /// Returns the exact Cache Manager coherency status.
    pub(crate) fn purge(
        &self,
        policy: crate::kernel::section::PurgeFailurePolicy,
    ) -> DriverResult<()> {
        self.stream()
            .stream_context
            .coherency_flush_and_purge(policy)
    }

    /// Flushes cached data and releases every unreferenced data or image section before lock.
    /// # Errors
    ///
    /// Returns the exact cache failure or mapped-section conflict status.
    pub(crate) fn drain_for_volume_lock(&self) -> DriverResult<()> {
        self.stream().stream_context.drain_cache_for_volume_lock()
    }
}

impl FileObjectCacheLease {
    /// Executes the MDL protocol while the containing work item retains the suspended IRP.
    /// # Errors
    ///
    /// Returns the Cache Manager status without converting the MDL to a byte-buffer mapping.
    pub(crate) fn mdl(
        &self,
        request: crate::irp::PendingIrpLease<'_>,
        transfer: crate::irp::MdlTransferRequest,
        retrying: bool,
    ) -> DriverResult<usize> {
        let transfer = request.cache_mdl_transfer(transfer)?;
        if transfer.file_object() != self.file_object.as_non_null() {
            return Err(DriverError::InternalInvariantViolation);
        }
        self.stream
            .stream()
            .stream_context
            .cached_mdl(transfer, retrying)
    }
    /// Attenuates this FILE_OBJECT authority to the shared stream cache only.
    pub(crate) fn into_stream(self) -> StreamCacheLease {
        self.stream
    }

    /// Copies a bounded captured read prefix while borrowing its sole completion owner.
    /// # Errors
    /// Rejects another request kind, an excess prefix or a different FILE_OBJECT before native
    /// access, and otherwise returns the exact Cache Manager outcome.
    pub(crate) fn read(
        &self,
        request: crate::irp::PendingIrpLease<'_>,
        offset: i64,
        length: usize,
    ) -> DriverResult<usize> {
        let transfer = request.cache_read_transfer(length)?;
        if transfer.file_object() != self.file_object.as_non_null() {
            return Err(DriverError::InternalInvariantViolation);
        }
        self.stream
            .stream()
            .stream_context
            .cached_read(offset, transfer)
    }

    /// Accepts a bounded captured write prefix while borrowing its sole completion owner.
    /// # Errors
    /// Rejects another request kind, an excess prefix or a different FILE_OBJECT before native
    /// access, and otherwise returns the exact Cache Manager outcome.
    pub(crate) fn write(
        &self,
        request: crate::irp::PendingIrpLease<'_>,
        offset: i64,
        length: usize,
        retrying: bool,
    ) -> DriverResult<()> {
        let transfer = request.cache_write_transfer(length)?;
        if transfer.file_object() != self.file_object.as_non_null() {
            return Err(DriverError::InternalInvariantViolation);
        }
        self.stream
            .stream()
            .stream_context
            .cached_write(offset, transfer, retrying)
    }

    /// Releases this FILE_OBJECT's private cache map.
    /// # Errors
    ///
    /// Rejects a different FILE_OBJECT before native access, or returns the exact Cache Manager status.
    pub(crate) fn uninitialize(&self, file_object: ActiveFileObject<'_>) -> DriverResult<()> {
        if file_object.address() != self.file_object {
            return Err(DriverError::InternalInvariantViolation);
        }
        self.stream
            .stream()
            .stream_context
            .uninitialize_cache_map(file_object)
    }
}

#[expect(
    unsafe_code,
    reason = "the ledger and top-level paging IRP retain every raw identity until operation drop"
)]
// SAFETY: The ledger-owned deferred count retains the FCB and VCB. The FILE_OBJECT is used only
// for identity comparison while the top-level paging IRP remains owned by the same operation.
unsafe impl Send for PagingStreamLease {}

#[expect(
    unsafe_code,
    reason = "the work envelope and deferred lease retain every raw cache identity until completion"
)]
// SAFETY: The worker owns this lease exclusively. Its operation-owned IRP retains FILE_OBJECT and
// buffer mappings, while the ledger count retains the FCB and VCB until the envelope is reclaimed.
unsafe impl Send for StreamCacheLease {}

#[expect(
    unsafe_code,
    reason = "the work envelope and IRP retain the exact FILE_OBJECT cache identity"
)]
// SAFETY: The containing operation-owned IRP retains FILE_OBJECT while the nested stream lease
// retains the FCB and VCB through worker completion.
unsafe impl Send for FileObjectCacheLease {}

#[expect(
    unsafe_code,
    reason = "the FCB table and mutation registry are UnsafeCell state serialized by the ledger's executive resource rather than a Rust lock"
)]
// SAFETY: Every production and test access to `table`, `oplock_mutations`, and an FCB's
// ledger-owned mutable fields is serialized by `lock`; no collection reference escapes the guard.
unsafe impl Sync for FileControlBlockLedger {}

impl fmt::Debug for FileControlBlockLedger {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileControlBlockLedger(..)")
    }
}

impl Drop for FileControlBlockLedger {
    fn drop(&mut self) {
        if !self.table.get_mut().is_empty() || !self.oplock_mutations.get_mut().is_empty() {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        }
    }
}

/// Share validation required before publishing one handle claim.
#[derive(Clone, Copy, Debug)]
pub(super) enum FileControlBlockShareCheck {
    /// Existing-node operations must first respect the access shared by prior handles.
    ExistingNode(ExistingNodeOpenPolicy),
    /// A transaction-local new node has no pre-existing operation access to validate.
    NewNode,
}

/// Authorized existing-node disposition and Windows stream protocol admitted with one share claim.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExistingNodeOpenPolicy {
    /// Virtual access required by the existing-node disposition.
    pub(crate) operation_access: ExistingOperationAccess,
    /// Oplock behavior admitted atomically with the returned open.
    pub(crate) oplock_policy: OplockCreatePolicy,
    /// Kernel paging opens may share an acknowledged fixed allocation.
    pub(crate) file_mode: crate::irp::CreateFileMode,
}

/// One normalized existing-stream claim admitted atomically by the FCB ledger.
#[derive(Clone, Copy, Debug)]
struct ExistingFileControlBlockOpen {
    /// Mounted-volume identity that owns the stream.
    volume: NonNull<VolumeControlBlock>,
    /// Write-only event capability inherited from the mounted volume owner.
    trace: OperationalTrace,
    /// Durable size snapshot used if construction creates the FCB.
    stream: CommittedNodeStreamMetadata,
    /// FILE_OBJECT whose share claim is being published.
    file_object: KernelFileObject,
    /// Access already granted by the create security boundary.
    desired_access: GrantedAccess,
    /// Existing-node operation access that participates in share validation.
    policy: ExistingNodeOpenPolicy,
    /// Requested Windows sharing.
    share_access: ShareAccess,
}

/// Common construction and share-admission facts for one ledger open.
#[derive(Clone, Copy, Debug)]
struct FileControlBlockOpen {
    /// Mounted-volume identity that owns the stream.
    volume: NonNull<VolumeControlBlock>,
    /// Durable size snapshot used if construction creates the FCB.
    stream: CommittedNodeStreamMetadata,
    /// Write-only event capability inherited from the mounted volume owner.
    trace: OperationalTrace,
    /// FILE_OBJECT whose share claim is being published.
    file_object: KernelFileObject,
    /// Access already granted by the create security boundary.
    desired_access: GrantedAccess,
    /// Requested Windows sharing.
    share_access: ShareAccess,
    /// Existing/new-node share and oplock validation policy.
    share_check: FileControlBlockShareCheck,
}

/// Whether an admitted existing-node claim created or reused the shared stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExistingStreamResidency {
    /// This claim installed the first FCB, so no prior image section can exist.
    FirstOpen,
    /// This claim reused a resident FCB that may own an executable image section.
    Resident,
}

/// Exact existing-node FCB/share claim plus its pre-admission residency fact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ExistingFileControlBlockAdmission {
    /// Open FCB reference and recorded share claim.
    fcb: NonNull<FileControlBlock>,
    /// Whether the stream existed before this claim was recorded.
    residency: ExistingStreamResidency,
    /// User-handle count after this exact share claim was recorded.
    open_count: NonZeroU32,
}

impl ExistingFileControlBlockAdmission {
    /// Returns the exact FCB whose share claim is now rollback-owned by create.
    pub(crate) const fn file_control_block(self) -> NonNull<FileControlBlock> {
        self.fcb
    }

    /// Returns the pre-admission stream residency fact.
    pub(crate) const fn residency(self) -> ExistingStreamResidency {
        self.residency
    }

    /// Returns the nonzero handle count admitted with this share claim.
    pub(crate) const fn open_count(self) -> NonZeroU32 {
        self.open_count
    }
}

/// Exact first-open FCB/share claim for one transaction-local node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NewFileControlBlockAdmission {
    /// Newly inserted FCB retained by the recorded FILE_OBJECT claim.
    fcb: NonNull<FileControlBlock>,
    /// User-handle count proven to be one when the staged node entered the ledger.
    open_count: NonZeroU32,
}

impl NewFileControlBlockAdmission {
    /// Returns the exact newly inserted FCB whose share claim is rollback-owned by create.
    pub(crate) const fn file_control_block(self) -> NonNull<FileControlBlock> {
        self.fcb
    }

    /// Returns the first and only user-handle count admitted for this staged node.
    pub(crate) const fn open_count(self) -> NonZeroU32 {
        self.open_count
    }
}

impl FileControlBlockLedger {
    /// Interns one exact link while a create claim retains its FCB in this ledger.
    /// # Errors
    /// Returns allocation or reference exhaustion before handle publication.
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes membership and location interning"
    )]
    pub(super) fn acquire_opened_location(
        &self,
        fcb: NonNull<FileControlBlock>,
        location: OpenedLocation,
    ) -> DriverResult<OpenedLocationLease> {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The ledger resource retains the owning table throughout this lookup.
            &*self.table.get()
        };
        let mut state = ledger_file_control_block_open_state(table, fcb);
        let state = unsafe {
            // SAFETY: Table membership is established and this resource exclusively owns the state.
            state.as_mut()
        };
        state.locations.acquire(location)
    }

    /// Prepares a current destination link's spelling change without changing its identity.
    /// # Errors
    /// Returns finite reference exhaustion; an inode without a selected link needs no publication.
    #[expect(
        unsafe_code,
        reason = "the actor and ledger resource serialize selected-link lookup"
    )]
    pub(super) fn prepare_link_rename(
        &self,
        node: NodeId,
        source: &OpenedLocation,
        destination: OpenedLocation,
    ) -> DriverResult<Option<PreparedLinkRename>> {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: This resource retains every indexed stream during the lookup.
            &*self.table.get()
        };
        let Some(fcb) = find_file_control_block_in_table(table, node) else {
            return Ok(None);
        };
        let state = ledger_file_control_block_open_state(table, fcb);
        let state = unsafe {
            // SAFETY: The owning table validated this address and the resource excludes mutation.
            state.as_ref()
        };
        state.locations.prepare_rename(source, destination)
    }

    /// Creates an empty synchronized FCB ledger and its native resource.
    /// # Errors
    ///
    /// Returns an error when the stable executive resource cannot be allocated or initialized.
    pub(super) fn try_new() -> DriverResult<Self> {
        Ok(Self {
            table: UnsafeCell::new(FcbRegistry::new()),
            oplock_mutations: UnsafeCell::new(DriverVec::new()),
            lock: FileControlBlockLedgerLock::try_new()?,
        })
    }

    /// Opens an existing-node FCB and atomically records its share claim.
    /// # Errors
    ///
    /// Returns an error when FCB allocation/reference growth or Windows share validation fails.
    fn open_existing(
        &self,
        request: ExistingFileControlBlockOpen,
    ) -> DriverResult<ExistingFileControlBlockAdmission> {
        self.open(FileControlBlockOpen {
            volume: request.volume,
            stream: request.stream,
            trace: request.trace,
            file_object: request.file_object,
            desired_access: request.desired_access,
            share_access: request.share_access,
            share_check: FileControlBlockShareCheck::ExistingNode(request.policy),
        })
    }

    /// Opens a staged-new-node FCB and atomically records its share claim.
    /// # Errors
    ///
    /// Returns an error when FCB allocation/reference growth or Windows share validation fails.
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes unique staged-node FCB insertion"
    )]
    pub(super) fn open_new(
        &self,
        volume: NonNull<VolumeControlBlock>,
        stream: StagedNodeStreamMetadata,
        trace: OperationalTrace,
        file_object: KernelFileObject,
        desired_access: GrantedAccess,
        share_access: ShareAccess,
    ) -> DriverResult<NewFileControlBlockAdmission> {
        let node = stream.node();
        let volume_stream = unsafe {
            // SAFETY: The owning pinned VCB retains its disjoint immutable stream field until
            // this ledger and all native stream leases have been destroyed.
            &(*volume.as_ptr()).stream_context
        };
        let candidate = self.staged_file_control_block(volume, volume_stream, stream, trace)?;
        let fcb = NonNull::from(candidate.as_ref().get_ref());
        let mut discarded = None;
        let mut removed = None;
        let result = {
            let _guard = self.lock.acquire();
            let table = unsafe {
                // SAFETY: The executive resource uniquely owns table mutation for this scope.
                &mut *self.table.get()
            };
            if find_file_control_block_in_table(table, node).is_some() {
                discarded = Some(candidate);
                Err(DriverError::InternalInvariantViolation)
            } else {
                match table.try_push_owned(candidate) {
                    Ok(()) => match record_file_control_block_share(
                        table,
                        fcb,
                        file_object,
                        desired_access,
                        share_access,
                        FileControlBlockShareCheck::NewNode,
                    ) {
                        Ok(open_count) => {
                            if open_count != NonZeroU32::MIN {
                                KernelWideInconsistency::file_control_block_ownership_corruption()
                                    .bugcheck();
                            }
                            Ok(NewFileControlBlockAdmission { fcb, open_count })
                        }
                        Err(error) => {
                            removed = release_file_object_lease_in_table(table, fcb, false);
                            Err(error)
                        }
                    },
                    Err(error) => {
                        let (error, candidate) = error.into_parts();
                        discarded = Some(candidate);
                        Err(error)
                    }
                }
            }
        };
        drop(removed);
        drop(discarded);
        result
    }

    /// Opens or creates one ledger entry and records the FILE_OBJECT share claim atomically.
    /// # Errors
    ///
    /// Returns an error when allocation, reference growth, or share validation fails.
    #[expect(
        unsafe_code,
        reason = "opening mutates the UnsafeCell FCB table under the ledger's executive resource and borrows the VCB's pinned stream field"
    )]
    fn open(
        &self,
        request: FileControlBlockOpen,
    ) -> DriverResult<ExistingFileControlBlockAdmission> {
        let FileControlBlockOpen {
            volume,
            stream,
            trace,
            file_object,
            desired_access,
            share_access,
            share_check,
        } = request;
        let node = stream.node();
        if let Some(result) =
            self.try_open_present(node, file_object, desired_access, share_access, share_check)
        {
            return result;
        }

        let volume_stream = unsafe {
            // SAFETY: The owning pinned VCB retains its disjoint immutable stream field until
            // this ledger and all native stream leases have been destroyed.
            &(*volume.as_ptr()).stream_context
        };
        let candidate = self.committed_file_control_block(volume, volume_stream, stream, trace)?;
        let mut discarded = None;
        let mut removed = None;
        let result = {
            let _guard = self.lock.acquire();
            let table = unsafe {
                // SAFETY: The executive resource uniquely owns table mutation for this scope.
                &mut *self.table.get()
            };
            if let Some(fcb) = find_file_control_block_in_table(table, node) {
                discarded = Some(candidate);
                record_reused_file_control_block_open(
                    table,
                    fcb,
                    file_object,
                    desired_access,
                    share_access,
                    share_check,
                )
                .map(|open_count| ExistingFileControlBlockAdmission {
                    fcb,
                    residency: ExistingStreamResidency::Resident,
                    open_count,
                })
            } else {
                let fcb = NonNull::from(candidate.as_ref().get_ref());
                match table.try_push_owned(candidate) {
                    Ok(()) => match record_file_control_block_share(
                        table,
                        fcb,
                        file_object,
                        desired_access,
                        share_access,
                        share_check,
                    ) {
                        Ok(open_count) => Ok(ExistingFileControlBlockAdmission {
                            fcb,
                            residency: ExistingStreamResidency::FirstOpen,
                            open_count,
                        }),
                        Err(error) => {
                            removed = release_file_object_lease_in_table(table, fcb, false);
                            Err(error)
                        }
                    },
                    Err(error) => {
                        let (error, candidate) = error.into_parts();
                        discarded = Some(candidate);
                        Err(error)
                    }
                }
            }
        };
        drop(removed);
        drop(discarded);
        result
    }

    /// Creates an uninserted FCB candidate owned by this ledger.
    /// # Errors
    ///
    /// Returns an allocation or native-header initialization/binding error.
    pub(super) fn staged_file_control_block(
        &self,
        volume: NonNull<VolumeControlBlock>,
        volume_stream: &VolumeStream,
        stream: StagedNodeStreamMetadata,
        trace: OperationalTrace,
    ) -> DriverResult<Pin<Box<FileControlBlock>>> {
        let candidate = memory::boxed_try_with(|| {
            FileControlBlock::try_new_staged(volume, NonNull::from(self), stream, trace)
        })?;
        let candidate = Box::into_pin(candidate);
        candidate.as_ref().bind_stream_owner(volume_stream)?;
        Ok(candidate)
    }

    /// Creates an uninserted committed FCB candidate owned by this ledger.
    /// # Errors
    ///
    /// Returns an allocation or native-header initialization/binding error.
    fn committed_file_control_block(
        &self,
        volume: NonNull<VolumeControlBlock>,
        volume_stream: &VolumeStream,
        stream: CommittedNodeStreamMetadata,
        trace: OperationalTrace,
    ) -> DriverResult<Pin<Box<FileControlBlock>>> {
        let candidate = memory::boxed_try_with(|| {
            FileControlBlock::try_new_committed(volume, NonNull::from(self), stream, trace)
        })?;
        let candidate = Box::into_pin(candidate);
        candidate.as_ref().bind_stream_owner(volume_stream)?;
        Ok(candidate)
    }

    /// Attempts to reuse an existing entry without allocating a candidate FCB.
    #[expect(
        unsafe_code,
        reason = "lookup mutates the UnsafeCell FCB table and open state under the ledger's executive resource"
    )]
    fn try_open_present(
        &self,
        node: NodeId,
        file_object: KernelFileObject,
        desired_access: GrantedAccess,
        share_access: ShareAccess,
        share_check: FileControlBlockShareCheck,
    ) -> Option<DriverResult<ExistingFileControlBlockAdmission>> {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The executive resource serializes table lookup and open-state mutation.
            &*self.table.get()
        };
        let fcb = find_file_control_block_in_table(table, node)?;
        Some(
            record_reused_file_control_block_open(
                table,
                fcb,
                file_object,
                desired_access,
                share_access,
                share_check,
            )
            .map(|open_count| ExistingFileControlBlockAdmission {
                fcb,
                residency: ExistingStreamResidency::Resident,
                open_count,
            }),
        )
    }

    /// Releases a share claim and selects ready link deletions while retaining the FCB.
    #[expect(
        unsafe_code,
        reason = "share release mutates UnsafeCell open state reached through a table-validated FCB pointer under the executive resource"
    )]
    pub(super) fn release_share_access(
        &self,
        fcb: NonNull<FileControlBlock>,
        file_object: KernelFileObject,
        location: &OpenedLocationLease,
    ) -> FileCleanupDisposition {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The executive resource serializes lookup and open-state mutation.
            &*self.table.get()
        };
        let mut state = ledger_file_control_block_open_state(table, fcb);
        let state = unsafe {
            // SAFETY: The ledger resource remains exclusively held and the helper validated this
            // state pointer against the owning table.
            state.as_mut()
        };
        state.remove_share_access(file_object);
        location.cleanup();
        state.locations.claim_deletion()
    }

    /// Mutates link authority under ledger exclusion and updates only the native query gate.
    #[expect(
        unsafe_code,
        reason = "the retained FCB and ledger guard own link mutation and its native projection"
    )]
    fn with_opened_locations<R>(
        &self,
        fcb: NonNull<FileControlBlock>,
        operation: impl FnOnce(&mut OpenedLocations) -> R,
    ) -> R {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The ledger resource retains and serializes its owning table.
            &*self.table.get()
        };
        let mut state = ledger_file_control_block_open_state(table, fcb);
        let state = unsafe {
            // SAFETY: Membership was checked under this exclusive resource.
            state.as_mut()
        };
        let result = operation(&mut state.locations);
        let stream = unsafe {
            // SAFETY: The owning table retains this FCB throughout publication.
            &fcb.as_ref().stream_context
        };
        if stream
            .set_namespace_query_fallback(state.locations.requires_query_fallback())
            .is_err()
        {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        }
        result
    }
    /// Publishes deletion on exactly the link named by the validated target.
    pub(super) fn set_delete_pending(
        &self,
        fcb: NonNull<FileControlBlock>,
        pending: PendingFileDeletion,
    ) {
        self.with_opened_locations(fcb, |links| links.set_pending(pending));
    }
    /// Cancels only this handle's mutable link disposition.
    pub(super) fn clear_delete_pending(
        &self,
        fcb: NonNull<FileControlBlock>,
        location: &OpenedLocationLease,
    ) {
        self.with_opened_locations(fcb, |_links| location.clear_pending());
    }
    /// Counts accepted, unremoved namespace deletions for standard-link information.
    pub(super) fn pending_link_count(&self, fcb: NonNull<FileControlBlock>) -> u32 {
        self.with_opened_locations(fcb, |links| links.pending_links())
    }
    /// Claims one inactive link, retaining the target in Removing state until its outcome.
    pub(super) fn claim_file_delete(
        &self,
        fcb: NonNull<FileControlBlock>,
    ) -> FileCleanupDisposition {
        self.with_opened_locations(fcb, |links| links.claim_deletion())
    }
    /// Publishes the durable removal of one claimed link.
    pub(super) fn complete_delete(
        &self,
        fcb: NonNull<FileControlBlock>,
        target: NonNull<FileDeleteTarget>,
    ) {
        self.with_opened_locations(fcb, |links| {
            links.finish_deletion(target, LinkDeletionOutcome::Removed)
        });
    }
    /// Restores one claimed link only after a known pre-effect failure.
    pub(super) fn abort_cleanup_delete(
        &self,
        fcb: NonNull<FileControlBlock>,
        target: NonNull<FileDeleteTarget>,
    ) {
        self.with_opened_locations(fcb, |links| {
            links.finish_deletion(target, LinkDeletionOutcome::Aborted)
        });
    }
    /// Keeps deletion pending while a file-id handle still retains the last inode link.
    pub(super) fn defer_cleanup_delete(
        &self,
        fcb: NonNull<FileControlBlock>,
        target: NonNull<FileDeleteTarget>,
    ) {
        self.with_opened_locations(fcb, |links| {
            links.finish_deletion(target, LinkDeletionOutcome::Deferred)
        });
    }

    /// Atomically releases a share claim and the same FILE_OBJECT's final FCB reference.
    #[expect(
        unsafe_code,
        reason = "share and reference release mutate UnsafeCell table state through a raw FCB pointer under the executive resource"
    )]
    pub(super) fn release_share_access_and_reference(
        &self,
        fcb: NonNull<FileControlBlock>,
        file_object: KernelFileObject,
    ) {
        let native_resident = unsafe {
            // SAFETY: The closing FILE_OBJECT retains its FCB until this release completes.
            fcb.as_ref()
        }
        .may_have_native_stream_residency()
        .unwrap_or_else(|_| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        });
        let removed = {
            let _guard = self.lock.acquire();
            let table = unsafe {
                // SAFETY: The executive resource uniquely owns table and open-state mutation.
                &mut *self.table.get()
            };
            let mut state = ledger_file_control_block_open_state(table, fcb);
            unsafe {
                // SAFETY: The ledger resource remains exclusively held and the helper validated
                // this state pointer against the owning table.
                state.as_mut()
            }
            .remove_share_access(file_object);
            release_file_object_lease_in_table(table, fcb, native_resident)
        };
        drop(removed);
    }

    /// Releases one FILE_OBJECT's final FCB reference at close.
    #[expect(
        unsafe_code,
        reason = "close releases the FILE_OBJECT lease from the UnsafeCell table through a raw FCB pointer under the executive resource"
    )]
    pub(super) fn close(&self, fcb: NonNull<FileControlBlock>) {
        let native_resident = unsafe {
            // SAFETY: The closing FILE_OBJECT retains its FCB until this release completes.
            fcb.as_ref()
        }
        .may_have_native_stream_residency()
        .unwrap_or_else(|_| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        });
        let removed = {
            let _guard = self.lock.acquire();
            let table = unsafe {
                // SAFETY: The executive resource uniquely owns table and open-state mutation.
                &mut *self.table.get()
            };
            release_file_object_lease_in_table(table, fcb, native_resident)
        };
        drop(removed);
    }

    /// Preallocates and retains every stream whose cache must drain before volume lock.
    /// # Errors
    ///
    /// Returns access denied while any namespace handle remains active, or the exact allocation
    /// or finite deferred-lease failure before any Cache Manager work is submitted.
    pub(super) fn prepare_volume_lock_cache_drain(&self) -> DriverResult<PreparedStreamCacheDrain> {
        self.prepare_stream_cache_snapshot(StreamCacheSnapshotPurpose::VolumeLock)
    }

    /// Paging-file setup, active use and retirement exclude forced filesystem dismount.
    /// The actor checks again after earlier mutation work drains, before cache writeback.
    /// # Errors
    /// Returns device busy while Memory Manager can retain a paging-file mapping.
    #[expect(
        unsafe_code,
        reason = "the ledger resource retains every FCB while its shared paging lifecycle is observed"
    )]
    pub(super) fn authorize_dismount(&self) -> DriverResult<()> {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The ledger resource retains the table and each FCB until this observation ends.
            &*self.table.get()
        };
        if table.iter().any(|fcb| fcb.is_paging_file()) {
            return Err(DriverError::DeviceBusy);
        }
        Ok(())
    }

    /// Retains every resident stream, including active handles, through volume cache writeback.
    /// # Errors
    /// Returns snapshot allocation or deferred-lease capacity failure.
    pub(super) fn prepare_cache_writeback(&self) -> DriverResult<DriverVec<StreamCacheLease>> {
        self.prepare_stream_cache_snapshot(StreamCacheSnapshotPurpose::CloseWriteback)
            .map(|snapshot| snapshot.remaining)
    }

    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes snapshot observation and stream retention"
    )]
    /// Allocates before taking the ledger resource, then revalidates and retains every stream.
    /// Native cache operations run only after this resource has been released.
    /// # Errors
    /// Returns allocation or lease-capacity failure, or changed membership/admission conditions.
    fn prepare_stream_cache_snapshot(
        &self,
        purpose: StreamCacheSnapshotPurpose,
    ) -> DriverResult<PreparedStreamCacheDrain> {
        let stream_count = {
            let _guard = self.lock.acquire();
            let table = unsafe {
                // SAFETY: The executive resource serializes table and share-state observation.
                &*self.table.get()
            };
            for fcb in table.iter() {
                let state = unsafe {
                    // SAFETY: The table owns each FCB and the resource remains held.
                    &*fcb.open_state.get()
                };
                if purpose == StreamCacheSnapshotPurpose::VolumeLock && state.has_active_handle() {
                    return Err(DriverError::AccessDenied);
                }
            }
            table.len()
        };

        let mut remaining = DriverVec::try_with_capacity(stream_count)?;
        let mut failed_lease = None;
        let acquisition = {
            let _guard = self.lock.acquire();
            let table = unsafe {
                // SAFETY: The executive resource serializes table and lifetime mutation.
                &*self.table.get()
            };
            if table.len() != stream_count {
                Err(DriverError::InternalInvariantViolation)
            } else {
                let mut result = Ok(());
                for fcb in table.iter() {
                    let state = unsafe {
                        // SAFETY: This table owns the FCB while the resource is held.
                        &mut *fcb.open_state.get()
                    };
                    if purpose == StreamCacheSnapshotPurpose::VolumeLock
                        && state.has_active_handle()
                    {
                        result = Err(DriverError::AccessDenied);
                        break;
                    }
                    if let Err(error) = state.acquire_deferred_lease() {
                        result = Err(error);
                        break;
                    }
                    let lease = StreamCacheLease {
                        retained: DeferredStreamLease {
                            owner: NonNull::from(self),
                            fcb: NonNull::from(fcb.as_ref().get_ref()),
                        },
                    };
                    if let Err(error) = remaining.push_reserved_owned(lease) {
                        let (error, lease) = error.into_parts();
                        failed_lease = Some(lease);
                        result = Err(error);
                        break;
                    }
                }
                result
            }
        };
        drop(failed_lease);
        acquisition?;
        Ok(PreparedStreamCacheDrain {
            owner: NonNull::from(self),
            remaining,
            completed: 0,
            total: stream_count,
        })
    }

    /// Requires every active handle, native section, and deferred cache/paging operation to have
    /// drained after all prepared purge work completes.
    /// # Errors
    ///
    /// Returns access denied while a competing handle or deferred operation remains, and the
    /// native mapped-file status while a cache map or section still retains a stream.
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes final volume-lock readiness observation"
    )]
    pub(super) fn finish_volume_lock_cache_drain(
        &self,
        completed: CompletedStreamCacheDrain,
    ) -> DriverResult<()> {
        if completed.owner != NonNull::from(self) {
            return Err(DriverError::InternalInvariantViolation);
        }
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The executive resource serializes table and lifetime observation.
            &*self.table.get()
        };
        for fcb in table.iter() {
            let state = unsafe {
                // SAFETY: The table owns each FCB and the resource remains held.
                &*fcb.open_state.get()
            };
            if state.has_active_handle() {
                return Err(DriverError::AccessDenied);
            }
            if state.native_residency_recheck_pending() {
                return Err(DriverError::CacheManagerFailure(
                    wdk_sys::STATUS_USER_MAPPED_FILE,
                ));
            }
            if !state.volume_lock_ready() {
                return Err(DriverError::AccessDenied);
            }
        }
        Ok(())
    }

    /// Advances every waiting native resident to one due delayed-close observation.
    ///
    /// This mutates only ledger-owned progress. The later Cc/MM observation is deliberately made
    /// after releasing the executive resource.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes table traversal and lifetime mutation"
    )]
    pub(super) fn mark_native_residency_rechecks_due(&self) -> bool {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The executive resource serializes table traversal and open-state mutation.
            &*self.table.get()
        };
        let mut changed = false;
        for fcb in table.iter() {
            let state = unsafe {
                // SAFETY: The table owns every FCB and the resource remains held for this pass.
                &mut *fcb.open_state.get()
            };
            changed |= state.mark_native_residency_recheck_due();
        }
        changed
    }

    /// Executes one bounded pass over due native residents outside the ledger resource.
    ///
    /// Each selected FCB first receives an explicit deferred lease. Dropping that lease performs
    /// the fresh Cc/MM observation and either reclaims the drained stream or returns it to the
    /// shared timer's waiting set.
    #[cfg(not(test))]
    pub(super) fn recheck_due_native_residency(&self) {
        while let Some(lease) = self.try_acquire_native_residency_recheck() {
            drop(lease);
        }
    }

    /// Returns whether the driver-owned delayed-close set is nonempty.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes table traversal and lifetime observation"
    )]
    pub(super) fn native_residency_recheck_pending(&self) -> bool {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The executive resource serializes table and lifetime observation.
            &*self.table.get()
        };
        table.iter().any(|fcb| {
            let state = unsafe {
                // SAFETY: The table owns this FCB and the resource remains held for observation.
                &*fcb.open_state.get()
            };
            state.native_residency_recheck_pending()
        })
    }

    /// Retains one due FCB before its native section pointers are inspected without the resource.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes table traversal and lease acquisition"
    )]
    fn try_acquire_native_residency_recheck(&self) -> Option<DeferredStreamLease> {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The executive resource serializes table traversal and lifetime mutation.
            &*self.table.get()
        };
        for candidate in table.iter() {
            let fcb = NonNull::from(candidate.as_ref().get_ref());
            let state = unsafe {
                // SAFETY: The table owns this FCB and the resource remains held for mutation.
                &mut *candidate.open_state.get()
            };
            if state.try_acquire_native_residency_recheck() {
                return Some(DeferredStreamLease {
                    owner: NonNull::from(self),
                    fcb,
                });
            }
        }
        None
    }

    /// Retains the exact file while native preparation excludes every data-changing route.
    /// # Errors
    /// Returns foreign stream or finite deferred-retention failure before preparation.
    pub(super) fn prepare_stream_verity(
        &self,
        fcb: NonNull<FileControlBlock>,
        file: ext4_core::FileNodeId,
    ) -> DriverResult<StreamVerityLease> {
        Ok(StreamVerityLease {
            stream: self.retain_regular_stream(fcb, NodeId::File(file))?,
            node: file,
        })
    }

    /// Protects one active FILE_OBJECT until its cleanup consumes the share obligation.
    /// # Errors
    /// Returns an active relocation conflict or allocation failure without changing protection.
    #[expect(
        unsafe_code,
        reason = "the retained FILE_OBJECT and ledger resource bind this exact FCB state"
    )]
    pub(super) fn protect_file_clusters(
        &self,
        fcb: NonNull<FileControlBlock>,
        file: KernelFileObject,
    ) -> DriverResult<()> {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The ledger resource excludes concurrent registry and open-state mutation.
            &*self.table.get()
        };
        let mut state = ledger_file_control_block_open_state(table, fcb);
        unsafe {
            // SAFETY: The validated pointer remains retained by the requesting FILE_OBJECT.
            state.as_mut()
        }
        .cluster_mobility
        .protect(file)
    }

    /// Atomically excludes protection and retains the exact regular stream for relocation.
    /// # Errors
    /// Returns stale identity, protection conflict or deferred-reference exhaustion.
    #[expect(
        unsafe_code,
        reason = "ledger exclusion owns identity validation and both admission/lifetime transitions"
    )]
    pub(super) fn prepare_stream_relocation(
        &self,
        fcb: NonNull<FileControlBlock>,
        file: ext4_core::FileNodeId,
    ) -> DriverResult<StreamRelocationLease> {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The ledger resource serializes exact registry lookup and FCB mutation.
            &*self.table.get()
        };
        if find_file_control_block_in_table(table, NodeId::File(file)) != Some(fcb) {
            return Err(DriverError::FileClosed);
        }
        let mut state = ledger_file_control_block_open_state(table, fcb);
        let state = unsafe {
            // SAFETY: Registry validation established this retained state under its sole owner lock.
            state.as_mut()
        };
        let lifetime = state.lifetime.with_additional_deferred_lease()?;
        state.cluster_mobility.begin_move()?;
        state.lifetime = lifetime;
        Ok(StreamRelocationLease {
            admission: ClusterMoveLease {
                owner: NonNull::from(self),
                fcb,
            },
            stream: StreamCacheLease {
                retained: DeferredStreamLease {
                    owner: NonNull::from(self),
                    fcb,
                },
            },
            node: file,
        })
    }

    /// Establishes shared allocation retention for a regular stream under ledger exclusion.
    /// # Errors
    /// Returns malformed identity or finite deferred-lease exhaustion.
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes exact FCB lookup and lifetime mutation"
    )]
    fn retain_regular_stream(
        &self,
        fcb: NonNull<FileControlBlock>,
        node: NodeId,
    ) -> DriverResult<StreamCacheLease> {
        if !matches!(node, NodeId::File(_)) {
            return Err(DriverError::InternalInvariantViolation);
        }
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The executive resource serializes table lookup and lifetime mutation.
            &*self.table.get()
        };
        if find_file_control_block_in_table(table, node) != Some(fcb) {
            return Err(DriverError::InternalInvariantViolation);
        }
        let mut state = ledger_file_control_block_open_state(table, fcb);
        unsafe {
            // SAFETY: The ledger resource uniquely serializes this open-state transition.
            state.as_mut()
        }
        .acquire_deferred_lease()?;
        Ok(StreamCacheLease {
            retained: DeferredStreamLease {
                owner: NonNull::from(self),
                fcb,
            },
        })
    }

    /// Reserves one setup while retaining the exact regular stream across actor suspensions.
    /// # Errors
    /// Rejects competing setup, non-first initial claims, native residency or lease exhaustion.
    #[expect(
        unsafe_code,
        reason = "the returned owner drops native setup before the deferred FCB retention"
    )]
    pub(super) fn acquire_paging_file_setup(
        &self,
        fcb: NonNull<FileControlBlock>,
        file_object: KernelFileObject,
        extension: bool,
    ) -> DriverResult<PagingFileSetupLease> {
        // SAFETY: The actor's original FILE_OBJECT or unpublished create claim retains this FCB.
        let node = unsafe { fcb.as_ref().node };
        let stream = self.retain_regular_stream(fcb, node)?;
        if !extension && self.stream_open_count(fcb) != 1 {
            return Err(DriverError::ShareAccessConflict);
        }
        let native = unsafe {
            // SAFETY: `stream` owns deferred retention until after native reservation Drop.
            stream
                .stream()
                .stream_context
                .reserve_paging_file(file_object, extension)?
        };
        Ok(PagingFileSetupLease { native, stream })
    }

    /// Returns only the core-issued initialization observation under this ledger's mutation lock.
    #[expect(
        unsafe_code,
        reason = "the retaining FCB and exclusive ledger resource protect its initialization field"
    )]
    pub(super) fn paging_storage(
        &self,
        fcb: NonNull<FileControlBlock>,
    ) -> Option<ext4_core::ContiguousFileStorage> {
        let _guard = self.lock.acquire();
        // SAFETY: The caller retains this exact ledger-owned FCB through the locked observation.
        let stream = unsafe { fcb.as_ref() };
        // SAFETY: This field is accessed only under the same exclusive ledger resource.
        unsafe { (*stream.open_state.get()).paging_storage }
    }

    /// Publishes the completed physical observation while native mapping exclusion remains active.
    #[expect(
        unsafe_code,
        reason = "the retaining setup lease and exclusive ledger resource own this publication"
    )]
    pub(super) fn publish_paging_storage(
        &self,
        fcb: NonNull<FileControlBlock>,
        storage: ext4_core::ContiguousFileStorage,
    ) {
        let _guard = self.lock.acquire();
        // SAFETY: Setup/deferred lifetime retains this table entry through publication.
        let stream = unsafe { fcb.as_ref() };
        // SAFETY: The same resource excludes every initialization observer and publisher.
        unsafe {
            (*stream.open_state.get()).paging_storage = Some(storage);
        }
    }

    /// Acquires one regular-file paging lease from the shared stream identity on a FILE_OBJECT.
    ///
    /// FsContext2 is intentionally outside this protocol: CLEANUP may already have retired every
    /// user-handle authority while Cache Manager or Memory Manager still owns paging work.
    /// # Errors
    ///
    /// Returns an object, ownership, stream-kind, or deferred-lease failure without publishing a
    /// partial lease.
    pub(super) fn acquire_paging_stream_lease(
        &self,
        file_object: ActiveFileObject<'_>,
        volume: NonNull<VolumeControlBlock>,
    ) -> DriverResult<PagingStreamLease> {
        let (retained, _) = self.acquire_deferred_stream_lease(
            file_object,
            volume,
            DeferredStreamTarget::RegularFile,
        )?;
        Ok(PagingStreamLease {
            retained,
            file_object: file_object.address(),
        })
    }

    /// Acquires one node-stream lease before the caller delegates an IRP to FsRtl.
    /// # Errors
    ///
    /// Returns an object, ownership, section-identity, or deferred-lease failure without
    /// publishing any oplock continuation.
    pub(super) fn acquire_oplock_stream_lease(
        &self,
        file_object: ActiveFileObject<'_>,
        volume: NonNull<VolumeControlBlock>,
    ) -> DriverResult<OplockStreamLease> {
        let (retained, _node) =
            self.acquire_deferred_stream_lease(file_object, volume, DeferredStreamTarget::Node)?;
        Ok(OplockStreamLease { retained })
    }

    /// Acquires a grant barrier and a separate FsRtl check lease for one FILE_OBJECT stream.
    /// # Errors
    ///
    /// Returns an identity, finite-counter, or retention failure without leaving a barrier active.
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes exact FILE_OBJECT lookup and pair acquisition"
    )]
    pub(super) fn acquire_oplock_mutation(
        &self,
        file_object: ActiveFileObject<'_>,
        volume: NonNull<VolumeControlBlock>,
    ) -> DriverResult<(OplockMutationLease, OplockStreamLease)> {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The executive resource serializes table lookup and lifetime mutation.
            &*self.table.get()
        };
        let (fcb, node) =
            self.validate_deferred_stream(table, file_object, volume, DeferredStreamTarget::Node)?;
        let mut state = ledger_file_control_block_open_state(table, fcb);
        let lifetime = unsafe {
            // SAFETY: Exact table membership is established while the ledger resource is held.
            state.as_ref()
        }
        .lifetime
        .with_additional_deferred_lease()?;
        let mutations = unsafe {
            // SAFETY: The same ledger resource serializes the node reservation registry.
            &mut *self.oplock_mutations.get()
        };
        begin_oplock_mutation(mutations, node)?;
        unsafe {
            // SAFETY: No fallible work remains after the reservation is published.
            state.as_mut()
        }
        .lifetime = lifetime;
        let owner = NonNull::from(self);
        Ok((
            OplockMutationLease { owner, node },
            OplockStreamLease {
                retained: DeferredStreamLease { owner, fcb },
            },
        ))
    }

    /// Reserves a node against new grants and retains its resident stream, if any.
    /// # Errors
    ///
    /// Returns a finite reservation or deferred-lease failure without leaving a reservation active.
    /// The reservation also covers an absent stream that can become resident before publication.
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes node lookup and deferred-lease acquisition"
    )]
    pub(super) fn acquire_node_oplock_mutation(
        &self,
        node: NodeId,
    ) -> DriverResult<(OplockMutationLease, Option<OplockStreamLease>)> {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The executive resource serializes table lookup and lifetime mutation.
            &*self.table.get()
        };
        let resident = find_file_control_block_in_table(table, node);
        let prepared_lifetime = if let Some(fcb) = resident {
            let state = ledger_file_control_block_open_state(table, fcb);
            Some(
                unsafe {
                    // SAFETY: The exact table member remains protected by the ledger resource.
                    state.as_ref()
                }
                .lifetime
                .with_additional_deferred_lease()?,
            )
        } else {
            None
        };
        let mutations = unsafe {
            // SAFETY: The same ledger resource serializes the node reservation registry.
            &mut *self.oplock_mutations.get()
        };
        begin_oplock_mutation(mutations, node)?;
        let owner = NonNull::from(self);
        let stream = resident.map(|fcb| {
            let mut state = ledger_file_control_block_open_state(table, fcb);
            let lifetime = prepared_lifetime.unwrap_or_else(|| {
                KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
            });
            unsafe {
                // SAFETY: No fallible work remains after the node reservation was published.
                state.as_mut()
            }
            .lifetime = lifetime;
            OplockStreamLease {
                retained: DeferredStreamLease { owner, fcb },
            }
        });
        Ok((OplockMutationLease { owner, node }, stream))
    }

    /// Observes sharing without recording a claim or treating conflict as terminal admission.
    /// # Errors
    /// Returns the current native sharing conflict, leaving both accounting domains unchanged.
    #[expect(
        unsafe_code,
        reason = "the ledger resource encloses retained-node lookup and native share observation"
    )]
    pub(super) fn check_existing_create_sharing(
        &self,
        node: NodeId,
        file: KernelFileObject,
        access: ExistingOperationAccess,
        sharing: ShareAccess,
    ) -> DriverResult<()> {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The ledger resource serializes table membership and open-state mutation.
            &*self.table.get()
        };
        let Some(fcb) = find_file_control_block_in_table(table, node) else {
            return Ok(());
        };
        let mut state = ledger_file_control_block_open_state(table, fcb);
        let state = unsafe {
            // SAFETY: Exact membership and exclusive resource ownership retain this mutable state.
            state.as_mut()
        };
        state.shares.check_operation(file, access, sharing)
    }

    /// Acquires one oplock lease for an exact provisional create claim.
    /// # Errors
    ///
    /// Returns an ownership invariant or finite deferred-lease failure before FsRtl can observe
    /// the create IRP.
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes exact FCB lookup and deferred-lease acquisition"
    )]
    pub(super) fn acquire_claimed_oplock_stream_lease(
        &self,
        fcb: NonNull<FileControlBlock>,
    ) -> DriverResult<OplockStreamLease> {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The executive resource serializes table lookup and lifetime mutation.
            &*self.table.get()
        };
        if !table.pointer_index(fcb).is_some() {
            return Err(DriverError::InternalInvariantViolation);
        }
        let mut state = ledger_file_control_block_open_state(table, fcb);
        unsafe {
            // SAFETY: The resource remains held and exact table membership was established above.
            state.as_mut()
        }
        .acquire_deferred_lease()?;
        Ok(OplockStreamLease {
            retained: DeferredStreamLease {
                owner: NonNull::from(self),
                fcb,
            },
        })
    }

    /// Reports whether the exact table-owned stream currently permits a new oplock grant.
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes exact FCB membership and open-state observation"
    )]
    pub(super) fn oplock_grant_available(&self, fcb: NonNull<FileControlBlock>) -> bool {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The executive resource serializes table membership and open state.
            &*self.table.get()
        };
        if !table.pointer_index(fcb).is_some() {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        }
        let node = unsafe {
            // SAFETY: Exact table membership is established while the ledger resource is held.
            fcb.as_ref().node()
        };
        let mutations = unsafe {
            // SAFETY: The ledger resource serializes reservation registry observation.
            &*self.oplock_mutations.get()
        };
        oplock_grant_available(mutations, node)
    }

    /// Acquires one stream lease for a PASSIVE_LEVEL cache worker without retaining ledger locks.
    /// # Errors
    ///
    /// Returns an object, ownership, section-identity, or deferred-lease failure.
    pub(super) fn acquire_file_object_cache_lease(
        &self,
        file_object: ActiveFileObject<'_>,
        volume: NonNull<VolumeControlBlock>,
    ) -> DriverResult<FileObjectCacheLease> {
        let (retained, _node) =
            self.acquire_deferred_stream_lease(file_object, volume, DeferredStreamTarget::Node)?;
        Ok(FileObjectCacheLease {
            stream: StreamCacheLease { retained },
            file_object: file_object.address(),
        })
    }

    /// Validates one shared FILE_OBJECT stream identity and grants its deferred lifetime lease.
    /// # Errors
    ///
    /// Returns an object, ownership, section-identity, or finite lease-budget failure.
    #[expect(
        unsafe_code,
        reason = "the active FILE_OBJECT and ledger resource retain every decoded native identity"
    )]
    fn acquire_deferred_stream_lease(
        &self,
        file_object: ActiveFileObject<'_>,
        volume: NonNull<VolumeControlBlock>,
        target: DeferredStreamTarget,
    ) -> DriverResult<(DeferredStreamLease, NodeId)> {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The executive resource serializes table lookup and lifetime mutation.
            &*self.table.get()
        };
        let (fcb, node) = self.validate_deferred_stream(table, file_object, volume, target)?;
        let mut state = ledger_file_control_block_open_state(table, fcb);
        unsafe {
            // SAFETY: The resource remains held and exact table membership was validated above.
            state.as_mut()
        }
        .acquire_deferred_lease()?;
        Ok((
            DeferredStreamLease {
                owner: NonNull::from(self),
                fcb,
            },
            node,
        ))
    }

    /// Validates one FILE_OBJECT stream against an exact table snapshot held by the caller.
    /// # Errors
    ///
    /// Returns an object, ownership, section-identity, or node-kind failure.
    #[expect(
        unsafe_code,
        reason = "the caller-held ledger resource retains every decoded native stream identity"
    )]
    fn validate_deferred_stream(
        &self,
        table: &FcbRegistry,
        file_object: ActiveFileObject<'_>,
        volume: NonNull<VolumeControlBlock>,
        target: DeferredStreamTarget,
    ) -> DriverResult<(NonNull<FileControlBlock>, NodeId)> {
        if file_object.flags() & wdk_sys::FO_VOLUME_OPEN != 0 {
            return Err(DriverError::ObjectTypeMismatch);
        }
        let header =
            NonNull::new(file_object.stream_header()).ok_or(DriverError::InvalidParameter)?;
        let fcb = unsafe {
            // SAFETY: The active IRP retains its FILE_OBJECT while the caller-held ledger resource
            // prevents concurrent removal of the decoded stream owner.
            NodeStream::decode_owner(header)?
        };
        if !table.pointer_index(fcb).is_some() {
            return Err(DriverError::InvalidParameter);
        }
        let stream = unsafe {
            // SAFETY: Exact pointer membership was established in the caller-retained table.
            fcb.as_ref()
        };
        if stream.owner() != NonNull::from(self) || stream.volume() != volume {
            return Err(DriverError::InvalidDeviceRequest);
        }
        let node = stream.node();
        if matches!(target, DeferredStreamTarget::RegularFile) && !matches!(node, NodeId::File(_)) {
            return Err(DriverError::from(ext4_core::Error::WrongInodeKind));
        }
        let sections = unsafe {
            // SAFETY: The active FILE_OBJECT and retained table member own this section identity.
            StreamContext::decode_section_objects(header)?
        };
        if file_object.section_objects() != sections.as_ptr()
            || sections != stream.stream_section_objects()?
        {
            KernelWideInconsistency::file_object_context_corruption().bugcheck();
        }
        Ok((fcb, node))
    }

    /// Releases one deferred stream lease and destroys the FCB only after native residency drains.
    #[expect(
        unsafe_code,
        reason = "the live lease retains its FCB while the ledger serializes terminal release"
    )]
    fn release_deferred_stream_lease(&self, fcb: NonNull<FileControlBlock>) {
        let native_resident = unsafe {
            // SAFETY: The outstanding deferred stream lease retains this FCB for the observation.
            fcb.as_ref()
        }
        .may_have_native_stream_residency()
        .unwrap_or_else(|_| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        });
        let removed = {
            let _guard = self.lock.acquire();
            let table = unsafe {
                // SAFETY: The executive resource uniquely owns table and lifetime mutation.
                &mut *self.table.get()
            };
            let Some(index) = table.pointer_index(fcb) else {
                KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
            };
            let mut state = ledger_file_control_block_open_state(table, fcb);
            let reclaimable = unsafe {
                // SAFETY: The ledger resource and exact lease grant this lifetime transition.
                state.as_mut()
            }
            .release_deferred_lease(native_resident);
            if reclaimable {
                table.swap_remove(index)
            } else {
                None
            }
        };
        drop(removed);
    }

    /// Removes one node-keyed mutation reservation retained independently from FCB residency.
    #[expect(
        unsafe_code,
        reason = "the mounted operation retains the ledger while its node reservation is released"
    )]
    fn release_oplock_mutation(&self, node: NodeId) {
        let _guard = self.lock.acquire();
        let mutations = unsafe {
            // SAFETY: The executive resource serializes reservation registry mutation.
            &mut *self.oplock_mutations.get()
        };
        release_oplock_mutation(mutations, node);
    }

    /// Publishes only the reservation obligation; ext4 remains authoritative for allocation ranges.
    #[expect(
        unsafe_code,
        reason = "the ledger guard serializes the retained FCB reservation fact"
    )]
    pub(super) fn set_allocation_reservation(
        &self,
        fcb: NonNull<FileControlBlock>,
        reserved: bool,
    ) {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The ledger guard retains and serializes its owning registry.
            &*self.table.get()
        };
        let mut state = ledger_file_control_block_open_state(table, fcb);
        unsafe {
            // SAFETY: Membership and exclusive state access were established under the guard.
            state.as_mut()
        }
        .allocation_reserved = reserved;
    }

    /// Checks last-handle and reservation state together under their single owning resource.
    #[expect(
        unsafe_code,
        reason = "the ledger guard serializes reservation and active-handle observations"
    )]
    pub(super) fn allocation_release_needed(&self, fcb: NonNull<FileControlBlock>) -> bool {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The ledger guard retains and serializes its owning registry.
            &*self.table.get()
        };
        let state = ledger_file_control_block_open_state(table, fcb);
        unsafe {
            // SAFETY: The registry owns this state throughout the guarded observation.
            state.as_ref()
        }
        .allocation_release_needed()
    }

    /// Returns the current user-handle count for one table-owned FCB.
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes the exact FCB open-count observation"
    )]
    pub(super) fn stream_open_count(&self, fcb: NonNull<FileControlBlock>) -> u32 {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The executive resource serializes table membership and open state.
            &*self.table.get()
        };
        let state = ledger_file_control_block_open_state(table, fcb);
        unsafe {
            // SAFETY: The FCB is table-owned for this retained FILE_OBJECT and the guard is held.
            state.as_ref().shares.active_handle_count()
        }
    }

    /// Returns whether every namespace FILE_OBJECT has released its FCB reference.
    #[expect(
        unsafe_code,
        reason = "emptiness is observed from the UnsafeCell table and mutation registry under the executive resource"
    )]
    pub(super) fn is_empty(&self) -> bool {
        let _guard = self.lock.acquire();
        let table_empty = unsafe {
            // SAFETY: The executive resource serializes FCB table observation.
            (*self.table.get()).is_empty()
        };
        let mutations_empty = unsafe {
            // SAFETY: The executive resource serializes mutation registry observation.
            (*self.oplock_mutations.get()).is_empty()
        };
        table_empty && mutations_empty
    }

    /// Checks a selected namespace link; omitted locations are only used for directories.
    /// # Errors
    /// Returns delete-pending when that exact link rejects namespace admission.
    #[expect(
        unsafe_code,
        reason = "the ledger resource owns namespace-link observation"
    )]
    pub(super) fn ensure_location_openable(
        &self,
        node: NodeId,
        location: Option<&OpenedLocation>,
    ) -> DriverResult<()> {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The resource serializes table membership and open state.
            &*self.table.get()
        };
        let Some(fcb) = find_file_control_block_in_table(table, node) else {
            return Ok(());
        };
        let state = ledger_file_control_block_open_state(table, fcb);
        unsafe {
            // SAFETY: Membership was checked while the exclusive guard is held.
            state.as_ref()
        }
        .locations
        .ensure_openable(location)
    }

    /// Snapshots every namespace link through which a handle is still active.
    ///
    /// The snapshot grants no authority. A caller that defers a decision across a suspension
    /// takes a fresh snapshot before acting on it.
    /// # Errors
    /// Returns allocation failure.
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes table traversal and open-state observation"
    )]
    pub(super) fn open_namespace_links(&self) -> DriverResult<DriverVec<OpenNamespaceLink>> {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The executive resource serializes table traversal.
            &*self.table.get()
        };
        let mut links = DriverVec::new();
        for fcb in table.iter() {
            let state = unsafe {
                // SAFETY: The table owns this FCB and the resource remains held for observation.
                &*fcb.open_state.get()
            };
            let node = fcb.node();
            state.locations.report_active_link_parents(|parent| {
                links.try_push(OpenNamespaceLink { node, parent })
            })?;
        }
        Ok(links)
    }

    /// Requires a currently open inode to permit ordinary namespace replacement.
    /// # Errors
    ///
    /// Returns access-denied while active inode handles reject replacement.
    #[expect(
        unsafe_code,
        reason = "replaceability is observed from UnsafeCell table and FCB open state under the executive resource"
    )]
    pub(super) fn ensure_node_replaceable(&self, node: NodeId) -> DriverResult<()> {
        let _guard = self.lock.acquire();
        let table = unsafe {
            // SAFETY: The executive resource serializes table and open-state observation.
            &*self.table.get()
        };
        let Some(fcb) = find_file_control_block_in_table(table, node) else {
            return Ok(());
        };
        let fcb = unsafe {
            // SAFETY: The table owns this FCB and the resource remains held for the observation.
            fcb.as_ref()
        };
        let state = unsafe {
            // SAFETY: The ledger resource serializes this FCB open-state observation.
            &*fcb.open_state.get()
        };
        state.ensure_namespace_replaceable()
    }
}

impl VolumeControlBlock {
    /// Opens or reuses an existing node's FCB and records its share claim atomically.
    /// # Errors
    ///
    /// Returns an error when FCB allocation/reference growth or Windows share validation fails.
    #[expect(
        unsafe_code,
        reason = "reopening reaches the mounted stream owner through the actor-retained raw pointer and mutates the ledger under its own resource"
    )]
    pub(crate) fn open_existing_file_control_block(
        volume: NonNull<Self>,
        stream: CommittedNodeStreamMetadata,
        file_object: KernelFileObject,
        desired_access: GrantedAccess,
        share_access: ShareAccess,
        policy: ExistingNodeOpenPolicy,
    ) -> DriverResult<ExistingFileControlBlockAdmission> {
        let owner = unsafe {
            // SAFETY: Actor admission retains this immutable mounted stream owner. Ledger
            // mutations use its independent synchronization; actor state is a separate allocation.
            volume.as_ref()
        };
        owner
            .file_control_blocks
            .open_existing(ExistingFileControlBlockOpen {
                volume,
                trace: owner.trace,
                stream,
                file_object,
                desired_access,
                policy,
                share_access,
            })
    }
}
/// Records a share claim and then publishes one additional FILE_OBJECT reference.
/// # Errors
///
/// Returns an error without changing either count when reference growth or share validation fails.
#[expect(
    unsafe_code,
    reason = "reuse accounting mutates UnsafeCell open state and native share maps through a table-validated FCB pointer"
)]
fn record_reused_file_control_block_open(
    table: &FcbRegistry,
    fcb: NonNull<FileControlBlock>,
    file_object: KernelFileObject,
    desired_access: GrantedAccess,
    share_access: ShareAccess,
    share_check: FileControlBlockShareCheck,
) -> DriverResult<NonZeroU32> {
    let mut state = ledger_file_control_block_open_state(table, fcb);
    if unsafe {
        // SAFETY: The ledger lookup above established this pinned FCB's current table membership.
        fcb.as_ref().is_paging_file()
    } && (!matches!(share_check, FileControlBlockShareCheck::ExistingNode(policy)
            if policy.file_mode == crate::irp::CreateFileMode::PagingFile)
        || unsafe {
            // SAFETY: The same retained table member provides a locked native map observation.
            fcb.as_ref().paging_file_length() == 0
        })
    {
        return Err(DriverError::ShareAccessConflict);
    }
    let state = unsafe {
        // SAFETY: The caller holds the ledger resource exclusively and the helper validated this
        // state pointer against the owning table.
        state.as_mut()
    };
    let references = state.next_file_object_reference()?;
    let open_count =
        state.record_share_access(file_object, desired_access, share_access, share_check)?;
    state.lifetime = references;
    Ok(open_count)
}

/// Records the first share claim on a newly inserted FCB.
/// # Errors
///
/// Returns an error when Windows rejects the requested share claim.
#[expect(
    unsafe_code,
    reason = "share accounting mutates UnsafeCell open state through a table-validated FCB pointer under the executive resource"
)]
fn record_file_control_block_share(
    table: &FcbRegistry,
    fcb: NonNull<FileControlBlock>,
    file_object: KernelFileObject,
    desired_access: GrantedAccess,
    share_access: ShareAccess,
    share_check: FileControlBlockShareCheck,
) -> DriverResult<NonZeroU32> {
    let mut state = ledger_file_control_block_open_state(table, fcb);
    let state = unsafe {
        // SAFETY: The caller holds the ledger resource exclusively and the helper validated this
        // state pointer against the owning table.
        state.as_mut()
    };
    state.record_share_access(file_object, desired_access, share_access, share_check)
}

/// Consumes one handle lease and removes the FCB only after the stream becomes reclaimable.
#[expect(
    unsafe_code,
    reason = "the ledger resource uniquely owns stream-lifetime mutation and table removal"
)]
fn release_file_object_lease_in_table(
    table: &mut FcbRegistry,
    fcb: NonNull<FileControlBlock>,
    native_resident: bool,
) -> Option<Pin<Box<FileControlBlock>>> {
    let Some(index) = table.pointer_index(fcb) else {
        KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
    };
    let mut state = ledger_file_control_block_open_state(table, fcb);
    let reclaimable = unsafe {
        // SAFETY: The caller holds the ledger resource and table ownership was validated above.
        state.as_mut()
    }
    .release_file_object_reference(native_resident);
    if !reclaimable {
        return None;
    }
    match table.swap_remove(index) {
        Some(removed) => Some(removed),
        None => KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck(),
    }
}

/// Adds one node-keyed mutation reservation under the caller-held ledger resource.
/// # Errors
///
/// Returns insufficient resources without changing the registry on count or capacity exhaustion.
fn begin_oplock_mutation(
    mutations: &mut DriverVec<OplockMutationEntry>,
    node: NodeId,
) -> DriverResult<()> {
    if let Some(entry) = mutations
        .as_mut_slice()
        .iter_mut()
        .find(|entry| entry.node == node)
    {
        entry.count = entry
            .count
            .get()
            .checked_add(1)
            .and_then(NonZeroU32::new)
            .ok_or(DriverError::InsufficientResources)?;
        return Ok(());
    }
    mutations.try_push(OplockMutationEntry {
        node,
        count: NonZeroU32::MIN,
    })
}

/// Removes one exact node-keyed mutation reservation under the ledger resource.
fn release_oplock_mutation(mutations: &mut DriverVec<OplockMutationEntry>, node: NodeId) {
    let Some(index) = mutations.iter().position(|entry| entry.node == node) else {
        KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
    };
    let Some(entry) = mutations.as_mut_slice().get_mut(index) else {
        KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
    };
    if entry.count.get() > 1 {
        entry.count = NonZeroU32::new(entry.count.get() - 1).unwrap_or_else(|| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        });
        return;
    }
    if mutations.swap_remove(index).is_none() {
        KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
    }
}

/// Reports whether a node has no active mutation reservation in the current ledger snapshot.
fn oplock_grant_available(mutations: &DriverVec<OplockMutationEntry>, node: NodeId) -> bool {
    mutations.iter().all(|entry| entry.node != node)
}

/// Finds a VCB-owned FCB by node identity.
fn find_file_control_block_in_table(
    table: &FcbRegistry,
    node: NodeId,
) -> Option<NonNull<FileControlBlock>> {
    table
        .node_index(node)
        .and_then(|index| table.get(index))
        .map(|fcb| NonNull::from(fcb.as_ref().get_ref()))
}

/// Returns one ledger-owned FCB's open-state address after validating table ownership.
fn ledger_file_control_block_open_state(
    table: &FcbRegistry,
    fcb: NonNull<FileControlBlock>,
) -> NonNull<FileControlBlockOpenState> {
    let fcb = table
        .pointer_index(fcb)
        .and_then(|index| table.get(index))
        .map(|candidate| candidate.as_ref().get_ref())
        .unwrap_or_else(|| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        });
    NonNull::new(fcb.open_state.get()).unwrap_or_else(|| {
        KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
    })
}
