//! Shared stream registry, share-access accounting, and child-creation admission.

use super::*;

/// Pinned FCB ownership and its inode and address indexes.
mod registry;
/// Executive resource that serializes ledger access.
mod resource;
/// Reserved retained owner and final stream-to-actor transfer.
mod retained;
pub(crate) use retained::{RegularFileBacking, ReservedRetainedRecipient, RetainedStreamLoan};
/// Section exclusion and projection of accepted metadata.
mod sections;
pub(crate) use sections::{
    PreparedStreamDeletion, PreparedStreamPublication, PreparedStreamSizeChange,
    PreparedStreamSizeChanges, PreparedStreamWriteOpen, StreamDeletionLease, StreamGrowthCopy,
    StreamPublicationPreparation, StreamSizeChangeLease, StreamSizeChangePlan, StreamSizeIntent,
    StreamWriteOpenLease,
};

use registry::FcbRegistry;
use resource::FileControlBlockLedgerLock;
use retained::RetainedDrain;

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
    /// Stable-address executive resource that owns every table/share/reference transition.
    lock: FileControlBlockLedgerLock<LedgerTables>,
    /// The reactor shares only this independently allocated event, not a stream pointer.
    wake: ext4_shared::Shared<crate::irp::reactor::ReactorWake>,
    /// Lock-published hint; the sparse row remains the sole reclaim authority.
    retained_ready: core::sync::atomic::AtomicBool,
    /// Timer demand derived from handle and deferred-lease transitions under the ledger lock.
    native_residents: NativeResidentCount,
}

/// Only the ledger resource serializes writers. The actor reads the projection without
/// borrowing any FCB. Recheck and reclamation still require the actual locked stream state.
#[derive(Default)]
struct NativeResidentCount(core::sync::atomic::AtomicUsize);

impl NativeResidentCount {
    /// Insertions start with a handle and removals require a reclaimable stream.
    /// Reopening and both lease releases are the only edges across the resident set.
    fn publish(&self, current: &mut StreamLifetimeState, next: StreamLifetimeState) {
        let was_resident = current.native_residency_recheck_pending();
        *current = next;
        let resident = next.native_residency_recheck_pending();
        if was_resident == resident {
            return;
        }
        let count = self.0.load(Ordering::Relaxed);
        let updated = if resident {
            count.checked_add(1)
        } else {
            count.checked_sub(1)
        }
        .unwrap_or_else(|| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        });
        self.0.store(updated, Ordering::Release);
    }

    /// The shared timer is needed until the last handle-free native stream leaves the set.
    fn pending(&self) -> bool {
        self.0.load(Ordering::Acquire) != 0
    }
}

/// Ledger collections reachable only through a guard of the ledger resource.
pub(super) struct LedgerTables {
    /// Pinned FCB ownership and its indexes.
    pub(super) table: FcbRegistry,
    /// Node-keyed mutation reservations that remain authoritative without a resident FCB.
    oplock_mutations: DriverVec<OplockMutationEntry>,
    /// Advanced by each share removal of a handle that cleanup was already releasing.
    handle_releases: HandleReleaseGeneration,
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

/// Native destruction must precede publication of an optional retained drain acknowledgment.
struct DetachedReclaimableStream {
    /// Owns the detached FCB until its native destructor has returned.
    block: Pin<Box<FileControlBlock>>,
    /// Optional retained row that must not become ready during native destruction.
    drain: Option<RetainedDrain>,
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
    /// An atomic create may bypass its own grant barrier, but not a peer's barrier or a pending
    /// retained disposition on any link of the stream.
    #[expect(
        unsafe_code,
        reason = "the live lease retains its owning mounted ledger"
    )]
    pub(crate) fn permits_atomic_grant(&self) -> bool {
        let owner = unsafe {
            // SAFETY: This lease's mounted operation retains the ledger through release.
            self.owner.as_ref()
        };
        let tables = owner.lock.acquire();
        if let Some((_, state)) = tables.table.entry(StreamKey::Current(self.node))
            && state.locations.retained_unlink_armed()
        {
            return false;
        }
        tables
            .oplock_mutations
            .iter()
            .any(|entry| entry.node == self.node && entry.count == NonZeroU32::MIN)
    }

    /// A node number identifies the disposition stream only within its originating mount.
    pub(super) fn covers_stream(&self, ledger: &FileControlBlockLedger, node: NodeId) -> bool {
        self.owner == NonNull::from(ledger) && self.covers_node(node)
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

/// Pins a replacement victim until the namespace change and any orphan owner are visible.
#[derive(Debug)]
pub(crate) struct PreparedFileReplacement {
    /// Keeps a cleaned stream alive while MM, cache or deferred users still reference it.
    stream: DeferredStreamLease,
    /// File-ID opens and opens through other hard links need no location update.
    link: Option<super::opened_location::PreparedLinkRemoval>,
}

impl PreparedFileReplacement {
    /// Consumes only the removed link after an accepted replacement. Retained handles then
    /// report the deletion, so fast metadata queries must defer to the link table.
    #[expect(
        unsafe_code,
        reason = "link removal is published through the ledger that issued this replacement's stream lease"
    )]
    pub(crate) fn publish(self) {
        let Self { stream, link } = self;
        if let Some(link) = link {
            let owner = unsafe {
                // SAFETY: The lease retains an FCB entry, which cannot outlive its ledger.
                stream.owner.as_ref()
            };
            owner.with_opened_locations(stream.fcb, |_links| link.publish());
        }
        drop(stream);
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
    /// Propagates drain setup and native failures. An image that cannot be flushed or a section
    /// remaining after purge prevents the actor from receiving a completion token.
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

/// Regular-file retention before any potentially blocking cache coherence work.
#[derive(Debug)]
pub(crate) struct StreamFreezeLease {
    /// Retains stream allocation independently from the requesting handle.
    stream: StreamCacheLease,
    /// Only this file can consume the frozen stream.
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
        reason = "the permit reaches its owning ledger through the raw owner pointer that the enclosing stream lease keeps live"
    )]
    fn drop(&mut self) {
        let owner = unsafe {
            // SAFETY: The enclosing stream lease drops after this admission permit.
            self.owner.as_ref()
        };
        let mut tables = owner.lock.acquire();
        let table = &mut tables.table;
        table
            .open_state_mut(self.fcb)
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

impl StreamFreezeLease {
    /// Flushes and purges old data, excludes mappings and returns frozen-data authority.
    /// # Errors
    /// Rejects incompatible paging state or mapped sections. Storage, section admission and native
    /// flush or purge failures propagate before a freeze token is issued.
    pub(crate) fn execute(self) -> DriverResult<FrozenStream> {
        let section = self
            .stream
            .stream()
            .stream_context
            .prepare_section_mutation(
                crate::kernel::section::SectionMutationOperation::Freeze,
                crate::kernel::section::PurgeFailurePolicy::WaitForScans,
            )?;
        Ok(FrozenStream {
            _section: section,
            stream: self.stream,
            node: self.node,
        })
    }
}

/// Frozen data survives resolve retries and is released after committed file publication.
#[derive(Debug)]
pub(crate) struct FrozenStream {
    /// Release before stream retention, so no callback can outlive its synchronization allocation.
    _section: crate::kernel::section::SealedSectionMutation,
    /// Keeps the frozen stream alive independently from cleanup of the requesting handle.
    stream: StreamCacheLease,
    /// Exact file whose data is frozen.
    node: ext4_core::FileNodeId,
}

impl FrozenStream {
    /// Confirms the operation addresses the retained frozen stream.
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
    /// Selects the exact stream referenced by this paging request even after handle cleanup.
    /// # Errors
    /// Rejects a mismatched FILE_OBJECT or retired FCB.
    #[expect(
        unsafe_code,
        reason = "the paging lease pins this exact ledger entry until the returned borrow ends"
    )]
    pub(crate) fn stream(&self, object: ActiveFileObject<'_>) -> DriverResult<&FileControlBlock> {
        self.file(object)?;
        // SAFETY: The deferred stream lease holds the validated FCB across the borrow.
        Ok(unsafe { self.retained.fcb.as_ref() })
    }

    /// Time at which the data of this paging write was modified, or `None` when only the writeback
    /// itself can date it.
    /// # Errors
    /// Rejects a mismatched FILE_OBJECT or retired FCB.
    pub(crate) fn cached_write_time(
        &self,
        object: ActiveFileObject<'_>,
    ) -> DriverResult<Option<i64>> {
        Ok(self.stream(object)?.stream_context.cached_write_time())
    }

    /// Revalidates the retained allocation before addressing ext4 from a resumed paging request.
    /// # Errors
    ///
    /// Rejects a different file object or an unretained allocation as an invariant failure.
    /// Retirement returns `FileClosed`; a directory or symlink returns `WrongInodeKind`.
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
        let tables = owner.lock.acquire();
        let table = &tables.table;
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
    pub(super) fn stream(&self) -> &FileControlBlock {
        unsafe {
            // SAFETY: `retained` keeps this exact table entry alive through the worker call.
            self.retained.fcb.as_ref()
        }
    }

    /// Drops only unused native sections from a detached stream before logical dismount.
    /// # Errors
    /// A live section vetoes the drain; cached writeback failures are not ignored.
    pub(crate) fn close_unused_retained_sections(&self) -> DriverResult<()> {
        self.stream()
            .stream_context
            .close_unused_retained_sections()
    }

    /// Flushes every dirty page in the shared stream cache.
    /// # Errors
    ///
    /// Propagates storage revocation or a stream-resource failure as well as a failed native flush.
    pub(crate) fn flush(&self) -> DriverResult<()> {
        self.stream().stream_context.flush_cache()
    }

    /// Writes back a retained stream during terminal close.
    /// # Errors
    /// Propagates storage, stream-resource and native flush or purge failures. A retained view by
    /// itself does not prevent terminal writeback.
    pub(crate) fn close_writeback(&self) -> DriverResult<()> {
        self.stream().stream_context.close_cache_writeback()
    }

    /// Flushes and purges the shared cache before direct or size-changing I/O.
    /// # Errors
    ///
    /// Propagates setup, storage and purge failures under the requested scan policy. Waiting for
    /// section admission can require plan revalidation even after a successful purge.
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
    /// Propagates setup and native failures. Unlike terminal writeback, volume locking rejects an
    /// image that cannot be flushed or any section still resident after the purge.
    pub(crate) fn drain_for_volume_lock(&self) -> DriverResult<()> {
        self.stream().stream_context.drain_cache_for_volume_lock()
    }
}

impl FileObjectCacheLease {
    /// Executes the MDL protocol while the containing work item retains the suspended IRP.
    /// # Errors
    ///
    /// Rejects a mismatched request, file object or occupied MDL slot. Propagates range, storage,
    /// cache admission and native transfer errors without mapping the MDL as a byte buffer.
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
    /// Rejects a mismatched request or file object, an invalid prefix or a failed mapping. A
    /// nonempty range past EOF requires plan revalidation; cache setup, media admission and the
    /// native read can also fail.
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
    /// Rejects a mismatched request or file object, an invalid prefix or a failed mapping. A stale
    /// range or lost eligibility requires plan revalidation. Write backpressure is distinct from
    /// cache setup, media admission and native copy failures.
    pub(crate) fn write(
        &self,
        request: crate::irp::PendingIrpLease<'_>,
        offset: i64,
        length: usize,
        retrying: bool,
    ) -> DriverResult<()> {
        let transfer = self.write_transfer(request, length)?;
        self.stream
            .stream()
            .stream_context
            .cached_write(offset, transfer, retrying)
    }

    /// Binds a captured write prefix to the FILE_OBJECT that this lease retains.
    /// # Errors
    /// Rejects a request of another kind or FILE_OBJECT and a prefix beyond its captured length.
    fn write_transfer<'owner>(
        &self,
        request: crate::irp::PendingIrpLease<'owner>,
        length: usize,
    ) -> DriverResult<crate::irp::CacheWriteTransfer<'owner>> {
        let transfer = request.cache_write_transfer(length)?;
        if transfer.file_object() != self.file_object.as_non_null() {
            return Err(DriverError::InternalInvariantViolation);
        }
        Ok(transfer)
    }

    /// Asks the Cache Manager, without waiting, whether it accepts `length` more dirty bytes from
    /// the active request that retains this FILE_OBJECT.
    pub(crate) fn admits_growth_copy(
        &self,
        file_object: ActiveFileObject<'_>,
        length: u32,
        retrying: bool,
    ) -> bool {
        file_object.address() == self.file_object
            && self
                .stream
                .stream()
                .stream_context
                .admits_growth_copy(file_object, length, retrying)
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
    reason = "the guarded collections hold raw FCB pointers whose ledger-owned state the executive resource serializes rather than a Rust lock"
)]
// SAFETY: The ledger collections are reachable only through a guard of `lock`, and every access
// to an FCB's ledger-owned mutable fields is serialized by the same resource.
unsafe impl Sync for FileControlBlockLedger {}

impl fmt::Debug for FileControlBlockLedger {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileControlBlockLedger(..)")
    }
}

impl Drop for FileControlBlockLedger {
    fn drop(&mut self) {
        let tables = self.tables_mut();
        if !tables.table.is_empty()
            || !tables.table.retained.is_empty()
            || !tables.oplock_mutations.is_empty()
        {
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
struct ExistingFileControlBlockOpen<'claim> {
    /// Mounted-volume identity that owns the stream.
    volume: NonNull<VolumeControlBlock>,
    /// Write-only event capability inherited from the mounted volume owner.
    trace: OperationalTrace,
    /// Committed metadata and source epoch for this existing stream if it needs a new FCB.
    stream: CommittedNodeStreamMetadata,
    /// FILE_OBJECT, link and access admitted together.
    claim: ShareClaim<'claim>,
    /// Existing-node operation access that participates in share validation.
    policy: ExistingNodeOpenPolicy,
}

/// Common construction and share-admission facts for one ledger open.
#[derive(Clone, Copy, Debug)]
struct FileControlBlockOpen<'claim> {
    /// Mounted-volume identity that owns the stream.
    volume: NonNull<VolumeControlBlock>,
    /// Committed metadata and source epoch supplied when constructing an FCB.
    stream: CommittedNodeStreamMetadata,
    /// Write-only event capability inherited from the mounted volume owner.
    trace: OperationalTrace,
    /// FILE_OBJECT, link and access admitted together.
    claim: ShareClaim<'claim>,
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
#[derive(Debug)]
pub(crate) struct ExistingFileControlBlockAdmission {
    /// Open FCB reference and recorded share claim.
    fcb: NonNull<FileControlBlock>,
    /// Whether the stream existed before this claim was recorded.
    residency: ExistingStreamResidency,
    /// Recorded stream and link share claim.
    share: AdmittedShare,
}

impl ExistingFileControlBlockAdmission {
    /// Transfers the FCB and share claim whose rollback create must now own, with the
    /// pre-admission residency fact.
    pub(crate) fn into_parts(
        self,
    ) -> (
        NonNull<FileControlBlock>,
        ExistingStreamResidency,
        AdmittedShare,
    ) {
        (self.fcb, self.residency, self.share)
    }
}

/// Exact first-open FCB/share claim for one transaction-local node.
#[derive(Debug)]
pub(crate) struct NewFileControlBlockAdmission {
    /// Newly inserted FCB retained by the recorded FILE_OBJECT claim.
    fcb: NonNull<FileControlBlock>,
    /// Recorded share claim, proven to be the only one when the staged node entered the ledger.
    share: AdmittedShare,
}

impl NewFileControlBlockAdmission {
    /// Transfers the newly inserted FCB and the share claim whose rollback create must now own.
    pub(crate) fn into_parts(self) -> (NonNull<FileControlBlock>, AdmittedShare) {
        (self.fcb, self.share)
    }
}

impl FileControlBlockLedger {
    /// Selects a link below native share admission, which requires the I/O Manager.
    /// # Errors
    /// An existing link pending deletion returns `DeletePending`. Creating or retaining the table,
    /// reserving a slot or increasing reference and active-handle counts can also fail.
    #[cfg(test)]
    pub(super) fn host_acquire_link(
        &self,
        fcb: NonNull<FileControlBlock>,
        location: &OpenedLocation,
    ) -> DriverResult<OpenedLocationLease> {
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        let state = table.open_state_mut(fcb);
        state.locations.acquire(location)
    }

    /// Classifies the unclosed handles that hold one directory entry of `node`.
    pub(super) fn link_handle_use(&self, node: NodeId, location: &OpenedLocation) -> LinkHandleUse {
        let tables = self.lock.acquire();
        let table = &tables.table;
        table
            .entry(StreamKey::Current(node))
            .map_or(LinkHandleUse::Unopened, |(_, state)| {
                state.locations.handle_use(location)
            })
    }

    /// Pins one tracked entry of an inode that keeps another hard link. The stream stays linked,
    /// so its other handles, including opens in progress, need no agreement.
    /// # Errors
    /// Rejects a pending deletion of the entry and exhausted leases.
    pub(super) fn prepare_link_replacement(
        &self,
        node: NodeId,
        location: &OpenedLocation,
    ) -> DriverResult<Option<PreparedFileReplacement>> {
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        let Some((stream, state)) = table.entry_mut(StreamKey::Current(node)) else {
            return Ok(None);
        };
        let fcb = NonNull::from(stream);
        let Some(link) = state.locations.prepare_removal(location)? else {
            return Ok(None);
        };
        state.acquire_deferred_lease()?;
        Ok(Some(PreparedFileReplacement {
            stream: DeferredStreamLease {
                owner: NonNull::from(self),
                fcb,
            },
            link: Some(link),
        }))
    }

    /// Pins an existing stream that loses its final link, and its selected spelling, under the
    /// same ledger lock.
    /// # Errors
    /// Rejects stale allocations, incompatible or provisional opens and exhausted leases.
    pub(super) fn prepare_file_replacement(
        &self,
        origin: &ext4_core::RetainedLinkIdentity,
        location: &OpenedLocation,
    ) -> DriverResult<Option<PreparedFileReplacement>> {
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        let node = origin.node();
        let Some((stream, state)) = table.entry_mut(StreamKey::Current(node)) else {
            return Ok(None);
        };
        let fcb = NonNull::from(stream);
        if !origin.matches_allocation(node, stream.allocation_generation())
            || stream.is_paging_file()
        {
            return Err(DriverError::CannotDelete);
        }
        if !state.retained_cohort_ready() {
            return Err(DriverError::ShareAccessConflict);
        }
        let link = state.locations.prepare_removal(location)?;
        state.acquire_deferred_lease()?;
        Ok(Some(PreparedFileReplacement {
            stream: DeferredStreamLease {
                owner: NonNull::from(self),
                fcb,
            },
            link,
        }))
    }

    /// Prepares a current destination link's spelling change without changing its identity.
    /// # Errors
    /// Returns finite reference exhaustion; an inode without a selected link needs no publication.
    pub(super) fn prepare_link_rename(
        &self,
        node: NodeId,
        source: &OpenedLocation,
        destination: OpenedLocation,
    ) -> DriverResult<Option<PreparedLinkRename>> {
        let tables = self.lock.acquire();
        let table = &tables.table;
        let Some((_, state)) = table.entry(StreamKey::Current(node)) else {
            return Ok(None);
        };
        state.locations.prepare_rename(source, destination)
    }

    /// Borrows the ledger collections through exclusive ownership of the ledger.
    pub(super) fn tables_mut(&mut self) -> &mut LedgerTables {
        self.lock.get_mut()
    }

    /// Creates an empty synchronized FCB ledger and its native resource.
    /// # Errors
    ///
    /// Returns an error when the stable executive resource cannot be allocated or initialized.
    pub(super) fn try_new() -> DriverResult<Self> {
        Ok(Self {
            lock: FileControlBlockLedgerLock::try_new(LedgerTables {
                table: FcbRegistry::new(),
                oplock_mutations: DriverVec::new(),
                handle_releases: HandleReleaseGeneration::INITIAL,
            })?,
            wake: crate::irp::reactor::ReactorWake::try_new()?,
            retained_ready: core::sync::atomic::AtomicBool::new(false),
            native_residents: NativeResidentCount::default(),
        })
    }

    /// Retains the ledger's signaling object without borrowing the ledger across actor turns.
    /// # Errors
    /// Returns reference exhaustion while mounting the reactor or reserving a retained recipient.
    pub(super) fn acquire_reactor_wake(
        &self,
    ) -> DriverResult<ext4_shared::Shared<crate::irp::reactor::ReactorWake>> {
        Ok(self.wake.try_acquire()?)
    }

    /// Opens an existing-node FCB and atomically records its share claim.
    /// # Errors
    ///
    /// Propagates candidate construction or insertion failure, resident paging and reference
    /// limits, and the operation and share checks for the requested open.
    fn open_existing(
        &self,
        request: ExistingFileControlBlockOpen<'_>,
    ) -> DriverResult<ExistingFileControlBlockAdmission> {
        self.open(FileControlBlockOpen {
            volume: request.volume,
            stream: request.stream,
            trace: request.trace,
            claim: request.claim,
            share_check: FileControlBlockShareCheck::ExistingNode(request.policy),
        })
    }

    /// Opens a staged-new-node FCB and atomically records its share claim.
    /// # Errors
    ///
    /// Rejects a staged node already in the ledger. Candidate construction, insertion or the
    /// first share claim can also fail. An unexpected initial open count is terminal.
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes unique staged-node FCB insertion"
    )]
    pub(super) fn open_new(
        &self,
        volume: NonNull<VolumeControlBlock>,
        stream: StagedNodeStreamMetadata,
        trace: OperationalTrace,
        claim: ShareClaim<'_>,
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
            let mut tables = self.lock.acquire();
            let table = &mut tables.table;
            if table.node_index(node).is_some() {
                discarded = Some(candidate);
                Err(DriverError::InternalInvariantViolation)
            } else {
                match table.try_push_owned(candidate) {
                    Ok(()) => match record_file_control_block_share(
                        table,
                        fcb,
                        claim,
                        FileControlBlockShareCheck::NewNode,
                    ) {
                        Ok(share) => {
                            if share.open_count != NonZeroU32::MIN {
                                KernelWideInconsistency::file_control_block_ownership_corruption()
                                    .bugcheck();
                            }
                            Ok(NewFileControlBlockAdmission { fcb, share })
                        }
                        Err(error) => {
                            removed = release_file_object_lease_in_table(
                                &self.native_residents,
                                table,
                                fcb,
                                false,
                            );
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
        self.finish_detached_stream(removed);
        drop(discarded);
        result
    }

    /// Opens or creates one ledger entry and records the FILE_OBJECT share claim atomically.
    /// # Errors
    ///
    /// A resident FCB can reject a different allocation, paging-file use or reference growth.
    /// Constructing, binding or inserting a first FCB can also fail. Both paths enforce the
    /// existing-node oplock policy, sharing checks and handle-count limit.
    #[expect(
        unsafe_code,
        reason = "opening borrows the VCB's pinned stream field through a raw pointer that the owning VCB keeps live"
    )]
    fn open(
        &self,
        request: FileControlBlockOpen<'_>,
    ) -> DriverResult<ExistingFileControlBlockAdmission> {
        let FileControlBlockOpen {
            volume,
            stream,
            trace,
            claim,
            share_check,
        } = request;
        let node = stream.node();
        let generation = stream.snapshot().allocation_generation();
        if let Some(result) = self.try_open_present(node, generation, claim, share_check) {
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
            let mut tables = self.lock.acquire();
            let table = &mut tables.table;
            match table.existing_open_candidate(node, generation) {
                Some(Err(error)) => {
                    discarded = Some(candidate);
                    Err(error)
                }
                Some(Ok(fcb)) => {
                    discarded = Some(candidate);
                    record_reused_file_control_block_open(
                        &self.native_residents,
                        table,
                        fcb,
                        claim,
                        share_check,
                    )
                    .map(|share| ExistingFileControlBlockAdmission {
                        fcb,
                        residency: ExistingStreamResidency::Resident,
                        share,
                    })
                }
                None => {
                    let fcb = NonNull::from(candidate.as_ref().get_ref());
                    match table.try_push_owned(candidate) {
                        Ok(()) => {
                            match record_file_control_block_share(table, fcb, claim, share_check) {
                                Ok(share) => Ok(ExistingFileControlBlockAdmission {
                                    fcb,
                                    residency: ExistingStreamResidency::FirstOpen,
                                    share,
                                }),
                                Err(error) => {
                                    removed = release_file_object_lease_in_table(
                                        &self.native_residents,
                                        table,
                                        fcb,
                                        false,
                                    );
                                    Err(error)
                                }
                            }
                        }
                        Err(error) => {
                            let (error, candidate) = error.into_parts();
                            discarded = Some(candidate);
                            Err(error)
                        }
                    }
                }
            }
        };
        self.finish_detached_stream(removed);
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

    /// Inserts one committed FCB and its initial lifetime reference for the RAM actor fixture.
    ///
    /// Starts below native FILE_OBJECT sharing: the host has no I/O Manager. The owning table,
    /// stream generation, Close, and deferred lease transitions are the production objects.
    /// # Errors
    /// Returns committed stream construction, duplicate insertion, or allocation failure.
    #[cfg(test)]
    pub(super) fn host_committed_recipient(
        &self,
        volume: &VolumeControlBlock,
        stream: CommittedNodeStreamMetadata,
    ) -> DriverResult<NonNull<FileControlBlock>> {
        let candidate = self.committed_file_control_block(
            NonNull::from(volume),
            &volume.stream_context,
            stream,
            volume.trace,
        )?;
        let fcb = NonNull::from(candidate.as_ref().get_ref());
        let installed = self.lock.acquire().table.try_push_owned(candidate);
        installed.map_err(|error| error.into_parts().0)?;
        Ok(fcb)
    }

    /// Reuses only the authenticated resident generation or returns its mismatch without allocating.
    fn try_open_present(
        &self,
        node: NodeId,
        generation: ext4_core::InodeGeneration,
        claim: ShareClaim<'_>,
        share_check: FileControlBlockShareCheck,
    ) -> Option<DriverResult<ExistingFileControlBlockAdmission>> {
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        let fcb = match table.existing_open_candidate(node, generation)? {
            Ok(fcb) => fcb,
            Err(error) => return Some(Err(error)),
        };
        Some(
            record_reused_file_control_block_open(
                &self.native_residents,
                table,
                fcb,
                claim,
                share_check,
            )
            .map(|share| ExistingFileControlBlockAdmission {
                fcb,
                residency: ExistingStreamResidency::Resident,
                share,
            }),
        )
    }

    /// Records that cleanup now owns one handle's share removal.
    pub(super) fn begin_handle_release(&self, fcb: NonNull<FileControlBlock>) {
        let mut tables = self.lock.acquire();
        tables.table.open_state_mut(fcb).shares.begin_release();
    }

    /// Releases a share claim and selects ready link deletions while retaining the FCB.
    pub(super) fn release_share_access(
        &self,
        fcb: NonNull<FileControlBlock>,
        file_object: KernelFileObject,
        location: &OpenedLocationLease,
        release: HandleRelease,
        retained_share: RetainedShareClass,
    ) -> FileCleanupDisposition {
        let mut guard = self.lock.acquire();
        let tables = &mut *guard;
        let state = tables.table.open_state_mut(fcb);
        state.remove_share_access(file_object, release, retained_share, location.link());
        let disposition = state.locations.cleanup_link(location, file_object);
        if release == HandleRelease::Releasing {
            tables.handle_releases = tables.handle_releases.advanced();
        }
        disposition
    }

    /// Mutates open/link authority under ledger exclusion and updates only the native query gate.
    #[expect(
        unsafe_code,
        reason = "the retained FCB and ledger guard own link mutation and its native projection"
    )]
    fn with_open_state_projection<R>(
        &self,
        fcb: NonNull<FileControlBlock>,
        operation: impl FnOnce(&mut FileControlBlockOpenState) -> R,
    ) -> R {
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        let state = table.open_state_mut(fcb);
        let result = operation(state);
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
    /// Mutates the selected links and projects the corresponding native namespace hint.
    fn with_opened_locations<R>(
        &self,
        fcb: NonNull<FileControlBlock>,
        operation: impl FnOnce(&mut OpenedLocations) -> R,
    ) -> R {
        self.with_open_state_projection(fcb, |state| operation(&mut state.locations))
    }

    /// Arms the exact private link only if the cohort and its idle stream still qualify.
    /// # Errors
    /// An incomplete share or a conflicting disposition on the selected link prevents arming.
    pub(super) fn arm_retained_delete(
        &self,
        fcb: NonNull<FileControlBlock>,
        pending: PendingFileDeletion,
    ) -> DriverResult<()> {
        self.with_open_state_projection(fcb, |state| {
            if !state.retained_cohort_ready() || !state.has_active_handle() {
                return Err(DriverError::NotSupported);
            }
            state.locations.arm_retained_delete(pending)
        })
    }

    /// Publishes only the now-attached share's narrow retention cohort member.
    pub(super) fn publish_retained_share_attachment(&self, fcb: NonNull<FileControlBlock>) {
        self.lock
            .acquire()
            .table
            .open_state_mut(fcb)
            .publish_retained_share_attachment();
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
        issuer: KernelFileObject,
        deletion: crate::irp::CreateDeletion,
    ) {
        self.with_opened_locations(fcb, |_links| {
            location.clear_pending(Some((issuer, deletion)))
        });
    }
    /// Checks the real pre-share latch, then models native success without calling the host stub.
    /// # Errors
    /// Refuses a sealed cohort or active-share count exhaustion without admitting the share.
    #[cfg(test)]
    pub(super) fn host_admit_share(&self, fcb: NonNull<FileControlBlock>) -> DriverResult<()> {
        let mut tables = self.lock.acquire();
        let state = tables.table.open_state_mut(fcb);
        state.require_new_share_admission()?;
        state.shares.host_admit_share()
    }

    /// Accounts for rollback before an opened CCB becomes visible.
    #[cfg(test)]
    pub(super) fn host_rollback_share(&self, fcb: NonNull<FileControlBlock>) {
        self.lock
            .acquire()
            .table
            .open_state_mut(fcb)
            .shares
            .host_retire_share(HandleRelease::Retained);
    }

    /// Models only the native removal's accounting, then enters the exact live link selector.
    #[cfg(test)]
    pub(super) fn host_cleanup_link(
        &self,
        fcb: NonNull<FileControlBlock>,
        location: &OpenedLocationLease,
        issuer: KernelFileObject,
        retained_share: RetainedShareClass,
    ) -> FileCleanupDisposition {
        self.with_open_state_projection(fcb, |state| {
            state.retire_retained_share(retained_share);
            state.shares.host_retire_share(HandleRelease::Retained);
            state.locations.cleanup_link(location, issuer)
        })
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
    /// Publishes the accepted removal of one claimed link.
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
    /// `link` retains the slot that admitted the claim.
    #[expect(
        unsafe_code,
        reason = "native residency is observed through the closing FILE_OBJECT's raw FCB pointer before the ledger resource is taken"
    )]
    pub(super) fn release_share_access_and_reference(
        &self,
        fcb: NonNull<FileControlBlock>,
        file_object: KernelFileObject,
        retained_share: RetainedShareClass,
        link: &LinkLease,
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
            let mut tables = self.lock.acquire();
            let table = &mut tables.table;
            table.open_state_mut(fcb).remove_share_access(
                file_object,
                HandleRelease::Retained,
                retained_share,
                link,
            );
            release_file_object_lease_in_table(&self.native_residents, table, fcb, native_resident)
        };
        self.finish_detached_stream(removed);
    }

    /// Releases one FILE_OBJECT's final FCB reference at close.
    #[expect(
        unsafe_code,
        reason = "close reaches the retained FCB through its raw pointer before releasing its FILE_OBJECT lease"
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
            let mut tables = self.lock.acquire();
            let table = &mut tables.table;
            release_file_object_lease_in_table(&self.native_residents, table, fcb, native_resident)
        };
        self.finish_detached_stream(removed);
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
    pub(super) fn authorize_dismount(&self) -> DriverResult<()> {
        let tables = self.lock.acquire();
        let table = &tables.table;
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

    /// Allocates before taking the ledger resource, then revalidates and retains every stream.
    /// Native cache operations run only after this resource has been released.
    /// # Errors
    /// Returns allocation or lease-capacity failure, or changed membership/admission conditions.
    fn prepare_stream_cache_snapshot(
        &self,
        purpose: StreamCacheSnapshotPurpose,
    ) -> DriverResult<PreparedStreamCacheDrain> {
        let stream_count = {
            let tables = self.lock.acquire();
            let table = &tables.table;
            for (_, state) in table.open_states() {
                if purpose == StreamCacheSnapshotPurpose::VolumeLock && state.has_active_handle() {
                    return Err(DriverError::AccessDenied);
                }
            }
            table.len()
        };

        let mut remaining = DriverVec::try_with_capacity(stream_count)?;
        let mut failed_lease = None;
        let acquisition = {
            let mut tables = self.lock.acquire();
            let table = &mut tables.table;
            if table.len() != stream_count {
                Err(DriverError::InternalInvariantViolation)
            } else {
                let mut result = Ok(());
                for (fcb, state) in table.open_states_mut(stream_count) {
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
                            fcb: NonNull::from(fcb),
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
    /// A completion from another ledger is an invariant violation. Active handles or deferred
    /// work deny access; pending residency rechecks report `STATUS_USER_MAPPED_FILE`.
    pub(super) fn finish_volume_lock_cache_drain(
        &self,
        completed: CompletedStreamCacheDrain,
    ) -> DriverResult<()> {
        if completed.owner != NonNull::from(self) {
            return Err(DriverError::InternalInvariantViolation);
        }
        let tables = self.lock.acquire();
        let table = &tables.table;
        for (_, state) in table.open_states() {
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
    pub(super) fn mark_native_residency_rechecks_due(&self) -> bool {
        let mut tables = self.lock.acquire();
        let mut changed = false;
        let table = &mut tables.table;
        for (_, state) in table.open_states_mut(table.len()) {
            changed |= state.mark_native_residency_recheck_due();
        }
        changed
    }

    /// Executes one bounded pass over due native residents outside the ledger resource.
    ///
    /// Each selected FCB first receives an explicit deferred lease. Dropping that lease performs
    /// the fresh Cc/MM observation and either reclaims the drained stream or returns it to the
    /// shared timer's waiting set.
    pub(super) fn recheck_due_native_residency(&self) {
        // The registry only appends and swap-removes. While the lock is released
        // an unvisited owner can move to a lower index, never past this bound.
        // Reacquire by position and test the current lifetime under the lock.
        let mut tables = self.lock.acquire();
        let mut remaining = tables.table.len();
        loop {
            let next = tables
                .table
                .open_states_mut(remaining)
                .enumerate()
                .rev()
                .find_map(|(index, (candidate, state))| {
                    state.try_acquire_native_residency_recheck().then(|| {
                        (
                            index,
                            DeferredStreamLease {
                                owner: NonNull::from(self),
                                fcb: NonNull::from(candidate),
                            },
                        )
                    })
                });
            let Some((index, lease)) = next else {
                return;
            };
            drop(tables);
            drop(lease);
            if index == 0 {
                return;
            }
            remaining = index;
            tables = self.lock.acquire();
        }
    }

    /// Returns whether the driver-owned delayed-close set is nonempty.
    pub(super) fn native_residency_recheck_pending(&self) -> bool {
        self.native_residents.pending()
    }

    /// Retains the exact file while native preparation excludes every data-changing route.
    /// # Errors
    /// Returns foreign stream or finite deferred-retention failure before preparation.
    pub(super) fn prepare_stream_freeze(
        &self,
        fcb: NonNull<FileControlBlock>,
        file: ext4_core::FileNodeId,
    ) -> DriverResult<StreamFreezeLease> {
        Ok(StreamFreezeLease {
            stream: self.retain_regular_stream(fcb, NodeId::File(file))?,
            node: file,
        })
    }

    /// Protects one active FILE_OBJECT until its cleanup consumes the share obligation.
    /// # Errors
    /// Returns an active relocation conflict or allocation failure without changing protection.
    pub(super) fn protect_file_clusters(
        &self,
        fcb: NonNull<FileControlBlock>,
        file: KernelFileObject,
    ) -> DriverResult<()> {
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        table.open_state_mut(fcb).cluster_mobility.protect(file)
    }

    /// Atomically excludes protection and retains the exact regular stream for relocation.
    /// # Errors
    /// Returns stale identity, protection conflict or deferred-reference exhaustion.
    pub(super) fn prepare_stream_relocation(
        &self,
        fcb: NonNull<FileControlBlock>,
        file: ext4_core::FileNodeId,
    ) -> DriverResult<StreamRelocationLease> {
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        let state = table
            .current_state_mut(NodeId::File(file), fcb)
            .ok_or(DriverError::FileClosed)?;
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
    pub(super) fn retain_regular_stream(
        &self,
        fcb: NonNull<FileControlBlock>,
        node: NodeId,
    ) -> DriverResult<StreamCacheLease> {
        if !matches!(node, NodeId::File(_)) {
            return Err(DriverError::InternalInvariantViolation);
        }
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        table
            .current_state_mut(node, fcb)
            .ok_or(DriverError::InternalInvariantViolation)?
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
    pub(super) fn paging_storage(
        &self,
        fcb: NonNull<FileControlBlock>,
    ) -> Option<ext4_core::ContiguousFileStorage> {
        let tables = self.lock.acquire();
        tables.table.open_state(fcb).paging_storage
    }

    /// Publishes the completed physical observation while native mapping exclusion remains active.
    pub(super) fn publish_paging_storage(
        &self,
        fcb: NonNull<FileControlBlock>,
        storage: ext4_core::ContiguousFileStorage,
    ) {
        let mut tables = self.lock.acquire();
        tables.table.open_state_mut(fcb).paging_storage = Some(storage);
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
    pub(super) fn acquire_oplock_mutation(
        &self,
        file_object: ActiveFileObject<'_>,
        volume: NonNull<VolumeControlBlock>,
    ) -> DriverResult<(OplockMutationLease, OplockStreamLease)> {
        let mut guard = self.lock.acquire();
        let tables = &mut *guard;
        let (fcb, node) = self.validate_deferred_stream(
            &tables.table,
            file_object,
            volume,
            DeferredStreamTarget::Node,
        )?;
        let state = tables.table.open_state_mut(fcb);
        let lifetime = state.lifetime.with_additional_deferred_lease()?;
        begin_oplock_mutation(&mut tables.oplock_mutations, node)?;
        state.lifetime = lifetime;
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
    pub(super) fn acquire_node_oplock_mutation(
        &self,
        node: NodeId,
    ) -> DriverResult<(OplockMutationLease, Option<OplockStreamLease>)> {
        let mut guard = self.lock.acquire();
        let tables = &mut *guard;
        let owner = NonNull::from(self);
        let resident = tables.table.entry_mut(StreamKey::Current(node));
        let prepared = match resident {
            Some((stream, state)) => {
                let lifetime = state.lifetime.with_additional_deferred_lease()?;
                Some((NonNull::from(stream), state, lifetime))
            }
            None => None,
        };
        begin_oplock_mutation(&mut tables.oplock_mutations, node)?;
        let stream = prepared.map(|(fcb, state, lifetime)| {
            state.lifetime = lifetime;
            OplockStreamLease {
                retained: DeferredStreamLease { owner, fcb },
            }
        });
        Ok((OplockMutationLease { owner, node }, stream))
    }

    /// Observes sharing on the stream and the selected link without recording a claim or treating
    /// conflict as terminal admission.
    /// # Errors
    /// A sealed retained cohort rejects even this preflight; a native sharing conflict leaves
    /// both accounting domains unchanged.
    pub(super) fn check_existing_create_sharing(
        &self,
        node: NodeId,
        location: &OpenedLocation,
        file: KernelFileObject,
        access: ExistingOperationAccess,
        sharing: ShareAccess,
    ) -> DriverResult<()> {
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        let Some((_, state)) = table.entry_mut(StreamKey::Current(node)) else {
            return Ok(());
        };
        state.require_new_share_admission()?;
        state.locations.with_prospective_sharing(location, |link| {
            state.shares.check_operation(file, access, sharing, link)
        })
    }

    /// Acquires one oplock lease for an exact provisional create claim.
    /// # Errors
    ///
    /// Returns an ownership invariant or finite deferred-lease failure before FsRtl can observe
    /// the create IRP.
    pub(super) fn acquire_claimed_oplock_stream_lease(
        &self,
        fcb: NonNull<FileControlBlock>,
    ) -> DriverResult<OplockStreamLease> {
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        if !table.pointer_index(fcb).is_some() {
            return Err(DriverError::InternalInvariantViolation);
        }
        table.open_state_mut(fcb).acquire_deferred_lease()?;
        Ok(OplockStreamLease {
            retained: DeferredStreamLease {
                owner: NonNull::from(self),
                fcb,
            },
        })
    }

    /// Reports whether the exact table-owned stream currently permits a new oplock grant.
    pub(super) fn oplock_grant_available(&self, fcb: NonNull<FileControlBlock>) -> bool {
        let tables = self.lock.acquire();
        let node = tables.table.resident(fcb).node();
        !tables
            .table
            .open_state(fcb)
            .locations
            .retained_unlink_armed()
            && oplock_grant_available(&tables.oplock_mutations, node)
    }

    /// The active handle pins the stream through the nonblocking probe. Never hold
    /// the ledger resource across main-resource acquisition. Only a deferred purge
    /// needs an independent lease, revalidated after the probe releases the stream gate.
    /// # Errors
    /// Rejects mismatched identities, storage revocation, or failed worker retention.
    pub(super) fn prepare_direct_purge(
        &self,
        file_object: ActiveFileObject<'_>,
        stream: &FileControlBlock,
        volume: NonNull<VolumeControlBlock>,
    ) -> DriverResult<Option<StreamCacheLease>> {
        {
            let tables = self.lock.acquire();
            let (fcb, _) = self.validate_deferred_stream(
                &tables.table,
                file_object,
                volume,
                DeferredStreamTarget::Node,
            )?;
            if fcb != NonNull::from(stream) {
                return Err(DriverError::InternalInvariantViolation);
            }
        }
        if stream.stream_context.try_complete_empty_purge()? {
            return Ok(None);
        }
        let (retained, _) =
            self.acquire_deferred_stream_lease(file_object, volume, DeferredStreamTarget::Node)?;
        Ok(Some(StreamCacheLease { retained }))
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
    fn acquire_deferred_stream_lease(
        &self,
        file_object: ActiveFileObject<'_>,
        volume: NonNull<VolumeControlBlock>,
        target: DeferredStreamTarget,
    ) -> DriverResult<(DeferredStreamLease, NodeId)> {
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        let (fcb, node) = self.validate_deferred_stream(table, file_object, volume, target)?;
        table.open_state_mut(fcb).acquire_deferred_lease()?;
        Ok((
            DeferredStreamLease {
                owner: NonNull::from(self),
                fcb,
            },
            node,
        ))
    }

    /// Binds a deferred request to a stream in the caller's retained ledger snapshot.
    /// The file object, header and ledger stream must agree on section storage; disagreement
    /// between decoded identities is a terminal invariant violation.
    ///
    /// # Errors
    /// Rejects a volume handle, missing or foreign stream, or the wrong node kind. Propagates
    /// header and section lookup failures.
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
            let mut tables = self.lock.acquire();
            let table = &mut tables.table;
            let Some(index) = table.pointer_index(fcb) else {
                KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
            };
            let lifetime = &mut table.open_state_mut(fcb).lifetime;
            let next = lifetime.without_deferred_lease(native_resident);
            self.native_residents.publish(lifetime, next);
            if next == StreamLifetimeState::Reclaimable {
                table.detach_reclaimable(index)
            } else {
                None
            }
        };
        self.finish_detached_stream(removed);
    }

    /// Completes ordinary native teardown without holding the ledger resource or reclaiming disk.
    fn finish_detached_stream(&self, detached: Option<DetachedReclaimableStream>) {
        let Some(DetachedReclaimableStream { block, drain }) = detached else {
            return;
        };
        drop(block);
        if let Some(drain) = drain {
            let wake = {
                let mut tables = self.lock.acquire();
                let wake = tables.table.retained.finish_drain(drain);
                self.retained_ready
                    .store(true, core::sync::atomic::Ordering::Release);
                wake
            };
            // Ready may let another thread retire the ledger now. This local owner retains
            // only the event, and signaling neither borrows the ledger nor reenters its lock.
            wake.get().notify();
        }
    }

    /// Removes one node-keyed mutation reservation retained independently from FCB residency.
    fn release_oplock_mutation(&self, node: NodeId) {
        let mut tables = self.lock.acquire();
        let mutations = &mut tables.oplock_mutations;
        release_oplock_mutation(mutations, node);
    }

    /// Publishes only the reservation obligation; ext4 remains authoritative for allocation ranges.
    pub(super) fn set_allocation_reservation(
        &self,
        fcb: NonNull<FileControlBlock>,
        reserved: bool,
    ) {
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        table.open_state_mut(fcb).allocation_reserved = reserved;
    }

    /// Checks last-handle and reservation state together under their single owning resource.
    pub(super) fn allocation_release_needed(&self, fcb: NonNull<FileControlBlock>) -> bool {
        let tables = self.lock.acquire();
        let table = &tables.table;
        table.open_state(fcb).allocation_release_needed()
    }

    /// Returns the current user-handle count for one table-owned FCB.
    pub(super) fn stream_open_count(&self, fcb: NonNull<FileControlBlock>) -> u32 {
        let tables = self.lock.acquire();
        let table = &tables.table;
        table.open_state(fcb).shares.active_handle_count()
    }

    /// Requires stream, oplock and retained owner obligations all to have drained.
    pub(super) fn is_empty(&self) -> bool {
        let tables = self.lock.acquire();
        tables.table.is_empty()
            && tables.oplock_mutations.is_empty()
            && tables.table.retained.is_empty()
    }

    /// Checks a selected namespace link; omitted locations are only used for directories.
    /// # Errors
    /// Returns delete-pending when that exact link rejects namespace admission.
    pub(super) fn ensure_location_openable(
        &self,
        node: NodeId,
        location: Option<&OpenedLocation>,
    ) -> DriverResult<()> {
        let tables = self.lock.acquire();
        let table = &tables.table;
        let Some((stream, state)) = table.entry(StreamKey::Current(node)) else {
            return Ok(());
        };
        table.retained.require_linked(NonNull::from(stream))?;
        state.locations.ensure_openable(location)
    }

    /// Ends cached appends to a node's live stream and observes the bytes that they added since
    /// the published epoch. A node without a resident stream has none.
    /// # Errors
    /// Returns a failed native size observation.
    pub(super) fn stop_cached_appends(
        &self,
        node: NodeId,
    ) -> DriverResult<Option<crate::request::file_info::AppendedData>> {
        let tables = self.lock.acquire();
        let table = &tables.table;
        table
            .stream(StreamKey::Current(node))
            .map_or(Ok(None), FileControlBlock::stop_cached_appends)
    }

    /// Reads the sizes of a node's live stream, if one is resident.
    /// # Errors
    /// Returns delete-pending for an unlinked stream or a failed native size observation.
    pub(super) fn resident_stream_sizes(&self, node: NodeId) -> DriverResult<Option<StreamSizes>> {
        let tables = self.lock.acquire();
        let table = &tables.table;
        let Some(stream) = table.stream(StreamKey::Current(node)) else {
            return Ok(None);
        };
        table.retained.require_linked(NonNull::from(stream))?;
        stream.stream_sizes().map(Some)
    }

    /// Snapshots every namespace link through which a handle is still active.
    ///
    /// The snapshot grants no authority. A caller that defers a decision across a suspension
    /// takes a fresh snapshot before acting on it.
    /// # Errors
    /// A link-count overflow returns `InvalidBufferSize`. If bulk reservation fails, the
    /// second walk still tries incremental growth and propagates any failed insertion.
    pub(super) fn open_namespace_links(&self) -> DriverResult<DriverVec<OpenNamespaceLink>> {
        let tables = self.lock.acquire();
        let table = &tables.table;
        // The guarded registry and the actor-owned links cannot change between these walks.
        let mut count = 0_usize;
        for (_, state) in table.open_states() {
            state.locations.report_active_link_parents(|_| {
                count = count.checked_add(1).ok_or(DriverError::InvalidBufferSize)?;
                Ok(())
            })?;
        }
        if count == 0 {
            return Ok(DriverVec::new());
        }
        // An unsuccessful bulk reservation leaves the original incremental path available.
        let mut links = DriverVec::try_with_capacity(count).unwrap_or_default();
        for (fcb, state) in table.open_states() {
            let node = fcb.node();
            state.locations.report_active_link_parents(|parent| {
                links.try_push(OpenNamespaceLink { node, parent })
            })?;
        }
        Ok(links)
    }

    /// Copies the link names through which unclosed handles reached one inode.
    /// # Errors
    /// Returns name or list allocation failure.
    pub(super) fn retained_link_names(
        &self,
        node: NodeId,
    ) -> DriverResult<DriverVec<OpenedLocation>> {
        let tables = self.lock.acquire();
        let table = &tables.table;
        match table.entry(StreamKey::Current(node)) {
            Some((_, state)) => state.locations.retained_names(),
            None => Ok(DriverVec::new()),
        }
    }

    /// Classifies the admitted handles of an inode that a namespace change would orphan or move.
    pub(super) fn node_handle_occupancy(&self, node: NodeId) -> NodeHandleOccupancy {
        let tables = self.lock.acquire();
        let table = &tables.table;
        table
            .entry(StreamKey::Current(node))
            .map_or(NodeHandleOccupancy::Vacant, |(_, state)| {
                state.shares.occupancy(tables.handle_releases)
            })
    }

    /// Returns the current releasing-handle share-removal generation.
    pub(super) fn handle_release_generation(&self) -> HandleReleaseGeneration {
        self.lock.acquire().handle_releases
    }
}

impl VolumeControlBlock {
    /// Opens or reuses an existing node's FCB and records its share claim atomically.
    /// # Errors
    ///
    /// Propagates FCB creation and registry failures on first open, paging and reference
    /// limits on reuse, and the existing-node oplock, sharing and handle-capacity checks.
    #[expect(
        unsafe_code,
        reason = "reopening reaches the mounted stream owner through the actor-retained raw pointer and mutates the ledger under its own resource"
    )]
    pub(crate) fn open_existing_file_control_block(
        volume: NonNull<Self>,
        stream: CommittedNodeStreamMetadata,
        claim: ShareClaim<'_>,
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
                claim,
                policy,
            })
    }
}
/// Records a share claim and then publishes one additional FILE_OBJECT reference.
/// # Errors
///
/// A resident paging file requires paging mode and a published length. Failure of that
/// check, reference growth or share admission leaves the reference count unchanged.
fn record_reused_file_control_block_open(
    native_residents: &NativeResidentCount,
    table: &mut FcbRegistry,
    fcb: NonNull<FileControlBlock>,
    claim: ShareClaim<'_>,
    share_check: FileControlBlockShareCheck,
) -> DriverResult<AdmittedShare> {
    let (resident, state) = table
        .entry_mut(StreamKey::Retained(fcb))
        .unwrap_or_else(|| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        });
    if resident.is_paging_file()
        && (!matches!(share_check, FileControlBlockShareCheck::ExistingNode(policy)
            if policy.file_mode == crate::irp::CreateFileMode::PagingFile)
            || resident.paging_file_length() == 0)
    {
        return Err(DriverError::ShareAccessConflict);
    }
    let references = state.next_file_object_reference()?;
    let share = state.record_share_access(claim, share_check)?;
    native_residents.publish(&mut state.lifetime, references);
    Ok(share)
}

/// Records the first share claim on a newly inserted FCB.
/// # Errors
///
/// Propagates link admission failure, active-handle exhaustion or a share conflict. Existing-node opens also
/// check reserve-filter exclusion and the operation access before handle admission.
fn record_file_control_block_share(
    table: &mut FcbRegistry,
    fcb: NonNull<FileControlBlock>,
    claim: ShareClaim<'_>,
    share_check: FileControlBlockShareCheck,
) -> DriverResult<AdmittedShare> {
    let state = table.open_state_mut(fcb);
    state.record_share_access(claim, share_check)
}

/// Consumes one handle lease and removes the FCB only after the stream becomes reclaimable.
fn release_file_object_lease_in_table(
    native_residents: &NativeResidentCount,
    table: &mut FcbRegistry,
    fcb: NonNull<FileControlBlock>,
    native_resident: bool,
) -> Option<DetachedReclaimableStream> {
    let Some(index) = table.pointer_index(fcb) else {
        KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
    };
    let lifetime = &mut table.open_state_mut(fcb).lifetime;
    let next = lifetime.without_handle(native_resident);
    native_residents.publish(lifetime, next);
    if next != StreamLifetimeState::Reclaimable {
        return None;
    }
    match table.detach_reclaimable(index) {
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

/// A retired allocation can still have a resident pointer. Only the current
/// inode binding is eligible for a namespace lookup.
enum StreamKey {
    /// Current allocation of this node, if resident.
    Current(NodeId),
    /// Exact lifetime retained by an existing owner, even after unlink.
    Retained(NonNull<FileControlBlock>),
}

/// Ledger-owned FCB open state is borrowed only through the registry that holds the FCB.
///
/// The ledger guard holds the resource exclusively. Within that guard, `&FcbRegistry` permits
/// shared observations and `&mut FcbRegistry` excludes other borrows of the resident open states.
impl FcbRegistry {
    /// Resolve both kinds of identity from the owning storage. Never derive
    /// a borrow from a caller's raw pointer.
    fn stream(&self, key: StreamKey) -> Option<&FileControlBlock> {
        let index = match key {
            StreamKey::Current(node) => self.node_index(node)?,
            StreamKey::Retained(fcb) => self.pointer_index(fcb)?,
        };
        Some(self.get(index)?.as_ref().get_ref())
    }

    /// Returns a resident FCB after validating its membership in this registry.
    fn resident(&self, fcb: NonNull<FileControlBlock>) -> &FileControlBlock {
        self.stream(StreamKey::Retained(fcb)).unwrap_or_else(|| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        })
    }

    /// Borrows the selected stream and its state under the same ledger guard.
    #[expect(
        unsafe_code,
        reason = "the shared registry borrow pins the selected owner and excludes all mutation of its open-state cell"
    )]
    fn entry(&self, key: StreamKey) -> Option<(&FileControlBlock, &FileControlBlockOpenState)> {
        let stream = self.stream(key)?;
        let state = unsafe {
            // SAFETY: All open-state borrows go through the owning registry.
            // Its shared borrow prevents both removal and exclusive access.
            &*stream.open_state.get()
        };
        Some((stream, state))
    }

    /// Obtains the state exclusively without a second lookup by address.
    #[expect(
        unsafe_code,
        reason = "the exclusive registry borrow permits one mutable view of the selected owner's open-state cell"
    )]
    fn entry_mut(
        &mut self,
        key: StreamKey,
    ) -> Option<(&FileControlBlock, &mut FileControlBlockOpenState)> {
        let stream = self.stream(key)?;
        let state = unsafe {
            // SAFETY: Only the registry may borrow this UnsafeCell. Its exclusive
            // borrow lasts for both results, including the shared stream reference.
            &mut *stream.open_state.get()
        };
        Some((stream, state))
    }

    /// A stream retained across suspension may no longer own the current
    /// allocation. Bind the mutation to both identities under this guard.
    fn current_state_mut(
        &mut self,
        node: NodeId,
        expected: NonNull<FileControlBlock>,
    ) -> Option<&mut FileControlBlockOpenState> {
        let (stream, state) = self.entry_mut(StreamKey::Current(node))?;
        (NonNull::from(stream) == expected).then_some(state)
    }

    /// A retained owner losing its registry membership is a lifetime violation.
    fn open_state(&self, fcb: NonNull<FileControlBlock>) -> &FileControlBlockOpenState {
        self.entry(StreamKey::Retained(fcb))
            .unwrap_or_else(|| {
                KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
            })
            .1
    }

    /// A retained owner losing its registry membership is a lifetime violation.
    fn open_state_mut(&mut self, fcb: NonNull<FileControlBlock>) -> &mut FileControlBlockOpenState {
        self.entry_mut(StreamKey::Retained(fcb))
            .unwrap_or_else(|| {
                KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
            })
            .1
    }

    /// Visits every resident FCB with its open state for observation.
    #[expect(
        unsafe_code,
        reason = "the iterator borrows the registry for the lifetime of every shared open-state view, excluding mutation and removal"
    )]
    fn open_states(&self) -> impl Iterator<Item = (&FileControlBlock, &FileControlBlockOpenState)> {
        self.iter().map(|entry| {
            let fcb = entry.as_ref().get_ref();
            let state = unsafe {
                // SAFETY: Resident open state is borrowed only through this registry, and `&self`
                // excludes every mutable borrow made through it.
                &*fcb.open_state.get()
            };
            (fcb, state)
        })
    }

    /// Bound the owner slice before mapping open states. A reverse scan must not
    /// visit the already inspected suffix when resuming after a native release.
    #[expect(
        unsafe_code,
        reason = "the exclusive registry borrow excludes other users, and distinct resident entries must yield disjoint mutable open states"
    )]
    fn open_states_mut(
        &mut self,
        limit: usize,
    ) -> impl DoubleEndedIterator<Item = (&FileControlBlock, &mut FileControlBlockOpenState)>
    + ExactSizeIterator {
        let registry: &Self = self;
        let owners = registry.iter().as_slice();
        let prefix = owners.get(..limit).unwrap_or(owners);
        prefix.iter().map(|entry| {
            let fcb = entry.as_ref().get_ref();
            let state = unsafe {
                // SAFETY: `&mut self` excludes every other registry borrow, and each resident FCB
                // owns a distinct open state, so the yielded borrows never alias.
                &mut *fcb.open_state.get()
            };
            (fcb, state)
        })
    }
}

/// # Panics
/// A missing or extra timer obligation after closing two streams would strand a
/// native resident or keep polling after both streams have been reopened.
#[test]
fn delayed_close_tracks_distinct_streams_through_reopen_and_deferred_release() {
    let residents = NativeResidentCount::default();
    let open = StreamLifetimeState::OpenHandles {
        handles: NonZeroU32::MIN,
        deferred_leases: 1,
    };
    let mut first = open;
    let mut second = open;
    let closed = first.without_handle(true);
    residents.publish(&mut first, closed);
    residents.publish(&mut second, closed);
    residents.publish(&mut first, open);
    assert!(residents.pending());
    let waiting = second.without_deferred_lease(true);
    residents.publish(&mut second, waiting);
    assert!(residents.pending());
    residents.publish(
        &mut second,
        StreamLifetimeState::OpenHandles {
            handles: NonZeroU32::MIN,
            deferred_leases: 0,
        },
    );
    assert!(!residents.pending());
    let deferred = first.without_handle(false);
    residents.publish(&mut first, deferred);
    assert!(!residents.pending());
    let resident = first.without_deferred_lease(true);
    residents.publish(&mut first, resident);
    assert!(residents.pending());
}
