//! Native Windows stream-header ownership boundary.

use ext4_shared::Shared;

/// Native submission exclusion and volume admission capabilities.
pub(crate) mod storage;

use storage::StorageRevocation;
#[cfg(test)]
use storage::{SnapshotPhase, StorageRemovalNotification};

#[cfg(not(test))]
use super::cache_projection::CacheProjection;
#[cfg(not(test))]
use super::ffi::ext4win_stream_get_sizes;
use super::paging_file::PagingFileReservation;
use super::section::{
    PurgeFailurePolicy, ScanSectionChange, SealedSectionMutation, SectionMutationOperation,
    SectionPreparation, SectionSynchronization,
};
#[cfg(test)]
use super::storage_admission::MediaState;
use super::storage_admission::StorageAdmission;
#[cfg(not(test))]
use alloc::boxed::Box;
use core::ffi::c_void;
use core::ptr::NonNull;
#[cfg(not(test))]
use wdk::file_system::ResourceRef;

use crate::metadata::WindowsNodeMetadata;
#[cfg(test)]
use core::cell::UnsafeCell;
#[cfg(test)]
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use ext4_core::{ClusterSize, EpochSequence, FileAllocationSize, FileSize, NodeId};
#[cfg(test)]
use std::sync::Mutex;

use wdk_sys::NTSTATUS;
#[cfg(not(test))]
use wdk_sys::{STATUS_INSUFFICIENT_RESOURCES, STATUS_SUCCESS};

#[cfg(not(test))]
use crate::kernel::fatal::KernelWideInconsistency;
use crate::kernel::operational_trace::{OperationalOutcome, OperationalPath, OperationalTrace};
use crate::kernel::status::{DriverError, DriverResult};
use crate::memory::NativeAllocation;

/// A native paging completion lost its registered map or consumed its in-flight lease twice.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "this exported terminal boundary routes native ownership corruption to the sole driver fatal policy"
)]
#[unsafe(no_mangle)]
extern "system" fn ext4win_paging_ownership_corruption() -> ! {
    KernelWideInconsistency::lower_completion_ownership_corruption().bugcheck()
}

/// Native stream owner domain encoded beside the advanced FCB header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
enum StreamOwnerKind {
    /// One inode-wide file stream owned by the VCB FCB ledger.
    Node = 1,
    /// The mounted raw-volume stream owned by the VCB itself.
    Volume = 2,
}

#[cfg(not(test))]
impl StreamOwnerKind {
    /// Exact tag passed across the native ABI; the enum has a fixed `u32` representation.
    #[expect(
        clippy::as_conversions,
        reason = "the repr(u32) enum defines the native owner tag domain"
    )]
    const fn native_tag(self) -> u32 {
        self as u32
    }
}

/// Coherent native stream-size snapshot.
///
/// The advanced header's allocation is the section bound, not ext4's physical allocation charge.
/// The charge is kept beside the header under the same mutex and publication boundary so sparse
/// queries do not report holes as allocated storage. VDL always equals EOF: ext4 defines every
/// byte below EOF, including holes and unwritten extents, without exposing stale storage bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StreamSizes {
    /// Cluster-rounded bound supplied to Cache Manager and Memory Manager.
    allocation_size: i64,
    /// Exact logical EOF.
    file_size: i64,
    /// Native ABI field constrained to equal `file_size`.
    valid_data_length: i64,
    /// Physical allocation charge for Windows standard/network information.
    allocation_charge: i64,
}

impl StreamSizes {
    /// Empty stream before any payload or storage has been allocated.
    pub(crate) const EMPTY: Self = Self {
        allocation_size: 0,
        file_size: 0,
        valid_data_length: 0,
        allocation_charge: 0,
    };

    /// Establishes the Windows stream-size tuple from one validated ext4 inode snapshot.
    ///
    /// `AllocationSize` is the cluster-rounded EOF bound. Physical charge includes reservations
    /// and metadata outside the visible stream, so it cannot drive section-size changes during
    /// paging writeback. File-information queries use the independent charge field.
    /// # Errors
    ///
    /// Returns an arithmetic error when a size cannot be rounded or represented by Windows.
    pub(crate) fn try_from_ext4(
        file_size: FileSize,
        allocation_charge: FileAllocationSize,
        cluster_size: ClusterSize,
    ) -> DriverResult<Self> {
        let allocation_size = round_up_allocation(file_size.bytes(), cluster_size)?;
        let file_size =
            i64::try_from(file_size.bytes()).map_err(|_| DriverError::InvalidParameter)?;
        Ok(Self {
            allocation_size: i64::try_from(allocation_size)
                .map_err(|_| DriverError::InvalidParameter)?,
            file_size,
            valid_data_length: file_size,
            allocation_charge: i64::try_from(allocation_charge.bytes())
                .map_err(|_| DriverError::InvalidParameter)?,
        })
    }

    /// Returns EOF as a file size.
    /// # Errors
    /// Rejects a negative native size.
    pub(crate) fn eof(self) -> DriverResult<FileSize> {
        u64::try_from(self.file_size)
            .map(FileSize::from_bytes)
            .map_err(|_| DriverError::InternalInvariantViolation)
    }

    /// Returns EOF in the signed Windows wire representation.
    pub(crate) const fn file_size(self) -> i64 {
        self.file_size
    }

    /// Returns the inode allocation charge in the signed Windows wire representation.
    pub(crate) const fn allocation_charge(self) -> i64 {
        self.allocation_charge
    }

    /// Returns whether two projections expose the same Cache Manager and Memory Manager bounds.
    ///
    /// The physical allocation charge is intentionally excluded: paging writeback may change that
    /// query projection without changing any native section size. VDL is no separate dimension:
    /// it differs from EOF only while a cached append copies its bytes under the main resource.
    pub(crate) const fn same_cache_dimensions(self, other: Self) -> bool {
        self.allocation_size == other.allocation_size && self.file_size == other.file_size
    }
}

/// Header sizes together with the end of file that the published epoch holds.
///
/// Cached appends move the header first, so the committed end can trail it until a mutation or
/// writeback of the stream follows. Nothing else separates the two.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ObservedStreamSizes {
    /// Sizes that every request, the Cache Manager and the Memory Manager observe.
    header: StreamSizes,
    /// End of file of the published epoch.
    committed_file_size: i64,
}

impl ObservedStreamSizes {
    /// Pairs both observations of one header lock scope.
    pub(crate) const fn new(header: StreamSizes, committed_file_size: i64) -> Self {
        Self {
            header,
            committed_file_size,
        }
    }

    /// Sizes that every request observes.
    pub(crate) const fn header(self) -> StreamSizes {
        self.header
    }

    /// End of file that cached appends reached, while the published epoch still trails it.
    /// # Errors
    /// Rejects a negative native size.
    pub(crate) fn uncommitted_end(self) -> DriverResult<Option<FileSize>> {
        if self.committed_file_size >= self.header.file_size {
            return Ok(None);
        }
        self.header.eof().map(Some)
    }

    /// Whether `target` commits only appends that the header already shows. Later appends can
    /// have moved the header beyond it, so such a commit must leave the header sizes alone.
    pub(crate) const fn trails_header(self, target: StreamSizes) -> bool {
        self.committed_file_size < self.header.file_size
            && self.committed_file_size <= target.file_size
            && target.file_size <= self.header.file_size
    }
}

/// Range in which Fast I/O may extend a file without another mutation, because storage behind
/// its end of file is already mapped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AppendWindow {
    /// Greatest end of file that an append may reach.
    limit: i64,
    /// Rounds the section bound of an appended file.
    cluster_size: ClusterSize,
}

impl AppendWindow {
    /// Opens a window up to the end of mapped storage.
    /// # Errors
    /// Rejects a limit outside the signed Windows offset domain.
    pub(crate) fn new(limit: FileSize, cluster_size: ClusterSize) -> DriverResult<Self> {
        Ok(Self {
            limit: i64::try_from(limit.bytes()).map_err(|_| DriverError::InvalidParameter)?,
            cluster_size,
        })
    }
}

/// Fixed native input used to publish the Fast I/O query projection with stream sizes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub(super) struct StreamMetadata {
    /// Monotonic committed epoch that owns every remaining field.
    pub(super) epoch: u64,
    /// Windows creation timestamp.
    pub(super) creation: i64,
    /// Windows access timestamp.
    pub(super) accessed: i64,
    /// Windows write timestamp.
    pub(super) modified: i64,
    /// Windows metadata-change timestamp.
    pub(super) changed: i64,
    /// Complete Windows file-attribute projection.
    pub(super) attributes: u32,
    /// Windows-visible namespace link count.
    pub(super) links: u32,
    /// Fixed native directory discriminator.
    pub(super) directory: u32,
    /// In-EOF cached writes require initialized charged storage on quota volumes.
    pub(super) cached_writable_data: u32,
}

impl StreamMetadata {
    /// Builds one native projection from a coherent core snapshot and its committed epoch.
    fn from_snapshot(snapshot: WindowsNodeMetadata, epoch: EpochSequence) -> Self {
        let times = snapshot.times();
        let directory = matches!(snapshot.node(), NodeId::Directory(_));
        Self {
            epoch: epoch.get(),
            creation: super::time::windows_timestamp(times.created().unwrap_or(times.changed())),
            accessed: super::time::windows_timestamp(times.accessed()),
            modified: super::time::windows_timestamp(times.modified()),
            changed: super::time::windows_timestamp(times.changed()),
            attributes: snapshot.windows_file_attributes(),
            links: if directory {
                1
            } else {
                u32::from(snapshot.links_count().on_disk_count())
            },
            directory: u32::from(directory),
            cached_writable_data: u32::from(snapshot.permits_cached_write()),
        }
    }
}

/// Decides whether committed metadata lets a write stay entirely in the cache.
/// Such a write needs no new storage charge, and the archive attribute it would set is already
/// committed, so no journaled metadata change has to accompany the data.
pub(super) const fn cached_write_ready(cached_writable_data: u32, attributes: u32) -> bool {
    cached_writable_data != 0 && attributes & wdk_sys::FILE_ATTRIBUTE_ARCHIVE != 0
}

/// Where the bytes of a growing stream enter it, which decides whether cached pages stay valid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GrowthPayload {
    /// The device receives them, or the extension carries none. Cached pages must leave first.
    Device,
    /// The cache receives them after the new end of file is published.
    Cached,
}

/// Thread that brings the Cache Manager to a changed native stream size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SizeProjection {
    /// The reactor briefly owns the main resource while the sizes commit. Every size change
    /// projected this way is covered by a sealed section permit, so no other owner of that
    /// resource can be waiting for the reactor. The reactor projects only the sizes that need no
    /// paging read, which it alone could serve.
    Reactor,
    /// The synchronous paging end-of-file requester owns the main resource until its IRP
    /// completes. The header commits without that resource, and the owner projects Cc before
    /// releasing it.
    Requester,
    /// No gate covers this stream, so no thread may bring Cc to a new size. A publication can
    /// still commit cached appends that the header already shows. One that would change the
    /// native cache dimensions is refused before the header commits: the reactor would otherwise
    /// wait for the main resource without a sealed permit excluding its owners, and such an owner
    /// may be awaiting the reactor.
    Unchanged,
    /// This directory or symbolic link never has a Cache Manager map or a section, so no gate
    /// covers it. New sizes commit under the header mutex alone.
    Uncached,
}

/// Header publication currently carried by a node stream.
#[derive(Clone, Copy, Debug)]
struct PublishedProjection {
    /// Committed epoch, absent until the first publication of a staged node.
    epoch: Option<u64>,
    /// Header sizes and allocation charge beside the end of file committed with that epoch.
    sizes: ObservedStreamSizes,
}

/// Native header transition selected for one accepted publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HeaderCommit {
    /// Cache dimensions are unchanged; no thread brings Cc to new sizes.
    Metadata,
    /// New sizes commit under the reactor's own exclusive MainResource.
    ResizeByReactor,
    /// New sizes commit without MainResource; the requester retaining it projects them.
    ResizeByRequester,
    /// New sizes commit without MainResource; no Cache Manager map will ever observe them.
    ResizeUncached,
}

impl HeaderCommit {
    /// Selects the header transition for a publication of `target` at `epoch`.
    /// # Errors
    /// Returns an invariant violation for a non-monotonic epoch or for a change of native cache
    /// dimensions that no gate covers.
    fn select(
        current: PublishedProjection,
        epoch: u64,
        target: StreamSizes,
        projection: SizeProjection,
    ) -> DriverResult<Self> {
        if current.epoch.is_some_and(|current| epoch <= current) {
            return Err(DriverError::InternalInvariantViolation);
        }
        if current.sizes.header.same_cache_dimensions(target) {
            return Ok(Self::Metadata);
        }
        match projection {
            SizeProjection::Reactor => Ok(Self::ResizeByReactor),
            SizeProjection::Requester => Ok(Self::ResizeByRequester),
            SizeProjection::Uncached => Ok(Self::ResizeUncached),
            SizeProjection::Unchanged if current.sizes.trails_header(target) => Ok(Self::Metadata),
            SizeProjection::Unchanged => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Whether this transition commits a new size tuple.
    #[cfg(not(test))]
    const fn resizes(self) -> bool {
        !matches!(self, Self::Metadata)
    }
}

/// Section synchronization that a synchronous paging end-of-file requester holds on its own
/// thread for the FILE_OBJECT stream, observed during dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RequesterSectionExclusion {
    /// The requester owns the stream's main resource exclusively and retains it until this IRP
    /// completes. No driver thread may wait for that resource on the request's behalf.
    Held,
    /// The requester owns no stream resource; ordinary preparation establishes exclusion.
    Unheld,
}

impl RequesterSectionExclusion {
    /// Observes the dispatching thread's ownership of one FILE_OBJECT stream.
    ///
    /// # Safety
    ///
    /// The caller must be the dispatch routine running on the requesting thread, and `header`
    /// must be the FsContext of a FILE_OBJECT that the request retains. Native code validates
    /// the header before observing its resource.
    #[expect(
        unsafe_code,
        reason = "the dispatching thread observes only its own ownership of a retained header"
    )]
    pub(crate) unsafe fn observe(header: *mut c_void) -> Self {
        #[cfg(not(test))]
        let held = unsafe {
            // SAFETY: The caller retains the FILE_OBJECT; native code rejects foreign headers.
            ext4win_stream_main_owned_exclusive(header)
        } != 0;
        #[cfg(test)]
        let held = {
            let _header = header;
            false
        };
        if held { Self::Held } else { Self::Unheld }
    }
}

/// Result after the native header has committed one epoch-tagged metadata projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StreamMetadataPublication {
    /// The native header accepted the projection. A present Cache Manager map accepted it too,
    /// unless its sizes remain pending for the requester that [`SizeProjection`] assigns or, after
    /// a shrink, for the next cache initialization.
    Complete,
    /// Native header committed, but Cache Manager failed or raised after that commit point. The
    /// projection remains pending for the next exclusive owner of the main resource.
    #[cfg_attr(
        test,
        expect(
            dead_code,
            reason = "host stream emulation has no Cache Manager failure source"
        )
    )]
    CacheProjectionFailed {
        /// Exact Cache Manager status or captured exception code.
        status: NTSTATUS,
    },
}

/// Rounds a Windows section bound to the mounted ext4 allocation cluster.
/// # Errors
///
/// Returns invalid-parameter when rounding would overflow the byte-count domain.
fn round_up_allocation(bytes: u64, cluster_size: ClusterSize) -> DriverResult<u64> {
    if bytes == 0 {
        return Ok(0);
    }
    let unit = u64::from(cluster_size.bytes());
    let remainder = bytes
        .checked_rem(unit)
        .ok_or(DriverError::InternalInvariantViolation)?;
    if remainder == 0 {
        return Ok(bytes);
    }
    let padding = unit
        .checked_sub(remainder)
        .ok_or(DriverError::InternalInvariantViolation)?;
    bytes
        .checked_add(padding)
        .ok_or(DriverError::InvalidParameter)
}

/// Opaque native `FSRTL_ADVANCED_FCB_HEADER` plus its resources, sections, and oplock.
pub(crate) struct StreamContext {
    /// Payload-free trace capability retained by the driver-lifetime provider owner.
    trace: OperationalTrace,
    /// Sole section admission authority, retained by callbacks and unique mutation permits.
    sections: Shared<SectionSynchronization>,
    /// Host fixtures mirror the native owner tag.
    #[cfg(test)]
    kind: StreamOwnerKind,
    /// Nonpaged allocation whose leading bytes are the advanced header.
    #[cfg(not(test))]
    header: NonNull<c_void>,
    /// Host equivalent of the immutable native owner identity.
    #[cfg(test)]
    owner: AtomicPtr<c_void>,
    /// Host equivalent of the volume-only immutable native lower control route.
    #[cfg(test)]
    control_device: AtomicPtr<wdk_sys::DEVICE_OBJECT>,
    /// Stable host ABI storage; tests access fields only through the external pointer boundary.
    #[cfg(test)]
    section_objects: UnsafeCell<wdk_sys::SECTION_OBJECT_POINTERS>,
    /// Host equivalent of the native header mutex, size fields and committed end of file.
    #[cfg(test)]
    sizes: Mutex<ObservedStreamSizes>,
    /// Host equivalent of the native epoch-tagged Fast I/O query projection.
    #[cfg(test)]
    metadata: Mutex<Option<StreamMetadata>>,
    /// Host equivalent of the ledger-derived native metadata query fallback gate.
    #[cfg(test)]
    namespace_query_fallback: AtomicBool,
}

/// Node stream with native paging and MDL state.
pub(crate) struct NodeStream {
    /// Destroyed first so native callbacks release their pointers before Rust drops the state.
    native: StreamContext,
    /// Exact paging-map owner retained through native transfers.
    paging: NativeAllocation<super::paging_file::PagingFile>,
    /// Address-stable owner reserved before cache pages are exposed.
    #[cfg(not(test))]
    completion: core::pin::Pin<Box<crate::irp::mdl_completion::MdlCompletionQueue>>,
}

/// Direct-volume stream and its independent storage admission.
#[derive(Debug)]
pub(crate) struct VolumeStream {
    /// Destroyed before storage admission, which is referenced by the native header.
    native: StreamContext,
    /// The native header borrows the original address of this allocation.
    storage: NativeAllocation<StorageAdmission>,
}

impl core::fmt::Debug for NodeStream {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("NodeStream")
            .field("native", &self.native)
            .finish_non_exhaustive()
    }
}

impl core::ops::Deref for NodeStream {
    type Target = StreamContext;
    fn deref(&self) -> &Self::Target {
        &self.native
    }
}

impl core::ops::Deref for VolumeStream {
    type Target = StreamContext;
    fn deref(&self) -> &Self::Target {
        &self.native
    }
}

impl core::fmt::Debug for StreamContext {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("StreamContext")
            .field("header", &self.header())
            .finish()
    }
}

impl StreamContext {
    /// Allocates the opaque native stream with its owner-domain-specific metadata state.
    /// # Errors
    ///
    /// Returns an allocation or invariant error when the native stream cannot be constructed.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the advanced FCB header is allocated and initialized by the native stream boundary, which returns it as an opaque pointer"
        )
    )]
    fn try_new(
        kind: StreamOwnerKind,
        #[cfg(not(test))] runtime: *mut c_void,
        #[cfg(not(test))] paging: *mut c_void,
        sizes: StreamSizes,
        metadata: Option<StreamMetadata>,
        trace: OperationalTrace,
    ) -> DriverResult<Self> {
        let sections = SectionSynchronization::try_new()?;
        #[cfg(not(test))]
        {
            let mut header = core::ptr::null_mut();
            let metadata_pointer = metadata
                .as_ref()
                .map_or(core::ptr::null(), core::ptr::from_ref);
            let status = unsafe {
                // SAFETY: Native code borrows the optional fixed input for this call, writes one
                // opaque pointer on success, and owns every partial-allocation cleanup path.
                // RustState retains the runtime's original allocation pointer; moving the runtime
                // preserves that pointer, and StreamContext destroys the native header first.
                ext4win_stream_create(
                    kind.native_tag(),
                    sizes.allocation_size,
                    sizes.file_size,
                    sizes.valid_data_length,
                    sizes.allocation_charge,
                    metadata_pointer,
                    trace.handle(),
                    runtime,
                    core::ptr::from_ref(sections.get()).cast(),
                    paging,
                    core::ptr::addr_of_mut!(header),
                )
            };
            native_status(status)?;
            let header = NonNull::new(header).ok_or(DriverError::InternalInvariantViolation)?;
            Ok(Self {
                trace,
                sections,
                header,
            })
        }
        #[cfg(test)]
        {
            Ok(Self {
                trace,
                sections,
                kind,
                owner: AtomicPtr::new(core::ptr::null_mut()),
                control_device: AtomicPtr::new(core::ptr::null_mut()),
                section_objects: UnsafeCell::new(wdk_sys::SECTION_OBJECT_POINTERS::default()),
                sizes: Mutex::new(ObservedStreamSizes::new(sizes, sizes.file_size)),
                metadata: Mutex::new(metadata),
                namespace_query_fallback: AtomicBool::new(false),
            })
        }
    }

    /// Balances a Filter Manager data-scan section independently of ordinary I/O admission.
    /// # Errors
    /// Returns unmatched-disable or finite section-count exhaustion before changing state.
    pub(crate) fn change_scan_section(&self, change: ScanSectionChange) -> DriverResult<()> {
        self.sections.get().change_scan(change)
    }

    /// Successful return authorizes another attempt only after a mapped-section conflict and
    /// scan release. I/O errors, stale plans and uncertain writeback are never retried here.
    /// # Errors
    /// Without an active scan and an eligible conflict the original error is preserved.
    /// `FilterRetry` reports `STATUS_PURGE_FAILED`; `DestructiveCreate` reports
    /// `STATUS_USER_MAPPED_FILE`. Only `WaitForScans` can return success to retry.
    fn await_scan_conflict(
        &self,
        error: DriverError,
        policy: PurgeFailurePolicy,
    ) -> DriverResult<()> {
        let mapped = error == DriverError::CannotDelete
            || matches!(error,
            DriverError::CacheManagerFailure(status) if status == wdk_sys::STATUS_USER_MAPPED_FILE
                || status == wdk_sys::STATUS_CACHE_PAGE_LOCKED || status == wdk_sys::STATUS_PURGE_FAILED);
        if !mapped || !self.sections.get().scans_active() {
            return Err(error);
        }
        match policy {
            PurgeFailurePolicy::FilterRetry => Err(DriverError::CacheManagerFailure(
                wdk_sys::STATUS_PURGE_FAILED,
            )),
            PurgeFailurePolicy::DestructiveCreate => Err(DriverError::CacheManagerFailure(
                wdk_sys::STATUS_USER_MAPPED_FILE,
            )),
            PurgeFailurePolicy::WaitForScans => {
                self.sections.get().wait_for_scans();
                Ok(())
            }
        }
    }
}

impl NodeStream {
    /// Applies [`cached_write_ready`] to the metadata committed at this moment. A stream without
    /// a committed projection is not ready.
    pub(crate) fn cached_write_ready(&self) -> bool {
        self.committed_metadata().is_some_and(|metadata| {
            cached_write_ready(metadata.cached_writable_data, metadata.attributes)
        })
    }

    /// Copies the committed projection coherently, or returns `None` before its publication.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the retained native header serializes this observation with its metadata mutex"
    )]
    fn committed_metadata(&self) -> Option<StreamMetadata> {
        let mut metadata = core::mem::MaybeUninit::uninit();
        let published = unsafe {
            // SAFETY: This owner retains the native header, and the output is exclusive local storage
            // with the layout that both sides assert.
            ext4win_stream_observe_metadata(self.header.as_ptr(), metadata.as_mut_ptr())
        } != 0;
        published.then(|| unsafe {
            // SAFETY: A published observation copied every integer field of the projection.
            metadata.assume_init()
        })
    }

    /// Copies the committed projection, or returns `None` before its publication.
    #[cfg(test)]
    fn committed_metadata(&self) -> Option<StreamMetadata> {
        self.metadata.lock().ok().and_then(|metadata| *metadata)
    }

    /// Allocates a node advanced header in an unbound construction state.
    ///
    /// The enclosing Rust owner must reach pinned storage and call [`Self::bind_node_owner`]
    /// before the header can be published to a `FILE_OBJECT`.
    /// # Errors
    ///
    /// Returns an allocation or invariant error when the native FCB boundary cannot be built.
    pub(crate) fn try_new_staged_node(
        sizes: StreamSizes,
        trace: OperationalTrace,
    ) -> DriverResult<Self> {
        Self::try_new(sizes, None, trace)
    }

    /// Allocates a node advanced header with one coherent committed metadata projection.
    ///
    /// The enclosing Rust owner must reach pinned storage and call [`Self::bind_node_owner`]
    /// before the header can be published to a `FILE_OBJECT`.
    /// # Errors
    ///
    /// Returns an allocation or invariant error when the native FCB boundary cannot be built.
    pub(crate) fn try_new_committed_node(
        sizes: StreamSizes,
        snapshot: WindowsNodeMetadata,
        epoch: EpochSequence,
        trace: OperationalTrace,
    ) -> DriverResult<Self> {
        Self::try_new(
            sizes,
            Some(StreamMetadata::from_snapshot(snapshot, epoch)),
            trace,
        )
    }

    /// Builds a node stream with paging state and, in a native build, its MDL completion queue.
    /// The native context receives the retained addresses only after those owners exist.
    ///
    /// # Errors
    /// Returns a native or Rust allocation failure before publishing a FILE_OBJECT.
    fn try_new(
        sizes: StreamSizes,
        metadata: Option<StreamMetadata>,
        trace: OperationalTrace,
    ) -> DriverResult<Self> {
        let paging = super::paging_file::PagingFile::try_new()?;
        #[cfg(not(test))]
        let completion = crate::irp::mdl_completion::MdlCompletionQueue::try_new()?;
        let native = StreamContext::try_new(
            StreamOwnerKind::Node,
            #[cfg(not(test))]
            completion.as_ref().as_ptr(),
            #[cfg(not(test))]
            paging.address().as_ptr().cast(),
            sizes,
            metadata,
            trace,
        )?;
        Ok(Self {
            native,
            paging,
            #[cfg(not(test))]
            completion,
        })
    }

    /// Time at which the data of a paging write was modified, or `None` when only the writeback
    /// itself can date it.
    pub(crate) fn cached_write_time(&self) -> Option<i64> {
        self.sections.get().cached_write_time()
    }

    /// Observes special-file ownership from the sole shared Rust lifecycle.
    pub(crate) fn is_paging_file(&self) -> bool {
        self.paging.get().is_special()
    }

    /// Reserves setup while the enclosing deferred FCB lease retains every callback pointer.
    /// # Safety
    /// The caller must retain this exact FCB and original FILE_OBJECT through reservation consumption.
    /// Initial setup must own the first-open claim before publishing a FILE_OBJECT or section.
    /// # Errors
    /// Rejects revoked storage, denied write admission or a conflicting reservation. Only an
    /// initial claim requires the stream to have no native residency.
    #[expect(
        unsafe_code,
        reason = "the deferred FCB owner retains the shared state through reservation consumption"
    )]
    pub(crate) unsafe fn reserve_paging_file(
        &self,
        file: crate::state::KernelFileObject,
        extension: bool,
    ) -> DriverResult<PagingFileReservation> {
        #[cfg(not(test))]
        {
            self.ensure_storage()?;
            // SAFETY: Storage validation established this retained volume admission identity.
            let address = unsafe { ext4win_stream_storage_admission(self.header.as_ptr()) };
            // SAFETY: The enclosing mounted FCB retains its volume through setup.
            let admission = unsafe { &*address.cast::<StorageAdmission>() };
            if !admission.ordinary_io_admitted(true)
                || (!extension && self.section_residency() != 0)
            {
                return Err(DriverError::InvalidParameter);
            }
        }
        // SAFETY: The caller's deferred FCB lease retains state and header through consumption.
        unsafe { PagingFileReservation::acquire(&self.paging, self.header(), file, extension) }
    }

    /// Returns the acknowledged direct-I/O prefix, independently of logical EOF.
    pub(crate) fn paging_file_length(&self) -> u64 {
        self.paging.get().length().bytes()
    }

    /// Atomically binds one pinned FCB and its embedded byte-range lock package.
    ///
    /// # Safety
    ///
    /// `owner` must identify the pinned enclosing `FileControlBlock`, and `locks` must identify
    /// that owner's embedded `FILE_LOCK`. Both allocations must outlive this native stream and no
    /// header may be published before this one-time call succeeds. `volume` must be its pinned
    /// enclosing VCB's volume stream and must outlive this node stream, including section residency.
    /// # Errors
    ///
    /// Returns an invariant error if the native node stream is malformed or already bound.
    #[expect(
        unsafe_code,
        reason = "binding publishes the pinned node owner into the opaque native header, which only the caller's FILE_OBJECT or lease keeps live"
    )]
    pub(crate) unsafe fn bind_node_owner(
        &self,
        owner: NonNull<crate::state::FileControlBlock>,
        locks: NonNull<wdk_sys::FILE_LOCK>,
        volume: &VolumeStream,
    ) -> DriverResult<()> {
        #[cfg(not(test))]
        {
            let status = unsafe {
                // SAFETY: The caller establishes the pinned common lifetime documented above.
                ext4win_stream_bind_node_owner(
                    self.header.as_ptr(),
                    owner.as_ptr().cast(),
                    locks.as_ptr(),
                    volume.header.as_ptr(),
                )
            };
            native_status(status)
        }
        #[cfg(test)]
        {
            let _retained = (locks, volume);
            self.owner
                .compare_exchange(
                    core::ptr::null_mut(),
                    owner.as_ptr().cast(),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .map(|_| ())
                .map_err(|_| DriverError::InternalInvariantViolation)
        }
    }

    /// Decodes the enclosing FCB through the native owner tag.
    /// # Safety
    /// The attached FILE_OBJECT or stream lease must retain the header and FCB.
    /// # Errors
    /// Rejects an unbound header or another native owner kind.
    #[expect(
        unsafe_code,
        reason = "the node tag selects an FCB, but only the caller's file object or lease keeps that typed pointer live"
    )]
    pub(crate) unsafe fn decode_owner(
        header: NonNull<c_void>,
    ) -> DriverResult<NonNull<crate::state::FileControlBlock>> {
        unsafe {
            // SAFETY: The caller retains this native header and the requested owner.
            StreamContext::decode_owner(header, StreamOwnerKind::Node)
        }
        .map(NonNull::cast)
    }
}

impl VolumeStream {
    /// Allocates the direct-volume header and its storage admission.
    /// # Errors
    /// Returns allocation or native stream initialization failure before mount publication.
    pub(crate) fn try_new_volume(
        sizes: StreamSizes,
        trace: OperationalTrace,
        reliability: super::io_reliability::IoReliabilityObservation,
    ) -> DriverResult<Self> {
        let storage = NativeAllocation::from_box(crate::memory::boxed_try_with(|| {
            Ok(StorageAdmission::new(reliability))
        })?);
        let native = StreamContext::try_new(
            StreamOwnerKind::Volume,
            #[cfg(not(test))]
            storage.address().as_ptr().cast(),
            #[cfg(not(test))]
            core::ptr::null_mut(),
            sizes,
            None,
            trace,
        )?;
        Ok(Self { native, storage })
    }

    /// Binds one pinned VCB as the sole direct-volume stream owner.
    ///
    /// # Safety
    ///
    /// `owner` must identify the pinned enclosing `VolumeControlBlock`, which must outlive this
    /// native stream. `control_device` must be the mount's retained partition target.
    /// No header may be published before this one-time call succeeds.
    /// # Errors
    ///
    /// Returns an invariant error if the native volume stream is malformed or already bound.
    #[expect(
        unsafe_code,
        reason = "binding publishes the pinned volume owner into the opaque native header, which only the caller's volume FILE_OBJECT keeps live"
    )]
    pub(crate) unsafe fn bind_volume_owner(
        &self,
        owner: NonNull<crate::state::VolumeControlBlock>,
        control_device: crate::state::KernelDevice,
    ) -> DriverResult<()> {
        #[cfg(not(test))]
        {
            let status = unsafe {
                // SAFETY: The caller establishes the pinned enclosing lifetime documented above.
                ext4win_stream_bind_volume_owner(
                    self.header.as_ptr(),
                    owner.as_ptr().cast(),
                    control_device.as_ptr(),
                )
            };
            native_status(status)
        }
        #[cfg(test)]
        {
            self.owner
                .compare_exchange(
                    core::ptr::null_mut(),
                    owner.as_ptr().cast(),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .map_err(|_| DriverError::InternalInvariantViolation)?;
            self.control_device
                .store(control_device.as_ptr(), Ordering::Release);
            Ok(())
        }
    }

    /// Reads the native volume's immutable lower control route without borrowing its Rust VCB.
    /// # Safety
    ///
    /// `header` must be retained by an active direct-volume FILE_OBJECT for this call and every
    /// subsequent use of the returned device. Its bound mount must retain that lower target.
    /// # Errors
    ///
    /// Returns an invariant failure for an unbound or non-volume header.
    #[expect(
        unsafe_code,
        reason = "the control device is decoded from an opaque native header pointer that only the caller can attest is live"
    )]
    pub(crate) unsafe fn decode_volume_control_device(
        header: NonNull<c_void>,
    ) -> DriverResult<crate::state::KernelDevice> {
        #[cfg(not(test))]
        let device = unsafe {
            // SAFETY: The caller retains the header and its immutable native routing projection.
            ext4win_stream_volume_control_device(header.as_ptr())
        };
        #[cfg(test)]
        let device = {
            let stream = unsafe {
                // SAFETY: Host headers identify the retained StreamContext itself.
                header.cast::<StreamContext>().as_ref()
            };
            if stream.kind != StreamOwnerKind::Volume {
                return Err(DriverError::InternalInvariantViolation);
            }
            stream.control_device.load(Ordering::Acquire)
        };
        unsafe {
            // SAFETY: The volume FILE_OBJECT and its mount retain this published device identity.
            crate::state::KernelDevice::from_raw(device)
        }
        .ok_or(DriverError::InternalInvariantViolation)
    }

    /// Decodes the enclosing VCB through the native owner tag.
    /// # Safety
    /// A live FILE_OBJECT or volume lease must retain the header and VCB.
    /// # Errors
    /// Rejects an unbound header or another native owner kind.
    #[expect(
        unsafe_code,
        reason = "the volume tag selects a VCB whose lifetime still depends on the caller's retained header and mount"
    )]
    pub(crate) unsafe fn decode_owner(
        header: NonNull<c_void>,
    ) -> DriverResult<NonNull<crate::state::VolumeControlBlock>> {
        unsafe {
            // SAFETY: The caller retains this native header and the requested owner.
            StreamContext::decode_owner(header, StreamOwnerKind::Volume)
        }
        .map(NonNull::cast)
    }
}

impl StreamContext {
    /// Admits a short actor control call while preserving its input on resource contention.
    /// Native callbacks may reacquire this same-thread exclusive resource recursively.
    /// # Errors
    /// Returns the unconsumed input when native resource admission is busy.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the control resource is the native ERESOURCE in the retained stream header, acquired through the native boundary"
        )
    )]
    pub(crate) fn with_control_resource<T, R>(
        &self,
        input: T,
        action: impl FnOnce(T) -> R,
    ) -> Result<R, T> {
        #[cfg(not(test))]
        let _guard = {
            let resource = self.main_resource().unwrap_or_else(|_| crate::kernel::fatal::KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck());
            let Ok(guard) = (unsafe {
                // SAFETY: The retained stream runs on this passive actor thread without blocking paging.
                resource.try_acquire_exclusive()
            }) else {
                return Err(input);
            };
            guard
        };
        Ok(action(input))
    }

    /// Transfers one live filesystem-control IRP to the stream-owned FsRtl oplock package.
    ///
    /// # Safety
    ///
    /// `irp` must identify the active `IRP_MJ_FILE_SYSTEM_CONTROL` request whose FILE_OBJECT owns
    /// this stream. The caller transfers terminal completion authority to FsRtl exactly once.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "oplock FSCTLs consume the raw IRP through FsRtl oplock processing on the stream's native oplock"
    )]
    pub(crate) unsafe fn process_oplock_fsctrl(
        &self,
        irp: NonNull<wdk_sys::IRP>,
        open_count: u32,
        flags: u32,
    ) -> NTSTATUS {
        unsafe {
            // SAFETY: The caller supplies the live consuming IRP capability documented above.
            ext4win_stream_oplock_fsctrl(self.header.as_ptr(), irp.as_ptr(), open_count, flags)
        }
    }

    /// Synchronously asks FsRtl to establish the atomic oplock encoded by one create IRP.
    ///
    /// # Safety
    ///
    /// `irp` must identify the unique live `IRP_MJ_CREATE` request whose provisional share claim
    /// contributes to `open_count`. The caller retains completion authority because create-time
    /// requests do not return `STATUS_PENDING` from this boundary.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the provisional share claim contributes to open_count while FsRtl borrows the raw create IRP without taking completion"
    )]
    pub(crate) unsafe fn reserve_create_oplock(
        &self,
        irp: NonNull<wdk_sys::IRP>,
        open_count: u32,
    ) -> NTSTATUS {
        self.with_control_resource(irp, |irp| unsafe {
            // SAFETY: The caller retains the exact stream, IRP, and admitted handle-count
            // authorities documented above for this synchronous call.
            ext4win_stream_oplock_fsctrl(self.header.as_ptr(), irp.as_ptr(), open_count, 0)
        })
        .unwrap_or(wdk_sys::STATUS_OPLOCK_NOT_GRANTED)
    }

    /// Delegates one break-causing IRP to the stream-owned FsRtl oplock package.
    ///
    /// # Safety
    ///
    /// `irp` must be the unique live top-level IRP and `continuation` must remain at a stable
    /// nonpaged address until either this call returns a non-pending status or the registered
    /// wait-completion callback publishes it exactly once.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "oplock checks pass the raw IRP and stable continuation to FsRtl, which may retain them until callback"
    )]
    pub(crate) unsafe fn check_oplock(
        &self,
        irp: NonNull<wdk_sys::IRP>,
        flags: u32,
        continuation: NonNull<c_void>,
    ) -> (NTSTATUS, bool) {
        let mut admitted = 0;
        let status = unsafe {
            // SAFETY: The caller supplies the consuming IRP and stable continuation capabilities
            // documented above; native SEH contains FsRtl exceptions at the C boundary.
            ext4win_stream_check_oplock(
                self.header.as_ptr(),
                irp.as_ptr(),
                flags,
                continuation.as_ptr(),
                &raw mut admitted,
            )
        };
        (status, admitted != 0)
    }

    /// Releases the exact cleanup handle's oplock without client acknowledgment or IRP delegation.
    /// # Safety
    /// The passive worker must retain the live cleanup IRP and FILE_OBJECT until synchronous return.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "cleanup releases the handle's oplock state through FsRtl with the raw cleanup IRP"
    )]
    pub(crate) unsafe fn cleanup_oplock(&self, irp: NonNull<wdk_sys::IRP>, flags: u32) -> NTSTATUS {
        unsafe {
            // SAFETY: The caller owns the cleanup IRP and stream; native SEH contains synchronous FsRtl faults.
            ext4win_stream_cleanup_oplock(self.header.as_ptr(), irp.as_ptr(), flags)
        }
    }

    /// Reverts one create-time atomic oplock reservation before the create IRP fails.
    ///
    /// # Safety
    ///
    /// `irp` must be the unique live `IRP_MJ_CREATE` request that established the reservation,
    /// and the caller must prevent the associated provisional handle claim from being released
    /// until this synchronous call returns.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "backout must use the same live create IRP and provisional share claim that established the atomic oplock"
    )]
    pub(crate) unsafe fn backout_atomic_oplock(&self, irp: NonNull<wdk_sys::IRP>) -> NTSTATUS {
        unsafe {
            // SAFETY: The caller supplies the exact live create IRP and retains this stream for
            // the full synchronous backout described above.
            ext4win_stream_backout_atomic_oplock(self.header.as_ptr(), irp.as_ptr())
        }
    }

    /// Transfers one live lock-control IRP to the bound FsRtl FILE_LOCK package.
    ///
    /// # Safety
    ///
    /// `irp` must identify the active `IRP_MJ_LOCK_CONTROL` request for this stream, and the caller
    /// must transfer terminal completion authority exactly once. `completion` must be the
    /// worker reserved for that same IRP before any lock effect or conflict wait begins.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "lock requests transfer the raw IRP to FsRtl's file-lock package, which completes it through the registered routine"
    )]
    pub(crate) unsafe fn process_file_lock(
        &self,
        irp: NonNull<wdk_sys::IRP>,
        completion: crate::irp::FileLockCompletion,
    ) -> NTSTATUS {
        let context = unsafe {
            // SAFETY: The caller transfers this live lock request; native delegation immediately
            // passes its context to the registered FsRtl completion routine, including rejection.
            completion.into_context(irp)
        };
        unsafe {
            // SAFETY: This consumes the exact IRP and its reserved terminal notification context.
            ext4win_stream_process_file_lock(self.header.as_ptr(), irp.as_ptr(), context.as_ptr())
        }
    }

    /// Releases cleanup-owned byte locks and refreshes the derived Fast I/O projection.
    /// # Errors
    ///
    /// Returns an invariant error if the native stream, FILE_OBJECT, or requestor identity is
    /// malformed. No remaining byte locks already satisfies cleanup, including a handle that
    /// never acquired a lock or whose locks were explicitly released before cleanup.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "cleanup releases every byte-range lock through FsRtl with the raw FILE_OBJECT and requestor process"
        )
    )]
    pub(crate) fn unlock_all(
        &self,
        file_object: NonNull<wdk_sys::FILE_OBJECT>,
        process: NonNull<c_void>,
    ) -> DriverResult<()> {
        #[cfg(not(test))]
        let status = unsafe {
            // SAFETY: Cleanup retains the FCB, FILE_OBJECT, and captured requestor process.
            ext4win_stream_unlock_all(
                self.header.as_ptr(),
                file_object.as_ptr(),
                process.as_ptr().cast(),
            )
        };
        #[cfg(test)]
        let status = {
            let _file_object = file_object;
            let _process = process;
            wdk_sys::STATUS_RANGE_NOT_LOCKED
        };
        cleanup_unlock_status(status)
    }

    /// Returns the native header stored in `FILE_OBJECT::FsContext`. Host fixtures use this
    /// stream context's own address instead and must keep it stable while the pointer is live.
    pub(crate) fn header(&self) -> NonNull<c_void> {
        #[cfg(not(test))]
        {
            self.header
        }
        #[cfg(test)]
        {
            NonNull::from(self).cast()
        }
    }

    /// Returns the stream-owned `SECTION_OBJECT_POINTERS` shared by every FILE_OBJECT.
    /// # Errors
    ///
    /// Returns an invariant error if the native stream no longer has a valid section identity.
    #[expect(
        unsafe_code,
        reason = "the section-object pointers live in the opaque native header and are reached through the stream boundary"
    )]
    pub(crate) fn section_objects(
        &self,
    ) -> DriverResult<NonNull<wdk_sys::SECTION_OBJECT_POINTERS>> {
        unsafe {
            // SAFETY: The owning borrow retains this header and its section storage.
            Self::decode_section_objects(self.header())
        }
    }

    /// Reads one coherent stream-size snapshot under the native advanced-header mutex.
    /// # Errors
    ///
    /// Returns an invariant error when the native stream header is malformed.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the Cache Manager size tuple is read from the opaque native header through the stream boundary"
        )
    )]
    pub(crate) fn sizes(&self) -> DriverResult<StreamSizes> {
        #[cfg(not(test))]
        {
            let mut sizes = StreamSizes::EMPTY;
            let status = unsafe {
                // SAFETY: `self` owns the live header and native code writes one complete tuple.
                ext4win_stream_get_sizes(
                    self.header.as_ptr(),
                    core::ptr::addr_of_mut!(sizes.allocation_size),
                    core::ptr::addr_of_mut!(sizes.file_size),
                    core::ptr::addr_of_mut!(sizes.valid_data_length),
                    core::ptr::addr_of_mut!(sizes.allocation_charge),
                )
            };
            native_status(status)?;
            Ok(sizes)
        }
        #[cfg(test)]
        {
            self.sizes
                .lock()
                .map(|sizes| sizes.header)
                .map_err(|_| DriverError::InternalInvariantViolation)
        }
    }
}

impl NodeStream {
    /// Commits one epoch-tagged node projection and reports Cache Manager separately.
    ///
    /// The native header is the commit point. A Cache Manager failure occurs after that point and
    /// is therefore returned as [`StreamMetadataPublication::CacheProjectionFailed`], not `Err`.
    /// Callers may invoke this only after `epoch` became current.
    /// `projection` must come from the gate that covers a size change of this stream, or be
    /// [`SizeProjection::Unchanged`] when no gate covers it. A stream that can never be cached
    /// uses [`SizeProjection::Uncached`] instead. The volume reactor serializes publications; the
    /// native commit applies only while the header still carries the observed publication, so a
    /// concurrent publisher cannot interleave with this selection.
    /// A size change replaces the append window by `appends`; any other commit keeps it.
    /// # Errors
    ///
    /// Returns an invariant error only when no native header commit occurred, such as a malformed
    /// stream, a non-monotonic epoch, an uncovered change of the native cache dimensions or a
    /// concurrent publication.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "metadata publication writes sizes into the native header and notifies the Cache Manager through the SEH-protected boundary"
        )
    )]
    pub(crate) fn publish_node_metadata(
        &self,
        sizes: StreamSizes,
        snapshot: WindowsNodeMetadata,
        epoch: EpochSequence,
        projection: SizeProjection,
        appends: Option<AppendWindow>,
    ) -> DriverResult<StreamMetadataPublication> {
        let metadata = StreamMetadata::from_snapshot(snapshot, epoch);
        let current = self.published_projection()?;
        let commit = HeaderCommit::select(current, metadata.epoch, sizes, projection)?;
        #[cfg(not(test))]
        {
            // Header-only and requester-projected publications never wait for MainResource:
            // read-ahead or the paging end-of-file requester may retain it while awaiting this
            // reactor. A reactor projection is covered by a sealed section permit instead.
            let main = if commit == HeaderCommit::ResizeByReactor {
                Some(
                    unsafe {
                        // SAFETY: The sealed permit excludes every other owner that could be
                        // waiting for this reactor; this stream retains the resource storage.
                        self.main_resource()?.acquire_exclusive()
                    }
                    .map_err(|_| DriverError::InternalInvariantViolation)?,
                )
            } else {
                None
            };
            let pending = if commit.resizes() {
                // The main-resource owner excludes every other transition of this state: this
                // reactor, or the requester that retains the resource until its IRP completes.
                // An uncached stream has no transition, because no commit leaves one pending.
                self.pending_projection()?
                    .after_resize(current.sizes.header, sizes)
            } else {
                CacheProjection::Settled
            };
            let status = unsafe {
                // SAFETY: `self` owns the live node header; native code borrows the complete
                // fixed projection and commits only while the observed identity is current.
                ext4win_stream_commit_publication(
                    self.header.as_ptr(),
                    u8::from(current.epoch.is_some()),
                    current.epoch.unwrap_or(0),
                    pending.raw(),
                    sizes.allocation_size,
                    sizes.file_size,
                    sizes.valid_data_length,
                    sizes.allocation_charge,
                    appends.map_or(0, |window| window.limit),
                    appends.map_or(0, |window| window.cluster_size.bytes()),
                    core::ptr::from_ref(&metadata),
                )
            };
            native_status(status)?;
            let Some(main) = main else {
                return Ok(StreamMetadataPublication::Complete);
            };
            if !pending.projects_without_paging() {
                return Ok(StreamMetadataPublication::Complete);
            }
            let cache_status = unsafe {
                // SAFETY: This thread owns MainResource exclusively; the stream retains the header.
                ext4win_stream_cc_project_sizes(self.header.as_ptr())
            };
            drop(main);
            if cache_status >= STATUS_SUCCESS {
                Ok(StreamMetadataPublication::Complete)
            } else {
                Ok(StreamMetadataPublication::CacheProjectionFailed {
                    status: cache_status,
                })
            }
        }
        #[cfg(test)]
        {
            // Host streams have neither a Cache Manager observer nor Fast I/O appends.
            let _appends = appends;
            {
                let mut current = self
                    .sizes
                    .lock()
                    .map_err(|_| DriverError::InternalInvariantViolation)?;
                if commit != HeaderCommit::Metadata {
                    current.header = sizes;
                }
                current.header.allocation_charge = sizes.allocation_charge;
                current.committed_file_size = sizes.file_size;
            }
            *self
                .metadata
                .lock()
                .map_err(|_| DriverError::InternalInvariantViolation)? = Some(metadata);
            Ok(StreamMetadataPublication::Complete)
        }
    }

    /// Observes the sizes that the Cache Manager still has to accept. The result stays current
    /// only while this thread, or a requester awaiting it, owns the main resource exclusively.
    /// # Errors
    /// Returns an invariant violation when this is not a live node stream.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the pending projection is stored in the opaque native stream beside its sizes"
    )]
    fn pending_projection(&self) -> DriverResult<CacheProjection> {
        let mut pending = CacheProjection::Shrink.raw();
        let status = unsafe {
            // SAFETY: `self` owns the live node header, and the output is exclusive local storage.
            ext4win_stream_observe_projection(self.header.as_ptr(), &mut pending)
        };
        native_status(status)?;
        Ok(CacheProjection::from_raw(pending))
    }

    /// Observes the committed publication identity together with its header sizes.
    /// # Errors
    /// Returns an invariant violation when this is not a live node stream.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the publication identity and sizes are copied from the native header under its mutex"
        )
    )]
    fn published_projection(&self) -> DriverResult<PublishedProjection> {
        #[cfg(not(test))]
        {
            let mut published = 0;
            let mut epoch = 0;
            let mut sizes = StreamSizes::EMPTY;
            let mut committed_file_size = 0;
            let status = unsafe {
                // SAFETY: `self` owns the live node header and native code writes every output.
                ext4win_stream_observe_publication(
                    self.header.as_ptr(),
                    &mut published,
                    &mut epoch,
                    core::ptr::addr_of_mut!(sizes.allocation_size),
                    core::ptr::addr_of_mut!(sizes.file_size),
                    core::ptr::addr_of_mut!(sizes.valid_data_length),
                    core::ptr::addr_of_mut!(sizes.allocation_charge),
                    &mut committed_file_size,
                )
            };
            native_status(status)?;
            Ok(PublishedProjection {
                epoch: (published != 0).then_some(epoch),
                sizes: ObservedStreamSizes::new(sizes, committed_file_size),
            })
        }
        #[cfg(test)]
        {
            let epoch = self
                .metadata
                .lock()
                .map_err(|_| DriverError::InternalInvariantViolation)?
                .map(|metadata| metadata.epoch);
            Ok(PublishedProjection {
                epoch,
                sizes: *self
                    .sizes
                    .lock()
                    .map_err(|_| DriverError::InternalInvariantViolation)?,
            })
        }
    }

    /// Observes the header sizes and the committed end of file under one header lock.
    /// # Errors
    /// Returns an invariant violation when this is not a live node stream.
    pub(crate) fn observed_sizes(&self) -> DriverResult<ObservedStreamSizes> {
        self.published_projection().map(|published| published.sizes)
    }

    /// Ends the append window, so that the header end of file stays put for a mutation that is
    /// about to read it. The next published cached growth opens another one.
    /// # Errors
    /// Returns an invariant violation when this is not a live node stream.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the append window is guarded by the mutex of the opaque native header"
        )
    )]
    #[cfg_attr(
        test,
        expect(
            clippy::unused_self,
            clippy::unnecessary_wraps,
            reason = "a host stream has no Fast I/O that could append to it"
        )
    )]
    pub(crate) fn close_append_window(&self) -> DriverResult<()> {
        #[cfg(not(test))]
        native_status(unsafe {
            // SAFETY: `self` owns the live node header, whose mutex the native code takes.
            ext4win_stream_close_appends(self.header.as_ptr())
        })?;
        Ok(())
    }

    /// Selects IRP metadata queries while the namespace ledger has link-specific deletion state.
    /// # Errors
    ///
    /// Returns an invariant error when this is not a live node stream.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the fast-query fallback flag is published into the opaque native header through the stream boundary"
        )
    )]
    pub(crate) fn set_namespace_query_fallback(&self, pending: bool) -> DriverResult<()> {
        #[cfg(not(test))]
        {
            let status = unsafe {
                // SAFETY: The ledger retains this FCB and serializes the authoritative transition.
                ext4win_stream_set_namespace_query_fallback(self.header.as_ptr(), u8::from(pending))
            };
            native_status(status)
        }
        #[cfg(test)]
        {
            self.namespace_query_fallback
                .store(pending, Ordering::Release);
            Ok(())
        }
    }

    /// Copies the planned cached range into the retained IRP mapping. Empty reads bypass Cc.
    /// # Errors
    ///
    /// Rejects an invalid length, offset or mapping. If the range no longer fits committed EOF,
    /// returns `PlanRevalidationRequired`. Cache setup, media admission and the native read may
    /// also fail; the host stub cannot perform a nonempty read.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "cached reads copy through the Cache Manager into the raw requestor mapping inside the SEH-protected boundary"
        )
    )]
    pub(crate) fn cached_read(
        &self,
        _offset: i64,
        transfer: crate::irp::CacheReadTransfer<'_>,
    ) -> DriverResult<usize> {
        let length = transfer.length();
        if length == 0 {
            return Ok(0);
        }
        let _length = u32::try_from(length).map_err(|_| DriverError::InvalidBufferSize)?;
        let _output = transfer
            .address()
            .ok_or(DriverError::InternalInvariantViolation)?;
        #[cfg(not(test))]
        {
            self.trace.record(
                OperationalPath::CachedRead,
                STATUS_SUCCESS,
                OperationalOutcome::Selected,
            );
            let result = (|| {
                self.initialize_cache(transfer.file_object())?;
                let _main =
                    super::section::ordinary_shared(self.main_resource()?, self.sections.get());
                super::cache_transfer::validate_copy_range(
                    _offset,
                    _length,
                    self.sizes()?.file_size(),
                )?;
                let mut information = 0;
                self.ensure_cache_admission(false)?;
                let status = unsafe {
                    // SAFETY: The sealed transfer retains its writable mapping and file; Rust
                    // selected the current in-EOF range under MainResource before the SEH call.
                    ext4win_cc_copy_read(
                        transfer.file_object().as_ptr(),
                        _offset,
                        _length,
                        _output.as_ptr().cast(),
                        &mut information,
                    )
                };
                cache_status(status)?;
                Ok(information)
            })();
            self.trace
                .record_result(OperationalPath::CachedRead, &result);
            result
        }
        #[cfg(test)]
        Err(DriverError::NotSupported)
    }

    /// Copies a nonempty write only after Cc admits it both before and under `MainResource`.
    /// An empty write succeeds without cache setup.
    /// # Errors
    ///
    /// A failed nonblocking check returns `NativeAdmissionDenied` before copying. A stale EOF
    /// range or lost cached-write eligibility requires plan revalidation. Invalid input, cache
    /// setup, media admission and the native copy can fail independently. Host tests do not copy.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the retained file spans both Cc admission checks; only the native copy reads the sealed requestor mapping"
        )
    )]
    pub(crate) fn cached_write(
        &self,
        _offset: i64,
        transfer: crate::irp::CacheWriteTransfer<'_>,
        _retrying: bool,
    ) -> DriverResult<()> {
        let length = transfer.length();
        if length == 0 {
            return Ok(());
        }
        let _length = u32::try_from(length).map_err(|_| DriverError::InvalidBufferSize)?;
        let _input = transfer
            .address()
            .ok_or(DriverError::InternalInvariantViolation)?;
        #[cfg(not(test))]
        {
            self.trace.record(
                OperationalPath::CachedWrite,
                STATUS_SUCCESS,
                OperationalOutcome::Selected,
            );
            let result = (|| {
                self.initialize_cache(transfer.file_object())?;
                let mut admission = super::cache_transfer::WriteAdmission::new(_retrying);
                {
                    unsafe {
                        // SAFETY: The passive work owner retains file through this nonblocking Cc check.
                        if !admission.accepted(transfer.file_object().as_ptr(), _length) {
                            return Err(DriverError::NativeAdmissionDenied);
                        }
                    }
                    let main =
                        super::section::ordinary_shared(self.main_resource()?, self.sections.get());
                    if !unsafe {
                        // SAFETY: The same retained request rechecks Cc without waiting under MainResource.
                        admission.accepted(transfer.file_object().as_ptr(), _length)
                    } {
                        drop(main);
                        return Err(DriverError::NativeAdmissionDenied);
                    }
                    super::cache_transfer::validate_copy_range(
                        _offset,
                        _length,
                        self.sizes()?.file_size(),
                    )?;
                    if !self.cached_write_ready() {
                        return Err(DriverError::PlanRevalidationRequired);
                    }
                    self.ensure_cache_admission(true)?;
                    self.sections
                        .get()
                        .accept_cached_write(super::time::current_windows_ticks());
                    let status = unsafe {
                        // SAFETY: The sealed transfer retains its readable mapping and file; current EOF
                        // cannot change under MainResource, and C owns expected SEH status capture.
                        ext4win_cc_copy_write(
                            transfer.file_object().as_ptr(),
                            _offset,
                            _length,
                            _input.as_ptr().cast(),
                        )
                    };
                    cache_status(status)
                }
            })();
            self.trace
                .record_result(OperationalPath::CachedWrite, &result);
            result
        }
        #[cfg(test)]
        Err(DriverError::NotSupported)
    }

    /// Copies the payload of a published extension while `exclusion` still keeps every ordinary
    /// owner out, so no request observes the new range before its bytes are in the cache.
    ///
    /// The Cache Manager admitted the write before the extension was resolved. Paging must be
    /// admissible, because a copy that starts or ends inside a page faults that page in.
    /// # Errors
    ///
    /// Rejects an exclusion of another stream and a range beyond the published end of file. Cache
    /// setup, media admission and the native copy can also fail. Host tests do not copy.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the exclusion owner acquires the main resource directly and copies the sealed requestor mapping through the SEH-protected boundary"
        )
    )]
    pub(crate) fn copy_growth(
        &self,
        exclusion: &SectionPreparation,
        _offset: i64,
        transfer: crate::irp::CacheWriteTransfer<'_>,
    ) -> DriverResult<()> {
        if !exclusion.excludes(self.sections.get()) {
            return Err(DriverError::InternalInvariantViolation);
        }
        let _length =
            u32::try_from(transfer.length()).map_err(|_| DriverError::InvalidBufferSize)?;
        let _input = transfer
            .address()
            .ok_or(DriverError::InternalInvariantViolation)?;
        #[cfg(not(test))]
        {
            self.trace.record(
                OperationalPath::CachedWrite,
                STATUS_SUCCESS,
                OperationalOutcome::Selected,
            );
            let result = (|| {
                let _main = unsafe {
                    // SAFETY: This passive worker owns no stream resource. Ordinary admission
                    // would wait for the exclusion that it holds itself.
                    self.main_resource()?.acquire_exclusive()
                }
                .map_err(|_| DriverError::InternalInvariantViolation)?;
                self.ensure_cache_admission(true)?;
                super::cache_transfer::validate_copy_range(
                    _offset,
                    _length,
                    self.sizes()?.file_size(),
                )?;
                cache_status(unsafe {
                    // SAFETY: The cache lease retains this exact stream and FILE_OBJECT, and this
                    // thread owns MainResource exclusively through the SEH-protected Cc entry.
                    ext4win_stream_cache_map_initialize(
                        self.header.as_ptr(),
                        transfer.file_object().as_ptr(),
                    )
                })?;
                self.sections
                    .get()
                    .accept_cached_write(super::time::current_windows_ticks());
                cache_status(unsafe {
                    // SAFETY: The sealed transfer retains its readable mapping and file; the end
                    // of file cannot change under MainResource, and C owns SEH status capture.
                    ext4win_cc_copy_write(
                        transfer.file_object().as_ptr(),
                        _offset,
                        _length,
                        _input.as_ptr().cast(),
                    )
                })
            })();
            self.trace
                .record_result(OperationalPath::CachedWrite, &result);
            result
        }
        #[cfg(test)]
        Err(DriverError::NotSupported)
    }

    /// Asks the Cache Manager once, without waiting, whether it accepts `length` more dirty bytes.
    /// `retrying` tells it that it refused this request before.
    /// The reactor may ask, because the answer needs neither paging nor a stream resource.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the active request retains the FILE_OBJECT that CcCanIWrite observes"
        )
    )]
    pub(crate) fn admits_growth_copy(
        &self,
        _file_object: crate::irp::ActiveFileObject<'_>,
        _length: u32,
        _retrying: bool,
    ) -> bool {
        #[cfg(not(test))]
        {
            ensure_passive().is_ok()
                && unsafe {
                    // SAFETY: The active request retains this FILE_OBJECT and its stream, and the
                    // passive caller holds no filesystem resource.
                    super::cache_transfer::WriteAdmission::new(_retrying)
                        .accepted(_file_object.as_ptr(), _length)
                }
        }
        #[cfg(test)]
        false
    }

    /// Establishes a private cache map before taking the ordinary transfer resource.
    ///
    /// Sizes that Cc has not observed are projected first. A pending shrink can wait here for a
    /// paging read, so this must not run on the reactor.
    ///
    /// Admission is checked before and again under exclusive MainResource, so a refusal never
    /// enters the Cache Manager. A status raised after entry, including a verification status,
    /// remains a Cache Manager result.
    /// # Errors
    /// Returns a paging-file refusal, a cache admission failure, or the exact Cc status.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "cache initialization calls the Cache Manager with the raw FILE_OBJECT and native section pointers"
    )]
    fn initialize_cache(&self, file: NonNull<wdk_sys::FILE_OBJECT>) -> DriverResult<()> {
        if self.is_paging_file() {
            return Err(DriverError::InvalidDeviceRequest);
        }
        self.ensure_cache_admission(false)?;
        let (_main, _waited) =
            super::section::ordinary_exclusive(self.main_resource()?, self.sections.get());
        self.ensure_cache_admission(false)?;
        let status = unsafe {
            // SAFETY: The cache lease retains this exact stream and FILE_OBJECT, and this thread
            // owns MainResource exclusively through the SEH-protected Cc entry.
            ext4win_stream_cache_map_initialize(self.header.as_ptr(), file.as_ptr())
        };
        cache_status(status)
    }

    /// Acquires a Cache Manager MDL chain on an IRP whose chain slot must be empty. A zero-length
    /// request returns after cache setup, without acquiring pages. A successful nonempty transfer
    /// leaves the chain on the IRP; the native helpers clean up a partial acquisition on failure.
    /// # Errors
    ///
    /// Rejects an occupied slot, unavailable storage or cache, a read at EOF or a write extending
    /// past it. Write backpressure returns `NativeAdmissionDenied`, distinct from `NotSupported`
    /// when cached writes are ineligible. Native setup or transfer failures retain their status.
    /// The host stub returns `NotSupported`.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "MDL transfers obtain and release Cache Manager page chains for the raw IRP through the SEH-protected boundary"
        )
    )]
    pub(crate) fn cached_mdl(
        &self,
        _transfer: crate::irp::CacheMdlTransfer<'_>,
        _retrying: bool,
    ) -> DriverResult<usize> {
        let _file_object = _transfer.file_object();
        let _irp = _transfer.irp();
        let _request = _transfer.request();
        #[cfg(not(test))]
        {
            let request = _request;
            self.ensure_storage()?;
            let chain = unsafe {
                // SAFETY: The suspended operation exclusively retains this IRP through native work.
                core::ptr::addr_of_mut!((*_irp.as_ptr()).MdlAddress)
            };
            if !unsafe {
                // SAFETY: The sole worker reads its initialized chain linkage before page acquisition.
                chain.read()
            }
            .is_null()
            {
                return Err(DriverError::InvalidParameter);
            }
            self.initialize_cache(_file_object)?;
            if request.length() == 0 {
                return Ok(0);
            }
            let status = unsafe {
                // SAFETY: The retained acquisition IRP owns file/stream lifetime before pages are exposed.
                ext4win_prepare_mdl_completion(
                    self.completion.as_ref().as_ptr(),
                    _file_object.as_ptr(),
                )
            };
            cache_status(status)?;
            let mut admission = super::cache_transfer::WriteAdmission::new(_retrying);
            {
                if request.action() == crate::irp::MdlTransfer::Write {
                    unsafe {
                        // SAFETY: The passive owner retains file; no filesystem resource is held while waiting.
                        if !admission.accepted(_file_object.as_ptr(), request.length()) {
                            return Err(DriverError::NativeAdmissionDenied);
                        }
                    }
                }
                let _main =
                    super::section::ordinary_shared(self.main_resource()?, self.sections.get());
                if request.action() == crate::irp::MdlTransfer::Write
                    && !unsafe {
                        // SAFETY: The same retained request rechecks admission without waiting under MainResource.
                        admission.accepted(_file_object.as_ptr(), request.length())
                    }
                {
                    drop(_main);
                    return Err(DriverError::NativeAdmissionDenied);
                }
                let length =
                    super::cache_transfer::bounded_length(request, self.sizes()?.file_size())?;
                if length == 0 {
                    return Ok(0);
                }
                let offset = i64::try_from(request.start().bytes())
                    .map_err(|_| DriverError::InvalidParameter)?;
                let mut information = 0;
                let write = request.action() == crate::irp::MdlTransfer::Write;
                if write && !self.cached_write_ready() {
                    return Err(DriverError::NotSupported);
                }
                self.ensure_cache_admission(write)?;
                if write {
                    self.sections.get().admit_page_writer();
                }
                let status = match request.action() {
                    crate::irp::MdlTransfer::Read => unsafe {
                        // SAFETY: Current-EOF selection holds MainResource; C owns partial read-chain cleanup.
                        wdk_sys::file_system::cc_read_mdl(
                            _file_object.as_ptr(),
                            offset,
                            length,
                            chain,
                            &mut information,
                        )
                    },
                    crate::irp::MdlTransfer::Write => unsafe {
                        // SAFETY: Current-EOF selection holds MainResource; C owns partial write-chain abort.
                        wdk_sys::file_system::cc_prepare_mdl_write(
                            _file_object.as_ptr(),
                            offset,
                            length,
                            chain,
                            &mut information,
                        )
                    },
                };
                cache_status(status)?;
                usize::try_from(information).map_err(|_| DriverError::InternalInvariantViolation)
            }
        }
        #[cfg(test)]
        Err(DriverError::NotSupported)
    }

    /// An extension needs neither truncation checks nor Cc writeback once no cached page can
    /// become stale. Seal it without suspending the actor, so the resolved mutation and its
    /// intent stay current.
    /// Any contention releases the preparation before the caller can submit passive work.
    /// # Errors
    /// Propagates storage revocation, a malformed stream or failure to retain or seal the gate.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the reactor borrows the retained FCB's native resources in main-then-paging order for one nonblocking section preparation"
        )
    )]
    pub(crate) fn try_seal_growth(
        &self,
        target: StreamSizes,
        payload: GrowthPayload,
    ) -> DriverResult<Option<SealedSectionMutation>> {
        #[cfg(not(test))]
        if ensure_passive().is_err() {
            return Ok(None);
        }
        let Some(preparation) = SectionSynchronization::try_prepare(&self.sections)? else {
            return Ok(None);
        };
        #[cfg(not(test))]
        let Ok(_main) = (unsafe {
            // SAFETY: The passive reactor holds no stream resources or ledger lock. Its
            // deferred lease retains this FCB until after both guards leave this thread.
            self.main_resource()?.try_acquire_exclusive()
        }) else {
            return Ok(None);
        };
        #[cfg(not(test))]
        self.ensure_storage()?;
        if self.paging.get().is_special() || target.file_size() <= self.sizes()?.file_size() {
            return Ok(None);
        }
        let coherent = payload == GrowthPayload::Cached && self.cached_growth_is_coherent();
        if !coherent && self.sections.get().scans_active() {
            return Ok(None);
        }
        #[cfg(not(test))]
        let Ok(_paging) = (unsafe {
            // SAFETY: MainResource is held exclusively. A paging user must be able to
            // finish through this reactor, so a busy resource always defers the gate.
            self.paging_resource()?.try_acquire_exclusive()
        }) else {
            return Ok(None);
        };
        #[cfg(not(test))]
        let resident = self.section_residency() != 0;
        #[cfg(test)]
        let resident = self.may_have_native_residency()?;
        if resident && !coherent {
            return Ok(None);
        }
        self.trace.record(
            OperationalPath::MappedSection,
            wdk_sys::STATUS_SUCCESS,
            OperationalOutcome::Selected,
        );
        let sealed = preparation.seal();
        self.trace
            .record_result(OperationalPath::MappedSection, &sealed);
        sealed.map(Some)
    }

    /// Whether every cached page holds zeroes beyond the end of file, so that growth alone
    /// cannot expose stale bytes. Only a mapped writer or an MDL holder can store others there:
    /// a shrink purges every page before its size is published, even if the Cache Manager
    /// observes that size later, and paging reads zero the rest of the last page.
    fn cached_growth_is_coherent(&self) -> bool {
        !self.sections.get().page_writer_admitted()
    }

    /// Acquires one operation-specific, uniquely owned section gate through committed publication.
    /// # Errors
    /// Rejects a mutation incompatible with an active paging map or a failed preparation.
    /// Mapped-section conflicts follow the scan policy; storage, resource, execution-context
    /// and native Cc/MM failures propagate without retry.
    pub(crate) fn prepare_section_mutation(
        &self,
        operation: SectionMutationOperation,
        policy: PurgeFailurePolicy,
    ) -> DriverResult<SealedSectionMutation> {
        let state = self.paging.get();
        if state.is_special() {
            let mutation = match operation {
                SectionMutationOperation::Resize(sizes)
                | SectionMutationOperation::Reset(sizes) => {
                    super::paging_file::PagingMutation::Resize {
                        file_size: FileSize::from_bytes(sizes.file_size.unsigned_abs()),
                        allocation: FileSize::from_bytes(sizes.allocation_size.unsigned_abs()),
                    }
                }
                SectionMutationOperation::Delete(_) => super::paging_file::PagingMutation::Delete,
                _ => return Err(DriverError::NotSupported),
            };
            if !state.permits_mutation(mutation) {
                return Err(DriverError::NotSupported);
            }
        }
        loop {
            match self.prepare_section_attempt(operation) {
                Ok(prepared) => return Ok(prepared),
                Err(error) => self.await_scan_conflict(error, policy)?,
            }
        }
    }

    /// Claims one section preparation and releases it on any failed attempt, before scan waiting.
    /// # Errors
    /// Returns execution-context, resource admission, storage, mapped-view or Cc/MM failures.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "section preparation reads the IRQL, acquires native resources and purges Cache Manager sections through the SEH-protected boundary"
        )
    )]
    fn prepare_section_attempt(
        &self,
        operation: SectionMutationOperation,
    ) -> DriverResult<SealedSectionMutation> {
        self.trace.record(
            OperationalPath::MappedSection,
            wdk_sys::STATUS_SUCCESS,
            OperationalOutcome::Selected,
        );
        let result = (|| {
            #[cfg(not(test))]
            ensure_passive()?;
            let preparation = SectionSynchronization::begin(&self.sections)?;
            #[cfg(not(test))]
            {
                let main = unsafe {
                    // SAFETY: This retained stream owns same-thread passive exclusion before Cc entry.
                    self.main_resource()?.acquire_exclusive()
                }
                .map_err(|_| DriverError::InternalInvariantViolation)?;
                self.ensure_storage()?;
                match operation {
                    SectionMutationOperation::Resize(sizes)
                    | SectionMutationOperation::Reset(sizes) => {
                        let reset = matches!(operation, SectionMutationOperation::Reset(_));
                        if reset && !self.flush_image(wdk_sys::_MMFLUSH_TYPE::MmFlushForWrite)? {
                            return Err(DriverError::ShareAccessConflict);
                        }
                        if (reset || sizes.file_size() < self.sizes()?.file_size())
                            && !self.truncation_allowed(sizes.file_size())?
                        {
                            return Err(MAPPED_SECTION_CONFLICT);
                        }
                        self.purge_sections(MAPPED_SECTION_CONFLICT)?;
                    }
                    SectionMutationOperation::Extend => {
                        if !self.cached_growth_is_coherent() {
                            self.purge_sections(MAPPED_SECTION_CONFLICT)?;
                        }
                    }
                    SectionMutationOperation::Delete(check) => {
                        if !self.flush_image(wdk_sys::_MMFLUSH_TYPE::MmFlushForDelete)? {
                            return Err(DriverError::CannotDelete);
                        }
                        if check == crate::kernel::section::DeletionCheck::Full {
                            if !self.truncation_allowed(0)? {
                                return Err(DriverError::CannotDelete);
                            }
                            self.purge_sections(DriverError::CannotDelete)?;
                        }
                    }
                    SectionMutationOperation::WriteOpen => {
                        if !self.flush_image(wdk_sys::_MMFLUSH_TYPE::MmFlushForWrite)? {
                            return Err(DriverError::ShareAccessConflict);
                        }
                    }
                    SectionMutationOperation::Freeze | SectionMutationOperation::Relocate => {
                        // Hashing or physical relocation may observe data only after writeback
                        // and invalidation succeed; paging is sealed only after this flush.
                        if !self.truncation_allowed(0)?
                            || !self.flush_image(wdk_sys::_MMFLUSH_TYPE::MmFlushForWrite)?
                        {
                            return Err(MAPPED_SECTION_CONFLICT);
                        }
                        self.purge_sections(MAPPED_SECTION_CONFLICT)?;
                    }
                }
                let paging = unsafe {
                    // SAFETY: MainResource precedes paging in this passive stream mutation scope.
                    self.paging_resource()?.acquire_exclusive()
                }
                .map_err(|_| DriverError::InternalInvariantViolation)?;
                let sealed = preparation.seal();
                // Publish exclusion before releasing either resource. Every Cc flush and
                // modified-page writer has drained through PagingIoResource at this point.
                drop(paging);
                drop(main);
                sealed
            }
            #[cfg(test)]
            {
                // Host stream publication uses the same unique admission/release state. Native
                // section observations and Cc/MM rejection require the signed live-volume gate.
                match operation {
                    SectionMutationOperation::Resize(sizes)
                    | SectionMutationOperation::Reset(sizes) => {
                        let _validated = sizes;
                    }
                    SectionMutationOperation::Delete(check) => {
                        let _validated = check;
                    }
                    SectionMutationOperation::Extend
                    | SectionMutationOperation::WriteOpen
                    | SectionMutationOperation::Relocate
                    | SectionMutationOperation::Freeze => {}
                }
                preparation.seal()
            }
        })();
        self.trace
            .record_result(OperationalPath::MappedSection, &result);
        result
    }
}

impl StreamContext {
    /// Flushes all dirty cached pages for this stream and observes the Cache Manager result.
    ///
    /// Exclusive MainResource drains cached transfers admitted before volume snapshot exclusion,
    /// so their data is part of this flush.
    /// # Errors
    ///
    /// Returns storage revocation or the exact Cache Manager flush status.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "flushing calls the Cache Manager on the stream's native section-object pointers"
        )
    )]
    pub(crate) fn flush_cache(&self) -> DriverResult<()> {
        #[cfg(not(test))]
        {
            self.ensure_storage()?;
            self.trace.record(
                OperationalPath::CacheFlush,
                STATUS_SUCCESS,
                OperationalOutcome::Selected,
            );
            let result = (|| {
                let (_main, _waited) =
                    super::section::ordinary_exclusive(self.main_resource()?, self.sections.get());
                self.ensure_storage()?;
                cache_status(unsafe {
                    // SAFETY: This stream and its exclusively owned MainResource retain the native
                    // section-object set through the SEH-protected flush.
                    ext4win_cc_flush(self.header.as_ptr())
                })?;
                self.drain_paging()?;
                self.sections.get().retire_cached_write();
                Ok(())
            })();
            self.trace
                .record_result(OperationalPath::CacheFlush, &result);
            result
        }
        #[cfg(test)]
        {
            Ok(())
        }
    }

    /// Flushes terminal cached data under exclusive stream ownership without closing handles.
    /// # Errors
    /// Propagates storage, resource or native writeback failures after handling eligible scan
    /// conflicts. A retained view alone does not veto dismount.
    pub(crate) fn close_cache_writeback(&self) -> DriverResult<()> {
        loop {
            match self.close_cache_attempt() {
                Ok(()) => return Ok(()),
                Err(error) => self.await_scan_conflict(error, PurgeFailurePolicy::WaitForScans)?,
            }
        }
    }

    /// Flushes under exclusive stream ownership and requests a purge. A successful native status
    /// is enough even when the purge releases no pages. Resources are dropped before a scan wait.
    /// # Errors
    /// Returns storage or resource failures and preserves a failing flush or purge status.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "closing writeback calls the Cache Manager on the stream's native section-object pointers"
        )
    )]
    fn close_cache_attempt(&self) -> DriverResult<()> {
        #[cfg(not(test))]
        {
            self.trace.record(
                OperationalPath::CacheCloseWriteback,
                STATUS_SUCCESS,
                OperationalOutcome::Selected,
            );
            let result = (|| {
                self.ensure_storage()?;
                let (_main, _waited) =
                    super::section::ordinary_exclusive(self.main_resource()?, self.sections.get());
                self.ensure_storage()?;
                cache_status(unsafe {
                    // SAFETY: The owning stream lease and exclusive MainResource retain this native
                    // section set through the SEH-protected flush.
                    ext4win_cc_flush(self.header.as_ptr())
                })?;
                // Ordinary cache and section admission is closed while paging remains available
                // for this flush; sealing paging afterwards prevents later media writes. A
                // retained view may keep the cache section, and that reference owns its
                // residency, so a purge that releases nothing cannot veto logical dismount.
                let mut purged = 0;
                cache_status(unsafe {
                    // SAFETY: The same retained section set and exclusive MainResource cover this
                    // SEH-protected purge; `purged` is exclusive local output storage.
                    ext4win_cc_purge_cache_section(self.header.as_ptr(), &mut purged)
                })
            })();
            self.trace
                .record_result(OperationalPath::CacheCloseWriteback, &result);
            result
        }
        #[cfg(test)]
        {
            Ok(())
        }
    }

    /// Flushes cached writes and asks MM to release *unused* sections. A remaining view is a
    /// veto, not permission to discard its contents. Native Close can still follow asynchronously.
    /// # Errors
    /// Propagates writeback or MM errors and reports busy if a section is still referenced.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the retained stream pins native section pointers through the protected MM call"
        )
    )]
    pub(crate) fn close_unused_retained_sections(&self) -> DriverResult<()> {
        self.flush_cache()?;
        #[cfg(not(test))]
        {
            let mut closed = 0;
            // SAFETY: The caller's deferred FCB pin lives through MM and any paging reentry.
            // Do not hold MainResource, the ledger or the actor across a synchronous section close.
            cache_status(unsafe {
                ext4win_mm_close_unused_sections(self.header.as_ptr(), &mut closed)
            })?;
            if closed == 0 {
                return Err(DriverError::DeviceBusy);
            }
        }
        Ok(())
    }

    /// Completes the empty case of a direct handle's coherency barrier in the reactor.
    /// A busy stream needs the worker's wait and revalidation protocol. Only the observation
    /// under ordinary exclusive ownership can discharge the barrier without calling Cc.
    /// # Errors
    /// Returns a malformed stream or revoked storage before admitting direct I/O.
    pub(crate) fn try_complete_empty_purge(&self) -> DriverResult<bool> {
        #[cfg(not(test))]
        {
            if ensure_passive().is_err() {
                return Ok(false);
            }
            let Some(_main) =
                super::section::try_ordinary_exclusive(self.main_resource()?, self.sections.get())
            else {
                return Ok(false);
            };
            self.ensure_storage()?;
            if self.section_residency() != 0 {
                return Ok(false);
            }
        }
        #[cfg(test)]
        if !self.sections.get().idle() || self.may_have_native_residency()? {
            return Ok(false);
        }
        for outcome in [OperationalOutcome::Selected, OperationalOutcome::Completed] {
            self.trace.record(
                OperationalPath::CacheCoherency,
                wdk_sys::STATUS_SUCCESS,
                outcome,
            );
        }
        Ok(true)
    }

    /// Flushes and purges cached data before a coherent direct mutation or size change.
    /// # Errors
    ///
    /// Reports invalid execution context, resource or storage failure, and purge conflicts under
    /// the selected scan policy. Even a successful purge requires plan revalidation if section
    /// admission had to wait or retry.
    pub(crate) fn coherency_flush_and_purge(&self, policy: PurgeFailurePolicy) -> DriverResult<()> {
        loop {
            match self.coherency_attempt() {
                Ok(()) => return Ok(()),
                Err(error) => self.await_scan_conflict(error, policy)?,
            }
        }
    }

    /// Performs one coherency attempt, releasing every native resource before returning.
    ///
    /// Waiting for a section mutation owner means that owner may have published state the
    /// caller's plan did not observe; a successful purge then still requires plan revalidation.
    /// # Errors
    /// Returns the exact Cc/MM failure, a mapped-section conflict, storage revocation, or
    /// [`DriverError::PlanRevalidationRequired`].
    fn coherency_attempt(&self) -> DriverResult<()> {
        #[cfg(not(test))]
        {
            ensure_passive()?;
            let (main, waited) =
                super::section::ordinary_exclusive(self.main_resource()?, self.sections.get());
            self.ensure_storage()?;
            self.trace.record(
                OperationalPath::CacheCoherency,
                STATUS_SUCCESS,
                OperationalOutcome::Selected,
            );
            let mut result = self.purge_sections(MAPPED_SECTION_CONFLICT);
            if waited && result.is_ok() {
                result = Err(DriverError::PlanRevalidationRequired);
            }
            drop(main);
            self.trace
                .record_result(OperationalPath::CacheCoherency, &result);
            result
        }
        #[cfg(test)]
        {
            Ok(())
        }
    }

    /// Flushes cached data and rejects any live data or image section before volume lock.
    /// # Errors
    ///
    /// Returns a setup or native failure, or a mapped-section conflict if an image cannot be
    /// flushed or residency remains after purge. Eligible scan conflicts wait before retry.
    pub(crate) fn drain_cache_for_volume_lock(&self) -> DriverResult<()> {
        loop {
            match self.drain_cache_attempt() {
                Ok(()) => return Ok(()),
                Err(error) => self.await_scan_conflict(error, PurgeFailurePolicy::WaitForScans)?,
            }
        }
    }

    /// Skips an empty residency observation. Otherwise excludes ordinary transfers while flushing
    /// the image, purging sections and rechecking residency.
    /// # Errors
    /// Rejects the wrong execution context or an invalid stream resource, preserves native
    /// failures, and reports a conflict if sections cannot be drained.
    fn drain_cache_attempt(&self) -> DriverResult<()> {
        #[cfg(not(test))]
        {
            ensure_passive()?;
            if self.section_residency() == 0 {
                return Ok(());
            }
            self.trace.record(
                OperationalPath::CacheCoherency,
                STATUS_SUCCESS,
                OperationalOutcome::Selected,
            );
            let result = (|| {
                // Cc flush acquires paging admission while this drain owns MainResource. Waiting
                // for an idle section first keeps a sealed mutation's publication from needing
                // this owner.
                let (_main, _waited) =
                    super::section::ordinary_exclusive(self.main_resource()?, self.sections.get());
                if !self.flush_image(wdk_sys::_MMFLUSH_TYPE::MmFlushForWrite)? {
                    return Err(MAPPED_SECTION_CONFLICT);
                }
                self.purge_sections(MAPPED_SECTION_CONFLICT)?;
                if self.section_residency() != 0 {
                    return Err(MAPPED_SECTION_CONFLICT);
                }
                Ok(())
            })();
            self.trace
                .record_result(OperationalPath::CacheCoherency, &result);
            result
        }
        #[cfg(test)]
        {
            Ok(())
        }
    }

    /// Borrows the exact native main resource from this retained opaque header.
    /// # Errors
    /// Returns an invariant violation for a malformed stream.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "MainResource is a native ERESOURCE inside the opaque header, borrowed for the stream's lifetime through its raw pointer"
    )]
    fn main_resource(&self) -> DriverResult<ResourceRef<'_>> {
        let pointer = unsafe {
            // SAFETY: The owning stream borrow retains native resource storage.
            ext4win_stream_main_resource(self.header.as_ptr())
        };
        unsafe {
            // SAFETY: The resource borrow cannot outlive this stream borrow.
            ResourceRef::from_raw(pointer).map_err(|_| DriverError::InternalInvariantViolation)
        }
    }

    /// Borrows paging exclusion while draining callbacks before sealing mutation admission.
    /// # Errors
    /// Returns an invariant violation for a malformed stream.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "PagingIoResource is a native ERESOURCE inside the opaque header, borrowed for the stream's lifetime through its raw pointer"
    )]
    fn paging_resource(&self) -> DriverResult<ResourceRef<'_>> {
        let pointer = unsafe {
            // SAFETY: This stream borrow retains the native paging resource.
            ext4win_stream_paging_resource(self.header.as_ptr())
        };
        unsafe {
            // SAFETY: Resource storage remains live through the returned stream-bound borrow.
            ResourceRef::from_raw(pointer).map_err(|_| DriverError::InternalInvariantViolation)
        }
    }

    /// Borrows the bound volume's sole storage admission authority.
    /// # Errors
    /// Returns an invariant violation for a stream without a bound volume.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "storage admission is observed through the bound volume's raw admission allocation"
    )]
    fn storage_admission(&self) -> DriverResult<&StorageAdmission> {
        let state = NonNull::new(unsafe {
            // SAFETY: Bound node/volume lifetime retains the sole volume admission allocation.
            ext4win_stream_storage_admission(self.header.as_ptr())
                .cast::<StorageAdmission>()
                .cast_mut()
        })
        .ok_or(DriverError::InternalInvariantViolation)?;
        Ok(unsafe {
            // SAFETY: The enclosing stream outlives every borrowed volume observation.
            state.as_ref()
        })
    }

    /// Revalidates lower storage under operation resource ownership.
    /// # Errors
    /// Returns the revocation cause's failure or a missing bound volume invariant.
    #[cfg(not(test))]
    fn ensure_storage(&self) -> DriverResult<()> {
        StorageRevocation::of(self.storage_admission()?.media())
            .map_or(Ok(()), |revocation| Err(revocation.error()))
    }

    /// Admits a Cache Manager entry independently of section-specific write authority.
    /// # Errors
    /// Returns the revocation cause's failure, a pre-entry media-verification requirement,
    /// terminal filesystem close or snapshot/reliability refusal, or a missing bound volume.
    #[cfg(not(test))]
    fn ensure_cache_admission(&self, write: bool) -> DriverResult<()> {
        self.ensure_storage()?;
        let state = self.storage_admission()?;
        if state.verification_required() {
            Err(DriverError::MediaAdmissionRequired)
        } else if state.admitted_cache_io(write) {
            Ok(())
        } else {
            Err(DriverError::VolumeDismounted)
        }
    }

    /// Copies native section residency. Only an observation under MainResource is authoritative;
    /// an unlocked observation may skip a stream that had no section at that instant.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "section residency is queried from the Memory Manager on native section pointers through the SEH-protected boundary"
    )]
    fn section_residency(&self) -> u32 {
        unsafe {
            // SAFETY: Preparation holds MainResource and retains all native section storage.
            ext4win_stream_section_residency(self.header.as_ptr())
        }
    }

    /// Executes only the chosen native image-flush primitive under MainResource.
    /// # Errors
    /// Returns the native exception status before the operation is sealed.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "image-section flushing calls the Memory Manager on native section pointers through the SEH-protected boundary"
    )]
    fn flush_image(&self, operation: wdk_sys::MMFLUSH_TYPE) -> DriverResult<bool> {
        let mut flushed = 0;
        let status = unsafe {
            // SAFETY: Preparation retains the stream and MainResource through the C SEH boundary.
            ext4win_mm_flush_image(self.header.as_ptr(), operation, &mut flushed)
        };
        cache_status(status)?;
        Ok(flushed != 0)
    }

    /// Asks MM whether mapped views admit truncation to `size` under MainResource.
    /// # Errors
    /// Returns the native exception status.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "truncation admission is queried from the Memory Manager on native section pointers through the SEH-protected boundary"
    )]
    fn truncation_allowed(&self, size: i64) -> DriverResult<bool> {
        let mut allowed = 0;
        let status = unsafe {
            // SAFETY: MainResource and the owning stream retain section storage through SEH.
            ext4win_mm_check_truncation(self.header.as_ptr(), size, &mut allowed)
        };
        cache_status(status)?;
        Ok(allowed != 0)
    }

    /// Waits for the lazy and modified-page writers that already claimed pages of this stream.
    ///
    /// A Cc flush skips pages that such a writer has claimed, and the writer holds
    /// PagingIoResource until its write completes. The caller holds MainResource exclusively,
    /// which precedes PagingIoResource and keeps new cached writes out.
    /// # Errors
    /// Returns an invariant violation if the paging resource cannot be acquired.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the retained paging resource is acquired in the passive scope that owns MainResource"
    )]
    fn drain_paging(&self) -> DriverResult<()> {
        let paging = unsafe {
            // SAFETY: MainResource precedes paging, and this stream retains the resource storage.
            self.paging_resource()?.acquire_exclusive()
        }
        .map_err(|_| DriverError::InternalInvariantViolation)?;
        drop(paging);
        Ok(())
    }

    /// Flushes and invalidates resident data/cache sections under exclusive MainResource.
    ///
    /// Cc reports a page it could not invalidate with the informational
    /// `STATUS_CACHE_PAGE_LOCKED`, which is a failed invalidation, not coherent success. A
    /// background writer holds its pages only until its write completes, so the purge runs again
    /// after those writers drain. The caller selects the operation-specific conflict for a page
    /// that is still locked then.
    /// # Errors
    /// Returns `conflict` for a page locked by another holder or the exact native failure status.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "section purging calls the Cache Manager on native section pointers through the SEH-protected boundary"
    )]
    fn purge_sections(&self, conflict: DriverError) -> DriverResult<()> {
        if self.section_residency() & 3 != 0 {
            let purge = || unsafe {
                // SAFETY: The caller retains MainResource; preparation or ordinary exclusion permits
                // paging reentry through this SEH call.
                ext4win_cc_purge_sections(self.header.as_ptr())
            };
            let mut status = purge();
            if status == wdk_sys::STATUS_CACHE_PAGE_LOCKED {
                self.drain_paging()?;
                status = purge();
            }
            if status == wdk_sys::STATUS_CACHE_PAGE_LOCKED {
                return Err(conflict);
            }
            cache_status(status)?;
        }
        self.sections.get().retire_cached_write();
        Ok(())
    }

    /// Releases this FILE_OBJECT's private cache map without destroying shared stream sections.
    /// # Errors
    ///
    /// Returns the exact Cache Manager exception status.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "cache-map teardown calls the Cache Manager with the raw FILE_OBJECT and native section pointers"
        )
    )]
    pub(crate) fn uninitialize_cache_map(
        &self,
        _file_object: crate::irp::ActiveFileObject<'_>,
    ) -> DriverResult<()> {
        #[cfg(not(test))]
        {
            let status = unsafe {
                // SAFETY: The active IRP borrow retains FILE_OBJECT and self retains the stream
                // throughout this synchronous native call.
                ext4win_stream_cache_uninitialize(self.header.as_ptr(), _file_object.as_ptr())
            };
            cache_status(status)
        }
        #[cfg(test)]
        Ok(())
    }

    /// Rules out native residency only after a nonblocking section observation.
    ///
    /// A Cc/MM owner may be waiting for this reactor's paging completion. Resource contention
    /// therefore retains the stream conservatively for a later delayed-close observation.
    /// # Errors
    ///
    /// Returns an invariant error if the native stream header is malformed.
    #[expect(
        unsafe_code,
        reason = "native residency is observed from section-object pointers in the opaque header or test allocation"
    )]
    pub(crate) fn may_have_native_residency(&self) -> DriverResult<bool> {
        #[cfg(not(test))]
        {
            let mut resident = 0_u8;
            let status = unsafe {
                // SAFETY: `self` owns the live native header and the output is one BOOLEAN.
                ext4win_stream_may_have_native_residency(
                    self.header.as_ptr(),
                    core::ptr::addr_of_mut!(resident),
                )
            };
            native_status(status)?;
            Ok(resident != 0)
        }
        #[cfg(test)]
        {
            let sections = self.section_objects()?;
            let sections = unsafe {
                // SAFETY: The test stream owns this stable SECTION_OBJECT_POINTERS allocation.
                sections.as_ref()
            };
            Ok(!sections.DataSectionObject.is_null()
                || !sections.SharedCacheMap.is_null()
                || !sections.ImageSectionObject.is_null())
        }
    }

    /// Decodes the section-object set embedded beside one validated advanced header.
    /// # Errors
    ///
    /// Returns an invariant error when a retained header has invalid native metadata.
    /// # Safety
    ///
    /// `header` must come from a live `StreamContext`. Its owner or FILE_OBJECT/stream lease must
    /// retain the allocation for this call and for every use of the returned pointer.
    #[expect(
        unsafe_code,
        reason = "section objects are decoded from an opaque native header pointer that only the caller can attest is live"
    )]
    pub(crate) unsafe fn decode_section_objects(
        header: NonNull<c_void>,
    ) -> DriverResult<NonNull<wdk_sys::SECTION_OBJECT_POINTERS>> {
        #[cfg(not(test))]
        {
            let mut sections = core::ptr::null_mut();
            let status = unsafe {
                // SAFETY: The retaining FILE_OBJECT or owner keeps the native header allocation live.
                ext4win_stream_section_objects(header.as_ptr(), &mut sections)
            };
            native_status(status)?;
            NonNull::new(sections).ok_or(DriverError::InternalInvariantViolation)
        }
        #[cfg(test)]
        {
            let stream = header.cast::<Self>();
            let stream = unsafe {
                // SAFETY: Test fixtures publish only pointers returned by `Self::header`.
                stream.as_ref()
            };
            NonNull::new(stream.section_objects.get())
                .ok_or(DriverError::InternalInvariantViolation)
        }
    }

    /// Decodes the Rust owner selected by one advanced header.
    /// # Errors
    ///
    /// Returns an invariant error for an absent, wrong-kind, unbound, or malformed header.
    /// # Safety
    ///
    /// `header` must come from a live `StreamContext`. The corresponding FILE_OBJECT/stream
    /// lease must retain both that context and its bound owner while the returned pointer is used.
    #[expect(
        unsafe_code,
        reason = "the native decoder checks the owner tag through a raw header; host fixtures instead project a retained StreamContext and load its owner"
    )]
    unsafe fn decode_owner(
        header: NonNull<c_void>,
        expected_kind: StreamOwnerKind,
    ) -> DriverResult<NonNull<c_void>> {
        #[cfg(not(test))]
        {
            let mut owner = core::ptr::null_mut();
            let status = unsafe {
                // SAFETY: The active FILE_OBJECT retains the filesystem-owned header allocation.
                ext4win_stream_decode_owner(
                    header.as_ptr(),
                    expected_kind.native_tag(),
                    core::ptr::addr_of_mut!(owner),
                )
            };
            native_status(status)?;
            NonNull::new(owner).ok_or(DriverError::InternalInvariantViolation)
        }
        #[cfg(test)]
        {
            let stream = header.cast::<Self>();
            let stream = unsafe {
                // SAFETY: Test FILE_OBJECT fixtures only receive a pointer from `Self::header`.
                stream.as_ref()
            };
            if stream.kind != expected_kind {
                return Err(DriverError::InternalInvariantViolation);
            }
            NonNull::new(stream.owner.load(Ordering::Acquire))
                .ok_or(DriverError::InternalInvariantViolation)
        }
    }
}

/// Returns the single nonpaged Fast I/O dispatch table owned by the native driver image.
/// # Errors
///
/// Returns an invariant error if the native image does not expose its static dispatch table.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the native image-lifetime dispatch table crosses one audited pointer ABI boundary"
)]
pub(crate) fn fast_io_dispatch(
    driver: &mut wdk_sys::DRIVER_OBJECT,
) -> DriverResult<NonNull<wdk_sys::FAST_IO_DISPATCH>> {
    let status = unsafe {
        // SAFETY: DriverEntry exclusively owns this live driver before publishing any device.
        ext4win_register_section_callbacks(core::ptr::from_mut(driver))
    };
    if status < STATUS_SUCCESS {
        return Err(DriverError::CacheManagerFailure(status));
    }
    let pointer = unsafe {
        // SAFETY: Native code returns the address of one image-lifetime static dispatch table.
        ext4win_fast_io_dispatch()
    };
    NonNull::new(pointer).ok_or(DriverError::InternalInvariantViolation)
}

#[expect(
    unsafe_code,
    reason = "moving an unpublished owner transfers teardown authority, not the native header allocation; host fixtures retain the owner while its address is exposed"
)]
// SAFETY: FsRtl and the native resources synchronize shared header state. The containing node or
// volume owner destroys the header before releasing the allocations it borrows.
unsafe impl Send for StreamContext {}

#[expect(
    unsafe_code,
    reason = "native resources serialize shared header state; test projections use atomics and mutexes and retain section pointers behind the fixture boundary"
)]
// SAFETY: See the `Send` rationale; mutation is confined to native synchronization protocols.
unsafe impl Sync for StreamContext {}

#[cfg(not(test))]
impl Drop for StreamContext {
    #[expect(
        unsafe_code,
        reason = "the native stream header and its resources are destroyed through the stream boundary after every lease drains"
    )]
    fn drop(&mut self) {
        if !self.sections.get().idle() {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        }
        let status = unsafe {
            // SAFETY: Drop has unique ownership after every FILE_OBJECT and stream lease drained.
            ext4win_stream_destroy(self.header.as_ptr())
        };
        if status != STATUS_SUCCESS {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        }
    }
}

/// Interprets the cleanup postcondition, which does not require any lock to have existed.
/// # Errors
///
/// Preserves rejection of malformed native ownership. This interpretation belongs only to cleanup;
/// explicit unlock requests still expose their original native status to their caller.
fn cleanup_unlock_status(status: NTSTATUS) -> DriverResult<()> {
    match status {
        wdk_sys::STATUS_SUCCESS | wdk_sys::STATUS_RANGE_NOT_LOCKED => Ok(()),
        _ => Err(DriverError::InternalInvariantViolation),
    }
}

#[cfg(not(test))]
/// Maps this boundary's construction failure or malformed ownership to driver errors.
/// # Errors
///
/// Returns insufficient-resources for pool exhaustion; other native rejection means a broken
/// internal stream contract, not a caller-supplied filesystem request failure.
fn native_status(status: NTSTATUS) -> DriverResult<()> {
    if status == STATUS_SUCCESS {
        Ok(())
    } else if status == STATUS_INSUFFICIENT_RESOURCES {
        Err(DriverError::InsufficientResources)
    } else {
        Err(DriverError::InternalInvariantViolation)
    }
}

/// Preserves one Cache Manager or Memory Manager status for the IRP completion boundary.
/// # Errors
///
/// Returns the exact non-success native status without reclassifying it.
#[cfg(not(test))]
fn cache_status(status: NTSTATUS) -> DriverResult<()> {
    if status == STATUS_SUCCESS {
        Ok(())
    } else {
        Err(DriverError::CacheManagerFailure(status))
    }
}

/// Conflict reported when a mapped view or locked cache page prevents section preparation.
#[cfg(not(test))]
const MAPPED_SECTION_CONFLICT: DriverError =
    DriverError::CacheManagerFailure(wdk_sys::STATUS_USER_MAPPED_FILE);

/// Rejects blocking Cc/MM preparation outside passive execution.
/// # Errors
/// Returns the invalid-device-state status before any resource is acquired.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the current thread's scalar IRQL is read from the kernel"
)]
fn ensure_passive() -> DriverResult<()> {
    if unsafe {
        // SAFETY: Reading the current thread's IRQL has no precondition.
        wdk_sys::ntddk::KeGetCurrentIrql()
    } == 0
    {
        Ok(())
    } else {
        Err(DriverError::CacheManagerFailure(
            wdk_sys::STATUS_INVALID_DEVICE_STATE,
        ))
    }
}

#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "these declarations expose the audited native advanced-FCB-header ownership boundary"
)]
unsafe extern "system" {
    fn ext4win_stream_cache_map_initialize(
        header: *mut c_void,
        file: wdk_sys::PFILE_OBJECT,
    ) -> NTSTATUS;
    fn ext4win_prepare_mdl_completion(
        queue: *const c_void,
        file: wdk_sys::PFILE_OBJECT,
    ) -> NTSTATUS;
    fn ext4win_stream_create(
        kind: wdk_sys::ULONG,
        allocation_size: i64,
        file_size: i64,
        valid_data_length: i64,
        allocation_charge: i64,
        metadata: *const StreamMetadata,
        trace_registration_handle: u64,
        runtime: *mut c_void,
        section_state: *const c_void,
        paging_state: *mut c_void,
        stream_header_out: *mut wdk_sys::PVOID,
    ) -> NTSTATUS;

    fn ext4win_stream_bind_node_owner(
        stream_header: wdk_sys::PVOID,
        owner: wdk_sys::PVOID,
        byte_range_locks: *mut wdk_sys::FILE_LOCK,
        volume_header: wdk_sys::PVOID,
    ) -> NTSTATUS;
    fn ext4win_stream_bind_volume_owner(
        stream_header: wdk_sys::PVOID,
        owner: wdk_sys::PVOID,
        control_device: wdk_sys::PDEVICE_OBJECT,
    ) -> NTSTATUS;
    fn ext4win_stream_volume_control_device(
        stream_header: wdk_sys::PVOID,
    ) -> wdk_sys::PDEVICE_OBJECT;

    fn ext4win_stream_oplock_fsctrl(
        stream_header: wdk_sys::PVOID,
        irp: *mut wdk_sys::IRP,
        open_count: wdk_sys::ULONG,
        flags: wdk_sys::ULONG,
    ) -> NTSTATUS;
    fn ext4win_stream_cleanup_oplock(
        stream_header: *mut c_void,
        irp: wdk_sys::PIRP,
        flags: u32,
    ) -> NTSTATUS;
    fn ext4win_stream_check_oplock(
        stream_header: wdk_sys::PVOID,
        irp: *mut wdk_sys::IRP,
        flags: wdk_sys::ULONG,
        continuation: wdk_sys::PVOID,
        admitted: *mut u8,
    ) -> NTSTATUS;
    fn ext4win_stream_backout_atomic_oplock(
        stream_header: wdk_sys::PVOID,
        irp: *mut wdk_sys::IRP,
    ) -> NTSTATUS;
    fn ext4win_stream_process_file_lock(
        stream_header: wdk_sys::PVOID,
        irp: *mut wdk_sys::IRP,
        completion: wdk_sys::PVOID,
    ) -> NTSTATUS;
    fn ext4win_stream_unlock_all(
        stream_header: wdk_sys::PVOID,
        file_object: *mut wdk_sys::FILE_OBJECT,
        process: *mut c_void,
    ) -> NTSTATUS;

    fn ext4win_stream_decode_owner(
        stream_header: wdk_sys::PVOID,
        expected_kind: wdk_sys::ULONG,
        owner_out: *mut wdk_sys::PVOID,
    ) -> NTSTATUS;

    fn ext4win_stream_section_objects(
        stream_header: wdk_sys::PVOID,
        section_objects_out: *mut *mut wdk_sys::SECTION_OBJECT_POINTERS,
    ) -> NTSTATUS;

    /// Copies the committed metadata projection under the native header mutex.
    fn ext4win_stream_observe_metadata(header: *mut c_void, output: *mut StreamMetadata) -> u8;

    fn ext4win_stream_observe_publication(
        stream_header: *mut c_void,
        published: *mut u8,
        epoch: *mut u64,
        allocation_size: *mut i64,
        file_size: *mut i64,
        valid_data_length: *mut i64,
        allocation_charge: *mut i64,
        committed_file_size: *mut i64,
    ) -> NTSTATUS;
    fn ext4win_stream_close_appends(stream_header: *mut c_void) -> NTSTATUS;
    fn ext4win_stream_commit_publication(
        stream_header: *mut c_void,
        observed_published: u8,
        observed_epoch: u64,
        projection: i32,
        allocation_size: i64,
        file_size: i64,
        valid_data_length: i64,
        allocation_charge: i64,
        append_limit: i64,
        append_unit: u32,
        metadata: *const StreamMetadata,
    ) -> NTSTATUS;
    fn ext4win_stream_observe_projection(stream_header: *mut c_void, pending: *mut i32)
    -> NTSTATUS;
    fn ext4win_stream_cc_project_sizes(stream_header: *mut c_void) -> NTSTATUS;

    fn ext4win_stream_set_namespace_query_fallback(
        stream_header: wdk_sys::PVOID,
        pending: wdk_sys::BOOLEAN,
    ) -> NTSTATUS;

    fn ext4win_cc_copy_read(
        file: wdk_sys::PFILE_OBJECT,
        offset: i64,
        length: u32,
        buffer: *mut c_void,
        information: *mut usize,
    ) -> NTSTATUS;
    fn ext4win_cc_copy_write(
        file: wdk_sys::PFILE_OBJECT,
        offset: i64,
        length: u32,
        buffer: *mut c_void,
    ) -> NTSTATUS;
    fn ext4win_mm_close_unused_sections(header: *mut c_void, closed: *mut u8) -> NTSTATUS;
    fn ext4win_cc_flush(stream_header: *mut c_void) -> NTSTATUS;
    fn ext4win_cc_purge_cache_section(stream_header: *mut c_void, purged: *mut u8) -> NTSTATUS;
    fn ext4win_stream_main_resource(header: *mut c_void) -> *mut wdk_sys::ERESOURCE;
    fn ext4win_stream_main_owned_exclusive(header: *mut c_void) -> u8;
    fn ext4win_stream_paging_resource(header: *mut c_void) -> *mut wdk_sys::ERESOURCE;
    fn ext4win_stream_storage_admission(header: *mut c_void) -> *const c_void;
    fn ext4win_stream_section_residency(header: *mut c_void) -> u32;
    fn ext4win_mm_check_truncation(header: *mut c_void, size: i64, allowed: *mut u8) -> NTSTATUS;
    fn ext4win_mm_flush_image(
        header: *mut c_void,
        operation: wdk_sys::MMFLUSH_TYPE,
        flushed: *mut u8,
    ) -> NTSTATUS;
    fn ext4win_cc_purge_sections(header: *mut c_void) -> NTSTATUS;

    fn ext4win_stream_cache_uninitialize(
        stream_header: wdk_sys::PVOID,
        file_object: *mut wdk_sys::FILE_OBJECT,
    ) -> NTSTATUS;

    fn ext4win_stream_may_have_native_residency(
        stream_header: wdk_sys::PVOID,
        resident_out: *mut wdk_sys::BOOLEAN,
    ) -> NTSTATUS;

    /// Tears down the native allocation that owns this stream header.
    ///
    /// A rejection before teardown does not consume the header. Once teardown begins, the
    /// header is consumed even if native resource deletion returns an error. Do not retry
    /// destruction based on the returned status.
    /// # Safety
    /// Call at or below `APC_LEVEL` with exclusive teardown authority for a live header
    /// returned by `ext4win_stream_create`, after its FILE_OBJECT and stream leases and
    /// native cache and section users have drained. Keep the Rust state borrowed by the
    /// header live through this call.
    fn ext4win_stream_destroy(stream_header: wdk_sys::PVOID) -> NTSTATUS;
    fn ext4win_register_section_callbacks(driver: wdk_sys::PDRIVER_OBJECT) -> NTSTATUS;
    fn ext4win_fast_io_dispatch() -> *mut wdk_sys::FAST_IO_DISPATCH;
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
mod tests {
    #[test]
    #[expect(
        unsafe_code,
        reason = "scoped device and volume allocations outlive every captured admission and native flag observation"
    )]
    fn create_media_admission_tracks_native_confirmation_without_restoring_removed_media()
    -> DriverResult<()> {
        for remove_before_confirmation in [false, true] {
            let mut raw_device = wdk_sys::DEVICE_OBJECT {
                Flags: wdk_sys::DO_VERIFY_VOLUME,
                ..Default::default()
            };
            let device = unsafe {
                // SAFETY: The device fixture outlives this iteration's volume and native owner.
                crate::state::KernelDevice::from_raw(core::ptr::from_mut(&mut raw_device))
            }
            .ok_or(DriverError::InvalidParameter)?;
            let volume = VolumeStream::try_new_volume(
                StreamSizes::EMPTY,
                OperationalTrace::host_test(),
                crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
            )?;
            let storage = unsafe {
                // SAFETY: This volume stays live and unmoved through every captured capability.
                volume.storage_access()
            };
            storage.bind_verification_device(
                crate::kernel::volume_verify::VerificationDevice::reference(device),
            )?;
            assert_eq!(
                storage.authorize_create(),
                Err(DriverError::MediaAdmissionRequired)
            );
            let publisher = unsafe {
                // SAFETY: The fixture owns PnP publication until its volume is dropped.
                volume.storage_removal_publisher()
            };
            if remove_before_confirmation {
                publisher.publish(super::StorageRemovalNotification::Surprise);
                assert_eq!(storage.authorize_create(), Err(DriverError::DeviceRemoved));
            }
            crate::kernel::volume_verify::acknowledge(device);
            assert_eq!(
                storage.authorize_create(),
                if remove_before_confirmation {
                    Err(DriverError::DeviceRemoved)
                } else {
                    Ok(())
                }
            );
            publisher.publish(super::StorageRemovalNotification::Surprise);
            crate::kernel::volume_verify::acknowledge(device);
            assert_eq!(storage.authorize_create(), Err(DriverError::DeviceRemoved));
        }
        Ok(())
    }

    #[test]
    fn growth_seals_only_an_idle_coherent_stream_and_releases_on_deferral() -> DriverResult<()> {
        use super::{GrowthPayload, ScanSectionChange};
        let sizes = |bytes| {
            StreamSizes::try_from_ext4(
                FileSize::from_bytes(bytes),
                FileAllocationSize::from_bytes(4_096),
                ClusterSize::new(4_096)?,
            )
        };
        let mut stream =
            NodeStream::try_new_staged_node(sizes(16)?, OperationalTrace::host_test())?;
        let target = sizes(17)?;
        assert!(
            stream
                .try_seal_growth(sizes(15)?, GrowthPayload::Cached)?
                .is_none()
        );
        stream.change_scan_section(ScanSectionChange::Enable)?;
        assert!(
            stream
                .try_seal_growth(target, GrowthPayload::Device)?
                .is_none()
        );
        stream.change_scan_section(ScanSectionChange::Disable)?;
        let mut data = 0_u8;
        stream.native.section_objects.get_mut().DataSectionObject =
            core::ptr::from_mut(&mut data).cast();
        assert!(
            stream
                .try_seal_growth(target, GrowthPayload::Device)?
                .is_none()
        );
        // Bytes that enter the cache after publication leave its pages valid, until a mapped
        // writer can have changed the part of a page beyond the end of file.
        for (page_writer, sealed) in [(false, true), (true, false)] {
            if page_writer {
                stream.sections.get().admit_page_writer();
            }
            let permit = stream.try_seal_growth(target, GrowthPayload::Cached)?;
            assert_eq!(permit.is_some(), sealed);
        }
        stream.native.section_objects.get_mut().DataSectionObject = core::ptr::null_mut();

        let permit = stream
            .try_seal_growth(target, GrowthPayload::Device)?
            .ok_or(DriverError::InternalInvariantViolation)?;
        assert!(
            stream
                .try_seal_growth(target, GrowthPayload::Device)?
                .is_none()
        );
        assert!(!stream.try_complete_empty_purge()?);
        drop(permit);
        assert!(stream.try_complete_empty_purge()?);
        Ok(())
    }

    #[test]
    fn direct_io_defers_while_cache_or_section_ownership_remains() -> DriverResult<()> {
        let mut stream =
            NodeStream::try_new_staged_node(StreamSizes::EMPTY, OperationalTrace::host_test())?;
        assert!(stream.try_complete_empty_purge()?);
        let preparing = super::SectionSynchronization::begin(&stream.sections)?;
        assert!(!stream.try_complete_empty_purge()?);
        let sealed = preparing.seal()?;
        assert!(!stream.try_complete_empty_purge()?);
        drop(sealed);
        assert!(stream.try_complete_empty_purge()?);

        let mut cache = 0_u8;
        stream.native.section_objects.get_mut().SharedCacheMap =
            core::ptr::from_mut(&mut cache).cast();
        assert!(!stream.try_complete_empty_purge()?);
        stream.native.section_objects.get_mut().SharedCacheMap = core::ptr::null_mut();
        stream.native.section_objects.get_mut().DataSectionObject =
            core::ptr::from_mut(&mut cache).cast();
        assert!(!stream.try_complete_empty_purge()?);
        stream.native.section_objects.get_mut().DataSectionObject = core::ptr::null_mut();
        assert!(stream.try_complete_empty_purge()?);
        Ok(())
    }

    #[test]
    fn scan_conflicts_follow_the_windows_request_policy() -> DriverResult<()> {
        use super::{PurgeFailurePolicy, ScanSectionChange};
        let stream =
            NodeStream::try_new_staged_node(StreamSizes::EMPTY, OperationalTrace::host_test())?;
        let conflict = DriverError::CacheManagerFailure(wdk_sys::STATUS_USER_MAPPED_FILE);
        assert_eq!(
            stream.await_scan_conflict(conflict, PurgeFailurePolicy::FilterRetry),
            Err(conflict)
        );
        stream.change_scan_section(ScanSectionChange::Enable)?;
        assert_eq!(
            stream.await_scan_conflict(conflict, PurgeFailurePolicy::FilterRetry),
            Err(DriverError::CacheManagerFailure(
                wdk_sys::STATUS_PURGE_FAILED
            ))
        );
        assert_eq!(
            stream.await_scan_conflict(
                DriverError::CannotDelete,
                PurgeFailurePolicy::DestructiveCreate
            ),
            Err(conflict)
        );
        let io_failure = DriverError::CacheManagerFailure(wdk_sys::STATUS_IO_DEVICE_ERROR);
        assert_eq!(
            stream.await_scan_conflict(io_failure, PurgeFailurePolicy::WaitForScans),
            Err(io_failure)
        );
        stream.change_scan_section(ScanSectionChange::Disable)?;
        Ok(())
    }
    #[test]
    #[expect(
        unsafe_code,
        reason = "local stream allocation remains live through every admission lease"
    )]
    fn key_removal_exclusion_lasts_until_lease_release() -> DriverResult<()> {
        let owner = crate::kernel::io_reliability::IoReliabilityOwner::try_new()?;
        let volume = VolumeStream::try_new_volume(
            StreamSizes::EMPTY,
            OperationalTrace::host_test(),
            owner.observe()?,
        )?;
        let storage = unsafe {
            // SAFETY: The local volume remains unmoved and alive until its last lease is released.
            volume.storage_access()
        };
        let lease = storage.begin_key_removal()?;
        assert!(!storage.state().creates_admitted());
        assert_eq!(
            storage.begin_key_removal().err(),
            Some(DriverError::DeviceBusy)
        );
        storage.state().cancel_query();
        assert!(!storage.state().creates_admitted());
        drop(lease);
        assert!(storage.state().creates_admitted());
        let lease = storage.begin_key_removal()?;
        storage.state().remove(super::MediaState::Removed);
        drop(lease);
        assert_eq!(storage.authorize_create(), Err(DriverError::DeviceRemoved));
        Ok(())
    }
    use ext4_core::{ClusterSize, FileAllocationSize, FileSize};

    use super::{
        NodeStream, OperationalTrace, Ordering, SizeProjection, StreamMetadata, StreamSizes,
        VolumeStream,
    };
    use crate::kernel::status::{DriverError, DriverResult};

    #[test]
    #[expect(
        unsafe_code,
        reason = "the local volume fixture retains its atomic admission identities"
    )]
    fn close_admission_drains_paging_before_sealing() -> DriverResult<()> {
        let volume = VolumeStream::try_new_volume(
            StreamSizes::EMPTY,
            OperationalTrace::host_test(),
            crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
        )?;
        let storage = unsafe {
            // SAFETY: This fixture remains live and unmoved until all captured access ends.
            volume.storage_access()
        };
        storage.begin_close_writeback()?;
        assert_eq!(storage.authorize_create(), Err(DriverError::AccessDenied));
        assert_eq!(storage.authorize_paging(), Ok(()));
        storage.abort_close_writeback();
        assert_eq!(storage.authorize_create(), Ok(()));
        assert_eq!(storage.authorize_paging(), Ok(()));
        storage.begin_close_writeback()?;
        storage.seal_close_writeback();
        assert_eq!(
            storage.authorize_paging(),
            Err(DriverError::VolumeDismounted)
        );
        assert_eq!(storage.authorize(), Ok(()));
        assert_eq!(
            storage.begin_close_writeback(),
            Err(DriverError::VolumeDismounted)
        );
        Ok(())
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "this local volume fixture stays live and unmoved through every captured capability"
    )]
    fn query_removal_closes_creates_and_cancellation_preserves_terminal_removal() -> DriverResult<()>
    {
        let volume = VolumeStream::try_new_volume(
            StreamSizes::EMPTY,
            OperationalTrace::host_test(),
            crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
        )?;
        let storage = unsafe {
            // SAFETY: The fixture stays at this address until all capabilities are consumed.
            volume.storage_access()
        };
        let publisher = unsafe {
            // SAFETY: The fixture owns PnP publication and retains its volume throughout the test.
            volume.storage_removal_publisher()
        };
        let mut lower_device = wdk_sys::DEVICE_OBJECT::default();
        let lower = unsafe {
            // SAFETY: This local device remains live through every host lower-reply observation.
            crate::state::KernelDevice::from_raw(core::ptr::from_mut(&mut lower_device))
        }
        .ok_or(DriverError::InvalidParameter)?;
        let mut lower_reply = wdk_sys::IRP::default();
        let reply = core::ptr::NonNull::from(&mut lower_reply);
        let status = unsafe {
            // SAFETY: The local unqueued reply and native gate remain retained for this call.
            publisher.cancel_remove(lower, reply)
        };
        assert_eq!(status, wdk_sys::STATUS_SUCCESS);
        assert_eq!(storage.authorize_create(), Ok(()));
        let preparation = unsafe {
            // SAFETY: The local volume outlives this unique preparation.
            volume.prepare_query_removal()
        }?;
        assert_eq!(storage.authorize_create(), Err(DriverError::AccessDenied));
        assert_eq!(storage.authorize(), Ok(()));
        drop(storage.acquire_submission()?);
        let status = unsafe {
            // SAFETY: The fixture owns the unqueued reply and retains the volume query gate.
            publisher.cancel_remove(lower, reply)
        };
        assert_eq!(status, wdk_sys::STATUS_SUCCESS);
        assert_eq!(storage.authorize_create(), Err(DriverError::AccessDenied));
        drop(preparation);
        assert_eq!(storage.authorize_create(), Ok(()));
        let preparation = unsafe {
            // SAFETY: The local volume retains this second preparation through publication.
            volume.prepare_query_removal()
        }?;
        preparation.publish()?;
        assert_eq!(storage.authorize_create(), Err(DriverError::AccessDenied));
        let status = unsafe {
            // SAFETY: The host reply is complete and retained through cancellation publication.
            publisher.cancel_remove(lower, reply)
        };
        assert_eq!(status, wdk_sys::STATUS_SUCCESS);
        assert_eq!(storage.authorize_create(), Ok(()));
        let preparation = unsafe {
            // SAFETY: The fixture retains the unpublished preparation across terminal revocation.
            volume.prepare_query_removal()
        }?;
        publisher.publish(super::StorageRemovalNotification::Surprise);
        assert_eq!(preparation.publish(), Err(DriverError::DeviceRemoved));
        let status = unsafe {
            // SAFETY: Both the completed reply and terminally revoked volume remain retained.
            publisher.cancel_remove(lower, reply)
        };
        assert_eq!(status, wdk_sys::STATUS_SUCCESS);
        assert_eq!(storage.authorize_create(), Err(DriverError::DeviceRemoved));
        assert_eq!(storage.authorize(), Err(DriverError::DeviceRemoved));
        Ok(())
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the local volume stream remains live and unmoved for every capability use"
    )]
    fn storage_removal_is_terminal_and_distinguishes_final_remove() -> DriverResult<()> {
        let volume = VolumeStream::try_new_volume(
            StreamSizes::EMPTY,
            OperationalTrace::host_test(),
            crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
        )?;
        let storage = unsafe {
            // SAFETY: The volume remains live at this stack location until all accesses end.
            volume.storage_access()
        };
        let publisher = unsafe {
            // SAFETY: The fixture is the sole removal owner and retains its local volume.
            volume.storage_removal_publisher()
        };
        assert_eq!(storage.authorize(), Ok(()));
        drop(storage.acquire_submission()?);
        publisher.publish(super::StorageRemovalNotification::Surprise);
        assert_eq!(storage.authorize(), Err(DriverError::DeviceRemoved));
        assert_eq!(
            storage.acquire_submission().err(),
            Some(DriverError::DeviceRemoved)
        );
        assert!(!storage.revocation_permits_retirement());
        // Removal won first, so a later replacement cannot change the revocation cause.
        let replacement = unsafe {
            // SAFETY: The fixture retains its local volume through the publication.
            volume.with_media_replacement(|replacement| {
                replacement.revoke();
                Ok(())
            })
        };
        assert_eq!(replacement, Err(DriverError::DeviceRemoved));
        publisher.publish(super::StorageRemovalNotification::Final);
        publisher.publish(super::StorageRemovalNotification::Surprise);
        assert!(storage.revocation_permits_retirement());
        assert_eq!(storage.authorize(), Err(DriverError::DeviceRemoved));
        assert_eq!(
            DriverError::DeviceRemoved.ntstatus(),
            wdk_sys::STATUS_DEVICE_REMOVED
        );
        Ok(())
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the local volume stream remains live and unmoved for every capability use"
    )]
    fn media_replacement_is_terminal_and_permits_retirement_without_removal() -> DriverResult<()> {
        let volume = VolumeStream::try_new_volume(
            StreamSizes::EMPTY,
            OperationalTrace::host_test(),
            crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
        )?;
        let storage = unsafe {
            // SAFETY: The volume remains live at this stack location until all accesses end.
            volume.storage_access()
        };
        let publisher = unsafe {
            // SAFETY: The fixture is the sole removal owner and retains its local volume.
            volume.storage_removal_publisher()
        };
        let replace = || unsafe {
            // SAFETY: The fixture is the sole actor and retains its local volume.
            volume.with_media_replacement(|replacement| {
                replacement.revoke();
                Ok(())
            })
        };
        replace()?;
        assert_eq!(replace(), Err(DriverError::MediaReplaced));
        assert_eq!(storage.authorize(), Err(DriverError::MediaReplaced));
        assert_eq!(storage.authorize_create(), Err(DriverError::MediaReplaced));
        assert!(storage.revocation_permits_retirement());
        publisher.publish(super::StorageRemovalNotification::Surprise);
        assert_eq!(
            storage.revocation(),
            Some(super::StorageRevocation::MediaReplaced)
        );
        assert!(storage.revocation_permits_retirement());
        publisher.publish(super::StorageRemovalNotification::Final);
        assert_eq!(
            storage.revocation(),
            Some(super::StorageRevocation::Removed)
        );
        assert!(storage.revocation_permits_retirement());
        assert_eq!(
            DriverError::MediaReplaced.ntstatus(),
            wdk_sys::STATUS_FILE_INVALID
        );
        Ok(())
    }

    #[test]
    fn cleanup_accepts_absent_locks_but_rejects_native_ownership_errors() {
        assert_eq!(
            super::cleanup_unlock_status(wdk_sys::STATUS_SUCCESS),
            Ok(())
        );
        assert_eq!(
            super::cleanup_unlock_status(wdk_sys::STATUS_RANGE_NOT_LOCKED),
            Ok(())
        );
        for status in [wdk_sys::STATUS_INVALID_PARAMETER, wdk_sys::STATUS_PENDING] {
            assert_eq!(
                super::cleanup_unlock_status(status),
                Err(DriverError::InternalInvariantViolation)
            );
        }
    }

    #[test]
    fn sparse_eof_still_defines_the_section_bound() -> DriverResult<()> {
        let sizes = StreamSizes::try_from_ext4(
            FileSize::from_bytes(9_000),
            FileAllocationSize::from_bytes(4_096),
            ClusterSize::new(4_096)?,
        )?;

        assert_eq!(sizes.file_size(), 9_000);
        assert_eq!(sizes.allocation_size, 12_288);
        assert_eq!(sizes.allocation_charge(), 4_096);
        assert_eq!(sizes.valid_data_length, sizes.file_size);
        Ok(())
    }

    #[test]
    fn bigalloc_charge_and_section_rounding_remain_distinct() -> DriverResult<()> {
        let sizes = StreamSizes::try_from_ext4(
            FileSize::from_bytes(1_000),
            FileAllocationSize::from_bytes(69_632),
            ClusterSize::new(65_536)?,
        )?;

        assert_eq!(sizes.file_size(), 1_000);
        assert_eq!(sizes.allocation_size, 65_536);
        assert_eq!(sizes.allocation_charge(), 69_632);
        Ok(())
    }

    #[test]
    fn cache_dimensions_exclude_charge_but_include_section_bounds() -> DriverResult<()> {
        let cluster = ClusterSize::new(4_096)?;
        let baseline = StreamSizes::try_from_ext4(
            FileSize::from_bytes(4_096),
            FileAllocationSize::from_bytes(4_096),
            cluster,
        )?;
        let charge_only = StreamSizes::try_from_ext4(
            FileSize::from_bytes(4_096),
            FileAllocationSize::from_bytes(0),
            cluster,
        )?;
        let larger_charge = StreamSizes::try_from_ext4(
            FileSize::from_bytes(4_096),
            FileAllocationSize::from_bytes(8_192),
            cluster,
        )?;
        let larger_section = StreamSizes::try_from_ext4(
            FileSize::from_bytes(8_192),
            FileAllocationSize::from_bytes(8_192),
            cluster,
        )?;

        assert_ne!(baseline, charge_only);
        assert!(baseline.same_cache_dimensions(charge_only));
        assert!(baseline.same_cache_dimensions(larger_charge));
        assert!(!baseline.same_cache_dimensions(larger_section));
        Ok(())
    }

    #[test]
    fn header_commit_requires_monotonic_epochs_and_a_covering_projection() -> DriverResult<()> {
        use super::{HeaderCommit, ObservedStreamSizes, PublishedProjection};
        let cluster = ClusterSize::new(4_096)?;
        let baseline = StreamSizes::try_from_ext4(
            FileSize::from_bytes(4_096),
            FileAllocationSize::from_bytes(4_096),
            cluster,
        )?;
        let charge_only = StreamSizes::try_from_ext4(
            FileSize::from_bytes(4_096),
            FileAllocationSize::from_bytes(8_192),
            cluster,
        )?;
        let grown = StreamSizes::try_from_ext4(
            FileSize::from_bytes(8_192),
            FileAllocationSize::from_bytes(8_192),
            cluster,
        )?;
        let staged = PublishedProjection {
            epoch: None,
            sizes: ObservedStreamSizes::new(baseline, 4_096),
        };
        let published = PublishedProjection {
            epoch: Some(4),
            sizes: ObservedStreamSizes::new(baseline, 4_096),
        };
        let stale = Err(DriverError::InternalInvariantViolation);

        assert_eq!(
            HeaderCommit::select(staged, 0, baseline, SizeProjection::Unchanged),
            Ok(HeaderCommit::Metadata)
        );
        assert_eq!(
            HeaderCommit::select(published, 4, baseline, SizeProjection::Reactor),
            stale
        );
        assert_eq!(
            HeaderCommit::select(published, 3, grown, SizeProjection::Reactor),
            stale
        );
        assert_eq!(
            HeaderCommit::select(published, 5, charge_only, SizeProjection::Unchanged),
            Ok(HeaderCommit::Metadata)
        );
        assert_eq!(
            HeaderCommit::select(published, 5, grown, SizeProjection::Unchanged),
            stale
        );
        assert_eq!(
            HeaderCommit::select(published, 5, grown, SizeProjection::Reactor),
            Ok(HeaderCommit::ResizeByReactor)
        );
        assert_eq!(
            HeaderCommit::select(published, 5, grown, SizeProjection::Requester),
            Ok(HeaderCommit::ResizeByRequester)
        );
        assert_eq!(
            HeaderCommit::select(published, 5, grown, SizeProjection::Uncached),
            Ok(HeaderCommit::ResizeUncached)
        );
        assert_eq!(
            HeaderCommit::select(published, 5, baseline, SizeProjection::Uncached),
            Ok(HeaderCommit::Metadata)
        );
        Ok(())
    }

    /// A commit may trail the end of file that cached appends reached, but never move it.
    #[test]
    fn appended_sizes_accept_only_commits_between_the_committed_and_the_header_end()
    -> DriverResult<()> {
        use super::{HeaderCommit, ObservedStreamSizes, PublishedProjection};
        let sizes = |end: u64| {
            StreamSizes::try_from_ext4(
                FileSize::from_bytes(end),
                FileAllocationSize::from_bytes(65_536),
                ClusterSize::new(4_096)?,
            )
        };
        let appended = ObservedStreamSizes::new(sizes(9_000)?, 5_000);
        assert_eq!(
            appended.uncommitted_end(),
            Ok(Some(FileSize::from_bytes(9_000)))
        );
        let published = PublishedProjection {
            epoch: Some(4),
            sizes: appended,
        };
        for (end, trails) in [
            (4_999, false),
            (5_000, true),
            (7_000, true),
            (9_000, true),
            (9_001, false),
        ] {
            assert_eq!(appended.trails_header(sizes(end)?), trails, "{end}");
            assert_eq!(
                HeaderCommit::select(published, 5, sizes(end)?, SizeProjection::Unchanged),
                if trails {
                    Ok(HeaderCommit::Metadata)
                } else {
                    Err(DriverError::InternalInvariantViolation)
                },
                "{end}"
            );
        }
        // A gate always states the new header sizes, also inside the appended range.
        assert_eq!(
            HeaderCommit::select(published, 5, sizes(7_000)?, SizeProjection::Reactor),
            Ok(HeaderCommit::ResizeByReactor)
        );
        let settled = ObservedStreamSizes::new(sizes(9_000)?, 9_000);
        assert_eq!(settled.uncommitted_end(), Ok(None));
        assert!(!settled.trails_header(sizes(9_000)?));
        Ok(())
    }

    #[test]
    fn staged_stream_withholds_fast_query_metadata() -> DriverResult<()> {
        let stream =
            NodeStream::try_new_staged_node(StreamSizes::EMPTY, OperationalTrace::host_test())?;
        assert_eq!(stream.sizes()?, StreamSizes::EMPTY);
        assert!(!stream.cached_write_ready());
        assert!(
            stream
                .metadata
                .lock()
                .is_ok_and(|metadata| metadata.is_none())
        );
        Ok(())
    }

    #[test]
    fn native_stream_metadata_layout_matches_c_boundary() {
        assert_eq!(core::mem::size_of::<StreamMetadata>(), 56);
        assert_eq!(core::mem::offset_of!(StreamMetadata, epoch), 0);
        assert_eq!(core::mem::offset_of!(StreamMetadata, creation), 8);
        assert_eq!(core::mem::offset_of!(StreamMetadata, directory), 48);
        assert_eq!(
            core::mem::offset_of!(StreamMetadata, cached_writable_data),
            52
        );
    }

    #[test]
    fn namespace_query_fallback_projection_tracks_each_requested_state() -> DriverResult<()> {
        let stream =
            NodeStream::try_new_staged_node(StreamSizes::EMPTY, OperationalTrace::host_test())?;
        assert!(!stream.namespace_query_fallback.load(Ordering::Acquire));
        stream.set_namespace_query_fallback(true)?;
        assert!(stream.namespace_query_fallback.load(Ordering::Acquire));
        stream.set_namespace_query_fallback(false)?;
        assert!(!stream.namespace_query_fallback.load(Ordering::Acquire));
        Ok(())
    }

    #[test]
    fn rejects_signed_size_and_rounding_overflow_before_publication() -> DriverResult<()> {
        let cluster = ClusterSize::new(4_096)?;
        for (eof, charge) in [(u64::MAX, 0), (i64::MAX.cast_unsigned(), 0), (0, u64::MAX)] {
            assert!(matches!(
                StreamSizes::try_from_ext4(
                    FileSize::from_bytes(eof),
                    FileAllocationSize::from_bytes(charge),
                    cluster,
                ),
                Err(DriverError::InvalidParameter)
            ));
        }
        assert_eq!(
            StreamSizes::try_from_ext4(
                FileSize::from_bytes(0),
                FileAllocationSize::from_bytes(0),
                cluster
            )?,
            StreamSizes::EMPTY
        );
        Ok(())
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the scoped native volume retains admission storage through every lease"
    )]
    fn snapshot_lease_releases_only_its_own_reversible_gate() -> DriverResult<()> {
        let volume = VolumeStream::try_new_volume(
            StreamSizes::EMPTY,
            OperationalTrace::host_test(),
            crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
        )?;
        // SAFETY: The volume allocation outlives every admission lease and observation below.
        let storage = unsafe { volume.storage_access() };
        let lease = storage.begin_snapshot()?;
        assert_eq!(storage.snapshot_phase(), super::SnapshotPhase::Draining);
        assert!(storage.begin_snapshot().is_err());
        drop(lease);
        assert_eq!(storage.snapshot_phase(), super::SnapshotPhase::Open);
        let mut lease = storage.begin_snapshot()?;
        lease.seal();
        assert_eq!(storage.snapshot_phase(), super::SnapshotPhase::Frozen);
        // SAFETY: This same scoped volume retains the independent PnP publisher.
        unsafe { volume.storage_removal_publisher() }
            .publish(super::StorageRemovalNotification::Surprise);
        drop(lease);
        assert_eq!(storage.snapshot_phase(), super::SnapshotPhase::Open);
        assert_eq!(storage.authorize(), Err(DriverError::DeviceRemoved));
        assert!(storage.begin_snapshot().is_err());
        Ok(())
    }
}
