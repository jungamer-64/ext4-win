//! Opened-handle typestates, raw-volume authority, and file-object decoding.

use super::closed_handle::CloseLink;
use super::*;
use crate::irp::FinalizationRequest;
use core::cell::{OnceCell, Ref};

/// Core-owned live-directory continuation stored directly in the CCB.
pub(crate) type DirectoryCursor = DirectoryScanCursor;

/// Zero-based index of the next EA returned through one FILE_OBJECT.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EaCursor {
    /// Next persisted EA index.
    next_entry: usize,
}

impl EaCursor {
    /// Cursor before the first EA.
    pub(crate) const START: Self = Self { next_entry: 0 };

    /// Builds a cursor at an already validated zero-based entry index.
    pub(crate) const fn at(next_entry: usize) -> Self {
        Self { next_entry }
    }

    /// Returns the zero-based entry index selected for the next query.
    pub(crate) const fn next_entry(self) -> usize {
        self.next_entry
    }

    /// Advances by the number of entries actually published to the caller.
    /// # Errors
    ///
    /// Returns an invariant error when cursor arithmetic overflows.
    pub(crate) fn advanced(self, emitted: usize) -> DriverResult<Self> {
        Ok(Self::at(
            self.next_entry
                .checked_add(emitted)
                .ok_or(DriverError::InternalInvariantViolation)?,
        ))
    }
}

/// Read-only attribute policy with all required handle authority attached.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeleteReadonlyPolicy {
    /// A Windows read-only attribute prevents deletion.
    Enforce,
    /// Bypass read-only protection only when `FILE_WRITE_ATTRIBUTES` was retained.
    Ignore(FileAttributesWriteAccess),
}

impl DeleteReadonlyPolicy {
    /// Validates the target attributes under the bound override authority.
    /// # Errors
    ///
    /// Returns cannot-delete when a read-only target is protected or the requested override lacks
    /// `FILE_WRITE_ATTRIBUTES`.
    pub(crate) const fn validate_attributes(self, attributes: wdk_sys::ULONG) -> DriverResult<()> {
        if attributes & wdk_sys::FILE_ATTRIBUTE_READONLY == 0 {
            return Ok(());
        }
        match self {
            Self::Enforce | Self::Ignore(FileAttributesWriteAccess::Denied) => {
                Err(DriverError::CannotDelete)
            }
            Self::Ignore(FileAttributesWriteAccess::Granted) => Ok(()),
        }
    }
}

/// Stable namespace identity selected for a deferred Windows deletion.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct FileDeleteTarget {
    /// Directory containing the link selected by the deleting handle.
    parent: DirectoryNodeId,
    /// Exact ext4 link name that must still resolve to the opened inode.
    name: Ext4Name,
    /// Only private owner-bound disposition uses this; legacy targets hold no issuer.
    retained: Option<Box<RetainedCleanupIntent>>,
}

#[derive(Debug, Eq, PartialEq)]
struct RetainedCleanupIntent {
    /// Effective authorization survives the final handle cleanup.
    readonly: DeleteReadonlyPolicy,
    /// Compared only as an identity while this link's accepting FILE_OBJECT owns Cleanup.
    issuer: KernelFileObject,
    /// Exact committed inode incarnation and mount, not an independent namespace authority.
    origin: ext4_core::RetainedLinkIdentity,
}

impl FileDeleteTarget {
    /// Returns the parent directory containing the selected link.
    pub(crate) const fn parent(&self) -> DirectoryNodeId {
        self.parent
    }

    /// Returns the exact ext4 link name selected for deletion.
    pub(crate) const fn name(&self) -> &Ext4Name {
        &self.name
    }

    /// Revalidates read-only changes using the original grant.
    pub(crate) fn readonly_policy(&self) -> DeleteReadonlyPolicy {
        self.retained
            .as_ref()
            .map_or(DeleteReadonlyPolicy::Enforce, |intent| intent.readonly)
    }

    /// The selected FILE_OBJECT owns the early-unlink trigger. The address is never dereferenced.
    pub(super) fn retained_issuer(&self) -> Option<KernelFileObject> {
        self.retained.as_ref().map(|intent| intent.issuer)
    }

    /// Borrowed only after Cleanup exclusively claims this heap-stable Removing target.
    pub(crate) fn retained_origin(&self) -> Option<&ext4_core::RetainedLinkIdentity> {
        self.retained.as_ref().map(|intent| &intent.origin)
    }
}

/// Heap-stable delete target owned by one link until deletion completes or is cancelled.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct PendingFileDeletion {
    /// Stable target storage referenced by an actor-local cleanup plan across suspension.
    target: Box<FileDeleteTarget>,
    /// Whether the pending state may be cancelled by a later disposition request.
    cause: FileDeletionCause,
}

impl PendingFileDeletion {
    /// Copies a normal disposition target into stable link-owned storage.
    /// # Errors
    ///
    /// Returns `CannotDelete` for root or file-reference opens. Copying the entry name and boxing
    /// the deletion target are separate fallible allocations.
    pub(crate) fn try_from_disposition(location: &OpenedLocation) -> DriverResult<Self> {
        Self::try_from_location(location, FileDeletionCause::Disposition)
    }

    /// Prepares one private owner-bound disposition after the exact open has been authorized.
    /// # Errors
    /// Rejects a non-name location and any failure allocating the stable target and issuer receipt.
    pub(super) fn try_from_retained_disposition(
        location: &OpenedLocation,
        issuer: KernelFileObject,
        origin: ext4_core::RetainedLinkIdentity,
        readonly: DeleteReadonlyPolicy,
    ) -> DriverResult<Self> {
        let mut pending = Self::try_from_disposition(location)?;
        pending.target.retained = Some(memory::boxed_try_with(|| {
            Ok(RetainedCleanupIntent {
                issuer,
                origin,
                readonly,
            })
        })?);
        Ok(pending)
    }

    /// Copies a mandatory delete-on-close target into stable link-owned storage.
    /// # Errors
    ///
    /// Returns `CannotDelete` for root or file-reference opens. Copying the entry name and boxing
    /// the deletion target are separate fallible allocations.
    pub(crate) fn try_from_delete_on_close(location: &OpenedLocation) -> DriverResult<Self> {
        Self::try_from_location(location, FileDeletionCause::DeleteOnClose)
    }

    /// Copies the entry of a new child into a separate mandatory delete-on-close target.
    ///
    /// # Errors
    /// Returns an allocation error when the exact name or stable target cannot be retained.
    pub(crate) fn try_from_delete_on_close_entry(
        parent: DirectoryNodeId,
        name: &Ext4Name,
    ) -> DriverResult<Self> {
        Self::try_from_entry(parent, name, FileDeletionCause::DeleteOnClose)
    }

    /// Copies an exact location and deletion cause into stable storage.
    /// # Errors
    ///
    /// Returns `CannotDelete` for locations without a directory entry. Propagates allocation
    /// failures for both the name and the stable deletion target.
    fn try_from_location(
        location: &OpenedLocation,
        cause: FileDeletionCause,
    ) -> DriverResult<Self> {
        let OpenedLocation::DirectoryEntry { parent, name } = location else {
            return Err(DriverError::CannotDelete);
        };
        Self::try_from_entry(*parent, name, cause)
    }

    /// Copies an exact directory entry and deletion cause into stable storage.
    ///
    /// # Errors
    /// Returns an allocation error when the exact name or stable target cannot be retained.
    fn try_from_entry(
        parent: DirectoryNodeId,
        name: &Ext4Name,
        cause: FileDeletionCause,
    ) -> DriverResult<Self> {
        let name = name.try_to_owned_name()?;
        Ok(Self {
            target: memory::boxed_try_with(|| {
                Ok(FileDeleteTarget {
                    parent,
                    name,
                    retained: None,
                })
            })?,
            cause,
        })
    }

    /// Returns the stable target pointer retained by this pending state.
    pub(super) fn target(&self) -> NonNull<FileDeleteTarget> {
        NonNull::from(self.target.as_ref())
    }

    /// Borrows the exact target before this pending state is published into the FCB.
    pub(crate) fn target_ref(&self) -> &FileDeleteTarget {
        self.target.as_ref()
    }

    /// Returns the cancellation semantics fixed when this pending target was created.
    pub(super) const fn cause(&self) -> FileDeletionCause {
        self.cause
    }
}

/// Origin of one selected namespace link delete-pending state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FileDeletionCause {
    /// Set-information may later cancel this pending state.
    Disposition,
    /// Create-time delete-on-close cannot be cancelled by normal disposition.
    DeleteOnClose,
}

/// A coherent observation of the selected link and all accepted inode link deletions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LinkDeletionInformation {
    /// Whether this selected link has entered deletion.
    pub(crate) selected_pending: bool,
    /// Accepted deletions of links still present in the committed namespace.
    pub(crate) pending_links: u32,
}

/// Cleanup effect selected atomically with removal of one FILE_OBJECT share claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FileCleanupDisposition {
    /// Other active handles remain or no deletion is pending.
    Retained,
    /// This cleanup acquired exact removal authority under the selected link's trigger.
    Delete(NonNull<FileDeleteTarget>),
}

#[derive(Debug, Eq, PartialEq)]
/// Owned selected-link position used during create and in operation-local namespace snapshots.
pub(crate) enum OpenedLocation {
    /// Mounted volume root.
    Root,
    /// Child entry under a parent directory.
    DirectoryEntry {
        /// Parent directory inode.
        parent: DirectoryNodeId,
        /// Exact ext4 directory entry name.
        name: Ext4Name,
    },
    /// Opened by a file reference, which names the inode allocation but no directory entry.
    FileReference(crate::metadata::WindowsFileId),
}

impl OpenedLocation {
    /// Builds a child directory-entry location by fallibly copying the ext4 child name.
    /// # Errors
    ///
    /// Returns an error when copying the child name cannot allocate.
    pub(crate) fn try_directory_entry(
        parent: DirectoryNodeId,
        name: &Ext4Name,
    ) -> DriverResult<Self> {
        Ok(Self::DirectoryEntry {
            parent,
            name: name.try_to_owned_name()?,
        })
    }

    /// Copies this opened location into a separately owned handle location.
    /// # Errors
    ///
    /// Returns an error when copying a child name cannot allocate.
    pub(crate) fn try_to_owned_location(&self) -> DriverResult<Self> {
        match self {
            Self::Root => Ok(Self::Root),
            Self::DirectoryEntry { parent, name } => Self::try_directory_entry(*parent, name),
            Self::FileReference(file_id) => Ok(Self::FileReference(*file_id)),
        }
    }
}

/// Retained permission to disclose the normalized path through this handle.
///
/// Named opens already underwent path traversal. File-id opens require independently granted
/// FILE_TRAVERSE; this decision remains fixed even when a later rename changes the location.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NormalizedNameAccess {
    /// The name may be queried through this open.
    Granted,
    /// A file-id open did not receive traversal permission.
    Denied,
}

impl NormalizedNameAccess {
    /// Attenuates successful create rights to normalized-name disclosure authority.
    pub(crate) const fn for_open(location: &OpenedLocation, access: GrantedAccess) -> Self {
        if matches!(location, OpenedLocation::FileReference(_))
            && access.as_raw() & wdk_sys::FILE_TRAVERSE == 0
        {
            Self::Denied
        } else {
            Self::Granted
        }
    }

    /// Requires the permission retained by create.
    /// # Errors
    /// Returns access denied when traversal was not granted to a file-id open.
    pub(crate) const fn require(self) -> DriverResult<()> {
        match self {
            Self::Granted => Ok(()),
            Self::Denied => Err(DriverError::AccessDenied),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Cleanup lifecycle of one successfully opened FILE_OBJECT.
pub(crate) enum HandleLifecycleState {
    /// The share claim and cleanup-owned resources are active.
    OpenHandle,
    /// Cleanup owns the one-way release transition.
    CleanupDraining,
    /// Cleanup has consumed the share claim and cleanup-owned resources.
    CleanedHandle,
    /// The Close of a cancelled open owns the pending share removal and context detachment.
    ClosingHandle,
    /// Close has consumed the context pair immediately before its allocation is released.
    ClosedHandle,
}

impl HandleLifecycleState {
    /// Encodes the state in the atomic storage representation.
    const fn as_raw(self) -> u8 {
        match self {
            Self::OpenHandle => 0,
            Self::CleanupDraining => 1,
            Self::CleanedHandle => 2,
            Self::ClosingHandle => 3,
            Self::ClosedHandle => 4,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Result of entering the synchronous cleanup transition.
pub(crate) enum CleanupStart {
    /// This caller owns every cleanup side effect.
    First,
    /// Cleanup was already completed before this request arrived.
    AlreadyComplete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Ownership a Close still has to release.
pub(crate) enum CloseReleasePlan {
    /// Cleanup already removed the share claim, so only the FCB reference and CCB remain. Neither
    /// depends on the FILE_OBJECT, which can go away before the reactor releases them.
    CleanedHandle,
    /// A filter cancelled create before cleanup. The share claim is keyed by the FILE_OBJECT
    /// address, so the I/O Manager must not reuse it before the reactor removes the claim.
    CancelledOpen,
}

/// Selects a legal close release from the Windows cleanup state and close reason.
pub(super) const fn select_close_release_plan(
    cleanup_complete: bool,
    close_kind: FileObjectCloseKind,
) -> Option<CloseReleasePlan> {
    match (cleanup_complete, close_kind) {
        (true, _) => Some(CloseReleasePlan::CleanedHandle),
        (false, FileObjectCloseKind::CancelledOpen) => Some(CloseReleasePlan::CancelledOpen),
        _ => None,
    }
}

/// Atomic lifecycle gate shared by synchronous Cleanup/Close and outstanding request completion.
struct HandleLifecycle {
    /// Numeric `HandleLifecycleState` representation used for one-way compare-exchange transitions.
    state: AtomicU8,
}

impl HandleLifecycle {
    /// Creates an active handle lifecycle.
    const fn active() -> Self {
        Self {
            state: AtomicU8::new(HandleLifecycleState::OpenHandle.as_raw()),
        }
    }

    /// Loads the current typed lifecycle state.
    fn state(&self) -> HandleLifecycleState {
        match self.state.load(Ordering::Acquire) {
            value if value == HandleLifecycleState::OpenHandle.as_raw() => {
                HandleLifecycleState::OpenHandle
            }
            value if value == HandleLifecycleState::CleanupDraining.as_raw() => {
                HandleLifecycleState::CleanupDraining
            }
            value if value == HandleLifecycleState::CleanedHandle.as_raw() => {
                HandleLifecycleState::CleanedHandle
            }
            value if value == HandleLifecycleState::ClosingHandle.as_raw() => {
                HandleLifecycleState::ClosingHandle
            }
            value if value == HandleLifecycleState::ClosedHandle.as_raw() => {
                HandleLifecycleState::ClosedHandle
            }
            _ => KernelWideInconsistency::file_object_lifecycle_corruption().bugcheck(),
        }
    }

    /// Closes ordinary admission before cleanup joins the handle lane.
    /// # Errors
    /// FileClosed leaves the completed or closing handle untouched.
    fn begin_cleanup_admission(&self) -> DriverResult<()> {
        match self.state.compare_exchange(
            HandleLifecycleState::OpenHandle.as_raw(),
            HandleLifecycleState::CleanupDraining.as_raw(),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(()),
            Err(value) if value == HandleLifecycleState::CleanupDraining.as_raw() => Ok(()),
            Err(value)
                if value == HandleLifecycleState::CleanedHandle.as_raw()
                    || value == HandleLifecycleState::ClosingHandle.as_raw()
                    || value == HandleLifecycleState::ClosedHandle.as_raw() =>
            {
                Err(DriverError::FileClosed)
            }
            Err(_) => KernelWideInconsistency::file_object_lifecycle_corruption().bugcheck(),
        }
    }

    /// Claims cleanup effects after dispatch has already closed ordinary admission.
    fn begin_cleanup(&self) -> CleanupStart {
        match self.state() {
            HandleLifecycleState::CleanupDraining => CleanupStart::First,
            HandleLifecycleState::CleanedHandle => CleanupStart::AlreadyComplete,
            HandleLifecycleState::OpenHandle
            | HandleLifecycleState::ClosingHandle
            | HandleLifecycleState::ClosedHandle => {
                KernelWideInconsistency::file_object_lifecycle_corruption().bugcheck()
            }
        }
    }

    /// Publishes completion after every cleanup-owned side effect has finished.
    fn finish_cleanup(&self) {
        if self
            .state
            .compare_exchange(
                HandleLifecycleState::CleanupDraining.as_raw(),
                HandleLifecycleState::CleanedHandle.as_raw(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            KernelWideInconsistency::file_object_lifecycle_corruption().bugcheck();
        }
    }

    /// Consumes a cleaned handle on the thread that closes it.
    fn close_cleaned(&self) {
        self.advance_close(
            HandleLifecycleState::CleanedHandle,
            HandleLifecycleState::ClosedHandle,
        );
    }

    /// Closes admission of a cancelled open before its Close enters the active registry.
    fn begin_cancelled_close(&self) {
        self.advance_close(
            HandleLifecycleState::OpenHandle,
            HandleLifecycleState::ClosingHandle,
        );
    }

    /// Consumes a cancelled open once the reactor owns its last turn.
    fn finish_cancelled_close(&self) {
        self.advance_close(
            HandleLifecycleState::ClosingHandle,
            HandleLifecycleState::ClosedHandle,
        );
    }

    /// Applies one Close transition. Any other starting state means the I/O Manager's contract
    /// or this driver's cleanup was violated, and the contexts cannot be released safely.
    fn advance_close(&self, from: HandleLifecycleState, to: HandleLifecycleState) {
        if self
            .state
            .compare_exchange(
                from.as_raw(),
                to.as_raw(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            KernelWideInconsistency::file_object_lifecycle_corruption().bugcheck();
        }
    }
}

impl fmt::Debug for HandleLifecycle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.state().fmt(formatter)
    }
}

impl PartialEq for HandleLifecycle {
    fn eq(&self, other: &Self) -> bool {
        self.state() == other.state()
    }
}

impl Eq for HandleLifecycle {}

/// Per-handle state stored in `FsContext2` for a direct user volume open.
#[derive(Debug)]
pub(crate) struct OpenedVolumeHandle {
    /// One-way cleanup lifecycle shared with the volume FILE_OBJECT.
    lifecycle: HandleLifecycle,
    /// Raw data operations authorized by the create access check.
    pub(super) raw_access: RawVolumeAccess,
    /// Current per-handle extent bound for raw requests.
    raw_extent: RawExtentPolicy,
    /// One-way raw-write retry authority after an uncertain lower outcome.
    raw_write_outcome: RawWriteOutcome,
    /// User quota enumeration belongs to this exact FILE_OBJECT.
    quota_cursor: QuotaCursor,
    /// Carries this handle to the reactor after Close has completed.
    pub(super) close_link: CloseLink,
}

/// A single actor-published UID lower bound, with a distinct exhausted state.
#[derive(Debug)]
struct QuotaCursor(core::sync::atomic::AtomicU64);

impl QuotaCursor {
    /// All newly opened FILE_OBJECTs can start a scan at UID zero.
    const fn new() -> Self {
        Self(core::sync::atomic::AtomicU64::new(0))
    }

    /// Reads the UID to include in the next scan, or exhaustion after the last UID.
    fn position(&self) -> Option<ext4_core::Ext4Uid> {
        u32::try_from(self.0.load(core::sync::atomic::Ordering::Relaxed))
            .ok()
            .map(ext4_core::Ext4Uid::from_u32)
    }

    /// Publishes a cursor after completing the query output to the FILE_OBJECT.
    fn publish(&self, next: Option<ext4_core::Ext4Uid>) {
        let position = next.map_or(u64::MAX, |uid| u64::from(uid.as_u32()));
        self.0
            .store(position, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Direct-volume data authority retained from one successful create access check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RawVolumeAccess {
    /// The handle has no raw data authority.
    MetadataOnly,
    /// The handle may read raw sectors.
    Read,
    /// The handle may write raw sectors after the lifecycle prerequisites are met.
    Write,
    /// The handle may read and conditionally write raw sectors.
    ReadWrite,
}

impl RawVolumeAccess {
    /// Projects granted Windows volume-data rights into retained raw authority.
    pub(crate) const fn from_granted(access: GrantedAccess) -> Self {
        let read = access.as_raw() & wdk_sys::FILE_READ_DATA != 0;
        let write = access.as_raw() & wdk_sys::FILE_WRITE_DATA != 0;
        match (read, write) {
            (false, false) => Self::MetadataOnly,
            (true, false) => Self::Read,
            (false, true) => Self::Write,
            (true, true) => Self::ReadWrite,
        }
    }

    /// Requires the independently retained data right for one raw operation.
    /// # Errors
    ///
    /// Returns access denied when the create access check did not grant this operation.
    pub(super) const fn require(self, kind: RawVolumeOperationKind) -> DriverResult<()> {
        match (self, kind) {
            (Self::Read | Self::ReadWrite, RawVolumeOperationKind::Read)
            | (Self::Write | Self::ReadWrite, RawVolumeOperationKind::Write) => Ok(()),
            _ => Err(DriverError::AccessDenied),
        }
    }
}

/// Per-handle raw byte extent selected independently from access authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RawExtentPolicy {
    /// Bound requests to the mounted filesystem extent.
    FilesystemExtent,
    /// Bound requests to the complete partition exposed by the lower device.
    PartitionExtent,
}

/// Per-handle raw-write outcome retained across requests after terminal dismount.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RawWriteOutcome {
    /// No ambiguous raw write has consumed this handle's retry authority.
    Retryable,
    /// A lower write or required flush may have changed data.
    Uncertain {
        /// Byte progress reported by the lower write, or the full write before an ambiguous flush.
        completed: usize,
    },
}

/// Data operation selected for a direct-volume handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RawVolumeOperationKind {
    /// Read whole sectors from the selected extent.
    Read,
    /// Write whole sectors after terminal logical dismount.
    Write,
}

/// Durability scope validated before a file or volume flush is suspended.
#[derive(Clone, Copy, Debug)]
pub(crate) enum VolumeFlushScope {
    /// The mounted ext4 journal must reach its durability barrier before lower flush.
    Filesystem,
    /// Logical dismount is terminal; only this retained raw owner's lower device is flushed.
    RawDevice(RawVolumeTarget),
}

/// Validated lifecycle and extent authority for one raw transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RawVolumeIoPermit {
    /// Maximum exclusive byte offset selected by the handle's extent policy.
    pub(super) bound: DeviceLength,
    /// Physical sector unit required for offset and length.
    pub(super) sector_size: usize,
}

impl RawVolumeIoPermit {
    /// Converts a file-position range into a whole-sector lower-device offset.
    /// # Errors
    ///
    /// Returns invalid-parameter for alignment, overflow, signed-position, or selected extent
    /// violations. Buffer alignment is checked on the captured system mapping before submission.
    pub(crate) fn validate_transfer(
        self,
        start: FileOffset,
        length: usize,
        buffer_address: usize,
    ) -> DriverResult<ByteOffset> {
        let sector = u64::try_from(self.sector_size).map_err(|_| DriverError::InvalidParameter)?;
        let length_u64 = u64::try_from(length).map_err(|_| DriverError::InvalidBufferSize)?;
        let end = start
            .bytes()
            .checked_add(length_u64)
            .ok_or(DriverError::InvalidParameter)?;
        if sector == 0
            || !start.bytes().is_multiple_of(sector)
            || !length.is_multiple_of(self.sector_size)
            || !buffer_address.is_multiple_of(self.sector_size)
            || end > self.bound.bytes()
            || i64::try_from(end).is_err()
        {
            return Err(DriverError::InvalidParameter);
        }
        Ok(ByteOffset::new(start.bytes()))
    }
}

/// Stable direct-volume handle identity retained by its pending raw IRP.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RawVolumeTarget {
    /// Mounted volume named by the FILE_OBJECT stream header.
    volume: NonNull<VolumeControlBlock>,
    /// Direct-volume FILE_OBJECT that must own lifecycle authority.
    owner: KernelFileObject,
    /// Per-handle access, bounds, and outcome state retained by the pending IRP.
    handle: NonNull<OpenedVolumeHandle>,
}

impl RawVolumeTarget {
    /// Returns the mounted VCB identity.
    pub(crate) const fn volume(self) -> NonNull<VolumeControlBlock> {
        self.volume
    }

    /// Returns the direct-volume FILE_OBJECT identity.
    pub(crate) const fn owner(self) -> KernelFileObject {
        self.owner
    }

    /// Reads the handle-local access and extent policy while its IRP retains the CCB.
    #[expect(
        unsafe_code,
        reason = "the pending IRP retains this CCB and actor serialization protects its policy"
    )]
    pub(super) fn authority(self) -> (RawVolumeAccess, RawExtentPolicy) {
        unsafe {
            // SAFETY: Construction requires a decoded live direct-volume FILE_OBJECT.
            self.handle.as_ref()
        }
        .raw_authority()
    }

    /// Rejects raw-write retry after a previous uncertain effect.
    /// # Errors
    ///
    /// Returns the stable raw-outcome status after the capability has been consumed.
    #[expect(
        unsafe_code,
        reason = "the pending IRP retains this CCB and actor serialization protects its outcome"
    )]
    pub(super) fn ensure_write_retryable(self) -> DriverResult<()> {
        match unsafe {
            // SAFETY: Construction requires a decoded live direct-volume FILE_OBJECT.
            self.handle.as_ref()
        }
        .raw_write_outcome()
        {
            RawWriteOutcome::Retryable => Ok(()),
            RawWriteOutcome::Uncertain { .. } => Err(DriverError::RawOutcomeUncertain),
        }
    }

    /// Consumes this handle's raw-write retry authority after an uncertain lower outcome.
    #[expect(
        unsafe_code,
        reason = "the mounted actor exclusively publishes the live CCB outcome transition"
    )]
    pub(crate) fn mark_write_uncertain(mut self, completed: usize) {
        unsafe {
            // SAFETY: The suspended operation retains the CCB and actor serialization is exclusive.
            self.handle.as_mut()
        }
        .mark_raw_write_uncertain(completed);
    }
}

impl OpenedVolumeHandle {
    /// Creates one active direct-volume handle.
    pub(crate) const fn new(raw_access: RawVolumeAccess) -> Self {
        Self {
            lifecycle: HandleLifecycle::active(),
            raw_access,
            raw_extent: RawExtentPolicy::FilesystemExtent,
            raw_write_outcome: RawWriteOutcome::Retryable,
            quota_cursor: QuotaCursor::new(),
            close_link: CloseLink::new(),
        }
    }

    /// Expands this handle's bounds without changing its read or write authority.
    pub(super) fn allow_partition_extent(&mut self) {
        self.raw_extent = RawExtentPolicy::PartitionExtent;
    }

    /// Returns the independently retained raw access and extent capabilities.
    pub(super) const fn raw_authority(&self) -> (RawVolumeAccess, RawExtentPolicy) {
        (self.raw_access, self.raw_extent)
    }

    /// Returns the one-way raw-write retry outcome.
    pub(super) const fn raw_write_outcome(&self) -> RawWriteOutcome {
        self.raw_write_outcome
    }

    /// Records the first uncertain raw-write outcome and retains its byte progress.
    pub(super) fn mark_raw_write_uncertain(&mut self, completed: usize) {
        if self.raw_write_outcome == RawWriteOutcome::Retryable {
            self.raw_write_outcome = RawWriteOutcome::Uncertain { completed };
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Per-handle write completion durability requested at create/open.
pub(crate) enum WriteCommitment {
    /// Complete writes after the ext4 journal transaction is committed.
    CommitOnly,
    /// Flush the mounted volume before completing each non-empty write.
    FlushThrough,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Namespace interpretation selected for one opened handle.
pub(crate) enum OpenedNodeMode {
    /// The handle accesses the underlying ext4 node directly.
    Direct,
    /// The handle accesses a reparse point without resolving its target.
    ReparsePoint,
}

/// Whether the attached FILE_OBJECT can keep its node through the stream ledger after unlink.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RetainedShareClass {
    /// This open uses ordinary linked paths, or its profile was not proved retainable.
    LinkedOnly,
    /// Metadata, cached, direct and paging access all use this FCB.
    Stream,
}

/// Per-handle namespace deletion authority and create-time lifecycle.
///
/// Ordinary delete-on-close requires `DELETE`; kernel paging cleanup is a separate lifecycle
/// authority and does not grant later ordinary disposition or rename rights.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HandleDeletion {
    /// No create-time deletion was requested; later disposition uses the retained authorities.
    Retain {
        /// Authority to change ordinary deletion disposition.
        delete_access: DeleteAccess,
        /// Authority to override a read-only attribute during extended disposition.
        file_attributes_write_access: FileAttributesWriteAccess,
    },
    /// The exact opened link must be removed after final active cleanup.
    DeleteOnClose {
        /// Authority to override a read-only attribute during extended disposition.
        file_attributes_write_access: FileAttributesWriteAccess,
    },
    /// Kernel paging setup retains cleanup deletion without synthesizing handle rights.
    KernelPagingDeleteOnClose {
        /// Ordinary disposition still requires the original handle's granted `DELETE`.
        delete_access: DeleteAccess,
        /// Explicit attribute authority retained from the requested access mask.
        file_attributes_write_access: FileAttributesWriteAccess,
    },
}

impl HandleDeletion {
    /// Binds decoded create deletion to the handle's retained delete authority.
    /// # Errors
    ///
    /// Returns access denied when ordinary delete-on-close lacks `DELETE` authority.
    pub(crate) fn from_create(
        deletion: CreateDeletion,
        delete_access: DeleteAccess,
        file_attributes_write_access: FileAttributesWriteAccess,
    ) -> DriverResult<Self> {
        match deletion {
            CreateDeletion::Retain => Ok(Self::Retain {
                delete_access,
                file_attributes_write_access,
            }),
            CreateDeletion::DeleteOnClose => {
                delete_access.require()?;
                Ok(Self::DeleteOnClose {
                    file_attributes_write_access,
                })
            }
            CreateDeletion::KernelPagingDeleteOnClose => Ok(Self::KernelPagingDeleteOnClose {
                delete_access,
                file_attributes_write_access,
            }),
        }
    }

    /// Requires delete authority retained by this handle lifecycle.
    /// # Errors
    ///
    /// Returns access denied when a retained handle was not opened with `DELETE`.
    fn require_delete_access(self) -> DriverResult<()> {
        match self {
            Self::Retain { delete_access, .. }
            | Self::KernelPagingDeleteOnClose { delete_access, .. } => delete_access.require(),
            Self::DeleteOnClose { .. } => Ok(()),
        }
    }

    /// Projects the create-time namespace deletion request.
    pub(crate) const fn create_deletion(self) -> CreateDeletion {
        match self {
            Self::Retain { .. } => CreateDeletion::Retain,
            Self::DeleteOnClose { .. } => CreateDeletion::DeleteOnClose,
            Self::KernelPagingDeleteOnClose { .. } => CreateDeletion::KernelPagingDeleteOnClose,
        }
    }

    /// Returns retained `FILE_WRITE_ATTRIBUTES` authority.
    const fn file_attributes_write_access(self) -> FileAttributesWriteAccess {
        match self {
            Self::Retain {
                file_attributes_write_access,
                ..
            }
            | Self::DeleteOnClose {
                file_attributes_write_access,
            }
            | Self::KernelPagingDeleteOnClose {
                file_attributes_write_access,
                ..
            } => file_attributes_write_access,
        }
    }
}

/// One-way record that cleanup owns this handle's pending share removal.
#[derive(Debug)]
struct HandleReleaseMark {
    /// Set once, by the handle's cleanup, before FsRtl can resume a waiter that observes it.
    releasing: AtomicBool,
}

impl HandleReleaseMark {
    /// Creates the mark of a handle whose cleanup has not begun releasing it.
    const fn retained() -> Self {
        Self {
            releasing: AtomicBool::new(false),
        }
    }

    /// Consumes the unique transition into cleanup-owned release.
    fn begin(&self) {
        if self.releasing.swap(true, Ordering::AcqRel) {
            KernelWideInconsistency::file_object_lifecycle_corruption().bugcheck();
        }
    }

    /// Returns the release state recorded for this handle.
    fn state(&self) -> HandleRelease {
        if self.releasing.load(Ordering::Acquire) {
            HandleRelease::Releasing
        } else {
            HandleRelease::Retained
        }
    }
}

#[derive(Debug)]
/// Common per-handle state shared by every opened node kind.
pub(super) struct OpenedHandleState {
    /// Retained security and EA component grants for inode controls.
    metadata_grants: MetadataGrants,
    /// Namespace interpretation selected when this handle was opened.
    node_mode: OpenedNodeMode,
    /// Path components that the create spelled by their short names.
    aliases: OpenedAliases,
    /// Shared current identity of the namespace link selected by this handle.
    location: OpenedLocationLease,
    /// One-way cleanup lifecycle shared with the synchronous control plane.
    lifecycle: HandleLifecycle,
    /// Whether cleanup already owns this handle's pending share removal.
    release: HandleReleaseMark,
    /// Delete authority and namespace lifecycle fixed when this handle was opened.
    deletion: HandleDeletion,
    /// Replacement authority captured from the source open, scoped to this handle.
    namespace_replacement: NamespaceReplacementAccess,
    /// Data transfer buffering policy requested for this handle.
    data_transfer_mode: DataTransferMode,
    /// Immutable eligibility; counted only while the attached CCB owns its active share.
    retained_share: RetainedShareClass,
    /// Normalized-name disclosure authority retained from create.
    normalized_name_access: NormalizedNameAccess,
    /// Notify-only admission for this exact open; never a second namespace deletion state.
    directory_watch_admission: DirectoryWatchAdmission,
    /// Stable per-open watch identity, created only if directory notification is requested.
    directory_watch: OnceCell<DirectoryWatchOwner>,
    /// FILE_OBJECT-local continuation for ordinary EA enumeration.
    ea_cursor: UnsafeCell<EaCursor>,
    /// FILE_OBJECT-local user quota scan position, independent of directory and EA cursors.
    quota_cursor: QuotaCursor,
    /// Per-handle automatic timestamps, atomically observed by native Fast I/O.
    timestamps: HandleTimestampState,
    /// Carries this handle to the reactor after Close has completed.
    pub(super) close_link: CloseLink,
}

/// Each operation requires its own grant on the opened object.
pub(crate) enum AttributeAccess {
    /// Read native symlink metadata without permission to open its referent.
    ReadLinkTarget,
    /// List and read public attributes.
    ReadUser,
    /// Apply a single public user edit.
    WriteUser,
    /// Read access and default security policy.
    ReadAcl,
    /// Replace an observed policy.
    WriteAcl,
    /// Move an inode between projects, which ext4 leaves to its owner.
    WriteProject,
}

/// Captured component grants, independent of ordinary file and attribute writes.
#[derive(Clone, Copy, Debug)]
pub(super) struct MetadataGrants(u32);
impl MetadataGrants {
    /// Retain no unrelated access bits in this capability.
    pub(super) const fn from_mask(mask: u32) -> Self {
        Self(
            mask & (wdk_sys::WRITE_DAC
                | wdk_sys::WRITE_OWNER
                | wdk_sys::READ_CONTROL
                | wdk_sys::ACCESS_SYSTEM_SECURITY
                | wdk_sys::FILE_READ_ATTRIBUTES
                | wdk_sys::FILE_READ_EA
                | wdk_sys::FILE_WRITE_EA),
        )
    }

    /// # Errors
    /// Component grants are not interchangeable even for a combined owner/group request.
    pub(super) fn require(self, edit: &ext4_security::SecurityEdit) -> DriverResult<()> {
        let required = match edit {
            ext4_security::SecurityEdit::Mode { .. } => wdk_sys::WRITE_DAC,
            ext4_security::SecurityEdit::Ownership(_) => wdk_sys::WRITE_OWNER,
        };
        if self.0 & required == 0 {
            return Err(DriverError::AccessDenied);
        }
        Ok(())
    }

    /// # Errors
    /// The exact open must grant all requested attribute or ACL rights.
    pub(super) fn require_attribute(self, access: AttributeAccess) -> DriverResult<()> {
        use AttributeAccess as Access;
        let required = match access {
            Access::ReadLinkTarget => wdk_sys::FILE_READ_ATTRIBUTES,
            Access::ReadUser => wdk_sys::FILE_READ_EA,
            Access::WriteUser => wdk_sys::FILE_WRITE_EA,
            Access::ReadAcl => wdk_sys::READ_CONTROL,
            Access::WriteAcl => wdk_sys::WRITE_DAC | wdk_sys::READ_CONTROL,
            Access::WriteProject => wdk_sys::WRITE_DAC,
        };
        if self.0 & required != required {
            return Err(DriverError::AccessDenied);
        }
        Ok(())
    }

    /// # Errors
    /// The open must retain every standard right that the descriptor operation names.
    pub(super) fn require_mask(self, required: u32) -> DriverResult<()> {
        if required == 0 || self.0 & required != required {
            return Err(DriverError::AccessDenied);
        }
        Ok(())
    }
}
impl OpenedHandleState {
    /// Creates shared per-handle state.
    pub(super) const fn new(
        node_mode: OpenedNodeMode,
        location: OpenedLocationLease,
        deletion: HandleDeletion,
        namespace_replacement: NamespaceReplacementAccess,
        data_transfer_mode: DataTransferMode,
        normalized_name_access: NormalizedNameAccess,
        metadata_grants: MetadataGrants,
    ) -> Self {
        Self {
            metadata_grants,
            node_mode,
            aliases: OpenedAliases::new(),
            location,
            lifecycle: HandleLifecycle::active(),
            release: HandleReleaseMark::retained(),
            deletion,
            namespace_replacement,
            data_transfer_mode,
            retained_share: RetainedShareClass::LinkedOnly,
            normalized_name_access,
            directory_watch_admission: DirectoryWatchAdmission::new(),
            directory_watch: OnceCell::new(),
            ea_cursor: UnsafeCell::new(EaCursor::START),
            quota_cursor: QuotaCursor::new(),
            timestamps: HandleTimestampState::new(),
            close_link: CloseLink::new(),
        }
    }

    /// Observes the shared link only within the current non-suspending actor step.
    fn location(&self) -> Ref<'_, OpenedLocation> {
        self.location.location()
    }

    /// Reads the current EA continuation under the per-FILE_OBJECT operation lane.
    #[expect(
        unsafe_code,
        reason = "the device operation lane serializes every EA cursor observation and publication"
    )]
    fn ea_cursor(&self) -> EaCursor {
        unsafe {
            // SAFETY: Ordinary operations on this FILE_OBJECT are serialized by its device lane.
            *self.ea_cursor.get()
        }
    }

    /// Publishes the next EA continuation after output bytes become caller-visible.
    #[expect(
        unsafe_code,
        reason = "the device operation lane serializes every EA cursor observation and publication"
    )]
    fn publish_ea_cursor(&self, cursor: EaCursor) {
        unsafe {
            // SAFETY: Ordinary operations on this FILE_OBJECT are serialized by its device lane.
            *self.ea_cursor.get() = cursor;
        }
    }

    /// Returns the namespace interpretation selected for this handle.
    const fn node_mode(&self) -> OpenedNodeMode {
        self.node_mode
    }

    /// Requires delete authority retained by this handle.
    /// # Errors
    ///
    /// Returns access denied when this retained handle was not opened with `DELETE`.
    fn require_delete_access(&self) -> DriverResult<()> {
        self.deletion.require_delete_access()?;
        if matches!(
            self.deletion,
            HandleDeletion::Retain {
                delete_access: DeleteAccess::ParentLink,
                ..
            }
        ) && !self.location.controls_original_link()
        {
            return Err(DriverError::CannotDelete);
        }
        Ok(())
    }

    /// Returns the namespace deletion lifecycle selected at create/open.
    const fn create_deletion(&self) -> CreateDeletion {
        self.deletion.create_deletion()
    }

    /// Returns retained `FILE_WRITE_ATTRIBUTES` authority.
    const fn file_attributes_write_access(&self) -> FileAttributesWriteAccess {
        self.deletion.file_attributes_write_access()
    }

    /// Returns data transfer buffering policy requested at create/open.
    const fn data_transfer_mode(&self) -> DataTransferMode {
        self.data_transfer_mode
    }

    /// Reuses this open's native watch key or installs its first pinned owner.
    /// The reactor serializes registration and cleanup for this open.
    /// # Errors
    /// Returns delete-pending for this open, or allocation/reference exhaustion without handoff.
    fn acquire_directory_watch(
        &self,
        directory: DirectoryNodeId,
    ) -> DriverResult<DirectoryWatchOwner> {
        self.directory_watch_admission
            .require(self.create_deletion())?;
        if self.directory_watch.get().is_none() {
            self.directory_watch
                .set(DirectoryWatchOwner::try_new(directory)?)
                .map_err(|_| DriverError::InternalInvariantViolation)?;
        }
        self.directory_watch
            .get()
            .ok_or(DriverError::InternalInvariantViolation)?
            .try_acquire()
    }
}

#[derive(Debug)]
/// Per-handle state stored in `FILE_OBJECT::FsContext2`.
pub(crate) struct OpenedHandle {
    /// Common handle state independent of node kind.
    pub(super) state: OpenedHandleState,
    /// Kind-specific handle state.
    pub(super) kind: OpenedHandleKind,
}

#[derive(Debug)]
/// Kind-specific per-handle state.
pub(super) enum OpenedHandleKind {
    /// Regular file handle.
    File {
        /// Data-write authority fixed when this handle was created.
        write_access: RegularFileWriteAccess,
        /// Explicit VDL authority captured from the initial-open subject.
        valid_data_length: ValidDataLengthAccess,
    },
    /// Directory handle retaining its search expression and published continuation.
    Directory {
        /// Stable, separately allocated directory search state.
        search: Box<DirectorySearch>,
        /// Retained FILE_WRITE_DATA bit required when setting or deleting directory reparse data.
        write_data: bool,
    },
    /// Symlink handle.
    Symlink,
}

impl OpenedHandle {
    /// Captures the eligibility of this create before the prepared CCB can become visible.
    pub(crate) fn with_retained_share(mut self, file_mode: crate::irp::CreateFileMode) -> Self {
        if file_mode == crate::irp::CreateFileMode::Ordinary {
            self.state.retained_share = RetainedShareClass::Stream;
        }
        self
    }

    /// Keeps the short spellings of this create before the prepared CCB can become visible.
    pub(crate) fn set_opened_aliases(&mut self, aliases: OpenedAliases) {
        self.state.aliases = aliases;
    }

    /// Returns the original share participation without decoding mutable native flags.
    pub(crate) const fn retained_share(&self) -> RetainedShareClass {
        self.state.retained_share
    }

    /// Binds the preallocated paging deletion to this exact handle's cleanup. Other paging
    /// control handles may reopen the live link before its owner closes.
    pub(crate) fn arm_paging_file_cleanup_deletion(&self, pending: PendingFileDeletion) {
        if self.create_deletion() != CreateDeletion::KernelPagingDeleteOnClose {
            KernelWideInconsistency::file_object_lifecycle_corruption().bugcheck();
        }
        self.state.location.arm_paging_cleanup(pending);
    }
    /// Creates per-handle state for an opened node.
    /// # Errors
    ///
    /// Returns an error when a directory cursor cannot be allocated.
    pub(crate) fn new(
        node: NodeId,
        node_mode: OpenedNodeMode,
        location: OpenedLocationLease,
        deletion: HandleDeletion,
        data_transfer_mode: DataTransferMode,
        access: GrantedAccess,
        normalized_name_access: NormalizedNameAccess,
    ) -> DriverResult<Self> {
        Self::from_parts(
            node,
            node_mode,
            location,
            deletion,
            data_transfer_mode,
            access,
            normalized_name_access,
        )
    }

    /// Creates per-handle state from explicit lifecycle fields.
    /// # Errors
    ///
    /// Returns an error when a directory cursor cannot be allocated.
    fn from_parts(
        node: NodeId,
        node_mode: OpenedNodeMode,
        location: OpenedLocationLease,
        deletion: HandleDeletion,
        data_transfer_mode: DataTransferMode,
        access: GrantedAccess,
        normalized_name_access: NormalizedNameAccess,
    ) -> DriverResult<Self> {
        let state = OpenedHandleState::new(
            node_mode,
            location,
            deletion,
            access.namespace_replacement(),
            data_transfer_mode,
            normalized_name_access,
            MetadataGrants::from_mask(access.as_raw()),
        );
        let kind = match node {
            NodeId::File(_) => OpenedHandleKind::File {
                write_access: access.regular_file_write_access(),
                valid_data_length: access.valid_data_length_access(),
            },
            NodeId::Directory(_) => OpenedHandleKind::Directory {
                search: memory::boxed_try_with(|| Ok(DirectorySearch::new()))?,
                write_data: access.as_raw() & wdk_sys::FILE_WRITE_DATA != 0,
            },
            NodeId::Symlink(_) => OpenedHandleKind::Symlink,
        };
        Ok(Self { state, kind })
    }

    /// Returns data transfer buffering policy requested for this handle.
    const fn data_transfer_mode(&self) -> DataTransferMode {
        self.state.data_transfer_mode()
    }

    /// Returns the opened location identity.
    fn location(&self) -> Ref<'_, OpenedLocation> {
        self.state.location()
    }

    /// Returns the namespace interpretation selected for this handle.
    const fn node_mode(&self) -> OpenedNodeMode {
        self.state.node_mode()
    }

    /// Requires delete authority retained by this handle.
    /// # Errors
    ///
    /// Returns access denied when this retained handle was not opened with `DELETE`.
    fn require_delete_access(&self) -> DriverResult<()> {
        self.state.require_delete_access()
    }

    /// Returns the namespace deletion lifecycle selected at create/open.
    pub(crate) const fn create_deletion(&self) -> CreateDeletion {
        self.state.create_deletion()
    }

    /// Returns retained `FILE_WRITE_ATTRIBUTES` authority.
    const fn file_attributes_write_access(&self) -> FileAttributesWriteAccess {
        self.state.file_attributes_write_access()
    }

    /// Returns the kind-specific handle state.
    const fn kind(&self) -> &OpenedHandleKind {
        &self.kind
    }

    /// Returns write authority for a regular-file handle variant.
    pub(super) fn regular_file_write_access(&self) -> Option<RegularFileWriteAccess> {
        match &self.kind {
            OpenedHandleKind::File { write_access, .. } => Some(*write_access),
            OpenedHandleKind::Directory { .. } | OpenedHandleKind::Symlink => None,
        }
    }

    /// Requires a direct regular-file data stream opened with `FILE_WRITE_DATA` or
    /// `FILE_APPEND_DATA`; either right is stream-write authority for MS-FSA stream controls.
    /// # Errors
    /// Returns access denied for directory, symlink and reparse-point handles, and for a
    /// regular-file handle that holds neither data-write right.
    pub(super) fn require_data_stream_write_access(&self) -> DriverResult<()> {
        match (self.node_mode(), &self.kind) {
            (
                OpenedNodeMode::Direct,
                OpenedHandleKind::File {
                    write_access:
                        RegularFileWriteAccess::AppendOnly | RegularFileWriteAccess::Positional,
                    ..
                },
            ) => Ok(()),
            _ => Err(DriverError::AccessDenied),
        }
    }

    /// Requires either data or attribute write authority for this handle's reparse metadata.
    /// # Errors
    /// Returns `AccessDenied` without attribute-write access or a qualifying data right: positional
    /// writes for a file or directory write-data access. Append-only file access does not suffice.
    pub(super) fn require_reparse_write_access(&self) -> DriverResult<()> {
        let write_data = match self.kind() {
            OpenedHandleKind::File { write_access, .. } => {
                *write_access == RegularFileWriteAccess::Positional
            }
            OpenedHandleKind::Directory { write_data, .. } => *write_data,
            OpenedHandleKind::Symlink => false,
        };
        if write_data || self.file_attributes_write_access() == FileAttributesWriteAccess::Granted {
            Ok(())
        } else {
            Err(DriverError::AccessDenied)
        }
    }

    /// Returns the stable interior search-state address for directory handles.
    fn directory_search(&self) -> Option<NonNull<DirectorySearch>> {
        match &self.kind {
            OpenedHandleKind::Directory { search, .. } => Some(NonNull::from(search.as_ref())),
            OpenedHandleKind::File { .. } | OpenedHandleKind::Symlink => None,
        }
    }
}

/// FILE_OBJECT whose native stream header and handle-local CCB were attached by create.
#[derive(Debug)]
pub(crate) struct OpenedObject<'owner> {
    /// Kernel FILE_OBJECT carrying the contexts.
    file_object: ActiveFileObject<'owner>,
    /// Shared file control block decoded from the native header's bound owner identity.
    fcb: NonNull<FileControlBlock>,
    /// Per-handle context stored in FsContext2.
    handle: NonNull<OpenedHandle>,
}

/// Observes Fast I/O cached-write admission from the exact FILE_OBJECT-local CCB.
/// # Safety
/// A non-null context must be the live driver-published FsContext2 of a node FILE_OBJECT,
/// retained by the I/O Manager for the entire Fast I/O callback. No mutable CCB fields are borrowed.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the Fast I/O callback retains its CCB and reads only its atomic policy"
)]
pub(crate) unsafe fn handle_allows_cached_write(context: *const c_void) -> bool {
    let Some(handle) = NonNull::new(context.cast_mut().cast::<OpenedHandle>()) else {
        return false;
    };
    let policy = unsafe {
        // SAFETY: The callback retains this driver-created CCB; its policy is independently atomic.
        handle.as_ref().state.timestamps.policy()
    };
    !policy.requires_journaled_write()
}

/// Prevalidated FILE_OBJECT position update published after successful data I/O.
#[derive(Debug)]
pub(crate) enum PreparedFilePositionPublication {
    /// Paging or asynchronous I/O does not update the user-visible cursor.
    Unchanged,
    /// Exact signed position ready for one infallible field write.
    Set {
        /// Stable FILE_OBJECT retained by the active operation lane.
        file_object: KernelFileObject,
        /// Checked Windows current-byte-offset value.
        position: i64,
    },
}

impl PreparedFilePositionPublication {
    /// Applies the prevalidated position without allocation or ordinary failure.
    pub(crate) fn publish(self) {
        if let Self::Set {
            file_object,
            position,
        } = self
        {
            file_object.write_current_byte_offset(position);
        }
    }
}

#[expect(
    unsafe_code,
    reason = "the publication holds a raw FILE_OBJECT pointer, so moving it through reactor operation state needs an explicit Send assertion"
)]
// SAFETY: The FILE_OBJECT is kept live through the per-handle active-operation lane and the token
// is moved only through reactor-owned operation state.
unsafe impl Send for PreparedFilePositionPublication {}

impl<'owner> OpenedObject<'owner> {
    /// Decodes the node stream owner and per-handle CCB from an active file object.
    /// A partial context pair, mismatched section storage or disagreement about the node kind
    /// is a terminal driver invariant violation, not a request error.
    ///
    /// # Errors
    /// Rejects volume opens and objects with neither context. Propagates failures to decode
    /// the stream owner or the header's section storage.
    #[expect(
        unsafe_code,
        reason = "the active FILE_OBJECT retains the driver-published native header and CCB"
    )]
    pub(crate) fn decode(file_object: ActiveFileObject<'owner>) -> DriverResult<Self> {
        if file_object.flags() & wdk_sys::FO_VOLUME_OPEN != 0 {
            return Err(DriverError::ObjectTypeMismatch);
        }
        let header = NonNull::new(file_object.stream_header());
        let handle = NonNull::new(file_object.handle_context().cast::<OpenedHandle>());
        let (header, handle) = match (header, handle) {
            (Some(header), Some(handle)) => (header, handle),
            (None, None) => return Err(DriverError::InvalidParameter),
            (Some(_), None) | (None, Some(_)) => {
                KernelWideInconsistency::file_object_context_corruption().bugcheck();
            }
        };
        let fcb = unsafe {
            // SAFETY: The active FILE_OBJECT retains the native header and its bound inode owner.
            NodeStream::decode_owner(header)?
        };
        let sections = unsafe {
            // SAFETY: The same FILE_OBJECT lease retains the header's embedded section storage.
            StreamContext::decode_section_objects(header)?
        };
        if file_object.section_objects() != sections.as_ptr() {
            KernelWideInconsistency::file_object_context_corruption().bugcheck();
        }
        let opened = Self {
            file_object,
            fcb,
            handle,
        };
        opened.validate_handle_kind()?;
        Ok(opened)
    }

    /// Returns the kernel FILE_OBJECT associated with this opened handle.
    pub(crate) const fn file_object(&self) -> KernelFileObject {
        self.file_object.address()
    }

    /// Returns the mounted VCB pointer owning this opened node.
    pub(crate) fn volume(&self) -> NonNull<VolumeControlBlock> {
        self.file_control_block().volume()
    }

    /// Returns the ext4 node identity owned by the shared FCB.
    pub(crate) fn node(&self) -> NodeId {
        self.file_control_block().node()
    }

    /// Returns this FILE_OBJECT's next ordinary EA enumeration position.
    pub(crate) fn ea_cursor(&self) -> EaCursor {
        self.handle().state.ea_cursor()
    }

    /// Publishes the next ordinary EA enumeration position.
    pub(crate) fn publish_ea_cursor(&mut self, cursor: EaCursor) {
        self.handle().state.publish_ea_cursor(cursor);
    }

    /// Returns the opened location identity.
    pub(crate) fn location(&self) -> Ref<'_, OpenedLocation> {
        self.handle().location()
    }

    /// Path components that this open spelled by their short names.
    pub(crate) fn opened_aliases(&self) -> &OpenedAliases {
        &self.handle().state.aliases
    }

    /// Returns the namespace interpretation selected for this handle.
    pub(crate) fn node_mode(&self) -> OpenedNodeMode {
        self.handle().node_mode()
    }

    /// Requires delete authority retained by this handle.
    /// # Errors
    ///
    /// Returns access denied when the create/open did not request `DELETE`.
    pub(crate) fn require_delete_access(&self) -> DriverResult<()> {
        self.handle().require_delete_access()
    }

    /// Returns the destination deletion authority of the source handle.
    pub(crate) fn namespace_replacement(&self) -> NamespaceReplacementAccess {
        self.handle().state.namespace_replacement
    }

    /// Returns the namespace deletion lifecycle selected when this handle was created.
    pub(crate) fn create_deletion(&self) -> CreateDeletion {
        self.handle().create_deletion()
    }

    /// Returns `FILE_WRITE_ATTRIBUTES` authority retained when this handle was created.
    pub(crate) fn file_attributes_write_access(&self) -> FileAttributesWriteAccess {
        self.handle().file_attributes_write_access()
    }

    /// Requires the specific ACL or EA grant without elevating ordinary attribute opens.
    /// # Errors
    /// Fails when the selected namespace or direction was not authorized at open.
    pub(crate) fn require_attribute_access(&self, access: AttributeAccess) -> DriverResult<()> {
        self.handle()
            .state
            .metadata_grants
            .require_attribute(access)
    }

    /// Requires the grant captured on this particular open, even for a privileged requestor.
    /// # Errors
    /// Rejects a missing component grant before any security metadata is staged.
    pub(crate) fn require_security_write(
        &self,
        edit: &ext4_security::SecurityEdit,
    ) -> DriverResult<()> {
        self.handle().state.metadata_grants.require(edit)
    }

    /// Requires the handle rights that Windows demands for one descriptor query or change.
    /// # Errors
    /// Rejects a handle that was not opened with every matching control right.
    pub(crate) fn require_descriptor_access(&self, required: u32) -> DriverResult<()> {
        self.handle().state.metadata_grants.require_mask(required)
    }

    /// Selects the regular file whose data stream this handle may write by either data right.
    /// # Errors
    /// Returns access denied unless this is a direct regular-file handle opened with
    /// `FILE_WRITE_DATA` or `FILE_APPEND_DATA`.
    pub(crate) fn data_stream_writer(&self) -> DriverResult<FileNodeId> {
        self.handle().require_data_stream_write_access()?;
        match self.node() {
            NodeId::File(id) => Ok(id),
            NodeId::Directory(_) | NodeId::Symlink(_) => {
                KernelWideInconsistency::file_object_context_corruption().bugcheck()
            }
        }
    }

    /// Requires either data or attribute write rights retained by this exact opened handle.
    /// # Errors
    /// Returns `AccessDenied` without attribute-write or qualifying data-write access. Append-only
    /// file access does not grant the latter.
    pub(crate) fn require_reparse_write_access(&self) -> DriverResult<()> {
        self.handle().require_reparse_write_access()
    }

    /// Requires create-time normalized-name disclosure authority.
    /// # Errors
    /// Returns access denied for a file-id open without traversal permission.
    pub(crate) fn require_normalized_name_access(&self) -> DriverResult<()> {
        self.handle().state.normalized_name_access.require()
    }

    /// Binds this opened link to the exact FILE_OBJECT that may trigger unlink.
    /// # Errors
    /// Rejects unqualified streams, stale allocation identity and target allocation failure.
    pub(crate) fn prepare_posix_deletion(
        &self,
        origin: ext4_core::RetainedLinkIdentity,
        readonly: DeleteReadonlyPolicy,
    ) -> DriverResult<PendingFileDeletion> {
        self.require_delete_access()?;
        let stream = self.file_control_block();
        if self.retained_share() != RetainedShareClass::Stream || stream.is_paging_file() {
            return Err(DriverError::NotSupported);
        }
        if !origin.matches_allocation(self.node(), stream.allocation_generation()) {
            return Err(DriverError::CannotDelete);
        }
        PendingFileDeletion::try_from_retained_disposition(
            &self.location(),
            self.file_object.address(),
            origin,
            readonly,
        )
    }

    /// Requires a node that a committed final unlink has not left to its open handles.
    /// # Errors
    /// Returns delete-pending for namespace work through an unlinked node.
    #[expect(
        unsafe_code,
        reason = "the unlinked-owner rows live in the ledger reached from the FILE_OBJECT's raw FCB pointer"
    )]
    pub(crate) fn require_linked(&self) -> DriverResult<()> {
        let owner = file_control_block_owner(self.fcb);
        // SAFETY: This opened FILE_OBJECT keeps the FCB and its ledger owner live.
        unsafe { owner.as_ref() }.require_linked(self.fcb)
    }

    /// Checks whether ordinary disposition may still change this FILE_OBJECT's original link.
    /// # Errors
    /// Returns DeletePending when a private early unlink belongs to another object or has run.
    pub(crate) fn require_disposition_authority(&self) -> DriverResult<()> {
        self.handle()
            .state
            .location
            .require_disposition_authority(self.file_object.address())
    }

    /// Cancels delete-pending for the selected namespace link.
    #[expect(
        unsafe_code,
        reason = "delete-pending state is cleared through the FCB ledger reached from the FILE_OBJECT's raw context pointer"
    )]
    pub(crate) fn clear_delete_pending(&self) {
        let owner = file_control_block_owner(self.fcb);
        unsafe {
            // SAFETY: This opened FILE_OBJECT keeps the FCB and its ledger owner live.
            owner.as_ref()
        }
        .clear_delete_pending(
            self.fcb,
            &self.handle().state.location,
            self.file_object.address(),
            self.create_deletion(),
        );
    }

    /// Returns deletion state for this handle's selected link, independent of other hard links.
    pub(crate) fn delete_pending(&self) -> bool {
        self.handle().state.location.delete_pending()
    }
    /// Captures link-local deletion and the inode's accepted, unremoved link deletions.
    pub(crate) fn link_deletion_information(&self) -> LinkDeletionInformation {
        LinkDeletionInformation {
            selected_pending: self.delete_pending(),
            pending_links: self.pending_link_count(),
        }
    }
    /// Returns accepted, unremoved link deletions for this inode.
    #[expect(
        unsafe_code,
        reason = "the opened FILE_OBJECT retains its FCB and ledger owner"
    )]
    fn pending_link_count(&self) -> u32 {
        let owner = file_control_block_owner(self.fcb);
        unsafe {
            // SAFETY: This FILE_OBJECT retains the FCB and its immutable ledger owner.
            owner.as_ref()
        }
        .pending_link_count(self.fcb)
    }
    /// Prepares coalescence with an existing destination link before namespace staging.
    /// # Errors
    /// Returns finite reference exhaustion before either link changes.
    pub(crate) fn prepare_link_merge(
        &self,
        target: &OpenedLocation,
        destination: OpenedLocation,
    ) -> DriverResult<PreparedLinkRename> {
        self.handle()
            .state
            .location
            .prepare_merge(target, destination)
    }

    /// Returns the stable FCB address retained by this FILE_OBJECT.
    pub(crate) const fn file_control_block_address(&self) -> NonNull<FileControlBlock> {
        self.fcb
    }

    /// Prepares a shared-link successor without retaining an active IRP or location borrow.
    /// # Errors
    /// Returns reference exhaustion before any namespace write.
    pub(crate) fn prepare_link_rename(
        &self,
        location: OpenedLocation,
    ) -> DriverResult<PreparedLinkRename> {
        self.handle().state.location.prepare_rename(location)
    }

    /// Returns data transfer buffering policy requested for this opened handle.
    pub(crate) fn data_transfer_mode(&self) -> DataTransferMode {
        self.handle().data_transfer_mode()
    }

    /// Observes the policy of this exact handle without changing any other handle on the inode.
    pub(crate) fn timestamp_policy(&self) -> HandleTimestampPolicy {
        self.handle().state.timestamps.policy()
    }

    /// Publishes the committed policy while this active request borrows and retains its CCB.
    pub(crate) fn publish_timestamp_policy(&self, policy: HandleTimestampPolicy) {
        self.handle().state.timestamps.publish(policy);
    }

    /// Returns the synchronous FILE_OBJECT current position.
    /// # Errors
    ///
    /// Returns an error when the handle is asynchronous or its raw position is negative.
    pub(crate) fn current_file_position(&self) -> DriverResult<FileOffset> {
        if !self.has_synchronous_file_position() {
            return Err(DriverError::InvalidParameter);
        }
        let position = self.file_object.current_byte_offset();
        Ok(FileOffset::from_bytes(
            u64::try_from(position).map_err(|_| DriverError::InvalidParameter)?,
        ))
    }

    /// Explicitly replaces the FILE_OBJECT position, including on asynchronous handles.
    /// # Errors
    ///
    /// Returns an error when the position exceeds the signed Windows range.
    pub(crate) fn set_current_file_position(&mut self, position: FileOffset) -> DriverResult<()> {
        self.write_current_file_position(position)
    }

    /// Advances the current position after a successful normal handle I/O operation.
    /// # Errors
    ///
    /// Returns an error when the resulting signed Windows position overflows.
    pub(crate) fn update_current_file_position(
        &mut self,
        kind: DataIoKind,
        start: FileOffset,
        transferred: usize,
    ) -> DriverResult<()> {
        if kind == DataIoKind::Paging || !self.has_synchronous_file_position() {
            return Ok(());
        }
        self.write_current_file_position(start.checked_add_len(transferred)?)
    }

    /// Precomputes a post-I/O cursor update while failures are still harmless.
    /// # Errors
    ///
    /// Returns an error when the transferred range or signed Windows position overflows.
    pub(crate) fn prepare_current_file_position_update(
        &self,
        kind: DataIoKind,
        start: FileOffset,
        transferred: usize,
    ) -> DriverResult<PreparedFilePositionPublication> {
        if kind == DataIoKind::Paging || !self.has_synchronous_file_position() {
            return Ok(PreparedFilePositionPublication::Unchanged);
        }
        let position = start.checked_add_len(transferred)?;
        Ok(PreparedFilePositionPublication::Set {
            file_object: self.file_object(),
            position: i64::try_from(position.bytes()).map_err(|_| DriverError::InvalidParameter)?,
        })
    }

    /// Returns whether this FILE_OBJECT owns a synchronized current-position field.
    fn has_synchronous_file_position(&self) -> bool {
        self.file_object.flags() & wdk_sys::FO_SYNCHRONOUS_IO != 0
    }

    /// Writes a preselected position after signed-range validation.
    /// # Errors
    ///
    /// Returns an error when the position exceeds signed Windows range.
    fn write_current_file_position(&mut self, position: FileOffset) -> DriverResult<()> {
        let position =
            i64::try_from(position.bytes()).map_err(|_| DriverError::InvalidParameter)?;
        self.file_object.write_current_byte_offset(position);
        Ok(())
    }

    /// Enters this handle's synchronous cleanup transition.
    pub(crate) fn begin_cleanup(&self) -> CleanupStart {
        self.handle().state.lifecycle.begin_cleanup()
    }

    /// Records that this handle's cleanup now owns its share removal.
    ///
    /// Cleanup calls this before returning the handle's oplock state to FsRtl, which can resume
    /// an oplock waiter while the share claim is still counted. Such a waiter defers its
    /// namespace decision until the removal instead of treating this handle as open.
    pub(crate) fn begin_cleanup_release(&self) {
        self.handle().state.release.begin();
        begin_file_handle_release(self.fcb);
    }

    /// Returns this exact attached handle's immutable retention contribution.
    pub(crate) fn retained_share(&self) -> RetainedShareClass {
        self.handle().retained_share()
    }

    /// Removes this handle's share claim and selects ready link deletions.
    pub(crate) fn release_share_access_for_cleanup(&self) -> FileCleanupDisposition {
        let state = &self.handle().state;
        release_file_share_access(
            self.fcb,
            self.file_object.address(),
            &state.location,
            state.release.state(),
            state.retained_share,
        )
    }

    /// Publishes lifecycle completion after every cleanup-owned release has finished.
    pub(crate) fn finish_cleanup(&self) {
        self.handle().state.lifecycle.finish_cleanup();
    }

    /// Consumes a cancelled open before the reactor removes its share claim.
    pub(crate) fn finish_cancelled_close(&self) {
        self.handle().state.lifecycle.finish_cancelled_close();
    }

    /// Consumes the unique close authority and clears the header, section, and CCB projections.
    #[expect(
        unsafe_code,
        reason = "the consumed opened capability owns the unique CLOSE context-detachment transition"
    )]
    pub(crate) fn take_node_contexts(self) -> (NonNull<FileControlBlock>, NonNull<OpenedHandle>) {
        let header = unsafe {
            // SAFETY: The consumed CLOSE capability owns only this stream-header detachment slot.
            core::mem::replace(
                &mut (*self.file_object.as_ptr()).FsContext,
                core::ptr::null_mut(),
            )
        };
        let header = NonNull::new(header);
        let sections = unsafe {
            // SAFETY: The same terminal close uniquely detaches its section-storage projection.
            core::mem::replace(
                &mut (*self.file_object.as_ptr()).SectionObjectPointer,
                core::ptr::null_mut(),
            )
        };
        let handle = unsafe {
            // SAFETY: Terminal close uniquely takes release ownership from this CCB slot.
            core::mem::replace(
                &mut (*self.file_object.as_ptr()).FsContext2,
                core::ptr::null_mut(),
            )
        };
        let handle = NonNull::new(handle.cast::<OpenedHandle>());
        let fcb = unsafe {
            // SAFETY: Decode validated the ledger-owned FCB for this consumed FILE_OBJECT.
            self.fcb.as_ref()
        };
        match (header, handle) {
            (Some(header), Some(handle))
                if header == fcb.stream_header()
                    && sections
                        == fcb
                            .stream_section_objects()
                            .unwrap_or_else(|_| {
                                KernelWideInconsistency::file_object_context_corruption().bugcheck()
                            })
                            .as_ptr()
                    && handle == self.handle =>
            {
                (self.fcb, handle)
            }
            _ => KernelWideInconsistency::file_object_context_corruption().bugcheck(),
        }
    }

    /// Returns the decoded file control block.
    #[expect(
        unsafe_code,
        reason = "the FCB is reached through the FILE_OBJECT's raw FsContext header that decode validated"
    )]
    pub(crate) fn file_control_block(&self) -> &FileControlBlock {
        unsafe {
            // SAFETY: `decode` validates the native header and its bound inode owner.
            // The active FILE_OBJECT retains both allocations throughout this borrow.
            self.fcb.as_ref()
        }
    }

    /// Latches notify rejection on the open that issued an accepted directory disposition.
    pub(crate) fn mark_directory_watch_deleted(&self) {
        self.handle()
            .state
            .directory_watch_admission
            .mark_disposition_deleted();
    }

    /// Borrows the exact native watch owner for handle cleanup.
    pub(crate) fn directory_watch(&self) -> Option<&DirectoryWatchOwner> {
        self.handle().state.directory_watch.get()
    }

    /// Returns the decoded per-handle state.
    #[expect(
        unsafe_code,
        reason = "the opened handle is reached through the FILE_OBJECT's raw FsContext2 pointer written by successful create"
    )]
    fn handle(&self) -> &OpenedHandle {
        unsafe {
            // SAFETY: `decode` only constructs this type from a non-null
            // FsContext2 written by successful create and used during the
            // active FILE_OBJECT lifetime.
            self.handle.as_ref()
        }
    }

    /// Checks that the decoded inode and handle describe the same kind of node.
    ///
    /// # Errors
    /// There is no recoverable mismatch. A matching pair returns `Ok(())`; disagreement
    /// is treated as terminal file-object context corruption.
    fn validate_handle_kind(&self) -> DriverResult<()> {
        match (self.node(), self.handle().kind()) {
            (NodeId::File(_), OpenedHandleKind::File { .. })
            | (NodeId::Directory(_), OpenedHandleKind::Directory { .. })
            | (NodeId::Symlink(_), OpenedHandleKind::Symlink) => Ok(()),
            _ => KernelWideInconsistency::file_object_context_corruption().bugcheck(),
        }
    }
}

/// Successfully opened FILE_OBJECT kind selected without reinterpreting context pointers.
#[derive(Debug)]
pub(crate) enum OpenedFileObject<'owner> {
    /// Namespace node backed by an FCB and `OpenedHandle`.
    Node(OpenedObject<'owner>),
    /// Direct mounted-volume handle backed by a VCB and `OpenedVolumeHandle`.
    Volume(OpenedVolume<'owner>),
}

impl<'owner> OpenedFileObject<'owner> {
    /// Selects the quota cursor of the decoded FILE_OBJECT regardless of open kind.
    fn quota_cursor(&self) -> &QuotaCursor {
        match self {
            Self::Node(opened) => &opened.handle().state.quota_cursor,
            Self::Volume(opened) => &opened.handle().quota_cursor,
        }
    }

    /// Returns the inclusive lower bound for the handle's next user quota scan.
    pub(crate) fn quota_position(&self) -> Option<ext4_core::Ext4Uid> {
        self.quota_cursor().position()
    }

    /// Updates the position once the corresponding quota records have been published.
    pub(crate) fn publish_quota_position(&self, next: Option<ext4_core::Ext4Uid>) {
        self.quota_cursor().publish(next);
    }
    /// Shares the CCB lifecycle only while the active IRP retains this context pair.
    fn lifecycle(&self) -> &HandleLifecycle {
        match self {
            Self::Node(opened) => &opened.handle().state.lifecycle,
            Self::Volume(opened) => &opened.handle().lifecycle,
        }
    }

    /// Observes the same atomic gate that publishes cleanup and close.
    pub(crate) fn admission_state(&self) -> HandleLifecycleState {
        self.lifecycle().state()
    }

    /// Dispatch holds the reserved continuation and the live IRP. Once this publishes
    /// the transition, activation and lane installation must not fail.
    /// # Errors
    /// Cleanup on an already released handle returns FileClosed without claiming any resources.
    pub(crate) fn begin_finalization(&self, kind: FinalizationRequest) -> DriverResult<()> {
        let lifecycle = self.lifecycle();
        match kind {
            FinalizationRequest::Cleanup => lifecycle.begin_cleanup_admission()?,
            FinalizationRequest::Close => lifecycle.begin_cancelled_close(),
        }
        Ok(())
    }

    /// Stream whose active share claim a queued terminal request removes. A volume open claims
    /// the volume instead.
    pub(crate) fn removed_share(&self) -> Option<NonNull<FileControlBlock>> {
        match self {
            Self::Node(opened) => Some(opened.file_control_block_address()),
            Self::Volume(_) => None,
        }
    }

    /// Detaches a cleaned handle on the thread that closes it. A cancelled open returns `None`
    /// unchanged, because the reactor must remove its share claim before the Close completes.
    pub(crate) fn detach_cleaned(self) -> Option<ClosedHandle> {
        let file = match &self {
            Self::Node(opened) => opened.file_object,
            Self::Volume(opened) => opened.file_object,
        };
        let plan =
            select_close_release_plan(file.cleanup_complete(), file.close_kind_or_bugcheck())
                .unwrap_or_else(|| {
                    KernelWideInconsistency::file_object_lifecycle_corruption().bugcheck()
                });
        match plan {
            CloseReleasePlan::CancelledOpen => None,
            CloseReleasePlan::CleanedHandle => {
                self.lifecycle().close_cleaned();
                Some(match self {
                    Self::Node(opened) => {
                        let (fcb, handle) = opened.take_node_contexts();
                        ClosedHandle::Node { fcb, handle }
                    }
                    Self::Volume(opened) => {
                        let (volume, handle) = opened.take_volume_contexts();
                        ClosedHandle::Volume { volume, handle }
                    }
                })
            }
        }
    }

    /// Uses the volume-open flag to select the node or direct-volume decoder.
    ///
    /// # Errors
    /// Propagates a missing context pair or a failed native header decode. A partially
    /// published pair is a terminal invariant violation, not an absent open.
    pub(crate) fn decode(file_object: ActiveFileObject<'owner>) -> DriverResult<Self> {
        if file_object.flags() & wdk_sys::FO_VOLUME_OPEN != 0 {
            OpenedVolume::decode(file_object).map(Self::Volume)
        } else {
            OpenedObject::decode(file_object).map(Self::Node)
        }
    }
}

/// Direct user volume open decoded from its typed FILE_OBJECT context pair.
#[derive(Debug)]
pub(crate) struct OpenedVolume<'owner> {
    /// Live direct-volume FILE_OBJECT.
    file_object: ActiveFileObject<'owner>,
    /// Mounted VCB decoded from the advanced header's bound owner identity.
    volume: NonNull<VolumeControlBlock>,
    /// Per-handle lifecycle stored in `FsContext2`.
    handle: NonNull<OpenedVolumeHandle>,
}

impl<'owner> OpenedVolume<'owner> {
    /// Requires the data-write right retained by this direct-volume handle's create check.
    /// # Errors
    /// Returns access denied for metadata-only or read-only volume handles.
    pub(crate) fn require_data_write(&self) -> DriverResult<()> {
        self.handle()
            .raw_access
            .require(RawVolumeOperationKind::Write)
    }

    /// Lower-device control authority fixed in the native volume header at mount publication.
    /// # Errors
    ///
    /// Returns an invariant failure when the bound native control route is absent.
    #[expect(
        unsafe_code,
        reason = "the active FILE_OBJECT retains its immutable native volume control route until CLOSE"
    )]
    pub(crate) fn control_device(&self) -> DriverResult<KernelDevice> {
        let header = NonNull::new(self.file_object.stream_header())
            .ok_or(DriverError::InternalInvariantViolation)?;
        unsafe {
            // SAFETY: Decode validated this header. FILE_OBJECT retains it and its mount target.
            VolumeStream::decode_volume_control_device(header)
        }
    }
    /// Recovers the mounted volume and its handle from a direct-volume file object.
    /// A partial context pair or mismatched section storage is a terminal invariant violation.
    ///
    /// # Errors
    /// Rejects objects without the volume-open flag and opens with neither context. Propagates
    /// failure to decode the volume owner or the header's section storage.
    #[expect(
        unsafe_code,
        reason = "the active volume FILE_OBJECT retains its driver-published native header and owner"
    )]
    pub(crate) fn decode(file_object: ActiveFileObject<'owner>) -> DriverResult<Self> {
        if file_object.flags() & wdk_sys::FO_VOLUME_OPEN == 0 {
            return Err(DriverError::ObjectTypeMismatch);
        }
        let header = NonNull::new(file_object.stream_header());
        let handle = NonNull::new(file_object.handle_context().cast::<OpenedVolumeHandle>());
        let (header, handle) = match (header, handle) {
            (Some(header), Some(handle)) => (header, handle),
            (None, None) => return Err(DriverError::InvalidParameter),
            (Some(_), None) | (None, Some(_)) => {
                KernelWideInconsistency::file_object_context_corruption().bugcheck();
            }
        };
        let volume = unsafe {
            // SAFETY: The active volume FILE_OBJECT retains the native header and its VCB owner.
            VolumeStream::decode_owner(header)?
        };
        let sections = unsafe {
            // SAFETY: The same FILE_OBJECT lease retains the header's embedded section storage.
            StreamContext::decode_section_objects(header)?
        };
        if file_object.section_objects() != sections.as_ptr() {
            KernelWideInconsistency::file_object_context_corruption().bugcheck();
        }
        Ok(Self {
            file_object,
            volume,
            handle,
        })
    }

    /// Returns the mounted VCB identified by this volume handle.
    pub(crate) const fn volume(&self) -> NonNull<VolumeControlBlock> {
        self.volume
    }

    /// Returns the kernel FILE_OBJECT identity whose share claim is recorded.
    pub(crate) const fn file_object(&self) -> KernelFileObject {
        self.file_object.address()
    }

    /// Expands this handle's raw bound to the lower partition without granting data access.
    #[expect(
        unsafe_code,
        reason = "the mounted actor exclusively mutates the live CCB retained by this FILE_OBJECT"
    )]
    pub(crate) fn allow_partition_extent(&mut self) {
        unsafe {
            // SAFETY: Actor serialization excludes another operation mutating this live CCB.
            self.handle.as_mut()
        }
        .allow_partition_extent();
    }

    /// Captures the stable identities retained by this pending raw data IRP.
    pub(crate) const fn raw_target(&self) -> RawVolumeTarget {
        RawVolumeTarget {
            volume: self.volume,
            owner: self.file_object.address(),
            handle: self.handle,
        }
    }

    /// Reads the synchronous FILE_OBJECT byte position for raw current-position requests.
    /// # Errors
    ///
    /// Returns invalid-parameter if external state supplied a negative position.
    pub(crate) fn current_file_position(&self) -> DriverResult<FileOffset> {
        if self.file_object.flags() & wdk_sys::FO_SYNCHRONOUS_IO == 0 {
            return Err(DriverError::InvalidParameter);
        }
        let position = self.file_object.current_byte_offset();
        let bytes = u64::try_from(position).map_err(|_| DriverError::InvalidParameter)?;
        Ok(FileOffset::from_bytes(bytes))
    }

    /// Prevalidates the synchronous raw handle position before lower I/O can change storage.
    /// # Errors
    ///
    /// Returns invalid-parameter if the resulting position exceeds Windows' signed offset domain.
    pub(crate) fn prepare_current_file_position_update(
        &self,
        start: FileOffset,
        transferred: usize,
    ) -> DriverResult<PreparedFilePositionPublication> {
        if self.file_object.flags() & wdk_sys::FO_SYNCHRONOUS_IO == 0 {
            return Ok(PreparedFilePositionPublication::Unchanged);
        }
        let position = start.checked_add_len(transferred)?;
        let signed = i64::try_from(position.bytes()).map_err(|_| DriverError::InvalidParameter)?;
        Ok(PreparedFilePositionPublication::Set {
            file_object: self.file_object(),
            position: signed,
        })
    }

    /// Keeps the CCB borrow inside the lifetime of this decoded volume open.
    #[expect(
        unsafe_code,
        reason = "the active volume FILE_OBJECT pins its decoded FsContext2 until context detachment"
    )]
    fn handle(&self) -> &OpenedVolumeHandle {
        unsafe {
            // SAFETY: Volume decode checked the context pair. Detachment consumes the open
            // and actor serialization excludes concurrent mutation during this shared borrow.
            self.handle.as_ref()
        }
    }

    /// Begins this handle's idempotent cleanup transition.
    pub(crate) fn begin_cleanup(&self) -> CleanupStart {
        self.handle().lifecycle.begin_cleanup()
    }

    /// Publishes completion after its share claim has been removed.
    pub(crate) fn finish_cleanup(&self) {
        self.handle().lifecycle.finish_cleanup();
    }

    /// Consumes a cancelled open before the reactor removes its share claim.
    pub(crate) fn finish_cancelled_close(&self) {
        self.handle().lifecycle.finish_cancelled_close();
    }

    /// Consumes the unique close authority and clears the volume stream and CCB projections.
    #[expect(
        unsafe_code,
        reason = "the consumed volume capability owns the unique CLOSE context-detachment transition"
    )]
    pub(crate) fn take_volume_contexts(
        self,
    ) -> (NonNull<VolumeControlBlock>, NonNull<OpenedVolumeHandle>) {
        let header = unsafe {
            // SAFETY: The consumed volume CLOSE capability owns this stream-header slot.
            core::mem::replace(
                &mut (*self.file_object.as_ptr()).FsContext,
                core::ptr::null_mut(),
            )
        };
        let header = NonNull::new(header);
        let sections = unsafe {
            // SAFETY: Terminal volume close uniquely detaches its section-storage projection.
            core::mem::replace(
                &mut (*self.file_object.as_ptr()).SectionObjectPointer,
                core::ptr::null_mut(),
            )
        };
        let handle = unsafe {
            // SAFETY: Terminal volume close uniquely takes release ownership from this CCB slot.
            core::mem::replace(
                &mut (*self.file_object.as_ptr()).FsContext2,
                core::ptr::null_mut(),
            )
        };
        let handle = NonNull::new(handle.cast::<OpenedVolumeHandle>());
        let volume = unsafe {
            // SAFETY: Decode validated the mounted VCB for this consumed FILE_OBJECT.
            self.volume.as_ref()
        };
        match (header, handle) {
            (Some(header), Some(handle))
                if header == volume.stream_header()
                    && sections
                        == volume
                            .stream_section_objects()
                            .unwrap_or_else(|_| {
                                KernelWideInconsistency::file_object_context_corruption().bugcheck()
                            })
                            .as_ptr()
                    && handle == self.handle =>
            {
                (self.volume, handle)
            }
            _ => KernelWideInconsistency::file_object_context_corruption().bugcheck(),
        }
    }
}

#[derive(Debug)]
/// Opened regular file decoded from a FILE_OBJECT context pair.
pub(crate) struct OpenedRegularFile<'owner> {
    /// Opened object context validated as a regular file.
    opened: OpenedObject<'owner>,
    /// Typed file node identity.
    id: FileNodeId,
}

impl<'owner> OpenedRegularFile<'owner> {
    /// Decodes an opened FILE_OBJECT and requires a regular-file node.
    ///
    /// # Errors
    /// Propagates open-context failures. A non-file node returns `WrongInodeKind`; even a regular
    /// file returns `NotSupported` when opened as a reparse point.
    pub(crate) fn decode(file_object: ActiveFileObject<'owner>) -> DriverResult<Self> {
        let opened = OpenedObject::decode(file_object)?;
        let NodeId::File(id) = opened.node() else {
            return Err(DriverError::from(ext4_core::Error::WrongInodeKind));
        };
        if opened.node_mode() == OpenedNodeMode::ReparsePoint {
            return Err(DriverError::NotSupported);
        }
        Ok(Self { opened, id })
    }

    /// Returns the typed regular-file identity.
    pub(crate) const fn id(&self) -> FileNodeId {
        self.id
    }

    /// Both identities stay live under the calling IRP while the ledger lock is released.
    pub(super) fn cache_identity(&self) -> (ActiveFileObject<'_>, &FileControlBlock) {
        (self.opened.file_object, self.file_control_block())
    }

    /// Returns the shared FCB that owns this regular file's byte-range locks.
    pub(crate) fn file_control_block(&self) -> &FileControlBlock {
        self.opened.file_control_block()
    }

    /// Returns the typed kernel FILE_OBJECT for FsRtl ownership checks.
    pub(crate) const fn file_object(&self) -> KernelFileObject {
        self.opened.file_object()
    }

    /// Returns regular-file write authority fixed at create time.
    pub(crate) fn write_access(&self) -> RegularFileWriteAccess {
        self.opened
            .handle()
            .regular_file_write_access()
            .unwrap_or_else(|| KernelWideInconsistency::file_object_context_corruption().bugcheck())
    }

    /// Returns SeManageVolumePrivilege retained from this exact handle's initial open.
    pub(crate) fn valid_data_length_access(&self) -> ValidDataLengthAccess {
        match self.opened.handle().kind() {
            OpenedHandleKind::File {
                valid_data_length, ..
            } => *valid_data_length,
            OpenedHandleKind::Directory { .. } | OpenedHandleKind::Symlink => {
                KernelWideInconsistency::file_object_context_corruption().bugcheck()
            }
        }
    }

    /// Returns the synchronous per-handle file position.
    /// # Errors
    ///
    /// Returns an error when the handle is asynchronous or its position is invalid.
    pub(crate) fn current_file_position(&self) -> DriverResult<FileOffset> {
        self.opened.current_file_position()
    }

    /// Advances the current position after successful normal file I/O.
    /// # Errors
    ///
    /// Returns an error when the resulting signed Windows position overflows.
    pub(crate) fn update_current_file_position(
        &mut self,
        kind: DataIoKind,
        start: FileOffset,
        transferred: usize,
    ) -> DriverResult<()> {
        self.opened
            .update_current_file_position(kind, start, transferred)
    }

    /// Precomputes an infallible post-I/O position publication.
    /// # Errors
    ///
    /// Returns an error when the transferred range or signed Windows position overflows.
    pub(crate) fn prepare_current_file_position_update(
        &self,
        kind: DataIoKind,
        start: FileOffset,
        transferred: usize,
    ) -> DriverResult<PreparedFilePositionPublication> {
        self.opened
            .prepare_current_file_position_update(kind, start, transferred)
    }

    /// Observes automatic timestamp policy for this exact regular-file handle.
    pub(crate) fn timestamp_policy(&self) -> HandleTimestampPolicy {
        self.opened.timestamp_policy()
    }

    /// Returns data transfer buffering policy requested for this regular-file handle.
    pub(crate) fn data_transfer_mode(&self) -> DataTransferMode {
        self.opened.data_transfer_mode()
    }
}

#[derive(Debug)]
/// Opened directory decoded from a FILE_OBJECT context pair.
pub(crate) struct OpenedDirectory<'owner> {
    /// Opened object context validated as a directory.
    opened: OpenedObject<'owner>,
    /// Typed directory node identity.
    id: DirectoryNodeId,
    /// Search expression and published position stored in the directory handle variant.
    search: NonNull<DirectorySearch>,
}

impl<'owner> OpenedDirectory<'owner> {
    /// Decodes an opened FILE_OBJECT and requires a directory node.
    ///
    /// # Errors
    /// Propagates open-context failures. A non-directory returns `WrongInodeKind`, a reparse-point
    /// open returns `NotSupported`, and missing search state returns `InvalidParameter`.
    pub(crate) fn decode(file_object: ActiveFileObject<'owner>) -> DriverResult<Self> {
        let opened = OpenedObject::decode(file_object)?;
        let NodeId::Directory(id) = opened.node() else {
            return Err(DriverError::from(ext4_core::Error::WrongInodeKind));
        };
        if opened.node_mode() == OpenedNodeMode::ReparsePoint {
            return Err(DriverError::NotSupported);
        }
        let Some(search) = opened.handle().directory_search() else {
            return Err(DriverError::InvalidParameter);
        };
        Ok(Self { opened, id, search })
    }

    /// Returns the typed directory identity.
    pub(crate) const fn id(&self) -> DirectoryNodeId {
        self.id
    }

    /// Acquires the same pinned owner for every watch on this directory open.
    /// # Errors
    /// Returns delete-pending for this open, or allocation/reference exhaustion before handoff.
    pub(crate) fn acquire_directory_watch(&self) -> DriverResult<DirectoryWatchOwner> {
        self.opened.handle().state.acquire_directory_watch(self.id)
    }

    /// Returns the mounted VCB pointer owning this opened directory.
    pub(crate) fn volume(&self) -> NonNull<VolumeControlBlock> {
        self.opened.volume()
    }

    /// Returns shared search state whose transitions are serialized by the FILE_OBJECT lane.
    #[expect(
        unsafe_code,
        reason = "the active FILE_OBJECT retains the shared directory search allocation"
    )]
    pub(crate) fn search(&self) -> &DirectorySearch {
        unsafe {
            // SAFETY: Decode validated this live directory allocation. Its continuation uses
            // RefCell, and every access remains on the owning device reactor.
            self.search.as_ref()
        }
    }
}

/// Releases one FILE_OBJECT reference to a VCB-owned FCB.
#[expect(
    unsafe_code,
    reason = "releases an FCB reference through its owning ledger, reached from the raw FCB pointer"
)]
pub(crate) fn release_file_control_block(fcb: NonNull<FileControlBlock>) {
    let owner = file_control_block_owner(fcb);
    let owner = unsafe {
        // SAFETY: The live FCB reference is owned by this ledger until `close` returns.
        owner.as_ref()
    };
    owner.close(fcb);
}

/// Releases one FILE_OBJECT's share claim while retaining its FCB reference until close.
#[expect(
    unsafe_code,
    reason = "removes native share access through the ledger reached from the retained raw FCB pointer"
)]
fn release_file_share_access(
    fcb: NonNull<FileControlBlock>,
    file_object: KernelFileObject,
    location: &OpenedLocationLease,
    release: HandleRelease,
    retained_share: RetainedShareClass,
) -> FileCleanupDisposition {
    let owner = file_control_block_owner(fcb);
    let owner = unsafe {
        // SAFETY: The retained FCB reference keeps its owner ledger live for cleanup.
        owner.as_ref()
    };
    owner.release_share_access(fcb, file_object, location, release, retained_share)
}

/// Records one handle's cleanup-owned share removal on its retained FCB.
#[expect(
    unsafe_code,
    reason = "updates share accounting through the ledger reached from the retained raw FCB pointer"
)]
fn begin_file_handle_release(fcb: NonNull<FileControlBlock>) {
    let owner = file_control_block_owner(fcb);
    let owner = unsafe {
        // SAFETY: The cleanup FILE_OBJECT retains its FCB and therefore its owner ledger.
        owner.as_ref()
    };
    owner.begin_handle_release(fcb);
}

/// Aborts one exact final-cleanup deletion before any lower effect became uncertain.
#[expect(
    unsafe_code,
    reason = "the cleanup plan retains the FCB and its owning ledger until this transition returns"
)]
pub(crate) fn abort_cleanup_file_delete(
    fcb: NonNull<FileControlBlock>,
    target: NonNull<FileDeleteTarget>,
) {
    let owner = file_control_block_owner(fcb);
    let owner = unsafe {
        // SAFETY: The cleanup plan retains this FCB and therefore its immutable ledger owner.
        owner.as_ref()
    };
    owner.abort_cleanup_delete(fcb, target);
}

/// Rolls back a pre-attachment FCB reference and its recorded share claim.
#[expect(
    unsafe_code,
    reason = "rolls back an unpublished FCB through its owning ledger, reached from the raw FCB pointer"
)]
pub(crate) fn abandon_file_control_block(
    fcb: NonNull<FileControlBlock>,
    file_object: KernelFileObject,
    link: &LinkLease,
) {
    let owner = file_control_block_owner(fcb);
    let owner = unsafe {
        // SAFETY: The unpublished FCB remains owned by this ledger until rollback returns.
        owner.as_ref()
    };
    owner.release_share_access_and_reference(
        fcb,
        file_object,
        RetainedShareClass::LinkedOnly,
        link,
    );
}

/// Atomically releases a cancelled open's active share claim and final FCB reference.
#[expect(
    unsafe_code,
    reason = "releases a cancelled create's FCB through its owning ledger, reached from the raw FCB pointer"
)]
pub(crate) fn release_cancelled_file_control_block(
    fcb: NonNull<FileControlBlock>,
    file_object: KernelFileObject,
    handle: &OpenedHandle,
) {
    let owner = file_control_block_owner(fcb);
    let owner = unsafe {
        // SAFETY: The cancelled FILE_OBJECT retains its FCB and owner until close consumes both.
        owner.as_ref()
    };
    owner.release_share_access_and_reference(
        fcb,
        file_object,
        handle.retained_share(),
        handle.state.location.link(),
    );
}

/// Returns the ledger pointer stored immutably in one live FCB.
#[expect(
    unsafe_code,
    reason = "the owning ledger is recovered from the raw FCB pointer that every caller's live reference keeps valid"
)]
fn file_control_block_owner(fcb: NonNull<FileControlBlock>) -> NonNull<FileControlBlockLedger> {
    unsafe {
        // SAFETY: All callers hold one live FILE_OBJECT or pre-attachment reference to this FCB.
        fcb.as_ref().owner()
    }
}

/// Final unload notification after every control and mounted device has retired.
///
/// Device deletion is a prerequisite for this callback, not work that can be deferred to it.
/// Control retirement belongs to prepare-unload; mounted-device retirement belongs to
/// dismount/last-close. The I/O Manager may still list delete-pending devices here, so the
/// closed empty mounted-volume census, which prepare-unload requires, is the checked invariant.
/// Operational tracing is unregistered only after every volume, stream, and copied event-write
/// capability has retired.
///
/// # Safety
/// The I/O Manager must invoke this as the registered unload routine for its live driver object.
#[expect(
    unsafe_code,
    reason = "the retained driver pointer is checked at unload; the closed mounted-volume census, not the native device list, establishes retirement"
)]
pub(crate) unsafe extern "C" fn driver_unload(driver: PDRIVER_OBJECT) {
    let driver = unsafe {
        // SAFETY: The I/O Manager retains its driver object during this callback.
        driver.as_ref()
    }
    .unwrap_or_else(|| KernelWideInconsistency::driver_device_teardown_corruption().bugcheck());
    let _driver = driver;
    if !MOUNTED_VOLUMES.retired_for_unload() {
        KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
    }
    crate::kernel::operational_trace::unregister_published();
    #[cfg(not(test))]
    crate::GLOBAL_ALLOCATOR.drain();
}

/// Decodes the immutable device kind independently of the actor's lifetime.
/// # Errors
///
/// Returns an invariant error when driver-owned extension storage is absent or has an unknown tag.
#[expect(
    unsafe_code,
    reason = "the active dispatch or lifecycle callback retains this device"
)]
pub(crate) fn driver_device_kind(device: KernelDevice) -> DriverResult<DriverDeviceKind> {
    let header = unsafe {
        // SAFETY: The caller's live KernelDevice retains this driver's extension during decoding.
        DeviceExtensionHeader::from_device(device)?
    };
    DriverDeviceKind::decode(header.kind)
}

/// Admits an actor request only while the containing device owns a live reactor.
///
/// The header remains readable for a delete-pending device after actor destruction; its closed
/// gate rejects late requests without ever reconstructing a reference to the destroyed actor.
#[expect(
    unsafe_code,
    reason = "the received IRP retains its target extension during admission"
)]
pub(crate) fn queue_device_request(
    received: ReceivedIrp,
    entry: impl Into<RequestEntry>,
) -> wdk_sys::NTSTATUS {
    let header = match unsafe {
        // SAFETY: The received IRP and active dispatch retain this driver-owned device.
        DeviceExtensionHeader::from_device(received.device())
    } {
        Ok(header) => header,
        Err(error) => return received.complete_result(Err(error)),
    };
    match header.with_reactor(received, |received, reactor| {
        reactor.receive(received, entry)
    }) {
        Ok(status) => status,
        Err(received) => received.complete_result(Err(DriverError::InvalidDeviceRequest)),
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod paging_deletion_tests {
    use super::*;

    #[test]
    fn kernel_paging_cleanup_retains_the_original_disposition_authority() {
        for (access, expected) in [
            (DeleteAccess::Denied, Err(DriverError::AccessDenied)),
            (DeleteAccess::Granted, Ok(())),
        ] {
            let deletion = HandleDeletion::from_create(
                CreateDeletion::KernelPagingDeleteOnClose,
                access,
                FileAttributesWriteAccess::Denied,
            );
            assert!(deletion.is_ok());
            if let Ok(deletion) = deletion {
                assert_eq!(
                    deletion.create_deletion(),
                    CreateDeletion::KernelPagingDeleteOnClose
                );
                assert_eq!(deletion.require_delete_access(), expected);
            }
        }
    }
}
