//! Cached, direct, and windowed file-data transfer protocols.

use super::*;
use crate::{
    irp::{DataCachePolicy, NativeAdmissionBudget, PassiveWork},
    kernel::{
        cache_transfer::{CACHE_PAGE_BYTES, adds_cache_page},
        stream::AppendWindow,
    },
    state::{
        DataTransferMode, FileObjectCacheLease, KernelDevice, NoIntermediateTransfer,
        RegularFileBacking,
    },
};

/// Maximum requestor data bytes copied through driver-owned memory at one time.
const MAX_DATA_TRANSFER_WINDOW_BYTES: usize = 65_536;

/// Selects the operation's buffering contract without changing its handle policy.
/// # Errors
/// Returns invalid geometry when a request-local noncached operation cannot be represented.
fn transfer_mode(
    mode: DataTransferMode,
    cache: DataCachePolicy,
    device: KernelDevice,
) -> DriverResult<DataTransferMode> {
    match (mode, cache) {
        (DataTransferMode::Cached, DataCachePolicy::NonCached) => Ok(DataTransferMode::Direct(
            NoIntermediateTransfer::from_device(device)?,
        )),
        _ => Ok(mode),
    }
}

/// Bounds an ordinary read and distinguishes EOF from a zero-length request.
/// # Errors
/// Returns end-of-file when a nonempty ordinary read begins at or beyond EOF.
fn ordinary_read_length(start: FileOffset, requested: usize, eof: u64) -> DriverResult<usize> {
    if requested != 0 && start.bytes() >= eof {
        return Err(DriverError::EndOfFile);
    }
    Ok(paging_write_length(start, requested, eof))
}

/// Interprets a nonempty handle read after the core clips the transfer to EOF.
/// # Errors
///
/// Returns EOF on a zero-byte result. A zero-length request and paging completion use
/// their independent success paths.
pub(crate) fn require_handle_read_progress(transferred: usize) -> DriverResult<()> {
    if transferred == 0 {
        return Err(DriverError::EndOfFile);
    }
    Ok(())
}

/// Paging transfer padding has no authority to extend the file's logical EOF.
fn paging_write_length(start: FileOffset, requested: usize, eof: u64) -> usize {
    core::cmp::min(
        requested,
        usize::try_from(eof.saturating_sub(start.bytes())).unwrap_or(usize::MAX),
    )
}

/// Data-stream authority selected before an operation can outlive current FILE_OBJECT decoding.
#[derive(Debug)]
pub(crate) enum RegularFileDataAuthority {
    /// Ordinary I/O remains authorized and serialized by its live handle lane.
    Handle,
    /// Paging I/O owns an FCB ledger lease independent of handle-local cleanup state.
    Paging(PagingStreamLease),
}

impl RegularFileDataAuthority {
    /// Reports whether this request owns cleanup-independent paging stream authority.
    pub(crate) const fn is_paging(&self) -> bool {
        matches!(self, Self::Paging(_))
    }
}

/// Cache work selected for one admitted regular-file read.
#[derive(Debug)]
pub(crate) enum ReadCachePlan {
    /// Cached bytes will complete the request after worker return.
    Cached {
        /// Retained stream selected before transferring the IRP to its worker.
        file_object: FileObjectCacheLease,
        /// Signed range start passed to the Cache Manager.
        offset: i64,
        /// Range start used for synchronous cursor publication.
        start: FileOffset,
        /// Maximum worker transfer validated before submission.
        requested: usize,
    },
    /// A direct handle must first flush and purge any shared cached state.
    PurgeBeforeDirect(PassiveWork),
    /// Paging I/O or a handle with an already coherent stream can proceed directly.
    Direct,
}

/// Cache work selected for one admitted regular-file write.
#[derive(Debug)]
pub(crate) enum WriteCachePlan {
    /// A within-EOF write will complete when Cache Manager accepts every byte.
    Cached {
        /// Retained stream selected before transferring the IRP to its worker.
        file_object: FileObjectCacheLease,
        /// Signed range start passed to the Cache Manager.
        offset: i64,
        /// Exact validated transfer prefix.
        length: usize,
        /// Infallible cursor and byte-count publication prepared before cache acceptance.
        publication: PreparedWritePublication,
    },
    /// The mutation only extends the file. The cache receives the bytes after its publication.
    CachedGrowth,
    /// The Cache Manager refused a small extension. The request asks again after a delay.
    AwaitCache,
    /// Direct, write-through or uncacheable extending I/O first establishes cache coherency.
    PurgeBeforeDirect(PassiveWork),
    /// Paging writeback or a coherent handle can enter the journal path directly.
    Direct,
}

/// How the bytes of one write reach its file, selected before each resolution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WriteRoute {
    /// The resolved mutation carries the bytes.
    Staged,
    /// The mutation extends the file over unwritten storage. The bytes follow through the cache.
    CachedGrowth,
    /// This request already published its extension, but the cache did not take the bytes. They
    /// still belong at this offset, wherever the end of file has moved since.
    Extended(FileOffset),
}

impl WriteRoute {
    /// Replaces a request-relative start once an earlier attempt has fixed it.
    const fn bind_start(self, selected: SelectedWriteStart) -> SelectedWriteStart {
        match self {
            Self::Staged | Self::CachedGrowth => selected,
            Self::Extended(start) => SelectedWriteStart::Absolute(start),
        }
    }

    /// Records whether the next resolution stages the bytes, keeping an already fixed start.
    pub(crate) const fn replan(self, growth: bool) -> Self {
        match self {
            Self::Extended(_) => self,
            Self::Staged | Self::CachedGrowth if growth => Self::CachedGrowth,
            Self::Staged | Self::CachedGrowth => Self::Staged,
        }
    }
}

/// Bytes that a longer write must not leave in the cache. At this size one device transfer costs
/// less than a second copy, and the Cache Manager's dirty-page budget stays free for writes that
/// profit from it.
const CACHED_GROWTH_LIMIT: usize = 1 << 20;

/// Answer to a handle write that could extend its file through the cache.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GrowthAdmission {
    /// The cache takes the bytes once the extension is published.
    Accepted,
    /// The cache should take them, but not before it has written back other data.
    Deferred,
    /// The journaled path takes them now.
    Declined,
}

impl GrowthAdmission {
    /// Decides one attempt. `accepts` asks the Cache Manager and learns whether it refused this
    /// request before.
    ///
    /// The journaled path writes whole blocks, so a stream of writes below one page would write
    /// each block again and again. Such a write waits, as a refused write inside the file does.
    /// A longer one makes progress on the device at once. So does a write that has used up its
    /// budget, because the journaled path does not depend on the Cache Manager.
    fn decide(
        adds_page: bool,
        length: u32,
        budget: &mut NativeAdmissionBudget,
        accepts: impl FnOnce(bool) -> bool,
    ) -> Self {
        if !adds_page || accepts(budget.retrying()) {
            Self::Accepted
        } else if length < CACHE_PAGE_BYTES && budget.defer().is_ok() {
            Self::Deferred
        } else {
            Self::Declined
        }
    }
}

/// Whether this handle write may extend its file first and let the cache take the bytes later.
///
/// Writeback can split an unwritten extent and allocate an extent block for it. Internal quotas
/// charge that block, and an already acknowledged write could no longer report a refusal. A file
/// without a name keeps its private inode postimage, which has no separate extension step.
/// # Errors
/// Returns a malformed stream identity.
fn permits_cached_growth(
    opened: &OpenedRegularFile<'_>,
    length: usize,
    access: &MountedVolumeAccess<'_>,
) -> DriverResult<bool> {
    Ok(length != 0
        && length < CACHED_GROWTH_LIMIT
        && !access.mounted_profile().has_internal_quotas()
        && !opened.file_control_block().is_paging_file()
        && !matches!(
            access.regular_file_backing(opened.file_control_block())?,
            RegularFileBacking::Retained(_)
        ))
}

/// Captures the exact stream authority required by one regular-file data IRP.
/// # Errors
///
/// Returns an error when paging stream identity cannot be retained independently from the CCB.
pub(crate) fn prepare_regular_file_data_authority(
    mut request: PendingIrpLease<'_>,
    operations: &MountedVolumeAccess<'_>,
) -> DriverResult<RegularFileDataAuthority> {
    request.with_active(|active| match active.data_io_kind() {
        DataIoKind::Handle => Ok(RegularFileDataAuthority::Handle),
        DataIoKind::Paging => {
            let file_object = active.current_stack()?.file_object()?;
            operations
                .acquire_paging_stream_lease(file_object)
                .map(RegularFileDataAuthority::Paging)
        }
    })
}

/// Selects cached read completion or a coherency purge before the direct path.
/// # Errors
///
/// Returns a range, mapping, byte-lock, stream-lease, or FILE_OBJECT failure before worker
/// submission.
pub(crate) fn prepare_read_cache_plan(
    mut request: PendingIrpLease<'_>,
    authority: &RegularFileDataAuthority,
    access: &MountedVolumeAccess<'_>,
) -> DriverResult<ReadCachePlan> {
    if matches!(authority, RegularFileDataAuthority::Paging(_)) {
        return Ok(ReadCachePlan::Direct);
    }
    let stack = request.prepared_read()?.stack();
    let cache_policy = request.prepared_read()?.cache_policy();
    request.with_active(|active| {
        if active.data_io_kind() != DataIoKind::Handle {
            return Err(DriverError::InternalInvariantViolation);
        }
        let file_object = active.current_stack()?.file_object()?;
        let opened = OpenedRegularFile::decode(file_object)?;
        let range = ResolvedFileRange::new(
            resolve_read_start(&opened, DataIoKind::Handle, stack.starting_point())?,
            stack.length().as_usize(),
        )?;
        let mode = transfer_mode(opened.data_transfer_mode(), cache_policy, active.device())?;
        if matches!(mode, DataTransferMode::Direct(_)) {
            return Ok(match access.prepare_direct_purge(&opened)? {
                Some(stream) => ReadCachePlan::PurgeBeforeDirect(PassiveWork::purge(
                    stream,
                    active.purge_failure_policy()?,
                )),
                None => ReadCachePlan::Direct,
            });
        }
        if !stack.length().is_empty()
            && !opened.file_control_block().permits_byte_range_read(
                active.requestor_process()?,
                opened.file_object(),
                range.start(),
                range.length(),
                stack.key(),
            )?
        {
            return Err(DriverError::FileLockConflict);
        }
        let eof = u64::try_from(opened.file_control_block().stream_sizes()?.file_size())
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        let requested = ordinary_read_length(range.start(), range.length(), eof)?;
        let offset =
            i64::try_from(range.start().bytes()).map_err(|_| DriverError::InvalidParameter)?;
        let file_cache = access.acquire_file_object_cache_lease(file_object)?;
        Ok(ReadCachePlan::Cached {
            file_object: file_cache,
            offset,
            start: range.start(),
            requested,
        })
    })
}

/// Publishes a successful cached read after the worker has released every Cc resource.
/// # Errors
///
/// Propagates the worker failure and rejects a transfer larger than requested. Reading
/// or decoding the retained file object and preparing its position update can also fail.
pub(crate) fn finish_cached_read(
    mut request: PendingIrpLease<'_>,
    start: FileOffset,
    requested: usize,
    result: DriverResult<usize>,
) -> DriverResult<IrpCompletion> {
    let transferred = result?;
    if transferred > requested {
        return Err(DriverError::InternalInvariantViolation);
    }
    let publication = request.with_active(|active| {
        let file_object = active.current_stack()?.file_object()?;
        OpenedRegularFile::decode(file_object)?.prepare_current_file_position_update(
            DataIoKind::Handle,
            start,
            transferred,
        )
    })?;
    publication.publish();
    IrpCompletion::from_usize(transferred)
}

/// Selects cached acceptance or a coherency purge before the journaled write path.
///
/// `admission` counts the refusals that the logical request has already waited out.
/// # Errors
///
/// Returns an access, range, buffer, byte-lock, stream-size, or stream-lease failure before any
/// Cache Manager effect is submitted.
pub(crate) fn prepare_write_cache_plan(
    mut request: PendingIrpLease<'_>,
    authority: &RegularFileDataAuthority,
    route: WriteRoute,
    admission: &mut NativeAdmissionBudget,
    access: &MountedVolumeAccess<'_>,
) -> DriverResult<WriteCachePlan> {
    if matches!(authority, RegularFileDataAuthority::Paging(_)) {
        return Ok(WriteCachePlan::Direct);
    }
    let prepared = request.prepared_write()?;
    let cache_policy = prepared.cache_policy();
    let stack = prepared.stack();
    let input = prepared.input_address();
    request.with_active(|active| {
        if active.data_io_kind() != DataIoKind::Handle {
            return Err(DriverError::InternalInvariantViolation);
        }
        let file_object = active.current_stack()?.file_object()?;
        let opened = OpenedRegularFile::decode(file_object)?;
        let selected = route.bind_start(select_write_start(
            opened.write_access(),
            DataIoKind::Handle,
            stack.starting_point(),
        )?);
        let eof = u64::try_from(opened.file_control_block().stream_sizes()?.file_size())
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        let start = match selected {
            SelectedWriteStart::Absolute(start) => start,
            SelectedWriteStart::CurrentFilePosition => opened.current_file_position()?,
            SelectedWriteStart::EndOfFile => FileOffset::from_bytes(eof),
        };
        let range = ResolvedFileRange::new(start, stack.length().as_usize())?;
        let mode = transfer_mode(opened.data_transfer_mode(), cache_policy, active.device())?;
        mode.validate_range(range.start().bytes(), range.length())?;
        if !stack.length().is_empty() {
            mode.validate_buffer(input.ok_or(DriverError::InternalInvariantViolation)?)?;
            if !opened.file_control_block().permits_byte_range_write(
                active.requestor_process()?,
                opened.file_object(),
                range.start(),
                range.length(),
                stack.key(),
            )? {
                return Err(DriverError::FileLockConflict);
            }
        }
        let end = range.start().checked_add_len(range.length())?.bytes();
        let write_through = file_object.flags() & wdk_sys::FO_WRITE_THROUGH != 0;
        let cacheable = !matches!(mode, DataTransferMode::Direct(_))
            && !write_through
            && !opened.timestamp_policy().requires_journaled_write()
            && opened.file_control_block().cached_write_ready();
        let within_eof = end <= eof && !matches!(selected, SelectedWriteStart::EndOfFile);
        if cacheable
            && !within_eof
            && !matches!(route, WriteRoute::Extended(_))
            && permits_cached_growth(&opened, range.length(), access)?
        {
            let length =
                u32::try_from(range.length()).map_err(|_| DriverError::InvalidBufferSize)?;
            let file_cache = access.acquire_file_object_cache_lease(file_object)?;
            match GrowthAdmission::decide(
                adds_cache_page(eof, end),
                length,
                admission,
                |retrying| file_cache.admits_growth_copy(file_object, length, retrying),
            ) {
                GrowthAdmission::Accepted => return Ok(WriteCachePlan::CachedGrowth),
                GrowthAdmission::Deferred => return Ok(WriteCachePlan::AwaitCache),
                GrowthAdmission::Declined => {}
            }
        }
        if !cacheable || !within_eof {
            return Ok(match access.prepare_direct_purge(&opened)? {
                Some(stream) => WriteCachePlan::PurgeBeforeDirect(PassiveWork::purge(
                    stream,
                    active.purge_failure_policy()?,
                )),
                None => WriteCachePlan::Direct,
            });
        }
        let offset =
            i64::try_from(range.start().bytes()).map_err(|_| DriverError::InvalidParameter)?;
        let completion = IrpCompletion::from_usize(range.length())?;
        let position = opened.prepare_current_file_position_update(
            DataIoKind::Handle,
            range.start(),
            range.length(),
        )?;
        let file_cache = access.acquire_file_object_cache_lease(file_object)?;
        Ok(WriteCachePlan::Cached {
            file_object: file_cache,
            offset,
            length: range.length(),
            publication: PreparedWritePublication {
                completion,
                position,
            },
        })
    })
}

/// Publishes cached-write completion only after Cache Manager accepted the exact prepared range.
/// # Errors
///
/// Returns the exact Cache Manager failure without publishing a successful cursor or byte count.
pub(crate) fn finish_cached_write(
    publication: PreparedWritePublication,
    result: DriverResult<()>,
) -> DriverResult<IrpCompletion> {
    result?;
    Ok(publication.publish())
}

/// One non-empty, bounded interval selected from a pending data-transfer IRP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DataTransferWindow {
    /// Byte displacement from the start of the request transfer.
    offset: usize,
    /// Exact non-zero byte count copied in this interval.
    length: NonZeroUsize,
}

#[cfg(test)]
#[path = "tests/data_windows.rs"]
mod data_windows_tests;

#[cfg(test)]
#[path = "tests/data_ranges.rs"]
mod data_ranges_tests;

impl DataTransferWindow {
    /// Byte displacement from the start of the request transfer.
    const fn offset(self) -> usize {
        self.offset
    }

    /// Exact byte count in this window.
    const fn length(self) -> usize {
        self.length.get()
    }
}

/// Monotonic state machine partitioning one non-empty data transfer into bounded copies.
#[derive(Debug)]
struct DataTransferWindows {
    /// Exact request byte count.
    total: NonZeroUsize,
    /// Prefix already selected for transfer.
    completed: usize,
}

/// Private bytes captured from one pending write. The file range, current EOF, access,
/// locks and publication remain specific to each attempt. Only a matching input interval
/// can skip the native copy. Larger writes replace the window in transfer order.
pub(crate) struct WriteSnapshot {
    /// At most one transfer window is retained until this mutation leaves the actor.
    bytes: DriverVec<u8>,
    /// A failed or partial input copy never leaves a readable interval.
    captured: Option<DataTransferWindow>,
}

impl core::fmt::Debug for WriteSnapshot {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("WriteSnapshot")
            .field("captured", &self.captured)
            .finish_non_exhaustive()
    }
}

impl WriteSnapshot {
    /// Empty, cached and rejected writes need no data allocation.
    pub(crate) const fn new() -> Self {
        Self {
            bytes: DriverVec::new(),
            captured: None,
        }
    }

    /// The copy borrows the pending IRP only while filling private storage. Staging may
    /// suspend after that copy. The core discards the staged prefix on a failed pass.
    /// # Errors
    /// Propagates window arithmetic, allocation, input mapping and mutation failures.
    fn stage(
        &mut self,
        total: NonZeroUsize,
        mut copy: impl FnMut(usize, &mut [u8]) -> DriverResult<()>,
        mut apply: impl FnMut(usize, &[u8]) -> DriverResult<()>,
    ) -> DriverResult<usize> {
        let mut windows = DataTransferWindows::new(total);
        while let Some(window) = windows.next_window()? {
            if self.captured != Some(window) {
                self.captured = None;
                if self.bytes.len() < window.length() {
                    self.bytes = DriverVec::new();
                    self.bytes = DriverVec::try_zeroed(window.length())?;
                }
                let bytes = self
                    .bytes
                    .as_mut_slice()
                    .get_mut(..window.length())
                    .ok_or(DriverError::InternalInvariantViolation)?;
                copy(window.offset(), bytes)?;
                self.captured = Some(window);
            }
            let bytes = self
                .bytes
                .as_slice()
                .get(..window.length())
                .ok_or(DriverError::InternalInvariantViolation)?;
            apply(window.offset(), bytes)?;
        }
        Ok(windows.completed())
    }
}

/// Lazily allocated window and copied prefix owned by one direct read across lower completions.
///
/// The prefix stays valid only while the core operation that produced it keeps revalidating the
/// inodes it interpreted. An operation started from scratch must begin with [`Self::restart`].
pub(crate) struct DirectReadScratch {
    /// Driver-owned storage; the caller's output is never used as scratch.
    bytes: DriverVec<u8>,
    /// Leading request bytes already copied to the caller by complete windows.
    delivered: usize,
}

impl core::fmt::Debug for DirectReadScratch {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DirectReadScratch")
            .field("len", &self.bytes.len())
            .field("delivered", &self.delivered)
            .finish_non_exhaustive()
    }
}

impl DirectReadScratch {
    /// Starts without a data allocation.
    pub(crate) const fn new() -> Self {
        Self {
            bytes: DriverVec::new(),
            delivered: 0,
        }
    }

    /// Discards unused direct-read storage before handing a read to the cache path.
    pub(crate) fn release(&mut self) {
        *self = Self::new();
    }

    /// Forgets the copied prefix together with the core operation that observed its inodes.
    pub(crate) const fn restart(&mut self) {
        self.delivered = 0;
    }

    /// Visits the windows after the copied prefix, retaining progress at each whole window.
    ///
    /// `transfer` fills the reusable storage and copies it to the caller before returning the
    /// byte count; every other byte of the storage may hold an earlier window. A suspended
    /// window is visited again by the next pass and the windows before it are not. A short
    /// count ends the read without being retained, so its pass must also finish the request.
    /// # Errors
    /// Propagates `transfer` and first-use allocation failures. Rejects a request length that
    /// changed between passes and a count larger than its window.
    fn resume(
        &mut self,
        total: NonZeroUsize,
        mut transfer: impl FnMut(DataTransferWindow, &mut [u8]) -> DriverResult<usize>,
    ) -> DriverResult<usize> {
        let mut windows = DataTransferWindows::after(total, self.delivered)?;
        let capacity = windows.snapshot_capacity();
        if self.bytes.is_empty() {
            self.bytes = DriverVec::try_zeroed(capacity)?;
        } else if self.bytes.len() != capacity {
            return Err(DriverError::InternalInvariantViolation);
        }
        while let Some(window) = windows.next_window()? {
            let storage = self
                .bytes
                .as_mut_slice()
                .get_mut(..window.length())
                .ok_or(DriverError::InternalInvariantViolation)?;
            let transferred = transfer(window, storage)?;
            let end = window
                .offset()
                .checked_add(transferred)
                .ok_or(DriverError::InternalInvariantViolation)?;
            match transferred.cmp(&window.length()) {
                core::cmp::Ordering::Less => return Ok(end),
                core::cmp::Ordering::Equal => self.delivered = end,
                core::cmp::Ordering::Greater => {
                    return Err(DriverError::InternalInvariantViolation);
                }
            }
        }
        Ok(self.delivered)
    }

    /// Visits the windows after the one that suspended [`Self::resume`], so that their first
    /// reads can travel with its read. Nothing reaches the caller and no progress is recorded.
    /// The visit stops when `prepare` declines a window or at the size of one transfer group,
    /// which also bounds the bytes that complete before the windows preceding them.
    /// # Errors
    /// Returns an invariant error if progress no longer describes a prefix of `total`.
    fn look_ahead(
        &mut self,
        total: NonZeroUsize,
        mut prepare: impl FnMut(DataTransferWindow, &mut [u8]) -> bool,
    ) -> DriverResult<()> {
        let mut windows = DataTransferWindows::after(total, self.delivered)?;
        let _suspended = windows.next_window()?;
        for _ in 1..ext4_core::MAX_GROUP_TRANSFERS {
            let Some(window) = windows.next_window()? else {
                break;
            };
            let storage = self
                .bytes
                .as_mut_slice()
                .get_mut(..window.length())
                .ok_or(DriverError::InternalInvariantViolation)?;
            if !prepare(window, storage) {
                break;
            }
        }
        Ok(())
    }
}

/// Driver-visible values prepared before a write mutation issues lower I/O.
#[derive(Debug)]
pub(crate) struct PreparedWritePublication {
    /// Checked completion byte count.
    completion: IrpCompletion,
    /// Infallible FILE_OBJECT cursor publication.
    position: PreparedFilePositionPublication,
}

/// One resolved extension and the retained cache transfer that completes its write.
#[derive(Debug)]
pub(crate) struct PreparedWriteGrowth {
    /// Stream and FILE_OBJECT that receive the bytes.
    pub(crate) file_object: FileObjectCacheLease,
    /// Regular file that the mutation extends.
    pub(crate) node: NodeId,
    /// First byte of the payload.
    pub(crate) start: FileOffset,
    /// The same position in the Cache Manager's signed representation.
    pub(crate) offset: i64,
    /// Complete payload length.
    pub(crate) length: usize,
    /// Cached appends that the published extension admits without another mutation.
    pub(crate) appends: AppendWindow,
    /// Whether the extension reserved storage behind the new end of file.
    pub(crate) reserved: bool,
    /// Cursor and byte count, published only after the cache accepted every byte.
    pub(crate) publication: PreparedWritePublication,
}

/// Bytes that Fast I/O appended to a cached file and that no epoch holds yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AppendedData {
    /// End of file that every request already observes.
    pub(crate) end: FileSize,
    /// Time of the last cached write, unless mapped writers hide it.
    pub(crate) modified: Option<i64>,
}

/// What a mutation did about cached appends to the file of its request.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct SettledAppends {
    /// File whose end can no longer move before the mutation publishes.
    pub(crate) stopped: Option<NodeId>,
    /// Whether the pass now stages an end of file that needs a commit.
    pub(crate) staged: bool,
}

/// Brings the inode of the requested file to the end of file that cached appends reached, so
/// that the rest of the pass starts from the size that its issuer observes.
///
/// A request through a handle stops further appends first: it must publish the size that it
/// read here. Writeback lets them continue, because it only ever commits a part of them.
/// # Errors
/// Returns request decoding, header observation or extension failures.
pub(crate) fn settle_appended_data(
    mut request: PendingIrpLease<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    writeback: Option<&RegularFileDataAuthority>,
) -> DriverResult<SettledAppends> {
    let (file, appended, stopped) = match request.with_active(|active| {
        let file_object = active.current_stack()?.file_object()?;
        if let Some(RegularFileDataAuthority::Paging(paging)) = writeback {
            let appended = paging.stream(file_object)?.appended_data()?;
            return Ok::<_, DriverError>(Some((paging.file(file_object)?, appended, None)));
        }
        let OpenedFileObject::Node(opened) = OpenedFileObject::decode(file_object)? else {
            return Ok(None);
        };
        let node = opened.node();
        let NodeId::File(file) = node else {
            return Ok(None);
        };
        let appended = opened.file_control_block().stop_cached_appends()?;
        Ok(Some((file, appended, Some(node))))
    })? {
        Some(target) => target,
        None => return Ok(SettledAppends::default()),
    };
    Ok(SettledAppends {
        stopped,
        staged: stage_appended_data(mutation, file, appended)?,
    })
}

/// Stages the end of file and write time of appended data. The bytes themselves follow with
/// writeback; until then the range reads as zeroes from its mapped, unwritten storage.
/// Returns whether anything was staged.
/// # Errors
/// Returns inode observation, extension or timestamp failures.
pub(crate) fn stage_appended_data(
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    file: FileNodeId,
    appended: Option<AppendedData>,
) -> DriverResult<bool> {
    let Some(appended) = appended else {
        return Ok(false);
    };
    if appended.end <= regular_file_size(mutation, file)? {
        return Ok(false);
    }
    let selected = mutation.file(file)?;
    mutation.extend_file(selected, appended.end)?;
    if let Some(ticks) = appended.modified {
        stage_write_time(mutation, NodeId::File(file), ticks)?;
    }
    Ok(true)
}

/// Dates the data of a file without changing its other timestamps.
/// # Errors
/// Returns inode observation, timestamp conversion or staging failures.
fn stage_write_time(
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    node: NodeId,
    ticks: i64,
) -> DriverResult<()> {
    let times = mutation.staged_node_metadata(node)?.times();
    let target = mutation.node(node)?;
    mutation.set_times(
        target,
        ext4_core::Ext4Times::new(
            times.accessed(),
            crate::kernel::time::ext4_timestamp(ticks)?,
            times.changed(),
            times.created(),
        ),
    )?;
    Ok(())
}

/// Storage to reserve behind a file that a cached write extends from `eof` on.
///
/// Later appends then need no mutation of their own. Only a file that already grew past the
/// size of most files gets a reservation, since releasing one costs a mutation at the last
/// close. The share of free space keeps many open files from exhausting the volume.
fn append_reservation(
    start: FileOffset,
    eof: FileSize,
    geometry: ext4_core::VolumeGeometry,
) -> ext4_core::FileAllocationSize {
    /// Smallest file that receives a reservation.
    const MINIMUM_EOF: u64 = 64 << 10;
    /// Largest reservation of one file.
    const LIMIT: u64 = 1 << 20;
    /// Reciprocal of the free space that one file can reserve.
    const FREE_SPACE_SHARE: u64 = 1024;
    if start.bytes() != eof.bytes() || eof.bytes() < MINIMUM_EOF {
        return ext4_core::FileAllocationSize::from_bytes(0);
    }
    let available = geometry
        .available_cluster_count()
        .as_u64()
        .saturating_mul(u64::from(geometry.cluster_size().bytes()));
    ext4_core::FileAllocationSize::from_bytes(
        eof.bytes()
            .min(LIMIT)
            .min(available.checked_div(FREE_SPACE_SHARE).unwrap_or(0)),
    )
}

/// Result of one restartable write resolve pass.
#[derive(Debug)]
pub(crate) enum WriteResolution {
    /// Empty write completed without staging a filesystem mutation.
    Complete(IrpCompletion),
    /// Non-empty write staged data and metadata for journal commit.
    Mutation(PreparedWritePublication),
    /// Non-empty write staged only its extension.
    Growth(PreparedWriteGrowth),
}

impl PreparedWritePublication {
    /// Publishes the prepared cursor and reveals terminal IRP completion.
    pub(crate) fn publish(self) -> IrpCompletion {
        self.position.publish();
        self.completion
    }
}

impl DataTransferWindows {
    /// Starts at the first byte of one non-empty request.
    const fn new(total: NonZeroUsize) -> Self {
        Self {
            total,
            completed: 0,
        }
    }

    /// Starts after a prefix that an earlier pass already transferred.
    /// # Errors
    ///
    /// Returns an invariant error when the prefix is longer than the request.
    const fn after(total: NonZeroUsize, completed: usize) -> DriverResult<Self> {
        if completed > total.get() {
            return Err(DriverError::InternalInvariantViolation);
        }
        Ok(Self { total, completed })
    }

    /// Required reusable snapshot allocation size.
    const fn snapshot_capacity(&self) -> usize {
        if self.total.get() < MAX_DATA_TRANSFER_WINDOW_BYTES {
            self.total.get()
        } else {
            MAX_DATA_TRANSFER_WINDOW_BYTES
        }
    }

    /// Selects and advances past the next non-empty input window.
    /// # Errors
    ///
    /// Returns an invariant error if internal progress no longer describes a prefix of `total`.
    fn next_window(&mut self) -> DriverResult<Option<DataTransferWindow>> {
        let remaining = self
            .total
            .get()
            .checked_sub(self.completed)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let Some(length) =
            NonZeroUsize::new(core::cmp::min(remaining, MAX_DATA_TRANSFER_WINDOW_BYTES))
        else {
            return Ok(None);
        };
        let window = DataTransferWindow {
            offset: self.completed,
            length,
        };
        self.completed = self
            .completed
            .checked_add(length.get())
            .ok_or(DriverError::InternalInvariantViolation)?;
        Ok(Some(window))
    }

    /// Exact prefix selected so far.
    const fn completed(&self) -> usize {
        self.completed
    }
}

/// Reads through the retained handle or paging authority using the captured stack and
/// output mapping.
/// # Errors
///
/// Propagates authority, range, lock, scratch allocation, storage and output window
/// errors. A nonempty handle read that transfers no bytes returns `EndOfFile`.
pub(crate) fn read(
    request: PendingIrpLease<'_>,
    read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
    authority: &RegularFileDataAuthority,
    scratch: &mut DirectReadScratch,
    access: &MountedVolumeAccess<'_>,
) -> DriverResult<IrpCompletion> {
    read_regular_file_direct(request, read, authority, scratch, access)
}

/// Stages only an exact already-retained handle write, leaving a current linked handle to the
/// ordinary writer. A retained refusal never becomes linked-path fallback.
/// # Errors
/// Returns mode, identity, access, buffer, bounds or lock failure before metadata or data effects.
/// A file that lost its name after a cached extension was planned needs another plan.
pub(crate) fn try_retained_write(
    mut request: PendingIrpLease<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    authority: &RegularFileDataAuthority,
    route: WriteRoute,
    snapshot: &mut WriteSnapshot,
    access: &MountedVolumeAccess<'_>,
) -> DriverResult<Option<WriteResolution>> {
    let stack = request.prepared_write()?.stack();
    let input_address = request.prepared_write()?.input_address();
    let cache_policy = request.prepared_write()?.cache_policy();
    let selected = request.with_active(|active| {
        let file = active.current_stack()?.file_object()?;
        let kind = active.data_io_kind();
        let eof = |stream: &FileControlBlock| {
            u64::try_from(stream.stream_sizes()?.file_size())
                .map_err(|_| DriverError::InternalInvariantViolation)
        };
        match (authority, kind) {
            (RegularFileDataAuthority::Handle, DataIoKind::Handle) => {
                let opened = OpenedRegularFile::decode(file)?;
                let stream = opened.file_control_block();
                let RegularFileBacking::Retained(loan) = access.regular_file_backing(stream)?
                else {
                    return Ok(None);
                };
                if route == WriteRoute::CachedGrowth {
                    return Err(DriverError::PlanRevalidationRequired);
                }
                let mode =
                    transfer_mode(opened.data_transfer_mode(), cache_policy, active.device())?;
                let anchor = route
                    .bind_start(select_write_start(
                        opened.write_access(),
                        kind,
                        stack.starting_point(),
                    )?)
                    .bind_current_position(|| opened.current_file_position())?;
                let start = match anchor {
                    WriteRangeAnchor::Fixed(offset) => offset,
                    WriteRangeAnchor::LatestEndOfFile => FileOffset::from_bytes(eof(stream)?),
                };
                let range = ResolvedFileRange::new(start, stack.length().as_usize())?;
                mode.validate_range(start.bytes(), range.length())?;
                if range.length() != 0 {
                    mode.validate_buffer(
                        input_address.ok_or(DriverError::InternalInvariantViolation)?,
                    )?;
                    if !stream.permits_byte_range_write(
                        active.requestor_process()?,
                        opened.file_object(),
                        start,
                        range.length(),
                        stack.key(),
                    )? {
                        return Err(DriverError::FileLockConflict);
                    }
                }
                let position =
                    opened.prepare_current_file_position_update(kind, start, range.length())?;
                Ok(Some((loan, range, opened.timestamp_policy(), position)))
            }
            (RegularFileDataAuthority::Paging(paging), DataIoKind::Paging) => {
                let stream = paging.stream(file)?;
                let RegularFileBacking::Retained(loan) = access.regular_file_backing(stream)?
                else {
                    return Ok(None);
                };
                let WriteStartingPoint::Absolute(start) = stack.starting_point() else {
                    return Err(DriverError::InvalidParameter);
                };
                let range = ResolvedFileRange::new(
                    start,
                    paging_write_length(start, stack.length().as_usize(), eof(stream)?),
                )?;
                Ok(Some((
                    loan,
                    range,
                    crate::state::HandleTimestampPolicy::AUTOMATIC,
                    PreparedFilePositionPublication::Unchanged,
                )))
            }
            _ => Err(DriverError::InternalInvariantViolation),
        }
    })?;
    let Some((loan, range, policy, position)) = selected else {
        return Ok(None);
    };
    let Some(total) = NonZeroUsize::new(range.length()) else {
        return Ok(Some(WriteResolution::Complete(
            PreparedWritePublication {
                completion: IrpCompletion::EMPTY,
                position,
            }
            .publish(),
        )));
    };
    let input = request.prepared_write()?;
    snapshot.stage(
        total,
        |offset, chunk| input.copy_window(offset, chunk),
        |offset, chunk| {
            stage_retained_overwrite(
                mutation,
                &loan,
                range.start().checked_add_len(offset)?,
                chunk,
                policy,
            )
        },
    )?;
    Ok(Some(WriteResolution::Mutation(PreparedWritePublication {
        completion: IrpCompletion::from_usize(range.length())?,
        position,
    })))
}

/// Stages the Windows archive overlay, retained payload, and the originating handle's times.
/// # Errors
/// Rejects a wrong archive profile or an invalid exact inode, tracker, write range or postimage.
pub(crate) fn stage_retained_overwrite(
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    loan: &crate::state::RetainedStreamLoan<'_>,
    offset: FileOffset,
    snapshot: &[u8],
    policy: crate::state::HandleTimestampPolicy,
) -> DriverResult<()> {
    let owner = loan.owner();
    crate::metadata::WindowsOverlay::require_retained_archive(owner)?;
    let update = |field| match field {
        crate::state::AutomaticTimeUpdate::Suppressed => ext4_core::RetainedTimeUpdate::Preserve,
        crate::state::AutomaticTimeUpdate::Enabled => ext4_core::RetainedTimeUpdate::Automatic,
    };
    Ok(mutation.write_retained_file(
        owner,
        offset,
        snapshot,
        ext4_core::RetainedWriteTimes {
            modified: update(policy.modified),
            changed: update(policy.changed),
        },
    )?)
}

/// One authorized raw-volume request ready for lower-device submission.
#[derive(Debug)]
pub(crate) struct PreparedRawVolumeTransfer {
    /// Direct-volume handle retained by the pending IRP.
    target: RawVolumeTarget,
    /// Whole-sector lower request bounded by the selected extent.
    request: StorageRequest,
    /// Position and completion payload validated before a write can take effect.
    publication: RawVolumeTransferPublication,
    /// Whether a successful write requires a following lower flush.
    write_through: bool,
}

impl PreparedRawVolumeTransfer {
    /// Exact direct owner whose immutable transfer inputs were validated.
    pub(crate) const fn target(&self) -> RawVolumeTarget {
        self.target
    }

    /// Consumes the prepared transfer into its operation-owned values.
    pub(crate) fn into_parts(
        self,
    ) -> (
        RawVolumeTarget,
        StorageRequest,
        RawVolumeTransferPublication,
        bool,
    ) {
        (
            self.target,
            self.request,
            self.publication,
            self.write_through,
        )
    }
}

/// Infallible successful raw-transfer publication prepared before lower I/O.
#[derive(Debug)]
pub(crate) struct RawVolumeTransferPublication {
    /// Synchronous cursor update, absent for asynchronous handles.
    position: PreparedFilePositionPublication,
    /// Exact successful status and byte count.
    completion: IrpCompletion,
}

impl RawVolumeTransferPublication {
    /// Publishes a successful transfer without allocation or offset conversion.
    pub(crate) fn publish(self) -> IrpCompletion {
        self.position.publish();
        self.completion
    }

    /// Retains the completed write count when its required flush fails.
    pub(crate) const fn committed_failure(&self, error: DriverError) -> IrpCompletion {
        self.completion.committed_failure(error)
    }
}

/// Normalized raw-volume position; append has no meaning for a device extent.
#[derive(Clone, Copy, Debug)]
enum RawVolumeStartingPoint {
    /// Partition-relative byte position supplied by the request.
    Absolute(FileOffset),
    /// Synchronous FILE_OBJECT position.
    CurrentPosition,
}

/// Validates and snapshots one direct-volume request before lower I/O.
/// # Errors
///
/// Returns an access, lifecycle, offset, sector-alignment, extent-bound, or allocation error.
pub(crate) fn prepare_raw_volume_transfer(
    mut request: PendingIrpLease<'_>,
    kind: RawVolumeOperationKind,
    access: &MountedVolumeAccess<'_>,
) -> DriverResult<Option<PreparedRawVolumeTransfer>> {
    let (length, starting_point, buffer_address) = match kind {
        RawVolumeOperationKind::Read => {
            let prepared = request.prepared_read()?;
            let starting_point = match prepared.stack().starting_point() {
                ReadStartingPoint::Absolute(start) => RawVolumeStartingPoint::Absolute(start),
                ReadStartingPoint::CurrentFilePosition => RawVolumeStartingPoint::CurrentPosition,
            };
            (
                prepared.stack().length().as_usize(),
                starting_point,
                prepared.output_address(),
            )
        }
        RawVolumeOperationKind::Write => {
            let prepared = request.prepared_write()?;
            let starting_point = match prepared.stack().starting_point() {
                WriteStartingPoint::Absolute(start) => RawVolumeStartingPoint::Absolute(start),
                WriteStartingPoint::CurrentFilePosition => RawVolumeStartingPoint::CurrentPosition,
                WriteStartingPoint::EndOfFile => return Err(DriverError::InvalidParameter),
            };
            (
                prepared.stack().length().as_usize(),
                starting_point,
                prepared.input_address(),
            )
        }
    };
    let (target, start, publication, write_through) = request.with_active(|active| {
        if active.data_io_kind() != DataIoKind::Handle {
            return Err(DriverError::InvalidParameter);
        }
        let file_object = active.current_stack()?.file_object()?;
        let opened = crate::state::OpenedVolume::decode(file_object)?;
        let start = match starting_point {
            RawVolumeStartingPoint::Absolute(start) => start,
            RawVolumeStartingPoint::CurrentPosition => opened.current_file_position()?,
        };
        let publication = RawVolumeTransferPublication {
            position: opened.prepare_current_file_position_update(start, length)?,
            completion: IrpCompletion::from_usize(length)?,
        };
        Ok::<_, DriverError>((
            opened.raw_target(),
            start,
            publication,
            file_object.flags() & wdk_sys::FO_WRITE_THROUGH != 0,
        ))
    })?;
    let permit = access.prepare_raw_volume_io(target, kind)?;
    let address = match (length, buffer_address) {
        (0, None) => 0,
        (_, Some(address)) => address.as_ptr().addr(),
        (_, None) => return Err(DriverError::InternalInvariantViolation),
    };
    let offset = permit.validate_transfer(start, length, address)?;
    if length == 0 {
        return Ok(None);
    }
    let mut buffer = memory::try_zeroed_bytes(length)?;
    if kind == RawVolumeOperationKind::Write {
        request.prepared_write()?.copy_window(0, &mut buffer)?;
    }
    let request = match kind {
        RawVolumeOperationKind::Read => StorageRequest::Read {
            scope: ext4_core::StorageReadScope::Required,
            target: StorageTarget::Filesystem,
            offset,
            buffer,
        },
        RawVolumeOperationKind::Write => StorageRequest::Write {
            target: StorageTarget::Filesystem,
            offset,
            buffer,
        },
    };
    Ok(Some(PreparedRawVolumeTransfer {
        target,
        request,
        publication,
        write_through,
    }))
}

/// Copies one successful raw read to the retained IRP mapping before cursor publication.
/// # Errors
///
/// Returns an error if the retained requestor mapping cannot receive the returned bytes.
pub(crate) fn finish_raw_volume_read(
    mut request: PendingIrpLease<'_>,
    publication: RawVolumeTransferPublication,
    buffer: &[u8],
) -> DriverResult<IrpCompletion> {
    request.copy_read_output(0, buffer)?;
    Ok(publication.publish())
}

/// Fully resolved signed Windows file range used by data I/O and byte locks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ResolvedFileRange {
    /// First byte affected by the operation.
    start: FileOffset,
    /// Maximum byte count requested by the operation.
    length: usize,
}

impl ResolvedFileRange {
    /// Validates a resolved file range against the signed Windows offset domain.
    /// # Errors
    ///
    /// Returns an error when the end offset overflows or exceeds `i64::MAX`.
    fn new(start: FileOffset, length: usize) -> DriverResult<Self> {
        let end = start.checked_add_len(length)?;
        let _signed_end = i64::try_from(end.bytes()).map_err(|_| DriverError::InvalidParameter)?;
        Ok(Self { start, length })
    }

    /// Returns the resolved starting byte.
    const fn start(self) -> FileOffset {
        self.start
    }

    /// Returns the requested byte count.
    const fn length(self) -> usize {
        self.length
    }
}

/// Read starting source after paging policy is applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SelectedReadStart {
    /// Explicit offset independent of FILE_OBJECT state.
    Absolute(FileOffset),
    /// Synchronous FILE_OBJECT current position.
    CurrentFilePosition,
}

/// Applies paging policy to a decoded read starting point.
/// # Errors
///
/// Returns an error when paging I/O requests a handle position.
fn select_read_start(
    kind: DataIoKind,
    starting_point: ReadStartingPoint,
) -> DriverResult<SelectedReadStart> {
    match (kind, starting_point) {
        (DataIoKind::Handle, ReadStartingPoint::Absolute(offset))
        | (DataIoKind::Paging, ReadStartingPoint::Absolute(offset)) => {
            Ok(SelectedReadStart::Absolute(offset))
        }
        (DataIoKind::Handle, ReadStartingPoint::CurrentFilePosition) => {
            Ok(SelectedReadStart::CurrentFilePosition)
        }
        (DataIoKind::Paging, ReadStartingPoint::CurrentFilePosition) => {
            Err(DriverError::InvalidParameter)
        }
    }
}

/// Resolves a selected read source to a concrete file offset.
/// # Errors
///
/// Returns an error when the selected synchronous position is absent.
fn resolve_read_start(
    opened_file: &OpenedRegularFile,
    kind: DataIoKind,
    starting_point: ReadStartingPoint,
) -> DriverResult<FileOffset> {
    match select_read_start(kind, starting_point)? {
        SelectedReadStart::Absolute(offset) => Ok(offset),
        SelectedReadStart::CurrentFilePosition => opened_file.current_file_position(),
    }
}

/// Write starting source after paging and access policy are applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SelectedWriteStart {
    /// Explicit offset independent of FILE_OBJECT state.
    Absolute(FileOffset),
    /// Synchronous FILE_OBJECT current position.
    CurrentFilePosition,
    /// Latest committed regular-file end.
    EndOfFile,
}

/// Write range anchor after any FILE_OBJECT current-position dependency has been resolved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WriteRangeAnchor {
    /// Offset fixed before asynchronous volume work starts.
    Fixed(FileOffset),
    /// Latest committed regular-file end, resolved inside the volume operation lane.
    LatestEndOfFile,
}

impl SelectedWriteStart {
    /// Binds the synchronous FILE_OBJECT position only when policy selected it as the source.
    /// # Errors
    ///
    /// Returns an error when a selected current-position source cannot be read from the handle.
    fn bind_current_position(
        self,
        current_position: impl FnOnce() -> DriverResult<FileOffset>,
    ) -> DriverResult<WriteRangeAnchor> {
        match self {
            Self::Absolute(offset) => Ok(WriteRangeAnchor::Fixed(offset)),
            Self::CurrentFilePosition => current_position().map(WriteRangeAnchor::Fixed),
            Self::EndOfFile => Ok(WriteRangeAnchor::LatestEndOfFile),
        }
    }
}

/// Applies paging and write-authority policy to a decoded write starting point.
/// # Errors
///
/// Returns an error for denied handle writes or paging sentinel positions.
fn select_write_start(
    write_access: RegularFileWriteAccess,
    kind: DataIoKind,
    starting_point: WriteStartingPoint,
) -> DriverResult<SelectedWriteStart> {
    if kind == DataIoKind::Paging {
        return match starting_point {
            WriteStartingPoint::Absolute(offset) => Ok(SelectedWriteStart::Absolute(offset)),
            WriteStartingPoint::CurrentFilePosition | WriteStartingPoint::EndOfFile => {
                Err(DriverError::InvalidParameter)
            }
        };
    }

    match write_access {
        RegularFileWriteAccess::Denied => Err(DriverError::AccessDenied),
        RegularFileWriteAccess::AppendOnly => Ok(SelectedWriteStart::EndOfFile),
        RegularFileWriteAccess::Positional => match starting_point {
            WriteStartingPoint::Absolute(offset) => Ok(SelectedWriteStart::Absolute(offset)),
            WriteStartingPoint::CurrentFilePosition => Ok(SelectedWriteStart::CurrentFilePosition),
            WriteStartingPoint::EndOfFile => Ok(SelectedWriteStart::EndOfFile),
        },
    }
}

/// Resolves a write range anchor after access policy and FILE_OBJECT state are known.
/// # Errors
///
/// Returns an error when the latest committed end of file is outside the signed Windows offset
/// domain.
fn resolve_write_start(
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    file_id: FileNodeId,
    anchor: WriteRangeAnchor,
) -> DriverResult<FileOffset> {
    match anchor {
        WriteRangeAnchor::Fixed(offset) => Ok(offset),
        WriteRangeAnchor::LatestEndOfFile => regular_file_end(mutation, file_id),
    }
}

/// Returns the latest EOF, including one that this pass staged, as a signed-Windows-compatible
/// file offset.
/// # Errors
///
/// Returns an error when the file cannot be loaded or EOF exceeds `i64::MAX`.
fn regular_file_end(
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    file_id: FileNodeId,
) -> DriverResult<FileOffset> {
    let end = FileOffset::from_bytes(regular_file_size(mutation, file_id)?.bytes());
    let _signed_end = i64::try_from(end.bytes()).map_err(|_| DriverError::InvalidParameter)?;
    Ok(end)
}

/// Reads a regular file through bounded driver-owned windows into the pending read IRP.
/// # Errors
///
/// Rejects inconsistent captures, file identities or ranges. Handle reads also check
/// alignment and locks. Scratch allocation can fail before the first window. Later
/// reads, checked copies or position updates can fail after output was copied. Only
/// nonempty handle reads report `EndOfFile` for a zero-byte result.
fn read_regular_file_direct(
    mut request: PendingIrpLease<'_>,
    read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
    authority: &RegularFileDataAuthority,
    scratch: &mut DirectReadScratch,
    access: &MountedVolumeAccess<'_>,
) -> DriverResult<IrpCompletion> {
    let stack = request.prepared_read()?.stack();
    let cache_policy = request.prepared_read()?.cache_policy();
    let output_address = request.prepared_read()?.output_address();
    let Some((backing, range, visible_end)) = request.with_active(|active| {
        let kind = active.data_io_kind();
        let file_object = active.current_stack()?.file_object()?;
        match authority {
            RegularFileDataAuthority::Handle => {
                if kind != DataIoKind::Handle {
                    return Err(DriverError::InternalInvariantViolation);
                }
                let mut opened_file = OpenedRegularFile::decode(file_object)?;
                let range = ResolvedFileRange::new(
                    resolve_read_start(&opened_file, kind, stack.starting_point())?,
                    stack.length().as_usize(),
                )?;
                let data_transfer_mode = transfer_mode(
                    opened_file.data_transfer_mode(),
                    cache_policy,
                    active.device(),
                )?;
                data_transfer_mode.validate_range(range.start().bytes(), range.length())?;
                let backing = access.regular_file_backing(opened_file.file_control_block())?;
                if stack.length().is_empty() {
                    opened_file.update_current_file_position(kind, range.start(), 0)?;
                    return Ok(None);
                }
                data_transfer_mode.validate_buffer(
                    output_address.ok_or(DriverError::InternalInvariantViolation)?,
                )?;
                if !opened_file.file_control_block().permits_byte_range_read(
                    active.requestor_process()?,
                    opened_file.file_object(),
                    range.start(),
                    range.length(),
                    stack.key(),
                )? {
                    return Err(DriverError::FileLockConflict);
                }
                Ok(Some((backing, range, None)))
            }
            RegularFileDataAuthority::Paging(paging) => {
                if kind != DataIoKind::Paging {
                    return Err(DriverError::InternalInvariantViolation);
                }
                let stream = paging.stream(file_object)?;
                let backing = access.regular_file_backing(stream)?;
                let appended = stream.observed_stream_sizes()?.uncommitted_end()?;
                let SelectedReadStart::Absolute(start) =
                    select_read_start(kind, stack.starting_point())?
                else {
                    return Err(DriverError::InternalInvariantViolation);
                };
                let range = ResolvedFileRange::new(start, stack.length().as_usize())?;
                if stack.length().is_empty() {
                    return Ok(None);
                }
                let _output = output_address.ok_or(DriverError::InternalInvariantViolation)?;
                Ok(Some((backing, range, appended)))
            }
        }
    })?
    else {
        return Ok(IrpCompletion::EMPTY);
    };

    let total = NonZeroUsize::new(range.length()).ok_or(DriverError::InternalInvariantViolation)?;
    let resumed = scratch.resume(total, |window, chunk| {
        let offset = range.start().checked_add_len(window.offset())?;
        let transferred = backing.read_window(read, offset, chunk)?.as_usize();
        let source = chunk
            .get(..transferred)
            .ok_or(DriverError::InternalInvariantViolation)?;
        request.copy_read_output(window.offset(), source)?;
        Ok(transferred)
    });
    if resumed == Err(DriverError::Core(ext4_core::Error::OperationSuspended)) {
        // The rest of the request needs these windows too. Any other outcome is left for the
        // pass that reaches the window in order.
        scratch.look_ahead(total, |window, chunk| {
            read.admit_read_ahead()
                && range
                    .start()
                    .checked_add_len(window.offset())
                    .is_ok_and(|offset| match backing.read_window(read, offset, chunk) {
                        Ok(filled) => filled.as_usize() == window.length(),
                        Err(error) => error == ext4_core::Error::OperationSuspended,
                    })
        })?;
    }
    let bytes_read = match visible_end {
        Some(end) => {
            zero_appended_range(&mut request, range.start(), range.length(), resumed?, end)?
        }
        None => resumed?,
    };
    if let RegularFileDataAuthority::Handle = authority {
        require_handle_read_progress(bytes_read)?;
        request.with_active(|active| {
            if active.data_io_kind() != DataIoKind::Handle {
                return Err(DriverError::InternalInvariantViolation);
            }
            let file_object = active.current_stack()?.file_object()?;
            let mut opened_file = OpenedRegularFile::decode(file_object)?;
            opened_file.update_current_file_position(DataIoKind::Handle, range.start(), bytes_read)
        })?;
    }
    IrpCompletion::from_usize(bytes_read)
}

/// Completes a paging read across the bytes that cached appends added since the epoch. No
/// writeback has stored them, so a page that the cache does not hold can only contain zeroes.
/// Returns the byte count up to the end of file that every request observes.
/// # Errors
/// Returns a failed copy into the captured output.
fn zero_appended_range(
    request: &mut PendingIrpLease<'_>,
    start: FileOffset,
    length: usize,
    mut filled: usize,
    end: FileSize,
) -> DriverResult<usize> {
    /// Source of each bounded copy.
    static ZEROES: [u8; 4_096] = [0; 4_096];
    let visible = paging_write_length(start, length, end.bytes());
    while let Some(remaining) = visible.checked_sub(filled).filter(|bytes| *bytes != 0) {
        let zeroes = ZEROES.get(..remaining).unwrap_or(&ZEROES);
        request.copy_read_output(filled, zeroes)?;
        filled = filled
            .checked_add(zeroes.len())
            .ok_or(DriverError::InvalidBufferSize)?;
    }
    Ok(filled)
}

/// Writes a regular file from bounded snapshots of the pending write IRP's input mapping, or
/// stages only the extension that a planned cache copy fills later.
/// # Errors
///
/// Rejects a mismatched capture or file identity. Handle writes check access, alignment
/// and locks; paging writes clip to EOF. File selection, snapshot allocation, window
/// copies, mutation staging and preparing a position update can fail. A planned extension that
/// no longer crosses EOF requires plan revalidation.
pub(crate) fn write(
    mut request: PendingIrpLease<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    authority: &RegularFileDataAuthority,
    route: WriteRoute,
    snapshot: &mut WriteSnapshot,
    access: &MountedVolumeAccess<'_>,
) -> DriverResult<WriteResolution> {
    let stack = request.prepared_write()?.stack();
    let cache_policy = request.prepared_write()?.cache_policy();
    let input_address = request.prepared_write()?.input_address();
    let (file_id, anchor, data_transfer_mode) = request.with_active(|active| {
        let file_object = active.current_stack()?.file_object()?;
        let kind = active.data_io_kind();
        match authority {
            RegularFileDataAuthority::Handle => {
                if kind != DataIoKind::Handle {
                    return Err(DriverError::InternalInvariantViolation);
                }
                let opened_file = OpenedRegularFile::decode(file_object)?;
                let selected_start = route.bind_start(select_write_start(
                    opened_file.write_access(),
                    kind,
                    stack.starting_point(),
                )?);
                let anchor =
                    selected_start.bind_current_position(|| opened_file.current_file_position())?;
                Ok::<_, DriverError>((
                    opened_file.id(),
                    anchor,
                    Some(transfer_mode(
                        opened_file.data_transfer_mode(),
                        cache_policy,
                        active.device(),
                    )?),
                ))
            }
            RegularFileDataAuthority::Paging(paging) => {
                if kind != DataIoKind::Paging {
                    return Err(DriverError::InternalInvariantViolation);
                }
                let file = paging.file(file_object)?;
                let selected_start = select_write_start(
                    RegularFileWriteAccess::Denied,
                    kind,
                    stack.starting_point(),
                )?;
                let anchor = selected_start
                    .bind_current_position(|| Err(DriverError::InternalInvariantViolation))?;
                Ok((file, anchor, None))
            }
        }
    })?;

    let start = resolve_write_start(mutation, file_id, anchor)?;
    let length = match authority {
        RegularFileDataAuthority::Handle => stack.length().as_usize(),
        RegularFileDataAuthority::Paging(_) => paging_write_length(
            start,
            stack.length().as_usize(),
            regular_file_end(mutation, file_id)?.bytes(),
        ),
    };
    let range = ResolvedFileRange::new(start, length)?;
    request.with_active(|active| {
        let file_object = active.current_stack()?.file_object()?;
        match authority {
            RegularFileDataAuthority::Handle => {
                if active.data_io_kind() != DataIoKind::Handle {
                    return Err(DriverError::InternalInvariantViolation);
                }
                let opened_file = OpenedRegularFile::decode(file_object)?;
                let data_transfer_mode =
                    data_transfer_mode.ok_or(DriverError::InternalInvariantViolation)?;
                data_transfer_mode.validate_range(range.start().bytes(), range.length())?;
                if range.length() == 0 {
                    return Ok(());
                }
                data_transfer_mode.validate_buffer(
                    input_address.ok_or(DriverError::InternalInvariantViolation)?,
                )?;
                if !opened_file.file_control_block().permits_byte_range_write(
                    active.requestor_process()?,
                    opened_file.file_object(),
                    range.start(),
                    range.length(),
                    stack.key(),
                )? {
                    return Err(DriverError::FileLockConflict);
                }
            }
            RegularFileDataAuthority::Paging(paging) => {
                if active.data_io_kind() != DataIoKind::Paging || data_transfer_mode.is_some() {
                    return Err(DriverError::InternalInvariantViolation);
                }
                if paging.file(file_object)? != file_id {
                    return Err(DriverError::InternalInvariantViolation);
                }
                if !stack.length().is_empty() {
                    let _input = input_address.ok_or(DriverError::InternalInvariantViolation)?;
                }
            }
        }
        Ok(())
    })?;
    if range.length() == 0 {
        if let RegularFileDataAuthority::Handle = authority {
            request.with_active(|active| {
                let file_object = active.current_stack()?.file_object()?;
                let mut opened_file = OpenedRegularFile::decode(file_object)?;
                opened_file.update_current_file_position(DataIoKind::Handle, range.start(), 0)
            })?;
        }
        return Ok(WriteResolution::Complete(IrpCompletion::EMPTY));
    }

    let mut extension = None;
    let bytes_written = if route == WriteRoute::CachedGrowth {
        let end = range.start().checked_add_len(range.length())?.bytes();
        let eof = regular_file_size(mutation, file_id)?;
        if end <= eof.bytes() {
            return Err(DriverError::PlanRevalidationRequired);
        }
        let reserve = append_reservation(range.start(), eof, access.volume_geometry());
        let file = mutation.file(file_id)?;
        extension = Some(mutation.extend_file_for_payload(
            file,
            range.start(),
            FileSize::from_bytes(end),
            reserve,
        )?);
        range.length()
    } else {
        let total =
            NonZeroUsize::new(range.length()).ok_or(DriverError::InternalInvariantViolation)?;
        let file = mutation.file(file_id)?;
        let input = request.prepared_write()?;
        snapshot.stage(
            total,
            |offset, chunk| input.copy_window(offset, chunk),
            |offset, chunk| {
                let chunk_offset = range.start().checked_add_len(offset)?;
                Ok(mutation.write_file_range(file, chunk_offset, chunk)?)
            },
        )?
    };
    let node = NodeId::File(file_id);
    let metadata =
        crate::metadata::staged_node_metadata(mutation, node, access.attribute_source())?;
    if let RegularFileDataAuthority::Paging(paging) = authority {
        // Cc accepted this data earlier and picks its own moment for the writeback, which
        // applications must not observe as a later modification.
        let accepted = request.with_active(|active| {
            paging.cached_write_time(active.current_stack()?.file_object()?)
        })?;
        if let Some(ticks) = accepted {
            stage_write_time(mutation, node, ticks)?;
        }
    }
    if let Some(overlay) = super::set::archive_overlay(metadata.windows_attributes().bits())? {
        let node = mutation.node(node)?;
        overlay.store(mutation, node)?;
    }
    let position = match authority {
        RegularFileDataAuthority::Handle => request.with_active(|active| {
            let file_object = active.current_stack()?.file_object()?;
            let opened_file = OpenedRegularFile::decode(file_object)?;
            opened_file.prepare_current_file_position_update(
                DataIoKind::Handle,
                range.start(),
                bytes_written,
            )
        })?,
        RegularFileDataAuthority::Paging(_) => PreparedFilePositionPublication::Unchanged,
    };
    let publication = PreparedWritePublication {
        completion: IrpCompletion::from_usize(bytes_written)?,
        position,
    };
    let Some(extension) = extension else {
        return Ok(WriteResolution::Mutation(publication));
    };
    Ok(WriteResolution::Growth(PreparedWriteGrowth {
        file_object: request.with_active(|active| {
            access.acquire_file_object_cache_lease(active.current_stack()?.file_object()?)
        })?,
        node,
        start: range.start(),
        offset: i64::try_from(range.start().bytes()).map_err(|_| DriverError::InvalidParameter)?,
        length: range.length(),
        appends: AppendWindow::new(
            extension.mapped_end(),
            access.volume_geometry().cluster_size(),
        )?,
        reserved: extension.reserved(),
        publication,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Only a refused write below one page may wait, and only until its budget ends.
    #[test]
    fn a_refused_extension_waits_only_while_the_journal_would_amplify_it() {
        let refuse = |_| false;
        let mut budget = NativeAdmissionBudget::new();
        assert_eq!(
            GrowthAdmission::decide(false, 28, &mut budget, refuse),
            GrowthAdmission::Accepted
        );
        assert_eq!(
            GrowthAdmission::decide(true, CACHE_PAGE_BYTES, &mut budget, refuse),
            GrowthAdmission::Declined
        );
        let mut deferrals = 0_u32;
        while GrowthAdmission::decide(true, 28, &mut budget, |retrying| {
            assert_eq!(retrying, deferrals != 0);
            false
        }) == GrowthAdmission::Deferred
        {
            deferrals = deferrals.saturating_add(1);
        }
        assert_ne!(deferrals, 0);
        assert_eq!(
            GrowthAdmission::decide(true, 28, &mut budget, refuse),
            GrowthAdmission::Declined
        );
        assert_eq!(
            GrowthAdmission::decide(true, 28, &mut budget, |retrying| retrying),
            GrowthAdmission::Accepted
        );
    }

    /// # Panics
    /// A write whose extension is already published must keep its offset and stage its bytes.
    #[test]
    fn a_published_extension_fixes_the_start_and_stages_the_bytes() {
        let start = FileOffset::from_bytes(7);
        let published = WriteRoute::Extended(start);
        for growth in [true, false] {
            assert_eq!(published.replan(growth), published);
        }
        assert_eq!(WriteRoute::Staged.replan(true), WriteRoute::CachedGrowth);
        assert_eq!(WriteRoute::CachedGrowth.replan(false), WriteRoute::Staged);
        assert!(matches!(
            published.bind_start(SelectedWriteStart::EndOfFile),
            SelectedWriteStart::Absolute(bound) if bound == start
        ));
        assert!(matches!(
            WriteRoute::CachedGrowth.bind_start(SelectedWriteStart::EndOfFile),
            SelectedWriteStart::EndOfFile
        ));
    }
}
