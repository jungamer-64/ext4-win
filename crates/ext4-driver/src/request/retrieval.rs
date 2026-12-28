//! Committed payload allocation projected into Windows VCN/LCN continuation records.

use ext4_core::{ByteOffset, EpochReadPass, FileOffset, NodeId, VolumeGeometry};

use crate::{
    irp::{IrpCompletion, PendingIrpLease},
    kernel::status::{DriverError, DriverResult},
    memory::DriverVec,
    state::OpenedFileObject,
    wire::{LittleEndianOutput, WireOffset},
};

/// RETRIEVAL_POINTERS_BUFFER prefix, including alignment before StartingVcn.
const HEADER_BYTES: usize = 16;
/// One NextVcn/Lcn pair in the Windows wire format.
const EXTENT_BYTES: usize = 16;

/// File-space allocation-unit coordinate, independent of the volume coordinate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct VirtualCluster(u64);

/// Volume-space allocation-unit coordinate, representable by the signed Windows ABI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct VolumeCluster(i64);

/// Mounted allocation geometry used by all byte/cluster conversions in this boundary.
#[derive(Clone, Copy, Debug)]
struct ClusterGeometry {
    /// Physical byte origin of volume allocation-cluster zero.
    origin: u64,
    /// Byte length of an ext4 allocation unit, including BIGALLOC.
    bytes: u64,
    /// Exclusive volume-space allocation-unit bound.
    count: u64,
}

impl ClusterGeometry {
    /// Converts mounted ext4 geometry without changing its physical allocation unit.
    /// # Errors
    /// Returns an unrepresentable physical allocation origin.
    fn from_volume(geometry: VolumeGeometry) -> DriverResult<Self> {
        Ok(Self {
            origin: geometry.allocation_start()?.get(),
            bytes: u64::from(geometry.cluster_size().bytes()),
            count: geometry.cluster_count().as_u64(),
        })
    }

    /// Converts a file-space unit index to its aligned byte address.
    /// # Errors
    /// Returns invalid-parameter for unrepresentable input coordinates.
    fn file_offset(self, cluster: VirtualCluster) -> DriverResult<FileOffset> {
        Ok(FileOffset::from_bytes(
            cluster
                .0
                .checked_mul(self.bytes)
                .ok_or(DriverError::InvalidParameter)?,
        ))
    }

    /// Converts a byte boundary to the last completely covered virtual cluster boundary.
    /// # Errors
    /// Returns an invariant failure for zero allocation-unit geometry.
    fn complete_boundary(self, offset: FileOffset) -> DriverResult<VirtualCluster> {
        Ok(VirtualCluster(
            offset
                .bytes()
                .checked_div(self.bytes)
                .ok_or(DriverError::InternalInvariantViolation)?,
        ))
    }

    /// Projects a physical block fragment back to its containing allocation unit.
    /// # Errors
    /// Returns corrupt-extent for inconsistent BIGALLOC alignment or an out-of-volume range.
    fn physical_cluster(
        self,
        physical: ByteOffset,
        fragment: FileOffset,
        cluster_start: FileOffset,
    ) -> DriverResult<VolumeCluster> {
        let within = fragment
            .bytes()
            .checked_sub(cluster_start.bytes())
            .ok_or(DriverError::InternalInvariantViolation)?;
        let base = physical
            .get()
            .checked_sub(within)
            .and_then(|value| value.checked_sub(self.origin))
            .ok_or(ext4_core::Error::InvalidExtentTree)?;
        if !base.is_multiple_of(self.bytes) {
            return Err(ext4_core::Error::InvalidExtentTree.into());
        }
        let cluster = base
            .checked_div(self.bytes)
            .ok_or(DriverError::InternalInvariantViolation)?;
        if cluster >= self.count {
            return Err(ext4_core::Error::DeviceRange.into());
        }
        Ok(VolumeCluster(
            i64::try_from(cluster).map_err(|_| DriverError::InvalidParameter)?,
        ))
    }
}

/// One observed payload segment beginning at the exact requested file offset.
#[derive(Clone, Copy, Debug)]
struct AllocationSegment {
    /// Exclusive block-aligned boundary from core traversal.
    end: FileOffset,
    /// Physical address of the requested block; absence denotes an actual sparse hole.
    physical: Option<ByteOffset>,
}

/// Contiguous cluster run; absence of physical allocation is meaningful sparse state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RetrievalRun {
    /// Inclusive file-space cluster coordinate.
    start: VirtualCluster,
    /// Exclusive file-space cluster coordinate and next-call resume position.
    end: VirtualCluster,
    /// Volume location corresponding to start; holes encode as signed -1.
    physical: Option<VolumeCluster>,
}

impl RetrievalRun {
    /// Tests observable adjacency while preserving the distinction between holes and allocation.
    fn joins(self, next: Self) -> bool {
        self.end == next.start
            && match (self.physical, next.physical) {
                (None, None) => true,
                (Some(left), Some(right)) => {
                    self.end
                        .0
                        .checked_sub(self.start.0)
                        .and_then(|length| i64::try_from(length).ok())
                        .and_then(|length| left.0.checked_add(length))
                        == Some(right.0)
                }
                _ => false,
            }
    }
}

/// Complete enumeration versus a capacity-limited prefix with a valid resume coordinate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EnumerationEnd {
    /// No more payload allocation units remain.
    Complete,
    /// At least one additional nonmergeable run remains after the returned prefix.
    More,
}

/// Observes one or more complete allocation units, inspecting fragments only at BIGALLOC edges.
/// # Errors
/// Returns backing I/O, malformed projection, or checked-coordinate failures.
fn cluster_run(
    geometry: ClusterGeometry,
    start: VirtualCluster,
    observe: &mut impl FnMut(FileOffset) -> DriverResult<Option<AllocationSegment>>,
) -> DriverResult<Option<RetrievalRun>> {
    let first = geometry.file_offset(start)?;
    let Some(segment) = observe(first)? else {
        return Ok(None);
    };
    if segment.end <= first {
        return Err(ext4_core::Error::InvalidExtentTree.into());
    }
    let complete = geometry.complete_boundary(segment.end)?;
    if complete.0 > start.0 {
        let physical = segment
            .physical
            .map(|physical| geometry.physical_cluster(physical, first, first))
            .transpose()?;
        if let Some(physical) = physical {
            let count = complete
                .0
                .checked_sub(start.0)
                .ok_or(DriverError::InternalInvariantViolation)?;
            let end = u64::try_from(physical.0)
                .map_err(|_| DriverError::InvalidParameter)?
                .checked_add(count)
                .ok_or(ext4_core::Error::DeviceRange)?;
            if end > geometry.count {
                return Err(ext4_core::Error::DeviceRange.into());
            }
        }
        return Ok(Some(RetrievalRun {
            start,
            end: complete,
            physical,
        }));
    }
    let end = VirtualCluster(
        start
            .0
            .checked_add(1)
            .ok_or(DriverError::InvalidParameter)?,
    );
    let boundary = geometry.file_offset(end)?;
    let mut cursor = first;
    let mut segment = segment;
    let mut physical = None;
    loop {
        if segment.end <= cursor {
            return Err(ext4_core::Error::InvalidExtentTree.into());
        }
        if let Some(fragment) = segment.physical {
            let candidate = geometry.physical_cluster(fragment, cursor, first)?;
            if physical.is_some_and(|previous| previous != candidate) {
                return Err(ext4_core::Error::InvalidExtentTree.into());
            }
            physical = Some(candidate);
        }
        cursor = segment.end.min(boundary);
        if cursor == boundary {
            break;
        }
        let Some(next) = observe(cursor)? else {
            break;
        };
        segment = next;
    }
    Ok(Some(RetrievalRun {
        start,
        end,
        physical,
    }))
}

/// Delivers only completed runs. A full page needs one distinct successor to report overflow.
/// # Errors
/// Propagates mapping failures and rejects a start outside the allocated stream.
fn walk_runs(
    start: VirtualCluster,
    geometry: ClusterGeometry,
    mut observe: impl FnMut(FileOffset) -> DriverResult<Option<AllocationSegment>>,
    mut emit: impl FnMut(RetrievalRun) -> DriverResult<bool>,
) -> DriverResult<EnumerationEnd> {
    let mut run = cluster_run(geometry, start, &mut observe)?.ok_or(DriverError::EndOfFile)?;
    while let Some(next) = cluster_run(geometry, run.end, &mut observe)? {
        if run.joins(next) {
            run.end = next.end;
        } else {
            if !emit(run)? {
                return Ok(EnumerationEnd::More);
            }
            run = next;
        }
    }
    emit(run)?;
    Ok(EnumerationEnd::Complete)
}

/// Counts the same coalesced runs as the retrieval page without retaining their coordinates.
/// # Errors
/// Reports invalid maps and counts exceeding the Windows ULONG field.
fn count_runs(
    start: VirtualCluster,
    geometry: ClusterGeometry,
    observe: impl FnMut(FileOffset) -> DriverResult<Option<AllocationSegment>>,
) -> DriverResult<u32> {
    let mut count = 0_u32;
    walk_runs(start, geometry, observe, |_| {
        count = count.checked_add(1).ok_or(DriverError::InvalidBufferSize)?;
        Ok(true)
    })?;
    Ok(count)
}

/// Appends one complete wire record with bounded, opportunistic spare capacity.
/// # Errors
/// Returns the required record's allocation failure. Failure to reserve extra space is harmless.
fn append_wire_record(
    bytes: &mut DriverVec<u8>,
    capacity: usize,
    fields: [[u8; 8]; 2],
) -> DriverResult<()> {
    const MAX_SPARE: usize = 4096;
    let used = bytes.len();
    if used.is_power_of_two() || used.is_multiple_of(MAX_SPARE) {
        let extra = used.min(MAX_SPARE).min(capacity.saturating_sub(used));
        if extra > EXTENT_BYTES && bytes.try_reserve_exact(extra).is_err() {
            bytes.try_reserve_exact(EXTENT_BYTES)?;
        }
    }
    bytes.try_extend_from_copy_slice(fields.as_flattened())
}

/// Encodes only completed runs fitting the output page, with the original overflow lookahead.
/// # Errors
/// Returns short-buffer, end-of-file, allocation, signed-wire, extent, or observation failures.
fn retrieval_pointers_into(
    scratch: &mut AllocationQueryScratch,
    start: VirtualCluster,
    geometry: ClusterGeometry,
    capacity: usize,
    observe: impl FnMut(FileOffset) -> DriverResult<Option<AllocationSegment>>,
) -> DriverResult<IrpCompletion> {
    let maximum = capacity
        .checked_sub(HEADER_BYTES)
        .ok_or(DriverError::BufferTooSmall)?
        / EXTENT_BYTES;
    if maximum == 0 {
        return Err(DriverError::BufferTooSmall);
    }
    let bytes = scratch.begin_records()?;
    let mut count = 0_usize;
    let mut last_end = start;
    let end = walk_runs(start, geometry, observe, |run| {
        if count == 0 {
            bytes.try_extend_from_copy_slice(&[0; HEADER_BYTES])?;
        }
        append_wire_record(
            bytes,
            capacity,
            [
                run.end.0.to_le_bytes(),
                run.physical.map_or(-1, |cluster| cluster.0).to_le_bytes(),
            ],
        )?;
        last_end = run.end;
        count = count.checked_add(1).ok_or(DriverError::InvalidParameter)?;
        Ok(count < maximum)
    })?;
    // NextVcn advances monotonically. A representable last VCN makes all previously
    // written unsigned byte patterns the correct signed Windows wire representation.
    i64::try_from(last_end.0).map_err(|_| DriverError::InvalidParameter)?;
    let length = bytes.len();
    let mut output = LittleEndianOutput::new(bytes.as_mut_slice());
    output.write_u32(
        WireOffset::new(0),
        u32::try_from(count).map_err(|_| DriverError::InvalidParameter)?,
    )?;
    output.write_i64(
        WireOffset::new(8),
        i64::try_from(start.0).map_err(|_| DriverError::InvalidParameter)?,
    )?;
    let completion = match end {
        EnumerationEnd::Complete => IrpCompletion::from_usize(length)?,
        EnumerationEnd::More => IrpCompletion::buffer_overflow(length)?,
    };
    Ok(completion)
}

/// Handles a file/directory allocation query using the operation's immutable epoch and transcript.
/// # Errors
/// Returns handle, input/output, allocation, extent-validation, or backing-storage failures.
pub(crate) fn query(
    mut request: PendingIrpLease<'_>,
    read: &mut EpochReadPass<'_, '_, '_>,
    geometry: VolumeGeometry,
    scratch: &mut AllocationQueryScratch,
) -> DriverResult<IrpCompletion> {
    let (node, eof) = request.with_active(|active| {
        match OpenedFileObject::decode(active.current_stack()?.file_object()?)? {
            // Cached appends can precede the epoch, whose mapping already covers them.
            OpenedFileObject::Node(opened) => Ok((
                opened.node(),
                opened.file_control_block().stream_sizes()?.eof()?,
            )),
            // MS-FSCC 2.3.32: a handle to neither a file nor a directory is an invalid parameter.
            OpenedFileObject::Volume(_) => Err(DriverError::InvalidParameter),
        }
    })?;
    let (start, target) = request.allocation_parts()?;
    use crate::irp::AllocationStart;
    let clusters = ClusterGeometry::from_volume(geometry)?;
    let observe = |offset| -> DriverResult<Option<AllocationSegment>> {
        Ok(read
            .node_data_allocation(node, offset)?
            .map(|run| AllocationSegment {
                end: run.end(),
                physical: run.physical(),
            }))
    };
    let completion = match start {
        AllocationStart::Pointers(vcn) => retrieval_pointers_into(
            scratch,
            VirtualCluster(vcn),
            clusters,
            target.capacity(),
            observe,
        )?,
        AllocationStart::Count(vcn) => {
            let count = count_runs(VirtualCluster(vcn), clusters, observe)?;
            target.copy_from_owned(&count.to_le_bytes())?;
            return IrpCompletion::from_usize(4);
        }
        AllocationStart::Ranges { start, end } => {
            let NodeId::File(_) = node else {
                return Err(DriverError::InvalidParameter);
            };
            let observe = |offset| -> DriverResult<Option<AllocationSegment>> {
                Ok(read
                    .node_data_allocation(node, offset)?
                    .map(|run| AllocationSegment {
                        end: run.end(),
                        physical: run.physical(),
                    }))
            };
            allocated_ranges_into(
                scratch,
                start,
                end.bytes().min(eof.bytes()),
                u64::from(geometry.block_size().bytes()),
                target.capacity(),
                observe,
            )?
        }
        AllocationStart::VolumeCluster(_) => return Err(DriverError::InvalidDeviceRequest),
    };
    if !scratch.bytes.is_empty() {
        target.copy_from_owned(scratch.bytes.as_slice())?;
    }
    Ok(completion)
}

/// Physical discontinuities do not split a logical data range. Inline data has no extent
/// record, but its bytes below EOF must remain visible to a sparse-aware copier.
/// # Errors
/// Rejects invalid block arithmetic or a map that makes no progress. Propagates observation,
/// record staging and length errors. Running out of whole record slots returns an overflow
/// completion for the complete prefix.
fn allocated_ranges_into(
    scratch: &mut AllocationQueryScratch,
    start: FileOffset,
    end: u64,
    block: u64,
    capacity: usize,
    mut observe: impl FnMut(FileOffset) -> DriverResult<Option<AllocationSegment>>,
) -> DriverResult<IrpCompletion> {
    let bytes = scratch.begin_records()?;
    let mut cursor = start.bytes();
    let mut first = None;
    while cursor < end {
        let aligned = cursor
            .checked_sub(
                cursor
                    .checked_rem(block)
                    .ok_or(DriverError::InvalidParameter)?,
            )
            .ok_or(DriverError::InvalidParameter)?;
        let (next, allocated) = match observe(FileOffset::from_bytes(aligned))? {
            Some(segment) => (segment.end.bytes().min(end), segment.physical.is_some()),
            None => (end, true),
        };
        if next <= cursor {
            return Err(ext4_core::Error::InvalidExtentTree.into());
        }
        if allocated && first.is_none() {
            if bytes.len() / EXTENT_BYTES >= capacity / EXTENT_BYTES {
                return IrpCompletion::buffer_overflow(bytes.len());
            }
            first = Some(cursor);
        }
        if (!allocated || next == end)
            && let Some(offset) = first.take()
        {
            let stop = if allocated { next } else { cursor };
            let length = stop
                .checked_sub(offset)
                .ok_or(DriverError::InvalidParameter)?;
            append_wire_record(
                bytes,
                capacity,
                [offset.to_le_bytes(), length.to_le_bytes()],
            )?;
        }
        cursor = next;
    }
    IrpCompletion::from_usize(bytes.len())
}

/// Resolves buffered input before borrowing the same system buffer for output.
/// # Errors
/// Rejects non-data handles, invalid usage selections and short buffers.
pub(crate) fn regions(mut request: PendingIrpLease<'_>) -> DriverResult<IrpCompletion> {
    request.with_active(|active| {
        let current = active.current_stack()?;
        let stack = current.file_system_control()?;
        let file = crate::state::OpenedRegularFile::decode(current.file_object()?)?;
        let sizes = file.file_control_block().stream_sizes()?;
        let (start, end) = if stack.input_buffer_length().is_empty() {
            (0, i64::MAX)
        } else {
            let input = crate::wire::LittleEndianInput::new(
                active.buffered_input(
                    stack
                        .input_buffer_length()
                        .prefix(core::mem::size_of::<wdk_sys::FILE_REGION_INPUT>())?,
                )?,
            );
            let start = input.read_i64(WireOffset::new(0))?;
            let length = input.read_i64(WireOffset::new(8))?;
            let usage = input.read_u32(WireOffset::new(16))?;
            region_window(start, length, usage)?
        };
        pack_regions(
            active.buffered_output(stack.output_buffer_length())?,
            start,
            end,
            sizes.file_size(),
        )
    })
}

/// Valid-data usage and DAX alignment are independent request modes.
/// # Errors
/// Rejects absent or mixed modes, a negative offset, nonpositive length, an end beyond the
/// signed file range and DAX-only queries.
fn region_window(start: i64, length: i64, usage: u32) -> DriverResult<(i64, i64)> {
    if start < 0 || length <= 0 {
        return Err(DriverError::InvalidParameter);
    }
    match (usage & 1 != 0, usage & 0x18 != 0) {
        (false, true) => Err(DriverError::NotADaxVolume),
        (true, false) => Ok((
            start,
            start
                .checked_add(length)
                .ok_or(DriverError::InvalidParameter)?,
        )),
        _ => Err(DriverError::InvalidParameter),
    }
}

/// Reports the interval below EOF as one region, including holes and unwritten blocks. A
/// query at the origin of an empty stream still returns one zero-length region; other empty
/// intersections return only the 16-byte header.
/// # Errors
/// Returns `BufferTooSmall` unless the buffer can hold all 40 bytes, even when only the header
/// will be written. Propagates interval arithmetic and field or length encoding failures.
fn pack_regions(output: &mut [u8], start: i64, end: i64, eof: i64) -> DriverResult<IrpCompletion> {
    let record = output.get_mut(..40).ok_or(DriverError::BufferTooSmall)?;
    let stop = end.min(eof);
    // A query at the origin of an empty stream still describes its valid, zero-byte region.
    if start >= stop && !(start == 0 && eof == 0) {
        record
            .get_mut(..16)
            .ok_or(DriverError::BufferTooSmall)?
            .fill(0);
        return IrpCompletion::from_usize(16);
    }
    record.fill(0);
    let mut writer = LittleEndianOutput::new(record);
    writer.write_u32(WireOffset::new(4), 1)?;
    writer.write_u32(WireOffset::new(8), 1)?;
    writer.write_i64(WireOffset::new(16), start)?;
    writer.write_i64(
        WireOffset::new(24),
        stop.checked_sub(start)
            .ok_or(DriverError::InvalidParameter)?,
    )?;
    writer.write_u32(WireOffset::new(32), 1)?;
    IrpCompletion::from_usize(40)
}

/// Bounded allocation observation: the header reports all remaining bits even on overflow.
/// This grants no allocation reservation; callers must revalidate before attempting a move.
struct BitmapLayout {
    /// The ABI rounds requested LCNs down to an eight-cluster boundary.
    start: ext4_core::ClusterAddress,
    /// Total valid bits after that boundary, independent of returned capacity.
    remaining: u64,
    /// Header and the bounded initialized bitmap prefix.
    length: usize,
}

impl BitmapLayout {
    /// Establishes the complete bounded output shape before reading allocation metadata.
    /// # Errors
    /// Returns invalid starting LCN, short output or unrepresentable geometry.
    fn new(
        start: ext4_core::ClusterAddress,
        total: ext4_core::ClusterCount,
        capacity: usize,
    ) -> DriverResult<Self> {
        if start.get() >= total.as_u64() {
            return Err(DriverError::InvalidParameter);
        }
        let start = ext4_core::ClusterAddress::new(start.get() & !7);
        let remaining = total
            .as_u64()
            .checked_sub(start.get())
            .ok_or(DriverError::InvalidParameter)?;
        i64::try_from(start.get()).map_err(|_| DriverError::InvalidParameter)?;
        i64::try_from(remaining).map_err(|_| DriverError::InvalidParameter)?;
        let available = capacity
            .checked_sub(16)
            .filter(|bytes| *bytes != 0)
            .ok_or(DriverError::BufferTooSmall)?;
        let required =
            usize::try_from(remaining.div_ceil(8)).map_err(|_| DriverError::InvalidBufferSize)?;
        let length = 16_usize
            .checked_add(available.min(required))
            .ok_or(DriverError::InvalidBufferSize)?;
        Ok(Self {
            start,
            remaining,
            length,
        })
    }

    /// Encodes the standard Windows header after bitmap reads complete.
    /// # Errors
    /// Returns a short output before writing header bytes.
    fn write_header(&self, bytes: &mut [u8]) -> DriverResult<()> {
        let header = bytes.get_mut(..16).ok_or(DriverError::BufferTooSmall)?;
        let mut writer = LittleEndianOutput::new(header);
        writer.write_u64(WireOffset::new(0), self.start.get())?;
        writer.write_u64(WireOffset::new(8), self.remaining)
    }
}

/// Driver-owned output staging for one allocation query, retained across lower completions.
pub(crate) struct AllocationQueryScratch {
    /// Only this operation owns the bytes; the requestor mapping is not scratch.
    bytes: DriverVec<u8>,
}

impl core::fmt::Debug for AllocationQueryScratch {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("AllocationQueryScratch")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl AllocationQueryScratch {
    /// Starts without an output allocation.
    pub(crate) const fn new() -> Self {
        Self {
            bytes: DriverVec::new(),
        }
    }

    /// Discards prior wire records, keeping only capacity. The next pass appends every byte.
    /// # Errors
    /// Propagates the vector resize result; shrinking to zero never allocates.
    fn begin_records(&mut self) -> DriverResult<&mut DriverVec<u8>> {
        self.bytes.try_resize_copy(0, 0)?;
        Ok(&mut self.bytes)
    }

    /// Sizes private bitmap scratch; the reader and header writer initialize the completed record.
    /// # Errors
    /// Returns allocation failure when the bounded output needs to grow.
    fn prepare_pass(&mut self, layout: &BitmapLayout) -> DriverResult<&mut [u8]> {
        self.bytes.try_resize_copy(layout.length, 0)?;
        Ok(self.bytes.as_mut_slice())
    }
}

/// Publishes only a complete committed-epoch observation into the captured METHOD_NEITHER output.
/// # Errors
/// Returns invalid volume/range, capture, allocation, bitmap integrity or backing-storage failures.
pub(crate) fn volume_bitmap(
    request: PendingIrpLease<'_>,
    read: &mut EpochReadPass<'_, '_, '_>,
    geometry: VolumeGeometry,
    scratch: &mut AllocationQueryScratch,
) -> DriverResult<IrpCompletion> {
    let (start, target) = request.allocation_parts()?;
    let crate::irp::AllocationStart::VolumeCluster(start) = start else {
        return Err(DriverError::InvalidDeviceRequest);
    };
    let layout = BitmapLayout::new(start, geometry.cluster_count(), target.capacity())?;
    let bytes = scratch.prepare_pass(&layout)?;
    let covered = read.read_cluster_bitmap(
        layout.start,
        bytes
            .get_mut(16..)
            .ok_or(DriverError::InternalInvariantViolation)?,
    )?;
    layout.write_header(bytes)?;
    let completion = if covered.as_u64() == layout.remaining {
        IrpCompletion::from_usize(layout.length)?
    } else {
        IrpCompletion::buffer_overflow(layout.length)?
    };
    target.copy_from_owned(bytes)?;
    Ok(completion)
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
    use super::*;

    /// Returns both the staged retrieval runs and their completion status for comparison.
    ///
    /// # Errors
    /// Propagates errors from run observation, geometry, output sizing and staging.
    fn retrieval_pointers(
        start: VirtualCluster,
        geometry: ClusterGeometry,
        capacity: usize,
        observe: impl FnMut(FileOffset) -> DriverResult<Option<AllocationSegment>>,
    ) -> DriverResult<(DriverVec<u8>, IrpCompletion)> {
        let mut scratch = AllocationQueryScratch::new();
        let done = retrieval_pointers_into(&mut scratch, start, geometry, capacity, observe)?;
        Ok((scratch.bytes, done))
    }

    /// Collects allocated intervals in the requested byte window together with the completion.
    ///
    /// # Errors
    /// Propagates observation, interval arithmetic and output staging failures.
    fn allocated_ranges(
        start: FileOffset,
        end: u64,
        block: u64,
        capacity: usize,
        observe: impl FnMut(FileOffset) -> DriverResult<Option<AllocationSegment>>,
    ) -> DriverResult<(DriverVec<u8>, IrpCompletion)> {
        let mut scratch = AllocationQueryScratch::new();
        let done = allocated_ranges_into(&mut scratch, start, end, block, capacity, observe)?;
        Ok((scratch.bytes, done))
    }

    #[test]
    fn bitmap_scratch_reuses_private_bytes_until_output_is_complete() -> DriverResult<()> {
        let start = ext4_core::ClusterAddress::new(13);
        let total = ext4_core::ClusterCount::new(103)?;
        let complete = BitmapLayout::new(start, total, 256)?;
        let partial = BitmapLayout::new(start, total, 18)?;
        let mut scratch = AllocationQueryScratch::new();
        assert!(scratch.bytes.is_empty());

        let bytes = scratch.prepare_pass(&complete)?;
        assert_eq!(bytes.len(), 28);
        assert!(bytes.iter().all(|&byte| byte == 0));
        let address = bytes.as_ptr();
        bytes.fill(0xA5);

        let bytes = scratch.prepare_pass(&complete)?;
        assert_eq!(bytes.as_ptr(), address);
        assert_eq!(bytes, &[0xA5; 28]);

        let bytes = scratch.prepare_pass(&partial)?;
        assert_eq!(bytes.as_ptr(), address);
        assert_eq!(bytes, &[0xA5; 18]);
        let payload = bytes
            .get_mut(16..)
            .ok_or(DriverError::InternalInvariantViolation)?;
        crate::memory::copy_exact(payload, &[0x12, 0x34])?;
        partial.write_header(bytes)?;
        let short = [8, 0, 0, 0, 0, 0, 0, 0, 95, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34];
        assert_eq!(bytes, &short);

        let bytes = scratch.prepare_pass(&complete)?;
        assert_eq!(bytes.as_ptr(), address);
        assert_eq!(bytes.get(..18), Some(short.as_slice()));
        assert_eq!(bytes.get(18..), Some([0; 10].as_slice()));
        bytes.fill(0xA5);

        // A completed bitmap producer supplies all payload bytes, including zero padding at bit 95.
        let payload = bytes
            .get_mut(16..)
            .ok_or(DriverError::InternalInvariantViolation)?;
        crate::memory::copy_exact(
            payload,
            &[0x12, 0x34, 0, 0x56, 0, 0, 0x78, 0, 0, 0, 0xff, 0x7f],
        )?;
        complete.write_header(bytes)?;
        assert_eq!(
            bytes,
            &[
                8, 0, 0, 0, 0, 0, 0, 0, 95, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34, 0, 0x56, 0, 0, 0x78,
                0, 0, 0, 0xff, 0x7f,
            ]
        );
        Ok(())
    }

    #[test]
    fn bitmap_header_and_retrieval_coordinates_share_the_allocation_origin() -> DriverResult<()> {
        let layout = BitmapLayout::new(
            ext4_core::ClusterAddress::new(13),
            ext4_core::ClusterCount::new(103)?,
            18,
        )?;
        assert_eq!(
            (layout.start.get(), layout.remaining, layout.length),
            (8, 95, 18)
        );
        let mut header = [0xA5; 18];
        layout.write_header(&mut header)?;
        assert_eq!(
            header,
            [8, 0, 0, 0, 0, 0, 0, 0, 95, 0, 0, 0, 0, 0, 0, 0, 0xA5, 0xA5]
        );
        for capacity in 0..17 {
            assert!(matches!(
                BitmapLayout::new(
                    ext4_core::ClusterAddress::new(0),
                    ext4_core::ClusterCount::new(103)?,
                    capacity
                ),
                Err(DriverError::BufferTooSmall)
            ));
        }
        let geometry = ClusterGeometry {
            origin: 1024,
            bytes: 1024,
            count: 100,
        };
        assert_eq!(
            geometry.physical_cluster(ByteOffset::new(2048), FileOffset::ZERO, FileOffset::ZERO)?,
            VolumeCluster(1)
        );
        assert!(
            geometry
                .physical_cluster(ByteOffset::new(0), FileOffset::ZERO, FileOffset::ZERO)
                .is_err()
        );
        Ok(())
    }

    /// Independent logical/physical byte intervals used to observe a requested interior block.
    /// # Errors
    /// Returns a fixture coordinate overflow or underflow.
    fn observe(
        offset: FileOffset,
        intervals: &[(u64, u64, Option<u64>)],
    ) -> DriverResult<Option<AllocationSegment>> {
        let Some(&(start, end, physical)) = intervals
            .iter()
            .find(|&&(start, end, _)| offset.bytes() >= start && offset.bytes() < end)
        else {
            return Ok(None);
        };
        Ok(Some(AllocationSegment {
            end: FileOffset::from_bytes(end),
            physical: physical
                .map(|base| -> DriverResult<ByteOffset> {
                    let within = offset
                        .bytes()
                        .checked_sub(start)
                        .ok_or(DriverError::InvalidParameter)?;
                    Ok(ByteOffset::new(
                        base.checked_add(within)
                            .ok_or(DriverError::InvalidParameter)?,
                    ))
                })
                .transpose()?,
        }))
    }

    #[test]
    fn allocation_query_replays_private_wire_prefixes_after_suspension() -> DriverResult<()> {
        let geometry = ClusterGeometry {
            origin: 0,
            bytes: 4096,
            count: 100,
        };
        let intervals = [
            (0, 4096, Some(8192)),
            (4096, 8192, None),
            (8192, 12288, Some(40960)),
        ];
        let resume = |offset| observe(offset, &intervals);
        let pause = |offset: FileOffset| {
            if offset.bytes() == 8192 {
                return Err(DriverError::Core(ext4_core::Error::OperationSuspended));
            }
            resume(offset)
        };

        // Two lower reads at the same observation must not append the prefix twice.
        let mut pointers = AllocationQueryScratch::new();
        let mut previous = None;
        for _ in 0..2 {
            assert_eq!(
                retrieval_pointers_into(&mut pointers, VirtualCluster(0), geometry, 64, pause),
                Err(DriverError::Core(ext4_core::Error::OperationSuspended))
            );
            let bytes = pointers.bytes.as_mut_slice();
            assert_eq!(bytes, [0_i64, 0, 1, 2].map(i64::to_le_bytes).concat());
            if let Some(address) = previous.replace(bytes.as_ptr()) {
                assert_eq!(bytes.as_ptr(), address);
            }
            bytes.fill(0xA5);
        }
        let done = retrieval_pointers_into(&mut pointers, VirtualCluster(0), geometry, 64, resume)?;
        assert_eq!(done, IrpCompletion::from_usize(64)?);
        assert_eq!(
            pointers.bytes.as_slice(),
            [3_i64, 0, 1, 2, 2, -1, 3, 10]
                .map(i64::to_le_bytes)
                .concat()
        );

        // The next logical allocation triggers overflow, not a duplicate of the first range.
        let mut ranges = AllocationQueryScratch::new();
        assert_eq!(
            allocated_ranges_into(&mut ranges, FileOffset::ZERO, 12288, 4096, 16, pause),
            Err(DriverError::Core(ext4_core::Error::OperationSuspended))
        );
        let address = ranges.bytes.as_slice().as_ptr();
        assert_eq!(ranges.bytes.len(), 16);
        ranges.bytes.as_mut_slice().fill(0xA5);
        let done = allocated_ranges_into(&mut ranges, FileOffset::ZERO, 12288, 4096, 16, resume)?;
        assert_eq!(done, IrpCompletion::buffer_overflow(16)?);
        assert_eq!(ranges.bytes.as_slice().as_ptr(), address);
        assert_eq!(
            ranges.bytes.as_slice(),
            [0_u64, 4096].map(u64::to_le_bytes).concat()
        );
        Ok(())
    }

    #[test]
    fn sparse_controls_distinguish_physical_runs_logical_ranges_and_valid_data() -> DriverResult<()>
    {
        let intervals = [
            (0, 4096, Some(8192)),
            (4096, 8192, Some(20480)),
            (8192, 12288, None),
            (12288, 16384, Some(40960)),
        ];
        let map = |offset| observe(offset, &intervals);
        let geometry = ClusterGeometry {
            origin: 0,
            bytes: 4096,
            count: 100,
        };
        assert_eq!(count_runs(VirtualCluster(0), geometry, map)?, 4);
        assert_eq!(count_runs(VirtualCluster(2), geometry, map)?, 2);
        assert_eq!(
            count_runs(VirtualCluster(4), geometry, map),
            Err(DriverError::EndOfFile)
        );
        let (bytes, done) = allocated_ranges(FileOffset::from_bytes(7), 12345, 4096, 32, map)?;
        assert_eq!(
            bytes.as_slice(),
            [7_u64, 8185, 12288, 57].map(u64::to_le_bytes).concat()
        );
        assert_eq!(done, IrpCompletion::from_usize(32)?);
        let (_, partial) = allocated_ranges(FileOffset::ZERO, 12345, 4096, 16, map)?;
        assert_eq!(partial, IrpCompletion::buffer_overflow(16)?);
        let (empty, completion) = allocated_ranges(FileOffset::from_bytes(10), 10, 4096, 0, map)?;
        assert!(empty.is_empty());
        assert_eq!(completion, IrpCompletion::EMPTY);
        let (inline, _) = allocated_ranges(FileOffset::ZERO, 37, 4096, 16, |_| Ok(None))?;
        assert_eq!(
            inline.as_slice(),
            [0_u64, 37].map(u64::to_le_bytes).concat()
        );
        let mut record = [0xff; 40];
        assert_eq!(
            pack_regions(&mut record, 0, i64::MAX, 12345)?,
            IrpCompletion::from_usize(40)?
        );
        assert_eq!(
            record,
            [0_u32, 1, 1, 0, 0, 0, 12345, 0, 1, 0]
                .map(u32::to_le_bytes)
                .concat()
                .as_slice()
        );
        assert_eq!(
            pack_regions(&mut [0; 39], 0, 1, 1),
            Err(DriverError::BufferTooSmall)
        );
        Ok(())
    }

    #[test]
    fn region_windows_distinguish_empty_streams_and_dax_alignment() -> DriverResult<()> {
        assert_eq!(region_window(2, 3, 3)?, (2, 5));
        assert_eq!(region_window(0, 3, 8), Err(DriverError::NotADaxVolume));
        assert_eq!(region_window(0, 3, 9), Err(DriverError::InvalidParameter));
        assert_eq!(
            region_window(1, i64::MAX, 1),
            Err(DriverError::InvalidParameter)
        );
        assert_eq!(region_window(-5, 10, 1), Err(DriverError::InvalidParameter));
        assert_eq!(region_window(0, 0, 1), Err(DriverError::InvalidParameter));
        let mut bytes = [0xcc; 40];
        assert_eq!(
            pack_regions(&mut bytes, 0, 1, 0)?,
            IrpCompletion::from_usize(40)?
        );
        assert_eq!(bytes[8], 1);
        assert_eq!(bytes[24..32], [0; 8]);
        assert_eq!(
            pack_regions(&mut bytes, 1, 2, 1)?,
            IrpCompletion::from_usize(16)?
        );
        assert_eq!(bytes[..16], [0; 16]);
        Ok(())
    }

    #[test]
    fn sparse_pages_preserve_wire_prefix_and_resume_after_overflow() -> DriverResult<()> {
        let geometry = ClusterGeometry {
            origin: 0,
            bytes: 4096,
            count: 1000,
        };
        let intervals = [
            (0, 8192, Some(409600)),
            (8192, 20480, None),
            (20480, 28672, Some(819200)),
        ];
        for (start, next, lcn, end) in [
            (0, 2, 100, EnumerationEnd::More),
            (2, 5, -1, EnumerationEnd::More),
            (5, 7, 200, EnumerationEnd::Complete),
            (1, 2, 101, EnumerationEnd::More),
        ] {
            let (bytes, completion) =
                retrieval_pointers(VirtualCluster(start), geometry, 47, |offset| {
                    observe(offset, &intervals)
                })?;
            let mut expected = [0_u8; 32];
            for (chunk, field) in expected.as_chunks_mut::<8>().0.iter_mut().zip([
                1_u64.to_le_bytes(),
                i64::try_from(start)
                    .map_err(|_| DriverError::InvalidParameter)?
                    .to_le_bytes(),
                i64::from(next).to_le_bytes(),
                i64::from(lcn).to_le_bytes(),
            ]) {
                crate::memory::copy_exact(chunk, &field)?;
            }
            assert_eq!(bytes.as_slice(), expected);
            assert_eq!(
                completion,
                if end == EnumerationEnd::More {
                    IrpCompletion::buffer_overflow(32)?
                } else {
                    IrpCompletion::from_usize(32)?
                }
            );
        }
        Ok(())
    }

    #[test]
    fn fragmented_controls_fill_only_complete_wire_records() -> DriverResult<()> {
        let geometry = ClusterGeometry {
            origin: 0,
            bytes: 4096,
            count: 1000,
        };
        let intervals = [
            (0, 4096, Some(40960)),
            (4096, 8192, None),
            (8192, 12288, Some(81920)),
            (12288, 16384, None),
            (16384, 20480, Some(122880)),
            (20480, 24576, None),
            (24576, 28672, Some(163840)),
        ];
        let map = |offset| observe(offset, &intervals);
        let (bytes, completion) = retrieval_pointers(VirtualCluster(0), geometry, 101, map)?;
        assert_eq!(completion, IrpCompletion::buffer_overflow(96)?);
        assert_eq!(
            bytes.as_slice(),
            [5_i64, 0, 1, 10, 2, -1, 3, 20, 4, -1, 5, 30]
                .map(i64::to_le_bytes)
                .concat()
        );
        let (bytes, completion) = retrieval_pointers(VirtualCluster(5), geometry, 48, map)?;
        assert_eq!(completion, IrpCompletion::from_usize(48)?);
        assert_eq!(
            bytes.as_slice(),
            [2_i64, 5, 6, -1, 7, 40].map(i64::to_le_bytes).concat()
        );
        let (bytes, completion) = allocated_ranges(FileOffset::ZERO, 28672, 4096, 55, map)?;
        assert_eq!(completion, IrpCompletion::buffer_overflow(48)?);
        assert_eq!(
            bytes.as_slice(),
            [0_u64, 4096, 8192, 4096, 16384, 4096]
                .map(u64::to_le_bytes)
                .concat()
        );
        Ok(())
    }

    #[test]
    fn bigalloc_fragments_and_partial_final_cluster_report_physical_allocation() -> DriverResult<()>
    {
        let geometry = ClusterGeometry {
            origin: 0,
            bytes: 16384,
            count: 1000,
        };
        let intervals = [
            (0, 4096, None),
            (4096, 8192, Some(331776)),
            (8192, 16384, None),
            (16384, 24576, Some(344064)),
        ];
        let (bytes, completion) = retrieval_pointers(VirtualCluster(0), geometry, 32, |offset| {
            observe(offset, &intervals)
        })?;
        assert_eq!(completion, IrpCompletion::from_usize(32)?);
        assert_eq!(
            bytes.as_slice(),
            [1_u64, 0, 2, 20].map(u64::to_le_bytes).concat()
        );
        Ok(())
    }

    #[test]
    fn boundary_and_observation_failures_remain_distinct() -> DriverResult<()> {
        let geometry = ClusterGeometry {
            origin: 0,
            bytes: 4096,
            count: 1000,
        };
        assert_eq!(
            retrieval_pointers(VirtualCluster(0), geometry, 31, |_| Ok(None)).err(),
            Some(DriverError::BufferTooSmall)
        );
        assert_eq!(
            retrieval_pointers(VirtualCluster(0), geometry, 32, |_| Ok(None)).err(),
            Some(DriverError::EndOfFile)
        );
        assert_eq!(
            retrieval_pointers(
                VirtualCluster(u64::try_from(i64::MAX).map_err(|_| DriverError::InvalidParameter)?),
                geometry,
                32,
                |_| Ok(None)
            )
            .err(),
            Some(DriverError::InvalidParameter)
        );
        assert_eq!(
            retrieval_pointers(VirtualCluster(0), geometry, 32, |_| Err(
                ext4_core::Error::DeviceIo.into()
            ))
            .err(),
            Some(ext4_core::Error::DeviceIo.into())
        );
        let bad = [(0, 4096, Some(4097))];
        assert_eq!(
            retrieval_pointers(VirtualCluster(0), geometry, 32, |offset| observe(
                offset, &bad
            ))
            .err(),
            Some(ext4_core::Error::InvalidExtentTree.into())
        );
        let outside = [(0, 8192, Some(4091904))];
        assert_eq!(
            retrieval_pointers(VirtualCluster(0), geometry, 32, |offset| observe(
                offset, &outside
            ))
            .err(),
            Some(ext4_core::Error::DeviceRange.into())
        );
        let conflict = [(0, 4096, Some(0)), (4096, 8192, Some(20480))];
        assert_eq!(
            retrieval_pointers(
                VirtualCluster(0),
                ClusterGeometry {
                    origin: 0,
                    bytes: 8192,
                    count: 1000
                },
                32,
                |offset| observe(offset, &conflict)
            )
            .err(),
            Some(ext4_core::Error::InvalidExtentTree.into())
        );
        Ok(())
    }
}
