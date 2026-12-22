//! Owned, completion-driven storage transfers used by filesystem operations.

use alloc::vec::Vec;

use super::block::{BlockSize, ByteOffset, DeviceLength};
use super::block_cache::CacheReadStamp;
use crate::memory::{self, FallibleVec};
use crate::{Error, Result};

mod device;
use device::validate_device_range;
mod transfer;
pub(crate) use device::{OperationDevice, StorageReadOverlay};
pub use transfer::{
    CompletedStorageTransfer, PendingStorageTransfer, StorageCompletion, StorageReadScope,
    StorageRequest, StorageRequestIdentity, StorageTarget,
};

/// Owned device range before its storage target and durability phase are assigned.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RangeWrite {
    /// Absolute device byte offset.
    pub(crate) offset: ByteOffset,
    /// Complete replacement bytes for this range.
    pub(crate) bytes: Vec<u8>,
}

/// Bound the extra contiguous allocation for a lower write, independently of transaction size.
const WRITE_TRANSFER_BYTES: usize = 64 * 1024;

/// Append one device and durability phase in issue order. Never extend a preceding
/// phase's final transfer, even if the next byte is physically adjacent.
/// # Errors
/// Returns coordinate or allocation failures during preparation. Discard the entire
/// unpublished request list on failure.
pub(crate) fn append_write_runs(
    requests: &mut Vec<StorageRequest>,
    target: StorageTarget,
    block_size: BlockSize,
    writes: Vec<RangeWrite>,
) -> Result<()> {
    let width = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
    let mut writes = writes.into_iter();
    while let Some(RangeWrite { offset, mut bytes }) = writes.next() {
        if bytes.len() == width && offset.get().is_multiple_of(u64::from(block_size.bytes())) {
            let mut length = width;
            for next in writes.as_slice() {
                if length >= WRITE_TRANSFER_BYTES || next.bytes.len() != width {
                    break;
                }
                let delta = u64::try_from(length).map_err(|_| Error::ArithmeticOverflow)?;
                if offset.get().checked_add(delta) != Some(next.offset.get()) {
                    break;
                }
                length = length.checked_add(width).ok_or(Error::ArithmeticOverflow)?;
            }
            if length > width {
                let extra = length.checked_sub(width).ok_or(Error::ArithmeticOverflow)?;
                bytes
                    .try_reserve_exact(extra)
                    .map_err(|_| Error::OutOfMemory)?;
                while bytes.len() < length {
                    let next = writes.next().ok_or(Error::InvalidWriteRange)?;
                    bytes.try_extend_from_slice(&next.bytes)?;
                }
            }
        }
        requests.try_push(StorageRequest::Write {
            target,
            offset,
            buffer: bytes,
        })?;
    }
    Ok(())
}

/// One exact completed read retained by a restartable operation resolve pass.
#[derive(Debug)]
struct CompletedRead {
    /// Starting device byte offset.
    offset: ByteOffset,
    /// Returned bytes.
    bytes: Vec<u8>,
    /// A covering image may only be replayed to a consumer that discards its gaps.
    scope: StorageReadScope,
    /// Metadata registration provenance preserved from request creation.
    stamp: Option<CacheReadStamp>,
}

/// Only required reads can acquire metadata registration provenance.
#[derive(Clone, Copy, Debug)]
enum ReadSource {
    /// Exact data or stamped metadata.
    Required(Option<CacheReadStamp>),
    /// Unstamped payloads with intervening bytes that must never be published.
    WithGaps,
}

impl ReadSource {
    /// Projects the failure policy without exposing the cache stamp to the lower driver.
    fn scope(self) -> StorageReadScope {
        match self {
            Self::Required(_) => StorageReadScope::Required,
            Self::WithGaps => StorageReadScope::WithGaps,
        }
    }
}

/// A failed cover changes how misses are handled, leaving successful observations intact.
#[derive(Clone, Copy, Debug)]
enum ReadMissPolicy {
    /// Adjacent payloads can share a transfer across a bounded gap.
    AllowGaps,
    /// Isolate every required range for the remainder of this operation.
    RequiredOnly,
}

/// An exact read is either private to the resolving pass or owned by lower I/O.
#[derive(Debug)]
enum TranscriptRead {
    /// No outstanding read.
    Idle,
    /// Read allocated by the current pass and awaiting ownership transfer.
    Prepared {
        /// Device offset selected by the caller.
        offset: ByteOffset,
        /// Owned buffer moved to the lower transfer.
        buffer: Vec<u8>,
        /// Failure policy and metadata provenance selected at the miss.
        source: ReadSource,
    },
    /// The only lower request whose completion this transcript can integrate.
    Submitted {
        /// Checked lower kind, device and exact range.
        expected: StorageRequestIdentity,
        /// Original provenance, retained without borrowing the mount.
        stamp: Option<CacheReadStamp>,
    },
}

/// Per-device read transcript retained by exactly one filesystem operation.
///
/// Resolution code may restart after a completion, but completed reads are served from this
/// transcript. At most one request can be in flight, so no generation lookup or self-reference is
/// required.
#[derive(Debug)]
pub(crate) struct StorageTranscript {
    /// Device selected by this transcript.
    target: StorageTarget,
    /// Validated total device length.
    length: DeviceLength,
    /// Completed exact reads available to later resolve passes.
    completed_reads: Vec<CompletedRead>,
    /// Controls new I/O independently of retained images.
    miss_policy: ReadMissPolicy,
    /// Sole outstanding read and its ownership phase.
    read: TranscriptRead,
}

impl StorageTranscript {
    /// Starts an empty transcript for one concrete device.
    pub(crate) const fn new(target: StorageTarget, length: DeviceLength) -> Self {
        Self {
            target,
            length,
            completed_reads: Vec::new(),
            miss_policy: ReadMissPolicy::AllowGaps,
            read: TranscriptRead::Idle,
        }
    }

    /// Retires whole metadata images before interpreting another current resource version.
    /// Inode validation protects payload and decoded progress, but a cached table block can also
    /// contain an as-yet unobserved neighboring inode. Its raw image cannot acquire new provenance.
    /// Payload completions remain reusable under their owning operation's inode dependencies.
    pub(crate) fn refresh_metadata(&mut self, stamp: CacheReadStamp) {
        self.completed_reads
            .retain(|read| read.stamp.is_none_or(|previous| previous == stamp));
    }

    /// Retires an already decoded stage while retaining a fixed recent-read working set.
    /// Call only after the consumer has retained its semantic progress. Eviction during a
    /// restartable stage could discard reads that the unfinished stage needs to replay.
    /// # Errors
    /// Rejects retirement while lower I/O still owns a request.
    pub(crate) fn retire_decoded_stage(&mut self, retained: usize) -> Result<()> {
        if !matches!(self.read, TranscriptRead::Idle) {
            return Err(Error::OperationSuspended);
        }
        let discard = self.completed_reads.len().saturating_sub(retained);
        self.completed_reads.get(..discard).ok_or(Error::DeviceIo)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the exact drain range is checked immediately before mutation; bulk retirement preserves the bounded suffix without repeated shifts"
        )]
        drop(self.completed_reads.drain(..discard));
        Ok(())
    }

    /// Returns the validated device length.
    pub(crate) const fn len(&self) -> DeviceLength {
        self.length
    }

    /// Reads an exact range from the retained transcript or requests one owned lower transfer.
    /// # Errors
    ///
    /// Rejects out-of-range reads. A transcript miss can fail allocation or suspend for a
    /// new or outstanding read; an exact retained hit needs no new transfer.
    pub(crate) fn read_exact_at(
        &mut self,
        offset: ByteOffset,
        out: &mut [u8],
        stamp: Option<CacheReadStamp>,
    ) -> Result<Option<CacheReadStamp>> {
        let Some(read) = self.read_exact_bytes(offset, out.len(), stamp)? else {
            return Ok(None);
        };
        memory::copy_exact(out, &read.bytes)?;
        Ok(read.stamp)
    }

    /// Moves the newest unstamped read only on an exact match while the transcript is idle.
    /// Other retained matches are copied so they and their stamps remain replayable.
    /// # Errors
    /// Returns exact read, suspension, or fallback allocation failures.
    fn read_owned_mount_window(&mut self, offset: ByteOffset, length: usize) -> Result<Vec<u8>> {
        let newest = if matches!(self.read, TranscriptRead::Idle) {
            self.completed_reads
                .last()
                .filter(|read| read.stamp.is_none())
                .map(core::ptr::from_ref)
        } else {
            None
        };
        let Some(read) = self.read_exact_bytes(offset, length, None)? else {
            return Ok(Vec::new());
        };
        if newest == Some(core::ptr::from_ref(read)) {
            let completed = self.completed_reads.pop().ok_or(Error::DeviceIo)?;
            return Ok(completed.bytes);
        }
        memory::copied_slice(&read.bytes)
    }

    /// Copies a completed exact read without consuming its buffer or stamp.
    /// # Errors
    /// Returns range, suspension, or allocation failures from the exact read or its copy.
    fn read_copied_window(&mut self, offset: ByteOffset, length: usize) -> Result<Vec<u8>> {
        let Some(read) = self.read_exact_bytes(offset, length, None)? else {
            return Ok(Vec::new());
        };
        memory::copied_slice(&read.bytes)
    }

    /// Borrows a completed exact read with its original stamp, or prepares the lower transfer.
    /// # Errors
    /// Returns range, allocation, or suspension failures; an empty read needs no transfer.
    fn read_exact_bytes(
        &mut self,
        offset: ByteOffset,
        byte_count: usize,
        stamp: Option<CacheReadStamp>,
    ) -> Result<Option<&CompletedRead>> {
        self.read_bytes(offset, byte_count, ReadSource::Required(stamp))
    }

    /// A declined covering read leaves no outstanding transfer. Its consumer must
    /// issue required reads for the payloads, including on subsequent resolve passes.
    /// # Errors
    /// Rejects invalid ranges and propagates required allocation failures or suspension.
    fn read_bytes(
        &mut self,
        offset: ByteOffset,
        byte_count: usize,
        source: ReadSource,
    ) -> Result<Option<&CompletedRead>> {
        validate_device_range(self.length, offset, byte_count)?;
        if byte_count == 0 {
            return Ok(None);
        }
        if let Some(read) = self.completed_reads.iter().find(|read| {
            read.offset == offset && read.bytes.len() == byte_count && read.scope == source.scope()
        }) {
            return Ok(Some(read));
        }
        if !matches!(self.read, TranscriptRead::Idle) {
            return Err(Error::OperationSuspended);
        }
        if matches!(
            (self.miss_policy, source),
            (ReadMissPolicy::RequiredOnly, ReadSource::WithGaps)
        ) {
            return Ok(None);
        }
        let buffer = match memory::repeated_vec(0_u8, byte_count) {
            Err(Error::OutOfMemory) if matches!(source, ReadSource::WithGaps) => {
                self.miss_policy = ReadMissPolicy::RequiredOnly;
                return Ok(None);
            }
            result => result?,
        };
        self.read = TranscriptRead::Prepared {
            offset,
            buffer,
            source,
        };
        Err(Error::OperationSuspended)
    }

    /// Moves the pass-built request into lower-I/O ownership.
    /// # Errors
    ///
    /// Returns an invariant error when no read is pending or another transfer is already in flight.
    pub(crate) fn take_pending_request(&mut self) -> Result<StorageRequest> {
        let current = core::mem::replace(&mut self.read, TranscriptRead::Idle);
        let TranscriptRead::Prepared {
            offset,
            buffer,
            source,
        } = current
        else {
            self.read = current;
            return Err(Error::DeviceIo);
        };
        let request = StorageRequest::Read {
            scope: source.scope(),
            target: self.target,
            offset,
            buffer,
        };
        self.read = TranscriptRead::Submitted {
            expected: StorageRequestIdentity::from_request(&request),
            stamp: match source {
                ReadSource::Required(stamp) => stamp,
                ReadSource::WithGaps => None,
            },
        };
        Ok(request)
    }

    /// Integrates the one matching lower completion into this transcript.
    /// # Errors
    ///
    /// Requires one submitted read and consumes its slot before validating the completion.
    /// A covering I/O failure switches the operation to required reads. Propagates
    /// other transfer failures, mismatches and failure to retain the completed buffer.
    pub(crate) fn complete(&mut self, completion: StorageCompletion) -> Result<()> {
        let TranscriptRead::Submitted { expected, stamp } = self.read else {
            return Err(Error::DeviceIo);
        };
        self.read = TranscriptRead::Idle;
        if expected.requires_isolation(&completion) {
            self.miss_policy = ReadMissPolicy::RequiredOnly;
            return Ok(());
        }
        let CompletedStorageTransfer::Read {
            scope,
            offset,
            buffer,
            ..
        } = expected.complete_transfer(completion)?
        else {
            return Err(Error::DeviceIo);
        };
        self.completed_reads.try_push(CompletedRead {
            offset,
            bytes: buffer,
            scope,
            stamp,
        })
    }
}
