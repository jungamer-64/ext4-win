//! Linear ownership of submitted buffers and exact completion matching.

use super::StorageReadOverlay;
use crate::{ByteOffset, Error, Result};
use alloc::vec::Vec;

/// Physical device selected by one storage transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageTarget {
    /// The ext4 filesystem device.
    Filesystem,
    /// A separately supplied JBD2 journal device.
    ExternalJournal,
}

/// Whether a medium error can be attributed to bytes the operation requires.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageReadScope {
    /// A failed read concerns a required range and follows normal media failure policy.
    Required,
    /// The range includes gaps between payloads. Return the failure to the resolver
    /// before declaring the volume unreliable so it can isolate the required reads.
    WithGaps,
}

/// One owned lower-storage request.
///
/// The transfer buffer is never borrowed from an operation. The request moves into the lower-I/O
/// envelope and returns inside [`StorageCompletion`].
#[derive(Debug)]
pub enum StorageRequest {
    /// Read exactly the owned buffer length from one device offset.
    Read {
        /// Determines whether failure requires isolation before media classification.
        scope: StorageReadScope,
        /// Device selected for the transfer.
        target: StorageTarget,
        /// Starting byte offset.
        offset: ByteOffset,
        /// Owned destination buffer, zero-filled before submission.
        buffer: Vec<u8>,
    },
    /// Write the complete owned byte image at one device offset.
    Write {
        /// Device selected for the transfer.
        target: StorageTarget,
        /// Starting byte offset.
        offset: ByteOffset,
        /// Owned source buffer.
        buffer: Vec<u8>,
    },
    /// Persist all preceding writes issued to the selected device.
    Flush {
        /// Device selected for the flush.
        target: StorageTarget,
    },
}

impl StorageRequest {
    /// Device selected for this transfer.
    #[must_use]
    pub const fn target(&self) -> StorageTarget {
        match self {
            Self::Read { target, .. } | Self::Write { target, .. } | Self::Flush { target } => {
                *target
            }
        }
    }

    /// Starting byte offset for a data transfer.
    #[must_use]
    pub const fn offset(&self) -> Option<ByteOffset> {
        match self {
            Self::Read { offset, .. } | Self::Write { offset, .. } => Some(*offset),
            Self::Flush { .. } => None,
        }
    }

    /// Requested byte count, or zero for a flush.
    #[must_use]
    pub fn byte_count(&self) -> usize {
        match self {
            Self::Read { buffer, .. } | Self::Write { buffer, .. } => buffer.len(),
            Self::Flush { .. } => 0,
        }
    }
}

/// Transfer returned after the lower stack has stopped using its IRP and buffer.
#[derive(Debug)]
pub enum CompletedStorageTransfer {
    /// A read buffer filled by the lower device.
    Read {
        /// Preserved across submission and completion to identify the read being resolved.
        scope: StorageReadScope,
        /// Device selected for the transfer.
        target: StorageTarget,
        /// Starting byte offset.
        offset: ByteOffset,
        /// Owned completed buffer.
        buffer: Vec<u8>,
    },
    /// A write whose source buffer has been released by the lower device.
    Write {
        /// Device selected for the transfer.
        target: StorageTarget,
        /// Starting byte offset.
        offset: ByteOffset,
        /// Owned completed buffer.
        buffer: Vec<u8>,
    },
    /// A completed device flush.
    Flush {
        /// Device selected for the flush.
        target: StorageTarget,
    },
}

impl CompletedStorageTransfer {
    /// Reclaims one submitted request after the lower stack has finished with its resources.
    #[must_use]
    pub fn from_request(request: StorageRequest) -> Self {
        match request {
            StorageRequest::Read {
                scope,
                target,
                offset,
                buffer,
            } => Self::Read {
                scope,
                target,
                offset,
                buffer,
            },
            StorageRequest::Write {
                target,
                offset,
                buffer,
            } => Self::Write {
                target,
                offset,
                buffer,
            },
            StorageRequest::Flush { target } => Self::Flush { target },
        }
    }

    /// Device selected for this completed transfer.
    #[must_use]
    pub const fn target(&self) -> StorageTarget {
        match self {
            Self::Read { target, .. } | Self::Write { target, .. } | Self::Flush { target } => {
                *target
            }
        }
    }

    /// Number of data bytes owned by this transfer.
    #[must_use]
    pub fn byte_count(&self) -> usize {
        match self {
            Self::Read { buffer, .. } | Self::Write { buffer, .. } => buffer.len(),
            Self::Flush { .. } => 0,
        }
    }
}

/// One concrete lower-storage completion delivered to the suspended operation.
#[derive(Debug)]
pub struct StorageCompletion {
    /// Completed transfer and its returned owned buffer.
    transfer: CompletedStorageTransfer,
    /// Exact information byte count reported by the lower stack.
    information: usize,
    /// Terminal domain result after the driver has applied retry policy.
    result: Result<()>,
}

impl StorageCompletion {
    /// Builds a successful lower-storage completion.
    #[must_use]
    pub const fn success(transfer: CompletedStorageTransfer, information: usize) -> Self {
        Self {
            transfer,
            information,
            result: Ok(()),
        }
    }

    /// Builds a failed lower-storage completion after retry policy has terminated.
    #[must_use]
    pub const fn failure(transfer: CompletedStorageTransfer, error: Error) -> Self {
        Self {
            transfer,
            information: 0,
            result: Err(error),
        }
    }

    /// Returns the completed transfer's device target.
    #[must_use]
    pub const fn target(&self) -> StorageTarget {
        self.transfer.target()
    }

    /// Applies immutable prospective bytes only to an exact successful read completion.
    /// # Errors
    /// Returns overlay coordinate or copy failure; writes, flushes and failed reads retain their outcome.
    pub(crate) fn apply_overlay(mut self, overlay: &dyn StorageReadOverlay) -> Result<Self> {
        if self.result.is_ok()
            && let CompletedStorageTransfer::Read {
                target,
                offset,
                buffer,
                ..
            } = &mut self.transfer
            && self.information == buffer.len()
        {
            overlay.apply(*target, *offset, buffer)?;
        }
        Ok(self)
    }

    /// Consumes the completion into its owned parts.
    pub fn into_parts(self) -> (CompletedStorageTransfer, usize, Result<()>) {
        (self.transfer, self.information, self.result)
    }
}

/// Allocation-free identity retained while one owned request is in the lower stack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageRequestIdentity {
    /// Operation whose completion may advance this request.
    kind: TransferKind,
    /// Device selected for the request.
    target: StorageTarget,
    /// Data-transfer offset, absent for flushes.
    offset: Option<ByteOffset>,
    /// Exact transfer byte count.
    byte_count: usize,
}

/// Storage operations with distinct completion semantics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TransferKind {
    /// Bytes read from storage.
    Read(StorageReadScope),
    /// Bytes accepted for writing.
    Write,
    /// Device durability barrier.
    Flush,
}

impl StorageRequestIdentity {
    /// Independent writes must never share a sector, including the bytes
    /// covered by a lower read-modify-write. Keep unaligned ranges serial.
    pub(crate) fn independent(self, other: Self, sector_bytes: u32) -> bool {
        let sector = u64::from(sector_bytes);
        let range = |request: Self| {
            let start = request.offset?.get();
            let bytes = u64::try_from(request.byte_count).ok()?;
            (request.kind == TransferKind::Write
                && request.target == StorageTarget::Filesystem
                && bytes != 0
                && start.is_multiple_of(sector)
                && bytes.is_multiple_of(sector))
            .then_some((start, start.checked_add(bytes)?))
        };
        if !sector.is_power_of_two() {
            return false;
        }
        let (Some((a, b)), Some((c, d))) = (range(self), range(other)) else {
            return false;
        };
        b <= c || d <= a
    }

    /// Captures the fields required to validate the matching completion.
    pub fn from_request(request: &StorageRequest) -> Self {
        Self {
            kind: match request {
                StorageRequest::Read { scope, .. } => TransferKind::Read(*scope),
                StorageRequest::Write { .. } => TransferKind::Write,
                StorageRequest::Flush { .. } => TransferKind::Flush,
            },
            target: request.target(),
            offset: request.offset(),
            byte_count: request.byte_count(),
        }
    }

    /// Validates and consumes the matching completion after lower-buffer use has ended.
    /// # Errors
    ///
    /// Propagates lower failure or rejects an identity or size mismatch using the same
    /// checks as `complete_transfer`. No completed buffer is returned to the caller.
    pub fn complete(self, completion: StorageCompletion) -> Result<()> {
        self.complete_transfer(completion).map(|_transfer| ())
    }

    /// Validates a matching completion and returns ownership of its completed transfer.
    /// # Errors
    ///
    /// Propagates lower failure first. Otherwise the transfer kind, target and offset must
    /// match, and both the buffer size and reported count must equal the expected length.
    /// A flush has no offset and expects zero bytes.
    pub fn complete_transfer(
        self,
        completion: StorageCompletion,
    ) -> Result<CompletedStorageTransfer> {
        let (transfer, information, result) = completion.into_parts();
        result?;
        if self.matches(&transfer) && information == self.byte_count {
            Ok(transfer)
        } else {
            Err(Error::DeviceIo)
        }
    }

    /// Only a failed, matching covering read can be replaced by individual payload reads.
    /// Cancellation, media verification and malformed completions must reach the owner.
    pub(super) fn requires_isolation(self, completion: &StorageCompletion) -> bool {
        self.kind == TransferKind::Read(StorageReadScope::WithGaps)
            && matches!(completion.result, Err(Error::DeviceIo | Error::OutOfMemory))
            && self.matches(&completion.transfer)
    }

    /// The returned allocation identifies the request even when no bytes were transferred.
    fn matches(self, transfer: &CompletedStorageTransfer) -> bool {
        let (kind, target, offset, byte_count) = match transfer {
            CompletedStorageTransfer::Read {
                scope,
                target,
                offset,
                buffer,
            } => (
                TransferKind::Read(*scope),
                *target,
                Some(*offset),
                buffer.len(),
            ),
            CompletedStorageTransfer::Write {
                target,
                offset,
                buffer,
            } => (TransferKind::Write, *target, Some(*offset), buffer.len()),
            CompletedStorageTransfer::Flush { target } => (TransferKind::Flush, *target, None, 0),
        };
        kind == self.kind
            && target == self.target
            && offset == self.offset
            && byte_count == self.byte_count
    }
}

/// Successor owned by exactly one outstanding storage transfer.
///
/// A failed completion consumes this continuation. A write or flush may already have affected
/// storage; the owner must reconcile its journal/device before acquiring another mutation.
#[derive(Debug)]
pub struct PendingStorageTransfer<Next> {
    /// Exact operation and range whose successful completion reveals the successor.
    expected: StorageRequestIdentity,
    /// Inaccessible until the matching storage transfer completes successfully.
    next: Next,
}

impl<Next> PendingStorageTransfer<Next> {
    /// Transfers the request while retaining its only success continuation.
    pub(crate) fn submit(request: StorageRequest, next: Next) -> (StorageRequest, Self) {
        let expected = StorageRequestIdentity::from_request(&request);
        (request, Self { expected, next })
    }

    /// Transfers both obligations to a group that validates every member
    /// before making its continuation available.
    pub(crate) fn into_obligation(self) -> (StorageRequestIdentity, Next) {
        (self.expected, self.next)
    }

    /// Consumes one exact successful completion before exposing the successor.
    /// # Errors
    /// Consumes the successor on lower failure or a transfer identity or length mismatch.
    pub fn complete(self, completion: StorageCompletion) -> Result<Next> {
        self.expected.complete(completion)?;
        Ok(self.next)
    }
}
