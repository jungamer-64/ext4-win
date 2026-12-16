//! Owned, completion-driven storage transfers used by filesystem operations.

use alloc::{borrow::Cow, vec::Vec};

use super::block::{BlockAddress, BlockSize, ByteOffset, DeviceLength};
use super::block_cache::{BlockCacheAccess, CacheReadStamp};
use crate::memory::{self, FallibleVec};
use crate::{Error, Result};

mod transfer;
mod device;

/// One exact completed read retained by a restartable operation resolve pass.
#[derive(Debug)]
struct CompletedRead {
    /// Starting device byte offset.
    offset: ByteOffset,
    /// Returned bytes.
    bytes: Vec<u8>,
    /// Metadata registration provenance preserved from request creation.
    stamp: Option<CacheReadStamp>,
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
        /// Registration provenance selected when the read was prepared.
        stamp: Option<CacheReadStamp>,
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
        validate_device_range(self.length, offset, byte_count)?;
        if byte_count == 0 {
            return Ok(None);
        }
        if let Some(read) = self
            .completed_reads
            .iter()
            .find(|read| read.offset == offset && read.bytes.len() == byte_count)
        {
            return Ok(Some(read));
        }
        if !matches!(self.read, TranscriptRead::Idle) {
            return Err(Error::OperationSuspended);
        }
        let buffer = memory::repeated_vec(0_u8, byte_count)?;
        self.read = TranscriptRead::Prepared {
            offset,
            buffer,
            stamp,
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
            stamp,
        } = current
        else {
            self.read = current;
            return Err(Error::DeviceIo);
        };
        let request = StorageRequest::Read {
            target: self.target,
            offset,
            buffer,
        };
        self.read = TranscriptRead::Submitted {
            expected: StorageRequestIdentity::from_request(&request),
            stamp,
        };
        Ok(request)
    }

    /// Integrates the one matching lower completion into this transcript.
    /// # Errors
    ///
    /// Requires one submitted read and consumes its slot before validating the completion.
    /// Propagates transfer failure or mismatch and failure to retain the completed buffer.
    pub(crate) fn complete(&mut self, completion: StorageCompletion) -> Result<()> {
        let TranscriptRead::Submitted { expected, stamp } = self.read else {
            return Err(Error::DeviceIo);
        };
        self.read = TranscriptRead::Idle;
        let CompletedStorageTransfer::Read { offset, buffer, .. } =
            expected.complete_transfer(completion)?
        else {
            return Err(Error::DeviceIo);
        };
        self.completed_reads.try_push(CompletedRead {
            offset,
            bytes: buffer,
            stamp,
        })
    }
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

    #[test]
    fn copied_mount_window_keeps_the_lower_buffer_for_replay() -> Result<()> {
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
        let offset = ByteOffset::new(1024);
        assert_eq!(
            OperationDevice::new(&mut transcript).read_copied_mount_window(offset, 1024),
            Err(Error::OperationSuspended)
        );
        let mut request = transcript.take_pending_request()?;
        assert_eq!(request.offset(), Some(offset));
        assert_eq!(request.byte_count(), 1024);
        let StorageRequest::Read { buffer, .. } = &mut request else {
            return Err(Error::DeviceIo);
        };
        let lower = buffer.as_ptr();
        buffer.fill(0x42);
        transcript.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            1024,
        ))?;

        let mut window =
            OperationDevice::new(&mut transcript).read_copied_mount_window(offset, 1024)?;
        assert_ne!(window.as_ptr(), lower);
        assert_eq!(window.as_slice(), &[0x42; 1024]);
        window.fill(0);
        let patched = OperationDevice::with_overlay(&mut transcript, &DescriptorOverlay, None)
            .read_copied_mount_window(offset, 1024)?;
        assert_eq!(patched.get(32..64), Some([0x6b; 32].as_slice()));
        let replay = transcript
            .read_exact_bytes(offset, 1024, None)?
            .ok_or(Error::DeviceIo)?;
        assert_eq!(replay.bytes.as_ptr(), lower);
        assert_eq!(replay.bytes.as_slice(), &[0x42; 1024]);
        assert_eq!(replay.stamp, None);
        Ok(())
    }

    #[test]
    fn copied_exact_unstamped_read_ignores_resident_cache_and_preserves_overlay_bytes() -> Result<()>
    {
        use crate::disk::block_cache::{CacheReuse, CacheStorage};

        let block_size = BlockSize::from_superblock_log(0)?;
        let block = BlockAddress::new(1);
        let offset = block_size.offset_of(block)?;
        let stamp = CacheReadStamp::new(1, 2, 3);
        let mut storage = CacheStorage::try_new(block_size, 8192)?;
        storage.insert(block, &[0x19; 1024]);
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
        let mut read = |transcript: &mut StorageTranscript, overlay: &dyn StorageReadOverlay| {
            let cache =
                BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, block_size);
            OperationDevice::with_overlay(transcript, overlay, Some(cache))
                .read_copied_exact_unstamped(1024, || Ok(offset))
        };
        assert_eq!(
            read(&mut transcript, &EmptyOverlay),
            Err(Error::OperationSuspended)
        );
        let mut request = transcript.take_pending_request()?;
        assert_eq!(request.target(), StorageTarget::Filesystem);
        assert_eq!(request.offset(), Some(offset));
        assert_eq!(request.byte_count(), 1024);
        let StorageRequest::Read { buffer, .. } = &mut request else {
            return Err(Error::DeviceIo);
        };
        let lower = buffer.as_ptr();
        buffer.fill(0x42);
        transcript.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            1024,
        ))?;

        let mut image = read(&mut transcript, &EmptyOverlay)?;
        assert_ne!(image.as_ptr(), lower);
        assert_eq!(image.as_slice(), &[0x42; 1024]);
        image.fill(0);
        let mut expected = [0x42; 1024];
        expected
            .get_mut(32..64)
            .ok_or(Error::DeviceRange)?
            .fill(0x6b);
        assert_eq!(
            read(&mut transcript, &DescriptorOverlay)?.as_slice(),
            expected
        );

        let retained = transcript
            .read_exact_bytes(offset, 1024, None)?
            .ok_or(Error::DeviceIo)?;
        assert_eq!(retained.bytes.as_ptr(), lower);
        assert_eq!(retained.bytes.as_slice(), &[0x42; 1024]);
        assert_eq!(retained.stamp, None);
        let cache = BlockCacheAccess::new(CacheReuse::Lookup(&mut storage), stamp, block_size);
        let mut cached = [0; 1024];
        assert!(cache.read(block, 0..cached.len(), &mut cached));
        assert_eq!(cached, [0x19; 1024]);
        Ok(())
    }

    #[test]
    fn inspected_exact_read_borrows_only_the_passthrough_transcript() -> Result<()> {
        use crate::disk::block_cache::{CacheReuse, CacheStorage};

        let block_size = BlockSize::from_superblock_log(0)?;
        let block = BlockAddress::new(1);
        let offset = block_size.offset_of(block)?;
        let stamp = CacheReadStamp::new(1, 2, 3);
        let mut storage = CacheStorage::try_new(block_size, 8192)?;
        storage.insert(block, &[0x19; 1024]);
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
        {
            let cache =
                BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, block_size);
            let mut device =
                OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(cache));
            assert_eq!(
                device.read_exact_for_inspection(1024, || Ok(offset)),
                Err(Error::OperationSuspended)
            );
        }
        let mut request = transcript.take_pending_request()?;
        assert_eq!(request.target(), StorageTarget::Filesystem);
        assert_eq!(
            (request.offset(), request.byte_count()),
            (Some(offset), 1024)
        );
        let StorageRequest::Read { buffer, .. } = &mut request else {
            return Err(Error::DeviceIo);
        };
        let lower = buffer.as_ptr();
        buffer.fill(0x42);
        transcript.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            1024,
        ))?;

        let cases: [(&dyn StorageReadOverlay, bool); 2] =
            [(&EmptyOverlay, true), (&DescriptorOverlay, false)];
        for (overlay, borrows) in cases {
            let cache =
                BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, block_size);
            let mut device = OperationDevice::with_overlay(&mut transcript, overlay, Some(cache));
            let bytes = device.read_exact_for_inspection(1024, || Ok(offset))?;
            assert_eq!(matches!(bytes, Cow::Borrowed(_)), borrows);
            assert_eq!(bytes.as_ptr() == lower, borrows);
            let mut expected = [0x42; 1024];
            if !borrows {
                expected
                    .get_mut(32..64)
                    .ok_or(Error::DeviceRange)?
                    .fill(0x6b);
            }
            assert_eq!(bytes.as_ref(), expected);
        }
        assert_eq!(
            OperationDevice::new(&mut transcript)
                .read_exact_for_inspection(1024, || Ok(ByteOffset::new(4095))),
            Err(Error::DeviceRange)
        );
        let retained = transcript
            .read_exact_bytes(offset, 1024, None)?
            .ok_or(Error::DeviceIo)?;
        assert_eq!(retained.bytes.as_ptr(), lower);
        assert_eq!(retained.bytes.as_slice(), &[0x42; 1024]);
        assert_eq!(retained.stamp, None);
        let cache = BlockCacheAccess::new(CacheReuse::Lookup(&mut storage), stamp, block_size);
        let mut cached = [0; 1024];
        assert!(cache.read(block, 0..cached.len(), &mut cached));
        assert_eq!(cached, [0x19; 1024]);
        Ok(())
    }

    #[test]
    fn mount_window_preserves_older_and_stamped_exact_reads() -> Result<()> {
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(8192));
        let issued = CacheReadStamp::new(1, 2, 3);
        let reads = [
            (ByteOffset::new(1024), None, 1),
            (ByteOffset::new(2048), Some(issued), 2),
        ];
        for (offset, stamp, byte) in reads {
            assert!(matches!(
                transcript.read_exact_bytes(offset, 1024, stamp),
                Err(Error::OperationSuspended)
            ));
            let mut request = transcript.take_pending_request()?;
            let StorageRequest::Read { buffer, .. } = &mut request else {
                return Err(Error::DeviceIo);
            };
            buffer.fill(byte);
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                1024,
            ))?;
        }
        for (offset, expected_stamp, byte) in reads {
            let copied =
                OperationDevice::new(&mut transcript).read_owned_mount_window(offset, 1024)?;
            assert_eq!(copied.as_slice(), &[byte; 1024]);
            assert_eq!(
                OperationDevice::new(&mut transcript).read_copied_mount_window(offset, 1024)?,
                copied
            );
            let mut replay = [0; 1024];
            assert_eq!(
                transcript.read_exact_at(offset, &mut replay, None)?,
                expected_stamp
            );
            assert_eq!(replay, [byte; 1024]);
        }
        Ok(())
    }

    #[test]
    fn pending_transfer_exposes_successor_only_after_complete_success() -> Result<()> {
        let request = || {
            Ok(StorageRequest::Write {
                target: StorageTarget::Filesystem,
                offset: ByteOffset::new(4096),
                buffer: memory::repeated_vec(0x5a, 512)?,
            })
        };
        let (transfer, pending) = PendingStorageTransfer::submit(request()?, 7_u8);
        assert_eq!(
            pending.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(transfer),
                511
            )),
            Err(Error::DeviceIo)
        );
        let (transfer, pending) = PendingStorageTransfer::submit(request()?, 7_u8);
        assert_eq!(
            pending.complete(StorageCompletion::failure(
                CompletedStorageTransfer::from_request(transfer),
                Error::OperationCancelled
            )),
            Err(Error::OperationCancelled)
        );
        let (transfer, pending) = PendingStorageTransfer::submit(request()?, 7_u8);
        assert_eq!(
            pending.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(transfer),
                512
            )),
            Ok(7)
        );
        Ok(())
    }

    /// Leaves every range uncovered so the test observes reads from the transcript.
    #[derive(Debug)]
    struct EmptyOverlay;

    impl StorageReadOverlay for EmptyOverlay {
        fn is_passthrough(&self) -> bool {
            true
        }

        fn read(
            &self,
            _target: StorageTarget,
            _offset: ByteOffset,
            _out: &mut [u8],
        ) -> Result<bool> {
            Ok(false)
        }

        fn apply(
            &self,
            _target: StorageTarget,
            _offset: ByteOffset,
            _out: &mut [u8],
        ) -> Result<()> {
            Ok(())
        }
    }

    /// One descriptor-sized replacement in a real filesystem block.
    #[derive(Debug)]
    struct DescriptorOverlay;

    impl StorageReadOverlay for DescriptorOverlay {
        fn read(&self, _: StorageTarget, offset: ByteOffset, out: &mut [u8]) -> Result<bool> {
            if offset.get() != 1056 || out.len() != 32 {
                return Ok(false);
            }
            out.fill(0x6b);
            Ok(true)
        }

        fn apply(&self, _: StorageTarget, offset: ByteOffset, out: &mut [u8]) -> Result<()> {
            if offset.get() == 1024 {
                out.get_mut(32..64).ok_or(Error::DeviceRange)?.fill(0x6b);
            }
            Ok(())
        }
    }

    #[test]
    fn resident_metadata_ranges_require_cache_authority_and_no_overlay_work() -> Result<()> {
        use crate::disk::block_cache::{CacheReuse, CacheStorage};

        let block_size = BlockSize::from_superblock_log(0)?;
        let block = BlockAddress::new(1);
        let offset = block_size.offset_of(block)?;
        let stamp = CacheReadStamp::new(1, 2, 3);
        let mut storage = CacheStorage::try_new(block_size, 8192)?;
        let mut block_bytes = memory::repeated_vec(0x42_u8, 1024)?;
        block_bytes
            .get_mut(32..64)
            .ok_or(Error::DeviceRange)?
            .fill(0x53);
        storage.insert(block, &block_bytes);
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
        let cache = BlockCacheAccess::new(CacheReuse::Lookup(&mut storage), stamp, block_size);
        let device = OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(cache));
        for (range, expected) in [(0..32, 0x42), (32..64, 0x53)] {
            let copied = device.copy_resident_metadata_range(offset, block_size, range)?;
            assert_eq!(copied.as_deref(), Some([expected; 32].as_slice()));
        }
        assert_eq!(
            device.copy_resident_metadata_range(ByteOffset::new(2048), block_size, 0..32)?,
            None
        );
        assert!(matches!(
            transcript.take_pending_request(),
            Err(Error::DeviceIo)
        ));

        let cache = BlockCacheAccess::new(CacheReuse::Lookup(&mut storage), stamp, block_size);
        let device =
            OperationDevice::with_overlay(&mut transcript, &DescriptorOverlay, Some(cache));
        assert_eq!(
            device.copy_resident_metadata_range(offset, block_size, 32..64)?,
            None
        );
        for reuse in [CacheReuse::Disabled, CacheReuse::Detached] {
            let cache = BlockCacheAccess::new(reuse, stamp, block_size);
            let device = OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(cache));
            assert_eq!(
                device.copy_resident_metadata_range(offset, block_size, 32..64)?,
                None
            );
        }

        let mut out = memory::repeated_vec(0_u8, 1024)?;
        let mut read = |transcript: &mut StorageTranscript| {
            let cache = BlockCacheAccess::new(CacheReuse::Disabled, stamp, block_size);
            OperationDevice::with_overlay(transcript, &DescriptorOverlay, Some(cache))
                .read_metadata_exact_at(offset, &mut out)
        };
        assert_eq!(read(&mut transcript), Err(Error::OperationSuspended));
        let mut request = transcript.take_pending_request()?;
        assert_eq!(request.offset(), Some(offset));
        assert_eq!(request.byte_count(), 1024);
        let StorageRequest::Read { buffer, .. } = &mut request else {
            return Err(Error::DeviceIo);
        };
        buffer.fill(0x42);
        transcript.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            1024,
        ))?;
        read(&mut transcript)?;
        assert_eq!(out.get(32..64), Some([0x6b; 32].as_slice()));
        Ok(())
    }

    #[test]
    fn whole_metadata_block_replays_directly_and_registers_only_its_original_stamp() -> Result<()> {
        use crate::disk::block::{BlockAddress, BlockSize};
        use crate::disk::block_cache::{CacheReuse, CacheStorage};

        let block_size = BlockSize::from_superblock_log(0)?;
        let block = BlockAddress::new(1);
        let offset = block_size.offset_of(block)?;
        let issued = CacheReadStamp::new(1, 2, 3);
        let successor = CacheReadStamp::new(1, 2, 4);
        for replay in [issued, successor] {
            let mut storage = CacheStorage::try_new(block_size, 8192)?;
            let mut transcript =
                StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
            let mut out = memory::repeated_vec(0xa5_u8, 1024)?;
            let mut read = |transcript: &mut StorageTranscript, stamp, out: &mut [u8]| {
                let cache =
                    BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, block_size);
                OperationDevice::with_overlay(transcript, &EmptyOverlay, Some(cache))
                    .read_metadata_exact_at(offset, out)
            };
            assert_eq!(
                read(&mut transcript, issued, &mut out),
                Err(Error::OperationSuspended)
            );
            assert!(out.iter().all(|byte| *byte == 0xa5));
            let mut request = transcript.take_pending_request()?;
            assert_eq!(request.offset(), Some(offset));
            assert_eq!(request.byte_count(), out.len());
            let StorageRequest::Read { buffer, .. } = &mut request else {
                return Err(Error::DeviceIo);
            };
            buffer.fill(0x42);
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                out.len(),
            ))?;
            read(&mut transcript, replay, &mut out)?;
            assert!(out.iter().all(|byte| *byte == 0x42));
            out.fill(0);
            let cache = BlockCacheAccess::new(CacheReuse::Lookup(&mut storage), replay, block_size);
            assert_eq!(cache.read(block, 0..out.len(), &mut out), issued == replay);
            if issued == replay {
                assert!(out.iter().all(|byte| *byte == 0x42));
            }
        }
        Ok(())
    }

    /// Completes the aligned request with distinguishable neighboring inode-table records.
    /// # Errors
    /// Propagates request/transfer and fixture range failures.
    fn complete_metadata_table_block(
        transcript: &mut StorageTranscript,
        offset: ByteOffset,
    ) -> Result<()> {
        let mut request = transcript.take_pending_request()?;
        assert_eq!(request.target(), StorageTarget::Filesystem);
        assert_eq!(request.offset(), Some(offset));
        assert_eq!(request.byte_count(), 1024);
        let StorageRequest::Read { buffer, .. } = &mut request else {
            return Err(Error::DeviceIo);
        };
        buffer.fill(0x42);
        buffer
            .get_mut(128..256)
            .ok_or(Error::DeviceRange)?
            .fill(0x53);
        buffer
            .get_mut(384..512)
            .ok_or(Error::DeviceRange)?
            .fill(0x64);
        transcript.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            1024,
        ))
    }

    #[test]
    fn bare_descriptor_ranges_share_the_original_block_and_stamp() -> Result<()> {
        let block_size = BlockSize::from_superblock_log(0)?;
        let offset = ByteOffset::new(2048);
        for stamp in [None, Some(CacheReadStamp::new(1, 2, 3))] {
            let mut transcript =
                StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
            if stamp.is_some() {
                assert!(matches!(
                    transcript.read_exact_bytes(offset, 1024, stamp),
                    Err(Error::OperationSuspended)
                ));
            } else {
                assert_eq!(
                    OperationDevice::new(&mut transcript).read_descriptor_range(
                        offset,
                        block_size,
                        64..128
                    ),
                    Err(Error::OperationSuspended)
                );
            }
            complete_metadata_table_block(&mut transcript, offset)?;
            let original = transcript
                .completed_reads
                .first()
                .ok_or(Error::DeviceIo)?
                .bytes
                .as_ptr();
            for (range, byte) in [(64..128, 0x42), (128..192, 0x53), (64..128, 0x42)] {
                let mut descriptor = OperationDevice::new(&mut transcript)
                    .read_descriptor_range(offset, block_size, range)?
                    .ok_or(Error::DeviceIo)?;
                assert_eq!(descriptor.as_slice(), &[byte; 64]);
                descriptor.fill(0);
                transcript.retire_decoded_stage(1)?;
            }
            let retained = transcript.completed_reads.first().ok_or(Error::DeviceIo)?;
            assert_eq!(retained.bytes.as_ptr(), original);
            assert_eq!(retained.stamp, stamp);
            assert_eq!(
                OperationDevice::with_overlay(&mut transcript, &DescriptorOverlay, None)
                    .read_descriptor_range(offset, block_size, 64..128)?,
                None
            );
        }
        Ok(())
    }

    #[test]
    fn mounted_descriptor_misses_keep_the_whole_block_and_original_stamp() -> Result<()> {
        use crate::disk::block_cache::{CacheReuse, CacheStorage};

        let size = BlockSize::from_superblock_log(0)?;
        let block = BlockAddress::new(2);
        let offset = size.offset_of(block)?;
        let length = DeviceLength::from_bytes(4096);
        let issued = CacheReadStamp::new(1, 2, 3);
        let successor = CacheReadStamp::new(1, 2, 4);
        for (original, replay) in [
            (Some(issued), issued),
            (Some(issued), successor),
            (None, issued),
        ] {
            let mut storage = CacheStorage::try_new(size, 8192)?;
            let mut transcript = StorageTranscript::new(StorageTarget::Filesystem, length);
            let mut device = if let Some(stamp) = original {
                let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, size);
                OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(cache))
            } else {
                OperationDevice::new(&mut transcript)
            };
            assert_eq!(
                device.read_descriptor_range(offset, size, 128..192),
                Err(Error::OperationSuspended)
            );
            complete_metadata_table_block(&mut transcript, offset)?;
            let pointer = transcript
                .completed_reads
                .first()
                .ok_or(Error::DeviceIo)?
                .bytes
                .as_ptr();
            let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), replay, size);
            let mut device =
                OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(cache));
            let mut selected = device
                .read_descriptor_range(offset, size, 128..192)?
                .ok_or(Error::DeviceIo)?;
            assert_eq!(selected.as_slice(), &[0x53; 64]);
            selected.fill(0);
            assert_eq!(
                device
                    .read_descriptor_range(offset, size, 96..128)?
                    .as_deref(),
                Some([0x42; 32].as_slice())
            );
            let retained = transcript.completed_reads.first().ok_or(Error::DeviceIo)?;
            assert_eq!(retained.bytes.as_ptr(), pointer);
            assert_eq!(retained.stamp, original);
            assert_eq!(retained.bytes.get(128..192), Some([0x53; 64].as_slice()));

            let mut fresh = StorageTranscript::new(StorageTarget::Filesystem, length);
            let lookup = BlockCacheAccess::new(CacheReuse::Lookup(&mut storage), replay, size);
            let admitted = original == Some(replay);
            assert_eq!(
                lookup.resident_range(block, 0..1024),
                admitted.then_some(retained.bytes.as_slice())
            );
            let mut device = OperationDevice::with_overlay(&mut fresh, &EmptyOverlay, Some(lookup));
            assert_eq!(
                device
                    .read_descriptor_range(offset, size, 384..416)?
                    .as_deref(),
                admitted.then_some([0x64; 32].as_slice())
            );
        }
        Ok(())
    }

    #[test]
    fn cold_descriptor_ranges_keep_other_cache_and_overlay_fallbacks() -> Result<()> {
        use crate::disk::block_cache::{CacheReuse, CacheStorage};

        let size = BlockSize::from_superblock_log(0)?;
        let offset = ByteOffset::new(2048);
        let mut storage = CacheStorage::try_new(size, 8192)?;
        let stamp = CacheReadStamp::new(1, 2, 3);
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
        for reuse in [
            CacheReuse::Lookup(&mut storage),
            CacheReuse::Detached,
            CacheReuse::Disabled,
        ] {
            let cache = BlockCacheAccess::new(reuse, stamp, size);
            let mut device =
                OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(cache));
            assert_eq!(device.read_descriptor_range(offset, size, 32..64)?, None);
        }
        let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, size);
        let mut layered =
            OperationDevice::with_overlay(&mut transcript, &DescriptorOverlay, Some(cache));
        assert_eq!(layered.read_descriptor_range(offset, size, 32..64)?, None);
        let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, size);
        let mut plain = OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(cache));
        assert_eq!(plain.read_descriptor_range(offset, size, 128..256)?, None);
        assert_eq!(
            plain.read_descriptor_range(offset, BlockSize::from_superblock_log(1)?, 0..64)?,
            None
        );
        assert!(matches!(transcript.read, TranscriptRead::Idle));
        Ok(())
    }

    #[test]
    fn partial_metadata_misses_replay_subranges_with_the_original_stamp() -> Result<()> {
        use crate::disk::block_cache::{CacheReuse, CacheStorage};

        let block_size = BlockSize::from_superblock_log(0)?;
        let block = BlockAddress::new(1);
        let offset = block_size.offset_of(block)?;
        let first = ByteOffset::new(1152);
        let neighbor = ByteOffset::new(1408);
        let issued = CacheReadStamp::new(1, 2, 3);
        let successor = CacheReadStamp::new(1, 2, 4);
        let length = DeviceLength::from_bytes(4096);
        for replay in [issued, successor] {
            let mut storage = CacheStorage::try_new(block_size, 8192)?;
            let mut transcript = StorageTranscript::new(StorageTarget::Filesystem, length);
            let mut out = [0xa5; 128];
            let read = |transcript: &mut StorageTranscript,
                        reuse: CacheReuse<'_>,
                        stamp,
                        position,
                        out: &mut [u8]| {
                let cache = Some(BlockCacheAccess::new(reuse, stamp, block_size));
                let mut device = if replay == issued {
                    OperationDevice {
                        transcript,
                        overlay: None,
                        cache,
                    }
                } else {
                    OperationDevice::with_overlay(transcript, &EmptyOverlay, cache)
                };
                device.read_metadata_exact_at(position, out)
            };
            assert_eq!(
                read(
                    &mut transcript,
                    CacheReuse::Register(&mut storage),
                    issued,
                    first,
                    &mut out
                ),
                Err(Error::OperationSuspended)
            );
            assert_eq!(out, [0xa5; 128]);
            complete_metadata_table_block(&mut transcript, offset)?;
            read(
                &mut transcript,
                CacheReuse::Register(&mut storage),
                replay,
                first,
                &mut out,
            )?;
            assert_eq!(out, [0x53; 128]);
            read(
                &mut transcript,
                CacheReuse::Detached,
                replay,
                neighbor,
                &mut out,
            )?;
            assert_eq!(out, [0x64; 128]);
            assert!(matches!(
                transcript.take_pending_request(),
                Err(Error::DeviceIo)
            ));

            let mut fresh = StorageTranscript::new(StorageTarget::Filesystem, length);
            let lookup = read(
                &mut fresh,
                CacheReuse::Lookup(&mut storage),
                replay,
                neighbor,
                &mut out,
            );
            if replay == issued {
                lookup?;
                assert_eq!(out, [0x64; 128]);
                assert!(matches!(fresh.take_pending_request(), Err(Error::DeviceIo)));
            } else {
                assert_eq!(lookup, Err(Error::OperationSuspended));
                transcript.refresh_metadata(successor);
                out.fill(0xa5);
                assert_eq!(
                    read(
                        &mut transcript,
                        CacheReuse::Detached,
                        successor,
                        neighbor,
                        &mut out
                    ),
                    Err(Error::OperationSuspended)
                );
                assert_eq!(out, [0xa5; 128]);
                let renewed = transcript.take_pending_request()?;
                assert_eq!(renewed.target(), StorageTarget::Filesystem);
                assert_eq!(renewed.offset(), Some(offset));
                assert_eq!(renewed.byte_count(), 1024);
            }
        }
        Ok(())
    }

    #[test]
    fn disabled_cache_retires_metadata_and_keeps_payload() -> Result<()> {
        use crate::disk::block::BlockSize;
        use crate::disk::block_cache::CacheReuse;

        let target = StorageTarget::Filesystem;
        let mut transcript = StorageTranscript::new(target, DeviceLength::from_bytes(4096));
        let block_size = BlockSize::from_superblock_log(0)?;
        let stamp = CacheReadStamp::new(1, 2, 3);
        let payload = ByteOffset::new(0);
        let metadata = ByteOffset::new(128);
        let mut bytes = [0_u8; 8];
        for (offset, provenance) in [(payload, None), (metadata, Some(stamp))] {
            let result = if let Some(stamp) = provenance {
                let cache = BlockCacheAccess::new(CacheReuse::Disabled, stamp, block_size);
                OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(cache))
                    .read_metadata_exact_at(offset, &mut bytes)
            } else {
                OperationDevice::new(&mut transcript).read_exact_at(offset, &mut bytes)
            };
            assert_eq!(result, Err(Error::OperationSuspended));
            let request = transcript.take_pending_request()?;
            assert!(matches!(
                transcript.take_pending_request(),
                Err(Error::DeviceIo)
            ));
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                bytes.len(),
            ))?;
        }
        let successor = CacheReadStamp::new(1, 2, 4);
        transcript.refresh_metadata(successor);
        assert_eq!(
            transcript.read_exact_at(payload, &mut bytes, None),
            Ok(None)
        );
        assert_eq!(
            transcript.read_exact_at(metadata, &mut bytes, Some(successor)),
            Err(Error::OperationSuspended),
        );
        Ok(())
    }

    /// # Panics
    /// Fails if a read acknowledges a write at the same offset or the matching write is rejected.
    #[test]
    fn completion_kind_is_part_of_the_transfer_identity() {
        let request = || StorageRequest::Write {
            target: StorageTarget::Filesystem,
            offset: ByteOffset::new(4096),
            buffer: Vec::new(),
        };
        let wrong = CompletedStorageTransfer::Read {
            target: StorageTarget::Filesystem,
            offset: ByteOffset::new(4096),
            buffer: Vec::new(),
        };
        assert_eq!(
            StorageRequestIdentity::from_request(&request())
                .complete(StorageCompletion::success(wrong, 0)),
            Err(Error::DeviceIo),
        );
        assert_eq!(
            StorageRequestIdentity::from_request(&request()).complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request()),
                0,
            )),
            Ok(()),
        );
    }
}
