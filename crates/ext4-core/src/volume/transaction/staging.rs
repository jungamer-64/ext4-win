//! Staged transaction images.

#[cfg(test)]
use crate::disk::block::DeviceLength;
use crate::disk::block::{BlockAddress, ByteOffset};
use crate::disk::storage::OperationDevice;
use crate::disk_format::inode::FileDataPersistence;
#[cfg(test)]
use crate::disk_format::superblock::Superblock;
use crate::disk_format::superblock::{BlockGroupId, FreeClusterDelta};
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
#[cfg(test)]
use crate::protection::fscrypt::FscryptKeySet;
#[cfg(test)]
use crate::volume::view::EpochReadView;
use alloc::{borrow::Cow, vec::Vec};

use super::*;
/// One checked file-block update before it reaches an owned stage.
enum FileWritePayload<'a> {
    /// Bytes the caller has already allocated for staging.
    Owned(Vec<u8>),
    /// Caller storage lent until a journal image owns its next contents.
    Borrowed(&'a [u8]),
    /// Zero fill for a plaintext partial journaled block update.
    Zeroes(usize),
}

impl FileWritePayload<'_> {
    /// Number of bytes this update replaces in its physical block.
    fn len(&self) -> usize {
        match self {
            Self::Owned(bytes) => bytes.len(),
            Self::Borrowed(bytes) => bytes.len(),
            Self::Zeroes(len) => *len,
        }
    }

    /// Obtains an owned image when there is no resident destination for the update.
    /// # Errors
    /// Returns allocation failure when borrowing or zero filling must produce owned storage.
    fn into_owned(self) -> Result<Vec<u8>> {
        match self {
            Self::Owned(bytes) => Ok(bytes),
            Self::Borrowed(bytes) => memory::copied_slice(bytes),
            Self::Zeroes(len) => memory::repeated_vec(0, len),
        }
    }

    /// Applies the update to the destination slice already checked by the stager.
    /// # Errors
    /// Rejects a destination of a different length.
    fn apply(&self, destination: &mut [u8]) -> Result<()> {
        match self {
            Self::Owned(bytes) => memory::copy_exact(destination, bytes),
            Self::Borrowed(bytes) => memory::copy_exact(destination, bytes),
            Self::Zeroes(len) => {
                if destination.len() != *len {
                    return Err(Error::InvalidWriteRange);
                }
                destination.fill(0);
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Full block image staged for metadata rewrite.
pub(super) struct BlockImage {
    /// Metadata block address.
    pub(super) block: BlockAddress,
    /// Complete block bytes to journal and write.
    pub(super) bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Descriptor transition required when a derived bitmap is first persisted.
pub(super) enum BitmapInitializationTransition {
    /// Preserve the descriptor's current initialization state.
    Preserve,
    /// Clear the corresponding uninitialized flag at commit.
    Initialize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Accumulated block group accounting changes.
pub(super) struct GroupDelta {
    /// Block group receiving the accounting changes.
    pub(super) group: BlockGroupId,
    /// Free-cluster count delta for the descriptor.
    pub(super) free_clusters_delta: FreeClusterDelta,
    /// Free-inode count delta for the descriptor.
    pub(super) free_inodes_delta: i64,
    /// Used-directory count delta for the descriptor.
    pub(super) used_dirs_delta: i64,
    /// Block bitmap initialization transition.
    pub(super) block_bitmap_initialization: BitmapInitializationTransition,
    /// Inode bitmap initialization transition.
    pub(super) inode_bitmap_initialization: BitmapInitializationTransition,
}

impl GroupDelta {
    /// Starts an empty accounting delta for one block group.
    pub(super) fn new(group: BlockGroupId) -> Self {
        Self {
            group,
            free_clusters_delta: FreeClusterDelta::ZERO,
            free_inodes_delta: 0,
            used_dirs_delta: 0,
            block_bitmap_initialization: BitmapInitializationTransition::Preserve,
            inode_bitmap_initialization: BitmapInitializationTransition::Preserve,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Plaintext image used as the base for an encrypted partial-block update.
pub(super) enum EncryptedBlockBase {
    /// Decrypt the existing physical block before merging the write.
    ExistingPlaintext,
    /// Start from a zero-filled plaintext block.
    ZeroedPlaintext,
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Byte range write staged for ordered data or metadata persistence.
pub(super) struct RangeWrite {
    /// Absolute device byte offset.
    pub(super) offset: ByteOffset,
    /// Bytes to write at the offset.
    pub(super) bytes: Vec<u8>,
}

/// A byte image owned by one physical block for the lifetime of its allocation.
///
/// Ordered ranges stay within that block; journaled ranges cover it completely. Block release
/// revokes every pending image before a subsequent allocation can reuse the physical identity.
#[derive(Debug)]
pub(super) struct StagedFileWrite {
    /// Allocation identity invalidated by block release.
    pub(super) block: BlockAddress,
    /// Durability boundary selected by the current inode owner.
    pub(super) persistence: FileDataPersistence,
    /// Immutable range identity; journaled payloads and fresh ordered initializers may be
    /// completed in place during resolution.
    pub(super) write: RangeWrite,
}

impl MetadataMutation<'_, '_> {
    /// Reads the current transaction's physical block, applying staged data in operation order.
    /// A staged image covering the whole block replaces the device read, including new allocation.
    /// # Errors
    /// Returns allocation, device read, arithmetic or invalid staged-range failures.
    pub(super) fn file_block_bytes(&mut self, physical: BlockAddress) -> Result<Vec<u8>> {
        let (offset, end, width) = self.file_block_span(physical)?;
        if self.file_writes.is_empty() {
            return self
                .volume
                .device
                .read_copied_exact_unstamped(width, || Ok(offset));
        }
        let mut bytes = memory::repeated_vec(0_u8, width)?;
        Self::read_file_block_span(
            &mut self.volume.device,
            &self.file_writes,
            offset,
            end,
            &mut bytes,
        )?;
        Ok(bytes)
    }

    /// Inspects a full block of a committed inode for a later prefix copy.
    /// An unstamped passthrough read can borrow the retained bytes. Prior file writes and
    /// effective committed overlays still require their usual owned reads.
    /// # Errors
    /// Propagates full-block range, lower read and suspension errors. A lower request or an
    /// owned fallback can fail to allocate, and an overlay may reject the read.
    pub(super) fn inspect_committed_file_block(
        &mut self,
        physical: BlockAddress,
    ) -> Result<Cow<'_, [u8]>> {
        if !self.file_writes.is_empty() {
            return self.file_block_bytes(physical).map(Cow::Owned);
        }
        let (offset, _, width) = self.file_block_span(physical)?;
        self.volume
            .device
            .read_exact_for_inspection(width, || Ok(offset))
    }

    /// Reads a complete transaction-visible block into an existing exact-width buffer.
    /// # Errors
    /// Returns device read, arithmetic, invalid destination-width, or staged-range failures.
    pub(super) fn read_file_block_into(
        &mut self,
        physical: BlockAddress,
        bytes: &mut [u8],
    ) -> Result<()> {
        let (offset, end, width) = self.file_block_span(physical)?;
        if bytes.len() != width {
            return Err(Error::DeviceRange);
        }
        Self::read_file_block_span(
            &mut self.volume.device,
            &self.file_writes,
            offset,
            end,
            bytes,
        )
    }

    /// Fills only a fresh, full, disjoint Ordered destination from the same source block read.
    /// A false result leaves the original read-then-stage path responsible for all errors.
    /// # Errors
    /// Propagates source geometry, backing I/O or earlier staged-range failures. Any partial
    /// destination image on failure belongs only to the rejected mutation pass.
    pub(super) fn fill_relocation_initializer(
        &mut self,
        append_index: usize,
        source: BlockAddress,
        destination: BlockAddress,
    ) -> Result<bool> {
        let (offset, end, width) = self.file_block_span(source)?;
        let Ok((destination_offset, destination_end, destination_width)) =
            self.file_block_span(destination)
        else {
            return Ok(false);
        };
        if width != destination_width
            || offset.get().max(destination_offset.get()) < end.min(destination_end)
        {
            return Ok(false);
        }
        let Some((earlier, image)) = Self::split_fresh_ordered_initializer(
            &mut self.file_writes,
            append_index,
            destination,
            destination_offset,
            width,
        ) else {
            return Ok(false);
        };
        // The last row was checked disjoint. All prior staged writes and the device's
        // committed overlay still participate, even when the earlier slice is empty.
        Self::read_file_block_span(&mut self.volume.device, earlier, offset, end, image)?;
        Ok(true)
    }

    /// Copies a prefix only when the newest overlapping write is the exact full block.
    /// Otherwise the caller must use the ordinary full-block read and overlay path.
    /// # Errors
    /// Returns a checked-copy failure.
    pub(super) fn copy_staged_file_block_prefix(
        &self,
        physical: BlockAddress,
        bytes: &mut [u8],
    ) -> Result<bool> {
        let Ok((offset, end, width)) = self.file_block_span(physical) else {
            return Ok(false);
        };
        let start = offset.get();
        for write in self.file_writes.iter().rev() {
            let write_start = write.write.offset.get();
            let payload = &write.write.bytes;
            let Some(write_end) = u64::try_from(payload.len())
                .ok()
                .and_then(|length| write_start.checked_add(length))
            else {
                return Ok(false);
            };
            if start.max(write_start) >= end.min(write_end) {
                continue;
            }
            if write.block != physical || write_start != start || payload.len() != width {
                return Ok(false);
            }
            let Some(prefix) = payload.get(..bytes.len()) else {
                return Ok(false);
            };
            memory::copy_exact(bytes, prefix)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Computes a complete physical block's byte bounds and exact output width.
    /// # Errors
    /// Returns an error when the block address or output width cannot be represented.
    fn file_block_span(&self, physical: BlockAddress) -> Result<(ByteOffset, u64, usize)> {
        let block_size = self.volume.superblock.block_size();
        let width = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        let offset = block_size.offset_of(physical)?;
        let end = offset
            .get()
            .checked_add(u64::from(block_size.bytes()))
            .ok_or(Error::ArithmeticOverflow)?;
        Ok((offset, end, width))
    }

    /// Applies the newest complete staged base (or a device read) and subsequent overlapping writes.
    /// # Errors
    /// Returns device read, arithmetic, or staged-range failures.
    fn read_file_block_span(
        device: &mut OperationDevice<'_>,
        file_writes: &[StagedFileWrite],
        offset: ByteOffset,
        end: u64,
        bytes: &mut [u8],
    ) -> Result<()> {
        let start = offset.get();
        let width = bytes.len();
        let mut after_base = None;
        for (index, write) in file_writes.iter().enumerate().rev() {
            let (write_offset, payload) = (write.write.offset, &write.write.bytes);
            let write_start = write_offset.get();
            let write_end = write_start
                .checked_add(u64::try_from(payload.len()).map_err(|_| Error::ArithmeticOverflow)?)
                .ok_or(Error::ArithmeticOverflow)?;
            if write_start <= start && write_end >= end {
                let from = usize::try_from(
                    start
                        .checked_sub(write_start)
                        .ok_or(Error::ArithmeticOverflow)?,
                )
                .map_err(|_| Error::ArithmeticOverflow)?;
                let to = from.checked_add(width).ok_or(Error::ArithmeticOverflow)?;
                memory::copy_exact(
                    bytes,
                    payload.get(from..to).ok_or(Error::InvalidWriteRange)?,
                )?;
                after_base = Some(index.checked_add(1).ok_or(Error::ArithmeticOverflow)?);
                break;
            }
        }
        if after_base.is_none() {
            device.read_exact_at(offset, bytes)?;
        }
        for write in file_writes.iter().skip(after_base.unwrap_or(0)) {
            let (write_offset, payload) = (write.write.offset, &write.write.bytes);
            let write_start = write_offset.get();
            let write_end = write_start
                .checked_add(u64::try_from(payload.len()).map_err(|_| Error::ArithmeticOverflow)?)
                .ok_or(Error::ArithmeticOverflow)?;
            let overlap_start = start.max(write_start);
            let overlap_end = end.min(write_end);
            if overlap_start >= overlap_end {
                continue;
            }
            let target_start = usize::try_from(
                overlap_start
                    .checked_sub(start)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let target_end = usize::try_from(
                overlap_end
                    .checked_sub(start)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let source_start = usize::try_from(
                overlap_start
                    .checked_sub(write_start)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let source_end = usize::try_from(
                overlap_end
                    .checked_sub(write_start)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            memory::copy_exact(
                bytes
                    .get_mut(target_start..target_end)
                    .ok_or(Error::InvalidWriteRange)?,
                payload
                    .get(source_start..source_end)
                    .ok_or(Error::InvalidWriteRange)?,
            )?;
        }
        Ok(())
    }

    /// Borrows a short journal update or an aligned full block through staging. Other writes
    /// copy the payload before passing ownership to the common range checks.
    /// # Errors
    /// Propagates copy and staging failures, including a range crossing a block boundary or
    /// a partial journal update with no readable base image.
    pub(super) fn stage_borrowed_file_write(
        &mut self,
        persistence: FileDataPersistence,
        offset: ByteOffset,
        bytes: &[u8],
    ) -> Result<()> {
        if persistence == FileDataPersistence::Journaled {
            let width = self.volume.superblock.block_size().bytes();
            let block_bytes = usize::try_from(width).map_err(|_| Error::ArithmeticOverflow)?;
            if bytes.len() < block_bytes
                || (bytes.len() == block_bytes && offset.get().is_multiple_of(u64::from(width)))
            {
                return self.stage_file_write_payload(
                    persistence,
                    offset,
                    FileWritePayload::Borrowed(bytes),
                );
            }
        }
        self.stage_file_write(
            persistence,
            RangeWrite {
                offset,
                bytes: memory::copied_slice(bytes)?,
            },
        )
    }

    /// Stages a partial plaintext zero fill into the journal block image.
    /// # Errors
    /// Rejects invalid block coordinates or a crossing range and propagates failure to obtain
    /// or stage the journal image.
    pub(super) fn stage_journaled_partial_zeroes(
        &mut self,
        offset: ByteOffset,
        len: usize,
    ) -> Result<()> {
        self.stage_file_write_payload(
            FileDataPersistence::Journaled,
            offset,
            FileWritePayload::Zeroes(len),
        )
    }

    /// Stages owned bytes as an ordered range or as part of one journaled block image.
    /// # Errors
    /// Propagates range and storage failures. Only a partial journal update with no staged
    /// image needs a backing block read.
    pub(super) fn stage_file_write(
        &mut self,
        persistence: FileDataPersistence,
        write: RangeWrite,
    ) -> Result<()> {
        self.stage_file_write_payload(
            persistence,
            write.offset,
            FileWritePayload::Owned(write.bytes),
        )
    }

    /// Retains ordered bytes as a range. Journaled writes patch a staged image first; a new
    /// full-block image needs no read, while a partial image starts from the current block.
    /// # Errors
    /// Rejects invalid block geometry, arithmetic overflow or a range crossing the block.
    /// Propagates allocation, base image read and payload copy failures.
    fn stage_file_write_payload(
        &mut self,
        persistence: FileDataPersistence,
        offset: ByteOffset,
        payload: FileWritePayload<'_>,
    ) -> Result<()> {
        let block_size = self.volume.superblock.block_size();
        let width = u64::from(block_size.bytes());
        let block = BlockAddress::new(
            offset
                .get()
                .checked_div(width)
                .ok_or(Error::InvalidSuperblock)?,
        );
        let start = usize::try_from(
            offset
                .get()
                .checked_rem(width)
                .ok_or(Error::InvalidSuperblock)?,
        )
        .map_err(|_| Error::ArithmeticOverflow)?;
        let end = start
            .checked_add(payload.len())
            .ok_or(Error::ArithmeticOverflow)?;
        let block_bytes = usize::try_from(width).map_err(|_| Error::ArithmeticOverflow)?;
        if end > block_bytes {
            return Err(Error::InvalidWriteRange);
        }
        if persistence == FileDataPersistence::Ordered {
            return self.file_writes.try_push(StagedFileWrite {
                block,
                persistence,
                write: RangeWrite {
                    offset,
                    bytes: payload.into_owned()?,
                },
            });
        }
        if let Some(staged) = self
            .file_writes
            .iter_mut()
            .find(|item| item.block == block && item.persistence == FileDataPersistence::Journaled)
        {
            return payload.apply(
                staged
                    .write
                    .bytes
                    .get_mut(start..end)
                    .ok_or(Error::InvalidWriteRange)?,
            );
        }
        let bytes = if start == 0 && payload.len() == block_bytes {
            payload.into_owned()?
        } else {
            let mut bytes = self.file_block_bytes(block)?;
            payload.apply(bytes.get_mut(start..end).ok_or(Error::InvalidWriteRange)?)?;
            bytes
        };
        self.file_writes.try_push(StagedFileWrite {
            block,
            persistence,
            write: RangeWrite {
                offset: block_size.offset_of(block)?,
                bytes,
            },
        })
    }

    /// Revokes every staged representation whose owning physical block has been released.
    pub(super) fn release_block_images(&mut self, block: BlockAddress) {
        self.file_writes.retain(|write| write.block != block);
        self.directory_updates.discard(block);
        self.extent_updates.discard(block);
        self.xattr_updates.discard(block);
    }
}

/// Latest complete image per physical block, in first-touch order. A freed
/// block loses its image before the allocator can reuse the address.
#[derive(Default)]
pub(super) struct StagedBlocks(Vec<BlockImage>);

impl StagedBlocks {
    /// Replace without changing commit order or retaining obsolete bytes.
    /// # Errors
    /// Only a first touch can require space in the postimage list.
    pub(super) fn stage(&mut self, block: BlockAddress, bytes: Vec<u8>) -> Result<()> {
        if let Some(image) = self.0.iter_mut().find(|image| image.block == block) {
            image.bytes = bytes;
            return Ok(());
        }
        self.0.try_push(BlockImage { block, bytes })
    }

    /// Absence selects the backing view of the current pass.
    pub(super) fn get(&self, block: BlockAddress) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|image| image.block == block)
            .map(|image| image.bytes.as_slice())
    }

    /// Borrows an existing image without removing or reordering its stage slot.
    pub(super) fn get_mut(&mut self, block: BlockAddress) -> Option<&mut Vec<u8>> {
        self.0
            .iter_mut()
            .find(|image| image.block == block)
            .map(|image| &mut image.bytes)
    }

    /// Remaining images in deterministic journal order.
    pub(super) fn images(&self) -> &[BlockImage] {
        &self.0
    }

    /// Transfer postimages once no projection can read this set.
    pub(super) fn take(&mut self) -> Vec<BlockImage> {
        core::mem::take(&mut self.0)
    }

    /// Retire the image with its allocation.
    fn discard(&mut self, block: BlockAddress) {
        self.0.retain(|image| image.block != block);
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fixture failures propagate"
)]
mod tests {
    use super::*;
    use crate::disk::storage::StorageTranscript;
    use crate::{CompletedStorageTransfer, StorageCompletion, StorageRequest, StorageTarget};

    /// # Errors
    /// Returns fixture parsing, read replay, or staged range failures.
    /// # Panics
    /// Fails if a block read aliases the transcript or omits the committed or staged overlays.
    #[test]
    fn owned_transaction_block_replay_keeps_each_source_independent() -> Result<()> {
        use crate::disk_format::journal::{JournalBlock, JournalOverlay};
        use crate::volume::trim::AllocationExclusions;

        let disk = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/xtask/fixtures/journal/external-1k-v2-32.filesystem.img"
        ));
        let superblock =
            Superblock::parse_read_only(disk.get(1024..2048).ok_or(Error::DeviceRange)?)?;
        assert_eq!(superblock.block_size().bytes(), 1024);
        let physical = BlockAddress::new(1);
        let offset = superblock.block_size().offset_of(physical)?;
        let keys = FscryptKeySet::empty();
        let read =
            |transcript: &mut StorageTranscript, overlay: Option<&JournalOverlay<'_>>, staged| {
                let device = match overlay {
                    Some(overlay) => OperationDevice::with_overlay(transcript, overlay, None),
                    None => OperationDevice::new(transcript),
                };
                let volume = EpochReadView::recovery(device, superblock, &keys, None);
                let mut mutation = MetadataMutation::begin(
                    volume,
                    AllocationExclusionSource::Discard(AllocationExclusions::unreserved()),
                );
                if staged {
                    let mut write = |offset, bytes: &[u8]| {
                        mutation.stage_borrowed_file_write(
                            FileDataPersistence::Ordered,
                            ByteOffset::new(offset),
                            bytes,
                        )
                    };
                    write(1025, &[0x62; 2])?;
                    write(1026, &[0x63; 2])?;
                }
                mutation.file_block_bytes(physical)
            };
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
        assert_eq!(
            read(&mut transcript, None, false),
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

        let mut image = read(&mut transcript, None, false)?;
        assert_ne!(image.as_ptr(), lower);
        assert_eq!(image.as_slice(), &[0x42; 1024]);
        image.fill(0);
        let images = [JournalBlock::new(
            physical,
            memory::repeated_vec(0x51_u8, 1024)?,
        )];
        let overlay = JournalOverlay::new(superblock.block_size(), &images);
        assert_eq!(
            read(&mut transcript, Some(&overlay), false)?.as_slice(),
            &[0x51; 1024]
        );
        let mut expected = [0x51; 1024];
        memory::copy_exact(
            expected.get_mut(1..4).ok_or(Error::DeviceRange)?,
            &[0x62, 0x63, 0x63],
        )?;
        assert_eq!(
            read(&mut transcript, Some(&overlay), true)?.as_slice(),
            expected
        );
        assert_eq!(
            read(&mut transcript, None, false)?.as_slice(),
            &[0x42; 1024]
        );
        assert!(matches!(
            transcript.take_pending_request(),
            Err(Error::DeviceIo)
        ));
        Ok(())
    }

    /// # Errors
    /// Returns fixture parsing, storage suspension or completion, or overlay failures.
    /// # Panics
    /// Fails if the inspected prefix no longer comes from the exact whole-block read.
    #[test]
    fn committed_file_block_inspection_preserves_prefix_and_overlay_order() -> Result<()> {
        use crate::disk_format::journal::{JournalBlock, JournalOverlay};
        use crate::volume::trim::AllocationExclusions;

        let disk = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/xtask/fixtures/journal/external-4k-v3-64.filesystem.img"
        ));
        let superblock =
            Superblock::parse_read_only(disk.get(1024..2048).ok_or(Error::DeviceRange)?)?;
        let block_size = superblock.block_size();
        assert_eq!(block_size.bytes(), 4096);
        let physical = BlockAddress::new(1);
        let offset = block_size.offset_of(physical)?;
        let keys = FscryptKeySet::empty();
        let inspect = |transcript: &mut StorageTranscript,
                       overlay: Option<&JournalOverlay<'_>>,
                       write| {
            let device = match overlay {
                Some(overlay) => OperationDevice::with_overlay(transcript, overlay, None),
                None => OperationDevice::new(transcript),
            };
            let volume = EpochReadView::recovery(device, superblock, &keys, None);
            let mut mutation = MetadataMutation::begin(
                volume,
                AllocationExclusionSource::Discard(AllocationExclusions::unreserved()),
            );
            if let Some(byte) = write {
                mutation.stage_borrowed_file_write(
                    FileDataPersistence::Ordered,
                    offset,
                    &[byte],
                )?;
            }
            let whole = mutation.inspect_committed_file_block(physical)?;
            assert_eq!(whole.len(), 4096);
            let lower_address = matches!(&whole, Cow::Borrowed(_)).then_some(whole.as_ptr().addr());
            let mut prefix = [0];
            memory::copy_exact(&mut prefix, whole.get(..1).ok_or(Error::DeviceRange)?)?;
            Ok((lower_address, prefix))
        };

        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(16_384));
        assert_eq!(
            inspect(&mut transcript, None, None),
            Err(Error::OperationSuspended)
        );
        let mut request = transcript.take_pending_request()?;
        assert_eq!(
            (request.target(), request.offset(), request.byte_count()),
            (StorageTarget::Filesystem, Some(offset), 4096,)
        );
        let StorageRequest::Read { buffer, .. } = &mut request else {
            return Err(Error::DeviceIo);
        };
        let lower = buffer.as_ptr().addr();
        buffer.fill(0x29);
        transcript.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            4096,
        ))?;

        let images = [JournalBlock::new(
            physical,
            memory::repeated_vec(0x51_u8, 4096)?,
        )];
        let overlay = JournalOverlay::new(block_size, &images);
        assert_eq!(inspect(&mut transcript, None, None)?, (Some(lower), [0x29]));
        assert_eq!(
            inspect(&mut transcript, Some(&overlay), None)?,
            (None, [0x51])
        );
        assert_eq!(inspect(&mut transcript, None, Some(0x63))?, (None, [0x63]));
        assert_eq!(
            inspect(&mut transcript, Some(&overlay), Some(0x62))?,
            (None, [0x62])
        );
        assert_eq!(inspect(&mut transcript, None, None)?, (Some(lower), [0x29]));
        assert!(matches!(
            transcript.take_pending_request(),
            Err(Error::DeviceIo)
        ));
        Ok(())
    }

    /// # Errors
    /// Returns fixture geometry, suspension, completion, and checked staging failures.
    ///
    /// # Panics
    /// Fails if a non-tail or overlapping row is borrowed, a completed initializer changes
    /// allocation, or the old committed/staged source precedence is not preserved.
    #[test]
    fn relocation_initializer_preserves_its_storage_and_source_overlay_order() -> Result<()> {
        use crate::disk_format::journal::{JournalBlock, JournalOverlay};
        use crate::volume::trim::AllocationExclusions;

        let disk = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/xtask/fixtures/journal/external-1k-v2-32.filesystem.img"
        ));
        let superblock =
            Superblock::parse_read_only(disk.get(1024..2048).ok_or(Error::DeviceRange)?)?;
        let block_size = superblock.block_size();
        assert_eq!(block_size.bytes(), 1024);
        assert_eq!(superblock.blocks_per_cluster().as_u32(), 1);
        let source = BlockAddress::new(1);
        let destination = BlockAddress::new(2);
        let source_offset = block_size.offset_of(source)?;
        let destination_offset = block_size.offset_of(destination)?;
        let keys = FscryptKeySet::empty();
        let read = |transcript: &mut StorageTranscript,
                    overlay: Option<&JournalOverlay<'_>>,
                    staged_base| {
            let device = match overlay {
                Some(overlay) => OperationDevice::with_overlay(transcript, overlay, None),
                None => OperationDevice::new(transcript),
            };
            let volume = EpochReadView::recovery(device, superblock, &keys, None);
            let mut mutation = MetadataMutation::begin(
                volume,
                AllocationExclusionSource::Discard(AllocationExclusions::unreserved()),
            );
            if staged_base {
                mutation.stage_file_write(
                    FileDataPersistence::Ordered,
                    RangeWrite {
                        offset: source_offset,
                        bytes: memory::repeated_vec(0x42_u8, 1024)?,
                    },
                )?;
            }
            for (offset, bytes) in [(1025, &[0x62; 3]), (1026, &[0x63; 3])] {
                mutation.stage_borrowed_file_write(
                    FileDataPersistence::Ordered,
                    ByteOffset::new(offset),
                    bytes,
                )?;
            }
            let prior: Vec<_> = mutation
                .file_writes
                .iter()
                .map(|row| row.write.clone())
                .collect();
            let index = mutation.file_writes.len();
            mutation.stage_file_write(
                FileDataPersistence::Ordered,
                RangeWrite {
                    offset: destination_offset,
                    bytes: memory::repeated_vec(0_u8, 1024)?,
                },
            )?;
            let image = mutation
                .file_writes
                .last()
                .ok_or(Error::InvalidWriteRange)?;
            let pointer = image.write.bytes.as_ptr();
            assert!(!mutation.fill_relocation_initializer(index, destination, destination)?);
            assert!(!mutation.fill_relocation_initializer(
                index.checked_sub(1).ok_or(Error::ArithmeticOverflow)?,
                source,
                destination,
            )?);
            let copied = mutation.fill_relocation_initializer(index, source, destination);
            let image = mutation.file_writes.pop().ok_or(Error::InvalidWriteRange)?;
            assert_eq!(image.block, destination);
            assert_eq!(image.persistence, FileDataPersistence::Ordered);
            assert_eq!(image.write.offset, destination_offset);
            assert_eq!(image.write.bytes.as_ptr(), pointer);
            assert!(
                mutation
                    .file_writes
                    .iter()
                    .map(|row| &row.write)
                    .eq(prior.iter())
            );
            if matches!(copied, Err(Error::OperationSuspended)) {
                assert!(image.write.bytes.iter().all(|byte| *byte == 0));
            }
            assert!(copied?);
            Ok(image.write.bytes)
        };

        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
        assert_eq!(
            read(&mut transcript, None, false),
            Err(Error::OperationSuspended)
        );
        let mut request = transcript.take_pending_request()?;
        assert_eq!(
            (request.offset(), request.byte_count()),
            (Some(source_offset), 1024)
        );
        let StorageRequest::Read { buffer, .. } = &mut request else {
            return Err(Error::DeviceIo);
        };
        buffer.fill(0x11);
        transcript.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            1024,
        ))?;
        let images = [JournalBlock::new(
            source,
            memory::repeated_vec(0x51_u8, 1024)?,
        )];
        let overlay = JournalOverlay::new(block_size, &images);
        for (overlay, staged_base, base) in [
            (None, false, 0x11),
            (Some(&overlay), false, 0x51),
            (Some(&overlay), true, 0x42),
        ] {
            let mut expected = [base; 1024];
            memory::copy_exact(
                expected.get_mut(1..5).ok_or(Error::DeviceRange)?,
                &[0x62, 0x63, 0x63, 0x63],
            )?;
            assert_eq!(
                read(&mut transcript, overlay, staged_base)?.as_slice(),
                expected
            );
            assert!(matches!(
                transcript.take_pending_request(),
                Err(Error::DeviceIo)
            ));
        }
        Ok(())
    }

    /// # Errors
    /// Returns fixture allocation, storage replay, or block-overlay failures.
    /// # Panics
    /// Fails if the selected base, padding, or order of overlapping writes is wrong.
    #[test]
    fn transaction_block_reads_replay_only_writes_after_the_newest_complete_base() -> Result<()> {
        for staged_base in [false, true] {
            let mut writes = Vec::new();
            let mut add = |block, offset, byte, len| {
                writes.try_push(StagedFileWrite {
                    block: BlockAddress::new(block),
                    persistence: FileDataPersistence::Ordered,
                    write: RangeWrite {
                        offset: ByteOffset::new(offset),
                        bytes: memory::repeated_vec(byte, len)?,
                    },
                })
            };
            if staged_base {
                add(1, 1024, 0x30, 1024)?;
                add(1, 1031, 0x31, 2)?;
                add(1, 1024, 0x42, 1024)?;
            }
            add(1, 1025, 0x62, 3)?;
            add(1, 1026, 0x63, 3)?;
            add(2, 2048, 0x77, 1)?;

            let mut transcript =
                StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
            let offset = ByteOffset::new(1024);
            let mut out = memory::repeated_vec(0xa5_u8, 1024)?;
            let read = |transcript: &mut StorageTranscript, out: &mut [u8]| {
                MetadataMutation::read_file_block_span(
                    &mut OperationDevice::new(transcript),
                    &writes,
                    offset,
                    2048,
                    out,
                )
            };
            if !staged_base {
                assert_eq!(
                    read(&mut transcript, &mut out),
                    Err(Error::OperationSuspended)
                );
                assert!(out.iter().all(|byte| *byte == 0xa5));
                let mut request = transcript.take_pending_request()?;
                assert_eq!(request.offset(), Some(offset));
                assert_eq!(request.byte_count(), 1024);
                let StorageRequest::Read { buffer, .. } = &mut request else {
                    return Err(Error::DeviceIo);
                };
                buffer.fill(0x11);
                transcript.complete(StorageCompletion::success(
                    CompletedStorageTransfer::from_request(request),
                    1024,
                ))?;
            }
            read(&mut transcript, &mut out)?;
            assert!(matches!(
                transcript.take_pending_request(),
                Err(Error::DeviceIo)
            ));
            let base = if staged_base { 0x42 } else { 0x11 };
            let mut expected = memory::repeated_vec(base, 1024)?;
            memory::copy_exact(
                expected.get_mut(1..5).ok_or(Error::DeviceRange)?,
                &[0x62, 0x63, 0x63, 0x63],
            )?;
            assert_eq!(out, expected);
        }
        Ok(())
    }
}
