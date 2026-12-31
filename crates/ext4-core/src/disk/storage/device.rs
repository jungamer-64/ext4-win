//! Overlay and block-cache interpretation of transcript bytes.

use super::{ByteOffset, DeviceLength, Error, Result, StorageTarget, StorageTranscript, memory};
use crate::disk::block::{BlockAddress, BlockSize};
use crate::disk::block_cache::{BlockCacheAccess, CacheReadStamp};
use alloc::borrow::Cow;
use alloc::vec::Vec;

/// What keeps retained bytes current after the committed epoch changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadDependency {
    /// Any later image of the range replaces them.
    Range,
    /// They change only together with an inode that the operation observes, except where the
    /// range already has an image: its home holds older bytes until a checkpoint.
    Inode,
}

/// Concrete device view used only during one synchronous resolve pass.
#[derive(Debug)]
pub(crate) struct OperationDevice<'transcript> {
    /// Operation-owned storage transcript.
    transcript: &'transcript mut StorageTranscript,
    /// Immutable committed overlay applied after each exact backing read.
    overlay: Option<&'transcript dyn StorageReadOverlay>,
    /// Epoch-bound raw metadata reuse; absent while constructing the mount.
    cache: Option<BlockCacheAccess<'transcript>>,
}

/// Immutable overlay capable of patching an exact backing-device read.
pub(crate) trait StorageReadOverlay: core::fmt::Debug {
    /// True only when no read is covered and neither hook changes bytes or fails beyond
    /// the checked range-end arithmetic of an exact lower read.
    fn is_passthrough(&self) -> bool {
        false
    }

    /// Whether either hook can change bytes of one exact lower read.
    /// # Errors
    /// Returns overlay range arithmetic failures.
    fn intersects(
        &self,
        _target: StorageTarget,
        _offset: ByteOffset,
        _length: usize,
    ) -> Result<bool> {
        Ok(!self.is_passthrough())
    }

    /// Supplies a fully covered exact read without consulting mutable backing storage.
    /// # Errors
    /// Returns overlay range or copy failures.
    fn read(&self, target: StorageTarget, offset: ByteOffset, out: &mut [u8]) -> Result<bool>;
    /// Applies all durable overlay bytes intersecting one completed exact read.
    /// # Errors
    ///
    /// Returns an error when overlay range arithmetic or exact copying fails.
    fn apply(&self, target: StorageTarget, offset: ByteOffset, out: &mut [u8]) -> Result<()>;
}

impl<'transcript> OperationDevice<'transcript> {
    /// Borrows one operation transcript for a synchronous resolve pass.
    pub(crate) const fn new(transcript: &'transcript mut StorageTranscript) -> Self {
        Self {
            transcript,
            overlay: None,
            cache: None,
        }
    }

    /// Borrows a transcript together with an immutable committed overlay.
    pub(crate) const fn with_overlay(
        transcript: &'transcript mut StorageTranscript,
        overlay: &'transcript dyn StorageReadOverlay,
        cache: Option<BlockCacheAccess<'transcript>>,
    ) -> Self {
        Self {
            transcript,
            overlay: Some(overlay),
            cache,
        }
    }

    /// Lets later misses of a suspended pass travel with the read it waits for, within the
    /// bounds of [`StorageTranscript::admit_read_ahead`].
    pub(crate) fn admit_read_ahead(&mut self) -> bool {
        self.transcript.admit_read_ahead()
    }

    /// After a payload miss, offer the final independent run to the same transfer
    /// group. Only an inode-dependent passthrough read has exactly the same source
    /// on replay. A declined preparation leaves the ordered read responsible for
    /// range, overlay and allocation failures. Issued I/O failures are integrated
    /// by the transcript even when the peer completes before the primary.
    pub(crate) fn prepare_exact_tail(&mut self, offset: ByteOffset, length: usize) {
        if self.range_is_passthrough(offset, length) == Ok(true) {
            self.transcript.prepare_exact_tail(offset, length);
        }
    }

    /// Total addressable device length.
    pub(crate) const fn len(&self) -> DeviceLength {
        self.transcript.len()
    }

    /// Reads one exact range or suspends the surrounding resolve pass.
    /// # Errors
    ///
    /// Returns an error from the transcript read or when the committed overlay cannot be applied
    /// to the requested range.
    pub(crate) fn read_exact_at(&mut self, offset: ByteOffset, out: &mut [u8]) -> Result<()> {
        let stamp = self.stamp(ReadDependency::Inode, offset, out.len())?;
        self.read_exact_with_stamp(offset, out, stamp)
    }

    /// Provenance to retain with a new lower read. A view without a cache has a single epoch.
    /// # Errors
    /// Returns overlay range arithmetic failures.
    fn stamp(
        &self,
        dependency: ReadDependency,
        offset: ByteOffset,
        length: usize,
    ) -> Result<Option<CacheReadStamp>> {
        let Some(cache) = self.cache.as_ref() else {
            return Ok(None);
        };
        Ok(match dependency {
            ReadDependency::Range => Some(cache.stamp()),
            ReadDependency::Inode => {
                (!self.range_is_passthrough(offset, length)?).then(|| cache.stamp())
            }
        })
    }

    /// Whether exact unstamped reads of any range can bypass overlay processing.
    pub(crate) fn exact_reads_are_passthrough(&self) -> bool {
        self.overlay.is_none_or(StorageReadOverlay::is_passthrough)
    }

    /// Whether one exact range can bypass overlay processing.
    /// # Errors
    /// Returns overlay range arithmetic failures.
    fn range_is_passthrough(&self, offset: ByteOffset, length: usize) -> Result<bool> {
        self.overlay.map_or(Ok(true), |overlay| {
            overlay
                .intersects(self.transcript.target, offset, length)
                .map(|intersects| !intersects)
        })
    }

    /// Acquires a window for an immutable mount scan. Only a bare transcript can yield its
    /// newest completed buffer; views with a cache or overlay copy the requested bytes.
    /// # Errors
    /// Propagates range, allocation and suspension errors, plus any overlay failure on the
    /// copying path.
    pub(crate) fn read_owned_mount_window(
        &mut self,
        offset: ByteOffset,
        length: usize,
    ) -> Result<Vec<u8>> {
        if self.overlay.is_none() && self.cache.is_none() {
            return self.transcript.read_owned_mount_window(offset, length);
        }
        self.read_copied_mount_window(offset, length)
    }

    /// Copies a mount metadata window without consuming the completed read or its stamp.
    /// A bare transcript needs only the lower buffer until the exact read completes.
    /// # Errors
    /// Returns storage, range, suspension, overlay, or buffer allocation failures.
    pub(crate) fn read_copied_mount_window(
        &mut self,
        offset: ByteOffset,
        length: usize,
    ) -> Result<Vec<u8>> {
        if self.overlay.is_none() && self.cache.is_none() {
            return self.transcript.read_copied_window(offset, length);
        }
        let mut bytes = memory::repeated_vec(0_u8, length)?;
        self.read_exact_at(offset, &mut bytes)?;
        Ok(bytes)
    }

    /// Whether a mount read sees only the filesystem transcript, without a cache or overlay.
    pub(crate) fn has_bare_mount_transcript(&self) -> bool {
        self.transcript.target == StorageTarget::Filesystem
            && self.overlay.is_none()
            && self.cache.is_none()
    }

    /// Inspects one complete retained filesystem block without copying or consuming it.
    /// Returns false without I/O when the target is not the filesystem or a cache or overlay is
    /// attached. The inspection must finish before the consumer can retire the decoded stage.
    /// # Errors
    /// Returns block range, lower allocation or suspension, and inspection failures.
    pub(crate) fn inspect_bare_mount_block(
        &mut self,
        block_size: BlockSize,
        block: BlockAddress,
        inspect: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<bool> {
        if !self.has_bare_mount_transcript() {
            return Ok(false);
        }
        let width = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        let read = self
            .transcript
            .read_exact_bytes(block_size.offset_of(block)?, width, None)?
            .ok_or(Error::DeviceIo)?;
        inspect(&read.bytes)?;
        Ok(true)
    }

    /// Copies an exact unstamped read, without consulting or registering a metadata cache entry.
    /// Only a range without overlay bytes permits deferring the private copy until completion.
    /// # Errors
    /// Returns offset, storage, suspension, overlay, or allocation failures.
    pub(crate) fn read_copied_exact_unstamped(
        &mut self,
        length: usize,
        offset: impl FnOnce() -> Result<ByteOffset>,
    ) -> Result<Vec<u8>> {
        let offset = offset()?;
        if self.range_is_passthrough(offset, length)? {
            return self.transcript.read_copied_window(offset, length);
        }
        let mut bytes = memory::repeated_vec(0_u8, length)?;
        self.read_exact_at(offset, &mut bytes)?;
        Ok(bytes)
    }

    /// Borrows the exact bytes an unstamped read would use, preserving the transcript.
    /// A range with overlay bytes still needs the usual private copy and overlay processing.
    /// This does not consult or populate the metadata cache.
    /// # Errors
    /// Returns offset, range, suspension, overlay or allocation failures.
    pub(crate) fn read_exact_for_inspection(
        &mut self,
        length: usize,
        offset: impl FnOnce() -> Result<ByteOffset>,
    ) -> Result<Cow<'_, [u8]>> {
        self.inspect_exact(length, offset()?, ReadDependency::Inode)
    }

    /// Borrows exact metadata bytes for one inspection, without consulting or populating the
    /// metadata cache. An epoch change that replaces them retires the retained read.
    /// # Errors
    /// Returns offset, range, suspension, overlay or allocation failures.
    pub(crate) fn read_metadata_for_inspection(
        &mut self,
        length: usize,
        offset: impl FnOnce() -> Result<ByteOffset>,
    ) -> Result<Cow<'_, [u8]>> {
        self.inspect_exact(length, offset()?, ReadDependency::Range)
    }

    /// Borrows the retained bytes, or a private copy where the overlay changes them.
    /// # Errors
    /// Returns range, suspension, overlay or allocation failures.
    fn inspect_exact(
        &mut self,
        length: usize,
        offset: ByteOffset,
        dependency: ReadDependency,
    ) -> Result<Cow<'_, [u8]>> {
        let stamp = self.stamp(dependency, offset, length)?;
        if self.range_is_passthrough(offset, length)? {
            let bytes = self
                .transcript
                .read_exact_bytes(offset, length, stamp)?
                .map_or(&[][..], |read| read.bytes.as_slice());
            return Ok(Cow::Borrowed(bytes));
        }
        let mut bytes = memory::repeated_vec(0_u8, length)?;
        self.read_exact_with_stamp(offset, &mut bytes, stamp)?;
        Ok(Cow::Owned(bytes))
    }

    /// Fills a private buffer with metadata, without consulting or populating the metadata cache.
    /// # Errors
    /// Returns range, suspension, overlay or copy failures.
    pub(crate) fn read_metadata_uncached(
        &mut self,
        offset: ByteOffset,
        out: &mut [u8],
    ) -> Result<()> {
        let stamp = self.stamp(ReadDependency::Range, offset, out.len())?;
        self.read_exact_with_stamp(offset, out, stamp)
    }

    /// Borrows a covering transfer for scattering payloads. A span with overlay bytes must
    /// resolve each required range independently so covered bytes need no backing I/O.
    /// # Errors
    /// Propagates invalid ranges and storage suspension. `None` calls for exact reads.
    pub(crate) fn read_covering_span(
        &mut self,
        offset: ByteOffset,
        length: usize,
    ) -> Result<Option<&[u8]>> {
        if !self.range_is_passthrough(offset, length)? {
            return Ok(None);
        }
        Ok(self
            .transcript
            .read_bytes(offset, length, super::ReadSource::WithGaps)?
            .map(|read| read.bytes.as_slice()))
    }

    /// Applies committed overlays while preserving metadata provenance independently of caching.
    /// # Errors
    /// Returns storage range, allocation, completion, or overlay failures.
    fn read_exact_with_stamp(
        &mut self,
        offset: ByteOffset,
        out: &mut [u8],
        stamp: Option<CacheReadStamp>,
    ) -> Result<()> {
        if let Some(overlay) = self.overlay
            && overlay.read(self.transcript.target, offset, out)?
        {
            return Ok(());
        }
        let _stamp = self.transcript.read_exact_at(offset, out, stamp)?;
        if let Some(overlay) = self.overlay {
            overlay.apply(self.transcript.target, offset, out)?;
        }
        Ok(())
    }

    /// Borrows a full metadata block only in an aligned, registration-enabled filesystem view.
    /// Resident blocks already include every committed image, so no overlay lookup is needed.
    /// A miss or an unproved range leaves the original copying read and its errors untouched.
    pub(crate) fn resident_metadata_block(
        &self,
        block: BlockAddress,
        block_size: BlockSize,
    ) -> Option<&[u8]> {
        let cache = self
            .cache
            .as_ref()
            .filter(|cache| cache.registration_enabled() && cache.block_size() == block_size)?;
        if self.transcript.target != StorageTarget::Filesystem {
            return None;
        }
        let offset = block_size.offset_of(block).ok()?;
        let width = usize::try_from(block_size.bytes()).ok()?;
        validate_device_range(self.transcript.len(), offset, width).ok()?;
        cache.resident_range(block, 0..width)
    }

    /// Borrows a complete filesystem metadata read already retained with this disabled pass's
    /// stamp. A missing or ineligible read leaves the original stamped request and copy in place.
    pub(crate) fn retained_uncached_metadata_block(
        &self,
        block: BlockAddress,
        block_size: BlockSize,
    ) -> Option<&[u8]> {
        let cache = self
            .cache
            .as_ref()
            .filter(|cache| !cache.enabled() && cache.block_size() == block_size)?;
        let offset = block_size.offset_of(block).ok()?;
        let width = usize::try_from(block_size.bytes()).ok()?;
        if self.transcript.target != StorageTarget::Filesystem
            || !self.range_is_passthrough(offset, width).ok()?
        {
            return None;
        }
        validate_device_range(self.transcript.len(), offset, width).ok()?;
        // Look at the same first exact retained match the copying metadata read would use.
        let read = self.transcript.completed_reads.iter().find(|read| {
            read.offset == offset
                && read.bytes.len() == width
                && read.scope == super::StorageReadScope::Required
        })?;
        (read.stamp == Some(cache.stamp())).then_some(read.bytes.as_slice())
    }

    /// Borrows an inode's exact span only inside one already registered filesystem block.
    /// The inode range, not the complete backing block, must be inside the device.
    pub(crate) fn resident_inode_record(
        &self,
        offset: ByteOffset,
        block_size: BlockSize,
        record_size: usize,
    ) -> Option<&[u8]> {
        let cache = self
            .cache
            .as_ref()
            .filter(|cache| cache.registration_enabled() && cache.block_size() == block_size)?;
        if self.transcript.target != StorageTarget::Filesystem || record_size == 0 {
            return None;
        }
        validate_device_range(self.transcript.len(), offset, record_size).ok()?;
        let width = u64::from(block_size.bytes());
        let block = BlockAddress::new(offset.get().checked_div(width)?);
        let start = usize::try_from(offset.get().checked_rem(width)?).ok()?;
        let end = start.checked_add(record_size)?;
        cache.resident_range(block, start..end)
    }

    /// Copies a subrange of an already resident full metadata block, without reading or populating
    /// the transcript. A miss leaves the caller's normal whole-block path unchanged.
    /// # Errors
    /// Returns an invalid device range or an allocation failure on a resident block.
    pub(crate) fn copy_resident_metadata_range(
        &self,
        block_offset: ByteOffset,
        block_size: BlockSize,
        range: core::ops::Range<usize>,
    ) -> Result<Option<Vec<u8>>> {
        let Some(cache) = self
            .cache
            .as_ref()
            .filter(|cache| cache.block_size() == block_size)
        else {
            return Ok(None);
        };
        let width = u64::from(block_size.bytes());
        if self.transcript.target != StorageTarget::Filesystem
            || !block_offset.get().is_multiple_of(width)
        {
            return Ok(None);
        }
        let block = BlockAddress::new(
            block_offset
                .get()
                .checked_div(width)
                .ok_or(Error::InvalidSuperblock)?,
        );
        let Some(bytes) = cache.resident_range(block, range) else {
            return Ok(None);
        };
        let width = usize::try_from(width).map_err(|_| Error::ArithmeticOverflow)?;
        validate_device_range(self.transcript.len(), block_offset, width)?;
        Ok(Some(memory::copied_slice(bytes)?))
    }

    /// Copies a descriptor from resident metadata or the complete retained block. A mounted
    /// miss requires a plain, registration-enabled view and a standard descriptor slot;
    /// other misses return `None` for the caller's ordinary whole-block read.
    /// # Errors
    /// Returns range, allocation, or suspended lower-read failures.
    pub(crate) fn read_descriptor_range(
        &mut self,
        block_offset: ByteOffset,
        block_size: BlockSize,
        range: core::ops::Range<usize>,
    ) -> Result<Option<Vec<u8>>> {
        let width = u64::from(block_size.bytes());
        if self.transcript.target != StorageTarget::Filesystem
            || !block_offset.get().is_multiple_of(width)
        {
            return Ok(None);
        }
        let width = usize::try_from(width).map_err(|_| Error::ArithmeticOverflow)?;
        let stamp = match self.cache.as_ref() {
            Some(cache) => {
                let resident = self.copy_resident_metadata_range(
                    block_offset,
                    block_size,
                    range.start..range.end,
                )?;
                if resident.is_some()
                    || !cache.registration_enabled()
                    || cache.block_size() != block_size
                    || !self.range_is_passthrough(block_offset, width)?
                    || !matches!(range.len(), 32 | 64)
                    || !range.start.is_multiple_of(range.len())
                    || range.end > width
                {
                    return Ok(resident);
                }
                Some(cache.stamp())
            }
            None if self.overlay.is_none() => None,
            None => return Ok(None),
        };
        let read = self
            .transcript
            .read_exact_bytes(block_offset, width, stamp)?
            .ok_or(Error::InvalidSuperblock)?;
        // As for a full metadata read, offer the original image before allocating the record.
        if let Some(cache) = self.cache.as_mut()
            && let Some(completed_stamp) = read.stamp
        {
            let block = block_offset
                .get()
                .checked_div(u64::from(block_size.bytes()))
                .ok_or(Error::ArithmeticOverflow)?;
            cache.insert(BlockAddress::new(block), &read.bytes, completed_stamp);
        }
        let bytes = read.bytes.get(range).ok_or(Error::InvalidSuperblock)?;
        Ok(Some(memory::copied_slice(bytes)?))
    }

    /// Borrows an aligned metadata image without consuming the retained transfer.
    /// Overlay reconstruction and mismatched cache geometry require a private image.
    /// # Errors
    /// Propagates invalid ranges, allocation, overlay, lower read and suspension failures.
    pub(crate) fn read_metadata_block(
        &mut self,
        block: BlockAddress,
        size: BlockSize,
    ) -> Result<Cow<'_, [u8]>> {
        let offset = size.offset_of(block)?;
        let width = usize::try_from(size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        if self.transcript.target != StorageTarget::Filesystem
            || self
                .cache
                .as_ref()
                .is_some_and(|cache| cache.block_size() != size)
        {
            let mut bytes = memory::repeated_vec(0, width)?;
            self.read_metadata_exact_at(offset, &mut bytes)?;
            return Ok(Cow::Owned(bytes));
        }
        validate_device_range(self.transcript.len(), offset, width)?;
        let resident = self
            .cache
            .as_ref()
            .is_some_and(|cache| cache.resident_range(block, 0..width).is_some());
        if resident {
            let bytes = self
                .cache
                .as_ref()
                .and_then(|cache| cache.resident_range(block, 0..width))
                .ok_or(Error::DeviceIo)?;
            return Ok(Cow::Borrowed(bytes));
        }
        if !self.range_is_passthrough(offset, width)? {
            let mut bytes = memory::repeated_vec(0, width)?;
            self.read_metadata_exact_at(offset, &mut bytes)?;
            return Ok(Cow::Owned(bytes));
        }
        let stamp = self.cache.as_ref().map(BlockCacheAccess::stamp);
        let read = self
            .transcript
            .read_exact_bytes(offset, width, stamp)?
            .ok_or(Error::DeviceIo)?;
        if let Some(cache) = self.cache.as_mut()
            && let Some(stamp) = read.stamp
        {
            cache.insert(block, &read.bytes, stamp);
        }
        Ok(Cow::Borrowed(&read.bytes))
    }

    /// Reads metadata with overlay precedence. With caching enabled, each chunk checks the
    /// overlay before resident bytes and a whole-block lower read.
    /// # Errors
    /// Range, allocation, overlay or suspension errors can follow completed chunks. Lower
    /// completion counts are checked when the transcript accepts the transfer.
    pub(crate) fn read_metadata_exact_at(
        &mut self,
        offset: ByteOffset,
        out: &mut [u8],
    ) -> Result<()> {
        validate_device_range(self.transcript.len(), offset, out.len())?;
        let stamp = self.cache.as_ref().map(BlockCacheAccess::stamp);
        let Some(cache) = self.cache.as_mut().filter(|cache| cache.enabled()) else {
            return self.read_exact_with_stamp(offset, out, stamp);
        };
        let block_size = cache.block_size();
        let width = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        let mut completed = 0_usize;
        while completed < out.len() {
            let position = offset
                .get()
                .checked_add(u64::try_from(completed).map_err(|_| Error::ArithmeticOverflow)?)
                .ok_or(Error::ArithmeticOverflow)?;
            let block = crate::disk::block::BlockAddress::new(
                position
                    .checked_div(u64::from(block_size.bytes()))
                    .ok_or(Error::ArithmeticOverflow)?,
            );
            let start = usize::try_from(
                position
                    .checked_rem(u64::from(block_size.bytes()))
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let chunk = width
                .checked_sub(start)
                .ok_or(Error::ArithmeticOverflow)?
                .min(
                    out.len()
                        .checked_sub(completed)
                        .ok_or(Error::ArithmeticOverflow)?,
                );
            let end = completed
                .checked_add(chunk)
                .ok_or(Error::ArithmeticOverflow)?;
            let source_end = start.checked_add(chunk).ok_or(Error::ArithmeticOverflow)?;
            let target = out.get_mut(completed..end).ok_or(Error::DeviceRange)?;
            let offset = block_size.offset_of(block)?;
            let target_offset = ByteOffset::new(position);
            if self
                .overlay
                .map(|overlay| overlay.read(self.transcript.target, target_offset, target))
                .transpose()?
                .unwrap_or(false)
                || cache.read(block, start..source_end, target)
            {
                completed = end;
                continue;
            }
            let stamp = cache.stamp();
            // Suspension leaves this chunk alone. Without overlay work, replay can copy just
            // the requested bytes while offering the original complete image to the cache.
            let clear = self.overlay.map_or(Ok(true), |overlay| {
                overlay
                    .intersects(self.transcript.target, offset, width)
                    .map(|intersects| !intersects)
            })?;
            if clear {
                if let Some(read) = self
                    .transcript
                    .read_exact_bytes(offset, width, Some(stamp))?
                {
                    memory::copy_exact(
                        target,
                        read.bytes
                            .get(start..source_end)
                            .ok_or(Error::DeviceRange)?,
                    )?;
                    if let Some(completed_stamp) = read.stamp {
                        cache.insert(block, &read.bytes, completed_stamp);
                    }
                }
                completed = end;
                continue;
            }
            let mut bytes = memory::repeated_vec(0_u8, width)?;
            let completed_stamp = if self
                .overlay
                .map(|overlay| overlay.read(self.transcript.target, offset, &mut bytes))
                .transpose()?
                .unwrap_or(false)
            {
                Some(stamp)
            } else {
                let completed_stamp =
                    self.transcript
                        .read_exact_at(offset, &mut bytes, Some(stamp))?;
                if let Some(overlay) = self.overlay {
                    overlay.apply(self.transcript.target, offset, &mut bytes)?;
                }
                completed_stamp
            };
            memory::copy_exact(
                target,
                bytes.get(start..source_end).ok_or(Error::DeviceRange)?,
            )?;
            if let Some(stamp) = completed_stamp {
                cache.insert(block, &bytes, stamp);
            }
            completed = end;
        }
        Ok(())
    }
}

/// Validates one byte range against a concrete device length.
/// # Errors
///
/// Returns [`Error::ArithmeticOverflow`] when the range end is not representable, or
/// [`Error::DeviceRange`] when the range extends beyond the device.
pub(super) fn validate_device_range(
    length: DeviceLength,
    offset: ByteOffset,
    byte_count: usize,
) -> Result<()> {
    let byte_count = u64::try_from(byte_count).map_err(|_| Error::ArithmeticOverflow)?;
    let end = offset
        .get()
        .checked_add(byte_count)
        .ok_or(Error::ArithmeticOverflow)?;
    if end <= length.bytes() {
        Ok(())
    } else {
        Err(Error::DeviceRange)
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
    use super::super::{
        CompletedStorageTransfer, PendingStorageTransfer, StorageCompletion, StorageRequest,
        StorageRequestIdentity, TranscriptRead,
    };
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
        let stamp = CacheReadStamp::new(1, 3);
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
        let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, block_size);
        let mut cached = [0; 1024];
        assert!(cache.read(block, 0..cached.len(), &mut cached));
        assert_eq!(cached, [0x19; 1024]);
        Ok(())
    }

    #[test]
    fn isolation_reuses_completed_payloads_without_copying_gap_images() -> Result<()> {
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(8192));
        let first = ByteOffset::new(0);
        let second = ByteOffset::new(4096);
        let mut device = OperationDevice::new(&mut transcript);
        assert_eq!(
            device.read_covering_span(first, 3072),
            Err(Error::OperationSuspended)
        );
        let mut request = transcript.take_pending_request()?;
        let StorageRequest::Read {
            scope: crate::StorageReadScope::WithGaps,
            buffer,
            ..
        } = &mut request
        else {
            return Err(Error::DeviceIo);
        };
        buffer.fill(0x42);
        let lower = buffer.as_ptr();
        transcript.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            3072,
        ))?;
        let mut device = OperationDevice::new(&mut transcript);
        assert_eq!(
            device.read_covering_span(second, 3072),
            Err(Error::OperationSuspended)
        );
        let request = transcript.take_pending_request()?;
        transcript.complete(StorageCompletion::failure(
            CompletedStorageTransfer::from_request(request),
            Error::DeviceIo,
        ))?;
        let mut device = OperationDevice::new(&mut transcript);
        let replay = device
            .read_covering_span(first, 3072)?
            .ok_or(Error::DeviceIo)?;
        assert_eq!(replay.as_ptr(), lower);
        assert_eq!(device.read_covering_span(second, 3072)?, None);
        // A consumer requiring the entire image cannot inherit the gap bytes.
        assert_eq!(
            device.read_exact_at(first, &mut [0; 3072]),
            Err(Error::OperationSuspended)
        );
        assert!(matches!(
            transcript.take_pending_request()?,
            StorageRequest::Read {
                scope: crate::StorageReadScope::Required,
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn covering_reads_only_isolate_matching_storage_failures() -> Result<()> {
        for reason in [
            Error::OperationCancelled,
            Error::MediaVerificationRequired,
            Error::DeviceIo,
        ] {
            let mut transcript =
                StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
            let mut device = OperationDevice::new(&mut transcript);
            assert_eq!(
                device.read_covering_span(ByteOffset::new(0), 3072),
                Err(Error::OperationSuspended)
            );
            let mut returned =
                CompletedStorageTransfer::from_request(transcript.take_pending_request()?);
            if reason == Error::DeviceIo {
                let CompletedStorageTransfer::Read { offset, .. } = &mut returned else {
                    return Err(Error::DeviceRange);
                };
                *offset = ByteOffset::new(1024);
            }
            assert_eq!(
                transcript.complete(StorageCompletion::failure(returned, reason)),
                Err(reason)
            );
        }
        Ok(())
    }

    #[test]
    fn inspected_exact_read_borrows_only_the_passthrough_transcript() -> Result<()> {
        use crate::disk::block_cache::{CacheReuse, CacheStorage};

        let block_size = BlockSize::from_superblock_log(0)?;
        let block = BlockAddress::new(1);
        let offset = block_size.offset_of(block)?;
        let stamp = CacheReadStamp::new(1, 3);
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
        let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, block_size);
        let mut cached = [0; 1024];
        assert!(cache.read(block, 0..cached.len(), &mut cached));
        assert_eq!(cached, [0x19; 1024]);
        Ok(())
    }

    #[test]
    fn mount_window_preserves_older_and_stamped_exact_reads() -> Result<()> {
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(8192));
        let issued = CacheReadStamp::new(1, 3);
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
    fn resident_metadata_ranges_require_cache_authority() -> Result<()> {
        use crate::disk::block_cache::{CacheReuse, CacheStorage};

        let block_size = BlockSize::from_superblock_log(0)?;
        let block = BlockAddress::new(1);
        let offset = block_size.offset_of(block)?;
        let stamp = CacheReadStamp::new(1, 3);
        let mut storage = CacheStorage::try_new(block_size, 8192)?;
        let mut block_bytes = memory::repeated_vec(0x42_u8, 1024)?;
        block_bytes
            .get_mut(32..64)
            .ok_or(Error::DeviceRange)?
            .fill(0x53);
        storage.insert(block, &block_bytes);
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
        let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, block_size);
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

        let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, block_size);
        let device =
            OperationDevice::with_overlay(&mut transcript, &DescriptorOverlay, Some(cache));
        assert_eq!(
            device
                .copy_resident_metadata_range(offset, block_size, 32..64)?
                .as_deref(),
            Some([0x53; 32].as_slice())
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
        let issued = CacheReadStamp::new(1, 3);
        let successor = CacheReadStamp::new(1, 4);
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
            let cache =
                BlockCacheAccess::new(CacheReuse::Register(&mut storage), replay, block_size);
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
    fn metadata_block_borrows_replay_but_registers_only_the_issuing_generation() -> Result<()> {
        use crate::disk::block_cache::{CacheReuse, CacheStorage};

        let size = BlockSize::from_superblock_log(0)?;
        let block = BlockAddress::new(1);
        let issued = CacheReadStamp::new(1, 3);
        let length = DeviceLength::from_bytes(4096);
        for replay in [issued, CacheReadStamp::new(1, 4)] {
            let mut storage = CacheStorage::try_new(size, 8192)?;
            let mut transcript = StorageTranscript::new(StorageTarget::Filesystem, length);
            let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), issued, size);
            let mut device =
                OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(cache));
            assert_eq!(
                device.read_metadata_block(block, size),
                Err(Error::OperationSuspended)
            );
            complete_metadata_table_block(&mut transcript, size.offset_of(block)?)?;
            let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), replay, size);
            let mut device =
                OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(cache));
            let image = device.read_metadata_block(block, size)?;
            assert!(matches!(image, Cow::Borrowed(_)));
            assert_eq!(image.get(128..256), Some([0x53; 128].as_slice()));
            let mut private = memory::owned_bytes(image)?;
            private.fill(0);

            // A separate operation can see the original bytes only on a valid registration.
            let mut fresh = StorageTranscript::new(StorageTarget::Filesystem, length);
            let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), replay, size);
            let mut other = OperationDevice::with_overlay(&mut fresh, &EmptyOverlay, Some(cache));
            let resident = other.read_metadata_block(block, size);
            if issued == replay {
                let bytes = resident?;
                assert!(matches!(bytes, Cow::Borrowed(_)));
                assert_eq!(bytes.get(128..256), Some([0x53; 128].as_slice()));
            } else {
                assert_eq!(resident, Err(Error::OperationSuspended));
            }
        }
        Ok(())
    }

    #[test]
    fn metadata_block_overlay_preserves_the_retained_image() -> Result<()> {
        let size = BlockSize::from_superblock_log(0)?;
        let block = BlockAddress::new(1);
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(2048));
        let mut device = OperationDevice::with_overlay(&mut transcript, &DescriptorOverlay, None);
        assert_eq!(
            device.read_metadata_block(block, size),
            Err(Error::OperationSuspended)
        );
        complete_metadata_table_block(&mut transcript, size.offset_of(block)?)?;
        let mut device = OperationDevice::with_overlay(&mut transcript, &DescriptorOverlay, None);
        let patched = device.read_metadata_block(block, size)?;
        assert_eq!(patched.get(32..64), Some([0x6b; 32].as_slice()));
        let mut plain = OperationDevice::new(&mut transcript);
        let lower = plain.read_metadata_block(block, size)?;
        assert!(matches!(lower, Cow::Borrowed(_)));
        assert_eq!(lower.get(32..64), Some([0x42; 32].as_slice()));
        Ok(())
    }

    #[test]
    fn bare_descriptor_ranges_share_the_original_block_and_stamp() -> Result<()> {
        let block_size = BlockSize::from_superblock_log(0)?;
        let offset = ByteOffset::new(2048);
        for stamp in [None, Some(CacheReadStamp::new(1, 3))] {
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
    fn resident_inode_borrow_checks_the_exact_record_inside_one_registered_block() -> Result<()> {
        use crate::disk::block_cache::{CacheReuse, CacheStorage};

        let size = BlockSize::from_superblock_log(0)?;
        let other = BlockSize::from_superblock_log(1)?;
        let block = BlockAddress::new(1);
        let offset = ByteOffset::new(1280);
        let stamp = CacheReadStamp::new(1, 3);
        let mut storage = CacheStorage::try_new(size, 8192)?;
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(1536));
        let bytes = [0x53; 1024];
        storage.insert(block, &bytes);
        {
            let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, size);
            let mut device =
                OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(cache));
            // The record ends at the device boundary, although its whole cached block would not fit.
            assert_eq!(device.resident_metadata_block(block, size), None);
            let record = device
                .resident_inode_record(offset, size, 256)
                .ok_or(Error::DeviceIo)?;
            let registered = device
                .cache
                .as_ref()
                .and_then(|cache| cache.resident_range(block, 256..512))
                .ok_or(Error::DeviceIo)?;
            assert_eq!(record.as_ptr(), registered.as_ptr());
            assert_eq!(record, [0x53; 256].as_slice());
            assert_eq!(device.resident_inode_record(offset, other, 256), None);
            assert_eq!(device.resident_inode_record(offset, size, 257), None);
            assert_eq!(device.resident_inode_record(offset, size, 0), None);
            let mut owned = [0; 256];
            device.read_metadata_exact_at(offset, &mut owned)?;
            assert_eq!(owned, [0x53; 256]);
        }
        for reuse in [CacheReuse::Detached, CacheReuse::Disabled] {
            let cache = BlockCacheAccess::new(reuse, stamp, size);
            let device = OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(cache));
            assert_eq!(device.resident_inode_record(offset, size, 256), None);
        }
        {
            let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, size);
            let device =
                OperationDevice::with_overlay(&mut transcript, &DescriptorOverlay, Some(cache));
            // Registered blocks are current images already, so an overlay adds nothing to them.
            assert_eq!(
                device.resident_inode_record(offset, size, 256),
                Some([0x53; 256].as_slice())
            );
        }
        assert!(matches!(transcript.read, TranscriptRead::Idle));
        assert!(transcript.completed_reads.is_empty());

        let mut full =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
        let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, size);
        let device = OperationDevice::with_overlay(&mut full, &EmptyOverlay, Some(cache));
        assert_eq!(
            device.resident_inode_record(ByteOffset::new(1984), size, 128),
            None
        );
        assert!(matches!(full.read, TranscriptRead::Idle));
        Ok(())
    }

    #[test]
    fn whole_resident_metadata_borrow_requires_registration() -> Result<()> {
        use crate::disk::block_cache::{CacheReuse, CacheStorage};

        let size = BlockSize::from_superblock_log(0)?;
        let other = BlockSize::from_superblock_log(1)?;
        let block = BlockAddress::new(1);
        let stamp = CacheReadStamp::new(1, 3);
        let mut storage = CacheStorage::try_new(size, 8192)?;
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
        {
            let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, size);
            let device = OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(cache));
            assert_eq!(device.resident_metadata_block(block, size), None);
        }
        let mut data = [0x42; 1024];
        *data.last_mut().ok_or(Error::DeviceIo)? = 0x53;
        storage.insert(block, &data);
        {
            let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, size);
            let device = OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(cache));
            let borrowed = device
                .resident_metadata_block(block, size)
                .ok_or(Error::DeviceIo)?;
            assert_eq!(borrowed, &data);
            let registered = device
                .cache
                .as_ref()
                .and_then(|cache| cache.resident_range(block, 0..data.len()))
                .ok_or(Error::DeviceIo)?;
            assert_eq!(borrowed.as_ptr(), registered.as_ptr());
            assert_eq!(device.resident_metadata_block(block, other), None);
        }
        for reuse in [CacheReuse::Detached, CacheReuse::Disabled] {
            let cache = BlockCacheAccess::new(reuse, stamp, size);
            let device = OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(cache));
            assert_eq!(device.resident_metadata_block(block, size), None);
        }
        {
            let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, size);
            let device =
                OperationDevice::with_overlay(&mut transcript, &DescriptorOverlay, Some(cache));
            assert_eq!(
                device.resident_metadata_block(block, size),
                Some(data.as_slice())
            );
        }
        assert!(matches!(transcript.read, TranscriptRead::Idle));
        assert!(transcript.completed_reads.is_empty());

        let mut short =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(2047));
        let cache = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, size);
        let device = OperationDevice::with_overlay(&mut short, &EmptyOverlay, Some(cache));
        assert_eq!(device.resident_metadata_block(block, size), None);
        assert!(matches!(short.read, TranscriptRead::Idle));
        Ok(())
    }

    #[test]
    fn disabled_metadata_borrows_only_the_original_complete_read() -> Result<()> {
        use crate::disk::block_cache::{CacheReuse, CacheStorage};

        let size = BlockSize::from_superblock_log(0)?;
        let block = BlockAddress::new(1);
        let offset = size.offset_of(block)?;
        let stamp = CacheReadStamp::new(1, 3);
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
        let disabled = |stamp| BlockCacheAccess::new(CacheReuse::Disabled, stamp, size);
        let mut copied = [0; 1024];
        {
            let mut device = OperationDevice::with_overlay(
                &mut transcript,
                &EmptyOverlay,
                Some(disabled(stamp)),
            );
            assert_eq!(device.retained_uncached_metadata_block(block, size), None);
            assert_eq!(
                device.read_metadata_exact_at(offset, &mut copied),
                Err(Error::OperationSuspended)
            );
        }
        let mut request = transcript.take_pending_request()?;
        assert_eq!(request.offset(), Some(offset));
        assert_eq!(request.byte_count(), 1024);
        let StorageRequest::Read { buffer, .. } = &mut request else {
            return Err(Error::DeviceIo);
        };
        let original = buffer.as_ptr();
        buffer.fill(0x42);
        transcript.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            1024,
        ))?;
        {
            let mut device = OperationDevice::with_overlay(
                &mut transcript,
                &EmptyOverlay,
                Some(disabled(stamp)),
            );
            let retained = device
                .retained_uncached_metadata_block(block, size)
                .ok_or(Error::DeviceIo)?;
            assert_eq!(retained.as_ptr(), original);
            assert_eq!(retained, [0x42; 1024].as_slice());
            device.read_metadata_exact_at(offset, &mut copied)?;
            assert_ne!(copied.as_ptr(), original);
            assert_eq!(copied, [0x42; 1024]);
        }
        let newer = CacheReadStamp::new(1, 4);
        let mut device =
            OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(disabled(newer)));
        assert_eq!(device.retained_uncached_metadata_block(block, size), None);
        device.read_metadata_exact_at(offset, &mut copied)?;
        assert_eq!(copied, [0x42; 1024]);

        let mut device = OperationDevice::with_overlay(
            &mut transcript,
            &DescriptorOverlay,
            Some(disabled(stamp)),
        );
        assert_eq!(device.retained_uncached_metadata_block(block, size), None);
        device.read_metadata_exact_at(offset, &mut copied)?;
        assert_eq!(copied.get(32..64), Some([0x6b; 32].as_slice()));

        let mut storage = CacheStorage::try_new(size, 8192)?;
        let enabled = BlockCacheAccess::new(CacheReuse::Register(&mut storage), stamp, size);
        let device = OperationDevice::with_overlay(&mut transcript, &EmptyOverlay, Some(enabled));
        assert_eq!(device.retained_uncached_metadata_block(block, size), None);
        assert_eq!(transcript.completed_reads.len(), 1);
        let read = transcript.completed_reads.first().ok_or(Error::DeviceIo)?;
        assert_eq!(read.bytes.as_ptr(), original);
        assert_eq!(read.stamp, Some(stamp));
        assert_eq!(read.bytes, [0x42; 1024]);
        Ok(())
    }

    #[test]
    fn mounted_descriptor_misses_keep_the_whole_block_and_original_stamp() -> Result<()> {
        use crate::disk::block_cache::{CacheReuse, CacheStorage};

        let size = BlockSize::from_superblock_log(0)?;
        let block = BlockAddress::new(2);
        let offset = size.offset_of(block)?;
        let length = DeviceLength::from_bytes(4096);
        let issued = CacheReadStamp::new(1, 3);
        let successor = CacheReadStamp::new(1, 4);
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
            let lookup = BlockCacheAccess::new(CacheReuse::Register(&mut storage), replay, size);
            let admitted = original == Some(replay);
            assert_eq!(
                lookup.resident_range(block, 0..1024),
                admitted.then_some(retained.bytes.as_slice())
            );
            let mut device = OperationDevice::with_overlay(&mut fresh, &EmptyOverlay, Some(lookup));
            let selected = device.read_descriptor_range(offset, size, 384..416);
            if admitted {
                assert_eq!(selected?.as_deref(), Some([0x64; 32].as_slice()));
            } else {
                assert_eq!(selected, Err(Error::OperationSuspended));
            }
        }
        Ok(())
    }

    #[test]
    fn cold_descriptor_ranges_keep_other_cache_and_overlay_fallbacks() -> Result<()> {
        use crate::disk::block_cache::{CacheReuse, CacheStorage};

        let size = BlockSize::from_superblock_log(0)?;
        let offset = ByteOffset::new(2048);
        let mut storage = CacheStorage::try_new(size, 8192)?;
        let stamp = CacheReadStamp::new(1, 3);
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
        for reuse in [CacheReuse::Detached, CacheReuse::Disabled] {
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
        let issued = CacheReadStamp::new(1, 3);
        let successor = CacheReadStamp::new(1, 4);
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
                CacheReuse::Register(&mut storage),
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
                transcript.refresh_metadata(successor, |_, _, _| false);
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
        let stamp = CacheReadStamp::new(1, 3);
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
        let successor = CacheReadStamp::new(1, 4);
        transcript.refresh_metadata(successor, |_, _, _| false);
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

    #[test]
    fn epoch_change_retires_bytes_that_a_checkpoint_or_neighbor_can_replace() -> Result<()> {
        use crate::disk::block_cache::CacheReuse;

        type Pass = fn(&mut OperationDevice<'_>) -> Result<()>;
        let payload: Pass = |device| device.read_exact_at(ByteOffset::new(0), &mut [0; 8]);
        let bitmap: Pass = |device| {
            device
                .read_metadata_for_inspection(8, || Ok(ByteOffset::new(0)))
                .map(|_| ())
        };
        let cases: [(Pass, &dyn StorageReadOverlay, bool); 3] = [
            (payload, &EmptyOverlay, true),
            (payload, &DescriptorOverlay, false),
            (bitmap, &EmptyOverlay, false),
        ];
        let block_size = BlockSize::from_superblock_log(0)?;
        for (read, overlay, reusable) in cases {
            let mut transcript =
                StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(4096));
            let resume =
                |transcript: &mut StorageTranscript, epoch, overlay: &dyn StorageReadOverlay| {
                    let stamp = CacheReadStamp::new(1, epoch);
                    let cache = BlockCacheAccess::new(CacheReuse::Disabled, stamp, block_size);
                    read(&mut OperationDevice::with_overlay(
                        transcript,
                        overlay,
                        Some(cache),
                    ))
                };
            assert_eq!(
                resume(&mut transcript, 3, overlay),
                Err(Error::OperationSuspended)
            );
            let request = transcript.take_pending_request()?;
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                8,
            ))?;
            resume(&mut transcript, 3, overlay)?;
            transcript.refresh_metadata(CacheReadStamp::new(1, 4), |_, _, _| false);
            assert_eq!(resume(&mut transcript, 4, &EmptyOverlay).is_ok(), reusable);
        }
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
            scope: crate::StorageReadScope::Required,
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
