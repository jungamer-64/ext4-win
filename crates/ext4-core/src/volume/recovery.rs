//! Private write-free replay images, retained unchanged for the entire read-only mount.

use alloc::vec::Vec;
use core::mem::size_of;

use super::RecoveryMemoryLimit;
use crate::disk::storage::StorageReadOverlay;
use crate::memory::{self, FallibleVec};
use crate::{ByteOffset, Error, Result, StorageTarget};

/// One accepted virtual write. Order determines precedence for overlapping ranges.
#[derive(Debug)]
struct RecoveryImage {
    /// The filesystem and external journal have independent address spaces.
    target: StorageTarget,
    /// First byte changed by this image.
    offset: ByteOffset,
    /// Complete replacement bytes, including their reserved capacity charge.
    bytes: Vec<u8>,
}

/// Bounded replay storage. Only the unpublished mount can change it.
#[derive(Debug)]
pub(super) struct RecoveryOverlay {
    /// Payload plus index capacity admitted for this mount.
    limit: RecoveryMemoryLimit,
    /// Accepted writes in chronological order.
    images: Vec<RecoveryImage>,
    /// Sum of retained payload capacities; index capacity is charged separately.
    payload_bytes: usize,
}

impl RecoveryOverlay {
    /// The published read-only session retains the budget admitted at mount.
    pub(super) const fn limit(&self) -> RecoveryMemoryLimit {
        self.limit
    }

    /// Creates an empty, allocation-free recovery sink.
    pub(super) const fn new(limit: RecoveryMemoryLimit) -> Self {
        Self {
            limit,
            images: Vec::new(),
            payload_bytes: 0,
        }
    }

    /// True only when neither the filesystem nor the external journal has replay images.
    pub(super) const fn is_empty(&self) -> bool {
        self.images.is_empty()
    }

    /// Seals replay storage before it becomes a shared, immutable read source.
    /// # Errors
    /// Propagates size overflow, a budget overrun based on the reserved image capacity
    /// or failure to allocate the shared owner.
    pub(super) fn seal(self) -> Result<ext4_shared::Shared<Self>> {
        self.require_budget(self.payload_bytes, self.images.capacity())?;
        ext4_shared::Shared::try_new(self).map_err(memory::shared_failure)
    }

    /// Admits the complete successor before replacing any accepted replay image.
    /// # Errors
    /// Checks the byte range and accounting arithmetic. Exceeding the logical budget is
    /// distinct from failing to allocate a payload or reserve image slots; the actual
    /// capacity is checked against the budget after growth.
    pub(super) fn write(
        &mut self,
        target: StorageTarget,
        offset: ByteOffset,
        bytes: &[u8],
    ) -> Result<()> {
        offset
            .get()
            .checked_add(u64::try_from(bytes.len()).map_err(|_| Error::ArithmeticOverflow)?)
            .ok_or(Error::ArithmeticOverflow)?;
        let replaced = self.images.iter().position(|image| {
            image.target == target && image.offset == offset && image.bytes.len() == bytes.len()
        });
        let previous = replaced
            .and_then(|index| self.images.get(index))
            .map_or(0, |image| image.bytes.capacity());
        let count = self
            .images
            .len()
            .checked_add(usize::from(replaced.is_none()))
            .ok_or(Error::ArithmeticOverflow)?;
        let payload = self
            .payload_bytes
            .checked_sub(previous)
            .and_then(|value| value.checked_add(bytes.len()))
            .ok_or(Error::ArithmeticOverflow)?;
        self.require_budget(payload, count.max(self.images.capacity()))?;
        if let Some(index) = replaced
            && previous == bytes.len()
        {
            // This admission already charges the existing exact payload and index capacities.
            // Keep the fresh-allocation path for an oversized buffer, which might cost less.
            let image = self.images.get_mut(index).ok_or(Error::InvalidWriteRange)?;
            memory::copy_exact(&mut image.bytes, bytes)?;
            // Like the allocating path, this replacement must come after partial overlaps.
            let image = self.images.try_remove_at(index)?;
            return self.images.try_push(image);
        }
        let replacement = memory::copied_slice(bytes)?;
        let payload = self
            .payload_bytes
            .checked_sub(previous)
            .and_then(|value| value.checked_add(replacement.capacity()))
            .ok_or(Error::ArithmeticOverflow)?;
        if replaced.is_none() {
            self.images
                .try_reserve_exact(1)
                .map_err(|_| Error::OutOfMemory)?;
        }
        self.require_budget(payload, self.images.capacity())?;
        if let Some(index) = replaced {
            // Remove before appending: a replacement is the newest write even when other
            // accepted writes partially overlap its byte range.
            drop(self.images.try_remove_at(index)?);
        }
        self.images.try_push(RecoveryImage {
            target,
            offset,
            bytes: replacement,
        })?;
        self.payload_bytes = payload;
        Ok(())
    }

    /// Checks logical admission before allocation and after the allocator selects capacities.
    /// # Errors
    /// Returns arithmetic overflow or logical recovery-budget exhaustion.
    fn require_budget(&self, payload: usize, index_capacity: usize) -> Result<()> {
        let shared_bytes = ext4_shared::Shared::<Self>::allocation_size();
        let charged = index_capacity
            .checked_mul(size_of::<RecoveryImage>())
            .and_then(|index| index.checked_add(payload))
            .and_then(|bytes| bytes.checked_add(shared_bytes))
            .ok_or(Error::ArithmeticOverflow)?;
        if charged > self.limit.bytes() {
            Err(Error::RecoveryMemoryLimitExceeded)
        } else {
            Ok(())
        }
    }

    /// Checks whether one image on the selected device covers the entire read.
    /// # Errors
    /// Returns arithmetic overflow for an unrepresentable read or image range.
    pub(super) fn covers_read(
        &self,
        target: StorageTarget,
        offset: ByteOffset,
        length: usize,
    ) -> Result<bool> {
        let end = offset
            .get()
            .checked_add(u64::try_from(length).map_err(|_| Error::ArithmeticOverflow)?)
            .ok_or(Error::ArithmeticOverflow)?;
        let mut covered = false;
        for image in &self.images {
            let image_end = image
                .offset
                .get()
                .checked_add(
                    u64::try_from(image.bytes.len()).map_err(|_| Error::ArithmeticOverflow)?,
                )
                .ok_or(Error::ArithmeticOverflow)?;
            covered |=
                image.target == target && image.offset.get() <= offset.get() && image_end >= end;
        }
        Ok(covered)
    }
}

impl StorageReadOverlay for RecoveryOverlay {
    fn read(&self, target: StorageTarget, offset: ByteOffset, out: &mut [u8]) -> Result<bool> {
        let covered = self.covers_read(target, offset, out.len())?;
        if covered {
            self.apply(target, offset, out)?;
        }
        Ok(covered)
    }

    fn apply(&self, target: StorageTarget, offset: ByteOffset, out: &mut [u8]) -> Result<()> {
        let end = offset
            .get()
            .checked_add(u64::try_from(out.len()).map_err(|_| Error::ArithmeticOverflow)?)
            .ok_or(Error::ArithmeticOverflow)?;
        for image in self.images.iter().filter(|image| image.target == target) {
            let image_end = image
                .offset
                .get()
                .checked_add(
                    u64::try_from(image.bytes.len()).map_err(|_| Error::ArithmeticOverflow)?,
                )
                .ok_or(Error::ArithmeticOverflow)?;
            let start = offset.get().max(image.offset.get());
            let stop = end.min(image_end);
            if start >= stop {
                continue;
            }
            let target_start = usize::try_from(
                start
                    .checked_sub(offset.get())
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let source_start = usize::try_from(
                start
                    .checked_sub(image.offset.get())
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let length = usize::try_from(stop.checked_sub(start).ok_or(Error::ArithmeticOverflow)?)
                .map_err(|_| Error::ArithmeticOverflow)?;
            let target_end = target_start
                .checked_add(length)
                .ok_or(Error::ArithmeticOverflow)?;
            let source_end = source_start
                .checked_add(length)
                .ok_or(Error::ArithmeticOverflow)?;
            memory::copy_exact(
                out.get_mut(target_start..target_end)
                    .ok_or(Error::DeviceRange)?,
                image
                    .bytes
                    .get(source_start..source_end)
                    .ok_or(Error::DeviceRange)?,
            )?;
        }
        Ok(())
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
    fn mount_coverage_requires_one_image_and_completion_applies_later_overlaps() -> Result<()> {
        let mut images = RecoveryOverlay::new(RecoveryMemoryLimit::DEFAULT);
        let target = StorageTarget::Filesystem;
        let base = ByteOffset::new(4);
        images.write(target, base, b"abcd")?;
        images.write(target, ByteOffset::new(8), b"efgh")?;
        images.write(StorageTarget::ExternalJournal, base, b"journal!")?;
        let mut physical = *b"original";
        assert!(!images.covers_read(target, base, physical.len())?);
        assert!(images.covers_read(StorageTarget::ExternalJournal, base, physical.len())?);
        assert!(!images.read(target, base, &mut physical)?);
        assert_eq!(&physical, b"original");
        images.apply(target, base, &mut physical)?;
        assert_eq!(&physical, b"abcdefgh");

        // A subrange covered by the first image also receives the more recent partial write.
        images.write(target, ByteOffset::new(6), b"XY")?;
        let offset = ByteOffset::new(5);
        let mut direct = [0; 3];
        assert!(images.read(target, offset, &mut direct)?);
        assert_eq!(&direct, b"bXY");
        let request = crate::StorageRequest::Read {
            scope: crate::StorageReadScope::Required,
            target,
            offset,
            buffer: memory::repeated_vec(0, direct.len())?,
        };
        let count = request.byte_count();
        assert!(images.covers_read(target, offset, count)?);
        let completion = crate::StorageCompletion::success(
            crate::CompletedStorageTransfer::from_request(request),
            count,
        );
        let (transfer, information, result) = completion.apply_overlay(&images)?.into_parts();
        result?;
        let crate::CompletedStorageTransfer::Read { buffer, .. } = transfer else {
            return Err(Error::DeviceIo);
        };
        assert_eq!(information, direct.len());
        assert_eq!(buffer.as_slice(), direct);
        Ok(())
    }

    #[test]
    fn overlapping_writes_keep_order_and_device_identity() -> Result<()> {
        let mut images = RecoveryOverlay::new(RecoveryMemoryLimit::DEFAULT);
        images.write(StorageTarget::Filesystem, ByteOffset::new(4), b"abcdef")?;
        images.write(StorageTarget::Filesystem, ByteOffset::new(6), b"XYZ")?;
        images.write(
            StorageTarget::ExternalJournal,
            ByteOffset::new(4),
            b"jrnlog",
        )?;
        let first = images.images.first().ok_or(Error::InvalidWriteRange)?;
        let pointer = first.bytes.as_ptr();
        let exact_capacity = first.bytes.capacity() == first.bytes.len();
        let count = images.images.len();
        let index_capacity = images.images.capacity();
        let payload = images.payload_bytes;
        if exact_capacity {
            // Use only the charge for the already accepted replay images.
            let budget = index_capacity
                .checked_mul(size_of::<RecoveryImage>())
                .and_then(|index| index.checked_add(payload))
                .and_then(|bytes| {
                    bytes.checked_add(ext4_shared::Shared::<RecoveryOverlay>::allocation_size())
                })
                .ok_or(Error::ArithmeticOverflow)?;
            images.limit = RecoveryMemoryLimit::new(budget)?;
        }
        let mut out = [0; 6];
        assert!(images.read(StorageTarget::Filesystem, ByteOffset::new(4), &mut out)?);
        assert_eq!(&out, b"abXYZf");
        images.write(StorageTarget::Filesystem, ByteOffset::new(4), b"ABCDEF")?;
        assert!(images.read(StorageTarget::Filesystem, ByteOffset::new(4), &mut out)?);
        assert_eq!(&out, b"ABCDEF");
        assert_eq!(images.images.len(), count);
        assert_eq!(images.images.capacity(), index_capacity);
        if exact_capacity {
            let latest = images.images.last().ok_or(Error::InvalidWriteRange)?;
            assert_eq!(latest.bytes.as_ptr(), pointer);
            assert_eq!(images.payload_bytes, payload);
        }
        let mut extends_into_device = [0; 8];
        assert!(!images.read(
            StorageTarget::Filesystem,
            ByteOffset::new(4),
            &mut extends_into_device
        )?);
        assert_eq!(extends_into_device, [0; 8]);
        let mut other = [0; 6];
        assert!(images.read(
            StorageTarget::ExternalJournal,
            ByteOffset::new(4),
            &mut other
        )?);
        assert_eq!(&other, b"jrnlog");
        Ok(())
    }
}
