//! Committed block images whose home locations still hold an older version.

use super::session::EpochSequence;
use crate::disk::block::{BlockAddress, BlockSize, ByteOffset};
use crate::disk::storage::{StorageReadOverlay, StorageTarget};
use crate::disk_format::journal::{JournalBlock, Postimage};
use crate::memory::{self, FallibleVec};
use crate::{Error, Result};
use alloc::vec::Vec;
use core::cmp::Ordering;
use ext4_shared::Shared;

/// Images per leaf. An epoch change copies the leaves it touches and shares all others.
const LEAF_IMAGES: usize = 64;

/// One complete block image and the epoch that made it current.
#[derive(Debug)]
pub(super) struct PendingImage {
    /// Home location on the filesystem device.
    block: BlockAddress,
    /// Immutable bytes shared by every epoch, log write and home write that uses them.
    bytes: Shared<Vec<u8>>,
    /// First epoch whose readers see these bytes.
    since: EpochSequence,
}

impl PendingImage {
    /// Seals a staged postimage for the epoch that will publish it.
    /// # Errors
    /// Returns allocation failure; the staged bytes themselves are moved, not copied.
    pub(super) fn seal(staged: JournalBlock, since: EpochSequence) -> Result<Self> {
        Ok(Self {
            block: staged.block(),
            bytes: Shared::try_new(staged.into_bytes()).map_err(memory::shared_failure)?,
            since,
        })
    }

    /// First epoch whose readers see these bytes.
    pub(super) const fn since(&self) -> EpochSequence {
        self.since
    }

    /// Shares the same bytes and provenance with another epoch or journal step.
    /// # Errors
    /// Returns reference-count exhaustion.
    pub(super) fn acquire(&self) -> Result<Self> {
        Ok(Self {
            block: self.block,
            bytes: self.bytes.try_acquire().map_err(memory::shared_failure)?,
            since: self.since,
        })
    }
}

impl Postimage for PendingImage {
    fn block(&self) -> BlockAddress {
        self.block
    }
    fn bytes(&self) -> &[u8] {
        self.bytes.get()
    }
}

/// Sorted images of one contiguous part of the block address order.
type Leaf = Vec<PendingImage>;

/// Address-ordered images, one per block, that take precedence over home storage.
///
/// Epochs share unchanged leaves, so a successor costs the leaves it changes plus one reference
/// for each other leaf, independent of the number of image bytes already pending.
#[derive(Debug)]
pub(super) struct PendingHomes {
    /// Nonempty leaves in ascending address order without overlap.
    leaves: Vec<Shared<Leaf>>,
    /// Total images over all leaves.
    images: usize,
    /// Last epoch that dropped images because their homes became current. A read that started
    /// before it cannot tell from this set whether its block changed in between.
    settled: EpochSequence,
}

impl PendingHomes {
    /// Every home is current as of the supplied epoch.
    pub(super) const fn settled(at: EpochSequence) -> Self {
        Self {
            leaves: Vec::new(),
            images: 0,
            settled: at,
        }
    }

    /// Whether every home is current.
    pub(super) const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Unique home addresses requiring credits in a full replacement transaction.
    pub(super) const fn len(&self) -> usize {
        self.images
    }

    /// Every image in ascending address order.
    pub(super) fn iter(&self) -> impl Iterator<Item = &PendingImage> {
        self.leaves.iter().flat_map(|leaf| leaf.get())
    }

    /// Images at or after one address, in ascending order.
    fn iter_from(&self, first: BlockAddress) -> impl Iterator<Item = &PendingImage> {
        let start = self
            .leaves
            .partition_point(|leaf| leaf.get().last().is_none_or(|last| last.block < first));
        self.leaves
            .get(start..)
            .unwrap_or_default()
            .iter()
            .flat_map(|leaf| leaf.get())
            .skip_while(move |image| image.block < first)
    }

    /// The image of one block.
    pub(super) fn get(&self, block: BlockAddress) -> Option<&PendingImage> {
        let leaf = self
            .leaves
            .partition_point(|leaf| leaf.get().last().is_none_or(|last| last.block < block));
        let leaf = self.leaves.get(leaf)?.get();
        let position = leaf.partition_point(|image| image.block < block);
        leaf.get(position).filter(|image| image.block == block)
    }

    /// Images of the blocks that intersect a device byte range.
    /// # Errors
    /// Returns coordinate overflow for an unrepresentable range.
    pub(super) fn intersecting(
        &self,
        size: BlockSize,
        offset: ByteOffset,
        length: usize,
    ) -> Result<impl Iterator<Item = &PendingImage>> {
        let width = u64::from(size.bytes());
        let end = offset
            .get()
            .checked_add(u64::try_from(length).map_err(|_| Error::ArithmeticOverflow)?)
            .ok_or(Error::ArithmeticOverflow)?;
        let first = offset
            .get()
            .checked_div(width)
            .ok_or(Error::InvalidSuperblock)?;
        let limit = if length == 0 {
            first
        } else {
            end.div_ceil(width)
        };
        Ok(self
            .iter_from(BlockAddress::new(first))
            .take_while(move |image| image.block.get() < limit))
    }

    /// Whether bytes read at an earlier epoch are still the current contents of their range.
    /// # Errors
    /// Returns coordinate overflow for an unrepresentable range.
    pub(super) fn preserves(
        &self,
        read_at: EpochSequence,
        size: BlockSize,
        offset: ByteOffset,
        length: usize,
    ) -> Result<bool> {
        Ok(read_at >= self.settled
            && self
                .intersecting(size, offset, length)?
                .all(|image| image.since <= read_at))
    }

    /// Prepares the set after installing new images. An installed image replaces the previous
    /// image of its block.
    /// # Errors
    /// Rejects two images for one block and returns allocation or reference exhaustion. The
    /// current set is unchanged in every case.
    pub(super) fn with_installed(&self, mut installed: Vec<PendingImage>) -> Result<Self> {
        crate::order::heap_sort_by(&mut installed, |left, right| left.block.cmp(&right.block))?;
        if !installed.is_sorted_by(|left, right| left.block < right.block) {
            return Err(Error::JournalCorrupt);
        }
        let mut next = Self::settled(self.settled);
        next.leaves
            .try_reserve(self.leaves.len())
            .map_err(|_| Error::OutOfMemory)?;
        let mut installed = installed.into_iter().peekable();
        for (index, leaf) in self.leaves.iter().enumerate() {
            let limit = index
                .checked_add(1)
                .and_then(|following| self.leaves.get(following))
                .and_then(|leaf| leaf.get().first())
                .map(PendingImage::block);
            let belongs = |image: &PendingImage| limit.is_none_or(|limit| image.block < limit);
            if !installed.peek().is_some_and(belongs) {
                next.share(leaf)?;
                continue;
            }
            let mut kept = leaf.get().iter().peekable();
            let mut merged = Leaf::new();
            loop {
                let order = match (kept.peek(), installed.peek().filter(|image| belongs(image))) {
                    (None, None) => break,
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (Some(old), Some(new)) => old.block.cmp(&new.block),
                };
                if order == Ordering::Less {
                    let image = kept.next().ok_or(Error::JournalCorrupt)?;
                    next.append(&mut merged, image.acquire()?)?;
                } else {
                    if order == Ordering::Equal {
                        let _replaced: Option<&PendingImage> = kept.next();
                    }
                    let image = installed.next().ok_or(Error::JournalCorrupt)?;
                    next.append(&mut merged, image)?;
                }
            }
            next.close(merged)?;
        }
        let mut merged = Leaf::new();
        for image in installed {
            next.append(&mut merged, image)?;
        }
        next.close(merged)?;
        Ok(next)
    }

    /// Prepares the set that remains after a checkpoint through one epoch, for publication at a
    /// later one.
    /// # Errors
    /// Returns allocation or reference exhaustion without changing the current set.
    pub(super) fn checkpointed(&self, through: EpochSequence, at: EpochSequence) -> Result<Self> {
        let mut next = Self::settled(at);
        for leaf in &self.leaves {
            if leaf.get().iter().all(|image| image.since > through) {
                next.share(leaf)?;
                continue;
            }
            let mut kept = Leaf::new();
            for image in leaf.get().iter().filter(|image| image.since > through) {
                next.append(&mut kept, image.acquire()?)?;
            }
            next.close(kept)?;
        }
        Ok(next)
    }

    /// Retains one unchanged leaf.
    /// # Errors
    /// Returns allocation or reference exhaustion.
    fn share(&mut self, leaf: &Shared<Leaf>) -> Result<()> {
        self.images = self
            .images
            .checked_add(leaf.get().len())
            .ok_or(Error::ArithmeticOverflow)?;
        self.leaves
            .try_push(leaf.try_acquire().map_err(memory::shared_failure)?)
    }

    /// Adds the next image in address order, closing a full leaf first.
    /// # Errors
    /// Returns allocation failure.
    fn append(&mut self, leaf: &mut Leaf, image: PendingImage) -> Result<()> {
        if leaf.len() >= LEAF_IMAGES {
            self.close(core::mem::take(leaf))?;
        }
        leaf.try_push(image)
    }

    /// Seals a leaf built in address order; an empty one adds nothing.
    /// # Errors
    /// Returns allocation failure or an unrepresentable image count.
    fn close(&mut self, leaf: Leaf) -> Result<()> {
        if leaf.is_empty() {
            return Ok(());
        }
        self.images = self
            .images
            .checked_add(leaf.len())
            .ok_or(Error::ArithmeticOverflow)?;
        self.leaves
            .try_push(Shared::try_new(leaf).map_err(memory::shared_failure)?)
    }
}

/// Block images as the current contents of the filesystem device.
#[derive(Debug)]
pub(super) struct PendingHomeOverlay<'a> {
    /// Width of every image.
    pub(super) size: BlockSize,
    /// Images that take precedence over the device.
    pub(super) homes: &'a PendingHomes,
}

impl StorageReadOverlay for PendingHomeOverlay<'_> {
    fn is_passthrough(&self) -> bool {
        self.homes.is_empty()
    }

    fn intersects(&self, target: StorageTarget, offset: ByteOffset, length: usize) -> Result<bool> {
        Ok(target == StorageTarget::Filesystem
            && self
                .homes
                .intersecting(self.size, offset, length)?
                .next()
                .is_some())
    }

    fn read(&self, target: StorageTarget, offset: ByteOffset, out: &mut [u8]) -> Result<bool> {
        if target != StorageTarget::Filesystem {
            return Ok(false);
        }
        let Some(image) = self
            .homes
            .intersecting(self.size, offset, out.len())?
            .next()
        else {
            return Ok(false);
        };
        let start = self.size.offset_of(image.block)?.get();
        let Some(from) = offset.get().checked_sub(start) else {
            return Ok(false);
        };
        let from = usize::try_from(from).map_err(|_| Error::ArithmeticOverflow)?;
        let to = from
            .checked_add(out.len())
            .ok_or(Error::ArithmeticOverflow)?;
        let Some(bytes) = image.bytes().get(from..to) else {
            return Ok(false);
        };
        memory::copy_exact(out, bytes)?;
        Ok(true)
    }

    fn apply(&self, target: StorageTarget, offset: ByteOffset, out: &mut [u8]) -> Result<()> {
        if target != StorageTarget::Filesystem {
            return Ok(());
        }
        for image in self.homes.intersecting(self.size, offset, out.len())? {
            crate::disk_format::journal::patch_postimage(self.size, image, offset, out)?;
        }
        Ok(())
    }
}
