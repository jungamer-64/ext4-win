//! Fixed-capacity raw block storage and read provenance for lower transfers.

use alloc::vec::Vec;

use super::block::{BlockAddress, BlockSize, ByteOffset};
use crate::memory;
use crate::{Error, Result};

/// Associativity of each fixed cache set.
const WAYS: usize = 4;

/// Four raw block identities and the next replacement position.
#[derive(Clone, Copy, Debug)]
struct CacheSet {
    /// Identity is absent until a complete block image has been copied.
    blocks: [Option<BlockAddress>; WAYS],
    /// Round-robin replacement within this set.
    replacement: usize,
}

/// Two allocations established before the runtime admits ordinary I/O.
#[derive(Debug)]
pub(crate) struct CacheStorage {
    /// Fixed block-size geometry.
    block_size: BlockSize,
    /// Four-way index; neither access nor publication can grow it.
    sets: Vec<CacheSet>,
    /// Contiguous raw on-disk block images, including ciphertext where present.
    bytes: Vec<u8>,
}

/// Opaque provenance preserved from request creation until cache registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CacheReadStamp {
    /// Distinguishes separately mounted views with the same epoch number.
    mount: usize,
    /// Logical epoch that admitted the read.
    epoch: u64,
    /// Registration generation before any conflicting lower write.
    generation: u64,
}

impl CacheReadStamp {
    /// Captures the provenance chosen by the underlying read admission.
    pub(crate) const fn new(mount: usize, epoch: u64, generation: u64) -> Self {
        Self {
            mount,
            epoch,
            generation,
        }
    }
}

/// Raw reuse permissions selected before borrowing the operation device.
#[derive(Debug)]
pub(crate) enum CacheReuse<'cache> {
    /// No shared storage exists. Reads retain exact lower ranges.
    Disabled,
    /// This pass may issue block-aligned reads but cannot use the current owner's entries.
    Detached,
    /// Existing entries stay usable while lower writes prohibit registration.
    Lookup(&'cache mut CacheStorage),
    /// Existing blocks and registration of current complete images are both admitted.
    Register(&'cache mut CacheStorage),
}

/// Pass-local raw cache access with a fixed read stamp and no mounted epoch authority.
#[derive(Debug)]
pub(crate) struct BlockCacheAccess<'cache> {
    /// Attenuated permissions for this synchronous pass.
    reuse: CacheReuse<'cache>,
    /// Provenance attached to newly requested metadata.
    stamp: CacheReadStamp,
    /// Aligned read width even if the cache is disabled.
    block_size: BlockSize,
}

impl<'cache> BlockCacheAccess<'cache> {
    /// Couples the selected provenance with the raw operations admitted by the owner.
    pub(crate) const fn new(
        reuse: CacheReuse<'cache>,
        stamp: CacheReadStamp,
        block_size: BlockSize,
    ) -> Self {
        Self {
            reuse,
            stamp,
            block_size,
        }
    }

    /// Whether the read uses whole-block cache geometry.
    pub(crate) const fn enabled(&self) -> bool {
        !matches!(self.reuse, CacheReuse::Disabled)
    }

    /// Whether this pass can offer complete reads for registration. Insert still checks provenance.
    pub(super) const fn registration_enabled(&self) -> bool {
        matches!(self.reuse, CacheReuse::Register(_))
    }

    /// Returns the provenance for this synchronous pass.
    pub(crate) const fn stamp(&self) -> CacheReadStamp {
        self.stamp
    }

    /// Block width used to align raw metadata requests.
    pub(crate) const fn block_size(&self) -> BlockSize {
        self.block_size
    }

    /// Copies only an admitted resident range.
    pub(crate) fn read(
        &self,
        block: BlockAddress,
        range: core::ops::Range<usize>,
        out: &mut [u8],
    ) -> bool {
        self.resident_range(block, range)
            .is_some_and(|source| memory::copy_exact(out, source).is_ok())
    }

    /// Borrows only an admitted resident range.
    pub(crate) fn resident_range(
        &self,
        block: BlockAddress,
        range: core::ops::Range<usize>,
    ) -> Option<&[u8]> {
        match &self.reuse {
            CacheReuse::Lookup(storage) | CacheReuse::Register(storage) => {
                storage.resident_range(block, range)
            }
            CacheReuse::Detached | CacheReuse::Disabled => None,
        }
    }

    /// Registers a full image only under the original stamp that admitted the request.
    pub(crate) fn insert(&mut self, block: BlockAddress, bytes: &[u8], stamp: CacheReadStamp) {
        if self.stamp == stamp
            && let CacheReuse::Register(storage) = &mut self.reuse
        {
            storage.insert(block, bytes);
        }
    }
}

impl CacheStorage {
    /// Preallocates the entire replacement index and raw byte storage within the supplied budget.
    /// # Errors
    /// Returns allocation, capacity or block geometry failure.
    pub(crate) fn try_new(block_size: BlockSize, budget: usize) -> Result<Self> {
        let width = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        let set_bytes = width
            .checked_mul(WAYS)
            .and_then(|value| value.checked_add(size_of::<CacheSet>()))
            .ok_or(Error::ArithmeticOverflow)?;
        let count = budget
            .checked_div(set_bytes)
            .ok_or(Error::ArithmeticOverflow)?;
        let bytes = count
            .checked_mul(WAYS)
            .and_then(|value| value.checked_mul(width))
            .ok_or(Error::ArithmeticOverflow)?;
        let storage = CacheStorage {
            block_size,
            sets: memory::repeated_vec(
                CacheSet {
                    blocks: [None; WAYS],
                    replacement: 0,
                },
                count,
            )?,
            bytes: memory::repeated_vec(0, bytes)?,
        };
        let allocated = storage
            .sets
            .capacity()
            .checked_mul(size_of::<CacheSet>())
            .and_then(|value| value.checked_add(storage.bytes.capacity()))
            .ok_or(Error::ArithmeticOverflow)?;
        if allocated > budget {
            return Err(Error::OutOfMemory);
        }
        Ok(storage)
    }
}

impl CacheStorage {
    /// Mixes block identities before selecting one of the fixed sets.
    fn set(&self, block: BlockAddress) -> Option<usize> {
        let key = block.get().wrapping_mul(0x9e37_79b9_7f4a_7c15);
        usize::try_from((key ^ (key >> 32)).checked_rem(u64::try_from(self.sets.len()).ok()?)?).ok()
    }
    /// Computes a checked range in the preallocated contiguous byte storage.
    fn bytes_range(&self, set: usize, way: usize) -> Option<core::ops::Range<usize>> {
        let width = usize::try_from(self.block_size.bytes()).ok()?;
        let start = set
            .checked_mul(WAYS)?
            .checked_add(way)?
            .checked_mul(width)?;
        Some(start..start.checked_add(width)?)
    }
    /// Borrows only resident, fully registered bytes.
    fn resident_range(&self, block: BlockAddress, range: core::ops::Range<usize>) -> Option<&[u8]> {
        let set = self.set(block)?;
        let way = self
            .sets
            .get(set)
            .and_then(|set| set.blocks.iter().position(|key| *key == Some(block)))?;
        self.bytes.get(self.bytes_range(set, way)?)?.get(range)
    }
    /// A complete copy precedes making the block identity visible.
    pub(crate) fn insert(&mut self, block: BlockAddress, bytes: &[u8]) {
        if usize::try_from(self.block_size.bytes()).ok() != Some(bytes.len()) {
            return;
        }
        let Some(index) = self.set(block) else {
            return;
        };
        let Some(set) = self.sets.get(index) else {
            return;
        };
        let way = set
            .blocks
            .iter()
            .position(|key| *key == Some(block))
            .or_else(|| set.blocks.iter().position(Option::is_none))
            .unwrap_or(set.replacement);
        let Some(range) = self.bytes_range(index, way) else {
            return;
        };
        let Some(target) = self.bytes.get_mut(range) else {
            return;
        };
        if memory::copy_exact(target, bytes).is_err() {
            return;
        }
        if let Some(set) = self.sets.get_mut(index) {
            if let Some(key) = set.blocks.get_mut(way) {
                *key = Some(block);
            }
            set.replacement = way.wrapping_add(1) & 3;
        }
    }
    /// Invalidates intersecting blocks through their four-way sets, retaining all other blocks.
    /// # Errors
    /// Returns physical-range arithmetic errors before lower I/O.
    pub(crate) fn invalidate(&mut self, offset: ByteOffset, len: usize) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let width = u64::from(self.block_size.bytes());
        let first = offset
            .get()
            .checked_div(width)
            .ok_or(Error::ArithmeticOverflow)?;
        let last = offset
            .get()
            .checked_add(u64::try_from(len).map_err(|_| Error::ArithmeticOverflow)?)
            .and_then(|end| end.checked_sub(1))
            .and_then(|last| last.checked_div(width))
            .ok_or(Error::ArithmeticOverflow)?;
        for block in first..=last {
            self.invalidate_block(BlockAddress::new(block));
        }
        Ok(())
    }

    /// Retire the previous owner even when a replacement image cannot be cached.
    pub(crate) fn invalidate_block(&mut self, block: BlockAddress) {
        if let Some(set) = self.set(block).and_then(|index| self.sets.get_mut(index)) {
            for key in &mut set.blocks {
                if *key == Some(block) {
                    *key = None;
                }
            }
        }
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
    fn fixed_four_way_replacement_requires_complete_images_and_never_grows() -> Result<()> {
        let mut storage = CacheStorage {
            block_size: BlockSize::from_superblock_log(0)?,
            sets: memory::repeated_vec(
                CacheSet {
                    blocks: [None; WAYS],
                    replacement: 0,
                },
                1,
            )?,
            bytes: memory::repeated_vec(0, 4096)?,
        };
        let before = (storage.sets.capacity(), storage.bytes.capacity());
        storage.insert(BlockAddress::new(7), &[1; 63]);
        assert_eq!(storage.resident_range(BlockAddress::new(7), 0..64), None);
        for block in 0..5_u64 {
            storage.insert(BlockAddress::new(block), &[2; 1024]);
        }
        assert_eq!(storage.resident_range(BlockAddress::new(0), 0..64), None);
        for block in 1..5_u64 {
            assert_eq!(
                storage.resident_range(BlockAddress::new(block), 100..164),
                Some([2; 64].as_slice())
            );
        }
        assert_eq!((storage.sets.capacity(), storage.bytes.capacity()), before);
        Ok(())
    }
}
