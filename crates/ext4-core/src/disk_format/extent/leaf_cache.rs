//! Reuse of a complete external leaf validation for read-only range queries.

use super::*;

/// The route checks both the first key and the exclusive bound. A node can
/// therefore need revalidation even if no byte of the leaf itself changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Admission {
    /// Inode, generation and checksum seed when checksums are enabled.
    context: ExtentTreeContext,
    /// Bounds from the current parent path.
    route: NodeRoute,
}

/// The resident block remains authoritative. The retained copy is only an
/// equality witness, never a source of data on a block-cache miss. No hash,
/// block number or on-disk checksum alone establishes identity.
#[derive(Debug)]
pub(crate) struct LeafCache {
    /// Fixed-width snapshots indexed by the same slot as the admissions.
    images: Vec<u8>,
    /// A vacant slot has no verified image.
    admissions: Vec<Option<Admission>>,
    /// Filesystem block size in bytes.
    width: usize,
    /// Charged capacity of both allocations in bytes.
    allocated: usize,
}

impl LeafCache {
    /// Optional optimization. If a complete slot cannot be admitted, leave
    /// the entire budget available to raw block storage.
    pub(crate) fn within(size: BlockSize, budget: usize) -> Option<Self> {
        let width = usize::try_from(size.bytes()).ok()?;
        let overhead = size_of::<Option<Admission>>();
        let count = budget.checked_div(width.checked_add(overhead)?)?;
        if count == 0 {
            return None;
        }
        let admissions = memory::repeated_vec(None, count).ok()?;
        let images = memory::repeated_vec(0, count.checked_mul(width)?).ok()?;
        let allocated = admissions
            .capacity()
            .checked_mul(overhead)?
            .checked_add(images.capacity())?;
        if allocated > budget {
            return None;
        }
        Some(Self {
            images,
            admissions,
            width,
            allocated,
        })
    }

    /// Memory deducted from the same volume budget as the raw metadata.
    pub(crate) const fn allocated(&self) -> usize {
        self.allocated
    }

    /// Returns the predecessor extent and the next logical boundary, leaving
    /// clipping and interpretation of unwritten blocks to the mapping cursor.
    /// # Errors
    /// A miss must authenticate and validate every entry before binary selection,
    /// including entries outside the request. Failures never admit an image.
    pub(super) fn select(
        &mut self,
        block: BlockAddress,
        bytes: &[u8],
        context: ExtentTreeContext,
        route: NodeRoute,
        logical: LogicalBlock,
    ) -> Result<(Option<Extent>, u64)> {
        let slots = u64::try_from(self.admissions.len()).map_err(|_| Error::ArithmeticOverflow)?;
        let index = usize::try_from(
            block
                .get()
                .checked_rem(slots)
                .ok_or(Error::InvalidExtentTree)?,
        )
        .map_err(|_| Error::ArithmeticOverflow)?;
        let start = index
            .checked_mul(self.width)
            .ok_or(Error::ArithmeticOverflow)?;
        let end = start
            .checked_add(self.width)
            .ok_or(Error::ArithmeticOverflow)?;
        let image = self
            .images
            .get_mut(start..end)
            .ok_or(Error::InvalidExtentTree)?;
        let previous = self
            .admissions
            .get_mut(index)
            .ok_or(Error::InvalidExtentTree)?;
        let admission = Admission { context, route };
        if *previous != Some(admission) || image != bytes {
            verify_external_extent_block_checksum(context, bytes)?;
            parse_node(bytes, Some(0), route, |_| Ok(()))?;
            memory::copy_exact(image, bytes)?;
            *previous = Some(admission);
        }
        let entries = bytes
            .get(EXTENT_HEADER_SIZE..)
            .ok_or(Error::InvalidExtentTree)?
            .as_chunks::<EXTENT_ENTRY_SIZE>()
            .0
            .get(..header_entries(bytes)?)
            .ok_or(Error::InvalidExtentTree)?;
        let key = |entry: &[u8; EXTENT_ENTRY_SIZE]| {
            let [a, b, c, d, ..] = *entry;
            u32::from_le_bytes([a, b, c, d])
        };
        let next = entries.partition_point(|entry| key(entry) <= logical.as_u32());
        let selected = next
            .checked_sub(1)
            .and_then(|i| entries.get(i))
            .map(|entry| parse_extent(entry, 0))
            .transpose()?;
        Ok((
            selected,
            entries
                .get(next)
                .map_or(route.end(), |entry| u64::from(key(entry))),
        ))
    }
}
