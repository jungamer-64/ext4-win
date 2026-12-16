//! Validation and translation of internal-inode and external-device journal block addresses.

use super::*;

#[cfg(test)]
mod tests;

impl Journal<LoadedJournal> {
    /// Loads the journal from the inode's initialized extents. Checks the physical mapping
    /// against the filesystem and its MMP block before reading the journal superblock.
    ///
    /// # Errors
    /// Rejects unsupported mappings or journal profiles, MMP overlap, and inconsistent ring,
    /// backing or cursor data. Propagates extent loading, allocation and device errors.
    pub(crate) fn from_inode(
        inode: &Inode,
        home_space: FilesystemHomeSpace,
        reader: &mut OperationDevice<'_>,
    ) -> Result<Journal<LoadedJournal>> {
        let block_size = home_space.block_size;
        if inode.size().bytes() == 0 || block_size.bytes() == 0 {
            return Err(Error::UnsupportedJournal);
        }
        let capacity_blocks = inode
            .size()
            .bytes()
            .checked_div(u64::from(block_size.bytes()))
            .ok_or(Error::ArithmeticOverflow)?;
        let capacity_blocks =
            u32::try_from(capacity_blocks).map_err(|_| Error::UnsupportedJournal)?;
        if capacity_blocks <= JOURNAL_MIN_TRANSACTION_BLOCKS {
            return Err(Error::UnsupportedJournal);
        }

        let tree = ExtentTree::load_inode_tree(
            inode.extent_root()?,
            block_size,
            reader,
            ExtentTreeContext::none(),
        )?;
        let location = JournalLocation::Internal(InternalJournalLayout::new(
            tree.extents(),
            capacity_blocks,
            home_space.block_count,
        )?);
        // The checked layout owns its mapping; the inode extent tree is no longer needed.
        drop(tree);
        if let Some(block) = home_space.mmp
            && location.contains_home_block(block)?
        {
            return Err(Error::JournalCorrupt);
        }
        let width = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        let raw = reader.read_copied_mount_window(location.offset_of(0, block_size)?, width)?;
        let superblock = JournalSuperblock::parse_owned(raw)?;
        let profile = JournalProfile::from_superblock(&superblock)?;
        let geometry = JournalGeometry::from_superblock(
            &superblock,
            block_size,
            capacity_blocks,
            location.expected_first()?,
        )?;
        location.validate_backing(geometry.backing())?;
        let cursor = JournalCursor::from_superblock(&superblock, geometry.ring)?;

        Ok(Journal {
            data: JournalData {
                location,
                superblock,
                profile,
                geometry,
                cursor,
                home_space,
            },
            state: PhantomData,
        })
    }

    /// Probes the external ext header before loading JBD2. An unrelated header UUID returns
    /// `ExternalJournalLoad::Mismatch`, so discovery can continue with another device.
    ///
    /// # Errors
    /// Propagates read or allocation failures. Once the header matches, rejects incompatible
    /// geometry, a different JBD2 UUID, a missing or foreign sole user, or invalid journal state.
    pub(crate) fn from_external_device(
        reader: &mut OperationDevice<'_>,
        expected_uuid: JournalUuid,
        filesystem_uuid: FilesystemUuid,
        home_space: FilesystemHomeSpace,
    ) -> Result<ExternalJournalLoad> {
        let mut ext_raw = [0_u8; EXTERNAL_EXT_SUPERBLOCK_BYTES];
        reader.read_exact_at(
            ByteOffset::new(EXTERNAL_EXT_SUPERBLOCK_OFFSET),
            &mut ext_raw,
        )?;
        let ext = match ExternalJournalDeviceSuperblock::parse(&ext_raw, expected_uuid)? {
            ExternalDeviceSuperblockProbe::Mismatch => return Ok(ExternalJournalLoad::Mismatch),
            ExternalDeviceSuperblockProbe::Match(ext) => ext,
        };
        if ext.block_size != home_space.block_size {
            return Err(Error::UnsupportedJournal);
        }
        let device_blocks = reader
            .len()
            .bytes()
            .checked_div(u64::from(ext.block_size.bytes()))
            .ok_or(Error::ArithmeticOverflow)?;
        let capacity_blocks =
            u32::try_from(device_blocks).map_err(|_| Error::UnsupportedJournal)?;
        let layout = ExternalJournalLayout::new(capacity_blocks, ext.superblock_block)?;
        let width =
            usize::try_from(ext.block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        let journal_raw =
            reader.read_copied_mount_window(layout.superblock_offset(ext.block_size)?, width)?;
        let superblock = JournalSuperblock::parse_owned(journal_raw)?;
        if superblock.uuid != expected_uuid.bytes()
            || superblock.nr_users != 1
            || superblock.first_user != filesystem_uuid.bytes()
        {
            return Err(Error::JournalCorrupt);
        }
        let profile = JournalProfile::from_superblock(&superblock)?;
        let location = JournalLocation::External(layout);
        let geometry = JournalGeometry::from_superblock(
            &superblock,
            ext.block_size,
            capacity_blocks,
            location.expected_first()?,
        )?;
        location.validate_backing(geometry.backing())?;
        let cursor = JournalCursor::from_superblock(&superblock, geometry.ring)?;
        Ok(ExternalJournalLoad::Match(Journal {
            data: JournalData {
                location,
                superblock,
                profile,
                geometry,
                cursor,
                home_space,
            },
            state: PhantomData,
        }))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Validated circular range of usable logical journal blocks.
pub(super) struct JournalRing {
    /// First usable logical block in the journal ring.
    pub(super) first: u32,
    /// Exclusive upper bound of logical journal blocks.
    pub(super) maxlen: u32,
}

impl JournalRing {
    /// Computes the width of the half-open ring `first..maxlen`.
    ///
    /// # Errors
    /// Returns `UnsupportedJournal` on subtraction underflow. Nonempty ring admission is
    /// separate from this width calculation.
    pub(super) fn usable_blocks(self) -> Result<u32> {
        self.maxlen
            .checked_sub(self.first)
            .ok_or(Error::UnsupportedJournal)
    }

    /// Returns the next logical block, wrapping at the ring end.
    /// # Errors
    ///
    /// Returns an error when `logical` is outside the ring or advancing it overflows.
    pub(super) fn next(self, logical: u32) -> Result<u32> {
        if logical < self.first || logical >= self.maxlen {
            return Err(Error::JournalCorrupt);
        }
        let next = logical.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        if next >= self.maxlen {
            Ok(self.first)
        } else {
            Ok(next)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Physical placement of a journal's logical block stream.
pub(super) enum JournalLocation {
    /// Journal stored in an inode on the filesystem device.
    Internal(InternalJournalLayout),
    /// Journal stored on a separate block device.
    External(ExternalJournalLayout),
}

impl JournalLocation {
    /// Selects the concrete device that stores this journal.
    pub(super) const fn storage_target(&self) -> StorageTarget {
        match self {
            Self::Internal(_) => StorageTarget::Filesystem,
            Self::External(_) => StorageTarget::ExternalJournal,
        }
    }

    /// Copies an external location or a single internal run inline. Only a fragmented internal
    /// layout needs separate storage for its extent list.
    ///
    /// # Errors
    /// Propagates failure to allocate the copied internal extent list.
    pub(super) fn try_clone(&self) -> Result<Self> {
        match self {
            Self::Internal(layout) => Ok(Self::Internal(layout.try_clone()?)),
            Self::External(layout) => Ok(Self::External(*layout)),
        }
    }

    /// Translates a logical block through the inode map or, on an external device, directly
    /// from its block number. `validate_backing` checks external capacity separately.
    ///
    /// # Errors
    /// Propagates an unmapped internal block or overflow in address or byte-offset arithmetic.
    pub(super) fn offset_of(&self, logical: u32, block_size: BlockSize) -> Result<ByteOffset> {
        match self {
            Self::Internal(layout) => block_size.offset_of(layout.map_logical(logical)?),
            Self::External(_layout) => block_size.offset_of(BlockAddress::new(u64::from(logical))),
        }
    }

    /// Validates the complete journal allocation, including any reserved delta records.
    /// # Errors
    /// Rejects holes in an internal mapping or an external extent shorter than the declared backing.
    pub(super) fn validate_backing(&self, length: JournalBackingLength) -> Result<()> {
        match self {
            Self::External(layout) => {
                if length.0 > layout.capacity_blocks {
                    return Err(Error::UnsupportedJournal);
                }
            }
            Self::Internal(layout) => {
                let mut covered = 0;
                for extent in layout.extents.as_slice() {
                    if extent.logical_start != covered {
                        return Err(Error::UnsupportedJournal);
                    }
                    covered = extent.logical_end;
                    if covered >= length.0 {
                        return Ok(());
                    }
                }
                return Err(Error::UnsupportedJournal);
            }
        }
        Ok(())
    }

    /// Tests whether the home block overlaps the internal journal. A separate journal device
    /// never occupies filesystem home blocks.
    ///
    /// # Errors
    /// Neither case currently returns an error; the internal ranges are checked at construction.
    pub(super) fn contains_home_block(&self, block: BlockAddress) -> Result<bool> {
        match self {
            Self::Internal(layout) => layout.contains_physical(block),
            Self::External(_) => Ok(false),
        }
    }

    /// Returns the first ring block dictated by this physical layout.
    /// # Errors
    ///
    /// Returns an error when the external superblock position has no following block.
    pub(super) fn expected_first(&self) -> Result<u32> {
        match self {
            Self::Internal(_) => Ok(1),
            Self::External(layout) => layout
                .superblock_block
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow),
        }
    }

    /// Maps the journal superblock independently from ring-block identity.
    /// # Errors
    ///
    /// Returns an error when the internal mapping is absent or byte-offset arithmetic overflows.
    pub(super) fn superblock_offset(&self, block_size: BlockSize) -> Result<ByteOffset> {
        match self {
            Self::Internal(layout) => block_size.offset_of(layout.map_logical(0)?),
            Self::External(layout) => layout.superblock_offset(block_size),
        }
    }
}

/// Identity-mapped external JBD2 device with a separately located journal superblock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ExternalJournalLayout {
    /// Total complete device blocks.
    capacity_blocks: u32,
    /// Device block containing the JBD2 superblock.
    superblock_block: u32,
}

impl ExternalJournalLayout {
    /// Builds checked external layout geometry.
    /// # Errors
    ///
    /// Returns an error when the JBD2 superblock lies outside the complete device blocks.
    pub(super) fn new(capacity_blocks: u32, superblock_block: u32) -> Result<Self> {
        if superblock_block >= capacity_blocks {
            return Err(Error::UnsupportedJournal);
        }
        Ok(Self {
            capacity_blocks,
            superblock_block,
        })
    }

    /// Returns the physical byte offset of the JBD2 superblock.
    /// # Errors
    ///
    /// Returns an error when block-to-byte multiplication overflows.
    fn superblock_offset(self, block_size: BlockSize) -> Result<ByteOffset> {
        block_size.offset_of(BlockAddress::new(u64::from(self.superblock_block)))
    }
}

/// Dedicated ext-family superblock facts required to locate an external JBD2 journal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ExternalJournalDeviceSuperblock {
    /// Block size shared by the external ext header and JBD2 device.
    block_size: BlockSize,
    /// Device block immediately after the ext superblock that stores the JBD2 superblock.
    superblock_block: u32,
}

/// UUID-first probe classification for a candidate external journal device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExternalDeviceSuperblockProbe {
    /// Candidate UUID differs, so discovery may inspect another device.
    Mismatch,
    /// UUID matches and every dedicated-journal header invariant is valid.
    Match(ExternalJournalDeviceSuperblock),
}

impl ExternalJournalDeviceSuperblock {
    /// Compares UUID before interpreting any other candidate bytes, then validates journal-device
    /// structure for an exact match.
    /// # Errors
    ///
    /// Returns an error when a UUID-matching candidate is not a valid dedicated journal header.
    fn parse(
        raw: &[u8; EXTERNAL_EXT_SUPERBLOCK_BYTES],
        expected: JournalUuid,
    ) -> Result<ExternalDeviceSuperblockProbe> {
        let mut uuid = [0_u8; 16];
        memory::copy_exact(
            &mut uuid,
            raw.get(0x68..0x78).ok_or(Error::TruncatedStructure)?,
        )?;
        if uuid != expected.bytes() {
            return Ok(ExternalDeviceSuperblockProbe::Mismatch);
        }
        if le_u16(raw, disk_offset(0x38))? != EXT4_SUPER_MAGIC
            || le_u32(raw, disk_offset(0x60))? != EXT4_FEATURE_INCOMPAT_JOURNAL_DEV
            || le_u32(raw, disk_offset(0x5C))? != 0
            || le_u32(raw, disk_offset(0x64))? != 0
        {
            return Err(Error::JournalCorrupt);
        }
        let block_size = BlockSize::from_superblock_log(le_u32(raw, disk_offset(0x18))?)?;
        let superblock_block = u32::try_from(
            EXTERNAL_EXT_SUPERBLOCK_OFFSET
                .checked_div(u64::from(block_size.bytes()))
                .ok_or(Error::ArithmeticOverflow)?
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?,
        )
        .map_err(|_| Error::ArithmeticOverflow)?;
        Ok(ExternalDeviceSuperblockProbe::Match(Self {
            block_size,
            superblock_block,
        }))
    }
}

#[derive(Clone, Eq, PartialEq)]
/// Extent-backed layout for a journal inode stored inside the filesystem.
pub(super) struct InternalJournalLayout {
    /// Validated extents in logical journal order, whose last end determines capacity.
    extents: InternalJournalExtents,
}

/// Inline storage for a contiguous journal, or owned storage for other layouts.
#[derive(Clone, Debug, Eq, PartialEq)]
enum InternalJournalExtents {
    /// The entire journal maps to one contiguous physical run.
    One(JournalExtent),
    /// A fragmented journal, or an empty mapping with zero capacity.
    Many(Vec<JournalExtent>),
}

impl InternalJournalExtents {
    /// Borrows the extents in logical order regardless of their storage.
    fn as_slice(&self) -> &[JournalExtent] {
        match self {
            Self::One(extent) => core::slice::from_ref(extent),
            Self::Many(extents) => extents,
        }
    }
}

impl core::fmt::Debug for InternalJournalLayout {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let extents = self.extents.as_slice();
        let capacity_blocks = extents.last().map_or(0, |extent| extent.logical_end);
        formatter
            .debug_struct("InternalJournalLayout")
            .field("extents", &extents)
            .field("capacity_blocks", &capacity_blocks)
            .finish()
    }
}

impl InternalJournalLayout {
    /// Copies a single run by value or duplicates the stored extent list.
    ///
    /// # Errors
    /// Only the list representation can fail to allocate a copy.
    fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            extents: match &self.extents {
                InternalJournalExtents::One(extent) => InternalJournalExtents::One(*extent),
                InternalJournalExtents::Many(extents) => {
                    InternalJournalExtents::Many(memory::copied_slice(extents)?)
                }
            },
        })
    }

    /// Builds a gap-free logical map that covers exactly `capacity_blocks`. Physically
    /// consecutive runs collapse into one inline extent only after validation.
    ///
    /// # Errors
    /// Rejects unwritten extents, logical gaps or overlaps, overlapping physical ranges and
    /// blocks outside the filesystem. Propagates arithmetic and allocation failures.
    pub(super) fn new(
        extents: &[crate::disk_format::extent::Extent],
        capacity_blocks: u32,
        filesystem_blocks: u64,
    ) -> Result<Self> {
        // A single fully covering extent needs neither sorting nor overlap checks.
        if let [extent] = extents
            && extent.initialization() == ExtentInitialization::Initialized
            && extent.logical_start().as_u32() == 0
            && extent.len().as_u32() == capacity_blocks
            && let Ok(run) =
                JournalExtent::new(0, capacity_blocks, extent.physical_start(), capacity_blocks)
            && run.physical_end <= filesystem_blocks
        {
            return Ok(Self {
                extents: InternalJournalExtents::One(run),
            });
        }
        let mut mapped = Vec::new();
        mapped
            .try_reserve_exact(extents.len())
            .map_err(|_| Error::OutOfMemory)?;
        for extent in extents {
            if extent.initialization() != ExtentInitialization::Initialized {
                return Err(Error::UnsupportedJournal);
            }
            let len = extent.len().as_u32();
            let logical_start = extent.logical_start().as_u32();
            let logical_end = logical_start
                .checked_add(len)
                .ok_or(Error::ArithmeticOverflow)?;
            if logical_end > capacity_blocks {
                return Err(Error::UnsupportedJournal);
            }
            let mapped_extent =
                JournalExtent::new(logical_start, logical_end, extent.physical_start(), len)?;
            if mapped_extent.physical_end > filesystem_blocks {
                return Err(Error::UnsupportedJournal);
            }
            mapped.try_push(mapped_extent)?;
        }
        crate::order::heap_sort_by(&mut mapped, |left, right| {
            left.logical_start.cmp(&right.logical_start)
        })?;
        let mut logical_cursor = 0_u32;
        for (index, extent) in mapped.iter().enumerate() {
            if extent.logical_start != logical_cursor {
                return Err(Error::UnsupportedJournal);
            }
            logical_cursor = extent.logical_end;
            for prior in mapped.get(..index).ok_or(Error::InvalidWriteRange)? {
                if extent.physical_start.get() < prior.physical_end
                    && prior.physical_start.get() < extent.physical_end
                {
                    return Err(Error::UnsupportedJournal);
                }
            }
        }
        if logical_cursor != capacity_blocks {
            return Err(Error::UnsupportedJournal);
        }
        Ok(Self {
            extents: match JournalExtent::contiguous_run(&mapped) {
                Some(run) => InternalJournalExtents::One(run),
                None => InternalJournalExtents::Many(mapped),
            },
        })
    }

    /// Maps a logical journal block through the journal inode extents.
    /// # Errors
    ///
    /// Returns an error when no journal inode extent covers `logical` or the physical mapping
    /// overflows.
    fn map_logical(&self, logical: u32) -> Result<BlockAddress> {
        for extent in self.extents.as_slice() {
            if let Some(block) = extent.map_logical(logical)? {
                return Ok(block);
            }
        }
        Err(Error::UnsupportedJournal)
    }

    /// Tests the block against the stored half-open physical ranges, not the logical ring.
    ///
    /// # Errors
    /// The scan returns only `Ok` values. Construction already checked and stored each
    /// exclusive end, so membership needs no fallible address arithmetic.
    fn contains_physical(&self, block: BlockAddress) -> Result<bool> {
        for extent in self.extents.as_slice() {
            if extent.contains_physical(block) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// One contiguous extent in the journal inode's logical address space.
struct JournalExtent {
    /// Inclusive logical start block in the journal inode.
    logical_start: u32,
    /// Exclusive logical end block in the journal inode.
    logical_end: u32,
    /// First physical filesystem block for this journal extent.
    physical_start: BlockAddress,
    /// Exclusive physical filesystem block after this journal extent.
    physical_end: u64,
}

impl JournalExtent {
    /// Folds fully validated logical-order extents into one run only if physically consecutive.
    fn contiguous_run(extents: &[Self]) -> Option<Self> {
        let (first, remaining) = extents.split_first()?;
        remaining.iter().try_fold(*first, |run, extent| {
            (run.physical_end == extent.physical_start.get()).then_some(Self {
                logical_end: extent.logical_end,
                physical_end: extent.physical_end,
                ..run
            })
        })
    }

    /// Stores the supplied logical bounds and computes the exclusive physical end.
    /// The layout builder checks coverage and filesystem capacity separately.
    ///
    /// # Errors
    /// Returns `ArithmeticOverflow` if `physical_start + len` does not fit.
    fn new(
        logical_start: u32,
        logical_end: u32,
        physical_start: BlockAddress,
        len: u32,
    ) -> Result<Self> {
        let physical_end = physical_start
            .get()
            .checked_add(u64::from(len))
            .ok_or(Error::ArithmeticOverflow)?;
        Ok(Self {
            logical_start,
            logical_end,
            physical_start,
            physical_end,
        })
    }

    /// Maps a logical journal block when it falls inside this extent.
    /// # Errors
    ///
    /// Returns an error when subtracting the extent start or adding the physical offset overflows.
    fn map_logical(self, logical: u32) -> Result<Option<BlockAddress>> {
        if logical < self.logical_start || logical >= self.logical_end {
            return Ok(None);
        }
        let offset = logical
            .checked_sub(self.logical_start)
            .ok_or(Error::ArithmeticOverflow)?;
        Ok(Some(BlockAddress::new(
            self.physical_start
                .get()
                .checked_add(u64::from(offset))
                .ok_or(Error::ArithmeticOverflow)?,
        )))
    }

    /// Returns whether a physical block lies inside this extent.
    fn contains_physical(self, block: BlockAddress) -> bool {
        block.get() >= self.physical_start.get() && block.get() < self.physical_end
    }
}
