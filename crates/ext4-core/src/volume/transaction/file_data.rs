//! Regular-file payload, size, and fs-verity mutations.

#[cfg(test)]
use crate::disk::block::DeviceLength;
use crate::disk::block::{BlockAddress, BlockSize, ByteOffset};
#[cfg(test)]
use crate::disk::storage::OperationDevice;
use crate::disk_format::extent::{
    BlockMapping, Extent, ExtentInitialization, ExtentLength, ExtentMappingCursor, LogicalBlock,
    MutableExtentTree, exact_initialized_single_root_origin,
};
#[cfg(test)]
use crate::disk_format::inode::Ext4Timestamp;
use crate::disk_format::inode::{
    FileAllocationSize, FileDataPersistence, FileOffset, FilePayloadMutationCapability, FileSize,
    FileSizeMutationCapability, Inode, InodeKind, InodeStorage,
};
use crate::disk_format::superblock::Superblock;
use crate::disk_format::xattr as xattr_storage;
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use crate::protection::fscrypt::FscryptContentsKey;
#[cfg(test)]
use crate::protection::fscrypt::FscryptKeySet;
use crate::protection::verity::{
    Ext4VerityMetadataLayout, FsverityDescriptor, FsverityEnable, FsverityMerkleTree,
};
#[cfg(test)]
use crate::volume::block_group::ClusterReferenceIndex;
use crate::volume::block_group::round_up_div;
#[cfg(test)]
use crate::volume::view::EpochReadView;
use alloc::vec::Vec;

use super::*;

/// Storage behind the new end of file that [`MutationResolvePass::extend_file_for_payload`]
/// left mapped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PayloadExtension {
    /// End of the storage that continues without a gap from the new end of file on.
    mapped_end: FileSize,
    /// Whether the extension itself mapped storage behind the new end of file.
    reserved: bool,
}

impl PayloadExtension {
    /// Returns the greatest size that the file can reach without another allocation.
    #[must_use]
    pub const fn mapped_end(self) -> FileSize {
        self.mapped_end
    }

    /// Reports whether the extension mapped storage that a trim must release if it stays unused.
    #[must_use]
    pub const fn reserved(self) -> bool {
        self.reserved
    }
}

/// Treatment of whole blocks covered by a zero write. Partial blocks retain their mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZeroRangeAllocation {
    /// Retain allocated storage without allocating holes.
    Retain,
    /// Drop covered mappings, including unwritten reservations.
    Release,
}

enum FileWritePlan {
    /// Every payload byte has a validated initialized physical destination.
    Overwrite(InitializedOverwrite),
    /// Owns the allocation and extent serialization required by holes or EOF changes.
    AllocationChange(MutableExtentTree),
}

/// Whether a stream write may fill its own freshly staged allocation initializer.
enum OrderedHoleWrite {
    /// Keep separate writes for streams other than ordinary file content.
    Separate,
    /// Fill only the exact newly appended initializer of a one-block cluster.
    FillInitializer,
    /// A contiguous allocation already staged the entire new unwritten tail.
    FreshTail(super::contiguous::FreshOrderedTail),
}

impl OrderedHoleWrite {
    /// Only ordinary Ordered streams with one block per cluster have a sole initializer.
    fn may_fill(&self, persistence: FileDataPersistence, superblock: &Superblock) -> bool {
        !matches!(self, Self::Separate)
            && persistence == FileDataPersistence::Ordered
            && superblock.blocks_per_cluster().as_u32() == 1
    }
}

/// Plaintext supplied to a single encrypted block update.
enum PlaintextUpdate<'a> {
    /// Copy caller-owned data into the checked plaintext range.
    Bytes {
        /// Plaintext used only while constructing a complete encryption unit.
        bytes: &'a [u8],
        /// Ordered write boundary immediately before the current hole was allocated.
        initializer: Option<usize>,
    },
    /// Clear this many bytes without allocating a source buffer.
    Zeroes(usize),
}

/// Only a full replacement supplies every byte of an initialized encryption unit.
/// # Errors
/// Returns an error if the filesystem block width cannot be represented.
fn covers_encrypted_block(block_size: BlockSize, in_block: u64, len: usize) -> Result<bool> {
    Ok(in_block == 0
        && len == usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?)
}

/// Private witness constructed only after the complete requested range has been mapped.
enum InitializedOverwrite {
    /// A completely mapped range that fits one existing block.
    Single(OverwriteBlock),
    /// A complete block-aligned Ordered overwrite covered by one initialized root extent.
    OrderedRun(OrderedOverwriteRun),
    /// Ordered source slices and physical destinations; no inode allocation state changes.
    Multiple(Vec<OverwriteBlock>),
}

/// Contiguous physical destinations proved before any Ordered payload byte is staged.
struct OrderedOverwriteRun {
    /// First aligned device byte address.
    start: ByteOffset,
    /// Exact number of complete source blocks.
    blocks: usize,
}

impl OrderedOverwriteRun {
    /// Admits only a short complete window of the already decoded initialized root extent.
    /// A non-fitting or unrepresentable window stays on the ordinary per-block mapping path.
    fn from_window(
        cursor: &ExtentMappingCursor,
        superblock: &Superblock,
        offset: FileOffset,
        len: usize,
    ) -> Option<Self> {
        let block_size = superblock.block_size();
        let width = u64::from(block_size.bytes());
        let len = u64::try_from(len).ok()?;
        if !offset.bytes().is_multiple_of(width) || !len.is_multiple_of(width) {
            return None;
        }
        let blocks = len.checked_div(width)?;
        if !(2..=16).contains(&blocks) {
            return None;
        }
        usize::try_from(width).ok()?;
        let logical = offset.logical_block(block_size).ok()?;
        let physical = cursor.retained_initialized_root_window_origin(logical, blocks)?;
        let last = BlockAddress::new(physical.get().checked_add(blocks.checked_sub(1)?)?);
        superblock.cluster_of_block(physical).ok()?;
        superblock.cluster_of_block(last).ok()?;
        let start = block_size.offset_of(physical).ok()?;
        start.get().checked_add(len)?;
        Some(Self {
            start,
            blocks: usize::try_from(blocks).ok()?,
        })
    }
}

/// One block-sized or partial-block destination within a validated overwrite.
struct OverwriteBlock {
    /// Encryption data-unit coordinate.
    logical: LogicalBlock,
    /// Existing initialized storage block.
    physical: BlockAddress,
    /// Byte position inside the physical block.
    in_block: u64,
    /// Exact slice in the original write payload.
    source: core::ops::Range<usize>,
}

impl MetadataMutation<'_, '_> {
    /// Fills the exact single zero image just appended by a fresh cluster allocation.
    /// # Errors
    /// Returns a block-coordinate, byte-range, or checked-copy failure.
    pub(super) fn fill_fresh_ordered_initializer(
        &mut self,
        append_index: usize,
        physical: BlockAddress,
        range: core::ops::Range<usize>,
        bytes: &[u8],
    ) -> Result<bool> {
        let Some(initializer) = self.fresh_ordered_initializer(append_index, physical)? else {
            return Ok(false);
        };
        memory::copy_exact(initializer.get_mut(range).ok_or(Error::DeviceRange)?, bytes)?;
        Ok(true)
    }

    /// Stages a complete block image, replacing only its exact fresh Ordered initializer.
    /// # Errors
    /// Returns an offset, range, backing read or allocation failure.
    pub(super) fn stage_complete_file_block(
        &mut self,
        persistence: FileDataPersistence,
        physical: BlockAddress,
        initializer: Option<usize>,
        bytes: Vec<u8>,
    ) -> Result<()> {
        let offset = self.volume.superblock.block_size().offset_of(physical)?;
        if persistence == FileDataPersistence::Ordered
            && let Some(initializer) = initializer
            && let Some(image) = self.fresh_ordered_initializer(initializer, physical)?
            && image.len() == bytes.len()
        {
            *image = bytes;
            return Ok(());
        }
        self.stage_file_write(persistence, RangeWrite { offset, bytes })
    }

    /// Finds the full block image appended at the caller's fresh allocation boundary.
    /// # Errors
    /// Returns a block-coordinate or byte-width conversion failure.
    fn fresh_ordered_initializer(
        &mut self,
        append_index: usize,
        physical: BlockAddress,
    ) -> Result<Option<&mut Vec<u8>>> {
        let block_size = self.volume.superblock.block_size();
        let offset = block_size.offset_of(physical)?;
        let width = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        Ok(Self::split_fresh_ordered_initializer(
            &mut self.file_writes,
            append_index,
            physical,
            offset,
            width,
        )
        .map(|(_, image)| image))
    }

    /// Borrows only the exact fresh tail initializer separately from all earlier writes.
    pub(super) fn split_fresh_ordered_initializer(
        writes: &mut [StagedFileWrite],
        append_index: usize,
        physical: BlockAddress,
        offset: ByteOffset,
        width: usize,
    ) -> Option<(&[StagedFileWrite], &mut Vec<u8>)> {
        let (earlier, [initializer]) = writes.split_at_mut_checked(append_index)? else {
            return None;
        };
        if initializer.persistence != FileDataPersistence::Ordered
            || initializer.block != physical
            || initializer.write.offset != offset
            || initializer.write.bytes.len() != width
            || earlier.iter().any(|write| write.block == physical)
        {
            return None;
        }
        Some((earlier, &mut initializer.write.bytes))
    }
}

impl MutationResolvePass<'_, '_, '_> {
    /// Resolves the entire overwrite before staging any data or acquiring allocation authority.
    /// # Errors
    /// Returns selected-node validation, I/O, range, or allocation failures.
    fn prepare_file_write(
        &mut self,
        inode: &Inode,
        offset: FileOffset,
        len: usize,
    ) -> Result<FileWritePlan> {
        if offset.checked_add_len(len)?.bytes() > inode.size().bytes() {
            return Ok(FileWritePlan::AllocationChange(
                self.mutation.mutable_extent_tree(inode)?,
            ));
        }
        let block_size = self.mutation.volume.superblock.block_size();
        let width = u64::from(block_size.bytes());
        let mut cursor = ExtentMappingCursor::new(
            inode.extent_root()?,
            block_size,
            self.mutation.volume.extent_tree_context(inode),
        )?;
        if inode.data_persistence() == FileDataPersistence::Ordered
            && !inode.protection().is_encrypted()
            && !inode.protection().is_verity()
            && let Some(run) = OrderedOverwriteRun::from_window(
                &cursor,
                &self.mutation.volume.superblock,
                offset,
                len,
            )
        {
            return Ok(FileWritePlan::Overwrite(InitializedOverwrite::OrderedRun(
                run,
            )));
        }
        let mut blocks = Vec::new();
        let mut completed = 0_usize;
        while completed < len {
            let position = offset
                .bytes()
                .checked_add(u64::try_from(completed).map_err(|_| Error::ArithmeticOverflow)?)
                .ok_or(Error::ArithmeticOverflow)?;
            let logical = LogicalBlock::try_from(
                position
                    .checked_div(width)
                    .ok_or(Error::InvalidSuperblock)?,
            )?;
            let in_block = position
                .checked_rem(width)
                .ok_or(Error::InvalidSuperblock)?;
            let chunk = usize::try_from(
                width
                    .checked_sub(in_block)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?
            .min(
                len.checked_sub(completed)
                    .ok_or(Error::ArithmeticOverflow)?,
            );
            let physical = {
                let mut source = TransactionExtentSource {
                    device: &mut self.mutation.volume.device,
                    staged: &self.mutation.extent_updates,
                    block_size,
                };
                match cursor.map(logical, &mut source)? {
                    BlockMapping::Physical(physical) => physical,
                    BlockMapping::Uninitialized | BlockMapping::Hole => {
                        if !blocks.is_empty() {
                            // The allocation path reloads the extent tree and never consumes
                            // this decoded route or the partially mapped overwrite.
                            drop(blocks);
                            drop(cursor);
                        }
                        return Ok(FileWritePlan::AllocationChange(
                            self.mutation.mutable_extent_tree(inode)?,
                        ));
                    }
                }
            };
            let end = completed
                .checked_add(chunk)
                .ok_or(Error::ArithmeticOverflow)?;
            let block = OverwriteBlock {
                logical,
                physical,
                in_block,
                source: completed..end,
            };
            if completed == 0 && end == len {
                return Ok(FileWritePlan::Overwrite(InitializedOverwrite::Single(
                    block,
                )));
            }
            blocks.try_push(block)?;
            completed = end;
        }
        Ok(FileWritePlan::Overwrite(InitializedOverwrite::Multiple(
            blocks,
        )))
    }

    /// Consumes mapped destinations without modifying or serializing the inode's extent root.
    /// # Errors
    /// Returns payload-copy, encryption, partial-block read, or staging allocation failures.
    fn stage_initialized_overwrite(
        &mut self,
        inode: &Inode,
        plan: InitializedOverwrite,
        bytes: &[u8],
    ) -> Result<()> {
        let persistence = inode.data_persistence();
        let key = if inode.protection().is_encrypted() {
            Some(
                self.mutation
                    .fscrypt_key_for_inode(inode)?
                    .contents_key(self.crypto)?,
            )
        } else {
            None
        };
        let block_size = self.mutation.volume.superblock.block_size();
        let (single, multiple) = match plan {
            InitializedOverwrite::Single(block) => (Some(block), Vec::new()),
            InitializedOverwrite::OrderedRun(run) => {
                let width =
                    usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
                if run.blocks.checked_mul(width) != Some(bytes.len()) {
                    return Err(Error::DeviceRange);
                }
                let mut remaining = bytes;
                for index in 0..run.blocks {
                    let (payload, tail) = remaining
                        .split_at_checked(width)
                        .ok_or(Error::DeviceRange)?;
                    remaining = tail;
                    let displacement = u64::try_from(index)
                        .map_err(|_| Error::ArithmeticOverflow)?
                        .checked_mul(u64::from(block_size.bytes()))
                        .ok_or(Error::ArithmeticOverflow)?;
                    let offset = run
                        .start
                        .get()
                        .checked_add(displacement)
                        .ok_or(Error::ArithmeticOverflow)?;
                    self.mutation.stage_borrowed_file_write(
                        persistence,
                        ByteOffset::new(offset),
                        payload,
                    )?;
                }
                return Ok(());
            }
            InitializedOverwrite::Multiple(blocks) => (None, blocks),
        };
        for block in single.into_iter().chain(multiple) {
            let payload = bytes.get(block.source).ok_or(Error::DeviceRange)?;
            if let Some(key) = &key {
                let base = if covers_encrypted_block(block_size, block.in_block, payload.len())? {
                    EncryptedBlockBase::ZeroedPlaintext
                } else {
                    EncryptedBlockBase::ExistingPlaintext
                };
                self.stage_encrypted_file_block_update(
                    persistence,
                    key,
                    block.logical,
                    block.physical,
                    block.in_block,
                    PlaintextUpdate::Bytes {
                        bytes: payload,
                        initializer: None,
                    },
                    base,
                )?;
            } else {
                let offset = block_size
                    .offset_of(block.physical)?
                    .get()
                    .checked_add(block.in_block)
                    .ok_or(Error::ArithmeticOverflow)?;
                self.mutation.stage_borrowed_file_write(
                    persistence,
                    ByteOffset::new(offset),
                    payload,
                )?;
            }
        }
        Ok(())
    }
    /// Writes a nonempty byte range to a regular file, extending EOF when necessary.
    /// An empty write does not extend the file.
    ///
    /// # Errors
    /// Rejects an unrepresentable range, a non-file inode or denied payload or size
    /// mutation. Inline storage, extent allocation, zeroing gaps, encryption and staging
    /// the updated data, privileges and inode metadata can also fail.
    pub fn write_file_range(
        &mut self,
        file: TransactionFile,
        offset: FileOffset,
        bytes: &[u8],
    ) -> Result<()> {
        self.write_file_range_with_tail(file, offset, bytes, None)
    }

    /// Runs the ordinary write, optionally reusing the caller's fresh contiguous zero images.
    /// # Errors
    /// Propagates the write's admission and staging failures. If inline storage does not
    /// fit, conversion to extents can fail before the requested bytes are staged.
    pub(super) fn write_file_range_with_tail(
        &mut self,
        file: TransactionFile,
        offset: FileOffset,
        bytes: &[u8],
        initializers: Option<super::contiguous::FreshOrderedTail>,
    ) -> Result<()> {
        self.edit(|pass| {
            if bytes.is_empty() {
                return Ok(());
            }
            let (edit, mut record) = pass.mutation.edit_live_inode(file.inode())?;
            pass.stage_file_payload(&mut record, offset, bytes, initializers)?;
            record.touch_contents(pass.now)?;
            pass.mutation.inode_updates.finish_edit(edit, record.into())
        })
    }

    /// The caller owns the record transition and timestamp policy. Both stream bindings
    /// retire privileges before their respective inode images can be staged.
    /// # Errors
    /// Propagates policy, range, payload, extent and privilege-update failures.
    pub(super) fn stage_file_payload(
        &mut self,
        record: &mut LiveInodeRecord,
        offset: FileOffset,
        bytes: &[u8],
        initializers: Option<super::contiguous::FreshOrderedTail>,
    ) -> Result<()> {
        let end_offset = offset.checked_add_len(bytes.len())?;
        let new_size = FileSize::from_bytes(end_offset.bytes());
        let encoded_size = self
            .mutation
            .volume
            .superblock
            .inode_data_encoding()
            .encode_file_size(new_size)?;
        let mut inode = record.parse()?;
        if inode.kind() != InodeKind::File {
            return Err(Error::WrongInodeKind);
        }
        self.require_file_data_mutation(&inode)?;
        let extends_file = new_size > inode.size();
        let encoded_new_size = if extends_file {
            // The payload gate just checked this staged inode and observed the
            // same mount keys. Local values can touch at most one xattr block.
            // Keep the full lookup for value inodes, which can revisit other
            // metadata blocks, and always require the distinct size capability.
            if inode.protection().is_encrypted()
                && self.mutation.volume.superblock.attribute_value_storage()
                    == xattr_storage::AttributeValueStorage::LocalOnly
            {
                inode.file_size_mutation()?;
            } else {
                self.require_file_size_mutation(&inode)?;
            }
            Some(encoded_size)
        } else {
            None
        };

        if matches!(inode.storage(), InodeStorage::InlineData(_)) {
            // The size can exceed the stored prefix; a successor must cover that hole too.
            let total = core::cmp::max(new_size, inode.size()).to_usize()?;
            let capacity = 60_usize
                .checked_add(record.writable_inline_xattr_region()?.len())
                .ok_or(Error::ArithmeticOverflow)?;
            let reparse = if total <= capacity {
                let composed;
                let payload = if offset == FileOffset::ZERO && bytes.len() == total {
                    // This write supplies the complete successor, including any extension.
                    if !extends_file {
                        // A layout miss can still convert from the unchanged raw inode.
                        drop(inode);
                    }
                    bytes
                } else {
                    // Keep the decoded prefix; conversion still reads the unchanged raw inode.
                    let mut payload = inode.into_inline_file_bytes()?;
                    let additional = total.checked_sub(payload.len()).ok_or(Error::DeviceRange)?;
                    if additional != 0 {
                        payload
                            .try_reserve_exact(additional)
                            .map_err(|_| Error::OutOfMemory)?;
                        for _ in 0..additional {
                            payload.try_push(0)?;
                        }
                    }
                    let start = usize::try_from(offset.bytes()).map_err(|_| Error::DeviceRange)?;
                    let end = start
                        .checked_add(bytes.len())
                        .ok_or(Error::ArithmeticOverflow)?;
                    memory::copy_exact(
                        payload.get_mut(start..end).ok_or(Error::DeviceRange)?,
                        bytes,
                    )?;
                    composed = payload;
                    composed.as_slice()
                };
                if self.mutation.store_inline_file(record, payload)? {
                    self.mutation.retire_file_privileges(record)?;

                    return Ok(());
                }
                true
            } else {
                self.mutation
                    .require_extent_storage_from_unchanged_parse(record, inode)?;
                false
            };
            if reparse {
                self.mutation.require_extent_storage(record)?;
            }
            inode = record.parse()?;
        }
        let plan = self.prepare_file_write(&inode, offset, bytes.len())?;
        match plan {
            FileWritePlan::Overwrite(plan) => {
                self.stage_initialized_overwrite(&inode, plan, bytes)?
            }
            FileWritePlan::AllocationChange(mut tree) => {
                if offset.bytes() > inode.size().bytes() {
                    self.stage_initialized_zeroes(
                        &inode,
                        &tree,
                        FileOffset::from_bytes(inode.size().bytes()),
                        offset,
                    )?;
                }
                if inode.protection().is_encrypted() {
                    self.stage_encrypted_inode_stream_write(
                        &inode,
                        &mut tree,
                        offset.bytes(),
                        bytes,
                        OrderedHoleWrite::FillInitializer,
                    )?;
                } else {
                    self.stage_inode_stream_write(
                        inode.data_persistence(),
                        &mut tree,
                        offset.bytes(),
                        bytes,
                        initializers.map_or(
                            OrderedHoleWrite::FillInitializer,
                            OrderedHoleWrite::FreshTail,
                        ),
                    )?;
                }
                self.mutation.stage_extent_tree(record, tree)?;
            }
        }
        if let Some(encoded_new_size) = encoded_new_size {
            record.set_encoded_size(encoded_new_size)?;
        }
        self.mutation.retire_file_privileges(record)?;
        Ok(())
    }

    /// Reserves zero-readable unwritten extents through an allocation bound without changing EOF.
    /// Existing payload blocks retain their contents. A later write initializes only its blocks
    /// and commits their full zero-based contents before publishing initialized extent metadata.
    ///
    /// # Errors
    /// Returns protected mutation, unrepresentable range, allocation, or extent serialization failures.
    pub fn reserve_file_allocation(
        &mut self,
        file: TransactionFile,
        bound: FileAllocationSize,
    ) -> Result<()> {
        self.edit(|pass| {
            if bound.bytes() == 0 {
                return Ok(());
            }
            pass.mutation
                .volume
                .superblock
                .inode_data_encoding()
                .encode_file_size(FileSize::from_bytes(bound.bytes()))?;
            let (edit, mut raw_inode) = pass.mutation.edit_live_inode(file.inode())?;
            pass.mutation.require_extent_storage(&mut raw_inode)?;
            let inode = raw_inode.parse()?;
            pass.require_file_data_mutation(&inode)?;
            let mut tree = pass.mutation.mutable_extent_tree(&inode)?;
            pass.reserve_holes(&mut tree, FileOffset::ZERO, bound.bytes())?;
            pass.mutation.stage_extent_tree(&mut raw_inode, tree)?;
            pass.mutation.retire_file_privileges(&mut raw_inode)?;
            raw_inode.touch_metadata(pass.now)?;
            pass.mutation
                .inode_updates
                .finish_edit(edit, raw_inode.into())?;
            Ok(())
        })
    }

    /// Maps every hole that intersects `start..end` to unwritten storage. Mapped blocks keep
    /// their storage and initialization state.
    /// # Errors
    /// Returns range arithmetic, cluster allocation or extent insertion failures.
    fn reserve_holes(
        &mut self,
        tree: &mut MutableExtentTree,
        start: FileOffset,
        end: u64,
    ) -> Result<()> {
        let block_size = self.mutation.volume.superblock.block_size();
        let blocks = round_up_div(end, u64::from(block_size.bytes()))?;
        for block in start.logical_block(block_size)?.as_u64()..blocks {
            let logical = LogicalBlock::try_from(block)?;
            if matches!(tree.map_logical(logical), BlockMapping::Hole) {
                let upcoming = blocks.checked_sub(block).ok_or(Error::ArithmeticOverflow)?;
                let physical = self
                    .mutation
                    .allocate_extent_block(tree, logical, upcoming)?;
                tree.insert_uninitialized(logical, physical)?;
            }
        }
        Ok(())
    }

    /// Maps up to `reserve` bytes behind `eof` to unwritten storage for later growth. The
    /// reservation is optional, so it ends where free space or the representable size does.
    /// Returns whether it mapped any block.
    /// # Errors
    /// Returns range arithmetic, allocation accounting or extent insertion failures.
    fn reserve_growth(
        &mut self,
        tree: &mut MutableExtentTree,
        eof: FileSize,
        reserve: FileAllocationSize,
    ) -> Result<bool> {
        let superblock = self.mutation.volume.superblock;
        let end = eof
            .bytes()
            .checked_add(reserve.bytes())
            .ok_or(Error::ArithmeticOverflow)?;
        if superblock
            .inode_data_encoding()
            .encode_file_size(FileSize::from_bytes(end))
            .is_err()
        {
            return Ok(false);
        }
        let mut reserved = false;
        let block_size = u64::from(superblock.block_size().bytes());
        let blocks = round_up_div(end, block_size)?;
        for block in round_up_div(eof.bytes(), block_size)?..blocks {
            let logical = LogicalBlock::try_from(block)?;
            if !matches!(tree.map_logical(logical), BlockMapping::Hole) {
                continue;
            }
            let upcoming = blocks.checked_sub(block).ok_or(Error::ArithmeticOverflow)?;
            match self.mutation.allocate_extent_block(tree, logical, upcoming) {
                Ok(physical) => tree.insert_uninitialized(logical, physical)?,
                Err(Error::NoSpace) => break,
                Err(error) => return Err(error),
            }
            reserved = true;
        }
        Ok(reserved)
    }

    /// Finds how far mapped storage continues without a gap from `eof` on. Returns `eof` when no
    /// larger representable size is covered.
    /// # Errors
    /// Returns range arithmetic failures.
    fn mapped_growth_end(&self, tree: &MutableExtentTree, eof: FileSize) -> Result<FileSize> {
        let superblock = self.mutation.volume.superblock;
        let block_size = u64::from(superblock.block_size().bytes());
        let mut mapped = eof
            .bytes()
            .checked_div(block_size)
            .ok_or(Error::InvalidSuperblock)?;
        for extent in tree.extents() {
            if extent.logical_start().as_u64() <= mapped {
                mapped = mapped.max(extent.end_logical());
            }
        }
        let end = mapped
            .checked_mul(block_size)
            .map(FileSize::from_bytes)
            .ok_or(Error::ArithmeticOverflow)?;
        let representable = superblock
            .inode_data_encoding()
            .encode_file_size(end)
            .is_ok();
        Ok(if representable { eof.max(end) } else { eof })
    }

    /// Sets block-rounded allocated storage while preserving EOF and existing visible payload.
    /// The caller must first truncate EOF when requesting an allocation bound below it.
    ///
    /// # Errors
    /// Returns invalid range below EOF, protected mutation, allocation, or extent staging failures.
    pub fn set_file_allocation(
        &mut self,
        file: TransactionFile,
        bound: FileAllocationSize,
    ) -> Result<()> {
        self.edit(|pass| {
            let (edit, mut raw_inode) = pass.mutation.edit_live_inode(file.inode())?;
            pass.mutation.require_extent_storage(&mut raw_inode)?;
            let inode = raw_inode.parse()?;
            pass.require_file_data_mutation(&inode)?;
            if bound.bytes() < inode.size().bytes() {
                return Err(Error::InvalidWriteRange);
            }
            pass.mutation
                .volume
                .superblock
                .inode_data_encoding()
                .encode_file_size(FileSize::from_bytes(bound.bytes()))?;
            let mut tree = pass.mutation.mutable_extent_tree(&inode)?;
            pass.retain_file_allocation(&mut tree, bound)?;
            pass.mutation.stage_extent_tree(&mut raw_inode, tree)?;
            pass.mutation.retire_file_privileges(&mut raw_inode)?;
            raw_inode.touch_metadata(pass.now)?;
            pass.mutation
                .inode_updates
                .finish_edit(edit, raw_inode.into())?;
            pass.reserve_file_allocation(file, bound)
        })
    }

    /// Releases unused payload allocation beyond the allocation cluster containing EOF.
    /// Visible bytes, sparse holes, security and timestamps are preserved. Verity's post-EOF
    /// metadata is not unused payload; inline files have no external payload reservation.
    /// Returns whether any allocation was released.
    /// # Errors
    /// Returns protected mutation, allocation-accounting, or extent staging failures.
    pub fn trim_file_allocation(&mut self, file: TransactionFile) -> Result<bool> {
        self.edit(|pass| {
            let inode = pass.mutation.inode_for_policy(file.inode())?;
            if inode.protection().is_verity()
                || matches!(inode.storage(), InodeStorage::InlineData(_))
            {
                return Ok(false);
            }
            let cluster = u64::from(pass.mutation.volume.superblock.cluster_size().bytes());
            let bound = inode
                .size()
                .bytes()
                .checked_next_multiple_of(cluster)
                .ok_or(Error::ArithmeticOverflow)?;
            let block_size = u64::from(pass.mutation.volume.superblock.block_size().bytes());
            let keep_blocks = bound
                .checked_div(block_size)
                .ok_or(Error::InvalidSuperblock)?;
            let mut tree = pass.mutation.mutable_extent_tree(&inode)?;
            if !tree
                .extents()
                .iter()
                .any(|extent| extent.end_logical() > keep_blocks)
            {
                return Ok(false);
            }
            pass.require_file_data_mutation(&inode)?;
            let (edit, mut raw_inode) = pass.mutation.edit_live_inode(file.inode())?;
            pass.retain_file_allocation(&mut tree, FileAllocationSize::from_bytes(bound))?;
            pass.mutation.stage_extent_tree(&mut raw_inode, tree)?;
            pass.mutation
                .inode_updates
                .finish_edit(edit, raw_inode.into())?;
            Ok(true)
        })
    }

    /// Releases extents beyond a block-rounded byte bound, preserving initialization state.
    /// A tree that already fits keeps its run storage.
    /// # Errors
    /// Propagates range arithmetic and release accounting errors, including bitmap reads.
    /// Building and normalizing the replacement run list can also fail.
    fn retain_file_allocation(
        &mut self,
        tree: &mut MutableExtentTree,
        bound: FileAllocationSize,
    ) -> Result<()> {
        let block_size = u64::from(self.mutation.volume.superblock.block_size().bytes());
        let keep_blocks = round_up_div(bound.bytes(), block_size)?;
        // Normalized runs cannot overlap or merge. If the last run fits, we
        // would only copy and sort the same entries without freeing any blocks.
        if tree
            .extents()
            .last()
            .is_none_or(|last| last.end_logical() <= keep_blocks)
        {
            return Ok(());
        }
        let mut updated = Vec::new();
        for extent in tree.extents().iter().copied() {
            let start = extent.logical_start().as_u64();
            let end = extent.end_logical();
            if start >= keep_blocks {
                self.mutation.free_extent(extent, 0)?;
            } else if end > keep_blocks {
                let keep_len = u16::try_from(
                    keep_blocks
                        .checked_sub(start)
                        .ok_or(Error::ArithmeticOverflow)?,
                )
                .map_err(|_| Error::ArithmeticOverflow)?;
                self.mutation.free_extent(extent, keep_len)?;
                let length = ExtentLength::new(keep_len)?;
                let kept = match extent.initialization() {
                    ExtentInitialization::Initialized => {
                        Extent::initialized(extent.logical_start(), length, extent.physical_start())
                    }
                    ExtentInitialization::Uninitialized => Extent::uninitialized(
                        extent.logical_start(),
                        length,
                        extent.physical_start(),
                    ),
                };
                updated.try_push(kept)?;
            } else {
                updated.try_push(extent)?;
            }
        }
        tree.replace_extents(updated)
    }

    /// Clears the intersection of a half-open range with the file without changing EOF.
    /// All mapping changes, quota deltas and partial block writes belong to the same edit.
    /// # Errors
    /// Rejects reversed bounds, protected data, unavailable keys and unstaged allocation or I/O.
    pub fn zero_file_range(
        &mut self,
        file: TransactionFile,
        start: FileOffset,
        beyond: FileOffset,
        allocation: ZeroRangeAllocation,
    ) -> Result<()> {
        self.edit(|pass| {
            if start > beyond {
                return Err(Error::InvalidWriteRange);
            }
            let (edit, mut raw_inode) = pass.mutation.edit_live_inode(file.inode())?;
            let inode = raw_inode.parse()?;
            pass.require_file_data_mutation(&inode)?;
            let end = FileOffset::from_bytes(beyond.bytes().min(inode.size().bytes()));
            if start < end {
                let inode = if let InodeStorage::InlineData(data) = inode.storage()
                    && u64::try_from(data.file()?.len()).map_err(|_| Error::ArithmeticOverflow)?
                        < inode.size().bytes()
                {
                    // Rewriting the inline bytes would shrink the file to its stored prefix.
                    pass.mutation
                        .require_extent_storage_from_unchanged_parse(&mut raw_inode, inode)?;
                    raw_inode.parse()?
                } else {
                    inode
                };
                if matches!(inode.storage(), InodeStorage::InlineData(_)) {
                    let mut bytes = inode.into_inline_file_bytes()?;
                    let first =
                        usize::try_from(start.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
                    let stop =
                        usize::try_from(end.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
                    bytes
                        .get_mut(first..stop)
                        .ok_or(Error::DeviceRange)?
                        .fill(0);
                    if !pass.mutation.store_inline_file(&mut raw_inode, &bytes)? {
                        return Err(Error::InvalidWriteRange);
                    }
                } else {
                    let mut tree = pass.mutation.mutable_extent_tree(&inode)?;
                    let width = u64::from(pass.mutation.volume.superblock.block_size().bytes());
                    let first = round_up_div(start.bytes(), width)?;
                    let stop = end
                        .bytes()
                        .checked_div(width)
                        .ok_or(Error::InvalidSuperblock)?;
                    if first < stop {
                        pass.zero_covered_blocks(&mut tree, first, stop, allocation)?;
                    }
                    pass.stage_initialized_zeroes(&inode, &tree, start, end)?;
                    if first < stop {
                        pass.mutation.stage_extent_tree(&mut raw_inode, tree)?;
                    }
                }
                pass.mutation.retire_file_privileges(&mut raw_inode)?;
                raw_inode.touch_contents(pass.now)?;
            }
            pass.mutation
                .inode_updates
                .finish_edit(edit, raw_inode.into())?;
            Ok(())
        })
    }

    /// A whole retained block reads as zero through its unwritten mapping. This bounds
    /// staged payload to the two partial edges even for a multi-gigabyte aligned request.
    /// An initialized extent can be one block longer than the largest unwritten extent.
    /// # Errors
    /// A malformed mapping, accounting failure or unavailable tree storage aborts the edit.
    fn zero_covered_blocks(
        &mut self,
        tree: &mut MutableExtentTree,
        first: u64,
        stop: u64,
        allocation: ZeroRangeAllocation,
    ) -> Result<()> {
        // The loaded tree is normalized. Only the last extent starting before
        // the interval's end can decide whether this is an already sparse span.
        let extents = tree.extents();
        let preceding = extents.partition_point(|extent| extent.logical_start().as_u64() < stop);
        if extents.get(..preceding).is_some_and(|earlier| {
            earlier.last().is_none_or(|extent| {
                extent
                    .logical_start()
                    .as_u64()
                    .checked_add(extent.len().as_u64())
                    .is_some_and(|end| end <= first)
            })
        }) {
            return Ok(());
        }
        // Replacing whole, already unwritten runs in a normalized tree would
        // reproduce the same entries. Keep the existing tree and staging path.
        if allocation == ZeroRangeAllocation::Retain
            && extents.get(..preceding).is_some_and(|earlier| {
                earlier
                    .iter()
                    .rev()
                    .take_while(|extent| extent.end_logical() > first)
                    .all(|extent| {
                        extent.logical_start().as_u64() >= first
                            && extent.end_logical() <= stop
                            && extent.initialization() == ExtentInitialization::Uninitialized
                            && extent.len().as_u32()
                                <= ExtentInitialization::Uninitialized.maximum_length()
                    })
            })
        {
            return Ok(());
        }
        // Retaining the only run wholly covered by the zero range can change just
        // its initialization state. Split and oversized runs still rebuild below.
        if allocation == ZeroRangeAllocation::Retain
            && let [extent] = extents
            && first <= extent.logical_start().as_u64()
            && extent.end_logical() <= stop
            && extent.initialization() == ExtentInitialization::Initialized
            && tree.try_set_initialized_prefix_in_place(0)?
        {
            return Ok(());
        }
        let mut kept = Vec::new();
        for extent in tree.extents().iter().copied() {
            let start = extent.logical_start().as_u64();
            let end = extent.end_logical();
            let left = first.max(start);
            let right = stop.min(end);
            if left >= right {
                kept.try_push(extent)?;
                continue;
            }
            if start < left {
                kept.try_push(extent.subrange(start, left)?)?;
            }
            match allocation {
                ZeroRangeAllocation::Release => self
                    .mutation
                    .free_extent(extent.subrange(left, right)?, 0)?,
                ZeroRangeAllocation::Retain => {
                    let mut cursor = left;
                    while cursor < right {
                        let limit = u64::from(ExtentInitialization::Uninitialized.maximum_length());
                        let next = cursor
                            .checked_add(limit)
                            .ok_or(Error::ArithmeticOverflow)?
                            .min(right);
                        let run = extent.subrange(cursor, next)?;
                        kept.try_push(Extent::uninitialized(
                            run.logical_start(),
                            run.len(),
                            run.physical_start(),
                        ))?;
                        cursor = next;
                    }
                }
            }
            if right < end {
                kept.try_push(extent.subrange(right, end)?)?;
            }
        }
        tree.replace_extents(kept)
    }

    /// Stages zeroes only where mapped contents can be visible, using the file encryption key.
    /// # Errors
    ///
    /// Returns an error when extent arithmetic overflows, encryption fails, or zero writes cannot
    /// be staged.
    fn stage_initialized_zeroes(
        &mut self,
        inode: &Inode,
        tree: &MutableExtentTree,
        start: FileOffset,
        end: FileOffset,
    ) -> Result<()> {
        let persistence = inode.data_persistence();
        let gap_start = start.bytes();
        let gap_end = end.bytes();
        if gap_start >= gap_end {
            return Ok(());
        }
        let block_size = u64::from(self.mutation.volume.superblock.block_size().bytes());
        let encrypted_contents_key = if inode.protection().is_encrypted() {
            Some(
                self.mutation
                    .fscrypt_key_for_inode(inode)?
                    .contents_key(self.crypto)?,
            )
        } else {
            None
        };

        for extent in tree.extents().iter().copied() {
            if extent.initialization() == ExtentInitialization::Uninitialized {
                continue;
            }
            let extent_start = extent
                .logical_start()
                .as_u64()
                .checked_mul(block_size)
                .ok_or(Error::ArithmeticOverflow)?;
            let extent_len = extent
                .len()
                .as_u64()
                .checked_mul(block_size)
                .ok_or(Error::ArithmeticOverflow)?;
            let extent_end = extent_start
                .checked_add(extent_len)
                .ok_or(Error::ArithmeticOverflow)?;
            let zero_start = core::cmp::max(gap_start, extent_start);
            let zero_end = core::cmp::min(gap_end, extent_end);
            if zero_start < zero_end {
                self.stage_zero_visible_extent_range(
                    persistence,
                    extent,
                    zero_start,
                    zero_end,
                    block_size,
                    encrypted_contents_key.as_ref(),
                )?;
            }
        }
        Ok(())
    }

    /// Stages zeroes for one initialized extent byte range.
    /// # Errors
    ///
    /// Returns an error when logical block arithmetic overflows, the extent does not map the
    /// selected logical block, encryption fails, or zero writes cannot be staged.
    fn stage_zero_visible_extent_range(
        &mut self,
        persistence: FileDataPersistence,
        extent: Extent,
        start: u64,
        end: u64,
        block_size: u64,
        encrypted_contents_key: Option<&FscryptContentsKey>,
    ) -> Result<()> {
        let mut position = start;
        while position < end {
            let logical = position
                .checked_div(block_size)
                .ok_or(Error::InvalidSuperblock)?;
            let in_block = position
                .checked_rem(block_size)
                .ok_or(Error::InvalidSuperblock)?;
            let block_end = logical
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?
                .checked_mul(block_size)
                .ok_or(Error::ArithmeticOverflow)?;
            let range_end = core::cmp::min(end, block_end);
            let len = usize::try_from(
                range_end
                    .checked_sub(position)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let logical_block = LogicalBlock::try_from(logical)?;
            let BlockMapping::Physical(physical) = extent.map_logical(logical_block) else {
                return Err(Error::InvalidExtentTree);
            };
            self.stage_zero_file_block_range(
                persistence,
                logical_block,
                physical,
                in_block,
                len,
                encrypted_contents_key,
            )?;
            position = range_end;
        }
        Ok(())
    }

    /// Stages zeroes inside one initialized physical file block.
    /// # Errors
    ///
    /// Returns an error when the physical offset overflows, allocation for zero bytes fails, or
    /// encrypted block staging fails.
    fn stage_zero_file_block_range(
        &mut self,
        persistence: FileDataPersistence,
        logical_block: LogicalBlock,
        physical: BlockAddress,
        in_block: u64,
        len: usize,
        encrypted_contents_key: Option<&FscryptContentsKey>,
    ) -> Result<()> {
        if let Some(contents_key) = encrypted_contents_key {
            return self.stage_encrypted_file_block_update(
                persistence,
                contents_key,
                logical_block,
                physical,
                in_block,
                PlaintextUpdate::Zeroes(len),
                EncryptedBlockBase::ExistingPlaintext,
            );
        }
        let block_size = self.mutation.volume.superblock.block_size();
        let zeroes = if persistence == FileDataPersistence::Journaled
            && len != 0
            && len < usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?
        {
            None
        } else {
            Some(memory::repeated_vec(0_u8, len)?)
        };
        let write_offset = block_size
            .offset_of(physical)?
            .get()
            .checked_add(in_block)
            .ok_or(Error::ArithmeticOverflow)?;
        let offset = ByteOffset::new(write_offset);
        match zeroes {
            Some(bytes) => self
                .mutation
                .stage_file_write(persistence, RangeWrite { offset, bytes }),
            None => self.mutation.stage_journaled_partial_zeroes(offset, len),
        }
    }

    /// Applies a plaintext range to one encrypted file block and stages ciphertext.
    /// # Errors
    ///
    /// Returns an error when the plaintext base block cannot be obtained, the update does not fit at
    /// `in_block`, encryption fails, or the physical write offset overflows.
    #[expect(
        clippy::too_many_arguments,
        reason = "the encryption key and logical coordinate, physical byte range, base image and inode persistence are independent inputs to one encrypted-block update"
    )]
    fn stage_encrypted_file_block_update(
        &mut self,
        persistence: FileDataPersistence,
        contents_key: &FscryptContentsKey,
        logical_block: LogicalBlock,
        physical: BlockAddress,
        in_block: u64,
        update: PlaintextUpdate<'_>,
        block_base: EncryptedBlockBase,
    ) -> Result<()> {
        let mut block = match block_base {
            EncryptedBlockBase::ExistingPlaintext => {
                self.plaintext_file_block_for_update(contents_key, logical_block, physical)?
            }
            EncryptedBlockBase::ZeroedPlaintext => memory::repeated_vec(
                0_u8,
                usize::try_from(self.mutation.volume.superblock.block_size().bytes())
                    .map_err(|_| Error::ArithmeticOverflow)?,
            )?,
        };
        let start = usize::try_from(in_block).map_err(|_| Error::ArithmeticOverflow)?;
        let len = match &update {
            PlaintextUpdate::Bytes { bytes, .. } => bytes.len(),
            PlaintextUpdate::Zeroes(len) => *len,
        };
        let end = start.checked_add(len).ok_or(Error::ArithmeticOverflow)?;
        let target = block.get_mut(start..end).ok_or(Error::DeviceRange)?;
        let initializer = match update {
            PlaintextUpdate::Bytes { bytes, initializer } => {
                memory::copy_exact(target, bytes)?;
                initializer
            }
            PlaintextUpdate::Zeroes(_) => {
                target.fill(0);
                None
            }
        };
        // Never construct plaintext in a staged write, even for a newly claimed block.
        contents_key.encrypt_block(logical_block.as_u64(), &mut block, self.crypto)?;
        self.mutation
            .stage_complete_file_block(persistence, physical, initializer, block)
    }

    /// Returns the latest plaintext image of one file block for encrypted updates.
    /// # Errors
    ///
    /// Returns an error when the block cannot be read from staged/device data or fscrypt decryption
    /// fails.
    fn plaintext_file_block_for_update(
        &mut self,
        contents_key: &FscryptContentsKey,
        logical_block: LogicalBlock,
        physical: BlockAddress,
    ) -> Result<Vec<u8>> {
        let mut block = self.mutation.file_block_bytes(physical)?;
        contents_key.decrypt_block(logical_block.as_u64(), &mut block, self.crypto)?;
        Ok(block)
    }

    /// Stages a write into an inode extent stream without applying EOF limits.
    /// # Errors
    ///
    /// Returns an error when logical range arithmetic fails, allocation fails, or a staged write slice cannot be represented.
    fn stage_inode_stream_write(
        &mut self,
        persistence: FileDataPersistence,
        tree: &mut MutableExtentTree,
        offset: u64,
        bytes: &[u8],
        ordered_holes: OrderedHoleWrite,
    ) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let block_size_u64 = u64::from(self.mutation.volume.superblock.block_size().bytes());
        let block_size = usize::try_from(block_size_u64).map_err(|_| Error::ArithmeticOverflow)?;
        let may_fill_initializer =
            ordered_holes.may_fill(persistence, &self.mutation.volume.superblock);
        let mut completed = 0_usize;
        while completed < bytes.len() {
            let position = offset
                .checked_add(u64::try_from(completed).map_err(|_| Error::ArithmeticOverflow)?)
                .ok_or(Error::ArithmeticOverflow)?;
            let logical_block = position
                .checked_div(block_size_u64)
                .ok_or(Error::InvalidSuperblock)?;
            let in_block = position
                .checked_rem(block_size_u64)
                .ok_or(Error::InvalidSuperblock)?;
            let block_remaining = block_size_u64
                .checked_sub(in_block)
                .ok_or(Error::ArithmeticOverflow)?;
            let total_remaining = u64::try_from(
                bytes
                    .len()
                    .checked_sub(completed)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let chunk = usize::try_from(core::cmp::min(block_remaining, total_remaining))
                .map_err(|_| Error::ArithmeticOverflow)?;
            let end = completed
                .checked_add(chunk)
                .ok_or(Error::ArithmeticOverflow)?;

            let logical_block = LogicalBlock::try_from(logical_block)?;
            match tree.map_logical(logical_block) {
                BlockMapping::Physical(physical) => {
                    let write_offset = self
                        .mutation
                        .volume
                        .superblock
                        .block_size()
                        .offset_of(physical)?
                        .get()
                        .checked_add(in_block)
                        .ok_or(Error::ArithmeticOverflow)?;
                    self.mutation.stage_borrowed_file_write(
                        persistence,
                        ByteOffset::new(write_offset),
                        bytes.get(completed..end).ok_or(Error::DeviceRange)?,
                    )?;
                }
                mapping @ (BlockMapping::Uninitialized | BlockMapping::Hole) => {
                    let already_allocated = tree.allocated_block(logical_block)?.is_some();
                    let initializer = (may_fill_initializer
                        && matches!(mapping, BlockMapping::Hole)
                        && !already_allocated)
                        .then_some(self.mutation.file_writes.len());
                    let physical = if already_allocated {
                        tree.initialize_block(logical_block)?
                    } else {
                        let upcoming = in_block
                            .checked_add(total_remaining)
                            .ok_or(Error::ArithmeticOverflow)?
                            .div_ceil(block_size_u64);
                        let physical =
                            self.mutation
                                .allocate_extent_block(tree, logical_block, upcoming)?;
                        tree.insert_or_extend_initialized(logical_block, physical)?;
                        physical
                    };
                    let start = usize::try_from(in_block).map_err(|_| Error::ArithmeticOverflow)?;
                    let block_end = start.checked_add(chunk).ok_or(Error::ArithmeticOverflow)?;
                    let payload = bytes.get(completed..end).ok_or(Error::DeviceRange)?;
                    // The mapping still goes through initialize_block. Only the duplicate
                    // full-block write can be omitted, never the original Ordered image.
                    if let OrderedHoleWrite::FreshTail(tail) = &ordered_holes
                        && may_fill_initializer
                        && matches!(mapping, BlockMapping::Uninitialized)
                        && already_allocated
                        && start == 0
                        && tail.covers(&self.mutation.file_writes, completed, physical, payload)
                    {
                        completed = end;
                        continue;
                    }
                    if let Some(initializer) = initializer
                        && self.mutation.fill_fresh_ordered_initializer(
                            initializer,
                            physical,
                            start..block_end,
                            payload,
                        )?
                    {
                        completed = end;
                        continue;
                    }
                    let mut block = memory::repeated_vec(0_u8, block_size)?;
                    memory::copy_exact(
                        block.get_mut(start..block_end).ok_or(Error::DeviceRange)?,
                        payload,
                    )?;
                    self.mutation.stage_file_write(
                        persistence,
                        RangeWrite {
                            offset: self
                                .mutation
                                .volume
                                .superblock
                                .block_size()
                                .offset_of(physical)?,
                            bytes: block,
                        },
                    )?;
                }
            };
            completed = end;
        }
        Ok(())
    }

    /// Stages a plaintext write into an encrypted inode stream without EOF limits.
    /// # Errors
    ///
    /// Returns an error when the inode has no mounted contents key, range arithmetic fails, the
    /// allocation fails, or encryption fails.
    fn stage_encrypted_inode_stream_write(
        &mut self,
        inode: &Inode,
        tree: &mut MutableExtentTree,
        offset: u64,
        bytes: &[u8],
        ordered_holes: OrderedHoleWrite,
    ) -> Result<()> {
        let persistence = inode.data_persistence();
        if bytes.is_empty() {
            return Ok(());
        }
        let contents_key = self
            .mutation
            .fscrypt_key_for_inode(inode)?
            .contents_key(self.crypto)?;
        let block_size = self.mutation.volume.superblock.block_size();
        let block_size_u64 = u64::from(block_size.bytes());
        let may_fill_initializer =
            ordered_holes.may_fill(persistence, &self.mutation.volume.superblock);
        let mut completed = 0_usize;
        while completed < bytes.len() {
            let position = offset
                .checked_add(u64::try_from(completed).map_err(|_| Error::ArithmeticOverflow)?)
                .ok_or(Error::ArithmeticOverflow)?;
            let logical_block = position
                .checked_div(block_size_u64)
                .ok_or(Error::InvalidSuperblock)?;
            let in_block = position
                .checked_rem(block_size_u64)
                .ok_or(Error::InvalidSuperblock)?;
            let block_remaining = block_size_u64
                .checked_sub(in_block)
                .ok_or(Error::ArithmeticOverflow)?;
            let total_remaining = u64::try_from(
                bytes
                    .len()
                    .checked_sub(completed)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let chunk = usize::try_from(core::cmp::min(block_remaining, total_remaining))
                .map_err(|_| Error::ArithmeticOverflow)?;
            let end = completed
                .checked_add(chunk)
                .ok_or(Error::ArithmeticOverflow)?;

            let logical_block = LogicalBlock::try_from(logical_block)?;
            let mut initializer = None;
            let (physical, block_base) = match tree.map_logical(logical_block) {
                // A complete replacement supersedes even the newest staged image.
                // Keep the ordinary base path unless the full device span is known.
                BlockMapping::Physical(physical)
                    if covers_encrypted_block(block_size, in_block, chunk)?
                        && block_size
                            .offset_of(physical)?
                            .get()
                            .checked_add(block_size_u64)
                            .is_some_and(|end| {
                                end <= self.mutation.volume.device.len().bytes()
                            }) =>
                {
                    (physical, EncryptedBlockBase::ZeroedPlaintext)
                }
                BlockMapping::Physical(physical) => {
                    (physical, EncryptedBlockBase::ExistingPlaintext)
                }
                BlockMapping::Uninitialized => (
                    tree.initialize_block(logical_block)?,
                    EncryptedBlockBase::ZeroedPlaintext,
                ),
                BlockMapping::Hole => {
                    initializer = may_fill_initializer.then_some(self.mutation.file_writes.len());
                    let upcoming = in_block
                        .checked_add(total_remaining)
                        .ok_or(Error::ArithmeticOverflow)?
                        .div_ceil(block_size_u64);
                    let physical =
                        self.mutation
                            .allocate_extent_block(tree, logical_block, upcoming)?;
                    tree.insert_or_extend_initialized(logical_block, physical)?;
                    (physical, EncryptedBlockBase::ZeroedPlaintext)
                }
            };
            self.stage_encrypted_file_block_update(
                persistence,
                &contents_key,
                logical_block,
                physical,
                in_block,
                PlaintextUpdate::Bytes {
                    bytes: bytes.get(completed..end).ok_or(Error::DeviceRange)?,
                    initializer,
                },
                block_base,
            )?;
            completed = end;
        }
        Ok(())
    }

    /// Extends an inline file with zeroes if it still fits. Extent-backed growth keeps
    /// holes sparse and zeroes initialized bytes before exposing them.
    ///
    /// # Errors
    /// Rejects a shrink, an unrepresentable size or denied size mutation. Inline growth or
    /// conversion, zeroing initialized storage and updating privileges, size and timestamps
    /// can also fail.
    pub fn extend_file(&mut self, file: TransactionFile, new_size: FileSize) -> Result<()> {
        self.extend_file_storage(file, new_size, None).map(|_| ())
    }

    /// Extends a file over the end of `payload_start..new_size` for bytes that the caller writes
    /// afterwards. The whole new range reads as zeroes until then, also after a crash. Holes in
    /// the payload range receive unwritten storage, so those writes need no further clusters for
    /// data; a gap before the payload stays sparse. A file that remains inline needs no storage.
    ///
    /// Up to `reserve` further bytes receive unwritten storage behind the new end of file, as far
    /// as space permits. [`Self::trim_file_allocation`] releases what later growth leaves unused.
    ///
    /// # Errors
    /// Rejects a payload start at or beyond the new size, and otherwise fails as
    /// [`Self::extend_file`] does. Denied payload mutation and cluster allocation can also fail.
    pub fn extend_file_for_payload(
        &mut self,
        file: TransactionFile,
        payload_start: FileOffset,
        new_size: FileSize,
        reserve: FileAllocationSize,
    ) -> Result<PayloadExtension> {
        if payload_start.bytes() >= new_size.bytes() {
            return Err(Error::InvalidWriteRange);
        }
        self.extend_file_storage(file, new_size, Some((payload_start, reserve)))
    }

    /// Moves EOF forward. A payload start reserves storage from there, and its companion a
    /// further reservation behind EOF. Without a payload, reports no storage behind EOF.
    /// # Errors
    /// Propagates size and payload policy, inline conversion, zeroing, allocation and inode
    /// staging failures.
    fn extend_file_storage(
        &mut self,
        file: TransactionFile,
        new_size: FileSize,
        payload: Option<(FileOffset, FileAllocationSize)>,
    ) -> Result<PayloadExtension> {
        let mut extension = PayloadExtension {
            mapped_end: new_size,
            reserved: false,
        };
        self.edit(|pass| {
            let encoded_size = pass
                .mutation
                .volume
                .superblock
                .inode_data_encoding()
                .encode_file_size(new_size)?;
            let (edit, mut raw_inode) = pass.mutation.edit_live_inode(file.inode())?;
            let mut inode = raw_inode.parse()?;
            pass.require_file_size_mutation(&inode)?;
            if payload.is_some() {
                pass.require_file_data_mutation(&inode)?;
            }
            if new_size < inode.size() {
                return Err(Error::InvalidWriteRange);
            }
            if let InodeStorage::InlineData(data) = inode.storage() {
                let previous = data.file()?;
                let requested = new_size.to_usize()?;
                let additional = requested
                    .checked_sub(previous.len())
                    .ok_or(Error::InvalidWriteRange)?;
                let capacity = 60_usize
                    .checked_add(raw_inode.writable_inline_xattr_region()?.len())
                    .ok_or(Error::ArithmeticOverflow)?;
                let reparse = if requested <= capacity {
                    // The parsed payload owns the visible prefix. Conversion still reads the
                    // unchanged raw inode if the larger inline xattr layout does not fit.
                    let mut payload = inode.into_inline_file_bytes()?;
                    payload
                        .try_reserve_exact(additional)
                        .map_err(|_| Error::OutOfMemory)?;
                    for _ in 0..additional {
                        payload.try_push(0)?;
                    }
                    if pass.mutation.store_inline_file(&mut raw_inode, &payload)? {
                        pass.mutation.retire_file_privileges(&mut raw_inode)?;
                        raw_inode.touch_contents(pass.now)?;
                        pass.mutation
                            .inode_updates
                            .finish_edit(edit, raw_inode.into())?;
                        return Ok(extension);
                    }
                    true
                } else {
                    pass.mutation
                        .require_extent_storage_from_unchanged_parse(&mut raw_inode, inode)?;
                    false
                };
                if reparse {
                    pass.mutation.require_extent_storage(&mut raw_inode)?;
                }
                inode = raw_inode.parse()?;
            }
            if new_size > inode.size() {
                let mut tree = pass.mutation.mutable_extent_tree(&inode)?;
                pass.stage_initialized_zeroes(
                    &inode,
                    &tree,
                    FileOffset::from_bytes(inode.size().bytes()),
                    FileOffset::from_bytes(new_size.bytes()),
                )?;
                if let Some((start, reserve)) = payload {
                    pass.reserve_holes(&mut tree, start, new_size.bytes())?;
                    extension.reserved = pass.reserve_growth(&mut tree, new_size, reserve)?;
                    extension.mapped_end = pass.mapped_growth_end(&tree, new_size)?;
                    pass.mutation.stage_extent_tree(&mut raw_inode, tree)?;
                }
            }
            raw_inode.set_encoded_size(encoded_size)?;
            pass.mutation.retire_file_privileges(&mut raw_inode)?;
            raw_inode.touch_contents(pass.now)?;
            pass.mutation
                .inode_updates
                .finish_edit(edit, raw_inode.into())?;
            Ok(extension)
        })
    }

    /// Shrinks inline data or releases whole extent blocks beyond EOF and clears any
    /// initialized bytes in the retained partial block past EOF.
    ///
    /// # Errors
    /// Rejects growth, an unrepresentable size or denied size mutation. Inline storage,
    /// extent release and serialization, tail zeroing and inode metadata updates can fail.
    pub fn truncate_file(&mut self, file: TransactionFile, new_size: FileSize) -> Result<()> {
        self.edit(|pass| {
            let encoded_size = pass
                .mutation
                .volume
                .superblock
                .inode_data_encoding()
                .encode_file_size(new_size)?;
            let (edit, mut raw_inode) = pass.mutation.edit_live_inode(file.inode())?;
            let mut inode = raw_inode.parse()?;
            pass.require_file_size_mutation(&inode)?;
            if new_size > inode.size() {
                return Err(Error::InvalidWriteRange);
            }
            if let InodeStorage::InlineData(data) = inode.storage() {
                let previous = data.file()?;
                let requested = new_size.to_usize()?;
                let capacity = 60_usize
                    .checked_add(raw_inode.writable_inline_xattr_region()?.len())
                    .ok_or(Error::ArithmeticOverflow)?;
                // A target inside the hole past the stored prefix needs extent storage.
                if requested <= capacity
                    && let Some(payload) = previous.get(..requested)
                    && pass.mutation.store_inline_file(&mut raw_inode, payload)?
                {
                    pass.mutation.retire_file_privileges(&mut raw_inode)?;
                    raw_inode.touch_contents(pass.now)?;
                    pass.mutation
                        .inode_updates
                        .finish_edit(edit, raw_inode.into())?;
                    return Ok(());
                }
                pass.mutation.require_extent_storage(&mut raw_inode)?;
                inode = raw_inode.parse()?;
            }
            let block_size_u64 = u64::from(pass.mutation.volume.superblock.block_size().bytes());
            let mut tree = pass.mutation.mutable_extent_tree(&inode)?;
            pass.retain_file_allocation(
                &mut tree,
                FileAllocationSize::from_bytes(new_size.bytes()),
            )?;
            if new_size
                .bytes()
                .checked_rem(block_size_u64)
                .ok_or(Error::InvalidSuperblock)?
                != 0
            {
                if inode.protection().is_encrypted() {
                    pass.zero_encrypted_truncated_tail(
                        &inode,
                        tree.extents(),
                        new_size,
                        block_size_u64,
                    )?;
                } else {
                    pass.zero_truncated_tail(
                        inode.data_persistence(),
                        tree.extents(),
                        new_size,
                        block_size_u64,
                    )?;
                }
            }
            raw_inode.set_encoded_size(encoded_size)?;
            pass.mutation.stage_extent_tree(&mut raw_inode, tree)?;
            pass.mutation.retire_file_privileges(&mut raw_inode)?;
            raw_inode.touch_contents(pass.now)?;
            pass.mutation
                .inode_updates
                .finish_edit(edit, raw_inode.into())?;
            Ok(())
        })
    }

    /// Enables fs-verity on a regular file by journal-staging ext4
    /// post-EOF metadata and setting `EXT4_VERITY_FL`.
    ///
    /// # Errors
    /// Returns an error when the filesystem lacks the verity feature, the inode has DAX set or is
    /// protected from mutation, the staged plaintext cannot be read, or the post-EOF metadata cannot
    /// be allocated or represented. Merkle data covers the current transaction's file image,
    /// including writes and size changes preceding this call.
    pub fn enable_verity(&mut self, file: TransactionFile, enable: &FsverityEnable) -> Result<()> {
        self.edit(|pass| {
            pass.mutation.volume.superblock.require_verity()?;
            let committed_predecessor = pass.mutation.file_writes.is_empty()
                && pass.mutation.inode_updates.find(file.inode()).is_none();
            let (edit, mut raw_inode) = pass.mutation.edit_live_inode(file.inode())?;
            pass.mutation.require_extent_storage(&mut raw_inode)?;
            let inode = raw_inode.parse()?;
            if inode.kind() != InodeKind::File {
                return Err(Error::WrongInodeKind);
            }
            if inode.protection().is_encrypted() {
                let _key = pass.mutation.fscrypt_key_for_inode(&inode)?;
            }
            if inode.protection().is_verity() {
                return Err(Error::UnsupportedInodeMutation);
            }
            if enable.block_size().bytes() > pass.mutation.volume.superblock.block_size().bytes() {
                return Err(Error::InvalidVerityMetadata);
            }
            let _payload = inode.file_payload_mutation()?;
            raw_inode.mark_verity()?;

            let mut tree = pass.mutation.mutable_extent_tree(&inode)?;
            pass.retain_file_allocation(
                &mut tree,
                FileAllocationSize::from_bytes(inode.size().bytes()),
            )?;
            let merkle_tree =
                pass.build_verity_merkle_tree(&inode, &tree, enable, committed_predecessor)?;
            let descriptor = FsverityDescriptor::new(
                enable.algorithm(),
                enable.block_size(),
                inode.size().bytes(),
                merkle_tree.root_hash(),
                enable.salt().try_clone()?,
            )?;
            let descriptor_image = descriptor.to_bytes(enable.signature())?;
            drop(descriptor);
            let descriptor_bytes =
                u32::try_from(descriptor_image.len()).map_err(|_| Error::ArithmeticOverflow)?;
            let layout = Ext4VerityMetadataLayout::new(
                inode.size(),
                pass.mutation.volume.superblock.block_size(),
                u64::try_from(merkle_tree.blocks().len()).map_err(|_| Error::ArithmeticOverflow)?,
                descriptor_bytes,
            )?;
            let metadata = layout.encode_image(merkle_tree.into_blocks(), &descriptor_image)?;
            drop(descriptor_image);
            if inode.protection().is_encrypted() {
                pass.stage_encrypted_inode_stream_write(
                    &inode,
                    &mut tree,
                    layout.merkle_tree_offset(),
                    &metadata,
                    OrderedHoleWrite::Separate,
                )?;
            } else {
                pass.stage_inode_stream_write(
                    inode.data_persistence(),
                    &mut tree,
                    layout.merkle_tree_offset(),
                    &metadata,
                    OrderedHoleWrite::Separate,
                )?;
            }
            drop(metadata);
            raw_inode.touch_metadata(pass.now)?;
            pass.mutation.stage_extent_tree(&mut raw_inode, tree)?;
            pass.mutation
                .inode_updates
                .finish_edit(edit, raw_inode.into())?;
            Ok(())
        })
    }

    /// Builds from one exact committed inode block when no earlier write can change its data.
    /// The input borrow or the owned fallback ends before descriptor and metadata staging.
    /// # Errors
    /// Propagates plaintext read, decryption, allocation and Merkle construction failures.
    fn build_verity_merkle_tree(
        &mut self,
        inode: &Inode,
        tree: &MutableExtentTree,
        enable: &FsverityEnable,
        committed_predecessor: bool,
    ) -> Result<FsverityMerkleTree> {
        let build = |bytes: &[u8], crypto: &mut dyn CryptographicOperation| {
            FsverityMerkleTree::build(
                bytes,
                enable.algorithm(),
                enable.block_size(),
                enable.salt(),
                crypto,
            )
        };
        let size = inode.size();
        let width = u64::from(self.mutation.volume.superblock.block_size().bytes());
        if committed_predecessor
            && !inode.protection().is_encrypted()
            && size.bytes() != 0
            && size.bytes() <= width
            && self.mutation.file_writes.is_empty()
            && self.mutation.volume.device.exact_reads_are_passthrough()
            && let Ok(len) = size.to_usize()
            && let [extent] = tree.extents()
            && extent.len().as_u64() == 1
            && let BlockMapping::Physical(physical) = extent.map_logical(LogicalBlock::from_u32(0))
            && let Ok(root) = inode.extent_root()
            && exact_initialized_single_root_origin(root, 1) == Some(physical)
        {
            // Both the pre-edit root and the retained tree describe this same initialized block.
            let block = self.mutation.inspect_committed_file_block(physical)?;
            return build(block.get(..len).ok_or(Error::DeviceRange)?, self.crypto);
        }

        let plaintext = self.staged_file_plaintext(inode, tree)?;
        build(&plaintext, self.crypto)
    }

    /// Reads the staged file image, preserving sparse and unwritten zero semantics before
    /// decrypting initialized blocks. Bytes beyond the staged EOF never enter the Merkle input.
    /// # Errors
    /// Returns allocation, mapping, staged block read or decryption failures.
    fn staged_file_plaintext(
        &mut self,
        inode: &Inode,
        tree: &MutableExtentTree,
    ) -> Result<Vec<u8>> {
        let mut plaintext = memory::repeated_vec(0_u8, inode.size().to_usize()?)?;
        let block_size = usize::try_from(self.mutation.volume.superblock.block_size().bytes())
            .map_err(|_| Error::ArithmeticOverflow)?;
        let key = if inode.protection().is_encrypted() {
            Some(
                self.mutation
                    .fscrypt_key_for_inode(inode)?
                    .contents_key(self.crypto)?,
            )
        } else {
            None
        };
        let mut extents = tree.extents().iter().peekable();
        let mut remaining = plaintext.as_mut_slice();
        let mut index = 0_u64;
        while !remaining.is_empty() {
            let len = remaining.len().min(block_size);
            let (target, next) = remaining
                .split_at_mut_checked(len)
                .ok_or(Error::DeviceRange)?;
            let logical = LogicalBlock::try_from(index)?;
            while extents
                .peek()
                .is_some_and(|extent| extent.end_logical() <= logical.as_u64())
            {
                extents.next();
            }
            let mapping = extents
                .peek()
                .map_or(BlockMapping::Hole, |extent| extent.map_logical(logical));
            if let BlockMapping::Physical(physical) = mapping {
                if len == block_size {
                    self.mutation.read_file_block_into(physical, target)?;
                    if let Some(key) = &key {
                        key.decrypt_block(logical.as_u64(), target, self.crypto)?;
                    }
                } else if key.is_none()
                    && self.mutation.file_writes.is_empty()
                    && self.mutation.volume.device.exact_reads_are_passthrough()
                {
                    // Inspect the same full unstamped read, but only copy the EOF prefix.
                    let block = self.mutation.inspect_committed_file_block(physical)?;
                    memory::copy_exact(target, block.get(..len).ok_or(Error::DeviceRange)?)?;
                } else if key.is_some()
                    || !self
                        .mutation
                        .copy_staged_file_block_prefix(physical, target)?
                {
                    // Decryption and partial overlays still need a full EOF block.
                    let mut block = self.mutation.file_block_bytes(physical)?;
                    if let Some(key) = &key {
                        key.decrypt_block(logical.as_u64(), &mut block, self.crypto)?;
                    }
                    memory::copy_exact(target, block.get(..len).ok_or(Error::DeviceRange)?)?;
                }
            }
            remaining = next;
            index = index.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        }
        Ok(plaintext)
    }

    /// Verifies file-data mutation policy with mount-scoped fscrypt keys.
    /// # Errors
    ///
    /// For encrypted payloads, checks the mounted key before rejecting a non-file or
    /// verity-protected inode. Then propagates the inode's payload policy failure.
    pub(super) fn require_file_data_mutation(
        &mut self,
        inode: &Inode,
    ) -> Result<FilePayloadMutationCapability> {
        if inode.protection().is_encrypted() {
            let _key = self.mutation.fscrypt_key_for_inode(inode)?;
            if inode.kind() != InodeKind::File || inode.protection().is_verity() {
                return Err(Error::UnsupportedEncryption);
            }
        }
        inode.file_payload_mutation()
    }

    /// Verifies file-size mutation policy with mount-scoped fscrypt keys.
    /// # Errors
    ///
    /// For encrypted files, propagates key lookup before checking kind and verity. A valid
    /// key does not bypass the independent inode size policy.
    pub(super) fn require_file_size_mutation(
        &mut self,
        inode: &Inode,
    ) -> Result<FileSizeMutationCapability> {
        if inode.protection().is_encrypted() {
            let _key = self.mutation.fscrypt_key_for_inode(inode)?;
            if inode.kind() != InodeKind::File || inode.protection().is_verity() {
                return Err(Error::UnsupportedEncryption);
            }
        }
        inode.file_size_mutation()
    }

    /// Stages zeroes from the new EOF through the initialized block's end. A hole or
    /// unwritten extent needs no write.
    /// # Errors
    ///
    /// Propagates invalid block coordinates and length overflow. An ordered write can fail
    /// to allocate zeroes, while a partial journal update can fail to read the base image.
    /// Either path can fail during staging.
    fn zero_truncated_tail(
        &mut self,
        persistence: FileDataPersistence,
        extents: &[Extent],
        new_size: FileSize,
        block_size: u64,
    ) -> Result<()> {
        let logical_block = new_size
            .bytes()
            .checked_div(block_size)
            .ok_or(Error::InvalidSuperblock)?;
        let in_block = new_size
            .bytes()
            .checked_rem(block_size)
            .ok_or(Error::InvalidSuperblock)?;
        let BlockMapping::Physical(physical) = crate::disk_format::extent::map_extents(
            extents,
            LogicalBlock::try_from(logical_block)?,
        ) else {
            return Ok(());
        };
        let zero_len = block_size
            .checked_sub(in_block)
            .ok_or(Error::ArithmeticOverflow)?;
        let offset = self
            .mutation
            .volume
            .superblock
            .block_size()
            .offset_of(physical)?
            .get()
            .checked_add(in_block)
            .ok_or(Error::ArithmeticOverflow)?;
        let offset = ByteOffset::new(offset);
        let len = usize::try_from(zero_len).map_err(|_| Error::ArithmeticOverflow)?;
        if persistence == FileDataPersistence::Journaled && in_block != 0 {
            return self.mutation.stage_journaled_partial_zeroes(offset, len);
        }
        self.mutation.stage_file_write(
            persistence,
            RangeWrite {
                offset,
                bytes: memory::repeated_vec(0_u8, len)?,
            },
        )
    }

    /// Stages encrypted zeroes for the plaintext suffix of a truncated block.
    /// # Errors
    ///
    /// Returns an error when the inode has no mounted contents key, tail length arithmetic fails, or
    /// the encrypted block update cannot be staged.
    fn zero_encrypted_truncated_tail(
        &mut self,
        inode: &Inode,
        extents: &[Extent],
        new_size: FileSize,
        block_size: u64,
    ) -> Result<()> {
        let persistence = inode.data_persistence();
        let logical_block = new_size
            .bytes()
            .checked_div(block_size)
            .ok_or(Error::InvalidSuperblock)?;
        let in_block = new_size
            .bytes()
            .checked_rem(block_size)
            .ok_or(Error::InvalidSuperblock)?;
        let BlockMapping::Physical(physical) = crate::disk_format::extent::map_extents(
            extents,
            LogicalBlock::try_from(logical_block)?,
        ) else {
            return Ok(());
        };
        let contents_key = self
            .mutation
            .fscrypt_key_for_inode(inode)?
            .contents_key(self.crypto)?;
        let zero_len = usize::try_from(
            block_size
                .checked_sub(in_block)
                .ok_or(Error::ArithmeticOverflow)?,
        )
        .map_err(|_| Error::ArithmeticOverflow)?;
        self.stage_encrypted_file_block_update(
            persistence,
            &contents_key,
            LogicalBlock::try_from(logical_block)?,
            physical,
            in_block,
            PlaintextUpdate::Zeroes(zero_len),
            EncryptedBlockBase::ExistingPlaintext,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::storage::StorageTranscript;
    use crate::protection::TestCryptographicOperation;

    /// Changes a fully covered initialized run to unwritten without replacing its allocation.
    ///
    /// # Errors
    /// Propagates fixture geometry and checked extent construction or zeroing failures.
    ///
    /// # Panics
    /// Fails if a whole run moves, a partial range changes either neighbor, or storage is released.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "pointer identity and unchanged neighboring mappings are assertions over fallible extent edits"
    )]
    fn whole_retained_zero_range_reuses_the_extent_slot() -> Result<()> {
        let geometry = super::super::allocation_range_tests::bigalloc_geometry()?;
        let mut transcript = StorageTranscript::new(
            crate::StorageTarget::Filesystem,
            DeviceLength::from_bytes(4095 * 1024),
        );
        let keys = FscryptKeySet::empty();
        let clusters = ClusterReferenceIndex::empty_fixture();
        let view = EpochReadView::recovery(
            OperationDevice::new(&mut transcript),
            geometry,
            &keys,
            Some(&clusters),
        );
        let mut crypto = TestCryptographicOperation;
        let mut pass = MutationResolvePass::begin(
            view,
            Ext4Timestamp::from_seconds(0),
            &mut crypto,
            crate::volume::trim::AllocationExclusions::unreserved(),
        );
        let start = LogicalBlock::from_u32(4);
        let length = ExtentLength::new(3)?;
        let physical = BlockAddress::new(100);
        let run = Extent::initialized(start, length, physical);
        let mut tree = MutableExtentTree::from_extents(memory::copied_slice(&[run])?)?;
        let storage = tree.extents().as_ptr();
        pass.zero_covered_blocks(&mut tree, 2, 8, ZeroRangeAllocation::Retain)?;
        assert_eq!(tree.extents().as_ptr(), storage);
        assert_eq!(
            tree.extents(),
            [Extent::uninitialized(start, length, physical)]
        );

        let mut partial = MutableExtentTree::from_extents(memory::copied_slice(&[run])?)?;
        pass.zero_covered_blocks(&mut partial, 5, 6, ZeroRangeAllocation::Retain)?;
        assert_eq!(
            partial.extents(),
            [
                run.subrange(4, 5)?,
                Extent::uninitialized(
                    LogicalBlock::from_u32(5),
                    ExtentLength::new(1)?,
                    BlockAddress::new(101),
                ),
                run.subrange(6, 7)?,
            ]
        );
        assert!(pass.mutation.cluster_deltas.is_empty());
        assert!(pass.mutation.block_bitmap_updates.is_empty());
        Ok(())
    }

    /// Retains an unwritten tail by one byte, by its exact end and by growing the reservation.
    ///
    /// # Errors
    /// Propagates fixture geometry, extent construction, allocation and retention errors.
    ///
    /// # Panics
    /// Fails if the run list changes or moves, or if cluster or bitmap changes are staged.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "storage identity and staged releases are assertions; constructing and retaining extents can fail"
    )]
    fn retaining_a_sparse_unwritten_tail_keeps_the_extent_storage() -> Result<()> {
        let geometry = super::super::allocation_range_tests::bigalloc_geometry()?;
        let mut transcript = StorageTranscript::new(
            crate::StorageTarget::Filesystem,
            DeviceLength::from_bytes(4095 * 1024),
        );
        let keys = FscryptKeySet::empty();
        let clusters = ClusterReferenceIndex::empty_fixture();
        let view = EpochReadView::recovery(
            OperationDevice::new(&mut transcript),
            geometry,
            &keys,
            Some(&clusters),
        );
        let mut crypto = TestCryptographicOperation;
        let mut pass = MutationResolvePass::begin(
            view,
            Ext4Timestamp::from_seconds(0),
            &mut crypto,
            crate::volume::trim::AllocationExclusions::unreserved(),
        );
        let expected = [
            Extent::initialized(
                LogicalBlock::from_u32(0),
                ExtentLength::new(1)?,
                BlockAddress::new(100),
            ),
            Extent::uninitialized(
                LogicalBlock::from_u32(4),
                ExtentLength::new(2)?,
                BlockAddress::new(200),
            ),
        ];
        let mut tree = MutableExtentTree::from_extents(memory::copied_slice(&expected)?)?;
        let storage = tree.extents().as_ptr();
        // The fixture has 1 KiB blocks in 4 KiB clusters. Keep the final block
        // by one byte, by its exact end, and by growing the reservation.
        for bound in [5121, 6144, 8192] {
            pass.retain_file_allocation(&mut tree, FileAllocationSize::from_bytes(bound))?;
            assert_eq!(tree.extents().as_ptr(), storage);
            assert_eq!(tree.extents(), expected);
        }
        assert!(pass.mutation.cluster_deltas.is_empty());
        assert!(pass.mutation.block_bitmap_updates.is_empty());
        Ok(())
    }
}
