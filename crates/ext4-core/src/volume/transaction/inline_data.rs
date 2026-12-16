//! Inode-body payload mutation and atomic publication of extent conversions.
use super::*;
use crate::disk_format::inode::InodeInlineData;

use crate::disk_format::dir::{
    DirectoryBlock, DirectoryChecksum, DirectoryEntry as RawDirectoryEntry, DirectoryEntryEncoding,
};
use crate::disk_format::extent::{LogicalBlock, MutableExtentTree};
use crate::disk_format::inode::{
    DirectorySize, FileDataPersistence, FileSize, Inode, InodeId, InodeStorage,
};
use crate::disk_format::xattr as xattr_storage;
use crate::disk_format::xattr::{InodeXattrSet, XattrValue};
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use crate::volume::inode_record::{InlinePayloadUpdate, LiveInodeRecord};
use alloc::vec::Vec;

impl MetadataMutation<'_, '_> {
    /// Attempts inline storage for a new file. A disabled feature, encryption,
    /// zero-on-deallocation policy or insufficient xattr space leaves storage unchanged.
    /// # Errors
    /// Propagates inode and xattr parsing, serialization, storage and charge update failures.
    /// `NoSpace` while fitting the initial xattr body is a successful fallback.
    pub(super) fn initialize_inline_file(&mut self, raw: &mut LiveInodeRecord) -> Result<()> {
        if !self.volume.superblock.supports_inline_data()
            || raw.parse()?.protection().is_encrypted()
            || raw.parse()?.flags().zero_on_deallocation()
        {
            return Ok(());
        }
        let mut set = self.xattr_set_for_raw_inode(raw)?;
        let initially_empty = set.is_empty();
        set.set_inline_data(XattrValue::new(&[])?);
        let body = match xattr_storage::serialize_inline_xattrs(
            &set,
            raw.writable_inline_xattr_region()?.len(),
        ) {
            Ok(body) => body,
            Err(Error::NoSpace) => return Ok(()),
            Err(error) => return Err(error),
        };
        // Only a fresh empty body has no previous storage to validate or release.
        let marker_only = initially_empty
            && raw.xattr_block().is_ok_and(|block| block.is_none())
            && raw
                .inline_xattr_region()
                .is_ok_and(|region| region.iter().all(|byte| *byte == 0));
        raw.initialize_inline_storage()?;
        memory::copy_exact(raw.writable_inline_xattr_region()?, &body)?;
        if marker_only {
            raw.set_xattr_block(None)?;
            drop(set);
            drop(body);
            self.refresh_xattr_allocation_size(raw)
        } else {
            self.store_xattr_set(raw, set, None)
        }
    }
    /// Edits the two inline directory regions without allowing a record to span them.
    /// Returns `None` without updating the inode for non-inline storage, insufficient tail
    /// capacity or an edit that reports `NoSpace`. The caller can use ordinary blocks.
    /// # Errors
    /// Propagates inode and xattr errors, record decoding, allocation and other edit errors.
    /// Encoding the new size and storing the edited regions can also fail.
    pub(super) fn edit_inline_directory<T>(
        &mut self,
        raw: &mut LiveInodeRecord,
        edit: impl FnOnce(&mut InodeId, &mut DirectoryBlock, &mut DirectoryBlock) -> Result<T>,
    ) -> Result<Option<T>> {
        let inode = raw.parse()?;
        let InodeStorage::InlineData(InodeInlineData::Directory {
            parent,
            first,
            second,
        }) = inode.storage()
        else {
            return Ok(None);
        };
        let mut set = self.xattr_set_for_raw_inode(raw)?;
        let capacity = match xattr_storage::inline_data_capacity(
            &set,
            raw.writable_inline_xattr_region()?.len(),
            self.volume.superblock.attribute_value_storage(),
        ) {
            Ok(capacity) => capacity,
            Err(Error::NoSpace) => return Ok(None),
            Err(error) => return Err(error),
        };
        let capacity = if capacity < 8 { 0 } else { capacity };
        if capacity < second.len() {
            return Ok(None);
        }
        // The parsed inode still supplies the old tail; its private slot is already counted.
        set.remove_inline_data();
        let mut parent = *parent;
        let mut first = DirectoryBlock::new(
            memory::copied_slice(first)?,
            DirectoryChecksum::None,
            DirectoryEntryEncoding::Standard,
        );
        let mut second = if capacity == 0 {
            DirectoryBlock::new(
                Vec::new(),
                DirectoryChecksum::None,
                DirectoryEntryEncoding::Standard,
            )
        } else {
            DirectoryBlock::from_entries(
                capacity,
                DirectoryChecksum::None,
                &RawDirectoryEntry::parse_all(second, DirectoryEntryEncoding::Standard)?,
                DirectoryEntryEncoding::Standard,
            )?
        };
        drop(inode);
        let result = match edit(&mut parent, &mut first, &mut second) {
            Ok(result) => result,
            Err(Error::NoSpace) => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut prefix = [0; 60];
        memory::copy_exact(
            prefix.get_mut(..4).ok_or(Error::DeviceRange)?,
            &parent.as_u32().to_le_bytes(),
        )?;
        memory::copy_exact(
            prefix.get_mut(4..).ok_or(Error::DeviceRange)?,
            first.bytes(),
        )?;
        let second_len = second.bytes().len();
        set.set_inline_data(XattrValue::from_owned(second.into_bytes())?);

        let length = 60_usize
            .checked_add(second_len)
            .ok_or(Error::ArithmeticOverflow)?;
        let size = self
            .volume
            .superblock
            .inode_data_encoding()
            .encode_directory_size(DirectorySize::from_bytes(
                u64::try_from(length).map_err(|_| Error::ArithmeticOverflow)?,
            ))?;
        self.store_xattr_set(raw, set, Some(InlinePayloadUpdate::new(prefix, size)))?;
        Ok(Some(result))
    }
    /// Converts complete inode-body storage into ordinary journaled extent metadata.
    /// All payload writes and allocation changes remain private until the enclosing commit.
    /// # Errors
    /// Propagates inode parsing errors and failures converting the same parsed payload.
    /// A non-inline inode needs no conversion.
    pub(super) fn convert_inline_data(
        &mut self,
        raw: &mut LiveInodeRecord,
        set: &mut InodeXattrSet,
    ) -> Result<()> {
        let inode = raw.parse()?;
        self.convert_parsed_inline_data(raw, set, &inode)
    }

    /// Converts the current inode, including staged mode edits, before retrying xattr layout.
    /// # Errors
    /// Preserves no-space for non-inline records and propagates parse or conversion failures.
    pub(super) fn convert_inline_for_xattr_growth(
        &mut self,
        raw: &mut LiveInodeRecord,
        set: &mut InodeXattrSet,
    ) -> Result<()> {
        let inode = raw.parse()?;
        if !inode.flags().has_inline_data() {
            return Err(Error::NoSpace);
        }
        self.convert_parsed_inline_data(raw, set, &inode)
    }

    /// Converts the inline payload parsed from this same, still unmodified raw record.
    /// # Errors
    /// Propagates file-block allocation and ordered write staging errors, or failures
    /// repacking and staging directory blocks. Encoding the new size and installing the
    /// extent tree can also fail.
    fn convert_parsed_inline_data(
        &mut self,
        raw: &mut LiveInodeRecord,
        set: &mut InodeXattrSet,
        inode: &Inode,
    ) -> Result<()> {
        let InodeStorage::InlineData(data) = inode.storage() else {
            return Ok(());
        };
        // The parsed inode owns the payload; only the other xattr slots reach the new layout.
        set.remove_inline_data();
        let block_size = self.volume.superblock.block_size();
        let width = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        let context = self.volume.extent_tree_context(inode);
        let mut tree = MutableExtentTree::from_extents(Vec::new())?;
        let new_size = match data {
            InodeInlineData::File(payload) => {
                let may_fill_initializer = inode.data_persistence() == FileDataPersistence::Ordered
                    && !inode.protection().is_encrypted()
                    && self.volume.superblock.blocks_per_cluster().as_u32() == 1;
                #[expect(
                    clippy::disallowed_methods,
                    reason = "width comes from validated BlockSize and is at least 1024 bytes"
                )]
                let chunks = payload.chunks(width);
                for (index, chunk) in chunks.enumerate() {
                    let logical = LogicalBlock::try_from(
                        u64::try_from(index).map_err(|_| Error::ArithmeticOverflow)?,
                    )?;
                    // Chunks visit each logical block of the new tree exactly once.
                    let initializer = may_fill_initializer.then_some(self.file_writes.len());
                    let physical = self.allocate_extent_block(&tree, logical)?;
                    tree.insert_or_extend_initialized(logical, physical)?;
                    if let Some(initializer) = initializer
                        && self.fill_fresh_ordered_initializer(
                            initializer,
                            physical,
                            0..chunk.len(),
                            chunk,
                        )?
                    {
                        continue;
                    }
                    let mut bytes = memory::repeated_vec(0, width)?;
                    memory::copy_exact(
                        bytes.get_mut(..chunk.len()).ok_or(Error::DeviceRange)?,
                        chunk,
                    )?;
                    self.stage_file_write(
                        FileDataPersistence::Ordered,
                        RangeWrite {
                            offset: block_size.offset_of(physical)?,
                            bytes,
                        },
                    )?;
                }
                self.volume
                    .superblock
                    .inode_data_encoding()
                    .encode_file_size(inode.size())?
            }
            InodeInlineData::Directory { .. } => {
                let entries = data.directory_entries(inode.id())?;
                let checksum = self.volume.directory_checksum(inode);
                let mut next = 0_u64;
                let mut block =
                    DirectoryBlock::empty(width, checksum, DirectoryEntryEncoding::Standard)?;
                block.initialize_free_space()?;
                for entry in entries {
                    if !block.insert(&entry)? {
                        self.append_inline_directory_block(&mut tree, next, block)?;
                        next = next.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                        block = DirectoryBlock::empty(
                            width,
                            checksum,
                            DirectoryEntryEncoding::Standard,
                        )?;
                        block.initialize_free_space()?;
                        if !block.insert(&entry)? {
                            return Err(Error::InvalidDirectoryEntry);
                        }
                    }
                }
                self.append_inline_directory_block(&mut tree, next, block)?;
                let size = next
                    .checked_add(1)
                    .and_then(|count| count.checked_mul(u64::from(block_size.bytes())))
                    .ok_or(Error::ArithmeticOverflow)?;
                self.volume
                    .superblock
                    .inode_data_encoding()
                    .encode_directory_size(DirectorySize::from_bytes(size))?
            }
        };
        // Establish a complete extent representation before any subsequent parser observes it.
        let empty = MutableExtentTree::from_extents(Vec::new())?.serialize(block_size, context)?;
        raw.replace_inline_storage(empty.inode_root())?;
        raw.set_encoded_size(new_size)?;
        self.stage_extent_tree(raw, tree)
    }
    /// Stages one converted directory block with its distinct metadata persistence semantics.
    /// # Errors
    /// Propagates allocation, extent or staging failure.
    fn append_inline_directory_block(
        &mut self,
        tree: &mut MutableExtentTree,
        index: u64,
        block: DirectoryBlock,
    ) -> Result<()> {
        let logical = LogicalBlock::try_from(index)?;
        let physical = self.allocate_extent_block(tree, logical)?;
        tree.insert_or_extend_initialized(logical, physical)?;
        self.directory_updates.try_push(BlockImage {
            block: physical,
            bytes: block.into_bytes(),
        })
    }
    /// Attempts to retain complete file bytes in inode-body storage.
    /// Returns `false` without changing the raw inode if the payload exceeds the available
    /// space or the xattr plan does not fit. The caller can then convert to extents.
    /// # Errors
    /// Propagates xattr decoding, length, allocation and encoding errors. Applying the
    /// chosen layout and refreshing allocation accounting can also fail.
    pub(super) fn store_inline_file(
        &mut self,
        raw: &mut LiveInodeRecord,
        payload: &[u8],
    ) -> Result<bool> {
        let mut set = self.xattr_set_for_raw_inode(raw)?;
        let capacity = raw.writable_inline_xattr_region()?.len();
        if payload.len()
            > 60_usize
                .checked_add(capacity)
                .ok_or(Error::ArithmeticOverflow)?
        {
            return Ok(false);
        }
        let tail = payload.get(60..).unwrap_or_default();
        set.replace_inline_data_bytes(tail)?;
        let plan = match xattr_storage::XattrStoragePlan::for_inode(
            &set,
            capacity,
            usize::try_from(self.volume.superblock.block_size().bytes())
                .map_err(|_| Error::ArithmeticOverflow)?,
            self.volume.superblock.attribute_value_storage(),
        ) {
            // Even an empty tail has a private system.data entry in this admitted layout.
            Ok(plan) => plan,
            Err(Error::NoSpace) => return Ok(false),
            Err(error) => return Err(error),
        };
        let mut prefix = [0; 60];
        let count = core::cmp::min(prefix.len(), payload.len());
        memory::copy_exact(
            prefix.get_mut(..count).ok_or(Error::DeviceRange)?,
            payload.get(..count).ok_or(Error::DeviceRange)?,
        )?;
        let size = self
            .volume
            .superblock
            .inode_data_encoding()
            .encode_file_size(FileSize::from_bytes(
                u64::try_from(payload.len()).map_err(|_| Error::ArithmeticOverflow)?,
            ))?;
        let update = InlinePayloadUpdate::new(prefix, size);
        self.apply_planned_inline_file_xattrs(raw, plan, update)?;
        drop(set);
        self.refresh_xattr_allocation_size(raw)?;
        Ok(true)
    }
    /// Preserves all inline bytes before an operation requiring extent allocation.
    /// # Errors
    /// Propagates allocation, xattr and conversion failures.
    pub(super) fn require_extent_storage(&mut self, raw: &mut LiveInodeRecord) -> Result<()> {
        let inode = raw.parse()?;
        self.require_extent_storage_from_unchanged_parse(raw, inode)
    }

    /// Converts using the caller's owned parse of this exact raw inode.
    /// The raw inode must not have changed since that parse.
    /// # Errors
    /// Propagates xattr resolution, extent conversion and xattr storage failures.
    pub(super) fn require_extent_storage_from_unchanged_parse(
        &mut self,
        raw: &mut LiveInodeRecord,
        inode: Inode,
    ) -> Result<()> {
        if !inode.flags().has_inline_data() {
            return Ok(());
        }
        // Resolving the xattrs only borrows raw; the validated payload is still current.
        let mut set = self.xattr_set_for_raw_inode(raw)?;
        self.convert_parsed_inline_data(raw, &mut set, &inode)?;
        drop(inode);
        self.store_xattr_set(raw, set, None)
    }
}
