//! Allocation, validation and reference release of out-of-line value inodes.

use alloc::borrow::Cow;

use super::*;

impl MetadataMutation<'_, '_> {
    /// Stages a complete distinct value inode; value sharing is never inferred from equal bytes.
    /// # Errors
    /// Rejects an empty or oversized external value. Inode or block allocation, payload range
    /// arithmetic, field encoding and write staging can also fail.
    pub(super) fn create_attribute_value(
        &mut self,
        value: &[u8],
    ) -> Result<xattr_storage::AttributeValueLocation> {
        if value.is_empty() || value.len() > XattrValue::MAX_BYTES {
            return Err(Error::InvalidXattr);
        }
        let block_size = self.volume.superblock.block_size();
        let width = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        let size = FileSize::from_bytes(
            u64::try_from(value.len()).map_err(|_| Error::ArithmeticOverflow)?,
        );
        let checksum =
            ext4_checksum::crc32c(self.volume.superblock.checksum_seed().as_u32(), value);
        let mut raw = self.allocate_inode()?.initialize_attribute_value(
            size,
            checksum,
            block_size,
            self.volume.superblock.inode_timestamp_encoding(),
        )?;
        let mut tree = MutableExtentTree::from_extents(Vec::new())?;
        let may_fill_initializer = self.volume.superblock.blocks_per_cluster().as_u32() == 1;
        let mut start = 0_usize;
        let mut logical = 0_u64;
        while start < value.len() {
            let end = core::cmp::min(
                value.len(),
                start.checked_add(width).ok_or(Error::ArithmeticOverflow)?,
            );
            let logical_block = LogicalBlock::try_from(logical)?;
            // The fresh tree visits each logical block once. In a single-block
            // cluster, its initializer can carry the final payload and zero tail.
            let initializer = may_fill_initializer.then_some(self.file_writes.len());
            let upcoming = value
                .len()
                .checked_sub(start)
                .ok_or(Error::ArithmeticOverflow)?
                .div_ceil(width);
            let upcoming = u64::try_from(upcoming).map_err(|_| Error::ArithmeticOverflow)?;
            let block = self.allocate_extent_block(&tree, logical_block, upcoming)?;
            tree.insert_or_extend_initialized(logical_block, block)?;
            let count = end.checked_sub(start).ok_or(Error::ArithmeticOverflow)?;
            let payload = value.get(start..end).ok_or(Error::DeviceRange)?;
            let filled = if let Some(initializer) = initializer {
                self.fill_fresh_ordered_initializer(initializer, block, 0..count, payload)?
            } else {
                false
            };
            if !filled {
                let mut bytes = memory::repeated_vec(0, width)?;
                memory::copy_exact(bytes.get_mut(..count).ok_or(Error::DeviceRange)?, payload)?;
                self.stage_file_write(
                    FileDataPersistence::Ordered,
                    RangeWrite {
                        offset: block_size.offset_of(block)?,
                        bytes,
                    },
                )?;
            }
            start = end;
            logical = logical.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        }
        self.stage_extent_tree(&mut raw, tree)?;
        let location = xattr_storage::AttributeValueLocation {
            inode: raw.id(),
            size: value.len(),
            checksum,
        };
        self.inode_updates.update_attribute(raw)?;
        Ok(location)
    }
    /// Releases one physical entry reference, reclaiming storage only on the final reference.
    /// # Errors
    /// Rejects malformed header/reference relations and allocation-accounting failures.
    pub(super) fn release_attribute_value(
        &mut self,
        reference: xattr_storage::AttributeValueReference,
    ) -> Result<()> {
        let mut raw = self.attribute_record(reference.inode)?;
        let header = raw.parse()?;
        if header.data().size().to_usize()? != reference.size {
            return Err(Error::InvalidXattr);
        }
        reference.verify_checksum(header.value_checksum())?;
        if let Some(remaining) = core::num::NonZeroU64::new(
            header
                .references()
                .checked_sub(1)
                .ok_or(Error::InvalidXattr)?,
        ) {
            raw.set_references(remaining)?;
            return self.inode_updates.update_attribute(raw);
        }
        let data = header.data();
        let InodeStorage::Extents(root) = data.storage() else {
            return Err(Error::InvalidXattr);
        };
        let block_size = self.volume.superblock.block_size();
        let context = crate::volume::orphan::extent_context(self.volume.superblock, data);
        let mut source = TransactionExtentSource {
            device: &mut self.volume.device,
            staged: &self.extent_updates,
            block_size,
        };
        let tree = MutableExtentTree::load_inode_tree(root, block_size, &mut source, context)?;
        for extent in tree.extents().iter().copied() {
            self.free_extent(extent, 0)?;
        }
        for block in tree.metadata_blocks().iter().copied() {
            self.release_cluster_reference(block)?;
        }
        if ExtentInodeRecord::xattr_block(&raw)?.is_some() {
            return Err(Error::InvalidXattr);
        }
        self.free_inode(raw.id())?;
        self.inode_updates
            .retire_attribute(raw.retire(block_size, self.volume.superblock.inode_count())?)
    }
    /// Releases inode-body value entries; shared external-block entries have separate ownership.
    /// # Errors
    /// Propagates structural, reference-count and storage-release failures.
    pub(in crate::volume::transaction) fn release_inline_attribute_values(
        &mut self,
        raw: &RawInodeRecord<Vec<u8>>,
    ) -> Result<()> {
        let mut references = Vec::new();
        for reference in
            xattr_storage::parse_inline_xattrs(raw.inline_xattr_region()?)?.attribute_references()
        {
            references.try_push(reference)?;
        }
        for reference in references {
            self.release_attribute_value(reference)?;
        }
        Ok(())
    }
    /// Acquires only attribute-value record ownership; namespace staging cannot alias it.
    /// # Errors
    /// Rejects another staged role or malformed/unallocated backing data.
    pub(super) fn attribute_record(&mut self, id: InodeId) -> Result<AttributeInodeRecord> {
        match self.inode_updates.find(id) {
            Some(StagedInodeRecord::Attribute(record)) => record.try_clone(),
            Some(_) => Err(Error::InvalidXattr),
            None => self.volume.read_raw_inode_record(id)?.into_attribute(),
        }
    }
    /// Reads a complete value through the transaction's inode, extent and payload overlays.
    /// # Errors
    /// Preserves metadata, physical allocation, checksum and suspended-I/O failures.
    pub(super) fn read_attribute_value(
        &mut self,
        reference: xattr_storage::AttributeValueReference,
    ) -> Result<XattrValue> {
        let (header, staged) = match self.inode_updates.find(reference.inode) {
            Some(StagedInodeRecord::Attribute(record)) => (record.parse()?, true),
            Some(_) => return Err(Error::InvalidXattr),
            None => (
                self.volume
                    .read_raw_inode_record(reference.inode)?
                    .attribute_header()?,
                false,
            ),
        };
        let data = header.data();
        if data.size().to_usize()? != reference.size {
            return Err(Error::InvalidXattr);
        }
        let InodeStorage::Extents(root) = data.storage() else {
            return Err(Error::InvalidXattr);
        };
        let block_size = self.volume.superblock.block_size();
        let context = crate::volume::orphan::extent_context(self.volume.superblock, data);
        let mut source = TransactionExtentSource {
            device: &mut self.volume.device,
            staged: &self.extent_updates,
            block_size,
        };
        let tree = MutableExtentTree::load_inode_tree(root, block_size, &mut source, context)?;
        let width = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        let mut bytes = memory::repeated_vec(0, reference.size)?;
        let mut start = 0_usize;
        let mut logical = 0_u64;
        while start < bytes.len() {
            let end = core::cmp::min(
                bytes.len(),
                start.checked_add(width).ok_or(Error::ArithmeticOverflow)?,
            );
            if let BlockMapping::Physical(block) =
                tree.map_logical(LogicalBlock::try_from(logical)?)
            {
                if end.checked_sub(start) == Some(width) {
                    self.read_file_block_into(
                        block,
                        bytes.get_mut(start..end).ok_or(Error::DeviceRange)?,
                    )?;
                } else if !staged
                    || !self.copy_staged_file_block_prefix(
                        block,
                        bytes.get_mut(start..end).ok_or(Error::DeviceRange)?,
                    )?
                {
                    let payload = if staged {
                        Cow::Owned(self.file_block_bytes(block)?)
                    } else {
                        self.inspect_committed_file_block(block)?
                    };
                    let count = end.checked_sub(start).ok_or(Error::ArithmeticOverflow)?;
                    memory::copy_exact(
                        bytes.get_mut(start..end).ok_or(Error::DeviceRange)?,
                        payload.get(..count).ok_or(Error::DeviceRange)?,
                    )?;
                }
            }
            start = end;
            logical = logical.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        }
        reference.admit_value(
            &header,
            bytes,
            self.volume.superblock.checksum_seed().as_u32(),
        )
    }
}
