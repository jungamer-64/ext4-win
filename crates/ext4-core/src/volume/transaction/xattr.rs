//! Extended-attribute mutation and storage staging.

use crate::disk::block::BlockAddress;
use crate::disk_format::acl::{AclKind, Ext4Access};
use crate::disk_format::extent::{BlockMapping, LogicalBlock, MutableExtentTree};
use crate::disk_format::inode::{
    Ext4Timestamp, FileDataPersistence, FileSize, Inode, InodeId, InodeKind, InodeStorage,
};
use crate::disk_format::superblock::XattrMutationSupport;
use crate::disk_format::xattr as xattr_storage;
use crate::disk_format::xattr::{InodeXattrSet, XattrName, XattrSet, XattrValue};
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use crate::volume::inode_record::{
    AttributeInodeRecord, InlinePayloadUpdate, LiveInodeRecord, RawInodeRecord, StagedInodeRecord,
};
use crate::volume::node::{NodeId, NodeMetadataSnapshot, NodeMetadataUpdate};
use crate::volume::view::EpochReadView;
use alloc::vec::Vec;

use super::*;

/// Whether this public edit requires replacing the physical attribute storage.
enum XattrEdit {
    /// A set or a successful removal must follow normal layout and binding.
    Store,
    /// A direct removal did not find its key in the fully resolved set.
    Missing,
}

/// Existing inode-body value references and external block checked before replacing storage.
struct PreviousXattrStorage {
    /// External attribute block currently named by the raw inode.
    block: Option<BlockAddress>,
    /// External value inodes named directly by the current body.
    inline: Vec<xattr_storage::AttributeValueReference>,
}

/// Returns an owned copy of a staged attribute block or reads it from the epoch.
/// # Errors
/// Copying a staged image can fail allocation. An epoch read can also fail block
/// address conversion or suspend for I/O.
pub(super) fn xattr_image(
    volume: &mut EpochReadView<'_, '_>,
    staged: &[BlockImage],
    block: BlockAddress,
) -> Result<Vec<u8>> {
    if let Some(bytes) = staged_xattr_bytes(staged, block) {
        return memory::copied_slice(bytes);
    }
    read_committed_xattr_image(volume, block)
}

/// Projects one result from a staged or committed xattr block without retaining a borrow.
/// # Errors
/// Propagates device reads, allocation, and any projection failure.
pub(super) fn with_xattr_image<T>(
    volume: &mut EpochReadView<'_, '_>,
    staged: &[BlockImage],
    block: BlockAddress,
    project: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<T> {
    if let Some(bytes) = staged_xattr_bytes(staged, block) {
        project(bytes)
    } else {
        project(&read_committed_xattr_image(volume, block)?)
    }
}

/// Borrows the latest staged image for one physical xattr block.
fn staged_xattr_bytes(staged: &[BlockImage], block: BlockAddress) -> Option<&[u8]> {
    staged
        .iter()
        .rev()
        .find(|image| image.block == block)
        .map(|image| image.bytes.as_slice())
}

/// Reads exactly one whole xattr block through the epoch's device view.
/// # Errors
/// Returns invalid offsets, allocation failure, or suspended storage reads.
fn read_committed_xattr_image(
    volume: &mut EpochReadView<'_, '_>,
    block: BlockAddress,
) -> Result<Vec<u8>> {
    let block_size = volume.superblock.block_size();
    let mut bytes = memory::repeated_vec(
        0_u8,
        usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?,
    )?;
    volume
        .device
        .read_metadata_exact_at(block_size.offset_of(block)?, &mut bytes)?;
    Ok(bytes)
}

impl MutationResolvePass<'_, '_, '_> {
    /// Checks layout capacity without allocating blocks, value inodes or staging writes.
    ///
    /// A positive result admits representation only; allocation and I/O can still fail when
    /// the caller subsequently stores the attribute in this mutation.
    /// # Errors
    /// Returns `false` if xattr mutation is disabled or the layout has no space. Loading
    /// the inode and attributes, inserting the prospective value and building the storage
    /// plan can otherwise fail. A fit is not a metadata mutation grant.
    pub fn xattr_fits(&mut self, node: NodeId, name: XattrName, value: XattrValue) -> Result<bool> {
        self.edit(|pass| {
            if matches!(
                pass.mutation.volume.superblock.xattr_mutation(),
                XattrMutationSupport::Disabled
            ) {
                return Ok(false);
            }
            let raw = pass.mutation.raw_inode_for_policy(node.inode())?;
            let mut set = pass.mutation.xattr_set_for_raw_inode(&raw)?;
            set.public_mut().insert(name, value)?;
            let width = usize::try_from(pass.mutation.volume.superblock.block_size().bytes())
                .map_err(|_| Error::ArithmeticOverflow)?;
            match xattr_storage::XattrStoragePlan::for_inode(
                &set,
                raw.inline_xattr_region()?.len(),
                width,
                pass.mutation.volume.superblock.attribute_value_storage(),
            ) {
                Ok(_) => Ok(true),
                Err(Error::NoSpace) => Ok(false),
                Err(error) => Err(error),
            }
        })
    }

    /// Sets or replaces one ext4 extended attribute.
    /// Access ACL values synchronize inode rwx; a header-only ACL removes either reserved ACL slot.
    ///
    /// # Errors
    /// Rejects disabled xattr mutation, denied metadata changes and incompatible ACLs.
    /// Reading, validating and storing the set can fail, as can updating permissions,
    /// allocation accounting and inode change time.
    pub fn set_xattr(
        &mut self,
        node: TransactionNode,
        name: XattrName,
        value: XattrValue,
    ) -> Result<()> {
        self.edit(|pass| {
            pass.mutation.update_xattrs(node, pass.now, |set| {
                if AclKind::of(&name).is_some() && AclKind::is_absent_value(&value) {
                    set.remove(&name)?;
                } else {
                    set.insert(name, value)?;
                }
                Ok(XattrEdit::Store)
            })
        })
    }

    /// Removes one ext4 extended attribute and returns its previous value if present.
    /// An absent name still goes through metadata validation and change-time staging.
    ///
    /// # Errors
    /// Propagates mutation policy and ACL errors, failures reading or storing attributes,
    /// allocation accounting errors and inode staging failures, even for an absent name.
    pub fn remove_xattr(
        &mut self,
        node: TransactionNode,
        name: &XattrName,
    ) -> Result<Option<XattrValue>> {
        self.edit(|pass| {
            let mut removed = None;
            pass.mutation.update_xattrs(node, pass.now, |set| {
                removed = set.remove(name)?;
                Ok(if removed.is_some() {
                    XattrEdit::Store
                } else {
                    XattrEdit::Missing
                })
            })?;
            Ok(removed)
        })
    }
}

impl MetadataMutation<'_, '_> {
    /// Establishes the child's access/default ACLs before its inode is published.
    /// # Errors
    /// Returns invalid parent policy, allocation or xattr serialization failures.
    pub(super) fn inherit_acl(
        &mut self,
        parent: &Inode,
        raw_inode: &mut LiveInodeRecord,
    ) -> Result<()> {
        let raw_parent = self.raw_inode_for_policy(parent.id())?;
        let parent_xattrs = self.xattr_set_for_raw_inode(&raw_parent)?;
        let Some(default) = AclKind::Default.read(parent_xattrs.public())? else {
            return Ok(());
        };
        // The decoded ACL owns its entries; the parent snapshots are no longer needed.
        drop(parent_xattrs);
        drop(raw_parent);
        let inode = raw_inode.parse()?;
        let directory_default = if inode.kind() == InodeKind::Directory {
            Some(default.try_clone()?)
        } else {
            None
        };
        let access = Ext4Access::inherit(inode.security(), Some(default))?;
        raw_inode.set_permissions(access.security().permissions())?;
        let mut set = self.xattr_set_for_raw_inode(raw_inode)?;
        if let Some(acl) = access.acl() {
            set.public_mut()
                .insert(AclKind::Access.name()?, acl.value()?)?;
        }
        if let Some(default) = directory_default {
            set.public_mut()
                .insert(AclKind::Default.name()?, default.value()?)?;
        }
        self.store_xattr_set(raw_inode, set, None)
    }

    /// Retires execution privileges within the transaction changing contents or ownership.
    /// The core has no authority that permits retaining setid or file capabilities.
    /// # Errors
    /// Returns inode, xattr, allocation-accounting, or serialization failures before commit.
    pub(super) fn retire_file_privileges(&mut self, raw_inode: &mut LiveInodeRecord) -> Result<()> {
        let inode = raw_inode.parse()?;
        let permissions = inode.security().permissions().without_file_privileges();
        if permissions != inode.security().permissions() {
            raw_inode.set_permissions(permissions)?;
        }
        let mut xattrs = self.xattr_set_for_raw_inode(raw_inode)?;
        let capability = xattrs
            .public()
            .entries()
            .find(|(name, _)| {
                name.namespace() == crate::XattrNamespace::Security && name.local() == b"capability"
            })
            .map(|(name, _)| name.try_clone())
            .transpose()?;
        if let Some(capability) = capability {
            xattrs.public_mut().remove(&capability)?;
            self.store_xattr_set(raw_inode, xattrs, None)?;
        }
        Ok(())
    }

    /// Builds the exact post-mutation metadata projection for one staged live inode.
    /// # Errors
    ///
    /// Returns an error when the staged inode is malformed.
    pub(super) fn node_metadata_snapshot(
        &self,
        raw_inode: &LiveInodeRecord,
    ) -> Result<NodeMetadataSnapshot> {
        let superblock = self.volume.superblock;
        Ok(NodeMetadataSnapshot::from_inode(
            &raw_inode.parse()?,
            superblock
                .has_internal_quotas()
                .then_some(superblock.block_size()),
        ))
    }

    /// Pairs the staged inode observation with its opaque attributes before commit.
    /// # Errors
    /// Returns malformed inode/xattr storage, backing-read or allocation failures.
    pub(super) fn node_metadata_update(
        &mut self,
        raw: &LiveInodeRecord,
    ) -> Result<NodeMetadataUpdate> {
        Ok(NodeMetadataUpdate::Live {
            metadata: self.node_metadata_snapshot(raw)?,
            xattrs: self.xattr_set_for_raw_inode(raw)?.into_public(),
        })
    }

    /// Stages the latest image for a mutated external xattr block.
    /// # Errors
    ///
    /// Returns an error when recording a new staged block image cannot allocate.
    fn stage_xattr_block(&mut self, block: BlockAddress, bytes: Vec<u8>) -> Result<()> {
        if let Some(image) = self
            .xattr_updates
            .iter_mut()
            .find(|image| image.block == block)
        {
            image.bytes = bytes;
        } else {
            self.xattr_updates.try_push(BlockImage { block, bytes })?;
        }
        Ok(())
    }

    /// Reads an external xattr block, preferring this transaction's staged image.
    /// # Errors
    ///
    /// Copying the staged bytes can fail allocation. Otherwise a committed read can fail
    /// allocation, address conversion or device I/O.
    pub(super) fn xattr_block_bytes(&mut self, block: BlockAddress) -> Result<Vec<u8>> {
        xattr_image(&mut self.volume, &self.xattr_updates, block)
    }

    /// Stages a complete distinct value inode; value sharing is never inferred from equal bytes.
    /// # Errors
    /// Rejects an empty or oversized external value. Inode or block allocation, payload range
    /// arithmetic, field encoding and write staging can also fail.
    fn create_attribute_value(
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
        let checksum = crate::disk::checksum::ext4_crc32c(
            self.volume.superblock.checksum_seed().as_u32(),
            value,
        );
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
            let block = self.allocate_extent_block(&tree, logical_block)?;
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
    fn release_attribute_value(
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
    pub(super) fn release_inline_attribute_values(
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
    fn attribute_record(&mut self, id: InodeId) -> Result<AttributeInodeRecord> {
        match self.inode_updates.find(id) {
            Some(StagedInodeRecord::Attribute(record)) => record.try_clone(),
            Some(_) => Err(Error::InvalidXattr),
            None => self.volume.read_raw_inode_record(id)?.into_attribute(),
        }
    }
    /// Reads a complete value through the transaction's inode, extent and payload overlays.
    /// # Errors
    /// Preserves metadata, physical allocation, checksum and suspended-I/O failures.
    fn read_attribute_value(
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
                    let payload = self.file_block_bytes(block)?;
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
    /// For enabled xattr mutation, resolves inline and external attributes, including
    /// value-inode references. With mutation disabled this view supplies an empty set.
    /// # Errors
    ///
    /// Rejects malformed attribute regions, pointers and conflicting entries. Block and
    /// value-inode reads, checksum validation and allocating the merged set can also fail.
    pub(super) fn xattr_set_for_raw_inode(
        &mut self,
        raw_inode: &LiveInodeRecord,
    ) -> Result<InodeXattrSet> {
        match self.volume.superblock.xattr_mutation() {
            XattrMutationSupport::Disabled => return Ok(InodeXattrSet::empty()),
            XattrMutationSupport::Enabled => {}
        }
        let inline = xattr_storage::parse_inline_xattrs(raw_inode.inline_xattr_region()?)?
            .resolve(|reference| self.read_attribute_value(reference))?;
        let Some(block) = raw_inode.xattr_block()? else {
            return Ok(inline);
        };
        if self.volume.superblock.attribute_value_storage()
            == xattr_storage::AttributeValueStorage::LocalOnly
            && let Some(bytes) = staged_xattr_bytes(&self.xattr_updates, block)
        {
            let parsed =
                xattr_storage::parse_external_xattr_block(bytes, block, &self.volume.superblock)?;
            if parsed.attribute_references().next().is_none() {
                // No value-inode reads are needed while this staged slice is borrowed.
                let external = parsed.resolve(|_| Err(Error::InvalidXattr))?;
                return xattr_storage::merge_xattr_sets(inline, external);
            }
        }
        let bytes = self.xattr_block_bytes(block)?;
        let external =
            xattr_storage::parse_external_xattr_block(&bytes, block, &self.volume.superblock)?
                .resolve(|reference| self.read_attribute_value(reference))?;
        drop(bytes);
        xattr_storage::merge_xattr_sets(inline, external)
    }

    /// Applies a mutation to an inode's complete xattr set.
    /// # Errors
    ///
    /// Returns an error when xattr mutation is disabled, the inode cannot be staged, the existing
    /// set is malformed, `update` fails, or the updated set cannot be stored.
    fn update_xattrs(
        &mut self,
        node: TransactionNode,
        now: Ext4Timestamp,
        update: impl FnOnce(&mut XattrSet) -> Result<XattrEdit>,
    ) -> Result<()> {
        self.require_xattr_mutation()?;
        let (edit, mut raw_inode) = self.edit_live_inode(node.inode())?;
        let inode = raw_inode.parse()?;
        let _metadata = inode.metadata_mutation()?;

        let mut set = self.xattr_set_for_raw_inode(&raw_inode)?;
        let change = update(set.public_mut())?;
        if let Some(acl) = AclKind::Access.read(set.public())? {
            if inode.kind() == InodeKind::Symlink {
                return Err(Error::InvalidAcl);
            }
            raw_inode.set_permissions(acl.mode(inode.security().permissions())?)?;
        }
        if AclKind::Default.read(set.public())?.is_some() && inode.kind() != InodeKind::Directory {
            return Err(Error::InvalidAcl);
        }
        if matches!(change, XattrEdit::Missing)
            && inode.kind() == InodeKind::File
            && !inode.protection().is_encrypted()
            && !inode.protection().is_verity()
            && matches!(inode.storage(), InodeStorage::Extents(_))
            && self.can_keep_large_values(&raw_inode, &set)?
        {
            drop(set);
            self.refresh_xattr_allocation_size(&mut raw_inode)?;
        } else {
            self.store_xattr_set(&mut raw_inode, set, None)?;
        }
        raw_inode.touch_metadata(now)?;
        self.inode_updates.finish_edit(edit, raw_inode.into())?;
        Ok(())
    }

    /// Recognizes an unchanged inode-body table consisting only of mandatory value-inode references.
    /// # Errors
    /// Propagates inode layout, attribute decoding and storage admission failures.
    fn can_keep_large_values(&self, raw: &LiveInodeRecord, set: &InodeXattrSet) -> Result<bool> {
        let values = self.volume.superblock.attribute_value_storage();
        if values != xattr_storage::AttributeValueStorage::Inodes
            || set.public().is_empty()
            || set.encryption_context().is_some()
            || raw.xattr_block()?.is_some()
        {
            return Ok(false);
        }
        let width = usize::try_from(self.volume.superblock.block_size().bytes())
            .map_err(|_| Error::ArithmeticOverflow)?;
        let body = raw.inline_xattr_region()?;
        let limit = width.max(body.len());
        if !set
            .public()
            .entries()
            .all(|(_, value)| value.bytes().len() > limit)
        {
            return Ok(false);
        }
        let parsed = xattr_storage::parse_inline_xattrs(body)?;
        if parsed.inline_data().is_some()
            || parsed.attribute_references().count() != set.public().entries().len()
            || !parsed
                .attribute_references()
                .all(|reference| reference.size > limit)
        {
            return Ok(false);
        }
        // Neither local placement can hold any of these values. The unchanged entry
        // headers already fit this body, so the first admissible plan must retain it.
        let _plan = xattr_storage::XattrStoragePlan::for_inode(set, body.len(), width, values)?;
        Ok(true)
    }

    /// Stores a complete xattr set using inline storage when possible and one
    /// external xattr block otherwise.
    /// # Errors
    ///
    /// Returns an error when inline storage cannot be cleared or written, external xattr references
    /// cannot be released, or the set cannot fit supported xattr storage.
    pub(super) fn store_xattr_set(
        &mut self,
        raw_inode: &mut LiveInodeRecord,
        mut set: InodeXattrSet,
        inline: Option<InlinePayloadUpdate>,
    ) -> Result<()> {
        let previous = Self::previous_xattr_storage(raw_inode)?;
        if set.is_empty() {
            let PreviousXattrStorage {
                block: old_block,
                inline: old_inline,
            } = previous;
            for reference in old_inline {
                self.release_attribute_value(reference)?;
            }
            raw_inode.clear_inline_xattr_region()?;
            if let Some(block) = old_block {
                self.release_xattr_block_ref(block)?;
            }
            raw_inode.set_xattr_block(None)?;
            return self.refresh_xattr_allocation_size(raw_inode);
        }
        let block_size = self.volume.superblock.block_size();
        let width = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        let values = self.volume.superblock.attribute_value_storage();
        let body_capacity = raw_inode.writable_inline_xattr_region()?.len();
        let plan =
            match xattr_storage::XattrStoragePlan::for_inode(&set, body_capacity, width, values) {
                Ok(plan) => plan,
                Err(Error::NoSpace) if inline.is_none() => {
                    self.convert_inline_for_xattr_growth(raw_inode, &mut set)?;
                    xattr_storage::XattrStoragePlan::for_inode(&set, body_capacity, width, values)?
                }
                Err(error) => return Err(error),
            };
        self.apply_xattr_storage_plan(raw_inode, previous, plan, inline)?;
        drop(set);
        self.refresh_xattr_allocation_size(raw_inode)
    }

    /// Applies the admitted inline file layout, including a zero-length private tail.
    /// The caller releases the borrowed set before refreshing the allocation charge.
    /// # Errors
    /// Propagates existing reference, allocation, and encoding failures.
    pub(super) fn apply_planned_inline_file_xattrs(
        &mut self,
        raw_inode: &mut LiveInodeRecord,
        plan: xattr_storage::XattrStoragePlan<'_>,
        inline: InlinePayloadUpdate,
    ) -> Result<()> {
        let previous = Self::previous_xattr_storage(raw_inode)?;
        self.apply_xattr_storage_plan(raw_inode, previous, plan, Some(inline))
    }

    /// Validates and collects the references released after an xattr layout is bound.
    /// # Errors
    /// Returns invalid inode storage, malformed attribute, or allocation failures.
    fn previous_xattr_storage(raw_inode: &LiveInodeRecord) -> Result<PreviousXattrStorage> {
        let old_block = raw_inode.xattr_block()?;
        let mut old_inline = Vec::new();
        for reference in xattr_storage::parse_inline_xattrs(raw_inode.inline_xattr_region()?)?
            .attribute_references()
        {
            old_inline.try_push(reference)?;
        }
        Ok(PreviousXattrStorage {
            block: old_block,
            inline: old_inline,
        })
    }

    /// Binds a layout and replaces its storage without refreshing the allocation charge.
    /// # Errors
    /// Returns allocation, reference, encoding, or inode storage failures.
    fn apply_xattr_storage_plan(
        &mut self,
        raw_inode: &mut LiveInodeRecord,
        previous: PreviousXattrStorage,
        plan: xattr_storage::XattrStoragePlan<'_>,
        inline: Option<InlinePayloadUpdate>,
    ) -> Result<()> {
        let PreviousXattrStorage {
            block: old_block,
            inline: old_inline,
        } = previous;
        let bound = plan.bind(|value| self.create_attribute_value(value))?;
        for reference in old_inline {
            self.release_attribute_value(reference)?;
        }
        match bound.placement() {
            xattr_storage::XattrValuePlacement::InInode => {
                let bytes = bound.inline_bytes()?;
                match inline {
                    Some(update) => raw_inode.replace_inline_payload(update, &bytes)?,
                    None => memory::copy_exact(raw_inode.writable_inline_xattr_region()?, &bytes)?,
                }
                if let Some(block) = old_block {
                    self.release_xattr_block_ref(block)?;
                }
                raw_inode.set_xattr_block(None)?;
            }
            xattr_storage::XattrValuePlacement::ExternalBlock => {
                let block = if let Some(block) = old_block {
                    let bytes = self.xattr_block_bytes(block)?;
                    let refcount = xattr_storage::external_xattr_refcount(&bytes)?;
                    if refcount == 1 {
                        let mut references = Vec::new();
                        for reference in xattr_storage::parse_external_xattr_block(
                            &bytes,
                            block,
                            &self.volume.superblock,
                        )?
                        .attribute_references()
                        {
                            references.try_push(reference)?;
                        }
                        for reference in references {
                            self.release_attribute_value(reference)?;
                        }
                        block
                    } else {
                        let next = self.allocate_cluster()?;
                        self.release_cluster_reference(block)?;
                        self.decrement_xattr_block_ref(block, bytes, refcount)?;
                        next
                    }
                } else {
                    self.allocate_cluster()?
                };
                let bytes = bound.external_bytes(block, &self.volume.superblock)?;
                self.stage_xattr_block(block, bytes)?;
                raw_inode.clear_inline_xattr_region()?;
                raw_inode.set_xattr_block(Some(block))?;
            }
        }
        Ok(())
    }

    /// Recounts all storage owned by the inode after replacing its xattrs.
    /// # Errors
    /// Propagates inode decoding, extent lookup, and allocation size failures.
    pub(super) fn refresh_xattr_allocation_size(
        &mut self,
        raw_inode: &mut LiveInodeRecord,
    ) -> Result<()> {
        let inode = raw_inode.parse()?;
        match inode.storage() {
            InodeStorage::Extents(_) => {
                let tree = self.mutable_extent_tree(&inode)?;
                self.set_inode_allocation_size(raw_inode, Some(&tree))
            }
            InodeStorage::FastSymlink(_) | InodeStorage::InlineData(_) => {
                self.set_inode_allocation_size(raw_inode, None)
            }
            InodeStorage::UnsupportedBlockMap => Err(Error::UnsupportedBlockMap),
        }
    }

    /// Releases a cluster reference for this inode. A shared block gets a staged count
    /// update; only the last owner releases its referenced value inodes.
    /// # Errors
    ///
    /// Propagates block reads, decoding and reference-count failures. Retaining and
    /// releasing value references, updating the shared block or releasing its cluster can
    /// also fail.
    pub(super) fn release_xattr_block_ref(&mut self, block: BlockAddress) -> Result<()> {
        let bytes = self.xattr_block_bytes(block)?;
        let parsed =
            xattr_storage::parse_external_xattr_block(&bytes, block, &self.volume.superblock)?;
        let refcount = xattr_storage::external_xattr_refcount(&bytes)?;
        let mut references = Vec::new();
        if refcount == 1 {
            for reference in parsed.attribute_references() {
                references.try_push(reference)?;
            }
        }
        if refcount > 1 {
            self.release_cluster_reference(block)?;
            self.decrement_xattr_block_ref(block, bytes, refcount)
        } else {
            // The collected value references do not borrow the retiring block.
            drop(parsed);
            drop(bytes);
            self.release_cluster_reference(block)?;
            for reference in references {
                self.release_attribute_value(reference)?;
            }
            Ok(())
        }
    }

    /// Decrements a shared external xattr block refcount.
    /// # Errors
    ///
    /// Returns an error when the current refcount is zero or the updated refcount checksum cannot be
    /// written.
    fn decrement_xattr_block_ref(
        &mut self,
        block: BlockAddress,
        mut bytes: Vec<u8>,
        refcount: u32,
    ) -> Result<()> {
        let updated = refcount.checked_sub(1).ok_or(Error::InvalidXattr)?;
        xattr_storage::set_external_xattr_refcount(
            &mut bytes,
            block,
            &self.volume.superblock,
            updated,
        )?;
        self.stage_xattr_block(block, bytes)?;
        Ok(())
    }
}
