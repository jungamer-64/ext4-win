//! Extended-attribute mutation and storage staging.

use crate::disk::block::BlockAddress;
use crate::disk_format::acl::{AclKind, Ext4Access, PosixAcl};
use crate::disk_format::extent::{BlockMapping, LogicalBlock, MutableExtentTree};
use crate::disk_format::inode::{
    Ext4Timestamp, FileDataPersistence, FileSize, Inode, InodeId, InodeKind, InodeStorage,
};
use crate::disk_format::superblock::XattrMutationSupport;
use crate::disk_format::xattr as xattr_storage;
use crate::disk_format::xattr::{InodeXattrSet, XattrName, XattrNamespace, XattrSet, XattrValue};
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
mod value_inode;

/// Whether this public edit requires replacing the physical attribute storage.
enum XattrEdit {
    /// A set or a successful removal must follow normal layout and binding.
    Store,
    /// A direct removal did not find its key in the fully resolved set.
    Missing,
    /// Inode mode bits hold this entire access policy, so no ACL slot is stored for it.
    StoreMode(PosixAcl),
}

/// How admitted inode-body bytes reach the working inode.
enum XattrBodyWrite {
    /// Preserve the independently encoded body before copying it.
    Buffered,
    /// Publish an inline payload change with its encoded attribute body.
    Payload(InlinePayloadUpdate),
    /// Permit a checked local User plan to fill an already staged private working inode.
    StagedUser {
        /// The already checked predecessor has no backing, and the new set still fits its body.
        checked_unbacked: bool,
    },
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
    staged: &StagedBlocks,
    block: BlockAddress,
) -> Result<Vec<u8>> {
    if let Some(bytes) = staged.get(block) {
        return memory::copied_slice(bytes);
    }
    read_committed_xattr_image(volume, block)
}

/// Projects one result from a staged or committed xattr block without retaining a borrow.
/// # Errors
/// Propagates device reads, allocation, and any projection failure.
pub(super) fn with_xattr_image<T>(
    volume: &mut EpochReadView<'_, '_>,
    staged: &StagedBlocks,
    block: BlockAddress,
    project: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<T> {
    if let Some(bytes) = staged.get(block) {
        project(bytes)
    } else {
        project(&read_committed_xattr_image(volume, block)?)
    }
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
            match xattr_storage::XattrLayout::for_inode(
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
    /// Access ACL values synchronize inode rwx. An access ACL without a mask is exactly those
    /// bits and leaves no stored slot. A header-only ACL removes either reserved slot.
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
            let user_store = name.namespace() == XattrNamespace::User;
            pass.mutation
                .update_xattrs(node, pass.now, user_store, None, |set| {
                    let kind = AclKind::of(&name);
                    if kind.is_some() && AclKind::is_absent_value(&value) {
                        set.remove(&name)?;
                        return Ok(XattrEdit::Store);
                    }
                    if kind == Some(AclKind::Access) {
                        let acl = PosixAcl::parse(value.bytes())?;
                        if acl.mask().is_none() {
                            set.remove(&name)?;
                            return Ok(XattrEdit::StoreMode(acl));
                        }
                    }
                    set.insert(name, value)?;
                    Ok(XattrEdit::Store)
                })
        })
    }

    /// Sets an attribute whose exact value many inodes repeat. If it needs external storage and
    /// `donor` already holds the same external table, both inodes reference one block.
    ///
    /// The donor is advice. A missing, retired, malformed, unequal or fully referenced donor
    /// leaves this inode with its own block.
    /// # Errors
    /// Fails like `set_xattr`. Reading the donor can suspend or fail the storage request.
    pub fn set_repeated_xattr(
        &mut self,
        node: TransactionNode,
        name: XattrName,
        value: XattrValue,
        donor: Option<NodeId>,
        space: AttributeSpace,
    ) -> Result<()> {
        if AclKind::of(&name).is_some() {
            return self.set_xattr(node, name, value);
        }
        self.edit(|pass| {
            pass.mutation.attribute_space = space;
            let stored = pass.mutation.update_xattrs(
                node,
                pass.now,
                false,
                donor.map(|donor| donor.inode()),
                |set| {
                    set.insert(name, value)?;
                    Ok(XattrEdit::Store)
                },
            );
            pass.mutation.attribute_space = AttributeSpace::Available;
            stored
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
            pass.mutation
                .update_xattrs(node, pass.now, false, None, |set| {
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
            superblock.cluster_size(),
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

    /// Reads an external xattr block, preferring this transaction's staged image.
    /// # Errors
    ///
    /// Copying the staged bytes can fail allocation. Otherwise a committed read can fail
    /// allocation, address conversion or device I/O.
    pub(super) fn xattr_block_bytes(&mut self, block: BlockAddress) -> Result<Vec<u8>> {
        xattr_image(&mut self.volume, &self.xattr_updates, block)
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
        self.xattr_set_and_unbacked_user_capacity(raw_inode, false)
            .map(|(set, _)| set)
    }

    /// Optionally retains the checked capacity of a body containing only local User attributes.
    /// # Errors
    /// Propagates inline parsing, backing resolution and merging failures from the full set read.
    fn xattr_set_and_unbacked_user_capacity(
        &mut self,
        raw_inode: &LiveInodeRecord,
        prove_user_body: bool,
    ) -> Result<(InodeXattrSet, Option<usize>)> {
        match self.volume.superblock.xattr_mutation() {
            XattrMutationSupport::Disabled => return Ok((InodeXattrSet::empty(), None)),
            XattrMutationSupport::Enabled => {}
        }
        let body = raw_inode.inline_xattr_region()?;
        let parsed = xattr_storage::parse_inline_xattrs(body)?;
        let no_body_backing = prove_user_body
            && body.len().is_multiple_of(4)
            && u16::try_from(body.len()).is_ok()
            && parsed.inline_data().is_none()
            && parsed.attribute_references().next().is_none();
        let inline = parsed.resolve(|reference| self.read_attribute_value(reference))?;
        let Some(block) = raw_inode.xattr_block()? else {
            let capacity = (no_body_backing
                && inline.encryption_context().is_none()
                && inline
                    .public()
                    .entries()
                    .all(|(name, _)| name.namespace() == XattrNamespace::User))
            .then_some(body.len());
            return Ok((inline, capacity));
        };
        if self.volume.superblock.attribute_value_storage()
            == xattr_storage::AttributeValueStorage::LocalOnly
            && let Some(bytes) = self.xattr_updates.get(block)
        {
            let parsed =
                xattr_storage::parse_external_xattr_block(bytes, block, &self.volume.superblock)?;
            if parsed.attribute_references().next().is_none() {
                // No value-inode reads are needed while this staged slice is borrowed.
                let external = parsed.resolve(|_| Err(Error::InvalidXattr))?;
                return Ok((xattr_storage::merge_xattr_sets(inline, external)?, None));
            }
        }
        let bytes = self.xattr_block_bytes(block)?;
        let external =
            xattr_storage::parse_external_xattr_block(&bytes, block, &self.volume.superblock)?
                .resolve(|reference| self.read_attribute_value(reference))?;
        drop(bytes);
        Ok((xattr_storage::merge_xattr_sets(inline, external)?, None))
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
        user_store: bool,
        donor: Option<InodeId>,
        update: impl FnOnce(&mut XattrSet) -> Result<XattrEdit>,
    ) -> Result<()> {
        self.require_xattr_mutation()?;
        let staged_live = matches!(
            self.inode_updates.find(node.inode()),
            Some(StagedInodeRecord::Live(_))
        );
        let (edit, mut raw_inode) = self.edit_live_inode(node.inode())?;
        let inode = raw_inode.parse()?;
        let _metadata = inode.metadata_mutation()?;
        let staged_plain_file = staged_live
            && inode.kind() == InodeKind::File
            && !inode.protection().is_encrypted()
            && !inode.protection().is_verity()
            && matches!(inode.storage(), InodeStorage::Extents(_))
            && raw_inode.raw().bytes().len()
                == usize::from(self.volume.superblock.inode_size().as_u16());
        let prove_user_body = user_store
            && staged_plain_file
            && !self.volume.superblock.supports_inline_data()
            && self.volume.superblock.attribute_value_storage()
                == xattr_storage::AttributeValueStorage::LocalOnly;

        let (mut set, old_user_capacity) =
            self.xattr_set_and_unbacked_user_capacity(&raw_inode, prove_user_body)?;
        let change = update(set.public_mut())?;
        let stored = AclKind::Access.read(set.public())?;
        let access = match &change {
            XattrEdit::StoreMode(acl) => Some(acl),
            XattrEdit::Store | XattrEdit::Missing => stored.as_ref(),
        };
        if let Some(acl) = access {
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
            let write = if staged_plain_file && matches!(change, XattrEdit::Store) {
                // The edit changes only the owned set; permission edits write only the mode word.
                // Keep the old predecessor parse when the new User set may leave the inode body.
                let checked_unbacked = old_user_capacity.is_some_and(|capacity| {
                    !set.public().is_empty()
                        && xattr_storage::inline_data_capacity(
                            &set,
                            capacity,
                            xattr_storage::AttributeValueStorage::LocalOnly,
                        )
                        .is_ok()
                });
                XattrBodyWrite::StagedUser { checked_unbacked }
            } else {
                XattrBodyWrite::Buffered
            };
            self.store_xattr_set_with_body(&mut raw_inode, set, write, donor)?;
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
        let _plan = xattr_storage::XattrLayout::for_inode(set, body.len(), width, values)?;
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
        set: InodeXattrSet,
        inline: Option<InlinePayloadUpdate>,
    ) -> Result<()> {
        let write = inline.map_or(XattrBodyWrite::Buffered, XattrBodyWrite::Payload);
        self.store_xattr_set_with_body(raw_inode, set, write, None)
    }

    /// Plans and binds the attribute set for the chosen private destination.
    /// # Errors
    /// Propagates predecessor, representation, storage and allocation-charge failures.
    fn store_xattr_set_with_body(
        &mut self,
        raw_inode: &mut LiveInodeRecord,
        mut set: InodeXattrSet,
        write: XattrBodyWrite,
        donor: Option<InodeId>,
    ) -> Result<()> {
        let previous = if matches!(
            write,
            XattrBodyWrite::StagedUser {
                checked_unbacked: true
            }
        ) {
            PreviousXattrStorage {
                block: None,
                inline: Vec::new(),
            }
        } else {
            Self::previous_xattr_storage(raw_inode)?
        };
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
        let plan = match xattr_storage::XattrLayout::for_inode(&set, body_capacity, width, values) {
            Ok(plan) => plan,
            Err(Error::NoSpace) if !matches!(write, XattrBodyWrite::Payload(_)) => {
                self.convert_inline_for_xattr_growth(raw_inode, &mut set)?;
                xattr_storage::XattrLayout::for_inode(&set, body_capacity, width, values)?
            }
            Err(error) => return Err(error),
        };
        self.apply_xattr_layout(raw_inode, previous, plan, write, donor)?;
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
        layout: xattr_storage::XattrLayout<'_>,
        inline: InlinePayloadUpdate,
    ) -> Result<()> {
        let previous = Self::previous_xattr_storage(raw_inode)?;
        self.apply_xattr_layout(
            raw_inode,
            previous,
            layout,
            XattrBodyWrite::Payload(inline),
            None,
        )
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
    fn apply_xattr_layout(
        &mut self,
        raw_inode: &mut LiveInodeRecord,
        previous: PreviousXattrStorage,
        layout: xattr_storage::XattrLayout<'_>,
        write: XattrBodyWrite,
        donor: Option<InodeId>,
    ) -> Result<()> {
        let PreviousXattrStorage {
            block: old_block,
            inline: old_inline,
        } = previous;
        let body = layout
            .body
            .bind(|value| self.create_attribute_value(value))?;
        let external = layout
            .block
            .map(|plan| plan.bind(|value| self.create_attribute_value(value)))
            .transpose()?;
        let no_old_backing = old_block.is_none() && old_inline.is_empty();
        for reference in old_inline {
            self.release_attribute_value(reference)?;
        }
        if external.is_none()
            && matches!(write, XattrBodyWrite::StagedUser { .. })
            && no_old_backing
        {
            // Only the working copy is writable; the slot still owns its predecessor.
            let record = &mut *raw_inode;
            if body.try_write_user_inline(move || record.writable_inline_xattr_region())? {
                return raw_inode.set_xattr_block(None);
            }
        }
        let bytes = body.inline_bytes()?;
        match write {
            XattrBodyWrite::Payload(update) => raw_inode.replace_inline_payload(update, &bytes)?,
            XattrBodyWrite::Buffered | XattrBodyWrite::StagedUser { .. } => {
                memory::copy_exact(raw_inode.writable_inline_xattr_region()?, &bytes)?
            }
        }
        let block = match (external, old_block) {
            (Some(table), old) => {
                let donor = donor.filter(|donor| *donor != raw_inode.id());
                Some(self.place_external_table(&table, old, donor)?)
            }
            (None, Some(block)) => {
                self.release_xattr_block_ref(block)?;
                None
            }
            (None, None) => None,
        };
        raw_inode.set_xattr_block(block)
    }

    /// Selects the block that holds an external table and transfers this inode's reference to it.
    /// An unchanged table keeps its block, including a block that other inodes reference.
    /// # Errors
    /// Propagates block reads, validation, allocation, encoding and reference failures.
    fn place_external_table(
        &mut self,
        table: &xattr_storage::BoundXattrs<'_>,
        old: Option<BlockAddress>,
        donor: Option<InodeId>,
    ) -> Result<BlockAddress> {
        // A value inode belongs to one table, so only local tables can be equal.
        if table.is_local() {
            if let Some(block) = old {
                let bytes = self.xattr_block_bytes(block)?;
                if table.matches_external(&bytes, block, &self.volume.superblock)? {
                    return Ok(block);
                }
            }
            if let Some(donor) = donor
                && let Some(block) = self.reference_donor_block(table, donor)?
            {
                if let Some(old) = old {
                    self.release_xattr_block_ref(old)?;
                }
                return Ok(block);
            }
        }
        let block = match old {
            Some(block) => self.xattr_block_for_replacement(block)?,
            None => self.allocate_cluster()?,
        };
        let bytes = table.external_bytes(block, &self.volume.superblock)?;
        self.xattr_updates.stage(block, bytes)?;
        Ok(block)
    }

    /// Adds one reference to a live donor's external block if it holds exactly this table.
    /// # Errors
    /// Propagates storage failure while reading the donor and reference-count failures.
    fn reference_donor_block(
        &mut self,
        table: &xattr_storage::BoundXattrs<'_>,
        donor: InodeId,
    ) -> Result<Option<BlockAddress>> {
        let (block, mut bytes, references) = match self.observe_donor_block(table, donor) {
            Ok(Some(observed)) => observed,
            // Damage of an unrelated inode must not reach this one.
            Ok(None)
            | Err(
                Error::ChecksumMismatch
                | Error::InvalidInode
                | Error::InvalidXattr
                | Error::TruncatedStructure
                | Error::DeviceRange,
            ) => return Ok(None),
            Err(error) => return Err(error),
        };
        let cluster = self.volume.superblock.cluster_of_block(block)?;
        self.record_cluster_reference_delta(cluster, 1)?;
        xattr_storage::set_external_xattr_refcount(
            &mut bytes,
            block,
            &self.volume.superblock,
            references.checked_add(1).ok_or(Error::ArithmeticOverflow)?,
        )?;
        self.xattr_updates.stage(block, bytes)?;
        Ok(Some(block))
    }

    /// Reads a live donor's external block, without staging anything, if it holds exactly this
    /// table and can take another reference. The donor's own pointer proves that the block still
    /// stores attributes.
    /// # Errors
    /// Propagates inode, block and checksum failures of an allocated donor.
    fn observe_donor_block(
        &mut self,
        table: &xattr_storage::BoundXattrs<'_>,
        donor: InodeId,
    ) -> Result<Option<(BlockAddress, Vec<u8>, u32)>> {
        let block = match self.inode_updates.find(donor) {
            Some(StagedInodeRecord::Live(record)) => record.xattr_block()?,
            Some(_) => None,
            None => match self.volume.read_allocated_inode_record(donor)? {
                Some(raw) if !raw.flags()?.is_attribute_value() => raw.xattr_block()?,
                _ => None,
            },
        };
        let Some(block) = block else {
            return Ok(None);
        };
        let bytes = self.xattr_block_bytes(block)?;
        // The parse authenticates the donor's image before its bytes are compared or rewritten.
        drop(xattr_storage::parse_external_xattr_block(
            &bytes,
            block,
            &self.volume.superblock,
        )?);
        let references = xattr_storage::external_xattr_refcount(&bytes)?;
        if references >= xattr_storage::MAXIMUM_BLOCK_REFERENCES
            || !table.matches_external(&bytes, block, &self.volume.superblock)?
        {
            return Ok(None);
        }
        Ok(Some((block, bytes, references)))
    }

    /// Prepares the destination block for a replacement external xattr image.
    ///
    /// A staged single-owner image lends bytes, while an owned single-owner image is released
    /// once the old value references are detached. Shared blocks keep the image for rewriting.
    /// # Errors
    /// Propagates block reads, validation, allocation, or reference release failures.
    fn xattr_block_for_replacement(&mut self, block: BlockAddress) -> Result<BlockAddress> {
        let references = {
            let owned;
            let bytes = match self.xattr_updates.get(block) {
                Some(staged)
                    if u32::try_from(staged.len()).is_ok_and(|width| {
                        width == self.volume.superblock.block_size().bytes()
                    }) && matches!(xattr_storage::external_xattr_refcount(staged), Ok(1)) =>
                {
                    staged
                }
                staged => {
                    owned = match staged {
                        Some(bytes) => memory::copied_slice(bytes)?,
                        None => read_committed_xattr_image(&mut self.volume, block)?,
                    };
                    let refcount = xattr_storage::external_xattr_refcount(&owned)?;
                    if refcount != 1 {
                        let next = self.allocate_cluster()?;
                        self.release_cluster_reference(block)?;
                        self.decrement_xattr_block_ref(block, owned, refcount)?;
                        return Ok(next);
                    }
                    owned.as_slice()
                }
            };
            let mut references = Vec::new();
            for reference in
                xattr_storage::parse_external_xattr_block(bytes, block, &self.volume.superblock)?
                    .attribute_references()
            {
                references.try_push(reference)?;
            }
            references
        };
        // Only detached references cross the next staged mutation.
        for reference in references {
            self.release_attribute_value(reference)?;
        }
        Ok(block)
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
        self.xattr_updates.stage(block, bytes)?;
        Ok(())
    }
}
