//! Directory namespace mutation and directory-entry staging.

use crate::disk::block::BlockAddress;
use crate::disk_format::dir::{
    DirectoryBlock, DirectoryChecksum, DirectoryEntry as RawDirectoryEntry, DirectoryEntryEncoding,
    DirectoryEntryKind, DirectoryIndexHash, DxEntry, DxIndex, HtreeRoot, create_htree_root,
    replace_htree_parent, write_htree_node, write_htree_root_index,
};
use crate::disk_format::directory_hash::DirectoryHashScheme;
use crate::disk_format::extent::{BlockMapping, LogicalBlock, MutableExtentTree};
use crate::disk_format::inode::{
    DirectorySize, DirectoryStorageKind, Ext4LinkCount, FileAllocationSize, FileDataPersistence,
    FileSize, Inode, InodeId, InodeKind, InodeStorage, LinkCountAfterDecrement,
    NewDirectoryMetadata, NewFileMetadata, NewSymlinkMetadata, SymlinkTarget,
};
use crate::disk_format::journal::fast_commit::NamespaceChange;
use crate::disk_format::name::Ext4Name;
use crate::disk_format::superblock::DirectoryIndexing;
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use crate::volume::block_group::{BitmapBitState, InodeBitmapPosition, round_up_div};
use crate::volume::directory::DirectoryLookup;
use crate::volume::inode_record::{LiveInodeRecord, NamedInodeRecord, StagedInodeRecord};
use crate::volume::node::{DirectoryNodeId, FileNodeId, SymlinkNodeId};
use alloc::vec::Vec;

use core::ops::ControlFlow;

use super::*;
mod replay;

/// Converts an inode kind into the directory entry file-type byte domain.
const fn directory_entry_kind(kind: InodeKind) -> DirectoryEntryKind {
    match kind {
        InodeKind::File => DirectoryEntryKind::File,
        InodeKind::Directory => DirectoryEntryKind::Directory,
        InodeKind::Symlink => DirectoryEntryKind::Symlink,
    }
}

/// Selects the directory entry type for an inode without a stream.
const fn special_entry_kind(kind: SpecialInodeKind) -> DirectoryEntryKind {
    match kind {
        SpecialInodeKind::Fifo => DirectoryEntryKind::Fifo,
        SpecialInodeKind::Socket => DirectoryEntryKind::Socket,
        SpecialInodeKind::CharacterDevice => DirectoryEntryKind::CharacterDevice,
        SpecialInodeKind::BlockDevice => DirectoryEntryKind::BlockDevice,
    }
}

/// Rejects `.` and `..` as caller-supplied child names.
/// # Errors
///
/// Returns an error when `name` is `.` or `..`.
fn reject_reserved_directory_name(name: &Ext4Name) -> Result<()> {
    if matches!(name.bytes(), b"." | b"..") {
        Err(Error::InvalidName)
    } else {
        Ok(())
    }
}

use crate::disk_format::inode::{InodeInlineData, SpecialInodeKind};
use crate::disk_format::name::{NameKey, NameSemantics};
use crate::volume::htree::HtreePath;

/// Hash profile and the selected mutation route, with a root image only for insertion.
struct HtreeMutationContext<Root> {
    /// Root-selected directory name hashing rules.
    hash: DirectoryIndexHash,
    /// Original routing hash (zero for the first leaf). Advancing the path
    /// resets its descent hash, not the target of a collision search.
    initial_major: u32,
    /// Serialized bytes for split propagation, or unit when visiting leaves only.
    root_bytes: Root,
    /// Active staged-aware route selected for this mutation.
    path: HtreePath<BlockAddress>,
}

/// One exact entry's staged-aware mutable leaf location.
struct DirectoryEntryLocation {
    /// Physical leaf block receiving the mutation.
    physical: BlockAddress,
    /// Parsed staged-aware leaf image.
    block: DirectoryBlock,
    /// Exact entry selected by the query in this owned leaf image.
    entry: RawDirectoryEntry,
}

/// A selection either carries an owned edit image or just the result of a staged probe.
enum DirectoryLookupHit {
    /// Exact selection using the full owned leaf.
    Located(DirectoryEntryLocation),
    /// Only an owned entry from a fully validated staged leaf.
    StagedProbe(RawDirectoryEntry),
}

impl DirectoryLookupHit {
    /// Returns the selected entry without retaining any leaf image.
    fn into_entry(self) -> RawDirectoryEntry {
        match self {
            Self::Located(location) => location.entry,
            Self::StagedProbe(entry) => entry,
        }
    }
}

/// Whether the caller will use a matching block for an edit or only for lookup.
enum DirectoryLookupPurpose {
    /// Inspect the staged leaf without retaining it when the plain probe is decisive.
    Probe,
    /// An edit locates its mutable leaf through the original owned path.
    Edit,
}

/// Selection mode for a staged-aware HTree route.
enum HtreePathTarget<'name> {
    /// Select the leaf routed by an exact raw name.
    Query(DirectoryLookup<'name>),
    /// Select the first leaf in index order.
    First,
}

impl MutationResolvePass<'_, '_, '_> {
    /// Enables or disables Unicode comparison on an empty directory. When an encrypted
    /// indexed directory changes mode, the root also switches between stored keyed hashes
    /// and the filesystem's computed hash scheme.
    ///
    /// The transition shares the directory's mutation intent and journal publication, so it
    /// cannot race a child insertion. The filesystem's encoding and strictness are unchanged.
    /// # Errors
    /// Requires the filesystem feature, a mutable empty directory and, for an encrypted
    /// directory, key access. Validation of the new name policy, index reads and rewrites,
    /// and inode staging can also fail.
    pub fn set_directory_casefold(
        &mut self,
        directory: TransactionDirectory,
        state: crate::DirectoryCasefold,
    ) -> Result<()> {
        self.edit(|pass| {
            pass.mutation.volume.superblock.require_casefold()?;
            let (edit, mut raw) = pass.mutation.edit_live_inode(directory.inode())?;
            let inode = raw.parse()?;
            if inode.kind() != InodeKind::Directory {
                return Err(Error::WrongInodeKind);
            }
            let _metadata = inode.metadata_mutation()?;
            let _entries = pass.require_directory_entry_rename_mutation_for_inode(&inode)?;
            if !pass.mutation.directory_is_empty(&inode)? {
                return Err(Error::DirectoryNotEmpty);
            }
            raw.set_casefold(state)?;
            pass.mutation
                .volume
                .superblock
                .name_semantics(&raw.parse()?)?;
            if inode.protection().is_encrypted()
                && inode.directory_storage_kind()? == DirectoryStorageKind::HTree
                && inode.flags().has_casefold() != raw.parse()?.flags().has_casefold()
            {
                let tree = pass.mutation.mutable_extent_tree(&inode)?;
                let checksum = pass.mutation.volume.directory_checksum(&inode);
                let (physical, block) = pass.mutation.read_mutation_directory_block(
                    &inode,
                    &tree,
                    LogicalBlock::from_u32(0),
                )?;
                let root = HtreeRoot::parse(
                    block.bytes(),
                    inode.id(),
                    pass.mutation.volume.superblock.directory_hash_seed(),
                    pass.mutation.volume.superblock.directory_hash_signedness(),
                    pass.mutation
                        .volume
                        .superblock
                        .directory_indexing()
                        .require_supported()?,
                    checksum,
                    DirectoryEntryEncoding::for_inode(&inode),
                )?;
                let hash = match state {
                    crate::DirectoryCasefold::Enabled => DirectoryIndexHash::StoredKeyed,
                    crate::DirectoryCasefold::Disabled => {
                        DirectoryIndexHash::Computed(DirectoryHashScheme::from_metadata(
                            pass.mutation.volume.superblock.directory_hash_seed(),
                            pass.mutation
                                .volume
                                .superblock
                                .default_directory_hash_version(),
                            pass.mutation.volume.superblock.directory_hash_signedness(),
                        ))
                    }
                };
                let mut bytes = block.into_bytes();
                write_htree_root_index(
                    &mut bytes,
                    hash,
                    root.indirect_levels(),
                    root.index(),
                    checksum,
                )?;
                pass.mutation.directory_updates.stage(physical, bytes)?;
            }
            raw.touch_metadata(pass.now)?;
            pass.mutation.inode_updates.finish_edit(edit, raw.into())
        })
    }

    /// Creates an empty regular file under a directory.
    ///
    /// # Errors
    /// Rejects an occupied name or a parent that cannot admit the entry. Inode allocation,
    /// inherited project, ACL or encryption setup, inline initialization and staging the
    /// child and its directory entry can also fail.
    pub fn create_file(
        &mut self,
        parent: TransactionDirectory,
        name: &Ext4Name,
        metadata: NewFileMetadata,
    ) -> Result<TransactionFile> {
        self.edit(|pass| {
            pass.ensure_child_absent(parent.inode(), name)?;
            pass.require_directory_entry_create_mutation(parent.inode())?;
            let parent_raw = pass.mutation.raw_inode_for_policy(parent.inode())?;
            let parent_inode = parent_raw.parse()?;
            let inherited_context = pass.inherited_fscrypt_context(&parent_inode)?;
            let allocated_inode = pass.mutation.allocate_inode()?;
            let mut raw_inode = allocated_inode.initialize_file(
                metadata,
                parent_inode.flags(),
                pass.now,
                pass.mutation.volume.superblock.block_size(),
                pass.mutation.volume.superblock.inode_timestamp_encoding(),
            )?;
            pass.inherit_project(&parent_raw, &mut raw_inode, InodeKind::File)?;
            drop(parent_raw);
            pass.apply_fscrypt_context(&mut raw_inode, inherited_context)?;
            pass.mutation.inherit_acl(&parent_inode, &mut raw_inode)?;
            pass.mutation.initialize_inline_file(&mut raw_inode)?;
            let inode_id = raw_inode.id();
            pass.add_directory_entry(
                parent.inode(),
                name,
                inode_id,
                DirectoryEntryKind::File,
                NamespaceChange::Create,
            )?;
            pass.mutation.inode_updates.insert(raw_inode.into())?;
            Ok(TransactionFile {
                id: FileNodeId::new(inode_id),
            })
        })
    }

    /// Removes a regular file directory entry and releases its inode when the
    /// final link is removed.
    ///
    /// # Errors
    /// Propagates entry removal and inode policy errors, and rejects a non-file child.
    /// Retaining a link can fail when staging the change time. The final unlink can fail
    /// while releasing data, attributes and allocation or encoding the deleted inode.
    pub fn unlink_file(&mut self, parent: TransactionDirectory, name: &Ext4Name) -> Result<()> {
        self.edit(|pass| {
            let removed = pass.remove_directory_entry(parent.inode(), name)?;
            let (edit, mut raw_inode) = pass.mutation.edit_live_inode(removed.inode())?;
            let inode = raw_inode.parse()?;
            if inode.kind() != InodeKind::File {
                return Err(Error::WrongInodeKind);
            }
            let _namespace = inode.namespace_mutation()?;
            match raw_inode.decrement_links_count()? {
                LinkCountAfterDecrement::StillLinked(_) => {
                    raw_inode.touch_metadata(pass.now)?;
                    pass.mutation
                        .inode_updates
                        .finish_edit(edit, raw_inode.into())?;
                }
                LinkCountAfterDecrement::Unlinked => {
                    pass.mutation.release_inode_data(&inode)?;
                    pass.mutation.reclaim_inode(raw_inode.raw())?;
                    let deleted =
                        raw_inode.delete(pass.now, pass.mutation.volume.superblock.block_size())?;
                    pass.mutation
                        .inode_updates
                        .finish_edit(edit, deleted.into())?;
                }
            }
            Ok(())
        })
    }

    /// Creates a hard link to a non-directory inode.
    ///
    /// # Errors
    /// Returns an error when the destination state has changed, replacement selects a directory,
    /// encryption policies differ, the source link count is saturated, or metadata cannot be
    /// staged.
    pub fn create_hard_link(
        &mut self,
        source: TransactionHardLinkSource,
        target_parent: TransactionDirectory,
        target_name: &Ext4Name,
        destination: NamespaceDestination<'_>,
    ) -> Result<()> {
        self.edit(|pass| {
            reject_reserved_directory_name(target_name)?;
            let source_inode_id = source.inode();
            let raw_source = pass.mutation.raw_inode_for_policy(source_inode_id)?;
            let source_inode = raw_source.parse()?;
            let _namespace = source_inode.namespace_mutation()?;
            let target_raw = pass.mutation.raw_inode_for_policy(target_parent.inode())?;
            let target_parent_inode = target_raw.parse()?;
            pass.require_project_destination(&raw_source, &target_raw)?;
            pass.require_child_encryption_policy(&source_inode, &target_parent_inode)?;

            drop(raw_source);
            let mut add_link = true;
            match destination {
                NamespaceDestination::Retain {
                    existing_name,
                    origin,
                    write_attribute,
                } => {
                    pass.retain_replacement(
                        target_parent,
                        existing_name,
                        target_name,
                        source_inode_id,
                        origin,
                        write_attribute,
                    )?;
                }
                NamespaceDestination::Vacant => {
                    pass.ensure_child_absent(target_parent.inode(), target_name)?;
                }
                NamespaceDestination::Replace { existing_name } => {
                    let existing =
                        pass.find_replacement(target_parent.inode(), existing_name, target_name)?;
                    if existing.inode() == source_inode_id {
                        add_link = false;
                        if existing_name == target_name {
                            return Ok(());
                        }
                        let Some(renamed) = pass.rename_directory_entry(
                            target_parent.inode(),
                            &existing,
                            target_name,
                            source.entry_kind(),
                        )?
                        else {
                            return Ok(());
                        };
                        if renamed.inode() != source_inode_id {
                            return Err(Error::InvalidDirectoryEntry);
                        }
                    } else {
                        let existing_kind =
                            pass.mutation.inode_for_policy(existing.inode())?.kind();
                        match existing_kind {
                            InodeKind::File => {
                                pass.unlink_file(target_parent, existing_name)?;
                            }
                            InodeKind::Symlink => {
                                pass.remove_symlink(target_parent, existing_name)?;
                            }
                            InodeKind::Directory => return Err(Error::WrongInodeKind),
                        }
                    }
                }
            }

            let (source_edit, mut raw_source) = pass.mutation.edit_live_inode(source_inode_id)?;
            if add_link {
                pass.add_directory_entry(
                    target_parent.inode(),
                    target_name,
                    source_inode_id,
                    source.entry_kind(),
                    NamespaceChange::Link,
                )?;
                raw_source.increment_links_count()?;
            }
            raw_source.touch_metadata(pass.now)?;
            pass.mutation
                .inode_updates
                .finish_edit(source_edit, raw_source.into())?;
            Ok(())
        })
    }

    /// Applies project membership when the parent has requested inheritance.
    ///
    /// # Errors
    /// Rejects a project that cannot fit in the child's declared inode area.
    fn inherit_project(
        &self,
        parent: &LiveInodeRecord,
        child: &mut LiveInodeRecord,
        kind: InodeKind,
    ) -> Result<()> {
        if self.mutation.volume.superblock.has_projects() {
            let parent = parent.project_attributes()?;
            if parent.inherit {
                child.set_project_attributes(crate::ProjectAttributes {
                    id: parent.id,
                    inherit: kind == InodeKind::Directory,
                })?;
            }
        }
        Ok(())
    }

    /// Enforces the ext4 project boundary for rename and hard-link insertion.
    ///
    /// # Errors
    /// Returns a cross-project failure before modifying either directory entry.
    fn require_project_destination(
        &self,
        child: &LiveInodeRecord,
        destination: &LiveInodeRecord,
    ) -> Result<()> {
        if self.mutation.volume.superblock.has_projects() {
            let project = destination.project_attributes()?;
            if project.inherit && child.project_attributes()?.id != project.id {
                return Err(Error::ProjectBoundary);
            }
        }
        Ok(())
    }

    /// Requires children entering an encrypted directory to carry its fscrypt policy.
    /// # Errors
    ///
    /// Returns an error when an encrypted destination receives a plaintext inode, a context is
    /// missing, or policies differ. Unencrypted destinations impose no encryption policy.
    fn require_child_encryption_policy(
        &mut self,
        source: &Inode,
        target_parent: &Inode,
    ) -> Result<()> {
        match (
            source.protection().is_encrypted(),
            target_parent.protection().is_encrypted(),
        ) {
            (_, false) => Ok(()),
            (true, true) => {
                let source_context = self.mutation.fscrypt_context_for_inode(source)?;
                let target_context = self.mutation.fscrypt_context_for_inode(target_parent)?;
                if source_context.policy() == target_context.policy() {
                    Ok(())
                } else {
                    Err(Error::UnsupportedEncryption)
                }
            }
            (false, true) => Err(Error::UnsupportedEncryption),
        }
    }

    /// Creates a child directory. Inline initialization requires inline support, an inode
    /// of at least 256 bytes and no inherited encryption context. Otherwise the initial
    /// dot entries occupy a newly allocated directory block.
    ///
    /// # Errors
    /// Rejects an occupied name or an ineligible parent. Child allocation, initialization,
    /// project, encryption and ACL inheritance, parent entry and link updates, and group
    /// accounting can also fail.
    pub fn create_directory(
        &mut self,
        parent: TransactionDirectory,
        name: &Ext4Name,
        metadata: NewDirectoryMetadata,
    ) -> Result<TransactionDirectory> {
        self.edit(|pass| {
            pass.ensure_child_absent(parent.inode(), name)?;
            pass.require_directory_entry_create_mutation(parent.inode())?;
            let parent_raw = pass.mutation.raw_inode_for_policy(parent.inode())?;
            let parent_inode = parent_raw.parse()?;
            let inherited_context = pass.inherited_fscrypt_context(&parent_inode)?;
            let allocated_inode = pass.mutation.allocate_inode()?;
            let mut raw_inode = if pass.mutation.volume.superblock.supports_inline_data()
                && pass.mutation.volume.superblock.inode_size().as_u16() >= 256
                && inherited_context.is_none()
            {
                allocated_inode.initialize_inline_directory(
                    metadata,
                    parent.inode(),
                    parent_inode.flags(),
                    pass.now,
                    pass.mutation.volume.superblock.block_size(),
                    pass.mutation.volume.superblock.inode_timestamp_encoding(),
                )?
            } else {
                let block = pass.mutation.allocate_cluster()?;
                let block_size = pass.mutation.volume.superblock.block_size();
                let allocated_blocks =
                    u64::from(pass.mutation.volume.superblock.blocks_in_cluster(
                        pass.mutation.volume.superblock.cluster_of_block(block)?,
                    )?);
                let allocation_size = FileAllocationSize::from_bytes(
                    allocated_blocks
                        .checked_mul(u64::from(block_size.bytes()))
                        .ok_or(Error::ArithmeticOverflow)?,
                );
                let raw_inode = allocated_inode.initialize_directory(
                    metadata,
                    parent_inode.flags(),
                    pass.now,
                    block_size,
                    block,
                    allocation_size,
                    pass.mutation.volume.superblock.inode_timestamp_encoding(),
                )?;
                let inode_id = raw_inode.id();
                let directory_checksum =
                    pass.mutation.volume.directory_checksum(&raw_inode.parse()?);

                let mut directory = DirectoryBlock::empty(
                    usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?,
                    directory_checksum,
                    DirectoryEntryEncoding::Standard,
                )?;
                directory.initialize_dot_entries(inode_id, parent.inode())?;
                pass.mutation
                    .directory_updates
                    .stage(block, directory.into_bytes())?;

                raw_inode
            };
            pass.inherit_project(&parent_raw, &mut raw_inode, InodeKind::Directory)?;
            drop(parent_raw);
            pass.apply_fscrypt_context(&mut raw_inode, inherited_context)?;
            pass.mutation.inherit_acl(&parent_inode, &mut raw_inode)?;
            let inode_id = raw_inode.id();

            pass.add_directory_entry(
                parent.inode(),
                name,
                inode_id,
                DirectoryEntryKind::Directory,
                NamespaceChange::Create,
            )?;
            pass.mutation
                .increment_directory_links(parent.inode(), pass.now)?;
            let group =
                InodeBitmapPosition::from_inode(&pass.mutation.volume.superblock, inode_id)?
                    .group();
            pass.mutation.record_group_used_dirs_delta(group, 1)?;
            pass.mutation.inode_updates.insert(raw_inode.into())?;
            Ok(TransactionDirectory {
                id: DirectoryNodeId::new(inode_id),
            })
        })
    }

    /// Stores a symlink inline if its target is shorter than the inode field, or in extents
    /// otherwise. The target must leave room for a terminator within one block.
    ///
    /// # Errors
    /// Rejects a target at least one block long, an occupied name, an ineligible parent
    /// or an encrypted directory. Propagates allocation, inode initialization, inherited
    /// project and directory or payload staging failures.
    pub fn create_symlink(
        &mut self,
        parent: TransactionDirectory,
        name: &Ext4Name,
        target: &SymlinkTarget,
        metadata: NewSymlinkMetadata,
    ) -> Result<TransactionSymlink> {
        self.edit(|pass| {
            if !SymlinkTarget::fits_block(
                target.bytes().len(),
                usize::try_from(pass.mutation.volume.superblock.block_size().bytes())
                    .map_err(|_| Error::ArithmeticOverflow)?,
            ) {
                return Err(Error::InvalidName);
            }
            pass.ensure_child_absent(parent.inode(), name)?;
            pass.require_directory_entry_create_mutation(parent.inode())?;
            let parent_raw = pass.mutation.raw_inode_for_policy(parent.inode())?;
            let parent_inode = parent_raw.parse()?;
            if parent_inode.protection().is_encrypted() {
                return Err(Error::UnsupportedEncryption);
            }
            let allocated_inode = pass.mutation.allocate_inode()?;
            let mut raw_inode = if target.is_inline() {
                allocated_inode.initialize_inline_symlink(
                    metadata,
                    parent_inode.flags(),
                    pass.now,
                    target,
                    pass.mutation.volume.superblock.inode_timestamp_encoding(),
                )?
            } else {
                let block_size = pass.mutation.volume.superblock.block_size();
                let mut raw_inode = allocated_inode.initialize_extent_symlink(
                    metadata,
                    parent_inode.flags(),
                    pass.now,
                    block_size,
                    target,
                    pass.mutation.volume.superblock.inode_timestamp_encoding(),
                )?;
                let block_bytes =
                    usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
                if block_bytes == 0 {
                    return Err(Error::UnsupportedBlockSize);
                }
                let mut tree = MutableExtentTree::from_extents(Vec::new())?;
                let mut logical = 0_u64;
                let mut remaining = target.bytes();
                while !remaining.is_empty() {
                    let chunk_len = core::cmp::min(block_bytes, remaining.len());
                    let (chunk, remainder) = remaining
                        .split_at_checked(chunk_len)
                        .ok_or(Error::InvalidWriteRange)?;
                    let initializer = (pass
                        .mutation
                        .volume
                        .superblock
                        .blocks_per_cluster()
                        .as_u32()
                        == 1)
                        .then_some(pass.mutation.file_writes.len());
                    let block = pass.mutation.allocate_extent_block(
                        &tree,
                        LogicalBlock::try_from(logical)?,
                        1,
                    )?;
                    let reused_initializer = if let Some(initializer) = initializer {
                        pass.mutation.fill_fresh_ordered_initializer(
                            initializer,
                            block,
                            0..chunk.len(),
                            chunk,
                        )?
                    } else {
                        false
                    };
                    if !reused_initializer {
                        let mut bytes = memory::repeated_vec(0_u8, block_bytes)?;
                        memory::copy_exact(
                            bytes.get_mut(..chunk.len()).ok_or(Error::DeviceRange)?,
                            chunk,
                        )?;
                        pass.mutation.stage_file_write(
                            FileDataPersistence::Ordered,
                            RangeWrite {
                                offset: block_size.offset_of(block)?,
                                bytes,
                            },
                        )?;
                    }
                    tree.insert_or_extend_initialized(LogicalBlock::try_from(logical)?, block)?;
                    remaining = remainder;
                    if !remaining.is_empty() {
                        logical = logical.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                    }
                }
                pass.mutation.stage_extent_tree(&mut raw_inode, tree)?;
                raw_inode
            };
            pass.inherit_project(&parent_raw, &mut raw_inode, InodeKind::Symlink)?;
            drop(parent_raw);
            let inode_id = raw_inode.id();
            pass.add_directory_entry(
                parent.inode(),
                name,
                inode_id,
                DirectoryEntryKind::Symlink,
                NamespaceChange::Create,
            )?;
            pass.mutation.inode_updates.insert(raw_inode.into())?;
            Ok(TransactionSymlink {
                id: SymlinkNodeId::new(inode_id),
            })
        })
    }

    /// Removes an empty child directory.
    ///
    /// # Errors
    /// Returns an error when the entry is absent, not a directory, not empty,
    /// is the root directory, or metadata cannot be updated.
    pub fn remove_empty_directory(
        &mut self,
        parent: TransactionDirectory,
        name: &Ext4Name,
    ) -> Result<()> {
        self.edit(|pass| {
            let removed = pass.find_child_entry(parent.inode(), name)?;
            if removed.inode() == InodeId::ROOT {
                return Err(Error::CannotRemoveRoot);
            }
            let (edit, raw_inode) = pass.mutation.edit_live_inode(removed.inode())?;
            let inode = raw_inode.parse()?;
            if inode.kind() != InodeKind::Directory {
                return Err(Error::WrongInodeKind);
            }
            let _namespace = inode.namespace_mutation()?;
            if !pass.mutation.directory_is_empty(&inode)? {
                return Err(Error::DirectoryNotEmpty);
            }
            let _removed = pass.remove_directory_entry(parent.inode(), name)?;
            pass.mutation.release_inode_data(&inode)?;
            pass.mutation.reclaim_inode(raw_inode.raw())?;
            let deleted =
                raw_inode.delete(pass.now, pass.mutation.volume.superblock.block_size())?;
            pass.mutation
                .inode_updates
                .finish_edit(edit, deleted.into())?;
            pass.mutation
                .decrement_directory_links(parent.inode(), pass.now)?;
            Ok(())
        })
    }

    /// Renames or moves a child entry. Identical names in one parent still require a
    /// successful source lookup, then return without staging changes.
    ///
    /// # Errors
    /// Rejects reserved names, missing entries and destination conflicts. Project,
    /// encryption and namespace policy checks can fail. A directory move also validates
    /// ancestry and can fail updating its parent record and both parents' link counts.
    /// Directory and inode reads, allocation and staging errors propagate.
    pub fn rename_child(
        &mut self,
        source_parent: TransactionDirectory,
        source_name: &Ext4Name,
        target_parent: TransactionDirectory,
        target_name: &Ext4Name,
        destination: NamespaceDestination<'_>,
    ) -> Result<()> {
        self.edit(|pass| {
            reject_reserved_directory_name(source_name)?;
            reject_reserved_directory_name(target_name)?;

            let source_parent = source_parent.inode();
            let target_parent = target_parent.inode();
            let source = pass.find_child_entry(source_parent, source_name)?;
            let moving = source_parent != target_parent;
            let replacement = match destination {
                NamespaceDestination::Retain {
                    existing_name,
                    origin,
                    write_attribute,
                } => {
                    if pass.mutation.inode_for_policy(source.inode())?.kind()
                        == InodeKind::Directory
                    {
                        return Err(Error::WrongInodeKind);
                    }
                    pass.retain_replacement(
                        TransactionDirectory {
                            id: DirectoryNodeId::new(target_parent),
                        },
                        existing_name,
                        target_name,
                        source.inode(),
                        origin,
                        write_attribute,
                    )?;
                    None
                }
                NamespaceDestination::Vacant => None,
                NamespaceDestination::Replace { existing_name } => {
                    let existing =
                        pass.find_replacement(target_parent, existing_name, target_name)?;
                    Some((existing_name, existing))
                }
            };
            if !moving && source_name == target_name {
                return Ok(());
            }
            let child_raw = pass.mutation.raw_inode_for_policy(source.inode())?;
            let child_inode = child_raw.parse()?;
            let _namespace = child_inode.namespace_mutation()?;
            if child_inode.kind() == InodeKind::Directory && source.inode() == InodeId::ROOT {
                return Err(Error::CannotRemoveRoot);
            }
            if moving || pass.mutation.volume.superblock.has_projects() {
                let target_raw = pass.mutation.raw_inode_for_policy(target_parent)?;
                pass.require_project_destination(&child_raw, &target_raw)?;
                if moving {
                    pass.require_child_encryption_policy(&child_inode, &target_raw.parse()?)?;
                    if child_inode.kind() == InodeKind::Directory {
                        pass.require_acyclic_directory_move(source.inode(), target_parent)?;
                    }
                }
            }
            let kind = directory_entry_kind(child_inode.kind());
            if let Some((existing_name, existing)) = replacement {
                if existing.inode() == source.inode() {
                    // A distinct hard link already names this inode. Only the source
                    // entry itself can be respelled by this operation.
                    if moving || existing.name() != source.name() {
                        return Ok(());
                    }
                } else {
                    pass.remove_existing_rename_target(
                        target_parent,
                        existing_name,
                        existing.inode(),
                        child_inode.kind(),
                    )?;
                }
            } else if moving {
                pass.ensure_child_absent(target_parent, target_name)?;
            }

            if source_parent == target_parent {
                let Some(renamed) =
                    pass.rename_directory_entry(source_parent, &source, target_name, kind)?
                else {
                    return Ok(());
                };
                if renamed.inode() != source.inode() {
                    return Err(Error::InvalidDirectoryEntry);
                }
            } else {
                pass.add_directory_entry(
                    target_parent,
                    target_name,
                    source.inode(),
                    kind,
                    NamespaceChange::Link,
                )?;
                let removed = pass.remove_directory_entry(source_parent, source_name)?;
                if removed.inode() != source.inode() {
                    return Err(Error::InvalidDirectoryEntry);
                }
                if child_inode.kind() == InodeKind::Directory {
                    let previous = pass.reparent_directory(source.inode(), target_parent)?;
                    if previous != source_parent {
                        return Err(Error::InvalidDirectoryEntry);
                    }
                    pass.mutation
                        .decrement_directory_links(source_parent, pass.now)?;
                    pass.mutation
                        .increment_directory_links(target_parent, pass.now)?;
                }
            }

            let (child_edit, mut child_raw) = pass.mutation.edit_live_inode(source.inode())?;
            child_raw.touch_metadata(pass.now)?;
            pass.mutation
                .inode_updates
                .finish_edit(child_edit, child_raw.into())?;
            Ok(())
        })
    }

    /// Validates the staged destination ancestry and retains its inode intents until publication.
    /// # Errors
    /// Returns a rejected self/descendant move, malformed existing ancestry, I/O, or allocation
    /// failure. Parent relations are read from staged state so earlier moves in this pass count.
    fn require_acyclic_directory_move(&mut self, child: InodeId, parent: InodeId) -> Result<()> {
        let mut ancestors = Vec::new();
        let mut current = parent;
        loop {
            if current == child {
                return Err(Error::DirectoryCycle);
            }
            if ancestors.contains(&current) {
                return Err(Error::InvalidDirectoryEntry);
            }
            ancestors.try_push(current)?;
            if current == InodeId::ROOT {
                break;
            }
            current = self
                .find_child_entry(current, &Ext4Name::new(b"..")?)?
                .inode();
        }
        for ancestor in ancestors {
            if !self.mutation.directory_dependencies.contains(&ancestor) {
                self.mutation.directory_dependencies.try_push(ancestor)?;
            }
        }
        Ok(())
    }

    /// A retained destination participates in the same directory transaction as insertion.
    /// # Errors
    /// Rejects a spelling collision, a same-inode coalescence, a stale allocation or an
    /// orphan that cannot be journaled with the replacement.
    fn retain_replacement(
        &mut self,
        parent: TransactionDirectory,
        existing_name: &Ext4Name,
        requested: &Ext4Name,
        source: InodeId,
        origin: RetainedLinkIdentity,
        write_attribute: Option<RetainedWriteAttribute>,
    ) -> Result<()> {
        let target = self.find_replacement(parent.inode(), existing_name, requested)?;
        if source == target.inode() || target.inode() != origin.node().inode() {
            return Err(Error::StaleReadContext);
        }
        self.retain_final_link(parent, existing_name, &origin, write_attribute)
    }

    /// A caller can select a different spelling under its own case rules. If ext4
    /// resolves the requested spelling too, it must select the same stored entry.
    /// # Errors
    /// Rejects missing or reserved victims, a conflicting entry and lookup failures.
    fn find_replacement(
        &mut self,
        parent: InodeId,
        existing_name: &Ext4Name,
        requested: &Ext4Name,
    ) -> Result<RawDirectoryEntry> {
        reject_reserved_directory_name(existing_name)?;
        let inode = self.mutation.inode_for_policy(parent)?;
        let existing = self.find_child_entry_in(&inode, existing_name)?;
        if requested != existing_name {
            self.require_available_spelling(&inode, requested, &existing)?;
        }
        Ok(existing)
    }

    /// # Errors
    /// A different directory entry blocks the new spelling even when both entries
    /// name the same inode. Lookup errors other than absence also abort the edit.
    fn require_available_spelling(
        &mut self,
        parent: &Inode,
        name: &Ext4Name,
        selected: &RawDirectoryEntry,
    ) -> Result<()> {
        match self.find_child_entry_in(parent, name) {
            Ok(entry) if entry.name() != selected.name() || entry.inode() != selected.inode() => {
                Err(Error::NameAlreadyExists)
            }
            Ok(_) | Err(Error::DirectoryEntryNotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Removes the existing target entry for a replace-capable rename.
    /// # Errors
    ///
    /// Returns an error when the target exists with a kind that cannot be replaced by the source
    /// kind or when the target's deletion policy rejects removal.
    fn remove_existing_rename_target(
        &mut self,
        target_parent: InodeId,
        target_name: &Ext4Name,
        target: InodeId,
        source_kind: InodeKind,
    ) -> Result<()> {
        let target_kind = self.mutation.inode_for_policy(target)?.kind();
        let target_parent = TransactionDirectory {
            id: DirectoryNodeId::new(target_parent),
        };
        match (source_kind, target_kind) {
            (InodeKind::Directory, InodeKind::Directory) => {
                self.remove_empty_directory(target_parent, target_name)?;
            }
            (InodeKind::Directory, InodeKind::File | InodeKind::Symlink)
            | (InodeKind::File | InodeKind::Symlink, InodeKind::Directory) => {
                return Err(Error::WrongInodeKind);
            }
            (InodeKind::File | InodeKind::Symlink, InodeKind::File) => {
                self.unlink_file(target_parent, target_name)?;
            }
            (InodeKind::File | InodeKind::Symlink, InodeKind::Symlink) => {
                self.remove_symlink(target_parent, target_name)?;
            }
        }
        Ok(())
    }

    /// Removes one symbolic-link name, reclaiming its inode only after the final link.
    ///
    /// # Errors
    /// Returns an error when the entry is absent, not a symbolic link, or
    /// metadata cannot be updated.
    pub fn remove_symlink(&mut self, parent: TransactionDirectory, name: &Ext4Name) -> Result<()> {
        self.edit(|pass| {
            let removed = pass.remove_directory_entry(parent.inode(), name)?;
            let (edit, mut raw_inode) = pass.mutation.edit_live_inode(removed.inode())?;
            let inode = raw_inode.parse()?;
            if inode.kind() != InodeKind::Symlink {
                return Err(Error::WrongInodeKind);
            }
            let _namespace = inode.namespace_mutation()?;
            if matches!(
                raw_inode.decrement_links_count()?,
                LinkCountAfterDecrement::StillLinked(_)
            ) {
                raw_inode.touch_metadata(pass.now)?;
                pass.mutation
                    .inode_updates
                    .finish_edit(edit, raw_inode.into())?;
                return Ok(());
            }
            match inode.storage() {
                InodeStorage::Extents(_) => {
                    pass.mutation.release_inode_data(&inode)?;
                }
                InodeStorage::FastSymlink(_) | InodeStorage::InlineData(_) => {}
                InodeStorage::UnsupportedBlockMap => return Err(Error::UnsupportedBlockMap),
            }
            pass.mutation.reclaim_inode(raw_inode.raw())?;
            let deleted =
                raw_inode.delete(pass.now, pass.mutation.volume.superblock.block_size())?;
            pass.mutation
                .inode_updates
                .finish_edit(edit, deleted.into())?;
            Ok(())
        })
    }

    /// Verifies that a directory does not already contain `name`.
    /// # Errors
    ///
    /// Returns an error when `name` already exists in `parent` or the parent directory cannot be
    /// searched.
    fn ensure_child_absent(&mut self, parent: InodeId, name: &Ext4Name) -> Result<()> {
        match self.find_child_entry(parent, name) {
            Ok(_) => Err(Error::NameAlreadyExists),
            Err(Error::DirectoryEntryNotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Finds a live directory entry by exact ext4 name.
    /// # Errors
    ///
    /// Returns an error when `parent` is not a directory, its lookup name cannot be derived, or the
    /// requested entry is absent.
    fn find_child_entry(&mut self, parent: InodeId, name: &Ext4Name) -> Result<RawDirectoryEntry> {
        let inode = self.mutation.inode_for_policy(parent)?;
        self.find_child_entry_in(&inode, name)
    }

    /// Finds the name in the supplied directory observation.
    /// # Errors
    /// Rejects a non-directory or an absent name. Reading indexed dot entries can fail
    /// root validation. Ordinary names require lookup preparation, then inline decoding
    /// or mapped directory traversal; comparison and allocation can also fail.
    fn find_child_entry_in(&mut self, inode: &Inode, name: &Ext4Name) -> Result<RawDirectoryEntry> {
        if inode.kind() != InodeKind::Directory {
            return Err(Error::WrongInodeKind);
        }
        if inode.directory_storage_kind()? == DirectoryStorageKind::HTree
            && matches!(name.bytes(), b"." | b"..")
        {
            let tree = self.mutation.mutable_extent_tree(inode)?;
            let (_physical, block) = self.mutation.read_mutation_directory_block(
                inode,
                &tree,
                LogicalBlock::from_u32(0),
            )?;
            let root = HtreeRoot::parse(
                block.bytes(),
                inode.id(),
                self.mutation.volume.superblock.directory_hash_seed(),
                self.mutation.volume.superblock.directory_hash_signedness(),
                self.mutation
                    .volume
                    .superblock
                    .directory_indexing()
                    .require_supported()?,
                self.mutation.volume.directory_checksum(inode),
                DirectoryEntryEncoding::for_inode(inode),
            )?;
            return root
                .dot_entries()
                .iter()
                .find(|entry| entry.name() == name)
                .ok_or(Error::InvalidDirectoryEntry)?
                .try_clone();
        }
        let query = self
            .mutation
            .prepare_directory_lookup(inode, name, self.crypto)?;
        if let InodeStorage::InlineData(data) = inode.storage() {
            return self.find_inline_child_entry(inode, data, query.query());
        }
        if let Some(location) =
            self.directory_entry_location(inode, query.query(), DirectoryLookupPurpose::Probe)?
        {
            return Ok(location.into_entry());
        }
        Err(Error::DirectoryEntryNotFound)
    }

    /// Selects a child from this inode's inline regions using an already prepared query.
    /// # Errors
    /// Propagates region validation, comparison or allocation errors, or reports a missing entry.
    fn find_inline_child_entry(
        &mut self,
        inode: &Inode,
        data: &InodeInlineData,
        lookup: DirectoryLookup<'_>,
    ) -> Result<RawDirectoryEntry> {
        let entry = if let Some(name) = lookup.plain_bytewise_name(inode)
            && let InodeInlineData::Directory {
                parent,
                first,
                second,
            } = data
        {
            RawDirectoryEntry::find_inline_name(
                inode.id(),
                *parent,
                [first.as_slice(), second.as_slice()],
                name,
            )?
        } else {
            lookup.find(
                data.directory_entries(inode.id())?,
                self.crypto,
                self.mutation.volume.superblock.name_semantics(inode)?,
            )?
        };
        entry.ok_or(Error::DirectoryEntryNotFound)
    }

    /// Adds a child entry to a mutable directory, extending it when supported.
    /// # Errors
    ///
    /// Returns an error when `parent` is not mutable, `name` already exists, encryption or local
    /// HTree routing/split fails, or a new directory block cannot be allocated and staged.
    fn add_directory_entry(
        &mut self,
        parent: InodeId,
        name: &Ext4Name,
        child: InodeId,
        kind: DirectoryEntryKind,
        change: NamespaceChange,
    ) -> Result<()> {
        let (edit, mut raw_parent) = self.mutation.edit_live_inode(parent)?;
        let mut parent_inode = raw_parent.parse()?;
        if parent_inode.kind() != InodeKind::Directory {
            return Err(Error::WrongInodeKind);
        }
        self.require_directory_entry_create_mutation_for_inode(&parent_inode)?;
        let entry =
            self.mutation
                .encode_directory_entry(&parent_inode, name, child, kind, self.crypto)?;
        self.mutation
            .track_binding(change, parent, child, entry.name())?;
        let disk_name = entry.name();
        let names = self
            .mutation
            .volume
            .superblock
            .name_semantics(&parent_inode)?;
        if parent_inode.flags().has_inline_data() {
            let protection = parent_inode.protection();
            if let Some(()) = self.mutation.edit_inline_directory(
                &mut raw_parent,
                |inline_parent, first, second| {
                    let _inline_parent = inline_parent;
                    if names == crate::disk_format::name::NameSemantics::Bytewise {
                        if contains_inline_bytewise_name(first, second, disk_name)? {
                            return Err(Error::NameAlreadyExists);
                        }
                    } else if !protection.is_encrypted() && !protection.is_verity() {
                        if contains_inline_folded_name(first, second, names, disk_name)? {
                            return Err(Error::NameAlreadyExists);
                        }
                    } else {
                        for candidate in first.entries()?.into_iter().chain(second.entries()?) {
                            if names.equivalent(candidate.name(), disk_name)? {
                                return Err(Error::NameAlreadyExists);
                            }
                        }
                    }
                    if first.insert(&entry)?
                        || (!second.bytes().is_empty() && second.insert(&entry)?)
                    {
                        Ok(())
                    } else {
                        Err(Error::NoSpace)
                    }
                },
            )? {
                raw_parent.touch_contents(self.now)?;
                self.mutation
                    .inode_updates
                    .finish_edit(edit, raw_parent.into())?;
                return Ok(());
            }
            self.mutation.require_extent_storage(&mut raw_parent)?;
            parent_inode = raw_parent.parse()?;
        }
        let query = self
            .mutation
            .prepare_directory_lookup(&parent_inode, name, self.crypto)?;
        if self
            .directory_entry_location(&parent_inode, query.query(), DirectoryLookupPurpose::Probe)?
            .is_some()
        {
            return Err(Error::NameAlreadyExists);
        }
        self.mutation
            .insert_encoded_directory_entry(&mut raw_parent, entry)?;
        raw_parent.touch_contents(self.now)?;
        self.mutation
            .inode_updates
            .finish_edit(edit, raw_parent.into())
    }

    /// Removes a child entry from a mutable directory.
    /// # Errors
    ///
    /// Returns an error when `parent` is not mutable, `name` is absent, or the linear/HTree
    /// directory image cannot be rewritten.
    pub(super) fn remove_directory_entry(
        &mut self,
        parent: InodeId,
        name: &Ext4Name,
    ) -> Result<RawDirectoryEntry> {
        let (edit, mut raw_parent) = self.mutation.edit_live_inode(parent)?;
        let mut parent_inode = raw_parent.parse()?;
        if parent_inode.kind() != InodeKind::Directory {
            return Err(Error::WrongInodeKind);
        }
        self.require_directory_entry_delete_mutation_for_inode(&parent_inode)?;
        let query = self
            .mutation
            .prepare_directory_lookup(&parent_inode, name, self.crypto)?;
        if let InodeStorage::InlineData(data) = parent_inode.storage() {
            let selected = self.find_inline_child_entry(&parent_inode, data, query.query())?;
            let disk_name = selected.name();
            if let Some(result) = self.mutation.edit_inline_directory(
                &mut raw_parent,
                |inline_parent, first, second| {
                    let _inline_parent = inline_parent;
                    if let Some(removed) = first.remove(disk_name)? {
                        return Ok(removed);
                    }
                    second
                        .remove(disk_name)?
                        .ok_or(Error::DirectoryEntryNotFound)
                },
            )? {
                raw_parent.touch_contents(self.now)?;
                self.mutation
                    .inode_updates
                    .finish_edit(edit, raw_parent.into())?;
                return Ok(result);
            }
            self.mutation.require_extent_storage(&mut raw_parent)?;
            parent_inode = raw_parent.parse()?;
        }
        let Some(DirectoryLookupHit::Located(mut location)) = self.directory_entry_location(
            &parent_inode,
            query.query(),
            DirectoryLookupPurpose::Edit,
        )?
        else {
            return Err(Error::DirectoryEntryNotFound);
        };
        self.mutation.track_binding(
            NamespaceChange::Unlink,
            parent,
            location.entry.inode(),
            location.entry.name(),
        )?;
        let removed = location
            .block
            .remove(location.entry.name())?
            .ok_or(Error::DirectoryEntryNotFound)?;
        self.mutation
            .directory_updates
            .stage(location.physical, location.block.into_bytes())?;
        raw_parent.touch_contents(self.now)?;
        self.mutation
            .inode_updates
            .finish_edit(edit, raw_parent.into())?;
        Ok(removed)
    }

    /// Returns the displaced record, or None if the requested spelling already has the
    /// exact stored representation. A comparison alias alone must not acquire an inode edit.
    /// # Errors
    /// Returns changed source identity, duplicate target, policy, allocation or journal staging failure.
    fn rename_directory_entry(
        &mut self,
        parent: InodeId,
        source: &RawDirectoryEntry,
        new_name: &Ext4Name,
        kind: DirectoryEntryKind,
    ) -> Result<Option<RawDirectoryEntry>> {
        let mut parent_inode = self.mutation.inode_for_policy(parent)?;
        if parent_inode.kind() != InodeKind::Directory {
            return Err(Error::WrongInodeKind);
        }
        self.require_directory_entry_rename_mutation_for_inode(&parent_inode)?;
        let child = source.inode();
        let replacement = self.mutation.encode_directory_entry(
            &parent_inode,
            new_name,
            child,
            kind,
            self.crypto,
        )?;
        self.require_available_spelling(&parent_inode, new_name, source)?;
        if source.name() == replacement.name() && source.stored_hash() == replacement.stored_hash()
        {
            return Ok(None);
        }
        let (edit, mut raw_parent) = self.mutation.edit_live_inode(parent)?;
        if parent_inode.flags().has_inline_data() {
            self.mutation.bindings = None;
            if let Some(result) =
                self.mutation
                    .edit_inline_directory(&mut raw_parent, |_parent, first, second| {
                        let removed = match first.remove(source.name())? {
                            Some(entry) => entry,
                            None => second
                                .remove(source.name())?
                                .ok_or(Error::DirectoryEntryNotFound)?,
                        };
                        if removed.inode() != child {
                            return Err(Error::InvalidDirectoryEntry);
                        }
                        if first.insert(&replacement)?
                            || (!second.bytes().is_empty() && second.insert(&replacement)?)
                        {
                            Ok(removed)
                        } else {
                            Err(Error::NoSpace)
                        }
                    })?
            {
                raw_parent.touch_contents(self.now)?;
                self.mutation
                    .inode_updates
                    .finish_edit(edit, raw_parent.into())?;
                return Ok(Some(result));
            }
            self.mutation.require_extent_storage(&mut raw_parent)?;
            parent_inode = raw_parent.parse()?;
        }
        let Some(DirectoryLookupHit::Located(mut location)) = self.directory_entry_location(
            &parent_inode,
            DirectoryLookup::Stored(source),
            DirectoryLookupPurpose::Edit,
        )?
        else {
            return Err(Error::DirectoryEntryNotFound);
        };
        if location.entry.inode() != child {
            return Err(Error::InvalidDirectoryEntry);
        }
        let storage = parent_inode.directory_storage_kind()?;
        // LINK must precede UNLINK for replay. Reusing the old slot can
        // otherwise require an extra block only after a crash. A linear leaf
        // can keep this insertion. Indexed names must follow the hash route.
        let mut pending = if self.mutation.bindings.is_some() {
            let fits = match storage {
                DirectoryStorageKind::Linear => location.block.insert(&replacement)?,
                DirectoryStorageKind::HTree => location.block.can_insert(&replacement)?,
            };
            if fits {
                self.mutation.track_binding(
                    NamespaceChange::Link,
                    parent,
                    child,
                    replacement.name(),
                )?;
                self.mutation.track_binding(
                    NamespaceChange::Unlink,
                    parent,
                    child,
                    source.name(),
                )?;
                (storage == DirectoryStorageKind::HTree).then_some(replacement)
            } else {
                self.mutation.bindings = None;
                Some(replacement)
            }
        } else {
            Some(replacement)
        };
        let removed = if storage == DirectoryStorageKind::Linear
            && let Some(entry) = &pending
        {
            match location.block.rename(source.name(), entry) {
                Ok(Some(removed)) => {
                    pending = None;
                    removed
                }
                Ok(None) => return Err(Error::DirectoryEntryNotFound),
                Err(Error::NoSpace) => location
                    .block
                    .remove(source.name())?
                    .ok_or(Error::DirectoryEntryNotFound)?,
                Err(error) => return Err(error),
            }
        } else {
            location
                .block
                .remove(source.name())?
                .ok_or(Error::DirectoryEntryNotFound)?
        };
        self.mutation
            .directory_updates
            .stage(location.physical, location.block.into_bytes())?;
        if let Some(entry) = pending {
            self.mutation
                .insert_encoded_directory_entry(&mut raw_parent, entry)?;
        }
        raw_parent.touch_contents(self.now)?;
        self.mutation
            .inode_updates
            .finish_edit(edit, raw_parent.into())?;
        Ok(Some(removed))
    }

    /// Updates one moved directory's parent relation in its current storage representation.
    /// The caller records the move's change time; rewriting `..` preserves modification time.
    /// # Errors
    /// Returns policy, malformed special records, allocation or journal staging failure.
    fn reparent_directory(&mut self, directory: InodeId, parent: InodeId) -> Result<InodeId> {
        let (edit, mut raw) = self.mutation.edit_live_inode(directory)?;
        let mut inode = raw.parse()?;
        if inode.kind() != InodeKind::Directory {
            return Err(Error::WrongInodeKind);
        }
        self.require_directory_entry_replace_mutation_for_inode(&inode)?;
        if inode.flags().has_inline_data() {
            if let Some(previous) =
                self.mutation
                    .edit_inline_directory(&mut raw, |current, _first, _second| {
                        let previous = *current;
                        *current = parent;
                        Ok(previous)
                    })?
            {
                self.mutation.inode_updates.finish_edit(edit, raw.into())?;
                return Ok(previous);
            }
            self.mutation.require_extent_storage(&mut raw)?;
            inode = raw.parse()?;
        }
        let tree = self.mutation.mutable_extent_tree(&inode)?;
        let (physical, mut block) = self.mutation.read_mutation_directory_block(
            &inode,
            &tree,
            LogicalBlock::from_u32(0),
        )?;
        let (previous, bytes) = match inode.directory_storage_kind()? {
            DirectoryStorageKind::Linear => {
                let previous = block.reparent(directory, parent)?;
                (previous, block.into_bytes())
            }
            DirectoryStorageKind::HTree => {
                let mut bytes = block.into_bytes();
                let previous = replace_htree_parent(
                    &mut bytes,
                    directory,
                    parent,
                    self.mutation.volume.directory_checksum(&inode),
                )?;
                (previous, bytes)
            }
        };
        self.mutation.directory_updates.stage(physical, bytes)?;
        self.mutation.inode_updates.finish_edit(edit, raw.into())?;
        Ok(previous)
    }

    /// Finds an exact entry and retains its leaf when the owned path supplies it.
    /// # Errors
    ///
    /// Returns an error when directory mapping, HTree routing, hash intervals, or a leaf dirent
    /// stream is invalid.
    fn directory_entry_location(
        &mut self,
        inode: &Inode,
        query: DirectoryLookup<'_>,
        purpose: DirectoryLookupPurpose,
    ) -> Result<Option<DirectoryLookupHit>> {
        let tree = self.mutation.mutable_extent_tree(inode)?;
        match inode.directory_storage_kind()? {
            DirectoryStorageKind::Linear => {
                let block_count = round_up_div(
                    inode.size().bytes(),
                    u64::from(self.mutation.volume.superblock.block_size().bytes()),
                )?;
                let plain_name = query.plain_bytewise_name(inode);
                for logical in 0..block_count {
                    let physical = match tree.map_logical(LogicalBlock::try_from(logical)?) {
                        BlockMapping::Physical(physical) => physical,
                        BlockMapping::Uninitialized | BlockMapping::Hole => {
                            return Err(Error::InvalidDirectoryEntry);
                        }
                    };
                    if matches!(purpose, DirectoryLookupPurpose::Probe)
                        && !inode.flags().has_inline_data()
                        && let Some(name) = plain_name
                        && let Some(staged) = self.mutation.directory_updates.get(physical)
                    {
                        let width =
                            usize::try_from(self.mutation.volume.superblock.block_size().bytes())
                                .map_err(|_| Error::ArithmeticOverflow)?;
                        if staged.len() != width {
                            return Err(Error::InvalidDirectoryEntry);
                        }
                        let checksum = self.mutation.volume.directory_checksum(inode);
                        let encoding = DirectoryEntryEncoding::for_inode(inode);
                        if !inode.protection().is_verity() {
                            if let Some(entry) = DirectoryBlock::probe_name_in_staged_image(
                                staged, checksum, encoding, name,
                            )? {
                                return Ok(Some(DirectoryLookupHit::StagedProbe(entry)));
                            }
                            continue;
                        }
                        if let Some((block, entry)) = DirectoryBlock::find_name_in_staged_image(
                            staged, checksum, encoding, name,
                        )? {
                            return Ok(Some(DirectoryLookupHit::Located(DirectoryEntryLocation {
                                physical,
                                block,
                                entry,
                            })));
                        }
                        continue;
                    }

                    let block = self
                        .mutation
                        .read_mutation_directory_block_at(inode, physical)?;
                    let selected = match plain_name {
                        Some(name) => block.find_name(name)?,
                        None => query.find(
                            block.entries()?,
                            self.crypto,
                            self.mutation.volume.superblock.name_semantics(inode)?,
                        )?,
                    };
                    if let Some(entry) = selected {
                        return Ok(Some(DirectoryLookupHit::Located(DirectoryEntryLocation {
                            physical,
                            block,
                            entry,
                        })));
                    }
                }
                Ok(None)
            }
            DirectoryStorageKind::HTree => {
                if query
                    .exact()
                    .is_some_and(|name| matches!(name.bytes(), b"." | b".."))
                {
                    return Err(Error::InvalidDirectoryEntry);
                }
                let mut context = self.mutation.mutation_htree_context(
                    inode,
                    &tree,
                    HtreePathTarget::Query(query),
                    drop,
                )?;
                let major = context.initial_major;
                loop {
                    let (physical, block) = self.mutation.read_mutation_directory_block(
                        inode,
                        &tree,
                        context.path.leaf()?,
                    )?;
                    let selected = match (query.plain_bytewise_name(inode), context.hash) {
                        (Some(name), DirectoryIndexHash::Computed(scheme)) => block
                            .find_bytewise_htree_name(name, scheme, || context.path.hash_range())?,
                        _ => {
                            let entries = block.entries()?;
                            context.path.hash_range()?.validate_leaf(
                                &entries,
                                context.hash,
                                self.mutation.volume.superblock.name_semantics(inode)?,
                            )?;
                            query.find(
                                entries,
                                self.crypto,
                                self.mutation.volume.superblock.name_semantics(inode)?,
                            )?
                        }
                    };
                    if let Some(entry) = selected {
                        return Ok(Some(DirectoryLookupHit::Located(DirectoryEntryLocation {
                            physical,
                            block,
                            entry,
                        })));
                    }
                    if !self.mutation.advance_mutation_htree_path(
                        inode,
                        &tree,
                        &mut context.path,
                    )? || context.path.boundary()? & !1 != major
                    {
                        return Ok(None);
                    }
                }
            }
        }
    }
}

impl MetadataMutation<'_, '_> {
    /// Edits already encoded names; callers own access checks, cryptography, timestamps and inode publication.
    /// # Errors
    /// Returns malformed storage, unsupported indexing, allocation or serialization failure.
    fn insert_encoded_directory_entry(
        &mut self,
        raw_parent: &mut LiveInodeRecord,
        entry: RawDirectoryEntry,
    ) -> Result<()> {
        let parent_inode = raw_parent.parse()?;
        if matches!(
            parent_inode.directory_storage_kind()?,
            DirectoryStorageKind::HTree
        ) {
            return self.insert_htree_directory_entry(raw_parent, &parent_inode, entry);
        }

        let mut tree = self.mutable_extent_tree(&parent_inode)?;
        if tree.contains_uninitialized() {
            return Err(Error::UnsupportedInodeMutation);
        }
        let block_size = self.volume.superblock.block_size();
        let block_size_u64 = u64::from(block_size.bytes());
        let block_count = round_up_div(parent_inode.size().bytes(), block_size_u64)?;
        let reuse_staged = !parent_inode.flags().has_inline_data()
            && !parent_inode.flags().has_casefold()
            && !parent_inode.protection().is_encrypted();
        for logical in 0..block_count {
            let physical = match tree.map_logical(LogicalBlock::try_from(logical)?) {
                BlockMapping::Physical(physical) => physical,
                BlockMapping::Uninitialized | BlockMapping::Hole => {
                    return Err(Error::InvalidDirectoryEntry);
                }
            };
            let block = if reuse_staged
                && let Some(staged) = self.directory_updates.get_mut(physical)
            {
                let block_bytes =
                    usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
                if staged.len() != block_bytes {
                    return Err(Error::InvalidDirectoryEntry);
                }
                let checksum = self.volume.directory_checksum(&parent_inode);
                let encoding = DirectoryEntryEncoding::for_inode(&parent_inode);
                // On an exact ext4 block, insert checks the full leaf before updating a fit.
                // Its checked aligned record, bounded name and verified tail make the stores
                // infallible after that point, so error and no-fit keep the old bytes.
                let mut block = DirectoryBlock::new(core::mem::take(staged), checksum, encoding);
                let attempted = block.insert(&entry);
                *staged = block.into_bytes();
                if attempted? {
                    return Ok(());
                }
                None
            } else {
                let mut block = self.read_mutation_directory_block_at(&parent_inode, physical)?;
                if block.insert(&entry)? {
                    self.directory_updates.stage(physical, block.into_bytes())?;
                    return Ok(());
                }
                Some(block)
            };
            if block_count == 1
                && !matches!(
                    self.volume.superblock.directory_indexing(),
                    DirectoryIndexing::Disabled
                )
            {
                // The staged no-fit probe has already restored the original slot.
                let block = match block {
                    Some(block) => block,
                    None => self.read_mutation_directory_block_at(&parent_inode, physical)?,
                };
                return self.convert_linear_directory_to_htree(
                    raw_parent,
                    &parent_inode,
                    tree,
                    entry,
                    (physical, block),
                );
            }
        }

        let logical_block = LogicalBlock::try_from(block_count)?;
        let new_physical = self.allocate_extent_block(&tree, logical_block, 1)?;
        tree.insert_or_extend_initialized(logical_block, new_physical)?;

        // This fresh leaf has no predecessor records to search or authenticate.
        let block = DirectoryBlock::from_entries(
            usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?,
            self.volume.directory_checksum(&parent_inode),
            core::slice::from_ref(&entry),
            DirectoryEntryEncoding::for_inode(&parent_inode),
        )
        .map_err(|error| match error {
            Error::NoSpace => Error::InvalidDirectoryEntry,
            error => error,
        })?;
        self.directory_updates
            .stage(new_physical, block.into_bytes())?;
        let new_parent_size = FileSize::from_bytes(
            parent_inode
                .size()
                .bytes()
                .checked_add(block_size_u64)
                .ok_or(Error::ArithmeticOverflow)?,
        );
        let encoded_size = self
            .volume
            .superblock
            .inode_data_encoding()
            .encode_directory_size(DirectorySize::from_bytes(new_parent_size.bytes()))?;
        raw_parent.set_encoded_size(encoded_size)?;
        self.stage_extent_tree(raw_parent, tree)?;
        Ok(())
    }

    /// Inserts one child through the selected HTree leaf and propagates only required splits.
    /// # Errors
    ///
    /// Returns an error when routing or leaf data is invalid, a split cannot be represented, the
    /// configured index depth is exhausted, allocation fails, or staging cannot complete.
    fn insert_htree_directory_entry(
        &mut self,
        raw_parent: &mut LiveInodeRecord,
        parent_inode: &Inode,
        entry: RawDirectoryEntry,
    ) -> Result<()> {
        let mut tree = self.mutable_extent_tree(parent_inode)?;
        if tree.contains_uninitialized() {
            return Err(Error::UnsupportedInodeMutation);
        }
        let checksum = self.volume.directory_checksum(parent_inode);
        let context = self.mutation_htree_context(
            parent_inode,
            &tree,
            HtreePathTarget::Query(DirectoryLookup::Stored(&entry)),
            DirectoryBlock::into_bytes,
        )?;
        let leaf_logical = context.path.leaf()?;
        let (leaf_physical, mut leaf) =
            self.read_mutation_directory_block(parent_inode, &tree, leaf_logical)?;
        let range = context.path.hash_range()?;
        let (entries, names) = if let DirectoryIndexHash::Computed(scheme) = context.hash
            && !parent_inode.protection().is_encrypted()
            && !parent_inode.flags().has_casefold()
        {
            leaf.validate_bytewise_htree_leaf(scheme, range)?;
            (None, NameSemantics::Bytewise)
        } else if let DirectoryIndexHash::Computed(scheme) = context.hash
            && parent_inode.flags().has_casefold()
            && !parent_inode.protection().is_encrypted()
            && !parent_inode.protection().is_verity()
            && let Ok(names @ NameSemantics::Folded(_)) =
                self.volume.superblock.name_semantics(parent_inode)
            && leaf
                .validate_fitting_folded_htree_leaf(&entry, scheme, range, names)
                .unwrap_or(false)
        {
            (None, names)
        } else {
            // Splits and inconclusive probes keep owned decoding before route validation.
            let entries = leaf.entries()?;
            let names = self.volume.superblock.name_semantics(parent_inode)?;
            range.validate_leaf(&entries, context.hash, names)?;
            (Some(entries), names)
        };
        if leaf.insert(&entry)? {
            drop(entries);
            // The owned root image and route tables are only needed to propagate a split.
            drop(context);
            self.directory_updates
                .stage(leaf_physical, leaf.into_bytes())?;
            return Ok(());
        }
        // A no-fit insert has not changed the image. Own the original rows only for a split.
        let mut entries = match entries {
            Some(entries) => entries,
            None => leaf.entries()?,
        };
        drop(leaf);

        if context.path.all_indexes_full()
            && context.path.depth()
                >= self
                    .volume
                    .superblock
                    .directory_indexing()
                    .require_supported()?
        {
            return Err(Error::DirectoryIndexFull);
        }
        let hash = context.hash;
        entries.try_push(entry)?;
        let entries = ordered_directory_entries(entries, hash, names)?;
        let split_at = self.directory_leaf_split(&entries, checksum)?;
        let (left_entries, right_entries) = entries
            .split_at_checked(split_at)
            .ok_or(Error::InvalidDirectoryEntry)?;
        let left_last_hash = hash
            .entry_hash(
                left_entries.last().ok_or(Error::InvalidDirectoryEntry)?,
                names,
            )?
            .major;
        let right_first_hash = hash
            .entry_hash(
                right_entries.first().ok_or(Error::InvalidDirectoryEntry)?,
                names,
            )?
            .major;
        let boundary = right_first_hash | u32::from(left_last_hash == right_first_hash);
        let block_bytes = usize::try_from(self.volume.superblock.block_size().bytes())
            .map_err(|_| Error::ArithmeticOverflow)?;
        let left = DirectoryBlock::from_entries(
            block_bytes,
            checksum,
            left_entries,
            DirectoryEntryEncoding::for_inode(parent_inode),
        )?;
        let right = DirectoryBlock::from_entries(
            block_bytes,
            checksum,
            right_entries,
            DirectoryEntryEncoding::for_inode(parent_inode),
        )?;
        drop(entries);
        let mut next_logical = round_up_div(
            parent_inode.size().bytes(),
            u64::from(self.volume.superblock.block_size().bytes()),
        )?;
        let (right_logical, right_physical) =
            self.allocate_directory_block(&mut tree, &mut next_logical)?;
        self.directory_updates
            .stage(leaf_physical, left.into_bytes())?;
        self.directory_updates
            .stage(right_physical, right.into_bytes())?;
        self.propagate_htree_route(
            parent_inode,
            &mut tree,
            &mut next_logical,
            context,
            DxEntry::new(boundary, right_logical)?,
        )?;
        self.finish_directory_growth(raw_parent, tree, next_logical)
    }

    /// Selects the deterministic byte-balanced split that leaves both leaf halves representable.
    /// # Errors
    ///
    /// Returns an error when record lengths overflow or no split can fit both resulting leaves.
    fn directory_leaf_split(
        &self,
        entries: &[RawDirectoryEntry],
        checksum: DirectoryChecksum,
    ) -> Result<usize> {
        let usable = usize::try_from(self.volume.superblock.block_size().bytes())
            .map_err(|_| Error::ArithmeticOverflow)?
            .checked_sub(checksum.dirent_tail_bytes())
            .ok_or(Error::InvalidDirectoryEntry)?;
        let mut total = 0_usize;
        for entry in entries {
            total = total
                .checked_add(entry.encoded_len()?)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        let mut left = 0_usize;
        let mut selected = None;
        for split in 1..entries.len() {
            let prior = split.checked_sub(1).ok_or(Error::ArithmeticOverflow)?;
            left = left
                .checked_add(
                    entries
                        .get(prior)
                        .ok_or(Error::InvalidDirectoryEntry)?
                        .encoded_len()?,
                )
                .ok_or(Error::ArithmeticOverflow)?;
            let right = total.checked_sub(left).ok_or(Error::ArithmeticOverflow)?;
            if left > usable || right > usable {
                continue;
            }
            let difference = left.abs_diff(right);
            if selected
                .as_ref()
                .is_none_or(|(_, best_difference)| difference < *best_difference)
            {
                selected = Some((split, difference));
            }
        }
        selected
            .map(|(split, _)| split)
            .ok_or(Error::InvalidDirectoryEntry)
    }

    /// Propagates one new child route, splitting index nodes by median and growing the root.
    /// # Errors
    ///
    /// Returns an error when a path route is invalid, the permitted index depth is exhausted, a
    /// node image cannot be represented, allocation fails, or staging cannot complete.
    fn propagate_htree_route(
        &mut self,
        inode: &Inode,
        tree: &mut MutableExtentTree,
        next_logical: &mut u64,
        mut context: HtreeMutationContext<Vec<u8>>,
        mut route: DxEntry,
    ) -> Result<()> {
        let checksum = self.volume.directory_checksum(inode);
        let block_bytes = usize::try_from(self.volume.superblock.block_size().bytes())
            .map_err(|_| Error::ArithmeticOverflow)?;
        let depth = context.path.depth();
        for level_index in (0..context.path.level_count()).rev() {
            let level = context
                .path
                .level_mut(level_index)
                .ok_or(Error::InvalidDirectoryEntry)?;
            let Some(split) = level.insert_after(route)? else {
                if level_index == 0 {
                    write_htree_root_index(
                        &mut context.root_bytes,
                        context.hash,
                        depth,
                        level.index(),
                        checksum,
                    )?;
                    self.directory_updates
                        .stage(level.location(), context.root_bytes)?;
                } else {
                    let mut bytes = memory::repeated_vec(0_u8, block_bytes)?;
                    write_htree_node(&mut bytes, level.index(), checksum)?;
                    self.directory_updates.stage(level.location(), bytes)?;
                }
                return Ok(());
            };
            if level_index == 0 {
                let maximum = self
                    .volume
                    .superblock
                    .directory_indexing()
                    .require_supported()?;
                let new_depth = depth.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                if new_depth > maximum {
                    return Err(Error::DirectoryIndexFull);
                }
                let boundary = split.boundary();
                let left = level.index().to_node(block_bytes, checksum)?;
                let right = split.into_right().to_node(block_bytes, checksum)?;
                let (left_logical, left_physical) =
                    self.allocate_directory_block(tree, next_logical)?;
                let (right_logical, right_physical) =
                    self.allocate_directory_block(tree, next_logical)?;
                let mut left_bytes = memory::repeated_vec(0_u8, block_bytes)?;
                write_htree_node(&mut left_bytes, &left, checksum)?;
                let mut right_bytes = memory::repeated_vec(0_u8, block_bytes)?;
                write_htree_node(&mut right_bytes, &right, checksum)?;
                let mut root_routes = Vec::new();
                root_routes.try_push(DxEntry::new(0, left_logical)?)?;
                root_routes.try_push(DxEntry::new(boundary, right_logical)?)?;
                let root_index = DxIndex::root(block_bytes, checksum, root_routes)?;
                write_htree_root_index(
                    &mut context.root_bytes,
                    context.hash,
                    new_depth,
                    &root_index,
                    checksum,
                )?;
                self.directory_updates.stage(left_physical, left_bytes)?;
                self.directory_updates.stage(right_physical, right_bytes)?;
                self.directory_updates
                    .stage(level.location(), context.root_bytes)?;
                return Ok(());
            }
            let boundary = split.boundary();
            let right = split.into_right();
            let mut left_bytes = memory::repeated_vec(0_u8, block_bytes)?;
            write_htree_node(&mut left_bytes, level.index(), checksum)?;
            self.directory_updates.stage(level.location(), left_bytes)?;
            let (right_logical, right_physical) =
                self.allocate_directory_block(tree, next_logical)?;
            let mut right_bytes = memory::repeated_vec(0_u8, block_bytes)?;
            write_htree_node(&mut right_bytes, &right, checksum)?;
            self.directory_updates.stage(right_physical, right_bytes)?;
            route = DxEntry::new(boundary, right_logical)?;
        }
        Err(Error::InvalidDirectoryEntry)
    }

    /// Converts a one-block linear directory into a root plus the minimum indexed leaf set.
    /// # Errors
    ///
    /// Returns an error when the linear block is malformed, the new leaf or root cannot be
    /// represented, allocation fails, or the staged directory growth cannot be published.
    fn convert_linear_directory_to_htree(
        &mut self,
        raw_parent: &mut LiveInodeRecord,
        parent_inode: &Inode,
        mut tree: MutableExtentTree,
        entry: RawDirectoryEntry,
        (root_physical, block): (BlockAddress, DirectoryBlock),
    ) -> Result<()> {
        let checksum = self.volume.directory_checksum(parent_inode);
        let mut children = block.entries()?;
        // The parser owns every name; the old raw block is no longer used.
        drop(block);
        let dot_inode = children
            .iter()
            .find(|candidate| candidate.name().bytes() == b".")
            .map(RawDirectoryEntry::inode)
            .ok_or(Error::InvalidDirectoryEntry)?;
        let parent_inode_id = children
            .iter()
            .find(|candidate| candidate.name().bytes() == b"..")
            .map(RawDirectoryEntry::inode)
            .ok_or(Error::InvalidDirectoryEntry)?;
        if dot_inode != parent_inode.id() {
            return Err(Error::InvalidDirectoryEntry);
        }
        let hash = if DirectoryEntryEncoding::for_inode(parent_inode)
            == DirectoryEntryEncoding::EncryptedCasefold
        {
            DirectoryIndexHash::StoredKeyed
        } else {
            DirectoryIndexHash::Computed(DirectoryHashScheme::from_metadata(
                self.volume.superblock.directory_hash_seed(),
                self.volume.superblock.default_directory_hash_version(),
                self.volume.superblock.directory_hash_signedness(),
            ))
        };
        children.retain(|child| !matches!(child.name().bytes(), b"." | b".."));
        children.try_push(entry)?;
        let names = self.volume.superblock.name_semantics(parent_inode)?;
        let children = ordered_directory_entries(children, hash, names)?;
        let block_bytes = usize::try_from(self.volume.superblock.block_size().bytes())
            .map_err(|_| Error::ArithmeticOverflow)?;
        let mut next_logical = 1_u64;
        let mut routes = Vec::new();
        match DirectoryBlock::from_entries(
            block_bytes,
            checksum,
            &children,
            DirectoryEntryEncoding::for_inode(parent_inode),
        ) {
            Ok(leaf) => {
                drop(children);
                let (leaf_logical, leaf_physical) =
                    self.allocate_directory_block(&mut tree, &mut next_logical)?;
                routes.try_push(DxEntry::new(0, leaf_logical)?)?;
                self.directory_updates
                    .stage(leaf_physical, leaf.into_bytes())?;
            }
            Err(Error::NoSpace) => {
                let split_at = self.directory_leaf_split(&children, checksum)?;
                let (left_entries, right_entries) = children
                    .split_at_checked(split_at)
                    .ok_or(Error::InvalidDirectoryEntry)?;
                let left_last_hash = hash
                    .entry_hash(
                        left_entries.last().ok_or(Error::InvalidDirectoryEntry)?,
                        names,
                    )?
                    .major;
                let right_first_hash = hash
                    .entry_hash(
                        right_entries.first().ok_or(Error::InvalidDirectoryEntry)?,
                        names,
                    )?
                    .major;
                let boundary = right_first_hash | u32::from(left_last_hash == right_first_hash);
                let left = DirectoryBlock::from_entries(
                    block_bytes,
                    checksum,
                    left_entries,
                    DirectoryEntryEncoding::for_inode(parent_inode),
                )?;
                let right = DirectoryBlock::from_entries(
                    block_bytes,
                    checksum,
                    right_entries,
                    DirectoryEntryEncoding::for_inode(parent_inode),
                )?;
                drop(children);
                let (left_logical, left_physical) =
                    self.allocate_directory_block(&mut tree, &mut next_logical)?;
                let (right_logical, right_physical) =
                    self.allocate_directory_block(&mut tree, &mut next_logical)?;
                routes.try_push(DxEntry::new(0, left_logical)?)?;
                routes.try_push(DxEntry::new(boundary, right_logical)?)?;
                self.directory_updates
                    .stage(left_physical, left.into_bytes())?;
                self.directory_updates
                    .stage(right_physical, right.into_bytes())?;
            }
            Err(error) => return Err(error),
        }
        let root_index = DxIndex::root(block_bytes, checksum, routes)?;
        let root = create_htree_root(
            block_bytes,
            parent_inode.id(),
            parent_inode_id,
            hash,
            &root_index,
            checksum,
        )?;
        self.directory_updates.stage(root_physical, root)?;
        raw_parent.mark_indexed_directory()?;
        self.finish_directory_growth(raw_parent, tree, next_logical)
    }

    /// Allocates and maps the next directory logical block.
    /// # Errors
    ///
    /// Returns an error when the logical block is outside the HTree address domain, cluster
    /// allocation fails, or the extent mapping cannot be extended.
    fn allocate_directory_block(
        &mut self,
        tree: &mut MutableExtentTree,
        next_logical: &mut u64,
    ) -> Result<(u32, BlockAddress)> {
        let logical = u32::try_from(*next_logical).map_err(|_| Error::DirectoryIndexFull)?;
        DxEntry::new(0, logical)?;
        let logical_block = LogicalBlock::try_from(*next_logical)?;
        let physical = self.allocate_extent_block(tree, logical_block, 1)?;
        tree.insert_or_extend_initialized(logical_block, physical)?;
        *next_logical = next_logical
            .checked_add(1)
            .ok_or(Error::ArithmeticOverflow)?;
        Ok((logical, physical))
    }

    /// Derives directory size and allocation from the staged layout; the caller owns timestamps.
    /// # Errors
    ///
    /// Returns an error when size encoding or extent staging cannot represent the completed growth.
    fn finish_directory_growth(
        &mut self,
        raw_parent: &mut LiveInodeRecord,
        tree: MutableExtentTree,
        block_count: u64,
    ) -> Result<()> {
        let size = FileSize::from_bytes(
            block_count
                .checked_mul(u64::from(self.volume.superblock.block_size().bytes()))
                .ok_or(Error::ArithmeticOverflow)?,
        );
        let encoded = self
            .volume
            .superblock
            .inode_data_encoding()
            .encode_directory_size(DirectorySize::from_bytes(size.bytes()))?;
        raw_parent.set_encoded_size(encoded)?;
        self.stage_extent_tree(raw_parent, tree)
    }

    /// Visits non-dot child IDs in the current staged directory view until the visitor stops.
    /// The whole leaf and any hash route are authenticated before the visitor observes a child.
    /// # Errors
    /// Returns malformed layout/routes, allocation, suspended reads or the visitor's failure.
    pub(super) fn visit_directory_children(
        &mut self,
        inode: &Inode,
        mut visit: impl FnMut(&mut Self, InodeId) -> Result<ControlFlow<()>>,
    ) -> Result<ControlFlow<()>> {
        if inode.kind() != InodeKind::Directory {
            return Err(Error::WrongInodeKind);
        }
        if let InodeStorage::InlineData(data) = inode.storage() {
            // Inode admission already excludes indexed and encrypted inline storage.
            if !inode.flags().has_casefold()
                && let InodeInlineData::Directory { first, second, .. } = data
            {
                return RawDirectoryEntry::visit_inline_child_ids(
                    [first.as_slice(), second.as_slice()],
                    |id| visit(self, id),
                );
            }
            return self
                .visit_owned_directory_children(data.directory_entries(inode.id())?, &mut visit);
        }
        let tree = self.mutable_extent_tree(inode)?;
        match inode.directory_storage_kind()? {
            DirectoryStorageKind::Linear => {
                let blocks = round_up_div(
                    inode.size().bytes(),
                    u64::from(self.volume.superblock.block_size().bytes()),
                )?;
                for logical in 0..blocks {
                    let (_, block) = self.read_mutation_directory_block(
                        inode,
                        &tree,
                        LogicalBlock::try_from(logical)?,
                    )?;
                    if block
                        .visit_linear_child_ids(|id| visit(self, id))?
                        .is_break()
                    {
                        return Ok(ControlFlow::Break(()));
                    }
                }
            }
            DirectoryStorageKind::HTree => {
                let mut context =
                    self.mutation_htree_context(inode, &tree, HtreePathTarget::First, drop)?;
                loop {
                    let (_, block) =
                        self.read_mutation_directory_block(inode, &tree, context.path.leaf()?)?;
                    let entries = block.entries()?;
                    context.path.hash_range()?.validate_leaf(
                        &entries,
                        context.hash,
                        self.volume.superblock.name_semantics(inode)?,
                    )?;
                    if self
                        .visit_owned_directory_children(entries, &mut visit)?
                        .is_break()
                    {
                        return Ok(ControlFlow::Break(()));
                    }
                    if !self.advance_mutation_htree_path(inode, &tree, &mut context.path)? {
                        break;
                    }
                }
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    /// Projects the already validated inline or HTree entries in their original order.
    /// # Errors
    /// Returns the first visitor error.
    fn visit_owned_directory_children(
        &mut self,
        entries: Vec<RawDirectoryEntry>,
        visit: &mut impl FnMut(&mut Self, InodeId) -> Result<ControlFlow<()>>,
    ) -> Result<ControlFlow<()>> {
        for entry in entries {
            if !matches!(entry.name().bytes(), b"." | b"..")
                && visit(self, entry.inode())?.is_break()
            {
                return Ok(ControlFlow::Break(()));
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    /// Empty-directory admission observes the same staged leaves as namespace recovery.
    /// # Errors
    /// Returns malformed directory storage, routes or source reads.
    pub(super) fn directory_is_empty(&mut self, inode: &Inode) -> Result<bool> {
        Ok(self
            .visit_directory_children(inode, |_, _| Ok(ControlFlow::Break(())))?
            .is_continue())
    }

    /// Directory link counts are structural postconditions, independent of replay attempt counts.
    /// # Errors
    /// Returns invalid children, malformed routes, source reads or count-field overflow.
    pub(super) fn recount_replayed_directory_links(
        &mut self,
        program: &crate::disk_format::journal::fast_commit::DeltaProgram,
        retirement: &super::fast_commit::ReplayRetirement<'_>,
    ) -> Result<()> {
        for offset in 0..self.inode_updates.len() {
            let StagedInodeRecord::Live(predecessor) = self
                .inode_updates
                .record_at(offset)
                .ok_or(Error::InvalidInode)?
            else {
                continue;
            };
            let inode = predecessor.parse()?;
            if inode.kind() != InodeKind::Directory {
                continue;
            }
            let normalize_uncounted = inode.links_count().known_count().is_none()
                && !inode.flags().has_indexed_directory();
            let mut structural_change = normalize_uncounted;
            for record in program.records() {
                if let crate::disk_format::journal::fast_commit::ParsedDelta::Namespace {
                    parent,
                    inode: child,
                    ..
                } = record
                    && *parent == inode.id()
                    && (program.replaces(*child)
                        || retirement.awaits_reclaim(*child)
                        || self.replay_inode_bit(*child)? == BitmapBitState::Free
                        || self.replayed_entry_kind(*child)? == DirectoryEntryKind::Directory)
                {
                    structural_change = true;
                    break;
                }
            }
            if !structural_change {
                continue;
            }
            let mut links = Ext4LinkCount::TWO;
            let _complete = self.visit_directory_children(&inode, |mutation, child| {
                mutation.count_directory_child(child, &inode, &mut links)?;
                Ok(ControlFlow::Continue(()))
            })?;
            let (edit, mut raw) = self.edit_live_inode(inode.id())?;
            raw.replace_directory_links(links)?;
            self.inode_updates.finish_edit(edit, raw.into())?;
        }
        Ok(())
    }

    /// Entry type of a linked inode, read from its staged or committed record.
    /// # Errors
    /// Returns an inode that is not linked, invalid metadata, source I/O or allocation failure.
    fn replayed_entry_kind(&mut self, inode: InodeId) -> Result<DirectoryEntryKind> {
        let record = match self.inode_updates.find(inode) {
            Some(StagedInodeRecord::Special(record)) => {
                return Ok(special_entry_kind(record.kind()));
            }
            Some(record) => return Ok(directory_entry_kind(record.live()?.parse()?.kind())),
            None => NamedInodeRecord::parse(self.volume.read_raw_inode_record(inode)?)?,
        };
        Ok(match record {
            NamedInodeRecord::Stream(record) => directory_entry_kind(record.parse()?.kind()),
            NamedInodeRecord::Special(record) => special_entry_kind(record.kind()),
        })
    }

    /// Counts a child using its validated inode kind, without relying on the dirent type hint.
    /// # Errors
    /// Returns invalid namespace identities, source I/O, allocation or directory-count overflow.
    fn count_directory_child(
        &mut self,
        child: InodeId,
        parent: &Inode,
        links: &mut Ext4LinkCount,
    ) -> Result<()> {
        self.volume.superblock.require_namespace_inode(child)?;
        if self.replayed_entry_kind(child)? == DirectoryEntryKind::Directory {
            *links = links.directory_incremented(
                self.volume
                    .superblock
                    .inode_data_encoding()
                    .directory_links(),
                parent.flags().has_indexed_directory(),
            )?;
        }
        Ok(())
    }

    /// Reads one logical directory block, preferring this transaction's newest staged image.
    /// # Errors
    ///
    /// Returns an error when the logical block is outside the semantic directory size, is not
    /// physically mapped, has an invalid staged length, or cannot be read or allocated.
    fn read_mutation_directory_block(
        &mut self,
        inode: &Inode,
        tree: &MutableExtentTree,
        logical: LogicalBlock,
    ) -> Result<(BlockAddress, DirectoryBlock)> {
        let block_count = round_up_div(
            inode.size().bytes(),
            u64::from(self.volume.superblock.block_size().bytes()),
        )?;
        if logical.as_u64() >= block_count {
            return Err(Error::InvalidDirectoryEntry);
        }
        let physical = match tree.map_logical(logical) {
            BlockMapping::Physical(physical) => physical,
            BlockMapping::Uninitialized | BlockMapping::Hole => {
                return Err(Error::InvalidDirectoryEntry);
            }
        };
        Ok((
            physical,
            self.read_mutation_directory_block_at(inode, physical)?,
        ))
    }

    /// Reads the exact staged or committed block after the caller resolves its logical mapping.
    /// # Errors
    /// Rejects the wrong staged width and propagates backing reads and allocation failures.
    fn read_mutation_directory_block_at(
        &mut self,
        inode: &Inode,
        physical: BlockAddress,
    ) -> Result<DirectoryBlock> {
        let block_size = self.volume.superblock.block_size();
        let block_bytes =
            usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        let bytes = if let Some(staged) = self.directory_updates.get(physical) {
            if staged.len() != block_bytes {
                return Err(Error::InvalidDirectoryEntry);
            }
            memory::copied_slice(staged)?
        } else {
            let mut bytes = memory::repeated_vec(0_u8, block_bytes)?;
            self.volume
                .device
                .read_metadata_exact_at(block_size.offset_of(physical)?, &mut bytes)?;
            bytes
        };
        Ok(DirectoryBlock::new(
            bytes,
            self.volume.directory_checksum(inode),
            DirectoryEntryEncoding::for_inode(inode),
        ))
    }

    /// Builds one staged-aware HTree path for a primary hash.
    /// Only callers that may split the index keep the serialized root during descent.
    /// # Errors
    ///
    /// Returns an error when the root or an interior node is malformed, the configured depth is
    /// unsupported, a route cycles, or a selected block cannot be read.
    fn mutation_htree_context<Root>(
        &mut self,
        inode: &Inode,
        tree: &MutableExtentTree,
        target: HtreePathTarget<'_>,
        root_image: impl FnOnce(DirectoryBlock) -> Root,
    ) -> Result<HtreeMutationContext<Root>> {
        let checksum = self.volume.directory_checksum(inode);
        let (root_physical, root_block) =
            self.read_mutation_directory_block(inode, tree, LogicalBlock::try_from(0_u64)?)?;
        let root = HtreeRoot::parse(
            root_block.bytes(),
            inode.id(),
            self.volume.superblock.directory_hash_seed(),
            self.volume.superblock.directory_hash_signedness(),
            self.volume
                .superblock
                .directory_indexing()
                .require_supported()?,
            checksum,
            DirectoryEntryEncoding::for_inode(inode),
        )?;
        let major = match target {
            HtreePathTarget::Query(query) => query.major(
                root.hash_profile(),
                self.volume.superblock.name_semantics(inode)?,
            )?,
            HtreePathTarget::First => 0,
        };
        let hash = root.hash_profile();
        let depth = root.indirect_levels();
        let mut path = HtreePath::new(root.into_index(), depth, major, root_physical)?;
        let root_bytes = root_image(root_block);
        self.complete_mutation_htree_descent(inode, tree, &mut path)?;
        Ok(HtreeMutationContext {
            hash,
            initial_major: major,
            root_bytes,
            path,
        })
    }

    /// Walks the selected route using the staged extent and directory images.
    /// # Errors
    /// Returns invalid routes, checksum or staged storage failures.
    fn complete_mutation_htree_descent(
        &mut self,
        inode: &Inode,
        tree: &MutableExtentTree,
        path: &mut HtreePath<BlockAddress>,
    ) -> Result<()> {
        let checksum = self.volume.directory_checksum(inode);
        path.descend_with(|logical| {
            let (physical, block) = self.read_mutation_directory_block(inode, tree, logical)?;
            Ok((DxIndex::parse_node(block.bytes(), checksum)?, physical))
        })
    }

    /// Advances to the next leaf in staged index order.
    /// # Errors
    /// Returns routing, checksum or staged storage failures.
    fn advance_mutation_htree_path(
        &mut self,
        inode: &Inode,
        tree: &MutableExtentTree,
        path: &mut HtreePath<BlockAddress>,
    ) -> Result<bool> {
        if !path.advance_route()? {
            return Ok(false);
        }
        self.complete_mutation_htree_descent(inode, tree, path)?;
        Ok(true)
    }
}

/// Retains checked comparison bytes without keeping heap storage across candidate checks.
enum InlineWantedKey<'a> {
    Borrowed(&'a [u8]),
    Buffered { bytes: [u8; 24], len: u8 },
}

impl<'a> InlineWantedKey<'a> {
    /// Keeps a borrowed key or copies a short owned result, leaving longer owned keys uncached.
    fn from_checked(key: NameKey<'a>) -> Option<Self> {
        match key {
            NameKey::Opaque(bytes) | NameKey::Identity(bytes) | NameKey::BorrowedPrefix(bytes) => {
                Some(Self::Borrowed(bytes))
            }
            NameKey::Unicode(normalized) => {
                let len = u8::try_from(normalized.len()).ok()?;
                let mut bytes = [0; 24];
                memory::copy_exact(bytes.get_mut(..usize::from(len))?, &normalized).ok()?;
                Some(Self::Buffered { bytes, len })
            }
        }
    }

    /// Borrows only the complete, already checked comparison bytes.
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Borrowed(bytes) => Some(bytes),
            Self::Buffered { bytes, len } => bytes.get(..usize::from(*len)),
        }
    }
}

/// Decodes both inline regions before comparing their names in storage order.
/// # Errors
/// Propagates region decoding, encoding, or allocation failures. Each candidate is
/// validated before consulting the wanted key; an empty directory needs no wanted key.
fn contains_inline_folded_name(
    first: &DirectoryBlock,
    second: &DirectoryBlock,
    names: NameSemantics,
    name: &Ext4Name,
) -> Result<bool> {
    let candidates = first.entries()?.into_iter().chain(second.entries()?);
    let mut wanted = None;
    for candidate in candidates {
        let left = names.key(candidate.name().bytes())?;
        if let Some(right) = wanted.as_ref().and_then(InlineWantedKey::bytes) {
            if left.bytes() == right {
                return Ok(true);
            }
            continue;
        }
        let right = names.key(name.bytes())?;
        if left.bytes() == right.bytes() {
            return Ok(true);
        }
        // The name and mount encoding are unchanged in this edit. Drop any owned
        // normalized buffer before normalizing another candidate.
        wanted = InlineWantedKey::from_checked(right);
    }
    Ok(false)
}

/// Checks both complete inline regions before reporting a bytewise duplicate.
/// # Errors
/// Returns a checksum or record decoding failure from either region, in storage order.
fn contains_inline_bytewise_name(
    first: &DirectoryBlock,
    second: &DirectoryBlock,
    name: &Ext4Name,
) -> Result<bool> {
    let first_contains = first.contains_name(name)?;
    let second_contains = second.contains_name(name)?;
    Ok(first_contains || second_contains)
}

/// Sorts immutable entry/hash pairs so normalization and its fallible allocations precede sorting.
/// Bytewise directories retain their allocation-free comparator.
/// # Errors
/// Returns invalid encoding, normalization allocation or fallible sorting failures.
fn ordered_directory_entries(
    mut entries: Vec<RawDirectoryEntry>,
    hash: DirectoryIndexHash,
    names: crate::disk_format::name::NameSemantics,
) -> Result<Vec<RawDirectoryEntry>> {
    if let DirectoryIndexHash::Computed(scheme) = hash
        && names == crate::disk_format::name::NameSemantics::Bytewise
    {
        crate::order::heap_sort_by(&mut entries, |left, right| {
            scheme
                .hash(left.name().bytes())
                .cmp(&scheme.hash(right.name().bytes()))
                .then(left.name().bytes().cmp(right.name().bytes()))
        })?;
        return Ok(entries);
    }
    let mut keyed = Vec::new();
    keyed
        .try_reserve_exact(entries.len())
        .map_err(|_| Error::OutOfMemory)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the unbounded range is exactly the complete owned vector; its capacity is retained for reordered entries"
    )]
    for entry in entries.drain(..) {
        keyed.try_push((hash.entry_hash(&entry, names)?, entry))?;
    }
    crate::order::heap_sort_by(&mut keyed, |left, right| {
        left.0
            .cmp(&right.0)
            .then(left.1.name().bytes().cmp(right.1.name().bytes()))
    })?;
    for (_, entry) in keyed {
        entries.try_push(entry)?;
    }
    Ok(entries)
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fixture failures propagate"
)]
mod tests {
    use super::*;

    /// # Errors
    /// Propagates valid fixture region construction or key normalization failures.
    /// # Panics
    /// Fails if empty scans, late invalid candidates, or raw fallback change duplicate admission.
    #[test]
    fn inline_folded_duplicate_checks_late_candidates_and_encoding_policy() -> Result<()> {
        let inode = InodeId::try_from(12_u32)?;
        let make_region = |first: &Ext4Name, second: &Ext4Name| -> Result<DirectoryBlock> {
            let entries = [
                RawDirectoryEntry::new(inode, first, DirectoryEntryKind::File)?,
                RawDirectoryEntry::new(inode, second, DirectoryEntryKind::File)?,
            ];
            DirectoryBlock::from_entries(
                56,
                DirectoryChecksum::None,
                &entries,
                DirectoryEntryEncoding::Standard,
            )
        };
        let strict = NameSemantics::from_encoding(1, 1)?;
        let opaque = NameSemantics::from_encoding(1, 0)?;
        let stored = Ext4Name::new("Stra\u{df}e".as_bytes())?;
        let upper = Ext4Name::new(b"STRASSE")?;
        let one = Ext4Name::new(b"one")?;
        let two = Ext4Name::new(b"two")?;
        let invalid = Ext4Name::new(&[0xff])?;
        let missing = Ext4Name::new(b"MISSING")?;
        let empty = DirectoryBlock::new(
            Vec::new(),
            DirectoryChecksum::None,
            DirectoryEntryEncoding::Standard,
        );
        assert!(!contains_inline_folded_name(
            &empty, &empty, strict, &invalid
        )?);
        let first = make_region(&one, &two)?;
        let second = make_region(&stored, &invalid)?;
        assert!(contains_inline_folded_name(
            &first, &second, strict, &upper
        )?);
        assert_eq!(
            contains_inline_folded_name(&first, &second, strict, &missing),
            Err(Error::InvalidName)
        );
        assert!(contains_inline_folded_name(
            &first, &second, opaque, &invalid
        )?);
        assert!(!contains_inline_folded_name(
            &first, &second, opaque, &missing
        )?);
        Ok(())
    }

    /// # Errors
    /// Propagates unexpected normalization failures for the admitted comparison fixtures.
    /// # Panics
    /// Fails if short owned keys retain a heap buffer, borrowed keys lose their slice, or
    /// long owned keys no longer use the uncached comparison.
    #[test]
    fn inline_wanted_key_retains_only_borrowed_or_short_checked_bytes() -> Result<()> {
        let strict = NameSemantics::from_encoding(1, 1)?;
        let opaque = NameSemantics::from_encoding(1, 0)?;
        for (names, input, expected) in [
            (strict, b"strasse".as_slice(), b"strasse".as_slice()),
            (strict, "strasse\u{200d}".as_bytes(), b"strasse".as_slice()),
            (opaque, &[0xff], &[0xff]),
        ] {
            let checked = names.key(input)?;
            let cached = InlineWantedKey::from_checked(checked).ok_or(Error::InvalidName)?;
            assert!(matches!(cached, InlineWantedKey::Borrowed(_)));
            let bytes = cached.bytes().ok_or(Error::InvalidName)?;
            assert_eq!(bytes, expected);
            assert_eq!(bytes.as_ptr(), input.as_ptr());
        }
        let checked = strict.key(b"STRASSE")?;
        assert!(matches!(checked, NameKey::Unicode(_)));
        let cached = InlineWantedKey::from_checked(checked).ok_or(Error::InvalidName)?;
        assert!(matches!(cached, InlineWantedKey::Buffered { len: 7, .. }));
        assert_eq!(cached.bytes(), Some(b"strasse".as_slice()));
        let long = [b'A'; 25];
        let checked = strict.key(&long)?;
        assert!(matches!(&checked, NameKey::Unicode(bytes) if bytes.len() == long.len()));
        assert!(InlineWantedKey::from_checked(checked).is_none());
        Ok(())
    }

    /// # Errors
    /// Returns a fixture allocation, encoding, or dirent validation failure.
    /// # Panics
    /// Panics if exact bytewise matching or the empty second region behaves incorrectly.
    #[test]
    fn inline_bytewise_duplicate_checks_both_regions_and_empty_tail() -> Result<()> {
        let inode = InodeId::try_from(12_u32)?;
        let make_region = |width, name: &Ext4Name| {
            let entry = RawDirectoryEntry::new(inode, name, DirectoryEntryKind::File)?;
            DirectoryBlock::from_entries(
                width,
                DirectoryChecksum::None,
                core::slice::from_ref(&entry),
                DirectoryEntryEncoding::Standard,
            )
        };
        let first_name = Ext4Name::new(b"First")?;
        let second_name = Ext4Name::new(b"Second")?;
        let case_variant = Ext4Name::new(b"second")?;
        let first = make_region(56, &first_name)?;
        let second = make_region(64, &second_name)?;
        let empty = DirectoryBlock::new(
            Vec::new(),
            DirectoryChecksum::None,
            DirectoryEntryEncoding::Standard,
        );
        for (tail, name, expected) in [
            (&second, &first_name, true),
            (&second, &second_name, true),
            (&second, &case_variant, false),
            (&empty, &first_name, true),
            (&empty, &second_name, false),
        ] {
            assert_eq!(contains_inline_bytewise_name(&first, tail, name)?, expected);
        }
        Ok(())
    }
}
