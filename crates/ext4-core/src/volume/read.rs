//! Read-only traversal and metadata projection for mounted volumes.

mod bridged;

#[cfg(test)]
use crate::disk::block::DeviceLength;
use crate::disk::block::{BlockAddress, BlockSize, ByteOffset};
#[cfg(test)]
use crate::disk::endian::DiskOffset;
#[cfg(test)]
use crate::disk::endian::le_u32;
#[cfg(test)]
use crate::disk::endian::put_le_u32;
#[cfg(test)]
use crate::disk::storage::OperationDevice;
use crate::disk_format::acl::{AclKind, Ext4Access};
use crate::disk_format::dir::{
    DirectoryBlock, DirectoryChecksum, DirectoryEntry as RawDirectoryEntry, DirectoryEntryEncoding,
    DirectoryIndexHash, DirectoryRecord, DxIndex, HtreeHashRange, HtreeRoot,
};
use crate::disk_format::directory_hash::{DirectoryHash, DirectoryHashScheme};
use crate::disk_format::extent::{
    BlockMapping, ExtentBlockRun, ExtentMappingCursor, ExtentTreeContext, LogicalBlock,
};
use crate::disk_format::group::{
    AllocationBitmapInitialization, AllocationBitmapKind, BlockGroupDescriptor,
};
use crate::disk_format::inode::{
    DirectoryStorageKind, Ext4Security, FileOffset, FileSize, Inode, InodeId, InodeKind,
    InodeStorage, ReadBytes, SymlinkTarget,
};
use crate::disk_format::name::{Ext4Name, NameKey, NameSemantics};
use crate::disk_format::superblock::{
    BlockGroupId, ClusterAddress, MetadataChecksum, Superblock, XattrMutationSupport,
};
use crate::disk_format::xattr as xattr_storage;
use crate::disk_format::xattr::{InodeXattrSet, XattrSet, XattrValue};
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use crate::protection::crypto::CryptographicOperation;
#[cfg(test)]
use crate::protection::fscrypt::FscryptKeySet;
use crate::protection::fscrypt::{
    FscryptContentsKey, FscryptContextV2, FscryptInodeKey, FscryptNoKeyName,
};
use crate::protection::verity::{Ext4VerityMetadataLayout, FsverityDescriptor, FsverityVerifier};
use crate::volume::block_group::{
    BitmapBitState, ClusterBitmapPosition, InodeBitmapPosition, cluster_bitmap_bit_state,
    inode_bitmap_bit_state, inode_offset_on_device, materialize_uninitialized_inode_bitmap,
    round_up_div,
};
use crate::volume::directory::{DirectoryLookup, DirectoryScanCursor, PreparedDirectoryLookup};
use crate::volume::directory_read::DirectoryReader;
use crate::volume::inode_record::{LiveInodeRecord, RawInodeRecord};
use crate::volume::node::{
    ChildLookup, DirectoryNode, DirectoryNodeId, FileNode, FileNodeId, HardLinkEntry,
    HardLinkNodeId, HardLinks, LoadedNode, NodeId, NodeMetadataSnapshot, SymlinkNode,
    SymlinkNodeId,
};
#[cfg(test)]
use crate::volume::session::CommittedEpoch;
#[cfg(test)]
use crate::volume::session::MountIdentity;
#[cfg(test)]
use crate::volume::session::MutationCoordinatorState;
use crate::volume::session::MutationResource;
#[cfg(test)]
use crate::volume::session::ReadObservations;
use crate::volume::view::EpochReadView;
use alloc::vec::Vec;
use bridged::BridgedRead;

use core::num::NonZeroU64;

use super::htree::HtreePath;
use super::node::DirectoryEntryTarget;

use crate::SpecialInode;
use crate::disk_format::inode::InodeInlineData;

/// Matches a routing-admitted identity query without refolding the validated leaf names.
/// # Errors
/// Returns the same dot, stored-hash, normalization or range failure before any selection.
fn find_folded_identity_name(
    entries: Vec<RawDirectoryEntry>,
    range: HtreeHashRange,
    scheme: DirectoryHashScheme,
    names: NameSemantics,
    wanted: &Ext4Name,
) -> Result<Option<RawDirectoryEntry>> {
    let mut selected = None;
    for (ordinal, entry) in entries.iter().enumerate() {
        if matches!(entry.name().bytes(), b"." | b"..") || entry.stored_hash().is_some() {
            return Err(Error::InvalidDirectoryEntry);
        }
        let key = names.key(entry.name().bytes())?;
        range.validate_hash(scheme.hash(key.bytes()).major)?;
        if selected.is_none() && key.bytes() == wanted.bytes() {
            selected = Some(ordinal);
        }
    }
    // Keep the leaf-local target check after every routed record, even on a miss.
    drop(names.key(wanted.bytes())?);
    Ok(selected.and_then(|ordinal| entries.into_iter().nth(ordinal)))
}

/// Casefold affects comparison and routing, not the spelling published after selection.
/// Never use this projection check to choose a bytewise lookup.
pub(super) const fn raw_directory_name_is_visible(
    directory: &DirectoryNode,
    raw: &RawDirectoryEntry,
) -> bool {
    !directory.protection().is_encrypted() && raw.stored_hash().is_none()
}

/// Checks the whole allocation for a fresh observation or just the previously initialized
/// prefix for a retained one. The caller checks `security.capability` in its own xattr view.
/// An empty allocation for an empty file can return `Ok(None)`.
/// # Errors
/// Rejects unsupported payloads, protection, data journaling and file privileges. The retained
/// identity must match; its block-aligned length must cover EOF and fit the allocation. Holes
/// and physical gaps fail. Only a retained observation permits an unwritten run starting at
/// or beyond EOF. Extent reads and checked offset calculations can also fail.
pub(super) fn initialized_contiguous_storage(
    inode: &Inode,
    size: BlockSize,
    context: ExtentTreeContext,
    source: &mut impl crate::disk_format::extent::ExtentNodeReader,
    mount: super::session::MountIdentity,
    retained: Option<super::node::ContiguousFileStorage>,
) -> Result<Option<super::node::ContiguousFileStorage>> {
    inode.file_payload_mutation()?;
    if inode.protection() != crate::disk_format::inode::InodeProtection::Plain
        || inode.data_persistence() == crate::disk_format::inode::FileDataPersistence::Journaled
        || inode.security().permissions()
            != inode.security().permissions().without_file_privileges()
    {
        return Err(Error::UnsupportedInodeMutation);
    }
    let root = match inode.storage() {
        crate::disk_format::inode::InodeStorage::Extents(root) => root,
        crate::disk_format::inode::InodeStorage::InlineData(data)
            if inode.size().bytes() == 0 && data.file()?.is_empty() =>
        {
            return Ok(None);
        }
        _ => return Err(Error::UnsupportedInodeMutation),
    };
    let bytes = u64::from(size.bytes());
    let logical_size = inode.size();
    let mut mapping = ExtentMappingCursor::new(root, size, context)?;
    let allocated_blocks = mapping.allocation_end(source)?;
    let blocks = if let Some(retained) = retained {
        if retained.mount != mount
            || retained.inode != inode.id()
            || retained.generation != inode.generation()
            || !retained.initialized_length.bytes().is_multiple_of(bytes)
        {
            return Err(Error::InvalidWriteRange);
        }
        let blocks = retained
            .initialized_length
            .bytes()
            .checked_div(bytes)
            .ok_or(Error::ArithmeticOverflow)?;
        if blocks > allocated_blocks {
            return Err(Error::InvalidWriteRange);
        }
        blocks
    } else {
        allocated_blocks
    };
    let initialized_length =
        FileSize::from_bytes(blocks.checked_mul(bytes).ok_or(Error::ArithmeticOverflow)?);
    if initialized_length.bytes() == 0 {
        return if logical_size.bytes() == 0 {
            Ok(None)
        } else {
            Err(Error::UnsupportedInodeMutation)
        };
    }
    if logical_size > initialized_length {
        return Err(Error::UnsupportedInodeMutation);
    }
    let mut cursor = 0_u64;
    let mut origin = None;
    while cursor < blocks {
        let run = mapping.map_run(
            LogicalBlock::try_from(cursor)?,
            NonZeroU64::new(
                blocks
                    .checked_sub(cursor)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .ok_or(Error::InvalidExtentTree)?,
            source,
        )?;
        let physical_start = match run {
            ExtentBlockRun::Initialized { physical_start, .. } => physical_start,
            ExtentBlockRun::Uninitialized { physical_start, .. }
                if retained.is_some()
                    && cursor.checked_mul(bytes).ok_or(Error::ArithmeticOverflow)?
                        >= logical_size.bytes() =>
            {
                physical_start
            }
            _ => return Err(Error::UnsupportedInodeMutation),
        };
        let physical = size.offset_of(physical_start)?.get();
        let base = *origin.get_or_insert(physical);
        if base.checked_add(cursor.checked_mul(bytes).ok_or(Error::ArithmeticOverflow)?)
            != Some(physical)
        {
            return Err(Error::UnsupportedInodeMutation);
        }
        cursor = cursor
            .checked_add(run.blocks().get())
            .ok_or(Error::ArithmeticOverflow)?;
    }
    Ok(Some(super::node::ContiguousFileStorage {
        mount,
        inode: inode.id(),
        generation: inode.generation(),
        physical: ByteOffset::new(origin.ok_or(Error::InvalidExtentTree)?),
        initialized_length,
        logical_size,
    }))
}

/// A complete group without disk padding has exactly the requested little-endian bit layout.
/// Leave every other case, including any geometry error, to the ordinary read-then-pack path.
fn full_cluster_bitmap_target<'out>(
    superblock: &Superblock,
    group: BlockGroupId,
    address: ClusterAddress,
    cursor: u64,
    count: crate::ClusterCount,
    output: &'out mut [u8],
) -> Option<(&'out mut [u8], u64)> {
    let bits = superblock.block_size().bytes().checked_mul(8)?;
    let next = cursor.checked_add(u64::from(bits))?;
    if !cursor.is_multiple_of(8)
        || next > count.as_u64()
        || superblock.clusters_per_group().as_u32() != bits
        || superblock.cluster_bit_in_group(address, group).ok()? != 0
        || superblock.clusters_in_group(group).ok()? != bits
    {
        return None;
    }
    let start = usize::try_from(cursor / 8).ok()?;
    let end = usize::try_from(next / 8).ok()?;
    Some((output.get_mut(start..end)?, next))
}

/// Clears the suffix beyond the byte-aligned prefix already overwritten by whole-group reads.
/// # Errors
/// Returns an unrepresentable or out-of-bounds prefix.
fn clear_cluster_bitmap_suffix(output: &mut [u8], direct_bits: u64) -> Result<()> {
    let bytes = usize::try_from(direct_bits / 8).map_err(|_| Error::ArithmeticOverflow)?;
    output.get_mut(bytes..).ok_or(Error::DeviceRange)?.fill(0);
    Ok(())
}

impl EpochReadView<'_, '_> {
    /// Allocation is read under block-group resource dependencies, so a suspended bitmap cannot
    /// be interpreted with a later allocation publication. Descriptor-selected metadata locations
    /// remain fixed for this mount; BLOCK_UNINIT uses their semantic bitmap, never raw disk bits.
    /// # Errors
    /// Returns geometry, bitmap integrity, allocation or lower-storage failures.
    pub(super) fn read_cluster_bitmap(
        &mut self,
        start: ClusterAddress,
        output: &mut [u8],
    ) -> Result<crate::ClusterCount> {
        let remaining = self
            .superblock
            .cluster_count()
            .as_u64()
            .checked_sub(start.get())
            .filter(|value| *value != 0)
            .ok_or(Error::DeviceRange)?;
        let capacity = u64::try_from(output.len())
            .map_err(|_| Error::ArithmeticOverflow)?
            .checked_mul(8)
            .ok_or(Error::ArithmeticOverflow)?;
        let count = crate::ClusterCount::new(capacity.min(remaining))?;
        let mut cursor = 0_u64;
        let mut needs_clear = true;
        let mut layouts = None;
        while cursor < count.as_u64() {
            let address = ClusterAddress::new(
                start
                    .get()
                    .checked_add(cursor)
                    .ok_or(Error::ArithmeticOverflow)?,
            );
            let group = self.superblock.cluster_group_of(address)?;
            self.observe_resource(MutationResource::block_group(group))?;
            let descriptor =
                BlockGroupDescriptor::read_from(&mut self.device, &self.superblock, group)?;
            let superblock = &self.superblock;
            let initialization = descriptor.block_bitmap_initialization();
            if initialization == AllocationBitmapInitialization::Initialized
                && let Some((target, next)) =
                    full_cluster_bitmap_target(superblock, group, address, cursor, count, output)
            {
                descriptor.read_block_bitmap_into(&mut self.device, superblock, target)?;
                cursor = next;
                continue;
            }

            let mut pack = |bitmap: &[u8]| -> Result<()> {
                if needs_clear {
                    // Only whole, byte-aligned reads have advanced the cursor before this point.
                    clear_cluster_bitmap_suffix(output, cursor)?;
                    needs_clear = false;
                }
                let first = superblock.cluster_bit_in_group(address, group)?;
                let available = superblock
                    .clusters_in_group(group)?
                    .checked_sub(first)
                    .ok_or(Error::InvalidClusterGeometry)?;
                let take = u64::from(available).min(
                    count
                        .as_u64()
                        .checked_sub(cursor)
                        .ok_or(Error::ArithmeticOverflow)?,
                );
                if take == 0 {
                    return Err(Error::InvalidClusterGeometry);
                }
                for bit in 0..take {
                    let source = first
                        .checked_add(u32::try_from(bit).map_err(|_| Error::ArithmeticOverflow)?)
                        .ok_or(Error::ArithmeticOverflow)?;
                    if cluster_bitmap_bit_state(bitmap, ClusterBitmapPosition::new(group, source))?
                        == BitmapBitState::Used
                    {
                        let target = cursor.checked_add(bit).ok_or(Error::ArithmeticOverflow)?;
                        let index =
                            usize::try_from(target / 8).map_err(|_| Error::ArithmeticOverflow)?;
                        let value = output.get_mut(index).ok_or(Error::DeviceRange)?;
                        *value |= 1_u8
                            .checked_shl(
                                u32::try_from(target % 8).map_err(|_| Error::ArithmeticOverflow)?,
                            )
                            .ok_or(Error::ArithmeticOverflow)?;
                    }
                }
                cursor = cursor.checked_add(take).ok_or(Error::ArithmeticOverflow)?;
                Ok(())
            };
            match initialization {
                AllocationBitmapInitialization::Initialized
                    if self.tracks_read_observations()
                        && self.device.exact_reads_are_passthrough() =>
                {
                    descriptor.inspect_bitmap(
                        &mut self.device,
                        superblock,
                        AllocationBitmapKind::Block,
                        pack,
                    )?;
                }
                AllocationBitmapInitialization::Initialized => {
                    let bitmap = descriptor.read_bitmap(
                        &mut self.device,
                        superblock,
                        AllocationBitmapKind::Block,
                    )?;
                    pack(&bitmap)?;
                }
                AllocationBitmapInitialization::Uninitialized => {
                    if layouts.is_none() {
                        layouts = Some(super::block_group::read_group_metadata_layouts(
                            &mut self.device,
                            superblock,
                        )?);
                    }
                    let bitmap = super::block_group::materialize_uninitialized_block_bitmap(
                        superblock,
                        group,
                        layouts.as_deref().ok_or(Error::InvalidSuperblock)?,
                    )?;
                    pack(&bitmap)?;
                }
            }
        }
        if needs_clear {
            // Every covered byte came from a whole-group read. Clear only excess capacity.
            clear_cluster_bitmap_suffix(output, cursor)?;
        }
        Ok(count)
    }
}

/// Maximum logical payload per read window. A covering read may include as many gap bytes.
const MAX_READ_WINDOW_BYTES: usize = 65_536;

/// Fully validated protection and mapping state for one fs-verity range read.
struct VerityReadPlan {
    /// File payload and post-EOF metadata mapping.
    extent_tree: ExtentMappingCursor,
    /// Per-inode plaintext recovery key when fscrypt also protects this inode.
    contents_key: Option<FscryptContentsKey>,
    /// ext4 post-EOF placement of the serialized Merkle tree.
    metadata: Ext4VerityMetadataLayout,
    /// Descriptor-owned Merkle geometry and proof state factory.
    verifier: FsverityVerifier,
}

impl EpochReadView<'_, '_> {
    /// Computes access before child creation from the parent's committed default ACL.
    /// # Errors
    /// Returns directory, default ACL, storage or allocation failures.
    pub(super) fn child_access(
        &mut self,
        parent: DirectoryNodeId,
        security: Ext4Security,
    ) -> Result<Ext4Access> {
        let (raw, inode) = self
            .read_raw_inode_record(parent.inode())?
            .into_parsed_live()?;
        if inode.kind() != InodeKind::Directory {
            return Err(Error::WrongInodeKind);
        }
        drop(inode);
        let xattrs = self.read_inode_xattrs_from_live(&raw)?;
        Ext4Access::inherit(security, AclKind::Default.read(xattrs.public())?)
    }

    /// Admits a linked stream from the regular-file route, without constructing a namespace node.
    /// # Errors
    /// Propagates namespace-domain and inode authentication failures; rejects another inode kind.
    pub(super) fn load_file(&mut self, id: FileNodeId) -> Result<FileNode> {
        self.superblock.require_namespace_inode(id.inode())?;
        FileNode::from_file_inode(id, self.read_inode_record(id.inode())?)
    }

    /// Loads a directory by previously validated directory identity.
    /// # Errors
    ///
    /// Returns an error when the identity's inode cannot be loaded or is no longer a directory.
    pub(super) fn load_directory(&mut self, id: DirectoryNodeId) -> Result<DirectoryNode> {
        match self.load_validated_node(NodeId::Directory(id))? {
            LoadedNode::Directory(directory) => Ok(directory),
            LoadedNode::File(_) | LoadedNode::Symlink(_) => Err(Error::WrongInodeKind),
        }
    }

    /// Loads a symbolic link by previously validated symlink identity.
    /// # Errors
    ///
    /// Returns an error when the identity's inode cannot be loaded or is no longer a symbolic link.
    pub(super) fn load_symlink(&mut self, id: SymlinkNodeId) -> Result<SymlinkNode> {
        match self.load_validated_node(NodeId::Symlink(id))? {
            LoadedNode::Symlink(symlink) => Ok(symlink),
            LoadedNode::File(_) | LoadedNode::Directory(_) => Err(Error::WrongInodeKind),
        }
    }

    /// Reads the live inode and returns its public attributes, excluding private ext4 slots.
    ///
    /// # Errors
    /// Propagates live-inode, xattr decoding, value-inode, storage and allocation failures.
    pub(super) fn read_inode_xattrs(&mut self, inode_id: InodeId) -> Result<XattrSet> {
        let inode = self.read_live_inode_record(inode_id)?;
        Ok(self.read_inode_xattrs_from_live(&inode)?.into_public())
    }

    /// Resolves a context against the operation's key snapshot and records its freshness dependency.
    /// # Errors
    /// Returns resource-observation failure or a missing encryption key.
    pub(super) fn fscrypt_key(&mut self, context: FscryptContextV2) -> Result<FscryptInodeKey<'_>> {
        self.observe_resource(MutationResource::KEY_SET)?;
        self.fscrypt_keys.unlock(context)
    }

    /// Follows only a previously decoded stream binding. A zero-link record must
    /// still denote the selected allocation and cannot be opened by inode number.
    /// # Errors
    /// Rejects stale, unallocated or malformed stream records.
    pub(super) fn read_stream_record(&mut self, inode: &Inode) -> Result<LiveInodeRecord> {
        if inode.links_count() != crate::Ext4LinkCount::Unlinked {
            return self.read_live_inode_record(inode.id());
        }
        let raw = self
            .read_allocated_inode_record(inode.id())?
            .ok_or(Error::InvalidInode)?;
        if raw.generation()? != inode.generation() {
            return Err(Error::StaleReadContext);
        }
        LiveInodeRecord::retained(raw)
    }

    /// Selects the committed inode's context before binding its mount key.
    /// # Errors
    /// Returns malformed inode/xattr/context, storage, allocation or missing-key failure.
    fn fscrypt_key_for_inode(&mut self, inode: &Inode) -> Result<FscryptInodeKey<'_>> {
        let raw = self.read_stream_record(inode)?;
        let context = self.read_fscrypt_context(&raw)?;
        self.fscrypt_key(context)
    }

    /// Reads the on-disk context without requiring that its master key is installed.
    /// # Errors
    /// Rejects missing or malformed contexts and propagates xattr read failures.
    fn read_fscrypt_context(&mut self, raw: &LiveInodeRecord) -> Result<FscryptContextV2> {
        let xattrs = self.read_inode_xattrs_from_live(raw)?;
        let value = xattrs
            .encryption_context()
            .ok_or(Error::InvalidEncryptionContext)?;
        FscryptContextV2::parse(value.bytes())
    }

    /// The caller selects committed or staged context. Both views use the same name semantics and key dependency.
    /// # Errors
    /// Returns context, encoding, allocation, crypto or missing-key display failure.
    pub(super) fn prepare_directory_lookup<'name>(
        &mut self,
        parent: &Inode,
        context: Option<FscryptContextV2>,
        name: &'name Ext4Name,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<PreparedDirectoryLookup<'name>> {
        let names = self.superblock.name_semantics(parent)?;
        let Some(context) = context else {
            return Ok(PreparedDirectoryLookup::Plain(name));
        };
        match self.fscrypt_key(context) {
            Ok(key) => PreparedDirectoryLookup::encrypted(name, names, key, crypto),
            Err(Error::MissingEncryptionKey) => Ok(PreparedDirectoryLookup::NoKey(
                FscryptNoKeyName::from_display(name.bytes())?.ok_or(Error::MissingEncryptionKey)?,
            )),
            Err(error) => Err(error),
        }
    }

    /// Copies ordinary names and dot entries unchanged. Other names in encrypted directories
    /// are decrypted with the parent's filename key.
    /// # Errors
    ///
    /// Copying a name can fail allocation. Decryption can also fail during context or key
    /// lookup, the cryptographic operation or validation of the plaintext component.
    pub(super) fn decrypt_directory_child_name(
        &mut self,
        parent: &Inode,
        name: &Ext4Name,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<Ext4Name> {
        if !parent.protection().is_encrypted() || matches!(name.bytes(), b"." | b"..") {
            return Ext4Name::new(name.bytes());
        }
        self.fscrypt_key_for_inode(parent)?
            .decrypt_name(name, crypto)
    }

    /// Checks payload protection for the symlink path, which does not run the regular-file
    /// decryption or Merkle verification pipeline.
    /// # Errors
    ///
    /// For encrypted data, key or context lookup errors take precedence over
    /// `UnsupportedEncryption`. A verity-only payload returns `UnsupportedVerity`.
    pub(super) fn reject_unsupported_protected_payload_access(
        &mut self,
        inode: &Inode,
    ) -> Result<()> {
        if inode.protection().is_encrypted() {
            let _key = self.fscrypt_key_for_inode(inode)?;
            return Err(Error::UnsupportedEncryption);
        }
        if inode.protection().is_verity() {
            return Err(Error::UnsupportedVerity);
        }
        Ok(())
    }

    /// Reads and classifies one inode as a typed node.
    ///
    /// # Errors
    /// Returns an error when the inode belongs to filesystem metadata, is outside the volume,
    /// or its record cannot be read and authenticated.
    pub(super) fn load_inode_node(&mut self, inode_id: InodeId) -> Result<LoadedNode> {
        self.superblock.require_namespace_inode(inode_id)?;
        Ok(LoadedNode::from_inode(self.read_inode_record(inode_id)?))
    }

    /// Reads complete metadata of one namespace inode whose node kind is not yet known.
    ///
    /// # Errors
    /// Returns an error when the inode belongs to filesystem metadata, is outside the volume,
    /// or its record cannot be read and authenticated.
    pub(super) fn load_inode_metadata(
        &mut self,
        inode_id: InodeId,
    ) -> Result<NodeMetadataSnapshot> {
        self.superblock.require_namespace_inode(inode_id)?;
        if let Some(found) = &self.lookup
            && found.metadata.node().inode() == inode_id
        {
            return Ok(found.metadata);
        }
        let inode = self.read_inode_record(inode_id)?;
        Ok(self.snapshot(&inode))
    }

    /// Loads an inode through a previously validated public identity.
    /// # Errors
    ///
    /// Returns an error when the inode cannot be loaded or its actual typed identity no longer
    /// matches `id`.
    pub(super) fn load_validated_node(&mut self, id: NodeId) -> Result<LoadedNode> {
        let node = self.load_inode_node(id.inode())?;
        if node.id() == id {
            Ok(node)
        } else {
            Err(Error::InvalidInode)
        }
    }

    /// Validates an initialized, contiguous regular-file payload for an external fixed-map owner.
    /// # Errors
    /// Requires a published epoch and initialized, contiguous storage. Rejects
    /// `security.capability`, resident data, holes, unwritten extents, protected files and
    /// journaled data. Inode and xattr reads and extent mapping can fail before admission.
    pub(super) fn contiguous_file_storage(
        &mut self,
        id: FileNodeId,
    ) -> Result<super::node::ContiguousFileStorage> {
        let file = self.load_file(id)?;
        let inode = file.inode();
        if self
            .read_inode_xattrs(inode.id())?
            .entries()
            .any(|(name, _)| {
                name.namespace() == crate::XattrNamespace::Security && name.local() == b"capability"
            })
        {
            return Err(Error::UnsupportedInodeMutation);
        }
        let context = self.extent_tree_context(inode);
        let mount = self
            .published_epoch()
            .ok_or(Error::InvalidWriteRange)?
            .mount;
        initialized_contiguous_storage(
            inode,
            self.superblock.block_size(),
            context,
            &mut self.device,
            mount,
            None,
        )?
        .ok_or(Error::InvalidWriteRange)
    }

    /// Observes one payload allocation run without reading file contents or building a full tree.
    /// # Errors
    /// Returns invalid identity, unaligned/range, extent checksum/routing, or backing I/O failures.
    pub(super) fn node_data_allocation(
        &mut self,
        node: NodeId,
        offset: FileOffset,
    ) -> Result<Option<super::node::DataAllocationRun>> {
        let loaded = self.load_validated_node(node)?;
        let inode = match &loaded {
            LoadedNode::File(file) => file.inode(),
            LoadedNode::Directory(directory) => directory.inode(),
            LoadedNode::Symlink(symlink) => symlink.inode(),
        };
        self.stream_data_allocation(inode, offset)
    }

    /// Uses the payload of an already selected namespace or orphan record.
    /// # Errors
    /// Rejects unaligned offsets, malformed extent mappings and storage failures.
    pub(super) fn stream_data_allocation(
        &mut self,
        inode: &Inode,
        offset: FileOffset,
    ) -> Result<Option<super::node::DataAllocationRun>> {
        let root = match inode.storage() {
            crate::disk_format::inode::InodeStorage::FastSymlink(_)
            | crate::disk_format::inode::InodeStorage::InlineData(_) => return Ok(None),
            crate::disk_format::inode::InodeStorage::Extents(root) => root,
            crate::disk_format::inode::InodeStorage::UnsupportedBlockMap => {
                return Err(Error::UnsupportedBlockMap);
            }
        };
        let size = self.superblock.block_size();
        let bytes = u64::from(size.bytes());
        if !offset.bytes().is_multiple_of(bytes) {
            return Err(Error::DeviceRange);
        }
        let context = self.extent_tree_context(inode);
        let mut mapping = ExtentMappingCursor::new(root, size, context)?;
        let eof = round_up_div(inode.size().bytes(), bytes)?;
        let end = if inode.protection().is_verity() {
            eof
        } else {
            eof.max(mapping.allocation_end(&mut self.device)?)
        };
        let logical = offset
            .bytes()
            .checked_div(bytes)
            .ok_or(Error::InvalidExtentTree)?;
        if logical >= end {
            return Ok(None);
        }
        let run = mapping.map_run(
            LogicalBlock::try_from(logical)?,
            NonZeroU64::new(end.checked_sub(logical).ok_or(Error::InvalidExtentTree)?)
                .ok_or(Error::InvalidExtentTree)?,
            &mut self.device,
        )?;
        let physical = match run {
            ExtentBlockRun::Initialized { physical_start, .. }
            | ExtentBlockRun::Uninitialized { physical_start, .. } => {
                Some(size.offset_of(physical_start)?)
            }
            ExtentBlockRun::Hole { .. } => None,
        };
        let end = offset
            .bytes()
            .checked_add(
                run.blocks()
                    .get()
                    .checked_mul(bytes)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .ok_or(Error::ArithmeticOverflow)?;
        Ok(Some(super::node::DataAllocationRun {
            start: offset,
            end: FileOffset::from_bytes(end),
            physical,
        }))
    }

    /// Reads file contents through Merkle verification when required, using the plaintext
    /// reader otherwise.
    ///
    /// # Errors
    /// Propagates range, storage, allocation and mapping errors. Protected files can require
    /// key resolution, decryption, descriptor validation and proof verification.
    pub(super) fn read_file(
        &mut self,
        file: &FileNode,
        offset: FileOffset,
        out: &mut [u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<ReadBytes> {
        if file.protection().is_verity() {
            return self.read_verified_file(file, offset, out, crypto);
        }
        self.read_inode_plaintext_data(file.inode(), offset, out, crypto)
    }

    /// Copies a fast symlink from the inode or reads its mapped target from offset zero.
    ///
    /// # Errors
    /// Rejects unsupported protection and a target that is empty, contains NUL, or leaves no
    /// room for a terminator in this filesystem's block. Allocation and mapped reads can fail.
    pub(super) fn read_symlink(&mut self, symlink: &SymlinkNode) -> Result<Vec<u8>> {
        self.reject_unsupported_protected_payload_access(symlink.inode())?;
        let len = symlink.size().to_usize()?;
        let block_size = self.superblock.block_size();
        let block_bytes =
            usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        if !SymlinkTarget::fits_block(len, block_bytes) {
            return Err(Error::InvalidInode);
        }
        let target = if let Ok(inline) = symlink.inode().fast_symlink() {
            memory::copied_slice(inline.prefix(symlink.size())?)?
        } else if len <= MAX_READ_WINDOW_BYTES
            && let InodeStorage::Extents(root) = symlink.inode().storage()
            && let Some(block) = ExtentMappingCursor::single_initialized_root_origin(root)
        {
            // At logical zero the stream would read just this prefix, not the block's padding.
            self.device
                .read_copied_exact_unstamped(len, || block_size.offset_of(block))?
        } else {
            let mut target = memory::repeated_vec(0_u8, len)?;
            let read = self.read_inode_data(symlink.inode(), FileOffset::ZERO, &mut target)?;
            if read.as_usize() != len {
                return Err(Error::InvalidInode);
            }
            target
        };
        if !SymlinkTarget::valid_bytes(&target) {
            return Err(Error::InvalidInode);
        }
        Ok(target)
    }

    /// Projects the caller-visible name without consuming the raw directory entry.
    /// # Errors
    ///
    /// Returns a name allocation, context read or encrypted-name projection failure.
    pub(super) fn project_directory_name(
        &mut self,
        directory: &DirectoryNode,
        raw: &RawDirectoryEntry,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<Ext4Name> {
        if directory.protection().is_encrypted() {
            match self.decrypt_directory_child_name(directory.inode(), raw.name(), crypto) {
                Ok(name) => Ok(name),
                Err(Error::MissingEncryptionKey) => {
                    self.project_locked_directory_name(directory.inode(), raw, crypto)
                }
                Err(error) => Err(error),
            }
        } else {
            raw.name().try_to_owned_name()
        }
    }

    /// Reads one mapped logical directory block.
    /// # Errors
    ///
    /// Returns an error when the logical block is outside the semantic directory size, unmapped,
    /// unreadable, or cannot be allocated.
    pub(super) fn read_directory_logical_block(
        &mut self,
        inode: &Inode,
        tree: &mut ExtentMappingCursor,
        logical: LogicalBlock,
    ) -> Result<DirectoryBlock> {
        let physical = self.directory_logical_block_address(inode, tree, logical)?;
        self.read_mapped_directory_block(inode, physical)
    }

    /// Applies the directory length and initialized-mapping checks before either kind of read.
    /// # Errors
    /// Returns a routing failure or rejects a logical block outside the mapped directory.
    fn directory_logical_block_address(
        &mut self,
        inode: &Inode,
        tree: &mut ExtentMappingCursor,
        logical: LogicalBlock,
    ) -> Result<BlockAddress> {
        let block_count = round_up_div(
            inode.size().bytes(),
            u64::from(self.superblock.block_size().bytes()),
        )?;
        if logical.as_u64() >= block_count {
            return Err(Error::InvalidDirectoryEntry);
        }
        match tree.map(logical, &mut self.device)? {
            BlockMapping::Physical(physical) => Ok(physical),
            BlockMapping::Uninitialized | BlockMapping::Hole => Err(Error::InvalidDirectoryEntry),
        }
    }

    /// Reads the entire initialized directory block into a private image.
    /// # Errors
    /// Returns an allocation, address or metadata read failure.
    fn read_mapped_directory_block(
        &mut self,
        inode: &Inode,
        physical: BlockAddress,
    ) -> Result<DirectoryBlock> {
        let block_size = self.superblock.block_size();
        let mut bytes = memory::repeated_vec(
            0_u8,
            usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?,
        )?;
        self.device
            .read_metadata_exact_at(block_size.offset_of(physical)?, &mut bytes)?;
        Ok(DirectoryBlock::new(
            bytes,
            self.directory_checksum(inode),
            DirectoryEntryEncoding::for_inode(inode),
        ))
    }

    /// Reads a mapped linear leaf with the original owned-record resume semantics.
    /// # Errors
    /// Returns mapping, metadata read, checksum, record or allocation failures.
    pub(super) fn read_linear_directory_records(
        &mut self,
        inode: &Inode,
        tree: &mut ExtentMappingCursor,
        logical: LogicalBlock,
        start: u32,
    ) -> Result<Vec<DirectoryRecord>> {
        let physical = self.directory_logical_block_address(inode, tree, logical)?;
        let block_size = self.superblock.block_size();
        if self.tracks_read_observations()
            && !inode.protection().is_encrypted()
            && !inode.protection().is_verity()
            && !inode.flags().has_casefold()
            && let Some(bytes) = self
                .device
                .resident_metadata_block(physical, block_size)
                .or_else(|| {
                    self.device
                        .retained_uncached_metadata_block(physical, block_size)
                })
            && let Ok(records) = DirectoryBlock::records_from_image(
                bytes,
                self.directory_checksum(inode),
                DirectoryEntryEncoding::for_inode(inode),
                start,
            )
        {
            return Ok(records);
        }
        // An unavailable or unparseable borrow leaves the original owned read unchanged.
        self.read_mapped_directory_block(inode, physical)?
            .records_from(start)
    }

    /// Finds an ordinary bytewise name using a proved borrowed block before the owned read.
    /// # Errors
    /// Returns the mapping, owned-read, directory validation or selected-name allocation error.
    fn find_linear_bytewise_name_in_block(
        &mut self,
        inode: &Inode,
        tree: &mut ExtentMappingCursor,
        logical: LogicalBlock,
        name: &Ext4Name,
    ) -> Result<Option<RawDirectoryEntry>> {
        let physical = self.directory_logical_block_address(inode, tree, logical)?;
        let block_size = self.superblock.block_size();
        if self.tracks_read_observations()
            && let Some(bytes) = self
                .device
                .resident_metadata_block(physical, block_size)
                .or_else(|| {
                    self.device
                        .retained_uncached_metadata_block(physical, block_size)
                })
            && let Some(selected) = DirectoryBlock::find_name_in_resident_image(
                bytes,
                self.directory_checksum(inode),
                DirectoryEntryEncoding::for_inode(inode),
                name,
            )
        {
            return selected;
        }
        self.read_mapped_directory_block(inode, physical)?
            .find_name(name)
    }

    /// Loads only the interior nodes selected by the current validated route.
    /// # Errors
    /// Returns routing, parse, storage or allocation failure.
    fn complete_htree_descent(
        &mut self,
        inode: &Inode,
        tree: &mut ExtentMappingCursor,
        path: &mut HtreePath,
    ) -> Result<()> {
        let checksum = self.directory_checksum(inode);
        path.descend_with(|logical| {
            let block = self.read_directory_logical_block(inode, tree, logical)?;
            Ok((DxIndex::parse_node(block.bytes(), checksum)?, ()))
        })
    }

    /// Finds one exact on-disk name without materializing unrelated directory leaves.
    /// # Errors
    ///
    /// Returns an error when the directory storage, selected path, collision continuation, leaf
    /// hash interval, or exact entry is invalid.
    fn find_raw_directory_entry(
        &mut self,
        inode: &Inode,
        query: DirectoryLookup<'_>,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<Option<RawDirectoryEntry>> {
        let names = self.superblock.name_semantics(inode)?;
        if let InodeStorage::InlineData(data) = inode.storage() {
            if let Some(name) = query.plain_bytewise_name(inode)
                && let InodeInlineData::Directory {
                    parent,
                    first,
                    second,
                } = data
            {
                return RawDirectoryEntry::find_inline_name(
                    inode.id(),
                    *parent,
                    [first.as_slice(), second.as_slice()],
                    name,
                );
            }
            return query.find(data.directory_entries(inode.id())?, crypto, names);
        }
        let mut tree = ExtentMappingCursor::new(
            inode.extent_root()?,
            self.superblock.block_size(),
            self.extent_tree_context(inode),
        )?;
        let block_size = self.superblock.block_size();
        match inode.directory_storage_kind()? {
            DirectoryStorageKind::Linear => {
                let block_count =
                    round_up_div(inode.size().bytes(), u64::from(block_size.bytes()))?;
                let plain_name = query.plain_bytewise_name(inode);
                for logical in 0..block_count {
                    let logical = LogicalBlock::try_from(logical)?;
                    let selected = match plain_name {
                        Some(name) => self
                            .find_linear_bytewise_name_in_block(inode, &mut tree, logical, name)?,
                        None => {
                            let block =
                                self.read_directory_logical_block(inode, &mut tree, logical)?;
                            query.find(block.entries()?, crypto, names)?
                        }
                    };
                    if let Some(entry) = selected {
                        return Ok(Some(entry));
                    }
                }
                Ok(None)
            }
            DirectoryStorageKind::HTree => {
                let checksum = self.directory_checksum(inode);
                let root_block = self.read_directory_logical_block(
                    inode,
                    &mut tree,
                    LogicalBlock::try_from(0_u64)?,
                )?;
                let root = HtreeRoot::parse(
                    root_block.bytes(),
                    inode.id(),
                    self.superblock.directory_hash_seed(),
                    self.superblock.directory_hash_signedness(),
                    self.superblock.directory_indexing().require_supported()?,
                    checksum,
                    DirectoryEntryEncoding::for_inode(inode),
                )?;
                let hash = root.hash_profile();
                let depth = root.indirect_levels();
                let (index, dots) = root.into_index_and_dots();
                if let Some(entry) = dots
                    .into_iter()
                    .find(|entry| query.exact() == Some(entry.name()))
                {
                    return Ok(Some(entry));
                }
                drop(root_block);
                let (major, identity_name) = match (query, hash, names) {
                    (
                        DirectoryLookup::Name(name),
                        DirectoryIndexHash::Computed(scheme),
                        NameSemantics::Folded(_),
                    ) if !inode.protection().is_encrypted() => {
                        let key = names.key(name.bytes())?;
                        let identity = matches!(&key, NameKey::Identity(_)).then_some(name);
                        (scheme.hash(key.bytes()).major, identity)
                    }
                    _ => (query.major(hash, names)?, None),
                };
                let mut path = HtreePath::new(index, depth, major, ())?;
                self.complete_htree_descent(inode, &mut tree, &mut path)?;
                loop {
                    let leaf = self.read_directory_logical_block(inode, &mut tree, path.leaf()?)?;
                    let selected = match (query.plain_bytewise_name(inode), hash, identity_name) {
                        (Some(name), DirectoryIndexHash::Computed(scheme), _) => {
                            leaf.find_bytewise_htree_name(name, scheme, || path.hash_range())?
                        }
                        (None, DirectoryIndexHash::Computed(scheme), Some(name)) => {
                            let entries = leaf.entries()?;
                            find_folded_identity_name(
                                entries,
                                path.hash_range()?,
                                scheme,
                                names,
                                name,
                            )?
                        }
                        _ => {
                            let entries = leaf.entries()?;
                            path.hash_range()?.validate_leaf(&entries, hash, names)?;
                            query.find(entries, crypto, names)?
                        }
                    };
                    if let Some(entry) = selected {
                        return Ok(Some(entry));
                    }
                    if !path.advance_route()? {
                        return Ok(None);
                    }
                    self.complete_htree_descent(inode, &mut tree, &mut path)?;
                    if path.boundary()? & !1 != major {
                        return Ok(None);
                    }
                }
            }
        }
    }

    /// Authenticates each requested fs-verity block to the descriptor root before copying its
    /// requested bytes into `out`. If a later block fails, the verified prefix can remain in `out`.
    /// # Errors
    ///
    /// Propagates data or proof reads, decryption, allocation and hash-provider errors, and
    /// rejects a malformed layout or a digest mismatch.
    pub(super) fn read_verified_file(
        &mut self,
        file: &FileNode,
        offset: FileOffset,
        out: &mut [u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<ReadBytes> {
        if out.is_empty() || offset.bytes() >= file.size().bytes() {
            return Ok(ReadBytes::from_usize(0));
        }
        let block_size = self.superblock.block_size();
        let extent_context = self.extent_tree_context(file.inode());
        let mut extent_tree =
            ExtentMappingCursor::new(file.inode().extent_root()?, block_size, extent_context)?;
        let contents_key = if file.protection().is_encrypted() {
            Some(
                self.fscrypt_key_for_inode(file.inode())?
                    .contents_key(crypto)?,
            )
        } else {
            None
        };
        let (metadata, descriptor) =
            self.read_verity_descriptor(file, &mut extent_tree, contents_key.as_ref(), crypto)?;
        if descriptor.block_size().bytes() > block_size.bytes() {
            return Err(Error::InvalidVerityMetadata);
        }
        let verifier = FsverityVerifier::new(descriptor)?;
        if verifier.tree_bytes() != metadata.merkle_tree_bytes() {
            return Err(Error::InvalidVerityMetadata);
        }
        let mut plan = VerityReadPlan {
            extent_tree,
            contents_key,
            metadata,
            verifier,
        };
        let readable = core::cmp::min(
            u64::try_from(out.len()).map_err(|_| Error::ArithmeticOverflow)?,
            file.size().remaining_from(offset)?,
        );
        let request_end = offset
            .bytes()
            .checked_add(readable)
            .ok_or(Error::ArithmeticOverflow)?;
        let block_bytes = plan.verifier.block_size().to_usize()?;
        let block_bytes_u64 = u64::try_from(block_bytes).map_err(|_| Error::ArithmeticOverflow)?;
        let first_block = offset
            .bytes()
            .checked_div(block_bytes_u64)
            .ok_or(Error::InvalidVerityMetadata)?;
        let final_byte = request_end
            .checked_sub(1)
            .ok_or(Error::ArithmeticOverflow)?;
        let final_block = final_byte
            .checked_div(block_bytes_u64)
            .ok_or(Error::InvalidVerityMetadata)?;
        let mut data_block = memory::repeated_vec(0_u8, block_bytes)?;
        // A single data block authenticates directly against the descriptor root.
        let mut proof_block = if plan.verifier.tree_bytes() == 0 {
            Vec::new()
        } else {
            memory::repeated_vec(0_u8, block_bytes)?
        };

        for data_block_index in first_block..=final_block {
            let block_start = data_block_index
                .checked_mul(block_bytes_u64)
                .ok_or(Error::ArithmeticOverflow)?;
            let data_bytes = core::cmp::min(
                block_bytes_u64,
                plan.verifier
                    .data_size()
                    .checked_sub(block_start)
                    .ok_or(Error::InvalidVerityMetadata)?,
            );
            let data_bytes = usize::try_from(data_bytes).map_err(|_| Error::ArithmeticOverflow)?;
            let (body, padding) = data_block
                .split_at_mut_checked(data_bytes)
                .ok_or(Error::DeviceRange)?;
            self.read_prepared_plaintext_stream_range(
                plan.contents_key.as_ref(),
                &mut plan.extent_tree,
                block_start,
                body,
                crypto,
            )?;
            // The stream filled the body; only the EOF padding needs to be zeroed before hashing.
            padding.fill(0);
            self.verify_verity_data_block(
                &mut plan,
                data_block_index,
                &data_block,
                &mut proof_block,
                crypto,
            )?;

            let copy_start = core::cmp::max(offset.bytes(), block_start);
            let block_end = block_start
                .checked_add(block_bytes_u64)
                .ok_or(Error::ArithmeticOverflow)?;
            let copy_end = core::cmp::min(request_end, block_end);
            let source_start = usize::try_from(
                copy_start
                    .checked_sub(block_start)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let destination_start = usize::try_from(
                copy_start
                    .checked_sub(offset.bytes())
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let copy_bytes = usize::try_from(
                copy_end
                    .checked_sub(copy_start)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let source_end = source_start
                .checked_add(copy_bytes)
                .ok_or(Error::ArithmeticOverflow)?;
            let destination_end = destination_start
                .checked_add(copy_bytes)
                .ok_or(Error::ArithmeticOverflow)?;
            memory::copy_exact(
                out.get_mut(destination_start..destination_end)
                    .ok_or(Error::DeviceRange)?,
                data_block
                    .get(source_start..source_end)
                    .ok_or(Error::DeviceRange)?,
            )?;
        }
        Ok(ReadBytes::from_usize(
            usize::try_from(readable).map_err(|_| Error::ArithmeticOverflow)?,
        ))
    }

    /// Locates the descriptor from the post-EOF length tail and checks its image, including
    /// signature framing, without loading the stored Merkle tree.
    /// # Errors
    ///
    /// Propagates descriptor reads, decryption and buffer allocation failures. Rejects a
    /// malformed tail or descriptor, or a layout inconsistent with the file and metadata end.
    fn read_verity_descriptor(
        &mut self,
        file: &FileNode,
        extent_tree: &mut ExtentMappingCursor,
        contents_key: Option<&FscryptContentsKey>,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<(Ext4VerityMetadataLayout, FsverityDescriptor)> {
        let block_size = self.superblock.block_size();
        let metadata_end = extent_tree
            .allocation_end(&mut self.device)?
            .checked_mul(u64::from(block_size.bytes()))
            .ok_or(Error::ArithmeticOverflow)?;
        if metadata_end <= file.size().bytes() {
            return Err(Error::InvalidVerityMetadata);
        }
        let tail_offset = metadata_end
            .checked_sub(4)
            .ok_or(Error::InvalidVerityMetadata)?;
        let mut descriptor_size_tail = [0_u8; 4];
        self.read_prepared_plaintext_stream_range(
            contents_key,
            extent_tree,
            tail_offset,
            &mut descriptor_size_tail,
            crypto,
        )?;
        let descriptor_bytes = u32::from_le_bytes(descriptor_size_tail);
        let descriptor_offset = Ext4VerityMetadataLayout::descriptor_offset_from_metadata_end(
            block_size,
            metadata_end,
            descriptor_bytes,
        )?;
        let mut descriptor_image = memory::repeated_vec(
            0_u8,
            usize::try_from(descriptor_bytes).map_err(|_| Error::ArithmeticOverflow)?,
        )?;
        self.read_prepared_plaintext_stream_range(
            contents_key,
            extent_tree,
            descriptor_offset,
            &mut descriptor_image,
            crypto,
        )?;
        let descriptor = FsverityDescriptor::parse(&descriptor_image)?;
        drop(descriptor_image);
        let layout = Ext4VerityMetadataLayout::from_metadata_end(
            file.size(),
            block_size,
            metadata_end,
            descriptor_bytes,
            &descriptor,
        )?;
        Ok((layout, descriptor))
    }

    /// Authenticates one zero-padded data block through every stored Merkle level.
    /// # Errors
    ///
    /// A child or root digest mismatch returns `VerityMismatch`. Invalid proof geometry,
    /// missing block data, decryption and provider failures remain distinct errors.
    fn verify_verity_data_block(
        &mut self,
        plan: &mut VerityReadPlan,
        data_block_index: u64,
        data_block: &[u8],
        proof_block: &mut [u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<()> {
        let mut verification =
            plan.verifier
                .begin_data_block(data_block_index, data_block, crypto)?;
        while let Some(location) = verification.next_merkle_block()? {
            let stream_offset = plan
                .metadata
                .merkle_tree_offset()
                .checked_add(location.tree_byte_offset())
                .ok_or(Error::ArithmeticOverflow)?;
            self.read_prepared_plaintext_stream_range(
                plan.contents_key.as_ref(),
                &mut plan.extent_tree,
                stream_offset,
                proof_block,
                crypto,
            )?;
            verification.verify_merkle_block(proof_block, crypto)?;
        }
        verification.finish()
    }

    /// Reads plaintext through a bounded extent path and optional pre-derived fscrypt contents key.
    /// # Errors
    ///
    /// Returns an error when extent traversal, device I/O, or block decryption fails.
    fn read_prepared_plaintext_stream_range(
        &mut self,
        contents_key: Option<&FscryptContentsKey>,
        extent_tree: &mut ExtentMappingCursor,
        offset: u64,
        out: &mut [u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<()> {
        match contents_key {
            Some(key) => {
                self.read_encrypted_inode_stream_range(key, extent_tree, offset, out, crypto)
            }
            None => self.read_inode_stream_range(extent_tree, offset, out),
        }
    }

    /// Enumerates the authoritative directory names of one hard-linkable inode.
    ///
    /// An explicit stack visits directories from the root. The scan must find at least one
    /// link and exactly the count recorded on the target inode.
    ///
    /// # Errors
    /// Rejects a stale target, a directory reached twice outside the dot entries or any
    /// link-count mismatch. Directory reads, name projection and result allocation can fail.
    pub(super) fn read_hard_links(
        &mut self,
        target: HardLinkNodeId,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<HardLinks> {
        let expected = match target {
            HardLinkNodeId::File(file) => {
                usize::from(self.load_file(file)?.links_count().on_disk_count())
            }
            HardLinkNodeId::Symlink(symlink) => {
                usize::from(self.load_symlink(symlink)?.links_count().on_disk_count())
            }
        };
        let target_node = NodeId::from(target);
        let mut pending = Vec::new();
        pending.try_push(DirectoryNodeId::ROOT)?;
        let mut visited = Vec::new();
        let mut links = Vec::new();
        links
            .try_reserve_exact(expected)
            .map_err(|_| Error::OutOfMemory)?;

        while let Some(directory_id) = pending.pop() {
            if visited.contains(&directory_id) {
                return Err(Error::InvalidDirectoryEntry);
            }
            visited.try_push(directory_id)?;
            let mut reader = DirectoryReader::new(directory_id, DirectoryScanCursor::start());
            while let Some(scanned) = self.next_directory_entry(&mut reader, crypto)? {
                let entry = scanned.into_entry();
                if matches!(entry.name().bytes(), b"." | b"..") {
                    continue;
                }
                match entry.target() {
                    DirectoryEntryTarget::Node(NodeId::Directory(child)) => {
                        if visited.contains(&child) || pending.contains(&child) {
                            return Err(Error::InvalidDirectoryEntry);
                        }
                        pending.try_push(child)?;
                    }
                    DirectoryEntryTarget::Node(node) if node == target_node => {
                        links.try_push(HardLinkEntry::from_directory_entry(directory_id, entry))?;
                    }
                    DirectoryEntryTarget::Node(_) | DirectoryEntryTarget::Special(_) => {}
                }
            }
        }

        HardLinks::try_from_entries(links, expected)
    }

    /// Projects a locked ciphertext identity together with its complete root-selected route.
    /// # Errors
    /// Returns directory validation, allocation or hash-provider failure.
    fn project_locked_directory_name(
        &mut self,
        inode: &Inode,
        entry: &RawDirectoryEntry,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<Ext4Name> {
        let name = entry.name();
        if matches!(name.bytes(), b"." | b"..") {
            return name.try_to_owned_name();
        }
        let hash = if let Some(hash) = entry.stored_hash() {
            hash
        } else if name.bytes().len() > 176
            && inode.directory_storage_kind()? == DirectoryStorageKind::HTree
        {
            let block_size = self.superblock.block_size();
            let mut tree = ExtentMappingCursor::new(
                inode.extent_root()?,
                block_size,
                self.extent_tree_context(inode),
            )?;
            let block = self.read_directory_logical_block(
                inode,
                &mut tree,
                LogicalBlock::try_from(0_u64)?,
            )?;
            HtreeRoot::parse(
                block.bytes(),
                inode.id(),
                self.superblock.directory_hash_seed(),
                self.superblock.directory_hash_signedness(),
                self.superblock.directory_indexing().require_supported()?,
                self.directory_checksum(inode),
                DirectoryEntryEncoding::for_inode(inode),
            )?
            .hash_profile()
            .entry_hash(entry, self.superblock.name_semantics(inode)?)?
        } else if name.bytes().len() > 176 {
            DirectoryHashScheme::from_metadata(
                self.superblock.directory_hash_seed(),
                self.superblock.default_directory_hash_version(),
                self.superblock.directory_hash_signedness(),
            )
            .hash(name.bytes())
        } else {
            DirectoryHash { major: 0, minor: 0 }
        };
        Ext4Name::from_owned(FscryptNoKeyName::ciphertext_display_bytes(
            name.bytes(),
            hash,
            crypto,
        )?)
    }

    /// Searches with the parent directory's ext4 comparison and encryption rules.
    ///
    /// A FIFO, socket or device child carries no fscrypt policy of its own, so an encrypted
    /// parent's policy constrains only regular, directory and symlink children.
    ///
    /// # Errors
    /// Rejects verity on the parent, an invalid namespace target or an incompatible child
    /// policy. Propagates name preparation, directory reads, projection and allocation failures.
    pub(super) fn lookup_child(
        &mut self,
        directory: DirectoryNodeId,
        name: &Ext4Name,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<ChildLookup> {
        if let Some(child) = self
            .links
            .as_ref()
            .and_then(|links| links.find(directory, name))
        {
            // A link replaces the directory walk only. A suspended read must
            // still conflict with a rename even when the child is unchanged.
            self.observe_inode(directory.inode())?;
            return self.resolve_link(directory, child, None, |_| name.try_to_owned_name());
        }
        let parent = self.load_directory(directory)?;
        if parent.protection().is_verity() {
            return Err(Error::UnsupportedVerity);
        }
        let context = if parent.protection().is_encrypted() && !matches!(name.bytes(), b"." | b"..")
        {
            let record = self.read_live_inode_record(parent.inode().id())?;
            Some(self.read_fscrypt_context(&record)?)
        } else {
            None
        };
        let query = self.prepare_directory_lookup(parent.inode(), context, name, crypto)?;
        let lookup = query.query();
        let exact_entry = self.find_raw_directory_entry(parent.inode(), lookup, crypto)?;
        let Some(raw) = exact_entry else {
            return Ok(ChildLookup::NotFound);
        };
        let child = raw.inode();
        let plain = lookup.plain_bytewise_name(parent.inode()).is_some();
        let result = self.resolve_link(directory, child, context, |view| {
            let folded = parent.inode().flags().has_casefold();
            if folded && !raw_directory_name_is_visible(&parent, &raw) {
                view.project_directory_name(&parent, &raw, crypto)
            } else if folded || plain {
                match raw.into_unhashed_name() {
                    Some(stored) => Ok(stored),
                    None => name.try_to_owned_name(),
                }
            } else {
                name.try_to_owned_name()
            }
        })?;
        if plain && let Some(links) = &mut self.links {
            links.remember(directory, name, child);
        }
        Ok(result)
    }

    /// Directory bindings convey no child validity, policy or authorization.
    /// # Errors
    /// Checks the current target before allocating its visible name.
    fn resolve_link(
        &mut self,
        parent: DirectoryNodeId,
        child: InodeId,
        context: Option<FscryptContextV2>,
        stored_name: impl FnOnce(&mut Self) -> Result<Ext4Name>,
    ) -> Result<ChildLookup> {
        self.superblock.require_namespace_inode(child)?;
        let record = self.read_raw_inode_record(child)?;
        if let Some(special) = SpecialInode::parse(child, &record.bytes, record.encoding)? {
            return Ok(ChildLookup::Special(special));
        }
        let (record, inode) = record.into_parsed_live()?;
        if let Some(context) = context
            && (!inode.protection().is_encrypted()
                || self.read_fscrypt_context(&record)?.policy() != context.policy())
        {
            return Err(Error::InvalidEncryptionContext);
        }
        let stored = stored_name(self)?;
        let node = self.select_child(record, &inode);
        Ok(ChildLookup::Found(super::DirectoryChild::new(
            parent, stored, node,
        )))
    }

    /// Validates the referenced inode before the reader publishes the projected name.
    /// # Errors
    ///
    /// Returns an error when the inode cannot be loaded and classified.
    pub(super) fn validate_directory_target(
        &mut self,
        inode: InodeId,
    ) -> Result<DirectoryEntryTarget> {
        self.superblock.require_namespace_inode(inode)?;
        let inode_offset = self.observed_inode_record_offset(inode, None)?;
        if self.tracks_read_observations()
            && self.superblock.metadata_checksum() == MetadataChecksum::Crc32c
            && let Some(target) = self.resident_directory_target(inode, inode_offset)
        {
            return Ok(target);
        }
        let record = self.read_raw_inode_record_at(inode, inode_offset)?;
        if let Some(special) = SpecialInode::parse(inode, &record.bytes, record.encoding)? {
            Ok(DirectoryEntryTarget::Special(special))
        } else {
            Ok(DirectoryEntryTarget::Node(
                LoadedNode::from_inode(record.parse()?).id(),
            ))
        }
    }

    /// Checks an ordinary directory target in the already registered inode-table image.
    /// Any other layout or validation outcome takes the original owned read and classifier.
    fn resident_directory_target(
        &self,
        inode: InodeId,
        inode_offset: ByteOffset,
    ) -> Option<DirectoryEntryTarget> {
        let record = self.verified_resident_fixed_inode_record(inode, inode_offset)?;
        if !matches!(
            SpecialInode::parse(inode, record.bytes, record.encoding),
            Ok(None)
        ) || record.xattr_block().ok()?.is_some()
            || record
                .inline_xattr_region()
                .ok()?
                .iter()
                .any(|byte| *byte != 0)
        {
            return None;
        }
        let target = record.parse().ok()?;
        let protection = target.protection();
        if !matches!(target.kind(), InodeKind::File | InodeKind::Directory)
            || !matches!(target.storage(), InodeStorage::Extents(_))
            || protection.is_encrypted()
            || protection.is_verity()
        {
            return None;
        }
        Some(DirectoryEntryTarget::Node(
            LoadedNode::from_inode(target).id(),
        ))
    }

    /// Reads plaintext file data, decrypting fscrypt contents when needed.
    /// # Errors
    ///
    /// Propagates range, mapping, allocation and device read errors. An encrypted read
    /// that reaches file data can also fail key lookup, key derivation or decryption.
    pub(super) fn read_inode_plaintext_data(
        &mut self,
        inode: &Inode,
        offset: FileOffset,
        out: &mut [u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<ReadBytes> {
        if !inode.protection().is_encrypted() {
            return self.read_inode_data(inode, offset, out);
        }
        if out.is_empty() || offset.bytes() >= inode.size().bytes() {
            return Ok(ReadBytes::from_usize(0));
        }

        let readable = core::cmp::min(
            u64::try_from(out.len()).map_err(|_| Error::ArithmeticOverflow)?,
            inode.size().remaining_from(offset)?,
        );
        let context = self.extent_tree_context(inode);
        let mut extent_tree =
            ExtentMappingCursor::new(inode.extent_root()?, self.superblock.block_size(), context)?;
        let readable_len = usize::try_from(readable).map_err(|_| Error::ArithmeticOverflow)?;
        self.read_inode_plaintext_stream_range(
            inode,
            &mut extent_tree,
            offset.bytes(),
            out.get_mut(..readable_len).ok_or(Error::DeviceRange)?,
            crypto,
        )?;
        Ok(ReadBytes::from_usize(readable_len))
    }

    /// Reads inline or extent-backed data up to the end of the file. Holes and unwritten
    /// extents read as zeroes.
    /// # Errors
    ///
    /// Rejects invalid range arithmetic. Extent cursor setup, traversal and mapped reads
    /// can also fail.
    pub(super) fn read_inode_data(
        &mut self,
        inode: &Inode,
        offset: FileOffset,
        out: &mut [u8],
    ) -> Result<ReadBytes> {
        if out.is_empty() || offset.bytes() >= inode.size().bytes() {
            return Ok(ReadBytes::from_usize(0));
        }

        let readable = core::cmp::min(
            u64::try_from(out.len()).map_err(|_| Error::ArithmeticOverflow)?,
            inode.size().remaining_from(offset)?,
        );
        if let InodeStorage::InlineData(data) = inode.storage() {
            let count = usize::try_from(readable).map_err(|_| Error::ArithmeticOverflow)?;
            let start = usize::try_from(offset.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
            let stored = data.file()?.get(start..).unwrap_or_default();
            let (copied, hole) = out
                .get_mut(..count)
                .ok_or(Error::DeviceRange)?
                .split_at_mut_checked(core::cmp::min(count, stored.len()))
                .ok_or(Error::DeviceRange)?;
            memory::copy_exact(
                copied,
                stored.get(..copied.len()).ok_or(Error::DeviceRange)?,
            )?;
            hole.fill(0);
            return Ok(ReadBytes::from_usize(count));
        }
        let context = self.extent_tree_context(inode);
        let root = inode.extent_root()?;
        let block_size = self.superblock.block_size();
        let width = u64::from(block_size.bytes());
        if inode.kind() == InodeKind::File
            && !inode.protection().is_encrypted()
            && !inode.protection().is_verity()
            && let Ok(len) = usize::try_from(readable)
            && (1..=MAX_READ_WINDOW_BYTES).contains(&len)
            && let Some(end) = offset.bytes().checked_add(readable)
            && let Ok(blocks) = round_up_div(end, width)
            && let Some(blocks) = NonZeroU64::new(blocks)
        {
            let mapped = ExtentMappingCursor::single_initialized_root_prefix_origin(root, blocks)
                .map(|origin| (origin, offset.bytes()))
                .or_else(|| {
                    let first = LogicalBlock::try_from(offset.bytes().checked_div(width)?).ok()?;
                    let origin = ExtentMappingCursor::single_sparse_initialized_root_window_origin(
                        root, first, blocks,
                    )?;
                    Some((origin, offset.bytes().checked_rem(width)?))
                });
            if let Some((origin, displacement)) = mapped {
                // The clipped window fits in one initialized extent. For a sparse prefix the
                // selected physical block already includes the logical displacement, so only
                // the byte offset within that block remains for the same unstamped read.
                let target = out.get_mut(..len).ok_or(Error::DeviceRange)?;
                self.read_initialized_root_window(block_size, origin, displacement, target)?;
                return Ok(ReadBytes::from_usize(len));
            }
            if self.tracks_read_observations()
                && let Some(first) = offset
                    .bytes()
                    .checked_div(width)
                    .and_then(|block| LogicalBlock::try_from(block).ok())
            {
                if ExtentMappingCursor::single_initialized_root_hole_window(root, first, blocks)
                    .is_some()
                {
                    // The same single hole run covers the complete clipped window, including
                    // unaligned edges. As in the stream path, bytes beyond EOF are not touched.
                    out.get_mut(..len).ok_or(Error::DeviceRange)?.fill(0);
                    return Ok(ReadBytes::from_usize(len));
                }
                let multi = ExtentMappingCursor::initialized_multi_root_window(root, first, blocks);
                if let Some(ExtentBlockRun::Initialized { physical_start, .. }) = multi
                    && let Some(displacement) = offset.bytes().checked_rem(width)
                {
                    let target = out.get_mut(..len).ok_or(Error::DeviceRange)?;
                    self.read_initialized_root_window(
                        block_size,
                        physical_start,
                        displacement,
                        target,
                    )?;
                    return Ok(ReadBytes::from_usize(len));
                }
                if let Some(ExtentBlockRun::Hole { .. }) = multi {
                    // One unchanged hole run covers the entire clipped byte window.
                    out.get_mut(..len).ok_or(Error::DeviceRange)?.fill(0);
                    return Ok(ReadBytes::from_usize(len));
                }
            }
        }
        let mut extent_tree = ExtentMappingCursor::new(root, block_size, context)?;
        let readable_len = usize::try_from(readable).map_err(|_| Error::ArithmeticOverflow)?;
        self.read_inode_stream_range(
            &mut extent_tree,
            offset.bytes(),
            out.get_mut(..readable_len).ok_or(Error::DeviceRange)?,
        )?;
        Ok(ReadBytes::from_usize(readable_len))
    }

    /// Reads the complete window from the checked initialized root mapping without a cache stamp.
    /// # Errors
    /// Returns a checked byte-offset failure or the exact lower read error.
    fn read_initialized_root_window(
        &mut self,
        block_size: BlockSize,
        origin: BlockAddress,
        displacement: u64,
        target: &mut [u8],
    ) -> Result<()> {
        let position = block_size
            .offset_of(origin)?
            .get()
            .checked_add(displacement)
            .ok_or(Error::ArithmeticOverflow)?;
        self.device.read_exact_at(ByteOffset::new(position), target)
    }

    /// Reads plaintext bytes from an inode extent stream without applying `i_size` limits.
    /// # Errors
    ///
    /// Returns an error when encrypted stream key lookup or the selected stream reader fails.
    pub(super) fn read_inode_plaintext_stream_range(
        &mut self,
        inode: &Inode,
        extent_tree: &mut ExtentMappingCursor,
        offset: u64,
        out: &mut [u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<()> {
        if inode.protection().is_encrypted() {
            let contents_key = self.fscrypt_key_for_inode(inode)?.contents_key(crypto)?;
            self.read_encrypted_inode_stream_range(&contents_key, extent_tree, offset, out, crypto)
        } else {
            self.read_inode_stream_range(extent_tree, offset, out)
        }
    }

    /// Decrypts initialized full blocks directly into the target. A span with a partial block
    /// reserves one scratch block first. Holes and unwritten extents yield zeroes.
    ///
    /// Whole blocks are mapped as runs, so one contiguous initialized run within a read window
    /// costs one lower transfer and is then decrypted block by block in place.
    /// # Errors
    ///
    /// Propagates scratch allocation, coordinate, extent mapping, device read and decryption
    /// failures. Earlier chunks can already have reached the output on error.
    pub(super) fn read_encrypted_inode_stream_range(
        &mut self,
        contents_key: &FscryptContentsKey,
        extent_tree: &mut ExtentMappingCursor,
        offset: u64,
        out: &mut [u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        let block_size = u64::from(self.superblock.block_size().bytes());
        let block_bytes = usize::try_from(self.superblock.block_size().bytes())
            .map_err(|_| Error::ArithmeticOverflow)?;
        let window_blocks = u64::try_from(MAX_READ_WINDOW_BYTES)
            .map_err(|_| Error::ArithmeticOverflow)?
            .checked_div(block_size)
            .and_then(NonZeroU64::new)
            .unwrap_or(NonZeroU64::MIN);
        // Whole blocks are read and decrypted directly into the caller's buffer. Reserve scratch
        // before issuing any reads only when the span can contain a partial block.
        let mut scratch =
            if offset.is_multiple_of(block_size) && out.len().is_multiple_of(block_bytes) {
                None
            } else {
                Some(memory::repeated_vec(0_u8, block_bytes)?)
            };
        let mut completed = 0_usize;

        while completed < out.len() {
            let position = offset
                .checked_add(u64::try_from(completed).map_err(|_| Error::ArithmeticOverflow)?)
                .ok_or(Error::ArithmeticOverflow)?;
            let logical_block = position
                .checked_div(block_size)
                .ok_or(Error::InvalidSuperblock)?;
            let in_block = position
                .checked_rem(block_size)
                .ok_or(Error::InvalidSuperblock)?;
            let total_remaining = u64::try_from(
                out.len()
                    .checked_sub(completed)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let whole_blocks = NonZeroU64::new(
                total_remaining
                    .checked_div(block_size)
                    .ok_or(Error::InvalidSuperblock)?,
            )
            .filter(|_| in_block == 0);

            let Some(whole_blocks) = whole_blocks else {
                // A partial edge block is decrypted in scratch and only its range is copied.
                let block_remaining = block_size
                    .checked_sub(in_block)
                    .ok_or(Error::ArithmeticOverflow)?;
                let chunk = usize::try_from(core::cmp::min(block_remaining, total_remaining))
                    .map_err(|_| Error::ArithmeticOverflow)?;
                let end = completed
                    .checked_add(chunk)
                    .ok_or(Error::ArithmeticOverflow)?;
                let target = out.get_mut(completed..end).ok_or(Error::DeviceRange)?;
                match extent_tree.map(LogicalBlock::try_from(logical_block)?, &mut self.device)? {
                    BlockMapping::Physical(physical_block) => {
                        let block = scratch.as_deref_mut().ok_or(Error::DeviceRange)?;
                        self.device.read_exact_at(
                            self.superblock.block_size().offset_of(physical_block)?,
                            block,
                        )?;
                        contents_key.decrypt_block(logical_block, block, crypto)?;
                        let start =
                            usize::try_from(in_block).map_err(|_| Error::ArithmeticOverflow)?;
                        let block_end =
                            start.checked_add(chunk).ok_or(Error::ArithmeticOverflow)?;
                        memory::copy_exact(
                            target,
                            block.get(start..block_end).ok_or(Error::DeviceRange)?,
                        )?;
                    }
                    BlockMapping::Uninitialized | BlockMapping::Hole => target.fill(0),
                }
                completed = end;
                continue;
            };

            let run = extent_tree.map_run(
                LogicalBlock::try_from(logical_block)?,
                whole_blocks.min(window_blocks),
                &mut self.device,
            )?;
            let run_bytes = usize::try_from(
                run.blocks()
                    .get()
                    .checked_mul(block_size)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let end = completed
                .checked_add(run_bytes)
                .ok_or(Error::ArithmeticOverflow)?;
            let target = out.get_mut(completed..end).ok_or(Error::DeviceRange)?;
            match run {
                ExtentBlockRun::Initialized { physical_start, .. } => {
                    self.device.read_exact_at(
                        self.superblock.block_size().offset_of(physical_start)?,
                        target,
                    )?;
                    let mut unit = logical_block;
                    let mut block_start = 0_usize;
                    while block_start < run_bytes {
                        let block_end = block_start
                            .checked_add(block_bytes)
                            .ok_or(Error::ArithmeticOverflow)?;
                        contents_key.decrypt_block(
                            unit,
                            target
                                .get_mut(block_start..block_end)
                                .ok_or(Error::DeviceRange)?,
                            crypto,
                        )?;
                        unit = unit.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                        block_start = block_end;
                    }
                }
                ExtentBlockRun::Uninitialized { .. } | ExtentBlockRun::Hole { .. } => {
                    target.fill(0);
                }
            }
            completed = end;
        }

        Ok(())
    }

    /// Reads bytes from an inode extent stream without applying `i_size` limits.
    /// # Errors
    ///
    /// Propagates range and mapping errors or a failed physical read. Chunks already read
    /// or zero-filled remain in the output if a later chunk fails.
    pub(super) fn read_inode_stream_range(
        &mut self,
        extent_tree: &mut ExtentMappingCursor,
        offset: u64,
        out: &mut [u8],
    ) -> Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        let block_size = u64::from(self.superblock.block_size().bytes());
        let mut completed = 0_usize;

        while completed < out.len() {
            let position = offset
                .checked_add(u64::try_from(completed).map_err(|_| Error::ArithmeticOverflow)?)
                .ok_or(Error::ArithmeticOverflow)?;
            let logical_block = position
                .checked_div(block_size)
                .ok_or(Error::InvalidSuperblock)?;
            let in_block = position
                .checked_rem(block_size)
                .ok_or(Error::InvalidSuperblock)?;
            let total_remaining = u64::try_from(
                out.len()
                    .checked_sub(completed)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let window = core::cmp::min(
                total_remaining,
                u64::try_from(MAX_READ_WINDOW_BYTES).map_err(|_| Error::ArithmeticOverflow)?,
            );
            let spanned = in_block
                .checked_add(window)
                .ok_or(Error::ArithmeticOverflow)?;
            let maximum_blocks = round_up_div(spanned, block_size)?;
            let maximum_blocks =
                NonZeroU64::new(maximum_blocks).ok_or(Error::ArithmeticOverflow)?;
            let run = extent_tree.map_read_run(
                LogicalBlock::try_from(logical_block)?,
                maximum_blocks,
                &mut self.device,
                self.leaves.as_deref_mut(),
            )?;
            let run_bytes = run
                .blocks()
                .get()
                .checked_mul(block_size)
                .ok_or(Error::ArithmeticOverflow)?
                .checked_sub(in_block)
                .ok_or(Error::ArithmeticOverflow)?;
            let chunk_u64 = core::cmp::min(window, run_bytes);
            let chunk = usize::try_from(chunk_u64).map_err(|_| Error::ArithmeticOverflow)?;
            let end = completed
                .checked_add(chunk)
                .ok_or(Error::ArithmeticOverflow)?;

            completed = match run {
                ExtentBlockRun::Initialized { physical_start, .. } => {
                    let device_offset = self
                        .superblock
                        .block_size()
                        .offset_of(physical_start)?
                        .advance(in_block)?;
                    if chunk_u64 == window {
                        self.device.read_exact_at(
                            device_offset,
                            out.get_mut(completed..end).ok_or(Error::DeviceRange)?,
                        )?;
                        completed = end;
                        continue;
                    }
                    let window_end = completed
                        .checked_add(
                            usize::try_from(window).map_err(|_| Error::ArithmeticOverflow)?,
                        )
                        .ok_or(Error::ArithmeticOverflow)?;
                    let mut plan = BridgedRead::new(completed, chunk, device_offset);
                    let tail =
                        self.bridge_initialized_runs(extent_tree, offset, &mut plan, window_end)?;
                    match plan.read_into(&mut self.device, out) {
                        Err(Error::OperationSuspended) => {
                            if window_end == out.len()
                                && self.tracks_read_observations()
                                && let Some((start, length)) = tail
                            {
                                self.device.prepare_exact_tail(start, length);
                            }
                            return Err(Error::OperationSuspended);
                        }
                        result => result?,
                    }
                }
                ExtentBlockRun::Uninitialized { .. } | ExtentBlockRun::Hole { .. } => {
                    out.get_mut(completed..end)
                        .ok_or(Error::DeviceRange)?
                        .fill(0);
                    end
                }
            };
        }

        Ok(())
    }

    /// Extends a plan with the initialized runs that follow it in the same read window while
    /// they stay forward and close on the device. Mapping stops at the first hole, unwritten
    /// run, distant or backward run, or the window end. A rejected initialized run
    /// that reaches the window end is an exact transfer if the request ends there.
    /// Shorter runs may join a different covering span on replay.
    /// # Errors
    /// Propagates mapping, suspension and range arithmetic failures.
    fn bridge_initialized_runs(
        &mut self,
        extent_tree: &mut ExtentMappingCursor,
        offset: u64,
        plan: &mut BridgedRead,
        window_end: usize,
    ) -> Result<Option<(ByteOffset, usize)>> {
        let block_size = self.superblock.block_size();
        let width = u64::from(block_size.bytes());
        loop {
            let next = plan.output_end()?;
            let Some(remaining) = window_end.checked_sub(next).filter(|bytes| *bytes != 0) else {
                return Ok(None);
            };
            let position = offset
                .checked_add(u64::try_from(next).map_err(|_| Error::ArithmeticOverflow)?)
                .ok_or(Error::ArithmeticOverflow)?;
            if !position.is_multiple_of(width) {
                return Ok(None);
            }
            let remaining = u64::try_from(remaining).map_err(|_| Error::ArithmeticOverflow)?;
            let blocks = NonZeroU64::new(round_up_div(remaining, width)?)
                .ok_or(Error::ArithmeticOverflow)?;
            let logical = LogicalBlock::try_from(
                position
                    .checked_div(width)
                    .ok_or(Error::InvalidSuperblock)?,
            )?;
            let ExtentBlockRun::Initialized {
                physical_start,
                blocks: mapped,
            } = extent_tree.map_read_run(
                logical,
                blocks,
                &mut self.device,
                self.leaves.as_deref_mut(),
            )?
            else {
                return Ok(None);
            };
            let length = mapped
                .get()
                .checked_mul(width)
                .ok_or(Error::ArithmeticOverflow)?
                .min(remaining);
            let device = block_size.offset_of(physical_start)?;
            let last = length == remaining;
            let length = usize::try_from(length).map_err(|_| Error::ArithmeticOverflow)?;
            if !plan.try_extend(length, device)? {
                return Ok(last.then_some((device, length)));
            }
        }
    }

    /// Resolves an allocated inode before interpreting its metadata outside the namespace.
    /// # Errors
    /// Returns inode geometry, bitmap or record authentication failures.
    pub(super) fn read_allocated_inode_record(
        &mut self,
        id: InodeId,
    ) -> Result<Option<RawInodeRecord<Vec<u8>>>> {
        let position = InodeBitmapPosition::from_inode(&self.superblock, id)?;
        let descriptor =
            BlockGroupDescriptor::read_from(&mut self.device, &self.superblock, position.group())?;
        let state = match descriptor.inode_bitmap_initialization() {
            AllocationBitmapInitialization::Initialized if self.tracks_read_observations() => {
                descriptor.inspect_bitmap(
                    &mut self.device,
                    &self.superblock,
                    AllocationBitmapKind::Inode,
                    |bytes| inode_bitmap_bit_state(bytes, position),
                )?
            }
            AllocationBitmapInitialization::Initialized => {
                let bytes = descriptor.read_bitmap(
                    &mut self.device,
                    &self.superblock,
                    AllocationBitmapKind::Inode,
                )?;
                inode_bitmap_bit_state(&bytes, position)?
            }
            AllocationBitmapInitialization::Uninitialized if position.group().as_u32() != 0 => {
                // Only padding is reserved outside group zero. The checked slot is
                // within InodesPerGroup, which already fits one bitmap block.
                usize::try_from(self.superblock.block_size().bytes())
                    .map_err(|_| Error::ArithmeticOverflow)?;
                return Ok(None);
            }
            AllocationBitmapInitialization::Uninitialized => {
                // The first allocation can be staged while the committed group still
                // has only its implicit bitmap, including any reserved inodes.
                let bytes =
                    materialize_uninitialized_inode_bitmap(&self.superblock, position.group())?;
                inode_bitmap_bit_state(&bytes, position)?
            }
        };
        if state != BitmapBitState::Used {
            return Ok(None);
        }
        let table = descriptor.inode_table();
        drop(descriptor);
        self.read_raw_inode_record_with_table(id, Some(table))
            .map(Some)
    }

    /// Reads an inode record together with its on-device offset.
    /// # Errors
    ///
    /// Returns an error when `inode_id` is outside the filesystem inode range, its table offset
    /// cannot be computed, or the record cannot be read or authenticated.
    pub(super) fn read_raw_inode_record(
        &mut self,
        inode_id: InodeId,
    ) -> Result<RawInodeRecord<Vec<u8>>> {
        self.read_raw_inode_record_with_table(inode_id, None)
    }

    /// Reuses a supplied table address only from this view's authenticated descriptor for
    /// the inode's exact group.
    /// # Errors
    /// Returns observation, inode geometry, I/O or checksum failures.
    pub(super) fn read_raw_inode_record_with_table(
        &mut self,
        inode_id: InodeId,
        table: Option<BlockAddress>,
    ) -> Result<RawInodeRecord<Vec<u8>>> {
        let inode_offset = self.observed_inode_record_offset(inode_id, table)?;
        self.read_raw_inode_record_at(inode_id, inode_offset)
    }

    /// Records the dependency before mapping the inode through its checked table geometry.
    /// # Errors
    /// Returns observation, inode range, descriptor read or offset arithmetic failures.
    fn observed_inode_record_offset(
        &mut self,
        inode_id: InodeId,
        table: Option<BlockAddress>,
    ) -> Result<ByteOffset> {
        self.observe_inode(inode_id)?;
        if inode_id.as_u32() > self.superblock.inode_count().as_u32() {
            return Err(Error::InvalidInode);
        }

        match table {
            Some(table) => InodeBitmapPosition::from_inode(&self.superblock, inode_id)?
                .offset_in_table(&self.superblock, table),
            None => inode_offset_on_device(&mut self.device, &self.superblock, inode_id),
        }
    }

    /// Reads and verifies a private inode record at its already validated offset.
    /// # Errors
    /// Returns allocation, exact metadata read or checksum failures.
    fn read_raw_inode_record_at(
        &mut self,
        inode_id: InodeId,
        inode_offset: ByteOffset,
    ) -> Result<RawInodeRecord<Vec<u8>>> {
        let mut bytes =
            memory::repeated_vec(0_u8, usize::from(self.superblock.inode_size().as_u16()))?;
        self.device
            .read_metadata_exact_at(inode_offset, &mut bytes)?;
        let record = RawInodeRecord {
            id: inode_id,
            offset: inode_offset,
            bytes,
            encoding: self.superblock.inode_data_encoding(),
        };
        record.verify_checksum(&self.superblock)?;
        Ok(record)
    }

    /// Decodes a live inode once without retaining a writable record.
    /// # Errors
    ///
    /// Returns an error when the live inode record cannot be read or parsed as a supported inode.
    pub(super) fn read_inode_record(&mut self, inode_id: InodeId) -> Result<Inode> {
        let inode_offset = self.observed_inode_record_offset(inode_id, None)?;
        if self.tracks_read_observations()
            && let Some(record) = self.verified_resident_fixed_inode_record(inode_id, inode_offset)
            && let Ok(inode) = record.parse()
        {
            return Ok(inode);
        }
        self.read_raw_inode_record_at(inode_id, inode_offset)?
            .parse()
    }

    /// Borrows a fixed-field record using the same inode-table geometry and checksum admission
    /// as the owned path. Inline data and attribute-value inodes are not eligible.
    /// A caller that cannot use the verified borrow repeats validation on the owned read.
    fn verified_resident_fixed_inode_record(
        &self,
        inode_id: InodeId,
        inode_offset: ByteOffset,
    ) -> Option<RawInodeRecord<&[u8]>> {
        let bytes = self.device.resident_inode_record(
            inode_offset,
            self.superblock.block_size(),
            usize::from(self.superblock.inode_size().as_u16()),
        )?;
        let record = RawInodeRecord {
            id: inode_id,
            offset: inode_offset,
            bytes,
            encoding: self.superblock.inode_data_encoding(),
        };
        // Only an admission hint; the complete checksum check still precedes decoding.
        // Inline decoding can allocate before rejecting the rest of the inode.
        let flags = record.flags().ok()?;
        if flags.has_inline_data() || flags.is_attribute_value() {
            return None;
        }
        record.verify_checksum(&self.superblock).ok()?;
        Some(record)
    }

    /// Reads a live inode record for mutation or metadata interpretation.
    /// # Errors
    ///
    /// Returns an error when the raw inode record cannot be read or does not satisfy live-inode
    /// invariants.
    pub(super) fn read_live_inode_record(&mut self, inode_id: InodeId) -> Result<LiveInodeRecord> {
        self.read_raw_inode_record(inode_id)?.into_live()
    }

    /// Reads an opaque attribute through its separate inode/storage validation boundary.
    /// # Errors
    /// Propagates malformed value metadata, extent I/O, allocation and checksum failures.
    pub(super) fn read_attribute_value(
        &mut self,
        reference: xattr_storage::AttributeValueReference,
    ) -> Result<XattrValue> {
        let header = self
            .read_raw_inode_record(reference.inode)?
            .attribute_header()?;
        let data = header.data();
        if data.size().to_usize()? != reference.size {
            return Err(Error::InvalidXattr);
        }
        let InodeStorage::Extents(root) = data.storage() else {
            return Err(Error::InvalidXattr);
        };
        let block_size = self.superblock.block_size();
        let size = data.size().bytes();
        let block_bytes = u64::from(block_size.bytes());
        let bytes = if reference.size <= MAX_READ_WINDOW_BYTES
            && size.is_multiple_of(block_bytes)
            && let Some(blocks) = size.checked_div(block_bytes).and_then(NonZeroU64::new)
            && let Some(physical_start) =
                ExtentMappingCursor::single_initialized_root_prefix_origin(root, blocks)
        {
            // The decoded prefix yields the same exact unstamped read without a route allocation.
            self.device
                .read_copied_exact_unstamped(reference.size, || {
                    block_size.offset_of(physical_start)
                })?
        } else if reference.size <= MAX_READ_WINDOW_BYTES
            && !size.is_multiple_of(block_bytes)
            && self.tracks_read_observations()
            && let Some(blocks) = round_up_div(size, block_bytes)
                .ok()
                .and_then(NonZeroU64::new)
            && let Some(physical_start) =
                ExtentMappingCursor::single_initialized_root_prefix_origin(root, blocks)
        {
            // The rounded run covers this window, but the unstamped read omits its trailing padding.
            self.device
                .read_copied_exact_unstamped(reference.size, || {
                    block_size.offset_of(physical_start)
                })?
        } else {
            let mut mapping = ExtentMappingCursor::new(
                root,
                block_size,
                crate::volume::orphan::extent_context(self.superblock, data),
            )?;
            let mut bytes = memory::repeated_vec(0, reference.size)?;
            self.read_inode_stream_range(&mut mapping, 0, &mut bytes)?;
            bytes
        };
        reference.admit_value(&header, bytes, self.superblock.checksum_seed().as_u32())
    }
    /// Resolves inline and external attributes, including values stored in separate inodes.
    /// With xattrs disabled, returns an empty set without consulting those storage locations.
    /// # Errors
    ///
    /// Propagates storage and allocation failures, invalid regions, pointers or value-inode
    /// references, checksum failures and conflicts merging inline and external entries.
    pub(super) fn read_inode_xattrs_from_live(
        &mut self,
        raw_inode: &LiveInodeRecord,
    ) -> Result<InodeXattrSet> {
        match self.superblock.xattr_mutation() {
            XattrMutationSupport::Disabled => return Ok(InodeXattrSet::empty()),
            XattrMutationSupport::Enabled => {}
        }
        let inline = xattr_storage::parse_inline_xattrs(raw_inode.inline_xattr_region()?)?
            .resolve(|reference| self.read_attribute_value(reference))?;
        let Some(block) = raw_inode.xattr_block()? else {
            return Ok(inline);
        };
        let mut bytes = memory::repeated_vec(
            0_u8,
            usize::try_from(self.superblock.block_size().bytes())
                .map_err(|_| Error::ArithmeticOverflow)?,
        )?;
        self.device
            .read_metadata_exact_at(self.superblock.block_size().offset_of(block)?, &mut bytes)?;
        let external = xattr_storage::parse_external_xattr_block(&bytes, block, &self.superblock)?
            .resolve(|reference| self.read_attribute_value(reference))?;
        drop(bytes);
        xattr_storage::merge_xattr_sets(inline, external)
    }

    /// Builds the checksum context required for this inode's extent tree.
    pub(super) fn extent_tree_context(&self, inode: &Inode) -> ExtentTreeContext {
        if self.superblock.metadata_checksum() == MetadataChecksum::Crc32c {
            ExtentTreeContext::metadata_csum(
                self.superblock.checksum_seed().as_u32(),
                inode.id(),
                inode.generation().as_u32(),
            )
        } else {
            ExtentTreeContext::none()
        }
    }

    /// Builds the checksum context required for directory metadata.
    pub(super) fn directory_checksum(&self, inode: &Inode) -> DirectoryChecksum {
        if self.superblock.metadata_checksum() == MetadataChecksum::Crc32c {
            DirectoryChecksum::metadata_csum(
                self.superblock.checksum_seed(),
                inode.id(),
                inode.generation().as_u32(),
            )
        } else {
            DirectoryChecksum::None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::storage::StorageTranscript;
    use crate::{CompletedStorageTransfer, StorageCompletion, StorageRequest, StorageTarget};
    use std::io::{Read, Seek, SeekFrom};

    /// Pairs the 1 KiB fixture with its device length and an initial read-only `NoLoad` epoch.
    ///
    /// # Errors
    /// Propagates file access and superblock parsing errors, or failure to issue a mount identity.
    fn two_group_image(
        full_final_group: bool,
    ) -> Result<(std::fs::File, DeviceLength, CommittedEpoch)> {
        let mut image = std::fs::File::open(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/xtask/fixtures/journal/external-1k-v2-32.filesystem.img"
        ))
        .map_err(|_| Error::DeviceIo)?;
        let mut length = image.metadata().map_err(|_| Error::DeviceIo)?.len();
        let mut primary = [0_u8; 1024];
        image
            .seek(SeekFrom::Start(1024))
            .and_then(|_| image.read_exact(&mut primary))
            .map_err(|_| Error::DeviceIo)?;
        if full_final_group {
            // Model one additional backing block. The existing final padding bit is already set,
            // so the same checksummed bitmap represents that extra cluster as allocated.
            let blocks = le_u32(&primary, DiskOffset::new(4))?
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?;
            put_le_u32(&mut primary, DiskOffset::new(4), blocks)?;
            Superblock::refresh_checksum(&mut primary)?;
            length = length.checked_add(1024).ok_or(Error::ArithmeticOverflow)?;
        }
        let superblock = Superblock::parse_read_only(&primary)?;
        let epoch = CommittedEpoch::initial(
            superblock,
            FscryptKeySet::empty(),
            None,
            crate::MountAccess::ReadOnly {
                recovery: crate::ReadOnlyRecovery::NoLoad,
            },
            MountIdentity::new()?,
            None,
        );

        Ok((image, DeviceLength::from_bytes(length), epoch))
    }

    /// Uses the actual observing read view, with a disabled cache for the exact-width fixture.
    /// # Errors
    /// Propagates read admission and bitmap resolution failures.
    fn read_observing_cluster_bitmap(
        transcript: &mut StorageTranscript,
        epoch: &CommittedEpoch,
        coordinator: &MutationCoordinatorState,
        observed: &mut ReadObservations,
        start: ClusterAddress,
        output: &mut [u8],
    ) -> Result<crate::ClusterCount> {
        let mut cache = crate::MetadataCache::default();
        let context = coordinator.read_context(cache.access(epoch))?;
        EpochReadView::observing(transcript, context.cache, context.versions, observed)
            .read_cluster_bitmap(start, output)
    }

    /// Drives a bitmap observation through exact fixture reads with fresh dirty scratch each pass.
    /// # Errors
    /// Returns fixture range, I/O, or observation failures.
    /// # Panics
    /// Fails if a pass does not suspend or requests a different fixture offset or width.
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the replay helper asserts suspension and each requested block range while fixture I/O errors propagate to the harness"
    )]
    fn replay_cluster_bitmap(
        image: &mut std::fs::File,
        transcript: &mut StorageTranscript,
        epoch: &CommittedEpoch,
        start: ClusterAddress,
        output: &mut [u8],
        blocks: &[(u64, bool)],
    ) -> Result<crate::ClusterCount> {
        let coordinator = MutationCoordinatorState::new(None, epoch)?;
        let mut observed = ReadObservations::new();
        for &(block, corrupt) in blocks {
            output.fill(0xa5);
            assert_eq!(
                read_observing_cluster_bitmap(
                    transcript,
                    epoch,
                    &coordinator,
                    &mut observed,
                    start,
                    output,
                ),
                Err(Error::OperationSuspended)
            );
            let mut request = transcript.take_pending_request()?;
            let StorageRequest::Read {
                scope: crate::StorageReadScope::Required,
                target: StorageTarget::Filesystem,
                offset,
                buffer,
            } = &mut request
            else {
                return Err(Error::DeviceIo);
            };
            assert_eq!(Some(offset.get()), block.checked_mul(1024));
            assert_eq!(buffer.len(), 1024);
            image
                .seek(SeekFrom::Start(offset.get()))
                .and_then(|_| image.read_exact(buffer))
                .map_err(|_| Error::DeviceIo)?;
            if corrupt {
                // Damage a bit outside the partial output window.
                *buffer.last_mut().ok_or(Error::DeviceRange)? ^= 0x80;
            }
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                1024,
            ))?;
        }
        output.fill(0xa5);
        read_observing_cluster_bitmap(
            transcript,
            epoch,
            &coordinator,
            &mut observed,
            start,
            output,
        )
    }

    // The descriptors share block 2. Both initialized bitmaps are in the first flex group.
    const CLUSTER_BITMAP_FIXTURE_BLOCKS: &[(u64, bool)] = &[(2, false), (66, false), (67, false)];

    /// Checks a short final group, clipping to a small output and packing across a group boundary.
    /// # Errors
    /// Returns fixture I/O, geometry, checksum or replay failures.
    /// # Panics
    /// Fails if the requested blocks, packed bits or final padding differ from the fixture.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "packed bits, the short-group tail and boundary alignment are fixture assertions rather than recoverable storage failures"
    )]
    fn cluster_bitmap_replays_a_full_group_and_packs_the_short_final_group() -> Result<()> {
        let (mut image, length, epoch) = two_group_image(false)?;
        let mut transcript = StorageTranscript::new(StorageTarget::Filesystem, length);
        let mut output = memory::repeated_vec(0xa5, 2048)?;
        let count = replay_cluster_bitmap(
            &mut image,
            &mut transcript,
            &epoch,
            ClusterAddress::new(0),
            &mut output,
            CLUSTER_BITMAP_FIXTURE_BLOCKS,
        )?;
        let mut expected = memory::repeated_vec(0, 2048)?;
        image
            .seek(SeekFrom::Start(66 * 1024))
            .and_then(|_| image.read_exact(&mut expected))
            .map_err(|_| Error::DeviceIo)?;
        // The last bit is allocated padding on disk but must be zero in the returned view.
        let tail = expected.last_mut().ok_or(Error::DeviceRange)?;
        assert_ne!(*tail & 0x80, 0);
        *tail &= 0x7f;
        assert_eq!(count.as_u64(), 16383);
        assert_eq!(output, expected);
        let coordinator = MutationCoordinatorState::new(None, &epoch)?;
        let mut observed = ReadObservations::new();
        let mut short = [0xa5; 19];
        let count = read_observing_cluster_bitmap(
            &mut transcript,
            &epoch,
            &coordinator,
            &mut observed,
            ClusterAddress::new(0),
            &mut short,
        )?;
        assert_eq!(count.as_u64(), 152);
        assert_eq!(Some(short.as_slice()), expected.get(..19));
        let mut boundary = [0xa5; 1];
        read_observing_cluster_bitmap(
            &mut transcript,
            &epoch,
            &coordinator,
            &mut observed,
            ClusterAddress::new(8191),
            &mut boundary,
        )?;
        let left = expected.get(1023).ok_or(Error::DeviceRange)?;
        let right = expected.get(1024).ok_or(Error::DeviceRange)?;
        assert_eq!(boundary, [(left >> 7) | (right << 1)]);
        Ok(())
    }

    /// Checks complete groups and a byte-aligned partial first group with excess output space.
    /// # Errors
    /// Returns fixture I/O, geometry, checksum or replay failures.
    /// # Panics
    /// Fails if direct or packed-first reads alter covered bits or leave dirty excess bytes.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the harness checks both complete-group and packed-first output after retries"
    )]
    fn cluster_bitmap_reads_complete_groups_and_clears_excess_bytes() -> Result<()> {
        let (mut image, length, epoch) = two_group_image(true)?;
        assert_eq!(epoch.superblock.cluster_count().as_u64(), 16384);
        let mut raw = memory::repeated_vec(0, 2048)?;
        image
            .seek(SeekFrom::Start(66 * 1024))
            .and_then(|_| image.read_exact(&mut raw))
            .map_err(|_| Error::DeviceIo)?;
        assert_ne!(raw.last().ok_or(Error::DeviceRange)? & 0x80, 0);
        // Start zero reads two whole groups; start eight packs the first group, then copies
        // the whole second group at a byte-aligned offset in the same output.
        for start in [0_u64, 8] {
            let mut transcript = StorageTranscript::new(StorageTarget::Filesystem, length);
            let mut output = memory::repeated_vec(0xa5, 2051)?;
            let count = replay_cluster_bitmap(
                &mut image,
                &mut transcript,
                &epoch,
                ClusterAddress::new(start),
                &mut output,
                CLUSTER_BITMAP_FIXTURE_BLOCKS,
            )?;
            assert_eq!(start.checked_add(count.as_u64()), Some(16384));
            let offset = usize::try_from(start / 8).map_err(|_| Error::ArithmeticOverflow)?;
            let expected = raw.get(offset..).ok_or(Error::DeviceRange)?;
            let (covered, extra) = output
                .split_at_checked(expected.len())
                .ok_or(Error::DeviceRange)?;
            assert_eq!(covered, expected);
            assert!(!extra.is_empty());
            assert!(extra.iter().all(|byte| *byte == 0));
        }
        Ok(())
    }

    /// Rejects a failed bitmap CRC before the partial pack can clear or expose output.
    /// # Errors
    /// Propagates fixture loading failures.
    /// # Panics
    /// Fails if reading the mismatched retained bitmap touches output or accepts its CRC.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the harness checks authentication precedes all partial bitmap publication"
    )]
    fn cluster_bitmap_crc_failure_does_not_touch_partial_output() -> Result<()> {
        let (mut image, length, epoch) = two_group_image(false)?;
        let mut transcript = StorageTranscript::new(StorageTarget::Filesystem, length);
        let mut output = [0xa5; 3];
        assert_eq!(
            replay_cluster_bitmap(
                &mut image,
                &mut transcript,
                &epoch,
                ClusterAddress::new(7),
                &mut output,
                &[(2, false), (66, true)],
            ),
            Err(Error::ChecksumMismatch)
        );
        assert_eq!(output, [0xa5; 3]);
        Ok(())
    }

    /// Compares ordinary observing reads and non-observing predecessor lookups.
    ///
    /// # Errors
    /// Propagates fixture, inode lookup and replay failures, including a missing pending
    /// read or an unexpected transfer type.
    ///
    /// # Panics
    /// Fails if the request widths, order, bitmap checksum or record presence differ.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the harness checks allocation and lower reads while fixture failures propagate"
    )]
    fn committed_inode_lookup_uses_the_implicit_bitmap_before_first_allocation() -> Result<()> {
        const BITMAP: u64 = 68 * 1024;
        let (mut image, length, epoch) = two_group_image(false)?;
        assert_eq!(epoch.superblock.inodes_per_group().as_u32(), 2048);
        let coordinator = MutationCoordinatorState::new(None, &epoch)?;
        // Group 0 has allocated and free entries. Group 1 has INODE_UNINIT, so even its
        // last in-range inode needs only the descriptor. A bad initialized bitmap must
        // fail before reading any record, even when a different bit is damaged.
        for observing in [false, true] {
            for (id, outcome, offsets) in [
                (12, Ok(false), [2048_u64, BITMAP].as_slice()),
                (2, Ok(true), [2048, BITMAP, 70 * 1024 + 256].as_slice()),
                (
                    11,
                    Ok(true),
                    [2048, BITMAP, 70 * 1024 + 10 * 256].as_slice(),
                ),
                (2049, Ok(false), [2048].as_slice()),
                (4096, Ok(false), [2048].as_slice()),
                (2, Err(Error::ChecksumMismatch), [2048, BITMAP].as_slice()),
            ] {
                let id = InodeId::try_from(id)?;
                let corrupt = outcome.is_err();
                let mut cache = crate::MetadataCache::try_new(&epoch)?;
                let mut observed = ReadObservations::new();
                let mut transcript = StorageTranscript::new(StorageTarget::Filesystem, length);
                let mut lookup = |transcript: &mut StorageTranscript| {
                    if observing {
                        let context = coordinator.read_context(cache.access(&epoch))?;
                        EpochReadView::observing(
                            transcript,
                            context.cache,
                            context.versions,
                            &mut observed,
                        )
                        .read_allocated_inode_record(id)
                    } else {
                        EpochReadView::committed(OperationDevice::new(transcript), &epoch)
                            .read_allocated_inode_record(id)
                    }
                };
                for &expected in offsets {
                    match lookup(&mut transcript) {
                        Err(Error::OperationSuspended) => {}
                        Err(error) => return Err(error),
                        Ok(_) => return Err(Error::DeviceIo),
                    }
                    let mut request = transcript.take_pending_request()?;
                    let StorageRequest::Read {
                        scope: crate::StorageReadScope::Required,
                        target: StorageTarget::Filesystem,
                        offset,
                        buffer,
                    } = &mut request
                    else {
                        return Err(Error::DeviceIo);
                    };
                    let (start, width) = match (expected, observing) {
                        (2048 | BITMAP, _) => (expected, 1024),
                        (_, true) => (expected - expected % 1024, 1024),
                        (_, false) => (expected, 256),
                    };
                    assert_eq!((offset.get(), buffer.len()), (start, width));
                    image
                        .seek(SeekFrom::Start(offset.get()))
                        .and_then(|_| image.read_exact(buffer))
                        .map_err(|_| Error::DeviceIo)?;
                    if corrupt && expected == BITMAP {
                        *buffer.get_mut(255).ok_or(Error::DeviceRange)? ^= 0x80;
                    }
                    transcript.complete(StorageCompletion::success(
                        CompletedStorageTransfer::from_request(request),
                        width,
                    ))?;
                }
                assert_eq!(
                    lookup(&mut transcript).map(|record| record.is_some()),
                    outcome
                );
                if observing && id == DirectoryNodeId::ROOT.inode() {
                    assert_eq!(
                        observed
                            .entry(
                                DirectoryNodeId::ROOT,
                                NodeId::Directory(DirectoryNodeId::ROOT)
                            )
                            .is_ok(),
                        !corrupt,
                    );
                }
            }
        }
        Ok(())
    }
}
