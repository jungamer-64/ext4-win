//! Typed mounted inode identities and loaded node projections.

use alloc::vec::Vec;

use crate::disk::block::BlockSize;
use crate::disk_format::dir::DirectoryEntryKind;
use crate::disk_format::inode::{
    Ext4LinkCount, Ext4Security, Ext4Times, FileAllocationSize, FileSize, Inode, InodeId,
    InodeKind, InodeProtection, SpecialInode,
};
use crate::disk_format::name::Ext4Name;
use crate::disk_format::superblock::ClusterSize;
use crate::error::{Error, Result};

/// Typed regular-file inode identity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct FileNodeId {
    /// Backing ext4 inode.
    inode: InodeId,
}

impl FileNodeId {
    /// Creates a typed regular-file identity from an inode validated as a file.
    pub(super) const fn new(inode: InodeId) -> Self {
        Self { inode }
    }

    /// Returns the raw inode for on-disk and external boundary encoding.
    #[must_use]
    pub(crate) const fn inode(self) -> InodeId {
        self.inode
    }
}

/// Typed directory inode identity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DirectoryNodeId {
    /// Backing ext4 inode.
    inode: InodeId,
}

impl DirectoryNodeId {
    /// Root directory identity.
    pub const ROOT: Self = Self {
        inode: InodeId::ROOT,
    };

    /// Creates a typed directory identity from an inode validated as a directory.
    pub(super) const fn new(inode: InodeId) -> Self {
        Self { inode }
    }

    /// Returns the raw inode for on-disk and external boundary encoding.
    #[must_use]
    pub(crate) const fn inode(self) -> InodeId {
        self.inode
    }
}

/// Typed symbolic-link inode identity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SymlinkNodeId {
    /// Backing ext4 inode.
    inode: InodeId,
}

impl SymlinkNodeId {
    /// Creates a typed symbolic-link identity from an inode validated as a symlink.
    pub(super) const fn new(inode: InodeId) -> Self {
        Self { inode }
    }

    /// Returns the raw inode for on-disk and external boundary encoding.
    #[must_use]
    pub(crate) const fn inode(self) -> InodeId {
        self.inode
    }
}

/// Typed inode identity for any node kind supported by this domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeId {
    /// Regular file node.
    File(FileNodeId),
    /// Directory node.
    Directory(DirectoryNodeId),
    /// Symbolic link node.
    Symlink(SymlinkNodeId),
}

impl NodeId {
    /// Returns the raw inode for on-disk and external boundary encoding.
    #[must_use]
    pub const fn inode(&self) -> InodeId {
        match self {
            Self::File(file) => file.inode(),
            Self::Directory(directory) => directory.inode(),
            Self::Symlink(symlink) => symlink.inode(),
        }
    }
}

/// Complete live-inode metadata snapshot prepared from one coherent ext4 view.
///
/// Logical EOF, physical allocation and POSIX metadata describe one inode state.
/// This observation grants neither mutation nor publication authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NodeMetadataSnapshot {
    /// Identity and kind validated from the same inode as every remaining field.
    node: NodeId,
    /// Allocation incarnation, independent from the reusable inode number.
    generation: crate::disk_format::inode::InodeGeneration,
    /// Whether inode-owned names or contents are protected by fscrypt.
    encrypted: bool,
    /// Logical payload length, including holes and unwritten ranges.
    size: FileSize,
    /// Allocation charge including inode-owned metadata blocks.
    allocation_size: FileAllocationSize,
    /// Part of the charge that holds extended attributes outside the inode.
    attribute_allocation: FileAllocationSize,
    /// POSIX owner and permission state.
    security: Ext4Security,
    /// Complete ext4 timestamp set.
    times: Ext4Times,
    /// Nonzero live namespace link count.
    links_count: Ext4LinkCount,
    /// Payload mutation eligibility derived from the observed inode's protection flags.
    data_policy: NodeDataPolicy,
    /// Whether inode flags permit changing the inode's names, entries and attributes.
    namespace_changes: bool,
    /// Whether cached or mapped writes can be accepted before quota admission.
    cache_write_coverage: CacheWriteCoverage,
}

/// Allocation proof attached to the same inode snapshot as the published EOF.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CacheWriteCoverage {
    /// This volume has no internal quota accounting.
    Unmetered,
    /// Every visible file block has an initialized destination.
    Initialized,
    /// The inode-root summary cannot establish initialized coverage.
    Unproven,
}

/// Final live metadata or allocation retirement from one resolved mutation.
///
/// Publication is permitted only after the mutation's commit durability is established.
/// Retirement invalidates the previous allocation's identity even when consumers must retain
/// objects belonging to it until their own resource lifetimes end.
#[derive(Debug)]
pub enum NodeMetadataUpdate {
    /// Metadata and opaque attributes validated from the same staged live inode.
    Live {
        /// Inode observation from the staged record.
        metadata: NodeMetadataSnapshot,
        /// Public xattrs read from that record and its staged external block.
        xattrs: crate::XattrSet,
    },
    /// The allocation was freed and its inode number may be reused after publication.
    Retired {
        /// Inode whose previous allocation no longer exists.
        inode: InodeId,
    },
}

/// Inode-owned data protection, independent from a handle's granted security rights.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeDataPolicy {
    /// The supported inode profile permits payload mutation.
    Writable,
    /// Immutable, verified or unsupported payload mutation must not be accepted into a cache.
    ReadOnly,
}

impl NodeMetadataSnapshot {
    /// Observes one validated ext4 inode.
    pub(super) fn from_inode(
        inode: &Inode,
        quota_block_size: Option<BlockSize>,
        cluster_size: ClusterSize,
    ) -> Self {
        let node = match inode.kind() {
            InodeKind::File => NodeId::File(FileNodeId::new(inode.id())),
            InodeKind::Directory => NodeId::Directory(DirectoryNodeId::new(inode.id())),
            InodeKind::Symlink => NodeId::Symlink(SymlinkNodeId::new(inode.id())),
        };
        let cache_write_coverage = match quota_block_size {
            None => CacheWriteCoverage::Unmetered,
            Some(size)
                if inode.size().bytes() != 0
                    && inode.extent_root().is_ok_and(|root| {
                        crate::disk_format::extent::inode_root_covers_initialized(
                            root,
                            inode.size().bytes().div_ceil(u64::from(size.bytes())),
                        )
                        .unwrap_or(false)
                    }) =>
            {
                CacheWriteCoverage::Initialized
            }
            Some(_) => CacheWriteCoverage::Unproven,
        };
        Self {
            node,
            generation: inode.generation(),
            encrypted: inode.protection().is_encrypted(),
            size: inode.size(),
            allocation_size: inode.allocation_size(),
            attribute_allocation: FileAllocationSize::from_bytes(
                if inode.has_external_attributes() {
                    u64::from(cluster_size.bytes()).min(inode.allocation_size().bytes())
                } else {
                    0
                },
            ),
            security: inode.security(),
            times: inode.times(),
            links_count: inode.links_count(),
            data_policy: if inode.file_payload_mutation().is_ok() {
                NodeDataPolicy::Writable
            } else {
                NodeDataPolicy::ReadOnly
            },
            // Names, entries and attributes share the immutable and append-only exclusions.
            namespace_changes: inode.metadata_mutation().is_ok(),
            cache_write_coverage,
        }
    }

    /// Identity of the inode represented by this snapshot.
    #[must_use]
    pub const fn node(self) -> NodeId {
        self.node
    }

    /// Identifies the observed allocation incarnation of this inode number.
    #[must_use]
    pub const fn generation(self) -> crate::disk_format::inode::InodeGeneration {
        self.generation
    }

    /// Reports whether publishing plaintext filename metadata would bypass fscrypt.
    #[must_use]
    pub const fn is_encrypted(self) -> bool {
        self.encrypted
    }

    /// Whether the immutable and append-only flags allow removing this inode's names, or the
    /// entries of this directory. Access rights never override the flags.
    #[must_use]
    pub const fn permits_namespace_change(self) -> bool {
        self.namespace_changes
    }

    /// Payload eligibility from the same inode/epoch as the remaining metadata.
    #[must_use]
    pub const fn data_policy(self) -> NodeDataPolicy {
        self.data_policy
    }

    /// Allows an in-EOF cached write when its induced writeback cannot allocate charged storage.
    /// Clearing a file capability can itself rewrite a shared attribute block.
    #[must_use]
    pub fn permits_cached_write(self, xattrs: &crate::XattrSet) -> bool {
        self.data_policy == NodeDataPolicy::Writable
            && match self.cache_write_coverage {
                CacheWriteCoverage::Unmetered => true,
                CacheWriteCoverage::Initialized => !xattrs.entries().any(|(name, _)| {
                    name.namespace() == crate::XattrNamespace::Security
                        && name.local() == b"capability"
                }),
                CacheWriteCoverage::Unproven => false,
            }
    }

    /// Logical payload length in the observed inode.
    #[must_use]
    pub const fn size(self) -> FileSize {
        self.size
    }

    /// Physical allocation charged to the observed inode.
    #[must_use]
    pub const fn allocation_size(self) -> FileAllocationSize {
        self.allocation_size
    }

    /// Part of the allocation charge that stores extended attributes, not payload. Every inode
    /// that shares an attribute block is charged for it.
    #[must_use]
    pub const fn attribute_allocation(self) -> FileAllocationSize {
        self.attribute_allocation
    }

    /// POSIX security metadata from the observed inode.
    #[must_use]
    pub const fn security(self) -> Ext4Security {
        self.security
    }

    /// Complete timestamp set from the observed inode.
    #[must_use]
    pub const fn times(self) -> Ext4Times {
        self.times
    }

    /// Live link count from the observed inode.
    #[must_use]
    pub const fn links_count(self) -> Ext4LinkCount {
        self.links_count
    }
}

/// Typed identity of an inode that can own hard-link names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HardLinkNodeId {
    /// Regular file inode.
    File(FileNodeId),
    /// Symbolic-link inode.
    Symlink(SymlinkNodeId),
}

impl HardLinkNodeId {
    /// Returns the raw inode for volume-internal traversal and mutation.
    pub(super) const fn inode(self) -> InodeId {
        match self {
            Self::File(file) => file.inode(),
            Self::Symlink(symlink) => symlink.inode(),
        }
    }

    /// Returns the directory-entry kind used by every link to this inode.
    pub(super) const fn entry_kind(self) -> DirectoryEntryKind {
        match self {
            Self::File(_) => DirectoryEntryKind::File,
            Self::Symlink(_) => DirectoryEntryKind::Symlink,
        }
    }
}

impl TryFrom<NodeId> for HardLinkNodeId {
    type Error = Error;

    fn try_from(value: NodeId) -> Result<Self> {
        match value {
            NodeId::File(file) => Ok(Self::File(file)),
            NodeId::Symlink(symlink) => Ok(Self::Symlink(symlink)),
            NodeId::Directory(_) => Err(Error::WrongInodeKind),
        }
    }
}

impl From<HardLinkNodeId> for NodeId {
    fn from(value: HardLinkNodeId) -> Self {
        match value {
            HardLinkNodeId::File(file) => Self::File(file),
            HardLinkNodeId::Symlink(symlink) => Self::Symlink(symlink),
        }
    }
}

/// Typed node loaded from an inode.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum LoadedNode {
    /// Regular file node.
    File(FileNode),
    /// Directory node.
    Directory(DirectoryNode),
    /// Symbolic link node.
    Symlink(SymlinkNode),
}

impl LoadedNode {
    /// Wraps a parsed inode in the loaded node type selected by its inode kind.
    pub(super) fn from_inode(inode: Inode) -> Self {
        match inode.kind() {
            InodeKind::File => Self::File(FileNode { inode }),
            InodeKind::Directory => Self::Directory(DirectoryNode { inode }),
            InodeKind::Symlink => Self::Symlink(SymlinkNode { inode }),
        }
    }

    /// Returns this loaded node's typed identity.
    #[must_use]
    pub(super) const fn id(&self) -> NodeId {
        match self {
            Self::File(file) => NodeId::File(file.id()),
            Self::Directory(directory) => NodeId::Directory(directory.id()),
            Self::Symlink(symlink) => NodeId::Symlink(symlink.id()),
        }
    }
}

/// Typed regular file node.
#[derive(Debug, Eq, PartialEq)]
pub struct FileNode {
    /// Parsed inode backing this typed file node.
    inode: Inode,
}

impl FileNode {
    /// Admits one authenticated regular inode directly to the file stream path.
    /// # Errors
    /// Returns invalid inode when the selected identity does not denote this exact regular file.
    pub(super) fn from_file_inode(id: FileNodeId, inode: Inode) -> Result<Self> {
        if inode.id() != id.inode() || inode.kind() != InodeKind::File {
            return Err(Error::InvalidInode);
        }
        Ok(Self { inode })
    }

    /// Inode identifier backing this file node.
    #[must_use]
    pub const fn id(&self) -> FileNodeId {
        FileNodeId::new(self.inode.id())
    }

    /// File size in bytes.
    #[must_use]
    pub const fn size(&self) -> FileSize {
        self.inode.size()
    }

    /// Allocation charge parsed from the file inode.
    #[must_use]
    pub const fn allocation_size(&self) -> FileAllocationSize {
        self.inode.allocation_size()
    }

    /// POSIX security state parsed from the file inode.
    #[must_use]
    pub const fn security(&self) -> Ext4Security {
        self.inode.security()
    }

    /// ext4 timestamps parsed from the file inode.
    #[must_use]
    pub const fn times(&self) -> Ext4Times {
        self.inode.times()
    }

    /// Link count parsed from the file inode.
    #[must_use]
    pub const fn links_count(&self) -> Ext4LinkCount {
        self.inode.links_count()
    }

    /// Contents protection selected by file inode flags.
    #[must_use]
    pub(crate) const fn protection(&self) -> InodeProtection {
        self.inode.protection()
    }

    /// Returns the backing inode for volume-internal operations.
    pub(super) fn inode(&self) -> &Inode {
        &self.inode
    }
}

/// Typed directory node.
#[derive(Debug, Eq, PartialEq)]
pub struct DirectoryNode {
    /// Parsed inode backing this typed directory node.
    inode: Inode,
}

impl DirectoryNode {
    /// Inode identifier backing this directory node.
    #[must_use]
    pub const fn id(&self) -> DirectoryNodeId {
        DirectoryNodeId::new(self.inode.id())
    }

    /// Comparison selection interpreted with this filesystem's mounted encoding.
    #[must_use]
    pub const fn casefold(&self) -> crate::DirectoryCasefold {
        if self.inode.flags().has_casefold() {
            crate::DirectoryCasefold::Enabled
        } else {
            crate::DirectoryCasefold::Disabled
        }
    }

    /// POSIX security state parsed from the directory inode.
    #[must_use]
    pub const fn security(&self) -> Ext4Security {
        self.inode.security()
    }

    /// Directory payload size in bytes.
    #[must_use]
    pub const fn size(&self) -> FileSize {
        self.inode.size()
    }

    /// Allocation charge parsed from the directory inode.
    #[must_use]
    pub const fn allocation_size(&self) -> FileAllocationSize {
        self.inode.allocation_size()
    }

    /// ext4 timestamps parsed from the directory inode.
    #[must_use]
    pub const fn times(&self) -> Ext4Times {
        self.inode.times()
    }

    /// Link count parsed from the directory inode.
    #[must_use]
    pub const fn links_count(&self) -> Ext4LinkCount {
        self.inode.links_count()
    }

    /// Contents protection selected by directory inode flags.
    #[must_use]
    pub(crate) const fn protection(&self) -> InodeProtection {
        self.inode.protection()
    }

    /// Returns the backing inode for volume-internal operations.
    pub(super) fn inode(&self) -> &Inode {
        &self.inode
    }
}

/// Typed symbolic link node.
#[derive(Debug, Eq, PartialEq)]
pub struct SymlinkNode {
    /// Parsed inode backing this typed symlink node.
    inode: Inode,
}

impl SymlinkNode {
    /// Inode identifier backing this symbolic link node.
    #[must_use]
    pub const fn id(&self) -> SymlinkNodeId {
        SymlinkNodeId::new(self.inode.id())
    }

    /// Symlink payload size in bytes.
    #[must_use]
    pub const fn size(&self) -> FileSize {
        self.inode.size()
    }

    /// Allocation charge parsed from the symlink inode.
    #[must_use]
    pub const fn allocation_size(&self) -> FileAllocationSize {
        self.inode.allocation_size()
    }

    /// POSIX security state parsed from the symlink inode.
    #[must_use]
    pub const fn security(&self) -> Ext4Security {
        self.inode.security()
    }

    /// ext4 timestamps parsed from the symlink inode.
    #[must_use]
    pub const fn times(&self) -> Ext4Times {
        self.inode.times()
    }

    /// Link count parsed from the symlink inode.
    #[must_use]
    pub const fn links_count(&self) -> Ext4LinkCount {
        self.inode.links_count()
    }

    /// Returns the backing inode for volume-internal operations.
    pub(super) fn inode(&self) -> &Inode {
        &self.inode
    }
}

/// Directory child selected by a lookup through a typed parent directory.
#[derive(Debug, Eq, PartialEq)]
pub struct DirectoryChild {
    /// Parent directory containing the child.
    parent: DirectoryNodeId,
    /// Child name visible at the lookup boundary.
    name: Ext4Name,
    /// Typed child identity.
    node: NodeId,
}

impl DirectoryChild {
    /// Records a child resolved through its parent's namespace policy.
    pub(super) const fn new(parent: DirectoryNodeId, name: Ext4Name, node: NodeId) -> Self {
        Self { parent, name, node }
    }

    /// Parent directory containing the child.
    #[must_use]
    pub const fn parent(&self) -> DirectoryNodeId {
        self.parent
    }

    /// Child name visible at the lookup boundary.
    #[must_use]
    pub const fn name(&self) -> &Ext4Name {
        &self.name
    }

    /// Typed child identity.
    #[must_use]
    pub const fn node(&self) -> &NodeId {
        &self.node
    }

    /// Consumes this lookup result, transferring its parent, exact name and typed child identity.
    #[must_use]
    pub fn into_parts(self) -> (DirectoryNodeId, Ext4Name, NodeId) {
        (self.parent, self.name, self.node)
    }
}

/// Directory entry whose referenced inode kind has been validated.
#[derive(Debug, Eq, PartialEq)]
pub struct DirectoryEntry {
    /// Child name visible at the listing boundary.
    name: Ext4Name,
    /// Identity or metadata selected by the referenced inode's mode.
    target: DirectoryEntryTarget,
}

impl DirectoryEntry {
    /// Creates a listed entry after validating the referenced inode.
    pub(super) const fn new(name: Ext4Name, target: DirectoryEntryTarget) -> Self {
        Self { name, target }
    }

    /// Child name visible at the listing boundary.
    #[must_use]
    pub const fn name(&self) -> &Ext4Name {
        &self.name
    }

    /// Returns the validated target of this directory entry.
    #[must_use]
    pub const fn target(&self) -> DirectoryEntryTarget {
        self.target
    }
}

/// A directory scan can observe special inodes without admitting them to node operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectoryEntryTarget {
    /// Inode with a typed identity for filesystem node operations.
    Node(NodeId),
    /// Directory-visible metadata for a FIFO, socket, or device inode.
    Special(SpecialInode),
}

/// One namespace name that links a parent directory to a non-directory inode.
#[derive(Debug, Eq, PartialEq)]
pub struct HardLinkEntry {
    /// Directory containing the link name.
    parent: DirectoryNodeId,
    /// Exact ext4 name stored in the parent directory.
    name: Ext4Name,
}

impl HardLinkEntry {
    /// Transfers the visible name from a validated directory entry into the hard-link result.
    pub(super) fn from_directory_entry(parent: DirectoryNodeId, entry: DirectoryEntry) -> Self {
        Self {
            parent,
            name: entry.name,
        }
    }

    /// Parent directory containing this link.
    #[must_use]
    pub const fn parent(&self) -> DirectoryNodeId {
        self.parent
    }

    /// Exact ext4 link name.
    #[must_use]
    pub const fn name(&self) -> &Ext4Name {
        &self.name
    }
}

/// Complete, non-empty namespace link set for one non-directory inode.
#[derive(Debug, Eq, PartialEq)]
pub struct HardLinks {
    /// Every reachable link, with cardinality validated against the inode link count.
    entries: Vec<HardLinkEntry>,
}

impl HardLinks {
    /// Seals one complete link set after namespace traversal.
    /// # Errors
    ///
    /// Returns an error when the set is empty or its cardinality contradicts the inode link count.
    pub(super) fn try_from_entries(entries: Vec<HardLinkEntry>, expected: usize) -> Result<Self> {
        if entries.is_empty() || entries.len() != expected {
            return Err(Error::InvalidDirectoryEntry);
        }
        Ok(Self { entries })
    }

    /// Every namespace link in traversal order.
    #[must_use]
    pub fn entries(&self) -> &[HardLinkEntry] {
        &self.entries
    }
}

/// Result of a directory lookup.
#[derive(Debug, Eq, PartialEq)]
pub enum ChildLookup {
    /// The child name was found and its inode kind was validated.
    Found(DirectoryChild),
    /// The child name binds a FIFO, socket or device inode, which has no node identity.
    Special(SpecialInode),
    /// No child matched the requested name.
    NotFound,
}

/// The initialized physical allocation and logical EOF of one unprotected regular file.
///
/// This physical initialization observation is valid only in its issuing mount while a fixed-map
/// owner excludes independent allocation, EOF, protection and persistence changes. Unwritten
/// extent flags cannot reconstruct it. A provisional mutation result requires home checkpoint
/// before publication to a physical-I/O owner; releasing mapping exclusion ends its use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContiguousFileStorage {
    /// Session replacement invalidates the observation even if inode and physical addresses recur.
    pub(super) mount: super::session::MountIdentity,
    /// Inode identity and generation whose excluded physical mapping establishes this byte fact.
    pub(super) inode: InodeId,
    /// Allocation retirement and inode reuse invalidate this observation.
    pub(super) generation: crate::InodeGeneration,
    /// Physical byte address corresponding to file offset zero.
    pub(super) physical: crate::ByteOffset,
    /// Fully initialized physical prefix, including retained allocation beyond EOF.
    pub(super) initialized_length: crate::FileSize,
    /// Visible logical EOF, bounded by the independently validated initialized prefix.
    pub(super) logical_size: crate::FileSize,
}

impl ContiguousFileStorage {
    /// Returns the physical byte address corresponding to file offset zero.
    #[must_use]
    pub const fn physical(self) -> crate::ByteOffset {
        self.physical
    }
    /// Returns the initialized physical prefix independently of the visible logical EOF.
    #[must_use]
    pub const fn initialized_length(self) -> crate::FileSize {
        self.initialized_length
    }

    /// Returns the logical EOF recorded by the same inode observation.
    #[must_use]
    pub const fn logical_size(self) -> crate::FileSize {
        self.logical_size
    }
}

/// One block-aligned payload allocation run observed in an immutable epoch.
/// Inode-table, xattr, extent-index and fs-verity metadata are excluded. Unwritten payload
/// has a physical location even though ordinary reads return zeros.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataAllocationRun {
    /// Inclusive file coordinate supplied to the allocation query.
    pub(super) start: crate::FileOffset,
    /// Exclusive file coordinate; preallocation may extend beyond logical EOF.
    pub(super) end: crate::FileOffset,
    /// Physical payload address, or a genuinely unallocated logical range.
    pub(super) physical: Option<crate::ByteOffset>,
}
impl DataAllocationRun {
    /// Inclusive file coordinate, distinct from the volume address.
    #[must_use]
    pub const fn start(self) -> crate::FileOffset {
        self.start
    }
    /// Exclusive file coordinate bounded by the visible payload allocation span.
    #[must_use]
    pub const fn end(self) -> crate::FileOffset {
        self.end
    }
    /// Physical address corresponding to `start`; absence denotes a sparse hole.
    #[must_use]
    pub const fn physical(self) -> Option<crate::ByteOffset> {
        self.physical
    }
}
