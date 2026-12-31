//! Completion-driven reads with current metadata and revalidated inode dependencies.

use crate::disk::storage::OperationDevice;
use crate::disk_format::acl::Ext4Access;
use crate::disk_format::inode::{Ext4Security, Ext4Timestamp, FileOffset, InodeId, ReadBytes};
use crate::disk_format::name::Ext4Name;
use crate::disk_format::xattr::{XattrName, XattrSet, XattrValue};
use crate::error::{Error, Result};
use crate::protection::crypto::CryptographicOperation;
use crate::volume::directory::ScannedDirectoryEntry;
use crate::volume::directory_read::DirectoryReader;
use crate::volume::node::{
    ChildLookup, DirectoryNode, DirectoryNodeId, FileNode, FileNodeId, HardLinkNodeId, HardLinks,
    LoadedNode, NodeId, SymlinkNode, SymlinkNodeId,
};
use crate::volume::session::{MountIdentity, MountedProfile, ReadObservations};
use crate::volume::view::EpochReadView;
use alloc::vec::Vec;

use super::transaction::{MutationResolution, MutationResolvePass};
use crate::disk::storage::{StorageTarget, StorageTranscript, TransferGroup, TransferPeer};

/// One consuming transition of a committed-epoch read operation.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "owned transcripts and read provenance travel by value across I/O suspension without adding a heap allocation to each completion"
)]
pub enum ReadTransition<T> {
    /// Submit one owned lower request and suspend only this operation.
    SubmitLower {
        /// Request moved into the lower completion envelope.
        request: crate::StorageRequest,
        /// Read transcript resumed only by the matching completion.
        suspended: EpochReadOperation,
    },
    /// Read operation terminated with a value or normal domain error.
    Complete(Result<T>),
}

/// Administrative fields observed together, without fetching extended attribute blocks.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct InodeAttributes {
    /// Raw i_flags preserves bits unknown to the observer.
    pub flags: u32,
    /// Allocation generation, independent of the current journal sequence.
    pub generation: crate::InodeGeneration,
    /// Zero is a real project ID and is distinct from an absent project feature.
    pub project_id: Option<crate::Ext4ProjectId>,
}
impl InodeAttributes {
    /// Derives inheritance from the same flags used to report the directory attributes.
    pub fn project(self) -> Option<crate::ProjectAttributes> {
        self.project_id.map(|id| crate::ProjectAttributes {
            id,
            inherit: crate::disk_format::inode::InodeFlags::from_u32(self.flags).inherits_project(),
        })
    }
}

/// Coherent fields and public attributes decoded from one live inode record.
#[derive(Debug)]
pub struct NodeObservation {
    /// Includes allocation identity and the mode against which to validate the ACL.
    metadata: super::NodeMetadataSnapshot,
    /// Resolved before releasing the record, including external values.
    xattrs: XattrSet,
}

impl NodeObservation {
    /// Decodes the ACL only when requested, after the caller's EA and overlay checks.
    /// # Errors
    /// Rejects malformed ACLs, ACLs on symlinks and disagreement with the observed mode.
    pub fn access(&self) -> Result<Ext4Access> {
        let acl = crate::disk_format::acl::AclKind::Access.read(&self.xattrs)?;
        if matches!(self.metadata.node(), NodeId::Symlink(_)) && acl.is_some() {
            return Err(Error::InvalidAcl);
        }
        Ext4Access::new(self.metadata.security(), acl)
    }

    /// Borrows the coherent pair without separating the ACL from its inode.
    #[must_use]
    pub const fn parts(&self) -> (super::NodeMetadataSnapshot, &XattrSet) {
        (self.metadata, &self.xattrs)
    }

    /// Releases the observation once no further policy checks are needed.
    #[must_use]
    pub fn into_parts(self) -> (super::NodeMetadataSnapshot, XattrSet) {
        (self.metadata, self.xattrs)
    }
}

/// A name lookup authenticates the inode before it knows whether a caller needs
/// attributes. An absent attribute probe can hand the entire set on to authorization.
#[derive(Debug)]
pub(super) struct LookupInode {
    /// Fixed fields from the same record as the attributes.
    pub(super) metadata: super::NodeMetadataSnapshot,
    /// Attribute storage is opened only if a caller requests it.
    attributes: LookupAttributes,
}

/// Owned before or after the first attribute probe.
#[derive(Debug)]
enum LookupAttributes {
    /// The authenticated inode may still refer to external attribute storage.
    Record(super::inode_record::LiveInodeRecord),
    /// No value has been moved out of this set.
    Complete(XattrSet),
}

impl EpochReadView<'_, '_> {
    /// Projects the selected child while its inode and dependency are still in this pass.
    pub(super) fn select_child(
        &mut self,
        record: super::inode_record::LiveInodeRecord,
        inode: &crate::disk_format::inode::Inode,
    ) -> NodeId {
        let metadata = self.snapshot(inode);
        self.lookup = Some(LookupInode {
            metadata,
            attributes: LookupAttributes::Record(record),
        });
        metadata.node()
    }

    /// Cache write coverage depends on the mounted quota policy.
    pub(super) fn snapshot(
        &self,
        inode: &crate::disk_format::inode::Inode,
    ) -> super::NodeMetadataSnapshot {
        super::NodeMetadataSnapshot::from_inode(
            inode,
            self.superblock
                .has_internal_quotas()
                .then_some(self.superblock.block_size()),
        )
    }

    /// A hit has already passed checksum and namespace validation and recorded
    /// the resource version. Consumption transfers the record without cloning it.
    /// # Errors
    /// External attributes can still suspend this pass or fail validation.
    fn take_lookup(&mut self, inode: InodeId) -> Result<Option<NodeObservation>> {
        let Some(found) = self
            .lookup
            .take_if(|entry| entry.metadata.node().inode() == inode)
        else {
            return Ok(None);
        };
        let xattrs = match found.attributes {
            LookupAttributes::Record(record) => {
                self.read_inode_xattrs_from_live(&record)?.into_public()
            }
            LookupAttributes::Complete(set) => set,
        };
        Ok(Some(NodeObservation {
            metadata: found.metadata,
            xattrs,
        }))
    }

    /// Linked and retained paths establish liveness independently before this decode.
    /// # Errors
    /// Rejects stale node kinds and invalid or unreadable attribute storage.
    fn observe_record(
        &mut self,
        node: NodeId,
        record: &super::inode_record::LiveInodeRecord,
        inode: crate::disk_format::inode::Inode,
    ) -> Result<NodeObservation> {
        let metadata = self.snapshot(&inode);
        drop(inode);
        if metadata.node() != node {
            return Err(Error::WrongInodeKind);
        }
        let xattrs = self.read_inode_xattrs_from_live(record)?.into_public();
        Ok(NodeObservation { metadata, xattrs })
    }
}

/// Read surface shared by committed read passes and mutation resolve passes.
///
/// These are the two concrete restart-local contexts that may inspect committed state. Neither
/// implementation can survive suspension: all storage and continuation ownership remains in its
/// enclosing operation.
pub trait CommittedReadPass {
    /// Captures a committed named node's mount and allocation incarnation for later retain.
    /// The subsequent retain may use a different current name of the same allocation.
    /// # Errors
    /// Rejects a missing or special child and propagates lookup, inode or stale-view failure.
    fn open_retained_link_identity(
        &mut self,
        parent: DirectoryNodeId,
        name: &Ext4Name,
    ) -> Result<crate::RetainedLinkIdentity>;

    /// Keeps inode fields and attributes paired for consumers that also need the access ACL.
    /// # Errors
    /// Rejects non-namespace inodes, mismatched node kinds and malformed or unreadable attributes.
    fn observe_node(&mut self, node: NodeId) -> Result<NodeObservation>;

    /// Loads validated inode ownership, mode and the complete access ACL.
    /// # Errors
    /// Returns storage, ACL decoding or inode/ACL disagreement failures.
    fn load_access(&mut self, node: NodeId) -> Result<Ext4Access> {
        self.observe_node(node)?.access()
    }
    /// Computes child access from the directory's default ACL and requested inode fields.
    /// # Errors
    /// Returns storage, default ACL or allocation failures.
    fn child_access(
        &mut self,
        parent: DirectoryNodeId,
        security: Ext4Security,
    ) -> Result<Ext4Access>;

    /// Reads complete inode metadata from the pass's coherent ext4 view.
    /// # Errors
    /// Returns an inode-kind mismatch, storage failure or malformed inode.
    fn load_node_metadata(&mut self, node: NodeId) -> Result<super::NodeMetadataSnapshot> {
        let snapshot = self.load_inode_metadata(node.inode())?;
        if snapshot.node() != node {
            return Err(Error::WrongInodeKind);
        }
        Ok(snapshot)
    }

    /// Loads a regular file by validated identity.
    /// # Errors
    ///
    /// Returns an error when the inode cannot be read or does not describe the requested file.
    fn load_file(&mut self, id: FileNodeId) -> Result<FileNode>;
    /// Loads a directory by validated identity.
    /// # Errors
    ///
    /// Returns an error when the inode cannot be read or does not describe a directory.
    fn load_directory(&mut self, id: DirectoryNodeId) -> Result<DirectoryNode>;
    /// Loads a symbolic link by validated identity.
    /// # Errors
    ///
    /// Returns an error when the inode cannot be read or does not describe a symbolic link.
    fn load_symlink(&mut self, id: SymlinkNodeId) -> Result<SymlinkNode>;
    /// Reads complete metadata of one namespace inode whose node kind is not yet known.
    /// # Errors
    ///
    /// Returns an error when the inode is not a live namespace inode or cannot be loaded.
    fn load_inode_metadata(&mut self, inode: InodeId) -> Result<super::NodeMetadataSnapshot>;
    /// Reads the public xattr set of a typed node.
    /// # Errors
    ///
    /// Propagates failures reading or validating the inode and its inline, block or
    /// value-inode storage, or allocating the result.
    fn read_xattrs(&mut self, node: NodeId) -> Result<XattrSet>;
    /// Returns an owned value for the selected public name, or `None` if absent.
    /// # Errors
    ///
    /// Propagates attribute read, validation and result storage failures.
    fn read_xattr(&mut self, node: NodeId, name: &XattrName) -> Result<Option<XattrValue>>;
    /// Reads at most the caller's buffer length, stopping at the end of file.
    /// # Errors
    ///
    /// Returns an error when the range, extent mapping, encryption, verity proof, or storage read
    /// cannot be completed.
    fn read_file(
        &mut self,
        file: FileNodeId,
        offset: FileOffset,
        out: &mut [u8],
    ) -> Result<ReadBytes>;
    /// Reads one symbolic-link target into an owned byte vector.
    /// # Errors
    ///
    /// Returns an error when the target is malformed, cannot be read, or cannot be allocated.
    fn read_symlink(&mut self, symlink: SymlinkNodeId) -> Result<Vec<u8>>;
    /// Advances one entry in an owned directory reader; suspension retains its progress.
    /// # Errors
    ///
    /// Rejects a conflicting reader binding, invalid directory records or targets and
    /// unprojectable names. Traversal, storage and allocation can also fail.
    fn next_directory_entry(
        &mut self,
        reader: &mut DirectoryReader,
    ) -> Result<Option<ScannedDirectoryEntry>>;
    /// Enumerates every reachable hard link to a non-directory inode.
    /// # Errors
    ///
    /// Rejects a stale target, repeated directory or a scan inconsistent with the target's
    /// link count. Directory reads, name projection and result allocation can also fail.
    fn read_hard_links(&mut self, target: HardLinkNodeId) -> Result<HardLinks>;
    /// Looks up a child with the directory's ext4 name semantics, including casefold.
    /// # Errors
    ///
    /// Propagates directory, name encoding, encryption context and child validation failures.
    fn lookup_child(&mut self, parent: DirectoryNodeId, name: &Ext4Name) -> Result<ChildLookup>;
}

/// Ephemeral synchronous read pass reconstructed from one operation transcript and epoch.
///
/// The pass may be borrowed only while one concrete event is being advanced. It cannot be stored
/// in a completion context, and an incomplete storage access returns
/// [`Error::OperationSuspended`] so the owning [`EpochReadOperation`] can move the resulting owned
/// request into lower-I/O ownership.
pub struct EpochReadPass<'pass, 'storage, 'epoch> {
    /// Quota queries require a view that did not skip pending replay at mount.
    quota_visibility: super::quota::QuotaVisibility,
    /// Internal committed-epoch view used only for this restartable pass.
    view: &'pass mut EpochReadView<'storage, 'epoch>,
    /// Mutable provider objects owned by the enclosing top-level operation.
    crypto: &'pass mut dyn CryptographicOperation,
}

impl core::fmt::Debug for EpochReadPass<'_, '_, '_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("EpochReadPass")
            .finish_non_exhaustive()
    }
}

impl EpochReadPass<'_, '_, '_> {
    /// Lets the next reads of this pass prepare transfers that travel with the one it already
    /// waits for. Returns false when the pass waits for none or no further transfer fits.
    ///
    /// A prepared transfer that fails also fails the operation, so read ahead only in ranges
    /// the operation requires. Results obtained after a suspension belong to a discarded pass;
    /// the caller must still end the pass with [`Error::OperationSuspended`].
    pub fn admit_read_ahead(&mut self) -> bool {
        self.view.device.admit_read_ahead()
    }

    /// Reads from an owner-confirmed retained file without opening a namespace identity.
    /// # Errors
    /// Rejects a foreign or obsolete owner or propagates tracker, inode, or storage failures.
    pub fn read_retained_file(
        &mut self,
        file: &crate::RetainedNode,
        offset: FileOffset,
        out: &mut [u8],
    ) -> Result<ReadBytes> {
        file.read(self.view, offset, out, self.crypto)
    }

    /// Reads the linked inode in this epoch, including project identity only where declared.
    ///
    /// # Errors
    /// Propagates inode reads and rejects metadata-owned or stale inode identities.
    pub fn inode_attributes(&mut self, node: NodeId) -> Result<InodeAttributes> {
        self.view.superblock.require_namespace_inode(node.inode())?;
        let (raw, inode) = self
            .view
            .read_raw_inode_record(node.inode())?
            .into_parsed_live()?;
        let generation = inode.generation();
        let flags = inode.flags().as_u32();
        if LoadedNode::from_inode(inode).id() != node {
            return Err(Error::WrongInodeKind);
        }
        let project_id = if self.view.superblock.has_projects() {
            Some(raw.project_attributes()?.id)
        } else {
            None
        };
        Ok(InodeAttributes {
            flags,
            generation,
            project_id,
        })
    }
    /// Observes a committed quota record, if the accounting domain and subject exist.
    ///
    /// # Errors
    /// Returns a recovery or corruption failure when the view cannot supply authoritative
    /// accounting. An absent record is returned only for an absent tree or radix route.
    pub fn quota_record(
        &mut self,
        subject: crate::QuotaSubject,
    ) -> Result<Option<crate::QuotaRecord>> {
        if self.view.superblock.quota_inode(subject.kind()).is_none() {
            return Ok(None);
        }
        self.quota_visibility.require_current()?;
        self.view.quota_record(subject)
    }

    /// Observes the grace intervals for one enabled quota domain.
    ///
    /// # Errors
    /// A skipped journal or malformed quota info header prevents observation of current intervals.
    pub fn quota_grace(&mut self, kind: crate::QuotaKind) -> Result<Option<crate::QuotaGrace>> {
        if self.view.superblock.quota_inode(kind).is_none() {
            return Ok(None);
        }
        self.quota_visibility.require_current()?;
        self.view.quota_grace(kind)
    }

    /// Finds the first on-disk record of the same domain at or above an inclusive subject.
    ///
    /// # Errors
    /// Skipped recovery or a corrupt route prevents observation of current accounting.
    pub fn next_quota(
        &mut self,
        minimum: crate::QuotaSubject,
    ) -> Result<Option<(crate::QuotaSubject, crate::QuotaRecord)>> {
        if self.view.superblock.quota_inode(minimum.kind()).is_none() {
            return Ok(None);
        }
        self.quota_visibility.require_current()?;
        self.view.next_quota(minimum)
    }

    /// Reads allocation bits from one committed view, including filesystem metadata. Bit zero
    /// names `start`, relative to [`super::VolumeGeometry::allocation_start`]. Padding is zero. Only a
    /// successful result makes the scratch output usable; suspension/failure may overwrite it.
    /// # Errors
    /// Returns invalid range, bitmap/descriptor checksum, allocation or lower-storage failures.
    pub fn read_cluster_bitmap(
        &mut self,
        start: crate::ClusterAddress,
        output: &mut [u8],
    ) -> Result<crate::ClusterCount> {
        self.view.read_cluster_bitmap(start, output)
    }

    /// Observes a fully initialized, plain, contiguous regular-file payload in this epoch.
    /// This observation grants no allocation exclusion or direct-I/O authority.
    /// # Errors
    /// Rejects absent or unsuitable allocation, protected or data-journaled files and a
    /// `security.capability` xattr. Inode, xattr and mapping reads can also fail.
    pub fn contiguous_file_storage(
        &mut self,
        file: FileNodeId,
    ) -> Result<super::node::ContiguousFileStorage> {
        self.view.contiguous_file_storage(file)
    }

    /// Observes the payload allocation beginning at one block-aligned file coordinate.
    /// No result means resident data or the end of the visible allocation span. This grants no
    /// raw-I/O or mutation authority; the result belongs to the pass's immutable epoch.
    /// # Errors
    /// Returns invalid identity/range, malformed extent/checksum, allocation, or storage failures.
    pub fn node_data_allocation(
        &mut self,
        node: NodeId,
        offset: FileOffset,
    ) -> Result<Option<super::node::DataAllocationRun>> {
        self.view.node_data_allocation(node, offset)
    }

    /// Looks up the exact displaced allocation without requiring a live directory link.
    /// # Errors
    /// Returns stale owner, invalid orphan metadata or attribute storage failures.
    pub fn observe_retained(&mut self, owner: &crate::RetainedNode) -> Result<NodeObservation> {
        let record = owner.load(self.view)?;
        self.view
            .observe_record(owner.node(), &record, record.parse()?)
    }

    /// Observes sparse allocation without reopening a removed name.
    /// # Errors
    /// Returns a stale owner, invalid extent, unaligned offset or storage failure.
    pub fn retained_data_allocation(
        &mut self,
        file: &crate::RetainedNode,
        offset: FileOffset,
    ) -> Result<Option<super::node::DataAllocationRun>> {
        let inode = file.load(self.view)?.parse()?;
        self.view.stream_data_allocation(&inode, offset)
    }
}

/// Committed reads borrow the same data path. Mutation resolution also records
/// directory relations for intent revalidation before any writes.
pub(super) trait ReadSource<'storage, 'epoch> {
    /// Borrow the epoch and its crypto provider for one synchronous projection.
    fn parts(
        &mut self,
    ) -> (
        &mut EpochReadView<'storage, 'epoch>,
        &mut dyn CryptographicOperation,
    );
    /// Register the directory before accepting a namespace-dependent result.
    /// # Errors
    /// Dependency recording can exhaust memory before the directory is read.
    fn observe_directory(&mut self, directory: DirectoryNodeId) -> Result<()>;
}

impl<'storage, 'epoch> ReadSource<'storage, 'epoch> for EpochReadPass<'_, 'storage, 'epoch> {
    fn parts(
        &mut self,
    ) -> (
        &mut EpochReadView<'storage, 'epoch>,
        &mut dyn CryptographicOperation,
    ) {
        (self.view, self.crypto)
    }
    fn observe_directory(&mut self, _directory: DirectoryNodeId) -> Result<()> {
        // The observing view records the inode version directly at read time.
        Ok(())
    }
}

impl<'storage, 'epoch, Pass: ReadSource<'storage, 'epoch>> CommittedReadPass for Pass {
    fn open_retained_link_identity(
        &mut self,
        parent: DirectoryNodeId,
        name: &Ext4Name,
    ) -> Result<crate::RetainedLinkIdentity> {
        let child = match self.lookup_child(parent, name)? {
            ChildLookup::Found(child) => child,
            ChildLookup::NotFound => return Err(Error::DirectoryEntryNotFound),
            ChildLookup::Special(_) => return Err(Error::WrongInodeKind),
        };
        let node = *child.node();
        let view = self.parts().0;
        view.superblock.require_namespace_inode(node.inode())?;
        let metadata = view.load_inode_metadata(node.inode())?;
        let generation = metadata.generation();
        if metadata.node() != node {
            return Err(Error::InvalidInode);
        }
        let mount = view.published_epoch().ok_or(Error::StaleReadContext)?.mount;
        Ok(crate::RetainedLinkIdentity::new(mount, node, generation))
    }

    fn observe_node(&mut self, node: NodeId) -> Result<NodeObservation> {
        let view = self.parts().0;
        view.superblock.require_namespace_inode(node.inode())?;
        if let Some(observed) = view.take_lookup(node.inode())? {
            if observed.metadata.node() != node {
                return Err(Error::WrongInodeKind);
            }
            return Ok(observed);
        }
        let (record, inode) = view
            .read_raw_inode_record(node.inode())?
            .into_parsed_live()?;
        view.observe_record(node, &record, inode)
    }
    fn child_access(
        &mut self,
        parent: DirectoryNodeId,
        security: Ext4Security,
    ) -> Result<Ext4Access> {
        self.parts().0.child_access(parent, security)
    }

    fn load_file(&mut self, id: FileNodeId) -> Result<FileNode> {
        self.parts().0.load_file(id)
    }

    fn load_directory(&mut self, id: DirectoryNodeId) -> Result<DirectoryNode> {
        self.observe_directory(id)?;
        self.parts().0.load_directory(id)
    }

    fn load_symlink(&mut self, id: SymlinkNodeId) -> Result<SymlinkNode> {
        self.parts().0.load_symlink(id)
    }

    fn load_inode_metadata(&mut self, inode: InodeId) -> Result<super::NodeMetadataSnapshot> {
        self.parts().0.load_inode_metadata(inode)
    }

    fn read_xattrs(&mut self, node: NodeId) -> Result<XattrSet> {
        self.parts().0.read_inode_xattrs(node.inode())
    }

    fn read_xattr(&mut self, node: NodeId, name: &XattrName) -> Result<Option<XattrValue>> {
        let view = self.parts().0;
        if let Some(mut observed) = view.take_lookup(node.inode())? {
            let value = observed.xattrs.remove(name)?;
            if value.is_none() {
                view.lookup = Some(LookupInode {
                    metadata: observed.metadata,
                    attributes: LookupAttributes::Complete(observed.xattrs),
                });
            }
            return Ok(value);
        }
        view.read_inode_xattrs(node.inode())?.remove(name)
    }

    fn read_file(
        &mut self,
        file: FileNodeId,
        offset: FileOffset,
        out: &mut [u8],
    ) -> Result<ReadBytes> {
        let file = self.parts().0.load_file(file)?;
        let (view, crypto) = self.parts();
        view.read_file(&file, offset, out, crypto)
    }

    fn read_symlink(&mut self, symlink: SymlinkNodeId) -> Result<Vec<u8>> {
        let symlink = self.parts().0.load_symlink(symlink)?;
        self.parts().0.read_symlink(&symlink)
    }

    fn next_directory_entry(
        &mut self,
        reader: &mut DirectoryReader,
    ) -> Result<Option<ScannedDirectoryEntry>> {
        self.observe_directory(reader.directory())?;
        let (view, crypto) = self.parts();
        view.next_directory_entry(reader, crypto)
    }

    fn read_hard_links(&mut self, target: HardLinkNodeId) -> Result<HardLinks> {
        let (view, crypto) = self.parts();
        let links = view.read_hard_links(target, crypto)?;
        for link in links.entries() {
            self.observe_directory(link.parent())?;
        }
        Ok(links)
    }

    fn lookup_child(&mut self, parent: DirectoryNodeId, name: &Ext4Name) -> Result<ChildLookup> {
        self.observe_directory(parent)?;
        let parent = self.parts().0.load_directory(parent)?;
        let (view, crypto) = self.parts();
        view.lookup_child(&parent, name, crypto)
    }
}

/// Operation-owned transcript and dependency versions for one logical read.
///
/// Each pass requires a current coordinator context. A changed inode or key dependency terminates
/// the operation with [`Error::ReadConflict`] before interpreting a lower completion; a new read
/// requires fresh admission. Unrelated publications preserve owned buffers across suspension.
#[derive(Debug)]
pub struct EpochReadOperation {
    /// Mount session that owns every retained read buffer.
    mount: MountIdentity,
    /// Completed and in-flight reads for the filesystem device.
    pub(super) filesystem: StorageTranscript,
    /// Inode and key versions establishing the interpretation of retained storage bytes.
    observed: ReadObservations,
    /// Provenance against which this reader last retired raw whole-block metadata.
    metadata_stamp: Option<super::CacheReadStamp>,
}

/// Accompanies the read that [`ReadTransition::SubmitLower`] returned with the transfers its
/// pass prepared ahead. The operation resumes only with that first read's completion.
impl TransferGroup for EpochReadOperation {
    fn reserve_peers(&mut self, sector_bytes: u32) -> usize {
        self.filesystem.reserve_peers(sector_bytes)
    }

    fn issue_peer(&mut self, sector_bytes: u32) -> Option<(TransferPeer, crate::StorageRequest)> {
        self.filesystem.issue_peer(sector_bytes)
    }

    fn join_peer(&mut self, peer: TransferPeer, completion: crate::StorageCompletion) {
        self.filesystem.join_peer(peer, completion);
    }

    fn peers_returned(&self) -> bool {
        self.filesystem.peers_returned()
    }
}

impl EpochReadOperation {
    /// Opens an entry projection with the dependencies of the traversal that identified it.
    fn entry(profile: &MountedProfile, observed: ReadObservations) -> Self {
        Self {
            mount: profile.mount,
            filesystem: StorageTranscript::new(
                StorageTarget::Filesystem,
                profile.filesystem_length(),
            ),
            observed,
            metadata_stamp: None,
        }
    }
    /// Creates an empty read transcript for one mounted filesystem device.
    #[must_use]
    pub fn new(profile: &MountedProfile) -> Self {
        Self::entry(profile, ReadObservations::new())
    }

    /// A projection inherits only the observations needed to interpret this entry.
    /// # Errors
    /// Rejects a foreign mount or unobserved entry. Copying the dependency subset can fail.
    pub(super) fn project(
        &self,
        profile: &MountedProfile,
        directory: DirectoryNodeId,
        node: NodeId,
    ) -> Result<Self> {
        if profile.mount != self.mount {
            return Err(Error::ReadConflict);
        }
        Ok(Self::entry(profile, self.observed.entry(directory, node)?))
    }

    /// A new page drops observations of consumed entries before revalidation. A
    /// resumed lower read still depends on every unfinished projection.
    /// # Errors
    /// Cancellation, failed required reads or changed dependencies invalidate this continuation.
    pub(super) fn resume(
        &mut self,
        event: super::StorageEvent,
        context: &super::CommittedReadContext<'_>,
        page: Option<DirectoryNodeId>,
    ) -> Result<()> {
        if self.mount != context.cache.epoch().mount {
            return Err(Error::ReadConflict);
        }
        if let (super::StorageEvent::Admitted, Some(directory)) = (&event, page) {
            self.observed.retain_directory(directory);
        }
        event.accept(&mut self.filesystem)?;
        let stamp = context.cache.stamp();
        if self.metadata_stamp != Some(stamp) {
            // The coordinator admits only its current mount and sequence. Resource
            // publication (including key changes) always advances that sequence.
            // Forked entry projections start without a stamp and must validate once.
            if !context.versions.revalidate_read(&self.observed) {
                return Err(Error::ReadConflict);
            }
            let epoch = context.cache.epoch();
            self.filesystem
                .refresh_metadata(stamp, |admitted, offset, length| {
                    epoch.preserves(admitted, offset, length)
                });
            self.metadata_stamp = Some(stamp);
        }
        Ok(())
    }

    /// Lend the current overlay and record all dependencies of this step.
    pub(super) fn view<'step>(
        &'step mut self,
        context: &'step mut super::CommittedReadContext<'_>,
    ) -> EpochReadView<'step, 'step> {
        let epoch = context.cache.epoch();
        let device = OperationDevice::with_overlay(
            &mut self.filesystem,
            epoch,
            Some(context.cache.reborrow().into_block_access()),
        );
        EpochReadView::observing(device, epoch, context.versions, &mut self.observed)
    }

    /// Runs one arbitrary restartable read pass after consuming the supplied concrete event.
    ///
    /// The closure is invoked at most once for this event and receives only an ephemeral pass. A
    /// lower-storage miss suspends the owning operation by value; unrelated operations are never
    /// probed. A read conflict consumes the operation and cannot resume its transcript.
    #[must_use]
    pub fn run<T>(
        mut self,
        event: super::StorageEvent,
        context: super::CommittedReadContext<'_>,
        crypto: &mut dyn CryptographicOperation,
        resolve: impl FnOnce(&mut EpochReadPass<'_, '_, '_>) -> Result<T>,
    ) -> ReadTransition<T> {
        let mut context = context;
        if let Err(error) = self.resume(event, &context, None) {
            return ReadTransition::Complete(Err(error));
        }
        let result = {
            let quota_visibility = context.cache.epoch().quota_visibility;
            let mut view = self.view(&mut context);
            let mut pass = EpochReadPass {
                quota_visibility,
                view: &mut view,
                crypto,
            };
            resolve(&mut pass)
        };
        match result {
            Err(Error::OperationSuspended) => match self.filesystem.take_pending_request() {
                Ok(request) => ReadTransition::SubmitLower {
                    request,
                    suspended: self,
                },
                Err(error) => ReadTransition::Complete(Err(error)),
            },
            result => ReadTransition::Complete(result),
        }
    }
}

/// Owned mutation resolver after its event has been integrated and before one synchronous pass.
#[derive(Debug)]
pub struct MutationResolveReady(MutationResolveOperation);

/// Owned mutation resolver suspended only on concrete storage completions.
///
/// Every pass stages from the beginning against the epoch current at that time, while completed
/// reads stay usable across epochs. Metadata blocks survive unless a later epoch replaced them,
/// and payload reads survive while the inodes that located them are unchanged. A resolver that
/// waits for storage therefore finishes even when unrelated mutations keep advancing the epoch.
#[derive(Debug)]
pub struct MutationResolveOperation {
    /// Epoch of the latest pass; a native open additionally requires it to stay the same.
    epoch: Option<super::EpochSequence>,
    /// Mount session that owns every retained read buffer.
    mount: MountIdentity,
    /// Operation-owned filesystem transcript.
    filesystem: StorageTranscript,
    /// Inodes and keys that locate the retained payload reads.
    dependencies: Vec<super::MutationResource>,
}

/// Terminal or lower-submit transition after one mutation resolve pass.
#[derive(Debug)]
pub enum MutationResolveTransition {
    /// Submit the pass's sole owned read and suspend all resolver state by value.
    SubmitLower {
        /// Request moved into the lower completion envelope.
        request: crate::StorageRequest,
        /// Resolver resumed only by the matching completion.
        suspended: MutationResolveOperation,
    },
    /// Resolution terminated before any lower write was issued.
    Complete(Result<MutationResolution>),
}

impl MutationResolveOperation {
    /// Creates an empty mutation read transcript.
    #[must_use]
    pub fn new(profile: &MountedProfile) -> Self {
        Self {
            mount: profile.mount,
            epoch: None,
            filesystem: StorageTranscript::new(
                StorageTarget::Filesystem,
                profile.filesystem_length(),
            ),
            dependencies: Vec::new(),
        }
    }

    /// Integrates admission or one matching read completion.
    /// # Errors
    ///
    /// Returns an error for a failed required read or a short, duplicate, or mismatched completion.
    pub fn accept(mut self, event: super::StorageEvent) -> Result<MutationResolveReady> {
        event.accept(&mut self.filesystem)?;
        Ok(MutationResolveReady(self))
    }
}

impl MutationResolveReady {
    /// Carries completed reads into the pass epoch. Reads that no longer describe it are dropped
    /// and issued again by the pass.
    /// # Errors
    /// A different mount cannot reuse the retained buffers.
    fn enter_epoch(
        &mut self,
        cache: &crate::MetadataCacheAccess<'_>,
        versions: &super::session::ResourceVersionTable,
    ) -> Result<()> {
        let epoch = cache.epoch();
        if self.0.mount != epoch.mount {
            return Err(Error::StaleReadContext);
        }
        if let Some(former) = self
            .0
            .epoch
            .replace(epoch.sequence())
            .filter(|former| *former != epoch.sequence())
        {
            if !versions.unchanged_since(&self.0.dependencies, former) {
                self.0.filesystem.retire_payloads();
                self.0.dependencies = Vec::new();
            }
            self.0
                .filesystem
                .refresh_metadata(cache.stamp(), |admitted, offset, length| {
                    epoch.preserves(admitted, offset, length)
                });
        }
        Ok(())
    }

    /// Lends only a committed read pass for a native open on read-only media.
    /// This shares lower-read suspension with the resolver, never its staging surface.
    /// # Errors
    /// Returns a stale context if the mount or exact epoch changed between attempts.
    pub fn with_committed_open<T>(
        &mut self,
        context: super::CommittedOpenContext<'_>,
        crypto: &mut dyn CryptographicOperation,
        open: impl FnOnce(&mut EpochReadPass<'_, '_, '_>) -> T,
    ) -> Result<T> {
        let cache = context.cache;
        let epoch = cache.epoch();
        if self.0.mount != epoch.mount
            || *self.0.epoch.get_or_insert(epoch.sequence()) != epoch.sequence()
        {
            return Err(Error::StaleReadContext);
        }
        let device = OperationDevice::with_overlay(
            &mut self.0.filesystem,
            epoch,
            Some(cache.into_block_access()),
        );
        let mut view = EpochReadView::committed(device, epoch);
        Ok(open(&mut EpochReadPass {
            quota_visibility: epoch.quota_visibility,
            view: &mut view,
            crypto,
        }))
    }

    /// Borrows an ephemeral synchronous resolve pass.
    ///
    /// The returned pass cannot enter a completion envelope. It must be consumed by
    /// [`MutationResolvePass::resolve`] before [`Self::finish`] moves this owned resolver.
    /// # Errors
    /// Checks write authority before rejecting a different mount. Neither failure permits the
    /// pass to interpret retained lower buffers.
    pub fn begin_pass<'pass>(
        &'pass mut self,
        context: super::MutationResolveContext<'pass, '_>,
        now: Ext4Timestamp,
        crypto: &'pass mut dyn CryptographicOperation,
    ) -> Result<MutationResolvePass<'pass, 'pass, 'pass>> {
        let cache = context.cache;
        let epoch = cache.epoch();
        epoch.require_writable()?;
        self.enter_epoch(&cache, context.versions)?;
        let device = OperationDevice::with_overlay(
            &mut self.0.filesystem,
            epoch,
            Some(cache.into_block_access()),
        );
        Ok(MutationResolvePass::begin(
            EpochReadView::resolving(device, epoch, &mut self.0.dependencies),
            now,
            crypto,
            context.exclusions,
        ))
    }

    /// Converts one consumed pass result into a lower submit or terminal resolved mutation.
    #[must_use]
    pub fn finish(mut self, result: Result<MutationResolution>) -> MutationResolveTransition {
        if matches!(result, Err(Error::OperationSuspended)) {
            return match self.0.filesystem.take_pending_request() {
                Ok(request) => MutationResolveTransition::SubmitLower {
                    request,
                    suspended: self.0,
                },
                Err(error) => MutationResolveTransition::Complete(Err(error)),
            };
        }
        MutationResolveTransition::Complete(result)
    }
}
