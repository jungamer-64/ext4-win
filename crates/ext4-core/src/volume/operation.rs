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
use crate::disk::storage::{StorageTarget, StorageTranscript};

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

/// Read surface shared by committed read passes and mutation resolve passes.
///
/// These are the two concrete restart-local contexts that may inspect committed state. Neither
/// implementation can survive suspension: all storage and continuation ownership remains in its
/// enclosing operation.
pub trait CommittedReadPass {
    /// Loads validated inode ownership, mode and the complete access ACL.
    /// # Errors
    /// Returns storage, ACL decoding or inode/ACL disagreement failures.
    fn load_access(&mut self, node: NodeId) -> Result<Ext4Access>;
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
    /// Observes the inode's project fields where the filesystem has declared project IDs.
    ///
    /// # Errors
    /// Propagates inode reads and rejects metadata-owned or stale inode identities.
    pub fn project_attributes(&mut self, node: NodeId) -> Result<Option<crate::ProjectAttributes>> {
        if !self.view.superblock.has_projects() {
            return Ok(None);
        }
        self.view.superblock.require_namespace_inode(node.inode())?;
        let (raw, inode) = self
            .view
            .read_raw_inode_record(node.inode())?
            .into_parsed_live()?;
        if LoadedNode::from_inode(inode).id() != node {
            return Err(Error::WrongInodeKind);
        }
        raw.project_attributes().map(Some)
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

    /// Finds the first on-disk user quota at or above an inclusive UID.
    ///
    /// # Errors
    /// Skipped recovery or a corrupt route prevents observation of current accounting.
    pub fn next_user_quota(
        &mut self,
        minimum: crate::Ext4Uid,
    ) -> Result<Option<(crate::Ext4Uid, crate::QuotaRecord)>> {
        if self
            .view
            .superblock
            .quota_inode(crate::QuotaKind::User)
            .is_none()
        {
            return Ok(None);
        }
        self.quota_visibility.require_current()?;
        self.view.next_user_quota(minimum)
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

    /// Loads a regular file by validated identity.
    /// # Errors
    ///
    /// Returns an error when storage is incomplete or the inode is not a regular file.
    pub fn load_file(&mut self, id: FileNodeId) -> Result<FileNode> {
        self.view.load_file(id)
    }

    /// Loads a directory by validated identity.
    /// # Errors
    ///
    /// Returns an error when storage is incomplete or the inode is not a directory.
    pub fn load_directory(&mut self, id: DirectoryNodeId) -> Result<DirectoryNode> {
        self.view.load_directory(id)
    }

    /// Loads a symbolic link by validated identity.
    /// # Errors
    ///
    /// Returns an error when storage is incomplete or the inode is not a symbolic link.
    pub fn load_symlink(&mut self, id: SymlinkNodeId) -> Result<SymlinkNode> {
        self.view.load_symlink(id)
    }

    /// Reads complete metadata of one namespace inode whose node kind is not yet known.
    /// # Errors
    ///
    /// Rejects metadata-owned and invalid identities. Propagates inode reads, authentication
    /// and parsing failures.
    pub fn load_inode_metadata(&mut self, inode: InodeId) -> Result<super::NodeMetadataSnapshot> {
        self.view.load_inode_metadata(inode)
    }

    /// Reads metadata and public extended attributes from one admitted inode image.
    /// # Errors
    /// Returns a namespace, inode-kind, storage, or attribute validation failure.
    pub fn load_node_metadata_and_xattrs(
        &mut self,
        node: NodeId,
    ) -> Result<(super::NodeMetadataSnapshot, XattrSet)> {
        self.view.superblock.require_namespace_inode(node.inode())?;
        let (record, metadata) = {
            let (record, inode) = self
                .view
                .read_raw_inode_record(node.inode())?
                .into_parsed_live()?;
            let metadata = super::NodeMetadataSnapshot::from_inode(
                &inode,
                self.view
                    .superblock
                    .has_internal_quotas()
                    .then_some(self.view.superblock.block_size()),
            );
            (record, metadata)
        };
        if metadata.node() != node {
            return Err(Error::WrongInodeKind);
        }
        let xattrs = self
            .view
            .read_inode_xattrs_from_live(&record)?
            .into_public();
        Ok((metadata, xattrs))
    }

    /// Reads the public xattrs for the inode identified by `node`.
    /// # Errors
    ///
    /// Propagates failures reading the inode or xattr storage, validating separately stored
    /// values or allocating the public set.
    pub fn read_xattrs(&mut self, node: NodeId) -> Result<XattrSet> {
        self.view.read_inode_xattrs(node.inode())
    }

    /// Looks up one name in a complete public xattr snapshot. An absent name returns `None`.
    /// # Errors
    ///
    /// Propagates errors loading or validating any entry in the set, allocating the snapshot
    /// or extracting a match from its checked position.
    pub fn read_xattr(&mut self, node: NodeId, name: &XattrName) -> Result<Option<XattrValue>> {
        self.view.read_inode_xattr(node.inode(), name)
    }

    /// Reads up to `out.len()` bytes at the requested file offset, stopping at EOF.
    /// # Errors
    ///
    /// Propagates stale file identity, mapping and storage failures. Protected files can also
    /// fail key lookup, decryption or verification of the requested blocks.
    pub fn read_file(
        &mut self,
        file: FileNodeId,
        offset: FileOffset,
        out: &mut [u8],
    ) -> Result<ReadBytes> {
        let file = self.view.load_file(file)?;
        self.view.read_file(&file, offset, out, self.crypto)
    }

    /// Reads one symbolic-link target into an owned byte vector.
    /// # Errors
    ///
    /// Rejects a stale symlink or unsupported payload protection. Reading inline or mapped
    /// bytes and allocating the target can fail.
    pub fn read_symlink(&mut self, symlink: SymlinkNodeId) -> Result<Vec<u8>> {
        let symlink = self.view.load_symlink(symlink)?;
        self.view.read_symlink(&symlink)
    }

    /// Advances the reader to one projected live entry, or returns `None` at the end.
    /// # Errors
    ///
    /// Propagates directory traversal, entry validation, name projection, storage and
    /// allocation failures.
    pub fn next_directory_entry(
        &mut self,
        reader: &mut DirectoryReader,
    ) -> Result<Option<ScannedDirectoryEntry>> {
        self.view.next_directory_entry(reader, self.crypto)
    }

    /// Enumerates every reachable hard link to a non-directory inode.
    /// # Errors
    ///
    /// Rejects a stale target, a directory visited twice, no matching entries or a link count
    /// that disagrees with the scan. Directory reads, name projection and allocation can fail.
    pub fn read_hard_links(&mut self, target: HardLinkNodeId) -> Result<HardLinks> {
        self.view.read_hard_links(target, self.crypto)
    }

    /// Searches under the loaded parent using its ext4 comparison and encryption rules.
    /// # Errors
    ///
    /// Propagates parent and entry reads, name preparation or projection, and child validation
    /// failures. A valid search with no match returns `ChildLookup::NotFound`.
    pub fn lookup_child(
        &mut self,
        parent: DirectoryNodeId,
        name: &Ext4Name,
    ) -> Result<ChildLookup> {
        let parent = self.view.load_directory(parent)?;
        self.view.lookup_child(&parent, name, self.crypto)
    }
}

impl CommittedReadPass for EpochReadPass<'_, '_, '_> {
    fn load_access(&mut self, node: NodeId) -> Result<Ext4Access> {
        self.view.load_access(node)
    }
    fn child_access(
        &mut self,
        parent: DirectoryNodeId,
        security: Ext4Security,
    ) -> Result<Ext4Access> {
        self.view.child_access(parent, security)
    }

    fn load_file(&mut self, id: FileNodeId) -> Result<FileNode> {
        self.load_file(id)
    }

    fn load_directory(&mut self, id: DirectoryNodeId) -> Result<DirectoryNode> {
        self.load_directory(id)
    }

    fn load_symlink(&mut self, id: SymlinkNodeId) -> Result<SymlinkNode> {
        self.load_symlink(id)
    }

    fn load_inode_metadata(&mut self, inode: InodeId) -> Result<super::NodeMetadataSnapshot> {
        self.load_inode_metadata(inode)
    }

    fn read_xattrs(&mut self, node: NodeId) -> Result<XattrSet> {
        self.read_xattrs(node)
    }

    fn read_xattr(&mut self, node: NodeId, name: &XattrName) -> Result<Option<XattrValue>> {
        self.read_xattr(node, name)
    }

    fn read_file(
        &mut self,
        file: FileNodeId,
        offset: FileOffset,
        out: &mut [u8],
    ) -> Result<ReadBytes> {
        self.read_file(file, offset, out)
    }

    fn read_symlink(&mut self, symlink: SymlinkNodeId) -> Result<Vec<u8>> {
        self.read_symlink(symlink)
    }

    fn next_directory_entry(
        &mut self,
        reader: &mut DirectoryReader,
    ) -> Result<Option<ScannedDirectoryEntry>> {
        self.next_directory_entry(reader)
    }

    fn read_hard_links(&mut self, target: HardLinkNodeId) -> Result<HardLinks> {
        self.read_hard_links(target)
    }

    fn lookup_child(&mut self, parent: DirectoryNodeId, name: &Ext4Name) -> Result<ChildLookup> {
        self.lookup_child(parent, name)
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
    filesystem: StorageTranscript,
    /// Inode and key versions establishing the interpretation of retained storage bytes.
    observed: ReadObservations,
    /// Provenance against which this reader last retired raw whole-block metadata.
    metadata_stamp: Option<super::CacheReadStamp>,
}

impl EpochReadOperation {
    /// Opens an entry projection with the dependencies of the traversal that identified it.
    pub(super) fn entry(profile: &MountedProfile, observed: ReadObservations) -> Self {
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
        Self {
            mount: profile.mount,
            observed: ReadObservations::new(),
            metadata_stamp: None,
            filesystem: StorageTranscript::new(
                StorageTarget::Filesystem,
                profile.filesystem_length(),
            ),
        }
    }

    /// Runs one arbitrary restartable read pass after consuming the supplied concrete event.
    ///
    /// The closure is invoked at most once for this event and receives only an ephemeral pass. A
    /// lower-storage miss suspends the owning operation by value; unrelated operations are never
    /// probed. A read conflict consumes the operation and cannot resume its transcript.
    #[must_use]
    pub fn run<T>(
        mut self,
        event: super::OperationEvent,
        context: super::CommittedReadContext<'_>,
        crypto: &mut dyn CryptographicOperation,
        resolve: impl FnOnce(&mut EpochReadPass<'_, '_, '_>) -> Result<T>,
    ) -> ReadTransition<T> {
        let cache = context.cache;
        let epoch = cache.epoch();
        if self.mount != epoch.mount {
            return ReadTransition::Complete(Err(Error::ReadConflict));
        }
        match event {
            super::OperationEvent::Admitted => {}
            super::OperationEvent::StorageCompleted(completion) => {
                if let Err(error) = self.filesystem.complete(completion) {
                    return ReadTransition::Complete(Err(error));
                }
            }
            super::OperationEvent::CancelRequested => {
                return ReadTransition::Complete(Err(Error::OperationCancelled));
            }
            super::OperationEvent::TimerElapsed
            | super::OperationEvent::DeviceLengthCompleted(_)
            | super::OperationEvent::DeviceWriteAccessCompleted(_)
            | super::OperationEvent::IntentGranted(_)
            | super::OperationEvent::CommitGranted(_)
            | super::OperationEvent::VisibilityGranted(_)
            | super::OperationEvent::CheckpointGranted(_) => {
                return ReadTransition::Complete(Err(Error::DeviceIo));
            }
        }
        if !context.versions.revalidate_read(&self.observed) {
            return ReadTransition::Complete(Err(Error::ReadConflict));
        }
        if self.metadata_stamp != Some(cache.stamp()) {
            self.filesystem.refresh_metadata(cache.stamp());
            self.metadata_stamp = Some(cache.stamp());
        }
        let result = {
            let device = OperationDevice::with_overlay(
                &mut self.filesystem,
                epoch,
                Some(cache.into_block_access()),
            );
            let mut view =
                EpochReadView::observing(device, epoch, context.versions, &mut self.observed);
            let mut pass = EpochReadPass {
                quota_visibility: epoch.quota_visibility,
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
pub struct MutationResolveReady {
    /// Immutable epoch selected for the entire resolve transcript.
    epoch: Option<super::EpochSequence>,
    /// Mount session that owns every retained read buffer.
    mount: MountIdentity,
    /// Operation-owned filesystem transcript.
    filesystem: StorageTranscript,
}

/// Owned mutation resolver suspended only on concrete storage completions.
#[derive(Debug)]
pub struct MutationResolveOperation {
    /// Immutable epoch selected for the entire resolve transcript.
    epoch: Option<super::EpochSequence>,
    /// Mount session that owns every retained read buffer.
    mount: MountIdentity,
    /// Operation-owned filesystem transcript.
    filesystem: StorageTranscript,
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
        }
    }

    /// Integrates admission or one matching read completion.
    /// # Errors
    ///
    /// Returns an error for a failed, short, duplicate, or mismatched completion.
    pub fn accept(mut self, event: super::OperationEvent) -> Result<MutationResolveReady> {
        match event {
            super::OperationEvent::Admitted => {}
            super::OperationEvent::StorageCompleted(completion) => {
                self.filesystem.complete(completion)?;
            }
            super::OperationEvent::CancelRequested => return Err(Error::OperationCancelled),
            super::OperationEvent::TimerElapsed
            | super::OperationEvent::DeviceLengthCompleted(_)
            | super::OperationEvent::DeviceWriteAccessCompleted(_)
            | super::OperationEvent::IntentGranted(_)
            | super::OperationEvent::CommitGranted(_)
            | super::OperationEvent::VisibilityGranted(_)
            | super::OperationEvent::CheckpointGranted(_) => return Err(Error::DeviceIo),
        }
        Ok(MutationResolveReady {
            mount: self.mount,
            epoch: self.epoch,
            filesystem: self.filesystem,
        })
    }
}

impl MutationResolveReady {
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
        if self.mount != epoch.mount
            || self
                .epoch
                .is_some_and(|sequence| sequence != epoch.sequence())
        {
            return Err(Error::StaleReadContext);
        }
        self.epoch = Some(epoch.sequence());
        let device = OperationDevice::with_overlay(
            &mut self.filesystem,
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
    /// Checks write authority before rejecting a different mount or epoch. Neither failure
    /// permits the pass to interpret retained lower buffers.
    pub fn begin_pass<'pass>(
        &'pass mut self,
        context: super::MutationResolveContext<'pass>,
        now: Ext4Timestamp,
        crypto: &'pass mut dyn CryptographicOperation,
    ) -> Result<MutationResolvePass<'pass, 'pass, 'pass>> {
        let cache = context.cache;
        let epoch = cache.epoch();
        epoch.require_writable()?;
        if self.mount != epoch.mount
            || self
                .epoch
                .is_some_and(|sequence| sequence != epoch.sequence())
        {
            return Err(Error::StaleReadContext);
        }
        self.epoch = Some(epoch.sequence());
        let device = OperationDevice::with_overlay(
            &mut self.filesystem,
            epoch,
            Some(cache.into_block_access()),
        );
        Ok(MutationResolvePass::begin(
            EpochReadView::committed(device, epoch),
            now,
            crypto,
            context.exclusions,
        ))
    }

    /// Converts one consumed pass result into a lower submit or terminal resolved mutation.
    #[must_use]
    pub fn finish(mut self, result: Result<MutationResolution>) -> MutationResolveTransition {
        if matches!(result, Err(Error::OperationSuspended)) {
            return match self.filesystem.take_pending_request() {
                Ok(request) => MutationResolveTransition::SubmitLower {
                    request,
                    suspended: MutationResolveOperation {
                        mount: self.mount,
                        epoch: self.epoch,
                        filesystem: self.filesystem,
                    },
                },
                Err(error) => MutationResolveTransition::Complete(Err(error)),
            };
        }
        MutationResolveTransition::Complete(result)
    }
}
