//! Journaled write transaction domain for mounted ext4 volumes.

use crate::disk::block::{BlockAddress, BlockSize, ByteOffset};
#[cfg(test)]
use crate::disk::endian::DiskOffset;
#[cfg(test)]
use crate::disk::endian::put_le_u16;
#[cfg(test)]
use crate::disk::endian::put_le_u32;
use crate::disk::storage::OperationDevice;
use crate::disk_format::acl::{AclKind, Ext4Access};
use crate::disk_format::dir::DirectoryEntryKind;
#[cfg(test)]
use crate::disk_format::extent::ExtentInitialization;
#[cfg(test)]
use crate::disk_format::extent::ExtentLength;
#[cfg(test)]
use crate::disk_format::extent::LogicalBlock;
use crate::disk_format::extent::{Extent, MutableExtentTree, SerializedExtentTree};
use crate::disk_format::inode::{
    DirectoryEntryMutationCapability, Ext4Security, Ext4Times, Ext4Timestamp, FileAllocationSize,
    FileOffset, Inode, InodeId, InodeKind, ReadBytes,
};
use crate::disk_format::journal::{CleanJournal, Journal, JournalBlock, PreparedCleanJournal};
use crate::disk_format::name::Ext4Name;
use crate::disk_format::superblock::{
    ClusterAddress, Ext4VolumeLabel, Superblock, SuperblockUpdate,
};
use crate::disk_format::xattr as xattr_storage;
use crate::disk_format::xattr::{XattrName, XattrSet, XattrValue};
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use crate::protection::crypto::CryptographicOperation;
use crate::protection::fscrypt::{FscryptContextV2, FscryptFileNonce};
use crate::volume::block_group::{ClusterReferenceDelta, ClusterReferenceIndex};
use crate::volume::directory::ScannedDirectoryEntry;
use crate::volume::directory_read::DirectoryReader;
use crate::volume::inode_record::LiveInodeRecord;
use crate::volume::node::{
    ChildLookup, DirectoryNode, DirectoryNodeId, FileNode, FileNodeId, HardLinkNodeId, HardLinks,
    NodeId, NodeMetadataSnapshot, NodeMetadataUpdate, SymlinkNode, SymlinkNodeId,
};
use crate::volume::session::{
    CommitClaim, CommittedEpoch, MutationCoordinatorState, MutationResource,
    ObservedResourceVersionSet, ResourceVersion, ResourceVersionPublication,
};
use crate::volume::view::EpochReadView;
use alloc::vec::Vec;

use crate::volume::inode_record::ExtentInodeRecord;

mod allocation;
mod fast_commit;
use allocation::AllocationExclusionSource;
pub(super) use fast_commit::resolve_delta_postconditions;
mod commit;
mod contiguous;
mod file_data;
pub use file_data::ZeroRangeAllocation;
mod fscrypt;
mod inline_data;
mod inodes;
mod namespace;
mod orphan;
mod quota;
mod relocation;
mod staging;
mod zero_deallocation;
pub use zero_deallocation::MutationCompletionDurability;
mod xattr;

pub(super) use orphan::{OrphanBatchCompletion, prepare_orphan_batch};

use commit::{directory_entry_kind, reject_reserved_directory_name, verity_metadata_image};
use staging::{
    BitmapInitializationTransition, BlockImage, EncryptedBlockBase, GroupDelta, RangeWrite,
    StagedFileWrite,
};

/// Extent-tree reader that overlays this transaction's staged metadata blocks on the device.
struct TransactionExtentSource<'source, 'device> {
    /// Mounted storage containing committed extent metadata.
    device: &'source mut OperationDevice<'device>,
    /// Newer extent metadata images staged by this transaction.
    staged: &'source [BlockImage],
    /// Mounted filesystem block size used to locate staged images.
    block_size: BlockSize,
}

impl crate::disk_format::extent::ExtentNodeReader for TransactionExtentSource<'_, '_> {
    fn read_extent_bytes(&mut self, offset: ByteOffset, out: &mut [u8]) -> Result<()> {
        self.device.read_metadata_exact_at(offset, out)?;
        let request_start = offset.get();
        let request_end = request_start
            .checked_add(u64::try_from(out.len()).map_err(|_| Error::ArithmeticOverflow)?)
            .ok_or(Error::ArithmeticOverflow)?;
        for image in self.staged {
            let image_start = self.block_size.offset_of(image.block)?.get();
            let image_end = image_start
                .checked_add(
                    u64::try_from(image.bytes.len()).map_err(|_| Error::ArithmeticOverflow)?,
                )
                .ok_or(Error::ArithmeticOverflow)?;
            let overlap_start = core::cmp::max(request_start, image_start);
            let overlap_end = core::cmp::min(request_end, image_end);
            if overlap_start >= overlap_end {
                continue;
            }
            let target_start = usize::try_from(
                overlap_start
                    .checked_sub(request_start)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let target_end = usize::try_from(
                overlap_end
                    .checked_sub(request_start)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let source_start = usize::try_from(
                overlap_start
                    .checked_sub(image_start)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let source_end = usize::try_from(
                overlap_end
                    .checked_sub(image_start)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            memory::copy_exact(
                out.get_mut(target_start..target_end)
                    .ok_or(Error::DeviceRange)?,
                image
                    .bytes
                    .get(source_start..source_end)
                    .ok_or(Error::DeviceRange)?,
            )?;
        }
        Ok(())
    }
}

/// Contiguous allocation-cluster ownership contributed by one inode structure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct InodeAllocationClusterRange {
    /// First allocation cluster owned by the inode structure.
    start: ClusterAddress,
    /// Exclusive cluster boundary, which may equal the filesystem cluster count.
    end_exclusive: u64,
}

impl InodeAllocationClusterRange {
    /// Maps one contiguous physical extent to its inclusive allocation-cluster coverage.
    /// # Errors
    ///
    /// Returns an error when the extent's physical range overflows or lies outside the filesystem.
    fn from_extent(superblock: Superblock, extent: Extent) -> Result<Self> {
        let last_offset = extent
            .len()
            .as_u64()
            .checked_sub(1)
            .ok_or(Error::InvalidExtentTree)?;
        let last_block = BlockAddress::new(
            extent
                .physical_start()
                .get()
                .checked_add(last_offset)
                .ok_or(Error::ArithmeticOverflow)?,
        );
        Self::from_inclusive_clusters(
            superblock.cluster_of_block(extent.physical_start())?,
            superblock.cluster_of_block(last_block)?,
        )
    }

    /// Maps one inode-owned metadata block to its allocation cluster.
    /// # Errors
    ///
    /// Returns an error when `block` lies outside the filesystem or its exclusive cluster boundary
    /// overflows.
    fn from_block(superblock: Superblock, block: BlockAddress) -> Result<Self> {
        let cluster = superblock.cluster_of_block(block)?;
        Self::from_inclusive_clusters(cluster, cluster)
    }

    /// Builds a nonempty range from validated inclusive cluster boundaries.
    /// # Errors
    ///
    /// Returns an error when the boundaries are reversed or the exclusive end overflows.
    fn from_inclusive_clusters(start: ClusterAddress, end: ClusterAddress) -> Result<Self> {
        if end < start {
            return Err(Error::InvalidClusterGeometry);
        }
        Ok(Self {
            start,
            end_exclusive: end.get().checked_add(1).ok_or(Error::ArithmeticOverflow)?,
        })
    }

    /// Extends this range across an overlapping or adjacent sorted range.
    ///
    /// Returns whether `next` was merged.
    fn merge_sorted(&mut self, next: Self) -> bool {
        if next.start.get() > self.end_exclusive {
            return false;
        }
        self.end_exclusive = core::cmp::max(self.end_exclusive, next.end_exclusive);
        true
    }

    /// Returns the physical filesystem-block charge for this cluster range.
    /// # Errors
    ///
    /// Returns an error when cluster arithmetic overflows or the filesystem's final cluster cannot
    /// be inspected.
    fn charged_blocks(self, superblock: Superblock) -> Result<u64> {
        let clusters = self
            .end_exclusive
            .checked_sub(self.start.get())
            .ok_or(Error::InvalidClusterGeometry)?;
        let blocks_per_cluster = u64::from(superblock.blocks_per_cluster().as_u32());
        let mut blocks = clusters
            .checked_mul(blocks_per_cluster)
            .ok_or(Error::ArithmeticOverflow)?;
        if self.end_exclusive == superblock.cluster_count().as_u64() {
            let final_cluster = ClusterAddress::new(
                self.end_exclusive
                    .checked_sub(1)
                    .ok_or(Error::InvalidClusterGeometry)?,
            );
            let final_blocks = u64::from(superblock.blocks_in_cluster(final_cluster)?);
            let missing_tail = blocks_per_cluster
                .checked_sub(final_blocks)
                .ok_or(Error::InvalidClusterGeometry)?;
            blocks = blocks
                .checked_sub(missing_tail)
                .ok_or(Error::InvalidClusterGeometry)?;
        }
        Ok(blocks)
    }

    /// Sorts coverage by start and charges each merged cluster interval once.
    /// # Errors
    /// Returns an invalid cluster charge or an arithmetic overflow while sorting or summing.
    fn charged_union_blocks(ranges: &mut [Self], superblock: Superblock) -> Result<u64> {
        crate::order::heap_sort_by(ranges, |left, right| left.start.cmp(&right.start))?;
        let Some((&first, remaining)) = ranges.split_first() else {
            return Ok(0);
        };
        let mut pending = first;
        let mut blocks = 0_u64;
        for range in remaining.iter().copied() {
            if !pending.merge_sorted(range) {
                blocks = blocks
                    .checked_add(pending.charged_blocks(superblock)?)
                    .ok_or(Error::ArithmeticOverflow)?;
                pending = range;
            }
        }
        blocks
            .checked_add(pending.charged_blocks(superblock)?)
            .ok_or(Error::ArithmeticOverflow)
    }
}

/// Regular file selected for mutation inside a write transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionFile {
    /// Mutable regular-file inode selected for this transaction.
    id: FileNodeId,
}

impl TransactionFile {
    /// Typed inode identifier backing this transaction file.
    #[must_use]
    pub const fn id(self) -> FileNodeId {
        self.id
    }

    /// Raw inode backing this transaction file.
    const fn inode(self) -> InodeId {
        self.id.inode()
    }
}

/// Directory selected for mutation inside a write transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionDirectory {
    /// Mutable directory inode selected for this transaction.
    id: DirectoryNodeId,
}

impl TransactionDirectory {
    /// Typed inode identifier backing this transaction directory.
    #[must_use]
    pub const fn id(self) -> DirectoryNodeId {
        self.id
    }

    /// Raw inode backing this transaction directory.
    const fn inode(self) -> InodeId {
        self.id.inode()
    }
}

/// Symbolic link selected for mutation inside a write transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionSymlink {
    /// Mutable symbolic-link inode selected for this transaction.
    id: SymlinkNodeId,
}

/// Non-directory inode selected as the source of a hard-link mutation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionHardLinkSource {
    /// Typed source kind; a directory cannot inhabit this state.
    id: HardLinkNodeId,
}

impl TransactionHardLinkSource {
    /// Raw inode backing this hard-link source.
    const fn inode(self) -> InodeId {
        self.id.inode()
    }

    /// Directory-entry kind stored for a new link to this source.
    const fn entry_kind(self) -> DirectoryEntryKind {
        self.id.entry_kind()
    }
}

/// Prevalidated namespace state at a requested destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NamespaceDestination<'name> {
    /// No directory entry occupies the requested destination.
    Vacant,
    /// One exact ext4 entry selected for replacement occupies the destination.
    Replace {
        /// Existing on-disk name, which can differ from the requested name only by case.
        existing_name: &'name Ext4Name,
    },
}

impl TransactionSymlink {
    /// Typed inode identifier backing this transaction symlink.
    #[must_use]
    pub const fn id(self) -> SymlinkNodeId {
        self.id
    }
}

/// Inode selected for POSIX metadata mutation inside a write transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionNode {
    /// Mutable inode selected for metadata updates.
    id: NodeId,
}

impl TransactionNode {
    /// Typed inode identifier backing this transaction node.
    #[must_use]
    pub const fn id(self) -> NodeId {
        self.id
    }

    /// Raw inode backing this transaction node.
    const fn inode(self) -> InodeId {
        self.id.inode()
    }
}

/// Restart-local mutation resolver that owns no committed or coordinator state.
///
/// A failed staging operation permanently rejects this pass, even when its caller handles the
/// returned error. Resolution returns the first failure and cannot publish partial staging.
/// Suspension also rejects the pass; its storage transcript resumes through a newly built pass.
pub struct MutationResolvePass<'storage, 'epoch, 'crypto> {
    /// Sole permission to continue staging or seal the transaction.
    state: MutationState,
    /// Timestamp supplied by the ordinary mutation caller, not by mount recovery.
    now: Ext4Timestamp,
    /// Filesystem staging authority, independent of cryptographic execution.
    mutation: MetadataMutation<'storage, 'epoch>,
    /// Mutable provider objects owned by the enclosing top-level operation.
    crypto: &'crypto mut dyn CryptographicOperation,
}

/// Commit eligibility while synchronous staging operations compose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MutationState {
    /// No staging call is outstanding and every completed call succeeded.
    Ready,
    /// An outer operation owns completion; nested operations cannot restore commit eligibility.
    Editing,
    /// The first failure revokes resolution and every subsequent staging operation.
    Rejected(Error),
}

/// Private metadata, allocation, and serialization authority shared by ordinary mutation and recovery.
struct MetadataMutation<'storage, 'epoch> {
    /// Provisional allocation exclusions; reservation and commit recheck their current owner.
    allocation: AllocationExclusionSource,
    /// Ephemeral view of the selected committed epoch and operation transcript.
    volume: EpochReadView<'storage, 'epoch>,
    /// Unique inode identities staged for rewrite; deleted records reserve their identity
    /// until this transaction is published or discarded.
    inode_updates: inodes::StagedInodes,
    /// Block bitmap images staged for allocation changes.
    block_bitmap_updates: Vec<BlockImage>,
    /// Initialized block bitmaps examined by allocation without staging an update.
    unchanged_block_bitmap_dependencies: Vec<BlockAddress>,
    /// Inode bitmap images staged for allocation changes.
    inode_bitmap_updates: Vec<BlockImage>,
    /// Directory block images staged after dirent mutation.
    directory_updates: Vec<BlockImage>,
    /// External extent tree blocks staged after extent mutation.
    extent_updates: Vec<BlockImage>,
    /// External xattr blocks staged after xattr mutation.
    xattr_updates: Vec<BlockImage>,
    /// Per-group allocation count deltas to fold into descriptors.
    group_deltas: Vec<GroupDelta>,
    /// File data with an explicit ordered or journaled persistence protocol.
    file_writes: Vec<StagedFileWrite>,
    /// Staged cluster-reference changes to apply after journal commit.
    cluster_deltas: Vec<ClusterReferenceDelta>,
    /// Inode-owned ranges whose final retirement requires journaled zero images.
    zero_retirement_ranges: Vec<InodeAllocationClusterRange>,
    /// Completion cannot acknowledge physical zeroes before their home checkpoint.
    completion_durability: MutationCompletionDurability,
    /// Updated with the group descriptors before reservation.
    primary: SuperblockUpdate,
    /// Committed directory relations used by this mutation and its post-commit publications.
    directory_dependencies: Vec<InodeId>,
    /// Operator-selected space policies installed after accounting on this transaction's inodes.
    quota_limits: Vec<(crate::QuotaSubject, crate::QuotaSpaceLimits)>,
    /// Admission snapshot scoped to user charges. Group and project limits always apply.
    user_quota: crate::QuotaPolicy,
    /// Scoped to the current resolve attempt, never retained by a suspended request.
    user_observer: Option<&'storage mut dyn FnMut(crate::UserQuotaEvent)>,
}

impl core::fmt::Debug for MutationResolvePass<'_, '_, '_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MutationResolvePass")
            .finish_non_exhaustive()
    }
}

/// Only a pass with persistent work may enter the intent queue.
#[derive(Debug)]
pub enum MutationResolution {
    /// Validated successfully without a data or metadata change.
    Unchanged,
    /// Complete nonempty plan awaiting reservation.
    Changed(ResolvedMutation),
}

/// Fully resolved mutation with resource versions and provisional allocation choices.
#[derive(Debug)]
pub struct ResolvedMutation {
    /// Changes to revalidate against the granted epoch.
    primary: SuperblockUpdate,
    /// Observable durability required before the mutation can be acknowledged.
    completion_durability: MutationCompletionDurability,
    /// Resource set and versions observed by this resolve pass.
    observed: ObservedResourceVersionSet,
    /// Read dependency, revalidated at reservation and commit without serializing disjoint files.
    /// The commit lane excludes key publication after preparation begins.
    key_version: Option<ResourceVersion>,
    /// Complete final metadata for every live inode serialized by this mutation.
    node_metadata_updates: Vec<NodeMetadataUpdate>,
    /// Ordered data images that must be durable before journal metadata is written.
    data_writes: Vec<RangeWrite>,
    /// Complete metadata and journaled data images supplied to JBD2 serialization.
    journal_blocks: Vec<JournalBlock>,
    /// Cluster-reference changes merged into the latest disjoint committed epoch at commit grant.
    cluster_deltas: Vec<ClusterReferenceDelta>,
}

impl ResolvedMutation {
    /// Tests both exclusive metadata freshness and any consumed mount-key authority.
    fn is_current(&self, coordinator: &MutationCoordinatorState) -> bool {
        coordinator.revalidate(&self.observed)
            && self
                .cluster_deltas
                .iter()
                .all(|delta| delta.delta <= 0 || !coordinator.trims.contains(delta.cluster))
            && self.key_version.is_none_or(|version| {
                coordinator.resource_version(MutationResource::KEY_SET) == version
            })
    }

    /// Resource/version snapshot used for intent acquisition and pre-reservation revalidation.
    #[must_use]
    pub const fn observed_resources(&self) -> &ObservedResourceVersionSet {
        &self.observed
    }

    /// Consumes a version-revalidated mutation into the reservation typestate.
    ///
    /// Allocation choices remain provisional until this transition occurs while all listed
    /// resource intents are held.
    /// # Errors
    ///
    /// Rejects a read-only coordinator, an intent from another mount or ticket, or a
    /// mutation that is no longer current after resolution.
    pub fn reserve(
        self,
        intent: super::MutationLease,
        coordinator: &MutationCoordinatorState,
    ) -> Result<ReservedMutation> {
        if matches!(coordinator.mount_access(), super::MediaAccess::ReadOnly) {
            return Err(Error::ReadOnlyFilesystem);
        }
        coordinator.consume_intent(intent, self.observed.ticket())?;
        if !self.is_current(coordinator) {
            return Err(Error::ClusterReferenceConflict);
        }
        Ok(ReservedMutation { resolved: self })
    }
}

/// Mutation whose provisional block and inode choices are protected by held intents.
#[derive(Debug)]
pub struct ReservedMutation {
    /// Version-revalidated resolved data.
    resolved: ResolvedMutation,
}

impl ReservedMutation {
    /// Final metadata or retirement for each inode changed by this version-revalidated mutation.
    ///
    /// These values are preparation inputs only; publication is permitted only after commit
    /// durability. Retirement ends the previous allocation's identity before its inode number
    /// can be reused by another mutation.
    #[must_use]
    pub fn node_metadata_updates(&self) -> &[NodeMetadataUpdate] {
        &self.resolved.node_metadata_updates
    }
}

/// All lower-write, epoch-publication, version, and checkpoint allocations prepared up front.
#[derive(Debug)]
pub struct CommitReadyMutation {
    /// Scheduler ticket whose commit and visibility grants protect this publication.
    claim: CommitClaim,
    /// Ordered data writes before journal descriptor/data records.
    ordered_data_writes: Vec<crate::StorageRequest>,
    /// Dirty-superblock, descriptor, and journal payload writes.
    journal_writes: Vec<crate::StorageRequest>,
    /// Commit record written after the first journal durability flush.
    commit_write: crate::StorageRequest,
    /// Journal device whose flush establishes commit durability.
    journal_target: crate::StorageTarget,
    /// Immutable overlay epoch moved at visibility publication.
    durable_epoch: CommittedEpoch,
    /// Preallocated checkpoint and overlay-free epoch detached from visibility.
    checkpoint: CheckpointOperation,
    /// Complete next resource-version table.
    version_publication: ResourceVersionPublication,
}

/// Commit whose record and required flush are durable but not yet visible to readers.
#[derive(Debug)]
pub struct DurableMutation(PreparedMutationPublication);

/// Preallocated successor whose publication authority still depends on commit durability.
#[derive(Debug)]
struct PreparedMutationPublication {
    /// Scheduler ticket whose commit and visibility grants protect this publication.
    claim: CommitClaim,
    /// Overlay epoch ready for an allocation-free swap.
    durable_epoch: CommittedEpoch,
    /// Independent checkpoint work and overlay-free epoch.
    checkpoint: CheckpointOperation,
    /// Resource versions moved into the coordinator during visibility publication.
    version_publication: ResourceVersionPublication,
}

/// Visibility publication result containing the new epoch and detached checkpoint operation.
#[derive(Debug)]
pub struct PublishedMutation {
    /// Committed overlay epoch swapped into the bounded epoch registry.
    epoch: CommittedEpoch,
    /// Checkpoint work that does not retain the visibility grant.
    checkpoint: CheckpointOperation,
}

impl PublishedMutation {
    /// Consumes publication into the new epoch and independent checkpoint operation.
    #[must_use]
    pub fn into_parts(self) -> (CommittedEpoch, CheckpointOperation) {
        (self.epoch, self.checkpoint)
    }
}

/// Home-block checkpoint and clean-journal publication prepared before the commit started.
#[derive(Debug)]
pub struct CheckpointOperation {
    /// Preallocated filesystem home writes.
    home_writes: Vec<crate::StorageRequest>,
    /// Preallocated clean journal-superblock write.
    clean_write: crate::StorageRequest,
    /// Clean journal state installed after the final flush.
    clean_journal: PreparedCleanJournal,
    /// Overlay-free epoch installed after the final flush.
    checkpointed_epoch: CommittedEpoch,
}

/// Allocation-free iterator over one prebuilt storage-request sequence.
#[derive(Debug)]
pub struct StorageRequestSequence<Next> {
    /// Remaining requests moved one at a time into lower-I/O ownership.
    remaining: alloc::vec::IntoIter<crate::StorageRequest>,
    /// Continuation revealed only after the sequence is exhausted.
    next: Next,
}

/// Consuming transition from a prebuilt storage-request sequence.
#[derive(Debug)]
pub enum StorageRequestSequenceStep<Next> {
    /// Submit one owned request and retain the remaining sequence as suspended operation state.
    Submit {
        /// Owned request transferred into the lower completion envelope.
        request: crate::StorageRequest,
        /// Suspended sequence resumed only by that request's completion.
        suspended: crate::PendingStorageTransfer<StorageRequestSequence<Next>>,
    },
    /// Every request completed and the next typestate is available.
    Finished(Next),
}

impl<Next> StorageRequestSequence<Next> {
    /// Persists preallocated home images without claiming journal atomicity. A failed transfer
    /// leaves recovery incomplete; the mount owner must not retry or publish the continuation.
    /// # Errors
    /// Returns allocation or coordinate failure before the first media effect.
    pub(in crate::volume) fn home_updates(
        images: Vec<JournalBlock>,
        block_size: BlockSize,
        next: Next,
    ) -> Result<Self> {
        let mut requests = Vec::new();
        requests
            .try_reserve_exact(
                images
                    .len()
                    .checked_add(1)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::OutOfMemory)?;
        for image in images {
            requests.try_push(crate::StorageRequest::Write {
                target: crate::StorageTarget::Filesystem,
                offset: block_size.offset_of(image.block())?,
                buffer: image.into_bytes(),
            })?;
        }
        requests.try_push(crate::StorageRequest::Flush {
            target: crate::StorageTarget::Filesystem,
        })?;
        Ok(Self::new(requests, next))
    }

    /// Builds a consuming sequence from fully preallocated requests.
    fn new(requests: Vec<crate::StorageRequest>, next: Next) -> Self {
        Self {
            remaining: requests.into_iter(),
            next,
        }
    }

    /// Completes a full commit, home checkpoint and journal retirement after required device barriers.
    /// # Errors
    /// Returns pre-effect request allocation or checked-size failure.
    pub(in crate::volume) fn checkpoint(
        prepared: crate::disk_format::journal::PreparedJournalCommit,
        flush_before: &[crate::StorageTarget],
        next: impl FnOnce(PreparedCleanJournal) -> Next,
    ) -> Result<Self> {
        let (precommit, commit, target, _overlay, checkpoint) = prepared.into_parts();
        let (homes, clean, journal) = checkpoint.into_parts();
        let capacity = precommit
            .len()
            .checked_add(homes.len())
            .and_then(|count| count.checked_add(6))
            .and_then(|count| count.checked_add(flush_before.len()))
            .ok_or(Error::ArithmeticOverflow)?;
        let mut requests = Vec::new();
        requests
            .try_reserve_exact(capacity)
            .map_err(|_| Error::OutOfMemory)?;
        for target in flush_before {
            requests.try_push(crate::StorageRequest::Flush { target: *target })?;
        }
        for request in precommit {
            requests.try_push(request)?;
        }
        requests.try_push(crate::StorageRequest::Flush { target })?;
        requests.try_push(commit.into_request())?;
        requests.try_push(crate::StorageRequest::Flush { target })?;
        for request in homes {
            requests.try_push(request)?;
        }
        requests.try_push(crate::StorageRequest::Flush {
            target: crate::StorageTarget::Filesystem,
        })?;
        requests.try_push(clean.into_request())?;
        requests.try_push(crate::StorageRequest::Flush { target })?;
        Ok(Self::new(requests, next(journal)))
    }

    /// Transfers one request; its remaining sequence requires that exact completion.
    #[must_use]
    pub fn advance(mut self) -> StorageRequestSequenceStep<Next> {
        if let Some(request) = self.remaining.next() {
            if self.remaining.as_slice().is_empty() {
                // The final request already owns its payload; drop the drained backing array
                // before the lower transfer, without exposing the continuation early.
                self.remaining = Vec::new().into_iter();
            }
            let (request, suspended) = crate::PendingStorageTransfer::submit(request, self);
            StorageRequestSequenceStep::Submit { request, suspended }
        } else {
            StorageRequestSequenceStep::Finished(self.next)
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures describe which storage transfer diverged from the fixture"
)]
mod storage_request_sequence_tests {
    use super::{StorageRequestSequence, StorageRequestSequenceStep};
    use crate::{
        ByteOffset, CompletedStorageTransfer, Error, Result, StorageCompletion, StorageRequest,
        StorageTarget,
    };
    use alloc::vec;

    /// Drives the same journal write with and without a preceding filesystem barrier.
    /// # Errors
    /// Returns an error if submission is missing or the exact completion is rejected.
    /// # Panics
    /// Fails if the barrier, write range, owned payload or checkpoint continuation changes.
    #[test]
    fn sequence_moves_its_final_request_before_revealing_the_continuation() -> Result<()> {
        for with_prefix in [false, true] {
            let target = StorageTarget::ExternalJournal;
            let offset = ByteOffset::new(4096);
            let buffer = vec![0x51_u8; 512];
            let payload = buffer.as_ptr();
            let terminal = StorageRequest::Write {
                target,
                offset,
                buffer,
            };
            let requests = if with_prefix {
                vec![
                    StorageRequest::Flush {
                        target: StorageTarget::Filesystem,
                    },
                    terminal,
                ]
            } else {
                vec![terminal]
            };
            let mut sequence = StorageRequestSequence::new(requests, "checkpoint");
            if with_prefix {
                let StorageRequestSequenceStep::Submit { request, suspended } = sequence.advance()
                else {
                    return Err(Error::DeviceIo);
                };
                assert!(matches!(
                    request,
                    StorageRequest::Flush {
                        target: StorageTarget::Filesystem
                    }
                ));
                sequence = suspended.complete(StorageCompletion::success(
                    CompletedStorageTransfer::from_request(request),
                    0,
                ))?;
            }
            let StorageRequestSequenceStep::Submit { request, suspended } = sequence.advance()
            else {
                return Err(Error::DeviceIo);
            };
            let StorageRequest::Write { buffer, .. } = &request else {
                return Err(Error::DeviceIo);
            };
            assert_eq!((request.target(), request.offset()), (target, Some(offset)));
            assert_eq!(buffer.as_ptr(), payload);
            assert_eq!(buffer.as_slice(), &[0x51_u8; 512]);
            let sequence = suspended.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                512,
            ))?;
            assert!(matches!(
                sequence.advance(),
                StorageRequestSequenceStep::Finished("checkpoint")
            ));
        }
        Ok(())
    }
}

/// Continuation that requires filesystem durability after ordered data writes.
#[derive(Debug)]
pub struct OrderedDataDurability {
    /// Journal payload requests submitted after the filesystem flush.
    journal_writes: Vec<crate::StorageRequest>,
    /// State following journal payload writes.
    next: JournalPayloadDurability,
}

impl OrderedDataDurability {
    /// Issues the filesystem durability barrier before any journal payload write.
    #[must_use]
    pub fn submit(
        self,
    ) -> (
        crate::StorageRequest,
        crate::PendingStorageTransfer<StorageRequestSequence<JournalPayloadDurability>>,
    ) {
        let request = crate::StorageRequest::Flush {
            target: crate::StorageTarget::Filesystem,
        };
        crate::PendingStorageTransfer::submit(
            request,
            StorageRequestSequence::new(self.journal_writes, self.next),
        )
    }
}

/// Continuation that requires journal durability after descriptor and payload writes.
#[derive(Debug)]
pub struct JournalPayloadDurability {
    /// Journal device flushed before the commit record is issued.
    journal_target: crate::StorageTarget,
    /// Preallocated commit record.
    commit_write: crate::StorageRequest,
    /// Sealed state revealed after commit durability.
    durable: PreparedMutationPublication,
}

impl JournalPayloadDurability {
    /// Issues the journal barrier protecting the descriptor and payloads before commit.
    #[must_use]
    pub fn submit(
        self,
    ) -> (
        crate::StorageRequest,
        crate::PendingStorageTransfer<CommitRecordPhase>,
    ) {
        let request = crate::StorageRequest::Flush {
            target: self.journal_target,
        };
        let next = CommitRecordPhase {
            request: self.commit_write,
            journal_target: self.journal_target,
            durable: self.durable,
        };
        crate::PendingStorageTransfer::submit(request, next)
    }
}

/// Single commit-record write preceding the commit durability flush.
#[derive(Debug)]
pub struct CommitRecordPhase {
    /// Owned commit-record request.
    request: crate::StorageRequest,
    /// Journal device flushed after the commit record.
    journal_target: crate::StorageTarget,
    /// Sealed durable mutation state.
    durable: PreparedMutationPublication,
}

impl CommitRecordPhase {
    /// Transfers the commit record; its flush continuation requires successful write completion.
    #[must_use]
    pub fn submit(
        self,
    ) -> (
        crate::StorageRequest,
        crate::PendingStorageTransfer<CommitDurability>,
    ) {
        let next = CommitDurability {
            journal_target: self.journal_target,
            durable: self.durable,
        };
        crate::PendingStorageTransfer::submit(self.request, next)
    }
}

/// Continuation awaiting the flush that makes a commit record durable.
#[derive(Debug)]
pub struct CommitDurability {
    /// Journal device selected for the final commit flush.
    journal_target: crate::StorageTarget,
    /// Mutation revealed only after the flush succeeds.
    durable: PreparedMutationPublication,
}

impl CommitDurability {
    /// Issues the barrier whose successful completion establishes commit durability.
    #[must_use]
    pub fn submit(self) -> (crate::StorageRequest, PendingCommitDurability) {
        let request = crate::StorageRequest::Flush {
            target: self.journal_target,
        };
        let (request, pending) = crate::PendingStorageTransfer::submit(request, self.durable);
        (request, PendingCommitDurability(pending))
    }
}

/// Outstanding commit flush and the only continuation that can make the commit visible.
#[derive(Debug)]
pub struct PendingCommitDurability(crate::PendingStorageTransfer<PreparedMutationPublication>);

impl PendingCommitDurability {
    /// Constructs durable publication authority from the completed commit flush.
    /// # Errors
    /// A failed or mismatched completion consumes the continuation.
    pub fn complete(self, completion: crate::StorageCompletion) -> Result<DurableMutation> {
        self.0.complete(completion).map(DurableMutation)
    }
}

/// Continuation requiring a filesystem flush after all home blocks complete.
#[derive(Debug)]
pub struct HomeBlockDurability {
    /// Clean journal-superblock request issued after home-block durability.
    clean_write: crate::StorageRequest,
    /// Journal target flushed after the clean write.
    journal_target: crate::StorageTarget,
    /// Clean publication state.
    clean_journal: PreparedCleanJournal,
    /// Overlay-free epoch publication state.
    checkpointed_epoch: CommittedEpoch,
}

impl HomeBlockDurability {
    /// Issues the home-block durability barrier before the clean journal record.
    #[must_use]
    pub fn submit(
        self,
    ) -> (
        crate::StorageRequest,
        crate::PendingStorageTransfer<CleanJournalRecordPhase>,
    ) {
        let request = crate::StorageRequest::Flush {
            target: crate::StorageTarget::Filesystem,
        };
        let next = CleanJournalRecordPhase {
            request: self.clean_write,
            journal_target: self.journal_target,
            clean_journal: self.clean_journal,
            checkpointed_epoch: self.checkpointed_epoch,
        };
        crate::PendingStorageTransfer::submit(request, next)
    }
}

/// Single clean-journal superblock write.
#[derive(Debug)]
pub struct CleanJournalRecordPhase {
    /// Owned clean-superblock request.
    request: crate::StorageRequest,
    /// Journal device flushed after this request.
    journal_target: crate::StorageTarget,
    /// Clean journal coordinator state.
    clean_journal: PreparedCleanJournal,
    /// Overlay-free committed epoch.
    checkpointed_epoch: CommittedEpoch,
}

impl CleanJournalRecordPhase {
    /// Transfers the clean record while retaining its final durability barrier.
    #[must_use]
    pub fn submit(
        self,
    ) -> (
        crate::StorageRequest,
        crate::PendingStorageTransfer<CleanJournalDurability>,
    ) {
        let next = CleanJournalDurability {
            journal_target: self.journal_target,
            clean_journal: self.clean_journal,
            checkpointed_epoch: self.checkpointed_epoch,
        };
        crate::PendingStorageTransfer::submit(self.request, next)
    }
}

/// Continuation awaiting the flush that makes the clean journal state durable.
#[derive(Debug)]
pub struct CleanJournalDurability {
    /// Journal device selected for the clean-state flush.
    journal_target: crate::StorageTarget,
    /// Clean journal coordinator state.
    clean_journal: PreparedCleanJournal,
    /// Overlay-free epoch publication state.
    checkpointed_epoch: CommittedEpoch,
}

impl CleanJournalDurability {
    /// Issues the final journal barrier; publication becomes available only after completion.
    #[must_use]
    pub fn submit(self) -> (crate::StorageRequest, PendingCleanJournalDurability) {
        let request = crate::StorageRequest::Flush {
            target: self.journal_target,
        };
        let (request, pending) = crate::PendingStorageTransfer::submit(request, self);
        (request, PendingCleanJournalDurability(pending))
    }
}

/// Outstanding clean-journal flush and its overlay-free successor.
#[derive(Debug)]
pub struct PendingCleanJournalDurability(crate::PendingStorageTransfer<CleanJournalDurability>);

impl PendingCleanJournalDurability {
    /// Constructs the clean publication only after the matching journal flush.
    /// # Errors
    /// A failed or mismatched completion consumes the continuation.
    pub fn complete(self, completion: crate::StorageCompletion) -> Result<CheckpointPublication> {
        let prepared = self.0.complete(completion)?;
        Ok(CheckpointPublication {
            clean_journal: prepared.clean_journal.into_clean(),
            checkpointed_epoch: prepared.checkpointed_epoch,
        })
    }
}

/// Checkpoint whose home blocks and clean journal record have completed all durability barriers.
#[derive(Debug)]
pub struct CheckpointPublication {
    /// Journal space released only by publication into its owning coordinator.
    clean_journal: Journal<CleanJournal>,
    /// Overlay-free epoch corresponding to the completed home-block checkpoint.
    checkpointed_epoch: CommittedEpoch,
}

impl MutationResolvePass<'_, '_, '_> {
    /// Sets one inode's project and, for directories, whether future children inherit it.
    ///
    /// # Errors
    /// Rejects a missing project feature, inheritance on a non-directory or a nonzero ID
    /// that would overwrite existing inline attributes. Loading and staging the inode,
    /// checking metadata policy or updating its change time can also fail.
    pub fn set_project_attributes(
        &mut self,
        node: TransactionNode,
        project: crate::ProjectAttributes,
    ) -> Result<()> {
        self.edit(|pass| {
            if !pass.mutation.volume.superblock.has_projects() {
                return Err(Error::UnsupportedWriteFeature);
            }
            let (edit, mut raw) = pass.mutation.edit_live_inode(node.inode())?;
            let inode = raw.parse()?;
            let _metadata = inode.metadata_mutation()?;
            if project.inherit && inode.kind() != InodeKind::Directory {
                return Err(Error::WrongInodeKind);
            }
            raw.set_project_attributes(project)?;
            raw.touch_metadata(pass.now)?;
            pass.mutation.inode_updates.finish_edit(edit, raw.into())
        })
    }
    /// Runs a staging operation while retaining failure and completion authority in this pass.
    /// # Errors
    /// Returns the first rejected operation's error, including failures handled by nested callers.
    fn edit<T>(&mut self, edit: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let outer = match self.state {
            MutationState::Ready => {
                self.state = MutationState::Editing;
                true
            }
            MutationState::Editing => false,
            MutationState::Rejected(error) => return Err(error),
        };
        let result = edit(self);
        if let Err(error) = &result
            && !matches!(self.state, MutationState::Rejected(_))
        {
            self.state = MutationState::Rejected(*error);
        }
        if let MutationState::Rejected(error) = self.state {
            return Err(error);
        }
        if outer {
            self.state = MutationState::Ready;
        }
        result
    }

    /// Observes initialized contiguous payload from this pass's latest staged inode and extents.
    /// The result is provisional until commit; it grants no direct-I/O or allocation authority.
    /// # Errors
    /// Requires a published mount and a nonempty, fully initialized contiguous allocation. A
    /// non-file, protected or data-journaled inode, file privileges or `security.capability`
    /// prevents admission. Inode, xattr and extent reads can also fail.
    pub fn contiguous_file_storage(
        &mut self,
        file: FileNodeId,
    ) -> Result<super::node::ContiguousFileStorage> {
        self.edit(|pass| {
            let (_, storage) = pass.contiguous_file_allocation(file, None)?;
            storage.ok_or(Error::InvalidWriteRange)
        })
    }

    /// Revalidates a core-issued physical initialization observation while its fixed-map owner
    /// excludes allocation retirement, inode reuse and independent mapping/protection changes.
    /// Unwritten extents beyond EOF retain raw initialized bytes but cannot recreate this fact.
    /// # Errors
    /// Rejects a missing or ineligible file, a different mount, inode, generation or physical
    /// origin, or a retained prefix that no longer covers EOF or fits the allocation. The
    /// prefix must still be contiguous. Inode, xattr and extent reads can fail.
    pub fn retained_contiguous_file_storage(
        &mut self,
        file: FileNodeId,
        retained: super::node::ContiguousFileStorage,
    ) -> Result<super::node::ContiguousFileStorage> {
        self.edit(|pass| {
            let (_, storage) = pass.contiguous_file_allocation(file, Some(retained))?;
            storage.ok_or(Error::InvalidWriteRange)
        })
    }

    /// Returns the validated inode together with its possibly empty initialized allocation.
    /// # Errors
    /// Rejects a non-file, `security.capability` or a missing publication identity. Propagates
    /// inode, xattr and mapping errors. A retained observation also requires a nonempty map
    /// with the same physical origin.
    fn contiguous_file_allocation(
        &mut self,
        file: FileNodeId,
        retained: Option<super::node::ContiguousFileStorage>,
    ) -> Result<(Inode, Option<super::node::ContiguousFileStorage>)> {
        let raw = self.mutation.raw_inode_for_policy(file.inode())?;
        let inode = raw.parse()?;
        if inode.kind() != InodeKind::File {
            return Err(Error::WrongInodeKind);
        }
        if self
            .mutation
            .xattr_set_for_raw_inode(&raw)?
            .public()
            .entries()
            .any(|(name, _)| {
                name.namespace() == crate::XattrNamespace::Security && name.local() == b"capability"
            })
        {
            return Err(Error::UnsupportedInodeMutation);
        }
        let context = self.mutation.volume.extent_tree_context(&inode);
        let size = self.mutation.volume.superblock.block_size();
        let mount = self
            .mutation
            .volume
            .published_epoch()
            .ok_or(Error::InvalidWriteRange)?
            .mount;
        let mut source = TransactionExtentSource {
            device: &mut self.mutation.volume.device,
            staged: &self.mutation.extent_updates,
            block_size: size,
        };
        let storage = super::read::initialized_contiguous_storage(
            &inode,
            size,
            context,
            &mut source,
            mount,
            retained,
        )?;
        if retained.is_some_and(|retained| {
            storage.is_none_or(|storage| storage.physical() != retained.physical())
        }) {
            return Err(Error::ClusterReferenceConflict);
        }
        Ok((inode, storage))
    }

    /// Observes this pass's latest staged inode metadata.
    ///
    /// This is distinct from `CommittedReadPass`: callers use it to prepare post-commit state,
    /// never to acknowledge the uncommitted mutation to another observer.
    /// # Errors
    ///
    /// Returns an error if the inode was deleted, storage cannot be read, or metadata is invalid.
    pub fn staged_node_metadata(&mut self, node: NodeId) -> Result<NodeMetadataSnapshot> {
        self.edit(|pass| {
            let mutation = &mut pass.mutation;
            let id = node.inode();
            if let Some(record) = mutation.inode_updates.find(id) {
                return mutation.node_metadata_snapshot(record.live()?);
            }
            let record = mutation.volume.read_live_inode_record(id)?;
            mutation.node_metadata_snapshot(&record)
        })
    }

    /// Reads opaque public xattrs from the latest staged inode and external xattr block.
    /// # Errors
    /// Returns a deleted/malformed inode, xattr-storage or allocation failure.
    pub fn staged_xattrs(&mut self, node: NodeId) -> Result<XattrSet> {
        self.edit(|pass| {
            let record = pass.mutation.raw_inode_for_policy(node.inode())?;
            Ok(pass
                .mutation
                .xattr_set_for_raw_inode(&record)?
                .into_public())
        })
    }

    /// Selects a staged or committed inode for POSIX metadata mutation.
    ///
    /// # Errors
    /// Returns an error when the inode cannot be read or carries mutation
    /// semantics outside the write domain.
    pub fn node(&mut self, id: NodeId) -> Result<TransactionNode> {
        self.edit(|pass| {
            let inode = pass.mutation.inode_for_policy(id.inode())?;
            let _metadata = inode.metadata_mutation()?;
            match (id, inode.kind()) {
                (NodeId::File(_), InodeKind::File)
                | (NodeId::Directory(_), InodeKind::Directory)
                | (NodeId::Symlink(_), InodeKind::Symlink) => Ok(TransactionNode { id }),
                _ => Err(Error::WrongInodeKind),
            }
        })
    }

    /// Selects a staged or committed regular file for mutation.
    ///
    /// # Errors
    /// Returns an error when the inode is not a regular file or cannot be read.
    pub fn file(&mut self, id: FileNodeId) -> Result<TransactionFile> {
        self.edit(|pass| {
            let inode = pass.mutation.inode_for_policy(id.inode())?;
            if inode.kind() != InodeKind::File {
                return Err(Error::WrongInodeKind);
            }
            Ok(TransactionFile { id })
        })
    }

    /// Selects a directory for mutation.
    ///
    /// # Errors
    /// Returns an error when the inode is not a directory or cannot be read.
    pub fn directory(&mut self, id: DirectoryNodeId) -> Result<TransactionDirectory> {
        self.edit(|pass| {
            let inode = pass.mutation.inode_for_policy(id.inode())?;
            if inode.kind() != InodeKind::Directory {
                return Err(Error::WrongInodeKind);
            }
            Ok(TransactionDirectory { id })
        })
    }

    /// Selects a symbolic link for mutation.
    ///
    /// # Errors
    /// Returns an error when the inode is not a symbolic link or carries
    /// mutation semantics outside the write domain.
    pub fn symlink(&mut self, id: SymlinkNodeId) -> Result<TransactionSymlink> {
        self.edit(|pass| {
            let inode = pass.mutation.inode_for_policy(id.inode())?;
            if inode.kind() != InodeKind::Symlink {
                return Err(Error::WrongInodeKind);
            }
            pass.require_file_data_mutation(&inode)?;
            Ok(TransactionSymlink { id })
        })
    }

    /// Selects a regular file or symbolic link as a hard-link source.
    ///
    /// # Errors
    /// Returns an error when the typed identity does not match the inode or names a directory.
    pub fn hard_link_source(&mut self, id: HardLinkNodeId) -> Result<TransactionHardLinkSource> {
        self.edit(|pass| {
            let inode = pass.mutation.inode_for_policy(id.inode())?;
            let _namespace = inode.namespace_mutation()?;
            match (id, inode.kind()) {
                (HardLinkNodeId::File(_), InodeKind::File)
                | (HardLinkNodeId::Symlink(_), InodeKind::Symlink) => {}
                (HardLinkNodeId::File(_), InodeKind::Directory | InodeKind::Symlink)
                | (HardLinkNodeId::Symlink(_), InodeKind::File | InodeKind::Directory) => {
                    return Err(Error::WrongInodeKind);
                }
            }
            Ok(TransactionHardLinkSource { id })
        })
    }

    /// Updates POSIX owner and permission state representable by ext4 inode fields.
    /// Changing a non-directory's owner or group retires executable setid bits and file
    /// capabilities. Directory inheritance bits and non-executable setgid remain intact.
    ///
    /// # Errors
    /// Returns inode-policy, xattr, allocation or serialization failures before commit.
    pub fn set_posix_security(
        &mut self,
        node: TransactionNode,
        security: Ext4Security,
    ) -> Result<()> {
        self.edit(|pass| {
            let (edit, mut raw_inode) = pass.mutation.edit_live_inode(node.inode())?;
            let inode = raw_inode.parse()?;
            let _metadata = inode.metadata_mutation()?;
            // Privilege retirement resolves its own attributes after the owner change.
            {
                let mut xattrs = pass.mutation.xattr_set_for_raw_inode(&raw_inode)?;
                if let Some(mut acl) = AclKind::Access.read(xattrs.public())? {
                    acl.chmod(security.permissions());
                    xattrs
                        .public_mut()
                        .insert(AclKind::Access.name()?, acl.value()?)?;
                    pass.mutation
                        .store_xattr_set(&mut raw_inode, xattrs, None)?;
                }
            }
            raw_inode.set_owner(security.owner())?;
            raw_inode.set_permissions(security.permissions())?;
            if security.owner() != inode.security().owner() && inode.kind() != InodeKind::Directory
            {
                pass.mutation.retire_file_privileges(&mut raw_inode)?;
            }
            raw_inode.touch_metadata(pass.now)?;
            pass.mutation
                .inode_updates
                .finish_edit(edit, raw_inode.into())?;
            Ok(())
        })
    }

    /// Updates ext4 inode timestamps from a complete timestamp domain value.
    ///
    /// # Errors
    /// Propagates live-inode staging and metadata policy failures. Each requested time
    /// must fit its available fields; creation time is skipped if the field is absent.
    pub fn set_times(&mut self, node: TransactionNode, times: Ext4Times) -> Result<()> {
        self.edit(|pass| {
            let (edit, mut raw_inode) = pass.mutation.edit_live_inode(node.inode())?;
            let inode = raw_inode.parse()?;
            let _metadata = inode.metadata_mutation()?;
            raw_inode.set_ext4_times(times)?;
            pass.mutation
                .inode_updates
                .finish_edit(edit, raw_inode.into())?;
            Ok(())
        })
    }

    /// Records an inode status change at this transaction's time, leaving every other
    /// timestamp as staged. Callers that assign times exactly with [`Self::set_times`] and also
    /// require a status-change record apply this afterwards.
    ///
    /// # Errors
    /// Propagates live-inode staging and metadata policy failures, or an error encoding
    /// the transaction's change time in the available fields.
    pub fn touch_change_time(&mut self, node: TransactionNode) -> Result<()> {
        self.edit(|pass| {
            let (edit, mut raw_inode) = pass.mutation.edit_live_inode(node.inode())?;
            let inode = raw_inode.parse()?;
            let _metadata = inode.metadata_mutation()?;
            raw_inode.touch_metadata(pass.now)?;
            pass.mutation
                .inode_updates
                .finish_edit(edit, raw_inode.into())?;
            Ok(())
        })
    }

    /// Replaces the ext4 volume label stored in the primary superblock.
    /// # Errors
    /// Returns the first failure when this pass has already rejected a staging operation.
    pub fn set_volume_label(&mut self, label: Ext4VolumeLabel) -> Result<()> {
        self.edit(|pass| {
            pass.mutation.primary.label = Some(label);
            Ok(())
        })
    }

    /// Records a persistent filesystem-check requirement in the journaled superblock.
    /// Session finalization preserves this explicit error state; an offline checker owns repair.
    /// # Errors
    /// Returns an already rejected or unavailable writable mutation pass.
    pub fn mark_volume_dirty(&mut self) -> Result<()> {
        self.edit(|pass| {
            pass.mutation.primary.mark_error = true;
            Ok(())
        })
    }

    /// Verifies directory-entry creation policy using the latest staged inode.
    /// # Errors
    ///
    /// Returns an error when the parent inode cannot be loaded from staged/device state or does not
    /// permit directory-entry creation.
    fn require_directory_entry_create_mutation(
        &mut self,
        inode_id: InodeId,
    ) -> Result<DirectoryEntryMutationCapability> {
        let inode = self.mutation.inode_for_policy(inode_id)?;
        self.require_directory_entry_create_mutation_for_inode(&inode)
    }

    /// Verifies directory-entry creation policy with mount-scoped fscrypt keys.
    /// # Errors
    ///
    /// Returns an error when `inode` is not a directory, lacks a required fscrypt key, or its
    /// storage policy rejects entry creation.
    fn require_directory_entry_create_mutation_for_inode(
        &mut self,
        inode: &Inode,
    ) -> Result<DirectoryEntryMutationCapability> {
        if inode.kind() != InodeKind::Directory {
            return Err(Error::WrongInodeKind);
        }
        if inode.protection().is_encrypted() {
            let _key = self.mutation.fscrypt_key_for_inode(inode)?;
        }
        inode.directory_entry_mutation()
    }

    /// Checks the parent kind and entry mutation flags for deletion. Unlike creation,
    /// this policy check does not look up a filename key.
    /// # Errors
    ///
    /// Returns an error when `inode` is not a directory or its storage policy rejects entry
    /// deletion.
    fn require_directory_entry_delete_mutation_for_inode(
        &self,
        inode: &Inode,
    ) -> Result<DirectoryEntryMutationCapability> {
        if inode.kind() != InodeKind::Directory {
            return Err(Error::WrongInodeKind);
        }
        inode.directory_entry_mutation()
    }

    /// Applies the entry creation checks to the source directory before rename.
    /// # Errors
    ///
    /// Rejects a non-directory, failed key lookup for an encrypted source, or a source
    /// whose inode flags prohibit entry mutation.
    fn require_directory_entry_rename_mutation_for_inode(
        &mut self,
        inode: &Inode,
    ) -> Result<DirectoryEntryMutationCapability> {
        self.require_directory_entry_create_mutation_for_inode(inode)
    }

    /// Applies the entry creation checks to the destination before replacement.
    /// # Errors
    ///
    /// Rejects a non-directory, failed key lookup for an encrypted target, or a target
    /// whose inode flags prohibit entry mutation.
    fn require_directory_entry_replace_mutation_for_inode(
        &mut self,
        inode: &Inode,
    ) -> Result<DirectoryEntryMutationCapability> {
        self.require_directory_entry_create_mutation_for_inode(inode)
    }

    /// Builds the fscrypt context inherited by a new child of this directory.
    /// # Errors
    ///
    /// Returns an error when the encrypted parent has no mounted master key or a new file nonce
    /// cannot be generated.
    fn inherited_fscrypt_context(&mut self, parent: &Inode) -> Result<Option<FscryptContextV2>> {
        if !parent.protection().is_encrypted() {
            return Ok(None);
        }
        let policy = self.mutation.fscrypt_key_for_inode(parent)?.policy();
        let mut nonce = [0_u8; 16];
        self.crypto.fill_random(&mut nonce)?;
        let nonce = FscryptFileNonce::new(nonce);
        Ok(Some(FscryptContextV2::new(policy, nonce)))
    }

    /// Stores an inherited fscrypt context on a newly-initialized live inode.
    /// # Errors
    ///
    /// Returns an error when xattr mutation is unsupported, the encryption flag cannot be written,
    /// or the context cannot be stored in inode xattr storage.
    fn apply_fscrypt_context(
        &mut self,
        raw_inode: &mut LiveInodeRecord,
        context: Option<FscryptContextV2>,
    ) -> Result<()> {
        let Some(context) = context else {
            return Ok(());
        };
        self.mutation.require_xattr_mutation()?;
        raw_inode.mark_encrypted()?;
        let mut set = self.mutation.xattr_set_for_raw_inode(raw_inode)?;
        set.set_encryption_context(XattrValue::new(&context.to_bytes()?)?);
        self.mutation.store_xattr_set(raw_inode, set, None)
    }
}

impl MutationResolvePass<'_, '_, '_> {
    /// Retains a committed directory relation until its mutation intent can revalidate it.
    /// # Errors
    /// Returns allocation failure without accepting an untracked dependency.
    fn observe_directory(&mut self, directory: DirectoryNodeId) -> Result<()> {
        self.edit(|pass| {
            if !pass
                .mutation
                .directory_dependencies
                .contains(&directory.inode())
            {
                pass.mutation
                    .directory_dependencies
                    .try_push(directory.inode())?;
            }
            Ok(())
        })
    }
}

impl super::CommittedReadPass for MutationResolvePass<'_, '_, '_> {
    fn load_access(&mut self, node: NodeId) -> Result<Ext4Access> {
        self.mutation.volume.load_access(node)
    }
    fn child_access(
        &mut self,
        parent: DirectoryNodeId,
        security: Ext4Security,
    ) -> Result<Ext4Access> {
        self.mutation.volume.child_access(parent, security)
    }

    fn load_file(&mut self, id: FileNodeId) -> Result<FileNode> {
        self.mutation.volume.load_file(id)
    }

    fn load_directory(&mut self, id: DirectoryNodeId) -> Result<DirectoryNode> {
        self.observe_directory(id)?;
        self.mutation.volume.load_directory(id)
    }

    fn load_symlink(&mut self, id: SymlinkNodeId) -> Result<SymlinkNode> {
        self.mutation.volume.load_symlink(id)
    }

    fn load_inode_metadata(&mut self, inode: InodeId) -> Result<NodeMetadataSnapshot> {
        self.mutation.volume.load_inode_metadata(inode)
    }

    fn read_xattrs(&mut self, node: NodeId) -> Result<XattrSet> {
        self.mutation.volume.read_inode_xattrs(node.inode())
    }

    fn read_xattr(&mut self, node: NodeId, name: &XattrName) -> Result<Option<XattrValue>> {
        self.mutation.volume.read_inode_xattr(node.inode(), name)
    }

    fn read_file(
        &mut self,
        file: FileNodeId,
        offset: FileOffset,
        out: &mut [u8],
    ) -> Result<ReadBytes> {
        let file = self.mutation.volume.load_file(file)?;
        self.mutation
            .volume
            .read_file(&file, offset, out, self.crypto)
    }

    fn read_symlink(&mut self, symlink: SymlinkNodeId) -> Result<Vec<u8>> {
        let symlink = self.mutation.volume.load_symlink(symlink)?;
        self.mutation.volume.read_symlink(&symlink)
    }

    fn next_directory_entry(
        &mut self,
        reader: &mut DirectoryReader,
    ) -> Result<Option<ScannedDirectoryEntry>> {
        self.observe_directory(reader.directory())?;
        self.mutation
            .volume
            .next_directory_entry(reader, self.crypto)
    }

    fn read_hard_links(&mut self, target: HardLinkNodeId) -> Result<HardLinks> {
        let links = self.mutation.volume.read_hard_links(target, self.crypto)?;
        for link in links.entries() {
            self.observe_directory(link.parent())?;
        }
        Ok(links)
    }

    fn lookup_child(&mut self, parent: DirectoryNodeId, name: &Ext4Name) -> Result<ChildLookup> {
        self.observe_directory(parent)?;
        let parent = self.mutation.volume.load_directory(parent)?;
        self.mutation
            .volume
            .lookup_child(&parent, name, self.crypto)
    }
}

impl<'storage, 'epoch, 'crypto> MutationResolvePass<'storage, 'epoch, 'crypto> {
    /// Starts an empty mutation resolve pass against one committed epoch.
    pub(super) fn begin(
        volume: EpochReadView<'storage, 'epoch>,
        now: Ext4Timestamp,
        crypto: &'crypto mut dyn CryptographicOperation,
        exclusions: super::trim::AllocationExclusions,
    ) -> Self {
        Self {
            state: MutationState::Ready,
            mutation: MetadataMutation::begin(
                volume,
                AllocationExclusionSource::Discard(exclusions),
            ),
            now,
            crypto,
        }
    }
}

impl<'storage, 'epoch> MetadataMutation<'storage, 'epoch> {
    /// Starts restart-local staging with no payload cryptographic authority.
    fn begin(
        volume: EpochReadView<'storage, 'epoch>,
        allocation: AllocationExclusionSource,
    ) -> Self {
        Self {
            allocation,
            volume,
            inode_updates: inodes::StagedInodes::default(),
            block_bitmap_updates: Vec::new(),
            unchanged_block_bitmap_dependencies: Vec::new(),
            inode_bitmap_updates: Vec::new(),
            directory_updates: Vec::new(),
            extent_updates: Vec::new(),
            xattr_updates: Vec::new(),
            group_deltas: Vec::new(),
            file_writes: Vec::new(),
            cluster_deltas: Vec::new(),
            zero_retirement_ranges: Vec::new(),
            completion_durability: MutationCompletionDurability::JournalCommit,
            primary: SuperblockUpdate::EMPTY,
            directory_dependencies: Vec::new(),
            quota_limits: Vec::new(),
            user_quota: crate::QuotaPolicy::default(),
            user_observer: None,
        }
    }
}
impl MetadataMutation<'_, '_> {
    /// Verifies that the mounted profile admits xattr storage mutation.
    /// # Errors
    ///
    /// Returns an error when mounted xattr feature flags do not permit xattr storage mutation.
    fn require_xattr_mutation(&self) -> Result<()> {
        self.volume.superblock.xattr_mutation().require_supported()
    }

    /// Computes mounted cluster state after a successful commit.
    /// # Errors
    ///
    /// Returns an error when staged cluster deltas conflict or the superblock free-cluster delta
    /// cannot be applied.
    fn committed_cluster_state(&self) -> Result<(ClusterReferenceIndex, Superblock)> {
        let clusters = self
            .volume
            .committed_clusters()?
            .with_deltas(&self.cluster_deltas)?;
        Ok((clusters, self.committed_superblock()?))
    }

    /// Computes committed counters and metadata in the superblock.
    /// # Errors
    /// Returns an error when free-cluster or free-inode deltas cannot be applied.
    fn committed_superblock(&self) -> Result<Superblock> {
        self.primary.apply(self.volume.superblock)
    }

    /// Returns the staged inode record when present, otherwise the device image.
    /// # Errors
    ///
    /// Returns an error when an existing staged record is deleted or the live inode cannot be read
    /// from the mounted device.
    fn raw_inode_for_policy(&mut self, inode_id: InodeId) -> Result<LiveInodeRecord> {
        if let Some(raw_inode) = self.inode_updates.find(inode_id) {
            return raw_inode.clone_live();
        }
        self.volume.read_live_inode_record(inode_id)
    }

    /// Parses the staged live record without cloning it, or reads the committed live record.
    /// # Errors
    /// Returns a non-live staged record, committed read, or inode parse failure.
    fn inode_for_policy(&mut self, inode_id: InodeId) -> Result<Inode> {
        if let Some(record) = self.inode_updates.find(inode_id) {
            return record.live()?.parse();
        }
        self.volume.read_inode_record(inode_id)
    }

    /// Loads a mutable extent tree for an inode selected by this transaction.
    /// # Errors
    ///
    /// Returns an error when the inode does not expose a supported extent root or its extent tree
    /// cannot be loaded.
    fn mutable_extent_tree(&mut self, inode: &Inode) -> Result<MutableExtentTree> {
        let context = self.volume.extent_tree_context(inode);
        let block_size = self.volume.superblock.block_size();
        let mut source = TransactionExtentSource {
            device: &mut self.volume.device,
            staged: &self.extent_updates,
            block_size,
        };
        MutableExtentTree::load_inode_tree(inode.extent_root()?, block_size, &mut source, context)
    }

    /// Stages an updated extent tree and adjusts its metadata block ownership.
    /// # Errors
    ///
    /// Returns an error when metadata block allocation or release fails, extent serialization fails,
    /// or the updated inode block charge cannot be represented.
    fn stage_extent_tree(
        &mut self,
        raw_inode: &mut impl ExtentInodeRecord,
        mut tree: MutableExtentTree,
    ) -> Result<()> {
        let block_size = self.volume.superblock.block_size();
        let required = tree.required_metadata_blocks(block_size)?;
        let mut metadata_blocks = tree.take_metadata_blocks();
        while metadata_blocks.len() < required {
            metadata_blocks.try_push(self.allocate_cluster()?)?;
        }
        while metadata_blocks.len() > required {
            let block = metadata_blocks.pop().ok_or(Error::InvalidExtentTree)?;
            self.release_cluster_reference(block)?;
        }
        tree.set_metadata_blocks(metadata_blocks);

        let data = raw_inode.data()?;
        let serialized = tree.serialize(
            block_size,
            crate::volume::orphan::extent_context(self.volume.superblock, &data),
        )?;
        self.stage_serialized_extent_tree(raw_inode, serialized)?;
        self.set_inode_allocation_size(raw_inode, Some(&tree))
    }

    /// Recomputes and writes the allocation charge for one inode.
    /// # Errors
    ///
    /// Returns an error when inode-owned blocks cannot be mapped to allocation clusters or the
    /// resulting charge cannot be represented by the mounted inode encoding.
    fn set_inode_allocation_size(
        &mut self,
        raw_inode: &mut impl ExtentInodeRecord,
        tree: Option<&MutableExtentTree>,
    ) -> Result<()> {
        let allocation_size = self.inode_allocation_size(raw_inode, tree)?;
        let encoded = self
            .volume
            .superblock
            .inode_data_encoding()
            .encode_allocation_size(allocation_size)?;
        raw_inode.set_encoded_allocation_size(encoded)
    }

    /// Counts inode-owned clusters and each external attribute value's owner charge.
    /// # Errors
    ///
    /// Returns malformed or unreadable attributes, arithmetic overflow or an inode-owned block
    /// that cannot be mapped to mounted cluster geometry.
    fn inode_allocation_size(
        &mut self,
        raw_inode: &impl ExtentInodeRecord,
        tree: Option<&MutableExtentTree>,
    ) -> Result<FileAllocationSize> {
        let superblock = self.volume.superblock;
        let value_inodes =
            superblock.attribute_value_storage() == xattr_storage::AttributeValueStorage::Inodes;
        let mut attribute_bytes = if value_inodes {
            xattr_storage::parse_inline_xattrs(raw_inode.inline_xattr_region()?)?
                .attribute_value_allocation(superblock)?
                .bytes()
        } else {
            0
        };
        // The xattr address comes from the in-memory inode. Defer its error until after tree validation.
        let xattr_block = raw_inode.xattr_block();
        let allocation_size_from_blocks = |blocks: u64, attribute_bytes| {
            let bytes = blocks
                .checked_mul(u64::from(superblock.block_size().bytes()))
                .and_then(|bytes| bytes.checked_add(attribute_bytes))
                .ok_or(Error::ArithmeticOverflow)?;
            Ok(FileAllocationSize::from_bytes(bytes))
        };
        if let (Some(tree), Ok(None)) = (tree, xattr_block)
            && tree.metadata_blocks().is_empty()
        {
            match tree.extents() {
                [extent] => {
                    let range = InodeAllocationClusterRange::from_extent(superblock, *extent)?;
                    return allocation_size_from_blocks(
                        range.charged_blocks(superblock)?,
                        attribute_bytes,
                    );
                }
                [first, second] => {
                    let mut ranges = [
                        InodeAllocationClusterRange::from_extent(superblock, *first)?,
                        InodeAllocationClusterRange::from_extent(superblock, *second)?,
                    ];
                    let blocks =
                        InodeAllocationClusterRange::charged_union_blocks(&mut ranges, superblock)?;
                    return allocation_size_from_blocks(blocks, attribute_bytes);
                }
                _ => {}
            }
        }
        let mut ranges = Vec::new();
        let mut push_range = |range| {
            if ranges.is_empty()
                && let Ok(block) = xattr_block
            {
                let tree_count = tree.map_or(Some(0), |tree| {
                    tree.extents()
                        .len()
                        .checked_add(tree.metadata_blocks().len())
                });
                if let Some(count) =
                    tree_count.and_then(|n| n.checked_add(usize::from(block.is_some())))
                {
                    // A failed hint must not preempt later range checks or ordinary fallible growth.
                    let _hint = ranges.try_reserve_exact(count);
                }
            }
            ranges.try_push(range)
        };
        if let Some(tree) = tree {
            for extent in tree.extents().iter().copied() {
                push_range(InodeAllocationClusterRange::from_extent(
                    superblock, extent,
                )?)?;
            }
            for block in tree.metadata_blocks().iter().copied() {
                push_range(InodeAllocationClusterRange::from_block(superblock, block)?)?;
            }
        }
        if let Some(block) = xattr_block? {
            push_range(InodeAllocationClusterRange::from_block(superblock, block)?)?;
            if value_inodes {
                let charge = xattr::with_xattr_image(
                    &mut self.volume,
                    &self.xattr_updates,
                    block,
                    |bytes| {
                        xattr_storage::parse_external_xattr_block(bytes, block, &superblock)?
                            .attribute_value_allocation(superblock)
                    },
                )?;
                attribute_bytes = attribute_bytes
                    .checked_add(charge.bytes())
                    .ok_or(Error::ArithmeticOverflow)?;
            }
        }
        let blocks = InodeAllocationClusterRange::charged_union_blocks(&mut ranges, superblock)?;
        allocation_size_from_blocks(blocks, attribute_bytes)
    }

    /// Writes the serialized inode root, then transfers external blocks into staging.
    /// # Errors
    ///
    /// Returns an error when the inode-root extent payload cannot be written or staging cannot grow.
    fn stage_serialized_extent_tree(
        &mut self,
        raw_inode: &mut impl ExtentInodeRecord,
        serialized: SerializedExtentTree,
    ) -> Result<()> {
        raw_inode.set_extent_root_bytes(serialized.inode_root())?;
        for image in serialized.into_external_blocks() {
            let (block, bytes) = image.into_parts();
            // External serialization supplies the whole block. Replacing its first staged
            // image keeps the block's order without retaining an obsolete postimage.
            if let Some(staged) = self
                .extent_updates
                .iter_mut()
                .find(|image| image.block == block)
            {
                staged.bytes = bytes;
            } else {
                self.extent_updates.try_push(BlockImage { block, bytes })?;
            }
        }
        Ok(())
    }

    /// Increments a directory inode link count and updates timestamps.
    /// # Errors
    ///
    /// Returns an error when the directory inode cannot be staged, its link count is saturated, or
    /// timestamps cannot be written.
    fn increment_directory_links(&mut self, inode_id: InodeId, now: Ext4Timestamp) -> Result<()> {
        let (edit, mut raw_inode) = self.edit_live_inode(inode_id)?;
        raw_inode.increment_directory_links()?;
        raw_inode.touch_metadata(now)?;
        self.inode_updates.finish_edit(edit, raw_inode.into())?;
        Ok(())
    }

    /// Decrements a directory inode link count and updates timestamps.
    /// # Errors
    ///
    /// Returns an error when the directory inode cannot be staged or the decremented link count and
    /// timestamps cannot be written.
    fn decrement_directory_links(&mut self, inode_id: InodeId, now: Ext4Timestamp) -> Result<()> {
        let (edit, mut raw_inode) = self.edit_live_inode(inode_id)?;
        raw_inode.decrement_directory_links()?;
        raw_inode.touch_metadata(now)?;
        self.inode_updates.finish_edit(edit, raw_inode.into())?;
        Ok(())
    }

    /// Stages a live predecessor once, preserving the pass's zero-on-deallocation observation.
    /// # Errors
    /// Returns inode validation, lower read, or staging allocation failure.
    fn stage_live_inode(&mut self, id: InodeId) -> Result<()> {
        if self.inode_updates.find(id).is_none() {
            let record = self.volume.read_live_inode_record(id)?;
            if record.raw().flags()?.zero_on_deallocation() {
                self.register_zero_on_deallocation_for_staging(&record)?;
            }
            self.inode_updates.insert(record.into())?;
        }
        Ok(())
    }

    /// Acquires exclusive edit authority and a private working copy of one live inode.
    /// # Errors
    /// Returns a staging failure or rejects an incompatible or already edited record.
    fn edit_live_inode(&mut self, id: InodeId) -> Result<(inodes::InodeEdit, LiveInodeRecord)> {
        self.stage_live_inode(id)?;
        self.inode_updates.edit_live(id)
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fixture errors propagate"
)]
mod allocation_range_tests {
    use super::*;

    /// Builds a BIGALLOC volume with four blocks per cluster and only three in the last cluster.
    ///
    /// # Errors
    /// Propagates field encoding errors or rejection by the read-write superblock parser.
    pub(super) fn bigalloc_geometry() -> Result<Superblock> {
        let mut primary = [0_u8; 1024];
        for (offset, value) in [
            (0, 128),
            (4, 4095),
            (28, 2),
            (32, 8192),
            (36, 2048),
            (40, 128),
            (76, 1),
            (84, 11),
            (92, 4),
            (96, 0x42),
            (100, 0x200),
            (224, 8),
        ] {
            put_le_u32(&mut primary, DiskOffset::new(offset), value)?;
        }
        for (offset, value) in [(56, 0xef53), (58, 1), (88, 256)] {
            put_le_u16(&mut primary, DiskOffset::new(offset), value)?;
        }
        Superblock::parse_read_write(&primary)
    }

    /// # Errors
    /// Propagates geometry, extent construction or address resolution errors.
    /// # Panics
    /// Fails if the final three-block cluster changes physical coverage or initialization
    /// replaces the singleton extent storage.
    #[test]
    fn whole_initialized_prefix_keeps_the_partial_bigalloc_cluster() -> Result<()> {
        let geometry = bigalloc_geometry()?;
        let last = BlockAddress::new(4094);
        let cluster = geometry.cluster_of_block(last)?;
        let start = geometry.first_block_of_cluster(cluster)?;
        let blocks = geometry.blocks_in_cluster(cluster)?;
        assert_eq!(blocks, 3);
        let len = ExtentLength::new(u16::try_from(blocks).map_err(|_| Error::ArithmeticOverflow)?)?;
        let logical = LogicalBlock::from_u32(0);
        let mut tree = MutableExtentTree::from_extents(alloc::vec![Extent::uninitialized(
            logical, len, start
        )])?;
        let storage = tree.extents().as_ptr();
        for (prefix, state) in [
            (u64::from(blocks), ExtentInitialization::Initialized),
            (0, ExtentInitialization::Uninitialized),
        ] {
            tree.set_initialized_prefix(prefix)?;
            assert_eq!(tree.extents().as_ptr(), storage);
            let [extent] = tree.extents() else {
                return Err(Error::InvalidExtentTree);
            };
            assert_eq!(
                (
                    extent.physical_start(),
                    extent.len(),
                    extent.initialization()
                ),
                (start, len, state)
            );
            assert_eq!(tree.allocated_block(LogicalBlock::from_u32(2))?, Some(last));
            assert_eq!(geometry.cluster_of_block(extent.physical_start())?, cluster);
        }
        Ok(())
    }

    /// # Errors
    /// Returns an error if fixture setup or any allocation charge fails.
    /// # Panics
    /// Fails when overlapping coverage is charged twice or a physical gap or tail is mischarged.
    #[test]
    fn merged_allocation_charges_only_covered_clusters_and_the_partial_tail() -> Result<()> {
        let superblock = bigalloc_geometry()?;
        let range = |start, end| {
            InodeAllocationClusterRange::from_inclusive_clusters(
                ClusterAddress::new(start),
                ClusterAddress::new(end),
            )
        };
        let mut ranges = [
            range(19, 19)?,
            range(3, 6)?,
            range(1022, 1023)?,
            range(2, 4)?,
            range(7, 9)?,
            range(3, 3)?,
            range(20, 22)?,
        ];
        // [2, 10) and [19, 23) contribute 48 blocks; the two tail clusters contribute 7.
        assert_eq!(
            InodeAllocationClusterRange::charged_union_blocks(&mut ranges, superblock)?,
            55
        );
        assert_eq!(
            InodeAllocationClusterRange::charged_union_blocks(&mut [], superblock)?,
            0
        );
        assert_eq!(
            InodeAllocationClusterRange::charged_union_blocks(
                &mut [range(1023, 1023)?],
                superblock,
            )?,
            3
        );
        Ok(())
    }

    /// Checks coverage for single-block extents sharing a cluster or in reverse physical order.
    /// # Errors
    /// Propagates fixture, extent length or allocation-charge errors.
    /// # Panics
    /// Fails if the same partial cluster is double-charged, its tail is rounded up,
    /// or a gap between the ranges is charged.
    #[test]
    fn two_extent_allocation_charges_keep_partial_bigalloc_coverage() -> Result<()> {
        let superblock = bigalloc_geometry()?;
        let one = ExtentLength::new(1)?;
        let range = |logical, physical| {
            InodeAllocationClusterRange::from_extent(
                superblock,
                Extent::initialized(
                    LogicalBlock::from_u32(logical),
                    one,
                    BlockAddress::new(physical),
                ),
            )
        };
        let tail = range(0, 4092)?;
        // A second block in that cluster still costs three; a distinct earlier
        // cluster costs another four, whether or not it adjoins the last one.
        for (logical, physical, blocks) in [(2, 4094, 3), (4, 4088, 7), (4, 4084, 7)] {
            let mut ranges = [tail, range(logical, physical)?];
            assert_eq!(
                InodeAllocationClusterRange::charged_union_blocks(&mut ranges, superblock)?,
                blocks
            );
        }
        Ok(())
    }
}
