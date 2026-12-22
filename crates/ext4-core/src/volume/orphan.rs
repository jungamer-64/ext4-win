//! Mount-private orphan inventory and checkpointed cleanup ownership.

use crate::disk::block::{BlockAddress, BlockSize};
use crate::disk::endian::{DiskOffset, le_u32};
use crate::disk::storage::OperationDevice;
use crate::disk_format::extent::{ExtentTreeContext, exact_initialized_single_root_origin};
use crate::disk_format::inode::{
    Ext4LinkCount, FileAllocationSize, Inode, InodeGeneration, InodeId, InodeKind, InodeStorage,
};
use crate::disk_format::superblock::{ClusterAddress, MetadataChecksum, RecoveryState, Superblock};
use crate::disk_format::xattr as xattr_storage;
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use crate::volume::inode_record::{RawInodeRecord, RecoverableOrphanInode};
use crate::volume::view::EpochReadView;
use alloc::vec::Vec;

use crate::QuotaInodes;
use crate::disk_format::inode::InodeData;
use crate::disk_format::orphan::OrphanBlockContext;
use crate::disk_format::superblock::JournalMode;

/// Every block size admits at least this many tracker blocks.
const MIN_ORPHAN_BLOCK_LIMIT: u64 = 512;

/// Formatting tools choose tracker files of this size without regard to the block size.
const DEFAULT_ORPHAN_FILE_BYTES: u64 = 2 << 20;

/// Largest supported orphan file in filesystem blocks. The bound keeps a corrupt size from
/// consuming unbounded mount work and matches the largest tracker other implementations mount.
fn orphan_block_limit(block_size: BlockSize) -> u64 {
    DEFAULT_ORPHAN_FILE_BYTES
        .checked_div(u64::from(block_size.bytes()))
        .map_or(MIN_ORPHAN_BLOCK_LIMIT, |blocks| {
            blocks.max(MIN_ORPHAN_BLOCK_LIMIT)
        })
}

/// Conservative payload credits for group allocation metadata, extent pruning, inode tables,
/// the primary superblock and terminal orphan/xattr/inode-bitmap updates.
const ORPHAN_METADATA_BUDGET: usize = 32;

/// Each available quota domain contributes at most one existing quota record page to a
/// release batch. Reserve those blocks before submitting the first orphan transaction.
pub(super) fn orphan_metadata_budget(superblock: Superblock) -> usize {
    let quota_blocks = [
        crate::QuotaKind::User,
        crate::QuotaKind::Group,
        crate::QuotaKind::Project,
    ]
    .into_iter()
    .filter(|kind| superblock.quota_inode(*kind).is_some())
    .count();
    ORPHAN_METADATA_BUDGET.saturating_add(quota_blocks)
}

/// Admits complete secure-retirement batches under the same fixed journal credits as recovery.
/// One data reference plus the maximum pruned extent path can retire this many clusters. Each
/// needs its full zero payload, bitmap and descriptor; four further images cover the surviving
/// extent node, inode table, superblock and orphan tracker. Terminal xattr-block/inode reclamation
/// runs in a separate batch.
/// # Errors
/// Returns an unsupported policy before staging when the recovery batch cannot fit.
pub(super) fn require_zero_retirement_profile(superblock: Superblock) -> Result<()> {
    let retired_clusters = usize::from(crate::disk_format::extent::MAX_EXTENT_DEPTH)
        .checked_add(1)
        .ok_or(Error::ArithmeticOverflow)?;
    let images_per_cluster = usize::try_from(superblock.blocks_per_cluster().as_u32())
        .map_err(|_| Error::ArithmeticOverflow)?
        .checked_add(2)
        .ok_or(Error::ArithmeticOverflow)?;
    let required = retired_clusters
        .checked_mul(images_per_cluster)
        .and_then(|images| images.checked_add(4))
        .ok_or(Error::ArithmeticOverflow)?;
    if required > ORPHAN_METADATA_BUDGET {
        return Err(Error::UnsupportedInodeMutation);
    }
    Ok(())
}

/// Persistent location that must remain until the corresponding inode has finished recovery.
#[derive(Clone, Copy, Debug)]
pub(super) enum OrphanSource {
    /// Slot in an authenticated special-inode block.
    File {
        /// Physical block containing the authenticated slot.
        block: BlockAddress,
        /// Zero-based inode-number slot within the block payload.
        slot: usize,
        /// Special-inode checksum identity retained for exact removal.
        context: OrphanBlockContext,
    },
    /// Current fallback-chain head and its already validated successor.
    Chain {
        /// Successor encoded in the current inode's legacy deletion-time field.
        next: Option<InodeId>,
    },
}

/// One validated tracker-to-inode relation; storage is always re-read after a committed batch.
#[derive(Clone, Copy, Debug)]
pub(super) struct TrackedOrphan {
    /// Inode whose allocation is retained until cleanup completes.
    pub(super) inode: InodeId,
    /// Sole persistent entry granting cleanup authority.
    pub(super) source: OrphanSource,
}

/// Sorted immutable membership used while building the allocation ownership index.
#[derive(Debug)]
pub(super) struct ValidatedOrphanInventory {
    /// Unique inode identities, sorted for membership validation.
    entries: Vec<OrphanRecoveryTarget>,
    /// Fallback head, whose entries must be consumed in chain order.
    head: Option<InodeId>,
}

impl ValidatedOrphanInventory {
    /// No cleanup authority is admitted for this mount.
    pub(super) const fn empty() -> Self {
        Self {
            entries: Vec::new(),
            head: None,
        }
    }
    /// Validates the orphan-file format without acquiring cleanup authority over its inode entries.
    /// # Errors
    /// Returns file checksum, geometry, storage or allocation failures.
    pub(super) fn observe_file(volume: &mut EpochReadView<'_, '_>) -> Result<bool> {
        let mut empty = true;
        visit_orphan_file(volume, |_volume, _entry| {
            empty = false;
            Ok(())
        })?;
        Ok(empty)
    }

    /// Whether mount requires any orphan-cleanup transactions.
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Validates both tracker encodings before the first write-session marker.
    /// # Errors
    /// Returns corruption, unsupported storage, capacity, allocation, or suspended-I/O errors.
    pub(super) fn load(volume: &mut EpochReadView<'_, '_>) -> Result<Self> {
        let mut inventory = Self {
            entries: Vec::new(),
            head: volume.superblock.last_orphan(),
        };
        visit_orphan_file(volume, |volume, entry| {
            inventory.insert(volume, entry, None)
        })?;
        let mut current = inventory.head;
        while let Some(inode) = current {
            validate_recovery_identity(
                volume.superblock,
                inode,
                volume.superblock.orphan_file().map(|file| file.inode),
            )?;
            let raw = volume
                .read_allocated_inode_record(inode)?
                .ok_or(Error::InvalidOrphanTracking)?;
            let next = raw.orphan_successor()?;
            inventory.insert(
                volume,
                TrackedOrphan {
                    inode,
                    source: OrphanSource::Chain { next },
                },
                Some(raw),
            )?;
            current = next;
        }
        Ok(inventory)
    }

    /// Adds a unique, allocated, checksum-valid recovery target.
    /// A legacy chain entry may use the same record already authenticated for its next pointer.
    /// # Errors
    /// Returns corruption for duplicate/cyclic identities or invalid targets, or an I/O/allocation error.
    fn insert(
        &mut self,
        volume: &mut EpochReadView<'_, '_>,
        entry: TrackedOrphan,
        chain_record: Option<RawInodeRecord<Vec<u8>>>,
    ) -> Result<()> {
        let insertion = match self
            .entries
            .binary_search_by_key(&entry.inode, |entry| entry.tracking.inode)
        {
            Ok(_) => return Err(Error::InvalidOrphanTracking),
            Err(insertion) => insertion,
        };
        validate_recovery_identity(
            volume.superblock,
            entry.inode,
            volume.superblock.orphan_file().map(|file| file.inode),
        )?;
        let raw = if let Some(raw) = chain_record {
            if !matches!(entry.source, OrphanSource::Chain { .. }) || raw.id() != entry.inode {
                return Err(Error::InvalidOrphanTracking);
            }
            raw
        } else {
            volume
                .read_allocated_inode_record(entry.inode)?
                .ok_or(Error::InvalidOrphanTracking)?
        };
        if raw.flags()?.zero_on_deallocation() {
            require_zero_retirement_profile(volume.superblock)?;
        }
        let generation = raw.generation()?;
        let recovery = RecoverableOrphanInode::parse(raw)?;
        let unlinked = !matches!(recovery, RecoverableOrphanInode::Truncating(_));
        let allocation = InodeAllocation::load(volume, &recovery)?;
        self.entries.try_insert(
            insertion,
            OrphanRecoveryTarget {
                tracking: entry,
                generation,
                unlinked,
                allocation,
            },
        )
    }

    /// Membership confers allocation-index admission, not permission to mutate the inode.
    pub(super) fn contains(&self, inode: InodeId) -> bool {
        self.entries
            .binary_search_by_key(&inode, |entry| entry.tracking.inode)
            .is_ok()
    }

    /// Whether the inode is tracked only until its last handle closes. A tracked inode that still
    /// has names is waiting for a truncation instead.
    pub(super) fn is_unlinked(&self, inode: InodeId) -> bool {
        self.target(inode).is_some_and(|target| target.unlinked)
    }

    /// Finds one validated entry by its unique inode identity.
    fn target(&self, inode: InodeId) -> Option<&OrphanRecoveryTarget> {
        self.entries
            .binary_search_by_key(&inode, |entry| entry.tracking.inode)
            .ok()
            .and_then(|index| self.entries.get(index))
    }

    /// Every validated relation, in inode order.
    pub(super) fn tracked(&self) -> impl Iterator<Item = TrackedOrphan> {
        self.entries.iter().map(|target| target.tracking)
    }

    /// Fallback-chain members with their persisted successors, starting at the head.
    pub(super) fn chain(&self) -> impl Iterator<Item = (InodeId, Option<InodeId>)> {
        let mut cursor = self.head;
        core::iter::from_fn(move || {
            let tracking = self.target(cursor?)?.tracking;
            let OrphanSource::Chain { next } = tracking.source else {
                return None;
            };
            cursor = next;
            Some((tracking.inode, next))
        })
    }

    /// Transfers the immutable validation inventory into its sole cleanup owner.
    pub(super) fn into_queue(self) -> OrphanRecoveryQueue {
        OrphanRecoveryQueue { inventory: self }
    }
}

/// Private recovery continuation, sealed inside a pending batch until checkpoint completion.
#[derive(Debug)]
pub(super) struct OrphanRecoveryQueue {
    /// No allocation-index observer survives this ownership transition.
    inventory: ValidatedOrphanInventory,
}

impl OrphanRecoveryQueue {
    /// Current chain head takes precedence; file entries can be processed in descending inode order.
    pub(super) fn current(&self) -> Option<&OrphanRecoveryTarget> {
        if let Some(head) = self.inventory.head {
            self.inventory.target(head)
        } else {
            self.inventory.entries.last()
        }
    }

    /// Prepares the continuation before writes; the mount state seals it until checkpoint durability.
    /// # Errors
    /// Returns an invariant error if the completed target is no longer current.
    pub(super) fn prepare_advance(
        &mut self,
        inode: InodeId,
        progress: OrphanProgress,
    ) -> Result<()> {
        let current = self.current().ok_or(Error::InvalidOrphanTracking)?.tracking;
        if current.inode != inode {
            return Err(Error::InvalidOrphanTracking);
        }
        let index = self
            .inventory
            .entries
            .binary_search_by_key(&inode, |entry| entry.tracking.inode)
            .map_err(|_| Error::InvalidOrphanTracking)?;
        match progress {
            OrphanProgress::Remaining(allocation) => {
                self.inventory
                    .entries
                    .get_mut(index)
                    .ok_or(Error::InvalidOrphanTracking)?
                    .allocation = allocation;
                return Ok(());
            }
            OrphanProgress::RemainingSuffix(suffix) => {
                let allocation = &mut self
                    .inventory
                    .entries
                    .get_mut(index)
                    .ok_or(Error::InvalidOrphanTracking)?
                    .allocation;
                if suffix.keep >= allocation.clusters.len() {
                    return Err(Error::InvalidOrphanTracking);
                }
                allocation.clusters.truncate(suffix.keep);
                return Ok(());
            }
            OrphanProgress::Complete => {}
        }
        let _entry = self.inventory.entries.try_remove_at(index)?;
        if let OrphanSource::Chain { next } = current.source {
            self.inventory.head = next;
        }
        Ok(())
    }
}

/// Rejects protected metadata inodes before interpreting tracker contents as recovery authority.
/// # Errors
/// Returns an orphan-tracking error for reserved, special, or out-of-range identities.
pub(super) fn validate_recovery_identity(
    superblock: Superblock,
    inode: InodeId,
    special: Option<InodeId>,
) -> Result<()> {
    if inode.as_u32() < superblock.first_inode().as_u32()
        || inode.as_u32() > superblock.inode_count().as_u32()
        || Some(inode) == special
        || superblock.journal_mode() == JournalMode::Internal(inode)
        || superblock.is_quota_inode(inode)
    {
        return Err(Error::InvalidOrphanTracking);
    }
    Ok(())
}

/// Extent checksum identity available without granting live namespace access.
pub(super) fn extent_context(superblock: Superblock, inode: &InodeData) -> ExtentTreeContext {
    if superblock.metadata_checksum() == MetadataChecksum::Crc32c {
        ExtentTreeContext::metadata_csum(
            superblock.checksum_seed().as_u32(),
            inode.id(),
            inode.generation().as_u32(),
        )
    } else {
        ExtentTreeContext::none()
    }
}

/// Allocation accounting travels with the current tracker, never as an independent authority.
#[derive(Debug)]
pub(super) struct OrphanRecoveryTarget {
    /// Validated persistent entry to retain until terminal cleanup.
    pub(super) tracking: TrackedOrphan,
    /// Persisted incarnation admitted from the allocated record, including generation zero.
    generation: InodeGeneration,
    /// No name refers to the inode, so the tracker is all that keeps it allocated.
    unlinked: bool,
    /// Derived per-inode charge; changes are sealed with the corresponding journal batch.
    pub(super) allocation: InodeAllocation,
}

impl OrphanRecoveryTarget {
    /// Rechecks the allocated record before this target's charge or reclamation can be staged.
    /// # Errors
    /// Rejects a different allocation identity or a truncated generation field.
    pub(super) fn require_incarnation(&self, raw: &RawInodeRecord<Vec<u8>>) -> Result<()> {
        if raw.id() != self.tracking.inode || raw.generation()? != self.generation {
            return Err(Error::InvalidOrphanTracking);
        }
        Ok(())
    }
}

/// Next private queue state prepared before lower writes, installed only in a pending batch.
pub(super) enum OrphanProgress {
    /// The tracker remains until more allocation is removed.
    Remaining(InodeAllocation),
    /// Apply a proven suffix removal to the existing charge ledger after preparation.
    RemainingSuffix(InodeAllocationSuffix),
    /// The batch atomically removes the inode's persistent tracker.
    Complete,
}

/// An admitted suffix removal that leaves the owner's ledger prefix unchanged.
pub(super) struct InodeAllocationSuffix {
    /// Exact number of cluster charges retained by the remainder of this orphan.
    keep: usize,
}

/// Per-inode cluster charge, including shared xattr allocation and partial BIGALLOC clusters.
#[derive(Debug)]
pub(super) struct InodeAllocation {
    /// Sorted cluster reference multiplicities derived from this inode alone.
    clusters: Vec<InodeClusterCharge>,
    /// Entry-derived value charge retained until terminal attribute reclamation.
    attribute_values: FileAllocationSize,
    /// The owner inode and each separately charged value reference, including shared values.
    inode_charge: QuotaInodes,
}

/// One charged cluster, independent of other inodes' references to shared metadata.
#[derive(Clone, Copy, Debug)]
struct InodeClusterCharge {
    /// Physical allocation-cluster identity.
    cluster: ClusterAddress,
    /// References from this inode's extents, extent metadata, and external xattr.
    references: u32,
}

impl InodeAllocation {
    /// Scans allocation once with a depth-bounded walker before the write-session marker.
    /// # Errors
    /// Returns malformed metadata, checksum, arithmetic, allocation, or read errors.
    pub(super) fn load(
        volume: &mut EpochReadView<'_, '_>,
        inode: &RecoverableOrphanInode,
    ) -> Result<Self> {
        use crate::disk_format::extent::{ExtentAllocation, visit_allocations};
        let charged = inode.allocation_size()?;
        let superblock = volume.superblock;
        let reference_budget = core::cmp::min(
            charged
                .bytes()
                .checked_div(u64::from(superblock.block_size().bytes()))
                .ok_or(Error::ArithmeticOverflow)?,
            superblock.block_count().as_u64(),
        );
        let mut references = 0_u64;
        let inline = xattr_storage::parse_inline_xattrs(inode.raw().inline_xattr_region()?)?;
        let mut inode_charge = 1_u64;
        let quotas = superblock.has_internal_quotas();
        if quotas {
            inode_charge = inode_charge
                .checked_add(
                    u64::try_from(inline.attribute_references().count())
                        .map_err(|_| Error::ArithmeticOverflow)?,
                )
                .ok_or(Error::ArithmeticOverflow)?;
        }
        let mut allocation = Self {
            clusters: Vec::new(),
            attribute_values: inline.attribute_value_allocation(superblock)?,
            inode_charge: QuotaInodes::from_count(inode_charge),
        };
        let payload = inode.payload()?;
        if let Some(data) = &payload
            && let InodeStorage::Extents(root) = data.storage()
        {
            visit_allocations(
                root,
                superblock.block_size(),
                &mut volume.device,
                extent_context(superblock, data),
                |item| {
                    match item {
                        ExtentAllocation::Data(extent) => {
                            references = references
                                .checked_add(extent.len().as_u64())
                                .ok_or(Error::ArithmeticOverflow)?;
                            if references > reference_budget {
                                return Err(Error::InvalidOrphanTracking);
                            }
                            for offset in 0..extent.len().as_u64() {
                                allocation.add(
                                    superblock,
                                    BlockAddress::new(
                                        extent
                                            .physical_start()
                                            .get()
                                            .checked_add(offset)
                                            .ok_or(Error::ArithmeticOverflow)?,
                                    ),
                                )?;
                            }
                        }
                        ExtentAllocation::Metadata(block) => {
                            references =
                                references.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                            if references > reference_budget {
                                return Err(Error::InvalidOrphanTracking);
                            }
                            allocation.add(superblock, block)?;
                        }
                    }
                    Ok(())
                },
            )?;
        }
        if let Some(block) = inode.raw().xattr_block()? {
            references = references.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
            if references > reference_budget {
                return Err(Error::InvalidOrphanTracking);
            }
            let block_size = superblock.block_size();
            let width =
                usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
            let bytes = volume
                .device
                .read_exact_for_inspection(width, || block_size.offset_of(block))?;
            let xattrs = xattr_storage::parse_external_xattr_block(&bytes, block, &superblock)?;
            if quotas {
                inode_charge = inode_charge
                    .checked_add(
                        u64::try_from(xattrs.attribute_references().count())
                            .map_err(|_| Error::ArithmeticOverflow)?,
                    )
                    .ok_or(Error::ArithmeticOverflow)?;
                allocation.inode_charge = QuotaInodes::from_count(inode_charge);
            }
            allocation.attribute_values = FileAllocationSize::from_bytes(
                allocation
                    .attribute_values
                    .bytes()
                    .checked_add(xattrs.attribute_value_allocation(superblock)?.bytes())
                    .ok_or(Error::ArithmeticOverflow)?,
            );
            drop(xattrs);
            drop(bytes);
            allocation.add(superblock, block)?;
        }
        if allocation.size(superblock)? != charged {
            return Err(Error::InvalidOrphanTracking);
        }
        Ok(allocation)
    }

    /// Adds a block's inode-local ownership reference.
    /// # Errors
    /// Returns an allocation, range, or reference-count overflow error.
    fn add(&mut self, superblock: Superblock, block: BlockAddress) -> Result<()> {
        let cluster = superblock.cluster_of_block(block)?;
        match self
            .clusters
            .binary_search_by_key(&cluster, |entry| entry.cluster)
        {
            Ok(index) => {
                let entry = self
                    .clusters
                    .get_mut(index)
                    .ok_or(Error::InvalidOrphanTracking)?;
                entry.references = entry
                    .references
                    .checked_add(1)
                    .ok_or(Error::ArithmeticOverflow)?;
            }
            Err(index) => self.clusters.try_insert(
                index,
                InodeClusterCharge {
                    cluster,
                    references: 1,
                },
            )?,
        }
        Ok(())
    }

    /// Checks for a reverse suffix of singly owned blocks, returning `None` if that proof
    /// is unavailable or a cluster spans multiple blocks. A compact ledger retains its
    /// allocation; an oversized one copies only the surviving prefix.
    /// # Errors
    /// Computing the remaining charge or copying a retained prefix can fail. A block that
    /// does not match the suffix selects the general release path instead.
    pub(super) fn releasing_suffix(
        &self,
        superblock: Superblock,
        blocks: &[BlockAddress],
    ) -> Result<Option<(OrphanProgress, FileAllocationSize)>> {
        if blocks.is_empty() || superblock.blocks_per_cluster().as_u32() != 1 {
            return Ok(None);
        }
        let Some(keep) = self.clusters.len().checked_sub(blocks.len()) else {
            return Ok(None);
        };
        let Some((remaining, suffix)) = self.clusters.split_at_checked(keep) else {
            return Ok(None);
        };
        if !blocks
            .iter()
            .zip(suffix.iter().rev())
            .all(|(block, charge)| {
                charge.references == 1 && superblock.cluster_of_block(*block) == Ok(charge.cluster)
            })
        {
            return Ok(None);
        }
        // Truncation retains capacity. Compact only the proven prefix when the ledger is oversized.
        let progress = if self.clusters.capacity() > keep.saturating_mul(2).max(4) {
            OrphanProgress::Remaining(self.copy_with_clusters(remaining)?)
        } else {
            OrphanProgress::RemainingSuffix(InodeAllocationSuffix { keep })
        };
        Ok(Some((
            progress,
            self.size_of_clusters(superblock, remaining)?,
        )))
    }

    /// Preserves all non-cluster charges, including when the last extent was retired.
    /// # Errors
    /// Returns an allocation error if the retained charges cannot be copied.
    fn copy_with_clusters(&self, clusters: &[InodeClusterCharge]) -> Result<Self> {
        Ok(Self {
            clusters: memory::copied_slice(clusters)?,
            attribute_values: self.attribute_values,
            inode_charge: self.inode_charge,
        })
    }

    /// Prepares an independent next charge before a cleanup batch can issue writes.
    /// # Errors
    /// Rejects an unmappable block, an absent charge or a reference underflow. Copying
    /// or updating the independent charge ledger can also fail.
    pub(super) fn releasing(
        &self,
        superblock: Superblock,
        blocks: &[BlockAddress],
    ) -> Result<Self> {
        let mut next = self.copy_with_clusters(&self.clusters)?;
        for block in blocks {
            let cluster = superblock.cluster_of_block(*block)?;
            let index = next
                .clusters
                .binary_search_by_key(&cluster, |entry| entry.cluster)
                .map_err(|_| Error::InvalidOrphanTracking)?;
            let entry = next
                .clusters
                .get_mut(index)
                .ok_or(Error::InvalidOrphanTracking)?;
            entry.references = entry
                .references
                .checked_sub(1)
                .ok_or(Error::InvalidOrphanTracking)?;
            if entry.references == 0 {
                let _released = next.clusters.try_remove_at(index)?;
            }
        }
        Ok(next)
    }

    /// Quota ownership retired at final reclamation; a partial truncate retains these charges.
    pub(super) const fn inode_charge(&self) -> QuotaInodes {
        self.inode_charge
    }

    /// Complete i_blocks charge under the filesystem's cluster geometry.
    /// # Errors
    /// Returns a geometry or arithmetic error.
    pub(super) fn size(&self, superblock: Superblock) -> Result<FileAllocationSize> {
        self.size_of_clusters(superblock, &self.clusters)
    }

    /// Charges an unchanged prefix or the complete inode allocation.
    /// # Errors
    /// Returns a geometry or arithmetic error.
    fn size_of_clusters(
        &self,
        superblock: Superblock,
        clusters: &[InodeClusterCharge],
    ) -> Result<FileAllocationSize> {
        let mut blocks = 0_u64;
        for entry in clusters {
            blocks = blocks
                .checked_add(u64::from(superblock.blocks_in_cluster(entry.cluster)?))
                .ok_or(Error::ArithmeticOverflow)?;
        }
        Ok(FileAllocationSize::from_bytes(
            blocks
                .checked_mul(u64::from(superblock.block_size().bytes()))
                .and_then(|bytes| bytes.checked_add(self.attribute_values.bytes()))
                .ok_or(Error::ArithmeticOverflow)?,
        ))
    }
}

/// Geometry and checksum identity of the validated private tracker inode.
pub(super) struct OrphanFileLayout {
    /// Owns the authenticated inode; the block walk still checks extent initialization.
    inode: Inode,
    /// Exact nonzero logical block count admitted at the filesystem's block width.
    blocks: u64,
    /// The checksum identity is anchored to the private tracker inode.
    context: OrphanBlockContext,
}

impl OrphanFileLayout {
    /// Authenticates the allocated private tracker and validates the admissible logical size.
    /// # Errors
    /// Returns invalid or unsupported tracker geometry, allocation or inode-read failure.
    pub(super) fn load(volume: &mut EpochReadView<'_, '_>, id: InodeId) -> Result<Self> {
        validate_recovery_identity(volume.superblock, id, None)?;
        let raw = volume
            .read_allocated_inode_record(id)?
            .ok_or(Error::InvalidOrphanTracking)?;
        let inode = raw.parse()?;
        let block_size = volume.superblock.block_size();
        let block_bytes = u64::from(block_size.bytes());
        let file_size = inode.size().bytes();
        if inode.kind() != InodeKind::File
            || inode.links_count() != Ext4LinkCount::ONE
            || file_size == 0
            || file_size
                .checked_rem(block_bytes)
                .ok_or(Error::ArithmeticOverflow)?
                != 0
        {
            return Err(Error::InvalidOrphanTracking);
        }
        let blocks = inode
            .size()
            .bytes()
            .checked_div(block_bytes)
            .ok_or(Error::ArithmeticOverflow)?;
        if blocks > orphan_block_limit(block_size) {
            return Err(Error::OrphanRecoveryLimitExceeded);
        }
        let context = OrphanBlockContext::new(volume.superblock, id, inode.generation());
        Ok(Self {
            inode,
            blocks,
            context,
        })
    }

    /// Checksum authority shared by slot discovery, recovery, and exact journal postimages.
    pub(super) const fn context(&self) -> OrphanBlockContext {
        self.context
    }

    /// Visits complete tracker data in logical order, preserving the direct initialized-run path.
    /// # Errors
    /// Returns tracker mapping, allocation, or visitor errors.
    pub(super) fn visit_blocks(
        &self,
        volume: &mut EpochReadView<'_, '_>,
        mut visit: impl FnMut(&mut EpochReadView<'_, '_>, BlockAddress) -> Result<()>,
    ) -> Result<()> {
        let root = self.inode.extent_root()?;
        if let Some(origin) = exact_initialized_single_root_origin(root, self.blocks)
            && let Some(last) = self
                .blocks
                .checked_sub(1)
                .and_then(|offset| origin.get().checked_add(offset))
        {
            for block in origin.get()..=last {
                visit(volume, BlockAddress::new(block))?;
            }
            return Ok(());
        }
        for block in self.mapped_blocks(volume)? {
            visit(volume, block)?;
        }
        Ok(())
    }

    /// Resolves all initialized tracker data with the ordinary metadata-aware extent walk.
    /// # Errors
    /// Rejects incomplete, sparse, unwritten or over-budget tracker mappings.
    fn mapped_blocks(&self, volume: &mut EpochReadView<'_, '_>) -> Result<Vec<BlockAddress>> {
        let root = self.inode.extent_root()?;
        let tree_context = volume.extent_tree_context(&self.inode);
        let block_size = volume.superblock.block_size();
        let blocks = self.blocks;
        let mut logical = 0_u64;
        let mut allocation_items = 0_u64;
        let mut physical_blocks = Vec::new();
        crate::disk_format::extent::visit_allocations(
            root,
            block_size,
            &mut volume.device,
            tree_context,
            |allocation| {
                allocation_items = allocation_items
                    .checked_add(1)
                    .ok_or(Error::ArithmeticOverflow)?;
                if allocation_items
                    > orphan_block_limit(block_size)
                        .checked_mul(2)
                        .ok_or(Error::ArithmeticOverflow)?
                {
                    return Err(Error::OrphanRecoveryLimitExceeded);
                }
                if let crate::disk_format::extent::ExtentAllocation::Data(extent) = allocation {
                    if u64::from(extent.logical_start().as_u32()) != logical
                        || extent.initialization()
                            != crate::disk_format::extent::ExtentInitialization::Initialized
                    {
                        return Err(Error::InvalidOrphanTracking);
                    }
                    logical = logical
                        .checked_add(extent.len().as_u64())
                        .ok_or(Error::ArithmeticOverflow)?;
                    if logical > blocks {
                        return Err(Error::InvalidOrphanTracking);
                    }
                    for offset in 0..extent.len().as_u64() {
                        physical_blocks.try_push(BlockAddress::new(
                            extent
                                .physical_start()
                                .get()
                                .checked_add(offset)
                                .ok_or(Error::ArithmeticOverflow)?,
                        ))?;
                    }
                }
                Ok(())
            },
        )?;
        if logical != blocks
            || u64::try_from(physical_blocks.len()).map_err(|_| Error::ArithmeticOverflow)?
                != blocks
        {
            return Err(Error::InvalidOrphanTracking);
        }
        Ok(physical_blocks)
    }
}

/// Traverses authenticated orphan-file blocks without interpreting tracked inode allocation.
/// # Errors
/// Returns malformed file layout, checksum, allocation or lower-read failure.
fn visit_orphan_file(
    volume: &mut EpochReadView<'_, '_>,
    mut visit: impl FnMut(&mut EpochReadView<'_, '_>, TrackedOrphan) -> Result<()>,
) -> Result<()> {
    if let Some(file) = volume.superblock.orphan_file() {
        let layout = OrphanFileLayout::load(volume, file.inode)?;
        let block_size = volume.superblock.block_size();
        let blocks = layout.blocks;
        let context = layout.context;
        let root = layout.inode.extent_root()?;
        let mut active_overlay_proven = false;
        if !file.present
            && volume.superblock.recovery_state() == RecoveryState::Clean
            && volume.superblock.last_orphan().is_none()
            && let Some(origin) = exact_initialized_single_root_origin(root, blocks)
            && let Some(last) = blocks
                .checked_sub(1)
                .and_then(|offset| origin.get().checked_add(offset))
        {
            // The full root validated. This sole data allocation starts at zero and
            // covers exactly the tracker, so the old walk would yield this same range.
            if volume.device.exact_reads_are_passthrough() {
                return inspect_clean_orphan_blocks(
                    &mut volume.device,
                    block_size,
                    context,
                    (origin.get()..=last).map(BlockAddress::new),
                );
            }
            // No lower read can occur in the old walk of this proved inode root.
            active_overlay_proven = true;
        }
        let physical_blocks = layout.mapped_blocks(volume)?;
        if !file.present && !active_overlay_proven && volume.device.exact_reads_are_passthrough() {
            return inspect_clean_orphan_blocks(
                &mut volume.device,
                block_size,
                context,
                physical_blocks,
            );
        }

        let width = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        // A successful exact read fills every byte before a block is authenticated and visited.
        let mut bytes = memory::repeated_vec(0, width)?;
        for block in physical_blocks {
            volume
                .device
                .read_exact_at(block_size.offset_of(block)?, &mut bytes)?;
            let entries = orphan_block_entries(context, &bytes, block)?;
            for (slot, entry) in entries.iter().enumerate() {
                let value = le_u32(entry, DiskOffset::new(0))?;
                if value == 0 {
                    continue;
                }
                if !file.present {
                    return Err(Error::InvalidOrphanTracking);
                }
                let inode = InodeId::try_from(value).map_err(|_| Error::InvalidOrphanTracking)?;
                visit(
                    volume,
                    TrackedOrphan {
                        inode,
                        source: OrphanSource::File {
                            block,
                            slot,
                            context,
                        },
                    },
                )?;
            }
        }
    }
    Ok(())
}

/// Authenticates each complete retained read before rejecting any nonzero slot.
/// A clean tracker cannot invoke a visitor that would need the device.
/// # Errors
/// Returns the exact block read, framing, checksum or nonempty-tracker error.
fn inspect_clean_orphan_blocks(
    device: &mut OperationDevice<'_>,
    block_size: BlockSize,
    context: OrphanBlockContext,
    blocks: impl IntoIterator<Item = BlockAddress>,
) -> Result<()> {
    let width = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
    for block in blocks {
        let bytes = device.read_exact_for_inspection(width, || block_size.offset_of(block))?;
        for entry in orphan_block_entries(context, &bytes, block)? {
            if le_u32(entry, DiskOffset::new(0))? != 0 {
                return Err(Error::InvalidOrphanTracking);
            }
        }
    }
    Ok(())
}

/// Authenticates the complete tracker block before exposing its individual slots.
/// # Errors
/// Returns invalid block framing, magic or checksum.
pub(super) fn orphan_block_entries(
    context: OrphanBlockContext,
    bytes: &[u8],
    block: BlockAddress,
) -> Result<&[[u8; 4]]> {
    let (entries, remainder) = context.entries(bytes, block)?.as_chunks::<4>();
    if !remainder.is_empty() {
        return Err(Error::InvalidOrphanTracking);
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

    /// Parses the primary superblock at byte 1024 of the 4 KiB journal fixture for orphan cleanup.
    ///
    /// # Errors
    /// Returns `DeviceRange` if the primary is incomplete, or the cleanup parser's admission error.
    fn orphan_superblock() -> Result<Superblock> {
        const PRIMARY: Option<[u8; 1024]> = match include_bytes!(
            "../../../../tools/xtask/fixtures/journal/external-4k-v3-64.filesystem.img"
        )
        .as_chunks::<1024>()
        .0
        {
            [_, primary, ..] => Some(*primary),
            _ => None,
        };
        Superblock::parse_orphan_cleanup(&PRIMARY.ok_or(Error::DeviceRange)?)
    }

    /// A 2 MiB tracker is admitted at every block size, and 512 blocks where that is larger.
    ///
    /// # Errors
    /// Propagates rejected block sizes.
    ///
    /// # Panics
    /// Fails if a limit differs from the independently computed count.
    #[test]
    fn default_sized_trackers_fit_every_block_size() -> Result<()> {
        for (log_size, blocks) in [(0, 2048), (1, 1024), (2, 512), (6, 512)] {
            assert_eq!(
                orphan_block_limit(BlockSize::from_superblock_log(log_size)?),
                blocks
            );
        }
        Ok(())
    }

    /// Compares the compacted prefix with a general release, including an empty prefix.
    ///
    /// # Errors
    /// Propagates fixture, release and charge calculation errors. Requires the selected
    /// suffix to produce a separate compacted ledger.
    ///
    /// # Panics
    /// Fails if storage does not shrink, the original length changes, or retained charges
    /// differ from the general release.
    #[test]
    fn oversized_reverse_suffix_copies_only_the_retained_orphan_charges() -> Result<()> {
        let superblock = orphan_superblock()?;
        let clusters = [300, 301, 302, 303, 304, 305, 306, 307].map(|cluster| InodeClusterCharge {
            cluster: ClusterAddress::new(cluster),
            references: 1,
        });
        let allocation = InodeAllocation {
            clusters: memory::copied_slice(&clusters)?,
            attribute_values: FileAllocationSize::from_bytes(4096),
            inode_charge: QuotaInodes::from_count(2),
        };
        let all = [307, 306, 305, 304, 303, 302, 301, 300].map(BlockAddress::new);
        let tail = [307, 306, 305, 304, 303, 302].map(BlockAddress::new);
        for (released, keep) in [(all.as_slice(), 0), (tail.as_slice(), 2)] {
            let (progress, remaining) = allocation
                .releasing_suffix(superblock, released)?
                .ok_or(Error::InvalidOrphanTracking)?;
            let OrphanProgress::Remaining(retained) = progress else {
                return Err(Error::InvalidOrphanTracking);
            };
            let ordinary = allocation.releasing(superblock, released)?;
            assert_eq!(allocation.clusters.len(), clusters.len());
            assert_eq!(retained.clusters.len(), keep);
            if keep == 0 {
                assert_eq!(retained.clusters.capacity(), 0);
            } else {
                assert!(retained.clusters.capacity() < allocation.clusters.len());
            }
            assert_eq!(retained.clusters.len(), ordinary.clusters.len());
            for (actual, expected) in retained.clusters.iter().zip(&ordinary.clusters) {
                assert_eq!(actual.cluster, expected.cluster);
                assert_eq!(actual.references, expected.references);
            }
            assert_eq!(retained.attribute_values, allocation.attribute_values);
            assert_eq!(retained.inode_charge(), allocation.inode_charge());
            assert_eq!(retained.size(superblock)?, remaining);
            assert_eq!(remaining, ordinary.size(superblock)?);
        }
        Ok(())
    }

    /// Checks that preparing a reverse suffix leaves the original ledger intact until the
    /// queue advances, then truncates the same allocation.
    ///
    /// # Errors
    /// Propagates fixture, release, charge calculation and queue preparation errors.
    /// Requires a recognized suffix and an active target before and after advancement.
    ///
    /// # Panics
    /// Fails if a nonsuffix qualifies, the suffix is copied or the retained storage,
    /// length or charge differs from the expected result.
    #[test]
    fn reverse_suffix_advances_the_same_orphan_allocation_after_preparation() -> Result<()> {
        let superblock = orphan_superblock()?;
        let inode = InodeId::try_from(12)?;
        let clusters = [300, 301, 302, 303].map(|cluster| InodeClusterCharge {
            cluster: ClusterAddress::new(cluster),
            references: 1,
        });
        let allocation = InodeAllocation {
            clusters: memory::copied_slice(&clusters)?,
            attribute_values: FileAllocationSize::from_bytes(4096),
            inode_charge: QuotaInodes::from_count(2),
        };
        assert!(
            allocation
                .releasing_suffix(superblock, &[BlockAddress::new(302)])?
                .is_none()
        );
        let released = [BlockAddress::new(303), BlockAddress::new(302)];
        let (progress, remaining) = allocation
            .releasing_suffix(superblock, &released)?
            .ok_or(Error::InvalidOrphanTracking)?;
        assert!(matches!(progress, OrphanProgress::RemainingSuffix(_)));
        let ordinary = allocation.releasing(superblock, &released)?;
        assert_eq!(remaining, ordinary.size(superblock)?);
        let storage = allocation.clusters.as_ptr();
        let generation = InodeGeneration::from_u32(8);
        let mut queue = ValidatedOrphanInventory {
            entries: alloc::vec![OrphanRecoveryTarget {
                tracking: TrackedOrphan {
                    inode,
                    source: OrphanSource::Chain { next: None },
                },
                generation,
                unlinked: true,
                allocation,
            }],
            head: Some(inode),
        }
        .into_queue();
        assert_eq!(
            queue
                .current()
                .ok_or(Error::InvalidOrphanTracking)?
                .allocation
                .clusters
                .len(),
            4
        );
        queue.prepare_advance(inode, progress)?;
        let current = queue.current().ok_or(Error::InvalidOrphanTracking)?;
        assert_eq!(current.tracking.inode, inode);
        assert_eq!(current.generation, generation);
        let retained = &current.allocation;
        assert_eq!(retained.clusters.as_ptr(), storage);
        assert_eq!(retained.clusters.len(), 2);
        assert_eq!(retained.size(superblock)?, remaining);
        assert_eq!(retained.inode_charge(), ordinary.inode_charge());
        Ok(())
    }
}
