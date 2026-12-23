//! Bounded orphan metadata mutation using the ordinary allocation and JBD2 serializers.

use crate::disk::block::BlockAddress;
use crate::disk::endian::{DiskOffset, le_u32};
use crate::disk_format::inode::record::INODE_DTIME_OFFSET;
use crate::disk_format::inode::{Ext4Owner, InodeId, InodeStorage};
use crate::disk_format::journal::{Checkpointed, Journal, JournalBlock, PreparedCleanJournal};
use crate::disk_format::superblock::{LegacyOrphanHeadAdvance, Superblock};
use crate::error::{Error, Result};
use crate::memory::FallibleVec;
use crate::volume::block_group::{ClusterBitmapPosition, ClusterReferenceIndex, round_up_div};
use crate::volume::inode_record::{RecoverableOrphanInode, StagedInodeRecord};
use crate::volume::view::EpochReadView;
use alloc::vec::Vec;
use core::ops::Range;

use super::*;
use crate::disk_format::extent::ExtentTail;
use crate::volume::orphan::{
    OrphanProgress, OrphanRecoveryTarget, OrphanSource, extent_context, orphan_metadata_budget,
};
use crate::{QuotaBytes, QuotaInodes};

/// Maximum data-block references released in one batch, additionally split at group boundaries.
const RELEASE_BLOCK_BUDGET: u64 = 1024;

/// Post-batch ownership relative to the committed base kept by the mount.
#[derive(Debug)]
enum OrphanClusterCompletion {
    /// Keep the validated base without copying its runs.
    Unchanged,
    /// Install the allocation counts corresponding to checkpointed home metadata.
    Replace(ClusterReferenceIndex),
}

/// State revealed only after the admitted batch persistence protocol completes.
#[derive(Debug)]
pub(in crate::volume) struct OrphanBatchCompletion {
    /// Journal cursor for a journaled batch; direct home updates have no journal cursor.
    journal: Option<PreparedCleanJournal>,
    /// Allocation ownership after checkpoint.
    clusters: OrphanClusterCompletion,
    /// Primary metadata including a possibly advanced fallback head.
    superblock: Superblock,
}

impl OrphanBatchCompletion {
    /// Returns the checkpointed primary, any replacement allocation index, and journal cursor.
    pub(in crate::volume) fn into_parts(
        self,
    ) -> (
        Superblock,
        Option<ClusterReferenceIndex>,
        Option<PreparedCleanJournal>,
    ) {
        let clusters = match self.clusters {
            OrphanClusterCompletion::Unchanged => None,
            OrphanClusterCompletion::Replace(index) => Some(index),
        };
        (self.superblock, clusters, self.journal)
    }
}

/// Prepares all failure-prone work before a bounded batch issues its first media effect.
/// This frame stays separate from the mount executor: its metadata mutation scratch must not
/// enlarge every mount phase's resident kernel stack frame.
/// # Errors
/// Returns validation, allocation, capacity, or suspended-I/O errors without writing anything.
#[inline(never)]
pub(in crate::volume) fn prepare_orphan_batch(
    volume: EpochReadView<'_, '_>,
    target: &OrphanRecoveryTarget,
    journal: Option<&Journal<Checkpointed>>,
) -> Result<(
    StorageRequestSequence<OrphanBatchCompletion>,
    OrphanProgress,
)> {
    let mut mutation = MetadataMutation::begin(
        volume,
        AllocationExclusionSource::Discard(super::super::trim::AllocationExclusions::unreserved()),
    );
    let superblock = mutation.volume.superblock;
    let block_size = superblock.block_size();
    let raw = mutation
        .volume
        .read_allocated_inode_record(target.tracking.inode)?
        .ok_or(Error::InvalidOrphanTracking)?;
    target.require_incarnation(&raw)?;
    if let OrphanSource::Chain { next } = target.tracking.source
        && (le_u32(raw.bytes(), DiskOffset::new(INODE_DTIME_OFFSET))?
            != next.map_or(0, InodeId::as_u32)
            || superblock.last_orphan() != Some(target.tracking.inode))
    {
        return Err(Error::InvalidOrphanTracking);
    }
    let mut inode = RecoverableOrphanInode::parse(raw)?;
    let quotas = superblock.has_internal_quotas();
    let ownership = if quotas {
        Some((
            Ext4Owner::from_disk(inode.raw().bytes())?,
            inode.raw().project_id()?,
        ))
    } else {
        None
    };
    let released = release_orphan_tail(&mut mutation, &mut inode)?;
    let mut retired_inodes = QuotaInodes::from_count(0);
    let mut retired_space = 0;
    let progress = if released.is_empty() {
        if !matches!(inode, RecoverableOrphanInode::Truncating(_)) {
            if quotas {
                retired_space = target.allocation.size(superblock)?.bytes();
                retired_inodes = target.allocation.inode_charge();
            }
            mutation.reclaim_inode(inode.raw())?;
        }
        mutation.inode_updates.insert(inode.finish()?)?;
        OrphanProgress::Complete
    } else {
        let allocation = target.allocation.releasing(superblock, &released)?;
        let remaining = allocation.size(superblock)?;
        if quotas {
            retired_space = target
                .allocation
                .size(superblock)?
                .bytes()
                .checked_sub(remaining.bytes())
                .ok_or(Error::InvalidQuota)?;
        }
        let encoded = superblock
            .inode_data_encoding()
            .encode_allocation_size(remaining)?;
        inode.raw_mut().set_encoded_allocation_size(encoded)?;
        mutation
            .inode_updates
            .insert(StagedInodeRecord::Recovering(inode))?;
        OrphanProgress::Remaining(allocation)
    };
    drop(released);
    if let Some((owner, project)) = ownership {
        mutation.stage_orphan_quota_release(
            owner,
            project,
            QuotaBytes::from_bytes(retired_space),
            retired_inodes,
        )?;
    }
    // Reclaiming the inode alone changes its bitmap and counters, not cluster ownership.
    // Check after attribute and quota work, which can also change cluster references.
    let (clusters, mut next_superblock) = if mutation.cluster_deltas.is_empty() {
        // The published index stays authoritative, but a volume without one cannot be reclaimed.
        mutation.volume.committed_clusters()?;
        (
            OrphanClusterCompletion::Unchanged,
            mutation.committed_superblock()?,
        )
    } else {
        let (index, next_superblock) = mutation.committed_cluster_state()?;
        (OrphanClusterCompletion::Replace(index), next_superblock)
    };
    let mut metadata = mutation
        .metadata_images(crate::volume::transaction::images::ImagePurpose::Recovery)?
        .into_blocks();
    if matches!(progress, OrphanProgress::Complete) {
        clear_orphan_tracking(
            &mut mutation.volume,
            &mut metadata,
            target,
            &mut next_superblock,
        )?;
    }
    if metadata.len() > orphan_metadata_budget(superblock) {
        return Err(Error::TransactionTooLarge);
    }
    drop(mutation);
    let sequence = if let Some(journal) = journal {
        let prepared = journal.prepare_checkpoint_commit(block_size, metadata)?;
        StorageRequestSequence::checkpoint(prepared, &[], |journal| OrphanBatchCompletion {
            journal: Some(journal),
            clusters,
            superblock: next_superblock,
        })?
    } else {
        StorageRequestSequence::home_updates(
            metadata,
            block_size,
            OrphanBatchCompletion {
                journal: None,
                clusters,
                superblock: next_superblock,
            },
        )?
    };
    Ok((sequence, progress))
}

/// Stages extent retirement within one group and the batch credit budget.
/// Returns the released physical ranges, none when no allocated tail remains.
/// # Errors
/// Returns storage, mapping, allocation or staged-image failure.
pub(super) fn release_orphan_tail(
    mutation: &mut MetadataMutation<'_, '_>,
    inode: &mut RecoverableOrphanInode,
) -> Result<Vec<Range<BlockAddress>>> {
    let superblock = mutation.volume.superblock;
    let block_size = superblock.block_size();
    // Secure retirement contributes complete journaled data images in addition to metadata.
    // One data-reference retirement bounds each batch before journal-credit admission below.
    let release_budget = if inode.raw().flags()?.zero_on_deallocation() {
        1
    } else {
        RELEASE_BLOCK_BUDGET
    };
    let Some(data) = inode.payload()? else {
        return Ok(Vec::new());
    };
    let cutoff = match inode {
        RecoverableOrphanInode::Unlinked(_) | RecoverableOrphanInode::UnlinkedSpecial(_) => 0,
        RecoverableOrphanInode::Truncating(_) => {
            round_up_div(data.size().bytes(), u64::from(block_size.bytes()))?
        }
    };
    let mut released = Vec::new();
    if let InodeStorage::Extents(root) = data.storage() {
        let tail = ExtentTail::load(
            root,
            block_size,
            &mut mutation.volume.device,
            extent_context(superblock, &data),
        )?;
        if let Some(extent) = tail.last()?
            && extent.end_logical() > cutoff
        {
            let available = extent
                .end_logical()
                .checked_sub(core::cmp::max(cutoff, extent.logical_start().as_u64()))
                .ok_or(Error::InvalidExtentTree)?;
            let last = extent
                .physical_start()
                .get()
                .checked_add(extent.len().as_u64())
                .and_then(|end| end.checked_sub(1))
                .ok_or(Error::ArithmeticOverflow)?;
            let last_cluster = superblock.cluster_of_block(BlockAddress::new(last))?;
            let group_start = last_cluster
                .get()
                .checked_sub(u64::from(
                    ClusterBitmapPosition::from_cluster(&superblock, last_cluster)?.bit(),
                ))
                .ok_or(Error::InvalidClusterGeometry)?;
            let end = last.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
            let start = end
                .checked_sub(core::cmp::min(available, release_budget))
                .ok_or(Error::ArithmeticOverflow)?
                .max(
                    superblock
                        .first_block_of_cluster(ClusterAddress::new(group_start))?
                        .get(),
                );
            released.try_push(BlockAddress::new(start)..BlockAddress::new(end))?;
            let keep = start
                .checked_sub(extent.physical_start().get())
                .ok_or(Error::ArithmeticOverflow)?;
            let (serialized, metadata) =
                tail.trim(u16::try_from(keep).map_err(|_| Error::ArithmeticOverflow)?)?;
            for block in metadata {
                let end = block
                    .get()
                    .checked_add(1)
                    .ok_or(Error::ArithmeticOverflow)?;
                released.try_push(block..BlockAddress::new(end))?;
            }
            for blocks in &released {
                if inode.raw().flags()?.zero_on_deallocation() {
                    for block in blocks.start.get()..blocks.end.get() {
                        mutation.protect_zero_retirement(BlockAddress::new(block))?;
                    }
                }
                mutation.release_blocks(blocks.clone())?;
            }
            inode
                .raw_mut()
                .set_extent_root_bytes(serialized.inode_root())?;
            for image in serialized.into_external_blocks() {
                let (block, bytes) = image.into_parts();
                mutation.extent_updates.stage(block, bytes)?;
            }
        }
    }
    Ok(released)
}

/// Removes the reclaimed or truncated inode from its recorded orphan-file slot or
/// advances the legacy orphan chain in the primary superblock.
/// # Errors
/// Rejects a changed slot or chain head. Propagates metadata image reads and allocation,
/// invalid block coordinates, checksum updates and superblock revalidation failures.
fn clear_orphan_tracking(
    volume: &mut EpochReadView<'_, '_>,
    metadata: &mut Vec<JournalBlock>,
    target: &OrphanRecoveryTarget,
    superblock: &mut Superblock,
) -> Result<()> {
    let block_size = superblock.block_size();
    match target.tracking.source {
        OrphanSource::File {
            block,
            slot,
            context,
        } => {
            let image = metadata_image(volume, metadata, block)?;
            context.remove(image.bytes_mut(), block, slot, target.tracking.inode)?;
        }
        OrphanSource::Chain { next } => {
            let image = metadata_image(volume, metadata, Superblock::primary_block(block_size))?;
            let offset: usize = if block_size.bytes() == 1024 { 0 } else { 1024 };
            let end = offset.checked_add(1024).ok_or(Error::ArithmeticOverflow)?;
            let raw = image
                .bytes_mut()
                .get_mut(offset..end)
                .ok_or(Error::InvalidSuperblock)?;
            // Keep the primary in its existing position among the checkpoint
            // images, including when recovery writes home without a journal.
            *superblock = LegacyOrphanHeadAdvance::new(target.tracking.inode, next)
                .stage(*superblock, raw)?;
        }
    }
    Ok(())
}

/// Coalesces a tracker edit with any already staged inode/group/superblock image.
/// # Errors
/// Returns a read, allocation, or invalid metadata index error.
fn metadata_image<'a>(
    volume: &mut EpochReadView<'_, '_>,
    metadata: &'a mut Vec<JournalBlock>,
    block: BlockAddress,
) -> Result<&'a mut JournalBlock> {
    let index = match metadata.iter().position(|image| image.block() == block) {
        Some(index) => index,
        None => {
            let block_size = volume.superblock.block_size();
            let length =
                usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
            let bytes = volume
                .device
                .read_copied_mount_window(block_size.offset_of(block)?, length)?;
            metadata.try_push(JournalBlock::new(block, bytes))?;
            metadata
                .len()
                .checked_sub(1)
                .ok_or(Error::ArithmeticOverflow)?
        }
    };
    metadata.get_mut(index).ok_or(Error::InvalidOrphanTracking)
}
