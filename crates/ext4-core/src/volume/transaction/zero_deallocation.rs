//! Persistent inode retirement policy and its physical completion boundary.

use crate::disk::block::BlockAddress;
use crate::disk_format::extent::MutableExtentTree;
use crate::disk_format::inode::{FileDataPersistence, Inode, InodeStorage};
use crate::disk_format::superblock::ClusterAddress;
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use crate::volume::inode_record::LiveInodeRecord;

use super::*;
use crate::volume::orphan::require_zero_retirement_profile;

/// Storage state required before reporting a mutation's successful completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MutationCompletionDurability {
    /// The running transaction holds the change. Until its commit, a crash can undo the change
    /// together with every later one.
    Accepted,
    /// Ordered data and the replay record must both survive a loss of power.
    Committed,
    /// Committed physical payload images must reach home storage and its durability barrier.
    HomeCheckpoint,
}

impl ResolvedMutation {
    /// Returns the completion boundary derived from this exact resolved attempt's staged effects.
    #[must_use]
    pub const fn completion_durability(&self) -> MutationCompletionDurability {
        self.completion_durability
    }

    /// A synchronous file write can complete against the log when its effects
    /// can be replayed from ordered data and metadata alone. A full transaction
    /// covering this same epoch satisfies the guarantee if the batch fills up.
    #[must_use]
    pub fn write_through_durability(&self) -> MutationCompletionDurability {
        match &self.deltas {
            crate::disk_format::journal::fast_commit::DeltaBatch::Records(records)
                if !records.is_empty()
                    && self.completion_durability == MutationCompletionDurability::Accepted =>
            {
                MutationCompletionDurability::Committed
            }
            _ => MutationCompletionDurability::HomeCheckpoint,
        }
    }
}

impl MutationResolvePass<'_, '_, '_> {
    /// Enables persistent physical zeroing when file allocation loses its last owner.
    /// Inline payload is converted to extent storage in the same commit. Zeroing uses journaled
    /// images, so it cannot destroy the old file before its retirement is durably committed.
    /// Allocation geometry must fit complete zero images and extent pruning within the bounded
    /// orphan recovery journal credits.
    /// # Errors
    /// Returns unsupported cluster geometry, inode-policy, allocation, inline-conversion,
    /// storage or serialization failures.
    pub fn set_zero_on_deallocation(&mut self, file: TransactionFile) -> Result<()> {
        self.edit(|pass| {
            require_zero_retirement_profile(pass.mutation.volume.superblock)?;
            let (edit, mut raw) = pass.mutation.edit_live_inode(file.inode())?;
            let _metadata = raw.parse()?.metadata_mutation()?;
            pass.mutation.require_extent_storage(&mut raw)?;
            raw.mark_zero_on_deallocation()?;
            pass.mutation.register_zero_on_deallocation(&raw.parse()?)?;
            pass.mutation.inode_updates.finish_edit(edit, raw.into())
        })
    }
}

impl MetadataMutation<'_, '_> {
    /// Registers the current inode-owned ranges without retaining an extent tree or changing
    /// bitmap ownership.
    /// # Errors
    /// Propagates failures identifying data and metadata clusters, reading the xattr pointer
    /// or recording retirement ranges.
    pub(super) fn register_zero_on_deallocation(&mut self, inode: &Inode) -> Result<()> {
        self.register_zero_on_deallocation_tree(inode, false)
            .map(drop)
    }

    /// Registers initial retirement ranges from the just-admitted committed record.
    /// # Errors
    /// Returns inode validation, storage, coordinate or allocation failures.
    pub(super) fn register_zero_on_deallocation_for_staging(
        &mut self,
        record: &LiveInodeRecord,
    ) -> Result<()> {
        self.project_zero_retirement_ranges(&record.parse()?, false, Some(record))
            .map(drop)
    }

    /// Returns the projected tree only when the policy is enabled, the inode uses extents
    /// and the caller requested retention. The xattr block is tracked independently.
    /// # Errors
    /// Propagates extent and xattr lookup, cluster conversion and range allocation failures.
    pub(super) fn register_zero_on_deallocation_tree(
        &mut self,
        inode: &Inode,
        retain_tree: bool,
    ) -> Result<Option<MutableExtentTree>> {
        self.project_zero_retirement_ranges(inode, retain_tree, None)
    }

    /// Skips unmarked inodes. For a marked inode, records extent ranges first, then locates
    /// the xattr block from the supplied record, staged predecessor or live read, in that order.
    /// # Errors
    /// Reading or validating the inode, tree or xattr pointer can fail. Cluster conversion
    /// and storage for the range list are fallible throughout the walk.
    fn project_zero_retirement_ranges(
        &mut self,
        inode: &Inode,
        retain_tree: bool,
        admitted_record: Option<&LiveInodeRecord>,
    ) -> Result<Option<MutableExtentTree>> {
        if !inode.flags().zero_on_deallocation() {
            return Ok(None);
        }
        let tree = if let InodeStorage::Extents(_) = inode.storage() {
            let tree = self.mutable_extent_tree(inode)?;
            for extent in tree.extents().iter().copied() {
                let range =
                    InodeAllocationClusterRange::from_extent(self.volume.superblock, extent)?;
                self.zero_retirement_ranges.try_push(range)?;
            }
            for block in tree.metadata_blocks().iter().copied() {
                self.protect_zero_retirement(block)?;
            }
            retain_tree.then_some(tree)
        } else {
            None
        };
        let xattr_block = match admitted_record {
            Some(record) => record.xattr_block()?,
            None => match self.inode_updates.find(inode.id()) {
                // Even during an edit, policy observes the accepted staged predecessor.
                Some(staged) => staged.live()?.xattr_block()?,
                None => self.volume.read_stream_record(inode)?.xattr_block()?,
            },
        };
        if let Some(block) = xattr_block {
            self.protect_zero_retirement(block)?;
        }
        Ok(tree)
    }

    /// Records one policy-owned metadata block before its reference is retired.
    /// # Errors
    /// Returns invalid cluster coordinates or allocation failure.
    pub(super) fn protect_zero_retirement(&mut self, block: BlockAddress) -> Result<()> {
        self.zero_retirement_ranges
            .try_push(InodeAllocationClusterRange::from_block(
                self.volume.superblock,
                block,
            )?)
    }

    /// Journals zero images after the last old owner is retired, never as precommit home writes.
    /// Only policy-owned clusters of `start..end` are zeroed, each once and in ascending order.
    /// The commit lane excludes every successor allocation until this checkpoint completes.
    /// # Errors
    /// Returns invalid cluster geometry, image allocation or journal-staging failures.
    pub(super) fn zero_retired_clusters(
        &mut self,
        start: ClusterAddress,
        end: ClusterAddress,
    ) -> Result<()> {
        let mut cluster = start.get();
        while let Some(range) = self
            .zero_retirement_ranges
            .iter()
            .copied()
            .filter(|range| cluster < range.end_exclusive && range.start < end)
            .min_by_key(|range| range.start)
        {
            // Overlapping policy ranges resume past the clusters already zeroed.
            let first = cluster.max(range.start.get());
            cluster = range.end_exclusive.min(end.get());
            if first >= cluster {
                break;
            }
            for retired in first..cluster {
                self.zero_retired_cluster(ClusterAddress::new(retired))?;
            }
        }
        Ok(())
    }

    /// Replaces every staged representation of one policy-owned cluster with journaled zeroes.
    /// # Errors
    /// Returns invalid cluster geometry, image allocation or journal-staging failures.
    fn zero_retired_cluster(&mut self, cluster: ClusterAddress) -> Result<()> {
        let superblock = self.volume.superblock;
        let first = superblock.first_block_of_cluster(cluster)?;
        let width = usize::try_from(superblock.block_size().bytes())
            .map_err(|_| Error::ArithmeticOverflow)?;
        let end = first
            .get()
            .checked_add(u64::from(superblock.blocks_in_cluster(cluster)?))
            .ok_or(Error::ArithmeticOverflow)?;
        self.release_block_images(&(first..BlockAddress::new(end)));
        for block in first.get()..end {
            self.stage_file_write(
                FileDataPersistence::Journaled,
                RangeWrite {
                    offset: superblock
                        .block_size()
                        .offset_of(BlockAddress::new(block))?,
                    bytes: memory::repeated_vec(0_u8, width)?,
                },
            )?;
        }
        self.completion_durability = MutationCompletionDurability::HomeCheckpoint;
        Ok(())
    }
}
