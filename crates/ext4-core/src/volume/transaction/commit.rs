//! Transaction commit serialization and journal handoff.

use crate::disk::block::{BlockSize, ByteOffset};
use crate::disk_format::dir::DirectoryEntryKind;
use crate::disk_format::group::BlockGroupDescriptor;
use crate::disk_format::inode::{Ext4Timestamp, FileDataPersistence, InodeKind};
use crate::disk_format::journal::JournalBlock;
use crate::disk_format::name::Ext4Name;
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use crate::volume::block_group::ClusterReferenceIndex;
use crate::volume::inode_record::StagedInodeRecord;
use crate::volume::node::NodeMetadataUpdate;
use crate::volume::session::{
    CommitAcquisition, CommittedEpoch, MutationCoordinatorState, MutationResource,
    ObservedResourceVersionSet,
};
use crate::volume::view::EpochReadView;
use alloc::vec::Vec;

use super::super::metadata_image::MetadataImages;
use super::*;
use core::borrow::Borrow;

impl MetadataMutation<'_, '_> {
    /// Completes a storage-resolved mutation without issuing any lower write.
    /// # Errors
    ///
    /// Rejects revoked session authority or a different published epoch. Quota staging,
    /// metadata assembly, ownership and counter checks, dependency tracking and building
    /// the data and inode updates can also fail before any lower write.
    pub fn resolve(
        mut self,
        ticket: u64,
        coordinator: &MutationCoordinatorState,
        now: Ext4Timestamp,
    ) -> Result<MutationResolution> {
        coordinator.require_session_authority()?;
        if self.volume.published_epoch() != Some(coordinator.published_epoch()) {
            return Err(Error::ClusterReferenceConflict);
        }
        self.stage_quota_usage(now)?;
        let mut journal_blocks = self.take_metadata_images(now)?.into_blocks();
        let current_clusters = self.volume.committed_clusters()?;
        if !self.cluster_deltas.is_empty() {
            current_clusters.validate_deltas(&self.cluster_deltas)?;
        }
        self.committed_superblock()?;
        // The sealed postimages include accounting, retirement, and timestamp changes.
        // Read observations alone do not justify reserving a commit or advancing an epoch.
        if journal_blocks.is_empty() && self.file_writes.is_empty() {
            if !self.cluster_deltas.is_empty() {
                return Err(Error::ClusterReferenceConflict);
            }
            return Ok(MutationResolution::Unchanged);
        }
        let mut observed = ObservedResourceVersionSet::new(ticket, &coordinator.mount());
        let key_version = self
            .volume
            .key_dependency()
            .map(|resource| coordinator.resource_version(resource));
        // Journaling replaces whole blocks, including neighboring inode records. Their base
        // image must therefore be versioned even when the semantic inode intents are disjoint.
        for block in &journal_blocks {
            let resource = MutationResource::journal_block(block.block());
            observed.include(resource, coordinator.resource_version(resource))?;
        }
        for bitmap in &self.unchanged_block_bitmap_dependencies {
            let resource = MutationResource::journal_block(*bitmap);
            observed.include(resource, coordinator.resource_version(resource))?;
        }
        let mut node_metadata_updates = Vec::new();
        node_metadata_updates
            .try_reserve_exact(self.inode_updates.len())
            .map_err(|_| Error::OutOfMemory)?;
        for index in 0..self.inode_updates.len() {
            let inode = self
                .inode_updates
                .record_at(index)
                .ok_or(Error::InvalidInode)?;
            let inode_id = inode.id();
            match inode {
                StagedInodeRecord::Live(_) if !self.volume.superblock.is_quota_inode(inode_id) => {
                    let record = self.raw_inode_for_policy(inode_id)?;
                    node_metadata_updates.try_push(self.node_metadata_update(&record)?)?;
                }
                StagedInodeRecord::Deleted(_) => {
                    node_metadata_updates
                        .try_push(NodeMetadataUpdate::Retired { inode: inode_id })?;
                }
                StagedInodeRecord::Live(_)
                | StagedInodeRecord::Recovering(_)
                | StagedInodeRecord::Attribute(_) => {}
            }
            let resource = MutationResource::inode(inode_id);
            observed.include(resource, coordinator.resource_version(resource))?;
        }
        // Journal postimages and node projections now own their contents.
        drop(self.inode_updates);
        drop(self.extent_updates);
        drop(self.xattr_updates);

        for delta in &self.group_deltas {
            let resource = MutationResource::block_group(delta.group);
            observed.include(resource, coordinator.resource_version(resource))?;
        }
        for ancestor in &self.directory_dependencies {
            let resource = MutationResource::inode(*ancestor);
            observed.include(resource, coordinator.resource_version(resource))?;
        }
        if self.primary.required() {
            observed.include(
                MutationResource::VOLUME_METADATA,
                coordinator.resource_version(MutationResource::VOLUME_METADATA),
            )?;
        }
        let mut data_writes = Vec::new();
        for write in core::mem::take(&mut self.file_writes) {
            match write.persistence {
                FileDataPersistence::Ordered => data_writes.try_push(write.write)?,
                FileDataPersistence::Journaled => {
                    let resource = MutationResource::journal_block(write.block);
                    observed.include(resource, coordinator.resource_version(resource))?;
                    journal_blocks.try_push(JournalBlock::new(write.block, write.write.bytes))?
                }
            }
        }
        Ok(MutationResolution::Changed(ResolvedMutation {
            primary: self.primary,
            completion_durability: self.completion_durability,
            observed,
            key_version,
            node_metadata_updates,
            data_writes,
            journal_blocks,
            cluster_deltas: core::mem::take(&mut self.cluster_deltas),
        }))
    }
}

impl ReservedMutation {
    /// Releases the preparation snapshots after the caller has made its own publication metadata.
    ///
    /// This does not publish the mutation or change its reservation. Subsequent calls to
    /// [Self::node_metadata_updates] return an empty slice.
    pub fn discard_node_metadata_updates(&mut self) {
        self.resolved.node_metadata_updates = Vec::new();
    }

    /// Allocates the complete write plan, both epoch publications, and checkpoint before I/O.
    ///
    /// This must run only while the mutation's resource intents and global commit grant are held.
    /// # Errors
    ///
    /// Rejects a revoked, foreign or mismatched commit grant. After acceptance, preparation
    /// can fail on stale versions, journal state, accounting, allocation or cache fencing.
    /// The cache fence is abandoned if preparation under the accepted claim fails.
    pub fn prepare_commit(
        self,
        commit: super::super::CommitLease,
        coordinator: &mut MutationCoordinatorState,
        current_epoch: &CommittedEpoch,
        cache: &mut crate::MetadataCache,
    ) -> Result<CommitReadyMutation> {
        coordinator.prepare_publication(
            commit,
            self.resolved.observed.ticket(),
            |coordinator, claim| {
                let result = self.prepare_under_claim(coordinator, current_epoch, cache, claim);
                if result.is_err() {
                    cache.abandon_mutation();
                }
                result
            },
        )
    }

    /// Serializes and fences a mutation under its already consumed commit acquisition.
    /// # Errors
    /// Rejects changed dependencies, an unavailable journal or absent writable ownership.
    /// Version and cluster updates, epoch construction, journal serialization, request
    /// allocation and cache range fencing can each fail.
    fn prepare_under_claim(
        self,
        coordinator: &mut MutationCoordinatorState,
        current_epoch: &CommittedEpoch,
        cache: &mut crate::MetadataCache,
        claim: CommitAcquisition,
    ) -> Result<CommitReadyMutation> {
        if !self.resolved.is_current(coordinator) {
            return Err(Error::ClusterReferenceConflict);
        }
        let version_publication =
            coordinator.prepare_version_publication(&self.resolved.observed)?;
        // Publication owns the slot increments; snapshot preparation no longer needs the inputs.
        drop(self.resolved.observed);
        let journal = coordinator.journal_for_commit(current_epoch)?;

        let current_clusters = current_epoch
            .clusters
            .as_ref()
            .ok_or(Error::ReadOnlyFilesystem)?;
        let durable_clusters = ClusterReferenceIndex::successor_snapshot(
            current_clusters,
            &self.resolved.cluster_deltas,
        )?;
        // The successor owns or shares its runs independently of the resolved deltas.
        drop(self.resolved.cluster_deltas);
        let checkpoint_clusters = durable_clusters
            .try_acquire()
            .map_err(memory::shared_failure)?;
        let durable_keys = current_epoch.fscrypt_keys.try_clone()?;
        let checkpoint_keys = durable_keys.try_clone()?;
        let superblock = self.resolved.primary.apply(current_epoch.superblock)?;

        let mut ordered_data_writes = Vec::new();
        ordered_data_writes
            .try_reserve_exact(self.resolved.data_writes.len())
            .map_err(|_| Error::OutOfMemory)?;
        for write in self.resolved.data_writes {
            ordered_data_writes.try_push(crate::StorageRequest::Write {
                target: crate::StorageTarget::Filesystem,
                offset: write.offset,
                buffer: write.bytes,
            })?;
        }

        let prepared = journal.prepare_commit(
            current_epoch.superblock.block_size(),
            self.resolved.journal_blocks,
        )?;
        let (journal_writes, planned_commit_write, journal_target, overlay, checkpoint) =
            prepared.into_parts();
        let commit_write = planned_commit_write.into_request();
        let (home_writes, planned_clean_write, clean_journal) = checkpoint.into_parts();
        let durable_sequence = current_epoch.sequence().next()?;
        let checkpoint_sequence = durable_sequence.next()?;
        let durable_epoch = CommittedEpoch::prepared(
            current_epoch,
            durable_sequence,
            superblock,
            durable_keys,
            Some(durable_clusters),
            overlay,
        )?;
        let checkpointed_epoch = CommittedEpoch::prepared(
            current_epoch,
            checkpoint_sequence,
            superblock,
            checkpoint_keys,
            Some(checkpoint_clusters),
            Vec::new(),
        )?;
        let checkpoint = CheckpointOperation {
            home_writes,
            clean_write: planned_clean_write.into_request(),
            clean_journal,
            checkpointed_epoch,
        };
        cache.begin_mutation(
            ordered_data_writes
                .iter()
                .chain(journal_writes.iter())
                .chain(core::iter::once(&commit_write))
                .chain(checkpoint.home_writes.iter())
                .chain(core::iter::once(&checkpoint.clean_write)),
        )?;
        Ok(CommitReadyMutation {
            claim,
            ordered_data_writes,
            journal_writes,
            commit_write,
            journal_target,

            durable_epoch,
            checkpoint,
            version_publication,
        })
    }
}

impl MutationResolvePass<'_, '_, '_> {
    /// Seals only staging whose public operations all completed successfully.
    /// # Errors
    /// Returns the first staging failure, incomplete-operation cancellation, or resolution failure.
    pub fn resolve(
        self,
        ticket: u64,
        coordinator: &MutationCoordinatorState,
    ) -> Result<MutationResolution> {
        match self.state {
            MutationState::Ready => self.mutation.resolve(ticket, coordinator, self.now),
            MutationState::Editing => Err(Error::OperationCancelled),
            MutationState::Rejected(error) => Err(error),
        }
    }
}
