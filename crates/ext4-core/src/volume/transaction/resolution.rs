//! Seal a completed edit pass and record its dependencies before reserving any resources.

use super::*;
use crate::disk_format::inode::FileDataPersistence;
use crate::volume::inode_record::StagedInodeRecord;

/// Publication role selected without decoding a staged inode's raw bytes.
enum MetadataUpdateKind {
    /// Active FCB snapshot without reopening a removed link.
    Retained,
    /// The staged namespace inode publishes its live metadata and attributes.
    Live,
    /// The retired allocation invalidates a previous inode identity.
    Retired,
}

/// Selects the update emitted for an inode while excluding private live quota and value records.
fn metadata_update_kind(
    inode: &StagedInodeRecord,
    superblock: &Superblock,
) -> Option<MetadataUpdateKind> {
    match inode {
        StagedInodeRecord::Live(_) if !superblock.is_quota_inode(inode.id()) => {
            Some(MetadataUpdateKind::Live)
        }
        StagedInodeRecord::Recovering(
            crate::volume::inode_record::RecoverableOrphanInode::Unlinked(_),
        ) => Some(MetadataUpdateKind::Retained),
        StagedInodeRecord::Deleted(_) => Some(MetadataUpdateKind::Retired),
        StagedInodeRecord::Live(_)
        | StagedInodeRecord::Special(_)
        | StagedInodeRecord::ChainLink(_)
        | StagedInodeRecord::Recovering(_)
        | StagedInodeRecord::Attribute(_) => None,
    }
}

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
        if let Some(publication) = &self.retained_node {
            publication.require_reclaim_predecessor(coordinator)?;
        }
        self.stage_quota_usage(now)?;
        let deltas = self.commit_changes(now)?;
        let mut journal_blocks = self
            .metadata_images(super::images::ImagePurpose::Mutation(now))?
            .into_blocks();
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
        for block in &self.unchanged_block_dependencies {
            let resource = MutationResource::journal_block(*block);
            observed.record(
                crate::MutationIntent::Observe(resource),
                coordinator.resource_version(resource),
            )?;
        }
        // The completed metadata images required sealed inode slots. Counting their
        // publication roles needs no additional inode decoding or reads.
        let update_count = self
            .inode_updates
            .records()
            .filter(|inode| metadata_update_kind(inode, &self.volume.superblock).is_some())
            .count();
        let mut node_metadata_updates = Vec::new();
        node_metadata_updates
            .try_reserve_exact(update_count)
            .map_err(|_| Error::OutOfMemory)?;
        for index in 0..self.inode_updates.len() {
            let inode = self
                .inode_updates
                .record_at(index)
                .ok_or(Error::InvalidInode)?;
            if matches!(inode, StagedInodeRecord::ChainLink(_)) {
                // Block dependencies above serialize splices with data writes and other splices.
                continue;
            }
            let inode_id = inode.id();
            match metadata_update_kind(inode, &self.volume.superblock) {
                Some(MetadataUpdateKind::Retained) => {
                    let StagedInodeRecord::Recovering(record) = inode else {
                        return Err(Error::InvalidInode);
                    };
                    let stream = LiveInodeRecord::retained(record.raw().try_clone_record()?)?;
                    node_metadata_updates.try_push(self.node_metadata_update(&stream)?)?;
                }
                Some(MetadataUpdateKind::Live) => {
                    let record = self.raw_inode_for_policy(inode_id)?;
                    node_metadata_updates.try_push(self.node_metadata_update(&record)?)?;
                }
                Some(MetadataUpdateKind::Retired) => {
                    node_metadata_updates
                        .try_push(NodeMetadataUpdate::Retired { inode: inode_id })?;
                }
                None => {}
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
            observed.record(
                crate::MutationIntent::Observe(resource),
                coordinator.resource_version(resource),
            )?;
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
            outputs: MutationOutputs::resolved(node_metadata_updates, self.retained_node),
            data_writes,
            journal_blocks,
            deltas,
            cluster_deltas: core::mem::take(&mut self.cluster_deltas),
        }))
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
