//! Transaction commit serialization and journal handoff.

use super::super::metadata_image::MetadataImages;
use super::*;
use core::borrow::Borrow;

impl<'storage, 'epoch> MetadataMutation<'storage, 'epoch> {
    /// Separates the backing view from the borrowed block images in commit order.
    fn staged_metadata_blocks(
        &mut self,
    ) -> (&mut EpochReadView<'storage, 'epoch>, [&[BlockImage]; 5]) {
        (
            &mut self.volume,
            [
                &self.block_bitmap_updates,
                &self.inode_bitmap_updates,
                &self.directory_updates,
                &self.extent_updates,
                &self.xattr_updates,
            ],
        )
    }

    /// Checks staged block offsets before serializing the derived metadata ranges.
    /// # Errors
    /// Returns address conversion, read, layout, allocation or checksum failures.
    fn metadata_range_writes(
        &mut self,
        write_time: Option<Ext4Timestamp>,
    ) -> Result<Vec<RangeWrite>> {
        let block_size = self.volume.superblock.block_size();
        for image in self.staged_metadata_blocks().1.into_iter().flatten() {
            block_size.offset_of(image.block)?;
        }
        let mut writes = Vec::new();
        for delta in &self.group_deltas {
            let mut descriptor = BlockGroupDescriptor::read_from(
                &mut self.volume.device,
                &self.volume.superblock,
                delta.group,
            )?;
            if !delta.free_clusters_delta.is_zero() {
                descriptor.apply_free_clusters_delta(
                    delta.free_clusters_delta,
                    &self.volume.superblock,
                    delta.group,
                )?;
            }
            if delta.free_inodes_delta != 0 {
                descriptor.apply_free_inodes_delta(
                    delta.free_inodes_delta,
                    &self.volume.superblock,
                    delta.group,
                )?;
            }
            if delta.used_dirs_delta != 0 {
                descriptor.apply_used_dirs_delta(
                    delta.used_dirs_delta,
                    &self.volume.superblock,
                    delta.group,
                )?;
            }
            if delta.block_bitmap_initialization == BitmapInitializationTransition::Initialize {
                descriptor.initialize_block_bitmap(&self.volume.superblock, delta.group)?;
            }
            if delta.inode_bitmap_initialization == BitmapInitializationTransition::Initialize {
                descriptor.initialize_inode_bitmap(&self.volume.superblock, delta.group)?;
            }
            if let Some(bitmap) = self
                .block_bitmap_updates
                .iter()
                .find(|bitmap| bitmap.block == descriptor.block_bitmap())
            {
                descriptor.refresh_block_bitmap_checksum(
                    &self.volume.superblock,
                    delta.group,
                    bitmap.bytes.as_slice(),
                )?;
            }
            if let Some(bitmap) = self
                .inode_bitmap_updates
                .iter()
                .find(|bitmap| bitmap.block == descriptor.inode_bitmap())
            {
                descriptor.refresh_inode_bitmap_metadata(
                    &self.volume.superblock,
                    delta.group,
                    bitmap.bytes.as_slice(),
                )?;
            }
            let (offset, bytes) = descriptor.into_write_parts();
            writes.try_push(RangeWrite { offset, bytes })?;
        }
        if !self.free_clusters_delta.is_zero()
            || self.free_inodes_delta != 0
            || self.volume_label_update.is_some()
            || self.mark_filesystem_error
        {
            writes.try_push(RangeWrite {
                offset: ByteOffset::new(SUPERBLOCK_OFFSET),
                bytes: self.updated_superblock_bytes(write_time)?,
            })?;
        }
        for inode in self.inode_updates.resolved()? {
            let mut inode = inode.try_clone()?;
            inode.refresh_checksum(&self.volume.superblock)?;
            let (offset, bytes) = inode.into_write_parts();
            writes.try_push(RangeWrite { offset, bytes })?;
        }
        Ok(writes)
    }

    /// Applies staged blocks in commit order, accepting both owned and borrowed sources.
    /// # Errors
    /// Propagates address conversion, source reads and block patch failures.
    fn patch_block_images(
        volume: &mut EpochReadView<'storage, 'epoch>,
        images: &mut MetadataImages,
        block_size: BlockSize,
        staged: impl IntoIterator<Item = impl Borrow<BlockImage>>,
    ) -> Result<()> {
        for source in staged {
            let image = source.borrow();
            images.patch(volume, block_size.offset_of(image.block)?, &image.bytes)?;
        }
        Ok(())
    }

    /// Applies the derived descriptor, superblock and inode patches after the full blocks.
    /// # Errors
    /// Propagates source reads and range patch failures.
    fn patch_range_writes(
        volume: &mut EpochReadView<'storage, 'epoch>,
        images: &mut MetadataImages,
        ranges: Vec<RangeWrite>,
    ) -> Result<()> {
        for write in ranges {
            images.patch(volume, write.offset, &write.bytes)?;
        }
        Ok(())
    }

    /// Uses the final bitmap and directory staging only while building ordinary postimages.
    /// # Errors
    /// Propagates preflight, derived range encoding, backing reads and patch failures.
    /// A suspended or failed resolve discards this entire staging pass.
    fn take_metadata_images(&mut self, write_time: Ext4Timestamp) -> Result<MetadataImages> {
        let block_size = self.volume.superblock.block_size();
        let mut images = MetadataImages::new(block_size);
        let ranges = self.metadata_range_writes(Some(write_time))?;
        // Bitmap bytes have already supplied the descriptor checksums. Release each
        // owned source after its patch, not after every postimage has accumulated.
        let finished_staging = [
            core::mem::take(&mut self.block_bitmap_updates),
            core::mem::take(&mut self.inode_bitmap_updates),
            core::mem::take(&mut self.directory_updates),
        ];
        Self::patch_block_images(
            &mut self.volume,
            &mut images,
            block_size,
            finished_staging.into_iter().flatten(),
        )?;
        // The live inode projection still needs the remaining staged metadata.
        Self::patch_block_images(
            &mut self.volume,
            &mut images,
            block_size,
            self.extent_updates.iter().chain(&self.xattr_updates),
        )?;
        Self::patch_range_writes(&mut self.volume, &mut images, ranges)?;
        Ok(images)
    }

    /// Recovery has no precommit data writes: allocator zeroes and metadata share one full commit.
    /// # Errors
    /// Patching allocator writes can fail before the metadata pass begins. Both passes can
    /// fail a range check, suspend for a source read or run out of image storage.
    pub(super) fn recovery_images(&mut self) -> Result<MetadataImages> {
        let block_size = self.volume.superblock.block_size();
        let mut images = MetadataImages::new(block_size);
        for write in &self.file_writes {
            images.patch(&mut self.volume, write.write.offset, &write.write.bytes)?;
        }
        let ranges = self.metadata_range_writes(None)?;
        let (volume, staged) = self.staged_metadata_blocks();
        Self::patch_block_images(
            volume,
            &mut images,
            block_size,
            staged.into_iter().flatten(),
        )?;
        Self::patch_range_writes(volume, &mut images, ranges)?;
        Ok(images)
    }

    /// Stamps ordinary superblock writes without adding a shared block to inode-only commits.
    /// Recovery preserves the replayed event clock instead of inventing a new write time.
    /// # Errors
    ///
    /// Propagates image allocation and primary read errors, invalid free counters, and
    /// failures encoding the label, error flag, write time or final checksum.
    fn updated_superblock_bytes(&mut self, write_time: Option<Ext4Timestamp>) -> Result<Vec<u8>> {
        let offset = ByteOffset::new(SUPERBLOCK_OFFSET);
        let mut bytes = if write_time.is_some() {
            self.volume
                .device
                .read_copied_exact_unstamped(1024, || Ok(offset))?
        } else {
            let mut bytes = memory::repeated_vec(0_u8, 1024)?;
            self.volume.device.read_exact_at(offset, &mut bytes)?;
            bytes
        };
        self.volume
            .superblock
            .apply_free_cluster_delta_to_raw(&mut bytes, self.free_clusters_delta)?;
        if self.free_inodes_delta != 0 {
            let current = u64::from(le_u32(&bytes, disk_offset(SUPERBLOCK_FREE_INODES_OFFSET))?);
            let raw_delta = self.free_inodes_delta;
            let updated = if raw_delta.is_negative() {
                current
                    .checked_sub(raw_delta.unsigned_abs())
                    .ok_or(Error::InvalidSuperblock)?
            } else {
                current
                    .checked_add(u64::try_from(raw_delta).map_err(|_| Error::ArithmeticOverflow)?)
                    .ok_or(Error::ArithmeticOverflow)?
            };
            put_le_u32(
                &mut bytes,
                disk_offset(SUPERBLOCK_FREE_INODES_OFFSET),
                u32::try_from(updated).map_err(|_| Error::ArithmeticOverflow)?,
            )?;
        }
        if let Some(label) = self.volume_label_update {
            label.write_to(&mut bytes)?;
        }
        if self.mark_filesystem_error {
            Superblock::mark_filesystem_error_in_raw(&mut bytes)?;
        }
        if let Some(now) = write_time {
            Superblock::update_write_time(&mut bytes, u64::try_from(now.seconds()).unwrap_or(0))?;
        }
        Superblock::refresh_checksum(&mut bytes)?;
        Ok(bytes)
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
        if !self.free_clusters_delta.is_zero()
            || self.free_inodes_delta != 0
            || self.volume_label_update.is_some()
            || self.mark_filesystem_error
        {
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
            mark_filesystem_error: self.mark_filesystem_error,
            completion_durability: self.completion_durability,
            observed,
            key_version,
            node_metadata_updates,
            data_writes,
            journal_blocks,
            cluster_deltas: core::mem::take(&mut self.cluster_deltas),
            free_clusters_delta: self.free_clusters_delta,
            free_inodes_delta: self.free_inodes_delta,
            volume_label_update: self.volume_label_update,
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
        claim: CommitClaim,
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
        let mut superblock = current_epoch.superblock;
        superblock.apply_free_cluster_delta(self.resolved.free_clusters_delta)?;
        superblock.apply_free_inode_delta(self.resolved.free_inodes_delta)?;
        if let Some(label) = self.resolved.volume_label_update {
            superblock.apply_volume_label(label);
        }
        if self.resolved.mark_filesystem_error {
            superblock.mark_filesystem_error();
        }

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

impl CommitReadyMutation {
    /// Consumes an unstarted write plan and releases its journal acquisition and cache fence.
    /// Dropping the plan alone retains the acquisition, so forgotten cleanup cannot admit a second commit.
    /// # Errors
    /// A foreign or superseded claim returns the error and the unstarted plan. The cache
    /// fence is released only after the coordinator accepts the abort.
    #[expect(
        clippy::result_large_err,
        reason = "rejected abort retains the owned write plan without allocating"
    )]
    pub fn abort(
        self,
        coordinator: &mut MutationCoordinatorState,
        cache: &mut crate::MetadataCache,
    ) -> core::result::Result<(), (Error, Self)> {
        if let Err(error) = coordinator.abort_prepared(self.durable_epoch.mount, self.claim) {
            return Err((error, self));
        }
        cache.abandon_mutation();
        Ok(())
    }

    /// Starts ordered data I/O while sealing all later commit and publication states.
    /// Transfer failure or abandoned continuation retains the acquisition: the mount owner must
    /// retire mutation admission and recover the journal before admitting another commit.
    #[must_use]
    pub fn start(self) -> StorageRequestSequence<OrderedDataDurability> {
        let durable = PreparedMutationPublication {
            claim: self.claim,

            durable_epoch: self.durable_epoch,
            checkpoint: self.checkpoint,
            version_publication: self.version_publication,
        };
        StorageRequestSequence::new(
            self.ordered_data_writes,
            OrderedDataDurability {
                journal_writes: self.journal_writes,
                next: JournalPayloadDurability {
                    journal_target: self.journal_target,
                    commit_write: self.commit_write,
                    durable,
                },
            },
        )
    }
}

impl DurableMutation {
    /// Publishes a durable commit using moves and fixed-table replacement only.
    ///
    /// Rejection consumes the supplied visibility lease and retains the durable mutation.
    /// Publication can be retried only if its matching acquisition still has unissued visibility
    /// authority; otherwise the mount owner must recover. No storage I/O is repeated, and this
    /// transition performs no allocation.
    /// # Errors
    /// Revoked authority, an invalid visibility lease or an unexpected successor returns
    /// the error and the still-owned durable mutation.
    #[expect(
        clippy::result_large_err,
        reason = "rejection must return owned durable state without allocating after commit"
    )]
    pub fn publish(
        self,
        visibility: super::super::VisibilityLease,
        coordinator: &mut MutationCoordinatorState,
    ) -> core::result::Result<PublishedMutation, (Error, Self)> {
        let prepared = self.0;
        if let Err((error, version_publication)) = coordinator.publish_durable(
            visibility,
            prepared.claim,
            &prepared.durable_epoch,
            prepared.version_publication,
        ) {
            return Err((
                error,
                Self(PreparedMutationPublication {
                    version_publication,
                    ..prepared
                }),
            ));
        }
        Ok(PublishedMutation {
            epoch: prepared.durable_epoch,
            checkpoint: prepared.checkpoint,
        })
    }
}

impl CheckpointOperation {
    /// Starts checkpoint home-block I/O while sealing clean publication state.
    /// # Errors
    /// Consumes the supplied lease on either outcome. Rejection returns the checkpoint, which can
    /// start only if its matching acquisition still has unissued checkpoint authority; otherwise
    /// the mount owner must recover.
    #[expect(
        clippy::result_large_err,
        reason = "rejection preserves owned checkpoint authority without allocating after commit"
    )]
    pub fn start(
        self,
        checkpoint: super::super::CheckpointLease,
        coordinator: &MutationCoordinatorState,
    ) -> core::result::Result<StorageRequestSequence<HomeBlockDurability>, (Error, Self)> {
        if let Err(error) = coordinator.authorize_checkpoint(checkpoint, &self.checkpointed_epoch) {
            return Err((error, self));
        }
        let journal_target = self.clean_write.target();
        Ok(StorageRequestSequence::new(
            self.home_writes,
            HomeBlockDurability {
                clean_write: self.clean_write,
                journal_target,
                clean_journal: self.clean_journal,
                checkpointed_epoch: self.checkpointed_epoch,
            },
        ))
    }
}

impl CheckpointPublication {
    /// Publishes prebuilt clean journal and overlay-free epoch after the final flush.
    ///
    /// This transition performs no allocation. Rejection retains the completed checkpoint proof.
    /// # Errors
    /// Revoked authority or an unmatched checkpoint returns the error with the completed
    /// publication, including the clean journal.
    #[expect(
        clippy::result_large_err,
        reason = "rejection preserves completed checkpoint state without allocating after durability"
    )]
    pub fn publish(
        self,
        coordinator: &mut MutationCoordinatorState,
    ) -> core::result::Result<CommittedEpoch, (Error, Self)> {
        if let Err((error, clean_journal)) =
            coordinator.publish_checkpoint(&self.checkpointed_epoch, self.clean_journal)
        {
            return Err((
                error,
                Self {
                    clean_journal,
                    ..self
                },
            ));
        }
        Ok(self.checkpointed_epoch)
    }
}

/// Maps a logical block through an ordered extent list.
pub(super) fn map_extents(extents: &[Extent], logical_block: LogicalBlock) -> BlockMapping {
    for extent in extents {
        match extent.map_logical(logical_block) {
            BlockMapping::Physical(block) => return BlockMapping::Physical(block),
            BlockMapping::Uninitialized => return BlockMapping::Uninitialized,
            BlockMapping::Hole => {}
        }
    }
    BlockMapping::Hole
}

/// Extends the serialized Merkle tree into the ext4 post-EOF verity metadata image.
/// # Errors
///
/// Returns allocation errors, inconsistent layout offsets or out-of-range metadata slices.
pub(super) fn verity_metadata_image(
    layout: Ext4VerityMetadataLayout,
    mut image: Vec<u8>,
    descriptor: &[u8],
) -> Result<Vec<u8>> {
    let metadata_bytes = usize::try_from(
        layout
            .metadata_end()
            .checked_sub(layout.merkle_tree_offset())
            .ok_or(Error::InvalidVerityMetadata)?,
    )
    .map_err(|_| Error::ArithmeticOverflow)?;
    // Only the alignment gap, descriptor slot and size tail need initialization.
    let suffix = metadata_bytes
        .checked_sub(image.len())
        .ok_or(Error::InvalidVerityMetadata)?;
    image
        .try_reserve_exact(suffix)
        .map_err(|_| Error::OutOfMemory)?;
    for _ in 0..suffix {
        image.try_push(0)?;
    }
    let descriptor_offset = usize::try_from(
        layout
            .descriptor_offset()
            .checked_sub(layout.merkle_tree_offset())
            .ok_or(Error::InvalidVerityMetadata)?,
    )
    .map_err(|_| Error::ArithmeticOverflow)?;
    let descriptor_end = descriptor_offset
        .checked_add(descriptor.len())
        .ok_or(Error::ArithmeticOverflow)?;
    memory::copy_exact(
        image
            .get_mut(descriptor_offset..descriptor_end)
            .ok_or(Error::InvalidVerityMetadata)?,
        descriptor,
    )?;
    let tail_offset = usize::try_from(
        layout
            .descriptor_size_offset()
            .checked_sub(layout.merkle_tree_offset())
            .ok_or(Error::InvalidVerityMetadata)?,
    )
    .map_err(|_| Error::ArithmeticOverflow)?;
    put_le_u32(
        &mut image,
        disk_offset(tail_offset),
        u32::try_from(descriptor.len()).map_err(|_| Error::ArithmeticOverflow)?,
    )?;
    Ok(image)
}

/// Converts an inode kind into the directory entry file-type byte domain.
pub(super) const fn directory_entry_kind(kind: InodeKind) -> DirectoryEntryKind {
    match kind {
        InodeKind::File => DirectoryEntryKind::File,
        InodeKind::Directory => DirectoryEntryKind::Directory,
        InodeKind::Symlink => DirectoryEntryKind::Symlink,
    }
}

/// Rejects `.` and `..` as caller-supplied child names.
/// # Errors
///
/// Returns an error when `name` is `.` or `..`.
pub(super) fn reject_reserved_directory_name(name: &Ext4Name) -> Result<()> {
    if matches!(name.bytes(), b"." | b"..") {
        Err(Error::InvalidName)
    } else {
        Ok(())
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

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fixture errors propagate"
)]
mod tests {
    use super::*;
    use crate::protection::TestCryptographicOperation;
    use crate::{FsverityBlockSize, FsverityHashAlgorithm, FsveritySalt, FsveritySignature};

    /// # Errors
    /// Returns fixture allocation, layout or serialization errors.
    /// # Panics
    /// Fails if the tree, alignment, signed descriptor, padding or size tail changes.
    #[test]
    fn verity_metadata_extends_empty_and_multilevel_trees_in_wire_order() -> Result<()> {
        let algorithm = FsverityHashAlgorithm::Sha256;
        let block = FsverityBlockSize::new(1024)?;
        let filesystem = BlockSize::from_superblock_log(2)?;
        let signature = FsveritySignature::new(&memory::repeated_vec(0x5a, 4096)?)?;
        let unsigned = FsveritySignature::empty();
        // Empty, single data block, one tree level and two tree levels. A signed
        // descriptor spans two filesystem blocks independently of the tree size.
        for (size, stored, slot, total, signature) in [
            (0, 0, 0, 4096, &unsigned),
            (513, 0, 0, 8192, &signature),
            (1025, 1024, 4096, 8192, &unsigned),
            (40 * 1024, 3072, 4096, 12288, &signature),
        ] {
            let salt = FsveritySalt::empty();
            let data = memory::repeated_vec(0x42, size)?;
            let tree = FsverityMerkleTree::build(
                &data,
                algorithm,
                block,
                &salt,
                &mut TestCryptographicOperation,
            )?;
            assert_eq!(tree.blocks().len(), stored);
            let size = u64::try_from(size).map_err(|_| Error::ArithmeticOverflow)?;
            let descriptor =
                FsverityDescriptor::new(algorithm, block, size, tree.root_hash(), salt)?
                    .to_bytes(signature)?;
            let length = u32::try_from(descriptor.len()).map_err(|_| Error::ArithmeticOverflow)?;
            let layout = Ext4VerityMetadataLayout::new(
                FileSize::from_bytes(size),
                filesystem,
                u64::try_from(stored).map_err(|_| Error::ArithmeticOverflow)?,
                length,
            )?;
            let mut expected = memory::repeated_vec(0_u8, total)?;
            let (prefix, tail) = expected
                .split_at_mut_checked(slot)
                .ok_or(Error::DeviceRange)?;
            memory::copy_exact(
                prefix.get_mut(..stored).ok_or(Error::DeviceRange)?,
                tree.blocks(),
            )?;
            memory::copy_exact(
                tail.get_mut(..descriptor.len()).ok_or(Error::DeviceRange)?,
                &descriptor,
            )?;
            memory::copy_exact(
                tail.last_chunk_mut::<4>().ok_or(Error::DeviceRange)?,
                &length.to_le_bytes(),
            )?;

            let mut blocks = tree.into_blocks();
            if stored == 1024 {
                blocks
                    .try_reserve_exact(total.checked_sub(stored).ok_or(Error::DeviceRange)?)
                    .map_err(|_| Error::OutOfMemory)?;
            }
            let reusable = (blocks.capacity() >= total).then_some(blocks.as_ptr());
            let actual = verity_metadata_image(layout, blocks, &descriptor)?;
            assert_eq!(actual, expected);
            if let Some(pointer) = reusable {
                assert_eq!(actual.as_ptr(), pointer);
            }
        }
        Ok(())
    }
}
