//! Serialized construction of both successor epochs, version tables,
//! storage requests and cache exclusions before the first write.

use super::*;
use crate::disk_format::superblock::JournalMode;
use crate::volume::orphan::orphan_metadata_budget;

/// Authority to admit the resolved output before any cache fencing or lower writes.
enum OutputAdmission<'a> {
    /// Portable caller handles either result.
    Any,
    /// Existing caller can only publish a mutation that emits no retained file.
    Ordinary,
    /// The receiver was reserved for exactly this named allocation in its original mount.
    Retained(&'a RetainedLinkIdentity),
}

impl ReservedMutation {
    /// Releases the preparation snapshots after the caller has made its own publication metadata.
    ///
    /// This does not publish the mutation or change its reservation. Subsequent calls to
    /// [Self::node_metadata_updates] return an empty slice.
    pub fn discard_node_metadata_updates(&mut self) {
        self.resolved.outputs.discard_node_updates();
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
        commit: crate::CommitLease,
        coordinator: &mut MutationCoordinatorState,
        current_epoch: &CommittedEpoch,
        cache: &mut crate::MetadataCache,
    ) -> Result<CommitReadyMutation> {
        self.prepare_for_output(
            commit,
            coordinator,
            current_epoch,
            cache,
            OutputAdmission::Any,
        )
    }

    /// Prepares a mutation for a caller that cannot receive a retained stream owner.
    /// # Errors
    /// Rejects a retained-owner result before journal preparation, cache fencing or lower writes.
    /// An accepted grant is released on refusal. Other preparation failures match prepare_commit.
    pub fn prepare_ordinary_commit(
        self,
        commit: crate::CommitLease,
        coordinator: &mut MutationCoordinatorState,
        current_epoch: &CommittedEpoch,
        cache: &mut crate::MetadataCache,
    ) -> Result<CommitReadyMutation> {
        self.prepare_for_output(
            commit,
            coordinator,
            current_epoch,
            cache,
            OutputAdmission::Ordinary,
        )
    }

    /// Prepares a commit that must emit the owner for a reserved exact receiver.
    /// # Errors
    ///
    /// Rejects a missing or different retained allocation before cache fencing or lower effects.
    /// Refusal releases the accepted grant; normal preparation errors are preserved.
    pub fn prepare_retained_commit(
        self,
        commit: crate::CommitLease,
        coordinator: &mut MutationCoordinatorState,
        current_epoch: &CommittedEpoch,
        cache: &mut crate::MetadataCache,
        origin: &RetainedLinkIdentity,
    ) -> Result<CommitReadyMutation> {
        self.prepare_for_output(
            commit,
            coordinator,
            current_epoch,
            cache,
            OutputAdmission::Retained(origin),
        )
    }

    /// Checks output authority inside the same grant consumption as fallible commit preparation.
    /// # Errors
    /// Releases an accepted claim if either output admission or normal preparation fails.
    fn prepare_for_output(
        self,
        commit: crate::CommitLease,
        coordinator: &mut MutationCoordinatorState,
        current_epoch: &CommittedEpoch,
        cache: &mut crate::MetadataCache,
        admission: OutputAdmission<'_>,
    ) -> Result<CommitReadyMutation> {
        coordinator.prepare_publication(
            commit,
            self.resolved.observed.ticket(),
            |coordinator, claim| {
                match (admission, &self.resolved.outputs) {
                    (OutputAdmission::Any, _)
                    | (OutputAdmission::Ordinary, MutationOutputs::Ordinary(_)) => {}
                    (OutputAdmission::Ordinary, MutationOutputs::Retained(_))
                    | (OutputAdmission::Retained(_), MutationOutputs::Ordinary(_)) => {
                        return Err(Error::UnsupportedWriteFeature);
                    }
                    (OutputAdmission::Retained(origin), MutationOutputs::Retained(output)) => {
                        match output.as_ref() {
                            RetainedPublication::Owner { file, .. }
                                if file.matches_origin(origin) => {}
                            _ => return Err(Error::StaleReadContext),
                        }
                    }
                }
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
        // These snapshots were available on the reservation, not to commit preparation.
        let retained_file = self.resolved.outputs.into_retained();
        let version_publication =
            coordinator.prepare_version_publication(&self.resolved.observed)?;
        // Publication owns the slot increments; snapshot preparation no longer needs the inputs.
        drop(self.resolved.observed);
        let journal = coordinator.journal_for_commit(current_epoch)?;
        let current_superblock = current_epoch.superblock;
        if retained_file.is_some()
            && matches!(current_superblock.journal_mode(), JournalMode::Internal(_))
        {
            // Do not create an orphan the same journal could not reclaim after a restart.
            journal.require_metadata_capacity(
                orphan_metadata_budget(current_superblock),
                current_superblock.block_size(),
            )?;
        }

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
            retained_file,
        })
    }
}
