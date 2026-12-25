//! Serialized construction of both successor epochs, version tables,
//! storage requests and cache exclusions before the first write.

use super::*;
use crate::disk_format::journal::Postimage;
use crate::volume::orphan::orphan_metadata_budget;
use crate::volume::pending_home::{PendingHomes, PendingImage};

/// Copies the pending images in the form that an extended journal interval accepts.
/// # Errors
/// Returns allocation failure.
fn pending_blocks(epoch: &CommittedEpoch) -> Result<Vec<JournalBlock>> {
    let mut blocks = Vec::new();
    blocks
        .try_reserve_exact(epoch.homes.len())
        .map_err(|_| Error::OutOfMemory)?;
    for image in epoch.homes.iter() {
        blocks.try_push(JournalBlock::new(
            image.block(),
            memory::copied_slice(image.bytes())?,
        ))?;
    }
    Ok(blocks)
}

/// Authority to admit the resolved output before any cache fencing or lower writes.
enum OutputAdmission<'a> {
    /// Portable caller handles either result.
    Any,
    /// Existing caller can only publish a mutation that emits no retained node.
    Ordinary,
    /// The receiver was reserved for exactly this named allocation in its original mount.
    Retained(&'a RetainedLinkIdentity),
}

impl ReservedMutation {
    /// Requests an independent durable commit behind the current replay origin.
    /// A refusal leaves both the reservation and the previous checkpoint intact.
    /// # Errors
    /// Returns a revoked grant, an exhausted identity or an invalid physical range.
    pub fn acquire_append(
        &self,
        coordinator: &mut MutationCoordinatorState,
        current: &CommittedEpoch,
    ) -> Result<Option<crate::CommitLease>> {
        let Some(window) = coordinator.append_window(current) else {
            return Ok(None);
        };
        if !self.append_eligible()
            || !window.fits(&pending_blocks(current)?, &self.resolved.journal_blocks)
            || self.aliases_pending_home(current)?
        {
            return Ok(None);
        }
        coordinator.issue_commit(self.resolved.observed.ticket())
    }

    /// A freed block could be reused as ordered data while its old journal
    /// image is still replayable. Net reference counts alone miss free/reuse.
    fn append_eligible(&self) -> bool {
        self.resolved.completion_durability == MutationCompletionDurability::JournalCommit
            && matches!(self.resolved.outputs, MutationOutputs::Ordinary(_))
            && !self.resolved.released_storage
            && !self
                .resolved
                .cluster_deltas
                .runs()
                .iter()
                .any(|change| change.delta < 0)
    }

    /// Ordered data cannot be shadowed by any image that recovery would replay.
    /// # Errors
    /// Returns an invalid block coordinate or range overflow.
    fn aliases_pending_home(&self, current: &CommittedEpoch) -> Result<bool> {
        let size = current.superblock.block_size();
        for write in &self.resolved.data_writes {
            if current
                .homes
                .intersecting(size, write.offset, write.bytes.len())?
                .next()
                .is_some()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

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
                            RetainedPublication::Owner { owner, .. }
                                if owner.matches_origin(origin) => {}
                            _ => return Err(Error::StaleReadContext),
                        }
                    }
                }
                self.prepare_under_claim(coordinator, current_epoch, cache, claim)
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
        let eligible = self.append_eligible();
        if coordinator.checkpoint_can_extend(current_epoch)
            && (!eligible || self.aliases_pending_home(current_epoch)?)
        {
            return Err(Error::ClusterReferenceConflict);
        }
        // These snapshots were available on the reservation, not to commit preparation.
        let retained_node = self.resolved.outputs.into_retained();
        let version_publication =
            coordinator.prepare_version_publication(&self.resolved.observed)?;
        // Publication owns the slot increments; snapshot preparation no longer needs the inputs.
        drop(self.resolved.observed);
        let current_superblock = current_epoch.superblock;
        if retained_node.is_some() {
            // Do not create an orphan the same journal could not reclaim after a restart.
            coordinator
                .journal_for_commit(current_epoch)?
                .require_metadata_capacity(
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

        let mut precommit = Vec::new();
        crate::disk::storage::append_write_runs(
            &mut precommit,
            crate::StorageTarget::Filesystem,
            current_superblock.block_size(),
            self.resolved.data_writes,
        )?;

        if let Some(tail) = coordinator.ordered_tail(current_epoch) {
            tail.join_next_run(&mut precommit)?;
        }
        let data_count = precommit.len();
        let changed = self.resolved.journal_blocks.len();
        let prior = coordinator.append_window(current_epoch);
        let prepared = match prior {
            Some(window) => window.extend(
                &pending_blocks(current_epoch)?,
                self.resolved.journal_blocks,
            )?,
            None => coordinator
                .journal_for_commit(current_epoch)?
                .prepare_commit(
                    current_epoch.superblock.block_size(),
                    self.resolved.journal_blocks,
                )?,
        };
        let (journal_writes, planned_commit_write, journal_target, overlay, checkpoint) =
            prepared.into_parts();
        // The commit record is withheld until the payload barrier. One device can
        // persist both ordered data and log at that boundary. An independent log
        // cannot cover the filesystem, so fence it before touching that log.
        if journal_target == crate::StorageTarget::ExternalJournal {
            precommit.try_push(crate::StorageRequest::Flush {
                target: crate::StorageTarget::Filesystem,
            })?;
        }
        if precommit.is_empty() {
            precommit = journal_writes;
        } else {
            precommit
                .try_reserve_exact(journal_writes.len())
                .map_err(|_| Error::OutOfMemory)?;
            for request in journal_writes {
                precommit.try_push(request)?;
            }
        }
        let commit_write = planned_commit_write.into_request();
        let (home_writes, retirement) = checkpoint.into_parts();
        let window = if eligible {
            crate::disk_format::journal::AppendWindow::prepare(&retirement, overlay.len())?
        } else {
            None
        };
        let durable_sequence = current_epoch.sequence().next()?;
        let checkpoint_sequence = durable_sequence.next()?;
        // The journal lists the incoming images first, before those of its predecessors.
        let mut installed = Vec::new();
        let mut images = Vec::new();
        for image in overlay.into_iter().take(changed) {
            installed.try_push(image.block())?;
            images.try_push(PendingImage::seal(image, durable_sequence)?)?;
        }
        let homes = current_epoch.homes.with_installed(images)?;
        let ordered_tail = window.as_ref().and_then(|_| {
            let data = precommit.get(..data_count)?;
            OrderedTail::capture(current_superblock.block_size(), data.last()?, &homes)
        });
        let durable_epoch = CommittedEpoch::prepared(
            current_epoch,
            durable_sequence,
            superblock,
            durable_keys,
            Some(durable_clusters),
            homes,
            installed,
        )?;
        let checkpointed_epoch = CommittedEpoch::prepared(
            current_epoch,
            checkpoint_sequence,
            superblock,
            checkpoint_keys,
            Some(checkpoint_clusters),
            PendingHomes::settled(checkpoint_sequence),
            Vec::new(),
        )?;
        let checkpoint = CheckpointOperation {
            window,
            ordered_tail,
            home_writes,
            retirement,
            checkpointed_epoch,
        };
        cache.retire_written(precommit.iter())?;
        Ok(CommitReadyMutation {
            claim,
            precommit,
            commit_write,
            journal_target,

            durable_epoch,
            checkpoint,
            version_publication,
            retained_node,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BlockSize, ByteOffset, Error, RangeWrite, Result, StorageRequestSequence,
        StorageRequestSequenceStep,
    };
    use crate::{CompletedStorageTransfer, StorageCompletion, StorageRequest, StorageTarget};
    use alloc::vec;
    use alloc::vec::Vec;

    /// # Errors
    /// Reports preparation failure or a missing ordered transfer.
    /// # Panics
    /// Fails if a transfer crosses a gap, overwrite, partial block or the contiguous allocation budget,
    /// or if a partial device completion exposes the next request.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "assertions distinguish incorrect transfer boundaries from a fixture preparation error"
    )]
    fn ordered_transfers_keep_physical_order_and_require_exact_completion() -> Result<()> {
        let mut writes = Vec::new();
        for value in 0..17_u8 {
            writes.push(RangeWrite {
                offset: ByteOffset::new(u64::from(value) * 4096),
                bytes: vec![value; 4096],
            });
        }
        for (offset, len, value) in [
            (18 * 4096, 4096, 18),
            (18 * 4096, 4096, 19),
            (19 * 4096, 512, 20),
        ] {
            writes.push(RangeWrite {
                offset: ByteOffset::new(offset),
                bytes: vec![value; len],
            });
        }
        let mut requests = Vec::new();
        crate::disk::storage::append_write_runs(
            &mut requests,
            StorageTarget::Filesystem,
            BlockSize::from_superblock_log(2)?,
            writes,
        )?;
        assert_eq!(requests.len(), 5);
        for (request, (start, len, first)) in requests.iter().zip([
            (0, 65536, 0),
            (16, 4096, 16),
            (18, 4096, 18),
            (18, 4096, 19),
            (19, 512, 20),
        ]) {
            let StorageRequest::Write {
                target: StorageTarget::Filesystem,
                offset,
                buffer,
            } = request
            else {
                return Err(Error::DeviceIo);
            };
            assert_eq!((offset.get(), buffer.len()), (start * 4096, len));
            let (blocks, remainder) = buffer.as_chunks::<4096>();
            for (block, expected) in blocks.iter().zip(first..=u8::MAX) {
                assert!(block.iter().all(|byte| *byte == expected));
            }
            assert!(remainder.iter().all(|byte| *byte == first));
        }
        let StorageRequestSequenceStep::Submit { request, suspended } =
            StorageRequestSequence::new(requests, ()).advance()
        else {
            return Err(Error::DeviceIo);
        };
        let partial =
            StorageCompletion::success(CompletedStorageTransfer::from_request(request), 4096);
        assert!(matches!(suspended.complete(partial), Err(Error::DeviceIo)));
        Ok(())
    }
}
