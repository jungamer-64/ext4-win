//! Ordered data writes of one mutation and its entry into the running transaction.

use super::*;
use crate::volume::ordered_tail::OrderedTail;
use crate::volume::orphan::orphan_metadata_budget;
use crate::volume::pending_home::PendingImage;
use crate::volume::session::DataWriteLease;

/// Reservation outcome before the first data write.
#[derive(Debug)]
pub enum WriteAdmission {
    /// The caller submits these writes and then accepts the mutation.
    Prepared {
        /// File data in physical order; empty for a pure metadata change.
        sequence: StorageRequestSequence<WrittenMutation>,
        /// Returned by acceptance, or by the caller if a write fails.
        lease: DataWriteLease,
    },
    /// The data targets a block that still has a logged image. Replay would write that image
    /// over the data, so the current epoch must be checkpointed first.
    AwaitCheckpoint(ReservedMutation),
}

/// Mutation whose file data reached the device, although not necessarily stable storage.
#[derive(Debug)]
pub struct WrittenMutation {
    /// Plan whose data writes have been consumed.
    resolved: ResolvedMutation,
    /// Last data block, offered to an adjoining write.
    ordered_tail: Option<OrderedTail>,
}

/// Outcome of joining the running transaction.
#[derive(Debug)]
pub enum Acceptance {
    /// Readers and later mutations see the change; storage may not hold it yet.
    Accepted(AcceptedMutation),
    /// The running transaction has no room. The caller retries after the next commit starts.
    Full {
        /// Unchanged mutation.
        mutation: WrittenMutation,
        /// Data-write permission that is still held.
        lease: DataWriteLease,
    },
}

/// Everything that one accepted mutation publishes.
#[derive(Debug)]
pub struct AcceptedMutation {
    /// Successor epoch, already current in the coordinator.
    pub epoch: CommittedEpoch,
    /// Ownership of the inode whose last name this mutation removed while a stream was open.
    pub retained: Option<RetainedNode>,
}

impl ReservedMutation {
    /// Whether ordered data targets a block with an image that recovery would replay.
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

    /// Checks that the caller reserved a receiver for exactly the ownership this mutation emits.
    /// # Errors
    /// Rejects a missing, unexpected or different receiver.
    fn require_receiver(&self, receiver: Option<&RetainedLinkIdentity>) -> Result<()> {
        match (receiver, &self.resolved.outputs) {
            (None, MutationOutputs::Ordinary(_)) => Ok(()),
            (Some(origin), MutationOutputs::Retained(output)) => match output.as_ref() {
                RetainedPublication::Owner { owner, .. } if owner.matches_origin(origin) => Ok(()),
                _ => Err(Error::StaleReadContext),
            },
            (Some(_), MutationOutputs::Ordinary(_)) | (None, MutationOutputs::Retained(_)) => {
                Err(Error::UnsupportedWriteFeature)
            }
        }
    }

    /// Prepares the file data writes while the caller holds every resource intent. `receiver`
    /// names the allocation whose retained ownership the caller can take.
    /// # Errors
    /// Rejects a stale plan or epoch, a receiver that does not match the emitted ownership, and
    /// a mutation too large for the journal. Request allocation can fail. No failure has any
    /// effect on storage.
    pub fn prepare_writes(
        mut self,
        receiver: Option<&RetainedLinkIdentity>,
        coordinator: &mut MutationCoordinatorState,
        current: &CommittedEpoch,
        cache: &mut crate::MetadataCache,
    ) -> Result<WriteAdmission> {
        self.require_receiver(receiver)?;
        coordinator.require_current(current)?;
        if !self.resolved.is_current(coordinator) {
            return Err(Error::ClusterReferenceConflict);
        }
        let capacity = coordinator.journal_capacity()?;
        if receiver.is_some() {
            // Do not create an orphan that the same journal could not reclaim after a restart.
            capacity.require_metadata(orphan_metadata_budget(current.superblock))?;
        }
        capacity.require_transaction(self.resolved.journal_blocks.len())?;
        if self.aliases_pending_home(current)? {
            return Ok(WriteAdmission::AwaitCheckpoint(self));
        }
        let size = current.superblock.block_size();
        let mut requests = Vec::new();
        crate::disk::storage::append_write_runs(
            &mut requests,
            crate::StorageTarget::Filesystem,
            size,
            core::mem::take(&mut self.resolved.data_writes),
        )?;
        cache.retire_written(requests.iter())?;
        let lease = coordinator.admit_writes(&mut requests)?;
        let ordered_tail = requests
            .last()
            .and_then(|last| OrderedTail::capture(size, last));
        Ok(WriteAdmission::Prepared {
            sequence: StorageRequestSequence::new(
                requests,
                WrittenMutation {
                    resolved: self.resolved,
                    ordered_tail,
                },
            ),
            lease,
        })
    }
}

impl WrittenMutation {
    /// Joins the running transaction and publishes the successor epoch in one step without I/O.
    /// The caller still holds every resource intent.
    /// # Errors
    /// Rejects lost media ownership, a foreign lease, an epoch that is not current, or changed
    /// dependencies. Accounting, allocation and the journal capacity can also fail. Every
    /// failure returns the lease and leaves the current epoch in place.
    pub fn accept(
        self,
        lease: DataWriteLease,
        coordinator: &mut MutationCoordinatorState,
        current: &CommittedEpoch,
    ) -> Result<Acceptance> {
        let joined = coordinator.join_running(
            current,
            self.resolved.journal_blocks.iter().map(JournalBlock::block),
        );
        let running = match joined {
            Ok(Some(running)) => running,
            Ok(None) => {
                return Ok(Acceptance::Full {
                    mutation: self,
                    lease,
                });
            }
            Err(error) => {
                coordinator.abandon_writes(lease)?;
                return Err(error);
            }
        };
        coordinator.abandon_writes(lease)?;
        let Self {
            resolved,
            ordered_tail,
        } = self;
        let versions = coordinator.prepare_version_publication(&resolved.observed)?;
        // Publication owns the slot increments; the inputs are no longer needed.
        drop(resolved.observed);
        let sequence = current.sequence().next()?;
        let clusters = ClusterReferenceIndex::successor_snapshot(
            current.clusters.as_ref().ok_or(Error::ReadOnlyFilesystem)?,
            &resolved.cluster_deltas,
        )?;
        let releases = current.releases.with_freed(
            &resolved.cluster_deltas,
            clusters.get(),
            sequence,
            coordinator.sealed_epoch(),
        )?;
        drop(resolved.cluster_deltas);
        let mut installed = Vec::new();
        let mut images = Vec::new();
        let count = resolved.journal_blocks.len();
        installed
            .try_reserve_exact(count)
            .map_err(|_| Error::OutOfMemory)?;
        images
            .try_reserve_exact(count)
            .map_err(|_| Error::OutOfMemory)?;
        for block in resolved.journal_blocks {
            installed.try_push(block.block())?;
            images.try_push(PendingImage::seal(block, sequence)?)?;
        }
        let epoch = CommittedEpoch::prepared(
            current,
            EpochSuccessor {
                sequence,
                superblock: resolved.primary.apply(current.superblock)?,
                fscrypt_keys: current.fscrypt_keys.try_clone()?,
                clusters: Some(clusters),
                homes: current.homes.with_installed(images)?,
                releases,
                installed,
            },
        )?;
        let ordered_tail = ordered_tail
            .filter(|tail| tail.is_current(epoch.superblock.block_size(), &epoch.homes));
        coordinator.publish_accepted(&epoch, versions, running, resolved.deltas, ordered_tail);
        Ok(Acceptance::Accepted(AcceptedMutation {
            epoch,
            retained: resolved
                .outputs
                .into_retained()
                .and_then(|publication| (*publication).into_owner()),
        }))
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
