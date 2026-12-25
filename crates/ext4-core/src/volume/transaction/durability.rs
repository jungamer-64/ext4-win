//! Consume preallocated storage phases in barrier order. Only a confirmed
//! journal flush can produce a publication. A durable home checkpoint
//! leaves either a protected replay interval or a fully retired log.

use super::*;

use crate::disk::storage::{MAX_TRANSFER_PEERS, TransferGroup, TransferPeer};
use crate::volume::ordered_tail::OrderedTail;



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
        let (homes, retirement) = checkpoint.into_parts();
        let JournalRetirement::Clear {
            write: clean,
            successor: journal,
        } = retirement
        else {
            return Err(Error::JournalCorrupt);
        };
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

/// Disjoint writes on the filesystem device may share a precommit or home
/// barrier. A commit record has a separate continuation and cannot join.
#[derive(Debug)]
pub struct PendingWrites<Next> {
    /// First lower request awaiting its own exact completion.
    first: crate::StorageRequestIdentity,
    /// Following writes that share the group, in issue order.
    peers: Vec<Peer>,
    /// Held until every issued transfer finishes successfully.
    sequence: StorageRequestSequence<Next>,
}

/// Joining a transfer consumes its identity even when the device failed.
#[derive(Debug)]
enum Peer {
    /// The lower stack owns the buffer.
    InFlight(crate::StorageRequestIdentity),
    /// Its result cannot be overwritten by a later completion.
    Joined(Result<()>),
}

impl From<crate::PendingStorageTransfer<StorageRequestSequence<HomeBlockDurability>>>
    for PendingWrites<HomeBlockDurability>
{
    fn from(
        pending: crate::PendingStorageTransfer<StorageRequestSequence<HomeBlockDurability>>,
    ) -> Self {
        Self::new(pending)
    }
}

impl From<crate::PendingStorageTransfer<StorageRequestSequence<JournalPayloadDurability>>>
    for PendingWrites<JournalPayloadDurability>
{
    fn from(
        pending: crate::PendingStorageTransfer<StorageRequestSequence<JournalPayloadDurability>>,
    ) -> Self {
        Self::new(pending)
    }
}

impl<Next> TransferGroup for PendingWrites<Next> {
    fn reserve_peers(&mut self, sector_bytes: u32) -> usize {
        let count = self.independent_peers(sector_bytes);
        if self.peers.try_reserve_exact(count).is_err() {
            return 0;
        }
        count
    }

    fn issue_peer(&mut self, sector_bytes: u32) -> Option<(TransferPeer, crate::StorageRequest)> {
        if self.independent_peers(sector_bytes) == 0 {
            return None;
        }
        let identity = crate::StorageRequestIdentity::from_request(
            self.sequence.remaining.as_slice().first()?,
        );
        let place = TransferPeer(self.peers.len());
        self.peers.try_push(Peer::InFlight(identity)).ok()?;
        Some((place, self.sequence.remaining.next()?))
    }

    /// Duplicate completions invalidate the entire continuation.
    fn join_peer(&mut self, peer: TransferPeer, completion: crate::StorageCompletion) {
        if let Some(place) = self.peers.get_mut(peer.0) {
            *place = Peer::Joined(match place {
                Peer::InFlight(expected) => expected.complete(completion),
                Peer::Joined(_) => Err(Error::DeviceIo),
            });
        }
    }

    fn peers_returned(&self) -> bool {
        !self
            .peers
            .iter()
            .any(|peer| matches!(peer, Peer::InFlight(_)))
    }
}

impl<Next> PendingWrites<Next> {
    fn new(pending: crate::PendingStorageTransfer<StorageRequestSequence<Next>>) -> Self {
        let (first, sequence) = pending.into_obligation();
        Self {
            first,
            sequence,
            peers: Vec::new(),
        }
    }

    /// Counts the next writes disjoint from every member and from one another.
    /// Membership closes at the first join, so a failure never admits another write.
    fn independent_peers(&self, sector_bytes: u32) -> usize {
        if self
            .peers
            .iter()
            .any(|peer| matches!(peer, Peer::Joined(_)))
        {
            return 0;
        }
        let candidates = self.sequence.remaining.as_slice();
        candidates
            .iter()
            .map(crate::StorageRequestIdentity::from_request)
            .enumerate()
            .take(MAX_TRANSFER_PEERS.saturating_sub(self.peers.len()))
            .take_while(|(index, candidate)| {
                let issued = self.peers.iter().filter_map(|peer| match peer {
                    Peer::InFlight(identity) => Some(*identity),
                    Peer::Joined(_) => None,
                });
                core::iter::once(self.first)
                    .chain(issued)
                    .chain(
                        candidates
                            .iter()
                            .take(*index)
                            .map(crate::StorageRequestIdentity::from_request),
                    )
                    .all(|member| member.independent(*candidate, sector_bytes))
            })
            .count()
    }

    /// A single failure no longer implies that no data could have reached storage.
    #[must_use]
    pub const fn peers_issued(&self) -> bool {
        !self.peers.is_empty()
    }

    /// # Errors
    /// A missing, short, foreign or failed completion consumes the continuation
    /// without authorizing the next write or durability barrier.
    pub fn complete(
        self,
        completion: crate::StorageCompletion,
    ) -> Result<StorageRequestSequence<Next>> {
        self.first.complete(completion)?;
        for peer in self.peers {
            match peer {
                Peer::InFlight(_) => return Err(Error::DeviceIo),
                Peer::Joined(result) => result?,
            }
        }
        Ok(self.sequence)
    }
}

/// The journal barrier also persists ordered data when the log shares its device.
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

/// Only the filesystem flush can make home blocks replace the published overlay.
#[derive(Debug)]
pub struct HomeBlockDurability {
    /// The log cannot be retired or reused before this barrier.
    retirement: JournalRetirement,
    /// Overlay-free successor of the published mutation.
    checkpointed_epoch: CommittedEpoch,
}

/// Outcomes released by a successful home barrier.
#[derive(Debug)]
pub enum HomeBlockCompletion {
    /// One checkpointed transaction remains reachable until the next tail publication.
    Checkpointed(CheckpointPublication),
    /// Clearing this journal still requires a write and final flush.
    Retire(CleanJournalRecordPhase),
}

impl HomeBlockDurability {
    /// Both outcomes remain sealed until the filesystem confirms all home writes.
    #[must_use]
    pub fn submit(
        self,
    ) -> (
        crate::StorageRequest,
        crate::PendingStorageTransfer<HomeBlockCompletion>,
    ) {
        let next = match self.retirement {
            JournalRetirement::Retain(prepared) => {
                HomeBlockCompletion::Checkpointed(CheckpointPublication {
                    journal: prepared.into_checkpointed(),
                    checkpointed_epoch: self.checkpointed_epoch,
                })
            }
            JournalRetirement::Clear { write, successor } => {
                let request = write.into_request();
                HomeBlockCompletion::Retire(CleanJournalRecordPhase {
                    journal_target: request.target(),
                    request,
                    clean_journal: successor,
                    checkpointed_epoch: self.checkpointed_epoch,
                })
            }
        };
        crate::PendingStorageTransfer::submit(
            crate::StorageRequest::Flush {
                target: crate::StorageTarget::Filesystem,
            },
            next,
        )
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
            journal: prepared.clean_journal.into_clean(),
            checkpointed_epoch: prepared.checkpointed_epoch,
        })
    }
}

/// All home writes and any required journal retirement have reached storage.
#[derive(Debug)]
pub struct CheckpointPublication {
    /// The cursor retains any interval still reachable from the durable tail.
    journal: Journal<Checkpointed>,
    /// Overlay-free epoch corresponding to the completed home-block checkpoint.
    checkpointed_epoch: CommittedEpoch,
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

    /// # Errors
    /// Rejects a missing first request or loss of an expected peer.
    /// # Panics
    /// The next phase must remain sealed on missing, short or foreign completions.
    #[test]
    fn disjoint_writes_join_before_a_barrier() -> Result<()> {
        use super::{MAX_TRANSFER_PEERS, PendingWrites, TransferGroup, TransferPeer};
        let write = |offset| StorageRequest::Write {
            target: StorageTarget::Filesystem,
            offset: ByteOffset::new(offset),
            buffer: vec![0_u8; 1024],
        };
        let success = |request| {
            StorageCompletion::success(CompletedStorageTransfer::from_request(request), 1024)
        };
        let group = |offsets: &[u64]| {
            let mut requests = vec![write(0)];
            requests.extend(offsets.iter().copied().map(write));
            requests.push(StorageRequest::Flush {
                target: StorageTarget::Filesystem,
            });
            let StorageRequestSequenceStep::Submit { request, suspended } =
                StorageRequestSequence::new(requests, ()).advance()
            else {
                return Err(Error::DeviceIo);
            };
            Ok((request, PendingWrites::new(suspended)))
        };
        for offset in [0, 512, 1025, u64::MAX] {
            let (_, mut group) = group(&[offset])?;
            assert!(group.issue_peer(512).is_none());
        }
        // A write that meets an earlier peer waits, along with everything after it.
        for (offsets, independent) in [
            (&[2048, 4096][..], 2),
            (&[2048, 2560, 8192], 1),
            (&[2048, 4096, 2048], 2),
        ] {
            let (_, mut group) = group(offsets)?;
            assert_eq!(group.reserve_peers(4096), 0);
            for left in (0..independent).rev() {
                assert!(group.issue_peer(512).is_some());
                assert_eq!(group.reserve_peers(512), left);
            }
        }
        let many = [2048, 4096, 6144, 8192, 10_240, 12_288, 14_336, 16_384];
        let (request, mut full) = group(&many)?;
        assert_eq!(full.reserve_peers(512), MAX_TRANSFER_PEERS);
        let mut issued = vec![];
        while let Some(peer) = full.issue_peer(512) {
            issued.push(peer);
        }
        assert_eq!(issued.len(), MAX_TRANSFER_PEERS);
        while let Some((peer, transfer)) = issued.pop() {
            assert!(!full.peers_returned());
            full.join_peer(peer, success(transfer));
            assert!(full.issue_peer(512).is_none());
        }
        assert!(full.peers_returned());
        assert!(matches!(
            full.complete(success(request))?.advance(),
            StorageRequestSequenceStep::Submit {
                request: StorageRequest::Write { offset, .. },
                ..
            } if offset == ByteOffset::new(16_384)
        ));
        let (request, mut failed) = group(&[2048])?;
        let (peer, transfer) = failed.issue_peer(512).ok_or(Error::DeviceIo)?;
        failed.join_peer(peer, success(transfer));
        assert!(
            failed
                .complete(StorageCompletion::failure(
                    CompletedStorageTransfer::from_request(request),
                    Error::DeviceIo,
                ))
                .is_err()
        );
        for result in [
            None,
            Some(success(write(0))),
            Some(StorageCompletion::success(
                CompletedStorageTransfer::from_request(write(2048)),
                512,
            )),
            Some(StorageCompletion::failure(
                CompletedStorageTransfer::from_request(write(2048)),
                Error::DeviceIo,
            )),
        ] {
            let (request, mut group) = group(&[2048, 4096])?;
            let (peer, _) = group.issue_peer(512).ok_or(Error::DeviceIo)?;
            let (other, transfer) = group.issue_peer(512).ok_or(Error::DeviceIo)?;
            if let Some(result) = result {
                group.join_peer(peer, result);
            }
            group.join_peer(other, success(transfer));
            assert!(group.complete(success(request)).is_err());
        }
        let (request, mut repeated) = group(&[2048])?;
        let (TransferPeer(place), transfer) = repeated.issue_peer(512).ok_or(Error::DeviceIo)?;
        repeated.join_peer(TransferPeer(place), success(transfer));
        repeated.join_peer(TransferPeer(place), success(write(2048)));
        assert!(repeated.complete(success(request)).is_err());
        Ok(())
    }

    /// A disjoint payload beyond a replay-tail fence may reuse live log bytes.
    /// Even a sector-aligned write cannot bypass the intervening flush.
    /// # Errors
    /// Propagates a missing initial transfer or rejection of its exact completion.
    /// # Panics
    /// Fails if a peer crosses a device boundary or the fence disappears on refusal.
    #[test]
    fn precommit_group_stops_at_fences_and_device_changes() -> Result<()> {
        use super::{PendingWrites, TransferGroup};
        let write = |target, offset| StorageRequest::Write {
            target,
            offset: ByteOffset::new(offset),
            buffer: vec![0_u8; 4096],
        };
        let fs = StorageTarget::Filesystem;
        for next in [
            StorageRequest::Flush { target: fs },
            write(StorageTarget::ExternalJournal, 4096),
        ] {
            let sequence =
                StorageRequestSequence::new(vec![write(fs, 0), next, write(fs, 8192)], ());
            let StorageRequestSequenceStep::Submit { request, suspended } = sequence.advance()
            else {
                return Err(Error::DeviceIo);
            };
            let mut group = PendingWrites::new(suspended);
            assert!(group.issue_peer(512).is_none());
            let next = group.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                4096,
            ))?;
            assert!(matches!(
                next.advance(),
                StorageRequestSequenceStep::Submit {
                    request: StorageRequest::Flush { .. }
                        | StorageRequest::Write {
                            target: StorageTarget::ExternalJournal,
                            ..
                        },
                    ..
                }
            ));
        }
        Ok(())
    }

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
