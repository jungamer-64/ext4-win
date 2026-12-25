//! Reads that a suspended pass needs later, prepared to travel with the one it waits for.
//!
//! The host decides how many of them accompany that read. Those it cannot issue are dropped
//! when the operation resumes, and the pass that then misses them asks again.

use super::{MAX_TRANSFER_PEERS, PreparedRead, SubmittedRead, TransferPeer};
use crate::disk::storage::{StorageCompletion, StorageRequest, StorageTarget};
use crate::memory::FallibleVec;
use crate::{Error, Result};
use alloc::vec::Vec;

/// Ownership of one read beyond the first of its group.
#[derive(Debug)]
enum AheadRead {
    /// Allocated by the suspended pass and still private to it.
    Prepared(PreparedRead),
    /// The lower stack owns the buffer.
    InFlight(SubmittedRead),
    /// Returned, but not integrated before the first member's completion.
    Returned(SubmittedRead, StorageCompletion),
    /// More than one completion claimed this place.
    Invalid,
}

/// Bounded reads that accompany one outstanding transcript read.
#[derive(Debug)]
pub(super) struct ReadAhead {
    /// Set only between the pass's first miss and the transfer of its request.
    admitting: bool,
    /// Prepared reads follow every issued one.
    reads: Vec<AheadRead>,
}

impl ReadAhead {
    /// A pass prepares nothing further until it asks to.
    pub(super) const fn new() -> Self {
        Self {
            admitting: false,
            reads: Vec::new(),
        }
    }

    /// Opens the group and reports whether it has a free place.
    pub(super) const fn admit(&mut self) -> bool {
        self.admitting = self.reads.len() < MAX_TRANSFER_PEERS;
        self.admitting
    }

    /// Ends preparation once the pass gives up its first request.
    pub(super) const fn close(&mut self) {
        self.admitting = false;
    }

    /// Whether another miss may allocate a transfer of its own.
    pub(super) const fn is_admitting(&self) -> bool {
        self.admitting
    }

    /// Whether an equal transfer is already waiting to be issued.
    pub(super) fn contains(&self, wanted: impl Fn(&PreparedRead) -> bool) -> bool {
        self.reads
            .iter()
            .any(|read| matches!(read, AheadRead::Prepared(prepared) if wanted(prepared)))
    }

    /// Adds one independent read and closes a full group.
    /// # Errors
    /// Returns allocation failure without disturbing the reads already prepared.
    pub(super) fn prepare(&mut self, read: PreparedRead) -> Result<()> {
        self.reads.try_push(AheadRead::Prepared(read))?;
        self.admit();
        Ok(())
    }

    /// Counts reads whose places already exist but which the lower stack does not own.
    pub(super) fn unissued(&self) -> usize {
        self.reads
            .iter()
            .filter(|read| matches!(read, AheadRead::Prepared(_)))
            .count()
    }

    /// Moves the next prepared read into lower-I/O ownership.
    pub(super) fn issue(
        &mut self,
        target: StorageTarget,
    ) -> Option<(TransferPeer, StorageRequest)> {
        let (place, read) = self
            .reads
            .iter_mut()
            .enumerate()
            .find(|(_, read)| matches!(read, AheadRead::Prepared(_)))?;
        let AheadRead::Prepared(prepared) = core::mem::replace(read, AheadRead::Invalid) else {
            return None;
        };
        let (request, submitted) = prepared.submit(target);
        *read = AheadRead::InFlight(submitted);
        Some((TransferPeer(place), request))
    }

    /// Holds one returned transfer until the whole group is integrated.
    pub(super) fn join(&mut self, peer: &TransferPeer, completion: StorageCompletion) {
        if let Some(read) = self.reads.get_mut(peer.0) {
            *read = match core::mem::replace(read, AheadRead::Invalid) {
                AheadRead::InFlight(submitted) => AheadRead::Returned(submitted, completion),
                AheadRead::Prepared(_) | AheadRead::Returned(..) | AheadRead::Invalid => {
                    AheadRead::Invalid
                }
            };
        }
    }

    /// Whether the lower stack has given back every issued read.
    pub(super) fn all_returned(&self) -> bool {
        !self
            .reads
            .iter()
            .any(|read| matches!(read, AheadRead::InFlight(_)))
    }

    /// Ends the group, yielding each issued read with its completion. Unissued reads are dropped.
    pub(super) fn retire(
        &mut self,
    ) -> impl Iterator<Item = Result<(SubmittedRead, StorageCompletion)>> + use<> {
        self.close();
        core::mem::take(&mut self.reads)
            .into_iter()
            .filter_map(|read| match read {
                AheadRead::Prepared(_) => None,
                AheadRead::Returned(submitted, completion) => Some(Ok((submitted, completion))),
                AheadRead::InFlight(_) | AheadRead::Invalid => Some(Err(Error::DeviceIo)),
            })
    }
}
