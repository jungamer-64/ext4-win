//! Several transfers of one suspended operation owned by the lower stack together.

use super::{StorageCompletion, StorageRequest};

/// Most transfers of one group that the lower stack may own at the same time.
pub const MAX_GROUP_TRANSFERS: usize = 8;

/// Transfers that may accompany the first one of their group.
pub(crate) const MAX_TRANSFER_PEERS: usize = MAX_GROUP_TRANSFERS - 1;

/// Place of one issued peer in its group, returned with that peer's completion.
#[derive(Debug)]
pub struct TransferPeer(pub(crate) usize);

/// Admission and completion of the transfers accompanying the first of a group, independent
/// of the operation that resumes after every one has returned.
pub trait TransferGroup {
    /// Counts the next transfers that can join and allocates their places. None of them
    /// depends on the outcome of another member; writes are also disjoint and cover whole
    /// device sectors. A failed allocation admits none, leaving the group to its first member.
    #[must_use]
    fn reserve_peers(&mut self, sector_bytes: u32) -> usize;
    /// Moves the next independent transfer into the group. The host reserves its lower owner
    /// beforehand, because an issued transfer must reach a completion.
    fn issue_peer(&mut self, sector_bytes: u32) -> Option<(TransferPeer, StorageRequest)>;
    /// Consumes one peer's result. An invalid return poisons this group.
    fn join_peer(&mut self, peer: TransferPeer, completion: StorageCompletion);
    /// Whether no issued peer is still owned by the lower stack.
    #[must_use]
    fn peers_returned(&self) -> bool;
}
