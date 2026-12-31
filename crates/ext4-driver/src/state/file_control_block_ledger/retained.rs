//! Durable unlink ownership remains inside the mounted ledger until the exact stream drains.

use super::{DeferredStreamLease, FileControlBlock, FileControlBlockLedger, StreamCacheLease};
use crate::irp::reactor::ReactorWake;
use crate::{
    kernel::{
        fatal::KernelWideInconsistency,
        status::{DriverError, DriverResult},
    },
    memory::DriverVec,
};
use core::ptr::NonNull;
use ext4_core::{
    CommittedReadPass, EpochReadPass, FileNodeId, FileOffset, InodeId, NodeId, ReadBytes,
    RetainedLinkIdentity, RetainedNode,
};
use ext4_shared::Shared;

/// Allocation is completed before acceptance. Ready entries no longer name an FCB address.
enum Row {
    /// A pinned current recipient is eligible for the exact planned output.
    Reserved(NonNull<FileControlBlock>),
    /// Successfully published owner, while the native stream still has lifetime obligations.
    Live {
        fcb: NonNull<FileControlBlock>,
        owner: RetainedNode,
        wake: Shared<ReactorWake>,
    },
    /// A synchronous actor pass owns the node while its exact deferred pin is still live.
    OnLoan {
        fcb: NonNull<FileControlBlock>,
        node: NodeId,
        wake: Shared<ReactorWake>,
    },
    /// Lease counts drained; the detached FCB destructor has not acknowledged return.
    Draining(RetainedNode),
    /// Native and explicit lifetime obligations drained. Only the actor may take the owner.
    Ready {
        owner: ReclaimWork,
        /// Queue link holds only a stable index, never recursive ownership.
        next: Option<usize>,
    },
    /// The actor owns the operation; ordinary admission remains fenced until durable retirement.
    Dispatched(NodeId),
}

/// Only the first dispatch converts an I/O owner into a reclaim-only capability.
pub(in crate::state) enum ReclaimWork {
    Drained(RetainedNode),
    Continue(ext4_core::RetainedNodeReclaim),
}

impl ReclaimWork {
    fn node(&self) -> NodeId {
        match self {
            Self::Drained(owner) => owner.node(),
            Self::Continue(batch) => batch.node(),
        }
    }

    /// Binds the initial version once. A continuation must keep its published successor.
    /// # Errors
    /// Rejects a stale or revoked coordinator before the initial dispatch.
    pub(in crate::state) fn dispatch(
        self,
        coordinator: &ext4_core::MutationCoordinatorState,
    ) -> DriverResult<ext4_core::RetainedNodeReclaim> {
        match self {
            Self::Drained(owner) => owner
                .into_reclaim(coordinator)
                .map_err(|(error, _)| error.into()),
            Self::Continue(batch) => Ok(batch),
        }
    }
}

/// Slot indices remain stable until their reservation is consumed or canceled.
pub(super) struct RetainedOwnerRows {
    /// Empty slots are reused; the all-empty representation returns to no allocation.
    slots: DriverVec<Option<Row>>,
    /// Ready order is fixed at destructor acknowledgment; reusing a low hole cannot jump it.
    ready: Option<ReadyQueue>,
}

struct ReadyQueue {
    head: usize,
    tail: usize,
}

/// Exact noncopy acknowledgment carried alongside one detached terminal FCB.
pub(super) struct RetainedDrain {
    slot: usize,
    wake: Shared<ReactorWake>,
}

impl RetainedOwnerRows {
    pub(super) const fn new() -> Self {
        Self {
            slots: DriverVec::new(),
            ready: None,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// An unlinked allocation cannot be reinserted through a stale ordinary open snapshot.
    pub(super) fn owns_unlinked_inode(&self, inode: InodeId) -> bool {
        self.slots.iter().flatten().any(|slot| match slot {
            Row::Ready { owner, .. } => owner.node().inode() == inode,
            Row::Live { owner, .. } | Row::Draining(owner) => owner.node().inode() == inode,
            Row::OnLoan { node, .. } | Row::Dispatched(node) => node.inode() == inode,
            Row::Reserved(_) => false,
        })
    }

    /// Reserves a stable slot before the caller can write the journal.
    /// # Errors
    ///
    /// Rejects another reservation for this stream or inability to grow the sparse slots.
    fn reserve(&mut self, fcb: NonNull<FileControlBlock>) -> DriverResult<usize> {
        if self.slots.iter().any(|row| match row {
            Some(
                Row::Reserved(recipient)
                | Row::Live { fcb: recipient, .. }
                | Row::OnLoan { fcb: recipient, .. },
            ) => *recipient == fcb,
            _ => false,
        }) {
            return Err(DriverError::DeviceBusy);
        }
        if let Some((index, slot)) = self
            .slots
            .as_mut_slice()
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.is_none())
        {
            *slot = Some(Row::Reserved(fcb));
            return Ok(index);
        }
        let index = self.slots.len();
        self.slots
            .try_push_owned(Some(Row::Reserved(fcb)))
            .map_err(|error| error.into_parts().0)?;
        Ok(index)
    }

    fn reserved_at(&mut self, index: usize, fcb: NonNull<FileControlBlock>) -> &mut Option<Row> {
        match self.slots.as_mut_slice().get_mut(index) {
            Some(slot) if matches!(slot.as_ref(), Some(Row::Reserved(recipient)) if *recipient == fcb) => {
                slot
            }
            _ => KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck(),
        }
    }

    fn cancel(&mut self, index: usize, fcb: NonNull<FileControlBlock>) {
        *self.reserved_at(index, fcb) = None;
        self.release_empty_storage();
    }

    /// Finds the live exact recipient or its still-fenced actor loan.
    fn live_slot(&self, fcb: NonNull<FileControlBlock>) -> Option<(usize, &Row)> {
        self.slots
            .iter()
            .enumerate()
            .find_map(|(index, slot)| match slot.as_ref()? {
                row @ (Row::Live { fcb: recipient, .. } | Row::OnLoan { fcb: recipient, .. })
                    if *recipient == fcb =>
                {
                    Some((index, row))
                }
                _ => None,
            })
    }

    /// Requires a stream whose node still has a name. Handles outlive a committed final unlink,
    /// but the unlinked node accepts no namespace work.
    /// # Errors
    /// Returns delete-pending once the final unlink has been published.
    pub(super) fn require_linked(&self, fcb: NonNull<FileControlBlock>) -> DriverResult<()> {
        if self.live_slot(fcb).is_some() {
            return Err(DriverError::DeletePending);
        }
        Ok(())
    }

    /// Moves the unique owner into the synchronous actor pass, not a borrow into the slot array.
    fn loan_owner(
        &mut self,
        slot: usize,
        fcb: NonNull<FileControlBlock>,
        node: NodeId,
    ) -> RetainedNode {
        let Some(row) = self.slots.as_mut_slice().get_mut(slot) else {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        };
        match row.take() {
            Some(Row::Live {
                fcb: recipient,
                owner,
                wake,
            }) if recipient == fcb && owner.node() == node => {
                *row = Some(Row::OnLoan { fcb, node, wake });
                owner
            }
            _ => KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck(),
        }
    }

    /// Restores a live owner before its temporary actor pin can release a final FCB reference.
    fn restore_loan(&mut self, slot: usize, fcb: NonNull<FileControlBlock>, owner: RetainedNode) {
        let Some(row) = self.slots.as_mut_slice().get_mut(slot) else {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        };
        match row.take() {
            Some(Row::OnLoan {
                fcb: recipient,
                node,
                wake,
            }) if recipient == fcb && node == owner.node() => {
                *row = Some(Row::Live { fcb, owner, wake });
            }
            _ => KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck(),
        }
    }

    /// Detaches the exact pinned allocation without admitting reclamation during native teardown.
    pub(super) fn begin_drain(&mut self, fcb: NonNull<FileControlBlock>) -> Option<RetainedDrain> {
        let (index, slot) = self.slots.as_mut_slice().iter_mut().enumerate().find(
            |(_, slot)| matches!(slot, Some(Row::Live { fcb: recipient, .. }) if *recipient == fcb),
        )?;
        let Some(Row::Live { owner, wake, .. }) = slot.take() else {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        };
        *slot = Some(Row::Draining(owner));
        Some(RetainedDrain { slot: index, wake })
    }

    /// Publishes readiness only after the ordinary native stream destructor returns.
    pub(super) fn finish_drain(&mut self, drain: RetainedDrain) -> Shared<ReactorWake> {
        let Some(slot) = self.slots.as_mut_slice().get_mut(drain.slot) else {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        };
        let Some(Row::Draining(owner)) = slot.take() else {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        };
        self.enqueue(drain.slot, ReclaimWork::Drained(owner));
        drain.wake
    }

    /// Uses the original reserved row for every batch, without allocating after acceptance.
    fn enqueue(&mut self, index: usize, owner: ReclaimWork) {
        let Some(slot @ None) = self.slots.as_mut_slice().get_mut(index) else {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        };
        *slot = Some(Row::Ready { owner, next: None });
        if let Some(queue) = self.ready.as_mut() {
            let Some(Some(Row::Ready { next, .. })) = self.slots.as_mut_slice().get_mut(queue.tail)
            else {
                KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
            };
            if next.replace(index).is_some() {
                KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
            }
            queue.tail = index;
        } else {
            self.ready = Some(ReadyQueue {
                head: index,
                tail: index,
            });
        }
    }

    const fn has_ready(&self) -> bool {
        self.ready.is_some()
    }

    fn take_ready(&mut self) -> Option<ReclaimWork> {
        let queue = self.ready.as_mut()?;
        let Some(slot) = self.slots.as_mut_slice().get_mut(queue.head) else {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        };
        let Some(Row::Ready { owner, next }) = slot.take() else {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        };
        *slot = Some(Row::Dispatched(owner.node()));
        if let Some(next) = next {
            queue.head = next;
        } else {
            self.ready = None;
        }
        Some(owner)
    }

    /// Releases an actor dispatch fence only after the core's inode retirement is visible.
    pub(super) fn publish_retirement(&mut self, inode: InodeId) {
        if let Some(slot) = self
            .slots
            .as_mut_slice()
            .iter_mut()
            .find(|slot| matches!(slot, Some(Row::Dispatched(node)) if node.inode() == inode))
        {
            *slot = None;
            self.release_empty_storage();
        }
    }

    /// Relinquishes dispatched slots on a terminated, drained mount. Replay owns the orphans.
    fn relinquish_dispatches(&mut self) {
        for slot in self.slots.as_mut_slice() {
            if matches!(slot, Some(Row::Dispatched(_))) {
                *slot = None;
            }
        }
        self.release_empty_storage();
    }

    fn release_empty_storage(&mut self) {
        if self.slots.iter().all(Option::is_none) {
            self.slots = DriverVec::new();
        }
    }
}

/// A single initiating mutation's pre-effect recipient and exact FCB lifetime pin.
#[derive(Debug)]
pub(crate) struct ReservedRetainedRecipient {
    /// Retains the ledger and native recipient until this temporary reservation ends.
    stream: StreamCacheLease,
    /// Ext4 authority selected by the sealed reservation.
    origin: RetainedLinkIdentity,
    /// Removing the slot from this value transfers the sole reservation to a published owner.
    slot: Option<(usize, Shared<ReactorWake>)>,
}

impl ReservedRetainedRecipient {
    /// Receives only the exact allocation that reserved this result.
    pub(in crate::state) const fn origin(&self) -> &RetainedLinkIdentity {
        &self.origin
    }

    #[expect(
        unsafe_code,
        reason = "the reservation's deferred stream lease retains the exact ledger for this short borrow"
    )]
    fn ledger(&self) -> &FileControlBlockLedger {
        // SAFETY: The reservation owns the deferred pin until after its own Drop returns.
        unsafe { self.stream.retained.owner.as_ref() }
    }

    /// Fills the preallocated row after epoch visibility, then releases the temporary pin.
    pub(in crate::state) fn install(mut self, owner: RetainedNode) {
        let (index, wake) = self.slot.take().unwrap_or_else(|| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        });
        let fcb = self.stream.retained.fcb;
        let mut tables = self.ledger().lock.acquire();
        let table = &mut tables.table;
        // The orphan now owns every reserved extent through final stream rundown.
        table.open_state_mut(fcb).allocation_reserved = false;
        *table.retained.reserved_at(index, fcb) = Some(Row::Live { fcb, owner, wake });
        // Preserve the exact stream identity for already-admitted paging/deferred leases.
        // Ordinary open and candidate insertion consult the row's unlinked admission fence.
    }
}

impl Drop for ReservedRetainedRecipient {
    fn drop(&mut self) {
        if let Some((index, _wake)) = self.slot.take() {
            let fcb = self.stream.retained.fcb;
            self.ledger()
                .lock
                .acquire()
                .table
                .retained
                .cancel(index, fcb);
        }
    }
}

/// Exact regular-file backing for one synchronous data pass.
pub(crate) enum RegularFileBacking<'pass> {
    /// Ordinary inode admitted by the existing linked-file path.
    Linked(FileNodeId),
    /// The unique unlinked owner, returned to its exact ledger slot before suspension.
    Retained(RetainedStreamLoan<'pass>),
}

impl RegularFileBacking<'_> {
    /// Reads the exact selected stream, without a linked-name or inode fallback on refusal.
    /// # Errors
    ///
    /// Propagates committed read, ownership and storage-completion failures.
    pub(crate) fn read_window(
        &self,
        pass: &mut EpochReadPass<'_, '_, '_>,
        offset: FileOffset,
        out: &mut [u8],
    ) -> ext4_core::Result<ReadBytes> {
        match self {
            Self::Linked(file) => pass.read_file(*file, offset, out),
            Self::Retained(loan) => pass.read_retained_file(loan.owner(), offset, out),
        }
    }
}

/// One pass's unique owner and exact deferred pin; it must not enter a retained IRP continuation.
pub(crate) struct RetainedStreamLoan<'pass> {
    /// Synchronous actor borrow prevents the owner from entering a retained continuation.
    ledger: &'pass FileControlBlockLedger,
    stream: StreamCacheLease,
    slot: usize,
    owner: Option<RetainedNode>,
}

impl RetainedStreamLoan<'_> {
    /// Lends the exact owner only through this pass's deferred stream pin.
    pub(crate) fn owner(&self) -> &RetainedNode {
        self.owner.as_ref().unwrap_or_else(|| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        })
    }
}

impl Drop for RetainedStreamLoan<'_> {
    fn drop(&mut self) {
        let owner = self.owner.take().unwrap_or_else(|| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        });
        self.ledger.lock.acquire().table.retained.restore_loan(
            self.slot,
            self.stream.retained.fcb,
            owner,
        );
    }
}

impl FileControlBlockLedger {
    /// Selects I/O backing for a regular stream.
    /// # Errors
    ///
    /// Rejects a stream without file data and every refusal of its owner loan.
    pub(in crate::state) fn loan_file_backing(
        &self,
        stream: &FileControlBlock,
    ) -> DriverResult<RegularFileBacking<'_>> {
        let NodeId::File(file) = stream.node() else {
            return Err(ext4_core::Error::WrongInodeKind.into());
        };
        Ok(self.loan_retained_node(stream)?.map_or(
            RegularFileBacking::Linked(file),
            RegularFileBacking::Retained,
        ))
    }

    /// Lends the unlinked owner of a stream under the exact FCB resource, then releases the lock
    /// before any transfer. A stream whose node still has a name has no owner to lend.
    /// # Errors
    ///
    /// Rejects foreign or retired membership, a conflicting live loan,
    /// or failure to retain the exact stream through the pass.
    pub(in crate::state) fn loan_retained_node(
        &self,
        stream: &FileControlBlock,
    ) -> DriverResult<Option<RetainedStreamLoan<'_>>> {
        let fcb = NonNull::from(stream);
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        if stream.owner() != NonNull::from(self) {
            return Err(DriverError::InvalidDeviceRequest);
        }
        let node = table.current_node(fcb)?;
        let Some((slot, row)) = table.retained.live_slot(fcb) else {
            if table.retained.owns_unlinked_inode(node.inode()) {
                return Err(DriverError::FileClosed);
            }
            return Ok(None);
        };
        if !matches!(row, Row::Live { .. }) {
            return Err(DriverError::DeviceBusy);
        }
        table.open_state_mut(fcb).acquire_deferred_lease()?;
        let owner = table.retained.loan_owner(slot, fcb, node);
        Ok(Some(RetainedStreamLoan {
            ledger: self,
            stream: StreamCacheLease {
                retained: DeferredStreamLease {
                    owner: NonNull::from(self),
                    fcb,
                },
            },
            slot,
            owner: Some(owner),
        }))
    }

    /// Checks a pinned stream's namespace membership under the ledger resource.
    /// # Errors
    /// Returns delete-pending once the final unlink has been published.
    pub(in crate::state) fn require_linked(
        &self,
        fcb: NonNull<FileControlBlock>,
    ) -> DriverResult<()> {
        self.lock.acquire().table.retained.require_linked(fcb)
    }

    /// Reserves a current exact allocation and its owner storage under one resource.
    /// # Errors
    ///
    /// Returns missing/stale allocation, duplicate reservation or exhausted resources. No
    /// DELETE access or selected namespace link can be inferred from this storage reservation.
    pub(in crate::state) fn reserve_retained_recipient(
        &self,
        origin: RetainedLinkIdentity,
    ) -> DriverResult<ReservedRetainedRecipient> {
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        let node = origin.node();
        if table.retained.owns_unlinked_inode(node.inode()) {
            return Err(DriverError::FileClosed);
        }
        let (stream, state) = table
            .entry(super::StreamKey::Current(node))
            .ok_or(DriverError::FileClosed)?;
        if !origin.matches_allocation(node, stream.allocation_generation()) {
            return Err(DriverError::FileClosed);
        }
        let fcb = NonNull::from(stream);
        // Another name can admit a handle between disposition and Cleanup. Only the
        // last-link transaction needs a closed cohort at the point it reserves ownership.
        if !state.retained_cohort_ready() {
            return Err(DriverError::ShareAccessConflict);
        }
        let wake = self.acquire_reactor_wake()?;
        let slot = table.retained.reserve(fcb)?;
        if let Err(error) = table.open_state_mut(fcb).acquire_deferred_lease() {
            table.retained.cancel(slot, fcb);
            return Err(error);
        }
        Ok(ReservedRetainedRecipient {
            stream: StreamCacheLease {
                retained: DeferredStreamLease {
                    owner: NonNull::from(self),
                    fcb,
                },
            },
            origin,
            slot: Some((slot, wake)),
        })
    }

    /// Reports unconsumed ownership independent of the ordinary resident-stream table.
    pub(in crate::state) fn has_retained_owners(&self) -> bool {
        !self.lock.acquire().table.retained.is_empty()
    }

    /// Captures just detached streams without a user share. A pending allocation or live
    /// handle is not cache residue. Every selected FCB remains pinned beyond the ledger lock.
    /// # Errors
    /// Returns busy for a new unlink reservation or live share, or a pin/allocation failure.
    pub(in crate::state) fn prepare_retained_dismount(
        &self,
    ) -> DriverResult<DriverVec<StreamCacheLease>> {
        let count = self.lock.acquire().table.retained.slots.len();
        let mut streams = DriverVec::try_with_capacity(count)?;
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        if table.retained.slots.len() > count {
            return Err(DriverError::DeviceBusy);
        }
        for index in 0..table.retained.slots.len() {
            let fcb = match table
                .retained
                .slots
                .as_slice()
                .get(index)
                .and_then(Option::as_ref)
            {
                Some(Row::Live { fcb, .. }) => *fcb,
                Some(Row::Reserved(_) | Row::OnLoan { .. }) => return Err(DriverError::DeviceBusy),
                Some(Row::Ready { .. } | Row::Dispatched(_) | Row::Draining(_)) | None => continue,
            };
            let state = table.open_state_mut(fcb);
            if state.has_active_handle() {
                return Err(DriverError::DeviceBusy);
            }
            state.acquire_deferred_lease()?;
            let stream = StreamCacheLease {
                retained: DeferredStreamLease {
                    owner: NonNull::from(self),
                    fcb,
                },
            };
            if let Err(error) = streams.push_reserved_owned(stream) {
                // Dropping either a single pin or the partial snapshot reacquires this ledger.
                drop(tables);
                return Err(error.into_parts().0);
            }
        }
        Ok(streams)
    }

    /// Tests the idle admission hint without taking the ledger resource on unrelated actor turns.
    pub(in crate::state) fn retained_reclaim_ready(&self) -> bool {
        self.retained_ready
            .load(core::sync::atomic::Ordering::Acquire)
    }

    /// Transfers a quiescent owner to the actor exactly once, without retaining an FCB.
    /// The dispatched row remains an exclusion until durable retirement or session recovery.
    pub(in crate::state) fn take_ready_retained(&self) -> Option<ReclaimWork> {
        let mut tables = self.lock.acquire();
        let rows = &mut tables.table.retained;
        let owner = rows.take_ready();
        self.retained_ready
            .store(rows.has_ready(), core::sync::atomic::Ordering::Release);
        owner
    }

    /// Queues the next bounded batch at the tail. The current actor is already awake.
    pub(in crate::state) fn resume_reclaim(&self, next: ext4_core::RetainedNodeReclaim) {
        let mut tables = self.lock.acquire();
        let rows = &mut tables.table.retained;
        let Some(index) = rows
            .slots
            .iter()
            .position(|row| matches!(row, Some(Row::Dispatched(node)) if *node == next.node()))
        else {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        };
        let _dispatched = rows
            .slots
            .as_mut_slice()
            .get_mut(index)
            .unwrap_or_else(|| {
                KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
            })
            .take();
        rows.enqueue(index, ReclaimWork::Continue(next));
        self.retained_ready
            .store(true, core::sync::atomic::Ordering::Release);
    }

    /// Ends the fences of dispatched owners after the mount actor irreversibly terminates.
    pub(in crate::state) fn relinquish_retained_dispatches(&self) {
        self.lock.acquire().table.retained.relinquish_dispatches();
    }
}
