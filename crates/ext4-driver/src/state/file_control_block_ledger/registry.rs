//! Pinned stream ownership and its non-owning lookup indexes.

use super::{DetachedReclaimableStream, FileControlBlock, retained::RetainedOwnerRows};
use crate::kernel::{
    fatal::KernelWideInconsistency,
    status::{DriverError, DriverResult},
};
use crate::memory::{self, DriverVec};
use alloc::boxed::Box;
use core::{pin::Pin, ptr::NonNull};
use ext4_core::{InodeGeneration, InodeId, NodeId};

/// Keeps reservations for up to sixteen owners warm in the half-full indexes.
const WARM_INDEX_SLOTS: usize = 32;

/// Owning pinned storage and its two projections mutate under the ledger resource.
/// Reserving all three allocations precedes insertion; deletion repairs swapped positions.
pub(in crate::state) struct FcbRegistry {
    /// Stable reserved/live/ready ownership outside ordinary resident stream iteration.
    pub(super) retained: RetainedOwnerRows,
    /// The sole ownership authority; moving boxes cannot move an FCB.
    owned: DriverVec<Pin<Box<FileControlBlock>>>,
    /// Current inode allocations projected to owning positions; retired streams have no binding.
    nodes: FcbIndex,
    /// Observed pointer addresses projected to owning positions; never pointer constructors.
    pointers: FcbIndex,
}

/// One occupied open-addressed index cell.
#[derive(Clone, Copy)]
struct FcbIndexEntry {
    /// Node or address key in the index's single identity domain.
    key: u64,
    /// Position in the registry's owning storage.
    owner: usize,
}

/// Fallibly growing index; deletion rehashes the following cluster without tombstones.
struct FcbIndex {
    /// Power-of-two slot storage, kept at most half occupied.
    slots: DriverVec<Option<FcbIndexEntry>>,
}

impl FcbIndex {
    /// Creates an allocation-free empty index.
    const fn new() -> Self {
        Self {
            slots: DriverVec::new(),
        }
    }

    /// Locates the requested key or the first vacant slot.
    fn slot(&self, key: u64) -> Option<usize> {
        let mut hash = (key ^ (key >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        hash ^= hash >> 31;
        let mask = self.slots.len().checked_sub(1)?;
        let mut position = usize::try_from(hash & u64::try_from(mask).ok()?).ok()?;
        for _ in 0..self.slots.len() {
            match self.slots.as_slice().get(position)? {
                None => return Some(position),
                Some(entry) if entry.key == key => return Some(position),
                Some(_) => position = position.wrapping_add(1) & mask,
            }
        }
        None
    }

    /// Projects an existing key to its owning position.
    fn owner(&self, key: u64) -> Option<usize> {
        self.slot(key)
            .and_then(|slot| self.slots.as_slice().get(slot))
            .and_then(Option::as_ref)
            .map(|entry| entry.owner)
    }

    /// Admits enough index storage for the resulting owner count.
    /// # Errors
    /// Returns insufficient resources before ownership changes.
    fn reserve(&mut self, owners: usize) -> DriverResult<()> {
        let required = owners
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two)
            .ok_or(DriverError::InsufficientResources)?
            .max(16);
        if required <= self.slots.len() {
            return Ok(());
        }
        let mut next = Self {
            slots: DriverVec::try_repeated_copy(None, required)?,
        };
        for entry in self.slots.iter().flatten().copied() {
            next.set(entry.key, entry.owner);
        }
        *self = next;
        Ok(())
    }

    /// Updates a previously admitted slot without allocation.
    fn set(&mut self, key: u64, owner: usize) {
        let slot = self.slot(key).unwrap_or_else(|| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        });
        let cell = self.slots.as_mut_slice().get_mut(slot).unwrap_or_else(|| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        });
        *cell = Some(FcbIndexEntry { key, owner });
    }

    /// Erases a key and restores search termination at the next vacant slot.
    fn remove(&mut self, key: u64) {
        let slot = self.slot(key).unwrap_or_else(|| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        });
        let cell = self.slots.as_mut_slice().get_mut(slot).unwrap_or_else(|| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        });
        if cell.take().is_none() {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        }
        let mask = self.slots.len().saturating_sub(1);
        let mut position = slot.wrapping_add(1) & mask;
        loop {
            let entry = self
                .slots
                .as_mut_slice()
                .get_mut(position)
                .and_then(Option::take);
            let Some(entry) = entry else {
                break;
            };
            self.set(entry.key, entry.owner);
            position = position.wrapping_add(1) & mask;
        }
    }
}

impl FcbRegistry {
    /// Creates all projections without allocating.
    pub(super) const fn new() -> Self {
        Self {
            retained: RetainedOwnerRows::new(),
            owned: DriverVec::new(),
            nodes: FcbIndex::new(),
            pointers: FcbIndex::new(),
        }
    }
    /// Existing owning count.
    pub(super) fn len(&self) -> usize {
        self.owned.len()
    }
    /// Whether any lifetime authority remains.
    pub(in crate::state) fn is_empty(&self) -> bool {
        self.owned.is_empty()
    }
    /// Iterates owners for operations whose contract covers all resident streams.
    pub(in crate::state) fn iter(&self) -> core::slice::Iter<'_, Pin<Box<FileControlBlock>>> {
        self.owned.iter()
    }
    /// Reads one indexed owner without deriving authority from an unchecked pointer.
    pub(super) fn get(&self, index: usize) -> Option<&Pin<Box<FileControlBlock>>> {
        self.owned.as_slice().get(index)
    }
    /// Projects a node identity to owning storage.
    pub(super) fn node_index(&self, node: NodeId) -> Option<usize> {
        self.nodes
            .owner(Self::inode_key(node.inode()))
            .filter(|index| self.get(*index).is_some_and(|owner| owner.node() == node))
    }
    /// Locates a current FCB for the exact allocation observed by the existing-open pass.
    /// If this typed node has no current binding, the caller can attempt a first open.
    /// A different generation of the same node refuses reuse without changing the inode index.
    /// # Errors
    /// Returns file-closed when the resident stream is a different incarnation.
    pub(super) fn existing_open_candidate(
        &self,
        node: NodeId,
        generation: InodeGeneration,
    ) -> Option<DriverResult<NonNull<FileControlBlock>>> {
        if self.retained.owns_unlinked_inode(node.inode()) {
            return Some(Err(DriverError::FileClosed));
        }
        let owner = self.get(self.node_index(node)?)?;
        Some(if owner.allocation_generation() == generation {
            Ok(NonNull::from(owner.as_ref().get_ref()))
        } else {
            Err(DriverError::FileClosed)
        })
    }

    /// Validates pointer membership through its address index.
    pub(super) fn pointer_index(&self, pointer: NonNull<FileControlBlock>) -> Option<usize> {
        self.pointers.owner(Self::pointer_key(pointer))
    }
    /// Resolves a retained stream only while it still owns the current inode allocation.
    /// # Errors
    /// Returns file-closed after retirement or an invariant failure for an unretained pointer.
    pub(super) fn current_node(&self, pointer: NonNull<FileControlBlock>) -> DriverResult<NodeId> {
        let index = self
            .pointer_index(pointer)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let node = self
            .get(index)
            .ok_or(DriverError::InternalInvariantViolation)?
            .node();
        if self.node_index(node) != Some(index) {
            return Err(DriverError::FileClosed);
        }
        Ok(node)
    }
    /// Encodes the single allocation domain shared by every ext4 inode kind.
    fn inode_key(inode: InodeId) -> u64 {
        u64::from(inode.as_u32())
    }
    /// Ends the current allocation binding without consuming native lifetime ownership.
    pub(super) fn retire_inode(&mut self, inode: InodeId) {
        let key = Self::inode_key(inode);
        if self.nodes.owner(key).is_some() {
            self.nodes.remove(key);
        }
    }
    /// Observes an address exclusively for membership; storage retains pointer provenance.
    fn pointer_key(pointer: NonNull<FileControlBlock>) -> u64 {
        u64::try_from(pointer.as_ptr().addr()).unwrap_or_else(|_| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        })
    }
    /// Reserves ownership and both projections before publishing one FCB.
    /// # Errors
    /// Returns the unchanged candidate on allocation failure or a duplicate current allocation.
    pub(in crate::state) fn try_push_owned(
        &mut self,
        value: Pin<Box<FileControlBlock>>,
    ) -> Result<(), memory::PushError<Pin<Box<FileControlBlock>>>> {
        let inode = value.node().inode();
        if self.retained.owns_unlinked_inode(inode) {
            return Err(memory::PushError::Reserve {
                error: DriverError::FileClosed,
                value,
            });
        }
        let node = Self::inode_key(inode);
        if self.nodes.owner(node).is_some() {
            return Err(memory::PushError::Reserve {
                error: DriverError::InternalInvariantViolation,
                value,
            });
        }
        let count = self
            .len()
            .checked_add(1)
            .ok_or(DriverError::InsufficientResources);
        let reserve = count.and_then(|count| {
            self.nodes.reserve(count)?;
            self.pointers.reserve(count)?;
            let capacity = count
                .checked_next_power_of_two()
                .ok_or(DriverError::InsufficientResources)?
                .max(16);
            self.owned.try_reserve_exact(
                capacity
                    .checked_sub(self.len())
                    .ok_or(DriverError::InsufficientResources)?,
            )
        });
        if let Err(error) = reserve {
            return Err(memory::PushError::Reserve { error, value });
        }
        let pointer = Self::pointer_key(NonNull::from(value.as_ref().get_ref()));
        let position = self.len();
        self.owned.push_reserved_owned(value)?;
        self.nodes.set(node, position);
        self.pointers.set(pointer, position);
        Ok(())
    }
    /// Separates the owner without making it ready until the native destructor returns.
    pub(super) fn detach_reclaimable(&mut self, index: usize) -> Option<DetachedReclaimableStream> {
        let block = self.swap_remove(index)?;
        let fcb = NonNull::from(block.as_ref().get_ref());
        let drain = self.retained.begin_drain(fcb);
        Some(DetachedReclaimableStream { block, drain })
    }

    /// Erases projections and repairs the owner moved into the vacated position.
    pub(super) fn swap_remove(&mut self, index: usize) -> Option<Pin<Box<FileControlBlock>>> {
        let owner = self.get(index)?;
        let node = Self::inode_key(owner.node().inode());
        let pointer = Self::pointer_key(NonNull::from(owner.as_ref().get_ref()));
        if self.nodes.owner(node) == Some(index) {
            self.nodes.remove(node);
        }
        self.pointers.remove(pointer);
        let removed = self.owned.swap_remove(index);
        if let Some(moved) = self.get(index) {
            let node = Self::inode_key(moved.node().inode());
            let pointer = Self::pointer_key(NonNull::from(moved.as_ref().get_ref()));
            if self.nodes.owner(node) == Some(self.len()) {
                self.nodes.set(node, index);
            }
            self.pointers.set(pointer, index);
        }
        // The returned owner is already detached; an empty registry can release all backing
        // storage without reclaiming a stream or allocating while the ledger is locked.
        if self.is_empty()
            && (self.nodes.slots.len() > WARM_INDEX_SLOTS
                || self.pointers.slots.len() > WARM_INDEX_SLOTS)
        {
            *self = Self::new();
        }
        removed
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
mod index_tests {
    use super::super::{FileControlBlockLedger, StagedNodeStreamMetadata, StreamKey};
    use super::*;
    use crate::kernel::{
        operational_trace::OperationalTrace,
        stream::{StreamSizes, VolumeStream},
    };
    use ext4_core::DirectoryNodeId;

    #[test]
    fn namespace_snapshot_reports_live_named_links_instead_of_handle_counts() -> DriverResult<()> {
        use super::super::OpenNamespaceLink;
        use crate::state::{OpenedLocation, OpenedLocationLease};

        /// Drains the one staged FCB after the borrowed test locations drop.
        struct FixtureFcb<'ledger>(&'ledger FileControlBlockLedger);
        impl Drop for FixtureFcb<'_> {
            fn drop(&mut self) {
                let owner = self.0.lock.acquire().table.swap_remove(0);
                drop(owner);
            }
        }

        let volume_stream = VolumeStream::try_new_volume(
            StreamSizes::EMPTY,
            OperationalTrace::host_test(),
            crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
        )?;
        let ledger = FileControlBlockLedger::try_new()?;
        assert!(ledger.open_namespace_links()?.is_empty());
        let parent = DirectoryNodeId::ROOT;
        let node = NodeId::Directory(DirectoryNodeId::ROOT);
        let owner = ledger.staged_file_control_block(
            NonNull::dangling(),
            &volume_stream,
            StagedNodeStreamMetadata {
                node,
                generation: ext4_core::InodeGeneration::from_u32(0),
                sizes: StreamSizes::EMPTY,
            },
            OperationalTrace::host_test(),
        )?;
        let fcb = NonNull::from(owner.as_ref().get_ref());
        ledger
            .lock
            .acquire()
            .table
            .try_push_owned(owner)
            .map_err(|failure| failure.into_parts().0)?;
        let _fixture_fcb = FixtureFcb(&ledger);
        let open = |name: &[u8]| {
            ledger.host_acquire_link(
                fcb,
                &OpenedLocation::try_directory_entry(parent, &ext4_core::Ext4Name::new(name)?)?,
            )
        };
        let deactivate = |handle: &OpenedLocationLease| {
            let _guard = ledger.lock.acquire();
            assert!(handle.cleanup(None).is_none());
        };

        let first = open(b"shared")?;
        let repeated = open(b"shared")?;
        let deactivated = open(b"already-cleaned")?;
        let other = open(b"other-link")?;
        deactivate(&deactivated);
        let by_id = ledger.host_acquire_link(
            fcb,
            &OpenedLocation::FileReference(crate::metadata::WindowsFileId::from_u64(2)?),
        )?;
        let link = OpenNamespaceLink { node, parent };
        let saved = ledger.open_namespace_links()?;
        assert_eq!(saved.as_slice(), &[link, link]);
        deactivate(&first);
        assert_eq!(ledger.open_namespace_links()?.as_slice(), &[link, link]);
        deactivate(&repeated);
        assert_eq!(ledger.open_namespace_links()?.as_slice(), &[link]);
        deactivate(&other);
        assert!(ledger.open_namespace_links()?.is_empty());
        assert_eq!(saved.as_slice(), &[link, link]);
        let names = ledger.retained_link_names(node)?;
        let expected = ["shared", "already-cleaned", "other-link"];
        assert_eq!(names.len(), expected.len());
        for (name, expected) in names.iter().zip(expected) {
            let expected = ext4_core::Ext4Name::new(expected.as_bytes())?;
            assert_eq!(
                *name,
                OpenedLocation::try_directory_entry(parent, &expected)?
            );
        }
        drop((first, repeated, deactivated, other));
        assert!(ledger.retained_link_names(node)?.is_empty());
        drop(by_id);
        Ok(())
    }

    #[test]
    fn inode_reuse_preserves_retired_streams_until_their_own_release() -> DriverResult<()> {
        let volume_stream = VolumeStream::try_new_volume(
            StreamSizes::EMPTY,
            OperationalTrace::host_test(),
            crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
        )?;
        let ledger = FileControlBlockLedger::try_new()?;
        let node = NodeId::Directory(DirectoryNodeId::ROOT);
        let old = InodeGeneration::from_u32(0);
        let next = InodeGeneration::from_u32(5);
        let newest = InodeGeneration::from_u32(6);
        let allocate = |generation| {
            ledger.staged_file_control_block(
                NonNull::dangling(),
                &volume_stream,
                StagedNodeStreamMetadata {
                    node,
                    generation,
                    sizes: StreamSizes::EMPTY,
                },
                OperationalTrace::host_test(),
            )
        };
        let mut table = FcbRegistry::new();
        let first = allocate(old)?;
        let first_pointer = NonNull::from(first.as_ref().get_ref());
        table
            .try_push_owned(first)
            .map_err(|failure| failure.into_parts().0)?;
        assert_eq!(table.current_node(first_pointer), Ok(node));
        // This registry-only fixture models generations, not deletion of filesystem root.
        assert_eq!(
            table.existing_open_candidate(node, old),
            Some(Ok(first_pointer))
        );
        assert_eq!(
            table.existing_open_candidate(node, next),
            Some(Err(DriverError::FileClosed))
        );
        assert_eq!(
            table.existing_open_candidate(node, old),
            Some(Ok(first_pointer))
        );
        table.retire_inode(node.inode());
        assert_eq!(table.node_index(node), None);
        assert_eq!(table.pointer_index(first_pointer), Some(0));
        assert_eq!(table.existing_open_candidate(node, next), None);
        assert_eq!(
            table.current_node(first_pointer),
            Err(DriverError::FileClosed)
        );

        let second = allocate(next)?;
        let second_pointer = NonNull::from(second.as_ref().get_ref());
        table
            .try_push_owned(second)
            .map_err(|failure| failure.into_parts().0)?;
        assert_eq!(
            table.stream(StreamKey::Current(node)).map(NonNull::from),
            Some(second_pointer)
        );
        assert_eq!(
            table.current_node(first_pointer),
            Err(DriverError::FileClosed)
        );
        assert_eq!(table.current_node(second_pointer), Ok(node));
        assert!(table.current_state_mut(node, first_pointer).is_none());
        // A current-node mutation must leave the retired allocation's state intact.
        let (_, state) = table
            .entry_mut(StreamKey::Current(node))
            .ok_or(DriverError::FileClosed)?;
        state.allocation_reserved = true;
        assert!(table.open_state(second_pointer).allocation_reserved);
        assert!(!table.open_state(first_pointer).allocation_reserved);
        assert_eq!(
            table.existing_open_candidate(node, next),
            Some(Ok(second_pointer))
        );
        assert_eq!(
            table.existing_open_candidate(node, old),
            Some(Err(DriverError::FileClosed))
        );
        table.retire_inode(node.inode());

        assert!(table.entry(StreamKey::Current(node)).is_none());
        assert!(table.open_state(second_pointer).allocation_reserved);
        let third = allocate(newest)?;
        let third_pointer = NonNull::from(third.as_ref().get_ref());
        table
            .try_push_owned(third)
            .map_err(|failure| failure.into_parts().0)?;
        assert_eq!(
            table.stream(StreamKey::Current(node)).map(NonNull::from),
            Some(third_pointer)
        );
        drop(table.swap_remove(0));
        assert_eq!(table.pointer_index(first_pointer), None);
        assert_eq!(table.pointer_index(third_pointer), Some(0));
        assert_eq!(
            table.stream(StreamKey::Current(node)).map(NonNull::from),
            Some(third_pointer)
        );

        drop(table.swap_remove(0));
        assert_eq!(table.pointer_index(third_pointer), None);
        assert_eq!(table.pointer_index(second_pointer), Some(0));
        assert_eq!(table.node_index(node), None);
        assert_eq!(
            table.current_node(second_pointer),
            Err(DriverError::FileClosed)
        );
        drop(table.swap_remove(0));
        assert!(table.is_empty());
        Ok(())
    }

    #[test]
    fn delayed_close_reclaims_drained_streams_among_live_handles() -> DriverResult<()> {
        let volume_stream = VolumeStream::try_new_volume(
            StreamSizes::EMPTY,
            OperationalTrace::host_test(),
            crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
        )?;
        let ledger = FileControlBlockLedger::try_new()?;
        let node = NodeId::Directory(DirectoryNodeId::ROOT);
        let count = 16_u32;
        let mut open = DriverVec::new();
        for generation in 0..count {
            let block = ledger.staged_file_control_block(
                NonNull::dangling(),
                &volume_stream,
                StagedNodeStreamMetadata {
                    node,
                    generation: InodeGeneration::from_u32(generation),
                    sizes: StreamSizes::EMPTY,
                },
                OperationalTrace::host_test(),
            )?;
            let pointer = NonNull::from(block.as_ref().get_ref());
            let mut tables = ledger.lock.acquire();
            let table = &mut tables.table;
            table
                .try_push_owned(block)
                .map_err(|failure| failure.into_parts().0)?;
            table.retire_inode(node.inode());
            if generation.is_multiple_of(2) {
                // Close observed native residency. By the timer tick the section has drained.
                assert!(
                    super::super::release_file_object_lease_in_table(
                        &ledger.native_residents,
                        table,
                        pointer,
                        true,
                    )
                    .is_none()
                );
            } else {
                open.try_push(pointer)?;
            }
        }
        assert!(ledger.native_residency_recheck_pending());
        ledger.mark_native_residency_rechecks_due();
        ledger.recheck_due_native_residency();
        assert!(!ledger.native_residency_recheck_pending());
        assert_eq!(ledger.lock.acquire().table.len(), open.len());
        for &pointer in open.iter() {
            ledger.close(pointer);
        }
        assert!(ledger.is_empty());
        Ok(())
    }

    #[test]
    fn empty_registry_releases_oversized_storage_but_keeps_small_reservations() -> DriverResult<()>
    {
        let volume_stream = VolumeStream::try_new_volume(
            StreamSizes::EMPTY,
            OperationalTrace::host_test(),
            crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
        )?;
        let ledger = FileControlBlockLedger::try_new()?;
        let node = NodeId::Directory(DirectoryNodeId::ROOT);
        let allocate = || {
            ledger.staged_file_control_block(
                NonNull::dangling(),
                &volume_stream,
                StagedNodeStreamMetadata {
                    node,
                    generation: ext4_core::InodeGeneration::from_u32(0),
                    sizes: StreamSizes::EMPTY,
                },
                OperationalTrace::host_test(),
            )
        };

        let mut table = FcbRegistry::new();
        for _ in 0..16 {
            table
                .try_push_owned(allocate()?)
                .map_err(|failure| failure.into_parts().0)?;
            table.retire_inode(node.inode());
        }
        let active = allocate()?;
        let active_pointer = NonNull::from(active.as_ref().get_ref());
        table
            .try_push_owned(active)
            .map_err(|failure| failure.into_parts().0)?;
        assert!(table.nodes.slots.len() > WARM_INDEX_SLOTS);
        assert!(table.pointers.slots.len() > WARM_INDEX_SLOTS);

        drop(
            table
                .swap_remove(0)
                .ok_or(DriverError::InternalInvariantViolation)?,
        );
        for _ in 0..15 {
            drop(
                table
                    .swap_remove(1)
                    .ok_or(DriverError::InternalInvariantViolation)?,
            );
        }
        assert_eq!(table.len(), 1);
        assert_eq!(table.current_node(active_pointer), Ok(node));
        assert!(table.nodes.slots.len() > WARM_INDEX_SLOTS);
        assert!(table.pointers.slots.len() > WARM_INDEX_SLOTS);

        let removed = table
            .swap_remove(0)
            .ok_or(DriverError::InternalInvariantViolation)?;
        assert_eq!(NonNull::from(removed.as_ref().get_ref()), active_pointer);
        assert!(table.is_empty());
        assert!(table.nodes.slots.is_empty());
        assert!(table.pointers.slots.is_empty());
        assert_eq!(table.pointer_index(active_pointer), None);
        drop(removed);

        let reopened = allocate()?;
        let reopened_pointer = NonNull::from(reopened.as_ref().get_ref());
        table
            .try_push_owned(reopened)
            .map_err(|failure| failure.into_parts().0)?;
        assert_eq!(table.current_node(reopened_pointer), Ok(node));
        let node_slots = table.nodes.slots.len();
        let pointer_slots = table.pointers.slots.len();
        assert!(node_slots > 0 && node_slots <= WARM_INDEX_SLOTS);
        assert!(pointer_slots > 0 && pointer_slots <= WARM_INDEX_SLOTS);
        drop(
            table
                .swap_remove(0)
                .ok_or(DriverError::InternalInvariantViolation)?,
        );
        assert_eq!(table.nodes.slots.len(), node_slots);
        assert_eq!(table.pointers.slots.len(), pointer_slots);
        Ok(())
    }

    #[test]
    fn indexed_membership_survives_growth_deletion_and_reuse() {
        let result = (|| -> DriverResult<()> {
            let mut index = FcbIndex::new();
            for owner in 0_usize..8192 {
                index.reserve(
                    owner
                        .checked_add(1)
                        .ok_or(DriverError::InsufficientResources)?,
                )?;
                index.set(
                    u64::try_from(owner).map_err(|_| DriverError::InsufficientResources)?,
                    owner,
                );
            }
            for owner in (0_usize..8192).step_by(2) {
                index.remove(u64::try_from(owner).map_err(|_| DriverError::InsufficientResources)?);
            }
            for owner in 0_usize..8192 {
                let key = u64::try_from(owner).map_err(|_| DriverError::InsufficientResources)?;
                assert_eq!(
                    index.owner(key),
                    if owner % 2 == 0 { None } else { Some(owner) }
                );
                if owner % 2 == 0 {
                    index.set(key, 8192);
                }
            }
            for owner in 0_usize..8192 {
                let key = u64::try_from(owner).map_err(|_| DriverError::InsufficientResources)?;
                assert_eq!(
                    index.owner(key),
                    Some(if owner % 2 == 0 { 8192 } else { owner })
                );
            }
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }
}
