//! Fixed storage whose live indices fit in the reactor's cancellation word.

use super::{MAX_OPERATIONS, Phase, Slot, SlotId};
use core::mem::MaybeUninit;
use core::ops::Range;

const _: () = assert!(MAX_OPERATIONS == 64);

/// Only the actor reserves or retires entries. Inactive storage retains the
/// generation needed to distinguish a late callback from a subsequent owner.
#[derive(Debug)]
pub(super) struct SlotTable {
    /// Sole membership authority. No lookup may expose inactive storage.
    occupied: u64,
    /// Initialized in place to keep the table off the kernel stack.
    entries: [Slot; MAX_OPERATIONS],
}

impl SlotTable {
    /// Initializes every cell before the containing scheduler becomes accessible.
    #[expect(
        unsafe_code,
        reason = "the actor's fixed allocation must be initialized field by field without a table-sized stack temporary"
    )]
    pub(super) fn initialize(storage: &mut MaybeUninit<Self>) {
        let table = storage.as_mut_ptr();
        let occupied = unsafe {
            // SAFETY: The table allocation contains this scalar field.
            core::ptr::addr_of_mut!((*table).occupied)
        };
        unsafe {
            // SAFETY: The occupancy field is exclusively borrowed and unpublished.
            occupied.write(0);
        }
        let entries = unsafe {
            // SAFETY: The entire fixed array is disjoint from the initialized scalar.
            core::ptr::addr_of_mut!((*table).entries)
        };
        let entries = unsafe {
            // SAFETY: Each element has the same layout as its MaybeUninit wrapper.
            &mut *entries.cast::<[MaybeUninit<Slot>; MAX_OPERATIONS]>()
        };
        for entry in entries {
            entry.write(Slot::initial());
        }
        let Self {
            occupied: _,
            entries: _,
        } = unsafe {
            // SAFETY: All entries and the membership word are initialized.
            storage.assume_init_mut()
        };
    }

    pub(super) fn is_empty(&self) -> bool {
        self.occupied == 0
    }

    /// Unoccupied indices of one lane, in the membership word's bit order.
    fn free_mask(&self, range: Range<usize>) -> Option<u64> {
        if range.is_empty() {
            return None;
        }
        let upper = MAX_OPERATIONS.checked_sub(range.end)?;
        let lane = (u64::MAX << range.start) & (u64::MAX >> upper);
        Some(lane & !self.occupied)
    }

    /// Selects the lowest free index without borrowing capacity from another lane.
    pub(super) fn first_free(&self, range: Range<usize>) -> Option<usize> {
        let free = self.free_mask(range)?;
        if free == 0 {
            return None;
        }
        usize::try_from(free.trailing_zeros()).ok()
    }

    /// Counts the free indices of one lane.
    pub(super) fn free(&self, range: Range<usize>) -> u32 {
        self.free_mask(range).map_or(0, u64::count_ones)
    }

    /// A failed generation increment leaves the free index unpublished.
    pub(super) fn reserve(&mut self, range: Range<usize>, cancel_enabled: bool) -> Option<SlotId> {
        let index = self.first_free(range)?;
        let slot = self.entries.get_mut(index)?;
        let generation = slot.generation.checked_add(1)?;
        slot.generation = generation;
        slot.cancel_enabled = cancel_enabled;
        self.occupied |= 1_u64 << index;
        Some(SlotId { index, generation })
    }

    /// Only actor-owned slots with all mutation grants returned may be reused.
    pub(super) fn retire(&mut self, identity: SlotId) -> bool {
        let Some(slot) = self.get_mut(identity.index) else {
            return false;
        };
        if slot.generation != identity.generation
            || !matches!(slot.phase, Phase::Actor)
            || slot.intent.is_some()
            || slot.commit.is_some()
        {
            return false;
        }
        let held_handle = slot.detach_handle().is_some();
        slot.cancel_pending = false;
        slot.cancel_enabled = false;
        self.occupied &= !(1_u64 << identity.index);
        if held_handle {
            self.clear_handle_dependency(identity.index);
        }
        true
    }

    pub(super) fn get(&self, index: usize) -> Option<&Slot> {
        let slot = self.entries.get(index)?;
        (self.occupied & (1_u64 << index) != 0).then_some(slot)
    }

    pub(super) fn get_mut(&mut self, index: usize) -> Option<&mut Slot> {
        let slot = self.entries.get_mut(index)?;
        (self.occupied & (1_u64 << index) != 0).then_some(slot)
    }

    /// A snapshot of indices in priority order. Callers that change membership
    /// must revalidate identities before resuming work.
    pub(super) fn indices(&self) -> impl Iterator<Item = usize> + use<> {
        let mut remaining = self.occupied;
        core::iter::from_fn(move || {
            let rest = remaining.checked_sub(1)?;
            let index = usize::try_from(remaining.trailing_zeros()).ok()?;
            remaining &= rest;
            Some(index)
        })
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (usize, &Slot)> {
        self.indices()
            .filter_map(|index| Some((index, self.entries.get(index)?)))
    }

    /// Clear the old generation's dependencies before another handle can reserve its index.
    pub(super) fn clear_handle_dependency(&mut self, index: usize) {
        let keep = !(1_u64 << index);
        for active in self.indices() {
            if let Some(slot) = self.entries.get_mut(active) {
                slot.handle_dependencies &= keep;
            }
        }
    }
}
