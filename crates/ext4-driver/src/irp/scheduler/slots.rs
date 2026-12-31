//! Fixed storage whose live indices fit in the reactor's cancellation word.

use super::{MAX_OPERATIONS, Phase, Slot, SlotId};
use core::mem::MaybeUninit;
use core::ops::Range;

const _: () = assert!(MAX_OPERATIONS == 64);

/// The table alone can change a phase and its scheduling index together.
#[derive(Debug)]
pub(super) struct IndexedPhase(Phase);

impl IndexedPhase {
    pub(super) const fn initial() -> Self {
        Self(Phase::Actor)
    }

    pub(super) const fn get(&self) -> &Phase {
        &self.0
    }
}

/// Derived from live phases. Vacant entries are always in actor state.
#[derive(Debug, Default)]
struct PhaseIndex {
    /// Dispatch candidates.
    ready: u64,
    /// Barrier and snapshot waiters.
    waiting: u64,
    /// Mutations seeking reservation.
    queued: u64,
    /// Admissions blocked by earlier operations on the same handle.
    turns: u64,
}

impl PhaseIndex {
    /// Phases with an external completion source require no polling.
    fn members(&mut self, phase: &Phase) -> Option<&mut u64> {
        match phase {
            Phase::Ready => Some(&mut self.ready),
            Phase::Waiting(_) => Some(&mut self.waiting),
            Phase::Intent(_) => Some(&mut self.queued),
            Phase::HandleTurn => Some(&mut self.turns),
            Phase::Actor
            | Phase::Retry
            | Phase::Lower
            | Phase::Passive
            | Phase::Oplock
            | Phase::Registering
            | Phase::Verifying
            | Phase::JoiningTransfers => None,
        }
    }
}

/// Only the actor reserves or retires entries. Inactive storage retains the
/// generation needed to distinguish a late callback from a subsequent owner.
#[derive(Debug)]
pub(super) struct SlotTable {
    /// Sole membership authority. No lookup may expose inactive storage.
    occupied: u64,
    /// Only transitions on occupied slots can change these sets.
    phases: PhaseIndex,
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
        let phases = unsafe {
            // SAFETY: The table allocation includes the index, disjoint from membership.
            core::ptr::addr_of_mut!((*table).phases)
        };
        unsafe {
            // SAFETY: No slot is live until the empty phase index is installed.
            phases.write(PhaseIndex::default());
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
            phases: _,
            entries: _,
        } = unsafe {
            // SAFETY: All entries and their membership indices are initialized.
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

    /// Only actor-owned slots with the mutation intent returned may be reused.
    pub(super) fn retire(&mut self, identity: SlotId) -> bool {
        let Some(slot) = self.get_mut(identity.index) else {
            return false;
        };
        if slot.generation != identity.generation
            || !matches!(slot.phase.get(), Phase::Actor)
            || slot.intent.is_some()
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
        Self::members(self.occupied)
    }

    /// Generation checks belong to the transition's caller, while the actor owns the slot.
    pub(super) fn transition(&mut self, index: usize, next: Phase) -> Option<Phase> {
        let slot = self.entries.get_mut(index)?;
        let bit = 1_u64 << index;
        if self.occupied & bit == 0 {
            return None;
        }
        let previous = core::mem::replace(&mut slot.phase.0, next);
        if let Some(mask) = self.phases.members(&previous) {
            *mask &= !bit;
        }
        if let Some(mask) = self.phases.members(slot.phase.get()) {
            *mask |= bit;
        }
        Some(previous)
    }

    /// Ownership and durability take priority over ordinary continuations.
    pub(super) fn next_ready(&self) -> Option<usize> {
        let ready = self.phases.ready;
        if ready == 0 {
            return None;
        }
        for index in super::OWNERSHIP_SLOTS.chain(super::JOURNAL_SLOTS) {
            if ready & (1_u64 << index) != 0 {
                return Some(index);
            }
        }
        usize::try_from(ready.trailing_zeros()).ok()
    }

    pub(super) fn waiting_indices(&self) -> impl Iterator<Item = usize> + use<> {
        Self::members(self.phases.waiting)
    }

    pub(super) fn queued(&self) -> impl Iterator<Item = (usize, &Slot)> {
        Self::members(self.phases.queued).filter_map(|index| Some((index, self.get(index)?)))
    }

    pub(super) fn ready_handle_turns(&self) -> u64 {
        Self::members(self.phases.turns)
            .filter(|index| {
                self.get(*index)
                    .is_some_and(|slot| slot.handle_dependencies == 0)
            })
            .fold(0_u64, |mask, index| mask | (1_u64 << index))
    }

    /// Iteration consumes a snapshot, so the actor can grant a candidate as it walks.
    fn members(mut remaining: u64) -> impl Iterator<Item = usize> + use<> {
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
