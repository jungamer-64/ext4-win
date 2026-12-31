//! Pointer-free device-local operation scheduling model.
//!
//! This module owns only bounded identities and scheduling facts. Kernel objects, IRPs, lower
//! completion envelopes, callbacks, and mounted-volume authority remain in the reactor shell.

mod slots;

use ext4_core::{JournalGoal, MutationIntents};
use slots::SlotTable;

use crate::kernel::status::{DriverError, DriverResult};

/// Fixed execution storage on one device, partitioned to preserve paging and finalization progress.
pub(crate) const MAX_OPERATIONS: usize = 64;
/// Physical ownership maintenance cannot depend on any user, paging or finalization request slot.
const OWNERSHIP_SLOTS: core::ops::Range<usize> = 42..43;
/// Requests of every class can wait for the journal, so its writer needs a slot that none holds.
const JOURNAL_SLOTS: core::ops::Range<usize> = 39..40;
/// Handles released at the same time. One release waits for a passive worker, and its deletion
/// for storage or another handle's oplock, so unrelated files must not wait behind it.
pub(super) const FINALIZATION_CAPACITY: usize = 4;

/// Execution capacity belongs to independent progress responsibilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExecutionClass {
    /// User work may block in Cache Manager while paging completes independently.
    Ordinary,
    /// File writes and flushes can be required before the oplock owner can acknowledge.
    Writeback,
    /// Cache and Memory Manager I/O needed by already admitted user work.
    Paging,
    /// Oplock acknowledgements and byte-range unlocks release existing waiters.
    Release,
    /// I/O Manager verification may unblock paging while release work is waiting for it.
    Verification,
    /// Non-cancellable handle release over reusable terminal resources, one set per slot.
    Finalization,
}

impl ExecutionClass {
    /// Disjoint execution slots also determine each class's independent notification budget.
    pub(crate) const fn slots(self) -> core::ops::Range<usize> {
        match self {
            Self::Ordinary => 0..39,
            Self::Writeback => 40..41,
            Self::Verification => 41..42,
            Self::Release => 43..44,
            Self::Paging => 44..60,
            Self::Finalization => 60..60 + FINALIZATION_CAPACITY,
        }
    }

    /// Ordinary FIFO service includes writes. Only the overflow reserve is restricted to
    /// writeback, so independent writes can still run in parallel across ordinary slots.
    pub(super) fn accepts(self, request: Self) -> bool {
        self == request || (self == Self::Ordinary && request == Self::Writeback)
    }
}

/// Ordinary slots that read groups leave to new requests. Many large reads can run at once,
/// while resource intents bound the writes.
const READ_GROUP_HEADROOM: u32 = 22;

/// Physical effect shared by every member of one transfer group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum GroupEffect {
    /// Fills private buffers and can be abandoned after the group returns.
    Read,
    /// Changes media, so the group consumes its parent's cancellation.
    Write,
}

/// Native admission polls yield between attempts and never consume effect authority.
/// Three thousand ten-millisecond deferrals bound one admission's retry policy.
#[derive(Debug)]
pub(crate) struct NativeAdmissionBudget(u16);
impl NativeAdmissionBudget {
    /// Starts one native admission independently from lower-storage retries.
    pub(crate) const fn new() -> Self {
        Self(3000)
    }
    /// Whether a prior denial consumed this admission budget.
    pub(crate) const fn retrying(&self) -> bool {
        self.0 != 3000
    }
    /// Reserves one further attempt without consuming native effect authority.
    /// # Errors
    /// Returns policy exhaustion before any native effect, separately from Cc/MM failure.
    pub(crate) fn defer(&mut self) -> DriverResult<()> {
        match self.0.checked_sub(1) {
            Some(remaining) => {
                self.0 = remaining;
                Ok(())
            }
            None => Err(DriverError::NativeAdmissionExhausted),
        }
    }
}

/// Generation-checked identity of one bounded scheduler slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SlotId {
    /// Fixed slot index used by shell-owned envelopes.
    index: usize,
    /// Monotonic reuse generation at that index.
    generation: u64,
}

impl SlotId {
    /// Reconstructs a callback-carried identity for generation validation.
    pub(crate) const fn from_parts(index: usize, generation: u64) -> Self {
        Self { index, generation }
    }

    /// Fixed bounded index.
    pub(crate) const fn index(self) -> usize {
        self.index
    }

    /// Reuse generation captured with this identity.
    pub(crate) const fn generation(self) -> u64 {
        self.generation
    }
}

/// Pointer-free identity of one FILE_OBJECT's scheduler lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HandleId(usize);

impl HandleId {
    /// Builds an opaque identity from a shell-owned address value.
    pub(crate) const fn from_address(address: usize) -> Self {
        Self(address)
    }
}

/// Pointer-free identity of one inode stream, valid while an unclosed handle retains it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StreamId(usize);

impl StreamId {
    /// Builds an opaque identity from a shell-owned address value.
    pub(crate) const fn from_address(address: usize) -> Self {
        Self(address)
    }
}

/// Exact per-handle scheduler lane selected at operation admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HandleOperationLane {
    /// Normal request admitted only while the handle is open.
    Ordinary,
    /// Unlock or oplock response that must progress independently of ordinary handle work.
    Release,
    /// May outlive cleanup and still orders against preceding writes.
    Flush,
    /// Drains every preceding operation, including releases, before the first callback.
    Finalize {
        /// Terminal boundary of this handle.
        kind: super::FinalizationRequest,
        /// Stream whose active share claim this turn removes. Such turns run one at a time per
        /// stream: a deletion that still counts another handle as active leaves its link to
        /// that handle's cleanup, which must therefore start after the deletion has published.
        share: Option<StreamId>,
    },
}

/// Pointer-free operation admission classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Admission {
    /// Device-wide request with no handle serialization requirement.
    Device,
    /// Request bound to one handle's ordering and lifecycle policy.
    Handle {
        /// Opaque handle identity.
        handle: HandleId,
        /// Typed lifecycle lane.
        lane: HandleOperationLane,
    },
}

impl Admission {
    /// Returns the per-handle identity, if any.
    const fn handle(self) -> Option<HandleId> {
        match self {
            Self::Device => None,
            Self::Handle { handle, .. } => Some(handle),
        }
    }

    /// Returns whether CLEANUP may cancel this active operation before releasing its contexts.
    const fn is_cleanup_cancellable(self) -> bool {
        matches!(
            self,
            Self::Handle {
                lane: HandleOperationLane::Ordinary | HandleOperationLane::Release,
                ..
            }
        )
    }

    /// A terminal turn owns all preceding releases and cannot be preempted by cancellation.
    pub(super) const fn finalization(self) -> Option<super::FinalizationRequest> {
        match self {
            Self::Handle {
                lane: HandleOperationLane::Finalize { kind, .. },
                ..
            } => Some(kind),
            _ => None,
        }
    }

    /// Releases bypass ordered work; terminal lifecycle operations drain every earlier request
    /// of their handle, and earlier share removals of their stream.
    /// Ordinary ordering does not depend on releases, which may be needed by its current owner.
    fn waits_for(self, earlier: Self) -> bool {
        let (
            Self::Handle { handle, lane },
            Self::Handle {
                handle: earlier_handle,
                lane: earlier_lane,
            },
        ) = (self, earlier)
        else {
            return false;
        };
        if handle != earlier_handle {
            return matches!(
                (lane, earlier_lane),
                (
                    HandleOperationLane::Finalize { share: Some(stream), .. },
                    HandleOperationLane::Finalize { share: Some(earlier), .. },
                ) if stream == earlier
            );
        }
        match lane {
            HandleOperationLane::Release => false,
            HandleOperationLane::Ordinary | HandleOperationLane::Flush => {
                !matches!(earlier_lane, HandleOperationLane::Release)
            }
            HandleOperationLane::Finalize { .. } => true,
        }
    }
}

/// FIFO orders both kinds, but only a mutation may receive a core publication lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum IntentGrant {
    /// The resolved mutation may try to reserve its observed resources.
    Mutation(u64),
    /// The scheduler pins file data for another optimistic read attempt.
    ReadRetry(u64),
}

/// Resource claims move from the queue into the slot for the duration of the grant.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct IntentRequest {
    /// Delivery protocol and position in the mount's single FIFO.
    grant: IntentGrant,
    /// Complete resource set acquired atomically or not at all.
    resources: MutationIntents,
}

impl IntentRequest {
    /// Builds an intent request before any lower write exists.
    pub(crate) const fn mutation(ticket: u64, resources: MutationIntents) -> Self {
        Self {
            grant: IntentGrant::Mutation(ticket),
            resources,
        }
    }

    /// The retry may share its turn with other readers but cannot publish changes.
    /// # Errors
    /// Returns the allocation failure for the inode observation.
    pub(crate) fn read_retry(ticket: u64, file: ext4_core::FileNodeId) -> ext4_core::Result<Self> {
        Ok(Self {
            grant: IntentGrant::ReadRetry(ticket),
            resources: MutationIntents::observe_file(file)?,
        })
    }

    /// Both protocols use tickets from the same coordinator.
    const fn ticket(&self) -> u64 {
        match self.grant {
            IntentGrant::Mutation(ticket) | IntentGrant::ReadRetry(ticket) => ticket,
        }
    }

    /// The reactor needs the protocol even when the same request retains a grant.
    pub(super) const fn grant(&self) -> IntentGrant {
        self.grant
    }
}

/// Reason an operation is suspended without a lower transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WaitCondition {
    /// A previously ordered update may run only after the independent snapshot releases.
    SnapshotOpen,
    /// Progress depends on a condition of the whole session.
    Barrier(Barrier),
}

/// The exact predicate carried from suspension through the consuming release event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Barrier {
    /// Accepted changes must get this far through the journal first.
    Journal(JournalGoal),
    /// Session termination joins physical mutations, discard and MMP regardless of journal health.
    SessionDrain,
    /// Snapshot exclusion must yield if an outstanding break can require ordinary writes.
    SnapshotDrain,
    /// All outstanding home writes and required journal retirement must finish.
    CheckpointDrain,
    /// Filesystem close is complete and its independent MMP release must acknowledge next.
    MmpRelease,
    /// A checkpointed current epoch and no existing discard owner can admit a bounded batch.
    TrimAvailable,
    /// A namespace change waits for a releasing handle to remove its share claim.
    HandleRelease {
        /// Release generation observed while the handle was still counted.
        observed: crate::state::HandleReleaseGeneration,
    },
}

/// Scheduler phase independent from shell-owned operation payloads.
#[derive(Debug)]
pub(crate) enum Phase {
    /// Sole actor temporarily owns the payload while selecting the next phase.
    Actor,
    /// One concrete event is ready for delivery.
    Ready,
    /// Admission waits for its earlier ordered or terminal lifecycle dependencies.
    HandleTurn,
    /// Resource intent is queued under FIFO arbitration.
    Intent(IntentRequest),
    /// Non-I/O gate wait.
    Waiting(WaitCondition),
    /// One retry timer is armed.
    Retry,
    /// The actor retains the logical operation until every lower owner returns.
    JoiningTransfers,
    /// Lower IRP registration/call is executing.
    Registering,
    /// A completion envelope owns the lower lifetime.
    Lower,
    /// A non-cancellable native work envelope owns the operation without an intent grant.
    Passive,
    /// A guaranteed pre-I/O media gate freezes logical grants while raw verification reenters.
    /// It retains no lower IRP or native resource and cannot execute Cache Manager work.
    Verifying,
    /// FsRtl owns the top-level IRP while an oplock break is pending.
    Oplock,
}

/// One pointer-free bounded operation slot.
#[derive(Debug)]
struct Slot {
    /// Monotonic reuse generation.
    generation: u64,
    /// A mutation releases its claims at transaction join. A read retry holds its
    /// observation through lower I/O, relinquishing it before passive work or retirement.
    intent: Option<IntentRequest>,
    /// Published cancellation not yet consumed.
    cancel_pending: bool,
    /// Cancellation remains legal before the effect boundary.
    cancel_enabled: bool,
    /// Device or handle lane.
    admission: Option<Admission>,
    /// Earlier handle operations that must relinquish their lane before this request runs.
    /// Every dependency is cleared before its slot can be reused.
    handle_dependencies: u64,
    /// Current scheduling phase.
    phase: slots::IndexedPhase,
}

impl Slot {
    /// After detaching, only a handle admission can have surviving dependents.
    fn detach_handle(&mut self) -> Option<HandleId> {
        self.handle_dependencies = 0;
        self.admission.take().and_then(Admission::handle)
    }

    /// Initializes backing storage before its first reservation.
    const fn initial() -> Self {
        Self {
            generation: 0,
            intent: None,
            cancel_pending: false,
            cancel_enabled: false,
            admission: None,
            handle_dependencies: 0,
            phase: slots::IndexedPhase::initial(),
        }
    }
}

/// Result of installing a newly decoded operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdmissionStart {
    /// Cancellation was already published and must be delivered first.
    Cancelled,
    /// Earlier dependent handle operations must relinquish their lanes first.
    HandleTurn,
    /// Admission may be delivered immediately.
    Admitted,
}

/// Result of requesting cancellation for one phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CancelDisposition {
    /// Cancellation is disabled or already retired.
    Ignored,
    /// Shell must recover the suspended operation and deliver cancellation.
    ResumeOperation,
    /// Shell must propagate cancellation to the active lower request.
    CancelLower,
    /// Shell must ask the FsRtl oplock package to cancel its delegated top-level IRP.
    CancelOplock,
    /// Retry remains armed; timer delivery will observe cancellation.
    AwaitRetry,
    /// Registration cannot be interrupted; its result will observe cancellation.
    AwaitRegistration,
}

/// Result of requesting an intent from an operation that may already retain the same set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IntentDisposition {
    /// The exact grant remains held across re-resolution.
    Retained,
    /// Request was queued and must await FIFO arbitration.
    Queued,
}

/// Pointer-free scheduler for one device-local reactor.
#[derive(Debug)]
pub(crate) struct Scheduler {
    /// Fixed bounded slot registry.
    slots: SlotTable,
    /// Terminal drain closes further model admission.
    draining: bool,
    /// One no-IRP reclaim may borrow ordinary capacity until it is accepted.
    retained_reclaim: Option<SlotId>,
}

impl Scheduler {
    /// Initializes an empty scheduler without materializing its slot registry on the stack.
    #[expect(
        unsafe_code,
        reason = "uninitialized storage is projected and initialized one field and slot at a time"
    )]
    pub(crate) fn initialize(storage: &mut core::mem::MaybeUninit<Self>) -> &mut Self {
        let scheduler = storage.as_mut_ptr();
        let slots = unsafe {
            // SAFETY: Project the slot table from the exclusively owned scheduler allocation.
            core::ptr::addr_of_mut!((*scheduler).slots)
        };
        let slots = unsafe {
            // SAFETY: The slot table field is aligned, disjoint and still uninitialized.
            &mut *slots.cast::<core::mem::MaybeUninit<SlotTable>>()
        };
        SlotTable::initialize(slots);
        let draining = unsafe {
            // SAFETY: This disjoint scalar field also belongs to the borrowed storage.
            core::ptr::addr_of_mut!((*scheduler).draining)
        };
        unsafe {
            // SAFETY: The scalar has not yet been initialized; no other observer exists.
            draining.write(false);
        }
        let reclaim = unsafe {
            // SAFETY: The initializer still owns this disjoint, unpublished field.
            core::ptr::addr_of_mut!((*scheduler).retained_reclaim)
        };
        unsafe {
            // SAFETY: None starts with no borrowed ordinary capacity or outstanding reclaim.
            reclaim.write(None);
        }
        let initialized = unsafe {
            // SAFETY: Every field, including every array element, was initialized above.
            storage.assume_init_mut()
        };
        // Exhaustive destructuring makes adding a field require revisiting initialization.
        let Self {
            slots: _,
            draining: _,
            retained_reclaim: _,
        } = initialized;
        initialized
    }

    /// Closes model admission while allowing active slots to drain.
    pub(crate) fn begin_drain(&mut self) {
        self.draining = true;
    }

    /// Returns active slots whose legal cancellation has not yet been requested.
    pub(crate) fn drain_cancel_mask(&self) -> u64 {
        self.slots
            .iter()
            .filter(|(_, slot)| slot.cancel_enabled && !slot.cancel_pending)
            .fold(0_u64, |mask, (index, _)| mask | (1_u64 << index))
    }

    /// A retained-section worker has no top-level IRP. Never borrow a paging or finalization slot.
    pub(super) fn reserve_retained_dismount_worker(&mut self) -> Option<SlotId> {
        if self.draining {
            return None;
        }
        self.slots.reserve(ExecutionClass::Ordinary.slots(), false)
    }

    /// Reserves one vacant slot with a fresh generation.
    pub(crate) fn reserve(&mut self, class: ExecutionClass) -> Option<SlotId> {
        if self.draining && class != ExecutionClass::Finalization {
            return None;
        }
        self.slots
            .reserve(class.slots(), class != ExecutionClass::Finalization)
    }

    /// Reserves one physical owner of a transfer group. It has no handle or cancellation
    /// authority. Only ordinary capacity may be used, including on the paging path.
    pub(super) fn reserve_group_transfer(&mut self, effect: GroupEffect) -> Option<SlotId> {
        if self.draining {
            return None;
        }
        if effect == GroupEffect::Read
            && self.slots.free(ExecutionClass::Ordinary.slots()) <= READ_GROUP_HEADROOM
        {
            return None;
        }
        self.slots.reserve(ExecutionClass::Ordinary.slots(), false)
    }

    /// Reserves at most one ordinary slot without a top-level cancellation authority.
    /// Paging, close, and ownership maintenance reserves are not borrowed.
    pub(super) fn reserve_retained_reclaim(&mut self) -> Option<SlotId> {
        if self.draining || self.retained_reclaim.is_some() {
            return None;
        }
        let slot = self
            .slots
            .reserve(ExecutionClass::Ordinary.slots(), false)?;
        self.retained_reclaim = Some(slot);
        Some(slot)
    }

    /// Reserves the independent, completion-owned physical ownership operation.
    pub(crate) fn reserve_ownership(&mut self) -> Option<SlotId> {
        if self.draining {
            return None;
        }
        self.slots.reserve(OWNERSHIP_SLOTS, true)
    }

    /// Whether maintenance can progress while every request class is occupied.
    pub(crate) fn ownership_available(&self) -> bool {
        !self.draining && self.ownership_idle()
    }

    /// Closing joins existing physical ownership I/O even after admission has stopped.
    pub(crate) fn ownership_idle(&self) -> bool {
        self.slots.first_free(OWNERSHIP_SLOTS).is_some()
    }

    /// Reserves the only writer of the journal. A draining volume still has accepted changes
    /// to write, and no request may cancel them.
    pub(crate) fn reserve_journal(&mut self) -> Option<SlotId> {
        self.slots.reserve(JOURNAL_SLOTS, false)
    }

    /// Whether no journal step owns lower I/O or an unpublished result.
    pub(crate) fn journal_idle(&self) -> bool {
        self.slots.first_free(JOURNAL_SLOTS).is_some()
    }

    /// Reports whether this class can execute without consuming another class's progress capacity.
    pub(crate) fn available(&self, class: ExecutionClass) -> bool {
        (!self.draining || class == ExecutionClass::Finalization)
            && self.slots.first_free(class.slots()).is_some()
    }

    /// Returns the current identity at a fixed index.
    pub(crate) fn identity(&self, index: usize) -> Option<SlotId> {
        let slot = self.slots.get(index)?;
        Some(SlotId {
            index,
            generation: slot.generation,
        })
    }

    /// Verifies a callback-provided generation and enters actor ownership.
    pub(crate) fn enter_retry(&mut self, identity: SlotId) -> bool {
        let Some(slot) = self.slot_mut(identity) else {
            return false;
        };
        if !matches!(slot.phase.get(), Phase::Retry) {
            return false;
        }
        self.slots
            .transition(identity.index, Phase::Actor)
            .is_some()
    }

    /// Consumes only a preflight device admission before the same captured request is classified.
    pub(crate) fn consume_device_preflight(&mut self, identity: SlotId) -> bool {
        let Some(slot) = self.slot_mut(identity) else {
            return false;
        };
        if !matches!(slot.phase.get(), Phase::Actor)
            || slot.admission != Some(Admission::Device)
            || slot.intent.is_some()
        {
            return false;
        }
        slot.admission = None;
        true
    }

    /// Installs scheduler admission for one actor-owned reservation.
    pub(crate) fn install(
        &mut self,
        identity: SlotId,
        admission: Admission,
        cancelled: bool,
    ) -> Option<AdmissionStart> {
        let dependencies = self
            .slots
            .iter()
            .filter(|(index, slot)| {
                *index != identity.index
                    && slot
                        .admission
                        .is_some_and(|earlier| admission.waits_for(earlier))
            })
            .fold(0_u64, |mask, (index, _)| mask | (1_u64 << index));
        let slot = self.slot_mut(identity)?;
        if !matches!(slot.phase.get(), Phase::Actor)
            || slot.intent.is_some()
            || slot.admission.is_some()
        {
            return None;
        }
        let terminal = admission.finalization().is_some();
        slot.cancel_enabled = slot.cancel_enabled && !terminal;
        slot.cancel_pending = cancelled && slot.cancel_enabled;
        slot.admission = Some(admission);
        slot.handle_dependencies = dependencies;
        let start = if slot.cancel_pending {
            AdmissionStart::Cancelled
        } else if dependencies != 0 {
            AdmissionStart::HandleTurn
        } else {
            AdmissionStart::Admitted
        };
        let phase = match start {
            AdmissionStart::Cancelled | AdmissionStart::Admitted => Phase::Ready,
            AdmissionStart::HandleTurn => Phase::HandleTurn,
        };
        self.slots.transition(identity.index, phase)?;
        Some(start)
    }

    /// Arms an observation delay only when no mutation intent is retained.
    pub(crate) fn begin_observation_timer(&mut self, identity: SlotId) -> bool {
        let Some(slot) = self.slot_mut(identity) else {
            return false;
        };
        if !matches!(slot.phase.get(), Phase::Actor) || slot.intent.is_some() {
            return false;
        }
        self.slots
            .transition(identity.index, Phase::Retry)
            .is_some()
    }

    /// Moves one ready slot to the actor. Physical ownership and the journal cannot wait behind
    /// user continuations.
    pub(crate) fn take_ready(&mut self) -> Option<SlotId> {
        let index = self.slots.next_ready()?;
        self.enter_phase(index, |phase| matches!(phase, Phase::Ready))
    }

    /// Sets an actor-owned slot to a new phase.
    ///
    /// Native work may wait for paging mutations, so entering Passive releases provisional
    /// intents. Resumption must reacquire any required intent.
    pub(crate) fn set_phase(&mut self, identity: SlotId, phase: Phase) -> bool {
        let Some(slot) = self.slot_mut(identity) else {
            return false;
        };
        if !matches!(slot.phase.get(), Phase::Actor) {
            return false;
        }
        if matches!(phase, Phase::Passive) {
            slot.intent = None;
        }
        self.slots.transition(identity.index, phase).is_some()
    }

    /// Moves a phase selected by the shell into actor ownership.
    pub(crate) fn enter_phase(
        &mut self,
        index: usize,
        predicate: impl FnOnce(&Phase) -> bool,
    ) -> Option<SlotId> {
        let identity = self.identity(index)?;
        self.reclaim_phase(identity, predicate).then_some(identity)
    }

    /// Returns an external carrier only if its generation and phase both still match.
    pub(super) fn reclaim_phase(
        &mut self,
        identity: SlotId,
        expected: impl FnOnce(&Phase) -> bool,
    ) -> bool {
        let Some(slot) = self.slot_mut(identity) else {
            return false;
        };
        if !expected(slot.phase.get()) {
            return false;
        }
        self.slots
            .transition(identity.index, Phase::Actor)
            .is_some()
    }

    /// Returns an FsRtl-owned slot to the actor after synchronous return or callback completion.
    ///
    /// The exact generation must still be waiting for this oplock. Cancellation remains pending
    /// until the returned IRP receives its next event; a stale completion cannot modify a reused slot.
    pub(crate) fn reclaim_oplock(&mut self, identity: SlotId) -> bool {
        let Some(slot) = self.slot_mut(identity) else {
            return false;
        };
        if !matches!(slot.phase.get(), Phase::Oplock) {
            return false;
        }
        self.slots
            .transition(identity.index, Phase::Actor)
            .is_some()
    }

    /// Completes and vacates one actor-owned slot.
    pub(crate) fn complete(&mut self, identity: SlotId) -> bool {
        if !self.slots.retire(identity) {
            return false;
        }
        if self.retained_reclaim == Some(identity) {
            self.retained_reclaim = None;
        }
        true
    }

    /// Returns whether any slot retains active scheduling state.
    pub(crate) fn has_active(&self) -> bool {
        !self.slots.is_empty()
    }

    /// The actor's wait sweep can grant existing slots but never reserves or retires one.
    pub(super) fn waiting_indices(&self) -> impl Iterator<Item = usize> + use<> {
        self.slots.waiting_indices()
    }

    /// Detaches a handle lane while post-publication work continues.
    pub(crate) fn release_handle_lane(&mut self, identity: SlotId) -> bool {
        let Some(slot) = self.slot_mut(identity) else {
            return false;
        };
        if slot.detach_handle().is_some() {
            self.slots.clear_handle_dependency(identity.index);
        }
        true
    }

    /// Selects ordinary and release requests that CLEANUP must cancel and drain.
    pub(crate) fn handle_cleanup_cancel_mask(&self, excluded: usize, handle: HandleId) -> u64 {
        self.slots
            .iter()
            .filter(|(index, slot)| {
                *index != excluded
                    && slot.admission.is_some_and(|admission| {
                        admission.handle() == Some(handle) && admission.is_cleanup_cancellable()
                    })
            })
            .fold(0_u64, |mask, (index, _)| mask | (1_u64 << index))
    }

    /// Marks cancellation as retired for one live slot.
    pub(crate) fn retire_cancel(&mut self, index: usize) -> bool {
        let Some(slot) = self.slots.get_mut(index) else {
            return false;
        };
        slot.cancel_pending = false;
        slot.cancel_enabled = false;
        true
    }

    /// Folds one callback publication into cancellation state.
    pub(crate) fn cancellation_is_pending(&mut self, index: usize, published: bool) -> bool {
        let Some(slot) = self.slots.get_mut(index) else {
            return false;
        };
        if !slot.cancel_enabled {
            slot.cancel_pending = false;
            return false;
        }
        slot.cancel_pending |= published;
        slot.cancel_pending
    }

    /// Atomically consumes cancellation before the first effect-bearing operation.
    pub(crate) fn consume_cancel_before_effect(&mut self, index: usize, published: bool) -> bool {
        let Some(slot) = self.slots.get_mut(index) else {
            return false;
        };
        if !slot.cancel_enabled {
            slot.cancel_pending = false;
            return false;
        }
        slot.cancel_pending |= published;
        if slot.cancel_pending {
            true
        } else {
            slot.cancel_enabled = false;
            false
        }
    }

    /// Applies cancellation to the current scheduler phase.
    pub(crate) fn request_cancel(&mut self, index: usize) -> CancelDisposition {
        let Some(slot) = self.slots.get_mut(index) else {
            return CancelDisposition::Ignored;
        };
        if !slot.cancel_enabled {
            slot.cancel_pending = false;
            return CancelDisposition::Ignored;
        }
        slot.cancel_pending = true;
        match slot.phase.get() {
            Phase::Ready | Phase::HandleTurn | Phase::Intent(_) | Phase::Waiting(_) => {
                if self.slots.transition(index, Phase::Ready).is_some() {
                    CancelDisposition::ResumeOperation
                } else {
                    CancelDisposition::Ignored
                }
            }
            Phase::Lower => CancelDisposition::CancelLower,
            Phase::Oplock => CancelDisposition::CancelOplock,
            Phase::Retry => CancelDisposition::AwaitRetry,
            Phase::Registering | Phase::Actor => CancelDisposition::AwaitRegistration,
            Phase::Passive | Phase::Verifying | Phase::JoiningTransfers => {
                CancelDisposition::Ignored
            }
        }
    }

    /// Queues an intent or retains an exact previously granted set.
    pub(crate) fn request_intent(
        &mut self,
        identity: SlotId,
        request: IntentRequest,
    ) -> Option<IntentDisposition> {
        let slot = self.slot_mut(identity)?;
        if !matches!(slot.phase.get(), Phase::Actor) {
            return None;
        }
        if slot.intent.as_ref().is_some_and(|held| *held == request) {
            self.slots.transition(identity.index, Phase::Ready)?;
            return Some(IntentDisposition::Retained);
        }
        slot.intent = None;
        self.slots
            .transition(identity.index, Phase::Intent(request))?;
        Some(IntentDisposition::Queued)
    }

    /// Selects and grants the next conflict-free FIFO intent.
    pub(super) fn grant_next_intent(&mut self) -> Option<(SlotId, IntentGrant)> {
        // The oldest request has no FIFO predecessors. Only a held conflict requires
        // probing younger requests, including their overlap with blocked predecessors.
        let (_, index, request) = self
            .slots
            .queued()
            .filter_map(|(index, slot)| {
                let Phase::Intent(request) = slot.phase.get() else {
                    return None;
                };
                Some((request.ticket(), index, request))
            })
            .min_by_key(|(ticket, _, _)| *ticket)?;
        let index = if intent_conflicts_with_held(&self.slots, request) {
            let mut eligible = None;
            for (other, slot) in self.slots.queued() {
                let Phase::Intent(queued) = slot.phase.get() else {
                    continue;
                };
                if other == index || eligible.is_some_and(|(best, _)| best <= queued.ticket()) {
                    continue;
                }
                if !intent_conflicts_with_held(&self.slots, queued)
                    && !earlier_queued_intent_conflicts(&self.slots, queued)
                {
                    eligible = Some((queued.ticket(), other));
                }
            }
            eligible?.1
        } else {
            index
        };
        let phase = self.slots.transition(index, Phase::Actor)?;
        let Phase::Intent(request) = phase else {
            return None;
        };
        let slot = self.slots.get_mut(index)?;
        let grant = request.grant();
        slot.intent = Some(request);
        Some((
            SlotId {
                index,
                generation: slot.generation,
            },
            grant,
        ))
    }

    /// Releases any held intent from a live slot.
    pub(crate) fn release_intent(&mut self, identity: SlotId) -> bool {
        let Some(slot) = self.slot_mut(identity) else {
            return false;
        };
        slot.intent = None;
        true
    }

    /// Overflow writeback cannot park behind a handle whose owner still needs this capacity.
    pub(super) fn writeback_turn_available(&self, handle: HandleId) -> bool {
        let admission = Admission::Handle {
            handle,
            lane: HandleOperationLane::Ordinary,
        };
        !self.slots.iter().any(|(_, slot)| {
            slot.admission
                .is_some_and(|earlier| admission.waits_for(earlier))
        })
    }

    /// An external acknowledgment can depend on more work in this volume's ordinary queue.
    pub(super) fn has_oplock_wait(&self) -> bool {
        self.slots
            .iter()
            .any(|(_, slot)| matches!(slot.phase.get(), Phase::Oplock))
    }

    /// At most the unique snapshot lease holder can be draining the journal.
    pub(super) fn snapshot_waiter(&self) -> Option<usize> {
        self.slots.iter().find_map(|(index, slot)| {
            matches!(
                slot.phase.get(),
                Phase::Waiting(WaitCondition::Barrier(Barrier::SnapshotDrain))
            )
            .then_some(index)
        })
    }

    /// FsRtl can need ordinary owner writeback before acknowledging a break. A reversible
    /// freeze cannot wait for such a request while withholding that writeback.
    /// # Errors
    /// Returns a retryable busy status only while admitted mutations still have to finish.
    pub(super) fn snapshot_ready(
        &self,
        publication_idle: bool,
        mutations_active: bool,
    ) -> DriverResult<bool> {
        if publication_idle && !mutations_active && self.retained_reclaim.is_none() {
            return Ok(true);
        }
        if mutations_active && self.has_oplock_wait() {
            return Err(DriverError::DeviceBusy);
        }
        Ok(false)
    }

    /// Installs one wait condition from actor ownership.
    pub(crate) fn request_wait(&mut self, identity: SlotId, condition: WaitCondition) -> bool {
        self.set_phase(identity, Phase::Waiting(condition))
    }

    /// Enters a one-way closing wait and revokes top-level cancellation permanently.
    ///
    /// The lifecycle transition to `Closing` is already published before this call. A callback
    /// racing with actor execution therefore cannot restore the pre-closing state or abandon the
    /// durability outcome.
    pub(crate) fn request_closing_wait(
        &mut self,
        identity: SlotId,
        condition: WaitCondition,
    ) -> bool {
        let Some(slot) = self.slot_mut(identity) else {
            return false;
        };
        if !matches!(slot.phase.get(), Phase::Actor) {
            return false;
        }
        slot.cancel_pending = false;
        slot.cancel_enabled = false;
        self.slots
            .transition(identity.index, Phase::Waiting(condition))
            .is_some()
    }

    /// Returns one fixed slot's current wait condition.
    pub(crate) fn wait_condition(&self, index: usize) -> Option<WaitCondition> {
        let Phase::Waiting(condition) = *self.slots.get(index)?.phase.get() else {
            return None;
        };
        Some(condition)
    }

    /// Grants one waiting slot and enters actor ownership.
    pub(crate) fn grant_wait(&mut self, index: usize) -> Option<SlotId> {
        self.enter_phase(index, |phase| matches!(phase, Phase::Waiting(_)))
    }

    /// Returns handle-turn slots whose required earlier operations relinquished their lanes.
    pub(crate) fn ready_handle_turns(&self) -> u64 {
        self.slots.ready_handle_turns()
    }

    /// Grants one handle turn and enters actor ownership.
    pub(crate) fn grant_handle_turn(&mut self, index: usize) -> Option<SlotId> {
        if self.slots.get(index)?.handle_dependencies != 0 {
            return None;
        }
        self.enter_phase(index, |phase| matches!(phase, Phase::HandleTurn))
    }

    /// Whether a slot still holds the intent granted for this mutation ticket.
    pub(crate) fn holds_intent(&self, identity: SlotId, ticket: u64) -> bool {
        self.slots
            .get(identity.index)
            .filter(|slot| slot.generation == identity.generation)
            .and_then(|slot| slot.intent.as_ref())
            .is_some_and(|held| held.grant == IntentGrant::Mutation(ticket))
    }

    /// Whether other mutations can be queued behind resources that this slot was granted.
    pub(crate) fn holds_mutation_resources(&self, index: usize) -> bool {
        self.slots
            .get(index)
            .is_some_and(|slot| slot.intent.is_some())
    }

    /// Returns the uniquely borrowed live slot matching an exact identity.
    fn slot_mut(&mut self, identity: SlotId) -> Option<&mut Slot> {
        self.slots
            .get_mut(identity.index)
            .filter(|slot| slot.generation == identity.generation)
    }
}

/// Tests a queued request against every currently held set.
fn intent_conflicts_with_held(slots: &SlotTable, request: &IntentRequest) -> bool {
    slots.iter().any(|(_, slot)| {
        slot.intent
            .as_ref()
            .is_some_and(|held| held.resources.conflicts_with(&request.resources))
    })
}

/// Prevents a later ticket from bypassing an earlier overlapping request.
fn earlier_queued_intent_conflicts(slots: &SlotTable, request: &IntentRequest) -> bool {
    slots.queued().any(|(_, slot)| {
        let Phase::Intent(earlier) = slot.phase.get() else {
            return false;
        };
        earlier.ticket() < request.ticket() && earlier.resources.conflicts_with(&request.resources)
    })
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    #[test]
    fn native_admission_has_a_finite_retry_budget() {
        let mut budget = super::NativeAdmissionBudget::new();
        assert!(!budget.retrying());
        for _ in 0..3000 {
            assert_eq!(budget.defer(), Ok(()));
        }
        assert!(budget.retrying());
        assert_eq!(
            budget.defer(),
            Err(crate::kernel::status::DriverError::NativeAdmissionExhausted)
        );
        assert_eq!(
            budget.defer(),
            Err(crate::kernel::status::DriverError::NativeAdmissionExhausted)
        );
    }

    use ext4_core::{JournalGoal, MutationResource};

    use crate::irp::FinalizationRequest;

    use super::{
        Admission, AdmissionStart, Barrier, CancelDisposition, ExecutionClass, GroupEffect,
        HandleId, HandleOperationLane, IntentRequest, MAX_OPERATIONS, Phase, READ_GROUP_HEADROOM,
        Scheduler, SlotId, StreamId, WaitCondition,
    };

    /// Extracts required fixture state while preserving assertion-based test failure.
    macro_rules! require_some {
        ($candidate:expr) => {{
            let candidate = $candidate;
            assert!(candidate.is_some());
            let Some(value) = candidate else {
                return;
            };
            value
        }};
    }

    /// Initializes one scheduler in place and takes ordinary ownership of it.
    #[expect(
        unsafe_code,
        reason = "production initializes the scheduler in place, so the fixture asserts initialization before taking ownership"
    )]
    fn initialized_scheduler() -> Scheduler {
        let mut storage = core::mem::MaybeUninit::uninit();
        Scheduler::initialize(&mut storage);
        unsafe {
            // SAFETY: Initialization completed; moving this pointer-free model gives the fixture
            // ordinary drop ownership, including any resource sets retained when an assertion fails.
            storage.assume_init()
        }
    }

    /// Builds one bounded resource set, returning `None` on fixture allocation failure.
    fn resources(values: &[MutationResource]) -> Option<ext4_core::MutationIntents> {
        ext4_core::MutationIntents::collect(
            values
                .iter()
                .copied()
                .map(ext4_core::MutationIntent::Update),
        )
        .ok()
    }

    #[test]
    fn read_retries_share_their_turn_without_bypassing_a_waiting_writer() {
        use super::IntentGrant::{Mutation, ReadRetry};
        use ext4_core::{
            MutationIntent::{Observe, Update},
            MutationIntents,
        };
        let mut scheduler = initialized_scheduler();
        let resource = MutationResource::VOLUME_METADATA;
        let mut slots = [None; 4];
        for ((grant, intent), slot) in [
            (ReadRetry(1), Observe(resource)),
            (ReadRetry(2), Observe(resource)),
            (Mutation(3), Update(resource)),
            (ReadRetry(4), Observe(resource)),
        ]
        .into_iter()
        .zip(&mut slots)
        {
            let id = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
            let claims = require_some!(MutationIntents::collect(core::iter::once(intent)).ok());
            assert_eq!(
                scheduler.request_intent(
                    id,
                    IntentRequest {
                        grant,
                        resources: claims
                    }
                ),
                Some(super::IntentDisposition::Queued)
            );
            *slot = Some(id);
        }
        let [a, b, writer, last] = slots;
        let a = require_some!(a);
        let b = require_some!(b);
        let writer = require_some!(writer);
        let last = require_some!(last);
        assert_eq!(scheduler.grant_next_intent(), Some((a, ReadRetry(1))));
        assert_eq!(scheduler.grant_next_intent(), Some((b, ReadRetry(2))));
        assert!(scheduler.grant_next_intent().is_none());
        assert!(!scheduler.holds_intent(a, 1));
        assert!(scheduler.holds_mutation_resources(a.index()));
        // Native cache work can require a paging write to make progress.
        assert!(scheduler.set_phase(a, Phase::Passive));
        assert!(!scheduler.holds_mutation_resources(a.index()));
        assert!(scheduler.grant_next_intent().is_none());
        assert!(scheduler.release_intent(b));
        assert_eq!(scheduler.grant_next_intent(), Some((writer, Mutation(3))));
        assert!(scheduler.grant_next_intent().is_none());
        assert!(scheduler.release_intent(writer));
        assert_eq!(scheduler.grant_next_intent(), Some((last, ReadRetry(4))));
    }

    #[test]
    fn group_transfers_take_only_ordinary_capacity() {
        let mut scheduler = initialized_scheduler();
        let vacancy = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        while scheduler.reserve(ExecutionClass::Ordinary).is_some() {}
        assert!(
            scheduler
                .reserve_group_transfer(GroupEffect::Write)
                .is_none()
        );
        assert!(scheduler.complete(vacancy));
        let child = require_some!(scheduler.reserve_group_transfer(GroupEffect::Write));
        assert!(!scheduler.available(ExecutionClass::Ordinary));
        assert!(scheduler.ownership_available());
        assert!(scheduler.available(ExecutionClass::Finalization));
        assert!(matches!(
            scheduler.request_cancel(child.index()),
            CancelDisposition::Ignored
        ));
        assert!(scheduler.complete(child));
        scheduler.begin_drain();
        assert!(
            scheduler
                .reserve_group_transfer(GroupEffect::Write)
                .is_none()
        );
    }

    #[test]
    fn read_groups_leave_ordinary_capacity_to_new_requests() {
        let mut scheduler = initialized_scheduler();
        while scheduler
            .reserve_group_transfer(GroupEffect::Read)
            .is_some()
        {}
        let mut admitted = 0_u32;
        while scheduler.reserve(ExecutionClass::Ordinary).is_some() {
            admitted = admitted.saturating_add(1);
        }
        assert_eq!(admitted, READ_GROUP_HEADROOM);
    }

    /// Cancellation of a joined read waits for its group instead of being lost with it.
    #[test]
    fn joined_transfers_keep_an_unconsumed_cancellation() {
        for (consume, expected) in [(false, true), (true, false)] {
            let mut scheduler = initialized_scheduler();
            let parent = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
            if consume {
                assert!(!scheduler.consume_cancel_before_effect(parent.index(), false));
            }
            assert!(scheduler.set_phase(parent, Phase::JoiningTransfers));
            assert!(matches!(
                scheduler.request_cancel(parent.index()),
                CancelDisposition::Ignored
            ));
            assert!(
                scheduler.reclaim_phase(parent, |phase| matches!(phase, Phase::JoiningTransfers))
            );
            assert_eq!(
                scheduler.cancellation_is_pending(parent.index(), false),
                expected
            );
        }
    }

    #[test]
    fn retained_reclaim_borrows_only_one_new_ordinary_vacancy() {
        let mut scheduler = initialized_scheduler();
        let first = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        let second = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        while scheduler.reserve(ExecutionClass::Ordinary).is_some() {}
        assert!(scheduler.reserve_retained_reclaim().is_none());

        // A vacancy offered before the queued foreground refill goes to the Ready owner.
        assert!(scheduler.complete(first));
        let reclaim = require_some!(scheduler.reserve_retained_reclaim());
        assert_eq!(reclaim.index(), first.index());
        assert!(scheduler.reserve(ExecutionClass::Ordinary).is_none());

        assert!(scheduler.complete(second));
        assert!(scheduler.reserve_retained_reclaim().is_none());
        assert!(scheduler.reserve(ExecutionClass::Ordinary).is_some());
        assert!(scheduler.reserve(ExecutionClass::Paging).is_some());
        assert!(scheduler.reserve(ExecutionClass::Finalization).is_some());

        assert!(scheduler.complete(reclaim));
        scheduler.begin_drain();
        assert!(scheduler.reserve_retained_reclaim().is_none());
    }

    /// Verifies bounded admission and generation-safe slot reuse.
    #[test]
    fn slot_bound_and_generation_reuse_are_exact() {
        let mut scheduler = initialized_scheduler();
        let mut slots = [None; MAX_OPERATIONS];
        for class in [
            ExecutionClass::Ordinary,
            ExecutionClass::Writeback,
            ExecutionClass::Release,
            ExecutionClass::Paging,
            ExecutionClass::Finalization,
            ExecutionClass::Verification,
        ] {
            for index in class.slots() {
                let slot = require_some!(slots.get_mut(index));
                *slot = scheduler.reserve(class);
                assert!(slot.is_some());
            }
            assert!(!scheduler.available(class));
            assert!(scheduler.reserve(class).is_none());
            if class != ExecutionClass::Verification {
                assert!(scheduler.available(ExecutionClass::Verification));
            }
            if class == ExecutionClass::Ordinary {
                assert!(scheduler.available(ExecutionClass::Release));
                assert!(scheduler.available(ExecutionClass::Paging));
                assert!(scheduler.available(ExecutionClass::Finalization));
            }
        }
        assert!(scheduler.ownership_available());
        let ownership = require_some!(scheduler.reserve_ownership());
        assert!(!scheduler.ownership_available());
        assert!(scheduler.reserve_ownership().is_none());
        let first = require_some!(slots.first().copied().flatten());
        assert_eq!(
            scheduler.install(first, Admission::Device, false),
            Some(AdmissionStart::Admitted)
        );
        assert_eq!(
            scheduler.install(ownership, Admission::Device, false),
            Some(AdmissionStart::Admitted)
        );
        assert_eq!(scheduler.take_ready(), Some(ownership));
        assert!(scheduler.complete(ownership));
        assert_eq!(scheduler.take_ready(), Some(first));
        assert!(scheduler.complete(first));
        assert_eq!(scheduler.identity(first.index()), None);
        assert!(!scheduler.complete(first));
        assert!(!scheduler.release_intent(first));
        let reused = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert_eq!(reused.index(), first.index());
        assert_eq!(reused.generation(), first.generation() + 1);
        assert!(!scheduler.complete(first));
        assert_eq!(scheduler.identity(first.index()), Some(reused));
        scheduler.begin_drain();
        assert!(!scheduler.ownership_available());
        assert!(scheduler.reserve_ownership().is_none());
    }

    #[test]
    fn sparse_waits_keep_physical_indices_and_retire_the_last_lane() {
        let mut scheduler = initialized_scheduler();
        let ordinary = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        let paging = require_some!(scheduler.reserve(ExecutionClass::Paging));
        let terminal = require_some!(scheduler.reserve(ExecutionClass::Finalization));
        assert!(scheduler.complete(ordinary));
        assert!(scheduler.request_wait(terminal, WaitCondition::Barrier(Barrier::SnapshotDrain)));
        assert!(scheduler.request_wait(paging, WaitCondition::SnapshotOpen));
        assert_eq!(scheduler.snapshot_waiter(), Some(terminal.index()));
        assert_eq!(scheduler.drain_cancel_mask(), 1_u64 << paging.index());
        let mut granted = 0;
        for index in scheduler.waiting_indices() {
            let identity = require_some!(scheduler.grant_wait(index));
            assert!(scheduler.complete(identity));
            granted += 1;
        }
        assert_eq!(granted, 2);
        assert!(!scheduler.has_active());
        assert_eq!(scheduler.snapshot_waiter(), None);
        assert!(scheduler.available(ExecutionClass::Finalization));
    }

    /// Verifies conflict-aware FIFO intent admission without head-of-line blocking.
    #[test]
    fn conflicting_intents_are_fifo_while_disjoint_intents_progress() {
        let mut scheduler = initialized_scheduler();
        let first = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        let second = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        let disjoint = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        let first_resources = require_some!(resources(&[MutationResource::VOLUME_METADATA]));
        let second_resources = require_some!(resources(&[MutationResource::VOLUME_METADATA]));
        let disjoint_resources = require_some!(resources(&[MutationResource::KEY_SET]));
        assert_eq!(
            scheduler.request_intent(second, IntentRequest::mutation(2, second_resources),),
            Some(super::IntentDisposition::Queued)
        );
        assert_eq!(
            scheduler.request_intent(first, IntentRequest::mutation(1, first_resources),),
            Some(super::IntentDisposition::Queued)
        );
        assert_eq!(
            scheduler.request_intent(disjoint, IntentRequest::mutation(3, disjoint_resources),),
            Some(super::IntentDisposition::Queued)
        );
        assert_eq!(
            scheduler.grant_next_intent(),
            Some((first, super::IntentGrant::Mutation(1)))
        );
        assert_eq!(
            scheduler.grant_next_intent(),
            Some((disjoint, super::IntentGrant::Mutation(3)))
        );
        assert_eq!(scheduler.grant_next_intent(), None);
    }

    #[test]
    fn a_blocked_earlier_intent_protects_its_entire_resource_set() {
        let mut scheduler = initialized_scheduler();
        let late = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        let early = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        let holder = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        let volume = MutationResource::VOLUME_METADATA;
        let keys = MutationResource::KEY_SET;
        for (id, ticket, scope) in [
            (late, 3, &[keys][..]),
            (early, 2, &[volume, keys][..]),
            (holder, 1, &[volume][..]),
        ] {
            let set = require_some!(resources(scope));
            assert_eq!(
                scheduler.request_intent(id, IntentRequest::mutation(ticket, set)),
                Some(super::IntentDisposition::Queued)
            );
        }
        assert_eq!(
            scheduler.grant_next_intent(),
            Some((holder, super::IntentGrant::Mutation(1)))
        );
        assert!(scheduler.grant_next_intent().is_none());
        assert!(scheduler.release_intent(holder));
        assert_eq!(
            scheduler.grant_next_intent(),
            Some((early, super::IntentGrant::Mutation(2)))
        );
        assert!(scheduler.grant_next_intent().is_none());
        assert!(scheduler.release_intent(early));
        assert_eq!(
            scheduler.grant_next_intent(),
            Some((late, super::IntentGrant::Mutation(3)))
        );
    }

    #[test]
    fn observation_timer_requires_released_mutation_authority() {
        let mut scheduler = initialized_scheduler();
        let slot = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert!(scheduler.begin_observation_timer(slot));
        assert!(scheduler.enter_retry(slot));
        let scope = require_some!(resources(&[MutationResource::VOLUME_METADATA]));
        assert_eq!(
            scheduler.request_intent(slot, IntentRequest::mutation(1, scope)),
            Some(super::IntentDisposition::Queued)
        );
        assert!(!scheduler.holds_mutation_resources(slot.index()));
        assert_eq!(
            scheduler.grant_next_intent(),
            Some((slot, super::IntentGrant::Mutation(1)))
        );
        assert!(scheduler.holds_mutation_resources(slot.index()));
        assert!(!scheduler.begin_observation_timer(slot));
        assert!(scheduler.release_intent(slot));
        assert!(!scheduler.holds_mutation_resources(slot.index()));
        assert!(scheduler.begin_observation_timer(slot));
        assert_eq!(
            scheduler.request_cancel(slot.index()),
            super::CancelDisposition::AwaitRetry
        );
        assert!(scheduler.enter_retry(slot));
        assert!(scheduler.complete(slot));
        assert!(!scheduler.enter_retry(slot));
    }

    /// Verifies native suspension lets conflicting paging finish before intent reacquisition.
    #[test]
    fn passive_work_releases_intent_until_conflicting_paging_completes() {
        let mut scheduler = initialized_scheduler();
        let preparation = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        let paging = require_some!(scheduler.reserve(ExecutionClass::Paging));
        let preparation_resources = require_some!(resources(&[MutationResource::VOLUME_METADATA]));
        let paging_resources = require_some!(resources(&[MutationResource::VOLUME_METADATA]));
        assert_eq!(
            scheduler.request_intent(
                preparation,
                IntentRequest::mutation(1, preparation_resources),
            ),
            Some(super::IntentDisposition::Queued)
        );
        assert_eq!(
            scheduler.request_intent(paging, IntentRequest::mutation(2, paging_resources)),
            Some(super::IntentDisposition::Queued)
        );
        assert_eq!(
            scheduler.grant_next_intent(),
            Some((preparation, super::IntentGrant::Mutation(1)))
        );
        assert_eq!(scheduler.grant_next_intent(), None);
        assert!(scheduler.set_phase(preparation, Phase::Passive));
        assert_eq!(
            scheduler.grant_next_intent(),
            Some((paging, super::IntentGrant::Mutation(2)))
        );
        assert_eq!(
            scheduler.enter_phase(preparation.index(), |phase| matches!(phase, Phase::Passive)),
            Some(preparation)
        );
        let fresh_resources = require_some!(resources(&[MutationResource::VOLUME_METADATA]));
        assert_eq!(
            scheduler.request_intent(preparation, IntentRequest::mutation(1, fresh_resources)),
            Some(super::IntentDisposition::Queued)
        );
        assert_eq!(scheduler.grant_next_intent(), None);
        assert!(scheduler.release_intent(paging));
        assert!(scheduler.complete(paging));
        assert_eq!(
            scheduler.grant_next_intent(),
            Some((preparation, super::IntentGrant::Mutation(1)))
        );
    }

    /// The journal writer never competes with requests and outlives closed admission.
    #[test]
    fn journal_writer_runs_first_while_every_request_slot_is_taken() {
        let mut scheduler = initialized_scheduler();
        for class in [
            ExecutionClass::Ordinary,
            ExecutionClass::Writeback,
            ExecutionClass::Paging,
            ExecutionClass::Release,
            ExecutionClass::Verification,
            ExecutionClass::Finalization,
        ] {
            while let Some(slot) = scheduler.reserve(class) {
                assert!(scheduler.set_phase(slot, Phase::Ready));
            }
        }
        scheduler.begin_drain();
        assert!(scheduler.journal_idle());
        let journal = require_some!(scheduler.reserve_journal());
        assert!(!scheduler.journal_idle());
        assert_eq!(scheduler.reserve_journal(), None);
        assert!(scheduler.set_phase(journal, Phase::Ready));
        assert_eq!(scheduler.take_ready(), Some(journal));
        assert_eq!(
            scheduler.request_cancel(journal.index()),
            CancelDisposition::Ignored
        );
        assert!(scheduler.complete(journal));
        assert!(scheduler.journal_idle());
    }

    #[test]
    fn oplock_return_restores_actor_ownership_before_ready_delivery() {
        let mut scheduler = initialized_scheduler();
        let mut previous = None;
        for cancelled in [false, true] {
            let identity = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
            assert!(!scheduler.cancellation_is_pending(identity.index(), false));
            assert!(scheduler.set_phase(identity, Phase::Oplock));
            if let Some(stale) = previous {
                assert!(!scheduler.reclaim_oplock(stale));
            }
            if cancelled {
                assert_eq!(
                    scheduler.request_cancel(identity.index()),
                    CancelDisposition::CancelOplock
                );
            }
            assert!(scheduler.reclaim_oplock(identity));
            assert!(!scheduler.reclaim_oplock(identity));
            assert_eq!(
                scheduler.cancellation_is_pending(identity.index(), false),
                cancelled
            );
            assert!(scheduler.set_phase(identity, Phase::Ready));
            assert_eq!(scheduler.take_ready(), Some(identity));
            assert!(scheduler.complete(identity));
            previous = Some(identity);
        }
    }

    /// Verifies cancellation behavior at every suspending scheduler phase.
    #[test]
    #[expect(
        unsafe_code,
        reason = "the core crate exposes no epoch constructor, so the test builds an opaque epoch sequence from its documented zero value"
    )]
    fn cancellation_covers_wait_retry_registering_and_lower_phases() {
        let mut scheduler = initialized_scheduler();
        for (phase, expected) in [
            (Phase::Ready, CancelDisposition::ResumeOperation),
            (Phase::HandleTurn, CancelDisposition::ResumeOperation),
            (Phase::Retry, CancelDisposition::AwaitRetry),
            (Phase::Registering, CancelDisposition::AwaitRegistration),
            (Phase::Lower, CancelDisposition::CancelLower),
            (Phase::Passive, CancelDisposition::Ignored),
            (Phase::Oplock, CancelDisposition::CancelOplock),
        ] {
            let slot = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
            assert!(scheduler.set_phase(slot, phase));
            assert_eq!(scheduler.request_cancel(slot.index()), expected);
            if expected == CancelDisposition::AwaitRegistration {
                let registered = require_some!(scheduler.enter_phase(slot.index(), |current| {
                    matches!(current, Phase::Registering)
                }));
                assert!(scheduler.set_phase(registered, Phase::Lower));
                assert_eq!(
                    scheduler.request_cancel(slot.index()),
                    CancelDisposition::CancelLower
                );
            }
            let live = require_some!(scheduler.identity(slot.index()));
            assert!(scheduler.release_intent(live));
            let _entered_phase: Option<SlotId> = scheduler.enter_phase(slot.index(), |_| true);
            let identity = require_some!(scheduler.identity(slot.index()));
            assert!(scheduler.complete(identity));
        }

        let intent = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        let intent_resources = require_some!(resources(&[MutationResource::VOLUME_METADATA]));
        assert_eq!(
            scheduler.request_intent(intent, IntentRequest::mutation(9, intent_resources),),
            Some(super::IntentDisposition::Queued)
        );
        assert_eq!(
            scheduler.request_cancel(intent.index()),
            CancelDisposition::ResumeOperation
        );
        let intent = require_some!(scheduler.take_ready());
        assert!(scheduler.complete(intent));

        for condition in [
            WaitCondition::Barrier(Barrier::Journal(JournalGoal::Committed(unsafe {
                // SAFETY: EpochSequence is an opaque u64 sequence whose documented initial
                // value is zero; this local fixture never crosses the scheduler boundary.
                core::mem::MaybeUninit::zeroed().assume_init()
            }))),
            WaitCondition::Barrier(Barrier::CheckpointDrain),
        ] {
            let waiting = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
            assert!(scheduler.request_wait(waiting, condition));
            assert_eq!(
                scheduler.request_cancel(waiting.index()),
                CancelDisposition::ResumeOperation
            );
            let waiting = require_some!(scheduler.take_ready());
            assert!(scheduler.complete(waiting));
        }
    }

    #[test]
    fn oplock_wait_retains_future_cancellation_after_empty_poll() {
        let mut scheduler = initialized_scheduler();
        let slot = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert!(!scheduler.cancellation_is_pending(slot.index(), false));
        assert!(scheduler.set_phase(slot, Phase::Oplock));
        assert_eq!(
            scheduler.request_cancel(slot.index()),
            CancelDisposition::CancelOplock
        );
    }

    #[test]
    fn closing_wait_revokes_cancellation_before_durability_drain() {
        let mut scheduler = initialized_scheduler();
        let slot = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert_eq!(
            scheduler.install(slot, Admission::Device, false),
            Some(AdmissionStart::Admitted)
        );
        assert_eq!(scheduler.take_ready(), Some(slot));
        assert_eq!(
            scheduler.request_cancel(slot.index()),
            CancelDisposition::AwaitRegistration
        );
        let condition = WaitCondition::Barrier(Barrier::CheckpointDrain);
        assert!(scheduler.request_closing_wait(slot, condition));
        assert_eq!(scheduler.wait_condition(slot.index()), Some(condition));
        assert!(!scheduler.cancellation_is_pending(slot.index(), true));
        assert_eq!(
            scheduler.request_cancel(slot.index()),
            CancelDisposition::Ignored
        );
    }

    #[test]
    fn snapshot_yields_to_oplock_writeback_in_either_arrival_order() {
        for snapshot_first in [false, true] {
            let mut scheduler = initialized_scheduler();
            let snapshot = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
            let opening = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
            if snapshot_first {
                assert!(
                    scheduler
                        .request_wait(snapshot, WaitCondition::Barrier(Barrier::SnapshotDrain))
                );
                assert_eq!(scheduler.snapshot_waiter(), Some(snapshot.index()));
                assert_eq!(scheduler.snapshot_ready(false, true), Ok(false));
            }
            assert!(scheduler.set_phase(opening, Phase::Oplock));
            if !snapshot_first {
                assert!(
                    scheduler
                        .request_wait(snapshot, WaitCondition::Barrier(Barrier::SnapshotDrain))
                );
            }
            assert_eq!(
                scheduler.snapshot_ready(false, true),
                Err(super::DriverError::DeviceBusy)
            );
            assert_eq!(scheduler.grant_wait(snapshot.index()), Some(snapshot));
            assert!(scheduler.complete(snapshot));
            assert_eq!(scheduler.snapshot_waiter(), None);
            assert!(scheduler.reclaim_oplock(opening));
            assert_eq!(scheduler.snapshot_ready(false, true), Ok(false));
            assert!(scheduler.complete(opening));
            assert_eq!(scheduler.snapshot_ready(true, false), Ok(true));
        }
    }

    #[test]
    fn failed_close_can_join_ownership_after_retirement_starts() {
        let mut scheduler = initialized_scheduler();
        let close = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert!(
            scheduler.request_closing_wait(close, WaitCondition::Barrier(Barrier::CheckpointDrain))
        );
        assert_eq!(scheduler.grant_wait(close.index()), Some(close));
        assert!(scheduler.set_phase(close, Phase::Lower));
        let renewal = require_some!(scheduler.reserve_ownership());
        scheduler.begin_drain();
        assert!(scheduler.reclaim_phase(close, |phase| matches!(phase, Phase::Lower)));
        assert!(
            scheduler.request_closing_wait(close, WaitCondition::Barrier(Barrier::SessionDrain))
        );
        assert_eq!(
            scheduler.request_cancel(close.index()),
            CancelDisposition::Ignored
        );
        assert!(!scheduler.ownership_idle());
        assert!(scheduler.complete(renewal));
        assert!(scheduler.ownership_idle());
        assert!(!scheduler.ownership_available());
        assert_eq!(scheduler.grant_wait(close.index()), Some(close));
        assert!(scheduler.complete(close));
        assert!(!scheduler.has_active());
    }

    /// Cancellation resumes a queued or granted mutation, which then returns its intent.
    #[test]
    fn cancellation_before_effects_releases_the_intent() {
        let mut scheduler = initialized_scheduler();
        for granted in [false, true] {
            let waiter = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
            let scope = require_some!(resources(&[MutationResource::VOLUME_METADATA]));
            assert_eq!(
                scheduler.request_intent(waiter, IntentRequest::mutation(2, scope)),
                Some(super::IntentDisposition::Queued)
            );
            if granted {
                assert_eq!(
                    scheduler.grant_next_intent(),
                    Some((waiter, super::IntentGrant::Mutation(2)))
                );
                assert!(
                    scheduler
                        .request_wait(waiter, WaitCondition::Barrier(Barrier::CheckpointDrain))
                );
            }
            assert_eq!(
                scheduler.request_cancel(waiter.index()),
                CancelDisposition::ResumeOperation
            );
            assert_eq!(scheduler.take_ready(), Some(waiter));
            assert_eq!(scheduler.holds_intent(waiter, 2), granted);
            assert!(!scheduler.holds_intent(waiter, 1));
            assert!(scheduler.release_intent(waiter));
            assert!(!scheduler.holds_intent(waiter, 2));
            assert!(scheduler.complete(waiter));
        }
    }

    /// Verifies drain cancellation selects interruptible work and preserves terminal work.
    #[test]
    fn drain_rejects_admission_and_selects_interruptible_work() {
        let mut scheduler = initialized_scheduler();
        let slot = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        let lower = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert!(scheduler.set_phase(lower, Phase::Lower));
        let terminal = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        let handle = HandleId::from_address(17);
        assert_eq!(
            scheduler.install(
                slot,
                Admission::Handle {
                    handle,
                    lane: HandleOperationLane::Ordinary,
                },
                false,
            ),
            Some(AdmissionStart::Admitted)
        );
        assert_eq!(
            scheduler.install(
                terminal,
                Admission::Handle {
                    handle: HandleId::from_address(23),
                    lane: HandleOperationLane::Finalize {
                        kind: FinalizationRequest::Cleanup,
                        share: None
                    },
                },
                false,
            ),
            Some(AdmissionStart::Admitted)
        );
        scheduler.begin_drain();
        assert!(scheduler.reserve(ExecutionClass::Ordinary).is_none());
        assert!(scheduler.reserve(ExecutionClass::Paging).is_none());
        let finalization = require_some!(scheduler.reserve(ExecutionClass::Finalization));
        assert_eq!(
            scheduler.install(finalization, Admission::Device, true),
            Some(AdmissionStart::Admitted)
        );
        assert!(!scheduler.cancellation_is_pending(finalization.index(), true));
        assert_eq!(
            scheduler.drain_cancel_mask(),
            (1_u64 << slot.index()) | (1_u64 << lower.index())
        );
        assert_eq!(
            scheduler.request_cancel(slot.index()),
            CancelDisposition::ResumeOperation
        );
        assert_eq!(
            scheduler.request_cancel(lower.index()),
            CancelDisposition::CancelLower
        );
        assert_eq!(scheduler.drain_cancel_mask(), 0);
        let actor = require_some!(scheduler.take_ready());
        assert!(scheduler.complete(actor));
        let lower_actor = require_some!(
            scheduler.enter_phase(lower.index(), |phase| matches!(phase, Phase::Lower))
        );
        assert!(scheduler.complete(lower_actor));
        let terminal_actor = require_some!(scheduler.take_ready());
        assert_eq!(terminal_actor, terminal);
        assert!(scheduler.complete(terminal_actor));
        let finalization_actor = require_some!(scheduler.take_ready());
        assert_eq!(finalization_actor, finalization);
        assert!(scheduler.complete(finalization_actor));
        assert!(!scheduler.has_active());
    }

    /// Verifies per-handle FIFO lanes, terminal barriers, and cleanup cancellation selection.
    #[test]
    fn handle_fifo_barrier_and_ordinary_cancel_mask_are_model_owned() {
        let mut scheduler = initialized_scheduler();
        let handle = HandleId::from_address(17);
        let other = HandleId::from_address(23);
        let first = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert_eq!(
            scheduler.install(
                first,
                Admission::Handle {
                    handle,
                    lane: HandleOperationLane::Ordinary,
                },
                false,
            ),
            Some(AdmissionStart::Admitted)
        );
        let cleanup = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert_eq!(
            scheduler.install(
                cleanup,
                Admission::Handle {
                    handle,
                    lane: HandleOperationLane::Finalize {
                        kind: FinalizationRequest::Cleanup,
                        share: None
                    },
                },
                false,
            ),
            Some(AdmissionStart::HandleTurn)
        );
        let independent = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert_eq!(
            scheduler.install(
                independent,
                Admission::Handle {
                    handle: other,
                    lane: HandleOperationLane::Flush,
                },
                false,
            ),
            Some(AdmissionStart::Admitted)
        );
        assert_eq!(
            scheduler.handle_cleanup_cancel_mask(cleanup.index(), handle),
            1_u64 << first.index()
        );
        assert_eq!(
            scheduler.request_cancel(first.index()),
            CancelDisposition::ResumeOperation
        );
        let first_actor = require_some!(scheduler.take_ready());
        assert_eq!(first_actor, first);
        assert!(scheduler.cancellation_is_pending(first.index(), false));
        assert_eq!(scheduler.grant_handle_turn(cleanup.index()), None);
        assert!(scheduler.complete(first_actor));
        assert_eq!(scheduler.ready_handle_turns(), 1_u64 << cleanup.index());
        let cleanup_actor = require_some!(scheduler.grant_handle_turn(cleanup.index()));
        assert_eq!(cleanup_actor, cleanup);
        assert!(scheduler.complete(cleanup_actor));
    }

    #[test]
    fn releases_progress_while_an_oplock_wait_holds_the_handle() {
        let mut scheduler = initialized_scheduler();
        let first_handle = HandleId::from_address(1);
        let oplock_owner = HandleId::from_address(2);
        let rename = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert_eq!(
            scheduler.install(
                rename,
                Admission::Handle {
                    handle: first_handle,
                    lane: HandleOperationLane::Ordinary,
                },
                false
            ),
            Some(AdmissionStart::Admitted)
        );
        assert_eq!(scheduler.take_ready(), Some(rename));
        assert!(scheduler.set_phase(rename, Phase::Oplock));

        let unlock = require_some!(scheduler.reserve(ExecutionClass::Release));
        assert_eq!(
            scheduler.install(
                unlock,
                Admission::Handle {
                    handle: first_handle,
                    lane: HandleOperationLane::Release,
                },
                false
            ),
            Some(AdmissionStart::Admitted)
        );
        assert_eq!(scheduler.take_ready(), Some(unlock));
        assert!(scheduler.complete(unlock));

        let acknowledgment = require_some!(scheduler.reserve(ExecutionClass::Release));
        assert_eq!(
            scheduler.install(
                acknowledgment,
                Admission::Handle {
                    handle: oplock_owner,
                    lane: HandleOperationLane::Release,
                },
                false
            ),
            Some(AdmissionStart::Admitted)
        );
        assert_eq!(scheduler.take_ready(), Some(acknowledgment));
        assert!(scheduler.complete(acknowledgment));
        assert!(scheduler.reclaim_oplock(rename));
        assert!(scheduler.complete(rename));
        assert!(!scheduler.has_active());
    }

    #[test]
    fn dismount_cleanup_releases_finalization_while_native_section_close_is_in_flight() {
        let mut scheduler = initialized_scheduler();
        let issuer = HandleId::from_address(1);
        let victim = HandleId::from_address(2);
        let upper = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert_eq!(
            scheduler.install(
                upper,
                Admission::Handle {
                    handle: issuer,
                    lane: HandleOperationLane::Ordinary,
                },
                false
            ),
            Some(AdmissionStart::Admitted)
        );
        assert_eq!(scheduler.take_ready(), Some(upper));
        assert!(scheduler.set_phase(upper, Phase::Retry));
        let worker = require_some!(scheduler.reserve_retained_dismount_worker());
        assert_eq!(
            scheduler.install(worker, Admission::Device, false),
            Some(AdmissionStart::Admitted)
        );
        assert_eq!(scheduler.take_ready(), Some(worker));
        assert!(scheduler.set_phase(worker, Phase::Passive));
        let cleanup = require_some!(scheduler.reserve(ExecutionClass::Finalization));
        assert_eq!(
            scheduler.install(
                cleanup,
                Admission::Handle {
                    handle: issuer,
                    lane: HandleOperationLane::Finalize {
                        kind: FinalizationRequest::Cleanup,
                        share: None
                    },
                },
                false
            ),
            Some(AdmissionStart::HandleTurn)
        );
        assert_eq!(
            scheduler.handle_cleanup_cancel_mask(cleanup.index(), issuer),
            1_u64 << upper.index()
        );
        assert_eq!(
            scheduler.request_cancel(upper.index()),
            CancelDisposition::AwaitRetry
        );
        assert!(scheduler.enter_retry(upper));
        assert!(scheduler.complete(upper));
        assert_eq!(scheduler.grant_handle_turn(cleanup.index()), Some(cleanup));
        assert!(scheduler.complete(cleanup));
        // MM is allowed to join the backing FILE_OBJECT's final Close synchronously.
        let close = require_some!(scheduler.reserve(ExecutionClass::Finalization));
        assert_eq!(
            scheduler.install(
                close,
                Admission::Handle {
                    handle: victim,
                    lane: HandleOperationLane::Finalize {
                        kind: FinalizationRequest::Close,
                        share: None
                    },
                },
                false
            ),
            Some(AdmissionStart::Admitted)
        );
        assert_eq!(scheduler.take_ready(), Some(close));
        assert!(scheduler.complete(close));
        assert_eq!(
            scheduler.enter_phase(worker.index(), |phase| matches!(phase, Phase::Passive)),
            Some(worker)
        );
        assert!(scheduler.complete(worker));
        assert!(!scheduler.has_active());
    }

    /// A slow release delays only the handles of its own stream, whose deletion it can still
    /// hand over. Close of a cleaned handle removes no share and never waits for another handle.
    #[test]
    fn share_removals_are_serial_per_stream_and_parallel_across_streams() {
        let mut scheduler = initialized_scheduler();
        let mut finalize = |handle, kind, share: Option<usize>| {
            let slot = scheduler.reserve(ExecutionClass::Finalization)?;
            let admission = Admission::Handle {
                handle: HandleId::from_address(handle),
                lane: HandleOperationLane::Finalize {
                    kind,
                    share: share.map(StreamId::from_address),
                },
            };
            Some((slot, scheduler.install(slot, admission, false)?))
        };
        let (first, start) = require_some!(finalize(1, FinalizationRequest::Cleanup, Some(100)));
        assert_eq!(start, AdmissionStart::Admitted);
        let (same, start) = require_some!(finalize(2, FinalizationRequest::Cleanup, Some(100)));
        assert_eq!(start, AdmissionStart::HandleTurn);
        let (_, start) = require_some!(finalize(3, FinalizationRequest::Cleanup, Some(200)));
        assert_eq!(start, AdmissionStart::Admitted);
        let (_, start) = require_some!(finalize(4, FinalizationRequest::Close, None));
        assert_eq!(start, AdmissionStart::Admitted);

        // The first handle's deletion runs in its slot after the release, until it publishes.
        assert_eq!(scheduler.take_ready(), Some(first));
        assert!(scheduler.set_phase(first, Phase::Passive));
        assert_eq!(scheduler.ready_handle_turns(), 0);
        assert!(scheduler.release_handle_lane(first));
        assert_eq!(scheduler.ready_handle_turns(), 1_u64 << same.index());
    }

    #[test]
    fn terminal_handle_admission_drains_ordered_work_and_releases() {
        for kind in [FinalizationRequest::Cleanup, FinalizationRequest::Close] {
            let lane = HandleOperationLane::Finalize { kind, share: None };
            let mut scheduler = initialized_scheduler();
            let handle = HandleId::from_address(1);
            let release = require_some!(scheduler.reserve(ExecutionClass::Release));
            assert_eq!(
                scheduler.install(
                    release,
                    Admission::Handle {
                        handle,
                        lane: HandleOperationLane::Release,
                    },
                    false
                ),
                Some(AdmissionStart::Admitted)
            );
            assert_eq!(scheduler.take_ready(), Some(release));
            assert!(scheduler.set_phase(release, Phase::Retry));
            let ordinary = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
            assert_eq!(
                scheduler.install(
                    ordinary,
                    Admission::Handle {
                        handle,
                        lane: HandleOperationLane::Ordinary,
                    },
                    false
                ),
                Some(AdmissionStart::Admitted)
            );
            assert_eq!(scheduler.take_ready(), Some(ordinary));
            assert!(scheduler.set_phase(ordinary, Phase::Lower));
            let terminal = require_some!(scheduler.reserve(ExecutionClass::Finalization));
            assert_eq!(
                scheduler.install(terminal, Admission::Handle { handle, lane }, false),
                Some(AdmissionStart::HandleTurn)
            );
            assert_eq!(
                scheduler.handle_cleanup_cancel_mask(terminal.index(), handle),
                (1_u64 << ordinary.index()) | (1_u64 << release.index())
            );
            assert_eq!(scheduler.grant_handle_turn(terminal.index()), None);
            assert_eq!(
                scheduler.enter_phase(ordinary.index(), |phase| matches!(phase, Phase::Lower)),
                Some(ordinary)
            );
            assert!(scheduler.complete(ordinary));
            assert_eq!(scheduler.ready_handle_turns(), 0);

            let reused = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
            assert_eq!(reused.index(), ordinary.index());
            assert_eq!(
                scheduler.install(reused, Admission::Device, false),
                Some(AdmissionStart::Admitted)
            );
            assert_eq!(scheduler.take_ready(), Some(reused));
            assert!(scheduler.set_phase(reused, Phase::Lower));
            assert!(scheduler.enter_retry(release));
            assert!(scheduler.complete(release));
            assert_eq!(scheduler.ready_handle_turns(), 1_u64 << terminal.index());
            assert_eq!(
                scheduler.grant_handle_turn(terminal.index()),
                Some(terminal)
            );
            assert!(scheduler.complete(terminal));
            assert_eq!(
                scheduler.enter_phase(reused.index(), |phase| matches!(phase, Phase::Lower)),
                Some(reused)
            );
            assert!(scheduler.complete(reused));
            assert!(!scheduler.has_active());
        }
    }

    #[test]
    fn cancelled_handle_wait_preserves_other_dependencies() {
        let mut scheduler = initialized_scheduler();
        let admission = Admission::Handle {
            handle: HandleId::from_address(1),
            lane: HandleOperationLane::Ordinary,
        };
        let first = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert_eq!(
            scheduler.install(first, admission, false),
            Some(AdmissionStart::Admitted)
        );
        assert_eq!(scheduler.take_ready(), Some(first));
        assert!(scheduler.set_phase(first, Phase::Lower));
        let cancelled = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert_eq!(
            scheduler.install(cancelled, admission, false),
            Some(AdmissionStart::HandleTurn)
        );
        let last = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert_eq!(
            scheduler.install(last, admission, false),
            Some(AdmissionStart::HandleTurn)
        );
        assert_eq!(
            scheduler.request_cancel(cancelled.index()),
            CancelDisposition::ResumeOperation
        );
        assert_eq!(scheduler.take_ready(), Some(cancelled));
        assert!(scheduler.complete(cancelled));
        assert_eq!(scheduler.ready_handle_turns(), 0);

        assert!(scheduler.release_handle_lane(first));
        assert_eq!(scheduler.ready_handle_turns(), 1_u64 << last.index());
        assert_eq!(scheduler.grant_handle_turn(last.index()), Some(last));
        assert!(scheduler.complete(last));
        assert_eq!(
            scheduler.enter_phase(first.index(), |phase| matches!(phase, Phase::Lower)),
            Some(first)
        );
        assert!(scheduler.complete(first));
        assert!(!scheduler.has_active());
    }

    /// Verifies retry events cannot target a recycled slot generation.
    #[test]
    fn retry_generation_and_effect_cancellation_are_stale_safe() {
        let mut scheduler = initialized_scheduler();
        let first = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert!(!scheduler.consume_cancel_before_effect(first.index(), false));
        assert!(scheduler.set_phase(first, Phase::Retry));
        assert!(scheduler.enter_retry(first));
        assert!(scheduler.complete(first));
        let reused = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert_eq!(reused.index(), first.index());
        assert!(!scheduler.enter_retry(SlotId::from_parts(first.index(), first.generation())));
        assert!(scheduler.set_phase(reused, Phase::Retry));
        assert!(scheduler.enter_retry(reused));
        assert!(scheduler.set_phase(reused, Phase::Passive));
        assert!(!scheduler.reclaim_phase(first, |phase| matches!(phase, Phase::Passive)));
        assert!(scheduler.reclaim_phase(reused, |phase| matches!(phase, Phase::Passive)));
        assert!(scheduler.complete(reused));
    }

    /// Verifies lower completion and cancellation converge in either arrival order.
    #[test]
    fn cancel_and_lower_completion_orders_converge_without_stale_reuse() {
        let mut scheduler = initialized_scheduler();
        let cancel_first = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert!(scheduler.set_phase(cancel_first, Phase::Lower));
        assert_eq!(
            scheduler.request_cancel(cancel_first.index()),
            CancelDisposition::CancelLower
        );
        let completed = require_some!(
            scheduler.enter_phase(cancel_first.index(), |phase| matches!(phase, Phase::Lower))
        );
        assert!(scheduler.complete(completed));

        let completion_first = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert!(scheduler.set_phase(completion_first, Phase::Lower));
        let completed = require_some!(scheduler.enter_phase(completion_first.index(), |phase| {
            matches!(phase, Phase::Lower)
        }));
        assert!(scheduler.complete(completed));
        assert_eq!(
            scheduler.request_cancel(completion_first.index()),
            CancelDisposition::Ignored
        );
    }

    /// An intent stays with its mutation through data writes and media verification, and device
    /// operations own none.
    #[test]
    fn data_writes_keep_the_exact_intent_until_acceptance() {
        let mut scheduler = initialized_scheduler();
        let cancelled = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert!(scheduler.consume_cancel_before_effect(cancelled.index(), true));
        assert!(scheduler.complete(cancelled));
        let mutation = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        let mutation_resources = require_some!(resources(&[MutationResource::VOLUME_METADATA]));
        assert_eq!(
            scheduler.request_intent(mutation, IntentRequest::mutation(7, mutation_resources),),
            Some(super::IntentDisposition::Queued)
        );
        assert_eq!(
            scheduler.grant_next_intent(),
            Some((mutation, super::IntentGrant::Mutation(7)))
        );
        // The first data write consumes the cancellation boundary before media verification.
        assert!(!scheduler.consume_cancel_before_effect(mutation.index(), false));
        assert!(scheduler.set_phase(mutation, Phase::Verifying));
        assert_eq!(
            scheduler.request_cancel(mutation.index()),
            CancelDisposition::Ignored
        );
        assert_eq!(
            scheduler.enter_phase(mutation.index(), |phase| matches!(phase, Phase::Verifying)),
            Some(mutation)
        );
        assert!(scheduler.holds_intent(mutation, 7));
        assert!(!scheduler.holds_intent(mutation, 8));
        assert!(!scheduler.complete(mutation));
        assert!(scheduler.release_intent(mutation));
        assert!(scheduler.complete(mutation));

        let device = require_some!(scheduler.reserve(ExecutionClass::Ordinary));
        assert_eq!(
            scheduler.install(device, Admission::Device, false),
            Some(AdmissionStart::Admitted)
        );
        let device = require_some!(scheduler.take_ready());
        assert!(scheduler.consume_device_preflight(device));
        assert_eq!(
            scheduler.install(device, Admission::Device, false),
            Some(AdmissionStart::Admitted)
        );
    }
}
