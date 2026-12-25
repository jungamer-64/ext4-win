//! Bounded completion-driven filesystem operation reactor.

mod cancellation;
mod finalization_queue;
use finalization_queue::FinalizationQueue;
mod inbox;
mod lifecycle;
#[cfg(not(test))]
use inbox::CompletionInbox;
mod lower_io;
mod media_verification;
mod passive_work;
mod pending_irps;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::{cancel_before_native_work, with_mounted_host_actor};
mod timers;
mod transfer_group;
mod wake;
pub(crate) use wake::ReactorWake;

use cancellation::publish_cancel;
#[cfg(not(test))]
use lifecycle::ExpandedReactorStack;
#[cfg(not(test))]
use lower_io::PublishedReactorLower;
#[cfg(not(test))]
pub(crate) use lower_io::ScheduledStorageOperation;
use lower_io::{EffectCancellation, StorageSubmission};
#[cfg(not(test))]
pub(super) use media_verification::MediaVerification;
#[cfg(test)]
use media_verification::verification_completion_result;
#[cfg(not(test))]
pub(super) use passive_work::PassiveContinuation;
use pending_irps::PendingFifos;
#[cfg(test)]
use pending_irps::initialize_list_head;
#[cfg(test)]
use pending_irps::retire_pending;
#[cfg(not(test))]
use pending_irps::{insert_tail_list, list_is_empty, remove_head_list};
#[cfg(not(test))]
use pending_irps::{irp_from_list_entry, irp_list_entry};
use timers::ActorTimerState;
use timers::TimerDelay;
use timers::{ActorTimerEnvelope, ActorTimerPurpose, OperationTimerEnvelope};

use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::fmt;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use ext4_core::StorageRequest;
use wdk_sys::{LIST_ENTRY, NTSTATUS, PIRP, PLIST_ENTRY};
#[cfg(not(test))]
use wdk_sys::{PVOID, STATUS_SUCCESS};

#[cfg(not(test))]
use crate::kernel::ffi;
use crate::kernel::{
    fatal::KernelWideInconsistency,
    operational_trace::OperationalTrace,
    status::{DriverError, DriverResult},
    volume_verify::VerificationDevice,
};
use crate::state::{KernelDevice, KernelFileObject, MountedVolumeAccess, MountedVolumeBinding};
#[cfg(not(test))]
use crate::state::{MountedVolumeDevice, VolumeRetirement};

#[cfg(not(test))]
use super::lower::{LowerCompletionEnvelope, LowerCompletionRoute, PublishedLowerRequest};
use super::oplock::{OplockCheck, OplockContinuation};
#[cfg(not(test))]
use super::oplock::{OplockEnvelope, OplockSubmission, PublishedOplockRequest};
#[cfg(not(test))]
use super::passive::PassiveWorkEnvelope;
use super::scheduler::{
    Admission as SchedulerAdmission, AdmissionStart, CancelDisposition, HandleId, IntentDisposition,
};
pub(crate) use super::scheduler::{
    Barrier, HandleOperationLane, IntentRequest, MAX_OPERATIONS, WaitCondition,
};
use super::scheduler::{ExecutionClass, Phase, Scheduler, SlotId};
use super::{CancelDestination, CancelTarget, PendingInbox};
use super::{
    CancelEnvelope, DispatchMajor, KernelIrp, OwnedIrp, PendingIrp, ReceivedIrp,
    lower::CompletionRundown,
};
use crate::kernel::storage::{
    DeviceControlCommand, DeviceControlCompletion, MountedStorageRoute, StorageCommand,
    StorageFailureClass, StorageRetryDelay, failed_unsubmitted_request,
};
#[cfg(not(test))]
use crate::kernel::storage::{
    RetryingStorageCommand, StorageCommandStep, StorageRetryDecision, StorageRetryPolicy,
    VerifyingStorageCommand,
};

/// Fails the host scenario at the first event or kernel handoff it cannot service.
/// # Panics
/// A host run cannot complete outstanding native requests or manufacture their callbacks.
#[cfg(test)]
#[track_caller]
#[expect(
    clippy::panic,
    clippy::disallowed_macros,
    reason = "abort only the host test with the attempted actor handoff before any native object would escape"
)]
fn unexpected_actor_action(action: fmt::Arguments<'_>) -> ! {
    panic!("{action}")
}

/// Operation representation moved through storage-command envelopes.
type SuspendedOperation = Box<dyn CompletionOperation>;

/// Scheduler identity retained independently from operation payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OperationAdmission {
    /// Device-wide request with no FILE_OBJECT serialization requirement.
    Device,
    /// Request bound to one stable FILE_OBJECT's ordering and lifecycle policy.
    Handle {
        /// Stable FILE_OBJECT identity retained until CLOSE consumes the lane.
        file_object: KernelFileObject,
        /// Typed lifecycle lane.
        lane: HandleOperationLane,
    },
}

impl OperationAdmission {
    /// Converts the WDK boundary identity into the pointer-free scheduler admission.
    fn scheduler_admission(self) -> SchedulerAdmission {
        match self {
            Self::Device => SchedulerAdmission::Device,
            Self::Handle { file_object, lane } => SchedulerAdmission::Handle {
                handle: HandleId::from_address(file_object.as_ptr().addr()),
                lane,
            },
        }
    }
}

/// Owned continuation paired with its allocation-free scheduler admission identity.
#[derive(Debug)]
pub(crate) struct AdmittedOperation {
    /// Consuming operation state machine.
    operation: Box<dyn CompletionOperation>,
    /// Independent handle/device lane identity.
    admission: OperationAdmission,
}

impl AdmittedOperation {
    /// Binds a successfully allocated operation to its scheduler lane.
    pub(crate) const fn new(
        operation: Box<dyn CompletionOperation>,
        admission: OperationAdmission,
    ) -> Self {
        Self {
            operation,
            admission,
        }
    }

    /// Separates operation ownership from its independent lane identity.
    fn into_parts(self) -> (Box<dyn CompletionOperation>, OperationAdmission) {
        (self.operation, self.admission)
    }
}

/// One concrete operation advanced only by a matching scheduler event.
///
/// Multiple request, mount, and checkpoint state machines implement this boundary. The boxed
/// receiver is an owned continuation, not a `Future`; the reactor never probes it for readiness.
pub(crate) trait CompletionOperation: fmt::Debug + Send + 'static {
    /// A phase that can issue further transfers while keeping its continuation sealed.
    fn parallel_transfers(&mut self) -> Option<&mut dyn ext4_core::TransferGroup> {
        None
    }

    /// Physical requests of a joined operation retain the original attribution.
    #[cfg(not(test))]
    fn transfer_parent(&self) -> Option<SlotId> {
        None
    }

    /// Only a parked ordinary mutation may extend an unissued checkpoint.
    fn append_candidate(&self) -> Option<&ext4_core::ReservedMutation> {
        None
    }

    /// Names the retained authority required at each physical submission, including retries.
    #[cfg(not(test))]
    fn storage_submission_source(&self) -> crate::state::StorageSubmissionSource {
        crate::state::StorageSubmissionSource::Filesystem
    }
    /// Consumes this operation and its one concrete event into exactly one scheduler action.
    fn advance(
        self: Box<Self>,
        event: CompletionEvent,
        target: &mut ReactorTarget,
    ) -> OperationTransition;

    /// Additional operation-owned expiration, including mount effects before a volume actor exists.
    #[cfg(not(test))]
    fn lower_deadline(&self) -> Option<ext4_core::MmpDeadline> {
        None
    }

    /// Records a terminal lower-storage classification before the matching completion event.
    fn record_storage_failure(&mut self, failure: StorageFailureClass, target: &mut ReactorTarget);
}

/// The reactor delivers scheduler grants and device query results only to
/// Windows operations. A storage continuation cannot consume either kind.
#[derive(Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code,
        reason = "the host harness omits the kernel timer, device-query callbacks and live scheduler grant producers"
    )
)]
pub(crate) enum DispatchEvent {
    /// A complete operation-owned monotonic delay elapsed.
    TimerElapsed,
    /// First admission into a scheduler lane.
    Admitted,
    /// One lower-storage transfer whose IRP and buffer are no longer used by the lower stack.
    StorageCompleted(ext4_core::StorageCompletion),
    /// Mount-time lower device-length query completed through its private IRP envelope.
    DeviceLengthCompleted(ext4_core::Result<ext4_core::DeviceLength>),
    /// Physical write availability queried independently of filesystem mount policy.
    DeviceWriteAccessCompleted(ext4_core::Result<ext4_core::DeviceWriteAccess>),
    /// Top-level cancellation observed by the active-operation lane.
    CancelRequested,
    /// The complete mutation resource set was acquired atomically.
    IntentGranted(ext4_core::MutationLease),
    /// The journal commit slot was granted.
    CommitGranted(ext4_core::CommitLease),
    /// The short durable-epoch visibility gate was granted.
    VisibilityGranted(ext4_core::VisibilityLease),
    /// The checkpoint slot was granted independently of visibility.
    CheckpointGranted(ext4_core::CheckpointLease),
}

impl DispatchEvent {
    /// Only an armed delay or a device operation can resume the mount state machine.
    pub(crate) fn into_mount(self) -> ext4_core::MountEvent {
        use ext4_core::MountEvent;
        match self {
            Self::TimerElapsed => MountEvent::TimerElapsed,
            Self::Admitted => MountEvent::Admitted,
            Self::StorageCompleted(completion) => MountEvent::StorageCompleted(completion),
            Self::CancelRequested => MountEvent::CancelRequested,
            _ => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
        }
    }

    /// Storage-only phases own no grant wait or device-control continuation.
    pub(crate) fn into_storage(self) -> ext4_core::StorageEvent {
        use ext4_core::StorageEvent;
        match self {
            Self::Admitted => StorageEvent::Admitted,
            Self::StorageCompleted(completion) => StorageEvent::StorageCompleted(completion),
            Self::CancelRequested => StorageEvent::CancelRequested,
            _ => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
        }
    }
}

/// Issued by the actor from the same predicate it evaluated for the suspended slot.
#[derive(Debug)]
pub(crate) struct BarrierPermit(Barrier);

impl BarrierPermit {
    /// Only a successful readiness check releases the predicate. A revoked volume must
    /// still wake the waiter even when other work has not drained.
    fn resolve(barrier: Barrier, readiness: DriverResult<bool>) -> Option<CompletionEvent> {
        match readiness {
            Ok(true) => Some(CompletionEvent::BarrierReleased(Self(barrier))),
            Ok(false) => None,
            Err(error) => Some(CompletionEvent::VolumeFailed(error)),
        }
    }

    /// Consuming the permit resumes only the matching operation phase.
    pub(crate) const fn into_barrier(self) -> Barrier {
        self.0
    }
}

/// Events owned by the Windows executor, including failures with native status semantics.
///
/// `VolumeFailed` reports a rejected grant or wait, including visibility and checkpoint
/// requests after commit. It does not stand in for the return of a submitted lower request.
#[derive(Debug)]
pub(crate) enum CompletionEvent {
    /// A reactor stimulus carrying its original consuming grant or lower completion.
    Dispatch(DispatchEvent),
    /// Terminal handle turn granted after the last predecessor released its lane.
    HandleDrained(super::FinalizationRequest),
    /// The mounted session satisfied the specific predicate requested by this operation.
    BarrierReleased(BarrierPermit),
    /// One PASSIVE_LEVEL native work item returned to the unique reactor owner.
    PassiveCompleted(crate::irp::PassiveWorkCompletion),
    /// Status returned by the lower snapshot hold. Deliver it even if cancellation raced it.
    SnapshotCompleted(wdk_sys::NTSTATUS),
    /// Returned discard owner; cancellation cannot hide physical progress.
    TrimCompleted {
        /// Unique physical request after all lower access ended.
        completion: ext4_core::TrimCompletion,
        /// Native or protocol failure status retained for the administrative response.
        status: wdk_sys::NTSTATUS,
    },
    /// The volume rejected a pending grant or a barrier could no longer be satisfied.
    VolumeFailed(DriverError),
}

impl CompletionEvent {
    /// Native completion must return its resources before cancellation can retire the request.
    fn prefer_cancellation(self, cancelled: bool) -> Self {
        match self {
            Self::HandleDrained(_)
            | Self::PassiveCompleted(_)
            | Self::TrimCompleted { .. }
            | Self::SnapshotCompleted(_) => self,
            _ if cancelled => Self::Dispatch(DispatchEvent::CancelRequested),
            _ => self,
        }
    }

    /// Extracts an event for an operation that never waits on native work or scheduler barriers.
    /// A native wait failure routed to such an operation is reactor state corruption.
    pub(crate) fn into_dispatch(self) -> DispatchEvent {
        match self {
            Self::Dispatch(event) => event,
            Self::HandleDrained(_)
            | Self::BarrierReleased(_)
            | Self::PassiveCompleted(_)
            | Self::VolumeFailed(_)
            | Self::TrimCompleted { .. }
            | Self::SnapshotCompleted(_) => {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            }
        }
    }

    /// Contentious grants remain pending; an independently revoked session becomes a concrete event.
    fn grant_wait<G>(
        grant: DriverResult<Option<G>>,
        granted: impl FnOnce(G) -> Self,
    ) -> Option<Self> {
        match grant {
            Ok(None) => None,
            Ok(Some(grant)) => Some(granted(grant)),
            Err(error) => Some(Self::VolumeFailed(error)),
        }
    }
}

/// Operation payload valid only for the file-system control device.
pub(crate) trait ControlDeviceOperation: fmt::Debug + Send + 'static {
    /// Consumes one control-device event without any mounted-volume authority.
    fn advance_control(
        self: Box<Self>,
        event: DispatchEvent,
        catalog: &mut crate::administration::MountDirectory<'_>,
    ) -> OperationTransition;

    /// Records a lower-storage failure owned by the control-device operation.
    fn record_control_storage_failure(&mut self, failure: StorageFailureClass);
}

/// Operation payload valid only for a mounted-volume device.
pub(crate) trait MountedVolumeOperation: fmt::Debug + Send + 'static {
    /// Ordered data and home writes and committed reads supply this capability.
    fn mounted_transfers(&mut self) -> Option<&mut dyn ext4_core::TransferGroup> {
        None
    }

    /// The intent-protected reservation for admission at the commit lane.
    fn append_reservation(&self) -> Option<&ext4_core::ReservedMutation> {
        None
    }

    /// Ext4 operations use session ownership; direct-volume operations retain their raw owner.
    #[cfg(not(test))]
    fn storage_submission_source(&self) -> crate::state::StorageSubmissionSource {
        crate::state::StorageSubmissionSource::Filesystem
    }
    /// Consumes one event inside the sole lifetime-bound mounted access scope.
    fn advance_mounted(
        self: Box<Self>,
        event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition;

    /// Physical ownership maintenance must still be current after acquiring the native gate.
    #[cfg(not(test))]
    fn mounted_lower_deadline(&self) -> Option<ext4_core::MmpDeadline> {
        None
    }

    /// Only operations that submit storage commands can receive this callback. They must
    /// account for the effect before their state machine receives the returned transfer.
    fn record_mounted_storage_failure(
        &mut self,
        _failure: StorageFailureClass,
        _access: &mut MountedVolumeAccess<'_>,
    ) {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    }
}

/// The reactor borrows the binding for exactly one callback. Suspended requests retain
/// their own leases and cannot carry this borrow into a worker or lower-device completion.
impl<T: MountedVolumeOperation> CompletionOperation for T {
    fn parallel_transfers(&mut self) -> Option<&mut dyn ext4_core::TransferGroup> {
        self.mounted_transfers()
    }

    fn append_candidate(&self) -> Option<&ext4_core::ReservedMutation> {
        self.append_reservation()
    }

    #[cfg(not(test))]
    fn storage_submission_source(&self) -> crate::state::StorageSubmissionSource {
        MountedVolumeOperation::storage_submission_source(self)
    }

    #[cfg(not(test))]
    fn lower_deadline(&self) -> Option<ext4_core::MmpDeadline> {
        self.mounted_lower_deadline()
    }

    fn advance(
        self: Box<Self>,
        event: CompletionEvent,
        target: &mut ReactorTarget,
    ) -> OperationTransition {
        target.with_mounted_access(|access| self.advance_mounted(event, access))
    }

    fn record_storage_failure(&mut self, failure: StorageFailureClass, target: &mut ReactorTarget) {
        target.with_mounted_access(|access| self.record_mounted_storage_failure(failure, access));
    }
}

/// Authority consumed by one allocation-free reactor publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PublicationAuthority {
    /// Mutation publication releases resource intents and the serialized commit grant.
    Mutation {
        /// FIFO mutation ticket whose grants are consumed.
        ticket: u64,
    },
    /// Checkpoint publication releases journal space but owns no resource intent.
    Checkpoint {
        /// Overlay epoch being retired.
        epoch: ext4_core::EpochSequence,
    },
}

/// Prebuilt publication that reuses its existing operation allocation.
pub(crate) trait PreparedPublication: CompletionOperation {
    /// Scheduler authority consumed by this publication.
    fn authority(&self) -> PublicationAuthority;

    /// Applies the allocation-free publication while revalidating revocable session authority.
    /// Successful mutation publication returns its acknowledgment and detached checkpoint owner.
    /// Rejection retains native cleanup and handle-lane ownership in the next transition; upper
    /// completion may be notified only after that transition finishes.
    fn publish(self: Box<Self>, access: &mut MountedVolumeAccess<'_>) -> PublicationOutcome;
}

/// Publication and acknowledgment remain distinct when media ownership can be revoked.
#[derive(Debug)]
pub(crate) enum PublicationOutcome {
    /// The prepared epoch and native projection were applied in this actor turn.
    Published {
        /// Same operation allocation, retaining any detached checkpoint work.
        operation: Box<dyn CompletionOperation>,
        /// Prepared upper acknowledgment, delivered after releasing the mounted borrow and lane.
        completion: Option<super::PreparedIrpCompletion>,
    },
    /// No epoch or native effect was published; mandatory cleanup owns the continuation.
    Rejected(OperationTransition),
}

/// One consuming action emitted by an event-driven operation.
#[derive(Debug)]
pub(crate) enum OperationTransition {
    /// Return one child to the parent that owns every transfer identity of the group.
    ReturnTransfer {
        /// Parent generation and the exact position in its transfer set.
        child: Box<transfer_group::TransferChild>,
        /// The lower result after any permitted zero-progress retries.
        completion: ext4_core::StorageCompletion,
    },
    /// Native preflight finished before any filesystem or handle admission; reuse sealed captures.
    ReadmitCaptured {
        /// Original completion authority and sealed captures retained across native preflight.
        owned: OwnedIrp,
    },
    /// A complete monotonic observation delay, retaining no intent or commit authority.
    WaitForTimer {
        /// Required elapsed seconds, independent of wall-clock changes.
        seconds: u32,
        /// Sole continuation; teardown observes timer cancellation or its queued DPC.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Ownership records have an explicit reconciliation protocol and forbid blind I/O retry.
    SubmitOwnershipLower {
        /// Referenced physical device route.
        devices: MountedStorageRoute,
        /// Direct uncached ownership transfer.
        request: StorageRequest,
        /// Completion owner retaining mount or mounted-volume lifetime.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Submit one non-retrying native control while its continuation retains admission authority.
    SubmitDeviceControl {
        /// Exact one-shot native control.
        query: crate::kernel::storage::DeviceControlKind,
        /// Driver-owned device whose image pins the completion callback.
        completion_owner: KernelDevice,
        /// Lower storage device being mounted.
        target: KernelDevice,
        /// Unique operation moved into the stable completion envelope.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Submit one separately reserved free-space discard without storage retry.
    SubmitTrim {
        /// Retained filesystem target and native geometry.
        devices: MountedStorageRoute,
        /// Unique physical request; its operation retains the matching release authority.
        request: ext4_core::TrimRequest,
        /// Sole consumer of physical completion, including cancellation and shutdown.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Build and submit one owned lower command.
    SubmitLower {
        /// Mounted devices selected by the operation's stable volume capability.
        devices: MountedStorageRoute,
        /// Owned core transfer token.
        request: StorageRequest,
        /// Operation moved by value into the lower completion envelope.
        suspended: Box<dyn CompletionOperation>,
    },
    /// New mount/recovery alone carries override through its core-owned effect protocol.
    SubmitMountLower {
        /// Devices retained by the kernel mount request.
        devices: MountedStorageRoute,
        /// Read or independently admitted recovery/session effect.
        request: StorageRequest,
        /// Sole new-mount protocol owner.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Submit only a raw read with verify override, without ordinary retry authority.
    SubmitVerificationRead {
        /// Stable mounted storage route retained by the original verify IRP.
        devices: MountedStorageRoute,
        /// Physical read from the fresh core verification transcript.
        request: StorageRequest,
        /// Sole consumer of raw completion and the mounted association acknowledgment.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Submit one close-durability command after the one-way `Closing` boundary.
    SubmitClosingLower {
        /// Mounted devices selected by the stable VCB lifetime owner.
        devices: MountedStorageRoute,
        /// Owned core clean-close transfer.
        request: StorageRequest,
        /// Close operation that must continue even when top-level cancellation is pending.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Execute one prepared native call outside the actor and requester threads.
    /// Mutation intents and commit authority cannot cross this boundary.
    SubmitPassiveWork {
        /// Fully captured native operation whose resource lease owns every referenced identity.
        work: crate::irp::PassiveWork,
        /// Operation moved by value into the work-item completion envelope.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Start blocking I/O Manager verification on a device-referenced thread.
    VerifyMedia {
        /// Referenced real device whose current medium needs verification.
        device: VerificationDevice,
        /// Original operation resumed after native verification returns.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Transfer one break-causing top-level IRP to the stream-owned FsRtl oplock package.
    CheckOplock {
        /// Stream lease and normalized FsRtl flags prepared before delegation.
        check: OplockCheck,
        /// Unique driver completion authority transferred only after envelope allocation.
        owned: OwnedIrp,
        /// Operation that can accept the IRP again only after FsRtl returns it.
        suspended: Box<dyn OplockContinuation>,
    },
    /// Atomically acquire a resolved mutation's full resource set.
    RequestIntent {
        /// Stable FIFO/resource request.
        request: IntentRequest,
        /// Operation resumed only by the resulting intent grant.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Wait for the serialized journal commit slot.
    RequestCommit {
        /// FIFO mutation ticket.
        ticket: u64,
        /// Operation resumed only by its commit grant.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Deliver one exact event to another operation in a later actor turn.
    ///
    /// A wrapper that finishes its own protocol hands the original operation back to the
    /// executor instead of advancing it inside its own frame. The event is delivered unchanged;
    /// a pending cancellation stays pending for the operation's next suspension.
    #[cfg(not(test))]
    DeliverEvent {
        /// Operation that owns this slot from now on.
        operation: Box<dyn CompletionOperation>,
        /// Event the operation would have received from the wrapped protocol.
        event: CompletionEvent,
    },
    /// Detach a single preflight worker from the issuing FILE_OBJECT's scheduler dependencies.
    StartRetainedDismount {
        /// Device-scoped work with its own cache leases, result receipt and session rundown.
        worker: Box<dyn CompletionOperation>,
        /// The still-cancellable, ordered FSCTL observes the worker's published result.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Yield actor admission while retaining the exact operation and cancellation authority.
    DeferOperation {
        /// Pre-effect operation resumed after a ten-millisecond delay.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Return only unused mutation grants, then re-resolve the exact authority after a delay.
    RestartUnpublishedMutation {
        /// This operation has not issued a commit transfer.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Arm one fixed storage retry timer.
    #[cfg(not(test))]
    ArmRetry {
        /// Failed command retaining the original suspended operation.
        retry: RetryingStorageCommand<ScheduledStorageOperation>,
    },
    /// One verified, unchanged mounted association can reissue its original zero-progress phase.
    #[cfg(not(test))]
    ResumeVerifiedStorage {
        /// Consumed same-media gate with original operation, buffer and ordinary lower flags.
        prepared: StorageCommand<ScheduledStorageOperation>,
    },
    /// Wait for a visibility, checkpoint, or terminal-barrier grant.
    Wait {
        /// Exact condition whose release produces an event.
        condition: WaitCondition,
        /// Operation retained without being re-executed.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Wait for pre-closing mutations/checkpoints without allowing cancellation to undo closing.
    WaitForClosingDrain {
        /// Home checkpoint and admitted-mutation drain condition.
        condition: WaitCondition,
        /// Close operation resumed only when the condition becomes true.
        suspended: Box<dyn CompletionOperation>,
    },
    /// Apply a prebuilt allocation-free publication and continue one operation.
    Publish {
        /// Publication values and continuation prepared before visibility is granted.
        publication: Box<dyn PreparedPublication>,
    },
    /// Release operation authority before notifying upper drivers of the prepared result.
    Complete(super::lifecycle::PreparedIrpCompletion),
    /// Releases handle-finalization authority and returns its preallocated continuation.
    CompleteFinalization {
        /// Status prepared after all mandatory releases.
        completion: super::PreparedIrpCompletion,
        /// Cleared continuation owned by the reactor reserve before slot retirement.
        reusable: Box<dyn super::FinalizationOperation>,
    },
    /// Mandatory releases completed; optional journaled deletion now owns the same request.
    ContinueAfterFinalization {
        /// Cleared mandatory-release continuation.
        reusable: Box<dyn super::FinalizationOperation>,
        /// Fallibly prepared mutation, with its own commit and recovery authority.
        next: Box<dyn CompletionOperation>,
    },
    /// Relinquish the actor slot before submitting the original query-remove IRP on a worker.
    ForwardQueryRemove(super::lifecycle::PreparedPnpForward),
    /// Operation has no remaining IRP authority (delegated or already acknowledged).
    Retired,
}

/// Device reactor lifecycle.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReactorState {
    /// The system thread has not yet acquired its expanded stack; the device is unpublished.
    Starting = 0,
    /// The expanded stack could not be acquired; the thread terminates without running.
    StartRefused = 1,
    /// Admission is open and concrete events are processed.
    Running = 2,
    /// Admission is closed while queued and active work drains.
    Draining = 3,
    /// The system thread and every completion envelope have terminated.
    Stopped = 4,
}

impl ReactorState {
    /// Stable atomic representation.
    const fn as_raw(self) -> u8 {
        match self {
            Self::Starting => 0,
            Self::StartRefused => 1,
            Self::Running => 2,
            Self::Draining => 3,
            Self::Stopped => 4,
        }
    }

    /// Checked atomic decoding.
    fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Starting),
            1 => Some(Self::StartRefused),
            2 => Some(Self::Running),
            3 => Some(Self::Draining),
            4 => Some(Self::Stopped),
            _ => None,
        }
    }
}

/// WDK-shell payload ownership paired with the pointer-free scheduler slot at the same index.
enum SlotPayload {
    /// The parent owns the operation, logical grants and physical accounting.
    JoiningTransfers(transfer_group::Join),

    /// One operation waiting for a complete monotonic observation interval.
    Observation(Box<dyn CompletionOperation>),
    /// Scheduler or the sole actor owns no shell payload in this slot.
    Empty,
    /// A captured update with handle ordering but no filesystem activity.
    OrderedMutation(crate::request::admission::OrderedMutation),
    /// Operation parked behind a scheduler grant or timer.
    Waiting(SuspendedOperation),
    /// Next event, retained unchanged until handle dependencies have cleared.
    Ready {
        /// Owned continuation.
        operation: SuspendedOperation,
        /// Event selected by the scheduler shell.
        event: CompletionEvent,
    },
    /// Reactor-owned media verification ready to resolve its worker outcome.
    #[cfg(not(test))]
    Verification {
        /// Frozen operation phase awaiting the verification outcome.
        verification: Box<MediaVerification>,
        /// Worker outcome or a cancellation that supersedes it.
        event: CompletionEvent,
    },
    /// One retry command retaining its original operation.
    #[cfg(not(test))]
    Retry(RetryingStorageCommand<ScheduledStorageOperation>),
    /// Retained native admission, with no system worker occupied while its timer waits.
    #[cfg(not(test))]
    PassiveRetry(Box<PassiveWorkEnvelope>),
    /// Completion envelope owning lower lifetime and cancellation identity.
    #[cfg(not(test))]
    Lower(PublishedReactorLower),
    /// FsRtl-owned top-level IRP and its stable oplock continuation identity.
    #[cfg(not(test))]
    Oplock(PublishedOplockRequest),
    /// Pre-effect oplock admission retained until its bounded retry timer.
    #[cfg(not(test))]
    OplockRetry(Box<OplockEnvelope>),
}

impl fmt::Debug for SlotPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Observation(_) => formatter.write_str("Observation"),
            Self::Empty => formatter.write_str("Empty"),
            Self::OrderedMutation(_) => formatter.write_str("OrderedMutation"),
            Self::Waiting(_) => formatter.write_str("Waiting"),
            Self::JoiningTransfers(_) => formatter.write_str("JoiningTransfers"),
            Self::Ready { .. } => formatter.write_str("Ready"),
            #[cfg(not(test))]
            Self::Verification { .. } => formatter.write_str("ReadyVerification"),
            #[cfg(not(test))]
            Self::Retry(_) => formatter.write_str("Retry"),
            #[cfg(not(test))]
            Self::PassiveRetry(_) => formatter.write_str("PassiveRetry"),
            #[cfg(not(test))]
            Self::Lower(_) => formatter.write_str("Lower"),
            #[cfg(not(test))]
            Self::Oplock(_) => formatter.write_str("Oplock"),
            #[cfg(not(test))]
            Self::OplockRetry(_) => formatter.write_str("OplockRetry"),
        }
    }
}

/// One shell-owned payload slot; scheduler metadata lives only in [`Scheduler`].
#[derive(Debug)]
struct ShellSlot {
    /// Original requestor reference survives acknowledgment while this slot checkpoints its I/O.
    #[cfg(not(test))]
    disk_accounting: Option<super::DiskAccounting>,
    /// Pointer-bearing or callback-bearing payload owned by the WDK shell.
    payload: SlotPayload,
}

/// Registry owned by the sole actor. Callback envelopes live outside this registry.
struct ActorSlots {
    /// Pointer-free admission and grant policy.
    scheduler: Scheduler,
    /// Owned shell carriers at the corresponding scheduler slot indices.
    payloads: [ShellSlot; MAX_OPERATIONS],
}

impl ActorSlots {
    /// Borrows the carrier for an exact live generation.
    fn slot_mut(&mut self, identity: SlotId) -> &mut ShellSlot {
        if self.scheduler.identity(identity.index()) != Some(identity) {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        self.payloads.get_mut(identity.index()).unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        })
    }

    /// Changes scheduling and installs the matching carrier in the same actor turn.
    fn publish(
        &mut self,
        identity: SlotId,
        transition: impl FnOnce(&mut Scheduler) -> Option<SlotPayload>,
    ) {
        if self.scheduler.identity(identity.index()) != Some(identity) {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        let slot = self.payloads.get_mut(identity.index()).unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        if !matches!(slot.payload, SlotPayload::Empty) {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        let Some(payload) = transition(&mut self.scheduler) else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        slot.payload = payload;
    }

    /// Takes the next ready carrier after selecting its exact generation.
    fn take_ready(&mut self) -> Option<(SlotId, SlotPayload)> {
        let identity = self.scheduler.take_ready()?;
        let slot = self.slot_mut(identity);
        Some((
            identity,
            core::mem::replace(&mut slot.payload, SlotPayload::Empty),
        ))
    }

    /// Relinquishes a parked operation after its dependency resolved.
    fn take_waiting(&mut self, identity: SlotId) -> SuspendedOperation {
        let SlotPayload::Waiting(operation) =
            core::mem::replace(&mut self.slot_mut(identity).payload, SlotPayload::Empty)
        else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        operation
    }

    /// Takes a retry carrier only after the exact timer generation returns.
    fn take_retry(&mut self, identity: SlotId) -> SlotPayload {
        if !self.scheduler.enter_retry(identity) {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        core::mem::replace(&mut self.slot_mut(identity).payload, SlotPayload::Empty)
    }
}

/// Device-specific authority retained by the WDK reactor shell, outside scheduler state.
#[derive(Debug)]
pub(crate) enum ReactorTarget {
    /// File-system control device; no mounted state exists.
    ControlDevice(crate::administration::ControlCatalog),
    /// Mounted device whose VCB can be entered only on the sole actor thread.
    MountedVolume(MountedVolumeBinding),
}

impl ReactorTarget {
    /// Captures a same-thread mounted storage submission permit; mounts have no published
    /// volume gate yet and retain their existing control-device lower ownership protocol.
    /// # Errors
    ///
    /// Mounted requests must retain their own authority before and after gate acquisition.
    /// Propagates that check, native admission and media revocation failures. The control
    /// device requires no mounted permit.
    #[cfg(not(test))]
    fn acquire_storage_submission(
        &mut self,
        authority: crate::state::StorageSubmissionSource,
    ) -> DriverResult<Option<crate::kernel::stream::storage::StorageSubmissionLease>> {
        match self {
            Self::ControlDevice(_) => Ok(None),
            Self::MountedVolume(binding) => binding
                .with_access(|access| access.authorize_storage_submission(authority))
                .map(Some),
        }
    }

    /// Applies a terminal storage revocation without performing native writeback on the actor.
    #[cfg(not(test))]
    fn observe_storage_revocation(&mut self) -> Option<VolumeRetirement> {
        match self {
            Self::ControlDevice(_) => None,
            Self::MountedVolume(binding) => {
                binding.with_access(|access| access.observe_storage_revocation())
            }
        }
    }

    /// Terminal close completion owns retirement even when no later FILE_OBJECT Close will arrive.
    #[cfg(not(test))]
    fn recheck_terminal_retirement(&mut self) -> VolumeRetirement {
        match self {
            Self::ControlDevice(_) => VolumeRetirement::Retained,
            Self::MountedVolume(binding) => {
                binding.with_access(|access| access.recheck_terminal_retirement())
            }
        }
    }
    /// Confirms that an operation belongs to the control-device shell.
    pub(crate) fn require_control_device(&self) {
        if !matches!(self, Self::ControlDevice(_)) {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
    }

    /// Borrows only control-actor catalog authority during one non-suspending callback.
    pub(crate) fn control_catalog(&mut self) -> &mut crate::administration::ControlCatalog {
        let Self::ControlDevice(catalog) = self else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        catalog
    }

    /// Enters the non-cloneable mounted binding for one non-suspending operation callback.
    pub(crate) fn with_mounted_access<R>(
        &mut self,
        transition: impl FnOnce(&mut MountedVolumeAccess<'_>) -> R,
    ) -> R {
        let Self::MountedVolume(binding) = self else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        binding.with_access(transition)
    }

    /// Observes ownership timing only while the mounted actor holds the exact session binding.
    #[cfg(not(test))]
    fn mmp_wakeup(&mut self) -> Option<ext4_core::MmpDeadline> {
        match self {
            Self::ControlDevice(_) => None,
            Self::MountedVolume(binding) => binding.with_access(|access| access.mmp_wakeup()),
        }
    }
    /// Transfers an action without borrowing the runtime across lower completion.
    /// # Errors
    /// Records terminal ownership loss if a continuous update chain cannot be maintained.
    #[cfg(not(test))]
    fn start_mmp_action(&mut self) -> DriverResult<Option<ext4_core::MmpOperation>> {
        match self {
            Self::ControlDevice(_) => Ok(None),
            Self::MountedVolume(binding) => binding.with_access(|access| access.start_mmp_action()),
        }
    }

    /// Returns whether the mounted target owns any handle-free native stream resident.
    #[cfg(not(test))]
    fn delayed_close_pending(&mut self) -> bool {
        match self {
            Self::ControlDevice(_) => false,
            Self::MountedVolume(binding) => {
                binding.with_access(|access| access.delayed_close_pending())
            }
        }
    }

    /// Consumes the mounted target's shared delayed-close timer event.
    #[cfg(not(test))]
    fn expire_delayed_close_timer(&mut self) -> VolumeRetirement {
        let Self::MountedVolume(binding) = self else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        binding.with_access(|access| access.expire_delayed_close_timer())
    }
}

impl ShellSlot {
    /// Creates one empty shell payload slot.
    const fn vacant() -> Self {
        Self {
            #[cfg(not(test))]
            disk_accounting: None,
            payload: SlotPayload::Empty,
        }
    }
}

/// Device-owned completion reactor.
///
/// Dispatch publishes requests and cancellation without borrowing actor state.
/// The dedicated PASSIVE_LEVEL thread owns selection and retirement.
pub(crate) struct CompletionReactor {
    /// Dispatch hands pending IRPs to the sole actor in cancel-registration order.
    incoming: PendingInbox,
    /// All pending registrations wake the same sweep independent of slot capacity.
    pending_cancel: CancelEnvelope,
    /// A callback consumed a pending route since the actor's last sweep.
    pending_cancel_ready: core::sync::atomic::AtomicBool,
    /// Waiting requests in arrival order within each independently served group.
    pending: PendingFifos,
    /// Actor-only storage stack reserve, dropped after thread and callback rundown.
    #[cfg(not(test))]
    storage_irps: super::lower::StorageIrps,
    /// Bounded callback publication for each distinct envelope owner.
    #[cfg(not(test))]
    storage_inbox: CompletionInbox<lower_io::ReactorStorageEnvelope>,
    /// Control completions retain their own verification and trim results.
    #[cfg(not(test))]
    control_inbox: CompletionInbox<lower_io::ReactorDeviceControlEnvelope>,
    /// Native worker returns never cross into the lower transfer queues.
    #[cfg(not(test))]
    passive_inbox: CompletionInbox<PassiveWorkEnvelope>,
    /// Oplock waits have independent cancellation and completion ownership.
    #[cfg(not(test))]
    oplock_inbox: CompletionInbox<OplockEnvelope>,
    /// Ordinary requests waiting for execution. Waiting is unlimited; only execution is bounded.
    ordinary_pending: AtomicUsize,
    /// Waiting writes and flushes, which oplock owners may need before acknowledging a break.
    writeback_pending: AtomicUsize,
    /// Waiting release requests, admitted independently of ordinary work.
    release_pending: AtomicUsize,
    /// Kernel verification cannot queue behind an oplock acknowledgment or paging I/O.
    verification_pending: AtomicUsize,
    /// Waiting paging I/O, found without traversing ordinary requests.
    paging_pending: AtomicUsize,
    /// Non-cancellable terminal IRPs retain the native FILE_OBJECT resources they release.
    terminal_pending: AtomicUsize,
    /// Unbounded by scheduler slots. Each pending Cleanup or Close supplies its own node.
    finalization_queue: FinalizationQueue,
    /// Actor-owned terminal statuses awaiting an available outer notification worker.
    deferred_notification_head: UnsafeCell<LIST_ENTRY>,
    /// Single actor-owned mandatory-release continuation reserve.
    finalization: UnsafeCell<super::FinalizationPool>,
    /// Preallocated private-cache-map work storage for the finalization execution lane.
    #[cfg(not(test))]
    finalization_work: UnsafeCell<Option<Box<PassiveWorkEnvelope>>>,
    /// One-shot journal-handle close storage, allocated before mounted-device publication.
    /// Aborted preparations retain it; terminal close consumes it without post-durability allocation.
    #[cfg(not(test))]
    journal_close_work: UnsafeCell<Option<Box<PassiveWorkEnvelope>>>,
    /// All producers participate in the same scan and wait handoff.
    wake_event: ext4_shared::Shared<ReactorWake>,
    /// Notification event signaled once the thread leaves `Starting`; only initialization waits.
    startup_event: UnsafeCell<wdk_sys::KEVENT>,
    /// Bitset of retry timer events published by DPC callbacks.
    timer_ready: AtomicU64,
    /// Shared delayed-close timer event published by its DPC callback.
    delayed_close_ready: AtomicU8,
    /// Bitset of active top-level cancel events published by cancel routines.
    cancel_ready: AtomicU64,
    /// Starting/running/draining/stopped lifecycle.
    lifecycle: AtomicU8,
    /// Lifetime gate retained by every lower completion envelope.
    completion_rundown: CompletionRundown,
    /// Fixed terminal work items retained until notification rundown completes.
    #[cfg(not(test))]
    notifications: super::notification::NotificationPool,
    /// System-thread handle joined during teardown.
    thread_handle: AtomicPtr<c_void>,
    /// Scheduling and shell ownership change together on the actor.
    slots: UnsafeCell<ActorSlots>,
    /// One address-stable native timer envelope per bounded active slot.
    operation_timers: [OperationTimerEnvelope; MAX_OPERATIONS],
    /// One native timer shared by the complete mounted-volume delayed-close set.
    delayed_close_timer: ActorTimerEnvelope,
    /// Arming state mutated only by the sole reactor actor.
    delayed_close_timer_state: UnsafeCell<ActorTimerState<()>>,
    /// Dedicated record timer never consumes an ordinary scheduler slot or worker.
    ownership_timer: ActorTimerEnvelope,
    /// The armed record deadline and its one native cancellation/DPC obligation.
    ownership_timer_state: UnsafeCell<ActorTimerState<ext4_core::MmpDeadline>>,
    /// Callback publication drained before the owning device extension can be released.
    ownership_timer_ready: AtomicU8,
    /// One address-stable top-level cancel envelope per bounded active slot.
    cancel_envelopes: [CancelEnvelope; MAX_OPERATIONS],
    /// Device object owning this stable extension.
    device: KernelDevice,
    /// Write-only operational event capability retained no longer than this device.
    trace: OperationalTrace,
    /// Device-specific authority entered only by the sole reactor actor.
    target: UnsafeCell<ReactorTarget>,
}

impl CompletionReactor {
    /// Defers a never-started queue cancellation so no upper callback runs inside the actor.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the actor uniquely owns the IRP node after context and cancellation release"
    )]
    pub(super) fn defer_notification(&self, irp: KernelIrp) {
        let node = unsafe {
            // SAFETY: Sole actor ownership retains this status-prepared IRP and its unlinked node.
            irp_list_entry(irp.as_ptr())
        }
        .unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        unsafe {
            // SAFETY: The sole actor transfers its unlinked node into its initialized backlog.
            insert_tail_list(self.deferred_notification_head.get(), node);
        }
        self.wake();
    }

    /// Worker exhaustion delays notification without discarding any completion obligation.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the actor owns the intrusive notification backlog until a worker permit consumes its IRP"
    )]
    fn drain_deferred_notifications(&self) -> bool {
        let mut progressed = false;
        loop {
            if unsafe {
                // SAFETY: The sole actor owns this initialized backlog.
                list_is_empty(self.deferred_notification_head.get())
            } {
                return progressed;
            }
            let permit = match self.notifications.reserve(
                &self.completion_rundown,
                super::notification::NotificationClass::PendingCancel,
            ) {
                Ok(permit) => permit,
                Err(_) => return progressed,
            };
            let node = unsafe {
                // SAFETY: The sole actor owns this nonempty initialized backlog.
                remove_head_list(self.deferred_notification_head.get())
            }
            .unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            });
            let raw = unsafe {
                // SAFETY: The removed node belongs to a live status-prepared IRP.
                irp_from_list_entry(node.as_ptr())
            };
            let irp = unsafe {
                // SAFETY: Backlog removal transferred unique completion ownership of this live IRP.
                KernelIrp::from_raw(raw)
            }
            .unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            });
            permit.queue(irp, irp.prepared_status());
            progressed = true;
        }
    }

    /// Terminal workers free their reusable slots before invoking potentially reentrant drivers.
    #[cfg(not(test))]
    pub(super) fn notification_released(&self) {
        self.wake();
    }
    /// Wakes the actor after native storage revocation; the native gate carries the state, so
    /// this notification has no allocation, separate flag authority, or cancellation outcome.
    pub(crate) fn storage_removal_published(&self) {
        self.wake();
    }
    /// Returns the checked reactor lifecycle.
    fn state(&self) -> ReactorState {
        ReactorState::from_raw(self.lifecycle.load(Ordering::Acquire)).unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        })
    }

    /// Begins terminal draining once.
    fn begin_drain(&self) {
        match self.lifecycle.compare_exchange(
            ReactorState::Running.as_raw(),
            ReactorState::Draining.as_raw(),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {}
            Err(raw) if ReactorState::from_raw(raw) == Some(ReactorState::Stopped) => {}
            Err(_) => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
        }
    }

    /// Requests a scan through the same handoff used by terminal stream producers.
    fn wake(&self) {
        self.wake_event.get().notify();
    }

    /// Gives a non-reentrant actor transition both scheduling and shell authority.
    #[expect(
        unsafe_code,
        reason = "the reactor actor exclusively owns scheduling and shell state"
    )]
    fn with_slots<R>(&self, transition: impl FnOnce(&mut ActorSlots) -> R) -> R {
        let slots = unsafe {
            // SAFETY: Callbacks only access atomics and their inbox, never the actor slots.
            &mut *self.slots.get()
        };
        transition(slots)
    }

    /// Applies scheduling policy independent of the shell carrier.
    fn with_scheduler<R>(&self, transition: impl FnOnce(&mut Scheduler) -> R) -> R {
        self.with_slots(|slots| transition(&mut slots.scheduler))
    }

    /// Publishes the carrier with the phase that owns it.
    fn publish_slot(&self, identity: SlotId, phase: Phase, payload: SlotPayload) {
        self.with_slots(|slots| {
            slots.publish(identity, |scheduler| {
                scheduler.set_phase(identity, phase).then_some(payload)
            });
        });
    }

    /// Reserves one vacant slot before its stable active-cancel envelope becomes visible.
    /// # Errors
    ///
    /// Returns an invariant error if the scheduler is draining non-finalization work,
    /// no slot in this class is vacant or the selected generation cannot advance.
    fn reserve_active_slot(&self, class: ExecutionClass) -> DriverResult<usize> {
        self.with_scheduler(|scheduler| scheduler.reserve(class))
            .map(SlotId::index)
            .ok_or(DriverError::InternalInvariantViolation)
    }

    /// Borrows only the actor-owned terminal continuation reserve.
    #[expect(
        unsafe_code,
        reason = "the sole actor serializes all finalization reserve transitions"
    )]
    fn with_finalization<R>(
        &self,
        transition: impl FnOnce(&mut super::FinalizationPool) -> R,
    ) -> R {
        unsafe {
            // SAFETY: Callers execute only on the reactor actor or an isolated fixture.
            transition(&mut *self.finalization.get())
        }
    }

    /// Restores the captured update without replaying handle admission or media preflight.
    fn resume_after_snapshot(&self, index: usize) {
        self.with_scheduler(|scheduler| {
            let ready = scheduler
                .grant_wait(index)
                .is_some_and(|identity| scheduler.set_phase(identity, Phase::Ready));
            if !ready {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
        });
    }

    /// Initial actor selection and return from media verification share the same handoff.
    /// A terminal reply stays with the caller until its slot and accounting have retired.
    fn admit_at(&self, index: usize, owned: OwnedIrp) -> Option<super::PreparedIrpCompletion> {
        use crate::request::admission::{AdmittedRequest, admit_owned};
        let result = self.with_finalization(|pool| {
            self.with_target(|target| admit_owned(owned, target, self.trace, pool))
        });
        match result {
            Ok(AdmittedRequest::OrderedMutation(request)) => {
                self.install_ordered_mutation(index, request)
            }
            Ok(AdmittedRequest::Operation(operation)) => self.install_admitted_at(index, operation),
            Ok(AdmittedRequest::Complete(completion)) => return Some(completion),
            Err(error) => {
                let (error, owned) = error.into_parts();
                return Some(owned.prepare_result(Err(error)));
            }
        }
        None
    }

    /// Both initial and repeated preflight enter handle ordering exactly once.
    fn install_ordered_mutation(
        &self,
        index: usize,
        request: crate::request::admission::OrderedMutation,
    ) {
        let cancelled = self.take_cancel_bit(index);
        self.with_slots(|slots| {
            let identity = slots.scheduler.identity(index).unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            });
            slots.publish(identity, |scheduler| {
                scheduler.install(
                    identity,
                    super::scheduler::Admission::Handle {
                        handle: super::scheduler::HandleId::from_address(
                            request.file_object.as_ptr().addr(),
                        ),
                        lane: HandleOperationLane::Ordinary,
                    },
                    cancelled,
                )?;
                Some(SlotPayload::OrderedMutation(request))
            });
        });
    }

    /// Installs an operation after cancellation was bound to its reserved fixed slot.
    fn install_admitted_at(&self, index: usize, admitted: AdmittedOperation) {
        let (operation, admission) = admitted.into_parts();
        let cancelled = self.take_cancel_bit(index);
        let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index)) else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        self.with_slots(|slots| {
            slots.publish(identity, |scheduler| {
                let admission = admission.scheduler_admission();
                let start = scheduler.install(identity, admission, cancelled)?;
                // HandleTurn keeps this payload inaccessible until the last dependency retires.
                let event = match admission.finalization() {
                    Some(kind) => CompletionEvent::HandleDrained(kind),
                    None if start == AdmissionStart::Cancelled => {
                        CompletionEvent::Dispatch(DispatchEvent::CancelRequested)
                    }
                    None => CompletionEvent::Dispatch(DispatchEvent::Admitted),
                };
                Some(SlotPayload::Ready { operation, event })
            });
        });

        if let OperationAdmission::Handle {
            file_object,
            lane: HandleOperationLane::Finalize(super::FinalizationRequest::Cleanup),
        } = admission
        {
            self.cancel_active_ordinary_for_cleanup(index, file_object);
            self.cancel_pending_ordinary(file_object);
        }
    }

    /// The continuation must observe the effect classification before processing its returned buffer.
    fn resume_storage_failure(
        &self,
        index: usize,
        mut suspended: SuspendedOperation,
        request: StorageRequest,
        error: ext4_core::Error,
        class: StorageFailureClass,
    ) {
        self.with_target(|target| suspended.record_storage_failure(class, target));
        self.set_ready_operation_event(
            index,
            suspended,
            CompletionEvent::Dispatch(DispatchEvent::StorageCompleted(failed_unsubmitted_request(
                request, error,
            ))),
        );
    }

    /// Installs one resumed event, giving an already-published legal cancel precedence.
    fn set_ready_operation_event(
        &self,
        index: usize,
        operation: SuspendedOperation,
        event: CompletionEvent,
    ) {
        let event = event.prefer_cancellation(self.cancellation_is_pending(index));
        let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index)) else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        self.publish_slot(
            identity,
            Phase::Ready,
            SlotPayload::Ready { operation, event },
        );
    }

    /// Installs one native worker result for the continuation that owns this slot.
    #[cfg(not(test))]
    fn set_ready_continuation(
        &self,
        index: usize,
        continuation: PassiveContinuation,
        event: CompletionEvent,
    ) {
        let verification = match continuation {
            PassiveContinuation::Operation(operation) => {
                self.set_ready_operation_event(index, operation, event);
                return;
            }
            PassiveContinuation::Verification(verification) => verification,
        };
        let event = event.prefer_cancellation(self.cancellation_is_pending(index));
        let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index)) else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        self.publish_slot(
            identity,
            Phase::Ready,
            SlotPayload::Verification {
                verification,
                event,
            },
        );
    }

    /// Returns whether any active slot still owns work.
    fn has_active(&self) -> bool {
        self.with_scheduler(|scheduler| scheduler.has_active())
    }

    /// Enters the mounted binding for one non-suspending sole-actor transition.
    fn with_mounted_access<R>(
        &self,
        transition: impl FnOnce(&mut MountedVolumeAccess<'_>) -> R,
    ) -> R {
        self.with_target(|target| target.with_mounted_access(transition))
    }

    /// Executes one non-suspending transition against device-specific shell authority.
    #[expect(
        unsafe_code,
        reason = "device authority lives in an UnsafeCell that only the dedicated reactor thread mutates, so access is asserted rather than locked"
    )]
    fn with_target<R>(&self, transition: impl FnOnce(&mut ReactorTarget) -> R) -> R {
        let target = unsafe {
            // SAFETY: This method is called only from the dedicated reactor thread; callbacks never
            // read or mutate device-specific authority.
            &mut *self.target.get()
        };
        transition(target)
    }

    /// Runs concrete-event delivery on the sole PASSIVE_LEVEL reactor thread.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the sole actor checks the deferred native notification list before leaving the expanded stack"
    )]
    fn run(&self, _stack: &ExpandedReactorStack) {
        loop {
            let scan = self.wake_event.get().begin_scan();
            let mut progressed = false;
            if let Some(retirement) = self.with_target(ReactorTarget::observe_storage_revocation) {
                MountedVolumeDevice::unregister_shutdown_notification(self.device);
                progressed |= self.cancel_active_for_drain();
                self.grant_available_commit();
                self.grant_all_available_waits();
                if retirement == VolumeRetirement::Start {
                    MountedVolumeDevice::schedule_retirement(self.device);
                    progressed = true;
                }
            }
            if self.state() == ReactorState::Draining {
                self.with_scheduler(Scheduler::begin_drain);
                progressed |= self.cancel_active_for_drain();
                progressed |= self.cancel_delayed_close_timer();
            }
            progressed |= self.drain_storage_completions();
            progressed |= self.drain_device_control_completions();
            progressed |= self.drain_passive_completions();
            progressed |= self.drain_oplock_completions();
            progressed |= self.drain_active_cancels();
            progressed |= self.drain_retry_events();
            progressed |= self.maintain_media_ownership();
            progressed |= self.admit_pending_requests();
            progressed |= self.drive_ready_operations();
            progressed |= self.drain_deferred_notifications();
            progressed |= self.maintain_delayed_close();
            if self.with_target(ReactorTarget::recheck_terminal_retirement)
                == VolumeRetirement::Start
            {
                MountedVolumeDevice::schedule_retirement(self.device);
                progressed = true;
            }
            if self.state() == ReactorState::Draining
                && self.ordinary_pending.load(Ordering::Acquire) == 0
                && self.writeback_pending.load(Ordering::Acquire) == 0
                && self.release_pending.load(Ordering::Acquire) == 0
                && self.verification_pending.load(Ordering::Acquire) == 0
                && self.paging_pending.load(Ordering::Acquire) == 0
                && self.terminal_pending.load(Ordering::Acquire) == 0
                && !self.has_active()
                && self.delayed_close_timer_state() == ActorTimerState::Idle
                && self.delayed_close_ready.load(Ordering::Acquire) == 0
                && self.ownership_timer_state() == ActorTimerState::Idle
                && self.ownership_timer_ready.load(Ordering::Acquire) == 0
                && unsafe {
                    // SAFETY: The sole actor owns this initialized notification backlog.
                    list_is_empty(self.deferred_notification_head.get())
                }
                && self.completion_inboxes_empty()
            {
                self.lifecycle
                    .store(ReactorState::Stopped.as_raw(), Ordering::Release);
                return;
            }
            let draining = self.state() == ReactorState::Draining;
            let timeout = self.with_target(|target| match target {
                ReactorTarget::ControlDevice(_) => None,
                ReactorTarget::MountedVolume(binding) => binding.with_access(|access| {
                    if draining {
                        access.seal_checkpoint();
                    }
                    access.checkpoint_wait()
                }),
            });
            if timeout == Some(0) {
                self.grant_all_available_waits();
            } else if !progressed {
                scan.wait_if_idle(timeout);
            }
        }
    }

    /// Offers at most one ordinary vacancy; rechecking rows preserves coalesced Ready owners.
    fn maintain_retained_reclaim(
        &self,
        timestamp: impl FnOnce() -> DriverResult<ext4_core::Ext4Timestamp>,
    ) -> bool {
        if self.state() != ReactorState::Running
            || !self.with_target(|target| match target {
                ReactorTarget::ControlDevice(_) => false,
                ReactorTarget::MountedVolume(binding) => {
                    binding.with_access(|access| access.retained_reclaim_ready())
                }
            })
        {
            return false;
        }
        let Some(slot) = self.with_scheduler(Scheduler::reserve_retained_reclaim) else {
            return false;
        };
        let operation = self.with_mounted_access(|access| {
            crate::request::operation::prepare_retained_reclaim(access, timestamp)
        });
        match operation {
            Ok(operation) => self.install_admitted_at(
                slot.index(),
                AdmittedOperation::new(operation, OperationAdmission::Device),
            ),
            Err(_error) => {
                // No reclaim transfer was issued. Quiescent owners remain replay obligations,
                // not an idle spin on an unallocatable or unauthorized operation.
                self.with_mounted_access(|access| access.record_durable_abort());
                self.retire_operation(slot.index());
            }
        }
        true
    }

    /// Each published item retains its active operation until the actor
    /// detaches it. Check emptiness only after joining those operations.
    #[cfg(not(test))]
    fn completion_inboxes_empty(&self) -> bool {
        self.storage_inbox.is_empty()
            && self.control_inbox.is_empty()
            && self.passive_inbox.is_empty()
            && self.oplock_inbox.is_empty()
    }

    /// The envelope retains this destination until publication. The additional
    /// rundown reference covers the final signal even if the actor immediately
    /// frees the envelope. Each such reference belongs to a live callback.
    #[cfg(not(test))]
    fn publish_completion<T>(&self, inbox: &CompletionInbox<T>, envelope: NonNull<T>) {
        let Ok(Some(publication)) = self.completion_rundown.acquire() else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        inbox.push(envelope);
        self.wake();
        drop(publication);
    }

    /// The snapshot can start between handle installation and ready delivery.
    fn snapshot_open(&self) -> bool {
        self.with_mounted_access(|access| {
            access.storage_access().snapshot_phase()
                == crate::kernel::stream::storage::SnapshotPhase::Open
        })
    }

    /// Advances every slot that already owns one concrete event, never probing waiting slots.
    fn drive_ready_operations(&self) -> bool {
        self.dispatch_ready_operations(|index, transition| self.apply_transition(index, transition))
    }

    /// Separates concrete event delivery from the shell that submits its next lower command.
    fn dispatch_ready_operations(&self, mut apply: impl FnMut(usize, OperationTransition)) -> bool {
        let mut progressed = false;
        loop {
            let Some((identity, payload)) = self.with_slots(ActorSlots::take_ready) else {
                return progressed;
            };
            let index = identity.index();
            let transition = match payload {
                SlotPayload::OrderedMutation(request) => {
                    if self.cancellation_is_pending(index) {
                        OperationTransition::Complete(request.owned.prepare_cancelled())
                    } else if !self.snapshot_open() {
                        self.publish_slot(
                            identity,
                            Phase::Waiting(WaitCondition::SnapshotOpen),
                            SlotPayload::OrderedMutation(request),
                        );
                        continue;
                    } else {
                        let admission = self.with_mounted_access(|access| {
                            if let Err(error) = access.authorize_handle(request.file_object) {
                                return Err(crate::request::operation::AdmitOperationError::new(
                                    error,
                                    request.owned,
                                ));
                            }
                            crate::request::operation::mutation(request.owned, request.kind, access)
                        });
                        match admission {
                            Ok(operation) => self.with_target(|target| {
                                operation.advance(
                                    CompletionEvent::Dispatch(DispatchEvent::Admitted),
                                    target,
                                )
                            }),
                            Err(error) => {
                                let (error, owned) = error.into_parts();
                                OperationTransition::Complete(owned.prepare_result(Err(error)))
                            }
                        }
                    }
                }
                SlotPayload::Ready { operation, event } => {
                    // A queued commit lease can still be revoked. Once delivered, core
                    // preparation can consume it before returning the first write. Replacing
                    // that write with cancellation would strand the journal transaction.
                    let event = match event {
                        CompletionEvent::Dispatch(DispatchEvent::CommitGranted(_)) => event
                            .prefer_cancellation(self.consume_cancellation_before_effect(index)),
                        other => other,
                    };
                    self.with_target(|target| operation.advance(event, target))
                }
                #[cfg(not(test))]
                SlotPayload::Verification {
                    verification,
                    event,
                } => self.with_target(|target| verification.resolve(event, target)),
                _ => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
            };
            progressed = true;
            apply(index, transition);
        }
    }

    /// Applies one operation transition without executing any unrelated operation.
    fn apply_transition(&self, index: usize, mut transition: OperationTransition) {
        loop {
            match transition {
                OperationTransition::ReadmitCaptured { owned } => {
                    let identity = self
                        .with_scheduler(|scheduler| scheduler.identity(index))
                        .unwrap_or_else(|| {
                            KernelWideInconsistency::completion_reactor_state_corruption()
                                .bugcheck()
                        });
                    if !self
                        .with_scheduler(|scheduler| scheduler.consume_device_preflight(identity))
                    {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    }
                    let Some(completion) = self.admit_at(index, owned) else {
                        return;
                    };
                    transition = OperationTransition::Complete(completion);
                    continue;
                }
                OperationTransition::SubmitOwnershipLower {
                    devices,
                    request,
                    suspended,
                } => self.submit_storage(
                    index,
                    devices,
                    request,
                    suspended,
                    StorageSubmission::Mounted(EffectCancellation::Ownership),
                ),
                OperationTransition::WaitForTimer { seconds, suspended } => {
                    let Some(suspended) = self.resume_cancel_if_requested(index, suspended) else {
                        return;
                    };
                    let identity = self
                        .with_scheduler(|scheduler| scheduler.identity(index))
                        .unwrap_or_else(|| {
                            KernelWideInconsistency::completion_reactor_state_corruption()
                                .bugcheck()
                        });
                    self.with_slots(|slots| {
                        slots.publish(identity, |scheduler| {
                            scheduler
                                .begin_observation_timer(identity)
                                .then_some(SlotPayload::Observation(suspended))
                        });
                    });
                    self.operation_timers
                        .get(index)
                        .unwrap_or_else(|| {
                            KernelWideInconsistency::completion_reactor_state_corruption()
                                .bugcheck()
                        })
                        .arm(
                            identity.generation(),
                            TimerDelay::ObservationSeconds(seconds),
                        );
                }
                OperationTransition::SubmitDeviceControl {
                    query,
                    completion_owner,
                    target,
                    suspended,
                } => {
                    let Some(suspended) = self.resume_cancel_if_requested(index, suspended) else {
                        return;
                    };
                    self.submit_device_control(index, query, completion_owner, target, suspended);
                }
                OperationTransition::SubmitTrim {
                    devices,
                    request,
                    suspended,
                } => {
                    self.submit_trim(index, devices, request, suspended);
                }
                OperationTransition::ReturnTransfer { child, completion } => {
                    self.return_transfer(index, *child, completion);
                }
                OperationTransition::SubmitLower {
                    devices,
                    request,
                    suspended,
                } => {
                    self.submit_mounted(index, devices, request, suspended);
                }
                OperationTransition::SubmitMountLower {
                    devices,
                    request,
                    suspended,
                } => self.submit_storage(
                    index,
                    devices,
                    request,
                    suspended,
                    StorageSubmission::MountRecovery,
                ),
                OperationTransition::SubmitVerificationRead {
                    devices,
                    request,
                    suspended,
                } => self.submit_storage(
                    index,
                    devices,
                    request,
                    suspended,
                    StorageSubmission::VerifyMedia,
                ),
                OperationTransition::SubmitClosingLower {
                    devices,
                    request,
                    suspended,
                } => self.submit_storage(
                    index,
                    devices,
                    request,
                    suspended,
                    StorageSubmission::Mounted(EffectCancellation::ContinueClosing),
                ),
                OperationTransition::SubmitPassiveWork { work, suspended } => {
                    self.submit_passive_work(index, work, suspended);
                    self.grant_available_intents();
                }
                OperationTransition::VerifyMedia { device, suspended } => {
                    #[cfg(test)]
                    unexpected_actor_action(format_args!(
                        "unexpected native media verification {device:?} for {suspended:?}"
                    ));
                    #[cfg(not(test))]
                    self.submit_native_verification(
                        index,
                        device,
                        PassiveContinuation::Operation(suspended),
                    );
                }
                OperationTransition::CheckOplock {
                    check,
                    owned,
                    suspended,
                } => {
                    self.submit_oplock_check(index, check, owned, suspended);
                }
                OperationTransition::RequestIntent { request, suspended } => {
                    let Some(suspended) = self.resume_cancel_if_requested(index, suspended) else {
                        drop(request);
                        return;
                    };
                    let ticket = request.ticket();
                    let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index))
                    else {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    };
                    self.with_slots(|slots| {
                        slots.publish(identity, |scheduler| {
                            let disposition = scheduler.request_intent(identity, request)?;
                            Some(match disposition {
                                IntentDisposition::Retained => SlotPayload::Ready {
                                    operation: suspended,
                                    event: CompletionEvent::Dispatch(DispatchEvent::IntentGranted(
                                        self.with_mounted_access(|access| {
                                            access.grant_intent(ticket)
                                        }),
                                    )),
                                },
                                IntentDisposition::Queued => SlotPayload::Waiting(suspended),
                            })
                        });
                    });
                    self.grant_available_intents();
                }
                OperationTransition::RequestCommit { ticket, suspended } => {
                    let Some(suspended) = self.resume_cancel_if_requested(index, suspended) else {
                        return;
                    };
                    let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index))
                    else {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    };
                    self.with_slots(|slots| {
                        slots.publish(identity, |scheduler| {
                            scheduler
                                .request_commit(identity, ticket)
                                .then_some(SlotPayload::Waiting(suspended))
                        });
                    });
                    self.grant_available_commit();
                }
                #[cfg(not(test))]
                OperationTransition::DeliverEvent { operation, event } => {
                    let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index))
                    else {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    };
                    self.publish_slot(
                        identity,
                        Phase::Ready,
                        SlotPayload::Ready { operation, event },
                    );
                }
                OperationTransition::RestartUnpublishedMutation { suspended } => {
                    self.release_intent(index);
                    self.abandon_commit(index);
                    self.grant_available_intents();
                    self.grant_available_commit();
                    self.grant_all_available_waits();
                    transition = OperationTransition::DeferOperation { suspended };
                    continue;
                }
                OperationTransition::StartRetainedDismount { worker, suspended } => {
                    let Some(suspended) = self.resume_cancel_if_requested(index, suspended) else {
                        return;
                    };
                    if let Some(slot) =
                        self.with_scheduler(Scheduler::reserve_retained_dismount_worker)
                    {
                        self.install_admitted_at(
                            slot.index(),
                            AdmittedOperation::new(worker, OperationAdmission::Device),
                        );
                        transition = OperationTransition::DeferOperation { suspended };
                        continue;
                    }
                    // No background work was admitted. Release its leases before notifying the caller.
                    drop(worker);
                    let identity = self
                        .with_scheduler(|scheduler| scheduler.identity(index))
                        .unwrap_or_else(|| {
                            KernelWideInconsistency::completion_reactor_state_corruption()
                                .bugcheck()
                        });
                    self.publish_slot(
                        identity,
                        Phase::Ready,
                        SlotPayload::Ready {
                            operation: suspended,
                            event: CompletionEvent::VolumeFailed(DriverError::DeviceBusy),
                        },
                    );
                }
                OperationTransition::DeferOperation { suspended } => {
                    let identity = self
                        .with_scheduler(|scheduler| scheduler.identity(index))
                        .unwrap_or_else(|| {
                            KernelWideInconsistency::completion_reactor_state_corruption()
                                .bugcheck()
                        });
                    self.publish_slot(identity, Phase::Retry, SlotPayload::Waiting(suspended));
                    self.operation_timers
                        .get(index)
                        .unwrap_or_else(|| {
                            KernelWideInconsistency::completion_reactor_state_corruption()
                                .bugcheck()
                        })
                        .arm(
                            identity.generation(),
                            TimerDelay::Retry(StorageRetryDelay::TenMilliseconds),
                        );
                }
                #[cfg(not(test))]
                OperationTransition::ArmRetry { retry } => {
                    self.arm_retry(index, retry);
                }
                #[cfg(not(test))]
                OperationTransition::ResumeVerifiedStorage { prepared } => {
                    self.submit_prepared_storage(index, prepared);
                }
                OperationTransition::Wait {
                    condition,
                    suspended,
                } => {
                    let Some(suspended) = self.resume_cancel_if_requested(index, suspended) else {
                        return;
                    };
                    let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index))
                    else {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    };
                    self.with_slots(|slots| {
                        slots.publish(identity, |scheduler| {
                            scheduler
                                .request_wait(identity, condition)
                                .then_some(SlotPayload::Waiting(suspended))
                        });
                    });
                    self.grant_available_wait(index);
                }
                OperationTransition::WaitForClosingDrain {
                    condition,
                    suspended,
                } => {
                    let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index))
                    else {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    };
                    self.with_slots(|slots| {
                        slots.publish(identity, |scheduler| {
                            scheduler
                                .request_closing_wait(identity, condition)
                                .then_some(SlotPayload::Waiting(suspended))
                        });
                    });
                    self.grant_available_wait(index);
                }
                OperationTransition::Publish { publication } => {
                    let authority = publication.authority();
                    if matches!(authority, PublicationAuthority::Mutation { .. })
                        && self.consume_cancellation_before_effect(index)
                    {
                        self.set_ready_operation_event(
                            index,
                            publication,
                            CompletionEvent::Dispatch(DispatchEvent::CancelRequested),
                        );
                        return;
                    }
                    self.consume_publication_authority(index, authority);
                    let (operation, completion) =
                        match self.with_mounted_access(|access| publication.publish(access)) {
                            PublicationOutcome::Published {
                                operation,
                                completion,
                            } => (operation, completion),
                            PublicationOutcome::Rejected(next) => {
                                transition = next;
                                continue;
                            }
                        };
                    if matches!(authority, PublicationAuthority::Mutation { .. }) {
                        self.retire_cancel_slot(index);
                        self.release_handle_lane(index);
                    }
                    self.set_ready_operation_event(
                        index,
                        operation,
                        CompletionEvent::Dispatch(DispatchEvent::Admitted),
                    );
                    self.grant_available_intents();
                    self.grant_available_commit();
                    self.grant_all_available_waits();
                    self.grant_all_handle_turns();
                    if let Some(completion) = completion {
                        let _status = completion.notify();
                    }
                }
                OperationTransition::CompleteFinalization {
                    completion,
                    reusable,
                } => {
                    self.with_finalization(|pool| pool.restore(reusable));
                    self.retire_operation(index);
                    let _status = completion.notify();
                }
                OperationTransition::ContinueAfterFinalization { reusable, next } => {
                    self.with_finalization(|pool| pool.restore(reusable));
                    self.set_ready_operation_event(
                        index,
                        next,
                        CompletionEvent::Dispatch(DispatchEvent::Admitted),
                    );
                    // Cleanup released its handle before handing off its namespace mutation.
                    self.grant_all_available_waits();
                }
                OperationTransition::Complete(completion) => {
                    self.retire_operation(index);
                    let _status = completion.notify();
                }
                OperationTransition::ForwardQueryRemove(forwarding) => {
                    self.retire_operation(index);
                    forwarding.queue();
                }
                OperationTransition::Retired => self.retire_operation(index),
            }
            break;
        }
    }

    /// Relinquishes the request's actor scheduling authority before invoking upper drivers.
    fn retire_operation(&self, index: usize) {
        self.release_intent(index);
        self.abandon_commit(index);
        self.retire_cancel_slot(index);
        #[cfg(not(test))]
        self.release_disk_accounting(index);
        let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index)) else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        if !self.with_scheduler(|scheduler| scheduler.complete(identity)) {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        self.grant_available_intents();
        self.grant_available_commit();
        self.grant_all_available_waits();
        self.grant_all_handle_turns();
    }

    /// Ends attribution only when no continuation or lower completion retains this slot.
    #[cfg(not(test))]
    fn release_disk_accounting(&self, index: usize) {
        let accounting = self.with_slots(|slots| {
            let payloads = &mut slots.payloads;
            payloads
                .get_mut(index)
                .unwrap_or_else(|| {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
                })
                .disk_accounting
                .take()
        });
        drop(accounting);
    }

    /// Observes the exact physical transfer after successful registration and before submission.
    #[cfg(not(test))]
    fn record_physical_io(&self, index: usize, transfer: super::lower::PhysicalIo) {
        self.with_slots(|slots| {
            let payloads = &mut slots.payloads;
            let slot = payloads.get(index).unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            });
            if let Some(accounting) = &slot.disk_accounting {
                accounting.record(transfer);
            }
        });
    }

    /// Detaches one top-level FILE_OBJECT lane while a post-publication checkpoint may continue.
    fn release_handle_lane(&self, index: usize) {
        let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index)) else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        if !self.with_scheduler(|scheduler| scheduler.release_handle_lane(identity)) {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
    }

    /// Delivers admission after every required earlier handle operation relinquishes its lane.
    fn grant_all_handle_turns(&self) {
        let mut ready = self.with_scheduler(|scheduler| scheduler.ready_handle_turns());
        while ready != 0 {
            let index = usize::try_from(ready.trailing_zeros()).unwrap_or_else(|_| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            });
            ready &= !slot_bit(index);
            let cancelled = self.cancellation_is_pending(index);
            self.with_slots(|slots| {
                let Some(identity) = slots.scheduler.grant_handle_turn(index) else {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                };
                match &mut slots.slot_mut(identity).payload {
                    SlotPayload::Ready { event, .. } => {
                        if cancelled {
                            *event = CompletionEvent::Dispatch(DispatchEvent::CancelRequested);
                        }
                    }
                    SlotPayload::OrderedMutation(_) => {}
                    _ => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
                }
                if !slots.scheduler.set_phase(identity, Phase::Ready) {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                }
            });
        }
    }

    /// Releases any resource set retained by one slot.
    fn release_intent(&self, index: usize) {
        let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index)) else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        if !self.with_scheduler(|scheduler| scheduler.release_intent(identity)) {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
    }

    /// Returns a pre-write commit grant to its mounted runtime.
    fn abandon_commit(&self, index: usize) {
        let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index)) else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        if let Some(acquisition) =
            self.with_scheduler(|scheduler| scheduler.abandon_commit(identity))
        {
            self.with_mounted_access(|access| {
                access.abandon_commit(acquisition);
            });
        }
    }

    /// Consumes scheduler grants before one allocation-free, revocable publication attempt.
    fn consume_publication_authority(&self, index: usize, authority: PublicationAuthority) {
        match authority {
            PublicationAuthority::Mutation { ticket } => {
                let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index))
                else {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                };
                if !self.with_scheduler(|scheduler| {
                    scheduler.consume_mutation_authority(identity, ticket)
                }) {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                }
            }
            PublicationAuthority::Checkpoint { .. } => {
                let Some(identity) = self.with_scheduler(|scheduler| scheduler.identity(index))
                else {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                };
                if !self
                    .with_scheduler(|scheduler| scheduler.checkpoint_authority_is_clear(identity))
                {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                }
            }
        }
    }

    /// Grants newly unblocked resource sets in stable FIFO order.
    fn grant_available_intents(&self) {
        self.grant_intents_in_fifo_order();
    }

    /// Grants the sole commit slot when checkpoint/journal-space state permits it.
    fn grant_available_commit(&self) {
        self.grant_next_commit();
    }

    /// Grants an already-satisfied visibility/checkpoint/barrier wait without probing its operation.
    fn grant_available_wait(&self, index: usize) {
        self.grant_wait_if_ready(index);
    }

    /// Rechecks every concrete gate after commit/checkpoint ownership changes.
    fn grant_all_available_waits(&self) {
        for index in self.with_scheduler(|scheduler| scheduler.active_indices()) {
            self.grant_wait_if_ready(index);
        }
    }

    /// Grants every resource request that is conflict-free without bypassing an earlier
    /// conflicting FIFO ticket.
    fn grant_intents_in_fifo_order(&self) {
        loop {
            let Some((identity, ticket, operation)) = self.with_slots(|slots| {
                let (identity, ticket) = slots.scheduler.grant_next_intent()?;
                Some((identity, ticket, slots.take_waiting(identity)))
            }) else {
                return;
            };
            self.set_ready_operation_event(
                identity.index(),
                operation,
                CompletionEvent::Dispatch(DispatchEvent::IntentGranted(
                    self.with_mounted_access(|access| access.grant_intent(ticket)),
                )),
            );
        }
    }

    /// Attempts every queued per-volume commit in FIFO order without blocking other volumes.
    fn grant_next_commit(&self) {
        let mut attempted = [false; MAX_OPERATIONS];
        loop {
            let Some((identity, ticket)) =
                self.with_scheduler(|scheduler| scheduler.next_commit_candidate(&attempted))
            else {
                return;
            };
            let index = identity.index();
            let Some(was_attempted) = attempted.get_mut(index) else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            };
            *was_attempted = true;
            let grant = self.with_slots(|slots| {
                let SlotPayload::Waiting(operation) = &slots.slot_mut(identity).payload else {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                };
                let candidate = operation.append_candidate();
                self.with_mounted_access(|access| access.acquire_commit(ticket, candidate))
            });
            let (operation, event) = match grant {
                Ok(Some(grant)) => self.with_slots(|slots| {
                    if !slots.scheduler.grant_commit(identity, grant.acquisition()) {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    }
                    (
                        slots.take_waiting(identity),
                        CompletionEvent::Dispatch(DispatchEvent::CommitGranted(grant)),
                    )
                }),
                Ok(None) => continue,
                Err(error) => self.with_slots(|slots| {
                    if !slots.scheduler.reject_commit(identity, ticket) {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                    }
                    (
                        slots.take_waiting(identity),
                        CompletionEvent::VolumeFailed(error),
                    )
                }),
            };
            self.set_ready_operation_event(index, operation, event);
        }
    }

    /// Evaluates each predicate under the sole actor, without nesting scheduler and volume borrows.
    /// # Errors
    /// Propagates failed durability, discard or ownership checks and an oplock conflict
    /// that requires the snapshot owner to release its reversible freeze.
    fn barrier_ready(&self, barrier: Barrier) -> DriverResult<bool> {
        if !matches!(barrier, Barrier::HandleRelease { .. }) {
            self.with_mounted_access(|access| access.seal_checkpoint());
        }
        match barrier {
            Barrier::VolumeDurability => {
                let pending = self.with_scheduler(|scheduler| scheduler.has_commit_work());
                self.with_mounted_access(|access| Ok(access.flush_ready()? && !pending))
            }
            Barrier::CheckpointDrain => {
                let has_commit_work = self.with_scheduler(|scheduler| scheduler.has_commit_work());
                self.with_mounted_access(|access| {
                    access.authorize_durability()?;
                    Ok(!has_commit_work && access.publication_is_idle())
                })
            }
            Barrier::SnapshotDrain => {
                let idle = self.with_mounted_access(|access| -> DriverResult<bool> {
                    access.authorize_durability()?;
                    Ok(access.publication_is_idle())
                })?;
                self.with_scheduler(|scheduler| scheduler.snapshot_ready(idle))
            }
            Barrier::SessionDrain => {
                let ownership_drained = self.with_scheduler(|scheduler| scheduler.ownership_idle());
                let drained = self.with_mounted_access(|access| access.session_work_drained());
                Ok(ownership_drained && drained)
            }
            Barrier::TrimAvailable => self.with_mounted_access(|access| access.trim_ready()),
            Barrier::MmpRelease => self.with_mounted_access(|access| access.mmp_close_ready()),
            Barrier::HandleRelease { observed } => Ok(self
                .with_mounted_access(|access| access.handle_release_generation())
                != observed),
        }
    }

    /// Grants one already-satisfied non-I/O gate without probing its operation.
    fn grant_wait_if_ready(&self, index: usize) {
        let Some(condition) = self.with_scheduler(|scheduler| scheduler.wait_condition(index))
        else {
            return;
        };
        let event = match condition {
            WaitCondition::Visibility { ticket } => self.with_mounted_access(|access| {
                CompletionEvent::grant_wait(access.try_grant_visibility(ticket), |grant| {
                    CompletionEvent::Dispatch(DispatchEvent::VisibilityGranted(grant))
                })
            }),
            WaitCondition::Checkpoint { epoch } => self.with_mounted_access(|access| {
                if access.current_epoch_sequence() != epoch {
                    // The successor owns the complete set of home images. Let
                    // the previous operation release its preallocated slot.
                    return Some(CompletionEvent::Dispatch(DispatchEvent::Admitted));
                }
                CompletionEvent::grant_wait(access.try_grant_checkpoint(epoch), |grant| {
                    CompletionEvent::Dispatch(DispatchEvent::CheckpointGranted(grant))
                })
            }),
            WaitCondition::Barrier(barrier) => {
                BarrierPermit::resolve(barrier, self.barrier_ready(barrier))
            }
            WaitCondition::SnapshotOpen => {
                if self.snapshot_open() {
                    self.resume_after_snapshot(index);
                }
                return;
            }
        };
        let Some(event) = event else {
            return;
        };
        let operation = self.with_slots(|slots| {
            let Some(identity) = slots.scheduler.grant_wait(index) else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            };
            slots.take_waiting(identity)
        });
        self.set_ready_operation_event(index, operation, event);
    }
}

#[expect(
    unsafe_code,
    reason = "callbacks publish through atomic inboxes and the cancel lock while the dedicated thread alone owns the scheduling state"
)]
// SAFETY: The stable device outlives each callback. Only the actor traverses detached links,
// owns the pending FIFO, advances slots and accesses the idle IRP cells. Neither cancel
// nor completion callbacks touch the reserve, including during synchronous completion.
unsafe impl Sync for CompletionReactor {}

/// Returns the single bit assigned to one validated bounded slot index.
fn slot_bit(index: usize) -> u64 {
    let shift = match u32::try_from(index) {
        Ok(shift) => shift,
        Err(_) => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
    };
    match 1_u64.checked_shl(shift) {
        Some(mask) => mask,
        None => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
    }
}

/// Maps pre-domain driver failures into the core operation failure domain.
fn driver_error_to_core(error: DriverError) -> ext4_core::Error {
    match error {
        DriverError::InsufficientResources | DriverError::InvalidBufferSize => {
            ext4_core::Error::OutOfMemory
        }
        DriverError::Core(error) => error,
        DriverError::VerifyRequired => ext4_core::Error::MediaVerificationRequired,
        DriverError::WrongVolume | DriverError::MediaReplaced => ext4_core::Error::MediaChanged,
        _ => ext4_core::Error::DeviceIo,
    }
}
