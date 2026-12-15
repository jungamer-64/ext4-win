//! FsRtl oplock-break delegation and reactor resumption ownership.

use alloc::boxed::Box;
#[cfg(not(test))]
use core::ffi::c_void;
use core::fmt;
use core::num::NonZeroU32;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicI32, AtomicU8, Ordering};
use ext4_core::{DirectoryNodeId, HardLinkNodeId, NodeId};
#[cfg(not(test))]
use wdk_sys::LIST_ENTRY;
use wdk_sys::{NTSTATUS, STATUS_PENDING};

use crate::state::OplockStreamLease;

#[cfg(not(test))]
use super::lifecycle::DelegatedIrp;
use super::lifecycle::OwnedIrp;
#[cfg(not(test))]
use super::lower::CompletionRundownLease;
use super::reactor::CompletionOperation;
#[cfg(not(test))]
use super::reactor::CompletionReactor;
#[cfg(not(test))]
use super::scheduler::SlotId;
use super::{CreateDeletion, CreateSharingCheck, OplockCreatePolicy};
#[cfg(not(test))]
use crate::kernel::fatal::KernelWideInconsistency;
#[cfg(not(test))]
use crate::kernel::ffi;
use crate::kernel::status::DriverError;
#[cfg(not(test))]
use crate::memory;

/// Semantic effect a child-namespace mutation has on one parent directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NamespaceParentOplockEffect {
    /// A vacant child name is created or an existing child name changes without removal semantics.
    Change,
    /// An existing child link is removed, renamed away, or replaced.
    Removal,
}

/// One exact parent-directory oplock requirement derived before the first filesystem write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NamespaceParentOplock {
    /// Directory node whose child namespace will change.
    parent: DirectoryNodeId,
    /// Strongest effect this mutation has on the parent.
    effect: NamespaceParentOplockEffect,
}

/// One FsRtl check that must complete before a namespace mutation stages ext4 writes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NamespaceOplockRequirement {
    /// Parent directory whose child namespace changes.
    Parent(NamespaceParentOplock),
    /// Another inode whose destination link the mutation removes.
    ///
    /// The check runs with the namespace IRP itself, whose FILE_OBJECT carries a different oplock
    /// key. FsRtl therefore withdraws handle caching and breaks batch or filter oplocks, letting
    /// their holders close before the replacement checks for remaining handles.
    Superseded(HardLinkNodeId),
}

impl NamespaceOplockRequirement {
    /// Node whose oplock grants are excluded and whose stream, if resident, is checked.
    pub(crate) fn node(self) -> NodeId {
        match self {
            Self::Parent(parent) => NodeId::Directory(parent.parent),
            Self::Superseded(target) => NodeId::from(target),
        }
    }

    /// FsRtl check for the stream retained for this requirement.
    pub(crate) const fn check(self, stream: OplockStreamLease) -> OplockCheck {
        match self {
            Self::Parent(NamespaceParentOplock {
                effect: NamespaceParentOplockEffect::Change,
                ..
            }) => OplockCheck::parent_change(stream),
            Self::Parent(NamespaceParentOplock {
                effect: NamespaceParentOplockEffect::Removal,
                ..
            }) => OplockCheck::parent_removal(stream),
            Self::Superseded(_) => OplockCheck::ordinary(stream),
        }
    }
}

/// Allocation-free, exact oplock requirements for one namespace mutation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NamespaceOplockPlan {
    /// First and always-present parent requirement.
    first: NamespaceParentOplock,
    /// Second parent requirement for a cross-directory rename.
    second: Option<NamespaceParentOplock>,
    /// Different inode whose destination link is replaced.
    superseded: Option<HardLinkNodeId>,
}

impl NamespaceOplockPlan {
    /// Upper bound on the requirements of one plan.
    pub(crate) const MAX_REQUIREMENTS: usize = 3;

    /// Creates one exact parent requirement for child creation, replacement, or removal.
    pub(crate) const fn single(
        parent: DirectoryNodeId,
        effect: NamespaceParentOplockEffect,
    ) -> Self {
        Self {
            first: NamespaceParentOplock { parent, effect },
            second: None,
            superseded: None,
        }
    }

    /// Creates a rename plan, coalescing a same-parent source and target to removal semantics.
    pub(crate) fn rename(
        source_parent: DirectoryNodeId,
        target_parent: DirectoryNodeId,
        target_effect: NamespaceParentOplockEffect,
    ) -> Self {
        let source = NamespaceParentOplock {
            parent: source_parent,
            effect: NamespaceParentOplockEffect::Removal,
        };
        if source_parent == target_parent {
            return Self::single(source_parent, NamespaceParentOplockEffect::Removal);
        }
        Self {
            first: source,
            second: Some(NamespaceParentOplock {
                parent: target_parent,
                effect: target_effect,
            }),
            superseded: None,
        }
    }

    /// Adds the stream check for another inode whose destination link this mutation replaces.
    pub(crate) const fn superseding(self, target: HardLinkNodeId) -> Self {
        Self {
            superseded: Some(target),
            ..self
        }
    }

    /// Requirement at `position` in deterministic parents-then-superseded order.
    pub(crate) fn requirement(self, position: usize) -> Option<NamespaceOplockRequirement> {
        let parents = match self.second {
            Some(_) => 2,
            None => 1,
        };
        match position {
            0 => Some(NamespaceOplockRequirement::Parent(self.first)),
            1 if parents == 2 => self.second.map(NamespaceOplockRequirement::Parent),
            position if position == parents => {
                self.superseded.map(NamespaceOplockRequirement::Superseded)
            }
            _ => None,
        }
    }
}

/// An owner flush may use the last writeback slot. If an unrelated request using
/// that slot would itself need an acknowledgment, fail it before any write or flush.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BreakWait {
    /// FsRtl can retain this operation through its asynchronous completion callback.
    Allow,
    /// A break can be initiated but this operation cannot wait for it.
    PreserveWriteback,
}

impl BreakWait {
    /// Only the overflow slot is restricted. Regular writeback can still pend normally.
    fn for_slot(index: usize) -> Self {
        if super::scheduler::ExecutionClass::Writeback
            .slots()
            .contains(&index)
        {
            Self::PreserveWriteback
        } else {
            Self::Allow
        }
    }

    /// Preserve every request-specific check including parent and sharing semantics.
    fn flags(self, requested: u32) -> u32 {
        match self {
            Self::Allow => requested,
            Self::PreserveWriteback => requested | wdk_sys::OPLOCK_FLAG_COMPLETE_IF_OPLOCKED,
        }
    }

    /// Only caller-requested nonblocking CREATE may consume an in-progress success.
    fn outcome(self, status: NTSTATUS) -> NTSTATUS {
        match (self, status) {
            (Self::PreserveWriteback, wdk_sys::STATUS_OPLOCK_BREAK_IN_PROGRESS) => {
                wdk_sys::STATUS_DEVICE_BUSY
            }
            _ => status,
        }
    }
}

/// One stream-retaining oplock check prepared before the IRP leaves driver ownership.
#[derive(Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code,
        reason = "host tests cannot execute the WDK-only FsRtl delegation that consumes these fields"
    )
)]
pub(crate) struct OplockCheck {
    /// Stream lifetime authority spanning any asynchronous break wait.
    stream: OplockStreamLease,
    /// FsRtl operation flags derived from decoded request semantics.
    flags: u32,
}

impl OplockCheck {
    /// Builds an ordinary break check for a handle mutation.
    pub(crate) const fn ordinary(stream: OplockStreamLease) -> Self {
        Self { stream, flags: 0 }
    }

    /// Builds the parent-directory break check required before removing a file or link.
    pub(crate) const fn parent_removal(stream: OplockStreamLease) -> Self {
        Self {
            stream,
            flags: parent_removal_oplock_flags(),
        }
    }

    /// Builds the parent-directory check required before changing a child namespace entry.
    pub(crate) const fn parent_change(stream: OplockStreamLease) -> Self {
        Self {
            stream,
            flags: parent_change_oplock_flags(),
        }
    }

    /// Builds the break check selected by an existing-stream create request.
    pub(crate) fn create(
        stream: OplockStreamLease,
        policy: OplockCreatePolicy,
        sharing: CreateSharingCheck,
    ) -> Self {
        Self {
            stream,
            flags: create_oplock_flags(policy, sharing),
        }
    }

    /// Invokes the native SEH boundary with a stable completion envelope.
    /// # Safety
    ///
    /// `irp` must be the live top-level request delegated by the stable `continuation`, and both
    /// must remain valid through synchronous return or the matching FsRtl callbacks.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the stable envelope and delegated IRP are the audited native oplock-call boundary"
    )]
    unsafe fn submit(
        &self,
        irp: NonNull<wdk_sys::IRP>,
        continuation: NonNull<c_void>,
        wait: BreakWait,
    ) -> (NTSTATUS, bool) {
        let (status, admitted) = unsafe {
            // SAFETY: The envelope owns this stream lease and delegated IRP until native return or
            // callback publication, and its stable allocation is supplied as `continuation`.
            self.stream
                .stream_context()
                .check_oplock(irp, wait.flags(self.flags), continuation)
        };
        (wait.outcome(status), admitted)
    }
}

/// Sharing is an observation for break selection, never proof that a later open is admissible.
fn create_oplock_flags(policy: OplockCreatePolicy, sharing: CreateSharingCheck) -> u32 {
    let completion = match policy {
        OplockCreatePolicy::CompleteIfOplocked => wdk_sys::OPLOCK_FLAG_COMPLETE_IF_OPLOCKED,
        _ => 0,
    };
    completion
        | match sharing {
            CreateSharingCheck::Compatible => 0,
            CreateSharingCheck::Conflict => wdk_sys::OPLOCK_FLAG_BREAKING_FOR_SHARING_VIOLATION,
        }
}

/// Cleanup releases handle byte locks and its oplock outside the actor, retaining IRP ownership.
#[derive(Debug)]
pub(crate) struct CleanupOplock {
    /// The native call retains the stream while the terminal IRP retains the FILE_OBJECT.
    stream: OplockStreamLease,
    /// Create-time deletion is independent of later disposition changes.
    deletion: CreateDeletion,
    /// Exact handle identity retained by the suspended cleanup IRP.
    file: crate::state::KernelFileObject,
    /// Original requestor identity used by FsRtl byte-range locks.
    requestor: super::RequestorProcess,
}
impl CleanupOplock {
    /// Captures the exact cleanup release authority before native worker transfer.
    pub(crate) const fn new(
        stream: OplockStreamLease,
        deletion: CreateDeletion,
        file: crate::state::KernelFileObject,
        requestor: super::RequestorProcess,
    ) -> Self {
        Self {
            stream,
            deletion,
            file,
            requestor,
        }
    }
    /// Releases byte-range locks, then runs oplock cleanup even if unlocking failed. The
    /// worker keeps completion authority and continues with cache and handle releases.
    /// # Errors
    /// A pending oplock result violates the synchronous contract. A negative oplock status
    /// takes precedence over the unlock result; otherwise the unlock result is returned.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the passive envelope retains both the cleanup IRP and exact stream through this synchronous call"
        )
    )]
    pub(super) fn execute(self, irp: NonNull<wdk_sys::IRP>) -> Result<(), DriverError> {
        let unlocked = self
            .stream
            .stream_context()
            .unlock_all(self.file.as_non_null(), self.requestor.as_non_null());
        let flags = cleanup_oplock_flags(self.deletion);
        #[cfg(not(test))]
        let status = unsafe {
            // SAFETY: The worker owns this retained stream and live cleanup IRP; native code verifies its major.
            self.stream.stream_context().cleanup_oplock(irp, flags)
        };
        #[cfg(test)]
        let status = {
            let _retained = (&self.stream, irp, flags);
            wdk_sys::STATUS_SUCCESS
        };
        if status == STATUS_PENDING {
            Err(DriverError::InternalInvariantViolation)
        } else if status < wdk_sys::STATUS_SUCCESS {
            Err(DriverError::OplockFailure(status))
        } else {
            unlocked
        }
    }
}

/// Projects the create-time deletion contract into the cleanup-only FsRtl flag.
const fn cleanup_oplock_flags(deletion: CreateDeletion) -> u32 {
    match deletion {
        CreateDeletion::Retain => 0,
        CreateDeletion::DeleteOnClose | CreateDeletion::KernelPagingDeleteOnClose => {
            wdk_sys::OPLOCK_FLAG_CLOSING_DELETE_ON_CLOSE
        }
    }
}

/// Projects final cleanup deletion into the mandatory parent-oplock flags.
const fn parent_removal_oplock_flags() -> u32 {
    wdk_sys::OPLOCK_FLAG_PARENT_OBJECT | wdk_sys::OPLOCK_FLAG_REMOVING_FILE_OR_LINK
}

/// Projects child creation/change into the parent-object FsRtl contract.
const fn parent_change_oplock_flags() -> u32 {
    wdk_sys::OPLOCK_FLAG_PARENT_OBJECT
}

/// Backout authority created only after FsRtl establishes a create-time atomic oplock.
///
/// The reservation must be consumed either by successful handle publication or by one synchronous
/// backout using the same create IRP. Production drop treats any third outcome as ownership
/// corruption rather than attempting a fallible native call from a finalizer.
#[derive(Debug)]
pub(crate) struct AtomicOplockReservation {
    /// Retained stream and unconsumed backout authority.
    stream: Option<OplockStreamLease>,
}

/// Validates the synchronous status contract shared by atomic establishment and backout.
/// # Errors
///
/// Returns an invariant failure for asynchronous transfer or preserves any exact native rejection.
fn classify_atomic_oplock_status(status: NTSTATUS) -> Result<(), DriverError> {
    if status == wdk_sys::STATUS_SUCCESS {
        Ok(())
    } else if status == STATUS_PENDING {
        Err(DriverError::InternalInvariantViolation)
    } else {
        Err(DriverError::OplockFailure(status))
    }
}

impl AtomicOplockReservation {
    /// Establishes the oplock encoded by the exact live create IRP.
    /// # Errors
    ///
    /// Busy stream admission reports `STATUS_OPLOCK_NOT_GRANTED`. Only `STATUS_SUCCESS`
    /// establishes the reservation. Pending violates the synchronous contract; every other
    /// status is preserved in `OplockFailure`.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the retained FCB includes this provisional share in open_count while the native reservation only borrows the create IRP and leaves completion with its owner"
        )
    )]
    pub(crate) fn acquire(
        stream: OplockStreamLease,
        open_count: NonZeroU32,
        owned: &OwnedIrp,
    ) -> Result<Self, DriverError> {
        #[cfg(not(test))]
        let status = unsafe {
            // SAFETY: `owned` is the unique live create IRP, and `stream` retains the FCB whose
            // admitted share count is supplied for this synchronous request.
            stream
                .stream_context()
                .reserve_create_oplock(owned.external_irp_identity(), open_count.get())
        };
        #[cfg(test)]
        let status = {
            let _: (NonZeroU32, &OwnedIrp) = (open_count, owned);
            wdk_sys::STATUS_SUCCESS
        };
        classify_atomic_oplock_status(status)?;
        Ok(Self {
            stream: Some(stream),
        })
    }

    /// Reports whether this backout authority belongs to the exact provisional FCB claim.
    pub(crate) fn identifies(&self, fcb: NonNull<crate::state::FileControlBlock>) -> bool {
        self.stream
            .as_ref()
            .is_some_and(|stream| stream.identifies(fcb))
    }

    /// Consumes backout authority after the matching handle has been published successfully.
    pub(crate) fn publish(mut self) {
        drop(self.stream.take());
    }

    /// Reverts the reservation before the matching create IRP is completed with failure.
    /// # Errors
    ///
    /// NativeAdmissionDenied retains the reservation before native entry and permits retry.
    /// Every native return consumes it, including an uncertain failure that must not be retried.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the one-shot reservation and live create IRP cross the audited FsRtl backout boundary"
        )
    )]
    pub(crate) fn backout(&mut self, owned: &OwnedIrp) -> Result<(), DriverError> {
        let stream = self
            .stream
            .as_ref()
            .ok_or(DriverError::InternalInvariantViolation)?;
        #[cfg(not(test))]
        let status = stream
            .stream_context()
            .with_control_resource(owned.external_irp_identity(), |irp| unsafe {
                // SAFETY: The retained reservation, create IRP and same-thread exclusive resource
                // enclose this one native backout. Denial leaves the reservation unconsumed.
                stream.stream_context().backout_atomic_oplock(irp)
            })
            .map_err(|_| DriverError::NativeAdmissionDenied)?;
        #[cfg(test)]
        let status = {
            let _retained = (stream, owned);
            wdk_sys::STATUS_SUCCESS
        };
        drop(self.stream.take());
        classify_atomic_oplock_status(status)
    }
}

#[cfg(not(test))]
impl Drop for AtomicOplockReservation {
    fn drop(&mut self) {
        if self.stream.is_some() {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
    }
}

/// Operation boundary that receives the unique IRP only after FsRtl returns completion routing.
#[cfg_attr(
    test,
    expect(
        dead_code,
        reason = "host tests type-check this boundary but cannot invoke the WDK completion callback"
    )
)]
pub(crate) trait OplockContinuation: fmt::Debug + Send + 'static {
    /// Restores operation state with the exact IRP and machine-readable oplock result.
    fn resume_after_oplock(
        self: Box<Self>,
        owned: OwnedIrp,
        status: NTSTATUS,
    ) -> Box<dyn CompletionOperation>;
}

/// Stable envelope has not entered either FsRtl callback.
const OPLOCK_PREPARED: u8 = 0;
/// FsRtl invoked pre-post and owns the queued IRP.
const OPLOCK_POSTED: u8 = 1;
/// The unique completion callback is publishing its result.
const OPLOCK_COMPLETION_CLAIMED: u8 = 2;
/// Status publication is complete and reactor reclamation is legal.
const OPLOCK_COMPLETED: u8 = 3;

/// Atomic callback protocol shared by the FsRtl call site, callbacks, and reactor.
#[derive(Debug)]
struct OplockCallbackProtocol {
    /// PREPARED -> POSTED -> COMPLETION_CLAIMED -> COMPLETED.
    state: AtomicU8,
    /// Exact IRP status published before the completed state becomes observable.
    status: AtomicI32,
}

impl OplockCallbackProtocol {
    /// Creates one callback protocol before any native effect can occur.
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(OPLOCK_PREPARED),
            status: AtomicI32::new(STATUS_PENDING),
        }
    }

    /// Publishes the unique pre-post callback before FsRtl queues the IRP.
    fn mark_posted(&self) -> bool {
        self.state
            .compare_exchange(
                OPLOCK_PREPARED,
                OPLOCK_POSTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Publishes one completion status only after the matching pre-post callback.
    fn mark_completed(&self, status: NTSTATUS) -> bool {
        if self
            .state
            .compare_exchange(
                OPLOCK_POSTED,
                OPLOCK_COMPLETION_CLAIMED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        self.status.store(status, Ordering::Relaxed);
        self.state.store(OPLOCK_COMPLETED, Ordering::Release);
        true
    }

    /// Reports whether native submission returned without invoking either callback.
    fn is_prepared(&self) -> bool {
        self.state.load(Ordering::Acquire) == OPLOCK_PREPARED
    }

    /// Reports whether FsRtl published the pre-post boundary for a pending return.
    fn was_posted(&self) -> bool {
        matches!(
            self.state.load(Ordering::Acquire),
            OPLOCK_POSTED | OPLOCK_COMPLETION_CLAIMED | OPLOCK_COMPLETED
        )
    }

    /// Returns the exact completion status only after its release publication.
    fn completed_status(&self) -> Option<NTSTATUS> {
        (self.state.load(Ordering::Acquire) == OPLOCK_COMPLETED)
            .then(|| self.status.load(Ordering::Relaxed))
    }
}

/// Allocation failure that preserves all pre-effect ownership values.
#[cfg(not(test))]
pub(super) struct OplockPreparationError {
    /// Exact allocation failure.
    error: DriverError,
    /// Check that never reached FsRtl.
    check: OplockCheck,
    /// IRP whose driver completion authority was never delegated.
    owned: OwnedIrp,
    /// Operation waiting for the check result.
    suspended: Box<dyn OplockContinuation>,
}

#[cfg(not(test))]
impl OplockPreparationError {
    /// Recovers the exact allocation failure and every unconsumed authority.
    pub(super) fn into_parts(
        self,
    ) -> (
        DriverError,
        OplockCheck,
        OwnedIrp,
        Box<dyn OplockContinuation>,
    ) {
        (self.error, self.check, self.owned, self.suspended)
    }
}

/// Result of submitting one stable envelope to FsRtl.
#[cfg(not(test))]
pub(super) enum OplockSubmission {
    /// FsRtl returned synchronously and the actor still owns the envelope.
    Immediate {
        /// Stable envelope whose delegated IRP can be reclaimed immediately.
        envelope: Box<OplockEnvelope>,
        /// Exact non-pending status returned by FsRtl.
        status: NTSTATUS,
    },
    /// FsRtl owns the raw envelope until its wait-completion callback publishes it.
    Pending,
    /// Main-resource admission denied before FsRtl observed the IRP.
    Deferred(Box<OplockEnvelope>),
}

/// Non-owning cancellation identity published only while FsRtl retains an oplock wait.
#[cfg(not(test))]
#[derive(Clone, Copy)]
pub(super) struct PublishedOplockRequest {
    /// Stable continuation allocation used to validate slot detachment.
    envelope: NonNull<OplockEnvelope>,
    /// Exact top-level IRP whose cancel routine is temporarily owned by FsRtl.
    irp: NonNull<wdk_sys::IRP>,
}

#[cfg(not(test))]
impl fmt::Debug for PublishedOplockRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PublishedOplockRequest(..)")
    }
}

#[cfg(not(test))]
impl PublishedOplockRequest {
    /// Reports whether this slot payload names the completed stable continuation.
    pub(super) fn identifies(self, envelope: NonNull<OplockEnvelope>) -> bool {
        self.envelope == envelope
    }

    /// Asks the I/O Manager to invoke the FsRtl-owned cancel routine for this exact IRP.
    /// # Safety
    ///
    /// The active `Phase::Oplock` slot must still retain this publication and its envelope.
    #[expect(
        unsafe_code,
        reason = "the active slot retains the exact top-level IRP through the FsRtl wait"
    )]
    pub(super) unsafe fn cancel(self) {
        let _cancel_was_observed = unsafe {
            // SAFETY: The FsRtl wait retains this top-level IRP until its completion callback.
            ffi::IoCancelIrp(self.irp.as_ptr())
        };
    }
}

/// Stable oplock continuation transferred actor -> FsRtl -> reactor inbox.
#[cfg(not(test))]
#[repr(C)]
pub(super) struct OplockEnvelope {
    /// First-field intrusive node used only after wait completion.
    node: core::cell::UnsafeCell<LIST_ENTRY>,
    /// Reactor retained by `rundown` until inbox reclamation.
    reactor: NonNull<CompletionReactor>,
    /// Exact bounded slot generation that submitted this check.
    identity: SlotId,
    /// Completion destination lifetime authority.
    rundown: CompletionRundownLease,
    /// Stream-owned oplock and its deferred lifetime lease.
    check: Option<OplockCheck>,
    /// Driver completion authority retained until the native call starts.
    owned: Option<OwnedIrp>,
    /// Context retained without completion authority while FsRtl owns the IRP.
    delegated: Option<DelegatedIrp>,
    /// Operation resumed only after exact IRP ownership returns.
    suspended: Option<Box<dyn OplockContinuation>>,
    /// Exact callback state and `IRP.IoStatus.Status` publication.
    callback: OplockCallbackProtocol,
    /// Finite pre-effect resource retry policy.
    retries: super::scheduler::NativeAdmissionBudget,
}

#[cfg(not(test))]
impl fmt::Debug for OplockEnvelope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OplockEnvelope")
            .field("identity", &self.identity)
            .field("callback", &self.callback)
            .finish_non_exhaustive()
    }
}

#[cfg(not(test))]
impl OplockEnvelope {
    /// Allocates every continuation value before an oplock break can be initiated.
    /// # Errors
    ///
    /// Returns the allocation failure together with every unconsumed pre-effect authority.
    #[expect(
        clippy::result_large_err,
        reason = "allocation failure must return the unconsumed IRP and continuation without another allocation"
    )]
    pub(super) fn try_new(
        reactor: NonNull<CompletionReactor>,
        identity: SlotId,
        check: OplockCheck,
        owned: OwnedIrp,
        suspended: Box<dyn OplockContinuation>,
        rundown: CompletionRundownLease,
    ) -> Result<Box<Self>, OplockPreparationError> {
        memory::boxed_try_map(
            (check, owned, suspended, rundown),
            |(check, owned, suspended, rundown)| Self {
                node: core::cell::UnsafeCell::new(LIST_ENTRY::default()),
                reactor,
                identity,
                rundown,
                check: Some(check),
                owned: Some(owned),
                delegated: None,
                suspended: Some(suspended),
                callback: OplockCallbackProtocol::new(),
                retries: super::scheduler::NativeAdmissionBudget::new(),
            },
        )
        .map_err(|failure| {
            let (error, (check, owned, suspended, _rundown)) = failure.into_parts();
            OplockPreparationError {
                error,
                check,
                owned,
                suspended,
            }
        })
    }

    /// Reclaims a fully allocated envelope before its oplock-break effect boundary.
    pub(super) fn cancel_before_submit(
        mut envelope: Box<Self>,
    ) -> (OplockCheck, OwnedIrp, Box<dyn OplockContinuation>) {
        if !envelope.callback.is_prepared() || envelope.delegated.is_some() {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        let check = envelope.check.take().unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        let owned = envelope.owned.take().unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        let suspended = envelope.suspended.take().unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        (check, owned, suspended)
    }

    /// Creates the slot's non-owning cancellation identity before native delegation begins.
    pub(super) fn publication(&self) -> PublishedOplockRequest {
        let owned = self.owned.as_ref().unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        PublishedOplockRequest {
            envelope: NonNull::from(self),
            irp: owned.external_irp_identity(),
        }
    }

    /// Restores driver cancellation while a pre-effect admission timer owns this envelope.
    pub(super) fn restore_cancellation(&mut self, cancel: NonNull<super::ActiveCancelEnvelope>) {
        self.owned
            .as_mut()
            .unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            })
            .install_active_cancellation(cancel);
    }

    /// Removes driver cancel authority, transfers the stable allocation, and calls FsRtl once.
    #[expect(
        unsafe_code,
        reason = "submission hands the raw stable envelope to the FsRtl oplock package, which retains it until native return or callback publication"
    )]
    pub(super) fn submit(mut envelope: Box<Self>) -> OplockSubmission {
        let owned = envelope.owned.take().unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        let wait = BreakWait::for_slot(envelope.identity.index());
        let delegated = owned.delegate_to_fsrtl();
        let irp = delegated.irp();
        envelope.delegated = Some(delegated);
        let raw = Box::into_raw(envelope);
        let continuation = NonNull::new(raw.cast::<c_void>()).unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        let check = unsafe {
            // SAFETY: `raw` is the live stable box just transferred above.
            (*raw).check.as_ref()
        }
        .unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        let (status, admitted) = unsafe {
            // SAFETY: The stable box retains the check, delegated IRP, continuation, and rundown
            // through native return or callback publication.
            check.submit(irp, continuation, wait)
        };
        if !admitted {
            let mut envelope = unsafe {
                // SAFETY: No native delegation occurred; this actor still owns the allocation.
                Box::from_raw(raw)
            };
            if envelope.retries.defer().is_ok() {
                let delegated = envelope.delegated.take().unwrap_or_else(|| {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
                });
                envelope.owned = Some(delegated.reclaim());
                return OplockSubmission::Deferred(envelope);
            }
            return OplockSubmission::Immediate {
                envelope,
                status: wdk_sys::STATUS_IO_TIMEOUT,
            };
        }
        if status == STATUS_PENDING {
            let was_posted = unsafe {
                // SAFETY: `raw` remains owned by FsRtl or the queued completion envelope here.
                (*raw).callback.was_posted()
            };
            if !was_posted {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
            return OplockSubmission::Pending;
        }
        let envelope = unsafe {
            // SAFETY: A non-pending return retains caller ownership and invokes neither callback.
            Box::from_raw(raw)
        };
        if !envelope.callback.is_prepared() {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        OplockSubmission::Immediate { envelope, status }
    }

    /// Projects the first-field inbox node while preserving access to the complete allocation.
    pub(super) fn node_ptr(envelope: NonNull<Self>) -> *mut LIST_ENTRY {
        envelope.as_ptr().cast()
    }

    /// Recovers an envelope from its first-field intrusive node.
    /// # Safety
    ///
    /// `node` must have been removed exactly once from the oplock-completion inbox and retain
    /// complete-allocation provenance established by [`Self::node_ptr`].
    #[expect(
        unsafe_code,
        reason = "the oplock completion inbox is intrusive, so the envelope is recovered from its embedded list node by pointer conversion"
    )]
    pub(super) unsafe fn from_node(node: NonNull<LIST_ENTRY>) -> NonNull<Self> {
        node.cast()
    }

    /// Returns the exact scheduler identity retained across FsRtl ownership.
    pub(super) const fn identity(&self) -> SlotId {
        self.identity
    }

    /// Reclaims an immediate non-pending return into driver ownership.
    pub(super) fn reclaim_immediate(
        envelope: Box<Self>,
        status: NTSTATUS,
    ) -> (OwnedIrp, Box<dyn OplockContinuation>, NTSTATUS) {
        Self::reclaim(envelope, OPLOCK_PREPARED, status)
    }

    /// Reclaims a wait-completion callback publication into driver ownership.
    pub(super) fn reclaim_completed(
        envelope: Box<Self>,
    ) -> (OwnedIrp, Box<dyn OplockContinuation>, NTSTATUS) {
        let status = envelope.callback.completed_status().unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        Self::reclaim(envelope, OPLOCK_COMPLETED, status)
    }

    /// Consumes one callback state and returns the exact driver-owned IRP continuation.
    fn reclaim(
        mut envelope: Box<Self>,
        expected_state: u8,
        status: NTSTATUS,
    ) -> (OwnedIrp, Box<dyn OplockContinuation>, NTSTATUS) {
        let state_matches = match expected_state {
            OPLOCK_PREPARED => envelope.callback.is_prepared(),
            OPLOCK_COMPLETED => envelope.callback.completed_status().is_some(),
            _ => false,
        };
        if !state_matches || envelope.owned.is_some() {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        drop(envelope.check.take());
        let delegated = envelope.delegated.take().unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        let suspended = envelope.suspended.take().unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        (delegated.reclaim(), suspended, status)
    }
}

#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "ownership is transferred exclusively between actor, FsRtl callbacks, and reactor inbox"
)]
// SAFETY: All callback-shared mutation is atomic; non-atomic fields are consumed only after the
// matching ownership transfer and completion-inbox removal.
unsafe impl Send for OplockEnvelope {}

/// Records that FsRtl is about to queue this exact top-level IRP for an oplock break.
/// # Safety
///
/// `context` must be the stable envelope passed to FsRtl for this exact live `irp`, and FsRtl may
/// invoke this callback exactly once before queueing it.
#[cfg(not(test))]
#[unsafe(no_mangle)]
#[expect(
    unsafe_code,
    reason = "prepost borrows the raw FsRtl context to match the retained IRP and mark it posted before queueing"
)]
pub unsafe extern "system" fn ext4win_oplock_prepost(context: *mut c_void, irp: wdk_sys::PIRP) {
    let envelope = NonNull::new(context.cast::<OplockEnvelope>()).unwrap_or_else(|| {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
    });
    let envelope = unsafe {
        // SAFETY: FsRtl invokes this before queuing the still-live stable continuation.
        envelope.as_ref()
    };
    let delegated = envelope.delegated.as_ref().unwrap_or_else(|| {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
    });
    if irp != delegated.irp().as_ptr() || !envelope.callback.mark_posted() {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    }
}

/// Returns one posted IRP to the reactor after the oplock break wait finishes or is cancelled.
/// # Safety
///
/// `context` must be the original allocation pointer of the posted envelope for this exact live
/// `irp`, and FsRtl may invoke this callback exactly once after retiring its wait/cancel ownership.
#[cfg(not(test))]
#[unsafe(no_mangle)]
#[expect(
    unsafe_code,
    reason = "wait completion reads the matched IRP status, then transfers the completed envelope from FsRtl to the reactor"
)]
pub unsafe extern "system" fn ext4win_oplock_wait_complete(
    context: *mut c_void,
    irp: wdk_sys::PIRP,
) {
    let envelope_address = NonNull::new(context.cast::<OplockEnvelope>()).unwrap_or_else(|| {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
    });
    let envelope = unsafe {
        // SAFETY: FsRtl uniquely owns the stable continuation until this completion callback.
        envelope_address.as_ref()
    };
    let delegated = envelope.delegated.as_ref().unwrap_or_else(|| {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
    });
    if irp != delegated.irp().as_ptr() {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    }
    let status_block = unsafe {
        // SAFETY: Equality with the retained delegated IRP proves this live completed status block.
        &(*irp).IoStatus
    };
    let status = unsafe {
        // SAFETY: FsRtl completed the status arm before invoking this completion callback.
        status_block.__bindgen_anon_1.Status
    };
    if !envelope.callback.mark_completed(status) {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    }
    let reactor = envelope.reactor;
    unsafe {
        // SAFETY: The completed envelope retains this destination until publication takes its
        // own lease. The original allocation pointer retains write authority for inbox reclamation;
        // the shared observation above is no longer accessed after this ownership transfer.
        CompletionReactor::enqueue_oplock_completion(reactor, envelope_address);
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::{
        NamespaceOplockPlan, NamespaceOplockRequirement, NamespaceParentOplock,
        NamespaceParentOplockEffect, OplockCallbackProtocol, classify_atomic_oplock_status,
        cleanup_oplock_flags, parent_change_oplock_flags, parent_removal_oplock_flags,
    };
    use crate::irp::CreateDeletion;
    use crate::kernel::status::DriverError;
    use ext4_core::DirectoryNodeId;

    #[test]
    fn create_break_flags_preserve_sharing_and_completion_semantics() {
        use crate::irp::{CreateSharingCheck, OplockCreatePolicy};
        assert_eq!(
            super::create_oplock_flags(
                OplockCreatePolicy::Ordinary,
                CreateSharingCheck::Compatible
            ),
            0
        );
        assert_eq!(
            super::create_oplock_flags(OplockCreatePolicy::Ordinary, CreateSharingCheck::Conflict),
            0x80
        );
        assert_eq!(
            super::create_oplock_flags(
                OplockCreatePolicy::CompleteIfOplocked,
                CreateSharingCheck::Conflict
            ),
            0x81
        );
    }

    #[test]
    fn overflow_writeback_cannot_consume_break_in_progress_as_write_authority() {
        use crate::irp::ExecutionClass;
        let ordinary = super::BreakWait::for_slot(ExecutionClass::Ordinary.slots().start);
        let reserve = super::BreakWait::for_slot(ExecutionClass::Writeback.slots().start);
        assert_eq!(ordinary.flags(0), 0);
        assert_eq!(reserve.flags(0), wdk_sys::OPLOCK_FLAG_COMPLETE_IF_OPLOCKED);
        assert_eq!(
            ordinary.outcome(wdk_sys::STATUS_OPLOCK_BREAK_IN_PROGRESS),
            wdk_sys::STATUS_OPLOCK_BREAK_IN_PROGRESS
        );
        assert_eq!(
            reserve.outcome(wdk_sys::STATUS_OPLOCK_BREAK_IN_PROGRESS),
            wdk_sys::STATUS_DEVICE_BUSY
        );
        for status in [
            wdk_sys::STATUS_SUCCESS,
            wdk_sys::STATUS_PENDING,
            wdk_sys::STATUS_ACCESS_DENIED,
        ] {
            assert_eq!(reserve.outcome(status), status);
        }
    }

    #[test]
    fn atomic_oplock_statuses_are_synchronous_and_exact() {
        assert_eq!(
            classify_atomic_oplock_status(wdk_sys::STATUS_SUCCESS),
            Ok(())
        );
        assert_eq!(
            classify_atomic_oplock_status(wdk_sys::STATUS_PENDING),
            Err(DriverError::InternalInvariantViolation)
        );
        assert_eq!(
            classify_atomic_oplock_status(wdk_sys::STATUS_CANNOT_BREAK_OPLOCK),
            Err(DriverError::OplockFailure(
                wdk_sys::STATUS_CANNOT_BREAK_OPLOCK
            ))
        );
    }

    #[test]
    fn cleanup_oplock_flags_follow_create_time_deletion() {
        assert_eq!(cleanup_oplock_flags(CreateDeletion::Retain), 0);
        assert_eq!(
            cleanup_oplock_flags(CreateDeletion::DeleteOnClose),
            wdk_sys::OPLOCK_FLAG_CLOSING_DELETE_ON_CLOSE
        );
    }

    #[test]
    fn parent_removal_oplock_flags_are_exact() {
        assert_eq!(
            parent_removal_oplock_flags(),
            wdk_sys::OPLOCK_FLAG_PARENT_OBJECT | wdk_sys::OPLOCK_FLAG_REMOVING_FILE_OR_LINK
        );
    }

    #[test]
    fn parent_change_oplock_flags_are_exact() {
        assert_eq!(
            parent_change_oplock_flags(),
            wdk_sys::OPLOCK_FLAG_PARENT_OBJECT
        );
    }

    #[test]
    fn namespace_oplock_plans_are_effect_and_order_exact() {
        let one =
            NamespaceOplockPlan::single(DirectoryNodeId::ROOT, NamespaceParentOplockEffect::Change);
        assert_eq!(
            one.requirement(0),
            Some(NamespaceOplockRequirement::Parent(NamespaceParentOplock {
                parent: DirectoryNodeId::ROOT,
                effect: NamespaceParentOplockEffect::Change,
            }))
        );
        assert_eq!(one.requirement(1), None);

        let same_parent = NamespaceOplockPlan::rename(
            DirectoryNodeId::ROOT,
            DirectoryNodeId::ROOT,
            NamespaceParentOplockEffect::Change,
        );
        assert_eq!(
            same_parent.requirement(0),
            Some(NamespaceOplockRequirement::Parent(NamespaceParentOplock {
                parent: DirectoryNodeId::ROOT,
                effect: NamespaceParentOplockEffect::Removal,
            }))
        );
        assert_eq!(same_parent.requirement(1), None);
    }

    #[test]
    fn callback_protocol_is_single_path_and_status_preserving() {
        let protocol = OplockCallbackProtocol::new();
        assert!(protocol.is_prepared());
        assert!(protocol.completed_status().is_none());
        assert!(!protocol.mark_completed(wdk_sys::STATUS_CANCELLED));

        assert!(protocol.mark_posted());
        assert!(protocol.was_posted());
        assert!(!protocol.mark_posted());
        assert!(protocol.mark_completed(wdk_sys::STATUS_CANCELLED));
        assert_eq!(protocol.completed_status(), Some(wdk_sys::STATUS_CANCELLED));
        assert!(!protocol.mark_completed(wdk_sys::STATUS_SUCCESS));
    }
}
