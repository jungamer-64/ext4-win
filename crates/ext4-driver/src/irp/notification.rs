//! Preallocated outer completions. Paging and verification DPCs progress independently of workers.

use core::{
    cell::UnsafeCell,
    ptr::NonNull,
    sync::atomic::{AtomicU8, Ordering},
};

#[cfg(not(test))]
use super::lifecycle::KernelIrp;
use super::lower::{CompletionRundown, CompletionRundownLease};
#[cfg(not(test))]
use crate::kernel::ffi;
#[cfg(not(test))]
use crate::kernel::volume_event::VolumeNotification;
use crate::{
    kernel::{
        fatal::KernelWideInconsistency,
        status::{DriverError, DriverResult},
    },
    memory::KernelVec,
    state::KernelDevice,
};

/// Pending cancellations cannot depend on an operation finishing or freeing
/// a worker. Their resident completion carries no file-system work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NotificationClass {
    /// Each operation retains a permit through its terminal transition.
    Operation(super::scheduler::ExecutionClass),
    /// A DPC drains status-prepared IRPs even when all operation permits are held.
    PendingCancel,
}

/// Fixed per-class notification capacity, independent of scheduler slot identities.
pub(super) struct NotificationPool {
    /// Final-address slots; acquisition cannot move or extend this allocation.
    slots: KernelVec<NotificationSlot>,
}

impl NotificationPool {
    /// Allocates all native work items before the device accepts requests.
    /// # Errors
    /// Returns allocation failure without publishing any slot.
    pub(super) fn try_new(
        device: KernelDevice,
        reactor: NonNull<super::reactor::CompletionReactor>,
    ) -> DriverResult<Self> {
        let mut slots = KernelVec::try_with_capacity(super::scheduler::MAX_OPERATIONS)?;
        for class in [
            super::scheduler::ExecutionClass::Ordinary,
            super::scheduler::ExecutionClass::Writeback,
            super::scheduler::ExecutionClass::Release,
            super::scheduler::ExecutionClass::Verification,
            super::scheduler::ExecutionClass::Paging,
            super::scheduler::ExecutionClass::Finalization,
        ] {
            for _ in class.slots() {
                slots
                    .push_reserved_owned(NotificationSlot::try_new(
                        device,
                        reactor,
                        NotificationClass::Operation(class),
                    )?)
                    .map_err(|failure| failure.into_parts().0)?;
            }
        }
        // The device ownership slot has no upper IRP. Its share of the notification
        // budget covers cancellation of never-started requests.
        slots
            .push_reserved_owned(NotificationSlot::try_new(
                device,
                reactor,
                NotificationClass::PendingCancel,
            )?)
            .map_err(|failure| failure.into_parts().0)?;
        let pool = Self { slots };
        #[cfg(not(test))]
        for slot in pool.slots.iter() {
            slot.initialize_callback();
        }
        Ok(pool)
    }

    /// Reserves one notification through its terminal callback, independently of actor slots.
    /// # Errors
    /// Propagates rundown reference exhaustion. Closed rundown returns
    /// `InvalidDeviceRequest`; no free slot of the requested class returns `DeviceBusy`,
    /// even if another class still has room.
    #[expect(
        unsafe_code,
        reason = "atomic reservation grants unique payload access and the rundown lease pins the pool"
    )]
    pub(super) fn reserve(
        &self,
        rundown: &CompletionRundown,
        class: NotificationClass,
    ) -> DriverResult<NotificationPermit> {
        let lease = rundown
            .acquire()?
            .ok_or(DriverError::InvalidDeviceRequest)?;
        let candidates = || self.slots.iter().filter(|slot| slot.class == class);
        // Only a full class needs release notifications. Before reporting busy,
        // revisit every candidate to cover releases during the first scan.
        let slot = candidates()
            .find(|slot| slot.availability.try_claim())
            .or_else(|| candidates().find(|slot| slot.availability.claim_or_arm()))
            .ok_or(DriverError::DeviceBusy)?;
        unsafe {
            // SAFETY: The successful reservation exclusively owns this slot until release.
            *slot.rundown.get() = Some(lease);
        }
        Ok(NotificationPermit {
            delivery: Delivery::Class,
            slot: NonNull::from(slot),
        })
    }
}

/// The sole reserving actor can sleep when its class is full. A release
/// racing with registration either provides the slot or owes the actor a
/// wake. One actor scan can cover several releases.
#[derive(Debug)]
struct NotificationAvailability(AtomicU8);

impl NotificationAvailability {
    const FREE: u8 = 0;
    const HELD: u8 = 1;
    const WAKE_ON_RELEASE: u8 = 2;

    const fn new() -> Self {
        Self(AtomicU8::new(Self::FREE))
    }

    /// Acquiring FREE observes the previous owner's final payload accesses.
    fn try_claim(&self) -> bool {
        self.0
            .compare_exchange(Self::FREE, Self::HELD, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    /// No separate check of availability may intervene between registration
    /// and the decision to wait. An earlier registration covers repeated scans.
    fn claim_or_arm(&self) -> bool {
        self.0
            .update(Ordering::AcqRel, Ordering::Relaxed, |state| match state {
                Self::FREE => Self::HELD,
                Self::HELD | Self::WAKE_ON_RELEASE => Self::WAKE_ON_RELEASE,
                _ => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
            })
            == Self::FREE
    }

    /// Publishes reuse and consumes any wake obligation in one transition.
    fn release(&self) -> bool {
        match self.0.swap(Self::FREE, Ordering::AcqRel) {
            Self::HELD => false,
            Self::WAKE_ON_RELEASE => true,
            _ => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
        }
    }

    fn is_free(&self) -> bool {
        self.0.load(Ordering::Acquire) == Self::FREE
    }
}

/// One work item reused only after the previous callback has finished all slot access.
struct NotificationSlot {
    /// Immutable reservation class; callback storage is selected from this same constructor input.
    class: NotificationClass,
    /// Actor wake destination retained by stored or callback-owned rundown.
    #[cfg(not(test))]
    reactor: NonNull<super::reactor::CompletionReactor>,
    /// Native callback storage whose queue matches the request's progress responsibility.
    callback: NotificationCallback,
    /// The owner and the actor's request for a wake share one modification order.
    availability: NotificationAvailability,
    /// Destination lifetime retained even while the reactor has no active operation for this IRP.
    rundown: UnsafeCell<Option<CompletionRundownLease>>,
    /// Terminal notification installed once immediately before queue publication.
    #[cfg(not(test))]
    job: UnsafeCell<Option<NotificationJob>>,
}

/// Ordinary slots handle both status-only queries and requests that require
/// a passive worker. The same permit excludes concurrent use of either queue.
enum NotificationCallback {
    /// Handle finalization, writeback and lock release retain passive execution.
    Worker(NonNull<wdk_sys::_IO_WORKITEM>),
    /// Paging and verification must progress independently of blocked workers.
    Dispatch(UnsafeCell<wdk_sys::KDPC>),
    /// Metadata queries borrow no paging or verification capacity.
    Ordinary {
        /// Other ordinary requests can deliver volume events or delegate to FsRtl.
        worker: NonNull<wdk_sys::_IO_WORKITEM>,
        /// Only the I/O Manager completion runs in this resident callback.
        query: UnsafeCell<wdk_sys::KDPC>,
    },
}

/// Only a prepared query status can use the ordinary slot's DPC. Captured
/// mappings, requestor state and actor borrows must be retired before queueing.
#[derive(Clone, Copy, Debug)]
enum Delivery {
    /// Use the queue required by the reserved execution class.
    Class,
    /// Return a completed metadata query independently of passive worker availability.
    Query,
}

impl Delivery {
    const fn for_request(request: &super::PreparedRequest) -> Self {
        use super::PreparedRequest;
        match request {
            PreparedRequest::QueryInformation(_)
            | PreparedRequest::QueryOpen(_)
            | PreparedRequest::StatInformation { .. }
            | PreparedRequest::QueryVolumeInformation(_)
            | PreparedRequest::QuerySecurity { .. } => Self::Query,
            _ => Self::Class,
        }
    }
}

/// Queue identity copied before native publication can release and reuse the slot.
#[derive(Debug, Eq, PartialEq)]
enum CallbackTarget {
    /// Passive callback can deliver a volume event or transfer an IRP to a lower device.
    Worker(NonNull<wdk_sys::_IO_WORKITEM>),
    /// Resident status-only callback.
    Dispatch(*mut wdk_sys::KDPC),
}

impl NotificationCallback {
    /// # Errors
    /// Returns insufficient resources if the device cannot reserve a passive work item.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the initializing device remains alive through pool construction and destruction"
        )
    )]
    fn try_new(device: KernelDevice, class: NotificationClass) -> DriverResult<Self> {
        use super::scheduler::ExecutionClass;
        let dpc = || UnsafeCell::new(wdk_sys::KDPC::default());
        if matches!(
            class,
            NotificationClass::PendingCancel
                | NotificationClass::Operation(
                    ExecutionClass::Paging | ExecutionClass::Verification
                )
        ) {
            return Ok(Self::Dispatch(dpc()));
        }
        #[cfg(not(test))]
        let worker = unsafe {
            // SAFETY: The initializing device outlives the slot and no callback is published.
            ffi::IoAllocateWorkItem(device.as_ptr())
        };
        #[cfg(not(test))]
        let worker = NonNull::new(worker).ok_or(DriverError::InsufficientResources)?;
        #[cfg(test)]
        let worker = {
            let _device = device;
            NonNull::dangling()
        };
        Ok(match class {
            NotificationClass::Operation(ExecutionClass::Ordinary) => Self::Ordinary {
                worker,
                query: dpc(),
            },
            _ => Self::Worker(worker),
        })
    }

    /// Selects among the queues owned by this slot. Paging and verification
    /// are never redirected to a worker by an ordinary completion policy.
    fn target(&self, delivery: Delivery) -> CallbackTarget {
        match (self, delivery) {
            (Self::Dispatch(dpc), _) | (Self::Ordinary { query: dpc, .. }, Delivery::Query) => {
                CallbackTarget::Dispatch(dpc.get())
            }
            (Self::Worker(worker), _) | (Self::Ordinary { worker, .. }, Delivery::Class) => {
                CallbackTarget::Worker(*worker)
            }
        }
    }
}

/// Mutually exclusive terminal ownership selected before the actor releases its slot.
#[cfg(not(test))]
enum NotificationJob {
    /// The volume event owns its ordering relative to IRP completion outside the actor.
    Volume(KernelIrp, wdk_sys::NTSTATUS, VolumeNotification),
    /// Notify upper drivers of a prepared status.
    Complete(KernelIrp, wdk_sys::NTSTATUS),
    /// Submit the original query-remove IRP; lower drivers then own completion.
    QueryRemove(super::lifecycle::PnpSubmission),
    /// FsRtl retains the IRP until its completion callback queues the reserved worker.
    AwaitFileLock(KernelIrp),
}

impl NotificationSlot {
    /// # Safety
    /// Only the unique permit owner can return a slot after removing any queued
    /// job. Reuse can start before this method returns. The caller keeps the
    /// returned rundown lease until all notification work is complete.
    #[expect(
        unsafe_code,
        reason = "the unique permit transfers the stored lifetime lease before the callback can be reused"
    )]
    unsafe fn return_capacity(&self) -> CompletionRundownLease {
        let lease = unsafe {
            // SAFETY: The caller owns the sole permit and has detached its job.
            (&mut *self.rundown.get()).take()
        }
        .unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        });
        #[cfg(not(test))]
        let reactor = self.reactor;
        if self.availability.release() {
            #[cfg(not(test))]
            unsafe {
                // SAFETY: The extracted lease pins the reactor independently of slot reuse.
                reactor.as_ref().notification_released();
            }
        }
        lease
    }

    /// Allocates the native work item while device initialization owns rollback.
    /// # Errors
    /// Returns insufficient resources if the I/O Manager cannot allocate a work item.
    fn try_new(
        device: KernelDevice,
        reactor: NonNull<super::reactor::CompletionReactor>,
        class: NotificationClass,
    ) -> DriverResult<Self> {
        #[cfg(test)]
        let _reactor = reactor;
        let callback = NotificationCallback::try_new(device, class)?;
        Ok(Self {
            class,
            #[cfg(not(test))]
            reactor,
            callback,
            availability: NotificationAvailability::new(),
            rundown: UnsafeCell::new(None),
            #[cfg(not(test))]
            job: UnsafeCell::new(None),
        })
    }
    /// Initializes resident DPC identity only after all slots occupy their final allocation.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "pool construction retains exclusive final-address DPC initialization authority"
    )]
    fn initialize_callback(&self) {
        if let NotificationCallback::Dispatch(dpc)
        | NotificationCallback::Ordinary { query: dpc, .. } = &self.callback
        {
            unsafe {
                // SAFETY: This resident slot will never move and no request can yet acquire it.
                ffi::KeInitializeDpc(
                    dpc.get(),
                    Some(notify_at_dispatch_level),
                    core::ptr::from_ref(self).cast_mut().cast(),
                );
            }
        }
    }
}

impl Drop for NotificationSlot {
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "reactor teardown joins dispatch and drains notification rundown before destroying work items"
        )
    )]
    fn drop(&mut self) {
        if !self.availability.is_free() {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        #[cfg(not(test))]
        if let NotificationCallback::Worker(work_item)
        | NotificationCallback::Ordinary {
            worker: work_item, ..
        } = &self.callback
        {
            unsafe {
                // SAFETY: Rollback or completed rundown proves the work item is not queued.
                ffi::IoFreeWorkItem(work_item.as_ptr());
            }
        }
        // Joined notification rundown and DPC drain precede resident storage release.
    }
}

/// Unique reserved terminal worker retained across FsRtl byte-range lock waiting.
#[derive(Debug)]
#[cfg(not(test))]
pub(crate) struct FileLockCompletion {
    /// The permit's lease retains the notification pool through synchronous or delayed completion.
    permit: NotificationPermit,
}

#[cfg(not(test))]
impl FileLockCompletion {
    /// Transfers this reservation to the exact consuming FsRtl request.
    /// # Safety
    /// The caller must own this live lock-control IRP and immediately delegate it to FsRtl with
    /// the returned context. Its registered completion routine must consume the context once.
    #[expect(
        unsafe_code,
        reason = "typed completion ownership is transferred once to the native callback context"
    )]
    pub(crate) unsafe fn into_context(
        self,
        irp: NonNull<wdk_sys::IRP>,
    ) -> NonNull<core::ffi::c_void> {
        let slot = unsafe {
            // SAFETY: The unique permit retains this reserved, not-yet-published slot.
            self.permit.slot.as_ref()
        };
        unsafe {
            // SAFETY: No callback owns the slot until the immediately following FsRtl delegation.
            *slot.job.get() = Some(NotificationJob::AwaitFileLock(KernelIrp { irp }));
        }
        let context = self.permit.slot.cast();
        core::mem::forget(self);
        context
    }
}

/// Transfers FsRtl's prepared terminal status to its already reserved outer notification worker.
/// # Safety
/// `context` must be the context consumed from FileLockCompletion for this exact IRP. FsRtl must
/// have ended its cancellation/wait ownership and may invoke this completion exactly once.
#[unsafe(no_mangle)]
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the native lock completion returns unique IRP and notification-slot ownership"
)]
pub(crate) unsafe extern "C" fn ext4win_complete_file_lock(
    context: wdk_sys::PVOID,
    irp: wdk_sys::PIRP,
) -> wdk_sys::NTSTATUS {
    let permit = NotificationPermit {
        delivery: Delivery::Class,
        slot: NonNull::new(context.cast()).unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        }),
    };
    let slot = unsafe {
        // SAFETY: FsRtl transferred the unique reserved slot to this callback.
        permit.slot.as_ref()
    };
    let job = unsafe {
        // SAFETY: The native wait owner excluded all other payload access until this callback.
        (&mut *slot.job.get()).take()
    };
    let Some(NotificationJob::AwaitFileLock(identity)) = job else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    if identity.as_ptr() != irp {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    }
    let status_block = unsafe {
        // SAFETY: Equality with the retained identity proves this live completed status block.
        &(*identity.as_ptr()).IoStatus
    };
    let status = unsafe {
        // SAFETY: FsRtl initialized the terminal NTSTATUS arm before invoking completion.
        status_block.__bindgen_anon_1.Status
    };
    // Queueing is allocation-free and invokes no upper driver on the FsRtl/actor stack.
    permit.queue(identity, status);
    // This callback accepted terminal ownership. Request failure is already in IoStatus;
    // callback success preserves the byte-range package's own grant/failure decision.
    wdk_sys::STATUS_SUCCESS
}

/// Unique callback reservation transferred from an admitted IRP to terminal notification.
#[derive(Debug)]
pub(super) struct NotificationPermit {
    /// Binding a captured request selects a terminal callback without changing its budget.
    delivery: Delivery,
    /// Slot retained by its stored rundown lease until this permit releases it.
    slot: NonNull<NotificationSlot>,
}

#[expect(
    unsafe_code,
    reason = "the permit exclusively owns the slot and its lease pins the pool across thread transfer"
)]
// SAFETY: Only the unique permit may access slot payloads. Moving it transfers that authority.
unsafe impl Send for NotificationPermit {}

#[cfg(not(test))]
impl NotificationPermit {
    /// Uses the request's reserved PASSIVE_LEVEL worker for an advisory committed-volume event.
    fn queue_volume(self, irp: KernelIrp, status: wdk_sys::NTSTATUS, event: VolumeNotification) {
        self.queue_job(NotificationJob::Volume(irp, status, event));
    }
    /// Queues terminal notification after actor borrows, cancellation and handle lanes are gone.
    pub(super) fn queue(self, irp: KernelIrp, status: wdk_sys::NTSTATUS) {
        self.queue_job(NotificationJob::Complete(irp, status));
    }

    /// Uses the reserved worker to transfer an original PnP request outside the actor.
    pub(super) fn queue_query_remove(self, forwarding: super::lifecycle::PnpSubmission) {
        self.queue_job(NotificationJob::QueryRemove(forwarding));
    }

    /// Publishes the sole consuming action to the callback reserved at admission.
    #[expect(
        unsafe_code,
        reason = "the unique notification permit publishes one retained job to the native queue"
    )]
    fn queue_job(self, job: NotificationJob) {
        let slot = unsafe {
            // SAFETY: This permit retains and exclusively owns the reserved slot.
            self.slot.as_ref()
        };
        let target = slot.callback.target(match &job {
            NotificationJob::Complete(..) => self.delivery,
            NotificationJob::Volume(..) | NotificationJob::QueryRemove(_) => Delivery::Class,
            NotificationJob::AwaitFileLock(_) => {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            }
        });
        unsafe {
            // SAFETY: The slot is not queued, and this is its sole terminal job publication.
            *slot.job.get() = Some(job);
        }
        let context = self.slot.as_ptr().cast();
        core::mem::forget(self);
        match target {
            CallbackTarget::Worker(work_item) => {
                unsafe {
                    // SAFETY: The unique permit owns an unqueued work item and its retained job.
                    ffi::IoQueueWorkItem(
                        work_item.as_ptr(),
                        Some(notify_irp),
                        wdk_sys::_WORK_QUEUE_TYPE::DelayedWorkQueue,
                        context,
                    );
                }
            }
            CallbackTarget::Dispatch(dpc) => {
                let queued = unsafe {
                    // SAFETY: The unique permit owns this resident unqueued DPC and its retained job.
                    ffi::KeInsertQueueDpc(dpc, core::ptr::null_mut(), core::ptr::null_mut())
                };
                if queued == 0 {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                }
            }
        }
    }
}

impl Drop for NotificationPermit {
    #[expect(
        unsafe_code,
        reason = "exclusive permit destruction releases its slot before the final pool lifetime lease"
    )]
    fn drop(&mut self) {
        let slot = unsafe {
            // SAFETY: This unique permit retains the pool through the stored rundown lease.
            self.slot.as_ref()
        };
        unsafe {
            // SAFETY: An unpublished permit has no queued job and will not be accessed again.
            drop(slot.return_capacity());
        }
    }
}

/// Copies terminal ownership out and releases callback storage before upper-driver reentry.
/// # Safety
/// `context` must identify the unique occupied slot published by `NotificationPermit::queue_job`.
/// The worker or DPC must take that job and its rundown lease exactly once.
#[expect(
    unsafe_code,
    reason = "native callback entry owns all reserved payloads until atomic slot release"
)]
#[cfg(not(test))]
unsafe fn take_notification(context: wdk_sys::PVOID) -> (NotificationJob, CompletionRundownLease) {
    let slot = NonNull::<NotificationSlot>::new(context.cast()).unwrap_or_else(|| {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
    });
    let slot = unsafe {
        // SAFETY: Native publication transferred sole slot ownership and the rundown lease.
        slot.as_ref()
    };
    let job = unsafe {
        // SAFETY: Queue publication initialized the job, and the permit excludes all other access.
        (&mut *slot.job.get()).take()
    }
    .unwrap_or_else(|| KernelWideInconsistency::completion_reactor_state_corruption().bugcheck());
    let lease = unsafe {
        // SAFETY: The callback consumed the permit and its sole job before enabling reuse.
        slot.return_capacity()
    };
    (job, lease)
}

/// Completes an IRP or forwards a query-remove request on the passive worker.
/// # Safety
/// `context` must be the worker slot transferred by `NotificationPermit::queue_job` with a
/// completion, volume event or query-remove job and its live rundown lease.
#[expect(
    unsafe_code,
    reason = "the I/O Manager transfers the queued permit to this PASSIVE_LEVEL callback"
)]
#[cfg(not(test))]
unsafe extern "C" fn notify_irp(_device: wdk_sys::PDEVICE_OBJECT, context: wdk_sys::PVOID) {
    let (job, lease) = unsafe {
        // SAFETY: Work queue entry receives the unique published notification slot.
        take_notification(context)
    };
    // No slot access follows release; reentrant completion may reuse the same work item.
    match job {
        NotificationJob::Volume(irp, status, event) => {
            event.complete(|| {
                let _status = irp.finish_completion(status);
            });
        }
        NotificationJob::Complete(irp, status) => {
            let _status = irp.finish_completion(status);
        }
        NotificationJob::QueryRemove(forwarding) => forwarding.submit(),
        NotificationJob::AwaitFileLock(_) => {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
    }
    drop(lease);
}

/// Terminal routing for a selected operation or cancellation before admission.
#[derive(Debug)]
#[cfg(not(test))]
pub(super) enum IrpNotification {
    /// Upper completion must run outside the actor's state transition.
    Reserved(NotificationPermit),
    /// Actor-originated cancellation retains an IRP backlog until a worker can consume it.
    Deferred(NonNull<super::reactor::CompletionReactor>),
}
#[cfg(not(test))]
impl IrpNotification {
    /// The actor has transferred the captured request and its permit together.
    /// Cancellation outside actor admission has no reserved callback to rebind.
    pub(super) fn bind(mut self, request: &super::PreparedRequest) -> Self {
        if let Self::Reserved(permit) = &mut self {
            permit.delivery = Delivery::for_request(request);
        }
        self
    }

    /// Volume transitions always own a reserved ordinary worker; dispatch rejections cannot
    /// publish transitions and paging requests never carry volume events.
    pub(super) fn queue_volume(
        self,
        irp: KernelIrp,
        status: wdk_sys::NTSTATUS,
        event: Option<VolumeNotification>,
    ) {
        let Some(event) = event else {
            self.queue(irp, status);
            return;
        };
        match self {
            Self::Reserved(permit) => permit.queue_volume(irp, status, event),
            Self::Deferred(_) => {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            }
        }
    }
    /// Requests cancelled before admission use the independent completion backlog.
    #[expect(
        unsafe_code,
        reason = "the actor is the sole producer of deferred queue completions and retains its own lifetime"
    )]
    pub(super) fn queue(self, irp: KernelIrp, status: wdk_sys::NTSTATUS) {
        match self {
            Self::Reserved(permit) => permit.queue(irp, status),
            Self::Deferred(reactor) => unsafe {
                // SAFETY: Deferred routing is created only during this retaining actor's transition.
                reactor.as_ref().defer_notification(irp);
            },
        }
    }
    /// Retains the admitted worker while FsRtl owns conflict waiting and cancellation.
    pub(super) fn for_file_lock(self) -> FileLockCompletion {
        match self {
            Self::Reserved(permit) => FileLockCompletion { permit },
            Self::Deferred(_) => {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            }
        }
    }

    /// Query removal uses its admitted worker to cross the actor boundary.
    pub(super) fn queue_query_remove(self, forwarding: super::lifecycle::PnpSubmission) {
        match self {
            Self::Reserved(permit) => permit.queue_query_remove(forwarding),
            Self::Deferred(_) => {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            }
        }
    }
}

/// Returns prepared status without waiting for passive workers, including I/O Manager verify.
/// # Safety
/// `context` must be the resident DPC slot published for a `Complete` job with its rundown
/// lease. Volume notifications and query-remove forwarding belong to the passive worker.
#[expect(
    unsafe_code,
    reason = "the DPC owns a status-prepared IRP and resident notification slot"
)]
#[cfg(not(test))]
unsafe extern "C" fn notify_at_dispatch_level(
    _dpc: *mut wdk_sys::KDPC,
    context: wdk_sys::PVOID,
    _first: wdk_sys::PVOID,
    _second: wdk_sys::PVOID,
) {
    let (job, lease) = unsafe {
        // SAFETY: DPC publication uniquely transferred this DPC slot and its lifetime lease.
        take_notification(context)
    };
    let NotificationJob::Complete(irp, status) = job else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    let _status = irp.finish_completion(status);
    drop(lease);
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
mod tests {
    use super::*;
    use crate::irp::scheduler::{ExecutionClass, MAX_OPERATIONS};

    #[test]
    fn release_racing_with_a_full_class_either_wakes_or_grants_the_actor() {
        let slot = NotificationAvailability::new();
        assert!(slot.try_claim());
        assert!(!slot.try_claim());
        // Release wins between the two scans. The actor takes the slot immediately.
        assert!(!slot.release());
        assert!(slot.claim_or_arm());
        // Registration wins on the next exhaustion, including repeated wakeups
        // for other classes before the callback returns.
        assert!(!slot.claim_or_arm());
        assert!(!slot.claim_or_arm());
        assert!(slot.release());
        assert!(slot.try_claim());
        assert!(!slot.release());
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the local device survives pool destruction and reserved slots retain their rundown leases"
    )]
    fn notification_classes_reserve_complete_budgets_and_reuse_released_capacity()
    -> DriverResult<()> {
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let device = unsafe {
            // SAFETY: The fixture retains this initialized device through pool destruction.
            KernelDevice::from_raw(&raw mut device)
        }
        .ok_or(DriverError::InternalInvariantViolation)?;
        // Host construction does not initialize or queue native callbacks.
        let pool = NotificationPool::try_new(device, NonNull::dangling())?;
        let rundown = CompletionRundown::try_new()?;
        let mut held = KernelVec::try_with_capacity(MAX_OPERATIONS)?;
        let mut active_dpcs = alloc::collections::BTreeSet::new();
        let classes = [
            ExecutionClass::Ordinary,
            ExecutionClass::Writeback,
            ExecutionClass::Release,
            ExecutionClass::Verification,
            ExecutionClass::Paging,
            ExecutionClass::Finalization,
        ];
        for class in classes {
            for _ in class.slots() {
                let permit = pool.reserve(&rundown, NotificationClass::Operation(class))?;
                let slot = unsafe {
                    // SAFETY: This unique permit and rundown lease retain the reserved slot.
                    permit.slot.as_ref()
                };
                let query = Delivery::for_request(&crate::irp::PreparedRequest::QueryInformation(
                    crate::irp::DataIoKind::Handle,
                ));
                let volume = Delivery::for_request(
                    &crate::irp::PreparedRequest::QueryVolumeInformation(None),
                );
                let create = Delivery::for_request(&crate::irp::PreparedRequest::Create);
                let default = slot.callback.target(permit.delivery);
                assert_eq!(slot.callback.target(create), default);
                let progress =
                    matches!(class, ExecutionClass::Paging | ExecutionClass::Verification);
                assert_eq!(matches!(default, CallbackTarget::Dispatch(_)), progress);
                let status = slot.callback.target(query);
                assert_eq!(slot.callback.target(volume), status);
                if progress || class == ExecutionClass::Ordinary {
                    let CallbackTarget::Dispatch(dpc) = status else {
                        return Err(DriverError::InternalInvariantViolation);
                    };
                    assert!(active_dpcs.insert(dpc));
                } else {
                    assert_eq!(status, default);
                }
                held.push_reserved_owned(permit)
                    .map_err(|failure| failure.into_parts().0)?;
            }
            assert!(matches!(
                pool.reserve(&rundown, NotificationClass::Operation(class)),
                Err(DriverError::DeviceBusy)
            ));
        }
        let pending = pool.reserve(&rundown, NotificationClass::PendingCancel)?;
        // SAFETY: The held permit keeps this initialized slot and its DPC resident.
        let callback = unsafe { &pending.slot.as_ref().callback };
        let CallbackTarget::Dispatch(dpc) = callback.target(Delivery::Class) else {
            return Err(DriverError::InternalInvariantViolation);
        };
        assert!(active_dpcs.insert(dpc));
        drop(pending);
        drop(held);
        for class in classes {
            let permit = pool.reserve(&rundown, NotificationClass::Operation(class))?;
            drop(permit);
        }
        unsafe {
            // SAFETY: Every permit has released its lease and no callback was queued.
            rundown.close_and_wait();
        }
        assert!(matches!(
            pool.reserve(
                &rundown,
                NotificationClass::Operation(ExecutionClass::Finalization)
            ),
            Err(DriverError::InvalidDeviceRequest)
        ));
        Ok(())
    }
}
