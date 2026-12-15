//! Preallocated outer completions. Paging and verification DPCs progress independently of workers.

use core::{
    cell::UnsafeCell,
    ptr::NonNull,
    sync::atomic::{AtomicBool, Ordering},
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
                    .push_reserved_owned(NotificationSlot::try_new(device, reactor, class)?)
                    .map_err(|failure| failure.into_parts().0)?;
            }
        }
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
        class: super::scheduler::ExecutionClass,
    ) -> DriverResult<NotificationPermit> {
        let lease = rundown
            .acquire()?
            .ok_or(DriverError::InvalidDeviceRequest)?;
        for slot in self.slots.iter() {
            if slot.class != class {
                continue;
            }
            if slot
                .occupied
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                unsafe {
                    // SAFETY: The successful reservation exclusively owns this slot until release.
                    *slot.rundown.get() = Some(lease);
                }
                return Ok(NotificationPermit {
                    slot: NonNull::from(slot),
                });
            }
        }
        Err(DriverError::DeviceBusy)
    }
}

/// One work item reused only after the previous callback has finished all slot access.
struct NotificationSlot {
    /// Immutable reservation class; callback storage is selected from this same constructor input.
    class: super::scheduler::ExecutionClass,
    /// Actor wake destination retained by stored or callback-owned rundown.
    #[cfg(not(test))]
    reactor: NonNull<super::reactor::CompletionReactor>,
    /// Native callback storage whose queue matches the request's progress responsibility.
    callback: NotificationCallback,
    /// Exclusive reservation spanning actor admission through native notification publication.
    occupied: AtomicBool,
    /// Destination lifetime retained even while the reactor has no active operation for this IRP.
    rundown: UnsafeCell<Option<CompletionRundownLease>>,
    /// Terminal notification installed once immediately before queue publication.
    #[cfg(not(test))]
    job: UnsafeCell<Option<NotificationJob>>,
}

/// Paging and verification complete independently of blocking native work.
#[cfg_attr(
    test,
    expect(
        dead_code,
        reason = "host reservation tests select callback classes without invoking native work items or DPCs"
    )
)]
enum NotificationCallback {
    /// Ordinary and terminal handle notifications may call PASSIVE_LEVEL native routines.
    Worker(NonNull<wdk_sys::_IO_WORKITEM>),
    /// Resident final-address DPC storage for status-only completion.
    Dpc(UnsafeCell<wdk_sys::KDPC>),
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
    /// Allocates the native work item while device initialization owns rollback.
    /// # Errors
    /// Returns insufficient resources if the I/O Manager cannot allocate a work item.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the initializing device remains alive through pool construction and destruction"
        )
    )]
    fn try_new(
        device: KernelDevice,
        reactor: NonNull<super::reactor::CompletionReactor>,
        class: super::scheduler::ExecutionClass,
    ) -> DriverResult<Self> {
        #[cfg(test)]
        let _native_identities = (device, reactor);
        let callback = if class.completes_at_dispatch_level() {
            NotificationCallback::Dpc(UnsafeCell::new(wdk_sys::KDPC::default()))
        } else {
            #[cfg(not(test))]
            let work_item = unsafe {
                // SAFETY: Initialization retains this live device; no callback is published.
                ffi::IoAllocateWorkItem(device.as_ptr())
            };
            #[cfg(not(test))]
            let work_item = NonNull::new(work_item).ok_or(DriverError::InsufficientResources)?;
            #[cfg(test)]
            let work_item = NonNull::dangling();
            NotificationCallback::Worker(work_item)
        };
        Ok(Self {
            class,
            #[cfg(not(test))]
            reactor,
            callback,
            occupied: AtomicBool::new(false),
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
        if let NotificationCallback::Dpc(dpc) = &self.callback {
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
        if self.occupied.load(Ordering::Acquire) {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        #[cfg(not(test))]
        if let NotificationCallback::Worker(work_item) = &self.callback {
            unsafe {
                // SAFETY: Rollback or completed rundown proves the work item is not queued.
                ffi::IoFreeWorkItem(work_item.as_ptr());
            }
        }
        // Paging DPC storage is resident; joined notification rundown and DPC drain precede drop.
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

    /// Publishes the sole consuming action; its preallocated work item cannot fail admission.
    #[expect(
        unsafe_code,
        reason = "the unique notification permit publishes one retained job to the native queue"
    )]
    fn queue_job(self, job: NotificationJob) {
        let slot = unsafe {
            // SAFETY: This permit retains and exclusively owns the reserved slot.
            self.slot.as_ref()
        };
        unsafe {
            // SAFETY: The slot is not queued, and this is its sole terminal job publication.
            *slot.job.get() = Some(job);
        }
        let context = self.slot.as_ptr().cast();
        // Copy only native queue identity before publication permits callback-driven slot reuse.
        let (work_item, dpc) = match &slot.callback {
            NotificationCallback::Worker(work_item) => (Some(*work_item), core::ptr::null_mut()),
            NotificationCallback::Dpc(dpc) => (None, dpc.get()),
        };
        core::mem::forget(self);
        if let Some(work_item) = work_item {
            unsafe {
                // SAFETY: The unique permit owns an unqueued work item and its retained job.
                ffi::IoQueueWorkItem(
                    work_item.as_ptr(),
                    Some(notify_irp),
                    wdk_sys::_WORK_QUEUE_TYPE::DelayedWorkQueue,
                    context,
                );
            }
        } else {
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
        let lease = unsafe {
            // SAFETY: No actor or callback can concurrently access this reserved payload.
            (&mut *slot.rundown.get()).take()
        };
        if lease.is_none() {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        slot.occupied.store(false, Ordering::Release);
        // No slot access is permitted beyond this point: another dispatch may reuse it, and
        // releasing rundown may permit pool destruction. WDK dequeues before callback entry.
        drop(lease);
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
    let permit = NotificationPermit {
        slot: NonNull::new(context.cast()).unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        }),
    };
    let slot = unsafe {
        // SAFETY: The work queue transferred sole permit ownership to this invocation.
        permit.slot.as_ref()
    };
    let job = unsafe {
        // SAFETY: Queue publication initialized the job, and the permit excludes all other access.
        (&mut *slot.job.get()).take()
    }
    .unwrap_or_else(|| KernelWideInconsistency::completion_reactor_state_corruption().bugcheck());
    let lease = unsafe {
        // SAFETY: This callback uniquely owns payloads before the slot is released.
        (&mut *slot.rundown.get()).take()
    }
    .unwrap_or_else(|| KernelWideInconsistency::completion_reactor_state_corruption().bugcheck());
    let reactor = slot.reactor;
    slot.occupied.store(false, Ordering::Release);
    core::mem::forget(permit);
    unsafe {
        // SAFETY: Callback-owned rundown pins the actor after slot reuse is enabled.
        reactor.as_ref().notification_released();
    }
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

/// Routing distinguishes actor ownership from a never-started queue rejection.
#[derive(Debug)]
#[cfg(not(test))]
pub(super) enum IrpNotification {
    /// Upper completion must run outside the actor's state transition.
    Worker(NotificationPermit),
    /// Queue removal owns completion outside the actor and needs no worker.
    Dispatch,
    /// Actor-originated cancellation retains an IRP backlog until a worker can consume it.
    Deferred(NonNull<super::reactor::CompletionReactor>),
}
#[cfg(not(test))]
impl IrpNotification {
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
            Self::Worker(permit) => permit.queue_volume(irp, status, event),
            Self::Dispatch | Self::Deferred(_) => {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            }
        }
    }
    /// Dispatch routes complete immediately; actor routes consume their prepared worker.
    #[expect(
        unsafe_code,
        reason = "the actor is the sole producer of deferred queue completions and retains its own lifetime"
    )]
    pub(super) fn queue(self, irp: KernelIrp, status: wdk_sys::NTSTATUS) {
        match self {
            Self::Worker(permit) => permit.queue(irp, status),
            Self::Dispatch => {
                let _status = irp.finish_completion(status);
            }
            Self::Deferred(reactor) => unsafe {
                // SAFETY: Deferred routing is created only during this retaining actor's transition.
                reactor.as_ref().defer_notification(irp);
            },
        }
    }
    /// Retains the admitted worker while FsRtl owns conflict waiting and cancellation.
    pub(super) fn for_file_lock(self) -> FileLockCompletion {
        match self {
            Self::Worker(permit) => FileLockCompletion { permit },
            Self::Dispatch | Self::Deferred(_) => {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            }
        }
    }

    /// Query removal uses its admitted worker to cross the actor boundary.
    pub(super) fn queue_query_remove(self, forwarding: super::lifecycle::PnpSubmission) {
        match self {
            Self::Worker(permit) => permit.queue_query_remove(forwarding),
            Self::Dispatch | Self::Deferred(_) => {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            }
        }
    }
}

/// Completes IRPs that native workers may be waiting on, including I/O Manager verify.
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
                let permit = pool.reserve(&rundown, class)?;
                let slot = unsafe {
                    // SAFETY: This unique permit and rundown lease retain the reserved slot.
                    permit.slot.as_ref()
                };
                assert_eq!(
                    matches!(slot.callback, NotificationCallback::Dpc(_)),
                    matches!(class, ExecutionClass::Paging | ExecutionClass::Verification)
                );
                held.push_reserved_owned(permit)
                    .map_err(|failure| failure.into_parts().0)?;
            }
            assert!(matches!(
                pool.reserve(&rundown, class),
                Err(DriverError::DeviceBusy)
            ));
        }
        drop(held);
        for class in classes {
            let permit = pool.reserve(&rundown, class)?;
            drop(permit);
        }
        unsafe {
            // SAFETY: Every permit has released its lease and no callback was queued.
            rundown.close_and_wait();
        }
        assert!(matches!(
            pool.reserve(&rundown, ExecutionClass::Finalization),
            Err(DriverError::InvalidDeviceRequest)
        ));
        Ok(())
    }
}
