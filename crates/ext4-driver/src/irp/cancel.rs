//! One native registration from dispatch through queued and active ownership.
//! Cancellation takes the route in DriverContext[1]. Admission can redirect it
//! to a fixed reactor slot, but cannot resurrect a route the callback consumed.

use super::KernelIrp;
use crate::kernel::fatal::KernelWideInconsistency;
#[cfg(not(test))]
use crate::kernel::ffi;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, Ordering};
use wdk_sys::LIST_ENTRY;
#[cfg(not(test))]
use wdk_sys::{PDEVICE_OBJECT, PIRP};

/// Pending cancellation triggers a sweep independent of free execution slots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CancelTarget {
    /// The actor still owns selection from the pending FIFO.
    Pending,
    /// This one slot owns the operation until cancellation rundown.
    Active(usize),
}

/// Allocation-free callback destination installed before an active cancel routine is visible.
#[derive(Clone, Copy)]
pub(super) struct CancelDestination {
    /// Stable reactor context.
    context: NonNull<c_void>,
    /// Callback that publishes the selected cancellation event.
    publish: unsafe fn(NonNull<c_void>, CancelTarget),
}

impl CancelDestination {
    /// Binds one stable reactor destination.
    /// # Safety
    ///
    /// `context` must remain live until every cancellation token using this destination is dropped.
    #[expect(
        unsafe_code,
        reason = "the destination stores a type-erased raw context for the cancel routine, and only the caller can guarantee it outlives every token"
    )]
    pub(super) const unsafe fn new(
        context: NonNull<c_void>,
        publish: unsafe fn(NonNull<c_void>, CancelTarget),
    ) -> Self {
        Self { context, publish }
    }
}

/// A nonpaged notification destination retained through cancellation rundown.
pub(crate) struct CancelEnvelope {
    /// Destination initialized only after the containing reactor reaches its final address.
    destination: UnsafeCell<Option<CancelDestination>>,
    /// Stable address shared by waiting requests or reserved for one active slot.
    target: CancelTarget,
}

impl CancelEnvelope {
    /// Creates an inert envelope before final-address initialization.
    pub(super) const fn inert(target: CancelTarget) -> Self {
        Self {
            destination: UnsafeCell::new(None),
            target,
        }
    }

    /// Installs the immutable callback destination at the envelope's final address.
    /// # Safety
    ///
    /// This must run exactly once before the containing device is published.
    #[expect(
        unsafe_code,
        reason = "the envelope is initialized in place inside the device extension before the native cancel routine can observe it"
    )]
    pub(super) unsafe fn initialize(&self, destination: CancelDestination) {
        let slot = unsafe {
            // SAFETY: Device initialization has exclusive access before callback publication.
            &mut *self.destination.get()
        };
        if slot.is_some() {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        *slot = Some(destination);
    }

    /// Publishes this envelope's sole concrete cancel event without allocation or blocking.
    #[expect(
        unsafe_code,
        reason = "publication calls the type-erased destination callback with its raw reactor context"
    )]
    fn publish(&self) {
        let destination = unsafe {
            // SAFETY: Initialization precedes cancel-routine installation and never mutates later.
            *self.destination.get()
        };
        let Some(destination) = destination else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        unsafe {
            // SAFETY: The containing reactor remains live under active top-level IRP ownership.
            (destination.publish)(destination.context, self.target);
        }
    }
}

#[expect(
    unsafe_code,
    reason = "the native cancel routine reads the envelope from arbitrary threads, and its destination is immutable after initialization"
)]
// SAFETY: Initialization happens-before device publication; the destination is immutable later.
unsafe impl Sync for CancelEnvelope {}

/// One producer at a time publishes while installing the native cancel routine.
/// Detachment is independent of the cancel spin lock. Only the actor reads links.
#[derive(Default)]
pub(super) struct PendingInbox {
    /// Newest first. Each dispatch lends its own nonpaged IRP list entry.
    head: AtomicPtr<LIST_ENTRY>,
}

impl PendingInbox {
    /// Arms cancellation and publishes the node before a callback can run.
    /// # Safety
    /// The caller transfers a unique pended IRP and its unlinked list entry, already
    /// counted as waiting. The envelope and device survive through rundown.
    /// Host fixtures serialize submission in place of the I/O Manager.
    #[expect(
        unsafe_code,
        reason = "the cancel lock protects native routine installation; only the unpublished node is written"
    )]
    pub(super) unsafe fn submit(
        &self,
        irp: KernelIrp,
        node: NonNull<LIST_ENTRY>,
        pending: &CancelEnvelope,
    ) {
        #[cfg(not(test))]
        let lock = CancelLock::acquire();
        // SAFETY: Queue publication owns this IRP and holds the cancel lock.
        let cancelled = unsafe { arm(irp, NonNull::from(pending)) };
        let node = node.as_ptr();
        let previous = self.head.load(Ordering::Acquire);
        // SAFETY: This node has not been published. No producer dereferences a predecessor.
        unsafe { (*node).Flink = previous };
        // While the cancel lock excludes other producers the only possible
        // change is one actor detachment to null. It owns the whole old batch.
        if self
            .head
            .compare_exchange(previous, node, Ordering::Release, Ordering::Relaxed)
            .is_err()
        {
            // SAFETY: The failed exchange left this node exclusively with dispatch.
            unsafe { (*node).Flink = core::ptr::null_mut() };
            self.head.store(node, Ordering::Release);
        }
        // Publication ends every dispatch access to the IRP.
        #[cfg(not(test))]
        drop(lock);
        if cancelled {
            pending.publish();
        }
    }

    /// Acquires every published node once. Reversal gives FIFO order across
    /// producers and never holds the cancel lock during a list traversal.
    #[expect(
        unsafe_code,
        reason = "the atomic exchange acquires the complete initialized chain from dispatch"
    )]
    pub(super) fn take(&self) -> Option<NonNull<LIST_ENTRY>> {
        if self.head.load(Ordering::Acquire).is_null() {
            return None;
        }
        let mut entry = self.head.swap(core::ptr::null_mut(), Ordering::Acquire);
        let mut first = core::ptr::null_mut();
        while !entry.is_null() {
            // SAFETY: This detached batch exclusively owns every forward link.
            let next = unsafe { (*entry).Flink };
            // SAFETY: Producers cannot modify or traverse any published predecessor.
            unsafe { (*entry).Flink = first };
            first = entry;
            entry = next;
        }
        NonNull::new(first)
    }
}

/// The guard stays on its acquiring thread. No notification, allocation or
/// queue traversal runs between acquisition and release.
#[cfg(not(test))]
struct CancelLock {
    /// Restore exactly the interrupt level from this acquisition.
    previous: wdk_sys::KIRQL,
    /// The global cancel lock cannot be released on a different thread.
    thread: core::marker::PhantomData<*mut ()>,
}

#[cfg(not(test))]
impl CancelLock {
    /// Only dispatch, admission and terminal owners at or below DISPATCH_LEVEL enter here.
    #[expect(
        unsafe_code,
        reason = "the I/O Manager initializes the saved IRQL on acquisition"
    )]
    fn acquire() -> Self {
        let mut previous = 0;
        // SAFETY: The caller holds no cancel lock and the output byte is writable.
        unsafe { ffi::IoAcquireCancelSpinLock(&raw mut previous) };
        Self {
            previous,
            thread: core::marker::PhantomData,
        }
    }
}

#[cfg(not(test))]
impl Drop for CancelLock {
    #[expect(
        unsafe_code,
        reason = "the non-Send acquisition restores its own saved IRQL"
    )]
    fn drop(&mut self) {
        // SAFETY: Only acquire constructs a guard, and the thread never changes.
        unsafe { ffi::IoReleaseCancelSpinLock(self.previous) };
    }
}

/// # Safety
/// Dispatch or a returning delegate exclusively owns the IRP, holds the native
/// cancel lock and retains the envelope until removal. A pre-existing cancel
/// leaves the route consumed and must be delivered by the caller.
#[expect(
    unsafe_code,
    reason = "the lock serializes installation with the native Cancel flag and routine selection"
)]
unsafe fn arm(irp: KernelIrp, envelope: NonNull<CancelEnvelope>) -> bool {
    // SAFETY: The lock and unique installation own this driver slot.
    let route = unsafe { &*route_address(irp) };
    // Another driver may have used the slot while it owned the IRP. Its leftover value is
    // neither a route nor evidence of a competing registration.
    route.store(core::ptr::null_mut(), Ordering::Relaxed);
    // SAFETY: The cancel lock excludes a concurrent Cancel update.
    if unsafe { (*irp.as_ptr()).Cancel } != 0 {
        return true;
    }
    route.store(envelope.as_ptr(), Ordering::Release);
    #[cfg(not(test))]
    // SAFETY: Neither a prior routine nor a competing registration owns this IRP.
    if unsafe { ffi::IoSetCancelRoutine(irp.as_ptr(), Some(irp_cancelled)) }.is_some() {
        corruption();
    }
    false
}

/// Consuming the route races only with promotion; null is terminal for this
/// installation. The cancel spin lock joins the callback before slot reuse.
#[expect(
    unsafe_code,
    reason = "the initialized IRP lends only its aligned second driver context slot"
)]
fn route_address(irp: KernelIrp) -> *mut AtomicPtr<CancelEnvelope> {
    // SAFETY: This is the in-bounds pointer-sized second field, independent of
    // the actor's capture in the first field. The WDK storage is pointer-aligned.
    unsafe { irp.driver_context_slots().cast::<*mut c_void>().add(1) }
        .cast()
        .as_ptr()
}

/// # Safety
/// The actor must still own the queued IRP and its registration.
#[expect(
    unsafe_code,
    reason = "the actor observes the cancellation route without borrowing any other IRP fields"
)]
pub(super) unsafe fn cancelled_while_pending(irp: KernelIrp) -> bool {
    // SAFETY: The callback can only atomically consume this slot until activation.
    unsafe { &*route_address(irp) }
        .load(Ordering::Acquire)
        .is_null()
}

/// The successful exchange is the queued-to-active cancellation boundary.
/// # Safety
/// The actor has selected the request exclusively, owns the pending registration
/// and retains both envelopes until unregistering the callback.
#[expect(
    unsafe_code,
    reason = "only the reactor can redirect one live pending registration into a reserved slot"
)]
pub(super) unsafe fn activate(
    irp: KernelIrp,
    pending: &CancelEnvelope,
    active: &CancelEnvelope,
) -> bool {
    // SAFETY: Active admission races only with the atomic callback exchange.
    let route = unsafe { &*route_address(irp) };
    match route.compare_exchange(
        NonNull::from(pending).as_ptr(),
        NonNull::from(active).as_ptr(),
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => true,
        Err(value) if value.is_null() => false,
        Err(_) => corruption(),
    }
}

/// Called while the I/O Manager retains the IRP under its cancel lock.
/// # Safety
/// The native handler has been selected exactly once. The lock pins the
/// selected envelope until publication returns.
#[expect(
    unsafe_code,
    reason = "a registered callback consumes one live envelope under the cancel lock"
)]
unsafe fn deliver(irp: KernelIrp) {
    // SAFETY: Admission can redirect the pointer but cannot free either destination.
    let route = unsafe { &*route_address(irp) };
    let selected = NonNull::new(route.swap(core::ptr::null_mut(), Ordering::AcqRel))
        .unwrap_or_else(|| corruption());
    // SAFETY: Removal must join this callback under the same lock before retirement.
    unsafe { selected.as_ref() }.publish();
}

#[cfg(not(test))]
/// Terminal responsibility for the cancellation registration, including joining
/// a callback that won before selection. Carries no independent completion right.
#[derive(Debug)]
pub(crate) struct CancelRegistration {
    /// Pinned by the enclosing completion authority until removal.
    irp: NonNull<wdk_sys::IRP>,
}

#[cfg(not(test))]
impl CancelRegistration {
    /// Takes the registration published with a queued capture.
    /// # Safety
    /// The actor removed this nonterminal capture exactly once, before any delegation.
    #[expect(
        unsafe_code,
        reason = "only the unique actor removal proves transfer of native cancellation ownership"
    )]
    pub(super) unsafe fn from_queue(irp: KernelIrp) -> Self {
        Self { irp: irp.irp }
    }

    /// Restores cancellation after native delegation.
    /// # Safety
    /// The returning owner exclusively holds this IRP and the fixed slot
    /// remains reserved until this registration is withdrawn.
    #[expect(
        unsafe_code,
        reason = "native delegation has returned cancel-routine authority to the reactor"
    )]
    pub(super) unsafe fn install(irp: PIRP, envelope: NonNull<CancelEnvelope>) -> Self {
        let irp = NonNull::new(irp).unwrap_or_else(|| corruption());
        let lock = CancelLock::acquire();
        // SAFETY: The delegate relinquished its routine and the lock excludes cancellation.
        let cancelled = unsafe { arm(KernelIrp { irp }, envelope) };
        drop(lock);
        if cancelled {
            // SAFETY: The owner retains this reserved slot through registration withdrawal.
            unsafe { envelope.as_ref() }.publish();
        }
        Self { irp }
    }
}

#[cfg(not(test))]
impl Drop for CancelRegistration {
    #[expect(
        unsafe_code,
        reason = "the I/O Manager lock joins cancellation before releasing the IRP and any active slot"
    )]
    fn drop(&mut self) {
        let _lock = CancelLock::acquire();
        // SAFETY: The enclosing owner still retains the live request under the cancel lock.
        let previous = unsafe { ffi::IoSetCancelRoutine(self.irp.as_ptr(), None) };
        // SAFETY: Callback selection and execution cannot overlap this withdrawal.
        let route = unsafe { &*route_address(KernelIrp { irp: self.irp }) };
        let armed = !route
            .swap(core::ptr::null_mut(), Ordering::AcqRel)
            .is_null();
        if previous.is_some() != armed {
            corruption();
        }
    }
}

#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the pinned IRP registration travels exclusively with its unique completion authority"
)]
// SAFETY: This token does not own thread-affine state. Its drop acquires and releases on one thread.
unsafe impl Send for CancelRegistration {}

/// # Safety
/// The I/O Manager enters with its cancel spin lock held and retains the IRP
/// until the matching release. Nothing may read the request after that release.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the native cancellation ABI supplies the IRP and the interrupt level to restore"
)]
unsafe extern "C" fn irp_cancelled(_device: PDEVICE_OBJECT, irp: PIRP) {
    let request = NonNull::new(irp).unwrap_or_else(|| corruption());
    // SAFETY: The I/O Manager initializes CancelIrql before invoking this routine.
    let previous = unsafe { (*irp).CancelIrql };
    // SAFETY: This handler owns the selected notification until releasing the lock.
    unsafe { deliver(KernelIrp { irp: request }) };
    // SAFETY: The restored level belongs to this native callback.
    unsafe { ffi::IoReleaseCancelSpinLock(previous) };
}

/// A foreign or duplicate registration leaves no safe completion owner.
fn corruption() -> ! {
    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    /// Records one published slot in the test destination.
    /// # Safety
    ///
    /// `context` must point to a live, uniquely writable `AtomicUsize` for this call.
    #[expect(
        unsafe_code,
        reason = "the test destination callback receives the type-erased raw context the cancellation contract supplies"
    )]
    unsafe fn record_cancel(context: NonNull<c_void>, target: CancelTarget) {
        let counter = unsafe {
            // SAFETY: The test destination points to this live `AtomicUsize` for the whole call.
            context.cast::<AtomicUsize>().as_ref()
        };
        let recorded = match target {
            CancelTarget::Pending => 1,
            CancelTarget::Active(index) => index.saturating_add(2),
        };
        counter.store(recorded, Ordering::Release);
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the test binds a destination to a stack-local raw context to observe slot publication"
    )]
    fn cancellation_claims_only_the_destination_at_handoff() {
        let observed = AtomicUsize::new(0);
        let pending = CancelEnvelope::inert(CancelTarget::Pending);
        let active = CancelEnvelope::inert(CancelTarget::Active(17));
        let destination = unsafe {
            // SAFETY: `observed` remains live and address-stable until publication returns.
            CancelDestination::new(NonNull::from(&observed).cast(), record_cancel)
        };
        for envelope in [&pending, &active] {
            // SAFETY: Both local routes are initialized once before any request borrows them.
            unsafe { envelope.initialize(destination) };
        }
        for admitted_first in [false, true] {
            observed.store(0, Ordering::Release);
            let mut raw = wdk_sys::IRP::default();
            let request = KernelIrp {
                irp: NonNull::from(&mut raw),
            };
            // A driver above may leave its own value in the slot.
            // SAFETY: The fixture IRP is exclusively held and its slot is writable.
            unsafe { &*route_address(request) }.store(core::ptr::dangling_mut(), Ordering::Relaxed);
            // SAFETY: No native callback can access this exclusively held fixture.
            assert!(!unsafe { arm(request, NonNull::from(&pending)) });
            let promote = || {
                // SAFETY: Both fixed envelopes and the selected request stay live through delivery.
                unsafe { activate(request, &pending, &active) }
            };
            if admitted_first {
                assert!(promote());
            }
            // SAFETY: This is the only callback on the registration just armed above.
            unsafe { deliver(request) };
            if !admitted_first {
                assert!(!promote());
            }
            assert_eq!(
                observed.load(Ordering::Acquire),
                if admitted_first { 19 } else { 1 }
            );
        }
    }
}
