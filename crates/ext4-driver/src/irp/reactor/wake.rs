//! The actor and terminal stream releases share one independently owned auto-reset signal.

use crate::kernel::{fatal::KernelWideInconsistency, status::DriverResult};
#[cfg(not(test))]
use core::cell::UnsafeCell;
use ext4_shared::Shared;

/// One nonpaged event whose storage has no pointer back to a reactor, stream or device.
#[derive(Debug)]
pub(crate) struct ReactorWake {
    #[cfg(not(test))]
    event: UnsafeCell<wdk_sys::KEVENT>,
    #[cfg(test)]
    signaled: std::sync::Mutex<bool>,
    #[cfg(test)]
    changed: std::sync::Condvar,
}

#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the dispatcher synchronizes concurrent set/wait on the pinned event"
)]
// SAFETY: The event never moves after initialization and all concurrent access is through
// native dispatcher operations. The shared owner retains the allocation throughout each call.
unsafe impl Sync for ReactorWake {}
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "moving the Shared handle between threads never moves native event storage"
)]
// SAFETY: Initialization is exclusive and publication distributes only Shared handles.
unsafe impl Send for ReactorWake {}

impl ReactorWake {
    /// Allocates the signal and initializes its final address before distributing an owner.
    /// # Errors
    /// Returns nonpaged allocation failure before any producer observes the event.
    pub(crate) fn try_new() -> DriverResult<Shared<Self>> {
        let wake = Shared::try_new(Self {
            #[cfg(not(test))]
            event: UnsafeCell::new(wdk_sys::KEVENT::default()),
            #[cfg(test)]
            signaled: std::sync::Mutex::new(false),
            #[cfg(test)]
            changed: std::sync::Condvar::new(),
        })?;
        #[cfg(not(test))]
        #[expect(
            unsafe_code,
            reason = "the just-allocated event has its final nonpaged address and no observers"
        )]
        unsafe {
            // SAFETY: The exclusive constructor precedes publication of every Shared handle.
            crate::kernel::ffi::KeInitializeEvent(
                wake.get().event.get(),
                wdk_sys::_EVENT_TYPE::SynchronizationEvent,
                0,
            );
        }
        Ok(wake)
    }

    /// Publishes work without retaining the actor or shifting the caller's IRQL on return.
    pub(crate) fn signal(&self) {
        #[cfg(not(test))]
        #[expect(
            unsafe_code,
            reason = "the producer's own Shared reference retains this initialized event through KeSetEvent"
        )]
        unsafe {
            // SAFETY: Producers are at or below DISPATCH_LEVEL. Wait=false admits normal return.
            crate::kernel::ffi::KeSetEvent(self.event.get(), 0, 0);
        }
        #[cfg(test)]
        {
            let mut signaled = self.signaled.lock().unwrap_or_else(|_| corruption());
            *signaled = true;
            self.changed.notify_one();
        }
    }

    /// Consumes the pending signal, including one published immediately before this wait.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "only the expanded-stack PASSIVE_LEVEL reactor thread waits on the event"
    )]
    pub(super) fn wait(&self) {
        let status = unsafe {
            // SAFETY: Reactor ownership retains the event through the nonalertable sole wait.
            crate::kernel::ffi::KeWaitForSingleObject(
                self.event.get().cast(),
                wdk_sys::_KWAIT_REASON::Executive,
                0,
                0,
                core::ptr::null_mut(),
            )
        };
        if status != wdk_sys::STATUS_SUCCESS {
            corruption();
        }
    }

    /// Bounded host observation of the same single-pending-bit auto-reset behavior.
    #[cfg(test)]
    pub(super) fn wait(&self, timeout: core::time::Duration) -> bool {
        let signaled = self.signaled.lock().unwrap_or_else(|_| corruption());
        let (mut signaled, _) = self
            .changed
            .wait_timeout_while(signaled, timeout, |signaled| !*signaled)
            .unwrap_or_else(|_| corruption());
        core::mem::take(&mut *signaled)
    }
}

fn corruption() -> ! {
    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
}
