//! One actor scans all work sources. Only a producer racing an armed wait needs the dispatcher.

use crate::kernel::{fatal::KernelWideInconsistency, status::DriverResult};
#[cfg(not(test))]
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU8, Ordering};
use ext4_shared::Shared;

/// The actor is examining work sources and has not yet requested a kernel wait.
const SCANNING: u8 = 0;
/// The actor committed to the event wait. The next publisher owes a signal.
const WAITING: u8 = 1;
/// At least one publication requires a complete scan before sleeping.
const NOTIFIED: u8 = 2;

/// Producers can retain this allocation independently of the device and the actor.
#[derive(Debug)]
pub(crate) struct ReactorWake {
    /// The single waiter's handoff with all publishers, independent of the event bit.
    state: AtomicU8,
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
            state: AtomicU8::new(SCANNING),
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

    /// Consume publications before the sole actor checks *all* work sources.
    /// A producer that arrives later must either invalidate this scan or wake
    /// its wait. Every notification is a release RMW, including coalesced ones,
    /// so the exchange acquires every preceding producer's publication.
    pub(super) fn begin_scan(&self) -> ReactorScan<'_> {
        self.state.swap(SCANNING, Ordering::Acquire);
        ReactorScan(self)
    }

    /// Publish after installing work. Only the first producer after wait
    /// admission needs to enter the dispatcher, even for inline completions.
    pub(crate) fn notify(&self) {
        if self.state.swap(NOTIFIED, Ordering::Release) == WAITING {
            self.unpark();
        }
    }

    /// The publisher that claims WAITING owns the dispatcher call.
    fn unpark(&self) {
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

    /// A late signal after a timeout can also return the actor to its scan.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "only the expanded-stack PASSIVE_LEVEL reactor thread waits on the event"
    )]
    fn park(&self, timeout_ms: Option<u64>) -> bool {
        let mut timeout = timeout_ms.map(|millis| wdk_sys::LARGE_INTEGER {
            QuadPart: i64::try_from(millis.saturating_mul(10_000))
                .unwrap_or(i64::MAX)
                .saturating_neg(),
        });
        let status = unsafe {
            // SAFETY: Reactor ownership retains the event through the nonalertable sole wait.
            crate::kernel::ffi::KeWaitForSingleObject(
                self.event.get().cast(),
                wdk_sys::_KWAIT_REASON::Executive,
                0,
                0,
                timeout
                    .as_mut()
                    .map_or(core::ptr::null_mut(), core::ptr::from_mut),
            )
        };
        match status {
            wdk_sys::STATUS_SUCCESS => true,
            wdk_sys::STATUS_TIMEOUT => false,
            _ => corruption(),
        }
    }

    /// Bounded host observation of the same single-pending-bit auto-reset behavior.
    #[cfg(test)]
    fn park(&self, timeout_ms: Option<u64>) -> bool {
        let signaled = self.signaled.lock().unwrap_or_else(|_| corruption());
        let mut signaled = match timeout_ms {
            Some(ms) => {
                self.changed
                    .wait_timeout_while(
                        signaled,
                        core::time::Duration::from_millis(ms),
                        |pending| !*pending,
                    )
                    .unwrap_or_else(|_| corruption())
                    .0
            }
            None => self
                .changed
                .wait_while(signaled, |pending| !*pending)
                .unwrap_or_else(|_| corruption()),
        };
        core::mem::take(&mut *signaled)
    }
}

/// One chance to sleep after the actor has examined every source without progress.
pub(super) struct ReactorScan<'wake>(&'wake ReactorWake);

impl ReactorScan<'_> {
    /// A raced publication forces a rescan without touching the event. The next
    /// scan acquires the work in both cases. A timeout racing a delayed unpark
    /// can leave a spare event signal, which only causes an extra scan.
    pub(super) fn wait_if_idle(self, timeout_ms: Option<u64>) -> bool {
        match self
            .0
            .state
            .compare_exchange(SCANNING, WAITING, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => self.0.park(timeout_ms),
            Err(NOTIFIED) => true,
            Err(_) => corruption(),
        }
    }
}

fn corruption() -> ! {
    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "only allocating the shared event can return an error. Missing, late or duplicate wakeups are assertions on actor progress"
)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;
    use core::time::Duration;
    use std::thread;
    use std::time::Instant;

    /// # Panics
    /// A scan covering inline returns must not leave a second, stale dispatcher wake.
    #[test]
    fn inline_returns_invalidate_the_scan_without_posting_an_event() -> DriverResult<()> {
        let owner = ReactorWake::try_new()?;
        let wake = owner.get();
        let scan = wake.begin_scan();
        wake.notify();
        wake.notify();
        assert!(scan.wait_if_idle(Some(0)));
        assert!(!wake.begin_scan().wait_if_idle(Some(0)));
        Ok(())
    }

    /// # Panics
    /// When the actor has committed to sleeping, a single completion must
    /// restart it and publish the work without a second callback or timer.
    #[test]
    fn notification_after_wait_admission_restarts_the_actor() -> DriverResult<()> {
        let owner = ReactorWake::try_new()?;
        let wake = owner.get();
        let work = AtomicUsize::new(0);
        thread::scope(|scope| {
            scope.spawn(|| {
                let start = Instant::now();
                while wake.state.load(Ordering::Relaxed) != WAITING {
                    assert!(start.elapsed() < Duration::from_secs(5));
                    thread::yield_now();
                }
                work.store(1, Ordering::Relaxed);
                wake.notify();
            });
            assert!(wake.begin_scan().wait_if_idle(Some(5000)));
            let scan = wake.begin_scan();
            assert_eq!(work.load(Ordering::Relaxed), 1);
            assert!(!scan.wait_if_idle(Some(0)));
        });
        Ok(())
    }

    /// # Panics
    /// A signal left by a publisher racing the end of a timed wait can
    /// interrupt one later wait but cannot suppress the next publication.
    #[test]
    fn late_unpark_after_timeout_does_not_mask_new_work() -> DriverResult<()> {
        let owner = ReactorWake::try_new()?;
        let wake = owner.get();
        assert!(!wake.begin_scan().wait_if_idle(Some(0)));
        wake.notify();
        assert!(wake.begin_scan().wait_if_idle(Some(0)));
        let scan = wake.begin_scan();
        wake.notify();
        assert!(scan.wait_if_idle(Some(0)));
        assert!(!wake.begin_scan().wait_if_idle(Some(0)));
        Ok(())
    }
}
