//! Stable-address executive resource for the stream ledger.

use crate::kernel::fatal::KernelWideInconsistency;
use crate::kernel::status::DriverResult;
use core::{
    cell::UnsafeCell,
    fmt,
    marker::PhantomData,
    ops::{Deref, DerefMut},
};
#[cfg(test)]
use std::{
    sync::{Mutex, MutexGuard},
    thread::{self, ThreadId},
};
#[cfg(not(test))]
use {
    crate::{
        kernel::{ffi, status::DriverError},
        memory,
    },
    core::mem::MaybeUninit,
    wdk_sys::STATUS_SUCCESS,
};

/// WDK executive resource that owns the ledger state it serializes.
///
/// The state is reachable only through a guard, so holding the resource is the only way to borrow
/// it. The executive resource itself permits recursive exclusive acquisition, but a nested guard
/// on the same thread would alias the exclusive state borrow. Acquisition therefore treats a
/// same-thread reacquisition as fatal ownership corruption before granting a second guard.
pub(super) struct FileControlBlockLedgerLock<T> {
    /// Native registration starts after Box ownership ends and retires before allocation release.
    #[cfg(not(test))]
    native: memory::NativeAllocation<UnsafeCell<MaybeUninit<wdk_sys::ERESOURCE>>>,
    /// Host mutex with the same exclusive RAII ownership model as the native resource.
    #[cfg(test)]
    native: Mutex<()>,
    /// Host projection of the executive resource's exclusive-owner thread, which the native
    /// backend observes through `ExIsResourceAcquiredExclusiveLite`.
    #[cfg(test)]
    holder: Mutex<Option<ThreadId>>,
    /// State borrowed only through a guard of this resource.
    state: UnsafeCell<T>,
}

#[expect(
    unsafe_code,
    reason = "the owned state is shared through an UnsafeCell that the executive resource serializes instead of a Rust lock"
)]
// SAFETY: Production access uses executive-resource routines against initialized storage whose
// owner moves without invalidating native pointers. The host backend is a `Mutex`. Both provide
// exclusive guard ownership, and the state is reachable only through such a guard, so sharing the
// lock moves at most one exclusive borrow of `T` between threads.
unsafe impl<T: Send> Sync for FileControlBlockLedgerLock<T> {}

impl<T> fmt::Debug for FileControlBlockLedgerLock<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileControlBlockLedgerLock(..)")
    }
}

/// Exclusive requester-thread ownership of the FCB ledger resource and its state.
pub(super) struct FileControlBlockLedgerGuard<'a, T> {
    /// Resource released on the same thread when this guard drops, and the state it owns.
    lock: &'a FileControlBlockLedgerLock<T>,
    /// Host guard used only where WDK executive-resource routines are unavailable.
    #[cfg(test)]
    _native: MutexGuard<'a, ()>,
    /// Executive resources cannot be released by a different thread than their acquirer.
    _not_send: PhantomData<*mut ()>,
}

impl<T> FileControlBlockLedgerLock<T> {
    /// Allocates and initializes an executive resource at its permanent address that owns `state`.
    /// # Errors
    ///
    /// Returns an error when stable resource storage cannot be allocated or initialized.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the ERESOURCE must be initialized in place in nonpaged storage whose address the executive retains"
        )
    )]
    pub(super) fn try_new(state: T) -> DriverResult<Self> {
        #[cfg(not(test))]
        {
            let native = memory::NativeAllocation::from_box(memory::boxed_try_with(|| {
                Ok(UnsafeCell::new(MaybeUninit::<wdk_sys::ERESOURCE>::uninit()))
            })?);
            let status = unsafe {
                // SAFETY: The nonpaged allocation is owned without Box aliasing authority before
                // native registration retains its pointers. Only the UnsafeCell contents mutate;
                // failure releases uninitialized storage without native resource destruction.
                ffi::ExInitializeResourceLite(native.get().get().cast())
            };
            if status < STATUS_SUCCESS {
                return Err(DriverError::InsufficientResources);
            }
            Ok(Self {
                native,
                state: UnsafeCell::new(state),
            })
        }
        #[cfg(test)]
        {
            Ok(Self {
                native: Mutex::new(()),
                holder: Mutex::new(None),
                state: UnsafeCell::new(state),
            })
        }
    }

    /// Acquires exclusive ledger ownership until the returned guard drops.
    ///
    /// A thread that already holds a guard of this lock bugchecks instead of receiving a second,
    /// aliasing guard, because the executive resource would otherwise grant the recursion.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "acquisition queries current-thread ownership, then enters a critical region and takes the native executive resource exclusively"
        )
    )]
    pub(super) fn acquire(&self) -> FileControlBlockLedgerGuard<'_, T> {
        #[cfg(not(test))]
        {
            let recursive = unsafe {
                // SAFETY: The resource was initialized in its retained allocation. The query only
                // reports whether the current thread already owns it exclusively, which no other
                // thread can change before this thread acquires or releases it.
                ffi::ExIsResourceAcquiredExclusiveLite(self.native_ptr())
            };
            if recursive != 0 {
                KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
            }
            unsafe {
                // SAFETY: The resource was initialized in its retained allocation and the current
                // thread does not own it. This combined routine retains PASSIVE_LEVEL while
                // disabling normal kernel APC delivery, and guard Drop releases it on this thread.
                ffi::ExEnterCriticalRegionAndAcquireResourceExclusive(self.native_ptr());
            }
        }
        #[cfg(test)]
        let native = {
            let current = thread::current().id();
            if *lock_ignoring_poison(&self.holder) == Some(current) {
                KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
            }
            let native = lock_ignoring_poison(&self.native);
            *lock_ignoring_poison(&self.holder) = Some(current);
            native
        };
        FileControlBlockLedgerGuard {
            lock: self,
            #[cfg(test)]
            _native: native,
            _not_send: PhantomData,
        }
    }

    /// Borrows the state through exclusive ownership of the lock, without acquiring it.
    pub(super) fn get_mut(&mut self) -> &mut T {
        self.state.get_mut()
    }

    /// Returns the initialized native resource pointer.
    #[cfg(not(test))]
    fn native_ptr(&self) -> *mut wdk_sys::ERESOURCE {
        self.native.get().get().cast()
    }
}

impl<T> Deref for FileControlBlockLedgerGuard<'_, T> {
    type Target = T;

    #[expect(
        unsafe_code,
        reason = "the nonrecursive ledger guard excludes other guards while a shared borrow prevents mutation through this guard"
    )]
    fn deref(&self) -> &T {
        unsafe {
            // SAFETY: This guard holds the resource exclusively and acquisition refuses a nested
            // guard on this thread, so no mutable borrow of the state can coexist with this one.
            &*self.lock.state.get()
        }
    }
}

impl<T> DerefMut for FileControlBlockLedgerGuard<'_, T> {
    #[expect(
        unsafe_code,
        reason = "the resource excludes competing guards, and the exclusive guard borrow prevents a second reference to the UnsafeCell contents"
    )]
    fn deref_mut(&mut self) -> &mut T {
        unsafe {
            // SAFETY: This guard holds the resource exclusively, acquisition refuses a nested guard
            // on this thread, and `&mut self` excludes every other borrow through this guard.
            &mut *self.lock.state.get()
        }
    }
}

impl<T> Drop for FileControlBlockLedgerGuard<'_, T> {
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the guard releases the native executive resource and leaves the critical region on the acquiring thread"
        )
    )]
    fn drop(&mut self) {
        #[cfg(not(test))]
        unsafe {
            // SAFETY: This !Send guard is dropping on the thread that exclusively acquired the
            // matching resource and entered its critical region.
            ffi::ExReleaseResourceAndLeaveCriticalRegion(self.lock.native_ptr());
        }
        // The owner is withdrawn before the host mutex field releases exclusion.
        #[cfg(test)]
        {
            *lock_ignoring_poison(&self.lock.holder) = None;
        }
    }
}

/// Locks a host mutex whose protected value stays consistent across a panicking holder.
#[cfg(test)]
fn lock_ignoring_poison<V>(mutex: &Mutex<V>) -> MutexGuard<'_, V> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(not(test))]
impl<T> Drop for FileControlBlockLedgerLock<T> {
    #[expect(
        unsafe_code,
        reason = "the ERESOURCE is deleted through its native routine before its nonpaged storage is freed"
    )]
    fn drop(&mut self) {
        let status = unsafe {
            // SAFETY: Construction publishes this wrapper only after successful initialization,
            // and ledger teardown guarantees no guard or table entry remains.
            ffi::ExDeleteResourceLite(self.native_ptr())
        };
        if status < STATUS_SUCCESS {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "the test returns `Result` only to hand a failed host lock construction to the harness"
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
    use core::panic::AssertUnwindSafe;
    use std::panic::catch_unwind;

    #[test]
    fn same_thread_reacquisition_fails_before_granting_an_aliasing_guard() -> DriverResult<()> {
        let lock = FileControlBlockLedgerLock::try_new(0_u32)?;
        {
            let mut guard = lock.acquire();
            *guard = 1;
            let nested = catch_unwind(AssertUnwindSafe(|| {
                let _nested = lock.acquire();
            }));
            assert!(nested.is_err());
            assert_eq!(*guard, 1);
        }
        *lock.acquire() += 1;
        thread::scope(|scope| {
            scope.spawn(|| *lock.acquire() += 1);
        });
        assert_eq!(*lock.acquire(), 3);
        Ok(())
    }
}
