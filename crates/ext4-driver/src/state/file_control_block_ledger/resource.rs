//! Stable-address executive resource for the stream ledger.

use crate::kernel::status::DriverResult;
use core::{
    cell::UnsafeCell,
    fmt,
    marker::PhantomData,
    ops::{Deref, DerefMut},
};
#[cfg(test)]
use std::sync::{Mutex, MutexGuard};
#[cfg(not(test))]
use {
    crate::{
        kernel::{fatal::KernelWideInconsistency, ffi, status::DriverError},
        memory,
    },
    core::mem::MaybeUninit,
    wdk_sys::STATUS_SUCCESS,
};

/// WDK executive resource that owns the ledger state it serializes.
///
/// The state is reachable only through a guard, so holding the resource is the only way to borrow
/// it. The executive resource itself permits recursive exclusive acquisition, but a nested guard
/// on the same thread would alias the exclusive state borrow; the ledger therefore never
/// reacquires while a guard is live, and the host backend's non-reentrant mutex turns any such
/// nesting into a test deadlock.
pub(super) struct FileControlBlockLedgerLock<T> {
    /// Native registration starts after Box ownership ends and retires before allocation release.
    #[cfg(not(test))]
    native: memory::NativeAllocation<UnsafeCell<MaybeUninit<wdk_sys::ERESOURCE>>>,
    /// Host mutex with the same exclusive RAII ownership model as the native resource.
    #[cfg(test)]
    native: Mutex<()>,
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
                state: UnsafeCell::new(state),
            })
        }
    }

    /// Acquires exclusive ledger ownership until the returned guard drops.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "acquisition enters a critical region and takes the native executive resource exclusively"
        )
    )]
    pub(super) fn acquire(&self) -> FileControlBlockLedgerGuard<'_, T> {
        #[cfg(not(test))]
        unsafe {
            // SAFETY: The resource was initialized in its retained allocation. This combined routine
            // retains PASSIVE_LEVEL while disabling normal kernel APC delivery, and guard Drop
            // releases it on the acquiring thread.
            ffi::ExEnterCriticalRegionAndAcquireResourceExclusive(self.native_ptr());
        }
        #[cfg(test)]
        let native = match self.native.lock() {
            Ok(native) => native,
            Err(poisoned) => poisoned.into_inner(),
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
        reason = "the guarded state lives in an UnsafeCell whose exclusive access the held resource grants"
    )]
    fn deref(&self) -> &T {
        unsafe {
            // SAFETY: This guard holds the resource exclusively and no nested guard exists on this
            // thread, so no mutable borrow of the state can coexist with this one.
            &*self.lock.state.get()
        }
    }
}

impl<T> DerefMut for FileControlBlockLedgerGuard<'_, T> {
    #[expect(
        unsafe_code,
        reason = "the guarded state lives in an UnsafeCell whose exclusive access the held resource grants"
    )]
    fn deref_mut(&mut self) -> &mut T {
        unsafe {
            // SAFETY: This guard holds the resource exclusively, no nested guard exists on this
            // thread, and `&mut self` excludes every other borrow through this guard.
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
