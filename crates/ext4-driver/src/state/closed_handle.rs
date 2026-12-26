//! Hands the contexts of a cleaned FILE_OBJECT from its Close dispatch to the reactor.
//!
//! Cleanup already gave up everything keyed by the FILE_OBJECT address, so Close can finish on
//! the calling thread while the reactor still holds the stream reference. That reference keeps
//! the stream in the ledger, and with it the mounted device, until the reactor releases it.

use core::cell::UnsafeCell;
use core::fmt;
use core::mem::MaybeUninit;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicPtr, Ordering};

use super::{FileControlBlock, OpenedHandle, OpenedVolumeHandle, VolumeControlBlock};

/// Contexts detached from one closed FILE_OBJECT, with sole authority to release them.
#[derive(Debug)]
#[must_use = "dropping the detached contexts leaks the stream reference and blocks retirement"]
pub(crate) enum ClosedHandle {
    /// Namespace open whose share claim Cleanup removed.
    Node {
        /// Stream reference the FILE_OBJECT owned.
        fcb: NonNull<FileControlBlock>,
        /// Boxed per-handle state published by create.
        handle: NonNull<OpenedHandle>,
    },
    /// Direct-volume open whose share claim Cleanup removed.
    Volume {
        /// Mount whose FILE_OBJECT count still includes this open.
        volume: NonNull<VolumeControlBlock>,
        /// Boxed per-handle state published by create.
        handle: NonNull<OpenedVolumeHandle>,
    },
}

impl ClosedHandle {
    /// Finds the link inside the per-handle allocation this value owns.
    #[expect(
        unsafe_code,
        reason = "the link is projected by address so no reference covers the rest of the handle"
    )]
    fn link(&self) -> *mut Link {
        let storage = match self {
            Self::Node { handle, .. } => unsafe {
                // SAFETY: Detachment transferred this live allocation to the value.
                &raw const (*handle.as_ptr()).state.close_link.0
            },
            Self::Volume { handle, .. } => unsafe {
                // SAFETY: Detachment transferred this live allocation to the value.
                &raw const (*handle.as_ptr()).close_link.0
            },
        };
        UnsafeCell::raw_get(storage).cast()
    }
}

/// Inbox node written only when its own handle closes.
struct Link {
    /// Handle published before this one.
    next: *mut Self,
    /// Contexts whose release also frees this node.
    handle: ClosedHandle,
}

/// Node storage reserved at create, so Close never allocates and cannot fail.
pub(super) struct CloseLink(UnsafeCell<MaybeUninit<Link>>);

impl CloseLink {
    /// Reserves the storage. Nothing reads it before the handle closes.
    pub(super) const fn new() -> Self {
        Self(UnsafeCell::new(MaybeUninit::uninit()))
    }
}

impl fmt::Debug for CloseLink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CloseLink")
    }
}

/// Handles closed by any number of threads and released by the one reactor.
#[derive(Default)]
pub(crate) struct ClosedHandles {
    /// Newest publication. Producers never follow this link, and the reactor takes all of them.
    head: AtomicPtr<Link>,
}

impl ClosedHandles {
    /// Publishes a handle at any IRQL. The caller owes the reactor a wakeup.
    #[expect(
        unsafe_code,
        reason = "the producer owns the link inside the detached handle until the exchange publishes it"
    )]
    pub(crate) fn push(&self, handle: ClosedHandle) {
        let link = handle.link();
        let mut next = self.head.load(Ordering::Relaxed);
        unsafe {
            // SAFETY: The detached handle owns this unpublished, suitably aligned storage.
            link.write(Link { next, handle });
        }
        while let Err(current) =
            self.head
                .compare_exchange_weak(next, link, Ordering::Release, Ordering::Relaxed)
        {
            next = current;
            unsafe {
                // SAFETY: The failed exchange left the initialized link with this producer.
                (*link).next = next;
            }
        }
    }

    /// Transfers every published handle to the reactor.
    pub(crate) fn take(&self) -> ClosedHandleBatch {
        // Most scans find nothing, and a plain load leaves the cache line shared.
        let head = if self.is_empty() {
            ptr::null_mut()
        } else {
            self.head.swap(ptr::null_mut(), Ordering::Acquire)
        };
        ClosedHandleBatch { next: head }
    }

    /// Whether no published handle is waiting for the reactor.
    pub(crate) fn is_empty(&self) -> bool {
        self.head.load(Ordering::Acquire).is_null()
    }
}

/// Detached chain of closed handles. The reactor must consume all of it.
#[must_use = "handles left in the chain are never released"]
pub(crate) struct ClosedHandleBatch {
    /// Next node, still stored inside the handle it describes.
    next: *mut Link,
}

impl Iterator for ClosedHandleBatch {
    type Item = ClosedHandle;

    #[expect(
        unsafe_code,
        reason = "the batch owns every node until it yields the handle containing that node"
    )]
    fn next(&mut self) -> Option<ClosedHandle> {
        let link = NonNull::new(self.next)?;
        let Link { next, handle } = unsafe {
            // SAFETY: The exchange acquired this initialized node. Its storage is not read again
            // after the yielded handle takes back the enclosing allocation.
            link.read()
        };
        self.next = next;
        Some(handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::status::{DriverError, DriverResult};
    use crate::state::RawVolumeAccess;
    use alloc::{boxed::Box, collections::BTreeSet, vec::Vec};

    /// # Errors
    /// Reports a handle allocation failure or a batch that did not return every handle once.
    #[test]
    #[expect(
        unsafe_code,
        reason = "each fixture handle is leaked into the inbox and rebuilt from the returned pointer"
    )]
    fn concurrent_closes_return_each_handle_once() -> DriverResult<()> {
        let closed = ClosedHandles::default();
        let mut expected = BTreeSet::new();
        let mut handles = Vec::new();
        for _ in 0..4 {
            let mut group = Vec::new();
            for _ in 0..16 {
                let handle = Box::try_new(OpenedVolumeHandle::new(RawVolumeAccess::MetadataOnly))
                    .map_err(|_| DriverError::InsufficientResources)?;
                let address = Box::into_raw(handle).expose_provenance();
                expected.insert(address);
                group.push(address);
            }
            handles.push(group);
        }
        let mut returned = BTreeSet::new();
        let mut duplicated = false;
        std::thread::scope(|scope| {
            for group in &handles {
                let closed = &closed;
                scope.spawn(move || {
                    for address in group {
                        let handle = ptr::with_exposed_provenance_mut(*address);
                        if let Some(handle) = NonNull::new(handle) {
                            closed.push(ClosedHandle::Volume {
                                volume: NonNull::dangling(),
                                handle,
                            });
                        }
                    }
                });
            }
            while returned.len() < expected.len() && !duplicated {
                for handle in closed.take() {
                    if let ClosedHandle::Volume { handle, .. } = handle {
                        duplicated |= !returned.insert(handle.as_ptr().expose_provenance());
                    }
                }
                std::thread::yield_now();
            }
        });
        let complete = !duplicated && closed.is_empty() && returned == expected;
        for address in handles.into_iter().flatten() {
            drop(unsafe {
                // SAFETY: Each address came from one Box above and the inbox holds none of them.
                Box::from_raw(ptr::with_exposed_provenance_mut::<OpenedVolumeHandle>(
                    address,
                ))
            });
        }
        if complete {
            Ok(())
        } else {
            Err(DriverError::InternalInvariantViolation)
        }
    }
}
