//! Bounded reuse of nonpaged allocations across short filesystem operations.
//! A slot owns a whole backing allocation, never a pointer into its payload.
//! There are no linked lists, waits, or memory allocations for bookkeeping.

use core::{
    alloc::{GlobalAlloc, Layout},
    ptr,
    sync::atomic::{AtomicPtr, Ordering},
};

/// Maximum number of idle allocations retained per class, independent of active demand.
const IDLE_LIMIT: usize = 64;
/// Idle bytes per class, independent of the number of in-flight requests.
const IDLE_BYTES: usize = 256 * 1024;

/// Describes the backing layout only. No allocation-sized object lives on the kernel stack.
#[repr(align(16))]
struct PoolBytes<const N: usize> {
    /// Each slot serves requests up to this width with the native small-pool alignment.
    _bytes: [u8; N],
}

/// A whole page can serve both ordinary file images and sector-aligned lower I/O.
/// This layout is used only for allocation, never as a by-value buffer.
#[repr(align(4096))]
struct TransferPage {
    /// Full storage remains available to the next request regardless of its alignment.
    _bytes: [u8; 4096],
}

/// An empty slot has no owner. Only the pointer removed by an acquiring swap may be used.
struct Class {
    /// Same layout for obtaining and ultimately releasing every entry in this class.
    layout: Layout,
    /// Caps retained backing bytes even for multi-page transfers.
    idle_limit: usize,
    /// Released storage. Relaxed observations only avoid unnecessary interlocked operations.
    idle: [AtomicPtr<u8>; IDLE_LIMIT],
}

impl Class {
    /// Creates an empty set of slots without reserving any nonpaged storage.
    const fn new<T>() -> Self {
        Self {
            layout: Layout::new::<T>(),
            idle_limit: const { IDLE_BYTES / size_of::<T>() },
            idle: [const { AtomicPtr::new(ptr::null_mut()) }; IDLE_LIMIT],
        }
    }

    /// The fixed slot array and the class byte budget apply together.
    fn slots(&self) -> impl Iterator<Item = &AtomicPtr<u8>> {
        self.idle.iter().take(self.idle_limit)
    }

    /// Transfers ownership from a single occupied slot, or misses under contention.
    fn take(&self) -> Option<*mut u8> {
        self.slots().find_map(|slot| {
            if slot.load(Ordering::Relaxed).is_null() {
                return None;
            }
            let block = slot.swap(ptr::null_mut(), Ordering::Acquire);
            (!block.is_null()).then_some(block)
        })
    }
}

/// Driver-lifetime cache. The full transfer window is exact-size only so
/// smaller, long-lived buffers never pin a multi-page class by rounding.
pub(crate) struct Pool<A> {
    /// Sole source and final owner of kernel storage.
    backing: A,
    /// Ascending powers of two keep normal requests within twice their requested size
    /// above the minimum class.
    classes: [Class; 8],
    /// Full 64 KiB data windows can also back page-aligned lower transfers.
    transfer: Class,
}

impl<A: GlobalAlloc> Pool<A> {
    /// The storage source remains available even during driver initialization and rundown.
    pub(crate) const fn new(backing: A) -> Self {
        Self {
            backing,
            classes: [
                Class::new::<PoolBytes<32>>(),
                Class::new::<PoolBytes<64>>(),
                Class::new::<PoolBytes<128>>(),
                Class::new::<PoolBytes<256>>(),
                Class::new::<PoolBytes<512>>(),
                Class::new::<PoolBytes<1024>>(),
                Class::new::<PoolBytes<2048>>(),
                Class::new::<TransferPage>(),
            ],
            transfer: Class::new::<[TransferPage; 16]>(),
        }
    }

    /// Selection depends only on the original layout, including on a cache miss.
    fn class(&self, request: Layout) -> Option<&Class> {
        // A smaller sector must not consume a whole page solely for alignment.
        let class = if request.size() > size_of::<TransferPage>() {
            (request.size() == self.transfer.layout.size()).then_some(&self.transfer)?
        } else {
            self.classes
                .iter()
                .find(|class| request.size() <= class.layout.size())?
        };
        (request.align() <= class.layout.align()).then_some(class)
    }

    /// Every occupied slot was cleared across its complete class before publication.
    /// Only a miss needs to distinguish ordinary storage from zeroed storage.
    fn reuse_or_allocate(
        &self,
        layout: Layout,
        allocate: impl FnOnce(Layout) -> *mut u8,
    ) -> *mut u8 {
        match self.class(layout) {
            Some(class) => class.take().unwrap_or_else(|| allocate(class.layout)),
            None => allocate(layout),
        }
    }

    /// Failed load and final unload call this after retiring all users. An overlapping
    /// return would still be safe, but could leave storage behind after the last sweep.
    #[expect(
        unsafe_code,
        reason = "only the thread that removed a slot owns its backing allocation"
    )]
    pub(crate) fn drain(&self) {
        for class in self.classes.iter().chain(core::iter::once(&self.transfer)) {
            for slot in class.slots() {
                let block = slot.swap(ptr::null_mut(), Ordering::Acquire);
                if !block.is_null() {
                    // SAFETY: The release published the whole block under this class layout.
                    // Swapping it out prevents any other owner from reclaiming it.
                    unsafe { self.backing.dealloc(block, class.layout) };
                }
            }
        }
    }
}

#[expect(
    unsafe_code,
    reason = "the global allocator transfers exclusive raw allocations between Rust, atomic slots and the nonpaged backing pool"
)]
// SAFETY: Every accepted class covers the requested size and alignment. Both allocation
// and deallocation select the same class. A release publishes exactly one allocation
// to one empty slot, and only the acquiring swap consumes it. No path can unwind,
// block on another user, or reenter the allocator through bookkeeping.
unsafe impl<A: GlobalAlloc + Sync> GlobalAlloc for Pool<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.reuse_or_allocate(layout, |backing_layout| {
            // SAFETY: The caller supplies a nonempty layout. Its class covers the size
            // and alignment and is reconstructed by dealloc from the original layout.
            unsafe { self.backing.alloc(backing_layout) }
        })
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.reuse_or_allocate(layout, |backing_layout| {
            // SAFETY: On a miss the nonempty backing layout covers the request. On
            // a hit the acquiring swap observes the scrub before the releasing CAS.
            unsafe { self.backing.alloc_zeroed(backing_layout) }
        })
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        let backing_layout = if let Some(class) = self.class(layout) {
            // SAFETY: The caller has relinquished the entire allocation. This pool
            // allocated the full class width, including any unused suffix.
            unsafe { block.write_bytes(0, class.layout.size()) };
            for slot in class.slots() {
                if slot.load(Ordering::Relaxed).is_null()
                    && slot
                        .compare_exchange(
                            ptr::null_mut(),
                            block,
                            Ordering::Release,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                {
                    return;
                }
            }
            class.layout
        } else {
            layout
        };
        // SAFETY: No slot took this allocation. The pointer and original backing
        // layout still belong exclusively to the caller of dealloc.
        unsafe { self.backing.dealloc(block, backing_layout) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicUsize};
    use std::alloc::System;

    #[derive(Default)]
    struct Backing {
        live: AtomicUsize,
        exhausted: AtomicBool,
    }

    #[expect(
        unsafe_code,
        reason = "host tests track actual live bytes across pool hits, misses and final rundown"
    )]
    // SAFETY: This counter delegates each non-rejected request to System unchanged.
    // Both counters are atomic and the allocation path never formats or asserts.
    unsafe impl GlobalAlloc for Backing {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if self.exhausted.load(Ordering::Relaxed) {
                return ptr::null_mut();
            }
            // SAFETY: GlobalAlloc's nonzero valid layout is forwarded verbatim.
            let block = unsafe { System.alloc(layout) };
            if !block.is_null() {
                // SAFETY: The host backing still owns all bytes, including class padding.
                unsafe { block.write_bytes(0xcc, layout.size()) };
                self.live.fetch_add(layout.size(), Ordering::Relaxed);
            }
            block
        }

        unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
            self.live.fetch_sub(layout.size(), Ordering::Relaxed);
            // SAFETY: Every successful allocation came directly from System.
            unsafe { System.dealloc(block, layout) };
        }
    }

    /// # Panics
    /// Fails if an occupied slot is reused, the cleared suffix is stale, or rundown leaks.
    #[test]
    #[expect(
        unsafe_code,
        reason = "exercise exact GlobalAlloc ownership across size rounding, exhaustion, and reuse"
    )]
    fn busy_entries_are_exclusive_and_recycled_bytes_are_clear() {
        let pool = Pool::new(Backing::default());
        let small = Layout::new::<[u8; 33]>();
        let large = Layout::new::<PoolBytes<64>>();
        // SAFETY: Both test layouts are nonzero.
        let first = unsafe { pool.alloc_zeroed(small) };
        assert!(!first.is_null());
        // SAFETY: This cold allocation owns at least the requested initialized bytes.
        let initial = unsafe { core::slice::from_raw_parts(first, small.size()) };
        assert!(initial.iter().all(|byte| *byte == 0));
        // SAFETY: The first allocation owns all 33 bytes until returned.
        unsafe { first.write_bytes(0xae, small.size()) };
        pool.backing.exhausted.store(true, Ordering::Relaxed);
        // SAFETY: The live allocation has not been returned. The backing rejects new storage.
        assert!(unsafe { pool.alloc(large) }.is_null());
        // SAFETY: Returning the first block once under its original layout.
        unsafe { pool.dealloc(first, small) };
        // SAFETY: The nonzero request can now use the released entry.
        let second = unsafe { pool.alloc(large) };
        assert!(!second.is_null());
        assert!(second.addr().is_multiple_of(large.align()));
        // SAFETY: Only a returned, fully cleared slot can satisfy this allocation.
        let bytes = unsafe { core::slice::from_raw_parts(second, large.size()) };
        assert_eq!(bytes, [0; 64]);
        // SAFETY: No borrow of the second allocation survives this return.
        unsafe { pool.dealloc(second, large) };
        pool.drain();
        assert_eq!(pool.backing.live.load(Ordering::Relaxed), 0);
    }

    /// # Panics
    /// Fails if a page returned by a normal byte vector cannot serve a subsequent
    /// aligned transfer without obtaining a second allocation.
    #[test]
    #[expect(
        unsafe_code,
        reason = "the two consecutive owners request distinct alignments from the same backing page"
    )]
    fn byte_image_can_supply_a_page_aligned_transfer() {
        let pool = Pool::new(Backing::default());
        let bytes = Layout::new::<[u8; 4096]>();
        // SAFETY: The byte image has nonzero length.
        let image = unsafe { pool.alloc(bytes) };
        assert!(!image.is_null());
        // SAFETY: The image is solely owned and released with its original layout.
        unsafe { pool.dealloc(image, bytes) };
        pool.backing.exhausted.store(true, Ordering::Relaxed);
        let aligned = Layout::new::<TransferPage>();
        // SAFETY: The page request has nonzero size and a valid power-of-two alignment.
        let transfer = unsafe { pool.alloc(aligned) };
        assert!(!transfer.is_null());
        assert!(transfer.addr().is_multiple_of(4096));
        // SAFETY: The second allocation is released under its own page-aligned layout.
        unsafe { pool.dealloc(transfer, aligned) };
        pool.drain();
        assert_eq!(pool.backing.live.load(Ordering::Relaxed), 0);
    }

    /// # Panics
    /// A window cannot retain another owner's data or consume cache space for adjacent sizes.
    #[test]
    #[expect(
        unsafe_code,
        reason = "exercise the global allocator contract with distinct live transfer buffers and forced backing exhaustion"
    )]
    fn full_windows_reuse_cleared_pages_within_the_idle_byte_budget() {
        let pool = Pool::new(Backing::default());
        let plain = Layout::new::<[u8; 65536]>();
        let aligned = Layout::new::<[TransferPage; 16]>();
        const RETAINED: usize = IDLE_BYTES / 65536;
        let mut live = [ptr::null_mut(); RETAINED + 1];
        for block in &mut live {
            // SAFETY: Each nonempty window remains exclusively held until the next loop.
            *block = unsafe { pool.alloc(plain) };
            assert!(!block.is_null());
            // SAFETY: Touch the whole window, including the last page before reuse.
            unsafe { block.write_bytes(0x5a, plain.size()) };
        }
        for block in live {
            // SAFETY: Each outstanding allocation is consumed once with its original byte layout.
            unsafe { pool.dealloc(block, plain) };
        }
        assert_eq!(pool.backing.live.load(Ordering::Relaxed), IDLE_BYTES);
        pool.backing.exhausted.store(true, Ordering::Relaxed);
        for other in [Layout::new::<[u8; 65535]>(), Layout::new::<[u8; 65537]>()] {
            // SAFETY: Both valid nonzero requests must miss the exact-size class.
            let unexpected = unsafe { pool.alloc(other) };
            assert!(unexpected.is_null());
        }
        let mut reused = [ptr::null_mut(); RETAINED];
        for block in &mut reused {
            // SAFETY: Only a previously returned full window can satisfy this layout.
            *block = unsafe { pool.alloc_zeroed(aligned) };
            assert!(!block.is_null());
            assert!(block.addr().is_multiple_of(aligned.align()));
            // SAFETY: A reserve hit must initialize the complete exclusively held window.
            let bytes = unsafe { core::slice::from_raw_parts(*block, aligned.size()) };
            assert!(bytes.iter().all(|byte| *byte == 0));
        }
        // SAFETY: All cached windows remain live and a backing miss is recoverable.
        let extra = unsafe { pool.alloc_zeroed(aligned) };
        assert!(extra.is_null());
        for block in reused {
            // SAFETY: No borrows remain and each owner used the same aligned layout.
            unsafe { pool.dealloc(block, aligned) };
        }
        pool.drain();
        assert_eq!(pool.backing.live.load(Ordering::Relaxed), 0);
    }

    /// # Panics
    /// Fails on a missed alignment, a retained overflow block, or unreleased backing bytes.
    #[test]
    #[expect(
        unsafe_code,
        reason = "exercise simultaneous owners, full classes and direct allocations with stricter alignment"
    )]
    fn excess_and_unpooled_requests_return_to_the_backing_allocator() {
        let pool = Pool::new(Backing::default());
        let layout = Layout::new::<[u8; 4096]>();
        let mut blocks = [ptr::null_mut(); IDLE_LIMIT + 1];
        for block in &mut blocks {
            // SAFETY: The page request is nonzero and each success is retained below.
            *block = unsafe { pool.alloc(layout) };
            assert!(!block.is_null());
        }
        for block in blocks {
            // SAFETY: Each pointer was obtained once with this layout and is consumed here.
            unsafe { pool.dealloc(block, layout) };
        }
        assert_eq!(pool.backing.live.load(Ordering::Relaxed), IDLE_LIMIT * 4096);
        #[repr(align(512))]
        struct Sector {
            _bytes: [u8; 512],
        }
        for layout in [Layout::new::<Sector>(), Layout::new::<[u8; 4097]>()] {
            // SAFETY: Both direct requests are nonzero.
            let block = unsafe { pool.alloc(layout) };
            assert!(!block.is_null());
            assert!(block.addr().is_multiple_of(layout.align()));
            // SAFETY: This pointer is released using its exact requested layout.
            unsafe { pool.dealloc(block, layout) };
            assert_eq!(pool.backing.live.load(Ordering::Relaxed), IDLE_LIMIT * 4096);
        }
        pool.drain();
        assert_eq!(pool.backing.live.load(Ordering::Relaxed), 0);
    }

    /// # Panics
    /// Fails if competing threads ever hold the same address or leave a block outstanding.
    #[test]
    #[expect(
        unsafe_code,
        reason = "retain eight raw allocations across a synchronized ownership check before racing returns"
    )]
    fn concurrent_owners_receive_distinct_storage() {
        const WORKERS: usize = 8;
        let pool = Pool::new(Backing::default());
        let addresses = [const { AtomicUsize::new(0) }; WORKERS];
        let barrier = std::sync::Barrier::new(WORKERS);
        let distinct = AtomicBool::new(true);
        std::thread::scope(|scope| {
            for address in &addresses {
                scope.spawn(|| {
                    let layout = Layout::new::<[u8; 256]>();
                    for _ in 0..128 {
                        // SAFETY: The requested buffer is nonempty and stays live through both barriers.
                        let block = unsafe { pool.alloc(layout) };
                        address.store(block.addr(), Ordering::Relaxed);
                        barrier.wait();
                        if block.is_null()
                            || addresses.iter().any(|other| {
                                !ptr::eq(address, other)
                                    && other.load(Ordering::Relaxed) == block.addr()
                            })
                        {
                            distinct.store(false, Ordering::Relaxed);
                        }
                        barrier.wait();
                        if !block.is_null() {
                            // SAFETY: This worker consumes its one successful allocation for this round.
                            unsafe { pool.dealloc(block, layout) };
                        }
                    }
                });
            }
        });
        assert!(distinct.load(Ordering::Relaxed));
        pool.drain();
        assert_eq!(pool.backing.live.load(Ordering::Relaxed), 0);
    }
}
