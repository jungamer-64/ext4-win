//! Intrusive FIFO for mandatory handle finalization. Producers cannot wait for the
//! reactor or allocate queue storage. A pending IRP supplies its own forward link.

use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicPtr, Ordering};
use wdk_sys::LIST_ENTRY;

// The first field is Flink. It is accessed atomically only between exclusive initialization and detachment.
const _: () = {
    assert!(core::mem::offset_of!(LIST_ENTRY, Flink) == 0);
    assert!(align_of::<LIST_ENTRY>() >= align_of::<AtomicPtr<LIST_ENTRY>>());
};

/// An outstanding tail reservation pins its predecessor until the producer links it.
/// The reactor can yield at a publication gap without delaying any other queue.
#[derive(Default)]
pub(super) struct FinalizationQueue {
    /// First reachable node. An empty-to-nonempty producer or the actor publishes this.
    front: AtomicPtr<LIST_ENTRY>,
    /// Exchange order defines FIFO order, including producers interrupted before linking.
    tail: AtomicPtr<LIST_ENTRY>,
}

impl FinalizationQueue {
    /// The caller must signal the actor after publication, even if other producers ran first.
    /// # Safety
    /// Transfer an exclusive, unlinked, nonpaged entry that remains live and inaccessible
    /// to all other users until returned by pop. Publication may permit immediate completion.
    #[expect(
        unsafe_code,
        reason = "the IRP lends Flink for one atomic handoff from the successor to the reactor"
    )]
    pub(super) unsafe fn push(&self, node: NonNull<LIST_ENTRY>) {
        let node = node.as_ptr();
        // SAFETY: This producer still exclusively owns the incoming node.
        unsafe { (*node).Flink = ptr::null_mut() };
        let previous = self.tail.swap(node, Ordering::AcqRel);
        if previous.is_null() {
            self.front.store(node, Ordering::Release);
        } else {
            // SAFETY: The exchange acquires the initialized predecessor and defeats the
            // actor's last-node CAS. Until this store the actor cannot return it. Flink
            // is aligned and all overlapping accesses are pointer-sized atomics.
            unsafe {
                AtomicPtr::from_ptr(previous.cast::<*mut LIST_ENTRY>())
                    .store(node, Ordering::Release);
            }
        }
    }

    /// Only the actor consumes entries. None can also mean the next link is in flight;
    /// the pending budget stays charged and its publisher owes a wakeup.
    #[expect(
        unsafe_code,
        reason = "the consumer acquires a published IRP link before returning exclusive list storage"
    )]
    pub(super) fn pop(&self) -> Option<NonNull<LIST_ENTRY>> {
        let first = NonNull::new(self.front.swap(ptr::null_mut(), Ordering::Acquire))?;
        // SAFETY: The acquired front pins this aligned node. Its only possible concurrent
        // access is the successor's atomic publication through the same Flink field.
        let next = unsafe {
            AtomicPtr::from_ptr(first.as_ptr().cast::<*mut LIST_ENTRY>()).load(Ordering::Acquire)
        };
        if !next.is_null() {
            self.front.store(next, Ordering::Release);
        } else if self
            .tail
            .compare_exchange(
                first.as_ptr(),
                ptr::null_mut(),
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_err()
        {
            // The successor owns the missing link. No producer can observe an empty
            // tail until we consume it, so restoring the front cannot overwrite a new one.
            self.front.store(first.as_ptr(), Ordering::Release);
            return None;
        }
        // SAFETY: Either the successor finished its last access or we removed the tail
        // before a producer could claim it. No queue pointer can reach this node now.
        unsafe { super::pending_irps::initialize_list_head(first.as_ptr()) };
        Some(first)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// An incomplete publication must retain its predecessor and exclude overtaking.
    #[test]
    #[expect(
        unsafe_code,
        reason = "three distinct fixture nodes stay live across a deliberately paused predecessor link"
    )]
    fn delayed_link_pins_the_predecessor_and_preserves_fifo() {
        let queue = FinalizationQueue::default();
        let mut entries = [LIST_ENTRY::default(); 3];
        let [a, b, c] = entries.each_mut().map(NonNull::from);
        // SAFETY: The local array owns every node until the queue is drained below.
        unsafe { queue.push(a) };
        // Interrupt the second producer between its tail exchange and release store.
        let previous = queue.tail.swap(b.as_ptr(), Ordering::AcqRel);
        assert_eq!(previous, a.as_ptr());
        // SAFETY: The third node is unlinked. The second has a null forward link.
        unsafe { queue.push(c) };
        assert!(queue.pop().is_none());
        // SAFETY: The actor retained the first node while this publication was pending.
        unsafe {
            AtomicPtr::from_ptr(previous.cast::<*mut LIST_ENTRY>())
                .store(b.as_ptr(), Ordering::Release);
        }
        for expected in [a, b, c] {
            assert_eq!(queue.pop(), Some(expected));
        }
        assert!(queue.pop().is_none());
    }

    /// # Panics
    /// A racing empty transition must neither lose nor duplicate a terminal request.
    #[test]
    #[expect(
        unsafe_code,
        reason = "each publisher takes a disjoint slice of node addresses retained through the scoped consumer's final drain"
    )]
    fn concurrent_publishers_preserve_each_handles_close_order() {
        const PRODUCERS: usize = 4;
        const PER_HANDLE: usize = 512;
        let queue = FinalizationQueue::default();
        let mut entries = alloc::vec![LIST_ENTRY::default(); PRODUCERS * PER_HANDLE];
        let addresses: alloc::vec::Vec<_> = entries
            .iter_mut()
            .map(|entry| AtomicPtr::new(ptr::from_mut(entry)))
            .collect();
        let mut ends = addresses
            .as_chunks::<PER_HANDLE>()
            .0
            .iter()
            .map(|chunk| chunk.iter())
            .collect::<alloc::vec::Vec<_>>();
        let mut drain = || {
            while let Some(node) = queue.pop() {
                let stream = ends.iter_mut().find(|stream| {
                    stream
                        .as_slice()
                        .first()
                        .is_some_and(|p| p.load(Ordering::Relaxed) == node.as_ptr())
                });
                assert!(stream.and_then(Iterator::next).is_some());
            }
        };
        let barrier = std::sync::Barrier::new(PRODUCERS);
        std::thread::scope(|scope| {
            let producers: alloc::vec::Vec<_> = addresses
                .as_chunks::<PER_HANDLE>()
                .0
                .iter()
                .map(|chunk| {
                    let queue = &queue;
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        for address in chunk {
                            if let Some(node) = NonNull::new(address.load(Ordering::Relaxed)) {
                                // SAFETY: Only this producer publishes the node. Its backing
                                // stays fixed until every thread has joined and the FIFO is empty.
                                unsafe { queue.push(node) };
                            }
                        }
                    })
                })
                .collect();
            while !producers
                .iter()
                .all(std::thread::ScopedJoinHandle::is_finished)
            {
                drain();
                std::thread::yield_now();
            }
        });
        drain();
        assert!(ends.iter().all(|stream| stream.as_slice().is_empty()));
    }
}
