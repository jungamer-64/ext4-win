//! Completion callbacks can run at DISPATCH_LEVEL or inline during registration.
//! Each owns one distinct active slot until the sole actor consumes its result.

use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

use super::{KernelWideInconsistency, MAX_OPERATIONS};

const _: () = assert!(MAX_OPERATIONS.is_power_of_two());

/// FIFO with a single reader and at most one outstanding return per operation.
/// Reservation precedes publication. A preempted producer can delay consumption
/// of later entries, but neither the actor nor another callback waits on it.
pub(super) struct CompletionInbox<T> {
    /// Each callback reserves its position exactly once, including inline returns.
    reserved: AtomicUsize,
    /// Only the reactor advances this cursor, after taking the corresponding pointer.
    consumed: AtomicUsize,
    /// Unconsumed reservations fit even when every operation completes at once.
    cells: [AtomicPtr<T>; MAX_OPERATIONS],
}

impl<T> Default for CompletionInbox<T> {
    fn default() -> Self {
        Self {
            reserved: AtomicUsize::new(0),
            consumed: AtomicUsize::new(0),
            cells: [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_OPERATIONS],
        }
    }
}

impl<T> CompletionInbox<T> {
    /// Counter wrap preserves the physical position because capacity divides the counter domain.
    fn cell(&self, position: usize) -> &AtomicPtr<T> {
        self.cells
            .get(position % MAX_OPERATIONS)
            .unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            })
    }

    /// Publish the result before signaling. A slot cannot submit again while its
    /// envelope is outstanding, so finding an occupied cell is a duplicate return.
    pub(super) fn push(&self, envelope: NonNull<T>) {
        let position = self.reserved.fetch_add(1, Ordering::Relaxed);
        if self
            .cell(position)
            .compare_exchange(
                core::ptr::null_mut(),
                envelope.as_ptr(),
                Ordering::Release,
                Ordering::Relaxed,
            )
            .is_err()
        {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
    }

    /// Transfers ownership to the sole actor. A delayed head publishes its own
    /// notification even if a later callback has already requested a scan.
    pub(super) fn pop(&self) -> Option<NonNull<T>> {
        let position = self.consumed.load(Ordering::Relaxed);
        let cell = self.cell(position);
        if cell.load(Ordering::Relaxed).is_null() {
            return None;
        }
        let result = NonNull::new(cell.swap(core::ptr::null_mut(), Ordering::Acquire))?;
        self.consumed
            .store(position.wrapping_add(1), Ordering::Release);
        Some(result)
    }

    /// At quiescence an unpublished reservation is still outstanding work.
    pub(super) fn is_empty(&self) -> bool {
        self.reserved.load(Ordering::Acquire) == self.consumed.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Every active slot must be able to return before the actor runs, including across wrap.
    #[test]
    fn full_inbox_preserves_fifo_across_wrap() {
        let inbox = CompletionInbox::default();
        let start = usize::MAX.wrapping_sub(3);
        inbox.reserved.store(start, Ordering::Relaxed);
        inbox.consumed.store(start, Ordering::Relaxed);
        let items = [0_u32; MAX_OPERATIONS];
        for item in &items {
            inbox.push(NonNull::from(item));
        }
        assert!(!inbox.is_empty());
        for item in &items {
            assert_eq!(inbox.pop(), Some(NonNull::from(item)));
        }
        assert!(inbox.pop().is_none());
        assert!(inbox.is_empty());
    }

    /// # Panics
    /// A completed later callback cannot displace an earlier, preempted callback.
    #[test]
    fn reserved_head_remains_pending_until_published() {
        let inbox = CompletionInbox::default();
        let first = 1;
        let second = 2;
        let position = inbox.reserved.fetch_add(1, Ordering::Relaxed);
        inbox.push(NonNull::from(&second));
        assert!(inbox.pop().is_none());
        assert!(!inbox.is_empty());
        inbox
            .cell(position)
            .store(NonNull::from(&first).as_ptr(), Ordering::Release);
        assert_eq!(inbox.pop(), Some(NonNull::from(&first)));
        assert_eq!(inbox.pop(), Some(NonNull::from(&second)));
        assert!(inbox.is_empty());
    }

    /// # Panics
    /// Concurrent publishers may interleave but must never drop or duplicate a return.
    #[test]
    fn concurrent_returns_are_consumed_exactly_once() {
        let inbox = CompletionInbox::default();
        let items = [0_u32; MAX_OPERATIONS];
        std::thread::scope(|scope| {
            for chunk in items.as_chunks::<8>().0.iter() {
                let queue = &inbox;
                scope.spawn(move || {
                    for item in chunk {
                        queue.push(NonNull::from(item));
                    }
                });
            }
        });
        let mut seen = alloc::collections::BTreeSet::new();
        while let Some(item) = inbox.pop() {
            assert!(seen.insert(item));
        }
        assert!(inbox.is_empty());
        assert_eq!(seen, items.iter().map(NonNull::from).collect());
    }
}
