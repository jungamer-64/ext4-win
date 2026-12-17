//! Run-compressed ownership counts for committed allocation clusters.

use crate::disk_format::superblock::ClusterAddress;
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use crate::volume::block_group::ClusterReferenceDelta;
use alloc::vec::Vec;

use core::num::NonZeroU32;

use ext4_shared::Shared;

/// Sorted, disjoint, nonempty cluster intervals with positive per-cluster counts.
/// Adjacent equal-count intervals coalesce. Space depends on ownership boundaries,
/// not on the number of occupied clusters. Published epochs share immutable runs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::volume) struct ClusterReferenceIndex {
    /// The sole mounted ownership representation; zero-count gaps are implicit.
    runs: Vec<ReferenceRun>,
}

/// A half-open cluster interval whose members have the same reference count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReferenceRun {
    /// First included cluster.
    start: ClusterAddress,
    /// First excluded cluster.
    end: ClusterAddress,
    /// Positive block-owner count for every cluster in the interval.
    count: NonZeroU32,
}

impl ClusterReferenceIndex {
    /// Starts the mount accumulator before any recovered ownership is admitted.
    pub(super) const fn new() -> Self {
        Self { runs: Vec::new() }
    }

    /// An empty committed-ownership index for synthetic volume test fixtures.
    #[cfg(test)]
    pub(in crate::volume) const fn empty_fixture() -> Self {
        Self::new()
    }

    /// Copies compressed ownership for test comparisons.
    /// # Errors
    /// Returns allocation failure without modifying the source epoch.
    #[cfg(test)]
    fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            runs: memory::copied_slice(&self.runs)?,
        })
    }

    /// Shares the current snapshot for an empty delta list or individually zero deltas.
    /// Nonempty lists still require validation, even when the current snapshot is reused.
    /// # Errors
    /// Returns allocation, reference exhaustion, or cluster delta validation failures.
    pub(in crate::volume) fn successor_snapshot(
        current: &Shared<Self>,
        deltas: &[ClusterReferenceDelta],
    ) -> Result<Shared<Self>> {
        if deltas.iter().all(|change| change.delta == 0) {
            // Allocation followed by retirement can leave zero entries. Validate
            // their original keys and counts against the current commit epoch.
            if !deltas.is_empty() {
                current.get().validate_deltas(deltas)?;
            }
            current.try_acquire().map_err(memory::shared_failure)
        } else {
            Shared::try_new(current.get().with_deltas(deltas)?).map_err(memory::shared_failure)
        }
    }

    /// Returns zero in unowned gaps, otherwise the containing interval's count.
    pub(in crate::volume) fn count(&self, cluster: ClusterAddress) -> u32 {
        let insertion = self.runs.partition_point(|run| run.start <= cluster);
        insertion
            .checked_sub(1)
            .and_then(|index| self.runs.get(index))
            .filter(|run| cluster < run.end)
            .map_or(0, |run| run.count.get())
    }

    /// Appends monotonically ordered recovered block contributions. Distinct block
    /// ranges may share their boundary cluster; physical alias validation belongs
    /// to the mount scanner and precedes this conversion. On failure the private
    /// mount accumulator must be discarded, never published.
    /// # Errors
    /// Rejects empty/zero-count ranges, backward overlap, overflow or allocation failure.
    pub(super) fn append_owned_range(
        &mut self,
        start: ClusterAddress,
        end: ClusterAddress,
        count: u32,
    ) -> Result<()> {
        let count = NonZeroU32::new(count).ok_or(Error::ClusterReferenceConflict)?;
        if start >= end {
            return Err(Error::ClusterReferenceConflict);
        }
        if let Some(last) = self.runs.last().copied().filter(|run| start < run.end) {
            let boundary_end = ClusterAddress::new(
                start
                    .get()
                    .checked_add(1)
                    .ok_or(Error::ArithmeticOverflow)?,
            );
            if start < last.start || boundary_end != last.end {
                return Err(Error::ClusterReferenceConflict);
            }
            let combined = last
                .count
                .checked_add(count.get())
                .ok_or(Error::ArithmeticOverflow)?;
            self.runs.pop().ok_or(Error::ClusterReferenceConflict)?;
            self.append_disjoint(last.start, start, last.count)?;
            self.append_disjoint(start, boundary_end, combined)?;
            self.append_disjoint(boundary_end, end, count)
        } else {
            self.append_disjoint(start, end, count)
        }
    }

    /// Builds a complete successor without mutating the published source. Deltas
    /// are one accumulated value per cluster; duplicate keys are a contract error.
    /// Strictly increasing keys are borrowed; a descending pair can use local storage.
    /// # Errors
    /// Rejects negative/overflowing counts, duplicate keys, address overflow and
    /// allocation failure. Every failure leaves the source epoch unchanged.
    pub(in crate::volume) fn with_deltas(&self, deltas: &[ClusterReferenceDelta]) -> Result<Self> {
        let mut output = Self::new();
        self.walk_deltas(deltas, |start, end, count| {
            output.append_disjoint(start, end, count)
        })?;
        Ok(output)
    }

    /// Checks deltas without allocating a successor snapshot. Commit always checks
    /// nonempty deltas against the current epoch, even when it can share that snapshot.
    /// # Errors
    /// Rejects inconsistent counts, duplicate keys or overflowing output runs. Unordered
    /// lists other than a distinct descending pair can also fail while copying and sorting.
    pub(in crate::volume) fn validate_deltas(
        &self,
        deltas: &[ClusterReferenceDelta],
    ) -> Result<()> {
        let mut last = None;
        let mut run_count = 0_usize;
        self.walk_deltas(deltas, |start, end, count| {
            if let Some(run) = Self::coalesce_disjoint(last.as_mut(), start, end, count)? {
                run_count = run_count.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                last = Some(run);
            }
            Ok(())
        })
    }

    /// Emits unchanged and updated intervals through the same ordered delta walk.
    /// # Errors
    /// Rejects duplicate or conflicting deltas and arithmetic overflow. A descending pair uses
    /// two local rows; copying and sorting other unordered lists can fail. Propagates any error
    /// returned by the interval consumer.
    fn walk_deltas(
        &self,
        deltas: &[ClusterReferenceDelta],
        mut emit: impl FnMut(ClusterAddress, ClusterAddress, NonZeroU32) -> Result<()>,
    ) -> Result<()> {
        let descending_pair;
        let mut scratch;
        let deltas = if deltas.is_sorted_by(|left, right| left.cluster < right.cluster) {
            deltas
        } else if let [first, second] = deltas
            && first.cluster > second.cluster
        {
            // The consumer sees canonical keys; the staged list retains its insertion order.
            descending_pair = [*second, *first];
            descending_pair.as_slice()
        } else {
            scratch = memory::copied_slice(deltas)?;
            crate::order::heap_sort_by(&mut scratch, |left, right| {
                left.cluster.cmp(&right.cluster)
            })?;
            scratch.as_slice()
        };
        let mut remaining = self.runs.iter().copied();
        let mut current = remaining.next();
        let mut previous = None;
        for delta in deltas {
            if previous == Some(delta.cluster) {
                return Err(Error::ClusterReferenceConflict);
            }
            previous = Some(delta.cluster);
            while let Some(run) = current.filter(|run| run.end <= delta.cluster) {
                emit(run.start, run.end, run.count)?;
                current = remaining.next();
            }
            let end = ClusterAddress::new(
                delta
                    .cluster
                    .get()
                    .checked_add(1)
                    .ok_or(Error::ArithmeticOverflow)?,
            );
            let mut count = 0;
            if let Some(run) = current.filter(|run| run.start <= delta.cluster) {
                emit(run.start, delta.cluster, run.count)?;
                count = i32::try_from(run.count.get()).map_err(|_| Error::ArithmeticOverflow)?;
                current = if end < run.end {
                    Some(ReferenceRun { start: end, ..run })
                } else {
                    remaining.next()
                };
            }
            let updated = count
                .checked_add(delta.delta)
                .ok_or(Error::ArithmeticOverflow)?;
            let updated = u32::try_from(updated).map_err(|_| Error::ClusterReferenceConflict)?;
            if let Some(count) = NonZeroU32::new(updated) {
                emit(delta.cluster, end, count)?;
            }
        }
        if let Some(run) = current {
            emit(run.start, run.end, run.count)?;
        }
        for run in remaining {
            emit(run.start, run.end, run.count)?;
        }
        Ok(())
    }

    /// Coalesces an ordered interval; an empty split contributes nothing.
    /// # Errors
    /// Rejects reversed or overlapping intervals and reports allocation failure.
    fn append_disjoint(
        &mut self,
        start: ClusterAddress,
        end: ClusterAddress,
        count: NonZeroU32,
    ) -> Result<()> {
        if let Some(run) = Self::coalesce_disjoint(self.runs.last_mut(), start, end, count)? {
            self.runs.try_push(run)?;
        }
        Ok(())
    }

    /// Validates against the last emitted run, extending it or returning a new run.
    /// # Errors
    /// Rejects reversed or overlapping intervals.
    fn coalesce_disjoint(
        last: Option<&mut ReferenceRun>,
        start: ClusterAddress,
        end: ClusterAddress,
        count: NonZeroU32,
    ) -> Result<Option<ReferenceRun>> {
        if start > end {
            return Err(Error::ClusterReferenceConflict);
        }
        if start == end {
            return Ok(None);
        }
        if let Some(last) = last {
            if start < last.end {
                return Err(Error::ClusterReferenceConflict);
            }
            if start == last.end && count == last.count {
                last.end = end;
                return Ok(None);
            }
        }
        Ok(Some(ReferenceRun { start, end, count }))
    }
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

    #[test]
    fn unchanged_epoch_reuses_snapshot_and_changed_epoch_keeps_old_counts() -> Result<()> {
        let cluster = ClusterAddress::new(2);
        let mut index = ClusterReferenceIndex::new();
        index.append_owned_range(cluster, ClusterAddress::new(4), 1)?;
        let current = Shared::try_new(index).map_err(memory::shared_failure)?;

        let unchanged = ClusterReferenceIndex::successor_snapshot(&current, &[])?;
        assert!(core::ptr::eq(current.get(), unchanged.get()));

        let changed = ClusterReferenceIndex::successor_snapshot(
            &current,
            &[ClusterReferenceDelta { cluster, delta: 1 }],
        )?;
        let checkpoint = changed.try_acquire().map_err(memory::shared_failure)?;
        assert!(!core::ptr::eq(current.get(), changed.get()));
        assert!(core::ptr::eq(changed.get(), checkpoint.get()));
        assert_eq!(current.get().count(cluster), 1);
        assert_eq!(checkpoint.get().count(cluster), 2);
        Ok(())
    }

    #[test]
    fn only_individually_zero_deltas_preserve_the_current_snapshot() -> Result<()> {
        let cluster = ClusterAddress::new;
        let mut index = ClusterReferenceIndex::new();
        index.append_owned_range(cluster(2), cluster(4), 1)?;
        let previous = Shared::try_new(index).map_err(memory::shared_failure)?;

        // A move preserves the total, but both individual counts change.
        let moved = [(2, -1), (5, 1)].map(|(address, delta)| ClusterReferenceDelta {
            cluster: cluster(address),
            delta,
        });
        let current = ClusterReferenceIndex::successor_snapshot(&previous, &moved)?;
        assert!(!core::ptr::eq(previous.get(), current.get()));
        assert_eq!(previous.get().count(cluster(2)), 1);
        assert_eq!(current.get().count(cluster(2)), 0);
        assert_eq!(current.get().count(cluster(5)), 1);

        // Unordered keys include both a released cluster and existing ownership.
        let zero = [5, 2, 3].map(|address| ClusterReferenceDelta {
            cluster: cluster(address),
            delta: 0,
        });
        let successor = ClusterReferenceIndex::successor_snapshot(&current, &zero)?;
        assert_eq!(successor.get(), &current.get().with_deltas(&zero)?);
        assert!(core::ptr::eq(successor.get(), current.get()));
        Ok(())
    }

    /// Descending distinct rows emit the same walk without changing the source order.
    #[test]
    fn descending_pair_preserves_the_sorted_walk_and_zero_identity() -> Result<()> {
        let cluster = ClusterAddress::new;
        let change = |address, delta| ClusterReferenceDelta {
            cluster: cluster(address),
            delta,
        };
        let mut index = ClusterReferenceIndex::new();
        index.append_owned_range(cluster(2), cluster(5), 1)?;
        index.append_owned_range(cluster(11), cluster(14), 2)?;
        let ascending = [change(3, -1), change(9, 1)];
        let descending = [change(9, 1), change(3, -1)];
        let walk = |changes: &[ClusterReferenceDelta]| {
            let mut emitted = Vec::new();
            index.walk_deltas(changes, |first, end, count| {
                emitted.try_push((first.get(), end.get(), count.get()))
            })?;
            Ok::<_, Error>(emitted)
        };
        let expected = [(2, 3, 1), (4, 5, 1), (9, 10, 1), (11, 14, 2)];
        assert_eq!(walk(&ascending)?, expected);
        assert_eq!(walk(&descending)?, expected);
        index.validate_deltas(&ascending)?;
        index.validate_deltas(&descending)?;
        assert_eq!(
            index.with_deltas(&descending)?,
            index.with_deltas(&ascending)?
        );
        assert_eq!(descending, [change(9, 1), change(3, -1)]);
        assert_eq!(index.count(cluster(3)), 1);
        assert_eq!(index.count(cluster(9)), 0);

        let current = Shared::try_new(index).map_err(memory::shared_failure)?;
        for zeroes in [[change(3, 0), change(9, 0)], [change(9, 0), change(3, 0)]] {
            let same = ClusterReferenceIndex::successor_snapshot(&current, &zeroes)?;
            assert!(core::ptr::eq(current.get(), same.get()));
        }
        let equal = [change(9, 0), change(9, 0)];
        assert_eq!(
            current.get().validate_deltas(&equal),
            Err(Error::ClusterReferenceConflict)
        );
        assert_eq!(
            ClusterReferenceIndex::successor_snapshot(&current, &equal).err(),
            Some(Error::ClusterReferenceConflict)
        );
        Ok(())
    }

    #[test]
    fn ordered_cluster_deltas_match_reordered_and_single_updates() -> Result<()> {
        let mut index = ClusterReferenceIndex::new();
        index.append_owned_range(ClusterAddress::new(2), ClusterAddress::new(5), 1)?;
        let [remove, share, add] =
            [(2, -1), (3, 1), (5, 1)].map(|(cluster, delta)| ClusterReferenceDelta {
                cluster: ClusterAddress::new(cluster),
                delta,
            });
        let ordered = [remove, share, add];
        let reordered = [remove, add, share];
        index.validate_deltas(&ordered)?;
        index.validate_deltas(&reordered)?;
        let successor = index.with_deltas(&ordered)?;
        assert_eq!(successor, index.with_deltas(&reordered)?);
        let mut single = index.try_clone()?;
        for delta in ordered {
            single.validate_deltas(&[delta])?;
            single = single.with_deltas(&[delta])?;
        }
        assert_eq!(successor, single);
        assert_eq!(successor.count(remove.cluster), 0);
        assert_eq!(successor.count(share.cluster), 2);
        assert_eq!(successor.count(add.cluster), 1);
        Ok(())
    }

    #[test]
    fn ownership_boundaries_and_epoch_deltas_match_dense_counts() -> Result<()> {
        let mut index = ClusterReferenceIndex::new();
        let mut expected = [0_u32; 32];
        for (start, end, count) in [(2, 9, 1), (8, 12, 2), (12, 20, 2), (25, 28, 4)] {
            index.append_owned_range(
                ClusterAddress::new(start),
                ClusterAddress::new(end),
                count,
            )?;
            for slot in expected
                .iter_mut()
                .take(usize::try_from(end).map_err(|_| Error::ArithmeticOverflow)?)
                .skip(usize::try_from(start).map_err(|_| Error::ArithmeticOverflow)?)
            {
                *slot += count;
            }
        }
        for changes in [
            [(19, -2), (2, -1), (9, 1), (0, 1)],
            [(8, -3), (20, 2), (19, 2), (31, 1)],
            [(0, -1), (9, -1), (8, 2), (2, 1)],
        ] {
            let previous = index.try_clone()?;
            let deltas = changes.map(|(cluster, delta)| ClusterReferenceDelta {
                cluster: ClusterAddress::new(cluster),
                delta,
            });
            index.validate_deltas(&deltas)?;
            assert_eq!(index, previous);
            let successor = index.with_deltas(&deltas)?;
            assert_eq!(index, previous);
            for (cluster, delta) in changes {
                let slot = expected
                    .get_mut(usize::try_from(cluster).map_err(|_| Error::ArithmeticOverflow)?)
                    .ok_or(Error::InvalidClusterGeometry)?;
                *slot = slot
                    .checked_add_signed(delta)
                    .ok_or(Error::ArithmeticOverflow)?;
            }
            for (cluster, expected) in expected.iter().copied().enumerate() {
                assert_eq!(
                    successor.count(ClusterAddress::new(
                        u64::try_from(cluster).map_err(|_| Error::ArithmeticOverflow)?
                    )),
                    expected
                );
            }
            index = successor;
        }
        Ok(())
    }

    #[test]
    fn contiguous_ownership_stays_bounded_across_split_merge_and_failure() -> Result<()> {
        let mut index = ClusterReferenceIndex::new();
        index.append_owned_range(
            ClusterAddress::new(0),
            ClusterAddress::new(1_000_000_000),
            1,
        )?;
        let delta = ClusterReferenceDelta {
            cluster: ClusterAddress::new(500_000_000),
            delta: 1,
        };
        index.validate_deltas(&[delta])?;
        assert_eq!(index.runs.len(), 1);
        assert_eq!(index.count(delta.cluster), 1);
        let split = index.with_deltas(&[delta])?;
        // Ownership storage is bounded by count transitions, independent of interval length.
        assert_eq!(index.runs.len(), 1);
        assert_eq!(split.runs.len(), 3);
        assert_eq!(split.count(delta.cluster), 2);
        assert_eq!(split.count(ClusterAddress::new(1_000_000_000)), 0);
        let coalesce = [ClusterReferenceDelta { delta: -1, ..delta }];
        split.validate_deltas(&coalesce)?;
        assert_eq!(split.runs.len(), 3);
        assert_eq!(split.count(delta.cluster), 2);
        assert_eq!(split.with_deltas(&coalesce)?, index);
        for (changes, error) in [
            (
                alloc::vec![ClusterReferenceDelta { delta: -2, ..delta }],
                Error::ClusterReferenceConflict,
            ),
            (
                alloc::vec![ClusterReferenceDelta {
                    delta: i32::MAX,
                    ..delta
                }],
                Error::ArithmeticOverflow,
            ),
            (alloc::vec![delta, delta], Error::ClusterReferenceConflict),
        ] {
            let before = index.try_clone()?;
            assert_eq!(index.with_deltas(&changes), Err(error));
            assert_eq!(index, before);
        }
        Ok(())
    }
}
