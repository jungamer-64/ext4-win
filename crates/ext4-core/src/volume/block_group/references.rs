//! Run-compressed ownership counts for committed allocation clusters.

use crate::disk::block::BlockAddress;
use crate::disk_format::superblock::{ClusterAddress, Superblock};
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use crate::volume::block_group::{ClusterReferenceDeltas, cluster_coverage};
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
    /// Starts an accumulator before any ownership is admitted.
    pub(in crate::volume) const fn new() -> Self {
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

    /// Shares the current snapshot when every touched cluster kept its count.
    /// Zero changes still require validation against the commit epoch.
    /// # Errors
    /// Returns allocation, reference exhaustion, or cluster delta validation failures.
    pub(in crate::volume) fn successor_snapshot(
        current: &Shared<Self>,
        deltas: &ClusterReferenceDeltas,
    ) -> Result<Shared<Self>> {
        if deltas.runs().iter().all(|change| change.delta == 0) {
            current.get().validate_deltas(deltas)?;
            current.try_acquire().map_err(memory::shared_failure)
        } else {
            Shared::try_new(current.get().with_deltas(deltas)?).map_err(memory::shared_failure)
        }
    }

    /// Returns zero in unowned gaps, otherwise the containing interval's count.
    pub(in crate::volume) fn count(&self, cluster: ClusterAddress) -> u32 {
        self.run_after(cluster)
            .filter(|run| run.start <= cluster)
            .map_or(0, |run| run.count.get())
    }

    /// Returns the interval containing `cluster`, otherwise the next one above it.
    fn run_after(&self, cluster: ClusterAddress) -> Option<&ReferenceRun> {
        self.runs
            .get(self.runs.partition_point(|run| run.end <= cluster))
    }

    /// Returns the count at `cluster` and where, no later than `limit`, it may differ.
    pub(in crate::volume) fn segment(
        &self,
        cluster: ClusterAddress,
        limit: ClusterAddress,
    ) -> (ClusterAddress, u32) {
        match self.run_after(cluster) {
            Some(run) if run.start <= cluster => (run.end.min(limit), run.count.get()),
            Some(run) => (run.start.min(limit), 0),
            None => (limit, 0),
        }
    }

    /// Finds the first cluster at or above `cluster` without a committed owner.
    /// The index has no upper bound, so the result can lie past the filesystem.
    pub(in crate::volume) fn first_unowned(&self, cluster: ClusterAddress) -> ClusterAddress {
        let following = self.runs.partition_point(|run| run.end <= cluster);
        let mut unowned = cluster;
        for run in self.runs.iter().skip(following) {
            if run.start > unowned {
                break;
            }
            unowned = run.end;
        }
        unowned
    }

    /// Visits every maximal ownerless interval of `from..limit` in ascending order.
    pub(in crate::volume) fn unowned_gaps(
        &self,
        from: ClusterAddress,
        limit: ClusterAddress,
    ) -> impl Iterator<Item = core::ops::Range<ClusterAddress>> + '_ {
        let following = self.runs.partition_point(|run| run.end <= from);
        self.runs
            .iter()
            .skip(following)
            .map(|run| (run.start, run.end))
            .chain(core::iter::once((limit, limit)))
            .scan(from, move |start, (owned, end)| {
                let gap = *start..owned.min(limit);
                *start = end;
                (gap.start < limit).then_some(gap)
            })
            .filter(|gap| !gap.is_empty())
    }

    /// Checks one uniform change against every count in `start..end`.
    /// # Errors
    /// Rejects a resulting count below zero or outside the signed count range.
    pub(super) fn require_delta(
        &self,
        start: ClusterAddress,
        end: ClusterAddress,
        delta: i32,
    ) -> Result<()> {
        let mut cluster = start;
        while cluster < end {
            let (stop, count) = self.segment(cluster, end);
            changed_count(count, delta)?;
            cluster = stop;
        }
        Ok(())
    }

    /// Appends one reference per block of a physical range at or above every earlier one.
    /// # Errors
    /// Rejects an empty or out-of-volume range and the failures of
    /// [`Self::append_owned_range`].
    pub(in crate::volume) fn append_blocks(
        &mut self,
        superblock: &Superblock,
        blocks: core::ops::Range<BlockAddress>,
    ) -> Result<()> {
        for coverage in cluster_coverage(superblock, blocks)? {
            self.append_owned_range(coverage.start, coverage.end, coverage.blocks)?;
        }
        Ok(())
    }

    /// Counts the filesystem blocks in every owned cluster, each cluster once.
    /// # Errors
    /// Rejects an interval outside the filesystem and a total beyond the block width.
    pub(in crate::volume) fn owned_blocks(&self, superblock: Superblock) -> Result<u64> {
        self.runs.iter().try_fold(0_u64, |total, run| {
            total
                .checked_add(superblock.blocks_in_clusters(run.start, run.end)?)
                .ok_or(Error::ArithmeticOverflow)
        })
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

    /// Builds a complete successor without mutating the published source.
    /// # Errors
    /// Rejects negative/overflowing counts and allocation failure. Every failure leaves
    /// the source epoch unchanged.
    pub(in crate::volume) fn with_deltas(&self, deltas: &ClusterReferenceDeltas) -> Result<Self> {
        let mut output = Self::new();
        let mut remaining = self.runs.iter().copied();
        let mut current = remaining.next();
        for change in deltas.runs() {
            while let Some(run) = current.filter(|run| run.end <= change.start) {
                output.append_disjoint(run.start, run.end, run.count)?;
                current = remaining.next();
            }
            let mut cluster = change.start;
            if let Some(run) = current.filter(|run| run.start < cluster) {
                output.append_disjoint(run.start, cluster, run.count)?;
                current = Some(ReferenceRun {
                    start: cluster,
                    ..run
                });
            }
            while cluster < change.end {
                let (stop, count) = match current {
                    Some(run) if run.start <= cluster => {
                        let stop = run.end.min(change.end);
                        current = if stop < run.end {
                            Some(ReferenceRun { start: stop, ..run })
                        } else {
                            remaining.next()
                        };
                        (stop, run.count.get())
                    }
                    Some(run) => (run.start.min(change.end), 0),
                    None => (change.end, 0),
                };
                if let Some(count) = NonZeroU32::new(changed_count(count, change.delta)?) {
                    output.append_disjoint(cluster, stop, count)?;
                }
                cluster = stop;
            }
        }
        for run in current.into_iter().chain(remaining) {
            output.append_disjoint(run.start, run.end, run.count)?;
        }
        Ok(output)
    }

    /// Checks only the touched intervals, without allocating a successor snapshot.
    /// Commit repeats this against its own epoch before it can share that snapshot.
    /// # Errors
    /// Rejects counts that would become negative or leave the signed count range.
    pub(in crate::volume) fn validate_deltas(&self, deltas: &ClusterReferenceDeltas) -> Result<()> {
        deltas
            .runs()
            .iter()
            .try_for_each(|change| self.require_delta(change.start, change.end, change.delta))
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

/// Applies one signed change to an ownership count.
/// # Errors
/// Reports a count or sum outside the signed range as overflow and a negative result as a
/// reference conflict.
fn changed_count(count: u32, delta: i32) -> Result<u32> {
    let updated = i32::try_from(count)
        .map_err(|_| Error::ArithmeticOverflow)?
        .checked_add(delta)
        .ok_or(Error::ArithmeticOverflow)?;
    u32::try_from(updated).map_err(|_| Error::ClusterReferenceConflict)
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

    /// Records single-cluster changes against `index` in their given order.
    fn staged(
        index: &ClusterReferenceIndex,
        changes: &[(u64, i32)],
    ) -> Result<ClusterReferenceDeltas> {
        let mut deltas = ClusterReferenceDeltas::new();
        for (cluster, delta) in changes.iter().copied() {
            deltas.record(
                index,
                ClusterAddress::new(cluster),
                ClusterAddress::new(cluster.checked_add(1).ok_or(Error::ArithmeticOverflow)?),
                delta,
            )?;
        }
        Ok(deltas)
    }

    #[test]
    fn unowned_gaps_cover_exactly_the_clusters_without_an_owner() -> Result<()> {
        let cluster = ClusterAddress::new;
        let mut index = ClusterReferenceIndex::new();
        for (start, end, count) in [(2, 4, 1), (4, 6, 2), (8, 9, 1), (12, 20, 1)] {
            index.append_owned_range(cluster(start), cluster(end), count)?;
        }
        for from in 0..24 {
            for limit in 0..24 {
                let mut unowned = Vec::new();
                let mut previous_end = None;
                for gap in index.unowned_gaps(cluster(from), cluster(limit)) {
                    assert!(gap.start < gap.end);
                    assert!(previous_end.is_none_or(|end| end < gap.start));
                    previous_end = Some(gap.end);
                    for member in gap.start.get()..gap.end.get() {
                        unowned.try_push(member)?;
                    }
                }
                assert!(
                    (from..limit)
                        .filter(|member| index.count(cluster(*member)) == 0)
                        .eq(unowned)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn unchanged_epoch_reuses_snapshot_and_changed_epoch_keeps_old_counts() -> Result<()> {
        let cluster = ClusterAddress::new(2);
        let mut index = ClusterReferenceIndex::new();
        index.append_owned_range(cluster, ClusterAddress::new(4), 1)?;
        let current = Shared::try_new(index).map_err(memory::shared_failure)?;

        let unchanged =
            ClusterReferenceIndex::successor_snapshot(&current, &ClusterReferenceDeltas::new())?;
        assert!(core::ptr::eq(current.get(), unchanged.get()));

        let changed = ClusterReferenceIndex::successor_snapshot(
            &current,
            &staged(current.get(), &[(2, 1)])?,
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
        let moved = staged(previous.get(), &[(2, -1), (5, 1)])?;
        let current = ClusterReferenceIndex::successor_snapshot(&previous, &moved)?;
        assert!(!core::ptr::eq(previous.get(), current.get()));
        assert_eq!(previous.get().count(cluster(2)), 1);
        assert_eq!(current.get().count(cluster(2)), 0);
        assert_eq!(current.get().count(cluster(5)), 1);

        // Zero changes cover a released cluster and existing ownership.
        let zero = staged(current.get(), &[(5, 0), (2, 0), (3, 0)])?;
        let successor = ClusterReferenceIndex::successor_snapshot(&current, &zero)?;
        assert_eq!(successor.get(), &current.get().with_deltas(&zero)?);
        assert!(core::ptr::eq(successor.get(), current.get()));
        Ok(())
    }

    #[test]
    fn staged_deltas_are_rechecked_against_a_later_epoch() -> Result<()> {
        let cluster = ClusterAddress::new;
        let mut index = ClusterReferenceIndex::new();
        index.append_owned_range(cluster(2), cluster(5), 1)?;
        let release = staged(&index, &[(3, -1)])?;
        index.validate_deltas(&release)?;
        let later = index.with_deltas(&release)?;
        assert_eq!(
            later.validate_deltas(&release),
            Err(Error::ClusterReferenceConflict)
        );
        assert_eq!(
            later.with_deltas(&release),
            Err(Error::ClusterReferenceConflict)
        );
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
        // Intervals cross unowned gaps, interior counts and both ends of the owned space.
        for changes in [
            [(19, 20, -2), (2, 3, -1), (9, 10, 1), (0, 1, 1)],
            [(8, 9, -3), (20, 27, 2), (17, 20, 1), (31, 32, 1)],
            [(0, 1, -1), (9, 12, -1), (3, 24, 2), (24, 32, 1)],
        ] {
            let previous = index.try_clone()?;
            let mut deltas = ClusterReferenceDeltas::new();
            for (start, end, delta) in changes {
                deltas.record(
                    &index,
                    ClusterAddress::new(start),
                    ClusterAddress::new(end),
                    delta,
                )?;
            }
            index.validate_deltas(&deltas)?;
            let successor = index.with_deltas(&deltas)?;
            assert_eq!(index, previous);
            for (start, end, delta) in changes {
                for cluster in start..end {
                    let slot = expected
                        .get_mut(usize::try_from(cluster).map_err(|_| Error::ArithmeticOverflow)?)
                        .ok_or(Error::InvalidClusterGeometry)?;
                    *slot = slot
                        .checked_add_signed(delta)
                        .ok_or(Error::ArithmeticOverflow)?;
                }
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
        let middle = ClusterAddress::new(500_000_000);
        let share = staged(&index, &[(500_000_000, 1)])?;
        index.validate_deltas(&share)?;
        assert_eq!(index.count(middle), 1);
        let split = index.with_deltas(&share)?;
        // Ownership storage is bounded by count transitions, independent of interval length.
        assert_eq!(index.runs.len(), 1);
        assert_eq!(split.runs.len(), 3);
        assert_eq!(split.count(middle), 2);
        assert_eq!(split.count(ClusterAddress::new(1_000_000_000)), 0);
        let coalesce = staged(&split, &[(500_000_000, -1)])?;
        assert_eq!(split.with_deltas(&coalesce)?, index);
        for (delta, error) in [
            (-2, Error::ClusterReferenceConflict),
            (i32::MAX, Error::ArithmeticOverflow),
        ] {
            assert_eq!(staged(&index, &[(500_000_000, delta)]), Err(error));
        }
        Ok(())
    }
}
