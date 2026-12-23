//! Run-compressed reference changes staged by one transaction.

use super::ClusterReferenceIndex;
use crate::disk_format::superblock::ClusterAddress;
use crate::error::{Error, Result};
use crate::memory::FallibleVec;
use alloc::vec::Vec;

/// A half-open cluster interval whose members changed by the same amount.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::volume) struct ReferenceDeltaRun {
    /// First included cluster.
    pub(in crate::volume) start: ClusterAddress,
    /// First excluded cluster.
    pub(in crate::volume) end: ClusterAddress,
    /// Signed change accumulated by every cluster in the interval.
    pub(in crate::volume) delta: i32,
}

/// Sorted, disjoint, nonempty intervals; adjacent equal changes coalesce.
/// A change that cancels out stays recorded with a zero delta: the transaction touched
/// that cluster's bitmap state, which an absent interval would deny.
#[derive(Debug, Default, Eq, PartialEq)]
pub(in crate::volume) struct ClusterReferenceDeltas {
    /// Each cluster belongs to at most one interval.
    runs: Vec<ReferenceDeltaRun>,
}

impl ClusterReferenceDeltas {
    /// Starts a transaction that has touched no cluster.
    pub(in crate::volume) const fn new() -> Self {
        Self { runs: Vec::new() }
    }

    /// Whether no cluster was touched, including by changes that cancelled out.
    pub(in crate::volume) const fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    /// Canonical intervals in ascending cluster order.
    pub(in crate::volume) fn runs(&self) -> &[ReferenceDeltaRun] {
        &self.runs
    }

    /// Counts distinct touched clusters.
    /// # Errors
    /// Returns overflow if the disjoint interval widths exceed the address width.
    pub(in crate::volume) fn touched_clusters(&self) -> Result<u64> {
        self.runs.iter().try_fold(0_u64, |total, run| {
            run.end
                .get()
                .checked_sub(run.start.get())
                .and_then(|width| total.checked_add(width))
                .ok_or(Error::ArithmeticOverflow)
        })
    }

    /// Returns the staged change at `cluster` and where, no later than `limit`, it may differ.
    pub(in crate::volume) fn segment(
        &self,
        cluster: ClusterAddress,
        limit: ClusterAddress,
    ) -> (ClusterAddress, i32) {
        let next = self.runs.partition_point(|run| run.end <= cluster);
        match self.runs.get(next) {
            Some(run) if run.start <= cluster => (run.end.min(limit), run.delta),
            Some(run) => (run.start.min(limit), 0),
            None => (limit, 0),
        }
    }

    /// Returns the staged change of one cluster, zero when it was never touched.
    pub(in crate::volume) fn delta(&self, cluster: ClusterAddress) -> i32 {
        self.segment(cluster, cluster).1
    }

    /// Adds `delta` to every cluster in `start..end` after checking all resulting counts.
    /// A failure leaves every previously recorded interval unchanged.
    /// # Errors
    /// Rejects an empty interval, a count below zero, count or delta overflow and failure to
    /// grow the interval list.
    pub(in crate::volume) fn record(
        &mut self,
        committed: &ClusterReferenceIndex,
        start: ClusterAddress,
        end: ClusterAddress,
        delta: i32,
    ) -> Result<()> {
        if start >= end {
            return Err(Error::InvalidClusterGeometry);
        }
        let mut cluster = start;
        while cluster < end {
            let (stop, staged) = self.segment(cluster, end);
            let updated = staged.checked_add(delta).ok_or(Error::ArithmeticOverflow)?;
            committed.require_delta(cluster, stop, updated)?;
            cluster = stop;
        }
        let first = self.runs.partition_point(|run| run.end <= start);
        let overlapped = self.runs.partition_point(|run| run.start < end);
        if first == overlapped {
            self.runs
                .try_insert(first, ReferenceDeltaRun { start, end, delta })?;
        } else if first.checked_add(1) == Some(overlapped)
            && let Some(run) = self.runs.get_mut(first)
            && run.start == start
            && run.end == end
        {
            run.delta = run
                .delta
                .checked_add(delta)
                .ok_or(Error::ArithmeticOverflow)?;
        } else {
            return self.replace_overlapped(first, overlapped, start, end, delta);
        }
        self.coalesce_with_previous(first.checked_add(1).ok_or(Error::ArithmeticOverflow)?)?;
        self.coalesce_with_previous(first)
    }

    /// Rebuilds the list when `start..end` cuts or bridges recorded intervals.
    /// # Errors
    /// Returns delta overflow or allocation failure before the current list is replaced.
    fn replace_overlapped(
        &mut self,
        first: usize,
        overlapped: usize,
        start: ClusterAddress,
        end: ClusterAddress,
        delta: i32,
    ) -> Result<()> {
        let mut output = Self::new();
        output
            .runs
            .try_extend_from_slice(self.runs.get(..first).ok_or(Error::ArithmeticOverflow)?)?;
        let mut cluster = start;
        for run in self
            .runs
            .get(first..overlapped)
            .ok_or(Error::ArithmeticOverflow)?
        {
            output.append(run.start, start, run.delta)?;
            output.append(cluster, run.start, delta)?;
            let shared = run.start.max(start);
            let stop = run.end.min(end);
            output.append(
                shared,
                stop,
                run.delta
                    .checked_add(delta)
                    .ok_or(Error::ArithmeticOverflow)?,
            )?;
            output.append(end, run.end, run.delta)?;
            cluster = stop;
        }
        output.append(cluster, end, delta)?;
        for run in self
            .runs
            .get(overlapped..)
            .ok_or(Error::ArithmeticOverflow)?
        {
            output.append(run.start, run.end, run.delta)?;
        }
        *self = output;
        Ok(())
    }

    /// Appends an interval in ascending order; a reversed or empty piece contributes nothing.
    /// # Errors
    /// Returns allocation failure when the piece cannot extend the last interval.
    fn append(&mut self, start: ClusterAddress, end: ClusterAddress, delta: i32) -> Result<()> {
        if start >= end {
            return Ok(());
        }
        if let Some(last) = self
            .runs
            .last_mut()
            .filter(|last| last.end == start && last.delta == delta)
        {
            last.end = end;
            return Ok(());
        }
        self.runs.try_push(ReferenceDeltaRun { start, end, delta })
    }

    /// Joins the interval at `index` to its predecessor when they are adjacent and equal.
    /// An index past the list or at its front has nothing to join.
    /// # Errors
    /// Propagates a removal index that no longer names the inspected interval.
    fn coalesce_with_previous(&mut self, index: usize) -> Result<()> {
        let Some(previous) = index.checked_sub(1) else {
            return Ok(());
        };
        let (Some(left), Some(right)) = (self.runs.get(previous), self.runs.get(index)) else {
            return Ok(());
        };
        if left.end != right.start || left.delta != right.delta {
            return Ok(());
        }
        let removed = self.runs.try_remove_at(index)?;
        self.runs
            .get_mut(previous)
            .ok_or(Error::ArithmeticOverflow)?
            .end = removed.end;
        Ok(())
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
    use crate::memory;

    /// Addressable clusters in the dense model.
    const CLUSTERS: usize = 24;

    /// Builds committed ownership with a shared interval, a gap and a second interval.
    fn committed() -> Result<ClusterReferenceIndex> {
        let mut index = ClusterReferenceIndex::empty_fixture();
        for (start, end, count) in [(2, 9, 1), (9, 12, 3), (15, 22, 2)] {
            index.append_owned_range(
                ClusterAddress::new(start),
                ClusterAddress::new(end),
                count,
            )?;
        }
        Ok(index)
    }

    /// Requires the canonical form and equality with independently accumulated clusters.
    fn assert_matches(
        deltas: &ClusterReferenceDeltas,
        model: &[Option<i32>; CLUSTERS],
    ) -> Result<()> {
        let mut dense = [None; CLUSTERS];
        for run in deltas.runs() {
            assert!(run.start < run.end);
            for cluster in run.start.get()..run.end.get() {
                let slot = dense
                    .get_mut(usize::try_from(cluster).map_err(|_| Error::ArithmeticOverflow)?)
                    .ok_or(Error::InvalidClusterGeometry)?;
                assert_eq!(slot.replace(run.delta), None);
            }
        }
        assert_eq!(&dense, model);
        assert!(deltas.runs().array_windows::<2>().all(|[left, right]| {
            left.end < right.start || (left.end == right.start && left.delta != right.delta)
        }));
        assert_eq!(
            deltas.touched_clusters()?,
            u64::try_from(model.iter().flatten().count()).map_err(|_| Error::ArithmeticOverflow)?
        );
        Ok(())
    }

    #[test]
    fn interval_changes_match_dense_counts_and_failures_change_nothing() -> Result<()> {
        let index = committed()?;
        let mut deltas = ClusterReferenceDeltas::new();
        let mut model = [None; CLUSTERS];
        let mut accepted = 0;
        let mut rejected = 0;
        // A fixed multiplicative walk covers insertion, splits, bridges and cancellation.
        let mut state = 1_u64;
        for _ in 0..4000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let start = (state >> 33) % 23;
            let end = (start + 1 + (state >> 41) % 9).min(24);
            // Releases outnumber additions so counts keep returning to the rejection boundary.
            let delta = if state >> 62 == 0 { 1 } else { -1 };
            let mut expected = model;
            let mut fits = true;
            for cluster in start..end {
                let slot = expected
                    .get_mut(usize::try_from(cluster).map_err(|_| Error::ArithmeticOverflow)?)
                    .ok_or(Error::InvalidClusterGeometry)?;
                let updated = slot.unwrap_or(0) + delta;
                *slot = Some(updated);
                let owned = i32::try_from(index.count(ClusterAddress::new(cluster)))
                    .map_err(|_| Error::ArithmeticOverflow)?;
                fits &= owned + updated >= 0;
            }
            let result = deltas.record(
                &index,
                ClusterAddress::new(start),
                ClusterAddress::new(end),
                delta,
            );
            if fits {
                assert_eq!(result, Ok(()));
                model = expected;
                accepted += 1;
            } else {
                assert_eq!(result, Err(Error::ClusterReferenceConflict));
                rejected += 1;
            }
            assert_matches(&deltas, &model)?;
        }
        assert!(accepted > 500 && rejected > 500);
        Ok(())
    }

    #[test]
    fn cancelled_changes_stay_touched_and_overflow_is_not_a_conflict() -> Result<()> {
        let cluster = ClusterAddress::new;
        let index = committed()?;
        let mut deltas = ClusterReferenceDeltas::new();
        deltas.record(&index, cluster(12), cluster(15), 1)?;
        deltas.record(&index, cluster(12), cluster(15), -1)?;
        assert!(!deltas.is_empty());
        assert_eq!(
            deltas.runs(),
            [ReferenceDeltaRun {
                start: cluster(12),
                end: cluster(15),
                delta: 0
            }]
        );
        let before = memory::copied_slice(deltas.runs())?;
        assert_eq!(
            deltas.record(&index, cluster(8), cluster(13), i32::MAX),
            Err(Error::ArithmeticOverflow)
        );
        assert_eq!(
            deltas.record(&index, cluster(13), cluster(13), 1),
            Err(Error::InvalidClusterGeometry)
        );
        assert_eq!(deltas.runs(), before);
        Ok(())
    }
}
