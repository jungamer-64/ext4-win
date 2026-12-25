//! Freed clusters whose former owner a crash could still bring back.

use super::block_group::{ClusterReferenceDeltas, ClusterReferenceIndex};
use super::session::EpochSequence;
use crate::Result;
use crate::disk_format::superblock::ClusterAddress;
use crate::memory::{self, FallibleVec};
use alloc::vec::Vec;
use core::ops::Range;
use ext4_shared::Shared;

/// Adjacent clusters whose release belongs to one transaction.
#[derive(Clone, Copy, Debug)]
struct ReleasedRun {
    /// First freed cluster.
    start: ClusterAddress,
    /// First cluster after the run.
    end: ClusterAddress,
    /// Latest epoch that freed a part of the run.
    since: EpochSequence,
}

/// Clusters that are free in the current bitmap but must keep their contents until the release
/// is checkpointed. Before the commit, recovery returns them to their former owner. After it,
/// replay can still write an older image of a freed metadata block over them.
#[derive(Debug)]
pub(super) struct PendingReleases(Option<Shared<Vec<ReleasedRun>>>);

impl PendingReleases {
    /// No release waits for a checkpoint.
    pub(super) const fn none() -> Self {
        Self(None)
    }

    /// Disjoint runs in ascending order.
    fn runs(&self) -> &[ReleasedRun] {
        self.0.as_ref().map_or(&[], |runs| runs.get().as_slice())
    }

    /// Number of separate runs, which bounds the cost of the next release.
    pub(super) fn len(&self) -> usize {
        self.runs().len()
    }

    /// Whether every free cluster can be reused.
    pub(super) const fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    /// Shares the same releases with another epoch or allocation pass.
    /// # Errors
    /// Returns reference exhaustion.
    pub(super) fn try_acquire(&self) -> Result<Self> {
        Ok(Self(
            self.0
                .as_ref()
                .map(Shared::try_acquire)
                .transpose()
                .map_err(memory::shared_failure)?,
        ))
    }

    /// First run that contains or follows the cluster.
    pub(super) fn next_range(&self, cluster: ClusterAddress) -> Option<Range<ClusterAddress>> {
        let runs = self.runs();
        runs.get(runs.partition_point(|run| run.end <= cluster))
            .map(|run| run.start..run.end)
    }

    /// Adds every cluster that lost its last reference in the supplied epoch.
    /// # Errors
    /// Returns allocation or reference exhaustion.
    pub(super) fn with_freed(
        &self,
        deltas: &ClusterReferenceDeltas,
        successor: &ClusterReferenceIndex,
        since: EpochSequence,
        sealed: EpochSequence,
    ) -> Result<Self> {
        let mut freed = Vec::new();
        for change in deltas.runs().iter().filter(|change| change.delta < 0) {
            let mut start = change.start;
            while start < change.end {
                let (end, references) = successor.segment(start, change.end);
                if references == 0 {
                    append_run(&mut freed, ReleasedRun { start, end, since }, sealed)?;
                }
                start = end;
            }
        }
        if freed.is_empty() {
            return self.try_acquire();
        }
        let mut merged = Vec::new();
        merged
            .try_reserve_exact(self.len().saturating_add(freed.len()))
            .map_err(|_| crate::Error::OutOfMemory)?;
        let mut freed = freed.into_iter().peekable();
        for run in self.runs() {
            while let Some(earlier) = freed.next_if(|new| new.start < run.start) {
                append_run(&mut merged, earlier, sealed)?;
            }
            append_run(&mut merged, *run, sealed)?;
        }
        for run in freed {
            append_run(&mut merged, run, sealed)?;
        }
        Self::sealed(merged)
    }

    /// Drops every release that a checkpoint through the supplied epoch covers.
    /// # Errors
    /// Returns allocation or reference exhaustion.
    pub(super) fn checkpointed(&self, through: EpochSequence) -> Result<Self> {
        if self.runs().iter().all(|run| run.since > through) {
            return self.try_acquire();
        }
        let mut kept = Vec::new();
        for run in self.runs().iter().filter(|run| run.since > through) {
            kept.try_push(*run)?;
        }
        Self::sealed(kept)
    }

    /// Shares a finished list.
    /// # Errors
    /// Returns allocation failure.
    fn sealed(runs: Vec<ReleasedRun>) -> Result<Self> {
        if runs.is_empty() {
            return Ok(Self::none());
        }
        Shared::try_new(runs)
            .map(|runs| Self(Some(runs)))
            .map_err(memory::shared_failure)
    }
}

/// Appends the next run in address order. Two runs join only if the running transaction owns
/// both, because runs of different transactions become reusable at different checkpoints.
/// # Errors
/// Returns allocation failure.
fn append_run(runs: &mut Vec<ReleasedRun>, run: ReleasedRun, sealed: EpochSequence) -> Result<()> {
    if let Some(last) = runs.last_mut()
        && last.end == run.start
        && last.since > sealed
        && run.since > sealed
    {
        last.end = run.end;
        last.since = last.since.max(run.since);
        return Ok(());
    }
    runs.try_push(run)
}
