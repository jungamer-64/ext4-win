//! Policy for header sizes that the Cache Manager has not observed yet.
//!
//! Lowering its end of file makes the Cache Manager purge, and zero the rest of a partial last
//! page through a view that faults the purged page back in. Only a thread that may wait for a
//! paging read can therefore project a shrink. The native stream stores the selected state beside
//! the sizes and clears it once the Cache Manager accepted them; both transitions happen while
//! some thread owns the stream's main resource exclusively.

use super::stream::StreamSizes;

/// Committed header sizes that still have to reach the Cache Manager.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CacheProjection {
    /// The Cache Manager has observed the header sizes, or maps no part of the stream.
    Settled,
    /// It holds an end of file no higher than the header's.
    Growth,
    /// It may hold an end of file above the header's.
    Shrink,
}

impl CacheProjection {
    /// Decodes the state stored by the native stream. A value that this policy never stores
    /// becomes the most restrictive state.
    pub(super) const fn from_raw(raw: i32) -> Self {
        match raw {
            0 => Self::Settled,
            1 => Self::Growth,
            _ => Self::Shrink,
        }
    }

    /// Encodes the state for the native stream, which interprets only zero as settled.
    #[cfg_attr(
        test,
        expect(
            dead_code,
            reason = "host streams have no native header that stores this state"
        )
    )]
    pub(super) const fn raw(self) -> i32 {
        match self {
            Self::Settled => 0,
            Self::Growth => 1,
            Self::Shrink => 2,
        }
    }

    /// Selects the state for a commit that replaces the `current` header sizes with `target`.
    /// A pending shrink outlasts later growth, because the Cache Manager may still hold an end of
    /// file above both.
    pub(super) const fn after_resize(self, current: StreamSizes, target: StreamSizes) -> Self {
        if matches!(self, Self::Shrink) || target.file_size() < current.file_size() {
            Self::Shrink
        } else {
            Self::Growth
        }
    }

    /// Whether a main-resource owner that must not wait for paging I/O projects these sizes.
    /// Such owners are the reactor, which alone serves paging reads, and a section release inside
    /// the Memory Manager. They leave a shrink to the next cache initialization, which runs on a
    /// passive worker before every cached transfer.
    pub(super) const fn projects_without_paging(self) -> bool {
        matches!(self, Self::Growth)
    }

    /// Whether Fast I/O may enter the Cache Manager without projecting sizes first.
    pub(super) const fn admits_fast_transfer(self) -> bool {
        matches!(self, Self::Settled)
    }
}

/// Tells a section release whether to project the stored sizes before it drops its exclusion.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the C release callback links this scalar predicate by its exact unmangled symbol"
)]
#[unsafe(no_mangle)]
extern "system" fn ext4win_cache_projection_on_release(pending: i32) -> u8 {
    u8::from(CacheProjection::from_raw(pending).projects_without_paging())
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
    use super::{CacheProjection, StreamSizes};
    use crate::kernel::status::DriverResult;
    use ext4_core::{ClusterSize, FileAllocationSize, FileSize};

    /// Builds the header sizes of a file with the given end of file.
    fn sizes(eof: u64) -> DriverResult<StreamSizes> {
        StreamSizes::try_from_ext4(
            FileSize::from_bytes(eof),
            FileAllocationSize::from_bytes(4_096),
            ClusterSize::new(4_096)?,
        )
    }

    #[test]
    fn a_pending_shrink_outlasts_later_growth() -> DriverResult<()> {
        let shrunk = CacheProjection::Settled.after_resize(sizes(16_384)?, sizes(5_000)?);
        assert_eq!(shrunk, CacheProjection::Shrink);
        assert_eq!(
            shrunk.after_resize(sizes(5_000)?, sizes(12_000)?),
            CacheProjection::Shrink
        );
        assert_eq!(
            CacheProjection::Growth.after_resize(sizes(12_000)?, sizes(5_000)?),
            CacheProjection::Shrink
        );
        assert_eq!(
            CacheProjection::Settled.after_resize(sizes(5_000)?, sizes(12_000)?),
            CacheProjection::Growth
        );
        Ok(())
    }

    #[test]
    fn owners_that_cannot_wait_for_paging_project_growth_only() {
        assert!(CacheProjection::Growth.projects_without_paging());
        assert!(!CacheProjection::Shrink.projects_without_paging());
        assert!(!CacheProjection::from_raw(-1).projects_without_paging());
    }

    #[test]
    fn unobserved_sizes_refuse_fast_transfers() {
        assert!(CacheProjection::from_raw(0).admits_fast_transfer());
        assert!(!CacheProjection::Growth.admits_fast_transfer());
        assert!(!CacheProjection::Shrink.admits_fast_transfer());
    }
}
