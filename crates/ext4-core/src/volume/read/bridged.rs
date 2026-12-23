//! One lower transfer for physically close initialized extent runs.
//!
//! Lower reads are serialized per operation: every transcript miss suspends the resolve pass,
//! and the next pass replays the mapping before it can issue another request. A fragmented
//! file therefore costs one device round trip and one complete replay per physical run.
//! When consecutive initialized runs are laid out forward on the device with only small gaps,
//! reading the covering span once and discarding the gap bytes replaces those round trips.
//! The bridged bytes never reach the caller; only run payload is copied into its output.

use crate::disk::block::ByteOffset;
use crate::disk::storage::OperationDevice;
use crate::error::{Error, Result};
use crate::memory;

/// Largest physical gap one bridged transfer may skip between consecutive runs.
const MAX_BRIDGED_GAP_BYTES: u64 = 32 * 1024;
/// Largest bridged transfer, including skipped gap bytes.
const MAX_BRIDGED_SPAN_BYTES: u64 = 128 * 1024;
/// Most initialized runs scattered from one bridged transfer.
const MAX_BRIDGED_RUNS: usize = 16;

/// One initialized run's destination and device source within a bridged transfer.
#[derive(Clone, Copy, Debug)]
struct BridgedRun {
    /// First byte in the caller's output.
    output: usize,
    /// Payload bytes contributed by this run.
    length: usize,
    /// Absolute device byte offset of the run's first payload byte.
    device: ByteOffset,
}

impl BridgedRun {
    /// Exclusive output position after this run.
    /// # Errors
    /// Returns an arithmetic error for an unrepresentable end.
    fn output_end(self) -> Result<usize> {
        self.output
            .checked_add(self.length)
            .ok_or(Error::ArithmeticOverflow)
    }

    /// Exclusive device byte offset after this run.
    /// # Errors
    /// Returns an arithmetic error for an unrepresentable end.
    fn device_end(self) -> Result<ByteOffset> {
        self.device
            .advance(u64::try_from(self.length).map_err(|_| Error::ArithmeticOverflow)?)
    }
}

/// Bounded plan of logically adjacent initialized runs in strictly ascending device order.
///
/// Each appended run starts where the previous one ends in the output and at or after its
/// device end, within [`MAX_BRIDGED_GAP_BYTES`]. The covering span never exceeds
/// [`MAX_BRIDGED_SPAN_BYTES`] once more than one run is present.
#[derive(Debug)]
pub(super) struct BridgedRead {
    /// Accepted runs; entries at and after `count` are unused.
    runs: [BridgedRun; MAX_BRIDGED_RUNS],
    /// Number of accepted runs, at least one.
    count: usize,
}

impl BridgedRead {
    /// Starts a plan with the first initialized run of a chunk.
    pub(super) fn new(output: usize, length: usize, device: ByteOffset) -> Self {
        let first = BridgedRun {
            output,
            length,
            device,
        };
        Self {
            runs: [first; MAX_BRIDGED_RUNS],
            count: 1,
        }
    }

    /// Accepted runs in output order.
    /// # Errors
    /// Returns an invariant error if the count exceeds the fixed capacity.
    fn accepted(&self) -> Result<&[BridgedRun]> {
        self.runs.get(..self.count).ok_or(Error::DeviceRange)
    }

    /// Last accepted run.
    /// # Errors
    /// Returns an invariant error for an empty plan.
    fn last(&self) -> Result<BridgedRun> {
        self.accepted()?.last().copied().ok_or(Error::DeviceRange)
    }

    /// Exclusive output position after the last accepted run.
    /// # Errors
    /// Returns an arithmetic or invariant error.
    pub(super) fn output_end(&self) -> Result<usize> {
        self.last()?.output_end()
    }

    /// Appends the next logically adjacent run when it lies forward on the device within the
    /// gap, span and capacity bounds. A refused run leaves the plan unchanged.
    /// # Errors
    /// Returns arithmetic or invariant failures; refusal is `Ok(false)`.
    pub(super) fn try_extend(&mut self, length: usize, device: ByteOffset) -> Result<bool> {
        if length == 0 || self.count >= MAX_BRIDGED_RUNS {
            return Ok(false);
        }
        let last = self.last()?;
        let Some(gap) = device.distance_from(last.device_end()?) else {
            return Ok(false);
        };
        let first = self
            .accepted()?
            .first()
            .copied()
            .ok_or(Error::DeviceRange)?;
        let candidate = BridgedRun {
            output: last.output_end()?,
            length,
            device,
        };
        let span = candidate
            .device_end()?
            .distance_from(first.device)
            .ok_or(Error::ArithmeticOverflow)?;
        // Alternating single-block allocations can still share a request. Charge all
        // skipped bytes against actual payload, including both clipped edge blocks.
        let payload = candidate
            .output_end()?
            .checked_sub(first.output)
            .ok_or(Error::ArithmeticOverflow)?;
        let payload = u64::try_from(payload).map_err(|_| Error::ArithmeticOverflow)?;
        let skipped = span.checked_sub(payload).ok_or(Error::ArithmeticOverflow)?;
        if gap > MAX_BRIDGED_GAP_BYTES || span > MAX_BRIDGED_SPAN_BYTES || skipped > payload {
            return Ok(false);
        }
        let slot = self.runs.get_mut(self.count).ok_or(Error::DeviceRange)?;
        *slot = candidate;
        self.count = self.count.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        Ok(true)
    }

    /// Device offset and length of the covering transfer.
    /// # Errors
    /// Returns arithmetic or invariant failures.
    fn span(&self) -> Result<(ByteOffset, usize)> {
        let first = self
            .accepted()?
            .first()
            .copied()
            .ok_or(Error::DeviceRange)?;
        let length = self
            .last()?
            .device_end()?
            .distance_from(first.device)
            .ok_or(Error::ArithmeticOverflow)?;
        Ok((
            first.device,
            usize::try_from(length).map_err(|_| Error::ArithmeticOverflow)?,
        ))
    }

    /// Only a transfer containing unrelated bytes may fall back to individual reads.
    /// Every exact read retains normal error handling, including after isolation.
    /// # Errors
    /// Propagates range, allocation and storage errors, including suspension.
    pub(super) fn read_into(
        &self,
        device: &mut OperationDevice<'_>,
        out: &mut [u8],
    ) -> Result<usize> {
        let runs = self.accepted()?;
        let first = runs.first().ok_or(Error::DeviceRange)?;
        let end = self.output_end()?;
        let (start, length) = self.span()?;
        let payload = end
            .checked_sub(first.output)
            .ok_or(Error::ArithmeticOverflow)?;
        if length == payload {
            device.read_exact_at(
                start,
                out.get_mut(first.output..end).ok_or(Error::DeviceRange)?,
            )?;
        } else if let Some(bytes) = device.read_covering_span(start, length)? {
            self.scatter(bytes, out)?;
        } else {
            for run in runs {
                device.read_exact_at(
                    run.device,
                    out.get_mut(run.output..run.output_end()?)
                        .ok_or(Error::DeviceRange)?,
                )?;
            }
        }
        Ok(end)
    }

    /// Copies each run's payload from the covering transfer into the caller's output.
    /// # Errors
    /// Rejects a span image or output that does not contain every accepted run.
    fn scatter(&self, span: &[u8], out: &mut [u8]) -> Result<()> {
        let origin = self.accepted()?.first().ok_or(Error::DeviceRange)?.device;
        for run in self.accepted()? {
            let source = usize::try_from(
                run.device
                    .distance_from(origin)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::ArithmeticOverflow)?;
            let source_end = source
                .checked_add(run.length)
                .ok_or(Error::ArithmeticOverflow)?;
            memory::copy_exact(
                out.get_mut(run.output..run.output_end()?)
                    .ok_or(Error::DeviceRange)?,
                span.get(source..source_end).ok_or(Error::DeviceRange)?,
            )?;
        }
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
    use super::{BridgedRead, MAX_BRIDGED_GAP_BYTES, MAX_BRIDGED_RUNS, MAX_BRIDGED_SPAN_BYTES};
    use crate::{ByteOffset, Error, Result};

    #[test]
    fn forward_runs_within_the_gap_share_one_span_and_scatter_only_payload() -> Result<()> {
        let mut plan = BridgedRead::new(0, 3, ByteOffset::new(100));
        assert!(plan.try_extend(2, ByteOffset::new(105))?);
        assert!(plan.try_extend(4, ByteOffset::new(107))?);
        assert_eq!(plan.output_end()?, 9);
        let (start, length) = plan.span()?;
        assert_eq!((start.get(), length), (100, 11));

        let span: [u8; 11] = [1, 2, 3, 0xEE, 0xEE, 4, 5, 6, 7, 8, 9];
        let mut out = [0_u8; 9];
        plan.scatter(&span, &mut out)?;
        assert_eq!(out, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
        Ok(())
    }

    /// Device offset of the first run in the refusal cases.
    const ORIGIN: u64 = 0x10_0000;
    /// Device end of that 4 KiB run.
    const ORIGIN_END: u64 = 0x10_1000;

    #[test]
    fn backward_distant_or_oversized_runs_leave_the_plan_unchanged() -> Result<()> {
        let mut plan = BridgedRead::new(0, 4096, ByteOffset::new(ORIGIN));
        assert!(!plan.try_extend(4096, ByteOffset::new(0x0F_F000))?);
        let distant = ORIGIN_END
            .checked_add(MAX_BRIDGED_GAP_BYTES)
            .and_then(|end| end.checked_add(1))
            .ok_or(Error::ArithmeticOverflow)?;
        assert!(!plan.try_extend(4096, ByteOffset::new(distant))?);
        let oversized =
            usize::try_from(MAX_BRIDGED_SPAN_BYTES).map_err(|_| Error::ArithmeticOverflow)?;
        assert!(!plan.try_extend(oversized, ByteOffset::new(ORIGIN_END))?);
        assert!(!plan.try_extend(0, ByteOffset::new(ORIGIN_END))?);
        assert_eq!(plan.span()?.1, 4096);
        Ok(())
    }

    #[test]
    fn cumulative_gaps_are_bounded_by_clipped_payload_bytes() -> Result<()> {
        let mut plan = BridgedRead::new(4095, 1, ByteOffset::new(100));
        assert!(plan.try_extend(1, ByteOffset::new(103))?);
        assert_eq!(plan.span()?.1, 4);
        assert!(!plan.try_extend(1, ByteOffset::new(106))?);
        assert!(plan.try_extend(1, ByteOffset::new(105))?);
        assert_eq!(plan.span()?.1, 6);
        Ok(())
    }

    #[test]
    fn run_capacity_bounds_the_plan() -> Result<()> {
        let mut plan = BridgedRead::new(0, 1, ByteOffset::new(0));
        let mut device = 0_u64;
        for _ in 1..MAX_BRIDGED_RUNS {
            device = device.checked_add(2).ok_or(Error::ArithmeticOverflow)?;
            assert!(plan.try_extend(1, ByteOffset::new(device))?);
        }
        let next = device.checked_add(2).ok_or(Error::ArithmeticOverflow)?;
        assert!(!plan.try_extend(1, ByteOffset::new(next))?);
        assert_eq!(plan.output_end()?, MAX_BRIDGED_RUNS);
        Ok(())
    }
}
