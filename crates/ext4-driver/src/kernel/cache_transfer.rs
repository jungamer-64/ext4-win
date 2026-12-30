//! Cached transfer range selection and request-local Cache Manager backpressure.

use super::status::{DriverError, DriverResult};
use crate::irp::{MdlTransfer, MdlTransferRequest};

/// Clips a nonempty MDL read to committed EOF but never shortens a write. Zero-length requests
/// return immediately without checking their starting offset.
/// # Errors
/// A nonempty read at or beyond EOF returns `STATUS_END_OF_FILE`. A write extending past EOF
/// or a nonempty request with an unrepresentable start returns `InvalidParameter`.
pub(super) fn bounded_length(request: MdlTransferRequest, eof: i64) -> DriverResult<u32> {
    if request.length() == 0 {
        return Ok(0);
    }
    let start =
        i64::try_from(request.start().bytes()).map_err(|_| DriverError::InvalidParameter)?;
    let remaining = eof.checked_sub(start).filter(|remaining| *remaining > 0);
    match (request.action(), remaining) {
        (MdlTransfer::Read, Some(remaining)) => Ok(request
            .length()
            .min(u32::try_from(remaining).unwrap_or(u32::MAX))),
        (MdlTransfer::Read, None) => Err(DriverError::CacheManagerFailure(
            wdk_sys::STATUS_END_OF_FILE,
        )),
        (MdlTransfer::Write, Some(remaining)) if i64::from(request.length()) <= remaining => {
            Ok(request.length())
        }
        (MdlTransfer::Write, _) => Err(DriverError::InvalidParameter),
    }
}

/// Validates a preplanned copy against the current committed EOF under MainResource.
/// # Errors
/// Returns invalid parameter for negative offsets and plan revalidation when the planned epoch's
/// range no longer fits.
pub(super) fn validate_copy_range(offset: i64, length: u32, eof: i64) -> DriverResult<()> {
    if offset < 0 {
        return Err(DriverError::InvalidParameter);
    }
    if offset
        .checked_add(i64::from(length))
        .is_some_and(|end| end <= eof)
    {
        Ok(())
    } else {
        Err(DriverError::PlanRevalidationRequired)
    }
}

/// Size of one cache page, the unit in which the Cache Manager limits dirty data.
pub(crate) const CACHE_PAGE_BYTES: u32 = wdk_sys::PAGE_SIZE;

/// Whether moving the end of file from `eof` to `end` reaches a cache page behind the one that
/// holds the last byte.
///
/// Growth inside that page dirties at most one page of the file however often it repeats, so it
/// needs no answer from the Cache Manager. A refusal would cost such a write more than its page.
pub(crate) fn adds_cache_page(eof: u64, end: u64) -> bool {
    let last_page = |size: u64| {
        size.checked_sub(1)?
            .checked_div(u64::from(CACHE_PAGE_BYTES))
    };
    last_page(eof) != last_page(end)
}

/// Whether the next Cache Manager check is the first one for this write request.
#[derive(Clone, Copy)]
enum WriteAttempt {
    /// No cache check has occurred.
    First,
    /// At least one check has run; this flag does not record whether it succeeded.
    Checked,
}

/// Request-local state for nonblocking Cache Manager admission.
pub(super) struct WriteAdmission {
    /// Distinguishes the first check from later admission attempts.
    attempt: WriteAttempt,
}
impl WriteAdmission {
    /// Restores the retry flag when a write request continues on another admission attempt.
    pub(super) const fn new(retrying: bool) -> Self {
        Self {
            attempt: if retrying {
                WriteAttempt::Checked
            } else {
                WriteAttempt::First
            },
        }
    }

    /// Records the first/repeated check independently of whether Cc accepts it.
    fn checking(&mut self) -> bool {
        let retrying = !matches!(self.attempt, WriteAttempt::First);
        if !retrying {
            self.attempt = WriteAttempt::Checked;
        }
        retrying
    }

    /// Checks admission and records whether Cc has already seen this request.
    /// # Safety
    /// The work owner retains `file` for this <= APC_LEVEL native call.
    #[expect(
        unsafe_code,
        reason = "the retained FILE_OBJECT must stay live while CcCanIWrite observes the length and whether this is a retry"
    )]
    #[cfg(not(test))]
    pub(super) unsafe fn accepted(&mut self, file: wdk_sys::PFILE_OBJECT, length: u32) -> bool {
        let accepted = unsafe {
            // SAFETY: The work owner retains file; no requestor memory is accessed.
            wdk_sys::ntddk::CcCanIWrite(file, length, 0, u8::from(self.checking()))
        };
        accepted != 0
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
    use ext4_core::FileOffset;

    #[test]
    fn repeated_cache_checks_preserve_retry_state() {
        let mut admission = WriteAdmission::new(false);
        assert!(!admission.checking());
        assert!(admission.checking());
        assert!(admission.checking());
        assert!(WriteAdmission::new(true).checking());
    }

    #[test]
    fn growth_adds_a_page_only_behind_the_last_byte() {
        for (eof, end, adds) in [
            (0, 1, true),
            (1, 4096, false),
            (4095, 4096, false),
            (4095, 4097, true),
            (4096, 4097, true),
            (4097, 8192, false),
            (100, 8193, true),
        ] {
            assert_eq!(adds_cache_page(eof, end), adds, "{eof} to {end}");
        }
    }

    #[test]
    fn cache_copy_revalidates_the_committed_range() {
        assert_eq!(validate_copy_range(80, 40, 120), Ok(()));
        assert_eq!(
            validate_copy_range(80, 40, 100),
            Err(DriverError::PlanRevalidationRequired)
        );
        assert_eq!(
            validate_copy_range(i64::MAX, 1, i64::MAX),
            Err(DriverError::PlanRevalidationRequired)
        );
        assert_eq!(
            validate_copy_range(-1, 1, 100),
            Err(DriverError::InvalidParameter)
        );
    }

    #[test]
    fn mdl_ranges_use_current_eof() -> DriverResult<()> {
        let read = MdlTransferRequest::try_new(MdlTransfer::Read, FileOffset::from_bytes(80), 40)?;
        assert_eq!(bounded_length(read, 100), Ok(20));
        assert_eq!(bounded_length(read, 120), Ok(40));
        assert_eq!(
            bounded_length(read, 80),
            Err(DriverError::CacheManagerFailure(
                wdk_sys::STATUS_END_OF_FILE
            ))
        );
        let write =
            MdlTransferRequest::try_new(MdlTransfer::Write, FileOffset::from_bytes(80), 40)?;
        assert_eq!(bounded_length(write, 120), Ok(40));
        assert_eq!(
            bounded_length(write, 100),
            Err(DriverError::InvalidParameter)
        );
        let empty =
            MdlTransferRequest::try_new(MdlTransfer::Write, FileOffset::from_bytes(100), 0)?;
        assert_eq!(bounded_length(empty, 100), Ok(0));
        assert!(
            MdlTransferRequest::try_new(MdlTransfer::Read, FileOffset::from_bytes(u64::MAX), 1)
                .is_err()
        );
        Ok(())
    }
}
