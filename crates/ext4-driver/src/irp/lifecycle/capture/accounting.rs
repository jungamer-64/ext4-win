//! Requestor attribution is captured before queueing; a reactor slot retains it through all I/O.

use super::super::ActiveIrp;
use crate::irp::lower::PhysicalIo;
use core::{ffi::c_void, ptr::NonNull};

/// Optional process charge. Nested background paging stays with Cc; user reads keep their origin.
#[derive(Debug)]
pub(crate) struct DiskAccounting {
    /// One reference when attributed. An actor must not fill in a missing origin with its own.
    process: Option<ReferencedProcess>,
}

impl DiskAccounting {
    /// Resolves the charge before queueing; Cc-owned paging returns no process.
    #[expect(
        unsafe_code,
        reason = "the native helper borrows the dispatch IRP and transfers one process reference only for a non-null result"
    )]
    pub(super) fn capture(target: &ActiveIrp<'_>) -> Self {
        let process = unsafe {
            // SAFETY: Capture runs in the issuing thread before any queue/actor transfer.
            ext4win_capture_disk_process(target.irp.as_ptr())
        };
        Self {
            process: NonNull::new(process).map(ReferencedProcess),
        }
    }

    /// Uses only the CLEANUP/CLOSE requestor. A missing requestor never falls back to the worker.
    #[expect(
        unsafe_code,
        reason = "the retained lifecycle IRP can yield a null requestor or transfer a reference independent of the worker thread"
    )]
    pub(super) fn capture_lifecycle(target: &ActiveIrp<'_>) -> Self {
        let process = unsafe {
            // SAFETY: This helper never substitutes the current actor or its thread.
            ext4win_capture_lifecycle_disk_process(target.irp.as_ptr())
        };
        Self {
            process: NonNull::new(process).map(ReferencedProcess),
        }
    }

    /// Reports issued read/write bytes or one flush before submission when a process was retained.
    /// Controls are skipped, and the native helper updates counters only if enabled.
    #[expect(
        unsafe_code,
        reason = "the slot retains its referenced process through this infallible native accounting call"
    )]
    pub(crate) fn record(&self, transfer: PhysicalIo) {
        if let Some(process) = &self.process {
            let (read, written, flush) = match transfer {
                PhysicalIo::Read(bytes) => (u64::from(bytes), 0, 0),
                PhysicalIo::Write(bytes) => (0, u64::from(bytes), 0),
                PhysicalIo::Flush => (0, 0, 1),
                PhysicalIo::Control => return,
            };
            unsafe {
                // SAFETY: This owner retains the process; these counts describe the prepared lower transfer.
                ext4win_account_process_io(process.0.as_ptr(), read, written, flush);
            }
        }
    }
}

/// Object Manager reference, independent from both the originating thread and upper acknowledgment.
#[derive(Debug)]
struct ReferencedProcess(NonNull<c_void>);

#[expect(
    unsafe_code,
    reason = "Object Manager process references may be moved between actor and worker threads"
)]
// SAFETY: The pointer is used only by thread-independent native accounting and dereference DDIs.
unsafe impl Send for ReferencedProcess {}

impl Drop for ReferencedProcess {
    #[expect(
        unsafe_code,
        reason = "the captured process reference is released through the native Object Manager dereference"
    )]
    fn drop(&mut self) {
        unsafe {
            // SAFETY: Capture transferred one live Object Manager reference to this owner.
            crate::kernel::ffi::ObfDereferenceObject(self.0.as_ptr());
        }
    }
}

#[expect(
    unsafe_code,
    reason = "both capture helpers return nullable owned process references; accounting only borrows a live reference"
)]
unsafe extern "system" {
    fn ext4win_capture_disk_process(irp: wdk_sys::PIRP) -> *mut c_void;
    fn ext4win_capture_lifecycle_disk_process(irp: wdk_sys::PIRP) -> *mut c_void;
    fn ext4win_account_process_io(process: *mut c_void, read: u64, written: u64, flush: u32);
}
