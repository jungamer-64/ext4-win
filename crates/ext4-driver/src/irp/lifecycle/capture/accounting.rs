//! Requestor attribution is captured before queueing; a reactor slot retains it through all I/O.

use super::super::ActiveIrp;
use super::disk_origin::DiskOrigin;
use crate::irp::lower::PhysicalIo;
use core::{ffi::c_void, ptr::NonNull};

/// Optional process charge. Nested background paging stays with Cc; user reads keep their origin.
#[derive(Debug)]
pub(crate) struct DiskAccounting {
    /// One reference when attributed. An actor must not fill in a missing origin with its own.
    process: Option<ReferencedProcess>,
}

impl DiskAccounting {
    /// Resolves the charge before queueing; Cc-owned paging retains no process.
    pub(super) fn capture(target: &ActiveIrp<'_>) -> Self {
        Self::retain(observe(target.irp).charged_process())
    }

    /// Uses only the CLEANUP/CLOSE requestor. Lifecycle markers have no dispatch capture, so
    /// falling back to the current thread would charge the actor that drains them.
    pub(super) fn capture_lifecycle(target: &ActiveIrp<'_>) -> Self {
        Self::retain(target.requestor_process_object())
    }

    /// Takes one reference on a process that the live IRP or its issuing thread still retains.
    #[expect(
        unsafe_code,
        reason = "the charge outlives dispatch, so the borrowed process needs its own Object Manager reference"
    )]
    fn retain(process: Option<NonNull<c_void>>) -> Self {
        Self {
            process: process.map(|process| {
                unsafe {
                    // SAFETY: The caller obtained this process from an IRP that is still live.
                    let _references = crate::kernel::ffi::ObfReferenceObject(process.as_ptr());
                }
                ReferencedProcess(process)
            }),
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

/// Observes the process candidates for a live IRP on its issuing thread.
#[expect(
    unsafe_code,
    reason = "the native observation borrows the live IRP and fills one mirrored output record"
)]
fn observe(irp: NonNull<wdk_sys::IRP>) -> DiskOrigin {
    let mut origin = DiskOrigin::default();
    unsafe {
        // SAFETY: The caller's dispatch retains the IRP; the output record is local.
        ext4win_observe_disk_origin(irp.as_ptr(), &raw mut origin);
    }
    origin
}

/// Charges one forwarded paging-file transfer inside its original dispatch, without allocating
/// or retaining a process.
/// # Safety
/// `irp` must be live, on its issuing thread, and not yet passed to the lower driver.
#[expect(
    unsafe_code,
    reason = "native paging-file forwarding calls this export with the original IRP it still owns"
)]
#[unsafe(no_mangle)]
unsafe extern "system" fn ext4win_account_paging_io(irp: wdk_sys::PIRP, read: u64, written: u64) {
    let Some(process) = NonNull::new(irp).and_then(|irp| observe(irp).paging_file_process()) else {
        return;
    };
    unsafe {
        // SAFETY: The live IRP or the current thread retains the process for this call.
        ext4win_account_process_io(process.as_ptr(), read, written, 0);
    }
}

#[expect(
    unsafe_code,
    reason = "the native observation borrows a live IRP and accounting borrows a live process"
)]
unsafe extern "system" {
    /// Reports process candidates without selecting or retaining one.
    fn ext4win_observe_disk_origin(irp: wdk_sys::PIRP, origin: *mut DiskOrigin);
    /// Charges a live process if disk counters are enabled.
    fn ext4win_account_process_io(process: *mut c_void, read: u64, written: u64, flush: u32);
}
