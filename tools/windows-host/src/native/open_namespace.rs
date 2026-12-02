//! Rename denial while handles or oplocks remain on inodes a namespace change would affect.

use super::{
    FileHandle, NamespaceAccess, completed, delete_file_link, identity, remove_namespace_link,
    rename_file_link,
};
use core::{cell::UnsafeCell, marker::PhantomData, ptr};
use std::{io, path::Path, sync::mpsc, thread};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, HANDLE, STATUS_PENDING,
        WAIT_TIMEOUT,
    },
    Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES},
    System::{
        IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED},
        Ioctl::FSCTL_REQUEST_BATCH_OPLOCK,
    },
};

/// DELETE plus FILE_READ_ATTRIBUTES, the access a rename source needs.
const RENAME_ACCESS: u32 = 0x0001_0080;
/// FILE_READ_DATA plus FILE_READ_ATTRIBUTES, enough to hold a batch oplock.
const OPLOCK_HOLDER_ACCESS: u32 = 0x0000_0081;
/// Longest wait for the oplock break that a rename must request.
const BREAK_TIMEOUT_MS: u32 = 30_000;

/// Exercises rename denial for open replacement targets, deleted source links and directories
/// with open descendants, plus the oplock breaks that must precede each open-handle denial.
/// The caller supplies a writable directory on the filesystem under test.
/// # Errors
/// Returns native I/O, an unexpected rename outcome, a missing oplock break, or cleanup failure.
pub fn verify_open_namespace_denial(directory: &Path, access: NamespaceAccess) -> io::Result<()> {
    match access {
        NamespaceAccess::Descriptor => scenario(directory),
        NamespaceAccess::RestorePrivilege => {
            identity::with_restore_privilege(|| scenario(directory))
        }
    }
}

/// Runs every case inside one disposable directory and always removes it.
/// # Errors
/// Returns the first case failure, preserving any cleanup failure.
fn scenario(directory: &Path) -> io::Result<()> {
    let root = directory.join("open-namespace-contract");
    std::fs::create_dir(&root)?;
    let source = root.join("source.bin");
    let target = root.join("target.bin");
    let tree = root.join("tree");
    let sub = tree.join("sub");
    let leaf = sub.join("leaf.bin");
    let moved = root.join("moved");
    let operation = (|| {
        println!("open namespace: replace a target that another handle keeps open");
        std::fs::write(&source, b"source")?;
        std::fs::write(&target, b"target")?;
        let file = FileHandle::open(&source, RENAME_ACCESS, FILE_FLAG_BACKUP_SEMANTICS)?;
        let replacement = (|| {
            let holder = FileHandle::open(&target, FILE_READ_ATTRIBUTES, 0)?;
            let denied = require_access_denied(
                rename_file_link(&file, &target, true),
                "open replacement target",
            );
            completed(denied, holder.close())?;
            rename_file_link(&file, &target, true).inspect_err(|error| {
                eprintln!("open namespace: replace after target close: {error}");
            })
        })();
        completed(replacement, file.close())?;
        require_content(&target, b"source")?;

        println!("open namespace: rename through a delete-pending link");
        std::fs::write(&source, b"pending")?;
        let file = FileHandle::open(&source, RENAME_ACCESS, FILE_FLAG_BACKUP_SEMANTICS)?;
        let result = delete_file_link(&file).and_then(|()| {
            require_access_denied(
                rename_file_link(&file, &root.join("renamed.bin"), false),
                "delete-pending rename source",
            )
        });
        completed(result, file.close())?;
        if source.try_exists()? {
            return Err(io::Error::other(
                "delete-pending source survived its last handle",
            ));
        }

        println!("open namespace: rename a directory with open descendants");
        std::fs::create_dir_all(&sub)?;
        std::fs::write(&leaf, b"leaf")?;
        for open in [&leaf, &sub] {
            let holder = FileHandle::open(open, FILE_READ_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS)?;
            let denied = rename_with_handle(&tree, &moved, false);
            completed(
                require_access_denied(denied, "directory with an open descendant"),
                holder.close(),
            )?;
        }
        rename_with_handle(&tree, &moved, false)?;
        rename_with_handle(&moved, &tree, false)?;

        println!("open namespace: replace a target held by a batch oplock");
        std::fs::write(&source, b"oplocked")?;
        rename_after_batch_break(&target, || rename_with_handle(&source, &target, true))?;
        require_content(&target, b"oplocked")?;

        println!("open namespace: rename a directory whose descendant holds a batch oplock");
        rename_after_batch_break(&leaf, || rename_with_handle(&tree, &moved, false))?;
        require_content(&moved.join("sub").join("leaf.bin"), b"leaf")
    })()
    .inspect_err(|error| eprintln!("open namespace: verification failed: {error}"));
    let cleanup = (|| {
        for path in [
            &moved.join("sub").join("leaf.bin"),
            &moved.join("sub"),
            &moved,
            &leaf,
            &sub,
            &tree,
            &source,
            &target,
            &root,
        ] {
            match remove_namespace_link(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    })();
    completed(operation, cleanup)
}

/// Renames `source` to `target` through a fresh DELETE handle.
/// # Errors
/// Returns open, rename or close failure.
fn rename_with_handle(source: &Path, target: &Path, replace: bool) -> io::Result<()> {
    let file = FileHandle::open(source, RENAME_ACCESS, FILE_FLAG_BACKUP_SEMANTICS)?;
    completed(rename_file_link(&file, target, replace), file.close())
}

/// Requires a namespace operation to fail with the Windows access-denied error.
/// # Errors
/// Returns the unexpected error or reports an unexpected success.
fn require_access_denied(result: io::Result<()>, case: &str) -> io::Result<()> {
    match result {
        Err(error) if error.raw_os_error() == i32::try_from(ERROR_ACCESS_DENIED).ok() => Ok(()),
        Err(error) => Err(io::Error::other(format!(
            "{case}: expected access denied, observed {error}"
        ))),
        Ok(()) => Err(io::Error::other(format!(
            "{case}: rename unexpectedly succeeded"
        ))),
    }
}

/// Requires `path` to contain exactly `expected`.
/// # Errors
/// Returns read failure or content disagreement.
fn require_content(path: &Path, expected: &[u8]) -> io::Result<()> {
    if std::fs::read(path)? == expected {
        Ok(())
    } else {
        Err(io::Error::other("renamed file content differs"))
    }
}

/// How a batch oplock holder released its handle.
#[derive(Debug)]
enum HolderRelease {
    /// The oplock broke, and the holder closed its handle in response.
    Broken,
    /// No break arrived before the timeout; the holder cancelled its request and closed anyway.
    TimedOut,
}

/// Holds a batch oplock on `held` while `rename` runs, closing the handle when it breaks.
///
/// A rename that ignores the oplock fails on the still-open handle, and one that never breaks it
/// waits until the holder times out; both are reported as failures.
/// # Errors
/// Returns oplock acquisition, rename, break or holder failure.
fn rename_after_batch_break(
    held: &Path,
    rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    thread::scope(|scope| {
        let (granted_sender, granted) = mpsc::channel();
        let holder = scope.spawn(move || hold_batch_oplock(held, &granted_sender));
        // A holder that fails before its grant drops the sender; its own error is joined below.
        let rename_result = match granted.recv() {
            Ok(()) => rename(),
            Err(_) => Err(io::Error::other(
                "oplock holder exited before reporting a grant",
            )),
        };
        let release = holder
            .join()
            .map_err(|_| io::Error::other("oplock holder panicked"))?;
        match (rename_result, release) {
            (Ok(()), Ok(HolderRelease::Broken)) => Ok(()),
            (Ok(()), Ok(HolderRelease::TimedOut)) => Err(io::Error::other(
                "rename completed without breaking the batch oplock",
            )),
            (Err(error), Ok(_)) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Err(rename), Err(holder)) => Err(io::Error::other(format!(
                "rename: {rename}; oplock holder: {holder}"
            ))),
        }
    })
}

/// Opens `path`, requests a batch oplock, reports the grant, and closes after the break.
///
/// Only a granted oplock is reported through `granted`; any earlier failure is returned.
/// # Errors
/// Returns open, oplock request, wait or close failure.
fn hold_batch_oplock(path: &Path, granted: &mpsc::Sender<()>) -> io::Result<HolderRelease> {
    let file = FileHandle::open(path, OPLOCK_HOLDER_ACCESS, FILE_FLAG_OVERLAPPED)?;
    let result = (|| {
        let pending = PendingOplock::request(&file)?;
        if granted.send(()).is_err() {
            return completed(
                Err(io::Error::other(
                    "rename side abandoned the oplock scenario",
                )),
                pending.abandon(),
            );
        }
        pending.await_break(BREAK_TIMEOUT_MS)
    })();
    completed(result, file.close())
}

/// One granted batch-oplock request that the I/O Manager may still complete into its record.
///
/// The record is heap-owned and freed only after its status shows completion. Every exit drains
/// an outstanding request first, and an owner that is leaked or cannot prove completion leaks the
/// record instead, so the kernel never writes into released storage.
#[derive(Debug)]
struct PendingOplock<'file> {
    /// Overlapped handle that keeps the request outstanding until close.
    handle: HANDLE,
    /// Completion record, present while the request may still be outstanding.
    record: Option<Box<UnsafeCell<OVERLAPPED>>>,
    /// The borrowed handle cannot be closed while the request may still complete.
    file: PhantomData<&'file FileHandle>,
}

impl<'file> PendingOplock<'file> {
    /// Requests a batch oplock and retains it only when the request stays pending as a grant.
    /// # Errors
    /// Returns the handle or immediate request failure, or an immediate completion, which is not
    /// a grant; in both cases no request remains outstanding.
    fn request(file: &'file FileHandle) -> io::Result<Self> {
        let handle = file.raw()?;
        let record =
            Box::try_new(UnsafeCell::new(OVERLAPPED::default())).map_err(io::Error::other)?;
        let mut returned = 0;
        let requested = unsafe {
            // SAFETY: The handle is live and the heap record is owned by the returned value until
            // completion is observed. No input or output buffer is supplied.
            DeviceIoControl(
                handle,
                FSCTL_REQUEST_BATCH_OPLOCK,
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                &mut returned,
                record.get(),
            )
        };
        if requested != 0 {
            return Err(io::Error::other(
                "batch oplock request completed without a grant",
            ));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != i32::try_from(ERROR_IO_PENDING).ok() {
            return Err(error);
        }
        Ok(Self {
            handle,
            record: Some(record),
            file: PhantomData,
        })
    }

    /// Waits a bounded time for the break, then cancels and drains an unbroken request.
    /// # Errors
    /// Returns an oplock completion failure or a wait failure.
    fn await_break(mut self, timeout_ms: u32) -> io::Result<HolderRelease> {
        let record = self.outstanding()?;
        let mut returned = 0;
        let broke = unsafe {
            // SAFETY: The handle and the outstanding heap record remain live for the wait.
            GetOverlappedResultEx(self.handle, record, &mut returned, timeout_ms, 0)
        };
        if broke != 0 {
            self.settle();
            return Ok(HolderRelease::Broken);
        }
        let timed_out =
            io::Error::last_os_error().raw_os_error() == i32::try_from(WAIT_TIMEOUT).ok();
        match self.cancel_and_drain() {
            // The break arrived before cancellation took effect.
            Ok(()) => Ok(HolderRelease::Broken),
            Err(error)
                if timed_out
                    && error.raw_os_error() == i32::try_from(ERROR_OPERATION_ABORTED).ok() =>
            {
                Ok(HolderRelease::TimedOut)
            }
            Err(error) => Err(error),
        }
    }

    /// Withdraws the grant because no rename will break it.
    /// # Errors
    /// Returns a completion failure other than the requested cancellation.
    fn abandon(mut self) -> io::Result<()> {
        match self.cancel_and_drain() {
            Err(error) if error.raw_os_error() != i32::try_from(ERROR_OPERATION_ABORTED).ok() => {
                Err(error)
            }
            // Either cancellation withdrew the grant or a break completed it first.
            _ => Ok(()),
        }
    }

    /// Returns the record of a request that has not yet been observed complete.
    /// # Errors
    /// Returns an error when completion was already observed.
    fn outstanding(&self) -> io::Result<*mut OVERLAPPED> {
        self.record
            .as_ref()
            .map(|record| record.get())
            .ok_or_else(|| io::Error::other("oplock request already completed"))
    }

    /// Cancels the request if it is still outstanding and blocks until its completion.
    /// # Errors
    /// Returns the request's completion status, including cancellation.
    fn cancel_and_drain(&mut self) -> io::Result<()> {
        let record = self.outstanding()?;
        let _cancelled = unsafe {
            // SAFETY: The handle and the outstanding heap record remain live. A request that has
            // already completed is not found, which the blocking wait below then reports.
            CancelIoEx(self.handle, record)
        };
        let mut returned = 0;
        let drained = unsafe {
            // SAFETY: The handle and heap record remain live through this blocking wait.
            GetOverlappedResult(self.handle, record, &mut returned, 1)
        };
        let result = if drained != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        };
        self.settle();
        result
    }

    /// Releases the record once its status no longer reports a pending request.
    ///
    /// A record whose request still appears outstanding is leaked rather than freed, because the
    /// I/O Manager may yet write its completion status into it.
    fn settle(&mut self) {
        let Some(record) = self.record.take() else {
            return;
        };
        let internal = unsafe {
            // SAFETY: The record is live, initialized heap storage owned here; the projection
            // forms no reference that the I/O Manager's completion write could alias.
            &raw const (*record.get()).Internal
        };
        let status = unsafe {
            // SAFETY: The projected status word is live and aligned. The I/O Manager publishes
            // completion into it from this thread's completion APC, so a volatile read observes
            // either the pending or the completed state.
            ptr::read_volatile(internal)
        };
        if usize::try_from(STATUS_PENDING).ok() == Some(status) {
            eprintln!("oplock request still pending after drain; leaking its record");
            core::mem::forget(record);
        }
    }
}

impl Drop for PendingOplock<'_> {
    /// Drains a request abandoned by an unwinding or early-returning owner.
    fn drop(&mut self) {
        if self.record.is_some()
            && let Err(error) = self.cancel_and_drain()
            && error.raw_os_error() != i32::try_from(ERROR_OPERATION_ABORTED).ok()
        {
            eprintln!("fallback oplock drain failed: {error}");
        }
    }
}
