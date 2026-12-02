//! Rename denial while handles or oplocks remain on inodes a namespace change would affect.

use super::{
    FileHandle, NamespaceAccess, completed, delete_file_link, identity, remove_namespace_link,
    rename_file_link,
};
use core::ptr;
use core::time::Duration;
use std::{io, path::Path, sync::mpsc, thread, time::Instant};
use windows_sys::Win32::{
    Foundation::{ERROR_ACCESS_DENIED, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, WAIT_TIMEOUT},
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
        let holder = FileHandle::open(&target, FILE_READ_ATTRIBUTES, 0)?;
        let denied = rename_with_handle(&source, &target, true);
        completed(
            require_access_denied(denied, "open replacement target"),
            holder.close(),
        )?;
        rename_after_target_close(&source, &target)?;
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

/// Repeats the replacement after an earlier target handle has closed.
///
/// Filesystem cleanup can complete on a later reactor turn than the user-mode close. Only the
/// post-close replacement retries `ERROR_ACCESS_DENIED`; every other result remains immediate.
/// # Errors
/// Returns the first non-denial failure or the final denial after the bounded wait.
fn rename_after_target_close(source: &Path, target: &Path) -> io::Result<()> {
    let started = Instant::now();
    loop {
        match rename_with_handle(source, target, true) {
            Ok(()) => return Ok(()),
            Err(error)
                if error.raw_os_error() == i32::try_from(ERROR_ACCESS_DENIED).ok()
                    && started.elapsed() < Duration::from_secs(5) =>
            {
                thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error),
        }
    }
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
        let raw = file.raw()?;
        let mut overlapped: OVERLAPPED = unsafe {
            // SAFETY: OVERLAPPED is a plain-data Win32 record whose all-zero value is valid.
            core::mem::zeroed()
        };
        let mut returned = 0;
        let requested = unsafe {
            // SAFETY: The overlapped record stays on this frame until the request completes or
            // is cancelled and drained below; no input or output buffer is supplied.
            DeviceIoControl(
                raw,
                FSCTL_REQUEST_BATCH_OPLOCK,
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                &mut returned,
                &mut overlapped,
            )
        };
        let pending = requested == 0
            && io::Error::last_os_error().raw_os_error() == i32::try_from(ERROR_IO_PENDING).ok();
        if !pending {
            return Err(if requested == 0 {
                io::Error::last_os_error()
            } else {
                io::Error::other("batch oplock request completed without a grant")
            });
        }
        if granted.send(()).is_err() {
            return Err(io::Error::other(
                "rename side abandoned the oplock scenario",
            ));
        }
        let broke = unsafe {
            // SAFETY: The handle and pending overlapped record remain live for the bounded wait.
            GetOverlappedResultEx(raw, &overlapped, &mut returned, BREAK_TIMEOUT_MS, 0)
        };
        if broke != 0 {
            return Ok(HolderRelease::Broken);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != i32::try_from(WAIT_TIMEOUT).ok() {
            return Err(error);
        }
        unsafe {
            // SAFETY: The cancelled request's overlapped record is drained before this frame ends.
            CancelIoEx(raw, &overlapped);
        }
        let drained = unsafe {
            // SAFETY: Waits for the cancelled request to release the overlapped record.
            GetOverlappedResult(raw, &overlapped, &mut returned, 1)
        };
        if drained != 0 {
            // The break arrived between the timeout and the cancellation.
            return Ok(HolderRelease::Broken);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == i32::try_from(ERROR_OPERATION_ABORTED).ok() {
            Ok(HolderRelease::TimedOut)
        } else {
            Err(error)
        }
    })();
    completed(result, file.close())
}
