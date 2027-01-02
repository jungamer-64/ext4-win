//! Namespace changes while handles or oplocks remain on the inodes they would affect.

use super::{
    FileHandle, NamespaceAccess, completed, delete_file_link, field, file_controls,
    file_information_query, identity, remove_namespace_link, rename_file_link, rename_with_handle,
};
use core::{cell::UnsafeCell, marker::PhantomData, ptr};
use std::{ffi::OsStr, io, os::windows::ffi::OsStrExt, path::Path, sync::mpsc, thread};
use windows_sys::{
    Wdk::Storage::FileSystem::{
        FILE_LINK_INFORMATION, FILE_LINK_POSIX_SEMANTICS, FILE_LINK_REPLACE_IF_EXISTS,
        FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS,
        FileLinkInformationEx, FileRenameInformationEx,
    },
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, HANDLE, NTSTATUS,
            STATUS_ACCESS_DENIED, STATUS_PENDING, STATUS_SHARING_VIOLATION, STATUS_SUCCESS,
            WAIT_TIMEOUT,
        },
        Storage::FileSystem::{
            DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES,
            FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            FILE_WRITE_ATTRIBUTES,
        },
        System::{
            IO::{
                CancelIoEx, DeviceIoControl, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED,
            },
            Ioctl::FSCTL_REQUEST_BATCH_OPLOCK,
        },
    },
};

/// FILE_READ_DATA plus FILE_READ_ATTRIBUTES, enough to hold a batch oplock.
const OPLOCK_HOLDER_ACCESS: u32 = 0x0000_0081;
/// Longest wait for the oplock break that a rename must request.
const BREAK_TIMEOUT_MS: u32 = 30_000;

/// Way in which a source file takes over an occupied name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ReplacementForm {
    /// The source moves to the name.
    Rename,
    /// The source gains the name as another hard link.
    Link,
}

/// Treatment of handles that remain open on the replaced file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ReplacementSemantics {
    /// No handle may lose the name it opened.
    Ordinary,
    /// Handles that share deletion keep the file after it loses the name.
    Posix,
}

/// Installs the file opened by `file` at an occupied name in the same directory and requires the
/// given native status. A null root selects the source's parent.
/// # Errors
/// Returns path encoding failures or a different completion status.
pub(super) fn replace_name(
    file: &FileHandle,
    target: &Path,
    form: ReplacementForm,
    semantics: ReplacementSemantics,
    expected: NTSTATUS,
) -> io::Result<()> {
    let (class, replace, posix) = match form {
        ReplacementForm::Rename => (
            FileRenameInformationEx,
            FILE_RENAME_REPLACE_IF_EXISTS,
            FILE_RENAME_POSIX_SEMANTICS,
        ),
        ReplacementForm::Link => (
            FileLinkInformationEx,
            FILE_LINK_REPLACE_IF_EXISTS,
            FILE_LINK_POSIX_SEMANTICS,
        ),
    };
    let flags = match semantics {
        ReplacementSemantics::Ordinary => replace,
        ReplacementSemantics::Posix => replace | posix,
    };
    let name = target
        .file_name()
        .ok_or_else(|| io::Error::other("missing target name"))?;
    file_controls::set_information(file, class, &target_record(flags, name)?, expected)
}

/// Encodes a rename or link target without a root directory.
/// # Errors
/// Returns a name too long for the native byte count.
pub(super) fn target_record(flags: u32, name: &OsStr) -> io::Result<Vec<u8>> {
    const NAME: usize = core::mem::offset_of!(FILE_LINK_INFORMATION, FileName);
    const LENGTH: usize = core::mem::offset_of!(FILE_LINK_INFORMATION, FileNameLength);
    const _: () = {
        assert!(NAME == core::mem::offset_of!(FILE_RENAME_INFORMATION, FileName));
        assert!(LENGTH == core::mem::offset_of!(FILE_RENAME_INFORMATION, FileNameLength));
    };
    let name: Vec<_> = name.encode_wide().flat_map(u16::to_le_bytes).collect();
    let bytes = u32::try_from(name.len()).map_err(io::Error::other)?;
    let mut record = flags.to_le_bytes().to_vec();
    record.resize(LENGTH, 0);
    record.extend_from_slice(&bytes.to_le_bytes());
    record.resize(NAME, 0);
    record.extend_from_slice(&name);
    // The native structure ends with one name unit and padding, which its length must cover.
    record.resize(record.len().max(size_of::<FILE_LINK_INFORMATION>()), 0);
    Ok(record)
}

/// Checks which open handles prevent a rename or a hard link from taking over a name, and that
/// delete-pending sources and open descendants prevent rename. Separate batch-oplock cases
/// require a break followed by a successful rename when the holder closes. The caller supplies
/// a writable directory on the filesystem under test.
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

/// Creates one disposable directory. After the cases return, attempts to remove their paths
/// and the directory, including when a case failed.
/// # Errors
/// Propagates directory creation failure or the first failed case. Cleanup ignores missing
/// paths and reports its first other error, preserving both errors if a case also failed.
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
        let file = FileHandle::open_namespace_link(&source)?;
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

        println!("open namespace: replace one link of a file held through either link or its ID");
        replacement_follows_the_replaced_link(&root)?;

        println!("open namespace: rename through a delete-pending link");
        std::fs::write(&source, b"pending")?;
        let file = FileHandle::open_namespace_link(&source)?;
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
    let cleanup = remove_remaining(&[
        &moved.join("sub").join("leaf.bin"),
        &moved.join("sub"),
        &moved,
        &leaf,
        &sub,
        &tree,
        &source,
        &target,
        &root,
    ]);
    completed(operation, cleanup)
}

/// Removes each entry in order, accepting those that a scenario already removed.
/// # Errors
/// Returns the first other open, disposition or close failure.
fn remove_remaining(paths: &[&Path]) -> io::Result<()> {
    for path in paths {
        match remove_namespace_link(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Permits other handles to read and write but not to delete.
const WITHOUT_DELETE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;
/// Permits every other access.
const WITH_DELETE: u32 = WITHOUT_DELETE | FILE_SHARE_DELETE;

/// How a handle that stays open during a replacement selected the file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HolderPath {
    /// Through the name being replaced.
    Replaced,
    /// Through the file's other hard link.
    OtherLink,
    /// By file ID, selecting no name.
    FileId,
}

/// Handles that stay open on a file while one of its names is replaced.
struct HeldFile {
    /// Path, access and sharing of each open handle.
    holders: &'static [(HolderPath, u32, u32)],
    /// Whether the file has a second hard link.
    other_link: bool,
    /// Status of ordinary replacement.
    ordinary: NTSTATUS,
    /// Status of POSIX replacement, unless file systems may differ.
    posix: Option<NTSTATUS>,
}

/// Only handles of the replaced name restrict its replacement while another link remains.
const HELD_FILES: [HeldFile; 9] = [
    HeldFile {
        holders: &[],
        other_link: true,
        ordinary: STATUS_SUCCESS,
        posix: Some(STATUS_SUCCESS),
    },
    HeldFile {
        holders: &[(HolderPath::Replaced, FILE_READ_DATA, WITHOUT_DELETE)],
        other_link: true,
        ordinary: STATUS_ACCESS_DENIED,
        posix: Some(STATUS_SHARING_VIOLATION),
    },
    HeldFile {
        holders: &[(HolderPath::Replaced, FILE_READ_DATA, WITH_DELETE)],
        other_link: true,
        ordinary: STATUS_ACCESS_DENIED,
        posix: Some(STATUS_SUCCESS),
    },
    HeldFile {
        holders: &[(HolderPath::Replaced, FILE_READ_ATTRIBUTES, 0)],
        other_link: true,
        ordinary: STATUS_ACCESS_DENIED,
        posix: Some(STATUS_SUCCESS),
    },
    HeldFile {
        holders: &[(HolderPath::OtherLink, FILE_READ_DATA, WITHOUT_DELETE)],
        other_link: true,
        ordinary: STATUS_SUCCESS,
        posix: Some(STATUS_SUCCESS),
    },
    HeldFile {
        holders: &[(HolderPath::FileId, FILE_READ_DATA, WITHOUT_DELETE)],
        other_link: true,
        ordinary: STATUS_SUCCESS,
        posix: Some(STATUS_SUCCESS),
    },
    HeldFile {
        holders: &[
            (HolderPath::Replaced, FILE_READ_DATA, WITH_DELETE),
            (HolderPath::OtherLink, FILE_READ_DATA, WITHOUT_DELETE),
        ],
        other_link: true,
        ordinary: STATUS_ACCESS_DENIED,
        posix: Some(STATUS_SUCCESS),
    },
    HeldFile {
        holders: &[(HolderPath::Replaced, FILE_READ_DATA, WITHOUT_DELETE)],
        other_link: false,
        ordinary: STATUS_ACCESS_DENIED,
        posix: Some(STATUS_SHARING_VIOLATION),
    },
    HeldFile {
        holders: &[(HolderPath::FileId, FILE_READ_DATA, WITH_DELETE)],
        other_link: false,
        ordinary: STATUS_ACCESS_DENIED,
        posix: None,
    },
];

/// Replaces a name by rename and by hard link, with ordinary and POSIX semantics, for every set
/// of open handles in `HELD_FILES`.
/// # Errors
/// Returns the first fixture failure or disagreement together with its case.
fn replacement_follows_the_replaced_link(root: &Path) -> io::Result<()> {
    for held in &HELD_FILES {
        for form in [ReplacementForm::Rename, ReplacementForm::Link] {
            let ordinary = (ReplacementSemantics::Ordinary, held.ordinary);
            let posix = held
                .posix
                .map(|expected| (ReplacementSemantics::Posix, expected));
            for (semantics, expected) in [Some(ordinary), posix].into_iter().flatten() {
                replace_held_file(root, held, form, semantics, expected).map_err(|error| {
                    io::Error::other(format!(
                        "{semantics:?} {form:?} over a file held by {:?} (other link: {}): {error}",
                        held.holders, held.other_link
                    ))
                })?;
            }
        }
    }
    Ok(())
}

/// Runs one replacement against its open handles and checks which file each name selects.
/// # Errors
/// Returns fixture, status, content or cleanup disagreements.
fn replace_held_file(
    root: &Path,
    held: &HeldFile,
    form: ReplacementForm,
    semantics: ReplacementSemantics,
    expected: NTSTATUS,
) -> io::Result<()> {
    let source = root.join("held-source.bin");
    let target = root.join("held-target.bin");
    let other = root.join("held-other.bin");
    let operation = (|| {
        std::fs::write(&source, b"new")?;
        std::fs::write(&target, b"old")?;
        if held.other_link {
            std::fs::hard_link(&target, &other)?;
        }
        let holders = held
            .holders
            .iter()
            .map(|&(path, access, sharing)| match path {
                HolderPath::Replaced => {
                    FileHandle::open_sharing(&target, access, sharing, FILE_FLAG_BACKUP_SEMANTICS)
                }
                HolderPath::OtherLink => {
                    FileHandle::open_sharing(&other, access, sharing, FILE_FLAG_BACKUP_SEMANTICS)
                }
                HolderPath::FileId => open_target_by_id(&target, access, sharing),
            })
            .collect::<io::Result<Vec<_>>>()?;
        let result = (|| {
            let file = FileHandle::open(
                &source,
                DELETE | FILE_WRITE_ATTRIBUTES,
                FILE_FLAG_BACKUP_SEMANTICS,
            )?;
            completed(
                replace_name(&file, &target, form, semantics, expected),
                file.close(),
            )?;
            let replaced = expected == STATUS_SUCCESS;
            require_content(&target, if replaced { b"new" } else { b"old" })?;
            if held.other_link {
                require_content(&other, b"old")?;
            }
            if source.try_exists()? != (!replaced || form == ReplacementForm::Link) {
                return Err(io::Error::other("replacement left the wrong source name"));
            }
            Ok(())
        })();
        holders
            .into_iter()
            .fold(result, |result, holder| completed(result, holder.close()))
    })();
    completed(operation, remove_remaining(&[&source, &target, &other]))
}

/// Opens the file currently named `target` by its file ID.
/// # Errors
/// Returns open, identity query or close failure.
fn open_target_by_id(target: &Path, access: u32, sharing: u32) -> io::Result<FileHandle> {
    const FILE_INTERNAL_INFORMATION: i32 = 6;
    let named = FileHandle::open(target, FILE_READ_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS)?;
    let opened = file_information_query(&named, FILE_INTERNAL_INFORMATION, 8, 0)
        .and_then(|identity| field(&identity, 0))
        .and_then(|id| FileHandle::open_by_id(&named, i64::from_le_bytes(id), access, sharing));
    completed(opened, named.close())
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

    /// Waits for a break. A completion that wins the race with cancellation still reports
    /// `Broken`. A timed-out wait followed by the requested cancellation reports `TimedOut`.
    /// # Errors
    /// Requires an outstanding request. If the initial wait fails, the final drain determines
    /// the outcome; other completion errors propagate.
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
    /// Rejects an already settled request. The blocking wait, not the cancellation call,
    /// supplies the final error, including an observed cancellation.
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
