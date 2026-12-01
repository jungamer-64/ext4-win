//! Observes user-mapped data sections through the Memory Manager's file-system requests.
//!
//! View contents are copied through the process-memory API instead of dereferenced, so an
//! in-page failure from the file system is returned as an error rather than terminating the
//! observing process.
use super::{close_file, completed};
use core::{ffi::c_void, marker::PhantomData, ptr};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::windows::{fs::FileExt, io::AsRawHandle},
    path::Path,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_USER_MAPPED_FILE, HANDLE},
    System::{
        Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory},
        Memory::{
            CreateFileMappingW, FILE_MAP, FILE_MAP_READ, FILE_MAP_WRITE, FlushViewOfFile,
            MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile, PAGE_PROTECTION_FLAGS, PAGE_READONLY,
            PAGE_READWRITE, UnmapViewOfFile,
        },
        Threading::GetCurrentProcess,
    },
};

/// Byte length of each independently patterned fixture region.
const REGION: usize = 4096;

/// Page protection shared by one section object and every view mapped from it.
trait MappingAccess {
    /// Section protection requested from the Memory Manager.
    const PROTECTION: PAGE_PROTECTION_FLAGS;
    /// Access requested for each view of the section.
    const VIEW: FILE_MAP;
}

/// Views can only be read; section creation never extends the file.
#[derive(Debug)]
enum ReadOnly {}
impl MappingAccess for ReadOnly {
    const PROTECTION: PAGE_PROTECTION_FLAGS = PAGE_READONLY;
    const VIEW: FILE_MAP = FILE_MAP_READ;
}

/// Views can be written and flushed; a section larger than the file extends it.
#[derive(Debug)]
enum ReadWrite {}
impl MappingAccess for ReadWrite {
    const PROTECTION: PAGE_PROTECTION_FLAGS = PAGE_READWRITE;
    const VIEW: FILE_MAP = FILE_MAP_READ | FILE_MAP_WRITE;
}

/// An exclusively owned unnamed file-mapping object. Views retain their own section
/// references, so closing it neither requires nor implies that its views are unmapped.
#[derive(Debug)]
struct FileMapping<A: MappingAccess> {
    /// Native section handle not yet consumed by explicit close.
    raw: Option<HANDLE>,
    /// Protection domain of this section and its views.
    access: PhantomData<A>,
}

impl FileMapping<ReadOnly> {
    /// Creates a read-only section covering the file's current size.
    /// # Errors
    /// Returns the Memory Manager or file-system failure to create the section.
    fn whole(file: &File) -> io::Result<Self> {
        Self::create(file, 0)
    }
}

impl FileMapping<ReadWrite> {
    /// Creates a writable section of `bytes`, which extends a shorter file to that size.
    /// # Errors
    /// Returns the Memory Manager or file-system failure, including a refused extension.
    fn sized(file: &File, bytes: u64) -> io::Result<Self> {
        if bytes == 0 {
            return Err(io::Error::other("a sized mapping requires a nonzero size"));
        }
        Self::create(file, bytes)
    }
}

impl<A: MappingAccess> FileMapping<A> {
    /// Creates the section; a zero maximum selects the current file size.
    /// # Errors
    /// Returns the native section-creation failure.
    fn create(file: &File, maximum: u64) -> io::Result<Self> {
        let [low0, low1, low2, low3, high0, high1, high2, high3] = maximum.to_le_bytes();
        let raw = unsafe {
            // SAFETY: The borrowed file handle is live for this synchronous call. No security
            // attributes or name are supplied, and a returned handle is owned below.
            CreateFileMappingW(
                file.as_raw_handle(),
                ptr::null(),
                A::PROTECTION,
                u32::from_le_bytes([high0, high1, high2, high3]),
                u32::from_le_bytes([low0, low1, low2, low3]),
                ptr::null(),
            )
        };
        if raw.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self {
                raw: Some(raw),
                access: PhantomData,
            })
        }
    }

    /// Maps the first `length` bytes of the section into this process.
    /// # Errors
    /// Returns a closed mapping or the native view-mapping failure.
    fn map(&self, length: usize) -> io::Result<MappedView<A>> {
        let raw = self
            .raw
            .ok_or_else(|| io::Error::other("file mapping already closed"))?;
        let view = unsafe {
            // SAFETY: The section handle is live; the returned view is owned by MappedView.
            MapViewOfFile(raw, A::VIEW, 0, 0, length)
        };
        if view.Value.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(MappedView {
                base: Some(view.Value),
                length,
                access: PhantomData,
            })
        }
    }

    /// Observes native release failure at the explicit completion boundary.
    /// # Errors
    /// Returns a close failure; the handle has been consumed even on failure.
    fn close(mut self) -> io::Result<()> {
        if let Some(raw) = self.raw.take() {
            let success = unsafe {
                // SAFETY: This owner uniquely consumes a live section handle.
                CloseHandle(raw)
            };
            if success == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

impl<A: MappingAccess> Drop for FileMapping<A> {
    /// Releases an abandoned section; normal operation observes close explicitly.
    fn drop(&mut self) {
        if let Some(raw) = self.raw.take() {
            let success = unsafe {
                // SAFETY: take consumes this owner's only live section handle.
                CloseHandle(raw)
            };
            if success == 0 {
                eprintln!(
                    "fallback file-mapping close failed: {}",
                    io::Error::last_os_error()
                );
            }
        }
    }
}

/// An exclusively owned view of a section. No Rust reference into the view is ever formed.
#[derive(Debug)]
struct MappedView<A: MappingAccess> {
    /// View base address not yet consumed by explicit unmap.
    base: Option<*mut c_void>,
    /// Mapped byte length requested at creation.
    length: usize,
    /// Protection domain inherited from the section.
    access: PhantomData<A>,
}

impl<A: MappingAccess> MappedView<A> {
    /// Resolves a checked byte range of the live view.
    /// # Errors
    /// Returns an unmapped view or a range outside the mapped length.
    fn range(&self, offset: usize, length: usize) -> io::Result<*mut c_void> {
        let base = self
            .base
            .ok_or_else(|| io::Error::other("mapped view already unmapped"))?;
        let end = offset
            .checked_add(length)
            .ok_or_else(|| io::Error::other("mapped range overflow"))?;
        if end > self.length {
            return Err(io::Error::other("mapped range exceeds the view"));
        }
        Ok(base.cast::<u8>().wrapping_add(offset).cast())
    }

    /// Copies a range out of the view; page faults are served by the file system.
    /// # Errors
    /// Returns an invalid range, an in-page failure, or a short copy.
    fn read(&self, offset: usize, length: usize) -> io::Result<Vec<u8>> {
        let source = self.range(offset, length)?;
        let mut bytes = vec![0_u8; length];
        let mut copied = 0;
        let process = current_process();
        let success = unsafe {
            // SAFETY: The checked source lies inside this live view and the exclusive output
            // holds `length` bytes; the kernel copy reports faults instead of raising them.
            ReadProcessMemory(
                process,
                source.cast_const(),
                bytes.as_mut_ptr().cast(),
                length,
                &mut copied,
            )
        };
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        if copied != length {
            return Err(io::Error::other("mapped view read was short"));
        }
        Ok(bytes)
    }

    /// Observes unmap failure at the explicit completion boundary.
    /// # Errors
    /// Returns the native unmap failure; the view has been consumed even on failure.
    fn unmap(mut self) -> io::Result<()> {
        if let Some(base) = self.base.take() {
            let success = unsafe {
                // SAFETY: This owner uniquely consumes a live view base address.
                UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: base })
            };
            if success == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

impl MappedView<ReadWrite> {
    /// Copies bytes into the view, dirtying its pages without a file-system write request.
    /// # Errors
    /// Returns an invalid range, an in-page failure, or a short copy.
    fn write(&self, offset: usize, bytes: &[u8]) -> io::Result<()> {
        let target = self.range(offset, bytes.len())?;
        let mut copied = 0;
        let process = current_process();
        let success = unsafe {
            // SAFETY: The checked target lies inside this live writable view and the input
            // is initialized; the kernel copy reports faults instead of raising them.
            WriteProcessMemory(
                process,
                target.cast_const(),
                bytes.as_ptr().cast(),
                bytes.len(),
                &mut copied,
            )
        };
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        if copied != bytes.len() {
            return Err(io::Error::other("mapped view write was short"));
        }
        Ok(())
    }

    /// Writes every dirty page of the view to the file system and waits for completion.
    /// # Errors
    /// Returns an unmapped view or the paging-write failure.
    fn flush(&self) -> io::Result<()> {
        let base = self.range(0, 0)?;
        let success = unsafe {
            // SAFETY: The base address belongs to this live view; zero flushes the whole view.
            FlushViewOfFile(base.cast_const(), 0)
        };
        if success == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl<A: MappingAccess> Drop for MappedView<A> {
    /// Unmaps an abandoned view; normal operation observes unmap explicitly.
    fn drop(&mut self) {
        if let Some(base) = self.base.take() {
            let success = unsafe {
                // SAFETY: take consumes this owner's only live view base address.
                UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: base })
            };
            if success == 0 {
                eprintln!("fallback view unmap failed: {}", io::Error::last_os_error());
            }
        }
    }
}

/// Returns the non-owning pseudo-handle of the current process.
fn current_process() -> HANDLE {
    unsafe {
        // SAFETY: The pseudo-handle requires no release and is valid for this process.
        GetCurrentProcess()
    }
}

/// Converts a fixture byte offset to the file offset domain.
/// # Errors
/// Returns a conversion failure on an unrepresentable offset.
fn file_offset(bytes: usize) -> io::Result<u64> {
    u64::try_from(bytes).map_err(io::Error::other)
}

/// Returns the fixture offset of region `index`.
/// # Errors
/// Returns an overflow for an unrepresentable region.
fn region(index: usize) -> io::Result<usize> {
    REGION
        .checked_mul(index)
        .ok_or_else(|| io::Error::other("mapped fixture region overflow"))
}

/// Requires the handle's end of file to equal `regions` whole regions.
/// # Errors
/// Returns the metadata failure or the observed size disagreement.
fn require_size(file: &File, regions: usize, context: &str) -> io::Result<()> {
    let expected = file_offset(region(regions)?)?;
    let observed = file.metadata()?.len();
    if observed == expected {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{context}: end of file {observed}, expected {expected}"
        )))
    }
}

/// Requires a view range to hold one fill byte.
/// # Errors
/// Returns the view read failure or a content disagreement.
fn require_region<A: MappingAccess>(
    view: &MappedView<A>,
    index: usize,
    fill: u8,
    context: &str,
) -> io::Result<()> {
    if view.read(region(index)?, REGION)? == [fill; REGION] {
        Ok(())
    } else {
        Err(io::Error::other(context.to_owned()))
    }
}

/// Exercises section creation, mapped paging, coherency, growth and truncation admission.
///
/// The fixture is created at `path`, which must not exist; the caller owns its later cleanup,
/// including after failure. Observed contracts:
/// - a writable section larger than the file extends the file to the section size;
/// - views of separate sections over one file are coherent, including unflushed writes;
/// - truncation into a mapped view fails with `ERROR_USER_MAPPED_FILE` and keeps the size;
/// - extending the file while a view holds dirty pages succeeds and keeps the mapped data;
/// - after every view and section is released, truncation succeeds and keeps the prefix.
///
/// Contents between the old and new end of file after an extension are not observed.
/// # Errors
/// Returns native section, view, file I/O or close failures, or observable disagreement.
pub fn verify_mapped_file_lifecycle(path: &Path) -> io::Result<()> {
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(path)?;
    let result = (|| {
        if file.seek_write(&[0x11; REGION], 0)? != REGION {
            return Err(io::Error::other("initial fixture write was short"));
        }
        let mapping = FileMapping::<ReadWrite>::sized(&file, file_offset(region(4)?)?)?;
        require_size(&file, 4, "writable section did not extend the file")?;
        let mapped = mapping
            .map(region(4)?)
            .and_then(|view| completed(exercise_mapped_view(path, &file, &view), view.unmap()));
        completed(mapped, mapping.close())?;
        file.set_len(file_offset(REGION)?)?;
        require_size(&file, 1, "truncation after section release")
    })();
    completed(result, close_file(file))?;
    if fs::read(path)? == [0x33; REGION] {
        Ok(())
    } else {
        Err(io::Error::other(
            "released section lost mapped writes before the truncated end of file",
        ))
    }
}

/// Exercises one writable view while its section and file handle remain open.
/// # Errors
/// Returns native view, section, file I/O failures, or observable disagreement.
fn exercise_mapped_view(path: &Path, file: &File, view: &MappedView<ReadWrite>) -> io::Result<()> {
    require_region(view, 0, 0x11, "mapped read differs from written file data")?;
    view.write(region(2)?, &[0x22; REGION])?;
    view.flush()?;
    file.sync_all()?;
    view.write(0, &[0x33; REGION])?;
    let reader = File::open(path)?;
    let peer = (|| {
        let mapping = FileMapping::<ReadOnly>::whole(&reader)?;
        let observed = mapping.map(region(4)?).and_then(|peer| {
            let coherent = require_region(
                &peer,
                0,
                0x33,
                "separate section missed an unflushed mapped write",
            )
            .and_then(|()| {
                require_region(
                    &peer,
                    2,
                    0x22,
                    "separate section missed a flushed mapped write",
                )
            });
            completed(coherent, peer.unmap())
        });
        completed(observed, mapping.close())
    })();
    completed(peer, close_file(reader))?;
    match file.set_len(file_offset(REGION)?) {
        Err(error) if error.raw_os_error() == Some(ERROR_USER_MAPPED_FILE.cast_signed()) => {}
        Err(error) => return Err(error),
        Ok(()) => {
            return Err(io::Error::other("truncation into a mapped view succeeded"));
        }
    }
    require_size(file, 4, "refused truncation changed the end of file")?;
    if file.seek_write(&[0x44; REGION], file_offset(region(4)?)?)? != REGION {
        return Err(io::Error::other("extending write was short"));
    }
    require_size(file, 5, "extension while mapped")?;
    require_region(view, 0, 0x33, "extension lost a dirty mapped page")?;
    require_region(view, 2, 0x22, "extension lost a flushed mapped page")
}
