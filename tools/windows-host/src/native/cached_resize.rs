//! Observes end-of-file changes on handles whose data the Cache Manager already holds.
use super::{close_file, completed};
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::fs::FileExt,
    path::Path,
};

/// Fixture length, spanning a full page, a page cut by [`SHRUNK`] and a partial last page.
const FULL: usize = 10_000;
/// End of file inside a page, so the Cache Manager must zero the rest of that cached page.
const SHRUNK: usize = 5_000;
/// Later end of file between the other two, in the page that the shrink cut.
const REGROWN: usize = 7_000;
/// Written fixture byte, distinct from the zeros that an extension must expose.
const PAYLOAD: u8 = 0x5a;

/// Checks that writes extend a cached file with exactly their bytes, that shrinking a cached file to an unaligned length keeps its prefix and that later
/// growth exposes zeros instead of the removed bytes.
///
/// The fixture is created at `path`, which must not exist; the caller owns its later cleanup,
/// including after failure. One handle stays open throughout, so its cache map observes every
/// size change. Growth is checked both after a cached read of the shrunk file and directly.
/// # Errors
/// Returns file I/O or close failures, or observable disagreement.
pub fn verify_cached_resize(path: &Path) -> io::Result<()> {
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(path)?;
    let result = (|| {
        verify_growing_writes(&file, path)?;
        for read_shrunk in [true, false] {
            if file.seek_write(&[PAYLOAD; FULL], 0)? != FULL {
                return Err(io::Error::other("cached resize fixture write was short"));
            }
            require_contents(&file, FULL, FULL)?;
            file.set_len(file_length(SHRUNK)?)?;
            if read_shrunk {
                require_contents(&file, SHRUNK, SHRUNK)?;
            }
            file.set_len(file_length(REGROWN)?)?;
            require_contents(&file, SHRUNK, REGROWN)?;
            file.set_len(file_length(FULL)?)?;
            require_contents(&file, SHRUNK, FULL)?;
        }
        Ok(())
    })();
    completed(result, close_file(file))?;
    let reopened = File::open(path)?;
    completed(
        require_contents(&reopened, SHRUNK, FULL),
        close_file(reopened),
    )
}

/// Checks writes that cross the end of a file whose data is cached, seen through the writing
/// handle and through an independent one, and leaves the file empty.
///
/// The writes start inside, at and beyond the last page, append without naming an offset, and
/// alternate with write-through growth, which reaches the device instead of the cache. A last one
/// follows a shrink directly, so the removed bytes must not return in the gap before it.
/// # Errors
/// Returns file I/O or close failures, or observable disagreement.
fn verify_growing_writes(file: &File, path: &Path) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    /// `FILE_FLAG_WRITE_THROUGH`.
    const WRITE_THROUGH: u32 = 0x8000_0000;

    let reader = File::open(path)?;
    let appender = OpenOptions::new().append(true).open(path)?;
    let through = OpenOptions::new()
        .write(true)
        .custom_flags(WRITE_THROUGH)
        .open(path)?;
    let result = (|| {
        let mut expected = Vec::new();
        // Start relative to the end of file, length and writing handle.
        let steps: [(usize, usize, &File); 9] = [
            (0, 100, file),
            (0, 5_000, file),
            (0, 3_092, file),
            (0, 4_096, file),
            (0, 777, &appender),
            (3_000, 10, file),
            (0, 600, &through),
            (70_000, 65_536, file),
            (0, 1, &appender),
        ];
        for (step, (gap, length, writer)) in steps.into_iter().enumerate() {
            let fill = u8::try_from(step).map_err(io::Error::other)? | 0x40;
            let start = expected
                .len()
                .checked_add(gap)
                .ok_or_else(|| io::Error::other("growing write offset overflow"))?;
            let payload = vec![fill; length];
            let written = if core::ptr::eq(writer, &raw const appender) {
                let mut writer = writer;
                io::Write::write(&mut writer, &payload)?
            } else {
                writer.seek_write(&payload, file_length(start)?)?
            };
            if written != length {
                return Err(io::Error::other(format!("growing write {step} was short")));
            }
            expected.resize(start, 0);
            expected.extend_from_slice(&payload);
            require_bytes(file, &expected)?;
            require_bytes(&reader, &expected)?;
        }
        file.sync_all()?;
        require_bytes(&reader, &expected)?;
        // No cached transfer intervenes between the shrink and the write that grows the file.
        file.set_len(file_length(SHRUNK)?)?;
        expected.truncate(SHRUNK);
        expected.resize(REGROWN, 0);
        let payload = [PAYLOAD; FULL - REGROWN];
        if file.seek_write(&payload, file_length(REGROWN)?)? != payload.len() {
            return Err(io::Error::other("regrowing write was short"));
        }
        expected.extend_from_slice(&payload);
        require_bytes(file, &expected)?;
        require_bytes(&reader, &expected)
    })();
    let result = completed(result, close_file(through));
    let result = completed(result, close_file(appender));
    completed(result, close_file(reader))?;
    file.set_len(0)
}

/// Requires `written` payload bytes followed by zeros up to an end of file at `length`.
/// # Errors
/// Returns read failure or disagreement in the end of file or contents.
fn require_contents(file: &File, written: usize, length: usize) -> io::Result<()> {
    let mut expected = vec![PAYLOAD; written];
    expected.resize(length, 0);
    require_bytes(file, &expected)
}

/// Requires exactly `expected` between the start of the file and its end.
/// # Errors
/// Returns read failure or disagreement in the end of file or contents.
fn require_bytes(file: &File, expected: &[u8]) -> io::Result<()> {
    // The spare byte distinguishes the required end of file from a longer one.
    let capacity = expected
        .len()
        .checked_add(1)
        .ok_or_else(|| io::Error::other("cached resize length overflow"))?;
    let mut observed = vec![0xff; capacity];
    let read = file.seek_read(&mut observed, 0)?;
    observed.truncate(read);
    if observed == expected {
        return Ok(());
    }
    let difference = observed
        .iter()
        .zip(expected)
        .position(|(observed, expected)| observed != expected);
    Err(io::Error::other(format!(
        "cached contents differ: read={read} expected={} first_difference={difference:?}",
        expected.len()
    )))
}

/// Converts a fixture length to the native file length type.
/// # Errors
/// Returns an error when the length is not representable.
fn file_length(length: usize) -> io::Result<u64> {
    u64::try_from(length).map_err(io::Error::other)
}
