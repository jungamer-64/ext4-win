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

/// Checks that writes extend a cached file with exactly their bytes, that shrinking a cached
/// file to an unaligned length keeps its prefix and that later growth exposes zeros instead of
/// the removed bytes.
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
        verify_small_appends(&file, path)?;
        verify_replaced_appends(path)?;
        verify_unlinked_appends(path)?;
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

/// Checks long runs of small appends, which can precede the inode, and leaves the file empty.
///
/// Every record is seen at once by an independent handle through its size.
/// Metadata changes, flushes, shrinks and overwrites interrupt the runs at positions that share
/// no divisor with the page size.
/// # Errors
/// Returns file I/O or close failures, or observable disagreement.
fn verify_small_appends(file: &File, path: &Path) -> io::Result<()> {
    /// Enough bytes to leave the first pages and any storage reserved behind them.
    const RECORDS: usize = 6_000;
    /// Records between two interruptions.
    const RUN: usize = 397;

    let reader = File::open(path)?;
    let appender = OpenOptions::new().append(true).open(path)?;
    let result = (|| {
        let mut expected = Vec::new();
        for (record, length) in (0..RECORDS).zip((1..98).cycle()) {
            let fill = u8::try_from(record % 251).map_err(io::Error::other)?;
            let payload = vec![fill; length];
            let written = if record % 5 == 0 {
                io::Write::write(&mut &appender, &payload)?
            } else {
                file.seek_write(&payload, file_length(expected.len())?)?
            };
            if written != payload.len() {
                return Err(io::Error::other(format!("append {record} was short")));
            }
            expected.extend_from_slice(&payload);
            if reader.metadata()?.len() != file_length(expected.len())? {
                return Err(io::Error::other(format!("append {record} was not visible")));
            }
            if record % RUN != 0 {
                continue;
            }
            match record / RUN % 5 {
                0 => file.sync_all()?,
                1 => {
                    let time = std::time::UNIX_EPOCH
                        .checked_add(core::time::Duration::from_secs(1_000_000_000))
                        .ok_or_else(|| io::Error::other("fixture time overflow"))?;
                    file.set_modified(time)?;
                    if reader.metadata()?.modified()? != time {
                        return Err(io::Error::other("append time replaced an assigned time"));
                    }
                }
                2 => {
                    expected.truncate(expected.len().div_ceil(7).saturating_mul(6));
                    file.set_len(file_length(expected.len())?)?;
                }
                3 => {
                    let start = expected.len() / 2;
                    let tail = expected
                        .get_mut(start..)
                        .ok_or_else(|| io::Error::other("overwrite start left the fixture"))?;
                    tail.fill(PAYLOAD);
                    let length = tail.len();
                    if file.seek_write(tail, file_length(start)?)? != length {
                        return Err(io::Error::other("overwrite before appends was short"));
                    }
                }
                _ => {}
            }
            require_bytes(&reader, &expected)?;
        }
        require_bytes(file, &expected)?;
        require_bytes(&reader, &expected)
    })();
    let result = completed(result, close_file(appender));
    completed(result, close_file(reader))?;
    file.set_len(0)
}

/// Checks that appended bytes survive the last close, and that a replaced file keeps them for
/// its remaining handle, which can append further.
///
/// Both fixtures live beside `path` and are removed again.
/// # Errors
/// Returns file I/O, close or removal failures, or observable disagreement.
fn verify_replaced_appends(path: &Path) -> io::Result<()> {
    let open = |path: &Path| {
        OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(path)
    };
    let replaced_path = path.with_extension("replaced");
    let replacement_path = path.with_extension("replacement");

    let mut replacement_bytes = Vec::new();
    let replacement = open(&replacement_path)?;
    completed(
        append_bytes(&replacement, &mut replacement_bytes, SHRUNK),
        close_file(replacement),
    )?;
    let reopened = File::open(&replacement_path)?;
    completed(
        require_bytes(&reopened, &replacement_bytes),
        close_file(reopened),
    )?;

    let replaced = open(&replaced_path)?;
    let result = (|| {
        let mut expected = Vec::new();
        append_bytes(&replaced, &mut expected, REGROWN)?;
        std::fs::rename(&replacement_path, &replaced_path)?;
        require_bytes(&replaced, &expected)?;
        append_bytes(&replaced, &mut expected, 100)?;
        require_bytes(&replaced, &expected)
    })();
    completed(result, close_file(replaced))?;
    let successor = File::open(&replaced_path)?;
    completed(
        require_bytes(&successor, &replacement_bytes),
        close_file(successor),
    )?;
    std::fs::remove_file(&replaced_path)
}

/// Checks that a file whose name goes right after small appends keeps them for its remaining
/// handle, which can append further, and that closing a deleting handle removes the name.
///
/// The fixtures live beside `path`.
/// # Errors
/// Returns file I/O, close or removal failures, a surviving name or observable disagreement.
fn verify_unlinked_appends(path: &Path) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    /// `FILE_FLAG_DELETE_ON_CLOSE`.
    const DELETE_ON_CLOSE: u32 = 0x0400_0000;

    let path = path.with_extension("unlinked");
    for flags in [0, DELETE_ON_CLOSE] {
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .custom_flags(flags)
            .open(&path)?;
        let result = (|| {
            let mut expected = Vec::new();
            append_bytes(&file, &mut expected, 300)?;
            if flags == 0 {
                std::fs::remove_file(&path)?;
                append_bytes(&file, &mut expected, 100)?;
            }
            require_bytes(&file, &expected)
        })();
        completed(result, close_file(file))?;
        if path.try_exists()? {
            return Err(io::Error::other(
                "a deleted file with small appends kept its name",
            ));
        }
    }
    Ok(())
}

/// Appends `count` payload bytes one at a time.
/// # Errors
/// Returns a failed or short write; `expected` then keeps the bytes already accepted.
fn append_bytes(file: &File, expected: &mut Vec<u8>, count: usize) -> io::Result<()> {
    for _ in 0..count {
        if file.seek_write(&[PAYLOAD], file_length(expected.len())?)? != 1 {
            return Err(io::Error::other("single byte append was short"));
        }
        expected.push(PAYLOAD);
    }
    Ok(())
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
