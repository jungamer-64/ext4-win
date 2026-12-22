//! Observes end-of-file changes on a handle whose data the Cache Manager already holds.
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

/// Checks that shrinking a cached file to an unaligned length keeps its prefix and that later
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

/// Requires `written` payload bytes followed by zeros up to an end of file at `length`.
/// # Errors
/// Returns read failure or disagreement in the end of file or contents.
fn require_contents(file: &File, written: usize, length: usize) -> io::Result<()> {
    let mut expected = vec![PAYLOAD; written];
    expected.resize(length, 0);
    // The spare byte distinguishes the required end of file from a longer one.
    let capacity = length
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
        .zip(&expected)
        .position(|(observed, expected)| observed != expected);
    Err(io::Error::other(format!(
        "cached contents differ after resize: read={read} expected={length} \
         first_difference={difference:?}"
    )))
}

/// Converts a fixture length to the native file length type.
/// # Errors
/// Returns an error when the length is not representable.
fn file_length(length: usize) -> io::Result<u64> {
    u64::try_from(length).map_err(io::Error::other)
}
