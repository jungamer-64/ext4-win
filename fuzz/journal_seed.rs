//! Corpus writer shared by the host runner and the independent image acceptance test.

use std::io::{self, Write};

/// The four-byte prefix names the filesystem length; the remaining payload is the journal.
/// # Errors
/// Rejects an unrepresentable split or a failed output transfer.
pub(crate) fn write_pair(
    mut output: impl Write,
    filesystem: &[u8],
    journal: &[u8],
) -> io::Result<()> {
    let length = u32::try_from(filesystem.len()).map_err(io::Error::other)?;
    output.write_all(&length.to_le_bytes())?;
    output.write_all(filesystem)?;
    output.write_all(journal)
}
