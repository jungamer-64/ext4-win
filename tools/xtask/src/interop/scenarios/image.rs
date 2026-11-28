//! Raw image I/O shared by independent filesystem oracles.

use super::*;

/// Reads one filesystem block from a raw host image.
///
/// # Errors
///
/// Returns an error for offset arithmetic, allocation, seek, or read failure.
pub(super) fn read_image_block(
    file: &mut File,
    block: u64,
    block_size: u32,
) -> TaskResult<Vec<u8>> {
    let offset = block
        .checked_mul(u64::from(block_size))
        .ok_or_else(|| io::Error::other("image block offset overflow"))?;
    file.seek(io::SeekFrom::Start(offset))?;
    let mut bytes = vec![0_u8; usize::try_from(block_size)?];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Writes one complete filesystem block to a raw host image.
///
/// # Errors
///
/// Returns an error for length/offset mismatch, seek, or write failure.
pub(super) fn write_image_block(
    file: &mut File,
    block: u64,
    block_size: u32,
    bytes: &[u8],
) -> TaskResult<()> {
    if bytes.len() != usize::try_from(block_size)? {
        return Err(io::Error::other("image block write length mismatch").into());
    }
    let offset = block
        .checked_mul(u64::from(block_size))
        .ok_or_else(|| io::Error::other("image block write offset overflow"))?;
    file.seek(io::SeekFrom::Start(offset))?;
    file.write_all(bytes)?;
    Ok(())
}

/// Copies bytes only after proving both ranges have identical lengths.
///
/// # Errors
///
/// Returns an error instead of panicking when the destination and source widths differ.
pub(super) fn copy_exact_bytes(destination: &mut [u8], source: &[u8]) -> TaskResult<()> {
    if destination.len() != source.len() {
        return Err(io::Error::other("exact byte-copy length mismatch").into());
    }
    for (destination_byte, source_byte) in destination.iter_mut().zip(source) {
        *destination_byte = *source_byte;
    }
    Ok(())
}

/// Writes one complete block filled with a deterministic byte pattern.
///
/// # Errors
///
/// Returns an error when the block size cannot be represented or the file cannot be persisted.
pub(super) fn write_pattern_block(path: &Path, block_size: u32, pattern: u8) -> TaskResult<()> {
    let mut file = File::create(path)?;
    file.write_all(&vec![pattern; usize::try_from(block_size)?])?;
    file.sync_all()?;
    Ok(())
}
