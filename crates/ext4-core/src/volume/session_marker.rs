//! Primary block images used to persist write-session markers.

use alloc::vec::Vec;

use super::transaction::StorageRequestSequence;
use crate::disk::block::BlockSize;
use crate::disk::storage::{OperationDevice, StorageTarget};
use crate::disk_format::journal::{Checkpointed, Journal, JournalBlock, PreparedCleanJournal};
use crate::disk_format::superblock::Superblock;
use crate::memory::{self, FallibleVec};
use crate::{Error, Result};

/// Prepares a complete primary block while retaining bytes outside the superblock payload.
/// All log/checkpoint requests are allocated before the first effect; journal replay is the
/// sole repair authority for a torn home image, including its clocks and checksum.
/// Keep checkpoint construction out of the executor's frame so journal serialization scratch
/// is present only while this phase runs.
/// # Errors
/// Returns source-read suspension, invalid coordinates, serialization or allocation failure.
#[inline(never)]
pub(super) fn prepare_session_checkpoint(
    device: &mut OperationDevice<'_>,
    raw: &[u8; crate::ExtVolumeSignature::BYTE_LEN],
    block_size: BlockSize,
    journal: &Journal<Checkpointed>,
    flush_before: &[StorageTarget],
) -> Result<StorageRequestSequence<PreparedCleanJournal>> {
    let blocks = prepare_primary_images(device, raw, block_size)?;
    let prepared = journal.prepare_checkpoint_commit(block_size, blocks)?;
    StorageRequestSequence::checkpoint(prepared, flush_before, |journal| journal)
}

/// Prepares the checkpoint that records a journal error in the primary superblock. The journal
/// keeps its copy until that primary is durable.
/// # Errors
/// Returns source-read suspension, invalid coordinates, serialization or allocation failure.
#[inline(never)]
pub(super) fn prepare_error_checkpoint(
    device: &mut OperationDevice<'_>,
    block_size: BlockSize,
    journal: &Journal<Checkpointed>,
) -> Result<StorageRequestSequence<PreparedCleanJournal>> {
    let raw = Superblock::prepare_error_mark(device)?;
    let blocks = prepare_primary_images(device, &raw, block_size)?;
    let prepared = journal.prepare_error_checkpoint_commit(block_size, blocks)?;
    StorageRequestSequence::checkpoint(prepared, &[], |journal| journal)
}

/// Retains bytes outside the primary payload in its complete home-block image.
/// # Errors
/// Returns source suspension, range or allocation failure before submission.
fn prepare_primary_images(
    device: &mut OperationDevice<'_>,
    raw: &[u8; crate::ExtVolumeSignature::BYTE_LEN],
    block_size: BlockSize,
) -> Result<Vec<JournalBlock>> {
    let block = Superblock::primary_block(block_size);
    let length = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
    // Keep the original read replayable, but allocate the private image only on completion.
    let mut bytes = device.read_copied_mount_window(block_size.offset_of(block)?, length)?;
    let offset = usize::try_from(
        crate::ExtVolumeSignature::BYTE_OFFSET
            .checked_sub(block_size.offset_of(block)?.get())
            .ok_or(Error::InvalidSuperblock)?,
    )
    .map_err(|_| Error::ArithmeticOverflow)?;
    memory::copy_exact(
        bytes
            .get_mut(
                offset
                    ..offset
                        .checked_add(raw.len())
                        .ok_or(Error::ArithmeticOverflow)?,
            )
            .ok_or(Error::InvalidSuperblock)?,
        raw,
    )?;
    let mut blocks = Vec::new();
    blocks.try_push(JournalBlock::new(block, bytes))?;
    Ok(blocks)
}
