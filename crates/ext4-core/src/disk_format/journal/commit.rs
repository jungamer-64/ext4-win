//! Construction of owned write images and the cursor to publish after durability.

use super::record::starts_with_jbd2_magic;
use super::*;
use crate::disk::storage::{RangeWrite, append_write_runs};

#[cfg(test)]
mod tests;

impl JournalData {
    /// Prepares the clean successor and an independent superblock image for the lower write.
    /// # Errors
    /// Propagates successor preparation errors and failure to copy the retained bytes into
    /// the separately owned write buffer.
    pub(super) fn prepare_clean(
        &self,
        cursor: JournalCursor,
    ) -> Result<(Vec<u8>, PreparedCleanJournal)> {
        let successor = self.prepare_clean_successor(cursor)?;
        let write = memory::copied_slice(&successor.0.superblock.raw)?;
        Ok((write, successor))
    }

    /// Prepares the successor without allocating a separate superblock write image.
    /// # Errors
    /// Propagates failure to encode the clean image or clone the journal location. The
    /// encoded bytes become the successor's retained superblock.
    pub(super) fn prepare_clean_successor(
        &self,
        cursor: JournalCursor,
    ) -> Result<PreparedCleanJournal> {
        let bytes = self
            .superblock
            .encode_clean(self.geometry.block_size, cursor)?;
        let data = Self {
            location: self.location.try_clone()?,
            superblock: self.superblock.clean_successor(cursor, bytes),
            cursor,
            ..*self
        };
        Ok(PreparedCleanJournal(data))
    }

    /// Prepares the commit, any published overlay, and the checkpoint before the first write.
    /// # Errors
    ///
    /// Returns an error when the tail is invalid, the transaction does not fit, serialization
    /// fails, or any required owned image cannot be allocated.
    pub(super) fn prepare_full_commit(
        &self,
        block_size: BlockSize,
        journal_blocks: Vec<JournalBlock>,
        tail_publication: JournalTailPublication,
        overlay_policy: JournalOverlayPolicy<'_>,
    ) -> Result<PreparedJournalCommit> {
        if block_size != self.geometry.block_size {
            return Err(Error::InvalidWriteRange);
        }
        let prepared = self.prepare_transaction(block_size, &journal_blocks)?;
        let journal_target = self.location.storage_target();
        let mut precommit = Vec::new();
        let retirement = match overlay_policy {
            JournalOverlayPolicy::Extend(_) => {
                // The first dirty marker is already durable. Publishing a newer
                // start here would strand the uncheckpointed predecessor.
                JournalRetirement::Retain(PreparedReplayableJournal(Self {
                    cursor: prepared.next_cursor,
                    ..self.try_clone()?
                }))
            }
            JournalOverlayPolicy::Publish | JournalOverlayPolicy::CheckpointOnly => {
                let dirty = self.superblock.encode_dirty(
                    block_size,
                    prepared.descriptor,
                    prepared.sequence,
                )?;
                let retirement = if overlay_policy == JournalOverlayPolicy::Publish
                    && journal_target == StorageTarget::Filesystem
                {
                    JournalRetirement::Retain(PreparedReplayableJournal(Self {
                        location: self.location.try_clone()?,
                        superblock: self
                            .superblock
                            .replayable(self.cursor, memory::copied_slice(&dirty)?),
                        cursor: prepared.next_cursor,
                        ..*self
                    }))
                } else {
                    let (bytes, successor) = self.prepare_clean(prepared.next_cursor)?;
                    JournalRetirement::Clear {
                        write: PlannedStorageWrite::new(
                            journal_target,
                            self.location.superblock_offset(block_size)?,
                            bytes,
                        ),
                        successor,
                    }
                };
                precommit.try_push(StorageRequest::Write {
                    target: journal_target,
                    offset: self.location.superblock_offset(block_size)?,
                    buffer: dirty,
                })?;
                if tail_publication == JournalTailPublication::RelocateRecoveryTail
                    || self.overwrites_replay_interval(&prepared)?
                {
                    // Move the replay origin durably before reusing any referenced block.
                    precommit.try_push(StorageRequest::Flush {
                        target: journal_target,
                    })?;
                }
                retirement
            }
        };
        // Only finalized descriptor and escaped payload images share a transfer.
        // Logical ring wrap also ends the batch for a physically adjacent internal mapping.
        let mut cursor = prepared.descriptor;
        let mut log = Vec::new();
        log.try_reserve_exact(prepared.log_blocks.len())
            .map_err(|_| Error::OutOfMemory)?;
        for bytes in prepared.log_blocks {
            log.try_push(RangeWrite {
                offset: self.offset_of(cursor, block_size)?,
                bytes,
            })?;
            let next = self.next_logical(cursor)?;
            if next < cursor {
                append_write_runs(
                    &mut precommit,
                    journal_target,
                    block_size,
                    core::mem::take(&mut log),
                )?;
            }
            cursor = next;
        }
        append_write_runs(&mut precommit, journal_target, block_size, log)?;
        if cursor != prepared.commit {
            return Err(Error::JournalCorrupt);
        }
        let commit_write = PlannedStorageWrite::new(
            journal_target,
            self.offset_of(cursor, block_size)?,
            prepared.commit_block,
        );

        let mut journal_blocks = journal_blocks;
        if let JournalOverlayPolicy::Extend(previous) = overlay_policy {
            for image in previous {
                if !journal_blocks.iter().any(|new| new.block == image.block) {
                    journal_blocks.try_push(JournalBlock::new(
                        image.block,
                        memory::copied_slice(&image.bytes)?,
                    ))?;
                }
            }
        }
        let mut homes = Vec::new();
        homes
            .try_reserve_exact(journal_blocks.len())
            .map_err(|_| Error::OutOfMemory)?;
        // The log already owns its escaped payloads. Only a visible intermediate epoch
        // needs a second owner of each unescaped image alongside the home write.
        let overlay = match overlay_policy {
            JournalOverlayPolicy::Publish | JournalOverlayPolicy::Extend(_) => {
                for metadata in &journal_blocks {
                    homes.try_push(RangeWrite {
                        offset: block_size.offset_of(metadata.block())?,
                        bytes: memory::copied_slice(metadata.bytes())?,
                    })?;
                }
                journal_blocks
            }
            JournalOverlayPolicy::CheckpointOnly => {
                for metadata in journal_blocks {
                    homes.try_push(RangeWrite {
                        offset: block_size.offset_of(metadata.block())?,
                        bytes: metadata.into_bytes(),
                    })?;
                }
                Vec::new()
            }
        };

        // prepare_transaction verified distinct full-block destinations. Only home
        // writes can be reordered here: the durable log covers every partial checkpoint
        // until the filesystem flush succeeds and the new cursor can be published.
        crate::order::heap_sort_by(&mut homes, |left, right| left.offset.cmp(&right.offset))?;
        let mut home_writes = Vec::new();
        append_write_runs(
            &mut home_writes,
            StorageTarget::Filesystem,
            block_size,
            homes,
        )?;

        Ok(PreparedJournalCommit {
            precommit,
            commit_write,
            journal_target,
            overlay,
            checkpoint: PreparedJournalCheckpoint {
                home_writes,
                retirement,
            },
        })
    }

    /// The prior committed interval occupies [start, head) modulo the ring. Equal
    /// endpoints with a live start mean the whole ring is still reachable.
    /// # Errors
    /// Returns corruption for an invalid tail or head and overflow for an
    /// unrepresentable descriptor and payload span.
    fn overwrites_replay_interval(&self, transaction: &PreparedJournalTransaction) -> Result<bool> {
        if self.superblock.start() == 0 {
            return Ok(false);
        }
        let free = self.free_before_tail(transaction.descriptor)?;
        // The commit block is submitted only after the new tail is durable.
        let before_flush =
            u32::try_from(transaction.log_blocks.len()).map_err(|_| Error::ArithmeticOverflow)?;
        Ok(before_flush > free)
    }

    /// Free circular distance excluding every still-reachable record.
    /// # Errors
    /// Rejects a cursor outside the ordinary log or invalid ring geometry.
    fn free_before_tail(&self, head: u32) -> Result<u32> {
        let start = self.superblock.start();
        let ring = self.geometry.ring;
        if !(ring.first..ring.maxlen).contains(&start) || !(ring.first..ring.maxlen).contains(&head)
        {
            return Err(Error::JournalCorrupt);
        }
        if let Some(distance) = start.checked_sub(head) {
            return Ok(distance);
        }
        ring.maxlen
            .checked_sub(head)
            .and_then(|end| end.checked_add(start.checked_sub(ring.first)?))
            .ok_or(Error::ArithmeticOverflow)
    }

    /// Builds descriptor, escaped data blocks, and commit block for a transaction.
    /// # Errors
    ///
    /// Rejects insufficient journal credits, mismatched payload widths, invalid targets and
    /// duplicate destinations. Escaping and retaining payloads and serializing descriptors
    /// and the commit block can also fail.
    pub(super) fn prepare_transaction(
        &self,
        block_size: BlockSize,
        journal_blocks: &[JournalBlock],
    ) -> Result<PreparedJournalTransaction> {
        let credits = self.journal_credits(journal_blocks.len(), block_size)?;
        let block_bytes =
            usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        for (index, metadata) in journal_blocks.iter().enumerate() {
            if metadata.bytes().len() != block_bytes {
                return Err(Error::InvalidWriteRange);
            }
            self.validate_replay_target(metadata.block())?;
            if journal_blocks
                .get(..index)
                .ok_or(Error::InvalidWriteRange)?
                .iter()
                .any(|prior| prior.block() == metadata.block())
            {
                return Err(Error::JournalCorrupt);
            }
        }
        let sequence = self.cursor.sequence;
        let descriptor = self.cursor.head;
        let log_capacity = credits
            .descriptors
            .checked_add(credits.payloads)
            .ok_or(Error::ArithmeticOverflow)?;
        let mut log_blocks = Vec::new();
        log_blocks
            .try_reserve_exact(log_capacity)
            .map_err(|_| Error::OutOfMemory)?;
        let mut first = 0_usize;
        while first < journal_blocks.len() {
            let end = self.descriptor_group_end(first, journal_blocks.len(), block_size)?;
            // Keep one descriptor slot before each group's payloads in the final log array.
            log_blocks.try_push(Vec::new())?;
            for metadata in journal_blocks
                .get(first..end)
                .ok_or(Error::InvalidWriteRange)?
            {
                let mut data = memory::copied_slice(metadata.bytes())?;
                if starts_with_jbd2_magic(&data) {
                    put_be_u32(&mut data, disk_offset(0), 0)?;
                }
                log_blocks.try_push(data)?;
            }
            first = end;
        }

        // Finish escaping all data before encoding descriptors. Each slot is filled using the
        // same contiguous payloads that will follow it on disk and their matching home blocks.
        let mut remaining = log_blocks.as_mut_slice();
        let mut first = 0_usize;
        while first < journal_blocks.len() {
            let end = self.descriptor_group_end(first, journal_blocks.len(), block_size)?;
            let homes = journal_blocks
                .get(first..end)
                .ok_or(Error::InvalidWriteRange)?;
            let (slot, after_slot) = remaining
                .split_first_mut()
                .ok_or(Error::InvalidWriteRange)?;
            let (escaped, tail) = after_slot
                .split_at_mut_checked(homes.len())
                .ok_or(Error::InvalidWriteRange)?;
            *slot = self.encode_descriptor_block(sequence, homes, escaped, block_size)?;
            remaining = tail;
            first = end;
        }
        if !remaining.is_empty()
            || log_blocks.len() != log_capacity
            || credits.total
                != u32::try_from(
                    log_blocks
                        .len()
                        .checked_add(1)
                        .ok_or(Error::ArithmeticOverflow)?,
                )
                .map_err(|_| Error::ArithmeticOverflow)?
        {
            return Err(Error::JournalCorrupt);
        }
        let mut commit = descriptor;
        for _ in 0..log_blocks.len() {
            commit = self.next_logical(commit)?;
        }
        let next_head = self.next_logical(commit)?;
        let next_cursor = JournalCursor {
            sequence: sequence.next(),
            head: next_head,
        };
        Ok(PreparedJournalTransaction {
            sequence,
            descriptor,
            log_blocks,
            commit,
            next_cursor,
            commit_block: self.encode_commit_block(sequence, block_size)?,
        })
    }

    /// Computes exact descriptor and ring credits from the active wire profile.
    /// # Errors
    ///
    /// Returns an error when no payload is present, a descriptor cannot hold its required
    /// explicit UUID tag, arithmetic overflows, or the complete transaction does not fit the ring.
    pub(super) fn journal_credits(
        &self,
        payloads: usize,
        block_size: BlockSize,
    ) -> Result<JournalCredits> {
        if payloads == 0 || block_size != self.geometry.block_size {
            return Err(Error::InvalidWriteRange);
        }
        let descriptor_capacity = self.descriptor_tag_capacity()?;
        let descriptors = payloads
            .checked_add(
                descriptor_capacity
                    .checked_sub(1)
                    .ok_or(Error::TransactionTooLarge)?,
            )
            .ok_or(Error::ArithmeticOverflow)?
            .checked_div(descriptor_capacity)
            .ok_or(Error::TransactionTooLarge)?;
        let total_usize = descriptors
            .checked_add(payloads)
            .and_then(|value| value.checked_add(1))
            .ok_or(Error::ArithmeticOverflow)?;
        let total = u32::try_from(total_usize).map_err(|_| Error::TransactionTooLarge)?;
        if total > self.usable_log_blocks()? {
            return Err(Error::TransactionTooLarge);
        }
        Ok(JournalCredits {
            descriptors,
            payloads,
            total,
        })
    }

    /// Bounds the next descriptor's tags by the remaining payload count.
    ///
    /// # Errors
    /// Rejects a starting index outside the payloads, a different block size, or a failed
    /// tag capacity or end-index calculation.
    fn descriptor_group_end(
        &self,
        first: usize,
        payloads: usize,
        block_size: BlockSize,
    ) -> Result<usize> {
        if first >= payloads || block_size != self.geometry.block_size {
            return Err(Error::InvalidWriteRange);
        }
        Ok(first
            .checked_add(self.descriptor_tag_capacity()?)
            .ok_or(Error::ArithmeticOverflow)?
            .min(payloads))
    }

    /// Counts ordinary log blocks, excluding any reserved fast-commit tail.
    ///
    /// # Errors
    /// Propagates underflow from the range calculation. The superblock geometry check
    /// already requires a nonempty ring.
    pub(super) fn usable_log_blocks(&self) -> Result<u32> {
        self.geometry.ring.usable_blocks()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Serialized transaction ready to be written to the journal.
pub(super) struct PreparedJournalTransaction {
    /// Sequence number encoded into descriptor and commit blocks.
    sequence: JournalSequence,
    /// Logical journal block where the descriptor will be written.
    descriptor: u32,
    /// Descriptor and escaped payload blocks in exact on-disk order.
    log_blocks: Vec<Vec<u8>>,
    /// Logical journal block where the commit record is written.
    commit: u32,
    /// Cursor stored after checkpoint or recovery completes.
    next_cursor: JournalCursor,
    /// Serialized commit block.
    commit_block: Vec<u8>,
}

/// Exact log-space accounting for one full-commit transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct JournalCredits {
    /// Number of descriptor blocks required by the tag stream.
    descriptors: usize,
    /// Number of filesystem payload blocks.
    payloads: usize,
    /// Descriptor, payload, and final commit blocks combined.
    total: u32,
}

impl AppendWindow {
    /// Bound recovery work even when repeated changes to the same destinations
    /// keep the pending home image small. This includes descriptors and commits.
    const REPLAY_BYTES: u32 = 1024 * 1024;
    /// Limit on the union of uncheckpointed logical postimages per mount.
    const IMAGE_BYTES: usize = 256 * 1024;

    /// Only the live ring interval counts toward replay. A full ring has equal
    /// endpoints, and an append must leave one unused block after its commit.
    /// # Errors
    /// Rejects inconsistent cursor geometry or an invalid block width.
    fn remaining_log_blocks(journal: &JournalData) -> Result<u32> {
        let free = journal.free_before_tail(journal.cursor.head)?;
        let used = journal
            .usable_log_blocks()?
            .checked_sub(free)
            .ok_or(Error::JournalCorrupt)?;
        let limit = Self::REPLAY_BYTES
            .checked_div(journal.geometry.block_size.bytes())
            .ok_or(Error::InvalidSuperblock)?;
        // A single transaction may exceed the grouping budget and proceed
        // straight to checkpoint. It never receives additional append credits.
        Ok(free.saturating_sub(1).min(limit.saturating_sub(used)))
    }

    /// # Errors
    /// Rejects an unrepresentable or zero block width.
    fn image_limit(size: BlockSize) -> Result<usize> {
        let bytes = usize::try_from(size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        Self::IMAGE_BYTES
            .checked_div(bytes)
            .ok_or(Error::InvalidSuperblock)
    }

    /// Reserves append authority before the incoming transaction has any effects.
    /// # Errors
    /// Invalid ring geometry or an unrepresentable block size prevents preparation.
    pub(crate) fn prepare(
        retirement: &JournalRetirement,
        images: usize,
    ) -> Result<Option<alloc::boxed::Box<Self>>> {
        let JournalRetirement::Retain(next) = retirement else {
            return Ok(None);
        };
        let size = next.0.geometry.block_size;
        if next.0.geometry.fast_commits()?.is_some()
            || images > Self::image_limit(size)?
            || Self::remaining_log_blocks(&next.0)? < next.0.journal_credits(1, size)?.total
        {
            return Ok(None);
        }
        // Failure of this optional reserve selects immediate checkpointing.
        Ok(next
            .0
            .try_clone()
            .and_then(|journal| memory::try_box(Self { journal }))
            .ok())
    }

    /// The next commit must fit without retiring any record, including its
    /// commit block. Leave a gap so recovery can observe the end of the log.
    pub(crate) fn fits(&self, previous: &[JournalBlock], incoming: &[JournalBlock]) -> bool {
        let size = self.journal.geometry.block_size;
        let Ok(limit) = Self::image_limit(size) else {
            return false;
        };
        if incoming.len() > limit {
            return false;
        }
        let unchanged = previous
            .iter()
            .filter(|old| !incoming.iter().any(|new| new.block == old.block))
            .count();
        if unchanged.saturating_add(incoming.len()) > limit {
            return false;
        }
        let Ok(credits) = self.journal.journal_credits(incoming.len(), size) else {
            return false;
        };
        Self::remaining_log_blocks(&self.journal).is_ok_and(|remaining| credits.total <= remaining)
    }

    /// Serializes only the incoming delta while preparing the full home checkpoint.
    /// # Errors
    /// Rejects insufficient protected ring space or failed image preparation.
    pub(crate) fn extend(
        &self,
        previous: &[JournalBlock],
        incoming: Vec<JournalBlock>,
    ) -> Result<PreparedJournalCommit> {
        if !self.fits(previous, &incoming) {
            return Err(Error::TransactionTooLarge);
        }
        self.journal.prepare_full_commit(
            self.journal.geometry.block_size,
            incoming,
            JournalTailPublication::AdvanceCheckpoint,
            JournalOverlayPolicy::Extend(previous),
        )
    }
}
