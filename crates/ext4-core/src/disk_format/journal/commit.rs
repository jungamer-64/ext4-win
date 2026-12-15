//! Construction of owned write images and the cursor to publish after durability.

use super::record::starts_with_jbd2_magic;
use super::*;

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
    /// Returns an error when the journal is not clean, the transaction does not fit, serialization
    /// fails, or any required owned image cannot be allocated.
    pub(super) fn prepare_full_commit(
        &self,
        block_size: BlockSize,
        journal_blocks: Vec<JournalBlock>,
        tail_publication: JournalTailPublication,
        overlay_policy: JournalOverlayPolicy,
    ) -> Result<PreparedJournalCommit> {
        if block_size != self.geometry.block_size {
            return Err(Error::InvalidWriteRange);
        }
        if self.superblock.start() != 0 {
            return Err(Error::JournalCorrupt);
        }
        let prepared = self.prepare_transaction(block_size, &journal_blocks)?;
        let journal_target = self.location.storage_target();
        let dirty_superblock =
            self.superblock
                .encode_dirty(block_size, prepared.descriptor, prepared.sequence)?;

        let tail_requests = match tail_publication {
            JournalTailPublication::ActivateCleanLog => 1,
            JournalTailPublication::RelocateRecoveryTail => 2,
        };
        let precommit_count = prepared
            .log_blocks
            .len()
            .checked_add(tail_requests)
            .ok_or(Error::ArithmeticOverflow)?;
        let mut precommit = Vec::new();
        precommit
            .try_reserve_exact(precommit_count)
            .map_err(|_| Error::OutOfMemory)?;
        precommit.try_push(StorageRequest::Write {
            target: journal_target,
            offset: self.location.superblock_offset(block_size)?,
            buffer: dirty_superblock,
        })?;
        if tail_publication == JournalTailPublication::RelocateRecoveryTail {
            // The full prefix is durable at home. Publish the fast-commit TID in the tail
            // before any ring write can remove the old path to that TID.
            precommit.try_push(StorageRequest::Flush {
                target: journal_target,
            })?;
        }
        let mut cursor = prepared.descriptor;
        for block in prepared.log_blocks {
            precommit.try_push(StorageRequest::Write {
                target: journal_target,
                offset: self.offset_of(cursor, block_size)?,
                buffer: block,
            })?;
            cursor = self.next_logical(cursor)?;
        }
        if cursor != prepared.commit {
            return Err(Error::JournalCorrupt);
        }
        let commit_write = PlannedStorageWrite::new(
            journal_target,
            self.offset_of(cursor, block_size)?,
            prepared.commit_block,
        );

        let (clean_bytes, clean_journal) = self.prepare_clean(prepared.next_cursor)?;
        let clean_write = PlannedStorageWrite::new(
            journal_target,
            self.location.superblock_offset(block_size)?,
            clean_bytes,
        );

        let mut home_writes = Vec::new();
        home_writes
            .try_reserve_exact(journal_blocks.len())
            .map_err(|_| Error::OutOfMemory)?;
        // The log already owns its escaped payloads. Only a visible intermediate epoch
        // needs a second owner of each unescaped image alongside the home write.
        let overlay = match overlay_policy {
            JournalOverlayPolicy::Publish => {
                for metadata in &journal_blocks {
                    home_writes.try_push(StorageRequest::Write {
                        target: StorageTarget::Filesystem,
                        offset: block_size.offset_of(metadata.block())?,
                        buffer: memory::copied_slice(metadata.bytes())?,
                    })?;
                }
                journal_blocks
            }
            JournalOverlayPolicy::CheckpointOnly => {
                for metadata in journal_blocks {
                    home_writes.try_push(StorageRequest::Write {
                        target: StorageTarget::Filesystem,
                        offset: block_size.offset_of(metadata.block())?,
                        buffer: metadata.into_bytes(),
                    })?;
                }
                Vec::new()
            }
        };

        Ok(PreparedJournalCommit {
            precommit,
            commit_write,
            journal_target,
            overlay,
            checkpoint: PreparedJournalCheckpoint {
                home_writes,
                clean_write,
                clean_journal,
            },
        })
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
