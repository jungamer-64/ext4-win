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

    /// Prepares one transaction that leaves its homes to a later checkpoint.
    /// # Errors
    /// Returns an error when the tail is invalid, the transaction does not fit, serialization
    /// fails, or an owned write image cannot be allocated.
    pub(super) fn prepare_logged_commit(
        &self,
        images: &[impl Postimage],
        tail: ReplayTail,
    ) -> Result<PreparedJournalCommit> {
        let log = self.prepare_log_writes(images, tail)?;
        let base = self.try_clone()?;
        let superblock = match log.published_tail {
            Some((origin, raw)) => base.superblock.replayable(origin, raw),
            None => base.superblock,
        };
        Ok(PreparedJournalCommit {
            precommit: log.precommit,
            commit_write: log.commit_write,
            journal_target: self.location.storage_target(),
            logged: PreparedLoggedJournal(LoggedJournal {
                data: Self {
                    superblock,
                    cursor: log.next_cursor,
                    ..base
                },
                delta_blocks: 0,
            }),
        })
    }

    /// Prepares one transaction together with its own home checkpoint and journal retirement.
    /// # Errors
    /// Returns the errors of a logged commit, or a failure to prepare the home writes or the
    /// clean marker.
    pub(super) fn prepare_checkpointed_commit(
        &self,
        images: Vec<JournalBlock>,
        tail: ReplayTail,
    ) -> Result<PreparedCheckpointCommit> {
        let log = self.prepare_log_writes(&images, tail)?;
        let (clean_write, successor) = self.prepare_retirement(log.next_cursor)?;
        let size = self.geometry.block_size;
        let mut homes = Vec::new();
        homes
            .try_reserve_exact(images.len())
            .map_err(|_| Error::OutOfMemory)?;
        for image in images {
            homes.try_push(RangeWrite {
                offset: size.offset_of(image.block())?,
                bytes: image.into_bytes(),
            })?;
        }
        Ok(PreparedCheckpointCommit {
            precommit: log.precommit,
            commit_write: log.commit_write,
            home_writes: home_requests(size, homes)?,
            clean_write,
            successor,
        })
    }

    /// Prepares the clean marker write and the journal that it leaves behind.
    /// # Errors
    /// Returns encoding, location or allocation failures.
    pub(super) fn prepare_retirement(
        &self,
        cursor: JournalCursor,
    ) -> Result<(PlannedStorageWrite, PreparedCleanJournal)> {
        let (bytes, successor) = self.prepare_clean(cursor)?;
        let write = PlannedStorageWrite::new(
            self.location.storage_target(),
            self.location.superblock_offset(self.geometry.block_size)?,
            bytes,
        );
        Ok((write, successor))
    }

    /// Full transactions must use the same physical blocks with and without
    /// the reserved suffix. A wrap at the reservation would have two meanings.
    /// # Errors
    /// Rejects invalid credits or an insufficient contiguous span.
    fn transaction_origin(&self, tail: ReplayTail, count: usize) -> Result<JournalCursor> {
        let ring = self.geometry.ring;
        let mut origin = self.cursor;
        if self.geometry.fast_commits()?.is_none() {
            return Ok(origin);
        }
        let total = self.journal_credits(count, self.geometry.block_size)?.total;
        match tail {
            ReplayTail::Advance => {
                if total > ring.maxlen.saturating_sub(origin.head) {
                    origin.head = ring.first;
                }
            }
            ReplayTail::Replace { start } => origin.head = start,
            ReplayTail::Convert => {
                origin.head = ring.first;
                // An exact-fit conversion uses the guard for its commit block.
                // The old scan must not recognize that block's sequence.
                if total == ring.usable_blocks()? {
                    origin.sequence = origin.sequence.next();
                }
            }
            ReplayTail::Keep => return Err(Error::JournalCorrupt),
        }
        if origin.head < ring.first || total > ring.maxlen.saturating_sub(origin.head) {
            return Err(Error::JournalCorrupt);
        }
        Ok(origin)
    }

    /// The recovered prefix is at home. First detach it at the scan boundary,
    /// then give the delta TID an empty ordinary log at the end of the ring.
    /// This frees a contiguous span even when the previous prefix wrapped.
    /// # Errors
    /// Rejects malformed geometry and failures building the ordered writes.
    fn isolate_recovery_deltas(&self, requests: &mut Vec<StorageRequest>) -> Result<()> {
        let size = self.geometry.block_size;
        let target = self.location.storage_target();
        let guard = self
            .geometry
            .ring
            .maxlen
            .checked_sub(1)
            .ok_or(Error::JournalCorrupt)?;
        let relocate = |requests: &mut Vec<StorageRequest>, start| -> Result<()> {
            requests.try_push(StorageRequest::Write {
                target,
                offset: self.location.superblock_offset(size)?,
                buffer: self.superblock.encode_dirty(
                    size,
                    start,
                    self.cursor.sequence,
                    ReplayFormat::Deltas,
                )?,
            })?;
            requests.try_push(StorageRequest::Flush { target })
        };
        relocate(requests, self.cursor.head)?;
        requests.try_push(StorageRequest::Write {
            target,
            offset: self.offset_of(guard, size)?,
            buffer: memory::repeated_vec(
                0,
                usize::try_from(size.bytes()).map_err(|_| Error::ArithmeticOverflow)?,
            )?,
        })?;
        requests.try_push(StorageRequest::Flush { target })?;
        if self.cursor.head != guard {
            relocate(requests, guard)?;
        }
        Ok(())
    }

    /// A replacement is invisible until a single sector publishes its origin
    /// and removes the delta replay obligation. Publishing its commit in the
    /// live interval could expose a stale HEAD to an independent replayer.
    /// # Errors
    /// Returns invalid tail geometry, insufficient space, serialization or allocation failures.
    fn prepare_log_writes(
        &self,
        images: &[impl Postimage],
        tail: ReplayTail,
    ) -> Result<PreparedLogWrites> {
        let block_size = self.geometry.block_size;
        let origin = self.transaction_origin(tail, images.len())?;
        let prepared = self.prepare_transaction(origin, images)?;
        let journal_target = self.location.storage_target();
        let mut precommit = Vec::new();
        let switching = matches!(tail, ReplayTail::Replace { .. } | ReplayTail::Convert);
        if tail == ReplayTail::Convert {
            self.isolate_recovery_deltas(&mut precommit)?;
        }
        let published_tail = if tail == ReplayTail::Keep {
            None
        } else {
            let dirty = self.superblock.encode_dirty(
                block_size,
                prepared.descriptor,
                prepared.sequence,
                ReplayFormat::Full,
            )?;
            if !switching {
                precommit.try_push(StorageRequest::Write {
                    target: journal_target,
                    offset: self.location.superblock_offset(block_size)?,
                    buffer: memory::copied_slice(&dirty)?,
                })?;
                if origin.head != self.cursor.head || self.overwrites_replay_interval(&prepared)? {
                    precommit.try_push(StorageRequest::Flush {
                        target: journal_target,
                    })?;
                }
            }
            Some((origin, dirty))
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
        let record = PlannedStorageWrite::new(
            journal_target,
            self.offset_of(cursor, block_size)?,
            prepared.commit_block,
        );
        let commit_write = if switching {
            precommit.try_push(record.into_request())?;
            let (_, dirty) = published_tail.as_ref().ok_or(Error::JournalCorrupt)?;
            PlannedStorageWrite::new(
                journal_target,
                self.location.superblock_offset(block_size)?,
                memory::copied_slice(dirty)?,
            )
        } else {
            record
        };
        Ok(PreparedLogWrites {
            precommit,
            commit_write,
            next_cursor: prepared.next_cursor,
            published_tail,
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
        origin: JournalCursor,
        journal_blocks: &[impl Postimage],
    ) -> Result<PreparedJournalTransaction> {
        let block_size = self.geometry.block_size;
        let credits = self.journal_credits(journal_blocks.len(), block_size)?;
        let block_bytes =
            usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        for metadata in journal_blocks {
            if metadata.bytes().len() != block_bytes {
                return Err(Error::InvalidWriteRange);
            }
            self.validate_replay_target(metadata.block())?;
        }
        require_distinct_homes(journal_blocks)?;
        let sequence = origin.sequence;
        let descriptor = origin.head;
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
        if block_size != self.geometry.block_size {
            return Err(Error::InvalidWriteRange);
        }
        self.capacity()?.credits(payloads)
    }

    /// Transaction capacity of this log, which no commit or checkpoint changes.
    /// # Errors
    /// Returns invalid descriptor or ring geometry.
    pub(super) fn capacity(&self) -> Result<JournalCapacity> {
        /// Bounds the memory and the commit latency of one transaction on a large journal.
        const SHARED_IMAGE_BYTES: u32 = 4 * 1024 * 1024;
        let usable_blocks = self.usable_log_blocks()?;
        let by_size = SHARED_IMAGE_BYTES
            .checked_div(self.geometry.block_size.bytes())
            .ok_or(Error::InvalidSuperblock)?;
        // A quarter of the ring leaves room to log the next transactions while older ones still
        // await their checkpoint.
        let by_ring = usable_blocks >> 2;
        Ok(JournalCapacity {
            descriptor_tags: self.descriptor_tag_capacity()?,
            usable_blocks,
            delta_bytes: match self.geometry.fast_commits()? {
                Some(area) => usize::try_from(
                    area.end
                        .saturating_sub(area.first)
                        .saturating_mul(self.geometry.block_size.bytes()),
                )
                .map_err(|_| Error::ArithmeticOverflow)?,
                None => 0,
            },
            shared_images: usize::try_from(by_size.min(by_ring))
                .map_err(|_| Error::ArithmeticOverflow)?,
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

/// Log writes of one transaction and the replay state that they establish.
struct PreparedLogWrites {
    /// Tail publication and payloads, with any required intervening barrier.
    precommit: Vec<StorageRequest>,
    /// Commit record written after the payload barrier.
    commit_write: PlannedStorageWrite,
    /// Append position after the commit record.
    next_cursor: JournalCursor,
    /// Superblock image of a tail moved by this transaction.
    published_tail: Option<(JournalCursor, Vec<u8>)>,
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

impl JournalCapacity {
    /// Computes the descriptors and ring blocks of one transaction.
    /// # Errors
    /// Rejects an empty transaction, one that exceeds the ring, or a descriptor without room for
    /// a tag.
    pub(super) fn credits(self, payloads: usize) -> Result<JournalCredits> {
        if payloads == 0 {
            return Err(Error::InvalidWriteRange);
        }
        if self.descriptor_tags == 0 {
            return Err(Error::TransactionTooLarge);
        }
        let descriptors = payloads.div_ceil(self.descriptor_tags);
        let total = descriptors
            .checked_add(payloads)
            .and_then(|blocks| blocks.checked_add(1))
            .ok_or(Error::ArithmeticOverflow)?;
        let total = u32::try_from(total).map_err(|_| Error::TransactionTooLarge)?;
        if total > self.usable_blocks {
            return Err(Error::TransactionTooLarge);
        }
        Ok(JournalCredits {
            descriptors,
            payloads,
            total,
        })
    }

    /// Checks that one transaction can log this many images.
    /// # Errors
    /// Rejects an empty transaction and one that exceeds the ring.
    pub(crate) fn require_transaction(self, payloads: usize) -> Result<()> {
        self.credits(payloads).map(|_| ())
    }

    /// Upper bound before TLV alignment, framing and already occupied blocks.
    pub(crate) const fn delta_bytes(self) -> usize {
        self.delta_bytes
    }

    /// Images that one transaction may gather from several mutations.
    pub(crate) const fn shared_transaction_images(self) -> usize {
        self.shared_images
    }

    /// Checks that the ring can hold the metadata payloads, their descriptors and a commit
    /// block before any persistent effects begin.
    ///
    /// # Errors
    /// Maps `TransactionTooLarge` to `UnsupportedJournal` for admission; other credit
    /// calculation failures propagate unchanged.
    pub(crate) fn require_metadata(self, payloads: usize) -> Result<()> {
        match self.credits(payloads) {
            Ok(_) => Ok(()),
            Err(Error::TransactionTooLarge) => Err(Error::UnsupportedJournal),
            Err(error) => Err(error),
        }
    }
}

impl LoggedJournal {
    /// Bounds the recovery work after a crash, including descriptors and commit records.
    const REPLAY_BYTES: u32 = 16 * 1024 * 1024;

    /// Prepares the next transaction behind the current replay origin. `None` asks for a
    /// checkpoint first: the log has no space left, or its format permits a single transaction.
    /// # Errors
    /// Returns invalid geometry, serialization or allocation failures.
    pub(crate) fn extend(
        &self,
        images: &[impl Postimage],
    ) -> Result<Option<PreparedJournalCommit>> {
        let data = &self.data;
        // An external log is retired after each checkpoint, and a reserved fast-commit area
        // keeps the replay interval at one full transaction.
        if data.location.storage_target() != StorageTarget::Filesystem
            || data.geometry.fast_commits()?.is_some()
            || data
                .journal_credits(images.len(), data.geometry.block_size)?
                .total
                > self.remaining_blocks()?
        {
            return Ok(None);
        }
        data.prepare_logged_commit(images, ReplayTail::Keep)
            .map(Some)
    }

    /// A delta must be replaced by a full record before any home can be overwritten.
    pub(crate) const fn has_deltas(&self) -> bool {
        self.delta_blocks != 0
    }

    /// Every delta suffix reserves room for a full replacement behind its durable base.
    /// # Errors
    /// Rejects a malformed ring or descriptor geometry.
    pub(crate) fn fits_replacement(&self, count: usize) -> Result<bool> {
        Ok(self.replacement_start(count)?.is_some())
    }

    /// Keep the first unused block intact so the old scan stops before all
    /// replacement writes, including the commit record, in any persistence order.
    /// # Errors
    /// Rejects invalid ring coordinates or an unrepresentable credit count.
    fn replacement_start(&self, count: usize) -> Result<Option<u32>> {
        let data = &self.data;
        let total = match data.journal_credits(count, data.geometry.block_size) {
            Ok(credits) => credits.total,
            Err(Error::TransactionTooLarge) => return Ok(None),
            Err(error) => return Err(error),
        };
        if total > self.remaining_blocks()? {
            return Ok(None);
        }
        let ring = data.geometry.ring;
        let next = data.next_logical(data.cursor.head)?;
        let tail = data.superblock.start();
        let limit = if next < tail { tail } else { ring.maxlen };
        if total <= limit.saturating_sub(next) {
            Ok(Some(next))
        } else if next > tail && total <= tail.saturating_sub(ring.first) {
            Ok(Some(ring.first))
        } else {
            Ok(None)
        }
    }

    /// Commits all postimages protected by the current delta TID, leaving its base
    /// reachable until this new ordinary commit record is durable.
    /// # Errors
    /// Rejects a lost reservation or a failed serialization before any I/O.
    pub(crate) fn replace_deltas(
        &self,
        images: &[impl Postimage],
    ) -> Result<PreparedJournalCommit> {
        if !self.has_deltas() {
            return Err(Error::JournalCorrupt);
        }
        self.data.prepare_logged_commit(
            images,
            ReplayTail::Replace {
                start: self
                    .replacement_start(images.len())?
                    .ok_or(Error::JournalCorrupt)?,
            },
        )
    }

    /// Only the live ring interval counts toward replay. An append must leave one unused block
    /// after its commit record, so that recovery can observe the end of the log.
    /// # Errors
    /// Rejects inconsistent cursor geometry or an invalid block width.
    fn remaining_blocks(&self) -> Result<u32> {
        let data = &self.data;
        let free = data.free_before_tail(data.cursor.head)?;
        let used = data
            .usable_log_blocks()?
            .checked_sub(free)
            .ok_or(Error::JournalCorrupt)?;
        let limit = Self::REPLAY_BYTES
            .checked_div(data.geometry.block_size.bytes())
            .ok_or(Error::InvalidSuperblock)?;
        Ok(free.saturating_sub(1).min(limit.saturating_sub(used)))
    }

    /// Prepares the home writes of every logged image and the following tail disposition.
    /// # Errors
    /// Returns coordinate, encoding or allocation failures before the first write.
    pub(crate) fn prepare_checkpoint<'image, Image: Postimage + 'image>(
        &self,
        images: impl Iterator<Item = &'image Image>,
    ) -> Result<PreparedJournalCheckpoint> {
        if self.has_deltas() {
            return Err(Error::JournalCorrupt);
        }
        let retirement = if self.data.location.storage_target() == StorageTarget::Filesystem {
            JournalRetirement::Retain(PreparedReplayableJournal(self.data.try_clone()?))
        } else {
            let (write, successor) = self.data.prepare_retirement(self.data.cursor)?;
            JournalRetirement::Clear { write, successor }
        };
        Ok(PreparedJournalCheckpoint {
            home_writes: self.home_writes(images)?,
            retirement,
        })
    }

    /// Builds filesystem transfers without advancing the replay origin.
    /// # Errors
    /// Rejects unaddressable home blocks or insufficient space for the coalesced buffers.
    pub(super) fn home_writes<'image, Image: Postimage + 'image>(
        &self,
        images: impl Iterator<Item = &'image Image>,
    ) -> Result<Vec<StorageRequest>> {
        let size = self.data.geometry.block_size;
        let mut homes = Vec::new();
        for image in images {
            homes.try_push(RangeWrite {
                offset: size.offset_of(image.block())?,
                bytes: memory::copied_slice(image.bytes())?,
            })?;
        }
        home_requests(size, homes)
    }
}

/// Orders and joins home writes. The durable log covers every partial checkpoint, so only the
/// following flush constrains their order.
/// # Errors
/// Returns ordering, coordinate or allocation failures.
fn home_requests(block_size: BlockSize, mut homes: Vec<RangeWrite>) -> Result<Vec<StorageRequest>> {
    crate::order::heap_sort_by(&mut homes, |left, right| left.offset.cmp(&right.offset))?;
    let mut requests = Vec::new();
    append_write_runs(&mut requests, StorageTarget::Filesystem, block_size, homes)?;
    Ok(requests)
}

/// Rejects two images for one home. Images already in address order need no scratch list.
/// # Errors
/// Returns corruption for a repeated destination or allocation failure.
fn require_distinct_homes(images: &[impl Postimage]) -> Result<()> {
    if images.is_sorted_by(|left, right| left.block() < right.block()) {
        return Ok(());
    }
    let mut blocks = Vec::new();
    blocks
        .try_reserve_exact(images.len())
        .map_err(|_| Error::OutOfMemory)?;
    for image in images {
        blocks.try_push(image.block())?;
    }
    crate::order::heap_sort_by(&mut blocks, Ord::cmp)?;
    if !blocks.is_sorted_by(|left, right| left < right) {
        return Err(Error::JournalCorrupt);
    }
    Ok(())
}
