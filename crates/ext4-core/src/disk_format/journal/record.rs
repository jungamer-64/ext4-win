//! Descriptor, revoke and commit record encoding and checksum validation.

use super::*;

#[cfg(test)]
mod tests;

impl JournalData {
    /// Visits and counts fully validated descriptor tags without retaining a descriptor-owned vector.
    /// # Errors
    ///
    /// Returns an error for checksum, UUID, flag, layout, or visitor rejection.
    pub(super) fn for_each_descriptor_tag(
        &self,
        block: &[u8],
        mut visit: impl FnMut(JournalTag) -> Result<()>,
    ) -> Result<usize> {
        self.verify_block_tail_checksum(block)?;
        let mut offset = JOURNAL_HEADER_BYTES;
        let limit = self.descriptor_payload_limit(block.len())?;
        let mut count = 0_usize;
        loop {
            let Some((tag, next_offset)) = self.parse_tag(block, offset, limit, count == 0)? else {
                return Err(Error::JournalCorrupt);
            };
            visit(tag)?;
            count = count.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
            offset = next_offset;
            if tag.flags & JBD2_TAG_FLAG_LAST_TAG != 0 {
                return Ok(count);
            }
        }
    }

    /// Parses one descriptor tag and returns the next tag offset, or `None` when no complete fixed
    /// tag fits before `limit`.
    ///
    /// Only `LAST_TAG` and the payload limit end a tag stream. An all-zero tag is a valid record:
    /// JBD2 leaves the checksum field zero without checksum features, so a first tag for
    /// filesystem block 0, which holds the primary superblock at block sizes above 1024 bytes,
    /// carries zero address, flags and checksum.
    /// # Errors
    ///
    /// Returns an error when tag fields exceed the descriptor payload, tag flags are unsupported, or
    /// an embedded UUID does not match the journal superblock.
    pub(super) fn parse_tag(
        &self,
        block: &[u8],
        offset: usize,
        limit: usize,
        first_tag: bool,
    ) -> Result<Option<(JournalTag, usize)>> {
        if self.profile.has_csum_v3() {
            let base_size = 16_usize;
            if offset
                .checked_add(base_size)
                .ok_or(Error::ArithmeticOverflow)?
                > limit
            {
                return Ok(None);
            }
            let block_low = u64::from(be_u32(block, disk_offset(offset))?);
            let flags = be_u32(block, disk_offset(offset).checked_add_bytes(4)?)?;
            let block_high = u64::from(be_u32(block, disk_offset(offset).checked_add_bytes(8)?)?);
            let checksum = be_u32(block, disk_offset(offset).checked_add_bytes(12)?)?;
            validate_tag_flags(flags)?;
            if first_tag && flags & JBD2_TAG_FLAG_SAME_UUID != 0 {
                return Err(Error::JournalCorrupt);
            }
            if !self.profile.has_64bit() && block_high != 0 {
                return Err(Error::JournalCorrupt);
            }
            let uuid_size = if flags & JBD2_TAG_FLAG_SAME_UUID == 0 {
                16
            } else {
                0
            };
            let next = offset
                .checked_add(base_size)
                .and_then(|value| value.checked_add(uuid_size))
                .ok_or(Error::ArithmeticOverflow)?;
            if next > limit {
                return Err(Error::JournalCorrupt);
            }
            if uuid_size == 16 {
                let uuid = block
                    .get(
                        offset
                            .checked_add(base_size)
                            .ok_or(Error::ArithmeticOverflow)?..next,
                    )
                    .ok_or(Error::TruncatedStructure)?;
                if uuid != self.superblock.uuid() {
                    return Err(Error::JournalCorrupt);
                }
            }
            return Ok(Some((
                JournalTag {
                    block: BlockAddress::new((block_high << 32) | block_low),
                    flags,
                    checksum,
                },
                next,
            )));
        }

        let base_size = 8_usize;
        if offset
            .checked_add(base_size)
            .ok_or(Error::ArithmeticOverflow)?
            > limit
        {
            return Ok(None);
        }
        let block_low = u64::from(be_u32(block, disk_offset(offset))?);
        let checksum = u32::from(be_u16(block, disk_offset(offset).checked_add_bytes(4)?)?);
        let flags = u32::from(be_u16(block, disk_offset(offset).checked_add_bytes(6)?)?);
        validate_tag_flags(flags)?;
        if first_tag && flags & JBD2_TAG_FLAG_SAME_UUID != 0 {
            return Err(Error::JournalCorrupt);
        }
        let high_size = if self.profile.has_64bit() { 4 } else { 0 };
        let tag_size = self.descriptor_tag_size();
        let block_high = if high_size == 4 {
            u64::from(be_u32(block, disk_offset(offset).checked_add_bytes(8)?)?)
        } else {
            0
        };
        let uuid_size = if flags & JBD2_TAG_FLAG_SAME_UUID == 0 {
            16
        } else {
            0
        };
        let next = offset
            .checked_add(tag_size)
            .and_then(|value| value.checked_add(uuid_size))
            .ok_or(Error::ArithmeticOverflow)?;
        if next > limit {
            return Err(Error::JournalCorrupt);
        }
        if uuid_size == 16 {
            let uuid_start = offset
                .checked_add(tag_size)
                .ok_or(Error::ArithmeticOverflow)?;
            let uuid = block
                .get(uuid_start..next)
                .ok_or(Error::TruncatedStructure)?;
            if uuid != self.superblock.uuid() {
                return Err(Error::JournalCorrupt);
            }
        }
        Ok(Some((
            JournalTag {
                block: BlockAddress::new((block_high << 32) | block_low),
                flags,
                checksum,
            },
            next,
        )))
    }

    /// Counts revoke records during pass one while deferring its tail checksum to validation.
    /// # Errors
    ///
    /// Returns an error when the revoke header, used length, or entry alignment is invalid.
    pub(super) fn revoke_count_for_scan(&self, block: &[u8]) -> Result<usize> {
        let (mut offset, limit, entry_size) = self.revoke_layout(block)?;
        let mut count = 0_usize;
        while offset
            .checked_add(entry_size)
            .ok_or(Error::ArithmeticOverflow)?
            <= limit
        {
            count = count.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
            offset = offset
                .checked_add(entry_size)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        if offset == limit {
            Ok(count)
        } else {
            Err(Error::JournalCorrupt)
        }
    }

    /// Visits every validated revoke address without allocating an intermediate record vector.
    /// # Errors
    ///
    /// Returns an error for checksum, layout, address decoding, or visitor rejection.
    pub(super) fn for_each_revoke(
        &self,
        block: &[u8],
        mut visit: impl FnMut(BlockAddress) -> Result<()>,
    ) -> Result<()> {
        self.verify_block_tail_checksum(block)?;
        let (mut offset, limit, entry_size) = self.revoke_layout(block)?;
        while offset
            .checked_add(entry_size)
            .ok_or(Error::ArithmeticOverflow)?
            <= limit
        {
            let revoked = if entry_size == 8 {
                be_u64(block, disk_offset(offset))?
            } else {
                u64::from(be_u32(block, disk_offset(offset))?)
            };
            visit(BlockAddress::new(revoked))?;
            offset = offset
                .checked_add(entry_size)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        if offset == limit {
            Ok(())
        } else {
            Err(Error::JournalCorrupt)
        }
    }

    /// Returns the checked revoke entry range and width shared by all recovery passes.
    /// # Errors
    ///
    /// Returns an error when the used range does not fit the control block and optional tail.
    fn revoke_layout(&self, block: &[u8]) -> Result<(usize, usize, usize)> {
        let used = usize::try_from(be_u32(block, disk_offset(JOURNAL_HEADER_BYTES))?)
            .map_err(|_| Error::JournalCorrupt)?;
        let tail = if self.profile.has_metadata_checksums() {
            4
        } else {
            0
        };
        let maximum_used = block.len().checked_sub(tail).ok_or(Error::JournalCorrupt)?;
        if used < 16 || used > maximum_used {
            return Err(Error::JournalCorrupt);
        }
        Ok((16, used, if self.profile.has_64bit() { 8 } else { 4 }))
    }

    /// Validates a commit block for the expected transaction sequence.
    /// # Errors
    ///
    /// Returns an error when the block is not a commit block for `expected_sequence`, checksum
    /// metadata fields are invalid, or the commit checksum fails.
    pub(super) fn parse_commit_block(
        &self,
        block: &[u8],
        expected_sequence: JournalSequence,
    ) -> Result<()> {
        let header = Jbd2Header::parse(block)?;
        if header.block_type() != JBD2_COMMIT_BLOCK {
            return Err(Error::JournalCorrupt);
        }
        if header.sequence() != expected_sequence.get() {
            return Err(Error::JournalCorrupt);
        }
        if self.profile.has_metadata_checksums() {
            if *block.get(0x0C).ok_or(Error::TruncatedStructure)? != 0
                || *block.get(0x0D).ok_or(Error::TruncatedStructure)? != 0
                || *block.get(0x0E).ok_or(Error::TruncatedStructure)? != 0
                || *block.get(0x0F).ok_or(Error::TruncatedStructure)? != 0
            {
                return Err(Error::JournalCorrupt);
            }
            self.verify_commit_checksum(block)?;
        }
        Ok(())
    }

    /// Encodes descriptor tags for filesystem blocks in a new transaction.
    /// # Errors
    ///
    /// Returns an error when the block size cannot be allocated, a data block is missing, a tag does
    /// not fit, or the descriptor tail checksum cannot be written.
    pub(super) fn encode_descriptor_block(
        &self,
        sequence: JournalSequence,
        journal_blocks: &[JournalBlock],
        data_blocks: &[Vec<u8>],
        block_size: BlockSize,
    ) -> Result<Vec<u8>> {
        let mut block = memory::repeated_vec(
            0_u8,
            usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?,
        )?;
        Jbd2Header::descriptor(sequence.get()).encode(&mut block)?;
        let mut offset = JOURNAL_HEADER_BYTES;
        for (index, metadata) in journal_blocks.iter().enumerate() {
            let last =
                index.checked_add(1).ok_or(Error::ArithmeticOverflow)? == journal_blocks.len();
            let data = data_blocks.get(index).ok_or(Error::InvalidWriteRange)?;
            let flags = if index == 0 {
                0
            } else {
                JBD2_TAG_FLAG_SAME_UUID
            } | if last { JBD2_TAG_FLAG_LAST_TAG } else { 0 }
                | if starts_with_jbd2_magic(metadata.bytes()) {
                    JBD2_TAG_FLAG_ESCAPE
                } else {
                    0
                };
            offset = self.encode_tag(&mut block, offset, sequence, metadata, data, flags)?;
        }
        self.write_block_tail_checksum(&mut block)?;
        Ok(block)
    }

    /// Encodes one descriptor tag using the active JBD2 tag format.
    /// # Errors
    ///
    /// Returns an error when the tag would exceed the descriptor payload or its block address,
    /// checksum, or flags cannot be represented in the active tag format.
    fn encode_tag(
        &self,
        block: &mut [u8],
        offset: usize,
        sequence: JournalSequence,
        metadata: &JournalBlock,
        data: &[u8],
        flags: u32,
    ) -> Result<usize> {
        let checksum = self.tag_checksum(sequence, data)?;
        if !self.profile.has_64bit() && metadata.block().get() > u64::from(u32::MAX) {
            return Err(Error::TransactionTooLarge);
        }
        let uuid_size = if flags & JBD2_TAG_FLAG_SAME_UUID == 0 {
            16
        } else {
            0
        };
        if self.profile.has_csum_v3() {
            let next = offset
                .checked_add(16)
                .and_then(|value| value.checked_add(uuid_size))
                .ok_or(Error::ArithmeticOverflow)?;
            if next > self.descriptor_payload_limit(block.len())? {
                return Err(Error::TransactionTooLarge);
            }
            put_be_u32(
                block,
                disk_offset(offset),
                u32::try_from(metadata.block().get() & u64::from(u32::MAX))
                    .map_err(|_| Error::ArithmeticOverflow)?,
            )?;
            put_be_u32(block, disk_offset(offset).checked_add_bytes(4)?, flags)?;
            put_be_u32(
                block,
                disk_offset(offset).checked_add_bytes(8)?,
                u32::try_from(metadata.block().get() >> 32)
                    .map_err(|_| Error::ArithmeticOverflow)?,
            )?;
            put_be_u32(block, disk_offset(offset).checked_add_bytes(12)?, checksum)?;
            if uuid_size == 16 {
                memory::copy_exact(
                    block
                        .get_mut(offset.checked_add(16).ok_or(Error::ArithmeticOverflow)?..next)
                        .ok_or(Error::TruncatedStructure)?,
                    self.superblock.uuid(),
                )?;
            }
            return Ok(next);
        }

        let high_size = if self.profile.has_64bit() { 4 } else { 0 };
        let tag_size = self.descriptor_tag_size();
        let next = offset
            .checked_add(tag_size)
            .and_then(|value| value.checked_add(uuid_size))
            .ok_or(Error::ArithmeticOverflow)?;
        if next > self.descriptor_payload_limit(block.len())? {
            return Err(Error::TransactionTooLarge);
        }
        put_be_u32(
            block,
            disk_offset(offset),
            u32::try_from(metadata.block().get() & u64::from(u32::MAX))
                .map_err(|_| Error::ArithmeticOverflow)?,
        )?;
        put_be_u16(
            block,
            disk_offset(offset).checked_add_bytes(4)?,
            u16::try_from(checksum & u32::from(u16::MAX)).map_err(|_| Error::ArithmeticOverflow)?,
        )?;
        put_be_u16(
            block,
            disk_offset(offset).checked_add_bytes(6)?,
            u16::try_from(flags).map_err(|_| Error::ArithmeticOverflow)?,
        )?;
        if high_size == 4 {
            put_be_u32(
                block,
                disk_offset(offset).checked_add_bytes(8)?,
                u32::try_from(metadata.block().get() >> 32)
                    .map_err(|_| Error::ArithmeticOverflow)?,
            )?;
        }
        if uuid_size == 16 {
            let uuid_start = offset
                .checked_add(tag_size)
                .ok_or(Error::ArithmeticOverflow)?;
            memory::copy_exact(
                block
                    .get_mut(uuid_start..next)
                    .ok_or(Error::TruncatedStructure)?,
                self.superblock.uuid(),
            )?;
        }
        Ok(next)
    }

    /// Encodes the commit block that makes a transaction durable.
    /// # Errors
    ///
    /// Returns an error when the block size cannot be allocated, the header cannot be written, or
    /// commit checksum fields are outside the block.
    pub(super) fn encode_commit_block(
        &self,
        sequence: JournalSequence,
        block_size: BlockSize,
    ) -> Result<Vec<u8>> {
        let mut block = memory::repeated_vec(
            0_u8,
            usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?,
        )?;
        Jbd2Header::commit(sequence.get()).encode(&mut block)?;
        if self.profile.has_metadata_checksums() {
            let checksum =
                self.block_checksum_with_zeroed(&block, JOURNAL_COMMIT_CHECKSUM_OFFSET)?;
            put_be_u32(
                &mut block,
                disk_offset(JOURNAL_COMMIT_CHECKSUM_OFFSET),
                checksum,
            )?;
        }
        Ok(block)
    }

    /// Returns how many tags fit in one descriptor block.
    /// # Errors
    ///
    /// Returns an error when the journal block cannot hold the descriptor header, optional tail, and
    /// at least one tag.
    pub(super) fn descriptor_tag_capacity(&self) -> Result<usize> {
        let block_bytes = usize::try_from(self.geometry.block_size.bytes())
            .map_err(|_| Error::ArithmeticOverflow)?;
        let tail_bytes = if self.profile.has_metadata_checksums() {
            4
        } else {
            0
        };
        let usable = block_bytes
            .checked_sub(JOURNAL_HEADER_BYTES)
            .and_then(|value| value.checked_sub(tail_bytes))
            .ok_or(Error::TransactionTooLarge)?;
        let tag_size = self.descriptor_tag_size();
        let first_tag_size = tag_size.checked_add(16).ok_or(Error::ArithmeticOverflow)?;
        let remaining = usable
            .checked_sub(first_tag_size)
            .ok_or(Error::TransactionTooLarge)?;
        remaining
            .checked_div(tag_size)
            .ok_or(Error::TransactionTooLarge)?
            .checked_add(1)
            .ok_or(Error::ArithmeticOverflow)
    }

    /// Returns the serialized tag width for the active JBD2 feature set.
    pub(super) fn descriptor_tag_size(&self) -> usize {
        match (
            self.profile.has_csum_v3(),
            self.profile.has_64bit(),
            matches!(self.profile.checksum, JournalChecksumProfile::V2),
        ) {
            (true, _, _) => 16,
            (false, true, true) => 14,
            (false, true, false) => 12,
            (false, false, true) => 10,
            (false, false, false) => 8,
        }
    }

    /// Returns the descriptor payload limit before an optional checksum tail.
    /// # Errors
    ///
    /// Returns an error when metadata checksums are enabled but the block is smaller than its tail.
    fn descriptor_payload_limit(&self, block_len: usize) -> Result<usize> {
        if self.profile.has_metadata_checksums() {
            block_len.checked_sub(4).ok_or(Error::InvalidSuperblock)
        } else {
            Ok(block_len)
        }
    }

    /// Verifies a descriptor tag checksum against its data block.
    /// # Errors
    ///
    /// Returns an error when the computed data checksum does not match the tag checksum.
    pub(super) fn verify_tag_checksum(
        &self,
        sequence: JournalSequence,
        tag: &JournalTag,
        data: &[u8],
    ) -> Result<()> {
        if !self.profile.has_metadata_checksums() {
            return Ok(());
        }
        let actual = self.tag_checksum(sequence, data)?;
        let expected = if self.profile.has_csum_v3() {
            tag.checksum
        } else {
            tag.checksum & u32::from(u16::MAX)
        };
        let actual = if self.profile.has_csum_v3() {
            actual
        } else {
            actual & u32::from(u16::MAX)
        };
        if actual == expected {
            Ok(())
        } else {
            Err(Error::ChecksumMismatch)
        }
    }

    /// Computes the JBD2 checksum for one journal data block.
    /// # Errors
    ///
    /// Propagates errors from the checked big-endian write. Its four-byte buffer exactly
    /// fits the sequence at offset zero; the CRC updates are infallible.
    pub(super) fn tag_checksum(&self, sequence: JournalSequence, data: &[u8]) -> Result<u32> {
        let mut sequence_bytes = [0_u8; 4];
        put_be_u32(&mut sequence_bytes, disk_offset(0), sequence.get())?;
        let seed = ext4_crc32c(u32::MAX, self.superblock.uuid());
        let seed = ext4_crc32c(seed, &sequence_bytes);
        Ok(ext4_crc32c(seed, data))
    }

    /// Verifies the optional checksum stored at the end of a control block.
    /// # Errors
    ///
    /// Returns an error when the control block is too short for a tail checksum or the computed
    /// checksum differs from the stored value.
    pub(super) fn verify_block_tail_checksum(&self, block: &[u8]) -> Result<()> {
        if !self.profile.has_metadata_checksums() {
            return Ok(());
        }
        let offset = block.len().checked_sub(4).ok_or(Error::InvalidSuperblock)?;
        let expected = be_u32(block, disk_offset(offset))?;
        let actual = self.block_checksum_with_zeroed(block, offset)?;
        if actual == expected {
            Ok(())
        } else {
            Err(Error::ChecksumMismatch)
        }
    }

    /// Writes the optional checksum stored at the end of a control block.
    /// # Errors
    ///
    /// Returns an error when the control block is too short for a tail checksum or the checksum
    /// field cannot be written.
    pub(super) fn write_block_tail_checksum(&self, block: &mut [u8]) -> Result<()> {
        if !self.profile.has_metadata_checksums() {
            return Ok(());
        }
        let offset = block.len().checked_sub(4).ok_or(Error::InvalidSuperblock)?;
        let checksum = self.block_checksum_with_zeroed(block, offset)?;
        put_be_u32(block, disk_offset(offset), checksum)
    }

    /// Verifies the checksum field embedded in a complete or partially persisted commit block.
    /// # Errors
    ///
    /// Returns an error when the commit checksum field or complete header is truncated, or neither
    /// the observed block nor the authenticated header with zero-filled block padding matches.
    pub(super) fn verify_commit_checksum(&self, block: &[u8]) -> Result<()> {
        let expected = be_u32(block, disk_offset(JOURNAL_COMMIT_CHECKSUM_OFFSET))?;
        let complete = self.block_checksum_with_zeroed(block, JOURNAL_COMMIT_CHECKSUM_OFFSET)?;
        if expected == complete {
            return Ok(());
        }
        let zero_filled_tail = self.commit_checksum_with_zero_filled_tail(block)?;
        if expected == zero_filled_tail {
            Ok(())
        } else {
            Err(Error::ChecksumMismatch)
        }
    }

    /// Authenticates the persisted commit header while reconstructing unwritten padding as zeroes.
    ///
    /// A freshly encoded commit fills the block after its fixed header with zeroes. Storage may
    /// persist the sector containing that header while retaining stale later sectors. Computing
    /// the checksum over this reconstructed representation preserves that crash-recovery contract
    /// without allocating during the committed-prefix scan.
    /// # Errors
    ///
    /// Returns an error when the fixed commit header or checksum field is truncated.
    fn commit_checksum_with_zero_filled_tail(&self, block: &[u8]) -> Result<u32> {
        const ZERO_CHUNK: [u8; 64] = [0; 64];

        let header = block
            .get(..JOURNAL_COMMIT_HEADER_BYTES)
            .ok_or(Error::TruncatedStructure)?;
        let checksum_end = JOURNAL_COMMIT_CHECKSUM_OFFSET
            .checked_add(4)
            .ok_or(Error::ArithmeticOverflow)?;
        let prefix = header
            .get(..JOURNAL_COMMIT_CHECKSUM_OFFSET)
            .ok_or(Error::TruncatedStructure)?;
        let suffix = header
            .get(checksum_end..)
            .ok_or(Error::TruncatedStructure)?;
        let seed = ext4_crc32c(u32::MAX, self.superblock.uuid());
        let seed = ext4_crc32c(seed, prefix);
        let seed = ext4_crc32c(seed, &[0_u8; 4]);
        let mut seed = ext4_crc32c(seed, suffix);
        let mut remaining = block
            .len()
            .checked_sub(header.len())
            .ok_or(Error::TruncatedStructure)?;
        while remaining != 0 {
            let count = remaining.min(ZERO_CHUNK.len());
            let zeroes = ZERO_CHUNK.get(..count).ok_or(Error::TruncatedStructure)?;
            seed = ext4_crc32c(seed, zeroes);
            remaining = remaining
                .checked_sub(zeroes.len())
                .ok_or(Error::ArithmeticOverflow)?;
        }
        Ok(seed)
    }

    /// Computes a control-block checksum with its checksum field zeroed.
    /// # Errors
    ///
    /// Returns an error when the checksum field range overflows or is outside the control block.
    pub(super) fn block_checksum_with_zeroed(
        &self,
        block: &[u8],
        checksum_offset: usize,
    ) -> Result<u32> {
        let end = checksum_offset
            .checked_add(4)
            .ok_or(Error::ArithmeticOverflow)?;
        let prefix = block
            .get(..checksum_offset)
            .ok_or(Error::TruncatedStructure)?;
        let suffix = block.get(end..).ok_or(Error::TruncatedStructure)?;
        let seed = ext4_crc32c(u32::MAX, self.superblock.uuid());
        let seed = ext4_crc32c(seed, prefix);
        let seed = ext4_crc32c(seed, &[0_u8; 4]);
        Ok(ext4_crc32c(seed, suffix))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Common JBD2 control block header.
pub(crate) struct Jbd2Header {
    /// JBD2 control block type.
    block_type: u32,
    /// Transaction sequence associated with the control block.
    sequence: u32,
}

impl Jbd2Header {
    /// Parses the common JBD2 control block header.
    /// # Errors
    ///
    /// Returns an error when the header is truncated or the JBD2 magic does not match.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < JOURNAL_HEADER_BYTES {
            return Err(Error::TruncatedStructure);
        }
        if be_u32(bytes, disk_offset(0))? != JBD2_MAGIC {
            return Err(Error::JournalCorrupt);
        }
        Ok(Self {
            block_type: be_u32(bytes, disk_offset(4))?,
            sequence: be_u32(bytes, disk_offset(8))?,
        })
    }

    /// Builds a descriptor block header for a transaction sequence.
    pub(crate) fn descriptor(sequence: u32) -> Self {
        Self {
            block_type: JBD2_DESCRIPTOR_BLOCK,
            sequence,
        }
    }

    /// Builds a commit block header for a transaction sequence.
    pub(crate) fn commit(sequence: u32) -> Self {
        Self {
            block_type: JBD2_COMMIT_BLOCK,
            sequence,
        }
    }

    /// Writes the common JBD2 header fields into a block image.
    /// # Errors
    ///
    /// Returns an error when the destination block is too small for a JBD2 header.
    pub(crate) fn encode(self, bytes: &mut [u8]) -> Result<()> {
        if bytes.len() < JOURNAL_HEADER_BYTES {
            return Err(Error::TruncatedStructure);
        }
        put_be_u32(bytes, disk_offset(0), JBD2_MAGIC)?;
        put_be_u32(bytes, disk_offset(4), self.block_type)?;
        put_be_u32(bytes, disk_offset(8), self.sequence)
    }

    /// Returns the JBD2 control block type.
    pub(crate) const fn block_type(self) -> u32 {
        self.block_type
    }

    /// Returns the transaction sequence stored in the header.
    pub(crate) const fn sequence(self) -> u32 {
        self.sequence
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Descriptor tag for one following data block.
pub(super) struct JournalTag {
    /// Filesystem home block for the following payload.
    pub(super) block: BlockAddress,
    /// JBD2 tag flags controlling UUID, escape, delete, and tail semantics.
    pub(super) flags: u32,
    /// Stored data-block checksum.
    pub(super) checksum: u32,
}

/// Returns whether a payload must be escaped before journaling.
pub(super) fn starts_with_jbd2_magic(bytes: &[u8]) -> bool {
    bytes
        .get(0..4)
        .is_some_and(|prefix| prefix == JBD2_MAGIC.to_be_bytes())
}

/// Rejects descriptor tag flags this journal implementation cannot interpret.
/// # Errors
///
/// Returns an error when any tag flag outside the supported escape, same-UUID, deleted, and last-tag
/// set is present.
fn validate_tag_flags(flags: u32) -> Result<()> {
    const SUPPORTED_TAG_FLAGS: u32 = JBD2_TAG_FLAG_ESCAPE
        | JBD2_TAG_FLAG_SAME_UUID
        | JBD2_TAG_FLAG_DELETED
        | JBD2_TAG_FLAG_LAST_TAG;
    if flags & !SUPPORTED_TAG_FLAGS == 0 {
        Ok(())
    } else {
        Err(Error::UnsupportedJournal)
    }
}
