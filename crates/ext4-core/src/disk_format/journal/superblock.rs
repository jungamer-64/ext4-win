//! JBD2 superblock wire fields and authenticated transitions of the on-disk cursor.

use super::*;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// JBD2 superblock generation controlling clean-head representation.
pub(super) enum JournalSuperblockVersion {
    /// Legacy superblock with an implicit clean head at `s_first`.
    V1,
    /// Current superblock with explicit `s_head` and feature fields.
    V2,
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Parsed JBD2 superblock with raw bytes retained for state updates.
pub(crate) struct JournalSuperblock {
    /// Raw superblock image used as the base for clean/dirty rewrites.
    pub(super) raw: Vec<u8>,
    /// On-disk JBD2 superblock generation.
    pub(super) version: JournalSuperblockVersion,
    /// Journal block size recorded by `s_blocksize`.
    pub(super) block_size: u32,
    /// Total logical blocks recorded by `s_maxlen`.
    pub(super) maxlen: u32,
    /// First usable logical block recorded by `s_first`.
    pub(super) first: u32,
    /// Dirty logs retain the first replay TID; clean logs retain the last checkpointed TID.
    pub(super) sequence: JournalSequence,
    /// First pending transaction block recorded by `s_start`.
    pub(super) start: u32,
    /// Error code of an aborted journal, kept until the filesystem records the error itself.
    pub(super) errno: u32,
    /// JBD2 compatible feature bits.
    pub(super) compat: u32,
    /// JBD2 incompatible feature bits.
    pub(super) incompat: u32,
    /// JBD2 read-only compatible feature bits.
    pub(super) ro_compat: u32,
    /// Filesystem UUID copied into journal checksum inputs.
    pub(super) uuid: [u8; 16],
    /// JBD2 checksum type byte from the superblock.
    pub(super) checksum_type: u8,
    /// Reserved delta-area block count; zero selects the format default when enabled.
    pub(super) fast_commit_blocks: u32,
    /// Clean-log head recorded by v2 superblocks.
    pub(super) head: u32,
    /// Number of filesystems attached to an external journal.
    pub(super) nr_users: u32,
    /// First external-journal user UUID.
    pub(super) first_user: [u8; 16],
}

impl JournalSuperblock {
    /// Copies this parsed superblock without infallible allocation.
    /// # Errors
    ///
    /// Returns an error when copying the raw superblock image cannot allocate.
    pub(super) fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            raw: memory::copied_slice(&self.raw)?,
            ..*self
        })
    }

    /// Parses and verifies a JBD2 superblock image.
    /// # Errors
    ///
    /// Rejects a truncated or unsupported header, missing fields or an invalid required
    /// checksum. Keeping a copy of the borrowed image can fail allocation.
    #[cfg(test)]
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        Self::parse_with_raw(bytes, memory::copied_slice)
    }

    /// Validates an owned JBD2 superblock and retains its original buffer on success.
    /// # Errors
    ///
    /// Rejects the same malformed fields and checksum mismatches as `parse`, without a
    /// separate allocation for the retained raw bytes.
    pub(super) fn parse_owned(raw: Vec<u8>) -> Result<Self> {
        let mut parsed = Self::parse_with_raw(&raw, |_| Ok(Vec::new()))?;
        parsed.raw = raw;
        Ok(parsed)
    }

    /// Keeps the borrowed parser's original retention point while checking fields and CRC.
    /// Only the owning entry point may defer retention until the validation borrow ends.
    /// # Errors
    ///
    /// Propagates layout, retention, and checksum errors in decode order.
    fn parse_with_raw(
        bytes: &[u8],
        retain_raw: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        if bytes.len() < JOURNAL_SUPERBLOCK_BYTES {
            return Err(Error::TruncatedStructure);
        }
        let header = Jbd2Header::parse(bytes)?;
        let version = match header.block_type() {
            JBD2_SUPERBLOCK_V1 => JournalSuperblockVersion::V1,
            JBD2_SUPERBLOCK_V2 => JournalSuperblockVersion::V2,
            _ => return Err(Error::UnsupportedJournal),
        };
        let mut uuid = [0_u8; 16];
        memory::copy_exact(
            &mut uuid,
            bytes.get(0x30..0x40).ok_or(Error::TruncatedStructure)?,
        )?;
        let mut first_user = [0_u8; 16];
        memory::copy_exact(
            &mut first_user,
            bytes.get(0x100..0x110).ok_or(Error::TruncatedStructure)?,
        )?;
        let superblock = Self {
            raw: retain_raw(bytes)?,
            version,
            block_size: be_u32(bytes, disk_offset(0x0C))?,
            maxlen: be_u32(bytes, disk_offset(0x10))?,
            first: be_u32(bytes, disk_offset(0x14))?,
            sequence: JournalSequence::new(be_u32(bytes, disk_offset(0x18))?),
            start: be_u32(bytes, disk_offset(0x1C))?,
            errno: be_u32(bytes, disk_offset(0x20))?,
            compat: be_u32(bytes, disk_offset(0x24))?,
            incompat: be_u32(bytes, disk_offset(0x28))?,
            ro_compat: be_u32(bytes, disk_offset(0x2C))?,
            uuid,
            checksum_type: *bytes.get(0x50).ok_or(Error::TruncatedStructure)?,
            fast_commit_blocks: be_u32(bytes, disk_offset(0x54))?,
            head: be_u32(bytes, disk_offset(0x58))?,
            nr_users: be_u32(bytes, disk_offset(0x40))?,
            first_user,
        };
        if superblock.has_superblock_checksum() {
            verify_journal_superblock_checksum(bytes)?;
        }
        Ok(superblock)
    }

    /// Copies the retained block and updates sequence, start and the version-two head field.
    /// # Errors
    ///
    /// Requires a representable width matching the retained image. Copying the block, writing
    /// the selected fields or refreshing a required checksum can fail.
    fn encode_with_state(
        &self,
        block_size: BlockSize,
        sequence: JournalSequence,
        start: u32,
        head: u32,
        format: ReplayFormat,
    ) -> Result<Vec<u8>> {
        let block_len =
            usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        if self.raw.len() != block_len {
            return Err(Error::JournalCorrupt);
        }
        let mut block = memory::copied_slice(&self.raw)?;
        put_be_u32(&mut block, disk_offset(0x18), sequence.get())?;
        put_be_u32(&mut block, disk_offset(0x1C), start)?;
        if self.version == JournalSuperblockVersion::V2 {
            let incompat = match format {
                ReplayFormat::Full => self.incompat & !JBD2_FEATURE_INCOMPAT_FAST_COMMIT,
                ReplayFormat::Deltas => self.incompat,
            };
            put_be_u32(&mut block, disk_offset(0x28), incompat)?;
            put_be_u32(&mut block, disk_offset(0x58), head)?;
        }
        if self.has_superblock_checksum() {
            refresh_journal_superblock_checksum(&mut block)?;
        }
        Ok(block)
    }

    /// Marks the log clean with start zero and the previous sequence. Version two also
    /// records the cursor head.
    /// # Errors
    ///
    /// Propagates retained-block size, allocation, field encoding and checksum errors from
    /// `encode_with_state`.
    pub(super) fn encode_clean(
        &self,
        block_size: BlockSize,
        cursor: JournalCursor,
    ) -> Result<Vec<u8>> {
        self.encode_with_state(
            block_size,
            cursor.sequence.previous(),
            0,
            cursor.head,
            ReplayFormat::Full,
        )
    }

    /// Marks the log dirty with the transaction sequence and descriptor start, also using
    /// the start as the version-two head.
    /// # Errors
    ///
    /// Propagates retained-block size, allocation, field encoding and checksum errors from
    /// `encode_with_state`.
    pub(super) fn encode_dirty(
        &self,
        block_size: BlockSize,
        start: u32,
        sequence: JournalSequence,
        format: ReplayFormat,
    ) -> Result<Vec<u8>> {
        self.encode_with_state(block_size, sequence, start, start, format)
    }

    /// Drops the recorded error from the base of later images, which refresh the checksum.
    /// # Errors
    /// Returns a truncated retained block.
    pub(super) fn clear_error(&mut self) -> Result<()> {
        put_be_u32(&mut self.raw, disk_offset(0x20), 0)?;
        self.errno = 0;
        Ok(())
    }

    /// Keeps the exact tail still discoverable by recovery while the in-memory
    /// append cursor has already advanced to the following transaction.
    pub(super) fn replayable(&self, tail: JournalCursor, raw: Vec<u8>) -> Self {
        Self {
            raw,
            sequence: tail.sequence,
            start: tail.head,
            head: tail.head,
            ..*self
        }
    }

    /// Retains the prepared clean image without copying the superseded raw block.
    pub(super) fn clean_successor(&self, cursor: JournalCursor, raw: Vec<u8>) -> Self {
        Self {
            raw,
            sequence: cursor.sequence.previous(),
            start: 0,
            head: cursor.head,
            ..*self
        }
    }

    /// Returns the total logical block count recorded by the superblock.
    pub(crate) const fn maxlen(&self) -> u32 {
        self.maxlen
    }

    /// Returns the first usable logical journal block.
    pub(crate) const fn first(&self) -> u32 {
        self.first
    }

    /// Returns the first pending transaction block, or zero when clean.
    pub(crate) const fn start(&self) -> u32 {
        self.start
    }

    /// Returns the UUID used by JBD2 checksum calculations.
    pub(crate) const fn uuid(&self) -> &[u8; 16] {
        &self.uuid
    }

    /// Checksum presence belongs to the wire profile, including when its stored CRC is zero.
    fn has_superblock_checksum(&self) -> bool {
        self.version == JournalSuperblockVersion::V2
            && self.incompat & (JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3) != 0
    }
}

/// Verifies the checksum stored in a journal superblock.
/// # Errors
///
/// Returns an error when the checksum field is truncated or the computed checksum differs from the
/// stored value.
pub(super) fn verify_journal_superblock_checksum(block: &[u8]) -> Result<()> {
    let expected = be_u32(block, disk_offset(0xFC))?;
    let actual = journal_superblock_checksum(block)?;
    if expected == actual {
        Ok(())
    } else {
        Err(Error::ChecksumMismatch)
    }
}

/// Recomputes and writes the journal superblock checksum.
/// # Errors
///
/// Returns an error when the journal superblock checksum field cannot be zeroed or rewritten.
pub(super) fn refresh_journal_superblock_checksum(block: &mut [u8]) -> Result<()> {
    put_be_u32(block, disk_offset(0xFC), 0)?;
    let checksum = journal_superblock_checksum(block)?;
    put_be_u32(block, disk_offset(0xFC), checksum)
}

/// Computes a journal superblock checksum with its checksum field zeroed.
/// # Errors
///
/// Returns an error when the superblock body or checksum field is truncated.
fn journal_superblock_checksum(block: &[u8]) -> Result<u32> {
    let checked = block
        .get(..JOURNAL_SUPERBLOCK_BYTES)
        .ok_or(Error::TruncatedStructure)?;
    let prefix = checked.get(..0xFC).ok_or(Error::TruncatedStructure)?;
    let suffix = checked.get(0x100..).ok_or(Error::TruncatedStructure)?;
    let seed = crc32c(u32::MAX, prefix);
    let seed = crc32c(seed, &[0_u8; 4]);
    Ok(crc32c(seed, suffix))
}

#[cfg(test)]
mod owned_image_tests {
    use super::*;

    /// Checks that the owned parser keeps its input buffer and that rewriting the journal
    /// header preserves the bytes beyond it.
    ///
    /// # Errors
    /// Propagates fixture range, parse, allocation or encoding failures.
    ///
    /// # Panics
    /// Fails if the parsers disagree, the buffer moves, the block tail changes or the new
    /// sequence does not round-trip.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "assertions check buffer identity and re-encoding; parsing and allocation errors propagate"
    )]
    fn owned_journal_superblock_retains_the_full_validated_block() -> Result<()> {
        let v2 = include_bytes!(
            "../../../../../tools/xtask/fixtures/journal/external-1k-v2-32.journal.img"
        );
        let v3 = include_bytes!(
            "../../../../../tools/xtask/fixtures/journal/external-4k-v3-64.journal.img"
        );
        for (image, range, block_log) in [(&v2[..], 2048..3072, 0), (&v3[..], 4096..8192, 2)] {
            let source = image.get(range).ok_or(Error::TruncatedStructure)?;
            let borrowed = JournalSuperblock::parse(source)?;
            let raw = memory::copied_slice(source)?;
            let pointer = raw.as_ptr();
            let owned = JournalSuperblock::parse_owned(raw)?;
            assert_eq!(owned.raw.as_ptr(), pointer);
            assert_eq!(owned, borrowed);
            let block_size = BlockSize::from_superblock_log(block_log)?;
            let sequence = JournalSequence::new(100);
            let rewritten = owned.encode_with_state(
                block_size,
                sequence,
                0,
                owned.first,
                ReplayFormat::Full,
            )?;
            assert_eq!(
                rewritten.get(JOURNAL_SUPERBLOCK_BYTES..),
                source.get(JOURNAL_SUPERBLOCK_BYTES..)
            );
            assert_eq!(JournalSuperblock::parse(&rewritten)?.sequence, sequence);
        }
        Ok(())
    }
}
