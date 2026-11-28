//! JBD2 image layout and normalization of independently generated debugfs records.

use super::*;

use super::image::{copy_exact_bytes, read_image_block, write_image_block};

#[cfg(test)]
mod tests;

/// One generated internal-journal interoperability profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct JournalInteropCase {
    /// Filesystem and journal block size.
    pub(super) block_size: u32,
    /// Debugfs JBD2 checksum version.
    pub(super) checksum_version: u8,
    /// Whether ext4 and JBD2 carry 64-bit block addresses.
    pub(super) block_numbers_64bit: bool,
    /// Whether the JBD2 profile admits revoke control blocks.
    pub(super) revokes: bool,
}

/// Physical placement used while canonicalizing debugfs-produced JBD2 descriptors.
#[derive(Clone, Copy, Debug)]
pub(super) enum JournalImageLayout<'a> {
    /// Logical journal blocks are mapped through the internal journal inode.
    Internal(&'a [u64]),
    /// Dedicated journal blocks use their logical block number as the device block number.
    ExternalIdentity {
        /// Number of complete blocks in the dedicated journal device.
        capacity_blocks: u32,
        /// Device block containing the JBD2 superblock after the ext-family device header.
        superblock_block: u32,
    },
}

impl JournalImageLayout<'_> {
    /// Returns the device block containing the JBD2 superblock.
    ///
    /// # Errors
    ///
    /// Returns an error when an internal journal has no logical block zero.
    fn superblock_physical(self) -> TaskResult<u64> {
        match self {
            Self::Internal(logical_to_physical) => logical_to_physical
                .first()
                .copied()
                .ok_or_else(|| io::Error::other("internal journal mapping is empty").into()),
            Self::ExternalIdentity {
                superblock_block, ..
            } => Ok(u64::from(superblock_block)),
        }
    }

    /// Returns the number of logical blocks backed by this image layout.
    ///
    /// # Errors
    ///
    /// Returns an error when an internal mapping cannot be represented by the JBD2 wire width.
    fn capacity_blocks(self) -> TaskResult<u32> {
        match self {
            Self::Internal(logical_to_physical) => Ok(u32::try_from(logical_to_physical.len())?),
            Self::ExternalIdentity {
                capacity_blocks, ..
            } => Ok(capacity_blocks),
        }
    }

    /// Maps one validated logical JBD2 block into the containing raw image.
    ///
    /// # Errors
    ///
    /// Returns an error when the logical block is outside the selected journal device.
    fn physical_block(self, logical: u32) -> TaskResult<u64> {
        match self {
            Self::Internal(logical_to_physical) => logical_to_physical
                .get(usize::try_from(logical)?)
                .copied()
                .ok_or_else(|| {
                    io::Error::other("internal logical journal block is unmapped").into()
                }),
            Self::ExternalIdentity {
                capacity_blocks, ..
            } if logical < capacity_blocks => Ok(u64::from(logical)),
            Self::ExternalIdentity { .. } => {
                Err(io::Error::other("external logical journal block exceeds the device").into())
            }
        }
    }
}

/// Evidence collected while canonicalizing one active debugfs journal stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct DebugfsJournalEvidence {
    /// Descriptor count belonging to the first committed transaction.
    pub(super) first_committed_descriptors: Option<usize>,
    /// Descriptor count in the uncommitted tail after the last commit.
    pub(super) pending_descriptors: usize,
    /// Revoke control blocks encountered in the active stream.
    pub(super) revoke_blocks: usize,
    /// Descriptors changed from a precisely recognized debugfs encoding defect.
    pub(super) normalized_descriptors: usize,
}

/// Commit timestamp treatment for one debugfs journal normalization pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DebugfsCommitTimestamp {
    /// Retain the independent timestamp in dynamically generated interoperability images.
    Preserve,
    /// Publish one deterministic timestamp in a tracked fixture commit block.
    Canonical(u64),
}

impl JournalInteropCase {
    /// Stable directory/file stem for gate diagnostics.
    pub(super) fn name(self) -> String {
        format!(
            "internal-{}k-v{}-{}bit",
            self.block_size / 1024,
            self.checksum_version,
            if self.block_numbers_64bit { 64 } else { 32 }
        )
    }
}

/// Verifies the primary ext4 incompat feature bit that authorizes journal replay.
///
/// # Errors
///
/// Returns an error for file I/O or a marker value different from `expected`.
pub(super) fn verify_primary_recovery_marker(image: &Path, expected: bool) -> TaskResult<()> {
    let marked = primary_recovery_marker(image)?;
    if marked == expected {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "primary needs_recovery marker is {marked}, expected {expected}"
        ))
        .into())
    }
}

/// Reads the primary ext4 incompat feature bit that authorizes journal replay.
///
/// # Errors
///
/// Returns an error for offset overflow or raw image I/O failure.
fn primary_recovery_marker(image: &Path) -> TaskResult<bool> {
    const SUPERBLOCK_OFFSET: u64 = 1024;
    const FEATURE_INCOMPAT_OFFSET: u64 = 0x60;
    const NEEDS_RECOVERY: u32 = 0x0004;

    let mut file = File::open(image)?;
    let offset = SUPERBLOCK_OFFSET
        .checked_add(FEATURE_INCOMPAT_OFFSET)
        .ok_or_else(|| io::Error::other("primary feature offset overflow"))?;
    file.seek(io::SeekFrom::Start(offset))?;
    let mut raw = [0_u8; size_of::<u32>()];
    file.read_exact(&mut raw)?;
    Ok(u32::from_le_bytes(raw) & NEEDS_RECOVERY != 0)
}

/// Canonicalizes descriptor boundaries emitted by e2fsprogs `debugfs journal_write`.
///
/// The production parser deliberately requires the explicit UUID mandated by the JBD2 writer
/// contract.  Current debugfs advances a typed tag pointer when copying that UUID, while Linux's
/// kernel writer advances a byte pointer.  This gate-only normalizer accepts either an already
/// correct UUID or the exact all-zero hole left by that debugfs bug, clears only UUID words left in
/// unused v3/32-bit tag fields, then refreshes the independently checked descriptor checksum.  The
/// same emitter also omits `LAST_TAG` when a descriptor becomes exactly full; the normalizer adds it
/// only after a complete tag stream has exhausted the block. Any other input remains corruption.
///
/// # Errors
///
/// Returns an error for an unexpected journal mapping/profile, invalid active transaction stream,
/// non-debugfs UUID damage, checksum failure, absent multi-descriptor/revoke/torn-tail coverage, or
/// host file I/O failure.
pub(super) fn normalize_internal_debugfs_descriptors(
    image: &Path,
    journal_blocks: &[u64],
    case: JournalInteropCase,
) -> TaskResult<()> {
    let evidence = normalize_debugfs_descriptors(
        image,
        JournalImageLayout::Internal(journal_blocks),
        case,
        DebugfsCommitTimestamp::Preserve,
    )?;
    if evidence
        .first_committed_descriptors
        .is_none_or(|count| count < 2)
    {
        return Err(io::Error::other(format!(
            "debugfs did not emit a committed multi-descriptor transaction: {evidence:?}"
        ))
        .into());
    }
    if evidence.revoke_blocks == 0 {
        return Err(io::Error::other("debugfs did not emit a revoke record").into());
    }
    if evidence.pending_descriptors == 0 {
        return Err(
            io::Error::other("debugfs did not leave an uncommitted descriptor tail").into(),
        );
    }
    if evidence.normalized_descriptors == 0 {
        println!("debugfs emitted kernel-canonical descriptors without normalization");
    }
    Ok(())
}

/// Canonicalizes recognized debugfs descriptor defects through one explicit journal mapping.
///
/// # Errors
///
/// Returns an error for invalid geometry/profile/control checksums, unrecognized descriptor bytes,
/// coordinate overflow, or host image I/O failure.
pub(super) fn normalize_debugfs_descriptors(
    image: &Path,
    layout: JournalImageLayout<'_>,
    case: JournalInteropCase,
    commit_timestamp: DebugfsCommitTimestamp,
) -> TaskResult<DebugfsJournalEvidence> {
    const JBD2_MAGIC: u32 = 0xC03B_3998;
    const JBD2_DESCRIPTOR: u32 = 1;
    const JBD2_COMMIT: u32 = 2;
    const JBD2_SUPERBLOCK_V2: u32 = 4;
    const JBD2_REVOKE: u32 = 5;
    const JBD2_INCOMPAT_REVOKE: u32 = 0x0001;
    const JBD2_INCOMPAT_64BIT: u32 = 0x0002;
    const JBD2_INCOMPAT_CSUM_V2: u32 = 0x0008;
    const JBD2_INCOMPAT_CSUM_V3: u32 = 0x0010;

    let mut file = OpenOptions::new().read(true).write(true).open(image)?;
    let superblock_physical = layout.superblock_physical()?;
    let superblock = read_image_block(&mut file, superblock_physical, case.block_size)?;
    if read_be_u32(&superblock, 0)? != JBD2_MAGIC
        || read_be_u32(&superblock, 4)? != JBD2_SUPERBLOCK_V2
        || read_be_u32(&superblock, 0x0C)? != case.block_size
    {
        return Err(io::Error::other("debugfs journal superblock header is invalid").into());
    }
    let maxlen = read_be_u32(&superblock, 0x10)?;
    let first = read_be_u32(&superblock, 0x14)?;
    let mut sequence = read_be_u32(&superblock, 0x18)?;
    let mut cursor = read_be_u32(&superblock, 0x1C)?;
    if cursor == 0 || first == 0 || first >= maxlen || maxlen > layout.capacity_blocks()? {
        return Err(io::Error::other("debugfs journal ring geometry is invalid").into());
    }
    let incompat = read_be_u32(&superblock, 0x28)?;
    let expected_checksum = if case.checksum_version == 2 {
        JBD2_INCOMPAT_CSUM_V2
    } else {
        JBD2_INCOMPAT_CSUM_V3
    };
    let expected_64bit = if case.block_numbers_64bit {
        JBD2_INCOMPAT_64BIT
    } else {
        0
    };
    let expected_revokes = if case.revokes {
        JBD2_INCOMPAT_REVOKE
    } else {
        0
    };
    if incompat & (JBD2_INCOMPAT_CSUM_V2 | JBD2_INCOMPAT_CSUM_V3) != expected_checksum
        || incompat & JBD2_INCOMPAT_64BIT != expected_64bit
        || incompat & JBD2_INCOMPAT_REVOKE != expected_revokes
    {
        return Err(io::Error::other(format!(
            "debugfs journal feature profile differs from the case: incompat={incompat:#010X}, expected checksum={expected_checksum:#010X}, 64bit={expected_64bit:#010X}, revoke={expected_revokes:#010X}"
        ))
        .into());
    }
    let uuid: [u8; 16] = superblock
        .get(0x30..0x40)
        .ok_or_else(|| io::Error::other("debugfs journal UUID is truncated"))?
        .try_into()?;
    let tag_bytes = if case.checksum_version == 3 {
        16_usize
    } else {
        8_usize
            .checked_add(if case.block_numbers_64bit { 4 } else { 0 })
            .and_then(|value| value.checked_add(2))
            .ok_or_else(|| io::Error::other("debugfs tag-size overflow"))?
    };
    let usable_ring = maxlen
        .checked_sub(first)
        .ok_or_else(|| io::Error::other("debugfs usable-ring underflow"))?;
    let mut consumed = 0_u32;
    let mut transaction_descriptors = 0_usize;
    let mut first_committed_descriptors = None;
    let mut revoke_blocks = 0_usize;
    let mut normalized_descriptors = 0_usize;

    while consumed < usable_ring {
        let physical = layout.physical_block(cursor)?;
        let mut block = read_image_block(&mut file, physical, case.block_size)?;
        if read_be_u32(&block, 0).ok() != Some(JBD2_MAGIC)
            || read_be_u32(&block, 8).ok() != Some(sequence)
        {
            break;
        }
        match read_be_u32(&block, 4)? {
            JBD2_DESCRIPTOR => {
                let (payloads, changed) = normalize_debugfs_descriptor(
                    &mut block,
                    uuid,
                    tag_bytes,
                    case.checksum_version == 3,
                    case.block_numbers_64bit,
                )?;
                if changed {
                    write_image_block(&mut file, physical, case.block_size, &block)?;
                    normalized_descriptors = normalized_descriptors
                        .checked_add(1)
                        .ok_or_else(|| io::Error::other("normalized descriptor count overflow"))?;
                }
                transaction_descriptors = transaction_descriptors
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("transaction descriptor count overflow"))?;
                let advance = u32::try_from(payloads)?
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("descriptor ring advance overflow"))?;
                cursor = advance_journal_cursor(cursor, advance, first, maxlen)?;
                consumed = consumed
                    .checked_add(advance)
                    .ok_or_else(|| io::Error::other("descriptor scan length overflow"))?;
            }
            JBD2_REVOKE => {
                revoke_blocks = revoke_blocks
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("revoke block count overflow"))?;
                cursor = advance_journal_cursor(cursor, 1, first, maxlen)?;
                consumed = consumed
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("revoke scan length overflow"))?;
            }
            JBD2_COMMIT => {
                if let DebugfsCommitTimestamp::Canonical(seconds) = commit_timestamp {
                    normalize_debugfs_commit_timestamp(&mut block, uuid, seconds)?;
                    write_image_block(&mut file, physical, case.block_size, &block)?;
                }
                first_committed_descriptors.get_or_insert(transaction_descriptors);
                transaction_descriptors = 0;
                sequence = sequence.wrapping_add(1);
                cursor = advance_journal_cursor(cursor, 1, first, maxlen)?;
                consumed = consumed
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("commit scan length overflow"))?;
            }
            _ => break,
        }
    }
    file.sync_all()?;
    Ok(DebugfsJournalEvidence {
        first_committed_descriptors,
        pending_descriptors: transaction_descriptors,
        revoke_blocks,
        normalized_descriptors,
    })
}

/// Replaces a valid checksummed debugfs commit timestamp with one deterministic instant.
///
/// # Errors
///
/// Returns an error when the commit fields are truncated, reserved v1 checksum metadata is nonzero,
/// or the independently generated checksum does not validate before normalization.
fn normalize_debugfs_commit_timestamp(
    block: &mut [u8],
    uuid: [u8; 16],
    seconds: u64,
) -> TaskResult<()> {
    const CHECKSUM_OFFSET: usize = 0x10;
    const COMMIT_SECONDS_OFFSET: usize = 0x30;
    const COMMIT_NANOSECONDS_OFFSET: usize = 0x38;

    if block
        .get(0x0C..CHECKSUM_OFFSET)
        .ok_or_else(|| io::Error::other("debugfs commit metadata is truncated"))?
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(
            io::Error::other("debugfs commit carries reserved v1 checksum metadata").into(),
        );
    }
    let stored = read_be_u32(block, CHECKSUM_OFFSET)?;
    let calculated = jbd2_control_checksum(uuid, block, CHECKSUM_OFFSET)?;
    if stored != calculated {
        return Err(
            io::Error::other("debugfs commit checksum is invalid before normalization").into(),
        );
    }
    let seconds_end = COMMIT_SECONDS_OFFSET
        .checked_add(size_of::<u64>())
        .ok_or_else(|| io::Error::other("commit seconds offset overflow"))?;
    copy_exact_bytes(
        block
            .get_mut(COMMIT_SECONDS_OFFSET..seconds_end)
            .ok_or_else(|| io::Error::other("debugfs commit seconds are truncated"))?,
        &seconds.to_be_bytes(),
    )?;
    let nanoseconds_end = COMMIT_NANOSECONDS_OFFSET
        .checked_add(size_of::<u32>())
        .ok_or_else(|| io::Error::other("commit nanoseconds offset overflow"))?;
    block
        .get_mut(COMMIT_NANOSECONDS_OFFSET..nanoseconds_end)
        .ok_or_else(|| io::Error::other("debugfs commit nanoseconds are truncated"))?
        .fill(0);
    let checksum_end = CHECKSUM_OFFSET
        .checked_add(size_of::<u32>())
        .ok_or_else(|| io::Error::other("commit checksum offset overflow"))?;
    block
        .get_mut(CHECKSUM_OFFSET..checksum_end)
        .ok_or_else(|| io::Error::other("debugfs commit checksum is truncated"))?
        .fill(0);
    let checksum = jbd2_control_checksum(uuid, block, CHECKSUM_OFFSET)?;
    copy_exact_bytes(
        block
            .get_mut(CHECKSUM_OFFSET..checksum_end)
            .ok_or_else(|| io::Error::other("debugfs commit checksum disappeared"))?,
        &checksum.to_be_bytes(),
    )?;
    Ok(())
}

/// Normalizes one debugfs descriptor and returns its payload count and whether bytes changed.
///
/// # Errors
///
/// Returns an error when its original tail checksum, tag stream, flags, or explicit UUID bytes do
/// not match either the canonical JBD2 form or the exact zero hole left by debugfs.
fn normalize_debugfs_descriptor(
    block: &mut [u8],
    uuid: [u8; 16],
    tag_bytes: usize,
    checksum_v3: bool,
    block_numbers_64bit: bool,
) -> TaskResult<(usize, bool)> {
    const SAME_UUID: u32 = 0x0002;
    const LAST_TAG: u32 = 0x0008;
    const SUPPORTED_FLAGS: u32 = 0x000F;

    let tail = block
        .len()
        .checked_sub(4)
        .ok_or_else(|| io::Error::other("debugfs descriptor is smaller than its checksum tail"))?;
    if read_be_u32(block, tail)? != jbd2_control_checksum(uuid, block, tail)? {
        return Err(io::Error::other(
            "debugfs descriptor checksum is invalid before normalization",
        )
        .into());
    }
    let mut offset = 12_usize;
    let mut count = 0_usize;
    let mut changed = false;
    let mut last_flag_offset: Option<usize> = None;
    let mut last_flags = 0_u32;
    loop {
        let tag_end = offset
            .checked_add(tag_bytes)
            .ok_or_else(|| io::Error::other("debugfs tag offset overflow"))?;
        if tag_end > tail {
            let flag_offset = last_flag_offset.ok_or_else(|| {
                io::Error::other("debugfs descriptor cannot hold one complete tag")
            })?;
            if last_flags & LAST_TAG != 0 {
                break;
            }
            let canonical_flags = last_flags | LAST_TAG;
            if checksum_v3 {
                let end = flag_offset
                    .checked_add(size_of::<u32>())
                    .ok_or_else(|| io::Error::other("v3 terminal flag offset overflow"))?;
                copy_exact_bytes(
                    block
                        .get_mut(flag_offset..end)
                        .ok_or_else(|| io::Error::other("v3 terminal flags are truncated"))?,
                    &canonical_flags.to_be_bytes(),
                )?;
            } else {
                let canonical_flags = u16::try_from(canonical_flags)?;
                let end = flag_offset
                    .checked_add(size_of::<u16>())
                    .ok_or_else(|| io::Error::other("v2 terminal flag offset overflow"))?;
                copy_exact_bytes(
                    block
                        .get_mut(flag_offset..end)
                        .ok_or_else(|| io::Error::other("v2 terminal flags are truncated"))?,
                    &canonical_flags.to_be_bytes(),
                )?;
            }
            changed = true;
            break;
        }
        let flag_offset = if checksum_v3 {
            offset
                .checked_add(4)
                .ok_or_else(|| io::Error::other("v3 flag offset overflow"))?
        } else {
            offset
                .checked_add(6)
                .ok_or_else(|| io::Error::other("v2 flag offset overflow"))?
        };
        let mut flags = if checksum_v3 {
            read_be_u32(block, flag_offset)?
        } else {
            u32::from(read_be_u16(block, flag_offset)?)
        };
        if checksum_v3 && !block_numbers_64bit {
            let high_offset = offset
                .checked_add(8)
                .ok_or_else(|| io::Error::other("v3 high-block offset overflow"))?;
            let block_high = read_be_u32(block, high_offset)?;
            if block_high != 0 {
                let known_uuid_residue = read_be_u32(&uuid, 0)? == block_high
                    || read_be_u32(&uuid, 4)? == block_high
                    || read_be_u32(&uuid, 8)? == block_high
                    || read_be_u32(&uuid, 12)? == block_high;
                if !known_uuid_residue {
                    return Err(io::Error::other(
                        "debugfs v3/32-bit tag has an unknown high-block residue",
                    )
                    .into());
                }
                let high_end = high_offset
                    .checked_add(size_of::<u32>())
                    .ok_or_else(|| io::Error::other("v3 high-block end overflow"))?;
                block
                    .get_mut(high_offset..high_end)
                    .ok_or_else(|| io::Error::other("v3 high-block field is truncated"))?
                    .fill(0);
                changed = true;
            }
        }
        if checksum_v3 && flags & !SUPPORTED_FLAGS != 0 {
            let residual_uuid = u32::from(u16::from_be_bytes([uuid[4], uuid[5]]));
            let canonical_flags = flags & u32::from(u16::MAX);
            if flags >> 16 == residual_uuid && canonical_flags & !SUPPORTED_FLAGS == 0 {
                let end = flag_offset
                    .checked_add(size_of::<u32>())
                    .ok_or_else(|| io::Error::other("v3 debugfs flag offset overflow"))?;
                copy_exact_bytes(
                    block
                        .get_mut(flag_offset..end)
                        .ok_or_else(|| io::Error::other("v3 debugfs flags are truncated"))?,
                    &canonical_flags.to_be_bytes(),
                )?;
                flags = canonical_flags;
                changed = true;
            }
        }
        if flags & !SUPPORTED_FLAGS != 0 || count == 0 && flags & SAME_UUID != 0 {
            return Err(io::Error::other("debugfs descriptor tag flags are invalid").into());
        }
        last_flag_offset = Some(flag_offset);
        last_flags = flags;
        offset = tag_end;
        if flags & SAME_UUID == 0 {
            let uuid_end = offset
                .checked_add(uuid.len())
                .ok_or_else(|| io::Error::other("debugfs UUID offset overflow"))?;
            let destination = block
                .get_mut(offset..uuid_end)
                .ok_or_else(|| io::Error::other("debugfs descriptor UUID is truncated"))?;
            if destination != uuid {
                if destination.iter().any(|byte| *byte != 0) {
                    return Err(io::Error::other(
                        "debugfs descriptor UUID is neither canonical nor its known zero hole",
                    )
                    .into());
                }
                copy_exact_bytes(destination, &uuid)?;
                changed = true;
            }
            offset = uuid_end;
        }
        count = count
            .checked_add(1)
            .ok_or_else(|| io::Error::other("debugfs tag count overflow"))?;
        if flags & LAST_TAG != 0 {
            break;
        }
    }
    if changed {
        block
            .get_mut(tail..)
            .ok_or_else(|| io::Error::other("debugfs descriptor tail disappeared"))?
            .fill(0);
        let checksum = jbd2_crc32c(jbd2_crc32c(u32::MAX, &uuid), block);
        copy_exact_bytes(
            block
                .get_mut(tail..)
                .ok_or_else(|| io::Error::other("debugfs descriptor tail is truncated"))?,
            &checksum.to_be_bytes(),
        )?;
    }
    Ok((count, changed))
}

/// Advances one logical cursor in a checked circular JBD2 ring.
///
/// # Errors
///
/// Returns an error when the cursor or ring is invalid.
fn advance_journal_cursor(mut cursor: u32, steps: u32, first: u32, maxlen: u32) -> TaskResult<u32> {
    if cursor < first || cursor >= maxlen || first >= maxlen {
        return Err(io::Error::other("JBD2 cursor is outside its ring").into());
    }
    for _step in 0..steps {
        cursor = cursor
            .checked_add(1)
            .ok_or_else(|| io::Error::other("JBD2 cursor overflow"))?;
        if cursor == maxlen {
            cursor = first;
        }
    }
    Ok(cursor)
}

/// Reads one checked big-endian 16-bit integer.
///
/// # Errors
///
/// Returns an error when the range is outside `bytes`.
fn read_be_u16(bytes: &[u8], offset: usize) -> TaskResult<u16> {
    let end = offset
        .checked_add(size_of::<u16>())
        .ok_or_else(|| io::Error::other("big-endian u16 offset overflow"))?;
    Ok(u16::from_be_bytes(
        bytes
            .get(offset..end)
            .ok_or_else(|| io::Error::other("big-endian u16 is truncated"))?
            .try_into()?,
    ))
}

/// Reads one checked big-endian 32-bit integer.
///
/// # Errors
///
/// Returns an error when the range is outside `bytes`.
fn read_be_u32(bytes: &[u8], offset: usize) -> TaskResult<u32> {
    let end = offset
        .checked_add(size_of::<u32>())
        .ok_or_else(|| io::Error::other("big-endian u32 offset overflow"))?;
    Ok(u32::from_be_bytes(
        bytes
            .get(offset..end)
            .ok_or_else(|| io::Error::other("big-endian u32 is truncated"))?
            .try_into()?,
    ))
}

/// Computes a JBD2 control-block checksum with one zeroed tail field.
///
/// # Errors
///
/// Returns an error when the checksum field is outside `block`.
fn jbd2_control_checksum(uuid: [u8; 16], block: &[u8], tail: usize) -> TaskResult<u32> {
    let suffix = tail
        .checked_add(4)
        .ok_or_else(|| io::Error::other("JBD2 checksum tail overflow"))?;
    let prefix = block
        .get(..tail)
        .ok_or_else(|| io::Error::other("JBD2 checksum prefix is truncated"))?;
    let suffix = block
        .get(suffix..)
        .ok_or_else(|| io::Error::other("JBD2 checksum suffix is truncated"))?;
    let seed = jbd2_crc32c(u32::MAX, &uuid);
    let seed = jbd2_crc32c(seed, prefix);
    let seed = jbd2_crc32c(seed, &[0_u8; 4]);
    Ok(jbd2_crc32c(seed, suffix))
}

/// Advances Linux's uncomplemented CRC32C state over one byte slice.
pub(super) fn jbd2_crc32c(seed: u32, bytes: &[u8]) -> u32 {
    const POLYNOMIAL_REVERSED: u32 = 0x82F6_3B78;

    let mut crc = seed;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _bit in 0..8 {
            let mask = 0_u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (POLYNOMIAL_REVERSED & mask);
        }
    }
    crc
}
