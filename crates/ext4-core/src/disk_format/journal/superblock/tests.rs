#![expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#![expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]

use super::*;

use crate::disk::block::BlockSize;
use crate::disk::endian::{DiskOffset, put_be_u32};
use crate::{Error, Result};

/// External journal with 1 KiB blocks and a dirty, checksummed superblock at logical block two.
const EXTERNAL_1K: &[u8] =
    include_bytes!("../../../../../../tools/xtask/fixtures/journal/external-1k-v2-32.journal.img");

#[test]
fn prepared_clean_successor_keeps_independent_wire_bytes_and_versioned_heads() -> Result<()> {
    let fixture = EXTERNAL_1K
        .get(2048..3072)
        .ok_or(Error::TruncatedStructure)?;
    for legacy in [true, false] {
        let mut raw = memory::copied_slice(fixture)?;
        if legacy {
            // V1 preserves unused head bytes, even though a reload starts at the first block.
            put_be_u32(&mut raw, disk_offset(4), JBD2_SUPERBLOCK_V1)?;
            put_be_u32(&mut raw, disk_offset(0x28), 0)?;
            put_be_u32(&mut raw, disk_offset(0x58), 12)?;
        }
        let dirty = JournalSuperblock::parse(&raw)?;
        let mut source = super::super::tests::test_external_journal::<LoadedJournal>(
            0,
            dirty.incompat,
            dirty.maxlen,
            dirty.sequence.get(),
            dirty.start,
            dirty.head,
            100,
        )?
        .data;
        source.superblock = dirty;
        // Checkpoint two transactions so the clean sequence differs from the original tail.
        let checkpointed = source.cursor.sequence.next();
        let cursor = JournalCursor {
            sequence: checkpointed.next(),
            head: 9,
        };
        let (write, pending) = source.prepare_clean(cursor)?;
        let next = pending.into_clean().data;
        // Pending fast commits need the same successor but no clean write.
        assert_eq!(source.prepare_clean_successor(cursor)?.0, next);
        assert_eq!(source.superblock.raw, raw);
        assert_eq!(next.cursor, cursor);
        assert_eq!(next.location, source.location);
        assert_eq!(next.geometry, source.geometry);
        assert_eq!(next.profile, source.profile);
        assert_eq!(next.home_space, source.home_space);
        assert_ne!(next.superblock.raw.as_ptr(), write.as_ptr());
        let parsed = JournalSuperblock::parse(&write)?;
        assert_eq!(parsed.has_superblock_checksum(), !legacy);
        assert_eq!(parsed.sequence, checkpointed);
        assert_eq!(parsed.start, 0);
        assert_eq!(parsed.head, if legacy { 12 } else { cursor.head });
        let reloaded = JournalCursor::from_superblock(&parsed, next.geometry.ring)?;
        assert_eq!(reloaded.sequence, cursor.sequence);
        assert_eq!(
            reloaded.head,
            if legacy { parsed.first } else { cursor.head }
        );
        assert_eq!(
            next.superblock,
            JournalSuperblock {
                head: cursor.head,
                ..parsed
            }
        );
    }
    Ok(())
}

#[test]
fn journal_superblock_checksum_starts_from_the_kernel_crc_state() {
    assert_eq!(
        journal_superblock_checksum(&[0_u8; JOURNAL_SUPERBLOCK_BYTES]),
        Ok(0x1151_2183)
    );
}

#[test]
fn journal_superblock_checksum_follows_the_feature_profile() -> Result<()> {
    let v3 = include_bytes!(
        "../../../../../../tools/xtask/fixtures/journal/external-4k-v3-64.journal.img"
    );
    for (image, start, width) in [(EXTERNAL_1K, 2048_usize, 1024_usize), (&v3[..], 4096, 4096)] {
        let end = start.checked_add(width).ok_or(Error::ArithmeticOverflow)?;
        let mut bytes =
            crate::memory::copied_slice(image.get(start..end).ok_or(Error::TruncatedStructure)?)?;
        let parsed = JournalSuperblock::parse(&bytes)?;
        assert!(parsed.has_superblock_checksum());
        put_be_u32(&mut bytes, DiskOffset::new(0xfc), 0)?;
        assert_eq!(
            JournalSuperblock::parse(&bytes),
            Err(Error::ChecksumMismatch)
        );

        // Legacy journals carry no superblock checksum, even if unused bytes are nonzero.
        put_be_u32(&mut bytes, DiskOffset::new(0x28), 0)?;
        put_be_u32(&mut bytes, DiskOffset::new(0xfc), 0x1234_5678)?;
        let parsed = JournalSuperblock::parse(&bytes)?;
        assert!(!parsed.has_superblock_checksum());
        let encoded = parsed.encode_with_state(
            BlockSize::from_superblock_log(if width == 1024 { 0 } else { 2 })?,
            JournalSequence::new(100),
            0,
            parsed.first,
            ReplayFormat::Full,
        )?;
        assert_eq!(JournalSuperblock::parse(&encoded)?.sequence.get(), 100);
        assert_eq!(super::be_u32(&encoded, DiskOffset::new(0xfc))?, 0x1234_5678);
    }
    Ok(())
}
