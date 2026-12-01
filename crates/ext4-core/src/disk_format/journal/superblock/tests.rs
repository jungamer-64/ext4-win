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

#[test]
fn journal_superblock_checksum_starts_from_the_kernel_crc_state() {
    assert_eq!(
        journal_superblock_checksum(&[0_u8; JOURNAL_SUPERBLOCK_BYTES]),
        Ok(0x1151_2183)
    );
}

#[test]
fn journal_superblock_checksum_follows_the_feature_profile() -> Result<()> {
    let v2 = include_bytes!(
        "../../../../../../tools/xtask/fixtures/journal/external-1k-v2-32.journal.img"
    );
    let v3 = include_bytes!(
        "../../../../../../tools/xtask/fixtures/journal/external-4k-v3-64.journal.img"
    );
    for (image, start, width) in [(&v2[..], 2048_usize, 1024_usize), (&v3[..], 4096, 4096)] {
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
        )?;
        assert_eq!(JournalSuperblock::parse(&encoded)?.sequence.get(), 100);
        assert_eq!(super::be_u32(&encoded, DiskOffset::new(0xfc))?, 0x1234_5678);
    }
    Ok(())
}
