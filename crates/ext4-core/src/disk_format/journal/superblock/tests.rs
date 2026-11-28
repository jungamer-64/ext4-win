use super::*;

use crate::disk::block::BlockSize;
use crate::disk::endian::{DiskOffset, put_be_u32};
use crate::{Error, Result};

/// # Panics
///
/// Panics when assertions or fixed test fixture assumptions fail.
#[test]
fn journal_superblock_checksum_starts_from_the_kernel_crc_state() {
    assert_eq!(
        journal_superblock_checksum(&[0_u8; JOURNAL_SUPERBLOCK_BYTES]),
        Ok(0x1151_2183)
    );
}

/// # Errors
/// Returns a fixture-range, wire-field or journal parsing failure.
/// # Panics
/// Fails if checksum features do not control both validation and subsequent state encoding.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions compare Linux-generated v2/v3 superblocks and checksum-free wire profiles"
)]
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
