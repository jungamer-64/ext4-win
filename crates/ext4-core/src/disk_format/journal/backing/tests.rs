use super::super::tests::test_extent;
use super::*;
use crate::disk_format::extent::{Extent, ExtentLength, LogicalBlock};

use crate::disk::block::{BlockAddress, BlockSize};
use crate::disk::endian::{DiskOffset, put_le_u16, put_le_u32};
use crate::disk_format::superblock::JournalUuid;
use crate::{Error, Result};

use super::super::tests::TEST_UUID;

/// Creates a valid external-journal ext superblock header.
/// # Errors
///
/// Returns an error when a fixed wire field cannot be encoded into the test header.
fn external_device_header(block_log: u32, uuid: [u8; 16]) -> Result<[u8; 1024]> {
    let mut raw = [0_u8; EXTERNAL_EXT_SUPERBLOCK_BYTES];
    put_le_u32(&mut raw, DiskOffset::new(0x18), block_log)?;
    put_le_u16(&mut raw, DiskOffset::new(0x38), EXT4_SUPER_MAGIC)?;
    put_le_u32(
        &mut raw,
        DiskOffset::new(0x60),
        EXT4_FEATURE_INCOMPAT_JOURNAL_DEV,
    )?;
    crate::memory::copy_exact(
        raw.get_mut(0x68..0x78).ok_or(Error::TruncatedStructure)?,
        &uuid,
    )?;
    Ok(raw)
}

/// # Panics
///
/// Panics when external journal headers are not UUID-first or use the wrong 1/2/4 KiB layout.
#[test]
fn external_journal_header_is_uuid_first_and_block_size_aware() {
    let outcome = (|| -> Result<()> {
        for (block_log, expected_superblock) in [(0_u32, 2_u32), (1, 1), (2, 1)] {
            let raw = external_device_header(block_log, TEST_UUID)?;
            assert_eq!(
                ExternalJournalDeviceSuperblock::parse(&raw, JournalUuid::from_bytes(TEST_UUID))?,
                ExternalDeviceSuperblockProbe::Match(ExternalJournalDeviceSuperblock {
                    block_size: BlockSize::from_superblock_log(block_log)?,
                    superblock_block: expected_superblock,
                })
            );
        }

        let corrupt_other_uuid = [0_u8; EXTERNAL_EXT_SUPERBLOCK_BYTES];
        assert_eq!(
            ExternalJournalDeviceSuperblock::parse(
                &corrupt_other_uuid,
                JournalUuid::from_bytes(TEST_UUID)
            ),
            Ok(ExternalDeviceSuperblockProbe::Mismatch)
        );
        assert_eq!(
            ExternalJournalDeviceSuperblock::parse(
                &corrupt_other_uuid,
                JournalUuid::from_bytes([0_u8; 16])
            ),
            Err(Error::JournalCorrupt)
        );
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

/// # Panics
///
/// Panics when internal journal holes, overlap, uninitialized storage, or range violations pass.
#[test]
fn internal_journal_layout_requires_complete_unique_initialized_storage() {
    let outcome = (|| -> Result<()> {
        assert_eq!(
            InternalJournalLayout::new(&[test_extent(0, 1, 10)?, test_extent(2, 1, 20)?], 3, 100),
            Err(Error::UnsupportedJournal)
        );
        assert_eq!(
            InternalJournalLayout::new(&[test_extent(0, 2, 10)?, test_extent(2, 2, 11)?], 4, 100),
            Err(Error::UnsupportedJournal)
        );
        assert_eq!(
            InternalJournalLayout::new(&[test_extent(0, 2, 99)?], 2, 100),
            Err(Error::UnsupportedJournal)
        );
        let uninitialized = Extent::uninitialized(
            LogicalBlock::from_u32(0),
            ExtentLength::new(2)?,
            BlockAddress::new(10),
        );
        assert_eq!(
            InternalJournalLayout::new(&[uninitialized], 2, 100),
            Err(Error::UnsupportedJournal)
        );
        let valid =
            InternalJournalLayout::new(&[test_extent(0, 2, 10)?, test_extent(2, 2, 30)?], 4, 100)?;
        assert!(valid.contains_physical(BlockAddress::new(31))?);
        assert!(!valid.contains_physical(BlockAddress::new(20))?);
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}
