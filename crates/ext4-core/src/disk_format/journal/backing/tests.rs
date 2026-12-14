#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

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

#[test]
fn valid_internal_layout_clones_keep_logical_and_physical_mapping() {
    let result = (|| -> Result<()> {
        let block_size = BlockSize::from_superblock_log(0)?;
        let single = InternalJournalLayout::new(&[test_extent(0, 4, 10)?], 4, 100)?;
        assert!(matches!(&single.extents, InternalJournalExtents::One(_)));
        let split =
            InternalJournalLayout::new(&[test_extent(2, 2, 30)?, test_extent(0, 2, 10)?], 4, 100)?;
        assert!(matches!(&split.extents, InternalJournalExtents::Many(_)));
        let reversed =
            InternalJournalLayout::new(&[test_extent(0, 2, 12)?, test_extent(2, 2, 10)?], 4, 100)?;
        assert!(matches!(&reversed.extents, InternalJournalExtents::Many(_)));

        for (layout, physical) in [
            (single, [10, 11, 12, 13]),
            (split, [10, 11, 30, 31]),
            (reversed, [12, 13, 10, 11]),
        ] {
            let original = JournalLocation::Internal(layout);
            let cloned = original.try_clone()?;
            assert_eq!(cloned, original);
            assert_eq!(cloned.storage_target(), StorageTarget::Filesystem);
            assert_eq!(cloned.expected_first()?, 1);
            for (logical, block) in [0_u32, 1, 2, 3].into_iter().zip(physical) {
                let block = BlockAddress::new(block);
                assert_eq!(
                    cloned.offset_of(logical, block_size)?,
                    block_size.offset_of(block)?
                );
                assert!(cloned.contains_home_block(block)?);
            }
            assert!(!cloned.contains_home_block(BlockAddress::new(20))?);
        }
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn physically_consecutive_maximal_extents_share_one_logical_mapping() {
    let result = (|| -> Result<()> {
        let block_size = BlockSize::from_superblock_log(0)?;
        let layout = InternalJournalLayout::new(
            &[
                test_extent(32_768, 32_768, 33_768)?,
                test_extent(0, 32_768, 1_000)?,
            ],
            65_536,
            70_000,
        )?;
        assert!(matches!(&layout.extents, InternalJournalExtents::One(_)));
        let location = JournalLocation::Internal(layout);
        let cloned = location.try_clone()?;
        assert_eq!(cloned, location);
        assert_eq!(
            cloned.superblock_offset(block_size)?,
            block_size.offset_of(BlockAddress::new(1_000))?
        );
        for (logical, physical) in [
            (0, 1_000),
            (32_767, 33_767),
            (32_768, 33_768),
            (65_535, 66_535),
        ] {
            let block = BlockAddress::new(physical);
            assert_eq!(
                cloned.offset_of(logical, block_size)?,
                block_size.offset_of(block)?
            );
            assert!(cloned.contains_home_block(block)?);
        }
        for block in [999, 66_536] {
            assert!(!cloned.contains_home_block(BlockAddress::new(block))?);
        }
        cloned.validate_backing(JournalBackingLength(32_768))?;
        cloned.validate_backing(JournalBackingLength(65_536))?;
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}
