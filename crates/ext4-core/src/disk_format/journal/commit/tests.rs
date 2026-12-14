#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

use super::super::{backing::InternalJournalLayout, tests::test_extent};
use super::*;

use crate::disk::block::{BlockAddress, BlockSize};
use crate::{Error, Result};
use alloc::vec;
use alloc::vec::Vec;
use core::marker::PhantomData;

use super::super::tests::{TEST_UUID, test_external_journal, test_superblock};

#[test]
fn descriptor_capacity_drives_multi_descriptor_credits() {
    let outcome = (|| -> Result<()> {
        let journal = test_external_journal::<LoadedJournal>(
            0,
            JBD2_FEATURE_INCOMPAT_CSUM_V3 | JBD2_FEATURE_INCOMPAT_64BIT,
            1_024,
            11,
            0,
            3,
            1_000_000,
        )?;
        let capacity = journal.data.descriptor_tag_capacity()?;
        let payloads = capacity.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        let credits = journal
            .data
            .journal_credits(payloads, journal.data.geometry.block_size)?;
        assert_eq!(credits.descriptors, 2);
        assert_eq!(
            credits.total,
            u32::try_from(payloads.checked_add(3).ok_or(Error::ArithmeticOverflow)?)
                .map_err(|_| Error::ArithmeticOverflow)?
        );

        let mut metadata = Vec::new();
        metadata
            .try_reserve_exact(payloads)
            .map_err(|_| Error::OutOfMemory)?;
        for index in 0..payloads {
            metadata
                .push_within_capacity(JournalBlock::new(
                    BlockAddress::new(
                        100_u64
                            .checked_add(
                                u64::try_from(index).map_err(|_| Error::ArithmeticOverflow)?,
                            )
                            .ok_or(Error::ArithmeticOverflow)?,
                    ),
                    vec![u8::try_from(index).map_err(|_| Error::ArithmeticOverflow)?; 1024],
                ))
                .map_err(|_metadata| Error::OutOfMemory)?;
        }
        let prepared = journal
            .data
            .prepare_transaction(journal.data.geometry.block_size, &metadata)?;
        let mut descriptors = 0_usize;
        let mut payloads = metadata.iter();
        for block in &prepared.log_blocks {
            if let Ok(header) = super::Jbd2Header::parse(block)
                && header.block_type() == super::JBD2_DESCRIPTOR_BLOCK
            {
                descriptors = descriptors
                    .checked_add(1)
                    .ok_or(Error::ArithmeticOverflow)?;
            } else {
                let original = payloads.next().ok_or(Error::InvalidWriteRange)?;
                assert_eq!(block.as_slice(), original.bytes());
            }
        }
        assert_eq!(payloads.next(), None);
        assert_eq!(descriptors, 2);
        assert_eq!(
            super::Jbd2Header::parse(&prepared.commit_block)?.block_type(),
            super::JBD2_COMMIT_BLOCK
        );
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

#[test]
fn transaction_encoding_obeys_64bit_and_wrapping_domains() {
    let outcome = (|| -> Result<()> {
        let high_block = u64::from(u32::MAX)
            .checked_add(1)
            .ok_or(Error::ArithmeticOverflow)?;
        let metadata = [JournalBlock::new(
            BlockAddress::new(high_block),
            vec![0x5A; 1024],
        )];
        let narrow = test_external_journal::<LoadedJournal>(
            0,
            JBD2_FEATURE_INCOMPAT_CSUM_V2,
            16,
            u32::MAX,
            14,
            14,
            high_block
                .checked_add(10)
                .ok_or(Error::ArithmeticOverflow)?,
        )?;
        assert_eq!(
            narrow
                .data
                .prepare_transaction(narrow.data.geometry.block_size, &metadata),
            Err(Error::TransactionTooLarge)
        );

        let wide = test_external_journal::<LoadedJournal>(
            0,
            JBD2_FEATURE_INCOMPAT_CSUM_V3 | JBD2_FEATURE_INCOMPAT_64BIT,
            16,
            u32::MAX,
            14,
            14,
            high_block
                .checked_add(10)
                .ok_or(Error::ArithmeticOverflow)?,
        )?;
        let prepared = wide
            .data
            .prepare_transaction(wide.data.geometry.block_size, &metadata)?;
        assert_eq!(prepared.descriptor, 14);
        assert_eq!(prepared.commit, 3);
        assert_eq!(prepared.next_cursor.head, 4);
        assert_eq!(prepared.next_cursor.sequence, JournalSequence::new(0));
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

#[test]
fn commit_rejects_invalid_home_block_sets_before_serialization() {
    let outcome = (|| -> Result<()> {
        let external = test_external_journal::<LoadedJournal>(0, 0, 64, 7, 0, 3, 100)?;
        let duplicate = [
            JournalBlock::new(BlockAddress::new(10), vec![0; 1024]),
            JournalBlock::new(BlockAddress::new(10), vec![1; 1024]),
        ];
        assert_eq!(
            external
                .data
                .prepare_transaction(external.data.geometry.block_size, &duplicate),
            Err(Error::JournalCorrupt)
        );
        let outside = [JournalBlock::new(BlockAddress::new(100), vec![0; 1024])];
        assert_eq!(
            external
                .data
                .prepare_transaction(external.data.geometry.block_size, &outside),
            Err(Error::JournalCorrupt)
        );

        let block_size = BlockSize::from_superblock_log(0)?;
        let superblock = test_superblock(block_size, 0, 16, 1, 7, 0, 1)?;
        let profile = JournalProfile::from_superblock(&superblock)?;
        let geometry = JournalGeometry::from_superblock(&superblock, block_size, 16, 1)?;
        let ring = geometry.ring;
        let internal = Journal::<LoadedJournal> {
            data: JournalData {
                location: JournalLocation::Internal(InternalJournalLayout::new(
                    &[test_extent(0, 16, 40)?],
                    16,
                    100,
                )?),
                cursor: JournalCursor::from_superblock(&superblock, ring)?,
                superblock,
                profile,
                geometry,
                home_space: super::FilesystemHomeSpace {
                    uuid: crate::FilesystemUuid::from_bytes(TEST_UUID),
                    block_size,
                    block_count: 100,
                    mmp: None,
                },
            },
            state: PhantomData,
        };
        let collision = [JournalBlock::new(BlockAddress::new(45), vec![0; 1024])];
        assert_eq!(
            internal.data.prepare_transaction(block_size, &collision),
            Err(Error::JournalCorrupt)
        );
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}
