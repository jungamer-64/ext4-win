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
        let first_home = 0x1_0000_0000_u64;
        let journal = test_external_journal::<LoadedJournal>(
            0,
            JBD2_FEATURE_INCOMPAT_CSUM_V3 | JBD2_FEATURE_INCOMPAT_64BIT,
            1_024,
            u32::MAX - 1,
            0,
            1023,
            first_home
                .checked_add(1_000_000)
                .ok_or(Error::ArithmeticOverflow)?,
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
            let mut bytes = vec![u8::try_from(index).map_err(|_| Error::ArithmeticOverflow)?; 1024];
            if index == 0 || index == capacity {
                put_be_u32(&mut bytes, disk_offset(0), JBD2_MAGIC)?;
            }
            metadata
                .push_within_capacity(JournalBlock::new(
                    BlockAddress::new(
                        first_home
                            .checked_add(
                                u64::try_from(index).map_err(|_| Error::ArithmeticOverflow)?,
                            )
                            .ok_or(Error::ArithmeticOverflow)?,
                    ),
                    bytes,
                ))
                .map_err(|_metadata| Error::OutOfMemory)?;
        }
        let prepared = journal
            .data
            .prepare_transaction(journal.data.geometry.block_size, &metadata)?;
        assert_eq!((prepared.descriptor, prepared.commit), (1023, 67));
        assert_eq!(prepared.next_cursor.head, 68);
        assert_eq!(prepared.next_cursor.sequence, JournalSequence::new(0));
        let (first, second) = prepared
            .log_blocks
            .split_at_checked(capacity.checked_add(1).ok_or(Error::ArithmeticOverflow)?)
            .ok_or(Error::JournalCorrupt)?;
        let mut original = metadata.iter();
        for (group, count) in [(first, capacity), (second, 1)] {
            let (descriptor, payloads) = group.split_first().ok_or(Error::JournalCorrupt)?;
            let header = Jbd2Header::parse(descriptor)?;
            assert_eq!(header.block_type(), JBD2_DESCRIPTOR_BLOCK);
            assert_eq!(header.sequence(), prepared.sequence.get());
            let mut payloads = payloads.iter();
            let tags = journal.data.for_each_descriptor_tag(descriptor, |tag| {
                let home = original.next().ok_or(Error::InvalidWriteRange)?;
                let payload = payloads.next().ok_or(Error::InvalidWriteRange)?;
                assert_eq!(tag.block, home.block());
                let escaped = starts_with_jbd2_magic(home.bytes());
                assert_eq!(tag.flags & JBD2_TAG_FLAG_ESCAPE != 0, escaped);
                if escaped {
                    assert_eq!(be_u32(payload, disk_offset(0))?, 0);
                    assert_eq!(payload.get(4..), home.bytes().get(4..));
                } else {
                    assert_eq!(payload.as_slice(), home.bytes());
                }
                journal
                    .data
                    .verify_tag_checksum(prepared.sequence, &tag, payload)
            })?;
            assert_eq!(tags, count);
            assert_eq!(payloads.next(), None);
        }
        assert_eq!(original.next(), None);
        let plan = journal.data.prepare_full_commit(
            journal.data.geometry.block_size,
            metadata,
            JournalTailPublication::AdvanceCheckpoint,
            JournalOverlayPolicy::CheckpointOnly,
        )?;
        let [
            _,
            StorageRequest::Write {
                offset: last,
                buffer: before_wrap,
                ..
            },
            StorageRequest::Write {
                offset: start,
                buffer: after_wrap,
                ..
            },
        ] = plan.precommit.as_slice()
        else {
            return Err(Error::DeviceIo);
        };
        assert_eq!((last.get(), before_wrap.len()), (1023 * 1024, 1024));
        assert_eq!((start.get(), after_wrap.len()), (3 * 1024, 64 * 1024));
        assert_eq!(plan.commit_write.offset.get(), 67 * 1024);
        assert!(
            before_wrap
                .as_chunks::<1024>()
                .0
                .iter()
                .chain(after_wrap.as_chunks::<1024>().0)
                .map(|block| block.as_slice())
                .eq(prepared.log_blocks.iter().map(Vec::as_slice))
        );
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

        let internal = internal_journal(1, 16)?;
        let block_size = internal.data.geometry.block_size;
        let collision = [JournalBlock::new(BlockAddress::new(45), vec![0; 1024])];
        assert_eq!(
            internal.data.prepare_transaction(block_size, &collision),
            Err(Error::JournalCorrupt)
        );
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

/// # Errors
/// Propagates invalid ring geometry or extent mapping in the fixture.
fn internal_journal(head: u32, blocks: u16) -> Result<Journal<LoadedJournal>> {
    let block_size = BlockSize::from_superblock_log(0)?;
    let length = u32::from(blocks);
    let superblock = test_superblock(block_size, 0, length, 1, 7, 0, head)?;
    let profile = JournalProfile::from_superblock(&superblock)?;
    let geometry = JournalGeometry::from_superblock(&superblock, block_size, length, 1)?;
    let ring = geometry.ring;
    Ok(Journal::<LoadedJournal> {
        data: JournalData {
            location: JournalLocation::Internal(InternalJournalLayout::new(
                &[test_extent(0, blocks, 40)?],
                length,
                4096,
            )?),
            cursor: JournalCursor::from_superblock(&superblock, ring)?,
            superblock,
            profile,
            geometry,
            home_space: super::FilesystemHomeSpace {
                uuid: crate::FilesystemUuid::from_bytes(TEST_UUID),
                block_size,
                block_count: 4096,
                mmp: None,
            },
        },
        state: PhantomData,
    })
}

#[test]
fn append_protects_replay_across_wrap_and_checkpoints_only_latest_images() {
    let outcome = (|| -> Result<()> {
        let journal = internal_journal(14, 16)?;
        let image = |block, byte| JournalBlock::new(BlockAddress::new(block), vec![byte; 1024]);
        let prepared = journal.data.prepare_full_commit(
            journal.data.geometry.block_size,
            vec![image(5, 1), image(6, 2)],
            JournalTailPublication::AdvanceCheckpoint,
            JournalOverlayPolicy::Publish,
        )?;
        let (_, _, _, overlay, checkpoint) = prepared.into_parts();
        let (_, retirement) = checkpoint.into_parts();
        let window =
            AppendWindow::prepare(&retirement, overlay.len())?.ok_or(Error::JournalCorrupt)?;
        let full = (1..=9).map(|block| image(block, 3)).collect::<Vec<_>>();
        assert!(!window.fits(&overlay, &full));
        let appended = window.extend(&overlay, vec![image(5, 3)])?;
        let (payloads, _, _, overlay, checkpoint) = appended.into_parts();
        // Only a descriptor and one payload enter the ring. The original
        // replay origin remains the only path to the block at offset 6144.
        assert_eq!(
            payloads
                .iter()
                .map(StorageRequest::byte_count)
                .sum::<usize>(),
            2048
        );
        let (homes, retirement) = checkpoint.into_parts();
        let JournalRetirement::Retain(next) = retirement else {
            return Err(Error::JournalCorrupt);
        };
        assert_eq!(next.0.superblock.start(), 14);
        assert_eq!(overlay.len(), 2);
        let [StorageRequest::Write { offset, buffer, .. }] = homes.as_slice() else {
            return Err(Error::DeviceIo);
        };
        assert_eq!(offset.get(), 5120);
        assert_eq!(buffer.get(..1024), Some([3_u8; 1024].as_slice()));
        assert_eq!(buffer.get(1024..), Some([2_u8; 1024].as_slice()));
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

#[test]
fn repeated_home_updates_consume_the_full_replay_interval_across_wrap() {
    let outcome = (|| -> Result<()> {
        let journal = internal_journal(2046, 2048)?;
        let image = |block, byte| JournalBlock::new(BlockAddress::new(block), vec![byte; 1024]);
        let mut prepared = journal.data.prepare_full_commit(
            journal.data.geometry.block_size,
            vec![image(5, 1), image(6, 2)],
            JournalTailPublication::AdvanceCheckpoint,
            JournalOverlayPolicy::Publish,
        )?;
        // Four blocks for the first transaction, then 340 three-block transactions.
        // Only two destinations need home images throughout the entire 1 MiB log.
        for index in 0..340 {
            let (_, _, _, overlay, checkpoint) = prepared.into_parts();
            let (_, retirement) = checkpoint.into_parts();
            let window =
                AppendWindow::prepare(&retirement, overlay.len())?.ok_or(Error::JournalCorrupt)?;
            if index == 339 {
                assert!(!window.fits(&overlay, &[image(5, 3), image(6, 4)]));
            }
            prepared = window.extend(&overlay, vec![image(5, if index == 339 { 7 } else { 3 })])?;
        }
        let (_, _, _, overlay, checkpoint) = prepared.into_parts();
        let (homes, retirement) = checkpoint.into_parts();
        assert!(AppendWindow::prepare(&retirement, overlay.len())?.is_none());
        let [StorageRequest::Write { buffer, .. }] = homes.as_slice() else {
            return Err(Error::DeviceIo);
        };
        assert_eq!(buffer.get(..1024), Some([7; 1024].as_slice()));
        assert_eq!(buffer.get(1024..), Some([2; 1024].as_slice()));
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}
