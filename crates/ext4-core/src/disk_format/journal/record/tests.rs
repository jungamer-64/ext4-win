use super::*;

use crate::disk::block::BlockAddress;
use crate::disk::endian::{DiskOffset, put_be_u16, put_be_u32};
use crate::{Error, Result};
use alloc::vec;

use super::super::tests::{TEST_UUID, partial_commit_block_fixture, test_external_journal};

/// # Panics
///
/// Panics when descriptor UUID ownership or `SAME_UUID` encoding differs from JBD2.
#[test]
fn every_descriptor_requires_an_explicit_first_uuid() {
    let outcome = (|| -> Result<()> {
        let journal = test_external_journal::<LoadedJournal>(0, 0, 64, 7, 0, 3, 1_000)?;
        let block_size = journal.data.geometry.block_size;
        let metadata = [
            JournalBlock::new(BlockAddress::new(20), vec![0x11; 1024]),
            JournalBlock::new(BlockAddress::new(21), vec![0x22; 1024]),
        ];
        let data = [vec![0x11; 1024], vec![0x22; 1024]];
        let descriptor = journal.data.encode_descriptor_block(
            JournalSequence::new(8),
            &metadata,
            &data,
            block_size,
        )?;
        let mut flags = [0_u32; 2];
        let mut count = 0_usize;
        journal.data.for_each_descriptor_tag(&descriptor, |tag| {
            let destination = flags.get_mut(count).ok_or(Error::JournalCorrupt)?;
            *destination = tag.flags;
            count = count.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
            Ok(())
        })?;
        assert_eq!(count, 2);
        assert_eq!(flags.first().copied(), Some(0));
        assert_eq!(
            flags.get(1).copied(),
            Some(JBD2_TAG_FLAG_SAME_UUID | JBD2_TAG_FLAG_LAST_TAG)
        );

        let mut invalid = descriptor;
        put_be_u16(
            &mut invalid,
            DiskOffset::new(
                JOURNAL_HEADER_BYTES
                    .checked_add(6)
                    .ok_or(Error::ArithmeticOverflow)?,
            ),
            u16::try_from(JBD2_TAG_FLAG_SAME_UUID | JBD2_TAG_FLAG_LAST_TAG)
                .map_err(|_| Error::ArithmeticOverflow)?,
        )?;
        assert_eq!(
            journal
                .data
                .for_each_descriptor_tag(&invalid, |_tag| Ok(())),
            Err(Error::JournalCorrupt)
        );
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

/// # Panics
///
/// Panics when the feature-dependent tag stride or first-tag UUID position differs from the
/// Linux `journal_tag_bytes()` wire contract.
#[test]
fn descriptor_tag_stride_matches_jbd2_feature_layout() {
    let outcome = (|| -> Result<()> {
        for (incompat, expected_tag_size) in [
            (0, 8_usize),
            (JBD2_FEATURE_INCOMPAT_64BIT, 12),
            (JBD2_FEATURE_INCOMPAT_CSUM_V2, 10),
            (
                JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_64BIT,
                14,
            ),
            (JBD2_FEATURE_INCOMPAT_CSUM_V3, 16),
            (
                JBD2_FEATURE_INCOMPAT_CSUM_V3 | JBD2_FEATURE_INCOMPAT_64BIT,
                16,
            ),
        ] {
            let journal = test_external_journal::<LoadedJournal>(0, incompat, 64, 7, 0, 3, 1_000)?;
            assert_eq!(journal.data.descriptor_tag_size(), expected_tag_size);
            let metadata = [JournalBlock::new(BlockAddress::new(20), vec![0x5A; 1024])];
            let data = [vec![0x5A; 1024]];
            let descriptor = journal.data.encode_descriptor_block(
                JournalSequence::new(8),
                &metadata,
                &data,
                journal.data.geometry.block_size,
            )?;
            let uuid_start = JOURNAL_HEADER_BYTES
                .checked_add(expected_tag_size)
                .ok_or(Error::ArithmeticOverflow)?;
            let uuid_end = uuid_start
                .checked_add(TEST_UUID.len())
                .ok_or(Error::ArithmeticOverflow)?;
            assert_eq!(
                descriptor.get(uuid_start..uuid_end),
                Some(TEST_UUID.as_slice())
            );
        }
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

/// # Panics
///
/// Panics when checksum-v2/v3 commit blocks populate the checksum-v1 metadata bytes.
#[test]
fn metadata_checksum_commit_header_keeps_v1_fields_zero() {
    let outcome = (|| -> Result<()> {
        for incompat in [JBD2_FEATURE_INCOMPAT_CSUM_V2, JBD2_FEATURE_INCOMPAT_CSUM_V3] {
            let journal = test_external_journal::<LoadedJournal>(0, incompat, 64, 7, 0, 3, 1_000)?;
            let commit = journal
                .data
                .encode_commit_block(JournalSequence::new(8), journal.data.geometry.block_size)?;
            assert_eq!(commit.get(0x0C..0x10), Some([0_u8; 4].as_slice()));
            journal
                .data
                .parse_commit_block(&commit, JournalSequence::new(8))?;

            let mut invalid = commit;
            *invalid.get_mut(0x0C).ok_or(Error::TruncatedStructure)? = 1;
            assert_eq!(
                journal
                    .data
                    .parse_commit_block(&invalid, JournalSequence::new(8)),
                Err(Error::JournalCorrupt)
            );
        }
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

/// # Panics
///
/// Panics when checksum-v2/v3 recovery rejects an authenticated partial commit or accepts a
/// corrupted persisted header.
#[test]
fn metadata_checksum_commit_accepts_only_authenticated_zero_filled_tail() {
    let outcome = (|| -> Result<()> {
        for incompat in [JBD2_FEATURE_INCOMPAT_CSUM_V2, JBD2_FEATURE_INCOMPAT_CSUM_V3] {
            let journal = test_external_journal::<LoadedJournal>(0, incompat, 64, 17, 3, 3, 1_000)?;
            let partial = partial_commit_block_fixture()?;
            assert_ne!(
                journal
                    .data
                    .block_checksum_with_zeroed(&partial, JOURNAL_COMMIT_CHECKSUM_OFFSET,)?,
                0xF3C6_0B55
            );
            journal
                .data
                .parse_commit_block(&partial, JournalSequence::new(17))?;

            let mut corrupted = partial_commit_block_fixture()?;
            let commit_second = corrupted.get_mut(0x30).ok_or(Error::TruncatedStructure)?;
            *commit_second ^= 0x01;
            assert_eq!(
                journal
                    .data
                    .parse_commit_block(&corrupted, JournalSequence::new(17)),
                Err(Error::ChecksumMismatch)
            );
        }
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

/// # Panics
///
/// Panics when a checksummed revoke block treats its block-end checksum tail as part of
/// `r_count` instead of an independent wire field.
#[test]
fn revoke_count_excludes_the_independent_checksum_tail() {
    let outcome = (|| -> Result<()> {
        for (incompat, address) in [
            (
                JBD2_FEATURE_INCOMPAT_REVOKE | JBD2_FEATURE_INCOMPAT_CSUM_V2,
                0x1234_u64,
            ),
            (
                JBD2_FEATURE_INCOMPAT_REVOKE
                    | JBD2_FEATURE_INCOMPAT_CSUM_V3
                    | JBD2_FEATURE_INCOMPAT_64BIT,
                0x1234_5678_9ABC_DEF0,
            ),
        ] {
            let journal =
                test_external_journal::<LoadedJournal>(0, incompat, 64, 7, 0, 3, u64::MAX)?;
            let entry_size = if journal.data.profile.has_64bit() {
                8
            } else {
                4
            };
            let used = 16_usize
                .checked_add(entry_size)
                .ok_or(Error::ArithmeticOverflow)?;
            let mut revoke = vec![0_u8; 1024];
            Jbd2Header {
                block_type: JBD2_REVOKE_BLOCK,
                sequence: 8,
            }
            .encode(&mut revoke)?;
            put_be_u32(
                &mut revoke,
                DiskOffset::new(JOURNAL_HEADER_BYTES),
                u32::try_from(used).map_err(|_| Error::ArithmeticOverflow)?,
            )?;
            if entry_size == 8 {
                crate::memory::copy_exact(
                    revoke.get_mut(16..24).ok_or(Error::TruncatedStructure)?,
                    &address.to_be_bytes(),
                )?;
            } else {
                put_be_u32(
                    &mut revoke,
                    DiskOffset::new(16),
                    u32::try_from(address).map_err(|_| Error::ArithmeticOverflow)?,
                )?;
            }
            journal.data.write_block_tail_checksum(&mut revoke)?;
            assert_eq!(journal.data.revoke_count_for_scan(&revoke), Ok(1));
            let mut decoded = None;
            journal.data.for_each_revoke(&revoke, |block| {
                decoded = Some(block);
                Ok(())
            })?;
            assert_eq!(decoded, Some(BlockAddress::new(address)));

            put_be_u32(&mut revoke, DiskOffset::new(JOURNAL_HEADER_BYTES), 1_021)?;
            assert_eq!(
                journal.data.revoke_count_for_scan(&revoke),
                Err(Error::JournalCorrupt)
            );
        }
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}
