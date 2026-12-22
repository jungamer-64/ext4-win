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

use crate::disk::block::BlockAddress;
use crate::disk::endian::{DiskOffset, put_be_u32};
use crate::disk_format::superblock::RecoveryState;
use crate::{Error, Result};
use alloc::vec;
use alloc::vec::Vec;
use core::marker::PhantomData;

use super::super::tests::{TEST_UUID, partial_commit_block_fixture, test_external_journal};

#[test]
fn mmp_home_block_is_excluded_from_commit_and_recovery() {
    let outcome = (|| -> Result<()> {
        for block_log in [0, 2] {
            let mut journal =
                test_external_journal::<LoadedJournal>(block_log, 0, 64, 7, 3, 3, 100)?;
            journal.data.home_space.mmp = Some(BlockAddress::new(10));
            let block_size = journal.data.geometry.block_size;
            let width =
                usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
            for target in [9, 10, 11] {
                let metadata = [JournalBlock::new(
                    BlockAddress::new(target),
                    vec![0x41; width],
                )];
                let prepared = journal.data.prepare_transaction(block_size, &metadata);
                if target == 10 {
                    assert_eq!(prepared, Err(Error::JournalCorrupt));
                } else {
                    prepared?;
                }
            }
            // Independent JBD2 32-bit descriptor: one LAST_TAG entry and the zero UUID after it.
            let mut descriptor = vec![0_u8; width];
            for (offset, value) in [(0, 0xc03b_3998), (4, 1), (8, 7), (12, 10), (16, 8)] {
                put_be_u32(&mut descriptor, DiskOffset::new(offset), value)?;
            }
            let mut commit = vec![0_u8; width];
            for (offset, value) in [(0, 0xc03b_3998), (4, 2), (8, 7)] {
                put_be_u32(&mut commit, DiskOffset::new(offset), value)?;
            }
            let mut recovery =
                JournalRecoveryOperation::new(journal, RecoveryState::NeedsRecovery)?;
            recovery.scan_control_block(&descriptor)?;
            recovery.scan_control_block(&commit)?;
            recovery.finish_scan()?;
            assert_eq!(
                recovery.validate_or_replay_control_block(&descriptor),
                Err(Error::JournalCorrupt)
            );
            // Independent revoke vector: the counted 20-byte record contains one 32-bit target.
            let mut revoke = vec![0_u8; width];
            for (offset, value) in [(0, 0xc03b_3998), (4, 5), (8, 7), (12, 20), (16, 10)] {
                put_be_u32(&mut revoke, DiskOffset::new(offset), value)?;
            }
            assert_eq!(
                recovery.validate_or_replay_control_block(&revoke),
                Err(Error::JournalCorrupt)
            );
        }
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

#[test]
fn revoke_decisions_use_same_or_later_transaction_sequence() {
    let outcome = (|| -> Result<()> {
        let journal = test_external_journal::<LoadedJournal>(0, 0, 64, 7, 3, 3, 100)?;
        let mut operation = JournalRecoveryOperation::new(journal, RecoveryState::NeedsRecovery)?;
        operation.revokes = vec![
            RecoveryRevoke {
                block: BlockAddress::new(10),
                sequence: JournalSequence::new(8),
            },
            RecoveryRevoke {
                block: BlockAddress::new(11),
                sequence: JournalSequence::new(0),
            },
        ];
        assert!(operation.is_revoked(BlockAddress::new(10), JournalSequence::new(8)));
        assert!(operation.is_revoked(BlockAddress::new(10), JournalSequence::new(7)));
        assert!(!operation.is_revoked(BlockAddress::new(10), JournalSequence::new(9)));
        assert!(operation.is_revoked(BlockAddress::new(11), JournalSequence::new(u32::MAX)));
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

#[test]
fn recovery_accepts_authenticated_partial_commit_and_rejects_corruption() {
    let outcome = (|| -> Result<()> {
        let journal = test_external_journal::<LoadedJournal>(
            0,
            JBD2_FEATURE_INCOMPAT_CSUM_V3,
            64,
            17,
            3,
            3,
            100,
        )?;
        let metadata = [JournalBlock::new(BlockAddress::new(10), vec![0x44; 1024])];
        let data = [vec![0x44; 1024]];
        let descriptor = journal.data.encode_descriptor_block(
            JournalSequence::new(17),
            &metadata,
            &data,
            journal.data.geometry.block_size,
        )?;
        let commit = journal
            .data
            .encode_commit_block(JournalSequence::new(17), journal.data.geometry.block_size)?;

        let mut partial_recovery = JournalRecoveryOperation::new(
            Journal {
                data: journal.data.try_clone()?,
                state: PhantomData,
            },
            RecoveryState::NeedsRecovery,
        )?;
        partial_recovery.scan_control_block(&descriptor)?;
        partial_recovery.scan_control_block(&partial_commit_block_fixture()?)?;
        partial_recovery.finish_scan()?;
        assert_eq!(partial_recovery.summary.transactions, 1);
        assert_eq!(
            partial_recovery.summary.next_sequence,
            JournalSequence::new(18)
        );

        let mut torn = commit.clone();
        let checksum_byte = torn.get_mut(0x10).ok_or(Error::TruncatedStructure)?;
        *checksum_byte ^= 0x80;
        let mut torn_recovery = JournalRecoveryOperation::new(
            Journal {
                data: journal.data.try_clone()?,
                state: PhantomData,
            },
            RecoveryState::NeedsRecovery,
        )?;
        torn_recovery.scan_control_block(&descriptor)?;
        assert_eq!(
            torn_recovery.scan_control_block(&torn),
            Err(Error::ChecksumMismatch)
        );
        assert!(matches!(torn_recovery.phase, RecoveryPhase::Scan(_)));
        assert_eq!(torn_recovery.summary.transactions, 0);

        let mut committed = JournalRecoveryOperation::new(journal, RecoveryState::NeedsRecovery)?;
        committed.scan_control_block(&descriptor)?;
        committed.scan_control_block(&commit)?;
        committed.finish_scan()?;
        let mut corrupt_descriptor = descriptor;
        let tail = corrupt_descriptor
            .last_mut()
            .ok_or(Error::TruncatedStructure)?;
        *tail ^= 0x01;
        assert_eq!(
            committed.validate_or_replay_control_block(&corrupt_descriptor),
            Err(Error::ChecksumMismatch)
        );
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

#[test]
fn recovery_stops_before_a_missing_or_stale_commit() -> Result<()> {
    let journal = test_external_journal::<LoadedJournal>(
        0,
        JBD2_FEATURE_INCOMPAT_CSUM_V3,
        64,
        17,
        3,
        3,
        100,
    )?;
    let block_size = journal.data.geometry.block_size;
    let metadata = [JournalBlock::new(BlockAddress::new(10), vec![0x44; 1024])];
    let data = [vec![0x44; 1024]];
    let descriptor = journal.data.encode_descriptor_block(
        JournalSequence::new(17),
        &metadata,
        &data,
        block_size,
    )?;
    let mut commit = journal
        .data
        .encode_commit_block(JournalSequence::new(17), block_size)?;
    put_be_u32(&mut commit, DiskOffset::new(0x34), 123)?;
    put_be_u32(
        &mut commit,
        DiskOffset::new(JOURNAL_COMMIT_CHECKSUM_OFFSET),
        0,
    )?;
    let checksum = journal
        .data
        .block_checksum_with_zeroed(&commit, JOURNAL_COMMIT_CHECKSUM_OFFSET)?;
    put_be_u32(
        &mut commit,
        DiskOffset::new(JOURNAL_COMMIT_CHECKSUM_OFFSET),
        checksum,
    )?;
    let mut stale = journal
        .data
        .encode_commit_block(JournalSequence::new(18), block_size)?;
    *stale.get_mut(0x10).ok_or(Error::TruncatedStructure)? ^= 1;
    for tail in [vec![0; 1024], commit.clone(), stale] {
        let mut recovery = JournalRecoveryOperation::new(
            Journal {
                data: journal.data.try_clone()?,
                state: PhantomData,
            },
            RecoveryState::NeedsRecovery,
        )?;
        recovery.scan_control_block(&descriptor)?;
        recovery.scan_control_block(&commit)?;
        recovery.scan_control_block(&tail)?;
        assert!(matches!(recovery.phase, RecoveryPhase::Validate));
        assert_eq!(recovery.summary.transactions, 1);
        assert_eq!(recovery.summary.next_sequence, JournalSequence::new(18));
    }
    Ok(())
}

#[test]
fn recovery_replays_a_zero_valued_first_tag_for_block_zero() -> Result<()> {
    for incompat in [
        0,
        JBD2_FEATURE_INCOMPAT_64BIT,
        JBD2_FEATURE_INCOMPAT_CSUM_V2,
        JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_64BIT,
        JBD2_FEATURE_INCOMPAT_CSUM_V3,
        JBD2_FEATURE_INCOMPAT_CSUM_V3 | JBD2_FEATURE_INCOMPAT_64BIT,
    ] {
        let journal = test_external_journal::<LoadedJournal>(2, incompat, 64, 17, 3, 3, 100)?;
        let block_size = journal.data.geometry.block_size;
        let block_bytes =
            usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        let metadata = [
            JournalBlock::new(BlockAddress::new(0), vec![0x11; block_bytes]),
            JournalBlock::new(BlockAddress::new(20), vec![0x22; block_bytes]),
        ];
        let data = [vec![0x11; block_bytes], vec![0x22; block_bytes]];
        let mut descriptor = journal.data.encode_descriptor_block(
            JournalSequence::new(17),
            &metadata,
            &data,
            block_size,
        )?;
        let (checksum_offset, checksum_width) = if journal.data.profile.has_csum_v3() {
            (12_usize, 4_usize)
        } else {
            (4, 2)
        };
        let checksum_start = JOURNAL_HEADER_BYTES
            .checked_add(checksum_offset)
            .ok_or(Error::ArithmeticOverflow)?;
        let checksum_end = checksum_start
            .checked_add(checksum_width)
            .ok_or(Error::ArithmeticOverflow)?;
        descriptor
            .get_mut(checksum_start..checksum_end)
            .ok_or(Error::TruncatedStructure)?
            .fill(0);
        journal.data.write_block_tail_checksum(&mut descriptor)?;
        let commit = journal
            .data
            .encode_commit_block(JournalSequence::new(17), block_size)?;

        let mut recovery = JournalRecoveryOperation::new(journal, RecoveryState::NeedsRecovery)?;
        recovery.scan_control_block(&descriptor)?;
        recovery.scan_control_block(&commit)?;
        recovery.finish_scan()?;
        assert_eq!(recovery.summary.transactions, 1, "incompat {incompat:#x}");
        assert_eq!(recovery.summary.next_sequence, JournalSequence::new(18));
        recovery.validate_or_replay_control_block(&descriptor)?;
        let homes: Vec<BlockAddress> = recovery.tags.iter().map(|tag| tag.home).collect();
        assert_eq!(
            homes,
            [BlockAddress::new(0), BlockAddress::new(20)],
            "incompat {incompat:#x}"
        );
    }
    Ok(())
}

/// Linux leaves the UUID after the first tag zero although the journal superblock has one, and a
/// first mount after formatting can crash before the revoke feature reaches the superblock.
#[test]
fn recovery_applies_linux_tags_and_revokes_without_superblock_evidence() -> Result<()> {
    for incompat in [
        0,
        JBD2_FEATURE_INCOMPAT_64BIT,
        JBD2_FEATURE_INCOMPAT_CSUM_V2,
        JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_64BIT,
        JBD2_FEATURE_INCOMPAT_CSUM_V3,
        JBD2_FEATURE_INCOMPAT_CSUM_V3 | JBD2_FEATURE_INCOMPAT_64BIT,
    ] {
        let journal = test_external_journal::<LoadedJournal>(0, incompat, 64, 17, 3, 3, 100)?;
        let block_size = journal.data.geometry.block_size;
        let sequence = JournalSequence::new(17);
        let metadata = [
            JournalBlock::new(BlockAddress::new(20), vec![0x11; 1024]),
            JournalBlock::new(BlockAddress::new(21), vec![0x22; 1024]),
        ];
        let data = [vec![0x11; 1024], vec![0x22; 1024]];
        let mut descriptor = journal
            .data
            .encode_descriptor_block(sequence, &metadata, &data, block_size)?;
        let uuid_start = JOURNAL_HEADER_BYTES
            .checked_add(journal.data.descriptor_tag_size())
            .ok_or(Error::ArithmeticOverflow)?;
        let uuid = descriptor
            .get_mut(uuid_start..)
            .and_then(|rest| rest.get_mut(..TEST_UUID.len()))
            .ok_or(Error::TruncatedStructure)?;
        assert_eq!(uuid, TEST_UUID);
        uuid.fill(0);
        journal.data.write_block_tail_checksum(&mut descriptor)?;

        let mut revoke = vec![0_u8; 1024];
        let (used, target_offset) = if journal.data.profile.has_64bit() {
            (24, 20)
        } else {
            (20, 16)
        };
        for (offset, value) in [
            (0, 0xc03b_3998),
            (4, 5),
            (8, 17),
            (12, used),
            (target_offset, 20),
        ] {
            put_be_u32(&mut revoke, DiskOffset::new(offset), value)?;
        }
        journal.data.write_block_tail_checksum(&mut revoke)?;
        let commit = journal.data.encode_commit_block(sequence, block_size)?;

        let mut recovery = JournalRecoveryOperation::new(journal, RecoveryState::NeedsRecovery)?;
        for block in [&revoke, &descriptor, &commit] {
            recovery.scan_control_block(block)?;
        }
        recovery.finish_scan()?;
        assert_eq!(recovery.summary.transactions, 1, "incompat {incompat:#x}");
        recovery.validate_or_replay_control_block(&revoke)?;
        recovery.validate_or_replay_control_block(&descriptor)?;
        let homes: Vec<BlockAddress> = recovery.tags.iter().map(|tag| tag.home).collect();
        assert_eq!(
            homes,
            [BlockAddress::new(20), BlockAddress::new(21)],
            "incompat {incompat:#x}"
        );
        assert!(recovery.is_revoked(BlockAddress::new(20), sequence));
        assert!(!recovery.is_revoked(BlockAddress::new(21), sequence));
    }
    Ok(())
}

#[test]
fn primary_repair_requires_committed_replacement_authority() {
    let outcome = (|| -> Result<()> {
        let clean = test_external_journal::<LoadedJournal>(
            0,
            JBD2_FEATURE_INCOMPAT_CSUM_V3,
            64,
            17,
            0,
            3,
            100,
        )?;
        assert!(matches!(
            JournalRecoveryOperation::repairing_primary(clean, crate::MountAccess::ReadWrite),
            Err(Error::ChecksumMismatch)
        ));

        let dirty = test_external_journal::<LoadedJournal>(
            0,
            JBD2_FEATURE_INCOMPAT_CSUM_V3,
            64,
            17,
            3,
            3,
            100,
        )?;
        let mut recovery =
            JournalRecoveryOperation::repairing_primary(dirty, crate::MountAccess::ReadWrite)?;
        assert_eq!(
            recovery.prepare_replay_and_clean(),
            Err(Error::ChecksumMismatch)
        );
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

#[test]
fn recovery_reserves_bounded_address_memory_before_validation() {
    let outcome = (|| -> Result<()> {
        let journal = test_external_journal::<LoadedJournal>(0, 0, 64, 5, 3, 3, 100)?;
        let mut operation = JournalRecoveryOperation::new(journal, RecoveryState::NeedsRecovery)?;
        operation.summary.max_transaction_tags = usize::MAX;
        assert_eq!(operation.finish_scan(), Err(Error::OutOfMemory));
        assert!(matches!(operation.phase, RecoveryPhase::Scan(_)));
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

#[test]
fn empty_journal_completes_without_a_transfer_buffer() -> Result<()> {
    for read_only in [false, true] {
        for state in [RecoveryState::Clean, RecoveryState::NeedsRecovery] {
            let journal = test_external_journal::<LoadedJournal>(
                2,
                JBD2_FEATURE_INCOMPAT_CSUM_V3,
                64,
                17,
                0,
                3,
                100,
            )?;
            let cursor = journal.data.cursor;
            let raw = journal.data.superblock.raw.as_ptr();
            let mut operation = if read_only {
                JournalRecoveryOperation::read_only_mount(journal, state)?
            } else {
                JournalRecoveryOperation::new(journal, state)?
            };
            assert!(matches!(operation.phase, RecoveryPhase::Complete));
            assert!(operation.buffer.is_none());
            assert!(operation.next_request()?.is_none());
            assert!(operation.next_request()?.is_none());
            let JournalRecoveryCompletion::Clean(clean) = operation.into_recovered()? else {
                return Err(Error::JournalCorrupt);
            };
            assert_eq!(clean.data.cursor, cursor);
            assert_eq!(clean.data.superblock.raw.as_ptr(), raw);
        }
    }
    Ok(())
}

#[test]
fn read_only_discard_still_reads_the_nonempty_log_start() -> Result<()> {
    let journal = test_external_journal::<LoadedJournal>(
        2,
        JBD2_FEATURE_INCOMPAT_CSUM_V3,
        64,
        17,
        3,
        3,
        100,
    )?;
    let block_size = journal.data.geometry.block_size;
    let offset_expected = journal
        .data
        .offset_of(journal.data.cursor.head, block_size)?;
    let mut operation = JournalRecoveryOperation::read_only_mount(journal, RecoveryState::Clean)?;
    assert!(matches!(operation.phase, RecoveryPhase::Scan(_)));
    assert_eq!(operation.policy, RecoveryPolicy::Discard);
    let Some(StorageRequest::Read {
        scope: crate::StorageReadScope::Required,
        target,
        offset,
        buffer,
    }) = operation.next_request()?
    else {
        return Err(Error::DeviceIo);
    };
    assert_eq!(target, StorageTarget::ExternalJournal);
    assert_eq!(offset, offset_expected);
    assert_eq!(buffer.len(), 4096);
    assert!(operation.buffer.is_none());
    Ok(())
}

#[test]
fn terminal_recovery_releases_scan_storage_before_durability_requests() -> Result<()> {
    use crate::{CompletedStorageTransfer, StorageCompletion};

    for discard in [false, true] {
        let journal = test_external_journal::<Checkpointed>(
            2,
            JBD2_FEATURE_INCOMPAT_CSUM_V3,
            64,
            16,
            0,
            3,
            100,
        )?;
        let block_size = journal.data.geometry.block_size;
        let full = journal.prepare_commit(
            block_size,
            vec![JournalBlock::new(BlockAddress::new(10), vec![0x44; 4096])],
        )?;
        let loaded = test_external_journal::<LoadedJournal>(
            2,
            JBD2_FEATURE_INCOMPAT_CSUM_V3,
            64,
            17,
            3,
            3,
            100,
        )?;
        let mut recovery = if discard {
            JournalRecoveryOperation::read_only_mount(loaded, RecoveryState::Clean)?
        } else {
            JournalRecoveryOperation::new(loaded, RecoveryState::NeedsRecovery)?
        };
        // Model retained spare workspace even when this transaction has no revokes.
        recovery
            .revokes
            .try_reserve_exact(1)
            .map_err(|_| Error::OutOfMemory)?;
        let mut terminal = Vec::new();
        while let Some(mut request) = recovery.next_request()? {
            match &mut request {
                StorageRequest::Read { offset, buffer, .. } => {
                    assert!(terminal.is_empty() || terminal == ["home write"]);
                    buffer.fill(0);
                    if *offset == full.commit_write.offset {
                        memory::copy_exact(buffer, &full.commit_write.bytes)?;
                    } else if let Some(bytes) =
                        super::super::tests::persisted_bytes(&full.precommit, *offset, buffer.len())
                    {
                        memory::copy_exact(buffer, bytes)?;
                    }
                }
                StorageRequest::Write {
                    target: StorageTarget::Filesystem,
                    offset,
                    buffer,
                } => {
                    assert!(!discard);
                    assert!(terminal.is_empty());
                    assert_eq!(offset.get(), 10 * 4096);
                    assert!(buffer.iter().all(|byte| *byte == 0x44));
                    assert!(recovery.tags.capacity() > 0);
                    assert!(recovery.revokes.capacity() > 0);
                    terminal.push("home write");
                }
                StorageRequest::Flush {
                    target: StorageTarget::Filesystem,
                } => {
                    assert_eq!(terminal, ["home write"]);
                    assert!(recovery.buffer.is_none());
                    assert_eq!(recovery.tags.capacity(), 0);
                    assert_eq!(recovery.revokes.capacity(), 0);
                    terminal.push("home flush");
                }
                StorageRequest::Write {
                    target: StorageTarget::ExternalJournal,
                    ..
                } => {
                    assert!(recovery.buffer.is_none());
                    assert_eq!(recovery.tags.capacity(), 0);
                    assert_eq!(recovery.revokes.capacity(), 0);
                    terminal.push("journal write");
                }
                StorageRequest::Flush {
                    target: StorageTarget::ExternalJournal,
                } => {
                    terminal.push("journal flush");
                }
            }
            let length = request.byte_count();
            recovery.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                length,
            ))?;
        }
        let expected: &[_] = if discard {
            &["journal write", "journal flush"]
        } else {
            &["home write", "home flush", "journal write", "journal flush"]
        };
        assert_eq!(terminal, expected);
        let JournalRecoveryCompletion::Clean(clean) = recovery.into_recovered()? else {
            return Err(Error::JournalCorrupt);
        };
        assert_eq!(clean.data.cursor.sequence, JournalSequence::new(18));
        assert_eq!(clean.data.superblock.start(), 0);
    }
    Ok(())
}
