#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

use crate::disk_format::extent::{Extent, ExtentLength, LogicalBlock};

use super::backing::ExternalJournalLayout;
use super::*;

use crate::disk::block::{BlockAddress, BlockSize};
use crate::disk::endian::{DiskOffset, put_be_u32};
use crate::disk_format::superblock::RecoveryState;
use crate::{Error, Result};
use alloc::vec;
use alloc::vec::Vec;
use core::marker::PhantomData;

/// Supplies a recovery read from the exact byte range already written to the fixture journal.
pub(super) fn persisted_bytes(
    writes: &[StorageRequest],
    offset: ByteOffset,
    length: usize,
) -> Option<&[u8]> {
    writes.iter().find_map(|request| {
        let StorageRequest::Write {
            target: StorageTarget::ExternalJournal,
            offset: start,
            buffer,
        } = request
        else {
            return None;
        };
        let relative = usize::try_from(offset.get().checked_sub(start.get())?).ok()?;
        buffer.get(relative..)?.get(..length)
    })
}

/// Stable UUID used by private JBD2 wire fixtures.
pub(super) const TEST_UUID: [u8; 16] = [
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F,
];

/// HEAD, inode 12 with a 128-byte record, and a tail for TID 8.
/// The CRC is a known answer over the first 156 bytes.
fn inode_delta_block() -> [u8; 4096] {
    let mut block = [0; 4096];
    for (target, value) in block.iter_mut().zip([
        9, 0, 8, 0, 0, 0, 0, 0, 8, 0, 0, 0, 6, 0, 132, 0, 12, 0, 0, 0,
    ]) {
        *target = value;
    }
    for (target, value) in block.iter_mut().skip(148).zip([8, 0, 104, 15, 8, 0, 0, 0]) {
        *target = value;
    }
    for (target, value) in block.iter_mut().skip(156).zip(0xdbfe1c9e_u32.to_le_bytes()) {
        *target = value;
    }
    block
}

#[test]
fn semantic_recovery_obligation_survives_the_consuming_read_handoff() {
    let result = (|| -> Result<()> {
        use super::JournalRecoveryCompletion;
        use crate::{CompletedStorageTransfer, StorageCompletion, StorageRequest};
        let journal = test_external_journal::<LoadedJournal>(
            2,
            JBD2_FEATURE_INCOMPAT_FAST_COMMIT,
            512,
            8,
            2,
            2,
            1000,
        )?;
        let size = journal.data.geometry.block_size;
        let data = inode_delta_block();
        for change_reread in [false, true] {
            let mut operation = JournalRecoveryOperation::new(
                Journal {
                    data: journal.data.try_clone()?,
                    state: PhantomData,
                },
                RecoveryState::NeedsRecovery,
            )?;
            let mut delta_reads = 0_usize;
            let outcome = loop {
                let Some(mut request) = operation.next_request()? else {
                    break Ok(());
                };
                let StorageRequest::Read { offset, buffer, .. } = &mut request else {
                    return Err(Error::JournalCorrupt);
                };
                buffer.fill(0);
                if offset.get() == 257 * 4096 {
                    delta_reads = delta_reads
                        .checked_add(1)
                        .ok_or(Error::ArithmeticOverflow)?;
                    crate::memory::copy_exact(buffer, &data)?;
                    if change_reread && delta_reads == 2 {
                        *buffer.get_mut(24).ok_or(Error::JournalCorrupt)? ^= 1;
                    }
                }
                let length = request.byte_count();
                if let Err(error) = operation.complete(StorageCompletion::success(
                    CompletedStorageTransfer::from_request(request),
                    length,
                )) {
                    break Err(error);
                }
            };
            assert_eq!(delta_reads, 2);
            if change_reread {
                assert_eq!(outcome, Err(Error::ChecksumMismatch));
            } else {
                outcome?;
                let JournalRecoveryCompletion::Deltas(seed) = operation.into_recovered()? else {
                    return Err(Error::JournalCorrupt);
                };
                assert_eq!(seed.program().records().len(), 1);
                let full = seed.into_candidate_journal().prepare_checkpoint_commit(
                    size,
                    vec![JournalBlock::new(BlockAddress::new(10), vec![0x44; 4096])],
                )?;
                assert!(full.overlay.is_empty());
                let JournalRetirement::Clear { successor, .. } = full.checkpoint.retirement else {
                    return Err(Error::JournalCorrupt);
                };
                assert_eq!(successor.0.cursor.sequence, JournalSequence::new(9));
            }
        }
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn checkpoint_batches_adjacent_unescaped_homes_without_touching_gaps() {
    let result = (|| -> Result<()> {
        let journal = test_external_journal::<Checkpointed>(
            2,
            JBD2_FEATURE_INCOMPAT_CSUM_V3,
            512,
            7,
            0,
            2,
            1000,
        )?;
        let size = journal.data.geometry.block_size;
        let mut magic = vec![0x22; 4096];
        put_be_u32(&mut magic, disk_offset(0), JBD2_MAGIC)?;
        let source = vec![
            JournalBlock::new(BlockAddress::new(11), magic),
            JournalBlock::new(BlockAddress::new(13), vec![0x33; 4096]),
            JournalBlock::new(BlockAddress::new(10), vec![0x11; 4096]),
        ];
        let published = journal.prepare_commit(size, source.clone())?;
        assert_eq!(published.overlay, source);
        for plan in [
            published,
            journal.prepare_checkpoint_commit(size, source.clone())?,
        ] {
            let [
                StorageRequest::Write {
                    target: StorageTarget::Filesystem,
                    offset: pair,
                    buffer,
                },
                StorageRequest::Write {
                    target: StorageTarget::Filesystem,
                    offset: last,
                    buffer: tail,
                },
            ] = plan.checkpoint.home_writes.as_slice()
            else {
                return Err(Error::DeviceIo);
            };
            let [second, separated, first] = source.as_slice() else {
                return Err(Error::DeviceIo);
            };
            assert_eq!(*pair, size.offset_of(first.block())?);
            assert_eq!(buffer.get(..4096), Some(first.bytes()));
            assert_eq!(buffer.get(4096..), Some(second.bytes()));
            assert_eq!(*last, size.offset_of(separated.block())?);
            assert_eq!(tail.as_slice(), separated.bytes());
        }
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn checkpoint_only_plans_move_unescaped_images_and_preserve_requests() {
    /// Compare transfer kind, target, offset, length, and the complete wire image.
    fn wire(request: &StorageRequest) -> (StorageRequestIdentity, &[u8]) {
        let bytes = match request {
            StorageRequest::Write { buffer, .. } | StorageRequest::Read { buffer, .. } => {
                buffer.as_slice()
            }
            StorageRequest::Flush { .. } => &[],
        };
        (StorageRequestIdentity::from_request(request), bytes)
    }

    let result = (|| -> Result<()> {
        let journal = test_external_journal::<Checkpointed>(
            2,
            JBD2_FEATURE_INCOMPAT_CSUM_V3 | JBD2_FEATURE_INCOMPAT_FAST_COMMIT,
            512,
            7,
            0,
            2,
            1000,
        )?;
        let size = journal.data.geometry.block_size;
        let mut magic = vec![0x44; 4096];
        put_be_u32(&mut magic, disk_offset(0), JBD2_MAGIC)?;
        let source = vec![
            JournalBlock::new(BlockAddress::new(10), magic),
            JournalBlock::new(BlockAddress::new(14), vec![0x55; 4096]),
        ];
        let published = journal.prepare_commit(size, source.clone())?;
        assert_eq!(published.overlay, source);
        let [
            _,
            StorageRequest::Write {
                target: StorageTarget::ExternalJournal,
                offset,
                buffer,
            },
        ] = published.precommit.as_slice()
        else {
            return Err(Error::DeviceIo);
        };
        assert_eq!(offset.get(), 2 * 4096);
        assert_eq!(buffer.len(), 3 * 4096);
        assert_eq!(be_u32(buffer, disk_offset(4096))?, 0);
        assert_eq!(buffer.get(8192..), Some(&[0x55; 4096][..]));
        for tail in [
            JournalTailPublication::AdvanceCheckpoint,
            JournalTailPublication::RelocateRecoveryTail,
        ] {
            let images = source.clone();
            let [magic, plain] = images.as_slice() else {
                return Err(Error::DeviceIo);
            };
            let originals = [magic.bytes().as_ptr(), plain.bytes().as_ptr()];
            let plan = match tail {
                JournalTailPublication::AdvanceCheckpoint => {
                    journal.prepare_checkpoint_commit(size, images)?
                }
                JournalTailPublication::RelocateRecoveryTail => journal.data.prepare_full_commit(
                    size,
                    images,
                    tail,
                    JournalOverlayPolicy::CheckpointOnly,
                )?,
            };
            assert!(plan.overlay.is_empty());
            assert_eq!(plan.journal_target, published.journal_target);
            let (dirty, mut rest) = plan.precommit.split_first().ok_or(Error::DeviceIo)?;
            if tail == JournalTailPublication::RelocateRecoveryTail {
                let [StorageRequest::Flush { target }, after_barrier @ ..] = rest else {
                    return Err(Error::DeviceIo);
                };
                assert_eq!(*target, plan.journal_target);
                rest = after_barrier;
            }
            assert!(
                core::iter::once(dirty)
                    .chain(rest)
                    .map(wire)
                    .eq(published.precommit.iter().map(wire))
            );
            let write = |planned: &PlannedStorageWrite| (planned.target, planned.offset);
            assert_eq!(write(&plan.commit_write), write(&published.commit_write));
            assert_eq!(plan.commit_write.bytes, published.commit_write.bytes);
            let home = &plan.checkpoint;
            let reference = &published.checkpoint;
            assert!(
                home.home_writes
                    .iter()
                    .map(wire)
                    .eq(reference.home_writes.iter().map(wire))
            );
            assert_eq!(home.home_writes.len(), source.len());
            for ((request, image), original) in home.home_writes.iter().zip(&source).zip(originals)
            {
                let StorageRequest::Write {
                    target,
                    offset,
                    buffer,
                } = request
                else {
                    return Err(Error::DeviceIo);
                };
                assert_eq!(*target, StorageTarget::Filesystem);
                assert_eq!(*offset, size.offset_of(image.block())?);
                assert_eq!(buffer.as_slice(), image.bytes());
                assert_eq!(buffer.as_ptr(), original);
            }
            let JournalRetirement::Clear {
                write: clean,
                successor,
            } = &home.retirement
            else {
                return Err(Error::JournalCorrupt);
            };
            let JournalRetirement::Clear {
                write: expected,
                successor: expected_journal,
            } = &reference.retirement
            else {
                return Err(Error::JournalCorrupt);
            };
            assert_eq!(write(clean), write(expected));
            assert_eq!(clean.bytes, expected.bytes);
            assert_eq!(successor.0, expected_journal.0);
        }
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn committed_full_transaction_invalidates_the_earlier_delta_tid() {
    let result = (|| -> Result<()> {
        use super::{Checkpointed, JournalRecoveryCompletion};
        use crate::{CompletedStorageTransfer, StorageCompletion, StorageRequest, StorageTarget};
        let journal = test_external_journal::<Checkpointed>(
            2,
            JBD2_FEATURE_INCOMPAT_FAST_COMMIT,
            512,
            7,
            0,
            2,
            1000,
        )?;
        let size = journal.data.geometry.block_size;
        let old_delta = inode_delta_block();
        let full = journal.prepare_commit(
            size,
            vec![JournalBlock::new(BlockAddress::new(10), vec![0x44; 4096])],
        )?;
        let mut operation = JournalRecoveryOperation::new(
            test_external_journal::<LoadedJournal>(
                2,
                JBD2_FEATURE_INCOMPAT_FAST_COMMIT,
                512,
                8,
                2,
                2,
                1000,
            )?,
            RecoveryState::NeedsRecovery,
        )?;
        let mut homes = 0_usize;
        let mut delta_reads = 0_usize;
        while let Some(mut request) = operation.next_request()? {
            match &mut request {
                StorageRequest::Read { offset, buffer, .. } => {
                    buffer.fill(0);
                    if offset.get() == 257 * 4096 {
                        delta_reads = delta_reads
                            .checked_add(1)
                            .ok_or(Error::ArithmeticOverflow)?;
                        crate::memory::copy_exact(buffer, &old_delta)?;
                    } else if *offset == full.commit_write.offset {
                        crate::memory::copy_exact(buffer, &full.commit_write.bytes)?;
                    } else if let Some(bytes) =
                        persisted_bytes(&full.precommit, *offset, buffer.len())
                    {
                        crate::memory::copy_exact(buffer, bytes)?;
                    }
                }
                StorageRequest::Write {
                    target: StorageTarget::Filesystem,
                    offset,
                    buffer,
                } => {
                    assert_eq!(offset.get(), 10 * 4096);
                    assert!(buffer.iter().all(|byte| *byte == 0x44));
                    homes = homes.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                }
                StorageRequest::Write { .. } | StorageRequest::Flush { .. } => {}
            }
            let length = request.byte_count();
            operation.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                length,
            ))?;
        }
        assert_eq!(homes, 1);
        assert_eq!(delta_reads, 1);
        assert!(matches!(
            operation.into_recovered()?,
            JournalRecoveryCompletion::Clean(_)
        ));
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn full_and_delta_record_domains_share_only_backing_coverage() {
    let result = (|| -> Result<()> {
        let size = BlockSize::from_superblock_log(2)?;
        let mut raw = test_superblock(size, JBD2_FEATURE_INCOMPAT_FAST_COMMIT, 4096, 1, 9, 0, 1)?;
        let geometry = JournalGeometry::from_superblock(&raw, size, 4096, 1)?;
        assert_eq!(geometry.ring.maxlen, 3840);
        assert_eq!(geometry.ring.next(3839)?, 1);
        let area = geometry.fast_commits()?.ok_or(Error::UnsupportedJournal)?;
        assert_eq!((area.first, area.end), (3841, 4096));
        assert_eq!(geometry.backing().0, 4096);
        raw.start = 3840;
        assert_eq!(
            JournalGeometry::from_superblock(&raw, size, 4096, 1),
            Err(Error::UnsupportedJournal)
        );
        raw.start = 0;
        for reserved in [u32::MAX, 4096, 4095] {
            raw.fast_commit_blocks = reserved;
            assert_eq!(
                JournalGeometry::from_superblock(&raw, size, 4096, 1),
                Err(Error::UnsupportedJournal)
            );
        }
        raw.fast_commit_blocks = 1;
        let geometry = JournalGeometry::from_superblock(&raw, size, 4096, 1)?;
        let area = geometry.fast_commits()?.ok_or(Error::UnsupportedJournal)?;
        assert_eq!((area.first, area.end), (4096, 4096));
        raw.incompat = 0;
        raw.fast_commit_blocks = u32::MAX;
        let ordinary = JournalGeometry::from_superblock(&raw, size, 4096, 1)?;
        assert_eq!(ordinary.ring.maxlen, 4096);
        assert!(ordinary.fast_commits()?.is_none());
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

/// Builds one test JBD2 superblock domain value without passing through its wire parser.
/// # Errors
///
/// Returns an error when the block-sized retained image cannot be represented or allocated.
pub(super) fn test_superblock(
    block_size: BlockSize,
    incompat: u32,
    maxlen: u32,
    first: u32,
    sequence: u32,
    start: u32,
    head: u32,
) -> Result<JournalSuperblock> {
    Ok(JournalSuperblock {
        raw: vec![
            0_u8;
            usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?
        ],
        version: JournalSuperblockVersion::V2,
        block_size: block_size.bytes(),
        maxlen,
        first,
        sequence: JournalSequence::new(sequence),
        start,
        errno: 0,
        compat: 0,
        incompat,
        ro_compat: 0,
        uuid: TEST_UUID,
        checksum_type: JBD2_CHECKSUM_CRC32C,
        fast_commit_blocks: 0,
        head,
        nr_users: 1,
        first_user: TEST_UUID,
    })
}

/// A five-block ring leaves exactly two free blocks after one descriptor,
/// one payload and a commit. A successor commit may reuse the tail only
/// after its payload fence. Larger precommit transfers need an earlier fence.
#[test]
fn internal_checkpoint_protects_the_reachable_ring_until_tail_publication() {
    let result =
        (|| -> Result<()> {
            for start in [2, 5, 6] {
                let mut journal = test_external_journal::<Checkpointed>(
                    2,
                    JBD2_FEATURE_INCOMPAT_CSUM_V3,
                    7,
                    u32::MAX,
                    0,
                    start,
                    100,
                )?;
                journal.data.location = JournalLocation::Internal(
                    backing::InternalJournalLayout::new(&[test_extent(0, 7, 20)?], 7, 100)?,
                );
                let size = journal.data.geometry.block_size;
                let image = || JournalBlock::new(BlockAddress::new(10), vec![0x37; 4096]);
                let prior = journal.prepare_commit(size, vec![image()])?;
                let JournalRetirement::Retain(successor) = prior.checkpoint.retirement else {
                    return Err(Error::JournalCorrupt);
                };
                let next = successor.into_checkpointed();
                let fits = next.prepare_commit(size, vec![image()])?;
                assert!(fits.precommit.iter().all(|request| matches!(
                    request,
                    StorageRequest::Write {
                        target: StorageTarget::Filesystem,
                        ..
                    }
                )));
                assert_eq!(
                    fits.commit_write.offset,
                    journal.data.offset_of(start, size)?
                );
                let larger = next.prepare_commit(
                    size,
                    vec![
                        image(),
                        JournalBlock::new(BlockAddress::new(11), vec![0xb1; 4096]),
                    ],
                )?;
                let [
                    StorageRequest::Write { offset, .. },
                    StorageRequest::Flush {
                        target: StorageTarget::Filesystem,
                    },
                    StorageRequest::Write { .. },
                    ..,
                ] = larger.precommit.as_slice()
                else {
                    return Err(Error::JournalCorrupt);
                };
                assert_eq!(*offset, size.offset_of(BlockAddress::new(20))?);
                let close = next.prepare_checkpoint_commit(size, vec![image()])?;
                assert!(matches!(
                    close.checkpoint.retirement,
                    JournalRetirement::Clear { .. }
                ));
            }
            Ok(())
        })();
    assert_eq!(result, Ok(()));
}

/// Builds an identity-mapped external journal with a selected typestate.
/// # Errors
///
/// Returns an error for invalid block size, layout, profile, ring, cursor, or allocation.
pub(super) fn test_external_journal<State>(
    block_log: u32,
    incompat: u32,
    maxlen: u32,
    sequence: u32,
    start: u32,
    head: u32,
    filesystem_blocks: u64,
) -> Result<Journal<State>> {
    let block_size = BlockSize::from_superblock_log(block_log)?;
    let superblock_block = 1024_u32
        .checked_div(block_size.bytes())
        .and_then(|value| value.checked_add(1))
        .ok_or(Error::ArithmeticOverflow)?;
    let first = superblock_block
        .checked_add(1)
        .ok_or(Error::ArithmeticOverflow)?;
    let superblock = test_superblock(block_size, incompat, maxlen, first, sequence, start, head)?;
    let profile = JournalProfile::from_superblock(&superblock)?;
    let geometry = JournalGeometry::from_superblock(&superblock, block_size, maxlen, first)?;
    let ring = geometry.ring;
    let cursor = JournalCursor::from_superblock(&superblock, ring)?;
    Ok(Journal {
        data: JournalData {
            location: JournalLocation::External(ExternalJournalLayout::new(
                maxlen,
                superblock_block,
            )?),
            superblock,
            profile,
            geometry,
            cursor,
            home_space: super::FilesystemHomeSpace {
                uuid: crate::FilesystemUuid::from_bytes(TEST_UUID),
                block_size,
                block_count: filesystem_blocks,
                mmp: None,
            },
        },
        state: PhantomData,
    })
}

/// Builds a known-answer commit whose first sector is durable and later sector remains stale.
/// # Errors
///
/// Returns an error when fixed fixture fields fall outside the journal block.
pub(super) fn partial_commit_block_fixture() -> Result<Vec<u8>> {
    let mut block = vec![0_u8; 1024];
    crate::memory::copy_exact(
        block
            .get_mut(..JOURNAL_HEADER_BYTES)
            .ok_or(Error::TruncatedStructure)?,
        &[
            0xC0, 0x3B, 0x39, 0x98, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x11,
        ],
    )?;
    put_be_u32(
        &mut block,
        DiskOffset::new(JOURNAL_COMMIT_CHECKSUM_OFFSET),
        0xF3C6_0B55,
    )?;
    block
        .get_mut(512..)
        .ok_or(Error::TruncatedStructure)?
        .fill(0xA5);
    Ok(block)
}

#[test]
fn journal_profile_rejects_every_unsupported_feature_boundary() {
    let outcome = (|| -> Result<()> {
        let block_size = BlockSize::from_superblock_log(0)?;
        let mut cases = [
            (JBD2_FEATURE_COMPAT_CHECKSUM, 0, 0, 0, JBD2_CHECKSUM_CRC32C),
            (
                0,
                JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3,
                0,
                0,
                JBD2_CHECKSUM_CRC32C,
            ),
            (0, JBD2_FEATURE_INCOMPAT_ASYNC_COMMIT, 0, 0, 0),
            (0, 0x8000_0000, 0, 0, 0),
            (0, 0, 1, 0, 0),
            (0, 0, 0, 5, 0),
            (0, JBD2_FEATURE_INCOMPAT_CSUM_V3, 0, 0, 1),
        ];
        for (compat, incompat, ro_compat, errno, checksum_type) in &mut cases {
            let mut superblock = test_superblock(block_size, *incompat, 64, 2, 9, 0, 2)?;
            superblock.compat = *compat;
            superblock.ro_compat = *ro_compat;
            superblock.errno = *errno;
            superblock.checksum_type = *checksum_type;
            assert_eq!(
                JournalProfile::from_superblock(&superblock),
                Err(Error::UnsupportedJournal)
            );
        }

        for incompat in [
            0,
            JBD2_FEATURE_INCOMPAT_CSUM_V2,
            JBD2_FEATURE_INCOMPAT_CSUM_V3,
            JBD2_FEATURE_INCOMPAT_CSUM_V3
                | JBD2_FEATURE_INCOMPAT_64BIT
                | JBD2_FEATURE_INCOMPAT_REVOKE,
        ] {
            let superblock = test_superblock(block_size, incompat, 64, 2, 9, 0, 2)?;
            assert!(JournalProfile::from_superblock(&superblock).is_ok());
        }
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

#[test]
fn cursor_uses_start_for_dirty_and_head_for_clean_v2() {
    let outcome = (|| -> Result<()> {
        let block_size = BlockSize::from_superblock_log(0)?;
        let clean = test_superblock(block_size, 0, 32, 2, 41, 0, 9)?;
        let ring = JournalGeometry::from_superblock(&clean, block_size, 32, 2)?.ring;
        assert_eq!(
            JournalCursor::from_superblock(&clean, ring)?,
            JournalCursor {
                sequence: JournalSequence::new(42),
                head: 9,
            }
        );

        let never_started = test_superblock(block_size, 0, 32, 2, 1, 0, 0)?;
        assert_eq!(
            JournalCursor::from_superblock(&never_started, ring)?,
            JournalCursor {
                sequence: JournalSequence::new(2),
                head: 2,
            }
        );

        let dirty = test_superblock(block_size, 0, 32, 2, 41, 7, 9)?;
        assert_eq!(
            JournalCursor::from_superblock(&dirty, ring)?,
            JournalCursor {
                sequence: JournalSequence::new(41),
                head: 7,
            }
        );

        let mut v1 = clean;
        v1.version = JournalSuperblockVersion::V1;
        assert_eq!(
            JournalCursor::from_superblock(&v1, ring)?,
            JournalCursor {
                sequence: JournalSequence::new(42),
                head: 2,
            }
        );
        Ok(())
    })();
    assert_eq!(outcome, Ok(()));
}

/// Creates one initialized extent for internal-journal layout tests.
/// # Errors
///
/// Returns an error when `len` is not an encodable nonzero initialized extent length.
pub(super) fn test_extent(logical: u32, len: u16, physical: u64) -> Result<Extent> {
    Ok(Extent::initialized(
        LogicalBlock::from_u32(logical),
        ExtentLength::new(len)?,
        BlockAddress::new(physical),
    ))
}
