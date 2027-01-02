//! JBD2 recovery against independently encoded records and selected crash persistence.

use super::fast_commit::{allocated, inject_range};
use super::session::close;
use super::*;

/// Block size and superblock offset for the tracked 4 KiB external journal fixture.
pub(super) const JOURNAL_SUPER: usize = 4096;
/// Filesystem block size for the external-journal fixture.
const BLOCK_BYTES: usize = 4096;
/// An otherwise unreferenced home block used to observe a replayed payload.
const PAYLOAD_HOME: u32 = 1001;

/// Overwrites a checked part of an independently encoded image.
/// # Errors
/// Returns an overflowing or truncated fixture field.
pub(super) fn put(bytes: &mut [u8], offset: usize, value: &[u8]) -> Result<()> {
    let end = offset.checked_add(value.len()).ok_or(Error::DeviceRange)?;
    for (to, from) in bytes
        .get_mut(offset..end)
        .ok_or(Error::DeviceRange)?
        .iter_mut()
        .zip(value)
    {
        *to = *from;
    }
    Ok(())
}

/// Reads a big-endian journal field independently of the production parser.
/// # Errors
/// Returns a malformed fixture coordinate or scalar.
pub(super) fn be32(bytes: &[u8], offset: usize) -> Result<u32> {
    let end = offset.checked_add(4).ok_or(Error::DeviceRange)?;
    Ok(u32::from_be_bytes(
        bytes
            .get(offset..end)
            .ok_or(Error::DeviceRange)?
            .try_into()
            .map_err(|_| Error::DeviceRange)?,
    ))
}

/// Converts a fixture block number into its byte offset.
/// # Errors
/// Rejects unrepresentable offsets.
fn block_offset(block: u32) -> Result<usize> {
    usize::try_from(block)
        .ok()
        .and_then(|block| block.checked_mul(BLOCK_BYTES))
        .ok_or(Error::DeviceRange)
}

/// Sets the selected tail and refreshes the checksum over the JBD2 superblock payload.
/// # Errors
/// Returns a truncated fixture header.
fn set_tail(journal: &mut [u8], start: u32, sequence: u32) -> Result<()> {
    let superblock = journal
        .get_mut(JOURNAL_SUPER..JOURNAL_SUPER + 1024)
        .ok_or(Error::DeviceRange)?;
    put(superblock, 0x18, &sequence.to_be_bytes())?;
    put(superblock, 0x1c, &start.to_be_bytes())?;
    put(superblock, 0xfc, &[0; 4])?;
    let checksum = fixture_crc32c(u32::MAX, superblock);
    put(superblock, 0xfc, &checksum.to_be_bytes())
}

/// Reads the UUID-derived checksum seed used by the fixture's v3 descriptor and commit records.
/// # Errors
/// Returns a truncated journal UUID.
fn journal_checksum_seed(journal: &[u8]) -> Result<u32> {
    let uuid = journal
        .get(JOURNAL_SUPER + 0x30..JOURNAL_SUPER + 0x40)
        .ok_or(Error::DeviceRange)?;
    Ok(fixture_crc32c(u32::MAX, uuid))
}

/// Encodes the common record header in a zeroed fixture block.
/// # Errors
/// Returns a truncated header field.
fn control_block(kind: u32, sequence: u32) -> Result<[u8; BLOCK_BYTES]> {
    let mut block = [0; BLOCK_BYTES];
    put(&mut block, 0, &0xc03b_3998_u32.to_be_bytes())?;
    put(&mut block, 4, &kind.to_be_bytes())?;
    put(&mut block, 8, &sequence.to_be_bytes())?;
    Ok(block)
}

/// Writes a v3 commit block at the specified logical position.
/// # Errors
/// Returns fixture range or checksum-field failure.
fn write_commit(journal: &mut [u8], logical: u32, sequence: u32) -> Result<()> {
    let mut block = control_block(2, sequence)?;
    let checksum = fixture_crc32c(journal_checksum_seed(journal)?, &block);
    put(&mut block, 16, &checksum.to_be_bytes())?;
    put(journal, block_offset(logical)?, &block)
}

/// Writes a contiguous descriptor, payload and commit. The tag explicitly carries its journal UUID.
/// # Errors
/// Returns an unrepresentable or truncated fixture range.
fn write_single_payload_transaction(
    journal: &mut [u8],
    start: u32,
    sequence: u32,
    home: u32,
    payload: &[u8; BLOCK_BYTES],
) -> Result<()> {
    write_home_images_transaction(journal, start, sequence, home, &[payload])
}

/// Writes one descriptor that logs every image for the same home, in order, and its commit.
/// # Errors
/// Returns an unrepresentable or truncated fixture range.
fn write_home_images_transaction(
    journal: &mut [u8],
    start: u32,
    sequence: u32,
    home: u32,
    images: &[&[u8; BLOCK_BYTES]],
) -> Result<()> {
    let seed = journal_checksum_seed(journal)?;
    let uuid = journal
        .get(JOURNAL_SUPER + 0x30..JOURNAL_SUPER + 0x40)
        .ok_or(Error::DeviceRange)?
        .to_vec();
    let mut descriptor = control_block(1, sequence)?;
    let mut logical = start;
    let tags = descriptor.get_mut(12..).ok_or(Error::DeviceRange)?;
    for (index, (tag, image)) in tags
        .as_chunks_mut::<32>()
        .0
        .iter_mut()
        .zip(images)
        .enumerate()
    {
        // Every tag carries its UUID; only the last one has LAST_TAG.
        let last = images.len().checked_sub(1) == Some(index);
        let flags = if last { 8_u32 } else { 0 };
        put(tag, 0, &home.to_be_bytes())?;
        put(tag, 4, &flags.to_be_bytes())?;
        let checksum = fixture_crc32c(
            fixture_crc32c(seed, &sequence.to_be_bytes()),
            image.as_slice(),
        );
        put(tag, 12, &checksum.to_be_bytes())?;
        put(tag, 16, &uuid)?;
        logical = logical.checked_add(1).ok_or(Error::DeviceRange)?;
        put(journal, block_offset(logical)?, image.as_slice())?;
    }
    let tail = fixture_crc32c(seed, &descriptor);
    put(&mut descriptor, BLOCK_BYTES - 4, &tail.to_be_bytes())?;
    put(journal, block_offset(start)?, &descriptor)?;
    write_commit(
        journal,
        logical.checked_add(1).ok_or(Error::DeviceRange)?,
        sequence,
    )
}

/// Data journaling can log one home through its file mapping and again through the device.
#[test]
fn the_last_image_of_a_home_wins_within_one_transaction() -> Result<()> {
    for access in JOURNALED_MODES {
        let mut fixture = Fixture::new()?;
        let file = fixture.a;
        let marker = [0x5c; BLOCK_BYTES];
        fixture.mutate(|pass| {
            let file = pass.file(file)?;
            pass.write_file_range(file, FileOffset::ZERO, &marker)
        })?;
        let home = fixture
            .disk
            .filesystem
            .as_chunks::<BLOCK_BYTES>()
            .0
            .iter()
            .position(|block| *block == marker)
            .ok_or(Error::DeviceRange)?;
        let home = u32::try_from(home).map_err(|_| Error::ArithmeticOverflow)?;
        let journal = &mut fixture.disk.journal;
        let first = be32(
            journal.get(JOURNAL_SUPER..).ok_or(Error::DeviceRange)?,
            0x14,
        )?;
        set_tail(journal, first, 79)?;
        write_home_images_transaction(
            journal,
            first,
            79,
            home,
            &[&[0x31; BLOCK_BYTES], &[0x32; BLOCK_BYTES]],
        )?;
        let (profile, epoch, coordinator, _mmp) = fixture.disk.mount(access)?.into_parts();
        fixture.profile = profile;
        fixture.cache = MetadataCache::try_new(&epoch)?;
        fixture.epoch = epoch;
        fixture.coordinator = coordinator;
        let mut actual = [0; BLOCK_BYTES];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
            ReadBytes::from_usize(BLOCK_BYTES)
        );
        assert!(actual.iter().all(|&byte| byte == 0x32));
    }
    Ok(())
}

#[test]
fn damaged_descriptor_is_distinguished_from_an_incomplete_transaction() -> Result<()> {
    let mount_access = MountAccess::ReadOnly {
        recovery: ReadOnlyRecovery::Replay,
    };
    for (field, bit) in [(28, 1), (19, 8)] {
        for committed in [true, false] {
            let mut fixture = Fixture::new()?;
            let journal = &mut fixture.disk.journal;
            let first = be32(
                journal.get(JOURNAL_SUPER..).ok_or(Error::DeviceRange)?,
                0x14,
            )?;
            set_tail(journal, first, 79)?;
            write_single_payload_transaction(
                journal,
                first,
                79,
                PAYLOAD_HOME,
                &[0x91; BLOCK_BYTES],
            )?;
            let descriptor_byte = block_offset(first)?
                .checked_add(field)
                .ok_or(Error::DeviceRange)?;
            *journal.get_mut(descriptor_byte).ok_or(Error::DeviceRange)? ^= bit;
            if !committed {
                let commit = first.checked_add(2).ok_or(Error::DeviceRange)?;
                put(journal, block_offset(commit)?, &[0; BLOCK_BYTES])?;
            }
            let before = fixture.disk.storage_effects;
            let result = fixture.disk.mount(mount_access);
            let tail = be32(
                fixture
                    .disk
                    .journal
                    .get(JOURNAL_SUPER..)
                    .ok_or(Error::DeviceRange)?,
                0x1c,
            )?;
            if committed {
                assert!(matches!(result, Err(Error::ChecksumMismatch)));
                assert_eq!(tail, first);
                assert_eq!(fixture.disk.storage_effects, before);
            } else {
                result?;
                assert_eq!(tail, 0);
            }
        }
    }
    Ok(())
}

#[test]
fn invalid_revoke_count_preserves_the_committed_log() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let journal = &mut fixture.disk.journal;
    let superblock = journal.get(JOURNAL_SUPER..).ok_or(Error::DeviceRange)?;
    let first = be32(superblock, 0x14)?;
    let features = be32(superblock, 0x28)? | 1;
    put(journal, JOURNAL_SUPER + 0x28, &features.to_be_bytes())?;
    set_tail(journal, first, 79)?;
    // A zero r_count cannot cover even the revoke header.
    put(journal, block_offset(first)?, &control_block(5, 79)?)?;
    write_commit(journal, first.checked_add(1).ok_or(Error::DeviceRange)?, 79)?;
    let before = fixture.disk.storage_effects;
    let result = fixture.disk.mount(MountAccess::ReadOnly {
        recovery: ReadOnlyRecovery::Replay,
    });
    assert!(matches!(result, Err(Error::JournalCorrupt)));
    assert_eq!(fixture.disk.storage_effects, before);
    Ok(())
}

#[test]
fn empty_commit_advances_recovery_to_its_successor() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let journal = &mut fixture.disk.journal;
    let first = be32(
        journal.get(JOURNAL_SUPER..).ok_or(Error::DeviceRange)?,
        0x14,
    )?;
    set_tail(journal, first, 79)?;
    write_commit(journal, first, 79)?;
    let payload = [0x91; BLOCK_BYTES];
    write_single_payload_transaction(
        journal,
        first.checked_add(1).ok_or(Error::DeviceRange)?,
        80,
        PAYLOAD_HOME,
        &payload,
    )?;
    fixture.disk.mount(MountAccess::ReadOnly {
        recovery: ReadOnlyRecovery::Replay,
    })?;
    assert_eq!(
        fixture
            .disk
            .filesystem
            .get(block_offset(PAYLOAD_HOME)?..block_offset(PAYLOAD_HOME + 1)?),
        Some(payload.as_slice())
    );
    Ok(())
}

#[test]
fn wrapped_conversion_keeps_fast_commit_discoverable_after_reordered_persistence() -> Result<()> {
    let mut fixture = Fixture::new()?;
    put(
        &mut fixture.disk.filesystem,
        1000 * BLOCK_BYTES,
        b"replayed",
    )?;
    let old_block = inject_range(&mut fixture, 1000)?;
    let journal = &mut fixture.disk.journal;
    let superblock = journal.get(JOURNAL_SUPER..).ok_or(Error::DeviceRange)?;
    let first = be32(superblock, 0x14)?;
    let fast_tid = be32(superblock, 0x18)?;
    let ring_end = be32(superblock, 0x10)?
        .checked_sub(be32(superblock, 0x54)?)
        .ok_or(Error::DeviceRange)?;
    let transaction_count = ring_end
        .checked_sub(first)
        .and_then(|count| count.checked_sub(1))
        .ok_or(Error::DeviceRange)?
        / 3;
    let oldest_tid = fast_tid.wrapping_sub(transaction_count);
    // Fill the old prefix with byte-identical home images so the test can isolate journal persistence.
    let payload = fixture
        .disk
        .filesystem
        .get(block_offset(PAYLOAD_HOME)?..block_offset(PAYLOAD_HOME + 1)?)
        .ok_or(Error::DeviceRange)?
        .try_into()
        .map_err(|_| Error::DeviceRange)?;
    let mut start = first;
    for index in 0..transaction_count {
        write_single_payload_transaction(
            journal,
            start,
            oldest_tid.wrapping_add(index),
            PAYLOAD_HOME,
            payload,
        )?;
        start = start.checked_add(3).ok_or(Error::DeviceRange)?;
    }
    set_tail(journal, first, oldest_tid)?;

    let mut crash_journal = journal.clone();
    let mut wrapped = false;
    let oldest_record = block_offset(first)?;
    let result = fixture
        .disk
        .mount_observing(MountAccess::ReadWrite, |disk, boundary, _| {
            match boundary {
                MountBoundary::Lower(StorageRequest::Flush {
                    target: StorageTarget::ExternalJournal,
                }) => {
                    crash_journal.clone_from(&disk.journal);
                }
                MountBoundary::Lower(StorageRequest::Write {
                    target: StorageTarget::ExternalJournal,
                    offset,
                    buffer,
                }) if usize::try_from(offset.get()) == Ok(oldest_record) => {
                    // Only this pending write survives. Earlier writes survive only up to the last
                    // successful journal flush.
                    put(&mut crash_journal, oldest_record, buffer)?;
                    wrapped = true;
                    return Err(Error::DeviceIo);
                }
                _ => {}
            }
            Ok(())
        });
    assert!(matches!(result, Err(Error::DeviceIo)));
    assert!(wrapped);
    fixture.disk.journal = crash_journal;
    fixture.remount()?;
    assert!(allocated(&fixture.disk, 1000)?);
    assert!(!allocated(&fixture.disk, old_block)?);
    let file = fixture.a;
    let mut bytes = [0; 8];
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?;
    assert_eq!(&bytes, b"replayed");
    Ok(())
}

/// Every mode that interprets the journal.
const JOURNALED_MODES: [MountAccess; 3] = [
    MountAccess::ReadWrite,
    MountAccess::ReadOnly {
        recovery: ReadOnlyRecovery::Replay,
    },
    MountAccess::ReadOnly {
        recovery: ReadOnlyRecovery::Memory {
            limit: RecoveryMemoryLimit::DEFAULT,
        },
    },
];

/// Stores the code that JBD2 leaves in `s_errno` when it aborts a journal.
/// # Errors
/// Returns a truncated fixture header.
fn abort_journal(journal: &mut [u8], code: i32) -> Result<()> {
    put(journal, JOURNAL_SUPER + 0x20, &code.to_be_bytes())?;
    let header = journal.get(JOURNAL_SUPER..).ok_or(Error::DeviceRange)?;
    let (start, sequence) = (be32(header, 0x1c)?, be32(header, 0x18)?);
    set_tail(journal, start, sequence)
}

/// Reads `s_errno` and verifies the journal superblock checksum.
/// # Errors
/// Returns a truncated fixture header or a stale checksum.
fn journal_errno(journal: &[u8]) -> Result<u32> {
    let header = journal
        .get(JOURNAL_SUPER..JOURNAL_SUPER + 1024)
        .ok_or(Error::DeviceRange)?;
    let mut image = header.to_vec();
    put(&mut image, 0xfc, &[0; 4])?;
    if fixture_crc32c(u32::MAX, &image) != be32(header, 0xfc)? {
        return Err(Error::ChecksumMismatch);
    }
    be32(header, 0x20)
}

/// Writes the state, the error count and the last error code of the primary superblock.
/// # Errors
/// Returns a truncated fixture image.
fn record_errors(filesystem: &mut [u8], state: u16, count: u32, code: u8) -> Result<()> {
    put(filesystem, 1024 + 0x3a, &state.to_le_bytes())?;
    put(filesystem, 1024 + 0x194, &count.to_le_bytes())?;
    put(filesystem, 1024 + 0x27b, &[code])?;
    let checksum = fixture_crc32c(
        u32::MAX,
        filesystem.get(1024..2044).ok_or(Error::DeviceRange)?,
    );
    put(filesystem, 2044, &checksum.to_le_bytes())
}

/// Returns what `record_errors` writes, as found on the media.
/// # Errors
/// Returns a truncated fixture image.
fn recorded_errors(filesystem: &[u8]) -> Result<(u16, u32, u8)> {
    let state = filesystem
        .get(1024 + 0x3a..1024 + 0x3c)
        .ok_or(Error::DeviceRange)?;
    Ok((
        u16::from_le_bytes(state.try_into().map_err(|_| Error::DeviceRange)?),
        fixture_u32(filesystem, 1024 + 0x194)?,
        *filesystem.get(1024 + 0x27b).ok_or(Error::DeviceRange)?,
    ))
}

/// Logs one transaction with the given primary block, as an aborted journal still holds it.
/// # Errors
/// Returns a truncated fixture image.
fn log_primary(disk: &mut Disk, primary: &[u8; BLOCK_BYTES]) -> Result<()> {
    let journal = &mut disk.journal;
    let first = be32(
        journal.get(JOURNAL_SUPER..).ok_or(Error::DeviceRange)?,
        0x14,
    )?;
    set_tail(journal, first, 79)?;
    write_single_payload_transaction(journal, first, 79, 0, primary)
}

/// Copies the current primary home block.
/// # Errors
/// Returns a truncated fixture image.
fn primary_block(disk: &Disk) -> Result<[u8; BLOCK_BYTES]> {
    disk.filesystem
        .get(..BLOCK_BYTES)
        .ok_or(Error::DeviceRange)?
        .try_into()
        .map_err(|_| Error::DeviceRange)
}

#[test]
fn aborted_journal_mounts_and_moves_its_error_into_the_filesystem() -> Result<()> {
    for access in JOURNALED_MODES {
        for dirty in [false, true] {
            let mut fixture = Fixture::new()?;
            let journal = &mut fixture.disk.journal;
            let first = be32(
                journal.get(JOURNAL_SUPER..).ok_or(Error::DeviceRange)?,
                0x14,
            )?;
            if dirty {
                set_tail(journal, first, 79)?;
                write_single_payload_transaction(
                    journal,
                    first,
                    79,
                    PAYLOAD_HOME,
                    &[0x91; BLOCK_BYTES],
                )?;
            }
            abort_journal(journal, -5)?;
            let (_, epoch, _, _) = fixture.disk.mount(access)?.into_parts();
            assert!(epoch.requires_check());
            let (state, _, _) = recorded_errors(&fixture.disk.filesystem)?;
            let errno = journal_errno(&fixture.disk.journal)?.cast_signed();
            // Private recovery leaves the media, and so the journal's copy, untouched.
            let private = matches!(
                access,
                MountAccess::ReadOnly {
                    recovery: ReadOnlyRecovery::Memory { .. }
                }
            );
            assert_eq!((state, errno), if private { (1, -5) } else { (3, 0) });
        }
    }
    Ok(())
}

#[test]
fn fast_commit_replay_precedes_the_error_of_its_journal() -> Result<()> {
    let mut fixture = Fixture::new()?;
    inject_range(&mut fixture, 1000)?;
    abort_journal(&mut fixture.disk.journal, -5)?;
    fixture.remount()?;
    assert!(allocated(&fixture.disk, 1000)?);
    assert!(fixture.epoch.requires_check());
    assert_eq!(journal_errno(&fixture.disk.journal)?, 0);
    Ok(())
}

#[test]
fn read_only_media_reports_the_error_of_an_aborted_journal() -> Result<()> {
    let mut fixture = Fixture::new()?;
    close(
        &mut fixture.disk,
        &fixture.profile,
        &fixture.coordinator,
        Ext4Timestamp::from_seconds(9),
        None,
    )?;
    abort_journal(&mut fixture.disk.journal, -5)?;
    let before = fixture.disk.storage_effects;
    let (_, epoch, _, _) = fixture
        .disk
        .mount_devices(
            MountAccess::ReadOnly {
                recovery: ReadOnlyRecovery::Replay,
            },
            ext4_core::DeviceWriteAccess::ReadOnly,
            ext4_core::DeviceWriteAccess::ReadOnly,
            0,
            |_, _, _| Ok(()),
        )?
        .into_parts();
    assert!(epoch.requires_check());
    assert_eq!(fixture.disk.storage_effects, before);
    Ok(())
}

#[test]
fn replayed_primary_keeps_the_newest_error_record() -> Result<()> {
    // Linux writes the record straight to the primary after an abort, or through the log when
    // it continues. The count tells which image is newer.
    for (home, logged, expected) in [
        ((3, 7, 117), (1, 0, 0), (3, 7, 117)),
        ((3, 7, 117), (3, 8, 5), (3, 8, 5)),
        ((1, 0, 0), (3, 1, 5), (3, 1, 5)),
        ((1, 0, 0), (1, 0, 0), (1, 0, 0)),
    ] {
        for access in JOURNALED_MODES {
            let mut fixture = Fixture::new()?;
            let (state, count, code) = logged;
            record_errors(&mut fixture.disk.filesystem, state, count, code)?;
            let primary = primary_block(&fixture.disk)?;
            log_primary(&mut fixture.disk, &primary)?;
            let (state, count, code) = home;
            record_errors(&mut fixture.disk.filesystem, state, count, code)?;
            let (_, epoch, _, _) = fixture.disk.mount(access)?.into_parts();
            let (state, _, _) = expected;
            assert_eq!(epoch.requires_check(), state == 3);
            let private = matches!(
                access,
                MountAccess::ReadOnly {
                    recovery: ReadOnlyRecovery::Memory { .. }
                }
            );
            assert_eq!(
                recorded_errors(&fixture.disk.filesystem)?,
                if private { home } else { expected }
            );
        }
    }
    Ok(())
}

#[test]
fn error_evidence_survives_interruption_at_every_recovery_write() -> Result<()> {
    // The second case stopped after the journal abort, before the primary recorded the error.
    for (home, expected) in [((3, 7, 117), (3, 7, 117)), ((1, 0, 0), (3, 0, 0))] {
        let mut completed = false;
        for limit in 0_usize..64 {
            let mut fixture = Fixture::new()?;
            let older = primary_block(&fixture.disk)?;
            log_primary(&mut fixture.disk, &older)?;
            abort_journal(&mut fixture.disk.journal, -5)?;
            let (state, count, code) = home;
            record_errors(&mut fixture.disk.filesystem, state, count, code)?;
            let mut effects = 0_usize;
            let result = fixture
                .disk
                .mount_observing(MountAccess::ReadWrite, |_, boundary, _| {
                    if !matches!(
                        boundary,
                        MountBoundary::Lower(
                            StorageRequest::Write { .. } | StorageRequest::Flush { .. }
                        )
                    ) {
                        return Ok(());
                    }
                    if effects == limit {
                        return Err(Error::DeviceIo);
                    }
                    effects = effects.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                    Ok(())
                });
            completed = result.is_ok();
            if !completed {
                assert!(matches!(result, Err(Error::DeviceIo)));
                // The error stays visible in at least one place at every boundary.
                let (state, _, _) = recorded_errors(&fixture.disk.filesystem)?;
                assert!(state == 3 || journal_errno(&fixture.disk.journal)? != 0);
            }
            fixture.remount()?;
            assert!(fixture.epoch.requires_check());
            assert_eq!(recorded_errors(&fixture.disk.filesystem)?, expected);
            assert_eq!(journal_errno(&fixture.disk.journal)?, 0);
            if completed {
                break;
            }
        }
        assert!(completed);
    }
    Ok(())
}
