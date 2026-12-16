//! Session clocks are checked against independent ext4 byte offsets and crash boundaries.

use super::*;

/// Reads ext4's persistent health word independently of the production parser.
/// # Errors
/// Returns a truncated superblock state field.
fn health_word(disk: &Disk) -> Result<u16> {
    let bytes = disk.filesystem.get(1082..1084).ok_or(Error::DeviceRange)?;
    Ok(u16::from_le_bytes(
        bytes.try_into().map_err(|_| Error::DeviceRange)?,
    ))
}

#[test]
fn persistent_dirty_marker_survives_clean_close_and_remount() -> Result<()> {
    let mut fixture = Fixture::new()?;
    assert_ne!(fixture_u32(&fixture.disk.filesystem, 1120)? & 4, 0);
    assert!(!fixture.epoch.requires_check());
    assert_eq!(health_word(&fixture.disk)? & 2, 0);
    fixture.mutate(|pass| pass.mark_volume_dirty())?;
    assert!(fixture.epoch.requires_check());
    assert_eq!(health_word(&fixture.disk)? & 3, 3);
    close(
        &mut fixture.disk,
        &fixture.profile,
        &fixture.coordinator,
        Ext4Timestamp::from_seconds(9),
        None,
    )?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1120)? & 4, 0);
    assert_eq!(health_word(&fixture.disk)? & 3, 3);
    fixture.remount()?;
    assert!(fixture.epoch.requires_check());
    assert_eq!(health_word(&fixture.disk)? & 3, 3);
    Ok(())
}

#[test]
fn uncommitted_dirty_marker_does_not_publish_health() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| pass.mark_volume_dirty(),
    )?;
    assert!(!fixture.epoch.requires_check());
    assert_eq!(health_word(&fixture.disk)? & 2, 0);
    let prepared = resolved
        .reserve(
            fixture.coordinator.grant_intent(ticket),
            &fixture.coordinator,
        )?
        .prepare_commit(
            fixture
                .coordinator
                .acquire_commit(ticket)?
                .ok_or(Error::ClusterReferenceConflict)?,
            &mut fixture.coordinator,
            &fixture.epoch,
            &mut fixture.cache,
        )?;
    let ordered = fixture.disk.sequence(prepared.start())?;
    let payload = fixture.disk.transfer(ordered.submit())?;
    let before_commit = fixture.disk.sequence(payload)?;
    assert_eq!(health_word(&fixture.disk)? & 2, 0);
    drop(before_commit);
    fixture.remount()?;
    assert!(!fixture.epoch.requires_check());
    assert_eq!(health_word(&fixture.disk)? & 2, 0);
    Ok(())
}

#[test]
fn read_only_session_cannot_record_a_dirty_marker() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (profile, epoch, mut coordinator, _mmp) = fixture
        .disk
        .mount(MountAccess::ReadOnly {
            recovery: ReadOnlyRecovery::Memory {
                limit: RecoveryMemoryLimit::DEFAULT,
            },
        })?
        .into_parts();
    let ticket = coordinator.admit_mutation()?;
    let before = fixture.disk.storage_effects;
    let result = fixture.disk.resolve_change(
        &profile,
        &epoch,
        &coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| pass.mark_volume_dirty(),
    );
    assert!(matches!(result, Err(Error::ReadOnlyFilesystem)));
    assert_eq!(fixture.disk.storage_effects, before);
    assert_eq!(health_word(&fixture.disk)? & 2, 0);
    Ok(())
}

/// Reads the unsigned extended superblock timestamp independently of the production encoder.
/// # Errors
/// Rejects overflow when adding the superblock base or a missing four-byte low field or
/// single high byte.
fn disk_time(disk: &Disk, low: usize, high: usize) -> Result<u64> {
    let low = 1024_usize.checked_add(low).ok_or(Error::DeviceRange)?;
    let high = 1024_usize.checked_add(high).ok_or(Error::DeviceRange)?;
    Ok(u64::from(fixture_u32(&disk.filesystem, low)?)
        | (u64::from(*disk.filesystem.get(high).ok_or(Error::DeviceRange)?) << 32))
}

/// Reads the little-endian mount counter independently of the production parser.
/// # Errors
/// Returns `DeviceRange` if the two mount-count bytes at offset 1076 are unavailable.
fn mount_count(disk: &Disk) -> Result<u16> {
    let bytes = disk.filesystem.get(1076..1078).ok_or(Error::DeviceRange)?;
    Ok(u16::from_le_bytes(
        bytes.try_into().map_err(|_| Error::DeviceRange)?,
    ))
}

/// Seeds an independently encoded mount-count boundary and refreshes the fixture's CRC32C.
/// # Errors
/// Returns `DeviceRange` if the counter, checksum input or stored checksum is truncated.
/// The counter is written first, so an error need not leave the image unchanged.
fn seed_count(disk: &mut Disk, count: u16) -> Result<()> {
    for (byte, source) in disk
        .filesystem
        .get_mut(1076..1078)
        .ok_or(Error::DeviceRange)?
        .iter_mut()
        .zip(count.to_le_bytes())
    {
        *byte = source;
    }
    let crc = fixture_crc32c(
        u32::MAX,
        disk.filesystem.get(1024..2044).ok_or(Error::DeviceRange)?,
    );
    for (byte, source) in disk
        .filesystem
        .get_mut(2044..2048)
        .ok_or(Error::DeviceRange)?
        .iter_mut()
        .zip(crc.to_le_bytes())
    {
        *byte = source;
    }
    Ok(())
}

/// Drives exact lower completions and can reject one write/flush without acknowledging close.
/// # Errors
/// Returns the actual finalization or storage failure, without retrying uncertain effects.
fn close(
    disk: &mut Disk,
    profile: &MountedProfile,
    coordinator: &MutationCoordinatorState,
    now: Ext4Timestamp,
    fail_effect: Option<usize>,
) -> Result<usize> {
    let mut step = Box::try_new(CleanCloseOperation::new(profile))
        .map_err(|_| Error::OutOfMemory)?
        .start(coordinator, now);
    let mut effects = 0_usize;
    loop {
        step = match step {
            CleanCloseTransition::SubmitLower { request, suspended } => {
                let completion = if matches!(request, StorageRequest::Read { .. }) {
                    disk.complete(request)?
                } else {
                    effects = effects.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                    if fail_effect == Some(effects) {
                        StorageCompletion::failure(
                            CompletedStorageTransfer::from_request(request),
                            Error::DeviceIo,
                        )
                    } else {
                        disk.complete(request)?
                    }
                };
                suspended.advance(OperationEvent::StorageCompleted(completion))
            }
            CleanCloseTransition::Complete(result) => {
                let _durability = result?;
                return Ok(effects);
            }
        }
    }
}

#[test]
fn session_checkpoints_preserve_block_zero_outside_the_primary() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let home = fixture
        .disk
        .filesystem
        .first_chunk_mut::<4096>()
        .ok_or(Error::DeviceRange)?;
    home.get_mut(..1024).ok_or(Error::DeviceRange)?.fill(0x35);
    home.get_mut(2048..).ok_or(Error::DeviceRange)?.fill(0x79);
    let check = |disk: &Disk, time| -> Result<()> {
        let home = disk
            .filesystem
            .first_chunk::<4096>()
            .ok_or(Error::DeviceRange)?;
        assert!(
            home.get(..1024)
                .is_some_and(|boot| boot.iter().all(|byte| *byte == 0x35))
        );
        assert!(
            home.get(2048..)
                .is_some_and(|tail| tail.iter().all(|byte| *byte == 0x79))
        );
        assert_eq!(disk_time(disk, 0x30, 0x274)?, time);
        assert_eq!(fixture_u32(home, 2044)?, primary_checksum(disk)?);
        // This fixture's unescaped journal payload is the complete checkpoint image.
        assert!(disk.journal.as_chunks::<4096>().0.contains(home));
        Ok(())
    };
    let (profile, _epoch, coordinator, _mmp) = fixture
        .disk
        .mount_at(MountAccess::ReadWrite, 37, |_, _, _| Ok(()))?
        .into_parts();
    check(&fixture.disk, 37)?;
    close(
        &mut fixture.disk,
        &profile,
        &coordinator,
        Ext4Timestamp::from_seconds(41),
        None,
    )?;
    check(&fixture.disk, 41)
}

#[test]
fn writable_mount_and_close_persist_session_clocks() -> Result<()> {
    let mut fixture = Fixture::new()?;
    seed_count(&mut fixture.disk, u16::MAX)?;
    let mount_time = 0x01_2345_6789;
    let (profile, epoch, coordinator, _mmp) = fixture
        .disk
        .mount_at(MountAccess::ReadWrite, mount_time, |_, _, _| Ok(()))?
        .into_parts();
    assert_eq!(mount_count(&fixture.disk)?, 0);
    assert_eq!(disk_time(&fixture.disk, 0x2c, 0x275)?, mount_time);
    assert_eq!(disk_time(&fixture.disk, 0x30, 0x274)?, mount_time);
    fixture.profile = profile;
    fixture.cache = MetadataCache::try_new(&epoch)?;
    fixture.epoch = epoch;
    fixture.coordinator = coordinator;
    fixture.mutate(|pass| pass.set_volume_label(Ext4VolumeLabel::new(b"clock")?))?;
    assert_eq!(disk_time(&fixture.disk, 0x30, 0x274)?, 2);
    assert_eq!(disk_time(&fixture.disk, 0x2c, 0x275)?, mount_time);
    let close_time = Ext4Timestamp::new(0x02_3456_789a, 999)?;
    let effects = close(
        &mut fixture.disk,
        &fixture.profile,
        &fixture.coordinator,
        close_time,
        None,
    )?;
    assert!(effects > 4);
    assert_eq!(mount_count(&fixture.disk)?, 0);
    assert_eq!(disk_time(&fixture.disk, 0x2c, 0x275)?, mount_time);
    assert_eq!(disk_time(&fixture.disk, 0x30, 0x274)?, 0x02_3456_789a);
    let flags = fixture_u32(&fixture.disk.filesystem, 1120)?;
    assert_eq!(flags & 4, 0);
    for effect in 1..=effects {
        let mut failed = Fixture::new()?;
        assert!(matches!(
            close(
                &mut failed.disk,
                &failed.profile,
                &failed.coordinator,
                Ext4Timestamp::from_seconds(900),
                Some(effect)
            ),
            Err(Error::DeviceIo)
        ));
        let _recovered = failed.disk.mount(MountAccess::ReadOnly {
            recovery: ext4_core::ReadOnlyRecovery::Memory {
                limit: RecoveryMemoryLimit::DEFAULT,
            },
        })?;
    }
    Ok(())
}

#[test]
fn read_only_mount_and_close_preserve_all_session_fields() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let before = fixture.disk.filesystem.clone();
    let journal = fixture.disk.journal.clone();
    fixture.disk.storage_effects = 0;
    let (profile, _epoch, coordinator, _mmp) = fixture
        .disk
        .mount_at(
            MountAccess::ReadOnly {
                recovery: ext4_core::ReadOnlyRecovery::Memory {
                    limit: RecoveryMemoryLimit::DEFAULT,
                },
            },
            0x12_3456_789a,
            |_, _, _| Ok(()),
        )?
        .into_parts();
    assert_eq!(
        close(
            &mut fixture.disk,
            &profile,
            &coordinator,
            Ext4Timestamp::from_seconds(900),
            None
        )?,
        0
    );
    assert_eq!(fixture.disk.filesystem, before);
    assert_eq!(fixture.disk.journal, journal);
    assert_eq!(fixture.disk.storage_effects, 0);
    Ok(())
}

#[test]
fn journal_recovers_mount_clocks_after_torn_primary_checkpoint() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let initial_count = mount_count(&fixture.disk)?;
    let mut torn = false;
    let result = fixture.disk.mount_at(
        MountAccess::ReadWrite,
        0x12_3456_789a,
        |disk, boundary, _| {
            if let MountBoundary::Lower(StorageRequest::Write {
                target: StorageTarget::Filesystem,
                offset,
                buffer,
            }) = boundary
                && offset.get() == 0
                && buffer.len() == 4096
            {
                for (byte, source) in disk
                    .filesystem
                    .get_mut(..1536)
                    .ok_or(Error::DeviceRange)?
                    .iter_mut()
                    .zip(buffer.iter())
                {
                    *byte = *source;
                }
                torn = true;
                return Err(Error::DeviceIo);
            }
            Ok(())
        },
    );
    assert!(matches!(result, Err(Error::DeviceIo)));
    assert!(torn);
    let _mounted = fixture
        .disk
        .mount_at(MountAccess::ReadWrite, 1234, |_, _, _| Ok(()))?;
    assert_eq!(mount_count(&fixture.disk)?, initial_count.wrapping_add(2));
    assert_eq!(disk_time(&fixture.disk, 0x2c, 0x275)?, 1234);
    assert_eq!(disk_time(&fixture.disk, 0x30, 0x274)?, 1234);
    Ok(())
}

#[test]
fn read_only_replay_repairs_a_torn_completion_marker() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let initial_write_time = disk_time(&fixture.disk, 0x30, 0x274)?;
    let access = MountAccess::ReadOnly {
        recovery: ext4_core::ReadOnlyRecovery::Replay,
    };
    let mut interrupted = false;
    let result = fixture.disk.mount_at(access, 900, |disk, boundary, _| {
        if let MountBoundary::Lower(StorageRequest::Write {
            target: StorageTarget::Filesystem,
            offset,
            buffer,
        }) = boundary
            && offset.get() == 0
        {
            for (byte, source) in disk
                .filesystem
                .get_mut(..1536)
                .ok_or(Error::DeviceRange)?
                .iter_mut()
                .zip(buffer)
            {
                *byte = *source;
            }
            interrupted = true;
            return Err(Error::DeviceIo);
        }
        Ok(())
    });
    assert!(matches!(result, Err(Error::DeviceIo)));
    assert!(interrupted);
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1120)? & 4, 0);
    assert_ne!(
        fixture_u32(&fixture.disk.filesystem, 2044)?,
        primary_checksum(&fixture.disk)?,
    );
    let (profile, _, _, _) = fixture.disk.mount(access)?.into_parts();
    assert_eq!(profile.access(), ext4_core::MediaAccess::ReadOnly);
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, 2044)?,
        primary_checksum(&fixture.disk)?,
    );
    assert_eq!(disk_time(&fixture.disk, 0x30, 0x274)?, initial_write_time);
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1120)? & 4, 0);
    Ok(())
}

/// Computes the fixture CRC32C over the primary superblock up to its stored checksum field.
///
/// # Errors
/// Returns `DeviceRange` if bytes 1024 through 2043 are not all available.
fn primary_checksum(disk: &Disk) -> Result<u32> {
    let bytes = disk.filesystem.get(1024..2044).ok_or(Error::DeviceRange)?;
    Ok(fixture_crc32c(u32::MAX, bytes))
}

#[test]
fn journal_recovers_close_clock_without_superblock_checksums() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let flags = fixture_u32(&fixture.disk.filesystem, 1124)? & !0x400;
    for (byte, source) in fixture
        .disk
        .filesystem
        .get_mut(1124..1128)
        .ok_or(Error::DeviceRange)?
        .iter_mut()
        .zip(flags.to_le_bytes())
    {
        *byte = source;
    }
    let (profile, _epoch, coordinator, _mmp) = fixture
        .disk
        .mount_at(MountAccess::ReadWrite, 0x01_ffff_ffff, |_, _, _| Ok(()))?
        .into_parts();
    let mut step = Box::try_new(CleanCloseOperation::new(&profile))
        .map_err(|_| Error::OutOfMemory)?
        .start(&coordinator, Ext4Timestamp::new(0x02_0000_0001, 0)?);
    loop {
        step = match step {
            CleanCloseTransition::SubmitLower { request, suspended } => {
                if let StorageRequest::Write {
                    target: StorageTarget::Filesystem,
                    offset,
                    buffer,
                } = &request
                    && offset.get() == 0
                    && buffer.len() == 4096
                {
                    for (byte, source) in fixture
                        .disk
                        .filesystem
                        .get_mut(..1536)
                        .ok_or(Error::DeviceRange)?
                        .iter_mut()
                        .zip(buffer.iter())
                    {
                        *byte = *source;
                    }
                    let result = suspended.advance(OperationEvent::StorageCompleted(
                        StorageCompletion::failure(
                            CompletedStorageTransfer::from_request(request),
                            Error::DeviceIo,
                        ),
                    ));
                    assert!(matches!(
                        result,
                        CleanCloseTransition::Complete(Err(Error::DeviceIo))
                    ));
                    break;
                }
                suspended.advance(OperationEvent::StorageCompleted(
                    fixture.disk.complete(request)?,
                ))
            }
            CleanCloseTransition::Complete(_) => return Err(Error::DeviceIo),
        };
    }
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1120)? & 4, 0);
    assert_eq!(disk_time(&fixture.disk, 0x30, 0x274)?, 0x01_0000_0001);
    let mut replayed = false;
    let _mount = fixture
        .disk
        .mount_at(MountAccess::ReadWrite, 1234, |_, boundary, _| {
            if let MountBoundary::Lower(StorageRequest::Write {
                target: StorageTarget::Filesystem,
                offset,
                buffer,
            }) = boundary
                && offset.get() == 0
                && buffer.len() == 4096
                && fixture_u32(buffer, 1024 + 0x30)? == 1
                && buffer.get(1024 + 0x274) == Some(&2)
            {
                replayed = true;
            }
            Ok(())
        })?;
    assert!(replayed);
    Ok(())
}

#[test]
fn session_clocks_clamp_to_the_unsigned_40_bit_domain() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (profile, _epoch, coordinator, _mmp) = fixture
        .disk
        .mount_at(MountAccess::ReadWrite, u64::MAX, |_, _, _| Ok(()))?
        .into_parts();
    assert_eq!(disk_time(&fixture.disk, 0x2c, 0x275)?, 0xff_ffff_ffff);
    assert_eq!(disk_time(&fixture.disk, 0x30, 0x274)?, 0xff_ffff_ffff);
    close(
        &mut fixture.disk,
        &profile,
        &coordinator,
        Ext4Timestamp::from_seconds(-1),
        None,
    )?;
    assert_eq!(disk_time(&fixture.disk, 0x2c, 0x275)?, 0xff_ffff_ffff);
    assert_eq!(disk_time(&fixture.disk, 0x30, 0x274)?, 0);
    Ok(())
}
