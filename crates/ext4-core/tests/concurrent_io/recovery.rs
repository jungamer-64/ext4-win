//! Read-only recovery policies and orphan cleanup before mount publication.

use super::*;

/// # Errors
/// Returns fixture setup, journal commit, private replay or read failures.
/// # Panics
/// Fails if private replay changes media, loses committed bytes, or grants media mutation.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions directly observe write-free replay through production I/O boundaries"
)]
fn read_only_recovery_preserves_media_and_mount_local_keys() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let file = pass.file(fixture.a)?;
            pass.write_file_range(file, FileOffset::from_bytes(0), b"private-replay")
        },
    )?;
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
    let payloads = fixture.disk.transfer(ordered.submit())?;
    let payload = fixture.disk.sequence(payloads)?;
    let commit = fixture.disk.transfer(payload.submit())?;
    let durability = fixture.disk.transfer(commit.submit())?;
    let (request, pending) = durability.submit();
    drop(pending.complete(fixture.disk.complete(request)?)?);
    let filesystem = fixture.disk.filesystem.clone();
    let journal = fixture.disk.journal.clone();
    fixture.disk.storage_effects = 0;
    assert!(matches!(
        fixture.disk.mount(MountAccess::ReadOnly {
            recovery: ext4_core::ReadOnlyRecovery::Memory {
                limit: RecoveryMemoryLimit::new(1)?
            },
        }),
        Err(Error::RecoveryMemoryLimitExceeded)
    ));
    assert_eq!(fixture.disk.storage_effects, 0);
    assert_eq!(fixture.disk.filesystem, filesystem);
    assert_eq!(fixture.disk.journal, journal);
    let access = MountAccess::ReadOnly {
        recovery: ext4_core::ReadOnlyRecovery::Memory {
            limit: RecoveryMemoryLimit::DEFAULT,
        },
    };
    let (profile, epoch, coordinator, _mmp) = fixture.disk.mount(access)?.into_parts();
    fixture.profile = profile;
    fixture.epoch = epoch;
    fixture.coordinator = coordinator;
    fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
    let file = fixture.a;
    let read = |pass: &mut EpochReadPass<'_, '_, '_>| {
        let mut bytes = [0; 14];
        let _read = pass.read_file(file, FileOffset::from_bytes(0), &mut bytes)?;
        Ok(bytes)
    };
    assert_eq!(fixture.read(read)?, *b"private-replay");
    let ticket = fixture.coordinator.admit_mutation()?;
    let key = FscryptMasterKey::from_raw(&[7; 32], &mut PlainCrypto)?;
    let change = ResolvedKeyChange::add(&fixture.epoch, &fixture.coordinator, ticket, key)?;
    fixture.publish_keys(change)?;
    assert_eq!(fixture.read(read)?, *b"private-replay");
    assert!(matches!(
        fixture.mutate(|pass| pass.set_volume_label(Ext4VolumeLabel::new(b"denied")?)),
        Err(Error::ReadOnlyFilesystem)
    ));
    let close = Box::try_new(CleanCloseOperation::new(&fixture.profile))
        .map_err(|_| Error::OutOfMemory)?
        .start(&fixture.coordinator, Ext4Timestamp::from_seconds(900));
    assert!(matches!(close, CleanCloseTransition::Complete(Ok(_))));
    assert_eq!(fixture.disk.storage_effects, 0);
    assert_eq!(fixture.disk.filesystem, filesystem);
    assert_eq!(fixture.disk.journal, journal);
    Ok(())
}

/// # Errors
/// Returns fixture construction, ordinary RO recovery or committed read failures.
/// # Panics
/// Fails if NoLoad opens the journal, RO keeps recovery markers, or RO grants mutations.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe media bytes and authority across real mount transitions"
)]
fn standard_read_only_modes_follow_journal_selection() -> Result<()> {
    use ext4_core::{DeviceWriteAccess, ReadOnlyRecovery};
    let mut fixture = Fixture::new()?;
    let filesystem = fixture.disk.filesystem.clone();
    let journal = fixture.disk.journal.clone();
    fixture.disk.storage_effects = 0;
    let no_load = MountAccess::ReadOnly {
        recovery: ReadOnlyRecovery::NoLoad,
    };
    let mounted = fixture.disk.mount_observing(no_load, |_disk, boundary, _time| {
        if matches!(boundary, MountBoundary::Lower(request) if request.target() == StorageTarget::ExternalJournal)
            || matches!(boundary, MountBoundary::JournalValidated) { return Err(Error::UnsupportedJournal); }
        Ok(())
    })?;
    assert_eq!(mounted.into_parts().0.journal_target(), None);
    assert_eq!(fixture.disk.filesystem, filesystem);
    assert_eq!(fixture.disk.journal, journal);
    assert_eq!(fixture.disk.storage_effects, 0);
    let replay = MountAccess::ReadOnly {
        recovery: ReadOnlyRecovery::Replay,
    };
    assert!(matches!(
        fixture.disk.mount_devices(
            replay,
            DeviceWriteAccess::ReadOnly,
            DeviceWriteAccess::Writable,
            0,
            |_, _, _| Ok(())
        ),
        Err(Error::ReadOnlyFilesystem)
    ));
    assert_eq!(fixture.disk.storage_effects, 0);
    let (profile, epoch, coordinator, _) = fixture.disk.mount(replay)?.into_parts();
    assert_eq!(profile.access(), ext4_core::MediaAccess::ReadOnly);
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1120)? & 4, 0);
    assert_eq!(
        fixture.disk.filesystem.get(1076..1078),
        filesystem.get(1076..1078)
    );
    let mut cache = MetadataCache::default();
    assert!(matches!(
        coordinator.mutation_context(cache.access(&epoch)),
        Err(Error::ReadOnlyFilesystem)
    ));
    let close = Box::try_new(CleanCloseOperation::new(&profile))
        .map_err(|_| Error::OutOfMemory)?
        .start(&coordinator, Ext4Timestamp::from_seconds(900));
    assert!(matches!(close, CleanCloseTransition::Complete(Ok(_))));
    Ok(())
}

/// # Errors
/// Returns fixture preparation errors before strict checksum admission is observed.
/// # Panics
/// Fails if either standard RO mode accepts a checksum-invalid primary or writes before rejection.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions validate rejection before physical effects"
)]
fn standard_read_only_requires_authenticated_primary() -> Result<()> {
    for recovery in [
        ext4_core::ReadOnlyRecovery::Replay,
        ext4_core::ReadOnlyRecovery::NoLoad,
    ] {
        let mut disk = Disk::fixture();
        *disk.filesystem.get_mut(2044).ok_or(Error::DeviceRange)? ^= 1;
        let original = disk.filesystem.clone();
        assert!(matches!(
            disk.mount(MountAccess::ReadOnly { recovery }),
            Err(Error::ChecksumMismatch)
        ));
        assert_eq!(disk.filesystem, original);
        assert_eq!(disk.storage_effects, 0);
    }
    Ok(())
}

/// # Errors
/// Returns fixture setup or root inode location errors.
/// # Panics
/// Fails when a read-only mount publishes a root that fails authentication.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe the error and physical effects at mount admission"
)]
fn read_only_mount_requires_an_authenticated_root() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let root = fixture_inode_offset(&fixture.disk, NodeId::Directory(DirectoryNodeId::ROOT))?;
    let checksum = root.checked_add(0x7c).ok_or(Error::DeviceRange)?;
    *fixture
        .disk
        .filesystem
        .get_mut(checksum)
        .ok_or(Error::DeviceRange)? ^= 1;
    fixture.disk.storage_effects = 0;
    for recovery in [
        ext4_core::ReadOnlyRecovery::Replay,
        ext4_core::ReadOnlyRecovery::NoLoad,
    ] {
        assert!(matches!(
            fixture.disk.mount(MountAccess::ReadOnly { recovery }),
            Err(Error::ChecksumMismatch)
        ));
        assert_eq!(fixture.disk.storage_effects, 0);
    }
    Ok(())
}

/// # Errors
/// Returns independent image editing or no-journal RO admission failure.
/// # Panics
/// Fails if read-only access requires a journal or mutation-only global inode validation.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions check journal-free physical images without granting update authority"
)]
fn read_only_home_view_needs_no_journal_or_global_inode_scan() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut disk = fixture.disk;
    let unrelated = fixture_inode_offset(&disk, NodeId::File(fixture.b))?;
    *disk
        .filesystem
        .get_mut(unrelated + 0x7c)
        .ok_or(Error::DeviceRange)? ^= 1;
    for (offset, mask) in [(1116, !4_u32), (1120, !4_u32), (1124, !0x10000_u32)] {
        let value = fixture_u32(&disk.filesystem, offset)? & mask;
        for (target, byte) in disk
            .filesystem
            .get_mut(offset..offset + 4)
            .ok_or(Error::DeviceRange)?
            .iter_mut()
            .zip(value.to_le_bytes())
        {
            *target = byte;
        }
    }
    let crc = fixture_crc32c(
        u32::MAX,
        disk.filesystem.get(1024..2044).ok_or(Error::DeviceRange)?,
    );
    for (target, byte) in disk
        .filesystem
        .get_mut(2044..2048)
        .ok_or(Error::DeviceRange)?
        .iter_mut()
        .zip(crc.to_le_bytes())
    {
        *target = byte;
    }
    let image = disk.filesystem.clone();
    disk.storage_effects = 0;
    for recovery in [
        ext4_core::ReadOnlyRecovery::Replay,
        ext4_core::ReadOnlyRecovery::NoLoad,
    ] {
        let mounted = disk.mount_devices(
            MountAccess::ReadOnly { recovery },
            ext4_core::DeviceWriteAccess::ReadOnly,
            ext4_core::DeviceWriteAccess::ReadOnly,
            0,
            |_, _, _| Ok(()),
        )?;
        assert_eq!(mounted.into_parts().0.journal_target(), None);
        assert_eq!(disk.filesystem, image);
        assert_eq!(disk.storage_effects, 0);
    }
    Ok(())
}

/// Seeds a linked inode with a truncation still tracked by the legacy orphan chain.
/// # Errors
/// Returns fixture construction and raw-format access failures.
fn truncating_orphan_fixture() -> Result<Fixture> {
    let mut fixture = Fixture::new()?;
    let node = NodeId::File(fixture.b);
    let inode = fixture_inode_offset(&fixture.disk, node)?;
    let disk = &mut fixture.disk;
    for offset in [4, 108, 20] {
        let start = inode.checked_add(offset).ok_or(Error::DeviceRange)?;
        let end = start.checked_add(4).ok_or(Error::DeviceRange)?;
        disk.filesystem
            .get_mut(start..end)
            .ok_or(Error::DeviceRange)?
            .fill(0);
    }
    let flags_offset = inode.checked_add(32).ok_or(Error::DeviceRange)?;
    let flags = fixture_u32(&disk.filesystem, flags_offset)?;
    disk.encode_inode(node, flags, None)?;
    for (target, byte) in disk
        .filesystem
        .get_mut(1256..1260)
        .ok_or(Error::DeviceRange)?
        .iter_mut()
        .zip(node.inode().as_u32().to_le_bytes())
    {
        *target = byte;
    }
    let crc = fixture_crc32c(
        u32::MAX,
        disk.filesystem.get(1024..2044).ok_or(Error::DeviceRange)?,
    );
    for (target, byte) in disk
        .filesystem
        .get_mut(2044..2048)
        .ok_or(Error::DeviceRange)?
        .iter_mut()
        .zip(crc.to_le_bytes())
    {
        *target = byte;
    }
    Ok(fixture)
}

/// # Errors
/// Returns mount, fixture, or post-recovery transaction failure.
/// # Panics
/// Fails if the initial published view disagrees with the recovered disk or its next checkpoint.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions compare published counters and first transaction with raw ext4 fields"
)]
fn writable_mount_publishes_checkpointed_orphan_state() -> Result<()> {
    let mut fixture = truncating_orphan_fixture()?;
    let node = NodeId::File(fixture.b);
    let inode = fixture_inode_offset(&fixture.disk, node)?;
    let free_before = fixture.epoch.geometry().free_cluster_count().as_u64();

    fixture.remount()?;
    let disk = &fixture.disk.filesystem;
    assert_eq!(fixture_u32(disk, 1256)?, 0);
    assert_eq!(fixture_u32(disk, inode + 28)?, 0);
    let free_after =
        u64::from(fixture_u32(disk, 1036)?) | (u64::from(fixture_u32(disk, 1368)?) << 32);
    assert!(free_after > free_before);
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count().as_u64(),
        free_after
    );

    let label = Ext4VolumeLabel::new(b"after-orphan")?;
    fixture.mutate(|pass| pass.set_volume_label(label))?;
    assert_eq!(fixture.epoch.identity().label(), label);
    assert_eq!(
        fixture.disk.filesystem.get(1144..1156),
        Some(b"after-orphan".as_slice())
    );
    assert!(fixture.coordinator.publication_is_idle());
    Ok(())
}

/// # Errors
/// Returns raw-format fixture access or observer setup failure.
/// # Panics
/// Fails if a rejected final journal flush still publishes a mount or is retried.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions verify which mount effect failed and that no session was published"
)]
fn failed_orphan_checkpoint_flush_prevents_mount_publication() -> Result<()> {
    let mut fixture = truncating_orphan_fixture()?;
    let mut home_flushed = false;
    let mut final_flushes = 0;
    let result = fixture
        .disk
        .mount_observing(MountAccess::ReadWrite, |disk, boundary, _| {
            match boundary {
                MountBoundary::Lower(StorageRequest::Flush {
                    target: StorageTarget::Filesystem,
                }) if fixture_u32(&disk.filesystem, 1256)? == 0 => {
                    home_flushed = true;
                }
                MountBoundary::Lower(StorageRequest::Flush {
                    target: StorageTarget::ExternalJournal,
                }) if home_flushed => {
                    final_flushes += 1;
                    disk.fail_next_flush = true;
                }
                _ => {}
            }
            Ok(())
        });
    assert!(home_flushed);
    assert_eq!(final_flushes, 1);
    assert!(matches!(result, Err(Error::DeviceIo)));
    Ok(())
}

/// # Errors
/// Returns independent linked-orphan fixture encoding or RO recovery failure.
/// # Panics
/// Fails if noload suppresses admitted orphan cleanup or writes its suppressed journal.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions compare independent orphan fields and physical effect boundaries"
)]
fn ro_orphan_cleanup_uses_selected_persistence_and_physical_access() -> Result<()> {
    use ext4_core::{DeviceWriteAccess, ReadOnlyRecovery};
    for recovery in [
        ReadOnlyRecovery::Replay,
        ReadOnlyRecovery::NoLoad,
        ReadOnlyRecovery::Memory {
            limit: RecoveryMemoryLimit::DEFAULT,
        },
    ] {
        for physical in [DeviceWriteAccess::Writable, DeviceWriteAccess::ReadOnly] {
            let fixture = truncating_orphan_fixture()?;
            let node = NodeId::File(fixture.b);
            let mut disk = fixture.disk;
            let inode = fixture_inode_offset(&disk, node)?;
            let original = disk.filesystem.clone();
            let journal = disk.journal.clone();
            disk.storage_effects = 0;
            let result = disk.mount_devices(
                MountAccess::ReadOnly { recovery },
                physical,
                DeviceWriteAccess::Writable,
                0,
                |_, _, _| Ok(()),
            );
            if recovery == ReadOnlyRecovery::Replay && physical == DeviceWriteAccess::ReadOnly {
                assert!(matches!(result, Err(Error::ReadOnlyFilesystem)));
                assert_eq!(disk.storage_effects, 0);
                continue;
            }
            let _mounted = result?;
            if physical == DeviceWriteAccess::Writable
                && !matches!(recovery, ReadOnlyRecovery::Memory { .. })
            {
                assert_eq!(fixture_u32(&disk.filesystem, 1256)?, 0);
                assert_eq!(fixture_u32(&disk.filesystem, inode + 28)?, 0);
                assert!(disk.storage_effects > 0);
            } else {
                assert_eq!(disk.filesystem, original);
                assert_eq!(disk.storage_effects, 0);
            }
            if recovery == ReadOnlyRecovery::NoLoad {
                assert_eq!(disk.journal, journal);
                assert_ne!(fixture_u32(&disk.filesystem, 1120)? & 4, 0);
            }
        }
    }
    Ok(())
}

/// # Errors
/// Returns fixture/probe preparation failure before the injected interruption.
/// # Panics
/// Fails if failure or cancellation loses physical progress, publishes a mount or retries.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions check the authoritative physical effect outcome"
)]
fn read_only_recovery_failure_and_cancellation_preserve_effects() -> Result<()> {
    use ext4_core::{
        DeviceWriteAccess, MountMediaOutcome, MountProbeOperation, MountProbeTransition,
        ReadOnlyRecovery,
    };
    for (reason, media) in [
        (Error::DeviceIo, MountMediaOutcome::OutcomeUnknown),
        (Error::OperationCancelled, MountMediaOutcome::Unchanged),
        (Error::OperationCancelled, MountMediaOutcome::OutcomeUnknown),
        (
            Error::OperationCancelled,
            MountMediaOutcome::RecoveryIncomplete,
        ),
    ] {
        let mut fixture = Fixture::new()?;
        let ticket = fixture.coordinator.admit_mutation()?;
        let (resolved, ()) = fixture.disk.resolve(
            &fixture.profile,
            &fixture.epoch,
            &fixture.coordinator,
            ticket,
            &mut PlainCrypto,
            |pass| pass.set_volume_label(Ext4VolumeLabel::new(b"interrupted")?),
        )?;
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
        let payloads = fixture.disk.transfer(ordered.submit())?;
        let payload = fixture.disk.sequence(payloads)?;
        let commit = fixture.disk.transfer(payload.submit())?;
        let durability = fixture.disk.transfer(commit.submit())?;
        let (request, pending) = durability.submit();
        drop(pending.complete(fixture.disk.complete(request)?)?);
        let mut disk = fixture.disk;
        disk.storage_effects = 0;
        let length = DeviceLength::from_bytes(
            u64::try_from(disk.filesystem.len()).map_err(|_| Error::DeviceRange)?,
        );
        let mut probe = Box::try_new(MountProbeOperation::new(length))
            .map_err(|_| Error::OutOfMemory)?
            .advance(OperationEvent::Admitted);
        let prepared = loop {
            probe = match probe {
                MountProbeTransition::SubmitLower { request, suspended } => {
                    suspended.advance(OperationEvent::StorageCompleted(disk.complete(request)?))
                }
                MountProbeTransition::Complete(result) => break result?,
            };
        };
        let now = ext4_core::MmpTime::new(0, 0);
        let mut step = Box::try_new(prepared.start(
            FscryptKeySet::empty(),
            MountAccess::ReadOnly {
                recovery: ReadOnlyRecovery::Replay,
            },
            DeviceWriteAccess::Writable,
            ext4_core::MmpOwner::new([3; 16])?,
            now,
        )?)
        .map_err(|_| Error::OutOfMemory)?
        .advance(OperationEvent::Admitted, now);
        let mut interruptions = 0;
        loop {
            step = match step {
                MountTransition::SubmitLower { request, suspended } => {
                    let read = matches!(request, StorageRequest::Read { .. });
                    if reason == Error::OperationCancelled
                        && (media == MountMediaOutcome::Unchanged
                            || (media == MountMediaOutcome::RecoveryIncomplete
                                && disk.storage_effects > 0
                                && read))
                    {
                        // The read was never submitted; all preceding effects were acknowledged.
                        drop(request);
                        interruptions += 1;
                        step = suspended.advance(OperationEvent::CancelRequested, now);
                        continue;
                    }
                    if !read
                        && reason == Error::OperationCancelled
                        && media == MountMediaOutcome::OutcomeUnknown
                    {
                        // Match the executor: lower ownership ends before its acknowledgement is
                        // replaced by cancellation. The mount cannot infer the completed effect.
                        drop(disk.complete(request)?);
                        interruptions += 1;
                        step = suspended.advance(OperationEvent::CancelRequested, now);
                        continue;
                    }
                    let completion = if read || media == MountMediaOutcome::RecoveryIncomplete {
                        disk.complete(request)?
                    } else {
                        interruptions += 1;
                        StorageCompletion::failure(
                            CompletedStorageTransfer::from_request(request),
                            Error::DeviceIo,
                        )
                    };
                    suspended.advance(OperationEvent::StorageCompleted(completion), now)
                }
                MountTransition::DiscoverExternalJournal {
                    requirement,
                    suspended,
                } => {
                    let length = DeviceLength::from_bytes(
                        u64::try_from(disk.journal.len()).map_err(|_| Error::DeviceRange)?,
                    );
                    let mut probe = Box::try_new(ext4_core::ExternalJournalProbeOperation::new(
                        requirement,
                        length,
                    ))
                    .map_err(|_| Error::OutOfMemory)?
                    .advance(OperationEvent::Admitted);
                    let token = loop {
                        probe = match probe {
                            ext4_core::ExternalJournalProbeTransition::SubmitLower {
                                request,
                                suspended,
                            } => suspended
                                .advance(OperationEvent::StorageCompleted(disk.complete(request)?)),
                            ext4_core::ExternalJournalProbeTransition::Complete(result) => {
                                match result? {
                                    ext4_core::ExternalJournalProbeOutcome::Match(token) => {
                                        break token;
                                    }
                                    ext4_core::ExternalJournalProbeOutcome::Mismatch => {
                                        return Err(Error::UnsupportedJournal);
                                    }
                                }
                            }
                        };
                    };
                    suspended.attach_external_journal(token, DeviceWriteAccess::Writable, now)
                }
                MountTransition::Complete(result) => {
                    let Err(failure) = result else {
                        return Err(Error::DeviceIo);
                    };
                    assert_eq!(failure.reason, reason);
                    assert_eq!(failure.media, media);
                    assert_eq!(interruptions, 1);
                    break;
                }
                _ => return Err(Error::DeviceIo),
            };
        }
    }
    Ok(())
}
