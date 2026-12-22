//! Visibility and revocation across journal commit, home checkpoint and remount.

use super::*;

#[test]
fn inline_growth_orders_one_padded_prefix_then_the_appended_bytes() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let file = fixture.a;
    let appended = [b'z'; 200];
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let selected = pass.file(file)?;
            pass.write_file_range(selected, FileOffset::from_bytes(1), &appended)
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
    let mut writes = prepared.start();
    let mut prefix = vec![0_u8; 4096];
    *prefix.first_mut().ok_or(Error::DeviceRange)? = b'a';
    let mut base = None;
    for (relative, expected) in [(0, prefix.as_slice()), (1, appended.as_slice())] {
        let StorageRequestSequenceStep::Submit { request, suspended } = writes.advance() else {
            return Err(Error::DeviceIo);
        };
        let StorageRequest::Write {
            target: StorageTarget::Filesystem,
            offset,
            buffer,
        } = &request
        else {
            return Err(Error::DeviceIo);
        };
        let physical = *base.get_or_insert(offset.get());
        assert!(physical.is_multiple_of(4096));
        assert_eq!(
            offset.get(),
            physical
                .checked_add(relative)
                .ok_or(Error::ArithmeticOverflow)?
        );
        assert_eq!(buffer.len(), expected.len());
        assert_eq!(buffer.first(), expected.first());
        assert_eq!(buffer.as_slice(), expected);
        writes = suspended.complete(fixture.disk.complete(request)?)?;
    }
    let payloads = fixture.disk.filesystem_fence(writes)?;
    let payloads = fixture.disk.sequence(payloads)?;
    let commit = fixture.disk.transfer(payloads.submit())?;
    let durability = fixture.disk.transfer(commit.submit())?;
    let (commit_flush, pending) = durability.submit();
    let durable = pending.complete(fixture.disk.complete(commit_flush)?)?;
    let (epoch, checkpoint) = durable
        .publish(
            fixture
                .coordinator
                .acquire_visibility(ticket)
                .ok_or(Error::ClusterReferenceConflict)?,
            &mut fixture.coordinator,
        )
        .map_err(|(error, _)| error)?
        .into_parts();
    fixture.cache.publish(&epoch);
    fixture.epoch = epoch;
    drop(checkpoint);
    fixture.remount()?;
    let mut actual = [0; 202];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
        ReadBytes::from_usize(201),
    );
    assert_eq!(actual.first(), Some(&b'a'));
    assert_eq!(actual.get(1..201), Some(appended.as_slice()));
    Ok(())
}

#[test]
fn fresh_ordered_hole_emits_one_padded_block_before_journal_persistence() -> Result<()> {
    for following_overwrite in [false, true] {
        let mut fixture = Fixture::new()?;
        let file = fixture.a;
        fixture.mutate(|pass| {
            let selected = pass.file(file)?;
            pass.extend_file(selected, FileSize::from_bytes(8192))
        })?;
        let ticket = fixture.coordinator.admit_mutation()?;
        let (resolved, ()) = fixture.disk.resolve_change(
            &fixture.profile,
            &fixture.epoch,
            &fixture.coordinator,
            ticket,
            &mut PlainCrypto,
            |pass| {
                let selected = pass.file(file)?;
                pass.write_file_range(selected, FileOffset::from_bytes(4109), b"abc")?;
                if following_overwrite {
                    pass.write_file_range(selected, FileOffset::from_bytes(4110), b"Q")?;
                }
                Ok(())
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
        let StorageRequestSequenceStep::Submit { request, suspended } = prepared.start().advance()
        else {
            return Err(Error::DeviceIo);
        };
        let StorageRequest::Write {
            target,
            offset,
            buffer,
        } = &request
        else {
            return Err(Error::DeviceIo);
        };
        assert_eq!(*target, StorageTarget::Filesystem);
        assert!(offset.get().is_multiple_of(4096));
        let physical_base = offset.get();
        let mut expected = vec![0_u8; 4096];
        for (byte, value) in expected.iter_mut().skip(13).zip(*b"abc") {
            *byte = value;
        }
        assert_eq!(buffer, &expected);
        let mut writes = suspended.complete(fixture.disk.complete(request)?)?;
        if following_overwrite {
            let StorageRequestSequenceStep::Submit { request, suspended } = writes.advance() else {
                return Err(Error::DeviceIo);
            };
            let StorageRequest::Write {
                target,
                offset,
                buffer,
            } = &request
            else {
                return Err(Error::DeviceIo);
            };
            assert_eq!(*target, StorageTarget::Filesystem);
            assert_eq!(
                offset.get(),
                physical_base
                    .checked_add(14)
                    .ok_or(Error::ArithmeticOverflow)?
            );
            assert_eq!(buffer, b"Q");
            *expected.get_mut(14).ok_or(Error::DeviceRange)? = b'Q';
            writes = suspended.complete(fixture.disk.complete(request)?)?;
        }
        let payloads = fixture.disk.filesystem_fence(writes)?;
        let payloads = fixture.disk.sequence(payloads)?;
        let commit = fixture.disk.transfer(payloads.submit())?;
        let durability = fixture.disk.transfer(commit.submit())?;
        let (commit_flush, pending) = durability.submit();
        let durable = pending.complete(fixture.disk.complete(commit_flush)?)?;
        let (epoch, checkpoint) = durable
            .publish(
                fixture
                    .coordinator
                    .acquire_visibility(ticket)
                    .ok_or(Error::ClusterReferenceConflict)?,
                &mut fixture.coordinator,
            )
            .map_err(|(error, _)| error)?
            .into_parts();
        fixture.cache.publish(&epoch);
        fixture.epoch = epoch;

        let mut actual = vec![0xff_u8; 4096];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::from_bytes(4096), &mut actual))?,
            ReadBytes::from_usize(4096),
        );
        assert_eq!(actual, expected);
        // Recover the durable journal without first writing the outstanding home metadata.
        drop(checkpoint);
        fixture.remount()?;
        actual.fill(0xff);
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::from_bytes(4096), &mut actual))?,
            ReadBytes::from_usize(4096),
        );
        assert_eq!(actual, expected);
    }
    Ok(())
}

/// Stop at a multi-block transfer without acknowledging it or issuing its barrier.
/// # Errors
/// Rejects a missing batch or a failed preceding transfer.
fn interrupt_batch<N>(
    disk: &mut Disk,
    mut sequence: StorageRequestSequence<N>,
) -> Result<StorageRequest> {
    while let StorageRequestSequenceStep::Submit { request, suspended } = sequence.advance() {
        if matches!(&request, StorageRequest::Write { buffer, .. } if buffer.len() >= 3 * 4096) {
            return Ok(request);
        }
        sequence = suspended.complete(disk.complete(request)?)?;
    }
    Err(Error::DeviceIo)
}

#[test]
fn incomplete_data_or_journal_batch_cannot_publish_file_growth() -> Result<()> {
    for target in [StorageTarget::Filesystem, StorageTarget::ExternalJournal] {
        let mut fixture = Fixture::new()?;
        let file = fixture.a;
        let ticket = fixture.coordinator.admit_mutation()?;
        let data = vec![0x5a; 3 * 4096];
        let (resolved, ()) = fixture.disk.resolve_change(
            &fixture.profile,
            &fixture.epoch,
            &fixture.coordinator,
            ticket,
            &mut PlainCrypto,
            |pass| {
                let selected = pass.file(file)?;
                pass.write_file_range(selected, FileOffset::from_bytes(4096), &data)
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
        let request = match target {
            StorageTarget::Filesystem => interrupt_batch(&mut fixture.disk, prepared.start())?,
            StorageTarget::ExternalJournal => {
                let payloads = fixture.disk.ordered_data(prepared.start(), |_, _| Ok(()))?;
                interrupt_batch(&mut fixture.disk, payloads)?
            }
        };
        assert_eq!(request.target(), target);
        let StorageRequest::Write { offset, buffer, .. } = request else {
            return Err(Error::DeviceIo);
        };
        let start = usize::try_from(offset.get()).map_err(|_| Error::DeviceRange)?;
        let (blocks, tail) = buffer.as_chunks::<4096>();
        assert!(tail.is_empty());
        let filesystem = fixture.disk.filesystem.clone();
        let journal = fixture.disk.journal.clone();
        // A device may persist a later block first. Exercise each block both as
        // the sole survivor and as the only gap in the submitted transfer.
        for selected in 0..blocks.len() {
            for isolated in [true, false] {
                fixture.disk.filesystem.clone_from(&filesystem);
                fixture.disk.journal.clone_from(&journal);
                let image = match target {
                    StorageTarget::Filesystem => &mut fixture.disk.filesystem,
                    StorageTarget::ExternalJournal => &mut fixture.disk.journal,
                };
                let (destinations, _) = image
                    .get_mut(start..)
                    .and_then(|bytes| bytes.get_mut(..buffer.len()))
                    .ok_or(Error::DeviceRange)?
                    .as_chunks_mut::<4096>();
                for (index, (destination, block)) in destinations.iter_mut().zip(blocks).enumerate()
                {
                    if (index == selected) == isolated {
                        *destination = *block;
                    }
                }
                fixture.remount()?;
                let mut bytes = [0; 2];
                assert_eq!(
                    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?,
                    ReadBytes::from_usize(1)
                );
                assert_eq!(bytes.first(), Some(&b'a'));
            }
        }
    }
    Ok(())
}

/// Writes the label transaction through its commit record, stopping before the durability flush.
/// The caller can supply a completion for that exact barrier without publishing the epoch.
///
/// # Errors
/// Returns admission, label resolution, commit preparation or pre-barrier transfer failures.
fn label_commit_barrier(fixture: &mut Fixture) -> Result<(u64, ext4_core::CommitDurability)> {
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| pass.set_volume_label(Ext4VolumeLabel::new(b"committed")?),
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
    let payloads = fixture.disk.sequence(prepared.start())?;
    let commit = fixture.disk.transfer(payloads.submit())?;
    Ok((ticket, fixture.disk.transfer(commit.submit())?))
}

/// Completes the label transaction's durability flush but leaves publication to the caller.
///
/// # Errors
/// Propagates preparation and I/O errors, including rejection of the flush completion.
pub(super) fn durable_label_change(
    fixture: &mut Fixture,
) -> Result<(u64, ext4_core::DurableMutation)> {
    let (ticket, barrier) = label_commit_barrier(fixture)?;
    let (request, pending) = barrier.submit();
    Ok((ticket, pending.complete(fixture.disk.complete(request)?)?))
}

#[test]
fn dirty_primary_label_resolves_without_a_second_lower_read() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let home = *fixture
        .disk
        .filesystem
        .first_chunk::<4096>()
        .ok_or(Error::DeviceRange)?;
    let label = Ext4VolumeLabel::new(b"committed")?;
    let (ticket, durable) = durable_label_change(&mut fixture)?;
    let visibility = fixture
        .coordinator
        .acquire_visibility(ticket)
        .ok_or(Error::ClusterReferenceConflict)?;
    let (dirty, checkpoint) = durable
        .publish(visibility, &mut fixture.coordinator)
        .map_err(|(error, _durable)| error)?
        .into_parts();
    assert_eq!(dirty.identity().label(), label);
    assert_eq!(fixture.disk.filesystem.first_chunk::<4096>(), Some(&home));

    // A second resolution may use the published overlay, but cannot commit before checkpoint.
    let effects = fixture.disk.storage_effects;
    let next = fixture.coordinator.admit_mutation()?;
    let mut ready =
        MutationResolveOperation::new(&fixture.profile).accept(StorageEvent::Admitted)?;
    let mut cache = MetadataCache::default();
    let mut crypto = PlainCrypto;
    let result = {
        let mut pass = ready.begin_pass(
            fixture.coordinator.mutation_context(cache.access(&dirty))?,
            Ext4Timestamp::from_seconds(3),
            &mut crypto,
        )?;
        pass.set_volume_label(Ext4VolumeLabel::new(b"not-committed")?)?;
        pass.resolve(next, &fixture.coordinator)
    };
    let MutationResolveTransition::Complete(resolved) = ready.finish(result) else {
        return Err(Error::DeviceIo);
    };
    drop(resolved?);
    assert!(fixture.coordinator.acquire_commit(next)?.is_none());
    assert_eq!(fixture.disk.storage_effects, effects);
    drop(checkpoint);
    fixture.remount()?;
    assert_eq!(fixture.epoch.identity().label(), label);
    Ok(())
}

#[test]
fn failed_or_foreign_commit_flush_cannot_publish() -> Result<()> {
    for wrong_target in [false, true] {
        let mut fixture = Fixture::new()?;
        let (_ticket, barrier) = label_commit_barrier(&mut fixture)?;
        let (request, pending) = barrier.submit();
        let completion = if wrong_target {
            let foreign = match request {
                StorageRequest::Flush {
                    target: StorageTarget::Filesystem,
                } => StorageTarget::ExternalJournal,
                StorageRequest::Flush {
                    target: StorageTarget::ExternalJournal,
                } => StorageTarget::Filesystem,
                _ => return Err(Error::DeviceIo),
            };
            StorageCompletion::success(CompletedStorageTransfer::Flush { target: foreign }, 0)
        } else {
            StorageCompletion::failure(
                CompletedStorageTransfer::from_request(request),
                Error::DeviceIo,
            )
        };
        assert!(matches!(pending.complete(completion), Err(Error::DeviceIo)));
        assert!(!fixture.coordinator.publication_is_idle());
        assert!(
            fixture
                .coordinator
                .acquire_checkpoint(fixture.epoch.sequence())
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn revoked_session_rejects_issued_commit_and_cached_reads() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| pass.set_volume_label(Ext4VolumeLabel::new(b"uncommitted")?),
    )?;
    let reserved = resolved.reserve(
        fixture.coordinator.grant_intent(ticket),
        &fixture.coordinator,
    )?;
    let commit = fixture
        .coordinator
        .acquire_commit(ticket)?
        .ok_or(Error::ClusterReferenceConflict)?;
    let effects = fixture.disk.storage_effects;
    fixture.coordinator.revoke_media_ownership();
    assert!(matches!(
        reserved.prepare_commit(
            commit,
            &mut fixture.coordinator,
            &fixture.epoch,
            &mut fixture.cache
        ),
        Err(Error::MmpOwnershipLost)
    ));
    assert_eq!(
        fixture.coordinator.admit_mutation(),
        Err(Error::MmpOwnershipLost)
    );
    assert!(matches!(
        fixture.coordinator.acquire_commit(ticket),
        Err(Error::MmpOwnershipLost)
    ));
    assert!(matches!(
        fixture
            .coordinator
            .read_context(fixture.cache.access(&fixture.epoch)),
        Err(Error::MmpOwnershipLost)
    ));
    assert_eq!(fixture.disk.storage_effects, effects);
    Ok(())
}

#[test]
fn revoked_session_retains_durable_commit_for_fresh_mount_recovery() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (ticket, durable) = durable_label_change(&mut fixture)?;
    let visibility = fixture
        .coordinator
        .acquire_visibility(ticket)
        .ok_or(Error::ClusterReferenceConflict)?;
    let effects = fixture.disk.storage_effects;
    fixture.coordinator.revoke_media_ownership();
    let (error, durable) = durable
        .publish(visibility, &mut fixture.coordinator)
        .err()
        .ok_or(Error::DeviceIo)?;
    assert_eq!(error, Error::MmpOwnershipLost);
    assert!(fixture.coordinator.acquire_visibility(ticket).is_none());
    assert_eq!(fixture.disk.storage_effects, effects);
    drop(durable);
    let (_, epoch, _, _mmp) = fixture.disk.mount(MountAccess::ReadWrite)?.into_parts();
    assert_eq!(
        epoch.identity().label(),
        Ext4VolumeLabel::new(b"committed")?
    );
    Ok(())
}

#[test]
fn revoked_session_rejects_an_issued_checkpoint_grant() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (ticket, durable) = durable_label_change(&mut fixture)?;
    let visibility = fixture
        .coordinator
        .acquire_visibility(ticket)
        .ok_or(Error::ClusterReferenceConflict)?;
    let (epoch, checkpoint) = durable
        .publish(visibility, &mut fixture.coordinator)
        .map_err(|(error, _durable)| error)?
        .into_parts();
    let lease = fixture
        .coordinator
        .acquire_checkpoint(epoch.sequence())
        .ok_or(Error::ClusterReferenceConflict)?;
    let effects = fixture.disk.storage_effects;
    fixture.coordinator.revoke_media_ownership();
    let (error, checkpoint) = checkpoint
        .start(lease, &fixture.coordinator)
        .err()
        .ok_or(Error::DeviceIo)?;
    assert_eq!(error, Error::MmpOwnershipLost);
    assert!(
        fixture
            .coordinator
            .acquire_checkpoint(epoch.sequence())
            .is_none()
    );
    assert_eq!(fixture.disk.storage_effects, effects);
    drop(checkpoint);
    Ok(())
}

#[test]
fn revoked_session_rejects_completed_checkpoint_publication() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (ticket, durable) = durable_label_change(&mut fixture)?;
    let visibility = fixture
        .coordinator
        .acquire_visibility(ticket)
        .ok_or(Error::ClusterReferenceConflict)?;
    let (epoch, checkpoint) = durable
        .publish(visibility, &mut fixture.coordinator)
        .map_err(|(error, _durable)| error)?
        .into_parts();
    let lease = fixture
        .coordinator
        .acquire_checkpoint(epoch.sequence())
        .ok_or(Error::ClusterReferenceConflict)?;
    let sequence = checkpoint
        .start(lease, &fixture.coordinator)
        .map_err(|(error, _checkpoint)| error)?;
    let home = fixture.disk.sequence(sequence)?;
    let ext4_core::HomeBlockCompletion::Retire(record) = fixture.disk.transfer(home.submit())?
    else {
        return Err(Error::JournalCorrupt);
    };
    let barrier = fixture.disk.transfer(record.submit())?;
    let (request, pending) = barrier.submit();
    let publication = pending.complete(fixture.disk.complete(request)?)?;
    let effects = fixture.disk.storage_effects;
    fixture.coordinator.revoke_media_ownership();
    let (error, publication) = publication
        .publish(&mut fixture.coordinator)
        .err()
        .ok_or(Error::DeviceIo)?;
    assert_eq!(error, Error::MmpOwnershipLost);
    assert!(!fixture.coordinator.publication_is_idle());
    assert!(matches!(
        fixture.coordinator.acquire_commit(ticket),
        Err(Error::MmpOwnershipLost)
    ));
    assert_eq!(fixture.disk.storage_effects, effects);
    drop(publication);
    Ok(())
}

#[test]
fn durable_publications_retain_state_after_mismatched_authority() -> Result<()> {
    let mut origin = Fixture::new()?;
    let mut other = Fixture::new()?;
    let ticket = origin.coordinator.admit_mutation()?;
    let (resolved, ()) = origin.disk.resolve_change(
        &origin.profile,
        &origin.epoch,
        &origin.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| pass.set_volume_label(Ext4VolumeLabel::new(b"scoped")?),
    )?;
    let prepared = resolved
        .reserve(origin.coordinator.grant_intent(ticket), &origin.coordinator)?
        .prepare_commit(
            origin
                .coordinator
                .acquire_commit(ticket)?
                .ok_or(ext4_core::Error::ClusterReferenceConflict)?,
            &mut origin.coordinator,
            &origin.epoch,
            &mut origin.cache,
        )?;
    let payload = origin.disk.sequence(prepared.start())?;
    let record = origin.disk.transfer(payload.submit())?;
    let barrier = origin.disk.transfer(record.submit())?;
    let (request, pending) = barrier.submit();
    let durable = pending.complete(origin.disk.complete(request)?)?;
    let other_ticket = other.coordinator.admit_mutation()?;
    let (other_resolved, ()) = other.disk.resolve_change(
        &other.profile,
        &other.epoch,
        &other.coordinator,
        other_ticket,
        &mut PlainCrypto,
        |pass| pass.set_volume_label(Ext4VolumeLabel::new(b"other")?),
    )?;
    let other_prepared = other_resolved
        .reserve(
            other.coordinator.grant_intent(other_ticket),
            &other.coordinator,
        )?
        .prepare_commit(
            other
                .coordinator
                .acquire_commit(other_ticket)?
                .ok_or(Error::ClusterReferenceConflict)?,
            &mut other.coordinator,
            &other.epoch,
            &mut other.cache,
        )?;
    let effects = origin.disk.storage_effects;
    let (error, durable) = durable
        .publish(
            other
                .coordinator
                .acquire_visibility(other_ticket)
                .ok_or(ext4_core::Error::ClusterReferenceConflict)?,
            &mut other.coordinator,
        )
        .err()
        .ok_or(Error::DeviceIo)?;
    assert_eq!(error, Error::ClusterReferenceConflict);
    other_prepared
        .abort(&mut other.coordinator, &mut other.cache)
        .map_err(|(error, _prepared)| error)?;
    let wrong_ticket = origin.coordinator.admit_mutation()?;
    assert!(
        origin
            .coordinator
            .acquire_visibility(wrong_ticket)
            .is_none()
    );
    let (epoch, checkpoint) = durable
        .publish(
            origin
                .coordinator
                .acquire_visibility(ticket)
                .ok_or(ext4_core::Error::ClusterReferenceConflict)?,
            &mut origin.coordinator,
        )
        .map_err(|(error, _durable)| error)?
        .into_parts();
    assert_eq!(origin.disk.storage_effects, effects);
    assert_eq!(epoch.identity().label(), Ext4VolumeLabel::new(b"scoped")?);
    assert!(
        other
            .coordinator
            .acquire_checkpoint(epoch.sequence())
            .is_none()
    );
    assert!(origin.coordinator.acquire_commit(wrong_ticket)?.is_none());
    let sequence = checkpoint
        .start(
            origin
                .coordinator
                .acquire_checkpoint(epoch.sequence())
                .ok_or(ext4_core::Error::ClusterReferenceConflict)?,
            &origin.coordinator,
        )
        .map_err(|(error, _checkpoint)| error)?;
    let home = origin.disk.sequence(sequence)?;
    let ext4_core::HomeBlockCompletion::Retire(record) = origin.disk.transfer(home.submit())?
    else {
        return Err(Error::JournalCorrupt);
    };
    let barrier = origin.disk.transfer(record.submit())?;
    let (request, pending) = barrier.submit();
    let publication = pending.complete(origin.disk.complete(request)?)?;
    let effects = origin.disk.storage_effects;
    let (error, publication) = publication
        .publish(&mut other.coordinator)
        .err()
        .ok_or(Error::DeviceIo)?;
    assert_eq!(error, Error::ClusterReferenceConflict);
    origin.epoch = publication
        .publish(&mut origin.coordinator)
        .map_err(|(error, _publication)| error)?;
    assert_eq!(origin.disk.storage_effects, effects);
    origin.remount()?;
    assert_eq!(
        origin.epoch.identity().label(),
        Ext4VolumeLabel::new(b"scoped")?
    );
    Ok(())
}

#[test]
fn sparse_extension_zeroes_initialized_storage_after_interrupted_write() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let target = pass.file(file)?;
            pass.write_file_range(target, FileOffset::from_bytes(1), b"SECRET")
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
                .ok_or(ext4_core::Error::ClusterReferenceConflict)?,
            &mut fixture.coordinator,
            &fixture.epoch,
            &mut fixture.cache,
        )?;
    {
        let _payload_sequence = fixture.disk.ordered_data(prepared.start(), |_, _| Ok(()))?;
        // A crash loses preparation and publication state after data reaches its home block.
    }
    let (profile, epoch, coordinator, _mmp) =
        fixture.disk.mount(MountAccess::ReadWrite)?.into_parts();
    fixture.profile = profile;
    fixture.cache = MetadataCache::try_new(&epoch)?;
    fixture.epoch = epoch;
    fixture.coordinator = coordinator;
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_file(file)?.size()))?,
        FileSize::from_bytes(1)
    );
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.extend_file(target, FileSize::from_bytes(7))
    })?;
    let mut bytes = [0xff; 7];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?,
        ReadBytes::from_usize(7)
    );
    assert_eq!(bytes, [b'a', 0, 0, 0, 0, 0, 0]);
    Ok(())
}

#[test]
fn journaled_file_data_publishes_before_home_checkpoint() -> Result<()> {
    check_journaled_overwrite_visibility(JournaledEdit::CrossBlock)
}

#[test]
fn journaled_full_overwrites_keep_latest_block_through_checkpoint() -> Result<()> {
    check_journaled_overwrite_visibility(JournaledEdit::FullBlock)
}

#[test]
fn journaled_partial_zeroes_and_truncate_keep_other_staged_bytes() -> Result<()> {
    check_journaled_overwrite_visibility(JournaledEdit::Zeroes)
}

/// Payload scenarios sharing the journal barrier and checkpoint assertions.
enum JournaledEdit {
    /// Overlap an initialized edge with a new allocation.
    CrossBlock,
    /// Replace an entire initialized block twice.
    FullBlock,
    /// Clear cold and already staged ranges, then truncate the remainder.
    Zeroes,
}

/// Exercises journal publication and checkpoint for the selected file edits.
fn check_journaled_overwrite_visibility(edit: JournaledEdit) -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    fixture
        .disk
        .encode_inode(NodeId::File(file), 0x0008_4000, None)?;
    fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
    // Start with a complete, checkpointed first block and an unallocated second block.
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.write_file_range(target, FileOffset::ZERO, &[b'a'; 4096])
    })?;
    let mut byte = [0];
    let (_read, request) = fixture.suspend_payload(file, &mut byte)?;
    let home = usize::try_from(request.offset().ok_or(Error::DeviceRange)?.get())
        .map_err(|_| Error::DeviceRange)?;
    let zero_prefix = b"a\0\0aLEFT\0\0\0RIGHT";
    let mut zero_home = [0_u8; 4096];
    for (target, byte) in zero_home.iter_mut().zip(zero_prefix) {
        *target = *byte;
    }
    let (read_offset, before, after_home, after_read): (u64, &[u8], &[u8], &[u8]) = match edit {
        JournaledEdit::FullBlock => (0, &[b'a'; 4096], &[b'K'; 4096], &[b'K'; 4096]),
        JournaledEdit::CrossBlock => (4093, b"aaa", b"aJX", b"aJXYM"),
        JournaledEdit::Zeroes => (0, &[b'a'; 4096], &zero_home, zero_prefix),
    };
    let home_start = home
        .checked_add(usize::try_from(read_offset).map_err(|_| Error::ArithmeticOverflow)?)
        .ok_or(Error::ArithmeticOverflow)?;
    let home_bytes = home_start
        ..home_start
            .checked_add(before.len())
            .ok_or(Error::ArithmeticOverflow)?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let target = pass.file(file)?;
            match edit {
                JournaledEdit::FullBlock => {
                    pass.write_file_range(target, FileOffset::ZERO, &[b'J'; 4096])?;
                    pass.write_file_range(target, FileOffset::ZERO, &[b'K'; 4096])
                }
                JournaledEdit::CrossBlock => {
                    // The first write uses both the committed block and a new allocation;
                    // the overlap then patches both staged block images in place.
                    pass.write_file_range(target, FileOffset::from_bytes(4094), b"JKLM")?;
                    pass.write_file_range(target, FileOffset::from_bytes(4095), b"XY")
                }
                JournaledEdit::Zeroes => {
                    pass.zero_file_range(
                        target,
                        FileOffset::from_bytes(1),
                        FileOffset::from_bytes(3),
                        ZeroRangeAllocation::Retain,
                    )?;
                    pass.write_file_range(target, FileOffset::from_bytes(4), b"LEFTmidRIGHT")?;
                    pass.zero_file_range(
                        target,
                        FileOffset::from_bytes(8),
                        FileOffset::from_bytes(11),
                        ZeroRangeAllocation::Retain,
                    )?;
                    pass.truncate_file(target, FileSize::from_bytes(16))
                }
            }
        },
    )?;
    let ready = resolved
        .reserve(
            fixture.coordinator.grant_intent(ticket),
            &fixture.coordinator,
        )?
        .prepare_commit(
            fixture
                .coordinator
                .acquire_commit(ticket)?
                .ok_or(ext4_core::Error::ClusterReferenceConflict)?,
            &mut fixture.coordinator,
            &fixture.epoch,
            &mut fixture.cache,
        )?;
    let payload = fixture.disk.sequence(ready.start())?;
    let commit_record = fixture.disk.transfer(payload.submit())?;
    let durability = fixture.disk.transfer(commit_record.submit())?;
    let (request, pending) = durability.submit();
    let durable = pending.complete(fixture.disk.complete(request)?)?;
    assert_eq!(
        fixture.disk.filesystem.get(home_bytes.clone()),
        Some(before)
    );
    let (epoch, checkpoint) = durable
        .publish(
            fixture
                .coordinator
                .acquire_visibility(ticket)
                .ok_or(ext4_core::Error::ClusterReferenceConflict)?,
            &mut fixture.coordinator,
        )
        .map_err(|(error, _durable)| error)?
        .into_parts();
    fixture.epoch = epoch;
    fixture.cache.publish(&fixture.epoch);
    let read_result = |fixture: &mut Fixture, bytes: &mut [u8]| {
        fixture.read(|pass| pass.read_file(file, FileOffset::from_bytes(read_offset), bytes))
    };
    let mut bytes = vec![0; after_read.len()];
    assert_eq!(
        read_result(&mut fixture, &mut bytes)?,
        ReadBytes::from_usize(after_read.len())
    );
    assert_eq!(bytes, after_read);
    assert_eq!(
        fixture.disk.filesystem.get(home_bytes.clone()),
        Some(before)
    );
    let home_writes = fixture.disk.sequence(
        checkpoint
            .start(
                fixture
                    .coordinator
                    .acquire_checkpoint(fixture.epoch.sequence())
                    .ok_or(ext4_core::Error::ClusterReferenceConflict)?,
                &fixture.coordinator,
            )
            .map_err(|(error, _checkpoint)| error)?,
    )?;
    let ext4_core::HomeBlockCompletion::Retire(clean_record) =
        fixture.disk.transfer(home_writes.submit())?
    else {
        return Err(Error::JournalCorrupt);
    };
    let clean_durability = fixture.disk.transfer(clean_record.submit())?;
    let (request, pending) = clean_durability.submit();
    let clean = pending.complete(fixture.disk.complete(request)?)?;
    fixture.epoch = clean
        .publish(&mut fixture.coordinator)
        .map_err(|(error, _publication)| error)?;
    assert_eq!(fixture.disk.filesystem.get(home_bytes), Some(after_home));
    fixture.remount()?;
    bytes.fill(0);
    assert_eq!(
        read_result(&mut fixture, &mut bytes)?,
        ReadBytes::from_usize(after_read.len())
    );
    assert_eq!(bytes, after_read);
    Ok(())
}

#[test]
fn journal_acquisition_revocation_and_preparation_are_exclusive() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let resolve = |fixture: &mut Fixture| -> Result<ReservedMutation> {
        let (resolved, ()) = fixture.disk.resolve_change(
            &fixture.profile,
            &fixture.epoch,
            &fixture.coordinator,
            ticket,
            &mut PlainCrypto,
            |pass| pass.set_volume_label(Ext4VolumeLabel::new(b"exclusive")?),
        )?;
        resolved.reserve(
            fixture.coordinator.grant_intent(ticket),
            &fixture.coordinator,
        )
    };
    let old = fixture
        .coordinator
        .acquire_commit(ticket)?
        .ok_or(Error::DeviceIo)?;
    assert!(fixture.coordinator.acquire_commit(ticket)?.is_none());
    let cancelled = old.acquisition();
    fixture.coordinator.revoke_unprepared_commit(cancelled);
    let current = fixture
        .coordinator
        .acquire_commit(ticket)?
        .ok_or(Error::DeviceIo)?;
    let acquired = current.acquisition();
    fixture.coordinator.revoke_unprepared_commit(cancelled);
    assert!(fixture.coordinator.acquire_commit(ticket)?.is_none());
    assert!(matches!(
        resolve(&mut fixture)?.prepare_commit(
            old,
            &mut fixture.coordinator,
            &fixture.epoch,
            &mut fixture.cache
        ),
        Err(Error::ClusterReferenceConflict)
    ));
    let prepared = resolve(&mut fixture)?.prepare_commit(
        current,
        &mut fixture.coordinator,
        &fixture.epoch,
        &mut fixture.cache,
    )?;
    fixture.coordinator.revoke_unprepared_commit(acquired);
    assert!(fixture.coordinator.acquire_commit(ticket)?.is_none());
    prepared
        .abort(&mut fixture.coordinator, &mut fixture.cache)
        .map_err(|(error, _prepared)| error)?;
    assert!(fixture.coordinator.publication_is_idle());
    let foreign = Fixture::new()?;
    let reserved = resolve(&mut fixture)?;
    let grant = fixture
        .coordinator
        .acquire_commit(ticket)?
        .ok_or(Error::DeviceIo)?;
    assert!(matches!(
        reserved.prepare_commit(
            grant,
            &mut fixture.coordinator,
            &foreign.epoch,
            &mut fixture.cache
        ),
        Err(Error::ClusterReferenceConflict)
    ));
    assert!(fixture.coordinator.publication_is_idle());
    fixture.mutate(|pass| pass.set_volume_label(Ext4VolumeLabel::new(b"after-abort")?))?;
    assert_eq!(
        fixture.epoch.identity().label(),
        Ext4VolumeLabel::new(b"after-abort")?
    );
    Ok(())
}
