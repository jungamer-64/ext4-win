//! Visibility and revocation across journal commit, home checkpoint and remount.

use super::*;

/// # Errors
/// Returns actual fixture, preparation, storage or commit failures.
fn label_commit_barrier(fixture: &mut Fixture) -> Result<(u64, ext4_core::CommitDurability)> {
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve(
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
    let ordered = fixture.disk.sequence(prepared.start())?;
    let payloads = fixture.disk.transfer(ordered.submit())?;
    let payloads = fixture.disk.sequence(payloads)?;
    let commit = fixture.disk.transfer(payloads.submit())?;
    Ok((ticket, fixture.disk.transfer(commit.submit())?))
}

/// # Errors
/// Returns preparation, storage or commit completion failures.
pub(super) fn durable_label_change(
    fixture: &mut Fixture,
) -> Result<(u64, ext4_core::DurableMutation)> {
    let (ticket, barrier) = label_commit_barrier(fixture)?;
    let (request, pending) = barrier.submit();
    Ok((ticket, pending.complete(fixture.disk.complete(request)?)?))
}

/// # Errors
/// Returns fixture, commit preparation or storage setup failures.
/// # Panics
/// Fails if an unsuccessful or foreign flush yields publication authority.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe the commit publication boundary"
)]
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

/// # Errors
/// Returns fixture or pre-revocation preparation failure.
/// # Panics
/// Fails if an issued commit acquisition or cached reader bypasses session revocation.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe externally revoked session authority"
)]
fn revoked_session_rejects_issued_commit_and_cached_reads() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve(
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

/// # Errors
/// Returns fixture, storage or recovery failure.
/// # Panics
/// Fails if a durable commit can consume a visibility grant after ownership revocation.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions distinguish a durable effect from rejected publication"
)]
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

/// # Errors
/// Returns fixture, storage or pre-revocation publication failure.
/// # Panics
/// Fails if a previously granted checkpoint starts writes or reconstructs admission after revocation.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe checkpoint authority and actual lower effects"
)]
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

/// # Errors
/// Returns fixture or actual checkpoint storage failure.
/// # Panics
/// Fails if completed home/journal writes restore a revoked mount session.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe revocation after real durability effects"
)]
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
    let record = fixture.disk.transfer(home.submit())?;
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

/// # Errors
/// Returns fixture, storage, or journal transition failures.
/// # Panics
/// Fails if rejected publication loses the durable mutation or accepts another mount or ticket.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions verify durable-state retention and publication through real storage"
)]
fn durable_publications_retain_state_after_mismatched_authority() -> Result<()> {
    let mut origin = Fixture::new()?;
    let mut other = Fixture::new()?;
    let ticket = origin.coordinator.admit_mutation()?;
    let (resolved, ()) = origin.disk.resolve(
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
    let ordered = origin.disk.sequence(prepared.start())?;
    let sequence = origin.disk.transfer(ordered.submit())?;
    let payload = origin.disk.sequence(sequence)?;
    let record = origin.disk.transfer(payload.submit())?;
    let barrier = origin.disk.transfer(record.submit())?;
    let (request, pending) = barrier.submit();
    let durable = pending.complete(origin.disk.complete(request)?)?;
    let other_ticket = other.coordinator.admit_mutation()?;
    let (other_resolved, ()) = other.disk.resolve(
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
    let record = origin.disk.transfer(home.submit())?;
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

/// # Errors
/// Returns mount, write, durability or read failures while recovering an interrupted extension.
/// # Panics
/// Fails if data flushed without an EOF commit becomes visible through sparse extension.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe bytes after an independently interrupted persistence boundary"
)]
fn sparse_extension_zeroes_initialized_storage_after_interrupted_write() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve(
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
        let ordered = fixture.disk.sequence(prepared.start())?;
        let _payload_sequence = fixture.disk.transfer(ordered.submit())?;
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

/// # Errors
/// Returns storage, journal, or read failure while exercising the production commit protocol.
/// # Panics
/// Fails if journaled bytes reach home early or are absent from the published epoch overlay.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe physical storage and published reads across the commit boundary"
)]
fn journaled_file_data_publishes_before_home_checkpoint() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    fixture
        .disk
        .encode_inode(NodeId::File(file), 0x0008_4000, None)?;
    fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
    let mut byte = [0];
    let (_read, request) = fixture.suspend_payload(file, &mut byte)?;
    let home = usize::try_from(request.offset().ok_or(Error::DeviceRange)?.get())
        .map_err(|_| Error::DeviceRange)?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let target = pass.file(file)?;
            pass.write_file_range(target, FileOffset::ZERO, b"J")?;
            pass.write_file_range(target, FileOffset::ZERO, b"K")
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
    let StorageRequestSequenceStep::Finished(ordered) = ready.start().advance() else {
        return Err(Error::InvalidWriteRange);
    };
    let payload_sequence = fixture.disk.transfer(ordered.submit())?;
    let payload = fixture.disk.sequence(payload_sequence)?;
    let commit_record = fixture.disk.transfer(payload.submit())?;
    let durability = fixture.disk.transfer(commit_record.submit())?;
    let (request, pending) = durability.submit();
    let durable = pending.complete(fixture.disk.complete(request)?)?;
    assert_eq!(fixture.disk.filesystem.get(home), Some(&b'a'));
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
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut byte))?;
    assert_eq!(byte, *b"K");
    assert_eq!(fixture.disk.filesystem.get(home), Some(&b'a'));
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
    let clean_record = fixture.disk.transfer(home_writes.submit())?;
    let clean_durability = fixture.disk.transfer(clean_record.submit())?;
    let (request, pending) = clean_durability.submit();
    let clean = pending.complete(fixture.disk.complete(request)?)?;
    fixture.epoch = clean
        .publish(&mut fixture.coordinator)
        .map_err(|(error, _publication)| error)?;
    assert_eq!(fixture.disk.filesystem.get(home), Some(&b'K'));
    Ok(())
}

/// # Errors
/// Returns fixture, acquisition, mutation-resolution or preparation failures.
/// # Panics
/// Fails if revocation revalidates an older lease or an owned preparation admits another commit.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions verify journal ownership through real resolve and prepare boundaries"
)]
fn journal_acquisition_revocation_and_preparation_are_exclusive() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let resolve = |fixture: &mut Fixture| -> Result<ReservedMutation> {
        let (resolved, ()) = fixture.disk.resolve(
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
    fixture.coordinator.revoke_unprepared_commit(ticket);
    let current = fixture
        .coordinator
        .acquire_commit(ticket)?
        .ok_or(Error::DeviceIo)?;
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
    fixture.coordinator.revoke_unprepared_commit(ticket);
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
