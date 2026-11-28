//! Isolation and revalidation of reads and mutations across committed epochs.

use super::*;

/// # Errors
/// Propagates fixture, context and provisional pass construction failures.
/// # Panics
/// Fails if read-only, foreign or revoked sessions can seal ordinary mutation staging.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions exercise current admission and revocation contracts"
)]
fn mutation_staging_requires_current_writable_session_admission() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let mut foreign = Fixture::new()?;
    assert!(matches!(
        fixture
            .coordinator
            .mutation_context(foreign.cache.access(&foreign.epoch)),
        Err(Error::StaleReadContext)
    ));
    let (_profile, read_only, read_only_coordinator, _lease) = fixture
        .disk
        .mount(MountAccess::ReadOnly {
            recovery: ext4_core::ReadOnlyRecovery::Memory {
                limit: RecoveryMemoryLimit::DEFAULT,
            },
        })?
        .into_parts();
    let mut read_only_cache = MetadataCache::default();
    assert!(matches!(
        read_only_coordinator.mutation_context(read_only_cache.access(&read_only)),
        Err(Error::ReadOnlyFilesystem)
    ));
    let ticket = fixture.coordinator.admit_mutation()?;
    let mut ready =
        MutationResolveOperation::new(&fixture.profile).accept(OperationEvent::Admitted)?;
    let context = fixture
        .coordinator
        .mutation_context(fixture.cache.access(&fixture.epoch))?;
    fixture.coordinator.revoke_media_ownership();
    let mut crypto = PlainCrypto;
    let pass = ready.begin_pass(context, Ext4Timestamp::from_seconds(2), &mut crypto)?;
    assert!(matches!(
        pass.resolve(ticket, &fixture.coordinator),
        Err(Error::MmpOwnershipLost)
    ));
    assert!(matches!(
        fixture
            .coordinator
            .mutation_context(foreign.cache.access(&foreign.epoch)),
        Err(Error::MmpOwnershipLost)
    ));
    Ok(())
}

/// # Errors
/// Returns fixture construction or mutation resolution failures.
/// # Panics
/// Fails if equal disk UUIDs and local counters let one mount consume another mount's state.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe session isolation through production boundaries"
)]
fn mount_sessions_isolate_plans_grants_and_read_provenance() -> Result<()> {
    let mut origin = Fixture::new()?;
    let mut other = Fixture::new()?;
    assert_eq!(
        origin.epoch.identity().uuid(),
        other.epoch.identity().uuid()
    );
    assert_eq!(origin.epoch.sequence(), other.epoch.sequence());
    assert!(matches!(
        other
            .coordinator
            .read_context(other.cache.access(&origin.epoch)),
        Err(Error::StaleReadContext)
    ));
    let ticket = origin.coordinator.admit_mutation()?;
    let resolve = |fixture: &mut Fixture| {
        fixture
            .disk
            .resolve(
                &fixture.profile,
                &fixture.epoch,
                &fixture.coordinator,
                ticket,
                &mut PlainCrypto,
                |pass| pass.set_volume_label(Ext4VolumeLabel::new(b"scoped")?),
            )
            .map(|(resolved, ())| resolved)
    };
    let resolved = resolve(&mut origin)?;
    assert!(matches!(
        resolved.reserve(other.coordinator.grant_intent(ticket), &other.coordinator),
        Err(Error::ClusterReferenceConflict)
    ));
    let resolved = resolve(&mut origin)?;
    assert!(matches!(
        resolved.reserve(other.coordinator.grant_intent(ticket), &origin.coordinator),
        Err(Error::ClusterReferenceConflict)
    ));
    let reserved = resolve(&mut origin)?
        .reserve(origin.coordinator.grant_intent(ticket), &origin.coordinator)?;
    assert!(matches!(
        reserved.prepare_commit(
            other
                .coordinator
                .acquire_commit(ticket)?
                .ok_or(ext4_core::Error::ClusterReferenceConflict)?,
            &mut origin.coordinator,
            &origin.epoch,
            &mut origin.cache
        ),
        Err(Error::ClusterReferenceConflict)
    ));
    let old_read = EpochReadOperation::new(&origin.profile);
    let old_directory = DirectoryReadOperation::new(
        &origin.profile,
        DirectoryNodeId::ROOT,
        DirectoryScanCursor::start(),
    );
    let old_resolver = MutationResolveOperation::new(&origin.profile);
    let stale_plan = resolve(&mut origin)?;
    origin.remount()?;
    assert!(matches!(
        stale_plan.reserve(origin.coordinator.grant_intent(ticket), &origin.coordinator),
        Err(Error::ClusterReferenceConflict)
    ));
    assert!(matches!(
        old_read.run(
            OperationEvent::Admitted,
            origin
                .coordinator
                .read_context(origin.cache.access(&origin.epoch))?,
            &mut PlainCrypto,
            |_| Ok(())
        ),
        ReadTransition::Complete(Err(Error::ReadConflict))
    ));
    assert!(matches!(
        old_directory.advance(
            OperationEvent::Admitted,
            origin
                .coordinator
                .read_context(origin.cache.access(&origin.epoch))?,
            &mut PlainCrypto
        ),
        DirectoryReadTransition::Complete(Err(Error::ReadConflict))
    ));
    let mut ready = old_resolver.accept(OperationEvent::Admitted)?;
    assert!(matches!(
        ready.begin_pass(
            origin
                .coordinator
                .mutation_context(origin.cache.access(&origin.epoch))?,
            Ext4Timestamp::from_seconds(2),
            &mut PlainCrypto
        ),
        Err(Error::StaleReadContext)
    ));
    Ok(())
}

/// # Errors
/// Returns fixture setup, remount, namespace lookup or the independent successor mutation failure.
/// # Panics
/// Fails if a handled failure can publish partial namespace changes or recover staging authority.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe rejected commit authority and unchanged physical storage"
)]
fn handled_staging_failure_revokes_resolution_without_storage_effects() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    fixture
        .disk
        .encode_inode(NodeId::File(a), 0x0008_0010, None)?;
    fixture.remount()?;
    let before = (
        fixture_crc32c(u32::MAX, &fixture.disk.filesystem),
        fixture_crc32c(u32::MAX, &fixture.disk.journal),
    );
    let result = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        match pass.unlink_file(root, &Ext4Name::new(b"concurrent-a")?) {
            Err(Error::OperationSuspended) => return Err(Error::OperationSuspended),
            result => assert_eq!(result, Err(Error::UnsupportedInodeMutation)),
        }
        assert_eq!(
            pass.set_volume_label(Ext4VolumeLabel::new(b"rejected")?),
            Err(Error::UnsupportedInodeMutation),
        );
        Ok(())
    });
    assert_eq!(result, Err(Error::UnsupportedInodeMutation));
    assert_eq!(
        before,
        (
            fixture_crc32c(u32::MAX, &fixture.disk.filesystem),
            fixture_crc32c(u32::MAX, &fixture.disk.journal),
        )
    );
    let found = fixture
        .read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"concurrent-a")?))?;
    assert!(matches!(found, ChildLookup::Found(_)));
    let b = fixture.b;
    fixture.mutate(|pass| {
        let b = pass.file(b)?;
        pass.write_file_range(b, FileOffset::ZERO, b"B")
    })?;
    Ok(())
}

/// # Errors
/// Returns a fixture, resolve, or commit failure.
/// # Panics
/// Fails when a neighboring inode update erases a previously committed file size.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "fallible setup is separate from concurrent publication assertions"
)]
fn shared_metadata_images_revalidate_before_overwriting_neighbors() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    let b = fixture.b;
    let ticket_a = fixture.coordinator.admit_mutation()?;
    let ticket_b = fixture.coordinator.admit_mutation()?;
    let (a_update, ()) = fixture.disk.resolve(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket_a,
        &mut PlainCrypto,
        |pass| {
            let file = pass.file(a)?;
            pass.write_file_range(file, FileOffset::from_bytes(1), b"AAA")
        },
    )?;
    let (b_update, ()) = fixture.disk.resolve(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket_b,
        &mut PlainCrypto,
        |pass| {
            let file = pass.file(b)?;
            pass.write_file_range(file, FileOffset::from_bytes(1), b"BBB")
        },
    )?;
    let a_resources = a_update
        .observed_resources()
        .resources()
        .collect::<Vec<_>>();
    assert!(
        b_update
            .observed_resources()
            .resources()
            .any(|resource| a_resources.contains(&resource))
    );
    let ready = a_update
        .reserve(
            fixture.coordinator.grant_intent(ticket_a),
            &fixture.coordinator,
        )?
        .prepare_commit(
            fixture
                .coordinator
                .acquire_commit(ticket_a)?
                .ok_or(ext4_core::Error::ClusterReferenceConflict)?,
            &mut fixture.coordinator,
            &fixture.epoch,
            &mut fixture.cache,
        )?;
    fixture.epoch = fixture.disk.commit(
        &mut fixture.coordinator,
        &mut fixture.cache,
        ticket_a,
        ready,
    )?;
    assert!(matches!(
        b_update.reserve(
            fixture.coordinator.grant_intent(ticket_b),
            &fixture.coordinator
        ),
        Err(Error::ClusterReferenceConflict)
    ));
    fixture.mutate(|pass| {
        let file = pass.file(b)?;
        pass.write_file_range(file, FileOffset::from_bytes(1), b"BBB")
    })?;
    let mut operation = EpochReadOperation::new(&fixture.profile);
    let mut event = OperationEvent::Admitted;
    let mut a_bytes = [0_u8; 4];
    let mut b_bytes = [0_u8; 4];
    loop {
        match operation.run(
            event,
            fixture
                .coordinator
                .read_context(fixture.cache.access(&fixture.epoch))?,
            &mut PlainCrypto,
            |pass| {
                pass.read_file(a, FileOffset::ZERO, &mut a_bytes)?;
                pass.read_file(b, FileOffset::ZERO, &mut b_bytes)?;
                Ok((pass.load_file(a)?.size(), pass.load_file(b)?.size()))
            },
        ) {
            ReadTransition::SubmitLower { request, suspended } => {
                event = OperationEvent::StorageCompleted(fixture.disk.complete(request)?);
                operation = suspended;
            }
            ReadTransition::Complete(result) => {
                assert_eq!(result?, (FileSize::from_bytes(4), FileSize::from_bytes(4)));
                assert_eq!(a_bytes, *b"aAAA");
                assert_eq!(b_bytes, *b"bBBB");
                return Ok(());
            }
        }
    }
}

/// # Errors
/// Returns fixture or mutation failure.
/// # Panics
/// Fails when a suspended reader interprets bytes after its inode releases their physical block.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "fixture mutation is separate from read isolation assertions"
)]
fn block_reuse_revokes_the_suspended_read_before_copying_data() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let mut output = [0_u8; 1];
    let a = fixture.a;
    let (read, request) = fixture.suspend_payload(a, &mut output)?;
    fixture.mutate(|pass| {
        let file = pass.file(a)?;
        pass.truncate_file(file, FileSize::from_bytes(0))
    })?;
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let metadata = NewFileMetadata::new(
            Ext4Owner::new(Ext4Uid::from_u32(2000), Ext4Gid::from_u32(2000)),
            Ext4Permissions::new(0o600)?,
        );
        let file = pass.create_file(root, &Ext4Name::new(b"concurrent-c")?, metadata)?;
        pass.write_file_range(file, FileOffset::ZERO, b"C")
    })?;
    let completion = fixture.disk.complete(request)?;
    match read.run(
        OperationEvent::StorageCompleted(completion),
        fixture
            .coordinator
            .read_context(fixture.cache.access(&fixture.epoch))?,
        &mut PlainCrypto,
        |pass| pass.read_file(a, FileOffset::ZERO, &mut output),
    ) {
        ReadTransition::Complete(result) => assert_eq!(result, Err(Error::ReadConflict)),
        ReadTransition::SubmitLower { .. } => return Err(Error::DeviceIo),
    }
    assert_eq!(output, [0]);
    Ok(())
}

/// # Errors
/// Returns fixture or mutation failure.
/// # Panics
/// Fails when publication on another inode invalidates an otherwise unchanged payload read.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "fixture mutation is separate from disjoint read progress assertions"
)]
fn unrelated_inode_publication_preserves_the_pending_payload_read() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    let b = fixture.b;
    let mut output = [0_u8; 1];
    let (read, request) = fixture.suspend_payload(a, &mut output)?;
    fixture.mutate(|pass| {
        let file = pass.file(b)?;
        pass.write_file_range(file, FileOffset::ZERO, b"B")
    })?;
    let completion = fixture.disk.complete(request)?;
    match read.run(
        OperationEvent::StorageCompleted(completion),
        fixture
            .coordinator
            .read_context(fixture.cache.access(&fixture.epoch))?,
        &mut PlainCrypto,
        |pass| pass.read_file(a, FileOffset::ZERO, &mut output),
    ) {
        ReadTransition::Complete(result) => assert_eq!(result?.as_usize(), 1),
        ReadTransition::SubmitLower { .. } => return Err(Error::DeviceIo),
    }
    assert_eq!(output, [b'a']);
    Ok(())
}

/// # Errors
/// Returns fixture, mutation, or read failure.
/// # Panics
/// Fails when a retained whole metadata block supplies a newly observed neighbor's old record.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "fixture storage and cache admission are separate from metadata freshness assertions"
)]
fn cache_replacement_keeps_new_inode_observations_current() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    let b = fixture.b;
    fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
    let mut output = [0_u8; 1];
    let (mut read, request) = fixture.suspend_payload(a, &mut output)?;
    fixture.mutate(|pass| {
        let file = pass.file(b)?;
        pass.write_file_range(file, FileOffset::from_bytes(1), b"BBB")
    })?;
    fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
    let mut event = OperationEvent::StorageCompleted(fixture.disk.complete(request)?);
    loop {
        match read.run(
            event,
            fixture
                .coordinator
                .read_context(fixture.cache.access(&fixture.epoch))?,
            &mut PlainCrypto,
            |pass| {
                pass.read_file(a, FileOffset::ZERO, &mut output)?;
                Ok(pass.load_file(b)?.size())
            },
        ) {
            ReadTransition::SubmitLower { request, suspended } => {
                event = OperationEvent::StorageCompleted(fixture.disk.complete(request)?);
                read = suspended;
            }
            ReadTransition::Complete(result) => {
                assert_eq!(result?, FileSize::from_bytes(4));
                assert_eq!(output, [b'a']);
                return Ok(());
            }
        }
    }
}

/// # Errors
/// Returns fixture, traversal, or mutation failure.
/// # Panics
/// Fails when entry metadata loses the inode version established by directory traversal.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "fixture traversal is separate from entry projection consistency assertions"
)]
fn directory_entry_projection_retains_its_inode_dependency() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let mut walk = DirectoryReadOperation::new(
        &fixture.profile,
        DirectoryNodeId::ROOT,
        DirectoryScanCursor::start(),
    );
    let mut event = OperationEvent::Admitted;
    let node = NodeId::File(fixture.a);
    let read = loop {
        match walk.advance(
            event,
            fixture
                .coordinator
                .read_context(fixture.cache.access(&fixture.epoch))?,
            &mut PlainCrypto,
        ) {
            DirectoryReadTransition::SubmitLower { request, suspended } => {
                event = OperationEvent::StorageCompleted(fixture.disk.complete(request)?);
                walk = suspended;
            }
            DirectoryReadTransition::Entry {
                entry,
                continuation,
            } => {
                if *entry.entry().node() == node {
                    break continuation.entry_read(&fixture.profile, node)?;
                }
                event = OperationEvent::Admitted;
                walk = continuation;
            }
            DirectoryReadTransition::Complete(result) => {
                result?;
                return Err(Error::DirectoryEntryNotFound);
            }
        }
    };
    let a = fixture.a;
    fixture.mutate(|pass| {
        let file = pass.file(a)?;
        pass.truncate_file(file, FileSize::from_bytes(0))
    })?;
    match read.run(
        OperationEvent::Admitted,
        fixture
            .coordinator
            .read_context(fixture.cache.access(&fixture.epoch))?,
        &mut PlainCrypto,
        |pass| pass.load_node_metadata(node),
    ) {
        ReadTransition::Complete(result) => assert_eq!(result, Err(Error::ReadConflict)),
        ReadTransition::SubmitLower { .. } => return Err(Error::DeviceIo),
    }
    Ok(())
}

/// # Errors
/// Returns fixture, resolve, or commit failure.
/// # Panics
/// Fails when metadata from an earlier publication is paired with current resource versions.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "fixture commit is separate from current-context admission assertions"
)]
fn current_versions_reject_an_earlier_epoch_at_admission() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let file = pass.file(a)?;
            pass.write_file_range(file, FileOffset::ZERO, b"A")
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
    let current =
        fixture
            .disk
            .commit(&mut fixture.coordinator, &mut fixture.cache, ticket, ready)?;
    assert!(matches!(
        fixture
            .coordinator
            .read_context(fixture.cache.access(&fixture.epoch)),
        Err(Error::StaleReadContext)
    ));
    let ticket = fixture.coordinator.admit_mutation()?;
    assert!(matches!(
        fixture.disk.resolve(
            &fixture.profile,
            &fixture.epoch,
            &fixture.coordinator,
            ticket,
            &mut PlainCrypto,
            |pass| {
                let file = pass.file(a)?;
                pass.write_file_range(file, FileOffset::ZERO, b"a")
            }
        ),
        Err(Error::StaleReadContext)
    ));
    fixture.epoch = current;
    Ok(())
}

/// # Errors
/// Returns fixture, directory resolution, or namespace mutation failure.
/// # Panics
/// Fails when decoded directory progress is reused by resolution against another epoch.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "fixture setup is separate from directory resolution lifetime assertions"
)]
fn retained_directory_resolution_rejects_a_replacement_epoch() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let mut reader = DirectoryReader::new(DirectoryNodeId::ROOT, DirectoryScanCursor::start());
    let ticket = fixture.coordinator.admit_mutation()?;
    let (_resolved, _entry) = fixture.disk.resolve(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| pass.next_directory_entry(&mut reader),
    )?;
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let metadata = NewFileMetadata::new(
            Ext4Owner::new(Ext4Uid::from_u32(1000), Ext4Gid::from_u32(1000)),
            Ext4Permissions::new(0o644)?,
        );
        pass.create_file(root, &Ext4Name::new(b"reader-admission")?, metadata)?;
        Ok(())
    })?;
    let ticket = fixture.coordinator.admit_mutation()?;
    assert!(matches!(
        fixture.disk.resolve(
            &fixture.profile,
            &fixture.epoch,
            &fixture.coordinator,
            ticket,
            &mut PlainCrypto,
            |pass| pass.next_directory_entry(&mut reader),
        ),
        Err(Error::ReadConflict)
    ));
    Ok(())
}

/// # Errors
/// Returns fixture, directory observation, or namespace mutation failures.
/// # Panics
/// Fails if a prepared publication can use directory observations invalidated before commit.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "the conflict assertion checks committed directory dependencies after fallible setup"
)]
fn committed_directory_reads_are_revalidated_before_publication() -> Result<()> {
    for observation in 0..3 {
        let mut fixture = Fixture::new()?;
        let child = Ext4Name::new(b"observed-child")?;
        let ticket = fixture.coordinator.admit_mutation()?;
        let (resolved, ()) = fixture.disk.resolve(
            &fixture.profile,
            &fixture.epoch,
            &fixture.coordinator,
            ticket,
            &mut PlainCrypto,
            |pass| {
                match observation {
                    0 => {
                        CommittedReadPass::load_directory(pass, DirectoryNodeId::ROOT)?;
                    }
                    1 => {
                        CommittedReadPass::lookup_child(pass, DirectoryNodeId::ROOT, &child)?;
                    }
                    _ => {
                        let mut reader = DirectoryReader::new(
                            DirectoryNodeId::ROOT,
                            DirectoryScanCursor::start(),
                        );
                        CommittedReadPass::next_directory_entry(pass, &mut reader)?;
                    }
                }
                Ok(())
            },
        )?;
        fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            pass.create_directory(
                root,
                &child,
                NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
            )?;
            Ok(())
        })?;
        assert!(matches!(
            resolved.reserve(
                fixture.coordinator.grant_intent(ticket),
                &fixture.coordinator
            ),
            Err(Error::ClusterReferenceConflict)
        ));
    }
    Ok(())
}
