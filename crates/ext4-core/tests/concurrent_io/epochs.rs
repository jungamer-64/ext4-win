//! Isolation and revalidation of reads and mutations across committed epochs.

use super::*;

#[test]
fn committed_open_uses_only_reads_on_the_exact_read_only_mount() -> Result<()> {
    let mut fixture = Fixture::new()?;
    assert!(matches!(
        fixture
            .coordinator
            .committed_open_context(fixture.cache.access(&fixture.epoch)),
        Err(Error::StaleReadContext)
    ));
    let (profile, epoch, mut coordinator, _lease) = fixture
        .disk
        .mount(MountAccess::ReadOnly {
            recovery: ReadOnlyRecovery::NoLoad,
        })?
        .into_parts();
    let mut cache = MetadataCache::default();
    let mut foreign =
        MutationResolveOperation::new(&fixture.profile).accept(StorageEvent::Admitted)?;
    assert!(matches!(
        foreign.with_committed_open(
            coordinator.committed_open_context(cache.access(&epoch))?,
            &mut PlainCrypto,
            |_| ()
        ),
        Err(Error::StaleReadContext)
    ));
    let mut operation = MutationResolveOperation::new(&profile);
    let mut event = StorageEvent::Admitted;
    fixture.disk.storage_effects = 0;
    loop {
        let mut ready = operation.accept(event)?;
        let result = ready.with_committed_open(
            coordinator.committed_open_context(cache.access(&epoch))?,
            &mut PlainCrypto,
            |read| read.load_directory(DirectoryNodeId::ROOT),
        )?;
        match result {
            Ok(directory) => {
                assert_eq!(directory.id(), DirectoryNodeId::ROOT);
                break;
            }
            Err(Error::OperationSuspended) => {
                let MutationResolveTransition::SubmitLower { request, suspended } =
                    ready.finish(Err(Error::OperationSuspended))
                else {
                    return Err(Error::DeviceIo);
                };
                assert!(matches!(request, StorageRequest::Read { .. }));
                operation = suspended;
                event = StorageEvent::StorageCompleted(fixture.disk.complete(request)?);
            }
            Err(error) => return Err(error),
        }
    }
    assert_eq!(fixture.disk.storage_effects, 0);
    assert!(matches!(
        coordinator.mutation_context(cache.access(&epoch)),
        Err(Error::ReadOnlyFilesystem)
    ));
    coordinator.revoke_media_ownership();
    assert!(matches!(
        coordinator.committed_open_context(cache.access(&epoch)),
        Err(Error::MmpOwnershipLost)
    ));
    Ok(())
}

#[test]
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
    fixture.coordinator.revoke_media_ownership();
    assert!(matches!(
        fixture
            .coordinator
            .mutation_context(fixture.cache.access(&fixture.epoch)),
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

#[test]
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
            .resolve_change(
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
        reserved.prepare_writes(None, &mut other.coordinator, &other.epoch, &mut other.cache),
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
            StorageEvent::Admitted,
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
            StorageEvent::Admitted,
            origin
                .coordinator
                .read_context(origin.cache.access(&origin.epoch))?,
            &mut PlainCrypto
        ),
        DirectoryReadTransition::Complete(Err(Error::ReadConflict))
    ));
    let mut ready = old_resolver.accept(StorageEvent::Admitted)?;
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

#[test]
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

#[test]
fn shared_metadata_images_revalidate_before_overwriting_neighbors() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    let b = fixture.b;
    let ticket_a = fixture.coordinator.admit_mutation()?;
    let ticket_b = fixture.coordinator.admit_mutation()?;
    let (a_update, ()) = fixture.disk.resolve_change(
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
    let (b_update, ()) = fixture.disk.resolve_change(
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
    let a_resources = a_update.observed_resources().intents()?;
    let read_a = MutationIntents::observe_file(a)?;
    assert!(read_a.conflicts_with(&a_resources));
    assert!(!read_a.conflicts_with(&MutationIntents::observe_file(a)?));
    assert!(!read_a.conflicts_with(&b_update.observed_resources().intents()?));
    assert!(a_resources.conflicts_with(&b_update.observed_resources().intents()?));
    let a_reserved = fixture.reserve(a_update)?;
    fixture.apply(a_reserved)?;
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
    let mut event = StorageEvent::Admitted;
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
                event = StorageEvent::StorageCompleted(fixture.disk.complete(request)?);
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

#[test]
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
        StorageEvent::StorageCompleted(completion),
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

#[test]
fn repeated_overwrites_invalidate_in_flight_payloads_before_retry() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let mut output = [0_u8; 1];
    for byte in *b"XY" {
        let (read, request) = fixture.suspend_payload(file, &mut output)?;
        let old = fixture.disk.complete(request)?;
        fixture.mutate(|pass| {
            let target = pass.file(file)?;
            pass.write_file_range(target, FileOffset::ZERO, &[byte])
        })?;
        assert!(matches!(
            read.run(
                StorageEvent::StorageCompleted(old),
                fixture
                    .coordinator
                    .read_context(fixture.cache.access(&fixture.epoch))?,
                &mut PlainCrypto,
                |pass| pass.read_file(file, FileOffset::ZERO, &mut output),
            ),
            ReadTransition::Complete(Err(Error::ReadConflict))
        ));
        assert_eq!(output, [0]);
    }
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut output))?;
    assert_eq!(output, [b'Y']);
    Ok(())
}

#[test]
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
        StorageEvent::StorageCompleted(completion),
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

#[test]
fn typed_adjacent_inode_reads_match_with_registered_and_disabled_caches() -> Result<()> {
    let mut fixture = Fixture::new()?;
    fixture.remount()?;
    let a = NodeId::File(fixture.a);
    let b = NodeId::File(fixture.b);
    let first = fixture_inode_offset(&fixture.disk, a)?;
    let next = fixture_inode_offset(&fixture.disk, b)?;
    assert_eq!(first.checked_add(256), Some(next));
    assert_eq!(first.checked_div(4096), next.checked_div(4096));
    let effects = fixture.disk.storage_effects;
    let mut expected = None;

    for registered in [true, false] {
        fixture.cache = if registered {
            MetadataCache::try_new(&fixture.epoch)?
        } else {
            MetadataCache::default()
        };
        let (cold, adjacent) = fixture.read(|pass| {
            let cold = pass.load_node_metadata(a)?;
            let adjacent = pass.load_node_metadata(b)?;
            let repeated = pass.load_node_metadata(a)?;
            let (owned, xattrs) = pass.observe_node(a)?.into_parts();
            assert_eq!(cold, repeated);
            assert_eq!(owned, cold);
            assert!(xattrs.is_empty());
            Ok((cold, adjacent))
        })?;
        assert_eq!(cold.node(), a);
        assert_eq!(adjacent.node(), b);
        assert_eq!(cold.size(), FileSize::from_bytes(1));
        assert_eq!(adjacent.size(), FileSize::from_bytes(1));
        if let Some(expected) = expected {
            assert_eq!(expected, (cold, adjacent));
        } else {
            expected = Some((cold, adjacent));
        }
    }
    assert_eq!(fixture.disk.storage_effects, effects);
    Ok(())
}

#[test]
fn typed_warm_inode_reads_keep_checksum_before_live_metadata_validation() -> Result<()> {
    let mut fixture = Fixture::new()?;
    fixture.remount()?;
    let a = NodeId::File(fixture.a);
    let b = NodeId::File(fixture.b);
    let first = fixture_inode_offset(&fixture.disk, a)?;
    let second = fixture_inode_offset(&fixture.disk, b)?;
    assert_eq!(first.checked_div(4096), second.checked_div(4096));
    let flags = fixture_u32(
        &fixture.disk.filesystem,
        second.checked_add(32).ok_or(Error::ArithmeticOverflow)?,
    )?;
    let links = second.checked_add(26).ok_or(Error::ArithmeticOverflow)?;
    let end = links.checked_add(2).ok_or(Error::ArithmeticOverflow)?;
    // The private RAM fixture models a neighboring inode that is no longer live, first
    // with stale checksum fields and then with the ordinary independently recomputed CRC.
    *fixture
        .disk
        .filesystem
        .get_mut(links..end)
        .and_then(|word| word.first_chunk_mut::<2>())
        .ok_or(Error::InvalidInode)? = 0_u16.to_le_bytes();
    let effects = fixture.disk.storage_effects;

    for refresh in [false, true] {
        if refresh {
            fixture.disk.encode_inode(b, flags, None)?;
        }
        fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
        let result = fixture.read(|pass| {
            pass.load_node_metadata(a)?;
            pass.load_node_metadata(b)
        });
        if refresh {
            assert_eq!(result, Err(Error::InvalidInode));
        } else {
            assert_eq!(result, Err(Error::ChecksumMismatch));
        }
    }
    assert_eq!(fixture.disk.storage_effects, effects);
    Ok(())
}

#[test]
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
    let mut event = StorageEvent::StorageCompleted(fixture.disk.complete(request)?);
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
                event = StorageEvent::StorageCompleted(fixture.disk.complete(request)?);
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

#[test]
fn directory_entry_projection_retains_its_inode_dependency() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let mut walk = DirectoryReadOperation::new(
        &fixture.profile,
        DirectoryNodeId::ROOT,
        DirectoryScanCursor::start(),
    );
    let mut event = StorageEvent::Admitted;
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
                event = StorageEvent::StorageCompleted(fixture.disk.complete(request)?);
                walk = suspended;
            }
            DirectoryReadTransition::Entry {
                entry,
                continuation,
            } => {
                if entry.entry().target() == DirectoryEntryTarget::Node(node) {
                    break continuation.entry_read(&fixture.profile, node)?;
                }
                event = StorageEvent::Admitted;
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
        StorageEvent::Admitted,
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

#[test]
fn current_versions_reject_an_earlier_epoch_at_admission() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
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
    let reserved = fixture.reserve(resolved)?;
    let (writes, lease) = fixture.prepare_writes(reserved, None)?;
    let written = fixture.disk.sequence(writes)?;
    let Acceptance::Accepted(accepted) =
        written.accept(lease, &mut fixture.coordinator, &fixture.epoch)?
    else {
        return Err(Error::DeviceIo);
    };
    assert!(matches!(
        fixture
            .coordinator
            .read_context(fixture.cache.access(&fixture.epoch)),
        Err(Error::StaleReadContext)
    ));
    let ticket = fixture.coordinator.admit_mutation()?;
    assert!(matches!(
        fixture.disk.resolve_change(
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
    fixture.epoch = accepted.epoch;
    Ok(())
}

#[test]
fn retained_directory_resolution_rejects_a_replacement_epoch() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let mut reader = DirectoryReader::new(DirectoryNodeId::ROOT, DirectoryScanCursor::start());
    let ticket = fixture.coordinator.admit_mutation()?;
    let (outcome, _entry) = fixture.disk.resolve(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| pass.next_directory_entry(&mut reader),
    )?;
    assert!(matches!(outcome, MutationResolution::Unchanged));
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

#[test]
fn committed_directory_reads_are_revalidated_before_publication() -> Result<()> {
    for observation in 0..3 {
        let mut fixture = Fixture::new()?;
        let child = Ext4Name::new(b"observed-child")?;
        let ticket = fixture.coordinator.admit_mutation()?;
        let (resolved, ()) = fixture.disk.resolve_change(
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
                // The label needs no directory blocks. A conflict with an inode-only
                // update therefore comes from the observed namespace dependency.
                pass.set_volume_label(Ext4VolumeLabel::new(b"observed")?)
            },
        )?;
        fixture.mutate(|pass| {
            let root = pass.node(NodeId::Directory(DirectoryNodeId::ROOT))?;
            pass.touch_change_time(root)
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

#[test]
fn child_attributes_survive_probes_but_do_not_cross_siblings_or_epochs() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = NodeId::File(fixture.a);
    let b = NodeId::File(fixture.b);
    let present = XattrName::new(XattrNamespace::User, b"policy")?;
    let missing = XattrName::new(XattrNamespace::User, b"absent")?;
    for bytes in [b"one", b"two"] {
        fixture.mutate(|pass| {
            let target = pass.node(a)?;
            pass.set_xattr(target, present.clone(), XattrValue::new(bytes)?)?;
            Ok(())
        })?;
        fixture.read(|pass| {
            let child =
                pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"concurrent-a")?)?;
            assert!(matches!(child, ChildLookup::Found(_)));
            assert!(pass.read_xattr(a, &missing)?.is_none());
            assert!(pass.read_xattr(b, &present)?.is_none());
            let (metadata, attributes) = pass.observe_node(a)?.into_parts();
            assert_eq!(metadata.node(), a);
            assert_eq!(
                attributes.get(&present).map(XattrValue::bytes),
                Some(bytes.as_slice())
            );
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn exact_lookup_revalidates_the_parent_and_follows_replacement() -> Result<()> {
    let mut fixture = Fixture::new()?;
    fixture.remount()?;
    let parent = DirectoryNodeId::ROOT;
    let a = fixture.a;
    let b = fixture.b;
    let name = Ext4Name::new(b"concurrent-a")?;
    let sibling = Ext4Name::new(b"concurrent-b")?;
    let moved = Ext4Name::new(b"moved")?;
    // Warm the directory and target, leaving the first payload read outstanding.
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(parent, &name))?,
        ChildLookup::Found(child) if *child.node() == NodeId::File(a)
    ));
    let mut output = [0_u8; 1];
    let ReadTransition::SubmitLower { request, suspended } =
        EpochReadOperation::new(&fixture.profile).run(
            StorageEvent::Admitted,
            fixture
                .coordinator
                .read_context(fixture.cache.access(&fixture.epoch))?,
            &mut PlainCrypto,
            |pass| {
                let ChildLookup::Found(child) = pass.lookup_child(parent, &name)? else {
                    return Err(Error::DirectoryEntryNotFound);
                };
                assert_eq!(*child.node(), NodeId::File(a));
                pass.read_file(a, FileOffset::ZERO, &mut output)
            },
        )
    else {
        return Err(Error::DeviceIo);
    };
    assert_eq!(request.byte_count(), 1);

    // This change leaves the selected child untouched. Its parent observation
    // alone must prevent the suspended pass from consuming the completion.
    fixture.mutate(|pass| {
        let root = pass.directory(parent)?;
        pass.rename_child(root, &sibling, root, &moved, NamespaceDestination::Vacant)
    })?;
    assert!(matches!(
        suspended.run(
            StorageEvent::StorageCompleted(fixture.disk.complete(request)?),
            fixture
                .coordinator
                .read_context(fixture.cache.access(&fixture.epoch))?,
            &mut PlainCrypto,
            |pass| pass.read_file(a, FileOffset::ZERO, &mut output),
        ),
        ReadTransition::Complete(Err(Error::ReadConflict))
    ));
    assert_eq!(output, [0]);
    for (component, file) in [(&name, a), (&moved, b)] {
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(parent, component))?,
            ChildLookup::Found(child) if *child.node() == NodeId::File(file)
        ));
    }
    fixture.edit(|pass| {
        let root = pass.directory(parent)?;
        pass.rename_child(
            root,
            &moved,
            root,
            &name,
            NamespaceDestination::Replace {
                existing_name: &name,
            },
        )
    })?;
    // Publication precedes checkpoint. The old name must be absent and the
    // replacement visible to a resolver on the writable mount.
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(parent, &moved))?,
        ChildLookup::NotFound
    ));
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(parent, &name))?,
        ChildLookup::Found(child) if *child.node() == NodeId::File(b)
    ));
    let mut ready =
        MutationResolveOperation::new(&fixture.profile).accept(StorageEvent::Admitted)?;
    let mut crypto = PlainCrypto;
    let mut pass = ready.begin_pass(
        fixture
            .coordinator
            .mutation_context(fixture.cache.access(&fixture.epoch))?,
        Ext4Timestamp::from_seconds(2),
        &mut crypto,
    )?;
    assert!(matches!(
        pass.lookup_child(parent, &name)?,
        ChildLookup::Found(child) if *child.node() == NodeId::File(b)
    ));
    Ok(())
}
