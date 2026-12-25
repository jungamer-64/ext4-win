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
    let reserved = fixture.reserve(resolved)?;
    let (mut writes, lease) = fixture.prepare_writes(reserved, None)?;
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
    let written = fixture.disk.sequence(writes)?;
    fixture.join(written, lease)?;
    fixture.commit()?;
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
        let reserved = fixture.reserve(resolved)?;
        let (writes, lease) = fixture.prepare_writes(reserved, None)?;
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
        let written = fixture.disk.sequence(writes)?;
        fixture.join(written, lease)?;
        fixture.commit()?;

        let mut actual = vec![0xff_u8; 4096];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::from_bytes(4096), &mut actual))?,
            ReadBytes::from_usize(4096),
        );
        assert_eq!(actual, expected);
        // Recover the durable journal without first writing the outstanding home metadata.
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
        let reserved = fixture.reserve(resolved)?;
        let (writes, lease) = fixture.prepare_writes(reserved, None)?;
        let request = match target {
            StorageTarget::Filesystem => interrupt_batch(&mut fixture.disk, writes)?,
            StorageTarget::ExternalJournal => {
                let written = fixture.disk.ordered_data(writes, |_, _| Ok(()))?;
                fixture.join(written, lease)?;
                let transaction = fixture.start_commit()?;
                let payloads = fixture.disk.filesystem_fence(transaction)?;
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

/// Accepts a label change without giving it a transaction yet.
/// # Errors
/// Returns admission, resolution or acceptance failure.
fn accept_label(fixture: &mut Fixture, label: &[u8]) -> Result<()> {
    fixture.edit(|pass| pass.set_volume_label(Ext4VolumeLabel::new(label)?))
}

/// Writes the label transaction through its commit record, stopping before the durability flush.
/// The caller can supply a completion for that exact barrier.
///
/// # Errors
/// Returns acceptance, commit preparation or pre-barrier transfer failures.
fn label_commit_barrier(fixture: &mut Fixture) -> Result<CommitDurability> {
    accept_label(fixture, b"committed")?;
    let transaction = fixture.start_commit()?;
    let payloads = fixture.disk.sequence(transaction)?;
    let commit = fixture.disk.transfer(payloads.submit())?;
    fixture.disk.transfer(commit.submit())
}

/// Completes the label transaction's durability flush but leaves publication to the caller.
///
/// # Errors
/// Propagates preparation and I/O errors, including rejection of the flush completion.
pub(super) fn durable_label_change(fixture: &mut Fixture) -> Result<CommittedTransaction> {
    let (request, pending) = label_commit_barrier(fixture)?.submit();
    pending.complete(fixture.disk.complete(request)?)
}

#[test]
fn accepted_primary_label_resolves_without_a_second_lower_read() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let home = *fixture
        .disk
        .filesystem
        .first_chunk::<4096>()
        .ok_or(Error::DeviceRange)?;
    let label = Ext4VolumeLabel::new(b"committed")?;
    let effects = fixture.disk.storage_effects;
    accept_label(&mut fixture, b"committed")?;
    assert_eq!(fixture.epoch.identity().label(), label);
    assert_eq!(fixture.disk.storage_effects, effects);

    // The accepted image alone satisfies the next resolution.
    let next = fixture.coordinator.admit_mutation()?;
    let mut ready =
        MutationResolveOperation::new(&fixture.profile).accept(StorageEvent::Admitted)?;
    let mut cache = MetadataCache::default();
    let mut crypto = PlainCrypto;
    let result = {
        let mut pass = ready.begin_pass(
            fixture
                .coordinator
                .mutation_context(cache.access(&fixture.epoch))?,
            Ext4Timestamp::from_seconds(3),
            &mut crypto,
        )?;
        pass.set_volume_label(Ext4VolumeLabel::new(b"not-accepted")?)?;
        pass.resolve(next, &fixture.coordinator)
    };
    let MutationResolveTransition::Complete(resolved) = ready.finish(result) else {
        return Err(Error::DeviceIo);
    };
    drop(resolved?);
    fixture.commit()?;
    assert_eq!(fixture.disk.filesystem.first_chunk::<4096>(), Some(&home));
    fixture.remount()?;
    assert_eq!(fixture.epoch.identity().label(), label);
    Ok(())
}

#[test]
fn failed_or_foreign_commit_flush_cannot_publish() -> Result<()> {
    for wrong_target in [false, true] {
        let mut fixture = Fixture::new()?;
        let barrier = label_commit_barrier(&mut fixture)?;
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
        // The lost step keeps the lane, so no later change can pretend to be durable.
        assert!(!fixture.coordinator.publication_is_idle());
        let goal = JournalGoal::Committed(fixture.epoch.sequence());
        assert!(!fixture.coordinator.has_reached(goal));
        assert!(matches!(
            fixture.coordinator.advance_journal(goal, &fixture.epoch)?,
            JournalWork::Busy
        ));
    }
    Ok(())
}

#[test]
fn revoked_session_rejects_written_mutations_and_cached_reads() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let ticket = fixture.coordinator.admit_mutation()?;
    let mut overwrite = || {
        fixture
            .disk
            .resolve_change(
                &fixture.profile,
                &fixture.epoch,
                &fixture.coordinator,
                ticket,
                &mut PlainCrypto,
                |pass| {
                    let file = pass.file(file)?;
                    pass.write_file_range(file, FileOffset::ZERO, b"c")
                },
            )
            .map(|(resolved, ())| resolved)
    };
    let (first, second) = (overwrite()?, overwrite()?);
    let unwritten = fixture.reserve(first)?;
    let reserved = fixture.reserve(second)?;
    let (writes, lease) = fixture.prepare_writes(reserved, None)?;
    let written = fixture.disk.sequence(writes)?;
    let effects = fixture.disk.storage_effects;
    let sequence = fixture.epoch.sequence();
    fixture.coordinator.revoke_media_ownership();
    assert!(matches!(
        fixture.prepare_writes(unwritten, None),
        Err(Error::MmpOwnershipLost)
    ));
    assert!(matches!(
        fixture.join(written, lease),
        Err(Error::MmpOwnershipLost)
    ));
    assert_eq!(fixture.epoch.sequence(), sequence);
    assert_eq!(
        fixture.coordinator.admit_mutation(),
        Err(Error::MmpOwnershipLost)
    );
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
fn revoked_session_starts_no_commit_of_accepted_changes() -> Result<()> {
    let mut fixture = Fixture::new()?;
    accept_label(&mut fixture, b"accepted")?;
    let effects = fixture.disk.storage_effects;
    fixture.coordinator.revoke_media_ownership();
    assert_eq!(fixture.commit(), Err(Error::MmpOwnershipLost));
    assert!(!fixture.coordinator.publication_is_idle());
    assert_eq!(fixture.disk.storage_effects, effects);
    fixture.remount()?;
    assert_ne!(
        fixture.epoch.identity().label(),
        Ext4VolumeLabel::new(b"accepted")?
    );
    Ok(())
}

#[test]
fn revoked_session_leaves_a_durable_commit_to_mount_recovery() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let durable = durable_label_change(&mut fixture)?;
    let effects = fixture.disk.storage_effects;
    fixture.coordinator.revoke_media_ownership();
    assert_eq!(
        durable.publish(&mut fixture.coordinator),
        Err(Error::MmpOwnershipLost)
    );
    assert!(
        !fixture
            .coordinator
            .has_reached(JournalGoal::Committed(fixture.epoch.sequence()))
    );
    assert_eq!(fixture.disk.storage_effects, effects);
    fixture.remount()?;
    assert_eq!(
        fixture.epoch.identity().label(),
        Ext4VolumeLabel::new(b"committed")?
    );
    Ok(())
}

#[test]
fn revoked_session_starts_no_checkpoint_of_committed_changes() -> Result<()> {
    let mut fixture = Fixture::new()?;
    accept_label(&mut fixture, b"committed")?;
    fixture.commit()?;
    let effects = fixture.disk.storage_effects;
    fixture.coordinator.revoke_media_ownership();
    assert_eq!(fixture.checkpoint(), Err(Error::MmpOwnershipLost));
    assert_eq!(fixture.disk.storage_effects, effects);
    Ok(())
}

#[test]
fn revoked_session_rejects_completed_checkpoint_publication() -> Result<()> {
    let mut fixture = Fixture::new()?;
    accept_label(&mut fixture, b"committed")?;
    fixture.commit()?;
    let checkpoint = fixture.start_checkpoint()?;
    let publication = fixture.disk.write_homes(checkpoint)?;
    let effects = fixture.disk.storage_effects;
    fixture.coordinator.revoke_media_ownership();
    let (error, publication) = publication
        .publish(&mut fixture.coordinator, &fixture.epoch)
        .err()
        .ok_or(Error::DeviceIo)?;
    assert_eq!(error, Error::MmpOwnershipLost);
    assert!(!fixture.coordinator.publication_is_idle());
    assert_eq!(fixture.disk.storage_effects, effects);
    drop(publication);
    Ok(())
}

#[test]
fn journal_steps_publish_only_in_their_own_mount() -> Result<()> {
    let mut origin = Fixture::new()?;
    let mut other = Fixture::new()?;
    accept_label(&mut other, b"other")?;
    let _other_commit = other.start_commit()?;
    // The same change of another mount has the same epoch number, but not the same owner.
    accept_label(&mut origin, b"scoped")?;
    assert_eq!(origin.epoch.sequence(), other.epoch.sequence());
    let first = origin.start_commit()?;
    let foreign = origin.disk.log(first)?;
    let effects = origin.disk.storage_effects;
    assert_eq!(
        foreign.publish(&mut other.coordinator),
        Err(Error::ClusterReferenceConflict)
    );
    assert!(matches!(
        other
            .coordinator
            .advance_journal(JournalGoal::Committed(other.epoch.sequence()), &other.epoch)?,
        JournalWork::Busy
    ));

    origin.remount()?;
    accept_label(&mut origin, b"checkpoint")?;
    origin.commit()?;
    let checkpoint = origin.start_checkpoint()?;
    let publication = origin.disk.write_homes(checkpoint)?;
    assert!(origin.disk.storage_effects > effects);
    let (error, publication) = publication
        .publish(&mut other.coordinator, &other.epoch)
        .err()
        .ok_or(Error::DeviceIo)?;
    assert_eq!(error, Error::ClusterReferenceConflict);
    origin.epoch = publication
        .publish(&mut origin.coordinator, &origin.epoch)
        .map_err(|(error, _publication)| error)?;
    assert!(origin.coordinator.publication_is_idle());
    assert_eq!(
        origin.epoch.identity().label(),
        Ext4VolumeLabel::new(b"checkpoint")?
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
    let reserved = fixture.reserve(resolved)?;
    // A crash loses the mutation after its data reached the initialized block.
    let (writes, _lease) = fixture.prepare_writes(reserved, None)?;
    drop(fixture.disk.ordered_data(writes, |_, _| Ok(()))?);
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
    let reserved = fixture.reserve(resolved)?;
    fixture.accept(reserved, None)?;
    fixture.commit()?;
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
    fixture.checkpoint()?;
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
fn one_owner_at_a_time_writes_the_journal_while_changes_keep_joining() -> Result<()> {
    let mut fixture = Fixture::new()?;
    accept_label(&mut fixture, b"first")?;
    let sealed = JournalGoal::Sealed(fixture.epoch.sequence());
    let committed = JournalGoal::Committed(fixture.epoch.sequence());
    assert!(!fixture.coordinator.has_reached(sealed));
    let transaction = fixture.start_commit()?;
    // The running transaction has room again before the commit reaches storage.
    assert!(fixture.coordinator.has_reached(sealed));
    assert!(!fixture.coordinator.has_reached(committed));

    // The next transaction gathers changes while the first one is being written.
    accept_label(&mut fixture, b"second")?;
    let later = JournalGoal::Committed(fixture.epoch.sequence());
    for goal in [committed, later] {
        assert!(matches!(
            fixture.coordinator.advance_journal(goal, &fixture.epoch)?,
            JournalWork::Busy
        ));
    }
    let durable = fixture.disk.log(transaction)?;
    durable.publish(&mut fixture.coordinator)?;
    assert!(fixture.coordinator.has_reached(committed));
    assert!(!fixture.coordinator.has_reached(later));

    // A crash here keeps exactly the first transaction.
    let mut crashed = Disk::fixture();
    crashed.filesystem.clone_from(&fixture.disk.filesystem);
    crashed.journal.clone_from(&fixture.disk.journal);
    let (_, epoch, _, _mmp) = crashed.mount(MountAccess::ReadWrite)?.into_parts();
    assert_eq!(epoch.identity().label(), Ext4VolumeLabel::new(b"first")?);

    fixture.commit()?;
    fixture.remount()?;
    assert_eq!(
        fixture.epoch.identity().label(),
        Ext4VolumeLabel::new(b"second")?
    );
    Ok(())
}
