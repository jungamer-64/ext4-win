//! Transactions shared by many accepted mutations, and what a crash leaves of them.

use super::journal::{JOURNAL_SUPER, be32, put};
use super::*;

/// Bytes of one fixture block.
const BLOCK: usize = 4096;

/// Moves the log of the fixture into inode 8, using independently encoded fields.
/// # Errors
/// Returns a malformed fixture field, a fragmented log allocation or a failed mount.
fn internal_journal() -> Result<Fixture> {
    internal_journal_at().map(|(fixture, _)| fixture)
}

/// Returns the physical origin for independent inspection of the contiguous test journal.
fn internal_journal_at() -> Result<(Fixture, usize)> {
    let mut fixture = Fixture::new()?;
    let blocks = be32(&fixture.disk.journal, JOURNAL_SUPER + 0x10)?;
    let bytes = usize::try_from(blocks)
        .ok()
        .and_then(|blocks| blocks.checked_mul(BLOCK))
        .ok_or(Error::DeviceRange)?;
    let owner = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let file = pass.create_file(root, &Ext4Name::new(b"log-space")?, file_metadata()?)?;
        pass.write_file_range(file, FileOffset::ZERO, &vec![0; bytes])?;
        Ok(file.id())
    })?;
    let source = fixture_inode_offset(&fixture.disk, NodeId::File(owner))?;
    let table = usize::try_from(fixture_u32(&fixture.disk.filesystem, 4104)?)
        .map_err(|_| Error::DeviceRange)?;
    let target = table
        .checked_mul(BLOCK)
        .and_then(|start| start.checked_add(7 * 256))
        .ok_or(Error::DeviceRange)?;
    let field = |base: usize, offset: usize| base.checked_add(offset).ok_or(Error::DeviceRange);
    let filesystem = &mut fixture.disk.filesystem;
    // Mode, size, links, sectors and extent root move; the former owner keeps an empty root.
    for (offset, length) in [(0, 2), (4, 4), (26, 2), (28, 4), (40, 60)] {
        let start = field(source, offset)?;
        let copied = filesystem
            .get(start..field(start, length)?)
            .ok_or(Error::DeviceRange)?
            .to_vec();
        put(filesystem, field(target, offset)?, &copied)?;
    }
    for (offset, value) in [
        (4, [0; 4]),
        (28, [0; 4]),
        (40, [0x0a, 0xf3, 0, 0]),
        (44, [4, 0, 0, 0]),
    ] {
        put(filesystem, field(source, offset)?, &value)?;
    }
    // The root must be a leaf with one extent, so that logical block zero is its first block.
    assert_eq!(fixture_u32(filesystem, field(target, 40)?)?, 0x0001_f30a);
    let start = usize::try_from(fixture_u32(filesystem, field(target, 60)?)?)
        .ok()
        .and_then(|block| block.checked_mul(BLOCK))
        .ok_or(Error::DeviceRange)?;
    let mut superblock = fixture
        .disk
        .journal
        .get(JOURNAL_SUPER..JOURNAL_SUPER + 1024)
        .ok_or(Error::DeviceRange)?
        .to_vec();
    // The log now starts right after its own superblock.
    put(&mut superblock, 0x14, &1_u32.to_be_bytes())?;
    put(&mut superblock, 0xfc, &[0; 4])?;
    let checksum = fixture_crc32c(u32::MAX, &superblock);
    put(&mut superblock, 0xfc, &checksum.to_be_bytes())?;
    put(filesystem, start, &superblock)?;
    put(filesystem, 1024 + 0xd0, &[0; 16])?;
    put(filesystem, 1024 + 0xe0, &8_u32.to_le_bytes())?;
    put(filesystem, 1024 + 0xe4, &[0; 4])?;
    // The checksum covers its upper half only if the extra inode fields exist.
    put(filesystem, field(target, 128)?, &32_u16.to_le_bytes())?;
    seal_superblock(filesystem)?;
    fixture.disk.encode_inode_number(8, 0x0008_0000, None)?;
    fixture
        .disk
        .encode_inode(NodeId::File(owner), 0x0008_0000, None)?;
    fixture.disk.journal = Vec::new();
    fixture.remount()?;
    Ok((fixture, start))
}

/// Refreshes the checksum over the primary superblock.
/// # Errors
/// Returns a truncated image.
fn seal_superblock(filesystem: &mut [u8]) -> Result<()> {
    let checksum = fixture_crc32c(
        u32::MAX,
        filesystem.get(1024..2044).ok_or(Error::DeviceRange)?,
    );
    put(filesystem, 2044, &checksum.to_le_bytes())
}

/// Owner and mode of every file that these tests create.
/// # Errors
/// Returns an invalid mode.
fn file_metadata() -> Result<NewFileMetadata> {
    Ok(NewFileMetadata::new(
        namespace_owner(),
        Ext4Permissions::new(0o644)?,
    ))
}

/// Creates one file with ordered data in the running transaction.
/// # Errors
/// Returns acceptance failure.
fn create(
    fixture: &mut Fixture,
    parent: DirectoryNodeId,
    name: &[u8],
    data: &[u8],
) -> Result<FileNodeId> {
    fixture.edit(|pass| {
        let directory = pass.directory(parent)?;
        let file = pass.create_file(directory, &Ext4Name::new(name)?, file_metadata()?)?;
        pass.write_file_range(file, FileOffset::ZERO, data)?;
        Ok(file.id())
    })
}

/// Removes one file in the running transaction.
/// # Errors
/// Returns acceptance failure.
fn unlink(fixture: &mut Fixture, parent: DirectoryNodeId, name: &[u8]) -> Result<()> {
    fixture.edit(|pass| {
        let directory = pass.directory(parent)?;
        pass.unlink_file(directory, &Ext4Name::new(name)?)
    })
}

/// Drives one journal step, giving `crash` the media that a power loss at each transfer can
/// leave: every completed transfer, or only the flushed ones and the transfer just submitted.
struct CrashObserver<'a> {
    /// Media with every completed transfer.
    disk: &'a mut Disk,
    /// Media at the last flush of each device.
    stable: Disk,
}

/// Copies the media without its counters.
fn copy_media(disk: &Disk) -> Disk {
    let mut copy = Disk::fixture();
    copy.filesystem.clone_from(&disk.filesystem);
    copy.journal.clone_from(&disk.journal);
    copy
}

impl CrashObserver<'_> {
    /// Completes one transfer after showing the media of a crash during it.
    /// # Errors
    /// Returns a failed observation or transfer.
    fn complete(
        &mut self,
        request: StorageRequest,
        crash: &mut dyn FnMut(Disk) -> Result<()>,
    ) -> Result<StorageCompletion> {
        crash(copy_media(self.disk))?;
        match &request {
            StorageRequest::Write {
                target,
                offset,
                buffer,
            } => {
                let mut alone = copy_media(&self.stable);
                let image = match target {
                    StorageTarget::Filesystem => &mut alone.filesystem,
                    StorageTarget::ExternalJournal => &mut alone.journal,
                };
                let start = usize::try_from(offset.get()).map_err(|_| Error::DeviceRange)?;
                put(image, start, buffer)?;
                crash(alone)?;
            }
            StorageRequest::Flush {
                target: StorageTarget::Filesystem,
            } => self.stable.filesystem.clone_from(&self.disk.filesystem),
            StorageRequest::Flush {
                target: StorageTarget::ExternalJournal,
            } => self.stable.journal.clone_from(&self.disk.journal),
            StorageRequest::Read { .. } => return Err(Error::DeviceIo),
        }
        self.disk.complete(request)
    }

    /// Runs a batch of transfers to its next protocol state.
    /// # Errors
    /// Returns a failed observation or transfer.
    fn sequence<N>(
        &mut self,
        mut sequence: StorageRequestSequence<N>,
        crash: &mut dyn FnMut(Disk) -> Result<()>,
    ) -> Result<N> {
        loop {
            match sequence.advance() {
                StorageRequestSequenceStep::Submit { request, suspended } => {
                    sequence = suspended.complete(self.complete(request, crash)?)?;
                }
                StorageRequestSequenceStep::Finished(next) => return Ok(next),
            }
        }
    }

    /// Runs a single transfer to its next protocol state.
    /// # Errors
    /// Returns a failed observation or transfer.
    fn transfer<N>(
        &mut self,
        (request, pending): (StorageRequest, PendingStorageTransfer<N>),
        crash: &mut dyn FnMut(Disk) -> Result<()>,
    ) -> Result<N> {
        pending.complete(self.complete(request, crash)?)
    }
}

/// Performs every journal step of a goal and shows each crash during it. Returns the media that
/// a crash after the last flush leaves.
/// # Errors
/// Returns a failed observation, transfer or publication.
fn reach_observing(
    fixture: &mut Fixture,
    goal: JournalGoal,
    stable: Disk,
    crash: &mut dyn FnMut(Disk) -> Result<()>,
) -> Result<Disk> {
    let mut observer = CrashObserver {
        disk: &mut fixture.disk,
        stable,
    };
    loop {
        match fixture.coordinator.advance_journal(goal, &fixture.epoch)? {
            JournalWork::Reached => return Ok(observer.stable),
            JournalWork::Busy => return Err(Error::ClusterReferenceConflict),
            JournalWork::Commit(transaction) => {
                let payload = observer.sequence(transaction, crash)?;
                let record = observer.transfer(payload.submit(), crash)?;
                let durability = observer.transfer(record.submit(), crash)?;
                let (flush, pending) = durability.submit();
                pending
                    .complete(observer.complete(flush, crash)?)?
                    .publish(&mut fixture.coordinator)?;
            }
            JournalWork::Checkpoint(checkpoint) => {
                let home = observer.sequence(checkpoint, crash)?;
                let publication = match observer.transfer(home.submit(), crash)? {
                    HomeBlockCompletion::Checkpointed(publication) => publication,
                    HomeBlockCompletion::Retire(record) => {
                        let durability = observer.transfer(record.submit(), crash)?;
                        let (flush, pending) = durability.submit();
                        pending.complete(observer.complete(flush, crash)?)?
                    }
                };
                fixture.epoch = publication
                    .publish(&mut fixture.coordinator, &fixture.epoch)
                    .map_err(|(error, _publication)| error)?;
                fixture.cache.publish(&fixture.epoch);
            }
        }
    }
}

/// Contents of the numbered test files; `None` is an absent name.
type Contents = [Option<u8>; 5];

/// Slot edits of one transaction, and whether a checkpoint follows it.
type Batch = (&'static [(u8, Option<u8>)], bool);

/// Name of one numbered test file.
const fn slot_name(slot: u8) -> [u8; 5] {
    [b's', b'l', b'o', b't', b'0'.wrapping_add(slot)]
}

/// Mounts crashed media and reads every numbered file, each of which must be uniform.
/// # Errors
/// Returns mount or read failure.
fn recovered(disk: Disk, origin: &Fixture, parent: DirectoryNodeId) -> Result<Contents> {
    let mut disk = disk;
    let (profile, epoch, coordinator, _mmp) = disk.mount(MountAccess::ReadWrite)?.into_parts();
    let mut fixture = Fixture {
        cache: MetadataCache::try_new(&epoch)?,
        disk,
        profile,
        epoch,
        coordinator,
        crypto: Box::try_new(PlainCrypto).map_err(|_| Error::OutOfMemory)?,
        a: origin.a,
        b: origin.b,
    };
    let mut contents = Contents::default();
    for (slot, content) in (0..).zip(&mut contents) {
        let name = Ext4Name::new(&slot_name(slot))?;
        let ChildLookup::Found(child) = fixture.read(|pass| pass.lookup_child(parent, &name))?
        else {
            continue;
        };
        let NodeId::File(file) = *child.node() else {
            return Err(Error::WrongInodeKind);
        };
        let mut data = vec![0; BLOCK];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut data))?,
            ReadBytes::from_usize(BLOCK)
        );
        let first = data.first().copied();
        assert!(data.iter().all(|byte| Some(*byte) == first));
        *content = first;
    }
    Ok(contents)
}

#[test]
fn a_crash_recovers_whole_transactions_and_nothing_after_the_flushed_one() -> Result<()> {
    for internal in [false, true] {
        let mut fixture = if internal {
            internal_journal()?
        } else {
            Fixture::new()?
        };
        let reader = Fixture::new()?;
        let mut stable = copy_media(&fixture.disk);
        let mut durable = Contents::default();
        // `None` removes a slot. Later batches reuse names, inodes and blocks of earlier ones.
        let batches: [Batch; 4] = [
            (&[(0, Some(1)), (1, Some(2)), (2, Some(3))], false),
            (&[(1, None), (3, Some(4)), (1, Some(5))], true),
            (&[(0, None), (2, None), (4, Some(6)), (4, None)], false),
            (&[(0, Some(7)), (2, Some(8)), (4, Some(9))], true),
        ];
        for (edits, checkpoint) in batches {
            let mut next = durable;
            for &(slot, content) in edits {
                match content {
                    Some(value) => {
                        create(
                            &mut fixture,
                            DirectoryNodeId::ROOT,
                            &slot_name(slot),
                            &[value; BLOCK],
                        )?;
                    }
                    None => unlink(&mut fixture, DirectoryNodeId::ROOT, &slot_name(slot))?,
                }
                *next
                    .get_mut(usize::from(slot))
                    .ok_or(Error::ArithmeticOverflow)? = content;
                // Acceptance alone reaches no journal block.
                assert_eq!(
                    recovered(copy_media(&fixture.disk), &reader, DirectoryNodeId::ROOT)?,
                    durable
                );
            }
            let mut crashes = 0_usize;
            let goal = JournalGoal::Committed(fixture.epoch.sequence());
            stable = reach_observing(&mut fixture, goal, stable, &mut |disk| {
                let found = recovered(disk, &reader, DirectoryNodeId::ROOT)?;
                assert!(found == durable || found == next, "{found:?}");
                crashes = crashes.saturating_add(1);
                Ok(())
            })?;
            assert!(crashes > 4);
            durable = next;
            assert_eq!(
                recovered(copy_media(&stable), &reader, DirectoryNodeId::ROOT)?,
                durable
            );
            if checkpoint {
                let goal = JournalGoal::Checkpointed(fixture.epoch.sequence());
                stable = reach_observing(&mut fixture, goal, stable, &mut |disk| {
                    assert_eq!(recovered(disk, &reader, DirectoryNodeId::ROOT)?, durable);
                    Ok(())
                })?;
                assert!(fixture.coordinator.publication_is_idle());
                assert_eq!(
                    recovered(copy_media(&stable), &reader, DirectoryNodeId::ROOT)?,
                    durable
                );
            }
        }
    }
    Ok(())
}

/// An overwrite within one timestamp changes no metadata, yet its data needs the same barrier.
#[test]
fn a_commit_makes_an_overwrite_without_metadata_durable() -> Result<()> {
    for mut fixture in [Fixture::new()?, internal_journal()?] {
        let file = create(
            &mut fixture,
            DirectoryNodeId::ROOT,
            b"in-place",
            &[0x11; BLOCK],
        )?;
        fixture.checkpoint()?;
        let mut stable = copy_media(&fixture.disk);
        fixture.edit(|pass| {
            let file = pass.file(file)?;
            pass.write_file_range(file, FileOffset::ZERO, &[0x22; BLOCK])
                .map(drop)
        })?;
        let goal = JournalGoal::Committed(fixture.epoch.sequence());
        assert!(!fixture.coordinator.has_reached(goal));
        stable = reach_observing(&mut fixture, goal, stable, &mut |_disk| Ok(()))?;
        assert!(fixture.coordinator.has_reached(goal));
        fixture.disk = stable;
        fixture.remount()?;
        let mut bytes = [0; BLOCK];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?,
            ReadBytes::from_usize(BLOCK)
        );
        assert_eq!(bytes, [0x22; BLOCK]);
    }
    Ok(())
}

#[test]
fn many_small_changes_share_one_set_of_journal_flushes() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let effects = fixture.disk.storage_effects;
    for index in 0..100_u32 {
        fixture.edit(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            let name = Ext4Name::new(&index.to_le_bytes().map(|byte| byte | 0x80))?;
            pass.create_file(root, &name, file_metadata()?).map(drop)
        })?;
    }
    assert_eq!(fixture.disk.storage_effects, effects);
    fixture.commit()?;
    let commit = fixture
        .disk
        .storage_effects
        .checked_sub(effects)
        .ok_or(Error::ArithmeticOverflow)?;
    // Data fence, log writes, log fence, commit record and its flush.
    assert!(commit <= 8, "{commit}");
    let entries = fixture.epoch.sequence();
    fixture.remount()?;
    assert!(entries > fixture.epoch.sequence());
    for index in 0..100_u32 {
        let name = Ext4Name::new(&index.to_le_bytes().map(|byte| byte | 0x80))?;
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &name))?,
            ChildLookup::Found(_)
        ));
    }
    Ok(())
}

#[test]
fn freed_space_is_reused_only_after_replay_can_no_longer_restore_its_old_image() -> Result<()> {
    for internal in [false, true] {
        let mut fixture = if internal {
            internal_journal()?
        } else {
            Fixture::new()?
        };
        // Data journaling logs an image of the only block that will become free.
        let victim = fixture.a;
        fixture
            .disk
            .encode_inode(NodeId::File(victim), 0x0008_4000, None)?;
        // Without reserved blocks the filler below can take every free block.
        put(&mut fixture.disk.filesystem, 1024 + 8, &[0; 4])?;
        seal_superblock(&mut fixture.disk.filesystem)?;
        fixture.remount()?;
        for index in 0..32 {
            let free = usize::try_from(fixture.epoch.geometry().free_cluster_count().as_u64())
                .map_err(|_| Error::DeviceRange)?;
            let mut blocks = free;
            while blocks != 0 {
                let data = vec![0x11; blocks.checked_mul(BLOCK).ok_or(Error::DeviceRange)?];
                match create(
                    &mut fixture,
                    DirectoryNodeId::ROOT,
                    &[b'f', index | 0x80],
                    &data,
                ) {
                    Err(Error::NoSpace) => blocks /= 2,
                    result => {
                        result?;
                        break;
                    }
                }
            }
        }
        fixture.checkpoint()?;
        assert_eq!(fixture.epoch.geometry().free_cluster_count().as_u64(), 0);

        fixture.edit(|pass| {
            let file = pass.file(victim)?;
            pass.write_file_range(file, FileOffset::ZERO, &[0x22; BLOCK])
        })?;
        fixture.commit()?;
        unlink(&mut fixture, DirectoryNodeId::ROOT, b"concurrent-a")?;
        assert_eq!(fixture.epoch.geometry().free_cluster_count().as_u64(), 1);
        for committed in [false, true] {
            if committed {
                fixture.commit()?;
            }
            assert!(fixture.epoch.has_pending_releases());
            assert_eq!(
                create(
                    &mut fixture,
                    DirectoryNodeId::ROOT,
                    b"successor",
                    &[0x33; BLOCK]
                ),
                Err(Error::NoSpace)
            );
        }
        fixture.checkpoint()?;
        assert!(!fixture.epoch.has_pending_releases());
        let successor = create(
            &mut fixture,
            DirectoryNodeId::ROOT,
            b"successor",
            &[0x33; BLOCK],
        )?;
        fixture.commit()?;
        fixture.remount()?;
        let mut data = vec![0; BLOCK];
        fixture.read(|pass| pass.read_file(successor, FileOffset::ZERO, &mut data))?;
        assert!(data.iter().all(|byte| *byte == 0x33));
    }
    Ok(())
}

#[test]
fn journal_goals_finish_while_changes_keep_arriving() -> Result<()> {
    for mut fixture in [Fixture::new()?, internal_journal()?] {
        let mut next = 0_u8;
        let mut arrive = |fixture: &mut Fixture| {
            next = next.wrapping_add(1);
            create(
                fixture,
                DirectoryNodeId::ROOT,
                &[b'n', next | 0x80],
                &[next; BLOCK],
            )
            .map(drop)
        };
        arrive(&mut fixture)?;
        for checkpoint in [false, true, true] {
            let target = fixture.epoch.sequence();
            let goal = if checkpoint {
                JournalGoal::Checkpointed(target)
            } else {
                JournalGoal::Committed(target)
            };
            let mut steps = 0_usize;
            loop {
                let work = fixture.coordinator.advance_journal(goal, &fixture.epoch)?;
                arrive(&mut fixture)?;
                match work {
                    JournalWork::Reached => break,
                    JournalWork::Busy => return Err(Error::ClusterReferenceConflict),
                    JournalWork::Commit(transaction) => fixture
                        .disk
                        .log(transaction)?
                        .publish(&mut fixture.coordinator)?,
                    JournalWork::Checkpoint(checkpoint) => {
                        let publication = fixture.disk.write_homes(checkpoint)?;
                        fixture.epoch = publication
                            .publish(&mut fixture.coordinator, &fixture.epoch)
                            .map_err(|(error, _publication)| error)?;
                        fixture.cache.publish(&fixture.epoch);
                    }
                }
                steps = steps.saturating_add(1);
            }
            // An external log holds one transaction, so its commit can first need a checkpoint.
            assert!(steps <= 3, "{steps}");
        }
    }
    Ok(())
}

#[test]
fn a_cold_mutation_finishes_while_unrelated_changes_are_accepted() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let root = DirectoryNodeId::ROOT;
    let (nested, busy) = fixture.mutate(|pass| {
        let parent = pass.directory(root)?;
        let metadata = NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?);
        let nested = pass.create_directory(parent, &Ext4Name::new(b"nested")?, metadata)?;
        let busy = pass.create_file(parent, &Ext4Name::new(b"busy")?, file_metadata()?)?;
        Ok((nested.id(), busy.id()))
    })?;
    fixture.remount()?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let mut operation = MutationResolveOperation::new(&fixture.profile);
    let mut event = StorageEvent::Admitted;
    let mut reads = 0_usize;
    let resolved = loop {
        let mut ready = operation.accept(event)?;
        let result = (|| {
            let mut pass = ready.begin_pass(
                fixture
                    .coordinator
                    .mutation_context(fixture.cache.access(&fixture.epoch))?,
                Ext4Timestamp::from_seconds(2),
                fixture.crypto.as_mut(),
            )?;
            let parent = pass.directory(nested)?;
            pass.create_file(parent, &Ext4Name::new(b"child")?, file_metadata()?)?;
            pass.resolve(ticket, &fixture.coordinator)
        })();
        match ready.finish(result) {
            MutationResolveTransition::SubmitLower { request, suspended } => {
                let completion = fixture.disk.complete(request)?;
                // Another mutation publishes an epoch during every read.
                fixture.edit(|pass| {
                    let file = pass.file(busy)?;
                    pass.write_file_range(file, FileOffset::ZERO, b"changed")
                })?;
                operation = suspended;
                event = StorageEvent::StorageCompleted(completion);
                reads = reads.saturating_add(1);
                assert!(reads < 32);
            }
            MutationResolveTransition::Complete(result) => break result?,
        }
    };
    assert!(reads > 1);
    let MutationResolution::Changed(resolved) = resolved else {
        return Err(Error::DeviceIo);
    };
    let reserved = fixture.reserve(resolved)?;
    fixture.apply(reserved)?;
    fixture.remount()?;
    let name = Ext4Name::new(b"child")?;
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(nested, &name))?,
        ChildLookup::Found(_)
    ));
    Ok(())
}

#[test]
fn a_full_transaction_keeps_the_written_mutation_for_the_next_one() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    // Journaled data makes the image count follow the write size.
    fixture
        .disk
        .encode_inode(NodeId::File(file), 0x0008_4000, None)?;
    fixture.remount()?;
    let mut offset = FileOffset::ZERO;
    let full = loop {
        let ticket = fixture.coordinator.admit_mutation()?;
        let (resolved, ()) = fixture.disk.resolve_change(
            &fixture.profile,
            &fixture.epoch,
            &fixture.coordinator,
            ticket,
            &mut PlainCrypto,
            |pass| {
                let file = pass.file(file)?;
                pass.write_file_range(file, offset, &vec![0x44; 32 * BLOCK])
            },
        )?;
        offset = FileOffset::from_bytes(
            offset
                .bytes()
                .checked_add(32 * 4096)
                .ok_or(Error::ArithmeticOverflow)?,
        );
        let reserved = fixture.reserve(resolved)?;
        let (writes, lease) = fixture.prepare_writes(reserved, None)?;
        let written = fixture.disk.sequence(writes)?;
        match written.accept(lease, &mut fixture.coordinator, &fixture.epoch)? {
            Acceptance::Accepted(accepted) => {
                fixture.epoch = accepted.epoch;
                fixture.cache.publish(&fixture.epoch);
            }
            Acceptance::Full { mutation, lease } => break (mutation, lease),
        }
    };
    // Size alone asked for a commit before the transaction became full.
    let goal = fixture
        .coordinator
        .journal_pressure(&fixture.epoch)
        .ok_or(Error::DeviceIo)?;
    assert_eq!(goal, JournalGoal::Committed(fixture.epoch.sequence()));
    let (mutation, lease) = full;
    fixture.join(mutation, lease)?;
    assert!(fixture.coordinator.has_reached(goal));
    fixture.commit()?;
    fixture.remount()?;
    assert_eq!(
        fixture
            .read(|pass| Ok(pass.load_file(file)?.size()))?
            .bytes(),
        offset.bytes()
    );
    Ok(())
}

fn fast_volume(internal: bool, reserved: u32) -> Result<(Fixture, usize, usize)> {
    if internal {
        let (fixture, origin) = internal_journal_at()?;
        enable_fast_commits(fixture, Some(origin), reserved)
    } else {
        enable_fast_commits(Fixture::new()?, None, reserved)
    }
}

/// The external journal uses logical block one for its superblock.
fn enable_fast_commits(
    mut fixture: Fixture,
    journal_origin: Option<usize>,
    reserved: u32,
) -> Result<(Fixture, usize, usize)> {
    let filesystem = &mut fixture.disk.filesystem;
    let features = fixture_u32(filesystem, 1116)? | 0x400;
    put(filesystem, 1116, &features.to_le_bytes())?;
    seal_superblock(filesystem)?;
    let (media, offset) = if let Some(origin) = journal_origin {
        (filesystem, origin)
    } else {
        (&mut fixture.disk.journal, JOURNAL_SUPER)
    };
    let sb = media
        .get_mut(offset..)
        .and_then(|b| b.get_mut(..1024))
        .ok_or(Error::DeviceRange)?;
    assert_eq!(be32(sb, 0x28)? & 0x20, 0);
    let first = be32(sb, 0x10)?
        .checked_sub(reserved)
        .and_then(|n| n.checked_add(1))
        .and_then(|n| usize::try_from(n).ok())
        .and_then(|n| n.checked_mul(BLOCK))
        .and_then(|n| n.checked_add(journal_origin.unwrap_or(0)))
        .ok_or(Error::DeviceRange)?;
    put(sb, 0x54, &reserved.to_be_bytes())?;
    put(sb, 0xfc, &[0; 4])?;
    let checksum = fixture_crc32c(u32::MAX, sb);
    put(sb, 0xfc, &checksum.to_be_bytes())?;
    fixture.remount()?;
    Ok((fixture, offset, first))
}

/// Stage a non-reserved parent in the base transaction so later name changes
/// can carry the directory's own inode record.
/// # Errors
/// Returns creation or allocation failure.
fn stage_parent(fixture: &mut Fixture) -> Result<DirectoryNodeId> {
    fixture.edit(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let directory = pass.create_directory(
            root,
            &Ext4Name::new(b"files")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        Ok(directory.id())
    })
}

/// A same-directory rename can reuse the source slot on a completely packed
/// leaf. Recovery must not transiently need room for both names.
#[test]
fn fast_commit_rename_preserves_a_packed_directory_allocation() -> Result<()> {
    let (mut fixture, _, _) = fast_volume(false, 8)?;
    let other = stage_parent(&mut fixture)?;
    let source = Ext4Name::new(&[b'a'; 255])?;
    let target = Ext4Name::new(&[b'z'; 255])?;
    let (parent, child) = fixture.edit(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let directory = pass.create_directory(
            root,
            &Ext4Name::new(b"packed")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        let file = pass.create_file(directory, &source, file_metadata()?)?;
        for byte in b'b'..=b'o' {
            pass.create_file(directory, &Ext4Name::new(&[byte; 255])?, file_metadata()?)?;
        }
        Ok((directory.id(), file.id()))
    })?;
    fixture.commit()?;
    fixture.edit(|pass| {
        let directory = pass.directory(parent)?;
        pass.rename_child(
            directory,
            &source,
            directory,
            &target,
            NamespaceDestination::Vacant,
        )?;
        // A later eligible edit must not restart logging midway through the mutation.
        let second = pass.directory(other)?;
        pass.create_file(second, &Ext4Name::new(b"other")?, file_metadata()?)?;
        Ok(())
    })?;
    fixture.commit()?;
    let before = fixture.read(|pass| Ok(pass.load_directory(parent)?.allocation_size()))?;
    assert_eq!(before.bytes(), 4096);
    fixture.remount()?;
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(other, &Ext4Name::new(b"other")?))?,
        ChildLookup::Found(_)
    ));
    assert!(
        matches!(fixture.read(|pass| pass.lookup_child(parent, &target))?,
        ChildLookup::Found(entry) if *entry.node() == NodeId::File(child))
    );
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(parent, &source))?,
        ChildLookup::NotFound
    ));
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_directory(parent)?.allocation_size()))?,
        before
    );
    Ok(())
}

/// A parent with an older on-disk timestamp must reflect the durable creation.
#[test]
fn fast_commit_preserves_parent_times_after_creation() -> Result<()> {
    let (mut fixture, sb, _) = fast_volume(false, 8)?;
    let root = DirectoryNodeId::ROOT;
    fixture.edit(|pass| {
        let node = pass.node(NodeId::Directory(root))?;
        let earlier = Ext4Timestamp::from_seconds(1);
        pass.set_times(node, Ext4Times::new(earlier, earlier, earlier, None))
    })?;
    fixture.commit()?;
    for name in [b"fresh", b"again"] {
        create(&mut fixture, root, name, b"data")?;
        fixture.commit()?;
        // A second name in the same clock tick still needs a replayable
        // root timestamp. The reserved inode cannot appear in a delta.
        let header = fixture.disk.journal.get(sb..).ok_or(Error::DeviceRange)?;
        assert_eq!(be32(header, 0x28)? & 0x20, 0);
    }
    let times = fixture.read(|pass| Ok(pass.load_directory(root)?.times()))?;
    assert_eq!(times.modified(), Ext4Timestamp::from_seconds(2));
    fixture.remount()?;
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_directory(root)?.times()))?,
        times
    );
    Ok(())
}

#[test]
fn synchronous_rename_preserves_the_new_spelling_of_a_folded_name() -> Result<()> {
    let (mut fixture, _, _) = enable_fast_commits(casefold_fixture(0, 1)?, None, 8)?;
    let original = Ext4Name::new("Straße".as_bytes())?;
    let replacement = Ext4Name::new(b"STRASSE")?;
    let (parent, file) = fixture.edit(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let directory = pass.create_directory(
            root,
            &Ext4Name::new(b"folded")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        pass.set_directory_casefold(directory, DirectoryCasefold::Enabled)?;
        let file = pass.create_file(directory, &original, file_metadata()?)?;
        Ok((directory.id(), file.id()))
    })?;
    fixture.commit()?;
    fixture.edit(|pass| {
        let directory = pass.directory(parent)?;
        pass.rename_child(
            directory,
            &original,
            directory,
            &replacement,
            NamespaceDestination::Vacant,
        )
    })?;
    fixture.commit()?;
    fixture.remount()?;
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(parent, &original))?,
        ChildLookup::Found(child) if child.name() == &replacement && *child.node() == NodeId::File(file)
    ));
    Ok(())
}

/// Independently walks one block, including the length and transaction number of the tail.
fn committed_tags(block: &[u8], tid: u32) -> Result<Vec<u16>> {
    let mut tags = Vec::new();
    let mut at = 0_usize;
    loop {
        let header = fixture_u32(block, at)?;
        let tag = u16::try_from(header & 0xffff).map_err(|_| Error::JournalCorrupt)?;
        let length = usize::try_from(header >> 16).map_err(|_| Error::JournalCorrupt)?;
        let value = at.checked_add(4).ok_or(Error::DeviceRange)?;
        at = value.checked_add(length).ok_or(Error::DeviceRange)?;
        tags.push(tag);
        if tag == 9 {
            assert_eq!(fixture_u32(block, 8)?, tid);
        }
        if tag == 8 {
            assert_eq!(at, BLOCK);
            assert_eq!(fixture_u32(block, value)?, tid);
            let crc_end = value.checked_add(4).ok_or(Error::DeviceRange)?;
            assert_eq!(
                fixture_u32(block, crc_end)?,
                fixture_crc32c(0, block.get(..crc_end).ok_or(Error::DeviceRange)?)
            );
            return Ok(tags);
        }
    }
}

#[test]
fn fast_commit_tails_survive_repeated_sync_and_full_replacement() -> Result<()> {
    for internal in [false, true] {
        let (mut fixture, sb, first) = fast_volume(internal, 3)?;
        let parent = stage_parent(&mut fixture)?;
        create(&mut fixture, parent, b"anchor", b"full")?;
        fixture.commit()?;
        let reader = Fixture::new()?;
        let mut stable = copy_media(&fixture.disk);
        let mut expected = Contents::default();
        for slot in 0..3_u8 {
            let value = slot.wrapping_add(5);
            create(&mut fixture, parent, &slot_name(slot), &[value; BLOCK])?;
            let prior = expected;
            *expected
                .get_mut(usize::from(slot))
                .ok_or(Error::DeviceRange)? = Some(value);
            let goal = JournalGoal::Committed(fixture.epoch.sequence());
            stable = reach_observing(&mut fixture, goal, stable, &mut |disk| {
                let observed = recovered(disk, &reader, parent)?;
                assert!(observed == prior || observed == expected);
                Ok(())
            })?;
            assert_eq!(recovered(copy_media(&stable), &reader, parent)?, expected);
            if slot < 2 {
                let media = if internal {
                    &stable.filesystem
                } else {
                    &stable.journal
                };
                let header = media.get(sb..).ok_or(Error::DeviceRange)?;
                assert_ne!(be32(header, 0x28)? & 0x20, 0);
                let tid = be32(header, 0x18)?.wrapping_add(1);
                let offset = first
                    .checked_add(
                        usize::from(slot)
                            .checked_mul(BLOCK)
                            .ok_or(Error::DeviceRange)?,
                    )
                    .ok_or(Error::DeviceRange)?;
                let tags = committed_tags(
                    media
                        .get(offset..)
                        .and_then(|b| b.get(..BLOCK))
                        .ok_or(Error::DeviceRange)?,
                    tid,
                )?;
                assert_eq!(tags.contains(&9), slot == 0);
                for tag in [1, 3, 6] {
                    assert!(tags.contains(&tag), "{tags:?}");
                }
            }
        }
        let goal = JournalGoal::Checkpointed(fixture.epoch.sequence());
        stable = reach_observing(&mut fixture, goal, stable, &mut |disk| {
            assert_eq!(recovered(disk, &reader, parent)?, expected);
            Ok(())
        })?;
        assert_eq!(recovered(stable, &reader, parent)?, expected);
    }
    Ok(())
}

/// # Errors
/// Propagates failed admissions and any replay that cannot open the committed range.
#[test]
fn synchronous_range_updates_and_truncation_survive_a_checkpoint_cut() -> Result<()> {
    let (mut fixture, sb, first) = fast_volume(true, 8)?;
    let parent = DirectoryNodeId::ROOT;
    let file = create(&mut fixture, parent, &slot_name(0), &[0x71; BLOCK])?;
    fixture.commit()?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let file = pass.file(file)?;
            pass.write_file_range(file, FileOffset::from_bytes(4096), &[0x28; BLOCK])
        },
    )?;
    assert_eq!(
        resolved.write_through_durability(),
        MutationCompletionDurability::Committed
    );
    let reserved = fixture.reserve(resolved)?;
    fixture.accept(reserved, None)?;
    fixture.commit()?;
    let tid = be32(
        fixture
            .disk
            .filesystem
            .get(sb..)
            .ok_or(Error::DeviceRange)?,
        0x18,
    )?
    .wrapping_add(1);
    let tags = |fixture: &Fixture, offset| {
        committed_tags(
            fixture
                .disk
                .filesystem
                .get(offset..)
                .and_then(|s| s.get(..BLOCK))
                .ok_or(Error::DeviceRange)?,
            tid,
        )
    };
    assert!(tags(&fixture, first)?.contains(&1));
    let mut replay = Fixture::new()?;
    replay.disk = copy_media(&fixture.disk);
    replay.remount()?;
    let mut data = [0; BLOCK];
    assert_eq!(
        replay.read(|pass| pass.read_file(file, FileOffset::from_bytes(4096), &mut data))?,
        ReadBytes::from_usize(BLOCK)
    );
    assert_eq!(data, [0x28; BLOCK]);
    fixture.edit(|pass| {
        let file = pass.file(file)?;
        pass.truncate_file(file, FileSize::from_bytes(4096))
    })?;
    fixture.commit()?;
    let second = first.checked_add(BLOCK).ok_or(Error::DeviceRange)?;
    assert!(tags(&fixture, second)?.contains(&2));
    let stable = copy_media(&fixture.disk);
    let expected = [Some(0x71), None, None, None, None];
    let reader = Fixture::new()?;
    let goal = JournalGoal::Checkpointed(fixture.epoch.sequence());
    let stable = reach_observing(&mut fixture, goal, stable, &mut |disk| {
        assert_eq!(recovered(disk, &reader, parent)?, expected);
        Ok(())
    })?;
    assert_eq!(recovered(stable, &reader, parent)?, expected);
    Ok(())
}

/// # Errors
/// Propagates namespace changes and recovery failures at the full replacement boundary.
#[test]
fn a_mixed_batch_replaces_all_fast_commits_before_retiring_a_name() -> Result<()> {
    let (mut fixture, _, first) = fast_volume(false, 8)?;
    let parent = stage_parent(&mut fixture)?;
    create(&mut fixture, parent, b"anchor", b"base")?;
    fixture.commit()?;
    create(&mut fixture, parent, &slot_name(0), &[1; BLOCK])?;
    fixture.commit()?;
    let stable = copy_media(&fixture.disk);
    unlink(&mut fixture, parent, &slot_name(0))?;
    create(&mut fixture, parent, &slot_name(1), &[2; BLOCK])?;
    fixture.edit(|pass| pass.set_volume_label(Ext4VolumeLabel::new(b"label")?))?;
    let old = [Some(1), None, None, None, None];
    let next = [None, Some(2), None, None, None];
    let reader = Fixture::new()?;
    let goal = JournalGoal::Committed(fixture.epoch.sequence());
    let durable = reach_observing(&mut fixture, goal, stable, &mut |disk| {
        let seen = recovered(disk, &reader, parent)?;
        assert!(seen == old || seen == next);
        Ok(())
    })?;
    let second = first.checked_add(BLOCK).ok_or(Error::DeviceRange)?;
    assert_eq!(fixture_u32(&durable.journal, second)?, 0);
    assert_eq!(recovered(durable, &reader, parent)?, next);
    Ok(())
}

/// The first transaction and a later replacement must be readable both with
/// and without the reserved suffix advertised on disk.
#[test]
fn full_transactions_near_the_fast_commit_boundary_survive_reactivation() -> Result<()> {
    for remaining in [1, 10] {
        let (mut fixture, sb, _) = fast_volume(false, 8)?;
        let header = fixture
            .disk
            .journal
            .get_mut(sb..)
            .and_then(|bytes| bytes.get_mut(..1024))
            .ok_or(Error::DeviceRange)?;
        let head = be32(header, 0x10)?
            .checked_sub(be32(header, 0x54)?)
            .and_then(|end| end.checked_sub(remaining))
            .ok_or(Error::DeviceRange)?;
        put(header, 0x58, &head.to_be_bytes())?;
        put(header, 0xfc, &[0; 4])?;
        let checksum = fixture_crc32c(u32::MAX, header);
        put(header, 0xfc, &checksum.to_be_bytes())?;
        fixture.remount()?;

        let mut expected = Contents::default();
        let parent = stage_parent(&mut fixture)?;
        for slot in 0..4_u8 {
            let value = slot.wrapping_add(1);
            create(&mut fixture, parent, &slot_name(slot), &[value; BLOCK])?;
            if slot == 2 {
                fixture.edit(|pass| pass.set_volume_label(Ext4VolumeLabel::new(b"wrapped")?))?;
            }
            fixture.commit()?;
            let header = fixture.disk.journal.get(sb..).ok_or(Error::DeviceRange)?;
            assert_eq!(be32(header, 0x28)? & 0x20 != 0, slot % 2 == 1);
            *expected
                .get_mut(usize::from(slot))
                .ok_or(Error::DeviceRange)? = Some(value);
            assert_eq!(
                recovered(copy_media(&fixture.disk), &fixture, parent)?,
                expected
            );
        }
    }
    Ok(())
}

/// Recovery may itself lose power while moving the replay origin or installing homes.
#[test]
fn a_second_crash_preserves_the_entire_fast_commit_during_conversion() -> Result<()> {
    for internal in [false, true] {
        let (mut fixture, sb, _) = fast_volume(internal, 8)?;
        let parent = stage_parent(&mut fixture)?;
        create(&mut fixture, parent, &slot_name(0), &[1; BLOCK])?;
        fixture.commit()?;
        create(&mut fixture, parent, &slot_name(1), &[2; BLOCK])?;
        fixture.commit()?;
        let mut disk = copy_media(&fixture.disk);
        let expected = [Some(1), Some(2), None, None, None];
        let mut stable = copy_media(&disk);
        let mut switched = false;
        disk.mount_observing(MountAccess::ReadWrite, |media, boundary, _time| {
            let MountBoundary::Lower(request) = boundary else {
                return Ok(());
            };
            match request {
                StorageRequest::Read { .. } => return Ok(()),
                StorageRequest::Flush { target } => {
                    let (source, dest) = match target {
                        StorageTarget::ExternalJournal => (&media.journal, &mut stable.journal),
                        StorageTarget::Filesystem => (&media.filesystem, &mut stable.filesystem),
                    };
                    dest.clone_from(source);
                }
                StorageRequest::Write {
                    target,
                    offset,
                    buffer,
                } => {
                    let mut cut = copy_media(&stable);
                    let bytes = match target {
                        StorageTarget::ExternalJournal => &mut cut.journal,
                        StorageTarget::Filesystem => &mut cut.filesystem,
                    };
                    let start = usize::try_from(offset.get()).map_err(|_| Error::DeviceRange)?;
                    if start == sb
                        && internal == (*target == StorageTarget::Filesystem)
                        && be32(buffer, 0x1c)? != 0
                        && be32(buffer, 0x28)? & 0x20 == 0
                    {
                        switched = true;
                    }
                    put(bytes, start, buffer.get(..512).ok_or(Error::DeviceRange)?)?;
                    assert_eq!(recovered(cut, &fixture, parent)?, expected);
                }
            }
            assert_eq!(recovered(copy_media(media), &fixture, parent)?, expected);
            Ok(())
        })?;
        assert!(switched);
        assert_eq!(recovered(disk, &fixture, parent)?, expected);
    }
    Ok(())
}

/// # Errors
/// Every partial transfer into a reused area must still admit a recovery mount.
#[test]
fn a_multiblock_fast_commit_cannot_splice_an_old_tail() -> Result<()> {
    for append in [false, true] {
        check_multiblock_activation(append)?;
    }
    Ok(())
}

/// The first frame and an append have different publication sectors.
fn check_multiblock_activation(append: bool) -> Result<()> {
    let (mut fixture, _, first) = fast_volume(false, 8)?;
    let parent = stage_parent(&mut fixture)?;
    create(&mut fixture, parent, b"initial", b"base")?;
    fixture.commit()?;
    for name in [b"previous", b"obsolete", b"outdated"] {
        create(&mut fixture, parent, name, b"old")?;
        fixture.commit()?;
    }
    fixture.checkpoint()?;
    create(&mut fixture, parent, b"anchor", b"base")?;
    fixture.commit()?;
    let frame = if append {
        create(&mut fixture, parent, b"prefix", b"new")?;
        fixture.commit()?;
        first.checked_add(BLOCK).ok_or(Error::DeviceRange)?
    } else {
        first
    };
    let second = frame.checked_add(BLOCK).ok_or(Error::DeviceRange)?;
    let prior = copy_media(&fixture.disk);
    assert_ne!(fixture_u32(&prior.journal, second)?, 0);
    let file = create(&mut fixture, parent, &slot_name(0), &[0x35; BLOCK])?;
    for _ in 0..26 {
        fixture.edit(|pass| {
            let file = pass.file(file)?;
            pass.write_file_range(file, FileOffset::ZERO, &[0x42; BLOCK])
        })?;
    }
    let reader = Fixture::new()?;
    let expected = [Some(0x42), None, None, None, None];
    let transaction = fixture.start_commit()?;
    let mut observer = CrashObserver {
        disk: &mut fixture.disk,
        stable: copy_media(&prior),
    };
    let mut before = |disk| {
        assert_eq!(recovered(disk, &reader, parent)?, Contents::default());
        Ok(())
    };
    let payload = observer.sequence(transaction, &mut before)?;
    let record = observer.transfer(payload.submit(), &mut before)?;
    let (request, _) = record.submit();
    let StorageRequest::Write {
        target: StorageTarget::ExternalJournal,
        offset,
        buffer,
    } = request
    else {
        return Err(Error::DeviceIo);
    };
    let start = usize::try_from(offset.get()).map_err(|_| Error::DeviceRange)?;
    assert_ne!(
        observer.stable.journal.get(second..),
        prior.journal.get(second..)
    );
    before(copy_media(&observer.stable))?;
    for length in (512..=buffer.len()).step_by(512) {
        let mut cut = copy_media(&observer.stable);
        put(
            &mut cut.journal,
            start,
            buffer.get(..length).ok_or(Error::DeviceRange)?,
        )?;
        assert_eq!(recovered(cut, &reader, parent)?, expected);
    }
    Ok(())
}
