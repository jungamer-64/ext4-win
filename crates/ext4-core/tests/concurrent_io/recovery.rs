//! Read-only recovery policies and orphan cleanup before mount publication.

use super::journal::put;
use super::*;

#[test]
fn read_only_recovery_preserves_media_and_mount_local_keys() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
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
    let reserved = fixture.reserve(resolved)?;
    fixture.accept(reserved, None)?;
    let transaction = fixture.start_commit()?;
    drop(fixture.disk.log(transaction)?);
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

#[test]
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

#[test]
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

#[test]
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

#[test]
fn writable_mount_bounds_sparse_inode_table_reads() -> Result<()> {
    let mut disk = Disk::fixture();
    // This 4 KiB fixture allocates inode slots 0 through 10, all in the first table block.
    let table = 35 * 4096;
    let table_end = table + 1024 * 1024;
    let mut largest_read = 0;
    let _mounted = disk.mount_observing(MountAccess::ReadWrite, |_, boundary, _| {
        if let MountBoundary::Lower(StorageRequest::Read {
            scope: StorageReadScope::Required,
            target: StorageTarget::Filesystem,
            offset,
            buffer,
        }) = boundary
            && (table..table_end).contains(&offset.get())
        {
            largest_read = largest_read.max(buffer.len());
        }
        Ok(())
    })?;
    assert_eq!(largest_read, 4096);
    Ok(())
}

#[test]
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
    track_truncation_to_zero(&mut fixture)?;
    Ok(fixture)
}

/// Marks the fixture's second file for ordinary orphan cleanup, retaining its extent tree.
/// # Errors
/// Returns fixture offset or inode checksum update failures.
pub(super) fn track_truncation_to_zero(fixture: &mut Fixture) -> Result<()> {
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
    track_legacy_chain_head(disk, node)
}

/// Adds a file with a terminal next pointer to the fixture's orphan chain.
/// # Errors
/// Returns fixture superblock offset or checksum image failures.
pub(super) fn track_legacy_chain_head(disk: &mut Disk, node: NodeId) -> Result<()> {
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
    Ok(())
}

#[test]
fn legacy_orphan_chain_preserves_linked_attribute_values() -> Result<()> {
    let mut fixture = fixture_with_incompatible_features(0x400)?;
    let width = u64::from(fixture.epoch.geometry().block_size().bytes());
    let files = [(fixture.a, 3, b'a', 0x71), (fixture.b, 5, b'b', 0x72)];
    let key = XattrName::new(XattrNamespace::User, b"chain-attribute")?;
    fixture.mutate(|pass| {
        for (file, released, _, value) in files {
            let target = pass.file(file)?;
            pass.reserve_file_allocation(
                target,
                FileAllocationSize::from_bytes((1 + released) * width),
            )?;
            let node = pass.node(NodeId::File(file))?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::User, b"chain-attribute")?,
                XattrValue::new(&[value; 4097])?,
            )?;
        }
        Ok(())
    })?;
    let free = fixture.epoch.geometry().free_cluster_count().as_u64();
    let mut prior = Vec::new();
    for (file, _, _, _) in files {
        prior.push(fixture.read(|pass| pass.load_node_metadata(NodeId::File(file)))?);
    }

    // The first linked file was truncating with the second still tracked behind it.
    let head = NodeId::File(fixture.a);
    let successor = NodeId::File(fixture.b).inode().as_u32();
    let head_record = fixture_inode_offset(&fixture.disk, head)?;
    let next = head_record.checked_add(20).ok_or(Error::DeviceRange)?;
    let end = next.checked_add(4).ok_or(Error::DeviceRange)?;
    for (byte, value) in fixture
        .disk
        .filesystem
        .get_mut(next..end)
        .ok_or(Error::DeviceRange)?
        .iter_mut()
        .zip(successor.to_le_bytes())
    {
        *byte = value;
    }
    let flags = fixture_u32(
        &fixture.disk.filesystem,
        head_record.checked_add(32).ok_or(Error::DeviceRange)?,
    )?;
    fixture.disk.encode_inode(head, flags, None)?;
    track_legacy_chain_head(&mut fixture.disk, head)?;

    let mut heads = Vec::new();
    fixture
        .disk
        .mount_observing(MountAccess::ReadWrite, |disk, boundary, _| {
            if matches!(
                boundary,
                MountBoundary::Lower(StorageRequest::Flush {
                    target: StorageTarget::Filesystem,
                })
            ) {
                let committed = fixture_u32(&disk.filesystem, 1256)?;
                if heads.last() != Some(&committed) {
                    heads.push(committed);
                }
            }
            Ok(())
        })?;
    assert_eq!(heads, [head.inode().as_u32(), successor, 0]);
    fixture.remount()?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1256)?, 0);
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count().as_u64(),
        free + 8
    );
    for ((file, released, marker, value), before) in files.into_iter().zip(prior) {
        let node = NodeId::File(file);
        let after = fixture.read(|pass| pass.load_node_metadata(node))?;
        assert_eq!(after.size(), before.size());
        assert_eq!(
            after.allocation_size().bytes(),
            before.allocation_size().bytes() - released * width
        );
        let mut actual = [0];
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?;
        assert_eq!(actual, [marker]);
        let attribute = fixture
            .read(|pass| pass.read_xattr(node, &key))?
            .ok_or(Error::InvalidOrphanTracking)?;
        assert_eq!(attribute.bytes(), &[value; 4097]);
    }
    Ok(())
}

/// Overwrites the low words of the superblock free totals, leaving the descriptors that own them
/// unchanged.
/// # Errors
/// Returns fixture superblock offset or checksum image failures.
fn stale_free_totals(disk: &mut Disk, blocks: u32, inodes: u32) -> Result<()> {
    put(&mut disk.filesystem, 1036, &blocks.to_le_bytes())?;
    put(&mut disk.filesystem, 1040, &inodes.to_le_bytes())?;
    let crc = fixture_crc32c(
        u32::MAX,
        disk.filesystem.get(1024..2044).ok_or(Error::DeviceRange)?,
    );
    put(&mut disk.filesystem, 2044, &crc.to_le_bytes())
}

/// Linux journals descriptor changes without the superblock, so a crash leaves its totals behind.
#[test]
fn writable_mount_accounts_free_space_from_group_descriptors() -> Result<()> {
    // The last pair exceeds the volume, which only makes the totals more stale.
    for (blocks, inodes) in [(0, 0), (4096, 1024), (u32::MAX, u32::MAX)] {
        let mut fixture = Fixture::new()?;
        let free = fixture.epoch.geometry().free_cluster_count();
        let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
        let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
        assert_eq!(u64::from(free_blocks), free.as_u64());
        stale_free_totals(&mut fixture.disk, blocks, inodes)?;

        fixture.remount()?;
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
        assert_eq!(fixture_u32(&fixture.disk.filesystem, 1036)?, free_blocks);
        assert_eq!(fixture_u32(&fixture.disk.filesystem, 1040)?, free_inodes);
        fixture.mutate(|pass| {
            let directory = pass.directory(DirectoryNodeId::ROOT)?;
            let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
            let file = pass.create_file(directory, &Ext4Name::new(b"counted")?, metadata)?;
            pass.write_file_range(file, FileOffset::ZERO, b"c")
        })?;
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1036)?.checked_add(1),
            Some(free_blocks)
        );
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1040)?.checked_add(1),
            Some(free_inodes)
        );
    }
    Ok(())
}

#[test]
fn read_only_mounts_report_the_free_space_of_group_descriptors() -> Result<()> {
    for recovery in [
        ext4_core::ReadOnlyRecovery::NoLoad,
        ext4_core::ReadOnlyRecovery::Memory {
            limit: RecoveryMemoryLimit::DEFAULT,
        },
        ext4_core::ReadOnlyRecovery::Replay,
    ] {
        for stale in [0, u32::MAX] {
            let mut fixture = Fixture::new()?;
            let free = fixture.epoch.geometry().free_cluster_count();
            let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
            stale_free_totals(&mut fixture.disk, stale, stale)?;
            let (_, epoch, _, _) = fixture
                .disk
                .mount(MountAccess::ReadOnly { recovery })?
                .into_parts();
            assert_eq!(epoch.geometry().free_cluster_count(), free);
            // Only physical replay completes the interrupted session on the media.
            let persisted = if recovery == ext4_core::ReadOnlyRecovery::Replay {
                free_blocks
            } else {
                stale
            };
            assert_eq!(fixture_u32(&fixture.disk.filesystem, 1036)?, persisted);
        }
    }
    Ok(())
}

#[test]
fn a_damaged_group_descriptor_only_blocks_writable_mounts() -> Result<()> {
    let mut disk = Disk {
        filesystem: include_bytes!(
            "../../../../tools/xtask/fixtures/journal/external-1k-v2-32.filesystem.img"
        )
        .to_vec(),
        journal: include_bytes!(
            "../../../../tools/xtask/fixtures/journal/external-1k-v2-32.journal.img"
        )
        .to_vec(),
        ..Disk::fixture()
    };
    // The second 32-byte descriptor follows the first in the block after the superblock.
    let unused_directories = 2048 + 32 + 16;
    put(&mut disk.filesystem, unused_directories, &[0xff])?;
    let advertised = u64::from(fixture_u32(&disk.filesystem, 1036)?);
    let (_, epoch, _, _) = disk
        .mount(MountAccess::ReadOnly {
            recovery: ext4_core::ReadOnlyRecovery::NoLoad,
        })?
        .into_parts();
    assert_eq!(epoch.geometry().free_cluster_count().as_u64(), advertised);
    assert!(matches!(
        disk.mount(MountAccess::ReadWrite),
        Err(Error::ChecksumMismatch)
    ));
    Ok(())
}

#[test]
fn terminal_empty_orphan_reclaims_only_its_inode_once() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let root = DirectoryNodeId::ROOT;
    let name = Ext4Name::new(b"empty-orphan")?;
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    let free_clusters = fixture.epoch.geometry().free_cluster_count();
    let directory = fixture
        .read(|pass| pass.node_data_allocation(NodeId::Directory(root), FileOffset::ZERO))?
        .ok_or(Error::InvalidExtentTree)?;
    assert_eq!(directory.end().bytes(), 4096);
    let start = usize::try_from(directory.physical().ok_or(Error::DeviceRange)?.get())
        .map_err(|_| Error::DeviceRange)?;
    let end = start.checked_add(4096).ok_or(Error::DeviceRange)?;
    let before = fixture
        .disk
        .filesystem
        .get(start..end)
        .ok_or(Error::DeviceRange)?
        .to_vec();
    let create = |pass: &mut MutationResolvePass<'_, '_, '_>| {
        let parent = pass.directory(root)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        Ok(pass.create_file(parent, &name, metadata)?.id())
    };
    let file = fixture.mutate(create)?;
    let node = NodeId::File(file);
    assert_eq!(
        fixture
            .read(|pass| pass.load_node_metadata(node))?
            .allocation_size()
            .bytes(),
        0
    );
    assert_eq!(fixture.epoch.geometry().free_cluster_count(), free_clusters);
    let allocated = fixture_u32(&fixture.disk.filesystem, 1040)?;
    assert_eq!(allocated.checked_add(1), Some(free_inodes));

    // Model a still-open, unlinked file: restore the original checksummed directory
    // block, keep the inode allocated and put its zero-link record on the chain.
    let disk = &mut fixture.disk;
    let block = disk
        .filesystem
        .get_mut(start..end)
        .ok_or(Error::DeviceRange)?;
    for (byte, saved) in block.iter_mut().zip(before) {
        *byte = saved;
    }
    let inode = fixture_inode_offset(disk, node)?;
    let record = disk
        .filesystem
        .get_mut(inode..)
        .ok_or(Error::InvalidInode)?;
    let flags = fixture_u32(record, 32)?;
    record.get_mut(26..28).ok_or(Error::InvalidInode)?.fill(0);
    disk.encode_inode(node, flags, None)?;
    track_legacy_chain_head(disk, node)?;

    for _ in 0..2 {
        fixture.remount()?;
        assert_eq!(fixture_u32(&fixture.disk.filesystem, 1256)?, 0);
        assert_eq!(fixture_u32(&fixture.disk.filesystem, 1040)?, free_inodes);
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), free_clusters);
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(root, &name))?,
            ChildLookup::NotFound
        ));
    }
    assert_eq!(fixture.mutate(create)?, file);
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1040)?, allocated);
    Ok(())
}

/// A bound socket or open pipe that was unlinked before a crash stays on the orphan list.
#[test]
fn unlinked_special_orphans_release_their_inode_and_attributes() -> Result<()> {
    let root = DirectoryNodeId::ROOT;
    for mode in [0x11a4_u16, 0x21a4, 0x61a4, 0xc1ed] {
        let mut fixture = Fixture::new()?;
        let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
        let free_clusters = fixture.epoch.geometry().free_cluster_count();
        let directory = fixture
            .read(|pass| pass.node_data_allocation(NodeId::Directory(root), FileOffset::ZERO))?
            .ok_or(Error::InvalidExtentTree)?;
        let start = usize::try_from(directory.physical().ok_or(Error::DeviceRange)?.get())
            .map_err(|_| Error::DeviceRange)?;
        let end = start.checked_add(4096).ok_or(Error::DeviceRange)?;
        let names = fixture
            .disk
            .filesystem
            .get(start..end)
            .ok_or(Error::DeviceRange)?
            .to_vec();
        let file = fixture.mutate(|pass| {
            let parent = pass.directory(root)?;
            let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
            let file = pass.create_file(parent, &Ext4Name::new(b"special")?, metadata)?;
            let node = pass.node(NodeId::File(file.id()))?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::User, b"label")?,
                XattrValue::new(&[0x42; 1200])?,
            )?;
            Ok(file.id())
        })?;
        let node = NodeId::File(file);
        assert_eq!(
            fixture
                .epoch
                .geometry()
                .free_cluster_count()
                .as_u64()
                .checked_add(1),
            Some(free_clusters.as_u64())
        );

        let disk = &mut fixture.disk;
        put(&mut disk.filesystem, start, &names)?;
        let inode = fixture_inode_offset(disk, node)?;
        let record = disk
            .filesystem
            .get_mut(inode..)
            .ok_or(Error::InvalidInode)?;
        put(record, 0, &mode.to_le_bytes())?;
        record.get_mut(26..28).ok_or(Error::InvalidInode)?.fill(0);
        // Special inodes keep a device number where files keep their extent root.
        record.get_mut(40..100).ok_or(Error::InvalidInode)?.fill(0);
        put(record, 40, &0x0103_u32.to_le_bytes())?;
        disk.encode_inode(node, 0, None)?;
        track_legacy_chain_head(disk, node)?;

        fixture.disk.mount(MountAccess::ReadOnly {
            recovery: ext4_core::ReadOnlyRecovery::Memory {
                limit: RecoveryMemoryLimit::DEFAULT,
            },
        })?;
        fixture.remount()?;
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1256)?,
            0,
            "mode {mode:#x}"
        );
        assert_eq!(fixture_u32(&fixture.disk.filesystem, 1040)?, free_inodes);
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), free_clusters);
        fixture.remount()?;
    }
    Ok(())
}

#[test]
fn orphan_recovery_releases_a_reserved_tail_in_two_batches() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let width = u64::from(fixture.epoch.geometry().block_size().bytes());
    assert_eq!(width, 4096);
    assert_eq!(fixture.epoch.geometry().cluster_size().bytes(), 4096);
    let reserved = 2048 * width;
    let retained = 1023 * width;
    let file = fixture.mutate(|pass| {
        let directory = pass.directory(DirectoryNodeId::ROOT)?;
        let file = pass.create_file(
            directory,
            &Ext4Name::new(b"wide-orphan-tail")?,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )?;
        pass.reserve_file_allocation(file, FileAllocationSize::from_bytes(reserved))?;
        pass.write_file_range(file, FileOffset::ZERO, b"t")?;
        pass.extend_file(file, FileSize::from_bytes(retained))?;
        Ok(file.id())
    })?;
    let node = NodeId::File(file);
    let first_released = FileOffset::from_bytes(retained);
    let run = fixture
        .read(|pass| pass.node_data_allocation(node, first_released))?
        .ok_or(Error::InvalidExtentTree)?;
    assert!(run.physical().is_some());
    assert_eq!(run.end().bytes(), reserved);
    let inode = fixture_inode_offset(&fixture.disk, node)?;
    let depth = inode.checked_add(46).ok_or(Error::DeviceRange)?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, depth)? & 0xffff, 0);
    let free = fixture.epoch.geometry().free_cluster_count().as_u64();
    track_legacy_chain_head(&mut fixture.disk, node)?;

    let mut checkpointed = Vec::new();
    let blocks_field = inode.checked_add(28).ok_or(Error::DeviceRange)?;
    fixture
        .disk
        .mount_observing(MountAccess::ReadWrite, |disk, boundary, _| {
            if matches!(
                boundary,
                MountBoundary::Lower(StorageRequest::Flush {
                    target: StorageTarget::Filesystem,
                })
            ) && fixture_u32(&disk.filesystem, 1256)? == node.inode().as_u32()
            {
                let sectors = u64::from(fixture_u32(&disk.filesystem, blocks_field)?);
                let allocated = sectors.checked_mul(512).ok_or(Error::ArithmeticOverflow)?;
                if allocated != reserved && checkpointed.last() != Some(&allocated) {
                    checkpointed.push(allocated);
                }
            }
            Ok(())
        })?;
    assert_eq!(checkpointed, [1024 * width, retained]);

    fixture.remount()?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1256)?, 0);
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count().as_u64(),
        free + 1025
    );
    let metadata = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(metadata.size().bytes(), retained);
    assert_eq!(metadata.allocation_size().bytes(), retained);
    let mut actual = [0];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
        ReadBytes::from_usize(1)
    );
    assert_eq!(&actual, b"t");
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, first_released, b"n")
    })?;
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, first_released, &mut actual))?,
        ReadBytes::from_usize(1)
    );
    assert_eq!(&actual, b"n");
    Ok(())
}

#[test]
fn orphan_recovery_preserves_linked_extent_when_no_tail_needs_truncation() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.b;
    let node = NodeId::File(file);
    let free = fixture.epoch.geometry().free_cluster_count();
    let before = fixture.read(|pass| pass.load_node_metadata(node))?;
    let width = u64::from(fixture.epoch.geometry().block_size().bytes());
    assert_eq!(before.size().bytes(), 1);
    assert_eq!(before.allocation_size().bytes(), width);
    track_legacy_chain_head(&mut fixture.disk, node)?;

    for _ in 0..2 {
        fixture.remount()?;
        assert_eq!(fixture_u32(&fixture.disk.filesystem, 1256)?, 0);
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
        let current = fixture.read(|pass| pass.load_node_metadata(node))?;
        assert_eq!(current.size(), before.size());
        assert_eq!(current.allocation_size(), before.allocation_size());
        let mut actual = [0];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
            ReadBytes::from_usize(1)
        );
        assert_eq!(&actual, b"b");
    }

    let next_block = FileOffset::from_bytes(width);
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, next_block, b"c")
    })?;
    let mut actual = [0];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, next_block, &mut actual))?,
        ReadBytes::from_usize(1)
    );
    assert_eq!(&actual, b"c");
    Ok(())
}

/// Returns the generation seed and byte offset of the fixture's single initialized extent.
fn fixture_single_extent(
    disk: &Disk,
    node: NodeId,
    seed: u32,
    blocks: u32,
) -> Result<(usize, u32)> {
    let inode = disk
        .filesystem
        .get(fixture_inode_offset(disk, node)?..)
        .ok_or(Error::InvalidInode)?;
    if fixture_u32(inode, 40)? != 0x0001_f30a
        || fixture_u32(inode, 44)? >> 16 != 0
        || fixture_u32(inode, 52)? != 0
        || fixture_u32(inode, 56)? != blocks
    {
        return Err(Error::InvalidInode);
    }
    let address = usize::try_from(fixture_u32(inode, 60)?).map_err(|_| Error::DeviceRange)?;
    let generation = fixture_u32(inode, 100)?;
    let inode_seed = fixture_crc32c(
        fixture_crc32c(seed, &node.inode().as_u32().to_le_bytes()),
        &generation.to_le_bytes(),
    );
    Ok((
        address.checked_mul(4096).ok_or(Error::DeviceRange)?,
        inode_seed,
    ))
}

/// Writes one little-endian word inside a checked synthetic image range.
fn fixture_put_word(image: &mut [u8], offset: usize, value: u32) -> Result<()> {
    *image
        .get_mut(offset..)
        .and_then(<[u8]>::first_chunk_mut::<4>)
        .ok_or(Error::DeviceRange)? = value.to_le_bytes();
    Ok(())
}

/// Builds one tracker block at its physical offset with its ordinary inode binding.
fn fixture_tracker_block(offset: usize, seed: u32, inode: u32) -> Result<[u8; 4096]> {
    fixture_tracker_slots(offset, seed, &[0, 0, 0, inode])
}

/// Builds one tracker block whose leading slots hold the given inode numbers.
pub(super) fn fixture_tracker_slots(offset: usize, seed: u32, slots: &[u32]) -> Result<[u8; 4096]> {
    let block = u64::try_from(offset / 4096).map_err(|_| Error::DeviceRange)?;
    let seed = fixture_crc32c(seed, &block.to_le_bytes());
    let mut image = [0_u8; 4096];
    for (target, inode) in image.as_chunks_mut::<4>().0.iter_mut().zip(slots) {
        *target = inode.to_le_bytes();
    }
    fixture_put_word(&mut image, 4088, 0x0b10_ca04)?;
    let crc = fixture_crc32c(seed, image.get(..4088).ok_or(Error::DeviceRange)?);
    fixture_put_word(&mut image, 4092, crc)?;
    Ok(image)
}

/// Installs one independently built block in the in-memory fixture.
pub(super) fn fixture_put_tracker_block(
    disk: &mut Disk,
    offset: usize,
    image: [u8; 4096],
) -> Result<()> {
    *disk
        .filesystem
        .get_mut(offset..)
        .and_then(<[u8]>::first_chunk_mut::<4096>)
        .ok_or(Error::DeviceRange)? = image;
    Ok(())
}

/// Checks empty-tracker admission, read order, and validation before any cleanup authority.
fn check_clean_orphan_tracker(
    disk: &mut Disk,
    offsets: [usize; 2],
    seed: u32,
    inode: u32,
) -> Result<()> {
    assert_eq!(fixture_u32(&disk.filesystem, 1124)? & 0x0001_0000, 0);
    let effects = disk.storage_effects;
    for (slots, bad_crc, expected) in [
        ([0, 0], false, None),
        ([inode, 0], false, Some(Error::InvalidOrphanTracking)),
        ([0, inode], true, Some(Error::ChecksumMismatch)),
        ([0, inode], false, Some(Error::InvalidOrphanTracking)),
    ] {
        for (offset, slot) in offsets.into_iter().zip(slots) {
            let mut image = fixture_tracker_block(offset, seed, slot)?;
            if bad_crc && slot != 0 {
                let checksum = fixture_u32(&image, 4092)?;
                fixture_put_word(&mut image, 4092, checksum ^ 1)?;
            }
            fixture_put_tracker_block(disk, offset, image)?;
        }
        let mut reads = if slots.first() == Some(&0) {
            offsets.as_slice()
        } else {
            offsets.get(..1).ok_or(Error::DeviceRange)?
        }
        .iter();
        let mount = disk.mount_observing(
            MountAccess::ReadOnly {
                recovery: ext4_core::ReadOnlyRecovery::NoLoad,
            },
            |_, boundary, _| {
                if let MountBoundary::Lower(StorageRequest::Read {
                    scope: StorageReadScope::Required,
                    target: StorageTarget::Filesystem,
                    offset,
                    buffer,
                }) = boundary
                {
                    let offset = usize::try_from(offset.get()).map_err(|_| Error::DeviceRange)?;
                    if offsets.contains(&offset) {
                        assert_eq!(buffer.len(), 4096);
                        assert_eq!(reads.next(), Some(&offset));
                    }
                }
                Ok(())
            },
        );
        assert_eq!(mount.err(), expected);
        assert_eq!(reads.next(), None);
        assert_eq!(disk.storage_effects, effects);
    }
    Ok(())
}

/// Writes a two-block ordinary file that the fixture can designate as orphan tracking storage.
pub(super) fn prepare_tracker_extent(fixture: &mut Fixture) -> Result<()> {
    let tracker = fixture.a;
    fixture.mutate(|pass| {
        let tracker = pass.file(tracker)?;
        pass.truncate_file(tracker, FileSize::from_bytes(0))?;
        pass.write_file_range(tracker, FileOffset::ZERO, &[0; 8192])
    })
}

/// Designates the two-block file as a private tracker and returns its physical offsets and seed.
pub(super) fn install_fixture_orphan_tracker(
    fs: &mut Disk,
    tracker: FileNodeId,
) -> Result<([usize; 2], u32)> {
    let root = DirectoryNodeId::ROOT;
    let seed = fixture_crc32c(
        u32::MAX,
        fs.filesystem.get(1128..1144).ok_or(Error::DeviceRange)?,
    );
    let (tracker_offset, tracker_seed) = fixture_single_extent(fs, NodeId::File(tracker), seed, 2)?;
    let offsets = [
        tracker_offset,
        tracker_offset.checked_add(4096).ok_or(Error::DeviceRange)?,
    ];

    designate_fixture_orphan_tracker(fs, tracker, root, seed)?;
    Ok((offsets, tracker_seed))
}

/// Makes an ordinary already allocated file private without editing its mapping or generation.
fn designate_fixture_orphan_tracker(
    fs: &mut Disk,
    tracker: FileNodeId,
    root: DirectoryNodeId,
    seed: u32,
) -> Result<()> {
    let (root_offset, root_seed) = fixture_single_extent(fs, NodeId::Directory(root), seed, 1)?;
    // Keep the already allocated tracker inode private without altering its extent or link count.
    let (entries, tail) = fs
        .filesystem
        .get_mut(root_offset..)
        .and_then(|bytes| bytes.get_mut(..4096))
        .and_then(|block| block.split_at_mut_checked(4096 - 12))
        .ok_or(Error::InvalidDirectoryEntry)?;
    let mut remaining = &mut *entries;
    let mut removed = false;
    while !remaining.is_empty() {
        let [a, b, c, d, length_lo, length_hi, _, _] = *remaining
            .first_chunk::<8>()
            .ok_or(Error::InvalidDirectoryEntry)?;
        let length = usize::from(u16::from_le_bytes([length_lo, length_hi]));
        if length < 8 {
            return Err(Error::InvalidDirectoryEntry);
        }
        let (record, rest) = remaining
            .split_at_mut_checked(length)
            .ok_or(Error::InvalidDirectoryEntry)?;
        if u32::from_le_bytes([a, b, c, d]) == NodeId::File(tracker).inode().as_u32() {
            fixture_put_word(record, 0, 0)?;
            removed = true;
        }
        remaining = rest;
    }
    assert!(removed);
    fixture_put_word(tail, 8, fixture_crc32c(root_seed, entries))?;

    let compat = fixture_u32(&fs.filesystem, 1116)? | 0x1000;
    fixture_put_word(&mut fs.filesystem, 1116, compat)?;
    fixture_put_word(
        &mut fs.filesystem,
        1664,
        NodeId::File(tracker).inode().as_u32(),
    )?;
    fs.enable_ro_compatible_feature(0)?;
    Ok(())
}

/// Moves one tracker block by ordinary allocation relocation, reversing physical order.
fn prepare_fragmented_retention_tracker(fixture: &mut Fixture) -> Result<([usize; 2], u32)> {
    prepare_tracker_extent(fixture)?;
    let tracker = fixture.a;
    let node = NodeId::File(tracker);
    let second = fixture
        .read(|pass| pass.node_data_allocation(node, FileOffset::from_bytes(4096)))?
        .and_then(|run| run.physical())
        .ok_or(Error::InvalidExtentTree)?;
    let mut bits = [0_u8; 128];
    fixture.read(|pass| pass.read_cluster_bitmap(ClusterAddress::new(0), &mut bits))?;
    let geometry = fixture.epoch.geometry();
    let start = geometry.allocation_start()?.get();
    let mut destination = None;
    for cluster in 0..geometry.cluster_count().as_u64().min(1024) {
        let at = cluster
            .checked_mul(4096)
            .and_then(|n| start.checked_add(n))
            .ok_or(Error::DeviceRange)?;
        let byte = usize::try_from(cluster / 8).map_err(|_| Error::DeviceRange)?;
        if at > second.get()
            && bits.get(byte).ok_or(Error::DeviceRange)? & (1 << (cluster % 8)) == 0
        {
            destination = Some(ClusterAddress::new(cluster));
            break;
        }
    }
    let destination = destination.ok_or(Error::NoSpace)?;
    fixture.mutate(|pass| {
        let tracker = pass.file(tracker)?;
        pass.move_file_clusters(
            tracker,
            FileOffset::ZERO,
            destination,
            ClusterCount::new(1)?,
        )
    })?;
    let first = fixture
        .read(|pass| pass.node_data_allocation(node, FileOffset::ZERO))?
        .and_then(|run| run.physical())
        .ok_or(Error::InvalidExtentTree)?;
    assert!(first.get() > second.get());
    let offsets = [
        usize::try_from(first.get()).map_err(|_| Error::DeviceRange)?,
        usize::try_from(second.get()).map_err(|_| Error::DeviceRange)?,
    ];
    let seed = fixture_crc32c(
        u32::MAX,
        fixture
            .disk
            .filesystem
            .get(1128..1144)
            .ok_or(Error::DeviceRange)?,
    );
    let at = fixture_inode_offset(&fixture.disk, node)?;
    let generation = fixture_u32(
        &fixture.disk.filesystem,
        at.checked_add(100).ok_or(Error::DeviceRange)?,
    )?;
    let tracker_seed = fixture_crc32c(
        fixture_crc32c(seed, &node.inode().as_u32().to_le_bytes()),
        &generation.to_le_bytes(),
    );
    designate_fixture_orphan_tracker(&mut fixture.disk, tracker, DirectoryNodeId::ROOT, seed)?;
    for offset in offsets {
        fixture_put_tracker_block(
            &mut fixture.disk,
            offset,
            fixture_tracker_block(offset, tracker_seed, 0)?,
        )?;
    }
    Ok((offsets, tracker_seed))
}

#[test]
fn no_load_reads_an_empty_orphan_extent_in_physical_order() -> Result<()> {
    for clean in [true, false] {
        let mut fixture = Fixture::new()?;
        prepare_tracker_extent(&mut fixture)?;
        if clean {
            let mut step = Box::try_new(CleanCloseOperation::new(&fixture.profile))
                .map_err(|_| Error::OutOfMemory)?
                .start(&fixture.coordinator, Ext4Timestamp::from_seconds(19));
            loop {
                step = match step {
                    CleanCloseTransition::SubmitLower { request, suspended } => {
                        suspended.advance(fixture.disk.complete(request)?)
                    }
                    CleanCloseTransition::Complete(result) => {
                        let _durability = result?;
                        break;
                    }
                };
            }
        }

        let fs = &mut fixture.disk;
        let (offsets, seed) = install_fixture_orphan_tracker(fs, fixture.a)?;
        for offset in offsets {
            fixture_put_tracker_block(fs, offset, fixture_tracker_block(offset, seed, 0)?)?;
        }
        assert_eq!(fixture_u32(&fs.filesystem, 1120)? & 4 == 0, clean);
        assert_eq!(fixture_u32(&fs.filesystem, 1124)? & 0x0001_0000, 0);
        let before = fs.storage_effects;
        let mut actual = offsets.into_iter();
        let (profile, _, _, _) = fs
            .mount_observing(
                MountAccess::ReadOnly {
                    recovery: ReadOnlyRecovery::NoLoad,
                },
                |_, boundary, _| {
                    if let MountBoundary::Lower(StorageRequest::Read {
                        scope: StorageReadScope::Required,
                        target: StorageTarget::Filesystem,
                        offset,
                        buffer,
                    }) = boundary
                    {
                        let offset =
                            usize::try_from(offset.get()).map_err(|_| Error::DeviceRange)?;
                        if offsets.contains(&offset) {
                            assert_eq!(buffer.len(), 4096);
                            assert_eq!(actual.next(), Some(offset));
                        }
                    }
                    Ok(())
                },
            )?
            .into_parts();
        assert_eq!(actual.next(), None);
        assert_eq!(profile.journal_target(), None);
        assert_eq!(profile.access(), MediaAccess::ReadOnly);
        assert_eq!(fs.storage_effects, before);
    }
    Ok(())
}

/// Runs the close protocol against the RAM disk while observing every lower request.
fn observe_orphan_tracker_close(
    fixture: &mut Fixture,
    mut observe: impl FnMut(&StorageRequest) -> Result<()>,
) -> Result<()> {
    let mut step = Box::try_new(CleanCloseOperation::new(&fixture.profile))
        .map_err(|_| Error::OutOfMemory)?
        .start(&fixture.coordinator, Ext4Timestamp::from_seconds(19));
    loop {
        step = match step {
            CleanCloseTransition::SubmitLower { request, suspended } => {
                observe(&request)?;
                suspended.advance(fixture.disk.complete(request)?)
            }
            CleanCloseTransition::Complete(result) => return result.map(|_| ()),
        };
    }
}

#[test]
fn clean_close_leaves_the_active_marker_when_the_tracker_is_occupied() -> Result<()> {
    let mut fixture = Fixture::new()?;
    prepare_tracker_extent(&mut fixture)?;
    let (offsets, seed) = install_fixture_orphan_tracker(&mut fixture.disk, fixture.a)?;
    for offset in offsets {
        fixture_put_tracker_block(
            &mut fixture.disk,
            offset,
            fixture_tracker_block(offset, seed, 0)?,
        )?;
    }
    fixture.remount()?;
    let active_features = fixture_u32(&fixture.disk.filesystem, 1124)?;
    assert_ne!(active_features & 0x0001_0000, 0);
    let [first, second] = offsets;
    let occupied = fixture_tracker_block(second, seed, NodeId::File(fixture.b).inode().as_u32())?;
    // Model a valid committed, unfinished truncation in the last block of this active session.
    // The fixture supplies the postimage; no runtime insertion is implemented by close.
    fixture_put_tracker_block(&mut fixture.disk, second, occupied)?;
    let effects = fixture.disk.storage_effects;
    let mut track_reads = offsets.into_iter();
    assert_eq!(
        observe_orphan_tracker_close(&mut fixture, |request| {
            let StorageRequest::Read { offset, .. } = request else {
                return Err(Error::DeviceIo);
            };
            let offset = usize::try_from(offset.get()).map_err(|_| Error::DeviceRange)?;
            if offset == first || offset == second {
                assert_eq!(track_reads.next(), Some(offset));
            }
            Ok(())
        }),
        Err(Error::InvalidOrphanTracking),
    );
    assert_eq!(track_reads.next(), None);
    assert_eq!(fixture.disk.storage_effects, effects);
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, 1124)?,
        active_features
    );
    assert_eq!(
        fixture
            .disk
            .filesystem
            .get(second..)
            .and_then(|bytes| bytes.get(..4096)),
        Some(occupied.as_slice()),
    );
    Ok(())
}

#[test]
fn orphan_file_cleanup_preserves_a_linked_extent_without_a_tail() -> Result<()> {
    let mut fixture = Fixture::new()?;
    prepare_tracker_extent(&mut fixture)?;
    let (tracker, file) = (fixture.a, fixture.b);
    let before = fixture.read(|pass| pass.load_node_metadata(NodeId::File(file)))?;
    let free = fixture.epoch.geometry().free_cluster_count();
    let root = DirectoryNodeId::ROOT;
    let fs = &mut fixture.disk;
    let (offsets, tracker_seed) = install_fixture_orphan_tracker(fs, tracker)?;
    let [tracker_offset, second] = offsets;
    let inode = NodeId::File(file).inode().as_u32();
    check_clean_orphan_tracker(fs, offsets, tracker_seed, inode)?;
    fixture_put_tracker_block(
        fs,
        tracker_offset,
        fixture_tracker_block(tracker_offset, tracker_seed, inode)?,
    )?;

    fixture_put_tracker_block(fs, second, fixture_tracker_block(second, tracker_seed, 0)?)?;
    fs.enable_ro_compatible_feature(0x0001_0000)?;

    for _ in 0..2 {
        fixture.remount()?;
        for offset in offsets {
            assert_eq!(
                fixture
                    .disk
                    .filesystem
                    .get(offset..)
                    .and_then(|bytes| bytes.get(..4096)),
                Some(fixture_tracker_block(offset, tracker_seed, 0)?.as_slice()),
            );
        }
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
        fixture.read(|pass| {
            let current = pass.load_node_metadata(NodeId::File(file))?;
            assert_eq!(current.size(), before.size());
            assert_eq!(current.allocation_size(), before.allocation_size());
            let mut actual = [0];
            assert_eq!(
                pass.read_file(file, FileOffset::ZERO, &mut actual)?,
                ReadBytes::from_usize(1),
            );
            assert_eq!(actual, *b"b");
            assert!(matches!(
                pass.lookup_child(root, &Ext4Name::new(b"concurrent-a")?)?,
                ChildLookup::NotFound,
            ));
            Ok(())
        })?;
    }
    let mut track_reads = offsets.into_iter();
    observe_orphan_tracker_close(&mut fixture, |request| {
        if let StorageRequest::Read { offset, .. } = request {
            let offset = usize::try_from(offset.get()).map_err(|_| Error::DeviceRange)?;
            if offsets.contains(&offset) {
                assert_eq!(track_reads.next(), Some(offset));
            }
        } else {
            assert_eq!(track_reads.len(), 0);
        }
        Ok(())
    })?;
    assert_eq!(track_reads.next(), None);
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, 1124)? & 0x0001_0000,
        0
    );
    Ok(())
}

/// Publishes an ordinary final-link removal but leaves its home checkpoint to the test.
fn publish_test_retained_file(fixture: &mut Fixture) -> Result<(RetainedNode, [usize; 2])> {
    let offsets = prepare_writable_retention_fixture(fixture)?;
    let parent = DirectoryNodeId::ROOT;
    let name = Ext4Name::new(b"concurrent-b")?;
    let origin = fixture.read(|pass| pass.open_retained_link_identity(parent, &name))?;
    let retained = publish_test_retention(fixture, parent, &name, &origin)?;
    Ok((retained, offsets))
}

/// Provides a valid two-block tracker and a plain one-block named regular file.
fn prepare_writable_retention_fixture(fixture: &mut Fixture) -> Result<[usize; 2]> {
    prepare_tracker_extent(fixture)?;
    let inode = fixture.b;
    fixture.mutate(|pass| {
        let file = pass.file(inode)?;
        pass.write_file_range(file, FileOffset::ZERO, &[b'b'; 4096])
    })?;
    let (offsets, seed) = install_fixture_orphan_tracker(&mut fixture.disk, fixture.a)?;
    for offset in offsets {
        fixture_put_tracker_block(
            &mut fixture.disk,
            offset,
            fixture_tracker_block(offset, seed, 0)?,
        )?;
    }
    fixture.remount()?;
    Ok(offsets)
}

/// Takes the retained owner from the matching durable namespace mutation.
fn publish_test_retention(
    fixture: &mut Fixture,
    parent: DirectoryNodeId,
    name: &Ext4Name,
    origin: &RetainedLinkIdentity,
) -> Result<RetainedNode> {
    publish_with_retention(fixture, |pass| {
        let directory = pass.directory(parent)?;
        pass.retain_final_link(directory, name, origin, None)
    })
}

/// Publishes an edit with one final-link victim and transfers its recovery authority.
fn publish_with_retention(
    fixture: &mut Fixture,
    change: impl FnMut(&mut MutationResolvePass<'_, '_, '_>) -> Result<()>,
) -> Result<RetainedNode> {
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        fixture.crypto.as_mut(),
        change,
    )?;
    let reserved = fixture.reserve(resolved)?;
    let origin = reserved.retained_origin();
    let retained = fixture.accept(reserved, origin.as_ref())?;
    fixture.commit()?;
    retained.ok_or(Error::InvalidOrphanTracking)
}

#[test]
fn replacing_an_open_file_transfers_only_its_name() -> Result<()> {
    let parent = DirectoryNodeId::ROOT;
    let source = Ext4Name::new(b"concurrent-a")?;
    let target = Ext4Name::new(b"concurrent-b")?;
    for keep_source in [false, true] {
        let mut fixture = Fixture::new()?;
        let a = fixture.a;
        let owner = publish_with_retention(&mut fixture, |pass| {
            let root = pass.directory(parent)?;
            let destination = NamespaceDestination::Retain {
                existing_name: &target,
                origin: pass.open_retained_link_identity(parent, &target)?,
                write_attribute: None,
            };
            if keep_source {
                let file = pass.hard_link_source(ext4_core::HardLinkNodeId::File(a))?;
                pass.create_hard_link(file, root, &target, destination)
            } else {
                pass.rename_child(root, &source, root, &target, destination)
            }
        })?;
        fixture.checkpoint()?;
        fixture.mutate(|pass| {
            pass.write_retained_file(
                &owner,
                FileOffset::from_bytes(1),
                b"xx",
                ext4_core::RetainedWriteTimes::AUTOMATIC,
            )
        })?;
        require_retained_tail(&mut fixture, &owner, 0, *b"bxx")?;
        let reclaim = owner
            .into_reclaim(&fixture.coordinator)
            .map_err(|(error, _)| error)?;
        finish_reclaim(&mut fixture, &reclaim)?;
        fixture.remount()?;
        fixture.read(|pass| {
            assert_eq!(
                matches!(pass.lookup_child(parent, &source)?, ChildLookup::NotFound),
                !keep_source
            );
            assert!(matches!(pass.lookup_child(parent, &target)?,
                ChildLookup::Found(child) if *child.node() == NodeId::File(a)));
            let mut data = [0; 3];
            assert_eq!(
                pass.read_file(a, FileOffset::ZERO, &mut data)?,
                ReadBytes::from_usize(1)
            );
            assert_eq!(data[0], b'a');
            Ok(())
        })?;
    }
    Ok(())
}

/// A growth staged before the final link goes belongs to the retained stream.
#[test]
fn retention_keeps_the_size_that_its_own_pass_staged() -> Result<()> {
    let parent = DirectoryNodeId::ROOT;
    let source = Ext4Name::new(b"concurrent-a")?;
    let target = Ext4Name::new(b"concurrent-b")?;
    for replace in [false, true] {
        let mut fixture = Fixture::new()?;
        let inode = fixture.b;
        let owner = publish_with_retention(&mut fixture, |pass| {
            let root = pass.directory(parent)?;
            let origin = pass.open_retained_link_identity(parent, &target)?;
            let file = pass.file(inode)?;
            pass.extend_file(file, FileSize::from_bytes(3))?;
            if replace {
                let destination = NamespaceDestination::Retain {
                    existing_name: &target,
                    origin,
                    write_attribute: None,
                };
                pass.rename_child(root, &source, root, &target, destination)
            } else {
                pass.retain_final_link(root, &target, &origin, None)
            }
        })?;
        fixture.checkpoint()?;
        require_retained_tail(&mut fixture, &owner, 0, *b"b\0\0")?;
        let reclaim = owner
            .into_reclaim(&fixture.coordinator)
            .map_err(|(error, _)| error)?;
        finish_reclaim(&mut fixture, &reclaim)?;
        fixture.remount()?;
    }
    Ok(())
}

#[test]
fn ordinary_receiver_refuses_retention_before_writes_and_releases_commit_grant() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let _tracker = prepare_writable_retention_fixture(&mut fixture)?;
    let parent = DirectoryNodeId::ROOT;
    let inode = fixture.b;
    let name = Ext4Name::new(b"concurrent-b")?;
    let origin = fixture.read(|pass| pass.open_retained_link_identity(parent, &name))?;
    let effects = fixture.disk.storage_effects;
    let sequence = fixture.epoch.sequence();
    assert_eq!(
        fixture.mutate(|pass| {
            let directory = pass.directory(parent)?;
            pass.retain_final_link(directory, &name, &origin, None)
        }),
        Err(Error::UnsupportedWriteFeature)
    );
    assert_eq!(fixture.disk.storage_effects, effects);
    assert_eq!(fixture.epoch.sequence(), sequence);
    assert!(fixture.coordinator.publication_is_idle());
    fixture.mutate(|pass| {
        let file = pass.file(inode)?;
        pass.write_file_range(file, FileOffset::ZERO, b"new")
    })?;
    fixture.read(|pass| {
        assert!(matches!(
            pass.lookup_child(parent, &name)?,
            ChildLookup::Found(child) if *child.node() == NodeId::File(inode)
        ));
        let mut data = [0; 3];
        assert_eq!(
            pass.read_file(inode, FileOffset::ZERO, &mut data)?,
            ReadBytes::from_usize(3)
        );
        assert_eq!(&data, b"new");
        Ok(())
    })
}

#[test]
fn retained_final_link_allows_owned_overwrite_before_reclaim() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let inode = fixture.b;
    let name = Ext4Name::new(b"concurrent-b")?;
    let (retained, [tracker, _]) = publish_test_retained_file(&mut fixture)?;
    let free = fixture.epoch.geometry().free_cluster_count();
    assert_eq!(fixture_u32(&fixture.disk.filesystem, tracker)?, 0);
    fixture.read(|pass| {
        assert!(matches!(
            pass.lookup_child(DirectoryNodeId::ROOT, &name)?,
            ChildLookup::NotFound,
        ));
        assert!(pass.load_file(inode).is_err());
        let mut out = [0; 12];
        assert_eq!(
            pass.read_retained_file(&retained, FileOffset::from_bytes(4090), &mut out)?,
            ReadBytes::from_usize(6),
        );
        assert_eq!(out, [b'b', b'b', b'b', b'b', b'b', b'b', 0, 0, 0, 0, 0, 0]);
        Ok(())
    })?;
    fixture.checkpoint()?;
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, tracker)?,
        NodeId::File(inode).inode().as_u32()
    );

    let replacement = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let metadata = NewFileMetadata::new(
            Ext4Owner::new(Ext4Uid::from_u32(1000), Ext4Gid::from_u32(1000)),
            Ext4Permissions::new(0o644)?,
        );
        let new = pass.create_file(root, &name, metadata)?;
        pass.write_file_range(new, FileOffset::ZERO, b"new")?;
        Ok(new.id())
    })?;
    assert_ne!(inode, replacement);
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count().as_u64(),
        free.as_u64()
            .checked_sub(1)
            .ok_or(Error::InvalidClusterGeometry)?,
    );
    fixture.mutate(|pass| {
        pass.write_retained_file(
            &retained,
            FileOffset::from_bytes(3),
            b"old",
            ext4_core::RetainedWriteTimes::AUTOMATIC,
        )
    })?;
    fixture.read(|pass| {
        let mut out = [0; 8];
        assert_eq!(
            pass.read_retained_file(&retained, FileOffset::ZERO, &mut out)?,
            ReadBytes::from_usize(8)
        );
        assert_eq!(out, *b"bbboldbb");
        let mut replacement_out = [0; 3];
        assert_eq!(
            pass.read_file(replacement, FileOffset::ZERO, &mut replacement_out)?,
            ReadBytes::from_usize(3),
        );
        assert_eq!(replacement_out, *b"new");
        Ok(())
    })?;
    let before = fixture.disk.storage_effects;
    assert_eq!(
        observe_orphan_tracker_close(&mut fixture, |request| {
            if !matches!(request, StorageRequest::Read { .. }) {
                return Err(Error::DeviceIo);
            }
            Ok(())
        }),
        Err(Error::InvalidOrphanTracking),
    );
    assert_eq!(fixture.disk.storage_effects, before);
    let reclaim = retained
        .into_reclaim(&fixture.coordinator)
        .map_err(|(error, _owner)| error)?;
    finish_reclaim(&mut fixture, &reclaim)?;
    assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
    assert_eq!(fixture_u32(&fixture.disk.filesystem, tracker)?, 0);
    assert!(matches!(
        fixture.mutate(|pass| pass.reclaim_retained_node(&reclaim)),
        Err(Error::StaleReadContext | Error::InvalidInode),
    ));
    observe_orphan_tracker_close(&mut fixture, |_| Ok(()))?;
    fixture.remount()?;
    fixture.read(|pass| {
        let mut out = [0; 3];
        assert_eq!(
            pass.read_file(replacement, FileOffset::ZERO, &mut out)?,
            ReadBytes::from_usize(3)
        );
        assert_eq!(out, *b"new");
        assert!(pass.load_file(inode).is_err());
        Ok(())
    })
}

/// Reads a short exact payload while the caller still owns the retained stream.
fn require_retained_tail(
    fixture: &mut Fixture,
    file: &RetainedNode,
    offset: u64,
    expected: [u8; 3],
) -> Result<()> {
    fixture.read(|pass| {
        let mut out = [0; 3];
        assert_eq!(
            pass.read_retained_file(file, FileOffset::from_bytes(offset), &mut out)?,
            ReadBytes::from_usize(out.len()),
        );
        assert_eq!(out, expected);
        Ok(())
    })
}

/// Each continuation is usable only after the preceding checkpoint.
fn finish_reclaim(fixture: &mut Fixture, first: &RetainedNodeReclaim) -> Result<()> {
    let mut next = fixture.mutate(|pass| pass.reclaim_retained_node(first))?;
    while let Some(batch) = next {
        next = fixture.mutate(|pass| pass.reclaim_retained_node(&batch))?;
    }
    Ok(())
}

/// Resolves one retained retirement while preserving a caller's stable event clock across reads.
fn resolve_retained_retirement_at(
    fixture: &mut Fixture,
    reclaim: &RetainedNodeReclaim,
    ticket: u64,
    clock: Ext4Timestamp,
) -> Result<ResolvedMutation> {
    let mut operation = MutationResolveOperation::new(&fixture.profile);
    let mut event = StorageEvent::Admitted;
    let mut cache = MetadataCache::default();
    loop {
        let mut ready = operation.accept(event)?;
        let result = {
            let mut pass = ready.begin_pass(
                fixture
                    .coordinator
                    .mutation_context(cache.access(&fixture.epoch))?,
                clock,
                fixture.crypto.as_mut(),
            )?;
            pass.reclaim_retained_node(reclaim).and_then(|next| {
                assert!(next.is_none());
                pass.resolve(ticket, &fixture.coordinator)
            })
        };
        match ready.finish(result) {
            MutationResolveTransition::SubmitLower { request, suspended } => {
                event = StorageEvent::StorageCompleted(fixture.disk.complete(request)?);
                operation = suspended;
            }
            MutationResolveTransition::Complete(result) => {
                let MutationResolution::Changed(change) = result? else {
                    return Err(Error::DeviceIo);
                };
                return Ok(change);
            }
        }
    }
}

#[test]
fn retained_sparse_extension_round_trips_and_reclaims_all_blocks() -> Result<()> {
    for replay in [false, true] {
        let mut fixture = Fixture::new()?;
        let [tracker, _] = prepare_writable_retention_fixture(&mut fixture)?;
        let root = DirectoryNodeId::ROOT;
        let name = Ext4Name::new(b"empty-retained")?;
        let file = fixture.mutate(|pass| {
            let parent = pass.directory(root)?;
            let file = pass.create_file(
                parent,
                &name,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?;
            Ok(file.id())
        })?;
        let free = fixture.epoch.geometry().free_cluster_count();
        let origin = fixture.read(|pass| {
            let before = pass.load_node_metadata(NodeId::File(file))?;
            assert_eq!(before.size().bytes(), 0);
            assert_eq!(before.allocation_size().bytes(), 0);
            pass.open_retained_link_identity(root, &name)
        })?;
        let owner = publish_test_retention(&mut fixture, root, &name, &origin)?;
        assert_eq!(fixture_u32(&fixture.disk.filesystem, tracker)?, 0);
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
        fixture.read(|pass| {
            assert!(matches!(
                pass.lookup_child(root, &name)?,
                ChildLookup::NotFound
            ));
            assert!(pass.load_file(file).is_err());
            let mut out = [0x73; 3];
            for offset in [FileOffset::ZERO, FileOffset::from_bytes(1)] {
                assert_eq!(
                    pass.read_retained_file(&owner, offset, &mut out)?,
                    ReadBytes::from_usize(0)
                );
                assert_eq!(out, [0x73; 3]);
            }
            Ok(())
        })?;
        if replay {
            fixture.remount()?;
            fixture.read(|pass| {
                assert_eq!(
                    pass.read_retained_file(&owner, FileOffset::ZERO, &mut [0; 1]),
                    Err(Error::StaleReadContext),
                );
                Ok(())
            })?;
        } else {
            fixture.checkpoint()?;
            assert_eq!(
                fixture_u32(&fixture.disk.filesystem, tracker)?,
                NodeId::File(file).inode().as_u32()
            );
            let before = fixture.disk.storage_effects;
            fixture.mutate(|pass| {
                pass.write_retained_file(
                    &owner,
                    FileOffset::from_bytes(17),
                    b"",
                    ext4_core::RetainedWriteTimes::AUTOMATIC,
                )
            })?;
            assert_eq!(fixture.disk.storage_effects, before);
            fixture.mutate(|pass| {
                pass.write_retained_file(
                    &owner,
                    FileOffset::from_bytes(4094),
                    b"ab",
                    ext4_core::RetainedWriteTimes::AUTOMATIC,
                )?;
                pass.write_retained_file(
                    &owner,
                    FileOffset::from_bytes(4096),
                    b"cdef",
                    ext4_core::RetainedWriteTimes::AUTOMATIC,
                )
            })?;
            fixture.read(|pass| {
                let mut bytes = [1_u8; 10];
                let _read =
                    pass.read_retained_file(&owner, FileOffset::from_bytes(4092), &mut bytes)?;
                assert_eq!(&bytes, b"\0\0abcdef\x01\x01");
                Ok(())
            })?;
            let reclaim = owner
                .into_reclaim(&fixture.coordinator)
                .map_err(|(error, _owner)| error)?;
            finish_reclaim(&mut fixture, &reclaim)?;
        }
        assert_eq!(fixture_u32(&fixture.disk.filesystem, tracker)?, 0);
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
        fixture.read(|pass| {
            assert!(matches!(
                pass.lookup_child(root, &name)?,
                ChildLookup::NotFound
            ));
            assert!(pass.load_file(file).is_err());
            Ok(())
        })?;
        let replacement = fixture.mutate(|pass| {
            let root = pass.directory(root)?;
            Ok(pass
                .create_file(
                    root,
                    &name,
                    NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
                )?
                .id())
        })?;
        assert_eq!(replacement, file);
        observe_orphan_tracker_close(&mut fixture, |_| Ok(()))?;
    }
    Ok(())
}

#[test]
fn retained_reclaim_records_its_later_retirement_time() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let inode = NodeId::File(fixture.b);
    let (owner, [tracker, _]) = publish_test_retained_file(&mut fixture)?;
    fixture.checkpoint()?;
    let inode_offset = fixture_inode_offset(&fixture.disk, inode)?;
    let ctime = inode_offset.checked_add(12).ok_or(Error::DeviceRange)?;
    let deletion = inode_offset.checked_add(20).ok_or(Error::DeviceRange)?;
    let original_ctime = fixture_u32(&fixture.disk.filesystem, ctime)?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, deletion)?, 0);
    let reclaim = owner
        .into_reclaim(&fixture.coordinator)
        .map_err(|(error, _owner)| error)?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let event_seconds = 9_331_200;
    assert_ne!(original_ctime, event_seconds);
    let clock = Ext4Timestamp::new(i64::from(event_seconds), 0)?;
    let resolved = resolve_retained_retirement_at(&mut fixture, &reclaim, ticket, clock)?;
    let reserved = fixture.reserve(resolved)?;
    fixture.apply(reserved)?;
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, ctime)?,
        original_ctime
    );
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, deletion)?,
        event_seconds
    );
    assert_eq!(fixture_u32(&fixture.disk.filesystem, tracker)?, 0);
    observe_orphan_tracker_close(&mut fixture, |_| Ok(()))
}

#[test]
fn repeated_retention_reads_the_tracker_only_up_to_a_vacancy() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let tracker = prepare_writable_retention_fixture(&mut fixture)?;
    let root = DirectoryNodeId::ROOT;
    let name = Ext4Name::new(b"concurrent-b")?;
    let identity = fixture.read(|pass| pass.open_retained_link_identity(root, &name))?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let mut cache = MetadataCache::try_new(&fixture.epoch)?;
    // Discard the first proposed slot insertion before reservation. A second resolution
    // must still find the same vacant slot, with no additional tracker I/O.
    let first = tracker.get(..1).ok_or(Error::DeviceRange)?;
    for expected in [first, &[]] {
        let mut reads = Vec::new();
        let mut operation = MutationResolveOperation::new(&fixture.profile);
        let mut event = StorageEvent::Admitted;
        loop {
            let mut ready = operation.accept(event)?;
            let result = (|| {
                let mut pass = ready.begin_pass(
                    fixture
                        .coordinator
                        .mutation_context(cache.access(&fixture.epoch))?,
                    Ext4Timestamp::from_seconds(2),
                    fixture.crypto.as_mut(),
                )?;
                let parent = pass.directory(root)?;
                pass.retain_final_link(parent, &name, &identity, None)?;
                pass.resolve(ticket, &fixture.coordinator)
            })();
            match ready.finish(result) {
                MutationResolveTransition::SubmitLower { request, suspended } => {
                    let StorageRequest::Read { offset, buffer, .. } = &request else {
                        return Err(Error::DeviceIo);
                    };
                    let at = usize::try_from(offset.get()).map_err(|_| Error::DeviceRange)?;
                    if tracker.contains(&at) {
                        assert_eq!(buffer.len(), 4096);
                        reads.push(at);
                    }
                    event = StorageEvent::StorageCompleted(fixture.disk.complete(request)?);
                    operation = suspended;
                }
                MutationResolveTransition::Complete(result) => {
                    assert!(matches!(result?, MutationResolution::Changed(_)));
                    break;
                }
            }
        }
        assert_eq!(reads.as_slice(), expected);
    }
    Ok(())
}

#[test]
fn retention_passes_full_tracker_blocks_before_it_uses_the_chain() -> Result<()> {
    /// Entries of a 4 KiB block in front of its magic and checksum.
    const SLOTS: usize = 1022;
    let root = DirectoryNodeId::ROOT;
    let name = Ext4Name::new(b"concurrent-b")?;
    for full_blocks in [1, 2] {
        let mut fixture = Fixture::new()?;
        let offsets = prepare_writable_retention_fixture(&mut fixture)?;
        let inode = NodeId::File(fixture.b).inode().as_u32();
        let filesystem_seed = fixture_crc32c(
            u32::MAX,
            fixture
                .disk
                .filesystem
                .get(1128..1144)
                .ok_or(Error::DeviceRange)?,
        );
        let (_, seed) =
            fixture_single_extent(&fixture.disk, NodeId::File(fixture.a), filesystem_seed, 2)?;
        // Stands for that many other owners of this active session.
        for offset in offsets.into_iter().take(full_blocks) {
            let occupied = fixture_tracker_slots(offset, seed, &[u32::MAX; SLOTS])?;
            fixture_put_tracker_block(&mut fixture.disk, offset, occupied)?;
        }
        let origin = fixture.read(|pass| pass.open_retained_link_identity(root, &name))?;
        let _owner = publish_test_retention(&mut fixture, root, &name, &origin)?;
        fixture.checkpoint()?;
        let [first, second] = offsets;
        let used_chain = full_blocks == offsets.len();
        assert_eq!(fixture_u32(&fixture.disk.filesystem, first)?, u32::MAX);
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, second)?,
            if used_chain { u32::MAX } else { inode }
        );
        // `s_last_orphan` of the primary superblock.
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1024 + 232)?,
            if used_chain { inode } else { 0 }
        );
    }
    Ok(())
}

#[test]
fn reclaim_authority_survives_another_owner_in_the_same_tracker_block() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let first_id = fixture.b;
    let (first, [tracker, _]) = publish_test_retained_file(&mut fixture)?;
    fixture.checkpoint()?;
    let second_name = Ext4Name::new(b"concurrent-c")?;
    let second_id = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let metadata = NewFileMetadata::new(
            Ext4Owner::new(Ext4Uid::from_u32(1000), Ext4Gid::from_u32(1000)),
            Ext4Permissions::new(0o644)?,
        );
        let new = pass.create_file(root, &second_name, metadata)?;
        pass.write_file_range(new, FileOffset::ZERO, &[b'c'; 4096])?;
        Ok(new.id())
    })?;
    let allocated = fixture.epoch.geometry().free_cluster_count().as_u64();
    let before = fixture.disk.storage_effects;
    assert_eq!(
        fixture.mutate(|pass| pass.write_retained_file(
            &first,
            FileOffset::from_bytes(u64::MAX),
            b"bb",
            ext4_core::RetainedWriteTimes::AUTOMATIC
        )),
        Err(Error::ArithmeticOverflow),
    );
    assert_eq!(fixture.disk.storage_effects, before);
    fixture.mutate(|pass| {
        pass.write_retained_file(
            &first,
            FileOffset::from_bytes(4093),
            b"one",
            ext4_core::RetainedWriteTimes::AUTOMATIC,
        )
    })?;
    require_retained_tail(&mut fixture, &first, 4093, *b"one")?;
    let reclaim_first = first
        .into_reclaim(&fixture.coordinator)
        .map_err(|(error, _owner)| error)?;

    // This is a real later publication on the same tracker block, not just a key/clock epoch.
    let root = DirectoryNodeId::ROOT;
    let second_origin =
        fixture.read(|pass| pass.open_retained_link_identity(root, &second_name))?;
    let second = publish_test_retention(&mut fixture, root, &second_name, &second_origin)?;
    fixture.checkpoint()?;
    assert_ne!(first_id, second_id);
    let following_slot = tracker.checked_add(4).ok_or(Error::DeviceRange)?;
    let first_word = NodeId::File(first_id).inode().as_u32();
    let second_word = NodeId::File(second_id).inode().as_u32();
    assert_eq!(fixture_u32(&fixture.disk.filesystem, tracker)?, first_word);
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, following_slot)?,
        second_word
    );
    require_retained_tail(&mut fixture, &second, 0, *b"ccc")?;

    finish_reclaim(&mut fixture, &reclaim_first)?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, tracker)?, 0);
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, following_slot)?,
        second_word
    );
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count().as_u64(),
        allocated
            .checked_add(1)
            .ok_or(Error::InvalidClusterGeometry)?,
    );
    fixture.mutate(|pass| {
        pass.write_retained_file(
            &second,
            FileOffset::ZERO,
            b"two",
            ext4_core::RetainedWriteTimes::AUTOMATIC,
        )
    })?;
    require_retained_tail(&mut fixture, &second, 0, *b"two")?;
    let before = fixture.disk.storage_effects;
    assert!(matches!(
        fixture.mutate(|pass| pass.reclaim_retained_node(&reclaim_first)),
        Err(Error::StaleReadContext | Error::InvalidInode),
    ));
    assert_eq!(fixture.disk.storage_effects, before);
    let reclaim_second = second
        .into_reclaim(&fixture.coordinator)
        .map_err(|(error, _owner)| error)?;
    finish_reclaim(&mut fixture, &reclaim_second)?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, tracker)?, 0);
    assert_eq!(fixture_u32(&fixture.disk.filesystem, following_slot)?, 0);
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count().as_u64(),
        allocated
            .checked_add(2)
            .ok_or(Error::InvalidClusterGeometry)?,
    );
    observe_orphan_tracker_close(&mut fixture, |_| Ok(()))
}

#[test]
fn reclaim_refuses_a_resolved_write_that_publishes_for_its_own_inode() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let inode = fixture.b;
    let (owner, [tracker, _]) = publish_test_retained_file(&mut fixture)?;
    fixture.checkpoint()?;
    let free = fixture.epoch.geometry().free_cluster_count().as_u64();
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        fixture.crypto.as_mut(),
        |pass| {
            pass.write_retained_file(
                &owner,
                FileOffset::ZERO,
                b"late",
                ext4_core::RetainedWriteTimes::AUTOMATIC,
            )
        },
    )?;
    // Model an already resolved ordinary write which the caller failed to drain before surrender.
    let stale = owner
        .into_reclaim(&fixture.coordinator)
        .map_err(|(error, _owner)| error)?;
    let reserved = fixture.reserve(resolved)?;
    fixture.apply(reserved)?;
    let before = fixture.disk.storage_effects;
    assert!(matches!(
        fixture.mutate(|pass| pass.reclaim_retained_node(&stale)),
        Err(Error::StaleReadContext),
    ));
    assert_eq!(fixture.disk.storage_effects, before);
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, tracker)?,
        NodeId::File(inode).inode().as_u32()
    );
    fixture.remount()?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, tracker)?, 0);
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count().as_u64(),
        free.checked_add(1).ok_or(Error::InvalidClusterGeometry)?,
    );
    observe_orphan_tracker_close(&mut fixture, |_| Ok(()))
}

#[test]
fn retained_unlink_uses_logical_slot_order_in_a_fragmented_tracker() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let inode = fixture.b;
    fixture.mutate(|pass| {
        let file = pass.file(inode)?;
        pass.write_file_range(file, FileOffset::ZERO, &[b'b'; 4096])
    })?;
    let ([first, second], seed) = prepare_fragmented_retention_tracker(&mut fixture)?;
    fixture.remount()?;
    // Mount has authenticated both reverse-ordered blocks before the runtime operation.
    let root = DirectoryNodeId::ROOT;
    let name = Ext4Name::new(b"concurrent-b")?;
    let origin = fixture.read(|pass| pass.open_retained_link_identity(root, &name))?;
    let owner = publish_test_retention(&mut fixture, root, &name, &origin)?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, first)?, 0);
    require_retained_tail(&mut fixture, &owner, 0, *b"bbb")?;
    fixture.checkpoint()?;
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, first)?,
        NodeId::File(inode).inode().as_u32()
    );
    assert_eq!(
        fixture
            .disk
            .filesystem
            .get(second..)
            .and_then(|bytes| bytes.get(..4096)),
        Some(fixture_tracker_block(second, seed, 0)?.as_slice()),
    );
    let reclaim = owner
        .into_reclaim(&fixture.coordinator)
        .map_err(|(error, _owner)| error)?;
    finish_reclaim(&mut fixture, &reclaim)?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, first)?, 0);
    observe_orphan_tracker_close(&mut fixture, |_| Ok(()))?;
    fixture.remount()
}

#[test]
fn original_retain_identity_survives_payload_write_and_cross_directory_rename() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let [tracker, _] = prepare_writable_retention_fixture(&mut fixture)?;
    let root = DirectoryNodeId::ROOT;
    let original_name = Ext4Name::new(b"concurrent-b")?;
    let current_name = Ext4Name::new(b"renamed-b")?;
    let id = fixture.b;
    let origin = fixture.read(|pass| pass.open_retained_link_identity(root, &original_name))?;
    let new_parent = fixture.mutate(|pass| {
        let root = pass.directory(root)?;
        let folder = pass.create_directory(
            root,
            &Ext4Name::new(b"retained-move")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        let file = pass.file(id)?;
        pass.write_file_range(file, FileOffset::ZERO, b"new")?;
        pass.rename_child(
            root,
            &original_name,
            folder,
            &current_name,
            NamespaceDestination::Vacant,
        )?;
        Ok(folder.id())
    })?;
    let before = fixture.disk.storage_effects;
    assert_eq!(
        fixture.mutate(|pass| {
            let old_parent = pass.directory(root)?;
            pass.retain_final_link(old_parent, &original_name, &origin, None)
        }),
        Err(Error::DirectoryEntryNotFound),
    );
    assert_eq!(fixture.disk.storage_effects, before);

    let owner = publish_test_retention(&mut fixture, new_parent, &current_name, &origin)?;
    require_retained_tail(&mut fixture, &owner, 0, *b"new")?;
    fixture.read(|pass| {
        assert!(matches!(
            pass.lookup_child(new_parent, &current_name)?,
            ChildLookup::NotFound
        ));
        Ok(())
    })?;
    fixture.checkpoint()?;
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, tracker)?,
        NodeId::File(id).inode().as_u32()
    );
    let reclaim = owner
        .into_reclaim(&fixture.coordinator)
        .map_err(|(error, _owner)| error)?;
    finish_reclaim(&mut fixture, &reclaim)?;
    observe_orphan_tracker_close(&mut fixture, |_| Ok(()))
}

#[test]
fn original_retain_identity_cannot_take_same_name_after_ordinary_inode_reuse() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let [tracker, _] = prepare_writable_retention_fixture(&mut fixture)?;
    let root = DirectoryNodeId::ROOT;
    let name = Ext4Name::new(b"concurrent-b")?;
    let original_id = fixture.b;
    let (old_origin, old_generation) = fixture.read(|pass| {
        let origin = pass.open_retained_link_identity(root, &name)?;
        let generation = pass
            .load_node_metadata(NodeId::File(original_id))?
            .generation();
        Ok((origin, generation))
    })?;
    fixture.mutate(|pass| {
        let parent = pass.directory(root)?;
        pass.unlink_file(parent, &name)
    })?;
    let replacement = fixture.mutate(|pass| {
        let parent = pass.directory(root)?;
        let file = pass.create_file(
            parent,
            &name,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )?;
        pass.write_file_range(file, FileOffset::ZERO, &[b'r'; 4096])?;
        Ok(file.id())
    })?;
    assert_eq!(original_id, replacement);
    let (current_origin, current_generation) = fixture.read(|pass| {
        let origin = pass.open_retained_link_identity(root, &name)?;
        let generation = pass
            .load_node_metadata(NodeId::File(replacement))?
            .generation();
        Ok((origin, generation))
    })?;
    assert_ne!(old_generation, current_generation);

    let before = fixture.disk.storage_effects;
    assert_eq!(
        fixture.mutate(|pass| {
            let parent = pass.directory(root)?;
            pass.retain_final_link(parent, &name, &old_origin, None)
        }),
        Err(Error::StaleReadContext),
    );
    assert_eq!(fixture.disk.storage_effects, before);
    assert_eq!(fixture_u32(&fixture.disk.filesystem, tracker)?, 0);
    fixture.read(|pass| {
        let mut out = [0; 3];
        assert_eq!(
            pass.read_file(replacement, FileOffset::ZERO, &mut out)?,
            ReadBytes::from_usize(3)
        );
        assert_eq!(out, *b"rrr");
        Ok(())
    })?;

    let owner = publish_test_retention(&mut fixture, root, &name, &current_origin)?;
    require_retained_tail(&mut fixture, &owner, 0, *b"rrr")?;
    fixture.checkpoint()?;
    let reclaim = owner
        .into_reclaim(&fixture.coordinator)
        .map_err(|(error, _owner)| error)?;
    finish_reclaim(&mut fixture, &reclaim)?;
    observe_orphan_tracker_close(&mut fixture, |_| Ok(()))
}

#[test]
fn chained_reclaim_splices_a_non_head_without_revoking_its_predecessor() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let free = fixture.epoch.geometry().free_cluster_count().as_u64();
    let mut owners = Vec::new();
    for name in [b"concurrent-a", b"concurrent-b"] {
        let parent = DirectoryNodeId::ROOT;
        let name = Ext4Name::new(name)?;
        let origin = fixture.read(|pass| pass.open_retained_link_identity(parent, &name))?;
        let owner = publish_test_retention(&mut fixture, parent, &name, &origin)?;
        fixture.checkpoint()?;
        owners.push(owner);
    }
    let [a, b]: [RetainedNode; 2] = owners
        .try_into()
        .map_err(|_| Error::InvalidOrphanTracking)?;
    let link = fixture_inode_offset(&fixture.disk, NodeId::File(fixture.b))?
        .checked_add(20)
        .ok_or(Error::DeviceRange)?;
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, link)?,
        NodeId::File(fixture.a).inode().as_u32()
    );
    let a = a
        .into_reclaim(&fixture.coordinator)
        .map_err(|(error, _)| error)?;
    let b = b
        .into_reclaim(&fixture.coordinator)
        .map_err(|(error, _)| error)?;
    finish_reclaim(&mut fixture, &a)?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, link)?, 0);
    finish_reclaim(&mut fixture, &b)?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1256)?, 0);
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count().as_u64(),
        free.checked_add(2).ok_or(Error::DeviceRange)?
    );
    fixture.remount()
}

/// Node shapes whose payloads differ in how reclaim releases them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UnlinkedShape {
    Directory,
    InodeSymlink,
    BlockSymlink,
}

impl UnlinkedShape {
    fn create(self, pass: &mut MutationResolvePass<'_, '_, '_>, name: &Ext4Name) -> Result<NodeId> {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let target = match self {
            Self::Directory => {
                let metadata =
                    NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?);
                let directory = pass.create_directory(root, name, metadata)?;
                return Ok(NodeId::Directory(directory.id()));
            }
            Self::InodeSymlink => SymlinkTarget::new(b"target")?,
            Self::BlockSymlink => SymlinkTarget::new(&[b't'; 200])?,
        };
        let metadata = NewSymlinkMetadata::new(namespace_owner(), Ext4Permissions::new(0o777)?);
        let symlink = pass.create_symlink(root, name, &target, metadata)?;
        Ok(NodeId::Symlink(symlink.id()))
    }
}

/// The accounting that a complete retirement must return to its value before creation.
fn root_accounting(fixture: &mut Fixture) -> Result<(u64, Ext4LinkCount)> {
    let free = fixture.epoch.geometry().free_cluster_count().as_u64();
    let links = fixture.read(|pass| {
        pass.load_node_metadata(NodeId::Directory(DirectoryNodeId::ROOT))
            .map(NodeMetadataSnapshot::links_count)
    })?;
    Ok((free, links))
}

#[test]
fn unlinked_directories_and_symlinks_stay_readable_until_retirement() -> Result<()> {
    let root = DirectoryNodeId::ROOT;
    let name = Ext4Name::new(b"unlinked-node")?;
    for shape in [
        UnlinkedShape::Directory,
        UnlinkedShape::InodeSymlink,
        UnlinkedShape::BlockSymlink,
    ] {
        for restart in [false, true] {
            let mut fixture = Fixture::new()?;
            let before = root_accounting(&mut fixture)?;
            let node = fixture.mutate(|pass| shape.create(pass, &name))?;
            let origin = fixture.read(|pass| pass.open_retained_link_identity(root, &name))?;
            assert_eq!(origin.node(), node);
            let owner = publish_test_retention(&mut fixture, root, &name, &origin)?;
            // The name and the parent's link disappear with the unlink, not with the reclaim.
            assert_eq!(root_accounting(&mut fixture)?.1, before.1);
            fixture.read(|pass| {
                assert!(matches!(
                    pass.lookup_child(root, &name)?,
                    ChildLookup::NotFound
                ));
                let (metadata, _xattrs) = pass.observe_retained(&owner)?.into_parts();
                assert_eq!(metadata.node(), node);
                assert_eq!(metadata.links_count(), Ext4LinkCount::Unlinked);
                assert_eq!(
                    pass.read_retained_file(&owner, FileOffset::ZERO, &mut [0; 4]),
                    Err(Error::WrongInodeKind)
                );
                Ok(())
            })?;
            if restart {
                fixture.remount()?;
            } else {
                fixture.checkpoint()?;
                let reclaim = owner
                    .into_reclaim(&fixture.coordinator)
                    .map_err(|(error, _)| error)?;
                finish_reclaim(&mut fixture, &reclaim)?;
            }
            assert_eq!(fixture_u32(&fixture.disk.filesystem, 1256)?, 0);
            assert_eq!(root_accounting(&mut fixture)?, before, "{shape:?}");
        }
    }
    Ok(())
}

#[test]
fn replacing_an_open_symlink_keeps_it_until_retirement() -> Result<()> {
    let root = DirectoryNodeId::ROOT;
    let source = Ext4Name::new(b"concurrent-a")?;
    let name = Ext4Name::new(b"unlinked-node")?;
    for shape in [UnlinkedShape::InodeSymlink, UnlinkedShape::BlockSymlink] {
        let mut fixture = Fixture::new()?;
        let before = root_accounting(&mut fixture)?;
        let file = NodeId::File(fixture.a);
        let node = fixture.mutate(|pass| shape.create(pass, &name))?;
        let owner = publish_with_retention(&mut fixture, |pass| {
            let directory = pass.directory(root)?;
            let destination = NamespaceDestination::Retain {
                existing_name: &name,
                origin: pass.open_retained_link_identity(root, &name)?,
                write_attribute: None,
            };
            pass.rename_child(directory, &source, directory, &name, destination)
        })?;
        fixture.read(|pass| {
            assert!(matches!(pass.lookup_child(root, &name)?,
                ChildLookup::Found(child) if *child.node() == file));
            let (metadata, _xattrs) = pass.observe_retained(&owner)?.into_parts();
            assert_eq!(metadata.node(), node);
            assert_eq!(metadata.links_count(), Ext4LinkCount::Unlinked);
            Ok(())
        })?;
        fixture.checkpoint()?;
        let reclaim = owner
            .into_reclaim(&fixture.coordinator)
            .map_err(|(error, _)| error)?;
        finish_reclaim(&mut fixture, &reclaim)?;
        assert_eq!(root_accounting(&mut fixture)?, before, "{shape:?}");
    }
    Ok(())
}

#[test]
fn retention_refuses_a_nonempty_directory_and_leaves_it_linked() -> Result<()> {
    let root = DirectoryNodeId::ROOT;
    let name = Ext4Name::new(b"unlinked-node")?;
    let child = Ext4Name::new(b"child")?;
    let mut fixture = Fixture::new()?;
    let node = fixture.mutate(|pass| {
        let node = UnlinkedShape::Directory.create(pass, &name)?;
        let NodeId::Directory(directory) = node else {
            return Err(Error::WrongInodeKind);
        };
        let parent = pass.directory(directory)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        pass.create_file(parent, &child, metadata)?;
        Ok(node)
    })?;
    let origin = fixture.read(|pass| pass.open_retained_link_identity(root, &name))?;
    let refused = fixture.mutate(|pass| {
        let parent = pass.directory(root)?;
        pass.retain_final_link(parent, &name, &origin, None)
    });
    assert_eq!(refused, Err(Error::DirectoryNotEmpty));
    fixture.read(|pass| {
        assert!(matches!(pass.lookup_child(root, &name)?,
            ChildLookup::Found(found) if *found.node() == node));
        Ok(())
    })
}

#[test]
fn restart_replays_chained_retention_before_orphan_recovery() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let root = DirectoryNodeId::ROOT;
    let name = Ext4Name::new(b"concurrent-a")?;
    let origin = fixture.read(|pass| pass.open_retained_link_identity(root, &name))?;
    let free = fixture.epoch.geometry().free_cluster_count().as_u64();
    let _owner = publish_test_retention(&mut fixture, root, &name, &origin)?;
    fixture.remount()?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1256)?, 0);
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count().as_u64(),
        free.checked_add(1).ok_or(Error::DeviceRange)?
    );
    fixture.read(|pass| {
        assert!(matches!(
            pass.lookup_child(root, &name)?,
            ChildLookup::NotFound
        ));
        Ok(())
    })
}

#[test]
fn restart_before_retained_checkpoint_replays_then_reclaims_the_orphan() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let inode = fixture.b;
    let (retained, [tracker, _]) = publish_test_retained_file(&mut fixture)?;
    let free = fixture.epoch.geometry().free_cluster_count();
    // The tracker is still absent at home: the next mount must replay the real committed journal.
    assert_eq!(fixture_u32(&fixture.disk.filesystem, tracker)?, 0);
    let at = fixture_inode_offset(&fixture.disk, NodeId::File(inode))?;
    let ctime = at.checked_add(12).ok_or(Error::DeviceRange)?;
    let deletion = at.checked_add(20).ok_or(Error::DeviceRange)?;
    let last_ctime = fixture_u32(&fixture.disk.filesystem, ctime)?;
    fixture.remount()?;
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, deletion)?,
        last_ctime.max(1)
    );
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count().as_u64(),
        free.as_u64()
            .checked_add(1)
            .ok_or(Error::InvalidClusterGeometry)?,
    );
    assert_eq!(fixture_u32(&fixture.disk.filesystem, tracker)?, 0);
    fixture.read(|pass| {
        let name = Ext4Name::new(b"concurrent-b")?;
        assert!(matches!(
            pass.lookup_child(DirectoryNodeId::ROOT, &name)?,
            ChildLookup::NotFound,
        ));
        assert!(pass.load_file(inode).is_err());
        assert_eq!(
            pass.read_retained_file(&retained, FileOffset::ZERO, &mut [0; 4]),
            Err(Error::StaleReadContext),
        );
        Ok(())
    })?;
    observe_orphan_tracker_close(&mut fixture, |_| Ok(()))
}

#[test]
fn orphan_recovery_rewrites_the_surviving_external_leaf_until_empty() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.b;
    let block_size = u64::from(fixture.epoch.geometry().block_size().bytes());
    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        // The file already has block zero. Four sparse writes force an external extent leaf.
        for logical in [2_u64, 4, 6, 8] {
            let offset = logical
                .checked_mul(block_size)
                .ok_or(Error::ArithmeticOverflow)?;
            pass.write_file_range(selected, FileOffset::from_bytes(offset), b"b")?;
        }
        Ok(())
    })?;
    let inode = fixture_inode_offset(&fixture.disk, NodeId::File(file))?;
    let depth = inode.checked_add(46).ok_or(Error::ArithmeticOverflow)?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, depth)? & 0xffff, 1);
    let free = fixture.epoch.geometry().free_cluster_count().as_u64();
    // Five payload blocks and the leaf itself must each be returned exactly once.
    let expected = free.checked_add(6).ok_or(Error::ArithmeticOverflow)?;
    track_truncation_to_zero(&mut fixture)?;
    for _ in 0..2 {
        fixture.remount()?;
        assert_eq!(fixture_u32(&fixture.disk.filesystem, 1256)?, 0);
        assert_eq!(fixture_u32(&fixture.disk.filesystem, depth)? & 0xffff, 0);
        assert_eq!(
            fixture.epoch.geometry().free_cluster_count().as_u64(),
            expected
        );
        let metadata = fixture.read(|pass| pass.load_node_metadata(NodeId::File(file)))?;
        assert_eq!(metadata.size().bytes(), 0);
        assert_eq!(metadata.allocation_size().bytes(), 0);
    }
    Ok(())
}

#[test]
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

#[test]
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

#[test]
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

#[test]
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
        let (resolved, ()) = fixture.disk.resolve_change(
            &fixture.profile,
            &fixture.epoch,
            &fixture.coordinator,
            ticket,
            &mut PlainCrypto,
            |pass| pass.set_volume_label(Ext4VolumeLabel::new(b"interrupted")?),
        )?;
        let reserved = fixture.reserve(resolved)?;
        fixture.accept(reserved, None)?;
        let transaction = fixture.start_commit()?;
        drop(fixture.disk.log(transaction)?);
        let mut disk = fixture.disk;
        disk.storage_effects = 0;
        let length = DeviceLength::from_bytes(
            u64::try_from(disk.filesystem.len()).map_err(|_| Error::DeviceRange)?,
        );
        let mut probe = Box::try_new(MountProbeOperation::new(length))
            .map_err(|_| Error::OutOfMemory)?
            .advance(StorageEvent::Admitted);
        let prepared = loop {
            probe = match probe {
                MountProbeTransition::SubmitLower { request, suspended } => {
                    suspended.advance(StorageEvent::StorageCompleted(disk.complete(request)?))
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
        .advance(MountEvent::Admitted, now);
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
                        step = suspended.advance(MountEvent::CancelRequested, now);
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
                        step = suspended.advance(MountEvent::CancelRequested, now);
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
                    suspended.advance(MountEvent::StorageCompleted(completion), now)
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
                    .advance(StorageEvent::Admitted);
                    let token = loop {
                        probe = match probe {
                            ext4_core::ExternalJournalProbeTransition::SubmitLower {
                                request,
                                suspended,
                            } => suspended
                                .advance(StorageEvent::StorageCompleted(disk.complete(request)?)),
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

#[test]
fn legacy_orphan_recovery_accounts_for_external_block_and_value_inode() -> Result<()> {
    let mut fixture = fixture_with_incompatible_features(0x400)?;
    let file = fixture.b;
    let node = NodeId::File(file);
    let width = u64::from(fixture.epoch.geometry().block_size().bytes());
    let local = XattrName::new(XattrNamespace::User, &[b'l'; 64])?;
    let indirect = XattrName::new(XattrNamespace::User, &[b'r'; 64])?;
    let local_value = [0x42; 1200];
    let indirect_value = [0x71; 4097];
    let released = 3;
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.reserve_file_allocation(
            target,
            FileAllocationSize::from_bytes((1 + released) * width),
        )?;
        let target = pass.node(node)?;
        pass.set_xattr(target, local.clone(), XattrValue::new(&local_value)?)?;
        pass.set_xattr(target, indirect.clone(), XattrValue::new(&indirect_value)?)
    })?;

    // These ordinary long names need a separate block. It holds both the
    // first value's bytes and the second value's private inode reference.
    let pointer = fixture_inode_offset(&fixture.disk, node)?
        .checked_add(104)
        .ok_or(Error::ArithmeticOverflow)?;
    let block = fixture_u32(&fixture.disk.filesystem, pointer)?;
    assert_ne!(block, 0);
    let offset = u64::from(block)
        .checked_mul(width)
        .ok_or(Error::ArithmeticOverflow)?;
    let start = usize::try_from(offset).map_err(|_| Error::ArithmeticOverflow)?;
    let external = fixture
        .disk
        .filesystem
        .get(start..)
        .ok_or(Error::DeviceRange)?;
    assert_eq!(fixture_u32(external, 0)?, 0xea02_0000);
    assert_eq!(fixture_u32(external, 36)?, 0);
    let value_inode = fixture_u32(external, 116)?;
    assert_ne!(value_inode, 0);

    let free = fixture.epoch.geometry().free_cluster_count().as_u64();
    let before = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(before.allocation_size().bytes(), 7 * width);
    track_legacy_chain_head(&mut fixture.disk, node)?;
    let mut saw_external = false;
    let mut wrote = false;
    fixture
        .disk
        .mount_observing(MountAccess::ReadWrite, |_, boundary, _| {
            match boundary {
                MountBoundary::Lower(StorageRequest::Read {
                    scope: StorageReadScope::Required,
                    target: StorageTarget::Filesystem,
                    offset: lower,
                    buffer,
                }) if lower.get() == offset && !wrote => {
                    assert_eq!(u64::try_from(buffer.len()).ok(), Some(width));
                    saw_external = true;
                }
                MountBoundary::Lower(StorageRequest::Write { .. }) => wrote = true,
                _ => {}
            }
            Ok(())
        })?;
    assert!(saw_external);
    fixture.remount()?;
    let after = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(after.size(), before.size());
    assert_eq!(after.allocation_size().bytes(), 4 * width);
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count().as_u64(),
        free + released
    );
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1256)?, 0);
    assert_eq!(fixture_u32(&fixture.disk.filesystem, pointer)?, block);
    let mut payload = [0];
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut payload))?;
    assert_eq!(payload, [b'b']);
    for (name, expected) in [
        (&local, local_value.as_slice()),
        (&indirect, indirect_value.as_slice()),
    ] {
        let actual = fixture.read(|pass| pass.read_xattr(node, name))?;
        assert_eq!(actual.as_ref().map(XattrValue::bytes), Some(expected));
    }
    Ok(())
}

#[test]
fn retained_quota_releases_each_extent_once_across_reclaim_restart() -> Result<()> {
    use ext4_core::{QuotaEdit, QuotaSpaceLimits, QuotaSubject};
    let uid = Ext4Uid::from_u32(2077);
    let subject = QuotaSubject::User(uid);
    let name = Ext4Name::new(b"quota-orphan")?;
    let root = DirectoryNodeId::ROOT;
    for restart in [true, false] {
        let mut fixture = super::allocation::user_quota_fixture(2048)?;
        fixture.mutate(|pass| {
            pass.edit_quota(
                subject,
                QuotaEdit::Space(QuotaSpaceLimits {
                    soft: None,
                    hard: core::num::NonZeroU64::new(16)
                        .map(ext4_core::QuotaBlocks::from_nonzero_kib),
                }),
            )
        })?;
        let free = fixture.epoch.geometry().free_cluster_count();
        fixture.mutate(|pass| {
            let parent = pass.directory(root)?;
            let metadata = NewFileMetadata::new(
                Ext4Owner::new(uid, Ext4Gid::from_u32(1000)),
                Ext4Permissions::new(0o644)?,
            );
            let file = pass.create_file(parent, &name, metadata)?;
            pass.write_file_range(file, FileOffset::ZERO, b"a")
        })?;
        let origin = fixture.read(|pass| pass.open_retained_link_identity(root, &name))?;
        let owner = publish_test_retention(&mut fixture, root, &name, &origin)?;
        fixture.checkpoint()?;
        let usage = |fixture: &mut Fixture| -> Result<(u64, u64)> {
            let record = fixture
                .read(|pass| pass.quota_record(subject))?
                .ok_or(Error::InvalidQuota)?;
            Ok((record.space_used.as_u64(), record.inodes_used.as_u64()))
        };
        assert_eq!(usage(&mut fixture)?, (4096, 1));
        fixture.mutate(|pass| {
            pass.write_retained_file(
                &owner,
                FileOffset::from_bytes(8192),
                b"b",
                ext4_core::RetainedWriteTimes::AUTOMATIC,
            )
        })?;
        assert_eq!(usage(&mut fixture)?, (8192, 1));
        let first = owner
            .into_reclaim(&fixture.coordinator)
            .map_err(|(error, _)| error)?;
        let next = fixture
            .mutate(|pass| pass.reclaim_retained_node(&first))?
            .ok_or(Error::InvalidOrphanTracking)?;
        assert_eq!(usage(&mut fixture)?, (4096, 1));
        assert!(matches!(
            fixture.mutate(|pass| pass.reclaim_retained_node(&first)),
            Err(Error::StaleReadContext)
        ));
        if !restart {
            finish_reclaim(&mut fixture, &next)?;
        }
        fixture.remount()?;
        assert_eq!(usage(&mut fixture)?, (0, 0));
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
        assert_eq!(fixture_u32(&fixture.disk.filesystem, 1256)?, 0);
    }
    Ok(())
}

#[test]
fn retained_writes_cross_block_boundaries_on_external_journals_and_inline_files() -> Result<()> {
    let small = |filesystem: &[u8], journal: &[u8]| {
        Fixture::from_disk(Disk {
            filesystem: filesystem.to_vec(),
            journal: journal.to_vec(),
            storage_effects: 0,
            filesystem_writes: Vec::new(),
            fail_next_flush: false,
        })
    };
    for mut fixture in [
        small(
            include_bytes!(
                "../../../../tools/xtask/fixtures/journal/external-1k-v2-32.filesystem.img"
            ),
            include_bytes!(
                "../../../../tools/xtask/fixtures/journal/external-1k-v2-32.journal.img"
            ),
        )?,
        small(
            include_bytes!(
                "../../../../tools/xtask/fixtures/journal/external-2k-v3-64.filesystem.img"
            ),
            include_bytes!(
                "../../../../tools/xtask/fixtures/journal/external-2k-v3-64.journal.img"
            ),
        )?,
        super::fixture::inline_fixture()?,
    ] {
        let parent = DirectoryNodeId::ROOT;
        let name = Ext4Name::new(b"concurrent-b")?;
        let width = u64::from(fixture.epoch.geometry().block_size().bytes());
        let offset = width.checked_sub(1).ok_or(Error::DeviceRange)?;
        let origin = fixture.read(|pass| pass.open_retained_link_identity(parent, &name))?;
        let owner = publish_test_retention(&mut fixture, parent, &name, &origin)?;
        fixture.checkpoint()?;
        fixture.mutate(|pass| {
            pass.write_retained_file(
                &owner,
                FileOffset::from_bytes(offset),
                b"xyz",
                ext4_core::RetainedWriteTimes::AUTOMATIC,
            )
        })?;
        require_retained_tail(&mut fixture, &owner, offset, *b"xyz")?;
        let batch = owner
            .into_reclaim(&fixture.coordinator)
            .map_err(|(error, _)| error)?;
        finish_reclaim(&mut fixture, &batch)?;
        fixture.remount()?;
        fixture.read(|pass| {
            assert!(matches!(
                pass.lookup_child(parent, &name)?,
                ChildLookup::NotFound
            ));
            Ok(())
        })?;
    }
    Ok(())
}
