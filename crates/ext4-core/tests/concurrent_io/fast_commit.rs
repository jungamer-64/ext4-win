//! Independent delta-log records driven through production mount and storage continuations.
use super::journal::{JOURNAL_SUPER, be32, put};
use super::recovery::{
    fixture_put_tracker_block, fixture_tracker_slots, install_fixture_orphan_tracker,
    prepare_tracker_extent, track_legacy_chain_head, track_truncation_to_zero,
};
use super::*;

#[path = "fast_commit/reuse.rs"]
mod reuse;
#[path = "fast_commit/special.rs"]
mod special;
#[path = "fast_commit/storage.rs"]
mod storage;

/// Encodes one complete TLV with its independently chosen wire opcode and field lengths.
/// # Errors
/// Returns field-width overflow or a record crossing this vector's block.
fn record(block: &mut [u8], at: &mut usize, tag: u16, value: &[u8]) -> Result<()> {
    put(block, *at, &tag.to_le_bytes())?;
    put(
        block,
        at.checked_add(2).ok_or(Error::DeviceRange)?,
        &u16::try_from(value.len())
            .map_err(|_| Error::DeviceRange)?
            .to_le_bytes(),
    )?;
    let start = at.checked_add(4).ok_or(Error::DeviceRange)?;
    put(block, start, value)?;
    *at = start.checked_add(value.len()).ok_or(Error::DeviceRange)?;
    Ok(())
}

/// Selects only the independent JBD2 reserved-area profile, retaining ext4's declared feature masks.
/// The inode root in INODE is deliberately unrelated; ADD owns the replacement mapping.
/// # Errors
/// Returns fixture geometry, checksum, TLV or data-range construction failure.
pub(super) fn inject_range(fixture: &mut Fixture, physical: u32) -> Result<u32> {
    inject_range_records(fixture, physical, false)
}

/// Optionally writes the same ADD twice in one authentic prefix, as a repeated assignment.
/// # Errors
/// Returns a fixture geometry, record encoding, or checksum construction failure.
fn inject_range_records(fixture: &mut Fixture, physical: u32, repeat: bool) -> Result<u32> {
    let inode = NodeId::File(fixture.a).inode().as_u32();
    let offset = fixture_inode_offset(&fixture.disk, NodeId::File(fixture.a))?;
    let end = offset.checked_add(256).ok_or(Error::DeviceRange)?;
    let mut raw = fixture
        .disk
        .filesystem
        .get(offset..end)
        .ok_or(Error::DeviceRange)?
        .to_vec();
    let prior = fixture_u32(&raw, 60)?;
    put(&mut raw, 0, &(0x8000_u16 | 0o660).to_le_bytes())?;
    put(&mut raw, 4, &8_u32.to_le_bytes())?;
    put(&mut raw, 108, &0_u32.to_le_bytes())?;
    raw.get_mut(28..32).ok_or(Error::DeviceRange)?.fill(0xff);
    raw.get_mut(40..100).ok_or(Error::DeviceRange)?.fill(0xa5);
    raw.get_mut(116..118).ok_or(Error::DeviceRange)?.fill(0xff);
    let extra = usize::from(u16::from_le_bytes(
        raw.get(128..130)
            .ok_or(Error::DeviceRange)?
            .try_into()
            .map_err(|_| Error::DeviceRange)?,
    ));
    let prefix = 128_usize.checked_add(extra).ok_or(Error::DeviceRange)?;
    let mut add = [0; 16];
    put(&mut add, 0, &inode.to_le_bytes())?;
    put(&mut add, 8, &1_u16.to_le_bytes())?;
    put(&mut add, 12, &physical.to_le_bytes())?;
    // A deletion spanning sparse logical space must visit mapped extents, not every logical block.
    let mut del = [0; 12];
    put(&mut del, 0, &inode.to_le_bytes())?;
    put(&mut del, 4, &1_u32.to_le_bytes())?;
    put(&mut del, 8, &u32::MAX.to_le_bytes())?;
    let mut image = Vec::new();
    image
        .try_reserve_exact(prefix.checked_add(4).ok_or(Error::DeviceRange)?)
        .map_err(|_| Error::OutOfMemory)?;
    image.extend_from_slice(&inode.to_le_bytes());
    image.extend_from_slice(raw.get(..prefix).ok_or(Error::DeviceRange)?);
    if repeat {
        install_delta(fixture, &[(1, &add), (1, &add), (2, &del), (6, &image)])?;
    } else {
        install_delta(fixture, &[(1, &add), (2, &del), (6, &image)])?;
    }
    Ok(prior)
}

/// Installs a complete reserved-area wire vector without a production journal encoder.
/// # Errors
/// Returns fixture geometry, record width or independent checksum construction failure.
fn install_delta(fixture: &mut Fixture, records: &[(u16, &[u8])]) -> Result<()> {
    let journal = &mut fixture.disk.journal;
    let raw_sb = journal
        .get_mut(JOURNAL_SUPER..JOURNAL_SUPER + 4096)
        .ok_or(Error::DeviceRange)?;
    if be32(raw_sb, 0x1c)? != 0 {
        return Err(Error::JournalCorrupt);
    }
    // A clean journal persists the last committed sequence; its running transaction is the successor.
    let tid = be32(raw_sb, 0x18)?.wrapping_add(1);
    let full_start = be32(raw_sb, 0x14)?;
    let end = be32(raw_sb, 0x10)?;
    let flags = be32(raw_sb, 0x28)? | 0x20;
    put(raw_sb, 0x18, &tid.to_be_bytes())?;
    put(raw_sb, 0x1c, &full_start.to_be_bytes())?;
    put(raw_sb, 0x28, &flags.to_be_bytes())?;
    put(raw_sb, 0x54, &16_u32.to_be_bytes())?;
    put(raw_sb, 0xfc, &[0; 4])?;
    let crc = fixture_crc32c(u32::MAX, raw_sb.get(..1024).ok_or(Error::DeviceRange)?);
    put(raw_sb, 0xfc, &crc.to_be_bytes())?;
    let frontier = usize::try_from(full_start)
        .map_err(|_| Error::DeviceRange)?
        .checked_mul(4096)
        .ok_or(Error::DeviceRange)?;
    journal
        .get_mut(frontier..)
        .and_then(|bytes| bytes.get_mut(..4096))
        .ok_or(Error::DeviceRange)?
        .fill(0);
    let first = usize::try_from(end.checked_sub(15).ok_or(Error::DeviceRange)?)
        .map_err(|_| Error::DeviceRange)?
        .checked_mul(4096)
        .ok_or(Error::DeviceRange)?;
    journal.get_mut(first..).ok_or(Error::DeviceRange)?.fill(0);
    let mut block = [0; 4096];
    let mut at = 0_usize;
    let mut head = [0; 8];
    put(&mut head, 4, &tid.to_le_bytes())?;
    record(&mut block, &mut at, 9, &head)?;
    for (tag, value) in records {
        record(&mut block, &mut at, *tag, value)?;
    }
    put(&mut block, at, &8_u16.to_le_bytes())?;
    let length = 4096_usize
        .checked_sub(at)
        .and_then(|size| size.checked_sub(4))
        .ok_or(Error::DeviceRange)?;
    put(
        &mut block,
        at.checked_add(2).ok_or(Error::DeviceRange)?,
        &u16::try_from(length)
            .map_err(|_| Error::DeviceRange)?
            .to_le_bytes(),
    )?;
    put(
        &mut block,
        at.checked_add(4).ok_or(Error::DeviceRange)?,
        &tid.to_le_bytes(),
    )?;
    let crc_end = at.checked_add(8).ok_or(Error::DeviceRange)?;
    let crc = fixture_crc32c(0, block.get(..crc_end).ok_or(Error::DeviceRange)?);
    put(&mut block, crc_end, &crc.to_le_bytes())?;
    put(journal, first, &block)?;
    Ok(())
}

/// Reads the independently encoded group-zero block bitmap.
/// # Errors
/// Returns malformed bitmap geometry or a truncated byte.
pub(super) fn allocated(disk: &Disk, block: u32) -> Result<bool> {
    let bitmap = usize::try_from(fixture_u32(&disk.filesystem, 4096)?)
        .map_err(|_| Error::DeviceRange)?
        .checked_mul(4096)
        .ok_or(Error::DeviceRange)?;
    let byte = bitmap
        .checked_add(usize::try_from(block / 8).map_err(|_| Error::DeviceRange)?)
        .ok_or(Error::DeviceRange)?;
    Ok(*disk.filesystem.get(byte).ok_or(Error::DeviceRange)? & (1_u8 << (block % 8)) != 0)
}

#[test]
fn repeated_gap_removal_preserves_sparse_neighbors_and_accounting() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let node = NodeId::File(file);
    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.write_file_range(selected, FileOffset::from_bytes(3 * 4096), b"R")
    })?;
    let before = fixture.read(|pass| pass.load_node_metadata(node))?;
    let free = fixture.epoch.geometry().free_cluster_count();
    let mut del = [0; 12];
    put(&mut del, 0, &node.inode().as_u32().to_le_bytes())?;
    put(&mut del, 4, &1_u32.to_le_bytes())?;
    put(&mut del, 8, &2_u32.to_le_bytes())?;
    let image = inode_operand(&fixture.disk, node)?;
    for _ in 0..2 {
        install_delta(&mut fixture, &[(2, &del), (6, &image)])?;
        fixture.remount()?;
        let after = fixture.read(|pass| pass.load_node_metadata(node))?;
        assert_eq!(after.size(), before.size());
        assert_eq!(after.allocation_size(), before.allocation_size());
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
        let mut bytes = vec![0xff; 3 * 4096 + 1];
        let read = fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?;
        assert_eq!(read, ReadBytes::from_usize(bytes.len()));
        assert_eq!(bytes.first(), Some(&b'a'));
        assert!(
            bytes
                .get(4096..3 * 4096)
                .ok_or(Error::DeviceRange)?
                .iter()
                .all(|byte| *byte == 0)
        );
        assert_eq!(bytes.last(), Some(&b'R'));
    }
    Ok(())
}

#[test]
fn overlapping_add_records_keep_the_same_mapping_and_cluster_charge() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let replacement = 1000;
    assert!(!allocated(&fixture.disk, replacement)?);
    put(&mut fixture.disk.filesystem, 1000 * 4096, b"replayed")?;
    let prior = inject_range_records(&mut fixture, replacement, true)?;
    fixture.remount()?;
    let free = fixture.epoch.geometry().free_cluster_count();
    for _ in 0..2 {
        assert!(allocated(&fixture.disk, replacement)?);
        assert!(!allocated(&fixture.disk, prior)?);
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
        let mut bytes = [0; 8];
        let file = fixture.a;
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?,
            ReadBytes::from_usize(8),
        );
        assert_eq!(&bytes, b"replayed");
        inject_range_records(&mut fixture, replacement, true)?;
        fixture.remount()?;
    }
    Ok(())
}

/// The replayed allocation is charged to the descriptor totals, not to stale superblock fields.
#[test]
fn mapping_replay_ignores_stale_superblock_free_totals() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let free = fixture.epoch.geometry().free_cluster_count();
    put(&mut fixture.disk.filesystem, 1036, &[0; 8])?;
    let crc = fixture_crc32c(
        u32::MAX,
        fixture
            .disk
            .filesystem
            .get(1024..2044)
            .ok_or(Error::DeviceRange)?,
    );
    put(&mut fixture.disk.filesystem, 2044, &crc.to_le_bytes())?;
    let inode = NodeId::File(fixture.a).inode().as_u32();
    // A second block for the file, keeping its first one.
    let mut add = [0; 16];
    put(&mut add, 0, &inode.to_le_bytes())?;
    put(&mut add, 4, &1_u32.to_le_bytes())?;
    put(&mut add, 8, &1_u16.to_le_bytes())?;
    put(&mut add, 12, &1000_u32.to_le_bytes())?;
    let image = inode_operand(&fixture.disk, NodeId::File(fixture.a))?;
    install_delta(&mut fixture, &[(1, &add), (6, &image)])?;
    fixture.remount()?;
    assert!(allocated(&fixture.disk, 1000)?);
    assert_eq!(
        fixture
            .epoch
            .geometry()
            .free_cluster_count()
            .as_u64()
            .checked_add(1),
        Some(free.as_u64())
    );
    Ok(())
}

#[test]
fn read_only_mapping_replay_has_zero_backing_effects() -> Result<()> {
    let mut fixture = Fixture::new()?;
    assert!(!allocated(&fixture.disk, 1000)?);
    put(&mut fixture.disk.filesystem, 1000 * 4096, b"replayed")?;
    inject_range(&mut fixture, 1000)?;
    let filesystem = fixture.disk.filesystem.clone();
    let journal = fixture.disk.journal.clone();
    fixture.disk.storage_effects = 0;
    let (profile, epoch, coordinator, _lease) = fixture
        .disk
        .mount(MountAccess::ReadOnly {
            recovery: ext4_core::ReadOnlyRecovery::Memory {
                limit: RecoveryMemoryLimit::DEFAULT,
            },
        })?
        .into_parts();
    fixture.cache = MetadataCache::try_new(&epoch)?;
    fixture.profile = profile;
    fixture.epoch = epoch;
    fixture.coordinator = coordinator;
    let file = fixture.a;
    let mut bytes = [0; 8];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?,
        ReadBytes::from_usize(8)
    );
    assert_eq!(&bytes, b"replayed");
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_file(file)?.security().permissions().as_u16()))?,
        0o660
    );
    assert_eq!(fixture.disk.storage_effects, 0);
    assert_eq!(fixture.disk.filesystem, filesystem);
    assert_eq!(fixture.disk.journal, journal);
    Ok(())
}

#[test]
fn standard_ro_replays_mapping_and_noload_preserves_home_view() -> Result<()> {
    for recovery in [
        ext4_core::ReadOnlyRecovery::Replay,
        ext4_core::ReadOnlyRecovery::NoLoad,
    ] {
        let mut fixture = Fixture::new()?;
        let features = fixture_u32(&fixture.disk.filesystem, 1116)? | 0x0400;
        put(&mut fixture.disk.filesystem, 1116, &features.to_le_bytes())?;
        let checksum = fixture_crc32c(
            u32::MAX,
            fixture
                .disk
                .filesystem
                .get(1024..2044)
                .ok_or(Error::DeviceRange)?,
        );
        put(&mut fixture.disk.filesystem, 2044, &checksum.to_le_bytes())?;
        put(&mut fixture.disk.filesystem, 1000 * 4096, b"replayed")?;
        inject_range(&mut fixture, 1000)?;
        let physical = fixture.disk.filesystem.clone();
        fixture.disk.storage_effects = 0;
        let (profile, epoch, coordinator, _) = fixture
            .disk
            .mount(MountAccess::ReadOnly { recovery })?
            .into_parts();
        fixture.cache = MetadataCache::try_new(&epoch)?;
        fixture.profile = profile;
        fixture.epoch = epoch;
        fixture.coordinator = coordinator;
        let mut bytes = [0; 8];
        let file = fixture.a;
        let read = fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?;
        if recovery == ext4_core::ReadOnlyRecovery::Replay {
            assert_eq!(read, ReadBytes::from_usize(8));
            assert_eq!(&bytes, b"replayed");
            assert!(allocated(&fixture.disk, 1000)?);
            assert!(fixture.disk.storage_effects > 0);
        } else {
            assert_eq!(read, ReadBytes::from_usize(1));
            assert_eq!(bytes.first(), Some(&b'a'));
            assert_eq!(fixture.disk.filesystem, physical);
            assert_eq!(fixture.disk.storage_effects, 0);
        }
    }
    Ok(())
}

#[test]
fn interrupted_mapping_checkpoint_replays_the_complete_replacement() -> Result<()> {
    let mut fixture = Fixture::new()?;
    assert!(!allocated(&fixture.disk, 1000)?);
    put(&mut fixture.disk.filesystem, 1000 * 4096, b"replayed")?;
    let prior = inject_range(&mut fixture, 1000)?;
    let mut homes = 0_usize;
    let failed = fixture
        .disk
        .mount_observing(MountAccess::ReadWrite, |_disk, boundary, _time| {
            if matches!(
                boundary,
                MountBoundary::Lower(StorageRequest::Write {
                    target: StorageTarget::Filesystem,
                    ..
                })
            ) {
                homes = homes.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                if homes == 2 {
                    return Err(Error::DeviceIo);
                }
            }
            Ok(())
        });
    assert!(matches!(failed, Err(Error::DeviceIo)));
    assert_eq!(homes, 2);
    fixture.remount()?;
    let file = fixture.a;
    let mut bytes = [0; 8];
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?;
    assert_eq!(&bytes, b"replayed");
    assert!(allocated(&fixture.disk, 1000)?);
    assert!(!allocated(&fixture.disk, prior)?);
    let free = fixture_u32(&fixture.disk.filesystem, 1036)?;
    inject_range(&mut fixture, 1000)?;
    fixture.remount()?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1036)?, free);
    assert!(allocated(&fixture.disk, 1000)?);
    Ok(())
}

#[test]
fn conflicting_mapping_is_rejected_before_any_recovery_write() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let other = fixture_inode_offset(&fixture.disk, NodeId::File(fixture.b))?;
    let physical = fixture_u32(
        &fixture.disk.filesystem,
        other.checked_add(60).ok_or(Error::DeviceRange)?,
    )?;
    inject_range(&mut fixture, physical)?;
    fixture.disk.storage_effects = 0;
    assert!(matches!(
        fixture.disk.mount(MountAccess::ReadWrite),
        Err(Error::ClusterReferenceConflict)
    ));
    assert_eq!(fixture.disk.storage_effects, 0);
    Ok(())
}

/// Records an existing inode's final count and a name transition as independent TLV postconditions.
/// # Errors
/// Returns inode geometry, metadata width, record bounds or checksum construction failure.
fn inject_binding(
    fixture: &mut Fixture,
    parent: DirectoryNodeId,
    target: FileNodeId,
    from: &[u8],
    to: &[u8],
) -> Result<()> {
    let inode = NodeId::File(target).inode().as_u32();
    let offset = fixture_inode_offset(&fixture.disk, NodeId::File(target))?;
    let raw = fixture
        .disk
        .filesystem
        .get(offset..offset.checked_add(256).ok_or(Error::DeviceRange)?)
        .ok_or(Error::DeviceRange)?;
    let prefix = 128_usize
        .checked_add(usize::from(u16::from_le_bytes(
            raw.get(128..130)
                .ok_or(Error::DeviceRange)?
                .try_into()
                .map_err(|_| Error::DeviceRange)?,
        )))
        .ok_or(Error::DeviceRange)?;
    let mut image = inode.to_le_bytes().to_vec();
    image.extend_from_slice(raw.get(..prefix).ok_or(Error::DeviceRange)?);
    let binding = |name: &[u8]| -> Vec<u8> {
        let mut value = NodeId::Directory(parent)
            .inode()
            .as_u32()
            .to_le_bytes()
            .to_vec();
        value.extend_from_slice(&inode.to_le_bytes());
        value.extend_from_slice(name);
        value
    };
    let link = binding(to);
    let unlink = binding(from);
    install_delta(fixture, &[(4, &link), (5, &unlink), (6, &image)])
}

#[test]
fn namespace_postconditions_preserve_final_counts_in_linear_and_indexed_directories() -> Result<()>
{
    for indexed in [false, true] {
        let mut fixture = Fixture::new()?;
        if indexed {
            fixture.mutate(|pass| {
                let root = pass.directory(DirectoryNodeId::ROOT)?;
                for index in 0_u8..24 {
                    let mut name = [b'x'; 240];
                    *name.get_mut(0).ok_or(Error::InvalidName)? =
                        b'a'.checked_add(index).ok_or(Error::InvalidName)?;
                    pass.create_file(
                        root,
                        &Ext4Name::new(&name)?,
                        NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
                    )?;
                }
                Ok(())
            })?;
            let root =
                fixture_inode_offset(&fixture.disk, NodeId::Directory(DirectoryNodeId::ROOT))?;
            assert_ne!(
                fixture_u32(
                    &fixture.disk.filesystem,
                    root.checked_add(32).ok_or(Error::DeviceRange)?
                )? & 0x1000,
                0
            );
        }
        let file = fixture.a;
        for _ in 0..2 {
            inject_binding(
                &mut fixture,
                DirectoryNodeId::ROOT,
                file,
                b"concurrent-a",
                b"delta-renamed",
            )?;
            fixture.remount()?;
            assert!(matches!(
                fixture.read(|pass| pass
                    .lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"concurrent-a")?))?,
                ChildLookup::NotFound
            ));
            assert!(
                matches!(fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"delta-renamed")?))?, ChildLookup::Found(child) if *child.node() == NodeId::File(file))
            );
            let offset = fixture_inode_offset(&fixture.disk, NodeId::File(file))?
                .checked_add(26)
                .ok_or(Error::DeviceRange)?;
            let end = offset.checked_add(2).ok_or(Error::DeviceRange)?;
            let links = u16::from_le_bytes(
                fixture
                    .disk
                    .filesystem
                    .get(offset..end)
                    .ok_or(Error::DeviceRange)?
                    .try_into()
                    .map_err(|_| Error::DeviceRange)?,
            );
            assert_eq!(links, 1);
        }
    }
    Ok(())
}

#[test]
fn namespace_postconditions_use_the_admitted_parent_comparison() -> Result<()> {
    let mut fixture = casefold_fixture(0, 1)?;
    let (parent, file) = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let directory = pass.create_directory(
            root,
            &Ext4Name::new(b"delta-folded")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        pass.set_directory_casefold(directory, DirectoryCasefold::Enabled)?;
        let file = pass.create_file(
            directory,
            &Ext4Name::new(b"original")?,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )?;
        Ok((directory.id(), file.id()))
    })?;
    inject_binding(&mut fixture, parent, file, b"original", "Straße".as_bytes())?;
    fixture.remount()?;
    assert!(
        matches!(fixture.read(|pass| pass.lookup_child(parent, &Ext4Name::new(b"STRASSE")?))?, ChildLookup::Found(child) if child.name().bytes() == "Straße".as_bytes() && *child.node() == NodeId::File(file))
    );

    // Grow this same directory into an index. A live rename selects a folded
    // alias and then the exact stored entry. Replay uses its own logged names.
    fixture.mutate(|pass| {
        let directory = pass.directory(parent)?;
        for index in 0..16 {
            let name = format!("f-{index:02}-{}", "x".repeat(248));
            pass.create_file(
                directory,
                &Ext4Name::new(name.as_bytes())?,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?;
        }
        Ok(())
    })?;
    let flags = fixture_inode_offset(&fixture.disk, NodeId::Directory(parent))?
        .checked_add(32)
        .ok_or(Error::DeviceRange)?;
    assert_ne!(fixture_u32(&fixture.disk.filesystem, flags)? & 0x1000, 0);
    fixture.mutate(|pass| {
        let directory = pass.directory(parent)?;
        pass.rename_child(
            directory,
            &Ext4Name::new(b"STRASSE")?,
            directory,
            &Ext4Name::new(b"MiXeD")?,
            NamespaceDestination::Vacant,
        )
    })?;
    let alias = Ext4Name::new(b"mixed")?;
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(parent, &alias))?,
        ChildLookup::Found(child) if child.name().bytes() == b"MiXeD" && *child.node() == NodeId::File(file)
    ));
    let folded = Ext4Name::new("éCHO".as_bytes())?;
    for _ in 0..2 {
        inject_binding(&mut fixture, parent, file, b"MiXeD", "Écho".as_bytes())?;
        fixture.remount()?;
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(parent, &alias))?,
            ChildLookup::NotFound
        ));
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(parent, &folded))?,
            ChildLookup::Found(child) if child.name().bytes() == "Écho".as_bytes() && *child.node() == NodeId::File(file)
        ));
    }
    Ok(())
}

#[test]
fn conditional_unlink_preserves_a_different_inode_at_the_same_name() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    let b = fixture.b;
    inject_binding(
        &mut fixture,
        DirectoryNodeId::ROOT,
        b,
        b"concurrent-a",
        b"concurrent-b",
    )?;
    fixture.remount()?;
    for (name, target) in [
        (b"concurrent-a".as_slice(), a),
        (b"concurrent-b".as_slice(), b),
    ] {
        assert!(
            matches!(fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(name)?))?, ChildLookup::Found(child) if *child.node() == NodeId::File(target))
        );
    }
    Ok(())
}

/// Builds a fresh file's recorded identity without copying a production allocation algorithm.
/// # Errors
/// Returns malformed fixture metadata, record layout or independent checksum construction failure.
fn inject_creation(fixture: &mut Fixture, inode: u32) -> Result<()> {
    let offset = fixture_inode_offset(&fixture.disk, NodeId::File(fixture.a))?;
    let mut raw = fixture
        .disk
        .filesystem
        .get(offset..offset.checked_add(256).ok_or(Error::DeviceRange)?)
        .ok_or(Error::DeviceRange)?
        .to_vec();
    put(&mut raw, 0, &(0x8000_u16 | 0o640).to_le_bytes())?;
    put(&mut raw, 4, &8_u32.to_le_bytes())?;
    put(&mut raw, 100, &0x1234_abcd_u32.to_le_bytes())?;
    put(&mut raw, 108, &0_u32.to_le_bytes())?;
    raw.get_mut(40..100).ok_or(Error::DeviceRange)?.fill(0xa5);
    let prefix = 128_usize
        .checked_add(usize::from(u16::from_le_bytes(
            raw.get(128..130)
                .ok_or(Error::DeviceRange)?
                .try_into()
                .map_err(|_| Error::DeviceRange)?,
        )))
        .ok_or(Error::DeviceRange)?;
    let mut image = inode.to_le_bytes().to_vec();
    image.extend_from_slice(raw.get(..prefix).ok_or(Error::DeviceRange)?);
    let mut binding = 2_u32.to_le_bytes().to_vec();
    binding.extend_from_slice(&inode.to_le_bytes());
    binding.extend_from_slice(b"delta-created");
    let mut add = [0; 16];
    put(&mut add, 0, &inode.to_le_bytes())?;
    put(&mut add, 8, &1_u16.to_le_bytes())?;
    put(&mut add, 12, &1000_u32.to_le_bytes())?;
    install_delta(fixture, &[(3, &binding), (1, &add), (6, &image)])
}

#[test]
fn new_file_creation_claims_the_logged_inode_once() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
    assert!(!allocated(&fixture.disk, 1000)?);
    put(&mut fixture.disk.filesystem, 1000 * 4096, b"replayed")?;
    for _ in 0..2 {
        inject_creation(&mut fixture, 64)?;
        fixture.remount()?;
        let ChildLookup::Found(child) = fixture.read(|pass| {
            pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"delta-created")?)
        })?
        else {
            return Err(Error::DirectoryEntryNotFound);
        };
        assert_eq!(child.node().inode().as_u32(), 64);
        let NodeId::File(file) = *child.node() else {
            return Err(Error::WrongInodeKind);
        };
        let mut bytes = [0; 8];
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?;
        assert_eq!(&bytes, b"replayed");
        assert_eq!(
            fixture.read(|pass| Ok(pass.load_file(file)?.security().permissions().as_u16()))?,
            0o640
        );
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1040)?,
            free_inodes.checked_sub(1).ok_or(Error::InvalidSuperblock)?
        );
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1036)?,
            free_blocks.checked_sub(1).ok_or(Error::InvalidSuperblock)?
        );
        let offset = fixture_inode_offset(&fixture.disk, NodeId::File(file))?;
        assert_eq!(
            fixture_u32(
                &fixture.disk.filesystem,
                offset.checked_add(100).ok_or(Error::DeviceRange)?
            )?,
            0x1234_abcd
        );
    }
    Ok(())
}

#[test]
fn creation_rejects_root_and_unretired_occupied_generations() -> Result<()> {
    for root in [true, false] {
        let mut fixture = Fixture::new()?;
        let id = if root {
            2
        } else {
            NodeId::File(fixture.a).inode().as_u32()
        };
        inject_creation(&mut fixture, id)?;
        fixture.disk.storage_effects = 0;
        let expected = if root {
            Error::CannotRemoveRoot
        } else {
            Error::UnsupportedJournal
        };
        assert_eq!(
            fixture.disk.mount(MountAccess::ReadWrite).map(|_| ()),
            Err(expected)
        );
        assert_eq!(fixture.disk.storage_effects, 0);
    }
    Ok(())
}

/// An allocator may hand out an inode number again before the next full commit.
#[test]
fn a_reused_inode_number_replaces_the_object_its_removal_retired() -> Result<()> {
    for keeps_block in [false, true] {
        let mut fixture = Fixture::new()?;
        let node = NodeId::File(fixture.a);
        let id = node.inode().as_u32();
        let prior = fixture_u32(
            &fixture.disk.filesystem,
            fixture_inode_offset(&fixture.disk, node)?
                .checked_add(60)
                .ok_or(Error::DeviceRange)?,
        )?;
        let block = if keeps_block { prior } else { 1000 };
        let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
        let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
        let start = usize::try_from(block)
            .map_err(|_| Error::DeviceRange)?
            .checked_mul(4096)
            .ok_or(Error::DeviceRange)?;
        put(&mut fixture.disk.filesystem, start, b"replayed")?;
        let mapping = |logical: u32, physical: u32| -> Result<[u8; 16]> {
            let mut add = [0; 16];
            put(&mut add, 0, &id.to_le_bytes())?;
            put(&mut add, 4, &logical.to_le_bytes())?;
            put(&mut add, 8, &1_u16.to_le_bytes())?;
            put(&mut add, 12, &physical.to_le_bytes())?;
            Ok(add)
        };
        // The retired file grew before its removal; the new file must not inherit that block.
        let grown = inode_operand(&fixture.disk, node)?;
        let stale = mapping(1, 1001)?;
        let unlink = namespace_operand(DirectoryNodeId::ROOT, node, b"concurrent-a");
        let image = birth_inode(&fixture, id, BirthKind::File, 1)?;
        let fresh = mapping(0, block)?;
        let create = birth_binding(2, id, b"reborn");
        for _ in 0..2 {
            install_delta(
                &mut fixture,
                &[
                    (1, &stale),
                    (6, &grown),
                    (5, &unlink),
                    (6, &image),
                    (1, &fresh),
                    (3, &create),
                ],
            )?;
            fixture.remount()?;
            let mut lookup = |name: &[u8]| {
                fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(name)?))
            };
            assert!(matches!(lookup(b"concurrent-a")?, ChildLookup::NotFound));
            let ChildLookup::Found(child) = lookup(b"reborn")? else {
                return Err(Error::DirectoryEntryNotFound);
            };
            assert_eq!(child.node().inode().as_u32(), id);
            let NodeId::File(file) = *child.node() else {
                return Err(Error::WrongInodeKind);
            };
            let mut bytes = [0; 8];
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?;
            assert_eq!(&bytes, b"replayed");
            let metadata = fixture.read(|pass| pass.load_node_metadata(NodeId::File(file)))?;
            assert_eq!(metadata.allocation_size().bytes(), 4096);
            assert_eq!(allocated(&fixture.disk, prior)?, keeps_block);
            assert_eq!(allocated(&fixture.disk, 1000)?, !keeps_block);
            assert!(!allocated(&fixture.disk, 1001)?);
            assert_eq!(fixture_u32(&fixture.disk.filesystem, 1040)?, free_inodes);
            assert_eq!(fixture_u32(&fixture.disk.filesystem, 1036)?, free_blocks);
        }
    }
    Ok(())
}

/// The replaced directory's children disappear with it, including one the log itself created.
#[test]
fn a_reused_directory_number_starts_with_only_its_own_children() -> Result<()> {
    for reborn in [BirthKind::Directory, BirthKind::File] {
        for complete in [true, false] {
            let mut fixture = Fixture::new()?;
            let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
            let root_links = fixture
                .read(|pass| pass.load_node_metadata(NodeId::Directory(DirectoryNodeId::ROOT)))?
                .links_count();
            let (outer, inner) = fixture.mutate(|pass| {
                let root = pass.directory(DirectoryNodeId::ROOT)?;
                let outer = pass.create_directory(
                    root,
                    &Ext4Name::new(b"outer")?,
                    NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
                )?;
                let inner = pass.create_file(
                    outer,
                    &Ext4Name::new(b"inner")?,
                    NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
                )?;
                Ok((outer.id(), inner.id()))
            })?;
            let directory = NodeId::Directory(outer).inode().as_u32();
            let child = NodeId::File(inner).inode().as_u32();
            let transient = 64_u32;
            let transient_image = birth_inode(&fixture, transient, BirthKind::Symlink, 1)?;
            let transient_name = birth_binding(directory, transient, b"transient");
            let unlink_inner = birth_binding(directory, child, b"inner");
            let unlink_outer = birth_binding(2, directory, b"outer");
            let links = if reborn == BirthKind::Directory { 2 } else { 1 };
            let mut image = birth_inode(&fixture, directory, reborn, links)?;
            if reborn == BirthKind::File {
                put(&mut image, 8, &0_u32.to_le_bytes())?;
            }
            let create = birth_binding(2, directory, b"outer");
            let link_image = birth_inode(&fixture, child, BirthKind::Symlink, 1)?;
            let link_parent = if reborn == BirthKind::Directory {
                directory
            } else {
                2
            };
            let link = birth_binding(link_parent, child, b"inner");
            let mut records: Vec<(u16, &[u8])> = vec![
                (6, &transient_image),
                (3, &transient_name),
                (5, &transient_name),
            ];
            if complete {
                records.push((5, &unlink_inner));
            }
            records.extend_from_slice(&[(5, &unlink_outer), (6, &image), (3, &create)]);
            if !complete {
                install_delta(&mut fixture, &records)?;
                fixture.disk.storage_effects = 0;
                assert_eq!(
                    fixture.disk.mount(MountAccess::ReadWrite).map(|_| ()),
                    Err(Error::DirectoryNotEmpty)
                );
                assert_eq!(fixture.disk.storage_effects, 0);
                continue;
            }
            records.extend_from_slice(&[(6, &link_image), (3, &link)]);
            for _ in 0..2 {
                install_delta(&mut fixture, &records)?;
                fixture.remount()?;
                let mut lookup = |parent, name: &[u8]| {
                    fixture.read(|pass| pass.lookup_child(parent, &Ext4Name::new(name)?))
                };
                let ChildLookup::Found(found) = lookup(DirectoryNodeId::ROOT, b"outer")? else {
                    return Err(Error::DirectoryEntryNotFound);
                };
                assert_eq!(found.node().inode().as_u32(), directory);
                let holder = if let NodeId::Directory(parent) = *found.node() {
                    assert_eq!(reborn, BirthKind::Directory);
                    assert!(matches!(
                        lookup(parent, b"transient")?,
                        ChildLookup::NotFound
                    ));
                    parent
                } else {
                    assert_eq!(reborn, BirthKind::File);
                    DirectoryNodeId::ROOT
                };
                let ChildLookup::Found(alias) = lookup(holder, b"inner")? else {
                    return Err(Error::DirectoryEntryNotFound);
                };
                assert!(matches!(alias.node(), NodeId::Symlink(_)));
                assert_eq!(alias.node().inode().as_u32(), child);
                assert!(!inode_allocated(&fixture.disk, transient)?);
                assert_eq!(
                    fixture_u32(&fixture.disk.filesystem, 1040)?,
                    free_inodes.checked_sub(2).ok_or(Error::InvalidSuperblock)?
                );
                let links = fixture
                    .read(|pass| pass.load_node_metadata(NodeId::Directory(DirectoryNodeId::ROOT)))?
                    .links_count();
                assert_eq!(links == root_links, reborn == BirthKind::File);
            }
        }
    }
    Ok(())
}

/// The two persistent encodings that keep unlinked inodes allocated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OrphanTracker {
    /// Links through the deletion-time field, starting in the superblock.
    Chain,
    /// Slots of a private file.
    File,
}

/// Objects that were unlinked but still open at the last full commit, with the accounting that
/// remains once they are all gone.
struct OpenOrphans {
    /// Regular file owning one payload block and one attribute block; last in the chain.
    file: u32,
    /// Emptied directory owning one block.
    directory: u32,
    /// Named pipe without storage; first in the chain.
    pipe: u32,
    /// Free inode total without the three objects.
    free_inodes: u32,
    /// Free block total without the three objects.
    free_blocks: u32,
    /// Directory total of the first group without the three objects.
    directories: u16,
    /// Physical tracker blocks, when a file tracks the objects.
    slots: Option<[usize; 2]>,
}

/// Reads the used-directory field of the first group descriptor.
/// # Errors
/// Returns a truncated descriptor table.
fn first_group_directories(disk: &Disk) -> Result<u16> {
    let field = disk
        .filesystem
        .get(4112..)
        .and_then(<[u8]>::first_chunk::<2>)
        .ok_or(Error::DeviceRange)?;
    Ok(u16::from_le_bytes(*field))
}

/// Edits raw inode fields and seals the record.
/// # Errors
/// Returns malformed coordinates or checksum update failures.
fn edit_inode(
    disk: &mut Disk,
    inode: u32,
    flags: Option<u32>,
    fields: &[(usize, &[u8])],
) -> Result<()> {
    let at = usize::try_from(inode.checked_sub(1).ok_or(Error::InvalidInode)?)
        .ok()
        .and_then(|index| index.checked_mul(256))
        .and_then(|offset| offset.checked_add(35 * 4096))
        .ok_or(Error::DeviceRange)?;
    let record = disk.filesystem.get_mut(at..).ok_or(Error::DeviceRange)?;
    for (offset, value) in fields {
        put(record, *offset, value)?;
    }
    let flags = flags.map_or_else(|| fixture_u32(record, 32), Ok)?;
    disk.encode_inode_number(inode, flags, None)
}

/// Leaves a file, a directory and a pipe unlinked and tracked, as a crash with open handles does.
/// # Errors
/// Returns fixture mutation, geometry or checksum failures.
fn open_orphans(fixture: &mut Fixture, tracker: OrphanTracker) -> Result<OpenOrphans> {
    if tracker == OrphanTracker::File {
        prepare_tracker_extent(fixture)?;
    }
    let root = NodeId::Directory(DirectoryNodeId::ROOT);
    let names = fixture
        .read(|pass| pass.node_data_allocation(root, FileOffset::ZERO))?
        .and_then(|run| run.physical())
        .ok_or(Error::InvalidExtentTree)?;
    let names = usize::try_from(names.get()).map_err(|_| Error::DeviceRange)?;
    let regions = [
        (names, 4096),
        (fixture_inode_offset(&fixture.disk, root)?, 256),
    ];
    let mut saved = Vec::new();
    for (start, length) in regions {
        let bytes = fixture
            .disk
            .filesystem
            .get(start..)
            .and_then(|bytes| bytes.get(..length))
            .ok_or(Error::DeviceRange)?;
        saved.push((start, bytes.to_vec()));
    }
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
    let directories = first_group_directories(&fixture.disk)?;
    let [file, directory, pipe] = fixture
        .mutate(|pass| {
            let parent = pass.directory(DirectoryNodeId::ROOT)?;
            let metadata = || {
                Ok::<_, Error>(NewFileMetadata::new(
                    namespace_owner(),
                    Ext4Permissions::new(0o644)?,
                ))
            };
            let file = pass.create_file(parent, &Ext4Name::new(b"open-file")?, metadata()?)?;
            pass.write_file_range(file, FileOffset::ZERO, b"stale")?;
            let node = pass.node(NodeId::File(file.id()))?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::User, b"label")?,
                XattrValue::new(&[0x42; 1200])?,
            )?;
            let directory = pass.create_directory(
                parent,
                &Ext4Name::new(b"open-directory")?,
                NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
            )?;
            let pipe = pass.create_file(parent, &Ext4Name::new(b"open-pipe")?, metadata()?)?;
            Ok([
                NodeId::File(file.id()),
                NodeId::Directory(directory.id()),
                NodeId::File(pipe.id()),
            ])
        })?
        .map(|node| node.inode().as_u32());
    let disk = &mut fixture.disk;
    for (start, bytes) in saved {
        put(&mut disk.filesystem, start, &bytes)?;
    }
    let next = |inode: u32| match tracker {
        OrphanTracker::Chain => inode.to_le_bytes(),
        OrphanTracker::File => [0; 4],
    };
    edit_inode(disk, file, None, &[(26, &[0; 2]), (20, &[0; 4])])?;
    edit_inode(
        disk,
        directory,
        None,
        &[(26, &[0; 2]), (4, &[0; 4]), (20, &next(file))],
    )?;
    edit_inode(
        disk,
        pipe,
        Some(0),
        &[
            (0, &0x11a4_u16.to_le_bytes()),
            (26, &[0; 2]),
            (40, &[0; 60]),
            (20, &next(directory)),
        ],
    )?;
    let slots = match tracker {
        OrphanTracker::Chain => {
            put(&mut disk.filesystem, 1256, &pipe.to_le_bytes())?;
            disk.enable_ro_compatible_feature(0)?;
            None
        }
        OrphanTracker::File => {
            let (offsets, seed) = install_fixture_orphan_tracker(disk, fixture.a)?;
            let [first, second] = offsets;
            for (offset, slots) in [(first, [file, 0, directory]), (second, [0, pipe, 0])] {
                fixture_put_tracker_block(
                    disk,
                    offset,
                    fixture_tracker_slots(offset, seed, &slots)?,
                )?;
            }
            disk.enable_ro_compatible_feature(0x0001_0000)?;
            Some(offsets)
        }
    };
    Ok(OpenOrphans {
        file,
        directory,
        pipe,
        free_inodes,
        free_blocks,
        directories,
        slots,
    })
}

impl OpenOrphans {
    /// Neither encoding still names an inode.
    /// # Errors
    /// Returns truncated tracker storage.
    fn assert_untracked(&self, disk: &Disk) -> Result<()> {
        assert_eq!(fixture_u32(&disk.filesystem, 1256)?, 0);
        for offset in self.slots.into_iter().flatten() {
            let entries = disk
                .filesystem
                .get(offset..)
                .and_then(|bytes| bytes.get(..4088))
                .ok_or(Error::DeviceRange)?;
            assert!(entries.iter().all(|byte| *byte == 0));
        }
        Ok(())
    }
}

/// Closing the last handle of an unlinked inode frees its number without a log record, so the next
/// creation can carry that number while the last full commit still tracks the old object.
#[test]
fn a_creation_takes_over_the_number_of_a_closed_orphan() -> Result<()> {
    for tracker in [OrphanTracker::Chain, OrphanTracker::File] {
        for (file, directory, pipe) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
            (false, true, true),
            (true, true, true),
        ] {
            // The number can also have served a short-lived object whose removal alone was logged.
            for transient in [false, true] {
                let mut fixture = Fixture::new()?;
                let orphans = open_orphans(&mut fixture, tracker)?;
                assert!(!allocated(&fixture.disk, 1000)?);
                put(&mut fixture.disk.filesystem, 1000 * 4096, b"replayed")?;
                let mut records: Vec<(u16, Vec<u8>)> = Vec::new();
                for (reused, id, kind, name) in [
                    (file, orphans.file, BirthKind::File, b"new-file".as_slice()),
                    (
                        directory,
                        orphans.directory,
                        BirthKind::Symlink,
                        b"new-link",
                    ),
                    (pipe, orphans.pipe, BirthKind::Directory, b"new-directory"),
                ] {
                    if !reused {
                        continue;
                    }
                    if transient {
                        records.push((5, birth_binding(2, id, b"transient")));
                    }
                    let links = if kind == BirthKind::Directory { 2 } else { 1 };
                    records.push((6, birth_inode(&fixture, id, kind, links)?));
                    if kind == BirthKind::File {
                        let mut add = [0; 16];
                        put(&mut add, 0, &id.to_le_bytes())?;
                        put(&mut add, 8, &1_u16.to_le_bytes())?;
                        put(&mut add, 12, &1000_u32.to_le_bytes())?;
                        records.push((1, add.to_vec()));
                    }
                    records.push((3, birth_binding(2, id, name)));
                }
                let borrowed: Vec<_> = records
                    .iter()
                    .map(|(tag, value)| (*tag, value.as_slice()))
                    .collect();
                install_delta(&mut fixture, &borrowed)?;
                fixture.remount()?;

                let case = (tracker, file, directory, pipe, transient);
                orphans.assert_untracked(&fixture.disk)?;
                for (reused, id, name) in [
                    (file, orphans.file, b"new-file".as_slice()),
                    (directory, orphans.directory, b"new-link"),
                    (pipe, orphans.pipe, b"new-directory"),
                ] {
                    assert_eq!(inode_allocated(&fixture.disk, id)?, reused, "{case:?}");
                    let lookup = fixture.read(|pass| {
                        pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(name)?)
                    })?;
                    match lookup {
                        ChildLookup::Found(child) => {
                            assert!(reused, "{case:?}");
                            assert_eq!(child.node().inode().as_u32(), id);
                            if let NodeId::File(node) = *child.node() {
                                let mut bytes = [0; 8];
                                fixture.read(|pass| {
                                    pass.read_file(node, FileOffset::ZERO, &mut bytes)
                                })?;
                                assert_eq!(&bytes, b"replayed");
                            }
                        }
                        ChildLookup::NotFound => assert!(!reused, "{case:?}"),
                        ChildLookup::Special(_) => return Err(Error::WrongInodeKind),
                    }
                }
                let inodes = [file, directory, pipe].map(u32::from).iter().sum::<u32>();
                let blocks = u32::from(file).saturating_add(u32::from(pipe));
                assert_eq!(
                    fixture_u32(&fixture.disk.filesystem, 1040)?.checked_add(inodes),
                    Some(orphans.free_inodes),
                    "{case:?}"
                );
                assert_eq!(
                    fixture_u32(&fixture.disk.filesystem, 1036)?.checked_add(blocks),
                    Some(orphans.free_blocks),
                    "{case:?}"
                );
                assert_eq!(
                    first_group_directories(&fixture.disk)?,
                    orphans.directories.saturating_add(u16::from(pipe)),
                    "{case:?}"
                );
                fixture.remount()?;
            }
        }
    }
    Ok(())
}

/// A number can be reused and freed again before anything but the removal reaches the log.
#[test]
fn removals_of_unlogged_objects_leave_closed_orphans_to_reclamation() -> Result<()> {
    for tracker in [OrphanTracker::Chain, OrphanTracker::File] {
        let mut fixture = Fixture::new()?;
        let orphans = open_orphans(&mut fixture, tracker)?;
        let inner = birth_binding(orphans.directory, orphans.file, b"inner");
        let outer = birth_binding(2, orphans.directory, b"outer");
        let pipe = birth_binding(2, orphans.pipe, b"concurrent-b");
        install_delta(&mut fixture, &[(5, &inner), (5, &outer), (5, &pipe)])?;
        fixture.remount()?;
        orphans.assert_untracked(&fixture.disk)?;
        for id in [orphans.file, orphans.directory, orphans.pipe] {
            assert!(!inode_allocated(&fixture.disk, id)?);
        }
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1040)?,
            orphans.free_inodes
        );
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1036)?,
            orphans.free_blocks
        );
        assert_eq!(first_group_directories(&fixture.disk)?, orphans.directories);
        // The surviving file keeps the name that a removal of another inode mentioned.
        let mut bytes = [0; 1];
        let retained = fixture.b;
        fixture.read(|pass| pass.read_file(retained, FileOffset::ZERO, &mut bytes))?;
        assert_eq!(&bytes, b"b");
    }
    Ok(())
}

/// Builds the image that a later commit logs for an inode that is unlinked on disk.
/// # Errors
/// Returns malformed coordinates or field bounds.
fn later_image(disk: &Disk, inode: u32, links: u16, size: u32) -> Result<Vec<u8>> {
    let at = usize::try_from(inode.checked_sub(1).ok_or(Error::InvalidInode)?)
        .ok()
        .and_then(|index| index.checked_mul(256))
        .and_then(|offset| offset.checked_add(35 * 4096))
        .ok_or(Error::DeviceRange)?;
    let mut value = inode.to_le_bytes().to_vec();
    value.extend_from_slice(
        disk.filesystem
            .get(at..)
            .and_then(|raw| raw.get(..160))
            .ok_or(Error::DeviceRange)?,
    );
    put(&mut value, 8, &size.to_le_bytes())?;
    put(&mut value, 24, &[0; 4])?;
    put(&mut value, 30, &links.to_le_bytes())?;
    Ok(value)
}

/// Encodes one initialized block at a logical position.
/// # Errors
/// Returns field bounds.
fn added_block(inode: u32, logical: u32, physical: u32) -> Result<[u8; 16]> {
    let mut add = [0; 16];
    put(&mut add, 0, &inode.to_le_bytes())?;
    put(&mut add, 4, &logical.to_le_bytes())?;
    put(&mut add, 8, &1_u16.to_le_bytes())?;
    put(&mut add, 12, &physical.to_le_bytes())?;
    Ok(add)
}

/// A file can be created without a name and receive its first one after a full commit.
#[test]
fn a_link_gives_an_unnamed_file_its_first_name() -> Result<()> {
    for tracker in [OrphanTracker::Chain, OrphanTracker::File] {
        // The first name can already have been replaced by another one.
        for renamed in [false, true] {
            for link_first in [false, true] {
                let mut fixture = Fixture::new()?;
                let orphans = open_orphans(&mut fixture, tracker)?;
                assert!(!allocated(&fixture.disk, 1000)?);
                put(&mut fixture.disk.filesystem, 1000 * 4096, b"tail")?;
                let image = later_image(&fixture.disk, orphans.file, 1, 4100)?;
                let add = added_block(orphans.file, 1, 1000)?;
                let first = birth_binding(2, orphans.file, b"first");
                let linked = birth_binding(2, orphans.file, b"linked");
                let names: &[(u16, &[u8])] = if renamed {
                    &[(4, &first), (4, &linked), (5, &first)]
                } else {
                    &[(4, &linked)]
                };
                let state: &[(u16, &[u8])] = &[(1, &add), (6, &image)];
                let records = if link_first {
                    [names, state].concat()
                } else {
                    [state, names].concat()
                };
                install_delta(&mut fixture, &records)?;
                for _ in 0..2 {
                    fixture.remount()?;
                    orphans.assert_untracked(&fixture.disk)?;
                    assert!(inode_allocated(&fixture.disk, orphans.file)?);
                    assert!(!inode_allocated(&fixture.disk, orphans.directory)?);
                    assert!(!inode_allocated(&fixture.disk, orphans.pipe)?);
                    assert_eq!(
                        fixture_u32(&fixture.disk.filesystem, 1040)?.checked_add(1),
                        Some(orphans.free_inodes)
                    );
                    // Two payload blocks and the attribute block stay with the file.
                    assert_eq!(
                        fixture_u32(&fixture.disk.filesystem, 1036)?.checked_add(3),
                        Some(orphans.free_blocks)
                    );
                    let (absent, found) = fixture.read(|pass| {
                        let root = DirectoryNodeId::ROOT;
                        Ok((
                            pass.lookup_child(root, &Ext4Name::new(b"first")?)?,
                            pass.lookup_child(root, &Ext4Name::new(b"linked")?)?,
                        ))
                    })?;
                    assert!(matches!(absent, ChildLookup::NotFound));
                    let ChildLookup::Found(child) = found else {
                        return Err(Error::InvalidDirectoryEntry);
                    };
                    let NodeId::File(file) = *child.node() else {
                        return Err(Error::WrongInodeKind);
                    };
                    assert_eq!(child.node().inode().as_u32(), orphans.file);
                    let mut bytes = [0; 4100];
                    fixture.read(|pass| {
                        assert_eq!(
                            pass.load_node_metadata(NodeId::File(file))?.links_count(),
                            Ext4LinkCount::new(1)?
                        );
                        pass.read_file(file, FileOffset::ZERO, &mut bytes)
                    })?;
                    assert_eq!(bytes.get(..5), Some(b"stale".as_slice()));
                    assert_eq!(bytes.get(4096..), Some(b"tail".as_slice()));
                }
            }
        }
    }
    Ok(())
}

/// Without a remaining name the file goes the way of every other closed orphan, whether or not the
/// log still describes it.
#[test]
fn an_unnamed_file_without_a_lasting_name_is_reclaimed() -> Result<()> {
    for tracker in [OrphanTracker::Chain, OrphanTracker::File] {
        for case in 0..3 {
            let mut fixture = Fixture::new()?;
            let orphans = open_orphans(&mut fixture, tracker)?;
            let add = added_block(orphans.file, 1, 1000)?;
            let open = later_image(&fixture.disk, orphans.file, 0, 4100)?;
            let named = later_image(&fixture.disk, orphans.file, 1, 4100)?;
            let binding = birth_binding(2, orphans.file, b"short-lived");
            let records: &[(u16, &[u8])] = match case {
                0 => &[(1, &add), (6, &open)],
                1 => &[(4, &binding), (5, &binding)],
                _ => &[(4, &binding), (1, &add), (6, &named), (5, &binding)],
            };
            install_delta(&mut fixture, records)?;
            fixture.remount()?;
            orphans.assert_untracked(&fixture.disk)?;
            assert!(!allocated(&fixture.disk, 1000)?);
            assert!(!inode_allocated(&fixture.disk, orphans.file)?);
            assert_eq!(
                fixture_u32(&fixture.disk.filesystem, 1040)?,
                orphans.free_inodes
            );
            assert_eq!(
                fixture_u32(&fixture.disk.filesystem, 1036)?,
                orphans.free_blocks
            );
            assert!(matches!(
                fixture.read(|pass| {
                    pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"short-lived")?)
                })?,
                ChildLookup::NotFound
            ));
        }
    }
    Ok(())
}

/// A name that no image confirms is refused before the log changes anything. So is an object of
/// another generation that claims the attribute block of the tracked one.
#[test]
fn a_first_name_requires_an_image_that_fits_the_number() -> Result<()> {
    for case in 0..3 {
        let mut fixture = Fixture::new()?;
        let orphans = open_orphans(&mut fixture, OrphanTracker::Chain)?;
        let mut image = later_image(&fixture.disk, orphans.file, u16::from(case != 1), 5)?;
        if case == 0 {
            put(&mut image, 104, &0x0bad_u32.to_le_bytes())?;
        }
        let binding = birth_binding(2, orphans.file, b"linked");
        let records: [(u16, &[u8]); 2] = [(6, &image), (4, &binding)];
        install_delta(
            &mut fixture,
            records
                .get(usize::from(case == 2)..)
                .ok_or(Error::DeviceRange)?,
        )?;
        let home = fixture.disk.filesystem.clone();
        assert_eq!(fixture.remount(), Err(Error::UnsupportedJournal));
        assert!(fixture.disk.filesystem == home);
    }
    Ok(())
}

/// A deleted file stays allocated while a handle is open, so a later commit can log it without any
/// name. The handle is gone after the crash, and the file goes with it.
#[test]
fn a_file_deleted_while_open_is_retired_with_its_logged_state() -> Result<()> {
    // The image carries the orphan link of its moment in the deletion-time field.
    for successor in [0_u32, 13] {
        for image_first in [false, true] {
            let mut fixture = Fixture::new()?;
            let node = NodeId::File(fixture.a);
            let id = node.inode().as_u32();
            let block = fixture_u32(
                &fixture.disk.filesystem,
                fixture_inode_offset(&fixture.disk, node)?
                    .checked_add(60)
                    .ok_or(Error::DeviceRange)?,
            )?;
            let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
            let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
            let mut image = later_image(&fixture.disk, id, 0, 4100)?;
            put(&mut image, 24, &successor.to_le_bytes())?;
            let add = added_block(id, 1, 1000)?;
            let unlink = namespace_operand(DirectoryNodeId::ROOT, node, b"concurrent-a");
            let records: &[(u16, &[u8])] = if image_first {
                &[(6, &image), (1, &add), (5, &unlink)]
            } else {
                &[(5, &unlink), (6, &image), (1, &add)]
            };
            for _ in 0..2 {
                install_delta(&mut fixture, records)?;
                fixture.remount()?;
                assert!(!inode_allocated(&fixture.disk, id)?);
                assert!(!allocated(&fixture.disk, block)?);
                assert!(!allocated(&fixture.disk, 1000)?);
                assert_eq!(
                    fixture_u32(&fixture.disk.filesystem, 1040)?,
                    free_inodes.checked_add(1).ok_or(Error::InvalidSuperblock)?
                );
                assert_eq!(
                    fixture_u32(&fixture.disk.filesystem, 1036)?,
                    free_blocks.checked_add(1).ok_or(Error::InvalidSuperblock)?
                );
                assert!(matches!(
                    fixture.read(|pass| {
                        pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"concurrent-a")?)
                    })?,
                    ChildLookup::NotFound
                ));
            }
        }
    }
    Ok(())
}

/// Saving through a rename deletes the previous file, which another handle can keep open.
#[test]
fn a_rename_over_an_open_file_retires_only_the_replaced_file() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let target = NodeId::File(fixture.a);
    let source = NodeId::File(fixture.b);
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    let replaced = namespace_operand(DirectoryNodeId::ROOT, target, b"concurrent-a");
    let linked = namespace_operand(DirectoryNodeId::ROOT, source, b"concurrent-a");
    let old = namespace_operand(DirectoryNodeId::ROOT, source, b"concurrent-b");
    let open = later_image(&fixture.disk, target.inode().as_u32(), 0, 1)?;
    let moved = inode_operand(&fixture.disk, source)?;
    install_delta(
        &mut fixture,
        &[
            (5, &replaced),
            (4, &linked),
            (5, &old),
            (6, &open),
            (6, &moved),
        ],
    )?;
    fixture.remount()?;
    assert!(!inode_allocated(&fixture.disk, target.inode().as_u32())?);
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, 1040)?,
        free_inodes.checked_add(1).ok_or(Error::InvalidSuperblock)?
    );
    let mut lookup = |name: &[u8]| {
        fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(name)?))
    };
    assert!(matches!(lookup(b"concurrent-b")?, ChildLookup::NotFound));
    let ChildLookup::Found(child) = lookup(b"concurrent-a")? else {
        return Err(Error::DirectoryEntryNotFound);
    };
    assert_eq!(*child.node(), source);
    Ok(())
}

/// An object can be created and deleted within one log while a handle keeps it open.
#[test]
fn a_creation_deleted_while_open_leaves_no_allocation() -> Result<()> {
    for kind in [BirthKind::File, BirthKind::Directory, BirthKind::Symlink] {
        // The number was free, or belonged to an orphan that was closed before.
        for tracker in [None, Some(OrphanTracker::Chain), Some(OrphanTracker::File)] {
            let mut fixture = Fixture::new()?;
            let mut free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
            let mut free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
            let id = if let Some(tracker) = tracker {
                let orphans = open_orphans(&mut fixture, tracker)?;
                free_inodes = orphans.free_inodes;
                free_blocks = orphans.free_blocks;
                orphans.file
            } else {
                100
            };
            let image = birth_inode(&fixture, id, kind, 0)?;
            let binding = birth_binding(2, id, b"short-lived");
            let renamed = birth_binding(2, id, b"renamed");
            let add = added_block(id, 0, 1000)?;
            let mut records: Vec<(u16, &[u8])> = vec![(6, &image)];
            if kind == BirthKind::File {
                records.push((1, &add));
            }
            records.extend([(3, binding.as_slice())]);
            if kind != BirthKind::Directory {
                records.extend([(4, renamed.as_slice()), (5, renamed.as_slice())]);
            }
            records.extend([(5, binding.as_slice()), (6, image.as_slice())]);
            for _ in 0..2 {
                install_delta(&mut fixture, &records)?;
                fixture.remount()?;
                assert!(!inode_allocated(&fixture.disk, id)?);
                assert!(!allocated(&fixture.disk, 1000)?);
                assert_eq!(fixture_u32(&fixture.disk.filesystem, 1040)?, free_inodes);
                assert_eq!(fixture_u32(&fixture.disk.filesystem, 1036)?, free_blocks);
                assert!(matches!(
                    fixture.read(|pass| {
                        pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"short-lived")?)
                    })?,
                    ChildLookup::NotFound
                ));
            }
        }
    }
    Ok(())
}

/// Creating a file without a name is not logged, so its inode image can be the first record of a
/// free number. Only a name makes the file last.
#[test]
fn an_unlogged_creation_lasts_only_with_a_name() -> Result<()> {
    for names in 0..3_u16 {
        let mut fixture = Fixture::new()?;
        let id = 100_u32;
        let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
        let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
        put(&mut fixture.disk.filesystem, 1000 * 4096, b"replayed")?;
        let image = birth_inode(&fixture, id, BirthKind::File, names.min(1))?;
        let add = added_block(id, 0, 1000)?;
        let first = birth_binding(2, id, b"first");
        let linked = birth_binding(2, id, b"linked");
        let mut records: Vec<(u16, &[u8])> = Vec::new();
        if names == 2 {
            records.extend([(4, first.as_slice())]);
        }
        if names != 0 {
            records.extend([(4, linked.as_slice())]);
        }
        if names == 2 {
            records.extend([(5, first.as_slice())]);
        }
        records.extend([(6, image.as_slice()), (1, add.as_slice())]);
        let kept = u32::from(names != 0);
        for _ in 0..2 {
            install_delta(&mut fixture, &records)?;
            fixture.remount()?;
            assert_eq!(inode_allocated(&fixture.disk, id)?, names != 0);
            assert_eq!(allocated(&fixture.disk, 1000)?, names != 0);
            assert_eq!(
                fixture_u32(&fixture.disk.filesystem, 1040)?.checked_add(kept),
                Some(free_inodes)
            );
            assert_eq!(
                fixture_u32(&fixture.disk.filesystem, 1036)?.checked_add(kept),
                Some(free_blocks)
            );
            let mut lookup = |name: &[u8]| {
                fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(name)?))
            };
            assert!(matches!(lookup(b"first")?, ChildLookup::NotFound));
            let found = lookup(b"linked")?;
            if names == 0 {
                assert!(matches!(found, ChildLookup::NotFound));
                continue;
            }
            let ChildLookup::Found(child) = found else {
                return Err(Error::DirectoryEntryNotFound);
            };
            let NodeId::File(file) = *child.node() else {
                return Err(Error::WrongInodeKind);
            };
            assert_eq!(child.node().inode().as_u32(), id);
            let mut bytes = [0; 8];
            fixture.read(|pass| {
                assert_eq!(
                    pass.load_node_metadata(NodeId::File(file))?.links_count(),
                    Ext4LinkCount::new(1)?
                );
                pass.read_file(file, FileOffset::ZERO, &mut bytes)
            })?;
            assert_eq!(&bytes, b"replayed");
        }
    }
    Ok(())
}

/// Two short-lived objects can share a number that was free at the last full commit.
#[test]
fn short_lived_objects_under_one_number_leave_no_allocation() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
    let created = birth_inode(&fixture, 100, BirthKind::File, 1)?;
    let mut linked = created.clone();
    put(&mut linked, 104, &0x0bad_u32.to_le_bytes())?;
    let first = birth_binding(2, 100, b"first");
    let second = birth_binding(2, 100, b"second");
    let left = added_block(100, 0, 1000)?;
    let right = added_block(100, 1, 1001)?;
    install_delta(
        &mut fixture,
        &[
            (6, &created),
            (1, &left),
            (3, &first),
            (5, &first),
            (4, &second),
            (6, &linked),
            (1, &right),
            (5, &second),
        ],
    )?;
    fixture.remount()?;
    assert!(!inode_allocated(&fixture.disk, 100)?);
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1040)?, free_inodes);
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1036)?, free_blocks);
    Ok(())
}

/// An image without names has to agree with the names in the directories, and a number cannot pass
/// to another object while the earlier one still has a name.
#[test]
fn contradictory_final_images_are_rejected_before_any_recovery_write() -> Result<()> {
    for case in 0..5 {
        let mut fixture = Fixture::new()?;
        let node = NodeId::File(fixture.a);
        let id = node.inode().as_u32();
        let open = later_image(&fixture.disk, id, 0, 1)?;
        let old = namespace_operand(DirectoryNodeId::ROOT, node, b"concurrent-a");
        let kept = birth_binding(2, id, b"kept");
        let born = birth_binding(2, 100, b"born");
        let linked = birth_binding(2, 100, b"linked");
        let unnamed = birth_inode(&fixture, 100, BirthKind::File, 0)?;
        let first = birth_inode(&fixture, 100, BirthKind::File, 1)?;
        let mut second = first.clone();
        put(&mut second, 104, &0x0bad_u32.to_le_bytes())?;
        let replaced = birth_inode(&fixture, id, BirthKind::File, 1)?;
        let records: &[(u16, &[u8])] = match case {
            0 => &[(6, &open)],
            1 => &[(4, &kept), (5, &old), (6, &open)],
            2 => &[(6, &unnamed), (3, &born)],
            3 => &[(4, &kept), (6, &replaced)],
            _ => &[(6, &first), (3, &born), (4, &linked), (6, &second)],
        };
        install_delta(&mut fixture, records)?;
        let home = fixture.disk.filesystem.clone();
        assert_eq!(fixture.remount(), Err(Error::UnsupportedJournal));
        assert!(fixture.disk.filesystem == home);
    }
    Ok(())
}

/// Renaming and then deleting a closed file logs its names without an inode image.
#[test]
fn a_short_lived_name_needs_no_inode_image() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let node = NodeId::File(fixture.b);
    let id = node.inode().as_u32();
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    let old = birth_binding(2, id, b"concurrent-b");
    let new = birth_binding(2, id, b"renamed");
    install_delta(&mut fixture, &[(4, &new), (5, &old), (5, &new)])?;
    fixture.remount()?;
    assert!(!inode_allocated(&fixture.disk, id)?);
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, 1040)?,
        free_inodes.checked_add(1).ok_or(Error::InvalidSuperblock)?
    );
    for name in [b"concurrent-b".as_slice(), b"renamed"] {
        assert!(matches!(
            fixture
                .read(|pass| { pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(name)?) })?,
            ChildLookup::NotFound
        ));
    }
    Ok(())
}

/// A logged inode image carries the deletion-time field of its own moment, which is not a link of
/// the chain that the last full commit recorded.
#[test]
fn logged_inode_images_keep_the_orphan_chain_connected() -> Result<()> {
    for reused in [false, true] {
        let mut fixture = Fixture::new()?;
        let orphans = open_orphans(&mut fixture, OrphanTracker::Chain)?;
        track_truncation_to_zero(&mut fixture)?;
        let truncated = NodeId::File(fixture.b);
        let image = inode_operand(&fixture.disk, truncated)?;
        edit_inode(
            &mut fixture.disk,
            truncated.inode().as_u32(),
            None,
            &[(20, &orphans.pipe.to_le_bytes())],
        )?;
        track_legacy_chain_head(&mut fixture.disk, truncated)?;
        let link = birth_inode(&fixture, orphans.pipe, BirthKind::Symlink, 1)?;
        let create = birth_binding(2, orphans.pipe, b"new-link");
        let records = [(6, image.as_slice()), (6, &link), (3, &create)];
        let logged = if reused { 3 } else { 1 };
        install_delta(
            &mut fixture,
            records.get(..logged).ok_or(Error::DeviceRange)?,
        )?;
        fixture.remount()?;
        orphans.assert_untracked(&fixture.disk)?;
        assert_eq!(inode_allocated(&fixture.disk, orphans.pipe)?, reused);
        assert!(!inode_allocated(&fixture.disk, orphans.directory)?);
        assert!(!inode_allocated(&fixture.disk, orphans.file)?);
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1036)?,
            orphans
                .free_blocks
                .checked_add(1)
                .ok_or(Error::InvalidSuperblock)?
        );
    }
    Ok(())
}

/// Encodes the fixture's inode prefix independently of production inode serialization.
/// # Errors
/// Returns a malformed table coordinate, metadata width or vector allocation failure.
fn inode_operand(disk: &Disk, node: NodeId) -> Result<Vec<u8>> {
    let offset = fixture_inode_offset(disk, node)?;
    let raw = disk
        .filesystem
        .get(offset..offset.checked_add(256).ok_or(Error::DeviceRange)?)
        .ok_or(Error::DeviceRange)?;
    let prefix = 128_usize
        .checked_add(usize::from(u16::from_le_bytes(
            raw.get(128..130)
                .ok_or(Error::DeviceRange)?
                .try_into()
                .map_err(|_| Error::DeviceRange)?,
        )))
        .ok_or(Error::DeviceRange)?;
    let prefix = if fixture_u32(raw, 32)? & 0x1000_0000 != 0 {
        raw.len()
    } else {
        prefix
    };
    let mut value = node.inode().as_u32().to_le_bytes().to_vec();
    value.extend_from_slice(raw.get(..prefix).ok_or(Error::DeviceRange)?);
    Ok(value)
}

/// Encodes one raw namespace component without performing an ordinary mutation.
fn namespace_operand(parent: DirectoryNodeId, child: NodeId, name: &[u8]) -> Vec<u8> {
    let mut value = NodeId::Directory(parent)
        .inode()
        .as_u32()
        .to_le_bytes()
        .to_vec();
    value.extend_from_slice(&child.inode().as_u32().to_le_bytes());
    value.extend_from_slice(name);
    value
}

#[test]
fn namespace_replay_derives_growth_before_using_recorded_parent_layout() -> Result<()> {
    let mut fixture = Fixture::new()?;
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        for index in 0_u8..16 {
            let mut name = [b'x'; 240];
            *name.get_mut(0).ok_or(Error::InvalidName)? =
                b'a'.checked_add(index).ok_or(Error::InvalidName)?;
            pass.create_file(
                root,
                &Ext4Name::new(&name)?,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?;
        }
        Ok(())
    })?;
    let root_offset =
        fixture_inode_offset(&fixture.disk, NodeId::Directory(DirectoryNodeId::ROOT))?;
    let flags = fixture_u32(
        &fixture.disk.filesystem,
        root_offset.checked_add(32).ok_or(Error::DeviceRange)?,
    )?;
    assert_eq!(flags & 0x1000, 0);
    let mut parent = inode_operand(&fixture.disk, NodeId::Directory(DirectoryNodeId::ROOT))?;
    put(&mut parent, 36, &(flags | 0x1000).to_le_bytes())?;
    put(&mut parent, 8, &12288_u32.to_le_bytes())?;
    let file = fixture.a;
    let child = NodeId::File(file);
    let image = inode_operand(&fixture.disk, child)?;
    let name = [b'z'; 250];
    let link = namespace_operand(DirectoryNodeId::ROOT, child, &name);
    let unlink = namespace_operand(DirectoryNodeId::ROOT, child, b"concurrent-a");
    let records = [
        (4, link.as_slice()),
        (5, unlink.as_slice()),
        (6, image.as_slice()),
        (6, parent.as_slice()),
    ];
    install_delta(&mut fixture, &records)?;
    fixture.remount()?;
    let free = fixture_u32(&fixture.disk.filesystem, 1036)?;
    assert_ne!(
        fixture_u32(
            &fixture.disk.filesystem,
            root_offset.checked_add(32).ok_or(Error::DeviceRange)?
        )? & 0x1000,
        0
    );
    assert!(
        fixture_u32(
            &fixture.disk.filesystem,
            root_offset.checked_add(4).ok_or(Error::DeviceRange)?
        )? >= 8192
    );
    install_delta(&mut fixture, &records)?;
    fixture.remount()?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1036)?, free);
    assert!(
        matches!(fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(&name)?))?, ChildLookup::Found(entry) if *entry.node() == child)
    );
    let mut bytes = [0; 1];
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?;
    assert_eq!(&bytes, b"a");
    Ok(())
}

/// Constructs namespace identities that do not exist until the replayed allocation succeeds.
fn birth_binding(parent: u32, inode: u32, name: &[u8]) -> Vec<u8> {
    let mut value = parent.to_le_bytes().to_vec();
    value.extend_from_slice(&inode.to_le_bytes());
    value.extend_from_slice(name);
    value
}

/// Independent mode/size vectors for namespace object births.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BirthKind {
    /// Mode type 0x8000 with one externally supplied payload block.
    File,
    /// Mode type 0x4000 with a body reconstructed from namespace records.
    Directory,
    /// Mode type 0xa000 with a short target stored in the inode prefix.
    Symlink,
}

/// Explicit raw inode operands retain only the independent format-vector fields they declare.
/// # Errors
/// Returns malformed template coordinates or field bounds.
fn birth_inode(fixture: &Fixture, inode: u32, kind: BirthKind, links: u16) -> Result<Vec<u8>> {
    let mut value = inode_operand(&fixture.disk, NodeId::File(fixture.a))?;
    put(&mut value, 0, &inode.to_le_bytes())?;
    let (mode, flags, size) = match kind {
        BirthKind::File => (0x8000_u16 | 0o640, 0x80000_u32, 8_u32),
        BirthKind::Directory => (0x4000_u16 | 0o755, 0x80000_u32, 4096_u32),
        BirthKind::Symlink => (0xa000_u16 | 0o777, 0_u32, 11_u32),
    };
    put(&mut value, 4, &mode.to_le_bytes())?;
    put(&mut value, 8, &size.to_le_bytes())?;
    put(&mut value, 30, &links.to_le_bytes())?;
    put(&mut value, 36, &flags.to_le_bytes())?;
    put(&mut value, 104, &(0x1234_0000_u32 | inode).to_le_bytes())?;
    put(&mut value, 112, &0_u32.to_le_bytes())?;
    value.get_mut(44..104).ok_or(Error::DeviceRange)?.fill(0);
    if kind == BirthKind::Symlink {
        put(&mut value, 44, b"target/path")?;
    }
    Ok(value)
}

#[test]
fn nested_directory_creation_initializes_parentage_and_fast_symlinks_once() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let root = fixture_inode_offset(&fixture.disk, NodeId::Directory(DirectoryNodeId::ROOT))?;
    let root_links_offset = root.checked_add(26).ok_or(Error::DeviceRange)?;
    let root_links = u16::from_le_bytes(
        fixture
            .disk
            .filesystem
            .get(root_links_offset..root_links_offset.checked_add(2).ok_or(Error::DeviceRange)?)
            .ok_or(Error::DeviceRange)?
            .try_into()
            .map_err(|_| Error::DeviceRange)?,
    );
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
    put(&mut fixture.disk.filesystem, 1000 * 4096, b"replayed")?;
    let a = birth_binding(2, 64, b"delta-tree");
    let b = birth_binding(64, 65, b"nested");
    let c = birth_binding(65, 66, b"payload");
    let d = birth_binding(65, 67, b"link");
    let e = birth_binding(2, 68, b"top-link");
    let i64 = birth_inode(&fixture, 64, BirthKind::Directory, 3)?;
    let i65 = birth_inode(&fixture, 65, BirthKind::Directory, 2)?;
    let i66 = birth_inode(&fixture, 66, BirthKind::File, 1)?;
    let i67 = birth_inode(&fixture, 67, BirthKind::Symlink, 1)?;
    let i68 = birth_inode(&fixture, 68, BirthKind::Symlink, 1)?;
    let mut add = [0; 16];
    put(&mut add, 0, &66_u32.to_le_bytes())?;
    put(&mut add, 8, &1_u16.to_le_bytes())?;
    put(&mut add, 12, &1000_u32.to_le_bytes())?;
    let records = [
        (3, a.as_slice()),
        (3, b.as_slice()),
        (3, c.as_slice()),
        (3, d.as_slice()),
        (3, e.as_slice()),
        (1, add.as_slice()),
        (6, i64.as_slice()),
        (6, i65.as_slice()),
        (6, i66.as_slice()),
        (6, i67.as_slice()),
        (6, i68.as_slice()),
    ];
    for _ in 0..2 {
        install_delta(&mut fixture, &records)?;
        fixture.remount()?;
        let ChildLookup::Found(top) = fixture.read(|pass| {
            pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"delta-tree")?)
        })?
        else {
            return Err(Error::DirectoryEntryNotFound);
        };
        let NodeId::Directory(top) = *top.node() else {
            return Err(Error::WrongInodeKind);
        };
        let ChildLookup::Found(nested) =
            fixture.read(|pass| pass.lookup_child(top, &Ext4Name::new(b"nested")?))?
        else {
            return Err(Error::DirectoryEntryNotFound);
        };
        let NodeId::Directory(nested) = *nested.node() else {
            return Err(Error::WrongInodeKind);
        };
        assert!(
            matches!(fixture.read(|pass| pass.lookup_child(top, &Ext4Name::new(b"..")?))?, ChildLookup::Found(parent) if *parent.node() == NodeId::Directory(DirectoryNodeId::ROOT))
        );
        assert!(
            matches!(fixture.read(|pass| pass.lookup_child(nested, &Ext4Name::new(b"..")?))?, ChildLookup::Found(parent) if *parent.node() == NodeId::Directory(top))
        );
        let ChildLookup::Found(payload) =
            fixture.read(|pass| pass.lookup_child(nested, &Ext4Name::new(b"payload")?))?
        else {
            return Err(Error::DirectoryEntryNotFound);
        };
        let NodeId::File(file) = *payload.node() else {
            return Err(Error::WrongInodeKind);
        };
        let mut bytes = [0; 8];
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?;
        assert_eq!(&bytes, b"replayed");
        let ChildLookup::Found(link) =
            fixture.read(|pass| pass.lookup_child(nested, &Ext4Name::new(b"link")?))?
        else {
            return Err(Error::DirectoryEntryNotFound);
        };
        let NodeId::Symlink(link) = *link.node() else {
            return Err(Error::WrongInodeKind);
        };
        assert_eq!(
            fixture.read(|pass| pass.read_symlink(link))?,
            b"target/path"
        );
        let ChildLookup::Found(top_link) = fixture
            .read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"top-link")?))?
        else {
            return Err(Error::DirectoryEntryNotFound);
        };
        let NodeId::Symlink(top_link) = *top_link.node() else {
            return Err(Error::WrongInodeKind);
        };
        assert_eq!(
            fixture.read(|pass| pass.read_symlink(top_link))?,
            b"target/path"
        );
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1040)?,
            free_inodes.checked_sub(5).ok_or(Error::InvalidSuperblock)?
        );
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1036)?,
            free_blocks.checked_sub(3).ok_or(Error::InvalidSuperblock)?
        );
        let actual_root_links = u16::from_le_bytes(
            fixture
                .disk
                .filesystem
                .get(
                    root_links_offset
                        ..root_links_offset.checked_add(2).ok_or(Error::DeviceRange)?,
                )
                .ok_or(Error::DeviceRange)?
                .try_into()
                .map_err(|_| Error::DeviceRange)?,
        );
        assert_eq!(
            actual_root_links,
            root_links.checked_add(1).ok_or(Error::InvalidInode)?
        );
    }
    Ok(())
}

#[test]
fn cyclic_directory_births_are_rejected_before_allocation_publication() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = birth_binding(65, 64, b"a");
    let b = birth_binding(64, 65, b"b");
    let i64 = birth_inode(&fixture, 64, BirthKind::Directory, 3)?;
    let i65 = birth_inode(&fixture, 65, BirthKind::Directory, 3)?;
    install_delta(&mut fixture, &[(3, &a), (3, &b), (6, &i64), (6, &i65)])?;
    fixture.disk.storage_effects = 0;
    assert!(matches!(
        fixture.disk.mount(MountAccess::ReadWrite),
        Err(Error::InvalidDirectoryEntry)
    ));
    assert_eq!(fixture.disk.storage_effects, 0);
    Ok(())
}

/// Reads an inode's group-zero allocation bit independently of the mount implementation.
/// # Errors
/// Returns invalid fixture bitmap geometry or a truncated byte.
fn inode_allocated(disk: &Disk, inode: u32) -> Result<bool> {
    let bit = inode.checked_sub(1).ok_or(Error::InvalidInode)?;
    let bitmap = usize::try_from(fixture_u32(&disk.filesystem, 4100)?)
        .map_err(|_| Error::DeviceRange)?
        .checked_mul(4096)
        .ok_or(Error::DeviceRange)?;
    let byte = bitmap
        .checked_add(usize::try_from(bit / 8).map_err(|_| Error::DeviceRange)?)
        .ok_or(Error::DeviceRange)?;
    Ok(*disk.filesystem.get(byte).ok_or(Error::DeviceRange)? & (1_u8 << (bit % 8)) != 0)
}

#[test]
fn terminal_unlink_without_inode_metadata_retires_allocation_once() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let id = NodeId::File(fixture.a).inode().as_u32();
    let inode = fixture_inode_offset(&fixture.disk, NodeId::File(fixture.a))?;
    let block = fixture_u32(
        &fixture.disk.filesystem,
        inode.checked_add(60).ok_or(Error::DeviceRange)?,
    )?;
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
    let unlink = namespace_operand(
        DirectoryNodeId::ROOT,
        NodeId::File(fixture.a),
        b"concurrent-a",
    );
    for _ in 0..2 {
        install_delta(&mut fixture, &[(5, &unlink)])?;
        fixture.remount()?;
        assert!(matches!(
            fixture
                .read(|pass| pass
                    .lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"concurrent-a")?))?,
            ChildLookup::NotFound
        ));
        assert!(!inode_allocated(&fixture.disk, id)?);
        assert!(!allocated(&fixture.disk, block)?);
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1040)?,
            free_inodes.checked_add(1).ok_or(Error::InvalidSuperblock)?
        );
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1036)?,
            free_blocks.checked_add(1).ok_or(Error::InvalidSuperblock)?
        );
        let mut bytes = [0; 1];
        let retained = fixture.b;
        fixture.read(|pass| pass.read_file(retained, FileOffset::ZERO, &mut bytes))?;
        assert_eq!(&bytes, b"b");
    }
    Ok(())
}

#[test]
fn unlink_census_preserves_hard_links_in_an_unchanged_linear_parent() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let parent = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let parent = pass.create_directory(
            root,
            &Ext4Name::new(b"retained-parent")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        let source = pass.hard_link_source(HardLinkNodeId::File(file))?;
        for name in [b"retained", b"retained-alias".as_slice()] {
            pass.create_hard_link(
                source,
                parent,
                &Ext4Name::new(name)?,
                NamespaceDestination::Vacant,
            )?;
        }
        Ok(parent.id())
    })?;
    let flags = fixture_inode_offset(&fixture.disk, NodeId::Directory(parent))?
        .checked_add(32)
        .ok_or(Error::DeviceRange)?;
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, flags)? & 0x1000_1000,
        0
    );
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
    let unlink = namespace_operand(DirectoryNodeId::ROOT, NodeId::File(file), b"concurrent-a");
    for _ in 0..2 {
        install_delta(&mut fixture, &[(5, &unlink)])?;
        fixture.remount()?;
        assert_eq!(
            fixture.read(|pass| Ok(pass.load_file(file)?.links_count()))?,
            Ext4LinkCount::TWO
        );
        for name in [b"retained", b"retained-alias".as_slice()] {
            assert!(
                matches!(fixture.read(|pass| pass.lookup_child(parent, &Ext4Name::new(name)?))?, ChildLookup::Found(entry) if *entry.node() == NodeId::File(file))
            );
        }
        assert_eq!(fixture_u32(&fixture.disk.filesystem, 1040)?, free_inodes);
        assert_eq!(fixture_u32(&fixture.disk.filesystem, 1036)?, free_blocks);
        assert!(inode_allocated(
            &fixture.disk,
            NodeId::File(file).inode().as_u32()
        )?);
    }
    Ok(())
}

#[test]
fn nested_directory_unlinks_release_bodies_and_parent_counts_once() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (outer, inner, file) = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let metadata = NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?);
        let outer = pass.create_directory(root, &Ext4Name::new(b"retired-tree")?, metadata)?;
        let inner = pass.create_directory(outer, &Ext4Name::new(b"inner")?, metadata)?;
        let file = pass.create_file(
            inner,
            &Ext4Name::new(b"file")?,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )?;
        Ok((outer.id(), inner.id(), file.id()))
    })?;
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
    let root_links =
        fixture.read(|pass| Ok(pass.load_directory(DirectoryNodeId::ROOT)?.links_count()))?;
    let a = namespace_operand(
        DirectoryNodeId::ROOT,
        NodeId::Directory(outer),
        b"retired-tree",
    );
    let b = namespace_operand(outer, NodeId::Directory(inner), b"inner");
    let c = namespace_operand(inner, NodeId::File(file), b"file");
    for _ in 0..2 {
        install_delta(&mut fixture, &[(5, &a), (5, &b), (5, &c)])?;
        fixture.remount()?;
        assert!(matches!(
            fixture
                .read(|pass| pass
                    .lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"retired-tree")?))?,
            ChildLookup::NotFound
        ));
        for node in [
            NodeId::Directory(outer),
            NodeId::Directory(inner),
            NodeId::File(file),
        ] {
            assert!(!inode_allocated(&fixture.disk, node.inode().as_u32())?);
        }
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1040)?,
            free_inodes.checked_add(3).ok_or(Error::InvalidSuperblock)?
        );
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1036)?,
            free_blocks.checked_add(2).ok_or(Error::InvalidSuperblock)?
        );
        assert_eq!(
            fixture.read(|pass| Ok(pass
                .load_directory(DirectoryNodeId::ROOT)?
                .links_count()
                .on_disk_count()))?,
            root_links
                .on_disk_count()
                .checked_sub(1)
                .ok_or(Error::InvalidInode)?
        );
    }
    Ok(())
}

#[test]
fn terminal_directory_replay_requires_final_namespace_emptiness() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let directory = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let directory = pass.create_directory(
            root,
            &Ext4Name::new(b"nonempty")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        pass.create_file(
            directory,
            &Ext4Name::new(b"retained")?,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )?;
        Ok(directory.id())
    })?;
    let unlink = namespace_operand(
        DirectoryNodeId::ROOT,
        NodeId::Directory(directory),
        b"nonempty",
    );
    install_delta(&mut fixture, &[(5, &unlink)])?;
    fixture.disk.storage_effects = 0;
    assert!(matches!(
        fixture.disk.mount(MountAccess::ReadWrite),
        Err(Error::DirectoryNotEmpty)
    ));
    assert_eq!(fixture.disk.storage_effects, 0);
    Ok(())
}

#[test]
fn later_unlink_supersedes_an_earlier_positive_inode_count() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = NodeId::File(fixture.a);
    let image = inode_operand(&fixture.disk, file)?;
    let unlink = namespace_operand(DirectoryNodeId::ROOT, file, b"concurrent-a");
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    for _ in 0..2 {
        install_delta(&mut fixture, &[(6, &image), (5, &unlink)])?;
        fixture.remount()?;
        assert!(!inode_allocated(&fixture.disk, file.inode().as_u32())?);
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1040)?,
            free_inodes.checked_add(1).ok_or(Error::InvalidSuperblock)?
        );
    }
    Ok(())
}

#[test]
fn terminal_replay_releases_attributes_and_preserves_another_value_owner() -> Result<()> {
    let mut fixture = fixture_with_incompatible_features(0x400)?;
    let retained = fixture.b;
    let victim = fixture.a;
    let value = [0x73; 16_384];
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(retained))?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::User, b"large")?,
            XattrValue::new(&value)?,
        )
    })?;
    let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(victim))?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::User, b"large")?,
            XattrValue::new(&value)?,
        )
    })?;
    let unlink = namespace_operand(DirectoryNodeId::ROOT, NodeId::File(victim), b"concurrent-a");
    for _ in 0..2 {
        install_delta(&mut fixture, &[(5, &unlink)])?;
        fixture.remount()?;
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1036)?,
            free_blocks.checked_add(1).ok_or(Error::InvalidSuperblock)?
        );
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1040)?,
            free_inodes.checked_add(1).ok_or(Error::InvalidSuperblock)?
        );
        let observed = fixture
            .read(|pass| {
                pass.read_xattr(
                    NodeId::File(retained),
                    &XattrName::new(XattrNamespace::User, b"large")?,
                )
            })?
            .ok_or(Error::InvalidXattr)?;
        assert_eq!(observed.bytes(), value);
    }
    Ok(())
}

#[test]
fn terminal_unlink_consumes_range_assignments_without_a_final_inode_image() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = NodeId::File(fixture.a);
    let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    let unlink = namespace_operand(DirectoryNodeId::ROOT, file, b"concurrent-a");
    let mut add = [0; 16];
    put(&mut add, 0, &file.inode().as_u32().to_le_bytes())?;
    put(&mut add, 8, &1_u16.to_le_bytes())?;
    put(&mut add, 12, &1000_u32.to_le_bytes())?;
    let mut del = [0; 12];
    put(&mut del, 0, &file.inode().as_u32().to_le_bytes())?;
    put(&mut del, 4, &1_u32.to_le_bytes())?;
    put(&mut del, 8, &u32::MAX.to_le_bytes())?;
    for _ in 0..2 {
        install_delta(&mut fixture, &[(1, &add), (2, &del), (5, &unlink)])?;
        fixture.remount()?;
        assert!(!inode_allocated(&fixture.disk, file.inode().as_u32())?);
        assert!(!allocated(&fixture.disk, 1000)?);
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1036)?,
            free_blocks.checked_add(1).ok_or(Error::InvalidSuperblock)?
        );
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1040)?,
            free_inodes.checked_add(1).ok_or(Error::InvalidSuperblock)?
        );
    }
    Ok(())
}

#[test]
fn interrupted_terminal_checkpoint_recovers_one_complete_retirement() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = NodeId::File(fixture.a);
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    let unlink = namespace_operand(DirectoryNodeId::ROOT, file, b"concurrent-a");
    install_delta(&mut fixture, &[(5, &unlink)])?;
    let mut homes = 0_usize;
    let outcome = fixture
        .disk
        .mount_observing(MountAccess::ReadWrite, |_, boundary, _| {
            if matches!(
                boundary,
                MountBoundary::Lower(StorageRequest::Write {
                    target: StorageTarget::Filesystem,
                    ..
                })
            ) {
                homes = homes.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                if homes == 2 {
                    return Err(Error::DeviceIo);
                }
            }
            Ok(())
        });
    assert_eq!(outcome.map(|_| ()), Err(Error::DeviceIo));
    assert_eq!(homes, 2);
    fixture.remount()?;
    assert!(!inode_allocated(&fixture.disk, file.inode().as_u32())?);
    assert!(matches!(
        fixture.read(
            |pass| pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"concurrent-a")?)
        )?,
        ChildLookup::NotFound
    ));
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, 1040)?,
        free_inodes.checked_add(1).ok_or(Error::InvalidSuperblock)?
    );
    let replacement = namespace_operand(DirectoryNodeId::ROOT, file, b"concurrent-b");
    install_delta(&mut fixture, &[(5, &replacement)])?;
    fixture.remount()?;
    let retained = fixture.b;
    assert!(
        matches!(fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"concurrent-b")?))?, ChildLookup::Found(entry) if *entry.node() == NodeId::File(retained))
    );
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, 1040)?,
        free_inodes.checked_add(1).ok_or(Error::InvalidSuperblock)?
    );
    Ok(())
}

#[test]
fn read_only_terminal_replay_has_zero_backing_effects() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let unlink = namespace_operand(
        DirectoryNodeId::ROOT,
        NodeId::File(fixture.a),
        b"concurrent-a",
    );
    install_delta(&mut fixture, &[(5, &unlink)])?;
    let filesystem = fixture.disk.filesystem.clone();
    let journal = fixture.disk.journal.clone();
    fixture.disk.storage_effects = 0;
    let (profile, epoch, coordinator, _) = fixture
        .disk
        .mount(MountAccess::ReadOnly {
            recovery: ext4_core::ReadOnlyRecovery::Memory {
                limit: RecoveryMemoryLimit::DEFAULT,
            },
        })?
        .into_parts();
    fixture.profile = profile;
    fixture.cache = MetadataCache::try_new(&epoch)?;
    fixture.epoch = epoch;
    fixture.coordinator = coordinator;
    assert!(matches!(
        fixture.read(
            |pass| pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"concurrent-a")?)
        )?,
        ChildLookup::NotFound
    ));
    let retained = fixture.b;
    let mut bytes = [0; 1];
    fixture.read(|pass| pass.read_file(retained, FileOffset::ZERO, &mut bytes))?;
    assert_eq!(&bytes, b"b");
    assert_eq!(fixture.disk.storage_effects, 0);
    assert_eq!(fixture.disk.filesystem, filesystem);
    assert_eq!(fixture.disk.journal, journal);
    Ok(())
}

/// Independent complete inode and xattr vectors use an unsorted physical attribute-entry order.
/// # Errors
/// Returns template bounds or insufficient space in this fixture's 256-byte record.
fn inline_file_operand(
    fixture: &Fixture,
    inode: u32,
    payload: &[u8],
    public_value: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut value = inode_operand(&fixture.disk, NodeId::File(fixture.a))?;
    if value.len() != 260 {
        return Err(Error::InvalidInode);
    }
    put(&mut value, 0, &inode.to_le_bytes())?;
    put(
        &mut value,
        8,
        &u32::try_from(payload.len())
            .map_err(|_| Error::DeviceRange)?
            .to_le_bytes(),
    )?;
    put(&mut value, 112, &0_u32.to_le_bytes())?;
    value.get_mut(44..104).ok_or(Error::DeviceRange)?.fill(0);
    let first = payload.len().min(60);
    put(
        &mut value,
        44,
        payload.get(..first).ok_or(Error::DeviceRange)?,
    )?;
    let extra = u16::from_le_bytes(
        value
            .get(132..134)
            .ok_or(Error::DeviceRange)?
            .try_into()
            .map_err(|_| Error::DeviceRange)?,
    );
    let body_start = 132_usize
        .checked_add(usize::from(extra))
        .ok_or(Error::DeviceRange)?;
    let body = value.get_mut(body_start..).ok_or(Error::DeviceRange)?;
    body.fill(0);
    put(body, 0, &0xea02_0000_u32.to_le_bytes())?;
    let mut cursor = 4_usize;
    let mut end = body.len();
    for (index, name, bytes) in [
        (
            7_u8,
            b"data".as_slice(),
            payload.get(60..).unwrap_or_default(),
        ),
        (1_u8, b"keep".as_slice(), public_value.unwrap_or_default()),
    ] {
        if index == 1 && public_value.is_none() {
            continue;
        }
        let aligned = bytes.len().checked_add(3).ok_or(Error::DeviceRange)? & !3;
        end = end.checked_sub(aligned).ok_or(Error::DeviceRange)?;
        if cursor.checked_add(24).ok_or(Error::DeviceRange)? > end {
            return Err(Error::NoSpace);
        }
        put(body, cursor, &[4, index])?;
        put(
            body,
            cursor.checked_add(2).ok_or(Error::DeviceRange)?,
            &u16::try_from(end.checked_sub(4).ok_or(Error::DeviceRange)?)
                .map_err(|_| Error::DeviceRange)?
                .to_le_bytes(),
        )?;
        put(
            body,
            cursor.checked_add(8).ok_or(Error::DeviceRange)?,
            &u32::try_from(bytes.len())
                .map_err(|_| Error::DeviceRange)?
                .to_le_bytes(),
        )?;
        put(
            body,
            cursor.checked_add(16).ok_or(Error::DeviceRange)?,
            name,
        )?;
        put(body, end, bytes)?;
        cursor = cursor.checked_add(20).ok_or(Error::DeviceRange)?;
    }
    Ok(value)
}

#[test]
fn inline_records_restore_full_payload_and_preserve_attribute_bindings() -> Result<()> {
    for access in [
        MountAccess::ReadWrite,
        MountAccess::ReadOnly {
            recovery: ext4_core::ReadOnlyRecovery::Memory {
                limit: RecoveryMemoryLimit::DEFAULT,
            },
        },
    ] {
        let mut fixture = inline_fixture()?;
        let file = fixture.a;
        fixture.mutate(|pass| {
            let node = pass.node(NodeId::File(file))?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::User, b"keep")?,
                XattrValue::new(b"kept")?,
            )
        })?;
        let payload = [0x59; 80];
        let image = inline_file_operand(
            &fixture,
            NodeId::File(file).inode().as_u32(),
            &payload,
            Some(b"kept"),
        )?;
        let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
        let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
        for attempt in 0..2 {
            if attempt == 0 || access == MountAccess::ReadWrite {
                install_delta(&mut fixture, &[(6, &image)])?;
            }
            let original_fs = fixture.disk.filesystem.clone();
            let original_journal = fixture.disk.journal.clone();
            fixture.disk.storage_effects = 0;
            let (profile, epoch, coordinator, _) = fixture.disk.mount(access)?.into_parts();
            fixture.profile = profile;
            fixture.cache = MetadataCache::try_new(&epoch)?;
            fixture.epoch = epoch;
            fixture.coordinator = coordinator;
            let mut bytes = [0; 80];
            assert_eq!(
                fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?,
                ReadBytes::from_usize(80)
            );
            assert_eq!(bytes, payload);
            let keep = fixture
                .read(|pass| {
                    pass.read_xattr(
                        NodeId::File(file),
                        &XattrName::new(XattrNamespace::User, b"keep")?,
                    )
                })?
                .ok_or(Error::InvalidXattr)?;
            assert_eq!(keep.bytes(), b"kept");
            assert_eq!(fixture_u32(&fixture.disk.filesystem, 1040)?, free_inodes);
            assert_eq!(fixture_u32(&fixture.disk.filesystem, 1036)?, free_blocks);
            if matches!(access, MountAccess::ReadOnly { .. }) {
                assert_eq!(fixture.disk.storage_effects, 0);
                assert_eq!(fixture.disk.filesystem, original_fs);
                assert_eq!(fixture.disk.journal, original_journal);
            }
        }
    }
    Ok(())
}

#[test]
fn inline_records_reject_changed_attributes_and_missing_bodies_before_effects() -> Result<()> {
    for variant in 0..3 {
        let mut fixture = inline_fixture()?;
        let file = fixture.a;
        fixture.mutate(|pass| {
            let node = pass.node(NodeId::File(file))?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::User, b"keep")?,
                XattrValue::new(b"kept")?,
            )
        })?;
        let mut image = inline_file_operand(
            &fixture,
            NodeId::File(file).inode().as_u32(),
            &[0x59; 80],
            Some(if variant == 0 { b"evil" } else { b"kept" }),
        )?;
        let expected = if variant == 0 {
            Error::UnsupportedJournal
        } else {
            Error::InvalidInode
        };
        if variant == 1 {
            image.truncate(164);
        } else if variant == 2 {
            image.get_mut(164..).ok_or(Error::DeviceRange)?.fill(0);
        }
        install_delta(&mut fixture, &[(6, &image)])?;
        fixture.disk.storage_effects = 0;
        assert_eq!(
            fixture.disk.mount(MountAccess::ReadWrite).map(|_| ()),
            Err(expected)
        );
        assert_eq!(fixture.disk.storage_effects, 0);
    }
    Ok(())
}

/// An empty inline directory uses a parent word and two independently bounded dirent regions.
/// # Errors
/// Returns full-record or inline dirent field bounds.
fn inline_directory_operand(
    fixture: &Fixture,
    inode: u32,
    parent: u32,
    links: u16,
) -> Result<Vec<u8>> {
    let mut image = inline_file_operand(fixture, inode, &[0; 60], None)?;
    put(&mut image, 4, &(0x4000_u16 | 0o755).to_le_bytes())?;
    put(&mut image, 30, &links.to_le_bytes())?;
    put(&mut image, 44, &parent.to_le_bytes())?;
    put(&mut image, 52, &56_u16.to_le_bytes())?;
    Ok(image)
}

#[test]
fn inline_creation_recovers_complete_bodies_without_data_allocation() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let file = inline_file_operand(&fixture, 64, &[0x51; 80], None)?;
    let directory = inline_directory_operand(&fixture, 65, 2, 2)?;
    let file_name = birth_binding(2, 64, b"inline-born");
    let directory_name = birth_binding(2, 65, b"inline-dir-born");
    let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    for _ in 0..2 {
        install_delta(
            &mut fixture,
            &[
                (6, &file),
                (3, &file_name),
                (6, &directory),
                (3, &directory_name),
            ],
        )?;
        fixture.remount()?;
        let ChildLookup::Found(entry) = fixture.read(|pass| {
            pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"inline-born")?)
        })?
        else {
            return Err(Error::DirectoryEntryNotFound);
        };
        let NodeId::File(id) = *entry.node() else {
            return Err(Error::WrongInodeKind);
        };
        let mut bytes = [0; 80];
        fixture.read(|pass| pass.read_file(id, FileOffset::ZERO, &mut bytes))?;
        assert_eq!(bytes, [0x51; 80]);
        let ChildLookup::Found(entry) = fixture.read(|pass| {
            pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"inline-dir-born")?)
        })?
        else {
            return Err(Error::DirectoryEntryNotFound);
        };
        let NodeId::Directory(id) = *entry.node() else {
            return Err(Error::WrongInodeKind);
        };
        assert!(
            matches!(fixture.read(|pass| pass.lookup_child(id, &Ext4Name::new(b"..")?))?, ChildLookup::Found(entry) if *entry.node() == NodeId::Directory(DirectoryNodeId::ROOT))
        );
        assert_eq!(fixture_u32(&fixture.disk.filesystem, 1036)?, free_blocks);
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1040)?,
            free_inodes.checked_sub(2).ok_or(Error::InvalidSuperblock)?
        );
    }
    Ok(())
}

#[test]
fn inline_namespace_searches_both_regions_before_alias_replacement() -> Result<()> {
    let mut fixture = casefold_fixture(0x8000, 1)?;
    let (parent, file) = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let parent = pass.create_directory(
            root,
            &Ext4Name::new(b"inline-folded")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        pass.set_directory_casefold(parent, DirectoryCasefold::Enabled)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let filler = Ext4Name::new(&[b'x'; 40])?;
        pass.create_file(parent, &filler, metadata)?;
        let file = pass.create_file(parent, &Ext4Name::new("Straße".as_bytes())?, metadata)?;
        pass.unlink_file(parent, &filler)?;
        Ok((parent.id(), file.id()))
    })?;
    let offset = fixture_inode_offset(&fixture.disk, NodeId::Directory(parent))?;
    assert_eq!(
        fixture_u32(
            &fixture.disk.filesystem,
            offset.checked_add(44).ok_or(Error::DeviceRange)?
        )?,
        0
    );
    let image = inode_operand(&fixture.disk, NodeId::File(file))?;
    let binding = namespace_operand(parent, NodeId::File(file), b"STRASSE");
    for _ in 0..2 {
        install_delta(&mut fixture, &[(4, &binding), (6, &image)])?;
        fixture.remount()?;
        assert!(
            matches!(fixture.read(|pass| pass.lookup_child(parent, &Ext4Name::new(b"strasse")?))?, ChildLookup::Found(entry) if *entry.node() == NodeId::File(file) && entry.name().bytes() == b"STRASSE")
        );
        let mut reader = DirectoryReader::new(parent, DirectoryScanCursor::start());
        let mut children = 0;
        while let Some(entry) = fixture.read(|pass| pass.next_directory_entry(&mut reader))? {
            if !matches!(entry.entry().name().bytes(), b"." | b"..") {
                children += 1;
            }
        }
        assert_eq!(children, 1);
        assert_ne!(
            fixture_u32(
                &fixture.disk.filesystem,
                offset.checked_add(32).ok_or(Error::DeviceRange)?
            )? & 0x1000_0000,
            0
        );
    }
    let free = fixture_u32(&fixture.disk.filesystem, 1040)?;
    let unlink = namespace_operand(parent, NodeId::File(file), "straße".as_bytes());
    install_delta(&mut fixture, &[(5, &unlink)])?;
    fixture.remount()?;
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(parent, &Ext4Name::new(b"STRASSE")?))?,
        ChildLookup::NotFound
    ));
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, 1040)?,
        free.checked_add(1).ok_or(Error::InvalidSuperblock)?
    );
    Ok(())
}

#[test]
fn inline_namespace_growth_preserves_replay_across_recorded_storage_layouts() -> Result<()> {
    for mapped_source in [false, true] {
        let mut fixture = inline_fixture()?;
        let parent = fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            pass.create_directory(
                root,
                &Ext4Name::new(b"delta-inline-growth")?,
                NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
            )
            .map(|directory| directory.id())
        })?;
        let mut parent_image = inode_operand(&fixture.disk, NodeId::Directory(parent))?;
        if mapped_source {
            put(&mut parent_image, 36, &0x80000_u32.to_le_bytes())?;
            put(&mut parent_image, 8, &8192_u32.to_le_bytes())?;
            parent_image.truncate(164);
        }
        let file = fixture.a;
        let mut image = inode_operand(&fixture.disk, NodeId::File(file))?;
        put(&mut image, 30, &2_u16.to_le_bytes())?;
        let name = [b'g'; 200];
        let link = namespace_operand(parent, NodeId::File(file), &name);
        let free = fixture_u32(&fixture.disk.filesystem, 1036)?;
        let offset = fixture_inode_offset(&fixture.disk, NodeId::Directory(parent))?;
        for _ in 0..2 {
            install_delta(&mut fixture, &[(6, &parent_image), (4, &link), (6, &image)])?;
            fixture.remount()?;
            assert!(
                matches!(fixture.read(|pass| pass.lookup_child(parent, &Ext4Name::new(&name)?))?, ChildLookup::Found(entry) if *entry.node() == NodeId::File(file))
            );
            assert_eq!(
                fixture_u32(
                    &fixture.disk.filesystem,
                    offset.checked_add(32).ok_or(Error::DeviceRange)?
                )? & 0x1008_0000,
                0x80000
            );
            assert_eq!(
                fixture_u32(
                    &fixture.disk.filesystem,
                    offset.checked_add(4).ok_or(Error::DeviceRange)?
                )?,
                4096
            );
            assert_eq!(
                fixture_u32(&fixture.disk.filesystem, 1036)?,
                free.checked_sub(1).ok_or(Error::InvalidSuperblock)?
            );
            assert_eq!(
                fixture.read(|pass| Ok(pass.load_file(file)?.links_count().on_disk_count()))?,
                2
            );
        }
    }
    Ok(())
}

#[test]
fn nested_inline_births_initialize_regions_before_child_bindings() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let a = inline_directory_operand(&fixture, 64, 2, 2)?;
    let b = inline_directory_operand(&fixture, 65, 64, 2)?;
    let c = inline_file_operand(&fixture, 66, &[0x31; 80], None)?;
    let root_binding = birth_binding(2, 64, b"inline-tree");
    let nested_binding = birth_binding(64, 65, b"nested");
    let file_binding = birth_binding(65, 66, b"file");
    let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    for _ in 0..2 {
        install_delta(
            &mut fixture,
            &[
                (6, &a),
                (3, &root_binding),
                (6, &b),
                (3, &nested_binding),
                (6, &c),
                (3, &file_binding),
            ],
        )?;
        fixture.remount()?;
        let ChildLookup::Found(top) = fixture.read(|pass| {
            pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"inline-tree")?)
        })?
        else {
            return Err(Error::DirectoryEntryNotFound);
        };
        let NodeId::Directory(top) = *top.node() else {
            return Err(Error::WrongInodeKind);
        };
        let ChildLookup::Found(nested) =
            fixture.read(|pass| pass.lookup_child(top, &Ext4Name::new(b"nested")?))?
        else {
            return Err(Error::DirectoryEntryNotFound);
        };
        let NodeId::Directory(nested) = *nested.node() else {
            return Err(Error::WrongInodeKind);
        };
        assert!(
            matches!(fixture.read(|pass| pass.lookup_child(nested, &Ext4Name::new(b"..")?))?, ChildLookup::Found(entry) if *entry.node() == NodeId::Directory(top))
        );
        let ChildLookup::Found(child) =
            fixture.read(|pass| pass.lookup_child(nested, &Ext4Name::new(b"file")?))?
        else {
            return Err(Error::DirectoryEntryNotFound);
        };
        let NodeId::File(file) = *child.node() else {
            return Err(Error::WrongInodeKind);
        };
        let mut bytes = [0; 80];
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?;
        assert_eq!(bytes, [0x31; 80]);
        assert_eq!(
            fixture.read(|pass| Ok(pass.load_directory(top)?.links_count().on_disk_count()))?,
            3
        );
        assert_eq!(fixture_u32(&fixture.disk.filesystem, 1036)?, free_blocks);
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1040)?,
            free_inodes.checked_sub(3).ok_or(Error::InvalidSuperblock)?
        );
    }
    Ok(())
}

#[test]
fn inline_payload_replay_preserves_external_attribute_ownership() -> Result<()> {
    let mut fixture = fixture_with_incompatible_features(0x8400)?;
    let a = fixture.a;
    let b = fixture.b;
    fixture.mutate(|pass| {
        for (file, value) in [(a, 0x61), (b, 0x62)] {
            let node = pass.node(NodeId::File(file))?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::User, b"large")?,
                XattrValue::new(&[value; 16_384])?,
            )?;
        }
        Ok(())
    })?;
    let free = fixture_u32(&fixture.disk.filesystem, 1036)?;
    let mut image = inode_operand(&fixture.disk, NodeId::File(a))?;
    put(&mut image, 8, &32_u32.to_le_bytes())?;
    put(&mut image, 44, &[0x44; 32])?;
    for _ in 0..2 {
        install_delta(&mut fixture, &[(6, &image)])?;
        fixture.remount()?;
        let mut bytes = [0; 32];
        fixture.read(|pass| pass.read_file(a, FileOffset::ZERO, &mut bytes))?;
        assert_eq!(bytes, [0x44; 32]);
        for (file, expected) in [(a, 0x61), (b, 0x62)] {
            let value = fixture
                .read(|pass| {
                    pass.read_xattr(
                        NodeId::File(file),
                        &XattrName::new(XattrNamespace::User, b"large")?,
                    )
                })?
                .ok_or(Error::InvalidXattr)?;
            assert_eq!(value.bytes(), [expected; 16_384]);
        }
        assert_eq!(fixture_u32(&fixture.disk.filesystem, 1036)?, free);
    }
    let other = inode_operand(&fixture.disk, NodeId::File(b))?;
    let extra = u16::from_le_bytes(
        image
            .get(132..134)
            .ok_or(Error::DeviceRange)?
            .try_into()
            .map_err(|_| Error::DeviceRange)?,
    );
    let body = 132_usize
        .checked_add(usize::from(extra))
        .ok_or(Error::DeviceRange)?;
    put(
        &mut image,
        body,
        other.get(body..).ok_or(Error::DeviceRange)?,
    )?;
    install_delta(&mut fixture, &[(6, &image)])?;
    fixture.disk.storage_effects = 0;
    assert_eq!(
        fixture.disk.mount(MountAccess::ReadWrite).map(|_| ()),
        Err(Error::UnsupportedJournal)
    );
    assert_eq!(fixture.disk.storage_effects, 0);
    Ok(())
}
