//! Pipes, sockets and device nodes in logs that Linux wrote.
use super::*;
use ext4_core::SpecialInodeKind;

/// Mode type bits, directory entry type and device number of each kind.
const KINDS: [(SpecialInodeKind, u16, u8, u32); 4] = [
    (SpecialInodeKind::Fifo, 0x1000, 5, 0),
    (SpecialInodeKind::CharacterDevice, 0x2000, 3, 0x0103),
    (SpecialInodeKind::BlockDevice, 0x6000, 4, 0x0801),
    (SpecialInodeKind::Socket, 0xc000, 6, 0),
];

/// Adds a special inode with an attribute block to the last full commit.
/// # Errors
/// Returns fixture mutation, geometry or checksum failures.
pub(super) fn install_special(
    fixture: &mut Fixture,
    name: &[u8],
    mode: u16,
    device: u32,
) -> Result<u32> {
    let id = fixture
        .mutate(|pass| {
            let parent = pass.directory(DirectoryNodeId::ROOT)?;
            let file = pass.create_file(
                parent,
                &Ext4Name::new(name)?,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?;
            let node = pass.node(NodeId::File(file.id()))?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::User, b"label")?,
                XattrValue::new(&[0x42; 1200])?,
            )?;
            Ok(NodeId::File(file.id()))
        })?
        .inode()
        .as_u32();
    let mut block = [0; 60];
    put(&mut block, 0, &device.to_le_bytes())?;
    edit_inode(
        &mut fixture.disk,
        id,
        Some(0),
        &[(0, &(mode | 0o644).to_le_bytes()), (40, &block)],
    )?;
    Ok(id)
}

/// Builds the image that a creation logs for a special inode.
/// # Errors
/// Returns field bounds.
fn special_birth(
    fixture: &Fixture,
    inode: u32,
    mode: u16,
    device: u32,
    links: u16,
) -> Result<Vec<u8>> {
    let mut image = birth_inode(fixture, inode, BirthKind::File, links)?;
    put(&mut image, 4, &(mode | 0o640).to_le_bytes())?;
    put(&mut image, 8, &[0; 4])?;
    put(&mut image, 36, &[0; 4])?;
    put(&mut image, 44, &device.to_le_bytes())?;
    Ok(image)
}

/// Borrows an inode record from the home blocks.
/// # Errors
/// Returns a coordinate outside the fixture.
pub(super) fn raw_inode(disk: &Disk, inode: u32) -> Result<&[u8]> {
    usize::try_from(inode.checked_sub(1).ok_or(Error::InvalidInode)?)
        .ok()
        .and_then(|index| index.checked_mul(256))
        .and_then(|offset| offset.checked_add(35 * 4096))
        .and_then(|start| disk.filesystem.get(start..))
        .and_then(|bytes| bytes.get(..256))
        .ok_or(Error::DeviceRange)
}

/// Reads the type byte of a root directory entry.
/// # Errors
/// Returns a missing entry or malformed directory storage.
fn root_entry_type(fixture: &mut Fixture, name: &[u8]) -> Result<u8> {
    let root = NodeId::Directory(DirectoryNodeId::ROOT);
    let run = fixture
        .read(|pass| pass.node_data_allocation(root, FileOffset::ZERO))?
        .and_then(|run| run.physical())
        .ok_or(Error::InvalidExtentTree)?;
    let start = usize::try_from(run.get()).map_err(|_| Error::DeviceRange)?;
    let mut entries = fixture
        .disk
        .filesystem
        .get(start..)
        .and_then(|bytes| bytes.get(..4084))
        .ok_or(Error::DeviceRange)?;
    while let Some([_, _, _, _, low, high, length, kind]) = entries.first_chunk::<8>() {
        if entries
            .get(8..)
            .and_then(|rest| rest.get(..usize::from(*length)))
            == Some(name)
        {
            return Ok(*kind);
        }
        entries = entries
            .get(usize::from(u16::from_le_bytes([*low, *high])).max(8)..)
            .ok_or(Error::InvalidDirectoryEntry)?;
    }
    Err(Error::DirectoryEntryNotFound)
}

/// Accounting that replay has to reproduce.
/// # Errors
/// Returns truncated superblock fields.
fn free_totals(fixture: &Fixture) -> Result<[u32; 2]> {
    Ok([
        fixture_u32(&fixture.disk.filesystem, 1040)?,
        fixture_u32(&fixture.disk.filesystem, 1036)?,
    ])
}

/// Replays into memory without a backing write, then replays into the home blocks.
/// # Errors
/// Returns either mount's failure.
pub(super) fn replay_both_ways(fixture: &mut Fixture) -> Result<()> {
    let home = fixture.disk.filesystem.clone();
    let _view = fixture.disk.mount(MountAccess::ReadOnly {
        recovery: ext4_core::ReadOnlyRecovery::Memory {
            limit: RecoveryMemoryLimit::DEFAULT,
        },
    })?;
    assert!(fixture.disk.filesystem == home);
    fixture.remount()
}

/// An existing special inode can change its metadata, gain and lose names, and disappear.
#[test]
fn existing_special_inodes_replay_every_record() -> Result<()> {
    for (kind, mode, entry_type, device) in KINDS {
        for case in 0..5 {
            let mut fixture = Fixture::new()?;
            let without = free_totals(&fixture)?;
            let id = install_special(&mut fixture, b"special", mode, device)?;
            let with = free_totals(&fixture)?;
            let old = birth_binding(2, id, b"special");
            let new = birth_binding(2, id, b"second");
            let links: u16 = match case {
                2 => 2,
                4 => 0,
                _ => 1,
            };
            let mut image = later_image(&fixture.disk, id, links, 0)?;
            put(&mut image, 4, &(mode | 0o600).to_le_bytes())?;
            let records: &[(u16, &[u8])] = match case {
                0 => &[(6, &image)],
                1 => &[(4, &new), (5, &old), (6, &image)],
                2 => &[(4, &new), (6, &image)],
                3 => &[(5, &old)],
                _ => &[(5, &old), (6, &image)],
            };
            for _ in 0..2 {
                install_delta(&mut fixture, records)?;
                replay_both_ways(&mut fixture)?;
                for (name, present) in [
                    (b"special".as_slice(), matches!(case, 0 | 2)),
                    (b"second", matches!(case, 1 | 2)),
                ] {
                    let found = fixture.read(|pass| {
                        pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(name)?)
                    })?;
                    let ChildLookup::Special(inode) = found else {
                        assert!(matches!(found, ChildLookup::NotFound));
                        assert!(!present, "{kind:?} {case}");
                        continue;
                    };
                    assert!(present, "{kind:?} {case}");
                    assert_eq!((inode.inode().as_u32(), inode.kind()), (id, kind));
                    assert_eq!(inode.permissions().as_u16(), 0o600);
                    assert_eq!(inode.allocation_size().bytes(), 4096);
                }
                if matches!(case, 1 | 2) {
                    assert_eq!(root_entry_type(&mut fixture, b"second")?, entry_type);
                }
                let lasts = case < 3;
                assert_eq!(inode_allocated(&fixture.disk, id)?, lasts);
                assert_eq!(free_totals(&fixture)?, if lasts { with } else { without });
                if lasts {
                    let record = raw_inode(&fixture.disk, id)?;
                    assert_eq!(fixture_u32(record, 40)?, device);
                    assert_eq!(record.get(26..28), Some(links.to_le_bytes().as_slice()));
                }
            }
        }
    }
    Ok(())
}

/// The log is the only source of a new device's number. A node deleted again leaves nothing.
#[test]
fn created_special_inodes_keep_their_device_numbers() -> Result<()> {
    for (kind, mode, entry_type, device) in KINDS {
        for lasts in [true, false] {
            let mut fixture = Fixture::new()?;
            let [inodes, blocks] = free_totals(&fixture)?;
            let image = special_birth(&fixture, 100, mode, device, u16::from(lasts))?;
            let binding = birth_binding(2, 100, b"node");
            let records: [(u16, &[u8]); 3] = [(6, &image), (3, &binding), (5, &binding)];
            let logged = if lasts { 2 } else { 3 };
            for _ in 0..2 {
                install_delta(
                    &mut fixture,
                    records.get(..logged).ok_or(Error::DeviceRange)?,
                )?;
                replay_both_ways(&mut fixture)?;
                let found = fixture.read(|pass| {
                    pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"node")?)
                })?;
                assert_eq!(inode_allocated(&fixture.disk, 100)?, lasts);
                if !lasts {
                    assert!(matches!(found, ChildLookup::NotFound));
                    assert_eq!(free_totals(&fixture)?, [inodes, blocks]);
                    continue;
                }
                let ChildLookup::Special(inode) = found else {
                    return Err(Error::DirectoryEntryNotFound);
                };
                assert_eq!((inode.inode().as_u32(), inode.kind()), (100, kind));
                assert_eq!(inode.permissions().as_u16(), 0o640);
                assert_eq!(root_entry_type(&mut fixture, b"node")?, entry_type);
                assert_eq!(fixture_u32(raw_inode(&fixture.disk, 100)?, 40)?, device);
                assert_eq!(
                    free_totals(&fixture)?,
                    [
                        inodes.checked_sub(1).ok_or(Error::InvalidSuperblock)?,
                        blocks
                    ]
                );
            }
        }
    }
    Ok(())
}

/// A number can pass from a special inode to a directory and from a file to a special inode.
#[test]
fn special_inodes_exchange_numbers_with_other_kinds() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let id = install_special(&mut fixture, b"special", 0x1000, 0)?;
    let file = NodeId::File(fixture.a);
    let number = file.inode().as_u32();
    let [inodes, blocks] = free_totals(&fixture)?;
    let directories = first_group_directories(&fixture.disk)?;
    let unlink_special = birth_binding(2, id, b"special");
    let directory = birth_inode(&fixture, id, BirthKind::Directory, 2)?;
    let create_directory = birth_binding(2, id, b"directory");
    let unlink_file = namespace_operand(DirectoryNodeId::ROOT, file, b"concurrent-a");
    let device = special_birth(&fixture, number, 0x6000, 0x0801, 1)?;
    let create_device = birth_binding(2, number, b"device");
    for _ in 0..2 {
        install_delta(
            &mut fixture,
            &[
                (5, &unlink_special),
                (6, &directory),
                (3, &create_directory),
                (5, &unlink_file),
                (6, &device),
                (3, &create_device),
            ],
        )?;
        replay_both_ways(&mut fixture)?;
        let mut lookup = |name: &[u8]| {
            fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(name)?))
        };
        let ChildLookup::Found(child) = lookup(b"directory")? else {
            return Err(Error::DirectoryEntryNotFound);
        };
        assert!(matches!(child.node(), NodeId::Directory(_)));
        assert_eq!(child.node().inode().as_u32(), id);
        let ChildLookup::Special(inode) = lookup(b"device")? else {
            return Err(Error::DirectoryEntryNotFound);
        };
        assert_eq!(inode.inode().as_u32(), number);
        assert_eq!(inode.kind(), SpecialInodeKind::BlockDevice);
        // The attribute block and the file's block are free; the directory owns a new one.
        assert_eq!(
            free_totals(&fixture)?,
            [
                inodes,
                blocks.checked_add(1).ok_or(Error::InvalidSuperblock)?
            ]
        );
        assert_eq!(
            first_group_directories(&fixture.disk)?,
            directories.saturating_add(1)
        );
    }
    Ok(())
}

/// A record that describes file data, another kind or another device is refused before any write.
#[test]
fn special_inodes_reject_foreign_state_before_any_recovery_write() -> Result<()> {
    for case in 0..4 {
        let mut fixture = Fixture::new()?;
        let id = install_special(&mut fixture, b"special", 0x2000, 0x0103)?;
        let mut image = later_image(&fixture.disk, id, 1, 0)?;
        match case {
            0 => put(&mut image, 4, &0x6180_u16.to_le_bytes())?,
            1 => put(&mut image, 44, &0x0105_u32.to_le_bytes())?,
            2 => put(&mut image, 104, &0x0bad_u32.to_le_bytes())?,
            _ => {}
        }
        let block = added_block(id, 0, 1000)?;
        let records: [(u16, &[u8]); 2] = [(6, &image), (1, &block)];
        let logged = if case == 3 { 2 } else { 1 };
        install_delta(
            &mut fixture,
            records.get(..logged).ok_or(Error::DeviceRange)?,
        )?;
        let home = fixture.disk.filesystem.clone();
        assert_eq!(fixture.remount(), Err(Error::UnsupportedJournal));
        assert!(fixture.disk.filesystem == home);
    }
    Ok(())
}
