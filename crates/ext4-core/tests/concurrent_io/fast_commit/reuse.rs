//! Inode numbers that pass to a file which Linux created without a name and without a log record.
use super::special::{install_special, replay_both_ways};
use super::*;

/// Object that held the number before the unnamed file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Earlier {
    /// Linked regular file owning one block.
    File,
    /// The same file, modified and then deleted while open.
    OpenFile,
    /// Linked symbolic link, which maps no blocks that a range record could replace.
    Symlink,
    /// Linked directory that held one file.
    Directory,
    /// Linked pipe owning an attribute block.
    Special,
    /// Unlinked file, closed after the last full commit.
    OrphanFile(OrphanTracker),
    /// Unlinked directory, closed after the last full commit.
    OrphanDirectory(OrphanTracker),
    /// Unlinked pipe, closed after the last full commit.
    OrphanPipe(OrphanTracker),
    /// File that the log itself created and deleted.
    Created,
    /// Unnamed file that was logged once and closed.
    Unnamed,
}

/// A number whose earlier object is about to end, with the totals that remain once it has.
struct Vacated {
    /// Number that the unnamed file takes over.
    inode: u32,
    /// Records that describe the earlier object.
    records: Vec<(u16, Vec<u8>)>,
    /// Free inode total without the earlier object.
    free_inodes: u32,
    /// Free block total without the earlier object.
    free_blocks: u32,
    /// Directory total of the first group without the earlier object.
    directories: u16,
    /// Tracker that has to end up empty.
    orphans: Option<OpenOrphans>,
}

/// Installs the earlier object and describes its end.
/// # Errors
/// Returns fixture mutation, geometry or checksum failures.
fn vacate(fixture: &mut Fixture, earlier: Earlier) -> Result<Vacated> {
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    let free_blocks = fixture_u32(&fixture.disk.filesystem, 1036)?;
    let directories = first_group_directories(&fixture.disk)?;
    let mut vacated = Vacated {
        inode: 100,
        records: Vec::new(),
        free_inodes,
        free_blocks,
        directories,
        orphans: None,
    };
    let other = |image: Vec<u8>| -> Result<Vec<u8>> {
        let mut image = image;
        put(&mut image, 104, &0x5678_u32.to_le_bytes())?;
        Ok(image)
    };
    match earlier {
        Earlier::File | Earlier::OpenFile => {
            let node = NodeId::File(fixture.a);
            vacated.inode = node.inode().as_u32();
            vacated.free_inodes = free_inodes.saturating_add(1);
            vacated.free_blocks = free_blocks.saturating_add(1);
            vacated.records.push((
                5,
                namespace_operand(DirectoryNodeId::ROOT, node, b"concurrent-a"),
            ));
            if earlier == Earlier::OpenFile {
                vacated
                    .records
                    .push((1, added_block(vacated.inode, 1, 1001)?.to_vec()));
                vacated
                    .records
                    .push((6, later_image(&fixture.disk, vacated.inode, 0, 4100)?));
            }
        }
        Earlier::Symlink => {
            vacated.inode = fixture
                .mutate(|pass| {
                    let parent = pass.directory(DirectoryNodeId::ROOT)?;
                    let link = pass.create_symlink(
                        parent,
                        &Ext4Name::new(b"earlier")?,
                        &SymlinkTarget::new(b"target/path")?,
                        NewSymlinkMetadata::new(namespace_owner(), Ext4Permissions::new(0o777)?),
                    )?;
                    Ok(NodeId::Symlink(link.id()))
                })?
                .inode()
                .as_u32();
            vacated
                .records
                .push((5, birth_binding(2, vacated.inode, b"earlier")));
        }
        Earlier::Directory => {
            let (outer, inner) = fixture.mutate(|pass| {
                let root = pass.directory(DirectoryNodeId::ROOT)?;
                let outer = pass.create_directory(
                    root,
                    &Ext4Name::new(b"earlier")?,
                    NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
                )?;
                let inner = pass.create_file(
                    outer,
                    &Ext4Name::new(b"inner")?,
                    NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
                )?;
                Ok((NodeId::Directory(outer.id()), NodeId::File(inner.id())))
            })?;
            vacated.inode = outer.inode().as_u32();
            vacated.records.push((
                5,
                birth_binding(vacated.inode, inner.inode().as_u32(), b"inner"),
            ));
            vacated
                .records
                .push((5, birth_binding(2, vacated.inode, b"earlier")));
        }
        Earlier::Special => {
            vacated.inode = install_special(fixture, b"earlier", 0x1000, 0)?;
            vacated
                .records
                .push((5, birth_binding(2, vacated.inode, b"earlier")));
        }
        Earlier::OrphanFile(tracker)
        | Earlier::OrphanDirectory(tracker)
        | Earlier::OrphanPipe(tracker) => {
            let orphans = open_orphans(fixture, tracker)?;
            vacated.inode = match earlier {
                Earlier::OrphanFile(_) => orphans.file,
                Earlier::OrphanDirectory(_) => orphans.directory,
                _ => orphans.pipe,
            };
            vacated.free_inodes = orphans.free_inodes;
            vacated.free_blocks = orphans.free_blocks;
            vacated.directories = orphans.directories;
            vacated.orphans = Some(orphans);
        }
        Earlier::Created => {
            let binding = birth_binding(2, 100, b"earlier");
            vacated.records.extend([
                (6, other(birth_inode(fixture, 100, BirthKind::File, 1)?)?),
                (1, added_block(100, 1, 1001)?.to_vec()),
                (3, binding.clone()),
                (5, binding),
            ]);
        }
        Earlier::Unnamed => {
            vacated.records.extend([
                (1, added_block(100, 1, 1001)?.to_vec()),
                (6, other(birth_inode(fixture, 100, BirthKind::File, 0)?)?),
            ]);
        }
    }
    Ok(vacated)
}

/// Linux logs a link before the image of its inode, and a file without a name never gets a creation
/// record. Neither may make the number look like it still belongs to the earlier object.
#[test]
fn an_unlogged_creation_takes_over_the_number_of_any_earlier_object() -> Result<()> {
    use OrphanTracker::{Chain, File};
    for earlier in [
        Earlier::File,
        Earlier::OpenFile,
        Earlier::Symlink,
        Earlier::Directory,
        Earlier::Special,
        Earlier::OrphanFile(Chain),
        Earlier::OrphanFile(File),
        Earlier::OrphanDirectory(Chain),
        Earlier::OrphanDirectory(File),
        Earlier::OrphanPipe(Chain),
        Earlier::OrphanPipe(File),
        Earlier::Created,
        Earlier::Unnamed,
    ] {
        // The file is linked at once, logged before its link, never linked, or deleted again. A file
        // created with a name is the control.
        for shape in 0..5 {
            let case = (earlier, shape);
            let mut fixture = Fixture::new()?;
            let root = NodeId::Directory(DirectoryNodeId::ROOT);
            let root_links = fixture
                .read(|pass| pass.load_node_metadata(root))?
                .links_count();
            let vacated = vacate(&mut fixture, earlier)?;
            let id = vacated.inode;
            assert!(!allocated(&fixture.disk, 1000)?);
            put(&mut fixture.disk.filesystem, 1000 * 4096, b"replayed")?;
            let link = birth_binding(2, id, b"linked");
            let transient = birth_binding(2, id, b"transient");
            let add = added_block(id, 0, 1000)?;
            let unnamed = birth_inode(&fixture, id, BirthKind::File, 0)?;
            let named = birth_inode(&fixture, id, BirthKind::File, 1)?;
            let mut records: Vec<(u16, &[u8])> = vacated
                .records
                .iter()
                .map(|(tag, value)| (*tag, value.as_slice()))
                .collect();
            if matches!(shape, 1..=3) {
                records.extend([(1, add.as_slice()), (6, unnamed.as_slice())]);
            }
            match shape {
                0 | 1 => records.extend([
                    (4, link.as_slice()),
                    (4, transient.as_slice()),
                    (5, transient.as_slice()),
                    (1, add.as_slice()),
                    (6, named.as_slice()),
                ]),
                3 => records.extend([
                    (4, transient.as_slice()),
                    (6, named.as_slice()),
                    (5, transient.as_slice()),
                ]),
                4 => records.extend([
                    (6, named.as_slice()),
                    (1, add.as_slice()),
                    (3, link.as_slice()),
                ]),
                _ => {}
            }
            let lasts = u32::from(matches!(shape, 0 | 1 | 4));
            for _ in 0..2 {
                install_delta(&mut fixture, &records)?;
                assert_eq!(replay_both_ways(&mut fixture), Ok(()), "{case:?}");
                if let Some(orphans) = &vacated.orphans {
                    orphans.assert_untracked(&fixture.disk)?;
                }
                assert_eq!(inode_allocated(&fixture.disk, id)?, lasts == 1, "{case:?}");
                assert_eq!(allocated(&fixture.disk, 1000)?, lasts == 1, "{case:?}");
                assert!(!allocated(&fixture.disk, 1001)?, "{case:?}");
                assert_eq!(
                    [
                        fixture_u32(&fixture.disk.filesystem, 1040)?.checked_add(lasts),
                        fixture_u32(&fixture.disk.filesystem, 1036)?.checked_add(lasts),
                    ],
                    [Some(vacated.free_inodes), Some(vacated.free_blocks)],
                    "{case:?}"
                );
                assert_eq!(
                    first_group_directories(&fixture.disk)?,
                    vacated.directories,
                    "{case:?}"
                );
                assert_eq!(
                    fixture
                        .read(|pass| pass.load_node_metadata(root))?
                        .links_count(),
                    root_links,
                    "{case:?}"
                );
                for name in [b"earlier".as_slice(), b"transient", b"linked"] {
                    let found = fixture.read(|pass| {
                        pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(name)?)
                    })?;
                    let ChildLookup::Found(child) = found else {
                        assert!(matches!(found, ChildLookup::NotFound), "{case:?}");
                        assert!(lasts == 0 || name != b"linked", "{case:?}");
                        continue;
                    };
                    assert_eq!((lasts, name), (1, b"linked".as_slice()), "{case:?}");
                    assert_eq!(child.node().inode().as_u32(), id);
                    let NodeId::File(file) = *child.node() else {
                        return Err(Error::WrongInodeKind);
                    };
                    let mut bytes = [0; 8];
                    fixture.read(|pass| {
                        assert_eq!(
                            pass.load_node_metadata(NodeId::File(file))?.links_count(),
                            Ext4LinkCount::new(1)?
                        );
                        pass.read_file(file, FileOffset::ZERO, &mut bytes)
                    })?;
                    assert_eq!(&bytes, b"replayed", "{case:?}");
                }
            }
        }
    }
    Ok(())
}

/// A file that was renamed out of a directory outlives it, also when the number of the removed
/// directory belongs to another object by the end of the log.
#[test]
fn a_file_moved_out_of_a_replaced_directory_survives() -> Result<()> {
    for tag in [3, 4] {
        let mut fixture = Fixture::new()?;
        let vacated = vacate(&mut fixture, Earlier::Directory)?;
        let id = vacated.inode;
        put(&mut fixture.disk.filesystem, 1000 * 4096, b"replayed")?;
        let image = birth_inode(&fixture, 100, BirthKind::File, 1)?;
        let add = added_block(100, 0, 1000)?;
        let inside = birth_binding(id, 100, b"inside");
        let moved = birth_binding(2, 100, b"moved");
        let successor = birth_inode(&fixture, id, BirthKind::Symlink, 1)?;
        let name = birth_binding(2, id, b"successor");
        let mut records: Vec<(u16, &[u8])> = vec![
            (6, &image),
            (1, &add),
            (3, &inside),
            (4, &moved),
            (5, &inside),
        ];
        records.extend(
            vacated
                .records
                .iter()
                .map(|(tag, value)| (*tag, value.as_slice())),
        );
        records.extend([(6, successor.as_slice()), (tag, name.as_slice())]);
        for _ in 0..2 {
            install_delta(&mut fixture, &records)?;
            replay_both_ways(&mut fixture)?;
            let mut lookup = |name: &[u8]| {
                fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(name)?))
            };
            let ChildLookup::Found(child) = lookup(b"successor")? else {
                return Err(Error::DirectoryEntryNotFound);
            };
            assert_eq!(child.node().inode().as_u32(), id);
            let ChildLookup::Found(child) = lookup(b"moved")? else {
                return Err(Error::DirectoryEntryNotFound);
            };
            let NodeId::File(file) = *child.node() else {
                return Err(Error::WrongInodeKind);
            };
            let mut bytes = [0; 8];
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?;
            assert_eq!(&bytes, b"replayed");
            assert_eq!(
                [
                    fixture_u32(&fixture.disk.filesystem, 1040)?.checked_add(2),
                    fixture_u32(&fixture.disk.filesystem, 1036)?.checked_add(1),
                ],
                [Some(vacated.free_inodes), Some(vacated.free_blocks)]
            );
        }
    }
    Ok(())
}
