//! Namespace and metadata mutations with link and ownership invariants.

use super::{xattr::NAMED_ACL, *};
use ext4_core::{Ext4ProjectId, ProjectAttributes};

#[test]
fn linear_directory_converts_to_one_or_two_htree_leaves_without_losing_bindings() -> Result<()> {
    // Fifteen 264-byte records leave 124 bytes in a checksummed leaf. A 116-byte
    // name fills it exactly, while one more byte requires an additional leaf.
    for (added_len, expected_size) in [(95, 8192), (116, 8192), (117, 12288), (255, 12288)] {
        let mut fixture = Fixture::new()?;
        let root = DirectoryNodeId::ROOT;
        let directory = fixture.mutate(|pass| {
            let root = pass.directory(root)?;
            pass.create_directory(
                root,
                &Ext4Name::new(b"convert-index")?,
                NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
            )
            .map(|directory| directory.id())
        })?;
        let names = (b'a'..=b'o')
            .map(|byte| Ext4Name::new(&[byte; 255]))
            .collect::<Result<Vec<_>>>()?;
        let files = fixture.mutate(|pass| {
            let directory = pass.directory(directory)?;
            let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
            let mut files = Vec::new();
            for name in &names {
                files.push(pass.create_file(directory, name, metadata)?.id());
            }
            Ok(files)
        })?;
        let node = NodeId::Directory(directory);
        let inode = fixture_inode_offset(&fixture.disk, node)?;
        let flags = inode.checked_add(32).ok_or(Error::ArithmeticOverflow)?;
        assert_eq!(fixture_u32(&fixture.disk.filesystem, flags)? & 0x1000, 0);
        assert_eq!(
            fixture
                .read(|pass| pass.load_node_metadata(node))?
                .size()
                .bytes(),
            4096
        );

        let added = Ext4Name::new(&vec![b'z'; added_len])?;
        let added_file = fixture.mutate(|pass| {
            let directory = pass.directory(directory)?;
            pass.create_file(
                directory,
                &added,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )
            .map(|file| file.id())
        })?;
        fixture.remount()?;
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, flags)? & 0x1000,
            0x1000
        );
        assert_eq!(
            fixture
                .read(|pass| pass.load_node_metadata(node))?
                .size()
                .bytes(),
            expected_size
        );

        for (name, file) in names
            .iter()
            .zip(files.iter().copied())
            .chain(core::iter::once((&added, added_file)))
        {
            assert!(matches!(
                fixture.read(|pass| pass.lookup_child(directory, name))?,
                ChildLookup::Found(child) if *child.node() == NodeId::File(file)
            ));
        }
        let mut reader = DirectoryReader::new(directory, DirectoryScanCursor::start());
        for (name, target) in [
            (b".".as_slice(), node),
            (b"..".as_slice(), NodeId::Directory(root)),
        ] {
            let query = Ext4Name::new(name)?;
            assert!(matches!(
                fixture.read(|pass| pass.lookup_child(directory, &query))?,
                ChildLookup::Found(child) if *child.node() == target && child.name() == &query
            ));
            let entry = fixture
                .read(|pass| pass.next_directory_entry(&mut reader))?
                .ok_or(Error::InvalidDirectoryEntry)?;
            assert_eq!(entry.entry().name().bytes(), name);
            assert_eq!(entry.entry().target(), DirectoryEntryTarget::Node(target));
        }
        let dot_prefixed_miss = Ext4Name::new(b"...missing")?;
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(directory, &dot_prefixed_miss))?,
            ChildLookup::NotFound
        ));
        let mut seen = alloc::collections::BTreeSet::new();
        while let Some(entry) = fixture.read(|pass| pass.next_directory_entry(&mut reader))? {
            assert!(seen.insert(entry.entry().name().bytes().to_vec()));
        }
        assert_eq!(seen.len(), 16);
        assert!(
            names
                .iter()
                .chain(core::iter::once(&added))
                .all(|name| seen.contains(name.bytes()))
        );

        let alias = Ext4Name::new(b"indexed-target-alias")?;
        let target = HardLinkNodeId::File(added_file);
        fixture.mutate(|pass| {
            let root = pass.directory(root)?;
            let source = pass.hard_link_source(target)?;
            pass.create_hard_link(source, root, &alias, NamespaceDestination::Vacant)
        })?;
        fixture.remount()?;
        let links = fixture.read(|pass| pass.read_hard_links(target))?;
        assert!(
            links
                .entries()
                .iter()
                .map(|link| (link.parent(), link.name()))
                .eq([(root, &alias), (directory, &added)])
        );
    }
    Ok(())
}

#[test]
fn a_full_htree_root_grows_into_interior_nodes_without_losing_bindings() -> Result<()> {
    // Small blocks need few names to fill the root and then one of its interior nodes.
    const BLOCK: usize = 1024;
    let mut disk = Disk::fixture();
    disk.filesystem =
        include_bytes!("../../../../tools/xtask/fixtures/journal/external-1k-v2-32.filesystem.img")
            .to_vec();
    disk.journal =
        include_bytes!("../../../../tools/xtask/fixtures/journal/external-1k-v2-32.journal.img")
            .to_vec();
    let mut fixture = Fixture::from_disk(disk)?;
    let file = fixture.a;
    let directory = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.create_directory(
            root,
            &Ext4Name::new(b"grown-index")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )
        .map(|directory| directory.id())
    })?;
    // The fixture has 256-byte inodes and the descriptor of group zero at byte 2048.
    let inode = usize::try_from(fixture_u32(&fixture.disk.filesystem, 2048 + 8)?)
        .ok()
        .zip(usize::try_from(NodeId::Directory(directory).inode().as_u32()).ok())
        .and_then(|(table, number)| {
            table
                .checked_mul(BLOCK)?
                .checked_add(number.checked_sub(1)?.checked_mul(256)?)
        })
        .ok_or(Error::DeviceRange)?;
    let field = |base: usize, offset: usize| base.checked_add(offset).ok_or(Error::DeviceRange);
    // An eight-byte checksum record follows each table.
    let limit = |header: usize| {
        BLOCK
            .checked_sub(header)
            .and_then(|bytes| bytes.checked_sub(8))
            .map(|bytes| bytes / 8)
            .ok_or(Error::DeviceRange)
    };
    let half = |disk: &Disk, offset: usize| -> Result<usize> {
        usize::try_from(fixture_u32(&disk.filesystem, offset)? & 0xffff)
            .map_err(|_| Error::DeviceRange)
    };

    let mut names = Vec::new();
    let mut nodes = 0;
    while nodes < 3 {
        assert!(
            names.len() < 1024,
            "the directory never grew a third interior node"
        );
        let name = Ext4Name::new(alloc::format!("{:0255}", names.len()).as_bytes())?;
        fixture.mutate(|pass| {
            let source = pass.hard_link_source(HardLinkNodeId::File(file))?;
            let directory = pass.directory(directory)?;
            pass.create_hard_link(source, directory, &name, NamespaceDestination::Vacant)
        })?;
        names.push(name);

        let disk = &fixture.disk;
        // The extents of this directory stay few enough to fit its inode.
        assert_eq!(half(disk, field(inode, 40)?)?, 0xf30a);
        assert_eq!(fixture_u32(&disk.filesystem, field(inode, 44)?)? >> 16, 0);
        let mut extents = Vec::new();
        for extent in 0..half(disk, field(inode, 42)?)? {
            let record = extent
                .checked_mul(12)
                .and_then(|offset| offset.checked_add(52))
                .and_then(|offset| offset.checked_add(inode))
                .ok_or(Error::DeviceRange)?;
            extents.push((
                fixture_u32(&disk.filesystem, record)?,
                fixture_u32(&disk.filesystem, field(record, 8)?)?,
            ));
        }
        let address = |logical: u32| {
            extents
                .iter()
                .rev()
                .find(|(first, _physical)| *first <= logical)
                .and_then(|(first, physical)| physical.checked_add(logical.checked_sub(*first)?))
                .and_then(|physical| usize::try_from(physical).ok())
                .and_then(|physical| physical.checked_mul(BLOCK))
                .ok_or(Error::DeviceRange)
        };
        let root = address(0)?;
        if fixture_u32(&disk.filesystem, field(inode, 32)?)? & 0x1000 == 0
            || half(disk, field(root, 0x1e)?)? == 0
        {
            continue;
        }
        assert_eq!(half(disk, field(root, 0x1e)?)?, 1);
        assert_eq!(half(disk, field(root, 0x20)?)?, limit(0x20)?);
        nodes = half(disk, field(root, 0x22)?)?;
        for entry in 0..nodes {
            let child = entry
                .checked_mul(8)
                .and_then(|offset| offset.checked_add(0x24))
                .ok_or(Error::DeviceRange)?;
            let node = address(fixture_u32(&disk.filesystem, field(root, child)?)?)?;
            assert_eq!(half(disk, field(node, 8)?)?, limit(8)?);
            assert!((1..=limit(8)?).contains(&half(disk, field(node, 10)?)?));
        }
    }

    fixture.remount()?;
    for name in &names {
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(directory, name))?,
            ChildLookup::Found(child) if *child.node() == NodeId::File(file)
        ));
    }
    let mut reader = DirectoryReader::new(directory, DirectoryScanCursor::start());
    let mut listed = alloc::collections::BTreeSet::new();
    while let Some(entry) = fixture.read(|pass| pass.next_directory_entry(&mut reader))? {
        assert!(listed.insert(entry.entry().name().bytes().to_vec()));
    }
    assert_eq!(listed.len(), names.len().saturating_add(2));
    assert!(names.iter().all(|name| listed.contains(name.bytes())));
    Ok(())
}

#[test]
fn staged_full_linear_directory_converts_without_losing_bindings() -> Result<()> {
    for (added_len, expected_size) in [(116, 8192), (117, 12288)] {
        let mut fixture = Fixture::new()?;
        let directory = fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            pass.create_directory(
                root,
                &Ext4Name::new(b"staged-index-conversion")?,
                NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
            )
            .map(|directory| directory.id())
        })?;
        let names = (b'a'..=b'o')
            .map(|byte| Ext4Name::new(&[byte; 255]))
            .chain(core::iter::once(Ext4Name::new(&vec![b'z'; added_len])))
            .collect::<Result<Vec<_>>>()?;
        let files = fixture.mutate(|pass| {
            let directory = pass.directory(directory)?;
            let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
            let mut files = Vec::new();
            for name in &names {
                files.push(pass.create_file(directory, name, metadata)?.id());
            }
            Ok(files)
        })?;

        fixture.remount()?;
        let node = NodeId::Directory(directory);
        let flags = fixture_inode_offset(&fixture.disk, node)?
            .checked_add(32)
            .ok_or(Error::ArithmeticOverflow)?;
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, flags)? & 0x1000,
            0x1000
        );
        assert_eq!(
            fixture
                .read(|pass| pass.load_node_metadata(node))?
                .size()
                .bytes(),
            expected_size
        );
        for (name, id) in names.iter().zip(files) {
            assert!(matches!(
                fixture.read(|pass| pass.lookup_child(directory, name))?,
                ChildLookup::Found(child) if *child.node() == NodeId::File(id)
            ));
        }
    }
    Ok(())
}

#[test]
fn replacements_select_distinct_staged_victims_and_survive_remount() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let root = DirectoryNodeId::ROOT;
    let file_name = Ext4Name::new(b"replace-file")?;
    let hard_link_name = Ext4Name::new(b"replace-hard-link")?;
    let symlink_name = Ext4Name::new(b"replace-symlink")?;
    let rename_name = Ext4Name::new(b"replace-rename")?;
    let target = SymlinkTarget::new(b"replace-file")?;
    let (file, symlink) = fixture.mutate(|pass| {
        let parent = pass.directory(root)?;
        let file_metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let symlink_metadata =
            NewSymlinkMetadata::new(namespace_owner(), Ext4Permissions::new(0o777)?);
        let file = pass.create_file(parent, &file_name, file_metadata)?;
        pass.write_file_range(file, FileOffset::ZERO, b"contents")?;
        pass.create_symlink(parent, &hard_link_name, &target, symlink_metadata)?;
        let symlink = pass.create_symlink(parent, &symlink_name, &target, symlink_metadata)?;
        pass.create_file(parent, &rename_name, file_metadata)?;

        let source = pass.hard_link_source(HardLinkNodeId::File(file.id()))?;
        pass.create_hard_link(
            source,
            parent,
            &hard_link_name,
            NamespaceDestination::Replace {
                existing_name: &hard_link_name,
            },
        )?;
        pass.rename_child(
            parent,
            &symlink_name,
            parent,
            &rename_name,
            NamespaceDestination::Replace {
                existing_name: &rename_name,
            },
        )?;
        Ok((file.id(), symlink.id()))
    })?;

    fixture.remount()?;
    for (name, expected) in [
        (&file_name, NodeId::File(file)),
        (&hard_link_name, NodeId::File(file)),
        (&rename_name, NodeId::Symlink(symlink)),
    ] {
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(root, name))?,
            ChildLookup::Found(child) if *child.node() == expected
        ));
    }
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(root, &symlink_name))?,
        ChildLookup::NotFound
    ));
    assert_eq!(
        fixture
            .read(|pass| pass.load_node_metadata(NodeId::File(file)))?
            .links_count(),
        Ext4LinkCount::TWO
    );
    let mut bytes = [0; 8];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?,
        ReadBytes::from_usize(8)
    );
    assert_eq!(bytes, *b"contents");
    assert_eq!(
        fixture.read(|pass| pass.read_symlink(symlink))?,
        target.bytes()
    );
    Ok(())
}

#[test]
fn project_boundaries_inherit_and_survive_remount() -> Result<()> {
    let mut fixture = Fixture::new()?;
    fixture.disk.enable_ro_compatible_feature(0x2000)?;
    fixture.remount()?;
    let container_name = Ext4Name::new(b"project")?;
    let new_name = Ext4Name::new(b"new")?;
    let outside_name = Ext4Name::new(b"outside")?;
    let moved_name = Ext4Name::new(b"moved")?;
    let symlink_name = Ext4Name::new(b"project-link")?;
    let target = SymlinkTarget::new(new_name.bytes())?;
    let project = ProjectAttributes {
        id: Ext4ProjectId::from_u32(98_771),
        inherit: true,
    };
    let (container, child, outside, symlink) = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let directory_meta =
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?);
        let directory = pass.create_directory(root, &container_name, directory_meta)?;
        let directory_node = pass.node(NodeId::Directory(directory.id()))?;
        pass.edit_project(
            directory_node,
            ProjectEdit {
                id: Some(project.id),
                inherit: Some(project.inherit),
            },
        )?;
        let child = pass.create_file(directory, &new_name, metadata)?;
        let directory_child = pass.create_directory(directory, &moved_name, directory_meta)?;
        let outside = pass.create_file(root, &outside_name, metadata)?;
        let symlink = pass.create_symlink(
            directory,
            &symlink_name,
            &target,
            NewSymlinkMetadata::new(namespace_owner(), Ext4Permissions::new(0o777)?),
        )?;
        Ok((directory_child.id(), child.id(), outside.id(), symlink.id()))
    })?;
    fixture.remount()?;
    assert_eq!(
        fixture
            .read(|pass| pass.inode_attributes(NodeId::Directory(container)))?
            .project(),
        Some(project)
    );
    assert_eq!(
        fixture
            .read(|pass| pass.inode_attributes(NodeId::File(child)))?
            .project(),
        Some(ProjectAttributes {
            id: project.id,
            inherit: false
        })
    );
    fixture.read(|pass| {
        assert_eq!(
            pass.inode_attributes(NodeId::Symlink(symlink))?.project(),
            Some(ProjectAttributes {
                id: project.id,
                inherit: false,
            })
        );
        assert_eq!(pass.read_symlink(symlink)?, target.bytes());
        Ok(())
    })?;
    let rename = fixture.mutate(|pass| {
        let source = pass.directory(DirectoryNodeId::ROOT)?;
        let target = pass.directory(container)?;
        pass.rename_child(
            source,
            &outside_name,
            target,
            &moved_name,
            NamespaceDestination::Vacant,
        )
    });
    assert_eq!(rename, Err(Error::ProjectBoundary));
    let link = fixture.mutate(|pass| {
        let source = pass.hard_link_source(HardLinkNodeId::File(outside))?;
        let target = pass.directory(container)?;
        pass.create_hard_link(source, target, &moved_name, NamespaceDestination::Vacant)
    });
    assert_eq!(link, Err(Error::ProjectBoundary));
    assert_eq!(
        fixture
            .read(|pass| pass.inode_attributes(NodeId::File(outside)))?
            .project(),
        Some(ProjectAttributes {
            id: Ext4ProjectId::DEFAULT_PROJECT,
            inherit: false
        })
    );
    Ok(())
}

#[test]
fn directory_enumeration_preserves_special_inodes_and_following_entries() -> Result<()> {
    const SPECIAL: [(&[u8], u16, u8, SpecialInodeKind); 4] = [
        (b"pipe", 0o10644, 5, SpecialInodeKind::Fifo),
        (b"socket", 0o140644, 6, SpecialInodeKind::Socket),
        (b"character", 0o20644, 3, SpecialInodeKind::CharacterDevice),
        (b"block", 0o60644, 4, SpecialInodeKind::BlockDevice),
    ];
    let mut fixture = Fixture::new()?;
    let root = DirectoryNodeId::ROOT;
    let trailing_name = Ext4Name::new(b"after-special")?;
    let (nodes, trailing) = fixture.mutate(|pass| {
        let directory = pass.directory(root)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let mut nodes = Vec::new();
        for (name, ..) in SPECIAL {
            nodes.push(
                pass.create_file(directory, &Ext4Name::new(name)?, metadata)?
                    .id(),
            );
        }
        let trailing = pass.create_file(directory, &trailing_name, metadata)?.id();
        Ok((nodes, trailing))
    })?;
    for (file, (_, mode, _, kind)) in nodes.iter().copied().zip(SPECIAL) {
        let node = NodeId::File(file);
        let offset = fixture_inode_offset(&fixture.disk, node)?;
        let record = fixture
            .disk
            .filesystem
            .get_mut(offset..)
            .ok_or(Error::InvalidInode)?;
        for (byte, value) in record.iter_mut().zip(mode.to_le_bytes()) {
            *byte = value;
        }
        let block = record.get_mut(40..100).ok_or(Error::InvalidInode)?;
        block.fill(0);
        if matches!(
            kind,
            SpecialInodeKind::BlockDevice | SpecialInodeKind::CharacterDevice
        ) {
            // The legacy rdev encoding of major 1, minor 3 occupies the first i_block word.
            for (byte, value) in block.iter_mut().zip(0x0103_u32.to_le_bytes()) {
                *byte = value;
            }
        }
        fixture.disk.encode_inode(node, 0, None)?;
    }
    let root_record = fixture_inode_offset(&fixture.disk, NodeId::Directory(root))?;
    let root_bytes = fixture
        .disk
        .filesystem
        .get(root_record..)
        .ok_or(Error::InvalidInode)?;
    assert_eq!(fixture_u32(root_bytes, 32)? & 0x1000, 0);
    let block = usize::try_from(fixture_u32(root_bytes, 60)?)
        .ok()
        .and_then(|address| address.checked_mul(4096))
        .ok_or(Error::DeviceRange)?;
    let uuid = fixture
        .disk
        .filesystem
        .get(1128..1144)
        .ok_or(Error::InvalidSuperblock)?;
    let generation = root_bytes.get(100..104).ok_or(Error::InvalidInode)?;
    let seed = fixture_crc32c(
        fixture_crc32c(fixture_crc32c(u32::MAX, uuid), &2_u32.to_le_bytes()),
        generation,
    );
    let directory_block = fixture
        .disk
        .filesystem
        .get_mut(block..)
        .and_then(|bytes| bytes.get_mut(..4096))
        .ok_or(Error::InvalidDirectoryEntry)?;
    let (entries, tail) = directory_block
        .split_at_mut_checked(4096 - 12)
        .ok_or(Error::InvalidDirectoryEntry)?;
    let mut remaining = &mut *entries;
    while !remaining.is_empty() {
        let header = remaining
            .first_chunk::<8>()
            .ok_or(Error::InvalidDirectoryEntry)?;
        let [_, _, _, _, len_lo, len_hi, name_len, _] = *header;
        let length = usize::from(u16::from_le_bytes([len_lo, len_hi]));
        let (record, rest) = remaining
            .split_at_mut_checked(length)
            .ok_or(Error::InvalidDirectoryEntry)?;
        let name = record
            .get(8..8 + usize::from(name_len))
            .ok_or(Error::InvalidDirectoryEntry)?;
        if let Some((_, _, file_type, _)) =
            SPECIAL.iter().find(|(entry_name, ..)| *entry_name == name)
        {
            *record.get_mut(7).ok_or(Error::InvalidDirectoryEntry)? = *file_type;
        }
        remaining = rest;
    }
    for (byte, value) in tail
        .iter_mut()
        .skip(8)
        .zip(fixture_crc32c(seed, entries).to_le_bytes())
    {
        *byte = value;
    }
    fixture.remount()?;

    let mut reader = DirectoryReader::new(root, DirectoryScanCursor::start());
    let mut listed = Vec::new();
    let mut trailing_seen = false;
    while let Some(scanned) = fixture.read(|pass| pass.next_directory_entry(&mut reader))? {
        let entry = scanned.into_entry();
        match entry.target() {
            DirectoryEntryTarget::Special(inode) => {
                let expected = SPECIAL
                    .iter()
                    .zip(&nodes)
                    .find(|((name, ..), _)| *name == entry.name().bytes())
                    .ok_or(Error::InvalidDirectoryEntry)?;
                let ((_, _, _, kind), file) = expected;
                assert_eq!(inode.kind(), *kind);
                assert_eq!(inode.inode(), NodeId::File(*file).inode());
                listed.push(inode.kind());
            }
            DirectoryEntryTarget::Node(node) if node == NodeId::File(trailing) => {
                assert_eq!(listed.len(), SPECIAL.len());
                trailing_seen = true;
            }
            DirectoryEntryTarget::Node(_) => {}
        }
    }
    assert_eq!(listed, SPECIAL.map(|(_, _, _, kind)| kind));
    assert!(trailing_seen);
    for ((name, _, _, kind), file) in SPECIAL.iter().zip(&nodes) {
        let ChildLookup::Special(inode) =
            fixture.read(|pass| pass.lookup_child(root, &Ext4Name::new(name)?))?
        else {
            return Err(Error::InvalidDirectoryEntry);
        };
        assert_eq!(inode.kind(), *kind);
        assert_eq!(inode.inode(), NodeId::File(*file).inode());
    }
    assert_eq!(
        fixture
            .read(|pass| pass.read_hard_links(HardLinkNodeId::File(trailing)))?
            .entries()
            .len(),
        1
    );
    Ok(())
}

#[test]
fn single_entry_pages_match_continuous_linear_scans_across_blocks() -> Result<()> {
    // Select an ordinary non-indexed filesystem so growth appends a second linear block.
    let mut disk = Disk::fixture();
    let features = fixture_u32(&disk.filesystem, 1116)? & !0x0020;
    *disk
        .filesystem
        .get_mut(1116..1120)
        .and_then(|word| word.first_chunk_mut::<4>())
        .ok_or(Error::InvalidSuperblock)? = features.to_le_bytes();
    let checksum = fixture_crc32c(
        u32::MAX,
        disk.filesystem
            .get(1024..2044)
            .ok_or(Error::InvalidSuperblock)?,
    );
    *disk
        .filesystem
        .get_mut(2044..2048)
        .and_then(|word| word.first_chunk_mut::<4>())
        .ok_or(Error::InvalidSuperblock)? = checksum.to_le_bytes();
    let mut fixture = Fixture::from_disk(disk)?;
    let root = DirectoryNodeId::ROOT;
    let bindings = fixture.mutate(|pass| {
        let directory = pass.directory(root)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let mut bindings = Vec::new();
        for byte in b'a'..=b't' {
            let name = Ext4Name::new(&[byte; 255])?;
            let file = pass.create_file(directory, &name, metadata)?;
            bindings.push((name, file.id()));
        }
        Ok(bindings)
    })?;
    fixture.remount()?;
    let offset = fixture_inode_offset(&fixture.disk, NodeId::Directory(root))?;
    let record = fixture
        .disk
        .filesystem
        .get(offset..)
        .ok_or(Error::InvalidInode)?;
    assert_eq!(fixture_u32(record, 32)? & 0x1000, 0);
    assert_eq!(fixture_u32(record, 4)?, 8192);
    check_warm_linear_name_lookup(&mut fixture, root, &bindings)?;
    let mut walk = DirectoryReader::new(root, DirectoryScanCursor::start());
    let mut remaining = bindings.iter();
    for _ in 0..32 {
        let mut page = DirectoryReader::new(root, *walk.cursor());
        let single = fixture.read(|pass| pass.next_directory_entry(&mut page))?;
        let continuous = fixture.read(|pass| pass.next_directory_entry(&mut walk))?;
        assert_eq!(single, continuous);
        let Some(scanned) = single else {
            assert!(remaining.next().is_none());
            return Ok(());
        };
        if scanned.entry().name().bytes().len() == 255 {
            let (name, file) = remaining.next().ok_or(Error::InvalidDirectoryEntry)?;
            assert_eq!(scanned.entry().name(), name);
            assert_eq!(
                scanned.entry().target(),
                DirectoryEntryTarget::Node(NodeId::File(*file))
            );
        }
    }
    Err(Error::InvalidDirectoryEntry)
}

/// Exercises cold registration and subsequent warm queries in the same observing read pass.
/// # Errors
/// Propagates allocation, lookup or fixture admission failures.
/// # Panics
/// Panics if identity, stored spelling or the miss differs across the cache boundary.
fn check_warm_linear_name_lookup(
    fixture: &mut Fixture,
    directory: DirectoryNodeId,
    bindings: &[(Ext4Name, FileNodeId)],
) -> Result<()> {
    let (name, file) = bindings.last().ok_or(Error::InvalidDirectoryEntry)?;
    let (first_name, first_file) = bindings.first().ok_or(Error::InvalidDirectoryEntry)?;
    let absent = Ext4Name::new(&[b'z'; 255])?;
    let effects = fixture.disk.storage_effects;

    fixture.read(|pass| {
        let cold = pass.lookup_child(directory, name)?;
        let warm = pass.lookup_child(directory, name)?;
        let missing = pass.lookup_child(directory, &absent)?;
        let first = pass.lookup_child(directory, first_name)?;
        assert!(matches!(cold, ChildLookup::Found(child)
                if child.name() == name && *child.node() == NodeId::File(*file)));
        assert!(matches!(warm, ChildLookup::Found(child)
                if child.name() == name && *child.node() == NodeId::File(*file)));
        assert!(matches!(missing, ChildLookup::NotFound));
        assert!(matches!(first, ChildLookup::Found(child)
                if child.name() == first_name && *child.node() == NodeId::File(*first_file)));
        Ok(())
    })?;
    assert_eq!(fixture.disk.storage_effects, effects);
    Ok(())
}

#[test]
fn linear_directory_resumes_each_entry_from_saved_cursor() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let root = DirectoryNodeId::ROOT;
    let names: [&[u8]; 3] = [b"paged-alpha", b"paged-beta", b"paged-gamma"];
    fixture.mutate(|pass| {
        let directory = pass.directory(root)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        for name in names {
            pass.create_file(directory, &Ext4Name::new(name)?, metadata)?;
        }
        Ok(())
    })?;
    let root_record = fixture_inode_offset(&fixture.disk, NodeId::Directory(root))?;
    let root_bytes = fixture
        .disk
        .filesystem
        .get(root_record..)
        .ok_or(Error::InvalidInode)?;
    assert_eq!(fixture_u32(root_bytes, 32)? & 0x0008_1000, 0x0008_0000);

    let mut cursor = DirectoryScanCursor::start();
    let mut seen = Vec::new();
    for _ in 0..16 {
        let mut reader = DirectoryReader::new(root, cursor);
        let Some(scanned) = fixture.read(|pass| pass.next_directory_entry(&mut reader))? else {
            assert_eq!(seen, names);
            return Ok(());
        };
        assert_eq!(scanned.ordinal(), cursor.ordinal());
        let next = *scanned.next_cursor();
        assert_eq!(
            next.ordinal(),
            cursor
                .ordinal()
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?,
        );
        cursor = next;
        if let Some(name) = names
            .into_iter()
            .find(|name| *name == scanned.entry().name().bytes())
        {
            seen.push(name);
        }
    }
    Err(Error::InvalidDirectoryEntry)
}

#[test]
fn registered_linear_directory_pages_match_disabled_cache() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let root = DirectoryNodeId::ROOT;
    let names = [
        Ext4Name::new(b"cache-alpha")?,
        Ext4Name::new(&[b'q'; 255])?,
        Ext4Name::new("cache-候補".as_bytes())?,
        Ext4Name::new(b"cache-next-table")?,
        Ext4Name::new(b"cache-follow-in-table")?,
    ];
    let ids = fixture.mutate(|pass| {
        let directory = pass.directory(root)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let mut ids = Vec::new();
        for name in &names {
            ids.push(pass.create_file(directory, name, metadata)?.id());
        }
        Ok(ids)
    })?;
    fixture.remount()?;
    let block = fitting_linear_root_block(&fixture.disk)?;
    let inode = fixture_inode_offset(&fixture.disk, NodeId::Directory(root))?;
    let flags = inode.checked_add(32).ok_or(Error::ArithmeticOverflow)?;
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, flags)? & 0x4010_1800,
        0
    );
    assert_eq!(fixture.epoch.geometry().block_size().bytes(), 4096);
    let [first_id, _, _, next_id, adjacent_id] = ids.as_slice() else {
        return Err(Error::InvalidInode);
    };
    let [first_name, _, _, late_name, _] = &names;
    let expected = [(first_name, *first_id), (late_name, *next_id)];
    let first = fixture_inode_offset(&fixture.disk, NodeId::File(*first_id))?;
    let next = fixture_inode_offset(&fixture.disk, NodeId::File(*next_id))?;
    let adjacent = fixture_inode_offset(&fixture.disk, NodeId::File(*adjacent_id))?;
    // The later two targets occupy the next inode-table block, not the parent's.
    assert_eq!(inode / 4096, first / 4096);
    assert_ne!(inode / 4096, next / 4096);
    assert_eq!(next / 4096, adjacent / 4096);
    assert_eq!(next.checked_add(256), Some(adjacent));

    let effects = fixture.disk.storage_effects;
    let (registered, end) = resumed_linear_pages(&mut fixture, root)?;
    let sought = registered
        .iter()
        .find(|record| record.entry().name().bytes().len() == 255)
        .ok_or(Error::InvalidDirectoryEntry)?;
    let mut seek = DirectoryScanCursor::start();
    seek.seek_ordinal(sought.ordinal());
    let mut reader = DirectoryReader::new(root, seek);
    assert_eq!(
        fixture
            .read(|pass| pass.next_directory_entry(&mut reader))?
            .as_ref(),
        Some(sought)
    );
    assert_eq!(reader.cursor(), sought.next_cursor());
    assert_linear_lookups(&mut fixture, root, expected)?;

    fixture.cache = MetadataCache::default();
    let (disabled, disabled_end) = resumed_linear_pages(&mut fixture, root)?;
    let mut reader = DirectoryReader::new(root, seek);
    assert_eq!(
        fixture
            .read(|pass| pass.next_directory_entry(&mut reader))?
            .as_ref(),
        Some(sought)
    );
    assert_eq!(reader.cursor(), sought.next_cursor());
    assert_eq!(registered, disabled);
    assert_eq!(end, disabled_end);
    assert_linear_lookups(&mut fixture, root, expected)?;
    assert_eq!(fitting_linear_root_block(&fixture.disk)?, block);
    assert_eq!(fixture.disk.storage_effects, effects);

    let mut expected = names.iter().zip(ids);
    for record in &registered {
        if names.contains(record.entry().name()) {
            let (name, file) = expected.next().ok_or(Error::InvalidDirectoryEntry)?;
            assert_eq!(record.entry().name(), name);
            assert_eq!(
                record.entry().target(),
                DirectoryEntryTarget::Node(NodeId::File(file))
            );
        }
    }
    assert!(expected.next().is_none());
    Ok(())
}

/// Verifies ordinary file results regardless of cache state, including a true miss.
/// # Errors
/// Returns an underlying lookup error or a missing expected file.
/// # Panics
/// Panics when the parent, stored spelling, typed file identity or miss result differs.
fn assert_linear_lookups(
    fixture: &mut Fixture,
    root: DirectoryNodeId,
    targets: [(&Ext4Name, FileNodeId); 2],
) -> Result<()> {
    for (name, node) in targets {
        let ChildLookup::Found(found) = fixture.read(|pass| pass.lookup_child(root, name))? else {
            return Err(Error::DirectoryEntryNotFound);
        };
        assert_eq!(found.parent(), root);
        assert_eq!(found.name(), name);
        assert_eq!(found.node(), &NodeId::File(node));
    }
    let missing = Ext4Name::new(b"cache-missing-normal")?;
    assert_eq!(
        fixture.read(|pass| pass.lookup_child(root, &missing))?,
        ChildLookup::NotFound
    );
    Ok(())
}

/// Restarts each page at the prior owned cursor, including a second read at the terminal cursor.
/// # Errors
/// Returns the underlying scan failure or a fixture that does not finish in the bounded page count.
/// # Panics
/// If the records, live ordinal or terminal observation do not agree.
fn resumed_linear_pages(
    fixture: &mut Fixture,
    directory: DirectoryNodeId,
) -> Result<(Vec<ScannedDirectoryEntry>, DirectoryScanCursor)> {
    let mut cursor = DirectoryScanCursor::start();
    let mut entries = Vec::new();
    for _ in 0..16 {
        let mut reader = DirectoryReader::new(directory, cursor);
        let page = fixture.read(|pass| pass.next_directory_entry(&mut reader))?;
        let Some(record) = page else {
            let end = *reader.cursor();
            assert_eq!(end.ordinal(), cursor.ordinal());
            let mut terminal = DirectoryReader::new(directory, end);
            assert!(
                fixture
                    .read(|pass| pass.next_directory_entry(&mut terminal))?
                    .is_none()
            );
            assert_eq!(terminal.cursor(), &end);
            return Ok((entries, end));
        };
        assert_eq!(record.ordinal(), cursor.ordinal());
        cursor = *record.next_cursor();
        assert_eq!(reader.cursor(), &cursor);
        assert_eq!(
            cursor.ordinal(),
            u64::try_from(entries.len())
                .map_err(|_| Error::ArithmeticOverflow)?
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?
        );
        entries.push(record);
    }
    Err(Error::InvalidDirectoryEntry)
}

#[test]
fn bytewise_linear_lookup_observes_staged_rename_and_remounted_bindings() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let root = DirectoryNodeId::ROOT;
    let first = Ext4Name::new(b"linear-first")?;
    let middle = Ext4Name::new(b"linear-middle")?;
    let last = Ext4Name::new(b"linear-last")?;
    let renamed = Ext4Name::new(b"linear-MIDDLE")?;
    let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
    let (first_id, middle_id, last_id) = fixture.mutate(|pass| {
        let directory = pass.directory(root)?;
        let first_id = pass.create_file(directory, &first, metadata)?.id();
        let middle_id = pass.create_file(directory, &middle, metadata)?.id();
        let last_id = pass.create_file(directory, &last, metadata)?.id();
        pass.rename_child(
            directory,
            &middle,
            directory,
            &renamed,
            NamespaceDestination::Vacant,
        )?;
        Ok((first_id, middle_id, last_id))
    })?;
    fixture.remount()?;
    for (name, file) in [(&first, first_id), (&renamed, middle_id), (&last, last_id)] {
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(root, name))?,
            ChildLookup::Found(child) if *child.node() == NodeId::File(file)
        ));
    }
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(root, &middle))?,
        ChildLookup::NotFound
    ));
    assert_eq!(
        fixture.mutate(|pass| {
            let directory = pass.directory(root)?;
            pass.create_file(directory, &renamed, metadata)
                .map(|_file| ())
        }),
        Err(Error::NameAlreadyExists)
    );
    Ok(())
}

#[test]
fn fitting_linear_rename_publishes_the_same_binding_with_or_without_a_cache() -> Result<()> {
    let root = DirectoryNodeId::ROOT;
    let original = Ext4Name::new(b"concurrent-a")?;
    let renamed = Ext4Name::new(b"concurrent-A")?;
    for registered in [true, false] {
        let mut fixture = Fixture::new()?;
        fixture.remount()?;
        fixture.cache = if registered {
            MetadataCache::try_new(&fixture.epoch)?
        } else {
            MetadataCache::default()
        };
        let file = fixture.a;
        let block = fitting_linear_root_block(&fixture.disk)?;
        let free = fixture.epoch.geometry().free_cluster_count();
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(root, &original))?,
            ChildLookup::Found(child) if *child.node() == NodeId::File(file)
        ));
        commit_fitting_linear_rename(&mut fixture, &original, &renamed)?;
        fixture.remount()?;

        assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
        assert_eq!(fitting_linear_root_block(&fixture.disk)?, block);
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(root, &renamed))?,
            ChildLookup::Found(child)
                if *child.node() == NodeId::File(file) && child.name() == &renamed
        ));
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(root, &original))?,
            ChildLookup::NotFound
        ));
        let mut data = [0; 1];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut data))?,
            ReadBytes::from_usize(1),
        );
        assert_eq!(data, [b'a']);
    }
    Ok(())
}

/// Proves the fixture's root remains one initialized, non-indexed 4 KiB directory block.
/// # Errors
/// Returns fixture inode-offset or raw-field errors.
/// # Panics
/// Panics if the directory shape no longer exercises the one-block linear update.
fn fitting_linear_root_block(disk: &Disk) -> Result<u32> {
    let node = NodeId::Directory(DirectoryNodeId::ROOT);
    let inode = fixture_inode_offset(disk, node)?;
    let field = |offset| {
        fixture_u32(
            &disk.filesystem,
            inode.checked_add(offset).ok_or(Error::ArithmeticOverflow)?,
        )
    };
    assert_eq!(field(4)?, 4096);
    assert_eq!(field(32)? & 0x1000, 0);
    assert_eq!(field(40)?, 0x0001_f30a);
    assert_eq!(field(44)? >> 16, 0);
    assert_eq!(field(52)?, 0);
    assert_eq!(field(56)? & 0xffff, 1);
    field(60)
}

/// Uses the real completion-driven resolver with this fixture's selected cache, then checkpoints.
/// # Errors
/// Returns rename, resolution, reservation, publication or storage failures.
fn commit_fitting_linear_rename(
    fixture: &mut Fixture,
    original: &Ext4Name,
    renamed: &Ext4Name,
) -> Result<()> {
    let ticket = fixture.coordinator.admit_mutation()?;
    let mut operation = MutationResolveOperation::new(&fixture.profile);
    let mut event = StorageEvent::Admitted;
    let resolved = loop {
        let mut ready = operation.accept(event)?;
        let mut pass = ready.begin_pass(
            fixture
                .coordinator
                .mutation_context(fixture.cache.access(&fixture.epoch))?,
            Ext4Timestamp::from_seconds(2),
            fixture.crypto.as_mut(),
        )?;
        let result = (|| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            pass.rename_child(root, original, root, renamed, NamespaceDestination::Vacant)?;
            pass.resolve(ticket, &fixture.coordinator)
        })();
        match ready.finish(result) {
            MutationResolveTransition::SubmitLower { request, suspended } => {
                event = StorageEvent::StorageCompleted(fixture.disk.complete(request)?);
                operation = suspended;
            }
            MutationResolveTransition::Complete(result) => break result?,
        }
    };
    let MutationResolution::Changed(resolved) = resolved else {
        return Err(Error::InvalidDirectoryEntry);
    };
    let reserved = fixture.reserve(resolved)?;
    fixture.apply(reserved)?;
    Ok(())
}

#[test]
fn staged_linear_duplicate_leaves_no_binding_on_rejected_pass() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let root = DirectoryNodeId::ROOT;
    let repeated = Ext4Name::new(b"linear-staged-duplicate")?;
    let other = Ext4Name::new(b"linear-staged-later")?;
    let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
    let node = NodeId::Directory(root);
    let flags = fixture_inode_offset(&fixture.disk, node)?
        .checked_add(32)
        .ok_or(Error::ArithmeticOverflow)?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, flags)? & 0x1000, 0);
    let effects = fixture.disk.storage_effects;
    assert_eq!(
        fixture.mutate(|pass| {
            let root = pass.directory(root)?;
            pass.create_file(root, &repeated, metadata)?;
            pass.create_file(root, &other, metadata)?;
            pass.create_file(root, &repeated, metadata).map(|_| ())
        }),
        Err(Error::NameAlreadyExists)
    );
    assert_eq!(fixture.disk.storage_effects, effects);
    fixture.remount()?;
    for name in [&repeated, &other] {
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(root, name))?,
            ChildLookup::NotFound
        ));
    }
    Ok(())
}

#[test]
fn bytewise_inline_lookup_finds_both_regions_and_implicit_dots_after_remount() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let root = DirectoryNodeId::ROOT;
    let first = Ext4Name::new(&[b'a'; 40])?;
    let second = Ext4Name::new(b"TailChild")?;
    let miss = Ext4Name::new(b"tailchild")?;
    let (directory, first_id, second_id) = fixture.mutate(|pass| {
        let parent = pass.directory(root)?;
        let directory = pass.create_directory(
            parent,
            &Ext4Name::new(b"inline-bytewise")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let first_id = pass.create_file(directory, &first, metadata)?.id();
        // The staged tail contains the source, but not its differently cased destination.
        let second_id = pass.create_file(directory, &miss, metadata)?.id();
        pass.rename_child(
            directory,
            &miss,
            directory,
            &second,
            NamespaceDestination::Vacant,
        )?;
        Ok((directory.id(), first_id, second_id))
    })?;
    // The replacement refers to a link of the source inode in the first region,
    // but the proposed spelling already belongs to a different inode in the tail.
    let effects = fixture.disk.storage_effects;
    assert_eq!(
        fixture.mutate(|pass| {
            let parent = pass.directory(directory)?;
            let source = pass.hard_link_source(HardLinkNodeId::File(first_id))?;
            pass.create_hard_link(
                source,
                parent,
                &second,
                NamespaceDestination::Replace {
                    existing_name: &first,
                },
            )
        }),
        Err(Error::NameAlreadyExists)
    );
    assert_eq!(fixture.disk.storage_effects, effects);
    let dot = Ext4Name::new(b".")?;
    let dotdot = Ext4Name::new(b"..")?;
    for remount in [false, true] {
        if remount {
            fixture.remount()?;
        }
        let offset = fixture_inode_offset(&fixture.disk, NodeId::Directory(directory))?;
        let image = &fixture.disk.filesystem;
        let at = |relative| offset.checked_add(relative).ok_or(Error::DeviceRange);
        assert_ne!(fixture_u32(image, at(32)?)? & 0x1000_0000, 0);
        assert!(fixture_u32(image, at(4)?)? > 60);
        // This 48-byte dirent starts the 56-byte first region, leaving no room for TailChild.
        assert_eq!(
            fixture_u32(image, at(44)?)?,
            NodeId::File(first_id).inode().as_u32()
        );
        assert_eq!(image.get(at(52)?..at(92)?), Some(first.bytes()));
        for (name, expected) in [
            (&first, NodeId::File(first_id)),
            (&second, NodeId::File(second_id)),
            (&dot, NodeId::Directory(directory)),
            (&dotdot, NodeId::Directory(root)),
        ] {
            assert!(matches!(
                fixture.read(|pass| pass.lookup_child(directory, name))?,
                ChildLookup::Found(child) if *child.node() == expected && child.name() == name
            ));
        }
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(directory, &miss))?,
            ChildLookup::NotFound
        ));
    }
    Ok(())
}

#[test]
fn directory_entry_metadata_and_xattrs_match_separate_reads_after_remount() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let root = DirectoryNodeId::ROOT;
    let name = Ext4Name::new(b"metadata-and-ea")?;
    let small = || XattrName::new(XattrNamespace::User, b"small");
    let large = || XattrName::new(XattrNamespace::User, b"large");
    let large_value = [0x5a; 1024];
    let payload = b"inline payload";
    let node = fixture.mutate(|pass| {
        let directory = pass.directory(root)?;
        let file = pass.create_file(
            directory,
            &name,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o640)?),
        )?;
        pass.write_file_range(file, FileOffset::ZERO, payload)?;
        let id = NodeId::File(file.id());
        let node = pass.node(id)?;
        pass.set_xattr(node, small()?, XattrValue::new(b"ea")?)?;
        Ok(id)
    })?;

    for use_external in [false, true] {
        if use_external {
            fixture.mutate(|pass| {
                let node = pass.node(node)?;
                pass.set_xattr(node, large()?, XattrValue::new(&large_value)?)
            })?;
        }
        fixture.remount()?;

        let offset = fixture_inode_offset(&fixture.disk, node)?;
        let image = &fixture.disk.filesystem;
        if use_external {
            assert_ne!(
                fixture_u32(image, offset.checked_add(104).ok_or(Error::DeviceRange)?)?,
                0
            );
        } else {
            assert_ne!(
                fixture_u32(image, offset.checked_add(32).ok_or(Error::DeviceRange)?)?
                    & 0x1000_0000,
                0
            );
        }

        let (pages, _) = resumed_linear_pages(&mut fixture, root)?;
        assert!(pages.iter().any(|record| {
            record.entry().name() == &name
                && record.entry().target() == DirectoryEntryTarget::Node(node)
        }));

        let (metadata, xattrs) = fixture.read(|pass| {
            let ChildLookup::Found(entry) = pass.lookup_child(root, &name)? else {
                return Err(Error::DirectoryEntryNotFound);
            };
            assert_eq!(*entry.node(), node);
            let observed = pass.observe_node(*entry.node())?;
            assert_eq!(observed.access()?.security(), observed.parts().0.security());
            Ok(observed.into_parts())
        })?;
        let separate =
            fixture.read(|pass| Ok((pass.load_node_metadata(node)?, pass.read_xattrs(node)?)))?;
        assert_eq!((metadata, &xattrs), (separate.0, &separate.1));
        assert_eq!(metadata.node(), node);
        assert_eq!(metadata.size().to_usize()?, payload.len());
        assert_eq!(
            xattrs.get(&small()?).ok_or(Error::InvalidXattr)?.bytes(),
            b"ea"
        );
        let actual_large = xattrs.get(&large()?).map(XattrValue::bytes);
        assert_eq!(actual_large, use_external.then_some(large_value.as_slice()));
    }
    Ok(())
}

#[test]
fn indexed_directory_resumes_before_and_after_each_dot_entry() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let root = DirectoryNodeId::ROOT;
    let directory = fixture.mutate(|pass| {
        let parent = pass.directory(root)?;
        pass.create_directory(
            parent,
            &Ext4Name::new(b"indexed-cursor")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )
        .map(|directory| directory.id())
    })?;
    fixture.mutate(|pass| {
        let parent = pass.directory(directory)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        for byte in b'a'..=b'p' {
            pass.create_file(parent, &Ext4Name::new(&[byte; 255])?, metadata)?;
        }
        Ok(())
    })?;
    fixture.remount()?;
    let inode = fixture_inode_offset(&fixture.disk, NodeId::Directory(directory))?;
    let flags = inode.checked_add(32).ok_or(Error::ArithmeticOverflow)?;
    assert_ne!(fixture_u32(&fixture.disk.filesystem, flags)? & 0x1000, 0);

    let mut cursor = DirectoryScanCursor::start();
    let mut control = DirectoryReader::new(directory, cursor);
    for ordinal in 0..3 {
        let expected = fixture
            .read(|pass| pass.next_directory_entry(&mut control))?
            .ok_or(Error::InvalidDirectoryEntry)?;
        assert_eq!(expected.ordinal(), ordinal);
        assert_eq!(cursor.ordinal(), ordinal);

        let mut resumed = DirectoryReader::new(directory, cursor);
        let entry = fixture
            .read(|pass| pass.next_directory_entry(&mut resumed))?
            .ok_or(Error::InvalidDirectoryEntry)?;
        assert_eq!(entry, expected);

        let mut ordinal_cursor = DirectoryScanCursor::start();
        ordinal_cursor.seek_ordinal(ordinal);
        let mut sought = DirectoryReader::new(directory, ordinal_cursor);
        assert_eq!(
            fixture.read(|pass| pass.next_directory_entry(&mut sought))?,
            Some(entry)
        );
        match ordinal {
            0 => {
                assert_eq!(expected.entry().name().bytes(), b".");
                assert_eq!(
                    expected.entry().target(),
                    DirectoryEntryTarget::Node(NodeId::Directory(directory))
                );
            }
            1 => {
                assert_eq!(expected.entry().name().bytes(), b"..");
                assert_eq!(
                    expected.entry().target(),
                    DirectoryEntryTarget::Node(NodeId::Directory(root))
                );
            }
            _ => assert!(matches!(
                expected.entry().target(),
                DirectoryEntryTarget::Node(NodeId::File(_))
            )),
        }
        cursor = *expected.next_cursor();
    }
    Ok(())
}

#[test]
fn indexed_leaf_split_preserves_every_staged_binding_after_remount() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let root = DirectoryNodeId::ROOT;
    let previous = Ext4Name::new(&[b'm'; 240])?;
    let bindings = fixture.mutate(|pass| {
        let directory = pass.directory(root)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let mut bindings = Vec::new();
        // 34 records of 248 bytes cannot fit in the two leaves created by linear conversion.
        for byte in (b'a'..=b'z').chain(b'0'..=b'7') {
            let name = Ext4Name::new(&[byte; 240])?;
            let file = pass.create_file(directory, &name, metadata)?;
            bindings.push((name, file.id()));
        }
        // The source and the vacant destination both resolve against the staged index.
        let renamed = Ext4Name::new(b"renamed-after-split")?;
        pass.rename_child(
            directory,
            &previous,
            directory,
            &renamed,
            NamespaceDestination::Vacant,
        )?;
        let (name, _) = bindings
            .iter_mut()
            .find(|(name, _)| name == &previous)
            .ok_or(Error::InvalidDirectoryEntry)?;
        *name = renamed;
        Ok(bindings)
    })?;
    fixture.remount()?;
    let offset = fixture_inode_offset(&fixture.disk, NodeId::Directory(root))?;
    let record = fixture
        .disk
        .filesystem
        .get(offset..)
        .ok_or(Error::InvalidInode)?;
    assert_ne!(fixture_u32(record, 32)? & 0x1000, 0);
    assert!(fixture_u32(record, 4)? >= 4 * 4096);
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(root, &previous))?,
        ChildLookup::NotFound
    ));
    for (name, file) in bindings {
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(root, &name))?,
            ChildLookup::Found(child) if *child.node() == NodeId::File(file)
        ));
    }
    Ok(())
}

#[test]
fn exact_namespace_lookup_preserves_distinct_spellings() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let lower = Ext4Name::new("é".as_bytes())?;
    let upper = Ext4Name::new("É".as_bytes())?;
    let file = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.create_file(
            root,
            &lower,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )
        .map(|file| file.id())
    })?;
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &upper))?,
        ChildLookup::NotFound
    ));
    let ChildLookup::Found(child) =
        fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &lower))?
    else {
        return Err(Error::InvalidDirectoryEntry);
    };
    let name_address = child.name().bytes().as_ptr();
    let (parent, name, node) = child.into_parts();
    assert_eq!(parent, DirectoryNodeId::ROOT);
    assert_eq!(name, lower);
    assert_eq!(name.bytes().as_ptr(), name_address);
    assert_eq!(node, NodeId::File(file));
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.rename_child(root, &lower, root, &upper, NamespaceDestination::Vacant)
    })?;
    assert!(
        matches!(fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &upper))?, ChildLookup::Found(child) if *child.node() == NodeId::File(file))
    );
    Ok(())
}

#[test]
fn inode_timestamps_distinguish_metadata_contents_and_access() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    let accessed = Ext4Timestamp::new(100, 10)?;
    let modified = Ext4Timestamp::new(200, 20)?;
    let created = Ext4Timestamp::new(50, 5)?;
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(a))?;
        pass.set_times(
            node,
            Ext4Times::new(
                accessed,
                modified,
                Ext4Timestamp::from_seconds(300),
                Some(created),
            ),
        )
    })?;
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(a))?;
        pass.set_posix_security(
            node,
            Ext4Security::new(namespace_owner(), Ext4Permissions::new(0o600)?),
        )?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::User, b"times")?,
            XattrValue::new(b"metadata")?,
        )?;
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let source = pass.hard_link_source(HardLinkNodeId::File(a))?;
        let alias = Ext4Name::new(b"time-alias")?;
        let renamed = Ext4Name::new(b"renamed-alias")?;
        pass.create_hard_link(source, root, &alias, NamespaceDestination::Vacant)?;
        pass.rename_child(root, &alias, root, &renamed, NamespaceDestination::Vacant)?;
        pass.unlink_file(root, &renamed)
    })?;
    let times = fixture.read(|pass| Ok(pass.load_file(a)?.times()))?;
    assert_eq!(times.accessed(), accessed);
    assert_eq!(times.modified(), modified);
    assert_eq!(times.changed(), Ext4Timestamp::from_seconds(2));
    assert_eq!(times.created(), Some(created));
    fixture.mutate(|pass| {
        let a = pass.file(a)?;
        pass.write_file_range(a, FileOffset::ZERO, b"Z")
    })?;
    let times = fixture.read(|pass| Ok(pass.load_file(a)?.times()))?;
    assert_eq!(times.accessed(), accessed);
    assert_eq!(times.modified(), Ext4Timestamp::from_seconds(2));
    assert_eq!(times.changed(), Ext4Timestamp::from_seconds(2));
    assert_eq!(times.created(), Some(created));
    Ok(())
}

#[test]
fn status_change_touch_follows_exact_time_assignment() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    let accessed = Ext4Timestamp::new(100, 10)?;
    let modified = Ext4Timestamp::new(200, 20)?;
    let created = Ext4Timestamp::new(50, 5)?;
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(a))?;
        pass.set_times(
            node,
            Ext4Times::new(
                accessed,
                modified,
                Ext4Timestamp::from_seconds(300),
                Some(created),
            ),
        )?;
        pass.touch_change_time(node)
    })?;
    let times = fixture.read(|pass| Ok(pass.load_file(a)?.times()))?;
    assert_eq!(
        times,
        Ext4Times::new(
            accessed,
            modified,
            Ext4Timestamp::from_seconds(2),
            Some(created)
        )
    );
    Ok(())
}

#[test]
fn directory_entry_changes_preserve_access_and_initialize_child_times() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let accessed = Ext4Timestamp::new(100, 10)?;
    fixture.mutate(|pass| {
        let root = pass.node(NodeId::Directory(DirectoryNodeId::ROOT))?;
        pass.set_times(
            root,
            Ext4Times::new(
                accessed,
                Ext4Timestamp::from_seconds(300),
                Ext4Timestamp::from_seconds(200),
                None,
            ),
        )
    })?;
    let child = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.create_file(
            root,
            &Ext4Name::new(b"time-child")?,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )
        .map(|child| child.id())
    })?;
    let times = fixture.read(|pass| Ok(pass.load_directory(DirectoryNodeId::ROOT)?.times()))?;
    assert_eq!(times.accessed(), accessed);
    assert_eq!(times.modified(), Ext4Timestamp::from_seconds(2));
    assert_eq!(times.changed(), Ext4Timestamp::from_seconds(2));
    let times = fixture.read(|pass| Ok(pass.load_file(child)?.times()))?;
    let now = Ext4Timestamp::from_seconds(2);
    assert_eq!(times, Ext4Times::new(now, now, now, Some(now)));
    Ok(())
}

#[test]
fn directory_rename_preserves_mtime_for_linear_dotdot() -> Result<()> {
    check_directory_rename_times(Fixture::new()?, false)
}

#[test]
fn directory_rename_preserves_mtime_for_inline_dotdot() -> Result<()> {
    check_directory_rename_times(inline_fixture()?, true)
}

fn check_directory_rename_times(mut fixture: Fixture, inline: bool) -> Result<()> {
    let before = Ext4Times::new(
        Ext4Timestamp::new(1, 30)?,
        Ext4Timestamp::new(1, 20)?,
        Ext4Timestamp::new(1, 10)?,
        Some(Ext4Timestamp::new(1, 5)?),
    );
    let now = Ext4Timestamp::from_seconds(2);
    let after = Ext4Times::new(before.accessed(), before.modified(), now, before.created());
    let source_name = Ext4Name::new(b"child")?;
    let renamed = Ext4Name::new(b"renamed")?;
    let dotdot = Ext4Name::new(b"..")?;
    let (source, target, child) = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let meta = NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?);
        let source = pass.create_directory(root, &Ext4Name::new(b"source")?, meta)?;
        let target = pass.create_directory(root, &Ext4Name::new(b"target")?, meta)?;
        let child = pass.create_directory(source, &source_name, meta)?;
        let node = pass.node(NodeId::Directory(child.id()))?;
        pass.set_times(node, before)?;
        Ok((source.id(), target.id(), child.id()))
    })?;
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_directory(child)?.times()))?,
        before
    );
    fixture.mutate(|pass| {
        let source = pass.directory(source)?;
        pass.rename_child(
            source,
            &source_name,
            source,
            &renamed,
            NamespaceDestination::Vacant,
        )
    })?;
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_directory(child)?.times()))?,
        after
    );
    fixture.mutate(|pass| {
        for id in [source, target, child] {
            let node = pass.node(NodeId::Directory(id))?;
            pass.set_times(node, before)?;
        }
        Ok(())
    })?;
    let three = Ext4LinkCount::new(3)?;
    for (id, count) in [(source, three), (target, Ext4LinkCount::TWO)] {
        let (times, links) = fixture.read(|pass| {
            let node = pass.load_directory(id)?;
            Ok((node.times(), node.links_count()))
        })?;
        assert_eq!((times, links), (before, count));
    }
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_directory(child)?.allocation_size().bytes() == 0))?,
        inline
    );
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(child, &dotdot))?,
        ChildLookup::Found(entry) if *entry.node() == NodeId::Directory(source)
    ));
    fixture.mutate(|pass| {
        let source = pass.directory(source)?;
        let target = pass.directory(target)?;
        pass.rename_child(
            source,
            &renamed,
            target,
            &renamed,
            NamespaceDestination::Vacant,
        )
    })?;
    let parent_after = Ext4Times::new(before.accessed(), now, now, before.created());
    for remount in [false, true] {
        if remount {
            fixture.remount()?;
        }
        let (times, count, is_inline) = fixture.read(|pass| {
            let node = pass.load_directory(child)?;
            Ok((
                node.times(),
                node.links_count(),
                node.allocation_size().bytes() == 0,
            ))
        })?;
        assert_eq!(times, after);
        assert_eq!((count, is_inline), (Ext4LinkCount::TWO, inline));
        for (id, count) in [(source, Ext4LinkCount::TWO), (target, three)] {
            let (times, links) = fixture.read(|pass| {
                let node = pass.load_directory(id)?;
                Ok((node.times(), node.links_count()))
            })?;
            assert_eq!((times, links), (parent_after, count));
        }
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(source, &renamed))?,
            ChildLookup::NotFound
        ));
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(target, &renamed))?,
            ChildLookup::Found(entry) if *entry.node() == NodeId::Directory(child)
        ));
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(child, &dotdot))?,
            ChildLookup::Found(entry) if *entry.node() == NodeId::Directory(target)
        ));
    }
    Ok(())
}

#[test]
fn append_only_inode_retains_its_names_and_link_count() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    fixture
        .disk
        .encode_inode(NodeId::File(file), 0x0008_0020, None)?;
    fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
    assert!(matches!(
        fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            pass.unlink_file(root, &Ext4Name::new(b"concurrent-a")?)
        }),
        Err(Error::UnsupportedInodeMutation)
    ));
    assert!(matches!(
        fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            pass.rename_child(
                root,
                &Ext4Name::new(b"concurrent-a")?,
                root,
                &Ext4Name::new(b"renamed")?,
                NamespaceDestination::Vacant,
            )
        }),
        Err(Error::UnsupportedInodeMutation)
    ));
    assert!(matches!(
        fixture.mutate(|pass| pass.hard_link_source(HardLinkNodeId::File(file))),
        Err(Error::UnsupportedInodeMutation)
    ));
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_file(file)?.links_count()))?,
        Ext4LinkCount::ONE
    );
    assert!(matches!(
        fixture.read(
            |pass| pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"concurrent-a")?)
        )?,
        ChildLookup::Found(_)
    ));
    Ok(())
}

#[test]
fn public_selectors_observe_new_staged_inodes_before_publication() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let committed = fixture.a;
    let committed_node = NodeId::File(committed);
    let committed_metadata = fixture.read(|pass| pass.load_node_metadata(committed_node))?;
    let alias = Ext4Name::new(b"alias")?;
    let target = SymlinkTarget::new(b"payload")?;
    let (directory, file, symlink, staged) = fixture.mutate(|pass| {
        assert_eq!(
            pass.staged_node_metadata(committed_node)?,
            committed_metadata
        );
        assert_eq!(pass.file(committed)?.id(), committed);
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let directory = pass
            .create_directory(
                root,
                &Ext4Name::new(b"staged-select")?,
                NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
            )?
            .id();
        let parent = pass.directory(directory)?;
        let file = pass
            .create_file(
                parent,
                &Ext4Name::new(b"payload")?,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?
            .id();
        let writer = pass.file(file)?;
        pass.write_file_range(writer, FileOffset::ZERO, b"contents")?;
        let node = pass.node(NodeId::File(file))?;
        let security = Ext4Security::new(namespace_owner(), Ext4Permissions::new(0o640)?);
        pass.set_posix_security(node, security)?;
        let source = pass.hard_link_source(HardLinkNodeId::File(file))?;
        pass.create_hard_link(source, parent, &alias, NamespaceDestination::Vacant)?;
        let snapshot = pass.staged_node_metadata(NodeId::File(file))?;
        assert_eq!(snapshot.security(), security);
        assert_eq!(snapshot.links_count(), Ext4LinkCount::TWO);
        let symlink = pass
            .create_symlink(
                parent,
                &Ext4Name::new(b"symlink")?,
                &target,
                NewSymlinkMetadata::new(namespace_owner(), Ext4Permissions::new(0o777)?),
            )?
            .id();
        assert_eq!(pass.symlink(symlink)?.id(), symlink);
        Ok((directory, file, symlink, snapshot))
    })?;
    fixture.remount()?;
    assert_eq!(
        fixture.read(|pass| pass.load_node_metadata(NodeId::File(file)))?,
        staged
    );
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(directory, &alias))?,
        ChildLookup::Found(child) if *child.node() == NodeId::File(file)
    ));
    let mut bytes = [0; 8];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?,
        ReadBytes::from_usize(8)
    );
    assert_eq!(bytes, *b"contents");
    assert_eq!(
        fixture.read(|pass| pass.read_symlink(symlink))?,
        target.bytes()
    );
    Ok(())
}

#[test]
fn symlink_names_share_storage_until_the_final_unlink() -> Result<()> {
    for length in [59, 60, 61, 4095] {
        let mut fixture = Fixture::new()?;
        let free_before = fixture.epoch.geometry().free_cluster_count();
        let target = SymlinkTarget::new(&vec![b'x'; length])?;
        let first = Ext4Name::new(b"link-first")?;
        let second = Ext4Name::new(b"link-second")?;
        let link = fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            Ok(pass
                .create_symlink(
                    root,
                    &first,
                    &target,
                    NewSymlinkMetadata::new(namespace_owner(), Ext4Permissions::new(0o777)?),
                )?
                .id())
        })?;
        let allocation =
            fixture.read(|pass| Ok(pass.load_symlink(link)?.allocation_size().bytes()))?;
        assert_eq!(allocation, if length < 60 { 0 } else { 4096 });
        fixture.mutate(|pass| {
            let source = pass.hard_link_source(HardLinkNodeId::Symlink(link))?;
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            pass.create_hard_link(source, root, &second, NamespaceDestination::Vacant)
        })?;
        fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            pass.remove_symlink(root, &first)
        })?;
        assert_eq!(
            fixture.read(|pass| pass.read_symlink(link))?,
            target.bytes()
        );
        assert_eq!(
            fixture.read(|pass| Ok(pass.load_symlink(link)?.links_count()))?,
            Ext4LinkCount::ONE
        );
        fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            pass.remove_symlink(root, &second)
        })?;
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &second))?,
            ChildLookup::NotFound
        ));
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), free_before);
    }
    Ok(())
}

#[test]
fn readlink_keeps_raw_spelling_without_looking_up_a_referent() -> Result<()> {
    let mut fixture = Fixture::new()?;
    for bytes in [
        b"../missing//a\\b'\xff".as_slice(),
        b"long/dangling-destination/with-original-components//and-a-literal-quote-'\xfe",
    ] {
        let target = SymlinkTarget::new(bytes)?;
        let name = Ext4Name::new(if bytes.len() < 60 { b"fast" } else { b"mapped" })?;
        let link = fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            Ok(pass
                .create_symlink(
                    root,
                    &name,
                    &target,
                    NewSymlinkMetadata::new(namespace_owner(), Ext4Permissions::new(0o777)?),
                )?
                .id())
        })?;
        fixture.remount()?;
        fixture.read(|pass| {
            assert_eq!(pass.load_symlink(link)?.size().to_usize()?, bytes.len());
            assert_eq!(pass.read_symlink(link)?, bytes);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn long_symlink_orders_one_zero_terminated_block_before_publication() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let target = SymlinkTarget::new(&[b'x'; 4095])?;
    let name = Ext4Name::new(b"long-link")?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, link) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            Ok(pass
                .create_symlink(
                    root,
                    &name,
                    &target,
                    NewSymlinkMetadata::new(namespace_owner(), Ext4Permissions::new(0o777)?),
                )?
                .id())
        },
    )?;
    let reserved = fixture.reserve(resolved)?;
    let (writes, lease) = fixture.prepare_writes(reserved, None)?;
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
    assert!(offset.get().is_multiple_of(4096));
    assert_eq!(buffer.split_last(), Some((&0, target.bytes())));
    let writes = suspended.complete(fixture.disk.complete(request)?)?;
    let written = fixture.disk.sequence(writes)?;
    fixture.join(written, lease)?;
    fixture.commit()?;
    assert_eq!(
        fixture.read(|pass| pass.read_symlink(link))?,
        target.bytes()
    );
    fixture.remount()?;
    assert_eq!(
        fixture.read(|pass| pass.read_symlink(link))?,
        target.bytes()
    );
    Ok(())
}

#[test]
fn native_symlink_target_reserves_its_terminator_inside_one_block() -> Result<()> {
    let mut fixture = Fixture::new()?;
    for length in [4096, 4097] {
        let name = Ext4Name::new(b"oversized-link")?;
        let target = SymlinkTarget::new(&vec![b'x'; length])?;
        assert!(matches!(
            fixture.mutate(|pass| {
                let root = pass.directory(DirectoryNodeId::ROOT)?;
                pass.create_symlink(
                    root,
                    &name,
                    &target,
                    NewSymlinkMetadata::new(namespace_owner(), Ext4Permissions::new(0o777)?),
                )
            }),
            Err(Error::InvalidName)
        ));
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &name))?,
            ChildLookup::NotFound
        ));
    }
    Ok(())
}

#[test]
fn directory_moves_revalidate_destination_ancestry() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a_name = Ext4Name::new(b"tree-a")?;
    let b_name = Ext4Name::new(b"tree-b")?;
    let c_name = Ext4Name::new(b"tree-c")?;
    let moved = Ext4Name::new(b"moved")?;
    let (a, b, c) = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let metadata = NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?);
        let a = pass.create_directory(root, &a_name, metadata)?;
        let b = pass.create_directory(a, &b_name, metadata)?;
        let c = pass.create_directory(root, &c_name, metadata)?;
        Ok((a.id(), b.id(), c.id()))
    })?;
    for destination in [a, b] {
        assert!(matches!(
            fixture.mutate(|pass| {
                let root = pass.directory(DirectoryNodeId::ROOT)?;
                let destination = pass.directory(destination)?;
                pass.rename_child(
                    root,
                    &a_name,
                    destination,
                    &moved,
                    NamespaceDestination::Vacant,
                )
            }),
            Err(Error::DirectoryCycle)
        ));
    }
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            let destination = pass.directory(c)?;
            pass.rename_child(
                root,
                &a_name,
                destination,
                &moved,
                NamespaceDestination::Vacant,
            )
        },
    )?;
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let destination = pass.directory(b)?;
        pass.rename_child(
            root,
            &c_name,
            destination,
            &moved,
            NamespaceDestination::Vacant,
        )
    })?;
    assert!(matches!(
        resolved.reserve(
            fixture.coordinator.grant_intent(ticket),
            &fixture.coordinator
        ),
        Err(Error::ClusterReferenceConflict)
    ));
    assert!(matches!(
        fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            let destination = pass.directory(c)?;
            pass.rename_child(
                root,
                &a_name,
                destination,
                &moved,
                NamespaceDestination::Vacant,
            )
        }),
        Err(Error::DirectoryCycle)
    ));
    Ok(())
}

#[test]
fn content_mutation_retires_execution_privileges() -> Result<()> {
    for operation in 0..3 {
        let mut fixture = Fixture::new()?;
        let file = fixture.a;
        fixture.mutate(|pass| {
            let node = pass.node(NodeId::File(file))?;
            pass.set_posix_security(
                node,
                Ext4Security::new(namespace_owner(), Ext4Permissions::new(0o6777)?),
            )?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::Security, b"capability")?,
                XattrValue::new(&[1, 0, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])?,
            )
        })?;
        fixture.mutate(|pass| {
            let file = pass.file(file)?;
            match operation {
                0 => pass.write_file_range(file, FileOffset::ZERO, b"changed"),
                1 => pass.truncate_file(file, FileSize::from_bytes(0)),
                _ => pass.extend_file(file, FileSize::from_bytes(8192)),
            }
        })?;
        fixture.remount()?;
        assert_eq!(
            fixture.read(|pass| Ok(pass.load_file(file)?.security().permissions().as_u16()))?,
            0o777
        );
        assert!(
            fixture
                .read(|pass| pass.read_xattr(
                    NodeId::File(file),
                    &XattrName::new(XattrNamespace::Security, b"capability")?
                ))?
                .is_none()
        );
    }
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(file))?;
        pass.set_posix_security(
            node,
            Ext4Security::new(namespace_owner(), Ext4Permissions::new(0o2640)?),
        )
    })?;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::ZERO, b"Z")
    })?;
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_file(file)?.security().permissions().as_u16()))?,
        0o2640
    );
    Ok(())
}

#[test]
fn ownership_mutation_retires_execution_privileges() -> Result<()> {
    let uid_changed = Ext4Owner::new(Ext4Uid::from_u32(0), Ext4Gid::from_u32(1000));
    let gid_changed = Ext4Owner::new(Ext4Uid::from_u32(1000), Ext4Gid::from_u32(0));
    for (before, owner, requested, expected, keeps_capability) in [
        (0o6777, uid_changed, 0o6777, 0o777, false),
        (0o6777, gid_changed, 0o6777, 0o777, false),
        (0o6640, uid_changed, 0o6640, 0o2640, false),
        (0o6777, namespace_owner(), 0o6755, 0o6755, true),
    ] {
        let mut fixture = Fixture::new()?;
        let file = fixture.a;
        let capability = XattrName::new(XattrNamespace::Security, b"capability")?;
        fixture.mutate(|pass| {
            let node = pass.node(NodeId::File(file))?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::System, b"posix_acl_access")?,
                XattrValue::new(&NAMED_ACL)?,
            )?;
            pass.set_posix_security(
                node,
                Ext4Security::new(namespace_owner(), Ext4Permissions::new(before)?),
            )?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::Security, b"capability")?,
                XattrValue::new(&[1, 0, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])?,
            )
        })?;
        fixture.mutate(|pass| {
            let node = pass.node(NodeId::File(file))?;
            pass.set_posix_security(
                node,
                Ext4Security::new(owner, Ext4Permissions::new(requested)?),
            )
        })?;
        fixture.remount()?;
        let access = fixture.read(|pass| pass.load_access(NodeId::File(file)))?;
        assert_eq!(access.security().owner(), owner);
        assert_eq!(access.security().permissions().as_u16(), expected);
        assert_eq!(access.acl().map(|acl| acl.users().len()), Some(1));
        assert_eq!(
            fixture
                .read(|pass| pass.read_xattr(NodeId::File(file), &capability))?
                .is_some(),
            keeps_capability
        );
    }
    let mut fixture = Fixture::new()?;
    let directory = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.create_directory(
            root,
            &Ext4Name::new(b"setgid-directory")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o2755)?),
        )
        .map(|directory| directory.id())
    })?;
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::Directory(directory))?;
        pass.set_posix_security(
            node,
            Ext4Security::new(uid_changed, Ext4Permissions::new(0o2755)?),
        )
    })?;
    fixture.remount()?;
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_directory(directory)?.security()))?,
        Ext4Security::new(uid_changed, Ext4Permissions::new(0o2755)?)
    );
    Ok(())
}

#[test]
fn chown_while_retaining_both_ids_updates_ctime_and_preserves_acl() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let id = NodeId::File(file);
    let owner = namespace_owner();
    let old = Ext4Timestamp::from_seconds(1);
    let acl_name = XattrName::new(XattrNamespace::System, b"posix_acl_access")?;
    fixture.mutate(|pass| {
        let node = pass.node(id)?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::System, b"posix_acl_access")?,
            XattrValue::new(&NAMED_ACL)?,
        )?;
        pass.set_posix_security(
            node,
            Ext4Security::new(owner, Ext4Permissions::new(0o6755)?),
        )?;
        pass.set_times(node, Ext4Times::new(old, old, old, Some(old)))
    })?;
    let acl = fixture.read(|pass| pass.read_xattr(id, &acl_name))?;
    fixture.mutate(|pass| {
        let node = pass.node(id)?;
        pass.chown(node, owner)
    })?;
    fixture.remount()?;
    fixture.read(|pass| {
        let file = pass.load_file(file)?;
        assert_eq!(
            file.security(),
            Ext4Security::new(owner, Ext4Permissions::new(0o755)?)
        );
        assert_ne!(file.times().changed(), old);
        assert_eq!(file.times().modified(), old);
        assert_eq!(pass.read_xattr(id, &acl_name)?, acl);
        Ok(())
    })
}

#[test]
fn append_only_metadata_changes_are_rejected() -> Result<()> {
    for operation in 0..3 {
        let mut fixture = Fixture::new()?;
        let file = fixture.a;
        let name = XattrName::new(XattrNamespace::User, b"protected")?;
        let node = fixture.mutate(|pass| {
            let node = pass.node(NodeId::File(file))?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::User, b"protected")?,
                XattrValue::new(b"original")?,
            )?;
            Ok(node)
        })?;
        fixture
            .disk
            .encode_inode(NodeId::File(file), 0x0008_0020, None)?;
        fixture.remount()?;
        let before = fixture.read(|pass| {
            let file = pass.load_file(file)?;
            Ok((file.security(), file.times()))
        })?;
        assert_eq!(
            fixture.mutate(|pass| match operation {
                0 => pass.set_posix_security(
                    node,
                    Ext4Security::new(namespace_owner(), Ext4Permissions::new(0o777)?),
                ),
                1 => pass.set_xattr(
                    node,
                    XattrName::new(XattrNamespace::User, b"protected")?,
                    XattrValue::new(b"changed")?,
                ),
                _ => pass.set_times(
                    node,
                    Ext4Times::new(
                        Ext4Timestamp::from_seconds(9),
                        Ext4Timestamp::from_seconds(9),
                        Ext4Timestamp::from_seconds(9),
                        None,
                    ),
                ),
            }),
            Err(Error::UnsupportedInodeMutation)
        );
        fixture.remount()?;
        assert_eq!(
            fixture.read(|pass| {
                let file = pass.load_file(file)?;
                Ok((file.security(), file.times()))
            })?,
            before
        );
        assert_eq!(
            fixture.read(|pass| pass.read_xattr(NodeId::File(file), &name))?,
            Some(XattrValue::new(b"original")?)
        );
    }
    Ok(())
}

#[test]
fn rename_outgrowing_a_full_leaf_keeps_the_parent_edit() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let short = Ext4Name::new(b"x")?;
    let long = Ext4Name::new(&[b'z'; 255])?;
    let (dir, file) = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let dir = pass.create_directory(
            root,
            &Ext4Name::new(b"grow")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        for byte in b'a'..=b'o' {
            pass.create_file(dir, &Ext4Name::new(&[byte; 255])?, metadata)?;
        }
        let file = pass.create_file(dir, &short, metadata)?;
        Ok((dir.id(), file.id()))
    })?;
    fixture.mutate(|pass| {
        let dir = pass.directory(dir)?;
        pass.rename_child(dir, &short, dir, &long, NamespaceDestination::Vacant)
    })?;
    fixture.remount()?;
    assert!(matches!(fixture.read(|pass| pass.lookup_child(dir,&long))?,
        ChildLookup::Found(child) if *child.node() == NodeId::File(file)));
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(dir, &short))?,
        ChildLookup::NotFound
    ));
    Ok(())
}
