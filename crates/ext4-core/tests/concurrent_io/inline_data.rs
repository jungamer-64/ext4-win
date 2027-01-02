//! Inline directory and file behavior across allocation, conversion and recovery.

use super::*;

#[test]
fn fresh_inline_file_preserves_empty_attributes_and_inherited_project() -> Result<()> {
    let mut fixture = inline_fixture()?;
    fixture.disk.enable_ro_compatible_feature(0x2000)?;
    fixture.remount()?;
    let project = Ext4ProjectId::from_u32(97_621);
    let name = Ext4Name::new(b"compact-project-child")?;
    let (file, generation) = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let parent = pass.create_directory(
            root,
            &Ext4Name::new(b"compact-project")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        let parent_node = pass.node(NodeId::Directory(parent.id()))?;
        pass.edit_project(
            parent_node,
            ProjectEdit {
                id: Some(project),
                inherit: Some(true),
            },
        )?;
        let file = pass.create_file(
            parent,
            &name,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o640)?),
        )?;
        let node = NodeId::File(file.id());
        let staged = pass.staged_node_metadata(node)?;
        assert_eq!(staged.size().bytes(), 0);
        assert_eq!(staged.allocation_size().bytes(), 0);
        assert!(pass.staged_xattrs(node)?.is_empty());
        Ok((file.id(), staged.generation()))
    })?;
    let node = NodeId::File(file);
    fixture.remount()?;
    fixture.read(|pass| {
        let metadata = pass.load_node_metadata(node)?;
        assert_eq!(metadata.size().bytes(), 0);
        assert_eq!(metadata.allocation_size().bytes(), 0);
        assert_eq!(metadata.generation(), generation);
        assert!(pass.read_xattrs(node)?.is_empty());
        assert_eq!(
            pass.inode_attributes(node)?.project(),
            Some(ProjectAttributes {
                id: project,
                inherit: false
            })
        );
        Ok(())
    })?;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::ZERO, b"compact")
    })?;
    fixture.remount()?;
    let mut actual = [0; 7];
    fixture.read(|pass| {
        assert_eq!(
            pass.read_file(file, FileOffset::ZERO, &mut actual)?,
            ReadBytes::from_usize(7)
        );
        let metadata = pass.load_node_metadata(node)?;
        assert_eq!(metadata.allocation_size().bytes(), 0);
        assert_eq!(metadata.generation(), generation);
        Ok(())
    })?;
    assert_eq!(&actual, b"compact");
    Ok(())
}

#[test]
fn inline_growth_and_read_only_mount_preserve_storage_contracts() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let file = fixture.a;
    let filesystem = fixture.disk.filesystem.clone();
    let journal = fixture.disk.journal.clone();
    fixture.disk.storage_effects = 0;
    let (profile, epoch, coordinator, _mmp) = fixture
        .disk
        .mount(MountAccess::ReadOnly {
            recovery: ext4_core::ReadOnlyRecovery::Memory {
                limit: RecoveryMemoryLimit::DEFAULT,
            },
        })?
        .into_parts();
    fixture.profile = profile;
    fixture.epoch = epoch;
    fixture.coordinator = coordinator;
    fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
    let mut byte = [0];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut byte))?,
        ReadBytes::from_usize(1)
    );
    assert_eq!(byte, *b"a");
    assert_eq!(fixture.disk.storage_effects, 0);
    assert_eq!(fixture.disk.filesystem, filesystem);
    assert_eq!(fixture.disk.journal, journal);
    fixture.remount()?;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::from_bytes(200), b"tail")
    })?;
    fixture.remount()?;
    let mut bytes = [0; 204];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?,
        ReadBytes::from_usize(204)
    );
    assert_eq!(bytes.first(), Some(&b'a'));
    assert!(
        bytes
            .get(1..200)
            .ok_or(Error::DeviceRange)?
            .iter()
            .all(|byte| *byte == 0)
    );
    assert_eq!(bytes.get(200..), Some(b"tail".as_slice()));
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.unlink_file(root, &Ext4Name::new(b"concurrent-a")?)
    })?;
    fixture.remount()?;
    Ok(())
}

#[test]
fn inline_inode_admission_requires_its_complete_private_body() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let node = NodeId::File(fixture.a);
    let offset = fixture_inode_offset(&fixture.disk, node)?;
    let start = offset.checked_add(160).ok_or(Error::ArithmeticOverflow)?;
    let end = offset.checked_add(256).ok_or(Error::ArithmeticOverflow)?;
    fixture
        .disk
        .filesystem
        .get_mut(start..end)
        .ok_or(Error::DeviceRange)?
        .fill(0);
    fixture.disk.encode_inode(node, 0x1000_0000, None)?;
    fixture.disk.storage_effects = 0;
    assert_eq!(
        fixture.disk.mount(MountAccess::ReadWrite).err(),
        Some(Error::InvalidInode)
    );
    assert_eq!(fixture.disk.storage_effects, 0);
    Ok(())
}

/// Stores `content` inline and then raises only the persisted size, as an interrupted or
/// unconverted extending truncate leaves it.
/// # Errors
/// Returns mutation, fixture layout or mount failures.
fn inline_file_with_hole(content: &[u8], size: u32) -> Result<Fixture> {
    let mut fixture = inline_fixture()?;
    let file = fixture.a;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::ZERO, content)
    })?;
    let node = NodeId::File(file);
    let field = fixture_inode_offset(&fixture.disk, node)?
        .checked_add(4)
        .ok_or(Error::ArithmeticOverflow)?;
    super::journal::put(&mut fixture.disk.filesystem, field, &size.to_le_bytes())?;
    fixture.disk.encode_inode(node, 0x1000_0000, None)?;
    fixture.remount()?;
    Ok(fixture)
}

/// Reads the whole file plus a guard, in one request and from every offset near the boundaries.
/// # Errors
/// Returns read failures.
fn require_content(fixture: &mut Fixture, expected: &[u8]) -> Result<()> {
    let file = fixture.a;
    for start in [0, 1, 59, 60, 61, 127, 129, 4095, 4097] {
        let Some(rest) = expected.get(start..) else {
            continue;
        };
        let mut actual = vec![0xa5; rest.len()];
        actual.extend([0xa5; 3]);
        let offset =
            FileOffset::from_bytes(u64::try_from(start).map_err(|_| Error::ArithmeticOverflow)?);
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, offset, &mut actual))?,
            ReadBytes::from_usize(rest.len())
        );
        assert_eq!(actual.get(..rest.len()), Some(rest));
        assert_eq!(actual.get(rest.len()..), Some([0xa5; 3].as_slice()));
    }
    Ok(())
}

#[test]
fn inline_size_beyond_the_stored_prefix_reads_as_a_hole_and_stays_mutable() -> Result<()> {
    /// One edit of a file whose size exceeds its inline storage.
    #[derive(Clone, Copy)]
    enum Edit {
        /// Overwrites inside the stored prefix.
        WritePrefix,
        /// Writes across the end of the file.
        Append,
        /// Moves the end further out.
        Extend,
        /// Keeps part of the stored prefix.
        ShrinkToPrefix,
        /// Keeps part of the hole.
        ShrinkToHole,
        /// Zeroes from the prefix into the hole.
        Zero(ZeroRangeAllocation),
    }

    const CONTENT: &[u8] = b"thirty bytes of inline content";
    for size in [100_u32, 200, 9000] {
        let length = usize::try_from(size).map_err(|_| Error::ArithmeticOverflow)?;
        let mut original = CONTENT.to_vec();
        original.resize(length, 0);
        let before_end = |bytes: usize| length.checked_sub(bytes).ok_or(Error::ArithmeticOverflow);
        let offset_before_end = |bytes: usize| -> Result<FileOffset> {
            let offset = before_end(bytes)?;
            Ok(FileOffset::from_bytes(
                u64::try_from(offset).map_err(|_| Error::ArithmeticOverflow)?,
            ))
        };
        for edit in [
            Edit::WritePrefix,
            Edit::Append,
            Edit::Extend,
            Edit::ShrinkToPrefix,
            Edit::ShrinkToHole,
            Edit::Zero(ZeroRangeAllocation::Retain),
            Edit::Zero(ZeroRangeAllocation::Release),
        ] {
            let mut fixture = inline_file_with_hole(CONTENT, size)?;
            let file = fixture.a;
            let node = NodeId::File(file);
            require_content(&mut fixture, &original)?;
            assert_eq!(
                fixture.read(|pass| pass.load_node_metadata(node))?.size(),
                FileSize::from_bytes(u64::from(size))
            );
            let mut expected = original.clone();
            match edit {
                Edit::WritePrefix => {
                    super::journal::put(&mut expected, 7, b"octets")?;
                }
                Edit::Append => {
                    expected.truncate(before_end(2)?);
                    expected.extend_from_slice(b"tail");
                }
                Edit::Extend => expected.extend([0; 5000]),
                Edit::ShrinkToPrefix => expected.truncate(20),
                Edit::ShrinkToHole => expected.truncate(before_end(3)?),
                Edit::Zero(_) => expected
                    .get_mut(5..before_end(1)?)
                    .ok_or(Error::DeviceRange)?
                    .fill(0),
            }
            let end = u64::try_from(expected.len()).map_err(|_| Error::ArithmeticOverflow)?;
            fixture.mutate(|pass| {
                let file = pass.file(file)?;
                match edit {
                    Edit::WritePrefix => {
                        pass.write_file_range(file, FileOffset::from_bytes(7), b"octets")
                    }
                    Edit::Append => pass.write_file_range(file, offset_before_end(2)?, b"tail"),
                    Edit::Extend => pass.extend_file(file, FileSize::from_bytes(end)),
                    Edit::ShrinkToPrefix | Edit::ShrinkToHole => {
                        pass.truncate_file(file, FileSize::from_bytes(end))
                    }
                    Edit::Zero(allocation) => pass.zero_file_range(
                        file,
                        FileOffset::from_bytes(5),
                        offset_before_end(1)?,
                        allocation,
                    ),
                }
            })?;
            require_content(&mut fixture, &expected)?;
            fixture.remount()?;
            require_content(&mut fixture, &expected)?;
        }
    }
    Ok(())
}

#[test]
fn inline_hole_survives_attribute_growth_and_removal() -> Result<()> {
    let mut expected = b"stored".to_vec();
    expected.resize(200, 0);
    // The small value keeps the inline body; the large one forces extent storage.
    for length in [4, 900] {
        let mut fixture = inline_file_with_hole(b"stored", 200)?;
        let file = fixture.a;
        let node = NodeId::File(file);
        let name = XattrName::new(XattrNamespace::User, b"n")?;
        fixture.mutate(|pass| {
            let target = pass.node(node)?;
            pass.set_xattr(target, name.clone(), XattrValue::new(&vec![b'v'; length])?)
        })?;
        fixture.remount()?;
        require_content(&mut fixture, &expected)?;
        fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            pass.unlink_file(root, &Ext4Name::new(b"concurrent-a")?)
        })?;
        fixture.remount()?;
    }
    Ok(())
}

#[test]
fn inline_file_updates_and_xattr_conversion_preserve_content() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let file = fixture.a;
    let offset = fixture_inode_offset(&fixture.disk, NodeId::File(file))?;
    assert_eq!(
        fixture_u32(
            &fixture.disk.filesystem,
            offset.checked_add(32).ok_or(Error::ArithmeticOverflow)?
        )? & 0x1008_0000,
        0x1000_0000
    );
    assert_eq!(
        fixture_u32(
            &fixture.disk.filesystem,
            offset.checked_add(28).ok_or(Error::ArithmeticOverflow)?
        )?,
        0
    );
    assert!(
        fixture
            .read(|pass| pass.read_xattrs(NodeId::File(file)))?
            .is_empty()
    );
    let tag = XattrName::new(XattrNamespace::User, b"tag")?;
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(file))?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::User, b"tag")?,
            XattrValue::new(b"kept")?,
        )
    })?;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::from_bytes(40), &[b'z'; 61])?;
        pass.truncate_file(file, FileSize::from_bytes(65))?;
        pass.extend_file(file, FileSize::from_bytes(100))
    })?;
    fixture.remount()?;
    let node = NodeId::File(file);
    let metadata = fixture.read(|pass| pass.load_inode_metadata(node.inode()))?;
    assert_eq!(metadata.node(), node);
    assert_eq!(metadata.size().bytes(), 100);
    assert_eq!(metadata.allocation_size().bytes(), 0);
    let mut expected = [0; 100];
    if let Some(first) = expected.first_mut() {
        *first = b'a';
    }
    expected
        .get_mut(40..65)
        .ok_or(Error::DeviceRange)?
        .fill(b'z');
    let mut actual = [0; 100];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
        ReadBytes::from_usize(100)
    );
    assert_eq!(actual, expected);
    assert_eq!(
        fixture
            .read(|pass| pass.read_xattr(node, &tag))?
            .ok_or(Error::InvalidXattr)?
            .bytes(),
        b"kept"
    );
    assert_eq!(
        fixture_u32(
            &fixture.disk.filesystem,
            offset.checked_add(32).ok_or(Error::ArithmeticOverflow)?
        )? & 0x1008_0000,
        0x1000_0000
    );
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(file))?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::User, b"opaque")?,
            XattrValue::new(&[0x73; 512])?,
        )
    })?;
    fixture.remount()?;
    // The large value moves to a block on its own; the payload may stay in the inode.
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
        ReadBytes::from_usize(100)
    );
    assert_eq!(actual, expected);
    assert_eq!(
        fixture_u32(
            &fixture.disk.filesystem,
            offset.checked_add(32).ok_or(Error::ArithmeticOverflow)?
        )? & 0x1008_0000,
        0x1000_0000
    );
    // Neither region can hold another row until the payload leaves the inode.
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(file))?;
        for (name, value) in [
            (b"opaque", [0x73; 3976].as_slice()),
            (b"second", [0x74; 40].as_slice()),
        ] {
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::User, name)?,
                XattrValue::new(value)?,
            )?;
        }
        Ok(())
    })?;
    fixture.remount()?;
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
        ReadBytes::from_usize(100)
    );
    assert_eq!(actual, expected);
    assert_eq!(
        fixture
            .read(|pass| pass.read_xattr(node, &tag))?
            .ok_or(Error::InvalidXattr)?
            .bytes(),
        b"kept"
    );
    assert_eq!(
        fixture_u32(
            &fixture.disk.filesystem,
            offset.checked_add(32).ok_or(Error::ArithmeticOverflow)?
        )? & 0x1008_0000,
        0x0008_0000
    );
    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.truncate_file(selected, FileSize::from_bytes(1))
    })?;
    fixture.remount()?;
    assert_eq!(
        fixture_u32(
            &fixture.disk.filesystem,
            offset.checked_add(32).ok_or(Error::ArithmeticOverflow)?
        )? & 0x1008_0000,
        0x0008_0000
    );
    Ok(())
}

#[test]
fn inline_file_keeps_its_private_marker_across_the_prefix_boundary() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let file = fixture.a;
    let node = NodeId::File(file);
    let offset = fixture_inode_offset(&fixture.disk, node)?;
    let free = fixture.epoch.geometry().free_cluster_count();
    for (len, shrink, fill) in [
        (0_usize, true, b'p'),
        (60, false, b'p'),
        (60, false, b'q'),
        (61, false, b'p'),
        (61, false, b'q'),
        (60, true, b'q'),
        (0, true, b'q'),
    ] {
        let payload = [fill; 61];
        let expected = payload.get(..len).ok_or(Error::DeviceRange)?;
        let size = FileSize::from_bytes(u64::try_from(len).map_err(|_| Error::ArithmeticOverflow)?);
        fixture.mutate(|pass| {
            let target = pass.file(file)?;
            if shrink {
                pass.truncate_file(target, size)?;
            } else {
                pass.write_file_range(target, FileOffset::ZERO, expected)?;
            }
            let staged = pass.staged_node_metadata(node)?;
            assert_eq!(staged.size(), size);
            assert_eq!(staged.allocation_size().bytes(), 0);
            Ok(())
        })?;
        fixture.remount()?;
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
        // The only body entry in this fixture is the private system.data slot.
        let field = |relative| {
            fixture_u32(
                &fixture.disk.filesystem,
                offset
                    .checked_add(relative)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
        };
        assert_eq!(field(164)? & 0xffff, 0x0704);
        assert_eq!(field(172)?, u32::from(len > 60));
        assert_eq!(field(180)?, u32::from_le_bytes(*b"data"));
        fixture.read(|pass| {
            let metadata = pass.load_node_metadata(node)?;
            assert_eq!(metadata.size(), size);
            assert_eq!(metadata.allocation_size().bytes(), 0);
            assert!(pass.read_xattrs(node)?.is_empty());
            let mut actual = [0; 61];
            assert_eq!(
                pass.read_file(file, FileOffset::ZERO, &mut actual)?,
                ReadBytes::from_usize(len)
            );
            assert_eq!(actual.get(..len), Some(expected));
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn inline_extension_touches_equal_eof_and_preserves_the_prefix_on_conversion() -> Result<()> {
    // 140 bytes fit the raw inode budget but not its xattr headers. 200 exceed the budget.
    for conversion in [140_usize, 200] {
        let mut fixture = inline_fixture()?;
        let file = fixture.a;
        let node = NodeId::File(file);
        let free = fixture.epoch.geometry().free_cluster_count().as_u64();
        let mut expected = [0_u8; 200];
        let original = expected.get_mut(..61).ok_or(Error::DeviceRange)?;
        original.fill(b'p');
        *original.last_mut().ok_or(Error::DeviceRange)? = b't';
        let before = Ext4Timestamp::from_seconds(100);
        fixture.mutate(|pass| {
            let target = pass.file(file)?;
            pass.write_file_range(target, FileOffset::ZERO, original)?;
            let selected = pass.node(node)?;
            pass.set_times(
                selected,
                Ext4Times::new(before, before, before, Some(before)),
            )
        })?;
        assert_eq!(
            fixture.read(|pass| Ok(pass.load_file(file)?.times().modified()))?,
            before
        );
        for len in [61, 73, conversion] {
            let size =
                FileSize::from_bytes(u64::try_from(len).map_err(|_| Error::ArithmeticOverflow)?);
            let allocation = if len == conversion { 4096 } else { 0 };
            fixture.mutate(|pass| {
                let target = pass.file(file)?;
                pass.extend_file(target, size)?;
                let staged = pass.staged_node_metadata(node)?;
                assert_eq!(staged.size(), size);
                assert_eq!(staged.allocation_size().bytes(), allocation);
                Ok(())
            })?;
            fixture.remount()?;
            let remaining = fixture.epoch.geometry().free_cluster_count().as_u64();
            assert_eq!(
                remaining.checked_add(u64::from(len == conversion)),
                Some(free)
            );
            let metadata = fixture.read(|pass| pass.load_node_metadata(node))?;
            assert_eq!(metadata.size(), size);
            assert_eq!(metadata.allocation_size().bytes(), allocation);
            assert_eq!(metadata.times().modified(), Ext4Timestamp::from_seconds(2));
            assert_eq!(metadata.times().accessed(), before);
            let mut actual = [0xa5; 200];
            assert_eq!(
                fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
                ReadBytes::from_usize(len)
            );
            assert_eq!(actual.get(..len), expected.get(..len));
        }
    }
    Ok(())
}

#[test]
fn oversized_inline_growth_preserves_the_prefix_gap_and_public_attribute() -> Result<()> {
    const WRITE_START: u64 = 2 * 4096 + 17;
    const MARK: &[u8] = b"edge";
    let start = usize::try_from(WRITE_START).map_err(|_| Error::ArithmeticOverflow)?;
    let end = start
        .checked_add(MARK.len())
        .ok_or(Error::ArithmeticOverflow)?;
    let size = FileSize::from_bytes(u64::try_from(end).map_err(|_| Error::ArithmeticOverflow)?);
    let mut prefix = [b'p'; 61];
    *prefix.last_mut().ok_or(Error::DeviceRange)? = b't';

    for write in [false, true] {
        let mut fixture = inline_fixture()?;
        let file = fixture.a;
        let node = NodeId::File(file);
        let tag = XattrName::new(XattrNamespace::User, b"tag")?;
        fixture.mutate(|pass| {
            let target = pass.node(node)?;
            pass.set_xattr(target, tag.clone(), XattrValue::new(b"kept")?)?;
            let file = pass.file(file)?;
            pass.write_file_range(file, FileOffset::ZERO, &prefix)
        })?;
        fixture.remount()?;
        let original = fixture.read(|pass| pass.load_node_metadata(node))?;
        assert_eq!(original.size(), FileSize::from_bytes(61));
        assert_eq!(original.allocation_size().bytes(), 0);

        let allocated = if write { 8192 } else { 4096 };
        fixture.mutate(|pass| {
            let file = pass.file(file)?;
            if write {
                pass.write_file_range(file, FileOffset::from_bytes(WRITE_START), MARK)?;
            } else {
                pass.extend_file(file, size)?;
            }
            let staged = pass.staged_node_metadata(node)?;
            assert_eq!(staged.size(), size);
            assert_eq!(staged.allocation_size().bytes(), allocated);
            Ok(())
        })?;
        fixture.remount()?;
        let mut actual = vec![0xa5; end + 5];
        fixture.read(|pass| {
            let metadata = pass.load_node_metadata(node)?;
            assert_eq!(metadata.size(), size);
            assert_eq!(metadata.allocation_size().bytes(), allocated);
            assert_eq!(
                pass.read_file(file, FileOffset::ZERO, &mut actual)?,
                ReadBytes::from_usize(end)
            );
            assert_eq!(actual.get(..prefix.len()), Some(prefix.as_slice()));
            assert!(
                actual
                    .get(prefix.len()..start)
                    .ok_or(Error::DeviceRange)?
                    .iter()
                    .all(|byte| *byte == 0)
            );
            let last = actual.get(start..end).ok_or(Error::DeviceRange)?;
            if write {
                assert_eq!(last, MARK);
            } else {
                assert!(last.iter().all(|byte| *byte == 0));
            }
            assert_eq!(actual.get(end..), Some([0xa5; 5].as_slice()));
            assert_eq!(
                pass.read_xattr(node, &tag)?
                    .ok_or(Error::InvalidXattr)?
                    .bytes(),
                b"kept"
            );
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn full_inline_rewrites_keep_short_suffix_and_extent_fallback() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let file = fixture.a;
    let node = NodeId::File(file);
    let attr = XattrName::new(XattrNamespace::User, b"tag")?;
    fixture.mutate(|pass| {
        let selected = pass.node(node)?;
        pass.set_xattr(
            selected,
            XattrName::new(XattrNamespace::User, b"tag")?,
            XattrValue::new(b"kept")?,
        )?;
        let target = pass.file(file)?;
        pass.write_file_range(target, FileOffset::ZERO, &[b'A'; 68])?;
        pass.write_file_range(target, FileOffset::ZERO, &[b'R'; 96])?;
        pass.write_file_range(target, FileOffset::ZERO, &[b'T'; 96])?;
        pass.write_file_range(target, FileOffset::ZERO, b"head")
    })?;
    fixture.remount()?;
    let mut inline = [0; 96];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut inline))?,
        ReadBytes::from_usize(96)
    );
    assert_eq!(inline.get(..4), Some(b"head".as_slice()));
    assert_eq!(inline.get(4..), Some([b'T'; 92].as_slice()));
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_file(file)?.allocation_size().bytes()))?,
        0
    );
    // Fits the raw prefix plus inode-body space, but not the actual inline xattr layout.
    let external = [b'F'; 140];
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.write_file_range(target, FileOffset::ZERO, &external)
    })?;
    fixture.remount()?;
    let mut actual = [0; 140];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
        ReadBytes::from_usize(140)
    );
    assert_eq!(actual, external);
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_file(file)?.allocation_size().bytes()))?,
        4096
    );
    assert_eq!(
        fixture
            .read(|pass| pass.read_xattr(node, &attr))?
            .ok_or(Error::InvalidXattr)?
            .bytes(),
        b"kept"
    );
    Ok(())
}

#[test]
fn extending_partial_inline_writes_preserve_staged_bytes_through_conversion() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let file = fixture.a;
    let node = NodeId::File(file);
    let tag = XattrName::new(XattrNamespace::User, b"tag")?;
    fixture.mutate(|pass| {
        let selected = pass.node(node)?;
        pass.set_xattr(
            selected,
            XattrName::new(XattrNamespace::User, b"tag")?,
            XattrValue::new(b"kept")?,
        )?;
        let target = pass.file(file)?;
        pass.write_file_range(target, FileOffset::ZERO, &[b'p'; 58])?;
        pass.write_file_range(target, FileOffset::from_bytes(56), b"WXYZ")?;
        pass.write_file_range(target, FileOffset::from_bytes(60), b"tail")?;
        pass.write_file_range(target, FileOffset::from_bytes(68), b"gap")
    })?;
    fixture.remount()?;
    let mut expected = vec![b'p'; 56];
    expected.extend_from_slice(b"WXYZtail");
    expected.extend([0_u8; 4]);
    expected.extend_from_slice(b"gap");
    let mut inline = [0; 71];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut inline))?,
        ReadBytes::from_usize(71)
    );
    assert_eq!(inline.as_slice(), expected);
    let metadata = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(metadata.size().bytes(), 71);
    assert_eq!(metadata.allocation_size().bytes(), 0);

    // The larger partial write reaches the inline layout check before falling back.
    let offset = fixture_inode_offset(&fixture.disk, node)?
        .checked_add(128)
        .ok_or(Error::DeviceRange)?;
    let extra = usize::try_from(fixture_u32(&fixture.disk.filesystem, offset)? & 0xffff)
        .map_err(|_| Error::ArithmeticOverflow)?;
    let body = 128_usize.checked_sub(extra).ok_or(Error::InvalidInode)?;
    let raw_capacity = 60_usize
        .checked_add(body)
        .ok_or(Error::ArithmeticOverflow)?;
    assert!(raw_capacity >= 140);
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.write_file_range(target, FileOffset::from_bytes(71), b"again")?;
        pass.write_file_range(target, FileOffset::from_bytes(136), b"edge")
    })?;
    fixture.remount()?;
    expected.extend_from_slice(b"again");
    expected.extend([0_u8; 60]);
    expected.extend_from_slice(b"edge");
    let mut actual = [0; 140];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
        ReadBytes::from_usize(140)
    );
    assert_eq!(actual.as_slice(), expected);
    let metadata = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(metadata.size().bytes(), 140);
    assert_eq!(metadata.allocation_size().bytes(), 4096);
    assert_eq!(
        fixture
            .read(|pass| pass.read_xattr(node, &tag))?
            .ok_or(Error::InvalidXattr)?
            .bytes(),
        b"kept"
    );
    Ok(())
}

#[test]
fn inline_partial_edits_preserve_both_regions_and_public_attributes() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let file = fixture.a;
    let node = NodeId::File(file);
    let name = XattrName::new(XattrNamespace::User, b"tag")?;
    let mut expected = [b'p'; 96];
    fixture.mutate(|pass| {
        let target = pass.node(node)?;
        pass.set_xattr(
            target,
            XattrName::new(XattrNamespace::User, b"tag")?,
            XattrValue::new(b"kept")?,
        )?;
        let target = pass.file(file)?;
        pass.write_file_range(target, FileOffset::ZERO, &expected)
    })?;

    let patch = *b"cross-split!";
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.write_file_range(target, FileOffset::from_bytes(55), &patch)
    })?;
    let expected_patch: &mut [u8; 12] = expected
        .get_mut(55..67)
        .ok_or(Error::DeviceRange)?
        .try_into()
        .map_err(|_| Error::DeviceRange)?;
    *expected_patch = patch;
    fixture.remount()?;
    let mut actual = [0; 96];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
        ReadBytes::from_usize(expected.len())
    );
    assert_eq!(actual, expected);

    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.zero_file_range(
            target,
            FileOffset::from_bytes(57),
            FileOffset::from_bytes(64),
            ZeroRangeAllocation::Retain,
        )
    })?;
    expected.get_mut(57..64).ok_or(Error::DeviceRange)?.fill(0);
    fixture.remount()?;
    let metadata = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(metadata.size().bytes(), 96);
    assert_eq!(metadata.allocation_size().bytes(), 0);
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
        ReadBytes::from_usize(expected.len())
    );
    assert_eq!(actual, expected);
    let tag = fixture
        .read(|pass| pass.read_xattr(node, &name))?
        .ok_or(Error::InvalidXattr)?;
    assert_eq!(tag.bytes(), b"kept");
    Ok(())
}

#[test]
fn inline_directories_enumerate_move_grow_and_delete() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let owner = Ext4Owner::new(Ext4Uid::from_u32(1000), Ext4Gid::from_u32(1000));
    let tag = XattrName::new(XattrNamespace::User, "状態".as_bytes())?;
    let (directory, other) = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let directory = pass.create_directory(
            root,
            &Ext4Name::new(b"inline-dir")?,
            NewDirectoryMetadata::new(owner, Ext4Permissions::new(0o755)?),
        )?;
        let node = pass.node(NodeId::Directory(directory.id()))?;
        pass.set_xattr(
            node,
            XattrName::new(tag.namespace(), tag.local())?,
            XattrValue::new(b"kept")?,
        )?;
        pass.create_file(
            directory,
            &Ext4Name::new(b"first")?,
            NewFileMetadata::new(owner, Ext4Permissions::new(0o644)?),
        )?;
        let other = pass.create_directory(
            root,
            &Ext4Name::new(b"other-inline-dir")?,
            NewDirectoryMetadata::new(owner, Ext4Permissions::new(0o755)?),
        )?;
        Ok((directory.id(), other.id()))
    })?;
    fixture.remount()?;
    let offset = fixture_inode_offset(&fixture.disk, NodeId::Directory(directory))?;
    assert_eq!(
        fixture_u32(
            &fixture.disk.filesystem,
            offset.checked_add(32).ok_or(Error::ArithmeticOverflow)?
        )? & 0x1008_0000,
        0x1000_0000
    );
    let mut reader = DirectoryReader::new(directory, DirectoryScanCursor::start());
    let mut names = Vec::new();
    while let Some(entry) = fixture.read(|pass| pass.next_directory_entry(&mut reader))? {
        names.push(entry.entry().name().bytes().to_vec());
    }
    assert_eq!(names, [b".".to_vec(), b"..".to_vec(), b"first".to_vec()]);
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let other = pass.directory(other)?;
        pass.rename_child(
            root,
            &Ext4Name::new(b"inline-dir")?,
            other,
            &Ext4Name::new(b"moved-inline-dir")?,
            NamespaceDestination::Vacant,
        )
    })?;
    fixture.remount()?;
    assert_eq!(
        fixture_u32(
            &fixture.disk.filesystem,
            offset.checked_add(40).ok_or(Error::ArithmeticOverflow)?
        )?,
        NodeId::Directory(other).inode().as_u32()
    );
    fixture.mutate(|pass| {
        let directory = pass.directory(directory)?;
        pass.unlink_file(directory, &Ext4Name::new(b"first")?)?;
        for index in 0..12 {
            let name = format!("entry-{index:02}-large-component");
            pass.create_file(
                directory,
                &Ext4Name::new(name.as_bytes())?,
                NewFileMetadata::new(owner, Ext4Permissions::new(0o644)?),
            )?;
        }
        Ok(())
    })?;
    fixture.remount()?;
    assert_eq!(
        fixture_u32(
            &fixture.disk.filesystem,
            offset.checked_add(32).ok_or(Error::ArithmeticOverflow)?
        )? & 0x1008_0000,
        0x0008_0000
    );
    assert_eq!(
        fixture
            .read(|pass| pass.read_xattr(NodeId::Directory(directory), &tag))?
            .as_ref()
            .map(XattrValue::bytes),
        Some(b"kept".as_slice()),
    );
    for index in 0..12 {
        let name = format!("entry-{index:02}-large-component");
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(directory, &Ext4Name::new(name.as_bytes())?))?,
            ChildLookup::Found(_)
        ));
    }
    fixture.mutate(|pass| {
        let selected = pass.directory(directory)?;
        for index in 0..12 {
            let name = format!("entry-{index:02}-large-component");
            pass.unlink_file(selected, &Ext4Name::new(name.as_bytes())?)?;
        }
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let other = pass.directory(other)?;
        pass.remove_empty_directory(other, &Ext4Name::new(b"moved-inline-dir")?)?;
        pass.remove_empty_directory(root, &Ext4Name::new(b"other-inline-dir")?)
    })?;
    fixture.remount()?;
    Ok(())
}

#[test]
fn inline_unlink_and_move_preserve_both_regions_and_implicit_dots() -> Result<()> {
    let root = DirectoryNodeId::ROOT;
    let first_name = Ext4Name::new(&[b'f'; 40])?;
    let second_name = Ext4Name::new(b"second-inline")?;
    let destination_name = Ext4Name::new(b"moved-inline")?;
    let dir_metadata = NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?);
    let file_metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);

    for unlink_first in [true, false] {
        let mut fixture = inline_fixture()?;
        let (source, destination, first, second) = fixture.mutate(|pass| {
            let root = pass.directory(root)?;
            let source =
                pass.create_directory(root, &Ext4Name::new(b"inline-source")?, dir_metadata)?;
            let destination =
                pass.create_directory(root, &Ext4Name::new(b"inline-destination")?, dir_metadata)?;
            let first = pass.create_file(source, &first_name, file_metadata)?;
            let second = pass.create_file(source, &second_name, file_metadata)?;
            pass.write_file_range(first, FileOffset::ZERO, b"front")?;
            pass.write_file_range(second, FileOffset::ZERO, b"back")?;
            Ok((source.id(), destination.id(), first.id(), second.id()))
        })?;
        let inode = fixture_inode_offset(&fixture.disk, NodeId::Directory(source))?;
        let record = fixture
            .disk
            .filesystem
            .get(inode..)
            .ok_or(Error::InvalidInode)?;
        assert_ne!(fixture_u32(record, 32)? & 0x1000_0000, 0);
        // The front entry owns the complete 56-byte first region; the other is in system.data.
        assert_eq!(
            fixture_u32(record, 44)?,
            NodeId::File(first).inode().as_u32()
        );
        assert_eq!(fixture_u32(record, 48)? & 0xffff, 56);

        let (removed, moved, file, bytes) = if unlink_first {
            (&first_name, &second_name, second, b"back".as_slice())
        } else {
            (&second_name, &first_name, first, b"front".as_slice())
        };
        fixture.mutate(|pass| {
            let source = pass.directory(source)?;
            let destination = pass.directory(destination)?;
            pass.unlink_file(source, removed)?;
            pass.rename_child(
                source,
                moved,
                destination,
                &destination_name,
                NamespaceDestination::Vacant,
            )
        })?;
        fixture.remount()?;
        fixture.read(|pass| {
            assert_eq!(
                pass.load_node_metadata(NodeId::Directory(source))?
                    .allocation_size()
                    .bytes(),
                0
            );
            for name in [&first_name, &second_name] {
                assert!(matches!(
                    pass.lookup_child(source, name)?,
                    ChildLookup::NotFound
                ));
            }
            assert!(matches!(
                pass.lookup_child(destination, &destination_name)?,
                ChildLookup::Found(child) if *child.node() == NodeId::File(file)
            ));
            let mut actual = [0; 5];
            assert_eq!(
                pass.read_file(file, FileOffset::ZERO, &mut actual)?,
                ReadBytes::from_usize(bytes.len())
            );
            assert_eq!(actual.get(..bytes.len()), Some(bytes));
            Ok(())
        })?;
        let mut reader = DirectoryReader::new(source, DirectoryScanCursor::start());
        for (dot, id) in [(b".".as_slice(), source), (b"..".as_slice(), root)] {
            let entry = fixture
                .read(|pass| pass.next_directory_entry(&mut reader))?
                .ok_or(Error::InvalidDirectoryEntry)?;
            assert_eq!(entry.entry().name().bytes(), dot);
            assert_eq!(
                entry.entry().target(),
                DirectoryEntryTarget::Node(NodeId::Directory(id))
            );
        }
        assert!(
            fixture
                .read(|pass| pass.next_directory_entry(&mut reader))?
                .is_none()
        );
    }
    Ok(())
}
