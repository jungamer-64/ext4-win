//! Directory comparison, spelling preservation and indexed lookup over casefolded names.

use super::*;

#[test]
fn comparison_flags_require_a_declared_directory_encoding() -> Result<()> {
    let mut missing_encoding = Fixture::new()?;
    let node = NodeId::Directory(DirectoryNodeId::ROOT);
    let offset = fixture_inode_offset(&missing_encoding.disk, node)?;
    let flags = fixture_u32(
        &missing_encoding.disk.filesystem,
        offset.checked_add(32).ok_or(Error::ArithmeticOverflow)?,
    )?;
    missing_encoding
        .disk
        .encode_inode(node, flags | 0x4000_0000, None)?;
    let effects = missing_encoding.disk.storage_effects;
    assert_eq!(missing_encoding.remount(), Err(Error::InvalidInode));
    assert_eq!(missing_encoding.disk.storage_effects, effects);
    let mut wrong_kind = casefold_fixture(0, 1)?;
    let node = NodeId::File(wrong_kind.a);
    let offset = fixture_inode_offset(&wrong_kind.disk, node)?;
    let flags = fixture_u32(
        &wrong_kind.disk.filesystem,
        offset.checked_add(32).ok_or(Error::ArithmeticOverflow)?,
    )?;
    wrong_kind
        .disk
        .encode_inode(node, flags | 0x4000_0000, None)?;
    let effects = wrong_kind.disk.storage_effects;
    assert_eq!(wrong_kind.remount(), Err(Error::InvalidInode));
    assert_eq!(wrong_kind.disk.storage_effects, effects);
    Ok(())
}

#[test]
fn casefold_namespace_mutations_preserve_spelling_and_inheritance() -> Result<()> {
    for features in [0, 0x8000] {
        let mut fixture = casefold_fixture(features, 1)?;
        let directory = fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            let directory = pass.create_directory(
                root,
                &Ext4Name::new(b"folded")?,
                NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
            )?;
            pass.set_directory_casefold(directory, DirectoryCasefold::Enabled)?;
            Ok(directory.id())
        })?;
        let stored = Ext4Name::new("Straße".as_bytes())?;
        let alias = Ext4Name::new(b"strasse")?;
        let upper = Ext4Name::new(b"STRASSE")?;
        let file = fixture.mutate(|pass| {
            let directory = pass.directory(directory)?;
            pass.create_file(
                directory,
                &stored,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )
            .map(|file| file.id())
        })?;
        fixture.remount()?;
        let suffix_alias = Ext4Name::new("strasse\u{200d}".as_bytes())?;
        let folded = fixture.read(|pass| pass.lookup_child(directory, &suffix_alias))?;
        assert!(
            matches!(folded, ChildLookup::Found(ref child) if child.name() == &stored && *child.node() == NodeId::File(file))
        );
        let found = fixture.read(|pass| pass.lookup_child(directory, &alias))?;
        assert!(
            matches!(found, ChildLookup::Found(ref child) if child.name() == &stored && *child.node() == NodeId::File(file))
        );
        assert_eq!(
            fixture.mutate(|pass| {
                let directory = pass.directory(directory)?;
                pass.create_file(
                    directory,
                    &upper,
                    NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
                )
                .map(|_file| ())
            }),
            Err(Error::NameAlreadyExists)
        );
        assert_eq!(
            fixture.mutate(|pass| {
                let directory = pass.directory(directory)?;
                pass.set_directory_casefold(directory, DirectoryCasefold::Disabled)
            }),
            Err(Error::DirectoryNotEmpty)
        );
        fixture.mutate(|pass| {
            let directory = pass.directory(directory)?;
            pass.rename_child(
                directory,
                &alias,
                directory,
                &upper,
                NamespaceDestination::Vacant,
            )
        })?;
        fixture.remount()?;
        assert!(
            matches!(fixture.read(|pass| pass.lookup_child(directory, &stored))?,
            ChildLookup::Found(child) if child.name() == &upper && *child.node() == NodeId::File(file))
        );
        fixture.mutate(|pass| {
            let directory = pass.directory(directory)?;
            pass.rename_child(
                directory,
                &stored,
                directory,
                &alias,
                NamespaceDestination::Replace {
                    existing_name: &upper,
                },
            )?;
            pass.unlink_file(directory, &upper)
        })?;
        fixture.mutate(|pass| {
            let directory = pass.directory(directory)?;
            pass.set_directory_casefold(directory, DirectoryCasefold::Disabled)?;
            for name in [&stored, &upper] {
                pass.create_file(
                    directory,
                    name,
                    NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
                )?;
            }
            pass.unlink_file(directory, &stored)?;
            pass.unlink_file(directory, &upper)?;
            pass.set_directory_casefold(directory, DirectoryCasefold::Enabled)
        })?;
        let child = fixture.mutate(|pass| {
            let parent = pass.directory(directory)?;
            let child = pass.create_directory(
                parent,
                &Ext4Name::new(b"Child")?,
                NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
            )?;
            pass.create_file(
                child,
                &stored,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?;
            Ok(child.id())
        })?;
        fixture.remount()?;
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(child, &alias))?,
            ChildLookup::Found(_)
        ));
        fixture.mutate(|pass| {
            let child = pass.directory(child)?;
            pass.unlink_file(child, &upper)?;
            let parent = pass.directory(directory)?;
            pass.remove_empty_directory(parent, &Ext4Name::new(b"CHILD")?)
        })?;
        fixture.remount()?;
    }
    let mut fixture = Fixture::new()?;
    assert_eq!(
        fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            pass.set_directory_casefold(root, DirectoryCasefold::Enabled)
        }),
        Err(Error::UnsupportedWriteFeature)
    );
    Ok(())
}

#[test]
fn short_inline_casefold_insert_preserves_both_regions_and_stored_spelling() -> Result<()> {
    let mut fixture = casefold_fixture(0x8000, 1)?;
    let stored = Ext4Name::new("Stra\u{df}e".as_bytes())?;
    let alias = Ext4Name::new(b"STRASSE")?;
    let miss = Ext4Name::new(b"X-NOVEL")?;
    let (folded, plain, original, bytewise_upper) = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let directory = NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?);
        let folded = pass.create_directory(root, &Ext4Name::new(b"short-folded")?, directory)?;
        let plain = pass.create_directory(root, &Ext4Name::new(b"short-plain")?, directory)?;
        pass.set_directory_casefold(folded, DirectoryCasefold::Enabled)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        for entry in [b"Z", b"b", b"c", b"d"] {
            pass.create_file(folded, &Ext4Name::new(entry)?, metadata)?;
        }
        let original = pass.create_file(folded, &stored, metadata)?;
        let bytewise_original = pass.create_file(plain, &stored, metadata)?;
        let bytewise_upper = pass.create_file(plain, &alias, metadata)?;
        assert_ne!(bytewise_original.id(), bytewise_upper.id());
        Ok((folded.id(), plain.id(), original.id(), bytewise_upper.id()))
    })?;
    fixture.remount()?;
    check_short_folded_inline_regions(&fixture.disk, folded, plain, &stored)?;

    let added = fixture.mutate(|pass| {
        let directory = pass.directory(folded)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        pass.create_file(directory, &miss, metadata)
            .map(|file| file.id())
    })?;
    fixture.remount()?;
    check_short_folded_inline_regions(&fixture.disk, folded, plain, &stored)?;

    let writes = fixture.disk.storage_effects;
    let duplicate = fixture.mutate(|pass| {
        let directory = pass.directory(folded)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        pass.create_file(directory, &alias, metadata)
            .map(|file| file.id())
    });
    assert_eq!(duplicate, Err(Error::NameAlreadyExists));
    assert_eq!(fixture.disk.storage_effects, writes);
    for (directory, query, spelling, id) in [
        (folded, &alias, &stored, original),
        (folded, &miss, &miss, added),
        (plain, &alias, &alias, bytewise_upper),
    ] {
        let found = fixture.read(|pass| pass.lookup_child(directory, query))?;
        assert!(matches!(found, ChildLookup::Found(child)
                if child.name() == spelling && *child.node() == NodeId::File(id)));
    }
    Ok(())
}

/// Distinguishes inline folded and bytewise inodes and verifies that the folded hit is in
/// the second region, not in the first four short entries in its inode prefix.
/// # Errors
/// Propagates inode lookup or a missing raw byte range in the RAM fixture.
fn check_short_folded_inline_regions(
    disk: &Disk,
    folded: DirectoryNodeId,
    plain: DirectoryNodeId,
    stored: &Ext4Name,
) -> Result<()> {
    for (directory, encoding) in [(folded, 0x4000_0000), (plain, 0)] {
        let offset = fixture_inode_offset(disk, NodeId::Directory(directory))?;
        let fields = |relative| {
            offset
                .checked_add(relative)
                .ok_or(Error::ArithmeticOverflow)
        };
        let flags = fixture_u32(&disk.filesystem, fields(32)?)?;
        assert_eq!(flags & 0x5000_0000, 0x1000_0000 | encoding);
        if directory == folded {
            let first = disk
                .filesystem
                .get(fields(44)?..fields(100)?)
                .ok_or(Error::DeviceRange)?;
            let tail = disk
                .filesystem
                .get(fields(128)?..fields(256)?)
                .ok_or(Error::DeviceRange)?;
            let spelling = stored.bytes();
            let contains_spelling = |region: &[u8]| {
                (0..region.len()).any(|start| {
                    start
                        .checked_add(spelling.len())
                        .and_then(|end| region.get(start..end))
                        == Some(spelling)
                })
            };
            assert!(!contains_spelling(first));
            assert!(contains_spelling(tail));
        }
    }
    Ok(())
}

#[test]
fn folded_lookup_and_resumed_htree_enumeration_publish_the_stored_spelling() -> Result<()> {
    let mut fixture = casefold_fixture(0, 1)?;
    let directory = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let directory = pass.create_directory(
            root,
            &Ext4Name::new(b"folded-cursor")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        pass.set_directory_casefold(directory, DirectoryCasefold::Enabled)?;
        Ok(directory.id())
    })?;
    let stored = Ext4Name::new("Straße".as_bytes())?;
    let file = fixture.mutate(|pass| {
        let parent = pass.directory(directory)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let file = pass.create_file(parent, &stored, metadata)?;
        // Include a fitting insertion after the long names force HTree conversion.
        for byte in b'a'..=b'q' {
            pass.create_file(parent, &Ext4Name::new(&[byte; 255])?, metadata)?;
        }
        Ok(file.id())
    })?;
    fixture.remount()?;
    let inode = fixture_inode_offset(&fixture.disk, NodeId::Directory(directory))?;
    let flags = inode.checked_add(32).ok_or(Error::ArithmeticOverflow)?;
    assert_ne!(fixture_u32(&fixture.disk.filesystem, flags)? & 0x1000, 0);
    for (bytes, should_match) in [
        (b"strasse".as_slice(), true),
        (b"absent-folded".as_slice(), false),
        (b"STRASSE".as_slice(), true),
    ] {
        let alias = Ext4Name::new(bytes)?;
        let result = fixture.read(|pass| pass.lookup_child(directory, &alias))?;
        if should_match {
            assert!(
                matches!(result, ChildLookup::Found(child) if child.name() == &stored && *child.node() == NodeId::File(file))
            );
        } else {
            assert!(matches!(result, ChildLookup::NotFound));
        }
    }

    let suffix_alias = Ext4Name::new("strasse\u{200d}".as_bytes())?;
    let folded = fixture.read(|pass| pass.lookup_child(directory, &suffix_alias))?;
    assert!(
        matches!(folded, ChildLookup::Found(ref child) if child.name() == &stored && *child.node() == NodeId::File(file))
    );

    let mut walk = DirectoryReader::new(directory, DirectoryScanCursor::start());
    let (before, expected) = loop {
        let cursor = *walk.cursor();
        let entry = fixture
            .read(|pass| pass.next_directory_entry(&mut walk))?
            .ok_or(Error::DirectoryEntryNotFound)?;
        if entry.entry().target() == DirectoryEntryTarget::Node(NodeId::File(file)) {
            break (cursor, entry);
        }
    };
    assert_eq!(expected.entry().name(), &stored);
    fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
    let mut resumed = DirectoryReader::new(directory, before);
    let mut suspended = false;
    let replay = fixture.read(|pass| {
        let next = pass.next_directory_entry(&mut resumed);
        if matches!(next, Err(Error::OperationSuspended)) {
            suspended = true;
            assert_eq!(resumed.cursor(), &before);
        }
        next
    })?;
    assert!(suspended);
    assert_eq!(resumed.cursor(), expected.next_cursor());
    assert_eq!(replay, Some(expected));
    Ok(())
}

#[test]
fn mounted_casefold_htree_fitting_insert_and_split_preserve_routes() -> Result<()> {
    let mut fixture = casefold_fixture(0x8000, 0)?;
    let directory = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let directory = pass.create_directory(
            root,
            &Ext4Name::new(b"folded-insertion")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        pass.set_directory_casefold(directory, DirectoryCasefold::Enabled)?;
        Ok(directory.id())
    })?;
    let mut bindings = add_long_folded_htree_names(&mut fixture, directory, 0..40)?;
    fixture.remount()?;
    let before = folded_htree_leaf_shape(&fixture.disk, directory)?;
    let short = Ext4Name::new("Stra\u{00df}e-fit".as_bytes())?;
    let fit = fixture.mutate(|pass| {
        let directory = pass.directory(directory)?;
        Ok(pass
            .create_file(
                directory,
                &short,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?
            .id())
    })?;
    fixture.remount()?;
    assert_eq!(folded_htree_leaf_shape(&fixture.disk, directory)?, before);
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(directory, &Ext4Name::new(b"STRASSE-FIT")?))?,
        ChildLookup::Found(child) if child.name() == &short && *child.node() == NodeId::File(fit)
    ));

    bindings.extend(add_long_folded_htree_names(
        &mut fixture,
        directory,
        40..80,
    )?);
    fixture.remount()?;
    let grown = folded_htree_leaf_shape(&fixture.disk, directory)?;
    assert_eq!(grown.1, before.1);
    assert!(grown.0 > before.0);
    assert!(grown.2 > before.2);
    for (index, (stored, file)) in bindings.into_iter().enumerate() {
        let alias = Ext4Name::new(format!("STRASSE-{index:02}-{}", "X".repeat(180)).as_bytes())?;
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(directory, &alias))?,
            ChildLookup::Found(child) if child.name() == &stored && *child.node() == NodeId::File(file)
        ));
    }
    let mut reader = DirectoryReader::new(directory, DirectoryScanCursor::start());
    let mut seen = 0_usize;
    while let Some(entry) = fixture.read(|pass| pass.next_directory_entry(&mut reader))? {
        if !matches!(entry.entry().name().bytes(), b"." | b"..") {
            seen = seen.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        }
    }
    assert_eq!(seen, 81);
    Ok(())
}

/// Populates a valid directory with naturally folded names large enough to exercise HTree splits.
/// # Errors
/// Returns name, insertion, commit or checkpoint errors from the fixture.
fn add_long_folded_htree_names(
    fixture: &mut Fixture,
    directory: DirectoryNodeId,
    indexes: core::ops::Range<u32>,
) -> Result<Vec<(Ext4Name, FileNodeId)>> {
    fixture.mutate(|pass| {
        let directory = pass.directory(directory)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let mut bindings = Vec::new();
        for index in indexes.clone() {
            let name =
                Ext4Name::new(format!("Stra\u{00df}e-{index:02}-{}", "x".repeat(180)).as_bytes())?;
            let file = pass.create_file(directory, &name, metadata)?;
            bindings.push((name, file.id()));
        }
        Ok(bindings)
    })
}

/// Reads the directory's size, physical root and zero-level leaf-route count directly from RAM.
/// # Errors
/// Returns fixture field or extent-offset errors.
/// # Panics
/// Panics if the fixture stops exercising an unencrypted, computed-folded, zero-level HTree.
fn folded_htree_leaf_shape(disk: &Disk, directory: DirectoryNodeId) -> Result<(u32, u64, u32)> {
    let inode = fixture_inode_offset(disk, NodeId::Directory(directory))?;
    let field = |offset| {
        fixture_u32(
            &disk.filesystem,
            inode.checked_add(offset).ok_or(Error::ArithmeticOverflow)?,
        )
    };
    assert_eq!(field(32)? & 0x4000_1800, 0x4000_1000);
    assert_eq!(field(40)? & 0xffff, 0xf30a);
    assert_eq!(field(44)? >> 16, 0);
    assert_eq!(field(52)?, 0);
    let first = (u64::from(field(56)? >> 16) << 32) | u64::from(field(60)?);
    let offset = usize::try_from(first)
        .map_err(|_| Error::ArithmeticOverflow)?
        .checked_mul(4096)
        .ok_or(Error::ArithmeticOverflow)?;
    let root = |field| {
        fixture_u32(
            &disk.filesystem,
            offset.checked_add(field).ok_or(Error::ArithmeticOverflow)?,
        )
    };
    let info = root(28)?;
    assert_ne!(info & 0xff, 6);
    assert_eq!(info & 0x00ff_0000, 0);
    let routes = root(32)? >> 16;
    assert!(routes >= 2);
    Ok((field(4)?, first, routes))
}

#[test]
fn casefold_htree_routes_aliases_and_preserves_invalid_encoding_policy() -> Result<()> {
    let mut fixture = casefold_fixture(0x8000, 0)?;
    let directory = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let directory = pass.create_directory(
            root,
            &Ext4Name::new(b"indexed-folded")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        pass.set_directory_casefold(directory, DirectoryCasefold::Enabled)?;
        Ok(directory.id())
    })?;
    fixture.mutate(|pass| {
        let directory = pass.directory(directory)?;
        for index in 0..40 {
            let name = format!("É-{index:02}-{}", "x".repeat(180));
            pass.create_file(
                directory,
                &Ext4Name::new(name.as_bytes())?,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?;
        }
        Ok(())
    })?;
    fixture.remount()?;
    let offset = fixture_inode_offset(&fixture.disk, NodeId::Directory(directory))?;
    assert_eq!(
        fixture_u32(
            &fixture.disk.filesystem,
            offset.checked_add(32).ok_or(Error::ArithmeticOverflow)?
        )? & 0x1000,
        0x1000
    );
    for index in 0..40 {
        let alias = format!("é-{index:02}-{}", "X".repeat(180));
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(directory, &Ext4Name::new(alias.as_bytes())?))?,
            ChildLookup::Found(_)
        ));
    }
    let old = Ext4Name::new(format!("é-00-{}", "X".repeat(180)).as_bytes())?;
    let new = Ext4Name::new(format!("É-00-{}", "X".repeat(180)).as_bytes())?;
    fixture.mutate(|pass| {
        let directory = pass.directory(directory)?;
        pass.rename_child(
            directory,
            &old,
            directory,
            &new,
            NamespaceDestination::Vacant,
        )
    })?;
    let mut reader = DirectoryReader::new(directory, DirectoryScanCursor::start());
    let mut seen = 0;
    while let Some(entry) = fixture.read(|pass| pass.next_directory_entry(&mut reader))? {
        if !matches!(entry.entry().name().bytes(), b"." | b"..") {
            seen += 1;
        }
    }
    assert_eq!(seen, 40);
    let invalid = Ext4Name::new(b"Mixed\xff")?;
    fixture.mutate(|pass| {
        let directory = pass.directory(directory)?;
        pass.create_file(
            directory,
            &invalid,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )
        .map(|_file| ())
    })?;
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(directory, &invalid))?,
        ChildLookup::Found(_)
    ));
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(directory, &Ext4Name::new(b"mixed\xff")?))?,
        ChildLookup::NotFound
    ));
    fixture.mutate(|pass| {
        let directory = pass.directory(directory)?;
        pass.unlink_file(directory, &invalid)?;
        for index in 0..40 {
            let alias = format!("é-{index:02}-{}", "X".repeat(180));
            pass.unlink_file(directory, &Ext4Name::new(alias.as_bytes())?)?;
        }
        pass.set_directory_casefold(directory, DirectoryCasefold::Disabled)
    })?;
    fixture.remount()?;
    let mut strict = casefold_fixture(0, 1)?;
    let directory = strict.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let directory = pass.create_directory(
            root,
            &Ext4Name::new(b"strict")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        pass.set_directory_casefold(directory, DirectoryCasefold::Enabled)?;
        Ok(directory.id())
    })?;
    let effects = strict.disk.storage_effects;
    assert_eq!(
        strict.mutate(|pass| {
            let directory = pass.directory(directory)?;
            pass.create_file(
                directory,
                &invalid,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )
            .map(|_file| ())
        }),
        Err(Error::InvalidName)
    );
    assert_eq!(strict.disk.storage_effects, effects);
    Ok(())
}

#[test]
fn unchanged_rename_and_empty_write_leave_the_epoch_and_media_untouched() -> Result<()> {
    for features in [0, 0x8000] {
        let mut fixture = casefold_fixture(features, 1)?;
        let stored = Ext4Name::new("Straße".as_bytes())?;
        let alias = Ext4Name::new(b"strasse")?;
        let (parent, file) = fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            let dir = pass.create_directory(
                root,
                &Ext4Name::new(b"folded")?,
                NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
            )?;
            pass.set_directory_casefold(dir, DirectoryCasefold::Enabled)?;
            let child = pass.create_file(
                dir,
                &stored,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?;
            Ok((dir.id(), child.id()))
        })?;
        fixture.remount()?;
        let before = fixture.epoch.sequence();
        let effects = fixture.disk.storage_effects;
        for source in [&stored, &alias] {
            fixture.mutate(|pass| {
                let dir = pass.directory(parent)?;
                pass.rename_child(dir, source, dir, &stored, NamespaceDestination::Vacant)
            })?;
        }
        fixture.mutate(|pass| {
            let file = pass.file(file)?;
            pass.write_file_range(file, FileOffset::from_bytes(2048), &[])
        })?;
        assert_eq!(fixture.epoch.sequence(), before);
        assert_eq!(fixture.disk.storage_effects, effects);
        let missing = Ext4Name::new(b"missing")?;
        assert_eq!(
            fixture.mutate(|pass| {
                let dir = pass.directory(parent)?;
                pass.rename_child(dir, &missing, dir, &missing, NamespaceDestination::Vacant)
            }),
            Err(Error::DirectoryEntryNotFound)
        );
        fixture.mutate(|pass| {
            let file = pass.file(file)?;
            pass.write_file_range(file, FileOffset::ZERO, b"abc")?;
            let dir = pass.directory(parent)?;
            pass.rename_child(
                dir,
                &alias,
                dir,
                &stored,
                NamespaceDestination::Replace {
                    existing_name: &stored,
                },
            )
        })?;
        fixture.remount()?;
        let mut data = [0; 3];
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut data))?;
        assert_eq!(&data, b"abc");
        assert!(
            matches!(fixture.read(|pass|pass.lookup_child(parent,&alias))?,
            ChildLookup::Found(child) if child.name() == &stored && *child.node() == NodeId::File(file))
        );
    }
    Ok(())
}

#[test]
fn folded_rename_only_replaces_the_selected_entry() -> Result<()> {
    for features in [0, 0x8000] {
        let mut fixture = casefold_fixture(features, 1)?;
        let stored = Ext4Name::new("Straße".as_bytes())?;
        let alias = Ext4Name::new(b"strasse")?;
        let other = Ext4Name::new(b"other")?;
        let (directory, source, victim) = fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            let parent = pass.create_directory(
                root,
                &Ext4Name::new(b"folded")?,
                NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
            )?;
            pass.set_directory_casefold(parent, DirectoryCasefold::Enabled)?;
            let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
            let source = pass.create_file(parent, &stored, metadata)?;
            let victim = pass.create_file(parent, &other, metadata)?;
            Ok((parent.id(), source.id(), victim.id()))
        })?;
        let effects = fixture.disk.storage_effects;
        for requested in [&stored, &alias] {
            assert_eq!(
                fixture.mutate(|pass| {
                    let parent = pass.directory(directory)?;
                    pass.rename_child(
                        parent,
                        &alias,
                        parent,
                        requested,
                        NamespaceDestination::Replace {
                            existing_name: &other,
                        },
                    )
                }),
                Err(Error::NameAlreadyExists)
            );
        }
        assert_eq!(fixture.disk.storage_effects, effects);
        assert!(
            matches!(fixture.read(|pass|pass.lookup_child(directory,&other))?,
            ChildLookup::Found(child) if *child.node()==NodeId::File(victim))
        );
        let spelling = Ext4Name::new(b"OTHER")?;
        fixture.mutate(|pass| {
            let parent = pass.directory(directory)?;
            pass.rename_child(
                parent,
                &alias,
                parent,
                &spelling,
                NamespaceDestination::Replace {
                    existing_name: &other,
                },
            )
        })?;
        fixture.remount()?;
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(directory, &stored))?,
            ChildLookup::NotFound
        ));
        assert!(
            matches!(fixture.read(|pass| pass.lookup_child(directory, &other))?,
            ChildLookup::Found(child) if child.name() == &spelling && *child.node() == NodeId::File(source))
        );
    }
    Ok(())
}
