//! Namespace and file observations across encryption key publication and revocation.

use super::*;

/// Supported v2 policy plus an independently chosen key identifier and file nonce.
fn namespace_context(identifier: u8) -> [u8; 40] {
    let mut bytes = [identifier; 40];
    for (destination, source) in bytes.iter_mut().zip([2, 1, 4, 0, 0, 0, 0, 0]) {
        *destination = source;
    }
    bytes
}

/// Selects the routing provider and installs a matching key for an independently encoded parent.
/// # Errors
/// Returns fixture, mount, context encoding, or key publication failure.
fn encrypted_namespace_fixture() -> Result<(Fixture, DirectoryNodeId)> {
    encrypted_namespace_fixture_from(Fixture::new()?)
}

/// Installs an independently encoded directory policy on a caller-selected filesystem profile.
/// # Errors
/// Returns namespace construction, independent context encoding, mount or key publication failure.
#[expect(
    clippy::disallowed_methods,
    reason = "the checked key identifier field has the exact 16-byte source width"
)]
fn encrypted_namespace_fixture_from(mut fixture: Fixture) -> Result<(Fixture, DirectoryNodeId)> {
    let parent = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.create_directory(
            root,
            &Ext4Name::new(b"encrypted")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )
        .map(|directory| directory.id())
    })?;
    let offset = fixture_inode_offset(&fixture.disk, NodeId::Directory(parent))?;
    if fixture_u32(
        &fixture.disk.filesystem,
        offset.checked_add(32).ok_or(Error::ArithmeticOverflow)?,
    )? & 0x1000_0000
        != 0
    {
        let name = Ext4Name::new(&[b'x'; 255])?;
        fixture.mutate(|pass| {
            let parent = pass.directory(parent)?;
            pass.create_file(
                parent,
                &name,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )
            .map(|_file| ())
        })?;
        fixture.mutate(|pass| {
            let parent = pass.directory(parent)?;
            pass.unlink_file(parent, &name)
        })?;
    }
    let key = FscryptMasterKey::from_raw(&[7; 32], &mut PlainCrypto)?;
    let mut context = namespace_context(0x31);
    context
        .get_mut(8..24)
        .ok_or(Error::InvalidEncryptionContext)?
        .copy_from_slice(&key.identifier().bytes());
    fixture
        .disk
        .encode_inode(NodeId::Directory(parent), 0x80800, Some(&context))?;
    fixture.disk.enable_verity_feature()?;
    fixture.remount()?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let change = ResolvedKeyChange::add(&fixture.epoch, &fixture.coordinator, ticket, key)?;
    fixture.publish_keys(change)?;
    fixture.crypto = Box::try_new(ContextCrypto { nonce: 0x50 }).map_err(|_| Error::OutOfMemory)?;
    Ok((fixture, parent))
}

#[test]
fn directory_projection_resumes_before_publishing_plain_and_encrypted_names() -> Result<()> {
    let (mut fixture, encrypted) = encrypted_namespace_fixture()?;
    let plain = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.create_directory(
            root,
            &Ext4Name::new(b"plain")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )
        .map(|directory| directory.id())
    })?;
    let name = Ext4Name::new(b"listed-child")?;
    for parent in [plain, encrypted] {
        let file = fixture.mutate(|pass| {
            let directory = pass.directory(parent)?;
            pass.create_file(
                directory,
                &name,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )
            .map(|file| file.id())
        })?;
        let mut reader = DirectoryReader::new(parent, DirectoryScanCursor::start());
        for dot in [b".".as_slice(), b".."] {
            let entry = fixture
                .read(|pass| pass.next_directory_entry(&mut reader))?
                .ok_or(Error::DirectoryEntryNotFound)?;
            assert_eq!(entry.entry().name().bytes(), dot);
        }
        // Keep the decoded leaf resident but require fresh I/O for projection or validation.
        fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
        let before = *reader.cursor();
        let mut suspended = false;
        let scanned = fixture
            .read(|pass| {
                assert_eq!(reader.cursor(), &before);
                let result = pass.next_directory_entry(&mut reader);
                if matches!(result, Err(Error::OperationSuspended)) {
                    assert_eq!(reader.cursor(), &before);
                    suspended = true;
                }
                result
            })?
            .ok_or(Error::DirectoryEntryNotFound)?;
        assert!(suspended);
        assert_eq!(scanned.ordinal(), before.ordinal());
        assert_eq!(scanned.entry().name(), &name);
        assert_eq!(
            scanned.entry().target(),
            DirectoryEntryTarget::Node(NodeId::File(file))
        );
        assert_eq!(reader.cursor(), scanned.next_cursor());
        assert_eq!(reader.cursor().ordinal(), 3);
        assert!(
            fixture
                .read(|pass| pass.next_directory_entry(&mut reader))?
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn encrypted_lookup_checks_child_policy_even_without_a_key() -> Result<()> {
    let (mut fixture, parent) = encrypted_namespace_fixture()?;
    let name = Ext4Name::new(b"payload")?;
    let file = fixture.mutate(|pass| {
        let parent = pass.directory(parent)?;
        pass.create_file(
            parent,
            &name,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )
        .map(|file| file.id())
    })?;
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(parent, &name))?,
        ChildLookup::Found(child) if *child.node() == NodeId::File(file)
    ));
    let key = FscryptMasterKey::from_raw(&[7; 32], &mut PlainCrypto)?;
    let offset = fixture_inode_offset(&fixture.disk, NodeId::File(file))?;
    let context_start = offset.checked_add(160).ok_or(Error::ArithmeticOverflow)?;
    let context_end = offset.checked_add(256).ok_or(Error::ArithmeticOverflow)?;
    for (flags, context) in [(0x80000, None), (0x80800, Some(namespace_context(0x55)))] {
        fixture
            .disk
            .filesystem
            .get_mut(context_start..context_end)
            .ok_or(Error::InvalidInode)?
            .fill(0);
        fixture
            .disk
            .encode_inode(NodeId::File(file), flags, context.as_ref())?;
        fixture.remount()?;
        let locked_name = fixture.read(|pass| {
            let mut reader = DirectoryReader::new(parent, DirectoryScanCursor::start());
            while let Some(entry) = pass.next_directory_entry(&mut reader)? {
                if entry.entry().target() == DirectoryEntryTarget::Node(NodeId::File(file)) {
                    return Ext4Name::new(entry.entry().name().bytes());
                }
            }
            Err(Error::DirectoryEntryNotFound)
        })?;
        assert_eq!(
            fixture.read(|pass| pass.lookup_child(parent, &locked_name)),
            Err(Error::InvalidEncryptionContext)
        );
        let ticket = fixture.coordinator.admit_mutation()?;
        let change = ResolvedKeyChange::add(
            &fixture.epoch,
            &fixture.coordinator,
            ticket,
            FscryptMasterKey::from_raw(&[7; 32], &mut PlainCrypto)?,
        )?;
        fixture.publish_keys(change)?;
        assert_eq!(
            fixture.epoch.fscrypt_key_presence(key.identifier()),
            FscryptKeyPresence::Present
        );
        assert_eq!(
            fixture.read(|pass| pass.lookup_child(parent, &name)),
            Err(Error::InvalidEncryptionContext)
        );
    }
    Ok(())
}

#[test]
fn encrypted_casefold_namespace_survives_key_removal_and_index_transitions() -> Result<()> {
    for features in [0, 0x8000] {
        let (mut fixture, parent) =
            encrypted_namespace_fixture_from(casefold_fixture(features, 1)?)?;
        let stored = Ext4Name::new("Straße".as_bytes())?;
        let alias = Ext4Name::new(b"strasse")?;
        let upper = Ext4Name::new(b"STRASSE")?;
        let (file, child) = fixture.mutate(|pass| {
            let parent = pass.directory(parent)?;
            pass.set_directory_casefold(parent, DirectoryCasefold::Enabled)?;
            let file = pass.create_file(
                parent,
                &stored,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?;
            let child = pass.create_directory(
                parent,
                &Ext4Name::new(b"Child")?,
                NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
            )?;
            pass.create_file(
                child,
                &Ext4Name::new("Résumé".as_bytes())?,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?;
            pass.rename_child(
                child,
                &Ext4Name::new("RÉSUMÉ".as_bytes())?,
                parent,
                &Ext4Name::new(b"moved")?,
                NamespaceDestination::Vacant,
            )?;
            pass.unlink_file(parent, &Ext4Name::new(b"MOVED")?)?;
            Ok((file.id(), child.id()))
        })?;
        assert!(
            matches!(fixture.read(|pass| pass.lookup_child(parent, &alias))?, ChildLookup::Found(child) if child.name() == &stored && *child.node() == NodeId::File(file))
        );
        assert_eq!(
            fixture.mutate(|pass| {
                let parent = pass.directory(parent)?;
                pass.create_file(
                    parent,
                    &upper,
                    NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
                )
                .map(|_file| ())
            }),
            Err(Error::NameAlreadyExists)
        );
        let child_offset = fixture_inode_offset(&fixture.disk, NodeId::Directory(child))?;
        assert_eq!(
            fixture_u32(
                &fixture.disk.filesystem,
                child_offset
                    .checked_add(32)
                    .ok_or(Error::ArithmeticOverflow)?
            )? & 0x4000_0800,
            0x4000_0800
        );
        fixture.mutate(|pass| {
            let parent = pass.directory(parent)?;
            pass.rename_child(parent, &alias, parent, &upper, NamespaceDestination::Vacant)?;
            for index in 0..24 {
                let name = format!("É-{index:02}-{}", "x".repeat(180));
                pass.create_file(
                    parent,
                    &Ext4Name::new(name.as_bytes())?,
                    NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
                )?;
            }
            Ok(())
        })?;
        let container = fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            let container = pass.create_directory(
                root,
                &Ext4Name::new(b"container")?,
                NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
            )?;
            pass.rename_child(
                root,
                &Ext4Name::new(b"encrypted")?,
                container,
                &Ext4Name::new(b"moved-parent")?,
                NamespaceDestination::Vacant,
            )?;
            Ok(container.id())
        })?;
        assert!(
            matches!(fixture.read(|pass| pass.lookup_child(parent, &Ext4Name::new(b"..")?))?, ChildLookup::Found(found) if *found.node() == NodeId::Directory(container))
        );
        fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            let container = pass.directory(container)?;
            pass.rename_child(
                container,
                &Ext4Name::new(b"moved-parent")?,
                root,
                &Ext4Name::new(b"encrypted")?,
                NamespaceDestination::Vacant,
            )?;
            let parent = pass.directory(parent)?;
            let sibling = pass.create_directory(
                parent,
                &Ext4Name::new(b"Sibling")?,
                NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
            )?;
            pass.rename_child(
                parent,
                &Ext4Name::new(b"CHILD")?,
                sibling,
                &Ext4Name::new(b"nested")?,
                NamespaceDestination::Vacant,
            )?;
            pass.rename_child(
                sibling,
                &Ext4Name::new(b"NESTED")?,
                parent,
                &Ext4Name::new(b"Child")?,
                NamespaceDestination::Vacant,
            )?;
            pass.remove_empty_directory(parent, &Ext4Name::new(b"SIBLING")?)?;
            pass.remove_empty_directory(root, &Ext4Name::new(b"container")?)
        })?;
        let parent_offset = fixture_inode_offset(&fixture.disk, NodeId::Directory(parent))?;
        let root_block = usize::try_from(fixture_u32(
            &fixture.disk.filesystem,
            parent_offset
                .checked_add(60)
                .ok_or(Error::ArithmeticOverflow)?,
        )?)
        .map_err(|_| Error::ArithmeticOverflow)?;
        let version_offset = root_block
            .checked_mul(4096)
            .and_then(|offset| offset.checked_add(28))
            .ok_or(Error::ArithmeticOverflow)?;
        assert_eq!(fixture.disk.filesystem.get(version_offset), Some(&6));
        assert!(
            matches!(fixture.read(|pass| pass.lookup_child(parent, &stored))?, ChildLookup::Found(child) if child.name() == &upper && *child.node() == NodeId::File(file))
        );
        let key = FscryptMasterKey::from_raw(&[7; 32], &mut PlainCrypto)?;
        let identifier = key.identifier();
        let ticket = fixture.coordinator.admit_mutation()?;
        let change =
            ResolvedKeyChange::remove(&fixture.epoch, &fixture.coordinator, ticket, identifier)?;
        let effects = fixture.disk.storage_effects;
        fixture.publish_keys(change)?;
        assert_eq!(fixture.disk.storage_effects, effects);
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(parent, &alias)),
            Err(Error::MissingEncryptionKey)
        ));
        let mut reader = DirectoryReader::new(parent, DirectoryScanCursor::start());
        let mut files = Vec::new();
        let mut child_name = None;
        while let Some(entry) = fixture.read(|pass| pass.next_directory_entry(&mut reader))? {
            let entry = entry.into_entry();
            if matches!(entry.name().bytes(), b"." | b"..") {
                continue;
            }
            assert!(entry.name().bytes().len() <= 255);
            assert!(
                matches!(fixture.read(|pass| pass.lookup_child(parent, entry.name()))?, ChildLookup::Found(found) if DirectoryEntryTarget::Node(*found.node()) == entry.target())
            );
            match entry.target() {
                DirectoryEntryTarget::Node(NodeId::File(_)) => {
                    files.push(entry.name().try_to_owned_name()?)
                }
                DirectoryEntryTarget::Node(NodeId::Directory(_)) => {
                    child_name = Some(entry.name().try_to_owned_name()?)
                }
                _ => return Err(Error::WrongInodeKind),
            }
        }
        assert_eq!(files.len(), 25);
        assert!(
            files
                .iter()
                .any(|name| name.bytes().starts_with(b"_fscrypt_."))
        );
        assert!(
            files
                .iter()
                .any(|name| !name.bytes().starts_with(b"_fscrypt_."))
        );
        fixture.mutate(|pass| {
            let parent = pass.directory(parent)?;
            for name in &files {
                pass.unlink_file(parent, name)?;
            }
            pass.remove_empty_directory(
                parent,
                child_name.as_ref().ok_or(Error::DirectoryEntryNotFound)?,
            )
        })?;
        let ticket = fixture.coordinator.admit_mutation()?;
        let change = ResolvedKeyChange::add(&fixture.epoch, &fixture.coordinator, ticket, key)?;
        fixture.publish_keys(change)?;
        fixture.mutate(|pass| {
            let parent = pass.directory(parent)?;
            pass.set_directory_casefold(parent, DirectoryCasefold::Disabled)?;
            for name in [b"A", b"a"] {
                pass.create_file(
                    parent,
                    &Ext4Name::new(name)?,
                    NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
                )?;
            }
            Ok(())
        })?;
        assert_ne!(fixture.disk.filesystem.get(version_offset), Some(&6));
        fixture.mutate(|pass| {
            let parent = pass.directory(parent)?;
            for name in [b"A", b"a"] {
                pass.unlink_file(parent, &Ext4Name::new(name)?)?;
            }
            pass.set_directory_casefold(parent, DirectoryCasefold::Enabled)
        })?;
        fixture.remount()?;
        assert_eq!(fixture.disk.filesystem.get(version_offset), Some(&6));
        let mut reader = DirectoryReader::new(parent, DirectoryScanCursor::start());
        let mut entries = 0;
        while fixture
            .read(|pass| pass.next_directory_entry(&mut reader))?
            .is_some()
        {
            entries += 1;
        }
        assert_eq!(entries, 2);
    }
    Ok(())
}

#[test]
fn encrypted_casefold_preserves_filesystem_invalid_encoding_policy() -> Result<()> {
    for flags in [0, 1] {
        let (mut fixture, parent) = encrypted_namespace_fixture_from(casefold_fixture(0, flags)?)?;
        fixture.mutate(|pass| {
            let parent = pass.directory(parent)?;
            pass.set_directory_casefold(parent, DirectoryCasefold::Enabled)
        })?;
        let invalid = Ext4Name::new(b"Mixed\xff")?;
        let effects = fixture.disk.storage_effects;
        let result = fixture.mutate(|pass| {
            let parent = pass.directory(parent)?;
            pass.create_file(
                parent,
                &invalid,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )
            .map(|file| file.id())
        });
        if flags == 1 {
            assert_eq!(result, Err(Error::InvalidName));
            assert_eq!(fixture.disk.storage_effects, effects);
        } else {
            let file = result?;
            assert!(
                matches!(fixture.read(|pass| pass.lookup_child(parent, &invalid))?, ChildLookup::Found(child) if *child.node() == NodeId::File(file))
            );
            assert!(matches!(
                fixture.read(|pass| pass.lookup_child(parent, &Ext4Name::new(b"mixed\xff")?))?,
                ChildLookup::NotFound
            ));
            fixture.mutate(|pass| {
                let parent = pass.directory(parent)?;
                pass.unlink_file(parent, &invalid)
            })?;
        }
    }
    Ok(())
}

#[test]
fn encrypted_creation_uses_staged_contexts_for_names_links_and_contents() -> Result<()> {
    let (mut fixture, parent) = encrypted_namespace_fixture()?;
    let (directory, file) = fixture.mutate(|pass| {
        let parent = pass.directory(parent)?;
        let directory = pass.create_directory(
            parent,
            &Ext4Name::new(b"sub")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        let file = pass.create_file(
            directory,
            &Ext4Name::new(b"payload")?,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )?;
        pass.create_file(
            directory,
            &Ext4Name::new(b"a:b")?,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )?;
        pass.reserve_file_allocation(file, FileAllocationSize::from_bytes(8192))?;
        let node = pass.node(NodeId::File(file.id()))?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::User, b"large")?,
            XattrValue::new(&[b'X'; 512])?,
        )?;
        pass.write_file_range(file, FileOffset::from_bytes(5), b"secret")?;
        let source = pass.hard_link_source(HardLinkNodeId::File(file.id()))?;
        pass.create_hard_link(
            source,
            directory,
            &Ext4Name::new(b"link")?,
            NamespaceDestination::Vacant,
        )?;
        pass.rename_child(
            directory,
            &Ext4Name::new(b"payload")?,
            directory,
            &Ext4Name::new(b"renamed")?,
            NamespaceDestination::Vacant,
        )?;
        Ok((directory.id(), file.id()))
    })?;
    // Remount discards keys. The new snapshot must reacquire the same master key explicitly.
    fixture.remount()?;
    let key = FscryptMasterKey::from_raw(&[7; 32], &mut PlainCrypto)?;
    let ticket = fixture.coordinator.admit_mutation()?;
    fixture.publish_keys(ResolvedKeyChange::add(
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        key,
    )?)?;
    for name in [b"renamed".as_slice(), b"link".as_slice()] {
        let name = Ext4Name::new(name)?;
        let found = fixture.read(|pass| pass.lookup_child(directory, &name))?;
        assert!(matches!(found, ChildLookup::Found(child) if *child.node() == NodeId::File(file)));
    }
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(directory, &Ext4Name::new(b"a:b")?))?,
        ChildLookup::Found(_)
    ));
    let mut bytes = [0xff; 11];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?,
        ReadBytes::from_usize(11)
    );
    assert_eq!(&bytes, b"\0\0\0\0\0secret");
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.zero_file_range(
            file,
            FileOffset::from_bytes(6),
            FileOffset::from_bytes(10),
            ext4_core::ZeroRangeAllocation::Release,
        )
    })?;
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?;
    assert_eq!(&bytes, b"\0\0\0\0\0s\0\0\0\0t");
    Ok(())
}

#[test]
fn encrypted_append_preserves_staged_and_committed_attributes_and_requires_fresh_keys() -> Result<()>
{
    // Exercise a local value in an external xattr block and the separate value-inode path.
    for (features, length) in [(0, 512), (0x400, 8192)] {
        let (mut fixture, parent) =
            encrypted_namespace_fixture_from(fixture_with_incompatible_features(features)?)?;
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, 1120)? & 0x400,
            features
        );
        let value = vec![b'v'; length];
        let file = fixture.mutate(|pass| {
            let parent = pass.directory(parent)?;
            let file = pass.create_file(
                parent,
                &Ext4Name::new(b"append")?,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?;
            let node = pass.node(NodeId::File(file.id()))?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::User, b"label")?,
                XattrValue::new(&value)?,
            )?;
            pass.write_file_range(file, FileOffset::ZERO, b"pre")?;
            pass.write_file_range(file, FileOffset::from_bytes(3), b"fix")?;
            Ok(file.id())
        })?;
        fixture.mutate(|pass| {
            let file = pass.file(file)?;
            pass.write_file_range(file, FileOffset::from_bytes(8), b"end")
        })?;
        let mut readback = [0xff; 11];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut readback))?,
            ReadBytes::from_usize(11)
        );
        assert_eq!(&readback, b"prefix\0\0end");
        let name = XattrName::new(XattrNamespace::User, b"label")?;
        let after = fixture.read(|pass| pass.read_xattr(NodeId::File(file), &name))?;
        assert_eq!(
            after.as_ref().map(XattrValue::bytes),
            Some(value.as_slice())
        );
        let effects = fixture.disk.storage_effects;
        assert_eq!(
            fixture
                .mutate(|pass| {
                    let file = pass.file(file)?;
                    pass.initialize_contiguous_file_tail(file, FileSize::from_bytes(4096), None)
                })
                .err(),
            Some(Error::UnsupportedInodeMutation)
        );
        assert_eq!(fixture.disk.storage_effects, effects);
        fixture.remount()?;
        let effects = fixture.disk.storage_effects;
        assert_eq!(
            fixture.mutate(|pass| {
                let file = pass.file(file)?;
                pass.write_file_range(file, FileOffset::from_bytes(11), b"!")
            }),
            Err(Error::MissingEncryptionKey)
        );
        assert_eq!(fixture.disk.storage_effects, effects);
    }
    Ok(())
}

/// Drives a real resolve and commit, counting only lower reads of the supplied data blocks.
fn encrypted_write_reads(
    fixture: &mut Fixture,
    file: FileNodeId,
    writes: &[(u64, &[u8])],
    homes: &[u64],
) -> Result<Vec<u32>> {
    let mut counts = vec![0_u32; homes.len()];
    let ticket = fixture.coordinator.admit_mutation()?;
    let mut operation = MutationResolveOperation::new(&fixture.profile);
    let mut event = OperationEvent::Admitted;
    let mut cache = MetadataCache::default();
    let resolved = loop {
        let mut ready = operation.accept(event)?;
        let result = (|| {
            let mut pass = ready.begin_pass(
                fixture
                    .coordinator
                    .mutation_context(cache.access(&fixture.epoch))?,
                Ext4Timestamp::from_seconds(2),
                fixture.crypto.as_mut(),
            )?;
            let selected = pass.file(file)?;
            for &(offset, bytes) in writes {
                pass.write_file_range(selected, FileOffset::from_bytes(offset), bytes)?;
            }
            pass.resolve(ticket, &fixture.coordinator)
        })();
        match ready.finish(result) {
            MutationResolveTransition::SubmitLower { request, suspended } => {
                let StorageRequest::Read { offset, buffer, .. } = &request else {
                    return Err(Error::DeviceIo);
                };
                for (count, &home) in counts.iter_mut().zip(homes) {
                    if offset.get() == home {
                        assert_eq!(buffer.len(), 4096);
                        *count = count.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                    }
                }
                operation = suspended;
                event = OperationEvent::StorageCompleted(fixture.disk.complete(request)?);
            }
            MutationResolveTransition::Complete(result) => {
                let MutationResolution::Changed(change) = result? else {
                    return Err(Error::DeviceIo);
                };
                break change;
            }
        }
    };
    let ready = resolved
        .reserve(
            fixture.coordinator.grant_intent(ticket),
            &fixture.coordinator,
        )?
        .prepare_commit(
            fixture
                .coordinator
                .acquire_commit(ticket)?
                .ok_or(Error::ClusterReferenceConflict)?,
            &mut fixture.coordinator,
            &fixture.epoch,
            &mut fixture.cache,
        )?;
    fixture.epoch =
        fixture
            .disk
            .commit(&mut fixture.coordinator, &mut fixture.cache, ticket, ready)?;
    Ok(counts)
}

#[test]
fn encrypted_allocation_writes_read_only_partial_mapped_edges() -> Result<()> {
    for journaled in [false, true] {
        let (mut fixture, parent) = encrypted_namespace_fixture()?;
        for (name, offset) in [
            (b"extend".as_slice(), None),
            (b"tail", Some(0)),
            (b"head", Some(4093)),
        ] {
            let file = fixture.mutate(|pass| {
                let parent = pass.directory(parent)?;
                let file = pass.create_file(
                    parent,
                    &Ext4Name::new(name)?,
                    NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
                )?;
                pass.write_file_range(file, FileOffset::ZERO, &[b'a'; 4096])?;
                if offset.is_some() {
                    pass.write_file_range(file, FileOffset::from_bytes(8192), &[b'c'; 4096])?;
                }
                Ok(file.id())
            })?;
            let inode = fixture_inode_offset(&fixture.disk, NodeId::File(file))?;
            if journaled {
                let flags = fixture_u32(
                    &fixture.disk.filesystem,
                    inode.checked_add(32).ok_or(Error::DeviceRange)?,
                )?;
                fixture
                    .disk
                    .encode_inode(NodeId::File(file), flags | 0x4000, None)?;
                fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
            }
            // The small 4 KiB fixture stores both one-block extents in the inode root.
            let home = |field| {
                let raw = fixture_u32(
                    &fixture.disk.filesystem,
                    inode.checked_add(field).ok_or(Error::DeviceRange)?,
                )?;
                u64::from(raw).checked_mul(4096).ok_or(Error::DeviceRange)
            };
            let first = home(60)?;
            let expected = if let Some(start) = offset {
                let last = home(72)?;
                assert_ne!(first, last);
                let replacement = vec![b'x'; 8195];
                let counts = encrypted_write_reads(
                    &mut fixture,
                    file,
                    &[(start, &replacement)],
                    &[first, last],
                )?;
                assert_eq!(counts, if start == 0 { [0, 1] } else { [1, 0] });
                let mut expected = vec![b'x'; 12288];
                if start == 0 {
                    expected
                        .get_mut(8195..)
                        .ok_or(Error::DeviceRange)?
                        .fill(b'c');
                } else {
                    expected
                        .get_mut(..4093)
                        .ok_or(Error::DeviceRange)?
                        .fill(b'a');
                }
                expected
            } else {
                // Extend twice, replacing the preceding staged image, then patch across both units.
                let initial = vec![b'b'; 4113];
                let replacement = vec![b'z'; 8192];
                let counts = encrypted_write_reads(
                    &mut fixture,
                    file,
                    &[(0, &initial), (0, &replacement), (4094, b"++++")],
                    &[first],
                )?;
                assert_eq!(counts, [0]);
                let mut expected = replacement;
                expected
                    .get_mut(4094..4098)
                    .ok_or(Error::DeviceRange)?
                    .fill(b'+');
                expected
            };
            let mut readback = vec![0; expected.len()];
            assert_eq!(
                fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut readback))?,
                ReadBytes::from_usize(expected.len())
            );
            assert_eq!(readback, expected);
        }
    }
    Ok(())
}

/// Records the ordered filesystem sequence, then completes the normal barriers and checkpoint.
fn checkpoint_encrypted_writes(
    fixture: &mut Fixture,
    ticket: u64,
    prepared: CommitReadyMutation,
) -> Result<Vec<(usize, Vec<u8>)>> {
    let mut writes = Vec::new();
    let mut sequence = prepared.start();
    let ordered = loop {
        match sequence.advance() {
            StorageRequestSequenceStep::Submit { request, suspended } => {
                let StorageRequest::Write {
                    target: StorageTarget::Filesystem,
                    offset,
                    buffer,
                } = &request
                else {
                    return Err(Error::DeviceIo);
                };
                assert_eq!(buffer.len(), 4096);
                writes.push((
                    usize::try_from(offset.get()).map_err(|_| Error::DeviceRange)?,
                    buffer.to_vec(),
                ));
                sequence = suspended.complete(fixture.disk.complete(request)?)?;
            }
            StorageRequestSequenceStep::Finished(ordered) => break ordered,
        }
    };
    let (flush, pending) = ordered.submit();
    assert!(matches!(
        flush,
        StorageRequest::Flush {
            target: StorageTarget::Filesystem
        }
    ));
    let next = pending.complete(fixture.disk.complete(flush)?)?;
    let payload = fixture.disk.sequence(next)?;
    let commit = fixture.disk.transfer(payload.submit())?;
    let durability = fixture.disk.transfer(commit.submit())?;
    let (flush, pending) = durability.submit();
    let durable = pending.complete(fixture.disk.complete(flush)?)?;
    let (epoch, checkpoint) = durable
        .publish(
            fixture
                .coordinator
                .acquire_visibility(ticket)
                .ok_or(Error::ClusterReferenceConflict)?,
            &mut fixture.coordinator,
        )
        .map_err(|(error, _)| error)?
        .into_parts();
    fixture.cache.publish(&epoch);
    let home = fixture.disk.sequence(
        checkpoint
            .start(
                fixture
                    .coordinator
                    .acquire_checkpoint(epoch.sequence())
                    .ok_or(Error::ClusterReferenceConflict)?,
                &fixture.coordinator,
            )
            .map_err(|(error, _)| error)?,
    )?;
    let record = fixture.disk.transfer(home.submit())?;
    let durability = fixture.disk.transfer(record.submit())?;
    let (flush, pending) = durability.submit();
    let clean = pending.complete(fixture.disk.complete(flush)?)?;
    fixture.epoch = clean
        .publish(&mut fixture.coordinator)
        .map_err(|(error, _)| error)?;
    fixture.cache.publish(&fixture.epoch);
    Ok(writes)
}

#[test]
fn encrypted_holes_publish_only_complete_ordered_ciphertext_for_fresh_claims() -> Result<()> {
    let mut expected = vec![0; 12288];
    expected
        .get_mut(13..4096)
        .ok_or(Error::DeviceRange)?
        .fill(b'a');
    expected
        .get_mut(4096..8192)
        .ok_or(Error::DeviceRange)?
        .fill(b'b');
    expected
        .get_mut(8192..12259)
        .ok_or(Error::DeviceRange)?
        .fill(b'c');
    let payload = expected.get(13..12259).ok_or(Error::DeviceRange)?;
    for (reserved, journaled) in [(false, false), (true, false), (false, true)] {
        let (mut fixture, parent) = encrypted_namespace_fixture()?;
        let file = fixture.mutate(|pass| {
            let parent = pass.directory(parent)?;
            let file = pass.create_file(
                parent,
                &Ext4Name::new(b"fresh-hole")?,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?;
            pass.extend_file(file, FileSize::from_bytes(12288))?;
            Ok(file.id())
        })?;
        let inode = fixture_inode_offset(&fixture.disk, NodeId::File(file))?;
        if journaled {
            let flags = fixture_u32(
                &fixture.disk.filesystem,
                inode.checked_add(32).ok_or(Error::DeviceRange)?,
            )?;
            fixture
                .disk
                .encode_inode(NodeId::File(file), flags | 0x4000, None)?;
            fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
        }
        let ticket = fixture.coordinator.admit_mutation()?;
        let (resolved, ()) = fixture.disk.resolve_change(
            &fixture.profile,
            &fixture.epoch,
            &fixture.coordinator,
            ticket,
            fixture.crypto.as_mut(),
            |pass| {
                let selected = pass.file(file)?;
                if reserved {
                    pass.reserve_file_allocation(selected, FileAllocationSize::from_bytes(12288))?;
                }
                pass.write_file_range(selected, FileOffset::from_bytes(13), payload)
            },
        )?;
        let prepared = resolved
            .reserve(
                fixture.coordinator.grant_intent(ticket),
                &fixture.coordinator,
            )?
            .prepare_commit(
                fixture
                    .coordinator
                    .acquire_commit(ticket)?
                    .ok_or(Error::ClusterReferenceConflict)?,
                &mut fixture.coordinator,
                &fixture.epoch,
                &mut fixture.cache,
            )?;
        let writes = checkpoint_encrypted_writes(&mut fixture, ticket, prepared)?;
        // Compare the ordered writes with the actual contiguous mapping and checkpoint bytes.
        let length = fixture_u32(
            &fixture.disk.filesystem,
            inode.checked_add(56).ok_or(Error::DeviceRange)?,
        )?;
        assert_eq!(length, 3);
        let first = fixture_u32(
            &fixture.disk.filesystem,
            inode.checked_add(60).ok_or(Error::DeviceRange)?,
        )?;
        let first = usize::try_from(first)
            .map_err(|_| Error::DeviceRange)?
            .checked_mul(4096)
            .ok_or(Error::DeviceRange)?;
        let order: &[(usize, bool)] = if journaled {
            &[(0, true), (1, true), (2, true)]
        } else if reserved {
            &[
                (0, true),
                (1, true),
                (2, true),
                (0, false),
                (1, false),
                (2, false),
            ]
        } else {
            &[(0, false), (1, false), (2, false)]
        };
        assert_eq!(writes.len(), order.len());
        for ((offset, bytes), &(unit, zero)) in writes.iter().zip(order) {
            let relative = unit.checked_mul(4096).ok_or(Error::DeviceRange)?;
            assert_eq!(
                *offset,
                first.checked_add(relative).ok_or(Error::DeviceRange)?
            );
            let end = offset.checked_add(4096).ok_or(Error::DeviceRange)?;
            let home = fixture
                .disk
                .filesystem
                .get(*offset..end)
                .ok_or(Error::DeviceRange)?;
            let plain = expected
                .get(relative..)
                .and_then(|tail| tail.get(..4096))
                .ok_or(Error::DeviceRange)?;
            assert_ne!(home, plain);
            if zero {
                assert!(bytes.iter().all(|byte| *byte == 0));
            } else {
                assert_eq!(bytes.as_slice(), home);
            }
        }
        let mut readback = vec![0xff; expected.len()];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut readback))?,
            ReadBytes::from_usize(expected.len())
        );
        assert_eq!(readback, expected);
    }
    Ok(())
}

#[test]
fn encrypted_partial_zero_and_truncate_preserve_prefix_and_clear_padding() -> Result<()> {
    let (mut fixture, parent) = encrypted_namespace_fixture()?;
    let width = u64::from(fixture.epoch.geometry().block_size().bytes());
    let width_usize = usize::try_from(width).map_err(|_| Error::ArithmeticOverflow)?;
    let mut expected = vec![b'P'; width_usize];
    let file = fixture.mutate(|pass| {
        let parent = pass.directory(parent)?;
        let file = pass.create_file(
            parent,
            &Ext4Name::new(b"partial-plaintext")?,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )?;
        pass.write_file_range(file, FileOffset::ZERO, &expected)?;
        Ok(file.id())
    })?;
    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.zero_file_range(
            selected,
            FileOffset::from_bytes(6),
            FileOffset::from_bytes(10),
            ext4_core::ZeroRangeAllocation::Retain,
        )
    })?;
    expected.get_mut(6..10).ok_or(Error::DeviceRange)?.fill(0);
    let mut payload = vec![0xff; width_usize];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut payload))?,
        ReadBytes::from_usize(width_usize),
    );
    assert_eq!(payload, expected);

    let inode = fixture_inode_offset(&fixture.disk, NodeId::File(file))?;
    let high = fixture_u32(
        &fixture.disk.filesystem,
        inode.checked_add(56).ok_or(Error::ArithmeticOverflow)?,
    )? >> 16;
    let low = fixture_u32(
        &fixture.disk.filesystem,
        inode.checked_add(60).ok_or(Error::ArithmeticOverflow)?,
    )?;
    let physical = (u64::from(high) << 32) | u64::from(low);
    let start = usize::try_from(
        physical
            .checked_mul(width)
            .ok_or(Error::ArithmeticOverflow)?,
    )
    .map_err(|_| Error::ArithmeticOverflow)?;
    let end = start
        .checked_add(width_usize)
        .ok_or(Error::ArithmeticOverflow)?;
    let before = fixture
        .disk
        .filesystem
        .get(start..end)
        .ok_or(Error::DeviceRange)?
        .to_vec();
    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.truncate_file(selected, FileSize::from_bytes(31))
    })?;
    let after = fixture
        .disk
        .filesystem
        .get(start..end)
        .ok_or(Error::DeviceRange)?;
    assert_eq!(after.get(..31), before.get(..31));
    // ContextCrypto XORs with a fixed mask for the same key and logical unit. Verify that
    // the encrypted suffix was rewritten from b'P' to zero before any later file growth.
    assert!(
        before
            .get(31..)
            .ok_or(Error::DeviceRange)?
            .iter()
            .zip(after.get(31..).ok_or(Error::DeviceRange)?)
            .all(|(prior, new)| *prior ^ b'P' == *new)
    );
    payload.fill(0xff);
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut payload))?,
        ReadBytes::from_usize(31),
    );
    assert_eq!(payload.get(..31), expected.get(..31));
    assert!(
        payload
            .get(31..)
            .ok_or(Error::DeviceRange)?
            .iter()
            .all(|byte| *byte == 0xff)
    );
    Ok(())
}

#[test]
fn new_encrypted_inode_can_enable_verity_in_its_creation_transaction() -> Result<()> {
    let (mut fixture, parent) = encrypted_namespace_fixture()?;
    let enable = FsverityEnable::new(
        FsverityHashAlgorithm::Sha256,
        FsverityBlockSize::new(1024)?,
        FsveritySalt::empty(),
        FsveritySignature::empty(),
    );
    let file = fixture.mutate(|pass| {
        let parent = pass.directory(parent)?;
        let file = pass.create_file(
            parent,
            &Ext4Name::new(b"verified")?,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )?;
        // Leave the first block sparse, then cover a full data unit and a short tail.
        pass.write_file_range(file, FileOffset::from_bytes(4096), b"interior")?;
        pass.write_file_range(file, FileOffset::from_bytes(8192), b"verified")?;
        pass.enable_verity(file, &enable)?;
        Ok(file.id())
    })?;
    let mut bytes = [0; 8];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::from_bytes(4096), &mut bytes))?,
        ReadBytes::from_usize(8)
    );
    assert_eq!(&bytes, b"interior");
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::from_bytes(8192), &mut bytes))?,
        ReadBytes::from_usize(8)
    );
    assert_eq!(&bytes, b"verified");
    Ok(())
}

#[test]
fn mount_keys_publish_without_storage_and_disappear_on_remount() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let before = (
        fixture_crc32c(u32::MAX, &fixture.disk.filesystem),
        fixture_crc32c(u32::MAX, &fixture.disk.journal),
    );
    let key = FscryptMasterKey::from_raw(&[7; 32], &mut PlainCrypto)?;
    let identifier = key.identifier();
    assert_eq!(
        identifier.bytes(),
        [
            0x11, 0x01, 0x42, 0x0d, 0x49, 0x92, 0x90, 0xb0, 0x05, 0xfc, 0x68, 0x15, 0x27, 0x25,
            0x71, 0x59
        ]
    );
    let ticket = fixture.coordinator.admit_mutation()?;
    let change = ResolvedKeyChange::add(&fixture.epoch, &fixture.coordinator, ticket, key)?;
    fixture.publish_keys(change)?;
    assert_eq!(
        fixture.epoch.fscrypt_key_presence(identifier),
        FscryptKeyPresence::Present
    );
    let published = fixture.epoch.sequence();

    let ticket = fixture.coordinator.admit_mutation()?;
    let abandoned =
        ResolvedKeyChange::remove(&fixture.epoch, &fixture.coordinator, ticket, identifier)?
            .reserve(
                fixture.coordinator.grant_intent(ticket),
                &fixture.coordinator,
            )?
            .prepare(
                fixture
                    .coordinator
                    .acquire_commit(ticket)?
                    .ok_or(ext4_core::Error::ClusterReferenceConflict)?,
                &mut fixture.coordinator,
                &fixture.epoch,
            )?;
    abandoned
        .abort(&mut fixture.coordinator)
        .map_err(|(error, _prepared)| error)?;
    assert_eq!(fixture.epoch.sequence(), published);
    assert_eq!(
        fixture.epoch.fscrypt_key_presence(identifier),
        FscryptKeyPresence::Present
    );

    let ticket = fixture.coordinator.admit_mutation()?;
    let removal =
        ResolvedKeyChange::remove(&fixture.epoch, &fixture.coordinator, ticket, identifier)?;
    fixture.publish_keys(removal)?;
    assert_eq!(
        fixture.epoch.fscrypt_key_presence(identifier),
        FscryptKeyPresence::Absent
    );
    let ticket = fixture.coordinator.admit_mutation()?;
    let absent =
        ResolvedKeyChange::remove(&fixture.epoch, &fixture.coordinator, ticket, identifier)?;
    fixture.publish_keys(absent)?;

    let key = FscryptMasterKey::from_raw(&[7; 32], &mut PlainCrypto)?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let addition = ResolvedKeyChange::add(&fixture.epoch, &fixture.coordinator, ticket, key)?;
    fixture.publish_keys(addition)?;
    assert_eq!(
        before,
        (
            fixture_crc32c(u32::MAX, &fixture.disk.filesystem),
            fixture_crc32c(u32::MAX, &fixture.disk.journal),
        )
    );
    let (_, remounted, _, _mmp) = fixture.disk.mount(MountAccess::ReadWrite)?.into_parts();
    assert_eq!(
        remounted.fscrypt_key_presence(identifier),
        FscryptKeyPresence::Absent
    );
    Ok(())
}

#[test]
fn key_publication_revalidates_keys_and_retains_independent_file_commits() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let first = FscryptMasterKey::from_raw(&[1; 32], &mut PlainCrypto)?;
    let first_id = first.identifier();
    let ticket = fixture.coordinator.admit_mutation()?;
    let first = ResolvedKeyChange::add(&fixture.epoch, &fixture.coordinator, ticket, first)?;
    let second = FscryptMasterKey::from_raw(&[2; 32], &mut PlainCrypto)?;
    let second_id = second.identifier();
    let stale_ticket = fixture.coordinator.admit_mutation()?;
    let stale = ResolvedKeyChange::add(&fixture.epoch, &fixture.coordinator, stale_ticket, second)?;
    fixture.publish_keys(first)?;
    assert!(matches!(
        stale.reserve(
            fixture.coordinator.grant_intent(stale_ticket),
            &fixture.coordinator
        ),
        Err(Error::ClusterReferenceConflict)
    ));
    let ticket = fixture.coordinator.admit_mutation()?;
    let second = FscryptMasterKey::from_raw(&[2; 32], &mut PlainCrypto)?;
    let pending = ResolvedKeyChange::add(&fixture.epoch, &fixture.coordinator, ticket, second)?;
    let b = fixture.b;
    fixture.mutate(|pass| {
        let file = pass.file(b)?;
        pass.write_file_range(file, FileOffset::ZERO, &[b'B'; 8192])
    })?;
    let a = fixture.a;
    let mut pending_data = [0; 1];
    let (pending_read, request) = fixture.suspend_payload(a, &mut pending_data)?;
    fixture.publish_keys(pending)?;
    let completion = fixture.disk.complete(request)?;
    match pending_read.run(
        OperationEvent::StorageCompleted(completion),
        fixture
            .coordinator
            .read_context(fixture.cache.access(&fixture.epoch))?,
        &mut PlainCrypto,
        |pass| pass.read_file(a, FileOffset::ZERO, &mut pending_data),
    ) {
        ReadTransition::Complete(result) => assert_eq!(result?, ReadBytes::from_usize(1)),
        ReadTransition::SubmitLower { .. } => return Err(Error::DeviceIo),
    }
    assert_eq!(pending_data, [b'a']);
    assert_eq!(
        fixture.epoch.fscrypt_key_presence(first_id),
        FscryptKeyPresence::Present
    );
    assert_eq!(
        fixture.epoch.fscrypt_key_presence(second_id),
        FscryptKeyPresence::Present
    );
    let mut data = [0; 8192];
    assert_eq!(
        fixture.read(|pass| pass.read_file(b, FileOffset::ZERO, &mut data))?,
        ReadBytes::from_usize(data.len())
    );
    assert_eq!(data, [b'B'; 8192]);
    // Exercise the allocation ownership retained by the key epoch in a subsequent disk mutation.
    fixture.mutate(|pass| {
        let file = pass.file(b)?;
        pass.truncate_file(file, FileSize::from_bytes(0))
    })?;
    Ok(())
}

#[test]
fn key_removal_revokes_encrypted_reads_and_resolved_mutations() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    let key = FscryptMasterKey::from_raw(&[7; 32], &mut PlainCrypto)?;
    let identifier = key.identifier();
    let mut context = namespace_context(0x55);
    for (byte, identifier_byte) in context.iter_mut().skip(8).zip(identifier.bytes()) {
        *byte = identifier_byte;
    }
    fixture
        .disk
        .encode_inode(NodeId::File(a), 0x0008_0800, Some(&context))?;
    let b = fixture.b;
    fixture
        .disk
        .encode_inode(NodeId::File(b), 0x0008_0800, Some(&context))?;
    let (profile, epoch, coordinator, _mmp) =
        fixture.disk.mount(MountAccess::ReadWrite)?.into_parts();
    fixture.profile = profile;
    fixture.epoch = epoch;
    fixture.coordinator = coordinator;
    fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let addition = ResolvedKeyChange::add(&fixture.epoch, &fixture.coordinator, ticket, key)?;
    fixture.publish_keys(addition)?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let other_key = FscryptMasterKey::from_raw(&[9; 32], &mut PlainCrypto)?;
    let pending_keys =
        ResolvedKeyChange::add(&fixture.epoch, &fixture.coordinator, ticket, other_key)?;
    fixture.mutate(|pass| {
        let file = pass.file(b)?;
        pass.truncate_file(file, FileSize::from_bytes(0))
    })?;
    fixture.publish_keys(pending_keys)?;
    let payload = fixture
        .read(|pass| pass.node_data_allocation(NodeId::File(a), FileOffset::ZERO))?
        .and_then(DataAllocationRun::physical)
        .ok_or(Error::InvalidExtentTree)?;
    let mut output = [0; 1];
    let mut read = EpochReadOperation::new(&fixture.profile);
    let mut event = OperationEvent::Admitted;
    let (read, request) = loop {
        match read.run(
            event,
            fixture
                .coordinator
                .read_context(fixture.cache.access(&fixture.epoch))?,
            &mut PlainCrypto,
            |pass| pass.read_file(a, FileOffset::ZERO, &mut output),
        ) {
            ReadTransition::SubmitLower { request, suspended } if matches!(&request, StorageRequest::Read { offset, .. } if *offset == payload) =>
            {
                break (suspended, request);
            }
            ReadTransition::SubmitLower { request, suspended } => {
                event = OperationEvent::StorageCompleted(fixture.disk.complete(request)?);
                read = suspended;
            }
            ReadTransition::Complete(result) => {
                result?;
                return Err(Error::DeviceIo);
            }
        }
    };
    let pending_ticket = fixture.coordinator.admit_mutation()?;
    let (pending, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        pending_ticket,
        &mut PlainCrypto,
        |pass| {
            let file = pass.file(a)?;
            pass.truncate_file(file, FileSize::from_bytes(0))
        },
    )?;
    let reserved_ticket = fixture.coordinator.admit_mutation()?;
    let (reserved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        reserved_ticket,
        &mut PlainCrypto,
        |pass| {
            let file = pass.file(a)?;
            pass.truncate_file(file, FileSize::from_bytes(0))
        },
    )?;
    let reserved = reserved.reserve(
        fixture.coordinator.grant_intent(reserved_ticket),
        &fixture.coordinator,
    )?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let removal =
        ResolvedKeyChange::remove(&fixture.epoch, &fixture.coordinator, ticket, identifier)?;
    fixture.publish_keys(removal)?;
    assert!(matches!(
        pending.reserve(
            fixture.coordinator.grant_intent(pending_ticket),
            &fixture.coordinator
        ),
        Err(Error::ClusterReferenceConflict)
    ));
    assert!(matches!(
        reserved.prepare_commit(
            fixture
                .coordinator
                .acquire_commit(reserved_ticket)?
                .ok_or(ext4_core::Error::ClusterReferenceConflict)?,
            &mut fixture.coordinator,
            &fixture.epoch,
            &mut fixture.cache
        ),
        Err(Error::ClusterReferenceConflict)
    ));
    let completion = fixture.disk.complete(request)?;
    match read.run(
        OperationEvent::StorageCompleted(completion),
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
fn rename_requires_the_encrypted_destination_policy() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let destination = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        Ok(pass
            .create_directory(
                root,
                &Ext4Name::new(b"encrypted")?,
                NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
            )?
            .id())
    })?;
    fixture.disk.encode_inode(
        NodeId::Directory(destination),
        0x0008_0800,
        Some(&namespace_context(0x11)),
    )?;
    for encrypted_source in [false, true] {
        if encrypted_source {
            fixture.disk.encode_inode(
                NodeId::File(fixture.a),
                0x0008_0800,
                Some(&namespace_context(0x22)),
            )?;
        }
        fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
        assert!(matches!(
            fixture.mutate(|pass| {
                let root = pass.directory(DirectoryNodeId::ROOT)?;
                let target = pass.directory(destination)?;
                pass.rename_child(
                    root,
                    &Ext4Name::new(b"concurrent-a")?,
                    target,
                    &Ext4Name::new(b"moved")?,
                    NamespaceDestination::Vacant,
                )
            }),
            Err(Error::UnsupportedEncryption)
        ));
        assert!(matches!(
            fixture
                .read(|pass| pass
                    .lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"concurrent-a")?))?,
            ChildLookup::Found(_)
        ));
    }
    Ok(())
}

#[test]
fn locked_long_names_support_lookup_and_unlink() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (directory, files) = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let directory = pass.create_directory(
            root,
            &Ext4Name::new(b"locked-long")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        let mut files = Vec::new();
        for length in [16, 176, 184, 192, 255] {
            let file = pass.create_file(
                directory,
                &Ext4Name::new(&vec![b'x'; length])?,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?;
            files.push(file.id());
        }
        Ok((directory.id(), files))
    })?;
    fixture.disk.encode_inode(
        NodeId::Directory(directory),
        0x0008_0800,
        Some(&namespace_context(0x11)),
    )?;
    for file in files {
        fixture.disk.encode_inode(
            NodeId::File(file),
            0x0008_0800,
            Some(&namespace_context(0x11)),
        )?;
    }
    fixture.remount()?;
    let mut reader = DirectoryReader::new(directory, DirectoryScanCursor::start());
    for dot in [b".".as_slice(), b".."] {
        let entry = fixture
            .read(|pass| pass.next_directory_entry(&mut reader))?
            .ok_or(Error::DirectoryEntryNotFound)?;
        assert_eq!(entry.entry().name().bytes(), dot);
    }
    fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
    let mut names = Vec::new();
    let mut suspended = false;
    loop {
        let before = *reader.cursor();
        let next = fixture.read(|pass| {
            let result = pass.next_directory_entry(&mut reader);
            if matches!(result, Err(Error::OperationSuspended)) {
                assert_eq!(reader.cursor(), &before);
                suspended = true;
            }
            result
        })?;
        let Some(scanned) = next else {
            break;
        };
        assert_eq!(scanned.ordinal(), before.ordinal());
        assert_eq!(reader.cursor(), scanned.next_cursor());
        let entry = scanned.into_entry();
        assert!(entry.name().bytes().len() <= 255);
        let visible = entry.name();
        let found = fixture.read(|pass| pass.lookup_child(directory, visible))?;
        assert!(
            matches!(found, ChildLookup::Found(child) if DirectoryEntryTarget::Node(*child.node()) == entry.target())
        );
        names.push(entry.name().try_to_owned_name()?);
    }
    assert!(suspended);
    assert_eq!(names.len(), 5);
    assert!(
        names
            .iter()
            .any(|name| name.bytes() == b"_fscrypt_AAAAAAAAAAB4eHh4eHh4eHh4eHh4eHh4")
    );
    assert!(names.iter().any(|name| name.bytes().len() == 255));
    assert_eq!(
        names
            .iter()
            .filter(|name| name.bytes().starts_with(b"_fscrypt_.") && name.bytes().len() == 64)
            .count(),
        3
    );
    for name in names {
        fixture.mutate(|pass| {
            let directory = pass.directory(directory)?;
            pass.unlink_file(directory, &name)
        })?;
    }
    fixture.remount()?;
    let mut reader = DirectoryReader::new(directory, DirectoryScanCursor::start());
    let mut remaining = 0;
    while fixture
        .read(|pass| pass.next_directory_entry(&mut reader))?
        .is_some()
    {
        remaining += 1;
    }
    assert_eq!(remaining, 2);
    Ok(())
}
