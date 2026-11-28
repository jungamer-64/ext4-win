//! Namespace and metadata mutations with link and ownership invariants.

use super::{xattr::NAMED_ACL, *};

/// # Errors
/// Returns fixture, namespace mutation or read failures.
/// # Panics
/// Fails if exact spelling does not distinguish distinct ext4 byte names.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe ext4 namespace spelling through production passes"
)]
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
    assert!(
        matches!(fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &lower))?, ChildLookup::Found(child) if *child.node() == NodeId::File(file))
    );
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.rename_child(root, &lower, root, &upper, NamespaceDestination::Vacant)
    })?;
    assert!(
        matches!(fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &upper))?, ChildLookup::Found(child) if *child.node() == NodeId::File(file))
    );
    Ok(())
}

/// # Errors
/// Returns fixture, explicit timestamp, namespace, metadata or content mutation failures.
/// # Panics
/// Fails if metadata changes imply file access/content changes, or writes imply reads.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions compare each timestamp meaning with independent event inputs"
)]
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

/// # Errors
/// Returns fixture, explicit timestamp, namespace or metadata-read failures.
/// # Panics
/// Fails if directory mutation changes access time or new inode timestamps are incomplete.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions compare directory and creation events with their supplied timestamps"
)]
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

/// # Errors
/// Returns fixture, independent encoding, or read failures.
/// # Panics
/// Fails if namespace operations bypass an inode's append-only flag.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "namespace admission assertions follow fallible fixture setup"
)]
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

/// # Errors
/// Returns fixture, namespace, or payload failures.
/// # Panics
/// Fails if unlink invalidates a surviving name or inline storage includes the terminator byte.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "observable namespace assertions follow fallible fixture setup"
)]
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

/// # Errors
/// Returns fixture or lookup failures.
/// # Panics
/// Fails if native target admission creates a name for an unrepresentable target.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "native symlink admission assertions follow fallible setup"
)]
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

/// # Errors
/// Returns fixture, directory, resolve, or commit failures.
/// # Panics
/// Fails if a directory can enter its descendants or a stale ancestry proof can be committed.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "ancestry and conflict assertions follow fallible setup"
)]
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
    let (resolved, ()) = fixture.disk.resolve(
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

/// # Errors
/// Returns fixture, privilege staging, data mutation, or remount failures.
/// # Panics
/// Fails if content mutation preserves execution authority or changes non-executable setgid.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions compare durable privilege state with independent modification inputs"
)]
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

/// # Errors
/// Returns fixture, security mutation, xattr or remount failures.
/// # Panics
/// Fails if ownership changes retain execution privileges or discard access policy or mode semantics.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions compare durable ownership, setid and capability state with independent transition inputs"
)]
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

/// # Errors
/// Returns fixture, flag encoding, metadata access or remount failures.
/// # Panics
/// Fails if retained node identities bypass append-only policy or a rejected edit reaches storage.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions verify mutation rejection and the unchanged persistent metadata endpoint"
)]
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
