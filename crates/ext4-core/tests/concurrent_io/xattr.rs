//! Attribute value storage, shared blocks and their projected ACL semantics.

use super::*;

/// # Errors
/// Propagates value preparation, commit, read, replacement, release and remount failures.
/// # Panics
/// Fails if large values change bytes, expose value inodes as namespace, or leak allocation.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe opaque values, hidden inode roles and allocation recovery"
)]
fn attribute_value_inodes_replace_delete_and_preserve_inline_payload() -> Result<()> {
    for features in [0x400, 0x8400] {
        let mut fixture = fixture_with_incompatible_features(features)?;
        let file = fixture.a;
        let before = fixture.epoch.geometry().free_cluster_count();
        let original_allocation =
            fixture.read(|pass| Ok(pass.load_file(file)?.allocation_size().bytes()))?;
        let initial_value = alloc::vec![0x71; 16_385];
        fixture.mutate(|pass| {
            let node = pass.node(NodeId::File(file))?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::User, b"large")?,
                XattrValue::new(&initial_value)?,
            )?;
            assert!(
                pass.staged_xattrs(NodeId::File(file))?
                    .entries()
                    .any(|(_, value)| value.bytes() == initial_value)
            );
            Ok(())
        })?;
        fixture.remount()?;
        let value = fixture
            .read(|pass| {
                pass.read_xattr(
                    NodeId::File(file),
                    &XattrName::new(XattrNamespace::User, b"large")?,
                )
            })?
            .ok_or(Error::InvalidXattr)?;
        assert_eq!(value.bytes(), initial_value);
        assert_eq!(
            fixture.read(|pass| Ok(pass.load_file(file)?.allocation_size().bytes()))?,
            original_allocation + 20_480
        );
        let offset = fixture_inode_offset(&fixture.disk, NodeId::File(file))?;
        let value_inode = fixture_u32(
            &fixture.disk.filesystem,
            offset.checked_add(168).ok_or(Error::ArithmeticOverflow)?,
        )?;
        assert_ne!(value_inode, 0);
        assert_eq!(
            fixture
                .read(|pass| pass.load_inode_metadata(ext4_core::InodeId::try_from(value_inode)?))
                .err(),
            Some(Error::InvalidInode)
        );
        fixture.mutate(|pass| {
            let node = pass.node(NodeId::File(file))?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::User, b"large")?,
                XattrValue::new(&[0x42; 8192])?,
            )?;
            let file = pass.file(file)?;
            pass.write_file_range(file, FileOffset::from_bytes(1), b"b")
        })?;
        fixture.remount()?;
        let mut payload = [0; 2];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut payload))?,
            ReadBytes::from_usize(2)
        );
        assert_eq!(payload, *b"ab");
        let value = fixture
            .read(|pass| {
                pass.read_xattr(
                    NodeId::File(file),
                    &XattrName::new(XattrNamespace::User, b"large")?,
                )
            })?
            .ok_or(Error::InvalidXattr)?;
        assert_eq!(value.bytes(), &[0x42; 8192]);
        assert_eq!(
            fixture.read(|pass| Ok(pass.load_file(file)?.allocation_size().bytes()))?,
            original_allocation + 8192
        );
        fixture.mutate(|pass| {
            let node = pass.node(NodeId::File(file))?;
            pass.remove_xattr(node, &XattrName::new(XattrNamespace::User, b"large")?)?;
            Ok(())
        })?;
        fixture.remount()?;
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), before);
        assert_eq!(
            fixture.read(|pass| Ok(pass.load_file(file)?.allocation_size().bytes()))?,
            original_allocation
        );
    }
    Ok(())
}

/// # Errors
/// Propagates value/data staging, orphan cleanup, removal and remount failures.
/// # Panics
/// Fails if truncation loses the surviving attribute charge or removal retains it.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions compare persistent allocation with independently rounded value lengths"
)]
fn attribute_value_charge_survives_orphan_truncation() -> Result<()> {
    let mut fixture = fixture_with_incompatible_features(0x400)?;
    let file = fixture.a;
    let name = XattrName::new(XattrNamespace::User, b"large")?;
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.write_file_range(target, FileOffset::ZERO, &[0x33; 8192])?;
        let node = pass.node(NodeId::File(file))?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::User, b"large")?,
            XattrValue::new(&[0x71; 4097])?,
        )
    })?;
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.truncate_file(target, FileSize::from_bytes(0))
    })?;
    fixture.remount()?;
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_file(file)?.allocation_size().bytes()))?,
        8192
    );
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(file))?;
        pass.remove_xattr(node, &name)?;
        Ok(())
    })?;
    fixture.remount()?;
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_file(file)?.allocation_size().bytes()))?,
        0
    );
    Ok(())
}

/// # Errors
/// Propagates independently encoded reference construction, read, release and remount failures.
/// # Panics
/// Fails if shared value storage is freed early or an authenticated wrong count grants a mount.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    clippy::disallowed_methods,
    reason = "checked disk vectors and assertions observe physical-entry ownership independently"
)]
fn attribute_value_shared_references_and_corruption() -> Result<()> {
    let mut fixture = fixture_with_incompatible_features(0x400)?;
    let a = fixture.a;
    let b = fixture.b;
    let before = fixture.epoch.geometry().free_cluster_count();
    let payload = alloc::vec![0x6d; 65_536];
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(a))?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::User, b"large")?,
            XattrValue::new(&payload)?,
        )
    })?;
    let a_offset = fixture_inode_offset(&fixture.disk, NodeId::File(a))?;
    let b_offset = fixture_inode_offset(&fixture.disk, NodeId::File(b))?;
    let value_number = fixture_u32(&fixture.disk.filesystem, a_offset + 168)?;
    let table = usize::try_from(fixture_u32(&fixture.disk.filesystem, 4104)?)
        .map_err(|_| Error::ArithmeticOverflow)?;
    let value_offset = table * 4096
        + usize::try_from(value_number - 1).map_err(|_| Error::ArithmeticOverflow)? * 256;
    let body = fixture
        .disk
        .filesystem
        .get(a_offset + 160..a_offset + 256)
        .ok_or(Error::DeviceRange)?
        .to_vec();
    fixture
        .disk
        .filesystem
        .get_mut(b_offset + 160..b_offset + 256)
        .ok_or(Error::DeviceRange)?
        .copy_from_slice(&body);
    for offset in [28, 118] {
        let width = if offset == 28 { 4 } else { 2 };
        let charge = fixture
            .disk
            .filesystem
            .get(a_offset + offset..a_offset + offset + width)
            .ok_or(Error::DeviceRange)?
            .to_vec();
        fixture
            .disk
            .filesystem
            .get_mut(b_offset + offset..b_offset + offset + width)
            .ok_or(Error::DeviceRange)?
            .copy_from_slice(&charge);
    }
    let b_flags = fixture_u32(&fixture.disk.filesystem, b_offset + 32)?;
    fixture.disk.encode_inode(NodeId::File(b), b_flags, None)?;
    let value_flags = fixture_u32(&fixture.disk.filesystem, value_offset + 32)?;
    // There are two physical inode-body entries. The authenticated count of one must fail.
    fixture.disk.storage_effects = 0;
    assert_eq!(
        fixture.disk.mount(MountAccess::ReadWrite).err(),
        Some(Error::InvalidXattr)
    );
    assert_eq!(fixture.disk.storage_effects, 0);
    fixture
        .disk
        .filesystem
        .get_mut(value_offset + 36..value_offset + 40)
        .ok_or(Error::DeviceRange)?
        .copy_from_slice(&2_u32.to_le_bytes());
    fixture
        .disk
        .encode_inode_number(value_number, value_flags, None)?;
    fixture.remount()?;
    for owner in [a, b] {
        assert_eq!(
            fixture.read(|pass| Ok(pass.load_file(owner)?.allocation_size().bytes()))?,
            4096 + 65_536
        );
    }
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(a))?;
        pass.remove_xattr(node, &XattrName::new(XattrNamespace::User, b"large")?)?;
        Ok(())
    })?;
    fixture.remount()?;
    let value = fixture
        .read(|pass| {
            pass.read_xattr(
                NodeId::File(b),
                &XattrName::new(XattrNamespace::User, b"large")?,
            )
        })?
        .ok_or(Error::InvalidXattr)?;
    assert_eq!(value.bytes(), payload);
    let payload_block = usize::try_from(fixture_u32(&fixture.disk.filesystem, value_offset + 60)?)
        .map_err(|_| Error::ArithmeticOverflow)?;
    let byte = fixture
        .disk
        .filesystem
        .get_mut(payload_block * 4096)
        .ok_or(Error::DeviceRange)?;
    *byte ^= 1;
    fixture.remount()?;
    assert_eq!(
        fixture
            .read(|pass| pass.read_xattr(
                NodeId::File(b),
                &XattrName::new(XattrNamespace::User, b"large")?
            ))
            .err(),
        Some(Error::ChecksumMismatch)
    );
    *fixture
        .disk
        .filesystem
        .get_mut(payload_block * 4096)
        .ok_or(Error::DeviceRange)? ^= 1;
    fixture.remount()?;
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.unlink_file(root, &Ext4Name::new(b"concurrent-b")?)
    })?;
    fixture.remount()?;
    // Removing b also releases its original one-byte data block.
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count().as_u64(),
        before.as_u64() + 1
    );
    Ok(())
}

/// Independent reduced-width ext4 ACL with one named user and a group-class mask.
pub(super) const NAMED_ACL: [u8; 28] = [
    1, 0, 0, 0, 1, 0, 6, 0, 2, 0, 6, 0, 233, 3, 0, 0, 4, 0, 6, 0, 16, 0, 6, 0, 32, 0, 0, 0,
];

/// # Errors
/// Returns fixture, ACL or mutation failure.
/// # Panics
/// Panics when ACL mode synchronization or directory inheritance differs from the disk contract.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions compare independent ACL byte and permission vectors"
)]
fn posix_acl_mode_and_inheritance() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(a))?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::System, b"posix_acl_access")?,
            XattrValue::new(&NAMED_ACL)?,
        )
    })?;
    assert_eq!(
        fixture.read(|pass| Ok(pass
            .load_access(NodeId::File(a))?
            .security()
            .permissions()
            .as_u16()))?,
        0o660
    );
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(a))?;
        pass.set_posix_security(
            node,
            Ext4Security::new(namespace_owner(), Ext4Permissions::new(0o640)?),
        )
    })?;
    fixture.remount()?;
    fixture.read(|pass| {
        let access = pass.load_access(NodeId::File(a))?;
        assert_eq!(access.security().permissions().as_u16(), 0o640);
        let acl = access.acl().ok_or(Error::InvalidAcl)?;
        assert_eq!(acl.mask().ok_or(Error::InvalidAcl)?.bits(), 4);
        assert_eq!(
            acl.users()
                .first()
                .ok_or(Error::InvalidAcl)?
                .permissions()
                .bits(),
            6
        );
        Ok(())
    })?;
    let (file, directory, nested, symlink) = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let parent_node = pass.node(NodeId::Directory(DirectoryNodeId::ROOT))?;
        pass.set_xattr(
            parent_node,
            XattrName::new(XattrNamespace::System, b"posix_acl_default")?,
            XattrValue::new(&NAMED_ACL)?,
        )?;
        let file = pass.create_file(
            root,
            &Ext4Name::new(b"acl-child")?,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )?;
        let directory = pass.create_directory(
            root,
            &Ext4Name::new(b"acl-dir")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        let nested = pass.create_file(
            directory,
            &Ext4Name::new(b"nested")?,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )?;
        let symlink = pass.create_symlink(
            root,
            &Ext4Name::new(b"acl-link")?,
            &SymlinkTarget::new(b"acl-child")?,
            NewSymlinkMetadata::new(namespace_owner(), Ext4Permissions::new(0o777)?),
        )?;
        Ok((file.id(), directory.id(), nested.id(), symlink.id()))
    })?;
    fixture.remount()?;
    for (node, mode) in [
        (NodeId::File(file), 0o640),
        (NodeId::Directory(directory), 0o640),
        (NodeId::File(nested), 0o640),
    ] {
        fixture.read(|pass| {
            let access = pass.load_access(node)?;
            assert_eq!(access.security().permissions().as_u16(), mode);
            assert!(access.acl().is_some());
            Ok(())
        })?;
    }
    assert!(fixture.read(|pass| Ok(pass.load_access(NodeId::Symlink(symlink))?.acl().is_none()))?);
    Ok(())
}

/// # Errors
/// Returns fixture or xattr setup failure.
/// # Panics
/// Panics when malformed ACLs or illegal inode-kind policies are accepted.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions verify ACL rejection at the persistent mutation boundary"
)]
fn malformed_acl_mutations_leave_committed_policy_unchanged() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    let before = fixture.read(|pass| Ok(pass.load_file(a)?.security()))?;
    for bad in [vec![], {
        let mut bad = NAMED_ACL.to_vec();
        *bad.get_mut(6).ok_or(Error::InvalidAcl)? = 8;
        bad
    }] {
        assert_eq!(
            fixture.mutate(|pass| {
                let node = pass.node(NodeId::File(a))?;
                pass.set_xattr(
                    node,
                    XattrName::new(XattrNamespace::System, b"posix_acl_access")?,
                    XattrValue::new(&bad)?,
                )
            }),
            Err(Error::InvalidAcl)
        );
    }
    assert_eq!(
        fixture.mutate(|pass| {
            let node = pass.node(NodeId::File(a))?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::System, b"posix_acl_default")?,
                XattrValue::new(&NAMED_ACL)?,
            )
        }),
        Err(Error::InvalidAcl)
    );
    fixture.remount()?;
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_file(a)?.security()))?,
        before
    );
    Ok(())
}

/// # Errors
/// Returns fixture, xattr mutation or remount failure.
/// # Panics
/// Panics if an empty ACL remains stored or changes the remaining inode permissions.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions verify persistent absence as the empty ACL contract"
)]
fn empty_acl_values_remove_the_reserved_slot() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(a))?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::System, b"posix_acl_access")?,
            XattrValue::new(&NAMED_ACL)?,
        )?;
        for local in [
            b"posix_acl_access".as_slice(),
            b"posix_acl_default".as_slice(),
        ] {
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::System, local)?,
                XattrValue::new(&1_u32.to_le_bytes())?,
            )?;
        }
        Ok(())
    })?;
    fixture.remount()?;
    fixture.read(|pass| {
        let access = pass.load_access(NodeId::File(a))?;
        assert!(access.acl().is_none());
        assert_eq!(access.security().permissions().as_u16(), 0o660);
        let attrs = pass.read_xattrs(NodeId::File(a))?;
        for local in [
            b"posix_acl_access".as_slice(),
            b"posix_acl_default".as_slice(),
        ] {
            assert!(
                attrs
                    .get(&XattrName::new(XattrNamespace::System, local)?)
                    .is_none()
            );
        }
        Ok(())
    })
}

/// Shares one independently encoded external attribute block between two fixture inodes.
/// Header and inode checksums authenticate the requested count, even when it disagrees with owners.
/// # Errors
/// Returns malformed fixture geometry, missing external storage, or field bounds.
fn shared_xattr_fixture(refcount: u32) -> Result<Fixture> {
    shared_xattr_fixture_values(refcount, 0, 1, 512)
}

/// Constructs a shared block with a chosen set of format-level value references.
/// # Errors
/// Propagates allocation, mutation, field and independent checksum construction failures.
#[expect(
    clippy::disallowed_methods,
    reason = "checked fixture field copies use matching slice lengths"
)]
fn shared_xattr_fixture_values(
    refcount: u32,
    features: u32,
    count: u8,
    size: usize,
) -> Result<Fixture> {
    let mut fixture = fixture_with_incompatible_features(features)?;
    let a = fixture.a;
    let b = fixture.b;
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(a))?;
        for index in 0..count {
            let name = if index == 0 {
                b"shared".to_vec()
            } else {
                alloc::vec![b'a'.checked_add(index).ok_or(Error::ArithmeticOverflow)?]
            };
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::User, &name)?,
                XattrValue::new(&alloc::vec![b'A'; size])?,
            )?;
        }
        Ok(())
    })?;
    let a_offset = fixture_inode_offset(&fixture.disk, NodeId::File(a))?;
    let b_offset = fixture_inode_offset(&fixture.disk, NodeId::File(b))?;
    let field = |base: usize, offset: usize, width: usize| -> Result<core::ops::Range<usize>> {
        let start = base.checked_add(offset).ok_or(Error::ArithmeticOverflow)?;
        Ok(start..start.checked_add(width).ok_or(Error::ArithmeticOverflow)?)
    };
    for (offset, width) in [(28, 4), (104, 4), (118, 2)] {
        let bytes = fixture
            .disk
            .filesystem
            .get(field(a_offset, offset, width)?)
            .ok_or(Error::DeviceRange)?
            .to_vec();
        fixture
            .disk
            .filesystem
            .get_mut(field(b_offset, offset, width)?)
            .ok_or(Error::DeviceRange)?
            .copy_from_slice(&bytes);
    }
    let flags = fixture_u32(
        &fixture.disk.filesystem,
        b_offset.checked_add(32).ok_or(Error::ArithmeticOverflow)?,
    )?;
    fixture.disk.encode_inode(NodeId::File(b), flags, None)?;
    let block = u64::from(fixture_u32(
        &fixture.disk.filesystem,
        a_offset.checked_add(104).ok_or(Error::ArithmeticOverflow)?,
    )?);
    if block == 0 {
        return Err(Error::InvalidXattr);
    }
    let base = usize::try_from(block.checked_mul(4096).ok_or(Error::ArithmeticOverflow)?)
        .map_err(|_| Error::DeviceRange)?;
    fixture
        .disk
        .filesystem
        .get_mut(field(base, 4, 4)?)
        .ok_or(Error::DeviceRange)?
        .copy_from_slice(&refcount.to_le_bytes());
    fixture
        .disk
        .filesystem
        .get_mut(field(base, 16, 4)?)
        .ok_or(Error::DeviceRange)?
        .fill(0);
    let seed = fixture_crc32c(
        u32::MAX,
        fixture
            .disk
            .filesystem
            .get(1128..1144)
            .ok_or(Error::DeviceRange)?,
    );
    let checksum = fixture_crc32c(
        fixture_crc32c(seed, &block.to_le_bytes()),
        fixture
            .disk
            .filesystem
            .get(field(base, 0, 4096)?)
            .ok_or(Error::DeviceRange)?,
    );
    fixture
        .disk
        .filesystem
        .get_mut(field(base, 16, 4)?)
        .ok_or(Error::DeviceRange)?
        .copy_from_slice(&checksum.to_le_bytes());
    fixture.disk.storage_effects = 0;
    Ok(fixture)
}

/// # Errors
/// Propagates shared format-vector construction, reference release, read and remount failures.
/// # Panics
/// Fails if shared-block owners are mistaken for extra physical value entries.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe external value retention after removing a shared block owner"
)]
fn attribute_value_entries_in_shared_blocks_have_one_reference() -> Result<()> {
    let mut fixture = shared_xattr_fixture_values(2, 0x400, 5, 8192)?;
    fixture.remount()?;
    let a = fixture.a;
    let b = fixture.b;
    for owner in [a, b] {
        assert_eq!(
            fixture.read(|pass| Ok(pass.load_file(owner)?.allocation_size().bytes()))?,
            4096 + 4096 + 5 * 8192
        );
    }
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(a))?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::User, b"shared")?,
            XattrValue::new(b"replacement")?,
        )
    })?;
    fixture.remount()?;
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_file(a)?.allocation_size().bytes()))?,
        4096 + 4096 + 4 * 8192
    );
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.unlink_file(root, &Ext4Name::new(b"concurrent-a")?)
    })?;
    fixture.remount()?;
    let value = fixture
        .read(|pass| {
            pass.read_xattr(
                NodeId::File(b),
                &XattrName::new(XattrNamespace::User, b"shared")?,
            )
        })?
        .ok_or(Error::InvalidXattr)?;
    assert_eq!(value.bytes(), &[b'A'; 8192]);
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.unlink_file(root, &Ext4Name::new(b"concurrent-b")?)
    })?;
    fixture.remount()?;
    Ok(())
}

/// # Errors
/// Returns independent fixture construction failures.
/// # Panics
/// Fails if authenticated but inconsistent xattr ownership can grant mount or write authority.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions check mount rejection and absence of storage effects"
)]
fn external_xattr_counts_match_exact_inode_ownership_before_mount() -> Result<()> {
    for count in [0, 1, 3] {
        let mut fixture = shared_xattr_fixture(count)?;
        assert_eq!(
            fixture.disk.mount(MountAccess::ReadWrite).err(),
            Some(Error::InvalidXattr),
            "count={count}"
        );
        assert_eq!(fixture.disk.storage_effects, 0, "count={count}");
    }
    Ok(())
}

/// # Errors
/// Returns mount, mutation, read, or fixture construction failures.
/// # Panics
/// Fails if a valid shared block update alters another inode or leaves invalid ownership.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions compare independently encoded shared values after remount"
)]
fn shared_xattr_copy_on_write_and_release_preserve_other_owners() -> Result<()> {
    let mut fixture = shared_xattr_fixture(2)?;
    fixture.remount()?;
    let a = fixture.a;
    let b = fixture.b;
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(a))?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::User, b"shared")?,
            XattrValue::new(&[b'B'; 512])?,
        )
    })?;
    fixture.remount()?;
    for (file, expected) in [(a, b'B'), (b, b'A')] {
        let value = fixture
            .read(|pass| {
                pass.read_xattr(
                    NodeId::File(file),
                    &XattrName::new(XattrNamespace::User, b"shared")?,
                )
            })?
            .ok_or(Error::InvalidXattr)?;
        assert!(value.bytes().iter().all(|byte| *byte == expected));
    }
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.unlink_file(root, &Ext4Name::new(b"concurrent-a")?)?;
        pass.unlink_file(root, &Ext4Name::new(b"concurrent-b")?)
    })?;
    fixture.remount()?;
    Ok(())
}

/// # Errors
/// Returns ext4 fixture, mutation, storage or allocation failures.
/// # Panics
/// Fails if opaque user values change inode-read or payload-write eligibility.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe opaque ext4 attributes and committed file contents"
)]
fn user_xattr_values_remain_opaque_through_metadata_and_content_mutation() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    for name in [
        b"arbitrary".as_slice(),
        b"ext4win.attributes",
        b"ext4win.reparse.symlink",
    ] {
        fixture.mutate(|pass| {
            let node = pass.node(NodeId::File(file))?;
            pass.set_xattr(
                node,
                XattrName::new(XattrNamespace::User, name)?,
                XattrValue::new(b"opaque")?,
            )
        })?;
    }
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::ZERO, b"Z")
    })?;
    fixture.remount()?;
    let snapshot = fixture.read(|pass| pass.load_node_metadata(NodeId::File(file)))?;
    assert_eq!(snapshot.size(), FileSize::from_bytes(1));
    for name in [b"ext4win.attributes".as_slice(), b"ext4win.reparse.symlink"] {
        let value = fixture.read(|pass| {
            pass.read_xattr(
                NodeId::File(file),
                &XattrName::new(XattrNamespace::User, name)?,
            )
        })?;
        assert_eq!(
            value.as_ref().map(XattrValue::bytes),
            Some(b"opaque".as_slice())
        );
    }
    let mut bytes = [0; 1];
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?;
    assert_eq!(&bytes, b"Z");
    Ok(())
}
