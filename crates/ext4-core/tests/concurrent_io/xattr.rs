//! Attribute value storage, shared blocks and their projected ACL semantics.

use super::*;

/// Same-pass User-local changes replace the whole inode body, with no backing allocation.
#[test]
fn staged_user_local_attributes_preserve_full_inode_body_and_remount() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let node = NodeId::File(file);
    let before_free = fixture.epoch.geometry().free_cluster_count();
    let z = XattrName::new(XattrNamespace::User, b"z")?;
    let aa = XattrName::new(XattrNamespace::User, b"aa")?;

    fixture.mutate(|pass| {
        let target = pass.node(node)?;
        pass.set_xattr(target, z.clone(), XattrValue::new(b"old-long-value")?)?;
        pass.set_xattr(target, aa.clone(), XattrValue::new(b"hello")?)?;
        pass.set_xattr(target, z.clone(), XattrValue::new(b"now")?)?;
        let set = pass.staged_xattrs(node)?;
        assert_eq!(set.get(&z).map(XattrValue::bytes), Some(b"now".as_slice()));
        assert_eq!(
            set.get(&aa).map(XattrValue::bytes),
            Some(b"hello".as_slice())
        );
        Ok(())
    })?;
    assert_eq!(fixture.epoch.geometry().free_cluster_count(), before_free);

    let start = fixture_inode_offset(&fixture.disk, node)?;
    let end = start.checked_add(256).ok_or(Error::InvalidInode)?;
    let inode = fixture
        .disk
        .filesystem
        .get(start..end)
        .ok_or(Error::InvalidInode)?;
    assert_eq!(fixture_u32(inode, 104)?, 0);
    assert_eq!(inode.get(118..120), Some([0; 2].as_slice()));
    let extra = u16::from_le_bytes(
        inode
            .get(128..130)
            .ok_or(Error::InvalidInode)?
            .try_into()
            .map_err(|_| Error::InvalidInode)?,
    );
    let offset = 128_usize
        .checked_add(usize::from(extra))
        .ok_or(Error::InvalidInode)?;
    let body = inode.get(offset..).ok_or(Error::InvalidInode)?;
    assert!(body.len() >= 60 && body.len().is_multiple_of(4));
    let z_value = body.len().checked_sub(12).ok_or(Error::InvalidXattr)?;
    let z_offset = z_value.checked_sub(4).ok_or(Error::InvalidXattr)?;
    let aa_offset = z_value;
    let [zlo, zhi] = u16::try_from(z_offset)
        .map_err(|_| Error::InvalidXattr)?
        .to_le_bytes();
    let [alo, ahi] = u16::try_from(aa_offset)
        .map_err(|_| Error::InvalidXattr)?
        .to_le_bytes();
    assert_eq!(fixture_u32(body, 0)?, 0xea02_0000);
    assert_eq!(
        body.get(4..24),
        Some(
            [
                1, 1, zlo, zhi, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, b'z', 0, 0, 0
            ]
            .as_slice()
        )
    );
    assert_eq!(
        body.get(24..44),
        Some(
            [
                2, 1, alo, ahi, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, b'a', b'a', 0, 0
            ]
            .as_slice()
        )
    );
    assert!(
        body.get(44..z_value)
            .ok_or(Error::InvalidXattr)?
            .iter()
            .all(|byte| *byte == 0)
    );
    assert_eq!(body.get(z_value..), Some(b"now\0hello\0\0\0".as_slice()));

    fixture.remount()?;
    let fetched = fixture.read(|pass| pass.read_xattr(node, &z))?;
    assert_eq!(
        fetched.as_ref().map(XattrValue::bytes),
        Some(b"now".as_slice())
    );
    let set = fixture.read(|pass| pass.read_xattrs(node))?;
    assert_eq!(set.entries().len(), 2);
    assert_eq!(
        set.get(&aa).map(XattrValue::bytes),
        Some(b"hello".as_slice())
    );
    let mut payload = [0];
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut payload))?;
    assert_eq!(&payload, b"a");
    Ok(())
}

#[test]
fn committed_single_extent_attribute_returns_the_full_block() -> Result<()> {
    check_committed_single_extent_attribute(b"one-block", 4096)
}

#[test]
fn committed_single_extent_attribute_reads_exact_partial_value_bytes() -> Result<()> {
    for length in [4097, 8193] {
        check_committed_single_extent_attribute(b"partial-run", length)?;
    }
    Ok(())
}

/// Compares the committed overlay and checkpointed forms of one initialized value-inode run.
fn check_committed_single_extent_attribute(name: &[u8], length: usize) -> Result<()> {
    const WIDTH: usize = 4096;
    let mut fixture = fixture_with_incompatible_features(0x400)?;
    let node = NodeId::File(fixture.a);
    let name = XattrName::new(XattrNamespace::User, name)?;
    let mut payload = vec![0x71; length];
    *payload.first_mut().ok_or(Error::DeviceRange)? = 0x21;
    *payload.last_mut().ok_or(Error::DeviceRange)? = 0x42;
    let binding = fixture_inode_offset(&fixture.disk, node)?
        .checked_add(168)
        .ok_or(Error::ArithmeticOverflow)?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, binding)?, 0);

    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let target = pass.node(node)?;
            pass.set_xattr(target, name.clone(), XattrValue::new(&payload)?)?;
            let staged = pass.staged_xattrs(node)?;
            assert_eq!(
                staged.get(&name).ok_or(Error::InvalidXattr)?.bytes(),
                payload.as_slice()
            );
            Ok(())
        },
    )?;
    let reserved = fixture.reserve(resolved)?;
    fixture.accept(reserved, None)?;
    fixture.commit()?;

    // The home inode still has no binding. Only the committed overlay supplies it.
    assert_eq!(fixture_u32(&fixture.disk.filesystem, binding)?, 0);
    let overlaid = fixture
        .read(|pass| pass.read_xattr(node, &name))?
        .ok_or(Error::InvalidXattr)?;
    assert_eq!(overlaid.bytes(), payload.as_slice());

    fixture.remount()?;

    // Recovery leaves the value bound to one initialized inode-root extent on disk.
    let disk = &fixture.disk.filesystem;
    let value_inode = fixture_u32(disk, binding)?;
    assert_ne!(value_inode, 0);
    let slot = value_inode.checked_sub(1).ok_or(Error::InvalidInode)?;
    assert!(slot < fixture_u32(disk, 1064)?);
    let table = usize::try_from(fixture_u32(disk, 4104)?).map_err(|_| Error::ArithmeticOverflow)?;
    let slot = usize::try_from(slot).map_err(|_| Error::ArithmeticOverflow)?;
    let value_offset = table
        .checked_mul(WIDTH)
        .and_then(|base| {
            slot.checked_mul(256)
                .and_then(|delta| base.checked_add(delta))
        })
        .ok_or(Error::ArithmeticOverflow)?;
    let raw = disk.get(value_offset..).ok_or(Error::InvalidInode)?;
    let size = u32::try_from(length).map_err(|_| Error::ArithmeticOverflow)?;
    let blocks = u32::try_from(length.div_ceil(WIDTH)).map_err(|_| Error::ArithmeticOverflow)?;
    assert_eq!(fixture_u32(raw, 4)?, size);
    assert_eq!(fixture_u32(raw, 108)?, 0);
    assert_eq!(fixture_u32(raw, 40)?, 0x0001_f30a);
    assert_eq!(fixture_u32(raw, 44)? >> 16, 0);
    assert_eq!(fixture_u32(raw, 52)?, 0);
    assert_eq!(fixture_u32(raw, 56)?, blocks);
    let physical = usize::try_from(fixture_u32(raw, 60)?)
        .ok()
        .and_then(|block| block.checked_mul(WIDTH))
        .ok_or(Error::ArithmeticOverflow)?;
    assert_eq!(
        disk.get(physical..).and_then(|bytes| bytes.get(..length)),
        Some(payload.as_slice()),
    );

    let value = fixture
        .read(|pass| pass.read_xattr(node, &name))?
        .ok_or(Error::InvalidXattr)?;
    assert_eq!(value.bytes(), payload.as_slice());
    Ok(())
}

#[test]
fn staged_external_attributes_publish_latest_local_and_value_inode_bytes() -> Result<()> {
    for value_inodes in [false, true] {
        let mut fixture = if value_inodes {
            fixture_with_incompatible_features(0x400)?
        } else {
            Fixture::new()?
        };
        let node = NodeId::File(fixture.a);
        let local = XattrName::new(XattrNamespace::User, &[b'l'; 64])?;
        let other = XattrName::new(XattrNamespace::User, &[b'r'; 64])?;
        let original = [0x41; 1200];
        let replacement = [0x42; 1200];
        let other_value = vec![0x63; if value_inodes { 4097 } else { 1100 }];
        let ticket = fixture.coordinator.admit_mutation()?;
        let (resolved, ()) = fixture.disk.resolve_change(
            &fixture.profile,
            &fixture.epoch,
            &fixture.coordinator,
            ticket,
            &mut PlainCrypto,
            |pass| {
                let target = pass.node(node)?;
                pass.set_xattr(target, local.clone(), XattrValue::new(&original)?)?;
                pass.set_xattr(target, other.clone(), XattrValue::new(&other_value)?)?;
                let staged = pass.staged_xattrs(node)?;
                assert_eq!(
                    staged.get(&local).map(XattrValue::bytes),
                    Some(original.as_slice())
                );
                assert_eq!(
                    staged.get(&other).map(XattrValue::bytes),
                    Some(other_value.as_slice())
                );
                pass.set_xattr(target, local.clone(), XattrValue::new(&replacement)?)
            },
        )?;
        let reserved = resolved.reserve(
            fixture.coordinator.grant_intent(ticket),
            &fixture.coordinator,
        )?;
        let published = reserved
            .node_metadata_updates()
            .iter()
            .find_map(|update| match update {
                NodeMetadataUpdate::Live { metadata, xattrs } if metadata.node() == node => {
                    Some(xattrs)
                }
                _ => None,
            })
            .ok_or(Error::InvalidInode)?;
        assert_eq!(
            published.get(&local).map(XattrValue::bytes),
            Some(replacement.as_slice())
        );
        assert_eq!(
            published.get(&other).map(XattrValue::bytes),
            Some(other_value.as_slice())
        );

        fixture.apply(reserved)?;
        fixture.remount()?;
        let committed = fixture.read(|pass| pass.read_xattrs(node))?;
        assert_eq!(
            committed.get(&local).map(XattrValue::bytes),
            Some(replacement.as_slice())
        );
        assert_eq!(
            committed.get(&other).map(XattrValue::bytes),
            Some(other_value.as_slice())
        );

        // Both names need an external block; only the larger value in the EA_INODE case
        // is indirect. The second disk entry starts after the 32-byte header and first 80 bytes.
        let disk = &fixture.disk.filesystem;
        let pointer = fixture_inode_offset(&fixture.disk, node)?
            .checked_add(104)
            .ok_or(Error::ArithmeticOverflow)?;
        let block = fixture_u32(disk, pointer)?;
        assert_ne!(block, 0);
        let start = usize::try_from(block)
            .map_err(|_| Error::ArithmeticOverflow)?
            .checked_mul(4096)
            .ok_or(Error::ArithmeticOverflow)?;
        let count_field = start.checked_add(4).ok_or(Error::ArithmeticOverflow)?;
        let value_field = start.checked_add(116).ok_or(Error::ArithmeticOverflow)?;
        assert_eq!(fixture_u32(disk, count_field)?, 1);
        assert_eq!(
            fixture_u32(
                disk,
                start.checked_add(36).ok_or(Error::ArithmeticOverflow)?
            )?,
            0
        );
        assert_eq!(fixture_u32(disk, value_field)? != 0, value_inodes);

        // Replace a committed owner-one block in a fresh pass, not the staged image above.
        let file = fixture.a;
        let before_charge =
            fixture.read(|pass| Ok(pass.load_file(file)?.allocation_size().bytes()))?;
        assert_eq!(before_charge, if value_inodes { 16_384 } else { 8192 });
        let before_free = fixture.epoch.geometry().free_cluster_count();
        let committed_replacement = [0x43; 1200];
        fixture.mutate(|pass| {
            let target = pass.node(node)?;
            pass.set_xattr(
                target,
                local.clone(),
                XattrValue::new(&committed_replacement)?,
            )
        })?;
        fixture.remount()?;
        let (values, charge) = fixture.read(|pass| {
            Ok((
                pass.read_xattrs(node)?,
                pass.load_file(file)?.allocation_size().bytes(),
            ))
        })?;
        assert_eq!(
            values.get(&local).map(XattrValue::bytes),
            Some(committed_replacement.as_slice())
        );
        assert_eq!(
            values.get(&other).map(XattrValue::bytes),
            Some(other_value.as_slice())
        );
        assert_eq!(charge, before_charge);
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), before_free);
        let disk = &fixture.disk.filesystem;
        assert_eq!(fixture_u32(disk, pointer)?, block);
        assert_eq!(fixture_u32(disk, count_field)?, 1);
        assert_eq!(fixture_u32(disk, value_field)? != 0, value_inodes);
    }
    Ok(())
}

#[test]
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

#[test]
fn staged_attribute_value_tail_matches_committed_and_replaced_values() -> Result<()> {
    let mut fixture = fixture_with_incompatible_features(0x400)?;
    let node = NodeId::File(fixture.a);
    let name = || XattrName::new(XattrNamespace::User, b"tail-value");
    let mut initial = vec![0x71; 4097];
    *initial.last_mut().ok_or(Error::DeviceRange)? = 0x29;
    let mut replacement = initial.clone();
    *replacement.last_mut().ok_or(Error::DeviceRange)? = 0xb4;

    for (previous, expected) in [(None, &initial), (Some(&initial), &replacement)] {
        fixture.mutate(|pass| {
            if let Some(previous) = previous {
                let committed = pass.staged_xattrs(node)?;
                assert_eq!(
                    committed.get(&name()?).ok_or(Error::InvalidXattr)?.bytes(),
                    previous.as_slice()
                );
            }
            let target = pass.node(node)?;
            pass.set_xattr(target, name()?, XattrValue::new(expected)?)?;
            let staged = pass.staged_xattrs(node)?;
            assert_eq!(
                staged.get(&name()?).ok_or(Error::InvalidXattr)?.bytes(),
                expected.as_slice()
            );
            Ok(())
        })?;
        fixture.remount()?;
        let value = fixture
            .read(|pass| pass.read_xattr(node, &name()?))?
            .ok_or(Error::InvalidXattr)?;
        assert_eq!(value.bytes(), expected.as_slice());
    }
    Ok(())
}

#[test]
fn attribute_value_initializers_write_each_block_once_and_zero_the_tail() -> Result<()> {
    let mut fixture = fixture_with_incompatible_features(0x400)?;
    let node = NodeId::File(fixture.a);
    let width = usize::try_from(fixture.epoch.geometry().block_size().bytes())
        .map_err(|_| Error::ArithmeticOverflow)?;
    assert_eq!(
        fixture.epoch.geometry().cluster_size().bytes(),
        fixture.epoch.geometry().block_size().bytes()
    );
    let mut value = vec![0x29; width];
    value.resize(2 * width, 0x54);
    value.push(0xa7);

    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let target = pass.node(node)?;
            pass.set_xattr(
                target,
                XattrName::new(XattrNamespace::User, b"ordered-value")?,
                XattrValue::new(&value)?,
            )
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
    assert!(
        offset
            .get()
            .is_multiple_of(u64::from(fixture.epoch.geometry().block_size().bytes()))
    );
    assert_eq!(buffer.len(), 3 * width);
    assert_eq!(buffer.get(..value.len()), Some(value.as_slice()));
    assert!(
        buffer
            .get(value.len()..)
            .ok_or(Error::DeviceRange)?
            .iter()
            .all(|&byte| byte == 0)
    );
    let sequence = suspended.complete(fixture.disk.complete(request)?)?;
    let written = fixture.disk.sequence(sequence)?;
    fixture.join(written, lease)?;
    fixture.commit()?;
    fixture.remount()?;
    let stored = fixture
        .read(|pass| {
            pass.read_xattr(
                node,
                &XattrName::new(XattrNamespace::User, b"ordered-value")?,
            )
        })?
        .ok_or(Error::InvalidXattr)?;
    assert_eq!(stored.bytes(), value);
    Ok(())
}

#[test]
fn absent_removal_keeps_the_large_value_inode_without_ordered_writes() -> Result<()> {
    let mut fixture = fixture_with_incompatible_features(0x400)?;
    let file = fixture.a;
    let node = NodeId::File(file);
    let name = XattrName::new(XattrNamespace::User, b"large")?;
    let value = vec![0x42; 8192];
    let prior = Ext4Timestamp::from_seconds(300);
    fixture.mutate(|pass| {
        let target = pass.node(node)?;
        pass.set_xattr(
            target,
            XattrName::new(XattrNamespace::User, b"large")?,
            XattrValue::new(&value)?,
        )?;
        pass.set_times(target, Ext4Times::new(prior, prior, prior, Some(prior)))
    })?;
    fixture.remount()?;
    let before = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(before.times().changed(), prior);
    let free = fixture.epoch.geometry().free_cluster_count();
    let binding = fixture_inode_offset(&fixture.disk, node)?
        .checked_add(168)
        .ok_or(Error::ArithmeticOverflow)?;
    let original = fixture_u32(&fixture.disk.filesystem, binding)?;
    assert_ne!(original, 0);

    let missing = XattrName::new(XattrNamespace::User, b"absent")?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, removed) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let target = pass.node(node)?;
            pass.remove_xattr(target, &missing)
        },
    )?;
    assert!(removed.is_none());
    let reserved = fixture.reserve(resolved)?;
    // The status-time edit still commits, but no value payload needs an ordered write.
    let (writes, lease) = fixture.prepare_writes(reserved, None)?;
    let StorageRequestSequenceStep::Finished(written) = writes.advance() else {
        return Err(Error::DeviceIo);
    };
    fixture.join(written, lease)?;
    fixture.commit()?;
    fixture.remount()?;
    let after = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(after.times().changed(), Ext4Timestamp::from_seconds(2));
    assert_eq!(after.times().modified(), prior);
    assert_eq!(after.allocation_size(), before.allocation_size());
    assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
    assert_eq!(fixture_u32(&fixture.disk.filesystem, binding)?, original);
    let stored = fixture
        .read(|pass| pass.read_xattr(node, &name))?
        .ok_or(Error::InvalidXattr)?;
    assert_eq!(stored.bytes(), value);
    Ok(())
}

#[test]
fn discarding_large_xattr_snapshot_preserves_commit_and_readback() -> Result<()> {
    let mut fixture = fixture_with_incompatible_features(0x400)?;
    let node = NodeId::File(fixture.a);
    let name = XattrName::new(XattrNamespace::User, b"large-snapshot")?;
    let value = alloc::vec![0x64; 16_385];
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let target = pass.node(node)?;
            pass.set_xattr(target, name.clone(), XattrValue::new(&value)?)
        },
    )?;
    let mut reserved = resolved.reserve(
        fixture.coordinator.grant_intent(ticket),
        &fixture.coordinator,
    )?;
    let (metadata, xattrs) = reserved
        .node_metadata_updates()
        .iter()
        .find_map(|update| {
            if let NodeMetadataUpdate::Live { metadata, xattrs } = update
                && metadata.node() == node
            {
                Some((*metadata, xattrs))
            } else {
                None
            }
        })
        .ok_or(Error::InvalidInode)?;
    assert_eq!(
        xattrs.get(&name).map(XattrValue::bytes),
        Some(value.as_slice())
    );
    reserved.discard_node_metadata_updates();
    assert!(reserved.node_metadata_updates().is_empty());
    assert_eq!(metadata.node(), node);

    fixture.apply(reserved)?;
    fixture.remount()?;
    let observed = fixture
        .read(|pass| pass.read_xattr(node, &name))?
        .ok_or(Error::InvalidXattr)?;
    assert_eq!(observed.bytes(), value);
    Ok(())
}

#[test]
fn owner_change_without_an_acl_preserves_the_large_public_value_inode() -> Result<()> {
    let mut fixture = fixture_with_incompatible_features(0x400)?;
    let file = fixture.a;
    let node = NodeId::File(file);
    let name = XattrName::new(XattrNamespace::User, b"large-owner-note")?;
    let mut value = vec![0x64; 16_385];
    *value.last_mut().ok_or(Error::InvalidXattr)? = 0x42;
    fixture.mutate(|pass| {
        let node = pass.node(node)?;
        pass.set_xattr(node, name.clone(), XattrValue::new(&value)?)
    })?;
    fixture.remount()?;
    let binding = fixture_inode_offset(&fixture.disk, node)?
        .checked_add(168)
        .ok_or(Error::ArithmeticOverflow)?;
    let value_inode = fixture_u32(&fixture.disk.filesystem, binding)?;
    assert_ne!(value_inode, 0);
    let free = fixture.epoch.geometry().free_cluster_count();
    let (before, allocation) = fixture.read(|pass| {
        let access = pass.load_access(node)?;
        assert!(access.acl().is_none());
        Ok((access.security(), pass.load_file(file)?.allocation_size()))
    })?;
    assert_eq!(before.owner(), namespace_owner());
    let owner = Ext4Owner::new(Ext4Uid::from_u32(20_071), Ext4Gid::from_u32(27_181));
    let security = Ext4Security::new(owner, Ext4Permissions::new(0o640)?);
    fixture.mutate(|pass| {
        let node = pass.node(node)?;
        pass.set_posix_security(node, security)
    })?;
    fixture.remount()?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, binding)?, value_inode);
    assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
    fixture.read(|pass| {
        let access = pass.load_access(node)?;
        assert_eq!(access.security(), security);
        assert!(access.acl().is_none());
        assert_eq!(pass.load_file(file)?.allocation_size(), allocation);
        let public = pass.read_xattrs(node)?;
        assert_eq!(public.entries().count(), 1);
        assert_eq!(
            public.get(&name).map(XattrValue::bytes),
            Some(value.as_slice())
        );
        let mut payload = [0; 1];
        assert_eq!(
            pass.read_file(file, FileOffset::ZERO, &mut payload)?,
            ReadBytes::from_usize(1)
        );
        assert_eq!(&payload, b"a");
        Ok(())
    })
}

#[test]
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

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "each copied inode-body range is taken from a source range of the same checked width"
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

#[test]
fn inline_file_access_matches_creation_without_a_default_acl() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let file = fixture.a;
    let requested = Ext4Security::new(namespace_owner(), Ext4Permissions::new(0o644)?);
    fixture.read(|pass| {
        let access = pass.load_access(NodeId::File(file))?;
        assert_eq!(access.security(), requested);
        assert!(access.acl().is_none());
        assert_eq!(pass.child_access(DirectoryNodeId::ROOT, requested)?, access);
        Ok(())
    })
}

#[test]
fn access_acl_growth_converts_the_current_inline_payload_and_keeps_its_new_mode() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let file = fixture.a;
    let node = NodeId::File(file);
    let free = fixture.epoch.geometry().free_cluster_count().as_u64();
    let mut payload = [b'p'; 100];
    payload.get_mut(60..).ok_or(Error::DeviceRange)?.fill(b't');
    fixture.mutate(|pass| {
        let selected = pass.node(node)?;
        pass.set_xattr(
            selected,
            XattrName::new(XattrNamespace::User, b"tag")?,
            XattrValue::new(b"kept")?,
        )?;
        let target = pass.file(file)?;
        pass.write_file_range(target, FileOffset::ZERO, &payload)?;
        let before = pass.staged_node_metadata(node)?;
        assert_eq!(before.allocation_size().bytes(), 0);
        assert_eq!(before.security().permissions().as_u16(), 0o644);
        // The ACL fits with the public tag, but not with the private 40-byte tail.
        pass.set_xattr(
            selected,
            XattrName::new(XattrNamespace::System, b"posix_acl_access")?,
            XattrValue::new(&NAMED_ACL)?,
        )?;
        let after = pass.staged_node_metadata(node)?;
        assert_eq!(after.allocation_size().bytes(), 4096);
        assert_eq!(after.security().permissions().as_u16(), 0o660);
        Ok(())
    })?;
    fixture.remount()?;
    assert_eq!(
        fixture
            .epoch
            .geometry()
            .free_cluster_count()
            .as_u64()
            .checked_add(1),
        Some(free)
    );
    let mut actual = [0; 100];
    fixture.read(|pass| {
        let access = pass.load_access(node)?;
        assert_eq!(access.security().permissions().as_u16(), 0o660);
        assert_eq!(
            access
                .acl()
                .ok_or(Error::InvalidAcl)?
                .mask()
                .ok_or(Error::InvalidAcl)?
                .bits(),
            6
        );
        let acl = XattrName::new(XattrNamespace::System, b"posix_acl_access")?;
        let tag = XattrName::new(XattrNamespace::User, b"tag")?;
        assert_eq!(
            pass.read_xattr(node, &acl)?
                .ok_or(Error::InvalidXattr)?
                .bytes(),
            &NAMED_ACL
        );
        assert_eq!(
            pass.read_xattr(node, &tag)?
                .ok_or(Error::InvalidXattr)?
                .bytes(),
            b"kept"
        );
        assert_eq!(
            pass.read_file(file, FileOffset::ZERO, &mut actual)?,
            ReadBytes::from_usize(payload.len())
        );
        Ok(())
    })?;
    assert_eq!(actual, payload);
    Ok(())
}

#[test]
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
    for (node, parent, mode) in [
        (NodeId::File(file), DirectoryNodeId::ROOT, 0o644),
        (NodeId::Directory(directory), DirectoryNodeId::ROOT, 0o755),
        (NodeId::File(nested), directory, 0o644),
    ] {
        let requested = Ext4Security::new(namespace_owner(), Ext4Permissions::new(mode)?);
        fixture.read(|pass| {
            let access = pass.load_access(node)?;
            assert_eq!(access.security().permissions().as_u16(), 0o640);
            assert!(access.acl().is_some());
            assert_eq!(pass.child_access(parent, requested)?, access);
            Ok(())
        })?;
    }
    assert!(fixture.read(|pass| Ok(pass.load_access(NodeId::Symlink(symlink))?.acl().is_none()))?);
    Ok(())
}

#[test]
fn children_inherit_acl_without_changing_the_parents_external_xattrs() -> Result<()> {
    // Independent on-disk ACLs: restrict owner/mask to each creation mode, retaining the named
    // user and the unmasked owning group. Only directories inherit the unmodified default slot.
    let default_acl = [
        1, 0, 0, 0, 1, 0, 7, 0, 2, 0, 7, 0, 233, 3, 0, 0, 4, 0, 5, 0, 16, 0, 7, 0, 32, 0, 0, 0,
    ];
    let file_acl = [
        1, 0, 0, 0, 1, 0, 6, 0, 2, 0, 7, 0, 233, 3, 0, 0, 4, 0, 5, 0, 16, 0, 4, 0, 32, 0, 0, 0,
    ];
    let directory_acl = [
        1, 0, 0, 0, 1, 0, 7, 0, 2, 0, 7, 0, 233, 3, 0, 0, 4, 0, 5, 0, 16, 0, 5, 0, 32, 0, 0, 0,
    ];
    let mut fixture = Fixture::new()?;
    let parent = DirectoryNodeId::ROOT;
    let parent_node = NodeId::Directory(parent);
    let access_name = XattrName::new(XattrNamespace::System, b"posix_acl_access")?;
    let default_name = XattrName::new(XattrNamespace::System, b"posix_acl_default")?;
    let external_name = XattrName::new(XattrNamespace::User, b"project-notes")?;
    let large_value = [b'x'; 1024];
    fixture.mutate(|pass| {
        let node = pass.node(parent_node)?;
        pass.set_xattr(
            node,
            XattrName::new(default_name.namespace(), default_name.local())?,
            XattrValue::new(&default_acl)?,
        )?;
        pass.set_xattr(
            node,
            XattrName::new(external_name.namespace(), external_name.local())?,
            XattrValue::new(&large_value)?,
        )
    })?;

    // The parent has a real external block, not just the small ACL in its inode body.
    let xattr_pointer = fixture_inode_offset(&fixture.disk, parent_node)?
        .checked_add(104)
        .ok_or(Error::ArithmeticOverflow)?;
    let block = fixture_u32(&fixture.disk.filesystem, xattr_pointer)?;
    assert_ne!(block, 0);
    let start = usize::try_from(block)
        .map_err(|_| Error::ArithmeticOverflow)?
        .checked_mul(4096)
        .ok_or(Error::ArithmeticOverflow)?;
    let end = start.checked_add(4096).ok_or(Error::ArithmeticOverflow)?;
    let parent_bytes = fixture
        .disk
        .filesystem
        .get(start..end)
        .ok_or(Error::DeviceRange)?
        .to_vec();

    let (file, directory) = fixture.mutate(|pass| {
        let directory = pass.directory(parent)?;
        let file = pass.create_file(
            directory,
            &Ext4Name::new(b"with-inherited-access")?,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )?;
        let directory = pass.create_directory(
            directory,
            &Ext4Name::new(b"with-inherited-default")?,
            NewDirectoryMetadata::new(namespace_owner(), Ext4Permissions::new(0o755)?),
        )?;
        Ok((NodeId::File(file.id()), NodeId::Directory(directory.id())))
    })?;
    fixture.remount()?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, xattr_pointer)?, block);
    assert_eq!(
        fixture.disk.filesystem.get(start..end),
        Some(parent_bytes.as_slice())
    );
    fixture.read(|pass| {
        assert_eq!(
            pass.read_xattr(parent_node, &external_name)?
                .ok_or(Error::InvalidXattr)?
                .bytes(),
            &large_value
        );
        assert_eq!(
            pass.read_xattr(parent_node, &default_name)?
                .ok_or(Error::InvalidAcl)?
                .bytes(),
            &default_acl
        );
        for (node, mode, raw) in [(file, 0o640, &file_acl), (directory, 0o750, &directory_acl)] {
            assert_eq!(
                pass.load_access(node)?.security().permissions().as_u16(),
                mode
            );
            assert_eq!(
                pass.read_xattr(node, &access_name)?
                    .ok_or(Error::InvalidAcl)?
                    .bytes(),
                raw
            );
            assert!(pass.read_xattr(node, &external_name)?.is_none());
        }
        assert!(pass.read_xattr(file, &default_name)?.is_none());
        assert_eq!(
            pass.read_xattr(directory, &default_name)?
                .ok_or(Error::InvalidAcl)?
                .bytes(),
            &default_acl
        );
        Ok(())
    })
}

#[test]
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

#[test]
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

#[test]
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
        )?;
        assert_eq!(
            pass.staged_node_metadata(NodeId::File(a))?
                .allocation_size()
                .bytes(),
            4096 + 4096 + 4 * 8192
        );
        assert_eq!(
            pass.staged_node_metadata(NodeId::File(b))?
                .allocation_size()
                .bytes(),
            4096 + 4096 + 5 * 8192
        );
        Ok(())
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

#[test]
fn shared_external_value_inodes_survive_until_the_last_owner_unlinks() -> Result<()> {
    let mut fixture = shared_xattr_fixture_values(2, 0x400, 5, 8192)?;
    fixture.remount()?;
    let file = fixture.b;
    let before = fixture.epoch.geometry().free_cluster_count().as_u64();
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.unlink_file(root, &Ext4Name::new(b"concurrent-a")?)
    })?;
    fixture.remount()?;
    // The first owner's file block is free, but the shared block and all EA data remain.
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count().as_u64(),
        before.checked_add(1).ok_or(Error::ArithmeticOverflow)?
    );
    let value = fixture
        .read(|pass| {
            pass.read_xattr(
                NodeId::File(file),
                &XattrName::new(XattrNamespace::User, b"shared")?,
            )
        })?
        .ok_or(Error::InvalidXattr)?;
    assert_eq!(value.bytes(), &[b'A'; 8192]);
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_file(file)?.allocation_size().bytes()))?,
        4096 + 4096 + 5 * 8192
    );
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.unlink_file(root, &Ext4Name::new(b"concurrent-b")?)
    })?;
    fixture.remount()?;
    // Two original file blocks, the shared xattr block, and ten EA value data blocks.
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count().as_u64(),
        before.checked_add(13).ok_or(Error::ArithmeticOverflow)?
    );
    Ok(())
}

#[test]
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

#[test]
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

/// Reads an inode's external attribute block address and that block's reference count.
/// # Errors
/// Returns malformed fixture geometry.
fn external_block(fixture: &Fixture, file: FileNodeId) -> Result<(u32, u32)> {
    let inode = fixture_inode_offset(&fixture.disk, NodeId::File(file))?;
    let block = fixture_u32(
        &fixture.disk.filesystem,
        inode.checked_add(104).ok_or(Error::ArithmeticOverflow)?,
    )?;
    if block == 0 {
        return Ok((0, 0));
    }
    let count = usize::try_from(block)
        .ok()
        .and_then(|block| block.checked_mul(4096))
        .and_then(|base| base.checked_add(4))
        .ok_or(Error::ArithmeticOverflow)?;
    Ok((block, fixture_u32(&fixture.disk.filesystem, count)?))
}

#[test]
fn repeated_values_share_a_block_until_an_owner_diverges() -> Result<()> {
    const POLICY: [u8; 190] = [0x51; 190];
    let mut fixture = Fixture::new()?;
    let policy = XattrName::new(XattrNamespace::Security, b"policy")?;
    let note = XattrName::new(XattrNamespace::User, b"note")?;
    let free = fixture.epoch.geometry().free_cluster_count();
    let files = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let mut files = alloc::vec::Vec::new();
        for name in [b"first", b"again", b"third"] {
            let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
            let file = pass
                .create_file(root, &Ext4Name::new(name)?, metadata)?
                .id();
            let node = pass.node(NodeId::File(file))?;
            // A small per-inode value must not prevent sharing the large one.
            pass.set_xattr(node, note.clone(), XattrValue::new(name)?)?;
            pass.set_repeated_xattr(
                node,
                policy.clone(),
                XattrValue::new(&POLICY)?,
                files.last().copied().map(NodeId::File),
                AttributeSpace::Available,
            )?;
            files.push(file);
        }
        Ok(files)
    })?;
    let [first, again, third] = files.as_slice() else {
        return Err(Error::InvalidInode);
    };
    let (block, references) = external_block(&fixture, *first)?;
    assert_eq!(references, 3);
    for file in &files {
        assert_eq!(external_block(&fixture, *file)?, (block, 3));
    }
    assert_eq!(
        free.as_u64()
            .checked_sub(fixture.epoch.geometry().free_cluster_count().as_u64()),
        Some(1)
    );
    // Mounting counts every owner independently and rejects a wrong reference count.
    fixture.remount()?;
    for (file, name) in files.iter().zip([b"first", b"again", b"third"]) {
        let node = NodeId::File(*file);
        let (value, text, charge) = fixture.read(|pass| {
            Ok((
                pass.read_xattr(node, &policy)?,
                pass.read_xattr(node, &note)?,
                pass.load_node_metadata(node)?,
            ))
        })?;
        assert_eq!(value.ok_or(Error::InvalidXattr)?.bytes(), POLICY);
        assert_eq!(text.ok_or(Error::InvalidXattr)?.bytes(), name);
        // Each owner is charged for the block, which holds no payload.
        assert_eq!(charge.allocation_size().bytes(), 4096);
        assert_eq!(charge.attribute_allocation().bytes(), 4096);
    }

    // Changing a row in the inode body leaves the shared block alone.
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(*again))?;
        pass.set_xattr(node, note.clone(), XattrValue::new(b"new")?)
    })?;
    assert_eq!(external_block(&fixture, *again)?, (block, 3));

    // A different policy takes its own block; an unequal or absent donor changes nothing.
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(*again))?;
        pass.set_repeated_xattr(
            node,
            policy.clone(),
            XattrValue::new(&[0x52; 190])?,
            Some(NodeId::File(*first)),
            AttributeSpace::Available,
        )
    })?;
    let (own, references) = external_block(&fixture, *again)?;
    assert_ne!(own, block);
    assert_eq!(references, 1);
    assert_eq!(external_block(&fixture, *first)?, (block, 2));

    // Returning to the common policy releases the private block again.
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(*again))?;
        pass.set_repeated_xattr(
            node,
            policy.clone(),
            XattrValue::new(&POLICY)?,
            Some(NodeId::File(*third)),
            AttributeSpace::Available,
        )
    })?;
    assert_eq!(external_block(&fixture, *again)?, (block, 3));

    for name in [b"first", b"again", b"third"] {
        fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            pass.unlink_file(root, &Ext4Name::new(name)?)
        })?;
    }
    fixture.remount()?;
    assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);

    // A retired donor is ignored, even while its inode record still names the old block.
    let last = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let file = pass
            .create_file(root, &Ext4Name::new(b"last")?, metadata)?
            .id();
        let node = pass.node(NodeId::File(file))?;
        let donor = if file == *third { *again } else { *third };
        pass.set_repeated_xattr(
            node,
            policy.clone(),
            XattrValue::new(&POLICY)?,
            Some(NodeId::File(donor)),
            AttributeSpace::Available,
        )?;
        Ok(file)
    })?;
    assert_eq!(external_block(&fixture, last)?.1, 1);
    Ok(())
}

#[test]
fn a_damaged_donor_does_not_affect_other_inodes() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (first, second) = (fixture.a, fixture.b);
    let store = |fixture: &mut Fixture, file, donor: Option<FileNodeId>| {
        fixture.mutate(|pass| {
            let node = pass.node(NodeId::File(file))?;
            pass.set_repeated_xattr(
                node,
                XattrName::new(XattrNamespace::Security, b"policy")?,
                XattrValue::new(&[0x51; 190])?,
                donor.map(NodeId::File),
                AttributeSpace::Available,
            )
        })
    };
    store(&mut fixture, first, None)?;
    let (block, _) = external_block(&fixture, first)?;
    // Flip one stored value byte behind the mounted volume, then forget cached blocks.
    let byte = usize::try_from(block)
        .ok()
        .and_then(|block| block.checked_mul(4096))
        .and_then(|base| base.checked_add(4095))
        .ok_or(Error::ArithmeticOverflow)?;
    *fixture
        .disk
        .filesystem
        .get_mut(byte)
        .ok_or(Error::DeviceRange)? ^= 0xff;
    fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
    store(&mut fixture, second, Some(first))?;
    let (own, references) = external_block(&fixture, second)?;
    assert_ne!(own, block);
    assert_eq!(references, 1);
    Ok(())
}

#[test]
fn preserved_attributes_may_use_the_reserved_pool() -> Result<()> {
    let mut fixture = super::allocation::nearly_full_fixture()?;
    let (full, moved) = (fixture.a, fixture.b);
    let block = u64::from(fixture.epoch.geometry().block_size().bytes());
    fixture.mutate(|pass| {
        let file = pass.file(full)?;
        pass.reserve_file_allocation(
            file,
            FileAllocationSize::from_bytes(block.checked_mul(2).ok_or(Error::ArithmeticOverflow)?),
        )
    })?;
    assert_eq!(
        fixture.epoch.geometry().available_cluster_count().as_u64(),
        0
    );
    let mut store = |space| {
        fixture.mutate(|pass| {
            let node = pass.node(NodeId::File(moved))?;
            pass.set_repeated_xattr(
                node,
                XattrName::new(XattrNamespace::Security, b"policy")?,
                XattrValue::new(&[0x51; 190])?,
                None,
                space,
            )
        })
    };
    assert_eq!(store(AttributeSpace::Available), Err(Error::NoSpace));
    store(AttributeSpace::Reserved)?;
    // The permission ends with the edit that received it.
    assert_eq!(
        fixture.mutate(|pass| {
            let file = pass.file(moved)?;
            pass.reserve_file_allocation(
                file,
                FileAllocationSize::from_bytes(
                    block.checked_mul(4).ok_or(Error::ArithmeticOverflow)?,
                ),
            )
        }),
        Err(Error::NoSpace)
    );
    Ok(())
}

#[test]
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

#[test]
fn mixed_metadata_projection_preserves_staged_inode_order() -> Result<()> {
    let mut fixture = fixture_with_incompatible_features(0x400)?;
    let root = NodeId::Directory(DirectoryNodeId::ROOT);
    let first = NodeId::File(fixture.b);
    let second = NodeId::File(fixture.a);
    let retired_name = Ext4Name::new(b"retire-me")?;
    let retired = fixture.mutate(|pass| {
        let directory = pass.directory(DirectoryNodeId::ROOT)?;
        let file = pass.create_file(
            directory,
            &retired_name,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )?;
        Ok(NodeId::File(file.id()))
    })?;
    let name = XattrName::new(XattrNamespace::User, b"payload")?;
    let first_value = vec![0x5a; 4097];
    let second_value = vec![0x6b; 8193];
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let target = pass.node(first)?;
            pass.set_xattr(target, name.clone(), XattrValue::new(&first_value)?)?;
            let target = pass.node(second)?;
            pass.set_xattr(target, name.clone(), XattrValue::new(&second_value)?)?;
            let directory = pass.directory(DirectoryNodeId::ROOT)?;
            pass.unlink_file(directory, &retired_name)
        },
    )?;
    let reserved = resolved.reserve(
        fixture.coordinator.grant_intent(ticket),
        &fixture.coordinator,
    )?;
    let updates = reserved.node_metadata_updates();
    let [
        NodeMetadataUpdate::Live {
            metadata: first_metadata,
            xattrs: first_xattrs,
        },
        NodeMetadataUpdate::Live {
            metadata: second_metadata,
            xattrs: second_xattrs,
        },
        NodeMetadataUpdate::Live {
            metadata: root_metadata,
            xattrs: root_xattrs,
        },
        NodeMetadataUpdate::Retired { inode },
    ] = updates
    else {
        return Err(Error::InvalidInode);
    };
    assert_eq!(first_metadata.node(), first);
    assert_eq!(second_metadata.node(), second);
    assert_eq!(root_metadata.node(), root);
    assert_eq!(*inode, retired.inode());
    assert!(root_xattrs.is_empty());
    for (projected, value) in [(first_xattrs, &first_value), (second_xattrs, &second_value)] {
        assert_eq!(projected.entries().len(), 1);
        assert_eq!(
            projected.get(&name).map(XattrValue::bytes),
            Some(value.as_slice())
        );
    }
    fixture.apply(reserved)?;
    fixture.remount()?;
    for (node, expected) in [(first, first_value), (second, second_value)] {
        let actual = fixture.read(|pass| pass.read_xattr(node, &name))?;
        assert_eq!(
            actual.as_ref().map(XattrValue::bytes),
            Some(expected.as_slice())
        );
    }
    // The independently stored values must occupy distinct private inode slots.
    let value_inode = |node| {
        let offset = fixture_inode_offset(&fixture.disk, node)?
            .checked_add(168)
            .ok_or(Error::ArithmeticOverflow)?;
        fixture_u32(&fixture.disk.filesystem, offset)
    };
    let first_value_inode = value_inode(first)?;
    let second_value_inode = value_inode(second)?;
    assert_ne!(first_value_inode, 0);
    assert_ne!(second_value_inode, 0);
    assert_ne!(first_value_inode, second_value_inode);
    assert_eq!(
        fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &retired_name))?,
        ChildLookup::NotFound
    );
    Ok(())
}
