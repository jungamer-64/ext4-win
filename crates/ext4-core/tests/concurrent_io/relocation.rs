//! Allocation movement and physical retirement observed independently at device offsets.

use super::*;

/// Finds test space from the externally observable allocation bitmap.
/// # Errors
/// Returns fixture read, coordinate or free-space exhaustion failures.
fn destination(fixture: &mut Fixture) -> Result<ClusterAddress> {
    destination_run(fixture, 1)
}

/// Selects a contiguous free test destination without changing allocation authority.
/// # Errors
/// Returns bitmap reads, coordinate or free-space exhaustion failures.
fn destination_run(fixture: &mut Fixture, count: u64) -> Result<ClusterAddress> {
    let mut bitmap = [0; 128];
    fixture.read(|pass| pass.read_cluster_bitmap(ClusterAddress::new(0), &mut bitmap))?;
    for cluster in 0..fixture.epoch.geometry().cluster_count().as_u64().min(1024) {
        let byte = usize::try_from(cluster / 8).map_err(|_| Error::ArithmeticOverflow)?;
        let end = cluster
            .checked_add(count)
            .ok_or(Error::ArithmeticOverflow)?;
        if end > fixture.epoch.geometry().cluster_count().as_u64().min(1024) {
            break;
        }
        let mut free = bitmap.get(byte).ok_or(Error::DeviceRange)? & (1 << (cluster % 8)) == 0;
        for next in cluster..end {
            let byte = usize::try_from(next / 8).map_err(|_| Error::ArithmeticOverflow)?;
            free &= bitmap.get(byte).ok_or(Error::DeviceRange)? & (1 << (next % 8)) == 0;
        }
        if free {
            return Ok(ClusterAddress::new(cluster));
        }
    }
    Err(Error::NoSpace)
}

#[test]
fn ordered_relocation_writes_one_full_destination_image_before_flush() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let mut expected = [0_u8; 4096];
    for (byte, value) in expected.iter_mut().zip((0..=u8::MAX).cycle()) {
        *byte = value;
    }
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::ZERO, &expected)
    })?;
    let node = NodeId::File(file);
    let original = fixture
        .read(|pass| pass.node_data_allocation(node, FileOffset::ZERO))?
        .and_then(|range| range.physical())
        .ok_or(Error::InvalidExtentTree)?;
    let target = destination(&mut fixture)?;
    let geometry = fixture.epoch.geometry();
    assert_eq!(
        geometry.block_size().bytes(),
        geometry.cluster_size().bytes()
    );
    let offset = geometry
        .allocation_start()?
        .get()
        .checked_add(
            target
                .get()
                .checked_mul(u64::from(geometry.cluster_size().bytes()))
                .ok_or(Error::ArithmeticOverflow)?,
        )
        .ok_or(Error::ArithmeticOverflow)?;
    assert!(original.get() < offset);
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let file = pass.file(file)?;
            pass.move_file_clusters(file, FileOffset::ZERO, target, ClusterCount::new(1)?)
        },
    )?;
    assert_eq!(
        resolved.completion_durability(),
        MutationCompletionDurability::HomeCheckpoint
    );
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

    let StorageRequestSequenceStep::Submit { request, suspended } = prepared.start().advance()
    else {
        return Err(Error::DeviceIo);
    };
    let StorageRequest::Write {
        target: StorageTarget::Filesystem,
        offset: written_offset,
        buffer,
    } = &request
    else {
        return Err(Error::DeviceIo);
    };
    assert_eq!(written_offset.get(), offset);
    assert_eq!(buffer.as_slice(), expected);
    let writes = suspended.complete(fixture.disk.complete(request)?)?;
    let StorageRequestSequenceStep::Finished(ordered) = writes.advance() else {
        return Err(Error::DeviceIo);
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
    fixture.epoch = epoch;
    drop(checkpoint);
    fixture.remount()?;

    let mut actual = [0; 4096];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
        ReadBytes::from_usize(expected.len())
    );
    assert_eq!(actual, expected);
    let remounted = fixture
        .read(|pass| pass.node_data_allocation(node, FileOffset::ZERO))?
        .and_then(|range| range.physical());
    assert_eq!(remounted, Some(ByteOffset::new(offset)));
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count(),
        geometry.free_cluster_count()
    );
    let start = usize::try_from(offset).map_err(|_| Error::ArithmeticOverflow)?;
    let end = start
        .checked_add(expected.len())
        .ok_or(Error::ArithmeticOverflow)?;
    assert_eq!(
        fixture.disk.filesystem.get(start..end),
        Some(expected.as_slice())
    );
    Ok(())
}

#[test]
fn ordered_relocation_preserves_staged_source_ranges() -> Result<()> {
    for full_base in [false, true] {
        let mut fixture = Fixture::new()?;
        let file = fixture.a;
        let mut expected = [0_u8; 4096];
        for (byte, value) in expected.iter_mut().zip((0..=u8::MAX).cycle()) {
            *byte = value;
        }
        fixture.mutate(|pass| {
            let target = pass.file(file)?;
            pass.write_file_range(target, FileOffset::ZERO, &expected)
        })?;
        let target = destination(&mut fixture)?;
        let prior = fixture
            .read(|pass| pass.node_data_allocation(NodeId::File(file), FileOffset::ZERO))?
            .and_then(|run| run.physical())
            .ok_or(Error::InvalidExtentTree)?;
        fixture.mutate(|pass| {
            let file = pass.file(file)?;
            if full_base {
                pass.write_file_range(file, FileOffset::ZERO, &[0x26; 4096])?;
            }
            pass.write_file_range(file, FileOffset::from_bytes(7), b"abc")?;
            pass.write_file_range(file, FileOffset::from_bytes(8), b"XYZ")?;
            pass.move_file_clusters(file, FileOffset::ZERO, target, ClusterCount::new(1)?)
        })?;
        if full_base {
            expected.fill(0x26);
        }
        for (byte, expected) in expected.iter_mut().skip(7).zip(b"aXYZ") {
            *byte = *expected;
        }

        fixture.remount()?;
        let mut actual = [0_u8; 4096];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
            ReadBytes::from_usize(expected.len())
        );
        let moved = fixture
            .read(|pass| pass.node_data_allocation(NodeId::File(file), FileOffset::ZERO))?
            .and_then(|run| run.physical())
            .ok_or(Error::InvalidExtentTree)?;
        assert_ne!(moved, prior);
        assert_eq!(actual, expected);
    }
    Ok(())
}

#[test]
fn relocation_requires_home_checkpoint_for_physical_destination_readers() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    fixture
        .disk
        .encode_inode(NodeId::File(file), 0x0008_4000, None)?;
    fixture.remount()?;
    let target = destination(&mut fixture)?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let file = pass.file(file)?;
            pass.move_file_clusters(file, FileOffset::ZERO, target, ClusterCount::new(1)?)
        },
    )?;
    assert_eq!(
        resolved.completion_durability(),
        MutationCompletionDurability::HomeCheckpoint
    );
    Ok(())
}

#[test]
fn relocation_preserves_sparse_virtual_clusters() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::from_bytes(8192), b"Z")
    })?;
    let target = destination_run(&mut fixture, 3)?;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.move_file_clusters(file, FileOffset::ZERO, target, ClusterCount::new(3)?)
    })?;
    let mut content = vec![0xff; 8193];
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut content))?;
    assert_eq!(content.first(), Some(&b'a'));
    assert_eq!(content.last(), Some(&b'Z'));
    assert!(
        content
            .get(1..8192)
            .ok_or(Error::DeviceRange)?
            .iter()
            .all(|byte| *byte == 0)
    );
    let mut bitmap = [0; 1];
    fixture.read(|pass| pass.read_cluster_bitmap(target, &mut bitmap))?;
    assert_eq!(bitmap.first().ok_or(Error::DeviceRange)? & 7, 5);
    let rejected = fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.move_file_clusters(file, FileOffset::ZERO, target, ClusterCount::new(4)?)
    });
    assert!(matches!(rejected, Err(Error::InvalidWriteRange)));
    Ok(())
}

#[test]
fn zero_retirement_does_not_modify_the_old_file_before_commit() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.set_zero_on_deallocation(file)
    })?;
    let mut byte = [0];
    let (_read, request) = fixture.suspend_payload(file, &mut byte)?;
    let home = usize::try_from(request.offset().ok_or(Error::DeviceRange)?.get())
        .map_err(|_| Error::ArithmeticOverflow)?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let file = pass.file(file)?;
            pass.truncate_file(file, FileSize::from_bytes(0))
        },
    )?;
    assert_eq!(
        resolved.completion_durability(),
        MutationCompletionDurability::HomeCheckpoint
    );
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
    let ordered = fixture.disk.sequence(prepared.start())?;
    let payload_sequence = fixture.disk.transfer(ordered.submit())?;
    let payload = fixture.disk.sequence(payload_sequence)?;
    assert_eq!(fixture.disk.filesystem.get(home), Some(&b'a'));
    drop(payload);
    fixture.remount()?;
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut byte))?;
    assert_eq!(byte, [b'a']);
    assert_eq!(fixture.disk.filesystem.get(home), Some(&b'a'));
    Ok(())
}

#[test]
fn relocation_preserves_payload_and_rejects_occupied_destination() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let target = destination(&mut fixture)?;
    let geometry = fixture.epoch.geometry();
    let destination_byte = geometry
        .allocation_start()?
        .get()
        .checked_add(
            target
                .get()
                .checked_mul(u64::from(geometry.cluster_size().bytes()))
                .ok_or(Error::ArithmeticOverflow)?,
        )
        .ok_or(Error::ArithmeticOverflow)?;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.move_file_clusters(file, FileOffset::ZERO, target, ClusterCount::new(1)?)
    })?;
    let mut byte = [0];
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut byte))?;
    assert_eq!(byte, [b'a']);
    assert_eq!(
        fixture
            .disk
            .filesystem
            .get(usize::try_from(destination_byte).map_err(|_| Error::ArithmeticOverflow)?),
        Some(&b'a')
    );
    let occupied = fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.move_file_clusters(file, FileOffset::ZERO, target, ClusterCount::new(1)?)
    });
    assert!(matches!(occupied, Err(Error::NoSpace)));
    fixture.remount()?;
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut byte))?;
    assert_eq!(byte, [b'a']);
    Ok(())
}

#[test]
fn zero_deallocation_persists_policy_and_erases_retired_home_storage() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let mut byte = [0];
    let (_read, request) = fixture.suspend_payload(file, &mut byte)?;
    let home = usize::try_from(request.offset().ok_or(Error::DeviceRange)?.get())
        .map_err(|_| Error::ArithmeticOverflow)?;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.set_zero_on_deallocation(file)
    })?;
    fixture.remount()?;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.truncate_file(file, FileSize::from_bytes(0))
    })?;
    assert!(
        fixture
            .disk
            .filesystem
            .get(home..home + 4096)
            .ok_or(Error::DeviceRange)?
            .iter()
            .all(|byte| *byte == 0)
    );
    fixture.remount()?;
    assert!(
        fixture
            .disk
            .filesystem
            .get(home..home + 4096)
            .ok_or(Error::DeviceRange)?
            .iter()
            .all(|byte| *byte == 0)
    );
    Ok(())
}

#[test]
fn zero_policy_checkpoints_an_external_xattr_retired_in_the_same_pass() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let node = NodeId::File(file);
    let name = || XattrName::new(XattrNamespace::User, b"same-pass-retirement");
    let value = [0x63; 1024];
    let width = u64::from(fixture.epoch.geometry().block_size().bytes());
    let free = fixture.epoch.geometry().free_cluster_count();
    assert!(
        fixture
            .read(|pass| pass.read_xattr(node, &name()?))?
            .is_none()
    );

    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let target = pass.node(node)?;
            let old_charge = pass.staged_node_metadata(node)?.allocation_size().bytes();
            pass.set_xattr(target, name()?, XattrValue::new(&value)?)?;
            assert_eq!(
                Some(pass.staged_node_metadata(node)?.allocation_size().bytes()),
                old_charge.checked_add(width)
            );
            let file = pass.file(file)?;
            pass.set_zero_on_deallocation(file)?;
            let removed = pass
                .remove_xattr(target, &name()?)?
                .ok_or(Error::InvalidXattr)?;
            assert_eq!(removed.bytes(), value);
            assert_eq!(
                pass.staged_node_metadata(node)?.allocation_size().bytes(),
                old_charge
            );
            Ok(())
        },
    )?;
    // There was no committed attribute pointer to protect. Removing this staged block must still
    // require home checkpointing, even though the file data and inode allocation were not retired.
    assert_eq!(
        resolved.completion_durability(),
        MutationCompletionDurability::HomeCheckpoint
    );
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
    fixture.remount()?;
    assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
    assert!(
        fixture
            .read(|pass| pass.read_xattr(node, &name()?))?
            .is_none()
    );
    let mut byte = [0];
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut byte))?;
    assert_eq!(byte, [b'a']);
    Ok(())
}

#[test]
fn zero_deallocation_unlinks_a_fragmented_file_and_checkpoints_its_leaf() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let root = DirectoryNodeId::ROOT;
    let name = Ext4Name::new(b"fragmented-retire")?;
    let width = u64::from(fixture.epoch.geometry().block_size().bytes());
    let initial_free = fixture.epoch.geometry().free_cluster_count();
    let file = fixture.mutate(|pass| {
        let parent = pass.directory(root)?;
        let file = pass.create_file(
            parent,
            &name,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o600)?),
        )?;
        for logical in [0, 2, 4, 6, 8] {
            pass.write_file_range(file, FileOffset::from_bytes(logical * width), b"retire")?;
        }
        let target = pass.node(NodeId::File(file.id()))?;
        pass.set_xattr(
            target,
            XattrName::new(XattrNamespace::User, b"retired-attr")?,
            XattrValue::new(&[0x63; 1024])?,
        )?;
        pass.set_zero_on_deallocation(file)?;
        Ok(file.id())
    })?;
    fixture.remount()?;

    let node = NodeId::File(file);
    let inode = fixture_inode_offset(&fixture.disk, node)?;
    // Check that the fragmented file has an external leaf, whose home image is also retired.
    let depth = inode.checked_add(46).ok_or(Error::ArithmeticOverflow)?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, depth)? & 0xffff, 1);
    let leaf_field = inode.checked_add(56).ok_or(Error::ArithmeticOverflow)?;
    let leaf = u64::from(fixture_u32(&fixture.disk.filesystem, leaf_field)?);
    let leaf_home = leaf.checked_mul(width).ok_or(Error::ArithmeticOverflow)?;
    // The fixture stores an ordinary external xattr block in i_file_acl.
    let xattr_field = inode.checked_add(104).ok_or(Error::ArithmeticOverflow)?;
    let xattr = u64::from(fixture_u32(&fixture.disk.filesystem, xattr_field)?);
    assert_ne!(xattr, 0);
    let xattr_home = xattr.checked_mul(width).ok_or(Error::ArithmeticOverflow)?;
    let xattr_offset = usize::try_from(xattr_home).map_err(|_| Error::DeviceRange)?;
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, xattr_offset)?,
        0xea02_0000
    );
    let mut homes = vec![leaf_home];
    for logical in [0, 2, 4, 6, 8] {
        let run = fixture
            .read(|pass| pass.node_data_allocation(node, FileOffset::from_bytes(logical * width)))?
            .ok_or(Error::InvalidExtentTree)?;
        homes.push(run.physical().ok_or(Error::InvalidExtentTree)?.get());
    }
    for home in &homes {
        let home = usize::try_from(*home).map_err(|_| Error::DeviceRange)?;
        assert_ne!(
            *fixture
                .disk
                .filesystem
                .get(home)
                .ok_or(Error::DeviceRange)?,
            0
        );
    }

    homes.push(xattr_home);
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let parent = pass.directory(root)?;
            pass.unlink_file(parent, &name)
        },
    )?;
    assert_eq!(
        resolved.completion_durability(),
        MutationCompletionDurability::HomeCheckpoint
    );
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
    for remount in [false, true] {
        if remount {
            fixture.remount()?;
        }
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), initial_free);
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(root, &name))?,
            ChildLookup::NotFound
        ));
        for &home in &homes {
            let end = home.checked_add(width).ok_or(Error::ArithmeticOverflow)?;
            let first = usize::try_from(home).map_err(|_| Error::DeviceRange)?;
            let stop = usize::try_from(end).map_err(|_| Error::DeviceRange)?;
            assert!(
                fixture
                    .disk
                    .filesystem
                    .get(first..stop)
                    .ok_or(Error::DeviceRange)?
                    .iter()
                    .all(|&byte| byte == 0)
            );
        }
    }
    Ok(())
}

#[test]
fn zero_policy_converts_inline_file_before_accepting_retirement() -> Result<()> {
    let mut fixture = inline_fixture()?;
    let file = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let file = pass.create_file(
            root,
            &Ext4Name::new(b"zero-inline")?,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o600)?),
        )?;
        pass.write_file_range(file, FileOffset::ZERO, b"resident-secret")?;
        Ok(file.id())
    })?;
    assert_eq!(
        fixture.read(|pass| Ok(pass.load_file(file)?.allocation_size().bytes()))?,
        0
    );
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.set_zero_on_deallocation(file)
    })?;
    assert!(fixture.read(|pass| Ok(pass.load_file(file)?.allocation_size().bytes()))? > 0);
    let mut bytes = [0; 15];
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?;
    assert_eq!(&bytes, b"resident-secret");
    let mut byte = [0];
    let (_read, request) = fixture.suspend_payload(file, &mut byte)?;
    let home = usize::try_from(request.offset().ok_or(Error::DeviceRange)?.get())
        .map_err(|_| Error::ArithmeticOverflow)?;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.truncate_file(file, FileSize::from_bytes(0))
    })?;
    assert!(
        fixture
            .disk
            .filesystem
            .get(home..home + 4096)
            .ok_or(Error::DeviceRange)?
            .iter()
            .all(|byte| *byte == 0)
    );
    Ok(())
}
