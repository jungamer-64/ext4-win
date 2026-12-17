//! Contiguous initialization observed through durable inode fields and physical payload bytes.

use super::*;

#[test]
fn whole_contiguous_eof_toggles_keep_the_run_and_payload_after_remount() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let node = NodeId::File(file);
    let capacity = FileSize::from_bytes(8192);
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.truncate_file(file, FileSize::from_bytes(0))
    })?;
    let storage = fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.initialize_contiguous_file_tail(file, capacity, None)
    })?;
    assert_eq!(storage.logical_size().bytes(), 0);
    assert_eq!(storage.initialized_length(), capacity);
    let inode = fixture_inode_offset(&fixture.disk, node)?;
    let field = |disk: &Disk, offset| {
        fixture_u32(
            &disk.filesystem,
            inode.checked_add(offset).ok_or(Error::ArithmeticOverflow)?,
        )
    };
    assert_eq!(field(&fixture.disk, 40)? >> 16, 1);
    assert_eq!(field(&fixture.disk, 56)? & 0xffff, 0x8002);
    let charged_blocks = field(&fixture.disk, 28)?;
    let free = fixture.epoch.geometry().free_cluster_count();

    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        let full = pass.set_contiguous_file_eof(file, capacity, storage)?;
        assert_eq!(full.physical(), storage.physical());
        pass.write_file_range(file, FileOffset::ZERO, b"prefix")?;
        pass.write_file_range(file, FileOffset::from_bytes(8190), b"xy")
    })?;
    fixture.remount()?;
    assert_eq!(field(&fixture.disk, 40)? >> 16, 1);
    assert_eq!(field(&fixture.disk, 56)? & 0xffff, 2);
    let full = fixture.read(|pass| pass.contiguous_file_storage(file))?;
    assert_eq!(full.physical(), storage.physical());
    assert_eq!(full.logical_size(), capacity);
    let mut visible = vec![0xa5; 8192];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut visible))?,
        ReadBytes::from_usize(8192)
    );
    assert_eq!(visible.get(..6), Some(b"prefix".as_slice()));
    assert!(
        visible
            .get(6..8190)
            .ok_or(Error::DeviceRange)?
            .iter()
            .all(|&byte| byte == 0)
    );
    assert_eq!(visible.get(8190..), Some(b"xy".as_slice()));

    let hidden = fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.set_contiguous_file_eof(file, FileSize::from_bytes(0), full)
    })?;
    assert_eq!(hidden.physical(), storage.physical());
    assert_eq!(hidden.initialized_length(), capacity);
    fixture.remount()?;
    assert_eq!(field(&fixture.disk, 4)?, 0);
    assert_eq!(field(&fixture.disk, 40)? >> 16, 1);
    assert_eq!(field(&fixture.disk, 56)? & 0xffff, 0x8002);
    assert_eq!(field(&fixture.disk, 28)?, charged_blocks);
    assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
    let mut at_eof = [0xa5; 8];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut at_eof))?,
        ReadBytes::from_usize(0)
    );
    assert_eq!(at_eof, [0xa5; 8]);
    let start = usize::try_from(hidden.physical().get()).map_err(|_| Error::ArithmeticOverflow)?;
    let end = start
        .checked_add(visible.len())
        .ok_or(Error::ArithmeticOverflow)?;
    assert_eq!(
        fixture.disk.filesystem.get(start..end),
        Some(visible.as_slice())
    );
    Ok(())
}

#[test]
fn singleton_initialized_read_windows_keep_exact_bytes() -> Result<()> {
    for (capacity, blocks) in [(8192_usize, 2), (69_632, 17)] {
        let mut fixture = Fixture::new()?;
        let file = fixture.a;
        let size = |bytes| {
            u64::try_from(bytes)
                .map(FileSize::from_bytes)
                .map_err(|_| Error::ArithmeticOverflow)
        };
        let eof = size(capacity)?;
        fixture.mutate(|pass| {
            let file = pass.file(file)?;
            pass.truncate_file(file, FileSize::from_bytes(0))
        })?;
        let mut storage = fixture.mutate(|pass| {
            let file = pass.file(file)?;
            pass.initialize_contiguous_file_tail(file, eof, None)
        })?;
        if storage.initialized_length() < eof {
            storage = fixture.mutate(|pass| {
                let file = pass.file(file)?;
                pass.initialize_contiguous_file_tail(file, eof, Some(storage))
            })?;
        }
        assert_eq!(storage.initialized_length(), eof);
        fixture.mutate(|pass| {
            let file = pass.file(file)?;
            pass.set_contiguous_file_eof(file, eof, storage)?;
            pass.write_file_range(file, FileOffset::from_bytes(4092), b"crossing")?;
            let end_marker = eof
                .bytes()
                .checked_sub(4)
                .ok_or(Error::ArithmeticOverflow)?;
            pass.write_file_range(file, FileOffset::from_bytes(end_marker), b"tail")
        })?;
        fixture.remount()?;
        let address =
            usize::try_from(storage.physical().get()).map_err(|_| Error::ArithmeticOverflow)?;
        let verify_extent = |disk: &Disk| -> Result<()> {
            let inode = fixture_inode_offset(disk, NodeId::File(file))?;
            let field = |offset| {
                fixture_u32(
                    &disk.filesystem,
                    inode.checked_add(offset).ok_or(Error::ArithmeticOverflow)?,
                )
            };
            assert_eq!(field(40)? >> 16, 1);
            assert_eq!(field(44)? >> 16, 0);
            assert_eq!(field(52)?, 0);
            assert_eq!(field(56)? & 0xffff, blocks);
            Ok(())
        };
        verify_extent(&fixture.disk)?;
        let read =
            |fixture: &mut Fixture, start: usize, requested: usize, visible: usize| -> Result<()> {
                let mut out = vec![0xa5; requested];
                let offset = FileOffset::from_bytes(
                    u64::try_from(start).map_err(|_| Error::ArithmeticOverflow)?,
                );
                let length = core::cmp::min(requested, visible.saturating_sub(start));
                let mapped = core::cmp::min(length, capacity.saturating_sub(start));
                let count = fixture.read(|pass| pass.read_file(file, offset, &mut out))?;
                assert_eq!(count, ReadBytes::from_usize(length));
                if mapped != 0 {
                    let first = address
                        .checked_add(start)
                        .ok_or(Error::ArithmeticOverflow)?;
                    let end = first.checked_add(mapped).ok_or(Error::ArithmeticOverflow)?;
                    assert_eq!(out.get(..mapped), fixture.disk.filesystem.get(first..end));
                }
                assert!(
                    out.get(mapped..length)
                        .ok_or(Error::DeviceRange)?
                        .iter()
                        .all(|&byte| byte == 0)
                );
                assert!(
                    out.get(length..)
                        .ok_or(Error::DeviceRange)?
                        .iter()
                        .all(|&byte| byte == 0xa5)
                );
                Ok(())
            };
        let last = capacity.checked_sub(3).ok_or(Error::ArithmeticOverflow)?;
        for (start, length) in [(17, 13), (4096, 16), (4090, 28), (last, 9), (capacity, 8)] {
            read(&mut fixture, start, length, capacity)?;
        }
        if capacity == 8192 {
            read(&mut fixture, 0, capacity, capacity)?;
        } else {
            read(&mut fixture, 128, 65_536, capacity)?;
            read(&mut fixture, 128, 65_537, capacity)?;
            read(&mut fixture, 4096, 70_000, capacity)?;
        }
        let visible = capacity
            .checked_add(4096)
            .ok_or(Error::ArithmeticOverflow)?;
        fixture.mutate(|pass| {
            let file = pass.file(file)?;
            pass.extend_file(file, size(visible)?)
        })?;
        fixture.remount()?;
        verify_extent(&fixture.disk)?;
        read(&mut fixture, last, 9, visible)?;
        read(&mut fixture, capacity, 8, visible)?;
    }
    Ok(())
}

#[test]
fn sparse_singleton_read_windows_preserve_bytes_and_holes() -> Result<()> {
    const FIRST: u64 = 8192;
    const EOF: u64 = 20_459;
    const EXTENDED: u64 = 114_693;
    let mut fixture = Fixture::new()?;
    let payload: Vec<_> = (1_u8..=251).cycle().take(12_267).collect();
    let file = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let file = pass.create_file(root, &Ext4Name::new(b"sparse-singleton")?, metadata)?;
        pass.write_file_range(file, FileOffset::from_bytes(FIRST), &payload)?;
        Ok(file.id())
    })?;
    fixture.remount()?;
    let node = NodeId::File(file);
    let inode = fixture_inode_offset(&fixture.disk, node)?;
    let verify_extent = |disk: &Disk| -> Result<()> {
        let field = |offset| {
            fixture_u32(
                &disk.filesystem,
                inode.checked_add(offset).ok_or(Error::ArithmeticOverflow)?,
            )
        };
        assert_eq!(field(40)?, 0x0001_f30a);
        assert_eq!(field(44)?, 4);
        assert_eq!(field(52)?, 2);
        assert_eq!(field(56)? & 0xffff, 3);
        Ok(())
    };
    verify_extent(&fixture.disk)?;
    let read = |fixture: &mut Fixture, start: u64, requested: usize, visible: u64| -> Result<()> {
        let mut bytes = vec![0xa5; requested];
        let effects = fixture.disk.storage_effects;
        let count =
            fixture.read(|pass| pass.read_file(file, FileOffset::from_bytes(start), &mut bytes))?;
        assert_eq!(fixture.disk.storage_effects, effects);
        let length = requested.min(
            usize::try_from(visible.saturating_sub(start))
                .map_err(|_| Error::ArithmeticOverflow)?,
        );
        assert_eq!(count, ReadBytes::from_usize(length));
        let (out, untouched) = bytes.split_at_checked(length).ok_or(Error::DeviceRange)?;
        for (index, &value) in out.iter().enumerate() {
            let position = start
                .checked_add(u64::try_from(index).map_err(|_| Error::ArithmeticOverflow)?)
                .ok_or(Error::ArithmeticOverflow)?;
            let payload_byte = position
                .checked_sub(FIRST)
                .and_then(|index| usize::try_from(index).ok())
                .and_then(|index| payload.get(index))
                .copied()
                .unwrap_or(0);
            assert_eq!(value, payload_byte);
        }
        assert!(untouched.iter().all(|&byte| byte == 0xa5));
        Ok(())
    };
    for (start, requested) in [
        (0, 0),
        (4094, 10),
        (8184, 8),
        (8190, 13),
        (FIRST, 16),
        (12_300, 13),
        (12_285, 31),
        (20_451, 11),
        (EOF, 8),
    ] {
        read(&mut fixture, start, requested, EOF)?;
    }
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.extend_file(file, FileSize::from_bytes(EXTENDED))
    })?;
    fixture.remount()?;
    verify_extent(&fixture.disk)?;
    for (start, requested) in [
        (8194, 10_000),
        (20_472, 8),
        (20_454, 40),
        (20_480, 7),
        (20_481, 65_536),
        (20_481, 65_537),
        (98_304, 65_537),
        (114_690, 17),
        (20_480, 7),
        (EXTENDED, 8),
    ] {
        read(&mut fixture, start, requested, EXTENDED)?;
    }
    Ok(())
}

#[test]
fn empty_extent_root_stays_sparse_through_remount_and_eof() -> Result<()> {
    const EOF: u64 = 12_325;
    let mut fixture = Fixture::new()?;
    let file = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let file = pass.create_file(root, &Ext4Name::new(b"sparse-root")?, metadata)?;
        pass.extend_file(file, FileSize::from_bytes(EOF))?;
        Ok(file.id())
    })?;
    fixture.remount()?;
    let node = NodeId::File(file);
    let inode = fixture_inode_offset(&fixture.disk, node)?;
    let field = |disk: &Disk, offset| {
        fixture_u32(
            &disk.filesystem,
            inode.checked_add(offset).ok_or(Error::ArithmeticOverflow)?,
        )
    };
    assert_eq!(field(&fixture.disk, 32)? & 0x8_0000, 0x8_0000);
    assert_eq!(field(&fixture.disk, 40)?, 0xf30a);
    assert_eq!(field(&fixture.disk, 44)?, 4);
    let metadata = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(metadata.size(), FileSize::from_bytes(EOF));
    assert_eq!(metadata.allocation_size().bytes(), 0);
    let effects = fixture.disk.storage_effects;

    for (start, length, expected) in [
        (4093, 10, 10),
        (8191, 4098, 4098),
        (12_321, 11, 4),
        (EOF, 8, 0),
        (16_384, 8, 0),
    ] {
        let mut bytes = vec![0xa5; length];
        let count =
            fixture.read(|pass| pass.read_file(file, FileOffset::from_bytes(start), &mut bytes))?;
        assert_eq!(count, ReadBytes::from_usize(expected));
        let (visible, untouched) = bytes.split_at_checked(expected).ok_or(Error::DeviceRange)?;
        assert!(visible.iter().all(|&byte| byte == 0));
        assert!(untouched.iter().all(|&byte| byte == 0xa5));
    }

    for (start, end) in [
        (0, Some(16_384)),
        (4096, Some(16_384)),
        (12_288, Some(16_384)),
        (16_384, None),
    ] {
        let offset = FileOffset::from_bytes(start);
        let span = fixture.read(|pass| pass.node_data_allocation(node, offset))?;
        match (end, span) {
            (Some(end), Some(span)) => {
                assert_eq!(span.start(), offset);
                assert_eq!(span.end(), FileOffset::from_bytes(end));
                assert_eq!(span.physical(), None);
            }
            (None, None) => {}
            _ => return Err(Error::InvalidExtentTree),
        }
    }
    assert_eq!(fixture.disk.storage_effects, effects);

    // Allocating a real extent in the same inode switches back to the normal cursor.
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::from_bytes(4096), b"mapped")
    })?;
    fixture.remount()?;
    assert_eq!(field(&fixture.disk, 40)? >> 16, 1);
    assert_eq!(field(&fixture.disk, 44)? >> 16, 0);
    assert_eq!(field(&fixture.disk, 52)?, 1);
    let mut visible = [0xa5; 10];
    let count =
        fixture.read(|pass| pass.read_file(file, FileOffset::from_bytes(4094), &mut visible))?;
    assert_eq!(count, ReadBytes::from_usize(visible.len()));
    assert_eq!(&visible, b"\0\0mapped\0\0");
    let hole = fixture
        .read(|pass| pass.node_data_allocation(node, FileOffset::ZERO))?
        .ok_or(Error::InvalidExtentTree)?;
    assert_eq!(hole.end(), FileOffset::from_bytes(4096));
    assert_eq!(hole.physical(), None);
    Ok(())
}

#[test]
fn physical_initialization_observation_is_scoped_to_its_issuing_mount() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.truncate_file(file, FileSize::from_bytes(0))
    })?;
    let storage = fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.initialize_contiguous_file_tail(file, FileSize::from_bytes(4096), None)
    })?;
    let inode = fixture_inode_offset(&fixture.disk, NodeId::File(file))?;
    let generation = fixture_u32(&fixture.disk.filesystem, inode + 100)?;
    let physical = fixture_u32(&fixture.disk.filesystem, inode + 60)?;
    fixture.remount()?;
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, inode + 100)?,
        generation
    );
    assert_eq!(fixture_u32(&fixture.disk.filesystem, inode + 60)?, physical);
    let effects = fixture.disk.storage_effects;
    assert_eq!(
        fixture.mutate(|pass| pass.retained_contiguous_file_storage(file, storage)),
        Err(Error::InvalidWriteRange)
    );
    assert_eq!(fixture.disk.storage_effects, effects);
    Ok(())
}

#[test]
fn initialized_allocation_retains_padding_across_logical_eof_and_extension() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.truncate_file(file, FileSize::from_bytes(0))
    })?;
    let capacity = FileSize::from_bytes(69_632);
    let mut storage = fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.initialize_contiguous_file_tail(file, capacity, None)
    })?;
    assert_eq!(storage.initialized_length().bytes(), 65_536);
    assert_eq!(storage.logical_size().bytes(), 0);
    storage = fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.initialize_contiguous_file_tail(file, capacity, Some(storage))
    })?;
    assert_eq!(storage.initialized_length(), capacity);
    assert_eq!(storage.logical_size().bytes(), 0);
    let inode = fixture_inode_offset(&fixture.disk, NodeId::File(file))?;
    let blocks = fixture_u32(&fixture.disk.filesystem, inode + 28)?;
    assert_ne!(
        fixture_u32(&fixture.disk.filesystem, inode + 56)? & 0x8000,
        0
    );
    let padding = usize::try_from(
        storage
            .physical()
            .get()
            .checked_add(65_536)
            .ok_or(Error::ArithmeticOverflow)?,
    )
    .map_err(|_| Error::ArithmeticOverflow)?;
    let end = padding.checked_add(4096).ok_or(Error::ArithmeticOverflow)?;
    fixture
        .disk
        .filesystem
        .get_mut(padding..end)
        .ok_or(Error::DeviceRange)?
        .fill(0x5a);
    let selected = fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.set_contiguous_file_eof(file, FileSize::from_bytes(65_536), storage)
    })?;
    assert_eq!(selected.initialized_length(), capacity);
    assert_eq!(selected.logical_size().bytes(), 65_536);
    assert_eq!(fixture_u32(&fixture.disk.filesystem, inode + 4)?, 65_536);
    assert_eq!(fixture_u32(&fixture.disk.filesystem, inode + 28)?, blocks);
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, inode + 56)? & 0x8000,
        0
    );
    assert_ne!(
        fixture_u32(&fixture.disk.filesystem, inode + 68)? & 0x8000,
        0
    );
    assert_eq!(
        fixture.read(|pass| pass.contiguous_file_storage(file)),
        Err(Error::UnsupportedInodeMutation)
    );
    let effects = fixture.disk.storage_effects;
    assert_eq!(
        fixture.mutate(|pass| {
            let file = pass.file(file)?;
            pass.set_contiguous_file_eof(file, FileSize::from_bytes(73_728), selected)
        }),
        Err(Error::InvalidWriteRange)
    );
    assert_eq!(fixture.disk.storage_effects, effects);
    let extended = fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.initialize_contiguous_file_tail(file, FileSize::from_bytes(73_728), Some(selected))
    })?;
    assert_eq!(extended.initialized_length().bytes(), 73_728);
    assert_eq!(extended.logical_size().bytes(), 65_536);
    assert_eq!(extended.physical(), storage.physical());
    assert!(
        fixture
            .disk
            .filesystem
            .get(padding..end)
            .ok_or(Error::DeviceRange)?
            .iter()
            .all(|byte| *byte == 0x5a)
    );
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.truncate_file(file, FileSize::from_bytes(0))
    })?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, inode + 28)?, 0);
    Ok(())
}

#[test]
fn contiguous_initialization_bounds_progress_and_preserves_physical_prefix() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    // This leaves a small earlier free hole beside the independently allocated second file.
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.truncate_file(file, FileSize::from_bytes(0))
    })?;
    let target = FileSize::from_bytes(135_168);
    let mut origin = None;
    let mut previous = None;
    for expected in [65_536, 131_072, 135_168] {
        let storage = fixture.mutate(|pass| {
            let file = pass.file(file)?;
            pass.initialize_contiguous_file_tail(file, target, previous)
        })?;
        assert_eq!(storage.initialized_length().bytes(), expected);
        assert_eq!(storage.logical_size().bytes(), 0);
        assert_eq!(
            *origin.get_or_insert(storage.physical()),
            storage.physical()
        );
        let inode = fixture_inode_offset(&fixture.disk, NodeId::File(file))?;
        assert_eq!(
            u64::from(fixture_u32(&fixture.disk.filesystem, inode + 4)?),
            0
        );
        let physical = u64::from(fixture_u32(&fixture.disk.filesystem, inode + 60)?);
        assert_eq!(physical.checked_mul(4096), Some(storage.physical().get()));
        let start =
            usize::try_from(storage.physical().get()).map_err(|_| Error::ArithmeticOverflow)?;
        let end = start
            .checked_add(usize::try_from(expected).map_err(|_| Error::ArithmeticOverflow)?)
            .ok_or(Error::ArithmeticOverflow)?;
        assert!(
            fixture
                .disk
                .filesystem
                .get(start..end)
                .ok_or(Error::DeviceRange)?
                .iter()
                .all(|byte| *byte == 0)
        );
        assert_eq!(
            fixture.read(|pass| pass.contiguous_file_storage(file)),
            Err(Error::UnsupportedInodeMutation)
        );
        previous = Some(storage);
    }
    let origin = origin.ok_or(Error::DeviceRange)?;
    let start = usize::try_from(origin.get()).map_err(|_| Error::ArithmeticOverflow)?;
    fixture
        .disk
        .filesystem
        .get_mut(start..start.checked_add(4096).ok_or(Error::ArithmeticOverflow)?)
        .ok_or(Error::DeviceRange)?
        .fill(0x5a);
    let extended = fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.initialize_contiguous_file_tail(file, FileSize::from_bytes(139_264), previous)
    })?;
    assert_eq!(extended.physical(), origin);
    assert_eq!(extended.initialized_length().bytes(), 139_264);
    assert_eq!(extended.logical_size().bytes(), 0);
    assert!(
        fixture
            .disk
            .filesystem
            .get(start..start.checked_add(4096).ok_or(Error::ArithmeticOverflow)?)
            .ok_or(Error::DeviceRange)?
            .iter()
            .all(|byte| *byte == 0x5a)
    );
    let logical_size = FileSize::from_bytes(4096);
    let staged = fixture.mutate(|pass| {
        let file = pass.file(file)?;
        let selected = pass.set_contiguous_file_eof(file, logical_size, extended)?;
        pass.initialize_contiguous_file_tail(file, selected.initialized_length(), Some(selected))
    })?;
    assert_eq!(staged.physical(), origin);
    assert_eq!(staged.initialized_length(), extended.initialized_length());
    assert_eq!(staged.logical_size(), logical_size);
    Ok(())
}

#[test]
fn contiguous_tail_collision_retains_last_durable_prefix_without_effects() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.truncate_file(file, FileSize::from_bytes(0))
    })?;
    let target = FileSize::from_bytes(131_072);
    let prefix = fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.initialize_contiguous_file_tail(file, target, None)
    })?;
    assert_eq!(fixture.epoch.geometry().cluster_size().bytes(), 4096);
    let occupied = ClusterAddress::new(
        prefix
            .physical()
            .get()
            .checked_add(65_536)
            .ok_or(Error::ArithmeticOverflow)?
            / 4096,
    );
    let other = fixture.b;
    fixture.mutate(|pass| {
        let other = pass.file(other)?;
        pass.move_file_clusters(other, FileOffset::ZERO, occupied, ClusterCount::new(1)?)
    })?;
    let effects = fixture.disk.storage_effects;
    let rejected = fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.initialize_contiguous_file_tail(file, target, Some(prefix))
    });
    assert_eq!(rejected, Err(Error::NoSpace));
    assert_eq!(fixture.disk.storage_effects, effects);
    assert_eq!(
        fixture.read(|pass| pass.contiguous_file_storage(file)),
        Err(Error::UnsupportedInodeMutation)
    );
    let mut other_byte = [0];
    fixture.read(|pass| pass.read_file(other, FileOffset::ZERO, &mut other_byte))?;
    assert_eq!(other_byte, [b'b']);
    Ok(())
}

#[test]
fn fresh_contiguous_blocks_are_zeroed_in_order_before_the_flush() -> Result<()> {
    let target = FileSize::from_bytes(69_632);
    for extend in [false, true] {
        let mut fixture = Fixture::new()?;
        let file = fixture.a;
        fixture.mutate(|pass| {
            let file = pass.file(file)?;
            pass.truncate_file(file, FileSize::from_bytes(0))
        })?;
        let previous = if extend {
            Some(fixture.mutate(|pass| {
                let file = pass.file(file)?;
                pass.initialize_contiguous_file_tail(file, target, None)
            })?)
        } else {
            None
        };
        let ticket = fixture.coordinator.admit_mutation()?;
        let (resolved, storage) = fixture.disk.resolve_change(
            &fixture.profile,
            &fixture.epoch,
            &fixture.coordinator,
            ticket,
            &mut PlainCrypto,
            |pass| {
                let file = pass.file(file)?;
                pass.initialize_contiguous_file_tail(file, target, previous)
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
        let mut writes = prepared.start();
        let start = previous.map_or(0, |prefix| prefix.initialized_length().bytes());
        let end = storage.initialized_length().bytes();
        assert_eq!(
            (start, end),
            if extend {
                (65_536, 69_632)
            } else {
                (0, 65_536)
            }
        );
        for relative in (start..end).step_by(4096) {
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
            assert_eq!(
                storage.physical().get().checked_add(relative),
                Some(offset.get())
            );
            assert_eq!(buffer.len(), 4096);
            assert!(buffer.iter().all(|byte| *byte == 0));
            writes = suspended.complete(fixture.disk.complete(request)?)?;
        }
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
        let _payloads = pending.complete(fixture.disk.complete(flush)?)?;
    }
    Ok(())
}

#[test]
fn contiguous_initialization_requires_home_checkpoint() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.truncate_file(file, FileSize::from_bytes(0))
    })?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, prefix) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let file = pass.file(file)?;
            pass.initialize_contiguous_file_tail(file, FileSize::from_bytes(131_072), None)
        },
    )?;
    assert_eq!(prefix.initialized_length().bytes(), 65_536);
    assert_eq!(
        resolved.completion_durability(),
        MutationCompletionDurability::HomeCheckpoint
    );
    Ok(())
}
