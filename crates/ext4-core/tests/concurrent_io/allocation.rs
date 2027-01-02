//! Allocation, initialized ranges and inode reuse across transaction boundaries.

use super::*;

/// The bundled image with 1 KiB blocks, whose external extent leaves hold 84 entries.
fn small_block_disk() -> Disk {
    Disk {
        filesystem: include_bytes!(
            "../../../../tools/xtask/fixtures/journal/external-1k-v2-32.filesystem.img"
        )
        .to_vec(),
        journal: include_bytes!(
            "../../../../tools/xtask/fixtures/journal/external-1k-v2-32.journal.img"
        )
        .to_vec(),
        storage_effects: 0,
        filesystem_writes: Vec::new(),
        fail_next_flush: false,
    }
}

/// Follows a group-zero inode's extent tree on the 1 KiB image without the production parser.
/// Returns its external node blocks from the root downward and the number of leaf entries.
/// # Errors
/// Rejects ranges outside the image and address overflow.
/// # Panics
/// Panics when a node does not start with the ext4 extent magic.
fn small_block_extent_nodes(disk: &Disk, node: NodeId) -> Result<(Vec<Vec<usize>>, usize)> {
    let field = |offset: usize| -> Result<usize> {
        usize::try_from(fixture_u32(&disk.filesystem, offset)?)
            .map_err(|_| Error::ArithmeticOverflow)
    };
    let displaced = |base: usize, count: usize, width: usize| {
        count
            .checked_mul(width)
            .and_then(|bytes| base.checked_add(bytes))
            .ok_or(Error::ArithmeticOverflow)
    };
    let slot = usize::try_from(
        node.inode()
            .as_u32()
            .checked_sub(1)
            .ok_or(Error::InvalidInode)?,
    )
    .map_err(|_| Error::ArithmeticOverflow)?;
    // The first descriptor's `bg_inode_table_lo` is at byte 2056; `i_block` begins at byte 40.
    let mut nodes = vec![displaced(displaced(40, slot, 256)?, field(2056)?, 1024)?];
    let mut levels = Vec::new();
    loop {
        let mut children = Vec::new();
        let mut entries = 0;
        let mut depth = 0;
        for start in nodes {
            let header = field(start)?;
            assert_eq!(header & 0xffff, 0xf30a);
            depth = field(displaced(start, 4, 1)?)? >> 16;
            entries = displaced(entries, header >> 16, 1)?;
            for index in 0..header >> 16 {
                // The header takes 12 bytes, and `ei_leaf_lo` follows the four-byte logical key.
                children.push(field(displaced(displaced(start, 16, 1)?, index, 12)?)?);
            }
        }
        if depth == 0 {
            return Ok((levels, entries));
        }
        nodes = children
            .iter()
            .map(|block| displaced(0, *block, 1024))
            .collect::<Result<_>>()?;
        levels.push(children);
    }
}

#[test]
fn extending_a_deep_extent_tree_rewrites_only_its_last_leaf() -> Result<()> {
    let mut fixture = Fixture::from_disk(small_block_disk())?;
    let file = fixture.a;
    let sparse_block = |index: u64| FileOffset::from_bytes(index * 2048);
    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        (1..350).try_for_each(|index| pass.write_file_range(selected, sparse_block(index), b"x"))
    })?;
    // Five leaves exceed the four root entries, so one index node lies above them.
    let (built, entries) = small_block_extent_nodes(&fixture.disk, NodeId::File(file))?;
    assert_eq!(built.iter().map(Vec::len).collect::<Vec<_>>(), [1, 5]);
    assert_eq!(entries, 350);
    let last = *built
        .last()
        .and_then(|leaves| leaves.last())
        .ok_or(Error::InvalidExtentTree)?;
    for (remount, index) in [(false, 350), (true, 351)] {
        if remount {
            fixture.remount()?;
        }
        fixture.disk.filesystem_writes.clear();
        fixture.mutate(|pass| {
            let selected = pass.file(file)?;
            pass.write_file_range(selected, sparse_block(index), b"y")
        })?;
        let (nodes, entries) = small_block_extent_nodes(&fixture.disk, NodeId::File(file))?;
        assert_eq!(nodes, built);
        assert_eq!(
            entries,
            usize::try_from(index).map_err(|_| Error::ArithmeticOverflow)? + 1
        );
        let rewritten: Vec<_> = nodes
            .into_iter()
            .flatten()
            .filter(|block| {
                let start = block * 1024;
                fixture
                    .disk
                    .filesystem_writes
                    .iter()
                    .any(|write| write.start < start + 1024 && start < write.end)
            })
            .collect();
        assert_eq!(rewritten, [last]);
    }
    fixture.remount()?;
    for (index, expected) in [(1, b'x'), (349, b'x'), (350, b'y'), (351, b'y')] {
        let mut byte = [0];
        fixture.read(|pass| pass.read_file(file, sparse_block(index), &mut byte))?;
        assert_eq!(byte, [expected], "sparse block {index}");
    }
    Ok(())
}

#[test]
fn interleaved_growth_skips_small_holes_and_keeps_each_write_contiguous() -> Result<()> {
    use ext4_core::ZeroRangeAllocation;
    const WRITE: usize = 16 * 1024;
    let mut fixture = Fixture::from_disk(small_block_disk())?;
    let (holes, first) = (fixture.a, fixture.b);
    let second = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let second = pass.create_file(root, &Ext4Name::new(b"interleaved")?, metadata)?;
        pass.write_file_range(second, FileOffset::ZERO, b"c")?;
        let file = pass.file(holes)?;
        pass.write_file_range(file, FileOffset::ZERO, &vec![7; 64 * 1024])?;
        Ok(second.id())
    })?;
    fixture.mutate(|pass| {
        let file = pass.file(holes)?;
        (0..32_u64).try_for_each(|index| {
            pass.zero_file_range(
                file,
                FileOffset::from_bytes(index * 2048),
                FileOffset::from_bytes(index * 2048 + 1024),
                ZeroRangeAllocation::Release,
            )
        })
    })?;
    for round in 0..4_u8 {
        for (file, tag) in [(first, 0x10), (second, 0x20)] {
            let offset = FileOffset::from_bytes(1024 + u64::from(round) * 16 * 1024);
            fixture.mutate(|pass| {
                let file = pass.file(file)?;
                pass.write_file_range(file, offset, &[tag + round; WRITE])
            })?;
        }
    }
    fixture.remount()?;
    for (file, tag) in [(first, 0x10), (second, 0x20)] {
        // The original one-block prefix and at most one extent per write.
        let (_, extents) = small_block_extent_nodes(&fixture.disk, NodeId::File(file))?;
        assert!(extents <= 5, "{extents} extents");
        for round in 0..4_u8 {
            let mut bytes = [0; WRITE];
            let offset = FileOffset::from_bytes(1024 + u64::from(round) * 16 * 1024);
            fixture.read(|pass| pass.read_file(file, offset, &mut bytes))?;
            assert!(bytes.iter().all(|byte| *byte == tag + round));
        }
    }
    Ok(())
}

#[test]
fn checksummed_flex_group_allocation_survives_a_normal_remount() -> Result<()> {
    let mut fixture = Fixture::from_disk(small_block_disk())?;
    let geometry = fixture.epoch.geometry();
    assert_eq!(geometry.block_size().bytes(), 1024);
    assert!(geometry.cluster_count().as_u64() > 8192);
    fixture.remount()?;
    assert_eq!(fixture.epoch.geometry(), geometry);
    for (file, expected) in [(fixture.a, *b"a"), (fixture.b, *b"b")] {
        let mut actual = [0];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
            ReadBytes::from_usize(1)
        );
        assert_eq!(actual, expected);
    }
    Ok(())
}

#[test]
fn ordinary_first_block_reads_preserve_clipping_and_pending_output() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let data = (0_u8..=u8::MAX).cycle().take(4096).collect::<Vec<_>>();
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::ZERO, &data)
    })?;
    fixture.remount()?;

    // Independently confirm one initialized logical-zero extent in the authenticated inode root.
    let inode = fixture_inode_offset(&fixture.disk, NodeId::File(file))?;
    let disk = &fixture.disk.filesystem;
    assert_eq!(fixture_u32(disk, inode + 40)?, 0x0001_f30a);
    assert_eq!(fixture_u32(disk, inode + 44)? >> 16, 0);
    assert_eq!(fixture_u32(disk, inode + 52)?, 0);
    assert_eq!(fixture_u32(disk, inode + 56)? & 0xffff, 1);

    for (offset, length, expected) in [
        (0_usize, 4096, 4096),
        (17, 73, 73),
        (4093, 8, 3),
        (4096, 4, 0),
        (4097, 1, 0),
        (0, 0, 0),
    ] {
        let mut output = vec![0xa5; length];
        let start = FileOffset::from_bytes(u64::try_from(offset).map_err(|_| Error::DeviceRange)?);
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, start, &mut output))?,
            ReadBytes::from_usize(expected)
        );
        let (prefix, suffix) = output
            .split_at_checked(expected)
            .ok_or(Error::DeviceRange)?;
        if expected != 0 {
            let end = offset
                .checked_add(expected)
                .ok_or(Error::ArithmeticOverflow)?;
            assert_eq!(prefix, data.get(offset..end).ok_or(Error::DeviceRange)?);
        }
        assert!(suffix.iter().all(|byte| *byte == 0xa5));
    }

    let mut byte = [0xa5];
    let (pending, request) = fixture.suspend_payload(file, &mut byte)?;
    assert_eq!(byte, [0xa5]);
    let completion = fixture.disk.complete(request)?;
    match pending.run(
        StorageEvent::StorageCompleted(completion),
        fixture
            .coordinator
            .read_context(fixture.cache.access(&fixture.epoch))?,
        &mut PlainCrypto,
        |pass| pass.read_file(file, FileOffset::ZERO, &mut byte),
    ) {
        ReadTransition::Complete(result) => assert_eq!(result?, ReadBytes::from_usize(1)),
        ReadTransition::SubmitLower { .. } => return Err(Error::DeviceIo),
    }
    assert_eq!(byte, [0]);
    Ok(())
}

#[test]
fn fragmented_truncation_keeps_early_blocks_and_releases_the_clipped_and_later_extents()
-> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.write_file_range(selected, FileOffset::from_bytes(8192), &[b'M'; 8192])?;
        pass.write_file_range(selected, FileOffset::from_bytes(20480), b"later")
    })?;
    fixture.remount()?;
    let node = NodeId::File(file);
    let before = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(before.allocation_size().bytes(), 16384);
    let inode = fixture_inode_offset(&fixture.disk, node)?;
    check_fragmented_inode_root(&fixture.disk, inode, &[(0, 1), (2, 2), (5, 1)])?;
    // An unaligned window crosses a filesystem block boundary inside one of three rows.
    check_fragmented_read_window(&mut fixture, file, 12_286, 20, 20_485, 16_384)?;

    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.truncate_file(selected, FileSize::from_bytes(8209))
    })?;
    fixture.remount()?;
    let after = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(after.size().bytes(), 8209);
    assert_eq!(after.allocation_size().bytes(), 8192);
    check_fragmented_inode_root(&fixture.disk, inode, &[(0, 1), (2, 1)])?;
    for (start, request) in [
        (0, 1),
        (4095, 2),
        (8191, 18),
        (8194, 9),
        (8198, 32),
        (8209, 8),
    ] {
        check_fragmented_read_window(&mut fixture, file, start, request, 8209, 8209)?;
    }

    // Growing the sparse tail preserves both initialized rows. The oversize request is
    // really over the routing cap even after EOF clipping; the other long request is a hole.
    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.extend_file(selected, FileSize::from_bytes(90_000))
    })?;
    fixture.remount()?;
    check_fragmented_inode_root(&fixture.disk, inode, &[(0, 1), (2, 1)])?;
    for (start, request) in [(0, 65_537), (12_288, 65_536), (89_997, 17)] {
        check_fragmented_read_window(&mut fixture, file, start, request, 90_000, 8209)?;
    }
    Ok(())
}

/// Exercises complete root gaps, checked fallbacks and preservation of caller bytes beyond EOF.
#[test]
fn multi_root_sparse_windows_preserve_exact_zeroes_and_old_fallbacks() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let sparse = fixture.a;
    let unwritten = fixture.b;
    fixture.mutate(|pass| {
        let file = pass.file(sparse)?;
        pass.truncate_file(file, FileSize::from_bytes(0))?;
        for (offset, marker) in [(8192, b'L'), (24576, b'R'), (40960, b'T')] {
            pass.write_file_range(file, FileOffset::from_bytes(offset), &[marker; 4096])?;
        }
        pass.extend_file(file, FileSize::from_bytes(140_003))?;
        let file = pass.file(unwritten)?;
        pass.reserve_file_allocation(file, FileAllocationSize::from_bytes(8192))?;
        pass.extend_file(file, FileSize::from_bytes(12_301))
    })?;
    fixture.remount()?;

    let inode = fixture_inode_offset(&fixture.disk, NodeId::File(sparse))?;
    check_fragmented_inode_root(&fixture.disk, inode, &[(2, 1), (6, 1), (10, 1)])?;
    let inode = fixture_inode_offset(&fixture.disk, NodeId::File(unwritten))?;
    check_fragmented_inode_root(&fixture.disk, inode, &[(0, 1), (1, 0x8001)])?;

    let markers = [
        (8192, 12288, b'L'),
        (24576, 28672, b'R'),
        (40960, 45056, b'T'),
    ];
    for (start, count) in [
        (0, 91),
        (8189, 3),
        (12289, 8195),
        (24570, 6),
        (24574, 6),
        (12286, 6),
        (24579, 37),
        (45056, 64_000),
        (45057, 65_537),
        (140_000, 65_537),
        (140_003, 9),
    ] {
        check_sparse_window_bytes(&mut fixture, sparse, 140_003, start, count, &markers)?;
    }
    for (start, count) in [(0, 9), (4097, 17), (8193, 500), (8189, 6), (12300, 10)] {
        check_sparse_window_bytes(
            &mut fixture,
            unwritten,
            12_301,
            start,
            count,
            &[(0, 1, b'b')],
        )?;
    }
    Ok(())
}

/// Compares the whole caller buffer, including its sentinel-filled suffix, with an exact oracle.
/// # Errors
/// Returns normal fixture I/O or failures converting its read coordinates.
fn check_sparse_window_bytes(
    fixture: &mut Fixture,
    file: FileNodeId,
    eof: u64,
    start: u64,
    count: usize,
    markers: &[(u64, u64, u8)],
) -> Result<()> {
    let returned = count
        .min(usize::try_from(eof.saturating_sub(start)).map_err(|_| Error::ArithmeticOverflow)?);
    let mut expected = vec![0xa5; count];
    for (index, byte) in expected
        .get_mut(..returned)
        .ok_or(Error::DeviceRange)?
        .iter_mut()
        .enumerate()
    {
        let position = start
            .checked_add(u64::try_from(index).map_err(|_| Error::ArithmeticOverflow)?)
            .ok_or(Error::ArithmeticOverflow)?;
        *byte = markers
            .iter()
            .find_map(|&(first, end, marker)| (first..end).contains(&position).then_some(marker))
            .unwrap_or(0);
    }

    let mut actual = vec![0xa5; count];
    let read =
        fixture.read(|pass| pass.read_file(file, FileOffset::from_bytes(start), &mut actual))?;
    assert_eq!(read, ReadBytes::from_usize(returned));
    assert_eq!(actual, expected, "sparse window at {start}");
    Ok(())
}

/// Confirms the row count, depth and exact encoded logical ranges from the on-disk inode.
/// # Errors
/// Returns fixture range or offset errors.
/// # Panics
/// Panics when the inode does not contain the expected ordinary depth-zero extent rows.
fn check_fragmented_inode_root(disk: &Disk, inode: usize, ranges: &[(u32, u32)]) -> Result<()> {
    let field = |offset| {
        fixture_u32(
            &disk.filesystem,
            inode.checked_add(offset).ok_or(Error::ArithmeticOverflow)?,
        )
    };
    let header = field(40)?;
    assert_eq!(header & 0xffff, 0xf30a);
    assert_eq!(usize::try_from(header >> 16).ok(), Some(ranges.len()));
    assert_eq!(field(44)?, 4);
    for (index, &(logical, blocks)) in ranges.iter().enumerate() {
        let offset = index
            .checked_mul(12)
            .and_then(|offset| offset.checked_add(52))
            .ok_or(Error::ArithmeticOverflow)?;
        assert_eq!(field(offset)?, logical);
        let width = field(offset.checked_add(4).ok_or(Error::ArithmeticOverflow)?)?;
        assert_eq!(width & 0xffff, blocks);
    }
    Ok(())
}

/// Checks the exact marker bytes and the untouched tail across ordinary clipped read windows.
/// # Errors
/// Returns read or fixture arithmetic failures.
/// # Panics
/// Panics if the read length, marker bytes, zero ranges or untouched tail differ.
fn check_fragmented_read_window(
    fixture: &mut Fixture,
    file: FileNodeId,
    start: u64,
    request: usize,
    visible: u64,
    retained_end: u64,
) -> Result<()> {
    let mut out = vec![0xa5; request];
    let count =
        fixture.read(|pass| pass.read_file(file, FileOffset::from_bytes(start), &mut out))?;
    let expected = request.min(
        usize::try_from(visible.saturating_sub(start)).map_err(|_| Error::ArithmeticOverflow)?,
    );
    assert_eq!(count, ReadBytes::from_usize(expected));
    let (returned, untouched) = out.split_at_checked(expected).ok_or(Error::DeviceRange)?;
    for (index, &byte) in returned.iter().enumerate() {
        let position = start
            .checked_add(u64::try_from(index).map_err(|_| Error::ArithmeticOverflow)?)
            .ok_or(Error::ArithmeticOverflow)?;
        let value = if position == 0 {
            b'a'
        } else if (8192..retained_end).contains(&position) {
            b'M'
        } else {
            0
        };
        assert_eq!(byte, value);
    }
    assert!(untouched.iter().all(|&byte| byte == 0xa5));
    Ok(())
}

#[test]
fn initialized_overwrites_preserve_charge_and_read_back_after_remount() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let node = NodeId::File(file);
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::ZERO, &[b'A'; 8192])
    })?;
    let before = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(before.size().bytes(), 8192);
    assert_eq!(before.allocation_size().bytes(), 8192);

    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::from_bytes(3), b"abcde")?;
        pass.write_file_range(file, FileOffset::from_bytes(5), b"XY")
    })?;
    fixture.remount()?;
    let after = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(after.size(), before.size());
    assert_eq!(after.allocation_size(), before.allocation_size());
    let mut prefix = [0; 10];
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut prefix))?;
    assert_eq!(&prefix, b"AAAabXYeAA");

    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::from_bytes(4095), b"12")
    })?;
    let after = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(after.size(), before.size());
    assert_eq!(after.allocation_size(), before.allocation_size());
    let mut boundary = [0; 4];
    fixture.read(|pass| pass.read_file(file, FileOffset::from_bytes(4094), &mut boundary))?;
    assert_eq!(&boundary, b"A12A");

    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::from_bytes(8193), b"end")
    })?;
    fixture.remount()?;
    let after = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(after.size().bytes(), 8196);
    assert_eq!(after.allocation_size().bytes(), 12288);
    let mut tail = [0; 5];
    fixture.read(|pass| pass.read_file(file, FileOffset::from_bytes(8191), &mut tail))?;
    assert_eq!(&tail, b"A\0end");
    Ok(())
}

#[test]
fn aligned_ordered_overwrites_keep_the_initialized_run_and_charge() -> Result<()> {
    const WIDTH: usize = 4096;
    const TOTAL: usize = 17 * WIDTH;
    let at = |n| {
        u64::try_from(n)
            .map(FileOffset::from_bytes)
            .map_err(|_| Error::ArithmeticOverflow)
    };
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let node = NodeId::File(file);
    let size = FileSize::from_bytes(at(TOTAL)?.bytes());
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.truncate_file(target, FileSize::from_bytes(0))
    })?;
    let mut storage = fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.initialize_contiguous_file_tail(target, size, None)
    })?;
    if storage.initialized_length() < size {
        storage = fixture.mutate(|pass| {
            let target = pass.file(file)?;
            pass.initialize_contiguous_file_tail(target, size, Some(storage))
        })?;
    }
    assert_eq!(storage.initialized_length(), size);
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        let physical = pass.set_contiguous_file_eof(target, size, storage)?;
        assert_eq!(physical.physical(), storage.physical());
        Ok(())
    })?;
    fixture.remount()?;

    let home = usize::try_from(storage.physical().get()).map_err(|_| Error::DeviceRange)?;
    let end = home.checked_add(TOTAL).ok_or(Error::ArithmeticOverflow)?;
    let inode = fixture_inode_offset(&fixture.disk, node)?;
    let field = |disk: &Disk, offset| {
        let at = inode.checked_add(offset).ok_or(Error::ArithmeticOverflow)?;
        fixture_u32(&disk.filesystem, at)
    };
    let verify_root = |disk: &Disk| -> Result<()> {
        assert_eq!(field(disk, 32)? & 0x0010_4800, 0); // plain, not verity or journal data
        assert_eq!(field(disk, 40)?, 0x0001_f30a);
        assert_eq!(field(disk, 44)? >> 16, 0);
        assert_eq!(field(disk, 52)?, 0);
        assert_eq!(field(disk, 56)? & 0xffff, 17);
        let first = (u64::from(field(disk, 56)? >> 16) << 32) | u64::from(field(disk, 60)?);
        assert_eq!(
            first.checked_mul(u64::try_from(WIDTH).map_err(|_| Error::ArithmeticOverflow)?),
            Some(storage.physical().get())
        );
        Ok(())
    };
    verify_root(&fixture.disk)?;
    let metadata = fixture.read(|pass| pass.load_node_metadata(node))?;
    let charged = field(&fixture.disk, 28)?;
    let free = fixture.epoch.geometry().free_cluster_count();
    assert_eq!(metadata.size(), size);
    assert_eq!(metadata.allocation_size().bytes(), size.bytes());

    let mut expected = vec![0; TOTAL];
    for (start, len, marker) in [
        (WIDTH, 2 * WIDTH, b'A'),
        (WIDTH, 16 * WIDTH, b'a'),
        (0, TOTAL, b'0'),
        (WIDTH - 1, 2, b'Z'),
    ] {
        let mut payload = vec![0; len];
        let (blocks, remainder) = payload.as_chunks_mut::<WIDTH>();
        for (index, block) in blocks.iter_mut().enumerate() {
            let index = u8::try_from(index).map_err(|_| Error::ArithmeticOverflow)?;
            block.fill(marker.checked_add(index).ok_or(Error::ArithmeticOverflow)?);
        }
        let index = u8::try_from(blocks.len()).map_err(|_| Error::ArithmeticOverflow)?;
        remainder.fill(marker.checked_add(index).ok_or(Error::ArithmeticOverflow)?);
        let finish = start.checked_add(len).ok_or(Error::ArithmeticOverflow)?;
        let expected_range = expected.get_mut(start..finish).ok_or(Error::DeviceRange)?;
        for (byte, source) in expected_range.iter_mut().zip(&payload) {
            *byte = *source;
        }
        fixture.mutate(|pass| {
            let target = pass.file(file)?;
            pass.write_file_range(target, at(start)?, &payload)
        })?;
        fixture.remount()?;

        verify_root(&fixture.disk)?;
        assert_eq!(field(&fixture.disk, 28)?, charged);
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
        let after = fixture.read(|pass| pass.load_node_metadata(node))?;
        assert_eq!(after.size(), metadata.size());
        assert_eq!(after.allocation_size(), metadata.allocation_size());
        assert_eq!(
            fixture.disk.filesystem.get(home..end),
            Some(expected.as_slice())
        );
        let mut visible = vec![0xa5; TOTAL + 8];
        let read = fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut visible))?;
        assert_eq!(read, ReadBytes::from_usize(TOTAL));
        assert_eq!(visible.get(..TOTAL), Some(expected.as_slice()));
        assert_eq!(visible.get(TOTAL..), Some([0xa5; 8].as_slice()));
    }
    Ok(())
}

#[test]
fn mixed_overwrite_fills_a_hole_or_unwritten_extent_without_extending() -> Result<()> {
    const WIDTH: usize = 4096;
    let at = |bytes| {
        u64::try_from(bytes)
            .map(FileOffset::from_bytes)
            .map_err(|_| Error::ArithmeticOverflow)
    };
    let gap = at(2 * WIDTH)?;
    let start = WIDTH - 1;
    let payload = vec![b'W'; 2 * WIDTH + 2];
    let end = start + payload.len();
    let eof = 11 * WIDTH + b"right".len();

    for reserved in [false, true] {
        let mut fixture = Fixture::new()?;
        let file = fixture.a;
        let node = NodeId::File(file);
        fixture.mutate(|pass| {
            let target = pass.file(file)?;
            if reserved {
                pass.reserve_file_allocation(
                    target,
                    FileAllocationSize::from_bytes(at(12 * WIDTH)?.bytes()),
                )?;
            }
            pass.write_file_range(target, FileOffset::ZERO, &[b'L'; 2 * WIDTH])?;
            for block in [3, 5, 7, 9, 11] {
                pass.write_file_range(target, at(block * WIDTH)?, b"right")?;
            }
            Ok(())
        })?;
        fixture.remount()?;
        let depth = fixture_inode_offset(&fixture.disk, node)?
            .checked_add(46)
            .ok_or(Error::ArithmeticOverflow)?;
        assert_eq!(fixture_u32(&fixture.disk.filesystem, depth)? & 0xffff, 1);

        let mapping = |fixture: &mut Fixture| {
            fixture
                .read(|pass| pass.node_data_allocation(node, gap))?
                .ok_or(Error::InvalidExtentTree)
        };
        let before = fixture.read(|pass| pass.load_node_metadata(node))?;
        let before_gap = mapping(&mut fixture)?;
        assert_eq!(before.size().bytes(), at(eof)?.bytes());
        assert_eq!(before_gap.physical().is_some(), reserved);

        let mut expected = vec![0xff; eof];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut expected))?,
            ReadBytes::from_usize(eof)
        );
        assert_eq!(
            expected.get(2 * WIDTH - 2..2 * WIDTH + 2),
            Some(b"LL\0\0".as_slice())
        );
        expected
            .get_mut(start..end)
            .ok_or(Error::DeviceRange)?
            .fill(b'W');
        fixture.mutate(|pass| {
            let target = pass.file(file)?;
            pass.write_file_range(target, at(start)?, &payload)
        })?;
        fixture.remount()?;

        let after = fixture.read(|pass| pass.load_node_metadata(node))?;
        let after_gap = mapping(&mut fixture)?;
        assert_eq!(after.size(), before.size());
        assert_eq!(
            after.allocation_size().bytes(),
            before.allocation_size().bytes() + if reserved { 0 } else { at(WIDTH)?.bytes() }
        );
        assert!(after_gap.physical().is_some());
        if reserved {
            assert_eq!(after_gap.physical(), before_gap.physical());
        }
        let mut actual = vec![0xff; eof];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
            ReadBytes::from_usize(eof)
        );
        assert_eq!(actual, expected);
    }
    Ok(())
}

#[test]
fn repeated_sparse_writes_publish_the_latest_external_extent_tree() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let free_before = fixture.epoch.geometry().free_cluster_count();
    let width = u64::from(fixture.epoch.geometry().block_size().bytes());
    let stride = width.checked_mul(2).ok_or(Error::ArithmeticOverflow)?;
    let markers = b"123456789";
    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        for (index, marker) in (1_u64..).zip(markers.iter().copied()) {
            let offset = index.checked_mul(stride).ok_or(Error::ArithmeticOverflow)?;
            pass.write_file_range(selected, FileOffset::from_bytes(offset), &[marker])?;
        }
        Ok(())
    })?;
    let inode = fixture_inode_offset(&fixture.disk, NodeId::File(file))?;
    // i_block begins at byte 40; eh_depth is the 16-bit field at byte 6 of its header.
    let depth = inode.checked_add(46).ok_or(Error::ArithmeticOverflow)?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, depth)? & 0xffff, 1);
    for remount in [false, true] {
        if remount {
            fixture.remount()?;
        }
        // One original data block, nine sparse writes and their external extent leaf.
        let metadata = fixture.read(|pass| pass.load_node_metadata(NodeId::File(file)))?;
        assert_eq!(
            metadata.allocation_size().bytes(),
            width.checked_mul(11).ok_or(Error::ArithmeticOverflow)?
        );
        for (index, marker) in (1_u64..).zip(markers.iter().copied()) {
            let offset = index
                .checked_mul(stride)
                .and_then(|offset| offset.checked_sub(1))
                .ok_or(Error::ArithmeticOverflow)?;
            let mut bytes = [0xff; 2];
            let read = fixture
                .read(|pass| pass.read_file(file, FileOffset::from_bytes(offset), &mut bytes))?;
            assert_eq!(read, ReadBytes::from_usize(2));
            assert_eq!(bytes, [0, marker]);
        }
    }

    // Returning to the original one-block file must release the external leaf too.
    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.truncate_file(selected, FileSize::from_bytes(1))
    })?;
    fixture.remount()?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, depth)? & 0xffff, 0);
    assert_eq!(fixture.epoch.geometry().free_cluster_count(), free_before);
    let metadata = fixture.read(|pass| pass.load_node_metadata(NodeId::File(file)))?;
    assert_eq!(metadata.size().bytes(), 1);
    assert_eq!(metadata.allocation_size().bytes(), width);
    Ok(())
}

#[test]
fn inode_size_limits_survive_commit_and_guard_mount_admission() -> Result<()> {
    for (huge_file, maximum) in [(false, 2_199_023_251_456_u64), (true, 17_592_186_040_320)] {
        let mut disk = Disk::fixture();
        let flags = fixture_u32(&disk.filesystem, 1124)?;
        let flags = if huge_file { flags | 8 } else { flags & !8 };
        for (target, byte) in disk
            .filesystem
            .iter_mut()
            .skip(1124)
            .zip(flags.to_le_bytes())
        {
            *target = byte;
        }
        let checksum = fixture_crc32c(
            u32::MAX,
            disk.filesystem.get(1024..2044).ok_or(Error::DeviceRange)?,
        );
        for (target, byte) in disk
            .filesystem
            .iter_mut()
            .skip(2044)
            .zip(checksum.to_le_bytes())
        {
            *target = byte;
        }
        let mut fixture = Fixture::from_disk(disk)?;
        let id = fixture.a;
        let last = FileOffset::from_bytes(maximum - 1);
        fixture.mutate(|pass| {
            let file = pass.file(id)?;
            pass.extend_file(file, FileSize::from_bytes(maximum))?;
            pass.write_file_range(file, last, b"x")
        })?;
        fixture.remount()?;
        let node = NodeId::File(id);
        let metadata = fixture.read(|pass| pass.load_node_metadata(node))?;
        assert_eq!(metadata.size().bytes(), maximum);
        let offset = fixture_inode_offset(&fixture.disk, node)?;
        assert_eq!(
            u64::from(fixture_u32(&fixture.disk.filesystem, offset + 4)?)
                | (u64::from(fixture_u32(&fixture.disk.filesystem, offset + 108)?) << 32),
            maximum
        );
        let mut byte = [0];
        assert_eq!(
            fixture.read(|pass| pass.read_file(id, last, &mut byte))?,
            ReadBytes::from_usize(1)
        );
        assert_eq!(byte, *b"x");
        let outside = maximum + 1;
        let effects = fixture.disk.storage_effects;
        assert_eq!(
            fixture.mutate(|pass| {
                let file = pass.file(id)?;
                pass.extend_file(file, FileSize::from_bytes(outside))
            }),
            Err(Error::InvalidWriteRange)
        );
        assert_eq!(
            fixture.mutate(|pass| {
                let file = pass.file(id)?;
                pass.write_file_range(file, FileOffset::from_bytes(maximum), b"x")
            }),
            Err(Error::InvalidWriteRange)
        );
        assert_eq!(
            fixture.mutate(|pass| {
                let file = pass.file(id)?;
                pass.reserve_file_allocation(file, FileAllocationSize::from_bytes(outside))
            }),
            Err(Error::InvalidWriteRange)
        );
        assert_eq!(
            fixture.mutate(|pass| {
                let file = pass.file(id)?;
                pass.set_file_allocation(file, FileAllocationSize::from_bytes(outside))
            }),
            Err(Error::InvalidWriteRange)
        );
        assert_eq!(fixture.disk.storage_effects, effects);

        for (position, value) in [
            (
                offset + 4,
                u32::try_from(outside & u64::from(u32::MAX))
                    .map_err(|_| Error::ArithmeticOverflow)?,
            ),
            (
                offset + 108,
                u32::try_from(outside >> 32).map_err(|_| Error::ArithmeticOverflow)?,
            ),
        ] {
            for (target, byte) in fixture
                .disk
                .filesystem
                .iter_mut()
                .skip(position)
                .zip(value.to_le_bytes())
            {
                *target = byte;
            }
        }
        let inode_flags = fixture_u32(&fixture.disk.filesystem, offset + 32)?;
        fixture.disk.encode_inode(node, inode_flags, None)?;
        fixture.disk.storage_effects = 0;
        assert_eq!(
            fixture.disk.mount(MountAccess::ReadWrite).err(),
            Some(Error::InvalidInode)
        );
        assert_eq!(fixture.disk.storage_effects, 0);
        let (profile, epoch, coordinator, _) = fixture
            .disk
            .mount(MountAccess::ReadOnly {
                recovery: ReadOnlyRecovery::NoLoad,
            })?
            .into_parts();
        fixture.profile = profile;
        fixture.epoch = epoch;
        fixture.coordinator = coordinator;
        fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
        assert_eq!(
            fixture.read(|pass| pass.load_node_metadata(node)).err(),
            Some(Error::InvalidInode)
        );
        assert_eq!(fixture.disk.storage_effects, 0);
    }
    Ok(())
}

#[test]
fn user_quota_growth_and_limit_update_reopen_the_same_ledger() -> Result<()> {
    for prior_eof in [2 * 1024, 8 * 1024] {
        check_user_quota_growth(prior_eof)?;
    }
    Ok(())
}

const INFO_TAIL: u32 = u32::from_le_bytes(*b"info");

/// Mounts a user quota ledger with no charged subjects.
/// # Errors
/// Returns image initialization, ledger allocation or remount failures.
pub(super) fn user_quota_fixture(prior_eof: u32) -> Result<Fixture> {
    // An empty vfsv1 user ledger has only the info page and the radix root.
    let mut fixture = Fixture::new()?;
    let ledger = fixture.a;
    let mut bytes = vec![0; 2048];
    for (offset, value) in [(0, 0xd9c0_1f11_u32), (4, 1), (20, 2), (1020, INFO_TAIL)] {
        for (target, byte) in bytes.iter_mut().skip(offset).zip(value.to_le_bytes()) {
            *target = byte;
        }
    }
    fixture.mutate(|pass| {
        let file = pass.file(ledger)?;
        pass.write_file_range(file, FileOffset::ZERO, &bytes)?;
        if prior_eof > 2 * 1024 {
            pass.extend_file(file, FileSize::from_bytes(u64::from(prior_eof)))?;
        }
        Ok(())
    })?;
    let node = NodeId::File(ledger);
    // Declare the allocated stream in s_usr_quota_inum and reseal the superblock.
    for (target, byte) in fixture
        .disk
        .filesystem
        .iter_mut()
        .skip(1024 + 0x240)
        .zip(node.inode().as_u32().to_le_bytes())
    {
        *target = byte;
    }
    fixture.disk.enable_ro_compatible_feature(0x0100)?;
    fixture.remount()?;
    Ok(fixture)
}

/// Checks quota growth both beyond the prior EOF and within an already extended file.
/// # Errors
/// Returns quota fixture, page growth, commit, or checkpoint failures.
fn check_user_quota_growth(prior_eof: u32) -> Result<()> {
    use core::num::NonZeroU64;
    use ext4_core::{QuotaBlocks, QuotaEdit, QuotaSpaceLimits, QuotaSubject};

    let mut fixture = user_quota_fixture(prior_eof)?;
    let inode = fixture_inode_offset(&fixture.disk, NodeId::File(fixture.a))?;
    let size = inode.checked_add(4).ok_or(Error::ArithmeticOverflow)?;
    // The fixture starts with a depth-zero extent at logical block zero; its
    // 4 KiB physical block contains the INFO page throughout growth.
    let initial_extent = inode.checked_add(60).ok_or(Error::ArithmeticOverflow)?;
    let info_page = usize::try_from(fixture_u32(&fixture.disk.filesystem, initial_extent)?)
        .map_err(|_| Error::ArithmeticOverflow)?
        .checked_mul(4096)
        .ok_or(Error::ArithmeticOverflow)?;
    let subject = QuotaSubject::User(Ext4Uid::from_u32(2000));
    assert_eq!(fixture.read(|pass| pass.quota_record(subject))?, None);
    let free = fixture.epoch.geometry().free_cluster_count().as_u64();
    let check_info = |disk: &Disk, available| -> Result<()> {
        let field = |offset| {
            let absolute = info_page
                .checked_add(offset)
                .ok_or(Error::ArithmeticOverflow)?;
            fixture_u32(&disk.filesystem, absolute)
        };
        assert_eq!(field(20)?, 6);
        assert_eq!(field(28)?, available);
        assert_eq!(field(1020)?, INFO_TAIL);
        Ok(())
    };
    for limit in [32, 64] {
        let hard = NonZeroU64::new(limit).map(QuotaBlocks::from_nonzero_kib);
        fixture.mutate(|pass| {
            pass.edit_quota(
                subject,
                QuotaEdit::Space(QuotaSpaceLimits { soft: None, hard }),
            )
        })?;
        fixture.remount()?;
        let record = fixture
            .read(|pass| pass.quota_record(subject))?
            .ok_or(Error::InvalidQuota)?;
        assert_eq!(record.space_hard_limit, hard);
        assert_eq!(record.space_used.as_u64(), 0);
        assert_eq!(record.inodes_used.as_u64(), 0);
        // The new pages cross a 4 KiB boundary, but must not shorten a larger EOF.
        // Updating the same record needs no new block.
        assert_eq!(
            fixture_u32(&fixture.disk.filesystem, size)?,
            prior_eof.max(6 * 1024)
        );
        assert_eq!(
            fixture
                .epoch
                .geometry()
                .free_cluster_count()
                .as_u64()
                .checked_add(1),
            Some(free)
        );
        check_info(&fixture.disk, 5)?;
    }

    // Thirteen distinct inode charges fill the same staged data page before the limits
    // are applied. The final record also receives a real payload block charge.
    let hard = NonZeroU64::new(96).map(QuotaBlocks::from_nonzero_kib);
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        for uid in 2001..=2013 {
            let name = Ext4Name::new(format!("quota-{uid}").as_bytes())?;
            let owner = Ext4Owner::new(Ext4Uid::from_u32(uid), Ext4Gid::from_u32(1000));
            let metadata = NewFileMetadata::new(owner, Ext4Permissions::new(0o644)?);
            let file = pass.create_file(root, &name, metadata)?;
            if matches!(uid, 2001 | 2002 | 2013) {
                pass.write_file_range(file, FileOffset::ZERO, &[b'q'; 4096])?;
            }
        }
        for uid in 2001..=2013 {
            pass.edit_quota(
                QuotaSubject::User(Ext4Uid::from_u32(uid)),
                QuotaEdit::Space(QuotaSpaceLimits { soft: None, hard }),
            )?;
        }
        Ok(())
    })?;
    fixture.remount()?;
    for uid in 2000..=2013 {
        let subject = QuotaSubject::User(Ext4Uid::from_u32(uid));
        let record = fixture
            .read(|pass| pass.quota_record(subject))?
            .ok_or(Error::InvalidQuota)?;
        let limit = if uid == 2000 {
            NonZeroU64::new(64).map(QuotaBlocks::from_nonzero_kib)
        } else {
            hard
        };
        let space = if matches!(uid, 2001 | 2002 | 2013) {
            4096
        } else {
            0
        };
        let inodes = u64::from(uid != 2000);
        assert_eq!(record.space_hard_limit, limit);
        assert_eq!(record.space_used.as_u64(), space);
        assert_eq!(record.inodes_used.as_u64(), inodes);
    }
    let missing = QuotaSubject::User(Ext4Uid::from_u32(2014));
    assert_eq!(fixture.read(|pass| pass.quota_record(missing))?, None);
    // The three file blocks are charged; filling the existing quota page costs no block.
    let free_after_charges = free.checked_sub(3).ok_or(Error::ArithmeticOverflow)?;
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, size)?,
        prior_eof.max(6 * 1024)
    );
    assert_eq!(
        fixture
            .epoch
            .geometry()
            .free_cluster_count()
            .as_u64()
            .checked_add(1),
        Some(free_after_charges)
    );
    check_info(&fixture.disk, 0)?;
    let ledger = quota_fixture_bytes(&fixture.disk, inode, 2, 6)?;
    check_filled_user_quota_page(&ledger)?;
    check_quota_administration(&mut fixture)?;
    check_branched_user_quota_growth(&mut fixture, inode, size, free_after_charges)
}

/// Changes complete limits and grace periods without a charge, then enumerates the domain.
/// # Errors
/// Propagates mutation, remount and enumeration failures.
/// # Panics
/// Panics when a committed policy, grace period or the subject order differs.
fn check_quota_administration(fixture: &mut Fixture) -> Result<()> {
    use core::num::NonZeroU64;
    use ext4_core::{
        QuotaEdit, QuotaGrace, QuotaInodeLimits, QuotaInodes, QuotaKind, QuotaSubject,
    };

    let subject = QuotaSubject::User(Ext4Uid::from_u32(2013));
    let before = fixture
        .read(|pass| pass.quota_record(subject))?
        .ok_or(Error::InvalidQuota)?;
    let space = ext4_core::QuotaSpaceLimits {
        soft: before.space_soft_limit,
        hard: before.space_hard_limit,
    };
    let hard = NonZeroU64::new(5).map(QuotaInodes::from_nonzero);
    let grace = QuotaGrace {
        space_seconds: 100,
        inode_seconds: 200,
    };
    fixture.mutate(|pass| {
        pass.set_quota_grace(QuotaKind::User, grace)?;
        pass.edit_quota(
            subject,
            QuotaEdit::Limits {
                space,
                inodes: QuotaInodeLimits { soft: None, hard },
            },
        )
    })?;
    fixture.remount()?;
    assert_eq!(
        fixture.read(|pass| pass.quota_grace(QuotaKind::User))?,
        Some(grace)
    );
    let mut minimum = QuotaSubject::User(Ext4Uid::from_u32(2001));
    for uid in 2001..=2013 {
        let (found, record) = fixture
            .read(|pass| pass.next_quota(minimum))?
            .ok_or(Error::InvalidQuota)?;
        assert_eq!(found.id(), uid);
        if found == subject {
            assert_eq!(
                record,
                ext4_core::QuotaRecord {
                    inode_hard_limit: hard,
                    ..before
                }
            );
        }
        minimum = QuotaSubject::User(Ext4Uid::from_u32(
            uid.checked_add(1).ok_or(Error::ArithmeticOverflow)?,
        ));
    }
    assert_eq!(fixture.read(|pass| pass.next_quota(minimum))?, None);
    Ok(())
}

/// Checks that the full former head is detached and kept its physical record and radix order.
/// # Errors
/// Propagates incomplete ledger bounds or field offset failures.
/// # Panics
/// Panics when the page links, occupancy, record IDs or radix references differ.
fn check_filled_user_quota_page(ledger: &[u8]) -> Result<()> {
    const PAGE: usize = 1024;
    let data = ledger.get(5 * PAGE..6 * PAGE).ok_or(Error::InvalidQuota)?;
    assert_eq!(fixture_u32(data, 0)?, 0);
    assert_eq!(fixture_u32(data, 4)?, 0);
    assert_eq!(fixture_u32(data, 8)? & 0xffff, 14);
    for (index, uid) in (2000..=2013_u32).enumerate() {
        let record = index
            .checked_mul(72)
            .and_then(|offset| offset.checked_add(16))
            .ok_or(Error::ArithmeticOverflow)?;
        assert_eq!(fixture_u32(data, record)?, uid);
        let digit = usize::try_from(uid & 0xff).map_err(|_| Error::ArithmeticOverflow)?;
        let reference = digit
            .checked_mul(4)
            .and_then(|offset| offset.checked_add(4 * PAGE))
            .ok_or(Error::ArithmeticOverflow)?;
        assert_eq!(fixture_u32(ledger, reference)?, 5);
    }
    Ok(())
}

/// Adds two new branches under the same parent, after the first record page has filled.
/// # Errors
/// Propagates ledger growth, remount, raw page reads, and record lookup failures.
fn check_branched_user_quota_growth(
    fixture: &mut Fixture,
    inode: usize,
    size: usize,
    free_before_growth: u64,
) -> Result<()> {
    use core::num::NonZeroU64;
    use ext4_core::{QuotaBlocks, QuotaEdit, QuotaSpaceLimits, QuotaSubject};

    const PAGE: usize = 1024;
    let hard = NonZeroU64::new(128).map(QuotaBlocks::from_nonzero_kib);
    let subjects = [2256, 2512].map(|uid| QuotaSubject::User(Ext4Uid::from_u32(uid)));
    fixture.mutate(|pass| {
        for subject in subjects {
            pass.edit_quota(
                subject,
                QuotaEdit::Space(QuotaSpaceLimits { soft: None, hard }),
            )?;
        }
        Ok(())
    })?;
    fixture.remount()?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, size)?, 9 * 1024);
    assert_eq!(
        fixture
            .epoch
            .geometry()
            .free_cluster_count()
            .as_u64()
            .checked_add(2),
        Some(free_before_growth)
    );

    let bytes = quota_fixture_bytes(&fixture.disk, inode, 3, 9)?;
    // Pages 6 and 8 are new radix nodes. They both point to data page 7, leaving the
    // common parent and its earlier route to the full page at their original indexes.
    for (offset, value) in [
        (20, 9),
        (24, 0),
        (28, 7),
        (PAGE, 2),
        (2 * PAGE, 3),
        (3 * PAGE + 7 * 4, 4),
        (3 * PAGE + 8 * 4, 6),
        (3 * PAGE + 9 * 4, 8),
        (4 * PAGE + 208 * 4, 5),
        (4 * PAGE + 221 * 4, 5),
        (6 * PAGE + 208 * 4, 7),
        (8 * PAGE + 208 * 4, 7),
    ] {
        assert_eq!(fixture_u32(&bytes, offset)?, value);
    }
    for subject in subjects {
        let record = fixture
            .read(|pass| pass.quota_record(subject))?
            .ok_or(Error::InvalidQuota)?;
        assert_eq!(record.space_hard_limit, hard);
        assert_eq!(record.space_used.as_u64(), 0);
        assert_eq!(record.inodes_used.as_u64(), 0);
    }
    Ok(())
}

/// Reads the requested ledger pages from this RAM fixture's known initialized extents.
/// The ordinary user-file read API deliberately does not open internal quota inodes.
/// # Errors
/// Rejects invalid raw field or byte ranges in the fixture.
fn quota_fixture_bytes(
    disk: &Disk,
    inode: usize,
    expected_blocks: u32,
    pages: usize,
) -> Result<Vec<u8>> {
    const BLOCK: usize = 4096;
    let field = |offset| {
        fixture_u32(
            &disk.filesystem,
            inode.checked_add(offset).ok_or(Error::ArithmeticOverflow)?,
        )
    };
    let root = field(40)?;
    assert_eq!(root & 0xffff, 0xf30a);
    assert_eq!(field(44)? >> 16, 0);
    let entries = usize::try_from(root >> 16).map_err(|_| Error::ArithmeticOverflow)?;
    assert!((1..=3).contains(&entries));
    let mut bytes = Vec::new();
    let mut logical = 0;
    for (logical_at, length_at, block_at) in [(52, 56, 60), (64, 68, 72), (76, 80, 84)]
        .into_iter()
        .take(entries)
    {
        assert_eq!(field(logical_at)?, logical);
        let blocks = field(length_at)?;
        // The small fixture uses only initialized extents and 32-bit physical addresses.
        assert!((1..=3).contains(&blocks));
        logical = logical
            .checked_add(blocks)
            .ok_or(Error::ArithmeticOverflow)?;
        let start = usize::try_from(field(block_at)?)
            .map_err(|_| Error::ArithmeticOverflow)?
            .checked_mul(BLOCK)
            .ok_or(Error::ArithmeticOverflow)?;
        let len = usize::try_from(blocks)
            .map_err(|_| Error::ArithmeticOverflow)?
            .checked_mul(BLOCK)
            .ok_or(Error::ArithmeticOverflow)?;
        let end = start.checked_add(len).ok_or(Error::ArithmeticOverflow)?;
        bytes.extend_from_slice(disk.filesystem.get(start..end).ok_or(Error::DeviceRange)?);
    }
    assert_eq!(logical, expected_blocks);
    let used = pages.checked_mul(1024).ok_or(Error::ArithmeticOverflow)?;
    assert!(used <= bytes.len());
    bytes.truncate(used);
    Ok(bytes)
}

#[test]
fn allocation_reservation_and_release_preserve_empty_file_attributes() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let id = fixture.a;
    fixture.mutate(|pass| {
        let file = pass.file(id)?;
        pass.truncate_file(file, FileSize::from_bytes(0))?;
        let node = pass.node(NodeId::File(id))?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::User, b"allocation-metadata")?,
            XattrValue::new(&[0x5a; 256])?,
        )
    })?;
    let baseline = fixture.read(|pass| pass.load_node_metadata(NodeId::File(id)))?;
    let metadata_allocation = baseline.allocation_size().bytes();
    assert!(metadata_allocation > 0);
    for bound in [32_768, 0] {
        fixture.mutate(|pass| {
            let file = pass.file(id)?;
            pass.set_file_allocation(file, FileAllocationSize::from_bytes(bound))
        })?;
        let metadata = fixture.read(|pass| pass.load_node_metadata(NodeId::File(id)))?;
        assert_eq!(metadata.size().bytes(), 0);
        assert_eq!(
            metadata.allocation_size().bytes(),
            metadata_allocation + bound
        );
    }
    fixture.mutate(|pass| {
        let file = pass.file(id)?;
        pass.write_file_range(file, FileOffset::ZERO, b"x")?;
        pass.truncate_file(file, FileSize::from_bytes(0))?;
        pass.set_file_allocation(file, FileAllocationSize::from_bytes(0))
    })?;
    fixture.remount()?;
    let metadata = fixture.read(|pass| pass.load_node_metadata(NodeId::File(id)))?;
    assert_eq!(metadata.size().bytes(), 0);
    assert_eq!(metadata.allocation_size().bytes(), metadata_allocation);
    let attribute = fixture.read(|pass| {
        pass.read_xattr(
            NodeId::File(id),
            &XattrName::new(XattrNamespace::User, b"allocation-metadata")?,
        )
    })?;
    assert_eq!(
        attribute.as_ref().map(XattrValue::bytes),
        Some([0x5a; 256].as_slice())
    );
    Ok(())
}

#[test]
fn allocation_growth_and_in_block_truncation_keep_the_reserved_tail() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let id = fixture.a;
    let node = NodeId::File(id);
    let original = fixture.read(|pass| pass.load_node_metadata(node))?;
    for (bound, rounded) in [(4097, 8192), (8193, 12288)] {
        fixture.mutate(|pass| {
            let file = pass.file(id)?;
            pass.set_file_allocation(file, FileAllocationSize::from_bytes(bound))
        })?;
        let grown = fixture.read(|pass| pass.load_node_metadata(node))?;
        assert_eq!(grown.size(), original.size());
        assert_eq!(grown.allocation_size().bytes(), rounded);
    }
    let tail = FileOffset::from_bytes(8192);
    let reserved = fixture
        .read(|pass| pass.node_data_allocation(node, tail))?
        .ok_or(Error::InvalidExtentTree)?;
    let home = usize::try_from(reserved.physical().ok_or(Error::InvalidExtentTree)?.get())
        .map_err(|_| Error::ArithmeticOverflow)?;
    fixture.mutate(|pass| {
        let file = pass.file(id)?;
        pass.write_file_range(file, tail, b"suffix")?;
        pass.truncate_file(file, FileSize::from_bytes(8194))
    })?;
    fixture.remount()?;
    let after = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(after.size().bytes(), 8194);
    assert_eq!(after.allocation_size().bytes(), 12288);
    assert_eq!(
        fixture.read(|pass| pass.node_data_allocation(node, tail))?,
        Some(reserved)
    );
    let mut boundary = [0xff; 3];
    fixture.read(|pass| pass.read_file(id, FileOffset::from_bytes(8191), &mut boundary))?;
    assert_eq!(&boundary, b"\0su");
    let end = home.checked_add(6).ok_or(Error::ArithmeticOverflow)?;
    assert_eq!(
        fixture.disk.filesystem.get(home..end),
        Some(b"su\0\0\0\0".as_slice())
    );
    Ok(())
}

#[test]
fn allocation_tail_release_preserves_payload_and_metadata() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let id = fixture.a;
    let baseline = fixture.read(|pass| pass.load_node_metadata(NodeId::File(id)))?;
    let bound = u64::from(fixture.epoch.geometry().cluster_size().bytes()) * 8;
    fixture.mutate(|pass| {
        let file = pass.file(id)?;
        pass.reserve_file_allocation(file, FileAllocationSize::from_bytes(bound))
    })?;
    let reserved = fixture.read(|pass| pass.load_node_metadata(NodeId::File(id)))?;
    assert!(reserved.allocation_size() > baseline.allocation_size());
    assert!(fixture.mutate(|pass| {
        let file = pass.file(id)?;
        pass.trim_file_allocation(file)
    })?);
    fixture.remount()?;
    let released = fixture.read(|pass| pass.load_node_metadata(NodeId::File(id)))?;
    assert_eq!(released.size(), reserved.size());
    assert_eq!(released.allocation_size(), baseline.allocation_size());
    assert_eq!(released.times(), reserved.times());
    assert_eq!(released.security(), reserved.security());
    let mut payload = [0xff; 1];
    fixture.read(|pass| pass.read_file(id, FileOffset::ZERO, &mut payload))?;
    assert_eq!(payload, [b'a']);
    fixture.mutate(|pass| {
        let file = pass.file(id)?;
        pass.truncate_file(file, FileSize::from_bytes(0))?;
        let node = pass.node(NodeId::File(id))?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::User, b"tail-metadata")?,
            XattrValue::new(&[0x5a; 256])?,
        )?;
        pass.reserve_file_allocation(file, FileAllocationSize::from_bytes(bound))
    })?;
    let before = fixture.read(|pass| pass.load_node_metadata(NodeId::File(id)))?;
    assert!(fixture.mutate(|pass| {
        let file = pass.file(id)?;
        pass.trim_file_allocation(file)
    })?);
    fixture.remount()?;
    let empty = fixture.read(|pass| pass.load_node_metadata(NodeId::File(id)))?;
    assert_eq!(empty.size().bytes(), 0);
    assert!(empty.allocation_size().bytes() > 0);
    assert!(empty.allocation_size() < before.allocation_size());
    let attribute = fixture.read(|pass| {
        pass.read_xattr(
            NodeId::File(id),
            &XattrName::new(XattrNamespace::User, b"tail-metadata")?,
        )
    })?;
    assert_eq!(
        attribute.as_ref().map(XattrValue::bytes),
        Some([0x5a; 256].as_slice())
    );
    Ok(())
}

#[test]
fn allocation_tail_release_keeps_sparse_holes() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let id = fixture.a;
    let offset = u64::from(fixture.epoch.geometry().cluster_size().bytes()) * 2;
    fixture.mutate(|pass| {
        let file = pass.file(id)?;
        pass.write_file_range(file, FileOffset::from_bytes(offset), b"Z")
    })?;
    let before = fixture.read(|pass| pass.load_node_metadata(NodeId::File(id)))?;
    let other = fixture.b;
    assert!(!fixture.mutate(|pass| {
        let file = pass.file(id)?;
        let changed = pass.trim_file_allocation(file)?;
        // A transaction may combine a no-op trim with a mutation of another inode.
        let other = pass.file(other)?;
        pass.write_file_range(other, FileOffset::ZERO, b"B")?;
        Ok(changed)
    })?);
    fixture.remount()?;
    let after = fixture.read(|pass| pass.load_node_metadata(NodeId::File(id)))?;
    assert_eq!(before, after);
    let mut payload = [0xff; 1];
    fixture.read(|pass| pass.read_file(id, FileOffset::from_bytes(offset / 2), &mut payload))?;
    assert_eq!(payload, [0]);
    Ok(())
}

#[test]
fn protected_allocation_tail_release_has_no_storage_effect() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let id = fixture.a;
    fixture.mutate(|pass| {
        let file = pass.file(id)?;
        pass.reserve_file_allocation(file, FileAllocationSize::from_bytes(32_768))
    })?;
    // Independently encode EXT4_EXTENTS_FL | EXT4_IMMUTABLE_FL.
    fixture
        .disk
        .encode_inode(NodeId::File(id), 0x0008_0010, None)?;
    fixture.remount()?;
    let before = fixture.disk.storage_effects;
    assert_eq!(
        fixture.mutate(|pass| {
            let file = pass.file(id)?;
            pass.trim_file_allocation(file)
        }),
        Err(Error::UnsupportedInodeMutation)
    );
    assert_eq!(fixture.disk.storage_effects, before);
    Ok(())
}

/// Mounts a volume whose reserved pool leaves one free cluster to ordinary allocation.
pub(super) fn nearly_full_fixture() -> Result<Fixture> {
    let baseline = Fixture::new()?;
    let reserved = u32::try_from(baseline.epoch.geometry().free_cluster_count().as_u64())
        .map_err(|_| Error::ArithmeticOverflow)?
        .checked_sub(1)
        .ok_or(Error::NoSpace)?;
    let mut disk = Disk::fixture();
    for (destination, source) in disk
        .filesystem
        .get_mut(1032..1036)
        .ok_or(Error::DeviceRange)?
        .iter_mut()
        .zip(reserved.to_le_bytes())
    {
        *destination = source;
    }
    let crc = fixture_crc32c(
        u32::MAX,
        disk.filesystem.get(1024..2044).ok_or(Error::DeviceRange)?,
    );
    for (destination, source) in disk
        .filesystem
        .get_mut(2044..2048)
        .ok_or(Error::DeviceRange)?
        .iter_mut()
        .zip(crc.to_le_bytes())
    {
        *destination = source;
    }
    Fixture::from_disk(disk)
}

#[test]
fn reserved_blocks_bound_staged_allocation_and_survive_remount() -> Result<()> {
    let mut fixture = nearly_full_fixture()?;
    let reserved = u32::try_from(
        fixture
            .epoch
            .geometry()
            .free_cluster_count()
            .as_u64()
            .checked_sub(1)
            .ok_or(Error::NoSpace)?,
    )
    .map_err(|_| Error::ArithmeticOverflow)?;
    let file = fixture.a;
    let block_bytes = u64::from(fixture.epoch.geometry().block_size().bytes());
    let two_blocks = FileAllocationSize::from_bytes(
        block_bytes
            .checked_mul(2)
            .ok_or(Error::ArithmeticOverflow)?,
    );
    let three_blocks = FileAllocationSize::from_bytes(
        block_bytes
            .checked_mul(3)
            .ok_or(Error::ArithmeticOverflow)?,
    );
    let four_blocks = FileAllocationSize::from_bytes(
        block_bytes
            .checked_mul(4)
            .ok_or(Error::ArithmeticOverflow)?,
    );
    assert_eq!(
        fixture.epoch.geometry().available_cluster_count().as_u64(),
        1
    );
    let effects = fixture.disk.storage_effects;
    assert_eq!(
        fixture.mutate(|pass| {
            let file = pass.file(file)?;
            pass.reserve_file_allocation(file, four_blocks)
        }),
        Err(Error::NoSpace)
    );
    assert_eq!(fixture.disk.storage_effects, effects);
    assert_eq!(
        fixture.epoch.geometry().available_cluster_count().as_u64(),
        1
    );
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.reserve_file_allocation(file, two_blocks)
    })?;
    assert_eq!(
        fixture.epoch.geometry().available_cluster_count().as_u64(),
        0
    );
    assert_eq!(
        fixture.epoch.geometry().free_cluster_count().as_u64(),
        u64::from(reserved)
    );
    fixture.remount()?;
    assert_eq!(
        fixture.epoch.geometry().available_cluster_count().as_u64(),
        0
    );
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1032)?, reserved);
    assert_eq!(fixture_u32(&fixture.disk.filesystem, 1364)?, 0);
    let effects = fixture.disk.storage_effects;
    assert_eq!(
        fixture.mutate(|pass| {
            let file = pass.file(file)?;
            pass.reserve_file_allocation(file, three_blocks)
        }),
        Err(Error::NoSpace)
    );
    assert_eq!(fixture.disk.storage_effects, effects);
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::ZERO, b"reserved-space overwrite")
    })?;
    let other = fixture.b;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.truncate_file(file, FileSize::from_bytes(0))?;
        let other = pass.file(other)?;
        pass.reserve_file_allocation(other, two_blocks)
    })?;
    assert_eq!(
        fixture.epoch.geometry().available_cluster_count().as_u64(),
        1
    );
    Ok(())
}

#[test]
fn contiguous_storage_requires_initialized_payload_and_matches_inode_vector() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let bytes = u64::from(fixture.epoch.geometry().block_size().bytes());
    let initialized =
        alloc::vec![b'a'; usize::try_from(bytes).map_err(|_| Error::ArithmeticOverflow)?];
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.write_file_range(target, FileOffset::ZERO, &initialized)
    })?;
    let inode = fixture_inode_offset(&fixture.disk, NodeId::File(file))?;
    let physical_low = u64::from(fixture_u32(&fixture.disk.filesystem, inode + 60)?);
    let high: [u8; 2] = fixture
        .disk
        .filesystem
        .get(inode + 58..inode + 60)
        .ok_or(Error::DeviceRange)?
        .try_into()
        .map_err(|_| Error::DeviceRange)?;
    let physical_block = physical_low | (u64::from(u16::from_le_bytes(high)) << 32);
    let expected_physical = physical_block
        .checked_mul(bytes)
        .ok_or(Error::ArithmeticOverflow)?;
    let storage = fixture.read(|pass| pass.contiguous_file_storage(file))?;
    assert_eq!(storage.physical().get(), expected_physical);
    assert_eq!(
        storage.logical_size().bytes(),
        u64::from(fixture_u32(&fixture.disk.filesystem, inode + 4)?)
    );
    let previous = storage.initialized_length().bytes();
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.reserve_file_allocation(target, FileAllocationSize::from_bytes(previous + bytes))?;
        pass.extend_file(target, FileSize::from_bytes(previous + bytes))
    })?;
    assert_eq!(
        fixture.read(|pass| pass.contiguous_file_storage(file)),
        Err(Error::UnsupportedInodeMutation)
    );
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.truncate_file(target, FileSize::from_bytes(0))?;
        pass.extend_file(target, FileSize::from_bytes(bytes))
    })?;
    assert_eq!(
        fixture.read(|pass| pass.contiguous_file_storage(file)),
        Err(Error::UnsupportedInodeMutation)
    );
    Ok(())
}

#[test]
fn consecutive_creates_use_the_published_allocation_metadata() -> Result<()> {
    let mut fixture = Fixture::new()?;
    // Group zero of the external 4 KiB journal fixture already contains both
    // one-byte files. Their checkpoint populated the two bitmaps and the primary.
    let block_bitmap = u64::from(fixture_u32(&fixture.disk.filesystem, 4096)?) * 4096;
    let inode_bitmap = u64::from(fixture_u32(&fixture.disk.filesystem, 4100)?) * 4096;
    let ticket = fixture.coordinator.admit_mutation()?;
    let name = Ext4Name::new(b"after-checkpoint")?;
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &name))?,
        ChildLookup::NotFound
    ));
    let mut operation = MutationResolveOperation::new(&fixture.profile);
    let mut event = StorageEvent::Admitted;
    let (resolved, file) = loop {
        let mut ready = operation.accept(event)?;
        let mut created = None;
        let result = (|| {
            let mut pass = ready.begin_pass(
                fixture
                    .coordinator
                    .mutation_context(fixture.cache.access(&fixture.epoch))?,
                Ext4Timestamp::from_seconds(3),
                fixture.crypto.as_mut(),
            )?;
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            let metadata = NewFileMetadata::new(
                Ext4Owner::new(Ext4Uid::from_u32(1000), Ext4Gid::from_u32(1000)),
                Ext4Permissions::new(0o644)?,
            );
            let file = pass.create_file(root, &name, metadata)?;
            created = Some(file.id());
            pass.write_file_range(file, FileOffset::ZERO, b"c")?;
            pass.resolve(ticket, &fixture.coordinator)
        })();
        match ready.finish(result) {
            MutationResolveTransition::SubmitLower { request, suspended } => {
                let StorageRequest::Read { offset, .. } = &request else {
                    return Err(Error::DeviceIo);
                };
                assert!(offset.get() >= 4096);
                assert_ne!(offset.get(), block_bitmap);
                assert_ne!(offset.get(), inode_bitmap);
                event = StorageEvent::StorageCompleted(fixture.disk.complete(request)?);
                operation = suspended;
            }
            MutationResolveTransition::Complete(result) => {
                let MutationResolution::Changed(change) = result? else {
                    return Err(Error::DeviceIo);
                };
                break (change, created.ok_or(Error::DeviceIo)?);
            }
        }
    };
    let reserved = fixture.reserve(resolved)?;
    // Until acceptance an overlapping lookup sees the cached old directory without lower I/O.
    let lookup = EpochReadOperation::new(&fixture.profile).run(
        StorageEvent::Admitted,
        fixture
            .coordinator
            .read_context(fixture.cache.access(&fixture.epoch))?,
        fixture.crypto.as_mut(),
        |pass| pass.lookup_child(DirectoryNodeId::ROOT, &name),
    );
    assert!(matches!(
        lookup,
        ReadTransition::Complete(Ok(ChildLookup::NotFound))
    ));
    fixture.apply(reserved)?;
    assert!(matches!(
        fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &name))?,
        ChildLookup::Found(child) if *child.node() == NodeId::File(file)
    ));
    fixture.remount()?;
    for (id, expected) in [(fixture.a, b'a'), (fixture.b, b'b'), (file, b'c')] {
        let mut byte = [0];
        assert_eq!(
            fixture.read(|pass| pass.read_file(id, FileOffset::ZERO, &mut byte))?,
            ReadBytes::from_usize(1)
        );
        assert_eq!(byte, [expected]);
    }
    Ok(())
}

#[test]
fn committed_allocation_bitmap_matches_independent_descriptor_bytes() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let source = &fixture.disk.filesystem;
    let field = |offset: usize| -> Result<u32> {
        let bytes: [u8; 4] = source
            .get(offset..offset.checked_add(4).ok_or(Error::ArithmeticOverflow)?)
            .ok_or(Error::DeviceRange)?
            .try_into()
            .map_err(|_| Error::DeviceRange)?;
        Ok(u32::from_le_bytes(bytes))
    };
    let block_bytes = 1024_usize
        .checked_shl(field(1048)?)
        .ok_or(Error::ArithmeticOverflow)?;
    let descriptor = usize::try_from(field(1044)?)
        .map_err(|_| Error::ArithmeticOverflow)?
        .checked_add(1)
        .and_then(|block| block.checked_mul(block_bytes))
        .ok_or(Error::ArithmeticOverflow)?;
    let bitmap = usize::try_from(field(descriptor)?)
        .map_err(|_| Error::ArithmeticOverflow)?
        .checked_mul(block_bytes)
        .ok_or(Error::ArithmeticOverflow)?;
    let expected: [u8; 16] = source
        .get(bitmap..bitmap.checked_add(16).ok_or(Error::ArithmeticOverflow)?)
        .ok_or(Error::DeviceRange)?
        .try_into()
        .map_err(|_| Error::DeviceRange)?;
    let mut actual = [0xA5; 16];
    let count =
        fixture.read(|pass| pass.read_cluster_bitmap(ClusterAddress::new(0), &mut actual))?;
    assert_eq!(count.as_u64(), 128);
    assert_eq!(actual, expected);
    let total = fixture.epoch.geometry().cluster_count().as_u64();
    assert_eq!(
        fixture.read(|pass| pass.read_cluster_bitmap(ClusterAddress::new(total), &mut actual)),
        Err(Error::DeviceRange)
    );
    Ok(())
}

#[test]
fn block_release_retires_staged_images_across_persistence_policies() -> Result<()> {
    for offset in [FileOffset::ZERO, FileOffset::from_bytes(4096)] {
        let mut fixture = Fixture::new()?;
        let a = fixture.a;
        let b = fixture.b;
        fixture
            .disk
            .encode_inode(NodeId::File(a), 0x0008_4000, None)?;
        fixture.remount()?;
        fixture.mutate(|pass| {
            let a = pass.file(a)?;
            let b = pass.file(b)?;
            pass.write_file_range(a, offset, b"J")?;
            pass.truncate_file(a, FileSize::from_bytes(0))?;
            pass.truncate_file(b, FileSize::from_bytes(0))?;
            pass.write_file_range(b, FileOffset::ZERO, b"NEW")
        })?;
        let mut output = [0; 3];
        fixture.read(|pass| pass.read_file(b, FileOffset::ZERO, &mut output))?;
        assert_eq!(&output, b"NEW");
        fixture.remount()?;
        fixture.read(|pass| pass.read_file(b, FileOffset::ZERO, &mut output))?;
        assert_eq!(&output, b"NEW");
    }
    Ok(())
}

#[test]
fn allocation_preserves_committed_owners_until_the_retirement_commit() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    let b = fixture.b;
    fixture
        .disk
        .encode_inode(NodeId::File(a), 0x0008_4000, None)?;
    fixture.remount()?;
    let ticket = fixture.coordinator.admit_mutation()?;
    let (resolved, ()) = fixture.disk.resolve_change(
        &fixture.profile,
        &fixture.epoch,
        &fixture.coordinator,
        ticket,
        &mut PlainCrypto,
        |pass| {
            let a = pass.file(a)?;
            let b = pass.file(b)?;
            pass.write_file_range(a, FileOffset::ZERO, b"J")?;
            pass.truncate_file(a, FileSize::from_bytes(0))?;
            pass.truncate_file(b, FileSize::from_bytes(0))?;
            pass.write_file_range(b, FileOffset::ZERO, b"NEW")
        },
    )?;
    let reserved = fixture.reserve(resolved)?;
    let (writes, _lease) = fixture.prepare_writes(reserved, None)?;
    drop(fixture.disk.ordered_data(writes, |_, _| Ok(()))?);
    fixture.remount()?;
    for (file, expected) in [(a, b'a'), (b, b'b')] {
        let mut output = [0; 1];
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut output))?;
        assert_eq!(output, [expected]);
    }
    Ok(())
}

#[test]
fn temporary_file_retirement_preserves_cluster_and_inode_accounting() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let free = fixture.epoch.geometry().free_cluster_count();
    let free_inodes = fixture_u32(&fixture.disk.filesystem, 1040)?;
    let name = Ext4Name::new(b"transient")?;
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let file = pass.create_file(root, &name, metadata)?;
        pass.write_file_range(file, FileOffset::ZERO, &[b't'; 8192])?;
        let staged = pass.staged_node_metadata(NodeId::File(file.id()))?;
        assert_eq!(staged.allocation_size().bytes(), 8192);
        pass.unlink_file(root, &name)
    })?;
    for remount in [false, true] {
        if remount {
            fixture.remount()?;
        }
        assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
        assert_eq!(fixture_u32(&fixture.disk.filesystem, 1040)?, free_inodes);
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &name))?,
            ChildLookup::NotFound
        ));
    }
    Ok(())
}

#[test]
fn transaction_inode_retirement_preserves_replacement_and_next_transaction_allocation() -> Result<()>
{
    let mut fixture = Fixture::new()?;
    let replacement = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.unlink_file(root, &Ext4Name::new(b"concurrent-a")?)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        let transient = pass.create_file(root, &Ext4Name::new(b"transient")?, metadata)?;
        pass.write_file_range(transient, FileOffset::ZERO, b"temporary")?;
        pass.unlink_file(root, &Ext4Name::new(b"transient")?)?;
        let replacement = pass.create_file(root, &Ext4Name::new(b"replacement")?, metadata)?;
        pass.write_file_range(replacement, FileOffset::ZERO, b"replacement")?;
        Ok(replacement.id())
    })?;
    fixture.remount()?;
    let mut bytes = [0; 11];
    assert_eq!(
        fixture.read(|pass| pass.read_file(replacement, FileOffset::ZERO, &mut bytes))?,
        ReadBytes::from_usize(11)
    );
    assert_eq!(&bytes, b"replacement");
    for name in [b"concurrent-a".as_slice(), b"transient".as_slice()] {
        assert!(matches!(
            fixture.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(name)?))?,
            ChildLookup::NotFound
        ));
    }
    let next = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let next = pass.create_file(
            root,
            &Ext4Name::new(b"next")?,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )?;
        pass.write_file_range(next, FileOffset::ZERO, b"next")?;
        Ok(next.id())
    })?;
    fixture.remount()?;
    let mut bytes = [0; 4];
    fixture.read(|pass| pass.read_file(next, FileOffset::ZERO, &mut bytes))?;
    assert_eq!(&bytes, b"next");
    Ok(())
}

#[test]
fn final_unlink_publishes_retirement_before_inode_reuse() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let offset = fixture_inode_offset(&fixture.disk, NodeId::File(file))?
        .checked_add(100)
        .ok_or(Error::ArithmeticOverflow)?;
    let original_generation = fixture_u32(&fixture.disk.filesystem, offset)?;
    assert_ne!(original_generation, 0);
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let source = pass.hard_link_source(HardLinkNodeId::File(file))?;
        pass.create_hard_link(
            source,
            root,
            &Ext4Name::new(b"retained-alias")?,
            NamespaceDestination::Vacant,
        )
    })?;
    for (name, final_link) in [
        (b"retained-alias".as_slice(), false),
        (b"concurrent-a".as_slice(), true),
    ] {
        let ticket = fixture.coordinator.admit_mutation()?;
        let (resolved, ()) = fixture.disk.resolve_change(
            &fixture.profile,
            &fixture.epoch,
            &fixture.coordinator,
            ticket,
            &mut PlainCrypto,
            |pass| {
                let root = pass.directory(DirectoryNodeId::ROOT)?;
                pass.unlink_file(root, &Ext4Name::new(name)?)
            },
        )?;
        let reserved = resolved.reserve(
            fixture.coordinator.grant_intent(ticket),
            &fixture.coordinator,
        )?;
        let updates = reserved.node_metadata_updates();
        assert_eq!(
            updates.iter().any(|update| matches!(update,
                NodeMetadataUpdate::Retired { inode } if *inode == NodeId::File(file).inode()
            )),
            final_link
        );
        assert_eq!(
            updates.iter().any(|update| matches!(update,
                NodeMetadataUpdate::Live { metadata, .. } if metadata.node() == NodeId::File(file)
            )),
            !final_link
        );
        fixture.apply(reserved)?;
    }
    assert_eq!(
        fixture_u32(&fixture.disk.filesystem, offset)?,
        original_generation
    );
    let replacement = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let replacement = pass.create_file(
            root,
            &Ext4Name::new(b"concurrent-a")?,
            NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
        )?;
        pass.write_file_range(replacement, FileOffset::ZERO, b"replacement")?;
        Ok(replacement.id())
    })?;
    // This fixture's first-free allocator must exercise the retired number, not a fresh slot.
    assert_eq!(replacement, file);
    fixture.remount()?;
    let replacement_generation = fixture_u32(&fixture.disk.filesystem, offset)?;
    assert_ne!(replacement_generation, 0);
    assert_ne!(replacement_generation, original_generation);
    let mut bytes = [0; 11];
    fixture.read(|pass| pass.read_file(replacement, FileOffset::ZERO, &mut bytes))?;
    assert_eq!(&bytes, b"replacement");

    let name = Ext4Name::new(b"concurrent-a")?;
    fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.unlink_file(root, &name)
    })?;
    let end = offset.checked_add(4).ok_or(Error::ArithmeticOverflow)?;
    for (byte, source) in fixture
        .disk
        .filesystem
        .get_mut(offset..end)
        .ok_or(Error::DeviceRange)?
        .iter_mut()
        .zip(u32::MAX.to_le_bytes())
    {
        *byte = source;
    }
    fixture.remount()?;
    let wrapped = fixture.mutate(|pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let metadata = NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?);
        Ok(pass.create_file(root, &name, metadata)?.id())
    })?;
    assert_eq!(wrapped, file);
    fixture.remount()?;
    assert_eq!(fixture_u32(&fixture.disk.filesystem, offset)?, 1);
    Ok(())
}

#[test]
fn zero_range_preserves_edges_and_only_releases_whole_sparse_blocks() -> Result<()> {
    use ext4_core::ZeroRangeAllocation;
    for policy in [ZeroRangeAllocation::Retain, ZeroRangeAllocation::Release] {
        let mut fixture = Fixture::new()?;
        let id = fixture.a;
        let width = usize::try_from(fixture.epoch.geometry().block_size().bytes())
            .map_err(|_| Error::ArithmeticOverflow)?;
        let mut bytes = vec![0xab; width * 4];
        fixture.mutate(|pass| {
            let file = pass.file(id)?;
            pass.write_file_range(file, FileOffset::ZERO, &bytes)
        })?;
        let before = fixture.read(|pass| pass.load_node_metadata(NodeId::File(id)))?;
        fixture.mutate(|pass| {
            let file = pass.file(id)?;
            pass.zero_file_range(
                file,
                FileOffset::from_bytes(7),
                FileOffset::from_bytes(
                    u64::try_from(width * 4 - 3).map_err(|_| Error::ArithmeticOverflow)?,
                ),
                policy,
            )
        })?;
        fixture.remount()?;
        let after = fixture.read(|pass| pass.load_node_metadata(NodeId::File(id)))?;
        assert_eq!(before.size(), after.size());
        assert_eq!(
            before.allocation_size() > after.allocation_size(),
            policy == ZeroRangeAllocation::Release
        );
        fixture.read(|pass| pass.read_file(id, FileOffset::ZERO, &mut bytes))?;
        for (index, byte) in bytes.iter().enumerate() {
            let expected = if (7..width * 4 - 3).contains(&index) {
                0
            } else {
                0xab
            };
            assert_eq!(*byte, expected, "byte {index}");
        }
        fixture.mutate(|pass| {
            let file = pass.file(id)?;
            pass.zero_file_range(
                file,
                FileOffset::from_bytes(8),
                FileOffset::from_bytes(u64::MAX),
                policy,
            )
        })?;
        assert_eq!(
            fixture
                .read(|pass| pass.load_node_metadata(NodeId::File(id)))?
                .size(),
            before.size()
        );
    }
    Ok(())
}

#[test]
fn repeated_retained_zero_range_preserves_preallocated_mappings() -> Result<()> {
    use ext4_core::ZeroRangeAllocation;

    let mut fixture = Fixture::new()?;
    let id = fixture.a;
    let node = NodeId::File(id);
    let width = usize::try_from(fixture.epoch.geometry().block_size().bytes())
        .map_err(|_| Error::ArithmeticOverflow)?;
    let offset = |bytes| {
        u64::try_from(bytes)
            .map(FileOffset::from_bytes)
            .map_err(|_| Error::ArithmeticOverflow)
    };
    let first = offset(width)?;
    let stop = offset(5 * width)?;
    fixture.mutate(|pass| {
        let file = pass.file(id)?;
        pass.reserve_file_allocation(
            file,
            FileAllocationSize::from_bytes(offset(6 * width)?.bytes()),
        )?;
        pass.write_file_range(file, FileOffset::ZERO, &vec![b'L'; width])?;
        pass.write_file_range(file, stop, &vec![b'R'; width])
    })?;
    let before = fixture.read(|pass| pass.load_node_metadata(node))?;
    let run = fixture
        .read(|pass| pass.node_data_allocation(node, first))?
        .ok_or(Error::InvalidExtentTree)?;
    assert!(run.physical().is_some());
    assert_eq!(run.end(), stop);

    for _ in 0..2 {
        fixture.mutate(|pass| {
            let file = pass.file(id)?;
            pass.zero_file_range(file, first, stop, ZeroRangeAllocation::Retain)
        })?;
        fixture.remount()?;
        let after = fixture.read(|pass| pass.load_node_metadata(node))?;
        assert_eq!(after.size(), before.size());
        assert_eq!(after.allocation_size(), before.allocation_size());
        assert_eq!(
            fixture.read(|pass| pass.node_data_allocation(node, first))?,
            Some(run)
        );
        let mut expected = vec![0; 6 * width];
        expected
            .get_mut(..width)
            .ok_or(Error::DeviceRange)?
            .fill(b'L');
        expected
            .get_mut(5 * width..)
            .ok_or(Error::DeviceRange)?
            .fill(b'R');
        let mut actual = vec![0xff; 6 * width];
        fixture.read(|pass| pass.read_file(id, FileOffset::ZERO, &mut actual))?;
        assert_eq!(actual, expected);
    }
    Ok(())
}

#[test]
fn zero_range_inside_a_sparse_gap_preserves_allocation_and_partial_edges() -> Result<()> {
    use ext4_core::ZeroRangeAllocation;

    for policy in [ZeroRangeAllocation::Retain, ZeroRangeAllocation::Release] {
        let mut fixture = Fixture::new()?;
        let id = fixture.a;
        let width = usize::try_from(fixture.epoch.geometry().block_size().bytes())
            .map_err(|_| Error::ArithmeticOverflow)?;
        let offset = |bytes| {
            u64::try_from(bytes)
                .map(FileOffset::from_bytes)
                .map_err(|_| Error::ArithmeticOverflow)
        };
        fixture.mutate(|pass| {
            let file = pass.file(id)?;
            pass.write_file_range(file, FileOffset::ZERO, &vec![b'L'; width])?;
            pass.write_file_range(file, offset(4 * width)?, &vec![b'R'; width])
        })?;
        let node = NodeId::File(id);
        let before = fixture.read(|pass| pass.load_node_metadata(node))?;

        for (first, stop) in [(width, 4 * width), (width - 3, 4 * width + 5)] {
            fixture.mutate(|pass| {
                let file = pass.file(id)?;
                pass.zero_file_range(file, offset(first)?, offset(stop)?, policy)
            })?;
            fixture.remount()?;
            let after = fixture.read(|pass| pass.load_node_metadata(node))?;
            assert_eq!(after.size(), before.size());
            assert_eq!(after.allocation_size(), before.allocation_size());

            let mut expected = vec![0; 5 * width];
            expected
                .get_mut(..first)
                .ok_or(Error::DeviceRange)?
                .fill(b'L');
            expected
                .get_mut(stop..)
                .ok_or(Error::DeviceRange)?
                .fill(b'R');
            let mut actual = vec![0xff; 5 * width];
            fixture.read(|pass| pass.read_file(id, FileOffset::ZERO, &mut actual))?;
            assert_eq!(actual, expected);
        }
    }
    Ok(())
}

#[test]
fn zero_range_keeps_inline_bytes_and_rejects_reversed_bounds() -> Result<()> {
    use ext4_core::ZeroRangeAllocation;
    let mut fixture = inline_fixture()?;
    let file = fixture.a;
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::ZERO, b"abcdef")
    })?;
    let interval = FileOffset::from_bytes;
    assert_eq!(
        fixture.mutate(|pass| {
            let file = pass.file(file)?;
            pass.zero_file_range(file, interval(4), interval(2), ZeroRangeAllocation::Release)
        }),
        Err(Error::InvalidWriteRange)
    );
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.zero_file_range(file, interval(1), interval(5), ZeroRangeAllocation::Release)
    })?;
    fixture.remount()?;
    let mut observed = [0xcc; 6];
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut observed))?;
    assert_eq!(&observed, b"a\0\0\0\0f");
    assert_eq!(
        fixture
            .read(|pass| pass.load_node_metadata(NodeId::File(file)))?
            .allocation_size()
            .bytes(),
        0
    );
    Ok(())
}

#[test]
fn reinitializing_a_zeroed_block_never_exposes_retired_payload() -> Result<()> {
    for flags in [0x0008_0000, 0x0008_4000] {
        check_reinitializing_a_zeroed_block(flags)?;
    }
    Ok(())
}

/// Checks full-block retained zeroing and subsequent writes in both data persistence modes.
fn check_reinitializing_a_zeroed_block(flags: u32) -> Result<()> {
    use ext4_core::ZeroRangeAllocation;
    let mut fixture = Fixture::new()?;
    let id = fixture.a;
    let node = NodeId::File(id);
    fixture.disk.encode_inode(node, flags, None)?;
    fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
    let width = fixture.epoch.geometry().block_size().bytes();
    let mut contents = vec![0x77; usize::try_from(width).map_err(|_| Error::ArithmeticOverflow)?];
    fixture.mutate(|pass| {
        let file = pass.file(id)?;
        pass.write_file_range(file, FileOffset::ZERO, &contents)
    })?;
    let before = fixture.read(|pass| pass.load_node_metadata(node))?;
    let allocation = fixture
        .read(|pass| pass.node_data_allocation(node, FileOffset::ZERO))?
        .ok_or(Error::InvalidExtentTree)?;
    assert!(allocation.physical().is_some());
    assert_eq!(allocation.end(), FileOffset::from_bytes(u64::from(width)));
    fixture.mutate(|pass| {
        let file = pass.file(id)?;
        pass.zero_file_range(
            file,
            FileOffset::ZERO,
            FileOffset::from_bytes(u64::MAX),
            ZeroRangeAllocation::Retain,
        )
    })?;
    fixture.remount()?;
    let after = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(after.size(), before.size());
    assert_eq!(after.allocation_size(), before.allocation_size());
    assert_eq!(
        fixture.read(|pass| pass.node_data_allocation(node, FileOffset::ZERO))?,
        Some(allocation)
    );
    assert_eq!(
        fixture.read(|pass| pass.read_file(id, FileOffset::ZERO, &mut contents))?,
        ReadBytes::from_usize(contents.len())
    );
    assert!(contents.iter().all(|&byte| byte == 0));
    fixture.mutate(|pass| {
        let file = pass.file(id)?;
        pass.write_file_range(file, FileOffset::from_bytes(5), b"Z")
    })?;
    fixture.remount()?;
    fixture.read(|pass| pass.read_file(id, FileOffset::ZERO, &mut contents))?;
    for (index, byte) in contents.iter().enumerate() {
        assert_eq!(*byte, if index == 5 { b'Z' } else { 0 });
    }
    Ok(())
}

/// A payload extension must expose zeroes at once and leave its later writes without allocation.
#[test]
fn payload_extension_reserves_only_the_payload_range_and_reads_as_zeroes() -> Result<()> {
    const BLOCK: u64 = 4096;
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let node = NodeId::File(file);
    // The payload begins inside block 3; blocks 1 and 2 form the gap before it.
    let start = FileOffset::from_bytes(3 * BLOCK + 100);
    let end = 5 * BLOCK + 7;
    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.truncate_file(selected, FileSize::from_bytes(0))?;
        pass.write_file_range(selected, FileOffset::ZERO, b"head")
    })?;
    let before = fixture.read(|pass| pass.load_node_metadata(node))?;
    for rejected in [end, end + 1] {
        assert_eq!(
            fixture.mutate(|pass| {
                let selected = pass.file(file)?;
                pass.extend_file_for_payload(
                    selected,
                    FileOffset::from_bytes(rejected),
                    FileSize::from_bytes(end),
                    FileAllocationSize::from_bytes(0),
                )
            }),
            Err(Error::InvalidWriteRange)
        );
    }
    let extension = fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.extend_file_for_payload(
            selected,
            start,
            FileSize::from_bytes(end),
            FileAllocationSize::from_bytes(0),
        )
    })?;
    assert_eq!(extension.mapped_end().bytes(), 6 * BLOCK);
    assert!(!extension.reserved());
    fixture.remount()?;
    let extended = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(extended.size().bytes(), end);
    assert_eq!(
        extended.allocation_size().bytes(),
        before.allocation_size().bytes() + 3 * BLOCK
    );
    for (block, mapped) in [(0, true), (1, false), (2, false), (3, true), (5, true)] {
        let run = fixture
            .read(|pass| pass.node_data_allocation(node, FileOffset::from_bytes(block * BLOCK)))?
            .ok_or(Error::InvalidExtentTree)?;
        assert_eq!(run.physical().is_some(), mapped, "block {block}");
    }
    let length = usize::try_from(end).map_err(|_| Error::ArithmeticOverflow)?;
    let mut expected = b"head".to_vec();
    expected.resize(length, 0);
    let mut actual = vec![0xff; length];
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?;
    assert_eq!(actual, expected);

    let payload = expected
        .get_mut(usize::try_from(start.bytes()).map_err(|_| Error::ArithmeticOverflow)?..)
        .ok_or(Error::DeviceRange)?;
    payload.fill(b'p');
    let payload = payload.to_vec();
    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.write_file_range(selected, start, &payload)
    })?;
    fixture.remount()?;
    let written = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(written.size(), extended.size());
    assert_eq!(written.allocation_size(), extended.allocation_size());
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?;
    assert_eq!(actual, expected);
    Ok(())
}

/// A reservation must let the file grow to its end without allocating, read as zeroes until
/// then, and leave nothing behind once a trim releases the unused part.
#[test]
fn payload_reservation_backs_later_growth_until_it_is_trimmed() -> Result<()> {
    const BLOCK: u64 = 4096;
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let node = NodeId::File(file);
    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.truncate_file(selected, FileSize::from_bytes(0))
    })?;
    let extension = fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.extend_file_for_payload(
            selected,
            FileOffset::ZERO,
            FileSize::from_bytes(100),
            FileAllocationSize::from_bytes(4 * BLOCK),
        )
    })?;
    assert!(extension.reserved());
    let mapped_end = extension.mapped_end();
    assert_eq!(mapped_end.bytes(), 5 * BLOCK);
    fixture.remount()?;
    let reserved = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(reserved.size().bytes(), 100);

    let free = fixture.epoch.geometry().free_cluster_count();
    let end = 2 * BLOCK + 1;
    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.extend_file(selected, FileSize::from_bytes(end))
    })?;
    let grown = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(grown.allocation_size(), reserved.allocation_size());
    assert_eq!(fixture.epoch.geometry().free_cluster_count(), free);
    let mut bytes = vec![0xff; usize::try_from(end).map_err(|_| Error::ArithmeticOverflow)?];
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?;
    assert!(bytes.iter().all(|&byte| byte == 0));

    // Storage that an earlier extension reserved counts as mapped, but not as reserved again.
    let extension = fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.extend_file_for_payload(
            selected,
            FileOffset::from_bytes(end),
            FileSize::from_bytes(end + 1),
            FileAllocationSize::from_bytes(BLOCK),
        )
    })?;
    assert_eq!(extension.mapped_end(), mapped_end);
    assert!(!extension.reserved());

    assert!(fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.trim_file_allocation(selected)
    })?);
    fixture.remount()?;
    let trimmed = fixture.read(|pass| pass.load_node_metadata(node))?;
    assert_eq!(trimmed.size().bytes(), end + 1);
    assert_eq!(
        trimmed.allocation_size().bytes(),
        reserved.allocation_size().bytes() - 2 * BLOCK
    );
    Ok(())
}

/// Running out of space ends a reservation, but never the extension that asked for it.
#[test]
fn payload_reservation_ends_where_free_space_does() -> Result<()> {
    const BLOCK: u64 = 4096;
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.truncate_file(selected, FileSize::from_bytes(0))
    })?;
    let available = fixture.epoch.geometry().available_cluster_count().as_u64();
    let extension = fixture.mutate(|pass| {
        let selected = pass.file(file)?;
        pass.extend_file_for_payload(
            selected,
            FileOffset::ZERO,
            FileSize::from_bytes(1),
            FileAllocationSize::from_bytes((available + 16) * BLOCK),
        )
    })?;
    assert!(extension.reserved());
    assert!(extension.mapped_end().bytes() > BLOCK);
    assert!(extension.mapped_end().bytes() <= available * BLOCK);
    fixture.remount()?;
    assert_eq!(
        fixture.epoch.geometry().available_cluster_count().as_u64(),
        0
    );
    assert_eq!(
        fixture
            .read(|pass| pass.load_node_metadata(NodeId::File(file)))?
            .size()
            .bytes(),
        1
    );
    Ok(())
}
