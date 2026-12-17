//! Admission and data integrity of staged verity mutations.

use super::*;

#[test]
fn verity_requires_filesystem_feature_before_mutation() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let enable = FsverityEnable::new(
        FsverityHashAlgorithm::Sha256,
        FsverityBlockSize::new(4096)?,
        FsveritySalt::empty(),
        FsveritySignature::empty(),
    );
    let before = (
        fixture_crc32c(u32::MAX, &fixture.disk.filesystem),
        fixture_crc32c(u32::MAX, &fixture.disk.journal),
    );
    assert_eq!(
        fixture.mutate(|pass| {
            let target = pass.file(file)?;
            pass.enable_verity(target, &enable)
        }),
        Err(Error::UnsupportedVerity)
    );
    assert_eq!(
        (
            fixture_crc32c(u32::MAX, &fixture.disk.filesystem),
            fixture_crc32c(u32::MAX, &fixture.disk.journal)
        ),
        before
    );
    Ok(())
}

#[test]
fn verity_uses_the_exact_short_tail_after_inline_conversion() -> Result<()> {
    let mut fixture = inline_fixture()?;
    fixture.disk.enable_verity_feature()?;
    fixture.remount()?;
    let file = fixture.a;
    let node = NodeId::File(file);
    let enable = FsverityEnable::new(
        FsverityHashAlgorithm::Sha256,
        FsverityBlockSize::new(4096)?,
        FsveritySalt::empty(),
        FsveritySignature::empty(),
    );
    // The last byte is in the inline xattr before conversion to a staged full block.
    let mut payload = [b'v'; 61];
    *payload.last_mut().ok_or(Error::DeviceRange)? = b'!';
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.write_file_range(target, FileOffset::ZERO, &payload)?;
        assert_eq!(
            pass.staged_node_metadata(node)?.allocation_size().bytes(),
            0
        );
        pass.enable_verity(target, &enable)?;
        let staged = pass.staged_node_metadata(node)?;
        assert_eq!(staged.size().bytes(), 61);
        assert!(staged.allocation_size().bytes() > 0);
        Ok(())
    })?;
    fixture.remount()?;
    let mut actual = [0xff; 62];
    assert_eq!(
        fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
        ReadBytes::from_usize(61)
    );
    assert_eq!(actual.get(..61), Some(payload.as_slice()));
    assert_eq!(actual.last(), Some(&0xff));
    Ok(())
}

#[test]
fn verity_enable_preserves_one_block_payload_with_committed_or_staged_metadata() -> Result<()> {
    const WIDTH: usize = 4096;
    let staged_time = Ext4Timestamp::from_seconds(123);

    for (length, block_size, algorithm, salt, staged) in [
        (67, 4096, FsverityHashAlgorithm::Sha256, &[][..], false),
        (
            WIDTH,
            1024,
            FsverityHashAlgorithm::Sha512,
            b"public test salt".as_slice(),
            false,
        ),
        (67, 4096, FsverityHashAlgorithm::Sha256, &[][..], true),
    ] {
        let mut disk = Disk::fixture();
        disk.enable_verity_feature()?;
        let mut fixture = Fixture::from_disk(disk)?;
        let file = fixture.a;
        let node = NodeId::File(file);
        let mut expected = vec![b'R'; length];
        *expected.last_mut().ok_or(Error::DeviceRange)? = b'!';
        fixture.mutate(|pass| {
            let target = pass.file(file)?;
            pass.write_file_range(target, FileOffset::ZERO, &expected)
        })?;
        fixture.remount()?;

        let inode = |disk: &Disk| fixture_inode_offset(disk, node);
        let raw = fixture
            .disk
            .filesystem
            .get(inode(&fixture.disk)?..)
            .ok_or(Error::InvalidInode)?;
        assert_eq!(fixture_u32(raw, 32)? & 0x0010_0000, 0);
        assert_eq!(fixture_u32(raw, 40)?, 0x0001_f30a);
        assert_eq!(fixture_u32(raw, 44)? >> 16, 0);
        assert_eq!(fixture_u32(raw, 52)?, 0);
        assert_eq!(fixture_u32(raw, 56)?, 1);
        let physical = usize::try_from(fixture_u32(raw, 60)?)
            .ok()
            .and_then(|block| block.checked_mul(WIDTH))
            .ok_or(Error::DeviceRange)?;
        let stored = fixture
            .disk
            .filesystem
            .get(physical..)
            .and_then(<[u8]>::first_chunk::<WIDTH>)
            .ok_or(Error::DeviceRange)?;
        assert_eq!(stored.get(..length), Some(expected.as_slice()));
        assert!(
            stored
                .get(length..)
                .is_some_and(|tail| tail.iter().all(|byte| *byte == 0))
        );

        let enable = FsverityEnable::new(
            algorithm,
            FsverityBlockSize::new(block_size)?,
            FsveritySalt::new(salt)?,
            FsveritySignature::empty(),
        );
        fixture.mutate(|pass| {
            if staged {
                let inode = pass.node(node)?;
                pass.set_times(
                    inode,
                    Ext4Times::new(staged_time, staged_time, staged_time, None),
                )?;
            }
            let target = pass.file(file)?;
            pass.enable_verity(target, &enable)
        })?;
        fixture.remount()?;
        let raw = fixture
            .disk
            .filesystem
            .get(inode(&fixture.disk)?..)
            .ok_or(Error::InvalidInode)?;
        assert_ne!(fixture_u32(raw, 32)? & 0x0010_0000, 0);
        if staged {
            assert_eq!(
                fixture.read(|pass| Ok(pass.load_file(file)?.times().modified()))?,
                staged_time
            );
        }
        let mut actual = vec![0xa5; length + 8];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
            ReadBytes::from_usize(length),
        );
        assert_eq!(actual.get(..length), Some(expected.as_slice()));
        assert_eq!(actual.get(length..), Some([0xa5; 8].as_slice()));
    }
    Ok(())
}

#[test]
fn verity_enable_reads_the_committed_partial_tail_after_remount() -> Result<()> {
    const WIDTH: usize = 4096;
    const TAIL: &[u8] = b"committed EOF ends here!";
    const EOF: usize = WIDTH + TAIL.len();

    for (algorithm, salt) in [
        (FsverityHashAlgorithm::Sha256, &[][..]),
        (
            FsverityHashAlgorithm::Sha512,
            b"public test salt".as_slice(),
        ),
    ] {
        let mut disk = Disk::fixture();
        disk.enable_verity_feature()?;
        let mut fixture = Fixture::from_disk(disk)?;
        let mut expected = [b'Q'; EOF];
        for (byte, value) in expected
            .get_mut(WIDTH..)
            .ok_or(Error::DeviceRange)?
            .iter_mut()
            .zip(TAIL)
        {
            *byte = *value;
        }
        let file = fixture.mutate(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            let file = pass.create_file(
                root,
                &Ext4Name::new(b"committed-verity")?,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?;
            pass.write_file_range(file, FileOffset::ZERO, &expected)?;
            Ok(file.id())
        })?;
        fixture.remount()?;

        let node = NodeId::File(file);
        let tail_offset = FileOffset::from_bytes(4096);
        let physical = fixture.read(|pass| {
            let tail = pass
                .node_data_allocation(node, tail_offset)?
                .and_then(DataAllocationRun::physical)
                .ok_or(Error::InvalidExtentTree)?;
            usize::try_from(tail.get()).map_err(|_| Error::DeviceRange)
        })?;
        let on_disk = fixture
            .disk
            .filesystem
            .get(physical..)
            .and_then(<[u8]>::first_chunk::<WIDTH>)
            .ok_or(Error::DeviceRange)?;
        assert_eq!(on_disk.get(..TAIL.len()), Some(TAIL));
        assert!(
            on_disk
                .get(TAIL.len()..)
                .is_some_and(|pad| pad.iter().all(|byte| *byte == 0))
        );
        let inode_flags = |disk: &Disk| {
            let offset = fixture_inode_offset(disk, node)?;
            fixture_u32(
                disk.filesystem.get(offset..).ok_or(Error::InvalidInode)?,
                32,
            )
        };
        assert_eq!(inode_flags(&fixture.disk)? & 0x0010_0000, 0);
        let enable = FsverityEnable::new(
            algorithm,
            FsverityBlockSize::new(4096)?,
            FsveritySalt::new(salt)?,
            FsveritySignature::empty(),
        );
        // No creation or file writes are staged by the verity operation.
        fixture.mutate(|pass| {
            let target = pass.file(file)?;
            pass.enable_verity(target, &enable)
        })?;
        fixture.remount()?;
        assert_ne!(inode_flags(&fixture.disk)? & 0x0010_0000, 0);
        let mut actual = [0xa5; EOF + 8];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?,
            ReadBytes::from_usize(EOF),
        );
        assert_eq!(actual.get(..EOF), Some(expected.as_slice()));
        assert_eq!(actual.get(EOF..), Some([0xa5; 8].as_slice()));
    }
    Ok(())
}

#[test]
fn verity_covers_staged_ordered_and_journaled_file_images() -> Result<()> {
    for flags in [0x0008_0000, 0x0008_4000] {
        let mut disk = Disk::fixture();
        disk.enable_verity_feature()?;
        let mut fixture = Fixture::from_disk(disk)?;
        let file = fixture.a;
        fixture.disk.encode_inode(NodeId::File(file), flags, None)?;
        fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
        // Cover the maximum 16,128-byte appended signature as well as a short one.
        // These are synthetic framing bytes, not signature trust fixtures.
        let signature = if flags == 0x0008_0000 {
            FsveritySignature::new(&vec![0x5a; 16_128])?
        } else {
            FsveritySignature::new(&[0x30, 2, 5, 0])?
        };
        let enable = FsverityEnable::new(
            FsverityHashAlgorithm::Sha256,
            FsverityBlockSize::new(4096)?,
            FsveritySalt::new(&[1, 2, 3])?,
            signature,
        );
        let created = fixture.mutate(|pass| {
            let target = pass.file(file)?;
            pass.write_file_range(target, FileOffset::ZERO, b"old")?;
            pass.write_file_range(target, FileOffset::from_bytes(1), b"XYZ")?;
            pass.reserve_file_allocation(target, FileAllocationSize::from_bytes(12_288))?;
            pass.enable_verity(target, &enable)?;
            assert!(!pass.trim_file_allocation(target)?);
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            let created = pass.create_file(
                root,
                &Ext4Name::new(b"verified")?,
                NewFileMetadata::new(namespace_owner(), Ext4Permissions::new(0o644)?),
            )?;
            pass.reserve_file_allocation(created, FileAllocationSize::from_bytes(12_288))?;
            pass.write_file_range(created, FileOffset::from_bytes(8192), b"created")?;
            pass.extend_file(created, FileSize::from_bytes(16_384))?;
            pass.enable_verity(created, &enable)?;
            assert!(!pass.trim_file_allocation(created)?);
            Ok(created.id())
        })?;
        let mut output = [0; 4];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut output))?,
            ReadBytes::from_usize(4)
        );
        assert_eq!(&output, b"oXYZ");
        let mut output = [0; 7];
        assert_eq!(
            fixture.read(|pass| pass.read_file(
                created,
                FileOffset::from_bytes(8192),
                &mut output
            ))?,
            ReadBytes::from_usize(7)
        );
        assert_eq!(&output, b"created");
        let mut zeroes = [0xff; 8];
        for offset in [0, 4096, 12_288] {
            fixture.read(|pass| {
                pass.read_file(created, FileOffset::from_bytes(offset), &mut zeroes)
            })?;
            assert_eq!(zeroes, [0; 8]);
        }
        fixture.remount()?;
        let mut small = [0xff; 8];
        assert_eq!(
            fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut small))?,
            ReadBytes::from_usize(4)
        );
        assert_eq!(&small, b"oXYZ\xff\xff\xff\xff");
        let mut spanning = [0xff; 13];
        assert_eq!(
            fixture.read(|pass| pass.read_file(
                created,
                FileOffset::from_bytes(8189),
                &mut spanning
            ))?,
            ReadBytes::from_usize(13)
        );
        assert_eq!(&spanning, b"\0\0\0created\0\0\0");
    }
    Ok(())
}

#[test]
fn verity_rejects_dax_without_storage_effects() -> Result<()> {
    let mut disk = Disk::fixture();
    disk.enable_verity_feature()?;
    let mut fixture = Fixture::from_disk(disk)?;
    let file = fixture.a;
    fixture
        .disk
        .encode_inode(NodeId::File(file), 0x0208_0000, None)?;
    fixture.remount()?;
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.write_file_range(target, FileOffset::ZERO, b"DAX")
    })?;
    let before = (
        fixture_crc32c(u32::MAX, &fixture.disk.filesystem),
        fixture_crc32c(u32::MAX, &fixture.disk.journal),
        fixture.disk.storage_effects,
    );
    let enable = FsverityEnable::new(
        FsverityHashAlgorithm::Sha256,
        FsverityBlockSize::new(4096)?,
        FsveritySalt::empty(),
        FsveritySignature::empty(),
    );
    assert_eq!(
        fixture.mutate(|pass| {
            let target = pass.file(file)?;
            pass.enable_verity(target, &enable)
        }),
        Err(Error::UnsupportedInodeMutation)
    );
    assert_eq!(
        (
            fixture_crc32c(u32::MAX, &fixture.disk.filesystem),
            fixture_crc32c(u32::MAX, &fixture.disk.journal),
            fixture.disk.storage_effects,
        ),
        before
    );
    let mut output = [0; 3];
    fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut output))?;
    assert_eq!(&output, b"DAX");
    Ok(())
}

#[test]
fn verity_read_preserves_mixed_extents_and_zero_padded_eof() -> Result<()> {
    for algorithm in [FsverityHashAlgorithm::Sha256, FsverityHashAlgorithm::Sha512] {
        verify_mixed_extents_after_remount(algorithm)?;
    }
    Ok(())
}

/// Checks allocated, unwritten and sparse ranges and a short EOF under one hash algorithm.
/// # Errors
/// Propagates fixture allocation, verity enable, remount, or authenticated read failures.
fn verify_mixed_extents_after_remount(algorithm: FsverityHashAlgorithm) -> Result<()> {
    const WIDTH: usize = 4096;
    const TAIL: &[u8] = b"verified EOF tail";

    let mut disk = Disk::fixture();
    disk.enable_verity_feature()?;
    let mut fixture = Fixture::from_disk(disk)?;
    let file = fixture.a;
    let enable = FsverityEnable::new(
        algorithm,
        FsverityBlockSize::new(4096)?,
        FsveritySalt::empty(),
        FsveritySignature::empty(),
    );
    fixture.mutate(|pass| {
        let target = pass.file(file)?;
        pass.reserve_file_allocation(target, FileAllocationSize::from_bytes(8192))?;
        pass.write_file_range(target, FileOffset::ZERO, &[b'L'; WIDTH])?;
        pass.write_file_range(target, FileOffset::from_bytes(12_288), &[b'P'; WIDTH])?;
        pass.write_file_range(target, FileOffset::from_bytes(16_384), TAIL)?;
        pass.enable_verity(target, &enable)
    })?;
    fixture.remount()?;

    let node = NodeId::File(file);
    fixture.read(|pass| {
        let unwritten = pass
            .node_data_allocation(node, FileOffset::from_bytes(4096))?
            .ok_or(Error::InvalidExtentTree)?;
        let sparse = pass
            .node_data_allocation(node, FileOffset::from_bytes(8192))?
            .ok_or(Error::InvalidExtentTree)?;
        assert!(unwritten.physical().is_some());
        assert!(sparse.physical().is_none());
        Ok(())
    })?;

    let mut expected = vec![b'L'; WIDTH];
    expected.resize(3 * WIDTH, 0);
    expected.resize(4 * WIDTH, b'P');
    expected.extend_from_slice(TAIL);
    let length = expected
        .len()
        .checked_add(8)
        .ok_or(Error::ArithmeticOverflow)?;
    let mut actual = vec![0xa5_u8; length];
    let read = fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut actual))?;
    assert_eq!(read, ReadBytes::from_usize(expected.len()));
    assert_eq!(actual.get(..expected.len()), Some(expected.as_slice()));
    assert_eq!(actual.get(expected.len()..), Some([0xa5; 8].as_slice()));
    Ok(())
}
