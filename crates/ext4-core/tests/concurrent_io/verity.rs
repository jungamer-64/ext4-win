//! Admission and data integrity of staged verity mutations.

use super::*;

/// # Errors
/// Returns fixture preparation, parameter construction or read failures.
/// # Panics
/// Fails if an undeclared filesystem feature can publish a verity inode or any storage effect.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe feature admission and unchanged physical storage"
)]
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

/// # Errors
/// Returns feature fixture, transaction, Merkle generation or verified read failures.
/// # Panics
/// Fails if verity hashes a prior disk image, loses staged writes, or rejects its signed layout.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions compare published verified bytes with independent write inputs"
)]
fn verity_covers_staged_ordered_and_journaled_file_images() -> Result<()> {
    for flags in [0x0008_0000, 0x0008_4000] {
        let mut disk = Disk::fixture();
        disk.enable_verity_feature()?;
        let mut fixture = Fixture::from_disk(disk)?;
        let file = fixture.a;
        fixture.disk.encode_inode(NodeId::File(file), flags, None)?;
        fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
        let enable = FsverityEnable::new(
            FsverityHashAlgorithm::Sha256,
            FsverityBlockSize::new(4096)?,
            FsveritySalt::empty(),
            FsveritySignature::new(&[0x30, 2, 5, 0])?,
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
    }
    Ok(())
}

/// # Errors
/// Returns fixture, independent DAX flag encoding, remount or read failures.
/// # Panics
/// Fails if fs-verity enablement publishes a DAX/verity inode or issues any storage effect.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions verify the incompatible feature transition and unchanged durable storage"
)]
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
