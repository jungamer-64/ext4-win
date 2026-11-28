//! Format and checksum checks that precede storage effects and mount authority.

use super::{durability::durable_label_change, *};

/// # Errors
/// Propagates fixture mount or truncated independent superblock-vector failure.
/// # Panics
/// Fails if a committed feature observation loses a declared mask or changes its on-disk domain.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions compare independently decoded on-disk flags against the mounted observation"
)]
fn committed_feature_observation_matches_independent_superblock_fields() -> Result<()> {
    let fixture = Fixture::new()?;
    let features = fixture.epoch.features();
    for (offset, actual) in [
        (1116, features.compatible.bits()),
        (1120, features.incompatible.bits()),
        (1124, features.read_only_compatible.bits()),
    ] {
        let encoded: [u8; 4] = fixture
            .disk
            .filesystem
            .get(offset..offset + 4)
            .ok_or(Error::DeviceRange)?
            .try_into()
            .map_err(|_| Error::DeviceRange)?;
        assert_eq!(actual, u32::from_le_bytes(encoded));
    }
    Ok(())
}

/// # Errors
/// Returns fixture construction or geometry failures.
/// # Panics
/// Fails if corrupted ownership or allocation can reach mount publication or a storage effect.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions verify rejection before any mount write or flush"
)]
fn persisted_metadata_checksums_precede_mount_authority() -> Result<()> {
    let fixture = Fixture::new()?;
    let inode = fixture_inode_offset(&fixture.disk, NodeId::File(fixture.a))?;
    let block_bitmap = usize::try_from(fixture_u32(&fixture.disk.filesystem, 4096)?)
        .map_err(|_| Error::ArithmeticOverflow)?
        .checked_mul(4096)
        .ok_or(Error::ArithmeticOverflow)?;
    let inode_bitmap = usize::try_from(fixture_u32(&fixture.disk.filesystem, 4100)?)
        .map_err(|_| Error::ArithmeticOverflow)?
        .checked_mul(4096)
        .ok_or(Error::ArithmeticOverflow)?;
    let slot = usize::try_from(
        NodeId::File(fixture.a)
            .inode()
            .as_u32()
            .checked_sub(1)
            .ok_or(Error::InvalidInode)?,
    )
    .map_err(|_| Error::ArithmeticOverflow)?;
    for (offset, mask) in [
        (inode.checked_add(2).ok_or(Error::ArithmeticOverflow)?, 1_u8),
        (inode.checked_add(124).ok_or(Error::ArithmeticOverflow)?, 1),
        (block_bitmap, 1),
        (
            inode_bitmap
                .checked_add(slot / 8)
                .ok_or(Error::ArithmeticOverflow)?,
            1_u8.checked_shl(u32::try_from(slot % 8).map_err(|_| Error::ArithmeticOverflow)?)
                .ok_or(Error::ArithmeticOverflow)?,
        ),
    ] {
        let mut disk = Disk {
            filesystem: fixture.disk.filesystem.to_vec(),
            journal: fixture.disk.journal.to_vec(),
            storage_effects: 0,
            fail_next_flush: false,
        };
        *disk.filesystem.get_mut(offset).ok_or(Error::DeviceRange)? ^= mask;
        assert_eq!(
            disk.mount(MountAccess::ReadWrite).err(),
            Some(Error::ChecksumMismatch),
            "offset={offset}"
        );
        assert_eq!(disk.storage_effects, 0, "offset={offset}");
    }
    Ok(())
}

/// # Errors
/// Returns fixture construction, geometry or cache allocation failures.
/// # Panics
/// Fails if a disk inode can confer read or mutation authority without its checksum.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions exercise ordinary read and mutation boundaries after a corrupt storage read"
)]
fn persisted_inode_checksums_precede_access_and_mutation() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let a = fixture.a;
    let offset = fixture_inode_offset(&fixture.disk, NodeId::File(a))?
        .checked_add(2)
        .ok_or(Error::ArithmeticOverflow)?;
    *fixture
        .disk
        .filesystem
        .get_mut(offset)
        .ok_or(Error::DeviceRange)? ^= 1;
    fixture.cache = MetadataCache::try_new(&fixture.epoch)?;
    assert_eq!(
        fixture.read(|pass| pass.load_access(NodeId::File(a))).err(),
        Some(Error::ChecksumMismatch)
    );
    let effects = fixture.disk.storage_effects;
    assert_eq!(
        fixture
            .mutate(|pass| {
                let file = pass.file(a)?;
                pass.write_file_range(file, FileOffset::ZERO, b"replacement")
            })
            .err(),
        Some(Error::ChecksumMismatch)
    );
    assert_eq!(fixture.disk.storage_effects, effects);
    Ok(())
}

/// # Errors
/// Returns fixture construction or wire-field range failures.
/// # Panics
/// Fails if clearing a required JBD2 CRC permits recovery or any storage effect.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions exercise the external journal probe and mount protocol on an independently generated journal"
)]
fn journal_checksum_zero_does_not_disable_authentication() -> Result<()> {
    let mut disk = Disk::fixture();
    disk.journal
        .get_mut(4348..4352)
        .ok_or(Error::DeviceRange)?
        .fill(0);
    assert_eq!(
        disk.mount(MountAccess::ReadWrite).err(),
        Some(Error::ChecksumMismatch)
    );
    assert_eq!(disk.storage_effects, 0);
    Ok(())
}

/// # Errors
/// Propagates fixture setup, durable commit preparation or unexpected mount failures.
/// # Panics
/// Fails if corrupt commit recovery modifies either device or publishes a successful mount.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions compare recovery results and both complete media images"
)]
fn active_commit_checksum_failure_preserves_the_log() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (_ticket, durable) = durable_label_change(&mut fixture)?;
    drop(durable);
    let active_journal = fixture.disk.journal.clone();
    let sequence = active_journal.get(4120..4124).ok_or(Error::DeviceRange)?;
    let commit = fixture
        .disk
        .journal
        .as_chunks_mut::<4096>()
        .0
        .iter_mut()
        .find(|block| {
            block.get(..8) == Some([0xc0, 0x3b, 0x39, 0x98, 0, 0, 0, 2].as_slice())
                && block.get(8..12) == Some(sequence)
        })
        .ok_or(Error::JournalCorrupt)?;
    *commit.get_mut(16).ok_or(Error::DeviceRange)? ^= 1;
    let filesystem = fixture.disk.filesystem.clone();
    let damaged_journal = fixture.disk.journal.clone();
    let effects = fixture.disk.storage_effects;
    for access in [
        MountAccess::ReadWrite,
        MountAccess::ReadOnly {
            recovery: ReadOnlyRecovery::Replay,
        },
    ] {
        assert_eq!(
            fixture.disk.mount(access).err(),
            Some(Error::ChecksumMismatch)
        );
        assert_eq!(fixture.disk.storage_effects, effects);
        assert_eq!(fixture.disk.filesystem, filesystem);
        assert_eq!(fixture.disk.journal, damaged_journal);
    }
    fixture.disk.journal = active_journal;
    let (_, epoch, _, _) = fixture.disk.mount(MountAccess::ReadWrite)?.into_parts();
    assert_eq!(
        epoch.identity().label(),
        Ext4VolumeLabel::new(b"committed")?
    );
    Ok(())
}

/// # Errors
/// Returns fixture encoding failures.
/// # Panics
/// Fails if an unsupported format selector reaches journal replay or mount writes.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions check mount rejection and absence of external storage effects"
)]
fn mount_rejects_unsupported_format_selectors_before_storage_effects() -> Result<()> {
    for (offset, bytes) in [(1100, [2, 0, 0, 0].as_slice()), (1397, [2].as_slice())] {
        let mut disk = Disk::fixture();
        for (target, byte) in disk.filesystem.iter_mut().skip(offset).zip(bytes) {
            *target = *byte;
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
        assert_eq!(
            disk.mount(MountAccess::ReadWrite).err(),
            Some(Error::UnsupportedWriteFeature)
        );
        assert_eq!(disk.storage_effects, 0);
    }
    Ok(())
}

/// # Errors
/// Returns a malformed fixture range.
/// # Panics
/// Fails if an unsupported inode layout reaches mount publication or media effects.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions observe layout rejection across distinct mount and checksum-rescue protocols"
)]
fn mount_requires_linux_inode_layout_before_recovery() -> Result<()> {
    for (creator_os, access, checksum_damage) in [
        (1_u32, MountAccess::ReadWrite, 0_u32),
        (u32::MAX, MountAccess::ReadWrite, 0),
        (
            1,
            MountAccess::ReadOnly {
                recovery: ReadOnlyRecovery::Replay,
            },
            0,
        ),
        (
            1,
            MountAccess::ReadOnly {
                recovery: ReadOnlyRecovery::NoLoad,
            },
            0,
        ),
        (1, MountAccess::ReadWrite, 1),
        (
            1,
            MountAccess::ReadOnly {
                recovery: ReadOnlyRecovery::Memory {
                    limit: RecoveryMemoryLimit::DEFAULT,
                },
            },
            1,
        ),
    ] {
        let mut disk = Disk::fixture();
        // s_creator_os is a format selector independent of feature masks and checksum validity.
        for (target, byte) in disk
            .filesystem
            .iter_mut()
            .skip(1096)
            .zip(creator_os.to_le_bytes())
        {
            *target = byte;
        }
        let checksum = fixture_crc32c(
            u32::MAX,
            disk.filesystem.get(1024..2044).ok_or(Error::DeviceRange)?,
        ) ^ checksum_damage;
        for (target, byte) in disk
            .filesystem
            .iter_mut()
            .skip(2044)
            .zip(checksum.to_le_bytes())
        {
            *target = byte;
        }
        assert_eq!(
            disk.mount(access).err(),
            Some(Error::UnsupportedCreatorOs),
            "creator_os={creator_os}, access={access:?}, checksum_damage={checksum_damage}"
        );
        assert_eq!(disk.storage_effects, 0);
    }
    Ok(())
}
