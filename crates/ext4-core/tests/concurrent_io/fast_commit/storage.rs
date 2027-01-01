//! Inode images whose flags, storage or declared fields differ from the last full commit.
use super::special::{install_special, raw_inode, replay_both_ways};
use super::*;

/// Flag that stores file contents in the inode body.
const INLINE: u32 = 0x1000_0000;
/// Flag that maps file contents through an extent tree.
const EXTENTS: u32 = 0x8_0000;

/// Replaces the flags of an inode image.
/// # Errors
/// Returns field bounds.
fn set_flags(image: &mut [u8], flags: u32) -> Result<()> {
    put(image, 36, &flags.to_le_bytes())
}

/// Finds the first free block after the fixture's own allocations.
/// # Errors
/// Returns malformed bitmap coordinates or a full group.
fn free_block(disk: &Disk) -> Result<u32> {
    for block in 900..4000 {
        if !allocated(disk, block)? {
            return Ok(block);
        }
    }
    Err(Error::NoSpace)
}

/// Adds a user attribute to the file that the tests replay.
/// # Errors
/// Returns mutation failures.
fn attach(fixture: &mut Fixture, name: &[u8], value: &[u8]) -> Result<()> {
    let file = fixture.a;
    fixture.mutate(|pass| {
        let node = pass.node(NodeId::File(file))?;
        pass.set_xattr(
            node,
            XattrName::new(XattrNamespace::User, name)?,
            XattrValue::new(value)?,
        )
    })
}

/// Reads a user attribute of the file that the tests replay.
/// # Errors
/// Returns read failures or a missing attribute.
fn attached(fixture: &mut Fixture, name: &[u8]) -> Result<Vec<u8>> {
    let file = fixture.a;
    let value = fixture
        .read(|pass| {
            pass.read_xattr(
                NodeId::File(file),
                &XattrName::new(XattrNamespace::User, name)?,
            )
        })?
        .ok_or(Error::InvalidXattr)?;
    Ok(value.bytes().to_vec())
}

/// Reads the whole file that the tests replay.
/// # Errors
/// Returns read failures.
fn contents(fixture: &mut Fixture, length: usize) -> Result<Vec<u8>> {
    let file = fixture.a;
    let mut bytes = vec![0; length];
    let read = fixture.read(|pass| pass.read_file(file, FileOffset::ZERO, &mut bytes))?;
    assert_eq!(read, ReadBytes::from_usize(length));
    Ok(bytes)
}

/// Requires a mount to refuse the log before it writes anything.
/// # Errors
/// Returns fixture failures.
fn refused(fixture: &mut Fixture, records: &[(u16, &[u8])]) -> Result<()> {
    install_delta(fixture, records)?;
    fixture.disk.storage_effects = 0;
    assert_eq!(
        fixture.disk.mount(MountAccess::ReadWrite).map(|_| ()),
        Err(Error::UnsupportedJournal)
    );
    assert_eq!(fixture.disk.storage_effects, 0);
    Ok(())
}

/// Gives the file an empty extent root, as a creation leaves it before the first write.
/// # Errors
/// Returns coordinates or checksum failures.
fn empty_file(fixture: &mut Fixture, inode: u32) -> Result<()> {
    let mut root = [0; 60];
    put(&mut root, 0, &[0x0a, 0xf3, 0, 0, 4, 0])?;
    let flags = fixture_u32(raw_inode(&fixture.disk, inode)?, 32)?;
    edit_inode(
        &mut fixture.disk,
        inode,
        Some(flags & !INLINE | EXTENTS),
        &[(4, &[0; 4]), (28, &[0; 4]), (40, &root), (160, &[0; 96])],
    )
}

/// `chattr` on an open volume logs the file with its new flags.
#[test]
fn changed_policy_flags_are_replayed() -> Result<()> {
    for policy in [0x8_u32, 0x10, 0x20, 0x40, 0x80, 0x8000] {
        for set in [true, false] {
            let mut fixture = Fixture::new()?;
            let inode = NodeId::File(fixture.a).inode().as_u32();
            let before = contents(&mut fixture, 1)?;
            let plain = fixture_u32(raw_inode(&fixture.disk, inode)?, 32)?;
            let (old, new) = if set {
                (plain, plain | policy)
            } else {
                (plain | policy, plain)
            };
            edit_inode(&mut fixture.disk, inode, Some(old), &[])?;
            let mut image = inode_operand(&fixture.disk, NodeId::File(fixture.a))?;
            set_flags(&mut image, new)?;
            let charge = fixture_u32(raw_inode(&fixture.disk, inode)?, 28)?;
            for _ in 0..2 {
                install_delta(&mut fixture, &[(6, &image)])?;
                replay_both_ways(&mut fixture)?;
                let record = raw_inode(&fixture.disk, inode)?;
                assert_eq!(fixture_u32(record, 32)?, new, "{policy:#x} {set}");
                assert_eq!(fixture_u32(record, 28)?, charge);
                assert_eq!(contents(&mut fixture, 1)?, before);
            }
        }
    }
    Ok(())
}

/// Encryption, verity, casefolding, the attribute-value role and block maps never change in a log.
#[test]
fn flags_that_change_the_meaning_of_contents_are_refused() -> Result<()> {
    for changed in [0x800_u32, 0x10_0000, 0x20_0000, 0x4000_0000, EXTENTS] {
        let mut fixture = Fixture::new()?;
        let mut image = inode_operand(&fixture.disk, NodeId::File(fixture.a))?;
        let flags = fixture_u32(&image, 36)?;
        set_flags(&mut image, flags ^ changed)?;
        refused(&mut fixture, &[(6, &image)])?;
    }
    Ok(())
}

/// A small file that outgrew its inode is logged with the blocks that took over its contents.
#[test]
fn inline_contents_move_to_logged_blocks() -> Result<()> {
    for keep in [false, true] {
        let mut fixture = inline_fixture()?;
        let inode = NodeId::File(fixture.a).inode().as_u32();
        if keep {
            attach(&mut fixture, b"keep", b"kept")?;
        }
        let inline = inline_file_operand(
            &fixture,
            inode,
            &[0x59; 80],
            keep.then_some(b"kept".as_slice()),
        )?;
        install_delta(&mut fixture, &[(6, &inline)])?;
        fixture.remount()?;
        let free = fixture_u32(&fixture.disk.filesystem, 1036)?;
        let block = free_block(&fixture.disk)?;
        let start = usize::try_from(block)
            .map_err(|_| Error::DeviceRange)?
            .checked_mul(4096)
            .ok_or(Error::DeviceRange)?;
        put(&mut fixture.disk.filesystem, start, &[0x6b; 4096])?;
        let mut image = inline.clone();
        image.truncate(164);
        let flags = fixture_u32(&image, 36)?;
        set_flags(&mut image, flags & !INLINE | EXTENTS)?;
        put(&mut image, 8, &4096_u32.to_le_bytes())?;
        let add = added_block(inode, 0, block)?;
        for _ in 0..2 {
            install_delta(&mut fixture, &[(1, &add), (6, &image)])?;
            replay_both_ways(&mut fixture)?;
            assert_eq!(contents(&mut fixture, 4096)?, [0x6b; 4096]);
            assert!(allocated(&fixture.disk, block)?);
            assert_eq!(
                fixture_u32(&fixture.disk.filesystem, 1036)?,
                free.checked_sub(1).ok_or(Error::DeviceRange)?
            );
            let record = raw_inode(&fixture.disk, inode)?;
            assert_eq!(fixture_u32(record, 28)?, 8);
            let body = record.get(160..).ok_or(Error::DeviceRange)?;
            if keep {
                // One user entry, and the terminator right after its name.
                assert_eq!(body.get(4..6), Some([4, 1].as_slice()));
                assert_eq!(body.get(24..28), Some([0; 4].as_slice()));
                assert_eq!(attached(&mut fixture, b"keep")?, b"kept");
            } else {
                assert!(body.iter().all(|byte| *byte == 0));
            }
        }
    }
    Ok(())
}

/// The first small write turns an empty mapped file into an inline one. A resize before it leaves
/// a hole record behind.
#[test]
fn empty_files_gain_inline_contents() -> Result<()> {
    for resized in [false, true] {
        let mut fixture = inline_fixture()?;
        let inode = NodeId::File(fixture.a).inode().as_u32();
        let image = inline_file_operand(&fixture, inode, &[0x59; 80], None)?;
        empty_file(&mut fixture, inode)?;
        let free = fixture_u32(&fixture.disk.filesystem, 1036)?;
        let mut hole = [0; 12];
        put(&mut hole, 0, &inode.to_le_bytes())?;
        put(&mut hole, 8, &1_u32.to_le_bytes())?;
        let records: &[(u16, &[u8])] = if resized {
            &[(2, &hole), (6, &image)]
        } else {
            &[(6, &image)]
        };
        for _ in 0..2 {
            install_delta(&mut fixture, records)?;
            replay_both_ways(&mut fixture)?;
            assert_eq!(contents(&mut fixture, 80)?, [0x59; 80]);
            let record = raw_inode(&fixture.disk, inode)?;
            assert_eq!(fixture_u32(record, 32)? & (INLINE | EXTENTS), INLINE);
            assert_eq!(fixture_u32(record, 28)?, 0);
            assert_eq!(fixture_u32(&fixture.disk.filesystem, 1036)?, free);
        }
    }
    Ok(())
}

/// Inline contents leave no place for blocks, whether the file still has them or the log adds them.
#[test]
fn inline_contents_never_strand_blocks() -> Result<()> {
    for logged in [false, true] {
        let mut fixture = inline_fixture()?;
        let inode = NodeId::File(fixture.a).inode().as_u32();
        let image = inline_file_operand(&fixture, inode, &[0x59; 80], None)?;
        empty_file(&mut fixture, inode)?;
        let add = added_block(inode, 0, free_block(&fixture.disk)?)?;
        if !logged {
            let mut mapped = inode_operand(&fixture.disk, NodeId::File(fixture.a))?;
            put(&mut mapped, 8, &4096_u32.to_le_bytes())?;
            install_delta(&mut fixture, &[(1, &add), (6, &mapped)])?;
            fixture.remount()?;
        }
        let records: &[(u16, &[u8])] = if logged {
            &[(1, &add), (6, &image)]
        } else {
            &[(6, &image)]
        };
        refused(&mut fixture, records)?;
    }
    Ok(())
}

/// Linux declares more extra fields when it updates an old inode. Attributes in the inode move back.
#[test]
fn declared_fields_can_grow() -> Result<()> {
    for attributes in 0..3_usize {
        let mut fixture = Fixture::new()?;
        let inode = NodeId::File(fixture.a).inode().as_u32();
        let names = [b"one".as_slice(), b"second"];
        let values = [b"first value".as_slice(), b"2"];
        for (name, value) in names.iter().zip(values).take(attributes) {
            attach(&mut fixture, name, value)?;
        }
        let image = inode_operand(&fixture.disk, NodeId::File(fixture.a))?;
        assert_eq!(image.len(), 164);
        shrink_fields(&mut fixture.disk, inode)?;
        fixture.remount()?;
        for (name, value) in names.iter().zip(values).take(attributes) {
            assert_eq!(attached(&mut fixture, name)?, value);
        }
        for _ in 0..2 {
            install_delta(&mut fixture, &[(6, &image)])?;
            replay_both_ways(&mut fixture)?;
            let record = raw_inode(&fixture.disk, inode)?;
            assert_eq!(record.get(128..130), Some([32, 0].as_slice()));
            for (name, value) in names.iter().zip(values).take(attributes) {
                assert_eq!(attached(&mut fixture, name)?, value);
            }
        }
    }
    Ok(())
}

/// Special inodes carry extra fields as well.
#[test]
fn declared_fields_of_special_inodes_can_grow() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let inode = install_special(&mut fixture, b"pipe", 0x1000, 0)?;
    let image = later_image(&fixture.disk, inode, 1, 0)?;
    shrink_fields(&mut fixture.disk, inode)?;
    install_delta(&mut fixture, &[(6, &image)])?;
    replay_both_ways(&mut fixture)?;
    let record = raw_inode(&fixture.disk, inode)?;
    assert_eq!(record.get(128..130), Some([32, 0].as_slice()));
    Ok(())
}

/// The log does not say where an attribute went that no longer fits.
#[test]
fn growth_without_room_for_attributes_is_refused() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let inode = NodeId::File(fixture.a).inode().as_u32();
    let image = inode_operand(&fixture.disk, NodeId::File(fixture.a))?;
    // One entry with a five-byte name and a 68-byte value fills the 100-byte body exactly.
    let mut body = [0x33; 100];
    put(&mut body, 0, &0xea02_0000_u32.to_le_bytes())?;
    put(&mut body, 4, &[5, 1, 28, 0])?;
    put(&mut body, 8, &[0; 24])?;
    put(&mut body, 12, &68_u32.to_le_bytes())?;
    put(&mut body, 20, b"large")?;
    edit_inode(
        &mut fixture.disk,
        inode,
        None,
        &[(128, &28_u16.to_le_bytes()), (156, &body)],
    )?;
    fixture.remount()?;
    assert_eq!(attached(&mut fixture, b"large")?, [0x33; 68]);
    refused(&mut fixture, &[(6, &image)])
}

/// Rewrites a record the way a system with 28 bytes of extra fields would have left it.
/// # Errors
/// Returns coordinates, a body without spare room or checksum failures.
fn shrink_fields(disk: &mut Disk, inode: u32) -> Result<()> {
    let old = raw_inode(disk, inode)?
        .get(160..256)
        .ok_or(Error::DeviceRange)?
        .to_vec();
    let mut body = [0; 100];
    if fixture_u32(&old, 0)? == 0xea02_0000 {
        // Entries move forward by one word while the values stay where they are.
        put(&mut body, 4, old.as_slice())?;
        let mut at = 4_usize;
        put(&mut body, 0, &0xea02_0000_u32.to_le_bytes())?;
        let mut entries = old.get(4..).ok_or(Error::DeviceRange)?;
        while let Some(header) = entries.first_chunk::<16>() {
            if header.starts_with(&[0; 4]) {
                break;
            }
            let [name, _, low, high, ..] = *header;
            let length = usize::from(name)
                .checked_add(19)
                .ok_or(Error::DeviceRange)?
                & !3;
            put(
                &mut body,
                at,
                entries.get(..length).ok_or(Error::DeviceRange)?,
            )?;
            let offset = u16::from_le_bytes([low, high]);
            if offset != 0 {
                put(
                    &mut body,
                    at.checked_add(2).ok_or(Error::DeviceRange)?,
                    &offset
                        .checked_add(4)
                        .ok_or(Error::DeviceRange)?
                        .to_le_bytes(),
                )?;
            }
            at = at.checked_add(length).ok_or(Error::DeviceRange)?;
            entries = entries.get(length..).ok_or(Error::DeviceRange)?;
        }
        put(&mut body, at, &[0; 4])?;
    }
    edit_inode(
        disk,
        inode,
        None,
        &[(128, &28_u16.to_le_bytes()), (156, &body)],
    )
}
