#![expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#![expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]

use super::*;

#[test]
fn block_queries_preserve_empty_and_ordered_allocation() -> TaskResult<()> {
    let banner = b"debugfs 1.47.2 (1-Jan-2025)\n";
    assert!(decode_debugfs_block_sequence(b"\n", banner)?.is_empty());
    assert_eq!(
        decode_debugfs_block_sequence(b"123 456 124 \n", banner)?,
        vec![123, 456, 124]
    );
    Ok(())
}

#[test]
fn block_queries_reject_incomplete_observations() {
    let banner = b"debugfs 1.47.2 (1-Jan-2025)\n";
    for (stdout, stderr) in [
        (b"".as_slice(), b"".as_slice()),
        (
            b"\n",
            b"debugfs 1.47.2 (1-Jan-2025)\n/file: File not found by ext2_lookup \n",
        ),
        (
            b"123\n",
            b"debugfs 1.47.2 (1-Jan-2025)\nblocks: Input/output error\n",
        ),
        (b"123 invalid 456\n", banner.as_slice()),
        (b"18446744073709551616\n", banner),
        (b"\xff", banner),
    ] {
        assert!(decode_debugfs_block_sequence(stdout, stderr).is_err());
    }
}

/// Prompts e2fsck prints under `-n` while still exiting successfully.
#[test]
fn declined_repairs_are_defects_and_optimizations_are_not() -> TaskResult<()> {
    let clean = "Pass 5: Checking group summary information\nimage: 11/16 files (0.0% non-contiguous), 40/64 blocks\n";
    require_no_declined_repair(clean, "clean")?;
    let narrow = "Inode 12 extent tree (at level 1) could be shorter.  Optimize? no\n\n";
    require_no_declined_repair(&format!("{narrow}{clean}"), "narrow")?;
    for defect in [
        "Group descriptor 0 marked uninitialized without feature set.\nFix? no\n\n",
        "Free inodes count wrong (4085, counted=4084).\nFix? no\n\n",
        "Unattached zero-length inode 13.  Clear? no\n\n",
    ] {
        assert!(require_no_declined_repair(&format!("{narrow}{defect}{clean}"), "defect").is_err());
    }
    Ok(())
}

/// An empty listing or a failed read cannot substitute for an explicit missing-key result.
#[test]
fn xattr_absence_requires_an_explicit_completed_lookup() -> TaskResult<()> {
    let banner = "debugfs 9.8.7 (test oracle)\n";
    let missing = "ea_get: Extended attribute key not found while getting extended attribute\n";
    let absent = format!("{banner}{missing}");
    require_debugfs_xattr_missing(b"", absent.as_bytes())?;
    for diagnostics in [
        banner.to_owned(),
        format!(
            "{banner}ea_get: Extended attribute block checksum does not match block while getting extended attribute\n"
        ),
        format!("{banner}/linked.bin: File not found by ext2_lookup\n"),
        format!("{banner}{missing}unexpected extra error\n"),
        missing.to_owned(),
    ] {
        if require_debugfs_xattr_missing(b"", diagnostics.as_bytes()).is_ok() {
            return Err(io::Error::other("oracle failure was accepted as an absent xattr").into());
        }
    }
    for value in [
        b"user.ext4win.interop (0)\n".as_slice(),
        b"\n",
        missing.as_bytes(),
    ] {
        if require_debugfs_xattr_missing(value, absent.as_bytes()).is_ok() {
            return Err(
                io::Error::other("oracle value output was accepted as an absent xattr").into(),
            );
        }
    }
    Ok(())
}

#[test]
fn debugfs_inline_dumps_expose_only_logical_file_bytes() -> TaskResult<()> {
    for (size, capacity) in [(0, 60), (7, 60), (60, 60), (65, 80)] {
        let stat = format!(
            "Inode: 12 Type: regular Flags: 0x10000000\n\
             User: 1000 Group: 1000 Size: {size}\n\
             Links: 1 Blockcount: 0\n\
             Fragment: Address: 0 Number: 0 Size: 0\n\
             Size of inline data: {capacity}\n"
        );
        let mut dump = vec![0x42; capacity];
        dump.get_mut(..size)
            .ok_or_else(|| io::Error::other("fixture payload exceeds capacity"))?
            .fill(0x71);
        let expected = vec![0x71; size];
        assert_eq!(debugfs_file_content(&stat, &dump)?, expected);
        assert_eq!(debugfs_file_content(&stat, &expected)?, expected);
        assert!(debugfs_file_content(&stat, &vec![0x71; capacity + 1]).is_err());
        if size < capacity {
            assert!(debugfs_file_content(&stat, &vec![0x71; capacity - 1]).is_err());
        }
    }
    Ok(())
}

#[test]
fn debugfs_file_observations_require_exact_metadata_and_complete_dumps() -> TaskResult<()> {
    let stat = "Inode: 12 Type: regular\nUser: 0 Group: 0 Size: 7\nLinks: 1 Blockcount: 8\n";
    assert_eq!(debugfs_file_content(stat, b"PAYLOAD")?, b"PAYLOAD");
    assert!(debugfs_file_content(stat, b"PAYLOA").is_err());
    assert!(debugfs_file_content(stat, b"PAYLOAD!").is_err());
    assert!(debugfs_file_content(stat, &[0; 60]).is_err());
    for inline in ["6", "invalid"] {
        assert!(
            debugfs_file_content(
                &format!("{stat}Size of inline data: {inline}\n"),
                b"PAYLOAD"
            )
            .is_err()
        );
    }
    let longer = "Inode: 12 Type: regular\nUser: 0 Group: 0 Size: 70\nLinks: 10 Blockcount: 8\n";
    assert_eq!(debugfs_stat_count(longer, "Size:")?, 70);
    assert_eq!(debugfs_stat_count(longer, "Links:")?, 10);
    assert!(debugfs_file_content(longer, b"PAYLOAD").is_err());
    for malformed in ["", "Size:", "Size: invalid", "Size: -1"] {
        assert!(debugfs_stat_count(malformed, "Size:").is_err());
    }
    Ok(())
}

/// Ordered block lists retain discontinuities while compacting adjacent runs.
#[test]
fn debugfs_block_range_serialization_preserves_ordered_runs() {
    let serialized = comma_separated_blocks(&[4, 5, 6, 9, 11, 12]);
    assert!(serialized.is_ok(), "ordered block list must serialize");
    assert_eq!(serialized.ok().as_deref(), Some("4-6,9,11-12"));
    assert!(comma_separated_blocks(&[]).is_err());
}

#[test]
fn stat_requires_a_completed_lookup() -> TaskResult<()> {
    let banner = "debugfs 1.47.2 (1-Jan-2025)\n";
    let missing = format!("{banner}/gone: File not found by ext2_lookup \n");
    assert!(!debugfs_stat_exists("/gone", b"", missing.as_bytes())?);
    assert!(debugfs_stat_exists(
        "/present",
        b"Inode: 12 Type: regular\n",
        banner.as_bytes()
    )?);
    for diagnostics in [
        banner.to_owned(),
        format!("{banner}/gone: Input/output error\n"),
        format!("{missing}extra error\n"),
    ] {
        assert!(debugfs_stat_exists("/gone", b"", diagnostics.as_bytes()).is_err());
    }
    assert!(debugfs_stat_exists("/different", b"", missing.as_bytes()).is_err());
    assert!(debugfs_stat_exists("/gone", b"Inode: 12\n", missing.as_bytes()).is_err());
    Ok(())
}
