use super::*;

/// # Errors
/// Returns a rejected independent block-list transcript.
/// # Panics
/// Fails if valid empty allocation or ordered physical blocks cannot be observed.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "independent transcripts verify allocation observations rather than parser setup"
)]
fn block_queries_preserve_empty_and_ordered_allocation() -> TaskResult<()> {
    let banner = b"debugfs 1.47.2 (1-Jan-2025)\n";
    assert!(decode_debugfs_block_sequence(b"\n", banner)?.is_empty());
    assert_eq!(
        decode_debugfs_block_sequence(b"123 456 124 \n", banner)?,
        vec![123, 456, 124]
    );
    Ok(())
}

/// # Panics
/// Fails if failed lookups, partial output, or unrepresentable block numbers establish allocation.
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

/// An empty listing or a failed read cannot substitute for an explicit missing-key result.
///
/// # Errors
///
/// Returns an error when independent oracle output is misclassified.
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

/// # Errors
/// Returns fixture construction or stat/dump interpretation failure.
/// # Panics
/// Fails if storage padding changes file content or a dump length lacks independent evidence.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions compare independent stat and dump vectors with logical EOF"
)]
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

/// # Errors
/// Returns decimal stat parsing or dump interpretation failure.
/// # Panics
/// Fails if numeric prefixes or unsupported storage lengths satisfy exact file observations.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions cover exact stat values and malformed external observations"
)]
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
///
/// # Panics
///
/// Panics if serialization changes debugfs block-list semantics.
#[test]
fn debugfs_block_range_serialization_preserves_ordered_runs() {
    let serialized = comma_separated_blocks(&[4, 5, 6, 9, 11, 12]);
    assert!(serialized.is_ok(), "ordered block list must serialize");
    assert_eq!(serialized.ok().as_deref(), Some("4-6,9,11-12"));
    assert!(comma_separated_blocks(&[]).is_err());
}

/// # Errors
/// Returns a misclassified independent stat transcript.
/// # Panics
/// Fails if an incomplete lookup or a command failure can establish file absence.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions compare exact file lookup diagnostics"
)]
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
