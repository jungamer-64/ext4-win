//! Execute the shipped command boundaries without administrative credentials or live media.
use std::process::Command;

/// # Errors
/// Reports process startup failure separately from an unexpected command exit.
/// # Panics
/// A malformed target must fail before discovery even with a dry run.
#[expect(
    clippy::panic_in_result_fn,
    reason = "test assertions check process output, while startup errors go directly to the harness"
)]
#[test]
fn scheduled_trim_needs_a_filesystem_uuid() -> std::io::Result<()> {
    let program = env!("CARGO_BIN_EXE_fstrim");
    let help = Command::new(program).arg("--help").output()?;
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--uuid"));
    let invalid = Command::new(program)
        .args(["-n", "--uuid", "X:"])
        .output()?;
    assert_eq!(invalid.status.code(), Some(1));
    assert!(invalid.stdout.is_empty());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("invalid filesystem UUID"));
    Ok(())
}

/// # Errors
/// Propagates failure to execute a separately built command.
/// # Panics
/// No invalid mode or attribute may reach the file operation.
#[expect(
    clippy::panic_in_result_fn,
    reason = "the process status and streams are asserted independently of spawn errors"
)]
#[test]
fn file_commands_validate_before_submission() -> std::io::Result<()> {
    for (program, args, message, status) in [
        (
            env!("CARGO_BIN_EXE_chmod"),
            ["u+q", "absent"],
            "invalid chmod mode",
            1,
        ),
        (
            env!("CARGO_BIN_EXE_chattr"),
            ["+Fi", "absent"],
            "unsupported option or attribute",
            1,
        ),
        (
            env!("CARGO_BIN_EXE_quota"),
            ["-ug", "absent"],
            "exactly one of",
            1,
        ),
        (
            env!("CARGO_BIN_EXE_repquota"),
            ["-a", "absent"],
            "conflicts",
            1,
        ),
        (
            env!("CARGO_BIN_EXE_setquota"),
            ["-Pc", "absent"],
            "requires -b",
            1,
        ),
        (
            env!("CARGO_BIN_EXE_lsattr"),
            ["-Q", "absent"],
            "unknown option",
            1,
        ),
        (
            env!("CARGO_BIN_EXE_stat"),
            ["-Q", "absent"],
            "unknown option",
            1,
        ),
        (
            env!("CARGO_BIN_EXE_chown"),
            ["+1001:", "absent"],
            "login group requires --passwd",
            1,
        ),
        (
            env!("CARGO_BIN_EXE_chgrp"),
            ["1:2", "absent"],
            "expected a group",
            1,
        ),
        (
            env!("CARGO_BIN_EXE_dumpe2fs"),
            ["-osuperblock=x", "absent"],
            "invalid extended option",
            1,
        ),
        (
            env!("CARGO_BIN_EXE_getfacl"),
            ["-L", "absent"],
            "unknown option",
            2,
        ),
        (
            env!("CARGO_BIN_EXE_setfacl"),
            ["-mu:5:rwz", "absent"],
            "invalid",
            2,
        ),
        (
            env!("CARGO_BIN_EXE_getfattr"),
            ["-ehex", "--only-values"],
            "requires -n",
            1,
        ),
        (
            env!("CARGO_BIN_EXE_setfattr"),
            ["-xsecurity.selinux", "absent"],
            "unsupported or reserved attribute",
            1,
        ),
    ] {
        let help = Command::new(program).arg("--help").output()?;
        assert!(help.status.success());
        assert!(String::from_utf8_lossy(&help.stdout).contains("Usage:"));
        let invalid = Command::new(program).args(args).output()?;
        assert_eq!(invalid.status.code(), Some(status));
        assert!(invalid.stdout.is_empty());
        let errors = String::from_utf8_lossy(&invalid.stderr);
        assert!(errors.contains(message), "{program}: {errors}");
    }
    Ok(())
}

/// # Errors
/// Returns errors starting the command in the test environment.
/// # Panics
/// Failed lookups must not terminate processing of later operands.
#[expect(
    clippy::panic_in_result_fn,
    reason = "both file diagnostics and the aggregate exit code belong to this CLI contract"
)]
#[test]
fn chmod_continues_after_a_failed_lookup() -> std::io::Result<()> {
    let output = Command::new(env!("CARGO_BIN_EXE_chmod"))
        .args(["-x", "Cargo.toml/first", "Cargo.toml/second"])
        .output()?;
    let errors = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(errors.contains("first") && errors.contains("second"));
    Ok(())
}

/// Places one little-endian value or byte string in an image.
fn place(image: &mut [u8], offset: usize, bytes: &[u8]) {
    for (target, byte) in image.iter_mut().skip(offset).zip(bytes) {
        *target = *byte;
    }
}

/// Runs the report on an image file that exists only for this call.
/// # Errors
/// Reports a failed write, startup or cleanup.
fn dump(name: &str, image: &[u8]) -> std::io::Result<(Option<i32>, String, String)> {
    let path = std::env::temp_dir().join(format!("ext4ctl-{}-{name}", std::process::id()));
    std::fs::write(&path, image)?;
    let output = Command::new(env!("CARGO_BIN_EXE_dumpe2fs"))
        .arg(&path)
        .output();
    std::fs::remove_file(&path)?;
    let output = output?;
    Ok((
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

/// The UUIDs, descriptors and their checksums come from filesystems made by e2fsprogs.
/// # Errors
/// Reports a failed fixture write or process startup.
/// # Panics
/// Both checksum kinds, derived free ranges and damage reports must follow the format.
#[expect(
    clippy::panic_in_result_fn,
    reason = "report text is asserted separately from fixture and process errors"
)]
#[test]
fn dumpe2fs_verifies_descriptors_and_reports_damage() -> std::io::Result<()> {
    // Two groups of 8192 blocks with a sparse_super2 backup in the second one.
    let mut wide = vec![0; 512 * 1024];
    let words: [(usize, u32); 15] = [
        (0x00, 4096),
        (0x04, 16385),
        (0x14, 1),
        (0x20, 8192),
        (0x24, 8192),
        (0x28, 2048),
        (0x38, 0xef53),
        (0x4c, 1),
        (0x58, 128),
        (0x5c, 0x200),
        (0x60, 0x2c0),
        (0x64, 0x400),
        (0xfc, 0x0040_0000),
        (0x174, 0x104),
        (0x24c, 1),
    ];
    for (offset, value) in words {
        place(&mut wide, 1024 + offset, &value.to_le_bytes());
    }
    let uuid = 0xff25_f623_9434_46be_9d41_a345_7674_c843_u128;
    place(&mut wide, 1024 + 0x68, &uuid.to_be_bytes());
    let descriptor: [u32; 8] = [4, 12, 275, 0x0800_1ffe, 0x0003_0000, 0, 0, 0x9415_0800];
    for (index, value) in descriptor.into_iter().enumerate() {
        place(&mut wide, 2048 + 64 + index * 4, &value.to_le_bytes());
    }
    let sum = ext4_checksum::crc32c(u32::MAX, wide.get(1024..2044).unwrap_or_default());
    place(&mut wide, 2044, &sum.to_le_bytes());
    let (status, report, errors) = dump("wide", &wide)?;
    assert_eq!((status, errors.as_str()), (Some(0), ""));
    let expected = "\
Group 1: (Blocks 8193-16384) csum 0x9415 [INODE_UNINIT, BLOCK_UNINIT]
  Backup superblock at 8193, Group descriptors at 8194-8194
  Block bitmap at 4 (bg #0 + 3), csum 0x00000000
  Inode bitmap at 12 (bg #0 + 11), csum 0x00000000
  Inode table at 275-530 (bg #0 + 274)
  8190 free blocks, 2048 free inodes, 0 directories, 2048 unused inodes
  Free blocks: 8195-16384
  Free inodes: 2049-4096
";
    assert!(report.ends_with(expected), "{report}");

    // A bitmap outside the filesystem costs one line, not the rest of the report.
    place(&mut wide, 2048, &999_999_u32.to_le_bytes());
    let (status, report, errors) = dump("damaged", &wide)?;
    assert_eq!(status, Some(1));
    assert!(errors.contains("group 0: free blocks"), "{errors}");
    assert!(report.contains("(EXPECTED 0x"), "{report}");
    assert!(report.ends_with(expected), "{report}");

    // One 4 KiB-block group whose descriptor uses the older CRC-16.
    let mut narrow = vec![0; 256 * 1024];
    let words: [(usize, u32); 13] = [
        (0x00, 10240),
        (0x04, 10240),
        (0x18, 2),
        (0x1c, 2),
        (0x20, 32768),
        (0x24, 32768),
        (0x28, 10240),
        (0x38, 0xef53),
        (0x4c, 1),
        (0x58, 128),
        (0x60, 0x40),
        (0x64, 0x10),
        (0xcc, 0x0002_0000),
    ];
    for (offset, value) in words {
        place(&mut narrow, 1024 + offset, &value.to_le_bytes());
    }
    let uuid = 0x1cce_cc1a_c290_4c63_8158_42fe_7896_1d54_u128;
    place(&mut narrow, 1024 + 0x68, &uuid.to_be_bytes());
    let descriptor: [u32; 8] = [4, 20, 36, 0x27f5_22b4, 2, 0, 0, 0xc46b_27f5];
    for (index, value) in descriptor.into_iter().enumerate() {
        place(&mut narrow, 4096 + index * 4, &value.to_le_bytes());
    }
    let (status, report, errors) = dump("narrow", &narrow)?;
    assert_eq!((status, errors.as_str()), (Some(0), ""));
    assert!(
        report.contains("Group 0: (Blocks 0-10239) csum 0xc46b\n"),
        "{report}"
    );
    Ok(())
}
