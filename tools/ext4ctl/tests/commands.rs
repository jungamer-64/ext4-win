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

/// Places consecutive little-endian words in an image.
fn place_words(image: &mut [u8], offset: usize, words: &[u32]) {
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    place(image, offset, &bytes);
}

/// Builds one group whose root lists a sparse extent file twice, once under a name that escapes
/// a Windows directory.
fn small_filesystem() -> Vec<u8> {
    /// Root directory record in the table at block 5.
    const ROOT: usize = 5 * 1024 + 128;
    /// Record of inode 12.
    const FILE: usize = 5 * 1024 + 11 * 128;
    /// Root directory contents.
    const NAMES: usize = 7 * 1024;
    let mut image = vec![0; 64 * 1024];
    // 16 inodes and 64 blocks of 1 KiB, one group, filetype and extent.
    place_words(&mut image, 1024, &[16, 64]);
    place_words(&mut image, 1024 + 0x14, &[1]);
    place_words(&mut image, 1024 + 0x20, &[8192, 8192, 16]);
    place_words(&mut image, 1024 + 0x38, &[0xef53]);
    place_words(&mut image, 1024 + 0x4c, &[1, 0, 11, 128, 0, 0x42]);
    // Block bitmap 3, inode bitmap 4, inode table 5.
    place_words(&mut image, 2048, &[3, 4, 5]);
    place(&mut image, 4 * 1024, &[0xff, 0x0f]);
    // Mode, size, link count and first block.
    place_words(&mut image, ROOT, &[0o40755, 1024]);
    place_words(&mut image, ROOT + 0x18, &[2 << 16]);
    place_words(&mut image, ROOT + 0x28, &[7]);
    for (offset, inode, length, kind, name) in [
        (NAMES, 2, 12_u16, 2, b".".as_slice()),
        (NAMES + 12, 2, 12, 2, b".."),
        (NAMES + 24, 12, 16, 1, b"sparse"),
        (NAMES + 40, 12, 984, 1, br"..\evil"),
    ] {
        let size = u8::try_from(name.len()).unwrap_or_default();
        let [low, high] = length.to_le_bytes();
        let head = [inode, 0, 0, 0, low, high, size, kind];
        place(&mut image, offset, &[&head, name].concat());
    }
    // 2500 bytes with data in logical blocks 0 and 2 and a hole between them.
    place_words(&mut image, FILE, &[0o100_644, 2500]);
    place_words(&mut image, FILE + 0x18, &[2 << 16, 0, 0x0008_0000]);
    place_words(
        &mut image,
        FILE + 0x28,
        &[0x0002_f30a, 4, 0, 0, 1, 8, 2, 1, 9],
    );
    place(&mut image, 8 * 1024, &[b'a'; 1024]);
    place(&mut image, 9 * 1024, &[b'b'; 1024]);
    image
}

/// A slash makes the preceding symlink non-final in a debugfs request, but it does
/// not by itself require the result to be a directory. An inline inode has no bmap.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "compares command output for link following, holes and inline file contents"
)]
/// # Errors
/// Returns temporary image, process startup or image cleanup errors.
/// # Panics
/// Ordinary directory and file targets must resolve without exposing inline data as a hole.
fn debugfs_resolves_trailing_slashes_and_distinguishes_unmapped_inline_data() -> std::io::Result<()>
{
    use std::io::Write;
    let mut bytes = small_filesystem();
    let names = 7 * 1024;
    place(&mut bytes, names + 44, &16_u16.to_le_bytes());
    for (offset, inode, length, kind, name) in [
        (56, 13, 16_u16, 7, b"rootlink".as_slice()),
        (72, 14, 16, 7, b"filelink"),
        (88, 15, 936, 1, b"tiny"),
    ] {
        let [low, high] = length.to_le_bytes();
        let size = u8::try_from(name.len()).map_err(std::io::Error::other)?;
        place(
            &mut bytes,
            names + offset,
            &[&[inode, 0, 0, 0, low, high, size, kind], name].concat(),
        );
    }
    for (number, mode, flags, contents) in [
        (13, 0o120_777, 0, b"/".as_slice()),
        (14, 0o120_777, 0, b"sparse"),
        (15, 0o100_644, 0x1000_0000, b"abc"),
    ] {
        let base = 5 * 1024 + 128 * (number - 1);
        let size = u32::try_from(contents.len()).map_err(std::io::Error::other)?;
        place_words(&mut bytes, base, &[mode, size]);
        place_words(&mut bytes, base + 0x18, &[1 << 16, 0, flags]);
        place(&mut bytes, base + 0x28, contents);
    }
    place(&mut bytes, 4 * 1024, &[0xff, 0x7f]);
    let path = std::env::temp_dir().join(format!("ext4ctl-lookup-{}.img", std::process::id()));
    std::fs::File::create_new(&path)?.write_all(&bytes)?;
    let request = |line| {
        Command::new(env!("CARGO_BIN_EXE_debugfs"))
            .args(["-R", line])
            .arg(&path)
            .output()
    };
    let results = [
        "ls -p /",
        "ls -p /rootlink/",
        "stat /filelink",
        "stat /filelink/",
        "stat /sparse/",
        "stat //",
        "bmap /tiny 0",
        "bmap /sparse 1",
    ]
    .map(request);
    std::fs::remove_file(path)?;
    let [root, link, raw, followed, file, empty, inline, hole] = results;
    let (root, link, raw, followed, file, empty, inline, hole) =
        (root?, link?, raw?, followed?, file?, empty?, inline?, hole?);
    assert!(root.status.success() && link.status.success());
    assert_eq!(root.stdout, link.stdout);
    assert!(String::from_utf8_lossy(&raw.stdout).contains("Inode: 14"));
    assert!(String::from_utf8_lossy(&followed.stdout).contains("Inode: 12"));
    assert_eq!(file.stdout, followed.stdout);
    assert!(!empty.status.success());
    assert!(!inline.status.success() && inline.stdout.is_empty());
    assert!(String::from_utf8_lossy(&inline.stderr).contains("inline data"));
    assert!(hole.status.success());
    assert_eq!(String::from_utf8_lossy(&hole.stdout).trim(), "0");
    Ok(())
}

/// # Errors
/// Reports a failed fixture write, process startup or cleanup.
/// # Panics
/// Extraction must reproduce holes and lengths without leaving its destination.
#[expect(
    clippy::panic_in_result_fn,
    reason = "extracted bytes are asserted separately from fixture and process errors"
)]
#[test]
fn debugfs_extracts_files_inside_the_destination() -> std::io::Result<()> {
    let directory = std::env::temp_dir().join(format!("ext4ctl-debugfs-{}", std::process::id()));
    let output = directory.join("out");
    std::fs::create_dir_all(&output)?;
    let image = directory.join("small.img");
    let script = directory.join("requests");
    std::fs::write(&image, small_filesystem())?;
    std::fs::write(
        &script,
        format!(
            "ex sparse\nicheck 9\nncheck 12\ntesti sparse\nwrite a b\nrdump / \"{}\"\n",
            output.display()
        ),
    )?;
    let result = Command::new(env!("CARGO_BIN_EXE_debugfs"))
        .arg("-f")
        .arg(&script)
        .arg(&image)
        .output();
    let copied = std::fs::read(output.join("sparse"));
    let escaped = directory.join("evil").exists();
    std::fs::remove_dir_all(&directory)?;
    let (result, copied) = (result?, copied?);

    let mut expected = vec![b'a'; 1024];
    expected.resize(2048, 0);
    expected.resize(2500, b'b');
    assert_eq!(copied, expected);
    assert!(!escaped);
    let report = String::from_utf8_lossy(&result.stdout);
    for line in [
        " 0/ 0   2/  2     2 -     2     9 -     9      1 ",
        "9\t12",
        "12\t//sparse",
        "Inode 12 is marked in use",
    ] {
        assert!(report.contains(line), "{line}: {report}");
    }
    let errors = String::from_utf8_lossy(&result.stderr);
    assert!(errors.contains("write: request is not implemented"));
    assert!(
        errors.contains("1 of the entries were not copied"),
        "{errors}"
    );
    assert_eq!(result.status.code(), Some(1));
    Ok(())
}
