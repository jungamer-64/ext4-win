//! Process-boundary contracts: explicit paths, JSON evidence and nonzero checksum outcomes.
#![forbid(unsafe_code)]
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

extern crate alloc;
use core::error::Error;
use serde_json::{Value, json};
use std::{
    fs, io,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

/// Writes independent known-answer wire fields without unchecked fixture indexing.
/// # Errors
/// Returns overflowing or out-of-range fixture fields.
fn put(bytes: &mut [u8], offset: usize, data: &[u8]) -> io::Result<()> {
    let end = offset
        .checked_add(data.len())
        .ok_or_else(|| io::Error::other("fixture offset overflow"))?;
    let destination = bytes
        .get_mut(offset..end)
        .ok_or_else(|| io::Error::other("fixture range"))?;
    for (destination, source) in destination.iter_mut().zip(data) {
        *destination = *source;
    }
    Ok(())
}

/// Checksum success and mismatch remain distinguishable after crossing the executable boundary.
#[test]
fn checksum_exit_contract() -> Result<(), Box<dyn Error>> {
    let instant = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!("ext4win-cli-{}-{instant}", std::process::id()));
    fs::create_dir(&root)?;
    let operation = (|| -> Result<(), Box<dyn Error>> {
        let mut superblock = [0_u8; 1024];
        for (offset, bytes) in [
            (24, 2_u32.to_le_bytes().to_vec()),
            (56, 0xef53_u16.to_le_bytes().to_vec()),
            (96, 0x2000_u32.to_le_bytes().to_vec()),
            (100, 0x400_u32.to_le_bytes().to_vec()),
            (0x175, vec![1]),
            (0x270, 0x1234_5678_u32.to_le_bytes().to_vec()),
        ] {
            put(&mut superblock, offset, &bytes)?;
        }
        let mut block = vec![0_u8; 4096];
        for (offset, bytes) in [
            (0, 0xf30a_u16.to_le_bytes().to_vec()),
            (2, 1_u16.to_le_bytes().to_vec()),
            (4, 1_u16.to_le_bytes().to_vec()),
            (16, 3_u16.to_le_bytes().to_vec()),
            (20, 0x0001_0203_u32.to_le_bytes().to_vec()),
            (24, 0xb6cf_3f8e_u32.to_le_bytes().to_vec()),
        ] {
            put(&mut block, offset, &bytes)?;
        }
        fs::write(root.join("superblock.bin"), superblock)?;
        for expected in [true, false] {
            if !expected {
                put(&mut block, 12, &[1])?;
            }
            fs::write(root.join("extent.bin"), &block)?;
            let output = Command::new(env!("CARGO_BIN_EXE_ext4-diagnostics"))
                .current_dir(&root)
                .args([
                    "extent",
                    "--superblock",
                    "superblock.bin",
                    "--block",
                    "extent.bin",
                    "--inode",
                    "0x1234",
                    "--generation",
                    "0x01020304",
                ])
                .output()?;
            assert_eq!(output.status.success(), expected);
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stdout)?.get("matches"),
                Some(&json!(expected))
            );
            assert!(output.stderr.is_empty());
        }
        Ok(())
    })();
    let cleanup = (|| -> io::Result<()> {
        for entry in fs::read_dir(&root)? {
            fs::remove_file(entry?.path())?;
        }
        fs::remove_dir(&root)
    })();
    match (operation, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(error.into()),
        (Err(error), Err(cleanup)) => {
            Err(io::Error::other(format!("{error}; CLI fixture cleanup: {cleanup}")).into())
        }
    }
}

/// Exercises only the offline artifact readers against inert, synthetic bundle contents.
#[test]
fn completion_bundle_keeps_identity_order_and_stack_behavior() -> Result<(), Box<dyn Error>> {
    use core::fmt::Write as _;
    use sha2::{Digest as _, Sha256};

    // This is the accepted two-path input in completion::tests::completion_paths.
    const IR: &str = "define void @complete(ptr %irp) {\nentry:\n %previous = tail call noundef ptr @IoGetTopLevelIrp() #0\n %is_null = icmp eq ptr %previous, null\n br i1 %is_null, label %install, label %complete\ninstall:\n tail call void @IoSetTopLevelIrp(ptr noundef nonnull %irp) #0\n br label %complete\ncomplete:\n tail call void @wdk_sys_IoCompleteRequest(ptr noundef nonnull %irp, i8 0) #0\n tail call void @IoSetTopLevelIrp(ptr noundef %previous) #0\n ret void\n}\n";

    let instant = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!(
        "ext4win-completion-cli-{}-{instant}",
        std::process::id()
    ));
    fs::create_dir(&root)?;
    let operation = (|| -> Result<(), Box<dyn Error>> {
        let sys: Vec<_> = (0_u8..=u8::MAX).cycle().take(24_583).collect();
        let map = vec![b'm'; 16_403];
        fs::write(root.join("inert.sys"), &sys)?;
        fs::write(root.join("inert.map"), &map)?;
        fs::write(root.join("synthetic.ll"), IR)?;
        fs::create_dir(root.join("directory.sys"))?;
        let hash = |bytes: &[u8]| -> Result<String, core::fmt::Error> {
            let mut output = String::with_capacity(64);
            for byte in Sha256::digest(bytes) {
                write!(&mut output, "{byte:02x}")?;
            }
            Ok(output)
        };
        let sys_hash = hash(&sys)?;
        let map_hash = hash(&map)?;
        let ir_hash = hash(IR.as_bytes())?;
        let identity = "1".repeat(32);
        let source = "A".repeat(64);
        let wrong = "0".repeat(64);
        let manifest = |sys_path: &str, sys: &str, map: &str, ir: &str| {
            format!(
                "manifest_version=1\nartifact_id={identity}\nsource_snapshot_sha256={source}\nartifact.sys.path={sys_path}\nartifact.sys.sha256={sys}\nartifact.map.path=inert.map\nartifact.map.sha256={map}\nartifact.ir.path=synthetic.ll\nartifact.ir.sha256={ir}\n"
            )
        };
        let manifest_path = root.join("manifest-v1.txt");
        let run = |mode: &str, expected_error: Option<&str>| -> Result<(), Box<dyn Error>> {
            let output = Command::new(env!("CARGO_BIN_EXE_ext4-diagnostics"))
                .current_dir(&root)
                .args([mode, "."])
                .output()?;
            if let Some(expected) = expected_error {
                assert_eq!(output.status.code(), Some(1));
                assert!(output.stdout.is_empty());
                let report: Value = serde_json::from_slice(&output.stderr)?;
                assert_eq!(report.get("success"), Some(&json!(false)));
                let error = report
                    .get("error")
                    .and_then(Value::as_str)
                    .ok_or_else(|| io::Error::other("missing CLI fixture error"))?;
                if expected.is_empty() {
                    assert!(!error.is_empty());
                    assert_ne!(error, "map identity mismatch");
                } else {
                    assert_eq!(error, expected);
                }
            } else {
                assert_eq!(output.status.code(), Some(0));
                assert!(output.stderr.is_empty());
                let report: Value = serde_json::from_slice(&output.stdout)?;
                assert_eq!(report.get("success"), Some(&json!(true)));
                assert_eq!(report.get("paths"), Some(&json!(2)));
                assert_eq!(report.get("artifact_id"), Some(&json!(identity)));
                assert_eq!(
                    report.get("recorded_source_sha256"),
                    Some(&json!(source.to_ascii_lowercase()))
                );
                assert_eq!(
                    report.get("artifact_sha256"),
                    Some(&json!({"sys": sys_hash, "map": map_hash, "ir": ir_hash}))
                );
            }
            Ok(())
        };

        fs::write(
            &manifest_path,
            manifest("inert.sys", &sys_hash, &map_hash, &ir_hash),
        )?;
        run("completion", None)?;
        run("stack", Some("missing DOS signature"))?;
        for (name, sys, map, ir, error) in [
            ("inert.sys", &wrong, &wrong, &wrong, "sys identity mismatch"),
            (
                "inert.sys",
                &sys_hash,
                &wrong,
                &wrong,
                "map identity mismatch",
            ),
            (
                "inert.sys",
                &sys_hash,
                &map_hash,
                &wrong,
                "ir identity mismatch",
            ),
            (
                "../outside.sys",
                &wrong,
                &wrong,
                &wrong,
                "invalid bundle-relative artifact path",
            ),
            ("directory.sys", &wrong, &wrong, &wrong, ""),
            ("missing.sys", &wrong, &wrong, &wrong, ""),
        ] {
            fs::write(&manifest_path, manifest(name, sys, map, ir))?;
            run("completion", Some(error))?;
        }
        Ok(())
    })();
    let cleanup = fs::remove_dir_all(&root);
    match (operation, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(error.into()),
        (Err(error), Err(cleanup)) => {
            Err(io::Error::other(format!("{error}; CLI fixture cleanup: {cleanup}")).into())
        }
    }
}

/// Builds an inert PE with four ordinary, ordered runtime-function ranges and two prolog sizes.
fn stack_fixture_image(base: u64) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; 2048];
    for (offset, field) in [
        (0, b"MZ".as_slice()),
        (0x80, b"PE\0\0"),
        (1088, &[1, 8, 3, 0, 8, 1, 32, 0, 1, 0x30]),
        (1104, &[1, 4, 1, 0, 4, 0x22]),
    ] {
        put(&mut bytes, offset, field)?;
    }
    for (offset, value) in [(0x84, 0x8664_u16), (0x86, 2), (0x94, 240), (0x98, 0x20b)] {
        put(&mut bytes, offset, &value.to_le_bytes())?;
    }
    put(&mut bytes, 0xb0, &base.to_le_bytes())?;
    for (offset, value) in [
        (0x3c, 0x80_u32),
        (0x104, 16),
        (0x120, 0x2000),
        (0x124, 48),
        (0x190, 512),
        (0x194, 0x1000),
        (0x198, 512),
        (0x19c, 512),
        (0x1b8, 1024),
        (0x1bc, 0x2000),
        (0x1c0, 1024),
        (0x1c4, 1024),
        (1024, 0x1000),
        (1028, 0x1080),
        (1032, 0x2040),
        (1036, 0x1080),
        (1040, 0x1100),
        (1044, 0x2050),
        (1048, 0x1100),
        (1052, 0x1180),
        (1056, 0x2040),
        (1060, 0x1180),
        (1064, 0x1200),
        (1068, 0x2050),
    ] {
        put(&mut bytes, offset, &value.to_le_bytes())?;
    }
    Ok(bytes)
}

/// Generates ordinary symbols at frame starts, inside frames and outside the runtime table.
fn stack_fixture_map(base: u64) -> Result<String, Box<dyn Error>> {
    use core::fmt::Write as _;

    let mut map = String::from(" Address         Publics by Value        Rva+Base\r\n");
    for (index, (name, rva)) in [
        ("HighC", 0x1100),
        ("Alpha", 0x1000),
        ("middle", 0x1080),
        ("interior", 0x1004),
        ("outside", 0x1200),
        ("Alpha", 0x1000),
        ("別名", 0x1000),
        ("high_alias", 0x1100),
    ]
    .into_iter()
    .enumerate()
    {
        let address = base
            .checked_add(rva)
            .ok_or_else(|| io::Error::other("MAP fixture address overflow"))?;
        if index == 1 {
            writeln!(&mut map, "discarded_heading wrong {address:016x}")?;
            writeln!(&mut map, "0001:00000000 invalid g{address:015x}")?;
            writeln!(&mut map, "0001:00000000 short {address:x}")?;
            writeln!(&mut map, "0001:00000000 missing")?;
        }
        writeln!(
            &mut map,
            "\t0001:00000000\t{name}\t{address:016X} f fixture.obj\r"
        )?;
    }
    for rva in 0x2000..0x2080 {
        let address = base
            .checked_add(rva)
            .ok_or_else(|| io::Error::other("MAP fixture data address overflow"))?;
        writeln!(
            &mut map,
            "0002:00000000 data_symbol_{rva:04x}_with_no_runtime_function {address:016x}"
        )?;
    }
    let below = base
        .checked_sub(1)
        .ok_or_else(|| io::Error::other("MAP fixture base"))?;
    write!(&mut map, "0001:00000000 below_base {below:016X}")?;
    Ok(map)
}

/// Covers aliases, ignored MAP rows, stable stack-depth ties and ordered RVA queries.
#[test]
fn stack_keeps_exact_start_aliases_ties_and_rva_results() -> Result<(), Box<dyn Error>> {
    use core::fmt::Write as _;
    use sha2::{Digest as _, Sha256};

    const BASE: u64 = 0x0001_4ab0_0000;
    let pe = stack_fixture_image(BASE)?;
    let map = stack_fixture_map(BASE)?;

    let start = json!({"begin_rva": 0x1000, "end_rva": 0x1080, "fixed_stack_bytes": 264, "symbols": ["Alpha", "Alpha", "別名"]});
    let later = json!({"begin_rva": 0x1100, "end_rva": 0x1180, "fixed_stack_bytes": 264, "symbols": ["HighC", "high_alias"]});
    let middle = json!({"begin_rva": 0x1080, "end_rva": 0x1100, "fixed_stack_bytes": 24, "symbols": ["middle"]});
    let empty =
        json!({"begin_rva": 0x1180, "end_rva": 0x1200, "fixed_stack_bytes": 24, "symbols": []});
    let addresses = json!([
        {"rva": 0x1100, "frame": later, "offset_in_function": 0},
        {"rva": 0x1004, "frame": start, "offset_in_function": 4},
        {"rva": 0x1080, "frame": middle, "offset_in_function": 0},
        {"rva": 0x1200, "frame": null, "offset_in_function": null},
        {"rva": 0x1180, "frame": empty, "offset_in_function": 0},
        {"rva": 0x1000, "frame": start, "offset_in_function": 0}
    ]);
    let ranked = [start, later, middle, empty];
    let hash = |bytes: &[u8]| -> Result<String, core::fmt::Error> {
        let mut result = String::with_capacity(64);
        for byte in Sha256::digest(bytes) {
            write!(&mut result, "{byte:02x}")?;
        }
        Ok(result)
    };
    let sys_hash = hash(&pe)?;
    let map_hash = hash(map.as_bytes())?;
    let identity = "2".repeat(32);
    let source = "B".repeat(64);
    let instant = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!(
        "ext4win-stack-cli-{}-{instant}",
        std::process::id()
    ));
    fs::create_dir(&root)?;
    let operation = (|| -> Result<(), Box<dyn Error>> {
        fs::write(root.join("fixture.sys"), &pe)?;
        fs::write(root.join("fixture.map"), &map)?;
        let write_manifest = |map_hash: &str| {
            fs::write(
                root.join("manifest-v1.txt"),
                format!(
                    "manifest_version=1\nartifact_id={identity}\nsource_snapshot_sha256={source}\nartifact.sys.path=fixture.sys\nartifact.sys.sha256={sys_hash}\nartifact.map.path=fixture.map\nartifact.map.sha256={map_hash}\n"
                ),
            )
        };
        write_manifest(&map_hash)?;
        let run =
            |options: &[&str], success: bool, expected: &Value| -> Result<(), Box<dyn Error>> {
                let output = Command::new(env!("CARGO_BIN_EXE_ext4-diagnostics"))
                    .current_dir(&root)
                    .args(["stack", "."])
                    .args(options)
                    .output()?;
                assert_eq!(output.status.code(), Some(i32::from(!success)));
                let (report, unused) = if success {
                    (&output.stdout, &output.stderr)
                } else {
                    (&output.stderr, &output.stdout)
                };
                assert!(unused.is_empty());
                assert_eq!(&serde_json::from_slice::<Value>(report)?, expected);
                Ok(())
            };
        let expected = |largest: &[Value], addresses: &Value| {
            json!({
                "function_count": 4,
                "largest_frames": largest,
                "addresses": addresses,
                "scope": "Fixed prolog frames only; excludes return addresses, callees, dynamic allocation and interrupts.",
                "artifact_id": identity,
                "recorded_source_sha256": source.to_ascii_lowercase(),
                "artifact_sha256": {"sys": sys_hash, "map": map_hash},
                "success": true
            })
        };
        run(
            &[
                "--rva", "0x1100", "--rva", "0x1004", "--rva", "4224", "--rva", "0x1200", "--rva",
                "0x1180", "--rva", "0x1000",
            ],
            true,
            &expected(&ranked, &addresses),
        )?;
        let top = ranked
            .get(..1)
            .ok_or_else(|| io::Error::other("missing top fixture frame"))?;
        run(&["--limit", "1"], true, &expected(top, &json!([])))?;
        run(
            &["--limit", "0", "--rva", "not_a_number"],
            false,
            &json!({"success": false, "error": "expected a positive integer"}),
        )?;
        write_manifest(&"0".repeat(64))?;
        run(
            &["--limit", "0"],
            false,
            &json!({"success": false, "error": "map identity mismatch"}),
        )?;
        Ok(())
    })();
    match (operation, fs::remove_dir_all(&root)) {
        (Err(error), Err(cleanup)) => {
            Err(io::Error::other(format!("{error}; Stack fixture cleanup: {cleanup}")).into())
        }
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(error.into()),
        (Ok(()), Ok(())) => Ok(()),
    }
}
