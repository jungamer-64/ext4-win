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
