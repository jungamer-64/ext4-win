//! Exercises the live remount requester's process contract on a local file.

#![cfg(windows)]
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

use std::{fs, io, path::Path, process::Command};

#[test]
fn remount_requester_separates_payload_and_progress() -> io::Result<()> {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("read-remount-payload")
        .arg(&file)
        .output()?;
    assert!(output.status.success());
    let (start, bytes) = output
        .stdout
        .split_first_chunk::<8>()
        .ok_or_else(|| io::Error::other("missing open start"))?;
    let (end, payload) = bytes
        .split_first_chunk::<8>()
        .ok_or_else(|| io::Error::other("missing open completion"))?;
    assert!(i64::from_le_bytes(*start) > 0);
    assert!(i64::from_le_bytes(*end) >= i64::from_le_bytes(*start));
    assert_eq!(payload, fs::read(&file)?);
    let stderr = String::from_utf8(output.stderr).map_err(io::Error::other)?;
    assert!(stderr.lines().eq([
        "live remount requester: opening file",
        "live remount requester: fresh open completed",
        "live remount requester: payload read completed",
        "live remount requester: closing fresh handle",
        "live remount requester: fresh handle closed",
    ]));

    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("read-remount-payload")
        .arg(file.join("unreachable-child"))
        .output()?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).map_err(io::Error::other)?;
    assert!(stderr.starts_with("live remount requester: opening file"));
    assert!(stderr.contains("xtask failed:"));
    assert!(!stderr.contains("fresh open completed"));
    Ok(())
}
