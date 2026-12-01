//! Exercises the actual read-only SetupAPI worker process without installing a driver.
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

#[cfg(windows)]
use std::{io, process::Command};

/// Worker failures carry native diagnostics rather than a successful path observation.
#[cfg(windows)]
#[test]
fn driver_store_worker_rejects_unresolved_identity() -> io::Result<()> {
    for (oem, diagnostic) in [
        ("oem-not-a-number.inf", "invalid OEM INF name"),
        ("oem4294967295.inf", "xtask failed:"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["resolve-driver-store-image", oem])
            .output()?;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).map_err(io::Error::other)?;
        assert!(stderr.contains(diagnostic), "{stderr}");
        assert!(!stderr.contains("usage:"), "{stderr}");
    }
    Ok(())
}
