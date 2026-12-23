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
