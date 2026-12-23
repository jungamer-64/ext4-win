//! Exercise informational options only where the real command parser expects an option.
use std::process::Command;

/// # Errors
/// Reports failure to start the built executable.
/// # Panics
/// Formatting strings and xattr values must not skip the requested file operation.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "checks actual exit statuses and streams of independent command processes"
)]
fn help_and_version_can_be_values_or_operands() -> std::io::Result<()> {
    let missing = "Cargo.toml/ext4ctl-missing-option-operand";
    for (program, args) in [
        (env!("CARGO_BIN_EXE_stat"), vec!["-c", "--help", missing]),
        (
            env!("CARGO_BIN_EXE_setfattr"),
            vec!["-n", "user.test", "-v", "--version", missing],
        ),
        (env!("CARGO_BIN_EXE_stat"), vec!["--", "--help"]),
    ] {
        let result = Command::new(program).args(&args).output()?;
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&result.stderr)
                .contains(args.last().copied().unwrap_or_default())
        );
    }
    let help = Command::new(env!("CARGO_BIN_EXE_stat"))
        .args(["-L", "--help"])
        .output()?;
    assert!(help.status.success() && String::from_utf8_lossy(&help.stdout).contains("Usage: stat"));
    let version = Command::new(env!("CARGO_BIN_EXE_setfattr"))
        .args(["-h", "--version"])
        .output()?;
    assert!(
        version.status.success()
            && String::from_utf8_lossy(&version.stdout).contains("setfattr (ext4-win)")
    );
    Ok(())
}
