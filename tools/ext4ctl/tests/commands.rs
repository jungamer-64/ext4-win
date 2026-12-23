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
