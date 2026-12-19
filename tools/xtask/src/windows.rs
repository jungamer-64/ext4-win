//! Windows management capability boundary. Rust callers own identity, sequencing and recovery.
use crate::TaskResult;
use core::time::Duration;
use serde_json::Value;
use std::{
    ffi::OsStr,
    io::{self, Read},
    os::windows::io::AsRawHandle,
    process::{Child, Command, Output, Stdio},
    thread,
    time::Instant,
};

/// Quotes exactly one PowerShell literal; argument data cannot become executable syntax.
/// # Errors
/// Returns non-Unicode input rather than changing the selected resource identity.
pub(crate) fn literal(value: &OsStr) -> io::Result<String> {
    Ok(format!("'{}'", tool_path(value)?.replace('\'', "''")))
}
/// MSVC include search and PowerShell providers require ordinary drive or UNC spelling.
/// # Errors
/// Rejects paths that cannot be represented in a Unicode command.
pub(crate) fn tool_path(value: &OsStr) -> io::Result<String> {
    let value = value.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "tool paths must be valid Unicode",
        )
    })?;
    Ok(if let Some(tail) = value.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{tail}")
    } else {
        value.strip_prefix("\\\\?\\").unwrap_or(value).to_owned()
    })
}
/// Normalizes PowerShell's scalar/array/empty projection before establishing typed observations.
/// # Errors
/// Returns malformed external fields.
pub(crate) fn observations<T: serde::de::DeserializeOwned>(value: Value) -> TaskResult<Vec<T>> {
    let value = match value {
        Value::Null => Value::Array(Vec::new()),
        Value::Array(_) => value,
        scalar => Value::Array(vec![scalar]),
    };
    Ok(serde_json::from_value(value)?)
}
/// Runs one management API expression and normalizes its external representation to JSON.
/// Empty pipeline output is represented by JSON null, independently of PowerShell's serializer.
/// # Errors
/// Returns process, nonzero status, output encoding, or JSON errors. Exceeding the caller's
/// deadline returns `TimedOut`; external effects still require the owner's reconciliation.
pub(crate) fn management(expression: &str, timeout: Duration) -> TaskResult<Value> {
    let mut command = Command::new("powershell.exe");
    command.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"])
        .stderr(Stdio::piped())
        .arg(format!("$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); $value = & {{ {expression} }}; if ($null -eq $value) {{ 'null' }} else {{ ConvertTo-Json -InputObject $value -Depth 12 -Compress }}"));
    let output = checked_outcome(bounded(command, timeout)?, "Windows management API")?;
    Ok(serde_json::from_slice(&output)?)
}
/// Executes a bounded command with captured output, preserving accepted-operation uncertainty.
#[derive(Debug)]
pub(crate) enum CommandOutcome {
    /// Requester completed and reported its exact exit status and diagnostics.
    Exited(Output),
    /// Termination was requested; pending kernel I/O may still retain the requester.
    Uncertain {
        /// Native process identity for subsequent observation; external effects require reconciliation.
        requester: u32,
        /// Captured stdout before requester termination.
        stdout: Vec<u8>,
        /// Captured stderr if the caller requested a pipe.
        stderr: Vec<u8>,
    },
}
/// Requester supervision retained until exit observation or an explicit uncertain outcome.
#[derive(Debug)]
struct Requester(Option<Child>);
impl Drop for Requester {
    /// Requests OS-owned termination without waiting for potentially stuck kernel I/O.
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take()
            && let Err(error) = child.kill()
        {
            eprintln!("requester fallback termination: {error}");
        }
    }
}
/// Runs and observes the user-mode requester separately from the external effect it requests.
/// The caller selects stderr routing. An inherited stream reports progress independently of
/// requester completion, while a pipe retains diagnostics with the command outcome.
/// # Errors
/// Returns spawn, pipe, observation, termination or capture failures.
pub(crate) fn bounded(mut command: Command, timeout: Duration) -> TaskResult<CommandOutcome> {
    command.stdout(Stdio::piped()).stdin(Stdio::null());
    eprintln!("requester spawn: {:?}", command.get_program());
    let mut owner = Requester(Some(command.spawn()?));
    let child = owner
        .0
        .as_mut()
        .ok_or_else(|| io::Error::other("requester missing"))?;
    eprintln!("requester {}: started; deadline {timeout:?}", child.id());
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("requester stdout absent"))?;
    let mut stderr = child.stderr.take();
    let capture = (|| -> TaskResult<CommandOutcome> {
        let mut stdout_bytes = Vec::new();
        let mut stderr_bytes = Vec::new();
        let start = Instant::now();
        let mut reported = start;
        let status = loop {
            drain(&mut stdout, &mut stdout_bytes)?;
            if let Some(stderr) = &mut stderr {
                drain(stderr, &mut stderr_bytes)?;
            }
            if let Some(status) = child.try_wait()? {
                break Some(status);
            }
            if start.elapsed() >= timeout {
                eprintln!(
                    "requester {}: deadline reached; requesting termination",
                    child.id()
                );
                match child.kill() {
                    Ok(()) => break None,
                    Err(error) => {
                        if let Some(status) = child.try_wait()? {
                            break Some(status);
                        }
                        return Err(error.into());
                    }
                }
            }
            if reported.elapsed() >= Duration::from_secs(5) {
                eprintln!(
                    "requester {}: pending after {:?}",
                    child.id(),
                    start.elapsed()
                );
                reported = Instant::now();
            }
            thread::sleep(Duration::from_millis(20));
        };
        drain(&mut stdout, &mut stdout_bytes)?;
        if let Some(stderr) = &mut stderr {
            drain(stderr, &mut stderr_bytes)?;
        }
        if status.is_none() {
            eprintln!(
                "requester {}: termination requested; external outcome uncertain",
                child.id()
            );
            Ok(CommandOutcome::Uncertain {
                requester: child.id(),
                stdout: stdout_bytes,
                stderr: stderr_bytes,
            })
        } else {
            eprintln!(
                "requester {}: exited after {:?}: {status:?}",
                child.id(),
                start.elapsed()
            );
            Ok(CommandOutcome::Exited(Output {
                status: status.ok_or_else(|| io::Error::other("requester status missing"))?,
                stdout: stdout_bytes,
                stderr: stderr_bytes,
            }))
        }
    })();
    if capture.is_ok() {
        owner.0.take();
    }
    capture
}

/// Captures only bytes already available, with an explicit eight-MiB per-stream diagnostic limit.
/// # Errors
/// Returns pipe errors or a policy-limit failure; the owner then requests termination.
fn drain(pipe: &mut (impl AsRawHandle + Read), bytes: &mut Vec<u8>) -> io::Result<()> {
    let available =
        usize::try_from(windows_host::pipe_bytes_available(pipe)?).map_err(io::Error::other)?;
    let length = bytes
        .len()
        .checked_add(available)
        .ok_or_else(|| io::Error::other("diagnostic length overflow"))?;
    if length > 8 * 1024 * 1024 {
        return Err(io::Error::other(
            "requester diagnostic capture exceeds eight MiB; external outcome uncertain",
        ));
    }
    let start = bytes.len();
    bytes.resize(length, 0);
    pipe.read_exact(
        bytes
            .get_mut(start..)
            .ok_or_else(|| io::Error::other("capture range invalid"))?,
    )
}
/// Executes one WSL requester with independently bounded observation and captured diagnostics.
/// # Errors
/// Returns process, exit or uncertain completion errors labeled with the Linux operation.
pub(crate) fn wsl_request(
    mut command: Command,
    operation: &str,
    timeout: Duration,
) -> TaskResult<Output> {
    let label = format!("WSL {operation}");
    eprintln!("{label}: begin");
    command.stderr(Stdio::piped());
    let output = checked_output(bounded(command, timeout)?, &label)?;
    eprintln!("{label}: complete");
    Ok(output)
}

/// Checks a requester result while keeping timeout distinguishable from returned errors.
/// # Errors
/// Returns an explicit TimedOut classification for uncertain acceptance, or exit-code diagnostics.
pub(crate) fn checked_outcome(outcome: CommandOutcome, description: &str) -> TaskResult<Vec<u8>> {
    Ok(checked_output(outcome, description)?.stdout)
}

/// Preserves both streams on success for oracles that interpret diagnostics independently.
/// # Errors
/// Returns an explicit TimedOut classification for uncertain acceptance, or exit-code diagnostics.
pub(crate) fn checked_output(outcome: CommandOutcome, description: &str) -> TaskResult<Output> {
    match outcome {
        CommandOutcome::Exited(output) if output.status.success() => Ok(output),
        CommandOutcome::Exited(output) => Err(io::Error::other(format!(
            "{description} failed: {}; stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
        .into()),
        CommandOutcome::Uncertain { requester, stdout, stderr } => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "{description}: requester {requester} termination requested; external acceptance/outcome uncertain; {}; {}",
                String::from_utf8_lossy(&stdout),
                String::from_utf8_lossy(&stderr)
            ),
        )
        .into()),
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
mod tests {
    use super::*;
    #[test]
    fn management_observation_contract() -> TaskResult<()> {
        for (expression, expected) in [
            ("", Value::Null),
            ("@()", Value::Null),
            ("$null", Value::Null),
            ("$false", serde_json::json!(false)),
            (
                "[pscustomobject]@{ number=7 }",
                serde_json::json!({ "number": 7 }),
            ),
            ("@(1,2)", serde_json::json!([1, 2])),
        ] {
            assert_eq!(management(expression, Duration::from_secs(60))?, expected);
        }
        assert!(observations::<u32>(management("@()", Duration::from_secs(60))?)?.is_empty());
        assert_eq!(
            observations::<u32>(management("1", Duration::from_secs(60))?)?,
            vec![1]
        );
        assert_eq!(
            observations::<u32>(management("@(1,2)", Duration::from_secs(60))?)?,
            vec![1, 2]
        );
        assert!(management("throw 'observation failed'", Duration::from_secs(60)).is_err());
        let started = Instant::now();
        let failure = management("Start-Sleep -Seconds 30; $true", Duration::from_secs(2))
            .err()
            .ok_or_else(|| io::Error::other("blocked management request unexpectedly completed"))?;
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(
            failure.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::TimedOut)
        );
        Ok(())
    }

    /// Native requester capture preserves both exit errors and uncertain timeout acceptance.
    #[test]
    fn requester_completion_contract() -> TaskResult<()> {
        let mut command = Command::new("cmd.exe");
        command
            .args(["/d", "/c", "echo stdout & echo stderr 1>&2 & exit /b 7"])
            .stderr(Stdio::piped());
        let outcome = bounded(command, Duration::from_secs(10))?;
        assert!(
            matches!(&outcome, CommandOutcome::Exited(output) if output.status.code() == Some(7) && !output.stdout.is_empty() && !output.stderr.is_empty())
        );
        assert!(checked_outcome(outcome, "expected error").is_err());
        let mut command = Command::new("powershell.exe");
        command
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::WriteLine('accepted'); Start-Sleep -Seconds 30",
            ])
            .stderr(Stdio::piped());
        let started = Instant::now();
        let outcome = bounded(command, Duration::from_secs(2))?;
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(matches!(&outcome, CommandOutcome::Uncertain { .. }));
        let failure = checked_outcome(outcome, "timed requester")
            .err()
            .ok_or_else(|| io::Error::other("timeout unexpectedly completed"))?;
        assert_eq!(
            failure.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::TimedOut)
        );
        let mut command = Command::new("cmd.exe");
        command
            .args(["/d", "/c", "echo payload& echo requester progress 1>&2"])
            .stderr(Stdio::inherit());
        let outcome = bounded(command, Duration::from_secs(10))?;
        assert!(matches!(
            outcome,
            CommandOutcome::Exited(output)
                if output.status.success() && output.stdout == b"payload\r\n" && output.stderr.is_empty()
        ));
        assert_eq!(
            literal(OsStr::new("C:\\name's space"))?,
            "'C:\\name''s space'"
        );
        Ok(())
    }
}
