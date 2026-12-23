//! Discard mounted ext4 free space with one physical submission per selected batch.
use ext4_control::TrimBounds;
use std::process::ExitCode;

/// UUID selection keeps scheduled jobs independent of drive letter assignment.
const USAGE: &str = "Usage: fstrim [options] <mount point>
       fstrim [options] --uuid <ext4-uuid>
       fstrim [options] --all
  -a, --all            scan mounted ext4 volumes
  -n, --dry-run        resolve targets without sending a discard
  -o, --offset BYTES   start of the discard window
  -l, --length BYTES   length of the window
  -m, --minimum BYTES  skip shorter aligned ranges (up to 64 MiB)
  -v, --verbose        report each completed volume
  -q, --quiet-unsupported  suppress unsupported discard diagnostics
  -h, --help           show this help
  -V, --version        show version";

/// Multiple targets have different exit semantics from one mount.
#[derive(Debug, Eq, PartialEq)]
enum Targets {
    /// Explicit path or validated UUID.
    One(String),
    /// Discover each volume once before the first discard.
    All,
}

/// Checked byte counts accept binary K/KiB and decimal KB suffixes.
fn bytes(value: &str) -> Option<u64> {
    let split = value
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(value.len());
    let (digits, suffix) = value.split_at_checked(split)?;
    let amount: u64 = digits.parse().ok()?;
    if suffix.is_empty() || suffix == "B" {
        return Some(amount);
    }
    let mut chars = suffix.chars();
    let unit = chars.next()?.to_ascii_uppercase();
    let power = u32::try_from("KMGTPE".find(unit)?).ok()?.checked_add(1)?;
    let factor: u64 = match chars.as_str() {
        "" | "iB" => 1024,
        "B" => 1000,
        _ => return None,
    };
    amount.checked_mul(factor.checked_pow(power)?)
}

/// No mount discovery is attempted until the entire selection is valid.
#[derive(Debug, Eq, PartialEq)]
struct Scan {
    /// Operand or enumeration requested by the operator.
    targets: Targets,
    /// Filesystem-relative byte constraints sent to the driver.
    bounds: TrimBounds,
    /// Discovery only, without a write handle.
    dry_run: bool,
    /// Emit acknowledged totals on success.
    verbose: bool,
    /// Ignore unsupported devices only when no bytes are uncertain.
    quiet: bool,
}

/// # Errors
/// Conflicting targets and malformed sizes fail before any native call.
fn parse(mut args: impl Iterator<Item = String>) -> Result<Option<Scan>, String> {
    let mut targets = None;
    let (mut offset, mut length, mut minimum) = (0, None, 0);
    let (mut dry_run, mut verbose, mut quiet) = (false, false, false);
    let mut options = true;
    while let Some(arg) = args.next() {
        let mut select = |next| {
            if targets.replace(next).is_some() {
                Err("specify one mount, --uuid or --all")
            } else {
                Ok(())
            }
        };
        if !options || !arg.starts_with('-') {
            if arg.is_empty() || ext4_security::parse_uuid(&arg).is_ok() {
                return Err("expected a mount point (use --uuid for a filesystem UUID)".into());
            }
            select(Targets::One(arg))?;
            continue;
        }
        if arg == "--" {
            options = false;
            continue;
        }
        let mut flags = arg.strip_prefix('-').unwrap_or_default().chars();
        while let Some(flag) = flags.next() {
            let (key, inline) = if flag == '-' {
                let long = flags.as_str();
                let (name, value) = long
                    .split_once('=')
                    .map_or((long, None), |(name, value)| (name, Some(value)));
                flags = "".chars();
                let key = match name {
                    "help" => 'h',
                    "version" => 'V',
                    "all" => 'a',
                    "dry-run" => 'n',
                    "verbose" => 'v',
                    "quiet-unsupported" => 'q',
                    "offset" => 'o',
                    "length" => 'l',
                    "minimum" => 'm',
                    "uuid" => 'U',
                    _ => return Err(format!("unknown option --{name}")),
                };
                (key, value)
            } else {
                (flag, None)
            };
            if inline.is_some() && !matches!(key, 'o' | 'l' | 'm' | 'U') {
                return Err(format!("unexpected value for {arg}"));
            }
            match key {
                'h' => {
                    println!("{USAGE}");
                    return Ok(None);
                }
                'V' => {
                    println!("fstrim (ext4-win) {}", env!("CARGO_PKG_VERSION"));
                    return Ok(None);
                }
                'a' => select(Targets::All)?,
                'v' => verbose = true,
                'n' => dry_run = true,
                'q' => quiet = true,
                'o' | 'l' | 'm' | 'U' => {
                    let value = inline
                        .map(str::to_owned)
                        .or_else(|| (!flags.as_str().is_empty()).then(|| flags.as_str().to_owned()))
                        .or_else(|| args.next())
                        .ok_or_else(|| format!("{arg} needs an argument"))?;
                    if key == 'U' {
                        ext4_security::parse_uuid(&value)
                            .map_err(|_| format!("invalid filesystem UUID: {value}"))?;
                        select(Targets::One(value))?;
                    } else {
                        let size =
                            bytes(&value).ok_or_else(|| format!("invalid byte count: {value}"))?;
                        match key {
                            'o' => offset = size,
                            'l' => length = Some(size),
                            _ => minimum = size,
                        }
                    }
                    break;
                }
                _ => return Err(format!("unknown option -{key}")),
            }
        }
        if arg == "-" {
            return Err("invalid mount point".into());
        }
    }
    Ok(Some(Scan {
        targets: targets.ok_or(USAGE)?,
        bounds: TrimBounds::new(offset, length, minimum)
            .map_err(|_| "invalid discard window or minimum")?,
        dry_run,
        verbose,
        quiet,
    }))
}

/// Multi-volume exit codes count failed filesystems, independently of bytes trimmed on each.
#[cfg(any(windows, test))]
fn status(all: bool, success: bool, failed: bool) -> ExitCode {
    match (all, success, failed) {
        (_, _, false) => ExitCode::SUCCESS,
        (false, _, true) => ExitCode::FAILURE,
        (true, false, true) => 32.into(),
        (true, true, true) => 64.into(),
    }
}

/// Includes progress on the error stream even when success output is disabled.
#[cfg(any(windows, test))]
fn progress(report: ext4_control::TrimReport) -> String {
    format!(
        "{:?} ({:#010x}), acknowledged bytes {}, uncertain bytes {}",
        report.outcome, report.status, report.acknowledged_bytes, report.uncertain_bytes
    )
}

#[cfg(any(windows, test))]
impl Scan {
    /// A known unsupported target is not a failed filesystem in an all-mount scan.
    /// # Errors
    /// Never hide partial progress or uncertainty as a skipped target.
    fn report(&self, target: &str, report: ext4_control::TrimReport) -> Result<(), String> {
        match report.outcome {
            ext4_control::TrimOutcome::Complete => {
                let count = report.acknowledged_bytes;
                if self.verbose {
                    println!("{target}: {count} B ({count} bytes) trimmed");
                }
                Ok(())
            }
            ext4_control::TrimOutcome::Unsupported
                if report.uncertain_bytes == 0
                    && report.acknowledged_bytes == 0
                    && (self.quiet || matches!(self.targets, Targets::All)) =>
            {
                if !self.quiet {
                    eprintln!("fstrim: {target}: {}", progress(report));
                }
                Ok(())
            }
            _ => Err(progress(report)),
        }
    }
}

#[cfg(windows)]
impl Scan {
    /// # Errors
    /// A lost response or a release failure never authorizes a repeat of this target.
    fn one(&self, target: &str, volume: &windows_host::VolumeTarget) -> Result<(), String> {
        if self.dry_run {
            if self.verbose {
                println!("{target}: 0 B (0 bytes) trimmed (dry run)");
            }
            return Ok(());
        }
        let report = windows_host::trim_volume(volume, self.bounds).map_err(|error| match error
            .submission
        {
            windows_host::TrimSubmission::Acknowledged(report) => {
                format!("{}: {error}", progress(report))
            }
            _ => error.to_string(),
        })?;
        self.report(target, report)
    }

    /// # Errors
    /// Enumeration errors precede all requests. Per-volume failures are aggregated.
    fn run(self) -> Result<ExitCode, String> {
        let all = matches!(self.targets, Targets::All);
        let mut failed = false;
        let mut success = false;
        let mut visit =
            |target: &str, volume: &windows_host::VolumeTarget| match self.one(target, volume) {
                Ok(()) => success = true,
                Err(error) => {
                    failed = true;
                    eprintln!("fstrim: {target}: {error}");
                }
            };
        match &self.targets {
            Targets::One(path) => visit(
                path,
                &windows_host::VolumeTarget::resolve(path)
                    .map_err(|error| format!("{path}: {error}"))?,
            ),
            Targets::All => {
                for volume in windows_host::VolumeTarget::mounted().map_err(|e| e.to_string())? {
                    visit(volume.device(), &volume);
                }
            }
        }
        Ok(status(all, success, failed))
    }
}

/// # Errors
/// Native discovery and control require a Windows filesystem session.
fn run() -> Result<ExitCode, String> {
    let args = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string().map_err(|_| "invalid Unicode argument"))
        .collect::<Result<Vec<_>, _>>()?;
    match parse(args.into_iter())? {
        None => Ok(ExitCode::SUCCESS),
        #[cfg(windows)]
        Some(scan) => scan.run(),
        #[cfg(not(windows))]
        Some(_) => Err("discard requires an ext4-win mount on Windows".into()),
    }
}

fn main() -> ExitCode {
    run().unwrap_or_else(|e| {
        eprintln!("fstrim: {e}");
        ExitCode::FAILURE
    })
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "TRIM argument and exit status mismatches fail the test harness"
)]
mod tests {
    use super::*;
    #[test]
    fn ranges_and_targets_are_validated_before_discovery() {
        let command = |args: &[&str]| parse(args.iter().map(|s| (*s).to_owned()));
        let scan = command(&["-vnq", "-o4K", "--length=16KiB", "-m", "512", "X:"]);
        assert!(
            matches!(scan, Ok(Some(Scan{targets:Targets::One(path),bounds,verbose:true,dry_run:true,quiet:true})) if path=="X:" && Ok(bounds)==TrimBounds::new(4096,Some(16384),512))
        );
        for args in [
            &["--all", "X:"][..],
            &["--uuid", "X:"],
            &["--length", "0", "X:"],
            &["-o", "-1", "X:"],
            &["--all", "--invalid"],
            &["X:", "Y:"],
        ] {
            assert!(command(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn unsupported_target_selection_preserves_progress_and_errors() {
        let report = ext4_control::TrimReport {
            uuid: ext4_core::FilesystemUuid::from_bytes([0; 16]),
            outcome: ext4_control::TrimOutcome::Unsupported,
            status: -1,
            acknowledged_bytes: 0,
            uncertain_bytes: 0,
        };
        for (args, success) in [
            (&["--all"][..], true),
            (&["X:"][..], false),
            (&["--quiet-unsupported", "X:"][..], true),
        ] {
            let outcomes = parse(args.iter().map(|arg| (*arg).to_owned())).map(|scan| {
                scan.map(|scan| {
                    [(0, 0), (0, 4096), (4096, 0)].map(|(acknowledged_bytes, uncertain_bytes)| {
                        scan.report(
                            "X:",
                            ext4_control::TrimReport {
                                acknowledged_bytes,
                                uncertain_bytes,
                                ..report
                            },
                        )
                        .is_ok()
                    })
                })
            });
            assert_eq!(outcomes, Ok(Some([success, false, false])), "{args:?}");
        }
    }

    #[test]
    fn range_units_and_exit_codes() {
        assert_eq!(bytes("2KiB"), Some(2048));
        assert_eq!(bytes("2KB"), Some(2000));
        assert_eq!(bytes("16EiB"), None);
        assert_eq!(status(true, true, true), ExitCode::from(64));
        assert_eq!(status(true, false, true), ExitCode::from(32));
        assert_eq!(status(false, false, true), ExitCode::FAILURE);
    }
}
