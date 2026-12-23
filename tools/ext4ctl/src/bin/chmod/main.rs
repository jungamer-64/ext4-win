//! Change the ext4 permission bits and any corresponding access ACL.
mod mode;
use ext4ctl::Selection;
use mode::Change;
use std::{path::Path, process::ExitCode};

/// Mode classes and traversal options are independent.
const USAGE: &str = "Usage: chmod [-Rcfv] MODE FILE...
       chmod [-Rcfv] --reference=FILE FILE...
  MODE is octal 0000-7777 or symbolic [ugoa][+-=][rwxXstugo], e.g. u+x,go=r
  -R, --recursive   skip links encountered during descent
  -c, --changes     report changed modes
  -v, --verbose     report all successful modes
  -f, --silent      suppress file diagnostics";

/// Selects when to report an acknowledged mode.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Report {
    /// Emit no successful records.
    Silent,
    /// Print only actual changes.
    Changed,
    /// Include unchanged modes.
    All,
}

/// # Errors
/// Propagates a reference lookup or mode conversion failure.
fn reference(path: &str) -> Result<Change, String> {
    let stat = ext4ctl::stat(Path::new(path), windows_host::LinkMode::Follow)
        .map_err(|e| format!("'{path}': {e}"))?;
    format!("{:05o}", stat.mode & 0o7777).parse()
}

/// # Errors
/// Preserves the requested and acknowledged modes when the setter or close fails.
#[cfg(windows)]
fn apply(path: &Path, named: bool, change: &Change, report: Report) -> Result<(), String> {
    let links = if named {
        windows_host::LinkMode::Follow
    } else {
        windows_host::LinkMode::Itself
    };
    let (before, after) = windows_host::change_permissions(path, links, |bits, directory| {
        change.apply(bits, directory)
    })
    .map_err(|e| e.to_string())?;
    if before != after && report != Report::Silent {
        println!(
            "mode of '{}' changed from {before:04o} ({}) to {after:04o} ({})",
            path.display(),
            ext4ctl::symbolic(before),
            ext4ctl::symbolic(after)
        );
    } else if report == Report::All {
        println!(
            "mode of '{}' retained as {after:04o} ({})",
            path.display(),
            ext4ctl::symbolic(after)
        );
    }
    Ok(())
}

/// # Errors
/// The native setter is unavailable on portable hosts.
#[cfg(not(windows))]
fn apply(_: &Path, _: bool, _: &Change, _: Report) -> Result<(), String> {
    Err("requires Windows".into())
}

/// # Errors
/// Rejects missing operands and malformed changes before submitting any edits.
fn run(args: Vec<String>) -> Result<ExitCode, ext4ctl::CommandExit> {
    let mut selection = Selection::Named;
    let mut report = Report::Silent;
    let mut quiet = false;
    let mut source = None;
    let mut paths = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        ext4ctl::CommandExit::check_option(&arg)?;
        match arg.as_str() {
            "--" => {
                paths.extend(args);
                break;
            }
            "--recursive" => selection = Selection::FollowNamedTree,
            "--changes" => report = Report::Changed,
            "--verbose" => report = Report::All,
            "--silent" | "--quiet" => quiet = true,
            "--reference" => source = Some(args.next().ok_or("missing reference")?),
            _ if arg.starts_with("--reference=") => {
                source = Some(arg.split_once('=').ok_or("missing reference")?.1.to_owned())
            }
            _ if arg.starts_with('-')
                && arg.len() > 1
                && arg
                    .chars()
                    .skip(1)
                    .all(|c| matches!(c, 'R' | 'f' | 'v' | 'c')) =>
            {
                for c in arg.chars().skip(1) {
                    match c {
                        'R' => selection = Selection::FollowNamedTree,
                        'f' => quiet = true,
                        'v' => report = Report::All,
                        _ => report = Report::Changed,
                    }
                }
            }
            _ if arg.starts_with("--") => return Err(format!("unknown option {arg}").into()),
            _ => paths.push(arg),
        }
    }
    let (change, targets) = if let Some(path) = source {
        (reference(&path)?, paths.as_slice())
    } else {
        let (mode, targets) = paths.split_first().ok_or("missing mode")?;
        (mode.parse()?, targets)
    };
    ext4ctl::visit_paths("chmod", targets, selection, quiet, |path, named| {
        apply(path, named, &change, report)
    })
    .map_err(Into::into)
}
fn main() -> ExitCode {
    ext4ctl::command("chmod", USAGE, run)
}
