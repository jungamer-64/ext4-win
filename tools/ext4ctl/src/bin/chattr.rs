//! Update ext4 name comparison on empty directories.
use ext4_core::DirectoryCasefold;
use ext4ctl::Selection;
use std::{path::Path, process::ExitCode};

/// Only the casefold transition is available through the mounted directory protocol.
const USAGE: &str = "Usage: chattr [-RfV] {+F|-F} DIRECTORY...
  +F  enable casefold on an empty directory
  -F  disable casefold
  -R  descend into directories
  -f  suppress file diagnostics
  -V  report each acknowledged change";

/// # Errors
/// A transport error after submission is reported without retrying the edit.
fn apply(path: &Path, state: DirectoryCasefold) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_host::set_directory_casefold(path, state)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        Err(format!("{}: {state:?} requires Windows", path.display()))
    }
}

/// # Errors
/// Validate the complete attribute expression before editing any directory.
fn run(args: Vec<String>) -> Result<ExitCode, String> {
    let mut selection = Selection::Named;
    let mut quiet = false;
    let mut verbose = false;
    let mut state = None;
    let mut args = args.into_iter();
    let mut paths = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--" => {
                paths.extend(args);
                break;
            }
            "+F" | "-F" => {
                if state.is_some() {
                    return Err("multiple casefold changes".into());
                }
                state = Some(if arg == "+F" {
                    DirectoryCasefold::Enabled
                } else {
                    DirectoryCasefold::Disabled
                });
            }
            _ if arg.starts_with('-') && arg.len() > 1 => {
                for c in arg.chars().skip(1) {
                    match c {
                        'R' => selection = Selection::Tree,
                        'V' => verbose = true,
                        'f' => quiet = true,
                        _ => return Err(format!("unsupported option or attribute {arg}")),
                    }
                }
            }
            _ if arg.starts_with(['+', '=']) => return Err(format!("unsupported attribute {arg}")),
            _ => paths.push(arg),
        }
    }
    let state = state.ok_or("expected +F or -F")?;
    ext4ctl::visit_paths("chattr", &paths, selection, quiet, |path, _| {
        apply(path, state)?;
        if verbose {
            println!("casefold of '{}' set to {state:?}", path.display());
        }
        Ok(())
    })
}
fn main() -> ExitCode {
    ext4ctl::command("chattr", USAGE, run)
}
