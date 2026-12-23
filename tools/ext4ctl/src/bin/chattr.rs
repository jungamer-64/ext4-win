//! Update project membership and name comparison of ext4 inodes.
use ext4_core::{DirectoryCasefold, Ext4ProjectId, ProjectEdit};
use ext4ctl::{Selection, accounts::project};
use std::{path::Path, process::ExitCode};

/// Attributes without a mounted-filesystem control are rejected rather than ignored.
const USAGE: &str = "Usage: chattr [-RfV] [-p PROJECT] [+P | -P] [+F | -F] FILE...
  +P  let new children inherit the directory's project
  -P  stop inheriting the project
  +F  enable casefold on an empty directory
  -F  disable casefold
  -p  assign a numeric project ID
  -R  descend into directories; +P and +F skip other files found below
  -f  suppress file diagnostics
  -V  report each acknowledged change";

/// Changes requested for every selected inode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Change {
    /// Name comparison of an empty directory.
    casefold: Option<DirectoryCasefold>,
    /// Project number and inheritance, submitted together.
    project: ProjectEdit,
}

impl Change {
    /// Drops the parts that only a directory can hold.
    fn for_other_files(self) -> Self {
        Self {
            casefold: None,
            project: ProjectEdit {
                inherit: self.project.inherit.filter(|inherit| !inherit),
                ..self.project
            },
        }
    }
}

/// # Errors
/// A transport error after submission is reported without retrying the edit.
fn apply(path: &Path, change: Change) -> Result<(), String> {
    #[cfg(windows)]
    {
        if change.project != ProjectEdit::default() {
            windows_host::change_project(path, change.project).map_err(|e| e.to_string())?;
        }
        if let Some(state) = change.casefold {
            windows_host::set_directory_casefold(path, state).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err(format!("{}: {change:?} requires Windows", path.display()))
    }
}

/// Fills one attribute, which may be named only once.
/// # Errors
/// Rejects a repeated or contradictory attribute.
fn set<T>(slot: &mut Option<T>, value: T, name: &str) -> Result<(), String> {
    match slot.replace(value) {
        None => Ok(()),
        Some(_) => Err(format!("multiple {name} changes")),
    }
}

/// # Errors
/// Validate the complete attribute expression before editing any inode.
fn run(args: Vec<String>) -> Result<ExitCode, String> {
    let mut selection = Selection::Named;
    let mut quiet = false;
    let mut verbose = false;
    let mut change = Change::default();
    let mut args = args.into_iter();
    let mut paths = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--" {
            paths.extend(args);
            break;
        }
        let enable = match arg.chars().next() {
            Some('+') => true,
            Some('-') if arg.len() > 1 => false,
            Some('=') => return Err(format!("unsupported attribute {arg}")),
            _ => {
                paths.push(arg);
                continue;
            }
        };
        let mut letters = arg.chars();
        letters.next();
        while let Some(letter) = letters.next() {
            match letter {
                'F' => {
                    let state = if enable {
                        DirectoryCasefold::Enabled
                    } else {
                        DirectoryCasefold::Disabled
                    };
                    set(&mut change.casefold, state, "casefold")?;
                }
                'P' => set(&mut change.project.inherit, enable, "inheritance")?,
                'R' if !enable => selection = Selection::Tree,
                'V' if !enable => verbose = true,
                'f' if !enable => quiet = true,
                'p' if !enable => {
                    let attached = letters.as_str();
                    let value = if attached.is_empty() {
                        args.next().ok_or("missing project for -p")?
                    } else {
                        attached.to_owned()
                    };
                    let id = Ext4ProjectId::from_u32(project(&value)?);
                    set(&mut change.project.id, id, "project")?;
                    break;
                }
                _ => return Err(format!("unsupported option or attribute {arg}")),
            }
        }
    }
    if change == Change::default() {
        return Err("expected -p PROJECT, +P, -P, +F or -F".into());
    }
    ext4ctl::visit_paths("chattr", &paths, selection, quiet, |path, named| {
        let directory =
            named || std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir());
        let change = if directory {
            change
        } else {
            change.for_other_files()
        };
        if change == Change::default() {
            return Ok(());
        }
        apply(path, change)?;
        if verbose {
            println!("attributes of '{}' changed: {change:?}", path.display());
        }
        Ok(())
    })
}

fn main() -> ExitCode {
    ext4ctl::command("chattr", USAGE, run)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Recursion must still move files between projects without giving them directory state.
    #[test]
    fn files_keep_only_their_own_attributes() {
        let id = Some(Ext4ProjectId::from_u32(4));
        let change = |casefold, inherit| Change {
            casefold,
            project: ProjectEdit { id, inherit },
        };
        assert_eq!(
            change(Some(DirectoryCasefold::Enabled), Some(true)).for_other_files(),
            change(None, None)
        );
        assert_eq!(
            change(None, Some(false)).for_other_files(),
            change(None, Some(false))
        );
    }

    /// # Panics
    /// No partially valid attribute expression may reach a file.
    #[test]
    fn expressions_are_validated_first() {
        for args in [
            &["+Fi", "a"][..],
            &["+P", "-P", "a"],
            &["-p", "name", "a"],
            &["-p"],
            &["+R", "a"],
            &["=P", "a"],
            &["-R", "a"],
        ] {
            let args = args.iter().map(|arg| (*arg).to_owned()).collect();
            assert!(run(args).is_err());
        }
    }
}
