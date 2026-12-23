//! Update project membership and name comparison of ext4 inodes.
use ext4_core::{DirectoryCasefold, Ext4ProjectId, ProjectEdit};
use ext4ctl::Selection;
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
    /// An inode flag change precedes any project transfer. A rejected or unacknowledged
    /// casefold request must not charge the inode to a new project.
    /// # Errors
    /// Stops after the first failed request; an earlier acknowledged edit is not rolled back.
    #[cfg(any(windows, test))]
    fn submit<E>(
        self,
        casefold: impl FnOnce(DirectoryCasefold) -> Result<(), E>,
        project: impl FnOnce(ProjectEdit) -> Result<(), E>,
    ) -> Result<(), E> {
        if let Some(state) = self.casefold {
            casefold(state)?;
        }
        if self.project != ProjectEdit::default() {
            project(self.project)?;
        }
        Ok(())
    }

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
        change.submit(
            |state| {
                windows_host::set_directory_casefold(path, state)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            },
            |edit| windows_host::change_project(path, edit).map_err(|e| e.to_string()),
        )
    }
    #[cfg(not(windows))]
    {
        Err(format!("{}: {change:?} requires Windows", path.display()))
    }
}

/// chattr's project operand uses a leading zero for octal and 0x for hexadecimal.
/// # Errors
/// Rejects invalid digits, overflow, and the reserved all-ones ID.
fn project_id(value: &str) -> Result<Ext4ProjectId, String> {
    let unsigned = value.strip_prefix('+').unwrap_or(value);
    let (digits, base) = if let Some(hex) = unsigned
        .strip_prefix("0x")
        .or_else(|| unsigned.strip_prefix("0X"))
    {
        (hex, 16)
    } else if unsigned.starts_with('0') {
        (unsigned, 8)
    } else {
        (unsigned, 10)
    };
    if !digits.starts_with('+')
        && let Ok(id) = u32::from_str_radix(digits, base)
        && id != u32::MAX
    {
        return Ok(Ext4ProjectId::from_u32(id));
    }
    Err(format!("invalid numeric project ID '{value}'"))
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
fn run(args: Vec<String>) -> Result<ExitCode, ext4ctl::CommandExit> {
    let mut selection = Selection::Named;
    let mut quiet = false;
    let mut verbose = false;
    let mut change = Change::default();
    let mut args = args.into_iter();
    let mut paths = Vec::new();
    while let Some(arg) = args.next() {
        ext4ctl::CommandExit::check_option(&arg)?;
        if arg == "--" {
            paths.extend(args);
            break;
        }
        let enable = match arg.chars().next() {
            Some('+') => true,
            Some('-') if arg.len() > 1 => false,
            Some('=') => return Err(format!("unsupported attribute {arg}").into()),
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
                    let id = project_id(&value)?;
                    set(&mut change.project.id, id, "project")?;
                    break;
                }
                _ => return Err(format!("unsupported option or attribute {arg}").into()),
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
    .map_err(Into::into)
}

fn main() -> ExitCode {
    ext4ctl::command("chattr", USAGE, run)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Octal and hex operands must select the same project as their decimal equivalents.
    #[test]
    fn numeric_project_operands() {
        for (operand, id) in [
            ("0", 0),
            ("010", 8),
            ("0x10", 16),
            ("+0XFF", 255),
            ("10", 10),
        ] {
            assert_eq!(project_id(operand), Ok(Ext4ProjectId::from_u32(id)));
        }
        for invalid in ["09", "0x", "0x+2", "++2", "-1", "0x100000000", "4294967295"] {
            assert!(project_id(invalid).is_err(), "{invalid}");
        }
    }

    /// # Panics
    /// A directory that rejects casefold keeps its previous project and charge.
    #[test]
    fn rejected_casefold_does_not_submit_a_project_edit() {
        let change = Change {
            casefold: Some(DirectoryCasefold::Enabled),
            project: ProjectEdit {
                id: Some(Ext4ProjectId::from_u32(42)),
                inherit: None,
            },
        };
        let mut assigned = None;
        let result = change.submit(
            |_| Err("directory not empty"),
            |edit| {
                assigned = edit.id;
                Ok(())
            },
        );
        assert_eq!(result, Err("directory not empty"));
        assert_eq!(assigned, None);
        assert_eq!(
            change.submit(
                |_| Ok::<(), &str>(()),
                |edit| {
                    assigned = edit.id;
                    Ok(())
                }
            ),
            Ok(())
        );
        assert_eq!(assigned, change.project.id);
    }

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
