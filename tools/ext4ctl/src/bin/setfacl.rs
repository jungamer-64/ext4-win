//! Edit access and inheritance ACLs against one observation of each inode.
use ext4_security::Principal;
use ext4ctl::{
    Selection,
    accounts::{Accounts, Database},
    acl::{Edit, MaskPolicy, Step, Syntax, parse_entries},
    options::{Argument, Options},
};
use std::{path::Path, process::ExitCode};
use windows_host::LinkMode;

/// Entry grammar follows the option list because both decide what an operand means.
const USAGE: &str = "Usage: setfacl [-bkndRP] [{-m|-x} ENTRIES] [{-M|-X} FILE] [OPTIONS] FILE...
       setfacl --restore=FILE [--test] [OPTIONS]
  -m, --modify ENTRIES       add or change entries
  -M, --modify-file FILE     read entries to change from a file (- for stdin)
  -x, --remove ENTRIES       remove entries, written without permissions
  -X, --remove-file FILE     read entries to remove from a file
  -b, --remove-all           remove every extended entry and the default ACL
  -k, --remove-default       remove the default ACL
      --set ENTRIES          replace the ACL
      --set-file FILE        replace the ACL with entries from a file
      --mask                 recalculate the mask despite an explicit entry
  -n, --no-mask              do not recalculate the mask
  -d, --default              apply the following entries to the default ACL
  -R, --recursive            walk real directories
  -P, --physical             skip symbolic link operands
      --restore FILE         restore owners, special bits and ACLs from getfacl output
      --test                 show the result without changing files
      --passwd FILE          resolve user names from passwd
      --group FILE           resolve group names from a group file
Entries: [d:]u:[NAME|ID]:PERMS  [d:]g:[NAME|ID]:PERMS  [d:]m::PERMS  [d:]o::PERMS
  PERMS is one octal digit or a combination of r, w, x, X and -.
  Names otherwise use the Windows account and mounted SID mapping.";

/// Long spellings. Uppercase targets outside the short set have no single-letter form.
const LONG: &[(&str, char)] = &[
    ("modify", 'm'),
    ("modify-file", 'M'),
    ("remove", 'x'),
    ("remove-file", 'X'),
    ("remove-all", 'b'),
    ("remove-default", 'k'),
    ("set", 's'),
    ("set-file", 'S'),
    ("mask", 'r'),
    ("no-mask", 'n'),
    ("default", 'd'),
    ("recursive", 'R'),
    ("physical", 'P'),
    ("restore", 'B'),
    ("test", 't'),
    ("passwd", 'p'),
    ("group", 'g'),
];

/// # Errors
/// Reports unreadable or non-text input before any inode changes.
fn read_input(source: &str) -> Result<String, String> {
    if source == "-" {
        std::io::read_to_string(std::io::stdin().lock())
    } else {
        std::fs::read_to_string(source)
    }
    .map_err(|e| format!("'{source}': {e}"))
}

/// # Errors
/// Reports planning and submission failures, naming a slot already changed on this inode.
#[cfg(windows)]
fn apply(
    path: &Path,
    links: LinkMode,
    edit: &Edit,
    recursive: bool,
    test: bool,
) -> Result<(), String> {
    use ext4_core::AclKind;
    use ext4ctl::acl::{Plan, policy, slot_value, summary};
    use std::io::Error;
    let plan = |observed: &windows_host::AclObservation<'_>| -> Result<Plan, String> {
        edit.plan(&observed.snapshot, observed.directory, recursive, |query| {
            observed.resolve(query).map_err(|e| e.to_string())
        })
    };
    let (text, changes) = windows_host::read_acl(path, links, |observed| {
        let next = plan(observed).map_err(Error::other)?;
        let current = |kind| policy(&observed.snapshot, kind).map_err(Error::other);
        let changes = [
            (
                AclKind::Access,
                current(AclKind::Access)?.as_ref() != Some(&next.access),
            ),
            (
                AclKind::Default,
                current(AclKind::Default)? != next.default_acl,
            ),
        ];
        Ok((summary(&next), changes))
    })
    .map_err(|e| e.to_string())?;
    if test {
        println!("{}: {text}", path.display());
        return Ok(());
    }
    let mut completed = "";
    for (kind, changed) in changes {
        if !changed {
            continue;
        }
        windows_host::change_acl(path, links, kind, |observed| {
            let next = plan(observed).map_err(Error::other)?;
            let policy = match kind {
                AclKind::Access => Some(&next.access),
                AclKind::Default => next.default_acl.as_ref(),
            };
            slot_value(policy).map_err(Error::other)
        })
        .map_err(|e| format!("{completed}{kind:?} ACL: {e}"))?;
        completed = "access ACL changed. ";
    }
    Ok(())
}

/// # Errors
/// The native inode controls require Windows.
#[cfg(not(windows))]
fn apply(path: &Path, _: LinkMode, _: &Edit, _: bool, _: bool) -> Result<(), String> {
    Err(format!("{} requires Windows", path.display()))
}

/// Complete state of one file in a getfacl listing.
#[derive(Debug, Eq, PartialEq)]
struct Saved<'a> {
    /// Name as listed.
    path: &'a Path,
    /// Recorded owner.
    owner: Option<Principal<ext4_core::Ext4Uid>>,
    /// Recorded owning group.
    group: Option<Principal<ext4_core::Ext4Gid>>,
    /// Setuid, setgid and sticky bits. A listing without flags has none.
    special: u16,
    /// Replacement of every listed slot.
    edit: Edit,
}

/// # Errors
/// Validates the entire listing, so a malformed tail cannot leave a partial restore.
fn parse_listing<'a>(input: &'a str, accounts: &Accounts) -> Result<Vec<Saved<'a>>, String> {
    let mut files: Vec<(Saved<'a>, String)> = Vec::new();
    for line in input.lines() {
        if let Some(name) = line.strip_prefix("# file: ") {
            if name.is_empty() || name.contains('\0') {
                return Err("invalid file header".into());
            }
            files.push((
                Saved {
                    path: Path::new(name),
                    owner: None,
                    group: None,
                    special: 0,
                    edit: Edit::default(),
                },
                String::new(),
            ));
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        let (file, entries) = files.last_mut().ok_or("missing file header")?;
        if let Some(owner) = line.strip_prefix("# owner: ") {
            file.owner = Some(accounts.user(owner)?);
        } else if let Some(group) = line.strip_prefix("# group: ") {
            file.group = Some(accounts.group(group)?);
        } else if let Some(flags) = line.strip_prefix("# flags: ") {
            file.special = match flags.as_bytes() {
                &[
                    uid @ (b's' | b'-'),
                    gid @ (b's' | b'-'),
                    sticky @ (b't' | b'-'),
                ] => [(uid, 0o4000), (gid, 0o2000), (sticky, 0o1000)]
                    .into_iter()
                    .filter(|(letter, _)| *letter != b'-')
                    .fold(0, |bits, (_, bit)| bits | bit),
                _ => return Err(format!("invalid flags '{flags}'")),
            };
        } else {
            entries.push_str(line);
            entries.push('\n');
        }
    }
    files
        .into_iter()
        .map(|(mut file, entries)| {
            let entries = parse_entries(&entries, Syntax::Assign, false, accounts)
                .map_err(|e| format!("'{}': {e}", file.path.display()))?;
            // A listing without default entries records the absence of an inheritance ACL.
            file.edit.steps = vec![Step::RemoveDefault, Step::Replace(entries)];
            file.edit.mask = MaskPolicy::Keep;
            Ok(file)
        })
        .collect()
}

/// Restores ownership before permissions because an ownership change retires setid bits.
/// # Errors
/// Names the failed component. Earlier components of this file stay acknowledged.
#[cfg(windows)]
fn restore_one(file: &Saved<'_>, test: bool) -> Result<(), String> {
    use ext4_security::Ownership;
    let links = LinkMode::Follow;
    let ownership = match (file.owner, file.group) {
        (Some(owner), Some(group)) => Some(Ownership::Both(owner, group)),
        (Some(owner), None) => Some(Ownership::User(owner)),
        (None, Some(group)) => Some(Ownership::Group(group)),
        (None, None) => None,
    };
    if test {
        return apply(file.path, links, &file.edit, false, true);
    }
    if let Some(ownership) = ownership {
        windows_host::change_ownership(file.path, links, ownership)
            .map_err(|e| format!("ownership: {e}"))?;
    }
    let special = |retain: u16, add: u16| {
        windows_host::change_permissions(file.path, links, |mode, _| {
            (mode & (0o777 | retain)) | add
        })
        .map(|_| ())
        .map_err(|e| format!("special mode bits: {e}"))
    };
    // Retire unwanted setid bits first so that the ACL cannot enable execution under them.
    special(file.special, 0)?;
    apply(file.path, links, &file.edit, false, false)?;
    if file.special != 0 {
        special(0, file.special)?;
    }
    Ok(())
}

/// # Errors
/// The native inode controls require Windows.
#[cfg(not(windows))]
fn restore_one(file: &Saved<'_>, _: bool) -> Result<(), String> {
    Err(format!("{} requires Windows", file.path.display()))
}

/// Options in effect when a group reaches its first target.
#[derive(Clone, Copy, Default)]
struct Settings {
    /// Bound on group-class permissions.
    mask: MaskPolicy,
    /// Descend into directories.
    recursive: bool,
    /// Skip symbolic link operands.
    physical: bool,
    /// Print rather than submit the change.
    test: bool,
}

/// Consecutive file operands share only the edit requests which precede them.
#[derive(Default)]
struct Group {
    /// As-written entries, resolved after reading any explicit account databases.
    requests: Vec<(char, bool, String)>,
    /// Files to which these entries apply, in command-line order.
    paths: Vec<String>,
}

impl Group {
    /// # Errors
    /// Validates each operation, including those for later files, before the first write.
    fn prepare(
        self,
        settings: Settings,
        accounts: &Accounts,
    ) -> Result<(Vec<String>, Edit, Settings), String> {
        if self.requests.is_empty() {
            return Err("no ACL operation specified".into());
        }
        if self.paths.is_empty() || self.paths.iter().any(String::is_empty) {
            return Err("missing file operand".into());
        }
        let steps = self
            .requests
            .into_iter()
            .map(|(flag, promote, text)| {
                let entries = |syntax| parse_entries(&text, syntax, promote, accounts);
                Ok(match flag {
                    'm' => Step::Modify(entries(Syntax::Assign)?),
                    'x' => Step::Remove(entries(Syntax::Remove)?),
                    's' => Step::Replace(entries(Syntax::Assign)?),
                    'b' => Step::RemoveExtended,
                    _ => Step::RemoveDefault,
                })
            })
            .collect::<Result<_, String>>()?;
        Ok((
            self.paths,
            Edit {
                steps,
                mask: settings.mask,
            },
            settings,
        ))
    }
}

/// # Errors
/// Rejects malformed specifications and unknown accounts before opening any target.
fn run_groups(
    args: Vec<String>,
    mut visit: impl FnMut(&[String], &Edit, Settings) -> Result<ExitCode, String>,
) -> Result<ExitCode, ext4ctl::CommandExit> {
    let mut options = Options::new(args, "mMxXbkndRP", LONG);
    let mut accounts = Accounts::default();
    let mut group = Group::default();
    let mut groups = Vec::new();
    let mut settings = Settings::default();
    let mut promote = false;
    let mut listing = None;
    while let Some(arg) = options.next_argument()? {
        let flag = match arg {
            Argument::Operand(path) => {
                group.paths.push(path);
                continue;
            }
            Argument::Flag(flag) => flag,
        };
        // Account databases are command-wide extensions, not Linux edit options.
        if !group.paths.is_empty() && !matches!(flag, 'p' | 'g') {
            groups.push((core::mem::take(&mut group), settings));
        }
        match flag {
            'm' | 'M' | 'x' | 'X' | 's' | 'S' => {
                let value = options.value()?;
                let text = if matches!(flag, 'M' | 'X' | 'S') {
                    read_input(&value)?
                } else {
                    value
                };
                group
                    .requests
                    .push((flag.to_ascii_lowercase(), promote, text));
            }
            'b' | 'k' => group.requests.push((flag, false, String::new())),
            'r' => settings.mask = MaskPolicy::Always,
            'n' => settings.mask = MaskPolicy::Keep,
            'd' => promote = true,
            'R' => settings.recursive = true,
            'P' => settings.physical = true,
            't' => settings.test = true,
            'B' => listing = Some(read_input(&options.value()?)?),
            'p' => accounts.load(Database::Passwd, &options.value()?)?,
            _ => accounts.load(Database::Group, &options.value()?)?,
        }
    }
    if let Some(listing) = listing {
        if !groups.is_empty()
            || !group.requests.is_empty()
            || !group.paths.is_empty()
            || settings.recursive
            || settings.physical
        {
            return Err("--restore conflicts with other edits and operands".into());
        }
        let mut status = ExitCode::SUCCESS;
        for file in parse_listing(&listing, &accounts)? {
            if let Err(error) = restore_one(&file, settings.test) {
                eprintln!("setfacl: '{}': {error}", file.path.display());
                status = ExitCode::FAILURE;
            }
        }
        return Ok(status);
    }
    groups.push((group, settings));
    let prepared = groups
        .into_iter()
        .map(|(group, settings)| group.prepare(settings, &accounts))
        .collect::<Result<Vec<_>, _>>()?;
    let mut status = ExitCode::SUCCESS;
    for (paths, edit, settings) in prepared {
        if visit(&paths, &edit, settings)? != ExitCode::SUCCESS {
            status = ExitCode::FAILURE;
        }
    }
    Ok(status)
}

/// # Errors
/// Returns argument errors before visiting the selected groups.
fn run(args: Vec<String>) -> Result<ExitCode, ext4ctl::CommandExit> {
    run_groups(args, |paths, edit, settings| {
        let selection = if settings.recursive {
            Selection::Tree
        } else {
            Selection::Named
        };
        ext4ctl::visit_paths("setfacl", paths, selection, false, |path, _| {
            if settings.physical && ext4ctl::is_link(path)? {
                return Ok(());
            }
            apply(
                path,
                LinkMode::Follow,
                edit,
                settings.recursive,
                settings.test,
            )
        })
    })
}

fn main() -> ExitCode {
    ext4ctl::command_with_usage_status("setfacl", USAGE, ExitCode::from(2), run)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ext4_core::{Ext4Gid, Ext4Uid};

    /// # Errors
    /// Reports edit syntax or planning errors from a command accepting two independent groups.
    /// # Panics
    /// Later edits and flags must not affect the files in the first group.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "each group and its resolved policy are compared with the Linux command sequence"
    )]
    fn ordered_edits_do_not_cross_operands() -> Result<(), ext4ctl::CommandExit> {
        let args = [
            "-m", "u::r--", "a", "a2", "--test", "-n", "-m", "u::rw-", "--", "-b",
        ];
        let snapshot = ext4_control::attributes::AclSnapshot {
            security: ext4_core::Ext4Security::new(
                ext4_core::Ext4Owner::new(Ext4Uid::from_u32(1), Ext4Gid::from_u32(1)),
                ext4_core::Ext4Permissions::new(0o640).map_err(|e| format!("{e:?}"))?,
            ),
            access: &[],
            default_acl: &[],
        };
        let mut seen = Vec::new();
        let status = run_groups(args.map(str::to_owned).to_vec(), |paths, edit, settings| {
            let plan = edit.plan(&snapshot, false, false, |_| {
                Err("unexpected named principal".into())
            })?;
            seen.push((
                paths.to_vec(),
                plan.access.owner().bits(),
                edit.mask,
                settings.test,
            ));
            Ok(ExitCode::SUCCESS)
        })?;
        assert_eq!(status, ExitCode::SUCCESS);
        assert_eq!(
            seen,
            [
                (
                    vec!["a".to_owned(), "a2".to_owned()],
                    4,
                    MaskPolicy::Automatic,
                    false
                ),
                (vec!["-b".to_owned()], 6, MaskPolicy::Keep, true)
            ]
        );
        Ok(())
    }

    /// # Panics
    /// A malformed promoted entry rejects the command before either group's files change.
    #[test]
    fn promotion_rejects_explicit_defaults_before_visiting() {
        for explicit in ["d:u::rw-", "default:user::rw-"] {
            let args = [
                "-m", "u::r--", "a", "-d", "-m", "g::r--", "-m", explicit, "b",
            ];
            let mut visited = false;
            let result = run_groups(args.map(str::to_owned).to_vec(), |_, _, _| {
                visited = true;
                Ok(ExitCode::SUCCESS)
            });
            assert!(result.is_err());
            assert!(!visited);
        }
        let args = ["-m", "d:u::rw-", "-d", "-m", "g::r--", "dir"];
        assert!(
            run_groups(args.map(str::to_owned).to_vec(), |_, _, _| Ok(
                ExitCode::SUCCESS
            ))
            .is_ok()
        );
    }

    /// # Errors
    /// Reports an unexpected rejection of a complete listing.
    /// # Panics
    /// Missing defaults are a recorded state, and any malformed record rejects the input.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "parsed records are asserted separately from listing rejection"
    )]
    fn listings_restore_complete_state() -> Result<(), String> {
        let accounts = Accounts::default();
        let input = "# file: X:\\a b\n# owner: 7\n# group: 8\n# flags: s-t\nuser::rwx\n\
                     user:5:rw-\t#effective:r--\ngroup::r--\nmask::r--\nother::---\n\n\
                     # file: b\nuser::rw-\ngroup::r--\nother::---\ndefault:user::rwx\n";
        let files = parse_listing(input, &accounts)?;
        let [first, second] = files.as_slice() else {
            return Err("expected two records".into());
        };
        assert_eq!(first.path, Path::new("X:\\a b"));
        assert_eq!(
            (first.owner, first.group, first.special),
            (
                Some(Principal::Numeric(Ext4Uid::from_u32(7))),
                Some(Principal::Numeric(Ext4Gid::from_u32(8))),
                0o5000
            )
        );
        assert_eq!((second.owner, second.special), (None, 0));
        assert_eq!(second.edit.steps.first(), Some(&Step::RemoveDefault));
        for tail in ["user:5", "# flags: xyz", "# file: \n", "# file: c\n"] {
            assert!(parse_listing(&format!("{input}{tail}"), &accounts).is_err());
        }
        assert!(parse_listing("user::rwx\n", &accounts).is_err());
        Ok(())
    }
}
