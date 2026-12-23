//! Parse one assignment before visiting targets. Explicit account files own their
//! name domain for the whole invocation. Windows names remain SIDs until driver admission.
use crate::Selection;
use ext4_core::{Ext4Gid, Ext4Uid};
use ext4_security::{Ownership, Principal, Sid};
use std::{path::Path, process::ExitCode};
use windows_host::LinkMode;

/// A command fixes the permitted components, including for reference operands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// OWNER, OWNER:GROUP, OWNER: or :GROUP.
    Chown,
    /// Only a group operand is valid.
    Chgrp,
}

/// Explicit passwd and group snapshots. Account files are never discovered implicitly.
#[derive(Default)]
struct Accounts {
    /// passwd records, including the primary GID.
    users: Option<String>,
    /// group records. Member lists are not authority for a user's primary GID.
    groups: Option<String>,
}

/// # Errors
/// Rejects overflow, nondecimal fields, empty values and the unchanged-ID sentinel.
fn number(value: &str) -> Result<u32, String> {
    if !value.is_empty()
        && value.bytes().all(|c| c.is_ascii_digit())
        && let Ok(id) = value.parse::<u32>()
        && id != u32::MAX
    {
        return Ok(id);
    }
    Err(format!("invalid numeric ID '{value}'"))
}

/// # Errors
/// Reject malformed numeric input rather than retrying it as an account name.
fn numeric(value: &str) -> Result<Option<u32>, String> {
    if let Some(id) = value.strip_prefix('+') {
        return number(id).map(Some);
    }
    if value.bytes().all(|c| c.is_ascii_digit()) {
        return number(value).map(Some);
    }
    Ok(None)
}

/// # Errors
/// Reports an invalid SID, unresolved Windows name or unavailable lookup service.
fn windows_account(name: &str) -> Result<Sid, String> {
    #[cfg(windows)]
    {
        windows_host::resolve_identity(name).map_err(|e| format!("Windows account '{name}': {e}"))
    }
    #[cfg(not(windows))]
    {
        Err(format!(
            "Windows account resolution unavailable for '{name}'"
        ))
    }
}

/// # Errors
/// Enforces uniqueness for the requested name or login UID. The passwd file's
/// fourth field is authoritative for the login group even when a group file exists.
fn account_record(
    records: &str,
    key: &str,
    by_id: bool,
    passwd: bool,
) -> Result<(u32, Option<u32>), String> {
    let mut found = None;
    for line in records
        .lines()
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let mut fields = line.split(':');
        let invalid = || format!("invalid account record for '{key}'");
        let name = fields.next().ok_or_else(invalid)?;
        let id = fields.nth(1).ok_or_else(invalid)?;
        if (if by_id { id } else { name }) != key {
            continue;
        }
        let value = number(id)?;
        let primary = if passwd {
            Some(number(fields.next().ok_or_else(invalid)?)?)
        } else {
            None
        };
        if name.is_empty() || fields.count() != if passwd { 3 } else { 1 } {
            return Err(invalid());
        }
        if found.replace((value, primary)).is_some() {
            return Err(format!("ambiguous account '{key}'"));
        }
    }
    found.ok_or_else(|| format!("unknown account '{key}' in selected file"))
}

impl Accounts {
    /// # Errors
    /// A named account from an explicit group file cannot fall through to Windows.
    fn group(&self, value: &str) -> Result<Principal<Ext4Gid>, String> {
        if let Some(id) = numeric(value)? {
            return Ok(Principal::Numeric(Ext4Gid::from_u32(id)));
        }
        if let Some(groups) = &self.groups {
            let (id, _) = account_record(groups, value, false, false)?;
            return Ok(Principal::Numeric(Ext4Gid::from_u32(id)));
        }
        windows_account(value).map(Principal::Windows)
    }

    /// # Errors
    /// Reject ambiguous names and missing primary group information before opening targets.
    fn parse(&self, operation: Operation, operand: &str) -> Result<Ownership, String> {
        if operation == Operation::Chgrp {
            if operand.contains(':') {
                return Err("expected a group name or ID".into());
            }
            return self.group(operand).map(Ownership::Group);
        }
        let (user, group) = operand
            .split_once(':')
            .map_or((operand, None), |(u, g)| (u, Some(g)));
        if group.is_some_and(|g| g.contains(':')) {
            return Err("too many ownership components".into());
        }
        if user.is_empty() {
            return self
                .group(group.ok_or("missing owner")?)
                .map(Ownership::Group);
        }
        let (owner, primary) = if let Some(id) = numeric(user)? {
            let primary = if group == Some("") {
                let users = self.users.as_ref().ok_or("login group requires --passwd")?;
                account_record(users, &id.to_string(), true, true)?.1
            } else {
                None
            };
            (Principal::Numeric(Ext4Uid::from_u32(id)), primary)
        } else if let Some(users) = &self.users {
            let (id, primary) = account_record(users, user, false, true)?;
            (Principal::Numeric(Ext4Uid::from_u32(id)), primary)
        } else {
            if group == Some("") {
                return Err("login group requires --passwd".into());
            }
            (Principal::Windows(windows_account(user)?), None)
        };
        let group = match group {
            None => return Ok(Ownership::User(owner)),
            Some("") => {
                Principal::Numeric(Ext4Gid::from_u32(primary.ok_or("unknown login group")?))
            }
            Some(g) => self.group(g)?,
        };
        Ok(Ownership::Both(owner, group))
    }
}

/// # Errors
/// Reference metadata must be available before any operand is updated.
fn reference(operation: Operation, name: &str) -> Result<Ownership, String> {
    let info =
        crate::stat(Path::new(name), LinkMode::Follow).map_err(|e| format!("'{name}': {e}"))?;
    let group = Principal::Numeric(Ext4Gid::from_u32(info.gid));
    Ok(match operation {
        Operation::Chown => Ownership::Both(Principal::Numeric(Ext4Uid::from_u32(info.uid)), group),
        Operation::Chgrp => Ownership::Group(group),
    })
}

/// # Errors
/// Retains uncertain submission and acknowledged-close diagnostics from the host.
fn apply(path: &Path, links: LinkMode, assignment: Ownership) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_host::change_ownership(path, links, assignment).map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        Err(format!(
            "{}: {assignment:?} ({links:?}) requires Windows",
            path.display()
        ))
    }
}

/// Runs one ownership command with a fixed interpretation of name and reference operands.
/// # Errors
/// Returns argument and name resolution errors before the first submission.
pub fn run(operation: Operation, args: Vec<String>) -> Result<ExitCode, String> {
    let name = match operation {
        Operation::Chown => "chown",
        Operation::Chgrp => "chgrp",
    };
    let mut selection = Selection::Named;
    let mut links = None;
    let mut quiet = false;
    let mut verbose = false;
    let mut accounts = Accounts::default();
    let mut source = None;
    let mut paths = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "--" {
            paths.extend(args);
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            paths.push(arg);
            continue;
        }
        match arg.as_str() {
            "--recursive" => selection = Selection::PhysicalTree,
            "--dereference" => links = Some(LinkMode::Follow),
            "--no-dereference" => links = Some(LinkMode::Itself),
            "--silent" | "--quiet" => quiet = true,
            "--verbose" => verbose = true,
            _ if arg.starts_with("--") => {
                let (key, inline) = arg
                    .split_once('=')
                    .map_or((arg.as_str(), None), |(key, value)| {
                        (key, Some(value.to_owned()))
                    });
                if !matches!(key, "--reference" | "--group" | "--passwd")
                    || (key == "--passwd" && operation == Operation::Chgrp)
                {
                    return Err(format!("unknown option {arg}"));
                }
                let value = inline
                    .or_else(|| args.next())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("missing value for {key}"))?;
                if key == "--reference" {
                    source = Some(value);
                    continue;
                }
                let records =
                    std::fs::read_to_string(&value).map_err(|e| format!("'{value}': {e}"))?;
                if key == "--passwd" {
                    accounts.users = Some(records);
                } else {
                    accounts.groups = Some(records);
                }
            }
            _ => {
                for option in arg.chars().skip(1) {
                    match option {
                        'R' => selection = Selection::PhysicalTree,
                        'h' => links = Some(LinkMode::Itself),
                        'f' => quiet = true,
                        'v' => verbose = true,
                        _ => return Err(format!("unknown option -{option}")),
                    }
                }
            }
        }
    }
    if selection == Selection::PhysicalTree && links == Some(LinkMode::Follow) {
        return Err("recursive dereference is unsupported".into());
    }
    let links = links.unwrap_or(if selection == Selection::PhysicalTree {
        LinkMode::Itself
    } else {
        LinkMode::Follow
    });
    let (assignment, targets) = if let Some(path) = source {
        (reference(operation, &path)?, paths.as_slice())
    } else {
        let (operand, targets) = paths.split_first().ok_or("missing ownership operand")?;
        (accounts.parse(operation, operand)?, targets)
    };
    crate::visit_paths(name, targets, selection, quiet, |path, _| {
        apply(path, links, assignment)?;
        if verbose {
            println!("ownership request for '{}' acknowledged", path.display());
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    /// # Panics
    /// Login groups come from passwd, while explicit group names use the group database.
    #[test]
    fn explicit_names_and_numeric_ids() {
        let accounts = Accounts {
            users: Some("alice:x:1001:25::/home/alice:/bin/sh\n".into()),
            groups: Some("staff:x:26:alice\n".into()),
        };
        let uid = Principal::Numeric(Ext4Uid::from_u32(1001));
        let gid = |id| Principal::Numeric(Ext4Gid::from_u32(id));
        for value in ["alice:", "1001:"] {
            assert_eq!(
                accounts.parse(Operation::Chown, value),
                Ok(Ownership::Both(uid, gid(25)))
            );
        }
        assert_eq!(
            accounts.parse(Operation::Chown, "alice:staff"),
            Ok(Ownership::Both(uid, gid(26)))
        );
        assert_eq!(
            accounts.parse(Operation::Chown, ":staff"),
            Ok(Ownership::Group(gid(26)))
        );
        assert_eq!(
            accounts.parse(Operation::Chgrp, "+26"),
            Ok(Ownership::Group(gid(26)))
        );
        for value in [
            ":",
            "alice:a:b",
            "nobody",
            "4294967295",
            "4294967296",
            "alice:missing",
        ] {
            assert!(accounts.parse(Operation::Chown, value).is_err());
        }
        assert!(
            Accounts::default()
                .parse(Operation::Chown, "alice:")
                .is_err()
        );
        assert!(account_record("staff:x:21:\nstaff:x:31:", "staff", false, false).is_err());
    }
}
