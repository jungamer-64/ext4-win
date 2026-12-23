//! Parse one ownership assignment before visiting targets.
use crate::{
    Selection,
    accounts::{Accounts, Database},
    options::Options,
};
use ext4_core::{Ext4Gid, Ext4Uid};
use ext4_security::{Ownership, Principal};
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

/// # Errors
/// Reject ambiguous names and missing primary group information before opening targets.
fn assignment(
    accounts: &Accounts,
    operation: Operation,
    operand: &str,
) -> Result<Ownership, String> {
    if operand.is_empty() || (operation == Operation::Chown && operand == ":") {
        return Ok(Ownership::Keep);
    }
    if operation == Operation::Chgrp {
        if operand.contains(':') {
            return Err("expected a group name or ID".into());
        }
        return accounts.group(operand).map(Ownership::Group);
    }
    let Some((user, group)) = operand.split_once(':') else {
        return accounts.user(operand).map(Ownership::User);
    };
    if group.contains(':') {
        return Err("too many ownership components".into());
    }
    if user.is_empty() {
        return accounts.group(group).map(Ownership::Group);
    }
    let group = if group.is_empty() {
        accounts.login_group(user)?
    } else {
        accounts.group(group)?
    };
    Ok(Ownership::Both(accounts.user(user)?, group))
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

/// Long spellings common to both commands, followed by the login-group source of chown.
static OPTIONS: [(&str, char); 9] = [
    ("recursive", 'R'),
    ("no-dereference", 'h'),
    ("dereference", 'L'),
    ("silent", 'f'),
    ("quiet", 'f'),
    ("verbose", 'v'),
    ("reference", 's'),
    ("group", 'g'),
    ("passwd", 'p'),
];

/// Runs one ownership command with a fixed interpretation of name and reference operands.
/// # Errors
/// Returns argument and name resolution errors before the first submission.
pub fn run(operation: Operation, args: Vec<String>) -> Result<ExitCode, crate::CommandExit> {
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
    let (short, long): (_, &[_]) = match operation {
        Operation::Chown => ("Rhfv", &OPTIONS),
        Operation::Chgrp => (
            "Rhfv",
            OPTIONS.split_last().map_or(&[], |(_, common)| common),
        ),
    };
    let mut options = Options::new(args, short, long);
    while let Some(flag) = options.next_flag()? {
        match flag {
            'R' => selection = Selection::PhysicalTree,
            'h' => links = Some(LinkMode::Itself),
            'L' => links = Some(LinkMode::Follow),
            'f' => quiet = true,
            'v' => verbose = true,
            's' => source = Some(options.value()?),
            'g' => accounts.load(Database::Group, &options.value()?)?,
            _ => accounts.load(Database::Passwd, &options.value()?)?,
        }
    }
    let paths = options.into_operands();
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
        (assignment(&accounts, operation, operand)?, targets)
    };
    crate::visit_paths(name, targets, selection, quiet, |path, _| {
        apply(path, links, assignment)?;
        if verbose {
            println!("ownership request for '{}' acknowledged", path.display());
        }
        Ok(())
    })
    .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Each separator form selects its own ownership components.
    #[test]
    fn ownership_components() {
        let accounts = Accounts::default();
        let uid = Principal::Numeric(Ext4Uid::from_u32(1001));
        let gid = Principal::Numeric(Ext4Gid::from_u32(26));
        for (operation, operand, expected) in [
            (Operation::Chown, "1001", Ownership::User(uid)),
            (Operation::Chown, ":", Ownership::Keep),
            (Operation::Chown, "", Ownership::Keep),
            (Operation::Chgrp, "", Ownership::Keep),
            (Operation::Chown, "+1001:26", Ownership::Both(uid, gid)),
            (Operation::Chown, ":26", Ownership::Group(gid)),
            (Operation::Chgrp, "+26", Ownership::Group(gid)),
        ] {
            assert_eq!(assignment(&accounts, operation, operand), Ok(expected));
        }
        for operand in ["1:2:3", "1001:", "4294967295"] {
            assert!(assignment(&accounts, Operation::Chown, operand).is_err());
        }
        assert!(assignment(&accounts, Operation::Chgrp, "1:2").is_err());
        assert!(assignment(&accounts, Operation::Chgrp, ":").is_err());
    }
}
