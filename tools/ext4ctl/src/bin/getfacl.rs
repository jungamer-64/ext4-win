//! Report committed access and inheritance policy in numeric ACL notation.
use ext4ctl::{Selection, acl::Effective, options::Options};
use std::{path::Path, process::ExitCode};
use windows_host::LinkMode;

/// Account resolution is deliberately numeric on output.
const USAGE: &str = "Usage: getfacl [-adceEsRPpn] FILE...
  -a, --access           access entries only
  -d, --default          default entries only
  -c, --omit-header      suppress the file, owner and group header
  -e, --all-effective    show effective permissions of every masked entry
  -E, --no-effective     hide effective permission comments
  -s, --skip-base        skip files whose mode is their entire policy
  -R, --recursive        walk real directories
  -P, --physical         skip symbolic link operands
  -p, --absolute-names   keep names as given (always the case)
  -n, --numeric          numeric IDs (always the case)";

/// Long spellings of the single-letter options.
const LONG: &[(&str, char)] = &[
    ("access", 'a'),
    ("default", 'd'),
    ("omit-header", 'c'),
    ("all-effective", 'e'),
    ("no-effective", 'E'),
    ("skip-base", 's'),
    ("recursive", 'R'),
    ("physical", 'P'),
    ("absolute-names", 'p'),
    ("numeric", 'n'),
];

/// Output filters independent of target selection.
#[derive(Debug, Default)]
struct Display {
    /// Include the access ACL explicitly.
    access: bool,
    /// Include the inheritance ACL explicitly.
    default_acl: bool,
    /// Suppress per-file comments.
    omit_header: bool,
    /// Skip inodes without a stored ACL beyond their mode.
    skip_base: bool,
    /// Effective permission comments.
    effective: Effective,
}

/// Renders one file, or nothing when it is filtered out.
/// # Errors
/// Reports malformed stored ACLs and a name that would break the restore format.
#[cfg(any(windows, test))]
fn record(
    path: &Path,
    snapshot: &ext4_control::attributes::AclSnapshot<'_>,
    display: &Display,
) -> Result<String, String> {
    use ext4_core::AclKind;
    use ext4ctl::acl::{policy, render};
    let access = policy(snapshot, AclKind::Access)?;
    let default_acl = policy(snapshot, AclKind::Default)?;
    if display.skip_base
        && default_acl.is_none()
        && access.as_ref().is_none_or(|acl| acl.mask().is_none())
    {
        return Ok(String::new());
    }
    let mut text = String::new();
    if !display.omit_header {
        let name = path.display().to_string();
        if name.contains(['\n', '\r']) {
            return Err("name cannot be represented in an ACL listing".into());
        }
        let owner = snapshot.security.owner();
        text.push_str(&format!(
            "# file: {name}\n# owner: {}\n# group: {}\n",
            owner.uid().as_u32(),
            owner.gid().as_u32()
        ));
        let bits = snapshot.security.permissions().as_u16();
        if bits & 0o7000 != 0 {
            let flags: String = [(0o4000, 's'), (0o2000, 's'), (0o1000, 't')]
                .into_iter()
                .map(|(mask, c)| if bits & mask == 0 { '-' } else { c })
                .collect();
            text.push_str(&format!("# flags: {flags}\n"));
        }
    }
    let show_access = display.access || !display.default_acl;
    if let Some(acl) = access.filter(|_| show_access) {
        text.push_str(&render(&acl, "", display.effective));
    }
    if let Some(acl) = default_acl.filter(|_| display.default_acl || !display.access) {
        let prefix = if show_access { "default:" } else { "" };
        text.push_str(&render(&acl, prefix, display.effective));
    }
    text.push('\n');
    Ok(text)
}

/// # Errors
/// Missing ext4 support or malformed ACLs fail this operand.
fn read(path: &Path, links: LinkMode, display: &Display) -> Result<(), String> {
    #[cfg(windows)]
    {
        let text = windows_host::read_acl(path, links, |observed| {
            record(path, &observed.snapshot, display).map_err(std::io::Error::other)
        })
        .map_err(|e| e.to_string())?;
        print!("{text}");
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err(format!(
            "{} ({links:?}, {display:?}) requires Windows",
            path.display()
        ))
    }
}

/// # Errors
/// Rejects unsupported options before issuing native queries.
fn run(args: Vec<String>) -> Result<ExitCode, ext4ctl::CommandExit> {
    let mut options = Options::new(args, "adceEsRPpn", LONG);
    let mut selection = Selection::Named;
    let mut physical = false;
    let mut display = Display::default();
    while let Some(flag) = options.next_flag()? {
        match flag {
            'a' => display.access = true,
            'd' => display.default_acl = true,
            'c' => display.omit_header = true,
            'e' => display.effective = Effective::Always,
            'E' => display.effective = Effective::Hidden,
            's' => display.skip_base = true,
            'R' => selection = Selection::Tree,
            'P' => physical = true,
            _ => {}
        }
    }
    let paths = options.into_operands();
    ext4ctl::visit_paths("getfacl", &paths, selection, false, |path, named| {
        if physical && ext4ctl::is_link(path)? {
            return Ok(());
        }
        let links = if named {
            LinkMode::Follow
        } else {
            LinkMode::Itself
        };
        read(path, links, &display)
    })
    .map_err(Into::into)
}

fn main() -> ExitCode {
    ext4ctl::command_with_usage_status("getfacl", USAGE, ExitCode::from(2), run)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ext4_core::{Ext4Gid, Ext4Owner, Ext4Permissions, Ext4Security, Ext4Uid};

    /// # Errors
    /// Reports an invalid fixture mode or a malformed fixture ACL.
    /// # Panics
    /// A restorable listing keeps the unmasked grants and all three special bits.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "listing text is asserted separately from ACL decoding"
    )]
    fn listing_is_complete_and_filterable() -> Result<(), String> {
        let owner = Ext4Owner::new(Ext4Uid::from_u32(7), Ext4Gid::from_u32(8));
        let permissions = Ext4Permissions::new(0o3740).map_err(|e| format!("{e:?}"))?;
        let access = [
            1, 0, 0, 0, 1, 0, 7, 0, 2, 0, 6, 0, 5, 0, 0, 0, 4, 0, 4, 0, 16, 0, 4, 0, 32, 0, 0, 0,
        ];
        let mut snapshot = ext4_control::attributes::AclSnapshot {
            security: Ext4Security::new(owner, permissions),
            access: &access,
            default_acl: &[],
        };
        let mut display = Display::default();
        let list = |snapshot: &_, display: &_| record(Path::new("X:\\a b"), snapshot, display);
        assert_eq!(
            list(&snapshot, &display)?,
            "# file: X:\\a b\n# owner: 7\n# group: 8\n# flags: -st\nuser::rwx\n\
             user:5:rw-\t#effective:r--\ngroup::r--\nmask::r--\nother::---\n\n"
        );
        display.skip_base = true;
        display.omit_header = true;
        display.effective = Effective::Hidden;
        assert!(list(&snapshot, &display)?.starts_with("user::rwx\nuser:5:rw-\ngroup::"));
        snapshot.access = &[];
        assert_eq!(list(&snapshot, &display)?, "");
        snapshot.default_acl = &access;
        display.default_acl = true;
        let only_default = list(&snapshot, &display)?;
        assert_eq!(
            only_default,
            "user::rwx\nuser:5:rw-\ngroup::r--\nmask::r--\nother::---\n\n"
        );
        // getfacl -cd DIR | setfacl --set-file=- REGULAR copies grants into its access ACL.
        let entries = ext4ctl::acl::parse_entries(
            &only_default,
            ext4ctl::acl::Syntax::Assign,
            false,
            &ext4ctl::accounts::Accounts::default(),
        )?;
        let edit = ext4ctl::acl::Edit {
            steps: vec![ext4ctl::acl::Step::Replace(entries)],
            ..Default::default()
        };
        let target = ext4_control::attributes::AclSnapshot {
            security: snapshot.security,
            access: &[],
            default_acl: &[],
        };
        let copy = edit.plan(&target, false, false, |_| {
            Err("numeric user expected".into())
        })?;
        assert_eq!(
            Some(copy.access),
            ext4ctl::acl::policy(&snapshot, ext4_core::AclKind::Default)?
        );
        assert!(copy.default_acl.is_none());
        display.access = true;
        let both = list(&snapshot, &display)?;
        assert!(both.starts_with("user::rwx\ngroup::r--\nother::---\n"));
        assert!(both.ends_with("default:other::---\n\n"));
        Ok(())
    }
}
