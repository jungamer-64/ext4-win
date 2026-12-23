//! Show the limits of one's own accounts, or of any account to an administrator.
use alloc::collections::BTreeMap;
use ext4_control::quota::ListedQuota;
use ext4_core::QuotaKind;
use ext4ctl::{
    accounts::{Accounts, Database},
    options::Options,
    quota::{Columns, Format, Subject, Volume, columns, kind_name, now},
};
use std::{io, process::ExitCode};
extern crate alloc;

/// A named account that belongs to the caller needs no privilege.
const USAGE: &str = "Usage: quota [-ugvsqwp] [-f FILESYSTEM]
       quota [-u | -g | -P] [-vsqwp] [-f FILESYSTEM] ACCOUNT...
  -u, --user              user quotas (default)
  -g, --group             group quotas
  -P, --project           project quotas, by project ID
  -v, --verbose           include filesystems without limits
  -s, --human-readable    append unit suffixes to large amounts
  -q, --quiet             list only filesystems over quota
  -w, --no-wrap           keep long filesystem names on the same line
  -p, --raw-grace         print grace deadlines as Unix seconds
  -f, --filesystem=NAME   query one mount point, volume or UUID
      --passwd=FILE       resolve user names from a passwd file
      --group-file=FILE   resolve group names from a group file

Accounts of other users and all project quotas require the privilege to manage
volumes. The status is 1 when a listed account is over quota or a query failed.";

/// Long spellings of the single-letter options and the long-only account files.
const LONG: &[(&str, char)] = &[
    ("user", 'u'),
    ("group", 'g'),
    ("project", 'P'),
    ("verbose", 'v'),
    ("human-readable", 's'),
    ("quiet", 'q'),
    ("no-wrap", 'w'),
    ("raw-grace", 'p'),
    ("filesystem", 'f'),
    ("passwd", 'U'),
    ("group-file", 'G'),
];

/// Accounts usable without administrative rights, read once from the caller's token.
struct Own {
    /// Token user.
    user: Vec<ext4_security::Sid>,
    /// Groups that grant access.
    groups: Vec<ext4_security::Sid>,
}

impl Own {
    /// # Errors
    /// Reports an unreadable token.
    fn read() -> Result<Self, String> {
        #[cfg(windows)]
        {
            Ok(Self {
                user: vec![
                    windows_host::effective_identity()
                        .map_err(|error| error.to_string())?
                        .user,
                ],
                groups: windows_host::effective_groups().map_err(|error| error.to_string())?,
            })
        }
        #[cfg(not(windows))]
        {
            Err("account queries require Windows".into())
        }
    }

    /// Lists the caller's accounts in one domain. Projects are not account memberships.
    fn accounts(&self, kind: QuotaKind) -> &[ext4_security::Sid] {
        match kind {
            QuotaKind::User => &self.user,
            QuotaKind::Group => &self.groups,
            QuotaKind::Project => &[],
        }
    }
}

/// Row filters and layout.
#[derive(Debug, Default)]
struct Display {
    /// Amount and deadline notation.
    format: Format,
    /// Include filesystems without limits.
    verbose: bool,
    /// Include only filesystems over quota.
    quiet: bool,
    /// Keep every row on one line.
    single_line: bool,
}

/// Renders one filesystem, breaking after a name wider than its column.
fn row(label: &str, [space, inodes]: &[Columns; 2], single_line: bool) -> String {
    let mark = |over| if over { '*' } else { ' ' };
    let label = if label.chars().count() > 15 && !single_line {
        format!("{label}\n{:15}", "")
    } else {
        format!("{label:>15}")
    };
    format!(
        "{label}{:>8}{}{:>7}{:>8}{:>8}{:>8}{}{:>7}{:>8}{:>8}",
        space.used,
        mark(space.over),
        space.soft,
        space.hard,
        space.grace,
        inodes.used,
        mark(inodes.over),
        inodes.soft,
        inodes.hard,
        inodes.grace
    )
    .trim_end()
    .to_owned()
}

/// Filters one record and returns its printed form.
fn select(record: &ListedQuota, display: &Display, now: u64) -> Option<[Columns; 2]> {
    let columns = columns(record, display.format, now);
    let over = columns.iter().any(|counter| counter.over);
    let limited = record.space.soft.is_some()
        || record.space.hard.is_some()
        || record.inodes.soft.is_some()
        || record.inodes.hard.is_some();
    (if display.quiet {
        over
    } else {
        display.verbose || limited
    })
    .then_some(columns)
}

/// Prints one account, grouped by the number it has on each filesystem.
/// Returns whether it is over quota, or nothing when no filesystem knows the account.
/// # Errors
/// Reports the first failed query without printing a partial summary.
fn show(
    subject: Subject,
    (kind, name): (QuotaKind, &str),
    (volumes, explicit): (&[Volume], bool),
    own: &Own,
    display: &Display,
    now: u64,
) -> Result<Option<bool>, String> {
    let own = subject.windows_account().filter(|account| {
        let (ext4_security::PrincipalQuery::User(sid) | ext4_security::PrincipalQuery::Group(sid)) =
            account;
        own.accounts(kind).contains(sid)
    });
    let mut numbers: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut over = false;
    for volume in volumes {
        let failed = |error: io::Error| format!("'{}': {error}", volume.label());
        let Some(id) = subject.number(volume).map_err(failed)? else {
            continue;
        };
        let record = match own.map_or_else(
            || volume.query(kind, id),
            |account| volume.query_own(account),
        ) {
            Ok((_, record)) => record,
            Err(error) if !explicit && error.kind() == io::ErrorKind::Unsupported => continue,
            Err(error) => return Err(failed(error)),
        };
        let rows = numbers.entry(id).or_default();
        if let Some(columns) = record.and_then(|record| select(&record, display, now)) {
            over |= columns.iter().any(|counter| counter.over);
            rows.push(row(volume.label(), &columns, display.single_line));
        }
    }
    for (id, rows) in &numbers {
        let suffix = match kind {
            QuotaKind::User => "uid",
            QuotaKind::Group => "gid",
            QuotaKind::Project => "pid",
        };
        let heading = format!(
            "Disk quotas for {} {name} ({suffix} {id}):",
            kind_name(kind)
        );
        if !rows.is_empty() {
            println!(
                "{heading}\n     Filesystem  blocks   quota   limit   grace   files   quota   limit   grace"
            );
            for row in rows {
                println!("{row}");
            }
        } else if !display.quiet {
            println!("{heading} none");
        }
    }
    Ok((!numbers.is_empty()).then_some(over))
}

/// # Errors
/// Rejects invalid options and unknown accounts before the first query.
fn run(args: Vec<String>) -> Result<ExitCode, String> {
    let mut options = Options::new(args, "ugPvsqwpf", LONG);
    let mut display = Display::default();
    let mut accounts = Accounts::default();
    let mut kinds = Vec::new();
    let mut filesystem = None;
    while let Some(flag) = options.next_flag()? {
        match flag {
            'u' => kinds.push(QuotaKind::User),
            'g' => kinds.push(QuotaKind::Group),
            'P' => kinds.push(QuotaKind::Project),
            'v' => display.verbose = true,
            's' => display.format.human = true,
            'q' => display.quiet = true,
            'w' => display.single_line = true,
            'p' => display.format.raw_grace = true,
            'U' => accounts.load(Database::Passwd, &options.value()?)?,
            'G' => accounts.load(Database::Group, &options.value()?)?,
            _ => {
                if filesystem.replace(options.value()?).is_some() {
                    return Err("duplicate --filesystem".into());
                }
            }
        }
    }
    if kinds.is_empty() {
        kinds.push(QuotaKind::User);
    }
    let names = options.into_operands();
    let mut subjects = Vec::new();
    match (kinds.as_slice(), names.is_empty()) {
        ([kind], false) => {
            for name in names {
                subjects.push((*kind, Subject::parse(*kind, &accounts, &name)?, name));
            }
        }
        (_, false) => return Err("named accounts need exactly one of -u, -g and -P".into()),
        (kinds, true) if kinds.contains(&QuotaKind::Project) => {
            return Err("project quotas need a project ID".into());
        }
        (_, true) => {}
    }
    let own = Own::read()?;
    let named = !subjects.is_empty();
    if !named {
        for kind in kinds {
            for sid in own.accounts(kind) {
                subjects.push((kind, Subject::windows(kind, *sid), sid.to_string()));
            }
        }
    }
    let explicit = filesystem.is_some();
    let volumes = match filesystem {
        Some(name) => vec![Volume::resolve(&name)?],
        None => Volume::mounted()?,
    };
    let now = now()?;
    let mut status = ExitCode::SUCCESS;
    let mut known = false;
    for (kind, subject, name) in subjects {
        match show(
            subject,
            (kind, &name),
            (&volumes, explicit),
            &own,
            &display,
            now,
        ) {
            Ok(Some(over)) => {
                known = true;
                if over {
                    status = ExitCode::FAILURE;
                }
            }
            // Most token groups have no Linux counterpart, so only a named account is an error.
            Ok(None) if !named => {}
            Ok(None) => {
                known = true;
                eprintln!("quota: '{name}': no selected filesystem has this account and quota");
                status = ExitCode::FAILURE;
            }
            Err(error) => {
                known = true;
                eprintln!("quota: {error}");
                status = ExitCode::FAILURE;
            }
        }
    }
    if !known {
        return Err("no selected filesystem has a quota for this account".into());
    }
    Ok(status)
}
fn main() -> ExitCode {
    ext4ctl::command("quota", USAGE, run)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ext4_core::{QuotaInodeLimits, QuotaSpaceLimits};

    /// # Panics
    /// Usage without limits is visible only on request, and never counts as exceeded.
    #[test]
    fn rows_follow_limits_and_filters() {
        let record = ListedQuota {
            id: 5,
            space_used: 2048,
            inodes_used: 1,
            space: QuotaSpaceLimits::default(),
            inodes: QuotaInodeLimits::default(),
            space_deadline: None,
            inode_deadline: None,
        };
        let show = |verbose, quiet| {
            let display = Display {
                verbose,
                quiet,
                ..Display::default()
            };
            select(&record, &display, 0).map(|columns| row("X:\\", &columns, false))
        };
        assert_eq!(show(false, false), None);
        assert_eq!(show(true, true), None);
        assert_eq!(
            show(true, false).as_deref(),
            Some("            X:\\       2       0       0               1       0       0")
        );
    }
}
