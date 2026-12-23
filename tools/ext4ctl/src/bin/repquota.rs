//! Summarize every quota record of mounted filesystems.
use ext4_core::QuotaKind;
use ext4ctl::{
    options::Options,
    quota::{Columns, Format, Volume, columns, kind_name, now, period, volumes},
};
use std::{io, process::ExitCode};

/// Reports are numeric because one Windows mapping can name an ID differently per filesystem.
const USAGE: &str = "Usage: repquota [-ugPvsnp] {-a | FILESYSTEM...}
  -a, --all            report every mounted ext4 filesystem with the quota
  -u, --user           user quotas (default)
  -g, --group          group quotas
  -P, --project        project quotas
  -v, --verbose        include records without usage
  -s, --human-readable append unit suffixes to large amounts
  -n, --no-names       numeric IDs (always the case)
  -p, --raw-grace      print grace deadlines as Unix seconds

Requires the privilege to manage volumes.";

/// Long spellings of the single-letter options.
const LONG: &[(&str, char)] = &[
    ("all", 'a'),
    ("user", 'u'),
    ("group", 'g'),
    ("project", 'P'),
    ("verbose", 'v'),
    ("human-readable", 's'),
    ("no-names", 'n'),
    ("raw-grace", 'p'),
];

/// Renders one subject with a marker for each exceeded counter.
fn row(id: u32, [space, inodes]: &[Columns; 2]) -> String {
    let mark = |over| if over { '+' } else { '-' };
    format!(
        "{:<10}{}{} {:>7} {:>7} {:>7} {:>6} {:>7} {:>5} {:>5} {:>6}",
        format!("#{id}"),
        mark(space.over),
        mark(inodes.over),
        space.used,
        space.soft,
        space.hard,
        space.grace,
        inodes.used,
        inodes.soft,
        inodes.hard,
        inodes.grace
    )
    .trim_end()
    .to_owned()
}

/// Prints one domain of one filesystem.
/// # Errors
/// Reports a missing domain, a missing privilege or a failed listing before any row.
fn report(
    volume: &Volume,
    kind: QuotaKind,
    verbose: bool,
    format: Format,
    now: u64,
) -> io::Result<()> {
    let (grace, records) = volume.list(kind)?;
    let name = kind_name(kind);
    println!(
        "*** Report for {name} quotas on device {}\nBlock grace time: {}; Inode grace time: {}",
        volume.label(),
        period(grace.space_seconds.into()),
        period(grace.inode_seconds.into())
    );
    println!("                        Block limits                File limits");
    println!(
        "{:<16}used    soft    hard  grace    used  soft  hard  grace",
        match kind {
            QuotaKind::User => "User",
            QuotaKind::Group => "Group",
            QuotaKind::Project => "Project",
        }
    );
    println!("{}", "-".repeat(70));
    for record in records {
        if verbose || record.space_used != 0 || record.inodes_used != 0 {
            println!("{}", row(record.id, &columns(&record, format, now)));
        }
    }
    println!();
    Ok(())
}

/// # Errors
/// Rejects an invalid selection before the first report.
fn run(args: Vec<String>) -> Result<ExitCode, ext4ctl::CommandExit> {
    let mut options = Options::new(args, "augPvsnp", LONG);
    let (mut all, mut verbose) = (false, false);
    let mut format = Format::default();
    let mut kinds = Vec::new();
    while let Some(flag) = options.next_flag()? {
        match flag {
            'a' => all = true,
            'v' => verbose = true,
            's' => format.human = true,
            'p' => format.raw_grace = true,
            'u' => kinds.push(QuotaKind::User),
            'g' => kinds.push(QuotaKind::Group),
            'P' => kinds.push(QuotaKind::Project),
            _ => {}
        }
    }
    if kinds.is_empty() {
        kinds.push(QuotaKind::User);
    }
    let now = now()?;
    let mut status = ExitCode::SUCCESS;
    let mut reported = false;
    for volume in volumes(all, &options.into_operands())? {
        for kind in &kinds {
            match report(&volume, *kind, verbose, format, now) {
                Ok(()) => reported = true,
                Err(error) if all && error.kind() == io::ErrorKind::Unsupported => {}
                Err(error) => {
                    reported = true;
                    eprintln!("repquota: '{}': {error}", volume.label());
                    status = ExitCode::FAILURE;
                }
            }
        }
    }
    if !reported {
        return Err("no mounted ext4 filesystem has the selected quota".into());
    }
    Ok(status)
}
fn main() -> ExitCode {
    ext4ctl::command("repquota", USAGE, run)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Both counters keep their own marker and column.
    #[test]
    fn exceeded_counters_are_marked() {
        let counter = |used: &str, grace: &str, over| Columns {
            used: used.into(),
            soft: "5".into(),
            hard: "0".into(),
            grace: grace.into(),
            over,
        };
        assert_eq!(
            row(501, &[counter("6", "6days", true), counter("4", "", false)]),
            "#501      +-       6       5       0  6days       4     5     0"
        );
    }
}
