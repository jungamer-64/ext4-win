//! Change quota limits, deadlines and grace periods from validated arguments.
use core::num::NonZeroU64;
use ext4_control::quota::QuotaUpdate;
use ext4_core::{
    QuotaBlocks, QuotaEdit, QuotaGrace, QuotaInodeLimits, QuotaInodes, QuotaKind, QuotaSpaceLimits,
};
use ext4ctl::{
    accounts::{Accounts, Database},
    options::Options,
    quota::{Subject, Volume, now, volumes},
};
use std::{io, process::ExitCode};

/// Every form names its complete replacement, so no value is taken from an earlier state.
const USAGE: &str =
    "Usage: setquota [-u | -g | -P] NAME BSOFT BHARD ISOFT IHARD {-a | FILESYSTEM...}
       setquota [-u | -g | -P] -p PROTOTYPE NAME {-a | FILESYSTEM...}
       setquota [-u | -g | -P] -b [-c] {-a | FILESYSTEM...}
       setquota [-u | -g | -P] -t BGRACE IGRACE {-a | FILESYSTEM...}
       setquota [-u | -g | -P] -T NAME BGRACE IGRACE {-a | FILESYSTEM...}
  -u, --user            user quotas (default)
  -g, --group           group quotas
  -P, --project         project quotas, by project ID
  -p, --prototype=NAME  copy the limits of another account
  -b, --batch           read NAME BSOFT BHARD ISOFT IHARD lines from standard input
  -c, --continue-batch  skip malformed batch lines and report them
  -t, --edit-period     set the grace periods of the whole filesystem, in seconds
  -T, --edit-times      set one account's remaining grace, in seconds or 'unset'
  -a, --all             change every mounted ext4 filesystem with the quota
      --passwd=FILE     resolve user names from a passwd file
      --group-file=FILE resolve group names from a group file

Block limits count KiB, or use a K, M, G or T suffix. Inode limits accept k, m, g
and t as powers of 1000. Zero removes a limit. Requires the privilege to manage volumes.";

/// Long spellings of the single-letter options and the long-only account files.
const LONG: &[(&str, char)] = &[
    ("user", 'u'),
    ("group", 'g'),
    ("project", 'P'),
    ("prototype", 'p'),
    ("batch", 'b'),
    ("continue-batch", 'c'),
    ("edit-period", 't'),
    ("edit-times", 'T'),
    ("all", 'a'),
    ("passwd", 'U'),
    ("group-file", 'G'),
];

/// Reads a count with an optional K, M, G or T suffix. `kilo` is the power of `base` that K
/// stands for, which is zero when plain numbers already count that unit.
/// # Errors
/// Rejects unknown suffixes and overflow.
fn count(value: &str, base: u64, kilo: u32) -> Result<Option<NonZeroU64>, String> {
    let invalid = || format!("invalid limit '{value}'");
    let split = value
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(value.len());
    let (digits, suffix) = value.split_at_checked(split).ok_or_else(invalid)?;
    let amount: u64 = digits.parse().map_err(|_| invalid())?;
    let mut letters = suffix.chars();
    let power = match (letters.next(), letters.next()) {
        (None, _) => 0,
        (Some(letter), None) => "kmgt"
            .find(letter.to_ascii_lowercase())
            .and_then(|power| u32::try_from(power).ok())
            .and_then(|power| power.checked_add(kilo))
            .ok_or_else(invalid)?,
        _ => return Err(invalid()),
    };
    base.checked_pow(power)
        .and_then(|factor| amount.checked_mul(factor))
        .map(NonZeroU64::new)
        .ok_or_else(invalid)
}

/// # Errors
/// Reports which of the four limits cannot be represented.
fn limits([bsoft, bhard, isoft, ihard]: [&str; 4]) -> Result<QuotaEdit, String> {
    let space = |value| count(value, 1024, 0).map(|limit| limit.map(QuotaBlocks::from_nonzero_kib));
    let inodes = |value| count(value, 1000, 1).map(|limit| limit.map(QuotaInodes::from_nonzero));
    Ok(QuotaEdit::Limits {
        space: QuotaSpaceLimits {
            soft: space(bsoft)?,
            hard: space(bhard)?,
        },
        inodes: QuotaInodeLimits {
            soft: inodes(isoft)?,
            hard: inodes(ihard)?,
        },
    })
}

/// Complete change selected before any filesystem is opened.
#[derive(Debug)]
enum Change {
    /// Explicit policies, one per account.
    Edits(Vec<(Subject, QuotaEdit)>),
    /// Limits copied from the first account to the others on each filesystem.
    Copy(Subject, Vec<Subject>),
    /// Domain-wide periods.
    Grace(QuotaGrace),
}

/// # Errors
/// Reports an account without a number instead of changing another one.
fn number(subject: Subject, volume: &Volume) -> Result<u32, String> {
    subject
        .number(volume)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "Windows account has no numeric ID on this filesystem".into())
}

impl Change {
    /// Resolves every account and prototype before submitting the first update.
    /// # Errors
    /// Reports unmapped accounts and a failed prototype query without a change. A failed update
    /// follows the acknowledged ones.
    fn apply(&self, volume: &Volume, kind: QuotaKind) -> Result<(), String> {
        let edits = match self {
            Self::Grace(grace) => return volume.change(QuotaUpdate::Grace(kind, *grace)),
            Self::Edits(edits) => edits
                .iter()
                .map(|(subject, edit)| Ok((number(*subject, volume)?, *edit)))
                .collect::<Result<Vec<_>, String>>()?,
            Self::Copy(prototype, subjects) => {
                let source = number(*prototype, volume)?;
                let (_, record) = volume
                    .query(kind, source)
                    .map_err(|error| error.to_string())?;
                let edit = QuotaEdit::Limits {
                    space: record.map_or_else(Default::default, |record| record.space),
                    inodes: record.map_or_else(Default::default, |record| record.inodes),
                };
                subjects
                    .iter()
                    .map(|subject| Ok((number(*subject, volume)?, edit)))
                    .collect::<Result<Vec<_>, String>>()?
            }
        };
        for (id, edit) in edits {
            volume
                .change(QuotaUpdate::Subject(kind.subject(id), edit))
                .map_err(|error| format!("ID {id}: {error}"))?;
        }
        Ok(())
    }
}

/// Parses a complete batch before the first change.
/// # Errors
/// Names the malformed line. With `skip`, reports it and continues with the next one.
fn batch(
    input: &str,
    skip: bool,
    parse: impl Fn(&str) -> Result<Subject, String>,
) -> Result<(Vec<(Subject, QuotaEdit)>, ExitCode), String> {
    let mut edits = Vec::new();
    let mut status = ExitCode::SUCCESS;
    for (index, line) in input.lines().enumerate() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let edit = match fields.as_slice() {
            [] => continue,
            [comment, ..] if comment.starts_with('#') => continue,
            [name, bsoft, bhard, isoft, ihard] => {
                parse(name).and_then(|subject| Ok((subject, limits([bsoft, bhard, isoft, ihard])?)))
            }
            _ => Err("expected NAME BSOFT BHARD ISOFT IHARD".into()),
        };
        match edit {
            Ok(edit) => edits.push(edit),
            Err(error) => {
                let error = format!("line {}: {error}", index.saturating_add(1));
                if !skip {
                    return Err(error);
                }
                eprintln!("setquota: {error}");
                status = ExitCode::FAILURE;
            }
        }
    }
    Ok((edits, status))
}

/// # Errors
/// Rejects values outside the 32-bit period of the quota format.
fn seconds(value: &str) -> Result<u32, String> {
    value
        .parse()
        .map_err(|_| format!("invalid grace time '{value}'"))
}

/// # Errors
/// Rejects malformed periods and deadlines past the representable clock.
fn deadline(value: &str, now: u64) -> Result<Option<NonZeroU64>, String> {
    if value == "unset" {
        return Ok(None);
    }
    Ok(NonZeroU64::new(
        now.saturating_add(u64::from(seconds(value)?)),
    ))
}

/// # Errors
/// Rejects the entire command line before opening a filesystem.
fn run(args: Vec<String>) -> Result<ExitCode, ext4ctl::CommandExit> {
    let mut options = Options::new(args, "ugPpbctTa", LONG);
    let mut accounts = Accounts::default();
    let (mut kind, mut form, mut prototype) = (None, None, None);
    let (mut all, mut skip) = (false, false);
    while let Some(flag) = options.next_flag()? {
        match flag {
            'u' | 'g' | 'P' => {
                let next = match flag {
                    'u' => QuotaKind::User,
                    'g' => QuotaKind::Group,
                    _ => QuotaKind::Project,
                };
                if kind.replace(next).is_some_and(|kind| kind != next) {
                    return Err("specify only one of -u, -g and -P".into());
                }
            }
            'a' => all = true,
            'c' => skip = true,
            'U' => accounts.load(Database::Passwd, &options.value()?)?,
            'G' => accounts.load(Database::Group, &options.value()?)?,
            _ => {
                if flag == 'p' {
                    prototype = Some(options.value()?);
                }
                if form.replace(flag).is_some() {
                    return Err("specify only one of -p, -b, -t and -T".into());
                }
            }
        }
    }
    if skip && form != Some('b') {
        return Err("-c requires -b".into());
    }
    let kind = kind.unwrap_or(QuotaKind::User);
    let subject = |name: &str| Subject::parse(kind, &accounts, name);
    let operands = options.into_operands();
    let missing = || "missing operand".to_owned();
    let mut status = ExitCode::SUCCESS;
    let (change, targets) = match (form, operands.as_slice()) {
        (None, [name, bsoft, bhard, isoft, ihard, targets @ ..]) => (
            Change::Edits(vec![(
                subject(name)?,
                limits([bsoft, bhard, isoft, ihard])?,
            )]),
            targets,
        ),
        (Some('p'), [name, targets @ ..]) => (
            Change::Copy(
                subject(&prototype.ok_or_else(missing)?)?,
                vec![subject(name)?],
            ),
            targets,
        ),
        (Some('t'), [space, inodes, targets @ ..]) => (
            Change::Grace(QuotaGrace {
                space_seconds: seconds(space)?,
                inode_seconds: seconds(inodes)?,
            }),
            targets,
        ),
        (Some('T'), [name, space, inodes, targets @ ..]) => {
            let now = now()?;
            let edit = QuotaEdit::Deadlines {
                space: deadline(space, now)?,
                inodes: deadline(inodes, now)?,
            };
            (Change::Edits(vec![(subject(name)?, edit)]), targets)
        }
        (Some('b'), targets) => {
            if all == !targets.is_empty() {
                return Err("specify a filesystem or -a".into());
            }
            let input = io::read_to_string(io::stdin().lock()).map_err(|e| e.to_string())?;
            let (edits, parsed) = batch(&input, skip, subject)?;
            status = parsed;
            (Change::Edits(edits), targets)
        }
        _ => return Err(missing().into()),
    };
    let mut selected = false;
    for volume in volumes(all, targets)? {
        // This read distinguishes an absent quota before anything is submitted.
        let result = match volume.query(kind, 0) {
            Err(error) if all && error.kind() == io::ErrorKind::Unsupported => continue,
            Err(error) => Err(error.to_string()),
            Ok(_) => change.apply(&volume, kind),
        };
        selected = true;
        if let Err(error) = result {
            eprintln!("setquota: '{}': {error}", volume.label());
            status = ExitCode::FAILURE;
        }
    }
    if !selected {
        return Err("no mounted ext4 filesystem has the selected quota".into());
    }
    Ok(status)
}
fn main() -> ExitCode {
    ext4ctl::command("setquota", USAGE, run)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Units differ between the counters, and no malformed value may become zero.
    #[test]
    fn limits_use_the_unit_of_their_counter() {
        let blocks = |kib| NonZeroU64::new(kib).map(QuotaBlocks::from_nonzero_kib);
        let inodes = |count| NonZeroU64::new(count).map(QuotaInodes::from_nonzero);
        assert_eq!(
            limits(["5K", "2M", "0", "3k"]),
            Ok(QuotaEdit::Limits {
                space: QuotaSpaceLimits {
                    soft: blocks(5),
                    hard: blocks(2048),
                },
                inodes: QuotaInodeLimits {
                    soft: None,
                    hard: inodes(3000),
                },
            })
        );
        for invalid in ["", "K", "-1", "1KB", "1x", "18446744073709551615M"] {
            assert!(limits([invalid, "0", "0", "0"]).is_err(), "{invalid}");
            assert!(limits(["0", "0", invalid, "0"]).is_err(), "{invalid}");
        }
        assert_eq!(deadline("unset", 5), Ok(None));
        assert_eq!(deadline("10", 5), Ok(NonZeroU64::new(15)));
        assert!(deadline("soon", 5).is_err());
    }

    /// # Panics
    /// One malformed line must reject the batch unless skipping was requested.
    #[test]
    fn batches_are_validated_before_use() {
        let parse = |name: &str| Subject::parse(QuotaKind::Project, &Accounts::default(), name);
        let input = "# comment\n1 0 0 0 0\n\nname 0 0 0 0\n2 1 1 1 1\n3 1\n";
        assert_eq!(
            batch(input, true, parse).map(|(edits, _)| edits.len()),
            Ok(2)
        );
        assert!(batch(input, false, parse).is_err_and(|error| error.starts_with("line 4")));
    }
}
