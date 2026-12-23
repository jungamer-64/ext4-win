//! Validate the entire requested edit or restore input before modifying an inode.
use ext4_control::attributes::UserEdit;
use ext4ctl::xattr;
use std::{path::Path, process::ExitCode};
use windows_host::LinkMode;

/// Deleting a value and creating a zero-length attribute are distinct operations.
const USAGE: &str = "Usage: setfattr [-h] {-n user.NAME [-v VALUE] | -x user.NAME} FILE...
       setfattr [-h] --restore=FILE
  -h, --no-dereference
  -n, --name       set a user attribute (empty if -v omitted)
  -v, --value      text, 0xHEX, or 0sBASE64
  -x, --remove     remove the named attribute";

/// # Errors
/// Submission or close failures are reported without automatic retries.
fn apply(path: &Path, links: LinkMode, edit: &UserEdit<'_>) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_host::change_user_attribute(path, links, edit).map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = (path, links, edit);
        Err("requires Windows".into())
    }
}

/// One validated assignment read from a dump.
struct Entry<'a> {
    /// Literal Windows path printed by getfattr.
    path: &'a Path,
    /// Validated name without the namespace.
    local: &'a [u8],
    /// Decoded complete value.
    value: Vec<u8>,
}

/// # Errors
/// Rejects bare names, missing headers and malformed values before the first restore.
fn parse_dump(input: &str) -> Result<Vec<Entry<'_>>, String> {
    let mut entries = Vec::new();
    let mut path = None;
    for line in input.lines() {
        if let Some(file) = line.strip_prefix("# file: ") {
            if file.is_empty() || file.contains('\0') {
                return Err("invalid file header".into());
            }
            path = Some(Path::new(file));
        } else if line.is_empty() {
            path = None;
        } else {
            let (name, value) = line.split_once('=').ok_or("expected name=value in dump")?;
            entries.push(Entry {
                path: path.ok_or("missing file header")?,
                local: xattr::local(name)?,
                value: xattr::decode(value)?,
            });
        }
    }
    Ok(entries)
}

/// # Errors
/// The restore file is read once. A failed entry marks the command unsuccessful,
/// without discarding acknowledged changes to other attributes.
fn restore(source: &str, links: LinkMode) -> Result<ExitCode, String> {
    let input = if source == "-" {
        std::io::read_to_string(std::io::stdin().lock())
    } else {
        std::fs::read_to_string(source)
    }
    .map_err(|e| format!("'{source}': {e}"))?;
    let mut status = ExitCode::SUCCESS;
    for entry in parse_dump(&input)? {
        let edit = UserEdit {
            local: entry.local,
            value: Some(&entry.value),
        };
        if let Err(error) = apply(entry.path, links, &edit) {
            eprintln!(
                "setfattr: '{}': user.{}: {error}",
                entry.path.display(),
                String::from_utf8_lossy(entry.local)
            );
            status = ExitCode::FAILURE;
        }
    }
    Ok(status)
}

/// # Errors
/// Rejects conflicting operations before opening any target.
fn run(args: Vec<String>) -> Result<ExitCode, String> {
    let mut args = args.into_iter();
    let mut links = LinkMode::Follow;
    let (mut set, mut remove, mut data, mut source) = (None, None, None, None);
    let mut paths = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--" {
            paths.extend(args);
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            paths.push(arg);
            continue;
        }
        if matches!(arg.as_str(), "-h" | "--no-dereference") {
            links = LinkMode::Itself;
            continue;
        }
        let (key, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v.to_owned())));
        let slot = match key {
            "-n" | "--name" => &mut set,
            "-x" | "--remove" => &mut remove,
            "-v" | "--value" => &mut data,
            "--restore" => &mut source,
            _ => return Err(format!("unknown option {key}")),
        };
        if slot
            .replace(
                inline
                    .or_else(|| args.next())
                    .ok_or_else(|| format!("missing value for {key}"))?,
            )
            .is_some()
        {
            return Err(format!("duplicate {key}"));
        }
    }
    if let Some(source) = source {
        if set.is_some() || remove.is_some() || data.is_some() || !paths.is_empty() {
            return Err("--restore conflicts with other assignments".into());
        }
        return restore(&source, links);
    }
    let (name, value) = match (set, remove, data) {
        (Some(name), None, value) => (
            name,
            Some(xattr::decode(value.as_deref().unwrap_or_default())?),
        ),
        (None, Some(name), None) => (name, None),
        _ => return Err("specify -n with optional -v or -x alone".into()),
    };
    let edit = UserEdit {
        local: xattr::local(&name)?,
        value: value.as_deref(),
    };
    ext4ctl::operands("setfattr", &paths, |path| apply(path, links, &edit))
}
fn main() -> ExitCode {
    ext4ctl::command("setfattr", USAGE, run)
}

#[cfg(test)]
mod tests {
    /// # Panics
    /// Invalid trailing records must not be accepted as a partial dump.
    #[test]
    fn complete_restore() {
        let input = "# file: C:\\a b\nuser.one=0x00ff\nuser.two=\"\"\n\n";
        assert_eq!(
            super::parse_dump(input)
                .map(|rows| rows.into_iter().map(|e| e.value).collect::<Vec<_>>()),
            Ok(vec![vec![0, 255], vec![]])
        );
        assert!(super::parse_dump(&format!("{input}user.x=1")).is_err());
        assert!(super::parse_dump("# file: x\nuser.ext4win.eas=0x00").is_err());
    }
}
