//! Validate the entire requested edit or restore input before modifying an inode.
use ext4_control::attributes::UserEdit;
use ext4ctl::{options::Options, xattr};
use std::{path::Path, process::ExitCode};
use windows_host::LinkMode;

/// Deleting a value and creating a zero-length attribute are distinct operations.
const USAGE: &str = "Usage: setfattr [-h] {-n user.NAME [-v VALUE] | -x user.NAME} FILE...
       setfattr [-h] --restore=FILE
  -h, --no-dereference
  -n, --name       set a user attribute (empty if -v omitted)
  -v, --value      text, 0xHEX, or 0sBASE64
  -x, --remove     remove the named attribute";

/// Long spellings of the single-letter options.
const LONG: &[(&str, char)] = &[
    ("no-dereference", 'h'),
    ("name", 'n'),
    ("value", 'v'),
    ("remove", 'x'),
    ("restore", 'B'),
];

/// # Errors
/// Submission or close failures are reported without automatic retries.
fn apply(path: &Path, links: LinkMode, edit: &UserEdit<'_>) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_host::change_user_attribute(path, links, edit).map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        Err(format!(
            "{}: {edit:?} ({links:?}) requires Windows",
            path.display()
        ))
    }
}

/// One validated assignment read from a dump.
struct Entry<'a> {
    /// Literal Windows path printed by getfattr.
    path: &'a Path,
    /// Validated name without the namespace.
    local: Vec<u8>,
    /// Decoded complete value.
    value: Vec<u8>,
}

/// # Errors
/// Rejects bare names, missing headers and malformed values before the first restore.
fn parse_dump(input: &[u8]) -> Result<Vec<Entry<'_>>, String> {
    let mut entries = Vec::new();
    let mut path = None;
    for line in input.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(file) = line.strip_prefix(b"# file: ") {
            let file = core::str::from_utf8(file).map_err(|_| "invalid Unicode file header")?;
            if file.is_empty() || file.contains('\0') {
                return Err("invalid file header".into());
            }
            path = Some(Path::new(file));
        } else if line.is_empty() {
            path = None;
        } else {
            let mut fields = line.splitn(2, |b| *b == b'=');
            let name = fields.next().ok_or("missing name in dump")?;
            let value = fields.next().ok_or("expected name=value in dump")?;
            entries.push(Entry {
                path: path.ok_or("missing file header")?,
                local: xattr::set_local(name)?,
                value: xattr::decode(
                    core::str::from_utf8(value).map_err(|_| "invalid value encoding")?,
                )?,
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
        use std::io::Read;
        let mut bytes = Vec::new();
        std::io::stdin()
            .lock()
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    } else {
        std::fs::read(source)
    }
    .map_err(|e| format!("'{source}': {e}"))?;
    let mut status = ExitCode::SUCCESS;
    for entry in parse_dump(&input)? {
        let edit = UserEdit {
            local: &entry.local,
            value: Some(&entry.value),
        };
        if let Err(error) = apply(entry.path, links, &edit) {
            eprintln!(
                "setfattr: '{}': user.{}: {error}",
                entry.path.display(),
                String::from_utf8_lossy(&entry.local)
            );
            status = ExitCode::FAILURE;
        }
    }
    Ok(status)
}

/// # Errors
/// Rejects conflicting operations before opening any target.
fn run(args: Vec<String>) -> Result<ExitCode, ext4ctl::CommandExit> {
    let mut options = Options::new(args, "hnvx", LONG);
    let mut links = LinkMode::Follow;
    let (mut set, mut remove, mut data, mut source) = (None, None, None, None);
    while let Some(flag) = options.next_flag()? {
        let (name, slot) = match flag {
            'h' => {
                links = LinkMode::Itself;
                continue;
            }
            'n' => ("--name", &mut set),
            'v' => ("--value", &mut data),
            'x' => ("--remove", &mut remove),
            _ => ("--restore", &mut source),
        };
        if slot.replace(options.value()?).is_some() {
            return Err(format!("duplicate {name}").into());
        }
    }
    let paths = options.into_operands();
    if let Some(source) = source {
        if set.is_some() || remove.is_some() || data.is_some() || !paths.is_empty() {
            return Err("--restore conflicts with other assignments".into());
        }
        return restore(&source, links).map_err(Into::into);
    }
    let (name, value) = match (set, remove, data) {
        (Some(name), None, value) => (
            name,
            Some(xattr::decode(value.as_deref().unwrap_or_default())?),
        ),
        (None, Some(name), None) => (name, None),
        _ => return Err("specify -n with optional -v or -x alone".into()),
    };
    let local = xattr::set_local(name.as_bytes())?;
    let edit = UserEdit {
        local: &local,
        value: value.as_deref(),
    };
    ext4ctl::operands("setfattr", &paths, |path| apply(path, links, &edit)).map_err(Into::into)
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
            super::parse_dump(input.as_bytes())
                .map(|rows| rows.into_iter().map(|e| e.value).collect::<Vec<_>>()),
            Ok(vec![vec![0, 255], vec![]])
        );
        assert!(super::parse_dump(format!("{input}user.x=1").as_bytes()).is_err());
        assert!(super::parse_dump(b"# file: x\nuser.ext4win.eas=0x00").is_err());
    }

    /// # Panics
    /// Escaping a delimiter in the name must not change the value or select a different attribute.
    #[test]
    fn attr_dump_names_round_trip_without_unicode_or_namespace_aliases() {
        let names: &[(&[u8], &[u8])] = &[
            (b"user.alpha=beta", br"user.alpha\075beta"),
            (b"user.line\n\r", br"user.line\012\015"),
            (br"user.literal\075", br"user.literal\134075"),
            (b"user.\xff", b"user.\xff"),
            (b"user.plain", b"user.plain"),
        ];
        for &(name, encoded) in names {
            assert_eq!(ext4ctl::xattr::dump_name(name), encoded);
            let dump = [b"# file: C:\\a b\r\n", encoded, b"=\"v=x\"\r\n"].concat();
            assert_eq!(
                super::parse_dump(&dump).map(|rows| rows
                    .into_iter()
                    .map(|row| (row.local, row.value))
                    .collect::<Vec<_>>()),
                Ok(vec![(
                    name.strip_prefix(b"user.").unwrap_or_default().to_vec(),
                    b"v=x".to_vec()
                )])
            );
        }
        for name in [
            br"user.ext4win\056eas".as_slice(),
            br"user.a\000b",
            br"system.example",
        ] {
            let dump = [b"# file: x\n", name, b"=\"\"\n"].concat();
            assert!(super::parse_dump(&dump).is_err());
        }
    }
}
