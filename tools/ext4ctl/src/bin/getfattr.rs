//! Read public user attributes with reversible byte output.
use ext4ctl::{
    Selection,
    options::Options,
    xattr::{self, Encoding},
};
use std::{path::Path, process::ExitCode};
use windows_host::LinkMode;

/// Raw stdout is available for a single named attribute.
const USAGE: &str =
    "Usage: getfattr [-dhR] [-n user.NAME] [-e text|hex|base64] [--only-values] FILE...
  -d, --dump         include values with the names
  -n, --name NAME    only the named attribute
  -e, --encoding E   text, hex or base64
  -h, --no-dereference
  -R, --recursive    walk real directories
      --only-values  raw bytes, requires -n";

/// Long spellings of the single-letter options.
const LONG: &[(&str, char)] = &[
    ("dump", 'd'),
    ("name", 'n'),
    ("encoding", 'e'),
    ("no-dereference", 'h'),
    ("recursive", 'R'),
    ("only-values", 'V'),
];

/// # Errors
/// A non-Unicode name cannot be represented by the Windows restore command.
#[cfg(windows)]
fn show(
    path: &Path,
    links: LinkMode,
    local: Option<&[u8]>,
    dump: bool,
    encoding: Encoding,
    raw: bool,
) -> Result<(), String> {
    use std::io::Write;
    let records =
        windows_host::user_attributes(path, links, local, dump).map_err(|e| e.to_string())?;
    if !raw
        && records
            .iter()
            .any(|r| r.name.iter().any(|b| matches!(*b, b'=' | b'\n' | b'\r')))
    {
        return Err("attribute name cannot be represented in a restore file".into());
    }
    let mut output = std::io::stdout().lock();
    if records.is_empty() {
        return Ok(());
    }
    if !raw {
        writeln!(output, "# file: {}", path.display()).map_err(|e| e.to_string())?;
    }
    for record in records {
        let name = core::str::from_utf8(&record.name).map_err(|_| "non-UTF-8 attribute name")?;
        match record.value {
            Some(value) if raw => output.write_all(&value),
            Some(value) => writeln!(output, "{name}={}", xattr::render(&value, encoding)),
            None => writeln!(output, "{name}"),
        }
        .map_err(|e| e.to_string())?;
    }
    if !raw {
        writeln!(output).map_err(|e| e.to_string())?;
    }
    output.flush().map_err(|e| e.to_string())
}

/// # Errors
/// The native file controls require Windows.
#[cfg(not(windows))]
fn show(
    _: &Path,
    _: LinkMode,
    _: Option<&[u8]>,
    _: bool,
    _: Encoding,
    _: bool,
) -> Result<(), String> {
    Err("requires Windows".into())
}

/// # Errors
/// Validates the name, encoding and raw output selection before opening a path.
fn run(args: Vec<String>) -> Result<ExitCode, String> {
    let mut options = Options::new(args, "dneRh", LONG);
    let (mut dump, mut raw, mut recursive, mut physical) = (false, false, false, false);
    let mut encoding = Encoding::Automatic;
    let mut name = None;
    while let Some(flag) = options.next_flag()? {
        match flag {
            'd' => dump = true,
            'n' => name = Some(options.value()?),
            'e' => {
                encoding = match options.value()?.as_str() {
                    "text" => Encoding::Text,
                    "hex" => Encoding::Hex,
                    "base64" => Encoding::Base64,
                    _ => return Err("invalid output encoding".into()),
                }
            }
            'h' => physical = true,
            'R' => recursive = true,
            _ => raw = true,
        }
    }
    let paths = options.into_operands();
    let local = name.as_deref().map(xattr::local).transpose()?;
    if raw && (local.is_none() || encoding != Encoding::Automatic) {
        return Err("--only-values requires -n and no -e".into());
    }
    let selection = if recursive {
        Selection::PhysicalTree
    } else {
        Selection::Named
    };
    ext4ctl::visit_paths("getfattr", &paths, selection, false, |path, named| {
        let links = if physical || !named {
            LinkMode::Itself
        } else {
            LinkMode::Follow
        };
        show(path, links, local, dump, encoding, raw)
    })
}
fn main() -> ExitCode {
    ext4ctl::command("getfattr", USAGE, run)
}
