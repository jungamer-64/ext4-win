//! Format an ext4 inode observation independently for each file operand.
use std::{io::Write, process::ExitCode};
use windows_host::{LinkMode, PosixStat};
#[path = "stat/quote.rs"]
mod quote;

/// Conversions expose numeric ext4 IDs independently of local account mappings.
const USAGE: &str = "Usage: stat [-L] [-c FORMAT | --printf=FORMAT] FILE...
  -L, --dereference   follow symbolic links
  -c, --format        append a newline after each record
      --printf        interpret backslash escapes, no implicit newline
  %a %A %f  octal permissions, symbolic mode, hexadecimal mode
  %u %g %i %h %s %b %B  UID, GID, inode, links, size, blocks, block unit
  %n %N %F  name, quoted name and link target, file type
  %X %Y %Z %W  access, modification, change, creation (Unix seconds)";

/// Parsed once, so a literal %%N does not trigger an extra link query.
enum Piece {
    /// Literal output after --printf escapes.
    Text(char),
    /// Conversion letter, minimum width, and padding character.
    Field(char, usize, char),
}

/// # Errors
/// Rejects malformed escapes, field widths and conversions before visiting any operands.
fn parse(format: &str, escapes: bool) -> Result<Vec<Piece>, String> {
    let mut pieces = Vec::new();
    let mut input = format.chars().peekable();
    while let Some(c) = input.next() {
        if escapes && c == '\\' {
            pieces.push(Piece::Text(match input.next() {
                Some('n') => '\n',
                Some('t') => '\t',
                Some('r') => '\r',
                Some('0') => '\0',
                Some('\\') => '\\',
                _ => return Err("invalid --printf escape".into()),
            }));
        } else if c == '%' {
            let padded = input.next_if_eq(&'0').is_some();
            let mut width = 0usize;
            while let Some(ch) = input.next_if(char::is_ascii_digit) {
                width = width
                    .checked_mul(10)
                    .and_then(|v| {
                        v.checked_add(usize::from(u8::try_from(ch).ok()?.checked_sub(b'0')?))
                    })
                    .filter(|v| *v <= 4096)
                    .ok_or("invalid field width")?;
            }
            let code = input.next().ok_or("incomplete format")?;
            if !"%nNaAfFugihsbBXYZW".contains(code) {
                return Err(format!("unsupported conversion %{code}"));
            }
            pieces.push(Piece::Field(code, width, if padded { '0' } else { ' ' }));
        } else {
            pieces.push(Piece::Text(c));
        }
    }
    Ok(pieces)
}

/// # Errors
/// A missing link target must never be printed as if the operand had been a regular file.
fn render(
    pieces: &[Piece],
    name: &str,
    stat: &PosixStat,
    target: Option<&[u8]>,
) -> Result<String, String> {
    let (kind, letter) = match stat.mode & 0o170000 {
        0o040000 => ("directory", 'd'),
        0o120000 => ("symbolic link", 'l'),
        0o100000 if stat.size == 0 => ("regular empty file", '-'),
        0o100000 => ("regular file", '-'),
        _ => return Err("unsupported inode type".into()),
    };
    let mut out = String::new();
    for piece in pieces {
        match *piece {
            Piece::Text(c) => out.push(c),
            Piece::Field(code, width, padding) => {
                let value = match code {
                    '%' => "%".into(),
                    'n' => name.to_owned(),
                    'N' => {
                        let mut value = quote::shell(name.as_bytes());
                        if letter == 'l' {
                            value.push_str(" -> ");
                            value.push_str(&quote::shell(
                                target.ok_or("missing ext4 symlink target")?,
                            ));
                        }
                        value
                    }
                    'a' => format!("{:o}", stat.mode & 0o7777),
                    'A' => format!("{letter}{}", ext4ctl::symbolic(stat.mode)),
                    'f' => format!("{:x}", stat.mode),
                    'F' => kind.into(),
                    'u' => stat.uid.to_string(),
                    'g' => stat.gid.to_string(),
                    'i' => stat.inode.to_string(),
                    'h' => stat.links.to_string(),
                    's' => stat.size.to_string(),
                    'b' => stat.allocation.div_ceil(512).to_string(),
                    'B' => "512".into(),
                    'X' => stat.accessed.to_string(),
                    'Y' => stat.modified.to_string(),
                    'Z' => stat.changed.to_string(),
                    'W' => stat.created.to_string(),
                    other => return Err(format!("unsupported conversion %{other}")),
                };
                out.extend(core::iter::repeat_n(
                    padding,
                    width.saturating_sub(value.chars().count()),
                ));
                out.push_str(&value);
            }
        }
    }
    Ok(out)
}

/// The default title and the explicit quoted-name conversion both show the referent spelling.
#[cfg(any(windows, test))]
fn needs_target(implicit: bool, pieces: &[Piece]) -> bool {
    implicit || pieces.iter().any(|p| matches!(p, Piece::Field('N', _, _)))
}

/// For ordinary output, GNU stat writes a literal name and literal readlink bytes, not %N quoting.
/// # Errors
/// Refuses to silently omit the arrow when a link could not be read.
fn default_title(name: &str, stat: &PosixStat, target: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let mut title = b"  File: ".to_vec();
    title.extend_from_slice(name.as_bytes());
    if stat.mode & 0o170000 == 0o120000 {
        title.extend_from_slice(b" -> ");
        title.extend_from_slice(target.ok_or("missing ext4 symlink target")?);
    }
    title.push(b'\n');
    Ok(title)
}

/// # Errors
/// Requires one format value for each format option and at least one file.
fn run(args: Vec<String>) -> Result<ExitCode, ext4ctl::CommandExit> {
    let mut args = args.into_iter();
    let mut links = LinkMode::Itself;
    let mut format = None;
    let mut escapes = false;
    let mut paths = Vec::new();
    while let Some(arg) = args.next() {
        ext4ctl::CommandExit::check_option(&arg)?;
        match arg.as_str() {
            "--" => {
                paths.extend(args);
                break;
            }
            "-L" | "--dereference" => links = LinkMode::Follow,
            "-c" | "--format" | "--printf" => {
                escapes = arg == "--printf";
                format = Some(args.next().ok_or("missing format")?);
            }
            _ if arg.starts_with("--format=") || arg.starts_with("--printf=") => {
                escapes = arg.starts_with("--printf=");
                format = Some(arg.split_once('=').ok_or("missing format")?.1.to_owned());
            }
            _ if arg.starts_with("-c") => {
                escapes = false;
                format = Some(arg.trim_start_matches("-c").to_owned());
            }
            _ if arg.starts_with('-') => return Err(format!("unknown option {arg}").into()),
            _ => paths.push(arg),
        }
    }
    let implicit = format.is_none();
    let pieces = parse(format.as_deref().unwrap_or("  Size: %s\tBlocks: %b\t%F\n Inode: %i\tLinks: %h\nAccess: (%04a/%A)  Uid: %u  Gid: %g\nAccess: %X\nModify: %Y\nChange: %Z\n Birth: %W"), escapes)?;
    #[cfg(windows)]
    let read_target = needs_target(implicit, &pieces);
    ext4ctl::operands("stat", &paths, |path| {
        #[cfg(windows)]
        let (info, target) = if read_target {
            windows_host::posix_stat_with_target(path, links)
        } else {
            ext4ctl::stat(path, links).map(|info| (info, None))
        }
        .map_err(|e| e.to_string())?;
        #[cfg(not(windows))]
        let (info, target) = (
            ext4ctl::stat(path, links).map_err(|e| e.to_string())?,
            None::<Vec<u8>>,
        );
        let name = path.to_string_lossy();
        let text = render(&pieces, &name, &info, target.as_deref())?;
        let mut output = std::io::stdout().lock();
        if implicit {
            let title = default_title(&name, &info, target.as_deref())?;
            #[cfg(windows)]
            if std::io::IsTerminal::is_terminal(&output) && core::str::from_utf8(&title).is_err() {
                return Err("the Windows console cannot display a non-UTF-8 link target; redirect stdout for literal bytes or use stat -c %N".into());
            }
            output.write_all(&title).map_err(|e| e.to_string())?;
        }
        if escapes {
            write!(output, "{text}")
        } else {
            writeln!(output, "{text}")
        }
        .map_err(|e| e.to_string())
    })
    .map_err(Into::into)
}
fn main() -> ExitCode {
    ext4ctl::command("stat", USAGE, run)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample_file() -> PosixStat {
        PosixStat {
            inode: 42,
            mode: 0o104645,
            uid: 1000,
            gid: 23,
            links: 1,
            size: 2,
            allocation: 4096,
            accessed: 0,
            modified: 1,
            changed: 2,
            created: 3,
        }
    }

    /// # Panics
    /// Fails if the type mask leaks into octal permissions or special bits lose their case.
    #[test]
    fn mode_and_owner_formats() {
        let info = sample_file();
        assert_eq!(
            parse("%04a %A %u:%g %n\\n", true).and_then(|p| render(&p, "foo", &info, None)),
            Ok("4645 -rwSr--r-x 1000:23 foo\n".to_owned())
        );
        assert!(parse("%", false).is_err());
    }

    /// # Panics
    /// Default output transmits literal raw bytes while an explicit quoted-name field escapes them.
    #[test]
    fn default_and_explicit_link_names_have_distinct_output_contracts() {
        let info = sample_file();
        let names = parse("%%N %N", false);
        assert!(names.is_ok());
        let Ok(names) = names else { return };
        assert_eq!(render(&names, "foo", &info, None), Ok("%N 'foo'".into()));
        let link = PosixStat {
            mode: 0o120777,
            ..info
        };
        assert_eq!(
            render(&names, "a'b", &link, Some(b"../x//y\xff")),
            Ok("%N \"a'b\" -> '../x//y'$'\\377'".into())
        );
        assert!(render(&names, "foo", &link, None).is_err());
        assert_eq!(
            default_title("a' b", &link, Some(b"../f//g\xff")),
            Ok(b"  File: a' b -> ../f//g\xff\n".to_vec())
        );
        assert_eq!(
            default_title("a b", &info, None),
            Ok(b"  File: a b\n".to_vec())
        );
        assert!(default_title("foo", &link, None).is_err());
        assert!(needs_target(false, &names));
        assert_eq!(
            parse("%%N %n", false).map(|p| (needs_target(true, &p), needs_target(false, &p))),
            Ok((true, false))
        );
    }
}
