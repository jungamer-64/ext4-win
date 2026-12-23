//! Format an ext4 inode observation independently for each file operand.
use std::process::ExitCode;
use windows_host::{LinkMode, PosixStat};

/// Conversions expose numeric ext4 IDs independently of local account mappings.
const USAGE: &str = "Usage: stat [-L] [-c FORMAT | --printf=FORMAT] FILE...
  -L, --dereference   follow symbolic links
  -c, --format        append a newline after each record
      --printf        interpret backslash escapes, no implicit newline
  %a %A %f  octal permissions, symbolic mode, hexadecimal mode
  %u %g %i %h %s %b %B  UID, GID, inode, links, size, blocks, block unit
  %n %N %F  name, quoted name, file type
  %X %Y %Z %W  access, modification, change, creation (Unix seconds)";

/// # Errors
/// Rejects unfinished or unknown conversions rather than silently manufacturing metadata.
fn render(format: &str, name: &str, stat: &PosixStat, escapes: bool) -> Result<String, String> {
    let (kind, letter) = match stat.mode & 0o170000 {
        0o040000 => ("directory", 'd'),
        0o120000 => ("symbolic link", 'l'),
        0o100000 if stat.size == 0 => ("regular empty file", '-'),
        0o100000 => ("regular file", '-'),
        _ => return Err("unsupported inode type".into()),
    };
    let mut out = String::new();
    let mut input = format.chars().peekable();
    while let Some(c) = input.next() {
        if escapes && c == '\\' {
            out.push(match input.next() {
                Some('n') => '\n',
                Some('t') => '\t',
                Some('r') => '\r',
                Some('0') => '\0',
                Some('\\') => '\\',
                _ => return Err("invalid --printf escape".into()),
            });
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
            let value = match input.next().ok_or("incomplete format")? {
                '%' => "%".into(),
                'n' => name.to_owned(),
                'N' => format!("'{name}'"),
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
                if padded { '0' } else { ' ' },
                width.saturating_sub(value.chars().count()),
            ));
            out.push_str(&value);
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// # Errors
/// Requires one format value for each format option and at least one file.
fn run(args: Vec<String>) -> Result<ExitCode, ext4ctl::CommandExit> {
    let mut args = args.into_iter();
    let mut links = LinkMode::Itself;
    let mut format="  File: %n\n  Size: %s\tBlocks: %b\t%F\n Inode: %i\tLinks: %h\nAccess: (%04a/%A)  Uid: %u  Gid: %g\nAccess: %X\nModify: %Y\nChange: %Z\n Birth: %W".to_owned();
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
                format = args.next().ok_or("missing format")?;
            }
            _ if arg.starts_with("--format=") || arg.starts_with("--printf=") => {
                escapes = arg.starts_with("--printf=");
                format = arg.split_once('=').ok_or("missing format")?.1.to_owned();
            }
            _ if arg.starts_with("-c") => {
                escapes = false;
                format = arg.trim_start_matches("-c").to_owned();
            }
            _ if arg.starts_with('-') => return Err(format!("unknown option {arg}").into()),
            _ => paths.push(arg),
        }
    }
    ext4ctl::operands("stat", &paths, |path| {
        let info = ext4ctl::stat(path, links).map_err(|e| e.to_string())?;
        let text = render(&format, &path.to_string_lossy(), &info, escapes)?;
        if escapes {
            print!("{text}");
        } else {
            println!("{text}");
        }
        Ok(())
    })
    .map_err(Into::into)
}
fn main() -> ExitCode {
    ext4ctl::command("stat", USAGE, run)
}

#[cfg(test)]
mod tests {
    use super::*;
    /// # Panics
    /// Fails if the type mask leaks into octal permissions or special bits lose their case.
    #[test]
    fn mode_and_owner_formats() {
        let info = PosixStat {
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
        };
        assert_eq!(
            render("%04a %A %u:%g %n\\n", "foo", &info, true),
            Ok("4645 -rwSr--r-x 1000:23 foo\n".to_owned())
        );
        assert!(render("%", "foo", &info, false).is_err());
    }
}
