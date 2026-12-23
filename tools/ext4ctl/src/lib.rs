//! Process boundaries shared by the independent ext4 file commands.
use std::{io, path::Path, process::ExitCode};

/// Validates all argument encodings before the first file can change.
pub fn command(
    name: &str,
    usage: &str,
    run: impl FnOnce(Vec<String>) -> Result<ExitCode, String>,
) -> ExitCode {
    let args = std::env::args_os()
        .skip(1)
        .map(|s| {
            s.into_string()
                .map_err(|_| "invalid Unicode argument".to_owned())
        })
        .collect::<Result<Vec<_>, _>>();
    let result = args.and_then(|args| {
        for arg in args.iter().take_while(|arg| arg.as_str() != "--") {
            match arg.as_str() {
                "--help" => {
                    println!("{usage}");
                    return Ok(ExitCode::SUCCESS);
                }
                "--version" => {
                    println!("{name} (ext4-win) {}", env!("CARGO_PKG_VERSION"));
                    return Ok(ExitCode::SUCCESS);
                }
                _ => {}
            }
        }
        run(args)
    });
    result.unwrap_or_else(|error| {
        eprintln!("{name}: {error}");
        ExitCode::FAILURE
    })
}

/// Visits independent operands once, preserving earlier effects and continuing after errors.
/// # Errors
/// Rejects missing or empty operands before invoking the command.
pub fn operands(
    name: &str,
    paths: &[String],
    mut visit: impl FnMut(&Path) -> Result<(), String>,
) -> Result<ExitCode, String> {
    if paths.is_empty() || paths.iter().any(String::is_empty) {
        return Err("missing file operand".into());
    }
    let mut result = ExitCode::SUCCESS;
    for path in paths {
        if let Err(error) = visit(Path::new(path)) {
            eprintln!("{name}: '{path}': {error}");
            result = ExitCode::FAILURE;
        }
    }
    Ok(result)
}

/// Reads the selected link or target on one filesystem handle.
/// # Errors
/// A missing ext4 mount or a host without native control support cannot supply the Linux fields.
pub fn stat(path: &Path, links: windows_host::LinkMode) -> io::Result<windows_host::PosixStat> {
    #[cfg(windows)]
    {
        windows_host::posix_stat(path, links)
    }
    #[cfg(not(windows))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "ext4-win metadata requires Windows ({}, {links:?})",
                path.display()
            ),
        ))
    }
}

/// Renders all twelve POSIX permission bits, including non-executable special modes.
pub fn symbolic(mode: u16) -> String {
    let mut text = String::new();
    for (shift, flag, letter) in [(6, 0o4000, 's'), (3, 0o2000, 's'), (0, 0o1000, 't')] {
        let class = mode >> shift;
        text.push(if class & 4 != 0 { 'r' } else { '-' });
        text.push(if class & 2 != 0 { 'w' } else { '-' });
        text.push(match (mode & flag != 0, class & 1 != 0) {
            (true, true) => letter,
            (true, false) => letter.to_ascii_uppercase(),
            (false, true) => 'x',
            (false, false) => '-',
        });
    }
    text
}
