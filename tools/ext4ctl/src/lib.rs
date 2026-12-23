//! Process boundaries shared by the independent ext4 file commands.
extern crate alloc;

pub mod accounts;
pub mod acl;
pub mod clock;
pub mod media;
pub mod options;
pub mod ownership;
pub mod quota;
pub mod xattr;
use std::{io, path::Path, process::ExitCode};

/// A reason to stop parsing before submitting any file operation.
#[derive(Debug, Eq, PartialEq)]
pub enum CommandExit {
    /// Show the command's usage instead of visiting operands.
    Help,
    /// Show the build's version instead of visiting operands.
    Version,
    /// The command line or requested operation failed.
    Failure(String),
}

impl CommandExit {
    /// Checks an argument that the parser is about to interpret as an option. Values of
    /// other options, and operands after `--`, must not be passed here.
    /// # Errors
    /// Returns the informational exit requested by the argument.
    pub fn check_option(arg: &str) -> Result<(), Self> {
        match arg {
            "--help" => Err(Self::Help),
            "--version" => Err(Self::Version),
            _ => Ok(()),
        }
    }
}

impl From<String> for CommandExit {
    fn from(error: String) -> Self {
        Self::Failure(error)
    }
}

impl From<&str> for CommandExit {
    fn from(error: &str) -> Self {
        Self::Failure(error.to_owned())
    }
}

/// Runs a command whose usage errors exit like its file errors.
pub fn command(
    name: &str,
    usage: &str,
    run: impl FnOnce(Vec<String>) -> Result<ExitCode, CommandExit>,
) -> ExitCode {
    command_with_usage_status(name, usage, ExitCode::FAILURE, run)
}

/// Validates all argument encodings before the first file can change.
/// `misuse` is the status of a command line rejected before visiting any file.
pub fn command_with_usage_status(
    name: &str,
    usage: &str,
    misuse: ExitCode,
    run: impl FnOnce(Vec<String>) -> Result<ExitCode, CommandExit>,
) -> ExitCode {
    let args = std::env::args_os()
        .skip(1)
        .map(|s| {
            s.into_string()
                .map_err(|_| CommandExit::from("invalid Unicode argument"))
        })
        .collect::<Result<Vec<_>, _>>();
    match args.and_then(run) {
        Ok(status) => status,
        Err(CommandExit::Help) => {
            println!("{usage}");
            ExitCode::SUCCESS
        }
        Err(CommandExit::Version) => {
            println!("{name} (ext4-win) {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Err(CommandExit::Failure(error)) => {
            eprintln!("{name}: {error}");
            misuse
        }
    }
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

/// How directory operands contribute to the set of selected paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selection {
    /// Address only the named entries.
    Named,
    /// Apply to a whole hierarchy, skipping links discovered within it.
    Tree,
    /// Descend through a directory link only when the caller named it as an operand.
    FollowNamedTree,
    /// Visit links by their own identity without descending into their targets.
    PhysicalTree,
    /// List directory contents, optionally descending through real directories.
    Contents {
        /// Include dot-prefixed names.
        hidden: bool,
        /// Also list descendants of each directory entry.
        recursive: bool,
    },
}

/// Reports whether an operand is itself a symbolic link or another redirection.
/// # Errors
/// Propagates a failure to inspect the final path component.
pub fn is_link(path: &Path) -> Result<bool, String> {
    std::fs::symlink_metadata(path)
        .map(|meta| redirect(&meta))
        .map_err(|e| e.to_string())
}

/// Recognizes a path that redirects to another inode, which recursion must not enter.
fn redirect(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    meta.is_symlink()
}

/// Processes each operand independently. A failed child does not discard siblings.
/// # Errors
/// Empty paths are rejected before visiting anything. Per-entry failures set the exit status.
pub fn visit_paths(
    name: &str,
    paths: &[String],
    selection: Selection,
    quiet: bool,
    mut visit: impl FnMut(&Path, bool) -> Result<(), String>,
) -> Result<ExitCode, String> {
    if paths.is_empty() || paths.iter().any(String::is_empty) {
        return Err("missing file operand".into());
    }
    let mut result = ExitCode::SUCCESS;
    let mut fail = |path: &Path, message: String| {
        if !quiet {
            eprintln!("{name}: '{}': {message}", path.display());
        }
        result = ExitCode::FAILURE;
    };
    for root in paths {
        let mut pending = vec![(std::path::PathBuf::from(root), true)];
        while let Some((path, named)) = pending.pop() {
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(error) => {
                    fail(&path, error.to_string());
                    continue;
                }
            };
            let link = redirect(&meta);
            if link && !named && matches!(selection, Selection::Tree | Selection::FollowNamedTree) {
                continue;
            }
            let directory = if meta.is_symlink() && named && selection == Selection::FollowNamedTree
            {
                match std::fs::metadata(&path) {
                    Ok(target) => target.is_dir(),
                    Err(error) => {
                        fail(&path, error.to_string());
                        continue;
                    }
                }
            } else {
                meta.is_dir() && !link
            };
            let listing = matches!(selection, Selection::Contents { .. });
            if !(directory && named && listing)
                && let Err(error) = visit(&path, named)
            {
                fail(&path, error);
            }
            if !directory
                || selection == Selection::Named
                || (!named
                    && matches!(
                        selection,
                        Selection::Contents {
                            recursive: false,
                            ..
                        }
                    ))
            {
                continue;
            }
            let entries = match std::fs::read_dir(&path) {
                Ok(entries) => entries,
                Err(error) => {
                    fail(&path, error.to_string());
                    continue;
                }
            };
            let mut children = Vec::new();
            for item in entries {
                match item {
                    Ok(child) => {
                        if matches!(selection, Selection::Contents { hidden: false, .. })
                            && child.file_name().as_encoded_bytes().starts_with(b".")
                        {
                            continue;
                        }
                        children.push((child.path(), false));
                    }
                    Err(error) => fail(&path, error.to_string()),
                }
            }
            pending.extend(children.into_iter().rev());
        }
    }
    Ok(result)
}
