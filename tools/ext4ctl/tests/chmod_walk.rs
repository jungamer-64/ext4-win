//! Command-line directory links are traversal roots; links found inside are not.
use ext4ctl::{Selection, visit_paths};
use std::{fs, io, path::Path, process::ExitCode};

/// # Errors
/// Builds a directory symlink on Unix or a directory junction without symlink privileges on Windows.
fn directory_link(root: &Path, link: &str, target: &str) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join(target), root.join(link))
    }
    #[cfg(windows)]
    {
        let result = std::process::Command::new("cmd.exe")
            .current_dir(root)
            .args(["/d", "/c", "mklink", "/j", &link.replace('/', "\\"), target])
            .output()?;
        if result.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(
                String::from_utf8_lossy(&result.stderr).into_owned(),
            ))
        }
    }
}

/// # Errors
/// Propagates fixture creation, traversal or cleanup failures.
fn observations() -> io::Result<(ExitCode, Vec<(String, bool)>)> {
    let root = std::env::temp_dir().join(format!("ext4ctl-chmod-walk-{}", std::process::id()));
    fs::create_dir(&root)?;
    let observe = || {
        fs::create_dir(root.join("target"))?;
        fs::create_dir(root.join("outside"))?;
        fs::write(root.join("target").join("file"), [])?;
        fs::write(root.join("outside").join("excluded"), [])?;
        directory_link(&root, "named", "target")?;
        directory_link(&root, "target/nested-link", "outside")?;
        let mut seen = Vec::new();
        let exit = visit_paths(
            "chmod",
            &[root.join("named").display().to_string()],
            Selection::FollowNamedTree,
            false,
            |path, named| {
                let leaf = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or("invalid fixture name")?;
                seen.push((leaf.to_owned(), named));
                Ok(())
            },
        )
        .map_err(io::Error::other)?;
        Ok((exit, seen))
    };
    let result = observe();
    fs::remove_dir_all(root)?;
    result
}

/// # Panics
/// The callback must receive the named link and its ordinary child, but not a discovered redirection.
#[test]
fn recursive_chmod_follows_only_the_named_link() {
    assert_eq!(
        observations().map_err(|e| e.to_string()),
        Ok((
            ExitCode::SUCCESS,
            vec![("named".into(), true), ("file".into(), false)]
        ))
    );
}
