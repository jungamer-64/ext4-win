//! Names whose last component Windows refuses, or accepts only for a directory.

use super::{
    FileHandle, NamespaceAccess, completed, file_controls, identity, open_namespace,
    volume_at_mount,
};
use std::{
    ffi::OsString,
    fs::{self, OpenOptions},
    io,
    path::{Path, PathBuf},
};
use windows_sys::{
    Wdk::Storage::FileSystem::{FileLinkInformationEx, FileRenameInformationEx},
    Win32::Foundation::{ERROR_DIRECTORY, ERROR_INVALID_NAME, STATUS_OBJECT_NAME_INVALID},
};

/// Names that no Windows filesystem stores. The verbatim paths below keep Win32 from rewriting
/// the dot names before the filesystem sees them.
const INVALID_LEAVES: [&str; 7] = ["a*b", "a?b", "a<b", "a|b", "a\"b", ".", ".."];

/// Checks opens, creations, renames and links whose last component is malformed or is followed by
/// a separator, and opens with repeated separators at the volume root. The caller supplies a writable directory on the filesystem under test.
/// # Errors
/// Returns native I/O, an unexpected outcome, or cleanup failure.
pub fn verify_component_names(directory: &Path, access: NamespaceAccess) -> io::Result<()> {
    match access {
        NamespaceAccess::Descriptor => scenario(directory),
        NamespaceAccess::RestorePrivilege => {
            identity::with_restore_privilege(|| scenario(directory))
        }
    }
}

/// Appends raw path text, which `Path::join` would reinterpret.
fn extended(path: &Path, suffix: &str) -> PathBuf {
    let mut text = OsString::from(path);
    text.push(suffix);
    text.into()
}

/// Requires a refusal with one of the accepted Win32 errors.
/// # Errors
/// Returns a description of an unexpected success or a different error.
fn refused<T>(operation: &str, result: io::Result<T>, accepted: &[u32]) -> io::Result<()> {
    match result {
        Ok(_) => Err(io::Error::other(format!("{operation} succeeded"))),
        Err(error)
            if error
                .raw_os_error()
                .and_then(|code| u32::try_from(code).ok())
                .is_some_and(|code| accepted.contains(&code)) =>
        {
            Ok(())
        }
        Err(error) => Err(io::Error::other(format!("{operation} returned {error}"))),
    }
}

/// Requires a completed operation and names it in its error.
/// # Errors
/// Returns the failure with its operation.
fn accepted<T>(operation: &str, result: io::Result<T>) -> io::Result<T> {
    result.map_err(|error| io::Error::other(format!("{operation} returned {error}")))
}

/// Runs the cases in one disposable directory and removes it even after a failed case.
/// # Errors
/// Returns the first failed case and any cleanup failure.
fn scenario(directory: &Path) -> io::Result<()> {
    // `Path::join` would drop the prefix in front of an absolute path.
    let mut verbatim = OsString::new();
    if !directory.as_os_str().to_string_lossy().starts_with(r"\\?\") {
        verbatim.push(r"\\?\");
    }
    verbatim.push(directory);
    let root = PathBuf::from(verbatim).join("component-names");
    fs::create_dir(&root)?;
    let result = root_separators(directory)
        .and_then(|()| trailing_separators(&root))
        .and_then(|()| invalid_leaves(&root))
        .and_then(|()| relative_targets(&root));
    completed(result, fs::remove_dir_all(&root))
}

/// Windows forgives one repeated separator at the volume root and refuses further ones. The
/// volume's own name keeps other filesystems on the mount path from parsing these separators.
/// # Errors
/// Returns a directory outside any mounted volume, native I/O or an unexpected outcome.
fn root_separators(directory: &Path) -> io::Result<()> {
    let (volume, relative) = directory
        .ancestors()
        .find_map(|mount| {
            let volume = volume_at_mount(&extended(mount, r"\")).ok()?;
            Some((volume, directory.strip_prefix(mount).ok()?))
        })
        .ok_or_else(|| io::Error::other("directory has no volume mount point"))?;
    let named = |separators: &str| {
        let mut path = OsString::from(volume.trim_end_matches('\\'));
        path.push(separators);
        path.push(relative);
        fs::metadata(PathBuf::from(path))
    };
    for separators in [r"\", r"\\"] {
        if !accepted("open below the volume root", named(separators))?.is_dir() {
            return Err(io::Error::other("volume path is not a directory"));
        }
    }
    refused(
        "open below three root separators",
        named(r"\\\"),
        &[ERROR_INVALID_NAME],
    )
}

/// A separator after the last component admits only a directory.
///
/// NTFS changed the refusal from an invalid name to not-a-directory in Windows 11 24H2. Both tell
/// a caller that no such file exists.
/// # Errors
/// Returns native I/O or an unexpected outcome.
fn trailing_separators(root: &Path) -> io::Result<()> {
    const NOT_A_DIRECTORY: [u32; 2] = [ERROR_DIRECTORY, ERROR_INVALID_NAME];
    let file = root.join("file.bin");
    let tree = root.join("tree");
    fs::write(&file, b"payload")?;
    fs::create_dir(&tree)?;
    let named = extended(&file, r"\");
    refused("open file\\", fs::File::open(&named), &NOT_A_DIRECTORY)?;
    refused("query file\\", fs::metadata(&named), &NOT_A_DIRECTORY)?;
    let fresh = root.join("fresh");
    refused(
        "create file\\",
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(extended(&fresh, r"\")),
        &NOT_A_DIRECTORY,
    )?;
    if fresh.try_exists()? {
        return Err(io::Error::other("a refused creation left a file"));
    }
    if !accepted("query tree\\", fs::metadata(extended(&tree, r"\")))?.is_dir() {
        return Err(io::Error::other("tree\\ is not a directory"));
    }
    accepted("create fresh\\", fs::create_dir(extended(&fresh, r"\")))?;
    for (source, target) in [(&tree, root.join("moved")), (&file, root.join("moved.bin"))] {
        accepted(
            "rename to a name with a trailing separator",
            fs::rename(source, extended(&target, r"\")),
        )?;
        if !target.try_exists()? || source.try_exists()? {
            return Err(io::Error::other("a rename lost its source or target"));
        }
    }
    Ok(())
}

/// A malformed leaf is an invalid name for every operation that takes one.
/// # Errors
/// Returns native I/O or an unexpected outcome.
fn invalid_leaves(root: &Path) -> io::Result<()> {
    const INVALID: [u32; 1] = [ERROR_INVALID_NAME];
    let source = root.join("source.bin");
    fs::write(&source, b"payload")?;
    let long = "x".repeat(256);
    for leaf in INVALID_LEAVES.into_iter().chain([long.as_str(), r"a\\b"]) {
        let path = extended(root, &format!(r"\{leaf}"));
        refused(&format!("open {leaf}"), fs::File::open(&path), &INVALID)?;
        refused(
            &format!("create {leaf}"),
            OpenOptions::new().write(true).create_new(true).open(&path),
            &INVALID,
        )?;
    }
    for leaf in ["a*b", "a?b"] {
        refused(
            &format!("rename to {leaf}"),
            fs::rename(&source, extended(root, &format!(r"\{leaf}"))),
            &INVALID,
        )?;
    }
    Ok(())
}

/// A rename or link without a root directory names one leaf beside the source.
/// # Errors
/// Returns native I/O or a different completion status.
fn relative_targets(root: &Path) -> io::Result<()> {
    fs::create_dir(root.join("below"))?;
    let file = FileHandle::open_namespace_link(&root.join("source.bin"))?;
    let result = (|| {
        for class in [FileRenameInformationEx, FileLinkInformationEx] {
            for leaf in INVALID_LEAVES
                .into_iter()
                .chain([r"below\leaf.bin", r"leaf.bin\"])
            {
                let record = open_namespace::target_record(0, leaf.as_ref())?;
                file_controls::set_information(&file, class, &record, STATUS_OBJECT_NAME_INVALID)
                    .map_err(|error| io::Error::other(format!("target {leaf}: {error}")))?;
            }
        }
        Ok(())
    })();
    completed(result, file.close())
}
