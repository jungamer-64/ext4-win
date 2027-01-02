//! Live observations of per-link DOS aliases through the Windows I/O boundary.

use super::{
    DirectoryQuery, FileHandle, NamespaceAccess, completed, directory_query, field, file_controls,
    file_information_query, identity, open_namespace, remove_namespace_link, single_name,
};
use std::{ffi::OsStr, io, path::Path};
use windows_sys::Wdk::Storage::FileSystem::{FileNamesInformation, FileRenameInformationEx};
use windows_sys::Win32::Foundation::{STATUS_OBJECT_NAME_COLLISION, STATUS_SUCCESS};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES};

/// Exercises alias opens, collision selection, wildcard matching, hard links and name tunneling.
/// The caller supplies a writable unencrypted directory on the mounted filesystem under test.
/// # Errors
/// Returns native I/O, alias identity, creation-time or explicit cleanup failures.
pub fn verify_short_name_lifecycle(directory: &Path, access: NamespaceAccess) -> io::Result<()> {
    match access {
        NamespaceAccess::Descriptor => lifecycle(directory),
        NamespaceAccess::RestorePrivilege => {
            identity::with_restore_privilege(|| lifecycle(directory))
        }
    }
}

/// Observes the actual alternate-name class, including its counted UTF-16 framing.
/// # Errors
/// Returns native query, framing, encoding or handle release failure.
fn alternate_name(path: &Path) -> io::Result<String> {
    let file = FileHandle::open(path, FILE_READ_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS)?;
    let observed = (|| {
        let record = file_information_query(&file, 21, 64, 0)?;
        let length =
            usize::try_from(u32::from_le_bytes(field(&record, 0)?)).map_err(io::Error::other)?;
        let end = 4_usize
            .checked_add(length)
            .ok_or_else(|| io::Error::other("alternate name length overflow"))?;
        let payload = record
            .get(4..end)
            .ok_or_else(|| io::Error::other("alternate name payload missing"))?;
        let (pairs, remainder) = payload.as_chunks::<2>();
        if !remainder.is_empty() || pairs.is_empty() || pairs.len() > 12 || record.len() != end {
            return Err(io::Error::other("invalid alternate name framing"));
        }
        let units: Vec<_> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
        String::from_utf16(&units).map_err(io::Error::other)
    })();
    completed(observed, file.close())
}

/// Requires the last two components of an open handle's path in both name classes.
/// # Errors
/// Returns native query, framing or encoding failures, or a different spelling.
fn require_opened_name(
    file: &FileHandle,
    opened: [&str; 2],
    normalized: [&str; 2],
) -> io::Result<()> {
    for (class, expected) in [(9, opened), (48, normalized)] {
        let record = file_information_query(file, class, 2_048, 0)?;
        let (pairs, _) = record
            .get(4..)
            .ok_or_else(|| io::Error::other("path name payload missing"))?
            .as_chunks::<2>();
        let units: Vec<_> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
        let path = String::from_utf16(&units).map_err(io::Error::other)?;
        let suffix = format!("\\{}\\{}", expected[0], expected[1]);
        if !path.ends_with(&suffix) {
            return Err(io::Error::other(format!(
                "name class {class} returned {path}, expected a path ending in {suffix}"
            )));
        }
    }
    Ok(())
}

/// Requires a handle's path to spell each component as the open did, and the normalized path to
/// use long names. Renaming the file through such a handle replaces its spelling by the new long
/// name.
///
/// The caller supplies a writable directory on a filesystem that generates short names.
/// # Errors
/// Returns native I/O, a missing short name, a different spelling, or cleanup failure.
pub fn verify_opened_names(directory: &Path, access: NamespaceAccess) -> io::Result<()> {
    match access {
        NamespaceAccess::Descriptor => opened_names(directory),
        NamespaceAccess::RestorePrivilege => {
            identity::with_restore_privilege(|| opened_names(directory))
        }
    }
}

/// Runs the opened-name cases in one disposable directory.
/// # Errors
/// Returns the first failed case and any cleanup failure.
fn opened_names(directory: &Path) -> io::Result<()> {
    const PARENT: &str = "opened name parent";
    const LEAF: &str = "opened leaf document.text";
    const RENAMED: &str = "renamed leaf document.text";
    let parent = directory.join(PARENT);
    let (leaf, renamed) = (parent.join(LEAF), parent.join(RENAMED));
    std::fs::create_dir(&parent)?;
    let result = (|| {
        std::fs::write(&leaf, b"opened")?;
        let parent_alias = alternate_name(&parent)?;
        let leaf_alias = alternate_name(&leaf)?;
        for spelling in [
            [PARENT, LEAF],
            [&*parent_alias, LEAF],
            [PARENT, &*leaf_alias],
            [&*parent_alias, &*leaf_alias],
        ] {
            // The stored case is reported, whatever case the caller used.
            let path = directory
                .join(spelling[0].to_ascii_lowercase())
                .join(spelling[1].to_ascii_lowercase());
            let file = FileHandle::open(&path, FILE_READ_ATTRIBUTES, 0)?;
            completed(
                require_opened_name(&file, spelling, [PARENT, LEAF]),
                file.close(),
            )?;
        }
        let file =
            FileHandle::open_namespace_link(&directory.join(&parent_alias).join(&leaf_alias))?;
        let observed = (|| {
            let record = open_namespace::target_record(0, RENAMED.as_ref())?;
            file_controls::set_information(
                &file,
                FileRenameInformationEx,
                &record,
                STATUS_SUCCESS,
            )?;
            require_opened_name(&file, [&*parent_alias, RENAMED], [PARENT, RENAMED])
        })();
        completed(observed, file.close())
    })();
    let cleanup = [&leaf, &renamed]
        .into_iter()
        .try_for_each(|path| match remove_namespace_link(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        })
        .and_then(|()| std::fs::remove_dir(&parent));
    completed(result, cleanup)
}

/// Captures Windows creation time independently from the alias record.
/// # Errors
/// Returns native query, framing or handle release failure.
fn creation_time(path: &Path) -> io::Result<i64> {
    let file = FileHandle::open(path, FILE_READ_ATTRIBUTES, 0)?;
    let observed = file_information_query(&file, 4, 40, 0)
        .and_then(|record| field(&record, 0).map(i64::from_le_bytes));
    completed(observed, file.close())
}

/// Uses several exact links to distinguish inode payload identity from alias ownership.
/// # Errors
/// Returns contract disagreement, native I/O or cleanup failure.
fn lifecycle(directory: &Path) -> io::Result<()> {
    let first_name = "short name first.document";
    let paths = [
        directory.join(first_name),
        directory.join("short name second.document"),
        directory.join("short name hardlink.document"),
        directory.join("renamed short name.document"),
    ];
    let [first, second, hardlink, renamed] = &paths;
    let result = (|| {
        std::fs::write(first, b"original inode")?;
        std::fs::write(second, b"different inode")?;
        let first_alias = alternate_name(first)?;
        let second_alias = alternate_name(second)?;
        if first_alias.eq_ignore_ascii_case(&second_alias)
            || std::fs::read(directory.join(&first_alias))? != b"original inode"
            || std::fs::read(directory.join(&second_alias))? != b"different inode"
        {
            return Err(io::Error::other(
                "short alias collision or open identity differs",
            ));
        }
        let file = FileHandle::open(directory, 0x0010_0001, FILE_FLAG_BACKUP_SEMANTICS)?;
        let query = directory_query(
            &file,
            Some(&first_alias),
            512,
            DirectoryQuery::Single,
            FileNamesInformation,
            0,
        )
        .and_then(|record| single_name(&record, OsStr::new(first_name)));
        completed(query, file.close())?;
        std::fs::hard_link(first, hardlink)?;
        let hard_alias = alternate_name(hardlink)?;
        if first_alias.eq_ignore_ascii_case(&hard_alias)
            || std::fs::read(directory.join(&hard_alias))? != b"original inode"
        {
            return Err(io::Error::other(
                "hard-link aliases do not preserve link identity",
            ));
        }
        let link = FileHandle::open_namespace_link(hardlink).inspect_err(|error| {
            eprintln!("short names: open hard link for alias assignment: {error}");
        })?;
        let assignment = (|| {
            for (value, expected) in [
                (&*second_alias, STATUS_OBJECT_NAME_COLLISION),
                ("MYLINK.TXT", STATUS_SUCCESS),
                ("NEXT.TXT", STATUS_SUCCESS),
                ("", STATUS_SUCCESS),
                (&*hard_alias, STATUS_SUCCESS),
            ] {
                let bytes: Vec<_> = value.encode_utf16().flat_map(u16::to_le_bytes).collect();
                let mut input = u32::try_from(bytes.len())
                    .map_err(io::Error::other)?
                    .to_le_bytes()
                    .to_vec();
                input.extend_from_slice(&bytes);
                input.resize(input.len().max(8), 0);
                file_controls::set_information(&link, 40, &input, expected)?;
                if value.is_empty() {
                    file_information_query(&link, 21, 64, 0xc000_0034)?;
                } else if expected == STATUS_SUCCESS && alternate_name(hardlink)? != value {
                    return Err(io::Error::other("assigned alias differs on reopen"));
                }
                if alternate_name(first)? != first_alias {
                    return Err(io::Error::other("short name escaped its selected link"));
                }
            }
            let prefix = file_information_query(&link, 21, 9, 0x8000_0005)?;
            if prefix.len() != 9 || u32::from_le_bytes(field(&prefix, 0)?) != 5 {
                return Err(io::Error::other(
                    "alternate name did not count the exact prefix",
                ));
            }
            Ok(())
        })();
        completed(assignment, link.close())?;
        std::fs::rename(first, renamed)?;
        let renamed_alias = alternate_name(renamed)?;
        if std::fs::read(directory.join(&renamed_alias))? != b"original inode"
            || directory.join(&first_alias).try_exists()?
        {
            return Err(io::Error::other("rename retained an obsolete alias"));
        }
        let created = creation_time(renamed)?;
        remove_namespace_link(renamed)?;
        std::fs::write(renamed, b"recreated inode")?;
        if alternate_name(renamed)? != renamed_alias
            || creation_time(renamed)? != created
            || std::fs::read(directory.join(&renamed_alias))? != b"recreated inode"
            || std::fs::read(directory.join(&hard_alias))? != b"original inode"
        {
            return Err(io::Error::other(
                "delete/recreate tunnel or surviving hard-link identity differs",
            ));
        }
        Ok(())
    })();
    let mut cleanup = Ok(());
    for path in paths {
        if let Err(error) = remove_namespace_link(&path)
            && error.kind() != io::ErrorKind::NotFound
            && cleanup.is_ok()
        {
            cleanup = Err(error);
        }
    }
    completed(result, cleanup)
}
