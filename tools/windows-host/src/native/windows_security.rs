//! Access decisions, inheritance and attribute rules of a filesystem that stores Windows
//! descriptors. Every expectation holds on NTFS, which serves as the reference.

use super::{
    FileHandle, completed, field, file_information_query, identity, volume_information_query, wide,
};
use core::ptr;
use std::{
    fs::{self, OpenOptions},
    io::{self, Read as _, Write as _},
    os::windows::{fs::OpenOptionsExt as _, io::FromRawHandle as _},
    path::{Path, PathBuf},
    process::Command,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_OWNER, ERROR_PRIVILEGE_NOT_HELD, GENERIC_READ,
        INVALID_HANDLE_VALUE, LocalFree,
    },
    Security::{
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW,
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SE_FILE_OBJECT,
            SetNamedSecurityInfoW,
        },
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SetFileSecurityW,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateFileW, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA,
    },
    System::SystemServices::MAXIMUM_ALLOWED,
};

/// Grants that a stored descriptor needs before its owner can change it again.
const CONTROL: u32 = 0x0006_0000;

/// Creates, edits and opens files below `directory`, which must be writable by the caller.
/// # Errors
/// Returns native I/O, the first wrong decision, or cleanup failure.
pub fn verify_windows_security(directory: &Path) -> io::Result<()> {
    let root = directory.join("windows-security");
    fs::create_dir(&root)?;
    let result = scenario(&root);
    let restored = restore_access(&root);
    let removed = fs::remove_dir_all(&root);
    result.and(restored).and(removed)
}

/// Runs every case against one protected directory.
/// # Errors
/// Returns the first failed case.
fn scenario(root: &Path) -> io::Result<()> {
    let user = identity::effective_identity()?.user.to_string();
    let grants =
        format!("(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})(A;OICI;0x1200a9;;;WD)");
    // The request bit makes the directory start automatic inheritance.
    set_dacl(root, &format!("D:PARAI{grants}"))?;
    require_dacl(root, &format!("D:PAI{grants}"))?;
    let inherited =
        format!("D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;{user})(A;ID;0x1200a9;;;WD)");
    capability(root)?;
    creation(root, &user, &inherited)?;
    decisions(root, &user)?;
    integrity(root)?;
    propagation(root, &user, &inherited)?;
    read_only(root)?;
    execution(root)
}

/// Programs offer and preserve access lists only on a volume that reports them.
/// # Errors
/// Returns native query failure or a missing capability.
fn capability(root: &Path) -> io::Result<()> {
    /// `FILE_PERSISTENT_ACLS`.
    const PERSISTENT_ACLS: u32 = 0x8;
    /// `FileFsAttributeInformation`.
    const ATTRIBUTES: i32 = 5;
    let directory = FileHandle::open(root, FILE_READ_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS)?;
    let record = volume_information_query(&directory, ATTRIBUTES, 64, 0);
    let record = completed(record, directory.close())?;
    if u32::from_le_bytes(field(&record, 0)?) & PERSISTENT_ACLS == 0 {
        return Err(io::Error::other("the volume reports no persistent ACLs"));
    }
    Ok(())
}

/// A low label joins the policy without the security privilege. Only a token of that level can
/// assign the system level. Neither the list nor the payload allocation changes.
/// # Errors
/// Returns native failure, a wrong decision or a changed component.
fn integrity(root: &Path) -> io::Result<()> {
    /// `FileStandardInformation`.
    const STANDARD: i32 = 5;
    /// `LABEL_SECURITY_INFORMATION`.
    const LABEL: u32 = 0x10;
    /// `ERROR_INVALID_LABEL`.
    const INVALID_LABEL: u32 = 1299;
    let file = root.join("label.txt");
    fs::File::create_new(&file)?;
    let before = dacl(&file)?;
    set_component(&file, "S:(ML;;NW;;;LW)", LABEL)?;
    refused(
        "a label above the caller",
        set_component(&file, "S:(ML;;NW;;;SI)", LABEL),
        INVALID_LABEL,
    )?;
    let label = component(&file, LABEL)?;
    if !label.ends_with("(ML;;NW;;;LW)") {
        return Err(io::Error::other(format!("a low label reads as {label}")));
    }
    if dacl(&file)? != before {
        return Err(io::Error::other("a label rewrote the access list"));
    }
    let opened = FileHandle::open(&file, FILE_READ_ATTRIBUTES, 0)?;
    let standard = file_information_query(&opened, STANDARD, 24, 0);
    let standard = completed(standard, opened.close())?;
    let allocated = u64::from_le_bytes(field(&standard, 0)?);
    if allocated != 0 {
        return Err(io::Error::other(format!(
            "an empty file occupies {allocated} bytes"
        )));
    }
    Ok(())
}

/// A new object inherits, unless its creator supplies a descriptor.
/// # Errors
/// Returns native or comparison failure.
fn creation(root: &Path, user: &str, inherited: &str) -> io::Result<()> {
    let file = root.join("inherited.txt");
    fs::write(&file, b"inherited")?;
    require_dacl(&file, inherited)?;
    let nested = root.join("nested");
    fs::create_dir(&nested)?;
    require_dacl(
        &nested,
        &format!(
            "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;{user})(A;OICIID;0x1200a9;;;WD)"
        ),
    )?;
    let explicit = root.join("explicit.txt");
    let supplied = format!("D:P(A;;FA;;;{user})");
    create_with_descriptor(&explicit, &supplied)?;
    require_dacl(&explicit, &supplied)
}

/// Opens follow the access list, its entry order, and deletion rights of the directory.
/// # Errors
/// Returns native failure or a wrong decision.
fn decisions(root: &Path, user: &str) -> io::Result<()> {
    let file = root.join("decisions.txt");
    fs::write(&file, b"decisions")?;
    set_dacl(&file, &format!("D:P(D;;0x6;;;{user})(A;;FA;;;{user})"))?;
    read_back(&file, b"decisions")?;
    refused(
        "write against a denial",
        open(&file, FILE_WRITE_DATA),
        ERROR_ACCESS_DENIED,
    )?;
    refused(
        "append against a denial",
        open(&file, FILE_APPEND_DATA),
        ERROR_ACCESS_DENIED,
    )?;
    // Without the denial the same grant admits the write.
    set_dacl(&file, &format!("D:P(A;;FA;;;{user})"))?;
    open(&file, FILE_WRITE_DATA)?;
    // A maximum request reports what the list grants.
    set_dacl(
        &file,
        &format!("D:P(A;;0x{:x};;;{user})", FILE_GENERIC_READ | CONTROL),
    )?;
    let mut text = Vec::new();
    open(&file, MAXIMUM_ALLOWED)?.read_to_end(&mut text)?;
    if text != b"decisions" {
        return Err(io::Error::other("a maximum request lost read access"));
    }
    refused(
        "write beyond a read grant",
        open(&file, FILE_WRITE_DATA),
        ERROR_ACCESS_DENIED,
    )?;
    // The directory grants child deletion, so the file's own list cannot prevent it.
    open(&file, DELETE)?;
    let owner = root.join("owner.txt");
    fs::write(&owner, b"owner")?;
    match set_owner(&owner, "O:S-1-5-21-1-2-3-1001") {
        Err(error) if matches_error(&error, ERROR_INVALID_OWNER) => {}
        Err(error) => return Err(io::Error::other(format!("foreign owner returned {error}"))),
        Ok(()) => return Err(io::Error::other("a foreign owner was accepted")),
    }
    fs::remove_file(&file)
}

/// Inheritable edits reach children that inherit; a move keeps the policy of the source.
/// # Errors
/// Returns native or comparison failure.
fn propagation(root: &Path, user: &str, inherited: &str) -> io::Result<()> {
    let source = root.join("source");
    fs::create_dir(&source)?;
    let (open_file, closed_file) = (source.join("open.txt"), source.join("closed.txt"));
    fs::write(&open_file, b"open")?;
    fs::write(&closed_file, b"closed")?;
    let closed = format!("D:P(A;;FA;;;{user})");
    set_dacl(&closed_file, &closed)?;
    propagate_dacl(&source, &format!("D:P(A;OICI;FA;;;{user})(A;OICI;FR;;;BG)"))?;
    let edited = format!("D:AI(A;ID;FA;;;{user})(A;ID;FR;;;BG)");
    require_dacl(&open_file, &edited)?;
    require_dacl(&closed_file, &closed)?;
    let moved = root.join("moved.txt");
    fs::rename(&open_file, &moved)?;
    require_dacl(&moved, &edited)?;
    let fresh = root.join("fresh.txt");
    fs::write(&fresh, b"fresh")?;
    require_dacl(&fresh, inherited)
}

/// The read-only attribute withholds data writes independently of the access list.
/// # Errors
/// Returns native failure or a wrong decision.
fn read_only(root: &Path) -> io::Result<()> {
    let file = root.join("read-only.txt");
    fs::write(&file, b"kept")?;
    let before = dacl(&file)?;
    let mut permissions = fs::metadata(&file)?.permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&file, permissions.clone())?;
    if !fs::metadata(&file)?.permissions().readonly() {
        return Err(io::Error::other("the read-only attribute was not stored"));
    }
    refused(
        "write to a read-only file",
        open(&file, FILE_WRITE_DATA),
        ERROR_ACCESS_DENIED,
    )?;
    let mut maximum = open(&file, MAXIMUM_ALLOWED)?;
    let mut text = Vec::new();
    maximum.read_to_end(&mut text)?;
    if text != b"kept" {
        return Err(io::Error::other("a read-only file lost its content"));
    }
    refused(
        "write through a maximum handle",
        maximum.write(b"x"),
        ERROR_ACCESS_DENIED,
    )?;
    drop(maximum);
    refused(
        "deletion of a read-only file",
        open_for_deletion(&file),
        ERROR_ACCESS_DENIED,
    )?;
    if dacl(&file)? != before {
        return Err(io::Error::other(
            "an attribute change rewrote the access list",
        ));
    }
    #[expect(
        clippy::permissions_set_readonly_false,
        reason = "this Windows-only case clears the attribute that it set"
    )]
    permissions.set_readonly(false);
    fs::set_permissions(&file, permissions)?;
    open(&file, FILE_WRITE_DATA).map(drop)
}

/// A program copied onto the volume runs without any further permission change.
/// # Errors
/// Returns native failure or an unsuccessful child process.
fn execution(root: &Path) -> io::Result<()> {
    let source = PathBuf::from(std::env::var_os("SystemRoot").ok_or(io::ErrorKind::NotFound)?)
        .join("System32")
        .join("where.exe");
    let program = root.join("program.exe");
    fs::copy(source, &program)?;
    let status = Command::new(&program).arg("/?").output()?.status;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "a copied program ended with {status}"
        )))
    }
}

/// Lets cleanup remove files whose own list withholds deletion.
/// # Errors
/// Returns native or directory traversal failure.
fn restore_access(root: &Path) -> io::Result<()> {
    let user = identity::effective_identity()?.user.to_string();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            set_dacl(&entry.path(), &format!("D:(A;;FA;;;{user})"))?;
        }
    }
    Ok(())
}

/// Opens an existing object with exact rights.
/// # Errors
/// Returns the native open failure.
fn open(path: &Path, rights: u32) -> io::Result<fs::File> {
    OpenOptions::new()
        .access_mode(rights)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(path)
}

/// Requests deletion on close, which a read-only file must refuse.
/// # Errors
/// Returns the native open failure.
fn open_for_deletion(path: &Path) -> io::Result<fs::File> {
    /// `FILE_FLAG_DELETE_ON_CLOSE`.
    const DELETE_ON_CLOSE: u32 = 0x0400_0000;
    OpenOptions::new()
        .access_mode(DELETE | FILE_READ_DATA)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .custom_flags(DELETE_ON_CLOSE)
        .open(path)
}

/// Requires exact readable content.
/// # Errors
/// Returns native or comparison failure.
fn read_back(path: &Path, expected: &[u8]) -> io::Result<()> {
    if fs::read(path)? == expected {
        Ok(())
    } else {
        Err(io::Error::other("file content changed"))
    }
}

/// Compares an operating-system error code.
fn matches_error(error: &io::Error, code: u32) -> bool {
    error.raw_os_error().and_then(|raw| u32::try_from(raw).ok()) == Some(code)
}

/// Requires one exact refusal.
/// # Errors
/// Names an operation that succeeded or failed differently.
fn refused<T>(operation: &str, result: io::Result<T>, code: u32) -> io::Result<()> {
    match result {
        Err(error) if matches_error(&error, code) => Ok(()),
        Err(error) => Err(io::Error::other(format!("{operation} returned {error}"))),
        Ok(_) => Err(io::Error::other(format!("{operation} succeeded"))),
    }
}

/// Converter-owned descriptor.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    /// Parses SDDL.
    /// # Errors
    /// Returns the native parser failure.
    fn parse(sddl: &str) -> io::Result<Self> {
        let text = wide(sddl.as_ref())?;
        let mut descriptor = ptr::null_mut();
        let parsed = unsafe {
            // SAFETY: The text is terminated and the output is a writable local.
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if parsed == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(descriptor))
        }
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            // SAFETY: The successful conversion transferred this LocalAlloc allocation.
            LocalFree(self.0);
        }
    }
}

/// Replaces one object's access list without touching children.
/// # Errors
/// Returns parser or native update failure.
fn set_dacl(path: &Path, sddl: &str) -> io::Result<()> {
    set_component(path, sddl, DACL_SECURITY_INFORMATION)
}

/// Replaces one object's owner.
/// # Errors
/// Returns parser or native update failure.
fn set_owner(path: &Path, sddl: &str) -> io::Result<()> {
    set_component(path, sddl, OWNER_SECURITY_INFORMATION).map_err(|error| {
        // Without the restore privilege, both codes report the same refused owner.
        if matches_error(&error, ERROR_PRIVILEGE_NOT_HELD) {
            io::Error::from_raw_os_error(ERROR_INVALID_OWNER.cast_signed())
        } else {
            error
        }
    })
}

/// Applies one descriptor component.
/// # Errors
/// Returns parser or native update failure.
fn set_component(path: &Path, sddl: &str, information: u32) -> io::Result<()> {
    let descriptor = Descriptor::parse(sddl)?;
    let path = wide(path.as_os_str())?;
    let changed = unsafe {
        // SAFETY: The path is terminated and the owned descriptor outlives this call.
        SetFileSecurityW(path.as_ptr(), information, descriptor.0)
    };
    if changed == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Replaces a directory's access list and lets Windows update inheriting children.
/// # Errors
/// Returns parser or native update failure.
fn propagate_dacl(path: &Path, sddl: &str) -> io::Result<()> {
    /// `PROTECTED_DACL_SECURITY_INFORMATION`.
    const PROTECTED: u32 = 0x8000_0000;
    let descriptor = Descriptor::parse(sddl)?;
    let path = wide(path.as_os_str())?;
    let (mut present, mut list, mut defaulted) = (0, ptr::null_mut(), 0);
    let found = unsafe {
        // SAFETY: The owned descriptor is valid and every output is a writable local.
        GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut list, &mut defaulted)
    };
    if found == 0 {
        return Err(io::Error::last_os_error());
    }
    let status = unsafe {
        // SAFETY: The path is terminated and the owned descriptor retains the list.
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED,
            ptr::null_mut(),
            ptr::null_mut(),
            list,
            ptr::null(),
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status.cast_signed()))
    }
}

/// Creates a file with an explicit descriptor.
/// # Errors
/// Returns parser or native creation failure.
fn create_with_descriptor(path: &Path, sddl: &str) -> io::Result<()> {
    let descriptor = Descriptor::parse(sddl)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let path = wide(path.as_os_str())?;
    let handle = unsafe {
        // SAFETY: The path is terminated; the attributes and descriptor outlive this call.
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe {
        // SAFETY: This successful open transferred one unaliased handle.
        fs::File::from_raw_handle(handle)
    };
    super::close_file(file)
}

/// Prints an object's access list.
/// # Errors
/// Returns native query or conversion failure.
fn dacl(path: &Path) -> io::Result<String> {
    component(path, DACL_SECURITY_INFORMATION)
}

/// Prints one descriptor component.
/// # Errors
/// Returns native query or conversion failure.
fn component(path: &Path, information: u32) -> io::Result<String> {
    let bytes = identity::selected_security(path, information)?;
    let (words, rest) = bytes.as_chunks::<4>();
    if !rest.is_empty() {
        return Err(io::Error::other("a descriptor ends inside a DWORD"));
    }
    let words: Vec<u32> = words.iter().map(|word| u32::from_le_bytes(*word)).collect();
    let (mut text, mut length) = (ptr::null_mut(), 0);
    let converted = unsafe {
        // SAFETY: The aligned copy holds the complete descriptor and both outputs are locals.
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            words.as_ptr().cast_mut().cast(),
            1,
            information,
            &mut text,
            &mut length,
        )
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    let result = String::from_utf16_lossy(unsafe {
        // SAFETY: The successful conversion initialized `length` units.
        core::slice::from_raw_parts(text, usize::try_from(length).map_err(io::Error::other)?)
    });
    unsafe {
        // SAFETY: The converter transferred this LocalAlloc allocation.
        LocalFree(text.cast());
    }
    Ok(result.trim_end_matches('\0').to_owned())
}

/// Requires an exact access list.
/// # Errors
/// Returns native failure or both texts.
fn require_dacl(path: &Path, expected: &str) -> io::Result<()> {
    let actual = dacl(path)?;
    if actual == expected {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{} has {actual} instead of {expected}",
            path.display()
        )))
    }
}

#[cfg(test)]
mod tests {
    /// # Errors
    /// Returns fixture failure or the first decision in which NTFS differs.
    #[test]
    fn ntfs_satisfies_the_windows_security_contract() -> std::io::Result<()> {
        let directory = std::env::temp_dir().join(format!("ext4win-nt-{}", std::process::id()));
        std::fs::create_dir(&directory)?;
        let result = super::verify_windows_security(&directory);
        result.and(std::fs::remove_dir_all(&directory))
    }
}
