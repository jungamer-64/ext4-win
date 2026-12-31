//! Synchronous file controls on disposable filesystem fixtures.

use super::{
    FileHandle, NamespaceAccess, completed, field, file_information_query, identity,
    remove_namespace_link, rename_with_handle, stat,
};
use core::ptr;
use std::{io, path::Path};
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_SYNCHRONOUS_IO_NONALERT, NtFsControlFile, NtOpenFile, NtSetInformationFile,
        },
    },
    Win32::{
        Foundation::{
            INVALID_HANDLE_VALUE, NTSTATUS, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW,
            STATUS_INVALID_PARAMETER, STATUS_SUCCESS, UNICODE_STRING,
        },
        Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_READ_EA, FILE_SHARE_READ,
            FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, ReOpenFile, SYNCHRONIZE,
        },
        System::IO::IO_STATUS_BLOCK,
    },
};

/// Returns the information published to user mode with the exact expected status.
/// # Errors
/// Returns argument conversion, native handle, or unexpected completion errors.
pub(super) fn fsctl(
    file: &FileHandle,
    code: u32,
    input: &[u8],
    output: &mut [u8],
    expected: NTSTATUS,
) -> io::Result<Option<usize>> {
    let mut iosb = IO_STATUS_BLOCK {
        Information: usize::MAX,
        ..IO_STATUS_BLOCK::default()
    };
    let input_bytes = u32::try_from(input.len()).map_err(io::Error::other)?;
    let output_bytes = u32::try_from(output.len()).map_err(io::Error::other)?;
    let input = if input.is_empty() {
        ptr::null()
    } else {
        input.as_ptr().cast()
    };
    let output = if output.is_empty() {
        ptr::null_mut()
    } else {
        output.as_mut_ptr().cast()
    };
    let raw = file.raw()?;
    let status = unsafe {
        // SAFETY: The file was opened synchronously. The status block and supplied buffers
        // remain valid for the call, each with its exact length, and there is no APC.
        NtFsControlFile(
            raw,
            ptr::null_mut(),
            None,
            ptr::null(),
            &mut iosb,
            code,
            input,
            input_bytes,
            output,
            output_bytes,
        )
    };
    if status != expected {
        return Err(io::Error::other(format!(
            "FSCTL {code:#x}: NTSTATUS {status:#010x}, expected {expected:#010x}"
        )));
    }
    // Windows may leave the user-mode status block untouched for error-severity results.
    Ok((iosb.Information != usize::MAX).then_some(iosb.Information))
}

/// Counts physically disjoint runs in a fully allocated benchmark fixture.
/// The caller supplies an upper bound on clusters to size the retrieval output.
/// # Errors
/// Rejects holes, invalid VCN ranges, partial output and failed file controls.
pub fn dense_file_runs(path: &Path, clusters: usize) -> io::Result<usize> {
    let capacity = clusters
        .checked_add(1)
        .and_then(|n| n.checked_mul(16))
        .ok_or_else(|| io::Error::other("retrieval buffer overflow"))?;
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(capacity)
        .map_err(io::Error::other)?;
    buffer.resize(capacity, 0);
    let file = FileHandle::open(path, 0x8000_0000, 0)?;
    let query = fsctl(&file, 0x0009_0073, &[0; 8], &mut buffer, STATUS_SUCCESS);
    let written = completed(query, file.close())?
        .ok_or_else(|| io::Error::other("missing retrieval length"))?;
    let bytes = buffer
        .get(..written)
        .ok_or_else(|| io::Error::other("invalid retrieval length"))?;
    let count = usize::try_from(u32::from_le_bytes(field(bytes, 0)?)).map_err(io::Error::other)?;
    let entries = bytes
        .get(16..)
        .ok_or_else(|| io::Error::other("short retrieval header"))?;
    if i64::from_le_bytes(field(bytes, 8)?) != 0 || count.checked_mul(16) != Some(entries.len()) {
        return Err(io::Error::other("partial retrieval output"));
    }
    let mut cursor = 0_i64;
    let mut end = None;
    let mut runs = 0_usize;
    for entry in entries.as_chunks::<16>().0 {
        let next = i64::from_le_bytes(field(entry, 0)?);
        let start = i64::from_le_bytes(field(entry, 8)?);
        if next <= cursor || start < 0 {
            return Err(io::Error::other("missing or nonmonotonic fixture extent"));
        }
        if end != Some(start) {
            runs = runs
                .checked_add(1)
                .ok_or_else(|| io::Error::other("run count overflow"))?;
        }
        end = Some(
            next.checked_sub(cursor)
                .and_then(|len| start.checked_add(len))
                .ok_or_else(|| io::Error::other("invalid fixture extent"))?,
        );
        cursor = next;
    }
    if runs == 0 {
        return Err(io::Error::other("empty fixture allocation"));
    }
    Ok(runs)
}

/// Issues a synchronous mutation with a fixed expected native result.
/// # Errors
/// Returns input size, handle or status disagreements.
pub(super) fn set_information(
    file: &FileHandle,
    class: i32,
    bytes: &[u8],
    expected: NTSTATUS,
) -> io::Result<()> {
    let raw = file.raw()?;
    let length = u32::try_from(bytes.len()).map_err(io::Error::other)?;
    let mut iosb = IO_STATUS_BLOCK::default();
    let status = unsafe {
        // SAFETY: This synchronous handle borrows initialized input and a private IOSB for the call.
        NtSetInformationFile(raw, &mut iosb, bytes.as_ptr().cast(), length, class)
    };
    if status != expected {
        return Err(io::Error::other(format!(
            "set class {class} returned {status:#x}, expected {expected:#x}"
        )));
    }
    Ok(())
}

/// Opens a single child without Win32's implicit read-attributes grant.
/// # Errors
/// Returns invalid length, relative open or handle errors.
fn open_child(parent: &FileHandle, name: &str, rights: u32) -> io::Result<FileHandle> {
    let mut name: Vec<_> = name.encode_utf16().collect();
    let length =
        u16::try_from(core::mem::size_of_val(name.as_slice())).map_err(io::Error::other)?;
    let mut string = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: name.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(core::mem::size_of::<OBJECT_ATTRIBUTES>())
            .map_err(io::Error::other)?,
        RootDirectory: parent.raw()?,
        ObjectName: &raw mut string,
        ..OBJECT_ATTRIBUTES::default()
    };
    let mut handle = ptr::null_mut();
    let mut iosb = IO_STATUS_BLOCK::default();
    let status = unsafe {
        // SAFETY: The relative name, directory and outputs remain live through this synchronous open.
        NtOpenFile(
            &raw mut handle,
            rights | SYNCHRONIZE,
            &attributes,
            &mut iosb,
            7,
            FILE_SYNCHRONOUS_IO_NONALERT,
        )
    };
    if status != STATUS_SUCCESS {
        return Err(io::Error::other(format!(
            "relative open returned {status:#x}"
        )));
    }
    Ok(FileHandle { raw: Some(handle) })
}

/// Checks stat admission on exact masks and compares the common prefix across handle grants.
/// # Errors
/// Returns unexpected access, identity, mode or completion results.
pub(super) fn verify_access(directory: &Path, name: &str) -> io::Result<()> {
    let parent = FileHandle::open(directory, FILE_READ_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS)?;
    let result = (|| {
        let mut previous = None;
        for rights in [
            0,
            FILE_READ_EA,
            FILE_READ_ATTRIBUTES,
            FILE_READ_ATTRIBUTES | FILE_READ_EA,
        ] {
            let file = open_child(&parent, name, rights)?;
            let check = (|| {
                let granted = file_information_query(&file, 8, 4, 0)?;
                if u32::from_le_bytes(field(&granted, 0)?) != rights | SYNCHRONIZE {
                    return Err(io::Error::other("unexpected native open rights"));
                }
                let denied = STATUS_ACCESS_DENIED.cast_unsigned();
                let stat = file_information_query(
                    &file,
                    68,
                    72,
                    if rights & FILE_READ_ATTRIBUTES != 0 {
                        0
                    } else {
                        denied
                    },
                )?;
                let lx = file_information_query(
                    &file,
                    70,
                    96,
                    if rights == FILE_READ_ATTRIBUTES | FILE_READ_EA {
                        0
                    } else {
                        denied
                    },
                )?;
                if rights == FILE_READ_ATTRIBUTES {
                    previous = Some(stat);
                } else if rights == FILE_READ_ATTRIBUTES | FILE_READ_EA
                    && (stat.len() != 72
                        || lx.len() != 96
                        || previous.as_ref() != Some(&stat)
                        || lx.get(..72) != Some(stat.as_slice())
                        || u32::from_le_bytes(field(&lx, 72)?) & 7 != 7
                        || u32::from_le_bytes(field(&lx, 84)?) & 0o170_000 != 0o100_000)
                {
                    return Err(io::Error::other(
                        "stat access depends on handle grant or LX metadata is missing",
                    ));
                }
                Ok(())
            })();
            completed(check, file.close())?;
        }
        Ok(())
    })();
    completed(result, parent.close())
}

/// Reopens a retained handle, which `ReOpenFile` requests as an empty name relative to it.
/// # Errors
/// Reports a refused reopen, another inode behind the new handle or a failed release.
pub fn verify_handle_reopen(path: &Path) -> io::Result<()> {
    let file = FileHandle::open(path, FILE_READ_ATTRIBUTES, 0)?;
    let result = (|| {
        let raw = file.raw()?;
        let raw = unsafe {
            // SAFETY: The source handle stays open for this synchronous call, and a successful
            // reply is a new handle that nothing else owns.
            ReOpenFile(
                raw,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                0,
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let reopened = FileHandle { raw: Some(raw) };
        let same = stat::query(&reopened)
            .and_then(|observed| Ok(observed.inode == stat::query(&file)?.inode));
        if !completed(same, reopened.close())? {
            return Err(io::Error::other("reopened handle selected another inode"));
        }
        Ok(())
    })();
    completed(result, file.close())
}

/// Observes the classification on a fresh handle.
/// # Errors
/// Returns native query or explicit release failure.
fn folder(path: &Path) -> io::Result<u32> {
    let file = FileHandle::open(path, FILE_READ_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS)?;
    let result = file_information_query(&file, 76, 4, 0)
        .and_then(|record| field(&record, 0).map(u32::from_le_bytes));
    completed(result, file.close())
}

/// Exercises directory policy and sparse storage in a writable disposable directory.
/// Keep namespace authority separate from the exact-grant stat probes.
/// # Errors
/// Returns privilege admission, control, data, namespace or cleanup failures.
pub fn verify_mutable_file_controls(directory: &Path, access: NamespaceAccess) -> io::Result<()> {
    let verify = || {
        verify_directory_policy(directory)?;
        verify_sparse(directory)
    };
    match access {
        NamespaceAccess::Descriptor => verify(),
        NamespaceAccess::RestorePrivilege => identity::with_restore_privilege(verify),
    }
}

/// New directories inherit exactly once. Updates and renames cannot reclassify existing children.
/// # Errors
/// Returns unexpected status, inherited value or cleanup failures.
fn verify_directory_policy(directory: &Path) -> io::Result<()> {
    let root = directory.join("known-folder-probe");
    std::fs::create_dir(&root)?;
    let first = root.join("first");
    let next = root.join("next");
    let moved = next.join("moved");
    let result = (|| {
        let file = FileHandle::open(
            &root,
            FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
            FILE_FLAG_BACKUP_SEMANTICS,
        )?;
        let check = (|| {
            set_information(&file, 76, &8_u32.to_le_bytes(), STATUS_INVALID_PARAMETER)?;
            set_information(&file, 76, &2_u32.to_le_bytes(), STATUS_SUCCESS)?;
            std::fs::create_dir(&first)?;
            set_information(&file, 76, &4_u32.to_le_bytes(), STATUS_SUCCESS)?;
            std::fs::create_dir(&next)?;
            set_information(&file, 76, &[0; 4], STATUS_SUCCESS)?;
            rename_with_handle(&first, &moved, false)?;
            if folder(&root)? != 0 || folder(&moved)? != 2 || folder(&next)? != 4 {
                return Err(io::Error::other(
                    "directory classification changed after creation",
                ));
            }
            Ok(())
        })();
        completed(check, file.close())
    })();
    let mut cleanup = Ok(());
    for path in [&moved, &first, &next, &root] {
        if let Err(error) = remove_namespace_link(path)
            && error.kind() != io::ErrorKind::NotFound
            && cleanup.is_ok()
        {
            cleanup = Err(error);
        }
    }
    completed(result, cleanup)
}

/// Tests a file whose middle 64 KiB becomes a hole, retaining the two data edges.
/// # Errors
/// Returns a file control, range, data, attribute or cleanup failure.
fn verify_sparse(directory: &Path) -> io::Result<()> {
    let path = directory.join("sparse-probe");
    let mut payload = vec![0x5a; 196_608];
    let mut stream = std::fs::File::create_new(&path)?;
    let write = std::io::Write::write_all(&mut stream, &payload);
    let result = (|| {
        completed(write, super::close_file(stream))?;
        let file = FileHandle::open(&path, 0xc000_0000, 0)?;
        let check = (|| {
            fsctl(&file, 0x0009_00c4, &[], &mut [], STATUS_SUCCESS)?;
            let basic = file_information_query(&file, 4, 40, 0)?;
            if u32::from_le_bytes(field(&basic, 32)?) & 0x200 == 0 || folder(&path)? != 0 {
                return Err(io::Error::other(
                    "sparse attribute or regular file classification differs",
                ));
            }
            set_information(&file, 76, &2_u32.to_le_bytes(), STATUS_INVALID_PARAMETER)?;
            let range = [65_536_i64.to_le_bytes(), 131_072_i64.to_le_bytes()].concat();
            fsctl(&file, 0x0009_80c8, &range, &mut [], STATUS_SUCCESS)?;
            payload
                .get_mut(65_536..131_072)
                .ok_or_else(|| io::Error::other("bad fixture bounds"))?
                .fill(0);
            if std::fs::read(&path)? != payload {
                return Err(io::Error::other("zeroing changed edge data or EOF"));
            }
            let query = [0_i64.to_le_bytes(), 196_608_i64.to_le_bytes()].concat();
            let mut ranges = [0xcc; 32];
            let written = fsctl(&file, 0x0009_40cf, &query, &mut ranges, STATUS_SUCCESS)?;
            if written != Some(32)
                || ranges.as_slice()
                    != [0_i64, 65_536, 131_072, 65_536]
                        .map(i64::to_le_bytes)
                        .as_flattened()
            {
                return Err(io::Error::other("sparse data ranges differ"));
            }
            let mut page = [0; 16];
            if fsctl(
                &file,
                0x0009_40cf,
                &query,
                &mut page,
                STATUS_BUFFER_OVERFLOW,
            )? != Some(16)
                || ranges.get(..16) != Some(page.as_slice())
            {
                return Err(io::Error::other("allocated range continuation differs"));
            }
            let mut count = [0; 4];
            let mut pointers = [0; 4096];
            fsctl(&file, 0x0009_042b, &[0; 8], &mut count, STATUS_SUCCESS)?;
            fsctl(&file, 0x0009_0073, &[0; 8], &mut pointers, STATUS_SUCCESS)?;
            if u32::from_le_bytes(count) < 3 || count != field(&pointers, 0)? {
                return Err(io::Error::other(
                    "retrieval count differs from pointer list",
                ));
            }
            let mut regions = [0; 40];
            if fsctl(&file, 0x0009_0284, &[], &mut regions, STATUS_SUCCESS)? != Some(40)
                || u32::from_le_bytes(field(&regions, 8)?) != 1
                || i64::from_le_bytes(field(&regions, 24)?) != 196_608
                || u32::from_le_bytes(field(&regions, 32)?) != 1
            {
                return Err(io::Error::other(
                    "file region excludes a valid zero-filled hole",
                ));
            }
            let storage = file_information_query(&file, 28, 16, 0)?;
            if i64::from_le_bytes(field(&storage, 0)?) != 131_072
                || storage.get(8..) != Some([0; 8].as_slice())
            {
                return Err(io::Error::other("sparse compression information differs"));
            }
            fsctl(&file, 0x0009_00c4, &[0], &mut [], STATUS_SUCCESS)?;
            let basic = file_information_query(&file, 4, 40, 0)?;
            if u32::from_le_bytes(field(&basic, 32)?) & 0x200 != 0
                || std::fs::read(&path)? != payload
            {
                return Err(io::Error::other(
                    "sparse clear changed contents or retained the marker",
                ));
            }
            Ok(())
        })();
        completed(check, file.close())
    })();
    completed(result, remove_namespace_link(&path))
}
