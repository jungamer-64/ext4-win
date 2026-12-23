//! Windows Security Reference Monitor oracle using real, deny-only and restricted tokens.
#![expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#![expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]

use super::super::rename_file_link;
use super::*;
use ext4_core::{Ext4Gid, Ext4Owner, Ext4Permissions, Ext4Security, Ext4Uid};
use ext4_security::{
    AccessDecision, Components, Descriptor, GroupMapping, IdentityMap, MAXIMUM_ALLOWED,
    UserMapping, WRITE_RIGHTS, evaluate_access,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    },
    Storage::FileSystem::{
        DELETE, FILE_ALL_ACCESS, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_EXECUTE,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, WRITE_DAC,
    },
};

/// Copies an independently encoded descriptor into naturally aligned native storage.
/// # Errors
/// Returns invalid fixture layout.
fn descriptor(mode: u16, user: Sid, group: Sid, owner: u32) -> io::Result<[u32; 122]> {
    let table = IdentityMap::new(
        vec![UserMapping {
            sid: user,
            uid: Ext4Uid::from_u32(1000),
        }],
        vec![GroupMapping {
            sid: group,
            gid: Ext4Gid::from_u32(100),
        }],
    )
    .map_err(invalid)?;
    let security = Ext4Security::new(
        Ext4Owner::new(Ext4Uid::from_u32(owner), Ext4Gid::from_u32(100)),
        Ext4Permissions::new(mode).map_err(|error| io::Error::other(format!("{error:?}")))?,
    );
    let image = Descriptor::encode(
        &ext4_core::Ext4Access::from_mode(security),
        &table,
        Components::ALL,
    )
    .map_err(invalid)?;
    let mut words = [0_u32; 122];
    for (target, chunk) in words.iter_mut().zip(image.bytes().as_chunks::<4>().0) {
        *target = u32::from_le_bytes(*chunk);
    }
    Ok(words)
}
/// Normal access check; expected refusals and execution failures remain distinct.
/// # Errors
/// Propagates native resource or invalid-token failures.
fn check(image: &[u32], token: &OwnedHandle, requested: u32) -> io::Result<AccessDecision> {
    let mapping = GENERIC_MAPPING {
        GenericRead: 0x0012_0089,
        GenericWrite: 0x0012_0116,
        GenericExecute: 0x0012_00a0,
        GenericAll: 0x001f_01ff,
    };
    let mut desired = requested;
    unsafe {
        // SAFETY: Both mapped mask and generic mapping are initialized native storage.
        MapGenericMask(&mut desired, &mapping);
    }
    let mut privileges = [0_u64; 64];
    let mut length = 512_u32;
    let mut granted = 0;
    let mut accepted = 0;
    let success = unsafe {
        // SAFETY: Descriptor and privilege storage are aligned, bounded and retained; token is an impersonation token.
        AccessCheck(
            image.as_ptr().cast_mut().cast(),
            token.as_raw_handle(),
            desired,
            &mapping,
            privileges.as_mut_ptr().cast(),
            &mut length,
            &mut granted,
            &mut accepted,
        )
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(if accepted != 0 {
        AccessDecision::Granted(granted)
    } else {
        AccessDecision::Denied(-1_073_741_790)
    })
}
/// Makes a token whose group is deny-only, or whose restricted pass must match the user SID.
/// # Errors
/// Returns native restricted-token construction failure.
fn restricted(token: &OwnedHandle, sid: Sid, deny_only: bool) -> io::Result<OwnedHandle> {
    let mut words = [0_u32; 17];
    for (target, chunk) in words.iter_mut().zip(sid.bytes().as_chunks::<4>().0) {
        *target = u32::from_le_bytes(*chunk);
    }
    let principal = SID_AND_ATTRIBUTES {
        Sid: words.as_mut_ptr().cast(),
        Attributes: 0,
    };
    let mut result = ptr::null_mut();
    let success = unsafe {
        // SAFETY: Input token and complete aligned SID remain live; output receives one new token.
        CreateRestrictedToken(
            token.as_raw_handle(),
            DISABLE_MAX_PRIVILEGE,
            u32::from(deny_only),
            if deny_only { &principal } else { ptr::null() },
            0,
            ptr::null(),
            u32::from(!deny_only),
            if deny_only { ptr::null() } else { &principal },
            &mut result,
        )
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe {
        // SAFETY: Successful construction transfers the distinct token handle.
        OwnedHandle::from_raw_handle(result)
    })
}
#[test]
fn native_owner_group_priority_and_maximum_rights() -> io::Result<()> {
    let source = process_token()?;
    let user = TokenInformation::query(&source, TokenUser)?.sid(0)?;
    let group = TokenInformation::query(&source, TokenPrimaryGroup)?.sid(0)?;
    let token = impersonation(&source)?;
    let owner640 = descriptor(0o640, user, group, 1000)?;
    assert!(matches!(
        check(&owner640, &token, 2)?,
        AccessDecision::Granted(_)
    ));
    let maximum = evaluate_access(MAXIMUM_ALLOWED, 0, |right, _| {
        check(&owner640, &token, right)
    })?;
    assert!(
        matches!(maximum, AccessDecision::Granted(mask) if mask & WRITE_RIGHTS == WRITE_RIGHTS)
    );
    let group640 = descriptor(0o640, user, group, 2000)?;
    assert!(matches!(
        check(&group640, &token, 1)?,
        AccessDecision::Granted(_)
    ));
    assert!(
        matches!(evaluate_access(MAXIMUM_ALLOWED, 0, |right, _| check(&group640, &token, right))?, AccessDecision::Granted(mask) if mask & WRITE_RIGHTS == 0)
    );
    assert!(matches!(
        evaluate_access(MAXIMUM_ALLOWED | 2, 0, |right, _| check(
            &group640, &token, right
        ))?,
        AccessDecision::Denied(_)
    ));
    for (mode, generic) in [(0o444, 0x8000_0000), (0o222, 0x4000_0000)] {
        assert!(matches!(
            check(&descriptor(mode, user, group, 1000)?, &token, generic)?,
            AccessDecision::Granted(_)
        ));
    }
    for (mode, owner, right) in [(0o047, 1000, 1), (0o407, 1000, 2), (0o607, 2000, 1)] {
        assert!(matches!(
            check(&descriptor(mode, user, group, owner)?, &token, right)?,
            AccessDecision::Denied(_)
        ));
    }
    assert!(matches!(
        check(&owner640, &token, 0x40000)?,
        AccessDecision::Granted(_)
    ));
    let limited = impersonation(&restricted(&source, user, false)?)?;
    assert!(matches!(
        check(&owner640, &limited, 2)?,
        AccessDecision::Granted(_)
    ));
    assert!(matches!(
        check(&owner640, &limited, 0x80000)?,
        AccessDecision::Denied(_)
    ));
    assert!(matches!(
        check(&owner640, &limited, 0x1000000)?,
        AccessDecision::Denied(_)
    ));
    let deny = impersonation(&restricted(&source, group, true)?)?;
    assert!(matches!(
        check(&owner640, &deny, 2)?,
        AccessDecision::Granted(_)
    ));
    assert!(matches!(
        check(&group640, &deny, 1)?,
        AccessDecision::Denied(_)
    ));
    let success = unsafe {
        // SAFETY: Only this test thread's token changes; the token is retained through explicit restoration.
        SetThreadToken(ptr::null(), token.as_raw_handle())
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    let observed = effective_identity();
    let restored = unsafe {
        // SAFETY: Balances the preceding thread-local impersonation before any fallible assertion.
        RevertToSelf()
    };
    if restored == 0 {
        return Err(io::Error::last_os_error());
    }
    assert_eq!(observed?.user, user);
    Ok(())
}

#[test]
#[ignore = "requires an elevated Windows token with ownership and security privileges"]
fn native_explicit_privileges_contract() -> io::Result<()> {
    let source = process_token()?;
    let user = TokenInformation::query(&source, TokenUser)?.sid(0)?;
    let group = TokenInformation::query(&source, TokenPrimaryGroup)?.sid(0)?;
    let token = impersonation(&source)?;
    set_privilege(&token, "SeTakeOwnershipPrivilege", true)?;
    set_privilege(&token, "SeSecurityPrivilege", true)?;
    let image = descriptor(0o640, user, group, 2000)?;
    assert!(matches!(
        check(&image, &token, 0x80000)?,
        AccessDecision::Granted(_)
    ));
    assert!(matches!(
        check(&image, &token, 0x1000000)?,
        AccessDecision::Granted(_)
    ));
    assert!(
        matches!(evaluate_access(MAXIMUM_ALLOWED, 0, |right, _| check(&image, &token, right))?, AccessDecision::Granted(mask) if mask & (0x80000 | 0x1000000) == 0)
    );
    assert!(
        matches!(evaluate_access(MAXIMUM_ALLOWED | 0x1080000, 0, |right, _| check(&image, &token, right))?, AccessDecision::Granted(mask) if mask & 0x1080000 == 0x1080000)
    );
    Ok(())
}

#[test]
#[ignore = "requires an elevated Windows token with backup and restore privileges"]
fn native_backup_restore_privileges_contract() -> io::Result<()> {
    let source = process_token()?;
    let token = impersonation(&source)?;
    for name in ["SeBackupPrivilege", "SeRestorePrivilege"] {
        let mut luid = windows_sys::Win32::Foundation::LUID::default();
        let wide_name = wide(OsStr::new(name))?;
        if unsafe {
            // SAFETY: The terminated name and exclusive output LUID remain live during lookup.
            LookupPrivilegeValueW(ptr::null(), wide_name.as_ptr(), &mut luid)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        for enabled in [false, true] {
            set_privilege(&token, name, enabled)?;
            let mut required = PRIVILEGE_SET {
                PrivilegeCount: 1,
                Control: 1, // PRIVILEGE_SET_ALL_NECESSARY
                Privilege: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: 0,
                }],
            };
            let mut granted = 0;
            if unsafe {
                // SAFETY: A uniquely owned impersonation token and complete aligned privilege
                // request remain live; native code initializes the exclusive decision output.
                PrivilegeCheck(token.as_raw_handle(), &mut required, &mut granted)
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            assert_eq!(granted != 0, enabled);
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires an elevated Windows token with restore privilege"]
fn native_restore_namespace_contract() -> io::Result<()> {
    let caller = effective_identity()?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "ext4win-restore-contract-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&root)?;
    let operation =
        crate::verify_hard_link_lifecycle(&root, crate::NamespaceAccess::RestorePrivilege);
    completed(operation, std::fs::remove_dir(&root))?;
    let result: io::Result<()> = with_restore_privilege(|| {
        let token = effective_token()?;
        let mut luid = windows_sys::Win32::Foundation::LUID::default();
        let name = wide(OsStr::new("SeRestorePrivilege"))?;
        if unsafe {
            // SAFETY: The terminated name and exclusive native output remain live during lookup.
            LookupPrivilegeValueW(ptr::null(), name.as_ptr(), &mut luid)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut required = PRIVILEGE_SET {
            PrivilegeCount: 1,
            Control: 1,
            Privilege: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: 0,
            }],
        };
        let mut held = 0;
        if unsafe {
            // SAFETY: The effective private token and complete aligned privilege record are retained.
            PrivilegeCheck(token.as_raw_handle(), &mut required, &mut held)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        assert_ne!(held, 0);
        Err(io::Error::from_raw_os_error(1234))
    });
    assert_eq!(
        result.err().and_then(|error| error.raw_os_error()),
        Some(1234)
    );
    let after = effective_identity()?;
    assert_eq!(after.user, caller.user);
    assert_eq!(after.primary_group, caller.primary_group);
    Ok(())
}

#[test]
fn native_posix_acl_precedence_mask_and_group_requests() -> io::Result<()> {
    let source = process_token()?;
    let user = TokenInformation::query(&source, TokenUser)?.sid(0)?;
    let group = TokenInformation::query(&source, TokenPrimaryGroup)?.sid(0)?;
    let token = impersonation(&source)?;
    let table = IdentityMap::new(
        vec![UserMapping {
            sid: user,
            uid: Ext4Uid::from_u32(1000),
        }],
        vec![
            GroupMapping {
                sid: group,
                gid: Ext4Gid::from_u32(100),
            },
            GroupMapping {
                sid: Sid::everyone().map_err(invalid)?,
                gid: Ext4Gid::from_u32(200),
            },
        ],
    )
    .map_err(invalid)?;
    let named = [
        1, 0, 0, 0, 1, 0, 6, 0, 2, 0, 6, 0, 232, 3, 0, 0, 4, 0, 6, 0, 16, 0, 4, 0, 32, 0, 7, 0,
    ];
    let groups = [
        1, 0, 0, 0, 1, 0, 6, 0, 4, 0, 4, 0, 8, 0, 2, 0, 200, 0, 0, 0, 16, 0, 6, 0, 32, 0, 7, 0,
    ];
    for (bytes, mode, cases) in [
        (
            named.as_slice(),
            0o647,
            [(1, true), (2, false), (0x20, false), (3, false)],
        ),
        (
            groups.as_slice(),
            0o667,
            [(1, true), (2, true), (0x20, false), (3, false)],
        ),
    ] {
        let security = Ext4Security::new(
            Ext4Owner::new(Ext4Uid::from_u32(2000), Ext4Gid::from_u32(100)),
            Ext4Permissions::new(mode).map_err(|error| io::Error::other(format!("{error:?}")))?,
        );
        let acl = ext4_core::PosixAcl::parse(bytes)
            .map_err(|error| io::Error::other(format!("{error:?}")))?;
        let access = ext4_core::Ext4Access::new(security, Some(acl))
            .map_err(|error| io::Error::other(format!("{error:?}")))?;
        for (requested, allowed) in cases {
            let image = Descriptor::for_request(&access, &table, requested).map_err(invalid)?;
            let words: Vec<u32> = image
                .bytes()
                .as_chunks::<4>()
                .0
                .iter()
                .map(|chunk| u32::from_le_bytes(*chunk))
                .collect();
            assert_eq!(
                matches!(
                    check(&words, &token, requested)?,
                    AccessDecision::Granted(_)
                ),
                allowed
            );
        }
    }
    Ok(())
}

/// Installs a protected DACL with a single grant to the fixture's caller.
/// Replacing the entire list excludes explicit group grants supplied by the host.
/// # Errors
/// Returns path encoding, native descriptor conversion, DACL update or release failure.
fn set_fixture_dacl(path: &Path, caller: Sid, access: u32) -> io::Result<()> {
    let path = wide(path.as_os_str())?;
    let sddl = format!("D:P(A;;{access:#x};;;{caller})");
    let sddl = wide(OsStr::new(&sddl))?;
    let mut descriptor = ptr::null_mut();
    let converted = unsafe {
        // SAFETY: SDDL is terminated and descriptor is exclusive writable output storage.
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        )
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    let applied = unsafe {
        // SAFETY: The terminated path and native-allocated self-relative descriptor outlive the call.
        SetFileSecurityW(path.as_ptr(), DACL_SECURITY_INFORMATION, descriptor)
    };
    let update = if applied != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    };
    let released = unsafe {
        // SAFETY: Successful conversion transferred this LocalFree allocation to this function.
        LocalFree(descriptor)
    };
    let release = if released.is_null() {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    };
    completed(update, release)
}

/// Requires a restore open to authorize replacement without DELETE on the target or
/// FILE_DELETE_CHILD on its parent, even after the token's restore privilege is disabled.
///
/// Every case runs on a private token whose backup and restore privileges are set explicitly,
/// so privileges already enabled in the process token cannot bypass the descriptor case.
#[test]
#[ignore = "requires an elevated Windows token with backup and restore privileges"]
fn native_restore_privilege_replacement_authority() -> io::Result<()> {
    let caller = effective_identity()?.user;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let mut outcomes = Vec::new();
    for (case, restore_at_open, restore_at_rename, flags) in [
        ("descriptor", false, false, FILE_FLAG_BACKUP_SEMANTICS),
        (
            "restore with backup intent",
            true,
            false,
            FILE_FLAG_BACKUP_SEMANTICS,
        ),
        (
            "restore enabled after open",
            false,
            true,
            FILE_FLAG_BACKUP_SEMANTICS,
        ),
        ("restore without backup intent", true, true, 0),
    ] {
        let root = std::env::temp_dir().join(format!(
            "ext4win-replace-authority-{}-{nonce}-{case}",
            std::process::id()
        ));
        std::fs::create_dir(&root)?;
        let source = root.join("source.bin");
        let target = root.join("target.bin");
        let operation = (|| {
            std::fs::write(&source, b"source")?;
            std::fs::write(&target, b"target")?;
            set_fixture_dacl(&source, caller, FILE_ALL_ACCESS)?;
            set_fixture_dacl(&target, caller, FILE_GENERIC_READ)?;
            // WRITE_DAC permits cleanup even when the fixture directory's owner is a group.
            set_fixture_dacl(
                &root,
                caller,
                FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | WRITE_DAC,
            )?;
            with_thread_privileges(
                &[
                    ("SeBackupPrivilege", false),
                    ("SeRestorePrivilege", restore_at_open),
                ],
                || {
                    let file = FileHandle::open(&source, DELETE | FILE_READ_ATTRIBUTES, flags)?;
                    let rename = (|| {
                        let mut token = ptr::null_mut();
                        let thread = unsafe {
                            // SAFETY: The current-thread pseudo handle is borrowed synchronously.
                            GetCurrentThread()
                        };
                        let opened = unsafe {
                            // SAFETY: The borrowed thread is impersonating a private duplicate.
                            // The output slot is writable and remains live for the call.
                            OpenThreadToken(thread, TOKEN_ADJUST_PRIVILEGES, 1, &mut token)
                        };
                        if opened == 0 {
                            return Err(io::Error::last_os_error());
                        }
                        let token = unsafe {
                            // SAFETY: A successful open transfers ownership of the token handle.
                            OwnedHandle::from_raw_handle(token)
                        };
                        set_privilege(&token, "SeRestorePrivilege", restore_at_rename)?;
                        Ok(rename_file_link(&file, &target, true))
                    })();
                    completed(rename, file.close())
                },
            )
        })();
        let cleanup = set_fixture_dacl(&root, caller, FILE_ALL_ACCESS)
            .and_then(|()| std::fs::remove_dir_all(&root));
        let rename = completed(operation, cleanup)?;
        println!("restore replacement authority: {case}: {rename:?}");
        outcomes.push((case, rename.map_err(|error| error.raw_os_error())));
    }
    assert_eq!(
        outcomes,
        [
            ("descriptor", Err(Some(5))),
            ("restore with backup intent", Ok(())),
            ("restore enabled after open", Err(Some(5))),
            ("restore without backup intent", Err(Some(5))),
        ],
    );
    Ok(())
}

#[test]
fn listed_groups_are_enabled_memberships() -> io::Result<()> {
    let groups = effective_groups()?;
    assert!(!groups.is_empty());
    for group in groups {
        let mut storage = [0_u32; 17];
        for (word, bytes) in storage.iter_mut().zip(group.bytes().as_chunks::<4>().0) {
            *word = u32::from_ne_bytes(*bytes);
        }
        let mut member = 0;
        let checked = unsafe {
            // SAFETY: The aligned array holds one complete SID, and a null token selects this
            // thread's effective token for the synchronous check.
            CheckTokenMembership(ptr::null_mut(), storage.as_mut_ptr().cast(), &mut member)
        };
        if checked == 0 {
            return Err(io::Error::last_os_error());
        }
        assert_ne!(member, 0, "{group}");
    }
    Ok(())
}
