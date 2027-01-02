//! Windows descriptors resolved and stored on a real in-memory ext4 volume.

use super::*;
use crate::access_authority::{AccessAuthority, VolumeSecurity, detached_policy};
use crate::metadata::AttributeSource;
use alloc::string::String;
use core::ffi::c_void;
use ext4_control::SecurityModel;
use ext4_core::NewDirectoryMetadata;
use ext4_security::{NtDescriptor, VolumeTemplate};

#[expect(
    unsafe_code,
    reason = "the Windows SDDL printer is the independent oracle for resolved descriptors"
)]
#[link(name = "advapi32")]
unsafe extern "system" {
    /// Allocates NUL-terminated SDDL for a self-relative descriptor.
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor: *const c_void,
        revision: u32,
        information: u32,
        text: *mut *mut u16,
        length: *mut u32,
    ) -> i32;
    /// Allocates a self-relative descriptor for NUL-terminated SDDL.
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
}

/// Prints the owner, group and access list.
fn sddl(descriptor: &NtDescriptor) -> DriverResult<String> {
    print(descriptor, 7)
}

/// Prints the selected components. The process-lifetime text is a test allocation.
#[expect(
    unsafe_code,
    reason = "the converter reads an aligned descriptor and returns terminated text"
)]
fn print(descriptor: &NtDescriptor, information: u32) -> DriverResult<String> {
    let mut text = core::ptr::null_mut();
    let mut length = 0;
    let converted = unsafe {
        // SAFETY: The descriptor owns a complete aligned image and both outputs are locals.
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.bytes().as_ptr().cast(),
            1,
            information,
            &raw mut text,
            &raw mut length,
        )
    };
    assert_ne!(converted, 0);
    let units = unsafe {
        // SAFETY: The successful conversion initialized `length` units.
        core::slice::from_raw_parts(
            text,
            usize::try_from(length).map_err(|_| DriverError::InvalidBufferSize)?,
        )
    };
    Ok(String::from(
        String::from_utf16_lossy(units).trim_end_matches('\0'),
    ))
}

/// Parses SDDL into the production owner.
fn descriptor(sddl: &str) -> DriverResult<NtDescriptor> {
    Ok(NtDescriptor::parse(descriptor_image(sddl)?)?)
}

/// Parses SDDL into an aligned process-lifetime test allocation.
#[expect(
    unsafe_code,
    reason = "the converter returns an initialized allocation of the reported size"
)]
fn descriptor_image(sddl: &str) -> DriverResult<&'static [u8]> {
    let text: alloc::vec::Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut image = core::ptr::null_mut();
    let mut size = 0;
    let converted = unsafe {
        // SAFETY: The text is terminated and both outputs are locals.
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            1,
            &raw mut image,
            &raw mut size,
        )
    };
    assert_ne!(converted, 0);
    Ok(unsafe {
        // SAFETY: The successful conversion initialized `size` bytes, which are never freed.
        core::slice::from_raw_parts(
            image.cast::<u8>(),
            usize::try_from(size).map_err(|_| DriverError::InvalidBufferSize)?,
        )
    })
}

/// Creates a file or directory with an exact mode below `parent`.
fn add(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    parent: DirectoryNodeId,
    name: &str,
    mode: u16,
    directory: bool,
) -> DriverResult<NodeId> {
    let name = Ext4Name::new(name.as_bytes())?;
    ordinary(access, disk, |pass, _actor| {
        let parent = pass.directory(parent)?;
        let owner = Ext4Owner::new(Ext4Uid::from_u32(0), Ext4Gid::from_u32(0));
        let permissions = Ext4Permissions::new(mode)?;
        Ok(if directory {
            let metadata = NewDirectoryMetadata::new(owner, permissions);
            NodeId::Directory(pass.create_directory(parent, &name, metadata)?.id())
        } else {
            let metadata = NewFileMetadata::new(owner, permissions);
            NodeId::File(pass.create_file(parent, &name, metadata)?.id())
        })
    })
}

/// Creates a directory and returns its typed identity.
fn add_directory(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    parent: DirectoryNodeId,
    name: &str,
    mode: u16,
) -> DriverResult<DirectoryNodeId> {
    match add(access, disk, parent, name, mode, true)? {
        NodeId::Directory(directory) => Ok(directory),
        NodeId::File(_) | NodeId::Symlink(_) => Err(DriverError::InternalInvariantViolation),
    }
}

/// Prints the policy that an open through `parent` would consult.
fn policy(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    security: &VolumeSecurity,
    node: NodeId,
    parent: Option<DirectoryNodeId>,
) -> DriverResult<String> {
    let resolved = read(access, disk, |pass, _actor| {
        let observed = pass.observe_node(node)?;
        security
            .resolve(pass, &observed, parent)
            .map_err(core_from_driver)
    })?;
    sddl(&resolved)
}

/// Stores one policy the way a security edit does.
fn assign(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    node: NodeId,
    policy: &NtDescriptor,
) -> DriverResult<()> {
    ordinary(access, disk, |pass, actor| {
        actor
            .security()
            .store(policy, pass, node, ext4_core::AttributeSpace::Available)
            .map_err(core_from_driver)
    })
}

/// Entries that a child of a data volume's root receives.
const DATA_CHILD: &str = "(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;0x1301bf;;;AU)(A;ID;0x1200a9;;;BU)";

#[test]
fn inodes_without_a_descriptor_follow_the_directory_that_reached_them() -> DriverResult<()> {
    with_fixture(|actor, disk| {
        actor.with_access(|access| {
            let security = VolumeSecurity::new(SecurityModel::Nt);
            let root = DirectoryNodeId::ROOT;
            // A mode that grants nobody anything takes no part in the decision.
            let file = add(access, disk, root, "file", 0, false)?;
            let directory = add_directory(access, disk, root, "directory", 0)?;
            let nested = add(access, disk, directory, "nested", 0, false)?;
            assert_eq!(
                policy(access, disk, &security, file, Some(root))?,
                alloc::format!("O:BAG:BAD:AI{DATA_CHILD}")
            );
            assert_eq!(
                policy(access, disk, &security, nested, Some(directory))?,
                alloc::format!("O:BAG:BAD:AI{DATA_CHILD}")
            );
            // A file reference names no directory to inherit from.
            assert_eq!(
                policy(access, disk, &security, nested, None)?,
                "O:BAG:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"
            );
            // A directory finds its own parent.
            assert_eq!(
                policy(access, disk, &security, NodeId::Directory(directory), None)?,
                "O:BAG:BAD:AI(A;OICIID;FA;;;BA)(A;OICIID;FA;;;SY)(A;OICIID;0x1301bf;;;AU)(A;OICIID;0x1200a9;;;BU)"
            );

            // The nearest stored policy replaces everything above it.
            assign(
                access,
                disk,
                NodeId::Directory(directory),
                &descriptor("O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FR;;;S-1-5-21-1-2-3-1001)")?,
            )?;
            assert_eq!(
                policy(access, disk, &security, nested, Some(directory))?,
                "O:SYG:SYD:AI(A;ID;FA;;;SY)(A;ID;FR;;;S-1-5-21-1-2-3-1001)"
            );
            let own = descriptor("O:BAG:BAD:(D;;FW;;;WD)(A;;FR;;;WD)")?;
            assign(access, disk, nested, &own)?;
            assert_eq!(
                policy(access, disk, &security, nested, None)?,
                "O:BAG:BAD:(D;;FW;;;WD)(A;;FR;;;WD)"
            );
            Ok(())
        })
    })
}

#[test]
fn a_linux_installation_grants_users_no_more_than_linux_does() -> DriverResult<()> {
    const READABLE: &str = "(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;0x1200a9;;;BU)";
    const CLOSED: &str = "(A;ID;FA;;;BA)(A;ID;FA;;;SY)";
    with_fixture(|actor, disk| {
        actor.with_access(|access| {
            let root = DirectoryNodeId::ROOT;
            let etc = add_directory(access, disk, root, "etc", 0o755)?;
            add(access, disk, etc, "passwd", 0o644, false)?;
            let shadow = add(access, disk, etc, "shadow", 0o640, false)?;
            let hosts = add(access, disk, etc, "hosts", 0o644, false)?;
            let private = add_directory(access, disk, etc, "private", 0o700)?;
            let exposed = add(access, disk, private, "exposed", 0o644, false)?;
            let swap = add(access, disk, root, "swapfile", 0o600, false)?;

            let security = VolumeSecurity::new(SecurityModel::Nt);
            let check = |access: &mut MountedVolumeAccess<'_>, disk: &mut Device| {
                assert_eq!(
                    policy(access, disk, &security, NodeId::Directory(etc), None)?,
                    "O:BAG:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)"
                );
                for (node, parent, expected) in [
                    (hosts, etc, alloc::format!("O:BAG:BAD:AI{READABLE}")),
                    (shadow, etc, alloc::format!("O:BAG:BAD:PAI{CLOSED}")),
                    // Linux protects this file only through its directory.
                    (exposed, private, alloc::format!("O:BAG:BAD:AI{CLOSED}")),
                    (
                        swap,
                        root,
                        String::from("O:BAG:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"),
                    ),
                ] {
                    assert_eq!(
                        policy(access, disk, &security, node, Some(parent))?,
                        expected
                    );
                }
                Ok::<_, DriverError>(())
            };
            check(access, disk)?;
            assert_eq!(
                policy(access, disk, &security, NodeId::Directory(root), None)?,
                sddl(&NtDescriptor::volume_root(VolumeTemplate::LinuxSystem)?)?
            );
            // Opening the root to everyone must not reach the installation.
            assign(
                access,
                disk,
                NodeId::Directory(root),
                &descriptor("O:BAG:BAD:AI(A;OICI;FA;;;WD)")?,
            )?;
            check(access, disk)?;
            // An individual grant on a directory reaches its closed files; a general one does not.
            assign(
                access,
                disk,
                NodeId::Directory(etc),
                &descriptor("O:BAG:BAD:AI(A;OICI;FA;;;WD)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)")?,
            )?;
            assert_eq!(
                policy(access, disk, &security, shadow, Some(etc))?,
                "O:BAG:BAD:PAI(A;ID;FA;;;S-1-5-21-1-2-3-1001)"
            );
            Ok(())
        })
    })
}

#[test]
fn a_move_or_link_elsewhere_keeps_the_inherited_policy() -> DriverResult<()> {
    with_fixture(|actor, disk| {
        actor.with_access(|access| {
            let security = VolumeSecurity::new(SecurityModel::Nt);
            let root = DirectoryNodeId::ROOT;
            let source = add_directory(access, disk, root, "source", 0o755)?;
            let target = add_directory(access, disk, root, "target", 0o755)?;
            let file = add(access, disk, source, "file", 0o644, false)?;
            assign(
                access,
                disk,
                NodeId::Directory(source),
                &descriptor("O:BAG:BAD:AI(A;OICI;FR;;;BG)")?,
            )?;
            let mut detached = |source, target, authority: AccessAuthority<'_>| {
                read(access, disk, |pass, _actor| {
                    detached_policy(pass, file, source, target, authority).map_err(core_from_driver)
                })
            };
            let authority = AccessAuthority::Nt(&security);
            let kept = detached(Some(source), target, authority)?
                .ok_or(DriverError::InternalInvariantViolation)?;
            assert_eq!(sddl(&kept)?, "O:BAG:BAD:AI(A;ID;FR;;;BG)");
            // The directory is unchanged, unknown, or irrelevant to the Linux model.
            let map = ext4_security::IdentityMap::empty();
            assert!(detached(Some(source), source, authority)?.is_none());
            assert!(detached(None, target, authority)?.is_none());
            assert!(detached(Some(source), target, AccessAuthority::Posix(&map))?.is_none());
            assign(access, disk, file, &kept)?;
            let mut detached = |source, target| {
                read(access, disk, |pass, _actor| {
                    detached_policy(pass, file, source, target, authority).map_err(core_from_driver)
                })
            };
            assert!(detached(Some(source), target)?.is_none());
            Ok(())
        })
    })
}

#[test]
fn the_read_only_attribute_follows_the_access_model() -> DriverResult<()> {
    use crate::request::file_info::{CreationAttributeOrigin, set_creation_attributes};
    const READONLY: u32 = wdk_sys::FILE_ATTRIBUTE_READONLY;
    with_fixture(|actor, disk| {
        actor.with_access(|access| {
            let file = add(access, disk, DirectoryNodeId::ROOT, "file", 0o444, false)?;
            let mut change = |attributes, source| {
                ordinary(access, disk, |pass, _actor| {
                    if let Some(attributes) = attributes {
                        set_creation_attributes(
                            pass,
                            file,
                            attributes,
                            CreationAttributeOrigin::ExistingReset,
                            source,
                        )
                        .map_err(core_from_driver)?;
                    } else {
                        let node = pass.node(file)?;
                        pass.touch_change_time(node)?;
                    }
                    let staged = crate::metadata::staged_node_metadata(pass, file, source)
                        .map_err(core_from_driver)?;
                    Ok((
                        staged.windows_file_attributes() & READONLY != 0,
                        staged.security().permissions().as_u16(),
                    ))
                })
            };
            let (mode, overlay) = (AttributeSource::Mode, AttributeSource::Overlay);
            assert_eq!(change(None, mode)?, (true, 0o444));
            assert_eq!(change(None, overlay)?, (false, 0o444));
            // The Windows model never touches the mode.
            assert_eq!(change(Some(READONLY), overlay)?, (true, 0o444));
            assert_eq!(change(Some(0), mode)?, (false, 0o644));
            // The Linux model left the stored Windows attribute alone.
            assert_eq!(change(None, overlay)?, (true, 0o644));
            assert_eq!(change(Some(0), overlay)?, (false, 0o644));
            Ok(())
        })
    })
}

#[test]
fn equal_policies_share_one_attribute_block() -> DriverResult<()> {
    with_fixture(|actor, disk| {
        actor.with_access(|access| {
            let root = DirectoryNodeId::ROOT;
            let common =
                descriptor("O:BAG:BAD:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;0x1301bf;;;AU)")?;
            let other = descriptor("O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;AU)(A;;FR;;;BU)")?;
            let blocks = |access: &mut MountedVolumeAccess<'_>, disk: &mut Device, name, policy| {
                let file = add(access, disk, root, name, 0o644, false)?;
                let before = access
                    .acquire_epoch()?
                    .epoch()
                    .geometry()
                    .free_cluster_count();
                assign(access, disk, file, policy)?;
                let after = access
                    .acquire_epoch()?
                    .epoch()
                    .geometry()
                    .free_cluster_count();
                Ok::<_, DriverError>(before.as_u64().checked_sub(after.as_u64()))
            };
            assert_eq!(blocks(access, disk, "a", &common)?, Some(1));
            assert_eq!(blocks(access, disk, "b", &other)?, Some(1));
            // Each policy keeps its own donor.
            assert_eq!(blocks(access, disk, "c", &common)?, Some(0));
            assert_eq!(blocks(access, disk, "d", &other)?, Some(0));
            Ok(())
        })
    })
}

/// Creates a file with the attribute, policy and alias steps of a Windows creation.
fn create_like_windows(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    name: &str,
    policy: &NtDescriptor,
) -> DriverResult<Option<crate::short_name::ShortName>> {
    use crate::request::file_info::{CreationAttributeOrigin, set_creation_attributes};
    let name = Ext4Name::new(name.as_bytes())?;
    ordinary(access, disk, |pass, actor| {
        let parent = DirectoryNodeId::ROOT;
        let alias = crate::short_name::prepare(pass, parent, &name, None, actor.names())
            .map_err(core_from_driver)?;
        let directory = pass.directory(parent)?;
        let metadata = NewFileMetadata::new(
            Ext4Owner::new(Ext4Uid::from_u32(0), Ext4Gid::from_u32(0)),
            Ext4Permissions::new(0o644)?,
        );
        let node = NodeId::File(pass.create_file(directory, &name, metadata)?.id());
        set_creation_attributes(
            pass,
            node,
            wdk_sys::FILE_ATTRIBUTE_ARCHIVE,
            CreationAttributeOrigin::ExistingReset,
            AttributeSource::Overlay,
        )
        .map_err(core_from_driver)?;
        actor
            .security()
            .store(policy, pass, node, ext4_core::AttributeSpace::Available)
            .map_err(core_from_driver)?;
        crate::short_name::store(pass, parent, &name, node, alias).map_err(core_from_driver)
    })
}

#[test]
fn files_with_their_own_short_names_share_the_policy_block() -> DriverResult<()> {
    with_fixture(|actor, disk| {
        actor.with_access(|access| {
            let policy = descriptor(
                "O:BAG:BAD:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;0x1301bf;;;AU)(A;ID;0x1200a9;;;BU)",
            )?;
            for (index, name) in [
                "a.c",
                "main.rs",
                "README.md",
                "module_name.cpp",
                "A considerably longer component name with spaces.configuration",
            ]
            .into_iter()
            .enumerate()
            {
                let free = |access: &mut MountedVolumeAccess<'_>| {
                    DriverResult::Ok(
                        access
                            .acquire_epoch()?
                            .epoch()
                            .geometry()
                            .free_cluster_count()
                            .as_u64(),
                    )
                };
                let before = free(access)?;
                let alias = create_like_windows(access, disk, name, &policy)?;
                assert!(alias.is_some(), "{name}");
                assert_eq!(
                    before.checked_sub(free(access)?),
                    Some(u64::from(index == 0)),
                    "{name}"
                );
            }
            Ok(())
        })
    })
}

/// Applies one security request whose token decision is `requestor`.
fn modify(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    node: NodeId,
    parent: Option<DirectoryNodeId>,
    (information, sddl, requestor): (u32, &str, wdk_sys::NTSTATUS),
) -> DriverResult<()> {
    use crate::security_descriptor::{SecuritySelection, SetSecurityInput};
    let modification = descriptor_image(sddl)?;
    let input = SetSecurityInput {
        selection: SecuritySelection::from_raw(information)?,
        descriptor: modification,
        requestor,
    };
    let mut refused = None;
    let outcome = ordinary(access, disk, |pass, actor| {
        refused = None;
        actor
            .security()
            .modify(pass, node, parent, input)
            .map(drop)
            .map_err(|error| {
                // The core error domain cannot carry the native status.
                refused = Some(error);
                core_from_driver(error)
            })
    });
    refused.map_or(outcome, Err)
}

#[test]
fn a_partial_change_never_makes_a_provisional_policy_permanent() -> DriverResult<()> {
    const OWNER: u32 = wdk_sys::OWNER_SECURITY_INFORMATION;
    const DACL: u32 = wdk_sys::DACL_SECURITY_INFORMATION;
    with_fixture(|actor, disk| {
        actor.with_access(|access| {
            let security = VolumeSecurity::new(SecurityModel::Nt);
            let root = DirectoryNodeId::ROOT;
            let file = add(access, disk, root, "file", 0o644, false)?;
            let directory = add_directory(access, disk, root, "directory", 0o755)?;
            assert_eq!(
                modify(access, disk, file, None, (OWNER, "O:SY", 0)),
                Err(DriverError::NotSupported)
            );
            // The issuing token's refusal takes precedence over every composition.
            assert_eq!(
                modify(
                    access,
                    disk,
                    file,
                    Some(root),
                    (OWNER, "O:SY", wdk_sys::STATUS_INVALID_OWNER)
                ),
                Err(DriverError::SecurityCheckFailed(
                    wdk_sys::STATUS_INVALID_OWNER
                ))
            );
            assert_eq!(
                policy(access, disk, &security, file, Some(root))?,
                alloc::format!("O:BAG:BAD:AI{DATA_CHILD}")
            );
            // The containing directory, or a directory's own parent, supplies the other fields.
            modify(access, disk, file, Some(root), (OWNER, "O:SY", 0))?;
            assert_eq!(
                policy(access, disk, &security, file, None)?,
                alloc::format!("O:SYG:BAD:AI{DATA_CHILD}")
            );
            modify(
                access,
                disk,
                NodeId::Directory(directory),
                None,
                (OWNER, "O:SY", 0),
            )?;
            // A complete access list needs no directory, and a stored policy no list.
            let detached = add(access, disk, root, "detached", 0o644, false)?;
            modify(access, disk, detached, None, (DACL, "D:P(A;;FR;;;WD)", 0))?;
            modify(access, disk, detached, None, (OWNER, "O:SY", 0))?;
            assert_eq!(
                policy(access, disk, &security, detached, None)?,
                "O:SYG:BAD:P(A;;FR;;;WD)"
            );
            Ok(())
        })
    })
}

#[test]
fn an_integrity_label_joins_the_stored_policy() -> DriverResult<()> {
    const LABEL: u32 = 0x10;
    with_fixture(|actor, disk| {
        actor.with_access(|access| {
            let security = VolumeSecurity::new(SecurityModel::Nt);
            let root = DirectoryNodeId::ROOT;
            let file = add(access, disk, root, "file", 0o644, false)?;
            modify(
                access,
                disk,
                file,
                Some(root),
                (LABEL, "S:(ML;;NW;;;LW)", 0),
            )?;
            let resolved = read(access, disk, |pass, _actor| {
                let observed = pass.observe_node(file)?;
                security
                    .resolve(pass, &observed, Some(root))
                    .map_err(core_from_driver)
            })?;
            assert_eq!(
                print(&resolved, 7 | LABEL)?,
                alloc::format!("O:BAG:BAD:AI{DATA_CHILD}S:(ML;;NW;;;LW)")
            );
            Ok(())
        })
    })
}

#[test]
fn crossed_directories_have_the_policies_that_opening_them_consults() -> DriverResult<()> {
    for linux in [false, true] {
        with_fixture(|actor, disk| {
            actor.with_access(|access| {
                let root = DirectoryNodeId::ROOT;
                if linux {
                    let etc = add_directory(access, disk, root, "etc", 0o755)?;
                    add(access, disk, etc, "passwd", 0o644, false)?;
                }
                let first = add_directory(access, disk, root, "first", 0o755)?;
                let second = add_directory(access, disk, first, "second", 0o700)?;
                let third = add_directory(access, disk, second, "third", 0o755)?;
                let fourth = add_directory(access, disk, third, "fourth", 0o755)?;
                let chain = [fourth, third, second, first];
                let check = |access: &mut MountedVolumeAccess<'_>, disk: &mut Device| {
                    let security = VolumeSecurity::new(SecurityModel::Nt);
                    let resolved = read(access, disk, |pass, _actor| {
                        security
                            .resolve_ancestors(pass, &chain)
                            .map_err(core_from_driver)
                    })?;
                    assert_eq!(resolved.len(), chain.len());
                    for (directory, resolved) in chain.iter().rev().zip(resolved.iter()) {
                        assert_eq!(
                            sddl(resolved)?,
                            policy(access, disk, &security, NodeId::Directory(*directory), None)?
                        );
                    }
                    Ok::<_, DriverError>(())
                };
                check(access, disk)?;
                assign(
                    access,
                    disk,
                    NodeId::Directory(third),
                    &descriptor("O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;CI;FR;;;BU)")?,
                )?;
                check(access, disk)
            })
        })?;
    }
    Ok(())
}

#[test]
fn allocation_leaves_out_the_policy_block() -> DriverResult<()> {
    with_fixture(|actor, disk| {
        actor.with_access(|access| {
            let file = add(access, disk, DirectoryNodeId::ROOT, "file", 0o644, false)?;
            let policy =
                descriptor("O:BAG:BAD:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;0x1301bf;;;AU)")?;
            assign(access, disk, file, &policy)?;
            let metadata = read(access, disk, |pass, _actor| {
                crate::metadata::load_node_metadata(pass, file, AttributeSource::Overlay)
                    .map_err(core_from_driver)
            })?;
            assert_eq!(metadata.allocation_size().bytes(), 0);
            assert_ne!(metadata.attribute_allocation().bytes(), 0);
            Ok(())
        })
    })
}
