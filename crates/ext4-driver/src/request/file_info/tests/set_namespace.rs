#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

use super::*;
use crate::irp::ReceivedIrp;
use crate::request::file_info::test_support::*;
use alloc::{vec, vec::Vec};

#[test]
fn rename_replacement_preserves_directory_and_readonly_contracts() {
    assert_eq!(
        super::replacement_requires_attribute_access(
            FileMetadataKind::Directory,
            0,
            NamespaceTargetPolicy::Replace {
                open: OpenTargetPolicy::RequireClosed,
                readonly: DeleteReadonlyRequest::Ignore
            }
        ),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(
        super::replacement_requires_attribute_access(
            FileMetadataKind::File,
            wdk_sys::FILE_ATTRIBUTE_READONLY,
            NamespaceTargetPolicy::Replace {
                open: OpenTargetPolicy::RequireClosed,
                readonly: DeleteReadonlyRequest::Enforce
            }
        ),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(
        super::replacement_requires_attribute_access(
            FileMetadataKind::File,
            wdk_sys::FILE_ATTRIBUTE_READONLY,
            NamespaceTargetPolicy::Replace {
                open: OpenTargetPolicy::RequireClosed,
                readonly: DeleteReadonlyRequest::Ignore
            }
        ),
        Ok(true)
    );
    assert_eq!(
        super::replacement_requires_attribute_access(
            FileMetadataKind::File,
            0,
            NamespaceTargetPolicy::Replace {
                open: OpenTargetPolicy::RequireClosed,
                readonly: DeleteReadonlyRequest::Enforce
            }
        ),
        Ok(false)
    );
}

fn namespace_information_input(units: &[u16]) -> Option<alloc::vec::Vec<u8>> {
    let name_bytes = units.len().checked_mul(core::mem::size_of::<u16>())?;
    let payload = super::FILE_NAMESPACE_NAME_OFFSET.checked_add(name_bytes)?;
    let total = core::cmp::max(
        payload,
        core::mem::size_of::<wdk_sys::FILE_LINK_INFORMATION>(),
    );
    let mut input = vec![0_u8; total];
    if !put_le_u32(
        &mut input,
        super::FILE_NAMESPACE_NAME_LENGTH_OFFSET,
        u32::try_from(name_bytes).ok()?,
    ) {
        return None;
    }
    let name = input.get_mut(super::FILE_NAMESPACE_NAME_OFFSET..total)?;
    let (outputs, remainder) = name.as_chunks_mut::<2>();
    if !remainder.is_empty() {
        return None;
    }
    for (output, unit) in outputs.iter_mut().zip(units.iter().copied()) {
        crate::memory::copy_exact(output, &unit.to_le_bytes()).ok()?;
    }
    Some(input)
}

#[test]
fn extended_namespace_flags_preserve_open_targets_only_for_posix_replacement() {
    let decode =
        |flags: u32| NamespaceInformationFormat::Flags.target_collision(&flags.to_le_bytes());
    for (replace, posix, ignore) in [
        (
            wdk_sys::FILE_LINK_REPLACE_IF_EXISTS,
            wdk_sys::FILE_LINK_POSIX_SEMANTICS,
            wdk_sys::FILE_LINK_IGNORE_READONLY_ATTRIBUTE,
        ),
        (
            wdk_sys::FILE_RENAME_REPLACE_IF_EXISTS,
            wdk_sys::FILE_RENAME_POSIX_SEMANTICS,
            wdk_sys::FILE_RENAME_IGNORE_READONLY_ATTRIBUTE,
        ),
    ] {
        assert_eq!(decode(posix | ignore), Ok(NamespaceTargetPolicy::Reject));
        for (mode, open) in [
            (0, OpenTargetPolicy::RequireClosed),
            (posix, OpenTargetPolicy::PreserveStream),
        ] {
            for (flag, readonly) in [
                (0, DeleteReadonlyRequest::Enforce),
                (ignore, DeleteReadonlyRequest::Ignore),
            ] {
                assert_eq!(
                    decode(replace | mode | flag),
                    Ok(NamespaceTargetPolicy::Replace { open, readonly })
                );
            }
        }
    }
    assert_eq!(decode(0x8000_0000), Err(DriverError::NotSupported));
    assert_eq!(
        NamespaceInformationFormat::ReplaceIfExistsByte.target_collision(&[1, 255, 255, 255]),
        Ok(NamespaceTargetPolicy::Replace {
            open: OpenTargetPolicy::RequireClosed,
            readonly: DeleteReadonlyRequest::Enforce
        })
    );
}

/// Handles matter only through the replaced entry while another link keeps the inode, and any
/// handle matters once the final link goes.
#[test]
fn replacement_is_judged_by_the_replaced_entry_and_the_remaining_links() {
    use super::{ReplacedInodeLinks as Links, permit_replacement};
    let denied = Err(DriverError::AccessDenied);
    let conflict = Err(DriverError::ShareAccessConflict);
    for (links, handles, ordinary, posix) in [
        (Links::Remaining, LinkHandleUse::Unopened, Ok(()), Ok(())),
        (
            Links::Remaining,
            LinkHandleUse::DeletionShared,
            denied,
            Ok(()),
        ),
        (
            Links::Remaining,
            LinkHandleUse::DeletionRestricted,
            denied,
            conflict,
        ),
        (Links::Exhausted, LinkHandleUse::Unopened, denied, Ok(())),
        (
            Links::Exhausted,
            LinkHandleUse::DeletionShared,
            denied,
            Ok(()),
        ),
        (
            Links::Exhausted,
            LinkHandleUse::DeletionRestricted,
            denied,
            conflict,
        ),
    ] {
        for (policy, expected) in [
            (OpenTargetPolicy::RequireClosed, ordinary),
            (OpenTargetPolicy::PreserveStream, posix),
        ] {
            assert_eq!(
                permit_replacement(policy, links, handles),
                expected,
                "{policy:?} {links:?} {handles:?}"
            );
        }
    }
}

#[test]
fn hard_link_count_and_archive_boundaries_are_explicit() {
    let below_limit = Ext4LinkCount::new(1023);
    let at_limit = Ext4LinkCount::new(1024);
    assert!(below_limit.is_ok());
    assert!(at_limit.is_ok());
    if let (Ok(below_limit), Ok(at_limit)) = (below_limit, at_limit) {
        assert_eq!(
            super::HardLinkCountEffect::Increase.validate(below_limit),
            Ok(())
        );
        assert_eq!(
            super::HardLinkCountEffect::Increase.validate(at_limit),
            Err(DriverError::from(ext4_core::Error::TooManyLinks))
        );
        assert_eq!(
            super::HardLinkCountEffect::Preserve.validate(at_limit),
            Ok(())
        );
    }

    let overlay = super::archive_overlay(0);
    assert!(overlay.is_ok());
    if let Ok(Some(overlay)) = overlay {
        assert_eq!(
            overlay.attributes().bits(),
            crate::metadata::WindowsAttributes::ARCHIVE
        );
    }
    assert_eq!(
        super::archive_overlay(crate::metadata::WindowsAttributes::ARCHIVE),
        Ok(None)
    );
}

#[test]
fn hard_link_openability_checks_keep_the_installed_spelling_and_allocation() {
    let result = (|| -> DriverResult<()> {
        let parent = DirectoryNodeId::ROOT;
        for (stored, requested) in [
            ("Report.txt", "Report.txt"),
            ("Report.txt", "REPORT.TXT"),
            ("Caf\u{e9} notes.txt", "CAFNOT~1.TXT"),
        ] {
            let installed = Ext4Name::new(stored.as_bytes())?;
            let target = Ext4Name::new(requested.as_bytes())?;
            let address = installed.bytes().as_ptr();
            let mut checked = None;
            let existing = checked_destination_name(parent, installed, |location| {
                let OpenedLocation::DirectoryEntry {
                    parent: actual,
                    name,
                } = location
                else {
                    return Err(DriverError::InternalInvariantViolation);
                };
                assert_eq!(*actual, parent);
                assert_eq!(name.bytes(), stored.as_bytes());
                checked = Some(name.bytes().as_ptr());
                Ok(())
            })?;
            assert_eq!(checked, Some(address));
            assert_eq!(existing.bytes().as_ptr(), address);
            assert_eq!(existing == target, stored == requested);
        }
        let installed = Ext4Name::new(b"pending")?;
        assert_eq!(
            checked_destination_name(parent, installed, |_| Err(DriverError::DeletePending)),
            Err(DriverError::DeletePending)
        );
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

/// Both policies admit a file without handles, yet the cache can still hold its accepted data.
/// # Errors
/// Returns a refused replacement, or a write that no longer reaches the replaced stream.
#[test]
fn replacing_a_closed_file_keeps_its_cached_data_writable() -> DriverResult<()> {
    let root = DirectoryNodeId::ROOT;
    let (source, target) = (Ext4Name::new(b"source")?, Ext4Name::new(b"target")?);
    for policy in [
        OpenTargetPolicy::RequireClosed,
        OpenTargetPolicy::PreserveStream,
    ] {
        crate::state::require_writeback_after_replacement(
            &source,
            &target,
            |mutation, operations, replaced| {
                let destination = super::PreparedNamespaceDestination::Replace {
                    existing_name: target.try_to_owned_name()?,
                    replaced: super::ReplacedInode::Other(HardLinkNodeId::File(replaced), policy),
                };
                if destination.replacement_gate(mutation, operations, root)?
                    != super::HandleGate::Proceed
                {
                    return Err(DriverError::InternalInvariantViolation);
                }
                let (bound, displaced) = destination.bind(mutation, operations, root)?;
                let directory = mutation.directory(root)?;
                mutation.rename_child(directory, &source, directory, &target, bound)?;
                Ok(displaced)
            },
        )?;
    }
    Ok(())
}

#[test]
fn hard_link_destinations_preserve_parent_oplock_effects() {
    let vacant = super::PreparedNamespaceDestination::Vacant;
    assert_eq!(vacant.oplock_effect(), NamespaceParentOplockEffect::Change);
    assert_eq!(vacant.superseded(), None);
    assert_eq!(
        vacant.hard_link_count_effect(),
        super::HardLinkCountEffect::Increase
    );
    let name = Ext4Name::new(b"target");
    assert!(name.is_ok());
    if let Ok(name) = name {
        let replaced = super::PreparedNamespaceDestination::Replace {
            existing_name: name,
            replaced: super::ReplacedInode::Source,
        };
        assert_eq!(
            replaced.oplock_effect(),
            NamespaceParentOplockEffect::Removal
        );
        assert_eq!(replaced.superseded(), None);
        assert_eq!(
            replaced.hard_link_count_effect(),
            super::HardLinkCountEffect::Preserve
        );
    }
}

#[test]
fn namespace_target_distinguishes_opened_parent_from_volume_root() {
    let truncated = [0_u8; core::mem::size_of::<wdk_sys::FILE_LINK_INFORMATION>() - 1];
    assert_eq!(
        super::NamespaceTargetPath::decode(&truncated, DirectoryNodeId::ROOT, None),
        Err(DriverError::InfoLengthMismatch)
    );

    let relative = namespace_information_input(&[u16::from(b'a')]);
    assert!(relative.is_some());
    if let Some(relative) = relative {
        let decoded = super::NamespaceTargetPath::decode(&relative, DirectoryNodeId::ROOT, None);
        assert!(decoded.is_ok());
        if let Ok(decoded) = decoded {
            assert_eq!(decoded.parent(), DirectoryNodeId::ROOT);
            assert!(decoded.parents().is_empty());
        }
    }

    let absolute = namespace_information_input(&[
        super::UTF16_BACKSLASH,
        u16::from(b'd'),
        u16::from(b'i'),
        u16::from(b'r'),
        super::UTF16_BACKSLASH,
        u16::from(b'a'),
    ]);
    assert!(absolute.is_some());
    if let Some(absolute) = absolute {
        let decoded = super::NamespaceTargetPath::decode(&absolute, DirectoryNodeId::ROOT, None);
        assert!(decoded.is_ok());
        if let Ok(decoded) = decoded {
            assert_eq!(decoded.parent(), DirectoryNodeId::ROOT);
            assert_eq!(decoded.parents().len(), 1);
        }
    }

    let relative_path =
        namespace_information_input(&[u16::from(b'd'), super::UTF16_BACKSLASH, u16::from(b'a')]);
    assert!(relative_path.is_some());
    if let Some(relative_path) = relative_path {
        assert_eq!(
            super::NamespaceTargetPath::decode(&relative_path, DirectoryNodeId::ROOT, None),
            Err(DriverError::InvalidName)
        );
    }
}

#[test]
fn long_unicode_namespace_target_preserves_exact_leaf() {
    let mut leaf = "quarterly-".repeat(18);
    leaf.push_str("é😀.txt");
    let units: Vec<u16> = "\\projects\\"
        .encode_utf16()
        .chain(leaf.encode_utf16())
        .collect();
    let input = namespace_information_input(&units);
    assert!(input.is_some());
    let Some(input) = input else {
        return;
    };
    let expected: Vec<u16> = leaf.encode_utf16().collect();
    for (resolved, parents) in [(None, 1), (Some(DirectoryNodeId::ROOT), 0)] {
        let decoded = super::NamespaceTargetPath::decode(&input, DirectoryNodeId::ROOT, resolved);
        assert!(decoded.is_ok());
        let Ok(decoded) = decoded else {
            return;
        };
        assert_eq!(decoded.parent(), DirectoryNodeId::ROOT);
        assert_eq!(decoded.parents().len(), parents);
        assert_eq!(decoded.target_name().utf16(), expected.as_slice());
    }
}

#[test]
fn namespace_path_splits_only_whole_backslash_units() {
    let result = (|| -> DriverResult<()> {
        // The first two scalars contain a cross-unit 5c 00; the third starts with 5c.
        let parent = "\u{5c41}\u{3000}\u{305c}";
        let leaf = "\u{305c}\u{5c41}\u{3000}\u{1f4c4}";
        let root = DirectoryNodeId::ROOT;
        for (path, resolved, names) in [
            (alloc::format!("\\{parent}\\{leaf}"), None, &[parent][..]),
            (leaf.into(), None, &[][..]),
            (
                alloc::format!("\\??\\X:\\{parent}\\{leaf}"),
                Some(root),
                &[][..],
            ),
        ] {
            let units: Vec<u16> = path.encode_utf16().collect();
            let input = namespace_information_input(&units)
                .ok_or(DriverError::InternalInvariantViolation)?;
            let decoded = super::NamespaceTargetPath::decode(&input, root, resolved)?;
            assert_eq!(decoded.parent(), root);
            assert_eq!(decoded.parents().len(), names.len());
            for (component, expected) in decoded.parents().iter().zip(names) {
                assert_eq!(component.to_ext4()?.bytes(), expected.as_bytes());
            }
            assert_eq!(decoded.target_name().to_ext4()?.bytes(), leaf.as_bytes());
        }
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn unresolved_namespace_checks_framing_before_syntax_and_defers_conversion() {
    let result = (|| -> DriverResult<()> {
        let root = DirectoryNodeId::ROOT;
        for (path, expected) in [
            ("", DriverError::InvalidParameter),
            ("\\", DriverError::InvalidParameter),
            ("\\bad:\\\\leaf", DriverError::InvalidParameter),
            ("\\dir\\", DriverError::InvalidParameter),
            ("dir\\leaf", DriverError::InvalidName),
            ("leaf\\", DriverError::InvalidName),
            ("..", DriverError::InvalidName),
            ("\\bad:\\leaf", DriverError::InvalidName),
            ("\\dir\\bad:", DriverError::InvalidName),
        ] {
            let units: Vec<u16> = path.encode_utf16().collect();
            let input = namespace_information_input(&units)
                .ok_or(DriverError::InternalInvariantViolation)?;
            assert_eq!(
                super::NamespaceTargetPath::decode(&input, root, None),
                Err(expected)
            );
        }

        let mut odd = namespace_information_input(&[0x0061, 0x0062])
            .ok_or(DriverError::InternalInvariantViolation)?;
        assert!(put_le_u32(
            &mut odd,
            super::FILE_NAMESPACE_NAME_LENGTH_OFFSET,
            3
        ));
        assert_eq!(
            super::NamespaceTargetPath::decode(&odd, root, None),
            Err(DriverError::InvalidParameter)
        );

        let unpaired = namespace_information_input(&[0x005c, 0xd800, 0x005c, 0xdfff])
            .ok_or(DriverError::InternalInvariantViolation)?;
        let decoded = super::NamespaceTargetPath::decode(&unpaired, root, None)?;
        assert_eq!(
            decoded.parents().first().map(WindowsName::utf16),
            Some([0xd800].as_slice())
        );
        assert_eq!(decoded.target_name().utf16(), &[0xdfff]);
        assert_eq!(
            decoded.target_name().to_ext4(),
            Err(DriverError::InvalidName)
        );

        let long: Vec<u16> = alloc::format!("\\parent\\{}", "\u{754c}".repeat(86))
            .encode_utf16()
            .collect();
        let long =
            namespace_information_input(&long).ok_or(DriverError::InternalInvariantViolation)?;
        let decoded = super::NamespaceTargetPath::decode(&long, root, None)?;
        assert_eq!(
            decoded.target_name().to_ext4(),
            Err(DriverError::from(ext4_core::Error::InvalidName))
        );
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn namespace_parent_load_preserves_suspension_and_operational_errors() {
    use ext4_core::Error;

    for error in [
        Error::OperationSuspended,
        Error::OutOfMemory,
        Error::DeviceIo,
        Error::OperationCancelled,
    ] {
        assert_eq!(
            super::namespace_parent_load_error(error),
            DriverError::Core(error)
        );
    }
    for error in [Error::InvalidInode, Error::WrongInodeKind] {
        assert_eq!(
            super::namespace_parent_load_error(error),
            DriverError::ObjectPathNotFound
        );
    }
}

#[test]
fn root_directory_requires_the_io_manager_resolved_parent() {
    let mut input = [0_u8; super::FILE_NAMESPACE_ROOT_DIRECTORY_OFFSET + 8];
    let Some(root_directory) = input.get_mut(
        super::FILE_NAMESPACE_ROOT_DIRECTORY_OFFSET
            ..super::FILE_NAMESPACE_ROOT_DIRECTORY_OFFSET + core::mem::size_of::<wdk_sys::HANDLE>(),
    ) else {
        return;
    };
    let Some(first_byte) = root_directory.get_mut(0) else {
        return;
    };
    *first_byte = 1;

    assert_eq!(super::has_root_directory(&input), Ok(true));
}

#[test]
fn resolved_namespace_parent_uses_only_the_destination_leaf() {
    for name in ["\\??\\X:\\outside\\target", "relative\\target", "target"] {
        let units: Vec<u16> = name.encode_utf16().collect();
        let input = namespace_information_input(&units);
        assert!(input.is_some());
        if let Some(mut input) = input {
            let root = input.get_mut(super::FILE_NAMESPACE_ROOT_DIRECTORY_OFFSET);
            assert!(root.is_some());
            if let Some(root) = root {
                *root = 1;
            }
            assert_eq!(
                super::NamespaceTargetPath::decode(&input, DirectoryNodeId::ROOT, None),
                Err(DriverError::InvalidParameter)
            );
            let decoded = super::NamespaceTargetPath::decode(
                &input,
                DirectoryNodeId::ROOT,
                Some(DirectoryNodeId::ROOT),
            );
            assert!(decoded.is_ok());
            if let Ok(decoded) = decoded {
                assert_eq!(decoded.parent(), DirectoryNodeId::ROOT);
                assert!(decoded.parents().is_empty());
                let expected =
                    WindowsName::from_utf16(&"target".encode_utf16().collect::<Vec<_>>());
                assert!(expected.is_ok());
                if let Ok(expected) = expected {
                    assert_eq!(decoded.target_name(), &expected);
                }
            }
        }
    }
}

#[test]
fn resolved_namespace_leaf_uses_utf16_separators_and_defers_ext4_length() {
    // These characters put 0x5c in both high and low byte positions without a backslash.
    let leaf = "\u{5c41}\u{3000}\u{305c}\u{1f4c4}".repeat(20);
    let expected: Vec<u16> = leaf.encode_utf16().collect();
    let units: Vec<u16> = "\\??\\X:\\projects\\"
        .encode_utf16()
        .chain(expected.iter().copied())
        .collect();
    let input = namespace_information_input(&units);
    assert!(input.is_some());
    let Some(input) = input else {
        return;
    };
    let decoded = super::NamespaceTargetPath::decode(
        &input,
        DirectoryNodeId::ROOT,
        Some(DirectoryNodeId::ROOT),
    );
    assert!(decoded.is_ok());
    let Ok(decoded) = decoded else {
        return;
    };
    assert!(decoded.parents().is_empty());
    assert_eq!(decoded.target_name().utf16(), expected.as_slice());
    assert_eq!(
        decoded.target_name().to_ext4(),
        Err(DriverError::from(ext4_core::Error::InvalidName))
    );
}

#[test]
fn resolved_namespace_target_accepts_one_trailing_separator() {
    let decode = |path: &str| {
        let units: Vec<u16> = path.encode_utf16().collect();
        namespace_information_input(&units).map(|input| {
            super::NamespaceTargetPath::decode(
                &input,
                DirectoryNodeId::ROOT,
                Some(DirectoryNodeId::ROOT),
            )
        })
    };
    let plain = decode("\\??\\X:\\parent\\projects");
    assert!(matches!(plain, Some(Ok(_))));
    assert_eq!(decode("\\??\\X:\\parent\\projects\\"), plain);
    assert_eq!(
        decode("\\??\\X:\\parent\\\\"),
        Some(Err(DriverError::InvalidName))
    );
}

#[test]
#[expect(
    unsafe_code,
    reason = "the live stack fixtures satisfy ReceivedIrp's raw dispatch-pair contract"
)]
fn rename_replace_flag_decode_boundary_selects_replace_collision() {
    let mut input = [0_u8; core::mem::size_of::<wdk_sys::FILE_RENAME_INFORMATION>()];
    let Some(replace_flag) = input.get_mut(super::FILE_NAMESPACE_REPLACE_IF_EXISTS_OFFSET) else {
        return;
    };
    *replace_flag = 1;
    let name_length = input.get_mut(
        super::FILE_NAMESPACE_NAME_LENGTH_OFFSET
            ..super::FILE_NAMESPACE_NAME_LENGTH_OFFSET + core::mem::size_of::<u32>(),
    );
    assert!(
        name_length.is_some(),
        "test rename buffer contains the name length field"
    );
    let Some(name_length) = name_length else {
        return;
    };
    assert_eq!(
        crate::memory::copy_exact(name_length, &2_u32.to_le_bytes()),
        Ok(())
    );
    let name =
        input.get_mut(super::FILE_NAMESPACE_NAME_OFFSET..super::FILE_NAMESPACE_NAME_OFFSET + 2);
    assert!(
        name.is_some(),
        "test rename buffer contains the first UTF-16 code unit"
    );
    let Some(name) = name else {
        return;
    };
    assert_eq!(
        crate::memory::copy_exact(name, &u16::from(b'a').to_le_bytes()),
        Ok(())
    );

    let mut file_object = wdk_sys::FILE_OBJECT::default();
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        MajorFunction: u8::try_from(wdk_sys::IRP_MJ_SET_INFORMATION).unwrap_or(u8::MAX),
        FileObject: core::ptr::addr_of_mut!(file_object),
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    stack.Parameters.SetFile = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_10 {
        Length: u32::try_from(input.len()).unwrap_or(u32::MAX),
        FileInformationClass: wdk_sys::_FILE_INFORMATION_CLASS::FileRenameInformation,
        FileObject: core::ptr::null_mut(),
        __bindgen_anon_1:
            wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_10__bindgen_ty_1::default(),
        ..Default::default()
    };

    let mut irp = wdk_sys::IRP::default();
    irp.AssociatedIrp.SystemBuffer = input.as_mut_ptr().cast();
    irp.Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = core::ptr::addr_of_mut!(stack);

    let mut device = wdk_sys::DEVICE_OBJECT::default();
    let mut target = unsafe {
        // SAFETY: Both stack-local fixtures remain live through the active decode operation.
        ReceivedIrp::decode(
            core::ptr::addr_of_mut!(device),
            core::ptr::addr_of_mut!(irp),
        )
    };
    assert!(target.is_ok());
    if let Ok(target) = target.as_mut() {
        let parsed = target.with_active(|active| {
            let stack = active.current_stack()?.set_file()?;
            super::NamespaceTargetPath::decode(
                active.buffered_input(stack.length())?,
                ext4_core::DirectoryNodeId::ROOT,
                None,
            )
        });
        assert!(parsed.is_ok());
        if let Ok(parsed) = parsed {
            assert_eq!(
                NamespaceInformationFormat::ReplaceIfExistsByte.target_collision(&input),
                Ok(NamespaceTargetPolicy::Replace {
                    open: OpenTargetPolicy::RequireClosed,
                    readonly: DeleteReadonlyRequest::Enforce
                })
            );
            assert_eq!(parsed.parent(), ext4_core::DirectoryNodeId::ROOT);
        }
    }
}
