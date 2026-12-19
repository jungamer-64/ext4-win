#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

use super::*;

#[test]
fn extended_disposition_separates_posix_image_and_on_close_semantics() {
    assert_eq!(
        super::decode_extended_disposition(0),
        Ok(super::FileDispositionRequest::keep(
            super::FileDispositionTarget::Mutable
        ))
    );
    assert_eq!(
        super::decode_extended_disposition(wdk_sys::FILE_DISPOSITION_DELETE),
        Ok(super::FileDispositionRequest::delete(
            super::FileDispositionTarget::Mutable,
            super::DeleteReadonlyRequest::Enforce
        ))
    );
    assert_eq!(
        super::decode_extended_disposition(
            wdk_sys::FILE_DISPOSITION_DELETE | wdk_sys::FILE_DISPOSITION_FORCE_IMAGE_SECTION_CHECK
        ),
        Ok(super::FileDispositionRequest::delete(
            super::FileDispositionTarget::Mutable,
            super::DeleteReadonlyRequest::Enforce
        ))
    );
    assert_eq!(
        super::decode_extended_disposition(
            wdk_sys::FILE_DISPOSITION_DELETE | wdk_sys::FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE
        ),
        Ok(super::FileDispositionRequest::delete(
            super::FileDispositionTarget::Mutable,
            super::DeleteReadonlyRequest::Ignore
        ))
    );
    assert_eq!(
        super::decode_extended_disposition(wdk_sys::FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE),
        Ok(super::FileDispositionRequest::keep(
            super::FileDispositionTarget::Mutable
        ))
    );
    for inactive in [
        wdk_sys::FILE_DISPOSITION_POSIX_SEMANTICS,
        wdk_sys::FILE_DISPOSITION_FORCE_IMAGE_SECTION_CHECK,
    ] {
        assert_eq!(
            super::decode_extended_disposition(inactive),
            Ok(super::FileDispositionRequest::keep(
                super::FileDispositionTarget::Mutable
            ))
        );
    }
    assert_eq!(
        super::decode_extended_disposition(wdk_sys::FILE_DISPOSITION_ON_CLOSE),
        Ok(super::FileDispositionRequest::keep(
            super::FileDispositionTarget::CreateDeleteOnClose
        ))
    );
    assert_eq!(
        super::decode_extended_disposition(
            wdk_sys::FILE_DISPOSITION_DELETE | wdk_sys::FILE_DISPOSITION_ON_CLOSE
        ),
        Ok(super::FileDispositionRequest::delete(
            super::FileDispositionTarget::CreateDeleteOnClose,
            super::DeleteReadonlyRequest::Enforce
        ))
    );
    assert_eq!(
        super::decode_extended_disposition(
            wdk_sys::FILE_DISPOSITION_DELETE
                | wdk_sys::FILE_DISPOSITION_ON_CLOSE
                | wdk_sys::FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE
        ),
        Ok(super::FileDispositionRequest::delete(
            super::FileDispositionTarget::CreateDeleteOnClose,
            super::DeleteReadonlyRequest::Ignore
        ))
    );
    for (flag, force_image) in [
        (0, false),
        (wdk_sys::FILE_DISPOSITION_FORCE_IMAGE_SECTION_CHECK, true),
    ] {
        assert_eq!(
            decode_extended_disposition(
                wdk_sys::FILE_DISPOSITION_DELETE | wdk_sys::FILE_DISPOSITION_POSIX_SEMANTICS | flag
            ),
            Ok(FileDispositionRequest {
                action: FileDispositionAction::Posix {
                    readonly: DeleteReadonlyRequest::Enforce,
                    force_image
                },
                target: FileDispositionTarget::Mutable
            })
        );
    }
    assert_eq!(
        decode_extended_disposition(0x20),
        Err(DriverError::NotSupported)
    );
}

#[test]
fn on_close_disposition_requires_create_delete_on_close() {
    assert_eq!(
        super::FileDispositionTarget::Mutable.validate(CreateDeletion::Retain),
        Ok(())
    );
    assert_eq!(
        super::FileDispositionTarget::Mutable.validate(CreateDeletion::DeleteOnClose),
        Ok(())
    );
    assert_eq!(
        super::FileDispositionTarget::CreateDeleteOnClose.validate(CreateDeletion::Retain),
        Err(DriverError::NotSupported)
    );
    assert_eq!(
        super::FileDispositionTarget::CreateDeleteOnClose.validate(CreateDeletion::DeleteOnClose),
        Ok(())
    );
}

#[test]
#[expect(
    unsafe_code,
    reason = "two live host FILE_OBJECT records supply stable opaque identities; the comparison never reads their storage"
)]
fn disposition_origin_distinguishes_separate_opens_of_one_stream() {
    let mut first = wdk_sys::FILE_OBJECT::default();
    let mut second = wdk_sys::FILE_OBJECT::default();
    let first = unsafe {
        // SAFETY: The host record remains live through all identity comparisons.
        crate::state::KernelFileObject::from_raw(&raw mut first)
    };
    let second = unsafe {
        // SAFETY: The other host record remains live through all identity comparisons.
        crate::state::KernelFileObject::from_raw(&raw mut second)
    };
    assert!(first.is_some() && second.is_some());
    let (Some(first), Some(second)) = (first, second) else {
        return;
    };
    let initial = super::DispositionOpen {
        object: first,
        fcb: NonNull::dangling(),
        node: NodeId::Directory(DirectoryNodeId::ROOT),
    };
    // Duplicating a handle does not change its FILE_OBJECT; reopening the stream does.
    assert_eq!(initial.require_same(initial), Ok(()));
    assert_eq!(
        initial.require_same(super::DispositionOpen {
            object: second,
            ..initial
        }),
        Err(DriverError::InternalInvariantViolation)
    );
}

#[test]
fn disposition_named_target_does_not_follow_the_stream_to_another_link() {
    let check = || -> DriverResult<[bool; 3]> {
        let named = |name: &[u8]| {
            Ext4Name::new(name).map(|name| OpenedLocation::DirectoryEntry {
                parent: DirectoryNodeId::ROOT,
                name,
            })
        };
        let original = named(b"original")?;
        let alternate = named(b"alternate")?;
        let pending = PendingFileDeletion::try_from_disposition(&original)?;
        Ok([&original, &alternate, &OpenedLocation::Root]
            .map(|location| super::disposition_location_matches(pending.target_ref(), location)))
    };
    assert_eq!(check(), Ok([true, false, false]));
}

#[test]
fn readonly_deletion_override_requires_file_attributes_write_access() {
    let ordinary = wdk_sys::FILE_ATTRIBUTE_NORMAL;
    let readonly = wdk_sys::FILE_ATTRIBUTE_READONLY;

    assert_eq!(
        super::DeleteReadonlyPolicy::Enforce.validate_attributes(ordinary),
        Ok(())
    );
    assert_eq!(
        super::DeleteReadonlyPolicy::Ignore(FileAttributesWriteAccess::Denied)
            .validate_attributes(ordinary),
        Ok(())
    );
    assert_eq!(
        super::DeleteReadonlyPolicy::Enforce.validate_attributes(readonly),
        Err(DriverError::CannotDelete)
    );
    assert_eq!(
        super::DeleteReadonlyPolicy::Ignore(FileAttributesWriteAccess::Denied)
            .validate_attributes(readonly),
        Err(DriverError::CannotDelete)
    );
    assert_eq!(
        super::DeleteReadonlyPolicy::Ignore(FileAttributesWriteAccess::Granted)
            .validate_attributes(readonly),
        Ok(())
    );
}
