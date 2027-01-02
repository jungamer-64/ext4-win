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

use alloc::boxed::Box;
use core::cell::{Cell, UnsafeCell};
use core::mem::MaybeUninit;
use core::num::NonZeroU32;
use core::pin::Pin;
use core::ptr::NonNull;

use ext4_core::{ByteOffset, DeviceLength, DirectoryNodeId, FileOffset, NodeId};

use crate::irp::{
    ActiveFileObject, CreateDeletion, DataIoKind, DeleteAccess, FileAttributesWriteAccess,
    NamespaceReplacementAccess, ReceivedIrp, RegularFileWriteAccess,
};
use crate::kernel::fatal::KernelWideInconsistency;
use crate::kernel::status::DriverError;

use super::{
    CleanupStart, CloseReleasePlan, ClosedHandle, ControlDeviceLifecycle, ControlDevicePhase,
    DataTransferMode, DeviceExtensionKind, DirectoryPattern, DismountedAccess, DriverDeviceKind,
    FileControlBlock, FileControlBlockLedger, FileControlBlockOpenState, FileObjectCloseKind,
    HandleDeletion, HandleLifecycleState, KernelDevice, KernelFileObject, MountedVolumeState,
    NativeFileByteRange, NativeResidencyRecheck, NoIntermediateTransfer, OpenedDirectory,
    OpenedFileObject, OpenedHandle, OpenedLocation, OpenedNodeMode, OpenedObject,
    OpenedRegularFile, OpenedVolumeHandle, RawExtentPolicy, RawVolumeAccess, RawVolumeIoPermit,
    RawVolumeOperationKind, RawWriteOutcome, RetirementAdmission, StreamLifetimeState,
    TransferBufferAlignment, TransferSectorSize, UninitializedFileObject, VolumeCloseTarget,
    VolumeControlBlock, VolumeHandleCleanup, VolumeRetirement, select_close_release_plan,
    shutdown_registration_status,
};

#[test]
#[expect(
    unsafe_code,
    reason = "stack-owned file objects and VPBs remain live through each scalar observation"
)]
fn namespace_file_objects_require_the_same_mounted_vpb() -> Result<(), DriverError> {
    let mut first_vpb = wdk_sys::VPB::default();
    let mut second_vpb = wdk_sys::VPB::default();
    let first = core::ptr::from_mut(&mut first_vpb);
    let second = core::ptr::from_mut(&mut second_vpb);
    for (source_vpb, target_vpb, expected) in [
        (core::ptr::null_mut(), core::ptr::null_mut(), false),
        (first, second, false),
        (first, first, true),
    ] {
        let mut source = wdk_sys::FILE_OBJECT {
            Vpb: source_vpb,
            ..wdk_sys::FILE_OBJECT::default()
        };
        let mut target = wdk_sys::FILE_OBJECT {
            Vpb: target_vpb,
            ..wdk_sys::FILE_OBJECT::default()
        };
        let source_identity = unsafe {
            // SAFETY: The stack allocation outlives every use of this opaque file identity.
            KernelFileObject::from_raw(core::ptr::from_mut(&mut source))
        }
        .ok_or(DriverError::InvalidParameter)?;
        let target_identity = unsafe {
            // SAFETY: The target allocation is equally retained and initialized.
            KernelFileObject::from_raw(core::ptr::from_mut(&mut target))
        }
        .ok_or(DriverError::InvalidParameter)?;
        assert_eq!(source_identity.shares_volume(target_identity), expected);
    }
    Ok(())
}

#[test]
#[expect(
    unsafe_code,
    reason = "the fixture owns final-address device and extension storage"
)]
fn retired_device_header_rejects_actor_access_and_retains_its_tag() -> Result<(), DriverError> {
    let mut raw_device = wdk_sys::DEVICE_OBJECT::default();
    let device = unsafe {
        // SAFETY: This stack-local device remains live through initialization and retirement.
        KernelDevice::from_raw(core::ptr::addr_of_mut!(raw_device))
    }
    .ok_or(DriverError::InternalInvariantViolation)?;
    let storage = UnsafeCell::new(MaybeUninit::<super::DeviceExtensionHeader>::uninit());
    unsafe {
        // SAFETY: The unpublished header remains at this address through retirement.
        super::DeviceExtensionHeader::initialize_at(
            storage.get().cast(),
            DeviceExtensionKind::CONTROL,
            device,
            super::ReactorTarget::ControlDevice(crate::administration::ControlCatalog::empty()),
            crate::kernel::operational_trace::OperationalTrace::host_test(),
        )?;
    }
    let header = unsafe {
        // SAFETY: Successful initialization established a complete header at this address.
        &*storage.get().cast::<super::DeviceExtensionHeader>()
    };
    assert_eq!(header.with_reactor(41, |value, _| value + 1), Ok(42));
    let mut raw_file = wdk_sys::FILE_OBJECT::default();
    let mut raw_irp = wdk_sys::IRP::default();
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        FileObject: core::ptr::addr_of_mut!(raw_file),
        MajorFunction: u8::try_from(crate::irp::DispatchMajor::Create.table_index())
            .map_err(|_| DriverError::InternalInvariantViolation)?,
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    raw_irp
        .Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = core::ptr::addr_of_mut!(stack);
    let received = unsafe {
        // SAFETY: These native fixture records stay live and fixed until retirement drains the IRP.
        crate::irp::ReceivedIrp::decode(device.as_ptr(), core::ptr::addr_of_mut!(raw_irp))
    }?;
    // Queue links must remain usable across later shared header borrows and terminal drain.
    let status = header
        .with_reactor(received, |received, reactor| {
            reactor.receive(received, crate::irp::DispatchMajor::Create)
        })
        .unwrap_or_else(|received| received.complete_result(Err(DriverError::DeviceRemoved)));
    assert_eq!(status, wdk_sys::STATUS_PENDING);
    let target = unsafe {
        // SAFETY: This fixture owns the sole retirement call and no actor borrow is live.
        header.retire()
    };
    assert!(matches!(target, super::ReactorTarget::ControlDevice(_)));
    assert_eq!(
        DriverDeviceKind::decode(header.kind),
        Ok(DriverDeviceKind::Control)
    );
    let entered = Cell::new(false);
    assert_eq!(
        header.with_reactor(41, |value, _| {
            entered.set(true);
            value + 1
        }),
        Err(41)
    );
    assert!(!entered.get());
    Ok(())
}

#[test]
fn control_retirement_has_one_recoverable_transition() {
    let registration = ControlDeviceLifecycle::unpublished();
    assert_eq!(
        registration.begin_retirement(),
        Err(DriverError::InternalInvariantViolation)
    );
    registration.mark_registered();
    assert_eq!(
        registration.begin_retirement(),
        Ok(RetirementAdmission::Acquired)
    );
    assert_eq!(
        registration.begin_retirement(),
        Err(DriverError::DeviceBusy)
    );
    registration.defer_retirement();
    assert_eq!(registration.state(), ControlDevicePhase::StoppingDiscovery);
    assert_eq!(
        registration.begin_retirement(),
        Ok(RetirementAdmission::Acquired)
    );
    registration.finish_retirement();
    assert_eq!(registration.state(), ControlDevicePhase::Retired);
    assert_eq!(
        registration.begin_retirement(),
        Ok(RetirementAdmission::AlreadyRetired)
    );
}

/// Returns the common no-delete fixture policy for opened-handle tests.
const fn retained_handle_deletion() -> HandleDeletion {
    HandleDeletion::Retain {
        delete_access: DeleteAccess::Denied,
        file_attributes_write_access: FileAttributesWriteAccess::Denied,
    }
}

/// Builds a directory handle at the root. If the fixture cannot acquire that location,
/// returns `None` before allocating the search cursor.
/// # Panics
///
/// Panics when the fixed fixture cannot allocate its directory cursor.
fn directory_handle(
    node_mode: OpenedNodeMode,
    data_transfer_mode: DataTransferMode,
) -> Option<OpenedHandle> {
    let state = super::OpenedHandleState::new(
        node_mode,
        super::OpenedLocations::new()
            .acquire(&OpenedLocation::Root)
            .ok()?,
        retained_handle_deletion(),
        NamespaceReplacementAccess::CheckDescriptor,
        data_transfer_mode,
        super::NormalizedNameAccess::Granted,
        super::open_object::MetadataGrants::from_mask(0),
    );
    let search = crate::memory::boxed_try_with(|| Ok(super::DirectorySearch::new()));
    assert!(search.is_ok());
    search.ok().map(|search| OpenedHandle {
        state,
        kind: super::OpenedHandleKind::Directory {
            search,
            write_data: false,
        },
    })
}

#[test]
fn reparse_mutation_accepts_either_retained_write_right() {
    for (data, attributes, expected) in [
        (
            RegularFileWriteAccess::Positional,
            FileAttributesWriteAccess::Granted,
            Ok(()),
        ),
        (
            RegularFileWriteAccess::Denied,
            FileAttributesWriteAccess::Granted,
            Ok(()),
        ),
        (
            RegularFileWriteAccess::AppendOnly,
            FileAttributesWriteAccess::Denied,
            Err(DriverError::AccessDenied),
        ),
        (
            RegularFileWriteAccess::Positional,
            FileAttributesWriteAccess::Denied,
            Ok(()),
        ),
    ] {
        let Some(mut handle) = directory_handle(OpenedNodeMode::Direct, DataTransferMode::Cached)
        else {
            return;
        };
        let location = super::OpenedLocations::new().acquire(&OpenedLocation::Root);
        assert!(location.is_ok());
        let Ok(location) = location else { return };
        handle.state = super::OpenedHandleState::new(
            OpenedNodeMode::Direct,
            location,
            HandleDeletion::Retain {
                delete_access: DeleteAccess::Denied,
                file_attributes_write_access: attributes,
            },
            NamespaceReplacementAccess::CheckDescriptor,
            DataTransferMode::Cached,
            super::NormalizedNameAccess::Granted,
            super::open_object::MetadataGrants::from_mask(0),
        );
        if let super::OpenedHandleKind::Directory { write_data, .. } = &mut handle.kind {
            *write_data = data == RegularFileWriteAccess::Positional;
        }
        assert_eq!(handle.require_reparse_write_access(), expected);
        handle.kind = super::OpenedHandleKind::File {
            write_access: data,
            valid_data_length: crate::irp::ValidDataLengthAccess::Denied,
        };
        assert_eq!(handle.require_reparse_write_access(), expected);
    }
}

#[test]
fn security_components_require_their_own_grant() -> Result<(), DriverError> {
    use super::open_object::MetadataGrants;
    use ext4_security::SecurityEdit;
    let mode = SecurityEdit::decode(&[0; 17])?;
    let owner = SecurityEdit::decode(&[1, 4, 1, 0, 0, 0])?;
    let keep = SecurityEdit::decode(&[4])?;
    assert_eq!(
        MetadataGrants::from_mask(wdk_sys::WRITE_OWNER).require(&keep),
        Ok(())
    );
    assert_eq!(
        MetadataGrants::from_mask(wdk_sys::WRITE_DAC).require(&keep),
        Err(DriverError::AccessDenied)
    );
    for (access, expected) in [
        (0, Err(DriverError::AccessDenied)),
        (wdk_sys::FILE_READ_DATA, Err(DriverError::AccessDenied)),
        (wdk_sys::READ_CONTROL, Err(DriverError::AccessDenied)),
        (wdk_sys::FILE_READ_ATTRIBUTES, Ok(())),
    ] {
        assert_eq!(
            MetadataGrants::from_mask(access)
                .require_attribute(super::AttributeAccess::ReadLinkTarget),
            expected
        );
    }
    for (access, allowed, denied) in [
        (wdk_sys::WRITE_OWNER, &owner, &mode),
        (wdk_sys::WRITE_DAC, &mode, &owner),
    ] {
        let grant = MetadataGrants::from_mask(access);
        assert_eq!(grant.require(allowed), Ok(()));
        assert_eq!(grant.require(denied), Err(DriverError::AccessDenied));
        assert_eq!(
            MetadataGrants::from_mask(wdk_sys::FILE_WRITE_ATTRIBUTES).require(allowed),
            Err(DriverError::AccessDenied)
        );
    }
    // A data-volume `MODIFY` grant can query the access list and cannot replace it.
    const MODIFY: u32 = 0x0013_01BF;
    assert_eq!(
        MetadataGrants::from_mask(MODIFY).require_mask(wdk_sys::READ_CONTROL),
        Ok(())
    );
    assert_eq!(
        MetadataGrants::from_mask(MODIFY).require_mask(wdk_sys::WRITE_DAC),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(
        MetadataGrants::from_mask(wdk_sys::ACCESS_SYSTEM_SECURITY)
            .require_mask(wdk_sys::ACCESS_SYSTEM_SECURITY),
        Ok(())
    );
    assert_eq!(
        MetadataGrants::from_mask(wdk_sys::READ_CONTROL)
            .require_mask(wdk_sys::ACCESS_SYSTEM_SECURITY),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(
        MetadataGrants::from_mask(wdk_sys::WRITE_DAC).require_mask(0),
        Err(DriverError::AccessDenied)
    );
    Ok(())
}

#[test]
fn data_stream_write_accepts_either_data_right_on_a_direct_file() {
    for (node_mode, write_access, expected) in [
        (
            OpenedNodeMode::Direct,
            RegularFileWriteAccess::Positional,
            Ok(()),
        ),
        (
            OpenedNodeMode::Direct,
            RegularFileWriteAccess::AppendOnly,
            Ok(()),
        ),
        (
            OpenedNodeMode::Direct,
            RegularFileWriteAccess::Denied,
            Err(DriverError::AccessDenied),
        ),
        (
            OpenedNodeMode::ReparsePoint,
            RegularFileWriteAccess::Positional,
            Err(DriverError::AccessDenied),
        ),
    ] {
        let location = super::OpenedLocations::new().acquire(&OpenedLocation::Root);
        assert!(location.is_ok());
        let Ok(location) = location else { return };
        let handle = OpenedHandle {
            state: super::OpenedHandleState::new(
                node_mode,
                location,
                retained_handle_deletion(),
                NamespaceReplacementAccess::CheckDescriptor,
                DataTransferMode::Cached,
                super::NormalizedNameAccess::Granted,
                super::open_object::MetadataGrants::from_mask(0),
            ),
            kind: super::OpenedHandleKind::File {
                write_access,
                valid_data_length: crate::irp::ValidDataLengthAccess::Denied,
            },
        };
        assert_eq!(handle.require_data_stream_write_access(), expected);
    }
    let Some(mut directory) = directory_handle(OpenedNodeMode::Direct, DataTransferMode::Cached)
    else {
        return;
    };
    if let super::OpenedHandleKind::Directory { write_data, .. } = &mut directory.kind {
        *write_data = true;
    }
    assert_eq!(
        directory.require_data_stream_write_access(),
        Err(DriverError::AccessDenied)
    );
}

#[expect(
    unsafe_code,
    reason = "the fixture callers supply live native header storage whenever both contexts are nonnull"
)]
fn file_object_with_contexts(
    fs_context: *mut core::ffi::c_void,
    fs_context2: *mut core::ffi::c_void,
) -> wdk_sys::FILE_OBJECT {
    let mut file_object = wdk_sys::FILE_OBJECT {
        FsContext: fs_context,
        FsContext2: fs_context2,
        ..wdk_sys::FILE_OBJECT::default()
    };
    if let (Some(header), false) = (NonNull::new(fs_context), fs_context2.is_null()) {
        file_object.SectionObjectPointer = unsafe {
            // SAFETY: Nonempty fixture pairs below retain a StreamContext owner until return.
            crate::kernel::stream::StreamContext::decode_section_objects(header)
        }
        .map_or(core::ptr::null_mut(), NonNull::as_ptr);
    }
    file_object
}

#[test]
fn volume_open_flag_rejects_node_stream_context() {
    let volume = NonNull::<VolumeControlBlock>::dangling();
    let fixture = test_file_control_block(volume, NodeId::Directory(DirectoryNodeId::ROOT));
    let fcb = &fixture.0;
    let mut handle = OpenedVolumeHandle::new(RawVolumeAccess::MetadataOnly);
    let mut file = file_object_with_contexts(
        fcb.stream_header().as_ptr(),
        core::ptr::addr_of_mut!(handle).cast(),
    );
    file.Flags |= wdk_sys::FO_VOLUME_OPEN | wdk_sys::FO_SYNCHRONOUS_IO;

    let result = with_active_file_object(&mut file, |file_object| {
        assert!(matches!(
            OpenedObject::decode(file_object),
            Err(DriverError::ObjectTypeMismatch)
        ));
        assert!(matches!(
            OpenedFileObject::decode(file_object),
            Err(DriverError::InternalInvariantViolation)
        ));
        Ok(())
    });
    assert_eq!(result, Ok(()));
}

#[test]
#[expect(
    unsafe_code,
    reason = "the test wraps stack-local FILE_OBJECT fixtures as the raw kernel handles that volume locking consumes"
)]
fn mounted_volume_lock_policy_is_owned_by_one_file_object() {
    let mut owner_file = wdk_sys::FILE_OBJECT::default();
    let mut competing_file = wdk_sys::FILE_OBJECT::default();
    let Some(owner) = (unsafe {
        // SAFETY: The stack-local owner FILE_OBJECT remains live throughout this test.
        KernelFileObject::from_raw(core::ptr::addr_of_mut!(owner_file))
    }) else {
        return;
    };
    let Some(competing) = (unsafe {
        // SAFETY: The stack-local competing FILE_OBJECT remains live throughout this test.
        KernelFileObject::from_raw(core::ptr::addr_of_mut!(competing_file))
    }) else {
        return;
    };

    let mounted = MountedVolumeState::Mounted;
    assert_eq!(
        mounted.authorize_key_removal(owner),
        Err(DriverError::NotLocked)
    );
    assert_eq!(mounted.authorize_create(), Ok(()));
    assert_eq!(mounted.authorize_handle(competing), Ok(()));
    let locking = mounted.begin_lock(owner);
    assert_eq!(locking, Ok(MountedVolumeState::Locking { owner }));
    let Ok(locking) = locking else {
        return;
    };
    assert_eq!(locking.authorize_create(), Err(DriverError::AccessDenied));
    assert_eq!(
        locking.authorize_key_removal(owner),
        Err(DriverError::NotLocked)
    );
    assert_eq!(
        locking.authorize_handle(owner),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(
        locking.authorize_raw(owner, RawVolumeOperationKind::Read),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(locking.abort_lock(owner), Some(MountedVolumeState::Mounted));
    assert_eq!(locking.abort_lock(competing), None);
    assert_eq!(locking.finish_lock(competing), None);
    let locked = locking.finish_lock(owner);
    assert_eq!(locked, Some(MountedVolumeState::Locked { owner }));
    let Some(locked) = locked else {
        return;
    };
    assert_eq!(locked.authorize_create(), Err(DriverError::AccessDenied));
    assert_eq!(locked.authorize_handle(owner), Ok(()));
    assert_eq!(locked.authorize_key_removal(owner), Ok(()));
    assert_eq!(
        locked.authorize_key_removal(competing),
        Err(DriverError::NotLocked)
    );
    assert_eq!(
        locked.authorize_handle(competing),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(locked.unlock(competing), Err(DriverError::NotLocked));
    assert_eq!(
        mounted.authorize_raw(owner, RawVolumeOperationKind::Read),
        Ok(())
    );
    assert_eq!(
        mounted.authorize_raw(owner, RawVolumeOperationKind::Write),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(
        locked.authorize_raw(owner, RawVolumeOperationKind::Read),
        Ok(())
    );
    assert_eq!(
        locked.authorize_raw(owner, RawVolumeOperationKind::Write),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(
        locked.authorize_raw(competing, RawVolumeOperationKind::Read),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(locked.unlock(owner), Ok(MountedVolumeState::Mounted));
}

#[test]
#[expect(
    unsafe_code,
    reason = "the test wraps stack-local FILE_OBJECT fixtures as the raw kernel handles that dismount and cleanup consume"
)]
fn mounted_volume_dismount_is_terminal_and_cleanup_can_release_lock() -> Result<(), DriverError> {
    let mut owner_file = wdk_sys::FILE_OBJECT::default();
    let mut competing_file = wdk_sys::FILE_OBJECT::default();
    let owner = (unsafe {
        // SAFETY: The stack-local owner FILE_OBJECT remains live throughout this test.
        KernelFileObject::from_raw(core::ptr::addr_of_mut!(owner_file))
    })
    .ok_or(DriverError::InvalidParameter)?;
    let competing = (unsafe {
        // SAFETY: The stack-local competing FILE_OBJECT remains live throughout this test.
        KernelFileObject::from_raw(core::ptr::addr_of_mut!(competing_file))
    })
    .ok_or(DriverError::InvalidParameter)?;

    let preparation =
        MountedVolumeState::Locked { owner }.prepare_close(VolumeCloseTarget::Dismount(owner));
    assert_eq!(
        preparation,
        Ok(MountedVolumeState::PreparingClose {
            target: VolumeCloseTarget::Dismount(owner),
            lock_owner: Some(owner)
        })
    );
    let preparation = preparation?;
    assert_eq!(
        preparation.abort_close(VolumeCloseTarget::Dismount(owner)),
        Some(MountedVolumeState::Locked { owner })
    );
    let closing = preparation
        .seal_close(VolumeCloseTarget::Dismount(owner))
        .ok_or(DriverError::InternalInvariantViolation)?;
    assert_eq!(closing.ensure_mounted(), Ok(()));
    assert_eq!(
        closing.authorize_handle(owner),
        Err(DriverError::AccessDenied)
    );
    let dismounted = closing
        .finish_close(VolumeCloseTarget::Dismount(owner))
        .ok_or(DriverError::InternalInvariantViolation)?;
    assert_eq!(
        closing.authorize_raw(owner, RawVolumeOperationKind::Write),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(
        dismounted.authorize_raw(owner, RawVolumeOperationKind::Write),
        Ok(())
    );
    assert_eq!(dismounted.authorize_raw_extent_change(owner), Ok(()));
    assert_eq!(
        dismounted.authorize_raw(competing, RawVolumeOperationKind::Write),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(
        dismounted.authorize_handle(owner),
        Err(DriverError::VolumeDismounted)
    );
    assert_eq!(
        dismounted.prepare_close(VolumeCloseTarget::Dismount(owner)),
        Err(DriverError::VolumeDismounted)
    );
    let raw_closing = (MountedVolumeState::Locked { owner })
        .prepare_close(VolumeCloseTarget::RawWrite(owner))?
        .seal_close(VolumeCloseTarget::RawWrite(owner))
        .ok_or(DriverError::InternalInvariantViolation)?;
    let raw_locked = raw_closing
        .finish_close(VolumeCloseTarget::RawWrite(owner))
        .ok_or(DriverError::InternalInvariantViolation)?;
    assert_eq!(
        raw_locked.authorize_raw(owner, RawVolumeOperationKind::Write),
        Ok(())
    );
    assert_eq!(
        raw_locked.authorize_handle(owner),
        Err(DriverError::VolumeDismounted)
    );
    assert_eq!(raw_locked.dismount_raw(owner), Some(dismounted));
    assert_eq!(
        raw_locked.unlock(owner),
        Ok(MountedVolumeState::Dismounted {
            access: DismountedAccess::Released
        })
    );
    let unlocked_close = MountedVolumeState::Mounted
        .prepare_close(VolumeCloseTarget::Dismount(owner))?
        .seal_close(VolumeCloseTarget::Dismount(owner))
        .ok_or(DriverError::InternalInvariantViolation)?;
    let unlocked = unlocked_close
        .finish_close(VolumeCloseTarget::Dismount(owner))
        .ok_or(DriverError::InternalInvariantViolation)?;
    for kind in [RawVolumeOperationKind::Read, RawVolumeOperationKind::Write] {
        assert_eq!(unlocked.authorize_raw(owner, kind), Ok(()));
        assert_eq!(
            unlocked.authorize_raw(competing, kind),
            Err(DriverError::AccessDenied)
        );
    }
    assert_eq!(unlocked.unlock(owner), Err(DriverError::NotLocked));
    assert_eq!(
        unlocked.cleanup(competing),
        (unlocked, VolumeHandleCleanup::Released)
    );
    let (released, cleanup) = unlocked.cleanup(owner);
    assert_eq!(cleanup, VolumeHandleCleanup::ExclusionReleased);
    assert_eq!(
        released.authorize_raw(owner, RawVolumeOperationKind::Write),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(dismounted.unlock(competing), Err(DriverError::NotLocked));
    assert_eq!(
        dismounted.cleanup(competing),
        (dismounted, VolumeHandleCleanup::Released)
    );
    assert_eq!(
        dismounted.cleanup(owner),
        (
            MountedVolumeState::Dismounted {
                access: DismountedAccess::Released
            },
            VolumeHandleCleanup::ExclusionReleased
        )
    );
    Ok(())
}

#[test]
fn failed_volume_close_remains_terminal_and_retires_after_last_reference() {
    let target = VolumeCloseTarget::Shutdown;
    let closing = MountedVolumeState::Closing {
        target,
        lock_owner: None,
    };
    let failed = closing.fail_close(target, DriverError::InsufficientResources);
    let expected = MountedVolumeState::CloseFailed {
        lock_owner: None,
        error: DriverError::InsufficientResources,
    };
    assert_eq!(failed, Some(expected));
    assert_eq!(
        expected.ensure_mounted(),
        Err(DriverError::VolumeDismounted)
    );
    assert_eq!(
        expected.authorize_create(),
        Err(DriverError::VolumeDismounted)
    );
    assert_eq!(expected.finish_close(target), None);
    assert_eq!(
        expected.retire_if_unreferenced(false, 0),
        (expected, VolumeRetirement::Retained)
    );
    assert_eq!(
        expected.retire_if_unreferenced(true, 1),
        (expected, VolumeRetirement::Retained)
    );
    assert_eq!(
        expected.retire_if_unreferenced(true, 0),
        (MountedVolumeState::Retiring, VolumeRetirement::Start)
    );
}

#[test]
fn dismounted_volume_retires_only_after_all_file_objects_close() {
    let dismounted = MountedVolumeState::Dismounted {
        access: DismountedAccess::Released,
    };
    assert_eq!(
        dismounted.retire_if_unreferenced(false, 0),
        (dismounted, VolumeRetirement::Retained)
    );
    assert_eq!(
        dismounted.retire_if_unreferenced(true, 1),
        (dismounted, VolumeRetirement::Retained)
    );
    assert_eq!(
        dismounted.retire_if_unreferenced(true, 0),
        (MountedVolumeState::Retiring, VolumeRetirement::Start)
    );
    assert_eq!(
        MountedVolumeState::Mounted.retire_if_unreferenced(true, 0),
        (MountedVolumeState::Mounted, VolumeRetirement::Retained)
    );
}

#[test]
#[expect(
    unsafe_code,
    reason = "the local FILE_OBJECT remains live through the lifecycle assertions"
)]
fn removed_volume_retains_cleanup_and_reference_retirement() -> Result<(), DriverError> {
    let mut file = wdk_sys::FILE_OBJECT::default();
    let owner = unsafe {
        // SAFETY: This stack-local FILE_OBJECT outlives every identity use in this test.
        KernelFileObject::from_raw(core::ptr::from_mut(&mut file))
    }
    .ok_or(DriverError::InvalidParameter)?;
    let removed = MountedVolumeState::StorageRevoked(
        crate::kernel::stream::storage::StorageRevocation::Removed,
    );
    assert_eq!(
        removed.cleanup(owner),
        (removed, VolumeHandleCleanup::Released)
    );
    assert_eq!(
        removed.authorize_handle(owner),
        Err(DriverError::DeviceRemoved)
    );
    assert_eq!(removed.authorize_create(), Err(DriverError::DeviceRemoved));
    assert_eq!(
        removed.retire_if_unreferenced(false, 0),
        (removed, VolumeRetirement::Retained)
    );
    assert_eq!(
        removed.retire_if_unreferenced(true, 1),
        (removed, VolumeRetirement::Retained)
    );
    assert_eq!(
        removed.retire_if_unreferenced(true, 0),
        (MountedVolumeState::Retiring, VolumeRetirement::Start)
    );
    assert_eq!(
        MountedVolumeState::Retiring.retire_if_unreferenced(true, 0),
        (MountedVolumeState::Retiring, VolumeRetirement::Retained)
    );
    Ok(())
}

#[test]
fn raw_handle_bounds_do_not_grant_access_or_restore_consumed_write_authority() {
    let mut handle = OpenedVolumeHandle::new(RawVolumeAccess::Read);
    assert_eq!(
        handle.raw_authority(),
        (RawVolumeAccess::Read, RawExtentPolicy::FilesystemExtent)
    );
    handle.allow_partition_extent();
    assert_eq!(
        handle.raw_authority(),
        (RawVolumeAccess::Read, RawExtentPolicy::PartitionExtent)
    );
    assert_eq!(
        handle.raw_access.require(RawVolumeOperationKind::Read),
        Ok(())
    );
    assert_eq!(
        handle.raw_access.require(RawVolumeOperationKind::Write),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(
        RawVolumeAccess::MetadataOnly.require(RawVolumeOperationKind::Read),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(
        RawVolumeAccess::Write.require(RawVolumeOperationKind::Write),
        Ok(())
    );
    assert_eq!(
        RawVolumeAccess::ReadWrite.require(RawVolumeOperationKind::Read),
        Ok(())
    );
    assert_eq!(
        RawVolumeAccess::ReadWrite.require(RawVolumeOperationKind::Write),
        Ok(())
    );
    handle.mark_raw_write_uncertain(512);
    handle.allow_partition_extent();
    handle.mark_raw_write_uncertain(0);
    assert_eq!(
        handle.raw_write_outcome(),
        RawWriteOutcome::Uncertain { completed: 512 }
    );
    assert_eq!(
        DriverError::RawOutcomeUncertain.ntstatus(),
        wdk_sys::STATUS_DEVICE_DATA_ERROR
    );
}

#[test]
fn raw_transfer_checks_sector_geometry_selected_extent_and_checked_offsets() {
    let filesystem = RawVolumeIoPermit {
        bound: DeviceLength::from_bytes(4096),
        sector_size: 512,
    };
    let partition = RawVolumeIoPermit {
        bound: DeviceLength::from_bytes(8192),
        sector_size: 512,
    };
    assert_eq!(
        filesystem.validate_transfer(FileOffset::from_bytes(4096), 0, 0),
        Ok(ByteOffset::new(4096))
    );
    assert_eq!(
        filesystem.validate_transfer(FileOffset::from_bytes(4608), 0, 0),
        Err(DriverError::InvalidParameter)
    );
    assert_eq!(
        filesystem.validate_transfer(FileOffset::from_bytes(3584), 512, 4096),
        Ok(ByteOffset::new(3584))
    );
    assert_eq!(
        filesystem.validate_transfer(FileOffset::from_bytes(4096), 512, 4096),
        Err(DriverError::InvalidParameter)
    );
    assert_eq!(
        partition.validate_transfer(FileOffset::from_bytes(4096), 512, 4096),
        Ok(ByteOffset::new(4096))
    );
    assert_eq!(
        partition.validate_transfer(FileOffset::from_bytes(8192), 512, 4096),
        Err(DriverError::InvalidParameter)
    );
    for (offset, length, address) in [
        (1, 512, 4096),
        (0, 511, 4096),
        (0, 512, 4097),
        (u64::MAX - 511, 512, 4096),
    ] {
        assert_eq!(
            partition.validate_transfer(FileOffset::from_bytes(offset), length, address),
            Err(DriverError::InvalidParameter)
        );
    }
    let invalid_geometry = RawVolumeIoPermit {
        bound: DeviceLength::from_bytes(8192),
        sector_size: 0,
    };
    assert_eq!(
        invalid_geometry.validate_transfer(FileOffset::from_bytes(0), 512, 4096),
        Err(DriverError::InvalidParameter)
    );
}

fn with_active_file_object<R>(
    file: &mut wdk_sys::FILE_OBJECT,
    operation: impl for<'view> FnOnce(ActiveFileObject<'view>) -> Result<R, DriverError>,
) -> Result<R, DriverError> {
    with_active_irp(file, |active| {
        operation(active.current_stack()?.file_object()?)
    })
}

/// Runs one decoder against a FILE_OBJECT whose lifetime is owned by an active test IRP.
/// # Errors
///
/// Returns an error when the test IRP boundary or `operation` rejects the FILE_OBJECT.
#[expect(
    unsafe_code,
    reason = "the helper wraps stack-local device and FILE_OBJECT fixtures as the raw kernel handles an active operation consumes"
)]
fn with_active_irp<R>(
    file: &mut wdk_sys::FILE_OBJECT,
    operation: impl FnOnce(&crate::irp::ActiveIrp<'_>) -> Result<R, DriverError>,
) -> Result<R, DriverError> {
    let mut device = wdk_sys::DEVICE_OBJECT::default();
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        FileObject: core::ptr::from_mut(file),
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    let mut irp = wdk_sys::IRP::default();
    irp.Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = core::ptr::from_mut(&mut stack);
    let mut received = unsafe {
        // SAFETY: Both stack-local fixtures remain live through the active operation.
        ReceivedIrp::decode(
            core::ptr::from_mut(&mut device),
            core::ptr::from_mut(&mut irp),
        )?
    };
    received.with_active(|active| operation(active))
}

/// Builds an isolated FCB for tests that exercise only immutable data-plane fields.
fn test_file_control_block(
    volume: NonNull<VolumeControlBlock>,
    node: NodeId,
) -> (
    Pin<Box<FileControlBlock>>,
    Box<crate::kernel::stream::VolumeStream>,
) {
    let volume_stream = crate::memory::boxed_try_with(|| {
        crate::kernel::stream::VolumeStream::try_new_volume(
            crate::kernel::stream::StreamSizes::EMPTY,
            crate::kernel::operational_trace::OperationalTrace::host_test(),
            crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
        )
    })
    .unwrap_or_else(|_| {
        KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
    });
    let fcb = crate::memory::boxed_try_with(|| {
        FileControlBlock::try_new_staged(
            volume,
            NonNull::<FileControlBlockLedger>::dangling(),
            super::StagedNodeStreamMetadata {
                node,
                generation: ext4_core::InodeGeneration::from_u32(0),
                sizes: crate::kernel::stream::StreamSizes::EMPTY,
            },
            crate::kernel::operational_trace::OperationalTrace::host_test(),
        )
    })
    .unwrap_or_else(|_| {
        KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
    });
    let fcb = Box::into_pin(fcb);
    fcb.as_ref()
        .bind_stream_owner(&volume_stream)
        .unwrap_or_else(|_| {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
        });
    (fcb, volume_stream)
}

#[test]
fn driver_device_kinds_select_exact_teardown_owners() {
    assert_eq!(
        DriverDeviceKind::decode(DeviceExtensionKind::CONTROL),
        Ok(DriverDeviceKind::Control)
    );
    assert_eq!(
        DriverDeviceKind::decode(DeviceExtensionKind::MOUNTED_VOLUME),
        Ok(DriverDeviceKind::MountedVolume)
    );
    assert_eq!(
        DriverDeviceKind::decode(DeviceExtensionKind { value: u8::MAX }),
        Err(DriverError::InternalInvariantViolation)
    );
}

#[test]
fn shutdown_registration_status_maps_success_and_failure() {
    assert_eq!(
        shutdown_registration_status(wdk_sys::STATUS_SUCCESS),
        Ok(())
    );
    assert_eq!(
        shutdown_registration_status(wdk_sys::STATUS_INSUFFICIENT_RESOURCES),
        Err(DriverError::InsufficientResources)
    );
}

#[test]
#[expect(
    unsafe_code,
    reason = "the test wraps a stack-local DEVICE_OBJECT as the raw kernel device whose alignment is decoded"
)]
fn kernel_device_decodes_transfer_alignment_requirement() {
    let mut device = wdk_sys::DEVICE_OBJECT {
        AlignmentRequirement: wdk_sys::FILE_512_BYTE_ALIGNMENT,
        ..wdk_sys::DEVICE_OBJECT::default()
    };
    let device = unsafe {
        // SAFETY: The stack-local device remains live throughout this test.
        KernelDevice::from_raw(core::ptr::addr_of_mut!(device))
    };
    assert!(device.is_some());
    let Some(device) = device else {
        return;
    };

    let alignment = device.transfer_buffer_alignment();
    assert!(alignment.is_ok());
    if let Ok(alignment) = alignment {
        assert_eq!(alignment.as_mask(), wdk_sys::FILE_512_BYTE_ALIGNMENT);
    }
}

#[test]
#[expect(
    unsafe_code,
    reason = "the test offsets raw pointers into a local buffer to produce misaligned transfer addresses"
)]
fn no_intermediate_transfer_validates_range_and_buffer_alignment() {
    let buffer_alignment =
        TransferBufferAlignment::from_requirement_mask(wdk_sys::FILE_QUAD_ALIGNMENT);
    assert!(buffer_alignment.is_ok());
    let Ok(buffer_alignment) = buffer_alignment else {
        return;
    };
    let mode = DataTransferMode::Direct(NoIntermediateTransfer {
        sector_size: {
            let sector = TransferSectorSize::from_bytes(512);
            assert!(sector.is_ok());
            let Ok(sector) = sector else {
                return;
            };
            sector
        },
        buffer_alignment,
    });

    assert_eq!(mode.validate_range(512, 1024), Ok(()));
    assert_eq!(mode.validate_position(1024), Ok(()));
    assert_eq!(
        mode.validate_range(1, 1024),
        Err(DriverError::InvalidParameter)
    );
    assert_eq!(
        mode.validate_position(1),
        Err(DriverError::InvalidParameter)
    );
    assert_eq!(
        mode.validate_range(512, 1),
        Err(DriverError::InvalidParameter)
    );

    let mut bytes = [0_u8; 32];
    let base = bytes.as_mut_ptr().addr();
    let aligned_delta = (8 - (base & 7)) & 7;
    let aligned_ptr = unsafe {
        // SAFETY: `aligned_delta` is at most 7 and the local buffer has 32 bytes.
        bytes.as_mut_ptr().add(aligned_delta)
    };
    let aligned = NonNull::new(aligned_ptr);
    assert!(aligned.is_some());
    let Some(aligned) = aligned else {
        return;
    };
    let misaligned_ptr = unsafe {
        // SAFETY: `aligned_delta + 1` is at most 8 and the local buffer has 32 bytes.
        bytes.as_mut_ptr().add(aligned_delta + 1)
    };
    let misaligned = NonNull::new(misaligned_ptr);
    assert!(misaligned.is_some());
    let Some(misaligned) = misaligned else {
        return;
    };

    assert_eq!(mode.validate_buffer(aligned), Ok(()));
    assert_eq!(
        mode.validate_buffer(misaligned),
        Err(DriverError::InvalidParameter)
    );
}

#[test]
#[expect(
    unsafe_code,
    reason = "a stack-owned device fixture remains live throughout transfer constraint capture"
)]
fn native_sector_geometry_controls_direct_ranges_and_allocation_units() -> Result<(), DriverError> {
    let mut device = wdk_sys::DEVICE_OBJECT {
        SectorSize: 4096,
        AlignmentRequirement: wdk_sys::FILE_512_BYTE_ALIGNMENT,
        ..Default::default()
    };
    let kernel = unsafe {
        // SAFETY: This stack-owned fixture remains live for the entire test and is not shared.
        KernelDevice::from_raw(&raw mut device)
    }
    .ok_or(DriverError::InvalidParameter)?;
    let transfer = NoIntermediateTransfer::from_device(kernel)?;
    let mode = DataTransferMode::Direct(transfer);
    assert_eq!(mode.validate_range(4096, 4096), Ok(()));
    assert_eq!(
        mode.validate_range(512, 4096),
        Err(DriverError::InvalidParameter)
    );
    assert_eq!(
        mode.validate_range(4096, 512),
        Err(DriverError::InvalidParameter)
    );
    assert_eq!(
        mode.validate_position(512),
        Err(DriverError::InvalidParameter)
    );
    assert_eq!(
        transfer
            .sector_size
            .sectors_per_cluster(ext4_core::ClusterSize::new(16384)?),
        Ok(4)
    );
    assert_eq!(
        transfer
            .sector_size
            .sectors_per_cluster(ext4_core::ClusterSize::new(1024)?),
        Err(DriverError::InvalidParameter)
    );
    assert_eq!(
        transfer
            .sector_size
            .sectors_per_cluster(ext4_core::ClusterSize::new(6144)?),
        Err(DriverError::InvalidParameter)
    );
    assert_eq!(
        TransferSectorSize::from_bytes(0),
        Err(DriverError::InvalidParameter)
    );
    Ok(())
}

#[test]
#[expect(
    unsafe_code,
    reason = "the test passes a null raw pointer to the FILE_OBJECT constructor to observe its rejection"
)]
fn kernel_file_object_rejects_null_raw_pointer() {
    assert_eq!(
        unsafe {
            // SAFETY: Null has no liveness obligation and is rejected before use.
            KernelFileObject::from_raw(core::ptr::null_mut())
        },
        None
    );
}

#[test]
fn unopened_object_without_contexts_is_invalid_parameter() {
    let mut file = file_object_with_contexts(core::ptr::null_mut(), core::ptr::null_mut());

    assert_eq!(
        with_active_file_object(&mut file, |file_object| {
            OpenedObject::decode(file_object).map(|_| ())
        })
        .err(),
        Some(DriverError::InvalidParameter)
    );
}

#[test]
fn decoded_directory_views_share_publication_without_exclusive_references() {
    use super::{DirectoryScanKind, DirectoryScanPlan};
    let volume = NonNull::<VolumeControlBlock>::dangling();
    let fixture = test_file_control_block(volume, NodeId::Directory(DirectoryNodeId::ROOT));
    let fcb = &fixture.0;
    let Some(mut handle) = directory_handle(OpenedNodeMode::Direct, DataTransferMode::Cached)
    else {
        return;
    };
    let mut file = file_object_with_contexts(
        fcb.stream_header().as_ptr(),
        core::ptr::addr_of_mut!(handle).cast(),
    );
    let result = with_active_file_object(&mut file, |file_object| {
        let directory = OpenedDirectory::decode(file_object)?;
        let second = OpenedDirectory::decode(file_object)?;
        let first_search = directory.search();
        let second_search = second.search();
        assert_eq!(directory.id(), DirectoryNodeId::ROOT);
        let mut cursor = ext4_core::DirectoryScanCursor::start();
        cursor.seek_ordinal(7);
        second_search.finish(
            DirectoryScanKind::Initial,
            ext4_shared::Shared::try_new(DirectoryPattern::All)?,
            cursor,
            || Ok(()),
        )?;
        assert!(matches!(
            first_search.plan(crate::irp::DirectoryCursorPosition::Current, false)?,
            DirectoryScanPlan::Reuse { cursor: saved, pattern }
                if saved == cursor && matches!(pattern.get(), DirectoryPattern::All)
        ));
        Ok(())
    });
    assert_eq!(result, Ok(()));
}

#[test]
fn timestamp_policy_publication_targets_the_borrowed_file_object() {
    use super::{AutomaticTimeUpdate, HandleTimestampPolicy};
    let fixture = test_file_control_block(
        NonNull::<VolumeControlBlock>::dangling(),
        NodeId::Directory(DirectoryNodeId::ROOT),
    );
    let Some(mut first) = directory_handle(OpenedNodeMode::Direct, DataTransferMode::Cached) else {
        return;
    };
    let Some(mut second) = directory_handle(OpenedNodeMode::Direct, DataTransferMode::Cached)
    else {
        return;
    };
    let mut first_file = file_object_with_contexts(
        fixture.0.stream_header().as_ptr(),
        core::ptr::addr_of_mut!(first).cast(),
    );
    let mut second_file = file_object_with_contexts(
        fixture.0.stream_header().as_ptr(),
        core::ptr::addr_of_mut!(second).cast(),
    );
    let policy = HandleTimestampPolicy {
        accessed: AutomaticTimeUpdate::Suppressed,
        modified: AutomaticTimeUpdate::Enabled,
        changed: AutomaticTimeUpdate::Suppressed,
    };
    let result = with_active_file_object(&mut first_file, |file| {
        let opened = OpenedObject::decode(file)?;
        assert_eq!(opened.timestamp_policy(), HandleTimestampPolicy::AUTOMATIC);
        opened.publish_timestamp_policy(policy);
        assert_eq!(OpenedObject::decode(file)?.timestamp_policy(), policy);
        Ok(())
    });
    assert_eq!(result, Ok(()));
    assert_eq!(
        with_active_file_object(&mut second_file, |file| {
            Ok(OpenedObject::decode(file)?.timestamp_policy())
        }),
        Ok(HandleTimestampPolicy::AUTOMATIC)
    );
}

#[test]
#[expect(
    unsafe_code,
    reason = "the local create record retains its prepared header and CCB"
)]
fn file_object_publication_preserves_flags_and_observations_are_values() {
    let fixture = test_file_control_block(
        NonNull::<VolumeControlBlock>::dangling(),
        NodeId::Directory(DirectoryNodeId::ROOT),
    );
    let fcb = &fixture.0;
    let Some(mut handle) = directory_handle(OpenedNodeMode::Direct, DataTransferMode::Cached)
    else {
        return;
    };
    let handle_pointer = core::ptr::from_mut(&mut handle).cast();
    let mut file = wdk_sys::FILE_OBJECT {
        Flags: wdk_sys::FO_HANDLE_CREATED,
        ..wdk_sys::FILE_OBJECT::default()
    };
    let result = with_active_file_object(&mut file, |view| {
        let original_flags = view.flags();
        let create = UninitializedFileObject::decode(view)?;
        let sections = fcb.stream_section_objects()?;
        unsafe {
            // SAFETY: This test owns the sole attachment of its live local FILE_OBJECT; the real
            // stream header, section storage and CCB remain live until all observations finish.
            create.kernel_file_object().publish_stream_contexts(
                fcb.stream_header().as_ptr(),
                handle_pointer,
                sections.as_ptr(),
                wdk_sys::FO_SYNCHRONOUS_IO,
            );
        }
        assert_eq!(original_flags, wdk_sys::FO_HANDLE_CREATED);
        assert_eq!(view.flags(), original_flags | wdk_sys::FO_SYNCHRONOUS_IO);
        assert_eq!(view.stream_header(), fcb.stream_header().as_ptr());
        assert_eq!(view.handle_context(), handle_pointer);
        assert_eq!(view.section_objects(), sections.as_ptr());
        view.mark_cleanup_complete();
        let position = view.current_byte_offset();
        view.write_current_byte_offset(4096);
        assert_eq!(position, 0);
        assert_eq!(view.current_byte_offset(), 4096);
        assert!(view.cleanup_complete());
        assert_eq!(original_flags, wdk_sys::FO_HANDLE_CREATED);
        Ok(())
    });
    assert_eq!(result, Ok(()));
}

#[test]
fn create_name_borrows_validate_descriptor_length_and_alignment() {
    let mut units = [u16::from(b'a'), u16::from(b'b')];
    let descriptor = wdk_sys::UNICODE_STRING {
        Length: 4,
        MaximumLength: 4,
        Buffer: units.as_mut_ptr(),
    };
    let mut file = wdk_sys::FILE_OBJECT {
        FileName: descriptor,
        ..wdk_sys::FILE_OBJECT::default()
    };
    let result = with_active_file_object(&mut file, |view| {
        let create = UninitializedFileObject::decode(view)?;
        assert_eq!(create.name_utf16()?, &[u16::from(b'a'), u16::from(b'b')]);
        assert_eq!(create.name_bytes()?.len(), 4);
        Ok(())
    });
    assert_eq!(result, Ok(()));
    for invalid in [
        wdk_sys::UNICODE_STRING {
            Length: 3,
            ..descriptor
        },
        wdk_sys::UNICODE_STRING {
            MaximumLength: 2,
            ..descriptor
        },
        wdk_sys::UNICODE_STRING {
            Buffer: core::ptr::null_mut(),
            ..descriptor
        },
        wdk_sys::UNICODE_STRING {
            Length: 2,
            MaximumLength: 2,
            Buffer: descriptor.Buffer.cast::<u8>().wrapping_add(1).cast::<u16>(),
        },
    ] {
        file.FileName = invalid;
        let result = with_active_file_object(&mut file, |view| {
            UninitializedFileObject::decode(view)?
                .name_utf16()
                .map(|_| ())
        });
        assert_eq!(result, Err(DriverError::InvalidParameter));
    }
    file.FileName = wdk_sys::UNICODE_STRING::default();
    let result = with_active_file_object(&mut file, |view| {
        let create = UninitializedFileObject::decode(view)?;
        assert!(create.name_utf16()?.is_empty());
        assert!(create.name_bytes()?.is_empty());
        Ok(())
    });
    assert_eq!(result, Ok(()));
}

#[test]
#[expect(
    unsafe_code,
    reason = "the stack-local IRP, stack location, FILE_OBJECT, FCB, and CCB remain live together"
)]
fn oplock_control_accepts_the_exact_directory_stream() {
    let volume = NonNull::<VolumeControlBlock>::dangling();
    let fixture = test_file_control_block(volume, NodeId::Directory(DirectoryNodeId::ROOT));
    let fcb = &fixture.0;
    let expected = NonNull::from(fcb.as_ref().get_ref());
    let Some(mut handle) = directory_handle(OpenedNodeMode::Direct, DataTransferMode::Cached)
    else {
        return;
    };
    let mut file = file_object_with_contexts(
        fcb.stream_header().as_ptr(),
        core::ptr::addr_of_mut!(handle).cast(),
    );
    let mut device = wdk_sys::DEVICE_OBJECT::default();
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        FileObject: core::ptr::from_mut(&mut file),
        MinorFunction: 0,
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    stack.Parameters.FileSystemControl = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_15 {
        OutputBufferLength: 0,
        InputBufferLength: 0,
        FsControlCode: 0x0009_0240,
        Type3InputBuffer: core::ptr::null_mut(),
        ..Default::default()
    };
    let mut irp = wdk_sys::IRP::default();
    irp.Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = core::ptr::from_mut(&mut stack);
    let received = unsafe {
        // SAFETY: Every stack-local object above remains live through the decoder invocation.
        ReceivedIrp::decode(
            core::ptr::from_mut(&mut device),
            core::ptr::from_mut(&mut irp),
        )
    };
    assert!(received.is_ok());
    if let Ok(mut received) = received {
        assert_eq!(
            received.with_active(crate::request::file_info::oplock_control),
            Ok(expected)
        );
    }
}

#[test]
fn opened_directory_reuses_a_stable_notification_name_descriptor() {
    let volume = NonNull::<VolumeControlBlock>::dangling();
    let fixture = test_file_control_block(volume, NodeId::Directory(DirectoryNodeId::ROOT));
    let fcb = &fixture.0;
    let Some(mut handle) = directory_handle(OpenedNodeMode::Direct, DataTransferMode::Cached)
    else {
        return;
    };
    let mut file = file_object_with_contexts(
        fcb.stream_header().as_ptr(),
        core::ptr::addr_of_mut!(handle).cast(),
    );
    let result = with_active_file_object(&mut file, |file_object| {
        let directory = OpenedDirectory::decode(file_object)?;
        let first = directory.acquire_directory_watch()?;
        let second = directory.acquire_directory_watch()?;
        let descriptor = first.descriptor();
        assert!(core::ptr::eq(descriptor, second.descriptor()));
        assert_eq!(descriptor.Length, descriptor.MaximumLength);
        assert!(!descriptor.Buffer.is_null());
        Ok(())
    });
    assert_eq!(result, Ok(()));
}

#[test]
fn typed_opened_decoders_reject_wrong_node_kind() {
    let volume = NonNull::<VolumeControlBlock>::dangling();
    let fixture = test_file_control_block(volume, NodeId::Directory(DirectoryNodeId::ROOT));
    let fcb = &fixture.0;
    let Some(mut handle) = directory_handle(OpenedNodeMode::Direct, DataTransferMode::Cached)
    else {
        return;
    };
    let mut file = file_object_with_contexts(
        fcb.stream_header().as_ptr(),
        core::ptr::addr_of_mut!(handle).cast(),
    );
    assert_eq!(
        with_active_file_object(&mut file, |file_object| {
            OpenedRegularFile::decode(file_object).map(|_| ())
        })
        .err(),
        Some(DriverError::Core(ext4_core::Error::WrongInodeKind))
    );
}

#[test]
fn reparse_point_directory_handle_rejects_directory_operations() {
    let volume = NonNull::<VolumeControlBlock>::dangling();
    let fixture = test_file_control_block(volume, NodeId::Directory(DirectoryNodeId::ROOT));
    let fcb = &fixture.0;
    let Some(mut handle) = directory_handle(OpenedNodeMode::ReparsePoint, DataTransferMode::Cached)
    else {
        return;
    };
    let mut file = file_object_with_contexts(
        fcb.stream_header().as_ptr(),
        core::ptr::addr_of_mut!(handle).cast(),
    );
    assert_eq!(
        with_active_file_object(&mut file, |file_object| {
            OpenedDirectory::decode(file_object).map(|_| ())
        })
        .err(),
        Some(DriverError::NotSupported)
    );
}

/// Retains the stream header and stack-owned CCB for a synchronous handle lifecycle test.
/// The fixture has no native share claim or mounted ledger. Only the handle gate may be used.
/// # Errors
/// Propagates directory setup and scenario failures.
pub(crate) fn with_test_directory(
    run: impl FnOnce(&mut wdk_sys::FILE_OBJECT) -> Result<(), DriverError>,
) -> Result<(), DriverError> {
    let fixture = test_file_control_block(
        NonNull::dangling(),
        NodeId::Directory(DirectoryNodeId::ROOT),
    );
    let mut handle = directory_handle(OpenedNodeMode::Direct, DataTransferMode::Cached)
        .ok_or(DriverError::InvalidParameter)?;
    let mut file = file_object_with_contexts(
        fixture.0.stream_header().as_ptr(),
        core::ptr::addr_of_mut!(handle).cast(),
    );
    run(&mut file)
}

#[test]
fn finalization_uses_the_active_file_context_and_preserves_cleanup_ownership()
-> Result<(), DriverError> {
    use crate::irp::FinalizationRequest;
    for cancelled in [false, true] {
        let verify = |active: ActiveFileObject<'_>| {
            let opened = OpenedFileObject::decode(active)?;
            assert_eq!(opened.admission_state(), HandleLifecycleState::OpenHandle);
            let OpenedFileObject::Node(node) = &opened else {
                return Err(DriverError::ObjectTypeMismatch);
            };
            if !cancelled {
                opened.begin_finalization(FinalizationRequest::Cleanup)?;
                assert_eq!(
                    opened.admission_state(),
                    HandleLifecycleState::CleanupDraining
                );
                assert_eq!(node.begin_cleanup(), CleanupStart::First);
                node.finish_cleanup();
                active.mark_cleanup_complete();
                assert_eq!(node.begin_cleanup(), CleanupStart::AlreadyComplete);
                assert_eq!(
                    opened.begin_finalization(FinalizationRequest::Cleanup),
                    Err(DriverError::FileClosed)
                );
                assert_eq!(
                    opened.admission_state(),
                    HandleLifecycleState::CleanedHandle
                );
            }
            let stream = node.file_control_block_address();
            assert_eq!(opened.removed_share(), Some(stream));
            if !cancelled {
                assert!(matches!(
                    opened.detach_cleaned(),
                    Some(ClosedHandle::Node { fcb, .. }) if fcb == stream
                ));
                assert!(active.has_no_file_system_contexts());
                return Ok(());
            }
            // The contexts stay attached until the reactor has removed the share claim.
            assert!(opened.detach_cleaned().is_none());
            let opened = OpenedFileObject::decode(active)?;
            opened.begin_finalization(FinalizationRequest::Close)?;
            assert_eq!(
                opened.admission_state(),
                HandleLifecycleState::ClosingHandle
            );
            let OpenedFileObject::Node(node) = &opened else {
                return Err(DriverError::ObjectTypeMismatch);
            };
            node.finish_cancelled_close();
            assert_eq!(opened.admission_state(), HandleLifecycleState::ClosedHandle);
            Ok(())
        };
        with_test_directory(|file| {
            if cancelled {
                file.Flags |= wdk_sys::FO_FILE_OPEN_CANCELLED;
            }
            with_active_file_object(file, verify)
        })?;
    }
    Ok(())
}

#[test]
fn ordinary_close_before_cleanup_has_no_release_plan() {
    assert_eq!(
        select_close_release_plan(false, FileObjectCloseKind::Ordinary),
        None
    );
    assert_eq!(
        select_close_release_plan(true, FileObjectCloseKind::Ordinary),
        Some(CloseReleasePlan::CleanedHandle)
    );
}

#[test]
fn opened_object_preserves_data_transfer_mode() {
    let buffer_alignment =
        TransferBufferAlignment::from_requirement_mask(wdk_sys::FILE_QUAD_ALIGNMENT);
    assert!(buffer_alignment.is_ok());
    let Ok(buffer_alignment) = buffer_alignment else {
        return;
    };
    let transfer = NoIntermediateTransfer {
        sector_size: {
            let sector = TransferSectorSize::from_bytes(512);
            assert!(sector.is_ok());
            let Ok(sector) = sector else {
                return;
            };
            sector
        },
        buffer_alignment,
    };
    let volume = NonNull::<VolumeControlBlock>::dangling();
    let fixture = test_file_control_block(volume, NodeId::Directory(DirectoryNodeId::ROOT));
    let fcb = &fixture.0;
    let Some(mut handle) =
        directory_handle(OpenedNodeMode::Direct, DataTransferMode::Direct(transfer))
    else {
        return;
    };
    let mut file = file_object_with_contexts(
        fcb.stream_header().as_ptr(),
        core::ptr::addr_of_mut!(handle).cast(),
    );
    let result = with_active_file_object(&mut file, |file_object| {
        let opened = OpenedObject::decode(file_object)?;
        assert_eq!(
            opened.data_transfer_mode(),
            DataTransferMode::Direct(transfer)
        );
        Ok(())
    });
    assert_eq!(result, Ok(()));
}

#[test]
fn synchronous_opened_object_reads_sets_and_advances_position() {
    let volume = NonNull::<VolumeControlBlock>::dangling();
    let fixture = test_file_control_block(volume, NodeId::Directory(DirectoryNodeId::ROOT));
    let fcb = &fixture.0;
    let Some(mut handle) = directory_handle(OpenedNodeMode::Direct, DataTransferMode::Cached)
    else {
        return;
    };
    let mut file = file_object_with_contexts(
        fcb.stream_header().as_ptr(),
        core::ptr::addr_of_mut!(handle).cast(),
    );
    file.Flags = wdk_sys::FO_SYNCHRONOUS_IO;
    file.CurrentByteOffset = wdk_sys::LARGE_INTEGER { QuadPart: 11 };
    let result = with_active_file_object(&mut file, |file_object| {
        let mut opened = OpenedObject::decode(file_object)?;
        assert_eq!(
            opened.current_file_position(),
            Ok(FileOffset::from_bytes(11))
        );
        assert_eq!(
            opened.set_current_file_position(FileOffset::from_bytes(32)),
            Ok(())
        );
        assert_eq!(
            opened
                .update_current_file_position(DataIoKind::Handle, FileOffset::from_bytes(100), 0,),
            Ok(())
        );
        assert_eq!(
            opened.current_file_position(),
            Ok(FileOffset::from_bytes(100))
        );
        assert_eq!(
            opened.update_current_file_position(
                DataIoKind::Handle,
                FileOffset::from_bytes(100),
                23,
            ),
            Ok(())
        );
        assert_eq!(
            opened.current_file_position(),
            Ok(FileOffset::from_bytes(123))
        );
        Ok(())
    });
    assert_eq!(result, Ok(()));
}

#[test]
fn regular_file_handle_retains_write_authority() {
    for write_access in [
        RegularFileWriteAccess::Denied,
        RegularFileWriteAccess::AppendOnly,
        RegularFileWriteAccess::Positional,
    ] {
        let location = super::OpenedLocations::new().acquire(&OpenedLocation::Root);
        assert!(location.is_ok());
        let Ok(location) = location else { return };
        let handle = OpenedHandle {
            state: super::OpenedHandleState::new(
                OpenedNodeMode::Direct,
                location,
                retained_handle_deletion(),
                NamespaceReplacementAccess::CheckDescriptor,
                DataTransferMode::Cached,
                super::NormalizedNameAccess::Granted,
                super::open_object::MetadataGrants::from_mask(0),
            ),
            kind: super::OpenedHandleKind::File {
                write_access,
                valid_data_length: crate::irp::ValidDataLengthAccess::Denied,
            },
        };
        assert_eq!(handle.regular_file_write_access(), Some(write_access));
    }
}

#[test]
#[expect(
    unsafe_code,
    reason = "the test reads the QuadPart arm of the FILE_OBJECT's LARGE_INTEGER position union"
)]
fn asynchronous_and_paging_io_do_not_advance_position() {
    let volume = NonNull::<VolumeControlBlock>::dangling();
    let fixture = test_file_control_block(volume, NodeId::Directory(DirectoryNodeId::ROOT));
    let fcb = &fixture.0;
    let Some(mut handle) = directory_handle(OpenedNodeMode::Direct, DataTransferMode::Cached)
    else {
        return;
    };
    let mut file = file_object_with_contexts(
        fcb.stream_header().as_ptr(),
        core::ptr::addr_of_mut!(handle).cast(),
    );
    file.CurrentByteOffset = wdk_sys::LARGE_INTEGER { QuadPart: 7 };
    let asynchronous = with_active_file_object(&mut file, |file_object| {
        let mut opened = OpenedObject::decode(file_object)?;
        assert_eq!(
            opened.current_file_position(),
            Err(DriverError::InvalidParameter)
        );
        assert_eq!(
            opened.set_current_file_position(FileOffset::from_bytes(9)),
            Ok(())
        );
        assert_eq!(
            opened.update_current_file_position(
                DataIoKind::Handle,
                FileOffset::from_bytes(100),
                23,
            ),
            Ok(())
        );
        Ok(())
    });
    assert_eq!(asynchronous, Ok(()));
    file.Flags = wdk_sys::FO_SYNCHRONOUS_IO;
    let paging = with_active_file_object(&mut file, |file_object| {
        let mut opened = OpenedObject::decode(file_object)?;
        assert_eq!(
            opened.update_current_file_position(
                DataIoKind::Paging,
                FileOffset::from_bytes(100),
                23,
            ),
            Ok(())
        );
        Ok(())
    });
    assert_eq!(paging, Ok(()));
    let position = unsafe {
        // SAFETY: Tests consistently use the QuadPart LARGE_INTEGER arm.
        file.CurrentByteOffset.QuadPart
    };
    assert_eq!(position, 9);
}

#[test]
fn file_position_and_native_lock_range_reject_signed_overflow() {
    let volume = NonNull::<VolumeControlBlock>::dangling();
    let fixture = test_file_control_block(volume, NodeId::Directory(DirectoryNodeId::ROOT));
    let fcb = &fixture.0;
    let Some(mut handle) = directory_handle(OpenedNodeMode::Direct, DataTransferMode::Cached)
    else {
        return;
    };
    let mut file = file_object_with_contexts(
        fcb.stream_header().as_ptr(),
        core::ptr::addr_of_mut!(handle).cast(),
    );
    file.Flags = wdk_sys::FO_SYNCHRONOUS_IO;
    file.CurrentByteOffset = wdk_sys::LARGE_INTEGER { QuadPart: -1 };
    let result = with_active_file_object(&mut file, |file_object| {
        let mut opened = OpenedObject::decode(file_object)?;
        assert_eq!(
            opened.current_file_position(),
            Err(DriverError::InvalidParameter)
        );
        assert_eq!(
            opened.set_current_file_position(FileOffset::from_bytes(u64::MAX)),
            Err(DriverError::InvalidParameter)
        );
        Ok(())
    });
    assert_eq!(result, Ok(()));
    assert_eq!(
        NativeFileByteRange::new(FileOffset::from_bytes(i64::MAX.unsigned_abs()), 1).err(),
        Some(DriverError::InvalidParameter)
    );
    assert!(NativeFileByteRange::new(FileOffset::from_bytes(4096), 512).is_ok());
}

#[test]
fn uninitialized_file_object_rejects_existing_contexts() {
    let mut file = file_object_with_contexts(core::ptr::null_mut(), core::ptr::null_mut());
    assert!(
        with_active_file_object(&mut file, |file_object| {
            UninitializedFileObject::decode(file_object).map(|_| ())
        })
        .is_ok()
    );

    let mut file = file_object_with_contexts(
        NonNull::<FileControlBlock>::dangling().as_ptr().cast(),
        core::ptr::null_mut(),
    );
    assert_eq!(
        with_active_file_object(&mut file, |file_object| {
            UninitializedFileObject::decode(file_object).map(|_| ())
        }),
        Err(DriverError::InvalidParameter)
    );

    let mut file = file_object_with_contexts(
        core::ptr::null_mut(),
        NonNull::<super::OpenedHandle>::dangling().as_ptr().cast(),
    );
    assert_eq!(
        with_active_file_object(&mut file, |file_object| {
            UninitializedFileObject::decode(file_object).map(|_| ())
        }),
        Err(DriverError::InvalidParameter)
    );
}

#[test]
fn file_control_block_reference_count_overflow_is_typed() {
    let mut state = FileControlBlockOpenState::new();
    state.lifetime = StreamLifetimeState::OpenHandles {
        handles: NonZeroU32::MAX,
        deferred_leases: 0,
    };

    assert_eq!(
        state.next_file_object_reference(),
        Err(DriverError::TooManyOpenReferences)
    );
    assert_eq!(
        state.lifetime,
        StreamLifetimeState::OpenHandles {
            handles: NonZeroU32::MAX,
            deferred_leases: 0,
        }
    );
}

#[test]
fn stream_lifetime_separates_handles_native_residency_and_deferred_leases() {
    let open = StreamLifetimeState::OpenHandles {
        handles: NonZeroU32::MIN,
        deferred_leases: 0,
    };
    let resident = open.without_handle(true);
    assert_eq!(
        resident,
        StreamLifetimeState::NativeResident {
            deferred_leases: 0,
            recheck: NativeResidencyRecheck::Waiting,
        }
    );
    assert!(resident.native_residency_recheck_pending());
    let (due, changed) = resident.with_due_native_residency_recheck();
    assert!(changed);
    assert_eq!(
        due,
        StreamLifetimeState::NativeResident {
            deferred_leases: 0,
            recheck: NativeResidencyRecheck::Due,
        }
    );
    let (rechecking, acquired) = due.with_native_residency_recheck_lease();
    assert!(acquired);
    assert_eq!(
        rechecking,
        StreamLifetimeState::NativeResident {
            deferred_leases: 1,
            recheck: NativeResidencyRecheck::Waiting,
        }
    );
    assert_eq!(
        rechecking.without_deferred_lease(false),
        StreamLifetimeState::Reclaimable
    );
    let reopened = resident.with_additional_handle();
    assert_eq!(reopened, Ok(open));
    assert_eq!(open.without_handle(false), StreamLifetimeState::Reclaimable);

    let leased = open.with_additional_deferred_lease();
    assert!(leased.is_ok());
    if let Ok(leased) = leased {
        let without_handle = leased.without_handle(false);
        assert_eq!(
            without_handle,
            StreamLifetimeState::DeferredOnly {
                deferred_leases: NonZeroU32::MIN,
            }
        );
        assert_eq!(
            without_handle.without_deferred_lease(false),
            StreamLifetimeState::Reclaimable
        );
        assert_eq!(
            without_handle.without_deferred_lease(true),
            StreamLifetimeState::NativeResident {
                deferred_leases: 0,
                recheck: NativeResidencyRecheck::Waiting,
            }
        );
    }
}

#[test]
fn volume_lock_cache_drain_retains_every_stream_until_worker_completion() -> Result<(), DriverError>
{
    let volume_stream = crate::kernel::stream::VolumeStream::try_new_volume(
        crate::kernel::stream::StreamSizes::EMPTY,
        crate::kernel::operational_trace::OperationalTrace::host_test(),
        crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
    )?;
    let mut ledger = FileControlBlockLedger::try_new()?;
    let stream = super::StagedNodeStreamMetadata {
        node: NodeId::Directory(DirectoryNodeId::ROOT),
        generation: ext4_core::InodeGeneration::from_u32(0),
        sizes: crate::kernel::stream::StreamSizes::EMPTY,
    };
    let fcb = ledger.staged_file_control_block(
        NonNull::dangling(),
        &volume_stream,
        stream,
        crate::kernel::operational_trace::OperationalTrace::host_test(),
    )?;
    let fcb_pointer = NonNull::from(fcb.as_ref().get_ref());
    ledger
        .tables_mut()
        .table
        .try_push_owned(fcb)
        .map_err(|failure| failure.into_parts().0)?;

    let mut drain = ledger.prepare_volume_lock_cache_drain()?;
    let lease = drain
        .next()
        .ok_or(DriverError::InternalInvariantViolation)?;
    assert!(matches!(
        drain.into_completed(),
        Err(DriverError::InternalInvariantViolation)
    ));
    drop(lease);

    let mut drain = ledger.prepare_volume_lock_cache_drain()?;
    let lease = drain
        .next()
        .ok_or(DriverError::InternalInvariantViolation)?;
    let completed = lease.execute()?;
    drain.record_completion(completed)?;
    let completed = drain.into_completed()?;
    assert_eq!(ledger.finish_volume_lock_cache_drain(completed), Ok(()));

    ledger.close(fcb_pointer);
    assert!(ledger.is_empty());
    Ok(())
}

#[test]
fn paging_stream_admission_uses_shared_fcb_identity_without_a_ccb() -> Result<(), DriverError> {
    let volume_stream = crate::kernel::stream::VolumeStream::try_new_volume(
        crate::kernel::stream::StreamSizes::EMPTY,
        crate::kernel::operational_trace::OperationalTrace::host_test(),
        crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
    )?;
    let mut ledger = FileControlBlockLedger::try_new()?;
    let volume = NonNull::<VolumeControlBlock>::dangling();
    let stream = super::StagedNodeStreamMetadata {
        node: NodeId::Directory(DirectoryNodeId::ROOT),
        generation: ext4_core::InodeGeneration::from_u32(0),
        sizes: crate::kernel::stream::StreamSizes::EMPTY,
    };
    let fcb = ledger.staged_file_control_block(
        volume,
        &volume_stream,
        stream,
        crate::kernel::operational_trace::OperationalTrace::host_test(),
    )?;
    let fcb_pointer = NonNull::from(fcb.as_ref().get_ref());
    let header = fcb.stream_header().as_ptr();
    ledger
        .tables_mut()
        .table
        .try_push_owned(fcb)
        .map_err(|failure| failure.into_parts().0)?;
    let mut file_object = file_object_with_contexts(header, core::ptr::null_mut());

    let result = with_active_file_object(&mut file_object, |active| {
        ledger.acquire_paging_stream_lease(active, volume)
    });
    assert!(matches!(
        result,
        Err(DriverError::Core(ext4_core::Error::WrongInodeKind))
    ));
    ledger.close(fcb_pointer);
    assert!(ledger.is_empty());
    Ok(())
}

#[test]
fn private_cache_teardown_requires_the_retained_file_object() -> Result<(), DriverError> {
    let volume_stream = crate::kernel::stream::VolumeStream::try_new_volume(
        crate::kernel::stream::StreamSizes::EMPTY,
        crate::kernel::operational_trace::OperationalTrace::host_test(),
        crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
    )?;
    let mut ledger = FileControlBlockLedger::try_new()?;
    let volume = NonNull::<VolumeControlBlock>::dangling();
    let (fcb_pointer, mut retained) = stage_cache_stream(&mut ledger, volume, &volume_stream)?;
    let mut other = file_object_with_contexts(retained.FsContext, core::ptr::null_mut());
    other.SectionObjectPointer = retained.SectionObjectPointer;
    let prepare = |file: &mut wdk_sys::FILE_OBJECT| {
        with_active_irp(file, |active| {
            let object = active.current_stack()?.file_object()?;
            Ok([
                crate::irp::HandleRelease::LocksAndCache(crate::irp::CleanupOplock::new(
                    ledger.acquire_oplock_stream_lease(object, volume)?,
                    CreateDeletion::Retain,
                    object.address(),
                    active.requestor_process()?,
                )),
                crate::irp::HandleRelease::CacheOnly(
                    ledger.acquire_file_object_cache_lease(object, volume)?,
                ),
            ])
        })
    };
    for release in prepare(&mut retained)? {
        assert_eq!(
            with_active_irp(&mut other, |active| release.execute(active)),
            Err(DriverError::InternalInvariantViolation)
        );
    }
    for release in prepare(&mut retained)? {
        assert_eq!(
            with_active_irp(&mut retained, |active| release.execute(active)),
            Ok(())
        );
    }
    ledger.close(fcb_pointer);
    assert!(ledger.is_empty());
    Ok(())
}

fn stage_cache_stream(
    ledger: &mut FileControlBlockLedger,
    volume: NonNull<VolumeControlBlock>,
    volume_stream: &crate::kernel::stream::VolumeStream,
) -> Result<(NonNull<super::FileControlBlock>, wdk_sys::FILE_OBJECT), DriverError> {
    let stream = super::StagedNodeStreamMetadata {
        node: NodeId::Directory(DirectoryNodeId::ROOT),
        generation: ext4_core::InodeGeneration::from_u32(0),
        sizes: crate::kernel::stream::StreamSizes::EMPTY,
    };
    let fcb = ledger.staged_file_control_block(
        volume,
        volume_stream,
        stream,
        crate::kernel::operational_trace::OperationalTrace::host_test(),
    )?;
    let fcb_pointer = NonNull::from(fcb.as_ref().get_ref());
    let header = fcb.stream_header().as_ptr();
    let sections = fcb.stream_section_objects()?.as_ptr();
    ledger
        .tables_mut()
        .table
        .try_push_owned(fcb)
        .map_err(|failure| failure.into_parts().0)?;
    let mut file_object = file_object_with_contexts(header, core::ptr::null_mut());
    file_object.SectionObjectPointer = sections;
    Ok((fcb_pointer, file_object))
}

#[test]
#[expect(
    unsafe_code,
    reason = "the host simulates native residency on a stream pinned first by the open handle and then by the purge lease"
)]
fn direct_purge_retains_only_the_stream_needed_by_the_worker() -> Result<(), DriverError> {
    let volume_stream = crate::kernel::stream::VolumeStream::try_new_volume(
        crate::kernel::stream::StreamSizes::EMPTY,
        crate::kernel::operational_trace::OperationalTrace::host_test(),
        crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
    )?;
    let mut ledger = FileControlBlockLedger::try_new()?;
    let volume = NonNull::<VolumeControlBlock>::dangling();
    let (fcb_pointer, mut file_object) = stage_cache_stream(&mut ledger, volume, &volume_stream)?;
    // SAFETY: The ledger owns the pinned FCB until close below.
    let stream = unsafe { fcb_pointer.as_ref() };
    let foreign = NonNull::from(&volume).cast::<VolumeControlBlock>();
    let prepare = |object: &mut wdk_sys::FILE_OBJECT, mount| {
        with_active_file_object(object, |active| {
            ledger.prepare_direct_purge(active, stream, mount)
        })
    };
    assert!(matches!(
        prepare(&mut file_object, foreign),
        Err(DriverError::InvalidDeviceRequest)
    ));
    assert!(prepare(&mut file_object, volume)?.is_none());
    // SAFETY: Only this thread accesses the host section, and only nullness is observed.
    unsafe {
        (*file_object.SectionObjectPointer).DataSectionObject = NonNull::dangling().as_ptr();
    }
    let Some(purge) = prepare(&mut file_object, volume)? else {
        return Err(DriverError::InternalInvariantViolation);
    };
    // SAFETY: The open handle and the returned purge lease both still retain this stream.
    unsafe {
        (*file_object.SectionObjectPointer).DataSectionObject = core::ptr::null_mut();
    }
    ledger.close(fcb_pointer);
    assert!(!ledger.is_empty());
    drop(purge);
    assert!(ledger.is_empty());
    Ok(())
}

#[test]
#[expect(
    unsafe_code,
    reason = "the host FCB owns the section pointers used to model a live cache section during close"
)]
fn oplock_stream_lease_retains_fcb_until_continuation_releases() -> Result<(), DriverError> {
    let volume_stream = crate::kernel::stream::VolumeStream::try_new_volume(
        crate::kernel::stream::StreamSizes::EMPTY,
        crate::kernel::operational_trace::OperationalTrace::host_test(),
        crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
    )?;
    let mut ledger = FileControlBlockLedger::try_new()?;
    let volume = NonNull::<VolumeControlBlock>::dangling();
    let (fcb_pointer, mut file_object) = stage_cache_stream(&mut ledger, volume, &volume_stream)?;

    let lease = with_active_file_object(&mut file_object, |active| {
        ledger.acquire_oplock_stream_lease(active, volume)
    })?;
    assert!(lease.identifies(fcb_pointer));
    assert!(!ledger.native_residency_recheck_pending());
    unsafe {
        // SAFETY: This single-threaded fixture holds both the handle and the oplock lease.
        // Host residency observes only the nullness of this section pointer.
        (*file_object.SectionObjectPointer).DataSectionObject = NonNull::dangling().as_ptr();
    }
    ledger.close(fcb_pointer);
    assert!(!ledger.is_empty());
    assert!(ledger.native_residency_recheck_pending());
    unsafe {
        // SAFETY: The oplock lease still pins the stream and its section pointers.
        (*file_object.SectionObjectPointer).DataSectionObject = core::ptr::null_mut();
    }
    drop(lease);
    assert!(!ledger.native_residency_recheck_pending());
    assert!(ledger.is_empty());
    Ok(())
}

#[test]
fn oplock_mutation_pair_blocks_grants_until_mutation_release() -> Result<(), DriverError> {
    let volume_stream = crate::kernel::stream::VolumeStream::try_new_volume(
        crate::kernel::stream::StreamSizes::EMPTY,
        crate::kernel::operational_trace::OperationalTrace::host_test(),
        crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
    )?;
    let mut ledger = FileControlBlockLedger::try_new()?;
    let volume = NonNull::<VolumeControlBlock>::dangling();
    let stream = super::StagedNodeStreamMetadata {
        node: NodeId::Directory(DirectoryNodeId::ROOT),
        generation: ext4_core::InodeGeneration::from_u32(0),
        sizes: crate::kernel::stream::StreamSizes::EMPTY,
    };
    let fcb = ledger.staged_file_control_block(
        volume,
        &volume_stream,
        stream,
        crate::kernel::operational_trace::OperationalTrace::host_test(),
    )?;
    let fcb_pointer = NonNull::from(fcb.as_ref().get_ref());
    let header = fcb.stream_header().as_ptr();
    ledger
        .tables_mut()
        .table
        .try_push_owned(fcb)
        .map_err(|failure| failure.into_parts().0)?;
    let mut file_object = file_object_with_contexts(header, core::ptr::null_mut());
    let Some(retained_fcb) = ledger.tables_mut().table.iter().next() else {
        return Err(DriverError::InternalInvariantViolation);
    };
    file_object.SectionObjectPointer = retained_fcb.stream_section_objects()?.as_ptr();

    let (mutation, check) = with_active_file_object(&mut file_object, |active| {
        ledger.acquire_oplock_mutation(active, volume)
    })?;
    assert!(!ledger.oplock_grant_available(fcb_pointer));
    drop(check);
    assert!(!ledger.oplock_grant_available(fcb_pointer));
    ledger.close(fcb_pointer);
    assert!(ledger.tables_mut().table.is_empty());
    assert!(!ledger.is_empty());

    let reopened = ledger.staged_file_control_block(
        volume,
        &volume_stream,
        stream,
        crate::kernel::operational_trace::OperationalTrace::host_test(),
    )?;
    let reopened_pointer = NonNull::from(reopened.as_ref().get_ref());
    ledger
        .tables_mut()
        .table
        .try_push_owned(reopened)
        .map_err(|failure| failure.into_parts().0)?;
    assert!(!ledger.oplock_grant_available(reopened_pointer));
    drop(mutation);
    assert!(ledger.oplock_grant_available(reopened_pointer));
    ledger.close(reopened_pointer);
    assert!(ledger.is_empty());
    Ok(())
}

#[test]
fn parent_oplock_mutation_spans_zero_fcb_residency() -> Result<(), DriverError> {
    let volume_stream = crate::kernel::stream::VolumeStream::try_new_volume(
        crate::kernel::stream::StreamSizes::EMPTY,
        crate::kernel::operational_trace::OperationalTrace::host_test(),
        crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
    )?;
    let mut ledger = FileControlBlockLedger::try_new()?;
    let (absent_mutation, absent_stream) =
        ledger.acquire_node_oplock_mutation(NodeId::Directory(DirectoryNodeId::ROOT))?;
    assert!(absent_stream.is_none());
    assert!(!ledger.is_empty());
    let stream = super::StagedNodeStreamMetadata {
        node: NodeId::Directory(DirectoryNodeId::ROOT),
        generation: ext4_core::InodeGeneration::from_u32(0),
        sizes: crate::kernel::stream::StreamSizes::EMPTY,
    };
    let fcb = ledger.staged_file_control_block(
        NonNull::dangling(),
        &volume_stream,
        stream,
        crate::kernel::operational_trace::OperationalTrace::host_test(),
    )?;
    let fcb_pointer = NonNull::from(fcb.as_ref().get_ref());
    ledger
        .tables_mut()
        .table
        .try_push_owned(fcb)
        .map_err(|failure| failure.into_parts().0)?;
    assert!(!ledger.oplock_grant_available(fcb_pointer));
    drop(absent_mutation);
    assert!(ledger.oplock_grant_available(fcb_pointer));

    let (mutation, lease) =
        ledger.acquire_node_oplock_mutation(NodeId::Directory(DirectoryNodeId::ROOT))?;
    let lease = lease.ok_or(DriverError::InternalInvariantViolation)?;
    assert!(lease.identifies(fcb_pointer));
    assert!(!ledger.oplock_grant_available(fcb_pointer));
    ledger.close(fcb_pointer);
    assert!(!ledger.is_empty());
    drop(lease);
    assert!(!ledger.is_empty());
    drop(mutation);
    assert!(ledger.is_empty());
    Ok(())
}

#[test]
fn checked_create_break_retains_its_exact_grant_exclusion() -> Result<(), DriverError> {
    use crate::irp::{CreateSharingCheck, OplockCreatePolicy};
    use crate::request::create::CreateOplockPlan;
    let ledger = FileControlBlockLedger::try_new()?;
    let node = NodeId::Directory(DirectoryNodeId::ROOT);
    let plan = CreateOplockPlan {
        node,
        policy: OplockCreatePolicy::CompleteIfOplocked,
        sharing: CreateSharingCheck::Conflict,
    };
    let (exclusion, stream) = ledger.acquire_node_oplock_mutation(node)?;
    assert!(stream.is_none());
    let checked = plan.checked(wdk_sys::STATUS_OPLOCK_BREAK_IN_PROGRESS, exclusion)?;
    assert!(!ledger.is_empty());
    assert!(checked.permits_atomic_establishment());
    let (other, _) = ledger.acquire_node_oplock_mutation(node)?;
    assert!(!checked.permits_atomic_establishment());
    drop(other);
    assert!(checked.permits_atomic_establishment());
    drop(checked);
    assert!(ledger.is_empty());
    Ok(())
}

#[test]
fn rejected_create_break_releases_preflight_authority() -> Result<(), DriverError> {
    use crate::irp::{CreateSharingCheck, OplockCreatePolicy};
    use crate::request::create::CreateOplockPlan;
    let ledger = FileControlBlockLedger::try_new()?;
    let node = NodeId::Directory(DirectoryNodeId::ROOT);
    for (status, expected) in [
        (
            wdk_sys::STATUS_CANCELLED,
            DriverError::OplockFailure(wdk_sys::STATUS_CANCELLED),
        ),
        (
            wdk_sys::STATUS_PENDING,
            DriverError::InternalInvariantViolation,
        ),
        (
            wdk_sys::STATUS_OPLOCK_BREAK_IN_PROGRESS,
            DriverError::InternalInvariantViolation,
        ),
    ] {
        let plan = CreateOplockPlan {
            node,
            policy: OplockCreatePolicy::Ordinary,
            sharing: CreateSharingCheck::Conflict,
        };
        let (exclusion, _) = ledger.acquire_node_oplock_mutation(node)?;
        assert_eq!(plan.checked(status, exclusion).err(), Some(expected));
        assert!(ledger.is_empty());
    }
    Ok(())
}

#[test]
fn handle_deletion_requires_delete_authority_for_delete_on_close() {
    assert_eq!(
        HandleDeletion::from_create(
            CreateDeletion::DeleteOnClose,
            DeleteAccess::Denied,
            FileAttributesWriteAccess::Denied,
        ),
        Err(DriverError::AccessDenied)
    );
    assert_eq!(
        HandleDeletion::from_create(
            CreateDeletion::DeleteOnClose,
            DeleteAccess::Granted,
            FileAttributesWriteAccess::Granted,
        ),
        Ok(HandleDeletion::DeleteOnClose {
            file_attributes_write_access: FileAttributesWriteAccess::Granted,
        })
    );
    assert_eq!(
        HandleDeletion::from_create(
            CreateDeletion::Retain,
            DeleteAccess::Denied,
            FileAttributesWriteAccess::Granted,
        ),
        Ok(HandleDeletion::Retain {
            delete_access: DeleteAccess::Denied,
            file_attributes_write_access: FileAttributesWriteAccess::Granted,
        })
    );
}

#[test]
fn pending_file_deletion_requires_a_namespace_link() {
    assert_eq!(
        super::PendingFileDeletion::try_from_disposition(&OpenedLocation::Root),
        Err(DriverError::CannotDelete)
    );
    assert_eq!(
        crate::metadata::WindowsFileId::from_u64(16).and_then(|file_id| {
            super::PendingFileDeletion::try_from_disposition(&OpenedLocation::FileReference(
                file_id,
            ))
        }),
        Err(DriverError::CannotDelete)
    );
}
