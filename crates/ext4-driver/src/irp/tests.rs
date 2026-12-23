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
use core::ffi::c_void;

use crate::kernel::name_expression::NameCase;
use ext4_core::FileOffset;
use wdk_sys::{STATUS_ACCESS_DENIED, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED};

use super::{
    ActiveFileObject, CREATE_DISPOSITION_SHIFT, CreateAccessCheck, CreateAction, CreateCompletion,
    CreateDisposition, CreateNameInterpretation, CreateReparsePointMode,
    CreateSymlinkReparseBuffer, CreateSynchronizationMode, CreateTargetRequirement,
    CreateTargetSelection, CreateTransferBuffering, CurrentIrpStackLocation, DataIoKind,
    DesiredAccess, DirectoryChangeFilter, DirectoryControlMinorFunction, DirectoryCursorPosition,
    DirectoryEntryEmission, DirectoryInformationClass, DirectoryNotifyInformationClass,
    DirectoryWatchScope, DispatchTarget, EaCursorPosition, EaEntryEmission, EaEntryIndex,
    FILE_OPEN_DISPOSITION, FILE_OPEN_IF_DISPOSITION, FILE_OVERWRITE_DISPOSITION,
    FILE_OVERWRITE_IF_DISPOSITION, FILE_SHARE_ACCESS_MASK, FILE_SUPERSEDE_DISPOSITION,
    FileSystemControlMinorFunction, FsControlCode, InformationLength, IrpBufferLength,
    IrpCompletion, KernelIrp, OplockControlAction, OplockCreatePolicy, OwnedIrp,
    QueryFileInformationClass, QueryVolumeInformationClass, ReadStartingPoint, ReceivedIrp,
    RegularFileWriteAccess, SetFileOperation, SetVolumeInformationClass, ShareAccess,
    WriteStartingPoint,
};
use crate::kernel::status::DriverError;
use crate::state::{KernelDevice, KernelFileObject, WriteCommitment};

/// IRP_MN_MOUNT_VOLUME as a stack-location minor function byte.
const MOUNT_VOLUME_MINOR: wdk_sys::UCHAR = 1;

#[test]
fn scan_lifetime_rejects_user_origin_before_file_object_access() -> Result<(), DriverError> {
    let mut device = wdk_sys::DEVICE_OBJECT::default();
    let mut irp = wdk_sys::IRP {
        RequestorMode: 1,
        ..wdk_sys::IRP::default()
    };
    let mut received = received_irp_fixture(&mut device, &mut irp)?;
    assert_eq!(
        received.with_active(crate::request::file_info::set_purge_failure_mode),
        Err(DriverError::AccessDenied)
    );
    Ok(())
}

/// Binds one live stack-local device fixture to the raw WDK boundary.
#[expect(
    unsafe_code,
    reason = "the fixture wraps a test-owned DEVICE_OBJECT as the raw kernel device handle that production code consumes"
)]
fn kernel_device_fixture(device: &mut wdk_sys::DEVICE_OBJECT) -> Option<KernelDevice> {
    unsafe {
        // SAFETY: The caller's mutable fixture outlives every returned use in these tests.
        KernelDevice::from_raw(core::ptr::from_mut(device))
    }
}

/// Binds one live stack-local IRP fixture to the private completion boundary.
#[expect(
    unsafe_code,
    reason = "the fixture wraps a test-owned IRP as the raw kernel IRP handle that production code consumes"
)]
fn kernel_irp_fixture(irp: &mut wdk_sys::IRP) -> Option<KernelIrp> {
    unsafe {
        // SAFETY: The caller's mutable fixture outlives every returned use in these tests.
        KernelIrp::from_raw(core::ptr::from_mut(irp))
    }
}

/// Creates a received IRP from live stack-local device and IRP fixtures.
/// # Errors
///
/// Returns invalid parameter when either fixture cannot cross the raw dispatch boundary.
#[expect(
    unsafe_code,
    reason = "the fixture builds the raw dispatch pair that production dispatch receives from the I/O Manager"
)]
fn received_irp_fixture(
    device: &mut wdk_sys::DEVICE_OBJECT,
    irp: &mut wdk_sys::IRP,
) -> Result<ReceivedIrp, DriverError> {
    unsafe {
        // SAFETY: Both mutable fixtures remain live for the returned owner in the caller.
        ReceivedIrp::decode(core::ptr::from_mut(device), core::ptr::from_mut(irp))
    }
}

/// Creates test completion ownership from live stack-local fixtures.
#[expect(
    unsafe_code,
    reason = "the fixture grants completion ownership of a test-owned IRP, which production code accepts only from raw dispatch"
)]
fn owned_irp_fixture(device: KernelDevice, irp: &mut wdk_sys::IRP) -> Option<OwnedIrp> {
    unsafe {
        // SAFETY: The test fixture provides exclusive completion ownership until consumption.
        OwnedIrp::from_test_raw(device, core::ptr::from_mut(irp))
    }
}

use core::ptr::NonNull;

/// Reads the active IRP status union arm.
#[expect(
    unsafe_code,
    reason = "the IRP status is the Status arm of the IoStatus C union, which tests read after completion wrote it"
)]
pub(super) fn irp_status(irp: &wdk_sys::IRP) -> wdk_sys::NTSTATUS {
    unsafe {
        // SAFETY: Tests read the status arm after initializing or writing
        // it through IRP completion helpers.
        irp.IoStatus.__bindgen_anon_1.Status
    }
}

#[test]
#[expect(
    unsafe_code,
    reason = "the fixture retains each device, FILE_OBJECT, stack and exclusively owned IRP through notification"
)]
#[expect(
    clippy::expect_used,
    reason = "terminal admission requires a prepared finalization pool and a captured IRP with a live file object"
)]
fn context_free_close_completes_and_cleanup_returns_the_irp_to_its_caller()
-> Result<(), DriverError> {
    use crate::request::admission::{AdmittedRequest, admit_owned};

    let mut raw_device = wdk_sys::DEVICE_OBJECT::default();
    let device = kernel_device_fixture(&mut raw_device).expect("fixture device is live");
    let mut target = super::reactor::ReactorTarget::ControlDevice(
        crate::administration::ControlCatalog::empty(),
    );
    let mut finalization = crate::request::operation::prepare_finalization()
        .expect("the fixture prepares a finalization reserve before dispatching close");
    for flags in [0, wdk_sys::FO_CLEANUP_COMPLETE, wdk_sys::FO_VOLUME_OPEN] {
        let mut file = wdk_sys::FILE_OBJECT {
            Flags: flags,
            ..wdk_sys::FILE_OBJECT::default()
        };
        for (major, file_present) in [
            (super::DispatchMajor::Close, false),
            (super::DispatchMajor::Close, true),
            (super::DispatchMajor::Cleanup, true),
        ] {
            let mut stack = wdk_sys::IO_STACK_LOCATION {
                MajorFunction: u8::try_from(major.table_index()).expect("major fits the ABI"),
                FileObject: if file_present {
                    core::ptr::from_mut(&mut file)
                } else {
                    core::ptr::null_mut()
                },
                ..wdk_sys::IO_STACK_LOCATION::default()
            };
            let mut irp = wdk_sys::IRP::default();
            irp.IoStatus.__bindgen_anon_1.Status = wdk_sys::STATUS_PENDING;
            irp.Tail
                .Overlay
                .__bindgen_anon_2
                .__bindgen_anon_1
                .CurrentStackLocation = core::ptr::from_mut(&mut stack);
            let received = unsafe {
                // SAFETY: Local device and IRP storage outlive this request's unique owner.
                ReceivedIrp::decode(device.as_ptr(), core::ptr::from_mut(&mut irp))
            }
            .expect("the fixture supplies a live device and IRP");
            let captured = super::PendingIrp::capture(received, major);
            if !file_present {
                assert_eq!(captured.err(), Some(STATUS_INVALID_PARAMETER));
                assert_eq!(irp_status(&irp), STATUS_INVALID_PARAMETER);
                continue;
            }
            let pending =
                captured.expect("terminal requests retain the file object through capture");
            let raw = pending.publish();
            let owned = unsafe {
                // SAFETY: This fixture is the sole queue owner and reclaims its published IRP once.
                OwnedIrp::from_queued_raw(device, raw)
            };
            let admitted = admit_owned(
                owned,
                &mut target,
                crate::kernel::operational_trace::OperationalTrace::host_test(),
                &mut finalization,
            );
            let (completion, expected) = if major == super::DispatchMajor::Cleanup {
                let failure = admitted.expect_err("cleanup requires a handle context");
                let (error, owned) = failure.into_parts();
                assert_eq!(error, DriverError::InvalidParameter);
                assert_eq!(irp_status(&irp), wdk_sys::STATUS_PENDING);
                (owned.prepare_result(Err(error)), STATUS_INVALID_PARAMETER)
            } else {
                let Ok(AdmittedRequest::Complete(completion)) = admitted else {
                    return Err(DriverError::InternalInvariantViolation);
                };
                (completion, wdk_sys::STATUS_SUCCESS)
            };
            assert_eq!(irp_status(&irp), expected);
            assert_eq!(completion.notify(), expected);
            assert_eq!(irp_status(&irp), expected);
            assert!(file.FsContext.is_null() && file.FsContext2.is_null());
        }
    }
    Ok(())
}

#[test]
#[expect(
    unsafe_code,
    reason = "joined threads access disjoint fields of one retained local IRP"
)]
fn completion_status_coexists_with_independent_cancel_writes() {
    use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
    use std::sync::Barrier;

    let mut irp = wdk_sys::IRP::default();
    let pointer = AtomicPtr::new(core::ptr::addr_of_mut!(irp));
    let kernel_irp = unsafe {
        // SAFETY: This local IRP stays live and unmoved until the scoped writer joins. The test
        // owns terminal fields; the other thread owns only the Cancel flag, like IoCancelIrp.
        KernelIrp::from_raw(pointer.load(Ordering::Relaxed))
    };
    let Some(kernel_irp) = kernel_irp else {
        return;
    };
    let information = InformationLength::from_usize(37);
    assert!(information.is_ok());
    let Ok(information) = information else {
        return;
    };
    let started = Barrier::new(2);
    let finished = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            started.wait();
            loop {
                unsafe {
                    // SAFETY: The scoped thread is the sole writer of this retained Cancel byte.
                    // Status publication borrows only IoStatus; no whole-IRP reference is live.
                    (*pointer.load(Ordering::Relaxed)).Cancel = 1;
                }
                if finished.load(Ordering::Acquire) {
                    break;
                }
            }
        });
        started.wait();
        for _ in 0..1024 {
            kernel_irp.write_status_block(IrpCompletion::with_information(information));
        }
        finished.store(true, Ordering::Release);
        assert!(writer.join().is_ok());
    });
    assert_eq!(irp_status(&irp), wdk_sys::STATUS_SUCCESS);
    assert_eq!(irp.IoStatus.Information, 37);
    assert_eq!(irp.Cancel, 1);
}

/// Builds a stack view from a live fixture in the same `Result` chain as the decoder.
///
/// # Errors
/// The mutable reference is already non-null. Only the subsequent stack decoder can fail.
fn current_stack_fixture(
    stack: &mut wdk_sys::IO_STACK_LOCATION,
) -> Result<CurrentIrpStackLocation<'_>, DriverError> {
    Ok(CurrentIrpStackLocation {
        stack: NonNull::from(stack),
        owner: core::marker::PhantomData,
    })
}

#[test]
fn associated_data_requests_use_their_bounded_mdl() -> Result<(), DriverError> {
    let mut device = wdk_sys::DEVICE_OBJECT::default();
    let mut master = wdk_sys::IRP::default();
    let mut bytes = [0_u8; 16];
    let expected = NonNull::from(&mut bytes).cast::<u8>();
    let mut mdl = wdk_sys::MDL {
        MdlFlags: i16::try_from(wdk_sys::MDL_MAPPED_TO_SYSTEM_VA)
            .map_err(|_| DriverError::InvalidParameter)?,
        ByteCount: 16,
        MappedSystemVa: expected.as_ptr().cast(),
        ..wdk_sys::MDL::default()
    };
    let mut irp = wdk_sys::IRP {
        Flags: wdk_sys::IRP_ASSOCIATED_IRP,
        MdlAddress: core::ptr::addr_of_mut!(mdl),
        ..wdk_sys::IRP::default()
    };
    irp.AssociatedIrp.MasterIrp = core::ptr::addr_of_mut!(master);
    let mut received = received_irp_fixture(&mut device, &mut irp)?;
    received.with_active(|active| -> Result<(), DriverError> {
        let length = IrpBufferLength::from_ulong(16)?;
        assert_eq!(active.data_input_address(length)?, expected);
        assert_eq!(active.data_output_address(length)?, expected);
        let excess = IrpBufferLength::from_ulong(17)?;
        assert_eq!(
            active.data_input_address(excess),
            Err(DriverError::InvalidParameter)
        );
        assert_eq!(
            active.data_output_address(excess),
            Err(DriverError::InvalidParameter)
        );
        Ok(())
    })
}

#[test]
fn data_without_mdl_requires_the_buffered_union_arm() -> Result<(), DriverError> {
    let mut device = wdk_sys::DEVICE_OBJECT::default();
    let mut master = wdk_sys::IRP::default();
    let mut bytes = [0_u8; 16];
    let expected = NonNull::from(&mut bytes).cast::<u8>();
    for (flags, accepted) in [
        (wdk_sys::IRP_BUFFERED_IO, true),
        (0, false),
        (wdk_sys::IRP_ASSOCIATED_IRP, false),
        (
            wdk_sys::IRP_BUFFERED_IO | wdk_sys::IRP_ASSOCIATED_IRP,
            false,
        ),
    ] {
        let mut irp = wdk_sys::IRP {
            Flags: flags,
            ..wdk_sys::IRP::default()
        };
        if flags & wdk_sys::IRP_ASSOCIATED_IRP == 0 {
            irp.AssociatedIrp.SystemBuffer = expected.as_ptr().cast();
        } else {
            irp.AssociatedIrp.MasterIrp = core::ptr::addr_of_mut!(master);
        }
        let mut received = received_irp_fixture(&mut device, &mut irp)?;
        received.with_active(|active| -> Result<(), DriverError> {
            let length = IrpBufferLength::from_ulong(16)?;
            let expected = if accepted {
                Ok(expected)
            } else {
                Err(DriverError::InvalidParameter)
            };
            assert_eq!(active.data_input_address(length), expected);
            assert_eq!(active.data_output_address(length), expected);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
#[expect(
    unsafe_code,
    reason = "joined native copies share opaque UnsafeCell storage; Rust only borrows independent snapshots"
)]
fn requestor_copies_preserve_windows_during_native_updates() {
    use core::{
        cell::UnsafeCell,
        sync::atomic::{AtomicPtr, Ordering},
    };
    use std::sync::Barrier;

    let shared = UnsafeCell::new([0xE7_u8; 65]);
    let address = AtomicPtr::new(shared.get().cast::<u8>());
    let start = Barrier::new(2);
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            start.wait();
            // A finite writer always joins, including when an assertion in the reader fails.
            for _ in 0..1024 {
                for source in [[0x55_u8; 64], [0xAA; 64]] {
                    unsafe {
                        // SAFETY: The scope retains this 64-byte mapping in UnsafeCell and the
                        // independent source through the native shared-memory copy. No Rust
                        // reference to the mapped bytes exists during either thread's access.
                        crate::kernel::ffi::RtlCopyVolatileMemory(
                            address.load(Ordering::Relaxed).cast(),
                            source.as_ptr().cast(),
                            source.len(),
                        );
                    }
                }
            }
        });
        start.wait();
        for _ in 0..1024 {
            let mapping = NonNull::new(address.load(Ordering::Relaxed));
            let mut snapshot = [0_u8; 64];
            let copied = unsafe {
                // SAFETY: The joined scope retains the mapping; the snapshot is disjoint and
                // uniquely borrowed. The native copy permits the writer's concurrent changes.
                super::copy_requestor_input_window(mapping, 64, 0, &mut snapshot)
            };
            assert_eq!(copied, Ok(()));
            // The copy need not observe one coherent version of the whole shared window.
            assert!(
                snapshot
                    .iter()
                    .all(|byte| matches!(byte, 0xE7 | 0x55 | 0xAA | 0x3C))
            );
            let published = unsafe {
                // SAFETY: The live checked mapping and this independent immutable source do
                // not overlap; native publication may race with the external writer.
                super::copy_requestor_output_window(mapping, 64, 8, &[0x3C; 16])
            };
            assert_eq!(published, Ok(()));
            let rejected = unsafe {
                // SAFETY: The mapping remains live; this request exceeds only its declared
                // window. Rejection must precede any native write to the adjacent guard byte.
                super::copy_requestor_output_window(mapping, 64, 64, &[1])
            };
            assert_eq!(rejected, Err(DriverError::InternalInvariantViolation));
        }
        assert!(writer.join().is_ok());
    });
    assert_eq!(shared.into_inner().last(), Some(&0xE7));
}

#[test]
fn buffered_output_initializes_only_its_declared_range_before_borrow() {
    let mut storage = [0xA5_u8; 17];
    let mut device = wdk_sys::DEVICE_OBJECT::default();
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        MajorFunction: u8::try_from(wdk_sys::IRP_MJ_QUERY_INFORMATION).unwrap_or(u8::MAX),
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    stack.Parameters.QueryFile.Length = 13;
    let mut irp = wdk_sys::IRP::default();
    irp.AssociatedIrp.SystemBuffer = storage.as_mut_ptr().cast();
    irp.Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = core::ptr::addr_of_mut!(stack);
    let received = received_irp_fixture(&mut device, &mut irp);
    assert!(received.is_ok());
    let Ok(mut received) = received else {
        return;
    };
    received.with_active(|active| {
        let length = IrpBufferLength::from_ulong(13);
        assert!(length.is_ok());
        let Ok(length) = length else {
            return;
        };
        let output = active.buffered_output(length);
        assert!(output.is_ok());
        let Ok(output) = output else {
            return;
        };
        assert!(output.iter().all(|byte| *byte == 0));
        output.fill(0x3C);
    });
    assert!(
        storage
            .get(..13)
            .is_some_and(|bytes| bytes.iter().all(|byte| *byte == 0x3C))
    );
    assert!(
        storage
            .get(13..)
            .is_some_and(|bytes| bytes.iter().all(|byte| *byte == 0xA5))
    );
}

#[test]
fn buffered_create_borrows_the_captured_ea_input() -> Result<(), DriverError> {
    let mut storage = [0_u8, 0, 0, 0, 0, 1, 1, 0, b'a', 0, b'v'];
    let mut device = wdk_sys::DEVICE_OBJECT::default();
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        MajorFunction: u8::try_from(wdk_sys::IRP_MJ_CREATE)
            .map_err(|_| DriverError::InvalidParameter)?,
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    stack.Parameters.Create.EaLength = 11;
    let mut irp = wdk_sys::IRP::default();
    irp.AssociatedIrp.SystemBuffer = storage.as_mut_ptr().cast();
    irp.Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = core::ptr::addr_of_mut!(stack);
    let mut received = received_irp_fixture(&mut device, &mut irp)?;
    received.with_active(|active| -> Result<(), DriverError> {
        assert_eq!(
            active.buffered_input(IrpBufferLength::from_ulong(11)?)?,
            &[0, 0, 0, 0, 0, 1, 1, 0, b'a', 0, b'v']
        );
        assert_eq!(
            active.buffered_output(IrpBufferLength::from_ulong(1)?),
            Err(DriverError::BufferTooSmall)
        );
        Ok(())
    })
}

#[test]
fn buffered_control_keeps_input_initialization_and_output_capacity_distinct()
-> Result<(), DriverError> {
    let mut storage = [0xA5_u8; 17];
    let mut device = wdk_sys::DEVICE_OBJECT::default();
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        MajorFunction: u8::try_from(wdk_sys::IRP_MJ_DEVICE_CONTROL)
            .map_err(|_| DriverError::InvalidParameter)?,
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    stack.Parameters.DeviceIoControl = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_17 {
        OutputBufferLength: 13,
        InputBufferLength: 4,
        IoControlCode: ext4_security::QUERY_IDENTITY_IOCTL,
        Type3InputBuffer: core::ptr::null_mut(),
        ..Default::default()
    };
    let mut irp = wdk_sys::IRP::default();
    irp.AssociatedIrp.SystemBuffer = storage.as_mut_ptr().cast();
    irp.Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = core::ptr::addr_of_mut!(stack);
    let mut received = received_irp_fixture(&mut device, &mut irp)?;
    received.with_active(|active| -> Result<(), DriverError> {
        assert_eq!(
            active.buffered_input(IrpBufferLength::from_ulong(4)?)?,
            &[0xA5; 4]
        );
        assert_eq!(
            active.buffered_input(IrpBufferLength::from_ulong(5)?),
            Err(DriverError::BufferTooSmall)
        );
        assert_eq!(
            active.buffered_output(IrpBufferLength::from_ulong(14)?),
            Err(DriverError::BufferTooSmall)
        );
        let output = active.buffered_output(IrpBufferLength::from_ulong(8)?)?;
        assert_eq!(output, &[0; 8]);
        output.fill(0x3C);
        Ok(())
    })?;
    assert_eq!(storage.get(..8), Some([0x3C; 8].as_slice()));
    assert_eq!(storage.get(8..), Some([0xA5; 9].as_slice()));
    Ok(())
}

#[test]
fn buffered_prefixes_normalize_empty_and_reject_nonempty_null_storage() -> Result<(), DriverError> {
    let mut device = wdk_sys::DEVICE_OBJECT::default();
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        MajorFunction: u8::try_from(wdk_sys::IRP_MJ_DEVICE_CONTROL)
            .map_err(|_| DriverError::InvalidParameter)?,
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    stack.Parameters.DeviceIoControl.IoControlCode = ext4_security::QUERY_IDENTITY_IOCTL;
    stack.Parameters.DeviceIoControl.InputBufferLength = 1;
    stack.Parameters.DeviceIoControl.OutputBufferLength = 1;
    let mut irp = wdk_sys::IRP::default();
    irp.Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = core::ptr::addr_of_mut!(stack);
    let mut received = received_irp_fixture(&mut device, &mut irp)?;
    received.with_active(|active| -> Result<(), DriverError> {
        assert!(
            active
                .buffered_input(IrpBufferLength::from_ulong(0)?)?
                .is_empty()
        );
        assert!(
            active
                .buffered_output(IrpBufferLength::from_ulong(0)?)?
                .is_empty()
        );
        assert_eq!(
            active.buffered_input(IrpBufferLength::from_ulong(1)?),
            Err(DriverError::InvalidParameter)
        );
        assert_eq!(
            active.buffered_output(IrpBufferLength::from_ulong(1)?),
            Err(DriverError::InvalidParameter)
        );
        Ok(())
    })
}

#[test]
fn buffered_access_rejects_other_native_buffer_protocols() -> Result<(), DriverError> {
    for method in [2, 3] {
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            MajorFunction: u8::try_from(wdk_sys::IRP_MJ_DEVICE_CONTROL)
                .map_err(|_| DriverError::InvalidParameter)?,
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        stack.Parameters.DeviceIoControl.IoControlCode =
            (ext4_security::QUERY_IDENTITY_IOCTL & !3) | method;
        stack.Parameters.DeviceIoControl.InputBufferLength = 1;
        stack.Parameters.DeviceIoControl.OutputBufferLength = 1;
        let mut irp = wdk_sys::IRP::default();
        irp.Tail
            .Overlay
            .__bindgen_anon_2
            .__bindgen_anon_1
            .CurrentStackLocation = core::ptr::addr_of_mut!(stack);
        let mut received = received_irp_fixture(&mut device, &mut irp)?;
        received.with_active(|active| -> Result<(), DriverError> {
            assert_eq!(
                active.buffered_input(IrpBufferLength::from_ulong(1)?),
                Err(DriverError::InvalidDeviceRequest)
            );
            assert_eq!(
                active.buffered_output(IrpBufferLength::from_ulong(1)?),
                Err(DriverError::InvalidDeviceRequest)
            );
            Ok(())
        })?;
    }
    let mut device = wdk_sys::DEVICE_OBJECT::default();
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        MajorFunction: u8::try_from(wdk_sys::IRP_MJ_FILE_SYSTEM_CONTROL)
            .map_err(|_| DriverError::InvalidParameter)?,
        MinorFunction: MOUNT_VOLUME_MINOR,
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    let mut irp = wdk_sys::IRP::default();
    irp.Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = core::ptr::addr_of_mut!(stack);
    let mut received = received_irp_fixture(&mut device, &mut irp)?;
    received.with_active(|active| -> Result<(), DriverError> {
        assert_eq!(
            active.buffered_output(IrpBufferLength::from_ulong(1)?),
            Err(DriverError::InvalidDeviceRequest)
        );
        Ok(())
    })
}

#[test]
fn all_information_publication_preserves_upstream_fields() {
    let mut output = [0xA5_u8; 120];
    let source = [0x3C_u8; 108];
    let mut device_storage = wdk_sys::DEVICE_OBJECT::default();
    let device = kernel_device_fixture(&mut device_storage);
    assert!(device.is_some());
    let Some(device) = device else {
        return;
    };
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut file_object = wdk_sys::FILE_OBJECT::default();
    stack.FileObject = core::ptr::from_mut(&mut file_object);
    stack.Parameters.QueryFile = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_9 {
        Length: 120,
        FileInformationClass: wdk_sys::_FILE_INFORMATION_CLASS::FileAllInformation,
        ..Default::default()
    };
    let mut irp = wdk_sys::IRP::default();
    irp.AssociatedIrp.SystemBuffer = output.as_mut_ptr().cast();
    irp.Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = core::ptr::from_mut(&mut stack);
    let mut active = super::ActiveIrp {
        device,
        irp: NonNull::from(&mut irp),
        owner: core::marker::PhantomData,
    };
    assert_eq!(active.publish_all_file_information(&source), Ok(()));
    assert!(
        output
            .get(..76)
            .is_some_and(|bytes| bytes.iter().all(|byte| *byte == 0x3C))
    );
    assert_eq!(output.get(76..80), Some([0xA5; 4].as_slice()));
    assert_eq!(output.get(80..88), Some([0x3C; 8].as_slice()));
    assert_eq!(output.get(88..96), Some([0xA5; 8].as_slice()));
    assert_eq!(output.get(96..108), Some([0x3C; 12].as_slice()));
    assert_eq!(output.get(108..), Some([0xA5; 12].as_slice()));
    let previous = output;
    assert_eq!(
        active.publish_all_file_information(&[0; 99]),
        Err(DriverError::InvalidBufferSize)
    );
    assert_eq!(output, previous);
    stack.Parameters.QueryFile = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_9 {
        Length: 103,
        FileInformationClass: wdk_sys::_FILE_INFORMATION_CLASS::FileAllInformation,
        ..Default::default()
    };
    assert_eq!(
        current_stack_fixture(&mut stack)
            .and_then(|current| current.query_file())
            .map(|query| query.length().as_usize()),
        Ok(103),
    );
    assert_eq!(
        active.publish_all_file_information(&source),
        Err(DriverError::InfoLengthMismatch)
    );
    assert_eq!(output, previous);
}

#[test]
#[expect(
    unsafe_code,
    reason = "the test passes null raw device and IRP pointers to dispatch admission to observe their rejection"
)]
fn null_dispatch_target_is_invalid_parameter() {
    let mut device = wdk_sys::DEVICE_OBJECT::default();
    let mut irp = wdk_sys::IRP::default();
    assert_eq!(
        unsafe {
            // SAFETY: The non-null fixture IRP remains live; the null device is rejected.
            DispatchTarget::decode(core::ptr::null_mut(), core::ptr::from_mut(&mut irp))
        }
        .err()
        .map(crate::kernel::status::DriverError::ntstatus),
        Some(STATUS_INVALID_PARAMETER)
    );
    assert_eq!(
        unsafe {
            // SAFETY: The non-null fixture device remains live; the null IRP is rejected.
            DispatchTarget::decode(core::ptr::from_mut(&mut device), core::ptr::null_mut())
        }
        .err()
        .map(crate::kernel::status::DriverError::ntstatus),
        Some(STATUS_INVALID_PARAMETER)
    );
}

#[test]
fn decoded_dispatch_target_preserves_pointers() {
    let mut device = wdk_sys::DEVICE_OBJECT::default();
    let mut irp = wdk_sys::IRP::default();
    let device_pointer = core::ptr::from_mut(&mut device);
    let decoded = received_irp_fixture(&mut device, &mut irp);
    assert!(decoded.is_ok());
    if let Ok(received) = decoded {
        assert_eq!(received.device().as_ptr(), device_pointer);
    }
}

#[test]
#[expect(
    unsafe_code,
    reason = "the test reads the IoStatus union arm that completion just wrote"
)]
fn irp_completion_writes_status_and_information_together() {
    let mut irp = wdk_sys::IRP::default();
    let kernel_irp = kernel_irp_fixture(&mut irp);
    assert!(kernel_irp.is_some());
    let information = InformationLength::from_usize(128);
    assert!(information.is_ok());
    if let (Some(kernel_irp), Ok(information)) = (kernel_irp, information) {
        kernel_irp.write_status_block(IrpCompletion::with_information(information));
    }

    assert_eq!(
        unsafe {
            // SAFETY: `write_status_block` just wrote the active Status union arm.
            irp.IoStatus.__bindgen_anon_1.Status
        },
        wdk_sys::STATUS_SUCCESS
    );
    assert_eq!(irp.IoStatus.Information, 128);
}

#[test]
#[expect(
    unsafe_code,
    reason = "the test reads the IoStatus union arm that failed completion just wrote"
)]
fn failed_irp_completion_writes_zero_information() {
    let mut irp = wdk_sys::IRP::default();
    irp.IoStatus.Information = 128;
    let kernel_irp = kernel_irp_fixture(&mut irp);
    assert!(kernel_irp.is_some());
    if let Some(kernel_irp) = kernel_irp {
        kernel_irp.write_status_block(IrpCompletion::from_error(
            crate::kernel::status::DriverError::InvalidParameter,
        ));
    }

    assert_eq!(
        unsafe {
            // SAFETY: `write_status_block` just wrote the active Status union arm.
            irp.IoStatus.__bindgen_anon_1.Status
        },
        STATUS_INVALID_PARAMETER
    );
    assert_eq!(irp.IoStatus.Information, 0);
}

#[test]
fn committed_failure_preserves_information() {
    let completion = IrpCompletion::from_usize(4096);
    assert!(completion.is_ok());
    if let Ok(completion) = completion {
        let failed =
            completion.committed_failure(crate::kernel::status::DriverError::CacheManagerFailure(
                wdk_sys::STATUS_IO_DEVICE_ERROR,
            ));
        assert_eq!(failed.status(), wdk_sys::STATUS_IO_DEVICE_ERROR);
        assert_eq!(failed.information().as_ulong_ptr(), 4096);
    }
}

#[test]
fn create_reparse_buffer_rejects_empty_allocation() {
    assert_eq!(
        CreateSymlinkReparseBuffer::try_pack_exact(0, |_| Ok(0)).err(),
        Some(crate::kernel::status::DriverError::InvalidBufferSize)
    );
}

#[test]
fn create_symlink_reparse_buffer_seals_only_exact_matching_wire_data() {
    const VALID: [u8; 22] = [
        0x0C, 0x00, 0x00, 0xA0, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00,
    ];
    let invalid_tag = CreateSymlinkReparseBuffer::try_pack_exact(VALID.len(), |output| {
        crate::memory::copy_exact(output, &VALID)?;
        if let Some(tag) = output.first_mut() {
            *tag = 0;
        }
        Ok(VALID.len())
    });
    assert_eq!(
        invalid_tag.err(),
        Some(crate::kernel::status::DriverError::InternalInvariantViolation)
    );
    let invalid_declared_length =
        CreateSymlinkReparseBuffer::try_pack_exact(VALID.len(), |output| {
            crate::memory::copy_exact(output, &VALID)?;
            if let Some(length) = output.get_mut(4) {
                *length = 0;
            }
            Ok(VALID.len())
        });
    assert_eq!(
        invalid_declared_length.err(),
        Some(crate::kernel::status::DriverError::InternalInvariantViolation)
    );
    let incomplete_write = CreateSymlinkReparseBuffer::try_pack_exact(VALID.len(), |output| {
        crate::memory::copy_exact(output, &VALID)?;
        Ok(VALID.len() - 1)
    });
    assert_eq!(
        incomplete_write.err(),
        Some(crate::kernel::status::DriverError::InternalInvariantViolation)
    );
}

#[test]
#[expect(
    unsafe_code,
    reason = "the test reads the IRP tail overlay and reclaims the auxiliary buffer that create completion published as a raw pointer"
)]
fn create_reparse_completion_transfers_exact_auxiliary_buffer() {
    const EXPECTED: [u8; 22] = [
        0x0C, 0x00, 0x00, 0xA0, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00,
    ];

    let mut device_object = wdk_sys::DEVICE_OBJECT::default();
    let device = kernel_device_fixture(&mut device_object);
    assert!(device.is_some());
    let Some(device) = device else {
        return;
    };
    let mut irp = wdk_sys::IRP::default();
    let owned = owned_irp_fixture(device, &mut irp);
    assert!(owned.is_some());
    let Some(owned) = owned else {
        return;
    };

    let buffer = CreateSymlinkReparseBuffer::try_pack_exact(EXPECTED.len(), |output| {
        crate::memory::copy_exact(output, &EXPECTED)?;
        Ok(EXPECTED.len())
    });
    assert!(buffer.is_ok());
    let mut completion_status = None;
    if let Ok(buffer) = buffer {
        completion_status = Some(
            owned
                .prepare_create_result(Ok(CreateCompletion::ReparseSymlink(buffer)))
                .notify(),
        );
    }

    let auxiliary = unsafe {
        // SAFETY: The create reparse completion selected and initialized the
        // active IRP tail overlay immediately above.
        irp.Tail.Overlay.AuxiliaryBuffer
    };
    let reclaimed = NonNull::new(auxiliary).map(|auxiliary| {
        let allocation =
            core::ptr::slice_from_raw_parts_mut(auxiliary.as_ptr().cast::<u8>(), EXPECTED.len());
        unsafe {
            // SAFETY: `prepare_create_result` obtained this pointer from one
            // `Box<[u8]>` of exactly `EXPECTED.len()` bytes. Unit tests do not
            // invoke the I/O Manager, so this reconstruction is its sole owner.
            Box::from_raw(allocation)
        }
    });
    irp.Tail.Overlay.AuxiliaryBuffer = core::ptr::null_mut();

    assert_eq!(completion_status, Some(wdk_sys::STATUS_REPARSE));
    assert_eq!(irp_status(&irp), wdk_sys::STATUS_REPARSE);
    assert_eq!(
        irp.IoStatus.Information,
        wdk_sys::ULONG_PTR::from(wdk_sys::IO_REPARSE_TAG_SYMLINK)
    );
    assert_eq!(reclaimed.as_deref(), Some(EXPECTED.as_slice()));
}

#[test]
#[expect(
    unsafe_code,
    reason = "the live fixture reads the tail union to check that completing a handle installed no auxiliary reparse buffer"
)]
fn create_handle_completion_publishes_exact_action() {
    for (action, expected) in [
        (CreateAction::Opened, wdk_sys::FILE_OPENED),
        (CreateAction::Created, wdk_sys::FILE_CREATED),
        (CreateAction::TargetExists, wdk_sys::FILE_EXISTS),
        (
            CreateAction::TargetDoesNotExist,
            wdk_sys::FILE_DOES_NOT_EXIST,
        ),
    ] {
        let mut device_object = wdk_sys::DEVICE_OBJECT::default();
        let device = kernel_device_fixture(&mut device_object);
        assert!(device.is_some());
        let Some(device) = device else {
            return;
        };
        let mut irp = wdk_sys::IRP::default();
        let mut state = wdk_sys::ACCESS_STATE {
            RemainingDesiredAccess: wdk_sys::MAXIMUM_ALLOWED,
            ..Default::default()
        };
        let mut context = wdk_sys::IO_SECURITY_CONTEXT {
            AccessState: core::ptr::from_mut(&mut state),
            ..Default::default()
        };
        let mut stack = wdk_sys::IO_STACK_LOCATION::default();
        stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
            SecurityContext: core::ptr::from_mut(&mut context),
            ..Default::default()
        };
        irp.Tail
            .Overlay
            .__bindgen_anon_2
            .__bindgen_anon_1
            .CurrentStackLocation = core::ptr::from_mut(&mut stack);
        let grant = super::GrantedAccess::from_authorized(
            wdk_sys::DELETE,
            super::ValidDataLengthAccess::Denied,
            super::NamespaceReplacementAccess::CheckDescriptor,
        );
        let owned = owned_irp_fixture(device, &mut irp);
        assert!(owned.is_some());
        let Some(owned) = owned else {
            return;
        };

        assert_eq!(
            owned
                .prepare_create_result(Ok(CreateCompletion::Handle(action, grant)))
                .notify(),
            wdk_sys::STATUS_SUCCESS
        );

        let auxiliary = unsafe {
            // SAFETY: The test still owns the live IRP with its tail overlay active after notify.
            irp.Tail.Overlay.AuxiliaryBuffer
        };
        assert!(auxiliary.is_null());
        assert_eq!(state.PreviouslyGrantedAccess, wdk_sys::DELETE);
        assert_eq!(state.RemainingDesiredAccess, 0);
        assert_eq!(irp_status(&irp), wdk_sys::STATUS_SUCCESS);
        assert_eq!(irp.IoStatus.Information, wdk_sys::ULONG_PTR::from(expected));
    }
}

#[test]
#[expect(
    unsafe_code,
    reason = "the live fixture reads the tail union to check that the oplock-break result installed no auxiliary reparse buffer"
)]
fn create_oplock_break_completion_preserves_status_and_action() {
    let mut device_object = wdk_sys::DEVICE_OBJECT::default();
    let device = kernel_device_fixture(&mut device_object);
    assert!(device.is_some());
    let Some(device) = device else {
        return;
    };
    let mut irp = wdk_sys::IRP::default();
    let mut state = wdk_sys::ACCESS_STATE {
        RemainingDesiredAccess: wdk_sys::MAXIMUM_ALLOWED,
        ..Default::default()
    };
    let mut context = wdk_sys::IO_SECURITY_CONTEXT {
        AccessState: core::ptr::from_mut(&mut state),
        ..Default::default()
    };
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
        SecurityContext: core::ptr::from_mut(&mut context),
        ..Default::default()
    };
    irp.Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = core::ptr::from_mut(&mut stack);
    let grant = super::GrantedAccess::from_authorized(
        wdk_sys::DELETE,
        super::ValidDataLengthAccess::Denied,
        super::NamespaceReplacementAccess::CheckDescriptor,
    );
    let owned = owned_irp_fixture(device, &mut irp);
    assert!(owned.is_some());
    let Some(owned) = owned else {
        return;
    };

    assert_eq!(
        owned
            .prepare_create_result(Ok(CreateCompletion::OplockBreakInProgress(
                CreateAction::Opened,
                grant,
            )))
            .notify(),
        wdk_sys::STATUS_OPLOCK_BREAK_IN_PROGRESS
    );
    let auxiliary = unsafe {
        // SAFETY: The fixture retains the live IRP and active tail overlay after status delivery.
        irp.Tail.Overlay.AuxiliaryBuffer
    };
    assert!(auxiliary.is_null());
    assert_eq!(state.PreviouslyGrantedAccess, wdk_sys::DELETE);
    assert_eq!(state.RemainingDesiredAccess, 0);
    assert_eq!(irp_status(&irp), wdk_sys::STATUS_OPLOCK_BREAK_IN_PROGRESS);
    assert_eq!(
        irp.IoStatus.Information,
        wdk_sys::ULONG_PTR::from(wdk_sys::FILE_OPENED)
    );
}

#[test]
#[expect(
    unsafe_code,
    reason = "the test reads the IRP tail overlay union after failed create completion"
)]
fn failed_create_completion_never_publishes_auxiliary_buffer() {
    let mut device_object = wdk_sys::DEVICE_OBJECT::default();
    let device = kernel_device_fixture(&mut device_object);
    assert!(device.is_some());
    let Some(device) = device else {
        return;
    };
    let mut irp = wdk_sys::IRP::default();
    let owned = owned_irp_fixture(device, &mut irp);
    assert!(owned.is_some());
    if let Some(owned) = owned {
        assert_eq!(
            owned
                .prepare_create_result(Err(crate::kernel::status::DriverError::InvalidParameter))
                .notify(),
            wdk_sys::STATUS_INVALID_PARAMETER
        );
    }

    let auxiliary = unsafe {
        // SAFETY: The test reads the active tail overlay after failed create completion.
        irp.Tail.Overlay.AuxiliaryBuffer
    };
    assert!(auxiliary.is_null());
    assert_eq!(irp_status(&irp), wdk_sys::STATUS_INVALID_PARAMETER);
    assert_eq!(irp.IoStatus.Information, 0);
}

#[test]
fn failed_create_sharing_preserves_break_underway_information() {
    let mut device_object = wdk_sys::DEVICE_OBJECT::default();
    let device = kernel_device_fixture(&mut device_object);
    assert!(device.is_some());
    let Some(device) = device else {
        return;
    };
    let mut irp = wdk_sys::IRP::default();
    let owned = owned_irp_fixture(device, &mut irp);
    assert!(owned.is_some());
    if let Some(owned) = owned {
        assert_eq!(
            owned
                .prepare_create_result(Err(DriverError::ShareAccessConflictDuringOplockBreak))
                .notify(),
            wdk_sys::STATUS_SHARING_VIOLATION
        );
    }
    assert_eq!(irp_status(&irp), wdk_sys::STATUS_SHARING_VIOLATION);
    assert_eq!(
        irp.IoStatus.Information,
        wdk_sys::ULONG_PTR::from(wdk_sys::FILE_OPBATCH_BREAK_UNDERWAY)
    );
}

#[test]
fn irp_buffer_length_preserves_zero_as_typed_empty() {
    let length = IrpBufferLength::from_ulong(0);
    assert!(length.is_ok());
    if let Ok(length) = length {
        assert!(length.is_empty());
        assert_eq!(length.as_usize(), 0);
    }
}

#[test]
fn current_stack_location_rejects_null_pointer() {
    let mut device = wdk_sys::DEVICE_OBJECT::default();
    let mut irp = wdk_sys::IRP::default();
    let mut received = received_irp_fixture(&mut device, &mut irp);
    assert!(received.is_ok());
    assert_eq!(
        received
            .as_mut()
            .map(|received| {
                received.with_active(|active| {
                    active
                        .current_stack()
                        .err()
                        .map(crate::kernel::status::DriverError::ntstatus)
                })
            })
            .ok()
            .flatten(),
        Some(STATUS_INVALID_PARAMETER)
    );
}

#[test]
fn unsupported_filesystem_control_minor_decodes_as_unsupported() {
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        MinorFunction: u8::MAX,
        ..Default::default()
    };

    assert_eq!(
        current_stack_fixture(&mut stack).map(|current| current.file_system_control_minor()),
        Ok(FileSystemControlMinorFunction::Unsupported)
    );
}

#[test]
fn unsupported_directory_control_minor_decodes_as_unsupported() {
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        MinorFunction: u8::MAX,
        ..Default::default()
    };

    assert_eq!(
        current_stack_fixture(&mut stack).map(|current| current.directory_control_minor()),
        Ok(DirectoryControlMinorFunction::Unsupported)
    );
}

#[test]
fn mount_volume_stack_preserves_vpb_and_target() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let vpb = NonNull::<wdk_sys::VPB>::dangling();
    let target = NonNull::<wdk_sys::DEVICE_OBJECT>::dangling();
    stack.MinorFunction = MOUNT_VOLUME_MINOR;
    stack.Parameters.MountVolume = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_20 {
        Vpb: vpb.as_ptr(),
        DeviceObject: target.as_ptr(),
        OutputBufferLength: 16,
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        assert_eq!(
            current.file_system_control_minor(),
            FileSystemControlMinorFunction::MountVolume
        );
        let mount = current.mount_volume();
        assert!(mount.is_ok());
        if let Ok(mount) = mount {
            assert_eq!(mount.vpb().as_non_null(), vpb);
            assert_eq!(mount.target_device().as_ptr(), target.as_ptr());
            assert_eq!(mount.output_buffer_length().as_usize(), 16);
        }
    }
}

#[test]
fn file_system_control_stack_decodes_supported_user_control() {
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        FileObject: file_object.as_ptr(),
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    stack.Parameters.FileSystemControl = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_15 {
        OutputBufferLength: 128,
        InputBufferLength: 32,
        FsControlCode: 589_992,
        Type3InputBuffer: core::ptr::null_mut(),
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let control = current.file_system_control();
        assert!(control.is_ok());
        if let Ok(control) = control {
            assert_eq!(
                current
                    .file_object()
                    .ok()
                    .map(ActiveFileObject::address)
                    .map(KernelFileObject::as_non_null),
                Some(file_object)
            );
            assert_eq!(control.input_buffer_length().as_usize(), 32);
            assert_eq!(control.output_buffer_length().as_usize(), 128);
            assert_eq!(control.fs_control_code(), FsControlCode::GetReparsePoint);
        }
    }
}

#[test]
fn file_system_control_stack_rejects_unsupported_control_before_handler() {
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        FileObject: NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr(),
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    stack.Parameters.FileSystemControl = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_15 {
        OutputBufferLength: 128,
        InputBufferLength: 32,
        FsControlCode: 0xFFFF_FFFF,
        Type3InputBuffer: core::ptr::null_mut(),
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        assert_eq!(
            current
                .file_system_control()
                .err()
                .map(crate::kernel::status::DriverError::ntstatus),
            Some(wdk_sys::STATUS_INVALID_DEVICE_REQUEST)
        );
    }
}

#[test]
fn device_control_stack_preserves_payload_shape_and_control_code() {
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        FileObject: NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr(),
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    stack.Parameters.DeviceIoControl = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_17 {
        OutputBufferLength: 0,
        InputBufferLength: 0,
        IoControlCode: crate::lifecycle_control::PREPARE_UNLOAD_IOCTL,
        Type3InputBuffer: core::ptr::null_mut(),
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let control = current.device_control();
        assert!(control.is_ok());
        if let Ok(control) = control {
            assert!(control.is_payload_free());
            assert_eq!(
                control.io_control_code(),
                crate::lifecycle_control::PREPARE_UNLOAD_IOCTL
            );
        }
    }
}

#[test]
fn ext4win_private_fsctl_codes_decode_to_domain_variants() {
    assert_eq!(
        FsControlCode::from_raw(0x0009_a400),
        Ok(FsControlCode::AddEncryptionKey)
    );
    assert_eq!(
        FsControlCode::from_raw(0x0009_a404),
        Ok(FsControlCode::RemoveEncryptionKey)
    );
    assert_eq!(
        FsControlCode::from_raw(0x0009_2408),
        Ok(FsControlCode::GetEncryptionKeyStatus)
    );
    assert_eq!(
        FsControlCode::from_raw(0x0009_640c),
        Ok(FsControlCode::EnableVerity)
    );
    assert_eq!(
        FsControlCode::from_raw(0x0009_242c),
        Ok(FsControlCode::SetPosixSecurity)
    );
    assert_eq!(
        FsControlCode::from_raw(0x0009_2428),
        Ok(FsControlCode::QueryInodeAttributes)
    );
    assert_eq!(
        FsControlCode::from_raw(0x0009_2454),
        Ok(FsControlCode::QueryPosixStat)
    );
    assert_eq!(
        FsControlCode::from_raw(0x0009_2418),
        Ok(FsControlCode::SetDirectoryCasefold)
    );
}

#[test]
#[expect(
    unsafe_code,
    reason = "stack FILE_OBJECT fixtures retain their initialized scalar fields through each view"
)]
fn verity_preparation_requires_a_read_handle_excluding_write_sharing() {
    for (read, write, shared_write, permitted) in [
        (1, 0, 0, true),
        (0, 0, 0, false),
        (1, 1, 0, false),
        (1, 0, 1, false),
    ] {
        let mut file = wdk_sys::FILE_OBJECT {
            ReadAccess: read,
            WriteAccess: write,
            SharedWrite: shared_write,
            ..wdk_sys::FILE_OBJECT::default()
        };
        let Some(address) = (unsafe {
            // SAFETY: The initialized local FILE_OBJECT outlives this owner-bounded view.
            KernelFileObject::from_raw(core::ptr::from_mut(&mut file))
        }) else {
            return;
        };
        let view = ActiveFileObject {
            address,
            owner: core::marker::PhantomData,
        };
        assert_eq!(view.require_exclusive_data_read().is_ok(), permitted);
    }
}

#[test]
fn standard_volume_fsctl_codes_decode_to_domain_variants() {
    assert_eq!(
        FsControlCode::from_raw(0x0009_0073),
        Ok(FsControlCode::GetRetrievalPointers)
    );
    assert_eq!(
        FsControlCode::from_raw(0x0009_0018),
        Ok(FsControlCode::LockVolume)
    );
    assert_eq!(
        FsControlCode::from_raw(0x0009_001c),
        Ok(FsControlCode::UnlockVolume)
    );
    assert_eq!(
        FsControlCode::from_raw(0x0009_0020),
        Ok(FsControlCode::DismountVolume)
    );
    assert_eq!(
        FsControlCode::from_raw(0x0009_0028),
        Ok(FsControlCode::IsVolumeMounted)
    );
    assert_eq!(
        FsControlCode::from_raw(0x0009_0083),
        Ok(FsControlCode::AllowExtendedDasdIo)
    );
}

#[test]
fn oplock_control_action_is_conservative_at_the_buffered_boundary() {
    assert_eq!(
        FsControlCode::RequestOplockLevel1.oplock_action(&[]),
        Ok(OplockControlAction::Grant)
    );
    assert_eq!(
        FsControlCode::OplockBreakNotify.oplock_action(&[]),
        Ok(OplockControlAction::BreakContinuation)
    );

    let request = [0_u8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
    assert_eq!(
        FsControlCode::RequestOplock.oplock_action(&request),
        Ok(OplockControlAction::Grant)
    );
    let acknowledge = [0_u8, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0];
    assert_eq!(
        FsControlCode::RequestOplock.oplock_action(&acknowledge),
        Ok(OplockControlAction::BreakContinuation)
    );
    let ambiguous = [0_u8, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0];
    assert_eq!(
        FsControlCode::RequestOplock.oplock_action(&ambiguous),
        Ok(OplockControlAction::Grant)
    );
    let truncated = [0_u8; 8];
    assert_eq!(
        FsControlCode::RequestOplock.oplock_action(&truncated),
        Ok(OplockControlAction::Grant)
    );
    assert_eq!(
        FsControlCode::LockVolume.oplock_action(&[]),
        Err(DriverError::InvalidDeviceRequest)
    );
}

#[test]
fn create_stack_preserves_access_share_options_and_ea_length() {
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    let desired_access = wdk_sys::FILE_READ_DATA | wdk_sys::FILE_WRITE_DATA | wdk_sys::SYNCHRONIZE;
    let mut security_context = wdk_sys::IO_SECURITY_CONTEXT {
        DesiredAccess: desired_access,
        ..wdk_sys::IO_SECURITY_CONTEXT::default()
    };
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        Flags: u8::try_from(
            wdk_sys::SL_CASE_SENSITIVE
                | wdk_sys::SL_FORCE_ACCESS_CHECK
                | wdk_sys::SL_OPEN_TARGET_DIRECTORY,
        )
        .unwrap_or(u8::MAX),
        FileObject: file_object.as_ptr(),
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
        SecurityContext: core::ptr::addr_of_mut!(security_context),
        Options: (FILE_OPEN_IF_DISPOSITION << CREATE_DISPOSITION_SHIFT)
            | wdk_sys::FILE_NON_DIRECTORY_FILE
            | wdk_sys::FILE_WRITE_THROUGH
            | wdk_sys::FILE_SYNCHRONOUS_IO_NONALERT
            | wdk_sys::FILE_OPEN_FOR_BACKUP_INTENT,
        FileAttributes: 0x20,
        ShareAccess: u16::try_from(wdk_sys::FILE_SHARE_READ | wdk_sys::FILE_SHARE_WRITE)
            .unwrap_or(u16::MAX),
        EaLength: 48,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let create = current.create();
        assert!(create.is_ok());
        if let Ok(create) = create {
            assert_eq!(
                current
                    .file_object()
                    .ok()
                    .map(ActiveFileObject::address)
                    .map(KernelFileObject::as_non_null),
                Some(file_object)
            );
            assert_eq!(create.file_attributes(), 0x20);
            let parameters = create.parameters();
            assert_eq!(parameters.desired_access().as_raw(), desired_access);
            assert_eq!(parameters.disposition(), CreateDisposition::OpenIf);
            assert_eq!(
                parameters.target_requirement(),
                CreateTargetRequirement::NonDirectory
            );
            assert_eq!(parameters.write_commitment(), WriteCommitment::FlushThrough);
            assert_eq!(parameters.intent(), super::CreateIntent::BackupRestore);
            assert_eq!(
                parameters.transfer_buffering(),
                CreateTransferBuffering::IntermediateAllowed
            );
            assert_eq!(
                parameters.synchronization_mode(),
                CreateSynchronizationMode::SynchronousNonAlert
            );
            assert_eq!(
                parameters.reparse_point_mode(),
                CreateReparsePointMode::ResolveFinalTarget
            );
            assert_eq!(
                parameters.name_interpretation(),
                CreateNameInterpretation::Path
            );
            assert_eq!(
                parameters.share_access().as_ulong(),
                wdk_sys::FILE_SHARE_READ | wdk_sys::FILE_SHARE_WRITE
            );
            assert_eq!(parameters.ea_length().as_usize(), 48);
            assert_eq!(parameters.name_case(), NameCase::Exact);
            assert_eq!(parameters.access_check(), CreateAccessCheck::ForceUserMode);
            assert_eq!(
                parameters.target_selection(),
                CreateTargetSelection::ParentDirectory
            );
            assert_eq!(parameters.validate_supported_flags(), Ok(()));
        }
    }
}

#[test]
fn create_stack_rejects_unimplemented_special_flag_protocols() {
    for flag in [
        wdk_sys::SL_STOP_ON_SYMLINK,
        wdk_sys::SL_IGNORE_READONLY_ATTRIBUTE,
    ] {
        let mut security_context = wdk_sys::IO_SECURITY_CONTEXT::default();
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            Flags: u8::try_from(flag).unwrap_or(u8::MAX),
            FileObject: NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr(),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
            SecurityContext: core::ptr::addr_of_mut!(security_context),
            Options: FILE_OPEN_DISPOSITION << CREATE_DISPOSITION_SHIFT,
            FileAttributes: 0,
            ShareAccess: 0,
            EaLength: 0,
            ..Default::default()
        };

        let current = current_stack_fixture(&mut stack);
        assert!(current.is_ok());
        if let Ok(current) = current {
            let create = current.create();
            assert!(create.is_ok());
            if let Ok(create) = create {
                assert_eq!(
                    create.parameters().validate_supported_flags(),
                    Err(DriverError::NotSupported)
                );
            }
        }
    }
}

#[test]
fn paging_file_create_accepts_initialization_and_shared_control_opens() {
    let decode = |access, disposition, share, options| {
        super::CreateParameters::decode(
            access,
            (disposition << super::CREATE_DISPOSITION_SHIFT) | options,
            share,
            super::IrpBufferLength(0),
            u8::try_from(wdk_sys::SL_OPEN_PAGING_FILE).unwrap_or_default(),
        )
    };
    for (access, disposition, share, options, deletion) in [
        (
            wdk_sys::FILE_READ_DATA | wdk_sys::FILE_WRITE_DATA,
            super::FILE_OPEN_IF_DISPOSITION,
            0,
            wdk_sys::FILE_NON_DIRECTORY_FILE,
            super::CreateDeletion::Retain,
        ),
        (
            wdk_sys::SYNCHRONIZE
                | wdk_sys::WRITE_DAC
                | wdk_sys::FILE_READ_DATA
                | wdk_sys::FILE_WRITE_DATA,
            super::FILE_SUPERSEDE_DISPOSITION,
            u16::try_from(wdk_sys::FILE_SHARE_WRITE).unwrap_or_default(),
            wdk_sys::FILE_DELETE_ON_CLOSE
                | wdk_sys::FILE_NO_COMPRESSION
                | wdk_sys::FILE_NO_INTERMEDIATE_BUFFERING,
            super::CreateDeletion::KernelPagingDeleteOnClose,
        ),
        (
            wdk_sys::SYNCHRONIZE | wdk_sys::FILE_WRITE_DATA,
            super::FILE_OPEN_DISPOSITION,
            u16::try_from(wdk_sys::FILE_SHARE_WRITE | wdk_sys::FILE_SHARE_READ).unwrap_or_default(),
            wdk_sys::FILE_NO_COMPRESSION | wdk_sys::FILE_NO_INTERMEDIATE_BUFFERING,
            super::CreateDeletion::Retain,
        ),
    ] {
        let open = decode(access, disposition, share, options);
        assert!(open.is_ok());
        if let Ok(open) = open {
            assert_eq!(open.file_mode(), super::CreateFileMode::PagingFile);
            assert_eq!(open.validate_supported_flags(), Ok(()));
            assert_eq!(open.deletion(), deletion);
            assert_eq!(open.desired_access().as_raw() & wdk_sys::DELETE, 0);
            assert_eq!(open.existing_operation_required_access(), 0);
        }
    }
    let directory = decode(
        wdk_sys::FILE_WRITE_DATA,
        super::FILE_OPEN_DISPOSITION,
        0,
        wdk_sys::FILE_DIRECTORY_FILE,
    );
    assert!(
        matches!(directory, Ok(open) if open.validate_supported_flags() == Err(DriverError::NotSupported))
    );
}

#[test]
fn create_stack_rejects_directory_destructive_dispositions() {
    for disposition in [
        FILE_OVERWRITE_DISPOSITION,
        FILE_OVERWRITE_IF_DISPOSITION,
        FILE_SUPERSEDE_DISPOSITION,
    ] {
        let mut stack = wdk_sys::IO_STACK_LOCATION::default();
        let mut security_context = wdk_sys::IO_SECURITY_CONTEXT::default();
        stack.FileObject = NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr();
        stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
            SecurityContext: core::ptr::addr_of_mut!(security_context),
            Options: (disposition << CREATE_DISPOSITION_SHIFT) | wdk_sys::FILE_DIRECTORY_FILE,
            FileAttributes: 0,
            ShareAccess: 0,
            EaLength: 0,
            ..Default::default()
        };

        let current = current_stack_fixture(&mut stack);
        assert!(current.is_ok());
        if let Ok(current) = current {
            assert_eq!(current.create().err(), Some(DriverError::InvalidParameter));
        }
    }
}

#[test]
fn create_parameters_separate_handle_access_from_operation_access() {
    let requested_access = wdk_sys::FILE_READ_ATTRIBUTES;
    for (disposition, required_access) in [
        (FILE_OPEN_DISPOSITION, 0),
        (
            FILE_OVERWRITE_DISPOSITION,
            wdk_sys::FILE_WRITE_DATA | wdk_sys::FILE_WRITE_EA | wdk_sys::FILE_WRITE_ATTRIBUTES,
        ),
        (
            FILE_OVERWRITE_IF_DISPOSITION,
            wdk_sys::FILE_WRITE_DATA | wdk_sys::FILE_WRITE_EA | wdk_sys::FILE_WRITE_ATTRIBUTES,
        ),
        (
            FILE_SUPERSEDE_DISPOSITION,
            wdk_sys::DELETE | wdk_sys::FILE_WRITE_EA | wdk_sys::FILE_WRITE_ATTRIBUTES,
        ),
    ] {
        let mut stack = wdk_sys::IO_STACK_LOCATION::default();
        let mut security_context = wdk_sys::IO_SECURITY_CONTEXT {
            DesiredAccess: requested_access,
            ..wdk_sys::IO_SECURITY_CONTEXT::default()
        };
        stack.FileObject = NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr();
        stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
            SecurityContext: core::ptr::addr_of_mut!(security_context),
            Options: disposition << CREATE_DISPOSITION_SHIFT,
            FileAttributes: 0,
            ShareAccess: 0,
            EaLength: 0,
            ..Default::default()
        };

        let current = current_stack_fixture(&mut stack);
        assert!(current.is_ok());
        let Ok(current) = current else {
            return;
        };
        let create = current.create();
        assert!(create.is_ok());
        if let Ok(create) = create {
            assert_eq!(
                create.parameters().desired_access().as_raw(),
                requested_access
            );
            assert_eq!(
                create.parameters().existing_operation_required_access(),
                required_access
            );
        }
    }
}

#[test]
fn create_stack_rejects_delete_on_close_without_delete_access() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut security_context = wdk_sys::IO_SECURITY_CONTEXT::default();
    stack.FileObject = NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr();
    stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
        SecurityContext: core::ptr::addr_of_mut!(security_context),
        Options: (FILE_OPEN_DISPOSITION << CREATE_DISPOSITION_SHIFT)
            | wdk_sys::FILE_DELETE_ON_CLOSE,
        FileAttributes: 0,
        ShareAccess: 0,
        EaLength: 0,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        assert_eq!(current.create().err(), Some(DriverError::AccessDenied));
    }
}

#[test]
fn create_stack_decodes_authorized_delete_on_close() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut security_context = wdk_sys::IO_SECURITY_CONTEXT {
        DesiredAccess: wdk_sys::DELETE,
        ..wdk_sys::IO_SECURITY_CONTEXT::default()
    };
    stack.FileObject = NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr();
    stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
        SecurityContext: core::ptr::addr_of_mut!(security_context),
        Options: (FILE_OPEN_DISPOSITION << CREATE_DISPOSITION_SHIFT)
            | wdk_sys::FILE_DIRECTORY_FILE
            | wdk_sys::FILE_DELETE_ON_CLOSE,
        FileAttributes: 0,
        ShareAccess: 0,
        EaLength: 0,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let create = current.create();
        assert!(create.is_ok());
        if let Ok(create) = create {
            assert_eq!(
                create.parameters().deletion(),
                super::CreateDeletion::DeleteOnClose
            );
        }
    }
}

#[test]
fn create_stack_decodes_no_intermediate_buffering() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut security_context = wdk_sys::IO_SECURITY_CONTEXT {
        DesiredAccess: wdk_sys::FILE_READ_DATA,
        ..wdk_sys::IO_SECURITY_CONTEXT::default()
    };
    stack.FileObject = NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr();
    stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
        SecurityContext: core::ptr::addr_of_mut!(security_context),
        Options: (FILE_OPEN_DISPOSITION << CREATE_DISPOSITION_SHIFT)
            | wdk_sys::FILE_NO_INTERMEDIATE_BUFFERING,
        FileAttributes: 0,
        ShareAccess: 0,
        EaLength: 0,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let create = current.create();
        assert!(create.is_ok());
        if let Ok(create) = create {
            let parameters = create.parameters();
            assert_eq!(
                parameters.transfer_buffering(),
                CreateTransferBuffering::NoIntermediate
            );
            assert_eq!(parameters.write_commitment(), WriteCommitment::FlushThrough);
            assert_eq!(
                parameters.synchronization_mode(),
                CreateSynchronizationMode::Asynchronous
            );
            assert_eq!(
                parameters.reparse_point_mode(),
                CreateReparsePointMode::ResolveFinalTarget
            );
            assert_eq!(
                parameters.name_interpretation(),
                CreateNameInterpretation::Path
            );
            assert_eq!(parameters.name_case(), NameCase::Insensitive);
            assert_eq!(
                parameters.access_check(),
                CreateAccessCheck::HonorRequestorMode
            );
            assert_eq!(
                parameters.target_selection(),
                CreateTargetSelection::NamedObject
            );
        }
    }
}

#[test]
fn create_stack_decodes_open_reparse_point() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut security_context = wdk_sys::IO_SECURITY_CONTEXT::default();
    stack.FileObject = NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr();
    stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
        SecurityContext: core::ptr::addr_of_mut!(security_context),
        Options: (FILE_OPEN_DISPOSITION << CREATE_DISPOSITION_SHIFT)
            | wdk_sys::FILE_OPEN_REPARSE_POINT,
        FileAttributes: 0,
        ShareAccess: 0,
        EaLength: 0,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let create = current.create();
        assert!(create.is_ok());
        if let Ok(create) = create {
            assert_eq!(
                create.parameters().reparse_point_mode(),
                CreateReparsePointMode::OpenFinalReparsePoint
            );
        }
    }
}

#[test]
fn create_stack_decodes_file_reference_name_interpretation() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut security_context = wdk_sys::IO_SECURITY_CONTEXT::default();
    stack.FileObject = NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr();
    stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
        SecurityContext: core::ptr::addr_of_mut!(security_context),
        Options: (FILE_OPEN_DISPOSITION << CREATE_DISPOSITION_SHIFT)
            | wdk_sys::FILE_OPEN_BY_FILE_ID,
        FileAttributes: 0,
        ShareAccess: 0,
        EaLength: 0,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let create = current.create();
        assert!(create.is_ok());
        if let Ok(create) = create {
            assert_eq!(
                create.parameters().name_interpretation(),
                CreateNameInterpretation::FileReference
            );
        }
    }
}

#[test]
fn create_stack_decodes_alertable_synchronous_io() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut security_context = wdk_sys::IO_SECURITY_CONTEXT {
        DesiredAccess: wdk_sys::SYNCHRONIZE,
        ..wdk_sys::IO_SECURITY_CONTEXT::default()
    };
    stack.FileObject = NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr();
    stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
        SecurityContext: core::ptr::addr_of_mut!(security_context),
        Options: (FILE_OPEN_DISPOSITION << CREATE_DISPOSITION_SHIFT)
            | wdk_sys::FILE_SYNCHRONOUS_IO_ALERT,
        FileAttributes: 0,
        ShareAccess: 0,
        EaLength: 0,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let create = current.create();
        assert!(create.is_ok());
        if let Ok(create) = create {
            assert_eq!(
                create.parameters().synchronization_mode(),
                CreateSynchronizationMode::SynchronousAlert
            );
        }
    }
}

#[test]
fn create_stack_rejects_synchronous_io_without_synchronize_access() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut security_context = wdk_sys::IO_SECURITY_CONTEXT {
        DesiredAccess: wdk_sys::FILE_READ_DATA,
        ..wdk_sys::IO_SECURITY_CONTEXT::default()
    };
    stack.FileObject = NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr();
    stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
        SecurityContext: core::ptr::addr_of_mut!(security_context),
        Options: (FILE_OPEN_DISPOSITION << CREATE_DISPOSITION_SHIFT)
            | wdk_sys::FILE_SYNCHRONOUS_IO_NONALERT,
        FileAttributes: 0,
        ShareAccess: 0,
        EaLength: 0,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        assert_eq!(
            current
                .create()
                .err()
                .map(crate::kernel::status::DriverError::ntstatus),
            Some(STATUS_INVALID_PARAMETER)
        );
    }
}

#[test]
fn create_stack_rejects_conflicting_synchronous_io_modes() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut security_context = wdk_sys::IO_SECURITY_CONTEXT {
        DesiredAccess: wdk_sys::SYNCHRONIZE,
        ..wdk_sys::IO_SECURITY_CONTEXT::default()
    };
    stack.FileObject = NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr();
    stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
        SecurityContext: core::ptr::addr_of_mut!(security_context),
        Options: (FILE_OPEN_DISPOSITION << CREATE_DISPOSITION_SHIFT)
            | wdk_sys::FILE_SYNCHRONOUS_IO_ALERT
            | wdk_sys::FILE_SYNCHRONOUS_IO_NONALERT,
        FileAttributes: 0,
        ShareAccess: 0,
        EaLength: 0,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        assert_eq!(
            current
                .create()
                .err()
                .map(crate::kernel::status::DriverError::ntstatus),
            Some(STATUS_INVALID_PARAMETER)
        );
    }
}

#[test]
fn create_stack_rejects_unsupported_options_before_handler() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut security_context = wdk_sys::IO_SECURITY_CONTEXT::default();
    stack.FileObject = NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr();
    stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
        SecurityContext: core::ptr::addr_of_mut!(security_context),
        Options: (FILE_OPEN_DISPOSITION << CREATE_DISPOSITION_SHIFT)
            | wdk_sys::FILE_CREATE_TREE_CONNECTION,
        FileAttributes: 0,
        ShareAccess: 0,
        EaLength: 0,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        assert_eq!(
            current
                .create()
                .err()
                .map(crate::kernel::status::DriverError::ntstatus),
            Some(STATUS_NOT_SUPPORTED)
        );
    }
}

#[test]
fn query_ea_stack_decodes_name_selection_length_and_emission() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    let ea_list = NonNull::<u8>::dangling();
    stack.FileObject = file_object.as_ptr();
    stack.Flags = u8::try_from(wdk_sys::SL_RETURN_SINGLE_ENTRY | wdk_sys::SL_INDEX_SPECIFIED)
        .unwrap_or(u8::MAX);
    stack.Parameters.QueryEa = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_11 {
        Length: 128,
        EaList: ea_list.as_ptr().cast(),
        EaListLength: 24,
        EaIndex: 3,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let query = current.query_ea();
        assert!(query.is_ok());
        if let Ok(query) = query {
            assert_eq!(
                current
                    .file_object()
                    .ok()
                    .map(ActiveFileObject::address)
                    .map(KernelFileObject::as_non_null),
                Some(file_object)
            );
            assert_eq!(query.entry_emission(), EaEntryEmission::Single);
            assert_eq!(query.length().as_usize(), 128);
            assert_eq!(
                query.cursor_position(),
                EaCursorPosition::Index(EaEntryIndex(3))
            );
            assert_eq!(
                current.query_ea_name_list().ok().flatten(),
                Some((ea_list.cast(), super::IrpBufferLength(24)))
            );
        }
    }
}

#[test]
fn query_ea_stack_decodes_index_selection() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    stack.FileObject = file_object.as_ptr();
    stack.Flags = u8::try_from(wdk_sys::SL_INDEX_SPECIFIED).unwrap_or(u8::MAX);
    stack.Parameters.QueryEa = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_11 {
        Length: 128,
        EaList: core::ptr::null_mut(),
        EaListLength: 0,
        EaIndex: 3,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let query = current.query_ea();
        assert!(query.is_ok());
        if let Ok(query) = query {
            assert_eq!(
                query.cursor_position(),
                EaCursorPosition::Index(EaEntryIndex(3))
            );
        }
    }
}

#[test]
fn query_ea_stack_distinguishes_restart_from_current_cursor() {
    for (flags, expected) in [
        (0, EaCursorPosition::Current),
        (
            u8::try_from(wdk_sys::SL_RESTART_SCAN).unwrap_or(u8::MAX),
            EaCursorPosition::Restart,
        ),
    ] {
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            Flags: flags,
            FileObject: NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr(),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        stack.Parameters.QueryEa = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_11 {
            Length: 128,
            EaList: core::ptr::null_mut(),
            EaListLength: 0,
            EaIndex: 0,
            ..Default::default()
        };

        let current = current_stack_fixture(&mut stack);
        assert!(current.is_ok());
        if let Ok(current) = current {
            assert_eq!(
                current.query_ea().map(|query| query.cursor_position()),
                Ok(expected)
            );
        }
    }
}

#[test]
fn set_ea_stack_preserves_file_object_and_length() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    stack.FileObject = file_object.as_ptr();
    stack.Parameters.SetEa =
        wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_12 { Length: 64 };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let set = current.set_ea();
        assert!(set.is_ok());
        if let Ok(set) = set {
            assert_eq!(
                current
                    .file_object()
                    .ok()
                    .map(ActiveFileObject::address)
                    .map(KernelFileObject::as_non_null),
                Some(file_object)
            );
            assert_eq!(set.length().as_usize(), 64);
        }
    }
}

#[test]
fn query_security_stack_preserves_file_object_information_and_length() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    stack.FileObject = file_object.as_ptr();
    stack.Parameters.QuerySecurity = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_18 {
        SecurityInformation: wdk_sys::OWNER_SECURITY_INFORMATION
            | wdk_sys::DACL_SECURITY_INFORMATION,
        Length: 256,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let query = current.query_security();
        assert!(query.is_ok());
        if let Ok(query) = query {
            assert_eq!(
                current
                    .file_object()
                    .ok()
                    .map(ActiveFileObject::address)
                    .map(KernelFileObject::as_non_null),
                Some(file_object)
            );
            assert_eq!(
                query.selection().required_information(),
                wdk_sys::OWNER_SECURITY_INFORMATION | wdk_sys::DACL_SECURITY_INFORMATION
            );
            assert_eq!(query.length().as_usize(), 256);
        }
    }
}

#[test]
fn query_security_stack_rejects_sacl_at_decode() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    stack.FileObject = file_object.as_ptr();
    stack.Parameters.QuerySecurity = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_18 {
        SecurityInformation: wdk_sys::SACL_SECURITY_INFORMATION,
        Length: 256,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        assert_eq!(
            current
                .query_security()
                .err()
                .map(crate::kernel::status::DriverError::ntstatus),
            Some(STATUS_ACCESS_DENIED)
        );
    }
}

#[test]
fn query_security_stack_rejects_unsupported_bits_at_decode() {
    const LABEL_SECURITY_INFORMATION: wdk_sys::SECURITY_INFORMATION = 0x10;

    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    stack.FileObject = file_object.as_ptr();
    stack.Parameters.QuerySecurity = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_18 {
        SecurityInformation: LABEL_SECURITY_INFORMATION,
        Length: 256,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        assert_eq!(
            current
                .query_security()
                .err()
                .map(crate::kernel::status::DriverError::ntstatus),
            Some(STATUS_NOT_SUPPORTED)
        );
    }
}

#[test]
fn set_volume_stack_preserves_length_and_class() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    stack.Parameters.SetVolume = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_14 {
        Length: 24,
        FsInformationClass: wdk_sys::_FSINFOCLASS::FileFsLabelInformation,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let set = current.set_volume();
        assert!(set.is_ok());
        if let Ok(set) = set {
            assert_eq!(set.length().as_usize(), 24);
            assert_eq!(set.information_class(), SetVolumeInformationClass::Label);
        }
    }
}

#[test]
fn query_volume_stack_decodes_supported_information_class() {
    for (raw, expected) in [
        (
            wdk_sys::_FSINFOCLASS::FileFsFullSizeInformation,
            QueryVolumeInformationClass::FullSize,
        ),
        (
            wdk_sys::_FSINFOCLASS::FileFsFullSizeInformationEx,
            QueryVolumeInformationClass::FullSizeEx,
        ),
        (
            wdk_sys::_FSINFOCLASS::FileFsSectorSizeInformation,
            QueryVolumeInformationClass::SectorSize,
        ),
    ] {
        let mut stack = wdk_sys::IO_STACK_LOCATION::default();
        stack.Parameters.QueryVolume = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_13 {
            Length: 128,
            FsInformationClass: raw,
            ..Default::default()
        };
        let current = current_stack_fixture(&mut stack);
        assert!(current.is_ok());
        if let Ok(current) = current {
            let query = current.query_volume();
            assert!(query.is_ok());
            if let Ok(query) = query {
                assert_eq!(query.length().as_usize(), 128);
                assert_eq!(query.information_class(), expected);
            }
        }
    }
}

#[test]
fn volume_information_stack_rejects_unsupported_class_before_handler() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    stack.Parameters.QueryVolume = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_13 {
        Length: 128,
        FsInformationClass: 0x7FFF_FFFF,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        assert_eq!(
            current
                .query_volume()
                .err()
                .map(crate::kernel::status::DriverError::ntstatus),
            Some(wdk_sys::STATUS_INVALID_INFO_CLASS)
        );
    }
}

#[test]
fn set_security_stack_preserves_file_object_information_and_descriptor() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    let descriptor = NonNull::<c_void>::dangling();
    stack.FileObject = file_object.as_ptr();
    stack.Parameters.SetSecurity = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_19 {
        SecurityInformation: wdk_sys::OWNER_SECURITY_INFORMATION
            | wdk_sys::GROUP_SECURITY_INFORMATION,
        SecurityDescriptor: descriptor.as_ptr(),
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let set = current.set_security();
        assert!(set.is_ok());
        if let Ok(set) = set {
            assert_eq!(
                current
                    .file_object()
                    .ok()
                    .map(ActiveFileObject::address)
                    .map(KernelFileObject::as_non_null),
                Some(file_object)
            );
            assert_eq!(
                set.selection().required_information(),
                wdk_sys::OWNER_SECURITY_INFORMATION | wdk_sys::GROUP_SECURITY_INFORMATION
            );
            assert_eq!(set.security_descriptor_source(), descriptor);
        }
    }
}

#[test]
fn read_stack_decodes_absolute_and_current_positions() {
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    for (raw_offset, expected) in [
        (
            8192,
            ReadStartingPoint::Absolute(FileOffset::from_bytes(8192)),
        ),
        (
            super::signed_special_offset(wdk_sys::FILE_USE_FILE_POINTER_POSITION),
            ReadStartingPoint::CurrentFilePosition,
        ),
    ] {
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            FileObject: file_object.as_ptr(),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        stack.Parameters.Read = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_4 {
            Length: 4096,
            Key: 17,
            Flags: 0,
            ByteOffset: wdk_sys::LARGE_INTEGER {
                QuadPart: raw_offset,
            },
            ..Default::default()
        };

        let current = current_stack_fixture(&mut stack);
        assert!(current.is_ok());
        if let Ok(current) = current {
            let read = current.read();
            assert!(read.is_ok());
            if let Ok(read) = read {
                assert_eq!(read.starting_point(), expected);
                assert_eq!(read.length().as_usize(), 4096);
                assert_eq!(read.key(), super::ByteRangeLockKey::from_ulong(17));
            }
        }
    }
}

#[test]
fn read_stack_rejects_end_of_file_and_unknown_negative_positions() {
    for raw_offset in [
        super::signed_special_offset(wdk_sys::FILE_WRITE_TO_END_OF_FILE),
        -3,
    ] {
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            FileObject: NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr(),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        stack.Parameters.Read = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_4 {
            Length: 1,
            Key: 0,
            Flags: 0,
            ByteOffset: wdk_sys::LARGE_INTEGER {
                QuadPart: raw_offset,
            },
            ..Default::default()
        };

        let current = current_stack_fixture(&mut stack);
        assert!(current.is_ok());
        if let Ok(current) = current {
            assert_eq!(
                current
                    .read()
                    .err()
                    .map(crate::kernel::status::DriverError::ntstatus),
                Some(STATUS_INVALID_PARAMETER)
            );
        }
    }
}

#[test]
fn write_stack_decodes_absolute_current_and_end_positions() {
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    for (raw_offset, expected) in [
        (
            4096,
            WriteStartingPoint::Absolute(FileOffset::from_bytes(4096)),
        ),
        (
            super::signed_special_offset(wdk_sys::FILE_USE_FILE_POINTER_POSITION),
            WriteStartingPoint::CurrentFilePosition,
        ),
        (
            super::signed_special_offset(wdk_sys::FILE_WRITE_TO_END_OF_FILE),
            WriteStartingPoint::EndOfFile,
        ),
    ] {
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            FileObject: file_object.as_ptr(),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        stack.Parameters.Write = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_5 {
            Length: 2048,
            Key: 23,
            Flags: 0,
            ByteOffset: wdk_sys::LARGE_INTEGER {
                QuadPart: raw_offset,
            },
            ..Default::default()
        };

        let current = current_stack_fixture(&mut stack);
        assert!(current.is_ok());
        if let Ok(current) = current {
            let write = current.write();
            assert!(write.is_ok());
            if let Ok(write) = write {
                assert_eq!(write.starting_point(), expected);
                assert_eq!(write.length().as_usize(), 2048);
                assert_eq!(write.key(), super::ByteRangeLockKey::from_ulong(23));
            }
        }
    }
}

#[test]
fn write_stack_rejects_unknown_negative_position() {
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        FileObject: NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr(),
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    stack.Parameters.Write = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_5 {
        Length: 1,
        Key: 0,
        Flags: 0,
        ByteOffset: wdk_sys::LARGE_INTEGER { QuadPart: -3 },
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        assert_eq!(
            current
                .write()
                .err()
                .map(crate::kernel::status::DriverError::ntstatus),
            Some(STATUS_INVALID_PARAMETER)
        );
    }
}

#[test]
fn dispatch_target_decodes_data_io_kind() {
    let mut device = wdk_sys::DEVICE_OBJECT::default();
    for (flags, expected) in [
        (0, DataIoKind::Handle),
        (wdk_sys::IRP_PAGING_IO, DataIoKind::Paging),
    ] {
        let mut irp = wdk_sys::IRP {
            Flags: flags,
            ..wdk_sys::IRP::default()
        };
        let mut received = received_irp_fixture(&mut device, &mut irp);
        assert!(received.is_ok());
        if let Ok(received) = received.as_mut() {
            assert_eq!(
                received.with_active(|active| active.data_io_kind()),
                expected
            );
        }
    }
}

#[test]
fn granted_access_projects_regular_file_write_authority() {
    for (raw, expected) in [
        (0, RegularFileWriteAccess::Denied),
        (
            wdk_sys::FILE_APPEND_DATA,
            RegularFileWriteAccess::AppendOnly,
        ),
        (wdk_sys::FILE_WRITE_DATA, RegularFileWriteAccess::Positional),
        (
            wdk_sys::FILE_WRITE_DATA | wdk_sys::FILE_APPEND_DATA,
            RegularFileWriteAccess::Positional,
        ),
    ] {
        assert_eq!(
            super::GrantedAccess::from_authorized(
                raw,
                super::ValidDataLengthAccess::Denied,
                super::NamespaceReplacementAccess::CheckDescriptor,
            )
            .regular_file_write_access(),
            expected
        );
    }
}

/// Forced user-mode checks must reach the native security check even when a kernel request
/// carries previously granted access. The user-mode harness reports native checks unsupported.
#[test]
fn forced_user_access_does_not_reuse_kernel_grants() -> Result<(), DriverError> {
    let security = ext4_core::Ext4Security::new(
        ext4_core::Ext4Owner::new(
            ext4_core::Ext4Uid::from_u32(0),
            ext4_core::Ext4Gid::from_u32(0),
        ),
        ext4_core::Ext4Permissions::new(0)?,
    );
    let identity = ext4_security::IdentityMap::empty();
    let descriptor = crate::request::security::CreateSecurityDescriptor::from_access(
        ext4_core::Ext4Access::from_mode(security),
        &identity,
    )?;
    let requested = super::DesiredAccess::from_raw(wdk_sys::GENERIC_WRITE);
    for policy in [
        CreateAccessCheck::HonorRequestorMode,
        CreateAccessCheck::ForceUserMode,
    ] {
        let mut access_state = wdk_sys::ACCESS_STATE {
            PreviouslyGrantedAccess: wdk_sys::FILE_ALL_ACCESS,
            ..wdk_sys::ACCESS_STATE::default()
        };
        let mut context = wdk_sys::IO_SECURITY_CONTEXT {
            AccessState: core::ptr::from_mut(&mut access_state),
            DesiredAccess: requested.as_raw(),
            ..wdk_sys::IO_SECURITY_CONTEXT::default()
        };
        let mut stack = wdk_sys::IO_STACK_LOCATION::default();
        let mut file = wdk_sys::FILE_OBJECT::default();
        stack.FileObject = core::ptr::from_mut(&mut file);
        stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
            SecurityContext: core::ptr::from_mut(&mut context),
            ..Default::default()
        };
        let kernel_mode = wdk_sys::KPROCESSOR_MODE::try_from(wdk_sys::_MODE::KernelMode)
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        let current = current_stack_fixture(&mut stack)?;
        let mut state = current.create_access_state(kernel_mode, policy)?;
        assert_eq!(state.intent, super::CreateIntent::Ordinary);
        assert_eq!(state.disposition, CreateDisposition::Supersede);
        let result = state.authorize_requested(descriptor.as_native(), requested, None, 0);
        match policy {
            CreateAccessCheck::HonorRequestorMode => {
                assert_eq!(result?.as_raw(), wdk_sys::FILE_ALL_ACCESS);
            }
            CreateAccessCheck::ForceUserMode => {
                assert_eq!(result, Err(DriverError::NotSupported));
            }
        }
    }
    Ok(())
}

#[test]
fn generic_mapping_preserves_maximum_for_security_evaluation() {
    assert_eq!(
        super::map_file_generic_access(wdk_sys::GENERIC_READ | wdk_sys::MAXIMUM_ALLOWED),
        wdk_sys::FILE_GENERIC_READ | wdk_sys::MAXIMUM_ALLOWED
    );
}

#[test]
fn granted_access_projects_delete_authority() {
    assert_eq!(
        super::GrantedAccess::from_authorized(
            0,
            super::ValidDataLengthAccess::Denied,
            super::NamespaceReplacementAccess::CheckDescriptor,
        )
        .delete_access(),
        super::DeleteAccess::Denied
    );
    assert_eq!(
        super::GrantedAccess::from_authorized(
            wdk_sys::DELETE,
            super::ValidDataLengthAccess::Denied,
            super::NamespaceReplacementAccess::CheckDescriptor,
        )
        .delete_access(),
        super::DeleteAccess::Granted
    );
    assert_eq!(
        super::DeleteAccess::Denied.require(),
        Err(crate::kernel::status::DriverError::AccessDenied)
    );
    assert_eq!(super::DeleteAccess::Granted.require(), Ok(()));
}

#[test]
fn restore_grants_for_replacement_are_narrower_than_restore_open_rights() {
    use super::NamespaceReplacementAccess::{self, CheckDescriptor, Restore};
    for (granted, expected) in [
        (0, CheckDescriptor),
        (wdk_sys::FILE_READ_ATTRIBUTES, CheckDescriptor),
        (wdk_sys::FILE_APPEND_DATA, CheckDescriptor),
        (wdk_sys::FILE_WRITE_EA, CheckDescriptor),
        (wdk_sys::WRITE_DAC, CheckDescriptor),
        (wdk_sys::WRITE_OWNER, CheckDescriptor),
        (wdk_sys::FILE_WRITE_DATA, Restore),
        (wdk_sys::FILE_WRITE_ATTRIBUTES, Restore),
        (wdk_sys::DELETE, Restore),
    ] {
        assert_eq!(
            NamespaceReplacementAccess::from_restore_grant(granted),
            expected
        );
    }
    let ordinary_delete = super::GrantedAccess::from_authorized(
        wdk_sys::DELETE,
        super::ValidDataLengthAccess::Denied,
        CheckDescriptor,
    );
    assert_eq!(
        ordinary_delete.delete_access(),
        super::DeleteAccess::Granted
    );
    assert_eq!(ordinary_delete.namespace_replacement(), CheckDescriptor);
}

#[test]
fn granted_access_projects_file_attributes_write_authority() {
    assert_eq!(
        super::GrantedAccess::from_authorized(
            0,
            super::ValidDataLengthAccess::Denied,
            super::NamespaceReplacementAccess::CheckDescriptor,
        )
        .file_attributes_write_access(),
        super::FileAttributesWriteAccess::Denied
    );
    assert_eq!(
        super::GrantedAccess::from_authorized(
            wdk_sys::FILE_WRITE_ATTRIBUTES,
            super::ValidDataLengthAccess::Denied,
            super::NamespaceReplacementAccess::CheckDescriptor,
        )
        .file_attributes_write_access(),
        super::FileAttributesWriteAccess::Granted
    );
}

#[test]
fn create_stack_accepts_no_intermediate_append_access() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut security_context = wdk_sys::IO_SECURITY_CONTEXT {
        DesiredAccess: wdk_sys::FILE_APPEND_DATA,
        ..wdk_sys::IO_SECURITY_CONTEXT::default()
    };
    stack.FileObject = NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr();
    stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
        SecurityContext: core::ptr::addr_of_mut!(security_context),
        Options: (FILE_OPEN_DISPOSITION << CREATE_DISPOSITION_SHIFT)
            | wdk_sys::FILE_NO_INTERMEDIATE_BUFFERING,
        FileAttributes: 0,
        ShareAccess: 0,
        EaLength: 0,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let create = current.create();
        assert!(create.is_ok());
        if let Ok(create) = create {
            assert_eq!(
                create.parameters().transfer_buffering(),
                CreateTransferBuffering::NoIntermediate
            );
            assert_eq!(
                create.parameters().desired_access().as_raw(),
                wdk_sys::FILE_APPEND_DATA
            );
        }
    }
}

#[test]
fn set_file_stack_decodes_position_information() {
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        FileObject: NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr(),
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    stack.Parameters.SetFile = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_10 {
        Length: u32::try_from(core::mem::size_of::<wdk_sys::FILE_POSITION_INFORMATION>())
            .unwrap_or(u32::MAX),
        FileInformationClass: wdk_sys::_FILE_INFORMATION_CLASS::FilePositionInformation,
        FileObject: core::ptr::null_mut(),
        __bindgen_anon_1:
            wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_10__bindgen_ty_1::default(),
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let set = current.set_file();
        assert!(set.is_ok());
        if let Ok(set) = set {
            assert_eq!(set.operation(), SetFileOperation::Position);
        }
    }
}

#[test]
fn query_file_stack_preserves_file_object_length_and_class() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    stack.FileObject = file_object.as_ptr();
    stack.Parameters.QueryFile = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_9 {
        Length: 64,
        FileInformationClass: wdk_sys::_FILE_INFORMATION_CLASS::FileStandardInformation,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let query = current.query_file();
        assert!(query.is_ok());
        if let Ok(query) = query {
            assert_eq!(
                current
                    .file_object()
                    .ok()
                    .map(ActiveFileObject::address)
                    .map(KernelFileObject::as_non_null),
                Some(file_object)
            );
            assert_eq!(query.length().as_usize(), 64);
            assert_eq!(
                query.information_class(),
                QueryFileInformationClass::Standard
            );
        }
    }
}

#[test]
fn query_file_stack_decodes_name_attribute_tag_and_link_classes() {
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    for (raw_class, expected) in [
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileNameInformation,
            QueryFileInformationClass::Name,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileNormalizedNameInformation,
            QueryFileInformationClass::NormalizedName,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileAllInformation,
            QueryFileInformationClass::All,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileAttributeTagInformation,
            QueryFileInformationClass::AttributeTag,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileStandardLinkInformation,
            QueryFileInformationClass::StandardLink,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileHardLinkInformation,
            QueryFileInformationClass::HardLink,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileIdInformation,
            QueryFileInformationClass::Id,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileStatBasicInformation,
            QueryFileInformationClass::StatBasic,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileCaseSensitiveInformation,
            QueryFileInformationClass::CaseSensitive,
        ),
    ] {
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            FileObject: file_object.as_ptr(),
            Parameters: wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1 {
                QueryFile: wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_9 {
                    Length: 64,
                    FileInformationClass: raw_class,
                    ..Default::default()
                },
            },
            ..wdk_sys::IO_STACK_LOCATION::default()
        };

        let current = current_stack_fixture(&mut stack);
        assert!(current.is_ok());
        if let Ok(current) = current {
            let query = current.query_file();
            assert!(query.is_ok());
            if let Ok(query) = query {
                assert_eq!(query.information_class(), expected);
            }
        }
    }
}

#[test]
fn set_file_stack_preserves_file_object_length_and_class() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    stack.FileObject = file_object.as_ptr();
    stack.Parameters.SetFile = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_10 {
        Length: 40,
        FileInformationClass: wdk_sys::_FILE_INFORMATION_CLASS::FileBasicInformation,
        FileObject: core::ptr::null_mut(),
        __bindgen_anon_1:
            wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_10__bindgen_ty_1::default(),
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let set = current.set_file();
        assert!(set.is_ok());
        if let Ok(set) = set {
            assert_eq!(
                current
                    .file_object()
                    .ok()
                    .map(ActiveFileObject::address)
                    .map(KernelFileObject::as_non_null),
                Some(file_object)
            );
            assert_eq!(set.length().as_usize(), 40);
            assert_eq!(set.operation(), SetFileOperation::Basic);
        }
    }
}

#[test]
fn set_file_stack_retains_eof_protocol_and_namespace_parent() {
    let mut file = wdk_sys::FILE_OBJECT::default();
    let mut parent = wdk_sys::FILE_OBJECT::default();
    for (class, advance, expected) in [
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileEndOfFileInformation,
            0,
            SetFileOperation::Resize,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileEndOfFileInformation,
            1,
            SetFileOperation::AdvanceValidDataLength,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileValidDataLengthInformation,
            0,
            SetFileOperation::ValidDataLength,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileLinkInformation,
            0,
            SetFileOperation::Link(super::NamespaceParent::SourceDirectory),
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileLinkInformationEx,
            0,
            SetFileOperation::LinkEx(super::NamespaceParent::SourceDirectory),
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileCaseSensitiveInformation,
            0,
            SetFileOperation::CaseSensitive,
        ),
    ] {
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            FileObject: core::ptr::from_mut(&mut file),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        stack.Parameters.SetFile = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_10 {
            Length: 40, FileInformationClass: class, FileObject: core::ptr::null_mut(),
            __bindgen_anon_1: wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_10__bindgen_ty_1 {
                __bindgen_anon_1: wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_10__bindgen_ty_1__bindgen_ty_1 { ReplaceIfExists: 0, AdvanceOnly: advance },
            },
        ..Default::default()
    };
        let current = current_stack_fixture(&mut stack);
        assert!(current.is_ok());
        if let Ok(current) = current {
            assert_eq!(
                current.set_file().map(super::SetFileStack::operation),
                Ok(expected)
            );
        }
    }
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        FileObject: core::ptr::from_mut(&mut file),
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    stack.Parameters.SetFile = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_10 {
        Length: 40,
        FileInformationClass: wdk_sys::_FILE_INFORMATION_CLASS::FileRenameInformation,
        FileObject: core::ptr::from_mut(&mut parent),
        __bindgen_anon_1:
            wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_10__bindgen_ty_1::default(),
        ..Default::default()
    };
    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let operation = current.set_file().map(super::SetFileStack::operation);
        assert!(operation.is_ok());
        assert!(matches!(
            operation,
            Ok(SetFileOperation::Rename(
                super::NamespaceParent::TargetDirectory(_)
            ))
        ));
        if let Ok(SetFileOperation::Rename(super::NamespaceParent::TargetDirectory(view))) =
            operation
        {
            assert_eq!(view.as_ptr(), core::ptr::from_mut(&mut parent));
        }
    }
}

#[test]
fn file_information_stack_rejects_unsupported_class_before_handler() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    stack.FileObject = file_object.as_ptr();
    stack.Parameters.QueryFile = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_9 {
        Length: 64,
        FileInformationClass: wdk_sys::_FILE_INFORMATION_CLASS::FileRenameInformation,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        assert_eq!(
            current
                .query_file()
                .err()
                .map(crate::kernel::status::DriverError::ntstatus),
            Some(wdk_sys::STATUS_INVALID_INFO_CLASS)
        );
    }
}

#[test]
fn query_directory_stack_decodes_restart_pattern_length_class_and_emission() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    let file_name = NonNull::<wdk_sys::UNICODE_STRING>::dangling();
    stack.FileObject = file_object.as_ptr();
    stack.Flags =
        u8::try_from(wdk_sys::SL_RESTART_SCAN | wdk_sys::SL_RETURN_SINGLE_ENTRY).unwrap_or(u8::MAX);
    stack.Parameters.QueryDirectory = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_6 {
        Length: 128,
        FileName: file_name.as_ptr(),
        FileInformationClass: wdk_sys::_FILE_INFORMATION_CLASS::FileDirectoryInformation,
        FileIndex: 3,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let query = current.query_directory();
        assert!(query.is_ok());
        if let Ok(query) = query {
            assert_eq!(
                current
                    .file_object()
                    .ok()
                    .map(ActiveFileObject::address)
                    .map(KernelFileObject::as_non_null),
                Some(file_object)
            );
            assert_eq!(query.cursor_position(), DirectoryCursorPosition::Restart);
            assert!(current.query_directory_file_name().ok().flatten().is_some());
            assert_eq!(query.entry_emission(), DirectoryEntryEmission::Single);
            assert_eq!(query.length().as_usize(), 128);
            assert_eq!(
                query.information_class(),
                DirectoryInformationClass::Directory
            );
        }
    }
}

#[test]
fn query_directory_stack_decodes_names_class() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    stack.FileObject = file_object.as_ptr();
    stack.Parameters.QueryDirectory = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_6 {
        Length: 128,
        FileName: core::ptr::null_mut(),
        FileInformationClass: wdk_sys::_FILE_INFORMATION_CLASS::FileNamesInformation,
        FileIndex: 0,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let query = current.query_directory();
        assert!(query.is_ok());
        if let Ok(query) = query {
            assert_eq!(query.information_class(), DirectoryInformationClass::Names);
        }
    }
}

#[test]
fn query_directory_search_expression_does_not_select_cursor_position() {
    let result = (|| -> Result<(), DriverError> {
        let mut file = wdk_sys::FILE_OBJECT::default();
        let mut name = wdk_sys::UNICODE_STRING::default();
        for file_name in [core::ptr::null_mut(), core::ptr::addr_of_mut!(name)] {
            for (flags, expected) in [
                (0, DirectoryCursorPosition::Current),
                (
                    wdk_sys::SL_NO_CURSOR_UPDATE,
                    DirectoryCursorPosition::Independent,
                ),
                (
                    wdk_sys::SL_NO_CURSOR_UPDATE | wdk_sys::SL_RESTART_SCAN,
                    DirectoryCursorPosition::Independent,
                ),
                (wdk_sys::SL_RESTART_SCAN, DirectoryCursorPosition::Restart),
                (
                    wdk_sys::SL_INDEX_SPECIFIED,
                    DirectoryCursorPosition::Index(super::DirectoryEntryIndex(37)),
                ),
            ] {
                let mut stack = wdk_sys::IO_STACK_LOCATION {
                    FileObject: core::ptr::addr_of_mut!(file),
                    Flags: u8::try_from(flags).map_err(|_| DriverError::InvalidParameter)?,
                    ..wdk_sys::IO_STACK_LOCATION::default()
                };
                stack.Parameters.QueryDirectory =
                    wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_6 {
                        Length: 128,
                        FileName: file_name,
                        FileInformationClass:
                            wdk_sys::_FILE_INFORMATION_CLASS::FileNamesInformation,
                        FileIndex: 37,
                        ..Default::default()
                    };
                assert_eq!(
                    current_stack_fixture(&mut stack)?
                        .query_directory()?
                        .cursor_position(),
                    expected
                );
            }
        }
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn query_directory_stack_decodes_identity_classes() {
    for (raw, expected) in [
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileIdFullDirectoryInformation,
            DirectoryInformationClass::IdFull,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileIdBothDirectoryInformation,
            DirectoryInformationClass::IdBoth,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileIdExtdDirectoryInformation,
            DirectoryInformationClass::IdExtd,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileIdExtdBothDirectoryInformation,
            DirectoryInformationClass::IdExtdBoth,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileId64ExtdDirectoryInformation,
            DirectoryInformationClass::Id64Extd,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileId64ExtdBothDirectoryInformation,
            DirectoryInformationClass::Id64ExtdBoth,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileIdAllExtdDirectoryInformation,
            DirectoryInformationClass::IdAllExtd,
        ),
        (
            wdk_sys::_FILE_INFORMATION_CLASS::FileIdAllExtdBothDirectoryInformation,
            DirectoryInformationClass::IdAllExtdBoth,
        ),
    ] {
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            FileObject: NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr(),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        stack.Parameters.QueryDirectory = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_6 {
            Length: 128,
            FileName: core::ptr::null_mut(),
            FileInformationClass: raw,
            FileIndex: 0,
            ..Default::default()
        };

        let current = current_stack_fixture(&mut stack);
        assert!(current.is_ok());
        if let Ok(current) = current {
            assert_eq!(
                current
                    .query_directory()
                    .ok()
                    .map(|query| query.information_class()),
                Some(expected)
            );
        }
    }
}

#[test]
fn query_directory_stack_decodes_index_cursor() {
    let mut stack = wdk_sys::IO_STACK_LOCATION::default();
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    stack.FileObject = file_object.as_ptr();
    stack.Flags = u8::try_from(wdk_sys::SL_INDEX_SPECIFIED).unwrap_or(u8::MAX);
    stack.Parameters.QueryDirectory = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_6 {
        Length: 128,
        FileName: core::ptr::null_mut(),
        FileInformationClass: wdk_sys::_FILE_INFORMATION_CLASS::FileDirectoryInformation,
        FileIndex: 3,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let query = current.query_directory();
        assert!(query.is_ok());
        if let Ok(query) = query {
            assert_eq!(
                query.cursor_position(),
                DirectoryCursorPosition::Index(super::DirectoryEntryIndex(3))
            );
            assert_eq!(query.entry_emission(), DirectoryEntryEmission::Multiple);
        }
    }
}

#[test]
fn notify_directory_stack_decodes_filter_and_scope() {
    let mut file_object_storage = wdk_sys::FILE_OBJECT::default();
    let file_object = NonNull::from(&mut file_object_storage);
    let completion_filter = wdk_sys::FILE_NOTIFY_CHANGE_FILE_NAME
        | wdk_sys::FILE_NOTIFY_CHANGE_ATTRIBUTES
        | wdk_sys::FILE_NOTIFY_CHANGE_SECURITY;
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        MinorFunction: u8::try_from(wdk_sys::IRP_MN_NOTIFY_CHANGE_DIRECTORY).unwrap_or(u8::MAX),
        Flags: u8::try_from(wdk_sys::SL_WATCH_TREE).unwrap_or(u8::MAX),
        FileObject: file_object.as_ptr(),
        ..wdk_sys::IO_STACK_LOCATION::default()
    };
    stack.Parameters.NotifyDirectory = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_7 {
        Length: 512,
        CompletionFilter: completion_filter,
        ..Default::default()
    };

    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let notification = current.notify_directory();
        assert!(notification.is_ok());
        if let Ok(notification) = notification {
            assert_eq!(
                current
                    .file_object()
                    .ok()
                    .map(ActiveFileObject::address)
                    .map(KernelFileObject::as_non_null),
                Some(file_object)
            );
            assert_eq!(
                notification.completion_filter(),
                DirectoryChangeFilter(completion_filter)
            );
            assert_eq!(notification.watch_scope(), DirectoryWatchScope::Subtree);
        }
    }

    assert_eq!(
        DirectoryChangeFilter(wdk_sys::FILE_NOTIFY_CHANGE_NAME).bits(),
        wdk_sys::FILE_NOTIFY_CHANGE_NAME
    );
    assert_eq!(
        DirectoryChangeFilter(completion_filter).bits(),
        completion_filter
    );

    stack.Flags = 0;
    let current = current_stack_fixture(&mut stack);
    assert!(current.is_ok());
    if let Ok(current) = current {
        let notification = current.notify_directory();
        assert!(notification.is_ok());
        if let Ok(notification) = notification {
            assert_eq!(
                notification.watch_scope(),
                DirectoryWatchScope::DirectChildren
            );
        }
    }
}

#[test]
fn notify_directory_ex_stack_preserves_minor_and_information_class() {
    for (raw, expected) in [
        (
            wdk_sys::_DIRECTORY_NOTIFY_INFORMATION_CLASS::DirectoryNotifyInformation,
            DirectoryNotifyInformationClass::Standard,
        ),
        (
            wdk_sys::_DIRECTORY_NOTIFY_INFORMATION_CLASS::DirectoryNotifyExtendedInformation,
            DirectoryNotifyInformationClass::Extended,
        ),
        (
            wdk_sys::_DIRECTORY_NOTIFY_INFORMATION_CLASS::DirectoryNotifyFullInformation,
            DirectoryNotifyInformationClass::Full,
        ),
    ] {
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            MinorFunction: u8::try_from(wdk_sys::IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX)
                .unwrap_or(u8::MAX),
            FileObject: NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr(),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        stack.Parameters.NotifyDirectoryEx =
            wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_8 {
                Length: 512,
                CompletionFilter: wdk_sys::FILE_NOTIFY_CHANGE_FILE_NAME,
                DirectoryNotifyInformationClass: raw,
                ..Default::default()
            };

        let current = current_stack_fixture(&mut stack);
        assert!(current.is_ok());
        if let Ok(current) = current {
            assert_eq!(
                current.directory_control_minor(),
                DirectoryControlMinorFunction::NotifyChangeDirectoryEx
            );
            assert_eq!(current.notify_directory_ex(), Ok(expected));
        }
    }
}

#[test]
fn notify_directory_stack_rejects_empty_and_unknown_filters() {
    let mut stack = wdk_sys::IO_STACK_LOCATION {
        MinorFunction: u8::try_from(wdk_sys::IRP_MN_NOTIFY_CHANGE_DIRECTORY).unwrap_or(u8::MAX),
        FileObject: NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr(),
        ..wdk_sys::IO_STACK_LOCATION::default()
    };

    for completion_filter in [0, 1_u32 << 31] {
        stack.Parameters.NotifyDirectory =
            wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_7 {
                Length: 0,
                CompletionFilter: completion_filter,
                ..Default::default()
            };

        let current = current_stack_fixture(&mut stack);
        assert!(current.is_ok());
        if let Ok(current) = current {
            assert_eq!(
                current
                    .notify_directory()
                    .err()
                    .map(crate::kernel::status::DriverError::ntstatus),
                Some(STATUS_INVALID_PARAMETER)
            );
        }
    }
}

#[test]
fn create_oplock_policy_rejects_ambiguous_flags() {
    let desired = DesiredAccess::from_raw(wdk_sys::FILE_READ_ATTRIBUTES);
    let shared = ShareAccess::from_raw(FILE_SHARE_ACCESS_MASK);
    assert!(shared.is_ok());
    let Ok(shared) = shared else { return };
    assert_eq!(
        OplockCreatePolicy::decode(0, desired, shared),
        Ok(OplockCreatePolicy::Ordinary)
    );
    assert_eq!(
        OplockCreatePolicy::decode(wdk_sys::FILE_COMPLETE_IF_OPLOCKED, desired, shared),
        Ok(OplockCreatePolicy::CompleteIfOplocked)
    );
    assert_eq!(
        OplockCreatePolicy::decode(wdk_sys::FILE_OPEN_REQUIRING_OPLOCK, desired, shared),
        Ok(OplockCreatePolicy::RequireUnbrokenOplock)
    );
    assert_eq!(
        OplockCreatePolicy::decode(
            wdk_sys::FILE_COMPLETE_IF_OPLOCKED | wdk_sys::FILE_OPEN_REQUIRING_OPLOCK,
            desired,
            shared,
        ),
        Err(DriverError::InvalidParameter)
    );
}

#[test]
fn reserve_filter_oplock_requires_exact_access_and_sharing() {
    let shared = ShareAccess::from_raw(FILE_SHARE_ACCESS_MASK);
    assert!(shared.is_ok());
    let Ok(shared) = shared else { return };
    assert_eq!(
        OplockCreatePolicy::decode(
            wdk_sys::FILE_RESERVE_OPFILTER,
            DesiredAccess::from_raw(wdk_sys::FILE_READ_ATTRIBUTES),
            shared,
        ),
        Ok(OplockCreatePolicy::ReserveFilter)
    );
    assert_eq!(
        OplockCreatePolicy::decode(
            wdk_sys::FILE_RESERVE_OPFILTER,
            DesiredAccess::from_raw(wdk_sys::FILE_READ_ATTRIBUTES | wdk_sys::SYNCHRONIZE),
            shared,
        ),
        Err(DriverError::InvalidParameter)
    );
    let read_only_share = u16::try_from(wdk_sys::FILE_SHARE_READ)
        .map_err(|_| DriverError::InvalidParameter)
        .and_then(ShareAccess::from_raw);
    assert!(read_only_share.is_ok());
    let Ok(read_only_share) = read_only_share else {
        return;
    };
    assert_eq!(
        OplockCreatePolicy::decode(
            wdk_sys::FILE_RESERVE_OPFILTER,
            DesiredAccess::from_raw(wdk_sys::FILE_READ_ATTRIBUTES),
            read_only_share,
        ),
        Err(DriverError::InvalidParameter)
    );
}
#[test]
fn normalized_names_retain_create_time_traversal_authority() {
    use crate::state::{NormalizedNameAccess, OpenedLocation};

    let file_id = crate::metadata::WindowsFileId::from_u64(16);
    assert!(file_id.is_ok());
    let Ok(file_id) = file_id else {
        return;
    };
    let metadata_only = super::GrantedAccess::from_authorized(
        wdk_sys::FILE_READ_ATTRIBUTES,
        super::ValidDataLengthAccess::Denied,
        super::NamespaceReplacementAccess::CheckDescriptor,
    );
    assert_eq!(
        NormalizedNameAccess::for_open(&OpenedLocation::Root, metadata_only).require(),
        Ok(())
    );
    assert_eq!(
        NormalizedNameAccess::for_open(&OpenedLocation::FileReference(file_id), metadata_only)
            .require(),
        Err(DriverError::AccessDenied)
    );
    let traverse = super::GrantedAccess::from_authorized(
        wdk_sys::FILE_TRAVERSE,
        super::ValidDataLengthAccess::Denied,
        super::NamespaceReplacementAccess::CheckDescriptor,
    );
    assert_eq!(
        NormalizedNameAccess::for_open(&OpenedLocation::FileReference(file_id), traverse).require(),
        Ok(())
    );
}

#[test]
fn pnp_minors_decode_without_a_file_object() {
    for (raw, expected, seeds_success) in [
        (1, super::PnpMinor::QueryRemove, true),
        (2, super::PnpMinor::Remove, true),
        (3, super::PnpMinor::CancelRemove, true),
        (0x17, super::PnpMinor::SurpriseRemoval, true),
        (0, super::PnpMinor::Other, false),
    ] {
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            MajorFunction: 0x1B,
            MinorFunction: raw,
            ..Default::default()
        };
        assert!(stack.FileObject.is_null());
        assert_eq!(
            current_stack_fixture(&mut stack).map(|current| current.pnp_minor()),
            Ok(expected)
        );
        assert_eq!(expected.initializes_success(), seeds_success);
    }
}

#[test]
fn exclusive_open_permission_is_independent_of_returned_handle_rights() {
    for (options, share, required) in [
        (0, 0, false),
        (wdk_sys::FILE_DISALLOW_EXCLUSIVE, 0, true),
        (
            wdk_sys::FILE_DISALLOW_EXCLUSIVE,
            wdk_sys::FILE_SHARE_READ,
            false,
        ),
    ] {
        let parameters = super::CreateParameters::decode(
            wdk_sys::FILE_READ_DATA,
            (super::FILE_OPEN_DISPOSITION << super::CREATE_DISPOSITION_SHIFT) | options,
            u16::try_from(share).unwrap_or_default(),
            super::IrpBufferLength(0),
            0,
        );
        assert!(parameters.is_ok());
        if let Ok(parameters) = parameters {
            assert_eq!(parameters.require_writable_exclusive(), required);
            assert_eq!(
                parameters.desired_access().as_raw(),
                wdk_sys::FILE_READ_DATA
            );
            assert_eq!(parameters.existing_operation_required_access(), 0);
        }
    }
}

#[test]
fn destructive_create_actions_use_native_information_values() {
    assert_eq!(super::CreateAction::Overwritten.as_ulong(), 3);
    assert_eq!(super::CreateAction::Superseded.as_ulong(), 0);
}

#[test]
fn ea_validation_failure_preserves_record_offset() {
    let completion = IrpCompletion::from_error(DriverError::InvalidEaBuffer { offset: 28 });
    assert_eq!(completion.status(), wdk_sys::STATUS_EA_LIST_INCONSISTENT);
    assert_eq!(completion.information().as_ulong_ptr(), 28);
    let status = i32::from_ne_bytes(0xC000_0276_u32.to_ne_bytes());
    assert_eq!(
        IrpCompletion::from_error(DriverError::ReparseValidationFailed(status)).status(),
        status
    );
}
