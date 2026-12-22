//! PnP subscription and joined system-thread ownership for hidden volume discovery.

use alloc::boxed::Box;
use core::pin::Pin;
use core::sync::atomic::{AtomicPtr, AtomicU8, Ordering};
use core::{cell::UnsafeCell, ffi::c_void, marker::PhantomPinned, ptr::NonNull};
use ext4_core::ExtVolumeSignature;
use wdk_sys::{NTSTATUS, STATUS_SUCCESS};

use super::DiscoveryIo;
use crate::kernel::device_interface::{VolumeInterfaceClass, VolumeInterfaces, unicode_string};
use crate::kernel::operational_trace::{OperationalOutcome, OperationalPath, OperationalTrace};
use crate::kernel::{fatal::KernelWideInconsistency, ffi};
use crate::memory;
use crate::state::KernelDevice;

/// The callback can wake a dormant worker, but only activation grants publication authority.
#[derive(Clone, Copy, Eq, PartialEq)]
enum DiscoveryPhase {
    /// Observers exist but the filesystem is not yet registered.
    Dormant,
    /// The registered filesystem can receive discovered volumes.
    Running,
    /// Admission is closed while callbacks and the current scan are joined.
    Stopping,
}

impl DiscoveryPhase {
    /// Private atomic representation of the discovery lifecycle.
    const fn raw(self) -> u8 {
        match self {
            Self::Dormant => 0,
            Self::Running => 1,
            Self::Stopping => 2,
        }
    }
}

/// Whether an immutable interface snapshot was completely visited.
enum ScanProgress {
    /// Every candidate was visited or discovery admission closed.
    Complete,
    /// A completion-owned exchange prevents further submissions; resume with a fresh snapshot.
    Deferred,
}

/// Owns subscription closure and thread completion before releasing callback storage.
/// The control extension creates, activates and destroys this owner at PASSIVE_LEVEL.
pub(crate) struct VolumeDiscovery {
    /// Pinned independently from this movable owner; Drop never borrows its context mutably.
    context: Pin<Box<DiscoveryContext>>,
}

/// Only atomics and the native event are mutated after notification registration.
struct DiscoveryContext {
    /// Discovery admission, closed before unregistering callbacks.
    phase: AtomicU8,
    /// Coalescing auto-reset event; callbacks never wait for I/O or allocate.
    event: UnsafeCell<wdk_sys::KEVENT>,
    /// Owns bounded exchanges and retains every timed-out lower request until completion.
    io: DiscoveryIo,
    /// One PnP registration, atomically consumed on closure or initialization rollback.
    notification: AtomicPtr<c_void>,
    /// Sole joinable system-thread handle, absent until creation succeeds.
    thread: AtomicPtr<c_void>,
    /// Control device lifetime encloses this owner, including error-log submissions.
    owner: KernelDevice,
    /// Write-only provider capability retained until discovery unregisters and joins.
    trace: OperationalTrace,
    /// The native dispatcher event and callback context must never move.
    _pin: PhantomPinned,
}

impl VolumeDiscovery {
    /// Creates dormant discovery; the filesystem must be registered before activation.
    /// # Errors
    /// Reports channel or context allocation errors, missing driver identity, invalid attribute
    /// size, or native subscription or thread creation failure. A successful native call without
    /// its required registration or thread handle is a terminal inconsistency.
    #[expect(
        unsafe_code,
        reason = "pinned context publication is paired with unregister and join"
    )]
    pub(crate) fn start(owner: KernelDevice, trace: OperationalTrace) -> Result<Self, NTSTATUS> {
        let io = DiscoveryIo::try_new(owner)?;
        let context = memory::boxed_try_with(|| {
            Ok(DiscoveryContext {
                phase: AtomicU8::new(DiscoveryPhase::Dormant.raw()),
                event: UnsafeCell::new(wdk_sys::KEVENT::default()),
                io,
                notification: AtomicPtr::new(core::ptr::null_mut()),
                thread: AtomicPtr::new(core::ptr::null_mut()),
                owner,
                trace,
                _pin: PhantomPinned,
            })
        })
        .map_err(|error| error.ntstatus())?;
        let discovery = Self {
            context: Box::into_pin(context),
        };
        let context = discovery.context.as_ref().get_ref();
        unsafe {
            // SAFETY: This pinned event has no observers before registration below.
            ffi::KeInitializeEvent(
                context.event.get(),
                wdk_sys::_EVENT_TYPE::SynchronizationEvent,
                0,
            );
        }
        let driver = owner
            .driver_object()
            .ok_or(wdk_sys::STATUS_INVALID_PARAMETER)?;
        let address = core::ptr::from_ref(context).cast_mut().cast::<c_void>();
        let mut registration = core::ptr::null_mut();
        trace.record(
            OperationalPath::DiscoverySubscription,
            STATUS_SUCCESS,
            OperationalOutcome::Selected,
        );
        let status = unsafe {
            // SAFETY: Callback storage is initialized and pinned. The callback only signals;
            // INCLUDE_EXISTING may invoke it synchronously before this call returns.
            wdk_sys::ntddk::IoRegisterPlugPlayNotification(
                wdk_sys::_IO_NOTIFICATION_EVENT_CATEGORY::EventCategoryDeviceInterfaceChange,
                wdk_sys::PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES,
                core::ptr::from_ref(VolumeInterfaceClass::Hidden.guid())
                    .cast_mut()
                    .cast(),
                driver,
                Some(interface_change),
                address,
                &raw mut registration,
            )
        };
        trace.record_status(OperationalPath::DiscoverySubscription, status);
        native_success(status)?;
        if registration.is_null() {
            KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
        }
        context.notification.store(registration, Ordering::Release);
        let mut attributes = wdk_sys::OBJECT_ATTRIBUTES {
            Length: u32::try_from(size_of::<wdk_sys::OBJECT_ATTRIBUTES>())
                .map_err(|_| wdk_sys::STATUS_INVALID_PARAMETER)?,
            Attributes: wdk_sys::OBJ_KERNEL_HANDLE,
            ..wdk_sys::OBJECT_ATTRIBUTES::default()
        };
        let mut thread = core::ptr::null_mut();
        trace.record(
            OperationalPath::DiscoveryWorker,
            STATUS_SUCCESS,
            OperationalOutcome::Selected,
        );
        let status = unsafe {
            // SAFETY: Drop unregisters callbacks and joins any created thread before context drop.
            ffi::PsCreateSystemThread(
                &raw mut thread,
                wdk_sys::SYNCHRONIZE,
                &raw mut attributes,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                Some(discovery_thread),
                address,
            )
        };
        trace.record_status(OperationalPath::DiscoveryWorker, status);
        native_success(status)?;
        if thread.is_null() {
            KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
        }
        context.thread.store(thread, Ordering::Release);
        Ok(discovery)
    }

    /// Closes discovery admission, cancels its exchange and joins the worker for at most one second.
    /// A busy result retains callback storage and completion-owned lower I/O for a later stop.
    /// # Errors
    /// Returns STATUS_DEVICE_BUSY while lower I/O or thread completion remains pending.
    #[expect(
        unsafe_code,
        reason = "retirement retains pinned worker storage until a successful bounded join"
    )]
    pub(crate) fn stop(&self) -> Result<(), NTSTATUS> {
        let context = self.context.as_ref().get_ref();
        context
            .phase
            .store(DiscoveryPhase::Stopping.raw(), Ordering::Release);
        context.io.close();
        let registration = context
            .notification
            .swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !registration.is_null() {
            let status = unsafe {
                // SAFETY: The sole retirement owner consumes the registration; callbacks only wake.
                wdk_sys::ntddk::IoUnregisterPlugPlayNotificationEx(registration)
            };
            if status < STATUS_SUCCESS {
                KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
            }
        }
        context.wake();
        let thread = context.thread.load(Ordering::Acquire);
        if thread.is_null() {
            return Ok(());
        }
        let mut timeout = wdk_sys::LARGE_INTEGER {
            QuadPart: -10_000_000,
        };
        let status = unsafe {
            // SAFETY: Retirement retains the handle and pinned context throughout the bounded wait.
            ffi::ZwWaitForSingleObject(thread, 0, &raw mut timeout)
        };
        if status == wdk_sys::STATUS_TIMEOUT {
            return Err(wdk_sys::STATUS_DEVICE_BUSY);
        }
        if status != STATUS_SUCCESS {
            KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
        }
        if !context.io.idle() {
            return Err(wdk_sys::STATUS_DEVICE_BUSY);
        }
        if context.thread.swap(core::ptr::null_mut(), Ordering::AcqRel) != thread {
            KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
        }
        let status = unsafe {
            // SAFETY: Completion was observed and this owner consumes the sole thread handle.
            ffi::ZwClose(thread)
        };
        if status < STATUS_SUCCESS {
            KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
        }
        Ok(())
    }

    /// Grants the worker publication authority after successful filesystem registration.
    pub(crate) fn activate(&self) {
        if self
            .context
            .phase
            .compare_exchange(
                DiscoveryPhase::Dormant.raw(),
                DiscoveryPhase::Running.raw(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
        }
        self.context.wake();
    }
}

impl Drop for VolumeDiscovery {
    #[expect(
        unsafe_code,
        reason = "owner closes native observers before releasing their context"
    )]
    fn drop(&mut self) {
        let context = self.context.as_ref().get_ref();
        let previous_phase = context
            .phase
            .swap(DiscoveryPhase::Stopping.raw(), Ordering::AcqRel);
        if previous_phase == DiscoveryPhase::Running.raw() {
            KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
        }
        context.io.close();
        let registration = context
            .notification
            .swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !registration.is_null() {
            let status = unsafe {
                // SAFETY: This owner consumes its sole valid subscription and waits for callbacks.
                wdk_sys::ntddk::IoUnregisterPlugPlayNotificationEx(registration)
            };
            if status < STATUS_SUCCESS {
                KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
            }
        }
        context.wake();
        let thread = context.thread.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !thread.is_null() {
            if previous_phase != DiscoveryPhase::Dormant.raw() {
                KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
            }
            let status = unsafe {
                // SAFETY: Only dormant initialization rollback can retain a thread here; it cannot
                // enter lower I/O. Running discovery must finish explicit stop before destruction.
                ffi::ZwWaitForSingleObject(thread, 0, core::ptr::null_mut())
            };
            if status < STATUS_SUCCESS {
                KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
            }
            let status = unsafe {
                // SAFETY: Joined thread handle is released exactly once by this owner.
                ffi::ZwClose(thread)
            };
            if status < STATUS_SUCCESS {
                KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
            }
        }
    }
}

impl DiscoveryContext {
    /// Signals an initialized event without taking any PnP or filesystem lock.
    #[expect(
        unsafe_code,
        reason = "the WDK event is the callback-to-worker synchronization boundary"
    )]
    fn wake(&self) {
        unsafe {
            // SAFETY: Registration and worker lifetime are enclosed by the initialized event owner.
            let _previous_state = ffi::KeSetEvent(self.event.get(), 0, 0);
        }
    }

    /// Owns all blocking discovery I/O; duplicate notifications coalesce into snapshot rescans.
    #[expect(
        unsafe_code,
        reason = "only the owned system thread waits on the pinned native event"
    )]
    fn run(&self) {
        let mut rescan = false;
        loop {
            // Callback publication may precede its final reference release. While a late request
            // occupies the finite slot, recheck retirement without blocking stop or allocating.
            let mut interval = wdk_sys::LARGE_INTEGER {
                QuadPart: -1_000_000,
            };
            let pending = !self.io.idle();
            let timeout = if pending {
                &raw mut interval
            } else {
                core::ptr::null_mut()
            };
            if pending || !rescan {
                let status = unsafe {
                    // SAFETY: This is the only waiter; Drop signals and joins before event destruction.
                    ffi::KeWaitForSingleObject(
                        self.event.get().cast(),
                        wdk_sys::_KWAIT_REASON::Executive,
                        0,
                        0,
                        timeout,
                    )
                };
                if status < STATUS_SUCCESS {
                    KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
                }
            }
            let phase = self.phase.load(Ordering::Acquire);
            if phase == DiscoveryPhase::Stopping.raw() {
                return;
            }
            if phase == DiscoveryPhase::Dormant.raw() {
                continue;
            }
            if !self.io.idle() {
                rescan = true;
                continue;
            }
            self.trace.record(
                OperationalPath::DiscoveryScan,
                STATUS_SUCCESS,
                OperationalOutcome::Selected,
            );
            let scanned = self.scan();
            rescan = matches!(scanned, Ok(ScanProgress::Deferred));
            self.trace.record_status(
                OperationalPath::DiscoveryScan,
                scanned.as_ref().err().copied().unwrap_or(STATUS_SUCCESS),
            );
            if let Err(status) = scanned {
                self.report(status);
            }
        }
    }

    /// Scans one hidden-interface snapshot. An exchange still owned by the channel defers the
    /// remaining work to a fresh snapshot.
    /// # Errors
    /// Propagates enumeration or path decoding failures. Each candidate failure is reported
    /// separately and does not become the scan result.
    fn scan(&self) -> Result<ScanProgress, NTSTATUS> {
        let mut volumes = VolumeInterfaces::enumerate(VolumeInterfaceClass::Hidden)?;
        while let Some(path) = volumes.next_path()? {
            if self.phase.load(Ordering::Acquire) != DiscoveryPhase::Running.raw() {
                break;
            }
            if let Err(status) = self.probe(path) {
                self.report(status);
            }
            if !self.io.idle() {
                return Ok(ScanProgress::Deferred);
            }
        }
        Ok(ScanProgress::Complete)
    }

    /// Recognizes the volume without writing to it. While running, discovery can enable the
    /// existing PDO's standard interface after a signature match. Mount Manager owns the
    /// subsequent letter assignment. Failure there leaves the interface published and a
    /// later scan reconciles the current assignment before requesting another.
    /// # Errors
    ///
    /// Partitions outside GPT, ineligible GPT entries and signature mismatches are skipped.
    /// Invalid sector geometry, buffer sizing or allocation, unusable prefix data, native I/O,
    /// publication and drive-letter exhaustion can fail.
    #[expect(
        unsafe_code,
        reason = "referenced volume and owned buffers outlive each synchronous call"
    )]
    fn probe(&self, path: &[u16]) -> Result<(), NTSTATUS> {
        self.trace.record(
            OperationalPath::DiscoveryOpen,
            STATUS_SUCCESS,
            OperationalOutcome::Selected,
        );
        let opened = ReferencedDevice::open(path);
        self.trace.record_status(
            OperationalPath::DiscoveryOpen,
            opened.as_ref().err().copied().unwrap_or(STATUS_SUCCESS),
        );
        let volume = opened?;
        let mut gpt = 0_u8;
        let mut kind = wdk_sys::GUID::default();
        let mut attributes = 0_u64;
        self.trace.record(
            OperationalPath::DiscoveryPartition,
            STATUS_SUCCESS,
            OperationalOutcome::Selected,
        );
        let status = unsafe {
            // SAFETY: The file reference keeps the lower device live; outputs are writable.
            ext4win_query_volume_partition(
                self.io.as_ptr(),
                volume.device.as_ptr(),
                &raw mut gpt,
                &raw mut kind,
                &raw mut attributes,
            )
        };
        self.trace
            .record_status(OperationalPath::DiscoveryPartition, status);
        native_success(status)?;
        // Only a GPT entry can carry the Linux data type that admits automatic publication.
        if gpt == 0 || !super::admits_automatic_publication(&kind, attributes) {
            return Ok(());
        }
        let mut sector = 0_u32;
        self.trace.record(
            OperationalPath::DiscoveryGeometry,
            STATUS_SUCCESS,
            OperationalOutcome::Selected,
        );
        let status = unsafe {
            // SAFETY: Live referenced storage device with a synchronous output slot.
            ext4win_query_volume_sector_size(
                self.io.as_ptr(),
                volume.device.as_ptr(),
                &raw mut sector,
            )
        };
        self.trace
            .record_status(OperationalPath::DiscoveryGeometry, status);
        native_success(status)?;
        if sector < 512 || !sector.is_power_of_two() || sector > 65_536 {
            return Err(wdk_sys::STATUS_NOT_SUPPORTED);
        }
        let superblock_size = u64::try_from(ExtVolumeSignature::BYTE_LEN)
            .map_err(|_| wdk_sys::STATUS_INVALID_BUFFER_SIZE)?;
        let prefix_size = ExtVolumeSignature::BYTE_OFFSET
            .checked_add(superblock_size)
            .and_then(|size| size.checked_next_multiple_of(u64::from(sector)))
            .ok_or(wdk_sys::STATUS_INVALID_BUFFER_SIZE)?;
        let length = u32::try_from(prefix_size).map_err(|_| wdk_sys::STATUS_INVALID_BUFFER_SIZE)?;
        let mut buffer = memory::DriverVec::try_repeated_copy(
            0_u8,
            usize::try_from(length).map_err(|_| wdk_sys::STATUS_INVALID_BUFFER_SIZE)?,
        )
        .map_err(|error| error.ntstatus())?;
        self.trace.record(
            OperationalPath::DiscoveryRead,
            STATUS_SUCCESS,
            OperationalOutcome::Selected,
        );
        let status = unsafe {
            // SAFETY: The native exchange owns its aligned lower buffer and copies only completed output.
            ext4win_read_volume_prefix(
                self.io.as_ptr(),
                volume.device.as_ptr(),
                buffer.as_mut_slice().as_mut_ptr().cast(),
                length,
                sector,
            )
        };
        self.trace
            .record_status(OperationalPath::DiscoveryRead, status);
        native_success(status)?;
        let offset = usize::try_from(ExtVolumeSignature::BYTE_OFFSET)
            .map_err(|_| wdk_sys::STATUS_INVALID_BUFFER_SIZE)?;
        let superblock = buffer
            .as_slice()
            .get(offset..)
            .ok_or(wdk_sys::STATUS_INFO_LENGTH_MISMATCH)?;
        let signature = ExtVolumeSignature::recognize(superblock)
            .map_err(|_| wdk_sys::STATUS_INFO_LENGTH_MISMATCH)?;
        if signature != Some(ExtVolumeSignature::Filesystem)
            || self.phase.load(Ordering::Acquire) != DiscoveryPhase::Running.raw()
        {
            return Ok(());
        }
        self.trace.record(
            OperationalPath::DiscoveryAnnouncement,
            STATUS_SUCCESS,
            OperationalOutcome::Selected,
        );
        let status = match crate::kernel::device_interface::publish_volume_interface(volume.device)
        {
            Err(status) => status,
            // The worker holds the probed volume open through registration and assignment.
            Ok(()) => super::mount_manager::assign_volume_drive_letter(&self.io, volume.device)
                .err()
                .unwrap_or(STATUS_SUCCESS),
        };
        self.trace
            .record_status(OperationalPath::DiscoveryAnnouncement, status);
        native_success(status)
    }

    /// Reports asynchronous discovery failure through the OS error-log boundary.
    #[expect(
        unsafe_code,
        reason = "the enclosing control extension retains the log target device"
    )]
    fn report(&self, status: NTSTATUS) {
        unsafe {
            // SAFETY: The control device remains live until this worker has joined.
            ext4win_report_volume_discovery_failure(self.owner.as_ptr(), status);
        }
    }
}

/// Opened device stack, retained only across synchronous discovery exchanges.
pub(super) struct ReferencedDevice {
    /// One FILE_OBJECT reference transferred by IoGetDeviceObjectPointer.
    file: NonNull<wdk_sys::FILE_OBJECT>,
    /// Related lower device retained by `file`.
    device: KernelDevice,
}

impl ReferencedDevice {
    /// Opens for attributes so recognition does not itself cause a filesystem mount.
    /// # Errors
    /// Rejects an invalid counted path and preserves a failed or incomplete native open.
    #[expect(
        unsafe_code,
        reason = "the native open borrows the counted path and transfers one file reference"
    )]
    fn open(path: &[u16]) -> Result<Self, NTSTATUS> {
        let mut name = unicode_string(path)?;
        let mut file = core::ptr::null_mut();
        let mut device = core::ptr::null_mut();
        let status = unsafe {
            // SAFETY: The snapshot retains name storage; output slots live through the open.
            ffi::IoGetDeviceObjectPointer(
                &raw mut name,
                wdk_sys::FILE_READ_ATTRIBUTES,
                &raw mut file,
                &raw mut device,
            )
        };
        unsafe {
            // SAFETY: These are the unmodified results of the open immediately above.
            Self::from_open(status, file, device)
        }
    }

    /// Adopts the results of one `IoGetDeviceObjectPointer` call.
    /// # Errors
    /// Preserves a failed open. A success without a file or device returns
    /// `STATUS_INVALID_DEVICE_STATE`; a file returned alone is released.
    /// # Safety
    /// When `status` is a success, `file` must be null or carry one reference that the caller
    /// transfers, and `device` must be null or a device retained by that file.
    #[expect(
        unsafe_code,
        reason = "adoption releases the transferred file reference when its device is missing"
    )]
    pub(super) unsafe fn from_open(
        status: NTSTATUS,
        file: wdk_sys::PFILE_OBJECT,
        device: wdk_sys::PDEVICE_OBJECT,
    ) -> Result<Self, NTSTATUS> {
        native_success(status)?;
        let file = NonNull::new(file).ok_or(wdk_sys::STATUS_INVALID_DEVICE_STATE)?;
        let device = unsafe {
            // SAFETY: Successful shared open retains the returned related device through `file`.
            KernelDevice::from_raw(device)
        };
        match device {
            Some(device) => Ok(Self { file, device }),
            None => {
                unsafe {
                    // SAFETY: The open transferred this reference even with an invalid device output.
                    let _remaining = ffi::ObfDereferenceObject(file.as_ptr().cast());
                }
                Err(wdk_sys::STATUS_INVALID_DEVICE_STATE)
            }
        }
    }

    /// The device retained by this open.
    pub(super) const fn device(&self) -> KernelDevice {
        self.device
    }
}

impl Drop for ReferencedDevice {
    #[expect(
        unsafe_code,
        reason = "the scan is the sole owner of this shared file reference"
    )]
    fn drop(&mut self) {
        unsafe {
            // SAFETY: Each submitted request retains its own device reference and owned buffers.
            let _remaining = ffi::ObfDereferenceObject(self.file.as_ptr().cast());
        }
    }
}

/// Keeps NTSTATUS failure identity at this native orchestration boundary.
/// # Errors
/// Returns the original failing status without mapping transport errors to absence.
pub(super) fn native_success(status: NTSTATUS) -> Result<(), NTSTATUS> {
    if status < STATUS_SUCCESS {
        Err(status)
    } else {
        Ok(())
    }
}

/// Fast PnP callback; neither borrows the transient notification nor opens its path.
/// # Safety
/// `context` must be the pinned registration context retained until unregister completes.
#[expect(
    unsafe_code,
    reason = "PnP invokes the callback only inside the registered context lifetime"
)]
unsafe extern "C" fn interface_change(
    _notification: *mut c_void,
    context: *mut c_void,
) -> NTSTATUS {
    let context = unsafe {
        // SAFETY: Registration supplies this initialized context until unregister returns.
        &*context.cast::<DiscoveryContext>()
    };
    context.wake();
    STATUS_SUCCESS
}

/// System-thread entry, with completion joined by the enclosing discovery owner.
/// # Safety
/// `context` must remain pinned and initialized until this thread terminates.
#[expect(
    unsafe_code,
    reason = "the system thread is joined before callback storage is freed"
)]
unsafe extern "C" fn discovery_thread(context: *mut c_void) {
    let context = unsafe {
        // SAFETY: Owner retains the initialized context until ZwWaitForSingleObject completes.
        &*context.cast::<DiscoveryContext>()
    };
    context.run();
    unsafe {
        // SAFETY: Only this dedicated system thread terminates itself after leaving its run loop.
        let _status = ffi::PsTerminateSystemThread(STATUS_SUCCESS);
    }
}

#[expect(
    unsafe_code,
    reason = "native routines own WDK wire layouts and completion-owned exchange storage"
)]
unsafe extern "system" {
    /// Queries the real partition identity without modifying its table or attributes. `kind` and
    /// `attributes` are written only when `gpt` becomes nonzero.
    fn ext4win_query_volume_partition(
        channel: *mut c_void,
        device: wdk_sys::PDEVICE_OBJECT,
        gpt: *mut u8,
        kind: *mut wdk_sys::GUID,
        attributes: *mut u64,
    ) -> NTSTATUS;
    /// Queries logical sector geometry for the aligned recognition read.
    fn ext4win_query_volume_sector_size(
        channel: *mut c_void,
        device: wdk_sys::PDEVICE_OBJECT,
        sector: *mut u32,
    ) -> NTSTATUS;
    /// Copies completed output or returns timeout/cancellation without retaining the borrowed buffer.
    fn ext4win_read_volume_prefix(
        channel: *mut c_void,
        device: wdk_sys::PDEVICE_OBJECT,
        buffer: *mut c_void,
        length: u32,
        sector_size: u32,
    ) -> NTSTATUS;
    /// Sends asynchronous discovery failure to the system error log.
    fn ext4win_report_volume_discovery_failure(owner: wdk_sys::PDEVICE_OBJECT, status: NTSTATUS);
}
