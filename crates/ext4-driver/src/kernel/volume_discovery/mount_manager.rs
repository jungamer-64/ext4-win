//! Mount Manager requests for one volume, issued on the bounded discovery channel.

use core::ffi::c_void;
use wdk_sys::{
    NTSTATUS, STATUS_BUFFER_OVERFLOW, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_BUFFER_SIZE,
};

use super::DiscoveryIo;
use super::drive_letter::{self, AutoMount, DriveLetter, NextLetter};
use super::native::{ReferencedDevice, native_success};
use crate::memory::DriverVec;
use crate::state::KernelDevice;

/// Counted nonpersistent device name, retained in the native wire form that every request reuses.
struct MountDeviceName {
    /// Byte length followed by that many bytes of UTF-16, as validated by the native query.
    wire: DriverVec<u16>,
}

impl MountDeviceName {
    /// Reads the name in two exchanges, sizing storage from the first reply.
    /// # Errors
    /// Reports native I/O and framing failures, allocation failure, and a name whose length
    /// changed between the exchanges as `STATUS_INFO_LENGTH_MISMATCH`.
    fn query(io: &DiscoveryIo, device: KernelDevice) -> Result<Self, NTSTATUS> {
        let (status, required) = Self::exchange(io, device, &mut [0; 2])?;
        if status != STATUS_BUFFER_OVERFLOW {
            native_success(status)?;
        }
        let units = usize::try_from(required)
            .ok()
            .and_then(|bytes| bytes.checked_div(size_of::<u16>()))
            .ok_or(STATUS_INVALID_BUFFER_SIZE)?;
        let mut wire =
            DriverVec::try_repeated_copy(0_u16, units).map_err(|error| error.ntstatus())?;
        let (status, returned) = Self::exchange(io, device, wire.as_mut_slice())?;
        native_success(status)?;
        if returned != required {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        Ok(Self { wire })
    }

    /// Issues one name query, returning its status and the whole name's size in bytes.
    /// # Errors
    /// Rejects only storage whose byte size does not fit the native length.
    #[expect(
        unsafe_code,
        reason = "the native query fills counted-name storage bounded by this exclusive slice"
    )]
    fn exchange(
        io: &DiscoveryIo,
        device: KernelDevice,
        storage: &mut [u16],
    ) -> Result<(NTSTATUS, u32), NTSTATUS> {
        let size = u32::try_from(size_of_val(storage)).map_err(|_| STATUS_INVALID_BUFFER_SIZE)?;
        let mut required = 0_u32;
        let status = unsafe {
            // SAFETY: The caller references the device; the slice holds at least the two units of
            // the native header and `size` bounds every write.
            ext4win_mount_query_device_name(
                io.as_ptr(),
                device.as_ptr(),
                storage.as_mut_ptr(),
                size,
                &raw mut required,
            )
        };
        Ok((status, required))
    }
}

/// Opened Mount Manager together with the one volume this session may name.
struct MountSession<'io> {
    /// Channel that bounds each request and retains any that outlives its deadline.
    io: &'io DiscoveryIo,
    /// Mount Manager's device, open with the access its mutating requests need.
    manager: ReferencedDevice,
    /// The volume every request names.
    name: MountDeviceName,
}

/// Asks Mount Manager to give the published volume a drive letter when automount permits it.
/// The caller retains `device` for the whole call, on the discovery thread at PASSIVE_LEVEL.
/// # Errors
/// Returns name, open, registration and assignment failures. No failure withdraws the volume
/// interface or an existing link; a later scan reconciles the current assignment.
#[inline(never)] // Keeps the assignment owner visible in production reachability evidence.
pub(super) fn assign_volume_drive_letter(
    io: &DiscoveryIo,
    device: KernelDevice,
) -> Result<(), NTSTATUS> {
    let name = MountDeviceName::query(io, device)?;
    let session = MountSession {
        io,
        manager: open_manager()?,
        name,
    };
    drive_letter::await_registration(|| session.points(), |interval| io.pause(interval))?;
    drive_letter::assign(
        session.auto_mount()?,
        || session.next_letter(),
        letter_recorded,
        |letter| session.create_link(letter),
    )
}

/// Opens Mount Manager by its system-defined device name.
/// # Errors
/// Preserves the native open failure or an incomplete successful open.
#[expect(
    unsafe_code,
    reason = "the native open transfers one file reference to the returned owner"
)]
fn open_manager() -> Result<ReferencedDevice, NTSTATUS> {
    let mut file = core::ptr::null_mut();
    let mut device = core::ptr::null_mut();
    let status = unsafe {
        // SAFETY: Both output slots are writable for this synchronous call.
        ext4win_mount_open_manager(&raw mut file, &raw mut device)
    };
    unsafe {
        // SAFETY: These are the unmodified results of the open immediately above.
        ReferencedDevice::from_open(status, file, device)
    }
}

/// Reports whether the persistent database already names an owner for `letter`.
/// # Errors
/// An unreadable or missing database is a failure and never means that the letter is free.
#[expect(
    unsafe_code,
    reason = "the native registry lookup writes one byte to a live output slot"
)]
fn letter_recorded(letter: DriveLetter) -> Result<bool, NTSTATUS> {
    let mut recorded = 0_u8;
    let status = unsafe {
        // SAFETY: The output slot is writable; the native routine closes its own key handle.
        ext4win_mount_letter_recorded(letter.ascii(), &raw mut recorded)
    };
    native_success(status)?;
    Ok(recorded != 0)
}

impl MountSession<'_> {
    /// Counts the names Mount Manager lists for the volume.
    /// # Errors
    /// Preserves the native status, including the ones that mean the volume is not listed yet.
    #[expect(
        unsafe_code,
        reason = "the session retains the manager and the validated counted name for the exchange"
    )]
    fn points(&self) -> Result<u32, NTSTATUS> {
        let mut count = 0_u32;
        let status = unsafe {
            // SAFETY: The session owns the open manager and name; the output slot is writable.
            ext4win_mount_query_points(
                self.io.as_ptr(),
                self.manager.device().as_ptr(),
                self.name.wire.as_slice().as_ptr(),
                &raw mut count,
            )
        };
        native_success(status)?;
        Ok(count)
    }

    /// Reads the system-wide automount policy.
    /// # Errors
    /// Preserves native failures and rejects an undefined state.
    #[expect(
        unsafe_code,
        reason = "the session retains the manager while one policy word is returned"
    )]
    fn auto_mount(&self) -> Result<AutoMount, NTSTATUS> {
        let mut state = 0_u32;
        let status = unsafe {
            // SAFETY: The session owns the open manager; the output slot is writable.
            ext4win_mount_query_auto_mount(
                self.io.as_ptr(),
                self.manager.device().as_ptr(),
                &raw mut state,
            )
        };
        native_success(status)?;
        AutoMount::decode(state)
    }

    /// Asks Mount Manager to keep the volume's letter or choose one.
    /// # Errors
    /// Preserves native failures and rejects a malformed reply. An assignment may already have
    /// taken effect in either case.
    #[expect(
        unsafe_code,
        reason = "the session retains the manager and the validated counted name for the exchange"
    )]
    fn next_letter(&self) -> Result<NextLetter, NTSTATUS> {
        let mut assigned = 0_u8;
        let mut letter = 0_u8;
        let status = unsafe {
            // SAFETY: The session owns the open manager and name; both output slots are writable.
            ext4win_mount_next_drive_letter(
                self.io.as_ptr(),
                self.manager.device().as_ptr(),
                self.name.wire.as_slice().as_ptr(),
                &raw mut assigned,
                &raw mut letter,
            )
        };
        native_success(status)?;
        NextLetter::decode(assigned != 0, letter)
    }

    /// Asks Mount Manager to record and link `letter` for the volume.
    /// # Errors
    /// Preserves the native status. Only a name collision proves that nothing was created.
    #[expect(
        unsafe_code,
        reason = "the session retains the manager and the validated counted name for the exchange"
    )]
    fn create_link(&self, letter: DriveLetter) -> Result<(), NTSTATUS> {
        let status = unsafe {
            // SAFETY: The session owns the open manager and name for this synchronous exchange.
            ext4win_mount_create_drive_link(
                self.io.as_ptr(),
                self.manager.device().as_ptr(),
                self.name.wire.as_slice().as_ptr(),
                letter.ascii(),
            )
        };
        native_success(status)
    }
}

#[expect(
    unsafe_code,
    reason = "native routines own the Mount Manager wire layouts and registry handle"
)]
unsafe extern "system" {
    /// Opens Mount Manager, transferring one file reference that retains `device`.
    fn ext4win_mount_open_manager(
        file: *mut wdk_sys::PFILE_OBJECT,
        device: *mut wdk_sys::PDEVICE_OBJECT,
    ) -> NTSTATUS;
    /// Fills a counted name of at most `size` bytes and reports the whole name's size.
    fn ext4win_mount_query_device_name(
        channel: *mut c_void,
        device: wdk_sys::PDEVICE_OBJECT,
        name: *mut u16,
        size: u32,
        required: *mut u32,
    ) -> NTSTATUS;
    /// Counts the names listed for exactly this device.
    fn ext4win_mount_query_points(
        channel: *mut c_void,
        manager: wdk_sys::PDEVICE_OBJECT,
        name: *const u16,
        count: *mut u32,
    ) -> NTSTATUS;
    /// Reports the raw automount state.
    fn ext4win_mount_query_auto_mount(
        channel: *mut c_void,
        manager: wdk_sys::PDEVICE_OBJECT,
        state: *mut u32,
    ) -> NTSTATUS;
    /// Requests a letter and reports the raw reply.
    fn ext4win_mount_next_drive_letter(
        channel: *mut c_void,
        manager: wdk_sys::PDEVICE_OBJECT,
        name: *const u16,
        assigned: *mut u8,
        letter: *mut u8,
    ) -> NTSTATUS;
    /// Looks one letter up in the persistent mount database.
    fn ext4win_mount_letter_recorded(letter: u8, recorded: *mut u8) -> NTSTATUS;
    /// Requests a persistent drive link for this device.
    fn ext4win_mount_create_drive_link(
        channel: *mut c_void,
        manager: wdk_sys::PDEVICE_OBJECT,
        name: *const u16,
        letter: u8,
    ) -> NTSTATUS;
}
