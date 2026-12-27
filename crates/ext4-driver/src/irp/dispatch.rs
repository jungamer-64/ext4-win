//! Major-function classification and decoded dispatch targets.

use super::*;

/// IRP major-function slot owned by the ext4win dispatch boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DispatchMajor {
    /// Opens the control endpoint or starts a mounted namespace operation.
    Create,
    /// Final release of a file object, distinct from last-handle cleanup.
    Close,
    /// Starts handle cleanup while the file object can still await close.
    Cleanup,
    /// Reads data or performs the read-side MDL protocol selected by the minor code.
    Read,
    /// Writes data or handles the acquisition or return of writable cache pages.
    Write,
    /// Selects a file-information record; stat queries also need the issuing subject.
    QueryInformation,
    /// Covers file metadata changes and separate valid-data-length notifications.
    SetInformation,
    /// Selects a volume reply, with requestor identity when capacity is quota-limited.
    QueryVolumeInformation,
    /// Changes the label or sets quota policy, which needs separate authorization.
    SetVolumeInformation,
    /// Selects a search-pattern enumeration or a directory-change subscription.
    DirectoryControl,
    /// Covers kernel mount and verification minors as well as user FSCTLs.
    FileSystemControl,
    /// Routes private controls, snapshot barriers and lower-device delegation.
    DeviceControl,
    /// Flushes a file or volume; file flushes have independent writeback capacity.
    FlushBuffers,
    /// Reads Windows EAs, optionally selecting names supplied by the requestor.
    QueryEa,
    /// Changes the file's persisted Windows EA set.
    SetEa,
    /// Enumerates user quota records within the captured requestor scope.
    QueryQuota,
    /// Applies a quota limit change authorized on the issuing thread.
    SetQuota,
    /// Locks and unlocks byte ranges; releases can use reserved capacity.
    LockControl,
    /// Requests terminal close of a mounted filesystem.
    Shutdown,
    /// Distinguishes reversible query-remove preparation from lower-stack notifications.
    PlugAndPlay,
    /// Copies selected descriptor components into a captured output range.
    QuerySecurity,
    /// Applies selected components of an owned descriptor snapshot.
    SetSecurity,
}

impl DispatchMajor {
    /// Returns the index into `DRIVER_OBJECT::MajorFunction`.
    pub(crate) const fn table_index(self) -> usize {
        match self {
            Self::Create => 0x00,
            Self::Close => 0x02,
            Self::Read => 0x03,
            Self::Write => 0x04,
            Self::QueryInformation => 0x05,
            Self::SetInformation => 0x06,
            Self::QueryEa => 0x07,
            Self::SetEa => 0x08,
            Self::FlushBuffers => 0x09,
            Self::QueryVolumeInformation => 0x0A,
            Self::SetVolumeInformation => 0x0B,
            Self::DirectoryControl => 0x0C,
            Self::FileSystemControl => 0x0D,
            Self::DeviceControl => 0x0E,
            Self::Shutdown => 0x10,
            Self::LockControl => 0x11,
            Self::Cleanup => 0x12,
            Self::QuerySecurity => 0x14,
            Self::SetSecurity => 0x15,
            Self::QueryQuota => 0x19,
            Self::SetQuota => 0x1A,
            Self::PlugAndPlay => 0x1B,
        }
    }
}

/// Way a request reaches the device actor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RequestEntry {
    /// The I/O Manager called this major-function slot.
    Dispatch(DispatchMajor),
    /// A driver-owned IRP copies a create stack whose attributes are wanted without a handle.
    OpenQuery,
}

impl From<DispatchMajor> for RequestEntry {
    fn from(major: DispatchMajor) -> Self {
        Self::Dispatch(major)
    }
}

/// Origin of a read or write IRP after raw IRP flags are decoded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DataIoKind {
    /// Normal file-handle I/O participates in per-handle file-position semantics.
    Handle,
    /// Paging I/O uses only its explicit byte range and never changes the handle position.
    Paging,
}

/// Non-null dispatch target decoded from raw WDK callback inputs.
#[derive(Debug)]
pub(crate) struct DispatchTarget {
    /// Device object receiving the IRP.
    pub(super) device: KernelDevice,
    /// IRP being dispatched.
    pub(super) irp: KernelIrp,
}

impl DispatchTarget {
    /// Decodes raw WDK dispatch pointers.
    /// # Safety
    ///
    /// The pointers must identify the live device and IRP supplied for the active WDK dispatch
    /// callback. The caller must retain both until completion ownership is transferred or consumed.
    /// # Errors
    ///
    /// Returns an error when either the device object or IRP pointer is null.
    #[expect(
        unsafe_code,
        reason = "dispatch decoding receives raw device and IRP pointers from the I/O Manager, and only the caller can attest their liveness"
    )]
    pub(crate) unsafe fn decode(device: PDEVICE_OBJECT, irp: PIRP) -> Result<Self, DriverError> {
        // SAFETY: The caller guarantees that every non-null callback device remains live.
        let Some(device) = (unsafe { KernelDevice::from_raw(device) }) else {
            return Err(DriverError::InvalidParameter);
        };
        // SAFETY: The caller guarantees that every non-null callback IRP remains live.
        let Some(irp) = (unsafe { KernelIrp::from_raw(irp) }) else {
            return Err(DriverError::InvalidParameter);
        };
        Ok(Self { device, irp })
    }

    /// Borrows the live IRP only while its completion owner remains exclusively borrowed.
    pub(super) fn active(&mut self) -> ActiveIrp<'_> {
        ActiveIrp {
            device: self.device,
            irp: self.irp.irp,
            owner: core::marker::PhantomData,
        }
    }

    /// Consumes terminal completion ownership and yields the raw IRP to a native subsystem.
    #[cfg(not(test))]
    pub(crate) fn into_raw_irp(self) -> PIRP {
        self.irp.as_ptr()
    }
}
