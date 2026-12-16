//! External-journal volume enumeration and exclusive kernel lifetime ownership.

use core::ffi::c_void;
use core::ptr::NonNull;

#[cfg(not(test))]
use crate::kernel::device_interface::{VolumeInterfaceClass, VolumeInterfaces, unicode_string};
use crate::kernel::status::{DriverError, DriverResult};
use crate::kernel::storage::ExternalJournalStorage;
use crate::memory::DriverVec;
use crate::state::KernelDevice;

/// One shared-open volume candidate retained while core probes are scheduled.
#[derive(Debug)]
struct SharedExternalJournalCandidate {
    /// NUL-terminated device-interface path.
    path: DriverVec<u16>,
    /// File object reference returned by `IoGetDeviceObjectPointer`.
    _file_object: NonNull<wdk_sys::FILE_OBJECT>,
    /// Related top device used for lower requests.
    device: KernelDevice,
    /// Stable base-device identity used for alias exclusion and deduplication.
    base_identity: NonNull<c_void>,
}

impl Drop for SharedExternalJournalCandidate {
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the candidate releases the FILE_OBJECT reference that IoGetDeviceObjectPointer transferred to it"
        )
    )]
    fn drop(&mut self) {
        #[cfg(not(test))]
        unsafe {
            // SAFETY: `IoGetDeviceObjectPointer` transferred exactly one FILE_OBJECT reference to
            // this candidate; no other owner releases it.
            let _remaining =
                crate::kernel::ffi::ObfDereferenceObject(self._file_object.as_ptr().cast());
        }
    }
}

#[expect(
    unsafe_code,
    reason = "the mount operation serializes access to the raw device identities and moves the file reference with the candidate"
)]
// SAFETY: The referenced kernel objects are immutable identities; discovery and final release are
// serialized by the mount operation on the reactor thread.
unsafe impl Send for SharedExternalJournalCandidate {}

/// Shared discovery set with at most one UUID match recorded by core validation.
#[derive(Debug)]
pub(crate) struct ExternalJournalCandidates {
    /// Distinct shared-open volumes eligible for core validation.
    candidates: DriverVec<SharedExternalJournalCandidate>,
    /// Index of the sole exact UUID/profile/user match observed so far.
    matched_index: Option<usize>,
}

impl ExternalJournalCandidates {
    fn empty() -> Self {
        Self {
            candidates: DriverVec::new(),
            matched_index: None,
        }
    }

    /// A device can have multiple interface paths but must receive only one shared probe.
    /// # Errors
    /// Allocation failure must stop discovery since skipping a distinct device can hide an ambiguous match.
    fn consider(
        &mut self,
        filesystem_base: NonNull<c_void>,
        candidate: SharedExternalJournalCandidate,
    ) -> DriverResult<()> {
        if candidate.base_identity == filesystem_base
            || self
                .candidates
                .iter()
                .any(|existing| existing.base_identity == candidate.base_identity)
        {
            return Ok(());
        }
        self.candidates
            .try_push_owned(candidate)
            .map_err(|error| error.into_parts().0)
    }

    /// Scans visible and hidden volume interfaces, excluding aliases of the filesystem or a prior
    /// candidate. Interfaces that cannot be opened for a shared probe are skipped.
    /// # Errors
    ///
    /// Fails on enumeration, path decoding, base-device lookup or candidate allocation errors.
    #[cfg(not(test))]
    pub(crate) fn enumerate(filesystem: KernelDevice) -> DriverResult<Self> {
        let filesystem_base = base_device_identity(filesystem)?;
        let mut candidates = Self::empty();
        for class in [VolumeInterfaceClass::Visible, VolumeInterfaceClass::Hidden] {
            let mut list = VolumeInterfaces::enumerate(class)
                .map_err(|_| DriverError::ExternalJournalDiscoveryFailed)?;
            while let Some(path) = list
                .next_path()
                .map_err(|_| DriverError::ExternalJournalDiscoveryFailed)?
            {
                if let Some(candidate) = open_shared_candidate(path)? {
                    candidates.consider(filesystem_base, candidate)?;
                }
            }
        }
        Ok(candidates)
    }

    /// Unit-test builds cannot call the live PnP manager.
    /// # Errors
    ///
    /// Always reports discovery unavailable because host tests cannot call the PnP manager.
    #[cfg(test)]
    pub(crate) fn enumerate(_filesystem: KernelDevice) -> DriverResult<Self> {
        Err(DriverError::ExternalJournalDiscoveryFailed)
    }

    /// Number of distinct probe candidates.
    pub(crate) fn len(&self) -> usize {
        self.candidates.len()
    }

    /// Device selected for one shared probe.
    pub(crate) fn device(&self, index: usize) -> Option<KernelDevice> {
        self.candidates
            .as_slice()
            .get(index)
            .map(|candidate| candidate.device)
    }

    /// Records the index of the matching probe. The caller must stop discovery on ambiguity.
    /// # Errors
    ///
    /// Any second report is ambiguous, even for the same index. The second index replaces the first
    /// before the error is returned.
    pub(crate) fn record_match(&mut self, index: usize) -> DriverResult<()> {
        if self.matched_index.replace(index).is_some() {
            return Err(DriverError::ExternalJournalAmbiguous);
        }
        Ok(())
    }

    /// Copies the unique selected path, then releases every shared open before exclusive reopen.
    /// # Errors
    ///
    /// Returns `ExternalJournalNotFound` without a match, an invariant failure for an out-of-range
    /// index, or the allocation error if copying the selected path fails.
    pub(crate) fn into_selected(self) -> DriverResult<SelectedExternalJournal> {
        let index = self
            .matched_index
            .ok_or(DriverError::ExternalJournalNotFound)?;
        let candidate = self
            .candidates
            .as_slice()
            .get(index)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let selected = SelectedExternalJournal {
            path: DriverVec::try_copied_from_slice(candidate.path.as_slice())?,
            base_identity: candidate.base_identity,
        };
        drop(self);
        Ok(selected)
    }
}

/// Selected path copied independently so every shared open can be released before share-zero open.
#[derive(Debug)]
pub(crate) struct SelectedExternalJournal {
    /// NUL-terminated interface path retained after every shared open is released.
    path: DriverVec<u16>,
    /// Comparison token only; this selection holds no reference to the base device.
    base_identity: NonNull<c_void>,
}

#[expect(
    unsafe_code,
    reason = "after shared opens close, the selected path is owned and the raw base address is compared but never dereferenced"
)]
// SAFETY: The path is owned data and the identity is compared only as an opaque pointer value.
unsafe impl Send for SelectedExternalJournal {}

/// Exclusive device and RAII ownership before its geometry is queried and core validation repeats.
#[derive(Debug)]
pub(crate) struct ExclusiveExternalJournal {
    /// Related lower device reached through the exclusively opened file object.
    device: KernelDevice,
    /// Session exclusion and independently retained journal-device lifetime.
    storage: ExternalJournalStorage,
}

impl ExclusiveExternalJournal {
    /// Reopens the selected interface with share access zero and verifies the same underlying stack.
    /// # Errors
    ///
    /// A malformed selected path fails discovery; an unrepresentable object-attributes size is an
    /// invariant error. Reopening, acquiring references or matching the original base identity can
    /// fail with `ExternalJournalExclusiveOpenFailed`.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "opening the journal device calls ZwCreateFile and ObReferenceObjectByHandle with stack-built native structures and takes the returned references"
    )]
    pub(crate) fn open(
        selected: SelectedExternalJournal,
        access: ext4_core::DeviceWriteAccess,
    ) -> DriverResult<Self> {
        let mut name = unicode_string(selected.path.as_slice())
            .map_err(|_| DriverError::ExternalJournalDiscoveryFailed)?;
        let mut attributes = wdk_sys::OBJECT_ATTRIBUTES {
            Length: u32::try_from(size_of::<wdk_sys::OBJECT_ATTRIBUTES>())
                .map_err(|_| DriverError::InternalInvariantViolation)?,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw mut name,
            Attributes: wdk_sys::OBJ_CASE_INSENSITIVE | wdk_sys::OBJ_KERNEL_HANDLE,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let mut io_status = wdk_sys::IO_STATUS_BLOCK::default();
        let mut handle = core::ptr::null_mut();
        let desired_access = wdk_sys::FILE_GENERIC_READ
            | wdk_sys::SYNCHRONIZE
            | match access {
                ext4_core::DeviceWriteAccess::Writable => wdk_sys::FILE_GENERIC_WRITE,
                ext4_core::DeviceWriteAccess::ReadOnly => 0,
            };
        let status = unsafe {
            // SAFETY: All native structures point to live stack storage for the duration of the
            // synchronous open. Share access zero excludes competing sessions until clean close.
            crate::kernel::ffi::ZwCreateFile(
                &raw mut handle,
                desired_access,
                &raw mut attributes,
                &raw mut io_status,
                core::ptr::null_mut(),
                0,
                0,
                wdk_sys::FILE_OPEN,
                wdk_sys::FILE_NON_DIRECTORY_FILE | wdk_sys::FILE_SYNCHRONOUS_IO_NONALERT,
                core::ptr::null_mut(),
                0,
            )
        };
        if status < wdk_sys::STATUS_SUCCESS {
            return Err(DriverError::ExternalJournalExclusiveOpenFailed);
        }

        let mut object = core::ptr::null_mut();
        let kernel_mode = wdk_sys::KPROCESSOR_MODE::try_from(wdk_sys::_MODE::KernelMode)
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        let file_object_type_export = core::ptr::addr_of!(crate::kernel::ffi::IoFileObjectType);
        let file_object_type_pointer = unsafe {
            // SAFETY: The address names the WDK-exported object-type pointer storage.
            file_object_type_export.read()
        };
        let file_object_type = unsafe {
            // SAFETY: WDK initializes the exported pointer before driver entry.
            file_object_type_pointer.read()
        };
        let reference_status = unsafe {
            // SAFETY: `handle` is a live kernel file handle. The requested object type is the WDK
            // FILE_OBJECT type and `object` is writable output storage.
            crate::kernel::ffi::ObReferenceObjectByHandle(
                handle,
                desired_access,
                file_object_type,
                kernel_mode,
                &raw mut object,
                core::ptr::null_mut(),
            )
        };
        let Some(file_object) = NonNull::new(object.cast::<wdk_sys::FILE_OBJECT>()) else {
            close_handle(handle);
            return Err(DriverError::ExternalJournalExclusiveOpenFailed);
        };
        if reference_status < wdk_sys::STATUS_SUCCESS {
            close_handle(handle);
            return Err(DriverError::ExternalJournalExclusiveOpenFailed);
        }
        let related = unsafe {
            // SAFETY: The explicit object reference keeps `file_object` live through related-device
            // lookup and transfer into the lease.
            crate::kernel::ffi::IoGetRelatedDeviceObject(file_object.as_ptr())
        };
        let Some(device) = (unsafe {
            // SAFETY: The explicit FILE_OBJECT reference retains its related device for the lease.
            KernelDevice::from_raw(related)
        }) else {
            release_file_and_handle(file_object, handle);
            return Err(DriverError::ExternalJournalExclusiveOpenFailed);
        };
        match base_device_identity(device) {
            Ok(identity) if identity == selected.base_identity => {}
            Ok(_) | Err(_) => {
                release_file_and_handle(file_object, handle);
                return Err(DriverError::ExternalJournalExclusiveOpenFailed);
            }
        }
        let storage = unsafe {
            // SAFETY: The successful open and object-reference calls transferred one ownership of
            // each resource; this is the sole RAII owner from this point forward.
            ExternalJournalStorage::from_exclusive(handle, file_object)
        };
        Ok(Self { device, storage })
    }

    #[cfg(test)]
    /// Host tests cannot forge an exclusive kernel volume lifetime.
    /// # Errors
    ///
    /// Always reports that the exclusive reopen failed.
    pub(crate) fn open(
        selected: SelectedExternalJournal,
        access: ext4_core::DeviceWriteAccess,
    ) -> DriverResult<Self> {
        let SelectedExternalJournal {
            path,
            base_identity,
        } = selected;
        drop(path);
        let _identity = (base_identity, access);
        Err(DriverError::ExternalJournalExclusiveOpenFailed)
    }

    /// Related lower device used for the exclusive length query.
    pub(crate) const fn device(&self) -> KernelDevice {
        self.device
    }

    /// Transfers the device identity and its session/reference owners into mount preparation.
    pub(crate) fn into_parts(self) -> (KernelDevice, ExternalJournalStorage) {
        (self.device, self.storage)
    }
}

#[cfg(not(test))]
/// Opens one interface for shared discovery and captures its kernel ownership.
/// # Errors
///
/// Returns an error for malformed paths, kernel identity failures, or allocation failure. An
/// inaccessible interface is not a structural error and produces `None`.
#[expect(
    unsafe_code,
    reason = "the native call fills raw file and device outputs; the candidate owns one file reference and must release it on later failure"
)]
fn open_shared_candidate(path: &[u16]) -> DriverResult<Option<SharedExternalJournalCandidate>> {
    let owned_path = DriverVec::try_copied_from_slice(path)?;
    let mut name = unicode_string(path).map_err(|_| DriverError::ExternalJournalDiscoveryFailed)?;
    let mut file_object = core::ptr::null_mut();
    let mut device = core::ptr::null_mut();
    let status = unsafe {
        // SAFETY: `name` references the live interface list and both output pointers are writable.
        crate::kernel::ffi::IoGetDeviceObjectPointer(
            &raw mut name,
            wdk_sys::FILE_READ_ATTRIBUTES,
            &raw mut file_object,
            &raw mut device,
        )
    };
    if status < wdk_sys::STATUS_SUCCESS {
        return Ok(None);
    }
    let Some(file_object) = NonNull::new(file_object) else {
        return Err(DriverError::ExternalJournalDiscoveryFailed);
    };
    let Some(device) = (unsafe {
        // SAFETY: The returned file reference retains its associated live device.
        KernelDevice::from_raw(device)
    }) else {
        unsafe {
            // SAFETY: A successful `IoGetDeviceObjectPointer` transferred this reference even if
            // its companion device output was unexpectedly null.
            let _remaining = crate::kernel::ffi::ObfDereferenceObject(file_object.as_ptr().cast());
        }
        return Err(DriverError::ExternalJournalDiscoveryFailed);
    };
    let base_identity = match base_device_identity(device) {
        Ok(identity) => identity,
        Err(error) => {
            unsafe {
                // SAFETY: This is the sole reference transferred by `IoGetDeviceObjectPointer`.
                let _remaining =
                    crate::kernel::ffi::ObfDereferenceObject(file_object.as_ptr().cast());
            }
            return Err(error);
        }
    };
    Ok(Some(SharedExternalJournalCandidate {
        path: owned_path,
        _file_object: file_object,
        device,
        base_identity,
    }))
}

#[cfg(not(test))]
/// Takes a temporary base-device reference, then returns only its address for comparison.
/// # Errors
///
/// Returns discovery failure if WDK does not produce a base device.
#[expect(
    unsafe_code,
    reason = "the base-device identity comes from IoGetDeviceAttachmentBaseRef, whose temporary reference must be dropped natively"
)]
fn base_device_identity(device: KernelDevice) -> DriverResult<NonNull<c_void>> {
    let base = unsafe {
        // SAFETY: The input is a live device identity and the WDK returns one referenced base
        // device object, released below after its stable pointer value is captured.
        crate::kernel::ffi::IoGetDeviceAttachmentBaseRef(device.as_ptr())
    };
    let base = NonNull::new(base.cast()).ok_or(DriverError::ExternalJournalDiscoveryFailed)?;
    unsafe {
        // SAFETY: `IoGetDeviceAttachmentBaseRef` returned exactly one temporary reference.
        let _remaining = crate::kernel::ffi::ObfDereferenceObject(base.as_ptr());
    }
    Ok(base)
}

#[cfg(not(test))]
/// Releases a successful pre-lease `ZwCreateFile` handle.
#[expect(
    unsafe_code,
    reason = "a pre-lease kernel file handle is closed through ZwClose"
)]
fn close_handle(handle: wdk_sys::HANDLE) {
    unsafe {
        // SAFETY: Called only for a handle successfully returned by `ZwCreateFile` before lease
        // ownership is constructed.
        let _status = crate::kernel::ffi::ZwClose(handle);
    }
}

#[cfg(not(test))]
/// Releases both pre-lease ownerships after exclusive-open validation fails.
#[expect(
    unsafe_code,
    reason = "pre-lease object and handle references are released through the native Ob and Zw routines"
)]
fn release_file_and_handle(file_object: NonNull<wdk_sys::FILE_OBJECT>, handle: wdk_sys::HANDLE) {
    unsafe {
        // SAFETY: This is the sole pre-lease ownership from `ObReferenceObjectByHandle`.
        let _remaining = crate::kernel::ffi::ObfDereferenceObject(file_object.as_ptr().cast());
    }
    unsafe {
        // SAFETY: This is the sole pre-lease ownership from `ZwCreateFile`.
        let _status = crate::kernel::ffi::ZwClose(handle);
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::{
        DriverError, DriverResult, DriverVec, ExternalJournalCandidates, KernelDevice,
        SharedExternalJournalCandidate,
    };
    use core::ptr::NonNull;

    /// # Errors
    /// Propagates candidate allocation and selection failures for the two distinct journal volumes.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "assertions check retained device and path identities after discovery, independently of fallible path allocation"
    )]
    #[expect(
        unsafe_code,
        reason = "the fixture borrows stable top devices to compare their identities against distinct underlying volume identities"
    )]
    fn journal_selection_excludes_aliases_and_requires_one_matching_volume() -> DriverResult<()> {
        let mut first = wdk_sys::DEVICE_OBJECT::default();
        let mut second = wdk_sys::DEVICE_OBJECT::default();
        let mut alias = wdk_sys::DEVICE_OBJECT::default();
        let mut file = wdk_sys::FILE_OBJECT::default();
        let file_object = NonNull::from(&mut file);
        let mut filesystem = wdk_sys::DEVICE_OBJECT::default();
        let filesystem_base = NonNull::from(&mut filesystem).cast();
        let device = |raw: &mut wdk_sys::DEVICE_OBJECT| {
            // SAFETY: These fixtures stay in scope through selection. The actor compares
            // identities only and never issues a request to the stack devices.
            unsafe { KernelDevice::from_raw(core::ptr::from_mut(raw)) }
                .ok_or(DriverError::InvalidParameter)
        };
        let first = device(&mut first)?;
        let second = device(&mut second)?;
        let alias = device(&mut alias)?;
        let first_base = NonNull::new(first.as_ptr())
            .ok_or(DriverError::InvalidParameter)?
            .cast();
        let second_base = NonNull::new(second.as_ptr())
            .ok_or(DriverError::InvalidParameter)?
            .cast();
        let discover = || -> DriverResult<ExternalJournalCandidates> {
            let mut candidates = ExternalJournalCandidates::empty();
            for (path, device, base_identity) in [
                (b'F', first, filesystem_base),
                (b'A', first, first_base),
                (b'B', second, second_base),
                (b'C', alias, second_base),
            ] {
                candidates.consider(
                    filesystem_base,
                    SharedExternalJournalCandidate {
                        path: DriverVec::try_copied_from_slice(&[u16::from(path), 0])?,
                        _file_object: file_object,
                        device,
                        base_identity,
                    },
                )?;
            }
            Ok(candidates)
        };

        let unmatched = discover()?;
        assert_eq!(unmatched.len(), 2);
        assert_eq!(unmatched.device(0), Some(first));
        assert_eq!(unmatched.device(1), Some(second));
        assert!(matches!(
            unmatched.into_selected(),
            Err(DriverError::ExternalJournalNotFound)
        ));

        let mut unique = discover()?;
        unique.record_match(1)?;
        let selected = unique.into_selected()?;
        assert_eq!(selected.base_identity, second_base);
        assert_eq!(selected.path.as_slice(), &[u16::from(b'B'), 0]);

        let mut ambiguous = discover()?;
        ambiguous.record_match(0)?;
        assert_eq!(
            ambiguous.record_match(1),
            Err(DriverError::ExternalJournalAmbiguous)
        );
        Ok(())
    }
}
