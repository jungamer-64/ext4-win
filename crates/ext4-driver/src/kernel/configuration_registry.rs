//! Narrow retained registry authority; every call and final release occurs at PASSIVE_LEVEL.
use crate::kernel::status::{DriverError, DriverResult};
use crate::memory::DriverVec;
use ext4_core::FilesystemUuid;
/// Registry effect, independent of the record domain and administrator acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SaveOutcome {
    /// No value effect was accepted.
    NotSaved,
    /// The whole record is durable.
    Durable,
    /// A persistent value effect may have happened.
    Unknown,
}
/// Service-owned configuration namespace fixed when a root is opened.
#[derive(Clone, Copy, Debug)]
#[repr(u32)]
pub(crate) enum ConfigurationDomain {
    /// Principal-to-numeric-identity correspondence.
    Identity = 0,
    /// Future-mounted-session policy.
    MountPolicy = 1,
    /// Live user quota settings.
    UserQuota = 2,
}

/// Bytes reserved for KEY_VALUE_PARTIAL_INFORMATION and a maximum whole-table value.
pub(crate) const QUERY_HEADER_BYTES: usize = 12;

/// Kernel-only handle scoped to one service configuration namespace.
///
/// Host tests do not open the registry. Calls report `NotSupported`, paired with `NotSaved`
/// for a save attempt.
#[derive(Debug)]
pub(crate) struct RegistryStore {
    /// Retained through catalog ownership and every submitted worker lease.
    #[cfg(not(test))]
    handle: core::ptr::NonNull<core::ffi::c_void>,
}
impl RegistryStore {
    /// Opens or creates the root before the control device is published.
    /// # Safety
    /// The loader's counted service path must remain valid for this synchronous call.
    /// # Errors
    /// Preserves a native failure as `RegistryFailure`; a successful call without a handle
    /// violates the ownership contract.
    #[expect(
        unsafe_code,
        reason = "the C adapter borrows the loader path and fills the sole root-handle slot for the requested configuration domain"
    )]
    pub(crate) unsafe fn open(
        path: wdk_sys::PCUNICODE_STRING,
        domain: ConfigurationDomain,
    ) -> DriverResult<Self> {
        #[cfg(not(test))]
        {
            let mut handle = core::ptr::null_mut();
            let status = unsafe {
                // SAFETY: The loader retains path; handle is writable out storage.
                crate::kernel::ffi::ext4win_configuration_open_root(
                    path,
                    match domain {
                        ConfigurationDomain::Identity => 0,
                        ConfigurationDomain::MountPolicy => 1,
                        ConfigurationDomain::UserQuota => 2,
                    },
                    &mut handle,
                )
            };
            native_success(status)?;
            Ok(Self {
                handle: core::ptr::NonNull::new(handle)
                    .ok_or(DriverError::InternalInvariantViolation)?,
            })
        }
        #[cfg(test)]
        {
            let _inputs = (path, domain);
            Err(DriverError::NotSupported)
        }
    }
    /// Enumerates one key without retaining native borrowed storage.
    /// # Errors
    /// `STATUS_NO_MORE_ENTRIES` means `Ok(None)`. Other failures include a native error or a key
    /// that cannot be decoded as a UUID.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the native enumeration call writes the UUID into exactly 36 writable UTF-16 units"
        )
    )]
    pub(crate) fn enumerate(&self, index: u32) -> DriverResult<Option<FilesystemUuid>> {
        #[cfg(not(test))]
        {
            let mut text = [0_u16; 36];
            let status = unsafe {
                // SAFETY: The retained root is live and output covers exactly 36 units.
                crate::kernel::ffi::ext4win_configuration_enumerate(
                    self.handle.as_ptr(),
                    index,
                    text.as_mut_ptr(),
                )
            };
            if status == wdk_sys::STATUS_NO_MORE_ENTRIES {
                return Ok(None);
            }
            native_success(status)?;
            let mut ascii = [0_u8; 36];
            for (target, value) in ascii.iter_mut().zip(text) {
                *target = u8::try_from(value).map_err(|_| DriverError::InvalidParameter)?;
            }
            Ok(Some(ext4_security::parse_uuid(
                core::str::from_utf8(&ascii).map_err(|_| DriverError::InvalidParameter)?,
            )?))
        }
        #[cfg(test)]
        {
            let _index = index;
            Err(DriverError::NotSupported)
        }
    }
    /// Reads the record into caller-owned pool storage, returning its length or `None` when the
    /// native lookup reports `STATUS_OBJECT_NAME_NOT_FOUND`.
    /// # Errors
    /// Rejects lengths outside the native capacity or the data area after the query header, and
    /// preserves other native failures.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "kernel pool allocation is aligned for KEY_VALUE_PARTIAL_INFORMATION and bounded by the owned vector"
        )
    )]
    pub(crate) fn read(
        &self,
        uuid: &[u16; 36],
        buffer: &mut DriverVec<u8>,
    ) -> DriverResult<Option<usize>> {
        #[cfg(not(test))]
        {
            let capacity =
                u32::try_from(buffer.len()).map_err(|_| DriverError::InvalidBufferSize)?;
            let mut length = 0;
            let status = unsafe {
                // SAFETY: Root, fixed UUID and initialized pool buffer remain retained throughout the call.
                crate::kernel::ffi::ext4win_configuration_read(
                    self.handle.as_ptr(),
                    uuid.as_ptr(),
                    buffer.as_mut_slice().as_mut_ptr().cast(),
                    capacity,
                    &mut length,
                )
            };
            if status == wdk_sys::STATUS_OBJECT_NAME_NOT_FOUND {
                return Ok(None);
            }
            native_success(status)?;
            let length = usize::try_from(length).map_err(|_| DriverError::InvalidBufferSize)?;
            if length > buffer.len().saturating_sub(QUERY_HEADER_BYTES) {
                return Err(DriverError::InvalidBufferSize);
            }
            Ok(Some(length))
        }
        #[cfg(test)]
        {
            let _inputs = (uuid, buffer);
            Err(DriverError::NotSupported)
        }
    }
    /// Replaces the whole record and reports its effect with the native status. A record that the
    /// registry cannot address in one value has no effect.
    pub(crate) fn save(&self, uuid: &[u16; 36], record: &[u8]) -> (SaveOutcome, i32) {
        #[cfg(not(test))]
        {
            let Ok(length) = u32::try_from(record.len()) else {
                return (
                    SaveOutcome::NotSaved,
                    DriverError::InvalidBufferSize.ntstatus(),
                );
            };
            persist(
                || RecordKey::create(self, uuid),
                |key| key.replace(record, length),
                RecordKey::flush,
            )
        }
        #[cfg(test)]
        {
            let _inputs = (uuid, record);
            (SaveOutcome::NotSaved, DriverError::NotSupported.ntstatus())
        }
    }
    /// Makes an observed table durable before it can replace live authority.
    /// # Errors
    /// Preserves the native open or flush failure. The caller retains `Unknown` until
    /// reconciliation succeeds.
    pub(crate) fn flush(&self, uuid: &[u16; 36]) -> DriverResult<()> {
        #[cfg(not(test))]
        {
            RecordKey::open(self, uuid)
                .and_then(|key| key.flush())
                .map_err(DriverError::RegistryFailure)
        }
        #[cfg(test)]
        {
            let _uuid = uuid;
            Err(DriverError::NotSupported)
        }
    }
}
#[cfg(not(test))]
impl Drop for RegistryStore {
    #[expect(
        unsafe_code,
        reason = "the catalog and worker leases uniquely release the root after PASSIVE_LEVEL rundown"
    )]
    fn drop(&mut self) {
        unsafe {
            // SAFETY: No call can retain a borrow after the final counted owner drops.
            let _status = crate::kernel::ffi::ZwClose(self.handle.as_ptr());
        }
    }
}
#[expect(
    unsafe_code,
    reason = "kernel handles are process-independent and registry APIs serialize access; ownership retains them through worker rundown"
)]
// SAFETY: The kernel-only handle is immutable and cannot close while a worker lease exists.
unsafe impl Send for RegistryStore {}
#[expect(
    unsafe_code,
    reason = "the immutable kernel-only handle remains retained for every synchronous registry call"
)]
// SAFETY: Registry APIs support concurrent calls; replacement serialization belongs to the UUID slot.
unsafe impl Sync for RegistryStore {}

/// Preserves the native failure domain at the registry boundary.
/// # Errors
/// Returns the exact failing NTSTATUS.
#[cfg(not(test))]
fn native_success(status: i32) -> DriverResult<()> {
    if status < 0 {
        Err(DriverError::RegistryFailure(status))
    } else {
        Ok(())
    }
}

/// UUID key text uses ext4 byte order, with no Windows GUID byte swapping.
pub(crate) fn key_text(uuid: FilesystemUuid) -> [u16; 36] {
    let mut units = [0; 36];
    for (unit, byte) in units.iter_mut().zip(ext4_security::uuid_text(uuid)) {
        *unit = u16::from(byte);
    }
    units
}

/// Runs the only sequence that may claim durability: open the key, replace its value, flush it.
///
/// Nothing reaches the registry until the replacement is attempted. From then on a failure cannot
/// tell whether the new value will survive, so it is reported as `Unknown`, never as `NotSaved`.
/// The key is released before the outcome is returned.
fn persist<K>(
    open: impl FnOnce() -> Result<K, i32>,
    replace: impl FnOnce(&K) -> Result<(), i32>,
    flush: impl FnOnce(&K) -> Result<(), i32>,
) -> (SaveOutcome, i32) {
    let key = match open() {
        Ok(key) => key,
        Err(status) => return (SaveOutcome::NotSaved, status),
    };
    match replace(&key).and_then(|()| flush(&key)) {
        Ok(()) => (SaveOutcome::Durable, wdk_sys::STATUS_SUCCESS),
        Err(status) => (SaveOutcome::Unknown, status),
    }
}

/// One UUID record's kernel-only key, closed when the synchronous operation ends.
#[cfg(not(test))]
struct RecordKey(core::ptr::NonNull<core::ffi::c_void>);

#[cfg(not(test))]
impl RecordKey {
    /// Opens the record for replacement, creating its key on first use.
    /// # Errors
    /// Returns the native creation status.
    #[expect(
        unsafe_code,
        reason = "ZwCreateKey reads stack-built attributes and fills one local handle slot"
    )]
    fn create(store: &RegistryStore, uuid: &[u16; 36]) -> Result<Self, i32> {
        Self::acquire(store, uuid, |handle, attributes| unsafe {
            // SAFETY: Both pointers address storage that `acquire` keeps live for this call, and
            // the root handle stays retained by the store.
            crate::kernel::ffi::ZwCreateKey(
                handle,
                wdk_sys::KEY_SET_VALUE | wdk_sys::KEY_QUERY_VALUE,
                attributes,
                0,
                core::ptr::null_mut(),
                wdk_sys::REG_OPTION_NON_VOLATILE,
                core::ptr::null_mut(),
            )
        })
    }

    /// Opens an existing record without write access.
    /// # Errors
    /// Returns the native open status, including a missing record.
    #[expect(
        unsafe_code,
        reason = "ZwOpenKey reads stack-built attributes and fills one local handle slot"
    )]
    fn open(store: &RegistryStore, uuid: &[u16; 36]) -> Result<Self, i32> {
        Self::acquire(store, uuid, |handle, attributes| unsafe {
            // SAFETY: Both pointers address storage that `acquire` keeps live for this call, and
            // the root handle stays retained by the store.
            crate::kernel::ffi::ZwOpenKey(handle, wdk_sys::KEY_QUERY_VALUE, attributes)
        })
    }

    /// Names the record below the store's root and takes ownership of the handle `native` opens.
    /// # Errors
    /// Returns the status from `native`; success without a handle violates the ownership contract.
    fn acquire(
        store: &RegistryStore,
        uuid: &[u16; 36],
        native: impl FnOnce(wdk_sys::PHANDLE, wdk_sys::POBJECT_ATTRIBUTES) -> i32,
    ) -> Result<Self, i32> {
        let mut name = counted_name(uuid)?;
        let mut attributes = wdk_sys::OBJECT_ATTRIBUTES {
            Length: u32::try_from(size_of::<wdk_sys::OBJECT_ATTRIBUTES>())
                .map_err(|_| wdk_sys::STATUS_INVALID_BUFFER_SIZE)?,
            RootDirectory: store.handle.as_ptr(),
            ObjectName: &raw mut name,
            Attributes: wdk_sys::OBJ_CASE_INSENSITIVE | wdk_sys::OBJ_KERNEL_HANDLE,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let mut handle = core::ptr::null_mut();
        accepted(native(&raw mut handle, &raw mut attributes))?;
        core::ptr::NonNull::new(handle)
            .map(Self)
            .ok_or(DriverError::InternalInvariantViolation.ntstatus())
    }

    /// Replaces the complete table value, whose byte count is `length`.
    /// # Errors
    /// Returns the native status; the value may have changed even then.
    #[expect(
        unsafe_code,
        reason = "ZwSetValueKey copies the borrowed record synchronously into this owned key"
    )]
    fn replace(&self, record: &[u8], length: u32) -> Result<(), i32> {
        let mut value = counted_name(&TABLE_VALUE)?;
        accepted(unsafe {
            // SAFETY: The key is open with set access, and the name and record outlive the call,
            // which only reads the record's `length` bytes.
            crate::kernel::ffi::ZwSetValueKey(
                self.0.as_ptr(),
                &raw mut value,
                0,
                wdk_sys::REG_BINARY,
                record.as_ptr().cast_mut().cast(),
                length,
            )
        })
    }

    /// Forces the key's accepted values to stable storage.
    /// # Errors
    /// Returns the native flush status.
    #[expect(
        unsafe_code,
        reason = "ZwFlushKey borrows only the handle this value owns"
    )]
    fn flush(&self) -> Result<(), i32> {
        accepted(unsafe {
            // SAFETY: This owner keeps the kernel handle open through the synchronous flush.
            crate::kernel::ffi::ZwFlushKey(self.0.as_ptr())
        })
    }
}

#[cfg(not(test))]
impl Drop for RecordKey {
    #[expect(
        unsafe_code,
        reason = "this value is the only owner of the kernel handle it opened"
    )]
    fn drop(&mut self) {
        unsafe {
            // SAFETY: Every use borrowed this owner, so no registry call still holds the handle.
            let _status = crate::kernel::ffi::ZwClose(self.0.as_ptr());
        }
    }
}

/// Registry value that holds the whole record, matching the name read by the native query.
#[cfg(not(test))]
const TABLE_VALUE: [u16; 5] = [0x54, 0x61, 0x62, 0x6c, 0x65];

/// Borrows a fixed name as counted UTF-16; registry calls never write through it.
/// # Errors
/// Rejects a name whose byte length does not fit the native 16-bit count.
#[cfg(not(test))]
fn counted_name(units: &[u16]) -> Result<wdk_sys::UNICODE_STRING, i32> {
    let bytes = u16::try_from(size_of_val(units)).map_err(|_| wdk_sys::STATUS_NAME_TOO_LONG)?;
    Ok(wdk_sys::UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: units.as_ptr().cast_mut(),
    })
}

/// Separates a failing status from success or informational completion.
/// # Errors
/// Returns the unchanged failing status.
#[cfg(not(test))]
const fn accepted(status: i32) -> Result<(), i32> {
    if status < 0 { Err(status) } else { Ok(()) }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "a misreported persistence effect panics into the test harness that calls these scenarios"
)]
mod tests {
    use super::*;
    use core::cell::Cell;

    /// Stand-in key that records when the sequence releases it.
    struct Key<'a>(&'a Cell<u32>);

    impl Drop for Key<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get().saturating_add(1));
        }
    }

    #[test]
    fn a_key_that_never_opened_has_no_effect() {
        let attempted = Cell::new(false);
        let outcome = persist(
            || Err::<(), _>(-17),
            |()| {
                attempted.set(true);
                Ok(())
            },
            |()| {
                attempted.set(true);
                Ok(())
            },
        );
        assert_eq!(outcome, (SaveOutcome::NotSaved, -17));
        assert!(!attempted.get(), "an unopened key was used");
    }

    #[test]
    fn a_failure_after_replacement_starts_is_uncertain() {
        let released = Cell::new(0);
        let flushed = Cell::new(false);
        let rejected = persist(
            || Ok(Key(&released)),
            |_| Err(-18),
            |_| {
                flushed.set(true);
                Ok(())
            },
        );
        assert!(!flushed.get(), "a rejected replacement was flushed");
        assert_eq!((rejected, released.get()), ((SaveOutcome::Unknown, -18), 1));
        let unflushed = persist(|| Ok(Key(&released)), |_| Ok(()), |_| Err(-19));
        assert_eq!(
            (unflushed, released.get()),
            ((SaveOutcome::Unknown, -19), 2)
        );
    }

    #[test]
    fn only_a_flushed_replacement_is_durable() {
        let replaced = Cell::new(false);
        let released = Cell::new(0);
        let outcome = persist(
            || Ok(Key(&released)),
            |_| {
                replaced.set(true);
                Ok(())
            },
            |_| {
                assert!(replaced.get() && released.get() == 0, "flush order");
                Ok(())
            },
        );
        assert_eq!(outcome, (SaveOutcome::Durable, wdk_sys::STATUS_SUCCESS));
        assert_eq!(released.get(), 1);
    }
}
