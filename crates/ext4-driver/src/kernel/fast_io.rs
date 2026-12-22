//! Fast I/O admission and fixed metadata records. Native code owns resource/SEH operations.

#[cfg(not(test))]
use super::cache_projection::CacheProjection;
use super::io_reliability::NativeIoPolicy;

#[cfg(not(test))]
use wdk_sys::{PDEVICE_OBJECT, PFILE_OBJECT, PIO_STATUS_BLOCK, PLARGE_INTEGER};

/// Observations needed to select a cached transfer, without granting stream mutation authority.
#[cfg(not(test))]
#[derive(Clone, Copy, Debug)]
#[repr(C)]
struct TransferObservation {
    /// Coherent committed EOF captured under the header mutex.
    eof: i64,
    /// Native FILE_OBJECT transfer flags.
    flags: u32,
    /// Committed Windows file attributes from the same metadata snapshot as EOF.
    attributes: u32,
    /// Sizes that the Cache Manager has not observed, stored as a raw [`CacheProjection`].
    projection: i32,
    /// Whether the shared cache map is available for this FILE_OBJECT.
    cached: u8,
    /// Volume media observation.
    media: u8,
    /// Independent filesystem close observation.
    close: u8,
    /// Section-mutation observation.
    mutation: u8,
    /// Handle-local read access.
    read_access: u8,
    /// Handle-local write access.
    write_access: u8,
    /// Reactor-owned read/write reliability projection.
    policy: u8,
    /// Inode protection from the same coherent metadata snapshot as EOF.
    cached_writable_data: u8,
}

/// One coherent, allocation-free metadata observation; header storage remains authoritative.
#[cfg(not(test))]
#[derive(Clone, Copy, Debug)]
#[repr(C)]
struct QuerySnapshot {
    /// Epoch-owned committed file metadata.
    metadata: super::stream::StreamMetadata,
    /// Physical storage charge, independent of logical section allocation.
    allocation: i64,
    /// Committed logical EOF.
    eof: i64,
}

#[cfg(not(test))]
const _: () = {
    assert!(core::mem::size_of::<TransferObservation>() == 32);
    assert!(core::mem::offset_of!(TransferObservation, attributes) == 12);
    assert!(core::mem::offset_of!(TransferObservation, cached_writable_data) == 27);
    assert!(core::mem::size_of::<QuerySnapshot>() == 72);
};

/// Cached transfer admission requires independent media, close and section gates to be open.
/// A write-through handle needs the IRP path, which completes only after the data is durable;
/// a Cache Manager copy would complete before writeback.
fn cached_transfer_admitted(
    flags: u32,
    cached: u8,
    media: u8,
    close: u8,
    mutation: u8,
    policy: u8,
    read: bool,
) -> bool {
    media == 0
        && NativeIoPolicy::from_raw(policy).permits(false)
        && close == 0
        && mutation == 0
        && cached != 0
        && flags & wdk_sys::FO_NO_INTERMEDIATE_BUFFERING == 0
        && flags & wdk_sys::FO_CACHE_SUPPORTED != 0
        && (read || flags & wdk_sys::FO_WRITE_THROUGH == 0)
}

/// Query admission does not require cache residency or ordinary transfer admission.
fn metadata_query_admitted(
    flags: u32,
    read_access: u8,
    fast_possible: u8,
    media: u8,
    verify_required: u8,
    mutation: u8,
    policy: u8,
) -> bool {
    media == 0
        && verify_required == 0
        && NativeIoPolicy::from_raw(policy).permits(false)
        && mutation == 0
        && read_access != 0
        && fast_possible != 0
        && flags & wdk_sys::FO_NO_INTERMEDIATE_BUFFERING == 0
}

/// Checks scalar query observations under shared `MainResource` before snapshot capture.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the C query adapter links this scalar admission predicate by its exact unmangled symbol"
)]
#[unsafe(no_mangle)]
extern "system" fn ext4win_fast_io_query_admit(
    flags: u32,
    read_access: u8,
    fast_possible: u8,
    media: u8,
    verify_required: u8,
    mutation: u8,
    policy: u8,
) -> u8 {
    u8::from(metadata_query_admitted(
        flags,
        read_access,
        fast_possible,
        media,
        verify_required,
        mutation,
        policy,
    ))
}

/// Independent inode and volume facts govern acceptance of cached data.
fn data_transfer_admitted(
    policy: u8,
    cached_writable_data: u8,
    attributes: u32,
    read: bool,
) -> bool {
    if read {
        NativeIoPolicy::from_raw(policy).permits(false)
    } else {
        NativeIoPolicy::from_raw(policy).permits(true)
            && super::stream::cached_write_ready(u32::from(cached_writable_data), attributes)
    }
}

/// Establishes an in-EOF range before any Cache Manager call.
fn admitted_range(offset: i64, length: u32, eof: i64) -> Option<i64> {
    let length = i64::from(length);
    (offset >= 0 && offset.checked_add(length).is_some_and(|end| end <= eof)).then_some(length)
}

/// Observes current Fast I/O admission without reserving it.
/// This is the sole cached-transfer decision. Native transfers evaluate it before acquiring the
/// main resource only to avoid needless acquisition, and again under the retained resource,
/// which serializes EOF changes and conflicting lock grants with the Cache Manager call.
/// # Safety
/// The I/O Manager retains file, offset and status for this callback; no requestor buffer is borrowed.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the callback borrows fixed kernel observations before invoking native lock checks"
)]
#[unsafe(no_mangle)]
unsafe extern "system" fn ext4win_fast_io_check_if_possible(
    file: PFILE_OBJECT,
    offset: PLARGE_INTEGER,
    length: u32,
    wait: u8,
    key: u32,
    read: u8,
    status: PIO_STATUS_BLOCK,
    _device: PDEVICE_OBJECT,
) -> u8 {
    if status.is_null() {
        return 0;
    }
    unsafe {
        // SAFETY: The callback owns this output storage; initialize it without borrowing unread fields.
        status.write(wdk_sys::IO_STATUS_BLOCK {
            __bindgen_anon_1: wdk_sys::_IO_STATUS_BLOCK__bindgen_ty_1 {
                Status: wdk_sys::STATUS_NOT_SUPPORTED,
            },
            Information: 0,
        });
    }
    if wait == 0 || offset.is_null() {
        return 0;
    }
    let mut observation = TransferObservation {
        eof: 0,
        flags: 0,
        attributes: 0,
        projection: CacheProjection::Shrink.raw(),
        cached: 0,
        media: 2,
        close: 2,
        mutation: 2,
        read_access: 0,
        write_access: 0,
        policy: 2,
        cached_writable_data: 0,
    };
    if unsafe {
        // SAFETY: Native code borrows the retained FILE_OBJECT and fills one local observation.
        ext4win_fast_io_observe(file, &mut observation)
    } == 0
    {
        return 0;
    }
    let offset = unsafe {
        // SAFETY: The I/O Manager supplies this live fixed offset record.
        &*offset
    };
    let offset = unsafe {
        // SAFETY: The callback offset uses the signed QuadPart union arm.
        offset.QuadPart
    };
    let Some(length) = admitted_range(offset, length, observation.eof) else {
        return 0;
    };
    if !CacheProjection::from_raw(observation.projection).admits_fast_transfer()
        || !cached_transfer_admitted(
            observation.flags,
            observation.cached,
            observation.media,
            observation.close,
            observation.mutation,
            observation.policy,
            read != 0,
        )
        || !data_transfer_admitted(
            observation.policy,
            observation.cached_writable_data,
            observation.attributes,
            read != 0,
        )
        || if read != 0 {
            observation.read_access == 0
        } else {
            let context_address = unsafe {
                // SAFETY: Successful native observation established a retained node FILE_OBJECT.
                core::ptr::addr_of!((*file).FsContext2)
            };
            let context = unsafe {
                // SAFETY: FsContext2 remains initialized while the I/O Manager retains this callback.
                context_address.read()
            };
            observation.write_access == 0
                || !unsafe {
                    // SAFETY: The retained node FILE_OBJECT keeps its driver-published CCB live.
                    crate::state::handle_allows_cached_write(context)
                }
        }
    {
        return 0;
    }
    unsafe {
        // SAFETY: Range and retained file identity are established; native FsRtl owns lock semantics.
        ext4win_fast_io_check_locks(file, offset, length, key, read)
    }
}

/// Encodes four timestamps and attributes into the C adapter's local basic-information record.
/// # Safety
/// The adapter must lend a coherent snapshot and a separate, exclusive basic-information
/// record initialized through its padding. Neither pointer may refer to requestor storage.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the native adapter lends a raw metadata snapshot and a zeroed FILE_BASIC_INFORMATION for local encoding"
)]
#[unsafe(no_mangle)]
unsafe extern "system" fn ext4win_fast_io_basic_record(
    snapshot: *const QuerySnapshot,
    output: *mut wdk_sys::FILE_BASIC_INFORMATION,
) {
    let snapshot = unsafe {
        // SAFETY: The native header lock established this complete local observation.
        &*snapshot
    };
    let basic = super::file_information::BasicInformation {
        times: [
            snapshot.metadata.creation,
            snapshot.metadata.accessed,
            snapshot.metadata.modified,
            snapshot.metadata.changed,
        ],
        attributes: snapshot.metadata.attributes,
    };
    unsafe {
        // SAFETY: Native code lends one initialized local record, separate from requestor memory.
        encode_local::<wdk_sys::FILE_BASIC_INFORMATION>(output, |bytes| basic.write_basic(bytes));
    }
}

/// Encodes allocation, EOF, links and directory status. The fast path writes `DeletePending`
/// as false; the native snapshot excludes namespace queries that require fallback.
/// # Safety
/// The adapter must lend a coherent snapshot and a separate, exclusive standard-information
/// record initialized through its padding. Neither pointer may refer to requestor storage.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the snapshot and the zeroed FILE_STANDARD_INFORMATION are disjoint local records supplied by the C adapter"
)]
#[unsafe(no_mangle)]
unsafe extern "system" fn ext4win_fast_io_standard_record(
    snapshot: *const QuerySnapshot,
    output: *mut wdk_sys::FILE_STANDARD_INFORMATION,
) {
    let snapshot = unsafe {
        // SAFETY: The native header lock established this complete local observation.
        &*snapshot
    };
    let standard = super::file_information::StandardInformation {
        allocation: snapshot.allocation,
        eof: snapshot.eof,
        links: snapshot.metadata.links,
        delete_pending: false,
        directory: snapshot.metadata.directory != 0,
    };
    unsafe {
        // SAFETY: Native code lends one initialized local record, separate from requestor memory.
        encode_local::<wdk_sys::FILE_STANDARD_INFORMATION>(output, |bytes| standard.write(bytes));
    }
}

/// Combines timestamps and attributes with allocation and EOF from the same snapshot.
/// # Safety
/// The adapter must lend a coherent snapshot and a separate, exclusive network-open record
/// initialized through its padding. Neither pointer may refer to requestor storage.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "Rust writes the zeroed FILE_NETWORK_OPEN_INFORMATION through a raw pointer before C publishes it to the requestor"
)]
#[unsafe(no_mangle)]
unsafe extern "system" fn ext4win_fast_io_network_record(
    snapshot: *const QuerySnapshot,
    output: *mut wdk_sys::FILE_NETWORK_OPEN_INFORMATION,
) {
    let snapshot = unsafe {
        // SAFETY: The native header lock established this complete local observation.
        &*snapshot
    };
    let basic = super::file_information::BasicInformation {
        times: [
            snapshot.metadata.creation,
            snapshot.metadata.accessed,
            snapshot.metadata.modified,
            snapshot.metadata.changed,
        ],
        attributes: snapshot.metadata.attributes,
    };
    unsafe {
        // SAFETY: Native code lends one initialized local record, separate from requestor memory.
        encode_local::<wdk_sys::FILE_NETWORK_OPEN_INFORMATION>(output, |bytes| {
            basic.write_network(bytes, snapshot.allocation, snapshot.eof)
        });
    }
}

/// Restricts byte encoding to one initialized native local record, including its padding.
/// # Safety
/// `output` must be aligned, exclusively writable and initialized for all `size_of::<T>()`
/// bytes, including padding. The encoder must leave a valid native record on success.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the encoder exposes the whole raw record as mutable bytes, so the caller must initialize even its padding"
)]
unsafe fn encode_local<T>(
    output: *mut T,
    encode: impl FnOnce(&mut [u8]) -> crate::kernel::status::DriverResult<usize>,
) {
    let bytes = unsafe {
        // SAFETY: Native adapters initialize the entire local record before lending its bytes.
        core::slice::from_raw_parts_mut(output.cast::<u8>(), size_of::<T>())
    };
    if encode(bytes).is_err() {
        crate::kernel::fatal::KernelWideInconsistency::file_control_block_ownership_corruption()
            .bugcheck();
    }
}

#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "native adapters observe opaque header state and invoke FsRtl lock primitives"
)]
unsafe extern "system" {
    fn ext4win_fast_io_observe(file: PFILE_OBJECT, output: *mut TransferObservation) -> u8;
    fn ext4win_fast_io_check_locks(
        file: PFILE_OBJECT,
        offset: i64,
        length: i64,
        key: u32,
        read: u8,
    ) -> u8;
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::*;
    #[test]
    fn cached_data_respects_inode_and_volume_protection() {
        let archive = wdk_sys::FILE_ATTRIBUTE_ARCHIVE;
        assert!(data_transfer_admitted(0, 1, archive, false));
        assert!(!data_transfer_admitted(
            0,
            1,
            wdk_sys::FILE_ATTRIBUTE_HIDDEN,
            false
        ));
        assert!(!data_transfer_admitted(0, 0, archive, false));
        assert!(data_transfer_admitted(0, 0, 0, true));
        assert!(!data_transfer_admitted(1, 1, archive, false));
        assert!(data_transfer_admitted(1, 0, 0, true));
        assert!(!data_transfer_admitted(2, 1, archive, true));
    }
    #[test]
    fn transfer_requires_live_cached_in_eof_authority() {
        let flags = wdk_sys::FO_CACHE_SUPPORTED;
        for read in [false, true] {
            assert!(cached_transfer_admitted(flags, 1, 0, 0, 0, 0, read));
            assert!(!cached_transfer_admitted(flags, 1, 1, 0, 0, 0, read));
            assert!(!cached_transfer_admitted(flags, 1, 0, 1, 0, 0, read));
            assert!(!cached_transfer_admitted(flags, 1, 0, 0, 1, 0, read));
            assert!(cached_transfer_admitted(flags, 1, 0, 0, 0, 1, read));
            assert!(!cached_transfer_admitted(flags, 1, 0, 0, 0, 2, read));
            assert!(!cached_transfer_admitted(
                flags | wdk_sys::FO_NO_INTERMEDIATE_BUFFERING,
                1,
                0,
                0,
                0,
                0,
                read
            ));
        }
        assert_eq!(admitted_range(8, 8, 16), Some(8));
        assert_eq!(admitted_range(8, 9, 16), None);
        assert_eq!(admitted_range(-1, 1, 16), None);
        assert_eq!(admitted_range(i64::MAX, 1, i64::MAX), None);
    }

    #[test]
    fn write_through_handles_never_select_cached_writes() {
        let flags = wdk_sys::FO_CACHE_SUPPORTED | wdk_sys::FO_WRITE_THROUGH;
        assert!(cached_transfer_admitted(flags, 1, 0, 0, 0, 0, true));
        assert!(!cached_transfer_admitted(flags, 1, 0, 0, 0, 0, false));
    }

    #[test]
    fn metadata_query_admission_is_independent_of_cache_residency() {
        assert!(metadata_query_admitted(0, 1, 1, 0, 0, 0, 0));
        assert!(!cached_transfer_admitted(0, 0, 0, 0, 0, 0, true));
        assert!(!metadata_query_admitted(0, 1, 1, 1, 0, 0, 0));
        assert!(!metadata_query_admitted(0, 1, 1, 0, 1, 0, 0));
        assert!(!metadata_query_admitted(0, 1, 0, 0, 0, 0, 0));
        assert!(!metadata_query_admitted(0, 1, 1, 0, 0, 0, 2));
    }
}
