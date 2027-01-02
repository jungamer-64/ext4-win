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

use super::*;

#[test]
fn allocation_requests_round_before_selecting_eof() -> DriverResult<()> {
    for (cluster, requested, current, allocation, eof) in [
        (4096, 5999, 6000, 8192, 6000),
        (4096, 4095, 6000, 4096, 4096),
        (4096, 8192, 6000, 8192, 6000),
        (4096, 0, 6000, 0, 0),
        (65536, 4096, 6000, 65536, 6000),
    ] {
        let change = AllocationChange::new(
            FileAllocationSize::from_bytes(requested),
            FileSize::from_bytes(current),
            ext4_core::ClusterSize::new(cluster)?,
        )?;
        assert_eq!(change.allocation.bytes(), allocation);
        assert_eq!(change.eof.bytes(), eof);
    }
    let cluster = ext4_core::ClusterSize::new(4096)?;
    for requested in [i64::MAX.unsigned_abs(), u64::MAX] {
        assert_eq!(
            AllocationChange::new(
                FileAllocationSize::from_bytes(requested),
                FileSize::from_bytes(6000),
                cluster,
            ),
            Err(DriverError::InvalidParameter)
        );
    }
    Ok(())
}

/// Explicit VDL assignment cannot reduce initialization or expose bytes beyond EOF.
#[test]
fn explicit_valid_data_length_preserves_initialized_ext4_bound() {
    use crate::irp::ValidDataLengthAccess::{Denied, Granted};
    let eof = FileSize::from_bytes(8192);
    assert_eq!(
        super::explicit_valid_data_length(Granted, eof, eof),
        Ok(IrpCompletion::EMPTY)
    );
    for end in [0, 1, 8191, 8193] {
        assert_eq!(
            super::explicit_valid_data_length(Granted, FileSize::from_bytes(end), eof),
            Err(DriverError::InvalidParameter)
        );
    }
    assert_eq!(
        super::explicit_valid_data_length(Denied, eof, eof),
        Err(DriverError::SecurityCheckFailed(
            wdk_sys::STATUS_PRIVILEGE_NOT_HELD
        ))
    );
}
use crate::request::file_info::test_support::*;
use alloc::vec;

#[test]
fn valid_data_notifications_acknowledge_initialized_ranges_without_resize() {
    let eof = FileSize::from_bytes(8192);
    for end in [0, 4096, 8192] {
        assert_eq!(
            super::valid_data_notification(FileSize::from_bytes(end), eof),
            Ok(IrpCompletion::EMPTY)
        );
    }
    assert_eq!(
        super::valid_data_notification(FileSize::from_bytes(8193), eof),
        Err(DriverError::InvalidParameter)
    );
}

#[test]
fn fixed_set_information_decoders_are_field_checked_and_length_bounded() {
    let basic_size = core::mem::size_of::<wdk_sys::FILE_BASIC_INFORMATION>();
    let mut basic = vec![0xA5_u8; basic_size];
    let times = [-7_i64, 11, -13, 17];
    for (offset, value) in [
        (
            core::mem::offset_of!(wdk_sys::FILE_BASIC_INFORMATION, CreationTime),
            times[0],
        ),
        (
            core::mem::offset_of!(wdk_sys::FILE_BASIC_INFORMATION, LastAccessTime),
            times[1],
        ),
        (
            core::mem::offset_of!(wdk_sys::FILE_BASIC_INFORMATION, LastWriteTime),
            times[2],
        ),
        (
            core::mem::offset_of!(wdk_sys::FILE_BASIC_INFORMATION, ChangeTime),
            times[3],
        ),
    ] {
        assert!(put_le_i64(&mut basic, offset, value));
    }
    let attributes = 0x1234_5678;
    assert!(put_le_u32(
        &mut basic,
        core::mem::offset_of!(wdk_sys::FILE_BASIC_INFORMATION, FileAttributes),
        attributes,
    ));
    let decoded = super::decode_basic_information_record(&basic);
    assert!(decoded.is_ok());
    let Ok(decoded) = decoded else {
        return;
    };
    assert_eq!(super::large_integer_quad(decoded.CreationTime), times[0]);
    assert_eq!(super::large_integer_quad(decoded.LastAccessTime), times[1]);
    assert_eq!(super::large_integer_quad(decoded.LastWriteTime), times[2]);
    assert_eq!(super::large_integer_quad(decoded.ChangeTime), times[3]);
    assert_eq!(decoded.FileAttributes, attributes);

    let eof_value = -0x0102_0304_0506_0708_i64;
    let eof_size = core::mem::size_of::<wdk_sys::FILE_END_OF_FILE_INFORMATION>();
    let mut eof = vec![0xA5_u8; eof_size];
    assert!(put_le_i64(
        &mut eof,
        core::mem::offset_of!(wdk_sys::FILE_END_OF_FILE_INFORMATION, EndOfFile),
        eof_value,
    ));
    assert_eq!(
        super::decode_end_of_file_record(&eof).map(super::large_integer_quad),
        Ok(eof_value)
    );

    let allocation_value = 0x0102_0304_0506_0708_i64;
    let allocation_size = core::mem::size_of::<wdk_sys::FILE_ALLOCATION_INFORMATION>();
    let mut allocation = vec![0xA5_u8; allocation_size];
    assert!(put_le_i64(
        &mut allocation,
        core::mem::offset_of!(wdk_sys::FILE_ALLOCATION_INFORMATION, AllocationSize),
        allocation_value,
    ));
    assert_eq!(
        super::decode_allocation_size_record(&allocation).map(super::large_integer_quad),
        Ok(allocation_value)
    );

    let position_value = -91_i64;
    let position_size = core::mem::size_of::<wdk_sys::FILE_POSITION_INFORMATION>();
    let mut position = vec![0xA5_u8; position_size];
    assert!(put_le_i64(
        &mut position,
        core::mem::offset_of!(wdk_sys::FILE_POSITION_INFORMATION, CurrentByteOffset),
        position_value,
    ));
    assert_eq!(
        super::decode_position_record(&position).map(super::large_integer_quad),
        Ok(position_value)
    );

    let legacy_size = core::mem::size_of::<wdk_sys::FILE_DISPOSITION_INFORMATION>();
    let mut legacy = vec![0xA5_u8; legacy_size];
    let legacy_offset = core::mem::offset_of!(wdk_sys::FILE_DISPOSITION_INFORMATION, DeleteFile);
    let Some(delete_file) = legacy.get_mut(legacy_offset) else {
        return;
    };
    *delete_file = 1;
    assert_eq!(super::decode_legacy_disposition_record(&legacy), Ok(true));

    let extended_size = core::mem::size_of::<wdk_sys::FILE_DISPOSITION_INFORMATION_EX>();
    let mut extended = vec![0xA5_u8; extended_size];
    let flags = 0x8765_4321;
    assert!(put_le_u32(
        &mut extended,
        core::mem::offset_of!(wdk_sys::FILE_DISPOSITION_INFORMATION_EX, Flags),
        flags,
    ));
    assert_eq!(
        super::decode_extended_disposition_record(&extended),
        Ok(flags)
    );

    for result in [
        basic
            .len()
            .checked_sub(1)
            .and_then(|length| basic.get(..length))
            .and_then(|input| super::decode_basic_information_record(input).err()),
        eof.len()
            .checked_sub(1)
            .and_then(|length| eof.get(..length))
            .and_then(|input| super::decode_end_of_file_record(input).err()),
        allocation
            .len()
            .checked_sub(1)
            .and_then(|length| allocation.get(..length))
            .and_then(|input| super::decode_allocation_size_record(input).err()),
        position
            .len()
            .checked_sub(1)
            .and_then(|length| position.get(..length))
            .and_then(|input| super::decode_position_record(input).err()),
        legacy
            .len()
            .checked_sub(1)
            .and_then(|length| legacy.get(..length))
            .and_then(|input| super::decode_legacy_disposition_record(input).err()),
        extended
            .len()
            .checked_sub(1)
            .and_then(|length| extended.get(..length))
            .and_then(|input| super::decode_extended_disposition_record(input).err()),
    ] {
        assert_eq!(result, Some(DriverError::BufferTooSmall));
    }
}

#[test]
fn basic_timestamp_sentinels_keep_values_and_select_handle_policy() {
    use crate::state::{AutomaticTimeUpdate, HandleTimestampPolicy};
    let info = wdk_sys::FILE_BASIC_INFORMATION {
        CreationTime: LARGE_INTEGER { QuadPart: 0 },
        LastAccessTime: LARGE_INTEGER { QuadPart: 0 },
        LastWriteTime: LARGE_INTEGER { QuadPart: -1 },
        ChangeTime: LARGE_INTEGER { QuadPart: -2 },
        FileAttributes: 0,
    };
    let update = super::BasicTimeUpdates::decode(info);
    assert!(update.is_ok());
    let Ok(update) = update else {
        return;
    };
    let before = HandleTimestampPolicy {
        accessed: AutomaticTimeUpdate::Suppressed,
        modified: AutomaticTimeUpdate::Enabled,
        changed: AutomaticTimeUpdate::Suppressed,
    };
    assert_eq!(
        update.policy(before),
        HandleTimestampPolicy {
            accessed: AutomaticTimeUpdate::Suppressed,
            modified: AutomaticTimeUpdate::Suppressed,
            changed: AutomaticTimeUpdate::Enabled,
        }
    );
    let time = Ext4Timestamp::from_seconds(10);
    let current = Ext4Times::new(time, time, time, Some(time));
    assert_eq!(update.times(current, current, before), current);
    assert_eq!(
        super::BasicTimeUpdate::Set(time).automatic(AutomaticTimeUpdate::Suppressed),
        AutomaticTimeUpdate::Suppressed
    );
    assert_eq!(
        super::BasicTimeUpdate::Set(time).automatic(AutomaticTimeUpdate::Enabled),
        AutomaticTimeUpdate::Suppressed
    );
    assert_eq!(
        super::BasicTimeUpdate::decode(LARGE_INTEGER { QuadPart: -3 }),
        Err(DriverError::InvalidParameter)
    );
}

#[test]
fn case_sensitive_set_input_is_length_bounded_and_flag_checked() {
    assert_eq!(
        super::decode_case_sensitive_record(&[1, 0, 0]),
        Err(DriverError::BufferTooSmall)
    );
    assert_eq!(
        super::decode_case_sensitive_record(&[1, 0, 0, 0, 0xA5]),
        Ok(1)
    );
    assert_eq!(super::decode_case_sensitive_flags(0), Ok(None));
    assert_eq!(
        super::decode_case_sensitive_flags(wdk_sys::FILE_CS_FLAG_CASE_SENSITIVE_DIR),
        Ok(Some(crate::metadata::WindowsCaseSensitiveDirectory))
    );
    for flags in [2, 3, u32::MAX] {
        assert_eq!(
            super::decode_case_sensitive_flags(flags),
            Err(DriverError::InvalidParameter)
        );
    }
}

#[test]
fn explicit_alias_validates_length_syntax_and_deletion() {
    use super::decode_short_name;
    assert_eq!(decode_short_name(&[0; 4]), Ok(None));
    assert!(decode_short_name(&[1, 0, 0, 0, 65]).is_err());
    assert!(decode_short_name(&[2, 0, 0, 0, 65]).is_err());
    assert_eq!(
        decode_short_name(&[2, 0, 0, 0, b'*', 0]),
        Err(crate::kernel::status::DriverError::InvalidParameter)
    );
    assert_eq!(
        decode_short_name(&[2, 0, 0, 0, b'a', 0]),
        crate::short_name::ShortName::from_utf16(&[65]).map(Some)
    );
    assert!(crate::metadata::KnownFolder::decode(7).is_ok());
    assert!(crate::metadata::KnownFolder::decode(8).is_err());
}
