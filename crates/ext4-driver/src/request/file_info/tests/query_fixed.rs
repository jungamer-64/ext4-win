#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

use crate::kernel::status::DriverError;
use crate::request::file_info::test_support::*;
use alloc::vec;

#[test]
fn position_information_plans_a_fixed_record_for_exact_and_oversized_output() {
    for (capacity, position) in [(8, 0x0102_0304_0506_0708_i64), (37, -2_i64)] {
        let prepared = super::prepare_position_information(capacity, position);
        assert!(prepared.is_ok());
        let Ok((record, completion)) = prepared else {
            return;
        };
        assert_eq!(record, position.to_le_bytes());
        assert_eq!(Ok(completion), crate::irp::IrpCompletion::from_usize(8));
    }
}

#[test]
fn position_information_rejects_short_output_before_mapping() {
    for capacity in [0, 7] {
        assert!(matches!(
            super::prepare_position_information(capacity, 19),
            Err(DriverError::BufferTooSmall)
        ));
    }
}

#[test]
fn unnamed_stream_information_has_exact_windows_record_and_preserves_short_output() {
    let sizes = crate::kernel::stream::StreamSizes::EMPTY;
    for capacity in [0, 23, 31, 32, 37] {
        let mut output = vec![0xA5; capacity];
        assert_eq!(
            super::pack_stream_information(&mut output, super::FileMetadataKind::File, sizes),
            Err(DriverError::BufferTooSmall)
        );
        assert!(output.iter().all(|byte| *byte == 0xA5));
    }
    let mut output = [0xA5; 40];
    assert_eq!(
        super::pack_stream_information(&mut output, super::FileMetadataKind::File, sizes),
        crate::irp::IrpCompletion::from_usize(38)
    );
    let mut expected = [0; 38];
    expected[4] = 14;
    for (byte, value) in expected[24..]
        .iter_mut()
        .zip([58, 0, 58, 0, 36, 0, 68, 0, 65, 0, 84, 0, 65, 0])
    {
        *byte = value;
    }
    assert_eq!(&output[..38], &expected);
    assert_eq!(&output[38..], &[0xA5; 2]);
    assert_eq!(
        super::pack_stream_information(&mut output, super::FileMetadataKind::Directory, sizes),
        Ok(crate::irp::IrpCompletion::EMPTY)
    );
}

#[test]
fn ea_information_reports_charge_and_rejects_short_output_before_writing() {
    let mut output = [0xA5_u8; 8];
    let completion = super::pack_ea_information(&mut output, 37);
    assert_eq!(completion, crate::irp::IrpCompletion::from_usize(4));
    assert_eq!(output, [37, 0, 0, 0, 0xA5, 0xA5, 0xA5, 0xA5]);
    let mut short = [0xA5_u8; 3];
    assert_eq!(
        super::pack_ea_information(&mut short, 37),
        Err(DriverError::BufferTooSmall)
    );
    assert_eq!(short, [0xA5; 3]);
}

#[test]
fn fixed_query_information_packers_clear_every_padding_byte() {
    let stream_sizes = crate::kernel::stream::StreamSizes::EMPTY;
    let metadata = test_metadata(super::FileMetadataKind::File);
    assert!(metadata.is_some());
    let Some(metadata) = metadata else {
        return;
    };

    let mut basic = vec![0xA5_u8; core::mem::size_of::<wdk_sys::FILE_BASIC_INFORMATION>()];
    assert!(super::pack_basic_information(&mut basic, metadata).is_ok());
    assert_padding_zero(
        &basic,
        &[
            (
                core::mem::offset_of!(wdk_sys::FILE_BASIC_INFORMATION, CreationTime),
                8,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_BASIC_INFORMATION, LastAccessTime),
                8,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_BASIC_INFORMATION, LastWriteTime),
                8,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_BASIC_INFORMATION, ChangeTime),
                8,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_BASIC_INFORMATION, FileAttributes),
                4,
            ),
        ],
    );

    let mut standard = vec![0xA5_u8; core::mem::size_of::<wdk_sys::FILE_STANDARD_INFORMATION>()];
    assert!(
        super::pack_standard_information(
            &mut standard,
            metadata,
            crate::state::LinkDeletionInformation {
                selected_pending: false,
                pending_links: 0
            },
            stream_sizes
        )
        .is_ok()
    );
    assert_padding_zero(
        &standard,
        &[
            (
                core::mem::offset_of!(wdk_sys::FILE_STANDARD_INFORMATION, AllocationSize),
                8,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_STANDARD_INFORMATION, EndOfFile),
                8,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_STANDARD_INFORMATION, NumberOfLinks),
                4,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_STANDARD_INFORMATION, DeletePending),
                1,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_STANDARD_INFORMATION, Directory),
                1,
            ),
        ],
    );

    let mut standard_link =
        vec![0xA5_u8; core::mem::size_of::<wdk_sys::FILE_STANDARD_LINK_INFORMATION>()];
    assert!(
        super::pack_standard_link_information(
            &mut standard_link,
            metadata,
            crate::state::LinkDeletionInformation {
                selected_pending: false,
                pending_links: 0
            }
        )
        .is_ok()
    );
    assert_padding_zero(
        &standard_link,
        &[
            (
                core::mem::offset_of!(
                    wdk_sys::FILE_STANDARD_LINK_INFORMATION,
                    NumberOfAccessibleLinks
                ),
                4,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_STANDARD_LINK_INFORMATION, TotalNumberOfLinks),
                4,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_STANDARD_LINK_INFORMATION, DeletePending),
                1,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_STANDARD_LINK_INFORMATION, Directory),
                1,
            ),
        ],
    );

    let mut network = vec![0xA5_u8; core::mem::size_of::<wdk_sys::FILE_NETWORK_OPEN_INFORMATION>()];
    assert!(super::pack_network_open_information(&mut network, metadata, stream_sizes).is_ok());
    assert_padding_zero(
        &network,
        &[
            (
                core::mem::offset_of!(wdk_sys::FILE_NETWORK_OPEN_INFORMATION, CreationTime),
                8,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_NETWORK_OPEN_INFORMATION, LastAccessTime),
                8,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_NETWORK_OPEN_INFORMATION, LastWriteTime),
                8,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_NETWORK_OPEN_INFORMATION, ChangeTime),
                8,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_NETWORK_OPEN_INFORMATION, AllocationSize),
                8,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_NETWORK_OPEN_INFORMATION, EndOfFile),
                8,
            ),
            (
                core::mem::offset_of!(wdk_sys::FILE_NETWORK_OPEN_INFORMATION, FileAttributes),
                4,
            ),
        ],
    );
}

#[test]
fn case_sensitive_information_reports_only_marked_directories() {
    use crate::metadata::DirectoryNameComparison;
    for (comparison, flags) in [
        (
            Some(DirectoryNameComparison::CaseSensitive),
            wdk_sys::FILE_CS_FLAG_CASE_SENSITIVE_DIR,
        ),
        (Some(DirectoryNameComparison::Casefold), 0),
        (Some(DirectoryNameComparison::CallerSelected), 0),
        (None, 0),
    ] {
        let mut output = [0xA5_u8; 8];
        assert_eq!(
            super::pack_case_sensitive_information(&mut output, comparison),
            crate::irp::IrpCompletion::from_usize(4)
        );
        assert_eq!(output.get(..4), Some(flags.to_le_bytes().as_slice()));
        assert_eq!(output.get(4..), Some([0xA5_u8; 4].as_slice()));
    }
    let mut short = [0xA5_u8; 3];
    assert_eq!(
        super::pack_case_sensitive_information(&mut short, None),
        Err(DriverError::BufferTooSmall)
    );
    assert_eq!(short, [0xA5; 3]);
}

#[test]
fn id_information_reuses_the_internal_reference_and_volume_serial() {
    let metadata = test_metadata(super::FileMetadataKind::File);
    let file_id = crate::metadata::WindowsFileId::from_u64(0x0000_0009_0000_0010);
    assert!(metadata.is_some() && file_id.is_ok());
    let (Some(mut metadata), Ok(file_id)) = (metadata, file_id) else {
        return;
    };
    metadata.file_id = file_id;
    let serial =
        crate::state::VolumeSerialNumber::from_uuid(ext4_core::FilesystemUuid::from_bytes([
            0x78, 0x56, 0x34, 0x12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ]));

    let mut internal = [0xA5_u8; 8];
    assert!(super::pack_internal_information(&mut internal, metadata).is_ok());
    let mut output = [0xA5_u8; 32];
    assert_eq!(
        super::pack_id_information(&mut output, serial, metadata),
        crate::irp::IrpCompletion::from_usize(24)
    );
    assert_eq!(
        output.get(..8),
        Some(0x1234_5678_u64.to_le_bytes().as_slice())
    );
    assert_eq!(output.get(8..16), Some(internal.as_slice()));
    assert_eq!(output.get(16..24), Some([0_u8; 8].as_slice()));
    assert_eq!(output.get(24..), Some([0xA5_u8; 8].as_slice()));

    let mut short = [0xA5_u8; 23];
    assert_eq!(
        super::pack_id_information(&mut short, serial, metadata),
        Err(DriverError::BufferTooSmall)
    );
    assert_eq!(short, [0xA5; 23]);
}

#[test]
fn stat_basic_uses_the_shared_file_stream_and_volume_metadata() {
    let result = (|| -> crate::kernel::status::DriverResult<()> {
        use ext4_core::{ClusterSize, Ext4LinkCount, FileAllocationSize, FileSize, FilesystemUuid};

        let mut metadata = test_metadata(super::FileMetadataKind::Symlink)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let id = 0xabcd_4321_0000_0077;
        metadata.file_id = crate::metadata::WindowsFileId::from_u64(id)?;
        metadata.links_count = Ext4LinkCount::new(3)?;
        let serial = crate::state::VolumeSerialNumber::from_uuid(FilesystemUuid::from_bytes([
            0x78, 0x56, 0x34, 0x12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ]));
        let deletion = crate::state::LinkDeletionInformation {
            selected_pending: false,
            pending_links: 1,
        };
        let sizes = crate::kernel::stream::StreamSizes::try_from_ext4(
            FileSize::from_bytes(4100),
            FileAllocationSize::from_bytes(4096),
            ClusterSize::new(4096)?,
        )?;
        let device = wdk_sys::FILE_FS_DEVICE_INFORMATION {
            DeviceType: wdk_sys::FILE_DEVICE_DISK,
            Characteristics: wdk_sys::FILE_REMOVABLE_MEDIA,
        };
        let mut stat = [0xcc; 72];
        let mut lx = [0xcc; 96];
        let access = 0x0012_0089;
        super::pack_stat(&mut stat, metadata, deletion, sizes, access, None)?;
        super::pack_stat(
            &mut lx,
            metadata,
            deletion,
            sizes,
            access,
            Some(super::LinuxStat::from_metadata(metadata, false)),
        )?;
        assert_eq!(lx.get(..72), Some(stat.as_slice()));
        assert_eq!(stat.get(68..), Some(access.to_le_bytes().as_slice()));
        assert_eq!(lx.get(72..76), Some(7_u32.to_le_bytes().as_slice()));
        assert_eq!(lx.get(88..), Some([0_u8; 8].as_slice()));
        let mut output = [0xa5; 112];
        assert_eq!(
            super::pack_stat_basic_information(
                &mut output,
                serial,
                metadata,
                deletion,
                sizes,
                device
            ),
            crate::irp::IrpCompletion::from_usize(104)
        );
        assert_eq!(le_u64(&output, 0), Some(id));
        for offset in [8, 16, 24, 32] {
            assert_eq!(le_i64(&output, offset), Some(116_444_736_010_000_000));
        }
        assert_eq!(le_i64(&output, 40), Some(4096));
        assert_eq!(le_i64(&output, 48), Some(4100));
        assert_eq!(
            le_u32(&output, 56),
            Some(wdk_sys::FILE_ATTRIBUTE_REPARSE_POINT)
        );
        assert_eq!(le_u32(&output, 60), Some(wdk_sys::IO_REPARSE_TAG_SYMLINK));
        assert_eq!(le_u32(&output, 64), Some(2));
        assert_eq!(le_u32(&output, 68), Some(wdk_sys::FILE_DEVICE_DISK));
        assert_eq!(le_u32(&output, 72), Some(wdk_sys::FILE_REMOVABLE_MEDIA));
        assert_eq!(le_u32(&output, 76), Some(0));
        assert_eq!(le_u64(&output, 80), Some(0x1234_5678));
        assert_eq!(le_u64(&output, 88), Some(id));
        assert_eq!(le_u64(&output, 96), Some(0));
        assert_eq!(output.get(104..), Some([0xa5; 8].as_slice()));

        let mut short = [0xa5; 103];
        assert_eq!(
            super::pack_stat_basic_information(
                &mut short, serial, metadata, deletion, sizes, device
            ),
            Err(DriverError::BufferTooSmall),
        );
        assert_eq!(short, [0xa5; 103]);
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn alternate_name_reports_exact_odd_prefix() {
    use crate::irp::IrpCompletion;

    let result = (|| -> super::DriverResult<()> {
        let alias = crate::short_name::ShortName::from_utf16(&[65, 66, 67, 68])?;
        let mut storage = [0xcccc; 12];
        let units = super::directory::short_name_units(alias, &mut storage)?;
        let mut short = [0xcc; 7];
        assert_eq!(
            super::pack_alternate_name(&mut short, units),
            Err(DriverError::InfoLengthMismatch)
        );
        assert_eq!(short, [0xcc; 7]);
        let mut odd = [0xcc; 9];
        assert_eq!(
            super::pack_alternate_name(&mut odd, units),
            IrpCompletion::buffer_overflow(9)
        );
        assert_eq!(odd, [5, 0, 0, 0, 65, 0, 66, 0, 67]);
        for capacity in [12, 13] {
            let mut output = [0xcc; 13];
            let buffer = output
                .get_mut(..capacity)
                .ok_or(DriverError::InvalidParameter)?;
            assert_eq!(
                super::pack_alternate_name(buffer, units),
                IrpCompletion::from_usize(12)
            );
            assert_eq!(output, [8, 0, 0, 0, 65, 0, 66, 0, 67, 0, 68, 0, 0xcc]);
        }
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn compression_has_no_format_and_no_partial_output() {
    let mut buffer = [0xcc; 16];
    assert_eq!(
        super::pack_compression(&mut buffer[..15], 427),
        Err(DriverError::BufferTooSmall)
    );
    assert_eq!(buffer, [0xcc; 16]);
    assert_eq!(
        super::pack_compression(&mut buffer, 427),
        crate::irp::IrpCompletion::from_usize(16)
    );
    assert_eq!(buffer, [0xab, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
}
