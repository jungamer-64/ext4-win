#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

use super::*;
use crate::request::file_info::test_support::*;
use alloc::vec;

fn windows_hard_links(entries: &[(u64, &[u16])]) -> Option<super::WindowsHardLinks> {
    let mut projected = crate::memory::DriverVec::try_with_capacity(entries.len()).ok()?;
    for (parent_file_id, units) in entries {
        let entry = super::WindowsHardLinkEntry {
            parent_file_id: *parent_file_id,
            name: WindowsName::from_utf16(units).ok()?,
        };
        projected.try_push_owned(entry).ok()?;
    }
    Some(super::WindowsHardLinks { entries: projected })
}

#[test]
fn standard_link_information_rejects_short_output() {
    let metadata = test_metadata(super::FileMetadataKind::File);
    assert!(metadata.is_some());
    let Some(metadata) = metadata else {
        return;
    };
    let mut output =
        vec![0xA5_u8; core::mem::size_of::<wdk_sys::FILE_STANDARD_LINK_INFORMATION>() - 1];
    assert_eq!(
        super::pack_standard_link_information(
            &mut output,
            metadata,
            crate::state::LinkDeletionInformation {
                selected_pending: false,
                pending_links: 0
            }
        ),
        Err(DriverError::BufferTooSmall)
    );
    assert!(output.iter().all(|byte| *byte == 0xA5));
}

#[test]
fn unlinked_handle_reports_no_remaining_names() {
    let links = super::WindowsHardLinks {
        entries: DriverVec::new(),
    };
    let result = super::stage_hard_link_information(8, &links);
    assert!(result.is_ok());
    if let Ok((bytes, packing)) = result {
        assert_eq!(bytes.as_slice(), &[8, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(packing.information(), 8);
        assert!(packing.all_entries_returned);
    }
}

#[test]
fn hard_link_information_packs_complete_aligned_entries() {
    let links = windows_hard_links(&[
        (7, &[u16::from(b'a')]),
        (11, &[u16::from(b'b'), 0x00E9, 0x3001]),
    ]);
    assert!(links.is_some());
    let Some(links) = links else {
        return;
    };
    let staged = super::stage_hard_link_information(4096, &links);
    assert!(staged.is_ok());
    let Ok((output, packed)) = staged else {
        return;
    };
    let output = output.as_slice();
    assert_eq!(output.len(), 58);
    assert_eq!(
        packed,
        super::HardLinkInformationPacking {
            information: 58,
            all_entries_returned: true,
        }
    );
    assert_eq!(
        le_u32(output, super::HARD_LINKS_BYTES_NEEDED_OFFSET),
        Some(58)
    );
    assert_eq!(
        le_u32(output, super::HARD_LINKS_ENTRIES_RETURNED_OFFSET),
        Some(2)
    );

    let first = super::HARD_LINKS_HEADER_SIZE;
    assert_eq!(
        le_u32(output, first + super::HARD_LINK_ENTRY_NEXT_OFFSET),
        Some(24)
    );
    assert_eq!(
        le_u64(output, first + super::HARD_LINK_ENTRY_PARENT_ID_OFFSET),
        Some(7)
    );
    assert_eq!(
        le_u32(output, first + super::HARD_LINK_ENTRY_NAME_LENGTH_OFFSET),
        Some(1)
    );
    assert_eq!(
        output.get(
            first + super::HARD_LINK_ENTRY_NAME_OFFSET
                ..first + super::HARD_LINK_ENTRY_NAME_OFFSET + 2
        ),
        Some([b'a', 0].as_slice())
    );
    let first_name_end = first + super::HARD_LINK_ENTRY_NAME_OFFSET + 2;
    let second = first + 24;
    assert_eq!(output.get(first_name_end..second), Some([0, 0].as_slice()));
    assert_eq!(
        le_u32(output, second + super::HARD_LINK_ENTRY_NEXT_OFFSET),
        Some(0)
    );
    assert_eq!(
        le_u64(output, second + super::HARD_LINK_ENTRY_PARENT_ID_OFFSET),
        Some(11)
    );
    assert_eq!(
        le_u32(output, second + super::HARD_LINK_ENTRY_NAME_LENGTH_OFFSET),
        Some(3)
    );
    assert_eq!(
        output.get(
            second + super::HARD_LINK_ENTRY_NAME_OFFSET
                ..second + super::HARD_LINK_ENTRY_NAME_OFFSET + 6
        ),
        Some([b'b', 0, 0xE9, 0, 0x01, 0x30].as_slice())
    );
    assert_eq!(packed.completion(), IrpCompletion::from_usize(58));
}

#[test]
fn hard_link_information_preserves_order_for_repeated_and_distinct_parents() {
    let links = windows_hard_links(&[
        (7, &[u16::from(b'a')]),
        (7, &[u16::from(b'b'), u16::from(b'c')]),
        (11, &[u16::from(b'd')]),
    ]);
    assert!(links.is_some());
    let Some(links) = links else {
        return;
    };
    let staged = super::stage_hard_link_information(78, &links);
    assert!(staged.is_ok());
    let Ok((output, packed)) = staged else {
        return;
    };
    let output = output.as_slice();
    assert_eq!(output.len(), 78);
    assert_eq!(packed.completion(), IrpCompletion::from_usize(78));
    assert_eq!(
        le_u32(output, super::HARD_LINKS_BYTES_NEEDED_OFFSET),
        Some(78)
    );
    assert_eq!(
        le_u32(output, super::HARD_LINKS_ENTRIES_RETURNED_OFFSET),
        Some(3)
    );
    for (start, parent, next, name) in [
        (8, 7, 24, [b'a', 0].as_slice()),
        (32, 7, 24, [b'b', 0, b'c', 0].as_slice()),
        (56, 11, 0, [b'd', 0].as_slice()),
    ] {
        assert_eq!(
            le_u64(output, start + super::HARD_LINK_ENTRY_PARENT_ID_OFFSET),
            Some(parent)
        );
        assert_eq!(
            le_u32(output, start + super::HARD_LINK_ENTRY_NEXT_OFFSET),
            Some(next)
        );
        let name_start = start + super::HARD_LINK_ENTRY_NAME_OFFSET;
        assert_eq!(output.get(name_start..name_start + name.len()), Some(name));
    }
}

#[test]
fn hard_link_information_returns_only_complete_entries_on_overflow() {
    let links = windows_hard_links(&[(7, &[u16::from(b'a')]), (11, &[u16::from(b'b'), 0x00E9])]);
    assert!(links.is_some());
    let Some(links) = links else {
        return;
    };

    let staged = super::stage_hard_link_information(31, &links);
    assert!(staged.is_ok());
    let Ok((one_entry, packed)) = staged else {
        return;
    };
    assert_eq!(one_entry.len(), 31);
    assert_eq!(
        packed,
        super::HardLinkInformationPacking {
            information: 30,
            all_entries_returned: false,
        }
    );
    assert_eq!(
        le_u32(one_entry.as_slice(), super::HARD_LINKS_BYTES_NEEDED_OFFSET),
        Some(56)
    );
    assert_eq!(
        le_u32(
            one_entry.as_slice(),
            super::HARD_LINKS_ENTRIES_RETURNED_OFFSET
        ),
        Some(1)
    );
    assert_eq!(
        le_u32(
            one_entry.as_slice(),
            super::HARD_LINKS_HEADER_SIZE + super::HARD_LINK_ENTRY_NEXT_OFFSET
        ),
        Some(0)
    );
    assert_eq!(packed.completion(), IrpCompletion::buffer_overflow(30));

    let staged = super::stage_hard_link_information(super::HARD_LINKS_HEADER_SIZE, &links);
    assert!(staged.is_ok());
    let Ok((header_only, packed)) = staged else {
        return;
    };
    assert_eq!(
        packed,
        super::HardLinkInformationPacking {
            information: super::HARD_LINKS_HEADER_SIZE,
            all_entries_returned: false,
        }
    );
    assert_eq!(
        le_u32(
            header_only.as_slice(),
            super::HARD_LINKS_BYTES_NEEDED_OFFSET
        ),
        Some(56)
    );
    assert_eq!(
        le_u32(
            header_only.as_slice(),
            super::HARD_LINKS_ENTRIES_RETURNED_OFFSET
        ),
        Some(0)
    );

    assert_eq!(
        super::stage_hard_link_information(super::HARD_LINKS_HEADER_SIZE - 1, &links),
        Err(DriverError::InfoLengthMismatch)
    );
}

#[test]
fn reparse_metadata_controls_attribute_tag_and_file_attributes() {
    assert_eq!(super::reparse_tag(super::FileMetadataReparsePoint::None), 0);
    assert_eq!(
        super::reparse_tag(super::FileMetadataReparsePoint::SymbolicLink),
        wdk_sys::IO_REPARSE_TAG_SYMLINK
    );

    let metadata = test_metadata(super::FileMetadataKind::Symlink);
    assert!(metadata.is_some());
    let Some(metadata) = metadata else {
        return;
    };
    assert_ne!(
        metadata.file_attributes & wdk_sys::FILE_ATTRIBUTE_REPARSE_POINT,
        0
    );
}
