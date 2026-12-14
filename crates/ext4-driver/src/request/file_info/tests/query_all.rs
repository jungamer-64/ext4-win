#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

use super::*;
use crate::request::file_info::test_support::*;

/// Builds a sparse-size snapshot with a distinct inode projection and native stream authority.
fn snapshot() -> Option<super::AllFileInformation> {
    let metadata = test_metadata(super::FileMetadataKind::File)?;
    Some(super::AllFileInformation {
        metadata,
        deletion: crate::state::LinkDeletionInformation {
            selected_pending: false,
            pending_links: 0,
        },
        stream_sizes: crate::kernel::stream::StreamSizes::try_from_ext4(
            FileSize::from_bytes(8_193),
            FileAllocationSize::from_bytes(4_096),
            ext4_core::ClusterSize::new(4_096).ok()?,
        )
        .ok()?,
        position: 0x0102_0304_0506_0708,
        ea_size: 37,
    })
}

#[test]
fn all_information_packs_windows_layout_and_stream_authority() {
    let snapshot = snapshot();
    assert!(snapshot.is_some());
    let Some(snapshot) = snapshot else {
        return;
    };
    let name = [0x005C, 0x0064, 0x005C, 0x0066];
    let mut output = [0xA5; 112];
    assert_eq!(
        super::pack_all_information(&mut output, &snapshot, &name)
            .and_then(|packed| packed.completion()),
        IrpCompletion::from_usize(108)
    );
    assert_eq!(le_i64(&output, 40), Some(4_096));
    assert_eq!(le_i64(&output, 48), Some(8_193));
    assert_eq!(le_u32(&output, 56), Some(1));
    assert_eq!(output.get(60..64), Some([0, 0, 0, 0].as_slice()));
    assert_eq!(le_i64(&output, 64), Some(1));
    assert_eq!(le_u32(&output, 72), Some(37));
    assert_eq!(output.get(76..80), Some([0xA5; 4].as_slice()));
    assert_eq!(le_i64(&output, 80), Some(0x0102_0304_0506_0708));
    assert_eq!(output.get(88..96), Some([0xA5; 8].as_slice()));
    assert_eq!(le_u32(&output, 96), Some(8));
    assert_eq!(
        output.get(100..108),
        Some([0x5C, 0, b'd', 0, 0x5C, 0, b'f', 0].as_slice())
    );
    assert_eq!(output.get(108..), Some([0xA5; 4].as_slice()));
}

#[test]
fn all_information_preserves_partial_progress_and_minimum_size() {
    let snapshot = snapshot();
    assert!(snapshot.is_some());
    let Some(snapshot) = snapshot else {
        return;
    };
    let name = [0x005C, 0x0064, 0x005C, 0x0066];
    let mut partial = [0xA5; 105];
    assert_eq!(
        super::pack_all_information(&mut partial, &snapshot, &name)
            .and_then(|packed| packed.completion()),
        IrpCompletion::buffer_overflow(104)
    );
    assert_eq!(le_u32(&partial, 96), Some(8));
    assert_eq!(
        partial.get(100..),
        Some([0x5C, 0, b'd', 0, 0xA5].as_slice())
    );
    assert_eq!(le_u32(&partial, 72), Some(37));
    let mut short = [0xA5; 103];
    assert_eq!(
        super::pack_all_information(&mut short, &snapshot, &name),
        Err(DriverError::InfoLengthMismatch)
    );
    assert!(short.iter().all(|byte| *byte == 0xA5));
}

#[test]
fn all_information_stages_only_the_returnable_name_prefix() {
    let snapshot = snapshot();
    assert!(snapshot.is_some());
    let Some(snapshot) = snapshot else {
        return;
    };
    for (name, capacity, staged_length, expected_completion) in [
        ([].as_slice(), 4096, 104, IrpCompletion::from_usize(100)),
        (
            [0x005C].as_slice(),
            4096,
            104,
            IrpCompletion::from_usize(102),
        ),
        (
            [0x005C, 0x0064, 0x005C, 0x0066].as_slice(),
            4096,
            108,
            IrpCompletion::from_usize(108),
        ),
        (
            [0x005C, 0x0064, 0x005C, 0x0066].as_slice(),
            105,
            105,
            IrpCompletion::buffer_overflow(104),
        ),
    ] {
        let staged = super::stage_all_information(capacity, &snapshot, name);
        assert!(staged.is_ok());
        let Ok((bytes, packed)) = staged else {
            return;
        };
        assert_eq!(bytes.len(), staged_length);
        assert_eq!(packed.completion(), expected_completion);
        let wire_name = bytes.as_slice().get(100..packed.information());
        assert!(wire_name.is_some());
        let Some(wire_name) = wire_name else {
            return;
        };
        let expected_name: alloc::vec::Vec<u8> = name
            .iter()
            .flat_map(|unit| unit.to_le_bytes())
            .take(wire_name.len())
            .collect();
        assert_eq!(wire_name, expected_name.as_slice());
    }
}
