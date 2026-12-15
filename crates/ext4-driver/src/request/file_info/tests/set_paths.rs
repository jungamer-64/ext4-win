#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

use super::*;

#[test]
fn rename_target_path_rejects_empty_and_root_only_names() {
    assert_eq!(
        super::NonEmptyWindowsPath::from_utf16_le_path(&[]),
        Err(DriverError::InvalidParameter)
    );
    assert_eq!(
        super::NonEmptyWindowsPath::from_utf16_le_path(&[super::UTF16_BACKSLASH_LE]),
        Err(DriverError::InvalidParameter)
    );
}
