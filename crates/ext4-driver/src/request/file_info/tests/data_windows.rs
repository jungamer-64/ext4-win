#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

#[test]
fn data_transfer_windows_partition_the_exact_request() {
    let total_value = super::MAX_DATA_TRANSFER_WINDOW_BYTES
        .saturating_mul(2)
        .saturating_add(17);
    let Some(total) = core::num::NonZeroUsize::new(total_value) else {
        return;
    };
    let mut windows = super::DataTransferWindows::new(total);
    assert_eq!(
        windows.snapshot_capacity(),
        super::MAX_DATA_TRANSFER_WINDOW_BYTES
    );

    for (expected_offset, expected_length) in [
        (0, super::MAX_DATA_TRANSFER_WINDOW_BYTES),
        (
            super::MAX_DATA_TRANSFER_WINDOW_BYTES,
            super::MAX_DATA_TRANSFER_WINDOW_BYTES,
        ),
        (super::MAX_DATA_TRANSFER_WINDOW_BYTES.saturating_mul(2), 17),
    ] {
        let window = windows.next_window();
        assert!(window.is_ok());
        if let Ok(Some(window)) = window {
            assert_eq!(window.offset(), expected_offset);
            assert_eq!(window.length(), expected_length);
        } else {
            return;
        }
    }
    assert_eq!(windows.next_window(), Ok(None));
    assert_eq!(windows.completed(), total_value);

    let Some(one_byte) = core::num::NonZeroUsize::new(1) else {
        return;
    };
    let mut minimum = super::DataTransferWindows::new(one_byte);
    assert_eq!(minimum.snapshot_capacity(), 1);
    assert_eq!(
        minimum.next_window(),
        Ok(Some(super::DataTransferWindow {
            offset: 0,
            length: one_byte,
        }))
    );
    assert_eq!(minimum.next_window(), Ok(None));
}

#[test]
fn direct_read_scratch_keeps_one_bounded_window_across_replay() {
    let Some(total) = core::num::NonZeroUsize::new(
        super::MAX_DATA_TRANSFER_WINDOW_BYTES
            .saturating_mul(2)
            .saturating_add(17),
    ) else {
        return;
    };
    let mut scratch = super::DirectReadScratch::new();
    assert!(scratch.bytes.is_empty());
    let windows = super::DataTransferWindows::new(total);
    let first = scratch.prepare_pass(&windows);
    assert!(first.is_ok());
    let Ok(first) = first else {
        return;
    };
    assert_eq!(first.len(), super::MAX_DATA_TRANSFER_WINDOW_BYTES);
    assert!(first.iter().all(|byte| *byte == 0));
    let address = first.as_ptr();
    first.fill(0xa5);

    // Simulate restarting an interrupted pass with the same sealed request length.
    let restarted = super::DataTransferWindows::new(total);
    let replay = scratch.prepare_pass(&restarted);
    assert!(replay.is_ok());
    let Ok(replay) = replay else {
        return;
    };
    assert_eq!(replay.as_ptr(), address);
    assert_eq!(replay.len(), super::MAX_DATA_TRANSFER_WINDOW_BYTES);
    assert!(replay.iter().all(|byte| *byte == 0xa5));

    let Some(short) = core::num::NonZeroUsize::new(17) else {
        return;
    };
    let short_pass = super::DataTransferWindows::new(short);
    assert!(matches!(
        scratch.prepare_pass(&short_pass),
        Err(super::DriverError::InternalInvariantViolation),
    ));

    scratch.release();
    assert!(scratch.bytes.is_empty());
    assert_eq!(
        scratch.prepare_pass(&short_pass).as_deref(),
        Ok([0_u8; 17].as_slice()),
    );
}
