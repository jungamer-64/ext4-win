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

#[test]
fn replay_reuses_private_input_but_reapplies_the_file_write() {
    let result = (|| -> super::DriverResult<()> {
        let total =
            core::num::NonZeroUsize::new(4096).ok_or(super::DriverError::InvalidParameter)?;
        let mut snapshot = super::WriteSnapshot::new();
        let mut copies = 0_usize;
        let mut attempts = 0_usize;
        let mut address = None;
        for attempt in 0..32 {
            let staged = snapshot.stage(
                total,
                |offset, destination| {
                    copies = copies.saturating_add(1);
                    assert_eq!(offset, 0);
                    destination.fill(0xab);
                    Ok(())
                },
                |offset, input| {
                    attempts = attempts.saturating_add(1);
                    assert_eq!(offset, 0);
                    assert_eq!(input.as_ptr(), *address.get_or_insert(input.as_ptr()));
                    assert_eq!(input.len(), total.get());
                    assert!(input.iter().all(|byte| *byte == 0xab));
                    if attempt == 31 {
                        Ok(())
                    } else {
                        Err(super::DriverError::Core(
                            ext4_core::Error::OperationSuspended,
                        ))
                    }
                },
            );
            if attempt == 31 {
                assert_eq!(staged?, total.get());
            } else {
                assert_eq!(
                    staged,
                    Err(super::DriverError::Core(
                        ext4_core::Error::OperationSuspended
                    ))
                );
            }
        }
        assert_eq!((copies, attempts), (1, 32));
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn clipped_and_failed_write_copies_cannot_replay_a_different_interval() {
    let result = (|| -> super::DriverResult<()> {
        let mut snapshot = super::WriteSnapshot::new();
        let full = super::MAX_DATA_TRANSFER_WINDOW_BYTES;
        let total = core::num::NonZeroUsize::new(full.saturating_add(7))
            .ok_or(super::DriverError::InvalidParameter)?;
        let clipped =
            core::num::NonZeroUsize::new(7).ok_or(super::DriverError::InvalidParameter)?;
        let bytes = snapshot.stage(
            total,
            |offset, destination| {
                destination.fill(if offset == 0 { 1 } else { 2 });
                Ok(())
            },
            |offset, input| {
                if offset == 0 {
                    assert_eq!(input.len(), full);
                    assert!(input.iter().all(|byte| *byte == 1));
                } else {
                    assert_eq!(offset, full);
                    assert_eq!(input, [2; 7]);
                }
                Ok(())
            },
        )?;
        assert_eq!(bytes, total.get());
        let failed = snapshot.stage(
            clipped,
            |_, destination| {
                destination.fill(3);
                Err(super::DriverError::InvalidBufferSize)
            },
            |_, _| Err(super::DriverError::InternalInvariantViolation),
        );
        assert_eq!(failed, Err(super::DriverError::InvalidBufferSize));
        let copied = snapshot.stage(
            clipped,
            |_, destination| {
                destination.fill(4);
                Ok(())
            },
            |offset, input| {
                assert_eq!(offset, 0);
                assert_eq!(input, [4; 7]);
                Ok(())
            },
        )?;
        assert_eq!(copied, 7);
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}
