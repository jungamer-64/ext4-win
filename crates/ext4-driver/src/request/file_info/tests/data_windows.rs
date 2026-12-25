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

/// Bytes of a request that ends inside its third window.
const THREE_WINDOWS: usize = super::MAX_DATA_TRANSFER_WINDOW_BYTES * 2 + 17;

/// A pass suspended in one window must not transfer the windows before it again.
#[test]
fn direct_read_resumes_after_its_copied_prefix() {
    let suspended = super::DriverError::Core(ext4_core::Error::OperationSuspended);
    let full = super::MAX_DATA_TRANSFER_WINDOW_BYTES;
    let Some(total) = core::num::NonZeroUsize::new(THREE_WINDOWS) else {
        return;
    };
    let mut scratch = super::DirectReadScratch::new();
    assert!(scratch.bytes.is_empty());

    let mut address = None;
    let mut pass = |scratch: &mut super::DirectReadScratch, stop: usize| {
        let mut visited = alloc::vec::Vec::new();
        let result = scratch.resume(total, |window, storage| {
            assert_eq!(storage.len(), window.length());
            assert_eq!(storage.as_ptr(), *address.get_or_insert(storage.as_ptr()));
            visited.push(window.offset());
            if window.offset() == stop {
                Err(suspended)
            } else {
                Ok(window.length())
            }
        });
        (visited, result)
    };
    assert_eq!(pass(&mut scratch, 0), (alloc::vec![0], Err(suspended)));
    assert_eq!(
        pass(&mut scratch, full * 2),
        (alloc::vec![0, full, full * 2], Err(suspended))
    );
    assert_eq!(
        pass(&mut scratch, full * 2),
        (alloc::vec![full * 2], Err(suspended))
    );
    // A new core operation has not observed the inode behind the copied prefix.
    scratch.restart();
    assert_eq!(
        pass(&mut scratch, usize::MAX),
        (alloc::vec![0, full, full * 2], Ok(THREE_WINDOWS))
    );
    scratch.release();
    assert!(scratch.bytes.is_empty());
}

/// Later windows are prepared behind the suspended one, within one transfer group.
#[test]
fn direct_read_looks_ahead_only_past_its_suspended_window() {
    let suspended = super::DriverError::Core(ext4_core::Error::OperationSuspended);
    let full = super::MAX_DATA_TRANSFER_WINDOW_BYTES;
    let Some(total) = core::num::NonZeroUsize::new(full * 12 + 1) else {
        return;
    };
    let mut scratch = super::DirectReadScratch::new();
    let stopped = scratch.resume(total, |window, _| {
        if window.offset() == full * 2 {
            Err(suspended)
        } else {
            Ok(window.length())
        }
    });
    assert_eq!(stopped, Err(suspended));

    let mut visited = alloc::vec::Vec::new();
    let mut look_ahead = |scratch: &mut super::DirectReadScratch, limit: usize| {
        visited.clear();
        let result = scratch.look_ahead(total, |window, storage| {
            assert_eq!(storage.len(), window.length());
            visited.push(window.offset() / full);
            visited.len() < limit
        });
        assert_eq!(result, Ok(()));
        visited.clone()
    };
    assert_eq!(
        look_ahead(&mut scratch, usize::MAX),
        (3..3 + ext4_core::MAX_GROUP_TRANSFERS - 1).collect::<alloc::vec::Vec<_>>()
    );
    assert_eq!(look_ahead(&mut scratch, 2), [3, 4]);
    assert_eq!(scratch.delivered, full * 2);

    // The request ends before the group is full.
    scratch.delivered = full * 10;
    assert_eq!(look_ahead(&mut scratch, usize::MAX), [11, 12]);
    scratch.delivered = full * 12;
    assert!(look_ahead(&mut scratch, usize::MAX).is_empty());
}

/// A short window ends the read at its exact byte without becoming resumable progress.
#[test]
fn direct_read_stops_at_a_short_window() {
    let full = super::MAX_DATA_TRANSFER_WINDOW_BYTES;
    let Some(total) = core::num::NonZeroUsize::new(THREE_WINDOWS) else {
        return;
    };
    let mut scratch = super::DirectReadScratch::new();
    let ended = scratch.resume(total, |window, _| {
        Ok(if window.offset() == full {
            5
        } else {
            window.length()
        })
    });
    assert_eq!(ended, Ok(full + 5));
    assert_eq!(scratch.delivered, full);

    let oversized = super::DirectReadScratch::new()
        .resume(total, |window, _| Ok(window.length().saturating_add(1)));
    assert_eq!(
        oversized,
        Err(super::DriverError::InternalInvariantViolation)
    );

    let Some(short) = core::num::NonZeroUsize::new(17) else {
        return;
    };
    assert_eq!(
        scratch.resume(short, |window, _| Ok(window.length())),
        Err(super::DriverError::InternalInvariantViolation)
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
