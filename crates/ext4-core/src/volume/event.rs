//! Input alphabets of the resumable filesystem operations.

use crate::StorageCompletion;

/// A single step of an operation waiting only for storage.
#[derive(Debug)]
pub enum StorageEvent {
    /// Start or continue an admitted operation.
    Admitted,
    /// The device released the buffer and reported its result.
    StorageCompleted(StorageCompletion),
    /// Stop before interpreting further input.
    CancelRequested,
}

/// Mount also waits for the monotonic delay in the MMP ownership protocol.
#[derive(Debug)]
pub enum MountEvent {
    /// Resume the device protocol.
    Storage(StorageEvent),
    /// The entire requested delay has elapsed.
    TimerElapsed,
}
