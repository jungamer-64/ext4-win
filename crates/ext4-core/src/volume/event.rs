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
    /// Begin mounting a selected device.
    Admitted,
    /// Resume the active mount phase with its lower completion.
    StorageCompleted(StorageCompletion),
    /// Stop after draining lower ownership.
    CancelRequested,
    /// The entire requested delay has elapsed.
    TimerElapsed,
}

impl StorageEvent {
    /// Integrate the returned buffer before lending any transcript bytes to a pass.
    /// # Errors
    /// Returns cancellation or the transcript's transfer identity, length or device error.
    pub(super) fn accept(
        self,
        storage: &mut crate::disk::storage::StorageTranscript,
    ) -> crate::Result<()> {
        match self {
            Self::Admitted => Ok(()),
            Self::StorageCompleted(completion) => storage.complete(completion),
            Self::CancelRequested => Err(crate::Error::OperationCancelled),
        }
    }
}
