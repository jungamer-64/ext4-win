//! Concrete top-level request operations advanced only by scheduler events.

use alloc::boxed::Box;
use ext4_core::{
    CheckpointPublication, CleanCloseOperation, CleanCloseTransition, CleanJournalDurability,
    CleanJournalRecordPhase, CommitDurability, CommitReadyMutation, CommitRecordPhase,
    CompletedStorageTransfer, DurableMutation, EpochReadOperation, Error,
    ExternalJournalProbeOperation, ExternalJournalProbeOutcome, ExternalJournalProbeTransition,
    ExternalJournalRequirement, FscryptKeySet, HomeBlockDurability, JournalPayloadDurability,
    MountOperation, MountProbeOperation, MountProbeTransition, MountTransition,
    MutationResolveOperation, MutationResolveTransition, OperationEvent, OrderedDataDurability,
    PendingStorageTransfer, ReadTransition, ReservedMutation, ResolvedMutation, StorageRequest,
    StorageRequestIdentity, StorageRequestSequence, StorageRequestSequenceStep,
};
use wdk_sys::STATUS_SUCCESS;

use crate::irp::reactor::{
    CLOSE_HANDLE_BARRIER, CompletionEvent, CompletionOperation, ControlDeviceOperation,
    IntentRequest, MMP_RELEASE_BARRIER, MountedVolumeOperation, OperationTransition,
    PreparedPublication, PublicationAuthority, PublicationOutcome, ReactorTarget, WaitCondition,
};
use crate::irp::{
    AtomicOplockReservation, CreateCompletion, IrpCompletion, NamespaceOplockPlan,
    NamespaceParentOplock, NamespaceParentOplockEffect, OplockCheck, OplockContinuation, OwnedIrp,
    PassiveWorkCompletion, PendingIrpLease,
};
use crate::irp::{MountAdmission, PreparedOplockControl};
use crate::kernel::cng::CngOperation;
use crate::kernel::external_journal::{ExclusiveExternalJournal, ExternalJournalCandidates};
use crate::kernel::operational_trace::{OperationalOutcome, OperationalPath, OperationalTrace};
use crate::kernel::status::{DriverError, DriverResult, STATUS_FILE_LOCK_CONFLICT, STATUS_RETRY};
use crate::kernel::storage::{
    ExternalJournalStorage, LowerStorageDevice, MountedStorage, MountedStorageRoute,
    StorageFailureClass,
};
use crate::memory;
use crate::state::{
    EpochLease, EpochPublicationSlot, EpochPublicationSlots, MountedVolumeAccess,
    MountedVolumeDevice, MutationActivityLease, PendingCheckpoint, RawVolumeOperationKind,
    RawVolumeTarget, StreamProjectionOutcome, VolumeLockTransition,
};

/// Faults the mounted mutation authority only for real Cc/MM failures, not ordinary conflicts or
/// the internal stale-plan restart signal.
fn record_cache_coherency_failure(error: DriverError, access: &mut MountedVolumeAccess<'_>) {
    if let DriverError::CacheManagerFailure(status) = error
        && status != wdk_sys::STATUS_USER_MAPPED_FILE
        && status != wdk_sys::STATUS_PURGE_FAILED
        && status != STATUS_FILE_LOCK_CONFLICT
        && status != STATUS_RETRY
    {
        access.record_cache_writeback_failure(status);
    }
}

/// Implements the shell adapter that alone projects a mounted-volume access capability.
macro_rules! impl_mounted_operation_adapter {
    ($operation:ty) => {
        impl CompletionOperation for $operation {
            #[cfg(not(test))]
            fn storage_submission_source(&self) -> crate::state::StorageSubmissionSource {
                MountedVolumeOperation::storage_submission_source(self)
            }
            fn advance(
                self: Box<Self>,
                event: CompletionEvent,
                target: &mut ReactorTarget,
            ) -> OperationTransition {
                target.with_mounted_access(|access| self.advance_mounted(event, access))
            }

            fn record_storage_failure(
                &mut self,
                failure: StorageFailureClass,
                target: &mut ReactorTarget,
            ) {
                target.with_mounted_access(|access| {
                    self.record_mounted_storage_failure(failure, access);
                });
            }
        }
    };
}

mod notification;
mod snapshot;
pub(crate) use snapshot::{snapshot, snapshot_should_wait, wait_for_snapshot};

mod directory;
pub(crate) use directory::query_directory;
mod verify;
pub(crate) use verify::{verify_before_admission, verify_volume};
mod mdl;
pub(crate) use mdl::mdl;
mod cleanup;
mod close;
mod keys;
mod mmp;
mod trim;
pub(crate) use trim::trim;

mod volume_close;
pub(crate) use volume_close::{VolumeCloseRequest, volume_close};
mod pnp;
pub(crate) use pnp::query_remove;

/// Establishes terminal resource ownership before any FILE_OBJECT can be admitted.
/// # Errors
/// Returns allocation failure while device initialization can still roll back.
pub(crate) fn prepare_finalization() -> DriverResult<crate::irp::FinalizationPool> {
    Ok(crate::irp::FinalizationPool::new(
        cleanup::CleanupOperation::prepare()?,
        close::prepare()?,
    ))
}

/// Admission failure that preserves the unique top-level completion authority.
#[derive(Debug)]
pub(crate) struct AdmitOperationError {
    /// Normal driver error completed to the requestor.
    error: DriverError,
    /// IRP that never entered an active scheduler slot.
    owned: OwnedIrp,
}

impl AdmitOperationError {
    /// Builds an ownership-preserving admission failure.
    pub(crate) const fn new(error: DriverError, owned: OwnedIrp) -> Self {
        Self { error, owned }
    }

    /// Separates the error from terminal IRP ownership.
    pub(crate) fn into_parts(self) -> (DriverError, OwnedIrp) {
        (self.error, self.owned)
    }
}

mod mount;
pub(crate) use mount::mount;
mod read;
pub(crate) use read::{ReadRequestKind, read};
mod raw_volume;
pub(crate) use raw_volume::raw_volume;
mod immediate;
pub(crate) use immediate::{ImmediateRequestKind, immediate};
pub(crate) use notification::notification;
mod byte_range_lock;
pub(crate) use byte_range_lock::byte_range_lock;
mod oplock_control;
pub(crate) use oplock_control::oplock_control;
mod volume_control;
pub(crate) use volume_control::{VolumeControlRequestKind, volume_control};
mod flush;
pub(crate) use flush::flush;
mod mutation;
pub(crate) use mutation::{MutationRequestKind, mutation};

#[cfg(test)]
mod tests {
    use crate::irp::OwnedIrp;
    use crate::kernel::status::DriverError;

    use super::AdmitOperationError;

    fn split_admission_error(error: AdmitOperationError) -> (DriverError, OwnedIrp) {
        error.into_parts()
    }

    /// Keeps the ownership-preserving admission error consumer in the unit-test production graph.
    ///
    /// # Panics
    ///
    /// This test has no runtime failure path. Compilation fails if admission errors stop returning
    /// the sole top-level IRP completion authority.
    #[test]
    fn admission_error_boundary_remains_linked() {
        let _split: fn(AdmitOperationError) -> (DriverError, OwnedIrp) = split_admission_error;
    }
}
