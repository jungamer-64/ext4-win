//! Owned PASSIVE_LEVEL native work and reactor completion ownership.

#[cfg(not(test))]
use core::ptr::NonNull;

#[cfg(not(test))]
use alloc::boxed::Box;
#[cfg(not(test))]
use core::ffi::c_void;
#[cfg(not(test))]
use core::fmt;

use crate::kernel::status::{DriverError, DriverResult};
use crate::state::{
    CompletedVolumeLockStreamDrain, FileObjectCacheLease, PreparedStreamDeletion,
    PreparedStreamSizeChange, PreparedStreamWriteOpen, StreamCacheLease, StreamDeletionLease,
    StreamGrowthCopy, StreamSizeChangeLease, StreamWriteOpenLease, VolumeLockStreamDrainLease,
};

#[cfg(not(test))]
use crate::kernel::{fatal::KernelWideInconsistency, ffi};
#[cfg(not(test))]
use crate::memory;
#[cfg(not(test))]
use crate::state::KernelDevice;

#[cfg(not(test))]
use super::lower::CompletionRundownLease;
#[cfg(not(test))]
use super::reactor::{CompletionReactor, PassiveContinuation};
#[cfg(not(test))]
use super::scheduler::SlotId;

/// Cleanup always releases the private cache map. Failure to prepare lock
/// release still permits independent cache teardown on the retained file.
#[derive(Debug)]
pub(crate) enum HandleRelease {
    /// One stream lease spans byte locks, oplock cleanup and cache teardown.
    LocksAndCache(super::CleanupOplock),
    /// Lock preparation already failed and the actor retained the first error.
    CacheOnly(FileObjectCacheLease),
}

impl HandleRelease {
    /// # Errors
    /// Rejects another FILE_OBJECT. A lock failure takes precedence over cache failure.
    pub(crate) fn execute(self, active: &super::ActiveIrp<'_>) -> DriverResult<()> {
        match self {
            Self::LocksAndCache(cleanup) => cleanup.execute(active),
            Self::CacheOnly(cache) => cache.uninitialize(active.current_stack()?.file_object()?),
        }
    }
}

/// One captured native call whose resource lease owns every identity through worker completion.
#[derive(Debug)]
pub(crate) enum PassiveWork {
    /// A lock announcement can reenter the filesystem; its worker retains the original IRP.
    NotifyVolume {
        /// Original request returned to the actor after delivery.
        owned: super::OwnedIrp,
        /// Exact captured direct-volume identity.
        file: crate::state::KernelFileObject,
        /// Lifecycle observation.
        event: crate::kernel::volume_event::VolumeEvent,
    },
    /// Mount-owned exclusive open may reenter the filesystem through native volume recognition.
    OpenExternalJournal {
        /// Unique selected native device identity.
        selected: crate::kernel::external_journal::SelectedExternalJournal,
        /// Narrow native handle authority for this recovery mode.
        access: ext4_core::DeviceWriteAccess,
    },
    /// Releases the journal's share claim after filesystem and MMP writes have ended.
    CloseExternalJournal(crate::kernel::storage::ExternalJournalExclusion),
    /// Retained UUID update or reconciliation, owned through worker completion.
    Identity(alloc::boxed::Box<crate::identity::IdentityWork>),
    /// Retained mount-policy save or reconciliation.
    Policy(alloc::boxed::Box<crate::policy::PolicyWork>),
    /// UUID-scoped persistence retained independently of media access.
    QuotaControl(alloc::boxed::Box<crate::quota_control::Save>),
    /// Read sector geometry without blocking the actor or retaining its mounted-state borrow.
    SectorSize {
        /// Borrowed native admission; the suspended mounted operation and worker rundown
        /// retain its VCB until completion.
        storage: crate::kernel::stream::storage::VolumeStorageAccess,
        /// Referenced VPB real device released when this work finishes or fails before queueing.
        query: crate::kernel::storage::SectorSizeQuery,
        /// Mount-owned logical unit that the native result must agree with.
        logical: crate::state::TransferSectorSize,
    },
    /// Acquire Cache Manager pages for the suspended request.
    Mdl {
        /// Retains the exact stream through the native call.
        file_object: FileObjectCacheLease,
        /// Unique completion authority moves to the worker until native chain access ends.
        owned: super::OwnedIrp,
        /// Read access or preparation for a within-EOF write.
        transfer: super::MdlTransferRequest,
        /// Remaining native admission attempts, retained through media verification.
        native_admission: super::scheduler::NativeAdmissionBudget,
    },
    /// Read cached bytes into a system-addressable top-level IRP mapping.
    Read {
        /// Stream retained independently from the handle CCB.
        file_object: FileObjectCacheLease,
        /// Sole completion owner retains the captured output through worker execution.
        owned: super::OwnedIrp,
        /// Signed Windows byte offset validated before worker submission.
        offset: i64,
        /// Maximum transfer byte count.
        length: usize,
    },
    /// Accept one within-EOF write into Cache Manager.
    Write {
        /// Stream retained independently from the handle CCB.
        file_object: FileObjectCacheLease,
        /// Sole completion owner retains the captured input through worker execution.
        owned: super::OwnedIrp,
        /// Signed Windows byte offset validated before worker submission.
        offset: i64,
        /// Exact accepted byte count on success.
        length: usize,
        /// Remaining native admission attempts, retained through media verification.
        native_admission: super::scheduler::NativeAdmissionBudget,
    },
    /// Copy the payload of one published extension into Cache Manager.
    CopyGrowth {
        /// Keeps other owners out of the new range. Drops before the leases it depends on.
        exclusion: StreamGrowthCopy,
        /// Stream retained independently from the handle CCB.
        file_object: FileObjectCacheLease,
        /// Sole completion owner retains the captured input through worker execution.
        owned: super::OwnedIrp,
        /// Signed Windows byte offset validated before the extension was published.
        offset: i64,
        /// Exact accepted byte count on success.
        length: usize,
    },
    /// Flush every dirty cached page for one stream.
    Flush {
        /// Stream retained through flush completion.
        stream: StreamCacheLease,
    },
    /// Flush detached streams before close excludes the paging and reclaim they need.
    DrainRetained(crate::memory::DriverVec<StreamCacheLease>),
    /// Terminal cache writeback after ordinary admission closes.
    CloseWriteback {
        /// Stream retained until the native writeback call returns.
        stream: StreamCacheLease,
    },
    /// Flush and purge one stream before direct or size-changing I/O.
    Purge {
        /// Stream retained through the coherency boundary.
        stream: StreamCacheLease,
        /// Original operation's Filter Manager conflict protocol.
        policy: crate::kernel::section::PurgeFailurePolicy,
    },
    /// Flush cached data and release every unreferenced section before volume lock.
    DrainForVolumeLock {
        /// Stream retained through the complete cache and Memory Manager boundary.
        stream: VolumeLockStreamDrainLease,
    },
    /// Establish one cache/section gate for a resolved stream-size mutation.
    PrepareSizeChange {
        /// Exact retained stream and new-size semantics.
        stream: StreamSizeChangeLease,
        /// Original operation's permitted conflict/requeue protocol.
        policy: crate::kernel::section::PurgeFailurePolicy,
    },
    /// Establish one image/data-section gate for a cleanup namespace deletion.
    PrepareDeletion {
        /// Exact cleaned-up stream retained independently from its handle.
        stream: StreamDeletionLease,
        /// Explicit set-information may requeue; cleanup must wait for scan release itself.
        policy: crate::kernel::section::PurgeFailurePolicy,
    },
    /// Establish one image-section gate for an existing regular-file write-open.
    PrepareWriteOpen {
        /// Exact resident stream retained independently from the pending create handle.
        stream: StreamWriteOpenLease,
    },
    /// Flush/purge and freeze one regular file for an exclusive file operation.
    FreezeStream {
        /// Exact stream allocation retained independently from its requesting handle.
        stream: crate::state::StreamFreezeLease,
    },
    /// Flush/purge and exclude mappings while a physical allocation map is replaced.
    PrepareRelocation {
        /// Exact stream and ledger-owned movement admission.
        stream: crate::state::StreamRelocationLease,
    },
    /// Release one cleaned FILE_OBJECT's native state in a single worker turn: byte-range locks
    /// and the oplock first, then the private cache map.
    ReleaseHandle {
        /// One retained stream covers every release that could be prepared.
        release: HandleRelease,
        /// Sole completion owner retains FILE_OBJECT through both native releases.
        owned: super::OwnedIrp,
    },
}

/// Exact result returned by one passive native work item.
#[derive(Debug)]
pub(crate) enum PassiveWorkCompletion {
    /// Rejected or unsubmitted close returns its handle; success consumed sharing exclusion.
    CloseExternalJournal(
        Result<
            (),
            (
                DriverError,
                crate::kernel::storage::ExternalJournalExclusion,
            ),
        >,
    ),
    /// Cc transfer/MDL acquisition has not begun; all original work and capture owners remain live.
    MediaVerificationRequired(PassiveWork),
    /// I/O Manager verification completed; original request captures remain with its operation.
    VerifyVolume(DriverResult<()>),
    /// Original request returned after its advisory announcement.
    NotifyVolume {
        /// Original request retained through cancellation or delivery.
        owned: super::OwnedIrp,
        /// Worker admission can fail before an event is announced.
        result: DriverResult<()>,
    },
    /// Exclusive journal handle, retained until the mount consumes or releases it.
    OpenExternalJournal(DriverResult<crate::kernel::external_journal::ExclusiveExternalJournal>),
    /// No transfer was admitted; the executor retains this request for bounded admission retry.
    Retry(PassiveWork),
    /// Fully prepared response after persistence and publication finish.
    Identity(alloc::vec::Vec<u8>),
    /// Fixed-size mount-policy persistence observation.
    Policy([u8; ext4_control::POLICY_REPLY_BYTES]),
    /// A durable successor or the native error after any required reconciliation.
    QuotaControl(DriverResult<()>),
    /// Native sector observation, including its exact failure status.
    SectorSize(DriverResult<crate::kernel::storage::SectorSizeInformation>),
    /// MDL chain acquisition and observed byte count.
    Mdl {
        /// Unique completion authority returned after the native effect or pre-effect cancellation.
        owned: super::OwnedIrp,
        /// Exact chain-acquisition outcome.
        result: DriverResult<usize>,
    },
    /// Cached read status and observed transfer byte count.
    Read {
        /// Completion authority returned only after native buffer access ends.
        owned: super::OwnedIrp,
        /// Exact transfer outcome, including preparation failure before native access.
        result: DriverResult<usize>,
    },
    /// Cached write acceptance status.
    Write {
        /// Completion authority returned only after native buffer access ends.
        owned: super::OwnedIrp,
        /// Acceptance outcome; failure does not publish a successful byte count.
        result: DriverResult<()>,
    },
    /// Copy status of a published extension.
    CopyGrowth {
        /// Completion authority returned only after native buffer access ends.
        owned: super::OwnedIrp,
        /// Failure leaves the extension in place without its bytes.
        result: DriverResult<()>,
    },
    /// Dirty-page flush status.
    Flush(DriverResult<()>),
    /// Native references were released or prevented a detached stream drain.
    DrainRetained(DriverResult<()>),
    /// Terminal writeback status, including pinned/mapped-page conflicts.
    CloseWriteback(DriverResult<()>),
    /// Coherency flush/purge status.
    Purge(DriverResult<()>),
    /// Volume-lock cache and section drain status.
    DrainForVolumeLock(DriverResult<CompletedVolumeLockStreamDrain>),
    /// Native size-change gate acquisition status and release authority.
    PrepareSizeChange(DriverResult<PreparedStreamSizeChange>),
    /// Native deletion gate acquisition status and release authority.
    PrepareDeletion(DriverResult<PreparedStreamDeletion>),
    /// Native write-open gate acquisition status and release authority.
    PrepareWriteOpen(DriverResult<PreparedStreamWriteOpen>),
    /// Frozen data and cache invalidation result, retained through protection publication.
    FreezeStream(DriverResult<crate::state::FrozenStream>),
    /// Frozen physical-map mutation authority retained through committed publication.
    PrepareRelocation(DriverResult<crate::state::PreparedStreamRelocation>),
    /// Native handle-release status. A failed step never suppresses the following one.
    ReleaseHandle {
        /// Completion authority returned after native FILE_OBJECT access ends.
        owned: super::OwnedIrp,
        /// First failure of the lock, oplock and cache-map releases, in that order, or the
        /// failure that prevented worker submission.
        result: DriverResult<()>,
    },
}

impl PassiveWork {
    /// Reserves another attempt of the same transfer without renewing its finite policy.
    /// # Errors
    /// A write or MDL transfer with no retries left returns `NativeAdmissionExhausted`.
    /// Any other work kind violates the deferral invariant.
    #[cfg(not(test))]
    fn defer_native_admission(&mut self) -> DriverResult<()> {
        match self {
            Self::Write {
                native_admission, ..
            }
            | Self::Mdl {
                native_admission, ..
            } => native_admission.defer(),
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }
    /// Consumes the original captured request's finite media-verify budget.
    /// # Errors
    /// Read, write and MDL transfers propagate the retained request's verification error.
    /// Other work kinds cannot claim verification and return an invariant error.
    #[cfg(not(test))]
    pub(super) fn claim_media_verification(&mut self) -> DriverResult<()> {
        match self {
            Self::Read { owned, .. } | Self::Write { owned, .. } | Self::Mdl { owned, .. } => {
                owned.claim_media_verification()
            }
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Rechecks current mounted health for the same cached transfer after media confirmation.
    /// # Errors
    /// Rejects revoked media/read/write health; no prior failure is reset by verification.
    #[cfg(not(test))]
    pub(super) fn authorize_media_resumption(
        &self,
        access: &crate::state::MountedVolumeAccess<'_>,
    ) -> DriverResult<()> {
        let write = match self {
            Self::Read { .. } => false,
            Self::Write { .. } => true,
            Self::Mdl { transfer, .. } => transfer.action() == super::MdlTransfer::Write,
            _ => return Err(DriverError::InternalInvariantViolation),
        };
        access.authorize_cache_resumption(write)
    }
    /// Checks mounted storage only for work that can access the volume's data device.
    /// Registry work owns independent authority; terminal cleanup must remain possible after removal.
    /// # Errors
    /// Returns the supplied storage authorization failure before volume work can be queued.
    pub(crate) fn authorize_storage(
        &self,
        authorize: impl FnOnce() -> DriverResult<()>,
    ) -> DriverResult<()> {
        match self {
            Self::NotifyVolume { .. } | Self::CloseExternalJournal(_) => Ok(()),
            Self::OpenExternalJournal { .. }
            | Self::Identity(_)
            | Self::Policy(_)
            | Self::QuotaControl(_)
            | Self::ReleaseHandle { .. } => Ok(()),
            Self::SectorSize { .. }
            | Self::Mdl { .. }
            | Self::Read { .. }
            | Self::Write { .. }
            | Self::CopyGrowth { .. }
            | Self::Flush { .. }
            | Self::DrainRetained(_)
            | Self::CloseWriteback { .. }
            | Self::Purge { .. }
            | Self::DrainForVolumeLock { .. }
            | Self::PrepareSizeChange { .. }
            | Self::PrepareDeletion { .. }
            | Self::PrepareWriteOpen { .. }
            | Self::FreezeStream { .. }
            | Self::PrepareRelocation { .. } => authorize(),
        }
    }

    /// Captures MDL work under the exclusive top-level completion owner.
    pub(crate) fn mdl(
        file_object: FileObjectCacheLease,
        owned: super::OwnedIrp,
        transfer: super::MdlTransferRequest,
    ) -> Self {
        Self::Mdl {
            file_object,
            owned,
            transfer,
            native_admission: super::scheduler::NativeAdmissionBudget::new(),
        }
    }
    /// Starts native admission for one newly captured within-EOF cached write.
    pub(crate) const fn write(
        file_object: FileObjectCacheLease,
        owned: super::OwnedIrp,
        offset: i64,
        length: usize,
    ) -> Self {
        Self::Write {
            file_object,
            owned,
            offset,
            length,
            native_admission: super::scheduler::NativeAdmissionBudget::new(),
        }
    }
    /// Builds one stream flush.
    pub(crate) const fn flush(stream: StreamCacheLease) -> Self {
        Self::Flush { stream }
    }

    /// Builds one stream coherency flush/purge.
    pub(crate) const fn purge(
        stream: StreamCacheLease,
        policy: crate::kernel::section::PurgeFailurePolicy,
    ) -> Self {
        Self::Purge { stream, policy }
    }

    /// Builds one volume-lock cache and section drain.
    pub(crate) const fn drain_for_volume_lock(stream: VolumeLockStreamDrainLease) -> Self {
        Self::DrainForVolumeLock { stream }
    }

    /// Builds one resolved stream-size cache/section precommit gate.
    pub(crate) const fn prepare_size_change(
        stream: StreamSizeChangeLease,
        policy: crate::kernel::section::PurgeFailurePolicy,
    ) -> Self {
        Self::PrepareSizeChange { stream, policy }
    }

    /// Builds one cleanup stream-deletion section gate.
    pub(crate) const fn prepare_deletion(
        stream: StreamDeletionLease,
        policy: crate::kernel::section::PurgeFailurePolicy,
    ) -> Self {
        Self::PrepareDeletion { stream, policy }
    }

    /// Builds one existing write-open image-section gate.
    pub(crate) const fn prepare_write_open(stream: StreamWriteOpenLease) -> Self {
        Self::PrepareWriteOpen { stream }
    }

    /// Selects the system queue. Workers that wait for a section exclusion can occupy every
    /// thread of the delayed queue, and only this copy releases the exclusion they wait for.
    #[cfg(not(test))]
    const fn queue_type(&self) -> wdk_sys::WORK_QUEUE_TYPE {
        match self {
            Self::CopyGrowth { .. } => wdk_sys::_WORK_QUEUE_TYPE::CriticalWorkQueue,
            _ => wdk_sys::_WORK_QUEUE_TYPE::DelayedWorkQueue,
        }
    }

    /// Executes the sole native call selected before the actor suspended.
    pub(super) fn execute(self) -> PassiveWorkCompletion {
        match self {
            Self::CloseExternalJournal(exclusion) => {
                PassiveWorkCompletion::CloseExternalJournal(exclusion.close())
            }
            Self::NotifyVolume { owned, file, event } => {
                event.deliver(file);
                PassiveWorkCompletion::NotifyVolume {
                    owned,
                    result: Ok(()),
                }
            }
            Self::OpenExternalJournal { selected, access } => {
                PassiveWorkCompletion::OpenExternalJournal(
                    crate::kernel::external_journal::ExclusiveExternalJournal::open(
                        selected, access,
                    ),
                )
            }
            Self::Identity(work) => PassiveWorkCompletion::Identity((*work).execute()),
            Self::Policy(work) => PassiveWorkCompletion::Policy((*work).execute()),
            Self::QuotaControl(work) => PassiveWorkCompletion::QuotaControl((*work).execute()),
            Self::SectorSize {
                query,
                logical,
                storage,
            } => {
                let result = storage.authorize().and_then(|()| query.execute(logical));
                PassiveWorkCompletion::SectorSize(
                    result.and_then(|information| storage.authorize().map(|()| information)),
                )
            }
            Self::Mdl {
                file_object,
                mut owned,
                transfer,
                native_admission,
            } => {
                let result =
                    file_object.mdl(owned.request(), transfer, native_admission.retrying());
                if result == Err(DriverError::MediaAdmissionRequired) {
                    return PassiveWorkCompletion::MediaVerificationRequired(Self::Mdl {
                        file_object,
                        owned,
                        transfer,
                        native_admission,
                    });
                }
                if result == Err(DriverError::NativeAdmissionDenied) {
                    return PassiveWorkCompletion::Retry(Self::Mdl {
                        file_object,
                        owned,
                        transfer,
                        native_admission,
                    });
                }
                PassiveWorkCompletion::Mdl { owned, result }
            }
            Self::Read {
                file_object,
                mut owned,
                offset,
                length,
            } => {
                let result = file_object.read(owned.request(), offset, length);
                if result == Err(DriverError::MediaAdmissionRequired) {
                    return PassiveWorkCompletion::MediaVerificationRequired(Self::Read {
                        file_object,
                        owned,
                        offset,
                        length,
                    });
                }
                PassiveWorkCompletion::Read { owned, result }
            }
            Self::Write {
                file_object,
                mut owned,
                offset,
                length,
                native_admission,
            } => {
                let result =
                    file_object.write(owned.request(), offset, length, native_admission.retrying());
                if result == Err(DriverError::MediaAdmissionRequired) {
                    return PassiveWorkCompletion::MediaVerificationRequired(Self::Write {
                        file_object,
                        owned,
                        offset,
                        length,
                        native_admission,
                    });
                }
                if result == Err(DriverError::NativeAdmissionDenied) {
                    return PassiveWorkCompletion::Retry(Self::Write {
                        file_object,
                        owned,
                        offset,
                        length,
                        native_admission,
                    });
                }
                PassiveWorkCompletion::Write { owned, result }
            }
            Self::CopyGrowth {
                exclusion,
                file_object,
                mut owned,
                offset,
                length,
            } => {
                let result = exclusion.execute(&file_object, owned.request(), offset, length);
                // Readers of the new range need not wait for the actor to complete the request.
                drop(exclusion);
                PassiveWorkCompletion::CopyGrowth { owned, result }
            }
            Self::Flush { stream } => PassiveWorkCompletion::Flush(stream.flush()),
            Self::DrainRetained(mut streams) => PassiveWorkCompletion::DrainRetained((|| {
                while let Some(stream) = streams.pop() {
                    stream.close_unused_retained_sections()?;
                }
                Ok(())
            })(
            )),
            Self::CloseWriteback { stream } => {
                PassiveWorkCompletion::CloseWriteback(stream.close_writeback())
            }
            Self::Purge { stream, policy } => PassiveWorkCompletion::Purge(stream.purge(policy)),
            Self::DrainForVolumeLock { stream } => {
                PassiveWorkCompletion::DrainForVolumeLock(stream.execute())
            }
            Self::PrepareSizeChange { stream, policy } => {
                PassiveWorkCompletion::PrepareSizeChange(stream.execute(policy))
            }
            Self::PrepareDeletion { stream, policy } => {
                PassiveWorkCompletion::PrepareDeletion(stream.execute(policy))
            }
            Self::PrepareWriteOpen { stream } => {
                PassiveWorkCompletion::PrepareWriteOpen(stream.execute())
            }
            Self::FreezeStream { stream } => PassiveWorkCompletion::FreezeStream(stream.execute()),
            Self::PrepareRelocation { stream } => {
                PassiveWorkCompletion::PrepareRelocation(stream.execute())
            }
            Self::ReleaseHandle { release, mut owned } => {
                let result = owned
                    .request()
                    .with_active(|active| release.execute(active));
                PassiveWorkCompletion::ReleaseHandle { owned, result }
            }
        }
    }

    /// Preserves the selected operation kind when worker preparation fails before queueing.
    pub(super) fn failed(self, error: DriverError) -> PassiveWorkCompletion {
        match self {
            Self::CloseExternalJournal(exclusion) => {
                PassiveWorkCompletion::CloseExternalJournal(Err((error, exclusion)))
            }
            Self::NotifyVolume { owned, .. } => PassiveWorkCompletion::NotifyVolume {
                owned,
                result: Err(error),
            },
            Self::OpenExternalJournal { .. } => {
                PassiveWorkCompletion::OpenExternalJournal(Err(error))
            }
            Self::Identity(work) => PassiveWorkCompletion::Identity((*work).failed(error)),
            Self::Policy(work) => PassiveWorkCompletion::Policy((*work).failed(error)),
            Self::QuotaControl(_) => PassiveWorkCompletion::QuotaControl(Err(error)),
            Self::SectorSize { .. } => PassiveWorkCompletion::SectorSize(Err(error)),
            Self::Mdl { owned, .. } => PassiveWorkCompletion::Mdl {
                owned,
                result: Err(error),
            },
            Self::Read { owned, .. } => PassiveWorkCompletion::Read {
                owned,
                result: Err(error),
            },
            Self::Write { owned, .. } => PassiveWorkCompletion::Write {
                owned,
                result: Err(error),
            },
            Self::CopyGrowth { owned, .. } => PassiveWorkCompletion::CopyGrowth {
                owned,
                result: Err(error),
            },
            Self::DrainRetained(_) => PassiveWorkCompletion::DrainRetained(Err(error)),
            Self::Flush { .. } => PassiveWorkCompletion::Flush(Err(error)),
            Self::CloseWriteback { .. } => PassiveWorkCompletion::CloseWriteback(Err(error)),
            Self::Purge { .. } => PassiveWorkCompletion::Purge(Err(error)),
            Self::DrainForVolumeLock { .. } => {
                PassiveWorkCompletion::DrainForVolumeLock(Err(error))
            }
            Self::PrepareSizeChange { .. } => PassiveWorkCompletion::PrepareSizeChange(Err(error)),
            Self::PrepareDeletion { .. } => PassiveWorkCompletion::PrepareDeletion(Err(error)),
            Self::PrepareWriteOpen { .. } => PassiveWorkCompletion::PrepareWriteOpen(Err(error)),
            Self::FreezeStream { .. } => PassiveWorkCompletion::FreezeStream(Err(error)),
            Self::PrepareRelocation { .. } => PassiveWorkCompletion::PrepareRelocation(Err(error)),
            Self::ReleaseHandle { owned, .. } => PassiveWorkCompletion::ReleaseHandle {
                owned,
                result: Err(error),
            },
        }
    }

    /// Returns worker-owned IRP authority on cancellation before native submission.
    /// Other work leaves IRP ownership in its suspended operation and resumes that cancel path.
    #[cfg(not(test))]
    pub(super) fn cancel_before_execution(self) -> super::reactor::CompletionEvent {
        match self {
            work @ (Self::Read { .. }
            | Self::NotifyVolume { .. }
            | Self::CloseExternalJournal(_)
            | Self::Write { .. }
            | Self::CopyGrowth { .. }
            | Self::Mdl { .. }
            | Self::ReleaseHandle { .. }) => super::reactor::CompletionEvent::PassiveCompleted(
                work.failed(DriverError::from(ext4_core::Error::OperationCancelled)),
            ),
            _ => super::reactor::CompletionEvent::Dispatch(
                crate::irp::reactor::DispatchEvent::CancelRequested,
            ),
        }
    }
}

#[expect(
    unsafe_code,
    reason = "suspended IRPs, stream leases and referenced devices retain every captured mapping and identity through native work"
)]
// SAFETY: Cached transfers and handle release own their IRP; other IRP work is retained by the
// suspended operation in the same envelope. Stream leases retain Cc/MM identities, and sector queries own
// a device reference. Native access ends before either completion owner can resume or release.
unsafe impl Send for PassiveWork {}

/// Stable native worker storage. Dormant reserves exist before device admission is published.
#[cfg(not(test))]
#[repr(C)]
pub(super) struct PassiveWorkEnvelope {
    /// I/O Manager callback device, retained through the worker lifetime.
    device: KernelDevice,
    /// Reuse policy and completion-destination lifetime are a single ownership fact.
    lifetime: PassiveLifetime,
    /// The payload cannot be both a pending native call and a published completion.
    state: PassiveState,
}

/// Native completion either returns resources or retains the exact admission for another attempt.
#[cfg(not(test))]
pub(super) enum PassiveReclaim {
    /// Native work ended; finalization can recover its dormant storage.
    Completed {
        /// Original owner consuming the native result.
        continuation: PassiveContinuation,
        /// Authoritative result, including transferred IRP ownership.
        completion: PassiveWorkCompletion,
        /// Terminal execution storage, absent for ordinary work.
        reserve: Option<Box<PassiveWorkEnvelope>>,
    },
    /// No native effect occurred and callback storage remains prepared.
    Deferred(Box<PassiveWorkEnvelope>),
}

/// Finalization keeps its lease while dormant; ordinary work releases it on reclamation.
#[cfg(not(test))]
enum PassiveLifetime {
    /// Actor retirement precedes release of this prepared finalization reserve.
    Reserve(NativeWorkItem, CompletionRundownLease),
    /// One dynamically prepared request owns this lease until completion reclamation.
    Request(NativeWorkItem, CompletionRundownLease),
    /// Thread-backed verification has no system work item.
    Verification(CompletionRundownLease),
}

/// One owned system work item, always dequeued when its envelope is destroyed.
#[cfg(not(test))]
struct NativeWorkItem(NonNull<wdk_sys::_IO_WORKITEM>);

#[cfg(not(test))]
impl Drop for NativeWorkItem {
    #[expect(
        unsafe_code,
        reason = "the envelope owns a dormant or dequeued work item"
    )]
    fn drop(&mut self) {
        unsafe {
            // SAFETY: Only an unpublished or exclusively reclaimed envelope can release its item.
            ffi::IoFreeWorkItem(self.0.as_ptr());
        }
    }
}

/// Context kept until the actor reclaims the exact completed native call.
#[cfg(not(test))]
struct PassiveJob {
    /// Destination retained by the envelope's lifetime lease.
    reactor: NonNull<CompletionReactor>,
    /// Exact active slot generation that owns the suspended continuation.
    identity: SlotId,
    /// Unique owner whose resources cannot release before the native call returns.
    suspended: PassiveContinuation,
}

/// Ownership phases of a prepared native call; only the owning worker can publish completion.
#[cfg(not(test))]
enum PassiveState {
    /// Prepared storage holds no request, stream or active-slot identity.
    Dormant,
    /// The queue owns the next native call and its completion destination.
    Prepared(PassiveJob, PassiveWork),
    /// A dedicated device thread owns this synchronous I/O Manager verification.
    Verifying(PassiveJob, crate::kernel::volume_verify::VerificationDevice),
    /// The native call ended; the actor owns the result through inbox publication.
    Completed(PassiveJob, PassiveWorkCompletion),
}

#[cfg(not(test))]
impl fmt::Debug for PassiveWorkEnvelope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PassiveWorkEnvelope")
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

#[cfg(not(test))]
impl PassiveWorkEnvelope {
    /// Allocates storage before publication while the supplied lease pins its destination.
    /// # Errors
    /// Returns allocation failure before any callback or native effect has been submitted.
    #[expect(
        unsafe_code,
        reason = "the work envelope binds a native IO_WORKITEM allocated for the raw device the caller retains"
    )]
    fn allocate(
        device: KernelDevice,
        lease: CompletionRundownLease,
        lifetime: impl FnOnce(NativeWorkItem, CompletionRundownLease) -> PassiveLifetime,
    ) -> DriverResult<Box<Self>> {
        let work_item = NonNull::new(unsafe {
            // SAFETY: Initialization or active request ownership retains the device.
            ffi::IoAllocateWorkItem(device.as_ptr())
        })
        .map(NativeWorkItem)
        .ok_or(DriverError::InsufficientResources)?;
        memory::boxed_try_with(|| {
            Ok(Self {
                device,
                lifetime: lifetime(work_item, lease),
                state: PassiveState::Dormant,
            })
        })
    }

    /// Prepares cache-map release storage before any open handle can depend on finalization.
    /// # Errors
    /// Returns allocation failure while reactor initialization still owns rollback.
    pub(super) fn prepare_reserve(
        device: KernelDevice,
        lease: CompletionRundownLease,
    ) -> DriverResult<Box<Self>> {
        Self::allocate(device, lease, PassiveLifetime::Reserve)
    }

    /// Binds existing storage without allocation; its retained lifetime already pins the reactor.
    pub(super) fn bind(
        mut self: Box<Self>,
        reactor: NonNull<CompletionReactor>,
        identity: SlotId,
        work: PassiveWork,
        suspended: PassiveContinuation,
    ) -> Box<Self> {
        if !matches!(self.state, PassiveState::Dormant) {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        self.state = PassiveState::Prepared(
            PassiveJob {
                reactor,
                identity,
                suspended,
            },
            work,
        );
        self
    }

    /// Reserves ordinary worker storage before transferring request or operation ownership.
    /// # Errors
    /// Returns allocation failure without accepting a request or submitting native work.
    pub(super) fn prepare_request(
        device: KernelDevice,
        rundown: CompletionRundownLease,
    ) -> DriverResult<Box<Self>> {
        Self::allocate(device, rundown, PassiveLifetime::Request)
    }

    /// Consumes ordinary work before submission; finalization reserves are non-cancellable.
    #[expect(
        clippy::boxed_local,
        reason = "cancellation consumes the bound worker allocation and drops its IO_WORKITEM and rundown lease in place without moving the envelope onto the kernel stack"
    )]
    pub(super) fn cancel_before_queue(
        mut envelope: Box<Self>,
    ) -> (PassiveWork, PassiveContinuation) {
        if !matches!(envelope.lifetime, PassiveLifetime::Request(..)) {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        let PassiveState::Prepared(job, work) =
            core::mem::replace(&mut envelope.state, PassiveState::Dormant)
        else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        (work, job.suspended)
    }

    /// Native queue publication is infallible once storage and lifetime ownership exist.
    #[expect(
        unsafe_code,
        reason = "queueing transfers the raw envelope to a native work item whose callback reclaims it"
    )]
    pub(super) fn queue(envelope: Box<Self>) {
        let (PassiveLifetime::Reserve(work_item, _) | PassiveLifetime::Request(work_item, _)) =
            &envelope.lifetime
        else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        let PassiveState::Prepared(_, work) = &envelope.state else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        let queue_type = work.queue_type();
        let work_item = work_item.0;
        let raw = Box::into_raw(envelope);
        unsafe {
            // SAFETY: Storage and lifetime lease retain the context through callback/inbox transfer.
            ffi::IoQueueWorkItem(
                work_item.as_ptr(),
                Some(passive_work_item),
                queue_type,
                raw.cast::<c_void>(),
            );
        }
    }
    /// Allocates a device-thread job without reserving a system work item.
    /// # Errors
    /// Returns allocation failure together with the original continuation.
    pub(super) fn prepare_verification(
        device: KernelDevice,
        rundown: CompletionRundownLease,
        reactor: NonNull<CompletionReactor>,
        identity: SlotId,
        query: crate::kernel::volume_verify::VerificationDevice,
        suspended: PassiveContinuation,
    ) -> Result<Box<Self>, (DriverError, PassiveContinuation)> {
        memory::boxed_try_map(suspended, |suspended| Self {
            device,
            lifetime: PassiveLifetime::Verification(rundown),
            state: PassiveState::Verifying(
                PassiveJob {
                    reactor,
                    identity,
                    suspended,
                },
                query,
            ),
        })
        .map_err(|failure| failure.into_parts())
    }

    /// Transfers the verification job to its own thread, or publishes a zero-effect failure.
    #[expect(
        unsafe_code,
        reason = "verification starts a native system thread that takes ownership of the raw boxed envelope"
    )]
    pub(super) fn start_verification(envelope: Box<Self>) {
        let device = envelope.device;
        let address = Box::into_raw(envelope);
        let result = unsafe {
            // SAFETY: The boxed envelope retains the actor, device and unique verification job
            // until the system thread consumes it or thread creation returns an error.
            crate::kernel::volume_verify::start_verification_thread(
                device,
                Some(verification_thread),
                address.cast(),
            )
        };
        if let Err(error) = result {
            let address = NonNull::new(address).unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            });
            unsafe {
                // SAFETY: Creation failed without transferring the unique envelope.
                finish_verification(address, |_| Err(error));
            }
        }
    }

    /// Completed payload carries the exact active-slot generation through worker transfer.
    pub(super) fn identity(&self) -> SlotId {
        let PassiveState::Completed(job, _) = &self.state else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        job.identity
    }
    /// Returns native completion ownership and restores finalization storage to its dormant reserve.
    pub(super) fn reclaim(mut envelope: Box<Self>) -> PassiveReclaim {
        let PassiveState::Completed(job, completion) =
            core::mem::replace(&mut envelope.state, PassiveState::Dormant)
        else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        let completion = if let PassiveWorkCompletion::Retry(mut work) = completion {
            match work.defer_native_admission() {
                Ok(()) => {
                    envelope.state = PassiveState::Prepared(job, work);
                    return PassiveReclaim::Deferred(envelope);
                }
                Err(error) => work.failed(error),
            }
        } else {
            completion
        };
        let reserve = if matches!(envelope.lifetime, PassiveLifetime::Reserve(..)) {
            Some(envelope)
        } else {
            None
        };
        PassiveReclaim::Completed {
            continuation: job.suspended,
            completion,
            reserve,
        }
    }
}

#[cfg(not(test))]
impl Drop for PassiveWorkEnvelope {
    fn drop(&mut self) {
        // The selected execution owner retains the reactor through all callback storage access.
        match &self.lifetime {
            PassiveLifetime::Reserve(_, lease)
            | PassiveLifetime::Request(_, lease)
            | PassiveLifetime::Verification(lease) => {
                let _retained = lease;
            }
        }
    }
}

#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "one owner transfers stable worker storage between actor, native queue and inbox"
)]
// SAFETY: The queue and actor never own this envelope simultaneously; its lease pins the destination.
unsafe impl Send for PassiveWorkEnvelope {}

/// Executes the single prepared native call and publishes its result without later context access.
/// # Safety
/// The I/O Manager must return the unique context queued by PassiveWorkEnvelope::queue.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "native callback entry transfers unique ownership of the queued stable envelope"
)]
unsafe extern "C" fn passive_work_item(device: wdk_sys::PDEVICE_OBJECT, context: wdk_sys::PVOID) {
    let mut address = NonNull::new(context.cast::<PassiveWorkEnvelope>()).unwrap_or_else(|| {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
    });
    let envelope = unsafe {
        // SAFETY: This dequeued callback exclusively owns storage until inbox publication.
        address.as_mut()
    };
    if device != envelope.device.as_ptr() {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    }
    let PassiveState::Prepared(job, work) =
        core::mem::replace(&mut envelope.state, PassiveState::Dormant)
    else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    let reactor = job.reactor;
    envelope.state = PassiveState::Completed(job, work.execute());
    unsafe {
        // SAFETY: The completed envelope retains this destination until publication takes its
        // own lease, then transfers the unique envelope without borrowing its payload.
        CompletionReactor::enqueue_passive_completion(reactor, address);
    }
    // The actor may reclaim or reuse storage immediately; no envelope access is permitted here.
}

/// Runs the blocking native call away from system work items and the mounted reactor.
/// # Safety
/// Context is the unique envelope transferred by a successful device-thread creation.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "thread creation transfers the unique verification context"
)]
unsafe extern "C" fn verification_thread(context: wdk_sys::PVOID) {
    let address = NonNull::new(context.cast()).unwrap_or_else(|| {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
    });
    unsafe {
        // SAFETY: The I/O Manager transferred ownership of this stable allocation to the thread.
        finish_verification(
            address,
            crate::kernel::volume_verify::VerificationDevice::execute,
        );
    }
}

/// Publishes a verification result on the same reactor completion inbox as other passive results.
/// # Safety
/// The caller owns the unique, unlinked verification envelope and its captured device.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the job owner transfers a completed envelope once"
)]
unsafe fn finish_verification(
    mut address: NonNull<PassiveWorkEnvelope>,
    verify: impl FnOnce(crate::kernel::volume_verify::VerificationDevice) -> DriverResult<()>,
) {
    let envelope = unsafe {
        // SAFETY: The caller has exclusive ownership through completion publication.
        address.as_mut()
    };
    let PassiveState::Verifying(job, query) =
        core::mem::replace(&mut envelope.state, PassiveState::Dormant)
    else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    let reactor = job.reactor;
    envelope.state =
        PassiveState::Completed(job, PassiveWorkCompletion::VerifyVolume(verify(query)));
    unsafe {
        // SAFETY: The envelope's lease retains the destination until inbox publication.
        CompletionReactor::enqueue_passive_completion(reactor, address);
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        unsafe_code,
        reason = "scoped fixtures retain the device, file and IRP until terminal notification"
    )]
    fn volume_event_worker_returns_the_request_on_delivery_and_admission_failure()
    -> DriverResult<()> {
        let mut raw_device = wdk_sys::DEVICE_OBJECT::default();
        let mut raw_file = wdk_sys::FILE_OBJECT::default();
        // SAFETY: Both scoped native fixtures outlive every worker/completion below.
        let device = unsafe { crate::state::KernelDevice::from_raw(&mut raw_device) }
            .ok_or(DriverError::InvalidParameter)?;
        // SAFETY: The scoped file fixture remains live through delivery.
        let file = unsafe { crate::state::KernelFileObject::from_raw(&mut raw_file) }
            .ok_or(DriverError::InvalidParameter)?;
        for denied in [false, true] {
            let mut irp = wdk_sys::IRP::default();
            // SAFETY: The fixture retains exclusive IRP storage through final notification.
            let owned = unsafe { super::super::OwnedIrp::from_test_raw(device, &mut irp) }
                .ok_or(DriverError::InvalidParameter)?;
            let work = PassiveWork::NotifyVolume {
                owned,
                file,
                event: crate::kernel::volume_event::VolumeEvent::Lock,
            };
            let completion = if denied {
                work.failed(DriverError::AccessDenied)
            } else {
                work.execute()
            };
            let PassiveWorkCompletion::NotifyVolume { owned, result } = completion else {
                return Err(DriverError::InternalInvariantViolation);
            };
            assert_eq!(
                result,
                if denied {
                    Err(DriverError::AccessDenied)
                } else {
                    Ok(())
                }
            );
            let status = owned
                .prepare_result(result.map(|()| super::super::IrpCompletion::EMPTY))
                .notify();
            assert_eq!(
                status,
                if denied {
                    wdk_sys::STATUS_ACCESS_DENIED
                } else {
                    wdk_sys::STATUS_SUCCESS
                }
            );
        }
        Ok(())
    }
}
