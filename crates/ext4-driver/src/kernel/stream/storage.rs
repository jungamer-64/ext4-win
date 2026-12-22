//! Volume admission and lower call rundown during media publication.

use super::VolumeStream;
use crate::kernel::fatal::KernelWideInconsistency;
use crate::kernel::status::{DriverError, DriverResult};
pub(crate) use crate::kernel::storage_admission::SnapshotPhase;
use crate::kernel::storage_admission::{ClosePhase, MediaState, StorageAdmission};
#[cfg(not(test))]
use core::ffi::c_void;
use core::ptr::NonNull;
use wdk_sys::NTSTATUS;

/// Terminal PnP observations carry different mounted-device retirement authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StorageRemovalNotification {
    /// Revoke storage while retaining the mounted device for the later final request.
    Surprise,
    /// Revoke storage and permit retirement after retained handles and callbacks drain.
    Final,
}

/// Terminal cause of lost storage authority; the cause selects the caller-visible failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StorageRevocation {
    /// PnP removed the lower device.
    Removed,
    /// Verification observed another medium; new opens already route to a fresh mount.
    MediaReplaced,
}

impl StorageRevocation {
    /// Failure returned to every request that still reaches this mounted instance.
    pub(crate) const fn error(self) -> DriverError {
        match self {
            Self::Removed => DriverError::DeviceRemoved,
            Self::MediaReplaced => DriverError::MediaReplaced,
        }
    }

    /// Projects one native media observation.
    pub(super) const fn of(media: MediaState) -> Option<Self> {
        match media {
            MediaState::Present => None,
            MediaState::Replaced => Some(Self::MediaReplaced),
            MediaState::SurpriseRemoved | MediaState::Removed => Some(Self::Removed),
        }
    }
}

/// Retained volume-scoped observation/submission capability; native callbacks borrow the same state.
#[derive(Clone, Copy, Debug)]
pub(crate) struct VolumeStorageAccess {
    /// The sole Rust admission authority, retained by actor/dispatch/worker lifetime.
    state: NonNull<StorageAdmission>,
    /// Pinned volume header owning the current submission interval.
    #[cfg(not(test))]
    header: NonNull<c_void>,
}

/// PnP-only revocation authority, separate from observation and lower submission.
#[derive(Debug)]
pub(crate) struct StorageRemovalPublisher {
    /// Retained volume state and publication exclusion.
    access: VolumeStorageAccess,
}

/// Sole reversible preparation; unpublished drop reopens only its own create exclusion.
#[derive(Debug)]
pub(crate) struct QueryRemovalPreparation {
    /// Mounted operation retains the volume until preparation is resolved.
    storage: VolumeStorageAccess,
}

/// Namespace exclusion through key publication, including implicit owner cleanup.
/// The mounted mutation operation retains the enclosing volume until this lease is dropped.
#[derive(Debug)]
pub(crate) struct KeyRemovalLease {
    /// Read/transition capability cannot recover the reactor's reliability publisher.
    storage: VolumeStorageAccess,
}

impl Drop for KeyRemovalLease {
    fn drop(&mut self) {
        self.storage.state().end_key_removal();
    }
}

#[expect(
    unsafe_code,
    reason = "only volume admission atomics cross threads; the mounted operation retains their allocation"
)]
// SAFETY: No same-thread native resource is retained; operation rundown retains the volume.
unsafe impl Send for KeyRemovalLease {}

impl QueryRemovalPreparation {
    /// Transfers reversible create exclusion to lower PnP resolution.
    /// # Errors
    /// Returns media revocation or an invalid preparation transition.
    pub(crate) fn publish(self) -> DriverResult<()> {
        self.storage.authorize()?;
        if self.storage.state().publish_query() {
            Ok(())
        } else {
            self.storage.authorize()?;
            Err(DriverError::InternalInvariantViolation)
        }
    }
}

impl Drop for QueryRemovalPreparation {
    fn drop(&mut self) {
        self.storage.state().abort_query();
    }
}

#[expect(
    unsafe_code,
    reason = "the mounted operation retains the boxed admission state across worker transitions"
)]
// SAFETY: Only atomics cross threads; no native resource acquisition is retained by preparation.
unsafe impl Send for QueryRemovalPreparation {}

impl StorageRemovalPublisher {
    /// Forwards lower cancellation before resolving reversible create exclusion.
    /// # Safety
    /// The caller exclusively owns an unqueued CANCEL_REMOVE IRP on the PASSIVE_LEVEL PnP thread.
    /// Dispatch rundown retains the volume and lower route; completion authority remains with caller.
    #[expect(
        unsafe_code,
        reason = "PnP ownership encloses the original IRP and synchronous lower forwarding"
    )]
    pub(crate) unsafe fn cancel_remove(
        &self,
        lower: crate::state::KernelDevice,
        irp: NonNull<wdk_sys::IRP>,
    ) -> NTSTATUS {
        #[cfg(not(test))]
        {
            let status_block = unsafe {
                // SAFETY: The PnP owner owns only this status block before lower forwarding.
                &mut (*irp.as_ptr()).IoStatus
            };
            status_block.__bindgen_anon_1.Status = wdk_sys::STATUS_SUCCESS;
            if unsafe {
                // SAFETY: Dispatch retains both devices and this original IRP until lower completion.
                wdk_sys::ntddk::IoForwardIrpSynchronously(lower.as_ptr(), irp.as_ptr())
            } == 0
            {
                return wdk_sys::STATUS_INVALID_DEVICE_REQUEST;
            }
        }
        #[cfg(test)]
        let _lower = lower;
        let status_block = unsafe {
            // SAFETY: The caller retains this completed lower reply's stable status block.
            &(*irp.as_ptr()).IoStatus
        };
        let status = unsafe {
            // SAFETY: Lower completion initialized the status union arm.
            status_block.__bindgen_anon_1.Status
        };
        if status >= wdk_sys::STATUS_SUCCESS {
            self.access.state().cancel_query();
        }
        status
    }

    /// Revoke after lower calls have returned. Their pending completions retain separate owners.
    pub(crate) fn publish(&self, notification: StorageRemovalNotification) {
        self.access.with_media_publication(|| {
            self.access.state().remove(match notification {
                StorageRemovalNotification::Surprise => MediaState::SurpriseRemoved,
                StorageRemovalNotification::Final => MediaState::Removed,
            });
        });
    }
}

/// Unique reversible freeze owner. The suspended mounted operation and reactor rundown retain
/// its admission allocation until cache work and every submitted lower request complete.
#[derive(Debug)]
pub(crate) struct SnapshotLease {
    /// Narrow snapshot admission authority; no filesystem or media revocation authority.
    storage: VolumeStorageAccess,
}
#[expect(
    unsafe_code,
    reason = "the suspended mounted operation and reactor rundown retain admission storage through atomic snapshot transitions"
)]
// SAFETY: This unique lease accesses only atomic admission state, never a native thread-owned
// resource. Its mounted operation retains the VCB through every worker and lower completion.
unsafe impl Send for SnapshotLease {}

impl SnapshotLease {
    /// Excludes new actor paging mutations after the checkpoint drain grant in the same actor turn.
    pub(crate) fn seal(&mut self) {
        self.storage.state().seal_snapshot();
    }
}
impl Drop for SnapshotLease {
    fn drop(&mut self) {
        self.storage.state().end_snapshot();
    }
}

impl VolumeStorageAccess {
    /// Observes snapshot exclusion without acquiring transition authority.
    pub(crate) fn snapshot_phase(self) -> SnapshotPhase {
        self.state().snapshot()
    }
    /// Acquires one reversible snapshot barrier without reopening independent volume gates.
    /// # Errors
    /// Returns removed media or competing/terminal exclusion before snapshot work starts.
    pub(crate) fn begin_snapshot(self) -> DriverResult<SnapshotLease> {
        self.authorize()?;
        if self.state().begin_snapshot() {
            Ok(SnapshotLease { storage: self })
        } else {
            Err(DriverError::DeviceBusy)
        }
    }

    /// Binds the real device once while mount still owns unpublished native admission.
    /// # Errors
    /// Rejects duplicate admission initialization before mount publication.
    pub(crate) fn bind_verification_device(
        self,
        device: crate::kernel::volume_verify::VerificationDevice,
    ) -> DriverResult<()> {
        self.state().bind_verification_device(device)
    }
    /// Claims independent create exclusion while a clean locked volume removes a key.
    /// # Errors
    /// Checks media revocation first. A competing key-removal lease yields `DeviceBusy`.
    pub(crate) fn begin_key_removal(self) -> DriverResult<KeyRemovalLease> {
        self.authorize()?;
        if self.state().begin_key_removal() {
            Ok(KeyRemovalLease { storage: self })
        } else {
            Err(DriverError::DeviceBusy)
        }
    }

    /// Exclusion outlives lock-owner cleanup until the key mutation completes.
    pub(crate) fn key_removal_active(self) -> bool {
        self.state().key_removal_active()
    }
    /// Borrows admission only while its enclosing volume retention is live.
    #[expect(
        unsafe_code,
        reason = "private capability acquisition binds the state to the retaining volume lifetime"
    )]
    pub(super) fn state(&self) -> &StorageAdmission {
        unsafe {
            // SAFETY: Only the retained volume constructor supplies this stable boxed state.
            self.state.as_ref()
        }
    }

    /// Claims reversible cache writeback before terminal paging sealing.
    /// # Errors
    /// Returns media revocation or repeated terminal close rejection.
    pub(crate) fn begin_close_writeback(self) -> DriverResult<()> {
        self.authorize()?;
        if self.state().begin_close() {
            Ok(())
        } else {
            Err(DriverError::VolumeDismounted)
        }
    }

    /// Seals new paging while owner-driven lower flush retains its independent media capability.
    pub(crate) fn seal_close_writeback(self) {
        self.state().seal_close();
    }

    /// Consumes only unsealed writeback exclusion, preserving independent admission gates.
    pub(crate) fn abort_close_writeback(self) {
        if !self.state().abort_close() {
            crate::kernel::fatal::KernelWideInconsistency::mounted_volume_state_corruption()
                .bugcheck();
        }
    }

    /// Paging is admitted through writeback and rejected after sealing.
    /// # Errors
    /// Returns media revocation or filesystem close rejection.
    pub(crate) fn authorize_paging(self) -> DriverResult<()> {
        self.authorize()?;
        if self.state().close() != ClosePhase::Sealed {
            Ok(())
        } else {
            Err(DriverError::VolumeDismounted)
        }
    }

    /// Requires media presence, open filesystem admission and no reversible query exclusion.
    /// # Errors
    /// Propagates storage revocation or `MediaAdmissionRequired`. A closed create gate reports
    /// `AccessDenied` only after rechecking media presence.
    pub(crate) fn authorize_create(self) -> DriverResult<()> {
        self.authorize()?;
        if self.state().verification_required() {
            return Err(DriverError::MediaAdmissionRequired);
        }
        if self.state().creates_admitted() {
            Ok(())
        } else {
            self.authorize()?;
            Err(DriverError::AccessDenied)
        }
    }

    /// Observes only media presence; lower final flush is independent of filesystem admission.
    /// # Errors
    /// Returns the revocation cause's failure after any terminal revocation.
    pub(crate) fn authorize(self) -> DriverResult<()> {
        self.revocation()
            .map_or(Ok(()), |revocation| Err(revocation.error()))
    }

    /// Returns the terminal revocation cause, if storage has been revoked.
    pub(crate) fn revocation(self) -> Option<StorageRevocation> {
        StorageRevocation::of(self.state().media())
    }

    /// Final removal or media replacement grants device retirement; surprise removal alone
    /// still awaits the final PnP request routed through this mount.
    pub(crate) fn revocation_permits_retirement(self) -> bool {
        matches!(
            self.state().media(),
            MediaState::Replaced | MediaState::Removed
        )
    }

    /// Serialize PnP and verified replacement while all lower calls are out
    /// of their submission scopes. The callback must not submit storage I/O.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the mounted actor or PnP dispatcher retains the header through publication and the paired APC scope"
        )
    )]
    fn with_media_publication<T>(self, publish: impl FnOnce() -> T) -> T {
        #[cfg(not(test))]
        if unsafe {
            // SAFETY: The caller holds no submission lease and retains the pinned VCB.
            ext4win_stream_begin_media_publication(self.header.as_ptr())
        } == 0
        {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        }
        let result = publish();
        #[cfg(not(test))]
        unsafe {
            // SAFETY: The same thread still owns the drained interval through callback return.
            ext4win_stream_end_media_publication(self.header.as_ptr());
        }
        result
    }

    /// Holds media admission through the return of IoCallDriver on the acquiring thread.
    /// Waits for a running media publication, so the caller must not already hold a lease or
    /// be publishing.
    /// # Errors
    /// The media check after acquisition preserves the revocation cause and drops the lease
    /// on failure. A publication that leaves the medium present admits the submission.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the lease retains submission rundown and the acquiring thread's APC scope until the lower call returns"
        )
    )]
    pub(crate) fn acquire_submission(self) -> DriverResult<StorageSubmissionLease> {
        #[cfg(not(test))]
        if unsafe {
            // SAFETY: Actor or dispatch lifetime retains the volume through rundown acquisition.
            ext4win_stream_begin_submission(self.header.as_ptr())
        } == 0
        {
            KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck();
        }
        let lease = StorageSubmissionLease { access: self };
        self.authorize()?;
        Ok(lease)
    }
}

/// Authority to revoke the verified volume while lower submissions are exclusively excluded.
pub(crate) struct MediaReplacement<'a> {
    /// Admission of the volume whose lower submissions are drained.
    admission: &'a StorageAdmission,
}

impl MediaReplacement<'_> {
    /// Revokes the present medium before the verified association is released.
    pub(crate) fn revoke(self) {
        if !self.admission.replace_media() {
            KernelWideInconsistency::mounted_volume_state_corruption().bugcheck();
        }
    }
}

/// Same-thread APC scope and rundown reference through lower submission.
/// This value must never be deferred or moved to another thread.
#[derive(Debug)]
pub(crate) struct StorageSubmissionLease {
    /// Exact volume admission whose submission reference is held.
    access: VolumeStorageAccess,
}

impl Drop for StorageSubmissionLease {
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the lease must release submission rundown before leaving its thread's critical region"
        )
    )]
    fn drop(&mut self) {
        #[cfg(not(test))]
        unsafe {
            // SAFETY: Construction entered the critical region on this thread. The lease cannot migrate.
            ext4win_stream_end_submission(self.access.header.as_ptr());
        }
        #[cfg(test)]
        let _access = self.access;
    }
}

impl VolumeStream {
    /// Captures storage authority from a pinned mounted volume. Every copy must be used only
    /// while an actor/dispatch lease retains this native stream, and withdrawn before it drops.
    /// # Safety
    ///
    /// The caller must retain this volume at its current address through every capability use.
    #[expect(
        unsafe_code,
        reason = "the caller retains the native volume header and admission allocation for all uses of the captured pointers"
    )]
    pub(crate) unsafe fn storage_access(&self) -> VolumeStorageAccess {
        VolumeStorageAccess {
            state: self.storage.address(),
            #[cfg(not(test))]
            header: self.header,
        }
    }

    /// Reserves the reversible PnP create gate for the sole mounted query-remove operation.
    /// # Safety
    /// The pinned mounted VCB must outlive the returned preparation and all uses of its header.
    /// # Errors
    /// Preserves `DeviceRemoved` or `MediaReplaced` on revocation. A busy gate returns `DeviceBusy`
    /// only after a second media check.
    #[expect(
        unsafe_code,
        reason = "query-removal preparation reaches the pinned volume's native admission state, which only the caller's PnP boundary keeps live"
    )]
    pub(crate) unsafe fn prepare_query_removal(&self) -> DriverResult<QueryRemovalPreparation> {
        let storage = unsafe {
            // SAFETY: The caller retains this pinned volume through the returned preparation.
            self.storage_access()
        };
        storage.authorize()?;
        let acquired = storage.state().prepare_query();
        if !acquired {
            storage.authorize()?;
            return Err(DriverError::DeviceBusy);
        }
        Ok(QueryRemovalPreparation { storage })
    }

    /// Captures removal publication separately from storage observation and submission.
    /// # Safety
    /// The caller must own the mounted device's PnP dispatch boundary and retain this volume
    /// at its current address through every publication under dispatch rundown.
    #[expect(
        unsafe_code,
        reason = "the removal publisher borrows the pinned volume's native admission state for the caller's mounted-device lifetime"
    )]
    pub(crate) unsafe fn storage_removal_publisher(&self) -> StorageRemovalPublisher {
        let access = unsafe {
            // SAFETY: The caller establishes the enclosing mounted-device lifetime above.
            self.storage_access()
        };
        StorageRemovalPublisher { access }
    }

    /// Excludes lower submissions while the actor commits a verified media replacement.
    /// Already-pending lower requests retain their own completion owners.
    /// # Safety
    /// The caller must be the mounted actor and retain this volume at its current address.
    /// # Errors
    /// Returns a storage revocation or the failure to commit the verified association.
    #[expect(
        unsafe_code,
        reason = "the sole actor retains the pinned VCB while borrowing storage access for media replacement"
    )]
    pub(crate) unsafe fn with_media_replacement(
        &self,
        publish: impl FnOnce(MediaReplacement<'_>) -> DriverResult<()>,
    ) -> DriverResult<()> {
        let access = unsafe {
            // SAFETY: The caller retains this pinned volume through the publication.
            self.storage_access()
        };
        access.with_media_publication(|| {
            access.authorize()?;
            publish(MediaReplacement {
                admission: access.state(),
            })
        })
    }
}

#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the volume header pins submission rundown and the publisher resource in native nonpaged storage"
)]
unsafe extern "C" {
    fn ext4win_stream_begin_submission(volume_header: *mut c_void) -> u8;
    fn ext4win_stream_end_submission(volume_header: *mut c_void);
    fn ext4win_stream_begin_media_publication(volume_header: *mut c_void) -> u8;
    fn ext4win_stream_end_media_publication(volume_header: *mut c_void);
}
