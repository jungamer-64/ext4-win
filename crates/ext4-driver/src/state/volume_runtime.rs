//! Mounted profile, bounded epoch leases, mutation coordination, and volume failure state.

use ext4_shared::{Shared, SharedSlot};

mod journal;
mod mmp;
use journal::JournalSchedule;
use mmp::MediaOwnership;
#[cfg(test)]
pub(in crate::state) use mmp::tests as host_mount_fixture;

use core::fmt;
use core::sync::atomic::{AtomicU32, Ordering};

use ext4_core::{
    CommittedEpoch, CompletedMount, FscryptKeyIdentifier, FscryptKeyPresence, MountedProfile,
    MutationCoordinatorState,
};
use wdk_sys::NTSTATUS;

use crate::kernel::cng::CngProvider;
use crate::kernel::fatal::KernelWideInconsistency;
use crate::kernel::io_reliability::{IoReliabilityObservation, IoReliabilityOwner, NativeIoPolicy};
use crate::kernel::status::{DriverError, DriverResult};
use crate::kernel::storage::{MountedStorage, MountedStorageRoute};

/// Volume reliability state after lower-device or checkpoint failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VolumeFailureState {
    /// Reads and journaled mutations remain admitted.
    Operational,
    /// Existing committed data remains readable, but no new mutation may start.
    DegradedReadOnly,
    /// Journal replay or durability is unknown and this runtime must be torn down.
    RecoveryRequired,
    /// An accepted change is visible but its Windows stream projection could not be published.
    CommittedButUnpublished {
        /// Exact Cc/MM status returned to the originating IRP and later operations.
        status: NTSTATUS,
        /// Number of live native stream headers that reached the visible epoch.
        published_streams: usize,
        /// Number of prepared update records not examined after a pre-header-commit failure.
        unexamined_updates: usize,
    },
    /// Cache Manager could not establish dirty-page writeback durability.
    CacheWritebackFailed {
        /// Exact Cc status returned to this and every later mutation or flush.
        status: NTSTATUS,
    },
    /// Lower reads are no longer trustworthy.
    Failed,
}

impl VolumeFailureState {
    /// One-way native projection; exact failures remain owned by the actor.
    fn native_policy(self) -> NativeIoPolicy {
        if self.authorize_mutation().is_ok() {
            NativeIoPolicy::ReadWrite
        } else if self.authorize_read().is_ok() {
            NativeIoPolicy::ReadOnly
        } else {
            NativeIoPolicy::Unavailable
        }
    }
    /// Rejects a new mutation unless the runtime is fully operational.
    /// # Errors
    ///
    /// Returns revoked media ownership, an exact native failure, or volume dismount after degradation.
    pub(crate) fn authorize_mutation(self) -> DriverResult<()> {
        match self {
            Self::Operational => Ok(()),
            Self::DegradedReadOnly | Self::RecoveryRequired | Self::Failed => {
                Err(DriverError::VolumeDismounted)
            }
            Self::CommittedButUnpublished { status, .. }
            | Self::CacheWritebackFailed { status } => {
                Err(DriverError::CacheManagerFailure(status))
            }
        }
    }

    /// Rejects reads only after read reliability itself has been lost.
    /// # Errors
    ///
    /// Returns revoked ownership, an exact native failure, or dismount when reads require recovery.
    pub(crate) fn authorize_read(self) -> DriverResult<()> {
        match self {
            Self::Operational | Self::DegradedReadOnly | Self::CacheWritebackFailed { .. } => {
                Ok(())
            }
            Self::RecoveryRequired | Self::Failed => Err(DriverError::VolumeDismounted),
            Self::CommittedButUnpublished { status, .. } => {
                Err(DriverError::CacheManagerFailure(status))
            }
        }
    }

    /// Moves to a durable-abort read-only state without weakening a stronger prior failure.
    const fn durable_abort(self) -> Self {
        match self {
            Self::Operational => Self::DegradedReadOnly,
            Self::DegradedReadOnly
            | Self::RecoveryRequired
            | Self::CommittedButUnpublished { .. }
            | Self::CacheWritebackFailed { .. }
            | Self::Failed => self,
        }
    }

    /// Moves to recovery-required when commit/abort/data durability is unknown.
    const fn durability_unknown(self) -> Self {
        match self {
            Self::Operational | Self::DegradedReadOnly => Self::RecoveryRequired,
            Self::RecoveryRequired
            | Self::CommittedButUnpublished { .. }
            | Self::CacheWritebackFailed { .. }
            | Self::Failed => self,
        }
    }

    /// Moves to terminal failure once reads cannot be trusted.
    const fn read_unreliable(self) -> Self {
        Self::Failed
    }

    /// Records the exact post-acceptance publication failure as a non-retryable terminal state.
    const fn publication_failed(
        self,
        status: NTSTATUS,
        published_streams: usize,
        unexamined_updates: usize,
    ) -> Self {
        match self {
            Self::Failed => Self::Failed,
            Self::CommittedButUnpublished { .. } => self,
            Self::Operational
            | Self::DegradedReadOnly
            | Self::RecoveryRequired
            | Self::CacheWritebackFailed { .. } => Self::CommittedButUnpublished {
                status,
                published_streams,
                unexamined_updates,
            },
        }
    }

    /// Preserves the first exact Cache Manager writeback failure as terminal mutation authority.
    const fn cache_writeback_failed(self, status: NTSTATUS) -> Self {
        match self {
            Self::Operational | Self::DegradedReadOnly => Self::CacheWritebackFailed { status },
            Self::RecoveryRequired
            | Self::CommittedButUnpublished { .. }
            | Self::CacheWritebackFailed { .. }
            | Self::Failed => self,
        }
    }
}

/// Current immutable epoch; each operation retains the exact version it observed.
#[derive(Debug)]
pub(crate) struct EpochRegistry {
    /// Epoch selected for new operations.
    current: Shared<CommittedEpoch>,
}

impl EpochRegistry {
    /// Fallibly installs the initial mount epoch in shared immutable storage.
    /// # Errors
    ///
    /// Returns an error when storage for the initial immutable epoch cannot be allocated.
    pub(crate) fn try_new(initial: CommittedEpoch) -> DriverResult<Self> {
        let current = Shared::try_new(initial)?;
        Ok(Self { current })
    }

    /// Acquires one operation lease on the current immutable epoch.
    /// # Errors
    ///
    /// Returns insufficient resources when the finite shared-reference budget is exhausted.
    pub(crate) fn acquire_current(&self) -> DriverResult<EpochLease> {
        Ok(EpochLease {
            epoch: self.current.try_acquire()?,
        })
    }

    /// Borrows the current epoch for one non-suspending reactor transition.
    pub(crate) fn current(&self) -> &CommittedEpoch {
        self.current.get()
    }

    /// Reserves uninitialized shared storage for one epoch. The reservation by itself neither
    /// publishes an epoch nor schedules a checkpoint.
    /// # Errors
    /// Returns insufficient resources if the shared allocation cannot be reserved.
    fn reserve_slot(&self) -> DriverResult<EpochPublicationSlot> {
        Ok(EpochPublicationSlot {
            storage: SharedSlot::try_new()?,
        })
    }

    /// Initializes a reserved slot and installs its immutable epoch. This step needs no new
    /// allocation and does not grant publication authority.
    fn publish(&mut self, publication: EpochPublicationSlot, epoch: CommittedEpoch) {
        self.current = publication.initialize(epoch);
    }
}

/// Immutable operation view that keeps the exact observed epoch alive.
#[derive(Debug)]
pub(crate) struct EpochLease {
    /// Shared immutable epoch owner.
    epoch: Shared<CommittedEpoch>,
}

impl EpochLease {
    /// Borrows the immutable epoch retained by this operation.
    pub(crate) fn epoch(&self) -> &CommittedEpoch {
        self.epoch.get()
    }
}

/// Reserved epoch storage. Initializing the slot cannot fail; publication still requires
/// live media ownership and the matching coordinator grant.
pub(crate) struct EpochPublicationSlot {
    /// Uninitialized shared allocation that becomes the published epoch owner.
    storage: SharedSlot<CommittedEpoch>,
}

impl EpochPublicationSlot {
    /// Initializes this uniquely owned reservation and converts it to immutable epoch ownership.
    fn initialize(self, epoch: CommittedEpoch) -> Shared<CommittedEpoch> {
        self.storage.initialize(epoch)
    }
}

impl fmt::Debug for EpochPublicationSlot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EpochPublicationSlot(..)")
    }
}

/// Driver-local mounted runtime split into immutable profile, immutable epochs, and mutable
/// mutation coordination.
#[derive(Debug)]
pub(crate) struct VolumeRuntime {
    /// UUID-specific identity publication independent of inode epochs.
    pub(super) identity: crate::identity::MountedIdentity,
    /// Access authority selected by the mount policy before recovery.
    pub(super) security: Shared<crate::access_authority::VolumeSecurity>,
    /// UUID publication is retained only when a user quota file is mounted.
    pub(super) quotas: Option<Shared<crate::quota_control::Binding>>,
    /// Raw metadata reuse owned by this volume and borrowed only by the sole reactor actor.
    pub(super) metadata_cache: ext4_core::MetadataCache,
    /// Complete Windows name membership belongs only to this mounted actor.
    pub(super) names: crate::namespace::NameIndex,
    /// Immutable feature, geometry, and device identity.
    profile: MountedProfile,
    /// Current immutable epoch owner.
    epochs: EpochRegistry,
    /// Journal cursor, allocation state, and resource versions.
    coordinator: MutationCoordinatorState,
    /// Decides when accepted changes leave memory; only the volume actor consults it.
    journal: JournalSchedule,
    /// Physical media ownership retained independently of journal state.
    ownership: MediaOwnership,
    /// Validated lower-device geometry and completion owner.
    storage: MountedStorage,
    /// Mount admission owner for independently retained CNG algorithm providers.
    crypto: CngProvider,
    /// Current read/write reliability state.
    failure: VolumeFailureState,
    /// Sole publisher of the native observation of `failure`.
    native_reliability: IoReliabilityOwner,
    /// Admitted mutations that are neither accepted nor abandoned.
    active_mutations: Shared<AtomicU32>,
}

impl VolumeRuntime {
    /// Separates one completed mount into the runtime's independent state domains.
    /// # Errors
    ///
    /// Returns an error when the initial epoch registry or mount-scoped CNG providers cannot be
    /// allocated and initialized.
    pub(crate) fn try_new(
        mount: CompletedMount,
        security: ext4_control::SecurityModel,
        storage: MountedStorage,
        catalog: &mut crate::administration::MountDirectory<'_>,
    ) -> DriverResult<Self> {
        let (profile, epoch, coordinator, mmp) = mount.into_parts();
        let uuid = epoch.identity().uuid();
        let identity = catalog.identities.mount(uuid)?;
        let security = Shared::try_new(crate::access_authority::VolumeSecurity::new(security))?;
        let quotas = if profile.has_user_quotas() {
            Some(catalog.quotas.bind(uuid)?)
        } else {
            None
        };
        let mut native_reliability = IoReliabilityOwner::try_new()?;
        native_reliability.publish(
            match profile.access() {
                ext4_core::MediaAccess::ReadWrite => NativeIoPolicy::ReadWrite,
                ext4_core::MediaAccess::ReadOnly => NativeIoPolicy::ReadOnly,
            },
            mmp.as_ref().map(ext4_core::MmpLease::deadline),
        );
        let crypto = CngProvider::try_open()?;
        let metadata_cache = ext4_core::MetadataCache::try_new(&epoch).unwrap_or_default();
        Ok(Self {
            identity,
            security,
            quotas,
            metadata_cache,
            names: crate::namespace::NameIndex::default(),
            profile,
            epochs: EpochRegistry::try_new(epoch)?,
            coordinator,
            journal: JournalSchedule::new(),
            ownership: MediaOwnership::from_mount(mmp),
            storage,
            crypto,
            failure: VolumeFailureState::Operational,
            native_reliability,
            active_mutations: Shared::try_new(AtomicU32::new(0))?,
        })
    }

    /// Immutable mount profile.
    pub(crate) const fn profile(&self) -> &MountedProfile {
        &self.profile
    }

    /// Validated mounted lower devices.
    pub(crate) const fn storage(&self) -> MountedStorageRoute {
        self.storage.route()
    }

    /// Admission owner for leases on the validated CNG providers.
    pub(crate) const fn crypto(&self) -> &CngProvider {
        &self.crypto
    }

    /// Retains a read-only reliability projection before native mount publication.
    /// # Errors
    /// Returns reference-budget exhaustion before installing callbacks.
    pub(crate) fn observe_reliability(&self) -> DriverResult<IoReliabilityObservation> {
        self.native_reliability.observe()
    }

    /// Recomputes the sole native projection from independent reliability and ownership authority.
    fn publish_reliability(&mut self) {
        let policy = if !self.ownership.permits_io() {
            NativeIoPolicy::Unavailable
        } else {
            match (self.failure.native_policy(), self.profile.access()) {
                (NativeIoPolicy::ReadWrite, ext4_core::MediaAccess::ReadOnly) => {
                    NativeIoPolicy::ReadOnly
                }
                (policy, _) => policy,
            }
        };
        self.native_reliability
            .publish(policy, self.ownership.deadline());
    }
    /// Publishes with the authoritative transition in one non-suspending actor step.
    fn set_failure(&mut self, failure: VolumeFailureState) {
        self.failure = failure;
        self.publish_reliability();
    }

    /// Failed journal state does not imply that a physical request still owns work.
    pub(crate) fn session_work_drained(&self) -> bool {
        !self.has_active_mutations() && !self.coordinator.has_pending_trim()
    }

    /// Ends write and renewal authority without clearing recovery or writing a clean MMP record.
    pub(crate) fn abandon_session(&mut self) {
        self.coordinator.revoke_media_ownership();
        self.ownership.abandon();
        self.publish_reliability();
    }

    /// The reactor also joins its independent ownership slot before transferring journal sharing.
    pub(crate) fn finish_abandoned_session(
        &mut self,
    ) -> Option<crate::kernel::storage::ExternalJournalExclusion> {
        if self.ownership.permits_io() || !self.session_work_drained() {
            KernelWideInconsistency::mounted_volume_state_corruption().bugcheck();
        }
        self.storage.take_external_journal_exclusion()
    }

    /// Whether an admitted mutation is neither accepted nor abandoned.
    pub(crate) fn has_active_mutations(&self) -> bool {
        self.active_mutations.get().load(Ordering::Acquire) != 0
    }

    /// Whether all mutation, checkpoint and discard owners have drained.
    pub(crate) fn publication_is_idle(&self) -> bool {
        !self.has_active_mutations()
            && self.coordinator.publication_is_idle()
            && !self.coordinator.has_pending_trim()
    }

    /// Observes discard admission without waiting for unrelated provisional mutation work.
    /// # Errors
    /// Rejects revoked ownership, failed write admission or a read-only profile. An occupied
    /// publication lane or an outstanding discard returns `Ok(false)` instead.
    pub(crate) fn trim_ready(&self) -> DriverResult<bool> {
        self.authorize_ownership()?;
        self.failure.authorize_mutation()?;
        if self.profile.access() == ext4_core::MediaAccess::ReadOnly {
            return Err(ext4_core::Error::ReadOnlyFilesystem.into());
        }
        Ok(self.coordinator.publication_is_idle() && !self.coordinator.has_pending_trim())
    }
    /// Acquires only the ranges selected by the exact current checkpointed epoch.
    /// # Errors
    /// Returns media revocation, stale selection, read-only policy or pre-effect allocation failure.
    pub(crate) fn reserve_trim(
        &mut self,
        selection: ext4_core::TrimSelection,
    ) -> DriverResult<ext4_core::TrimAdmission> {
        self.authorize_ownership()?;
        self.failure.authorize_mutation()?;
        Ok(selection.reserve(&mut self.coordinator, self.epochs.current())?)
    }
    /// Retires completed physical ownership independently of the session's current I/O permissions.
    /// # Errors
    /// A foreign native completion retains both owners and cannot release another reservation.
    pub(crate) fn complete_trim(
        &mut self,
        pending: ext4_core::PendingTrim,
        completion: ext4_core::TrimCompletion,
    ) -> Result<ext4_core::TrimBatchResult, ext4_core::TrimCompletionMismatch> {
        pending.complete(&mut self.coordinator, completion)
    }

    /// Acquires one current immutable epoch for a read or resolve operation.
    /// # Errors
    ///
    /// Propagates media read refusal or exhaustion of the current epoch's shared-reference count.
    pub(crate) fn acquire_epoch(&mut self) -> DriverResult<EpochLease> {
        self.authorize_media_read()?;
        self.epochs.acquire_current()
    }

    /// Requires current ownership and read reliability without acquiring another epoch lease.
    /// # Errors
    /// Returns revoked ownership or terminal read failure; verification never resets either.
    pub(crate) fn authorize_media_read(&self) -> DriverResult<()> {
        self.authorize_ownership()?;
        self.failure.authorize_read()
    }

    /// Current epoch for one non-suspending projection.
    pub(crate) fn current_epoch(&self) -> &CommittedEpoch {
        self.epochs.current()
    }

    /// Combines read reliability admission with current metadata and dependency versions.
    /// # Errors
    /// Returns the authoritative volume failure or a mismatched coordinator publication.
    pub(crate) fn committed_read<'state>(
        &'state self,
        cache: &'state mut ext4_core::MetadataCache,
    ) -> DriverResult<ext4_core::CommittedReadContext<'state>> {
        self.authorize_ownership()?;
        self.failure.authorize_read()?;
        Ok(self
            .coordinator
            .read_context(cache.access(self.epochs.current()))?)
    }

    /// Binds native handle preparation to one read-only, leased publication.
    /// # Errors
    /// Rejects unreliable storage or an epoch that is not the current read-only publication.
    pub(crate) fn committed_open_context<'cache>(
        &'cache self,
        cache: ext4_core::MetadataCacheAccess<'cache>,
    ) -> DriverResult<ext4_core::CommittedOpenContext<'cache>> {
        self.authorize_media_read()?;
        Ok(self.coordinator.committed_open_context(cache)?)
    }

    /// Captures provisional staging admission independently of native per-handle state.
    /// # Errors
    /// Returns media revocation, unreliable writes or a stale/foreign epoch before staging starts.
    pub(crate) fn mutation_context<'cache>(
        &self,
        cache: ext4_core::MetadataCacheAccess<'cache>,
    ) -> DriverResult<ext4_core::MutationResolveContext<'cache, '_>> {
        self.authorize_ownership()?;
        self.failure.authorize_mutation()?;
        Ok(self.coordinator.mutation_context(cache)?)
    }

    /// Mutation coordinator under reactor-issued intent capability.
    pub(crate) const fn coordinator(&self) -> &MutationCoordinatorState {
        &self.coordinator
    }

    /// Allocates one stable FIFO mutation ticket before resolve begins.
    /// # Errors
    ///
    /// Returns an error when mutations are no longer authorized or ticket allocation overflows.
    pub(crate) fn admit_mutation(&mut self) -> DriverResult<(u64, MutationActivityLease)> {
        self.authorize_ownership()?;
        self.authorize_media_write()?;
        self.admit_key_change()
    }

    /// Checks media policy and reliability without granting ext4-session ownership.
    /// Raw writes use this only after the mounted lifecycle grants the exact lock owner.
    /// # Errors
    /// Returns write protection or the authoritative write-reliability failure.
    pub(crate) fn authorize_media_write(&self) -> DriverResult<()> {
        self.failure.authorize_mutation()?;
        match self.profile.access() {
            ext4_core::MediaAccess::ReadWrite => Ok(()),
            ext4_core::MediaAccess::ReadOnly => Err(ext4_core::Error::ReadOnlyFilesystem.into()),
        }
    }

    /// Admits mount-local key publication without granting any media write authority.
    /// # Errors
    /// Returns unhealthy volume state or finite operation-accounting exhaustion.
    pub(crate) fn admit_key_change(&mut self) -> DriverResult<(u64, MutationActivityLease)> {
        self.authorize_ownership()?;
        self.failure.authorize_mutation()?;
        self.ticket_and_activity()
    }

    /// Accounts native cache work independently of its caller without allocating an ext4 ticket.
    /// # Errors
    /// Refuses revoked ownership, an unreliable session or exhausted activity accounting.
    pub(super) fn retain_dismount_work(&self) -> DriverResult<MutationActivityLease> {
        self.authorize_ownership()?;
        self.authorize_durability()?;
        MutationActivityLease::acquire(&self.active_mutations)
    }

    /// Retains close-drain accounting for handle publication without media-write authority.
    /// # Errors
    /// Rejects a writable mount, unreadable media or exhausted lifetime accounting.
    pub(crate) fn admit_read_only_open(&mut self) -> DriverResult<(u64, MutationActivityLease)> {
        self.authorize_media_read()?;
        if self.profile.access() != ext4_core::MediaAccess::ReadOnly {
            return Err(DriverError::InternalInvariantViolation);
        }
        self.ticket_and_activity()
    }

    /// Joins the coordinator's ticket order without admitting any mutation.
    /// The existing read IRP and handle lane still own completion and cleanup.
    /// # Errors
    /// Refuses unreadable media, revoked ownership or ticket exhaustion.
    pub(super) fn read_retry_ticket(&mut self) -> DriverResult<u64> {
        self.authorize_media_read()?;
        Ok(self.coordinator.admit_mutation()?)
    }

    /// Assigns FIFO identity and a close-drain reference, but no staging or media rights.
    /// # Errors
    /// Rejects exhausted activity or ticket counters and revoked session ownership.
    fn ticket_and_activity(&mut self) -> DriverResult<(u64, MutationActivityLease)> {
        let activity = MutationActivityLease::acquire(&self.active_mutations)?;
        let ticket = self
            .coordinator
            .admit_mutation()
            .map_err(DriverError::from)?;
        Ok((ticket, activity))
    }

    /// Reserves storage for the epoch of one mutation or key change before it has any effect.
    /// # Errors
    /// Rejects lost ownership and an unreliable volume. The shared allocation can also fail.
    pub(crate) fn reserve_epoch_publication(&self) -> DriverResult<EpochPublicationSlot> {
        self.authorize_ownership()?;
        self.failure.authorize_mutation()?;
        self.epochs.reserve_slot()
    }

    /// Resolves a mount-local insertion against the current key authority.
    /// # Errors
    /// Propagates ownership and mutation admission errors, a stale epoch, a duplicate identifier
    /// or failure to allocate the proposed snapshot.
    pub(crate) fn resolve_key_addition(
        &self,
        ticket: u64,
        key: ext4_core::FscryptMasterKey,
    ) -> DriverResult<ext4_core::ResolvedKeyChange> {
        self.authorize_ownership()?;
        self.failure.authorize_mutation()?;
        Ok(ext4_core::ResolvedKeyChange::add(
            self.epochs.current(),
            &self.coordinator,
            ticket,
            key,
        )?)
    }

    /// Resolves mount-local removal without touching filesystem storage.
    /// # Errors
    /// Propagates ownership and mutation admission errors, a stale key epoch or failure to allocate
    /// the proposed snapshot. The identifier may already be absent.
    pub(crate) fn resolve_key_removal(
        &self,
        ticket: u64,
        identifier: FscryptKeyIdentifier,
    ) -> DriverResult<ext4_core::ResolvedKeyChange> {
        self.authorize_ownership()?;
        self.failure.authorize_mutation()?;
        Ok(ext4_core::ResolvedKeyChange::remove(
            self.epochs.current(),
            &self.coordinator,
            ticket,
            identifier,
        )?)
    }

    /// Converts successful scheduler intent arbitration into this mount's capability.
    pub(crate) fn grant_intent(&mut self, ticket: u64) -> ext4_core::MutationLease {
        self.coordinator.grant_intent(ticket)
    }

    /// Samples the monotonic clock only for a physically protected session.
    /// # Errors
    /// Returns revoked, expired or finally consumed ownership independently of reliability.
    fn authorize_ownership(&self) -> DriverResult<()> {
        let millis = self
            .ownership
            .deadline()
            .map_or(0, |_deadline| crate::kernel::time::monotonic_millis());
        self.ownership.authorize(ext4_core::MmpTime::new(millis, 0))
    }
    /// Retires every core grant before native observers can admit another callback.
    /// Dropping physical authority cannot issue a clean marker against a replacement owner.
    fn revoke_media_ownership(&mut self) {
        self.fail_mmp(ext4_core::Error::MmpOwnershipLost);
    }
    /// Observes expiration at each mounted actor callback, including cache-only work.
    pub(crate) fn observe_media_ownership(&mut self) {
        if self.authorize_ownership() == Err(ext4_core::Error::MmpOwnershipLost.into()) {
            self.revoke_media_ownership();
        }
    }
    /// Revalidates issued grants at publication and immediately before lower submission.
    /// # Errors
    /// An expired lease revokes this session; later completions cannot restore it.
    pub(crate) fn require_media_ownership(&mut self) -> DriverResult<()> {
        self.observe_media_ownership();
        self.authorize_ownership()
    }
    /// Observes the next heartbeat or outstanding record-operation deadline for the actor timer.
    #[cfg(not(test))]
    pub(crate) fn mmp_wakeup(&self) -> Option<ext4_core::MmpDeadline> {
        self.ownership.wakeup()
    }
    /// Starts only a due renewal or a filesystem-close-authorized release.
    /// # Errors
    /// Records terminal ownership failure before returning a failed handoff.
    #[cfg(not(test))]
    pub(crate) fn start_mmp_action(&mut self) -> DriverResult<Option<ext4_core::MmpOperation>> {
        if self.ownership.wakeup().is_none() {
            return Ok(None);
        }
        let now = ext4_core::MmpTime::new(crate::kernel::time::monotonic_millis(), 0);
        match self.ownership.next_action(now) {
            Ok(operation) => {
                self.publish_reliability();
                Ok(operation)
            }
            Err(error) => {
                self.fail_mmp(error);
                Err(error.into())
            }
        }
    }
    /// Accepts the completed child before publishing its next deadline to native callbacks.
    /// # Errors
    /// A late or revoked child cannot restore the retired coordinator or native permissions.
    pub(crate) fn complete_mmp_action(
        &mut self,
        completion: ext4_core::MmpCompletion,
    ) -> DriverResult<()> {
        let now = ext4_core::MmpTime::new(crate::kernel::time::monotonic_millis(), 0);
        if let Err(error) = self.ownership.complete(completion, now) {
            self.fail_mmp(error);
            return Err(error.into());
        }
        if self.ownership.close_ready() == Ok(true) {
            self.coordinator.revoke_media_ownership();
        }
        self.publish_reliability();
        Ok(())
    }
    /// Transfers the filesystem's completed close protocol into the final record-release handoff.
    /// # Errors
    /// Returns a terminal or duplicate close error without requesting another physical release.
    pub(crate) fn request_mmp_close(
        &mut self,
        durability: ext4_core::CleanCloseDurability,
    ) -> DriverResult<()> {
        self.ownership
            .request_close(durability)
            .map_err(|(error, _durability)| error)?;
        self.coordinator.revoke_media_ownership();
        self.publish_reliability();
        Ok(())
    }
    /// Readiness for the native close, retaining terminal failure separately from a pending release.
    /// # Errors
    /// Returns the first ownership failure while a close acknowledgment is pending.
    pub(crate) fn mmp_close_ready(&self) -> DriverResult<bool> {
        self.ownership.close_ready()
    }
    /// Consumes final durability and transfers journal sharing to passive close ownership.
    /// Copied routes retain their device reference; ext4 I/O remains revoked after this handoff.
    /// # Errors
    /// Rejects premature, duplicate or failed close completion.
    pub(crate) fn finish_mmp_close(
        &mut self,
    ) -> DriverResult<Option<crate::kernel::storage::ExternalJournalExclusion>> {
        let _durability = self.ownership.finish_close()?;
        self.publish_reliability();
        Ok(self.storage.take_external_journal_exclusion())
    }

    /// Retains a rejected handle close while the ended filesystem session stays revoked.
    pub(crate) fn retain_external_journal_exclusion(
        &mut self,
        exclusion: crate::kernel::storage::ExternalJournalExclusion,
    ) {
        self.storage.retain_external_journal_exclusion(exclusion);
    }
    /// Observes a failed, uncertain or expired physical ownership operation without retrying it.
    pub(crate) fn fail_mmp(&mut self, reason: ext4_core::Error) {
        self.coordinator.revoke_media_ownership();
        self.ownership.revoke(reason);
        self.publish_reliability();
    }

    /// Revocation is an expected external transition; mismatched internal grants remain fatal.
    fn reject_publication(&mut self, error: ext4_core::Error) -> ext4_core::Error {
        if error != ext4_core::Error::MmpOwnershipLost {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
        self.revoke_media_ownership();
        error
    }

    /// Requires a healthy runtime before a flush can claim journal durability.
    /// # Errors
    ///
    /// Returns the same terminal status observed by mutation admission.
    pub(crate) fn authorize_durability(&self) -> DriverResult<()> {
        self.authorize_ownership()?;
        self.failure.authorize_mutation()
    }

    /// Refuses new mutations because this mount can no longer reclaim an orphan inode. The
    /// journal keeps working, since the changes accepted before are still sound.
    pub(crate) fn record_abandoned_reclaim(&mut self) {
        self.set_failure(self.failure.durable_abort());
    }

    /// Moves a confirmed durable abort into read-only state.
    pub(crate) fn record_durable_abort(&mut self) {
        self.journal = JournalSchedule::Halted;
        self.set_failure(self.failure.durable_abort());
    }

    /// Marks commit/abort/data effects as unknown and requires a fresh replay mount.
    pub(crate) fn record_durability_unknown(&mut self) {
        self.journal = JournalSchedule::Halted;
        self.set_failure(self.failure.durability_unknown());
    }

    /// Marks lower reads untrustworthy.
    pub(crate) fn record_read_unreliable(&mut self) {
        self.journal = JournalSchedule::Halted;
        self.set_failure(self.failure.read_unreliable());
    }

    /// A replacement medium invalidates every prepared grant and native cache admission.
    /// Physical ownership is revoked without issuing a clean marker to the replacement medium.
    pub(crate) fn record_media_changed(&mut self) {
        self.revoke_media_ownership();
        self.record_read_unreliable();
    }

    /// Records an exact post-acceptance Cc/MM publication failure and stream progress.
    pub(crate) fn record_publication_failure(
        &mut self,
        status: NTSTATUS,
        published_streams: usize,
        unexamined_updates: usize,
    ) {
        self.set_failure(self.failure.publication_failed(
            status,
            published_streams,
            unexamined_updates,
        ));
    }

    /// Records the exact dirty-page writeback failure returned by Cache Manager.
    pub(crate) fn record_cache_writeback_failure(&mut self, status: NTSTATUS) {
        self.set_failure(self.failure.cache_writeback_failed(status));
    }

    /// Current volume identity from the selected immutable epoch.
    pub(crate) fn identity(&self) -> ext4_core::VolumeIdentity {
        self.current_epoch().identity()
    }

    /// Current fscrypt key presence from the immutable epoch.
    pub(crate) fn fscrypt_key_presence(
        &self,
        identifier: FscryptKeyIdentifier,
    ) -> FscryptKeyPresence {
        self.current_epoch().fscrypt_key_presence(identifier)
    }
}

/// One admitted mutation that keeps its activity counter alive through every terminal path.
#[derive(Debug)]
pub(crate) struct MutationActivityLease {
    /// Shared mutation-count owner retained independently from the runtime field.
    active: Shared<AtomicU32>,
}

impl MutationActivityLease {
    /// Increments the logical activity budget and returns its release authority.
    /// # Errors
    ///
    /// Returns insufficient resources when the finite mutation count is exhausted.
    fn acquire(active: &Shared<AtomicU32>) -> DriverResult<Self> {
        let lease = active.try_acquire()?;
        lease
            .get()
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(1)
            })
            .map_err(|_| DriverError::InsufficientResources)?;
        Ok(Self { active: lease })
    }
}

impl Drop for MutationActivityLease {
    fn drop(&mut self) {
        let previous = self.active.get().fetch_sub(1, Ordering::AcqRel);
        if previous == 0 {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::VolumeFailureState;

    #[test]
    fn volume_failure_transitions_are_monotonic() {
        for failure in [
            VolumeFailureState::Operational,
            VolumeFailureState::DegradedReadOnly,
            VolumeFailureState::RecoveryRequired,
            VolumeFailureState::Failed,
            VolumeFailureState::CommittedButUnpublished {
                status: wdk_sys::STATUS_IO_DEVICE_ERROR,
                published_streams: 1,
                unexamined_updates: 2,
            },
            VolumeFailureState::CacheWritebackFailed {
                status: wdk_sys::STATUS_IO_DEVICE_ERROR,
            },
        ] {
            assert_eq!(
                failure.native_policy().permits(false),
                failure.authorize_read().is_ok()
            );
            assert_eq!(
                failure.native_policy().permits(true),
                failure.authorize_mutation().is_ok()
            );
        }
        let publication_status = wdk_sys::STATUS_IO_DEVICE_ERROR;
        assert_eq!(
            VolumeFailureState::Operational.durable_abort(),
            VolumeFailureState::DegradedReadOnly
        );
        assert_eq!(
            VolumeFailureState::DegradedReadOnly.durability_unknown(),
            VolumeFailureState::RecoveryRequired
        );
        assert_eq!(
            VolumeFailureState::RecoveryRequired.durable_abort(),
            VolumeFailureState::RecoveryRequired
        );
        assert_eq!(
            VolumeFailureState::Operational.read_unreliable(),
            VolumeFailureState::Failed
        );
        let publication =
            VolumeFailureState::Operational.publication_failed(publication_status, 2, 1);
        assert_eq!(
            publication.authorize_mutation(),
            Err(crate::kernel::status::DriverError::CacheManagerFailure(
                publication_status
            ))
        );
        assert_eq!(publication.durable_abort(), publication);
        assert_eq!(publication.durability_unknown(), publication);
        assert_eq!(
            publication.publication_failed(wdk_sys::STATUS_INSUFFICIENT_RESOURCES, 0, 3),
            publication
        );
        let writeback = VolumeFailureState::Operational.cache_writeback_failed(publication_status);
        assert_eq!(writeback.authorize_read(), Ok(()));
        assert_eq!(
            writeback.authorize_mutation(),
            Err(crate::kernel::status::DriverError::CacheManagerFailure(
                publication_status
            ))
        );
        assert_eq!(
            writeback.cache_writeback_failed(wdk_sys::STATUS_INSUFFICIENT_RESOURCES),
            writeback
        );
        assert_eq!(writeback.durability_unknown(), writeback);
        assert_eq!(
            writeback.publication_failed(wdk_sys::STATUS_INSUFFICIENT_RESOURCES, 4, 2),
            VolumeFailureState::CommittedButUnpublished {
                status: wdk_sys::STATUS_INSUFFICIENT_RESOURCES,
                published_streams: 4,
                unexamined_updates: 2,
            }
        );
    }
}
