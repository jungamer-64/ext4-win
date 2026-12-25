//! Mounted profile, bounded epoch leases, mutation coordination, and volume failure state.

use ext4_shared::{Shared, SharedSlot};

mod mmp;
use mmp::MediaOwnership;
#[cfg(test)]
pub(in crate::state) use mmp::tests as host_mount_fixture;

use core::fmt;
use core::sync::atomic::{AtomicU32, Ordering};

use ext4_core::{
    CheckpointOperation, CheckpointPublication, CommittedEpoch, CompletedMount, DurableMutation,
    EpochSequence, FscryptKeyIdentifier, FscryptKeyPresence, MountedProfile,
    MutationCoordinatorState, PublishedMutation, VisibilityLease,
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
    /// Ext4 commit is durable but its Windows stream projection could not be published.
    CommittedButUnpublished {
        /// Exact Cc/MM status returned to the committing IRP and later operations.
        status: NTSTATUS,
        /// Number of live native stream headers that reached the durable epoch.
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

    /// Records the exact post-commit publication failure as a non-retryable terminal state.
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

    /// Reserves both durable and checkpoint epoch allocations before any lower write is issued.
    /// # Errors
    ///
    /// Returns insufficient resources when either stable allocation fails.
    pub(crate) fn reserve_publication(&self) -> DriverResult<EpochPublicationSlots> {
        Ok(EpochPublicationSlots {
            durable: self.reserve_slot()?,
            checkpoint: self.reserve_slot()?,
        })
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

/// Pair of epoch slots reserved before a commit can issue its first lower write.
#[derive(Debug)]
pub(crate) struct EpochPublicationSlots {
    /// Durable overlay epoch slot.
    durable: EpochPublicationSlot,
    /// Overlay-free checkpoint epoch slot.
    checkpoint: EpochPublicationSlot,
}

impl EpochPublicationSlots {
    /// Separates the slots so durable and checkpoint publication remain independent.
    pub(crate) fn into_parts(self) -> (EpochPublicationSlot, EpochPublicationSlot) {
        (self.durable, self.checkpoint)
    }
}

/// Admission lifetime of a published, unissued home checkpoint.
#[derive(Debug, Default)]
enum HomeSchedule {
    /// No appendable checkpoint has been offered.
    #[default]
    Idle,
    /// The first publication fixes the deadline for all successors.
    Collecting {
        /// Boot-relative end of the interval.
        deadline_ms: u64,
    },
    /// Recheck parked checkpoint owners after the actor releases its borrows.
    Closing,
    /// A drain cannot be reopened by a previously granted append.
    Draining,
}

impl HomeSchedule {
    /// Cap the time a burst of independently durable updates can defer home I/O.
    /// A durability barrier closes the group without waiting for this timer.
    const COLLECTION_MS: u64 = 100;

    /// One deadline per group, including when a successor is already writing at expiry.
    fn offer(&mut self, now_ms: u64) {
        if matches!(self, Self::Idle) {
            *self = Self::Collecting {
                deadline_ms: now_ms.saturating_add(Self::COLLECTION_MS),
            };
        }
    }

    fn seal(&mut self) {
        if matches!(self, Self::Collecting { .. }) {
            *self = Self::Closing;
        }
    }

    fn collecting(&self) -> bool {
        matches!(self, Self::Collecting { .. })
    }

    /// Zero requests a single wait-queue rescan after the actor borrow ends.
    /// A granted append retains exclusive access until publication or abort.
    fn poll(&mut self, now: impl FnOnce() -> u64) -> Option<u64> {
        match *self {
            Self::Idle | Self::Draining => return None,
            Self::Collecting { deadline_ms } => {
                let remaining = deadline_ms.saturating_sub(now());
                if remaining != 0 {
                    return Some(remaining);
                }
            }
            Self::Closing => {}
        }
        *self = Self::Draining;
        Some(0)
    }
}

/// Driver-local mounted runtime split into immutable profile, immutable epochs, and mutable
/// mutation coordination.
#[derive(Debug)]
pub(crate) struct VolumeRuntime {
    /// UUID-specific identity publication independent of inode epochs.
    pub(super) identity: crate::identity::MountedIdentity,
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
    /// Only the sole volume actor may extend or seal this home write set.
    homes: HomeSchedule,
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
    /// Mutations admitted before closing and not yet fully checkpointed or abandoned.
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
        storage: MountedStorage,
        catalog: &mut crate::administration::MountDirectory<'_>,
    ) -> DriverResult<Self> {
        let (profile, epoch, coordinator, mmp) = mount.into_parts();
        let uuid = epoch.identity().uuid();
        let identity = catalog.identities.mount(uuid)?;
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
            quotas,
            metadata_cache,
            names: crate::namespace::NameIndex::default(),
            profile,
            epochs: EpochRegistry::try_new(epoch)?,
            coordinator,
            homes: HomeSchedule::Idle,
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
        self.active_mutations.get().load(Ordering::Acquire) == 0
            && !self.coordinator.has_pending_trim()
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

    /// A flush orders committed work. Provisional native cache work can
    /// itself need a flush and participates only in a full session drain.
    pub(super) fn journal_is_idle(&self) -> bool {
        self.coordinator.publication_is_idle()
    }

    /// Whether all mutation, checkpoint and discard owners have drained.
    pub(crate) fn publication_is_idle(&self) -> bool {
        self.active_mutations.get().load(Ordering::Acquire) == 0
            && self.journal_is_idle()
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

    /// Mutation coordinator under reactor-issued intent/commit capability.
    pub(crate) const fn coordinator(&self) -> &MutationCoordinatorState {
        &self.coordinator
    }

    /// Prepares the actual output receiver under the coordinator's accepted commit grant.
    /// # Errors
    /// Returns a mismatched output or core version, serialization, or allocation failure before writes.
    pub(crate) fn prepare_mutation_commit(
        &mut self,
        reserved: ext4_core::ReservedMutation,
        commit: ext4_core::CommitLease,
        retained: Option<&ext4_core::RetainedLinkIdentity>,
    ) -> Result<ext4_core::CommitReadyMutation, ext4_core::Error> {
        if let Some(origin) = retained {
            reserved.prepare_retained_commit(
                commit,
                &mut self.coordinator,
                self.epochs.current(),
                &mut self.metadata_cache,
                origin,
            )
        } else {
            reserved.prepare_ordinary_commit(
                commit,
                &mut self.coordinator,
                self.epochs.current(),
                &mut self.metadata_cache,
            )
        }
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

    /// Mutable coordinator used only by consuming visibility/checkpoint publication.
    fn coordinator_mut(&mut self) -> &mut MutationCoordinatorState {
        &mut self.coordinator
    }

    /// Reserves both post-commit epoch slots while allocation failure remains harmless.
    /// # Errors
    ///
    /// Returns an error when mutations are not authorized or stable epoch storage cannot be
    /// allocated.
    pub(crate) fn reserve_epoch_publication(&mut self) -> DriverResult<EpochPublicationSlots> {
        self.authorize_ownership()?;
        self.failure.authorize_mutation()?;
        self.epochs.reserve_publication()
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

    /// Prepares the key epoch while both scheduler grants remain exclusively held.
    /// # Errors
    /// Rejects a mismatched commit grant, stale keys or epoch, or a pending checkpoint. Preparing
    /// the successor can also fail before publication.
    pub(crate) fn prepare_key_change(
        &mut self,
        change: ext4_core::ReservedKeyChange,
        commit: ext4_core::CommitLease,
    ) -> DriverResult<ext4_core::PreparedKeyChange> {
        Ok(change.prepare(commit, &mut self.coordinator, self.epochs.current())?)
    }

    /// Retires unpublished secret storage; a fenced coordinator already retired its grants.
    pub(crate) fn abort_key_change(&mut self, change: ext4_core::PreparedKeyChange) {
        if let Err((error, _change)) = change.abort(&mut self.coordinator) {
            self.reject_publication(error);
        }
    }

    /// Reserves storage for a key-only epoch. Unlike a journaled mutation, this change needs
    /// no second slot for a home checkpoint.
    /// # Errors
    /// Rejects lost ownership or a failed mutation admission before reserving the slot.
    /// The shared allocation can also fail.
    pub(crate) fn reserve_key_publication(&self) -> DriverResult<EpochPublicationSlot> {
        self.authorize_ownership()?;
        self.failure.authorize_mutation()?;
        self.epochs.reserve_slot()
    }

    /// Publishes mount keys only while this session still owns its media observation.
    /// # Errors
    /// Returns revoked ownership before changing the visible key snapshot.
    pub(crate) fn publish_keys(
        &mut self,
        change: ext4_core::PreparedKeyChange,
        visibility: VisibilityLease,
        slot: EpochPublicationSlot,
    ) -> DriverResult<()> {
        self.require_media_ownership()?;
        let epoch = match change.publish(visibility, &mut self.coordinator) {
            Ok(epoch) => epoch,
            Err((error, _change)) => return Err(self.reject_publication(error).into()),
        };
        self.metadata_cache.publish(&epoch);
        self.names.publish(crate::namespace::NameChange::Invalidate);
        self.epochs.publish(slot, epoch);
        Ok(())
    }

    /// Converts successful scheduler intent arbitration into this mount's capability.
    pub(crate) fn grant_intent(&mut self, ticket: u64) -> ext4_core::MutationLease {
        self.coordinator.grant_intent(ticket)
    }

    /// Attempts a commit grant while retaining volume failure separately from contention.
    /// # Errors
    ///
    /// Propagates ownership, mutation and coordinator admission failures, including exhausted claim
    /// identities. An occupied lane returns `Ok(None)` without replacing the existing grant.
    pub(crate) fn acquire_commit(
        &mut self,
        ticket: u64,
        candidate: Option<&ext4_core::ReservedMutation>,
    ) -> DriverResult<Option<ext4_core::CommitLease>> {
        self.authorize_ownership()?;
        self.failure.authorize_mutation()?;
        if self.homes.collecting() {
            if let Some(reserved) = candidate
                && let Some(grant) =
                    reserved.acquire_append(&mut self.coordinator, self.epochs.current())?
            {
                return Ok(Some(grant));
            }
            self.homes.seal();
            return Ok(None);
        }
        Ok(self.coordinator.acquire_commit(ticket)?)
    }

    /// Revokes a grant that has not been consumed by core preparation.
    pub(crate) fn abandon_commit(&mut self, acquisition: ext4_core::CommitAcquisition) {
        self.coordinator.revoke_unprepared_commit(acquisition);
    }

    /// Grants the short visibility swap independently of checkpoint I/O.
    /// # Errors
    /// Rejects revoked ownership separately from ordinary visibility contention.
    pub(crate) fn try_grant_visibility(
        &mut self,
        ticket: u64,
    ) -> DriverResult<Option<VisibilityLease>> {
        self.authorize_ownership()?;
        Ok(self.coordinator.acquire_visibility(ticket))
    }

    /// Grants the detached checkpoint operation after durable visibility publication.
    /// # Errors
    /// Rejects revoked ownership separately from an occupied checkpoint lane.
    pub(crate) fn try_grant_checkpoint(
        &mut self,
        epoch: EpochSequence,
    ) -> DriverResult<Option<ext4_core::CheckpointLease>> {
        // A failed append can leave its consumed claim in the journal.
        // Never strand the preceding checkpoint behind an unrecoverable claim.
        self.authorize_durability()?;
        if self.homes.collecting() {
            return Ok(None);
        }
        Ok(self.coordinator.acquire_checkpoint(epoch))
    }

    /// Called only for an independently acknowledged terminal request. Other
    /// publications keep their checkpoint owner until home durability.
    pub(super) fn offer_checkpoint(&mut self) {
        if self
            .coordinator
            .checkpoint_can_extend(self.epochs.current())
        {
            self.homes.offer(crate::kernel::time::monotonic_millis());
        } else {
            self.homes.seal();
        }
    }

    pub(super) fn seal_checkpoint(&mut self) {
        self.homes.seal();
    }

    #[cfg(not(test))]
    pub(super) fn checkpoint_wait(&mut self) -> Option<u64> {
        self.homes.poll(crate::kernel::time::monotonic_millis)
    }

    /// Allocation-free durable epoch publication after a matching visibility grant.
    /// # Errors
    /// Returns revoked ownership while retaining the last visible epoch for teardown.
    pub(crate) fn publish_durable(
        &mut self,
        mutation: DurableMutation,
        visibility: VisibilityLease,
        durable_slot: EpochPublicationSlot,
        checkpoint_slot: EpochPublicationSlot,
    ) -> DriverResult<PendingCheckpoint> {
        self.require_media_ownership()?;
        let published = match mutation.publish(visibility, self.coordinator_mut()) {
            Ok(published) => published,
            Err((error, _mutation)) => return Err(self.reject_publication(error).into()),
        };
        Ok(self.install_durable_epoch(published, durable_slot, checkpoint_slot))
    }

    /// Installs the core-published overlay and returns its separately reserved home work.
    ///
    /// Neither native stream projection nor request completion may precede this actor swap.
    fn install_durable_epoch(
        &mut self,
        published: PublishedMutation,
        durable_slot: EpochPublicationSlot,
        checkpoint_slot: EpochPublicationSlot,
    ) -> PendingCheckpoint {
        let (epoch, checkpoint) = published.into_parts();
        let sequence = epoch.sequence();
        self.metadata_cache.publish(&epoch);
        self.epochs.publish(durable_slot, epoch);
        PendingCheckpoint {
            epoch: sequence,
            operation: checkpoint,
            publication: checkpoint_slot,
        }
    }

    /// Installs the retained result's epoch through the same actor transition as ordinary I/O.
    /// # Errors
    ///
    /// Returns the exact durable owner if media or coordinator visibility is refused.
    #[expect(
        clippy::result_large_err,
        reason = "visibility refusal returns existing durable ownership before the actor fences the mount"
    )]
    pub(super) fn publish_retained_epoch(
        &mut self,
        mutation: ext4_core::DurableRetainedMutation,
        visibility: VisibilityLease,
        durable: EpochPublicationSlot,
        checkpoint: EpochPublicationSlot,
    ) -> Result<
        (PendingCheckpoint, ext4_core::RetainedNode),
        (DriverError, ext4_core::DurableRetainedMutation),
    > {
        if let Err(error) = self.require_media_ownership() {
            return Err((error, mutation));
        }
        let (published, file) = match mutation.publish(visibility, self.coordinator_mut()) {
            Ok(output) => output,
            Err((error, mutation)) => {
                return Err((self.reject_publication(error).into(), mutation));
            }
        };
        Ok((
            self.install_durable_epoch(published, durable, checkpoint),
            file,
        ))
    }

    /// Installs a completed overlay-free checkpoint and releases journal space.
    /// # Errors
    /// Returns ownership loss without restoring the fenced journal cursor.
    pub(crate) fn publish_checkpoint(
        &mut self,
        durability: CheckpointPublication,
        publication: EpochPublicationSlot,
    ) -> DriverResult<()> {
        self.require_media_ownership()?;
        let checkpointed = match durability.publish(self.coordinator_mut()) {
            Ok(epoch) => epoch,
            Err((error, _durability)) => return Err(self.reject_publication(error).into()),
        };
        self.metadata_cache.publish(&checkpointed);
        self.epochs.publish(publication, checkpointed);
        self.homes = HomeSchedule::Idle;
        Ok(())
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

    /// Moves a confirmed durable abort into read-only state.
    pub(crate) fn record_durable_abort(&mut self) {
        self.set_failure(self.failure.durable_abort());
    }

    /// Marks commit/abort/data effects as unknown and requires a fresh replay mount.
    pub(crate) fn record_durability_unknown(&mut self) {
        self.set_failure(self.failure.durability_unknown());
    }

    /// Marks lower reads untrustworthy.
    pub(crate) fn record_read_unreliable(&mut self) {
        self.set_failure(self.failure.read_unreliable());
    }

    /// A replacement medium invalidates every prepared grant and native cache admission.
    /// Physical ownership is revoked without issuing a clean marker to the replacement medium.
    pub(crate) fn record_media_changed(&mut self) {
        self.revoke_media_ownership();
        self.record_read_unreliable();
    }

    /// Records an exact post-commit Cc/MM publication failure and stream progress.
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

/// Checkpoint work detached from visibility together with its pre-reserved publication slot.
#[derive(Debug)]
pub(crate) struct PendingCheckpoint {
    /// Visible overlay epoch being checkpointed.
    epoch: EpochSequence,
    /// Prebuilt home writes and journal retirement decision.
    operation: CheckpointOperation,
    /// Overlay-free epoch slot reserved before the original commit.
    publication: EpochPublicationSlot,
}

impl PendingCheckpoint {
    /// Visible overlay epoch identity.
    pub(crate) const fn epoch(&self) -> EpochSequence {
        self.epoch
    }

    /// Returns the checkpoint operation, its reserved epoch storage and the visible epoch
    /// sequence used to request checkpoint authority.
    pub(crate) fn into_parts(self) -> (CheckpointOperation, EpochPublicationSlot, EpochSequence) {
        (self.operation, self.publication, self.epoch)
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::{HomeSchedule, VolumeFailureState};

    #[test]
    fn subsequent_publications_do_not_extend_the_home_deadline() {
        let mut homes = HomeSchedule::Idle;
        let deadline = 10 + HomeSchedule::COLLECTION_MS;
        homes.offer(10);
        homes.offer(deadline - 1);
        assert_eq!(homes.poll(|| deadline - 1), Some(1));
        assert_eq!(homes.poll(|| deadline), Some(0));
        homes.offer(deadline + 1);
        assert!(!homes.collecting());
        assert_eq!(homes.poll(|| deadline + 1), None);
    }

    #[test]
    fn drain_preempts_a_pending_home_deadline_once() {
        let mut homes = HomeSchedule::Idle;
        homes.offer(1);
        homes.seal();
        homes.offer(2);
        assert!(!homes.collecting());
        assert_eq!(homes.poll(|| 2), Some(0));
        assert_eq!(homes.poll(|| 3), None);
    }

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
