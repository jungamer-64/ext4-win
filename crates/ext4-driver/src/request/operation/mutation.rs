//! Journaled top-level mutations driven by reactor events through durable publication.

use super::*;
use crate::request::create::CreateQuotaAdmission;

mod commit;
mod durability;
mod retained_reclaim;
pub(crate) use retained_reclaim::prepare_retained_reclaim;
mod file_range;
mod notification;
mod publication;
mod resolve;

use publication::{
    PendingDriverEffect, PendingDriverPublication, PreparedDriverEffect, PreparedDriverPublication,
};

/// Mutation request semantics selected entirely from captured queue metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MutationRequestKind {
    /// Final active cleanup releases an outstanding Windows allocation reservation.
    ReleaseAllocation,
    /// Original-thread privileged persistent filesystem-check request.
    MarkVolumeDirty,
    /// Exact physical-cluster movement with an original-context target object reference.
    MoveFile,
    /// Persistent physical retirement policy.
    SetZeroOnDeallocation,
    /// Persist sparse allocation policy.
    SetSparse,
    /// Clear a bounded file interval.
    SetZeroData,
    /// Create/open, including missing-child creation.
    Create,
    /// Regular-file data write.
    Write,
    /// File-information mutation.
    SetInformation,
    /// Extended-attribute mutation.
    SetEa,
    /// Native ext4 user attribute edit, independent of Windows EA serialization.
    SetUserXattr,
    /// Project assignment of one inode.
    SetProject,
    /// Privileged quota limit update for one native batch.
    SetQuota,
    /// Privileged numeric update of one quota policy.
    SetQuotaPolicy,
    /// Security-descriptor mutation.
    SetSecurity(crate::request::security::SecuritySource),
    /// Volume-label mutation.
    SetVolumeInformation,
    /// Store a Windows reparse point.
    SetReparsePoint,
    /// Delete a Windows reparse point.
    DeleteReparsePoint,
    /// Enable fs-verity metadata.
    EnableVerity,
    /// Add one mount-scoped fscrypt key snapshot.
    AddEncryptionKey,
    /// Remove one mount-scoped fscrypt key snapshot.
    RemoveEncryptionKey,
    /// Cleanup-time namespace deletion after the terminal handle barrier.
    CleanupDeletion,
    /// Empty-directory Unicode comparison transition.
    SetDirectoryCasefold,
}

/// Mutation request after any paging stream lifetime authority has been captured.
#[derive(Debug)]
enum PreparedMutationRequest {
    /// Cleanup retains the original FILE_OBJECT after mandatory resource release.
    ReleaseAllocation,
    /// SeManageVolumePrivilege is sealed in the corresponding captured queue metadata.
    MarkVolumeDirty,
    /// Data remains frozen while the physical map is copied and atomically replaced.
    Relocation(crate::request::cluster_control::RelocationRequest),
    /// The retained writable file grants persistent zero retirement.
    ZeroOnDeallocation,
    /// Logical create pins mapping and effective creator principals before any replay.
    Create {
        /// Immutable mapping observed by traverse, existing open and prepared child security.
        mapping: crate::identity::IdentitySnapshot,
        /// Explicit creator mapping may be absent for an existing-object open.
        creator: crate::identity::CreationIdentity,
        /// A missing durable policy may admit only the direct volume recovery path.
        quota_admission: CreateQuotaAdmission,
    },
    /// Owner/mode mutation pins the same mapping for every replay and reverse conversion.
    Security {
        /// Both entry points pin the same identity table for access and notifications.
        mapping: crate::identity::IdentitySnapshot,
        /// Determines how the captured request represents the requested security state.
        source: crate::request::security::SecuritySource,
    },
    /// File-information mutation pins the mapping used for replacement-target authorization.
    SetInformation(crate::identity::IdentitySnapshot),
    /// Regular-file data write with handle or paging stream authority.
    DataWrite {
        /// Stream access is rechecked on every resolution attempt.
        authority: crate::request::file_info::RegularFileDataAuthority,
        /// Input bytes belong to this logical IRP across suspension and conflicts.
        snapshot: crate::request::file_info::WriteSnapshot,
    },
    /// Data is frozen and cache coherence established before accessing file data.
    Frozen {
        /// Validated operation to apply to a stable, exclusively held stream.
        operation: FrozenOperation,
        /// Retained stream before or after blocking preparation.
        preparation: FreezePreparation,
    },
    /// Extended attributes use retained handle authority.
    SetEa,
    /// Native ext4 user attribute edit, independent of Windows EA serialization.
    SetUserXattr,
    /// Project assignment uses the retained owner-equivalent grant.
    SetProject,
    /// Each SID has already been converted through the same mounted identity snapshot.
    SetQuota(crate::memory::DriverVec<(ext4_core::QuotaSubject, ext4_core::QuotaSpaceLimits)>),
    /// One numeric policy change decoded before the first resolve attempt.
    SetQuotaPolicy(ext4_control::quota::QuotaUpdate),
    /// Reparse creation uses captured privilege and retained write authority.
    SetReparsePoint,
    /// Reparse deletion uses retained write authority.
    DeleteReparsePoint,
    /// Volume metadata mutation.
    SetVolumeInformation,
    /// Final cleanup owns its exact namespace deletion.
    CleanupDeletion,
    /// Retained directory identity and decoded transition; emptiness is checked inside the core pass.
    DirectoryCasefold {
        /// Directory selected by the opened handle.
        directory: ext4_core::DirectoryNodeId,
        /// Complete validated transition input.
        state: ext4_core::DirectoryCasefold,
    },
}

/// Purpose of an exclusive, cache-drained file operation.
#[derive(Debug)]
enum FrozenOperation {
    /// Compute and commit file content protection.
    EnableVerity,
    /// Change the persistent Windows sparse policy.
    Sparse(bool),
    /// Zero the selected byte interval without extending the file.
    Zero {
        /// First affected byte.
        start: ext4_core::FileOffset,
        /// First unaffected byte after the interval.
        end: ext4_core::FileOffset,
    },
}

/// Exclusive stream admission progresses before the core may access file data.
#[derive(Debug)]
enum FreezePreparation {
    /// Worker has not yet flushed/purged the exact retained stream.
    Required(crate::state::StreamFreezeLease),
    /// Worker owns preparation; the logical operation can only await its result.
    Preparing,
    /// Data and sections remain excluded through durable publication.
    Sealed(crate::state::FrozenStream),
    /// Durable protection is published; this request retains no native exclusion.
    Published,
}

impl PreparedMutationRequest {
    /// Captures a paging stream lease before journal admission may suspend the operation.
    /// # Errors
    ///
    /// Returns a stream-identity or lease failure for paging data writes.
    fn prepare(
        kind: MutationRequestKind,
        owned: &mut OwnedIrp,
        access: &MountedVolumeAccess<'_>,
    ) -> DriverResult<Self> {
        match kind {
            MutationRequestKind::ReleaseAllocation => Ok(Self::ReleaseAllocation),
            MutationRequestKind::MoveFile => {
                crate::request::cluster_control::RelocationRequest::prepare(owned.request(), access)
                    .map(Self::Relocation)
            }
            MutationRequestKind::MarkVolumeDirty => {
                if matches!(
                    owned.actor_request(),
                    crate::irp::ActorRequest::Captured(
                        crate::irp::PreparedRequest::MarkVolumeDirty
                    )
                ) {
                    Ok(Self::MarkVolumeDirty)
                } else {
                    Err(DriverError::AccessDenied)
                }
            }
            MutationRequestKind::SetZeroOnDeallocation => Ok(Self::ZeroOnDeallocation),
            MutationRequestKind::SetSparse | MutationRequestKind::SetZeroData => {
                file_range::prepare(owned.request(), access)
            }
            MutationRequestKind::EnableVerity => {
                crate::request::fsctl::prepare_verity(&mut owned.request(), access).map(|stream| {
                    Self::Frozen {
                        operation: FrozenOperation::EnableVerity,
                        preparation: FreezePreparation::Required(stream),
                    }
                })
            }
            MutationRequestKind::RemoveEncryptionKey | MutationRequestKind::AddEncryptionKey => {
                Err(DriverError::InvalidDeviceRequest)
            }
            MutationRequestKind::Write => {
                crate::request::file_info::prepare_regular_file_data_authority(
                    owned.request(),
                    access,
                )
                .map(|authority| Self::DataWrite {
                    authority,
                    snapshot: crate::request::file_info::WriteSnapshot::new(),
                })
            }
            MutationRequestKind::SetSecurity(source) => Ok(Self::Security {
                mapping: access.identity_snapshot()?,
                source,
            }),
            MutationRequestKind::SetInformation => {
                access.identity_snapshot().map(Self::SetInformation)
            }
            MutationRequestKind::Create => {
                let mapping = access.identity_snapshot()?;
                let creator = owned.request().with_active(|active| {
                    let parameters = active.current_stack()?.create()?.parameters();
                    if access.mounted_profile().access() == ext4_core::MediaAccess::ReadOnly {
                        parameters.require_read_only_open()?;
                    }
                    let policy = parameters.access_check();
                    match active
                        .create_access_state(policy)?
                        .creator_identity(&mapping.get().map)
                    {
                        Ok(owner) => Ok(crate::identity::CreationIdentity::Mapped(owner)),
                        Err(DriverError::AccessDenied) => {
                            Ok(crate::identity::CreationIdentity::Unmapped)
                        }
                        Err(error) => Err(error),
                    }
                })?;
                Ok(Self::Create {
                    mapping,
                    creator,
                    quota_admission: CreateQuotaAdmission::Normal,
                })
            }
            MutationRequestKind::SetDirectoryCasefold => {
                let (directory, state) =
                    crate::request::fsctl::prepare_directory_casefold(owned.request(), access)?;
                Ok(Self::DirectoryCasefold { directory, state })
            }
            MutationRequestKind::SetUserXattr => Ok(Self::SetUserXattr),
            MutationRequestKind::SetEa => Ok(Self::SetEa),
            MutationRequestKind::SetProject => Ok(Self::SetProject),
            MutationRequestKind::SetQuotaPolicy => {
                crate::request::quota::prepare_policy(owned.request()).map(Self::SetQuotaPolicy)
            }
            MutationRequestKind::SetQuota => {
                crate::request::quota::prepare_set(owned, access).map(Self::SetQuota)
            }
            MutationRequestKind::SetReparsePoint => Ok(Self::SetReparsePoint),
            MutationRequestKind::DeleteReparsePoint => Ok(Self::DeleteReparsePoint),
            MutationRequestKind::SetVolumeInformation => Ok(Self::SetVolumeInformation),
            MutationRequestKind::CleanupDeletion => Ok(Self::CleanupDeletion),
        }
    }

    /// Returns the captured request class without exposing the stream lease.
    const fn kind(&self) -> MutationRequestKind {
        match self {
            Self::ReleaseAllocation => MutationRequestKind::ReleaseAllocation,
            Self::Relocation(_) => MutationRequestKind::MoveFile,
            Self::MarkVolumeDirty => MutationRequestKind::MarkVolumeDirty,
            Self::ZeroOnDeallocation => MutationRequestKind::SetZeroOnDeallocation,
            Self::DataWrite { .. } => MutationRequestKind::Write,
            Self::Frozen { operation, .. } => match operation {
                FrozenOperation::EnableVerity => MutationRequestKind::EnableVerity,
                FrozenOperation::Sparse(_) => MutationRequestKind::SetSparse,
                FrozenOperation::Zero { .. } => MutationRequestKind::SetZeroData,
            },
            Self::Create { .. } => MutationRequestKind::Create,
            Self::Security { source, .. } => MutationRequestKind::SetSecurity(*source),
            Self::SetInformation(_) => MutationRequestKind::SetInformation,
            Self::SetUserXattr => MutationRequestKind::SetUserXattr,
            Self::SetEa => MutationRequestKind::SetEa,
            Self::SetProject => MutationRequestKind::SetProject,
            Self::SetQuota(_) => MutationRequestKind::SetQuota,
            Self::SetQuotaPolicy(_) => MutationRequestKind::SetQuotaPolicy,
            Self::DirectoryCasefold { .. } => MutationRequestKind::SetDirectoryCasefold,
            Self::SetReparsePoint => MutationRequestKind::SetReparsePoint,
            Self::DeleteReparsePoint => MutationRequestKind::DeleteReparsePoint,
            Self::SetVolumeInformation => MutationRequestKind::SetVolumeInformation,
            Self::CleanupDeletion => MutationRequestKind::CleanupDeletion,
        }
    }

    /// Reports whether this write owns cleanup-independent paging stream authority.
    const fn is_paging(&self) -> bool {
        matches!(self, Self::DataWrite { authority, .. } if authority.is_paging())
    }
}

/// Terminal payload appropriate for the top-level IRP's major function.
#[derive(Debug)]
enum TopLevelCompletion {
    /// Ordinary status/information completion.
    Normal(IrpCompletion),
    /// Create completion with create action or reparse ownership.
    Create(CreateCompletion),
}

/// State retained throughout one durable commit while the top-level IRP remains owned.
#[derive(Debug)]
struct CommitContext {
    owned: OwnedIrp,
    /// Effect and notifications prepared before commit I/O. They are applied only after the
    /// core epoch is visible; stream projection reports its own outcome.
    publication: PreparedDriverPublication,
    /// Pre-reserved durable epoch slot.
    durable_slot: EpochPublicationSlot,
    /// Pre-reserved checkpoint epoch slot.
    checkpoint_slot: EpochPublicationSlot,
    /// Windows stream updates and their exact retained gates.
    streams: crate::state::PreparedStreamPublication,
}

/// One restart-local resolve pass with every native gate already retained for revalidation.
#[derive(Debug)]
struct ResolutionAttempt {
    /// Immutable metadata epoch against which the resolve transcript is valid.
    epoch: EpochLease,
    /// Restartable core resolver for this epoch.
    resolve: MutationResolveOperation,
    /// Native size gates retained across a stale-pass restart.
    size_changes: Option<crate::state::PreparedStreamSizeChanges>,
    /// Stronger cleanup deletion gate retained across a stale-pass restart.
    deletion: Option<crate::state::PreparedStreamDeletion>,
}

/// The next publication step stays sealed until all issued transfers return.
/// A successful commit flush still leaves the visibility grant outstanding.
#[derive(Debug)]
enum CommitIoPhase {
    /// Ordered data or journal bytes before the payload barrier.
    PrecommitWrite {
        /// Both lower owners must return before continuing to any intervening fence.
        pending: ext4_core::PendingWrites<JournalPayloadDurability>,
    },
    /// Fences the filesystem before an external log or protects a relocated replay tail.
    PrecommitFlush {
        /// Transfers admitted only once this fence is durable.
        pending: PendingStorageTransfer<StorageRequestSequence<JournalPayloadDurability>>,
    },
    /// The journal payload must be durable before the commit record is written.
    JournalFlush {
        /// Commit record released for submission by this flush.
        pending: PendingStorageTransfer<CommitRecordPhase>,
    },
    /// The commit record is being written, but is not yet durable.
    CommitWrite {
        /// Journal flush to issue once the record write completes.
        pending: PendingStorageTransfer<CommitDurability>,
    },
    /// The final journal flush precedes the wait for visibility.
    CommitFlush {
        /// Proof of durability becomes available only on successful completion.
        pending: ext4_core::PendingCommitDurability,
    },
}

/// Detached checkpoint I/O. Each transfer retains the next step until its matching
/// completion, leaving the published overlay in place until the checkpoint is durable.
#[derive(Debug)]
enum CheckpointIoPhase {
    /// A journaled block is being copied to its home location.
    HomeWrite {
        /// Remaining home writes and the filesystem barrier that follows them.
        pending: ext4_core::PendingWrites<HomeBlockDurability>,
    },
    /// The filesystem must make all home writes durable before the journal can be cleared.
    HomeFlush {
        /// Publication or retirement is sealed until the filesystem confirms home writes.
        pending: PendingStorageTransfer<HomeBlockCompletion>,
    },
    /// The clean journal superblock is being written.
    CleanWrite {
        /// Final journal flush to submit after the clean record is accepted.
        pending: PendingStorageTransfer<CleanJournalDurability>,
    },
    /// The journal flush must complete before the overlay-free epoch can be published.
    CleanFlush {
        /// Successful completion yields the checkpoint publication, not another write.
        pending: ext4_core::PendingCleanJournalDurability,
    },
}

/// Resolver continuation selected after an FsRtl oplock conflict boundary returns the IRP.
#[derive(Debug)]
enum OplockResume {
    /// Rebuild actual metadata changes after checking one affected parent directory.
    RestartMetadataMutation,
    /// An ordinary handle mutation continues the exact resolver that preceded its break check.
    ContinueResolution {
        /// Immutable epoch retained through a possible oplock wait.
        epoch: EpochLease,
        /// Resolver that has not yet observed an event.
        resolve: MutationResolveOperation,
    },
    /// Reobserves the target and sharing before constructing an existing-node share claim.
    RestartExistingCreate {
        /// Native check inputs retained until completion.
        plan: crate::request::create::CreateOplockPlan,
        /// Grant exclusion transfers into the checked result only after success.
        exclusion: crate::state::OplockMutationLease,
    },
    /// Final cleanup restarts against a fresh epoch after the parent-directory break completes.
    RestartCleanupDeletion {
        /// Exact parent authorized by the completed removal check.
        parent: ext4_core::DirectoryNodeId,
    },
    /// A namespace requirement check completed and the remaining plan must advance.
    ContinueNamespaceOplocks {
        /// Mutation reservations acquired before any corresponding FsRtl call.
        pending: PendingNamespaceOplocks,
    },
    /// A descendant check of a directory rename completed and the remaining checks must advance.
    ContinueDescendantOplocks {
        /// Descendant reservations acquired before any corresponding FsRtl call.
        pending: PendingDescendantOplocks,
    },
}

/// Parent-directory mutation authority retained across cleanup deletion re-resolution.
#[derive(Debug)]
struct CleanupParentOplockAuthority {
    /// Exact pending-delete parent covered by the removal check.
    parent: ext4_core::DirectoryNodeId,
    /// Node reservation retained until durable namespace publication.
    _mutation: crate::state::OplockMutationLease,
}

/// Namespace mutation reservations whose required FsRtl checks are not all complete.
#[derive(Debug)]
struct PendingNamespaceOplocks {
    /// Exact preflight plan these node reservations cover.
    plan: NamespaceOplockPlan,
    /// Grant exclusions for the plan's leading requirements, each acquired before its check.
    reservations: NamespaceOplockReservations,
}

/// Plan-ordered node reservations; a `None` slot follows every reserved slot.
type NamespaceOplockReservations =
    [Option<crate::state::OplockMutationLease>; NamespaceOplockPlan::MAX_REQUIREMENTS];

/// Namespace oplock authority retained until durable namespace publication.
#[derive(Debug)]
struct NamespaceOplockAuthority {
    /// Exact preflight plan revalidated immediately before staging ext4 writes.
    plan: NamespaceOplockPlan,
    /// Grant exclusions for every requirement of `plan`.
    _reservations: NamespaceOplockReservations,
}

impl PendingNamespaceOplocks {
    /// Starts a plan with no reservation.
    const fn new(plan: NamespaceOplockPlan) -> Self {
        Self {
            plan,
            reservations: [const { None }; NamespaceOplockPlan::MAX_REQUIREMENTS],
        }
    }

    /// Number of leading requirements already reserved.
    fn reserved(&self) -> usize {
        self.reservations
            .iter()
            .take_while(|reservation| reservation.is_some())
            .count()
    }

    /// First requirement that has no reservation yet.
    fn next_requirement(&self) -> Option<crate::irp::NamespaceOplockRequirement> {
        self.plan.requirement(self.reserved())
    }

    /// Records the reservation for the requirement returned by `next_requirement`.
    /// # Errors
    /// Returns an invariant violation when every plan slot is already reserved.
    fn reserve(&mut self, reservation: crate::state::OplockMutationLease) -> DriverResult<()> {
        let position = self.reserved();
        let slot = self
            .reservations
            .get_mut(position)
            .ok_or(DriverError::InternalInvariantViolation)?;
        *slot = Some(reservation);
        Ok(())
    }

    /// Converts fully checked reservations into durable-publication authority.
    fn authorize(self) -> NamespaceOplockAuthority {
        NamespaceOplockAuthority {
            plan: self.plan,
            _reservations: self.reservations,
        }
    }
}

impl NamespaceOplockAuthority {
    /// Reports whether this authority covers the exact current-epoch preflight plan.
    fn authorizes(&self, plan: NamespaceOplockPlan) -> bool {
        self.plan == plan
    }
}

/// Oplock checks for inodes opened below a directory being renamed, not all complete yet.
#[derive(Debug)]
struct PendingDescendantOplocks {
    /// Descendant inodes observed before the first break.
    nodes: crate::memory::DriverVec<ext4_core::NodeId>,
    /// Grant exclusions for the leading `nodes`, each acquired before its check.
    reservations: crate::memory::DriverVec<crate::state::OplockMutationLease>,
}

/// Descendant grant exclusions retained until the directory rename publishes or fails.
///
/// Holding them keeps a broken handle-caching or batch oplock from being granted again while the
/// rename re-resolves, so a remaining handle is a final denial rather than a retry.
#[derive(Debug)]
struct DescendantOplockAuthority {
    /// Grant exclusion for every checked descendant.
    _reservations: crate::memory::DriverVec<crate::state::OplockMutationLease>,
}

impl PendingDescendantOplocks {
    /// Starts checks for the observed descendants.
    /// # Errors
    /// Returns allocation failure for the reservation storage.
    fn new(nodes: crate::memory::DriverVec<ext4_core::NodeId>) -> DriverResult<Self> {
        let reservations = crate::memory::DriverVec::try_with_capacity(nodes.len())?;
        Ok(Self {
            nodes,
            reservations,
        })
    }

    /// First descendant that has no reservation yet.
    fn next_node(&self) -> Option<ext4_core::NodeId> {
        self.nodes.as_slice().get(self.reservations.len()).copied()
    }

    /// Records the reservation for the node returned by `next_node`.
    /// # Errors
    /// Returns an invariant violation when every node is already reserved.
    fn reserve(&mut self, reservation: crate::state::OplockMutationLease) -> DriverResult<()> {
        if self.reservations.len() >= self.nodes.len() {
            return Err(DriverError::InternalInvariantViolation);
        }
        self.reservations
            .try_push_owned(reservation)
            .map_err(|failure| failure.into_parts().0)
    }

    /// Converts fully checked reservations into retained authority.
    fn authorize(self) -> DescendantOplockAuthority {
        DescendantOplockAuthority {
            _reservations: self.reservations,
        }
    }
}

/// Initial target-stream break check paired with the grant barrier retained by its mutation.
#[derive(Debug)]
struct PreparedMutationOplock {
    /// FsRtl check lease consumed by the break envelope.
    check: OplockCheck,
    /// Logical barrier retained after the check succeeds and until mutation publication.
    mutation: crate::state::OplockMutationLease,
}

impl CleanupParentOplockAuthority {
    /// Reports whether this authority covers the exact pending-delete parent.
    fn authorizes(&self, parent: ext4_core::DirectoryNodeId) -> bool {
        self.parent == parent
    }
}

/// Continuation after every retained atomic oplock has been backed out.
#[derive(Debug)]
enum CreateAbortContinuation {
    /// Report the original failure unless native backout supplies a more specific failure.
    Complete(DriverError),
    /// Revalidate a provisional existing-open claim against a fresh epoch.
    Restart,
}

/// Follows a mutation from admission through visibility and checkpoint. A terminal request
/// that needs only journal durability can be acknowledged while checkpoint work remains.
#[derive(Debug)]
enum MutationOperationState {
    /// The current create attempt was denied before new effects; retained claims and committed
    /// paging-initialization progress survive independent native verification.
    VerifyingCreateAdmission {
        /// Original security/input captures and sole completion owner.
        owned: OwnedIrp,
        /// Exact original mounted association, confirmed before resolution resumes.
        association: crate::state::MediaVerificationAssociation,
    },
    /// Main-resource admission yielded before consuming mandatory native backout authority.
    AbortingCreate {
        /// Create IRP retains the FILE_OBJECT through all resource admission attempts.
        owned: OwnedIrp,
        /// A staged publication retained until backout can complete; existing claims live in the operation.
        publication: Option<PreparedDriverPublication>,
        /// Completion or fresh resolution selected before yielding.
        continuation: CreateAbortContinuation,
    },
    /// Atomic backout completed; the next actor event may restart resolution or honor cancellation.
    RestartingAfterAbort { owned: OwnedIrp },
    /// A handle mutation is ready to transfer its IRP to the stream oplock package.
    CheckingOplock {
        owned: OwnedIrp,
        /// Stream lease and normalized check flags.
        check: OplockCheck,
        /// Exact continuation selected after FsRtl returns the IRP.
        resume: OplockResume,
    },
    /// FsRtl owns the raw top-level IRP and the external envelope owns this operation.
    OplockDelegated {
        /// Exact continuation retained until IRP ownership returns.
        resume: OplockResume,
    },
    /// The reactor restored driver IRP/cancel authority after FsRtl completion.
    OplockReady {
        owned: OwnedIrp,
        /// Exact immediate or callback-published oplock status.
        status: wdk_sys::NTSTATUS,
        /// Exact continuation entered only after successful oplock admission.
        resume: OplockResume,
    },
    /// The cached-write worker owns the IRP until it returns its acceptance result.
    CacheWriting {
        /// Cursor and successful byte count fixed before Cache Manager acceptance.
        publication: crate::request::file_info::PreparedWritePublication,
    },
    /// A journaled write waits for shared-cache flush and purge.
    CachePurging {
        owned: OwnedIrp,
        /// Immutable epoch pinned for the first resolve attempt.
        epoch: EpochLease,
        /// Restartable core resolve state entered only after coherency succeeds.
        resolve: MutationResolveOperation,
    },
    /// Basic information waits for all previously accepted cached data before assigning metadata.
    MetadataFlushing {
        owned: OwnedIrp,
        /// Epoch pinned before the explicit assignment's resolve attempt.
        epoch: EpochLease,
        /// Resolver entered only after previous cached writes have completed.
        resolve: MutationResolveOperation,
    },
    /// A resolved size mutation establishes its native cache/section gate outside the actor.
    PreparingSizeChange {
        owned: OwnedIrp,
        /// Preallocated gates derived under an intent that has already been released.
        plan: crate::state::StreamSizeChangePlan,
        /// Stronger cleanup-deletion gate retained while other streams prepare size changes.
        deletion: Option<crate::state::PreparedStreamDeletion>,
    },
    /// A disposition or cleanup deletion flushes image/data sections outside the actor.
    PreparingDeletion {
        owned: OwnedIrp,
        /// Size gates already retained for other streams.
        size_changes: Option<crate::state::PreparedStreamSizeChanges>,
    },
    /// An existing regular-file create flushes its executable image outside the actor.
    PreparingWriteOpen { owned: OwnedIrp },
    /// Dirty pages and mappings drain before resolution may access the file.
    FreezingStream {
        /// Completion authority retained while the passive worker owns the stream preparation.
        owned: OwnedIrp,
    },
    /// Cache and paging drain before any physical-map source reads.
    PreparingRelocation {
        /// Sole terminal request authority while a passive worker owns stream preparation.
        owned: OwnedIrp,
    },
    /// A namespace change waits for a releasing handle to remove its share claim, retaining
    /// every oplock exclusion it established, and then resolves against a fresh epoch.
    AwaitingHandleRelease { owned: OwnedIrp },
    /// Read-only resolution against one immutable epoch.
    Resolving {
        owned: OwnedIrp,
        /// Immutable epoch pinned for this resolve attempt.
        epoch: EpochLease,
        /// Restartable core resolve state.
        resolve: MutationResolveOperation,
        /// Native gates already coherent and retained across the latest resolve attempt.
        size_changes: Option<crate::state::PreparedStreamSizeChanges>,
        /// Exact cleanup stream already drained and sealed for deletion.
        deletion: Option<crate::state::PreparedStreamDeletion>,
    },
    /// Resolved resources await atomic intent acquisition.
    AwaitingIntent {
        owned: OwnedIrp,
        /// Resource-version-bearing resolved mutation.
        resolved: ResolvedMutation,
        /// Driver publication values prepared by resolve.
        publication: PendingDriverPublication,
        /// Native gates retained while the resolved projection is revalidated under intent.
        size_changes: Option<crate::state::PreparedStreamSizeChanges>,
        /// Exact cleanup stream retained while its deletion is revalidated under intent.
        deletion: Option<crate::state::PreparedStreamDeletion>,
    },
    /// Revalidated reservation and all publication allocations await commit serialization.
    AwaitingCommit {
        owned: OwnedIrp,
        /// Intent-protected core mutation.
        reserved: ReservedMutation,
        /// Fully fallible-prepared driver publication.
        publication: PreparedDriverPublication,
        /// Both epoch storage reservations allocated before the first write.
        slots: EpochPublicationSlots,
        /// Revalidated Windows stream updates and their corresponding native gates.
        streams: crate::state::PreparedStreamPublication,
    },
    /// Commit writes and durability flushes are in progress.
    CommitIo {
        /// Top-level and publication ownership retained through durability.
        context: CommitContext,
        /// Exact in-flight commit I/O phase.
        phase: CommitIoPhase,
    },
    /// Durable mutation waits only for the short visibility gate.
    AwaitingVisibility {
        /// Top-level and publication ownership retained until visibility.
        context: CommitContext,
        /// Core state proven durable but not yet reader-visible.
        durable: DurableMutation,
    },
    /// Holds the durable mutation and its one-use visibility grant until publication.
    /// A rejected swap records unknown durability. Stream projection is reported separately.
    PublishingDurable {
        /// Top-level and publication ownership consumed by the publish transition.
        context: CommitContext,
        /// Durable core state awaiting a reader-visible epoch swap.
        durable: DurableMutation,
        /// One-use short visibility capability.
        visibility: ext4_core::VisibilityLease,
    },
    /// Detached checkpoint waits independently of reader visibility.
    AwaitingCheckpoint(PendingCheckpoint),
    /// Checkpoint lower I/O is in progress.
    CheckpointIo {
        /// Exact in-flight checkpoint I/O phase.
        phase: CheckpointIoPhase,
        /// Pre-reserved overlay-free epoch storage.
        publication: EpochPublicationSlot,
        /// Visible overlay epoch being checkpointed.
        epoch: ext4_core::EpochSequence,
    },
    /// Holds the checkpointed journal and overlay-free epoch for publication after checkpoint I/O.
    /// Rejection prevents a pending success acknowledgment.
    PublishingCheckpoint {
        /// Core home durability and journal tail state.
        durability: CheckpointPublication,
        /// Pre-reserved overlay-free epoch storage.
        publication: EpochPublicationSlot,
        /// Visible overlay epoch whose checkpoint is complete.
        epoch: ext4_core::EpochSequence,
    },
    /// Every authority has been consumed.
    Terminal,
}

/// One journaled request whose operation allocation is reused through checkpoint completion.
#[derive(Debug)]
pub(super) struct MutationRequestOperation {
    /// Unique paging allocation owner retained through all bounded initialization chunks.
    paging: Option<crate::request::paging_file::PagingInitialization>,
    /// Initial create attachment waits until the complete paging map has home durability.
    paging_create: Option<PreparedDriverEffect>,
    /// Native purge failure behavior follows the original Windows operation class.
    purge_policy: crate::kernel::section::PurgeFailurePolicy,
    /// Exact resolved effects determine whether acknowledgment must await physical home writes.
    completion_durability: ext4_core::MutationCompletionDurability,
    /// Committed request retained until its required home checkpoint succeeds or fails.
    checkpoint_acknowledgment: Option<CheckpointAcknowledgment>,
    /// Validated mounted lower devices.
    devices: MountedStorageRoute,
    /// Write-only operational event capability retained with paging writeback continuations.
    trace: OperationalTrace,
    /// Stable FIFO ticket retained across stale-plan re-resolution.
    ticket: u64,
    /// Close-drain activity retained until every terminal/checkpoint path drops this operation.
    _activity: MutationActivityLease,
    /// User admission is fixed for this logical request, including stale-plan retries.
    quota_control: Option<crate::quota_control::QuotaControl>,
    /// Replaced on each successful resolution, consumed only by durable publication.
    quota_crossings: crate::memory::DriverVec<ext4_core::UserQuotaEvent>,
    /// Timestamp fixed for the logical mutation across every replay pass.
    now: ext4_core::Ext4Timestamp,
    /// Captured request semantics plus any paging stream lease.
    request: PreparedMutationRequest,
    /// Mutable CNG objects and work buffers retained through resolve and commit.
    crypto: CngOperation,
    /// Target-stream grant barrier retained from pre-break admission through mutation publication.
    pub(super) oplock_mutation: Option<crate::state::OplockMutationLease>,
    /// Native break result revalidated against the resolved stream and current sharing.
    create_oplock: Option<crate::request::create::CheckedCreateOplock>,
    /// Cleanup deletion plan retained across resolve suspension.
    pub(super) cleanup_deletion: Option<crate::request::file_info::PendingCleanupDeletion>,
    /// Parent-directory removal authority retained for the current cleanup deletion target.
    cleanup_parent_oplock: crate::memory::DriverVec<CleanupParentOplockAuthority>,
    /// Parent-directory authority retained for create or set-information namespace mutation.
    namespace_oplocks: Option<NamespaceOplockAuthority>,
    /// Descendant grant exclusions retained for a directory rename after its breaks.
    descendant_oplocks: Option<DescendantOplockAuthority>,
    /// Checked parent exclusions for actual metadata changes, retained through publication.
    metadata_oplocks: crate::memory::DriverVec<crate::state::OplockMutationLease>,
    /// Fully allocated disposition state retained while its native preflight runs.
    disposition_deletion: Option<crate::request::file_info::PendingDispositionDeletion>,
    /// Fully allocated existing-node create retained while its native write-open check runs.
    pending_existing_create: Option<crate::request::create::PendingExistingCreateOpen>,
    /// Exact successful native write-open gate retained through FILE_OBJECT attachment.
    write_open: Option<crate::state::PreparedStreamWriteOpen>,
    /// Whether a successful pre-commit write has made abort/replay relevant.
    write_effect_observed: bool,
    /// Pre-cleanup failure returned only after cleanup-owned releases have completed.
    pub(super) cleanup_deferred_error: Option<DriverError>,
    /// Checkpoint work can outlive the IRP. A deferred acknowledgment is kept separately.
    state: MutationOperationState,
}

/// Upper acknowledgment whose mutation is visible but whose physical retirement is unfinished.
#[derive(Debug)]
enum CheckpointAcknowledgment {
    /// Upper completion requires physical home writes after its semantic publication.
    Terminal {
        owned: OwnedIrp,
        /// Already published result.
        completion: TopLevelCompletion,
        /// Projection failure retained until the durability boundary.
        publication_failure: Option<DriverError>,
    },
    /// A paging setup keeps the original IRP while another bounded chunk may follow.
    Paging {
        /// Original create or EOF-extension request.
        owned: OwnedIrp,
        /// Namespace-only initial commit or the exact initialized data prefix.
        storage: Option<ext4_core::ContiguousFileStorage>,
        /// Projection failure is observed after physical checkpointing.
        publication_failure: Option<DriverError>,
    },
}

/// Work selected by one mutation phase after it has released its stack temporaries.
///
/// Each phase resumes in the same reactor turn and reuses the admitted operation allocation.
/// Returning a step prevents commit/checkpoint dispatch frames and repeated epoch retries from
/// accumulating beneath filesystem traversal or native completion calls.
enum MutationStep {
    /// One externally scheduled action or terminal completion.
    Transition(OperationTransition),
    /// Intent admission after event-dispatch scratch has been released.
    Reserve {
        /// Request retaining its resolved mutation and native gates.
        operation: Box<MutationRequestOperation>,
        /// Concrete event selecting the intent grant or rejection.
        event: DispatchEvent,
    },
    /// Commit serialization after intent-admission and event-dispatch scratch has been released.
    PrepareCommit {
        /// Request retaining the reserved mutation and publication slots.
        operation: Box<MutationRequestOperation>,
        /// Concrete event selecting the commit grant or rejection.
        event: DispatchEvent,
    },
    /// One read-only attempt against an exact retained epoch.
    Resolve {
        /// Admitted operation retaining request and publication ownership.
        operation: Box<MutationRequestOperation>,
        owned: OwnedIrp,
        /// Epoch and native coherency gates for this attempt.
        attempt: ResolutionAttempt,
        /// Concrete event consumed by the core resolver.
        event: DispatchEvent,
    },
}

impl MutationRequestOperation {
    /// Restarts only a create's denied pre-effect admission after same-media verification.
    /// Claims, atomic oplock ownership and checkpointed paging progress remain in this operation.
    fn verify_create_admission(mut self: Box<Self>, mut owned: OwnedIrp) -> OperationTransition {
        if let Err(error) = owned.claim_media_verification() {
            return self.complete_error(owned, error);
        }
        let device = owned.request().with_active(|active| active.device());
        let (association, query) = match MountedVolumeDevice::prepare_storage_verification(device) {
            Ok(captured) => captured,
            Err(error) => return self.complete_error(owned, error),
        };
        self.state = MutationOperationState::VerifyingCreateAdmission { owned, association };
        OperationTransition::VerifyMedia {
            device: query,
            suspended: self,
        }
    }
    /// Retains the current node stream when this request class can break an oplock.
    ///
    /// Position-only updates and paging writeback do not change stream or namespace state, so
    /// they bypass this break protocol. A Memory Manager end-of-file extension belongs to section
    /// creation, whose writable acquisition already broke oplocks, and its requester may own the
    /// main resource a break check acquires. CREATE has a separate admission protocol; CLEANUP
    /// derives its FsRtl flags from the exact opened handle before releasing handle-owned state.
    /// # Errors
    ///
    /// Returns request decoding, FILE_OBJECT identity, or finite stream-lease failures before any
    /// oplock break is initiated.
    fn prepare_oplock_check(
        request: &PreparedMutationRequest,
        owned: &mut OwnedIrp,
        access: &MountedVolumeAccess<'_>,
    ) -> DriverResult<Option<PreparedMutationOplock>> {
        let requires_check = match request {
            PreparedMutationRequest::Relocation(_) => false,
            PreparedMutationRequest::MarkVolumeDirty => false,
            PreparedMutationRequest::ZeroOnDeallocation => false,
            PreparedMutationRequest::DataWrite { authority, .. } => {
                !authority.is_paging()
                    && !owned
                        .request()
                        .prepared_write()?
                        .stack()
                        .length()
                        .is_empty()
            }
            PreparedMutationRequest::Create { .. } => false,
            PreparedMutationRequest::Frozen { .. } => true,
            PreparedMutationRequest::Security { .. } => true,
            PreparedMutationRequest::SetInformation(_) => {
                owned.request().with_active(|active| {
                    let class = active.current_stack()?.set_file()?.operation();
                    Ok::<_, DriverError>(
                        active.data_io_kind() == crate::irp::DataIoKind::Handle
                            && !matches!(
                                class,
                                crate::irp::SetFileOperation::Position
                                    | crate::irp::SetFileOperation::AdvanceValidDataLength
                            ),
                    )
                })?
            }
            PreparedMutationRequest::SetUserXattr
            | PreparedMutationRequest::SetProject
            | PreparedMutationRequest::SetEa
            | PreparedMutationRequest::DirectoryCasefold { .. }
            | PreparedMutationRequest::SetReparsePoint
            | PreparedMutationRequest::DeleteReparsePoint => true,
            PreparedMutationRequest::SetVolumeInformation
            | PreparedMutationRequest::SetQuota(_)
            | PreparedMutationRequest::SetQuotaPolicy(_)
            | PreparedMutationRequest::ReleaseAllocation
            | PreparedMutationRequest::CleanupDeletion => false,
        };
        if !requires_check {
            return Ok(None);
        }
        owned.request().with_active(|active| {
            let file_object = active.current_stack()?.file_object()?;
            access
                .acquire_oplock_mutation(file_object)
                .map(|(mutation, stream)| {
                    Some(PreparedMutationOplock {
                        check: OplockCheck::ordinary(stream),
                        mutation,
                    })
                })
        })
    }

    /// Allocates one mutation operation after acquiring its stable ticket and epoch lease.
    /// # Errors
    ///
    /// Returns the still-owned IRP when mounted state, time, crypto, ticket, epoch, or operation
    /// allocation cannot be acquired.
    pub(super) fn try_new(
        mut owned: OwnedIrp,
        kind: MutationRequestKind,
        clock: impl FnOnce() -> DriverResult<ext4_core::Ext4Timestamp>,
        access: &mut MountedVolumeAccess<'_>,
    ) -> Result<Box<Self>, AdmitOperationError> {
        let mut request = match PreparedMutationRequest::prepare(kind, &mut owned, access) {
            Ok(request) => request,
            Err(error) => return Err(AdmitOperationError::new(error, owned)),
        };
        let paging_setup = if kind == MutationRequestKind::SetInformation {
            match crate::request::file_info::prepare_paging_extension(owned.request(), access) {
                Ok(paging) => paging,
                Err(error) => return Err(AdmitOperationError::new(error, owned)),
            }
        } else {
            None
        };
        let purge_policy = match owned
            .request()
            .with_active(|active| active.purge_failure_policy())
        {
            Ok(policy) => policy,
            Err(error) => return Err(AdmitOperationError::new(error, owned)),
        };
        let oplock = match Self::prepare_oplock_check(&request, &mut owned, access) {
            Ok(oplock) => oplock,
            Err(error) => return Err(AdmitOperationError::new(error, owned)),
        };
        let trace = access.operational_trace();
        let paging = request.is_paging();
        let now = match clock() {
            Ok(now) => now,
            Err(error) => return Err(AdmitOperationError::new(error, owned)),
        };
        let crypto = match access.new_crypto_operation() {
            Ok(crypto) => crypto,
            Err(error) => return Err(AdmitOperationError::new(error, owned)),
        };
        let quota_control = match (&mut request, access.quota_control()) {
            (_, Ok(control)) => control,
            (
                PreparedMutationRequest::Create {
                    quota_admission, ..
                },
                Err(DriverError::DeviceBusy),
            ) => {
                // The canonical target decoder runs during resolution. Constrain every retry
                // before proceeding without a snapshot; namespace opens remain fail-closed.
                *quota_admission = CreateQuotaAdmission::DirectVolumeOnly;
                None
            }
            (_, Err(error)) => return Err(AdmitOperationError::new(error, owned)),
        };
        let admission = if kind == MutationRequestKind::Create
            && access.mounted_profile().access() == ext4_core::MediaAccess::ReadOnly
        {
            access.admit_read_only_open()
        } else {
            access.admit_mutation()
        };
        let (ticket, activity) = match admission {
            Ok(admission) => admission,
            Err(error) => return Err(AdmitOperationError::new(error, owned)),
        };
        let epoch = match access.acquire_epoch() {
            Ok(epoch) => epoch,
            Err(error) => return Err(AdmitOperationError::new(error, owned)),
        };
        let devices = access.storage_route();
        let resolve = MutationResolveOperation::new(access.mounted_profile());
        match memory::boxed_try_map(
            (owned, epoch, crypto, activity, request),
            |(owned, epoch, crypto, activity, request)| {
                let (state, oplock_mutation) = match oplock {
                    Some(PreparedMutationOplock { check, mutation }) => (
                        MutationOperationState::CheckingOplock {
                            owned,
                            check,
                            resume: OplockResume::ContinueResolution { epoch, resolve },
                        },
                        Some(mutation),
                    ),
                    None => (
                        MutationOperationState::Resolving {
                            owned,
                            epoch,
                            resolve,
                            size_changes: None,
                            deletion: None,
                        },
                        None,
                    ),
                };
                Self {
                    paging: paging_setup,
                    paging_create: None,
                    completion_durability: ext4_core::MutationCompletionDurability::JournalCommit,
                    checkpoint_acknowledgment: None,
                    purge_policy,
                    devices,
                    trace,
                    ticket,
                    _activity: activity,
                    quota_control,
                    quota_crossings: crate::memory::DriverVec::new(),
                    now,
                    request,
                    crypto,
                    oplock_mutation,
                    create_oplock: None,
                    cleanup_deletion: None,
                    cleanup_parent_oplock: crate::memory::DriverVec::new(),
                    namespace_oplocks: None,
                    descendant_oplocks: None,
                    metadata_oplocks: crate::memory::DriverVec::new(),
                    disposition_deletion: None,
                    pending_existing_create: None,
                    write_open: None,
                    write_effect_observed: false,
                    cleanup_deferred_error: None,
                    state,
                }
            },
        ) {
            Ok(operation) => {
                if paging {
                    trace.record(
                        OperationalPath::PagingWrite,
                        STATUS_SUCCESS,
                        OperationalOutcome::Selected,
                    );
                }
                Ok(operation)
            }
            Err(error) => {
                let (error, (owned, _epoch, _crypto, _activity, _request)) = error.into_parts();
                Err(AdmitOperationError::new(error, owned))
            }
        }
    }

    /// Prepares one top-level acknowledgment, preserving deferred cleanup failures.
    fn prepare_success(
        &self,
        owned: OwnedIrp,
        completion: TopLevelCompletion,
    ) -> crate::irp::PreparedIrpCompletion {
        if let Some(error) = self.cleanup_deferred_error {
            if self.request.is_paging() {
                self.trace.record(
                    OperationalPath::PagingWrite,
                    error.ntstatus(),
                    OperationalOutcome::Failed,
                );
            }
            return match completion {
                TopLevelCompletion::Normal(_) => owned.prepare_result(Err(error)),
                TopLevelCompletion::Create(_) => owned.prepare_create_result(Err(error)),
            };
        }
        if self.request.is_paging() {
            self.trace.record(
                OperationalPath::PagingWrite,
                STATUS_SUCCESS,
                OperationalOutcome::Completed,
            );
        }
        match completion {
            TopLevelCompletion::Normal(completion) => owned.prepare_completion(completion),
            TopLevelCompletion::Create(completion) => owned.prepare_create_result(Ok(completion)),
        }
    }

    /// Retains committed failure information while selecting the upper completion boundary.
    fn prepare_committed_acknowledgment(
        &self,
        owned: OwnedIrp,
        completion: TopLevelCompletion,
        failure: Option<DriverError>,
    ) -> crate::irp::PreparedIrpCompletion {
        match (completion, failure) {
            (completion, None) => self.prepare_success(owned, completion),
            (TopLevelCompletion::Normal(completion), Some(error)) => {
                owned.prepare_completion(completion.committed_failure(error))
            }
            (TopLevelCompletion::Create(_), Some(error)) => owned.prepare_create_result(Err(error)),
        }
    }

    /// Completes one top-level failure while respecting create auxiliary-buffer ownership.
    fn complete_error(self: Box<Self>, owned: OwnedIrp, error: DriverError) -> OperationTransition {
        self.abort_create(owned, None, CreateAbortContinuation::Complete(error))
    }

    /// Keeps provisional claims alive until native backout is admitted. Cancellation cannot
    /// abandon an established atomic oplock; only pre-entry resource denial may be retried.
    fn abort_create(
        mut self: Box<Self>,
        owned: OwnedIrp,
        mut publication: Option<PreparedDriverPublication>,
        mut continuation: CreateAbortContinuation,
    ) -> OperationTransition {
        if let Some(prepared) = publication.as_mut() {
            let result = prepared.abort(&owned);
            if result == Err(DriverError::NativeAdmissionDenied) {
                self.state = MutationOperationState::AbortingCreate {
                    owned,
                    publication,
                    continuation,
                };
                return OperationTransition::DeferOperation { suspended: self };
            }
            drop(publication.take());
            if let Err(error) = result {
                // A failed publication backout still releases the remaining provisional claims
                // and then reports its own failure.
                continuation = CreateAbortContinuation::Complete(error);
            }
        }
        let result = self
            .pending_existing_create
            .as_mut()
            .map_or(Ok(()), |pending| pending.abort(&owned));
        if result == Err(DriverError::NativeAdmissionDenied) {
            self.state = MutationOperationState::AbortingCreate {
                owned,
                publication,
                continuation,
            };
            return OperationTransition::DeferOperation { suspended: self };
        }
        drop(publication);
        drop(self.pending_existing_create.take());
        drop(self.create_oplock.take());
        match (continuation, result) {
            (_, Err(error)) | (CreateAbortContinuation::Complete(error), Ok(())) => {
                self.finish_error(owned, error)
            }
            (CreateAbortContinuation::Restart, Ok(())) => {
                drop(self.write_open.take());
                self.state = MutationOperationState::RestartingAfterAbort { owned };
                OperationTransition::DeferOperation { suspended: self }
            }
        }
    }

    /// Emits failure only after all one-shot backout authority and provisional claims are gone.
    fn finish_error(
        mut self: Box<Self>,
        owned: OwnedIrp,
        error: DriverError,
    ) -> OperationTransition {
        let error = self.paging.as_ref().map_or(error, |paging| {
            paging.failure(error, self.write_effect_observed)
        });
        if self.request.is_paging() {
            self.trace.record(
                OperationalPath::PagingWrite,
                error.ntstatus(),
                OperationalOutcome::Failed,
            );
        }
        drop(self.write_open.take());
        // Revoke the native reservation before an unpublished create claim or the original IRP
        // can release its FILE_OBJECT. The setup lease independently retains the exact FCB.
        drop(self.paging.take());
        drop(self.paging_create.take());
        if let Some(deletion) = self.cleanup_deletion.as_mut() {
            deletion.abort_before_failure_completion();
        }
        if self.request.kind() == MutationRequestKind::Create {
            OperationTransition::Complete(owned.prepare_create_result(Err(error)))
        } else {
            OperationTransition::Complete(owned.prepare_result(Err(error)))
        }
    }
}

impl OplockContinuation for MutationRequestOperation {
    fn resume_after_oplock(
        mut self: Box<Self>,
        owned: OwnedIrp,
        status: wdk_sys::NTSTATUS,
    ) -> Box<dyn CompletionOperation> {
        let state = core::mem::replace(&mut self.state, MutationOperationState::Terminal);
        let MutationOperationState::OplockDelegated { resume } = state else {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        };
        self.state = MutationOperationState::OplockReady {
            owned,
            status,
            resume,
        };
        self
    }
}

/// Names the regular file whose main resource the synchronous paging end-of-file requester owns.
/// That requester waits for this request while owning the resource, so no driver thread may
/// acquire it to prepare or publish this request's size change.
/// # Errors
/// Returns a FILE_OBJECT decoding failure for a request observed with a held exclusion.
fn requester_size_exclusion(owned: &mut OwnedIrp) -> DriverResult<Option<ext4_core::NodeId>> {
    if !matches!(
        owned.actor_request(),
        crate::irp::ActorRequest::Captured(crate::irp::PreparedRequest::SectionEndOfFile(
            crate::kernel::stream::RequesterSectionExclusion::Held
        ))
    ) {
        return Ok(None);
    }
    owned.request().with_active(|active| {
        let file = crate::state::OpenedRegularFile::decode(active.current_stack()?.file_object()?)?;
        Ok(Some(ext4_core::NodeId::File(file.id())))
    })
}

impl MutationRequestOperation {
    /// Integrates one passive completion while keeping completion-specific handling out of the
    /// general state/event dispatcher.
    fn advance_passive_completion(
        mut self: Box<Self>,
        completion: crate::irp::PassiveWorkCompletion,
        access: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        let state = core::mem::replace(&mut self.state, MutationOperationState::Terminal);
        match (state, completion) {
            (
                MutationOperationState::VerifyingCreateAdmission { owned, association },
                crate::irp::PassiveWorkCompletion::VerifyVolume(result),
            ) => {
                // Revocation outranks the association outcome it caused.
                let result = access
                    .authorize_storage()
                    .and(result)
                    .and_then(|()| association.confirmed());
                match result {
                    Ok(()) => self.restart_resolution(owned, None, None, access),
                    Err(error) => MutationStep::Transition(self.complete_error(owned, error)),
                }
            }
            (
                MutationOperationState::CacheWriting { publication },
                crate::irp::PassiveWorkCompletion::Write { owned, result },
            ) => {
                if result == Err(DriverError::PlanRevalidationRequired) {
                    return self.restart_resolution(owned, None, None, access);
                }
                match crate::request::file_info::finish_cached_write(publication, result) {
                    Ok(completion) => MutationStep::Transition(OperationTransition::Complete(
                        self.prepare_success(owned, TopLevelCompletion::Normal(completion)),
                    )),
                    Err(error) => {
                        record_cache_coherency_failure(error, access);
                        MutationStep::Transition(self.complete_error(owned, error))
                    }
                }
            }
            (
                MutationOperationState::CachePurging {
                    owned,
                    epoch,
                    resolve,
                },
                crate::irp::PassiveWorkCompletion::Purge(result),
            )
            | (
                MutationOperationState::MetadataFlushing {
                    owned,
                    epoch,
                    resolve,
                },
                crate::irp::PassiveWorkCompletion::Flush(result),
            ) => match result {
                Ok(()) => MutationStep::Resolve {
                    operation: self,
                    owned,
                    attempt: ResolutionAttempt {
                        epoch,
                        resolve,
                        size_changes: None,
                        deletion: None,
                    },
                    event: DispatchEvent::Admitted,
                },
                Err(DriverError::PlanRevalidationRequired) => {
                    self.restart_resolution(owned, None, None, access)
                }
                Err(error) => {
                    record_cache_coherency_failure(error, access);
                    MutationStep::Transition(self.complete_error(owned, error))
                }
            },
            (
                MutationOperationState::PreparingSizeChange {
                    owned,
                    mut plan,
                    deletion,
                },
                crate::irp::PassiveWorkCompletion::PrepareSizeChange(result),
            ) => match result {
                Ok(size_change) => {
                    if let Err(error) = plan.record_completion(size_change) {
                        return MutationStep::Transition(self.complete_error(owned, error));
                    }
                    if let Some(stream) = plan.next() {
                        self.state = MutationOperationState::PreparingSizeChange {
                            owned,
                            plan,
                            deletion,
                        };
                        MutationStep::Transition(OperationTransition::SubmitPassiveWork {
                            work: crate::irp::PassiveWork::prepare_size_change(
                                stream,
                                self.purge_policy,
                            ),
                            suspended: self,
                        })
                    } else {
                        let size_changes = match plan.into_prepared() {
                            Ok(size_changes) => size_changes,
                            Err(error) => {
                                return MutationStep::Transition(self.complete_error(owned, error));
                            }
                        };
                        self.restart_resolution(owned, size_changes, deletion, access)
                    }
                }
                Err(error) => {
                    record_cache_coherency_failure(error, access);
                    MutationStep::Transition(self.complete_error(owned, error))
                }
            },
            (
                MutationOperationState::PreparingDeletion {
                    owned,
                    size_changes,
                },
                crate::irp::PassiveWorkCompletion::PrepareDeletion(result),
            ) => match result {
                Ok(deletion) => {
                    self.restart_resolution(owned, size_changes, Some(deletion), access)
                }
                Err(error) => {
                    record_cache_coherency_failure(error, access);
                    MutationStep::Transition(self.complete_error(owned, error))
                }
            },
            (
                MutationOperationState::PreparingRelocation { owned },
                crate::irp::PassiveWorkCompletion::PrepareRelocation(result),
            ) => match result {
                Ok(prepared) => {
                    let PreparedMutationRequest::Relocation(relocation) = &mut self.request else {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    };
                    if let Err(error) = relocation.seal(prepared) {
                        return MutationStep::Transition(self.complete_error(owned, error));
                    }
                    self.restart_resolution(owned, None, None, access)
                }
                Err(error) => {
                    record_cache_coherency_failure(error, access);
                    MutationStep::Transition(self.complete_error(owned, error))
                }
            },
            (
                MutationOperationState::FreezingStream { owned },
                crate::irp::PassiveWorkCompletion::FreezeStream(result),
            ) => match result {
                Ok(prepared) => {
                    let PreparedMutationRequest::Frozen {
                        preparation: preparation @ FreezePreparation::Preparing,
                        ..
                    } = &mut self.request
                    else {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    };
                    *preparation = FreezePreparation::Sealed(prepared);
                    self.restart_resolution(owned, None, None, access)
                }
                Err(error) => {
                    record_cache_coherency_failure(error, access);
                    MutationStep::Transition(self.complete_error(owned, error))
                }
            },
            (
                MutationOperationState::PreparingWriteOpen { owned },
                crate::irp::PassiveWorkCompletion::PrepareWriteOpen(result),
            ) => match result {
                Ok(write_open) => {
                    if self.write_open.replace(write_open).is_some() {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    }
                    self.restart_resolution(owned, None, None, access)
                }
                Err(error) => {
                    record_cache_coherency_failure(error, access);
                    MutationStep::Transition(self.complete_error(owned, error))
                }
            },
            _ => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
        }
    }

    /// Applies a volume failure to the commit/checkpoint states that can still observe it.
    fn advance_volume_failure(
        mut self: Box<Self>,
        error: DriverError,
        access: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        let state = core::mem::replace(&mut self.state, MutationOperationState::Terminal);
        let transition = match state {
            MutationOperationState::AwaitingCommit { owned, .. } => {
                self.complete_error(owned, error)
            }
            MutationOperationState::AwaitingVisibility { context, .. } => {
                self.fail_commit_path(context, error, access)
            }
            MutationOperationState::AwaitingCheckpoint(pending) => {
                // Write-through and paging requests can still own their upper completion.
                drop(pending);
                access.record_durability_unknown();
                if let Some(acknowledgment) = self.checkpoint_acknowledgment.take() {
                    self.fail_acknowledgment(acknowledgment, error)
                } else {
                    OperationTransition::Retired
                }
            }
            _ => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
        };
        MutationStep::Transition(transition)
    }

    /// Repeats namespace resolution once the awaited handle release has been observed.
    fn advance_handle_release(
        mut self: Box<Self>,
        permit: crate::irp::reactor::BarrierPermit,
        access: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        let state = core::mem::replace(&mut self.state, MutationOperationState::Terminal);
        match state {
            MutationOperationState::AwaitingHandleRelease { owned }
                if matches!(permit.into_barrier(), Barrier::HandleRelease { .. }) =>
            {
                self.restart_resolution(owned, None, None, access)
            }
            _ => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
        }
    }

    /// Integrates one event, returning resolution work only after this phase's temporaries die.
    ///
    /// The independent frame is required by the bounded kernel stack. Commit and checkpoint
    /// state transitions must not remain on the stack while namespace traversal calls the OS.
    #[inline(never)]
    fn advance_event(
        mut self: Box<Self>,
        event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        let event = match event {
            CompletionEvent::BarrierReleased(permit) => {
                return self.advance_handle_release(permit, access);
            }
            CompletionEvent::Dispatch(event) => event,
            CompletionEvent::PassiveCompleted(completion) => {
                return self.advance_passive_completion(completion, access);
            }
            CompletionEvent::HandleDrained(_)
            | CompletionEvent::SnapshotCompleted(_)
            | CompletionEvent::TrimCompleted { .. } => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption(
                )
                .bugcheck();
            }
            CompletionEvent::VolumeFailed(error) => {
                return self.advance_volume_failure(error, access);
            }
        };
        let state = core::mem::replace(&mut self.state, MutationOperationState::Terminal);
        match state {
            MutationOperationState::AbortingCreate {
                owned,
                publication,
                continuation,
            } => MutationStep::Transition(self.abort_create(owned, publication, continuation)),
            MutationOperationState::RestartingAfterAbort { owned } => {
                if matches!(event, DispatchEvent::CancelRequested) {
                    MutationStep::Transition(
                        self.complete_error(owned, DriverError::from(Error::OperationCancelled)),
                    )
                } else {
                    self.restart_resolution(owned, None, None, access)
                }
            }

            MutationOperationState::CheckingOplock {
                owned,
                check,
                resume,
            } => match event {
                DispatchEvent::Admitted => {
                    self.state = MutationOperationState::OplockDelegated { resume };
                    MutationStep::Transition(OperationTransition::CheckOplock {
                        check,
                        owned,
                        suspended: self,
                    })
                }
                DispatchEvent::CancelRequested => MutationStep::Transition(
                    self.complete_error(owned, DriverError::from(Error::OperationCancelled)),
                ),
                _ => MutationStep::Transition(
                    self.complete_error(owned, DriverError::InvalidDeviceRequest),
                ),
            },
            MutationOperationState::OplockReady {
                owned,
                status,
                resume,
            } => self.resume_oplock_event(owned, status, resume, event, access),
            MutationOperationState::OplockDelegated { .. } => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
            MutationOperationState::Resolving {
                owned,
                epoch,
                resolve,
                size_changes,
                deletion,
            } => {
                if matches!(event, DispatchEvent::Admitted) {
                    return self.prepare_resolution(
                        owned,
                        ResolutionAttempt {
                            epoch,
                            resolve,
                            size_changes,
                            deletion,
                        },
                        access,
                    );
                }
                MutationStep::Resolve {
                    operation: self,
                    owned,
                    attempt: ResolutionAttempt {
                        epoch,
                        resolve,
                        size_changes,
                        deletion,
                    },
                    event,
                }
            }
            MutationOperationState::CacheWriting { .. } => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
            MutationOperationState::CachePurging { owned, .. }
            | MutationOperationState::MetadataFlushing { owned, .. }
            | MutationOperationState::PreparingSizeChange { owned, .. }
            | MutationOperationState::AwaitingHandleRelease { owned }
            | MutationOperationState::VerifyingCreateAdmission { owned, .. }
            | MutationOperationState::PreparingDeletion { owned, .. }
            | MutationOperationState::PreparingWriteOpen { owned }
            | MutationOperationState::PreparingRelocation { owned }
            | MutationOperationState::FreezingStream { owned } => match event {
                DispatchEvent::CancelRequested => MutationStep::Transition(
                    self.complete_error(owned, DriverError::from(Error::OperationCancelled)),
                ),
                _ => MutationStep::Transition(
                    self.complete_error(owned, DriverError::InvalidDeviceRequest),
                ),
            },
            state @ MutationOperationState::AwaitingIntent { .. } => {
                self.state = state;
                MutationStep::Reserve {
                    operation: self,
                    event,
                }
            }
            state @ MutationOperationState::AwaitingCommit { .. } => {
                self.state = state;
                MutationStep::PrepareCommit {
                    operation: self,
                    event,
                }
            }
            MutationOperationState::CommitIo { context, phase } => {
                MutationStep::Transition(self.advance_commit_io(context, phase, event, access))
            }
            MutationOperationState::AwaitingVisibility { context, durable } => {
                let DispatchEvent::VisibilityGranted(visibility) = event else {
                    return MutationStep::Transition(self.fail_commit_path(
                        context,
                        Error::DeviceIo.into(),
                        access,
                    ));
                };
                self.state = MutationOperationState::PublishingDurable {
                    context,
                    durable,
                    visibility,
                };
                MutationStep::Transition(OperationTransition::Publish { publication: self })
            }
            MutationOperationState::PublishingDurable { context, .. } => MutationStep::Transition(
                self.fail_commit_path(context, Error::DeviceIo.into(), access),
            ),
            MutationOperationState::AwaitingCheckpoint(pending) => {
                self.await_checkpoint(pending, event, access)
            }
            MutationOperationState::CheckpointIo {
                phase,
                publication,
                epoch,
            } => MutationStep::Transition(self.advance_checkpoint_io(
                phase,
                publication,
                epoch,
                event,
                access,
            )),
            MutationOperationState::PublishingCheckpoint { publication, .. } => {
                MutationStep::Transition(self.fail_checkpoint(
                    publication,
                    StorageFailureClass::DurabilityUnknown { completed: 0 },
                    access,
                ))
            }
            MutationOperationState::Terminal => {
                MutationStep::Transition(OperationTransition::Retired)
            }
        }
    }

    /// Routes a completed oplock break to the continuation that owns its exclusion.
    fn resume_oplock_event(
        mut self: Box<Self>,
        owned: OwnedIrp,
        status: wdk_sys::NTSTATUS,
        resume: OplockResume,
        event: DispatchEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        let oplock_error = match event {
            DispatchEvent::CancelRequested => Some(DriverError::from(Error::OperationCancelled)),
            DispatchEvent::Admitted if status >= STATUS_SUCCESS => None,
            DispatchEvent::Admitted => Some(DriverError::OplockFailure(status)),
            _ => {
                return MutationStep::Transition(
                    self.complete_error(owned, DriverError::InvalidDeviceRequest),
                );
            }
        };
        match resume {
            OplockResume::RestartMetadataMutation => {
                if let Some(error) = oplock_error {
                    return MutationStep::Transition(self.complete_error(owned, error));
                }
                self.restart_resolution(owned, None, None, access)
            }
            OplockResume::ContinueResolution { epoch, resolve } => {
                if let Some(error) = oplock_error {
                    if self.request.kind() != MutationRequestKind::CleanupDeletion {
                        return MutationStep::Transition(self.complete_error(owned, error));
                    }
                    if self.cleanup_deferred_error.is_none() {
                        self.cleanup_deferred_error = Some(error);
                    }
                }
                self.prepare_resolution(
                    owned,
                    ResolutionAttempt {
                        epoch,
                        resolve,
                        size_changes: None,
                        deletion: None,
                    },
                    access,
                )
            }
            OplockResume::RestartExistingCreate { plan, exclusion } => {
                if let Some(error) = oplock_error {
                    return MutationStep::Transition(self.complete_error(owned, error));
                }
                let result = plan.checked(status, exclusion);
                match result {
                    Ok(checked) => {
                        self.create_oplock = Some(checked);
                        self.restart_resolution(owned, None, None, access)
                    }
                    Err(error) => MutationStep::Transition(self.complete_error(owned, error)),
                }
            }
            OplockResume::RestartCleanupDeletion { parent } => {
                if let Some(error) = oplock_error {
                    return MutationStep::Transition(self.complete_error(owned, error));
                }
                if self.request.kind() != MutationRequestKind::CleanupDeletion
                    || self.cleanup_deletion.is_none()
                {
                    return MutationStep::Transition(
                        self.complete_error(owned, DriverError::InternalInvariantViolation),
                    );
                }
                if !self
                    .cleanup_parent_oplock
                    .iter()
                    .any(|authority| authority.authorizes(parent))
                {
                    return MutationStep::Transition(
                        self.complete_error(owned, DriverError::InternalInvariantViolation),
                    );
                }
                self.restart_resolution(owned, None, None, access)
            }
            OplockResume::ContinueNamespaceOplocks { pending } => {
                if let Some(error) = oplock_error {
                    return MutationStep::Transition(self.complete_error(owned, error));
                }
                if !matches!(
                    self.request.kind(),
                    MutationRequestKind::Create | MutationRequestKind::SetInformation
                ) || self.namespace_oplocks.is_some()
                {
                    return MutationStep::Transition(
                        self.complete_error(owned, DriverError::InternalInvariantViolation),
                    );
                }
                self.continue_namespace_oplocks(owned, pending, access)
            }
            OplockResume::ContinueDescendantOplocks { pending } => {
                if let Some(error) = oplock_error {
                    return MutationStep::Transition(self.complete_error(owned, error));
                }
                if self.request.kind() != MutationRequestKind::SetInformation
                    || self.descendant_oplocks.is_some()
                {
                    return MutationStep::Transition(
                        self.complete_error(owned, DriverError::InternalInvariantViolation),
                    );
                }
                self.continue_descendant_oplocks(owned, pending, access)
            }
        }
    }
}

impl MountedVolumeOperation for MutationRequestOperation {
    fn mounted_writes(&mut self) -> Option<&mut dyn ext4_core::WritePartner> {
        match &mut self.state {
            MutationOperationState::CheckpointIo {
                phase: CheckpointIoPhase::HomeWrite { pending },
                ..
            } => Some(pending),
            MutationOperationState::CommitIo {
                phase: CommitIoPhase::PrecommitWrite { pending },
                ..
            } => Some(pending),
            _ => None,
        }
    }

    fn append_reservation(&self) -> Option<&ReservedMutation> {
        if let MutationOperationState::AwaitingCommit { reserved, .. } = &self.state
            && self.completion_durability == ext4_core::MutationCompletionDurability::JournalCommit
            && self.paging.is_none()
            && self.paging_create.is_none()
        {
            return Some(reserved);
        }
        None
    }

    fn advance_mounted(
        self: Box<Self>,
        event: CompletionEvent,
        access: &mut MountedVolumeAccess<'_>,
    ) -> OperationTransition {
        let mut step = self.advance_event(event, access);
        loop {
            match step {
                MutationStep::Transition(transition) => return transition,
                MutationStep::Reserve { operation, event } => {
                    step = operation.reserve_mutation(event, access);
                }
                MutationStep::PrepareCommit { operation, event } => {
                    step = operation.prepare_commit(event, access);
                }
                MutationStep::Resolve {
                    operation,
                    owned,
                    attempt,
                    event,
                } => {
                    step = operation.advance_resolution(owned, attempt, event, access);
                }
            }
        }
    }

    fn record_mounted_storage_failure(
        &mut self,
        failure: StorageFailureClass,
        access: &mut MountedVolumeAccess<'_>,
    ) {
        if matches!(
            (&self.state, failure),
            (
                MutationOperationState::CommitIo { .. },
                StorageFailureClass::DurabilityUnknown { .. }
            )
        ) && let Some(deletion) = self.cleanup_deletion.as_mut()
        {
            deletion.preserve_pending_after_uncertain_effect();
        }
        match (&self.state, failure) {
            (_, StorageFailureClass::ReadUnreliable) => {
                access.record_read_unreliable();
            }
            (
                MutationOperationState::CommitIo { .. },
                StorageFailureClass::DurabilityUnknown { .. },
            ) => {
                access.record_durability_unknown();
            }
            (MutationOperationState::CheckpointIo { .. }, StorageFailureClass::Terminal) => {
                access.record_durable_abort();
            }
            (
                MutationOperationState::CheckpointIo { .. },
                StorageFailureClass::DurabilityUnknown { .. },
            ) => {
                access.record_durability_unknown();
            }
            (
                MutationOperationState::Resolving { .. },
                StorageFailureClass::Terminal | StorageFailureClass::DurabilityUnknown { .. },
            )
            | (
                MutationOperationState::AwaitingIntent { .. }
                | MutationOperationState::VerifyingCreateAdmission { .. }
                | MutationOperationState::AbortingCreate { .. }
                | MutationOperationState::RestartingAfterAbort { .. }
                | MutationOperationState::CheckingOplock { .. }
                | MutationOperationState::OplockDelegated { .. }
                | MutationOperationState::OplockReady { .. }
                | MutationOperationState::AwaitingCommit { .. }
                | MutationOperationState::PreparingSizeChange { .. }
                | MutationOperationState::PreparingDeletion { .. }
                | MutationOperationState::PreparingWriteOpen { .. }
                | MutationOperationState::PreparingRelocation { .. }
                | MutationOperationState::FreezingStream { .. }
                | MutationOperationState::AwaitingHandleRelease { .. }
                | MutationOperationState::CacheWriting { .. }
                | MutationOperationState::CachePurging { .. }
                | MutationOperationState::MetadataFlushing { .. }
                | MutationOperationState::AwaitingVisibility { .. }
                | MutationOperationState::PublishingDurable { .. }
                | MutationOperationState::AwaitingCheckpoint(_)
                | MutationOperationState::PublishingCheckpoint { .. }
                | MutationOperationState::Terminal,
                _,
            )
            | (MutationOperationState::CommitIo { .. }, StorageFailureClass::Terminal) => {}
        }
    }
}

#[expect(
    unsafe_code,
    reason = "the mutation operation moves through the sole reactor while all raw identities remain retained"
)]
// SAFETY: Every raw identity names VCB/FCB/FILE_OBJECT storage retained through reactor drain;
// mutable access is confined to the sole reactor thread and completion envelopes move only owned
// state. A pending create remains in the active mounted reactor through native verification,
// retaining its original VPB; only the actor inspects that association under the global VPB lock.
unsafe impl Send for MutationRequestOperation {}

/// Allocates one concrete journaled mutation operation.
/// # Errors
///
/// Returns the still-owned IRP when mutation admission or operation allocation fails.
pub(crate) fn mutation(
    owned: OwnedIrp,
    kind: MutationRequestKind,
    access: &mut MountedVolumeAccess<'_>,
) -> Result<Box<dyn CompletionOperation>, AdmitOperationError> {
    match kind {
        MutationRequestKind::AddEncryptionKey => {
            keys::KeyRequestOperation::try_new(owned, crate::irp::PreparedKeyControl::Add, access)
        }
        MutationRequestKind::RemoveEncryptionKey => keys::KeyRequestOperation::try_new(
            owned,
            crate::irp::PreparedKeyControl::Remove,
            access,
        ),
        _ => MutationRequestOperation::try_new(
            owned,
            kind,
            crate::kernel::time::current_ext4_timestamp,
            access,
        )
        .map(|operation| -> Box<dyn CompletionOperation> { operation }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Errors
    /// Propagates mounted fixture and mutation admission failures.
    /// # Panics
    /// Fails if admission skips resolution, or if a mutation cancelled before its purge or
    /// writeback was queued reports another status.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the completed IRP status is the property under test; setup errors propagate separately"
    )]
    fn cancelled_cache_preparation_completes_the_retained_mutation() -> DriverResult<()> {
        let waits: [fn(OwnedIrp, EpochLease, MutationResolveOperation) -> MutationOperationState;
            2] = [
            |owned, epoch, resolve| MutationOperationState::CachePurging {
                owned,
                epoch,
                resolve,
            },
            |owned, epoch, resolve| MutationOperationState::MetadataFlushing {
                owned,
                epoch,
                resolve,
            },
        ];
        for wait in waits {
            let status = crate::irp::reactor::cancel_before_native_work(|owned, access| {
                let mut operation = MutationRequestOperation::try_new(
                    owned,
                    MutationRequestKind::ReleaseAllocation,
                    || Ok(ext4_core::Ext4Timestamp::from_seconds(10)),
                    access,
                )?;
                let state =
                    core::mem::replace(&mut operation.state, MutationOperationState::Terminal);
                assert!(matches!(state, MutationOperationState::Resolving { .. }));
                if let MutationOperationState::Resolving {
                    owned,
                    epoch,
                    resolve,
                    ..
                } = state
                {
                    operation.state = wait(owned, epoch, resolve);
                }
                Ok(operation)
            })?;
            assert_eq!(status, wdk_sys::STATUS_CANCELLED);
        }
        Ok(())
    }
}
