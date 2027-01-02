//! Existing-node create admission, native gates, and restartable publication.

use core::{num::NonZeroU32, ptr::NonNull};

use ext4_core::{CommittedReadPass, DirectoryNodeId, NodeId};

use crate::{
    irp::{
        AtomicOplockReservation, CreateAction, CreateCompletion, CreateDeletion, CreateDisposition,
        CreateTargetRequirement, PendingIrpLease, RegularFileWriteAccess,
    },
    kernel::status::{DriverError, DriverResult},
    metadata::{WindowsFileId, WindowsNodeMetadata},
    request::{ea::CreateEa, paging_file},
    state::{
        CommittedNodeStreamMetadata, ExistingStreamResidency, FileControlBlock,
        MountedVolumeAccess, NodeStreamMetadata, OpenedAliases, OpenedLocation, OpenedNodeMode,
        PendingFileDeletion, PreparedStreamWriteOpen, ShareClaim, UninitializedFileObject,
        VolumeControlBlock,
    },
};

use super::attachment::{CreateHandlePolicy, PendingFileControlBlockClaim, PreparedNodeAttachment};
use super::target::{ResolvedNode, ResolvedParentDirectory, TargetDirectoryLeaf};
use super::{
    AuthorizedOpen, CreateCompletionOwner, CreatePass, CreateResolution, DriverMutationPass,
    RequestedCreationMetadata,
};

/// Exact stream and current sharing observation that select one native create break.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CreateOplockPlan {
    /// Identity resolved and authorized before any share claim.
    pub(crate) node: NodeId,
    /// Immutable create option semantics.
    pub(crate) policy: crate::irp::OplockCreatePolicy,
    /// Current share compatibility, reobserved when the resolver resumes.
    pub(crate) sharing: crate::irp::CreateSharingCheck,
}

/// Only a resident stream can require FsRtl to run outside the current read pass.
#[derive(Debug)]
pub(crate) struct ResidentCreateOplock {
    /// Share compatibility at stream selection.
    pub(crate) plan: CreateOplockPlan,
    /// Locks out new grants until completion or abort.
    pub(crate) exclusion: crate::state::OplockMutationLease,
    /// Pins the selected stream for native dispatch.
    pub(crate) stream: crate::state::OplockStreamLease,
}

/// Successful break observation that owns its node's grant exclusion through publication.
#[derive(Debug)]
pub(crate) struct CheckedCreateOplock {
    /// Prevents a new grant from invalidating this result before the open is published or aborted.
    _exclusion: crate::state::OplockMutationLease,
    /// Exact preflight inputs whose native check completed.
    plan: CreateOplockPlan,
    /// Native success that must survive subsequent share admission and handle publication.
    status: wdk_sys::NTSTATUS,
}

impl CheckedCreateOplock {
    /// Atomic establishment may bypass only its own exclusion, never another mutation's lease.
    pub(crate) fn permits_atomic_establishment(&self) -> bool {
        self._exclusion.permits_atomic_grant()
    }
}

impl CreateOplockPlan {
    /// Seals the native result before a resolver can admit a share claim.
    /// # Errors
    /// Preserves native rejection and rejects success statuses outside the selected protocol.
    pub(crate) fn checked(
        self,
        status: wdk_sys::NTSTATUS,
        exclusion: crate::state::OplockMutationLease,
    ) -> DriverResult<CheckedCreateOplock> {
        if !exclusion.covers_node(self.node) {
            return Err(DriverError::InternalInvariantViolation);
        }
        if status < wdk_sys::STATUS_SUCCESS {
            return Err(DriverError::OplockFailure(status));
        }
        if status != wdk_sys::STATUS_SUCCESS
            && !(status == wdk_sys::STATUS_OPLOCK_BREAK_IN_PROGRESS
                && self.policy == crate::irp::OplockCreatePolicy::CompleteIfOplocked)
        {
            return Err(DriverError::InternalInvariantViolation);
        }
        Ok(CheckedCreateOplock {
            plan: self,
            status,
            _exclusion: exclusion,
        })
    }
}

/// A nonblocking break can precede a failed share claim; that accepted effect survives failure.
fn share_admission_error(status: wdk_sys::NTSTATUS, error: DriverError) -> DriverError {
    if status == wdk_sys::STATUS_OPLOCK_BREAK_IN_PROGRESS
        && error == DriverError::ShareAccessConflict
    {
        DriverError::ShareAccessConflictDuringOplockBreak
    } else {
        error
    }
}

/// Reobserves sharing before any claim and retains successful preflight only for identical inputs.
/// # Errors
/// Returns malformed FILE_OBJECT or native observation failures without admitting an open.
fn existing_oplock_plan(
    request: &mut AuthorizedOpen<'_>,
    node: NodeId,
    location: &OpenedLocation,
    operations: &MountedVolumeAccess<'_>,
    checked: &mut Option<CheckedCreateOplock>,
) -> DriverResult<Option<ResidentCreateOplock>> {
    let parameters = request.parameters();
    let access = request
        .granted_access()
        .including_for_operation(parameters.existing_operation_required_access());
    let sharing = request.with_file_object(|file| {
        operations.check_existing_create_sharing(
            node,
            location,
            file.kernel_file_object(),
            access,
            parameters.share_access(),
        )
    });
    let sharing = match sharing {
        Ok(()) => crate::irp::CreateSharingCheck::Compatible,
        Err(DriverError::ShareAccessConflict) => crate::irp::CreateSharingCheck::Conflict,
        Err(error) => return Err(error),
    };
    let plan = CreateOplockPlan {
        node,
        policy: parameters.oplock_policy(),
        sharing,
    };
    if checked.as_ref().is_some_and(|checked| checked.plan == plan) {
        return Ok(None);
    }
    drop(checked.take());
    let (exclusion, stream) = operations.acquire_node_oplock_mutation(node)?;
    if let Some(stream) = stream {
        return Ok(Some(ResidentCreateOplock {
            plan,
            exclusion,
            stream,
        }));
    }
    // Absence and grant exclusion are established under the same ledger lock.
    // No native call or suspension separates this observation from share admission.
    *checked = Some(plan.checked(wdk_sys::STATUS_SUCCESS, exclusion)?);
    Ok(None)
}

/// Native image-section work required before an existing handle claim may be published.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExistingWriteOpenRequirement {
    /// No standalone image gate: the stream is new, read-only, or covered by reset admission.
    NotRequired,
    /// A resident regular-file stream must exclude an executable image before attachment.
    FlushImageSection,
}

/// Oplock admission retained by one provisional existing-node create claim.
#[derive(Debug)]
enum ExistingCreateOplockState {
    /// No break occurred, or the exact requested break protocol completed normally.
    Ready,
    /// The successful create must report that its requested nonblocking break is still underway.
    BreakInProgress,
    /// The create IRP must establish its encoded atomic oplock before any later native gate.
    Reserve(NonZeroU32),
    /// FsRtl established the oplock and this state exclusively owns success-or-backout authority.
    Reserved(AtomicOplockReservation),
}

impl ExistingCreateOplockState {
    /// Selects atomic establishment after the independent break and share protocols succeed.
    const fn from_policy(policy: crate::irp::OplockCreatePolicy, open_count: NonZeroU32) -> Self {
        match policy {
            crate::irp::OplockCreatePolicy::Ordinary
            | crate::irp::OplockCreatePolicy::CompleteIfOplocked => Self::Ready,
            crate::irp::OplockCreatePolicy::RequireUnbrokenOplock
            | crate::irp::OplockCreatePolicy::ReserveFilter => Self::Reserve(open_count),
        }
    }
}

impl ExistingWriteOpenRequirement {
    /// Selects the native gate for an already classified regular-file admission.
    const fn for_regular_file(
        write_access: RegularFileWriteAccess,
        residency: ExistingStreamResidency,
    ) -> Self {
        match (write_access, residency) {
            (
                RegularFileWriteAccess::AppendOnly | RegularFileWriteAccess::Positional,
                ExistingStreamResidency::Resident,
            ) => Self::FlushImageSection,
            (RegularFileWriteAccess::Denied, _)
            | (
                RegularFileWriteAccess::AppendOnly | RegularFileWriteAccess::Positional,
                ExistingStreamResidency::FirstOpen,
            ) => Self::NotRequired,
        }
    }
}

/// Distinct Windows reset semantics for an existing stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExistingFileReset {
    /// Preserve creation time and merge attributes.
    Overwrite,
    /// Reset creation time and replace attributes.
    Supersede,
}

impl ExistingFileReset {
    /// Requires explicit HIDDEN/SYSTEM acknowledgement before a destructive reset and selects
    /// whether the remaining attributes are merged or replaced.
    /// # Errors
    /// Returns access denied when a protected existing attribute is absent from the request.
    fn attributes(self, current: u32, requested: u32) -> DriverResult<u32> {
        let protected = current & (wdk_sys::FILE_ATTRIBUTE_HIDDEN | wdk_sys::FILE_ATTRIBUTE_SYSTEM);
        if protected & !requested != 0 {
            return Err(DriverError::AccessDenied);
        }
        Ok(match self {
            Self::Overwrite => current | requested,
            Self::Supersede => requested,
        })
    }
}

/// Intent fixed before native oplock and image gates; reset metadata stays owned across replay.
#[derive(Debug)]
enum ExistingCreateIntent {
    /// Existing stream requires only handle attachment.
    Open(CreateAction),
    /// Existing regular stream requires a journaled reset before attachment.
    Reset {
        /// Attribute and timestamp behavior of this reset.
        reset: ExistingFileReset,
        /// Caller-supplied replacement metadata.
        metadata: RequestedCreationMetadata,
        /// Replacement Windows EA set.
        ea: CreateEa,
    },
}

impl ExistingCreateIntent {
    /// Returns the result fixed by this semantic intent.
    const fn action(&self) -> CreateAction {
        match self {
            Self::Open(action) => *action,
            Self::Reset {
                reset: ExistingFileReset::Overwrite,
                ..
            } => CreateAction::Overwritten,
            Self::Reset {
                reset: ExistingFileReset::Supersede,
                ..
            } => CreateAction::Superseded,
        }
    }
}

/// Committed stream metadata observed for this exact name resolution.
struct CommittedOpenTarget {
    /// Mounted owner used when the share claim is recorded.
    volume: NonNull<VolumeControlBlock>,
    /// Identity and interpretation to preserve across suspension.
    node: ResolvedNode,
    /// Stream dimensions from the same committed pass that resolved the node.
    stream: CommittedNodeStreamMetadata,
}

impl CommittedOpenTarget {
    /// Observes the stream dimensions of the selected node before share admission.
    /// # Errors
    /// Returns metadata or geometry errors before taking a share claim.
    fn observe(
        node: ResolvedNode,
        operations: &MountedVolumeAccess<'_>,
        read: &mut impl CommittedReadPass,
    ) -> DriverResult<Self> {
        let metadata =
            crate::metadata::load_node_metadata(read, node.node, operations.attribute_source())?;
        Self::from_snapshot(node, operations, metadata)
    }

    /// Binds the selected node to metadata already observed in this committed pass.
    /// # Errors
    /// Returns a node identity invariant or a stream size conversion failure.
    fn from_snapshot(
        node: ResolvedNode,
        operations: &MountedVolumeAccess<'_>,
        metadata: WindowsNodeMetadata,
    ) -> DriverResult<Self> {
        if metadata.node() != node.node {
            return Err(DriverError::InternalInvariantViolation);
        }
        let stream = CommittedNodeStreamMetadata::new(
            NodeStreamMetadata::try_from_snapshot(
                metadata,
                operations.volume_geometry().cluster_size(),
            )?,
            operations.current_epoch_sequence(),
        );
        Ok(Self {
            volume: operations.file_object_owner(),
            node,
            stream,
        })
    }
}

/// Fully allocated existing-node open retained while a native check runs outside the actor.
#[derive(Debug)]
pub(crate) struct PendingExistingCreateOpen {
    /// Initial allocation bound selected before any reset commits.
    paging_target: Option<ext4_core::FileSize>,
    /// Native setup and FCB retention move to the operation after initial publication.
    paging: Option<paging_file::PagingInitialization>,
    /// Prepared handle and the provisional share claim retaining its stream.
    attachment: PreparedNodeAttachment,
    /// Exact inode and namespace identity selected before the native call.
    target: ResolvedNode,
    /// Same authenticated allocation observed before the FCB share claim.
    allocation: WindowsFileId,
    /// Complete authorized handle policy fixed before the native call.
    policy: CreateHandlePolicy,
    /// Existing-open or journaled-reset contract fixed before native work.
    intent: ExistingCreateIntent,
    /// Whether native image-section exclusion is required for this exact claim.
    write_open: ExistingWriteOpenRequirement,
    /// Create-specific oplock conflict state sealed before image exclusion or attachment.
    oplock: ExistingCreateOplockState,
}

impl PendingExistingCreateOpen {
    /// Transfers unique setup ownership after the initial inode transaction commits.
    pub(crate) fn take_paging(&mut self) -> Option<paging_file::PagingInitialization> {
        self.paging.take()
    }
    /// Allocates and admits every resource needed before any MM call can occur.
    /// # Errors
    ///
    /// Returns allocation, FILE_OBJECT validation, FCB admission, share, or oplock errors.
    fn prepare(
        request: &mut AuthorizedOpen<'_>,
        target: CommittedOpenTarget,
        policy: CreateHandlePolicy,
        pending_deletion: Option<PendingFileDeletion>,
        intent: ExistingCreateIntent,
        checked: &CheckedCreateOplock,
        aliases: OpenedAliases,
    ) -> DriverResult<Self> {
        let CommittedOpenTarget {
            volume,
            node: target,
            stream,
        } = target;
        let ResolvedNode {
            node,
            node_mode,
            location,
        } = target;
        if stream.node() != node
            || checked.plan.node != node
            || checked.plan.policy != policy.oplock_policy()
        {
            return Err(DriverError::InternalInvariantViolation);
        }
        let file_object =
            request.with_file_object(|file_object| Ok(file_object.kernel_file_object()))?;
        let admission = VolumeControlBlock::open_existing_file_control_block(
            volume,
            stream,
            ShareClaim {
                file: file_object,
                location: &location,
                access: policy.granted_access(),
                sharing: policy.share_access(),
            },
            crate::state::ExistingNodeOpenPolicy {
                operation_access: policy.existing_operation_access(),
                oplock_policy: policy.oplock_policy(),
                file_mode: policy.file_mode(),
            },
        )
        .map_err(|error| share_admission_error(checked.status, error))?;
        let (fcb, residency, share) = admission.into_parts();
        let claim = PendingFileControlBlockClaim::new(fcb, file_object, share.link);
        if policy.file_mode() == crate::irp::CreateFileMode::PagingFile {
            if node_mode != OpenedNodeMode::Direct
                || policy.regular_file_write_access() != RegularFileWriteAccess::Positional
            {
                return Err(DriverError::ShareAccessConflict);
            }
            let acknowledged = claim.paging_file_length();
            if acknowledged != 0 {
                if !matches!(intent, ExistingCreateIntent::Open(_)) {
                    return Err(DriverError::ShareAccessConflict);
                }
            } else if residency != ExistingStreamResidency::FirstOpen || share.open_count.get() != 1
            {
                return Err(DriverError::ShareAccessConflict);
            }
        }
        let allocation_reserved = policy.file_mode() == crate::irp::CreateFileMode::Ordinary
            && matches!(&intent, ExistingCreateIntent::Reset { metadata, .. } if metadata.allocation > 0);
        let attachment = PreparedNodeAttachment::prepare(
            claim,
            node,
            node_mode,
            share.location,
            policy,
            pending_deletion,
            allocation_reserved,
        )?
        .with_opened_aliases(aliases);
        let write_open = match node {
            // Reset admission belongs to the final size plan: it checks image and data sections
            // under one permit, including when the existing EOF is already zero.
            NodeId::File(_) if matches!(intent, ExistingCreateIntent::Reset { .. }) => {
                ExistingWriteOpenRequirement::NotRequired
            }
            NodeId::File(_) if policy.file_mode() == crate::irp::CreateFileMode::PagingFile => {
                ExistingWriteOpenRequirement::NotRequired
            }
            NodeId::File(_) => ExistingWriteOpenRequirement::for_regular_file(
                policy.regular_file_write_access(),
                residency,
            ),
            NodeId::Directory(_) | NodeId::Symlink(_) => ExistingWriteOpenRequirement::NotRequired,
        };
        let oplock = if checked.status == wdk_sys::STATUS_OPLOCK_BREAK_IN_PROGRESS {
            ExistingCreateOplockState::BreakInProgress
        } else {
            ExistingCreateOplockState::from_policy(policy.oplock_policy(), share.open_count)
        };
        Ok(Self {
            paging_target: None,
            paging: None,
            attachment,
            allocation: stream.snapshot().file_id(),
            target: ResolvedNode {
                node,
                node_mode,
                location,
            },
            policy,
            intent,
            write_open,
            oplock,
        })
    }

    /// Returns the exact stream and admitted count whose create IRP must reserve an atomic oplock.
    fn oplock_reservation_target(&self) -> Option<(NonNull<FileControlBlock>, NonZeroU32)> {
        match &self.oplock {
            ExistingCreateOplockState::Reserve(open_count) => {
                Some((self.attachment.claim().file_control_block(), *open_count))
            }
            ExistingCreateOplockState::Ready
            | ExistingCreateOplockState::BreakInProgress
            | ExistingCreateOplockState::Reserved(_) => None,
        }
    }

    /// Seals one reservation returned for this exact provisional FCB claim.
    pub(crate) fn accept_oplock_reservation(&mut self, reservation: AtomicOplockReservation) {
        if !matches!(&self.oplock, ExistingCreateOplockState::Reserve(_))
            || !reservation.identifies(self.attachment.claim().file_control_block())
        {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        }
        self.oplock = ExistingCreateOplockState::Reserved(reservation);
    }

    /// Backs out an atomic oplock while retaining the unpublished claim on denied admission.
    /// # Errors
    ///
    /// NativeAdmissionDenied retains one-shot authority for retry; native entry consumes it
    /// even when FsRtl reports failure.
    pub(crate) fn abort(&mut self, owned: &crate::irp::OwnedIrp) -> DriverResult<()> {
        let result = match &mut self.oplock {
            ExistingCreateOplockState::Reserved(reservation) => reservation.backout(owned),
            ExistingCreateOplockState::Ready
            | ExistingCreateOplockState::BreakInProgress
            | ExistingCreateOplockState::Reserve(_) => Ok(()),
        };
        if result != Err(DriverError::NativeAdmissionDenied) {
            self.oplock = ExistingCreateOplockState::Ready;
        }
        result
    }

    /// Returns the exact resident stream that needs native image-section exclusion.
    fn write_open_target(&self) -> Option<(NonNull<FileControlBlock>, NodeId)> {
        match self.write_open {
            ExistingWriteOpenRequirement::NotRequired => None,
            ExistingWriteOpenRequirement::FlushImageSection => Some((
                self.attachment.claim().file_control_block(),
                self.target.node,
            )),
        }
    }

    /// Identifies the validated reset and selected link retained across native image and truncation gates.
    pub(crate) fn reset_target(&self) -> Option<(NodeId, &OpenedLocation)> {
        match self.intent {
            ExistingCreateIntent::Reset { .. } => Some((self.target.node, &self.target.location)),
            ExistingCreateIntent::Open(_) => None,
        }
    }

    /// Validates the retained image gate before staging or consuming attachment authority.
    /// # Errors
    /// Returns an invariant failure when the worker result does not belong to this claim.
    fn validate_gate(&self, gate: Option<&PreparedStreamWriteOpen>) -> DriverResult<()> {
        match (self.write_open, gate) {
            (ExistingWriteOpenRequirement::NotRequired, None) => Ok(()),
            (ExistingWriteOpenRequirement::FlushImageSection, Some(gate))
                if gate.authorizes(
                    self.attachment.claim().file_control_block(),
                    self.target.node,
                ) =>
            {
                Ok(())
            }
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Consumes a completed open, or a reset whose metadata is published.
    fn complete(
        mut self,
        gate: Option<&PreparedStreamWriteOpen>,
        operations: &mut MountedVolumeAccess<'_>,
    ) -> CreateCompletion {
        if self.validate_gate(gate).is_err() {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        }
        let action = self.intent.action();
        let oplock = core::mem::replace(&mut self.oplock, ExistingCreateOplockState::Ready);
        let completion = match oplock {
            ExistingCreateOplockState::Ready => {
                CreateCompletion::Handle(action, self.policy.granted_access())
            }
            ExistingCreateOplockState::BreakInProgress => {
                CreateCompletion::OplockBreakInProgress(action, self.policy.granted_access())
            }
            ExistingCreateOplockState::Reserved(reservation) => {
                reservation.publish();
                CreateCompletion::Handle(action, self.policy.granted_access())
            }
            ExistingCreateOplockState::Reserve(_) => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            }
        };
        self.attachment.publish(operations);
        completion
    }
}

/// Selects the remaining native gate or stages a reset after every gate is sealed.
/// # Errors
/// Returns gate validation or reset mutation failures before any handle publication.
fn select_existing_open_gate(
    pending: PendingExistingCreateOpen,
    pending_existing: &mut Option<PendingExistingCreateOpen>,
    operations: &MountedVolumeAccess<'_>,
    mutation: &mut impl CreatePass,
) -> DriverResult<CreateResolution> {
    if let Some((fcb, open_count)) = pending.oplock_reservation_target() {
        *pending_existing = Some(pending);
        return Ok(CreateResolution::ReserveOplock { fcb, open_count });
    }
    if let Some((fcb, node)) = pending.write_open_target() {
        *pending_existing = Some(pending);
        return Ok(CreateResolution::PrepareWriteOpen { fcb, node });
    }
    *pending_existing = Some(pending);
    finish_existing_create(pending_existing, None, operations, mutation)
}

/// Compares two authenticated observations of the same selected allocation.
/// A rename or inode metadata change leaves the incarnation unchanged.
/// # Errors
/// Requests a clean create restart if the inode number now denotes another allocation.
fn revalidate_existing_allocation(
    expected: WindowsFileId,
    current: WindowsFileId,
) -> DriverResult<()> {
    if expected == current {
        Ok(())
    } else {
        Err(DriverError::PlanRevalidationRequired)
    }
}

/// Resumes an existing-node create after its native write-open gate completed.
/// # Errors
///
/// Returns security, namespace, reparse, or exact-gate validation failures. A stale namespace,
/// allocation or reparse projection returns the private retry status before attachment or reset.
pub(super) fn resume_existing_open<'a, P: CreatePass>(
    mut request: PendingIrpLease<'a>,
    operations: &MountedVolumeAccess<'_>,
    mutation: &mut P,
    pending_existing: &mut Option<PendingExistingCreateOpen>,
    prepared_write_open: Option<&PreparedStreamWriteOpen>,
    authority: crate::access_authority::AccessAuthority<'a>,
    creator: crate::identity::CreationIdentity,
) -> DriverResult<CreateResolution> {
    let pending = pending_existing
        .as_ref()
        .ok_or(DriverError::InternalInvariantViolation)?;
    let (device, parameters, metadata, file_object) = request.with_active(|active| {
        let current = active.current_stack()?;
        let file_object = current.file_object()?;
        let stack = current.create()?;
        let parameters = stack.parameters();
        parameters.validate_supported_flags()?;
        if P::READ_ONLY {
            parameters.require_read_only_open()?;
        }
        let file_object = UninitializedFileObject::decode(file_object)?;
        Ok::<_, DriverError>((
            active.device(),
            parameters,
            RequestedCreationMetadata {
                attributes: stack.file_attributes(),
                allocation: active.create_allocation_size(),
            },
            file_object.kernel_file_object(),
        ))
    })?;
    if file_object != pending.attachment.claim().file_object() {
        return Err(DriverError::InternalInvariantViolation);
    }
    operations.authorize_create()?;
    operations.ensure_location_openable(pending.target.node, &pending.target.location)?;
    pending.target.revalidate(mutation)?;
    let owner = CreateCompletionOwner {
        access: super::CreateAccess {
            authority,
            request,
            parameters,
        },
        creator,
        metadata,
        device,
    };
    let (owner, current) = owner.authorize_existing(
        pending.target.node,
        &pending.target.location,
        operations.open_descriptors(),
        mutation,
    )?;
    revalidate_existing_allocation(pending.allocation, current.file_id())?;
    let current_policy =
        CreateHandlePolicy::from_authorized(parameters, owner.granted_access(), device)?;
    if current_policy != pending.policy {
        // The outstanding share and oplock claim belongs to the original grant.
        return Err(DriverError::AccessDenied);
    }
    if pending.oplock_reservation_target().is_some() {
        return Err(DriverError::InternalInvariantViolation);
    }
    if let Some((fcb, node)) = pending.write_open_target()
        && prepared_write_open.is_none()
    {
        return Ok(CreateResolution::PrepareWriteOpen { fcb, node });
    }
    if let Some(deletion) = pending.attachment.pending_deletion() {
        crate::request::file_info::validate_pending_deletion(
            mutation,
            pending.target.node,
            deletion.target_ref(),
            crate::state::DeleteReadonlyPolicy::Enforce,
            operations.attribute_source(),
        )?;
    }
    finish_existing_create(pending_existing, prepared_write_open, operations, mutation)
}

/// Stages a reset while the operation keeps sole rollback and oplock-backout ownership.
/// # Errors
/// Returns gate, read-only, EA, allocation, or ext4 mutation failures before handle publication.
fn finish_existing_create(
    pending: &mut Option<PendingExistingCreateOpen>,
    gate: Option<&PreparedStreamWriteOpen>,
    operations: &MountedVolumeAccess<'_>,
    mutation: &mut impl CreatePass,
) -> DriverResult<CreateResolution> {
    let open = pending
        .as_mut()
        .ok_or(DriverError::InternalInvariantViolation)?;
    open.validate_gate(gate)?;
    if matches!(open.intent, ExistingCreateIntent::Open(_))
        && open.paging_target.is_none()
        && open.paging.is_none()
    {
        return Ok(CreateResolution::Attach(super::PreparedOpen::Existing));
    }
    mutation.with_staging(|pass| stage_existing_create(open, operations, pass))
}

/// Publishes the prepared, non-staging claim when its read borrow ends in this same turn.
/// # Errors
/// Returns an invariant error if the retained claim is absent or requires a commit.
pub(super) fn publish_existing_open(
    pending: &mut Option<PendingExistingCreateOpen>,
    gate: Option<&PreparedStreamWriteOpen>,
    operations: &mut MountedVolumeAccess<'_>,
) -> DriverResult<CreateCompletion> {
    let open = pending
        .as_ref()
        .ok_or(DriverError::InternalInvariantViolation)?;
    if !matches!(open.intent, ExistingCreateIntent::Open(_))
        || open.paging_target.is_some()
        || open.paging.is_some()
    {
        return Err(DriverError::InternalInvariantViolation);
    }
    let open = pending
        .take()
        .ok_or(DriverError::InternalInvariantViolation)?;
    Ok(open.complete(gate, operations))
}

/// Only a writable resolve pass can prepare a reset or paging allocation.
/// # Errors
/// Returns invalid setup, allocation or staging failures before publishing a handle.
fn stage_existing_create(
    open: &mut PendingExistingCreateOpen,
    operations: &MountedVolumeAccess<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
) -> DriverResult<CreateResolution> {
    if open.paging_target.is_some() && open.paging.is_none() {
        let (current, logical_size) = if matches!(open.intent, ExistingCreateIntent::Reset { .. }) {
            (
                ext4_core::FileSize::from_bytes(0),
                ext4_core::FileSize::from_bytes(0),
            )
        } else {
            let NodeId::File(file) = open.target.node else {
                return Err(DriverError::InternalInvariantViolation);
            };
            (
                open.attachment
                    .claim()
                    .contiguous_storage(file, mutation)?
                    .initialized_length(),
                mutation.staged_node_metadata(open.target.node)?.size(),
            )
        };
        let extension = open.attachment.claim().paging_file_length() != 0;
        let lease = operations.acquire_paging_file_setup(
            open.attachment.claim().file_control_block(),
            open.attachment.claim().file_object(),
            extension,
        )?;
        open.paging = Some(paging_file::PagingInitialization::new(
            lease,
            open.paging_target
                .ok_or(DriverError::InternalInvariantViolation)?,
            current,
            logical_size,
            operations.volume_geometry().block_size(),
        )?);
    }
    if let ExistingCreateIntent::Reset {
        reset,
        metadata,
        ea,
    } = &open.intent
    {
        let NodeId::File(id) = open.target.node else {
            return Err(DriverError::InternalInvariantViolation);
        };
        let current = crate::metadata::load_node_metadata(
            mutation,
            open.target.node,
            operations.attribute_source(),
        )?;
        if current.windows_file_attributes() & wdk_sys::FILE_ATTRIBUTE_READONLY != 0 {
            return Err(DriverError::AccessDenied);
        }
        let mut metadata = *metadata;
        metadata.attributes =
            reset.attributes(current.windows_attributes().bits(), metadata.attributes)?;
        let file = mutation.file(id)?;
        mutation.truncate_file(file, ext4_core::FileSize::from_bytes(0))?;
        ea.replace_existing(open.target.node, mutation)?;
        metadata.apply(
            open.target.node,
            mutation,
            open.policy.file_mode(),
            crate::request::file_info::CreationAttributeOrigin::ExistingReset,
            operations.attribute_source(),
        )?;
        if *reset == ExistingFileReset::Supersede {
            let node = mutation.node(open.target.node)?;
            let times = crate::metadata::staged_node_metadata(
                mutation,
                open.target.node,
                operations.attribute_source(),
            )?
            .times();
            mutation.set_times(
                node,
                ext4_core::Ext4Times::new(
                    times.accessed(),
                    times.modified(),
                    times.changed(),
                    Some(times.modified()),
                ),
            )?;
        }
        return Ok(CreateResolution::ExistingMutation);
    }
    if open.paging.is_some() {
        let times = mutation.staged_node_metadata(open.target.node)?.times();
        let node = mutation.node(open.target.node)?;
        mutation.set_times(node, times)?;
        return Ok(CreateResolution::ExistingMutation);
    }
    Err(DriverError::InternalInvariantViolation)
}

/// Publishes the operation-owned existing claim after its reset is accepted.
pub(crate) fn publish_existing_mutation(
    pending: &mut Option<PendingExistingCreateOpen>,
    gate: Option<&PreparedStreamWriteOpen>,
    operations: &mut MountedVolumeAccess<'_>,
) -> CreateCompletion {
    let Some(open) = pending.take() else {
        crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
            .bugcheck();
    };
    if !matches!(open.intent, ExistingCreateIntent::Reset { .. })
        && open.policy.file_mode() != crate::irp::CreateFileMode::PagingFile
    {
        crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
            .bugcheck();
    }
    open.complete(gate, operations)
}

/// Authorizes an existing target and selects the next oplock, paging or publication step.
/// A request to check an oplock is a continuation, not a completed open.
/// # Errors
///
/// Propagates access and option failures, a create-only collision or an unsupported reset.
/// Share and deletion checks, handle preparation, paging bounds or a remaining native
/// or mutation gate can also fail before publication.
pub(super) fn open_existing_node(
    owner: CreateCompletionOwner<'_>,
    create_ea: CreateEa,
    (target, aliases): (ResolvedNode, OpenedAliases),
    operations: &MountedVolumeAccess<'_>,
    mutation: &mut impl CreatePass,
    pending_existing: &mut Option<PendingExistingCreateOpen>,
    checked_oplock: &mut Option<CheckedCreateOplock>,
) -> DriverResult<CreateResolution> {
    let node = target.node;
    let (mut request, metadata) = owner.authorize_existing(
        node,
        &target.location,
        operations.open_descriptors(),
        mutation,
    )?;
    let parameters = request.parameters();
    let disposition = parameters.disposition();
    validate_existing_leaf_options(
        ExistingLeafKind::of(node),
        parameters.target_requirement(),
        disposition,
    )?;
    let intent = match disposition {
        CreateDisposition::Create => return Err(DriverError::ObjectNameCollision),
        CreateDisposition::Open | CreateDisposition::OpenIf => {
            ExistingCreateIntent::Open(CreateAction::Opened)
        }
        CreateDisposition::Overwrite
        | CreateDisposition::OverwriteIf
        | CreateDisposition::Supersede => {
            match node {
                NodeId::File(_) => {}
                NodeId::Directory(directory) => return Err(destructive_directory_error(directory)),
                NodeId::Symlink(_) => return Err(DriverError::NotSupported),
            }
            ExistingCreateIntent::Reset {
                reset: if disposition == CreateDisposition::Supersede {
                    ExistingFileReset::Supersede
                } else {
                    ExistingFileReset::Overwrite
                },
                metadata: request.owner.metadata,
                ea: create_ea,
            }
        }
    };
    let policy = CreateHandlePolicy::from_authorized(
        parameters,
        request.granted_access(),
        request.device(),
    )?;
    if let Some(plan) = existing_oplock_plan(
        &mut request,
        node,
        &target.location,
        operations,
        checked_oplock,
    )? {
        return Ok(CreateResolution::CheckOplock(plan));
    }
    let checked_oplock = checked_oplock
        .as_ref()
        .ok_or(DriverError::InternalInvariantViolation)?;
    let deletion = prepare_create_deletion(
        policy,
        node,
        &target.location,
        mutation,
        operations.attribute_source(),
    )?;
    let target = CommittedOpenTarget::from_snapshot(target, operations, metadata)?;
    let mut pending = PendingExistingCreateOpen::prepare(
        &mut request,
        target,
        policy,
        deletion,
        intent,
        checked_oplock,
        aliases,
    )?;
    if parameters.file_mode() == crate::irp::CreateFileMode::PagingFile {
        let NodeId::File(file) = node else {
            return Err(DriverError::NotSupported);
        };
        let current = if matches!(pending.intent, ExistingCreateIntent::Reset { .. }) {
            ext4_core::FileSize::from_bytes(0)
        } else {
            mutation
                .with_staging(|pass| pending.attachment.claim().contiguous_storage(file, pass))?
                .initialized_length()
        };
        let target = if matches!(pending.intent, ExistingCreateIntent::Reset { .. }) {
            let requested = u64::try_from(request.owner.metadata.allocation)
                .map_err(|_| DriverError::InvalidParameter)?;
            paging_file::allocation_bound(
                ext4_core::FileSize::from_bytes(requested),
                operations.volume_geometry().block_size(),
            )?
        } else {
            current
        };
        paging_file::validate_bound(
            target,
            current,
            u64::from(operations.volume_geometry().block_size().bytes()).max(4096),
        )?;
        if target.bytes() > pending.attachment.claim().paging_file_length() {
            pending.paging_target = Some(target);
        }
    }
    select_existing_open_gate(pending, pending_existing, operations, mutation)
}

/// Prepares and validates create-time delete-pending before FILE_OBJECT attachment.
/// # Errors
///
/// Returns cannot-delete for an identity without a deletable link, read-only or non-empty targets,
/// or an underlying metadata error.
fn prepare_create_deletion(
    policy: CreateHandlePolicy,
    node: NodeId,
    location: &OpenedLocation,
    read: &mut impl CommittedReadPass,
    source: crate::metadata::AttributeSource,
) -> DriverResult<Option<PendingFileDeletion>> {
    if policy.deletion() == CreateDeletion::Retain {
        return Ok(None);
    }
    let pending = PendingFileDeletion::try_from_delete_on_close(location)?;
    crate::request::file_info::validate_pending_deletion(
        read,
        node,
        pending.target_ref(),
        crate::state::DeleteReadonlyPolicy::Enforce,
        source,
    )?;
    Ok(Some(pending))
}

/// Returns the exact Windows error for a destructive create against a directory.
fn destructive_directory_error(directory: DirectoryNodeId) -> DriverError {
    if directory == DirectoryNodeId::ROOT {
        DriverError::AccessDenied
    } else {
        DriverError::ObjectNameCollision
    }
}

/// Directory shape of an existing leaf, as file-vs-directory create options observe it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ExistingLeafKind {
    /// The leaf is a directory.
    Directory,
    /// The leaf is a regular file, symlink, FIFO, socket or device.
    NonDirectory,
}

impl ExistingLeafKind {
    /// Classifies an existing node.
    pub(super) const fn of(node: NodeId) -> Self {
        match node {
            NodeId::Directory(_) => Self::Directory,
            NodeId::File(_) | NodeId::Symlink(_) => Self::NonDirectory,
        }
    }
}

/// Validates file-vs-directory options for an existing leaf.
///
/// # Errors
///
/// A non-directory leaf requested as a directory yields `ObjectNameCollision` for create-only
/// and `NotADirectory` otherwise. The converse mismatch yields `FileIsDirectory`.
pub(super) fn validate_existing_leaf_options(
    leaf: ExistingLeafKind,
    requirement: CreateTargetRequirement,
    disposition: CreateDisposition,
) -> DriverResult<()> {
    match (requirement, leaf) {
        (CreateTargetRequirement::Directory, ExistingLeafKind::NonDirectory) => {
            Err(if disposition == CreateDisposition::Create {
                DriverError::ObjectNameCollision
            } else {
                DriverError::NotADirectory
            })
        }
        (CreateTargetRequirement::NonDirectory, ExistingLeafKind::Directory) => {
            Err(DriverError::FileIsDirectory)
        }
        (CreateTargetRequirement::Any, _)
        | (CreateTargetRequirement::Directory, ExistingLeafKind::Directory)
        | (CreateTargetRequirement::NonDirectory, ExistingLeafKind::NonDirectory) => Ok(()),
    }
}

/// Selects the open failure for an existing FIFO, socket or device leaf.
///
/// The leaf is a non-directory whose name is occupied, so file-vs-directory options and a
/// create-only disposition fail as for any existing file. Every other request needs a Windows file
/// representation that the leaf lacks.
pub(super) fn special_file_open_error(
    disposition: CreateDisposition,
    requirement: CreateTargetRequirement,
) -> DriverError {
    match validate_existing_leaf_options(ExistingLeafKind::NonDirectory, requirement, disposition) {
        Err(error) => error,
        Ok(()) if disposition == CreateDisposition::Create => DriverError::ObjectNameCollision,
        Ok(()) => DriverError::ObjectTypeMismatch,
    }
}

/// Admits an open of the selected parent and reports whether its leaf exists.
/// # Errors
/// Returns create-option, parent authorization, share admission, or native gate failures.
pub(super) fn open_target_directory(
    owner: CreateCompletionOwner<'_>,
    create_ea: CreateEa,
    target: ResolvedParentDirectory,
    operations: &MountedVolumeAccess<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    pending_existing: &mut Option<PendingExistingCreateOpen>,
    checked_oplock: &mut Option<CheckedCreateOplock>,
) -> DriverResult<CreateResolution> {
    let ResolvedParentDirectory {
        directory,
        location,
        leaf,
    } = target;
    let parameters = owner.parameters();
    let requirement = parameters.target_requirement();
    if !create_ea.is_empty() || parameters.disposition() != CreateDisposition::Open {
        return Err(DriverError::InvalidParameter);
    }
    if parameters.deletion().deletes_on_close() {
        return Err(DriverError::CannotDelete);
    }
    let node = NodeId::Directory(directory);
    validate_existing_leaf_options(
        ExistingLeafKind::Directory,
        requirement,
        parameters.disposition(),
    )?;
    let mut request = owner.authorize_target_directory(directory, requirement, mutation)?;
    if let Some(plan) =
        existing_oplock_plan(&mut request, node, &location, operations, checked_oplock)?
    {
        return Ok(CreateResolution::CheckOplock(plan));
    }
    let target = CommittedOpenTarget::observe(
        ResolvedNode {
            node,
            node_mode: OpenedNodeMode::Direct,
            location,
        },
        operations,
        mutation,
    )?;
    let checked = checked_oplock
        .as_ref()
        .ok_or(DriverError::InternalInvariantViolation)?;
    let policy = CreateHandlePolicy::from_authorized(
        parameters,
        request.granted_access(),
        request.device(),
    )?;
    let action = match leaf {
        TargetDirectoryLeaf::Missing => CreateAction::TargetDoesNotExist,
        TargetDirectoryLeaf::Existing => CreateAction::TargetExists,
    };
    let pending = PendingExistingCreateOpen::prepare(
        &mut request,
        target,
        policy,
        None,
        ExistingCreateIntent::Open(action),
        checked,
        // The I/O Manager uses this handle only to resolve a rename or link target.
        OpenedAliases::new(),
    )?;
    select_existing_open_gate(pending, pending_existing, operations, mutation)
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::*;

    /// A special leaf occupies its name for every disposition, and no disposition opens it.
    #[test]
    fn special_file_leaf_collides_before_any_type_requirement() {
        for requirement in [
            CreateTargetRequirement::Any,
            CreateTargetRequirement::Directory,
            CreateTargetRequirement::NonDirectory,
        ] {
            assert_eq!(
                special_file_open_error(CreateDisposition::Create, requirement),
                DriverError::ObjectNameCollision
            );
        }
        for disposition in [
            CreateDisposition::Open,
            CreateDisposition::OpenIf,
            CreateDisposition::Overwrite,
            CreateDisposition::OverwriteIf,
            CreateDisposition::Supersede,
        ] {
            assert_eq!(
                special_file_open_error(disposition, CreateTargetRequirement::Directory),
                DriverError::NotADirectory
            );
            for requirement in [
                CreateTargetRequirement::Any,
                CreateTargetRequirement::NonDirectory,
            ] {
                assert_eq!(
                    special_file_open_error(disposition, requirement),
                    DriverError::ObjectTypeMismatch
                );
            }
        }
    }

    #[test]
    fn share_admission_failure_retains_only_observed_break_progress() {
        assert_eq!(
            super::share_admission_error(
                wdk_sys::STATUS_OPLOCK_BREAK_IN_PROGRESS,
                DriverError::ShareAccessConflict
            ),
            DriverError::ShareAccessConflictDuringOplockBreak
        );
        assert_eq!(
            super::share_admission_error(wdk_sys::STATUS_SUCCESS, DriverError::ShareAccessConflict),
            DriverError::ShareAccessConflict
        );
        assert_eq!(
            super::share_admission_error(
                wdk_sys::STATUS_OPLOCK_BREAK_IN_PROGRESS,
                DriverError::InsufficientResources
            ),
            DriverError::InsufficientResources
        );
    }

    #[test]
    fn admitted_create_selects_only_publication_or_atomic_establishment() {
        assert!(matches!(
            ExistingCreateOplockState::from_policy(
                crate::irp::OplockCreatePolicy::Ordinary,
                NonZeroU32::MIN
            ),
            ExistingCreateOplockState::Ready
        ));
        for policy in [
            crate::irp::OplockCreatePolicy::RequireUnbrokenOplock,
            crate::irp::OplockCreatePolicy::ReserveFilter,
        ] {
            assert!(matches!(
                ExistingCreateOplockState::from_policy(policy, NonZeroU32::MIN),
                ExistingCreateOplockState::Reserve(NonZeroU32::MIN)
            ));
        }
    }

    #[test]
    fn existing_write_open_gate_requires_a_resident_writable_regular_file() {
        for access in [
            RegularFileWriteAccess::Denied,
            RegularFileWriteAccess::AppendOnly,
            RegularFileWriteAccess::Positional,
        ] {
            assert_eq!(
                ExistingWriteOpenRequirement::for_regular_file(
                    access,
                    ExistingStreamResidency::FirstOpen,
                ),
                ExistingWriteOpenRequirement::NotRequired
            );
        }
        assert_eq!(
            ExistingWriteOpenRequirement::for_regular_file(
                RegularFileWriteAccess::Denied,
                ExistingStreamResidency::Resident,
            ),
            ExistingWriteOpenRequirement::NotRequired
        );
        for access in [
            RegularFileWriteAccess::AppendOnly,
            RegularFileWriteAccess::Positional,
        ] {
            assert_eq!(
                ExistingWriteOpenRequirement::for_regular_file(
                    access,
                    ExistingStreamResidency::Resident,
                ),
                ExistingWriteOpenRequirement::FlushImageSection
            );
        }
    }

    #[test]
    fn destructive_create_rejects_root_and_non_directory_targets_with_exact_status() {
        let directory = ExistingLeafKind::of(NodeId::Directory(DirectoryNodeId::ROOT));
        assert_eq!(
            destructive_directory_error(DirectoryNodeId::ROOT),
            DriverError::AccessDenied
        );
        for disposition in [CreateDisposition::Open, CreateDisposition::Create] {
            assert_eq!(
                validate_existing_leaf_options(
                    directory,
                    CreateTargetRequirement::NonDirectory,
                    disposition
                ),
                Err(DriverError::FileIsDirectory)
            );
        }
    }

    /// A directory-only create names an occupied link; any other directory-only open of a
    /// non-directory reports the type mismatch.
    #[test]
    fn directory_only_create_of_existing_file_collides() {
        let file = ExistingLeafKind::NonDirectory;
        assert_eq!(
            validate_existing_leaf_options(
                file,
                CreateTargetRequirement::Directory,
                CreateDisposition::Create
            ),
            Err(DriverError::ObjectNameCollision)
        );
        for disposition in [
            CreateDisposition::Open,
            CreateDisposition::OpenIf,
            CreateDisposition::Overwrite,
            CreateDisposition::OverwriteIf,
            CreateDisposition::Supersede,
        ] {
            assert_eq!(
                validate_existing_leaf_options(
                    file,
                    CreateTargetRequirement::Directory,
                    disposition
                ),
                Err(DriverError::NotADirectory)
            );
        }
    }

    #[test]
    fn existing_create_revalidates_the_preflight_allocation_incarnation() {
        let observed = || -> DriverResult<[DriverResult<()>; 2]> {
            let inode = ext4_core::InodeId::try_from(17_u32)?;
            let open = WindowsFileId::from_inode(inode, ext4_core::InodeGeneration::from_u32(9));
            let same_allocation = WindowsFileId::from_u64(open.as_u64())?;
            let reused = WindowsFileId::from_inode(inode, ext4_core::InodeGeneration::from_u32(10));
            Ok([
                revalidate_existing_allocation(open, same_allocation),
                revalidate_existing_allocation(open, reused),
            ])
        };
        assert_eq!(
            observed(),
            Ok([Ok(()), Err(DriverError::PlanRevalidationRequired)])
        );
    }

    #[test]
    fn reset_attributes_require_protected_bits_and_select_replacement_semantics() {
        let current = wdk_sys::FILE_ATTRIBUTE_ARCHIVE | wdk_sys::FILE_ATTRIBUTE_HIDDEN;
        assert_eq!(
            ExistingFileReset::Overwrite.attributes(current, wdk_sys::FILE_ATTRIBUTE_NORMAL),
            Err(DriverError::AccessDenied)
        );
        assert_eq!(
            ExistingFileReset::Supersede.attributes(
                wdk_sys::FILE_ATTRIBUTE_HIDDEN | wdk_sys::FILE_ATTRIBUTE_SYSTEM,
                wdk_sys::FILE_ATTRIBUTE_HIDDEN
            ),
            Err(DriverError::AccessDenied)
        );
        assert_eq!(
            ExistingFileReset::Overwrite.attributes(current, wdk_sys::FILE_ATTRIBUTE_HIDDEN),
            Ok(current)
        );
        assert_eq!(
            ExistingFileReset::Supersede.attributes(current, wdk_sys::FILE_ATTRIBUTE_HIDDEN),
            Ok(wdk_sys::FILE_ATTRIBUTE_HIDDEN)
        );
    }
}
