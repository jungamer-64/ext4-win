//! File-object admission, cleanup, close, and context release.

use super::*;

/// Retains the stream before cleanup transfers its IRP to native cache-map teardown.
/// # Errors
///
/// Returns a FILE_OBJECT, stream-identity, or lease failure before worker submission.
pub(crate) fn prepare_cleanup_cache_lease(
    mut request: PendingIrpLease<'_>,
    operations: &MountedVolumeAccess<'_>,
) -> DriverResult<Option<crate::state::FileObjectCacheLease>> {
    request.with_active(|active| {
        let file_object = active.current_stack()?.file_object()?;
        if file_object.has_no_file_system_contexts() {
            return Ok(None);
        }
        match OpenedFileObject::decode(file_object)? {
            OpenedFileObject::Node(_) => operations
                .acquire_file_object_cache_lease(file_object)
                .map(Some),
            OpenedFileObject::Volume(_) => Ok(None),
        }
    })
}

/// Begins cleanup and reports whether allocation release or link deletion still needs work.
/// # Errors
///
/// Propagates failures to recover the file object, decode its open state or associate it with
/// the volume. A pending deletion is returned as a plan; it has not been committed here.
pub(crate) fn cleanup(
    mut request: PendingIrpLease<'_>,
    operations: &mut MountedVolumeAccess<'_>,
) -> DriverResult<CleanupResolution> {
    let plan = request.with_active(|active| begin_cleanup_file_object(active, operations))?;
    Ok(match plan {
        CleanupPlan::Complete => CleanupResolution::Complete(IrpCompletion::EMPTY),
        CleanupPlan::ReleaseAllocation => CleanupResolution::ReleaseAllocation,
        CleanupPlan::Delete(plan) => CleanupResolution::Delete(plan),
    })
}

/// Result of entering one per-handle terminal cleanup barrier.
#[derive(Debug)]
pub(crate) enum CleanupResolution {
    /// Cleanup released every handle-owned resource without a namespace mutation.
    Complete(IrpCompletion),
    /// Last active cleanup must release unused Windows allocation through a journal mutation.
    ReleaseAllocation,
    /// Cleanup owns ready link deletions that require a journaled namespace result.
    Delete(PendingCleanupDeletion),
}

/// One namespace removal whose storage and notification are prepared before irreversible I/O.
#[derive(Debug)]
struct CleanupLinkPublication {
    /// Exact allocation claimed by this cleanup batch.
    target: NonNull<FileDeleteTarget>,
    /// Namespace observation prepared before irreversible I/O.
    notification: DirectoryChange,
}
/// Allocation-free publication of all ready link deletions claimed by this cleanup.
#[derive(Debug)]
pub(crate) struct PreparedCleanupPublication {
    /// The cleanup FILE_OBJECT retains this inode stream throughout the batch.
    fcb: NonNull<FileControlBlock>,
    /// Each claimed link has one post-acceptance outcome.
    links: DriverVec<CleanupLinkPublication>,
    /// Name removals of the same links, consumed by the epoch swap before the outcomes.
    names: DriverVec<LinkChange>,
    /// Only the final remaining inode link can wait for active file-id handles.
    deferred: Option<NonNull<FileDeleteTarget>>,
    /// An allocation release in the same commit clears the stream's reservation obligation.
    allocation_released: bool,
}
impl PreparedCleanupPublication {
    /// Names that this cleanup's commit removes.
    pub(crate) fn link_changes(&self) -> &[LinkChange] {
        self.names.as_slice()
    }

    /// Publishes the atomic namespace result and every prepared notification without allocation.
    pub(crate) fn publish(self, operations: &mut MountedVolumeAccess<'_>) -> IrpCompletion {
        if self.allocation_released {
            publish_cleanup_allocation(self.fcb);
        }
        for link in self.links {
            operations.complete_file_delete(self.fcb, link.target);
            operations.report_directory_change(link.notification);
        }
        if let Some(target) = self.deferred {
            operations.defer_file_delete(self.fcb, target);
        }
        IrpCompletion::EMPTY
    }
}

#[expect(
    unsafe_code,
    reason = "the cleanup publication remains reactor-owned while the handle barrier retains its pointers"
)]
// SAFETY: FCB/target lifetime is protected by the cleanup barrier through publication, and the
// token is moved only through reactor-owned operation state.
unsafe impl Send for PreparedCleanupPublication {}

/// How the dispatching thread disposes of one Close.
#[derive(Debug)]
pub(crate) enum CloseAdmission {
    /// The FILE_OBJECT never received filesystem contexts.
    Unopened,
    /// The contexts no longer need the FILE_OBJECT, so its Close completes at once.
    Detached(ClosedHandle),
    /// The reactor must remove a share claim keyed by the FILE_OBJECT before it goes away.
    CancelledOpen,
}

/// Detaches the contexts of a cleaned handle in the closing thread.
///
/// The I/O Manager sends Close after the last reference to the FILE_OBJECT is gone. Every IRP
/// held one, and the reactor retires an operation before completing its IRP, so no operation of
/// this handle can still use the contexts when the reactor receives them.
/// # Errors
/// Returns a missing FILE_OBJECT or a stream header that cannot be decoded. Nothing is detached.
pub(crate) fn admit_close(target: &ActiveIrp<'_>) -> DriverResult<CloseAdmission> {
    let file_object = target.current_stack()?.file_object()?;
    if file_object.has_no_file_system_contexts() {
        return Ok(CloseAdmission::Unopened);
    }
    Ok(OpenedFileObject::decode(file_object)?
        .detach_cleaned()
        .map_or(CloseAdmission::CancelledOpen, CloseAdmission::Detached))
}

/// Releases the contexts of one handle whose Close has already completed.
#[expect(
    unsafe_code,
    reason = "detachment transferred the contexts that create leaked into the FILE_OBJECT"
)]
pub(crate) fn release_closed_handle(
    closed: ClosedHandle,
    operations: &mut MountedVolumeAccess<'_>,
) {
    match closed {
        ClosedHandle::Node { fcb, handle } => {
            let volume = unsafe {
                // SAFETY: The detached reference retains the FCB until the release below.
                fcb.as_ref()
            }
            .volume();
            require_owned_volume(volume, operations);
            release_file_control_block(fcb);
            drop(unsafe {
                // SAFETY: Successful node create published this Box, and detachment took it once.
                Box::from_raw(handle.as_ptr())
            });
        }
        ClosedHandle::Volume { volume, handle } => {
            require_owned_volume(volume, operations);
            operations.close_volume_file_object();
            drop(unsafe {
                // SAFETY: Successful volume create published this Box, and detachment took it once.
                Box::from_raw(handle.as_ptr())
            });
        }
    }
}

/// Contexts of another mount cannot be released against this one's ledger.
fn require_owned_volume(
    volume: NonNull<crate::state::VolumeControlBlock>,
    operations: &MountedVolumeAccess<'_>,
) {
    if !operations.owns_volume(volume) {
        crate::kernel::fatal::KernelWideInconsistency::file_object_context_corruption().bugcheck();
    }
}

/// Cleanup work selected after all synchronous FILE_OBJECT state has been released.
enum CleanupPlan {
    /// No namespace deletion became ready.
    Complete,
    /// The inode stream's final active handle owns an outstanding allocation reservation.
    ReleaseAllocation,
    /// Cleanup must finalize the claimed namespace links.
    Delete(PendingCleanupDeletion),
}

/// Actor-local deferred deletion plan whose FCB remains pinned by the cleanup FILE_OBJECT.
#[derive(Debug)]
pub(crate) struct PendingCleanupDeletion {
    /// Shared FCB retained until the later Close IRP.
    fcb: NonNull<FileControlBlock>,
    /// Immutable opened inode identity.
    node: NodeId,
    /// Stable link-owned target allocation.
    target: NonNull<FileDeleteTarget>,
    /// The primary claim uses the initiating object's retained trigger, not legacy link-idle.
    retains_stream: bool,
    /// Additional ready links, acquired before parent oplock checks and commit preparation.
    additional: DriverVec<NonNull<FileDeleteTarget>>,
    /// Whether a known pre-effect failure must restore the claimed links to live state.
    abort_on_drop: bool,
}

#[expect(
    unsafe_code,
    reason = "the cleanup plan remains reactor-owned while its FILE_OBJECT retains stable pointers"
)]
// SAFETY: The per-handle terminal barrier retains the FCB, target, and VCB until this value is
// consumed; it moves only between the sole reactor thread and lower completion envelopes.
unsafe impl Send for PendingCleanupDeletion {}

impl PendingCleanupDeletion {
    /// Keeps a claimed Removing link with its Cleanup-owned FCB until publication or abort.
    ///
    /// # Safety
    /// The exclusive Cleanup claim returned this target for the exact live FCB and node. The
    /// initiating FILE_OBJECT or an equivalent owner must retain that FCB through the plan.
    #[expect(unsafe_code, reason = "Cleanup owns the exact target in Removing")]
    pub(crate) unsafe fn from_claim(
        fcb: NonNull<FileControlBlock>,
        node: NodeId,
        target: NonNull<FileDeleteTarget>,
    ) -> Self {
        // SAFETY: The caller transferred the unique Cleanup claim on this live target.
        let retains_stream = unsafe { target.as_ref() }.retained_origin().is_some();
        Self {
            fcb,
            node,
            target,
            retains_stream,
            additional: DriverVec::new(),
            abort_on_drop: true,
        }
    }

    /// Returns the exact FCB retained by the cleanup FILE_OBJECT until Close.
    pub(crate) const fn file_control_block(&self) -> NonNull<FileControlBlock> {
        self.fcb
    }

    /// Returns the immutable inode shared by the claimed namespace links.
    pub(crate) const fn node(&self) -> NodeId {
        self.node
    }

    /// Borrows the primary target retained in Removing until this plan publishes or aborts.
    /// # Errors
    /// Returns an invariant error after this plan has surrendered rollback authority.
    #[expect(
        unsafe_code,
        reason = "the exact claimed target is retained by its link while this cleanup owns removal"
    )]
    fn primary_target_before_effects(&self) -> DriverResult<&FileDeleteTarget> {
        if !self.abort_on_drop {
            return Err(DriverError::InternalInvariantViolation);
        }
        // SAFETY: The claim still owns rollback. Publication cannot have removed the target,
        // because the actor revokes rollback in the same step that accepts the removal.
        Ok(unsafe { self.target.as_ref() })
    }

    /// Distinguishes same-object retained unlink from an ordinary delayed final link.
    pub(crate) const fn retains_stream(&self) -> bool {
        self.retains_stream
    }

    /// Revalidates exact recipient and close/snapshot state before any retained lower effect.
    /// # Errors
    /// Returns the refusal of the exact retained profile; an ordinary claim needs no such guard.
    #[expect(
        unsafe_code,
        reason = "the active Cleanup retains its FCB until the separately owned Close"
    )]
    pub(crate) fn require_retained_profile(
        &self,
        ops: &MountedVolumeAccess<'_>,
    ) -> DriverResult<()> {
        if self.retains_stream {
            let origin = self
                .primary_target_before_effects()?
                .retained_origin()
                .ok_or(DriverError::InternalInvariantViolation)?;
            // SAFETY: The exact Cleanup FILE_OBJECT retains the pinned FCB through this check.
            ops.require_retained_cleanup(unsafe { self.fcb.as_ref() }, origin)?;
        }
        Ok(())
    }

    /// Iterates uniquely claimed targets; their stable allocations belong to this batch's FCB.
    fn targets(&self) -> impl Iterator<Item = NonNull<FileDeleteTarget>> + '_ {
        core::iter::once(self.target).chain(self.additional.iter().copied())
    }
    /// Claims ready links so a final file-id cleanup cannot lose several deferred deletions.
    /// # Errors
    /// Returns allocation failure before external effects, restoring the unretained claim.
    pub(crate) fn capture_ready(
        &mut self,
        operations: &MountedVolumeAccess<'_>,
    ) -> DriverResult<()> {
        // Each issuing file object claims only its own named link.
        // It never appropriates or bundles another ordinary or exact-owner obligation.
        if self.retains_stream() {
            return Ok(());
        }
        while let FileCleanupDisposition::Delete(target) = operations.claim_file_delete(self.fcb) {
            if let Err(error) = retain_additional_cleanup_target(&mut self.additional, target) {
                crate::state::abort_cleanup_file_delete(self.fcb, target);
                return Err(error);
            }
        }
        Ok(())
    }
    /// Selects an exact parent whose removal protocol has not yet completed for this batch.
    #[expect(
        unsafe_code,
        reason = "the cleanup FILE_OBJECT retains every claimed target until its final outcome"
    )]
    pub(crate) fn unchecked_parent(
        &self,
        authorized: impl Fn(DirectoryNodeId) -> bool,
    ) -> Option<DirectoryNodeId> {
        self.targets().find_map(|target| {
            let parent = unsafe {
                // SAFETY: All targets are claimed in this FCB and retained through publication or abort.
                target.as_ref().parent()
            };
            (!authorized(parent)).then_some(parent)
        })
    }

    /// Gives up the right to restore the claimed links, because an accepted mutation has already
    /// removed them.
    pub(crate) fn retain_accepted_removal(&mut self) {
        self.abort_on_drop = false;
    }

    /// Publishes a pre-effect cleanup failure before the failure completion becomes observable.
    pub(crate) fn abort_before_failure_completion(&mut self) {
        if self.abort_on_drop {
            for target in self.targets() {
                crate::state::abort_cleanup_file_delete(self.fcb, target);
            }
            self.abort_on_drop = false;
        }
    }
}

/// Retains a claimed target without changing the caller's rollback responsibility.
/// # Errors
/// Returns the same failure as a single exact push if the target cannot be retained.
fn retain_additional_cleanup_target(
    additional: &mut DriverVec<NonNull<FileDeleteTarget>>,
    target: NonNull<FileDeleteTarget>,
) -> DriverResult<()> {
    const BATCH: usize = 8;
    let Err(full) = additional.push_reserved_owned(target) else {
        return Ok(());
    };
    let (_, target) = full.into_parts();
    // Small batches still grow one slot at a time. For larger batches the
    // optional hint never replaces the original fallible one-slot fallback.
    let len = additional.len();
    if len != 0 && len.is_multiple_of(BATCH) {
        let _reservation_hint = additional.try_reserve_exact(BATCH);
    }
    additional.try_push(target)
}

impl Drop for PendingCleanupDeletion {
    fn drop(&mut self) {
        self.abort_before_failure_completion();
    }
}

/// Begins cleanup for the decoded handle. Volume cleanup finishes here; a node can still
/// require an allocation release or a namespace mutation.
///
/// # Errors
/// Propagates stack and context decoding failures or a direct-volume ownership mismatch.
fn begin_cleanup_file_object(
    active: &mut ActiveIrp<'_>,
    operations: &mut MountedVolumeAccess<'_>,
) -> DriverResult<CleanupPlan> {
    let file_object = active.current_stack()?.file_object()?;
    let opened_file = OpenedFileObject::decode(file_object)?;
    match opened_file {
        OpenedFileObject::Node(opened_file) => Ok(cleanup_opened_node(file_object, opened_file)),
        OpenedFileObject::Volume(opened_volume) => {
            cleanup_opened_volume(active.device(), file_object, opened_volume, operations)?;
            Ok(CleanupPlan::Complete)
        }
    }
}

/// Releases notification and share state once, then selects any deferred node work.
/// A repeated, already published cleanup has no further effect. Disagreement between the
/// local cleanup state and the file-object flag is a terminal lifecycle violation.
#[expect(
    unsafe_code,
    reason = "synchronous Cleanup transfers its exact link claim"
)]
fn cleanup_opened_node(
    file_object: ActiveFileObject<'_>,
    opened_file: OpenedObject<'_>,
) -> CleanupPlan {
    let cleanup_was_published = file_object.cleanup_complete();
    match (opened_file.begin_cleanup(), cleanup_was_published) {
        (CleanupStart::First, false) => {}
        (CleanupStart::AlreadyComplete, true) => return CleanupPlan::Complete,
        (CleanupStart::First, true) | (CleanupStart::AlreadyComplete, false) => {
            crate::kernel::fatal::KernelWideInconsistency::file_object_lifecycle_corruption()
                .bugcheck();
        }
    }
    cleanup_directory_notification(&opened_file);
    let cleanup = opened_file.release_share_access_for_cleanup();
    let fcb = opened_file.file_control_block_address();
    let node = opened_file.node();
    opened_file.finish_cleanup();
    file_object.mark_cleanup_complete();
    match cleanup {
        FileCleanupDisposition::Retained => {
            let stream = opened_file.file_control_block();
            if stream.allocation_release_needed() || stream.append_commit_needed() {
                CleanupPlan::ReleaseAllocation
            } else {
                CleanupPlan::Complete
            }
        }
        FileCleanupDisposition::Delete(target) => {
            // SAFETY: The same FILE_OBJECT's Cleanup owns the Removing target and pins this
            // exact FCB through completion. Close cannot reclaim either during the plan.
            CleanupPlan::Delete(unsafe { PendingCleanupDeletion::from_claim(fcb, node, target) })
        }
    }
}

/// Stages the removals that can proceed in this mutation pass. A final link can remain
/// deferred while other handles retain the inode. Returns `None` when every removal is
/// deferred and no allocation change needs a commit.
///
/// # Errors
/// Propagates allocation, lookup, metadata and mutation failures, including a changed
/// link target or nonempty directory. The caller commits the prepared work separately.
#[expect(
    unsafe_code,
    reason = "the cleanup FILE_OBJECT retains the inode and claimed link targets until staged publication"
)]
pub(crate) fn stage_cleanup_deletion(
    plan: &mut PendingCleanupDeletion,
    operations: &MountedVolumeAccess<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
) -> DriverResult<Option<PreparedCleanupPublication>> {
    if plan.retains_stream() {
        return stage_retained_link_cleanup(plan, operations, mutation).map(Some);
    }
    let allocation_released = stage_stream_allocation_release(plan.fcb, mutation)?;
    let identity = operations.access_snapshot()?;
    let capacity = plan
        .additional
        .len()
        .checked_add(1)
        .ok_or(DriverError::InsufficientResources)?;
    let mut links = DriverVec::try_with_capacity(capacity)?;
    let mut names = DriverVec::try_with_capacity(capacity)?;
    let mut deferred = None;
    for target_pointer in plan.targets() {
        let target = unsafe {
            // SAFETY: The cleanup FILE_OBJECT retains the FCB; Removing state retains every exact
            // target allocation until this batch commits, defers, or aborts before external effects.
            target_pointer.as_ref()
        };
        match mutation.lookup_child(target.parent(), target.name())? {
            ChildLookup::Found(child) if *child.node() == plan.node => {}
            ChildLookup::Found(_) | ChildLookup::Special(_) | ChildLookup::NotFound => {
                return Err(DriverError::CannotDelete);
            }
        }
        let (metadata, has_stored_linkset) = {
            let inode = mutation.staged_node_metadata(plan.node)?;
            let xattrs = mutation.staged_xattrs(plan.node)?;
            let metadata = crate::metadata::WindowsNodeMetadata::from_ext4(
                inode,
                &xattrs,
                operations.attribute_source(),
            )?;
            (metadata, crate::short_name::has_stored_linkset(&xattrs))
        };
        if (matches!(plan.node, NodeId::Directory(_))
            || metadata.links_count().on_disk_count() == 1)
            && operations.has_active_inode_handles(plan.fcb)
        {
            if deferred.replace(target_pointer).is_some() {
                return Err(DriverError::InternalInvariantViolation);
            }
            continue;
        }
        let notification = DirectoryChange::new(
            mutation,
            identity.authority(),
            target.parent(),
            target.name(),
            plan.node,
            DirectoryChangeAction::Removed,
        )?
        .with_tunnel(
            mutation,
            target.parent(),
            target.name(),
            plan.node,
            operations.names(),
        )?;
        names.try_push(crate::short_name::removed_link(
            mutation,
            target.parent(),
            target.name(),
            plan.node,
        )?)?;
        if has_stored_linkset {
            crate::short_name::forget(mutation, target.parent(), target.name(), plan.node)?;
        }
        let parent = mutation.directory(target.parent())?;
        match plan.node {
            NodeId::File(_) => mutation.unlink_file(parent, target.name())?,
            NodeId::Directory(_) => mutation.remove_empty_directory(parent, target.name())?,
            NodeId::Symlink(_) => mutation.remove_symlink(parent, target.name())?,
        }
        links
            .push_reserved_owned(CleanupLinkPublication {
                target: target_pointer,
                notification,
            })
            .map_err(|failure| failure.into_parts().0)?;
    }
    if links.is_empty() && !allocation_released {
        for target in plan.targets() {
            operations.defer_file_delete(plan.fcb, target);
        }
        plan.abort_on_drop = false;
        return Ok(None);
    }
    Ok(Some(PreparedCleanupPublication {
        fcb: plan.fcb,
        links,
        names,
        deferred,
        allocation_released,
    }))
}

/// Stages the issuer's link removal and one actual parent notification. The ext4
/// owner keeps allocation/data accessible until the existing stream rundown, not until this
/// cleanup or the remaining link counters reach zero.
/// # Errors
/// Refuses a changed/read-only link, unverified shape or unsupported native state before
/// acceptance.
fn stage_retained_link_cleanup(
    plan: &PendingCleanupDeletion,
    operations: &MountedVolumeAccess<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
) -> DriverResult<PreparedCleanupPublication> {
    let target = plan.primary_target_before_effects()?;
    let origin = target
        .retained_origin()
        .ok_or(DriverError::InternalInvariantViolation)?;
    plan.require_retained_profile(operations)?;
    super::validate_pending_deletion(
        mutation,
        plan.node,
        target,
        target.readonly_policy(),
        operations.attribute_source(),
    )?;
    let identity = operations.access_snapshot()?;
    let notification = DirectoryChange::new(
        mutation,
        identity.authority(),
        target.parent(),
        target.name(),
        plan.node,
        DirectoryChangeAction::Removed,
    )?
    .with_tunnel(
        mutation,
        target.parent(),
        target.name(),
        plan.node,
        operations.names(),
    )?;
    let mut names = DriverVec::try_with_capacity(1)?;
    names.try_push(crate::short_name::removed_link(
        mutation,
        target.parent(),
        target.name(),
        plan.node,
    )?)?;
    let mut links = DriverVec::try_with_capacity(1)?;
    links
        .push_reserved_owned(CleanupLinkPublication {
            target: plan.target,
            notification,
        })
        .map_err(|failure| failure.into_parts().0)?;
    let parent = mutation.directory(target.parent())?;
    let metadata =
        crate::metadata::staged_node_metadata(mutation, plan.node, operations.attribute_source())?;
    let is_final =
        matches!(plan.node, NodeId::Directory(_)) || metadata.links_count() == Ext4LinkCount::ONE;
    if !is_final && crate::short_name::has_stored_linkset(&mutation.staged_xattrs(plan.node)?) {
        crate::short_name::forget(mutation, target.parent(), target.name(), plan.node)?;
    }
    match plan.node {
        NodeId::File(_) if is_final => {
            let archive =
                WindowsOverlay::retained_archive_attribute(metadata.windows_attributes())?;
            mutation.retain_final_link(parent, target.name(), origin, Some(archive))?;
        }
        NodeId::Symlink(_) if !is_final => mutation.remove_symlink(parent, target.name())?,
        NodeId::Directory(_) | NodeId::Symlink(_) => {
            mutation.retain_final_link(parent, target.name(), origin, None)?;
        }
        NodeId::File(_) => mutation.unlink_file(parent, target.name())?,
    }
    Ok(PreparedCleanupPublication {
        fcb: plan.fcb,
        links,
        names,
        deferred: None,
        allocation_released: false,
    })
}

/// Releases only a committed Windows reservation after the stream's active handles are gone.
/// Replays observe both reservation and active count again, so a concurrent open postpones release.
/// # Errors
/// Returns native request decoding or ext4 allocation-release failure before publication.
pub(crate) fn release_cleanup_allocation(
    mut request: PendingIrpLease<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
) -> DriverResult<bool> {
    let fcb = request.with_active(|active| {
        let file = active.current_stack()?.file_object()?;
        Ok::<_, DriverError>(OpenedObject::decode(file)?.file_control_block_address())
    })?;
    stage_stream_allocation_release(fcb, mutation)
}

/// Stages a reservation trim only if the retained stream still needs it. Returns `true`
/// when a commit is required; an already trimmed file clears its reservation immediately.
/// The cleanup IRP pins the FCB through resolution and any later commit.
/// # Errors
/// Returns file selection, protected mutation, or ext4 allocation-release failures.
#[expect(
    unsafe_code,
    reason = "cleanup retains the exact FCB through resolution and commit"
)]
fn stage_stream_allocation_release(
    fcb: NonNull<FileControlBlock>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
) -> DriverResult<bool> {
    let fcb = unsafe {
        // SAFETY: The cleanup FILE_OBJECT retains its stream throughout this resolve pass.
        fcb.as_ref()
    };
    if !fcb.allocation_release_needed() {
        return Ok(false);
    }
    let NodeId::File(file) = fcb.node() else {
        return Err(DriverError::InternalInvariantViolation);
    };
    let file = mutation.file(file)?;
    if mutation.trim_file_allocation(file)? {
        Ok(true)
    } else {
        // No allocation effect needs a commit; the current epoch already has no payload tail.
        fcb.publish_allocation_reservation(false);
        Ok(false)
    }
}

/// Consumes the committed reservation obligation without retaining any independent allocation fact.
pub(crate) fn publish_allocation_release(mut request: PendingIrpLease<'_>) {
    request
        .with_active(|active| {
            let file = active.current_stack()?.file_object()?;
            publish_cleanup_allocation(OpenedObject::decode(file)?.file_control_block_address());
            Ok::<_, DriverError>(())
        })
        .unwrap_or_else(|_| {
            crate::kernel::fatal::KernelWideInconsistency::file_object_context_corruption()
                .bugcheck()
        });
}

/// The retained stream's allocation-release commit consumed this obligation.
#[expect(
    unsafe_code,
    reason = "the completing cleanup FILE_OBJECT retains the FCB through publication"
)]
fn publish_cleanup_allocation(fcb: NonNull<FileControlBlock>) {
    let fcb = unsafe {
        // SAFETY: Original cleanup ownership retains this FCB until publication returns.
        fcb.as_ref()
    };
    fcb.publish_allocation_reservation(false);
}

/// Releases the direct-volume handle once and clears native exclusion if it owned the lock.
/// Matching completed states make repeat cleanup a no-op; conflicting cleanup states are
/// a terminal lifecycle violation.
///
/// # Errors
/// Returns `InvalidDeviceRequest` if the first cleanup belongs to a different volume.
fn cleanup_opened_volume(
    device: crate::state::KernelDevice,
    file_object: ActiveFileObject<'_>,
    opened_volume: crate::state::OpenedVolume<'_>,
    operations: &mut MountedVolumeAccess<'_>,
) -> DriverResult<()> {
    let cleanup_was_published = file_object.cleanup_complete();
    match (opened_volume.begin_cleanup(), cleanup_was_published) {
        (CleanupStart::First, false) => {}
        (CleanupStart::AlreadyComplete, true) => return Ok(()),
        (CleanupStart::First, true) | (CleanupStart::AlreadyComplete, false) => {
            crate::kernel::fatal::KernelWideInconsistency::file_object_lifecycle_corruption()
                .bugcheck();
        }
    }
    if !operations.owns_volume(opened_volume.volume()) {
        return Err(DriverError::InvalidDeviceRequest);
    }
    let effect = operations.cleanup_volume_handle(opened_volume.file_object());
    if effect == VolumeHandleCleanup::ExclusionReleased {
        MountedVolumeDevice::publish_volume_lock(device, false);
    }
    opened_volume.finish_cleanup();
    file_object.mark_cleanup_complete();
    Ok(())
}

/// Releases FsRtl notification records owned by a FILE_OBJECT during its cleanup transition.
#[expect(
    unsafe_code,
    reason = "the active opened handle retains its mounted VCB through the cleanup transition"
)]
fn cleanup_directory_notification(opened_file: &OpenedObject<'_>) {
    let Some(owner) = opened_file.directory_watch() else {
        return;
    };
    let volume = opened_file.volume();
    let vcb = unsafe {
        // SAFETY: The opened FILE_OBJECT keeps its FCB and mounted VCB alive
        // throughout cleanup, before the CCB context is released at close.
        volume.as_ref()
    };
    vcb.directory_change_notifier().cleanup(owner);
}

/// Removes the share claim of a cancelled open and releases its contexts before Close completes.
/// # Errors
/// Returns a missing FILE_OBJECT. Contexts that no longer decode are terminal corruption.
#[expect(
    unsafe_code,
    reason = "close consumes the unique Box pointers detached from the active FILE_OBJECT contexts"
)]
pub(crate) fn close_cancelled_open(
    target: &ActiveIrp<'_>,
    operations: &mut MountedVolumeAccess<'_>,
) -> DriverResult<IrpCompletion> {
    let file_object = target.current_stack()?.file_object()?;
    let opened = OpenedFileObject::decode(file_object).unwrap_or_else(|_| {
        crate::kernel::fatal::KernelWideInconsistency::file_object_context_corruption().bugcheck()
    });
    match opened {
        OpenedFileObject::Node(opened) => {
            opened.finish_cancelled_close();
            require_owned_volume(opened.volume(), operations);
            cleanup_directory_notification(&opened);
            let (fcb, handle) = opened.take_node_contexts();
            let handle = unsafe {
                // SAFETY: Successful node create published this Box, and detachment took it once.
                Box::from_raw(handle.as_ptr())
            };
            release_cancelled_file_control_block(fcb, file_object.address(), &handle);
            drop(handle);
        }
        OpenedFileObject::Volume(opened) => {
            opened.finish_cancelled_close();
            require_owned_volume(opened.volume(), operations);
            let (_volume, handle) = opened.take_volume_contexts();
            if operations.cleanup_volume_handle(file_object.address())
                == VolumeHandleCleanup::ExclusionReleased
            {
                MountedVolumeDevice::publish_volume_lock(target.device(), false);
            }
            operations.close_volume_file_object();
            drop(unsafe {
                // SAFETY: Successful volume create published this Box, and detachment took it once.
                Box::from_raw(handle.as_ptr())
            });
        }
    }
    Ok(IrpCompletion::EMPTY)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks that all 18 retained pointers still name their owned deletion targets in claim order.
    ///
    /// # Errors
    /// Propagates name, disposition and collection-growth failures. A missing or reordered target
    /// is an invariant violation.
    #[test]
    fn cleanup_target_batch_keeps_owned_targets_in_claim_order() -> DriverResult<()> {
        let mut pending = DriverVec::new();
        let mut retained = DriverVec::new();
        for byte in b'a'..=b'r' {
            let location = OpenedLocation::DirectoryEntry {
                parent: DirectoryNodeId::ROOT,
                name: Ext4Name::new(&[byte])?,
            };
            let deletion = PendingFileDeletion::try_from_disposition(&location)?;
            let pointer = NonNull::from(deletion.target_ref());
            retain_additional_cleanup_target(&mut retained, pointer)?;
            pending
                .try_push_owned(deletion)
                .map_err(|failure| failure.into_parts().0)?;
        }
        if retained.len() != 18
            || !retained
                .iter()
                .zip(pending.iter())
                .all(|(&pointer, deletion)| pointer == NonNull::from(deletion.target_ref()))
        {
            return Err(DriverError::InternalInvariantViolation);
        }
        Ok(())
    }
}
