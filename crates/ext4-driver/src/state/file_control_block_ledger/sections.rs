//! Native section exclusion acquired before acceptance and retained through stream publication.

use super::{
    DeferredStreamLease, FileControlBlock, FileControlBlockLedger, NodeStreamMetadata,
    ReservedRetainedRecipient, StreamCacheLease, StreamMetadataUpdates, StreamProjectionFailure,
    StreamProjectionOutcome, find_file_control_block_in_table,
};
use crate::kernel::{
    fatal::KernelWideInconsistency,
    status::{DriverError, DriverResult},
    stream::{
        AppendWindow, GrowthPayload, ObservedStreamSizes, SizeProjection,
        StreamMetadataPublication, StreamSizes,
    },
};
use crate::memory::DriverVec;
use core::ptr::NonNull;
use ext4_core::{InodeId, NodeId};

/// One explicit FCB retention authority used while accepted metadata is published outside the
/// ledger resource.
#[derive(Debug)]
struct StreamPublicationLease {
    /// Sole retention authority for the stream publication call.
    retained: DeferredStreamLease,
}

impl StreamPublicationLease {
    /// Publishes one complete epoch-tagged stream projection through the native Cc/MM boundary.
    /// # Errors
    ///
    /// Returns a pre-commit native-header failure separately from a committed native-header
    /// publication whose Cache Manager projection failed.
    #[expect(
        unsafe_code,
        reason = "section publication reaches the native stream through the raw FCB pointer that the lease keeps live"
    )]
    fn publish(
        &self,
        metadata: NodeStreamMetadata,
        epoch: ext4_core::EpochSequence,
        projection: SizeProjection,
        appends: Option<AppendWindow>,
    ) -> DriverResult<StreamMetadataPublication> {
        let fcb = unsafe {
            // SAFETY: This lease keeps the FCB table entry alive until its own Drop completes.
            self.retained.fcb.as_ref()
        };
        fcb.stream_context.publish_node_metadata(
            metadata.sizes(),
            metadata.snapshot(),
            epoch,
            projection,
            appends,
        )
    }
}

/// What the resolving operation does to a stream beyond its projected final sizes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StreamSizeIntent {
    /// The final sizes describe every native effect. Cached appends to any stream may continue,
    /// so a size that such appends have already passed is not a change.
    Projected,
    /// The operation stopped cached appends to its own file before it read the end of file.
    /// Every other size is therefore a change that it asked for.
    Settled(NodeId),
    /// An existing-file create discards this file's previous contents.
    Reset(NodeId),
    /// A write extends this file and copies its bytes into the cache after publication.
    CachedGrowth {
        /// Extended regular file, whose cached appends the operation stopped as well.
        node: NodeId,
        /// Cached appends that the publication admits next.
        appends: AppendWindow,
    },
}

impl StreamSizeIntent {
    /// The one stream that needs a gate of its own kind.
    const fn node(self) -> Option<NodeId> {
        match self {
            Self::Projected | Self::Settled(_) => None,
            Self::Reset(node) | Self::CachedGrowth { node, .. } => Some(node),
        }
    }

    /// Whether the end of file of `node` cannot have moved since the operation read it.
    fn stopped_appends(self, node: NodeId) -> bool {
        match self {
            Self::Projected | Self::Reset(_) => false,
            Self::Settled(stopped) | Self::CachedGrowth { node: stopped, .. } => stopped == node,
        }
    }

    /// Cached appends that a size change of `node` admits.
    fn append_window(self, node: NodeId) -> Option<AppendWindow> {
        match self {
            Self::CachedGrowth {
                node: grown,
                appends,
            } if grown == node => Some(appends),
            _ => None,
        }
    }
}

/// Native work required by a final stream projection, independent of whether EOF changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StreamSizeChangeKind {
    /// Only changed cache dimensions require admission.
    Resize,
    /// Growth whose payload enters the cache after publication. Cached pages stay valid.
    Extend,
    /// A reset also excludes executable images and checks truncation at unchanged EOF.
    Reset,
}

impl StreamSizeChangeKind {
    /// Selects the gate shared by preparation and post-worker revalidation.
    fn select(
        node: NodeId,
        current: ObservedStreamSizes,
        target: StreamSizes,
        intent: StreamSizeIntent,
    ) -> Option<Self> {
        let header = current.header();
        if intent == StreamSizeIntent::Reset(node) {
            Some(Self::Reset)
        } else if header.same_cache_dimensions(target)
            || (!intent.stopped_appends(node) && current.trails_header(target))
        {
            None
        } else if intent.append_window(node).is_some() && target.file_size() > header.file_size() {
            Some(Self::Extend)
        } else {
            Some(Self::Resize)
        }
    }

    /// Where a growing stream's bytes go, or `None` for a gate that is more than a growth.
    const fn growth_payload(self) -> Option<GrowthPayload> {
        match self {
            Self::Resize => Some(GrowthPayload::Device),
            Self::Extend => Some(GrowthPayload::Cached),
            Self::Reset => None,
        }
    }

    /// Projects the selected semantic requirement into one native section acquisition.
    fn operation(self, sizes: StreamSizes) -> crate::kernel::section::SectionMutationOperation {
        match self {
            Self::Resize => crate::kernel::section::SectionMutationOperation::Resize(sizes),
            Self::Extend => crate::kernel::section::SectionMutationOperation::Extend,
            Self::Reset => crate::kernel::section::SectionMutationOperation::Reset(sizes),
        }
    }
}

/// How a selected size gate establishes its exclusion before acceptance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SizeGatePreparation {
    /// The driver must seal the section, using passive work for waits or Cc/MM calls.
    Driver,
    /// The paging end-of-file requester's own main-resource ownership is the exclusion. A
    /// passive worker would wait for that resource while the requester waits for this request.
    Requester,
}

/// Selects the gate covering one final stream projection, if its native sizes or reset require
/// one. `requester` names the stream whose main resource the paging end-of-file requester owns.
/// # Errors
/// Rejects a requester-covered change other than growth: no purge or truncation check can run
/// under that exclusion, and Memory Manager end-of-file requests only extend a section.
fn select_size_gate(
    node: NodeId,
    current: ObservedStreamSizes,
    target: StreamSizes,
    intent: StreamSizeIntent,
    requester: Option<NodeId>,
) -> DriverResult<Option<(StreamSizeChangeKind, SizeGatePreparation)>> {
    let Some(kind) = StreamSizeChangeKind::select(node, current, target, intent) else {
        return Ok(None);
    };
    if requester != Some(node) {
        return Ok(Some((kind, SizeGatePreparation::Driver)));
    }
    if kind != StreamSizeChangeKind::Resize || target.file_size() < current.header().file_size() {
        return Err(DriverError::InternalInvariantViolation);
    }
    Ok(Some((kind, SizeGatePreparation::Requester)))
}

/// Captured stream and exact size-check semantics not yet submitted to Cc/MM.
#[derive(Debug)]
pub(crate) struct StreamSizeChangeLease {
    /// Shared stream retained through native gate acquisition.
    stream: StreamCacheLease,
    /// Regular-file identity whose final projection selected this gate.
    node: NodeId,
    /// Final native cache-map size tuple selected from the mutation projection.
    target_sizes: StreamSizes,
    /// Image and truncation semantics established by the resolving operation.
    kind: StreamSizeChangeKind,
}

impl StreamSizeChangeLease {
    /// Acquires the native cache/section exclusion gate and returns its unique release authority.
    /// # Errors
    ///
    /// Incompatible paging state, section admission or revoked storage can block preparation.
    /// A reset can conflict with an executable image. Truncation checks, purge and native resource
    /// acquisition can also fail before the gate is sealed.
    pub(crate) fn execute(
        self,
        policy: crate::kernel::section::PurgeFailurePolicy,
    ) -> DriverResult<PreparedStreamSizeChange> {
        let section = self
            .stream
            .stream()
            .stream_context
            .prepare_section_mutation(self.kind.operation(self.target_sizes), policy)?;
        Ok(self.sealed(section))
    }

    /// Bind the exclusion to the stream lease and final projection before either can escape.
    fn sealed(
        self,
        section: crate::kernel::section::SealedSectionMutation,
    ) -> PreparedStreamSizeChange {
        PreparedStreamSizeChange {
            exclusion: SizeChangeExclusion::Sealed { permit: section },
            stream: self.stream,
            node: self.node,
            target_sizes: self.target_sizes,
            kind: self.kind,
        }
    }
}

/// Preallocated size/reset gates selected from the mutation's sole metadata projection.
/// A reset uses one permit for image exclusion and truncation, even at unchanged EOF.
#[derive(Debug)]
pub(crate) struct StreamSizeChangePlan {
    /// Ledger that granted every retained stream lease.
    owner: NonNull<FileControlBlockLedger>,
    /// Native gates not yet submitted to the cache-work executor.
    remaining: DriverVec<StreamSizeChangeLease>,
    /// Completed native gates and entries already protected by the synchronous requester.
    prepared: DriverVec<PreparedStreamSizeChange>,
    /// Total entries expected, including any that need no worker call.
    total: usize,
}

impl StreamSizeChangePlan {
    /// Selects the greatest remaining stream identity for native Cc/MM preparation.
    ///
    /// Every plan uses this order, so overlapping multi-stream mutations cannot retain their
    /// native gates in opposite orders.
    pub(crate) fn next(&mut self) -> Option<StreamSizeChangeLease> {
        let index = self
            .remaining
            .iter()
            .enumerate()
            .max_by_key(|(_index, lease)| lease.node.inode().as_u32())
            .map(|(index, _lease)| index)?;
        self.remaining.swap_remove(index)
    }

    /// Retains one successful native gate in this exact mutation plan.
    /// # Errors
    ///
    /// Returns an invariant error if the gate belongs to another ledger or exceeds the
    /// preallocated plan.
    pub(crate) fn record_completion(
        &mut self,
        completed: PreparedStreamSizeChange,
    ) -> DriverResult<()> {
        if completed.owner() != self.owner || self.prepared.len() >= self.total {
            return Err(DriverError::InternalInvariantViolation);
        }
        if let Err(error) = self.prepared.push_reserved_owned(completed) {
            let (error, completed) = error.into_parts();
            drop(completed);
            return Err(error);
        }
        Ok(())
    }

    /// Collects the exclusions when the plan is complete. An empty plan yields `None`.
    /// # Errors
    ///
    /// Rejects pending work or a prepared count different from the original total.
    pub(crate) fn into_prepared(self) -> DriverResult<Option<PreparedStreamSizeChanges>> {
        if !self.remaining.is_empty() || self.prepared.len() != self.total {
            return Err(DriverError::InternalInvariantViolation);
        }
        if self.total == 0 {
            Ok(None)
        } else {
            Ok(Some(PreparedStreamSizeChanges {
                prepared: self.prepared,
            }))
        }
    }
}

/// A set of size exclusions for stream publication. A restart or a mismatch with the
/// current metadata projection can discard the set before publication.
#[derive(Debug)]
pub(crate) struct PreparedStreamSizeChanges {
    /// Dropping a sealed entry releases its native permit. A requester entry records existing
    /// exclusion and does not release the requester's resource.
    prepared: DriverVec<PreparedStreamSizeChange>,
}

impl PreparedStreamSizeChanges {
    /// Selects which thread brings Cc to this node's committed size, if a gate covers it.
    fn size_projection(&self, node: NodeId) -> Option<SizeProjection> {
        self.prepared
            .iter()
            .find(|change| change.node == node)
            .map(|change| match change.exclusion {
                SizeChangeExclusion::Sealed { .. } => SizeProjection::Reactor,
                SizeChangeExclusion::Requester => SizeProjection::Requester,
            })
    }
}

/// Exclusion of one published extension whose payload has not reached the cache yet.
///
/// Ordinary owners stay out until it is dropped, so no request observes the new range early.
#[derive(Debug)]
pub(crate) struct StreamGrowthCopy {
    /// Unique section authority, released before the stream lease. Paging is admissible.
    section: crate::kernel::section::SectionPreparation,
    /// Keeps the extended stream live through the native copy.
    stream: StreamCacheLease,
}

impl StreamGrowthCopy {
    /// Copies the captured payload through the FILE_OBJECT that `file` retains.
    /// # Errors
    /// Rejects a mismatched request, file or stream. Cache setup, media admission and the native
    /// copy can also fail, after which the extended range still reads as zeroes.
    pub(crate) fn execute(
        &self,
        file: &super::FileObjectCacheLease,
        request: crate::irp::PendingIrpLease<'_>,
        offset: i64,
        length: usize,
    ) -> DriverResult<()> {
        let transfer = file.write_transfer(request, length)?;
        self.stream
            .stream()
            .stream_context
            .copy_growth(&self.section, offset, transfer)
    }
}

/// Metadata and the exact gates admitted for it before acceptance.
#[derive(Debug)]
pub(crate) struct PreparedStreamPublication {
    /// Visibility resolves live streams by inode under the ledger lock.
    updates: StreamMetadataUpdates,
    /// Each entry selects which owner projects changed dimensions to Cc.
    size_changes: Option<PreparedStreamSizeChanges>,
    /// Stronger exclusion for a cleanup deletion that superseded its size gates.
    _deletion: Option<PreparedStreamDeletion>,
    /// Exact pre-effect owner recipient, kept until publication.
    retained: Option<ReservedRetainedRecipient>,
    /// Selects the append window that the publication opens.
    intent: StreamSizeIntent,
}

impl PreparedStreamPublication {
    /// Restricts the eventual commit to its preallocated exact owner receiver.
    pub(in crate::state) fn retained_origin(&self) -> Option<&ext4_core::RetainedLinkIdentity> {
        self.retained
            .as_ref()
            .map(ReservedRetainedRecipient::origin)
    }

    /// Keeps the exclusion of this published extension for the copy of its payload.
    /// # Errors
    /// Returns an invariant violation if no sealed growth gate covers the node.
    pub(crate) fn take_growth(&mut self, node: NodeId) -> DriverResult<StreamGrowthCopy> {
        let change = self
            .size_changes
            .as_mut()
            .and_then(|changes| {
                let index = changes.prepared.iter().position(|change| {
                    change.node == node && change.kind == StreamSizeChangeKind::Extend
                })?;
                changes.prepared.swap_remove(index)
            })
            .ok_or(DriverError::InternalInvariantViolation)?;
        let SizeChangeExclusion::Sealed { permit } = change.exclusion else {
            return Err(DriverError::InternalInvariantViolation);
        };
        Ok(StreamGrowthCopy {
            section: permit.unseal()?,
            stream: change.stream,
        })
    }

    /// Moves the unique reservation to the actor publication consumer.
    pub(in crate::state) fn take_retained_recipient(
        &mut self,
    ) -> Option<ReservedRetainedRecipient> {
        self.retained.take()
    }
}

/// Native preparation can suspend before constructing a commit-ready publication.
pub(crate) enum StreamPublicationPreparation {
    /// The current metadata is covered by retained native authority.
    Ready(PreparedStreamPublication),
    /// A passive worker must acquire the next gate, then resolve against the new epoch.
    SizeChange {
        /// First ordered lease moved to native work.
        stream: StreamSizeChangeLease,
        /// Remaining work and acquired gates.
        plan: StreamSizeChangePlan,
        /// A cleanup deletion retains its stronger exclusion across re-resolution.
        deletion: Option<PreparedStreamDeletion>,
    },
}

/// Exclusion that keeps other main-resource owners out of one stream's size change.
#[derive(Debug)]
enum SizeChangeExclusion {
    /// Unique section release authority retained through size publication.
    Sealed {
        /// Released when the gate ends, before the stream retention lease.
        permit: crate::kernel::section::SealedSectionMutation,
    },
    /// The synchronous paging end-of-file requester owns the main resource until its IRP
    /// completes, and the operation retains that IRP beyond this gate. Its own ownership
    /// excludes every ordinary and section owner; a driver thread acquiring the resource would
    /// wait for that requester, which is waiting for this request.
    Requester,
}

/// One stream lease and the source of exclusion for its selected size change.
#[derive(Debug)]
pub(crate) struct PreparedStreamSizeChange {
    /// A sealed permit drops before the stream lease. A requester entry has no such permit.
    exclusion: SizeChangeExclusion,
    /// Keeps the stream live for both kinds of exclusion.
    stream: StreamCacheLease,
    /// Regular-file identity protected by this gate.
    node: NodeId,
    /// Cache dimensions that a later resolution must still match.
    target_sizes: StreamSizes,
    /// Selected size or reset operation, also checked when reusing this entry.
    kind: StreamSizeChangeKind,
}

impl PreparedStreamSizeChange {
    /// Identifies the ledger that granted the stream lease.
    fn owner(&self) -> NonNull<FileControlBlockLedger> {
        self.stream.retained.owner
    }

    /// Returns whether this gate protects the final stream projection. A growth gate performed no
    /// work for one particular size, so it covers every growth of its stream.
    fn matches(&self, node: NodeId, target_sizes: StreamSizes, kind: StreamSizeChangeKind) -> bool {
        self.node == node
            && self.kind == kind
            && (kind == StreamSizeChangeKind::Extend
                || self.target_sizes.same_cache_dimensions(target_sizes))
    }
}

/// Exact regular-file stream retained before a namespace deletion calls Cc/MM.
#[derive(Debug)]
pub(crate) struct StreamDeletionLease {
    /// The issuer selected this MM operation before suspension.
    check: crate::kernel::section::DeletionCheck,
    /// Shared stream retained independently from the cleaned-up handle.
    stream: StreamCacheLease,
    /// Typed inode identity fixed by the deletion state machine.
    node: NodeId,
}

impl StreamDeletionLease {
    /// Checks image and data mappings and purges cached data before sealing the deletion gate.
    /// # Errors
    ///
    /// A failed image or truncation check returns `CannotDelete`. Propagates paging, admission,
    /// storage and native errors. A retained cache section alone does not prove deletion failed.
    pub(crate) fn execute(
        self,
        policy: crate::kernel::section::PurgeFailurePolicy,
    ) -> DriverResult<PreparedStreamDeletion> {
        let section = self
            .stream
            .stream()
            .stream_context
            .prepare_section_mutation(
                crate::kernel::section::SectionMutationOperation::Delete(self.check),
                policy,
            )?;
        Ok(PreparedStreamDeletion {
            _section: section,
            stream: self.stream,
            node: self.node,
        })
    }
}

/// Successful stream-deletion gate retained through disposition publication or unlink.
#[derive(Debug)]
pub(crate) struct PreparedStreamDeletion {
    /// Unique section release authority drops before the stream retention lease.
    _section: crate::kernel::section::SealedSectionMutation,
    /// Stream lease released only after the native gate is ended.
    stream: StreamCacheLease,
    /// Exact inode whose cleanup deletion this gate authorizes.
    node: NodeId,
}

impl PreparedStreamDeletion {
    /// Returns the exact inode excluded from a weaker size-change gate.
    pub(crate) const fn node(&self) -> NodeId {
        self.node
    }

    /// Returns whether this native gate authorizes the exact FCB/node pair.
    pub(crate) fn authorizes(&self, fcb: NonNull<FileControlBlock>, node: NodeId) -> bool {
        self.node == node && self.stream.retained.fcb == fcb
    }
}

/// Resident regular-file stream retained before an existing write-open calls MM.
#[derive(Debug)]
pub(crate) struct StreamWriteOpenLease {
    /// Shared stream retained independently from the not-yet-attached create FILE_OBJECT.
    stream: StreamCacheLease,
    /// Typed inode identity fixed by create resolution.
    node: NodeId,
}

impl StreamWriteOpenLease {
    /// Flushes an executable image and returns the unique write-open publication gate.
    /// # Errors
    ///
    /// Returns a sharing conflict when the image cannot be flushed for writing. Incompatible paging
    /// state, section admission, storage and native resource failures can also prevent the open.
    pub(crate) fn execute(self) -> DriverResult<PreparedStreamWriteOpen> {
        let section = self
            .stream
            .stream()
            .stream_context
            .prepare_section_mutation(
                crate::kernel::section::SectionMutationOperation::WriteOpen,
                crate::kernel::section::PurgeFailurePolicy::DestructiveCreate,
            )?;
        Ok(PreparedStreamWriteOpen {
            _section: section,
            stream: self.stream,
            node: self.node,
        })
    }
}

/// Successful write-open gate retained until the exact FILE_OBJECT/FCB claim is published.
#[derive(Debug)]
pub(crate) struct PreparedStreamWriteOpen {
    /// Unique section release authority drops before the stream retention lease.
    _section: crate::kernel::section::SealedSectionMutation,
    /// Stream lease released only after the native gate is ended.
    stream: StreamCacheLease,
    /// Exact regular-file inode authorized by the image-section check.
    node: NodeId,
}

impl PreparedStreamWriteOpen {
    /// Returns whether this native gate authorizes the exact FCB/node pair.
    pub(crate) fn authorizes(&self, fcb: NonNull<FileControlBlock>, node: NodeId) -> bool {
        self.node == node && self.stream.retained.fcb == fcb
    }
}

/// Projects only regular-file identity for preallocation, not native gate admission.
fn size_gate_file_identity(node: NodeId) -> Option<InodeId> {
    matches!(node, NodeId::File(_)).then_some(node.inode())
}

/// Bounds both plan vectors by the number of updates that can select a regular-file gate.
fn size_gate_capacity(
    file_inodes: impl Iterator<Item = Option<InodeId>>,
    deleted_file: Option<InodeId>,
) -> usize {
    file_inodes
        .flatten()
        .filter(|file| Some(*file) != deleted_file)
        .count()
}

impl FileControlBlockLedger {
    /// Preallocates every live regular-file gate implied by the final size projection and intent.
    ///
    /// Directory and symbolic-link metadata publications do not participate in mapped data-file
    /// truncation. A regular-file FCB that is not currently resident needs no native gate; future
    /// opens initialize from the current epoch after publication. A reset requires admission even
    /// at unchanged EOF; its provisional create claim retains the FCB until publication.
    /// # Errors
    ///
    /// Rejects inconsistent reset or requester identities, duplicate live file updates and size
    /// changes the requester cannot cover. Propagates allocation, lease and size snapshot failures
    /// before submitting native gate work.
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes FCB lookup and deferred-lease acquisition"
    )]
    fn prepare_stream_size_changes(
        &self,
        updates: &StreamMetadataUpdates,
        deletion: Option<NodeId>,
        intent: StreamSizeIntent,
        requester: Option<NodeId>,
    ) -> DriverResult<StreamSizeChangePlan> {
        if let Some(node) = intent.node()
            && (!matches!(node, NodeId::File(_))
                || deletion == Some(node)
                || !updates.nodes.iter().any(|update| update.node() == node))
        {
            return Err(DriverError::InternalInvariantViolation);
        }
        if let Some(node) = requester
            && (!matches!(node, NodeId::File(_))
                || deletion == Some(node)
                || intent.node() == Some(node))
        {
            return Err(DriverError::InternalInvariantViolation);
        }
        let capacity = size_gate_capacity(
            updates
                .nodes
                .iter()
                .map(|update| size_gate_file_identity(update.node())),
            deletion.and_then(size_gate_file_identity),
        );
        let mut remaining: DriverVec<StreamSizeChangeLease> =
            DriverVec::try_with_capacity(capacity)?;
        let mut prepared: DriverVec<PreparedStreamSizeChange> =
            DriverVec::try_with_capacity(capacity)?;
        // Lease releases reacquire the ledger resource, so failures drop them after its scope.
        let mut failed_lease = None;
        let mut failed_change = None;
        let acquisition = {
            let mut tables = self.lock.acquire();
            let table = &mut tables.table;
            let mut result = Ok(());
            for (index, update) in updates.nodes.iter().enumerate() {
                if !matches!(update.node(), NodeId::File(_)) || deletion == Some(update.node()) {
                    continue;
                }
                if updates
                    .nodes
                    .iter()
                    .take(index)
                    .any(|earlier| earlier.node() == update.node())
                {
                    result = Err(DriverError::InternalInvariantViolation);
                    break;
                }
                let Some(fcb) = find_file_control_block_in_table(table, update.node()) else {
                    continue;
                };
                let fcb_ref = unsafe {
                    // SAFETY: The owning table retains this FCB while the resource is held.
                    fcb.as_ref()
                };
                let current = match fcb_ref.observed_stream_sizes() {
                    Ok(current) => current,
                    Err(error) => {
                        result = Err(error);
                        break;
                    }
                };
                let (kind, preparation) = match select_size_gate(
                    update.node(),
                    current,
                    update.sizes(),
                    intent,
                    requester,
                ) {
                    Ok(Some(gate)) => gate,
                    Ok(None) => continue,
                    Err(error) => {
                        result = Err(error);
                        break;
                    }
                };
                if let Err(error) = table.open_state_mut(fcb).acquire_deferred_lease() {
                    result = Err(error);
                    break;
                }
                let stream = StreamCacheLease {
                    retained: DeferredStreamLease {
                        owner: NonNull::from(self),
                        fcb,
                    },
                };
                if preparation == SizeGatePreparation::Requester {
                    let change = PreparedStreamSizeChange {
                        exclusion: SizeChangeExclusion::Requester,
                        stream,
                        node: update.node(),
                        target_sizes: update.sizes(),
                        kind,
                    };
                    if let Err(error) = prepared.push_reserved_owned(change) {
                        let (error, change) = error.into_parts();
                        failed_change = Some(change);
                        result = Err(error);
                        break;
                    }
                    continue;
                }
                let lease = StreamSizeChangeLease {
                    stream,
                    node: update.node(),
                    target_sizes: update.sizes(),
                    kind,
                };
                if let Err(error) = remaining.push_reserved_owned(lease) {
                    let (error, lease) = error.into_parts();
                    failed_lease = Some(lease);
                    result = Err(error);
                    break;
                }
            }
            result
        };
        drop(failed_lease);
        drop(failed_change);
        acquisition?;
        let total = remaining
            .len()
            .checked_add(prepared.len())
            .ok_or(DriverError::InternalInvariantViolation)?;
        Ok(StreamSizeChangePlan {
            owner: NonNull::from(self),
            remaining,
            prepared,
            total,
        })
    }

    /// Reuses exclusions only if the current projection still matches. Otherwise drops the stale
    /// set before rebuilding it; a remaining native operation suspends publication preparation.
    /// # Errors
    /// A foreign ledger, failed size observation, requester lookup, lease reservation or
    /// allocation can prevent preparation.
    pub(in crate::state) fn prepare_stream_publication(
        &self,
        updates: StreamMetadataUpdates,
        mut sizes: Option<PreparedStreamSizeChanges>,
        deletion: Option<PreparedStreamDeletion>,
        intent: StreamSizeIntent,
        retained_origin: Option<ext4_core::RetainedLinkIdentity>,
        requester: impl FnOnce() -> DriverResult<Option<NodeId>>,
    ) -> DriverResult<StreamPublicationPreparation> {
        if deletion
            .as_ref()
            .is_some_and(|gate| gate.stream.retained.owner != NonNull::from(self))
        {
            return Err(DriverError::InternalInvariantViolation);
        }
        let deletion_node = deletion.as_ref().map(PreparedStreamDeletion::node);
        if let Some(prepared) = sizes.as_ref()
            && !self.prepared_stream_size_changes_match(
                &updates,
                prepared,
                deletion_node,
                intent,
            )?
        {
            drop(sizes.take());
        }
        if sizes.is_none() {
            let mut plan =
                self.prepare_stream_size_changes(&updates, deletion_node, intent, requester()?)?;
            // The ledger lock has been released. Preserve the plan's acquisition order
            // even if a later stream needs worker reentry and a fresh resolution.
            while let Some(lease) = plan.next() {
                let context = &lease.stream.stream().stream_context;
                if let Some(payload) = lease.kind.growth_payload()
                    && let Some(section) = context.try_seal_growth(lease.target_sizes, payload)?
                {
                    plan.record_completion(lease.sealed(section))?;
                    continue;
                }
                return Ok(StreamPublicationPreparation::SizeChange {
                    stream: lease,
                    plan,
                    deletion,
                });
            }
            sizes = plan.into_prepared()?;
        }
        let retained = retained_origin
            .map(|origin| self.reserve_retained_recipient(origin))
            .transpose()?;
        Ok(StreamPublicationPreparation::Ready(
            PreparedStreamPublication {
                updates,
                size_changes: sizes,
                _deletion: deletion,
                retained,
                intent,
            },
        ))
    }

    /// Verifies that retained native gates cover the exact current size-changing projection.
    ///
    /// A false result means the operation must release these gates and repeat preparation before
    /// it can retain a fresh resource intent. Ledger or stream ownership corruption remains a
    /// machine invariant failure rather than a retryable mismatch.
    /// # Errors
    ///
    /// Returns a native size snapshot failure or an ownership invariant error.
    #[expect(
        unsafe_code,
        reason = "the ledger resource serializes FCB lookup while retained gates keep matched streams live"
    )]
    fn prepared_stream_size_changes_match(
        &self,
        updates: &StreamMetadataUpdates,
        prepared: &PreparedStreamSizeChanges,
        deletion: Option<NodeId>,
        intent: StreamSizeIntent,
    ) -> DriverResult<bool> {
        if prepared
            .prepared
            .iter()
            .any(|change| change.owner() != NonNull::from(self))
        {
            return Err(DriverError::InternalInvariantViolation);
        }
        let tables = self.lock.acquire();
        let table = &tables.table;
        let mut expected = 0_usize;
        for update in updates.nodes.iter() {
            if !matches!(update.node(), NodeId::File(_)) || deletion == Some(update.node()) {
                continue;
            }
            let Some(fcb) = find_file_control_block_in_table(table, update.node()) else {
                continue;
            };
            let current = unsafe {
                // SAFETY: The owning table retains this FCB while the ledger resource is held.
                fcb.as_ref()
            }
            .observed_stream_sizes()?;
            let Some(kind) =
                StreamSizeChangeKind::select(update.node(), current, update.sizes(), intent)
            else {
                continue;
            };
            expected = expected
                .checked_add(1)
                .ok_or(DriverError::InternalInvariantViolation)?;
            if !prepared
                .prepared
                .iter()
                .any(|change| change.matches(update.node(), update.sizes(), kind))
            {
                return Ok(false);
            }
        }
        Ok(expected == prepared.prepared.len())
    }

    /// Retains the exact regular-file stream for native deletion preparation.
    ///
    /// Directories and symbolic links cannot own Windows data/image sections and therefore need no
    /// native gate. A regular-file FCB must still be the ledger's exact node owner.
    /// # Errors
    ///
    /// Returns an ownership invariant or finite deferred-lease failure before any Cc/MM call.
    pub(in crate::state) fn prepare_stream_deletion(
        &self,
        fcb: NonNull<FileControlBlock>,
        node: NodeId,
        check: crate::kernel::section::DeletionCheck,
    ) -> DriverResult<Option<StreamDeletionLease>> {
        if !matches!(node, NodeId::File(_)) {
            return Ok(None);
        }
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        if find_file_control_block_in_table(table, node) != Some(fcb) {
            return Err(DriverError::InternalInvariantViolation);
        }
        table.open_state_mut(fcb).acquire_deferred_lease()?;
        Ok(Some(StreamDeletionLease {
            check,
            stream: StreamCacheLease {
                retained: DeferredStreamLease {
                    owner: NonNull::from(self),
                    fcb,
                },
            },
            node,
        }))
    }

    /// Retains the exact resident regular-file stream reserved by an existing write-open claim.
    /// # Errors
    ///
    /// Rejects a non-file node, an FCB that is no longer its resident stream, or an exhausted lease
    /// count. No image check runs at this stage.
    pub(in crate::state) fn prepare_stream_write_open(
        &self,
        fcb: NonNull<FileControlBlock>,
        node: NodeId,
    ) -> DriverResult<StreamWriteOpenLease> {
        Ok(StreamWriteOpenLease {
            stream: self.retain_regular_stream(fcb, node)?,
            node,
        })
    }

    /// Retires freed allocations before any fallible native projection, preserving their exact
    /// pointer lifetimes. Live streams are retained through short leases while the ledger
    /// resource is released for each native Cc/MM call. Each size change is projected by the
    /// thread its retained gate selects; a regular file without a gate keeps its native cache
    /// dimensions, and the stream rejects any other size before its header commits. Directories
    /// and symbolic links have no cache to project, so their new sizes need no gate.
    /// # Errors
    ///
    /// A lease or header failure stops the walk. A cache projection failure counts the committed
    /// header and lets later updates proceed. `Incomplete` reports the first failure, the number of
    /// published streams and the number of updates not yet examined.
    pub(in crate::state) fn publish_stream_metadata(
        &self,
        prepared: &PreparedStreamPublication,
        epoch: ext4_core::EpochSequence,
    ) -> StreamProjectionOutcome {
        let updates = &prepared.updates;
        {
            let mut tables = self.lock.acquire();
            let table = &mut tables.table;
            for inode in updates.retired.iter() {
                table.retire_inode(*inode);
                table.retained.publish_retirement(*inode);
            }
        }
        let mut published_streams = 0usize;
        let mut first_failure = None;
        let mut remaining_updates = updates.nodes.iter();
        while let Some(update) = remaining_updates.next() {
            let unexamined_updates = remaining_updates.len();
            let lease = match self.acquire_stream_publication_lease(update.node()) {
                Ok(lease) => lease,
                Err(error) => {
                    return StreamProjectionOutcome::Incomplete(StreamProjectionFailure {
                        error: first_failure.unwrap_or(error),
                        published_streams,
                        unexamined_updates,
                    });
                }
            };
            let Some(lease) = lease else {
                continue;
            };
            let projection = match update.node() {
                NodeId::File(_) => prepared
                    .size_changes
                    .as_ref()
                    .and_then(|changes| changes.size_projection(update.node()))
                    .unwrap_or(SizeProjection::Unchanged),
                NodeId::Directory(_) | NodeId::Symlink(_) => SizeProjection::Uncached,
            };
            let appends = prepared.intent.append_window(update.node());
            match lease.publish(*update, epoch, projection, appends) {
                Ok(StreamMetadataPublication::Complete) => {
                    published_streams = published_streams.checked_add(1).unwrap_or_else(|| {
                        KernelWideInconsistency::file_control_block_ownership_corruption()
                            .bugcheck()
                    });
                }
                Ok(StreamMetadataPublication::CacheProjectionFailed { status }) => {
                    published_streams = published_streams.checked_add(1).unwrap_or_else(|| {
                        KernelWideInconsistency::file_control_block_ownership_corruption()
                            .bugcheck()
                    });
                    first_failure.get_or_insert(DriverError::CacheManagerFailure(status));
                }
                Err(error) => {
                    return StreamProjectionOutcome::Incomplete(StreamProjectionFailure {
                        error: first_failure.unwrap_or(error),
                        published_streams,
                        unexamined_updates,
                    });
                }
            }
        }
        first_failure.map_or(StreamProjectionOutcome::Complete, |error| {
            StreamProjectionOutcome::Incomplete(StreamProjectionFailure {
                error,
                published_streams,
                unexamined_updates: 0,
            })
        })
    }

    /// Acquires an explicit stream lease before releasing the ledger resource for a Cc/MM call.
    /// # Errors
    ///
    /// Returns insufficient resources when the finite deferred-lease count is exhausted.
    fn acquire_stream_publication_lease(
        &self,
        node: NodeId,
    ) -> DriverResult<Option<StreamPublicationLease>> {
        let mut tables = self.lock.acquire();
        let table = &mut tables.table;
        let Some(fcb) = find_file_control_block_in_table(table, node) else {
            return Ok(None);
        };
        table.open_state_mut(fcb).acquire_deferred_lease()?;
        Ok(Some(StreamPublicationLease {
            retained: DeferredStreamLease {
                owner: NonNull::from(self),
                fcb,
            },
        }))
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
mod size_gate_tests {
    use super::*;
    use ext4_core::DirectoryNodeId;

    #[test]
    fn gate_preallocation_counts_only_live_regular_file_updates() -> DriverResult<()> {
        let directory = size_gate_file_identity(NodeId::Directory(DirectoryNodeId::ROOT));
        assert_eq!(directory, None);
        assert_eq!(size_gate_capacity([directory].into_iter(), None), 0);

        // Typed file handles are acquired from core metadata. Exercise the preallocation
        // bound after identity projection without manufacturing any typed handle.
        let first_file = Some(InodeId::try_from(12)?);
        let deleted_file = Some(InodeId::try_from(13)?);
        let second_file = Some(InodeId::try_from(14)?);
        let mixed = [directory, first_file, deleted_file, second_file];
        assert_eq!(size_gate_capacity(mixed.into_iter(), None), 3);
        assert_eq!(size_gate_capacity(mixed.into_iter(), deleted_file), 2);
        Ok(())
    }

    #[test]
    fn requester_exclusion_covers_only_its_own_growth() -> DriverResult<()> {
        let cluster = ext4_core::ClusterSize::new(4_096)?;
        let sizes = |bytes| {
            StreamSizes::try_from_ext4(
                ext4_core::FileSize::from_bytes(bytes),
                ext4_core::FileAllocationSize::from_bytes(bytes),
                cluster,
            )
        };
        let (small, large) = (sizes(4_096)?, sizes(65_536)?);
        // Every stream here holds exactly its committed bytes.
        let select_size_gate = |node, current: StreamSizes, target, intent, requester| {
            let current = ObservedStreamSizes::new(current, current.file_size());
            select_size_gate(node, current, target, intent, requester)
        };
        // Selection depends only on stream identity; the plan restricts gates to regular files.
        let node = NodeId::Directory(DirectoryNodeId::ROOT);
        let projected = StreamSizeIntent::Projected;
        assert_eq!(
            select_size_gate(node, small, small, projected, Some(node)),
            Ok(None)
        );
        assert_eq!(
            select_size_gate(node, small, large, projected, Some(node)),
            Ok(Some((
                StreamSizeChangeKind::Resize,
                SizeGatePreparation::Requester
            )))
        );
        assert_eq!(
            select_size_gate(node, large, small, projected, Some(node)),
            Err(DriverError::InternalInvariantViolation)
        );
        assert_eq!(
            select_size_gate(
                node,
                small,
                small,
                StreamSizeIntent::Reset(node),
                Some(node)
            ),
            Err(DriverError::InternalInvariantViolation)
        );
        for target in [small, large] {
            assert_eq!(
                select_size_gate(node, large, target, projected, None),
                Ok((target != large)
                    .then_some((StreamSizeChangeKind::Resize, SizeGatePreparation::Driver)))
            );
        }
        assert_eq!(
            select_size_gate(node, small, small, StreamSizeIntent::Reset(node), None),
            Ok(Some((
                StreamSizeChangeKind::Reset,
                SizeGatePreparation::Driver
            )))
        );
        // Only the growing direction keeps cached pages valid.
        let growth = StreamSizeIntent::CachedGrowth {
            node,
            appends: AppendWindow::new(ext4_core::FileSize::from_bytes(65_536), cluster)?,
        };
        for (current, target, kind) in [
            (small, large, Some(StreamSizeChangeKind::Extend)),
            (large, small, Some(StreamSizeChangeKind::Resize)),
            (large, large, None),
        ] {
            assert_eq!(
                select_size_gate(node, current, target, growth, None),
                Ok(kind.map(|kind| (kind, SizeGatePreparation::Driver)))
            );
        }
        Ok(())
    }

    /// Only an operation that stopped cached appends may treat a trailing size as a truncation.
    #[test]
    fn a_size_behind_cached_appends_needs_a_gate_only_from_the_owner_that_stopped_them()
    -> DriverResult<()> {
        let cluster = ext4_core::ClusterSize::new(4_096)?;
        let sizes = |bytes| {
            StreamSizes::try_from_ext4(
                ext4_core::FileSize::from_bytes(bytes),
                ext4_core::FileAllocationSize::from_bytes(65_536),
                cluster,
            )
        };
        let node = NodeId::Directory(DirectoryNodeId::ROOT);
        let settled = StreamSizeIntent::Settled(node);
        let growth = StreamSizeIntent::CachedGrowth {
            node,
            appends: AppendWindow::new(ext4_core::FileSize::from_bytes(65_536), cluster)?,
        };
        let current = ObservedStreamSizes::new(sizes(20_000)?, 10_000);
        let resize = Some(StreamSizeChangeKind::Resize);
        for (target, intent, kind) in [
            (10_000, StreamSizeIntent::Projected, None),
            (15_000, StreamSizeIntent::Projected, None),
            (20_000, StreamSizeIntent::Projected, None),
            (9_999, StreamSizeIntent::Projected, resize),
            (30_000, StreamSizeIntent::Projected, resize),
            (15_000, settled, resize),
            (20_000, settled, None),
            (30_000, settled, resize),
            (15_000, growth, resize),
            (30_000, growth, Some(StreamSizeChangeKind::Extend)),
        ] {
            assert_eq!(
                StreamSizeChangeKind::select(node, current, sizes(target)?, intent),
                kind,
                "{target} {intent:?}"
            );
        }
        Ok(())
    }
}
