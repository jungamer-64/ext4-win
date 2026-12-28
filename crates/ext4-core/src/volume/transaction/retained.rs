//! Mount-bound access and journaled retirement of open, unlinked nodes.

use super::*;
use crate::disk_format::inode::{Ext4LinkCount, FileDataPersistence, FileOffset, InodeGeneration};
use crate::disk_format::orphan::OrphanBlockContext;
use crate::disk_format::superblock::{JournalMode, OrphanHeadChange};
use crate::disk_format::xattr::{XattrName, XattrNamespace, XattrValue};
use crate::volume::inode_record::{RawInodeRecord, RecoverableOrphanInode, StagedInodeRecord};
use crate::volume::orphan::{InodeAllocation, OrphanFileLayout, orphan_block_entries};
use crate::volume::session::MountIdentity;

/// The node incarnation observed by a named lookup in this mount.
/// The receipt follows the allocation across rename, not a saved pathname. A later retain
/// must resolve the supplied current link to this exact number and persisted generation.
/// This receipt supplies no native open, DELETE access, or share authorization.
#[derive(Debug, Eq, PartialEq)]
pub struct RetainedLinkIdentity {
    /// The mount in which the original named lookup was committed.
    mount: MountIdentity,
    /// Typed node identity observed through that name.
    node: NodeId,
    /// Persisted allocation generation captured before a later namespace change.
    generation: InodeGeneration,
}

impl RetainedLinkIdentity {
    /// Node allocation identified by this authenticated mount-scoped receipt.
    #[must_use]
    pub const fn node(&self) -> NodeId {
        self.node
    }

    /// Tests whether this receipt names the supplied allocation incarnation.
    ///
    /// This compares typed node and persisted generation only. The core still checks mount
    /// authority when staging a retain or binding the resulting owner to this receipt.
    #[must_use]
    pub fn matches_allocation(&self, node: NodeId, generation: InodeGeneration) -> bool {
        self.node == node && self.generation == generation
    }

    /// Captures the named lookup's authenticated inode in its current mount.
    pub(in crate::volume) const fn new(
        mount: MountIdentity,
        node: NodeId,
        generation: InodeGeneration,
    ) -> Self {
        Self {
            mount,
            node,
            generation,
        }
    }
}

/// The mount host may bind one user attribute update to retained writes.
/// The value is fixed before final unlink; a nonempty overwrite installs it in the same journal
/// transaction as data and inode times. This does not grant general xattr editing.
#[derive(Debug)]
pub struct RetainedWriteAttribute {
    name: XattrName,
    value: XattrValue,
}

impl RetainedWriteAttribute {
    /// Selects the value installed on a nonempty retained write.
    /// # Errors
    /// Rejects non-user namespaces.
    pub fn new(name: XattrName, value: XattrValue) -> Result<Self> {
        if name.namespace() != XattrNamespace::User {
            return Err(Error::UnsupportedInodeMutation);
        }
        Ok(Self { name, value })
    }
}

/// Independent host policy for timestamps normally touched by a successful nonempty overwrite.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedWriteTimes {
    /// Content-modification time may record the current mutation event.
    pub modified: RetainedTimeUpdate,
    /// Inode status-change time may record the current mutation event.
    pub changed: RetainedTimeUpdate,
}

impl RetainedWriteTimes {
    /// Both previously automatic fields follow the ordinary ext4 overwrite timestamp.
    pub const AUTOMATIC: Self = Self {
        modified: RetainedTimeUpdate::Automatic,
        changed: RetainedTimeUpdate::Automatic,
    };
}

/// Whether the host permits the automatic update to one timestamp during retained overwrite.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetainedTimeUpdate {
    /// Preserve the exact field in the authenticated predecessor.
    Preserve,
    /// Record the present mutation time in that field.
    Automatic,
}

/// Exclusive host ownership of an allocated node whose final name was removed.
/// The journal has already made the unlinked inode and its tracker visible together.
/// The host may lend the owner for metadata and regular-file data I/O, then give it up for
/// reclaim after rundown.
/// Dropping this value does not reclaim storage; mount recovery can finish a durable orphan.
#[derive(Debug)]
pub struct RetainedNode {
    /// Exact mount; a restart retires the host's old I/O authority.
    mount: MountIdentity,
    /// Allocated inode and the kind admitted with the last link.
    node: NodeId,
    /// The exact incarnation originally admitted with the last link.
    generation: InodeGeneration,
    /// Authenticated tracker location made durable as part of final unlink.
    tracking: RetainedTracking,
    /// Immutable, optional attribute update selected before final unlink.
    attribute: Option<Box<RetainedWriteAttribute>>,
}

/// Reclaim-only ownership after the host has removed access from every stream user.
/// Bound to the surrendered inode's mount-local version; it cannot resume reads or writes.
#[derive(Debug)]
pub struct RetainedNodeReclaim {
    /// Retains inode and slot identity, not a callable I/O surface.
    owner: RetainedNode,
    /// Legitimate changes to this inode, including reclaim, advance this checked version.
    version: ResourceVersion,
    /// Exact per-inode cluster charges carried forward across a bounded release.
    allocation: Option<Box<InodeAllocation>>,
}

impl RetainedNodeReclaim {
    /// Identifies the ledger fence which survives until the final retirement.
    #[must_use]
    pub const fn node(&self) -> NodeId {
        self.owner.node()
    }
}

/// The chain has no stable predecessor. Reclaim finds it in the committing epoch.
#[derive(Clone, Copy, Debug)]
enum RetainedTracking {
    File(RetainedSlot),
    Chain,
}

#[derive(Clone, Copy, Debug)]
struct RetainedSlot {
    /// Physical block in the private orphan-file extent.
    block: BlockAddress,
    /// Zero-based slot holding the retained inode number.
    index: usize,
    /// Checksum context bound to this special tracker inode, not the retained inode.
    context: OrphanBlockContext,
}

struct RetainedSlotImage {
    /// The location that this exact authenticated image represents.
    slot: RetainedSlot,
    /// One complete effective metadata block replacement.
    bytes: Vec<u8>,
}

/// Rare retain/reclaim payload kept out of the ordinary mutation footprint.
#[derive(Debug)]
pub(super) enum RetainedPublication {
    /// Not lent out until the matching journal transaction is durable and visible.
    Owner {
        /// Stream ownership for the exact unlinked inode.
        owner: RetainedNode,
        /// Existing pre-commit node projections, dropped before commit I/O.
        node_updates: Vec<NodeMetadataUpdate>,
    },
    /// Checked before the resolve pass can contribute any commit authority.
    Reclaim {
        /// The resource whose monotonic version binds this retirement.
        inode: InodeId,
        /// Last accepted version captured by consuming the live owner.
        version: ResourceVersion,
    },
}

impl RetainedPublication {
    /// Requires the same inode version before sealing a reclaim plan.
    /// Subsequent reservation and commit checks observe the same inode resource.
    /// # Errors
    /// Rejects a changed inode resource, including one retired by an earlier transaction.
    pub(super) fn require_reclaim_predecessor(
        &self,
        coordinator: &MutationCoordinatorState,
    ) -> Result<()> {
        if let Self::Reclaim { inode, version } = self
            && coordinator.resource_version(MutationResource::inode(*inode)) != *version
        {
            return Err(Error::StaleReadContext);
        }
        Ok(())
    }

    /// A reclaim transaction cannot emit another usable stream owner.
    pub(super) fn into_owner(self) -> Option<RetainedNode> {
        match self {
            Self::Owner { owner, .. } => Some(owner),
            Self::Reclaim { .. } => None,
        }
    }
}

/// Ordinary resolutions retain their existing inline vector footprint.
#[derive(Debug)]
pub(super) enum MutationOutputs {
    /// Existing node projections with no retained stream.
    Ordinary(Vec<NodeMetadataUpdate>),
    /// Node projections alongside the owner for this final-link transition.
    Retained(Box<RetainedPublication>),
}

impl MutationOutputs {
    /// Attaches projections to the already allocated owner, or retains the ordinary vector.
    pub(super) fn resolved(
        updates: Vec<NodeMetadataUpdate>,
        retained: Option<Box<RetainedPublication>>,
    ) -> Self {
        match retained {
            Some(mut publication) => match publication.as_mut() {
                RetainedPublication::Owner { node_updates, .. } => {
                    *node_updates = updates;
                    Self::Retained(publication)
                }
                RetainedPublication::Reclaim { .. } => Self::Ordinary(updates),
            },
            None => Self::Ordinary(updates),
        }
    }

    /// Borrows the existing projections before durable I/O.
    pub(super) fn node_updates(&self) -> &[NodeMetadataUpdate] {
        match self {
            Self::Ordinary(updates) => updates,
            Self::Retained(publication) => match publication.as_ref() {
                RetainedPublication::Owner { node_updates, .. } => node_updates,
                RetainedPublication::Reclaim { .. } => &[],
            },
        }
    }

    /// Releases the transient projections immediately, without consuming retained ownership.
    pub(super) fn discard_node_updates(&mut self) {
        match self {
            Self::Ordinary(updates) => drop(core::mem::take(updates)),
            Self::Retained(publication) => {
                if let RetainedPublication::Owner { node_updates, .. } = publication.as_mut() {
                    drop(core::mem::take(node_updates));
                }
            }
        }
    }

    /// Releases pre-commit projections and transfers the optional owner to durability.
    pub(super) fn into_retained(mut self) -> Option<Box<RetainedPublication>> {
        self.discard_node_updates();
        match self {
            Self::Ordinary(_) => None,
            Self::Retained(publication) => Some(publication),
        }
    }
}

impl RetainedNode {
    /// Identity of the held allocation, not an authorization to reopen its retired name.
    #[must_use]
    pub const fn node(&self) -> NodeId {
        self.node
    }

    /// Retrieves the bound user value for validation by the mounted host.
    #[must_use]
    pub fn write_attribute(&self, local_name: &[u8]) -> Option<&XattrValue> {
        let attribute = self.attribute.as_ref()?;
        (attribute.name.local() == local_name).then_some(&attribute.value)
    }

    /// Preserves the mount and allocation identity through receiver selection.
    pub(super) const fn origin(&self) -> RetainedLinkIdentity {
        RetainedLinkIdentity::new(self.mount, self.node, self.generation)
    }

    /// Tests all persisted allocation and mount identities before moving the unique owner.
    pub(super) fn matches_origin(&self, origin: &RetainedLinkIdentity) -> bool {
        self.mount == origin.mount && origin.matches_allocation(self.node, self.generation)
    }

    /// Surrenders stream I/O once the host has drained borrowers and their outstanding work.
    /// Later unrelated publications need not invalidate this exact inode authority.
    /// # Errors
    /// Returns the original owner and the error for a foreign or fenced mount coordinator.
    pub fn into_reclaim(
        self,
        coordinator: &MutationCoordinatorState,
    ) -> core::result::Result<RetainedNodeReclaim, (Error, Self)> {
        if self.mount != coordinator.mount() {
            return Err((Error::StaleReadContext, self));
        }
        if let Err(error) = coordinator.require_session_authority() {
            return Err((error, self));
        }
        let version = coordinator.resource_version(MutationResource::inode(self.node.inode()));
        Ok(RetainedNodeReclaim {
            owner: self,
            version,
            allocation: None,
        })
    }

    /// Reads the retained payload up to EOF without resolving a namespace name or file ID.
    /// # Errors
    /// Rejects a node without a regular-file payload, obsolete mount or allocation authority,
    /// an invalid mapped range, or storage failure.
    pub(in crate::volume) fn read(
        &self,
        volume: &mut EpochReadView<'_, '_>,
        offset: FileOffset,
        out: &mut [u8],
        crypto: &mut dyn crate::protection::crypto::CryptographicOperation,
    ) -> Result<crate::ReadBytes> {
        let NodeId::File(id) = self.node else {
            return Err(Error::WrongInodeKind);
        };
        let inode = self.load(volume)?.parse()?;
        let file = crate::volume::node::FileNode::from_file_inode(id, inode)?;
        volume.read_file(&file, offset, out, crypto)
    }

    /// Revalidates mount, allocated incarnation, zero-link role and the actual persisted slot.
    /// # Errors
    /// Rejects a changed authority, missing slot or inode, or storage outside the admitted profile.
    pub(in crate::volume) fn load(
        &self,
        volume: &mut EpochReadView<'_, '_>,
    ) -> Result<LiveInodeRecord> {
        let epoch = volume.published_epoch().ok_or(Error::StaleReadContext)?;
        if epoch.mount != self.mount {
            return Err(Error::StaleReadContext);
        }
        let raw = volume
            .read_allocated_inode_record(self.node.inode())?
            .ok_or(Error::InvalidInode)?;
        if raw.generation()? != self.generation {
            return Err(Error::InvalidInode);
        }
        if let RetainedTracking::File(slot) = &self.tracking {
            let bytes = slot.read_image(volume)?;
            slot.context
                .require_inode(&bytes, slot.block, slot.index, self.node.inode())?;
        }
        LiveInodeRecord::retained(raw)
    }
}

impl RetainedWriteAttribute {
    /// Preserves unrelated body, external and value-inode attributes.
    /// # Errors
    /// Propagates malformed storage, allocation and attribute-size failures.
    fn apply(
        &self,
        mutation: &mut MetadataMutation<'_, '_>,
        record: &mut LiveInodeRecord,
    ) -> Result<()> {
        mutation.require_xattr_mutation()?;
        let mut attrs = mutation.xattr_set_for_raw_inode(record)?;
        if attrs.public().get(&self.name) == Some(&self.value) {
            return Ok(());
        }
        attrs
            .public_mut()
            .insert(self.name.try_clone()?, XattrValue::new(self.value.bytes())?)?;
        mutation.store_xattr_set(record, attrs, None)
    }
}

impl RetainedSlot {
    /// Loads the exact effective tracker block, including a durable journal overlay.
    /// # Errors
    /// Propagates a coordinate, allocation or lower read failure.
    fn read_image(&self, volume: &mut EpochReadView<'_, '_>) -> Result<Vec<u8>> {
        let width = volume.superblock.block_size();
        let mut bytes = memory::repeated_vec(
            0_u8,
            usize::try_from(width.bytes()).map_err(|_| Error::DeviceRange)?,
        )?;
        volume
            .device
            .read_metadata_exact_at(width.offset_of(self.block)?, &mut bytes)?;
        Ok(bytes)
    }
}

/// Finds the first vacancy. A full or absent orphan file selects the fallback chain.
///
/// Mount authenticates the whole tracker and empties it, and only this session fills it, so
/// blocks behind the vacancy have nothing to add. Their number grows with the volume, and
/// reading them all would also displace the metadata that the rest of the pass uses.
/// # Errors
/// Rejects an inactive session, an orphan already tracked in an examined block, a malformed
/// examined block or a failed image read.
fn vacant_slot(
    volume: &mut EpochReadView<'_, '_>,
    inode: InodeId,
) -> Result<Option<RetainedSlotImage>> {
    let superblock = volume.superblock;
    if superblock.journal_mode() == JournalMode::None || !superblock.permits_orphan_cleanup() {
        return Err(Error::UnsupportedWriteFeature);
    }
    let Some(tracker) = superblock.orphan_file() else {
        return Ok(None);
    };
    if !tracker.present {
        return Err(Error::InvalidOrphanTracking);
    }
    let layout = OrphanFileLayout::load(volume, tracker.inode)?;
    let context = layout.context();
    let width = superblock.block_size();
    let mut scratch = memory::repeated_vec(
        0_u8,
        usize::try_from(width.bytes()).map_err(|_| Error::DeviceRange)?,
    )?;
    layout.find_in_blocks(volume, |volume, block| {
        // Tracker edits journal a complete metadata block. Only the epoch's committed
        // bytes can be reused.
        let bytes = if let Some(resident) = volume.device.resident_metadata_block(block, width) {
            resident
        } else {
            volume
                .device
                .read_metadata_exact_at(width.offset_of(block)?, &mut scratch)?;
            scratch.as_slice()
        };
        let entries = orphan_block_entries(context, bytes, block)?;
        let mut empty = None;
        for (index, entry) in entries.iter().enumerate() {
            let value = u32::from_le_bytes(*entry);
            if value == inode.as_u32() {
                return Err(Error::InvalidOrphanTracking);
            }
            if value == 0 && empty.is_none() {
                empty = Some(index);
            }
        }
        empty
            .map(|index| {
                Ok(RetainedSlotImage {
                    slot: RetainedSlot {
                        block,
                        index,
                        context,
                    },
                    bytes: memory::copied_slice(bytes)?,
                })
            })
            .transpose()
    })
}

impl MutationResolvePass<'_, '_, '_> {
    /// Removes the sole name of a file, symbolic link or empty directory while retaining it.
    /// The supplied current name must still denote the previously opened allocation.
    /// Only publishing the resulting durable mutation yields a RetainedNode.
    /// An active orphan file takes priority over the fallback chain. A single journal
    /// commit publishes the directory edit, zero link count and recovery pointer, together with
    /// what this pass already staged for the inode.
    /// # Errors
    /// Rejects the root, a nonempty directory, a write attribute for a node without file data,
    /// an unsupported inode, foreign mount, changed incarnation or name, non-final link,
    /// invalid tracker or failure staging the inode, directory or recovery metadata.
    pub fn retain_final_link(
        &mut self,
        parent: TransactionDirectory,
        name: &Ext4Name,
        expected: &RetainedLinkIdentity,
        write_attribute: Option<RetainedWriteAttribute>,
    ) -> Result<()> {
        self.edit(|pass| {
            let mount = pass
                .mutation
                .volume
                .published_epoch()
                .ok_or(Error::StaleReadContext)?
                .mount;
            if mount != expected.mount {
                return Err(Error::StaleReadContext);
            }
            let inode = expected.node.inode();
            if inode == InodeId::ROOT {
                return Err(Error::CannotRemoveRoot);
            }
            if write_attribute.is_some() && !matches!(expected.node, NodeId::File(_)) {
                return Err(Error::UnsupportedInodeMutation);
            }
            if pass.mutation.retained_node.is_some() {
                return Err(Error::InvalidInode);
            }
            let (edit, record) = pass.mutation.edit_live_inode(inode)?;
            let linked = record.parse()?;
            let generation = linked.generation();
            if generation != expected.generation {
                return Err(Error::StaleReadContext);
            }
            let _namespace = linked.namespace_mutation()?;
            let is_directory = linked.kind() == InodeKind::Directory;
            if is_directory {
                if !pass.mutation.directory_is_empty(&linked)? {
                    return Err(Error::DirectoryNotEmpty);
                }
            } else if linked.links_count() != Ext4LinkCount::ONE {
                return Err(Error::UnsupportedInodeMutation);
            }
            let attribute = write_attribute
                .map(Box::try_new)
                .transpose()
                .map_err(|_| Error::OutOfMemory)?;
            let slot = vacant_slot(&mut pass.mutation.volume, inode)?;
            let removed = pass.remove_directory_entry(parent.inode(), name)?;
            if removed.inode() != inode {
                return Err(Error::StaleReadContext);
            }
            let mut record = record.into_retained_orphan(pass.now)?;
            let tracking = if let Some(mut image) = slot {
                image.slot.context.insert(
                    &mut image.bytes,
                    image.slot.block,
                    image.slot.index,
                    inode,
                )?;
                pass.mutation
                    .stage_retained_tracker_write(&image.slot, image.bytes)?;
                RetainedTracking::File(image.slot)
            } else {
                let head = pass.mutation.volume.superblock.last_orphan();
                record
                    .raw_mut()
                    .set_deletion_time(head.map_or(0, InodeId::as_u32))?;
                pass.mutation.primary.orphan_head = Some(OrphanHeadChange {
                    expected: head,
                    next: Some(inode),
                });
                RetainedTracking::Chain
            };
            pass.mutation
                .inode_updates
                .finish_retained_edit(edit, record)?;
            if is_directory {
                pass.mutation
                    .decrement_directory_links(parent.inode(), pass.now)?;
            }
            pass.mutation.retained_node = Some(
                Box::try_new(RetainedPublication::Owner {
                    owner: RetainedNode {
                        mount,
                        node: expected.node,
                        generation,
                        tracking,
                        attribute,
                    },
                    node_updates: Vec::new(),
                })
                .map_err(|_| Error::OutOfMemory)?,
            );
            Ok(())
        })
    }

    /// Journals data, EOF, privilege retirement and any bound host attribute together.
    /// # Errors
    /// Rejects a node without a regular-file payload or a stale or multiply edited owner, and
    /// propagates storage, policy, quota, allocation and attribute failures before the change
    /// can be published.
    pub fn write_retained_file(
        &mut self,
        file: &RetainedNode,
        offset: FileOffset,
        bytes: &[u8],
        times: RetainedWriteTimes,
    ) -> Result<()> {
        let NodeId::File(id) = file.node else {
            return Err(Error::WrongInodeKind);
        };
        self.edit(|pass| {
            if pass.mutation.inode_updates.find(id.inode()).is_none() {
                let record = file.load(&mut pass.mutation.volume)?;
                if bytes.is_empty() {
                    return Ok(());
                }
                pass.mutation
                    .register_zero_on_deallocation_for_staging(&record)?;
                pass.mutation
                    .inode_updates
                    .insert(StagedInodeRecord::Recovering(record.into_unlinked()?))?;
            } else if pass
                .mutation
                .volume
                .published_epoch()
                .is_none_or(|epoch| epoch.mount != file.mount)
            {
                return Err(Error::StaleReadContext);
            }
            let (edit, mut record) = pass.mutation.inode_updates.edit_retained(file)?;
            if bytes.is_empty() {
                return pass
                    .mutation
                    .inode_updates
                    .finish_retained_edit(edit, record.into_unlinked()?);
            }
            pass.stage_file_payload(&mut record, offset, bytes, None)?;
            if let Some(attribute) = &file.attribute {
                attribute.apply(&mut pass.mutation, &mut record)?;
            }
            let mut orphan = record.into_unlinked()?;
            orphan.touch_retained_contents(pass.now, times)?;
            pass.mutation
                .inode_updates
                .finish_retained_edit(edit, orphan)
        })
    }

    /// Stages one retirement batch after all stream use has drained. A continuation
    /// belongs to the successor inode version and may run only after this batch publishes.
    /// None means the batch removes the tracker and retires the inode together.
    /// If durability is uncertain, discard the continuation and let mount recovery resume.
    /// # Errors
    /// Rejects stale ownership, malformed allocation or tracker data and staging failures.
    pub fn reclaim_retained_node(
        &mut self,
        reclaim: &RetainedNodeReclaim,
    ) -> Result<Option<RetainedNodeReclaim>> {
        self.edit(|pass| {
            let owner = &reclaim.owner;
            let inode = owner.node.inode();
            if pass.mutation.retained_node.is_some()
                || pass.mutation.inode_updates.find(inode).is_some()
            {
                return Err(Error::StaleReadContext);
            }
            pass.mutation.retained_node = Some(
                Box::try_new(RetainedPublication::Reclaim {
                    inode,
                    version: reclaim.version,
                })
                .map_err(|_| Error::OutOfMemory)?,
            );
            let mut payload = owner.load(&mut pass.mutation.volume)?;
            let superblock = pass.mutation.volume.superblock;
            // A single block cannot span groups or require pruning a separate extent node.
            // Larger trees use the same group, depth and secure-erasure credits as replay.
            if payload.parse()?.allocation_size().bytes()
                > u64::from(superblock.block_size().bytes())
            {
                let mut orphan = payload.into_unlinked()?;
                let initial;
                let allocation = if let Some(existing) = &reclaim.allocation {
                    existing.as_ref()
                } else {
                    initial = InodeAllocation::load(&mut pass.mutation.volume, &orphan)?;
                    &initial
                };
                let released = super::orphan::release_orphan_tail(&mut pass.mutation, &mut orphan)?;
                if !released.is_empty() {
                    let remaining = allocation.releasing(superblock, &released)?;
                    let encoded = superblock
                        .inode_data_encoding()
                        .encode_allocation_size(remaining.size(superblock)?)?;
                    orphan.raw_mut().set_encoded_allocation_size(encoded)?;
                    pass.mutation
                        .inode_updates
                        .insert(StagedInodeRecord::Recovering(orphan))?;
                    return Ok(Some(RetainedNodeReclaim {
                        owner: RetainedNode {
                            mount: owner.mount,
                            node: owner.node,
                            generation: owner.generation,
                            tracking: owner.tracking,
                            attribute: None,
                        },
                        version: reclaim.version.next()?,
                        allocation: Some(Box::try_new(remaining).map_err(|_| Error::OutOfMemory)?),
                    }));
                }
                // Inline payloads and external attributes have no extent tail.
                let RecoverableOrphanInode::Unlinked(raw) = orphan else {
                    return Err(Error::InvalidOrphanTracking);
                };
                payload = LiveInodeRecord::retained(raw)?;
            }
            match &owner.tracking {
                RetainedTracking::File(slot) => {
                    let mut bytes = slot.read_image(&mut pass.mutation.volume)?;
                    slot.context
                        .remove(&mut bytes, slot.block, slot.index, inode)?;
                    pass.mutation.stage_retained_tracker_write(slot, bytes)?;
                }
                RetainedTracking::Chain => pass.mutation.splice_chain(payload.raw())?,
            }
            pass.mutation.release_inode_data(&payload.parse()?)?;
            pass.mutation.reclaim_inode(payload.raw())?;
            let deleted = payload.delete(pass.now, pass.mutation.volume.superblock.block_size())?;
            pass.mutation.inode_updates.insert(deleted.into())?;
            Ok(None)
        })
    }
}

impl MetadataMutation<'_, '_> {
    /// Only the current epoch knows which retained inode precedes this one. A non-head
    /// splice journals that predecessor's checksum and pointer with the victim's retirement.
    /// # Errors
    /// Rejects a missing victim, invalid chain, or another edit of the predecessor.
    fn splice_chain(&mut self, victim: &RawInodeRecord<Vec<u8>>) -> Result<()> {
        let superblock = self.volume.superblock;
        let head = superblock.last_orphan();
        let next = victim.orphan_successor()?;
        let validate = |id| {
            crate::volume::orphan::validate_recovery_identity(
                superblock,
                id,
                superblock.orphan_file().map(|file| file.inode),
            )
        };
        if let Some(id) = next {
            validate(id)?;
            if id == victim.id() {
                return Err(Error::InvalidOrphanTracking);
            }
        }
        if head == Some(victim.id()) {
            self.primary.orphan_head = Some(OrphanHeadChange {
                expected: head,
                next,
            });
            return Ok(());
        }
        let mut cursor = head;
        let mut seen = Vec::new();
        while let Some(id) = cursor {
            validate(id)?;
            if Some(id) == next || seen.contains(&id) {
                return Err(Error::InvalidOrphanTracking);
            }
            seen.try_push(id)?;
            let raw = self
                .volume
                .read_allocated_inode_record(id)?
                .ok_or(Error::InvalidOrphanTracking)?;
            let RecoverableOrphanInode::Unlinked(mut raw) = RecoverableOrphanInode::parse(raw)?
            else {
                return Err(Error::InvalidOrphanTracking);
            };
            cursor = raw.orphan_successor()?;
            if cursor == Some(victim.id()) {
                raw.set_deletion_time(next.map_or(0, InodeId::as_u32))?;
                return self.inode_updates.insert(StagedInodeRecord::ChainLink(raw));
            }
        }
        Err(Error::InvalidOrphanTracking)
    }

    /// Sends a complete tracker image through the same journal resource and publication as the inode.
    /// No tracker slot is independently committed and the first lane stages at most one per block.
    /// # Errors
    /// Rejects a duplicate staged coordinate or an encoding or journal image staging failure.
    fn stage_retained_tracker_write(&mut self, slot: &RetainedSlot, bytes: Vec<u8>) -> Result<()> {
        if self
            .file_writes
            .iter()
            .any(|write| write.block == slot.block)
        {
            return Err(Error::InvalidOrphanTracking);
        }
        let offset = self.volume.superblock.block_size().offset_of(slot.block)?;
        self.stage_file_write(FileDataPersistence::Journaled, RangeWrite { offset, bytes })
    }
}
