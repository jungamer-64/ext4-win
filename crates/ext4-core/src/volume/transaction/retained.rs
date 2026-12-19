//! Capabilities for the first journaled, single-block retained-file lane.

use super::*;
use crate::disk_format::extent::{
    ExtentTreeContext, exact_empty_inode_root, exact_initialized_single_root_origin,
};
use crate::disk_format::inode::{
    Ext4LinkCount, FileDataPersistence, FileOffset, FileSize, InodeData, InodeGeneration,
    InodeStorage,
};
use crate::disk_format::orphan::OrphanBlockContext;
use crate::disk_format::superblock::{JournalMode, OrphanHeadChange};
use crate::disk_format::xattr::{
    InodeXattrSet, XattrName, XattrNamespace, XattrValue, parse_inline_xattrs,
    serialize_inline_xattrs,
};
use crate::volume::inode_record::{RawInodeRecord, RecoverableOrphanInode, StagedInodeRecord};
use crate::volume::orphan::{OrphanFileLayout, orphan_block_entries};
use crate::volume::session::MountIdentity;

/// The regular-file incarnation observed by a named lookup in this mount.
/// The receipt follows the allocation across rename, not a saved pathname. A later retain
/// must resolve the supplied current link to this exact number and persisted generation.
/// This receipt supplies no native open, DELETE access, or share authorization.
#[derive(Debug, Eq, PartialEq)]
pub struct RetainedLinkIdentity {
    /// The mount in which the original named lookup was committed.
    mount: MountIdentity,
    /// Regular-file identity observed through that name.
    file: FileNodeId,
    /// Persisted allocation generation captured before a later namespace change.
    generation: InodeGeneration,
}

impl RetainedLinkIdentity {
    /// Regular-file allocation identified by this authenticated mount-scoped receipt.
    #[must_use]
    pub const fn file(&self) -> FileNodeId {
        self.file
    }

    /// Tests whether this receipt names the supplied regular allocation incarnation.
    ///
    /// This compares typed node and persisted generation only. The core still checks mount
    /// authority when staging a retain or binding the resulting owner to this receipt.
    #[must_use]
    pub fn matches_allocation(&self, file: FileNodeId, generation: InodeGeneration) -> bool {
        self.file == file && self.generation == generation
    }

    /// Captures the named lookup's authenticated regular inode in its current mount.
    pub(in crate::volume) const fn new(
        mount: MountIdentity,
        file: FileNodeId,
        generation: InodeGeneration,
    ) -> Self {
        Self {
            mount,
            file,
            generation,
        }
    }
}

/// A mount host may admit exactly one named, local user attribute on this retained allocation.
/// The value is fixed before final unlink; a nonempty overwrite installs it in the same journal
/// transaction as data and inode times. This does not grant general xattr editing.
#[derive(Debug)]
pub struct RetainedInlineAttribute {
    name: XattrName,
    value: XattrValue,
}

impl RetainedInlineAttribute {
    /// Declares the sole value allowed on this file and installed by a nonempty retained write.
    /// # Errors
    /// Rejects non-user namespaces. Local body capacity is checked before the final unlink.
    pub fn new(name: XattrName, value: XattrValue) -> Result<Self> {
        if name.namespace() != XattrNamespace::User {
            return Err(Error::UnsupportedInodeMutation);
        }
        Ok(Self { name, value })
    }

    /// Preserves an independently decoded existing local value, but rejects different entries.
    /// # Errors
    /// Propagates invalid inline framing rather than rewriting unsupported attributes.
    fn matches_region(&self, region: &[u8]) -> Result<bool> {
        Ok(parse_inline_xattrs(region)?.is_only_local_attribute(&self.name, &self.value))
    }

    /// Prepares the one bounded body image before namespace changes or a retained owner exists.
    /// # Errors
    /// Rejects bodies too small for the new attribute or failure to allocate the image.
    fn prepare(self, region: &[u8]) -> Result<Box<RetainedAttributeProfile>> {
        if region.iter().any(|byte| *byte != 0) && !self.matches_region(region)? {
            return Err(Error::UnsupportedInodeMutation);
        }
        let mut attributes = InodeXattrSet::empty();
        attributes
            .public_mut()
            .insert(self.name.try_clone()?, XattrValue::new(self.value.bytes())?)?;
        let image = serialize_inline_xattrs(&attributes, region.len())?;
        Box::try_new(RetainedAttributeProfile {
            attribute: self,
            image,
        })
        .map_err(|_| Error::OutOfMemory)
    }
}

#[derive(Debug)]
struct RetainedAttributeProfile {
    attribute: RetainedInlineAttribute,
    image: Vec<u8>,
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

/// Exclusive host ownership of an allocated regular file whose final name was removed.
/// The journal has already made the unlinked inode and its tracker visible together.
/// The host may lend the owner for data I/O, then give it up for reclaim after rundown.
/// Dropping this value does not reclaim storage; mount recovery can finish a durable orphan.
#[derive(Debug)]
pub struct RetainedFile {
    /// Exact mount; a restart retires the host's old I/O authority.
    mount: MountIdentity,
    /// Allocated inode and persisted allocation generation.
    inode: InodeId,
    /// The exact incarnation originally admitted with the last link.
    generation: InodeGeneration,
    /// Authenticated tracker location made durable as part of final unlink.
    tracking: RetainedTracking,
    /// Immutable, optional local attribute profile selected before final unlink.
    attribute: Option<Box<RetainedAttributeProfile>>,
}

/// Reclaim-only ownership after the host has removed access from every stream user.
/// Bound to the surrendered inode's mount-local version; it cannot resume reads or writes.
#[derive(Debug)]
pub struct RetainedFileReclaim {
    /// Retains inode and slot identity, not a callable I/O surface.
    file: RetainedFile,
    /// Legitimate changes to this inode, including reclaim, advance this checked version.
    version: ResourceVersion,
}

/// The chain has no stable predecessor. Reclaim finds it in the committing epoch.
#[derive(Debug)]
enum RetainedTracking {
    File(RetainedSlot),
    Chain,
}

#[derive(Debug)]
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
        file: RetainedFile,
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
    pub(super) fn into_owner(self) -> Option<RetainedFile> {
        match self {
            Self::Owner { file, .. } => Some(file),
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

struct RetainedPayload {
    /// No live namespace link is constructed for this record.
    record: RecoverableOrphanInode,
    /// All admitted data and mapping allocation of this file.
    data: RetainedData,
    /// Existing inline metadata already matches the only admitted value.
    attribute_present: bool,
}

/// Only a verified empty leaf or exactly one initialized block can be retained here.
enum RetainedData {
    /// Zero EOF and no data or mapping allocation.
    Empty,
    /// The only initialized data block, with no external mapping metadata.
    Initialized {
        /// Physical block from the authenticated inode root.
        block: BlockAddress,
        /// Stable EOF; the retained overwrite lane never extends it.
        size: FileSize,
    },
}

impl RetainedFile {
    /// Identity of the held allocation, not an authorization to reopen its retired name.
    #[must_use]
    pub const fn file(&self) -> FileNodeId {
        FileNodeId::new(self.inode)
    }

    /// Tests the locked write-side attribute without selecting a new attribute on an open owner.
    /// The comparison covers exact user local name and value; no disk access or allocation.
    #[must_use]
    pub fn matches_write_attribute(&self, local_name: &[u8], value: &[u8]) -> bool {
        self.attribute.as_ref().is_some_and(|profile| {
            profile.attribute.name.local() == local_name && profile.attribute.value.bytes() == value
        })
    }

    /// Copies only the allocation identity, never the unique tracker owner.
    pub(super) const fn origin(&self) -> RetainedLinkIdentity {
        RetainedLinkIdentity::new(self.mount, self.file(), self.generation)
    }

    /// Tests all persisted allocation and mount identities before moving the unique owner.
    pub(super) fn matches_origin(&self, origin: &RetainedLinkIdentity) -> bool {
        self.mount == origin.mount
            && self.inode == origin.file.inode()
            && self.generation == origin.generation
    }

    /// Surrenders stream I/O once the host has drained borrowers and their outstanding work.
    /// Later unrelated publications need not invalidate this exact inode authority.
    /// # Errors
    /// Returns the original owner and the error for a foreign or fenced mount coordinator.
    pub fn into_reclaim(
        self,
        coordinator: &MutationCoordinatorState,
    ) -> core::result::Result<RetainedFileReclaim, (Error, Self)> {
        if self.mount != coordinator.mount() {
            return Err((Error::StaleReadContext, self));
        }
        if let Err(error) = coordinator.require_session_authority() {
            return Err((error, self));
        }
        let version = coordinator.resource_version(MutationResource::inode(self.inode));
        Ok(RetainedFileReclaim {
            file: self,
            version,
        })
    }

    /// Reads the retained payload up to EOF without resolving a namespace name or file ID.
    /// # Errors
    /// Rejects obsolete mount or allocation authority, an invalid mapped range, or storage failure.
    pub(in crate::volume) fn read(
        &self,
        volume: &mut EpochReadView<'_, '_>,
        offset: FileOffset,
        out: &mut [u8],
    ) -> Result<crate::ReadBytes> {
        let payload = self.load(volume)?;
        let RetainedData::Initialized { block, size } = payload.data else {
            return Ok(crate::ReadBytes::from_usize(0));
        };
        let count = size
            .bytes()
            .saturating_sub(offset.bytes())
            .min(u64::try_from(out.len()).map_err(|_| Error::DeviceRange)?);
        let count = usize::try_from(count).map_err(|_| Error::DeviceRange)?;
        if count != 0 {
            let base = volume.superblock.block_size().offset_of(block)?;
            volume.device.read_exact_at(
                ByteOffset::new(
                    base.get()
                        .checked_add(offset.bytes())
                        .ok_or(Error::DeviceRange)?,
                ),
                out.get_mut(..count).ok_or(Error::DeviceRange)?,
            )?;
        }
        Ok(crate::ReadBytes::from_usize(count))
    }

    /// Revalidates mount, allocated incarnation, zero-link role and the actual persisted slot.
    /// # Errors
    /// Rejects a changed authority, missing slot or inode, or storage outside the admitted profile.
    fn load(&self, volume: &mut EpochReadView<'_, '_>) -> Result<RetainedPayload> {
        let epoch = volume.published_epoch().ok_or(Error::StaleReadContext)?;
        if epoch.mount != self.mount {
            return Err(Error::StaleReadContext);
        }
        let raw = volume
            .read_allocated_inode_record(self.inode)?
            .ok_or(Error::InvalidInode)?;
        if raw.generation()? != self.generation {
            return Err(Error::InvalidInode);
        }
        if let RetainedTracking::File(slot) = &self.tracking {
            let bytes = slot.read_image(volume)?;
            slot.context
                .require_inode(&bytes, slot.block, slot.index, self.inode)?;
        }
        let data = plain_payload(&raw, volume.superblock)?;
        let inline = raw.inline_xattr_region()?;
        let attribute_present = inline.iter().any(|byte| *byte != 0);
        if let Some(profile) = &self.attribute {
            if inline.len() != profile.image.len()
                || (attribute_present
                    && inline != profile.image
                    && !profile.attribute.matches_region(inline)?)
            {
                return Err(Error::UnsupportedInodeMutation);
            }
        } else if attribute_present {
            return Err(Error::UnsupportedInodeMutation);
        }
        let record = RecoverableOrphanInode::parse(raw)?;
        if !matches!(record, RecoverableOrphanInode::Unlinked(_)) {
            return Err(Error::InvalidInode);
        }
        Ok(RetainedPayload {
            record,
            data,
            attribute_present,
        })
    }
}

impl RetainedSlot {
    /// Loads the exact effective tracker block, including a durable journal overlay.
    /// # Errors
    /// Propagates a coordinate, allocation or lower read failure.
    fn read_image(&self, volume: &mut EpochReadView<'_, '_>) -> Result<Vec<u8>> {
        let width = volume.superblock.block_size();
        volume.device.read_copied_mount_window(
            width.offset_of(self.block)?,
            usize::try_from(width.bytes()).map_err(|_| Error::DeviceRange)?,
        )
    }
}

/// Proves an empty leaf or one initialized block accounts for the entire file and its allocation.
/// # Errors
/// Rejects unsupported mode, flags, attributes, allocation charge, extent mapping or EOF.
fn plain_payload(raw: &RawInodeRecord<Vec<u8>>, superblock: Superblock) -> Result<RetainedData> {
    let data = InodeData::parse(raw.id(), raw.bytes(), raw.encoding)?;
    let width = u64::from(superblock.block_size().bytes());
    if data.kind() != InodeKind::File
        || !raw.flags()?.is_plain_extent_record()
        || raw.mode()? & 0o7000 != 0
        || raw.xattr_block()?.is_some()
        || data.size().bytes() > width
    {
        return Err(Error::UnsupportedInodeMutation);
    }
    let InodeStorage::Extents(root) = data.storage() else {
        return Err(Error::UnsupportedInodeMutation);
    };
    if data.size().bytes() == 0 {
        if data.allocation_size().bytes() == 0 && exact_empty_inode_root(root) {
            return Ok(RetainedData::Empty);
        }
        return Err(Error::UnsupportedInodeMutation);
    }
    if data.allocation_size().bytes() != width {
        return Err(Error::UnsupportedInodeMutation);
    }
    let block =
        exact_initialized_single_root_origin(root, 1).ok_or(Error::UnsupportedInodeMutation)?;
    Ok(RetainedData::Initialized {
        block,
        size: data.size(),
    })
}

/// A full or absent orphan file selects the fallback chain. A corrupt file never does.
/// # Errors
/// Rejects an inactive session, duplicate orphan, malformed tracker or failed image read.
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
    let mut result = None;
    layout.visit_blocks(volume, |volume, block| {
        let bytes = volume.device.read_copied_mount_window(
            width.offset_of(block)?,
            usize::try_from(width.bytes()).map_err(|_| Error::DeviceRange)?,
        )?;
        let entries = orphan_block_entries(context, &bytes, block)?;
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
        if let Some(index) = empty
            && result.is_none()
        {
            result = Some(RetainedSlotImage {
                slot: RetainedSlot {
                    block,
                    index,
                    context,
                },
                bytes,
            });
        }
        Ok(())
    })?;
    Ok(result)
}

impl MutationResolvePass<'_, '_, '_> {
    /// Removes the sole name of a plain empty or initialized one-block regular file while retaining it.
    /// The supplied current name must still denote the previously opened allocation.
    /// Only publishing the resulting durable mutation yields a RetainedFile.
    /// An active orphan file takes priority over the fallback chain. A single journal
    /// commit publishes the directory edit, zero link count and recovery pointer.
    /// # Errors
    /// Rejects an unsupported file, foreign mount, changed incarnation or name, non-final link,
    /// invalid tracker or failure staging the inode, directory or recovery metadata.
    pub fn retain_final_file_link(
        &mut self,
        parent: TransactionDirectory,
        name: &Ext4Name,
        expected: &RetainedLinkIdentity,
        write_attribute: Option<RetainedInlineAttribute>,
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
            let inode = expected.file.inode();
            if pass.mutation.retained_file.is_some()
                || pass.mutation.inode_updates.find(inode).is_some()
            {
                return Err(Error::InvalidInode);
            }
            let (edit, record) = pass.mutation.edit_live_inode(inode)?;
            let linked = record.parse()?;
            let generation = linked.generation();
            if generation != expected.generation {
                return Err(Error::StaleReadContext);
            }
            let _namespace = linked.namespace_mutation()?;
            if linked.links_count() != Ext4LinkCount::ONE {
                return Err(Error::UnsupportedInodeMutation);
            }
            let _payload = plain_payload(record.raw(), pass.mutation.volume.superblock)?;
            let inline = record.raw().inline_xattr_region()?;
            let attribute = if let Some(attribute) = write_attribute {
                pass.mutation.require_xattr_mutation()?;
                Some(attribute.prepare(inline)?)
            } else {
                if inline.iter().any(|byte| *byte != 0) {
                    return Err(Error::UnsupportedInodeMutation);
                }
                None
            };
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
            pass.mutation.retained_file = Some(
                Box::try_new(RetainedPublication::Owner {
                    file: RetainedFile {
                        mount,
                        inode,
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

    /// Overwrites a retained file range without extending EOF or allocating disk space.
    /// A nonempty write installs the declared local attribute and selected timestamp updates
    /// in the same journaled transaction. An empty write changes neither data nor inode.
    /// # Errors
    /// Rejects a foreign or returned authority, a range outside EOF, or inode, tracker,
    /// storage, allocation or staging failure.
    pub fn overwrite_retained_file(
        &mut self,
        file: &RetainedFile,
        offset: FileOffset,
        bytes: &[u8],
        times: RetainedWriteTimes,
    ) -> Result<()> {
        self.edit(|pass| {
            let mut payload = file.load(&mut pass.mutation.volume)?;
            if pass.mutation.inode_updates.find(file.inode).is_some() {
                return Err(Error::InvalidInode);
            }
            if bytes.is_empty() {
                return Ok(());
            }
            let RetainedData::Initialized { block, size } = payload.data else {
                return Err(Error::InvalidWriteRange);
            };
            if offset.checked_add_len(bytes.len())?.bytes() > size.bytes() {
                return Err(Error::InvalidWriteRange);
            }
            let base = pass
                .mutation
                .volume
                .superblock
                .block_size()
                .offset_of(block)?;
            let at = ByteOffset::new(
                base.get()
                    .checked_add(offset.bytes())
                    .ok_or(Error::DeviceRange)?,
            );
            pass.mutation
                .stage_borrowed_file_write(FileDataPersistence::Journaled, at, bytes)?;
            if !payload.attribute_present
                && let Some(profile) = &file.attribute
            {
                crate::memory::copy_exact(
                    payload.record.raw_mut().writable_inline_xattr_region()?,
                    &profile.image,
                )?;
            }
            payload.record.touch_retained_contents(pass.now, times)?;
            pass.mutation
                .inode_updates
                .insert(StagedInodeRecord::Recovering(payload.record))
        })
    }

    /// Releases a retained file after its owner surrendered all stream I/O.
    /// The exact slot removal, allocation release and terminal inode are one journal transaction.
    /// After an uncertain commit, do not retry by name; restart and recover the persistent tracker.
    /// # Errors
    /// Rejects a stale or wrong-mount release, unexpected slot or inode, or inability to stage
    /// all three terminal postimages together.
    pub fn reclaim_retained_file(&mut self, reclaim: &RetainedFileReclaim) -> Result<()> {
        self.edit(|pass| {
            let file = &reclaim.file;
            if pass.mutation.retained_file.is_some()
                || pass.mutation.inode_updates.find(file.inode).is_some()
            {
                return Err(Error::StaleReadContext);
            }
            let mut payload = file.load(&mut pass.mutation.volume)?;
            match &file.tracking {
                RetainedTracking::File(slot) => {
                    let mut bytes = slot.read_image(&mut pass.mutation.volume)?;
                    slot.context
                        .remove(&mut bytes, slot.block, slot.index, file.inode)?;
                    pass.mutation.stage_retained_tracker_write(slot, bytes)?;
                }
                RetainedTracking::Chain => pass.mutation.splice_chain(payload.record.raw())?,
            }
            if let RetainedData::Initialized { block, .. } = payload.data {
                pass.mutation.release_cluster_reference(block)?;
            }
            pass.mutation.reclaim_inode(payload.record.raw())?;
            if payload.attribute_present {
                payload.record.raw_mut().clear_inline_xattr_region()?;
            }
            let empty = MutableExtentTree::from_extents(Vec::new())?.serialize(
                pass.mutation.volume.superblock.block_size(),
                ExtentTreeContext::none(),
            )?;
            payload
                .record
                .raw_mut()
                .set_extent_root_bytes(empty.inode_root())?;
            pass.mutation
                .inode_updates
                .insert(payload.record.finish_retained_reclaim(pass.now)?)?;
            pass.mutation.retained_file = Some(
                Box::try_new(RetainedPublication::Reclaim {
                    inode: file.inode,
                    version: reclaim.version,
                })
                .map_err(|_| Error::OutOfMemory)?,
            );
            Ok(())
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
