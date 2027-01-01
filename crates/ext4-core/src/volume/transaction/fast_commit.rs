//! Reconstructs logical mapping postconditions before publishing any allocation or inode state.
use super::*;
use crate::disk_format::journal::fast_commit::{
    DeltaProgram, LogicalRange, NamespaceChange, ParsedDelta,
};
use crate::volume::fast_commit::ResolvedDeltaImages;
use crate::volume::inode_record::{DeltaInodeImage, NamedInodeRecord, SpecialInodeRecord};
use crate::volume::orphan::{OrphanSource, ValidatedOrphanInventory};

#[cfg(test)]
use crate::disk::block::DeviceLength;
use crate::disk::block::{BlockAddress, BlockSize, ByteOffset};
#[cfg(test)]
use crate::disk::endian::le_u16;
#[cfg(test)]
use crate::disk::endian::put_le_u16;
#[cfg(test)]
use crate::disk::endian::put_le_u32;
#[cfg(test)]
use crate::disk::endian::{DiskOffset, le_u32};
use crate::disk_format::extent::{
    Extent, ExtentInitialization, ExtentLength, LogicalBlock, MutableExtentTree,
};
use crate::disk_format::group::{
    AllocationBitmapInitialization, AllocationBitmapKind, BlockGroupDescriptor,
};
use crate::disk_format::inode::{
    DirectorySize, Ext4LinkCount, FileDataPersistence, InodeId, InodeKind, InodeMode, InodeStorage,
};
#[cfg(test)]
use crate::disk_format::superblock::Superblock;
use crate::disk_format::superblock::{
    BlockGroupId, ClusterAddress, FreeClusterDelta, OrphanHeadChange,
};
use crate::disk_format::xattr as xattr_storage;
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
#[cfg(test)]
use crate::protection::fscrypt::FscryptKeySet;
#[cfg(test)]
use crate::volume::block_group::ClusterReferenceIndex;
use crate::volume::block_group::{
    BitmapBitState, ClusterBitmapPosition, InodeBitmapPosition, cluster_bitmap_bit_state,
    cluster_coverage, inode_bitmap_bit_state, set_cluster_bitmap_bit, set_inode_bitmap_bit,
};
use crate::volume::inode_record::{
    LiveInodeRecord, RawInodeRecord, RecoverableOrphanInode, StagedInodeRecord,
};
use crate::volume::view::EpochReadView;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;

/// The directory visitor borrows the whole mutation, so staged bytes are addressed by index.
#[derive(Debug)]
enum CensusBitmap {
    /// A preexisting edit or a bitmap still needed for final metadata refresh.
    Staged(usize),
    /// An authenticated observation owned only until this group's census completes.
    Observed(Vec<u8>),
}

/// A changed inode owns its original tree until final data accounting is known for the whole log.
#[derive(Debug)]
enum ReplayInode {
    /// Existing storage or a file allocation already has a complete mapping interpretation.
    Live {
        /// Metadata and mapping identity remain private until final graph validation.
        raw: LiveInodeRecord,
        /// Resident symlinks/inline files own no extent-tree allocation.
        tree: Option<MutableExtentTree>,
    },
    /// Directory body initialization is mandatory before this inode can enter the staged live set.
    NewDirectory {
        /// Fresh metadata has no directory blocks or externally visible namespace authority.
        raw: LiveInodeRecord,
        /// The logged birth parent supplies the mandatory dot-dot postcondition.
        parent: InodeId,
    },
    /// A pipe, socket or device node has no mapping that a range record could change.
    Special(SpecialInodeRecord),
    /// An object that ends with the log. Its base record names all the storage to release: blocks
    /// that the log assigned to it afterwards, or to an unnamed successor of its number, were never
    /// marked in use.
    Ending(NamedInodeRecord),
    /// A free bitmap slot grants no access to a stale inode-table body.
    Absent(InodeId),
}
impl ReplayInode {
    /// Identity is independent of whether the storage initialization obligation has completed.
    fn id(&self) -> InodeId {
        match self {
            Self::Live { raw, .. } | Self::NewDirectory { raw, .. } => raw.id(),
            Self::Special(record) => record.raw().id(),
            Self::Ending(record) => record.id(),
            Self::Absent(id) => *id,
        }
    }
}

/// An object that gave up its inode number during the log but still owns storage.
#[derive(Debug)]
pub(super) enum SupersededInode {
    /// Files, directories and symbolic links may map blocks besides their attributes.
    Stream(LiveInodeRecord),
    /// Pipes, sockets and device nodes own attributes only.
    Special(RawInodeRecord<Vec<u8>>),
}

/// Objects that end during replay, and the tracker entries that end with the log.
///
/// The tracker describes the last full commit. Closing the last handle of an unlinked inode frees
/// its number without a log record, so a name for an object of another generation is the evidence
/// that the tracked object is gone. A name for its own generation makes it an ordinary object.
#[derive(Debug)]
pub(super) struct ReplayRetirement<'a> {
    /// Tracker state that the log starts from.
    orphans: &'a ValidatedOrphanInventory,
    /// Tracked inodes that were named, or whose numbers now belong to created objects.
    untracked: Vec<InodeId>,
    /// Storage to release once every successor mapping is counted.
    superseded: Vec<SupersededInode>,
    /// Objects whose last image has no name. The final directories must agree.
    unnamed: Vec<InodeId>,
}

impl<'a> ReplayRetirement<'a> {
    /// Starts from the tracker of the last full commit with nothing replaced.
    const fn new(orphans: &'a ValidatedOrphanInventory) -> Self {
        Self {
            orphans,
            untracked: Vec::new(),
            superseded: Vec::new(),
            unnamed: Vec::new(),
        }
    }

    /// Whether orphan recovery still has to finish this inode after replay.
    fn tracks(&self, inode: InodeId) -> bool {
        self.orphans.contains(inode) && !self.untracked.contains(&inode)
    }

    /// Whether the number still belongs to an object that had no name when the log began. Removals in
    /// the log then concern names that it, or an unlogged object with its number, had in between.
    pub(super) fn awaits_reclaim(&self, inode: InodeId) -> bool {
        self.orphans.is_unlinked(inode) && self.tracks(inode)
    }

    /// Accepts an image without names for an object that the last full commit does not track. A handle
    /// can keep an inode allocated and logged after its last name is gone, but only a logged removal
    /// explains how a named object got there.
    /// # Errors
    /// Rejects an object that lost no name in the log, and propagates allocation failure.
    fn expect_unnamed(&mut self, program: &DeltaProgram, inode: InodeId) -> Result<()> {
        if !program.removes(inode) {
            return Err(Error::UnsupportedJournal);
        }
        self.unnamed.try_push(inode)
    }

    /// Turns a tracked object that the log gave a name into an ordinary one.
    /// # Errors
    /// Rejects an image of another object, special inodes and malformed records, and propagates
    /// allocation failure.
    fn name_orphan(
        &mut self,
        raw: RawInodeRecord<Vec<u8>>,
        image: DeltaInodeImage<'_>,
        block_size: BlockSize,
    ) -> Result<LiveInodeRecord> {
        let id = raw.id();
        let RecoverableOrphanInode::Unlinked(raw) = RecoverableOrphanInode::parse(raw)? else {
            return Err(Error::UnsupportedJournal);
        };
        let named = image.restore(LiveInodeRecord::retained(raw)?, block_size)?;
        self.untracked.try_push(id)?;
        Ok(named)
    }

    /// Ends a tracked object in favor of the one that reused its number.
    /// # Errors
    /// Rejects a record that still has names or malformed storage, and propagates allocation failure.
    fn replace_orphan(&mut self, raw: RawInodeRecord<Vec<u8>>) -> Result<()> {
        self.untracked.try_push(raw.id())?;
        self.superseded
            .try_push(match RecoverableOrphanInode::parse(raw)? {
                RecoverableOrphanInode::Unlinked(raw) => {
                    SupersededInode::Stream(LiveInodeRecord::retained(raw)?)
                }
                RecoverableOrphanInode::UnlinkedSpecial(raw) => SupersededInode::Special(raw),
                RecoverableOrphanInode::Truncating(_) => return Err(Error::InvalidOrphanTracking),
            })
    }
}

/// Applies complete, ordered mapping assignments while deriving bitmap changes from final ownership.
/// # Errors
/// Rejects unsupported metadata/tracker combinations, invalid allocation, namespace, capacity or source I/O.
pub(in crate::volume) fn resolve_delta_postconditions(
    volume: EpochReadView<'_, '_>,
    program: &DeltaProgram,
    orphans: &ValidatedOrphanInventory,
) -> Result<ResolvedDeltaImages> {
    for record in program.records() {
        if let ParsedDelta::Namespace { change, inode, .. } = record
            && *change != NamespaceChange::Unlink
            && !program
                .records()
                .iter()
                .any(|record| matches!(record, ParsedDelta::Inode { inode: id, .. } if id == inode))
        {
            return Err(Error::UnsupportedJournal);
        }
    }
    validate_creation_ancestry(program)?;
    let allocation = AllocationExclusionSource::recovery(volume.superblock, program)?;
    let mut mutation = MetadataMutation::begin(volume, allocation);
    let mut inodes: Vec<ReplayInode> = Vec::new();
    let mut retirement = ReplayRetirement::new(orphans);
    for record in program.records() {
        match record {
            ParsedDelta::AddRange { inode, .. }
            | ParsedDelta::RemoveRange { inode, .. }
            | ParsedDelta::Inode { inode, .. }
            | ParsedDelta::Orphaned { inode } => {
                prepare_inode(&mut mutation, &mut inodes, &mut retirement, program, *inode)?
            }
            ParsedDelta::Namespace { parent, inode, .. } => {
                for id in [*parent, *inode] {
                    prepare_inode(&mut mutation, &mut inodes, &mut retirement, program, id)?;
                }
            }
        }
    }
    for inode in &mut inodes {
        let ReplayInode::Live {
            raw,
            tree: Some(tree),
        } = inode
        else {
            continue;
        };
        for record in program.records() {
            let (range, replacement) = match record {
                ParsedDelta::AddRange { inode: id, extent } if *id == raw.id() => {
                    (LogicalRange::from_extent(*extent)?, Some(*extent))
                }
                ParsedDelta::RemoveRange { inode: id, range } if *id == raw.id() => (*range, None),
                _ => continue,
            };
            let mut overlapped = false;
            for extent in tree.extents() {
                let first = extent.logical_start().as_u64().max(range.first().as_u64());
                let end = extent.end_logical().min(range.end());
                if first < end {
                    mutation.replay_reference_delta(slice_extent(*extent, first, end)?, -1)?;
                    overlapped = true;
                }
            }
            if let Some(extent) = replacement {
                mutation.replay_reference_delta(extent, 1)?;
            }
            if overlapped {
                replace_range(tree, range, replacement)?;
            } else if let Some(extent) = replacement {
                tree.insert_extent(extent)?;
            }
        }
    }
    // Reconciliation changes bitmaps and group counters only, so these intervals stay in place.
    for index in 0..mutation.cluster_deltas.runs().len() {
        let run = *mutation
            .cluster_deltas
            .runs()
            .get(index)
            .ok_or(Error::ClusterReferenceConflict)?;
        for cluster in run.start.get()..run.end.get() {
            mutation.reconcile_replay_cluster(ClusterAddress::new(cluster))?;
        }
    }
    let mut census = Vec::new();
    for record in program.records() {
        if let Some(inode) = record.removed()
            && !census.contains(&inode)
            && !retirement.awaits_reclaim(inode)
        {
            if retirement.tracks(inode) {
                return Err(Error::UnsupportedJournal);
            }
            census.try_push(inode)?;
        }
    }
    for inode in inodes {
        let (mut raw, tree) = match inode {
            ReplayInode::Live { raw, tree } => (raw, tree),
            ReplayInode::Absent(_) => continue,
            // Replay cannot change its attributes, so the base record's block charge still holds.
            ReplayInode::Special(record) => {
                mutation.inode_updates.insert(record.into())?;
                continue;
            }
            ReplayInode::Ending(record) => {
                mutation.inode_updates.insert(record.into())?;
                continue;
            }
            ReplayInode::NewDirectory { mut raw, parent } => {
                let mut tree = MutableExtentTree::from_extents(Vec::new())?;
                mutation.initialize_delta_directory(&mut raw, &mut tree, parent)?;
                let tree = if raw.parse()?.flags().has_inline_data() {
                    None
                } else {
                    Some(tree)
                };
                (raw, tree)
            }
        };
        if let Some(tree) = tree {
            if raw.parse()?.kind() == InodeKind::Directory {
                let blocks = tree
                    .extents()
                    .last()
                    .map_or(0, |extent| extent.end_logical());
                let size = blocks
                    .checked_mul(u64::from(mutation.volume.superblock.block_size().bytes()))
                    .ok_or(Error::ArithmeticOverflow)?;
                raw.set_encoded_size(
                    mutation
                        .volume
                        .superblock
                        .inode_data_encoding()
                        .encode_directory_size(DirectorySize::from_bytes(size))?,
                )?;
            }
            mutation.stage_extent_tree(&mut raw, tree)?;
        } else {
            mutation.set_inode_allocation_size(&mut raw, None)?;
        }
        mutation
            .inode_updates
            .insert(StagedInodeRecord::Live(raw))?;
    }
    for record in program.records() {
        if let ParsedDelta::Namespace {
            change,
            parent,
            inode,
            name,
        } = record
        {
            // The directory that held this name is gone; its number still names an older orphan.
            if *change == NamespaceChange::Unlink && retirement.awaits_reclaim(*parent) {
                continue;
            }
            mutation.replay_directory_binding(*parent, *inode, name, *change)?;
        }
    }
    mutation.recount_replayed_directory_links(program, &retirement)?;
    mutation.reconcile_unlinked_inodes(&census, &retirement)?;
    // Range replay already counted the successors, so blocks they took over stay allocated.
    for object in &retirement.superseded {
        mutation.release_superseded_inode(object)?;
    }
    mutation.stage_replayed_tracker(&retirement)?;
    mutation
        .volume
        .committed_clusters()?
        .validate_deltas(&mutation.cluster_deltas)?;
    let superblock = mutation.committed_superblock()?;
    let mut images =
        mutation.metadata_images(crate::volume::transaction::images::ImagePurpose::Recovery)?;
    if images.is_empty() {
        // Only a commit with content can retire a log that left nothing to change.
        let offset = ByteOffset::new(crate::ExtVolumeSignature::BYTE_OFFSET);
        let mut primary = memory::repeated_vec(0_u8, crate::ExtVolumeSignature::BYTE_LEN)?;
        mutation.volume.device.read_exact_at(offset, &mut primary)?;
        images.patch(&mut mutation.volume, offset, &primary)?;
    }
    Ok(ResolvedDeltaImages { superblock, images })
}

/// Shares final metadata admission across both operands of a namespace edit and range targets.
/// # Errors
/// Returns source reads, unsupported storage, invalid final metadata or allocation failure.
fn prepare_inode(
    mutation: &mut MetadataMutation<'_, '_>,
    inodes: &mut Vec<ReplayInode>,
    retirement: &mut ReplayRetirement<'_>,
    program: &DeltaProgram,
    id: InodeId,
) -> Result<()> {
    if inodes.iter().any(|inode| inode.id() == id) {
        return Ok(());
    }
    if program.removes(id) {
        mutation.volume.superblock.require_namespace_inode(id)?;
        if id == InodeId::ROOT {
            return Err(Error::CannotRemoveRoot);
        }
    }
    let image = program
        .final_image(id)?
        .map(|encoded| {
            DeltaInodeImage::parse(
                encoded,
                usize::from(mutation.volume.superblock.inode_size().as_u16()),
            )
        })
        .transpose()?;
    let unlinked = image
        .as_ref()
        .map(DeltaInodeImage::is_unlinked)
        .transpose()?
        .unwrap_or(false);
    let removed = program.removes(id);
    let named = program.names(id);
    // Creating an inode without a name is not logged. Its image, and the link that names it later,
    // then describe a number that is still free on disk.
    let free =
        (removed || unlinked || named) && mutation.replay_inode_bit(id)? == BitmapBitState::Free;
    let planned = if let Some(parent) = program.first_parent(id, free) {
        let image = image.ok_or(Error::UnsupportedJournal)?;
        mutation.recover_created_inode(id, parent, image, program, retirement)?
    } else if free || (removed || unlinked) && retirement.awaits_reclaim(id) && !named {
        // Orphan recovery reclaims a tracked object from its last full commit. Blocks that the log
        // assigned to it afterwards, or to an object that never had a number on disk, were never
        // marked in use.
        mutation.volume.superblock.require_namespace_inode(id)?;
        ReplayInode::Absent(id)
    } else {
        let raw = mutation.volume.read_raw_inode_record(id)?;
        match image {
            // The same goes for a name on a number that an earlier object still holds on disk.
            Some(image) if named && image.generation()? != raw.generation()? => {
                let parent = program
                    .first_parent(id, true)
                    .ok_or(Error::UnsupportedJournal)?;
                mutation.recover_created_inode(id, parent, image, program, retirement)?
            }
            Some(image) if named && retirement.awaits_reclaim(id) => {
                let block_size = mutation.volume.superblock.block_size();
                mutation.replay_named_inode(NamedInodeRecord::Stream(
                    retirement.name_orphan(raw, image, block_size)?,
                ))?
            }
            Some(image) => mutation.replay_existing_inode(
                NamedInodeRecord::parse(raw)?,
                image,
                program,
                retirement,
            )?,
            None => mutation.replay_named_inode(NamedInodeRecord::parse(raw)?)?,
        }
    };
    let mapped = program
        .records()
        .iter()
        .any(|record| matches!(record, ParsedDelta::AddRange { inode, .. } if *inode == id));
    let holes = program
        .records()
        .iter()
        .any(|record| matches!(record, ParsedDelta::RemoveRange { inode, .. } if *inode == id));
    let accepted = match &planned {
        ReplayInode::Absent(_) | ReplayInode::Ending(_) => true,
        ReplayInode::Live { raw, tree } if mapped || holes => {
            let inode = raw.parse()?;
            // A file can be resized while it has no blocks and store inline data afterwards. The hole
            // from the resize is then all that the log says about its mapping.
            inode.kind() != InodeKind::Directory
                && (tree.is_some() || !mapped && inode.flags().has_inline_data())
        }
        _ => !mapped && !holes,
    };
    if !accepted {
        return Err(Error::UnsupportedJournal);
    }
    inodes.try_push(planned)
}

/// Birth edges cannot introduce a cycle even before newly allocated directory bodies exist.
/// # Errors
/// Rejects cyclic creation parentage or pre-effect allocation failure.
fn validate_creation_ancestry(program: &DeltaProgram) -> Result<()> {
    let mut seen = Vec::new();
    for record in program.records() {
        let ParsedDelta::Namespace {
            change: NamespaceChange::Create,
            parent,
            inode,
            ..
        } = record
        else {
            continue;
        };
        if *inode == InodeId::ROOT {
            return Err(Error::CannotRemoveRoot);
        }
        // Reuse the allocation without carrying ancestry observations to another CREATE.
        seen.clear();
        seen.try_push(*inode)?;
        let mut cursor = *parent;
        loop {
            if seen.contains(&cursor) {
                return Err(Error::InvalidDirectoryEntry);
            }
            seen.try_push(cursor)?;
            let next = program.records().iter().find_map(|record| match record {
                ParsedDelta::Namespace {
                    change: NamespaceChange::Create,
                    parent,
                    inode,
                    ..
                } if *inode == cursor => Some(*parent),
                _ => None,
            });
            let Some(parent) = next else {
                break;
            };
            cursor = parent;
        }
    }
    Ok(())
}

/// Preserves extent initialization and checked coordinate origins while retaining one subinterval.
/// # Errors
/// Rejects empty, out-of-extent or unrepresentable logical/physical coordinates.
fn slice_extent(extent: Extent, first: u64, end: u64) -> Result<Extent> {
    if first < extent.logical_start().as_u64() || end > extent.end_logical() || first >= end {
        return Err(Error::InvalidExtentTree);
    }
    let offset = first
        .checked_sub(extent.logical_start().as_u64())
        .ok_or(Error::InvalidExtentTree)?;
    let physical = BlockAddress::new(
        extent
            .physical_start()
            .get()
            .checked_add(offset)
            .ok_or(Error::InvalidExtentTree)?,
    );
    let length = ExtentLength::new(
        u16::try_from(end.checked_sub(first).ok_or(Error::InvalidExtentTree)?)
            .map_err(|_| Error::InvalidExtentTree)?,
    )?;
    match extent.initialization() {
        ExtentInitialization::Initialized => Ok(Extent::initialized(
            LogicalBlock::try_from(first)?,
            length,
            physical,
        )),
        ExtentInitialization::Uninitialized => Ok(Extent::uninitialized(
            LogicalBlock::try_from(first)?,
            length,
            physical,
        )),
    }
}

/// One logical assignment supersedes earlier mappings only within its nonempty interval.
/// # Errors
/// Returns allocation, overlap, coordinate or extent-normalization failure without partial replacement.
fn replace_range(
    tree: &mut MutableExtentTree,
    range: LogicalRange,
    replacement: Option<Extent>,
) -> Result<()> {
    let first = range.first().as_u64();
    let mut extents = Vec::new();
    for old in tree.extents() {
        let start = old.logical_start().as_u64();
        let end = old.end_logical();
        if end <= first || start >= range.end() {
            extents.try_push(*old)?;
            continue;
        }
        if start < first {
            extents.try_push(slice_extent(*old, start, first)?)?;
        }
        if range.end() < end {
            extents.try_push(slice_extent(*old, range.end(), end)?)?;
        }
    }
    if let Some(extent) = replacement {
        if extent.logical_start() != range.first() || extent.end_logical() != range.end() {
            return Err(Error::InvalidExtentTree);
        }
        extents.try_push(extent)?;
    }
    tree.replace_extents(extents)
}

impl MetadataMutation<'_, '_> {
    /// Loads the mapping that range records of a linked inode change.
    /// # Errors
    /// Returns malformed storage, tree reads or allocation failure.
    fn replay_named_inode(&mut self, record: NamedInodeRecord) -> Result<ReplayInode> {
        let raw = match record {
            NamedInodeRecord::Stream(raw) => raw,
            NamedInodeRecord::Special(record) => return Ok(ReplayInode::Special(record)),
        };
        let inode = raw.parse()?;
        let tree = if matches!(inode.storage(), InodeStorage::Extents(_)) {
            Some(self.mutable_extent_tree(&inode)?)
        } else {
            None
        };
        Ok(ReplayInode::Live { raw, tree })
    }

    /// Brings an object on disk to its last logged state. Once it lost its last name, the image can
    /// also describe a later object that used the number and has no name either.
    /// # Errors
    /// Rejects an unexplained loss of names or an image that does not fit the object, and propagates
    /// storage and allocation failures.
    fn replay_existing_inode(
        &mut self,
        base: NamedInodeRecord,
        image: DeltaInodeImage<'_>,
        program: &DeltaProgram,
        retirement: &mut ReplayRetirement<'_>,
    ) -> Result<ReplayInode> {
        if image.is_unlinked()? || image.generation()? != base.raw().generation()? {
            retirement.expect_unnamed(program, base.id())?;
            return Ok(ReplayInode::Ending(base));
        }
        let block_size = self.volume.superblock.block_size();
        self.replay_named_inode(image.restore_named(base, block_size)?)
    }

    /// A recorded object claims its exact ordinary inode slot. An earlier object gives up the slot
    /// only when it was already unlinked at the last full commit, or when the log removed its names
    /// first. It joins `retirement`, which releases its storage once every successor mapping is
    /// counted.
    /// # Errors
    /// Returns reserved identities, conflicting generations, children left in a replaced directory,
    /// unsupported metadata or bitmap/I/O failure.
    fn recover_created_inode(
        &mut self,
        id: InodeId,
        parent: InodeId,
        image: DeltaInodeImage<'_>,
        program: &DeltaProgram,
        retirement: &mut ReplayRetirement<'_>,
    ) -> Result<ReplayInode> {
        self.volume.superblock.require_namespace_inode(id)?;
        if id == InodeId::ROOT {
            return Err(Error::CannotRemoveRoot);
        }
        let position = InodeBitmapPosition::from_inode(&self.volume.superblock, id)?;
        let group = position.group();
        let descriptor = BlockGroupDescriptor::read_from(
            &mut self.volume.device,
            &self.volume.superblock,
            group,
        )?;
        let index = self.ensure_inode_bitmap_update(group, &descriptor)?;
        let bitmap = self
            .inode_bitmap_updates
            .get_mut(index)
            .ok_or(Error::InvalidInode)?;
        if inode_bitmap_bit_state(&bitmap.bytes, position)? == BitmapBitState::Free {
            set_inode_bitmap_bit(&mut bitmap.bytes, position, BitmapBitState::Used)?;
            self.record_group_free_inodes_delta(group, -1)?;
        } else if retirement.awaits_reclaim(id) {
            let raw = self
                .volume
                .read_raw_inode_record_with_table(id, Some(descriptor.inode_table()))?;
            if InodeMode::selects_directory(raw.mode()?) {
                self.record_group_used_dirs_delta(group, -1)?;
            }
            retirement.replace_orphan(raw)?;
        } else {
            let raw = NamedInodeRecord::parse(self.volume.read_raw_inode_record(id)?)?;
            if raw.raw().generation()? == image.generation()? {
                return Ok(
                    match self.replay_existing_inode(raw, image, program, retirement)? {
                        ReplayInode::Live {
                            raw,
                            tree: Some(tree),
                        } if tree.extents().is_empty()
                            && raw.parse()?.kind() == InodeKind::Directory =>
                        {
                            ReplayInode::NewDirectory { raw, parent }
                        }
                        complete => complete,
                    },
                );
            }
            if !program.replaces(id) {
                return Err(Error::UnsupportedJournal);
            }
            let earlier = match raw {
                NamedInodeRecord::Stream(raw) => {
                    let inode = raw.parse()?;
                    if inode.kind() == InodeKind::Directory {
                        if self
                            .visit_directory_children(&inode, |_, child| {
                                Ok(if program.removes(child) {
                                    core::ops::ControlFlow::Continue(())
                                } else {
                                    core::ops::ControlFlow::Break(())
                                })
                            })?
                            .is_break()
                        {
                            return Err(Error::DirectoryNotEmpty);
                        }
                        self.record_group_used_dirs_delta(group, -1)?;
                    }
                    SupersededInode::Stream(raw)
                }
                NamedInodeRecord::Special(record) => SupersededInode::Special(record.into_raw()),
            };
            retirement.superseded.try_push(earlier)?;
        }
        if image.is_unlinked()? {
            retirement.expect_unnamed(program, id)?;
        }
        let block_size = self.volume.superblock.block_size();
        let allocation = self.empty_allocated_inode_record(id, position, &descriptor)?;
        match image.initialize(allocation, block_size)? {
            NamedInodeRecord::Stream(raw) if raw.parse()?.kind() == InodeKind::Directory => {
                self.record_group_used_dirs_delta(group, 1)?;
                Ok(ReplayInode::NewDirectory { raw, parent })
            }
            record => self.replay_named_inode(record),
        }
    }

    /// Bitmap observation precedes any interpretation of a potentially retired table record.
    /// # Errors
    /// Returns malformed bitmap coordinates, metadata or source reads.
    pub(super) fn replay_inode_bit(&mut self, id: InodeId) -> Result<BitmapBitState> {
        let position = InodeBitmapPosition::from_inode(&self.volume.superblock, id)?;
        let descriptor = BlockGroupDescriptor::read_from(
            &mut self.volume.device,
            &self.volume.superblock,
            position.group(),
        )?;
        let index = self.ensure_inode_bitmap_update(position.group(), &descriptor)?;
        inode_bitmap_bit_state(
            &self
                .inode_bitmap_updates
                .get(index)
                .ok_or(Error::InvalidInode)?
                .bytes,
            position,
        )
    }

    /// Observes a group without adding an unchanged bitmap to the checkpoint.
    /// # Errors
    /// Returns descriptor-authorized bitmap reads, initialization or allocation failures.
    fn census_inode_bitmap(
        &mut self,
        group: BlockGroupId,
        descriptor: &BlockGroupDescriptor,
    ) -> Result<CensusBitmap> {
        let superblock = &self.volume.superblock;
        // Target groups are already staged. Value inodes can be retired in other groups later.
        if descriptor.inode_bitmap_initialization() == AllocationBitmapInitialization::Uninitialized
            || superblock.attribute_value_storage() == xattr_storage::AttributeValueStorage::Inodes
        {
            return self
                .ensure_inode_bitmap_update(group, descriptor)
                .map(CensusBitmap::Staged);
        }
        let block = descriptor.inode_bitmap();
        if let Some(index) = self
            .inode_bitmap_updates
            .iter()
            .position(|image| image.block == block)
        {
            return Ok(CensusBitmap::Staged(index));
        }
        let bytes = memory::owned_bytes(descriptor.read_bitmap(
            &mut self.volume.device,
            superblock,
            AllocationBitmapKind::Inode,
        )?)?;
        // Even a late block-only delta refreshes bg_itable_unused if a bitmap is staged.
        // Its checksum is already verified; omit the image only if the tail also matches.
        if descriptor.inode_bitmap_tail_matches(superblock, &bytes) {
            return Ok(CensusBitmap::Observed(bytes));
        }
        let index = self.inode_bitmap_updates.len();
        self.inode_bitmap_updates
            .try_push(BlockImage { block, bytes })?;
        Ok(CensusBitmap::Staged(index))
    }

    /// Unlink operands can follow an earlier batch's inode image. Count final bindings before retirement.
    /// The census is an observation of immutable staged namespace bytes; subsequent edits affect only
    /// inode counts and allocation. Dot entries do not confer external namespace ownership.
    /// # Errors
    /// Rejects references to free targets, nonempty terminal directories, tracked targets, names of
    /// an object whose last image has none, malformed namespace, reference overflow, source reads or
    /// allocation failure before any storage effect.
    fn reconcile_unlinked_inodes(
        &mut self,
        targets: &[InodeId],
        retirement: &ReplayRetirement<'_>,
    ) -> Result<()> {
        if targets.is_empty() {
            return Ok(());
        }
        let mut references = memory::repeated_vec(0_u32, targets.len())?;
        let superblock = self.volume.superblock;
        for group in 0..superblock.block_group_count().as_u32() {
            let group = BlockGroupId::from_u32(group);
            let descriptor =
                BlockGroupDescriptor::read_from(&mut self.volume.device, &superblock, group)?;
            let bitmap = self.census_inode_bitmap(group, &descriptor)?;
            for bit in 0..superblock.inodes_per_group().as_u32() {
                let position = InodeBitmapPosition::new(group, bit);
                let id = position.inode_id(&superblock)?;
                if superblock.require_namespace_inode(id).is_err() || retirement.tracks(id) {
                    continue;
                }
                let bytes = match &bitmap {
                    CensusBitmap::Observed(bytes) => bytes,
                    CensusBitmap::Staged(index) => {
                        &self
                            .inode_bitmap_updates
                            .get(*index)
                            .ok_or(Error::InvalidInode)?
                            .bytes
                    }
                };
                if inode_bitmap_bit_state(bytes, position)? == BitmapBitState::Free {
                    continue;
                }
                let inode = if let Some(record) = self.inode_updates.find(id) {
                    if matches!(record, StagedInodeRecord::Special(_)) {
                        continue;
                    }
                    record.live()?.parse()?
                } else {
                    // This position belongs to the same group as the authenticated descriptor.
                    let raw = self
                        .volume
                        .read_raw_inode_record_with_table(id, Some(descriptor.inode_table()))?;
                    if raw.mode()? & 0xf000 != 0x4000 {
                        continue;
                    }
                    raw.parse()?
                };
                if inode.kind() != InodeKind::Directory {
                    continue;
                }
                let _complete = self.visit_directory_children(&inode, |_, child| {
                    if let Some(index) = targets.iter().position(|target| *target == child) {
                        let count = references.get_mut(index).ok_or(Error::InvalidInode)?;
                        *count = count.checked_add(1).ok_or(Error::InvalidInode)?;
                    }
                    Ok(core::ops::ControlFlow::Continue(()))
                })?;
            }
        }
        for (id, references) in targets.iter().zip(references) {
            if self.replay_inode_bit(*id)? == BitmapBitState::Free {
                if references != 0 {
                    return Err(Error::InvalidDirectoryEntry);
                }
                continue;
            }
            if references != 0 && retirement.unnamed.contains(id) {
                return Err(Error::UnsupportedJournal);
            }
            if matches!(
                self.inode_updates.find(*id),
                Some(StagedInodeRecord::Special(_))
            ) {
                let (edit, mut record) = self.inode_updates.edit_special(*id)?;
                let settled = if references == 0 {
                    self.reclaim_inode(record.raw())?;
                    record.retire_replayed()?.into()
                } else {
                    record.replace_links(Ext4LinkCount::new(
                        u16::try_from(references).map_err(|_| Error::InvalidInode)?,
                    )?)?;
                    record.into()
                };
                self.inode_updates.finish_edit(edit, settled)?;
                continue;
            }
            let (edit, mut raw) = self.edit_live_inode(*id)?;
            let inode = raw.parse()?;
            if references != 0 {
                if inode.kind() == InodeKind::Directory {
                    if references != 1 {
                        return Err(Error::InvalidDirectoryEntry);
                    }
                } else {
                    raw.replace_file_links(Ext4LinkCount::new(
                        u16::try_from(references).map_err(|_| Error::InvalidInode)?,
                    )?)?;
                }
                self.inode_updates.finish_edit(edit, raw.into())?;
            } else {
                if inode.kind() == InodeKind::Directory && !self.directory_is_empty(&inode)? {
                    return Err(Error::DirectoryNotEmpty);
                }
                self.release_inode_data(&inode)?;
                self.reclaim_inode(raw.raw())?;
                let deleted = raw.retire_replayed(superblock.block_size())?;
                self.inode_updates.finish_edit(edit, deleted.into())?;
            }
        }
        Ok(())
    }

    /// Removes named and replaced objects from both tracker encodings. Every remaining chain member
    /// keeps its link to the next one, also where a logged image rewrote the inode that stores it.
    /// # Errors
    /// Rejects a tracker slot or chain member that no longer matches the inventory, and propagates
    /// reads, checksum updates and staging failures.
    fn stage_replayed_tracker(&mut self, retirement: &ReplayRetirement<'_>) -> Result<()> {
        let block_size = self.volume.superblock.block_size();
        let mut images: Vec<BlockImage> = Vec::new();
        for entry in retirement.orphans.tracked() {
            let OrphanSource::File {
                block,
                slot,
                context,
            } = entry.source
            else {
                continue;
            };
            if retirement.tracks(entry.inode) {
                continue;
            }
            let index = if let Some(index) = images.iter().position(|image| image.block == block) {
                index
            } else {
                let mut bytes = memory::repeated_vec(
                    0_u8,
                    usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?,
                )?;
                self.volume
                    .device
                    .read_metadata_exact_at(block_size.offset_of(block)?, &mut bytes)?;
                images.try_push(BlockImage { block, bytes })?;
                images.len().saturating_sub(1)
            };
            let image = images.get_mut(index).ok_or(Error::InvalidOrphanTracking)?;
            context.remove(&mut image.bytes, block, slot, entry.inode)?;
        }
        for BlockImage { block, bytes } in images {
            let offset = block_size.offset_of(block)?;
            self.stage_file_write(FileDataPersistence::Journaled, RangeWrite { offset, bytes })?;
        }

        let head = self.volume.superblock.last_orphan();
        let mut remaining = retirement
            .orphans
            .chain()
            .filter(|(inode, _)| retirement.tracks(*inode))
            .peekable();
        let first = remaining.peek().map(|(inode, _)| *inode);
        if first != head {
            self.primary.orphan_head = Some(OrphanHeadChange {
                expected: head,
                next: first,
            });
        }
        while let Some((inode, recorded)) = remaining.next() {
            let next = remaining.peek().map(|(inode, _)| *inode);
            if self.inode_updates.find(inode).is_some() {
                let (edit, mut raw) = self.edit_live_inode(inode)?;
                raw.set_orphan_successor(next)?;
                self.inode_updates.finish_edit(edit, raw.into())?;
            } else if next != recorded {
                let mut raw = self
                    .volume
                    .read_allocated_inode_record(inode)?
                    .ok_or(Error::InvalidOrphanTracking)?;
                raw.set_deletion_time(next.map_or(0, InodeId::as_u32))?;
                self.inode_updates
                    .insert(StagedInodeRecord::ChainLink(raw))?;
            }
        }
        Ok(())
    }

    /// Reference changes visit mapped allocation units only; sparse logical holes consume no work.
    /// # Errors
    /// Rejects invalid physical bounds, reference underflow, overflow or allocation failure.
    fn replay_reference_delta(&mut self, extent: Extent, sign: i32) -> Result<()> {
        let first = extent.physical_start();
        let end = first
            .get()
            .checked_add(extent.len().as_u64())
            .ok_or(Error::InvalidExtentTree)?;
        if end > self.volume.superblock.block_count().as_u64() {
            return Err(Error::InvalidExtentTree);
        }
        for coverage in cluster_coverage(&self.volume.superblock, first..BlockAddress::new(end))? {
            let blocks = i32::try_from(coverage.blocks).map_err(|_| Error::ArithmeticOverflow)?;
            self.cluster_deltas.record(
                self.volume.committed_clusters()?,
                coverage.start,
                coverage.end,
                blocks.checked_mul(sign).ok_or(Error::ArithmeticOverflow)?,
            )?;
        }
        Ok(())
    }

    /// Bitmap counts change only when the final reference postcondition changes one physical bit.
    /// # Errors
    /// Rejects malformed bitmaps, accounting overflow, missing ownership or suspended reads.
    fn reconcile_replay_cluster(&mut self, cluster: ClusterAddress) -> Result<()> {
        let wanted = if self.staged_cluster_reference_count(cluster)? == 0 {
            BitmapBitState::Free
        } else {
            BitmapBitState::Used
        };
        let position = ClusterBitmapPosition::from_cluster(&self.volume.superblock, cluster)?;
        let group = position.group();
        let descriptor = BlockGroupDescriptor::read_from(
            &mut self.volume.device,
            &self.volume.superblock,
            group,
        )?;
        let index = self.ensure_block_bitmap_update(group, &descriptor)?;
        let bitmap = self
            .block_bitmap_updates
            .get_mut(index)
            .ok_or(Error::InvalidSuperblock)?;
        let prior = cluster_bitmap_bit_state(&bitmap.bytes, position)?;
        if prior != wanted {
            set_cluster_bitmap_bit(&mut bitmap.bytes, position, wanted)?;
            let delta = if wanted == BitmapBitState::Free {
                self.allocation_cursor = None;
                1
            } else {
                -1
            };
            self.record_group_free_clusters_delta(group, FreeClusterDelta::from_i64(delta))?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::*;
    use crate::disk::storage::{OperationDevice, StorageTranscript};
    use crate::{CompletedStorageTransfer, StorageCompletion, StorageRequest, StorageTarget};

    /// A previously bound file has no remaining name in the root after replay.
    /// # Errors
    /// Returns invalid fixture offsets or descriptor checksum failures.
    fn fill_unlink_read(
        offset: u64,
        buffer: &mut [u8],
        primary: &[u8],
        superblock: &Superblock,
    ) -> Result<()> {
        const MATCHING: u64 = 8196 * 1024;
        const CONSERVATIVE: u64 = 16388 * 1024;
        const IMPLICIT: u64 = 24580 * 1024;
        buffer.fill(0);
        match offset {
            1024 => memory::copy_exact(buffer, primary)?,
            2048 => {
                // Group two's conservative unused tail must still be refreshed on a late delta.
                for ((group, blocks, inodes, table, free, unused, flags), entry) in [
                    (0, 3, 4, 5, 117, 117, 4),
                    (1, 8195, 8196, 8197, 128, 128, 4),
                    (2, 16387, 16388, 16389, 128, 0, 4),
                    (3, 24579, 24580, 24581, 128, 128, 1),
                ]
                .into_iter()
                .zip(buffer.as_chunks_mut::<32>().0)
                {
                    put_le_u32(entry, DiskOffset::new(0), blocks)?;
                    put_le_u32(entry, DiskOffset::new(4), inodes)?;
                    put_le_u32(entry, DiskOffset::new(8), table)?;
                    put_le_u16(
                        entry,
                        DiskOffset::new(12),
                        if group == 0 { 8155 } else { 8156 },
                    )?;
                    put_le_u16(entry, DiskOffset::new(14), free)?;
                    put_le_u16(entry, DiskOffset::new(16), u16::from(group == 0))?;
                    put_le_u16(entry, DiskOffset::new(18), flags)?;
                    put_le_u16(entry, DiskOffset::new(28), unused)?;
                    crate::disk_format::group::write_block_group_descriptor_checksum(
                        superblock,
                        BlockGroupId::from_u32(group),
                        entry,
                    )?;
                }
            }
            4096 | MATCHING | CONSERVATIVE => {
                buffer.get_mut(16..).ok_or(Error::DeviceRange)?.fill(0xff);
                if offset == 4096 {
                    put_le_u16(buffer, DiskOffset::new(0), 0x07ff)?;
                }
            }
            5376 | 7680 | 7168 => {
                let inode = if offset == 7168 {
                    buffer.get_mut(512..768).ok_or(Error::DeviceRange)?
                } else {
                    buffer
                };
                let root = offset == 5376;
                put_le_u16(
                    inode,
                    DiskOffset::new(0),
                    if root { 0x41ed } else { 0x81a4 },
                )?;
                put_le_u16(inode, DiskOffset::new(26), if root { 2 } else { 1 })?;
                put_le_u32(inode, DiskOffset::new(32), 0x80000)?;
                put_le_u16(inode, DiskOffset::new(40), 0xf30a)?;
                put_le_u16(inode, DiskOffset::new(44), 4)?;
                if root {
                    put_le_u32(inode, DiskOffset::new(4), 1024)?;
                    put_le_u32(inode, DiskOffset::new(28), 2)?;
                    put_le_u16(inode, DiskOffset::new(42), 1)?;
                    put_le_u16(inode, DiskOffset::new(56), 1)?;
                    put_le_u32(inode, DiskOffset::new(60), 37)?;
                }
            }
            37888 => {
                // A single linear block holding only "." and "..".
                for (at, value) in [
                    (0, 2),
                    (4, 12),
                    (6, 0x201),
                    (8, 0x2e),
                    (12, 2),
                    (16, 1012),
                    (18, 0x202),
                    (20, 0x2e2e),
                ] {
                    put_le_u16(buffer, DiskOffset::new(at), value)?;
                }
            }
            IMPLICIT => {}
            _ => return Err(Error::DeviceRange),
        }
        Ok(())
    }

    /// Unlink recovery must update inode accounting even when a group delta arrives after the census.
    ///
    /// # Errors
    /// Propagates recovery setup, read completion, census and image construction failures.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "independent ext4 field values distinguish a bad replay image from a failed recovery operation"
    )]
    fn unlink_census_preserves_updates_and_late_group_descriptor_refresh() -> Result<()> {
        let mut primary = [0_u8; 1024];
        for (offset, value) in [
            (0, 512),
            (4, 32769),
            (12, 32623),
            (16, 501),
            (20, 1),
            (32, 8192),
            (36, 8192),
            (40, 128),
            (76, 1),
            (84, 11),
            (92, 4),
            (96, 0x42),
            (100, 0x10),
            (224, 8),
        ] {
            put_le_u32(&mut primary, DiskOffset::new(offset), value)?;
        }
        for (offset, value) in [(56, 0xef53), (58, 1), (88, 256)] {
            put_le_u16(&mut primary, DiskOffset::new(offset), value)?;
        }
        let superblock = Superblock::parse_read_write(&primary)?;
        let mut transcript = StorageTranscript::new(
            StorageTarget::Filesystem,
            DeviceLength::from_bytes(32769 * 1024),
        );
        let keys = FscryptKeySet::empty();
        let clusters = ClusterReferenceIndex::empty_fixture();
        let resolve = |transcript: &mut StorageTranscript| {
            let view = EpochReadView::recovery(
                OperationDevice::new(transcript),
                superblock,
                &keys,
                Some(&clusters),
            );
            let mut mutation =
                MetadataMutation::begin(view, AllocationExclusionSource::Recovery(Vec::new()));
            let target = InodeId::try_from(11_u32)?;
            assert_eq!(mutation.replay_inode_bit(target)?, BitmapBitState::Used);
            let orphans = ValidatedOrphanInventory::empty();
            mutation.reconcile_unlinked_inodes(&[target], &ReplayRetirement::new(&orphans))?;
            assert_eq!(mutation.replay_inode_bit(target)?, BitmapBitState::Free);
            assert_eq!(mutation.primary.inodes, 1);
            // Later block accounting can require either descriptor even without an inode change.
            for group in [1, 2] {
                mutation.group_delta_mut(BlockGroupId::from_u32(group))?;
            }
            Ok::<_, Error>(
                mutation
                    .metadata_images(crate::volume::transaction::images::ImagePurpose::Recovery)?
                    .into_blocks(),
            )
        };
        // The fixture supplies at most ten distinct reads, in whatever order recovery requests them.
        let mut reads = 0..10;
        let images = loop {
            match resolve(&mut transcript) {
                Ok(images) => break images,
                Err(Error::OperationSuspended) if reads.next().is_some() => {}
                Err(error) => return Err(error),
            }
            let mut request = transcript.take_pending_request()?;
            let StorageRequest::Read { offset, buffer, .. } = &mut request else {
                return Err(Error::DeviceIo);
            };
            fill_unlink_read(offset.get(), buffer, &primary, &superblock)?;
            let size = request.byte_count();
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                size,
            ))?;
        };

        // The unchanged, initialized group needs no bitmap write. The conservative tail
        // and the uninitialized group both require materialized, fully padded bitmaps.
        assert_eq!(images.len(), 6);
        let block = |number| {
            images
                .iter()
                .find(|image| image.block().get() == number)
                .map(|image| image.bytes())
                .ok_or(Error::DeviceIo)
        };
        assert_eq!(le_u32(block(1)?, DiskOffset::new(16))?, 502);
        let descriptors = block(2)?;
        assert_eq!(le_u16(descriptors, DiskOffset::new(14))?, 118);
        assert_eq!(le_u16(descriptors, DiskOffset::new(28))?, 118);
        assert_eq!(le_u16(descriptors, DiskOffset::new(32 + 28))?, 128);
        assert_eq!(le_u16(descriptors, DiskOffset::new(64 + 28))?, 128);
        assert_eq!(le_u16(descriptors, DiskOffset::new(96 + 18))? & 1, 0);

        let mut bitmap = [0xff_u8; 1024];
        bitmap.get_mut(..16).ok_or(Error::DeviceRange)?.fill(0);
        assert_eq!(block(16388)?, bitmap);
        assert_eq!(block(24580)?, bitmap);
        put_le_u16(&mut bitmap, DiskOffset::new(0), 0x03ff)?;
        assert_eq!(block(4)?, bitmap);

        let table = block(7)?;
        assert_eq!(le_u16(table, DiskOffset::new(512 + 26))?, 0);
        assert_ne!(le_u32(table, DiskOffset::new(512 + 20))?, 0);
        Ok(())
    }

    #[test]
    fn range_assignments_preserve_fragments_initialization_and_idempotence() {
        let result = (|| -> Result<()> {
            let first = Extent::initialized(
                LogicalBlock::from_u32(2),
                ExtentLength::new(8)?,
                BlockAddress::new(100),
            );
            let second = Extent::uninitialized(
                LogicalBlock::from_u32(14),
                ExtentLength::new(4)?,
                BlockAddress::new(200),
            );
            let mut tree = MutableExtentTree::from_extents(vec![first, second])?;
            let replacement = Extent::uninitialized(
                LogicalBlock::from_u32(4),
                ExtentLength::new(12)?,
                BlockAddress::new(300),
            );
            let range = LogicalRange::new(4, 12)?;
            for _ in 0..2 {
                replace_range(&mut tree, range, Some(replacement))?;
                assert_eq!(
                    tree.extents(),
                    [
                        Extent::initialized(
                            LogicalBlock::from_u32(2),
                            ExtentLength::new(2)?,
                            BlockAddress::new(100)
                        ),
                        replacement,
                        Extent::uninitialized(
                            LogicalBlock::from_u32(16),
                            ExtentLength::new(2)?,
                            BlockAddress::new(202)
                        )
                    ]
                );
            }
            let range = LogicalRange::new(3, 14)?;
            for _ in 0..2 {
                replace_range(&mut tree, range, None)?;
                assert_eq!(
                    tree.extents(),
                    [
                        Extent::initialized(
                            LogicalBlock::from_u32(2),
                            ExtentLength::new(1)?,
                            BlockAddress::new(100)
                        ),
                        Extent::uninitialized(
                            LogicalBlock::from_u32(17),
                            ExtentLength::new(1)?,
                            BlockAddress::new(203)
                        )
                    ]
                );
            }
            replace_range(&mut tree, LogicalRange::new(0, u32::MAX)?, None)?;
            assert!(tree.extents().is_empty());
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }
}
