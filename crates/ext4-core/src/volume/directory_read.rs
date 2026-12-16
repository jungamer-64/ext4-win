//! Bounded directory walks with owned continuation across lower-I/O completions.

use crate::disk::storage::OperationDevice;
#[cfg(test)]
use crate::disk_format::dir::DirectoryChecksum;
#[cfg(test)]
use crate::disk_format::dir::DirectoryEntryKind;
#[cfg(test)]
use crate::disk_format::dir::DxEntry;
use crate::disk_format::dir::{
    DirectoryEntry as RawDirectoryEntry, DirectoryEntryEncoding, DirectoryIndexHash, DxIndex,
    HtreeRoot,
};
use crate::disk_format::directory_hash::DirectoryHash;
#[cfg(test)]
use crate::disk_format::directory_hash::DirectoryHashScheme;
use crate::disk_format::extent::{ExtentMappingCursor, LogicalBlock};
#[cfg(test)]
use crate::disk_format::inode::InodeId;
use crate::disk_format::inode::{DirectoryStorageKind, InodeStorage};
use crate::disk_format::name::Ext4Name;
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use crate::protection::crypto::CryptographicOperation;
use crate::volume::block_group::round_up_div;
use crate::volume::directory::{
    DirectoryCursorName, DirectoryScanCursor, DirectoryScanPosition, ScannedDirectoryEntry,
};
use crate::volume::node::{DirectoryEntry, DirectoryNode, DirectoryNodeId, NodeId};
use crate::volume::session::{MountIdentity, MountedProfile, ReadObservations, ResourceVersion};
use crate::volume::view::EpochReadView;
use alloc::vec::Vec;

use super::htree::{HtreePath, HtreeReadRewind};
use super::read::raw_directory_name_is_visible;

use crate::disk::storage::{StorageTarget, StorageTranscript};
use crate::disk_format::dir::DirectoryRecord;

/// Maximum retained candidates in a cross-leaf hash collision run.
const COLLISION_CAPACITY: usize = 128;

/// Fixed read reuse budget, independent of directory cardinality.
const RECENT_DIRECTORY_READS: usize = 8;

/// One hashed dirent; the hash is shared by validation, ordering and continuation.
#[derive(Debug)]
struct Candidate {
    /// Validated on-disk record.
    raw: RawDirectoryEntry,
    /// Hash under the directory root's scheme.
    hash: DirectoryHash,
}

impl Candidate {
    /// Orders by the complete stable enumeration key.
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.hash
            .cmp(&other.hash)
            .then(self.raw.name().bytes().cmp(other.raw.name().bytes()))
    }

    /// Tests the caller's consumed-key boundary.
    fn follows(&self, after: Option<(DirectoryHash, DirectoryCursorName)>) -> bool {
        after.is_none_or(|(hash, name)| (self.hash, self.raw.name().bytes()) > (hash, name.bytes()))
    }
}

/// Result of one bounded internal stage. Progress owns all successfully decoded input.
enum WalkStep {
    /// The next stage may run after completed read buffers are retired.
    Progress,
    /// One raw entry ready for inode/name projection.
    Entry(RawDirectoryEntry, DirectoryScanPosition),
    /// Traversal observed the end.
    End,
}

/// One raw entry retained while its inode or encryption context is read.
#[derive(Debug)]
struct PendingEntry {
    /// Record whose validation has not completed.
    raw: RawDirectoryEntry,
    /// Prepared name, retained across inode validation I/O.
    visible: PendingName,
    /// Position after this record.
    position: DirectoryScanPosition,
}

/// Name publication determined before target validation.
#[derive(Debug)]
enum PendingName {
    /// The name still needs to be prepared.
    Unprojected,
    /// The unhashed raw name is exactly the visible name.
    ExactRaw,
    /// An independently owned projection is ready to publish.
    Projected(Ext4Name),
}

impl PendingEntry {
    /// Transfers the prepared name after target validation.
    /// # Errors
    /// Rejects a name that was not prepared or cannot supply the admitted raw representation.
    fn into_visible(self) -> Result<Ext4Name> {
        match self.visible {
            PendingName::Unprojected => Err(Error::InvalidDirectoryEntry),
            PendingName::ExactRaw => self
                .raw
                .into_unhashed_name()
                .ok_or(Error::InvalidDirectoryEntry),
            PendingName::Projected(name) => Ok(name),
        }
    }
}

/// Physical-order linear directory traversal.
#[derive(Debug)]
struct LinearWalk {
    /// Logical block currently selected.
    logical: u64,
    /// Initial byte coordinate within that block.
    offset: u32,
    /// Parsed live records at or after the initial byte coordinate.
    records: Option<alloc::vec::IntoIter<DirectoryRecord>>,
}

/// Cross-leaf collision selection with a fixed candidate budget.
#[derive(Debug)]
struct Collision {
    /// Route at the first leaf, retained with the same bound walk for later selection passes.
    start: HtreeReadRewind,
    /// Primary hash shared by this run.
    major: u32,
    /// Smallest remaining candidates, descending so pop yields the next entry.
    candidates: Vec<Candidate>,
    /// More eligible entries existed than could be retained in this selection pass.
    overflow: bool,
}

/// Whether the current HTree path is serving ordinary entries or a collision merge.
#[derive(Debug)]
enum HashPhase {
    /// Emit the current leaf until a continued hash boundary is reached.
    Ordinary,
    /// Read every leaf of this collision run before emitting its smallest keys.
    Collect(Collision),
    /// Emit the bounded selection, then either resume the suffix or select the next page.
    Emit(Collision),
    /// No further leaf exists.
    End,
}

/// HTree traversal retains only paths, one leaf and a bounded collision selection.
#[derive(Debug)]
struct HashWalk {
    /// Root-selected name hashing contract.
    hash: DirectoryIndexHash,
    /// Current root-to-leaf path, possibly awaiting descendants.
    path: HtreePath,
    /// Root-owned special entries not yet consumed.
    dots: alloc::vec::IntoIter<RawDirectoryEntry>,
    /// Validated candidates of one leaf, descending by semantic key.
    leaf: Option<Vec<Candidate>>,
    /// Last raw key consumed by the walk.
    after: Option<(DirectoryHash, DirectoryCursorName)>,
    /// Collision lifecycle.
    phase: HashPhase,
}

/// Storage representation selected after opening the directory inode.
#[derive(Debug)]
enum DirectoryLayout {
    /// The indexed root still requires a lower read.
    Root,
    /// Non-indexed physical traversal.
    Linear(LinearWalk),
    /// Indexed traversal in semantic-key order.
    Hash(alloc::boxed::Box<HashWalk>),
}

/// Directory storage owns only the continuation meaningful for that representation.
#[derive(Debug)]
enum DirectoryStorageWalk {
    /// Inline regions are inode-checksummed and contain no extent coordinates.
    Inline(alloc::vec::IntoIter<RawDirectoryEntry>),
    /// An extent mapping and the directory's cursor interpretation.
    Mapped {
        /// Only extent nodes needed for the current logical block.
        mapping: ExtentMappingCursor,
        /// Linear or indexed interpretation of mapped blocks.
        layout: DirectoryLayout,
    },
}

/// An opened directory and the bounded storage state interpreting it.
#[derive(Debug)]
struct DirectoryWalk {
    /// Validated directory inode guarded by its observed resource version.
    directory: DirectoryNode,
    /// Representation-specific traversal authority.
    storage: DirectoryStorageWalk,
    /// Raw entry retained across projection I/O.
    pending: Option<PendingEntry>,
}

/// Opening, traversing and exhausted states of a single directory reader.
#[derive(Debug)]
enum ReaderState {
    /// The directory inode has not yet been loaded.
    Opening(DirectoryNodeId),
    /// An inode and its decoded walk are owned by this reader.
    Walking(alloc::boxed::Box<DirectoryWalk>),
    /// The end position has been observed.
    End,
    /// A non-suspension failure permanently ends this reader.
    Failed(Error),
}

/// Admission identity of decoded directory progress.
#[derive(Clone, Debug, Eq, PartialEq)]
enum DirectoryReadBinding {
    /// A committed reader can continue through unrelated publications on the same filesystem.
    Observed {
        /// Filesystem whose directory mapping was decoded.
        filesystem: super::session::MountIdentity,
        /// Directory version established by coordinator read admission.
        version: ResourceVersion,
    },
    /// Resolution has no committed version recorder; decoded progress belongs to its exact epoch.
    Resolution {
        /// Filesystem whose directory mapping was decoded.
        filesystem: super::session::MountIdentity,
        /// Snapshot supplying all metadata interpreted by this resolution.
        epoch: super::EpochSequence,
    },
}

/// Incremental directory traversal bound to its interpretation authority.
///
/// Committed reads retain a filesystem and directory version; mutation resolution retains an
/// exact epoch. A changed binding terminates the reader. Only its opaque cursor can transfer to
/// a newly admitted reader. Use DirectoryReadOperation for owned I/O across completions.
#[derive(Debug)]
pub struct DirectoryReader {
    /// Identity whose decoded mapping and traversal are owned by this reader.
    directory: DirectoryNodeId,
    /// Open/active/end protocol state.
    state: ReaderState,
    /// Last consumed coordinate and next raw ordinal.
    cursor: DirectoryScanCursor,
    /// Remaining live records for an explicit ordinal seek.
    skip: u64,
    /// Absent until the first pass establishes ownership of decoded traversal.
    binding: Option<DirectoryReadBinding>,
}

/// One decoded reader stage, before the owning operation retires the raw I/O transcript.
#[expect(
    clippy::large_enum_variant,
    reason = "yielding the inline publication cursor must not allocate for every directory entry"
)]
enum ReaderStep {
    /// Decoded progress retained by the reader.
    Progress,
    /// Fully validated caller-visible entry.
    Entry(ScannedDirectoryEntry),
    /// Directory end observed.
    End,
}

impl DirectoryReader {
    /// Starts a walk at an opaque continuation in the selected read context.
    #[must_use]
    pub const fn new(directory: DirectoryNodeId, cursor: DirectoryScanCursor) -> Self {
        let skip = match cursor.position {
            DirectoryScanPosition::Ordinal(target) => target,
            _ => 0,
        };
        Self {
            directory,
            state: if matches!(cursor.position, DirectoryScanPosition::End) {
                ReaderState::End
            } else {
                ReaderState::Opening(directory)
            },
            cursor,
            skip,
            binding: None,
        }
    }

    /// Directory whose namespace relation is observed by a mutation read pass.
    pub(crate) const fn directory(&self) -> DirectoryNodeId {
        self.directory
    }

    /// Last consumed position; publishing it is the caller's responsibility.
    #[must_use]
    pub const fn cursor(&self) -> &DirectoryScanCursor {
        &self.cursor
    }

    /// Advances exactly one owned stage, keeping successful work across suspension.
    /// # Errors
    /// Propagates binding, cursor arithmetic, directory traversal and projection failures.
    /// Target validation can suspend after name preparation; the pending entry is retained.
    fn step(
        &mut self,
        view: &mut EpochReadView<'_, '_>,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<ReaderStep> {
        if let ReaderState::Failed(error) = self.state {
            return Err(error);
        }
        self.bind_epoch(view)?;
        if let ReaderState::Opening(id) = self.state {
            return self.open_walk(id, view);
        }
        let ReaderState::Walking(walk) = &mut self.state else {
            return Ok(ReaderStep::End);
        };
        if let Some(pending) = &mut walk.pending {
            let next = match pending.position {
                DirectoryScanPosition::HTree { major, minor } => {
                    DirectoryScanCursor::after_htree_entry(
                        major,
                        minor,
                        pending.raw.name(),
                        self.cursor.ordinal,
                    )?
                }
                position => DirectoryScanCursor::after_entry(position, self.cursor.ordinal)?,
            };
            if self.skip != 0 {
                self.skip = self.skip.checked_sub(1).ok_or(Error::ArithmeticOverflow)?;
                self.cursor = next;
                walk.pending = None;
                return Ok(ReaderStep::Progress);
            }
            if matches!(pending.visible, PendingName::Unprojected) {
                pending.visible = if raw_directory_name_is_visible(&walk.directory, &pending.raw) {
                    PendingName::ExactRaw
                } else {
                    PendingName::Projected(view.project_directory_name(
                        &walk.directory,
                        &pending.raw,
                        crypto,
                    )?)
                };
                return Ok(ReaderStep::Progress);
            }
            // Validation can suspend. Keep the raw record and prepared name until it succeeds.
            let target = view.validate_directory_target(pending.raw.inode())?;
            let visible = walk
                .pending
                .take()
                .ok_or(Error::InvalidDirectoryEntry)?
                .into_visible()?;
            let entry = DirectoryEntry::new(visible, target);
            let result = ScannedDirectoryEntry::new(entry, self.cursor.ordinal, next);
            self.cursor = next;
            return Ok(ReaderStep::Entry(result));
        }
        let step = match &mut walk.storage {
            DirectoryStorageWalk::Inline(entries) => match entries.next() {
                Some(entry) => WalkStep::Entry(
                    entry,
                    DirectoryScanPosition::Ordinal(
                        self.cursor
                            .ordinal
                            .checked_add(1)
                            .ok_or(Error::ArithmeticOverflow)?,
                    ),
                ),
                None => WalkStep::End,
            },
            DirectoryStorageWalk::Mapped { mapping, layout } => match layout {
                DirectoryLayout::Root => {
                    let inode = walk.directory.inode();
                    let block = view.read_directory_logical_block(
                        inode,
                        mapping,
                        LogicalBlock::try_from(0_u64)?,
                    )?;
                    let root = HtreeRoot::parse(
                        block.bytes(),
                        inode.id(),
                        view.superblock.directory_hash_seed(),
                        view.superblock.directory_hash_signedness(),
                        view.superblock.directory_indexing().require_supported()?,
                        view.directory_checksum(inode),
                        DirectoryEntryEncoding::for_inode(inode),
                    )?;
                    let dot_start = match self.cursor.position {
                        DirectoryScanPosition::Start | DirectoryScanPosition::Ordinal(_) => 0,
                        DirectoryScanPosition::AfterDot => 1,
                        DirectoryScanPosition::Linear { .. } => {
                            self.skip = self.cursor.ordinal;
                            self.cursor.ordinal = 0;
                            0
                        }
                        _ => 2,
                    };
                    let after = match self.cursor.position {
                        DirectoryScanPosition::HTree { major, minor } => {
                            Some((DirectoryHash { major, minor }, self.cursor.htree_name))
                        }
                        _ => None,
                    };
                    let major = after.map_or(0, |key| key.0.major);
                    let hash = root.hash_profile();
                    let depth = root.indirect_levels();
                    let (index, dot_entries) = root.into_index_and_dots();
                    let mut dots = dot_entries.into_iter();
                    dots.by_ref().take(dot_start).for_each(drop);
                    if dots.len() == 0 {
                        dots = Vec::new().into_iter();
                    }
                    let path = HtreePath::new(index, depth, major, ())?;
                    *layout = DirectoryLayout::Hash(memory::try_box(HashWalk {
                        hash,
                        path,
                        dots,
                        leaf: None,
                        after,
                        phase: HashPhase::Ordinary,
                    })?);
                    WalkStep::Progress
                }
                DirectoryLayout::Linear(linear) => linear.step(view, &walk.directory, mapping)?,
                DirectoryLayout::Hash(hash) => hash.step(view, &walk.directory, mapping)?,
            },
        };
        match step {
            WalkStep::Progress => Ok(ReaderStep::Progress),
            WalkStep::Entry(raw, position) => {
                walk.pending = Some(PendingEntry {
                    raw,
                    visible: PendingName::Unprojected,
                    position,
                });
                Ok(ReaderStep::Progress)
            }
            WalkStep::End => {
                self.cursor = DirectoryScanCursor::end(self.cursor.ordinal);
                self.state = ReaderState::End;
                Ok(ReaderStep::End)
            }
        }
    }

    /// Revalidates the inode observation before reusing any retained traversal state.
    /// # Errors
    /// Propagates observation errors and rejects a missing publication. A mount change or
    /// an inode version mismatch conflicts. A binding made without an inode version also
    /// requires the same publication sequence and an absent version.
    fn bind_epoch(&mut self, view: &mut EpochReadView<'_, '_>) -> Result<()> {
        view.observe_inode(self.directory.inode())?;
        let publication = view.published_epoch().ok_or(Error::DeviceIo)?;
        let version = view.inode_version(self.directory.inode());
        if let Some(binding) = &self.binding {
            let matches = match binding {
                DirectoryReadBinding::Observed {
                    filesystem: origin,
                    version: expected,
                } => *origin == publication.mount && Some(*expected) == version,
                DirectoryReadBinding::Resolution {
                    filesystem: origin,
                    epoch: expected,
                } => {
                    *origin == publication.mount
                        && version.is_none()
                        && *expected == publication.sequence
                }
            };
            if !matches {
                self.state = ReaderState::Failed(Error::ReadConflict);
                return Err(Error::ReadConflict);
            }
        } else {
            self.binding = Some(match version {
                Some(version) => DirectoryReadBinding::Observed {
                    filesystem: publication.mount,
                    version,
                },
                None => DirectoryReadBinding::Resolution {
                    filesystem: publication.mount,
                    epoch: publication.sequence,
                },
            });
        }
        Ok(())
    }

    /// Opens inline or mapped storage at the retained resume position.
    /// # Errors
    /// Rejects verity on the directory. Propagates errors loading the inode, decoding inline
    /// entries or preparing the extent cursor and directory layout.
    fn open_walk(
        &mut self,
        id: DirectoryNodeId,
        view: &mut EpochReadView<'_, '_>,
    ) -> Result<ReaderStep> {
        let directory = view.load_directory(id)?;
        if directory.protection().is_verity() {
            return Err(Error::UnsupportedVerity);
        }
        let inode = directory.inode();
        let storage = if let InodeStorage::InlineData(data) = inode.storage() {
            self.skip = self.cursor.ordinal;
            DirectoryStorageWalk::Inline(data.directory_entries(inode.id())?.into_iter())
        } else {
            let mapping = ExtentMappingCursor::new(
                inode.extent_root()?,
                view.superblock.block_size(),
                view.extent_tree_context(inode),
            )?;
            let layout = match inode.directory_storage_kind()? {
                DirectoryStorageKind::HTree => DirectoryLayout::Root,
                DirectoryStorageKind::Linear => {
                    let (logical, offset) = match self.cursor.position {
                        DirectoryScanPosition::Linear { logical, offset } => {
                            (u64::from(logical), offset)
                        }
                        DirectoryScanPosition::Start | DirectoryScanPosition::Ordinal(_) => (0, 0),
                        _ => {
                            self.skip = self.cursor.ordinal;
                            (0, 0)
                        }
                    };
                    DirectoryLayout::Linear(LinearWalk {
                        logical,
                        offset,
                        records: None,
                    })
                }
            };
            DirectoryStorageWalk::Mapped { mapping, layout }
        };
        if self.skip != 0 {
            self.cursor.ordinal = 0;
        }
        self.state = ReaderState::Walking(memory::try_box(DirectoryWalk {
            directory,
            storage,
            pending: None,
        })?);
        Ok(ReaderStep::Progress)
    }
}

impl LinearWalk {
    /// Advances one physical block or resident dirent.
    /// # Errors
    /// Returns mapping, record, cursor or I/O errors.
    fn step(
        &mut self,
        view: &mut EpochReadView<'_, '_>,
        directory: &DirectoryNode,
        mapping: &mut ExtentMappingCursor,
    ) -> Result<WalkStep> {
        let count = round_up_div(
            directory.size().bytes(),
            u64::from(view.superblock.block_size().bytes()),
        )?;
        if self.logical >= count {
            return Ok(WalkStep::End);
        }
        let Some(records) = &mut self.records else {
            let block = view.read_directory_logical_block(
                directory.inode(),
                mapping,
                LogicalBlock::try_from(self.logical)?,
            )?;
            let records = block.records_from(self.offset)?;
            self.records = Some(records.into_iter());
            return Ok(WalkStep::Progress);
        };
        if let Some(record) = records.next() {
            let position = if let Some(next) = records.as_slice().first() {
                DirectoryScanPosition::Linear {
                    logical: u32::try_from(self.logical).map_err(|_| Error::ArithmeticOverflow)?,
                    offset: next.offset(),
                }
            } else {
                let position = DirectoryScanPosition::Linear {
                    logical: u32::try_from(
                        self.logical
                            .checked_add(1)
                            .ok_or(Error::ArithmeticOverflow)?,
                    )
                    .map_err(|_| Error::ArithmeticOverflow)?,
                    offset: 0,
                };
                // Keep the exhausted marker so the next step advances this block.
                *records = Vec::new().into_iter();
                position
            };
            return Ok(WalkStep::Entry(record.into_entry(), position));
        }
        self.logical = self
            .logical
            .checked_add(1)
            .ok_or(Error::ArithmeticOverflow)?;
        self.offset = 0;
        self.records = None;
        Ok(WalkStep::Progress)
    }
}

impl HashWalk {
    /// Advances one route, leaf, collision selection, or yielded raw entry.
    /// # Errors
    /// Returns invalid routing, checksum, allocation or I/O errors.
    fn step(
        &mut self,
        view: &mut EpochReadView<'_, '_>,
        directory: &DirectoryNode,
        mapping: &mut ExtentMappingCursor,
    ) -> Result<WalkStep> {
        if let Some(dot) = self.dots.next() {
            if self.dots.len() == 0 {
                self.dots = Vec::new().into_iter();
            }
            let position = if dot.name().bytes() == b"." {
                DirectoryScanPosition::AfterDot
            } else {
                DirectoryScanPosition::AfterDotDot
            };
            return Ok(WalkStep::Entry(dot, position));
        }
        if matches!(self.phase, HashPhase::End) {
            return Ok(WalkStep::End);
        }
        if let Some(logical) = self.path.pending_index()? {
            let block = view.read_directory_logical_block(directory.inode(), mapping, logical)?;
            let index =
                DxIndex::parse_node(block.bytes(), view.directory_checksum(directory.inode()))?;
            self.path.append_index(logical, index, ())?;
            self.path.hash_range()?;
            return Ok(WalkStep::Progress);
        }
        if self.leaf.is_none() {
            let block =
                view.read_directory_logical_block(directory.inode(), mapping, self.path.leaf()?)?;
            let range = self.path.hash_range()?;
            let mut candidates = Vec::new();
            let entries = block.entries()?;
            drop(block);
            for raw in entries {
                if matches!(raw.name().bytes(), b"." | b"..") {
                    return Err(Error::InvalidDirectoryEntry);
                }
                let hash = self
                    .hash
                    .entry_hash(&raw, view.superblock.name_semantics(directory.inode())?)?;
                range.validate_hash(hash.major)?;
                let candidate = Candidate { raw, hash };
                if candidate.follows(self.after) {
                    candidates.try_push(candidate)?;
                }
            }
            memory::heap_sort_by(&mut candidates, |left, right| right.cmp(left))?;
            self.leaf = Some(candidates);
            return Ok(WalkStep::Progress);
        }
        self.consume_leaf()
    }

    /// Advances ordering and collision selection using the resident validated leaf.
    /// # Errors
    /// Returns allocation, malformed-path, or cursor encoding failures.
    fn consume_leaf(&mut self) -> Result<WalkStep> {
        match &mut self.phase {
            HashPhase::Ordinary => {
                let boundary = self
                    .path
                    .next_boundary()
                    .filter(|boundary| boundary & 1 != 0)
                    .map(|boundary| boundary & !1);
                let leaf = self.leaf.as_mut().ok_or(Error::InvalidDirectoryEntry)?;
                if let Some(major) = boundary
                    && leaf.last().is_none_or(|entry| entry.hash.major >= major)
                {
                    self.phase = HashPhase::Collect(Collision {
                        start: self.path.capture_read_rewind()?,
                        major,
                        candidates: Vec::new(),
                        overflow: false,
                    });
                    return Ok(WalkStep::Progress);
                }
                if let Some(candidate) = leaf.pop() {
                    let drained = leaf.is_empty();
                    let step = self.yield_candidate(candidate)?;
                    if drained {
                        // A loaded empty leaf still drives routing and collision boundaries.
                        self.leaf = Some(Vec::new());
                    }
                    return Ok(step);
                }
                self.next_leaf()?;
            }
            HashPhase::Collect(collision) => {
                let leaf = self.leaf.as_mut().ok_or(Error::InvalidDirectoryEntry)?;
                while leaf
                    .last()
                    .is_some_and(|candidate| candidate.hash.major <= collision.major)
                {
                    let candidate = leaf.pop().ok_or(Error::InvalidDirectoryEntry)?;
                    if candidate.hash.major != collision.major || !candidate.follows(self.after) {
                        continue;
                    }
                    collision.retain(candidate)?;
                }
                if self.path.next_boundary() == Some(collision.major | 1) {
                    self.next_leaf()?;
                } else {
                    let HashPhase::Collect(collision) =
                        core::mem::replace(&mut self.phase, HashPhase::Ordinary)
                    else {
                        return Err(Error::InvalidDirectoryEntry);
                    };
                    if leaf.is_empty() {
                        drop(core::mem::take(leaf));
                    }
                    self.phase = HashPhase::Emit(collision);
                }
            }
            HashPhase::Emit(collision) => {
                if let Some(candidate) = collision.candidates.pop() {
                    return self.yield_candidate(candidate);
                }
                let HashPhase::Emit(mut collision) =
                    core::mem::replace(&mut self.phase, HashPhase::Ordinary)
                else {
                    return Err(Error::InvalidDirectoryEntry);
                };
                if collision.overflow {
                    self.path.restore_read_rewind(&collision.start)?;
                    self.leaf = None;
                    collision.overflow = false;
                    self.phase = HashPhase::Collect(collision);
                }
            }
            HashPhase::End => return Ok(WalkStep::End),
        }
        Ok(WalkStep::Progress)
    }

    /// Consumes a candidate into the stable raw-key continuation.
    /// # Errors
    /// Returns inline-name representation errors.
    fn yield_candidate(&mut self, candidate: Candidate) -> Result<WalkStep> {
        self.after = Some((
            candidate.hash,
            DirectoryCursorName::from_name(candidate.raw.name())?,
        ));
        Ok(WalkStep::Entry(
            candidate.raw,
            DirectoryScanPosition::HTree {
                major: candidate.hash.major,
                minor: candidate.hash.minor,
            },
        ))
    }

    /// Moves to a subsequent leaf without repeating an ancestor transition on suspension.
    /// # Errors
    /// Returns path/arithmetic errors.
    fn next_leaf(&mut self) -> Result<()> {
        if !self.path.advance_route()? {
            self.phase = HashPhase::End;
        }
        self.leaf = None;
        Ok(())
    }
}

impl EpochReadView<'_, '_> {
    /// Executes the same incremental engine inside an ephemeral synchronous read pass.
    /// # Errors
    /// Returns the first traversal, projection or target-validation failure. Suspension
    /// allows resumption; any other error becomes the reader's terminal failure.
    pub(super) fn next_directory_entry(
        &mut self,
        reader: &mut DirectoryReader,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<Option<ScannedDirectoryEntry>> {
        loop {
            let step = reader.step(self, crypto).inspect_err(|error| {
                if *error != Error::OperationSuspended {
                    reader.state = ReaderState::Failed(*error);
                }
            })?;
            match step {
                ReaderStep::Progress => {}
                ReaderStep::Entry(entry) => return Ok(Some(entry)),
                ReaderStep::End => return Ok(None),
            }
        }
    }
}

/// One consuming transition of an owned directory read.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "consuming transitions move one inline cursor and continuation without per-entry heap allocation"
)]
pub enum DirectoryReadTransition {
    /// Submit the sole pending transfer and resume only with its matching completion.
    SubmitLower {
        /// Lower request ownership.
        request: crate::StorageRequest,
        /// Decoded progress awaiting the transfer.
        suspended: DirectoryReadOperation,
    },
    /// Exactly one validated entry; the continuation is ready for the next advance.
    Entry {
        /// Caller-visible name, identity and publication cursor.
        entry: ScannedDirectoryEntry,
        /// Remaining walk with its namespace and unfinished projection dependencies.
        continuation: DirectoryReadOperation,
    },
    /// End of directory or a terminal failure.
    Complete(Result<DirectoryScanCursor>),
}

/// Completion-driven enumeration with depth/leaf-bounded retained storage.
///
/// Each advance admits current metadata and validates retained inode/key dependencies. A changed
/// dependency consumes the operation with [`Error::ReadConflict`]; only its opaque cursor can be
/// used for a newly admitted walk. Unrelated publications preserve decoded progress.
#[derive(Debug)]
pub struct DirectoryReadOperation {
    /// Session that owns retained namespace and entry dependencies.
    mount: MountIdentity,
    /// Dependencies of decoded progress and unfinished entry projection.
    observed: ReadObservations,
    /// Provenance against which this walk last retired raw whole-block metadata.
    metadata_stamp: Option<super::CacheReadStamp>,
    /// Single directory's decoded progress.
    reader: DirectoryReader,
    /// Unfinished decoding reads plus a fixed recent-read reuse budget.
    storage: StorageTranscript,
}

impl DirectoryReadOperation {
    /// Prepares metadata interpretation for a node identified by this walk.
    ///
    /// Namespace and inode versions remain attached through projection I/O. A changed dependency
    /// terminates the projection before any returned bytes are interpreted.
    /// # Errors
    /// Rejects a different mount with `ReadConflict` and an unobserved target inode with
    /// `InvalidInode`. Retaining directory, target and key-set observations for the new
    /// read can fail allocation.
    pub fn entry_read(
        &self,
        profile: &MountedProfile,
        node: NodeId,
    ) -> Result<super::EpochReadOperation> {
        if profile.mount != self.mount {
            return Err(Error::ReadConflict);
        }
        Ok(super::EpochReadOperation::entry(
            profile,
            self.observed.entry(self.reader.directory, node)?,
        ))
    }
    /// Creates a read at a caller's committed cursor.
    #[must_use]
    pub fn new(
        profile: &MountedProfile,
        directory: DirectoryNodeId,
        cursor: DirectoryScanCursor,
    ) -> Self {
        Self {
            mount: profile.mount,
            observed: ReadObservations::new(),
            metadata_stamp: None,
            reader: DirectoryReader::new(directory, cursor),
            storage: StorageTranscript::new(StorageTarget::Filesystem, profile.filesystem_length()),
        }
    }

    /// Consumes one event and runs until an entry, lower read, or terminal outcome is ready.
    #[must_use]
    pub fn advance(
        mut self,
        event: super::OperationEvent,
        context: super::CommittedReadContext<'_>,
        crypto: &mut dyn CryptographicOperation,
    ) -> DirectoryReadTransition {
        let mut cache = context.cache;
        let epoch = cache.epoch();
        if self.mount != epoch.mount {
            return DirectoryReadTransition::Complete(Err(Error::ReadConflict));
        }
        if matches!(event, super::OperationEvent::Admitted) {
            self.observed.retain_directory(self.reader.directory);
        }
        match event {
            super::OperationEvent::Admitted => {}
            super::OperationEvent::StorageCompleted(completion) => {
                if let Err(error) = self.storage.complete(completion) {
                    return DirectoryReadTransition::Complete(Err(error));
                }
            }
            super::OperationEvent::CancelRequested => {
                return DirectoryReadTransition::Complete(Err(Error::OperationCancelled));
            }
            _ => return DirectoryReadTransition::Complete(Err(Error::DeviceIo)),
        }
        if !context.versions.revalidate_read(&self.observed) {
            return DirectoryReadTransition::Complete(Err(Error::ReadConflict));
        }
        if self.metadata_stamp != Some(cache.stamp()) {
            self.storage.refresh_metadata(cache.stamp());
            self.metadata_stamp = Some(cache.stamp());
        }
        loop {
            let step = {
                let device = OperationDevice::with_overlay(
                    &mut self.storage,
                    epoch,
                    Some(cache.reborrow().into_block_access()),
                );
                let mut view =
                    EpochReadView::observing(device, epoch, context.versions, &mut self.observed);
                self.reader.step(&mut view, crypto)
            };
            match step {
                Err(Error::OperationSuspended) => {
                    return match self.storage.take_pending_request() {
                        Ok(request) => DirectoryReadTransition::SubmitLower {
                            request,
                            suspended: self,
                        },
                        Err(error) => DirectoryReadTransition::Complete(Err(error)),
                    };
                }
                Err(error) => return DirectoryReadTransition::Complete(Err(error)),
                Ok(ReaderStep::End) => {
                    return DirectoryReadTransition::Complete(Ok(self.reader.cursor));
                }
                Ok(ReaderStep::Progress) => {
                    if let Err(error) = self.storage.retire_decoded_stage(RECENT_DIRECTORY_READS) {
                        return DirectoryReadTransition::Complete(Err(error));
                    }
                }
                Ok(ReaderStep::Entry(entry)) => {
                    if let Err(error) = self.storage.retire_decoded_stage(RECENT_DIRECTORY_READS) {
                        return DirectoryReadTransition::Complete(Err(error));
                    }
                    return DirectoryReadTransition::Entry {
                        entry,
                        continuation: self,
                    };
                }
            }
        }
    }
}

impl Collision {
    /// Retains the smallest remaining semantic keys without growing the candidate budget.
    /// # Errors
    /// Returns allocation or arithmetic failures before emitting any selected candidate.
    fn retain(&mut self, candidate: Candidate) -> Result<()> {
        let at = self
            .candidates
            .partition_point(|other| other.cmp(&candidate).is_gt());
        if self.candidates.len() == COLLISION_CAPACITY {
            self.overflow = true;
            if at == 0 {
                return Ok(());
            }
            let _discarded = self.candidates.try_remove_at(0)?;
            self.candidates.try_insert(
                at.checked_sub(1).ok_or(Error::ArithmeticOverflow)?,
                candidate,
            )?;
        } else {
            self.candidates.try_insert(at, candidate)?;
        }
        Ok(())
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
mod tests {
    use super::*;

    #[test]
    fn pending_exact_raw_name_keeps_its_allocation() -> Result<()> {
        let name = Ext4Name::new(b"listed-file")?;
        let raw = RawDirectoryEntry::new(InodeId::ROOT, &name, DirectoryEntryKind::File)?;
        let allocation = raw.name().bytes().as_ptr();
        let pending = PendingEntry {
            raw,
            visible: PendingName::ExactRaw,
            position: DirectoryScanPosition::Ordinal(1),
        };
        let visible = pending.into_visible()?;
        assert_eq!(visible, name);
        assert_eq!(visible.bytes().as_ptr(), allocation);
        Ok(())
    }

    #[test]
    fn collision_selection_preserves_minor_hash_and_name_across_pages() -> Result<()> {
        let mut after = None;
        let mut actual = Vec::new();
        let path = HtreePath::new(
            DxIndex::root(
                1024,
                DirectoryChecksum::None,
                alloc::vec![DxEntry::new(0, 1)?],
            )?,
            0,
            2,
            (),
        )?;
        for _page in 0..3 {
            let mut collision = Collision {
                start: path.capture_read_rewind()?,
                major: 2,
                candidates: Vec::new(),
                overflow: false,
            };
            // A permutation supplies 300 equal-major keys in leaf-independent order.
            for input in 0..300_u32 {
                let index = input * 173 % 300;
                let name = Ext4Name::new(alloc::format!("n-{index:03}").as_bytes())?;
                let candidate = Candidate {
                    raw: RawDirectoryEntry::new(InodeId::ROOT, &name, DirectoryEntryKind::File)?,
                    hash: DirectoryHash {
                        major: 2,
                        minor: index % 3,
                    },
                };
                if candidate.follows(after) {
                    collision.retain(candidate)?;
                }
                assert!(collision.candidates.len() <= COLLISION_CAPACITY);
            }
            while let Some(candidate) = collision.candidates.pop() {
                after = Some((
                    candidate.hash,
                    DirectoryCursorName::from_name(candidate.raw.name())?,
                ));
                actual.try_push((
                    candidate.hash.minor,
                    candidate.raw.name().try_to_owned_name()?,
                ))?;
            }
        }
        let mut expected = Vec::new();
        for minor in 0..3 {
            for index in 0..300 {
                if index % 3 == minor {
                    expected.try_push((
                        minor,
                        Ext4Name::new(alloc::format!("n-{index:03}").as_bytes())?,
                    ))?;
                }
            }
        }
        assert_eq!(actual, expected);
        Ok(())
    }
    #[test]
    fn cross_leaf_collision_walk_emits_all_pages_then_suffix() -> Result<()> {
        use crate::disk_format::superblock::{
            DirectoryHashSeed, DirectoryHashSignedness, DirectoryHashVersion,
        };
        let routes = alloc::vec![
            DxEntry::new(0, 5)?,
            DxEntry::new(2, 1)?,
            DxEntry::new(3, 2)?,
            DxEntry::new(3, 3)?,
            DxEntry::new(4, 4)?
        ];
        let mut walk = HashWalk {
            hash: DirectoryIndexHash::Computed(DirectoryHashScheme::from_metadata(
                DirectoryHashSeed::from_words([0; 4]),
                DirectoryHashVersion::Legacy,
                DirectoryHashSignedness::Signed,
            )),
            path: HtreePath::new(
                DxIndex::root(1024, DirectoryChecksum::None, routes)?,
                0,
                2,
                (),
            )?,
            dots: Vec::new().into_iter(),
            leaf: None,
            after: None,
            phase: HashPhase::Ordinary,
        };
        let mut actual = Vec::new();
        let mut leaf_reads = Vec::new();
        let mut drained_ordinary = false;
        let mut drained_collision = false;
        for _stage in 0..1000 {
            if matches!(walk.phase, HashPhase::End) {
                break;
            }
            if walk.leaf.is_none() {
                let leaf = walk.path.leaf()?;
                leaf_reads.try_push(leaf.as_u64())?;
                let mut candidates = Vec::new();
                for input in 0..301_u32 {
                    let index = input * 173 % 301;
                    let route = if index == 300 { 4 } else { index % 3 + 1 };
                    if u64::from(route) != leaf.as_u64() {
                        continue;
                    }
                    let name = Ext4Name::new(alloc::format!("n-{index:03}").as_bytes())?;
                    let candidate = Candidate {
                        raw: RawDirectoryEntry::new(
                            InodeId::ROOT,
                            &name,
                            DirectoryEntryKind::File,
                        )?,
                        hash: DirectoryHash {
                            major: if index == 300 { 4 } else { 2 },
                            minor: index % 7,
                        },
                    };
                    if candidate.follows(walk.after) {
                        candidates.try_push(candidate)?;
                    }
                }
                memory::heap_sort_by(&mut candidates, |left, right| right.cmp(left))?;
                walk.leaf = Some(candidates);
            }
            if let WalkStep::Entry(raw, _) = walk.consume_leaf()? {
                actual.try_push(raw.name().try_to_owned_name()?)?;
            }
            if let Some(leaf) = walk.leaf.as_ref().filter(|leaf| leaf.is_empty()) {
                assert_eq!(leaf.capacity(), 0);
                drained_ordinary |= matches!(walk.phase, HashPhase::Ordinary);
                drained_collision |= matches!(walk.phase, HashPhase::Emit(_));
            }
            if let HashPhase::Collect(collision) | HashPhase::Emit(collision) = &walk.phase {
                assert!(collision.candidates.len() <= COLLISION_CAPACITY);
            }
        }
        assert!(matches!(walk.phase, HashPhase::End));
        assert!(drained_ordinary && drained_collision);
        assert_eq!(leaf_reads, [1, 2, 3, 1, 2, 3, 1, 2, 3, 4]);
        let mut expected = Vec::new();
        for minor in 0..7 {
            for index in 0..300 {
                if index % 7 == minor {
                    expected.try_push(Ext4Name::new(alloc::format!("n-{index:03}").as_bytes())?)?;
                }
            }
        }
        expected.try_push(Ext4Name::new(b"n-300")?)?;
        assert_eq!(actual, expected);
        Ok(())
    }
}
