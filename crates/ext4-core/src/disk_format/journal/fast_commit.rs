//! Delta-log framing establishes only a committed boundary, never metadata-write authority.
//!
//! Each TLV fits in one journal block. HEAD selects the expected JBD2 transaction; a TAIL
//! authenticates its preceding records with CRC32C seeded at zero. Its checksum and trailing
//! padding are excluded. CRC accumulation restarts after each tail. Bytes beyond the last valid
//! tail have no recovery authority; consumers must authenticate their reread before using data.
use super::{BlockSize, JournalSequence, crc32c, disk_offset, le_u16, le_u32};
use crate::disk_format::{
    extent::{Extent, LogicalBlock, parse_extent},
    inode::InodeId,
    inode::record::{INODE_GENERATION_OFFSET, INODE_LINKS_COUNT_OFFSET},
    name::Ext4Name,
};
use crate::memory;
use crate::memory::FallibleVec;

use crate::{Error, Result};
use alloc::vec::Vec;

mod write;
pub(crate) use write::DeltaBatch;

/// Context-free wire interpretation, independent of inode allocation and mutation permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
enum Tag {
    /// Logical-to-physical extent assignment, wire opcode 1.
    AddRange = 1,
    /// Logical interval removal, wire opcode 2.
    RemoveRange = 2,
    /// New inode and namespace initialization, wire opcode 3.
    Create = 3,
    /// Existing inode binding without a link-count increment, wire opcode 4.
    Link = 4,
    /// Conditional binding removal, wire opcode 5.
    Unlink = 5,
    /// Inode metadata prefix whose extent root is interpreted separately, wire opcode 6.
    Inode = 6,
    /// Block-filling bytes included in the running checksum, wire opcode 7.
    Padding = 7,
    /// Commit TID and checksum followed by excluded padding, wire opcode 8.
    Tail = 8,
    /// Required feature mask and full-journal TID, wire opcode 9.
    Head = 9,
}
impl Tag {
    /// The fixed opcode and value-length contract is shared by authentication and decoding.
    /// # Errors
    /// Rejects unknown opcodes and structurally invalid values before any payload interpretation.
    fn parse(raw: u16, length: usize) -> Result<Self> {
        let candidates = [
            Self::AddRange,
            Self::RemoveRange,
            Self::Create,
            Self::Link,
            Self::Unlink,
            Self::Inode,
            Self::Padding,
            Self::Tail,
            Self::Head,
        ];
        let tag = candidates
            .into_iter()
            .find(|tag| tag.code() == raw)
            .ok_or(Error::JournalCorrupt)?;
        let valid = match tag {
            Self::AddRange => length == 16,
            Self::RemoveRange => length == 12,
            Self::Create | Self::Link | Self::Unlink => (9..=263).contains(&length),
            Self::Inode => length >= 132,
            Self::Padding => true,
            Self::Tail => length >= 8,
            Self::Head => length == 8,
        };
        valid.then_some(tag).ok_or(Error::JournalCorrupt)
    }

    /// Discriminants are the little-endian tag numbers, shared with the writer.
    #[expect(
        clippy::as_conversions,
        reason = "Tag has a u16 representation with explicit ext4 wire discriminants"
    )]
    const fn code(self) -> u16 {
        self as u16
    }
    /// Framing and padding do not count toward semantic replay allocation.
    const fn is_delta(self) -> bool {
        matches!(
            self,
            Self::AddRange
                | Self::RemoveRange
                | Self::Create
                | Self::Link
                | Self::Unlink
                | Self::Inode
        )
    }
}

/// An immutable borrowed record cannot cross its block or outlive the returned transfer buffer.
struct Tlv<'a> {
    /// Validated opcode and value-width relation.
    tag: Tag,
    /// Header and complete value used by the running CRC.
    encoded: &'a [u8],
    /// Bounded little-endian value excluding its header.
    value: &'a [u8],
    /// Next record position within this same block.
    end: usize,
}
impl<'a> Tlv<'a> {
    /// Establishes the header/value bounds together, without copying or allocation.
    /// # Errors
    /// Rejects truncation, unknown tags and values that cross the block boundary.
    fn read(block: &'a [u8], offset: usize) -> Result<Self> {
        let remaining = block.get(offset..).ok_or(Error::JournalCorrupt)?;
        let length = usize::from(le_u16(remaining, disk_offset(2))?);
        let tag = Tag::parse(le_u16(remaining, disk_offset(0))?, length)?;
        let width = 4_usize
            .checked_add(length)
            .ok_or(Error::ArithmeticOverflow)?;
        let encoded = remaining.get(..width).ok_or(Error::JournalCorrupt)?;
        Ok(Self {
            tag,
            encoded,
            value: encoded.get(4..).ok_or(Error::JournalCorrupt)?,
            end: offset.checked_add(width).ok_or(Error::ArithmeticOverflow)?,
        })
    }
}

/// Half-open file-block range; an exclusive endpoint may be exactly one past the u32 domain.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LogicalRange {
    /// File-relative start, never a physical filesystem block.
    first: LogicalBlock,
    /// Exclusive logical block coordinate, including the one-past boundary.
    end: u64,
}
impl LogicalRange {
    /// Retains only the logical coordinate domain of an extent, validating its exclusive bound.
    /// # Errors
    /// Rejects an extent crossing the file-address domain even when its physical fields fit.
    pub(crate) fn from_extent(extent: Extent) -> Result<Self> {
        Self::new(extent.logical_start().as_u32(), extent.len().as_u32())
    }
    /// Inclusive file-relative block coordinate.
    pub(crate) const fn first(self) -> LogicalBlock {
        self.first
    }
    /// Exclusive logical boundary, which can be one past the u32 address domain.
    pub(crate) const fn end(self) -> u64 {
        self.end
    }
    /// Establishes nonempty checked range arithmetic at the wire boundary.
    /// # Errors
    /// Rejects zero length or a range beyond the complete logical block address domain.
    pub(crate) fn new(first: u32, length: u32) -> Result<Self> {
        let end = u64::from(first)
            .checked_add(u64::from(length))
            .ok_or(Error::JournalCorrupt)?;
        if length == 0 || end > 1_u64 << 32 {
            return Err(Error::JournalCorrupt);
        }
        Ok(Self {
            first: LogicalBlock::from_u32(first),
            end,
        })
    }
}
/// Create includes inode/directory initialization; linking and unlinking existing identities do not.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NamespaceChange {
    /// Includes allocation and directory initialization as well as the final binding.
    Create,
    /// Establishes a binding; inode link counts come from the final inode postimage.
    Link,
    /// Removes the name only when its existing target is the recorded inode.
    Unlink,
}

/// Decoded delta operands still require filesystem-specific admission before metadata editing.
#[derive(Debug)]
pub(crate) enum ParsedDelta {
    /// Assigns an initialized or unwritten extent to a logical range.
    AddRange {
        /// Target identity, independent of physical block numbers.
        inode: InodeId,
        /// Checked extent-format coordinates.
        extent: Extent,
    },
    /// Removes mappings without interpreting length as a physical address.
    RemoveRange {
        /// Target inode.
        inode: InodeId,
        /// Complete checked file-relative range.
        range: LogicalRange,
    },
    /// Enforces a directory-entry postcondition; replay must restore final link counts separately.
    Namespace {
        /// Exact semantic postcondition, including creation initialization.
        change: NamespaceChange,
        /// Parent inode identity.
        parent: InodeId,
        /// Recorded target for links and conditional unlink.
        inode: InodeId,
        /// Opaque on-disk name, interpreted under the parent's actual policy.
        name: Ext4Name,
    },
    /// Partial raw inode image; layout, flags, allocation and checksum admission remain separate.
    Inode {
        /// Stable target identity.
        inode: InodeId,
        /// At least the base inode width, bounded by its single TLV.
        encoded: Vec<u8>,
    },
    /// A name was removed from a directory whose inode number now belongs to another object. Only
    /// the target's remaining references are still in question.
    Orphaned {
        /// Identity that lost a name.
        inode: InodeId,
    },
}
impl ParsedDelta {
    /// Inode that lost a name through this record.
    pub(crate) const fn removed(&self) -> Option<InodeId> {
        match self {
            Self::Namespace {
                change: NamespaceChange::Unlink,
                inode,
                ..
            }
            | Self::Orphaned { inode } => Some(*inode),
            Self::Namespace { .. }
            | Self::AddRange { .. }
            | Self::RemoveRange { .. }
            | Self::Inode { .. } => None,
        }
    }

    /// Decodes only semantic records after their complete TLV bounds have been established.
    /// # Errors
    /// Rejects zero inode identities, invalid extents/ranges and allocation failure.
    fn decode(record: &Tlv<'_>) -> Result<Option<Self>> {
        let value = record.value;
        let inode = |offset| InodeId::try_from(le_u32(value, disk_offset(offset))?);
        Ok(Some(match record.tag {
            Tag::AddRange => Self::AddRange {
                inode: inode(0)?,
                extent: parse_extent(value, 4)?,
            },
            Tag::RemoveRange => Self::RemoveRange {
                inode: inode(0)?,
                range: LogicalRange::new(
                    le_u32(value, disk_offset(4))?,
                    le_u32(value, disk_offset(8))?,
                )?,
            },
            Tag::Create | Tag::Link | Tag::Unlink => Self::Namespace {
                change: match record.tag {
                    Tag::Create => NamespaceChange::Create,
                    Tag::Link => NamespaceChange::Link,
                    _ => NamespaceChange::Unlink,
                },
                parent: inode(0)?,
                inode: inode(4)?,
                name: Ext4Name::from_disk(value.get(8..).ok_or(Error::JournalCorrupt)?)?,
            },
            Tag::Inode => Self::Inode {
                inode: inode(0)?,
                encoded: memory::copied_slice(value.get(4..).ok_or(Error::JournalCorrupt)?)?,
            },
            Tag::Padding | Tag::Head | Tag::Tail => return Ok(None),
        }))
    }
}

/// The object that holds an inode number when the log ends.
struct FinalObject {
    /// Number that later records name without a generation.
    inode: InodeId,
    /// Logged creation of this object. Linux logs none for a file that starts without a name.
    creation: Option<Creation>,
    /// Records before this index describe earlier objects that used the same number.
    first: usize,
}

/// Where a creation record places the first name of its object.
struct Creation {
    /// Directory that received the name.
    parent: InodeId,
    /// Index of the creation record.
    position: usize,
}

/// Index from which records naming `inode` describe the object that finally owns the number.
fn final_object_start(objects: &[FinalObject], inode: InodeId) -> usize {
    objects
        .iter()
        .find(|object| object.inode == inode)
        .map_or(0, |object| object.first)
}

/// Index after the first record from `from` up to `end` that removes a name of `inode`.
fn after_removal(
    records: &[ParsedDelta],
    inode: InodeId,
    from: usize,
    end: usize,
) -> Option<usize> {
    records
        .iter()
        .enumerate()
        .take(end)
        .skip(from)
        .find(|(_, record)| record.removed() == Some(inode))
        .map(|(position, _)| position.saturating_add(1))
}

/// Finds the last creation of `inode`, and the start of the created object's records.
fn last_creation(records: &[ParsedDelta], inode: InodeId) -> Option<(Creation, usize)> {
    let (position, parent) = records
        .iter()
        .enumerate()
        .rev()
        .find_map(|(position, record)| match record {
            ParsedDelta::Namespace {
                change: NamespaceChange::Create,
                parent,
                inode: created,
                ..
            } if *created == inode => Some((position, *parent)),
            _ => None,
        })?;
    let first = records
        .iter()
        .take(position)
        .rposition(|record| record.removed() == Some(inode))
        .map_or(0, |removal| removal.saturating_add(1));
    Some((Creation { parent, position }, first))
}

/// Separates two objects by the generations in their inode images.
///
/// An image without links belongs to an object that ends without further records once its last
/// handle closes. Any other object has to lose a name first. Without that removal the images
/// contradict each other, and they all stay for replay to refuse.
/// # Errors
/// Returns an image shorter than the fields that it must carry.
fn start_after_earlier_generation(records: &[ParsedDelta], inode: InodeId) -> Result<usize> {
    let mut owner = None;
    let mut next = records.len();
    for (position, record) in records.iter().enumerate().rev() {
        let ParsedDelta::Inode { inode: id, encoded } = record else {
            continue;
        };
        if *id != inode {
            continue;
        }
        let generation = le_u32(encoded, disk_offset(INODE_GENERATION_OFFSET))?;
        if *owner.get_or_insert(generation) == generation {
            next = position;
            continue;
        }
        // Only the creation that an image introduces follows it under the same object.
        let end = records
            .iter()
            .take(next)
            .skip(position)
            .position(|record| {
                matches!(record, ParsedDelta::Namespace { change: NamespaceChange::Create, inode: created, .. } if *created == inode)
            })
            .map_or(position, |creation| position.saturating_add(creation))
            .saturating_add(1);
        return Ok(
            if le_u16(encoded, disk_offset(INODE_LINKS_COUNT_OFFSET))? == 0 {
                end
            } else {
                after_removal(records, inode, end, next).unwrap_or(0)
            },
        );
    }
    Ok(0)
}

/// Separates a removed directory from the file that took its number. Directories are never linked,
/// so a number that held names and is linked later changed its owner in between.
fn start_after_earlier_directory(records: &[ParsedDelta], inode: InodeId) -> usize {
    let linked = records.iter().position(|record| {
        matches!(record, ParsedDelta::Namespace { change: NamespaceChange::Link, inode: target, .. } if *target == inode)
    });
    linked
        .and_then(|linked| {
            let held = records.iter().take(linked).rposition(|record| {
                matches!(record, ParsedDelta::Namespace { parent, .. } if *parent == inode)
            })?;
            after_removal(records, inode, held, linked)
        })
        .unwrap_or(0)
}

/// Whether the name that the record at `position` gives an inode is still there at the end of the log.
fn gives_lasting_name(records: &[ParsedDelta], position: usize) -> bool {
    let Some(ParsedDelta::Namespace {
        change: NamespaceChange::Create | NamespaceChange::Link,
        parent,
        inode,
        name,
    }) = records.get(position)
    else {
        return false;
    };
    !records.iter().skip(position).any(|later| {
        matches!(later, ParsedDelta::Namespace { change: NamespaceChange::Unlink, parent: from, inode: removed, name: old } if from == parent && removed == inode && old.bytes() == name.bytes())
    })
}

/// Drops links whose own name is removed again later in the log.
///
/// An inode that lost its last name and was closed is no longer logged, so such a link may have no
/// inode image to go with it. The removal stays as evidence that the inode lost a name.
/// # Errors
/// Returns an error when a scanned position no longer addresses a record.
fn retain_final_links(records: &mut Vec<ParsedDelta>) -> Result<()> {
    let mut position = 0_usize;
    while let Some(record) = records.get(position) {
        let link = matches!(
            record,
            ParsedDelta::Namespace {
                change: NamespaceChange::Link,
                ..
            }
        );
        if link && !gives_lasting_name(records, position) {
            let _undone = records.try_remove_at(position)?;
        } else {
            position = position.saturating_add(1);
        }
    }
    Ok(())
}

/// Reduces the log to the objects that own each inode number at its end.
///
/// Records carry inode numbers without generations. A number is allocated again only after its
/// object lost the last name and the last handle, so the evidence for a new owner is a removal before
/// a creation, an inode image of another generation, or a link to what was a directory. Removals
/// always survive, since they are the evidence that an object already on disk was retired.
/// # Errors
/// Returns malformed inode images or allocation failure for the object table.
fn retain_final_objects(records: &mut Vec<ParsedDelta>) -> Result<()> {
    let mut objects: Vec<FinalObject> = Vec::new();
    for record in records.iter() {
        let (ParsedDelta::Inode { inode, .. }
        | ParsedDelta::Namespace {
            change: NamespaceChange::Create | NamespaceChange::Link,
            inode,
            ..
        }) = record
        else {
            continue;
        };
        if objects.iter().any(|object| object.inode == *inode) {
            continue;
        }
        let (creation, created) = last_creation(records, *inode)
            .map_or((None, 0), |(creation, first)| (Some(creation), first));
        objects.try_push(FinalObject {
            inode: *inode,
            creation,
            first: created
                .max(start_after_earlier_generation(records, *inode)?)
                .max(start_after_earlier_directory(records, *inode)),
        })?;
    }
    // A superseded directory takes the creations inside it along. What was linked elsewhere before
    // stays, like a file that got its first name there. A directory cannot leave that way, so its own
    // contents are superseded too, at any depth.
    while let Some((index, creation)) =
        objects
            .iter()
            .enumerate()
            .find_map(|(index, object)| match &object.creation {
                Some(creation)
                    if object.first <= creation.position
                        && creation.position < final_object_start(&objects, creation.parent) =>
                {
                    Some((index, creation.position))
                }
                _ => None,
            })
    {
        let object = objects.get_mut(index).ok_or(Error::JournalCorrupt)?;
        object.creation = None;
        let inode = object.inode;
        if !records.iter().skip(creation).any(|record| {
            matches!(record, ParsedDelta::Namespace { change: NamespaceChange::Link, inode: linked, .. } if *linked == inode)
        }) {
            object.first = records.len();
        }
    }
    if objects.iter().all(|object| object.first == 0) {
        return Ok(());
    }
    let mut next = 0_usize;
    records.retain_mut(|record| {
        let position = next;
        next = next.saturating_add(1);
        let superseded = |inode| position < final_object_start(&objects, inode);
        match record {
            ParsedDelta::Namespace {
                change: NamespaceChange::Unlink,
                parent,
                inode,
                ..
            } => {
                if superseded(*parent) {
                    *record = ParsedDelta::Orphaned { inode: *inode };
                }
                true
            }
            ParsedDelta::Namespace { parent, inode, .. } => {
                !superseded(*parent) && !superseded(*inode)
            }
            ParsedDelta::AddRange { inode, .. }
            | ParsedDelta::RemoveRange { inode, .. }
            | ParsedDelta::Inode { inode, .. } => !superseded(*inode),
            ParsedDelta::Orphaned { .. } => true,
        }
    });
    Ok(())
}

/// All retained records have been decoded from the exact reread's authenticated complete prefix.
#[derive(Debug)]
pub(crate) struct DeltaProgram {
    /// Unique owned operands; there is no independent raw-byte cache.
    records: Vec<ParsedDelta>,
}
impl DeltaProgram {
    /// Borrows the exact authenticated operands while their unique recovery owner remains live.
    pub(crate) fn records(&self) -> &[ParsedDelta] {
        &self.records
    }

    /// Whether the log removed any name of this inode number.
    pub(crate) fn removes(&self, inode: InodeId) -> bool {
        self.records
            .iter()
            .any(|record| record.removed() == Some(inode))
    }

    /// Whether the inode gained a name that it still has at the end of the log.
    pub(crate) fn names(&self, target: InodeId) -> bool {
        self.records.iter().enumerate().any(|(position, record)| {
            matches!(record, ParsedDelta::Namespace { inode, .. } if *inode == target)
                && gives_lasting_name(&self.records, position)
        })
    }

    /// Directory of the name that brought an object into being: the one it was created with or, for
    /// an object whose creation is known to be `unlogged`, the first one it was linked to.
    pub(crate) fn first_parent(&self, target: InodeId, unlogged: bool) -> Option<InodeId> {
        let named = |wanted| {
            self.records.iter().find_map(|record| match record {
                ParsedDelta::Namespace {
                    change,
                    parent,
                    inode,
                    ..
                } if *change == wanted && *inode == target => Some(*parent),
                _ => None,
            })
        };
        named(NamespaceChange::Create)
            .or_else(|| unlogged.then(|| named(NamespaceChange::Link)).flatten())
    }

    /// Whether the log removed a name of an earlier object before it first named the one that now
    /// owns the number.
    pub(crate) fn replaces(&self, inode: InodeId) -> bool {
        self.records
            .iter()
            .find_map(|record| match record {
                ParsedDelta::Namespace {
                    change: NamespaceChange::Create | NamespaceChange::Link,
                    inode: named,
                    ..
                } if *named == inode => Some(false),
                _ => (record.removed() == Some(inode)).then_some(true),
            })
            .unwrap_or(false)
    }

    /// Last logged image of an inode. All images that remain for a number describe one object.
    /// # Errors
    /// Rejects images of different generations and returns truncated images.
    pub(crate) fn final_image(&self, target: InodeId) -> Result<Option<&[u8]>> {
        let mut last: Option<(u32, &[u8])> = None;
        for record in &self.records {
            let ParsedDelta::Inode { inode, encoded } = record else {
                continue;
            };
            if *inode != target {
                continue;
            }
            let generation = le_u32(encoded, disk_offset(INODE_GENERATION_OFFSET))?;
            if last.is_some_and(|(earlier, _)| earlier != generation) {
                return Err(Error::UnsupportedJournal);
            }
            last = Some((generation, encoded));
        }
        Ok(last.map(|(_, encoded)| encoded))
    }
}

/// Owns the second pass without issuing writes or borrowing a lower transfer across completion.
#[derive(Debug)]
pub(super) struct ProgramDecoder {
    /// First-pass bounds are resource observations, not a substitute for reread authentication.
    expected: AuthenticatedPrefix,
    /// Sole stream position and CRC source for the second pass.
    authentication: FrameAuthenticator,
    /// Fallibly reserved before reading operands; changed record counts cannot grow the reservation.
    records: Vec<ParsedDelta>,
}
impl ProgramDecoder {
    /// Reserves the exact authenticated operand count before any replay effect.
    /// # Errors
    /// Returns allocation or coordinate-width failure.
    pub(super) fn new(
        tid: JournalSequence,
        size: BlockSize,
        expected: AuthenticatedPrefix,
    ) -> Result<Self> {
        let mut records = Vec::new();
        records
            .try_reserve_exact(expected.records)
            .map_err(|_| Error::OutOfMemory)?;
        Ok(Self {
            expected,
            authentication: FrameAuthenticator::new(tid, size)?,
            records,
        })
    }
    /// Byte coordinates are converted to a zero-based area index only at this checked boundary.
    /// # Errors
    /// Rejects index overflow or a stream position not aligned to its fixed block width.
    pub(super) fn next_block_index(&self) -> Result<u32> {
        let unit = u64::try_from(self.authentication.block_bytes)
            .map_err(|_| Error::ArithmeticOverflow)?;
        if !self.authentication.consumed.is_multiple_of(unit) {
            return Err(Error::JournalCorrupt);
        }
        u32::try_from(
            self.authentication
                .consumed
                .checked_div(unit)
                .ok_or(Error::JournalCorrupt)?,
        )
        .map_err(|_| Error::JournalCorrupt)
    }
    /// Copies only bounded semantic operands and verifies the exact reread before yielding a program.
    /// # Errors
    /// Rejects changed framing/checksums, invalid operands, exceeded reservation or allocation failure.
    pub(super) fn accept(&mut self, block: &[u8]) -> Result<bool> {
        let remaining = self
            .expected
            .end
            .checked_sub(self.authentication.consumed)
            .ok_or(Error::JournalCorrupt)?;
        if remaining == 0 || block.len() != self.authentication.block_bytes {
            return Err(Error::JournalCorrupt);
        }
        let limit = block
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let mut offset = 0_usize;
        while offset.checked_add(4).is_some_and(|end| end <= limit) {
            let record = Tlv::read(block, offset)?;
            if record.end > limit {
                return Err(Error::JournalCorrupt);
            }
            if let Some(delta) = ParsedDelta::decode(&record)? {
                self.records
                    .push_within_capacity(delta)
                    .map_err(|_delta| Error::JournalCorrupt)?;
            }
            offset = record.end;
        }
        let step = self.authentication.inspect(block)?;
        let done = self.authentication.consumed >= self.expected.end;
        if (!done && matches!(step, ScanStep::Finished(_)))
            || (done && self.authentication.finish() != Some(self.expected))
        {
            return Err(Error::ChecksumMismatch);
        }
        Ok(done)
    }
    /// The complete immutable program exists only after reread authentication and bounded decoding.
    /// # Errors
    /// Rejects partial input, changed commitment, a record-count mismatch or allocation failure.
    pub(super) fn finish(mut self) -> Result<DeltaProgram> {
        if self.authentication.consumed < self.expected.end
            || self.authentication.finish() != Some(self.expected)
            || self.records.len() != self.expected.records
        {
            return Err(Error::JournalCorrupt);
        }
        retain_final_links(&mut self.records)?;
        retain_final_objects(&mut self.records)?;
        Ok(DeltaProgram {
            records: self.records,
        })
    }
}

/// Complete authenticated prefix observed during a write-free scan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AuthenticatedPrefix {
    /// First byte beyond the final complete tail, relative to the delta area's first block.
    pub(super) end: u64,
    /// Number of semantic records before that boundary, excluding framing and padding.
    pub(super) records: usize,
}

/// A block scan either needs another block or has stopped at an uncommitted or stale suffix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ScanStep {
    /// The declared area bounds how many further blocks may be supplied.
    Continue,
    /// Only this prefix may supply records; absence means no complete delta commit exists.
    Finished(Option<AuthenticatedPrefix>),
}

/// Framing state cannot accept payload before a matching initial HEAD or after termination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Framing {
    /// The first block must begin with HEAD; other contents belong to stale or unused space.
    Initial,
    /// The next tail authenticates the running CRC, including its own header and TID.
    Records(u32),
    /// No subsequent block may be mixed into this scan.
    Ended,
}

/// Allocation-free authentication state; retained counters are bounded by the physical log area.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct FrameAuthenticator {
    /// Full-journal scan establishes the only transaction whose deltas may follow it.
    expected: JournalSequence,
    /// Exact block width admitted by journal geometry.
    block_bytes: usize,
    /// Stream position before the next complete block.
    consumed: u64,
    /// Number of semantic records observed, including any uncommitted suffix.
    records: usize,
    /// Last complete tail, independent of the currently uncommitted suffix.
    committed: Option<AuthenticatedPrefix>,
    /// HEAD/CRC/termination protocol, without a separate readiness flag.
    framing: Framing,
}
impl FrameAuthenticator {
    /// Starts a fresh bounded stream from its first reserved block.
    /// # Errors
    /// Rejects an unrepresentable block width.
    pub(super) fn new(expected: JournalSequence, block_size: BlockSize) -> Result<Self> {
        Ok(Self {
            expected,
            block_bytes: usize::try_from(block_size.bytes())
                .map_err(|_| Error::ArithmeticOverflow)?,
            consumed: 0,
            records: 0,
            committed: None,
            framing: Framing::Initial,
        })
    }
    /// A complete declared area can end with an uncommitted suffix.
    pub(super) const fn finish(self) -> Option<AuthenticatedPrefix> {
        self.committed
    }

    /// Ends admission of more input while retaining only previously authenticated records.
    fn stop(&mut self) -> ScanStep {
        self.framing = Framing::Ended;
        ScanStep::Finished(self.committed)
    }

    /// Authenticates one complete block without retaining pointers or allocating payload storage.
    /// # Errors
    /// Rejects transfer/state mismatch, unknown HEAD features, a bad first committed checksum or
    /// counter overflow. An incomplete suffix cannot extend an earlier committed prefix.
    pub(super) fn inspect(&mut self, block: &[u8]) -> Result<ScanStep> {
        if block.len() != self.block_bytes || self.framing == Framing::Ended {
            return Err(Error::JournalCorrupt);
        }
        let block_start = self.consumed;
        self.consumed = self
            .consumed
            .checked_add(u64::try_from(block.len()).map_err(|_| Error::ArithmeticOverflow)?)
            .ok_or(Error::ArithmeticOverflow)?;
        if self.framing == Framing::Initial
            && !Tlv::read(block, 0).is_ok_and(|record| record.tag == Tag::Head)
        {
            return Ok(self.stop());
        }
        let mut offset = 0_usize;
        while offset.checked_add(4).is_some_and(|end| end <= block.len()) {
            let record = match Tlv::read(block, offset) {
                Ok(record) => record,
                Err(_error) => return Ok(self.stop()),
            };
            let tag = record.tag;
            let value = record.value;
            let end = record.end;
            let mut crc = match self.framing {
                Framing::Initial => 0,
                Framing::Records(crc) => crc,
                Framing::Ended => return Err(Error::JournalCorrupt),
            };
            if tag == Tag::Head {
                if le_u32(value, disk_offset(0))? != 0 {
                    return Err(Error::UnsupportedJournal);
                }
                if le_u32(value, disk_offset(4))? != self.expected.get() {
                    return Ok(self.stop());
                }
            }
            if tag == Tag::Tail {
                crc = crc32c(crc, record.encoded.get(..8).ok_or(Error::JournalCorrupt)?);
                if le_u32(value, disk_offset(0))? != self.expected.get()
                    || le_u32(value, disk_offset(4))? != crc
                {
                    return if self.committed.is_some() {
                        Ok(self.stop())
                    } else {
                        Err(Error::ChecksumMismatch)
                    };
                }
                self.committed = Some(AuthenticatedPrefix {
                    end: block_start
                        .checked_add(u64::try_from(end).map_err(|_| Error::ArithmeticOverflow)?)
                        .ok_or(Error::ArithmeticOverflow)?,
                    records: self.records,
                });
                self.framing = Framing::Records(0);
            } else {
                crc = crc32c(crc, record.encoded);
                self.framing = Framing::Records(crc);
                if tag.is_delta() {
                    self.records = self
                        .records
                        .checked_add(1)
                        .ok_or(Error::ArithmeticOverflow)?;
                }
            }
            offset = end;
        }
        Ok(ScanStep::Continue)
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::*;
    /// Independent wire vector: HEAD, LINK(parent=2, inode=12, name=x), padded TAIL.
    /// CRC32C values were calculated by a separate bitwise polynomial implementation.
    fn first_block() -> [u8; 4096] {
        let mut block = [0; 4096];
        for (target, value) in block.iter_mut().zip([
            9, 0, 8, 0, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 4, 0, 9, 0, 2, 0, 0, 0, 12, 0, 0, 0,
            b'x', 8, 0, 0xe3, 0x0f, 0x78, 0x56, 0x34, 0x12, 0x9b, 0xeb, 0x88, 0xf9,
        ]) {
            *target = value;
        }
        block
    }
    /// Another independently checksummed batch starts without repeating HEAD.
    fn second_block() -> [u8; 4096] {
        let mut block = [0; 4096];
        for (target, value) in block.iter_mut().zip([
            5, 0, 9, 0, 2, 0, 0, 0, 12, 0, 0, 0, b'x', 8, 0, 0xef, 0x0f, 0x78, 0x56, 0x34, 0x12, 2,
            0xd6, 0x27, 0xf6,
        ]) {
            *target = value;
        }
        block
    }
    #[test]
    fn independent_all_opcode_vector_retains_typed_operands() {
        let result = (|| -> Result<()> {
            let size = BlockSize::from_superblock_log(0)?;
            let tid = JournalSequence::new(0x1234_5678);
            let mut block = [0; 1024];
            let head = [9, 0, 8, 0, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12];
            let add = [
                1, 0, 16, 0, 12, 0, 0, 0, 0xfe, 0xff, 0xff, 0xff, 1, 0x80, 0xff, 0xff, 0xfe, 0xff,
                0xff, 0xff,
            ];
            let del = [2, 0, 12, 0, 12, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0];
            let names = [
                3, 0, 9, 0, 2, 0, 0, 0, 12, 0, 0, 0, b'x', 4, 0, 9, 0, 2, 0, 0, 0, 12, 0, 0, 0,
                b'x', 5, 0, 9, 0, 2, 0, 0, 0, 12, 0, 0, 0, b'y',
            ];
            let inode = [6, 0, 132, 0, 12, 0, 0, 0];
            for (start, bytes) in [
                (0_usize, head.as_slice()),
                (12, add.as_slice()),
                (32, del.as_slice()),
                (48, names.as_slice()),
                (87, inode.as_slice()),
                (223, [8, 0, 0x1d, 3, 0x78, 0x56, 0x34, 0x12].as_slice()),
                (231, &0x72ca03f7_u32.to_le_bytes()),
            ] {
                let end = start
                    .checked_add(bytes.len())
                    .ok_or(Error::ArithmeticOverflow)?;
                memory::copy_exact(
                    block.get_mut(start..end).ok_or(Error::JournalCorrupt)?,
                    bytes,
                )?;
            }
            let mut decoder = ProgramDecoder::new(
                tid,
                size,
                AuthenticatedPrefix {
                    end: 1024,
                    records: 6,
                },
            )?;
            assert!(decoder.accept(&block)?);
            let program = decoder.finish()?;
            let [
                ParsedDelta::AddRange { inode, extent },
                ParsedDelta::RemoveRange { range, .. },
                ParsedDelta::Namespace {
                    change: NamespaceChange::Create,
                    ..
                },
                ParsedDelta::Namespace {
                    change: NamespaceChange::Link,
                    ..
                },
                ParsedDelta::Namespace {
                    change: NamespaceChange::Unlink,
                    ..
                },
                ParsedDelta::Inode { encoded, .. },
            ] = program.records()
            else {
                return Err(Error::JournalCorrupt);
            };
            assert_eq!(inode.as_u32(), 12);
            assert_eq!(extent.logical_start().as_u32(), 0xffff_fffe);
            assert_eq!(extent.physical_start().get(), 0xffff_ffff_fffe);
            assert_eq!(extent.len().as_u16(), 1);
            assert_eq!(
                extent.initialization(),
                crate::disk_format::extent::ExtentInitialization::Uninitialized
            );
            assert_eq!(range.first.as_u32(), u32::MAX);
            assert_eq!(range.end, 1_u64 << 32);
            assert_eq!(encoded.len(), 128);
            assert!(matches!(
                LogicalRange::new(u32::MAX, 2),
                Err(Error::JournalCorrupt)
            ));
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn multi_block_padding_has_an_independent_crc() {
        let result = (|| -> Result<()> {
            let size = BlockSize::from_superblock_log(0)?;
            let tid = JournalSequence::new(0x1234_5678);
            let mut first = [0_u8; 1024];
            let mut second = [0_u8; 1024];
            let head = [9, 0, 8, 0, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12];
            let inode = [6, 0, 132, 0, 12, 0, 0, 0];
            memory::copy_exact(first.get_mut(..12).ok_or(Error::JournalCorrupt)?, &head)?;
            for offset in [12, 148, 284, 420, 556, 692, 828] {
                let span = first.get_mut(offset..).and_then(|bytes| bytes.get_mut(..8));
                memory::copy_exact(span.ok_or(Error::JournalCorrupt)?, &inode)?;
            }
            memory::copy_exact(
                first.get_mut(964..968).ok_or(Error::JournalCorrupt)?,
                &[7, 0, 56, 0],
            )?;
            memory::copy_exact(second.get_mut(..8).ok_or(Error::JournalCorrupt)?, &inode)?;
            memory::copy_exact(
                second.get_mut(136..148).ok_or(Error::JournalCorrupt)?,
                &[
                    8, 0, 0x74, 0x03, 0x78, 0x56, 0x34, 0x12, 0xcf, 0x5a, 0x75, 0x76,
                ],
            )?;
            let mut decoder = ProgramDecoder::new(
                tid,
                size,
                AuthenticatedPrefix {
                    end: 2048,
                    records: 8,
                },
            )?;
            assert!(!decoder.accept(&first)?);
            assert!(decoder.accept(&second)?);
            assert_eq!(decoder.finish()?.records().len(), 8);
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn independent_batch_reauthenticates_reread() {
        let result = (|| -> Result<()> {
            let size = BlockSize::from_superblock_log(2)?;
            let tid = JournalSequence::new(0x1234_5678);
            let prefix = AuthenticatedPrefix {
                end: 4096,
                records: 1,
            };
            let mut decoder = ProgramDecoder::new(tid, size, prefix)?;
            assert!(decoder.accept(&first_block())?);
            let program = decoder.finish()?;
            assert!(
                matches!(program.records(), [ParsedDelta::Namespace { change: NamespaceChange::Link, parent, inode, name }] if parent.as_u32() == 2 && inode.as_u32() == 12 && name.bytes() == b"x")
            );
            let mut changed = first_block();
            changed[24] = b'y';
            assert!(matches!(
                ProgramDecoder::new(tid, size, prefix)?.accept(&changed),
                Err(Error::ChecksumMismatch)
            ));
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn second_pass_stops_at_a_midblock_authenticated_boundary() {
        let result = (|| -> Result<()> {
            let mut block = first_block();
            // TAIL value length 8 instead of block padding; independently calculated CRC below.
            block[27] = 8;
            block[28] = 0;
            memory::copy_exact(
                block.get_mut(33..37).ok_or(Error::JournalCorrupt)?,
                &0x57db_c73b_u32.to_le_bytes(),
            )?;
            let mut scan = FrameAuthenticator::new(
                JournalSequence::new(0x1234_5678),
                BlockSize::from_superblock_log(2)?,
            )?;
            scan.inspect(&block)?;
            let prefix = scan.finish().ok_or(Error::JournalCorrupt)?;
            assert_eq!(prefix.end, 37);
            let mut decoder = ProgramDecoder::new(
                JournalSequence::new(0x1234_5678),
                BlockSize::from_superblock_log(2)?,
                prefix,
            )?;
            assert!(decoder.accept(&block)?);
            assert_eq!(decoder.finish()?.records().len(), 1);
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn independent_complete_batches_preserve_only_the_committed_prefix() {
        let result = (|| -> Result<()> {
            let mut scan = FrameAuthenticator::new(
                JournalSequence::new(0x1234_5678),
                BlockSize::from_superblock_log(2)?,
            )?;
            let mut first = first_block();
            first[4095] = 0xa5; // TAIL padding is outside its authenticated content.
            assert_eq!(scan.inspect(&first)?, ScanStep::Continue);
            assert_eq!(
                scan.finish(),
                Some(AuthenticatedPrefix {
                    end: 4096,
                    records: 1
                })
            );
            assert_eq!(scan.inspect(&second_block())?, ScanStep::Continue);
            let committed = Some(AuthenticatedPrefix {
                end: 8192,
                records: 2,
            });
            assert_eq!(scan.finish(), committed);
            assert_eq!(scan.inspect(&[0; 4096])?, ScanStep::Finished(committed));
            assert_eq!(scan.inspect(&first), Err(Error::JournalCorrupt));
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }
    #[test]
    fn torn_or_stale_suffix_never_acquires_recovery_authority() {
        let result = (|| -> Result<()> {
            let size = BlockSize::from_superblock_log(2)?;
            let expected = JournalSequence::new(0x1234_5678);
            let mut corrupt = first_block();
            corrupt[24] = b'y';
            assert_eq!(
                FrameAuthenticator::new(expected, size)?.inspect(&corrupt),
                Err(Error::ChecksumMismatch)
            );
            let mut scan = FrameAuthenticator::new(expected, size)?;
            scan.inspect(&first_block())?;
            let mut second = second_block();
            second[21] ^= 1;
            assert_eq!(
                scan.inspect(&second)?,
                ScanStep::Finished(Some(AuthenticatedPrefix {
                    end: 4096,
                    records: 1
                }))
            );
            assert_eq!(
                FrameAuthenticator::new(JournalSequence::new(0), size)?.inspect(&first_block())?,
                ScanStep::Finished(None)
            );
            let mut unknown = first_block();
            unknown[4] = 1;
            assert_eq!(
                FrameAuthenticator::new(expected, size)?.inspect(&unknown),
                Err(Error::UnsupportedJournal)
            );
            let mut torn = first_block();
            torn[25] = 0;
            torn[26] = 0;
            assert_eq!(
                FrameAuthenticator::new(expected, size)?.inspect(&torn)?,
                ScanStep::Finished(None)
            );
            let mut overrun = first_block();
            overrun[14] = 0xff;
            overrun[15] = 0xff;
            assert_eq!(
                FrameAuthenticator::new(expected, size)?.inspect(&overrun)?,
                ScanStep::Finished(None)
            );
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }
}
