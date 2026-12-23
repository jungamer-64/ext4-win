//! Internal ext4 quota files use the vfsv1 quota format independently of the ext4 block size.

use super::inode::{Ext4Gid, Ext4Uid};
use crate::disk::block::ByteOffset;
use crate::disk::endian::{DiskOffset, le_u16, le_u32, le_u64, put_fixed, put_le_u16, put_le_u32};
use crate::{Error, Result};
use core::num::NonZeroU64;

/// Signed change within the quota byte and inode domains. A transaction folds all changes
/// to a subject before checking its limits, including simultaneous releases and charges.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct QuotaDelta {
    /// Difference in charged bytes.
    space: i128,
    /// Difference in charged inode units.
    inodes: i128,
}

impl QuotaDelta {
    /// Translates the predecessor and successor measurements without narrowing either counter.
    pub(crate) fn between(
        before: (QuotaBytes, QuotaInodes),
        after: (QuotaBytes, QuotaInodes),
    ) -> Self {
        // Both counters fit in u64 and the signed difference fits in i128.
        Self {
            space: i128::from(after.0.as_u64()).saturating_sub(i128::from(before.0.as_u64())),
            inodes: i128::from(after.1.as_u64()).saturating_sub(i128::from(before.1.as_u64())),
        }
    }

    /// Combines deltas before admission against the subject's record.
    /// # Errors
    /// Returns an overflow when the total cannot be represented.
    pub(crate) fn combine(self, other: Self) -> Result<Self> {
        Ok(Self {
            space: self
                .space
                .checked_add(other.space)
                .ok_or(Error::ArithmeticOverflow)?,
            inodes: self
                .inodes
                .checked_add(other.inodes)
                .ok_or(Error::ArithmeticOverflow)?,
        })
    }

    /// A net zero change requires no tree access.
    pub(crate) const fn is_zero(self) -> bool {
        self.space == 0 && self.inodes == 0
    }
}

/// Project identity stored in an ext4 inode; project zero is a valid accounting subject.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ext4ProjectId(u32);

impl Ext4ProjectId {
    /// Default assignment when a parent directory does not inherit its project.
    pub const DEFAULT_PROJECT: Self = Self(0);

    /// Constructs a project identity from its on-disk representation.
    #[must_use]
    pub const fn from_u32(value: u32) -> Self {
        Self(value)
    }

    /// Numeric identity used at format and administrative boundaries.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

/// An inode's ext4 project membership and directory inheritance policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectAttributes {
    /// Project charged for this inode when project quotas are active.
    pub id: Ext4ProjectId,
    /// New children inherit this project's ID; existing children retain their assignments.
    pub inherit: bool,
}

/// Change to either project field of one inode, leaving an absent field as it is.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProjectEdit {
    /// Replacement project.
    pub id: Option<Ext4ProjectId>,
    /// Whether new children take the directory's project.
    pub inherit: Option<bool>,
}

impl ProjectEdit {
    /// Completes the edit from the current assignment.
    pub(crate) fn apply(self, current: ProjectAttributes) -> ProjectAttributes {
        ProjectAttributes {
            id: self.id.unwrap_or(current.id),
            inherit: self.inherit.unwrap_or(current.inherit),
        }
    }
}

/// Independent accounting domains, each backed by its own internal inode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaKind {
    /// Inode owners.
    User,
    /// Inode owning groups.
    Group,
    /// Inode project assignments.
    Project,
}

impl QuotaKind {
    /// Interprets a number within this accounting domain.
    #[must_use]
    pub const fn subject(self, id: u32) -> QuotaSubject {
        match self {
            Self::User => QuotaSubject::User(Ext4Uid::from_u32(id)),
            Self::Group => QuotaSubject::Group(Ext4Gid::from_u32(id)),
            Self::Project => QuotaSubject::Project(Ext4ProjectId::from_u32(id)),
        }
    }
}

/// Identity within one quota tree; the same number in another tree names a different subject.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaSubject {
    /// A UID in the user tree.
    User(Ext4Uid),
    /// A GID in the group tree.
    Group(Ext4Gid),
    /// A project ID in the project tree.
    Project(Ext4ProjectId),
}

impl QuotaSubject {
    /// The internal file holding this subject's record.
    #[must_use]
    pub const fn kind(self) -> QuotaKind {
        match self {
            Self::User(_) => QuotaKind::User,
            Self::Group(_) => QuotaKind::Group,
            Self::Project(_) => QuotaKind::Project,
        }
    }

    /// The numeric identity within the selected accounting domain.
    #[must_use]
    pub const fn id(self) -> u32 {
        match self {
            Self::User(uid) => uid.as_u32(),
            Self::Group(gid) => gid.as_u32(),
            Self::Project(project) => project.as_u32(),
        }
    }
}

/// Disk-space quota limit counted in 1 KiB units, independent of allocation geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuotaBlocks(u64);

impl QuotaBlocks {
    /// Creates a finite limit in 1 KiB quota blocks.
    #[must_use]
    pub const fn from_nonzero_kib(blocks: NonZeroU64) -> Self {
        Self(blocks.get())
    }

    /// Returns the limit in quota blocks.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Replacement policy for a subject's space limits. An absent limit is unlimited.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuotaSpaceLimits {
    /// Grace-limited space threshold.
    pub soft: Option<QuotaBlocks>,
    /// Immediately enforced space limit.
    pub hard: Option<QuotaBlocks>,
}

/// Replacement policy for a subject's inode limits. An absent limit is unlimited.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuotaInodeLimits {
    /// Grace-limited inode threshold.
    pub soft: Option<QuotaInodes>,
    /// Immediately enforced inode limit.
    pub hard: Option<QuotaInodes>,
}

/// Administrative change to one record. No variant alters measured usage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaEdit {
    /// Replaces the space limits and keeps the inode limits.
    Space(QuotaSpaceLimits),
    /// Replaces every limit.
    Limits {
        /// Complete space policy.
        space: QuotaSpaceLimits,
        /// Complete inode policy.
        inodes: QuotaInodeLimits,
    },
    /// Replaces the grace deadlines of counters above their soft limit. An absent deadline
    /// is started again by the next charge. Counters within their limits keep none.
    Deadlines {
        /// Absolute space deadline in Unix seconds.
        space: Option<NonZeroU64>,
        /// Absolute inode deadline in Unix seconds.
        inodes: Option<NonZeroU64>,
    },
}

/// Limit admission for a ledger that always records usage and grace deadlines.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum QuotaMode {
    /// Permit usage after a hard limit or an expired soft limit.
    Track,
    /// Reject additional usage over an effective limit.
    #[default]
    Enforce,
}

/// Per-ledger policy retained across retries of the same mutation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuotaPolicy {
    /// Applies to both space and inode usage.
    pub mode: QuotaMode,
    /// Applied only when an initial charge creates a record.
    pub defaults: QuotaSpaceLimits,
}

/// An observation from a single user-ledger resolve attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserQuotaEvent {
    /// A provisional charge moved above a soft limit.
    Threshold(Ext4Uid),
    /// A provisional charge moved above a hard limit while tracking.
    Limit(Ext4Uid),
    /// A hard limit or expired grace prevented a charge.
    Denied(Ext4Uid),
}

/// A charge can cross both thresholds in one operation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Crossings {
    /// At least one resource newly exceeded its soft limit.
    pub(crate) soft: bool,
    /// At least one resource newly exceeded its hard limit.
    pub(crate) hard: bool,
}

impl Crossings {
    /// Compare usage against unchanged limits. Setting limits alone is not a charge.
    fn between(before: QuotaRecord, after: QuotaRecord) -> Self {
        let space = |limit: QuotaBlocks| {
            before.space_used.0.div_ceil(1024) <= limit.0
                && after.space_used.0.div_ceil(1024) > limit.0
        };
        let inodes =
            |limit: QuotaInodes| before.inodes_used.0 <= limit.0 && after.inodes_used.0 > limit.0;
        Self {
            soft: before.space_soft_limit.is_some_and(space)
                || before.inode_soft_limit.is_some_and(inodes),
            hard: before.space_hard_limit.is_some_and(space)
                || before.inode_hard_limit.is_some_and(inodes),
        }
    }
}

/// Changes to one record in a quota transaction.
#[derive(Clone, Copy, Debug)]
pub(crate) enum QuotaRecordEdit {
    /// Changes measured usage subject to current limits.
    Usage(QuotaDelta, QuotaPolicy),
    /// Replaces limits or deadlines without altering either usage counter.
    Policy(QuotaEdit),
}

/// Disk-space usage measured in bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuotaBytes(u64);

impl QuotaBytes {
    /// Creates a byte charge from an admitted inode allocation measurement.
    pub(crate) const fn from_bytes(value: u64) -> Self {
        Self(value)
    }
    /// Returns the charged byte count, including charged blocks outside the logical EOF.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Count in the quota inode-accounting domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuotaInodes(u64);

impl QuotaInodes {
    /// Creates a charge in the quota inode-count domain.
    pub(crate) const fn from_count(value: u64) -> Self {
        Self(value)
    }
    /// Creates a finite inode limit.
    #[must_use]
    pub const fn from_nonzero(count: NonZeroU64) -> Self {
        Self(count.get())
    }
    /// Returns the inode count.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Durations shared by all records in one quota tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuotaGrace {
    /// Seconds granted when usage passes the soft space limit.
    pub space_seconds: u32,
    /// Seconds granted when usage passes the soft inode limit.
    pub inode_seconds: u32,
}

/// One committed subject record. An absent limit is unlimited.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuotaRecord {
    /// Charged disk space, including allocations without initialized file data.
    pub space_used: QuotaBytes,
    /// Charged inode usage, including separately charged external attribute values.
    pub inodes_used: QuotaInodes,
    /// Space limit enforced after the grace deadline.
    pub space_soft_limit: Option<QuotaBlocks>,
    /// Space limit enforced immediately when limits are active.
    pub space_hard_limit: Option<QuotaBlocks>,
    /// Inode limit enforced after the grace deadline.
    pub inode_soft_limit: Option<QuotaInodes>,
    /// Inode limit enforced immediately when limits are active.
    pub inode_hard_limit: Option<QuotaInodes>,
    /// Absolute space grace deadline in Unix seconds, when started.
    pub space_deadline: Option<NonZeroU64>,
    /// Absolute inode grace deadline in Unix seconds, when started.
    pub inode_deadline: Option<NonZeroU64>,
}

/// Fixed size of quota tree nodes and data pages, including on 4 KiB ext4 filesystems.
pub(crate) const QUOTA_PAGE_BYTES: usize = 1024;
/// Bytes preceding the fixed-width records in a data page.
const DATA_HEADER_BYTES: usize = 16;
/// Width of the vfsv1 (revision one) record.
const RECORD_BYTES: usize = 72;

/// Logical page address in the internal quota inode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct QuotaPage(u32);

impl QuotaPage {
    /// The info header precedes the tree at page zero.
    pub(crate) const INFO: Self = Self(0);
    /// The first routing page is at page one.
    pub(crate) const ROOT: Self = Self(1);

    /// Converts a quota page address to a byte offset within its quota inode.
    pub(crate) fn offset(self) -> ByteOffset {
        ByteOffset::new(u64::from(self.0) << 10)
    }

    /// Exclusive page boundary or page index, depending on the owning field.
    pub(crate) const fn index(self) -> u32 {
        self.0
    }
}

/// Validated bounds and grace periods shared by routing and record reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct QuotaHeader {
    /// All reachable pages are bounded by both this count and the inode's EOF.
    pages: u32,
    /// Head of the singly linked list of completely unused pages.
    pub(crate) unused: Option<QuotaPage>,
    /// Head of the doubly linked list of partially occupied data pages.
    pub(crate) available: Option<QuotaPage>,
    /// Durations selected by the quota administrator.
    pub(crate) grace: QuotaGrace,
}

impl QuotaHeader {
    /// Admits the vfsv1 header belonging to the selected accounting domain.
    ///
    /// # Errors
    /// Rejects a domain magic mismatch, an unsupported version, EOF before the declared
    /// pages, or free-list heads which cannot name data pages.
    pub(crate) fn parse(kind: QuotaKind, page: &[u8], file_bytes: u64) -> Result<Self> {
        let expected_magic = match kind {
            QuotaKind::User => 0xd9c0_1f11,
            QuotaKind::Group => 0xd9c0_1927,
            QuotaKind::Project => 0xd9c0_3f14,
        };
        if le_u32(page, DiskOffset::new(0))? != expected_magic {
            return Err(Error::InvalidQuota);
        }
        if le_u32(page, DiskOffset::new(4))? != 1 {
            return Err(Error::UnsupportedQuotaFormat);
        }
        let pages = le_u32(page, DiskOffset::new(20))?;
        if pages < 2 || QuotaPage(pages).offset().get() > file_bytes {
            return Err(Error::InvalidQuota);
        }
        let mut header = Self {
            pages,
            unused: None,
            available: None,
            grace: QuotaGrace {
                space_seconds: le_u32(page, DiskOffset::new(8))?,
                inode_seconds: le_u32(page, DiskOffset::new(12))?,
            },
        };
        header.unused = header.page_reference(le_u32(page, DiskOffset::new(24))?)?;
        header.available = header.page_reference(le_u32(page, DiskOffset::new(28))?)?;
        Ok(header)
    }

    /// Exclusive upper page boundary and stream size.
    pub(crate) const fn end(self) -> QuotaPage {
        QuotaPage(self.pages)
    }

    /// Reserves a logical page at the end of the ledger.
    /// # Errors
    /// Rejects growth beyond the on-disk page-count field.
    pub(crate) fn append_page(&mut self) -> Result<QuotaPage> {
        let page = self.end();
        self.pages = self.pages.checked_add(1).ok_or(Error::NoSpace)?;
        Ok(page)
    }

    /// Persists the page inventory and grace periods without modifying flags.
    /// # Errors
    /// Rejects a truncated information page.
    pub(crate) fn write_info(self, page: &mut [u8]) -> Result<()> {
        put_le_u32(page, DiskOffset::new(8), self.grace.space_seconds)?;
        put_le_u32(page, DiskOffset::new(12), self.grace.inode_seconds)?;
        put_le_u32(page, DiskOffset::new(20), self.pages)?;
        put_le_u32(
            page,
            DiskOffset::new(24),
            self.unused.map_or(0, QuotaPage::index),
        )?;
        put_le_u32(
            page,
            DiskOffset::new(28),
            self.available.map_or(0, QuotaPage::index),
        )
    }

    /// Installs a new child only in an unused routing slot.
    /// # Errors
    /// Rejects an occupied index or a truncated routing page.
    pub(crate) fn insert_route(self, page: &mut [u8], digit: u8, child: QuotaPage) -> Result<()> {
        if self.child(page, digit)?.is_some() {
            return Err(Error::InvalidQuota);
        }
        put_le_u32(
            page,
            DiskOffset::new(usize::from(digit) << 2),
            child.index(),
        )
    }

    /// Reads and verifies the header and occupancy for a data or free page.
    /// # Errors
    /// Rejects corrupt links, mismatched count, or invalid page width.
    pub(crate) fn data_page(self, page: &[u8]) -> Result<QuotaDataPage> {
        let next = self.page_reference(le_u32(page, DiskOffset::new(0))?)?;
        let previous = self.page_reference(le_u32(page, DiskOffset::new(4))?)?;
        let entries = le_u16(page, DiskOffset::new(8))?;
        let (records, _) = page
            .get(DATA_HEADER_BYTES..QUOTA_PAGE_BYTES)
            .ok_or(Error::InvalidQuota)?
            .as_chunks::<RECORD_BYTES>();
        let occupied = records
            .iter()
            .filter(|record| record.iter().any(|byte| *byte != 0))
            .count();
        if occupied != usize::from(entries) {
            return Err(Error::InvalidQuota);
        }
        Ok(QuotaDataPage {
            next,
            previous,
            entries,
        })
    }

    /// Installs the first charge or explicit limits for a subject in a validated data page.
    /// # Errors
    /// Rejects an occupied subject, a full page or a delta outside the first-record domain.
    pub(crate) fn insert_record(
        self,
        page: &mut [u8],
        key: u32,
        edit: QuotaRecordEdit,
        now: u64,
    ) -> Result<(bool, Crossings)> {
        let mut header = self.data_page(page)?;
        let (slots, _) = page
            .get_mut(DATA_HEADER_BYTES..QUOTA_PAGE_BYTES)
            .ok_or(Error::InvalidQuota)?
            .as_chunks_mut::<RECORD_BYTES>();
        let mut empty = None;
        for slot in slots {
            if slot.iter().all(|byte| *byte == 0) {
                if empty.is_none() {
                    empty = Some(slot);
                }
            } else if le_u32(slot, DiskOffset::new(0))? == key {
                return Err(Error::InvalidQuota);
            }
        }
        let slot = empty.ok_or(Error::InvalidQuota)?;
        let mut initial = QuotaRecord::parse(slot)?;
        if let QuotaRecordEdit::Usage(_, policy) = edit {
            initial.space_soft_limit = policy.defaults.soft;
            initial.space_hard_limit = policy.defaults.hard;
        }
        let record = initial.edited(edit, self.grace, now)?;
        put_le_u32(slot, DiskOffset::new(0), key)?;
        record.write(slot)?;
        header.entries = header.entries.checked_add(1).ok_or(Error::InvalidQuota)?;
        header.write(page)?;
        Ok((header.is_full(), Crossings::between(initial, record)))
    }

    /// A stored nonzero link must name a page after the fixed root.
    ///
    /// # Errors
    /// A link into the root or beyond the declared page count is corrupt.
    fn page_reference(self, link: u32) -> Result<Option<QuotaPage>> {
        match link {
            0 => Ok(None),
            2.. if link < self.pages => Ok(Some(QuotaPage(link))),
            _ => Err(Error::InvalidQuota),
        }
    }

    /// Validates one radix page and selects the route named by the next key byte.
    ///
    /// # Errors
    /// Returns an error if any child link is out of range or the page has the wrong width.
    pub(crate) fn route(self, page: &[u8], key_byte: u8) -> Result<Option<QuotaPage>> {
        self.validate_routes(page)?;
        self.child(page, key_byte)
    }

    /// Finds the first stored key at or above `minimum` using a single page buffer.
    /// Backtracking reloads a parent from the same immutable view. Only the four routing
    /// page numbers and the current key need to survive a descent.
    ///
    /// # Errors
    /// Propagates page reads and rejects malformed routes, cycles and dangling record links.
    pub(crate) fn next_record(
        self,
        minimum: u32,
        page: &mut [u8],
        mut read: impl FnMut(QuotaPage, &mut [u8]) -> Result<()>,
    ) -> Result<Option<(u32, QuotaRecord)>> {
        let mut path = [QuotaPage::ROOT; size_of::<u32>()];
        let mut key = minimum.to_be_bytes();
        let mut depth = 0;
        'walk: loop {
            let branch = path.get(..=depth).ok_or(Error::InvalidQuota)?;
            read(*branch.last().ok_or(Error::InvalidQuota)?, page)?;
            self.validate_routes(page)?;
            let (prefix, remaining) = key.split_at_mut_checked(depth).ok_or(Error::InvalidQuota)?;
            let (first, suffix) = remaining.split_first_mut().ok_or(Error::InvalidQuota)?;
            for digit in *first..=u8::MAX {
                let Some(child) = self.child(page, digit)? else {
                    continue;
                };
                if branch.contains(&child) {
                    return Err(Error::InvalidQuota);
                }
                if digit != *first {
                    *first = digit;
                    suffix.fill(0);
                }
                if suffix.is_empty() {
                    read(child, page)?;
                    let id = u32::from_be_bytes(key);
                    return Ok(Some((id, self.record(page, id)?)));
                }
                depth = branch.len();
                *path.get_mut(depth).ok_or(Error::InvalidQuota)? = child;
                continue 'walk;
            }

            // The entire prefix is exhausted. Carry into the closest non-final digit,
            // starting the next subtree at its lowest possible key.
            remaining.fill(0);
            for (parent, digit) in prefix.iter_mut().enumerate().rev() {
                let (next, carry) = digit.overflowing_add(1);
                *digit = next;
                if !carry {
                    depth = parent;
                    continue 'walk;
                }
            }
            return Ok(None);
        }
    }

    /// Checks the entire page before it can drive a sparse search.
    ///
    /// # Errors
    /// Rejects incomplete pages and invalid child references.
    fn validate_routes(self, page: &[u8]) -> Result<()> {
        if page.len() != QUOTA_PAGE_BYTES {
            return Err(Error::InvalidQuota);
        }
        for offset in (0..QUOTA_PAGE_BYTES).step_by(size_of::<u32>()) {
            self.page_reference(le_u32(page, DiskOffset::new(offset))?)?;
        }
        Ok(())
    }

    /// Selects the link named by one byte of an identity.
    ///
    /// # Errors
    /// Rejects a truncated or invalid link at that digit.
    fn child(self, page: &[u8], digit: u8) -> Result<Option<QuotaPage>> {
        self.page_reference(le_u32(page, DiskOffset::new(usize::from(digit) << 2))?)
    }

    /// Finds the unique record corresponding to a terminal radix link.
    ///
    /// # Errors
    /// Rejects malformed data pages, invalid list links, inconsistent occupancy, and
    /// dangling or ambiguous tree links instead of treating them as unlimited quotas.
    pub(crate) fn record(self, page: &[u8], key: u32) -> Result<QuotaRecord> {
        QuotaRecord::parse(self.record_slot(page, key)?.read(page)?)
    }

    /// Establishes the exact slot selected by a terminal radix link before an in-place edit.
    /// # Errors
    /// A missing, ambiguous or inconsistent record cannot be used as an update destination.
    fn record_slot(self, page: &[u8], key: u32) -> Result<QuotaSlot> {
        self.data_page(page)?;
        let (slots, _padding) = page
            .get(DATA_HEADER_BYTES..QUOTA_PAGE_BYTES)
            .ok_or(Error::InvalidQuota)?
            .as_chunks::<RECORD_BYTES>();
        let mut record = None;
        for (index, bytes) in slots.iter().enumerate() {
            if bytes.iter().all(|byte| *byte == 0) {
                continue;
            }
            if le_u32(bytes, DiskOffset::new(0))? == key {
                if record.is_some() {
                    return Err(Error::InvalidQuota);
                }
                let offset = index
                    .checked_mul(RECORD_BYTES)
                    .and_then(|offset| offset.checked_add(DATA_HEADER_BYTES))
                    .ok_or(Error::InvalidQuota)?;
                record = Some(QuotaSlot(offset));
            }
        }
        record.ok_or(Error::InvalidQuota)
    }

    /// Changes an existing record in place after checking both counters.
    /// # Errors
    /// Rejects inconsistent occupancy, invalid arithmetic or additional usage over a limit.
    pub(crate) fn edit_record(
        self,
        page: &mut [u8],
        key: u32,
        edit: QuotaRecordEdit,
        now: u64,
    ) -> Result<Crossings> {
        let slot = self.record_slot(page, key)?;
        let before = QuotaRecord::parse(slot.read(page)?)?;
        let record = before.edited(edit, self.grace, now)?;
        record.write(slot.write(page)?)?;
        Ok(Crossings::between(before, record))
    }
}

/// Allocator links on a quota data page, independent of the radix links that reference records.
pub(crate) struct QuotaDataPage {
    /// The next page on the current list.
    pub(crate) next: Option<QuotaPage>,
    /// The previous page when on the partially occupied list.
    pub(crate) previous: Option<QuotaPage>,
    /// Number of occupied records.
    pub(crate) entries: u16,
}

impl QuotaDataPage {
    /// Returns whether this page must leave the partially occupied list.
    pub(crate) fn is_full(&self) -> bool {
        usize::from(self.entries)
            == QUOTA_PAGE_BYTES
                .saturating_sub(DATA_HEADER_BYTES)
                .checked_div(RECORD_BYTES)
                .unwrap_or(0)
    }

    /// Encodes the list links and record count of the staged page.
    /// # Errors
    /// Rejects a truncated page.
    pub(crate) fn write(&self, page: &mut [u8]) -> Result<()> {
        put_le_u32(
            page,
            DiskOffset::new(0),
            self.next.map_or(0, QuotaPage::index),
        )?;
        put_le_u32(
            page,
            DiskOffset::new(4),
            self.previous.map_or(0, QuotaPage::index),
        )?;
        put_le_u16(page, DiskOffset::new(8), self.entries)
    }
}

/// Offset of one fixed-width record in an authenticated terminal quota page.
struct QuotaSlot(usize);

impl QuotaSlot {
    /// Borrows exactly one serialized record at this slot, without decoding it.
    ///
    /// # Errors
    /// Returns `InvalidQuota` if the end offset overflows or falls past the page.
    fn read<'page>(&self, page: &'page [u8]) -> Result<&'page [u8]> {
        let end = self
            .0
            .checked_add(RECORD_BYTES)
            .ok_or(Error::InvalidQuota)?;
        page.get(self.0..end).ok_or(Error::InvalidQuota)
    }

    /// Lends only this record to the encoder, leaving neighboring slots out of reach.
    ///
    /// # Errors
    /// Returns `InvalidQuota` if the end offset overflows or falls past the page.
    fn write<'page>(&self, page: &'page mut [u8]) -> Result<&'page mut [u8]> {
        let end = self
            .0
            .checked_add(RECORD_BYTES)
            .ok_or(Error::InvalidQuota)?;
        page.get_mut(self.0..end).ok_or(Error::InvalidQuota)
    }
}

impl QuotaRecord {
    /// Selects an accounting or policy change before any record bytes are written.
    /// # Errors
    /// Returns an active quota denial or a time or usage outside the format.
    fn edited(self, edit: QuotaRecordEdit, grace: QuotaGrace, now: u64) -> Result<Self> {
        match edit {
            QuotaRecordEdit::Usage(delta, policy) => self.adjusted(delta, policy.mode, grace, now),
            QuotaRecordEdit::Policy(QuotaEdit::Space(limits)) => {
                self.with_space_limits(limits, grace, now)
            }
            QuotaRecordEdit::Policy(QuotaEdit::Limits { space, inodes }) => {
                let inode_deadline = relimited_deadline(
                    self.inodes_used.0,
                    inodes.soft.map(QuotaInodes::as_u64),
                    self.inode_soft_limit.map(QuotaInodes::as_u64),
                    self.inode_deadline,
                    grace.inode_seconds,
                    now,
                )?;
                Ok(Self {
                    inode_soft_limit: inodes.soft,
                    inode_hard_limit: inodes.hard,
                    inode_deadline,
                    ..self.with_space_limits(space, grace, now)?
                })
            }
            QuotaRecordEdit::Policy(QuotaEdit::Deadlines { space, inodes }) => Ok(Self {
                space_deadline: space.filter(|_| {
                    self.space_soft_limit
                        .is_some_and(|soft| self.space_used.0.div_ceil(1024) > soft.0)
                }),
                inode_deadline: inodes.filter(|_| {
                    self.inode_soft_limit
                        .is_some_and(|soft| self.inodes_used.0 > soft.0)
                }),
                ..self
            }),
        }
    }

    /// Installs space limits and the grace deadline they imply for current usage.
    /// # Errors
    /// Returns a deadline outside the format.
    fn with_space_limits(
        self,
        limits: QuotaSpaceLimits,
        grace: QuotaGrace,
        now: u64,
    ) -> Result<Self> {
        Ok(Self {
            space_soft_limit: limits.soft,
            space_hard_limit: limits.hard,
            space_deadline: relimited_deadline(
                self.space_used.0.div_ceil(1024),
                limits.soft.map(QuotaBlocks::as_u64),
                self.space_soft_limit.map(QuotaBlocks::as_u64),
                self.space_deadline,
                grace.space_seconds,
                now,
            )?,
            ..self
        })
    }

    /// Computes both counters and deadlines before changing the page.
    /// # Errors
    /// Rejects usage outside the counter domain or a positive change beyond an active limit.
    fn adjusted(
        self,
        delta: QuotaDelta,
        mode: QuotaMode,
        grace: QuotaGrace,
        now: u64,
    ) -> Result<Self> {
        let bytes = adjusted_count(self.space_used.0, delta.space)?;
        let inodes = adjusted_count(self.inodes_used.0, delta.inodes)?;
        let space_deadline = updated_deadline(
            bytes.div_ceil(1024),
            delta.space,
            mode,
            (
                self.space_soft_limit.map(QuotaBlocks::as_u64),
                self.space_hard_limit.map(QuotaBlocks::as_u64),
            ),
            self.space_deadline,
            grace.space_seconds,
            now,
        )?;
        let inode_deadline = updated_deadline(
            inodes,
            delta.inodes,
            mode,
            (
                self.inode_soft_limit.map(QuotaInodes::as_u64),
                self.inode_hard_limit.map(QuotaInodes::as_u64),
            ),
            self.inode_deadline,
            grace.inode_seconds,
            now,
        )?;
        Ok(Self {
            space_used: QuotaBytes(bytes),
            inodes_used: QuotaInodes(inodes),
            space_deadline,
            inode_deadline,
            ..self
        })
    }

    /// Writes the policy and usage associated with the slot's existing identifier.
    /// # Errors
    /// Rejects a truncated slot.
    fn write(self, bytes: &mut [u8]) -> Result<()> {
        for (offset, value) in [
            (8, self.inode_hard_limit.map_or(0, QuotaInodes::as_u64)),
            (16, self.inode_soft_limit.map_or(0, QuotaInodes::as_u64)),
            (32, self.space_hard_limit.map_or(0, QuotaBlocks::as_u64)),
            (40, self.space_soft_limit.map_or(0, QuotaBlocks::as_u64)),
        ] {
            put_fixed(bytes, DiskOffset::new(offset), &value.to_le_bytes())?;
        }
        put_fixed(bytes, DiskOffset::new(48), &self.space_used.0.to_le_bytes())?;
        put_fixed(
            bytes,
            DiskOffset::new(24),
            &self.inodes_used.0.to_le_bytes(),
        )?;
        put_fixed(
            bytes,
            DiskOffset::new(56),
            &self.space_deadline.map_or(0, NonZeroU64::get).to_le_bytes(),
        )?;
        put_fixed(
            bytes,
            DiskOffset::new(64),
            &self.inode_deadline.map_or(0, NonZeroU64::get).to_le_bytes(),
        )?;
        if bytes.iter().all(|byte| *byte == 0) {
            // vfsv1 reserves this escaped encoding for a populated all-zero record for ID 0.
            put_fixed(bytes, DiskOffset::new(64), &1_u64.to_le_bytes())?;
        }
        Ok(())
    }

    /// Reads an occupied record, including the escaped encoding for an all-zero UID 0 record.
    ///
    /// # Errors
    /// A truncated record cannot supply trustworthy usage, limits or deadlines.
    fn parse(bytes: &[u8]) -> Result<Self> {
        let space_hard = le_u64(bytes, DiskOffset::new(32))?;
        let space_soft = le_u64(bytes, DiskOffset::new(40))?;
        let inode_hard = le_u64(bytes, DiskOffset::new(8))?;
        let inode_soft = le_u64(bytes, DiskOffset::new(16))?;
        let inode_time = le_u64(bytes, DiskOffset::new(64))?;
        let zero_escape = inode_time == 1
            && bytes
                .get(..64)
                .is_some_and(|prefix| prefix.iter().all(|byte| *byte == 0));
        Ok(Self {
            space_used: QuotaBytes(le_u64(bytes, DiskOffset::new(48))?),
            inodes_used: QuotaInodes(le_u64(bytes, DiskOffset::new(24))?),
            space_hard_limit: (space_hard != 0).then_some(QuotaBlocks(space_hard)),
            space_soft_limit: (space_soft != 0).then_some(QuotaBlocks(space_soft)),
            inode_hard_limit: (inode_hard != 0).then_some(QuotaInodes(inode_hard)),
            inode_soft_limit: (inode_soft != 0).then_some(QuotaInodes(inode_soft)),
            space_deadline: NonZeroU64::new(le_u64(bytes, DiskOffset::new(56))?),
            inode_deadline: if zero_escape {
                None
            } else {
                NonZeroU64::new(inode_time)
            },
        })
    }
}

/// Applies a signed usage change without saturating the on-disk counter.
///
/// # Errors
/// Returns `InvalidQuota` if the sum overflows or is outside the `u64` range.
fn adjusted_count(current: u64, delta: i128) -> Result<u64> {
    let value = i128::from(current)
        .checked_add(delta)
        .ok_or(Error::InvalidQuota)?;
    u64::try_from(value).map_err(|_| Error::InvalidQuota)
}

/// Applies soft-limit grace in the counter's limit units, independently of the other counter.
/// # Errors
/// Rejects growth beyond an active limit or an unrepresentable deadline.
fn updated_deadline(
    after: u64,
    delta: i128,
    mode: QuotaMode,
    (soft, hard): (Option<u64>, Option<u64>),
    deadline: Option<NonZeroU64>,
    grace: u32,
    now: u64,
) -> Result<Option<NonZeroU64>> {
    if delta == 0 {
        return Ok(deadline);
    }
    if mode == QuotaMode::Enforce && delta > 0 && hard.is_some_and(|limit| after > limit) {
        return Err(Error::DiskQuotaExceeded);
    }
    let above_soft = soft.is_some_and(|limit| after > limit);
    if !above_soft {
        return Ok(None);
    }
    if delta < 0 {
        return Ok(deadline);
    }
    if let Some(deadline) = deadline {
        if mode == QuotaMode::Enforce && now >= deadline.get() {
            return Err(Error::DiskQuotaExceeded);
        }
        return Ok(Some(deadline));
    }
    grace_expiration(now, grace).map(Some)
}

/// Derives the deadline for a replaced soft limit in the counter's limit units.
/// # Errors
/// Rejects a new deadline outside the format.
fn relimited_deadline(
    used: u64,
    soft: Option<u64>,
    previous_soft: Option<u64>,
    deadline: Option<NonZeroU64>,
    grace: u32,
    now: u64,
) -> Result<Option<NonZeroU64>> {
    if soft.is_none_or(|soft| used <= soft) {
        return Ok(None);
    }
    // Replaying a limit update must not renew even an expired grace period.
    if soft == previous_soft && deadline.is_some() {
        return Ok(deadline);
    }
    grace_expiration(now, grace).map(Some)
}

/// Converts a shared grace period to an on-disk absolute deadline.
/// # Errors
/// Returns an unrepresentable timestamp when the deadline would overflow.
fn grace_expiration(now: u64, duration: u32) -> Result<NonZeroU64> {
    now.checked_add(u64::from(duration))
        .and_then(|time| NonZeroU64::new(time.max(1)))
        .ok_or(Error::InvalidTimestamp)
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "fixture serialization propagates range errors while assertions report exact vfsv1 routing or record mismatches"
)]
mod tests {
    use super::*;
    use crate::disk::endian::{put_le_u16, put_le_u32};
    use crate::memory::copy_exact;

    /// Covers a maximum radix digit and invalid pointers, including unselected children.
    /// # Errors
    /// Propagates fixture serialization and rejection of the valid group header.
    /// # Panics
    /// Panics if a reserved or out-of-bounds link survives routing-page validation.
    #[test]
    fn vfsv1_routing_rejects_reserved_or_beyond_eof_links() -> Result<()> {
        let mut info = [0_u8; 32];
        put_le_u32(&mut info, DiskOffset::new(0), 0xd9c0_1927)?;
        put_le_u32(&mut info, DiskOffset::new(4), 1)?;
        put_le_u32(&mut info, DiskOffset::new(20), 5)?;
        let quota = QuotaHeader::parse(QuotaKind::Group, &info, 5120)?;
        assert!(matches!(
            QuotaHeader::parse(QuotaKind::User, &info, 5120),
            Err(Error::InvalidQuota)
        ));
        assert!(matches!(
            QuotaHeader::parse(QuotaKind::Group, &info, 5119),
            Err(Error::InvalidQuota)
        ));

        let mut routing = [0_u8; 1024];
        put_le_u32(&mut routing, DiskOffset::new(1020), 4)?;
        assert_eq!(quota.route(&routing, 255)?, Some(QuotaPage(4)));
        assert_eq!(quota.route(&routing, 3)?, None);
        for invalid in [1, 5] {
            put_le_u32(&mut routing, DiskOffset::new(1020), invalid)?;
            assert_eq!(quota.route(&routing, 3), Err(Error::InvalidQuota));
        }
        Ok(())
    }

    /// Scans sparse prefixes whose terminal links share a data page, including the
    /// largest quota key with and without its final link.
    ///
    /// # Errors
    /// Propagates malformed fixture pages or a rejected route to a stored key.
    /// # Panics
    /// Fails if the scan skips the first matching key after a two-digit carry, wraps
    /// past the maximum key or accepts a cycle in the fixture.
    #[test]
    fn sparse_quota_scan_carries_between_prefixes_and_stops_at_maximum() -> Result<()> {
        let mut info = [0_u8; 32];
        put_le_u32(&mut info, DiskOffset::new(0), 0xd9c0_1f11)?;
        put_le_u32(&mut info, DiskOffset::new(4), 1)?;
        put_le_u32(&mut info, DiskOffset::new(20), 12)?;
        let quota = QuotaHeader::parse(QuotaKind::User, &info, 12 * 1024)?;
        let mut page = [0_u8; QUOTA_PAGE_BYTES];
        let read = |address: QuotaPage, bytes: &mut [u8]| {
            bytes.fill(0);
            match address.index() {
                1 => {
                    put_le_u32(bytes, DiskOffset::new(0), 2)?;
                    put_le_u32(bytes, DiskOffset::new(4), 5)?;
                    put_le_u32(bytes, DiskOffset::new(1020), 8)
                }
                2 => put_le_u32(bytes, DiskOffset::new(1020), 3),
                3 => put_le_u32(bytes, DiskOffset::new(1020), 4),
                4 => put_le_u32(bytes, DiskOffset::new(4), 11),
                5 => put_le_u32(bytes, DiskOffset::new(0), 6),
                6 => put_le_u32(bytes, DiskOffset::new(0), 7),
                7 => put_le_u32(bytes, DiskOffset::new(0), 11),
                8 => put_le_u32(bytes, DiskOffset::new(1020), 9),
                9 => put_le_u32(bytes, DiskOffset::new(1020), 10),
                10 => put_le_u32(bytes, DiskOffset::new(1020), 11),
                11 => {
                    put_le_u16(bytes, DiskOffset::new(8), 3)?;
                    put_le_u32(bytes, DiskOffset::new(16), 0x00ff_ff01)?;
                    put_le_u32(bytes, DiskOffset::new(88), 0x0100_0000)?;
                    put_le_u32(bytes, DiskOffset::new(160), u32::MAX)
                }
                _ => Err(Error::InvalidQuota),
            }
        };
        for (minimum, expected) in [
            (0, 0x00ff_ff01),
            (0x00ff_ff02, 0x0100_0000),
            (0x0100_0000, 0x0100_0000),
            (0x0100_0001, u32::MAX),
            (u32::MAX, u32::MAX),
        ] {
            let record = quota.next_record(minimum, &mut page, read)?;
            assert_eq!(record.map(|(key, _)| key), Some(expected));
        }
        let exhausted = quota.next_record(u32::MAX, &mut page, |address, bytes| {
            read(address, bytes)?;
            if address == QuotaPage(10) {
                bytes.fill(0);
            }
            Ok(())
        })?;
        assert_eq!(exhausted, None);
        let cycle = quota.next_record(0x00ff_ff02, &mut page, |address, bytes| {
            read(address, bytes)?;
            if address == QuotaPage(7) {
                put_le_u32(bytes, DiskOffset::new(0), 5)?;
            }
            Ok(())
        });
        assert_eq!(cycle, Err(Error::InvalidQuota));
        Ok(())
    }

    /// Checks occupancy and the escape for identifier zero in a populated data page.
    /// # Errors
    /// Propagates fixture serialization and rejection of the valid UID records.
    /// # Panics
    /// Panics if the decoder mistakes an empty, escaped or duplicate slot for a different record.
    #[test]
    fn vfsv1_distinguishes_uid_zero_escape_from_an_unused_slot() -> Result<()> {
        let mut page = [0_u8; 1024];
        let quota = QuotaHeader {
            pages: 8,
            unused: None,
            available: None,
            grace: QuotaGrace {
                space_seconds: 60,
                inode_seconds: 30,
            },
        };
        put_le_u16(&mut page, DiskOffset::new(8), 1)?;
        assert_eq!(quota.record(&page, 0), Err(Error::InvalidQuota));
        put_le_u32(&mut page, DiskOffset::new(80), 1)?;
        let record = quota.record(&page, 0)?;
        assert_eq!(record.inode_deadline, None);
        assert_eq!(record.space_used, QuotaBytes(0));
        assert_eq!(quota.record(&page, 1), Err(Error::InvalidQuota));
        let second = page.get_mut(88..160).ok_or(Error::InvalidQuota)?;
        put_le_u32(second, DiskOffset::new(0), 1)?;
        copy_exact(
            second.get_mut(48..56).ok_or(Error::InvalidQuota)?,
            &8192_u64.to_le_bytes(),
        )?;
        put_le_u16(&mut page, DiskOffset::new(8), 2)?;
        assert_eq!(quota.record(&page, 1)?.space_used, QuotaBytes(8192));
        put_le_u32(&mut page, DiskOffset::new(88), 0)?;
        assert_eq!(quota.record(&page, 0), Err(Error::InvalidQuota));
        Ok(())
    }

    /// # Errors
    /// Propagates errors from encoding the known page and releasing its occupied records.
    /// # Panics
    /// Panics when a release changes the wrong counter, clears a live deadline or escapes UID 0 incorrectly.
    #[test]
    fn vfsv1_release_updates_usage_and_grace_at_the_soft_limit() -> Result<()> {
        let quota = QuotaHeader {
            pages: 8,
            unused: None,
            available: None,
            grace: QuotaGrace {
                space_seconds: 60,
                inode_seconds: 30,
            },
        };
        let mut page = [0_u8; 1024];
        put_le_u16(&mut page, DiskOffset::new(8), 2)?;
        for (offset, value) in [
            (40, 1),   // UID 0 inode usage.
            (64, 512), // UID 0 byte usage.
            (88, 12),  // Second record's UID.
            (104, 2),  // Inode soft limit.
            (112, 3),  // Inode usage.
            (128, 4),  // Space soft limit in KiB.
            (136, 6144),
            (144, 120),
            (152, 90),
        ] {
            put_le_u32(&mut page, DiskOffset::new(offset), value)?;
        }
        let before = page;
        assert_eq!(
            quota.edit_record(
                &mut page,
                12,
                QuotaRecordEdit::Usage(
                    QuotaDelta {
                        space: -1,
                        inodes: -4
                    },
                    QuotaPolicy::default()
                ),
                0
            ),
            Err(Error::InvalidQuota)
        );
        assert_eq!(page, before);
        quota.edit_record(
            &mut page,
            12,
            QuotaRecordEdit::Usage(
                QuotaDelta {
                    space: -1024,
                    inodes: -1,
                },
                QuotaPolicy::default(),
            ),
            0,
        )?;
        let above = quota.record(&page, 12)?;
        assert_eq!(above.space_used, QuotaBytes(5120));
        assert_eq!(above.space_deadline, NonZeroU64::new(120));
        assert_eq!(above.inodes_used, QuotaInodes(2));
        assert_eq!(above.inode_deadline, None);
        quota.edit_record(
            &mut page,
            12,
            QuotaRecordEdit::Usage(
                QuotaDelta {
                    space: -1024,
                    inodes: 0,
                },
                QuotaPolicy::default(),
            ),
            0,
        )?;
        let at_limit = quota.record(&page, 12)?;
        assert_eq!(at_limit.space_used, QuotaBytes(4096));
        assert_eq!(at_limit.space_soft_limit, Some(QuotaBlocks(4)));
        assert_eq!(at_limit.space_deadline, None);
        quota.edit_record(
            &mut page,
            0,
            QuotaRecordEdit::Usage(
                QuotaDelta {
                    space: -512,
                    inodes: -1,
                },
                QuotaPolicy::default(),
            ),
            0,
        )?;
        assert_eq!(le_u64(&page, DiskOffset::new(80))?, 1);
        assert_eq!(quota.record(&page, 0)?.inode_deadline, None);
        assert_eq!(quota.record(&page, 12)?, at_limit);
        Ok(())
    }

    /// # Errors
    /// Propagates an invalid fixture or a refusal of usage within the soft-limit grace interval.
    /// # Panics
    /// Panics if hard equality, expired grace or a denied edit violates the record contract.
    #[test]
    fn vfsv1_enforces_deadlines_and_hard_limits_without_losing_usage() -> Result<()> {
        let quota = QuotaHeader {
            pages: 8,
            unused: None,
            available: None,
            grace: QuotaGrace {
                space_seconds: 60,
                inode_seconds: 30,
            },
        };
        let mut page = [0; QUOTA_PAGE_BYTES];
        let limits = QuotaRecordEdit::Policy(QuotaEdit::Space(QuotaSpaceLimits {
            soft: Some(QuotaBlocks(2)),
            hard: Some(QuotaBlocks(4)),
        }));
        let _full = quota.insert_record(&mut page, 42, limits, 100)?;
        let grow =
            |space| QuotaRecordEdit::Usage(QuotaDelta { space, inodes: 0 }, QuotaPolicy::default());
        assert_eq!(
            quota.edit_record(&mut page, 42, grow(2048), 100)?,
            super::Crossings::default()
        );
        assert_eq!(quota.record(&page, 42)?.space_deadline, None);
        assert_eq!(
            quota.edit_record(&mut page, 42, grow(1024), 100)?,
            super::Crossings {
                soft: true,
                hard: false
            }
        );
        assert_eq!(
            quota.record(&page, 42)?.space_deadline,
            NonZeroU64::new(160)
        );
        quota.edit_record(&mut page, 42, grow(1024), 159)?;
        let charged = page;
        assert_eq!(
            quota.edit_record(&mut page, 42, grow(1), 159),
            Err(Error::DiskQuotaExceeded)
        );
        assert_eq!(page, charged);
        quota.edit_record(&mut page, 42, grow(-1024), 160)?;
        let expired = page;
        assert_eq!(
            quota.edit_record(&mut page, 42, grow(1), 160),
            Err(Error::DiskQuotaExceeded)
        );
        assert_eq!(page, expired);
        quota.edit_record(&mut page, 42, grow(-1024), 161)?;
        assert_eq!(quota.record(&page, 42)?.space_deadline, None);
        Ok(())
    }

    /// # Errors
    /// Propagates fixture serialization or an unexpected denial before the soft deadline.
    /// # Panics
    /// Fails if changing only the hard limit or replaying limits grants extra grace.
    #[test]
    fn unchanged_soft_limit_preserves_the_original_grace_deadline() -> Result<()> {
        let quota = QuotaHeader {
            pages: 8,
            unused: None,
            available: None,
            grace: QuotaGrace {
                space_seconds: 60,
                inode_seconds: 30,
            },
        };
        let mut page = [0; QUOTA_PAGE_BYTES];
        let limits = |soft: Option<u64>, hard: Option<u64>| {
            QuotaRecordEdit::Policy(QuotaEdit::Space(QuotaSpaceLimits {
                soft: soft.map(QuotaBlocks),
                hard: hard.map(QuotaBlocks),
            }))
        };
        let usage =
            |space| QuotaRecordEdit::Usage(QuotaDelta { space, inodes: 0 }, QuotaPolicy::default());
        quota.insert_record(&mut page, 42, limits(Some(2), None), 90)?;
        quota.edit_record(&mut page, 42, usage(3072), 100)?;
        let original = page;
        quota.edit_record(&mut page, 42, limits(Some(2), None), 159)?;
        assert_eq!(page, original);
        quota.edit_record(&mut page, 42, limits(Some(2), Some(8)), 160)?;
        quota.edit_record(&mut page, 42, limits(Some(2), Some(8)), u64::MAX)?;
        let expired = quota.record(&page, 42)?;
        assert_eq!(expired.space_deadline, NonZeroU64::new(160));
        assert_eq!(expired.space_used, QuotaBytes(3072));
        assert_eq!(expired.space_hard_limit, Some(QuotaBlocks(8)));
        assert_eq!(
            quota.edit_record(&mut page, 42, usage(1), 161),
            Err(Error::DiskQuotaExceeded)
        );
        assert_eq!(quota.record(&page, 42)?, expired);

        let missing = QuotaRecord {
            space_deadline: None,
            ..expired
        };
        assert_eq!(
            missing
                .edited(limits(Some(2), Some(8)), quota.grace, 170)?
                .space_deadline,
            NonZeroU64::new(230)
        );
        quota.edit_record(&mut page, 42, limits(Some(1), Some(8)), 180)?;
        assert_eq!(
            quota.record(&page, 42)?.space_deadline,
            NonZeroU64::new(240)
        );
        for soft in [Some(3), Some(4), None] {
            let mut cleared = page;
            quota.edit_record(&mut cleared, 42, limits(soft, Some(8)), 190)?;
            assert_eq!(quota.record(&cleared, 42)?.space_deadline, None);
        }
        Ok(())
    }

    /// # Errors
    /// Propagates malformed quota data or an unexpected admission failure.
    /// # Panics
    /// Inode limits must be stored and enforced like space limits, and an explicit deadline
    /// must apply only to a counter above its soft limit.
    #[test]
    fn inode_limits_and_explicit_deadlines_are_independent_of_space() -> Result<()> {
        let mut quota = QuotaHeader {
            pages: 8,
            unused: None,
            available: None,
            grace: QuotaGrace {
                space_seconds: 60,
                inode_seconds: 30,
            },
        };
        let mut page = [0; QUOTA_PAGE_BYTES];
        let usage = |inodes| {
            QuotaRecordEdit::Usage(QuotaDelta { space: 0, inodes }, QuotaPolicy::default())
        };
        let limits = QuotaRecordEdit::Policy(QuotaEdit::Limits {
            space: QuotaSpaceLimits {
                soft: Some(QuotaBlocks(1)),
                hard: None,
            },
            inodes: QuotaInodeLimits {
                soft: Some(QuotaInodes(1)),
                hard: Some(QuotaInodes(3)),
            },
        });
        quota.insert_record(&mut page, 9, usage(2), 90)?;
        quota.edit_record(&mut page, 9, limits, 100)?;
        let limited = quota.record(&page, 9)?;
        assert_eq!(limited.inode_soft_limit, Some(QuotaInodes(1)));
        assert_eq!(limited.inode_hard_limit, Some(QuotaInodes(3)));
        assert_eq!(limited.inode_deadline, NonZeroU64::new(130));
        assert_eq!(limited.space_deadline, None);
        assert_eq!(
            quota.edit_record(&mut page, 9, usage(2), 101),
            Err(Error::DiskQuotaExceeded)
        );

        let deadlines = QuotaRecordEdit::Policy(QuotaEdit::Deadlines {
            space: NonZeroU64::new(500),
            inodes: NonZeroU64::new(600),
        });
        quota.edit_record(&mut page, 9, deadlines, 140)?;
        let extended = quota.record(&page, 9)?;
        assert_eq!(extended.inode_deadline, NonZeroU64::new(600));
        assert_eq!(extended.space_deadline, None);
        quota.edit_record(&mut page, 9, usage(1), 599)?;

        let space_only = QuotaRecordEdit::Policy(QuotaEdit::Space(QuotaSpaceLimits::default()));
        quota.edit_record(&mut page, 9, space_only, 140)?;
        assert_eq!(
            quota.record(&page, 9)?.inode_hard_limit,
            Some(QuotaInodes(3))
        );

        quota.grace.inode_seconds = 10;
        let mut info = [0; QUOTA_PAGE_BYTES];
        put_le_u32(&mut info, DiskOffset::new(0), 0xd9c0_3f14)?;
        put_le_u32(&mut info, DiskOffset::new(4), 1)?;
        quota.write_info(&mut info)?;
        assert_eq!(QuotaHeader::parse(QuotaKind::Project, &info, 8192)?, quota);
        Ok(())
    }

    /// # Errors
    /// Propagates malformed quota data or an unexpected admission failure.
    /// # Panics
    /// Fails if defaults replace individual limits or tracking loses an expired deadline.
    #[test]
    fn tracking_records_initial_defaults_and_retains_expired_grace() -> Result<()> {
        let quota = QuotaHeader {
            pages: 8,
            unused: None,
            available: None,
            grace: QuotaGrace {
                space_seconds: 60,
                inode_seconds: 30,
            },
        };
        let mut page = [0; QUOTA_PAGE_BYTES];
        let defaults = QuotaSpaceLimits {
            soft: Some(QuotaBlocks(1)),
            hard: Some(QuotaBlocks(2)),
        };
        let charge = |mode, defaults| {
            QuotaRecordEdit::Usage(
                QuotaDelta {
                    space: 3072,
                    inodes: 1,
                },
                QuotaPolicy { mode, defaults },
            )
        };
        assert_eq!(
            quota.insert_record(&mut page, 7, charge(QuotaMode::Enforce, defaults), 100),
            Err(Error::DiskQuotaExceeded)
        );
        let (_, first) =
            quota.insert_record(&mut page, 7, charge(QuotaMode::Track, defaults), 100)?;
        assert_eq!(
            first,
            super::Crossings {
                soft: true,
                hard: true
            }
        );
        let subsequent = quota.edit_record(
            &mut page,
            7,
            charge(QuotaMode::Track, QuotaSpaceLimits::default()),
            170,
        )?;
        assert_eq!(subsequent, super::Crossings::default());
        let tracked = quota.record(&page, 7)?;
        assert_eq!(tracked.space_used, QuotaBytes(6144));
        assert_eq!(tracked.space_deadline, NonZeroU64::new(160));
        assert_eq!(tracked.space_hard_limit, defaults.hard);
        assert_eq!(tracked.space_soft_limit, defaults.soft);
        assert_eq!(
            quota.edit_record(
                &mut page,
                7,
                charge(QuotaMode::Enforce, QuotaSpaceLimits::default()),
                171
            ),
            Err(Error::DiskQuotaExceeded)
        );
        assert_eq!(quota.record(&page, 7)?, tracked);

        // No hard limit can mask the exact transition at the retained soft deadline.
        let soft_only = QuotaSpaceLimits {
            soft: defaults.soft,
            hard: None,
        };
        let mut soft_page = [0; QUOTA_PAGE_BYTES];
        quota.insert_record(&mut soft_page, 8, charge(QuotaMode::Track, soft_only), 100)?;
        let enforce = charge(QuotaMode::Enforce, QuotaSpaceLimits::default());
        quota.edit_record(&mut soft_page, 8, enforce, 159)?;
        let before_expiry = soft_page;
        assert_eq!(
            quota.edit_record(&mut soft_page, 8, enforce, 160),
            Err(Error::DiskQuotaExceeded)
        );
        assert_eq!(soft_page, before_expiry);
        Ok(())
    }
}
