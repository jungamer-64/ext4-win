//! Internal ext4 quota files use the vfsv1 quota format independently of the ext4 block size.

use super::inode::{Ext4Gid, Ext4Uid};
use crate::disk::block::ByteOffset;
use crate::disk::endian::{DiskOffset, le_u16, le_u32, le_u64, put_fixed};
use crate::{Error, Result};
use core::num::NonZeroU64;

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

    /// The tree key within the selected accounting domain.
    pub(crate) const fn tree_key(self) -> u32 {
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
    /// Returns the limit in quota blocks.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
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
}

/// Validated bounds and grace periods shared by routing and record reads.
#[derive(Clone, Copy, Debug)]
pub(crate) struct QuotaHeader {
    /// All reachable pages are bounded by both this count and the inode's EOF.
    pages: u32,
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
        let header = Self {
            pages,
            grace: QuotaGrace {
                space_seconds: le_u32(page, DiskOffset::new(8))?,
                inode_seconds: le_u32(page, DiskOffset::new(12))?,
            },
        };
        header.page_reference(le_u32(page, DiskOffset::new(24))?)?;
        header.page_reference(le_u32(page, DiskOffset::new(28))?)?;
        Ok(header)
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

    /// Checks the entire page before it can drive a sparse search.
    ///
    /// # Errors
    /// Rejects incomplete pages and invalid child references.
    pub(crate) fn validate_routes(self, page: &[u8]) -> Result<()> {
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
    pub(crate) fn child(self, page: &[u8], digit: u8) -> Result<Option<QuotaPage>> {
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
        self.page_reference(le_u32(page, DiskOffset::new(0))?)?;
        self.page_reference(le_u32(page, DiskOffset::new(4))?)?;
        let entries = usize::from(le_u16(page, DiskOffset::new(8))?);
        let (slots, _padding) = page
            .get(DATA_HEADER_BYTES..QUOTA_PAGE_BYTES)
            .ok_or(Error::InvalidQuota)?
            .as_chunks::<RECORD_BYTES>();
        let mut occupied = 0_usize;
        let mut record = None;
        for (index, bytes) in slots.iter().enumerate() {
            if bytes.iter().all(|byte| *byte == 0) {
                continue;
            }
            occupied = occupied.checked_add(1).ok_or(Error::InvalidQuota)?;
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
        if occupied != entries {
            return Err(Error::InvalidQuota);
        }
        record.ok_or(Error::InvalidQuota)
    }

    /// Removes already-accounted ownership from a record without reallocating the quota tree.
    /// # Errors
    /// Rejects inconsistent occupancy, missing accounting or usage smaller than the release.
    pub(crate) fn release(
        self,
        page: &mut [u8],
        key: u32,
        space: QuotaBytes,
        inodes: QuotaInodes,
    ) -> Result<()> {
        let slot = self.record_slot(page, key)?;
        let record = QuotaRecord::parse(slot.read(page)?)?;
        let space_after = record
            .space_used
            .0
            .checked_sub(space.0)
            .ok_or(Error::InvalidQuota)?;
        let inodes_after = record
            .inodes_used
            .0
            .checked_sub(inodes.0)
            .ok_or(Error::InvalidQuota)?;
        let bytes = slot.write(page)?;
        put_fixed(bytes, DiskOffset::new(48), &space_after.to_le_bytes())?;
        put_fixed(bytes, DiskOffset::new(24), &inodes_after.to_le_bytes())?;
        if space.0 != 0
            && space_after.div_ceil(1024) <= record.space_soft_limit.map_or(0, QuotaBlocks::as_u64)
        {
            put_fixed(bytes, DiskOffset::new(56), &0_u64.to_le_bytes())?;
        }
        if inodes.0 != 0 && inodes_after <= record.inode_soft_limit.map_or(0, QuotaInodes::as_u64) {
            put_fixed(bytes, DiskOffset::new(64), &0_u64.to_le_bytes())?;
        }
        if bytes.iter().all(|byte| *byte == 0) {
            // vfsv1 uses an inode deadline of one to distinguish an empty UID 0 record from a free slot.
            put_fixed(bytes, DiskOffset::new(64), &1_u64.to_le_bytes())?;
        }
        Ok(())
    }
}

/// Offset of one fixed-width record in an authenticated terminal quota page.
struct QuotaSlot(usize);

impl QuotaSlot {
    /// # Errors
    /// The slot and its complete record must fit in the same page.
    fn read<'page>(&self, page: &'page [u8]) -> Result<&'page [u8]> {
        let end = self
            .0
            .checked_add(RECORD_BYTES)
            .ok_or(Error::InvalidQuota)?;
        page.get(self.0..end).ok_or(Error::InvalidQuota)
    }

    /// # Errors
    /// The entire selected record must remain present in its owned page.
    fn write<'page>(&self, page: &'page mut [u8]) -> Result<&'page mut [u8]> {
        let end = self
            .0
            .checked_add(RECORD_BYTES)
            .ok_or(Error::InvalidQuota)?;
        page.get_mut(self.0..end).ok_or(Error::InvalidQuota)
    }
}

impl QuotaRecord {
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
            quota.release(&mut page, 12, QuotaBytes(1), QuotaInodes(4)),
            Err(Error::InvalidQuota)
        );
        assert_eq!(page, before);
        quota.release(&mut page, 12, QuotaBytes(1024), QuotaInodes(1))?;
        let above = quota.record(&page, 12)?;
        assert_eq!(above.space_used, QuotaBytes(5120));
        assert_eq!(above.space_deadline, NonZeroU64::new(120));
        assert_eq!(above.inodes_used, QuotaInodes(2));
        assert_eq!(above.inode_deadline, None);
        quota.release(&mut page, 12, QuotaBytes(1024), QuotaInodes(0))?;
        let at_limit = quota.record(&page, 12)?;
        assert_eq!(at_limit.space_used, QuotaBytes(4096));
        assert_eq!(at_limit.space_soft_limit, Some(QuotaBlocks(4)));
        assert_eq!(at_limit.space_deadline, None);
        quota.release(&mut page, 0, QuotaBytes(512), QuotaInodes(1))?;
        assert_eq!(le_u64(&page, DiskOffset::new(80))?, 1);
        assert_eq!(quota.record(&page, 0)?.inode_deadline, None);
        assert_eq!(quota.record(&page, 12)?, at_limit);
        Ok(())
    }
}
