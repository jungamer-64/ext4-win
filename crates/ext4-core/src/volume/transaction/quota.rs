//! Quota charges and ledger postimages owned by an ordinary metadata transaction.

use crate::disk::block::ByteOffset;
#[cfg(test)]
use crate::disk::endian::DiskOffset;
#[cfg(test)]
use crate::disk::endian::put_le_u32;
use crate::disk_format::extent::{BlockMapping, LogicalBlock, MutableExtentTree};
use crate::disk_format::inode::{Ext4Owner, Ext4Timestamp, FileDataPersistence, FileSize, InodeId};
use crate::disk_format::xattr as xattr_storage;
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use crate::volume::inode_record::{RawInodeRecord, StagedInodeRecord};
use crate::volume::view::EpochReadView;
use alloc::vec::Vec;

use super::*;
use crate::disk_format::quota::{
    Crossings, QUOTA_PAGE_BYTES, QuotaDelta, QuotaHeader, QuotaPage, QuotaRecordEdit,
};
use crate::volume::quota::QuotaStream;
use crate::{Ext4ProjectId, QuotaBytes, QuotaInodes, QuotaKind, QuotaSpaceLimits, QuotaSubject};

impl<'storage> MutationResolvePass<'storage, '_, '_> {
    /// Collects provisional events for this pass only. Discard them on suspension
    /// or restart. Publish crossings only with the committed mutation and a
    /// denial only with a terminal quota rejection.
    pub fn observe_user_quota(&mut self, observer: &'storage mut dyn FnMut(crate::UserQuotaEvent)) {
        self.mutation.user_observer = Some(observer);
    }

    /// Binds the caller's user-ledger policy to this pass. Supply the same snapshot
    /// on each resumed pass so a single request cannot observe multiple defaults.
    #[must_use]
    pub fn with_user_quota_policy(mut self, policy: crate::QuotaPolicy) -> Self {
        self.mutation.user_quota = policy;
        self
    }

    /// Replaces one subject's space policy in the transaction without altering its usage
    /// or inode limits. An explicitly lowered limit can be smaller than current usage.
    /// # Errors
    /// Returns an unsupported feature for a missing ledger or a failure to retain the update.
    pub fn set_quota_space_limits(
        &mut self,
        subject: QuotaSubject,
        limits: QuotaSpaceLimits,
    ) -> Result<()> {
        self.edit(|pass| {
            if pass
                .mutation
                .volume
                .superblock
                .quota_inode(subject.kind())
                .is_none()
            {
                return Err(Error::UnsupportedWriteFeature);
            }
            let updates = &mut pass.mutation.quota_limits;
            if let Some((_, existing)) = updates.iter_mut().find(|(key, _)| *key == subject) {
                *existing = limits;
                return Ok(());
            }
            updates.try_push((subject, limits))
        })
    }
}

/// Charge belonging to one namespace inode, including its shared attribute references.
struct InodeCharge {
    /// Identity in the user and group ledgers.
    owner: Ext4Owner,
    /// Identity in the project ledger.
    project: Ext4ProjectId,
    /// Charged allocation and inode units.
    usage: (QuotaBytes, QuotaInodes),
}

impl InodeCharge {
    /// Projects the inode owner into the specified accounting domain.
    const fn subject(&self, kind: QuotaKind) -> QuotaSubject {
        match kind {
            QuotaKind::User => QuotaSubject::User(self.owner.uid()),
            QuotaKind::Group => QuotaSubject::Group(self.owner.gid()),
            QuotaKind::Project => QuotaSubject::Project(self.project),
        }
    }
}

/// Changes for one domain, grouped by the ext4 radix key.
#[derive(Default)]
struct DomainChanges(Vec<(u32, QuotaDelta)>);

impl DomainChanges {
    /// Folds all inode contributions to a subject before the limit check.
    /// # Errors
    /// Returns counter overflow or fallible growth of the local change set.
    fn add(&mut self, subject: QuotaSubject, delta: QuotaDelta) -> Result<()> {
        if delta.is_zero() {
            return Ok(());
        }
        let key = subject.tree_key();
        if let Some((_, current)) = self.0.iter_mut().find(|(id, _)| *id == key) {
            *current = current.combine(delta)?;
        } else {
            self.0.try_push((key, delta))?;
        }
        Ok(())
    }

    /// Applies one inode's changes, charging the destination for its full ownership on transfer.
    /// # Errors
    /// Returns arithmetic overflow or inability to stage a subject's change.
    fn transition(
        &mut self,
        kind: QuotaKind,
        before: Option<&InodeCharge>,
        after: Option<&InodeCharge>,
    ) -> Result<()> {
        const ZERO: (QuotaBytes, QuotaInodes) =
            (QuotaBytes::from_bytes(0), QuotaInodes::from_count(0));
        if let (Some(before), Some(after)) = (before, after)
            && before.subject(kind) == after.subject(kind)
        {
            return self.add(
                after.subject(kind),
                QuotaDelta::between(before.usage, after.usage),
            );
        }
        if let Some(before) = before {
            self.add(
                before.subject(kind),
                QuotaDelta::between(before.usage, ZERO),
            )?;
        }
        if let Some(after) = after {
            self.add(after.subject(kind), QuotaDelta::between(ZERO, after.usage))?;
        }
        Ok(())
    }
}

/// One touched ledger page, retaining the original physical location until file growth.
struct PageImage {
    /// Quota-file page identity.
    page: QuotaPage,
    /// Existing allocation, if the page predated this transaction.
    physical: Option<ByteOffset>,
    /// Staged quota bytes.
    bytes: Vec<u8>,
}

impl PageImage {
    /// Copies the latest image without changing its physical location.
    /// # Errors
    /// Propagates allocation failure when copying the page bytes.
    fn try_copy(&self) -> Result<Self> {
        Ok(Self {
            page: self.page,
            physical: self.physical,
            bytes: memory::copied_slice(&self.bytes)?,
        })
    }
}

/// An existing radix link needs no owned parent; a missing link requires a postimage.
enum RouteStep {
    /// Descend into the named child.
    Follow(QuotaPage),
    /// Retain the parent across allocation of the new child.
    Extend(PageImage),
}

/// Reads the latest route with the successor header, snapshotting only a parent to be edited.
/// # Errors
/// Propagates page I/O, route validation, and allocation for a missing link.
fn route_step<'a>(
    header: QuotaHeader,
    staged: &[PageImage],
    node: QuotaPage,
    digit: u8,
    read: impl FnOnce() -> Result<(ByteOffset, &'a [u8])>,
) -> Result<RouteStep> {
    let (physical, bytes) = if let Some(image) = staged.iter().find(|image| image.page == node) {
        (image.physical, image.bytes.as_slice())
    } else {
        let (physical, bytes) = read()?;
        (Some(physical), bytes)
    };
    if let Some(child) = header.route(bytes, digit)? {
        return Ok(RouteStep::Follow(child));
    }
    Ok(RouteStep::Extend(PageImage {
        page: node,
        physical,
        bytes: memory::copied_slice(bytes)?,
    }))
}

/// Edits an existing record only when its terminal page already belongs to this transaction.
/// # Errors
/// Returns record validation or admission failures without changing the page.
fn edit_staged_record(
    header: QuotaHeader,
    staged: &mut [PageImage],
    page: QuotaPage,
    key: u32,
    edit: QuotaRecordEdit,
    now: u64,
) -> Result<Option<Crossings>> {
    // edit_record validates the complete fixed-width slot and computes its successor
    // before writing any bytes. It does not change the page's allocator links.
    staged
        .iter_mut()
        .find(|image| image.page == page)
        .map(|image| header.edit_record(&mut image.bytes, key, edit, now))
        .transpose()
}

/// Private logical edits to one ledger, including allocator links and the radix path.
struct QuotaFileEdit {
    /// The predecessor mapping and header remain authoritative for existing-page reads.
    stream: QuotaStream,
    /// Successor allocator state.
    header: QuotaHeader,
    /// Most recent postimage for each changed page.
    pages: Vec<PageImage>,
}

impl QuotaFileEdit {
    /// Opens the committed ledger selected by the superblock.
    /// # Errors
    /// Rejects an invalid quota inode or header and propagates lower reads.
    fn open(view: &mut EpochReadView<'_, '_>, id: InodeId, kind: QuotaKind) -> Result<Self> {
        let stream = QuotaStream::open(view, id, kind)?;
        Ok(Self {
            header: stream.header,
            stream,
            pages: Vec::new(),
        })
    }

    /// Copies the latest staged page, including a newly appended page without a physical
    /// address. Falls back to the committed stream only when no staged page matches.
    /// # Errors
    /// Copying a staged image can fail allocation. Without that image, propagates the
    /// mapping, read and copy failures of `load_committed`.
    fn load(&mut self, view: &mut EpochReadView<'_, '_>, page: QuotaPage) -> Result<PageImage> {
        if let Some(staged) = self.pages.iter().find(|staged| staged.page == page) {
            return staged.try_copy();
        }
        self.load_committed(view, page)
    }

    /// Reads the predecessor page into the stream buffer before allocating its owned copy.
    /// # Errors
    /// Rejects a missing or unwritten mapping. Observation, metadata I/O or copying the
    /// completed page can also fail.
    fn load_committed(
        &mut self,
        view: &mut EpochReadView<'_, '_>,
        page: QuotaPage,
    ) -> Result<PageImage> {
        // Allocate the owned postimage only after the exact read completes.
        let (physical, bytes) = self.stream.buffered_page(view, page)?;
        Ok(PageImage {
            page,
            physical: Some(physical),
            bytes: memory::copied_slice(bytes)?,
        })
    }

    /// Keeps a sole successor for each page across subjects which share one data page.
    /// # Errors
    /// Replacing an existing image needs no growth. Adding a page can fail allocation.
    fn store(pages: &mut Vec<PageImage>, image: PageImage) -> Result<()> {
        if let Some(staged) = pages.iter_mut().find(|staged| staged.page == image.page) {
            *staged = image;
            return Ok(());
        }
        pages.try_push(image)
    }

    /// Acquires a whole free page or appends a page to the quota inode.
    /// # Errors
    /// Rejects a corrupt free-list head and propagates read or allocation failure.
    fn allocate_page(&mut self, view: &mut EpochReadView<'_, '_>) -> Result<PageImage> {
        if let Some(free) = self.header.unused {
            let mut page = self.load(view, free)?;
            let data = self.header.data_page(&page.bytes)?;
            if data.entries != 0
                || data.previous.is_some()
                || data.next == Some(free)
                || self.header.available == Some(free)
            {
                return Err(Error::InvalidQuota);
            }
            self.header.unused = data.next;
            page.bytes.fill(0);
            return Ok(page);
        }
        Ok(PageImage {
            page: self.header.append_page()?,
            physical: None,
            bytes: memory::repeated_vec(0, QUOTA_PAGE_BYTES)?,
        })
    }

    /// Inserts usage in the available data page and advances its list when it fills.
    /// # Errors
    /// Rejects invalid page links, route cycles, duplicate subjects and inadmissible
    /// charges. Loading, allocating or retaining the edited pages can fail.
    fn insert(
        &mut self,
        view: &mut EpochReadView<'_, '_>,
        route: &[Option<QuotaPage>; 4],
        key: u32,
        edit: QuotaRecordEdit,
        now: u64,
    ) -> Result<(QuotaPage, Crossings)> {
        let mut page = if let Some(available) = self.header.available {
            let page = self.load(view, available)?;
            let data = self.header.data_page(&page.bytes)?;
            if data.previous.is_some()
                || data.next == Some(available)
                || data.is_full()
                || data.entries == 0
            {
                return Err(Error::InvalidQuota);
            }
            page
        } else {
            self.allocate_page(view)?
        };
        if route.contains(&Some(page.page)) {
            return Err(Error::InvalidQuota);
        }
        let (full, crossings) = self.header.insert_record(&mut page.bytes, key, edit, now)?;
        if full {
            let mut data = self.header.data_page(&page.bytes)?;
            if let Some(next) = data.next {
                if route.contains(&Some(next)) || self.header.unused == Some(next) {
                    return Err(Error::InvalidQuota);
                }
                let mut next_page = self.load(view, next)?;
                let mut next_header = self.header.data_page(&next_page.bytes)?;
                if next_header.previous != Some(page.page)
                    || next_header.entries == 0
                    || next_header.is_full()
                {
                    return Err(Error::InvalidQuota);
                }
                next_header.previous = None;
                next_header.write(&mut next_page.bytes)?;
                Self::store(&mut self.pages, next_page)?;
            }
            self.header.available = data.next.take();
            data.write(&mut page.bytes)?;
        } else {
            self.header.available = Some(page.page);
        }
        let id = page.page;
        Self::store(&mut self.pages, page)?;
        Ok((id, crossings))
    }

    /// Applies a subject's record change and extends missing radix paths when needed.
    /// # Errors
    /// Returns invalid routing, a quota limit denial, or pre-commit storage failure.
    fn edit(
        &mut self,
        view: &mut EpochReadView<'_, '_>,
        key: u32,
        edit: QuotaRecordEdit,
        now: u64,
    ) -> Result<Crossings> {
        let mut node = QuotaPage::ROOT;
        let mut route = [None; 4];
        let digits = key.to_be_bytes();
        for (depth, digit) in digits.into_iter().enumerate() {
            let terminal = depth == digits.len().saturating_sub(1);
            *route.get_mut(depth).ok_or(Error::InvalidQuota)? = Some(node);
            let step = route_step(self.header, &self.pages, node, digit, || {
                self.stream.buffered_page(view, node)
            })?;
            node = match step {
                RouteStep::Follow(child) => {
                    if route.contains(&Some(child)) {
                        return Err(Error::InvalidQuota);
                    }
                    if terminal {
                        if let Some(crossings) =
                            edit_staged_record(self.header, &mut self.pages, child, key, edit, now)?
                        {
                            return Ok(crossings);
                        }
                        let mut page = self.load_committed(view, child)?;
                        let crossings = self.header.edit_record(&mut page.bytes, key, edit, now)?;
                        Self::store(&mut self.pages, page)?;
                        return Ok(crossings);
                    }
                    child
                }
                RouteStep::Extend(mut current) => {
                    if terminal {
                        let (child, crossings) = self.insert(view, &route, key, edit, now)?;
                        self.header.insert_route(&mut current.bytes, digit, child)?;
                        Self::store(&mut self.pages, current)?;
                        return Ok(crossings);
                    }
                    let page = self.allocate_page(view)?;
                    let child = page.page;
                    if route.contains(&Some(child)) {
                        return Err(Error::InvalidQuota);
                    }
                    Self::store(&mut self.pages, page)?;
                    self.header.insert_route(&mut current.bytes, digit, child)?;
                    Self::store(&mut self.pages, current)?;
                    child
                }
            };
        }
        Err(Error::InvalidQuota)
    }

    /// Resolves page edits into journaled file writes, allocating normal ext4 blocks if needed.
    /// Internal quota inode growth consumes free filesystem clusters without creating a charge.
    /// # Errors
    /// Returns metadata, I/O, extent growth, or physical space exhaustion errors.
    fn stage(mut self, mutation: &mut MetadataMutation<'_, '_>, id: InodeId) -> Result<()> {
        let predecessor = self.stream.header;
        let growing = predecessor.end() != self.header.end();
        if predecessor != self.header {
            let mut info = if let Some(staged) = self
                .pages
                .iter()
                .find(|image| image.page == QuotaPage::INFO)
            {
                let info = staged.try_copy()?;
                drop(self.stream);
                info
            } else {
                let (physical, bytes) = self.stream.into_info_page(&mut mutation.volume)?;
                PageImage {
                    page: QuotaPage::INFO,
                    physical: Some(physical),
                    bytes,
                }
            };
            self.header.write_inventory(&mut info.bytes)?;
            Self::store(&mut self.pages, info)?;
        } else {
            drop(self.stream);
        }
        // Extent growth and writes need only the owned postimages, not the predecessor mapping.
        let mut growth = if growing {
            let (raw, inode) = mutation
                .volume
                .read_raw_inode_record(id)?
                .into_parsed_live()?;
            let tree = mutation.mutable_extent_tree(&inode)?;
            Some((raw, tree, inode.size()))
        } else {
            None
        };
        for page in self.pages {
            let offset = if let Some(offset) = page.physical {
                offset
            } else {
                let (_, tree, _) = growth.as_mut().ok_or(Error::InvalidQuota)?;
                quota_page_growth_offset(mutation, tree, page.page)?
            };
            mutation.stage_file_write(
                FileDataPersistence::Journaled,
                RangeWrite {
                    offset,
                    bytes: page.bytes,
                },
            )?;
        }
        if let Some((mut raw, tree, prior_size)) = growth {
            let size = prior_size.max(FileSize::from_bytes(self.header.end().offset().get()));
            raw.set_encoded_size(
                mutation
                    .volume
                    .superblock
                    .inode_data_encoding()
                    .encode_file_size(size)?,
            )?;
            mutation.stage_extent_tree(&mut raw, tree)?;
            mutation.inode_updates.insert(raw.into())?;
        }
        Ok(())
    }
}

/// Maps an appended quota page, staging a complete zero block before its first partial write.
/// # Errors
/// Rejects unsupported mappings and propagates physical allocation and size errors.
fn quota_page_growth_offset(
    mutation: &mut MetadataMutation<'_, '_>,
    tree: &mut MutableExtentTree,
    page: QuotaPage,
) -> Result<ByteOffset> {
    let block_size = mutation.volume.superblock.block_size();
    let width = u64::from(block_size.bytes());
    let position = page.offset().get();
    let logical = LogicalBlock::try_from(position.checked_div(width).ok_or(Error::InvalidQuota)?)?;
    let physical = match tree.map_logical(logical) {
        BlockMapping::Physical(block) => block,
        BlockMapping::Hole => {
            let block = mutation.allocate_extent_block(tree, logical)?;
            tree.insert_or_extend_initialized(logical, block)?;
            mutation.stage_file_write(
                FileDataPersistence::Journaled,
                RangeWrite {
                    offset: block_size.offset_of(block)?,
                    bytes: memory::repeated_vec(
                        0,
                        usize::try_from(width).map_err(|_| Error::ArithmeticOverflow)?,
                    )?,
                },
            )?;
            block
        }
        BlockMapping::Uninitialized => return Err(Error::InvalidQuota),
    };
    let in_block = position.checked_rem(width).ok_or(Error::InvalidQuota)?;
    Ok(ByteOffset::new(
        block_size
            .offset_of(physical)?
            .get()
            .checked_add(in_block)
            .ok_or(Error::ArithmeticOverflow)?,
    ))
}

impl MetadataMutation<'_, '_> {
    /// Stages the release for one partial or terminal orphan batch.
    /// # Errors
    /// An absent or undersized charge makes the recovery update invalid.
    pub(super) fn stage_orphan_quota_release(
        &mut self,
        owner: Ext4Owner,
        project: Ext4ProjectId,
        space: QuotaBytes,
        inodes: QuotaInodes,
    ) -> Result<()> {
        let charge = InodeCharge {
            owner,
            project,
            usage: (space, inodes),
        };
        let delta = QuotaDelta::between(
            charge.usage,
            (QuotaBytes::from_bytes(0), QuotaInodes::from_count(0)),
        );
        if delta.is_zero() {
            return Ok(());
        }
        for kind in [QuotaKind::User, QuotaKind::Group, QuotaKind::Project] {
            if let Some(id) = self.volume.superblock.quota_inode(kind) {
                let mut ledger = QuotaFileEdit::open(&mut self.volume, id, kind)?;
                ledger.edit(
                    &mut self.volume,
                    charge.subject(kind).tree_key(),
                    QuotaRecordEdit::Usage(delta, crate::QuotaPolicy::default()),
                    0,
                )?;
                ledger.stage(self, id)?;
            }
        }
        Ok(())
    }

    /// Derives owner transitions from the committed and staged inode records.
    /// # Errors
    /// Returns quota admission, malformed predecessor or staged metadata, and allocation errors.
    #[inline(never)]
    pub(super) fn stage_quota_usage(&mut self, now: Ext4Timestamp) -> Result<()> {
        let superblock = self.volume.superblock;
        if !superblock.has_internal_quotas() {
            return Ok(());
        }
        let mut changes = [
            (QuotaKind::User, DomainChanges::default()),
            (QuotaKind::Group, DomainChanges::default()),
            (QuotaKind::Project, DomainChanges::default()),
        ];
        for position in 0..self.inode_updates.len() {
            let staged = self
                .inode_updates
                .record_at(position)
                .ok_or(Error::InvalidInode)?;
            let id = staged.id();
            if superblock.is_quota_inode(id) {
                continue;
            }
            let after = match staged {
                StagedInodeRecord::Live(raw) => Some(InodeCharge::read(
                    raw.raw(),
                    &mut self.volume,
                    &self.xattr_updates,
                )?),
                StagedInodeRecord::Deleted(_) => None,
                StagedInodeRecord::Recovering(_) | StagedInodeRecord::Attribute(_) => continue,
            };
            let predecessor = self.volume.read_allocated_inode_record(id)?;
            let before = match predecessor {
                Some(raw) if !raw.flags()?.is_attribute_value() => {
                    Some(InodeCharge::read(&raw, &mut self.volume, &[])?)
                }
                _ => None,
            };
            for (kind, ledger) in &mut changes {
                if superblock.quota_inode(*kind).is_some() {
                    ledger.transition(*kind, before.as_ref(), after.as_ref())?;
                }
            }
        }
        let now = u64::try_from(now.seconds()).unwrap_or(0);
        let limits = core::mem::take(&mut self.quota_limits);
        for (kind, changes) in changes {
            let Some(id) = superblock.quota_inode(kind) else {
                continue;
            };
            let mut subjects = changes
                .0
                .into_iter()
                .filter(|(_, delta)| !delta.is_zero())
                .peekable();
            let mut policies = limits
                .iter()
                .filter(|(subject, _)| subject.kind() == kind)
                .peekable();
            if subjects.peek().is_none() && policies.peek().is_none() {
                continue;
            }
            let mut ledger = QuotaFileEdit::open(&mut self.volume, id, kind)?;
            let policy = match kind {
                QuotaKind::User => self.user_quota,
                QuotaKind::Group | QuotaKind::Project => crate::QuotaPolicy::default(),
            };
            for (key, delta) in subjects {
                let charge = ledger.edit(
                    &mut self.volume,
                    key,
                    QuotaRecordEdit::Usage(delta, policy),
                    now,
                );
                if kind == QuotaKind::User
                    && let Some(observe) = &mut self.user_observer
                {
                    let uid = crate::Ext4Uid::from_u32(key);
                    match charge {
                        Ok(crossings) => {
                            if crossings.soft {
                                observe(crate::UserQuotaEvent::Threshold(uid));
                            }
                            if crossings.hard {
                                observe(crate::UserQuotaEvent::Limit(uid));
                            }
                        }
                        Err(Error::DiskQuotaExceeded) => {
                            observe(crate::UserQuotaEvent::Denied(uid))
                        }
                        Err(_) => {}
                    }
                }
                charge?;
            }
            for (subject, policy) in policies {
                ledger.edit(
                    &mut self.volume,
                    subject.tree_key(),
                    QuotaRecordEdit::SpaceLimits(*policy),
                    now,
                )?;
            }
            ledger.stage(self, id)?;
        }
        Ok(())
    }
}

impl InodeCharge {
    /// Reads the physical byte charge and any per-reference EA inode charges.
    /// # Errors
    /// Returns malformed ownership, inode or attribute metadata and suspended storage reads.
    fn read(
        raw: &RawInodeRecord<Vec<u8>>,
        volume: &mut EpochReadView<'_, '_>,
        xattrs: &[BlockImage],
    ) -> Result<Self> {
        let superblock = volume.superblock;
        let inode = raw.parse()?;
        let mut inodes = 1_usize;
        if superblock.attribute_value_storage() == xattr_storage::AttributeValueStorage::Inodes {
            let body = xattr_storage::parse_inline_xattrs(raw.inline_xattr_region()?)?;
            inodes = inodes.saturating_add(body.attribute_references().count());
            if let Some(block) = raw.xattr_block()? {
                let references = super::xattr::with_xattr_image(volume, xattrs, block, |bytes| {
                    Ok(
                        xattr_storage::parse_external_xattr_block(bytes, block, &superblock)?
                            .attribute_references()
                            .count(),
                    )
                })?;
                inodes = inodes.saturating_add(references);
            }
        }
        Ok(InodeCharge {
            owner: Ext4Owner::from_disk(raw.bytes())?,
            project: raw.project_id()?,
            usage: (
                QuotaBytes::from_bytes(inode.allocation_size().bytes()),
                QuotaInodes::from_count(
                    u64::try_from(inodes).map_err(|_| Error::ArithmeticOverflow)?,
                ),
            ),
        })
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions report failures to the harness while fixture setup propagates errors"
)]
mod tests {
    use super::*;

    /// Changes limits repeatedly for two subjects that share a staged page with a third.
    ///
    /// # Errors
    /// Propagates fixture encoding, allocation, record editing and validation errors.
    ///
    /// # Panics
    /// Fails if the page identity, backing buffer or location changes, the new limits do
    /// not take effect, or unrelated usage or records change.
    #[test]
    fn terminal_quota_edits_reuse_staged_page_and_location() -> Result<()> {
        use crate::QuotaBlocks;
        use core::num::NonZeroU64;

        let mut info = [0_u8; 32];
        put_le_u32(&mut info, DiskOffset::new(0), 0xd9c0_1f11)?;
        put_le_u32(&mut info, DiskOffset::new(4), 1)?;
        put_le_u32(&mut info, DiskOffset::new(20), 3)?;
        put_le_u32(&mut info, DiskOffset::new(28), 2)?;
        let header = QuotaHeader::parse(QuotaKind::User, &info, 3072)?;
        let page = header.available.ok_or(Error::InvalidQuota)?;
        let location = ByteOffset::new(8192);
        let mut bytes = memory::repeated_vec(0, QUOTA_PAGE_BYTES)?;
        let zero = (QuotaBytes::from_bytes(0), QuotaInodes::from_count(0));
        for (key, space) in [(1000, 1024), (1001, 2048), (1002, 3072)] {
            let charge = QuotaDelta::between(
                zero,
                (QuotaBytes::from_bytes(space), QuotaInodes::from_count(1)),
            );
            let (full, _) = header.insert_record(
                &mut bytes,
                key,
                QuotaRecordEdit::Usage(charge, crate::QuotaPolicy::default()),
                100,
            )?;
            assert!(!full);
        }
        let untouched = header.record(&bytes, 1002)?;
        let pointer = bytes.as_ptr();
        let mut staged = [PageImage {
            page,
            physical: Some(location),
            bytes,
        }];
        for (key, hard) in [(1000, 8), (1001, 12), (1000, 9)] {
            let edit = QuotaRecordEdit::SpaceLimits(QuotaSpaceLimits {
                soft: None,
                hard: NonZeroU64::new(hard).map(QuotaBlocks::from_nonzero_kib),
            });
            assert_eq!(
                edit_staged_record(header, &mut staged, page, key, edit, 100)?,
                Some(Crossings::default())
            );
        }

        let image = staged.first().ok_or(Error::InvalidQuota)?;
        assert_eq!(image.page, page);
        assert_eq!(image.physical, Some(location));
        assert_eq!(image.bytes.as_ptr(), pointer);
        assert_eq!(header.data_page(&image.bytes)?.entries, 3);
        for (key, hard, space) in [(1000, 9, 1024), (1001, 12, 2048)] {
            let record = header.record(&image.bytes, key)?;
            assert_eq!(record.space_hard_limit.map(QuotaBlocks::as_u64), Some(hard));
            assert_eq!(record.space_used.as_u64(), space);
            assert_eq!(record.inodes_used.as_u64(), 1);
        }
        assert_eq!(header.record(&image.bytes, 1002)?, untouched);
        Ok(())
    }

    /// Follows committed and staged links, then snapshots missing routes on both mapped
    /// and newly appended pages.
    ///
    /// # Errors
    /// Propagates header, allocation and routing errors. A missing link must yield an
    /// editable parent without rereading a staged page.
    ///
    /// # Panics
    /// Fails if overwriting the read buffer loses a route, a staged child is not found,
    /// or a parent has the wrong physical location.
    #[test]
    fn quota_route_borrows_existing_links_and_snapshots_only_missing_parents() -> Result<()> {
        let mut info = [0_u8; 32];
        put_le_u32(&mut info, DiskOffset::new(0), 0xd9c0_1f11)?;
        put_le_u32(&mut info, DiskOffset::new(4), 1)?;
        put_le_u32(&mut info, DiskOffset::new(20), 3)?;
        let mut header = QuotaHeader::parse(QuotaKind::User, &info, 3072)?;
        let root = QuotaPage::ROOT;
        let offset = ByteOffset::new(8192);
        let mut scratch = memory::repeated_vec(0, QUOTA_PAGE_BYTES)?;
        put_le_u32(&mut scratch, DiskOffset::new(4), 2)?;
        let route = route_step(header, &[], root, 1, || Ok((offset, &scratch)))?;
        assert!(matches!(route, RouteStep::Follow(child) if child.index() == 2));

        let RouteStep::Extend(mut parent) =
            route_step(header, &[], root, 2, || Ok((offset, &scratch)))?
        else {
            return Err(Error::InvalidQuota);
        };
        scratch.fill(0);
        assert_eq!(parent.physical, Some(offset));
        let added = header.append_page()?;
        header.insert_route(&mut parent.bytes, 2, added)?;
        let staged = [parent];
        let route = route_step(header, &staged, root, 2, || Err(Error::DeviceIo))?;
        assert!(matches!(route, RouteStep::Follow(child) if child == added));
        let RouteStep::Extend(next) =
            route_step(header, &staged, root, 3, || Err(Error::DeviceIo))?
        else {
            return Err(Error::InvalidQuota);
        };
        assert_eq!(next.physical, Some(offset));
        assert_eq!(header.route(&next.bytes, 1)?.map(QuotaPage::index), Some(2));
        assert_eq!(header.route(&next.bytes, 2)?, Some(added));

        let appended = PageImage {
            page: added,
            physical: None,
            bytes: scratch,
        };
        let RouteStep::Extend(new_parent) =
            route_step(header, &[appended], added, 0, || Err(Error::DeviceIo))?
        else {
            return Err(Error::InvalidQuota);
        };
        assert_eq!(new_parent.page, added);
        assert_eq!(new_parent.physical, None);
        Ok(())
    }
}
