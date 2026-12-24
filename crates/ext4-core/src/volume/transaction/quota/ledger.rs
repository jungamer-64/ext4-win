//! Copy-on-write quota radix pages and their final file mappings.

use super::*;
use crate::disk_format::quota::QuotaDataPage;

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

/// The already validated parent of a missing radix link.
enum RouteParent {
    /// Index of the sole staged postimage for the parent page.
    Staged(usize),
    /// Snapshot of a previously committed parent and its original location.
    Committed {
        /// Physical address supplied by the predecessor mapping.
        physical: ByteOffset,
        /// Exact validated routing page.
        bytes: Vec<u8>,
    },
}

/// Either a descent through an existing link or a parent that needs one new link.
enum RouteStep {
    /// Descend into the named child.
    Follow(QuotaPage),
    /// Locate or retain the parent across allocation of the new child.
    Extend(RouteParent),
}

/// Validates the latest route with the successor header before deciding how to extend it.
/// # Errors
/// Propagates page I/O, route validation, and allocation for a missing committed link.
fn route_step<'a>(
    header: QuotaHeader,
    staged: &[PageImage],
    node: QuotaPage,
    digit: u8,
    read: impl FnOnce() -> Result<(ByteOffset, &'a [u8])>,
) -> Result<RouteStep> {
    if let Some((slot, image)) = staged
        .iter()
        .enumerate()
        .find(|(_, image)| image.page == node)
    {
        return Ok(match header.route(&image.bytes, digit)? {
            Some(child) => RouteStep::Follow(child),
            None => RouteStep::Extend(RouteParent::Staged(slot)),
        });
    }
    let (physical, bytes) = read()?;
    if let Some(child) = header.route(bytes, digit)? {
        return Ok(RouteStep::Follow(child));
    }
    Ok(RouteStep::Extend(RouteParent::Committed {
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

/// Checks the occupancy and links required of the current available head.
/// # Errors
/// Rejects invalid records, page links or available-head state.
fn available_data_page(
    header: QuotaHeader,
    available: QuotaPage,
    bytes: &[u8],
) -> Result<QuotaDataPage> {
    let data = header.data_page(bytes)?;
    if data.previous.is_some()
        || data.next == Some(available)
        || data.is_full()
        || data.entries == 0
    {
        return Err(Error::InvalidQuota);
    }
    Ok(data)
}

/// Inserts into a private available page that stays linked or is the sole available page.
/// # Errors
/// Returns duplicate-record or charge-admission errors before changing the staged page.
fn insert_staged_available(
    header: &mut QuotaHeader,
    staged: &mut [PageImage],
    route: &[Option<QuotaPage>; 4],
    key: u32,
    edit: QuotaRecordEdit,
    now: u64,
) -> Result<Option<(QuotaPage, Crossings)>> {
    let Some(available) = header.available else {
        return Ok(None);
    };
    let Some(image) = staged.iter_mut().find(|image| image.page == available) else {
        return Ok(None);
    };
    let Ok(bytes) = <&mut [u8; QUOTA_PAGE_BYTES]>::try_from(image.bytes.as_mut_slice()) else {
        return Ok(None);
    };
    let Ok(data) = available_data_page(*header, available, bytes) else {
        return Ok(None);
    };
    let Some(entries) = data.entries.checked_add(1) else {
        return Ok(None);
    };
    let successor = QuotaDataPage { entries, ..data };
    if route.contains(&Some(available))
        || (successor.is_full()
            && (key == 0 || successor.next.is_some() || header.unused == Some(available)))
    {
        return Ok(None);
    }
    // The exact page has checked occupancy and links. The ordinary insert scans every
    // slot for duplicates and computes the charge before writing one exact-width record
    // and the bounded page header. For a final insert the nonzero key must occupy the
    // sole empty slot, and neither list link can change.
    let (full, crossings) = header.insert_record(bytes, key, edit, now)?;
    if full {
        let mut data = header.data_page(bytes)?;
        if !data.is_full() || data.next.is_some() || data.previous.is_some() {
            return Err(Error::InvalidQuota);
        }
        header.available = data.next.take();
        data.write(bytes)?;
    }
    Ok(Some((available, crossings)))
}

/// Private logical edits to one ledger, including allocator links and the radix path.
pub(super) struct QuotaFileEdit {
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
    pub(super) fn open(
        view: &mut EpochReadView<'_, '_>,
        id: InodeId,
        kind: QuotaKind,
    ) -> Result<Self> {
        let stream = QuotaStream::open(view, id, kind)?;
        Ok(Self {
            header: stream.header,
            stream,
            pages: Vec::new(),
        })
    }

    /// Replaces the grace periods used by later record edits and stored with the ledger.
    pub(super) const fn set_grace(&mut self, grace: crate::QuotaGrace) {
        self.header.grace = grace;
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

    /// Installs a new route after the child edit has finished.
    /// # Errors
    /// Returns an error if the staged identity or empty digit no longer matches, or
    /// if retaining a previously committed parent fails allocation.
    fn link_child(
        pages: &mut Vec<PageImage>,
        header: QuotaHeader,
        node: QuotaPage,
        parent: RouteParent,
        digit: u8,
        child: QuotaPage,
    ) -> Result<()> {
        match parent {
            RouteParent::Staged(slot) => {
                // Child allocation only copies staged images. Both the child and any
                // available-list successor are checked against the whole current route
                // before store, which only replaces by page ID or appends. The index and
                // owned bytes therefore survive even if the staging table reallocates.
                let image = pages
                    .get_mut(slot)
                    .filter(|image| image.page == node)
                    .ok_or(Error::InvalidQuota)?;
                header.insert_route(&mut image.bytes, digit, child)
            }
            RouteParent::Committed {
                physical,
                mut bytes,
            } => {
                header.insert_route(&mut bytes, digit, child)?;
                Self::store(
                    pages,
                    PageImage {
                        page: node,
                        physical: Some(physical),
                        bytes,
                    },
                )
            }
        }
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
        if let Some(inserted) =
            insert_staged_available(&mut self.header, &mut self.pages, route, key, edit, now)?
        {
            return Ok(inserted);
        }
        let mut page = if let Some(available) = self.header.available {
            let page = self.load(view, available)?;
            available_data_page(self.header, available, &page.bytes)?;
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
    pub(super) fn edit(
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
                RouteStep::Extend(parent) => {
                    if terminal {
                        let (child, crossings) = self.insert(view, &route, key, edit, now)?;
                        Self::link_child(&mut self.pages, self.header, node, parent, digit, child)?;
                        return Ok(crossings);
                    }
                    let page = self.allocate_page(view)?;
                    let child = page.page;
                    if route.contains(&Some(child)) {
                        return Err(Error::InvalidQuota);
                    }
                    Self::store(&mut self.pages, page)?;
                    Self::link_child(&mut self.pages, self.header, node, parent, digit, child)?;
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
    pub(super) fn stage(
        mut self,
        mutation: &mut MetadataMutation<'_, '_>,
        id: InodeId,
    ) -> Result<()> {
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
            self.header.write_info(&mut info.bytes)?;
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
            let block = mutation.allocate_extent_block(tree, logical, 1)?;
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
        use crate::{QuotaBlocks, QuotaSpaceLimits};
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
            let edit = QuotaRecordEdit::Policy(QuotaEdit::Space(QuotaSpaceLimits {
                soft: None,
                hard: NonZeroU64::new(hard).map(QuotaBlocks::from_nonzero_kib),
            }));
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

    /// Fills a staged available data page to one unused slot, preserving both list links.
    ///
    /// # Errors
    /// Propagates fixture encoding and insertion failures for the valid charges.
    ///
    /// # Panics
    /// Fails if a nonfinal insertion changes allocation or bytes relative to the
    /// ordinary encoder, a duplicate changes the page, or the linked last slot does not defer.
    #[test]
    fn nonfinal_quota_inserts_reuse_staged_data_until_the_last_slot() -> Result<()> {
        let mut info = [0_u8; 32];
        put_le_u32(&mut info, DiskOffset::new(0), 0xd9c0_1f11)?;
        put_le_u32(&mut info, DiskOffset::new(4), 1)?;
        put_le_u32(&mut info, DiskOffset::new(20), 4)?;
        put_le_u32(&mut info, DiskOffset::new(28), 2)?;
        let mut header = QuotaHeader::parse(QuotaKind::User, &info, 4096)?;
        let page = header.available.ok_or(Error::InvalidQuota)?;
        let mut bytes = memory::repeated_vec(0, QUOTA_PAGE_BYTES)?;
        put_le_u32(&mut bytes, DiskOffset::new(0), 3)?;
        let next = header.data_page(&bytes)?.next.ok_or(Error::InvalidQuota)?;
        let charge = QuotaDelta::between(
            (QuotaBytes::from_bytes(0), QuotaInodes::from_count(0)),
            (QuotaBytes::from_bytes(4096), QuotaInodes::from_count(1)),
        );
        let edit = QuotaRecordEdit::Usage(charge, crate::QuotaPolicy::default());
        let (full, _) = header.insert_record(&mut bytes, 2000, edit, 100)?;
        assert!(!full);

        let pointer = bytes.as_ptr();
        let physical = Some(ByteOffset::new(8192));
        let route = [Some(QuotaPage::ROOT), None, None, None];
        let mut expected = memory::copied_slice(&bytes)?;
        let mut staged = [PageImage {
            page,
            physical,
            bytes,
        }];
        assert_eq!(
            insert_staged_available(&mut header, &mut staged, &route, 2000, edit, 100),
            Err(Error::InvalidQuota)
        );
        assert_eq!(staged.first().ok_or(Error::InvalidQuota)?.bytes, expected);
        for uid in 2001..=2012 {
            let (full, crossings) = header.insert_record(&mut expected, uid, edit, 100)?;
            assert!(!full);
            assert_eq!(
                insert_staged_available(&mut header, &mut staged, &route, uid, edit, 100)?,
                Some((page, crossings))
            );
            let image = staged.first().ok_or(Error::InvalidQuota)?;
            assert_eq!(image.bytes.as_ptr(), pointer);
            assert_eq!(image.bytes, expected);
            assert_eq!(image.physical, physical);
        }
        assert_eq!(
            insert_staged_available(&mut header, &mut staged, &route, 2013, edit, 100)?,
            None
        );
        let image = staged.first().ok_or(Error::InvalidQuota)?;
        let data = header.data_page(&image.bytes)?;
        assert_eq!(data.entries, 13);
        assert_eq!(data.next, Some(next));
        assert_eq!(data.previous, None);
        assert_eq!(header.available, Some(page));
        assert_eq!(image.bytes, expected);
        let (full, _) = header.insert_record(&mut expected, 2013, edit, 100)?;
        assert!(full);
        Ok(())
    }

    /// Fills an already staged quota page that has no next page on the available list.
    /// # Errors
    /// Propagates quota fixture encoding, parsing, allocation and record update failures.
    /// # Panics
    /// Panics if the final record changes the owning allocation or leaves a full head available.
    #[test]
    fn final_unlinked_quota_insert_keeps_its_page_and_clears_the_head() -> Result<()> {
        let mut info = [0_u8; 32];
        put_le_u32(&mut info, DiskOffset::new(0), 0xd9c0_1f11)?;
        put_le_u32(&mut info, DiskOffset::new(4), 1)?;
        put_le_u32(&mut info, DiskOffset::new(20), 3)?;
        put_le_u32(&mut info, DiskOffset::new(28), 2)?;
        let mut header = QuotaHeader::parse(QuotaKind::User, &info, 3072)?;
        let page = header.available.ok_or(Error::InvalidQuota)?;
        let mut bytes = memory::repeated_vec(0, QUOTA_PAGE_BYTES)?;
        let charge = QuotaDelta::between(
            (QuotaBytes::from_bytes(0), QuotaInodes::from_count(0)),
            (QuotaBytes::from_bytes(4096), QuotaInodes::from_count(1)),
        );
        let edit = QuotaRecordEdit::Usage(charge, crate::QuotaPolicy::default());
        for uid in 2000..=2012 {
            let (full, _) = header.insert_record(&mut bytes, uid, edit, 100)?;
            assert!(!full);
        }
        let route = [Some(QuotaPage::ROOT), None, None, None];
        let physical = Some(ByteOffset::new(8192));
        let pointer = bytes.as_ptr();
        let mut expected = memory::copied_slice(&bytes)?;
        let mut staged = [PageImage {
            page,
            physical,
            bytes,
        }];
        let before_header = header;
        assert_eq!(
            insert_staged_available(&mut header, &mut [], &route, 2013, edit, 100)?,
            None
        );
        assert_eq!(
            insert_staged_available(&mut header, &mut staged, &route, 0, edit, 100)?,
            None
        );
        assert_eq!(
            insert_staged_available(&mut header, &mut staged, &route, 2000, edit, 100),
            Err(Error::InvalidQuota)
        );
        assert_eq!(header, before_header);
        assert_eq!(staged.first().ok_or(Error::InvalidQuota)?.bytes, expected);

        let (full, crossings) = before_header.insert_record(&mut expected, 2013, edit, 100)?;
        assert!(full);
        let mut data = before_header.data_page(&expected)?;
        let mut expected_header = before_header;
        expected_header.available = data.next.take();
        data.write(&mut expected)?;

        assert_eq!(
            insert_staged_available(&mut header, &mut staged, &route, 2013, edit, 100)?,
            Some((page, crossings))
        );
        let image = staged.first().ok_or(Error::InvalidQuota)?;
        assert_eq!(header, expected_header);
        assert_eq!(header.available, None);
        assert_eq!(image.physical, physical);
        assert_eq!(image.bytes.as_ptr(), pointer);
        assert_eq!(image.bytes, expected);
        let after = header.data_page(&image.bytes)?;
        assert!(after.is_full());
        assert_eq!(after.next, None);
        assert_eq!(after.previous, None);
        let record = header.record(&image.bytes, 2013)?;
        assert_eq!(record.space_used.as_u64(), 4096);
        assert_eq!(record.inodes_used.as_u64(), 1);
        Ok(())
    }

    /// Links committed, staged mapped, and staged appended parents in turn.
    ///
    /// # Errors
    /// Propagates header, allocation and routing errors. A staged route must not reread
    /// the committed stream.
    ///
    /// # Panics
    /// Fails if the committed snapshot loses bytes, or linking a staged parent
    /// changes its backing allocation, physical location, or any other route.
    #[test]
    fn quota_route_snapshots_committed_parent_and_reuses_staged_parents() -> Result<()> {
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

        let RouteStep::Extend(parent @ RouteParent::Committed { .. }) =
            route_step(header, &[], root, 2, || Ok((offset, &scratch)))?
        else {
            return Err(Error::InvalidQuota);
        };
        let mut expected = [0; QUOTA_PAGE_BYTES];
        put_le_u32(&mut expected, DiskOffset::new(4), 2)?;
        scratch.fill(0);
        let added = header.append_page()?;
        let mut staged = Vec::new();
        QuotaFileEdit::link_child(&mut staged, header, root, parent, 2, added)?;
        let route = route_step(header, &staged, root, 2, || Err(Error::DeviceIo))?;
        assert!(matches!(route, RouteStep::Follow(child) if child == added));

        let image = staged.first().ok_or(Error::InvalidQuota)?;
        let mapped_ptr = image.bytes.as_ptr();
        assert_eq!(image.physical, Some(offset));
        let RouteStep::Extend(parent @ RouteParent::Staged(0)) =
            route_step(header, &staged, root, 3, || Err(Error::DeviceIo))?
        else {
            return Err(Error::InvalidQuota);
        };
        let appended_page = header.append_page()?;
        let appended_ptr = scratch.as_ptr();
        QuotaFileEdit::store(
            &mut staged,
            PageImage {
                page: appended_page,
                physical: None,
                bytes: scratch,
            },
        )?;
        QuotaFileEdit::link_child(&mut staged, header, root, parent, 3, appended_page)?;
        let image = staged.first().ok_or(Error::InvalidQuota)?;
        put_le_u32(&mut expected, DiskOffset::new(8), added.index())?;
        put_le_u32(&mut expected, DiskOffset::new(12), appended_page.index())?;
        assert_eq!(image.page, root);
        assert_eq!(image.physical, Some(offset));
        assert_eq!(image.bytes.as_ptr(), mapped_ptr);
        assert_eq!(image.bytes.as_slice(), &expected);

        let RouteStep::Extend(parent @ RouteParent::Staged(1)) =
            route_step(header, &staged, appended_page, 0, || Err(Error::DeviceIo))?
        else {
            return Err(Error::InvalidQuota);
        };
        let child = header.append_page()?;
        QuotaFileEdit::link_child(&mut staged, header, appended_page, parent, 0, child)?;
        let image = staged.get(1).ok_or(Error::InvalidQuota)?;
        expected.fill(0);
        put_le_u32(&mut expected, DiskOffset::new(0), child.index())?;
        assert_eq!(image.page, appended_page);
        assert_eq!(image.physical, None);
        assert_eq!(image.bytes.as_ptr(), appended_ptr);
        assert_eq!(image.bytes.as_slice(), &expected);
        Ok(())
    }
}
