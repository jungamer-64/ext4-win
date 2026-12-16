//! Copy-on-write quota radix pages and their final file mappings.

use super::*;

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
