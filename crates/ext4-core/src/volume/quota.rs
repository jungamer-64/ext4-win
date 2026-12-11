//! Operation-local access to private ext4 quota metadata.

use super::scope::*;
use super::view::EpochReadView;
use crate::disk_format::quota::{QUOTA_PAGE_BYTES, QuotaHeader, QuotaPage};
use crate::disk_format::superblock::RecoveryState;
use crate::{QuotaBytes, QuotaGrace, QuotaInodes, QuotaKind, QuotaRecord, QuotaSubject};
use core::num::NonZeroU64;

/// Whether the mounted view can expose committed quota records.
#[derive(Clone, Copy, Debug)]
pub(super) enum QuotaVisibility {
    /// Home or recovered view can answer accounting queries.
    Current,
    /// The selected mount skipped a journal that could contain newer accounting records.
    NeedsReplay,
}

impl QuotaVisibility {
    /// Preserves the mount decision independently of the superblock's persistent dirty marker.
    pub(super) fn for_mount(access: super::MountAccess, superblock: Superblock) -> Self {
        if matches!(
            access,
            super::MountAccess::ReadOnly {
                recovery: super::ReadOnlyRecovery::NoLoad
            }
        ) && superblock.recovery_state() == RecoveryState::NeedsRecovery
        {
            Self::NeedsReplay
        } else {
            Self::Current
        }
    }

    /// # Errors
    /// A view that skipped required replay cannot authoritatively report quota usage.
    pub(super) const fn require_current(self) -> Result<()> {
        match self {
            Self::Current => Ok(()),
            Self::NeedsReplay => Err(Error::QuotaRecoveryRequired),
        }
    }
}

/// A single internal quota stream. The cursor maps ext4 blocks; quota pages remain 1 KiB.
struct QuotaStream {
    /// Resolves extents for the current view only.
    mapping: ExtentMappingCursor,
    /// Bounds established from the same inode and its on-disk header.
    header: QuotaHeader,
    /// Reusable page buffer, including across ext4 blocks larger than a quota page.
    page: Vec<u8>,
}

impl QuotaStream {
    /// Opens an internal stream without granting namespace or mutation authority.
    ///
    /// # Errors
    /// Rejects a non-regular, unlinked or protected inode and missing initialized metadata.
    /// Storage suspensions are propagated to the operation owning the view.
    fn open(view: &mut EpochReadView<'_, '_>, id: InodeId, kind: QuotaKind) -> Result<Self> {
        let inode = view
            .read_allocated_inode_record(id)?
            .ok_or(Error::InvalidQuota)?
            .parse()?;
        if inode.kind() != InodeKind::File
            || inode.links_count() != Ext4LinkCount::ONE
            || inode.protection().is_encrypted()
            || inode.protection().is_verity()
        {
            return Err(Error::InvalidQuota);
        }
        let InodeStorage::Extents(root) = inode.storage() else {
            return Err(Error::InvalidQuota);
        };
        let mut mapping = ExtentMappingCursor::new(
            root,
            view.superblock.block_size(),
            view.extent_tree_context(&inode),
        )?;
        let mut page = memory::repeated_vec(0, QUOTA_PAGE_BYTES)?;
        read_page(view, &mut mapping, QuotaPage::INFO, &mut page)?;
        let header = QuotaHeader::parse(kind, &page, inode.size().bytes())?;
        Ok(Self {
            mapping,
            header,
            page,
        })
    }

    /// Looks up exactly one record by the four radix bytes of its 32-bit identity.
    ///
    /// # Errors
    /// Storage or corruption failures, including a cycle on this route, cannot be
    /// interpreted as an absent record.
    fn lookup(
        &mut self,
        view: &mut EpochReadView<'_, '_>,
        key: u32,
    ) -> Result<Option<QuotaRecord>> {
        if self.read_terminal(view, key)?.is_none() {
            return Ok(None);
        }
        self.header.record(&self.page, key).map(Some)
    }

    /// Loads the selected terminal page and identifies its initialized location in this view.
    /// # Errors
    /// Returns storage or corruption failures, including a cycle on the selected route.
    fn read_terminal(
        &mut self,
        view: &mut EpochReadView<'_, '_>,
        key: u32,
    ) -> Result<Option<ByteOffset>> {
        let mut page = QuotaPage::ROOT;
        let mut ancestors = [None; 4];
        for (depth, digit) in key.to_be_bytes().into_iter().enumerate() {
            *ancestors.get_mut(depth).ok_or(Error::InvalidQuota)? = Some(page);
            read_page(view, &mut self.mapping, page, &mut self.page)?;
            let Some(child) = self.header.route(&self.page, digit)? else {
                return Ok(None);
            };
            if ancestors.contains(&Some(child)) {
                return Err(Error::InvalidQuota);
            }
            page = child;
        }
        read_page(view, &mut self.mapping, page, &mut self.page).map(Some)
    }

    /// Finds a radix key at or after the inclusive lower bound without probing empty IDs.
    ///
    /// # Errors
    /// A cycle or a terminal link without its record makes the search result invalid.
    fn next(
        &mut self,
        view: &mut EpochReadView<'_, '_>,
        page: QuotaPage,
        minimum: &[u8],
        prefix: u32,
        mut ancestors: [Option<QuotaPage>; 4],
    ) -> Result<Option<(u32, QuotaRecord)>> {
        if ancestors.contains(&Some(page)) {
            return Err(Error::InvalidQuota);
        }
        let Some((&first, suffix)) = minimum.split_first() else {
            read_page(view, &mut self.mapping, page, &mut self.page)?;
            return self
                .header
                .record(&self.page, prefix)
                .map(|record| Some((prefix, record)));
        };
        let slot = ancestors
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Error::InvalidQuota)?;
        *slot = Some(page);
        let mut routes = memory::repeated_vec(0, QUOTA_PAGE_BYTES)?;
        read_page(view, &mut self.mapping, page, &mut routes)?;
        self.header.validate_routes(&routes)?;
        for digit in first..=u8::MAX {
            let Some(child) = self.header.child(&routes, digit)? else {
                continue;
            };
            let minimum = if digit == first {
                suffix
            } else {
                [0; 4].get(..suffix.len()).ok_or(Error::InvalidQuota)?
            };
            if let Some(record) = self.next(
                view,
                child,
                minimum,
                (prefix << 8) | u32::from(digit),
                ancestors,
            )? {
                return Ok(Some(record));
            }
        }
        Ok(None)
    }
}

/// Reads quota payload through the metadata channel so committed and recovery overlays apply.
///
/// # Errors
/// A reachable quota page must map to initialized storage. Holes or unwritten extents
/// would otherwise look like an empty routing page.
fn read_page(
    view: &mut EpochReadView<'_, '_>,
    mapping: &mut ExtentMappingCursor,
    page: QuotaPage,
    output: &mut [u8],
) -> Result<ByteOffset> {
    let block_size = view.superblock.block_size();
    let position = page.offset().get();
    let block_bytes = u64::from(block_size.bytes());
    let logical = LogicalBlock::try_from(
        position
            .checked_div(block_bytes)
            .ok_or(Error::InvalidQuota)?,
    )?;
    let offset = position
        .checked_rem(block_bytes)
        .ok_or(Error::InvalidQuota)?;
    let ExtentBlockRun::Initialized { physical_start, .. } =
        mapping.map_run(logical, NonZeroU64::MIN, &mut view.device)?
    else {
        return Err(Error::InvalidQuota);
    };
    let physical = block_size
        .offset_of(physical_start)?
        .get()
        .checked_add(offset)
        .ok_or(Error::ArithmeticOverflow)?;
    let physical = ByteOffset::new(physical);
    view.device.read_metadata_exact_at(physical, output)?;
    Ok(physical)
}

impl EpochReadView<'_, '_> {
    /// Stages one positive release against the existing record in each enabled quota domain.
    /// The caller must publish these postimages in the same batch that retires the allocation.
    ///
    /// # Errors
    /// Rejects a missing or undersized charge; the caller must discard all staged images.
    pub(super) fn release_quota_usage(
        &mut self,
        images: &mut super::metadata_image::MetadataImages,
        owner: Ext4Owner,
        project: crate::Ext4ProjectId,
        space: QuotaBytes,
        inodes: QuotaInodes,
    ) -> Result<()> {
        if space.as_u64() == 0 && inodes.as_u64() == 0 {
            return Ok(());
        }
        for subject in [
            QuotaSubject::User(owner.uid()),
            QuotaSubject::Group(owner.gid()),
            QuotaSubject::Project(project),
        ] {
            let Some(id) = self.superblock.quota_inode(subject.kind()) else {
                continue;
            };
            let mut stream = QuotaStream::open(self, id, subject.kind())?;
            let key = subject.tree_key();
            let offset = stream
                .read_terminal(self, key)?
                .ok_or(Error::InvalidQuota)?;
            stream
                .header
                .release(&mut stream.page, key, space, inodes)?;
            images.patch(self, offset, &stream.page)?;
        }
        Ok(())
    }
    /// Validates the fixed on-disk entry points of every declared internal quota stream.
    ///
    /// # Errors
    /// Propagates incomplete I/O and rejects malformed headers or root pages before publication.
    pub(super) fn validate_quota_roots(&mut self) -> Result<()> {
        for kind in [QuotaKind::User, QuotaKind::Group, QuotaKind::Project] {
            if let Some(id) = self.superblock.quota_inode(kind) {
                let mut stream = QuotaStream::open(self, id, kind)?;
                read_page(self, &mut stream.mapping, QuotaPage::ROOT, &mut stream.page)?;
                stream.header.route(&stream.page, 0)?;
            }
        }
        Ok(())
    }

    /// Reads a subject in the current view after the caller establishes that replay was applied.
    ///
    /// # Errors
    /// Distinguishes malformed quota metadata from an absent subject or quota stream.
    pub(super) fn quota_record(&mut self, subject: QuotaSubject) -> Result<Option<QuotaRecord>> {
        let Some(id) = self.superblock.quota_inode(subject.kind()) else {
            return Ok(None);
        };
        QuotaStream::open(self, id, subject.kind())?.lookup(self, subject.tree_key())
    }

    /// Reads the grace intervals of an admitted accounting domain.
    ///
    /// # Errors
    /// Propagates corrupt or inaccessible quota headers, independent of absent quota domains.
    pub(super) fn quota_grace(&mut self, kind: QuotaKind) -> Result<Option<QuotaGrace>> {
        self.superblock
            .quota_inode(kind)
            .map(|id| QuotaStream::open(self, id, kind).map(|stream| stream.header.grace))
            .transpose()
    }

    /// Finds the first stored user quota at or above an inclusive UID.
    ///
    /// # Errors
    /// Propagates invalid metadata, storage failure and suspension while walking the radix tree.
    pub(super) fn next_user_quota(
        &mut self,
        minimum: crate::Ext4Uid,
    ) -> Result<Option<(crate::Ext4Uid, QuotaRecord)>> {
        let Some(id) = self.superblock.quota_inode(QuotaKind::User) else {
            return Ok(None);
        };
        QuotaStream::open(self, id, QuotaKind::User)?
            .next(
                self,
                QuotaPage::ROOT,
                &minimum.as_u32().to_be_bytes(),
                0,
                [None; 4],
            )
            .map(|record| record.map(|(uid, usage)| (crate::Ext4Uid::from_u32(uid), usage)))
    }
}
