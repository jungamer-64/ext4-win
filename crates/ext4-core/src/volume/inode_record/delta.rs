//! Recorded inode bytes establish layout validity without granting allocation or publication.
use super::{
    AllocatedInodeRecord, InodeRecordLayout, LiveInodeRecord, NamedInodeRecord, RawInodeRecord,
    SpecialInodeRecord,
};
use crate::disk_format::xattr::ParsedXattrs;

use crate::disk::block::BlockSize;
use crate::disk::endian::{DiskOffset, le_u16, le_u32};
use crate::disk_format::extent::{ExtentTreeContext, MutableExtentTree};
use crate::disk_format::inode::record::{
    INODE_FLAGS_OFFSET, INODE_GENERATION_OFFSET, INODE_LINKS_COUNT_OFFSET, INODE_MODE_OFFSET,
};
use crate::disk_format::inode::{
    DirectorySize, Ext4LinkCount, FileAllocationSize, InodeFlags, InodeGeneration, InodeKind,
    InodeMode, InodeStorage, SpecialInodeKind,
};
use crate::disk_format::xattr as xattr_storage;
use crate::error::{Error, Result};
use crate::memory;
use alloc::vec::Vec;

/// Inline payload includes the complete attribute body; mapping operands carry no such body.
#[derive(Debug)]
enum DeltaPayload<'a> {
    /// Extent roots and allocation remain the replay planner's responsibility.
    Mapping,
    /// Parsed slots remain borrowed from the same immutable complete record.
    Inline(ParsedXattrs<'a>),
}

/// Wire width and attribute bounds are established before selecting an inode transition.
#[derive(Debug)]
pub(in crate::volume) struct DeltaInodeImage<'a> {
    /// The authenticated program owns this immutable operand for the whole resolution pass.
    bytes: &'a [u8],
    /// Extra fields and the attribute body have a single validated boundary.
    layout: InodeRecordLayout,
    /// Payload interpretation cannot change independently of the borrowed bytes.
    payload: DeltaPayload<'a>,
}
impl<'a> DeltaInodeImage<'a> {
    /// Full inline records are required; mapped storage carries precisely the declared extra fields.
    /// This establishes representation validity only, not ownership of referenced attribute inodes.
    /// # Errors
    /// Rejects truncated/oversized operands, wrong widths, malformed extra fields or attribute tables.
    pub(in crate::volume) fn parse(bytes: &'a [u8], record_bytes: usize) -> Result<Self> {
        if bytes.len() < 128 || bytes.len() > record_bytes {
            return Err(Error::InvalidInode);
        }
        let layout = InodeRecordLayout::parse(bytes)?;
        let payload = if InodeFlags::from_u32(le_u32(bytes, DiskOffset::new(INODE_FLAGS_OFFSET))?)
            .has_inline_data()
        {
            if bytes.len() != record_bytes {
                return Err(Error::InvalidInode);
            }
            let attributes = xattr_storage::parse_inline_xattrs(
                bytes
                    .get(layout.xattr_offset()..)
                    .ok_or(Error::InvalidInode)?,
            )?;
            if attributes.inline_data().is_none() {
                return Err(Error::InvalidInode);
            }
            DeltaPayload::Inline(attributes)
        } else {
            if bytes.len() != layout.xattr_offset() {
                return Err(Error::InvalidInode);
            }
            DeltaPayload::Mapping
        };
        Ok(Self {
            bytes,
            layout,
            payload,
        })
    }

    /// Recorded generation is an identity observation, never permission to replace an occupied slot.
    /// # Errors
    /// Rejects a truncated generation field.
    pub(in crate::volume) fn generation(&self) -> Result<InodeGeneration> {
        le_u32(self.bytes, DiskOffset::new(INODE_GENERATION_OFFSET)).map(InodeGeneration::from_u32)
    }

    /// Whether the inode had no name when it was recorded.
    /// # Errors
    /// Rejects a truncated link count.
    pub(in crate::volume) fn is_unlinked(&self) -> Result<bool> {
        Ok(le_u16(self.bytes, DiskOffset::new(INODE_LINKS_COUNT_OFFSET))? == 0)
    }

    /// Generation and attribute-block spans must match; the recorded layout must leave the base
    /// record's attribute body where it is.
    /// # Errors
    /// Rejects a malformed extra-field boundary in the base record.
    fn fits(&self, base: &RawInodeRecord<Vec<u8>>) -> Result<bool> {
        let original = base.bytes();
        Ok(
            self.layout.xattr_offset() == InodeRecordLayout::parse(original)?.xattr_offset()
                && original.get(100..108) == self.bytes.get(100..108)
                && original.get(118..120) == self.bytes.get(118..120),
        )
    }

    /// Copies every metadata field except the block charge, `i_block` and the attribute body.
    /// # Errors
    /// Returns a record shorter than its declared extra fields.
    fn copy_metadata(&self, base: &mut RawInodeRecord<Vec<u8>>) -> Result<()> {
        for span in [0..28, 32..40, 100..116, 118..self.layout.xattr_offset()] {
            memory::copy_exact(
                base.bytes
                    .get_mut(span.clone())
                    .ok_or(Error::InvalidInode)?,
                self.bytes.get(span).ok_or(Error::InvalidInode)?,
            )?;
        }
        Ok(())
    }

    /// Restores the metadata of an object under the role that its base record has.
    /// # Errors
    /// Rejects an image that changes the role, identity, storage or attributes of the object,
    /// malformed metadata or allocation failure.
    pub(in crate::volume) fn restore_named(
        self,
        base: NamedInodeRecord,
    ) -> Result<NamedInodeRecord> {
        match base {
            NamedInodeRecord::Stream(base) => self.restore(base).map(NamedInodeRecord::Stream),
            NamedInodeRecord::Special(base) => self.restore_special(base),
        }
    }

    /// Restores a pipe, socket or device node. Its device number is part of its identity.
    /// # Errors
    /// Rejects zero links, another kind, generation, device or attribute block, and flags that
    /// describe a payload.
    fn restore_special(self, base: SpecialInodeRecord) -> Result<NamedInodeRecord> {
        let kind = base.kind();
        let mut raw = base.into_raw();
        if !self.fits(&raw)?
            || self.is_unlinked()?
            || SpecialInodeKind::of_record(self.bytes)? != Some(kind)
            || raw.bytes().get(40..100) != self.bytes.get(40..100)
        {
            return Err(Error::UnsupportedJournal);
        }
        self.copy_metadata(&mut raw)?;
        NamedInodeRecord::parse(raw)
    }

    /// Restores metadata and resident file bytes without changing mapping or attribute ownership.
    /// Directory namespace bodies are reconstructed from bindings and retain their current layout.
    /// # Errors
    /// Rejects zero links, changed identity/storage/attributes, malformed metadata or allocation failure.
    pub(in crate::volume) fn restore(self, mut base: LiveInodeRecord) -> Result<LiveInodeRecord> {
        let inode = base.parse()?;
        let directory = inode.kind() == InodeKind::Directory;
        let recorded_flags =
            InodeFlags::from_u32(le_u32(self.bytes, DiskOffset::new(INODE_FLAGS_OFFSET))?);
        let flags_match = if directory {
            inode.flags().same_directory_policy(recorded_flags)
        } else {
            inode.flags() == recorded_flags
        };
        let original = base.raw.bytes();
        if !self.fits(&base.raw)?
            || self.is_unlinked()?
            || inode.kind()
                != InodeMode::from_disk(le_u16(self.bytes, DiskOffset::new(INODE_MODE_OFFSET))?)?
                    .kind()
            || !flags_match
            || (directory && !recorded_flags.has_extent_tree() && !recorded_flags.has_inline_data())
        {
            return Err(Error::UnsupportedJournal);
        }
        match &self.payload {
            DeltaPayload::Mapping => {
                if !directory
                    && !matches!(inode.storage(), InodeStorage::Extents(_))
                    && original.get(40..100) != self.bytes.get(40..100)
                {
                    return Err(Error::UnsupportedJournal);
                }
            }
            DeltaPayload::Inline(attributes) => {
                if directory {
                    let _source = crate::disk_format::inode::InodeData::parse(
                        base.id(),
                        self.bytes,
                        base.raw.encoding,
                    )?;
                }
                let original_attributes =
                    xattr_storage::parse_inline_xattrs(base.raw.inline_xattr_region()?)?;
                if !original_attributes.same_non_payload_bindings(attributes) {
                    return Err(Error::UnsupportedJournal);
                }
            }
        }
        self.copy_metadata(&mut base.raw)?;
        if matches!(self.payload, DeltaPayload::Inline(_)) && !directory {
            for span in [40..100, self.layout.xattr_offset()..self.bytes.len()] {
                memory::copy_exact(
                    base.raw
                        .bytes
                        .get_mut(span.clone())
                        .ok_or(Error::InvalidInode)?,
                    self.bytes.get(span).ok_or(Error::InvalidInode)?,
                )?;
            }
        }
        if directory {
            base.raw.set_flags(inode.flags())?;
            base.raw.set_encoded_size(
                base.raw
                    .encoding
                    .encode_directory_size(DirectorySize::from_bytes(inode.size().bytes()))?,
            )?;
        }
        base.raw.into_live()
    }

    /// New allocations acquire only storage described completely by this record and range operands.
    /// Inline attribute references need independent acquisition and therefore cannot be imported.
    /// # Errors
    /// Rejects missing payload bodies, unsupported/protected storage, attribute ownership or metadata.
    pub(in crate::volume) fn initialize(
        self,
        mut allocation: AllocatedInodeRecord,
        block_size: BlockSize,
    ) -> Result<NamedInodeRecord> {
        if self.bytes.len() > allocation.raw.bytes.len()
            || (matches!(self.payload, DeltaPayload::Inline(_))
                && self.bytes.len() != allocation.raw.bytes.len())
        {
            return Err(Error::InvalidInode);
        }
        if let DeltaPayload::Inline(attributes) = &self.payload
            && attributes.attribute_references().next().is_some()
        {
            return Err(Error::UnsupportedJournal);
        }
        memory::copy_exact(
            allocation
                .raw
                .bytes
                .get_mut(..self.bytes.len())
                .ok_or(Error::InvalidInode)?,
            self.bytes,
        )?;
        if self.is_unlinked()? {
            // The names left in the directories decide whether the object lasts. Until they are
            // counted, it is as complete as any other creation.
            allocation.raw.set_links_count(Ext4LinkCount::TWO)?;
        }
        if SpecialInodeKind::of_record(&allocation.raw.bytes)?.is_some() {
            // The image is the only source of a new device's number, so `i_block` stays as recorded.
            if allocation.raw.xattr_block()?.is_some() {
                return Err(Error::UnsupportedJournal);
            }
            allocation.raw.set_encoded_allocation_size(
                allocation
                    .raw
                    .encoding
                    .encode_allocation_size(FileAllocationSize::from_bytes(0))?,
            )?;
            return NamedInodeRecord::parse(allocation.raw);
        }
        let kind = InodeMode::from_disk(allocation.raw.mode()?)?.kind();
        if matches!(self.payload, DeltaPayload::Mapping) {
            if kind != InodeKind::Symlink || allocation.raw.flags()?.has_extent_tree() {
                let empty = MutableExtentTree::from_extents(Vec::new())?
                    .serialize(block_size, ExtentTreeContext::none())?;
                allocation.raw.set_extent_root_bytes(empty.inode_root())?;
            }
            if kind == InodeKind::Directory {
                allocation
                    .raw
                    .set_flags(allocation.raw.flags()?.without_indexed_directory())?;
                allocation.raw.set_encoded_size(
                    allocation
                        .raw
                        .encoding
                        .encode_directory_size(DirectorySize::from_bytes(0))?,
                )?;
            }
        }
        allocation.raw.set_encoded_allocation_size(
            allocation
                .raw
                .encoding
                .encode_allocation_size(FileAllocationSize::from_bytes(0))?,
        )?;
        let inode = allocation.raw.parse()?;
        if matches!(inode.storage(), InodeStorage::UnsupportedBlockMap)
            || inode.protection().is_encrypted()
            || inode.protection().is_verity()
            || allocation.raw.xattr_block()?.is_some()
        {
            return Err(Error::UnsupportedJournal);
        }
        allocation.raw.into_live().map(NamedInodeRecord::Stream)
    }
}
