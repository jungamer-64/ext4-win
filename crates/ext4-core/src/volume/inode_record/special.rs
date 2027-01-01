//! Linked pipes, sockets and device nodes, which log replay must rewrite without stream access.
use super::{DeletedInodeRecord, LiveInodeRecord, RawInodeRecord};
use crate::disk::endian::{DiskOffset, le_u16, le_u32};
use crate::disk_format::inode::record::{INODE_CTIME_OFFSET, INODE_LINKS_COUNT_OFFSET};
use crate::disk_format::inode::{Ext4LinkCount, FileAllocationSize, InodeId, SpecialInodeKind};
use crate::disk_format::superblock::Superblock;
use crate::error::{Error, Result};
use alloc::vec::Vec;

/// Linked inode whose `i_block` field is empty or holds a device number.
#[derive(Debug, Eq, PartialEq)]
pub(in crate::volume) struct SpecialInodeRecord {
    /// Decoded once; no transition of this type changes the mode's type bits.
    kind: SpecialInodeKind,
    /// The attributes in this record and its external attribute block are its only storage.
    raw: RawInodeRecord<Vec<u8>>,
}

impl SpecialInodeRecord {
    /// Selects the entry type that names of this inode carry.
    pub(in crate::volume) const fn kind(&self) -> SpecialInodeKind {
        self.kind
    }

    /// Record image for attribute release and allocation accounting.
    pub(in crate::volume) const fn raw(&self) -> &RawInodeRecord<Vec<u8>> {
        &self.raw
    }

    /// Gives up the linked role, either for serialization or because the number changed owners.
    pub(in crate::volume) fn into_raw(self) -> RawInodeRecord<Vec<u8>> {
        self.raw
    }

    /// Independent working copy for a staged edit.
    /// # Errors
    /// Propagates allocation failure.
    pub(in crate::volume) fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            kind: self.kind,
            raw: self.raw.try_clone_record()?,
        })
    }

    /// Installs the number of names that the final directories hold, without a clock mutation.
    /// # Errors
    /// Returns a truncated link-count field.
    pub(in crate::volume) fn replace_links(&mut self, links: Ext4LinkCount) -> Result<()> {
        self.raw.set_links_count(links)
    }

    /// Ends an inode that no directory names any more. Replay has no clock of its own, so the last
    /// recorded change time becomes the deletion time.
    /// # Errors
    /// Returns truncated link, time, allocation or attribute fields.
    pub(in crate::volume) fn retire_replayed(mut self) -> Result<DeletedInodeRecord> {
        let recorded = le_u32(&self.raw.bytes, DiskOffset::new(INODE_CTIME_OFFSET))?.max(1);
        self.raw.set_deletion_time(recorded)?;
        self.raw.set_deleted_links_count()?;
        self.raw.set_encoded_allocation_size(
            self.raw
                .encoding
                .encode_allocation_size(FileAllocationSize::from_bytes(0))?,
        )?;
        self.raw.set_xattr_block(None)?;
        self.raw.clear_inline_xattr_region()?;
        Ok(DeletedInodeRecord { raw: self.raw })
    }

    /// Seals the staged image for its home block.
    /// # Errors
    /// Returns truncated checksum or generation fields.
    pub(super) fn refresh_checksum(&mut self, superblock: &Superblock) -> Result<()> {
        self.raw.refresh_checksum(superblock)
    }
}

/// Any linked namespace inode. Ordinary mutations accept only the stream role; a log written by
/// Linux can change either.
#[derive(Debug)]
pub(in crate::volume) enum NamedInodeRecord {
    /// Files, directories and symbolic links.
    Stream(LiveInodeRecord),
    /// Pipes, sockets and device nodes.
    Special(SpecialInodeRecord),
}

impl NamedInodeRecord {
    /// Selects the role from the mode field before interpreting `i_block`.
    /// # Errors
    /// Rejects an inode without links, unknown mode types and layouts that do not fit the role.
    pub(in crate::volume) fn parse(raw: RawInodeRecord<Vec<u8>>) -> Result<Self> {
        let Some(kind) = SpecialInodeKind::of_record(&raw.bytes)? else {
            return raw.into_live().map(Self::Stream);
        };
        if le_u16(&raw.bytes, DiskOffset::new(INODE_LINKS_COUNT_OFFSET))? == 0 {
            return Err(Error::InvalidInode);
        }
        Ok(Self::Special(SpecialInodeRecord { kind, raw }))
    }

    /// Identity shared by both roles.
    pub(in crate::volume) const fn id(&self) -> InodeId {
        self.raw().id()
    }

    /// Record image for role-independent fields.
    pub(in crate::volume) const fn raw(&self) -> &RawInodeRecord<Vec<u8>> {
        match self {
            Self::Stream(record) => record.raw(),
            Self::Special(record) => record.raw(),
        }
    }
}
