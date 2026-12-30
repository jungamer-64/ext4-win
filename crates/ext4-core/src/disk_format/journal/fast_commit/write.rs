//! Compact mutation outcomes are accumulated before the journal chooses a TID.
//! Only the final block is submitted after the ordered-data barrier.

use super::{NamespaceChange, Tag, Tlv};
use crate::disk_format::extent::{Extent, write_extent_entry};
use crate::disk_format::inode::InodeId;
use crate::disk_format::journal::{
    LoggedJournal, PlannedStorageWrite, Postimage, PreparedJournalCommit, PreparedLoggedJournal,
    ReplayFormat,
};
use crate::memory::{self, FallibleVec};
use crate::{Error, Result};
use alloc::vec::Vec;
use ext4_checksum::crc32c;

/// A single non-representable effect requires complete images for the whole transaction.
#[derive(Debug)]
pub(crate) enum DeltaBatch {
    /// Only the ordinary journal can replay the accepted changes.
    Full,
    /// Unframed TLVs in mutation order, independent of block alignment and TID.
    Records(Vec<u8>),
}

impl DeltaBatch {
    /// Starts tracking a transaction before it has accepted any changes.
    pub(crate) const fn empty() -> Self {
        Self::Records(Vec::new())
    }

    /// Full images have already been reserved. Exhausting the optional tracking budget
    /// (including a failed allocation) discards the entire delta candidate.
    pub(crate) fn join(&mut self, other: Self, budget: usize) {
        if let Self::Records(records) = self {
            if let Self::Records(incoming) = other
                && incoming.len() <= budget.saturating_sub(records.len())
            {
                if records.is_empty() {
                    *records = incoming;
                    return;
                }
                if records.try_extend_from_slice(&incoming).is_ok() {
                    return;
                }
            }
            *self = Self::Full;
        }
    }

    /// Directory components are already in their on-disk spelling.
    /// # Errors
    /// Rejects invalid names, length overflow and allocation failure.
    pub(crate) fn binding(
        &mut self,
        change: NamespaceChange,
        parent: InodeId,
        inode: InodeId,
        name: &[u8],
    ) -> Result<()> {
        let tag = match change {
            NamespaceChange::Create => Tag::Create,
            NamespaceChange::Link => Tag::Link,
            NamespaceChange::Unlink => Tag::Unlink,
        };
        self.record(
            tag,
            &[
                &parent.as_u32().to_le_bytes(),
                &inode.as_u32().to_le_bytes(),
                name,
            ],
        )
    }

    /// Records metadata independently of the extent tree reconstructed by range records.
    /// # Errors
    /// Returns a malformed prefix, unrepresentable size or allocation failure.
    pub(crate) fn inode(&mut self, inode: InodeId, bytes: &[u8]) -> Result<()> {
        self.record(Tag::Inode, &[&inode.as_u32().to_le_bytes(), bytes])
    }

    /// The same physical and unwritten encoding applies to leaf entries and range records.
    /// # Errors
    /// Returns an invalid extent encoding or allocation failure.
    pub(crate) fn assign(&mut self, inode: InodeId, extent: Extent) -> Result<()> {
        let mut bytes = [0; 12];
        write_extent_entry(&mut bytes, 0, extent)?;
        self.record(Tag::AddRange, &[&inode.as_u32().to_le_bytes(), &bytes])
    }

    /// A deleted mapping describes a logical hole, never a physical free operation.
    /// # Errors
    /// Returns allocation failure while retaining the removed interval.
    pub(crate) fn remove(&mut self, inode: InodeId, extent: Extent) -> Result<()> {
        self.record(
            Tag::RemoveRange,
            &[
                &inode.as_u32().to_le_bytes(),
                &extent.logical_start().as_u32().to_le_bytes(),
                &extent.len().as_u32().to_le_bytes(),
            ],
        )
    }

    /// # Errors
    /// Rejects invalid operands or failed growth. The mutation owns all partial bytes until resolution.
    fn record(&mut self, tag: Tag, fields: &[&[u8]]) -> Result<()> {
        let Self::Records(bytes) = self else {
            return Ok(());
        };
        let length = fields.iter().try_fold(0_usize, |n, field| {
            n.checked_add(field.len()).ok_or(Error::ArithmeticOverflow)
        })?;
        let Ok(len) = u16::try_from(length) else {
            *self = Self::Full;
            return Ok(());
        };
        Tag::parse(tag.code(), length)?;
        bytes.try_extend_from_slice(&tag.code().to_le_bytes())?;
        bytes.try_extend_from_slice(&len.to_le_bytes())?;
        for field in fields {
            bytes.try_extend_from_slice(field)?;
        }
        Ok(())
    }
}

/// The TAIL covers the tag, length and transaction number, excluding its checksum and slack.
/// # Errors
/// Rejects a block suffix too small for a TLV or too wide for its length field.
fn suffix(bytes: &mut [u8], tag: Tag) -> Result<()> {
    let length = bytes
        .len()
        .checked_sub(4)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(Error::JournalCorrupt)?;
    memory::copy_exact(
        bytes.get_mut(..2).ok_or(Error::JournalCorrupt)?,
        &tag.code().to_le_bytes(),
    )?;
    memory::copy_exact(
        bytes.get_mut(2..4).ok_or(Error::JournalCorrupt)?,
        &length.to_le_bytes(),
    )
}

impl LoggedJournal {
    /// Number of bytes available to a running transaction before block padding.
    /// # Errors
    /// Returns inconsistent journal geometry.
    pub(crate) fn delta_budget(&self) -> Result<usize> {
        let Some(area) = self.data.geometry.fast_commits()? else {
            return Ok(0);
        };
        let blocks = area
            .end
            .checked_sub(area.first)
            .and_then(|n| n.checked_sub(self.delta_blocks))
            .ok_or(Error::JournalCorrupt)?;
        Ok(usize::try_from(
            u64::from(blocks).saturating_mul(u64::from(self.data.geometry.block_size.bytes())),
        )
        .unwrap_or(usize::MAX))
    }

    /// Appends to the next full transaction's TID. A full ring reservation must
    /// cover every pending home, including the ones only the earlier tails describe.
    /// # Errors
    /// Invalid coordinates, corrupt operands or allocation failure precede all device effects.
    pub(crate) fn append_deltas<'image, Image: Postimage + 'image>(
        &self,
        base: impl Iterator<Item = &'image Image>,
        batch: &DeltaBatch,
        homes: usize,
    ) -> Result<Option<PreparedJournalCommit>> {
        let DeltaBatch::Records(records) = batch else {
            return Ok(None);
        };
        if records.is_empty()
            || records.len() > self.delta_budget()?
            || !self.fits_replacement(homes)?
        {
            return Ok(None);
        }
        let area = self
            .data
            .geometry
            .fast_commits()?
            .ok_or(Error::JournalCorrupt)?;
        let size = self.data.geometry.block_size;
        let width = usize::try_from(size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
        let tid = self.data.cursor.sequence.get().to_le_bytes();
        let target = self.data.location.storage_target();
        let mut blocks = self.delta_blocks;
        // Replayers may cache inode tables while opening the journal. Install
        // the durable base before exposing a delta that patches the same table.
        // The full log still protects the base and no releases are retired.
        let mut precommit = if self.has_deltas() {
            Vec::new()
        } else {
            self.home_writes(base)?
        };
        let mut data = self.data.try_clone()?;
        // A new suffix stays invisible while its frames and the base homes are
        // written. The journal header, including its CRC, changes in sector zero.
        let mut activation = if self.has_deltas() {
            None
        } else {
            let sb = &mut data.superblock;
            sb.raw = sb.encode_dirty(size, sb.start(), sb.sequence, ReplayFormat::Deltas)?;
            Some(PlannedStorageWrite::new(
                target,
                data.location.superblock_offset(size)?,
                memory::copied_slice(&sb.raw)?,
            ))
        };
        let mut crc = 0;
        let mut position = 0;
        loop {
            let logical = match area.block_at(blocks) {
                Ok(logical) => logical,
                Err(_) => return Ok(None),
            };
            let offset = self.data.offset_of(logical, size)?;
            let mut block = memory::repeated_vec(0_u8, width)?;
            let mut out = block.as_mut_slice();
            if blocks == 0 {
                let (head, rest) = out.split_at_mut_checked(12).ok_or(Error::JournalCorrupt)?;
                suffix(head, Tag::Head)?;
                memory::copy_exact(head.get_mut(8..).ok_or(Error::JournalCorrupt)?, &tid)?;
                out = rest;
            }
            blocks = blocks.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
            while position < records.len() {
                let record = Tlv::read(records, position)?;
                if record.encoded.len() > width.saturating_sub(4) {
                    return Ok(None);
                }
                if record.encoded.len() > out.len().saturating_sub(4) {
                    break;
                }
                let (slot, rest) = out
                    .split_at_mut_checked(record.encoded.len())
                    .ok_or(Error::JournalCorrupt)?;
                memory::copy_exact(slot, record.encoded)?;
                out = rest;
                position = record.end;
            }
            let used = width.checked_sub(out.len()).ok_or(Error::JournalCorrupt)?;
            let last = position == records.len() && out.len() >= 12;
            if last {
                suffix(out, Tag::Tail)?;
                memory::copy_exact(out.get_mut(4..8).ok_or(Error::JournalCorrupt)?, &tid)?;
                let covered = used.checked_add(8).ok_or(Error::ArithmeticOverflow)?;
                let (prefix, rest) = block
                    .split_at_mut_checked(covered)
                    .ok_or(Error::JournalCorrupt)?;
                memory::copy_exact(
                    rest.get_mut(..4).ok_or(Error::JournalCorrupt)?,
                    &crc32c(crc, prefix).to_le_bytes(),
                )?;
            } else {
                suffix(out, Tag::Padding)?;
                crc = crc32c(crc, &block);
            }
            // A reused area can still contain complete tails of another TID.
            // For a frame spanning sectors, first persist the entire frame with
            // its leading TLV disabled. The commit then changes only the first
            // sector, so no torn prefix can authenticate a mixture of frames.
            let write = PlannedStorageWrite::new(target, offset, block);
            if activation.is_some() {
                precommit.try_push(write.into_request())?;
            } else {
                if !last || used > 512 - 12 {
                    let mut inactive = memory::copied_slice(&write.bytes)?;
                    inactive.get_mut(..2).ok_or(Error::JournalCorrupt)?.fill(0);
                    precommit.try_push(
                        PlannedStorageWrite::new(target, offset, inactive).into_request(),
                    )?;
                }
                activation = Some(write);
            }
            if last {
                return Ok(Some(PreparedJournalCommit {
                    precommit,
                    commit_write: activation.ok_or(Error::JournalCorrupt)?,
                    journal_target: target,
                    logged: PreparedLoggedJournal(Self {
                        data,
                        delta_blocks: blocks,
                    }),
                }));
            }
        }
    }
}
