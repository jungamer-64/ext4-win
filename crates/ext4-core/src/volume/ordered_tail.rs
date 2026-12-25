//! A short-lived physical postimage for consecutive ordered writes. Only the coordinator
//! grants reuse, until the next write or checkpoint. This is never a source for reads, inode
//! lookup, or recovery.

use super::pending_home::PendingHomes;
use crate::disk::block::{BlockSize, ByteOffset};
use crate::memory::{self, FallibleVec};
use crate::{Error, Result, StorageRequest, StorageTarget};
use alloc::vec::Vec;
use zeroize::Zeroize;

/// Last complete block of the final ordered transfer. Keep at most one per mount.
pub(super) struct OrderedTail {
    /// Physical start of the retained block, in filesystem device bytes.
    offset: ByteOffset,
    /// On-media bytes only. No decrypted or unstaged cache contents are used.
    bytes: Vec<u8>,
}

impl core::fmt::Debug for OrderedTail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OrderedTail")
            .field("offset", &self.offset)
            .finish_non_exhaustive()
    }
}

impl Drop for OrderedTail {
    fn drop(&mut self) {
        self.bytes.as_mut_slice().zeroize();
    }
}

impl OrderedTail {
    /// Retain only the final block of a multi-block run.
    /// If reservation fails the device can still supply the preceding sector.
    pub(super) fn capture(size: BlockSize, last: &StorageRequest) -> Option<Self> {
        let StorageRequest::Write {
            target: StorageTarget::Filesystem,
            offset,
            buffer,
        } = last
        else {
            return None;
        };
        let width = usize::try_from(size.bytes()).ok()?;
        let start = buffer.len().checked_sub(width)?;
        if start == 0
            || !start.is_multiple_of(width)
            || !offset.get().is_multiple_of(u64::from(size.bytes()))
        {
            return None;
        }
        let offset = ByteOffset::new(offset.get().checked_add(u64::try_from(start).ok()?)?);
        Some(Self {
            offset,
            bytes: memory::copied_slice(buffer.get(start..)?).ok()?,
        })
    }

    /// Whether the block still holds these bytes. A journaled image of the same block
    /// supersedes ordered initialization bytes.
    pub(super) fn is_current(&self, size: BlockSize, homes: &PendingHomes) -> bool {
        homes
            .intersecting(size, self.offset, self.bytes.len())
            .is_ok_and(|mut images| images.next().is_none())
    }

    /// Only the leading suffix can borrow the prefix: no earlier write in the
    /// same transaction can then have changed it. The following run must begin
    /// exactly at the block boundary. This adds at most one block to one bounded
    /// data transfer, before any journal payload or fence enters the sequence.
    /// # Errors
    /// Rejects an inconsistent slice or request index during precommit assembly.
    pub(super) fn join_next_run(&self, data: &mut Vec<StorageRequest>) -> Result<()> {
        let [
            StorageRequest::Write {
                target: StorageTarget::Filesystem,
                offset,
                buffer,
            },
            StorageRequest::Write {
                target: StorageTarget::Filesystem,
                offset: next,
                buffer: run,
            },
            ..,
        ] = data.as_mut_slice()
        else {
            return Ok(());
        };
        let width = self.bytes.len();
        let Some(prefix) = width.checked_sub(buffer.len()).filter(|n| *n != 0) else {
            return Ok(());
        };
        let starts_at =
            |n: usize| -> Option<u64> { self.offset.get().checked_add(u64::try_from(n).ok()?) };
        if buffer.is_empty()
            || run.is_empty()
            || !run.len().is_multiple_of(width)
            || starts_at(prefix) != Some(offset.get())
            || starts_at(width) != Some(next.get())
        {
            return Ok(());
        }
        let length = width
            .checked_add(run.len())
            .ok_or(Error::ArithmeticOverflow)?;
        let Ok(mut joined) = Vec::try_with_capacity(length) else {
            return Ok(());
        };
        joined.try_extend_from_slice(self.bytes.get(..prefix).ok_or(Error::InvalidWriteRange)?)?;
        joined.try_extend_from_slice(buffer)?;
        joined.try_extend_from_slice(run)?;
        *offset = self.offset;
        *buffer = joined;
        data.try_remove_at(1)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::block::BlockAddress;
    use crate::disk_format::journal::JournalBlock;
    use crate::volume::pending_home::PendingImage;
    use crate::volume::session::EpochSequence;
    use alloc::vec;

    fn write(at: u64, length: usize, value: u8) -> StorageRequest {
        StorageRequest::Write {
            target: StorageTarget::Filesystem,
            offset: ByteOffset::new(at),
            buffer: vec![value; length],
        }
    }

    /// # Errors
    /// Propagates a fixture geometry error or a failure to assemble the payload.
    /// # Panics
    /// Checks the exact preceding bytes, the data transfer boundary and journal exclusion.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "a lost prefix or overwritten journal home is a contract violation, distinct from fixture assembly failure"
    )]
    fn consecutive_writes_keep_the_durable_prefix_and_exclude_aliases() -> Result<()> {
        let size = BlockSize::from_superblock_log(2)?;
        let previous = write(8192, 8192, 0x4d);
        let homes = PendingHomes::settled(EpochSequence::INITIAL);
        let alias = homes.with_installed(vec![PendingImage::seal(
            JournalBlock::new(BlockAddress::new(3), vec![0x81; 4096]),
            EpochSequence::INITIAL,
        )?])?;
        let tail = OrderedTail::capture(size, &previous).ok_or(Error::InvalidWriteRange)?;
        assert!(!tail.is_current(size, &alias));
        assert!(tail.is_current(size, &homes));
        let mut writes = vec![
            write(12288 + 513, 3583, 0x6c),
            write(16384, 65536, 0xa1),
            write(81920, 4096, 0x22),
        ];
        tail.join_next_run(&mut writes)?;
        let [
            StorageRequest::Write { offset, buffer, .. },
            StorageRequest::Write {
                offset: last,
                buffer: next,
                ..
            },
        ] = writes.as_slice()
        else {
            return Err(Error::InvalidWriteRange);
        };
        assert_eq!(offset.get(), 12288);
        assert_eq!(buffer.len(), 69632);
        assert!(buffer.iter().take(513).all(|b| *b == 0x4d));
        assert!(buffer.iter().skip(513).take(3583).all(|b| *b == 0x6c));
        assert!(buffer.iter().skip(4096).all(|b| *b == 0xa1));
        assert_eq!(last.get(), 81920);
        assert_eq!(next, &vec![0x22; 4096]);
        for (start, following) in [
            (8192 + 513, 12288),
            (12288 + 513, 20480),
            (12288 + 514, 16384),
        ] {
            let mut writes = vec![write(start, 3583, 0x6c), write(following, 4096, 0xa1)];
            tail.join_next_run(&mut writes)?;
            assert_eq!(writes.len(), 2);
            assert!(
                matches!(writes.first(), Some(StorageRequest::Write{offset,buffer,..}) if offset.get()==start && buffer.len()==3583)
            );
        }
        Ok(())
    }
}
