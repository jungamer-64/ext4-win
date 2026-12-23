//! Bounded initialization of a physically contiguous, initialized file prefix.

use crate::disk::block::{BlockAddress, BlockSize};
use crate::disk_format::extent::LogicalBlock;
use crate::disk_format::inode::{FileDataPersistence, FileOffset, FileSize};
use crate::error::{Error, Result};
use crate::volume::block_group::round_up_div;

use super::*;

/// Largest payload owned by one contiguous-initialization transaction.
const INITIALIZATION_BYTES: usize = 65_536;
/// Immutable zero source lives in the image, independently of the small kernel stack.
static INITIALIZATION_ZEROES: [u8; INITIALIZATION_BYTES] = [0; INITIALIZATION_BYTES];

/// A single growth call claimed every block and staged only its Ordered initializers.
pub(super) struct FreshOrderedTail {
    /// Number of consecutive blocks in this call, excluding the retained prefix.
    blocks: usize,
    /// Width of a full initializer on this filesystem.
    size: BlockSize,
}

impl FreshOrderedTail {
    /// Confirm the exact physical image is still the full payload at this position.
    pub(super) fn covers(
        &self,
        writes: &[StagedFileWrite],
        completed: usize,
        physical: BlockAddress,
        payload: &[u8],
    ) -> bool {
        let Ok(width) = usize::try_from(self.size.bytes()) else {
            return false;
        };
        writes.len() == self.blocks
            && payload.len() == width
            && completed.is_multiple_of(width)
            && completed
                .checked_div(width)
                .and_then(|index| writes.get(index))
                .is_some_and(|image| {
                    image.persistence == FileDataPersistence::Ordered
                        && image.block == physical
                        && self.size.offset_of(physical) == Ok(image.write.offset)
                        && image.write.bytes == payload
                })
    }
}

impl MutationResolvePass<'_, '_, '_> {
    /// Appends zero-initialized blocks without changing the physical address of the old prefix.
    /// A call initializes at most 64 KiB and acknowledges only after its home checkpoint.
    /// Callers exclude changes to this file's mapping across calls and resume from the returned
    /// initialized length. Logical EOF is retained in the same transaction. Unclaimed tail space
    /// remains free and is revalidated by each transaction.
    ///
    /// # Errors
    /// Rejects non-block-aligned bounds, protected or noncontiguous prefixes, allocation failure,
    /// and a chosen tail that would make the complete file physically discontinuous. Failure
    /// rejects this entire resolve pass before any ordered write or metadata publication.
    pub fn initialize_contiguous_file_tail(
        &mut self,
        file: TransactionFile,
        target: FileSize,
        retained: Option<super::super::node::ContiguousFileStorage>,
    ) -> Result<super::super::node::ContiguousFileStorage> {
        self.edit(|pass| {
            let size = pass.mutation.volume.superblock.block_size();
            let (inode, previous) = pass.contiguous_file_allocation(file.id(), retained)?;
            let logical_size = inode.size();
            let mut initialized = previous;
            let current = previous.map_or(FileSize::from_bytes(0), |storage| {
                storage.initialized_length()
            });
            let width = u64::from(size.bytes());
            if target.bytes() < current.bytes()
                || target.bytes() == 0
                || !target.bytes().is_multiple_of(width)
                || !current.bytes().is_multiple_of(width)
            {
                return Err(Error::InvalidWriteRange);
            }
            let remaining = target
                .bytes()
                .checked_sub(current.bytes())
                .ok_or(Error::ArithmeticOverflow)?;
            let count =
                usize::try_from(remaining.min(
                    u64::try_from(INITIALIZATION_BYTES).map_err(|_| Error::ArithmeticOverflow)?,
                ))
                .map_err(|_| Error::ArithmeticOverflow)?;
            if count != 0 {
                let (edit, mut raw) = pass.mutation.edit_live_inode(file.inode())?;
                pass.mutation.require_extent_storage(&mut raw)?;
                let mut tree = pass.mutation.mutable_extent_tree(&raw.parse()?)?;
                let origin = if let Some(previous) = previous {
                    // Admission above established whole-block coordinates for the old prefix.
                    BlockAddress::new(
                        previous
                            .physical()
                            .get()
                            .checked_div(width)
                            .ok_or(Error::InvalidClusterGeometry)?,
                    )
                } else {
                    if !tree.extents().is_empty() {
                        return Err(Error::UnsupportedInodeMutation);
                    }
                    let cluster_bytes =
                        u64::from(pass.mutation.volume.superblock.cluster_size().bytes());
                    let clusters =
                        crate::ClusterCount::new(round_up_div(target.bytes(), cluster_bytes)?)?;
                    let first = pass.mutation.find_free_cluster_run(clusters)?;
                    pass.mutation
                        .volume
                        .superblock
                        .first_block_of_cluster(first)?
                };
                let first = current
                    .bytes()
                    .checked_div(width)
                    .ok_or(Error::InvalidClusterGeometry)?;
                let end = current
                    .bytes()
                    .checked_add(u64::try_from(count).map_err(|_| Error::ArithmeticOverflow)?)
                    .and_then(|end| end.checked_div(width))
                    .ok_or(Error::ArithmeticOverflow)?;
                let mut fresh = pass
                    .mutation
                    .volume
                    .superblock
                    .blocks_per_cluster()
                    .as_u32()
                    == 1
                    && pass.mutation.file_writes.is_empty()
                    && pass.mutation.cluster_deltas.is_empty();
                for logical in first..end {
                    let physical = BlockAddress::new(
                        origin
                            .get()
                            .checked_add(logical)
                            .ok_or(Error::ArithmeticOverflow)?,
                    );
                    let logical = LogicalBlock::try_from(logical)?;
                    match tree.allocated_block(logical)? {
                        Some(existing) if existing == physical => fresh = false,
                        Some(_) => return Err(Error::ClusterReferenceConflict),
                        None => {
                            pass.mutation
                                .allocate_extent_block_at(&tree, logical, physical)?;
                            tree.insert_uninitialized(logical, physical)?;
                        }
                    }
                }
                pass.mutation.stage_extent_tree(&mut raw, tree)?;
                // The old physical prefix is already initialized. Advancing the provisional
                // EOF prevents generic write-gap zeroing from overwriting its retained bytes.
                raw.set_encoded_size(
                    pass.mutation
                        .volume
                        .superblock
                        .inode_data_encoding()
                        .encode_file_size(current)?,
                )?;
                pass.mutation.inode_updates.finish_edit(edit, raw.into())?;
                // An extent metadata allocation or release also changes the delta ledger.
                // Retain the ordinary path unless exactly the new payload blocks were staged.
                let blocks = pass.mutation.file_writes.len();
                let initializers = (fresh
                    && end.checked_sub(first)
                        == Some(pass.mutation.cluster_deltas.touched_clusters()?)
                    && end.checked_sub(first).and_then(|n| usize::try_from(n).ok())
                        == Some(blocks))
                .then_some(FreshOrderedTail { blocks, size });
                pass.write_file_range_with_tail(
                    file,
                    FileOffset::from_bytes(current.bytes()),
                    INITIALIZATION_ZEROES
                        .get(..count)
                        .ok_or(Error::InvalidWriteRange)?,
                    initializers,
                )?;
                let (edit, mut raw) = pass.mutation.edit_live_inode(file.inode())?;
                let mut tree = pass.mutation.mutable_extent_tree(&raw.parse()?)?;
                tree.set_initialized_prefix(round_up_div(logical_size.bytes(), width)?)?;
                pass.mutation.stage_extent_tree(&mut raw, tree)?;
                raw.set_encoded_size(
                    pass.mutation
                        .volume
                        .superblock
                        .inode_data_encoding()
                        .encode_file_size(logical_size)?,
                )?;
                pass.mutation.inode_updates.finish_edit(edit, raw.into())?;
                initialized = Some(super::super::node::ContiguousFileStorage {
                    mount: pass
                        .mutation
                        .volume
                        .published_epoch()
                        .ok_or(Error::InvalidWriteRange)?
                        .mount,
                    inode: inode.id(),
                    generation: inode.generation(),
                    physical: size.offset_of(origin)?,
                    initialized_length: FileSize::from_bytes(
                        end.checked_mul(width).ok_or(Error::ArithmeticOverflow)?,
                    ),
                    logical_size,
                });
            } else {
                let (edit, mut raw) = pass.mutation.edit_live_inode(file.inode())?;
                raw.touch_metadata(pass.now)?;
                pass.mutation.inode_updates.finish_edit(edit, raw.into())?;
            }
            let initialized = pass.retained_contiguous_file_storage(
                file.id(),
                initialized.ok_or(Error::InvalidWriteRange)?,
            )?;
            if previous.is_some_and(|previous| previous.physical() != initialized.physical()) {
                return Err(Error::ClusterReferenceConflict);
            }
            pass.mutation.completion_durability = MutationCompletionDurability::HomeCheckpoint;
            Ok(initialized)
        })
    }

    /// Changes logical EOF within a separately validated initialized physical allocation.
    /// Allocation and payload bytes remain unchanged. Extents past EOF are unwritten, preserving
    /// the independent raw initialization fact held by the fixed-map owner. That owner excludes
    /// allocation retirement, inode reuse and independent mapping/protection changes.
    /// # Errors
    /// Rejects a changed/non-initialized map, an excessive EOF, inode encoding or metadata failure.
    pub fn set_contiguous_file_eof(
        &mut self,
        file: TransactionFile,
        size: FileSize,
        initialized: super::super::node::ContiguousFileStorage,
    ) -> Result<super::super::node::ContiguousFileStorage> {
        self.edit(|pass| {
            let storage = pass.retained_contiguous_file_storage(file.id(), initialized)?;
            if size > storage.initialized_length() {
                return Err(Error::InvalidWriteRange);
            }
            let encoded = pass
                .mutation
                .volume
                .superblock
                .inode_data_encoding()
                .encode_file_size(size)?;
            let (edit, mut raw) = pass.mutation.edit_live_inode(file.inode())?;
            let mut tree = pass.mutation.mutable_extent_tree(&raw.parse()?)?;
            tree.set_initialized_prefix(round_up_div(
                size.bytes(),
                u64::from(pass.mutation.volume.superblock.block_size().bytes()),
            )?)?;
            pass.mutation.stage_extent_tree(&mut raw, tree)?;
            raw.set_encoded_size(encoded)?;
            raw.touch_contents(pass.now)?;
            pass.mutation.inode_updates.finish_edit(edit, raw.into())?;
            pass.retained_contiguous_file_storage(file.id(), initialized)
        })
    }
}
