//! Mount-private resumable allocation validation.

#[cfg(test)]
use crate::disk::block::DeviceLength;
use crate::disk::block::{BlockAddress, BlockSize, ByteOffset};
#[cfg(test)]
use crate::disk::endian::DiskOffset;
#[cfg(test)]
use crate::disk::endian::le_u32;
#[cfg(test)]
use crate::disk::endian::put_le_u16;
#[cfg(test)]
use crate::disk::endian::put_le_u32;
use crate::disk::storage::OperationDevice;
#[cfg(test)]
use crate::disk_format::extent::ExtentMappingCursor;
#[cfg(test)]
use crate::disk_format::extent::ExtentTreeContext;
use crate::disk_format::group::{
    AllocationBitmapInitialization, AllocationBitmapKind, BlockGroupDescriptor,
};
#[cfg(test)]
use crate::disk_format::inode::FileOffset;
#[cfg(test)]
use crate::disk_format::inode::Inode;
use crate::disk_format::inode::{InodeId, InodeStorage};
use crate::disk_format::superblock::{
    BlockGroupDescriptorChecksum, BlockGroupId, ClusterAddress, FreeSpace, Superblock,
};
use crate::disk_format::xattr as xattr_storage;
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
#[cfg(test)]
use crate::protection::crypto::CryptographicOperation;
#[cfg(test)]
use crate::protection::fscrypt::FscryptContextV2;
#[cfg(test)]
use crate::protection::fscrypt::FscryptKeySet;
#[cfg(test)]
use crate::protection::fscrypt::FscryptMasterKey;
#[cfg(test)]
use crate::volume::block_group::set_inode_bitmap_bit;
use crate::volume::block_group::{
    BitmapBitState, ClusterBitmapPosition, ClusterReferenceIndex, InodeBitmapPosition,
    inode_bitmap_bit_state, materialize_uninitialized_block_bitmap,
    materialize_uninitialized_inode_bitmap,
};
use crate::volume::inode_record::RawInodeRecord;
#[cfg(test)]
use crate::volume::node::LoadedNode;
#[cfg(test)]
use crate::volume::session::CommittedEpoch;
#[cfg(test)]
use crate::volume::view::EpochReadView;
use alloc::borrow::Cow;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::disk::storage::StorageTranscript;
use crate::disk_format::extent::{ExtentAllocation, ExtentAllocationCursor};
use crate::disk_format::inode::{AttributeInode, InodeData, SpecialInodeKind};
use crate::disk_format::xattr::{AttributeValueReference, AttributeValueStorage};
use crate::volume::orphan::ValidatedOrphanInventory;

/// Complete result of one validated allocation scan.
#[derive(Debug)]
pub(in crate::volume) struct AllocationCensus {
    /// Owners of every allocated cluster.
    pub(in crate::volume) clusters: ClusterReferenceIndex,
    /// Totals of all block-group descriptors.
    pub(in crate::volume) free: FreeSpace,
}

/// Allocation evidence stays private until every owner and bitmap has been checked.
/// Each successful step retains decoded state, so only an unfinished read can be retried.
#[derive(Debug)]
pub(in crate::volume) struct AllocationIndexBuild {
    /// Descriptor, bitmap, and inode ownership are transferred between these phases.
    phase: IndexPhase,
    /// Only a plain mount may take inode-table windows or inspect retained bitmap and xattr bytes.
    plain_mount: bool,
    /// Free totals of the descriptors decoded so far.
    free: FreeSpace,
    /// Physical ranges gathered once; sorting and conflict checking precede publication.
    ranges: Vec<AllocationRange>,
    /// One fact for each allocated, non-orphan value inode.
    attributes: Vec<AttributeOwnership>,
    /// Physical attribute entries, counting each shared external block once.
    attribute_references: Vec<AttributeValueReference>,
}

/// Only the inode phase contains a complete allocation snapshot.
#[derive(Debug)]
enum IndexPhase {
    /// Descriptor order is the group identity; layouts are its immutable projection.
    Descriptors {
        /// Validated descriptors in contiguous group order.
        descriptors: Vec<(BlockGroupId, BlockGroupDescriptor)>,
        /// Read-only layout projection derived from the descriptors.
        layouts: Vec<GroupMetadataLayout>,
    },
    /// A completed bitmap pair retires its descriptor; layouts stay in full group order.
    Bitmaps {
        /// Validated descriptors whose bitmap pairs have yet to be appended.
        descriptors: alloc::vec::IntoIter<(BlockGroupId, BlockGroupDescriptor)>,
        /// Read-only layout projection derived from the descriptors.
        layouts: Vec<GroupMetadataLayout>,
        /// Fully decoded pairs in the same order as the complete layout table.
        bitmaps: Vec<(Vec<u8>, MountInodeBitmap)>,
        /// Which bitmap of the current descriptor may request storage.
        read: BitmapRead,
    },
    /// The cursor advances past an inode only after its allocation walk is owned here.
    Inodes {
        /// Complete recovered bitmap authority for the entire scan.
        allocation: MountedAllocationSnapshot,
        /// Group vector position; advanced only after all its live inodes.
        group: usize,
        /// Next inode bitmap bit, independent of the active inode traversal.
        bit: u32,
        /// Active inode traversal, or permission to select the next bitmap bit.
        scan: InodeAllocationScan,
        /// One bounded read-ahead window from the immutable recovered inode tables.
        table: Option<InodeTableWindow>,
    },
    /// Physical ownership is complete; each external xattr must authenticate its owner count.
    Xattrs {
        /// Cluster projection and exact singleton xattr ownership from the same physical scan.
        inventory: AllocationInventory,
        /// First external xattr whose header has not been authenticated.
        next: usize,
        /// One exact block for the copying path, allocated only when needed.
        bytes: Vec<u8>,
    },
    /// The validated index has been consumed; this builder cannot be resumed.
    Finished,
}

/// A block bitmap is retained while the matching inode bitmap is outstanding.
#[derive(Debug)]
enum BitmapRead {
    /// No block bitmap has been consumed for this group.
    Block,
    /// Owns the block bitmap while its paired inode bitmap is read.
    Inode(Vec<u8>),
}

/// Only the mount scan can omit an implicit inode bitmap; allocation still needs its padding.
#[derive(Clone, Debug, Eq, PartialEq)]
enum MountInodeBitmap {
    /// Verified inode domain or the synthesized group-zero bitmap, including reserved slots.
    Image(Vec<u8>),
    /// A nonzero group with INODE_UNINIT has no set bits within the validated inode domain.
    ImplicitlyEmpty,
    /// The forward cursor has finished this group and released its image.
    Retired,
}

impl MountInodeBitmap {
    /// Retains the verified inode domain from a plain mount's bare transcript when it fits
    /// the same compaction rule. All other cases still use the original owned bitmap read.
    /// # Errors
    /// Preserves descriptor admission, full-width I/O, checksum and fallback allocation failures.
    fn read_initialized(
        reader: &mut OperationDevice<'_>,
        superblock: &Superblock,
        descriptor: &BlockGroupDescriptor,
        plain_mount: bool,
    ) -> Result<Self> {
        let bytes = superblock.inodes_per_group().as_u32().div_ceil(u8::BITS);
        if plain_mount
            && superblock.descriptor_checksum() == BlockGroupDescriptorChecksum::MetadataCrc32c
            && bytes <= superblock.block_size().bytes() / 2
        {
            let compact = descriptor.inspect_bitmap(
                reader,
                superblock,
                AllocationBitmapKind::Inode,
                |block| {
                    // The full copy would have at least the completed block's width as capacity.
                    Ok(Self::compact_verified_prefix(
                        superblock,
                        block,
                        block.len(),
                    ))
                },
            );
            match compact {
                Ok(Some(prefix)) => return Ok(Self::Image(prefix)),
                Err(error @ (Error::OperationSuspended | Error::OutOfMemory)) => return Err(error),
                // Unsuccessful optional compaction or failed validation uses the original
                // copy and admission order. An already completed read is still retained.
                Ok(None) | Err(_) => {}
            }
        }

        let block =
            descriptor.read_mount_bitmap(reader, superblock, AllocationBitmapKind::Inode)?;
        Ok(Self::from_verified_block(superblock, block))
    }

    /// The census and table windows consume only the complete inode bit domain, not padding.
    /// Compact only if that domain fits in half the original length and half the capacity.
    fn compact_verified_prefix(
        superblock: &Superblock,
        block: &[u8],
        full_capacity: usize,
    ) -> Option<Vec<u8>> {
        let bytes = superblock.inodes_per_group().as_u32().div_ceil(u8::BITS);
        let len = usize::try_from(bytes).ok()?;
        if len > block.len() / 2 {
            return None;
        }
        let compact = memory::copied_slice(block.get(..len)?).ok()?;
        (compact.capacity() <= full_capacity / 2).then_some(compact)
    }

    /// Keeps the original validated image if optional compaction cannot halve its capacity.
    fn from_verified_block(superblock: &Superblock, block: Vec<u8>) -> Self {
        Self::Image(
            Self::compact_verified_prefix(superblock, &block, block.capacity()).unwrap_or(block),
        )
    }
}

/// A completed read retained only during mount allocation validation. The recovered device is
/// immutable for this phase; the window is discarded before mount publication or recovery writes.
#[derive(Debug)]
struct InodeTableWindow {
    /// Absolute device offset of the first buffered byte.
    offset: ByteOffset,
    /// At most 1 MiB, bounded by the current group's inode table.
    bytes: Vec<u8>,
}

impl InodeTableWindow {
    /// Reads one bounded window, aligned to filesystem blocks. The validated bitmap selects the
    /// occupied span within the current 1 MiB region, preserving batching for adjacent records.
    /// # Errors
    /// Returns invalid geometry, storage suspension or failure, or an allocation error.
    fn read(
        reader: &mut OperationDevice<'_>,
        superblock: &Superblock,
        inode_bitmap: &[u8],
        first: InodeBitmapPosition,
        record_offset: ByteOffset,
        take_table_window: bool,
    ) -> Result<Self> {
        const WINDOW_BYTES: u32 = 1024 * 1024;
        let inode_bytes = u32::from(superblock.inode_size().as_u16());
        let inodes_per_window = WINDOW_BYTES
            .checked_div(inode_bytes)
            .ok_or(Error::InvalidInode)?;
        let first = first.bit();
        let limit = first
            .checked_add(1)
            .and_then(|end| end.checked_next_multiple_of(inodes_per_window))
            .ok_or(Error::InvalidInode)?
            .min(superblock.inodes_per_group().as_u32());
        // Both the window capacity and the group inode count are multiples of eight.
        let first_byte =
            usize::try_from(first / u8::BITS).map_err(|_| Error::ArithmeticOverflow)?;
        let limit_byte =
            usize::try_from(limit / u8::BITS).map_err(|_| Error::ArithmeticOverflow)?;
        let (last_byte, bits) = inode_bitmap
            .get(first_byte..limit_byte)
            .ok_or(Error::InvalidSuperblock)?
            .iter()
            .copied()
            .enumerate()
            .rfind(|&(_, bits)| bits != 0)
            .ok_or(Error::InvalidInode)?;
        let bit_in_byte = bits.checked_ilog2().ok_or(Error::InvalidInode)?;
        let last = first_byte
            .checked_add(last_byte)
            .and_then(|byte| u32::try_from(byte).ok())
            .and_then(|byte| byte.checked_mul(u8::BITS))
            .and_then(|bit| bit.checked_add(bit_in_byte))
            .ok_or(Error::ArithmeticOverflow)?;

        let block_bytes = superblock.block_size().bytes();
        let inodes_per_block = block_bytes
            .checked_div(inode_bytes)
            .ok_or(Error::InvalidInode)?;
        let first_block = first
            .checked_div(inodes_per_block)
            .ok_or(Error::InvalidInode)?;
        let last_block = last
            .checked_div(inodes_per_block)
            .ok_or(Error::InvalidInode)?;
        let blocks = last_block
            .checked_sub(first_block)
            .and_then(|distance| distance.checked_add(1))
            .ok_or(Error::InvalidInode)?;
        let length = blocks
            .checked_mul(block_bytes)
            .and_then(|bytes| usize::try_from(bytes).ok())
            .ok_or(Error::ArithmeticOverflow)?;
        let record_offset = record_offset.get();
        let within_block = record_offset
            .checked_rem(u64::from(block_bytes))
            .ok_or(Error::InvalidInode)?;
        let offset = ByteOffset::new(
            record_offset
                .checked_sub(within_block)
                .ok_or(Error::ArithmeticOverflow)?,
        );
        let bytes = if take_table_window {
            reader.read_owned_mount_window(offset, length)?
        } else {
            reader.read_copied_mount_window(offset, length)?
        };
        Ok(Self { offset, bytes })
    }

    /// Borrows a complete inode only when its full byte range belongs to this completed read.
    fn record(&self, offset: ByteOffset, size: usize) -> Option<&[u8]> {
        let start = usize::try_from(offset.get().checked_sub(self.offset.get())?).ok()?;
        self.bytes.get(start..start.checked_add(size)?)
    }
}

/// Allocation traversal retained across inode and external-node reads.
#[derive(Debug)]
enum InodeAllocationScan {
    /// No inode allocation remains outstanding.
    Next,
    /// A validated root and depth-bounded path retain extent progress.
    Extents(ExtentAllocationCursor),
    /// The double-indirect block is counted but its pointers are not yet read.
    ResizeRoot(BlockAddress),
    /// Parsed indirect addresses; only the selected branch can suspend.
    ResizeBranches {
        /// Nonzero child addresses owned by the decoded double-indirect block.
        blocks: Vec<BlockAddress>,
        /// First child whose metadata and reserved blocks are not yet counted.
        next: usize,
    },
}

/// Shared xattr blocks are the sole permitted overlap between physical owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BlockOwnership {
    /// Any second physical owner is corruption.
    Exclusive,
    /// Multiple inode references to the same singleton xattr block are valid.
    SharedXattr,
}

/// Nonempty half-open physical block range; shared ranges contain exactly one block.
#[derive(Clone, Copy, Debug)]
struct AllocationRange {
    /// Inclusive physical start.
    start: BlockAddress,
    /// Exclusive physical end, checked when the range is constructed.
    end: BlockAddress,
    /// Determines whether an overlap is a legitimate shared xattr.
    ownership: BlockOwnership,
}

/// Mount-private physical ownership, retained until external xattr counts agree with its scan.
#[derive(Debug, Eq, PartialEq)]
struct AllocationInventory {
    /// Cluster counts published only after every xattr header has been checked.
    clusters: ClusterReferenceIndex,
    /// Sorted singleton block owners; discarded before mount publication.
    xattrs: Vec<XattrOwnerCount>,
}

/// Header facts collected under the immutable recovered mount snapshot.
#[derive(Debug)]
struct AttributeOwnership {
    /// Allocated value identity, ordered by inode bitmap traversal.
    inode: InodeId,
    /// Exact count declared by the header, consumed during final validation.
    references: u64,
    /// Expected size shared by all of its entries.
    size: usize,
    /// Expected whole-value checksum recorded in the value header.
    checksum: u32,
}
/// Checks the complete physical-entry graph before granting mounted allocation authority.
/// # Errors
/// Rejects dangling values, wrong size/hash relations and inconsistent shared reference counts.
fn validate_attribute_ownership(
    mut attributes: Vec<AttributeOwnership>,
    entries: &[AttributeValueReference],
) -> Result<()> {
    let mut excess = false;
    for entry in entries {
        let index = attributes
            .binary_search_by_key(&entry.inode, |attribute| attribute.inode)
            .map_err(|_| Error::InvalidXattr)?;
        let header = attributes.get_mut(index).ok_or(Error::InvalidXattr)?;
        if header.size != entry.size {
            return Err(Error::InvalidXattr);
        }
        entry.verify_checksum(header.checksum)?;
        if let Some(remaining) = header.references.checked_sub(1) {
            header.references = remaining;
        } else {
            // Defer count mismatches until all entries pass validation.
            excess = true;
        }
    }
    if excess || attributes.iter().any(|header| header.references != 0) {
        return Err(Error::InvalidXattr);
    }
    Ok(())
}

/// Number of allocated inodes pointing at one external xattr block, independent of BIGALLOC.
#[derive(Debug, Eq, PartialEq)]
struct XattrOwnerCount {
    /// Physical singleton block shared by these inode records.
    block: BlockAddress,
    /// Checked positive count accumulated from the inode scan.
    owners: u32,
}

impl AllocationRange {
    /// Checks range arithmetic before it enters the ownership inventory.
    /// # Errors
    /// Returns an error for an empty/overflowing range or a multi-block shared owner.
    fn new(start: BlockAddress, blocks: u64, ownership: BlockOwnership) -> Result<Self> {
        if blocks == 0 || (ownership == BlockOwnership::SharedXattr && blocks != 1) {
            return Err(Error::ClusterReferenceConflict);
        }
        Ok(Self {
            start,
            end: BlockAddress::new(
                start
                    .get()
                    .checked_add(blocks)
                    .ok_or(Error::ArithmeticOverflow)?,
            ),
            ownership,
        })
    }

    /// Equal singleton xattr owners count separately but may share physical storage.
    fn can_follow(self, previous: Self) -> bool {
        self.start >= previous.end
            || (self.ownership == BlockOwnership::SharedXattr
                && previous.ownership == BlockOwnership::SharedXattr
                && self.start == previous.start)
    }
}

impl AllocationIndexBuild {
    /// Begins with no validated allocation authority and no outstanding I/O.
    pub(in crate::volume) const fn new() -> Self {
        Self {
            phase: IndexPhase::Descriptors {
                descriptors: Vec::new(),
                layouts: Vec::new(),
            },
            plain_mount: false,
            free: FreeSpace::NONE,
            ranges: Vec::new(),
            attributes: Vec::new(),
            attribute_references: Vec::new(),
        }
    }

    /// Allows a plain mount with unchanged media and no orphan replay to avoid copying eligible
    /// inode-table and external xattr reads.
    pub(in crate::volume) fn new_for_plain_mount() -> Self {
        Self {
            plain_mount: true,
            ..Self::new()
        }
    }

    /// Advances against the same immutable recovered filesystem until completion or I/O.
    /// Decoded state owns every successful read before its transcript is released. Suspension
    /// retains only the unfinished step. Other errors are terminal and discard the builder.
    /// # Errors
    /// Returns malformed metadata, conflicting ownership, allocation, or storage errors.
    pub(in crate::volume) fn advance(
        &mut self,
        transcript: &mut StorageTranscript,
        superblock: &Superblock,
        orphans: &ValidatedOrphanInventory,
    ) -> Result<AllocationCensus> {
        loop {
            let result = self.step(&mut OperationDevice::new(transcript), superblock, orphans)?;
            // A successful step never retains a pending request or borrows transcript bytes.
            // The recovered filesystem is immutable throughout this builder. Keep only the
            // latest completed block so adjacent descriptors share one lower transfer.
            transcript.retire_decoded_stage(1)?;
            if let Some(census) = result {
                return Ok(census);
            }
        }
    }

    /// Runs one decode/ownership step. Only suspension leaves a step eligible for retry.
    /// # Errors
    /// Returns validation, allocation, or suspended-I/O errors before any mount publication.
    fn step(
        &mut self,
        reader: &mut OperationDevice<'_>,
        superblock: &Superblock,
        orphans: &ValidatedOrphanInventory,
    ) -> Result<Option<AllocationCensus>> {
        match &mut self.phase {
            IndexPhase::Descriptors {
                descriptors,
                layouts,
            } => {
                let group =
                    u32::try_from(descriptors.len()).map_err(|_| Error::ArithmeticOverflow)?;
                if group == superblock.block_group_count().as_u32() {
                    self.phase = IndexPhase::Bitmaps {
                        descriptors: core::mem::take(descriptors).into_iter(),
                        layouts: core::mem::take(layouts),
                        bitmaps: Vec::new(),
                        read: BitmapRead::Block,
                    };
                } else {
                    let group = BlockGroupId::from_u32(group);
                    let descriptor = BlockGroupDescriptor::read_from(reader, superblock, group)?;
                    self.free = self.free.including(
                        descriptor.free_clusters_count(),
                        descriptor.free_inodes_count(),
                    )?;
                    layouts.try_push(GroupMetadataLayout::from_descriptor(group, &descriptor))?;
                    descriptors.try_push((group, descriptor))?;
                }
            }
            IndexPhase::Bitmaps {
                descriptors,
                layouts,
                bitmaps,
                read,
            } => {
                if descriptors.as_slice().is_empty() {
                    if layouts.len() != bitmaps.len() {
                        return Err(Error::InvalidSuperblock);
                    }
                    // Drop the emptied descriptor array before allocating the group snapshots.
                    drop(core::mem::take(descriptors));
                    let mut groups = Vec::new();
                    groups
                        .try_reserve_exact(bitmaps.len())
                        .map_err(|_| Error::OutOfMemory)?;
                    for (layout, (block_bitmap, inode_bitmap)) in core::mem::take(layouts)
                        .into_iter()
                        .zip(core::mem::take(bitmaps))
                    {
                        groups.try_push(GroupAllocationSnapshot {
                            layout,
                            block_bitmap,
                            inode_bitmap,
                        })?;
                    }
                    let allocation = MountedAllocationSnapshot { groups };
                    append_static_ranges(&mut self.ranges, superblock, &allocation)?;
                    self.phase = IndexPhase::Inodes {
                        allocation,
                        group: 0,
                        bit: 0,
                        scan: InodeAllocationScan::Next,
                        table: None,
                    };
                } else {
                    let (group, descriptor) = descriptors
                        .as_slice()
                        .first()
                        .ok_or(Error::InvalidSuperblock)?;
                    match read {
                        BitmapRead::Block => {
                            let bytes = match descriptor.block_bitmap_initialization() {
                                AllocationBitmapInitialization::Initialized => descriptor
                                    .read_mount_bitmap(
                                        reader,
                                        superblock,
                                        AllocationBitmapKind::Block,
                                    )?,
                                AllocationBitmapInitialization::Uninitialized => {
                                    materialize_uninitialized_block_bitmap(
                                        superblock, *group, layouts,
                                    )?
                                }
                            };
                            *read = BitmapRead::Inode(bytes);
                        }
                        BitmapRead::Inode(block_bitmap) => {
                            let inode_bitmap = match descriptor.inode_bitmap_initialization() {
                                AllocationBitmapInitialization::Initialized => {
                                    MountInodeBitmap::read_initialized(
                                        reader,
                                        superblock,
                                        descriptor,
                                        self.plain_mount,
                                    )?
                                }
                                AllocationBitmapInitialization::Uninitialized
                                    if group.as_u32() != 0 =>
                                {
                                    MountInodeBitmap::ImplicitlyEmpty
                                }
                                AllocationBitmapInitialization::Uninitialized => {
                                    MountInodeBitmap::Image(materialize_uninitialized_inode_bitmap(
                                        superblock, *group,
                                    )?)
                                }
                            };
                            bitmaps.try_push((core::mem::take(block_bitmap), inode_bitmap))?;
                            // Neither a suspended read nor a failed pair append can retire it.
                            drop(descriptors.next());
                            *read = BitmapRead::Block;
                        }
                    }
                }
            }
            IndexPhase::Inodes {
                allocation,
                group,
                bit,
                scan,
                table,
            } => {
                if matches!(scan, InodeAllocationScan::Next) {
                    let Some(snapshot) = allocation.groups.get_mut(*group) else {
                        let inventory = finish_ranges(
                            core::mem::take(&mut self.ranges),
                            superblock,
                            allocation,
                        )?;
                        self.phase = IndexPhase::Xattrs {
                            inventory,
                            next: 0,
                            bytes: Vec::new(),
                        };
                        return Ok(None);
                    };
                    let count = superblock.inodes_per_group().as_u32();
                    let bitmap = match &snapshot.inode_bitmap {
                        MountInodeBitmap::Image(bytes) => Some(bytes),
                        MountInodeBitmap::ImplicitlyEmpty => None,
                        MountInodeBitmap::Retired => return Err(Error::InvalidSuperblock),
                    };
                    while let Some(bitmap) = bitmap
                        && *bit < count
                    {
                        let position = InodeBitmapPosition::new(snapshot.layout.group, *bit);
                        if inode_bitmap_bit_state(bitmap, position)? == BitmapBitState::Used {
                            let raw = read_group_inode_record(
                                reader,
                                superblock,
                                snapshot,
                                position,
                                table,
                                self.plain_mount,
                            )?;
                            *scan = begin_inode_scan(
                                raw,
                                superblock,
                                orphans,
                                &mut self.ranges,
                                &mut self.attributes,
                                &mut self.attribute_references,
                            )?;
                            *bit = bit.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                            return Ok(None);
                        }
                        *bit = bit.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                    }
                    let next_group = group.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                    // No inode scan or table-window retry can revisit this group.
                    // Final range validation still needs its block bitmap.
                    *table = None;
                    snapshot.inode_bitmap = MountInodeBitmap::Retired;
                    *group = next_group;
                    *bit = 0;
                } else {
                    advance_inode_scan(
                        scan,
                        reader,
                        superblock,
                        self.plain_mount,
                        &mut self.ranges,
                    )?;
                }
            }
            IndexPhase::Xattrs {
                inventory,
                next,
                bytes,
            } => {
                if let Some(xattr) = inventory.xattrs.get(*next) {
                    let mut inspect = |image: &[u8]| -> Result<()> {
                        xattr_storage::validate_external_xattr_ownership(
                            image,
                            xattr.block,
                            superblock,
                            xattr.owners,
                        )?;
                        if superblock.attribute_value_storage() == AttributeValueStorage::Inodes {
                            for reference in xattr_storage::parse_external_xattr_block(
                                image,
                                xattr.block,
                                superblock,
                            )?
                            .attribute_references()
                            {
                                self.attribute_references.try_push(reference)?;
                            }
                        }
                        Ok(())
                    };
                    let block_size = superblock.block_size();
                    if !self.plain_mount
                        || !reader.inspect_bare_mount_block(
                            block_size,
                            xattr.block,
                            &mut inspect,
                        )?
                    {
                        if bytes.is_empty() {
                            *bytes = memory::repeated_vec(
                                0_u8,
                                usize::try_from(block_size.bytes())
                                    .map_err(|_| Error::ArithmeticOverflow)?,
                            )?;
                        }
                        reader.read_metadata_exact_at(block_size.offset_of(xattr.block)?, bytes)?;
                        inspect(bytes)?;
                    }
                    *next = next.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                } else {
                    // The final validation performs no I/O and cannot suspend.
                    let attributes = core::mem::take(&mut self.attributes);
                    validate_attribute_ownership(attributes, &self.attribute_references)?;
                    let index =
                        core::mem::replace(&mut inventory.clusters, ClusterReferenceIndex::new());
                    self.phase = IndexPhase::Finished;
                    return Ok(Some(AllocationCensus {
                        clusters: index,
                        free: self.free,
                    }));
                }
            }
            IndexPhase::Finished => return Err(Error::DeviceIo),
        }
        Ok(None)
    }
}

/// Captures the inode's next traversal before advancing the group cursor.
/// # Errors
/// Returns invalid/unsupported inode storage, extent root, or allocation errors.
fn begin_inode_scan(
    raw: RawInodeRecord<&[u8]>,
    superblock: &Superblock,
    orphans: &ValidatedOrphanInventory,
    ranges: &mut Vec<AllocationRange>,
    attributes: &mut Vec<AttributeOwnership>,
    attribute_references: &mut Vec<AttributeValueReference>,
) -> Result<InodeAllocationScan> {
    // Reserved bitmap slots can denote entirely uninitialized inode records.
    if raw.id.as_u32() < superblock.first_inode().as_u32()
        && raw.bytes.as_ref().iter().all(|byte| *byte == 0)
    {
        return Ok(InodeAllocationScan::Next);
    }
    raw.verify_checksum(superblock)?;
    if raw.flags()?.zero_on_deallocation() {
        crate::volume::orphan::require_zero_retirement_profile(*superblock)?;
    }
    if superblock.is_resize_inode(raw.id) {
        let root = raw.resize_inode_block_map()?.double_indirect();
        ranges.try_push(AllocationRange::new(root, 1, BlockOwnership::Exclusive)?)?;
        return Ok(InodeAllocationScan::ResizeRoot(root));
    }
    if let Some(block) = raw.xattr_block()? {
        ranges.try_push(AllocationRange::new(block, 1, BlockOwnership::SharedXattr)?)?;
    }
    let attribute = raw.flags()?.is_attribute_value();
    if attribute && superblock.attribute_value_storage() != AttributeValueStorage::Inodes {
        return Err(Error::InvalidXattr);
    }
    if superblock.attribute_value_storage() == AttributeValueStorage::Inodes {
        let body = xattr_storage::parse_inline_xattrs(raw.inline_xattr_region()?)?;
        for reference in body.attribute_references() {
            if attribute {
                return Err(Error::InvalidXattr);
            }
            attribute_references.try_push(reference)?;
        }
        if attribute && !orphans.contains(raw.id) {
            let header = AttributeInode::parse(raw.id, raw.bytes, raw.encoding)?;
            if raw.xattr_block()?.is_some() {
                return Err(Error::InvalidXattr);
            }
            attributes.try_push(AttributeOwnership {
                inode: raw.id,
                references: header.references(),
                size: header.data().size().to_usize()?,
                checksum: header.value_checksum(),
            })?;
        }
    }
    let data = if !attribute && !orphans.contains(raw.id) {
        // Reserved slots can hold checksummed records with no namespace mode.
        let flags = raw.flags()?;
        if raw.id.as_u32() < superblock.first_inode().as_u32()
            && raw.mode()? == 0
            && !flags.has_inline_data()
            && !flags.has_extent_tree()
        {
            return Ok(InodeAllocationScan::Next);
        }
        if crate::SpecialInode::parse(raw.id, raw.bytes, raw.encoding)?.is_some() {
            return Ok(InodeAllocationScan::Next);
        }
        raw.parse()?.into_data()
    } else {
        if SpecialInodeKind::of_record(raw.bytes)?.is_some() {
            return Ok(InodeAllocationScan::Next);
        }
        InodeData::parse(raw.id, raw.bytes, raw.encoding)?
    };
    match data.storage() {
        InodeStorage::FastSymlink(_) | InodeStorage::InlineData(_) => Ok(InodeAllocationScan::Next),
        InodeStorage::UnsupportedBlockMap => Err(Error::UnsupportedBlockMap),
        InodeStorage::Extents(root) => {
            Ok(InodeAllocationScan::Extents(ExtentAllocationCursor::new(
                root,
                superblock.block_size(),
                crate::volume::orphan::extent_context(*superblock, &data),
            )?))
        }
    }
}

/// Advances ownership discovery over an external extent or a bounded run of resize blocks.
/// # Errors
/// Returns corrupt pointer/tree, allocation, or read errors; suspension preserves the cursor.
fn advance_inode_scan(
    scan: &mut InodeAllocationScan,
    reader: &mut OperationDevice<'_>,
    superblock: &Superblock,
    plain_mount: bool,
    ranges: &mut Vec<AllocationRange>,
) -> Result<()> {
    match scan {
        InodeAllocationScan::Next => return Err(Error::DeviceIo),
        InodeAllocationScan::Extents(cursor) => match cursor.next(reader)? {
            Some(ExtentAllocation::Data(extent)) => ranges.try_push(AllocationRange::new(
                extent.physical_start(),
                extent.len().as_u64(),
                BlockOwnership::Exclusive,
            )?)?,
            Some(ExtentAllocation::Metadata(block)) => {
                ranges.try_push(AllocationRange::new(block, 1, BlockOwnership::Exclusive)?)?
            }
            None => *scan = InodeAllocationScan::Next,
        },
        InodeAllocationScan::ResizeRoot(root) => {
            let block_size = superblock.block_size();
            let width =
                usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
            let bytes = read_resize_pointer_blocks(reader, block_size, *root, width)?;
            let blocks = parse_resize_pointer_block(&bytes)?;
            *scan = InodeAllocationScan::ResizeBranches { blocks, next: 0 };
        }
        InodeAllocationScan::ResizeBranches { blocks, next } => {
            let remaining = blocks.get(*next..).ok_or(Error::InvalidInode)?;
            if remaining.is_empty() {
                *scan = InodeAllocationScan::Next;
            } else {
                let count = collect_resize_branch_ranges(
                    reader,
                    superblock.block_size(),
                    remaining,
                    plain_mount,
                    ranges,
                )?;
                *next = next.checked_add(count).ok_or(Error::ArithmeticOverflow)?;
            }
        }
    }
    Ok(())
}

/// Static metadata is recorded as ranges rather than one sorted-vector insertion per block.
/// # Errors
/// Returns geometry, range arithmetic, or allocation errors.
fn append_static_ranges(
    ranges: &mut Vec<AllocationRange>,
    superblock: &Superblock,
    allocation: &MountedAllocationSnapshot,
) -> Result<()> {
    if let Some(parameters) = superblock.mmp() {
        ranges.try_push(AllocationRange::new(
            parameters.block,
            1,
            BlockOwnership::Exclusive,
        )?)?;
    }
    let descriptor_blocks = descriptor_table_blocks(superblock)?;
    for snapshot in &allocation.groups {
        let layout = snapshot.layout;
        if group_has_superblock(superblock, layout.group) {
            ranges.try_push(AllocationRange::new(
                group_start_block(superblock, layout.group)?,
                descriptor_blocks
                    .checked_add(1)
                    .ok_or(Error::ArithmeticOverflow)?,
                BlockOwnership::Exclusive,
            )?)?;
        }
        for block in [layout.block_bitmap, layout.inode_bitmap] {
            ranges.try_push(AllocationRange::new(block, 1, BlockOwnership::Exclusive)?)?;
        }
        ranges.try_push(AllocationRange::new(
            layout.inode_table,
            inode_table_blocks(superblock)?,
            BlockOwnership::Exclusive,
        )?)?;
    }
    Ok(())
}

/// Checks physical ownership once and derives cluster and external-xattr owner counts.
/// Exact xattr counts remain private until their disk headers have been authenticated.
/// # Errors
/// Returns overlapping/free/out-of-range allocation, count overflow, or allocation errors.
fn finish_ranges(
    mut ranges: Vec<AllocationRange>,
    superblock: &Superblock,
    allocation: &mut MountedAllocationSnapshot,
) -> Result<AllocationInventory> {
    crate::order::heap_sort_by(&mut ranges, |left, right| left.start.cmp(&right.start))?;
    let mut bitmaps = AllocationBitmapScan {
        groups: &mut allocation.groups,
        first_live: 0,
    };
    let mut previous = None;
    let mut index = ClusterReferenceIndex::new();
    let mut xattrs: Vec<XattrOwnerCount> = Vec::new();
    for range in ranges {
        if previous.is_some_and(|previous| !range.can_follow(previous)) {
            return Err(Error::ClusterReferenceConflict);
        }
        previous = Some(range);
        let last = range
            .end
            .get()
            .checked_sub(1)
            .ok_or(Error::ArithmeticOverflow)?;
        let first_cluster = superblock.cluster_of_block(range.start)?;
        let last_cluster = superblock.cluster_of_block(BlockAddress::new(last))?;
        let end_cluster = ClusterAddress::new(
            last_cluster
                .get()
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?,
        );
        bitmaps.require_allocated_clusters(superblock, first_cluster, end_cluster)?;
        index.append_blocks(superblock, range.start..range.end)?;
        if range.ownership == BlockOwnership::SharedXattr {
            if let Some(xattr) = xattrs.last_mut()
                && xattr.block == range.start
            {
                xattr.owners = xattr
                    .owners
                    .checked_add(1)
                    .ok_or(Error::ArithmeticOverflow)?;
            } else {
                xattrs.try_push(XattrOwnerCount {
                    block: range.start,
                    owners: 1,
                })?;
            }
        }
    }
    Ok(AllocationInventory {
        clusters: index,
        xattrs,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Allocation bitmaps captured once after journal recovery for mount validation.
struct MountedAllocationSnapshot {
    /// Per-group layouts and allocation bitmap images, ordered by group id.
    groups: Vec<GroupAllocationSnapshot>,
}

/// Only the terminal sorted ownership pass may retire block bitmaps. It cannot suspend.
struct AllocationBitmapScan<'a> {
    /// Group positions remain stable even after their bitmap storage is released.
    groups: &'a mut [GroupAllocationSnapshot],
    /// First group whose bitmap has not been released.
    first_live: usize,
}

impl AllocationBitmapScan<'_> {
    /// Checks one group slice before advancing past all earlier groups.
    /// # Errors
    /// Rejects mismatched group geometry, invalid bitmap bounds or free covered bits.
    fn require_group_bits(&mut self, position: ClusterBitmapPosition, bit_end: u32) -> Result<()> {
        let group = position.group();
        let index = usize::try_from(group.as_u32()).map_err(|_| Error::ArithmeticOverflow)?;
        let snapshot = self.groups.get(index).ok_or(Error::InvalidSuperblock)?;
        if snapshot.layout.group != group {
            return Err(Error::InvalidSuperblock);
        }
        require_used_bitmap_range(&snapshot.block_bitmap, position.bit(), bit_end)?;
        // After can_follow, only a shared singleton or a partial cluster can repeat
        // the current cluster. Neither can return to an earlier physical group.
        if index != self.first_live {
            let earlier = self
                .groups
                .get_mut(self.first_live..index)
                .ok_or(Error::InvalidSuperblock)?;
            for previous in earlier {
                previous.block_bitmap = Vec::new();
            }
            self.first_live = index;
        }
        Ok(())
    }

    /// Checks recovered allocation in group-bounded bitmap slices, without expanding
    /// the physical range into one geometry lookup and index entry per cluster.
    /// # Errors
    ///
    /// Rejects out-of-volume ranges, free bits, invalid bitmap lengths and arithmetic.
    fn require_allocated_clusters(
        &mut self,
        superblock: &Superblock,
        mut start: ClusterAddress,
        end: ClusterAddress,
    ) -> Result<()> {
        if start >= end || end.get() > superblock.cluster_count().as_u64() {
            return Err(Error::InvalidClusterGeometry);
        }
        while start < end {
            let position = ClusterBitmapPosition::from_cluster(superblock, start)?;
            let available = superblock
                .clusters_in_group(position.group())?
                .checked_sub(position.bit())
                .ok_or(Error::InvalidClusterGeometry)?;
            let count = end
                .get()
                .checked_sub(start.get())
                .ok_or(Error::ArithmeticOverflow)?
                .min(u64::from(available));
            let bit_end = position
                .bit()
                .checked_add(u32::try_from(count).map_err(|_| Error::ArithmeticOverflow)?)
                .ok_or(Error::ArithmeticOverflow)?;
            self.require_group_bits(position, bit_end)?;
            start = ClusterAddress::new(
                start
                    .get()
                    .checked_add(count)
                    .ok_or(Error::ArithmeticOverflow)?,
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// One block group's verified layout and allocation bitmap images.
struct GroupAllocationSnapshot {
    /// Group identity and metadata locations projected from its validated descriptor.
    layout: GroupMetadataLayout,
    /// Allocation-cluster bitmap block.
    block_bitmap: Vec<u8>,
    /// Inode scan authority; static metadata ownership is always derived from the descriptor.
    inode_bitmap: MountInodeBitmap,
}

/// Reads an allocated inode, retaining adjacent records in one bounded table window. A suspended
/// or failed read cannot publish a window; retry resumes the identical request and cursor position.
/// The returned image borrows the window, so its interpretation finishes before replacement.
/// # Errors
///
/// Returns an error when the group-local inode position is inconsistent, offset arithmetic
/// overflows, allocation fails, or the record cannot be read.
fn read_group_inode_record<'table>(
    reader: &mut OperationDevice<'_>,
    superblock: &Superblock,
    group: &GroupAllocationSnapshot,
    position: InodeBitmapPosition,
    table: &'table mut Option<InodeTableWindow>,
    take_table_window: bool,
) -> Result<RawInodeRecord<&'table [u8]>> {
    let count = superblock.inodes_per_group().as_u32();
    if position.group() != group.layout.group || position.bit() >= count {
        return Err(Error::InvalidInode);
    }
    let MountInodeBitmap::Image(bitmap) = &group.inode_bitmap else {
        return Err(Error::InvalidSuperblock);
    };
    let inode_id = position.inode_id(superblock)?;
    let inode_size = u64::from(superblock.inode_size().as_u16());
    let table_offset = superblock
        .block_size()
        .offset_of(group.layout.inode_table)?
        .get();
    let relative = u64::from(position.bit())
        .checked_mul(inode_size)
        .ok_or(Error::ArithmeticOverflow)?;
    let offset = ByteOffset::new(
        table_offset
            .checked_add(relative)
            .ok_or(Error::ArithmeticOverflow)?,
    );
    let size = usize::from(superblock.inode_size().as_u16());
    if table
        .as_ref()
        .and_then(|window| window.record(offset, size))
        .is_none()
    {
        // The cursor only moves forward. Retire the missed window before its replacement
        // allocates or suspends; a retry needs only the current position and bitmap.
        *table = None;
        *table = Some(InodeTableWindow::read(
            reader,
            superblock,
            bitmap,
            position,
            offset,
            take_table_window,
        )?);
    }
    let bytes = table
        .as_ref()
        .and_then(|window| window.record(offset, size))
        .ok_or(Error::InvalidInode)?;
    Ok(RawInodeRecord {
        id: inode_id,
        offset,
        bytes,
        encoding: superblock.inode_data_encoding(),
    })
}

/// Reads only the consecutive prefix of branch addresses, in pointer order.
/// # Errors
/// Rejects invalid geometry, storage suspension or failure, and allocation errors.
fn collect_resize_branch_ranges(
    reader: &mut OperationDevice<'_>,
    block_size: BlockSize,
    blocks: &[BlockAddress],
    plain_mount: bool,
    ranges: &mut Vec<AllocationRange>,
) -> Result<usize> {
    const MAX_POINTER_READ_BYTES: usize = 64 * 1024;
    let first = *blocks.first().ok_or(Error::InvalidInode)?;
    let width = usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?;
    let limit = MAX_POINTER_READ_BYTES
        .checked_div(width)
        .filter(|count| *count != 0)
        .ok_or(Error::UnsupportedBlockSize)?;
    let count = blocks
        .iter()
        .zip(core::iter::successors(Some(first.get()), |block| {
            block.checked_add(1)
        }))
        .take(limit)
        .take_while(|(actual, expected)| actual.get() == *expected)
        .count();
    let bytes = count.checked_mul(width).ok_or(Error::ArithmeticOverflow)?;
    // Choose the backing before appending any ranges. Only a bare plain mount may decode
    // straight from the retained completion; the range walk owns every result it appends.
    let bytes = if plain_mount && reader.has_bare_mount_transcript() {
        reader.read_exact_for_inspection(bytes, || block_size.offset_of(first))?
    } else {
        Cow::Owned(read_resize_pointer_blocks(
            reader, block_size, first, bytes,
        )?)
    };
    let mut unread: &[u8] = bytes.as_ref();
    for &branch in blocks.iter().take(count) {
        let (pointers, remaining) = unread.split_at_checked(width).ok_or(Error::DeviceIo)?;
        unread = remaining;
        ranges.try_push(AllocationRange::new(branch, 1, BlockOwnership::Exclusive)?)?;
        // Check the complete branch width before streaming any of its reserved pointers.
        let (words, tail) = pointers.as_chunks::<4>();
        if !tail.is_empty() {
            return Err(Error::UnsupportedBlockMap);
        }
        for word in words {
            let reserved = u32::from_le_bytes(*word);
            if reserved != 0 {
                ranges.try_push(AllocationRange::new(
                    BlockAddress::new(u64::from(reserved)),
                    1,
                    BlockOwnership::Exclusive,
                )?)?;
            }
        }
    }
    Ok(count)
}

/// Reads one or more adjacent resize pointer blocks from the recovered view.
/// # Errors
/// Returns invalid range, storage suspension or failure, or an allocation error.
fn read_resize_pointer_blocks(
    reader: &mut OperationDevice<'_>,
    block_size: BlockSize,
    first: BlockAddress,
    bytes: usize,
) -> Result<Vec<u8>> {
    reader.read_copied_mount_window(block_size.offset_of(first)?, bytes)
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
mod tests {
    use super::*;
    use crate::disk::storage::StorageReadOverlay;

    /// Drives raw metadata through the production device boundary and counts actual lower reads.
    /// # Errors
    /// Returns unexpected requests, failed completion or range errors.
    fn cached_metadata_read(
        transcript: &mut StorageTranscript,
        epoch: &crate::CommittedEpoch,
        cache: &mut crate::MetadataCache,
        offset: ByteOffset,
        out: &mut [u8],
        backing: u8,
    ) -> Result<usize> {
        let mut reads = 0_usize;
        loop {
            match OperationDevice::with_overlay(
                transcript,
                epoch,
                Some(cache.access(epoch).into_block_access()),
            )
            .read_metadata_exact_at(offset, out)
            {
                Ok(()) => return Ok(reads),
                Err(Error::OperationSuspended) => {
                    let mut request = transcript.take_pending_request()?;
                    let StorageRequest::Read { buffer, .. } = &mut request else {
                        return Err(Error::DeviceIo);
                    };
                    buffer.fill(backing);
                    let count = request.byte_count();
                    transcript.complete(StorageCompletion::success(
                        CompletedStorageTransfer::from_request(request),
                        count,
                    ))?;
                    reads = reads.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    #[test]
    fn resident_metadata_ranges_include_sealed_recovery_writes() -> Result<()> {
        let (superblock, _allocation) = allocation_fixture(0, 4096, 128)?;
        let limit = crate::RecoveryMemoryLimit::DEFAULT;
        let offset = ByteOffset::new(3072);
        for target in [
            None,
            Some(StorageTarget::Filesystem),
            Some(StorageTarget::ExternalJournal),
        ] {
            let mut recovery = crate::volume::recovery::RecoveryOverlay::new(limit);
            if let Some(target) = target {
                recovery.write(target, offset, b"abc")?;
            }
            let epoch = crate::CommittedEpoch::initial(
                superblock,
                crate::FscryptKeySet::empty(),
                None,
                crate::MountAccess::ReadOnly {
                    recovery: crate::ReadOnlyRecovery::Memory { limit },
                },
                crate::volume::session::MountIdentity::new()?,
                Some(recovery.seal()?),
            );
            assert_eq!(epoch.is_passthrough(), target.is_none());
            let mut cache = crate::MetadataCache::try_new(&epoch)?;
            let mut transcript = StorageTranscript::new(
                StorageTarget::Filesystem,
                DeviceLength::from_bytes(4096 * 1024),
            );
            let mut out = [0; 8];
            assert_eq!(
                cached_metadata_read(&mut transcript, &epoch, &mut cache, offset, &mut out, b'x')?,
                1
            );
            let expected = match target {
                Some(StorageTarget::Filesystem) => b"abcxxxxx",
                _ => b"xxxxxxxx",
            };
            assert_eq!(&out, expected);
            let resident = OperationDevice::with_overlay(
                &mut transcript,
                &epoch,
                Some(cache.access(&epoch).into_block_access()),
            )
            .copy_resident_metadata_range(
                offset,
                superblock.block_size(),
                0..out.len(),
            )?;
            assert_eq!(resident.as_deref(), Some(out.as_slice()));
        }
        Ok(())
    }

    #[test]
    fn shared_metadata_reuse_survives_publication_checkpoint_and_late_io() -> Result<()> {
        let (superblock, _allocation) = allocation_fixture(0, 4096, 128)?;
        let initial = crate::CommittedEpoch::initial(
            superblock,
            crate::FscryptKeySet::empty(),
            Some(
                ext4_shared::Shared::try_new(ClusterReferenceIndex::new())
                    .map_err(memory::shared_failure)?,
            ),
            crate::MountAccess::ReadWrite,
            crate::volume::session::MountIdentity::new()?,
            None,
        );
        let mut cache = crate::MetadataCache::try_new(&initial)?;
        let transcript = || {
            StorageTranscript::new(
                StorageTarget::Filesystem,
                DeviceLength::from_bytes(4096 * 1024),
            )
        };
        let mut out = [0_u8; 64];
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &initial,
                &mut cache,
                ByteOffset::new(3100),
                &mut out,
                1
            )?,
            1
        );
        assert_eq!(out, [1; 64]);
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &initial,
                &mut cache,
                ByteOffset::new(3200),
                &mut out,
                9
            )?,
            0
        );
        assert_eq!(out, [1; 64]);
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &initial,
                &mut cache,
                ByteOffset::new(4100),
                &mut out,
                1
            )?,
            1
        );
        let mut delayed = transcript();
        assert_eq!(
            OperationDevice::with_overlay(
                &mut delayed,
                &initial,
                Some(cache.access(&initial).into_block_access())
            )
            .read_metadata_exact_at(ByteOffset::new(5120), &mut out),
            Err(Error::OperationSuspended)
        );
        let mut request = delayed.take_pending_request()?;
        let mut superseded = transcript();
        assert_eq!(
            OperationDevice::with_overlay(&mut superseded, &initial, None)
                .read_exact_at(ByteOffset::new(3072), &mut out),
            Err(Error::OperationSuspended)
        );
        let superseded = superseded.take_pending_request()?;
        let installed_at = initial.sequence().next()?;
        let changed = crate::volume::pending_home::PendingImage::seal(
            crate::disk_format::journal::JournalBlock::new(
                BlockAddress::new(3),
                memory::repeated_vec(2_u8, 1024)?,
            ),
            installed_at,
        )?;
        let durable = crate::CommittedEpoch::prepared(
            &initial,
            installed_at,
            superblock,
            crate::FscryptKeySet::empty(),
            Some(
                ext4_shared::Shared::try_new(ClusterReferenceIndex::new())
                    .map_err(memory::shared_failure)?,
            ),
            initial.homes.with_installed(alloc::vec![changed])?,
            alloc::vec![BlockAddress::new(3)],
        )?;
        assert!(initial.is_passthrough());
        assert!(!durable.is_passthrough());
        // The predecessor's home bytes are not the block that the new epoch installed, while an
        // untouched block read by the predecessor still describes the successor.
        let before = cache.access(&initial).stamp();
        assert_eq!(superseded.offset(), Some(ByteOffset::new(3072)));
        assert!(!durable.preserves(before, ByteOffset::new(3072), 64));
        assert!(durable.preserves(before, ByteOffset::new(5120), 1024));
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &initial,
                &mut cache,
                ByteOffset::new(4100),
                &mut out,
                9
            )?,
            0
        );
        assert_eq!(out, [1; 64]);
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &initial,
                &mut cache,
                ByteOffset::new(3100),
                &mut out,
                1
            )?,
            0
        );
        if let StorageRequest::Read { buffer, .. } = &mut request {
            buffer.fill(1);
        }
        let count = request.byte_count();
        delayed.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            count,
        ))?;
        cache.publish(&durable);
        delayed.refresh_metadata(cache.access(&durable).stamp(), |stamp, offset, length| {
            durable.preserves(stamp, offset, length)
        });
        assert_eq!(
            cached_metadata_read(
                &mut delayed,
                &durable,
                &mut cache,
                ByteOffset::new(5120),
                &mut out,
                9
            )?,
            0
        );
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &durable,
                &mut cache,
                ByteOffset::new(3100),
                &mut out,
                9
            )?,
            0
        );
        assert_eq!(out, [2; 64]);
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &durable,
                &mut cache,
                ByteOffset::new(4100),
                &mut out,
                9
            )?,
            0
        );
        assert_eq!(out, [1; 64]);
        // The delayed completion serves later readers under its renewed provenance.
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &durable,
                &mut cache,
                ByteOffset::new(5120),
                &mut out,
                7
            )?,
            0
        );
        assert_eq!(out, [1; 64]);
        let settled_at = durable.sequence().next()?;
        let checkpoint = crate::CommittedEpoch::prepared(
            &durable,
            settled_at,
            superblock,
            crate::FscryptKeySet::empty(),
            Some(
                ext4_shared::Shared::try_new(ClusterReferenceIndex::new())
                    .map_err(memory::shared_failure)?,
            ),
            crate::volume::pending_home::PendingHomes::settled(settled_at),
            Vec::new(),
        )?;
        assert!(!checkpoint.preserves(before, ByteOffset::new(5120), 1024));
        // A consumer that missed the durable overlay cannot keep predecessor homes.
        let mut skipped = crate::MetadataCache::try_new(&initial)?;
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &initial,
                &mut skipped,
                ByteOffset::new(3100),
                &mut out,
                1
            )?,
            1
        );
        skipped.publish(&checkpoint);
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &checkpoint,
                &mut skipped,
                ByteOffset::new(3100),
                &mut out,
                2
            )?,
            1
        );
        assert_eq!(out, [2; 64]);
        cache.publish(&checkpoint);
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &checkpoint,
                &mut cache,
                ByteOffset::new(3100),
                &mut out,
                9
            )?,
            0
        );
        assert_eq!(out, [2; 64]);
        // Ordered data replaces a former metadata block without a new image.
        let reuse = [StorageRequest::Write {
            target: StorageTarget::Filesystem,
            offset: ByteOffset::new(3072),
            buffer: memory::repeated_vec(5_u8, 1024)?,
        }];
        cache.retire_written(reuse.iter())?;
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &checkpoint,
                &mut cache,
                ByteOffset::new(3100),
                &mut out,
                5
            )?,
            1
        );
        assert_eq!(out, [5; 64]);
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &initial,
                &mut cache,
                ByteOffset::new(4100),
                &mut out,
                8
            )?,
            1
        );
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &checkpoint,
                &mut cache,
                ByteOffset::new(4100),
                &mut out,
                9
            )?,
            0
        );
        assert_eq!(out, [1; 64]);
        let mut short = transcript();
        assert_eq!(
            OperationDevice::with_overlay(
                &mut short,
                &checkpoint,
                Some(cache.access(&checkpoint).into_block_access())
            )
            .read_metadata_exact_at(ByteOffset::new(6144), &mut out),
            Err(Error::OperationSuspended)
        );
        let request = short.take_pending_request()?;
        assert_eq!(
            short.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                63
            )),
            Err(Error::DeviceIo)
        );
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &checkpoint,
                &mut cache,
                ByteOffset::new(6144),
                &mut out,
                6
            )?,
            1
        );
        assert_eq!(out, [6; 64]);
        let mut cancelled = transcript();
        assert_eq!(
            OperationDevice::with_overlay(
                &mut cancelled,
                &checkpoint,
                Some(cache.access(&checkpoint).into_block_access())
            )
            .read_metadata_exact_at(ByteOffset::new(7168), &mut out),
            Err(Error::OperationSuspended)
        );
        let request = cancelled.take_pending_request()?;
        assert_eq!(
            cancelled.complete(StorageCompletion::failure(
                CompletedStorageTransfer::from_request(request),
                Error::OperationCancelled
            )),
            Err(Error::OperationCancelled)
        );
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &checkpoint,
                &mut cache,
                ByteOffset::new(7168),
                &mut out,
                7
            )?,
            1
        );
        let mut payload = transcript();
        assert_eq!(
            OperationDevice::with_overlay(
                &mut payload,
                &checkpoint,
                Some(cache.access(&checkpoint).into_block_access())
            )
            .read_exact_at(ByteOffset::new(8192), &mut out),
            Err(Error::OperationSuspended)
        );
        let mut request = payload.take_pending_request()?;
        if let StorageRequest::Read { buffer, .. } = &mut request {
            buffer.fill(8);
        }
        let count = request.byte_count();
        payload.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            count,
        ))?;
        OperationDevice::with_overlay(
            &mut payload,
            &checkpoint,
            Some(cache.access(&checkpoint).into_block_access()),
        )
        .read_exact_at(ByteOffset::new(8192), &mut out)?;
        assert_eq!(
            cached_metadata_read(
                &mut transcript(),
                &checkpoint,
                &mut cache,
                ByteOffset::new(8192),
                &mut out,
                8
            )?,
            1
        );
        let mut disabled = crate::MetadataCache::default();
        for _ in 0..2 {
            assert_eq!(
                cached_metadata_read(
                    &mut transcript(),
                    &checkpoint,
                    &mut disabled,
                    ByteOffset::new(4100),
                    &mut out,
                    4
                )?,
                1
            );
            assert_eq!(out, [4; 64]);
        }
        Ok(())
    }
    use crate::disk::storage::{
        CompletedStorageTransfer, StorageCompletion, StorageRequest, StorageTarget,
    };

    #[test]
    fn allocation_bitmap_ranges_match_individual_bits_at_every_edge() -> Result<()> {
        for first in 0_u32..24 {
            for end in first + 1..=24 {
                for free in 0_u32..24 {
                    let mut bytes = [0xff_u8; 3];
                    let byte = usize::try_from(free / 8).map_err(|_| Error::ArithmeticOverflow)?;
                    *bytes.get_mut(byte).ok_or(Error::InvalidClusterGeometry)? &=
                        !(1 << (free % 8));
                    let expected = if (first..end).contains(&free) {
                        Err(Error::ClusterReferenceConflict)
                    } else {
                        Ok(())
                    };
                    assert_eq!(require_used_bitmap_range(&bytes, first, end), expected);
                    let before = bytes;
                    assert_eq!(free_used_bitmap_range(&mut bytes, first, end), expected);
                    for bit in 0..24 {
                        let freed = expected.is_ok() && (first..end).contains(&bit);
                        assert_eq!(
                            bitmap_bit_state(&bytes, bit)?,
                            if freed {
                                BitmapBitState::Free
                            } else {
                                bitmap_bit_state(&before, bit)?
                            }
                        );
                    }
                }
            }
        }
        assert_eq!(
            require_used_bitmap_range(&[0xff], 0, 9),
            Err(Error::InvalidClusterGeometry)
        );
        Ok(())
    }

    /// Hand-encoded geometry and descriptor, independent of the range accumulator.
    /// # Errors
    /// Returns wire parsing, allocation, or transcript-completion errors.
    fn allocation_fixture(
        cluster_log: u32,
        blocks: u32,
        inodes_per_group: u32,
    ) -> Result<(Superblock, MountedAllocationSnapshot)> {
        let mut primary = [0_u8; 1024];
        put_le_u32(&mut primary, DiskOffset::new(76), 1)?;
        // 1 KiB blocks: group 0 starts at the superblock's block 1 unless BIGALLOC cluster 0
        // already covers it from block 0.
        let first_data_block = u32::from(cluster_log == 0);
        let inodes = blocks
            .checked_sub(first_data_block)
            .ok_or(Error::InvalidSuperblock)?
            .div_ceil(8192)
            .checked_mul(inodes_per_group)
            .ok_or(Error::ArithmeticOverflow)?;
        for (offset, value) in [
            (0, inodes),
            (4, blocks),
            (20, first_data_block),
            (28, cluster_log),
            (32, 8192),
            (
                36,
                8192_u32
                    .checked_shr(cluster_log)
                    .ok_or(Error::ArithmeticOverflow)?,
            ),
            (40, inodes_per_group),
            (84, 11),
            (92, 4),
            (96, 0x42),
            (100, if cluster_log == 0 { 0 } else { 0x200 }),
            (224, 8),
        ] {
            put_le_u32(&mut primary, DiskOffset::new(offset), value)?;
        }
        for (offset, value) in [(56, 0xef53), (58, 1), (88, 256)] {
            put_le_u16(&mut primary, DiskOffset::new(offset), value)?;
        }
        let superblock = Superblock::parse_read_write(&primary)?;
        let mut transcript = StorageTranscript::new(
            StorageTarget::Filesystem,
            DeviceLength::from_bytes(u64::from(blocks) * 1024),
        );
        let group = BlockGroupId::from_u32(0);
        if !matches!(
            BlockGroupDescriptor::read_from(
                &mut OperationDevice::new(&mut transcript),
                &superblock,
                group
            ),
            Err(Error::OperationSuspended)
        ) {
            return Err(Error::DeviceIo);
        }
        let mut request = transcript.take_pending_request()?;
        let StorageRequest::Read { buffer, .. } = &mut request else {
            return Err(Error::DeviceIo);
        };
        for (offset, value) in [(0, 3), (4, 4), (8, 5)] {
            put_le_u32(buffer, DiskOffset::new(offset), value)?;
        }
        let size = request.byte_count();
        transcript.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            size,
        ))?;
        let descriptor = BlockGroupDescriptor::read_from(
            &mut OperationDevice::new(&mut transcript),
            &superblock,
            group,
        )?;
        let mut groups = Vec::new();
        groups.try_push(GroupAllocationSnapshot {
            layout: GroupMetadataLayout::from_descriptor(group, &descriptor),
            block_bitmap: memory::repeated_vec(0xff, 1024)?,
            inode_bitmap: MountInodeBitmap::Image(memory::repeated_vec(0, 1024)?),
        })?;
        Ok((superblock, MountedAllocationSnapshot { groups }))
    }

    #[test]
    fn adjacent_descriptors_share_a_completed_filesystem_block() -> Result<()> {
        let (superblock, _) = allocation_fixture(0, 16385, 128)?;
        let mut transcript = StorageTranscript::new(
            StorageTarget::Filesystem,
            DeviceLength::from_bytes(16385 * 1024),
        );
        assert!(matches!(
            BlockGroupDescriptor::read_from(
                &mut OperationDevice::new(&mut transcript),
                &superblock,
                BlockGroupId::from_u32(0)
            ),
            Err(Error::OperationSuspended)
        ));
        let mut request = transcript.take_pending_request()?;
        let StorageRequest::Read { offset, buffer, .. } = &mut request else {
            return Err(Error::DeviceIo);
        };
        assert_eq!(offset.get(), 2048);
        assert_eq!(buffer.len(), 1024);
        for (offset, value) in [(0, 3), (4, 4), (8, 5), (32, 8195), (36, 8196), (40, 8197)] {
            put_le_u32(buffer, DiskOffset::new(offset), value)?;
        }
        let count = request.byte_count();
        transcript.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            count,
        ))?;
        for (group, offset, bitmap) in [(0, 2048, 3), (1, 2080, 8195)] {
            let descriptor = BlockGroupDescriptor::read_from(
                &mut OperationDevice::new(&mut transcript),
                &superblock,
                BlockGroupId::from_u32(group),
            )?;
            assert_eq!(descriptor.offset().get(), offset);
            assert_eq!(descriptor.block_bitmap().get(), bitmap);
            assert_eq!(descriptor.bytes().len(), 32);
            transcript.retire_decoded_stage(1)?;
        }
        Ok(())
    }

    #[test]
    fn resize_branch_reads_stop_at_the_window_limit_and_at_address_gaps() -> Result<()> {
        assert_resize_branch_windows(false)
    }

    #[test]
    fn resize_branch_reads_keep_overlaid_pointer_values() -> Result<()> {
        assert_resize_branch_windows(true)
    }

    fn assert_resize_branch_windows(overlaid: bool) -> Result<()> {
        let (superblock, _) = allocation_fixture(0, 4096, 128)?;
        let mut overlay =
            crate::volume::recovery::RecoveryOverlay::new(crate::RecoveryMemoryLimit::DEFAULT);
        if overlaid {
            // A normal partial overlay supplies one nonzero reserved pointer, not a full window.
            overlay.write(
                StorageTarget::Filesystem,
                ByteOffset::new(164 * 1024 + 17 * 4),
                &2306_u32.to_le_bytes(),
            )?;
        }
        let advance = |transcript: &mut StorageTranscript,
                       scan: &mut InodeAllocationScan,
                       ranges: &mut Vec<AllocationRange>| {
            let mut reader = if overlaid {
                OperationDevice::with_overlay(transcript, &overlay, None)
            } else {
                OperationDevice::new(transcript)
            };
            advance_inode_scan(scan, &mut reader, &superblock, true, ranges)
        };
        let mut transcript = StorageTranscript::new(
            StorageTarget::Filesystem,
            DeviceLength::from_bytes(4096 * 1024),
        );
        // The root names 65 adjacent branches and two later branches. Cover a dense branch in
        // descending wire order, sparse pointers separated by zeroes, and an empty branch.
        let mut scan = InodeAllocationScan::ResizeRoot(BlockAddress::new(90));
        let mut ranges = Vec::new();
        let branches = (100..165_u32).chain(170..172);
        let pointers = |branch: u32| {
            (0_usize..256).filter_map(move |index| {
                let reserved = match (branch, index) {
                    (100, _) => 3000_u32.checked_sub(u32::try_from(index).ok()?)?,
                    (164, 0) => 1164,
                    (164, 17) => 2306,
                    (164, 255) => 1593,
                    (171, _) => return None,
                    (_, 0) => branch.checked_add(1000)?,
                    _ => return None,
                };
                Some((index, reserved))
            })
        };
        for (start, blocks) in [(90_u64, 1_usize), (100, 64), (164, 1), (170, 2)] {
            let before = ranges.len();
            assert_eq!(
                advance(&mut transcript, &mut scan, &mut ranges),
                Err(Error::OperationSuspended)
            );
            assert_eq!(ranges.len(), before);
            let mut request = transcript.take_pending_request()?;
            assert_eq!(request.target(), StorageTarget::Filesystem);
            let expected_offset = start.checked_mul(1024).ok_or(Error::ArithmeticOverflow)?;
            let expected_count = blocks.checked_mul(1024).ok_or(Error::ArithmeticOverflow)?;
            assert_eq!(request.offset(), Some(ByteOffset::new(expected_offset)));
            assert_eq!(request.byte_count(), expected_count);
            let StorageRequest::Read { buffer, .. } = &mut request else {
                return Err(Error::DeviceIo);
            };
            if start == 90 {
                for (offset, branch) in (0..).step_by(4).zip(branches.clone()) {
                    put_le_u32(buffer, DiskOffset::new(offset), branch)?;
                }
            } else {
                let branch = u32::try_from(start).map_err(|_| Error::ArithmeticOverflow)?;
                for (offset, branch) in (0_usize..).step_by(1024).zip(branch..).take(blocks) {
                    for (index, reserved) in pointers(branch) {
                        if overlaid && branch == 164 && index == 17 {
                            continue;
                        }
                        let at = index
                            .checked_mul(4)
                            .and_then(|relative| offset.checked_add(relative))
                            .ok_or(Error::ArithmeticOverflow)?;
                        put_le_u32(buffer, DiskOffset::new(at), reserved)?;
                    }
                }
            }
            let lower = buffer.as_ptr();
            let original = memory::copied_slice(buffer)?;
            let count = request.byte_count();
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                count,
            ))?;
            advance(&mut transcript, &mut scan, &mut ranges)?;
            transcript.retire_decoded_stage(1)?;
            // Decoding must not consume or modify the exact completed window.
            let replay = read_resize_pointer_blocks(
                &mut OperationDevice::new(&mut transcript),
                superblock.block_size(),
                BlockAddress::new(start),
                count,
            )?;
            assert_ne!(replay.as_ptr(), lower);
            assert_eq!(replay, original);
        }
        advance(&mut transcript, &mut scan, &mut ranges)?;
        assert!(matches!(scan, InodeAllocationScan::Next));
        let starts = branches.flat_map(|branch| {
            core::iter::once(u64::from(branch))
                .chain(pointers(branch).map(|(_, reserved)| u64::from(reserved)))
        });
        assert_eq!(ranges.len(), 390);
        assert!(
            ranges
                .iter()
                .map(|range| (range.start.get(), Some(range.end.get()), range.ownership))
                .eq(starts.map(|start| (start, start.checked_add(1), BlockOwnership::Exclusive)))
        );
        Ok(())
    }

    #[test]
    fn large_inode_table_reads_use_bounded_contiguous_windows() -> Result<()> {
        let (superblock, mut allocation) = allocation_fixture(0, 4096, 8192)?;
        let group = allocation
            .groups
            .first_mut()
            .ok_or(Error::InvalidSuperblock)?;
        let MountInodeBitmap::Image(bitmap) = &mut group.inode_bitmap else {
            return Err(Error::InvalidSuperblock);
        };
        bitmap.fill(0xff);
        let mut transcript = StorageTranscript::new(
            StorageTarget::Filesystem,
            DeviceLength::from_bytes(4096 * 1024),
        );
        let mut table = None;
        let mut reads = 0;
        let mut transfer_buffer = None;
        for bit in [0, 4095, 4096, 8191] {
            let position = InodeBitmapPosition::new(group.layout.group, bit);
            let result = read_group_inode_record(
                &mut OperationDevice::new(&mut transcript),
                &superblock,
                group,
                position,
                &mut table,
                true,
            );
            if matches!(result, Err(Error::OperationSuspended)) {
                assert!(table.is_none());
                let request = transcript.take_pending_request()?;
                assert_eq!(request.byte_count(), 1024 * 1024);
                assert_eq!(
                    request.offset(),
                    Some(ByteOffset::new(5120 + u64::from(bit / 4096) * 1024 * 1024))
                );
                let StorageRequest::Read { buffer, .. } = &request else {
                    return Err(Error::DeviceIo);
                };
                transfer_buffer = Some(buffer.as_ptr());
                let count = request.byte_count();
                transcript.complete(StorageCompletion::success(
                    CompletedStorageTransfer::from_request(request),
                    count,
                ))?;
                reads += 1;
            } else {
                result?;
            }
            let inode = read_group_inode_record(
                &mut OperationDevice::new(&mut transcript),
                &superblock,
                group,
                position,
                &mut table,
                true,
            )?;
            assert_eq!(inode.id.as_u32(), bit + 1);
            assert_eq!(inode.offset.get(), 5120 + u64::from(bit) * 256);
            assert_eq!(
                table.as_ref().map(|window| window.bytes.as_ptr()),
                transfer_buffer
            );
            transcript = StorageTranscript::new(StorageTarget::Filesystem, transcript.len());
        }
        assert_eq!(reads, 2);

        // Retire the final window at group exhaustion, before range validation begins.
        let mut build = AllocationIndexBuild::new_for_plain_mount();
        build.phase = IndexPhase::Inodes {
            allocation,
            group: 0,
            bit: superblock.inodes_per_group().as_u32(),
            scan: InodeAllocationScan::Next,
            table,
        };
        let next = build.step(
            &mut OperationDevice::new(&mut transcript),
            &superblock,
            &ValidatedOrphanInventory::empty(),
        )?;
        assert!(next.is_none());
        assert!(matches!(
            build.phase,
            IndexPhase::Inodes {
                group: 1,
                bit: 0,
                table: None,
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn terminal_range_scan_keeps_boundary_clusters_and_shared_owners() -> Result<()> {
        // Four blocks per cluster, four groups, and only 128 blocks in the last group.
        let (superblock, mut allocation) = allocation_fixture(2, 24704, 128)?;
        for (group, start) in [(1, 8192), (2, 16384), (3, 24576)] {
            allocation.groups.try_push(GroupAllocationSnapshot {
                layout: GroupMetadataLayout {
                    group: BlockGroupId::from_u32(group),
                    block_bitmap: BlockAddress::new(start + 3),
                    inode_bitmap: BlockAddress::new(start + 4),
                    inode_table: BlockAddress::new(start + 5),
                },
                block_bitmap: memory::repeated_vec(0xff, 1024)?,
                inode_bitmap: MountInodeBitmap::Retired,
            })?;
        }
        let current = allocation
            .groups
            .last()
            .ok_or(Error::InvalidSuperblock)?
            .block_bitmap
            .as_ptr();
        let mut ranges = Vec::new();
        // The first sorted range crosses a group; the next uses its last cluster again.
        // The final ranges skip a group and share one xattr block in another cluster.
        for (start, blocks, ownership) in [
            (24624, 1, BlockOwnership::SharedXattr),
            (8194, 2, BlockOwnership::Exclusive),
            (24625, 1, BlockOwnership::Exclusive),
            (8190, 4, BlockOwnership::Exclusive),
            (24624, 1, BlockOwnership::SharedXattr),
        ] {
            ranges.try_push(AllocationRange::new(
                BlockAddress::new(start),
                blocks,
                ownership,
            )?)?;
        }
        let inventory = finish_ranges(ranges, &superblock, &mut allocation)?;
        for (cluster, count) in [(2046, 0), (2047, 2), (2048, 4), (2049, 0), (6156, 3)] {
            assert_eq!(
                inventory.clusters.count(ClusterAddress::new(cluster)),
                count
            );
        }
        assert_eq!(
            inventory.xattrs,
            vec![XattrOwnerCount {
                block: BlockAddress::new(24624),
                owners: 2,
            }]
        );
        let (last, previous) = allocation
            .groups
            .split_last()
            .ok_or(Error::InvalidSuperblock)?;
        assert!(
            previous
                .iter()
                .all(|group| group.block_bitmap.capacity() == 0)
        );
        assert_eq!(last.block_bitmap.as_ptr(), current);
        assert_eq!(last.block_bitmap.len(), 1024);
        Ok(())
    }

    #[test]
    fn block_ranges_split_into_the_per_cluster_counts_of_their_blocks() -> Result<()> {
        for cluster_log in [0, 2] {
            let (superblock, _) = allocation_fixture(cluster_log, 4096, 128)?;
            for start in 1_u64..14 {
                for end in start + 1..=20 {
                    let mut expected = [0_u32; 20];
                    for block in start..end {
                        let cluster = superblock.cluster_of_block(BlockAddress::new(block))?;
                        *expected
                            .get_mut(
                                usize::try_from(cluster.get())
                                    .map_err(|_| Error::ArithmeticOverflow)?,
                            )
                            .ok_or(Error::InvalidClusterGeometry)? += 1;
                    }
                    let mut covered = [0_u32; 20];
                    let mut previous = None;
                    for coverage in cluster_coverage(
                        &superblock,
                        BlockAddress::new(start)..BlockAddress::new(end),
                    )? {
                        assert!(previous.is_none_or(|end| end == coverage.start));
                        previous = Some(coverage.end);
                        for cluster in coverage.start.get()..coverage.end.get() {
                            *covered
                                .get_mut(
                                    usize::try_from(cluster)
                                        .map_err(|_| Error::ArithmeticOverflow)?,
                                )
                                .ok_or(Error::InvalidClusterGeometry)? += coverage.blocks;
                        }
                    }
                    assert_eq!(covered, expected);
                }
            }
            for (start, end) in [(5, 5), (4000, 4097)] {
                assert!(
                    cluster_coverage(
                        &superblock,
                        BlockAddress::new(start)..BlockAddress::new(end)
                    )
                    .is_err()
                );
            }
        }
        Ok(())
    }

    #[test]
    fn range_counts_preserve_cluster_boundaries_and_shared_xattr_owners() -> Result<()> {
        let (superblock, mut allocation) = allocation_fixture(2, 4096, 128)?;
        let mut ranges = Vec::new();
        for (start, blocks, ownership) in [
            (8, 1, BlockOwnership::SharedXattr),
            (1, 5, BlockOwnership::Exclusive),
            (8, 1, BlockOwnership::SharedXattr),
            (7, 1, BlockOwnership::Exclusive),
        ] {
            ranges.try_push(AllocationRange::new(
                BlockAddress::new(start),
                blocks,
                ownership,
            )?)?;
        }
        let inventory = finish_ranges(ranges, &superblock, &mut allocation)?;
        let index = inventory.clusters;
        assert_eq!(
            inventory.xattrs,
            vec![XattrOwnerCount {
                block: BlockAddress::new(8),
                owners: 2
            }]
        );
        assert_eq!(index.count(ClusterAddress::new(0)), 3);
        assert_eq!(index.count(ClusterAddress::new(1)), 3);
        assert_eq!(index.count(ClusterAddress::new(2)), 2);
        assert_eq!(index.count(ClusterAddress::new(3)), 0);
        Ok(())
    }

    #[test]
    fn secure_retirement_requires_recovery_credits_before_allocation_publication() -> Result<()> {
        for (cluster_log, flags, links, accepted) in [
            (0, 0x0008_0001, 1, true),
            (1, 0x0008_0001, 1, true),
            (6, 0x0008_0000, 1, true),
            (2, 0x0008_0001, 1, false),
            (6, 0x0008_0001, 1, false),
            (6, 0x0008_0001, 0, false),
        ] {
            let (superblock, _) = allocation_fixture(cluster_log, 4097, 128)?;
            let mut bytes = [0_u8; 256];
            put_le_u16(&mut bytes, DiskOffset::new(0), 0x81a4)?;
            put_le_u16(&mut bytes, DiskOffset::new(26), links)?;
            put_le_u32(&mut bytes, DiskOffset::new(32), flags)?;
            for (offset, value) in [(40, 0xf30a), (44, 4)] {
                put_le_u16(&mut bytes, DiskOffset::new(offset), value)?;
            }
            let raw = RawInodeRecord {
                id: InodeId::try_from(12)?,
                offset: ByteOffset::new(0),
                bytes: bytes.as_slice(),
                encoding: superblock.inode_data_encoding(),
            };
            let result = begin_inode_scan(
                raw,
                &superblock,
                &ValidatedOrphanInventory::empty(),
                &mut Vec::new(),
                &mut Vec::new(),
                &mut Vec::new(),
            );
            if accepted {
                assert!(matches!(result, Ok(InodeAllocationScan::Extents(_))));
            } else {
                assert!(matches!(result, Err(Error::UnsupportedInodeMutation)));
            }
        }
        Ok(())
    }

    #[test]
    fn allocation_publication_rejects_conflicts_and_unallocated_blocks() -> Result<()> {
        let (superblock, mut allocation) = allocation_fixture(0, 4096, 128)?;
        for ownership in [BlockOwnership::Exclusive, BlockOwnership::SharedXattr] {
            for reverse in [false, true] {
                let mut ranges = Vec::new();
                ranges.try_push(AllocationRange::new(
                    BlockAddress::new(50),
                    4,
                    BlockOwnership::Exclusive,
                )?)?;
                ranges.try_push(AllocationRange::new(BlockAddress::new(51), 1, ownership)?)?;
                if reverse {
                    crate::order::reverse_checked(&mut ranges)?;
                }
                assert!(matches!(
                    finish_ranges(ranges, &superblock, &mut allocation),
                    Err(Error::ClusterReferenceConflict)
                ));
            }
        }
        let bitmap = &mut allocation
            .groups
            .first_mut()
            .ok_or(Error::InvalidSuperblock)?
            .block_bitmap;
        set_bitmap_bit(bitmap, 49, BitmapBitState::Free)?;
        for (start, expected) in [
            (50, Error::ClusterReferenceConflict),
            (4096, Error::InvalidClusterGeometry),
        ] {
            let mut ranges = Vec::new();
            ranges.try_push(AllocationRange::new(
                BlockAddress::new(start),
                1,
                BlockOwnership::Exclusive,
            )?)?;
            assert_eq!(
                finish_ranges(ranges, &superblock, &mut allocation),
                Err(expected)
            );
        }
        assert!(
            AllocationRange::new(BlockAddress::new(u64::MAX), 1, BlockOwnership::Exclusive)
                .is_err()
        );
        assert!(AllocationRange::new(BlockAddress::new(1), 0, BlockOwnership::Exclusive).is_err());
        Ok(())
    }

    #[test]
    fn metadata_ranges_mark_only_intersecting_allocation_clusters() -> Result<()> {
        let (superblock, _) = allocation_fixture(2, 4096, 128)?;
        let mut bitmap = memory::repeated_vec(0, 1024)?;
        mark_metadata_range(
            &mut bitmap,
            &superblock,
            BlockGroupId::from_u32(0),
            BlockAddress::new(3),
            6,
        )?;
        assert_eq!(bitmap.first().copied(), Some(0b111));

        let (superblock, _) = allocation_fixture(2, 16385, 128)?;
        for (group, byte, mask) in [(0, 255, 0x80), (1, 0, 1)] {
            bitmap.fill(0);
            mark_metadata_range(
                &mut bitmap,
                &superblock,
                BlockGroupId::from_u32(group),
                BlockAddress::new(8191),
                5,
            )?;
            assert_eq!(bitmap.get(byte).copied(), Some(mask));
            assert_eq!(bitmap.iter().map(|byte| byte.count_ones()).sum::<u32>(), 1);
        }
        bitmap.fill(0);
        mark_metadata_range(
            &mut bitmap,
            &superblock,
            BlockGroupId::from_u32(1),
            BlockAddress::new(1),
            3,
        )?;
        assert!(bitmap.iter().all(|byte| *byte == 0));
        Ok(())
    }

    #[test]
    fn index_build_consumes_metadata_once_across_individual_read_completions() -> Result<()> {
        let (superblock, _) = allocation_fixture(0, 4096, 128)?;
        let mut transcript = StorageTranscript::new(
            StorageTarget::Filesystem,
            DeviceLength::from_bytes(4096 * 1024),
        );
        let keys = crate::FscryptKeySet::empty();
        let orphans = ValidatedOrphanInventory::load(&mut EpochReadView::recovery(
            OperationDevice::new(&mut transcript),
            superblock,
            &keys,
            None,
        ))?;
        let mut build = AllocationIndexBuild::new();
        let mut observed = Vec::new();
        let mut lower_block_bitmap = None;
        let index = loop {
            match build.advance(&mut transcript, &superblock, &orphans) {
                Ok(census) => break census.clusters,
                Err(Error::OperationSuspended) => {}
                Err(error) => return Err(error),
            }
            let mut request = transcript.take_pending_request()?;
            assert_eq!(request.target(), StorageTarget::Filesystem);
            let StorageRequest::Read { offset, buffer, .. } = &mut request else {
                return Err(Error::DeviceIo);
            };
            assert_eq!(buffer.len(), 1024);
            assert!(!observed.contains(&offset.get()));
            observed.try_push(offset.get())?;
            match offset.get() {
                2048 => {
                    for (offset, value) in [(0, 3), (4, 4), (8, 5)] {
                        put_le_u32(buffer, DiskOffset::new(offset), value)?;
                    }
                }
                3072 => {
                    lower_block_bitmap = Some(buffer.as_ptr());
                    buffer.fill(0xff);
                }
                4096 => {
                    let IndexPhase::Bitmaps {
                        read: BitmapRead::Inode(block),
                        ..
                    } = &build.phase
                    else {
                        return Err(Error::DeviceIo);
                    };
                    assert_ne!(block.as_ptr(), lower_block_bitmap.ok_or(Error::DeviceIo)?);
                    let mut replay = [0; 1024];
                    assert_eq!(
                        transcript.read_exact_at(ByteOffset::new(3072), &mut replay, None)?,
                        None
                    );
                    assert_eq!(block.as_slice(), &replay);
                    *buffer.first_mut().ok_or(Error::DeviceIo)? = 3;
                    buffer.get_mut(16..).ok_or(Error::DeviceIo)?.fill(0xff);
                }
                5120 => {
                    // The compact scan image must not consume or shorten the original block.
                    let mut replay = [0; 1024];
                    assert_eq!(
                        transcript.read_exact_at(ByteOffset::new(4096), &mut replay, None)?,
                        None
                    );
                    assert_eq!(replay.first(), Some(&3));
                    assert!(
                        replay
                            .get(1..16)
                            .is_some_and(|bytes| bytes.iter().all(|b| *b == 0))
                    );
                    assert!(
                        replay
                            .get(16..)
                            .is_some_and(|bytes| bytes.iter().all(|b| *b == 0xff))
                    );
                }
                _ => return Err(Error::DeviceIo),
            }
            let count = request.byte_count();
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                count,
            ))?;
        };
        assert_eq!(observed, [2048, 3072, 4096, 5120]);
        // Superblock, descriptor, two bitmaps and 32 inode-table blocks occupy blocks 1..37.
        for cluster in 0..36 {
            assert_eq!(index.count(ClusterAddress::new(cluster)), 1);
        }
        assert_eq!(index.count(ClusterAddress::new(36)), 0);
        Ok(())
    }

    #[test]
    fn index_build_reuses_external_xattr_bytes_across_suspended_reads() -> Result<()> {
        external_xattr_reads_suspend_in_order(false)
    }

    #[test]
    fn plain_mount_borrows_external_xattrs_without_consuming_the_transcript() -> Result<()> {
        external_xattr_reads_suspend_in_order(true)
    }

    /// Drives two external xattr blocks through exact lower completions, checking the retained
    /// image and ownership before and after each suspension.
    /// # Errors
    /// Returns fixture construction, I/O or census validation failures.
    fn external_xattr_reads_suspend_in_order(plain_mount: bool) -> Result<()> {
        let (superblock, mut allocation) = allocation_fixture(0, 4096, 128)?;
        let mut transcript = StorageTranscript::new(
            StorageTarget::Filesystem,
            DeviceLength::from_bytes(4096 * 1024),
        );
        let orphans = ValidatedOrphanInventory::empty();
        let mut ranges = Vec::new();
        for block in [50, 51, 51] {
            ranges.try_push(AllocationRange::new(
                BlockAddress::new(block),
                1,
                BlockOwnership::SharedXattr,
            )?)?;
        }
        let inventory = finish_ranges(ranges, &superblock, &mut allocation)?;
        let mut build = if plain_mount {
            AllocationIndexBuild::new_for_plain_mount()
        } else {
            AllocationIndexBuild::new()
        };
        build.phase = IndexPhase::Xattrs {
            inventory,
            next: 0,
            bytes: Vec::new(),
        };
        let mut scratch = None;
        for (position, (block, owners)) in [(50_u64, 1), (51, 2)].into_iter().enumerate() {
            assert!(matches!(
                build.advance(&mut transcript, &superblock, &orphans),
                Err(Error::OperationSuspended)
            ));
            let IndexPhase::Xattrs { next, bytes, .. } = &build.phase else {
                return Err(Error::DeviceIo);
            };
            assert_eq!(*next, position);
            if plain_mount {
                assert_eq!(bytes.capacity(), 0);
                if position == 1 {
                    // The first decoded image still occupies the retained transcript slot.
                    let mut retained = [0; 1024];
                    assert_eq!(
                        transcript.read_exact_at(
                            ByteOffset::new(50 * 1024),
                            &mut retained,
                            None
                        )?,
                        None
                    );
                    assert_eq!(xattr_storage::external_xattr_refcount(&retained)?, 1);
                }
            } else {
                assert_eq!(bytes.len(), 1024);
                if let Some(first) = scratch {
                    assert_eq!(bytes.as_ptr(), first);
                    assert_eq!(xattr_storage::external_xattr_refcount(bytes)?, 1);
                }
                scratch = Some(bytes.as_ptr());
            }

            let mut request = transcript.take_pending_request()?;
            let StorageRequest::Read { offset, buffer, .. } = &mut request else {
                return Err(Error::DeviceIo);
            };
            assert_eq!(
                offset.get(),
                block.checked_mul(1024).ok_or(Error::ArithmeticOverflow)?
            );
            assert_eq!(buffer.len(), 1024);
            for (offset, value) in [(0, 0xea02_0000), (4, owners), (8, 1)] {
                put_le_u32(buffer, DiskOffset::new(offset), value)?;
            }
            let count = request.byte_count();
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                count,
            ))?;
        }
        let index = build
            .advance(&mut transcript, &superblock, &orphans)?
            .clusters;
        assert!(matches!(build.phase, IndexPhase::Finished));
        assert_eq!(index.count(ClusterAddress::new(49)), 1);
        assert_eq!(index.count(ClusterAddress::new(50)), 2);
        Ok(())
    }

    #[test]
    fn index_build_skips_implicit_inode_images_but_counts_their_metadata() -> Result<()> {
        use std::io::{Read, Seek, SeekFrom};

        // Two checksummed groups, with a partial final data group. Flex placement puts both
        // groups' bitmaps and tables in group zero. Only group one has INODE_UNINIT.
        let mut image = std::fs::File::open(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/xtask/fixtures/journal/external-1k-v2-32.filesystem.img"
        ))
        .map_err(|_| Error::DeviceIo)?;
        let length = DeviceLength::from_bytes(image.metadata().map_err(|_| Error::DeviceIo)?.len());
        let mut primary = [0_u8; 1024];
        image
            .seek(SeekFrom::Start(1024))
            .and_then(|_| image.read_exact(&mut primary))
            .map_err(|_| Error::DeviceIo)?;
        let superblock = Superblock::parse_read_only(&primary)?;
        assert_eq!(
            superblock.descriptor_checksum(),
            BlockGroupDescriptorChecksum::MetadataCrc32c
        );
        assert_eq!(superblock.inodes_per_group().as_u32(), 2048);
        let mut full_read_prefix = [0_u8; 256];
        let mut transcript = StorageTranscript::new(StorageTarget::Filesystem, length);
        let mut build = AllocationIndexBuild::new_for_plain_mount();
        let orphans = ValidatedOrphanInventory::empty();
        let mut saw_implicit = false;
        let mut verified = None;
        let mut initial_descriptors = None;
        let index = loop {
            match build.advance(&mut transcript, &superblock, &orphans) {
                Ok(census) => break census.clusters,
                Err(Error::OperationSuspended) => {}
                Err(error) => return Err(error),
            }
            let mut request = transcript.take_pending_request()?;
            let StorageRequest::Read { offset, buffer, .. } = &mut request else {
                return Err(Error::DeviceIo);
            };
            let start = offset.get();
            let end = start
                .checked_add(u64::try_from(buffer.len()).map_err(|_| Error::ArithmeticOverflow)?)
                .ok_or(Error::ArithmeticOverflow)?;
            assert!(end <= 69 * 1024 || start >= 70 * 1024);
            assert!(end <= 582 * 1024 || start >= 1094 * 1024);
            if start == 66 * 1024 || start == 68 * 1024 {
                assert_eq!(buffer.len(), 1024);
                let IndexPhase::Bitmaps {
                    descriptors,
                    layouts,
                    bitmaps,
                    read,
                } = &build.phase
                else {
                    return Err(Error::DeviceIo);
                };
                let [(id0, d0), (id1, d1)] = descriptors.as_slice() else {
                    return Err(Error::InvalidSuperblock);
                };
                assert!(bitmaps.is_empty());
                let snapshot = (
                    [
                        GroupMetadataLayout::from_descriptor(*id0, d0),
                        GroupMetadataLayout::from_descriptor(*id1, d1),
                    ],
                    (d0.bytes().as_ptr(), d1.bytes().as_ptr()),
                );
                assert_eq!(layouts.as_slice(), &snapshot.0);
                if start == 66 * 1024 {
                    assert!(matches!(read, BitmapRead::Block));
                    initial_descriptors = Some(snapshot);
                } else {
                    assert!(matches!(read, BitmapRead::Inode(_)));
                    assert_eq!(initial_descriptors, Some(snapshot));
                }
            }
            if start == 67 * 1024 {
                // Group zero retired after its pair; group one and the full flex layout remain.
                let IndexPhase::Bitmaps {
                    descriptors,
                    layouts,
                    bitmaps,
                    read: BitmapRead::Block,
                } = &build.phase
                else {
                    return Err(Error::DeviceIo);
                };
                let [(id1, d1)] = descriptors.as_slice() else {
                    return Err(Error::InvalidSuperblock);
                };
                let (original_layouts, (_, raw1)) =
                    initial_descriptors.ok_or(Error::InvalidSuperblock)?;
                assert_eq!(layouts.as_slice(), &original_layouts);
                let [layout0, layout1] = original_layouts;
                assert_eq!(GroupMetadataLayout::from_descriptor(*id1, d1), layout1);
                assert_eq!(d1.bytes().as_ptr(), raw1);
                let [(bitmap, MountInodeBitmap::Image(inodes))] = bitmaps.as_slice() else {
                    return Err(Error::InvalidSuperblock);
                };
                assert_eq!(inodes.len(), 256);
                assert_eq!(inodes.as_slice(), full_read_prefix.as_slice());
                assert!(inodes.capacity() <= 512);
                verified = Some((layout0, layout1, bitmap.as_ptr()));
            }
            if start == 70 * 1024 {
                let IndexPhase::Inodes {
                    allocation,
                    group: 0,
                    ..
                } = &build.phase
                else {
                    return Err(Error::DeviceIo);
                };
                let [first, second] = allocation.groups.as_slice() else {
                    return Err(Error::InvalidSuperblock);
                };
                let (layout0, layout1, bitmap) = verified.ok_or(Error::DeviceIo)?;
                assert_eq!(first.layout, layout0);
                assert_eq!(second.layout, layout1);
                assert_eq!(first.block_bitmap.as_ptr(), bitmap);
                assert!(matches!(first.inode_bitmap, MountInodeBitmap::Image(_)));
                assert_eq!(second.inode_bitmap, MountInodeBitmap::ImplicitlyEmpty);
                saw_implicit = true;
            }
            image
                .seek(SeekFrom::Start(start))
                .and_then(|_| image.read_exact(buffer))
                .map_err(|_| Error::DeviceIo)?;
            if start == 68 * 1024 {
                memory::copy_exact(
                    &mut full_read_prefix,
                    buffer.get(..256).ok_or(Error::DeviceRange)?,
                )?;
            }
            let count = request.byte_count();
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                count,
            ))?;
        };
        assert!(saw_implicit);
        for block in [67, 69, 8193, 8194].into_iter().chain(582..1094) {
            assert_eq!(
                index.count(superblock.cluster_of_block(BlockAddress::new(block))?),
                1
            );
        }
        let free = (0..superblock.cluster_count().as_u64())
            .filter(|&cluster| index.count(ClusterAddress::new(cluster)) == 0)
            .count();
        assert_eq!(
            u64::try_from(free).map_err(|_| Error::ArithmeticOverflow)?,
            superblock.free_cluster_count().as_u64()
        );
        Ok(())
    }

    #[test]
    fn verified_inode_images_keep_the_last_bit_and_reuse_nearly_full_blocks() -> Result<()> {
        for (inodes, retained) in [(128, 16), (4096, 512), (6144, 1024), (8192, 1024)] {
            let (superblock, _) = allocation_fixture(0, 4096, inodes)?;
            let mut block = memory::repeated_vec(0_u8, 1024)?;
            let last = InodeBitmapPosition::new(
                BlockGroupId::from_u32(0),
                inodes.checked_sub(1).ok_or(Error::InvalidInode)?,
            );
            *block.first_mut().ok_or(Error::DeviceIo)? = 3;
            set_inode_bitmap_bit(&mut block, last, BitmapBitState::Used)?;
            let pointer = block.as_ptr();
            let capacity = block.capacity();
            let MountInodeBitmap::Image(bytes) =
                MountInodeBitmap::from_verified_block(&superblock, block)
            else {
                return Err(Error::InvalidSuperblock);
            };
            assert_eq!(bytes.len(), retained);
            assert_eq!(bytes.first(), Some(&3));
            assert_eq!(inode_bitmap_bit_state(&bytes, last)?, BitmapBitState::Used);
            if retained == 1024 {
                assert_eq!(bytes.as_ptr(), pointer);
                assert_eq!(bytes.capacity(), capacity);
            } else {
                assert!(bytes.capacity() <= capacity / 2);
            }
        }
        Ok(())
    }

    #[test]
    fn index_build_releases_only_completed_group_inode_bitmaps() -> Result<()> {
        let (superblock, _) = allocation_fixture(0, 16385, 128)?;
        let mut transcript = StorageTranscript::new(
            StorageTarget::Filesystem,
            DeviceLength::from_bytes(16385 * 1024),
        );
        let mut build = AllocationIndexBuild::new();
        let orphans = ValidatedOrphanInventory::empty();
        let mut table_reads = 0;
        let mut inode_bitmap_reads = 0;
        let index = loop {
            match build.advance(&mut transcript, &superblock, &orphans) {
                Ok(census) => break census.clusters,
                Err(Error::OperationSuspended) => {}
                Err(error) => return Err(error),
            }
            let mut request = transcript.take_pending_request()?;
            let StorageRequest::Read { offset, buffer, .. } = &mut request else {
                return Err(Error::DeviceIo);
            };
            let block = offset.get() / 1024;
            match block {
                2 => {
                    for (offset, value) in
                        [(0, 3), (4, 4), (8, 5), (32, 8195), (36, 8196), (40, 8197)]
                    {
                        put_le_u32(buffer, DiskOffset::new(offset), value)?;
                    }
                }
                3 | 8195 => {
                    for bit in (0..37).chain([49]) {
                        set_bitmap_bit(buffer, bit, BitmapBitState::Used)?;
                    }
                }
                4 | 8196 => {
                    assert_eq!(buffer.len(), 1024);
                    let IndexPhase::Bitmaps {
                        descriptors,
                        bitmaps,
                        read: BitmapRead::Inode(_),
                        ..
                    } = &build.phase
                    else {
                        return Err(Error::DeviceIo);
                    };
                    let second = block == 8196;
                    let (group, descriptor) = descriptors
                        .as_slice()
                        .first()
                        .ok_or(Error::InvalidSuperblock)?;
                    assert_eq!(*group, BlockGroupId::from_u32(u32::from(second)));
                    assert_eq!(descriptor.bytes().len(), 32);
                    assert_eq!(descriptors.len(), if second { 1 } else { 2 });
                    assert_eq!(bitmaps.len(), usize::from(second));
                    inode_bitmap_reads += 1;
                    let bit = if block == 4 { 12 } else { 0 };
                    *buffer.get_mut(bit / 8).ok_or(Error::DeviceIo)? = 1 << (bit % 8);
                }
                8 | 8197 => {
                    let IndexPhase::Inodes {
                        allocation,
                        group,
                        bit,
                        scan: InodeAllocationScan::Next,
                        table: None,
                    } = &build.phase
                    else {
                        return Err(Error::DeviceIo);
                    };
                    let second = block == 8197;
                    assert_eq!(*group, usize::from(second));
                    assert_eq!(*bit, if second { 0 } else { 12 });
                    let [first, current] = allocation.groups.as_slice() else {
                        return Err(Error::DeviceIo);
                    };
                    if second {
                        assert_eq!(first.inode_bitmap, MountInodeBitmap::Retired);
                    } else {
                        assert!(
                            matches!(&first.inode_bitmap, MountInodeBitmap::Image(bytes) if bytes.len() == 16 && bytes.capacity() <= 512)
                        );
                    }
                    assert!(
                        matches!(&current.inode_bitmap, MountInodeBitmap::Image(bytes) if bytes.len() == 16 && bytes.capacity() <= 512)
                    );
                    assert_eq!(first.block_bitmap.len(), 1024);
                    assert_eq!(current.block_bitmap.len(), 1024);
                    assert_eq!(buffer.len(), 1024);
                    let data_block = if second { 8242 } else { 50 };
                    for (offset, value) in [
                        (0, 0x81a4),
                        (26, 1),
                        (40, 0xf30a),
                        (42, 1),
                        (44, 4),
                        (56, 1),
                    ] {
                        put_le_u16(buffer, DiskOffset::new(offset), value)?;
                    }
                    for (offset, value) in [(4, 1024), (28, 2), (32, 0x0008_0000), (60, data_block)]
                    {
                        put_le_u32(buffer, DiskOffset::new(offset), value)?;
                    }
                    table_reads += 1;
                }
                _ => return Err(Error::DeviceIo),
            }
            let count = request.byte_count();
            transcript.complete(StorageCompletion::success(
                CompletedStorageTransfer::from_request(request),
                count,
            ))?;
        };
        assert_eq!(inode_bitmap_reads, 2);
        assert_eq!(table_reads, 2);
        for cluster in [49, 8241] {
            assert_eq!(index.count(ClusterAddress::new(cluster)), 1);
            assert_eq!(index.count(ClusterAddress::new(cluster + 1)), 0);
        }
        Ok(())
    }

    #[test]
    fn inode_table_window_retains_only_completed_group_bounded_reads() -> Result<()> {
        let (superblock, mut allocation) = allocation_fixture(0, 4096, 128)?;
        let group = allocation
            .groups
            .first_mut()
            .ok_or(Error::InvalidSuperblock)?;
        let allocated = [105, 113, 126];
        let MountInodeBitmap::Image(bitmap) = &mut group.inode_bitmap else {
            return Err(Error::InvalidSuperblock);
        };
        for bit in allocated {
            set_inode_bitmap_bit(
                bitmap,
                InodeBitmapPosition::new(group.layout.group, bit),
                BitmapBitState::Used,
            )?;
        }
        let mut transcript = StorageTranscript::new(
            StorageTarget::Filesystem,
            DeviceLength::from_bytes(4096 * 1024),
        );
        let mut table = None;
        assert!(matches!(
            read_group_inode_record(
                &mut OperationDevice::new(&mut transcript),
                &superblock,
                group,
                InodeBitmapPosition::new(group.layout.group, 105),
                &mut table,
                false,
            ),
            Err(Error::OperationSuspended)
        ));
        assert!(table.is_none());
        let mut request = transcript.take_pending_request()?;
        let StorageRequest::Read { offset, buffer, .. } = &mut request else {
            return Err(Error::DeviceIo);
        };
        assert_eq!(offset.get(), 5120 + 26 * 1024);
        assert_eq!(buffer.len(), 6 * 1024);
        for (number, record) in (104..128).zip(buffer.as_chunks_mut::<256>().0.iter_mut()) {
            put_le_u32(record, DiskOffset::new(0), number)?;
        }
        let count = request.byte_count();
        transcript.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            count,
        ))?;
        for bit in allocated {
            let raw = read_group_inode_record(
                &mut OperationDevice::new(&mut transcript),
                &superblock,
                group,
                InodeBitmapPosition::new(group.layout.group, bit),
                &mut table,
                false,
            )?;
            assert_eq!(raw.id.as_u32(), bit + 1);
            assert_eq!(raw.offset.get(), 5120 + u64::from(bit) * 256);
            assert_eq!(le_u32(raw.bytes, DiskOffset::new(0))?, bit);
            // A cached record must survive release of the preceding storage transcript.
            transcript = StorageTranscript::new(StorageTarget::Filesystem, transcript.len());
        }
        assert!(matches!(
            read_group_inode_record(
                &mut OperationDevice::new(&mut transcript),
                &superblock,
                group,
                InodeBitmapPosition::new(group.layout.group, 128),
                &mut table,
                false,
            ),
            Err(Error::InvalidInode)
        ));
        Ok(())
    }
    mod stream_tests {
        use super::*;
        use crate::disk::storage::StorageTranscript;
        use crate::disk_format::inode::InodeExtentRoot;
        use crate::{CompletedStorageTransfer, StorageCompletion, StorageRequest, StorageTarget};
        use hkdf::Hkdf;
        use sha2::{Digest, Sha256, Sha512};

        /// Independent raw stream images and their committed geometry.
        struct StreamFixture {
            /// Mounted block geometry used by production range reads.
            epoch: CommittedEpoch,
            /// Inode routing leaves an intentionally unreadable middle branch.
            root: InodeExtentRoot,
            /// Only the selected routes and authenticated data/proof blocks exist.
            images: Vec<(u64, Vec<u8>)>,
        }

        /// Independent hashes and a reversible transport double; platform cipher vectors belong to CNG.
        #[derive(Debug, Default)]
        struct StreamCrypto {
            /// Logical data units submitted for recovery from the selected physical blocks.
            units: Vec<u64>,
        }

        impl CryptographicOperation for StreamCrypto {
            fn fill_random(&mut self, _: &mut [u8]) -> Result<()> {
                Err(Error::CryptographicFailure)
            }
            fn hkdf_sha512(&mut self, key: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
                Hkdf::<Sha512>::new(None, key)
                    .expand(info, out)
                    .map_err(|_| Error::CryptographicFailure)
            }
            fn encrypt_aes_256_xts(
                &mut self,
                key: &[u8; 64],
                unit: u64,
                bytes: &mut [u8],
            ) -> Result<()> {
                for (byte, key) in bytes.iter_mut().zip(key.iter().cycle()) {
                    *byte ^= key;
                }
                for (byte, tweak) in bytes.iter_mut().zip(unit.to_le_bytes().into_iter().cycle()) {
                    *byte ^= tweak;
                }
                Ok(())
            }
            fn decrypt_aes_256_xts(
                &mut self,
                key: &[u8; 64],
                unit: u64,
                bytes: &mut [u8],
            ) -> Result<()> {
                self.units.try_push(unit)?;
                self.encrypt_aes_256_xts(key, unit, bytes)
            }
            fn encrypt_aes_256_cbc_cs3(&mut self, _: &[u8; 32], _: &mut [u8]) -> Result<()> {
                Err(Error::CryptographicFailure)
            }
            fn decrypt_aes_256_cbc_cs3(&mut self, _: &[u8; 32], _: &mut [u8]) -> Result<()> {
                Err(Error::CryptographicFailure)
            }
            fn sha256(&mut self, input: &[u8]) -> Result<[u8; 32]> {
                Ok(Sha256::digest(input).into())
            }
            fn sha512(&mut self, input: &[u8]) -> Result<[u8; 64]> {
                Ok(Sha512::digest(input).into())
            }
        }

        /// Encodes the ext4 wire fields without the production tree serializer or verifier.
        /// # Errors
        /// Returns independent geometry or byte-copy failures.
        fn stream_fixture() -> Result<StreamFixture> {
            let (superblock, _allocation) = super::allocation_fixture(0, 4096, 128)?;
            let epoch = CommittedEpoch::initial(
                superblock,
                FscryptKeySet::empty(),
                Some(
                    ext4_shared::Shared::try_new(ClusterReferenceIndex::new())
                        .map_err(memory::shared_failure)?,
                ),
                crate::MountAccess::ReadWrite,
                crate::volume::session::MountIdentity::new()?,
                None,
            );
            let mut root = [0_u8; 60];
            for (offset, value) in [(0, 0xf30a), (2, 3), (4, 4), (6, 1)] {
                put_le_u16(&mut root, DiskOffset::new(offset), value)?;
            }
            for (offset, value) in [(16, 7), (24, 8), (28, 8), (36, 64), (40, 9)] {
                put_le_u32(&mut root, DiskOffset::new(offset), value)?;
            }
            let mut images = Vec::new();
            for (physical, logical, start) in [(7, 0, 40), (9, 64, 50)] {
                let mut leaf = memory::repeated_vec(0_u8, 1024)?;
                for (offset, value) in [(0, 0xf30a), (2, 1), (4, 84), (16, 2)] {
                    put_le_u16(&mut leaf, DiskOffset::new(offset), value)?;
                }
                put_le_u32(&mut leaf, DiskOffset::new(12), logical)?;
                put_le_u32(&mut leaf, DiskOffset::new(20), start)?;
                images.try_push((physical, leaf))?;
            }
            images.try_push((40, memory::repeated_vec(1, 1024)?))?;
            images.try_push((41, memory::repeated_vec(2, 1024)?))?;
            let mut proof = memory::repeated_vec(0_u8, 1024)?;
            for (slot, payload) in [(0..32, 1_u8), (32..64, 2_u8)] {
                memory::copy_exact(
                    proof.get_mut(slot).ok_or(Error::DeviceRange)?,
                    &Sha256::digest([payload; 1024]),
                )?;
            }
            let mut descriptor = memory::repeated_vec(0_u8, 1024)?;
            memory::copy_exact(
                descriptor.get_mut(..4).ok_or(Error::DeviceRange)?,
                &[1, 1, 10, 0],
            )?;
            memory::copy_exact(
                descriptor.get_mut(8..16).ok_or(Error::DeviceRange)?,
                &2048_u64.to_le_bytes(),
            )?;
            memory::copy_exact(
                descriptor.get_mut(16..48).ok_or(Error::DeviceRange)?,
                &Sha256::digest(&proof),
            )?;
            put_le_u32(&mut descriptor, DiskOffset::new(1020), 256)?;
            images.try_push((50, proof))?;
            images.try_push((51, descriptor))?;
            Ok(StreamFixture {
                epoch,
                root: InodeExtentRoot::from_bytes(root),
                images,
            })
        }

        /// Drives real lower envelopes, rejecting every physical block absent from the independent fixture.
        /// # Errors
        /// Returns traversal, verification, allocation or unexpected lower-route failures.
        fn drive_stream<R>(
            epoch: &CommittedEpoch,
            images: &[(u64, Vec<u8>)],
            mut read: impl FnMut(&mut EpochReadView<'_, '_>) -> Result<R>,
        ) -> Result<(R, Vec<u64>)> {
            let mut transcript = StorageTranscript::new(
                StorageTarget::Filesystem,
                DeviceLength::from_bytes(4_194_304),
            );
            let mut cache = crate::MetadataCache::try_new(epoch)?;
            let mut requests = Vec::new();
            for _ in 0..16 {
                let result = read(&mut EpochReadView::committed(
                    OperationDevice::with_overlay(
                        &mut transcript,
                        epoch,
                        Some(cache.access(epoch).into_block_access()),
                    ),
                    epoch,
                ));
                match result {
                    Ok(value) => return Ok((value, requests)),
                    Err(Error::OperationSuspended) => {
                        let mut request = transcript.take_pending_request()?;
                        let StorageRequest::Read { offset, buffer, .. } = &mut request else {
                            return Err(Error::DeviceIo);
                        };
                        let physical = offset
                            .get()
                            .checked_div(1024)
                            .ok_or(Error::ArithmeticOverflow)?;
                        let start = usize::try_from(
                            offset
                                .get()
                                .checked_rem(1024)
                                .ok_or(Error::ArithmeticOverflow)?,
                        )
                        .map_err(|_| Error::ArithmeticOverflow)?;
                        let end = start
                            .checked_add(buffer.len())
                            .ok_or(Error::ArithmeticOverflow)?;
                        // Missing media must arrive through the same failure boundary as
                        // successful reads so the resolver can isolate speculative spans.
                        requests.try_push(physical)?;
                        let mut assembled = Vec::new();
                        let mut block = physical;
                        while assembled.len() < end {
                            let Some(image) =
                                images.iter().find(|(candidate, _)| *candidate == block)
                            else {
                                break;
                            };
                            assembled.try_extend_from_slice(&image.1)?;
                            block = block.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
                        }
                        let Some(bytes) = assembled.get(start..end) else {
                            transcript.complete(StorageCompletion::failure(
                                CompletedStorageTransfer::from_request(request),
                                Error::DeviceIo,
                            ))?;
                            continue;
                        };
                        memory::copy_exact(buffer, bytes)?;
                        let count = request.byte_count();
                        transcript.complete(StorageCompletion::success(
                            CompletedStorageTransfer::from_request(request),
                            count,
                        ))?;
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(Error::DeviceIo)
        }

        #[test]
        fn encrypted_ranges_use_only_their_extent_routes_and_logical_data_units() -> Result<()> {
            let StreamFixture {
                epoch,
                root,
                mut images,
            } = stream_fixture()?;
            let mut crypto = StreamCrypto::default();
            let master = FscryptMasterKey::from_raw(&[7; 32], &mut crypto)?;
            let mut context = [9_u8; 40];
            memory::copy_exact(
                context
                    .get_mut(..8)
                    .ok_or(Error::InvalidEncryptionContext)?,
                &[2, 1, 4, 0, 0, 0, 0, 0],
            )?;
            memory::copy_exact(
                context
                    .get_mut(8..24)
                    .ok_or(Error::InvalidEncryptionContext)?,
                &master.identifier().bytes(),
            )?;
            let keys = FscryptKeySet::from_keys(vec![master])?;
            let key = keys
                .unlock(FscryptContextV2::parse(&context)?)?
                .contents_key(&mut crypto)?;
            for (physical, logical) in [(40, 0), (41, 1)] {
                let bytes = &mut images
                    .iter_mut()
                    .find(|(block, _)| *block == physical)
                    .ok_or(Error::DeviceIo)?
                    .1;
                key.encrypt_block(logical, bytes, &mut crypto)?;
            }
            for (offset, len, first_block_bytes, first_data_unit) in [
                (0, 2048, 1024, 0),
                (0, 1030, 1024, 0),
                (7, 1024, 1017, 0),
                (1031, 64, 0, 1),
            ] {
                crypto.units.clear();
                let mut out = memory::repeated_vec(0_u8, len)?;
                let (_, requests) = drive_stream(&epoch, &images, |view| {
                    let mut cursor = ExtentMappingCursor::new(
                        &root,
                        epoch.superblock.block_size(),
                        ExtentTreeContext::none(),
                    )?;
                    view.read_encrypted_inode_stream_range(
                        &key,
                        &mut cursor,
                        offset,
                        &mut out,
                        &mut crypto,
                    )
                })?;
                let (first, last) = out
                    .split_at_checked(first_block_bytes)
                    .ok_or(Error::DeviceRange)?;
                assert!(first.iter().all(|byte| *byte == 1));
                assert!(last.iter().all(|byte| *byte == 2));
                if len == 2048 {
                    // Both whole blocks of the contiguous run share one lower transfer, so no
                    // pass decrypts block 0 before suspending on block 1.
                    assert_eq!(requests, vec![7, 40]);
                    assert_eq!(crypto.units, vec![0, 1]);
                } else if first_data_unit == 0 {
                    assert_eq!(requests, vec![7, 40, 41]);
                    assert_eq!(crypto.units, vec![0, 0, 1]);
                } else {
                    assert_eq!(requests, vec![7, 41]);
                    assert_eq!(crypto.units, vec![1]);
                }
            }
            Ok(())
        }

        /// Replaces the first leaf with two single-block extents and returns the lower routes and
        /// output of a two-block plaintext read.
        /// # Errors
        /// Returns fixture encoding, traversal or unexpected lower-route failures.
        fn read_split_run(
            second_physical: u32,
            unreadable: Option<u64>,
        ) -> Result<(Vec<u8>, Vec<u64>)> {
            let StreamFixture {
                epoch,
                root,
                mut images,
            } = stream_fixture()?;
            let leaf = &mut images
                .iter_mut()
                .find(|(block, _)| *block == 7)
                .ok_or(Error::DeviceIo)?
                .1;
            put_le_u16(leaf, DiskOffset::new(2), 2)?;
            put_le_u16(leaf, DiskOffset::new(16), 1)?;
            put_le_u32(leaf, DiskOffset::new(24), 1)?;
            put_le_u16(leaf, DiskOffset::new(28), 1)?;
            put_le_u32(leaf, DiskOffset::new(32), second_physical)?;
            let mut physical = 41_u64;
            while physical <= u64::from(second_physical) {
                let fill = if physical == u64::from(second_physical) {
                    2
                } else {
                    0xee
                };
                images.retain(|(block, _)| *block != physical);
                images.try_push((physical, memory::repeated_vec(fill, 1024)?))?;
                physical = physical.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
            }
            images.retain(|(block, _)| Some(*block) != unreadable);
            let mut out = memory::repeated_vec(0_u8, 2048)?;
            let (_, requests) = drive_stream(&epoch, &images, |view| {
                let mut cursor = ExtentMappingCursor::new(
                    &root,
                    epoch.superblock.block_size(),
                    ExtentTreeContext::none(),
                )?;
                view.read_inode_stream_range(&mut cursor, 0, &mut out)
            })?;
            Ok((out, requests))
        }

        #[test]
        fn close_forward_runs_share_one_transfer_without_exposing_gap_bytes() -> Result<()> {
            let (out, requests) = read_split_run(42, None)?;
            assert_eq!(requests, vec![7, 40]);
            let (first, second) = out.split_at_checked(1024).ok_or(Error::DeviceRange)?;
            assert!(first.iter().all(|byte| *byte == 1));
            assert!(second.iter().all(|byte| *byte == 2));
            Ok(())
        }

        #[test]
        fn covering_failure_isolates_payload_and_propagates_required_errors() -> Result<()> {
            let (out, requests) = read_split_run(42, Some(41))?;
            assert_eq!(requests, vec![7, 40, 40, 42]);
            let (first, second) = out.split_at_checked(1024).ok_or(Error::DeviceRange)?;
            assert_eq!(first, &[1; 1024]);
            assert_eq!(second, &[2; 1024]);
            assert_eq!(read_split_run(42, Some(42)), Err(Error::DeviceIo));
            Ok(())
        }

        #[test]
        fn small_payloads_cannot_amplify_a_read_across_a_32_kib_gap() -> Result<()> {
            let (out, requests) = read_split_run(73, None)?;
            assert_eq!(requests, vec![7, 40, 73]);
            let (first, second) = out.split_at_checked(1024).ok_or(Error::DeviceRange)?;
            assert!(first.iter().all(|byte| *byte == 1));
            assert!(second.iter().all(|byte| *byte == 2));
            Ok(())
        }

        #[test]
        fn verity_range_reads_only_data_descriptor_and_required_proof_routes() -> Result<()> {
            let StreamFixture {
                epoch,
                root,
                mut images,
            } = stream_fixture()?;
            let mut raw = [0_u8; 256];
            put_le_u16(&mut raw, DiskOffset::new(0), 0x8000)?;
            put_le_u16(&mut raw, DiskOffset::new(26), 1)?;
            put_le_u32(&mut raw, DiskOffset::new(4), 2048)?;
            put_le_u32(&mut raw, DiskOffset::new(28), 8)?;
            put_le_u32(&mut raw, DiskOffset::new(32), 0x0018_0000)?;
            memory::copy_exact(
                raw.get_mut(40..100).ok_or(Error::DeviceRange)?,
                root.bytes(),
            )?;
            let LoadedNode::File(file) = LoadedNode::from_inode(Inode::parse(
                InodeId::try_from(12)?,
                &raw,
                epoch.superblock.inode_data_encoding(),
            )?) else {
                return Err(Error::WrongInodeKind);
            };
            let mut crypto = StreamCrypto::default();
            let mut out = [0xa5_u8; 64];
            let (read, requests) = drive_stream(&epoch, &images, |view| {
                view.read_verified_file(&file, FileOffset::from_bytes(1031), &mut out, &mut crypto)
            })?;
            assert_eq!(read.as_usize(), 64);
            assert_eq!(out, [2; 64]);
            assert_eq!(requests.iter().filter(|block| **block == 7).count(), 1);
            assert_eq!(requests.iter().filter(|block| **block == 9).count(), 1);
            assert!(!requests.iter().any(|block| matches!(*block, 8 | 40)));
            let (read, requests) = drive_stream(&epoch, &images, |view| {
                view.read_verified_file(&file, FileOffset::from_bytes(2048), &mut out, &mut crypto)
            })?;
            assert_eq!(read.as_usize(), 0);
            assert!(requests.is_empty());
            images
                .iter_mut()
                .find(|(block, _)| *block == 41)
                .ok_or(Error::DeviceIo)?
                .1
                .get_mut(0)
                .ok_or(Error::DeviceRange)?
                .clone_from(&3);
            out.fill(0xa5);
            assert!(matches!(
                drive_stream(&epoch, &images, |view| view.read_verified_file(
                    &file,
                    FileOffset::from_bytes(1031),
                    &mut out,
                    &mut crypto
                )),
                Err(Error::VerityMismatch)
            ));
            assert_eq!(out, [0xa5; 64]);
            Ok(())
        }
    }
}
