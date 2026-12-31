//! Depth-bounded allocation traversal and right-edge extent pruning.

use super::*;

/// An allocation-bearing extent-tree item, independent of payload initialization.
pub(crate) enum ExtentAllocation {
    /// Data allocation described by a leaf entry.
    Data(Extent),
    /// One external routing or leaf block.
    Metadata(BlockAddress),
}

/// One resident path node; external blocks remain owned until their parent entry is removed.
#[derive(Debug)]
struct PathNode {
    /// None identifies the inode-resident root.
    block: Option<BlockAddress>,
    /// Complete on-disk node image.
    bytes: Vec<u8>,
    /// Logical interval the parent routes to this node.
    route: NodeRoute,
    /// Next entry for bounded depth-first traversal.
    next: usize,
}

impl PathNode {
    /// Checks capacity, depth, ordering and the routed interval before interpreting an entry.
    /// # Errors
    /// Returns an error for malformed node geometry, entries, or routing.
    fn validate(&self, expected: Option<u16>) -> Result<u16> {
        parse_node(&self.bytes, expected, self.route, |_extent| Ok(()))
    }

    /// Reads a validated index entry's external block address.
    /// # Errors
    /// Returns an error for an absent entry or zero pointer.
    fn child(&self, index: usize) -> Result<BlockAddress> {
        index_child(&self.bytes, index)
    }

    /// Interval routed to the child of a validated index entry.
    /// # Errors
    /// Returns an error for an absent entry.
    fn child_route(&self, index: usize) -> Result<NodeRoute> {
        self.route.child(&self.bytes, index)
    }
}

/// Loads one child while retaining at most one node per tree depth.
/// # Errors
/// Returns an error for a cycle, malformed node, failed checksum, allocation, or suspended read.
fn load_child(
    path: &[PathNode],
    block: BlockAddress,
    depth: u16,
    route: NodeRoute,
    block_size: BlockSize,
    reader: &mut impl ExtentNodeReader,
    context: ExtentTreeContext,
) -> Result<PathNode> {
    if path.len() > usize::from(MAX_EXTENT_DEPTH)
        || path.iter().any(|node| node.block == Some(block))
    {
        return Err(Error::InvalidExtentTree);
    }
    let mut bytes = memory::repeated_vec(
        0,
        usize::try_from(block_size.bytes()).map_err(|_| Error::ArithmeticOverflow)?,
    )?;
    reader.read_extent_bytes(block_size.offset_of(block)?, &mut bytes)?;
    verify_external_extent_block_checksum(context, &bytes)?;
    let node = PathNode {
        block: Some(block),
        bytes,
        route,
        next: 0,
    };
    node.validate(Some(depth))?;
    Ok(node)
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
mod cursor_tests {
    use super::*;
    use crate::disk::block::DeviceLength;
    use crate::disk::storage::{
        CompletedStorageTransfer, StorageCompletion, StorageRequest, StorageTarget,
        StorageTranscript,
    };

    #[test]
    fn inode_resident_allocation_walk_checks_entries_without_external_reads() -> Result<()> {
        let mut root = [0_u8; 60];
        for (offset, value) in [(0, 0xf30a), (2, 2), (4, 4), (16, 3), (28, 0x8002)] {
            put_le_u16(&mut root, disk_offset(offset), value)?;
        }
        for (offset, value) in [(12, 2), (20, 100), (24, 8), (32, 200)] {
            put_le_u32(&mut root, disk_offset(offset), value)?;
        }
        let mut cursor = ExtentAllocationCursor::new(
            &InodeExtentRoot::from_bytes(root),
            BlockSize::from_superblock_log(0)?,
            ExtentTreeContext::none(),
        )?;
        let mut transcript =
            StorageTranscript::new(StorageTarget::Filesystem, DeviceLength::from_bytes(1024));
        for (logical, physical, length) in [(2, 100, 3), (8, 200, 2)] {
            let Some(ExtentAllocation::Data(extent)) =
                cursor.next(&mut OperationDevice::new(&mut transcript))?
            else {
                return Err(Error::InvalidExtentTree);
            };
            assert_eq!(extent.logical_start().as_u32(), logical);
            assert_eq!(extent.physical_start().get(), physical);
            assert_eq!(extent.len().as_u64(), length);
        }
        assert!(
            cursor
                .next(&mut OperationDevice::new(&mut transcript))?
                .is_none()
        );
        assert!(
            cursor
                .next(&mut OperationDevice::new(&mut transcript))?
                .is_none()
        );
        put_le_u16(&mut root, disk_offset(16), 0)?;
        assert!(
            ExtentAllocationCursor::new(
                &InodeExtentRoot::from_bytes(root),
                BlockSize::from_superblock_log(0)?,
                ExtentTreeContext::none()
            )
            .is_err()
        );
        Ok(())
    }

    /// Wire fixture with two independently supplied leaf blocks.
    /// # Errors
    /// Returns a field-encoding or root-validation error.
    fn two_leaf_cursor() -> Result<ExtentAllocationCursor> {
        let mut root = [0_u8; 60];
        for (offset, value) in [(0, 0xf30a), (2, 2), (4, 4), (6, 1)] {
            put_le_u16(&mut root, disk_offset(offset), value)?;
        }
        for (offset, value) in [(12, 0), (16, 10), (24, 8), (28, 11)] {
            put_le_u32(&mut root, disk_offset(offset), value)?;
        }
        ExtentAllocationCursor::new(
            &InodeExtentRoot::from_bytes(root),
            BlockSize::from_superblock_log(0)?,
            ExtentTreeContext::none(),
        )
    }

    /// Completes the exact requested block with one hand-encoded leaf extent.
    /// # Errors
    /// Returns request-shape, wire-encoding, or completion errors.
    fn complete_leaf(transcript: &mut StorageTranscript, logical: u32) -> Result<()> {
        let mut request = transcript.take_pending_request()?;
        let StorageRequest::Read { buffer, .. } = &mut request else {
            return Err(Error::DeviceIo);
        };
        for (offset, value) in [(0, 0xf30a), (2, 1), (4, 84), (6, 0), (16, 4)] {
            put_le_u16(buffer, disk_offset(offset), value)?;
        }
        put_le_u32(buffer, disk_offset(12), logical)?;
        put_le_u32(buffer, disk_offset(20), 100)?;
        let count = request.byte_count();
        transcript.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            count,
        ))
    }

    #[test]
    fn allocation_walk_resumes_each_child_once_and_checks_cross_leaf_order() -> Result<()> {
        for second_logical in [8, 2] {
            let mut cursor = two_leaf_cursor()?;
            let mut transcript = StorageTranscript::new(
                StorageTarget::Filesystem,
                DeviceLength::from_bytes(32 * 1024),
            );
            assert!(matches!(
                cursor.next(&mut OperationDevice::new(&mut transcript)),
                Err(Error::OperationSuspended)
            ));
            complete_leaf(&mut transcript, 0)?;
            assert!(
                matches!(cursor.next(&mut OperationDevice::new(&mut transcript))?, Some(ExtentAllocation::Metadata(block)) if block == BlockAddress::new(10))
            );
            assert!(
                matches!(cursor.next(&mut OperationDevice::new(&mut transcript))?, Some(ExtentAllocation::Data(extent)) if extent.logical_start().as_u32() == 0)
            );
            // Decoded path nodes, not a retained read cache, own traversal progress.
            transcript = StorageTranscript::new(StorageTarget::Filesystem, transcript.len());
            assert!(matches!(
                cursor.next(&mut OperationDevice::new(&mut transcript)),
                Err(Error::OperationSuspended)
            ));
            complete_leaf(&mut transcript, second_logical)?;
            let result = cursor.next(&mut OperationDevice::new(&mut transcript));
            if second_logical == 8 {
                assert!(
                    matches!(result?, Some(ExtentAllocation::Metadata(block)) if block == BlockAddress::new(11))
                );
                assert!(
                    matches!(cursor.next(&mut OperationDevice::new(&mut transcript))?, Some(ExtentAllocation::Data(extent)) if extent.logical_start().as_u32() == 8)
                );
                assert!(
                    cursor
                        .next(&mut OperationDevice::new(&mut transcript))?
                        .is_none()
                );
            } else {
                // A leaf that does not begin at its index key is rejected before it is yielded.
                assert!(matches!(result, Err(Error::InvalidExtentTree)));
            }
        }
        Ok(())
    }
    #[test]
    fn singleton_branch_keeps_a_checked_external_leaf_across_resume_and_gaps() -> Result<()> {
        let block_size = BlockSize::from_superblock_log(0)?;
        let context = ExtentTreeContext::metadata_csum(0x37aa_851a, InodeId::try_from(12)?, 4);
        let child = BlockAddress::new(7);
        let mut root = [0; 60];
        write_header(&mut root, 1, 4, 1)?;
        put_le_u32(&mut root, disk_offset(12), 3)?;
        put_le_u32(&mut root, disk_offset(16), 7)?;
        let root = InodeExtentRoot::from_bytes(root);
        let mut cursor = ExtentMappingCursor::new(&root, block_size, context)?;
        assert!(matches!(
            cursor.path.first().map(|node| &node.entries),
            Some(MappingEntries::SingleBranch((3, block))) if *block == child
        ));

        let extent = |logical, len, physical, initialization| -> Result<Extent> {
            Ok(Extent::from_parts(
                LogicalBlock::from_u32(logical),
                ExtentLength::new(len)?,
                BlockAddress::new(physical),
                initialization,
            ))
        };
        let extents = [
            extent(3, 2, 100, ExtentInitialization::Initialized)?,
            extent(7, 1, 200, ExtentInitialization::Uninitialized)?,
            extent(11, 2, 220, ExtentInitialization::Initialized)?,
            extent(15, 1, 400, ExtentInitialization::Initialized)?,
            extent(19, 2, 500, ExtentInitialization::Uninitialized)?,
        ];
        let width = 1024;
        let leaf = serialize_external_extent_node(block_size, 0, &extents, context)?;
        let run = |count| NonZeroU64::new(count).ok_or(Error::ArithmeticOverflow);
        let maximum = run(4)?;
        let mut transcript = StorageTranscript::new(
            StorageTarget::Filesystem,
            DeviceLength::from_bytes(32 * 1024),
        );
        assert_eq!(
            cursor.map_run(
                LogicalBlock::from_u32(0),
                maximum,
                &mut OperationDevice::new(&mut transcript)
            )?,
            ExtentBlockRun::Hole { blocks: run(3)? }
        );
        assert!(matches!(
            transcript.take_pending_request(),
            Err(Error::DeviceIo)
        ));

        assert_eq!(
            cursor.map_run(
                LogicalBlock::from_u32(4),
                maximum,
                &mut OperationDevice::new(&mut transcript)
            ),
            Err(Error::OperationSuspended)
        );
        let mut request = transcript.take_pending_request()?;
        assert_eq!(
            (request.target(), request.offset(), request.byte_count()),
            (
                StorageTarget::Filesystem,
                Some(block_size.offset_of(child)?),
                width
            )
        );
        let StorageRequest::Read { buffer, .. } = &mut request else {
            return Err(Error::DeviceIo);
        };
        memory::copy_exact(buffer, &leaf)?;
        transcript.complete(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            width,
        ))?;
        assert_eq!(
            cursor.map_run(
                LogicalBlock::from_u32(4),
                maximum,
                &mut OperationDevice::new(&mut transcript)
            )?,
            ExtentBlockRun::Initialized {
                physical_start: BlockAddress::new(101),
                blocks: NonZeroU64::MIN
            }
        );
        transcript.retire_decoded_stage(0)?;
        for (logical, expected) in [
            (5, ExtentBlockRun::Hole { blocks: run(2)? }),
            (
                7,
                ExtentBlockRun::Uninitialized {
                    physical_start: BlockAddress::new(200),
                    blocks: NonZeroU64::MIN,
                },
            ),
            (
                11,
                ExtentBlockRun::Initialized {
                    physical_start: BlockAddress::new(220),
                    blocks: run(2)?,
                },
            ),
            (13, ExtentBlockRun::Hole { blocks: run(2)? }),
            (
                20,
                ExtentBlockRun::Uninitialized {
                    physical_start: BlockAddress::new(501),
                    blocks: NonZeroU64::MIN,
                },
            ),
            (21, ExtentBlockRun::Hole { blocks: maximum }),
        ] {
            assert_eq!(
                cursor.map_run(
                    LogicalBlock::from_u32(logical),
                    maximum,
                    &mut OperationDevice::new(&mut transcript)
                )?,
                expected
            );
        }
        assert_eq!(
            cursor.allocation_end(&mut OperationDevice::new(&mut transcript))?,
            21
        );
        assert!(matches!(
            transcript.take_pending_request(),
            Err(Error::DeviceIo)
        ));
        Ok(())
    }

    #[test]
    fn mapping_retains_selected_path_across_suspension_and_gaps() -> Result<()> {
        for second_start in [8, 7] {
            let allocation = two_leaf_cursor()?;
            let mut bytes = [0; 60];
            memory::copy_exact(&mut bytes, allocation.root.bytes())?;
            let mut mapping = ExtentMappingCursor::new(
                &InodeExtentRoot::from_bytes(bytes),
                BlockSize::from_superblock_log(0)?,
                ExtentTreeContext::none(),
            )?;
            let mut transcript = StorageTranscript::new(
                StorageTarget::Filesystem,
                DeviceLength::from_bytes(32 * 1024),
            );
            let first = LogicalBlock::try_from(2_u64)?;
            assert_eq!(
                mapping.map(first, &mut OperationDevice::new(&mut transcript)),
                Err(Error::OperationSuspended)
            );
            complete_leaf(&mut transcript, 0)?;
            assert_eq!(
                mapping.map(first, &mut OperationDevice::new(&mut transcript))?,
                BlockMapping::Physical(BlockAddress::new(102))
            );
            transcript.retire_decoded_stage(0)?;
            assert_eq!(
                mapping.map(
                    LogicalBlock::try_from(3_u64)?,
                    &mut OperationDevice::new(&mut transcript)
                )?,
                BlockMapping::Physical(BlockAddress::new(103))
            );
            assert_eq!(
                mapping.map(
                    LogicalBlock::try_from(6_u64)?,
                    &mut OperationDevice::new(&mut transcript)
                )?,
                BlockMapping::Hole
            );
            let second = LogicalBlock::try_from(9_u64)?;
            assert_eq!(
                mapping.map(second, &mut OperationDevice::new(&mut transcript)),
                Err(Error::OperationSuspended)
            );
            complete_leaf(&mut transcript, second_start)?;
            let result = mapping.map(second, &mut OperationDevice::new(&mut transcript));
            if second_start == 8 {
                assert_eq!(result?, BlockMapping::Physical(BlockAddress::new(101)));
            } else {
                assert_eq!(result, Err(Error::InvalidExtentTree));
            }
        }
        Ok(())
    }
}

/// Resumable depth-first allocation walk over one immutable inode tree.
/// A suspended read leaves the parent entry unconsumed; successful items are yielded once.
#[derive(Debug)]
pub(crate) struct ExtentAllocationCursor {
    /// Inode-resident image retained inline; its fixed format never requires heap storage.
    root: InodeExtentRoot,
    /// First root entry not yet consumed by traversal.
    root_next: usize,
    /// Only external nodes need variable-sized images, bounded by the format's depth.
    external_path: Vec<PathNode>,
    /// Geometry and checksum identity cannot change while the walk is suspended.
    block_size: BlockSize,
    /// Checksum identity of this inode's external nodes.
    context: ExtentTreeContext,
}

impl ExtentAllocationCursor {
    /// Retains the validated inode root before any external-node I/O.
    /// # Errors
    /// Rejects an invalid root header, depth, entry order or leaf range. This cursor copies
    /// the fixed inode root and starts with an empty external path; it allocates no path
    /// storage here.
    pub(crate) fn new(
        root: &InodeExtentRoot,
        block_size: BlockSize,
        context: ExtentTreeContext,
    ) -> Result<Self> {
        parse_node(root.bytes(), None, NodeRoute::ROOT, |_extent| Ok(()))?;
        Ok(Self {
            root: root.clone(),
            root_next: 0,
            external_path: Vec::new(),
            block_size,
            context,
        })
    }

    /// Consumes one allocation item, retaining progress across a suspended child read.
    /// Only `OperationSuspended` permits retry; any other error terminates the walk.
    /// # Errors
    /// Returns invalid ordering, child geometry/checksum, allocation, or read errors.
    pub(crate) fn next(
        &mut self,
        reader: &mut impl ExtentNodeReader,
    ) -> Result<Option<ExtentAllocation>> {
        loop {
            let (bytes, route, index) = self.external_path.last().map_or(
                (
                    self.root.bytes().as_slice(),
                    NodeRoute::ROOT,
                    self.root_next,
                ),
                |node| (node.bytes.as_slice(), node.route, node.next),
            );
            if index == header_entries(bytes)? {
                if self.external_path.pop().is_some() {
                    continue;
                }
                return Ok(None);
            }
            let next = index.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
            let depth = le_u16(bytes, disk_offset(6))?;
            if depth == 0 {
                // Ordering across leaves follows from each node's validated routed interval.
                let extent = parse_extent(bytes, entry_offset(index)?)?;
                self.advance_entry(next);
                return Ok(Some(ExtentAllocation::Data(extent)));
            }
            let block = index_child(bytes, index)?;
            let child = load_child(
                &self.external_path,
                block,
                depth.checked_sub(1).ok_or(Error::InvalidExtentTree)?,
                route.child(bytes, index)?,
                self.block_size,
                reader,
                self.context,
            )?;
            self.advance_entry(next);
            self.external_path.try_push(child)?;
            return Ok(Some(ExtentAllocation::Metadata(block)));
        }
    }

    /// Advances only the currently selected node after an item has been decoded.
    fn advance_entry(&mut self, next: usize) {
        if let Some(node) = self.external_path.last_mut() {
            node.next = next;
        } else {
            self.root_next = next;
        }
    }
}

/// Visits all allocation without retaining the complete extent tree.
/// # Errors
/// Returns malformed-tree, read/checksum, allocation, or visitor errors.
pub(crate) fn visit_allocations(
    root: &InodeExtentRoot,
    block_size: BlockSize,
    reader: &mut impl ExtentNodeReader,
    context: ExtentTreeContext,
    mut visit: impl FnMut(ExtentAllocation) -> Result<()>,
) -> Result<()> {
    let mut cursor = ExtentAllocationCursor::new(root, block_size, context)?;
    while let Some(item) = cursor.next(reader)? {
        visit(item)?;
    }
    Ok(())
}

/// Validated rightmost path; pruning never rebuilds unrelated extent nodes.
#[derive(Debug)]
pub(crate) struct ExtentTail {
    /// Root through the rightmost leaf, bounded by MAX_EXTENT_DEPTH + 1.
    path: Vec<PathNode>,
    /// Checksum identity retained for modified external nodes.
    context: ExtentTreeContext,
}

impl ExtentTail {
    /// Loads only the path containing the final allocated logical block.
    /// # Errors
    /// Returns a validation, checksum, allocation, or read error.
    pub(crate) fn load(
        root: &InodeExtentRoot,
        block_size: BlockSize,
        reader: &mut impl ExtentNodeReader,
        context: ExtentTreeContext,
    ) -> Result<Self> {
        let root = PathNode {
            block: None,
            bytes: memory::copied_slice(root.bytes())?,
            route: NodeRoute::ROOT,
            next: 0,
        };
        let mut depth = root.validate(None)?;
        let mut path = Vec::new();
        path.try_push(root)?;
        while depth != 0 {
            let node = path.last().ok_or(Error::InvalidExtentTree)?;
            let last = header_entries(&node.bytes)?
                .checked_sub(1)
                .ok_or(Error::InvalidExtentTree)?;
            let block = node.child(last)?;
            let route = node.child_route(last)?;
            depth = depth.checked_sub(1).ok_or(Error::InvalidExtentTree)?;
            let child = load_child(&path, block, depth, route, block_size, reader, context)?;
            path.try_push(child)?;
        }
        Ok(Self { path, context })
    }

    /// Final extent, or None for an empty inode root.
    /// # Errors
    /// Returns an error if the resident leaf is malformed.
    pub(crate) fn last(&self) -> Result<Option<Extent>> {
        let node = self.path.last().ok_or(Error::InvalidExtentTree)?;
        let Some(index) = header_entries(&node.bytes)?.checked_sub(1) else {
            return Ok(None);
        };
        Ok(Some(parse_extent(&node.bytes, entry_offset(index)?)?))
    }

    /// Trims one suffix and releases only nodes made empty by that removal.
    /// # Errors
    /// Returns an error if the suffix is empty/invalid or serialization/allocation fails.
    pub(crate) fn trim(mut self, keep: u16) -> Result<(SerializedExtentTree, Vec<BlockAddress>)> {
        let extent = self.last()?.ok_or(Error::InvalidExtentTree)?;
        if keep >= extent.len().as_u16() {
            return Err(Error::InvalidExtentTree);
        }
        let leaf = self.path.last_mut().ok_or(Error::InvalidExtentTree)?;
        let last = header_entries(&leaf.bytes)?
            .checked_sub(1)
            .ok_or(Error::InvalidExtentTree)?;
        if keep != 0 {
            let retained = Extent {
                len: ExtentLength::new(keep)?,
                ..extent
            };
            write_extent_entry(&mut leaf.bytes, entry_offset(last)?, retained)?;
        } else {
            remove_last_entry(leaf)?;
        }
        let mut released = Vec::new();
        let mut external_blocks = Vec::new();
        while self.path.len() > 1 {
            let mut node = self.path.pop().ok_or(Error::InvalidExtentTree)?;
            let block = node.block.ok_or(Error::InvalidExtentTree)?;
            if header_entries(&node.bytes)? == 0 {
                released.try_push(block)?;
                remove_last_entry(self.path.last_mut().ok_or(Error::InvalidExtentTree)?)?;
            } else {
                refresh_external_extent_block_checksum(self.context, &mut node.bytes)?;
                external_blocks.try_push(SerializedExtentBlock {
                    block,
                    bytes: node.bytes,
                })?;
                break;
            }
        }
        let root = self.path.first_mut().ok_or(Error::InvalidExtentTree)?;
        if header_entries(&root.bytes)? == 0 {
            write_header(&mut root.bytes, 0, 4, 0)?;
        }
        let mut inode_root = [0; 60];
        memory::copy_exact(&mut inode_root, &root.bytes)?;
        Ok((
            SerializedExtentTree {
                inode_root,
                external_blocks,
            },
            released,
        ))
    }
}

/// Drops the rightmost entry without exposing stale bytes as active routing.
/// # Errors
/// Returns an error for an empty or malformed node.
fn remove_last_entry(node: &mut PathNode) -> Result<()> {
    let count = header_entries(&node.bytes)?
        .checked_sub(1)
        .ok_or(Error::InvalidExtentTree)?;
    let offset = entry_offset(count)?;
    node.bytes
        .get_mut(
            offset
                ..offset
                    .checked_add(EXTENT_ENTRY_SIZE)
                    .ok_or(Error::ArithmeticOverflow)?,
        )
        .ok_or(Error::InvalidExtentTree)?
        .fill(0);
    put_le_u16(
        &mut node.bytes,
        disk_offset(2),
        u16::try_from(count).map_err(|_| Error::ArithmeticOverflow)?,
    )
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

    #[test]
    fn allocation_runs_preserve_unwritten_addresses_and_skip_sparse_blocks() -> Result<()> {
        // Independent on-disk root: initialized [0,2) at 100, unwritten [4,6) at 200.
        let root = [
            10, 243, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 100, 0, 0, 0, 4, 0, 0,
            0, 2, 128, 0, 0, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0,
        ];
        let mut cursor = ExtentMappingCursor::new(
            &InodeExtentRoot::from_bytes(root),
            BlockSize::from_superblock_log(0)?,
            ExtentTreeContext::none(),
        )?;
        let mut reader = NodeImages {
            images: Vec::new(),
            reads: Vec::new(),
        };
        let maximum = NonZeroU64::new(100).ok_or(Error::InvalidExtentTree)?;
        assert_eq!(cursor.allocation_end(&mut reader)?, 6);
        assert_eq!(
            cursor.map_run(LogicalBlock::try_from(1_u64)?, maximum, &mut reader)?,
            ExtentBlockRun::Initialized {
                physical_start: BlockAddress::new(101),
                blocks: NonZeroU64::MIN
            }
        );
        assert_eq!(
            cursor.map_run(LogicalBlock::try_from(2_u64)?, maximum, &mut reader)?,
            ExtentBlockRun::Hole {
                blocks: NonZeroU64::new(2).ok_or(Error::InvalidExtentTree)?
            }
        );
        assert_eq!(
            cursor.map_run(LogicalBlock::try_from(4_u64)?, maximum, &mut reader)?,
            ExtentBlockRun::Uninitialized {
                physical_start: BlockAddress::new(200),
                blocks: NonZeroU64::new(2).ok_or(Error::InvalidExtentTree)?
            }
        );
        assert_eq!(
            cursor.map(LogicalBlock::try_from(4_u64)?, &mut reader)?,
            BlockMapping::Uninitialized
        );
        assert_eq!(
            cursor.map_run(LogicalBlock::try_from(6_u64)?, maximum, &mut reader)?,
            ExtentBlockRun::Hole { blocks: maximum }
        );
        assert!(reader.reads.is_empty());
        Ok(())
    }

    /// Exact external-node images; reads are observed without granting mutation authority.
    struct NodeImages {
        /// Routing node followed by two leaf nodes.
        images: Vec<Vec<u8>>,
        /// Physical block identities read during the last path walk.
        reads: Vec<u64>,
    }

    impl ExtentNodeReader for NodeImages {
        fn read_extent_bytes(&mut self, offset: ByteOffset, out: &mut [u8]) -> Result<()> {
            let block = offset
                .get()
                .checked_div(1024)
                .ok_or(Error::ArithmeticOverflow)?;
            self.reads.try_push(block)?;
            let index = usize::try_from(block.checked_sub(1).ok_or(Error::InvalidExtentTree)?)
                .map_err(|_| Error::ArithmeticOverflow)?;
            memory::copy_exact(out, self.images.get(index).ok_or(Error::InvalidExtentTree)?)
        }
    }

    #[test]
    fn empty_inode_mapping_preserves_the_reserved_final_block() -> Result<()> {
        let root = InodeExtentRoot::from_bytes(serialize_extent_root(&[])?);
        let mut cursor = ExtentMappingCursor::new(
            &root,
            BlockSize::from_superblock_log(0)?,
            ExtentTreeContext::none(),
        )?;
        let mut reader = NodeImages {
            images: Vec::new(),
            reads: Vec::new(),
        };
        assert_eq!(cursor.path.capacity(), 0);
        let maximum = NonZeroU64::MAX;
        let allocation_end = cursor.allocation_end(&mut reader)?;
        assert_eq!(allocation_end, 0);
        for (block, limit, expected) in [
            (0, NonZeroU64::MIN, 1),
            (0, maximum, 0xffff_ffff),
            (4095, NonZeroU64::MIN, 1),
            (0xffff_fffd, maximum, 2),
            (0xffff_fffe, maximum, 1),
        ] {
            let hole = cursor.map_run(LogicalBlock::from_u32(block), limit, &mut reader)?;
            let blocks = NonZeroU64::new(expected).ok_or(Error::InvalidExtentTree)?;
            assert_eq!(hole, ExtentBlockRun::Hole { blocks });
        }
        let reserved = LogicalBlock::from_u32(u32::MAX);
        assert_eq!(
            cursor.map_run(reserved, maximum, &mut reader),
            Err(Error::InvalidExtentTree)
        );
        assert_eq!(
            cursor.map(reserved, &mut reader),
            Err(Error::InvalidExtentTree)
        );
        assert!(reader.reads.is_empty());
        assert!(cursor.path.is_empty());
        Ok(())
    }

    #[test]
    fn mapping_decodes_full_leaf_and_branch_images_and_keeps_empty_roots_empty() -> Result<()> {
        let root = serialize_extent_root(&[])?;
        let MappingEntries::Leaf(empty) =
            MappingNode::decode(&root, None, NodeRoute::ROOT, None)?.entries
        else {
            return Err(Error::InvalidExtentTree);
        };
        assert_eq!(empty.capacity(), 0);

        let size = BlockSize::from_superblock_log(0)?;
        let context = ExtentTreeContext::none();
        let mut extents = Vec::new();
        let mut children = Vec::new();
        for logical in (0_u32..168).step_by(2) {
            let start = LogicalBlock::from_u32(logical);
            let block = BlockAddress::new(
                u64::from(logical)
                    .checked_add(200)
                    .ok_or(Error::ArithmeticOverflow)?,
            );
            extents.try_push(Extent::initialized(start, ExtentLength::new(1)?, block))?;
            children.try_push(SerializedNode {
                first_logical: start,
                depth: 0,
                block,
            })?;
        }
        assert_eq!(extents.len(), external_entry_capacity(size)?);
        let route = NodeRoute::indexed(0, 168);
        let leaf = serialize_external_extent_node(size, 0, &extents, context)?;
        let MappingEntries::Leaf(decoded) =
            MappingNode::decode(&leaf, Some(BlockAddress::new(1)), route, Some(0))?.entries
        else {
            return Err(Error::InvalidExtentTree);
        };
        assert_eq!(decoded, extents);
        let branch = serialize_external_index_node(size, 1, &children, context)?;
        let MappingEntries::Branch(decoded) =
            MappingNode::decode(&branch, Some(BlockAddress::new(2)), route, Some(1))?.entries
        else {
            return Err(Error::InvalidExtentTree);
        };
        assert!(
            decoded.into_iter().eq(children
                .iter()
                .map(|node| (node.first_logical.as_u32(), node.block)))
        );
        Ok(())
    }

    #[test]
    fn sparse_singleton_window_requires_complete_initialized_coverage() -> Result<()> {
        let start = LogicalBlock::from_u32(2);
        let width = ExtentLength::new(4)?;
        let home = BlockAddress::new(100);
        let initialized = Extent::initialized(start, width, home);
        let root = InodeExtentRoot::from_bytes(serialize_extent_root(&[initialized])?);
        let window = |root: &InodeExtentRoot, first, end| -> Result<Option<BlockAddress>> {
            Ok(
                ExtentMappingCursor::single_sparse_initialized_root_window_origin(
                    root,
                    LogicalBlock::from_u32(first),
                    NonZeroU64::new(end).ok_or(Error::InvalidExtentTree)?,
                ),
            )
        };
        for (first, end, expected) in [
            (2, 3, Some(100)),
            (3, 6, Some(101)),
            (5, 6, Some(103)),
            (0, 2, None),
            (1, 3, None),
            (2, 2, None),
            (3, 2, None),
            (2, 7, None),
            (6, 7, None),
        ] {
            assert_eq!(window(&root, first, end)?, expected.map(BlockAddress::new));
        }
        let uninitialized = Extent::uninitialized(start, width, home);
        let root = InodeExtentRoot::from_bytes(serialize_extent_root(&[uninitialized])?);
        assert_eq!(window(&root, 2, 6)?, None);
        let zero = Extent::initialized(LogicalBlock::from_u32(0), width, home);
        let root = InodeExtentRoot::from_bytes(serialize_extent_root(&[zero])?);
        assert_eq!(window(&root, 0, 4)?, None);
        assert_eq!(
            ExtentMappingCursor::single_initialized_root_origin(&root),
            Some(home)
        );

        let another = Extent::initialized(
            LogicalBlock::from_u32(7),
            ExtentLength::new(1)?,
            BlockAddress::new(200),
        );
        let root = InodeExtentRoot::from_bytes(serialize_extent_root(&[initialized, another])?);
        assert_eq!(window(&root, 2, 6)?, None);
        let mut index = [0; 60];
        write_header(&mut index, 1, 4, 1)?;
        put_le_u32(&mut index, disk_offset(12), 2)?;
        put_le_u32(&mut index, disk_offset(16), 7)?;
        assert_eq!(window(&InodeExtentRoot::from_bytes(index), 2, 6)?, None);

        let last = Extent::initialized(
            LogicalBlock::from_u32(0xffff_fffc),
            ExtentLength::new(3)?,
            home,
        );
        let root = InodeExtentRoot::from_bytes(serialize_extent_root(&[last])?);
        assert_eq!(
            window(&root, 0xffff_fffe, 0xffff_ffff)?,
            Some(BlockAddress::new(102))
        );
        assert_eq!(window(&root, u32::MAX, 0x1_0000_0000)?, None);
        Ok(())
    }

    #[test]
    fn multi_root_window_origin_requires_one_complete_fully_validated_initialized_row() -> Result<()>
    {
        let size = BlockSize::from_superblock_log(0)?;
        let row = |first, blocks, physical| -> Result<Extent> {
            Ok(Extent::initialized(
                LogicalBlock::from_u32(first),
                ExtentLength::new(blocks)?,
                BlockAddress::new(physical),
            ))
        };
        let entries = [
            row(0, 2, 100)?,
            row(2, 4, 200)?,
            row(8, 2, 400)?,
            row(11, 1, 800)?,
        ];
        let mut reader = NodeImages {
            images: Vec::new(),
            reads: Vec::new(),
        };
        for count in 2..=4 {
            let root = InodeExtentRoot::from_bytes(serialize_extent_root(
                entries.get(..count).ok_or(Error::InvalidExtentTree)?,
            )?);
            let mut cursor = ExtentMappingCursor::new(&root, size, ExtentTreeContext::none())?;
            for (first, end, expected) in [
                (0, 2, Some(100)),
                (1, 3, None),
                (3, 6, Some(201)),
                (5, 6, Some(203)),
                (5, 7, None),
                (6, 8, None),
                (8, 10, (count >= 3).then_some(400)),
                (11, 12, (count == 4).then_some(800)),
                (11, 11, None),
            ] {
                let logical = LogicalBlock::from_u32(first);
                let end = NonZeroU64::new(end).ok_or(Error::ArithmeticOverflow)?;
                let origin =
                    match ExtentMappingCursor::initialized_multi_root_window(&root, logical, end) {
                        Some(ExtentBlockRun::Initialized { physical_start, .. }) => {
                            Some(physical_start)
                        }
                        _ => None,
                    };
                assert_eq!(origin, expected.map(BlockAddress::new));
                if let Some(physical_start) = origin {
                    let blocks = end
                        .get()
                        .checked_sub(logical.as_u64())
                        .and_then(NonZeroU64::new)
                        .ok_or(Error::ArithmeticOverflow)?;
                    assert_eq!(
                        cursor.map_run(logical, blocks, &mut reader)?,
                        ExtentBlockRun::Initialized {
                            physical_start,
                            blocks
                        },
                    );
                }
            }
        }
        assert!(reader.reads.is_empty());

        let first = row(0, 2, 100)?;
        let second = Extent::uninitialized(
            LogicalBlock::from_u32(2),
            ExtentLength::new(4)?,
            BlockAddress::new(200),
        );
        let zero = LogicalBlock::from_u32(0);
        let two = NonZeroU64::new(2).ok_or(Error::ArithmeticOverflow)?;
        for rows in [&[][..], &[first][..], &[first, second][..]] {
            let root = InodeExtentRoot::from_bytes(serialize_extent_root(rows)?);
            assert!(ExtentMappingCursor::initialized_multi_root_window(&root, zero, two).is_none());
        }
        Ok(())
    }

    /// Compares prefix, interior and suffix gaps to the same fully decoded cursor.
    #[test]
    fn small_root_gap_proof_matches_the_original_complete_hole_run() -> Result<()> {
        let size = BlockSize::from_superblock_log(0)?;
        let row = |first, length, physical| -> Result<Extent> {
            Ok(Extent::initialized(
                LogicalBlock::from_u32(first),
                ExtentLength::new(length)?,
                BlockAddress::new(physical),
            ))
        };
        let rows = [
            row(2, 2, 100)?,
            row(7, 2, 200)?,
            row(11, 1, 300)?,
            row(15, 1, 400)?,
        ];
        let upper = u64::from(u32::MAX);
        let last = u32::MAX.checked_sub(1).ok_or(Error::ArithmeticOverflow)?;
        let beyond = upper.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        let mut reader = NodeImages {
            images: Vec::new(),
            reads: Vec::new(),
        };
        for count in 2..=4 {
            let root = InodeExtentRoot::from_bytes(serialize_extent_root(
                rows.get(..count).ok_or(Error::InvalidExtentTree)?,
            )?);
            let mut cursor = ExtentMappingCursor::new(&root, size, ExtentTreeContext::none())?;
            for (first, end, want_hole) in [
                (0, 2, true),
                (1, 2, true),
                (0, 3, false),
                (4, 7, true),
                (6, 7, true),
                (4, 8, false),
                (8, 10, false),
                (9, 11, true),
                (9, 12, count == 2),
                (16, 20, true),
                (last, upper, true),
                (last, beyond, false),
            ] {
                let first = LogicalBlock::from_u32(first);
                let end = NonZeroU64::new(end).ok_or(Error::ArithmeticOverflow)?;
                let maximum = end
                    .get()
                    .checked_sub(first.as_u64())
                    .and_then(NonZeroU64::new)
                    .ok_or(Error::ArithmeticOverflow)?;
                let result = ExtentMappingCursor::initialized_multi_root_window(&root, first, end);
                assert_eq!(
                    matches!(result, Some(ExtentBlockRun::Hole { .. })),
                    want_hole
                );
                if let Some(run @ ExtentBlockRun::Hole { .. }) = result {
                    assert_eq!(run.blocks(), maximum);
                    assert_eq!(run, cursor.map_run(first, maximum, &mut reader)?);
                }
            }
        }
        assert!(reader.reads.is_empty());
        Ok(())
    }

    #[test]
    fn singleton_hole_window_requires_the_complete_original_hole_run() -> Result<()> {
        let size = BlockSize::from_superblock_log(0)?;
        let length = ExtentLength::new(3)?;
        let home = BlockAddress::new(100);
        let origin = LogicalBlock::from_u32(2);
        let extent = Extent::initialized(origin, length, home);
        let root = InodeExtentRoot::from_bytes(serialize_extent_root(&[extent])?);
        let mut cursor = ExtentMappingCursor::new(&root, size, ExtentTreeContext::none())?;
        let mut reader = NodeImages {
            images: Vec::new(),
            reads: Vec::new(),
        };
        let last = u32::MAX.checked_sub(1).ok_or(Error::ArithmeticOverflow)?;
        for (first, end, expected) in [
            (0, 2, Some(2)),
            (1, 2, Some(1)),
            (1, 3, None),
            (2, 5, None),
            (4, 6, None),
            (5, 5, None),
            (5, 6, Some(1)),
            (5, 9, Some(4)),
            (last, LOGICAL_BLOCK_EXCLUSIVE_END, Some(1)),
            (last, 0x1_0000_0000, None),
            (u32::MAX, 0x1_0000_0000, None),
        ] {
            let logical = LogicalBlock::from_u32(first);
            let end = NonZeroU64::new(end).ok_or(Error::ArithmeticOverflow)?;
            let probe =
                ExtentMappingCursor::single_initialized_root_hole_window(&root, logical, end);
            assert_eq!(probe.as_ref().map(|run| run.blocks().get()), expected);
            if let Some(run) = probe {
                assert_eq!(cursor.map_run(logical, run.blocks(), &mut reader)?, run);
            }
        }
        assert!(reader.reads.is_empty());

        let at_zero = Extent::initialized(LogicalBlock::from_u32(0), length, home);
        let root = InodeExtentRoot::from_bytes(serialize_extent_root(&[at_zero])?);
        let four = NonZeroU64::new(4).ok_or(Error::ArithmeticOverflow)?;
        assert_eq!(
            ExtentMappingCursor::single_initialized_root_hole_window(
                &root,
                LogicalBlock::from_u32(3),
                four,
            ),
            Some(ExtentBlockRun::Hole {
                blocks: NonZeroU64::MIN,
            })
        );
        let other = Extent::initialized(LogicalBlock::from_u32(8), length, BlockAddress::new(200));
        let unwritten = Extent::uninitialized(origin, length, home);
        let two = NonZeroU64::new(2).ok_or(Error::ArithmeticOverflow)?;
        for extents in [&[][..], &[unwritten][..], &[extent, other][..]] {
            let root = InodeExtentRoot::from_bytes(serialize_extent_root(extents)?);
            assert!(
                ExtentMappingCursor::single_initialized_root_hole_window(
                    &root,
                    LogicalBlock::from_u32(0),
                    two,
                )
                .is_none()
            );
        }
        Ok(())
    }

    #[test]
    fn singleton_leaf_stays_inline_with_the_same_sparse_run_boundaries() -> Result<()> {
        let start = LogicalBlock::from_u32(2);
        let length = ExtentLength::new(3)?;
        let physical = BlockAddress::new(100);
        let two = NonZeroU64::new(2).ok_or(Error::ArithmeticOverflow)?;
        let maximum = NonZeroU64::new(4).ok_or(Error::ArithmeticOverflow)?;
        let mut reader = NodeImages {
            images: Vec::new(),
            reads: Vec::new(),
        };
        for (extent, mapped) in [
            (
                Extent::initialized(start, length, physical),
                ExtentBlockRun::Initialized {
                    physical_start: BlockAddress::new(101),
                    blocks: two,
                },
            ),
            (
                Extent::uninitialized(start, length, physical),
                ExtentBlockRun::Uninitialized {
                    physical_start: BlockAddress::new(101),
                    blocks: two,
                },
            ),
        ] {
            let root = InodeExtentRoot::from_bytes(serialize_extent_root(&[extent])?);
            let mut cursor = ExtentMappingCursor::new(
                &root,
                BlockSize::from_superblock_log(0)?,
                ExtentTreeContext::none(),
            )?;
            assert!(matches!(
                cursor.path.first().map(|node| &node.entries),
                Some(MappingEntries::SingleLeaf(inline)) if *inline == extent
            ));
            assert_eq!(
                cursor.map_run(LogicalBlock::from_u32(0), maximum, &mut reader)?,
                ExtentBlockRun::Hole { blocks: two }
            );
            assert_eq!(
                cursor.map_run(LogicalBlock::from_u32(3), maximum, &mut reader)?,
                mapped
            );
            assert_eq!(
                cursor.map_run(LogicalBlock::from_u32(5), maximum, &mut reader)?,
                ExtentBlockRun::Hole { blocks: maximum }
            );
            assert_eq!(cursor.allocation_end(&mut reader)?, 5);
            let expected_origin = (extent.initialization() == ExtentInitialization::Initialized)
                .then_some(BlockAddress::new(101));
            assert_eq!(
                cursor.retained_initialized_root_window_origin(LogicalBlock::from_u32(3), 2),
                expected_origin
            );
            for first in [0, 1, 4, 5] {
                assert_eq!(
                    cursor
                        .retained_initialized_root_window_origin(LogicalBlock::from_u32(first), 2),
                    None
                );
            }
        }
        assert!(reader.reads.is_empty());
        Ok(())
    }

    #[test]
    fn mapping_reuses_the_decoded_branch_and_only_reads_each_selected_leaf_once() -> Result<()> {
        let mut root = [0; 60];
        write_header(&mut root, 1, 4, 2)?;
        put_le_u32(&mut root, disk_offset(16), 1)?;
        let mut cursor = ExtentMappingCursor::new(
            &InodeExtentRoot::from_bytes(root),
            BlockSize::from_superblock_log(0)?,
            ExtentTreeContext::none(),
        )?;
        let mut branch = memory::repeated_vec(0, 1024)?;
        write_header(&mut branch, 2, 84, 1)?;
        put_le_u32(&mut branch, disk_offset(16), 2)?;
        put_le_u32(&mut branch, disk_offset(24), 8)?;
        put_le_u32(&mut branch, disk_offset(28), 3)?;
        let mut images = Vec::new();
        images.try_push(branch)?;
        for (logical, physical) in [(0, 100), (8, 200)] {
            let mut leaf = memory::repeated_vec(0, 1024)?;
            write_header(&mut leaf, 1, 84, 0)?;
            put_le_u32(&mut leaf, disk_offset(12), logical)?;
            put_le_u16(&mut leaf, disk_offset(16), 4)?;
            put_le_u32(&mut leaf, disk_offset(20), physical)?;
            images.try_push(leaf)?;
        }
        let mut reader = NodeImages {
            images,
            reads: Vec::new(),
        };
        for (logical, physical) in [(1, 101), (2, 102), (8, 200), (11, 203)] {
            assert_eq!(
                cursor.map(LogicalBlock::from_u32(logical), &mut reader)?,
                BlockMapping::Physical(BlockAddress::new(physical))
            );
        }
        assert_eq!(cursor.allocation_end(&mut reader)?, 12);
        assert_eq!(reader.reads, [1, 2, 3]);
        assert!(matches!(
            cursor.path.first(),
            Some(MappingNode {
                block: None,
                depth: 2,
                ..
            })
        ));
        assert!(matches!(
            cursor.path.last().map(|node| &node.entries),
            Some(MappingEntries::SingleLeaf(_))
        ));
        Ok(())
    }

    #[test]
    fn prune_right_edge_retains_left_subtree_and_collapses_empty_ancestors() {
        let result = (|| -> Result<()> {
            let mut root = [0; 60];
            write_header(&mut root, 1, 4, 2)?;
            put_le_u32(&mut root, disk_offset(16), 1)?;
            let mut images = Vec::new();
            for (depth, count) in [(1, 2), (0, 1), (0, 1)] {
                let mut bytes = memory::repeated_vec(0, 1024)?;
                write_header(&mut bytes, count, 84, depth)?;
                images.try_push(bytes)?;
            }
            let routing = images.get_mut(0).ok_or(Error::InvalidExtentTree)?;
            put_le_u32(routing, disk_offset(16), 2)?;
            put_le_u32(routing, disk_offset(24), 5)?;
            put_le_u32(routing, disk_offset(28), 3)?;
            for (index, logical, length, physical) in [(1, 0, 3, 100), (2, 5, 2, 200)] {
                let leaf = images.get_mut(index).ok_or(Error::InvalidExtentTree)?;
                put_le_u32(leaf, disk_offset(12), logical)?;
                put_le_u16(leaf, disk_offset(16), length)?;
                put_le_u32(leaf, disk_offset(20), physical)?;
            }
            let block_size = BlockSize::from_superblock_log(0)?;
            let mut reader = NodeImages {
                images,
                reads: Vec::new(),
            };
            for (keep, expected_reads, expected_released) in [
                (0, [1, 3], alloc::vec![BlockAddress::new(3)]),
                (1, [1, 2], alloc::vec![]),
                (
                    0,
                    [1, 2],
                    alloc::vec![BlockAddress::new(2), BlockAddress::new(1)],
                ),
            ] {
                reader.reads.clear();
                let tail = ExtentTail::load(
                    &InodeExtentRoot::from_bytes(root),
                    block_size,
                    &mut reader,
                    ExtentTreeContext::none(),
                )?;
                assert_eq!(reader.reads, expected_reads);
                let (changed, released) = tail.trim(keep)?;
                assert_eq!(released, expected_released);
                root = *changed.inode_root();
                for image in changed.external_blocks() {
                    let index = usize::try_from(
                        image
                            .block()
                            .get()
                            .checked_sub(1)
                            .ok_or(Error::InvalidExtentTree)?,
                    )
                    .map_err(|_| Error::ArithmeticOverflow)?;
                    memory::copy_exact(
                        reader
                            .images
                            .get_mut(index)
                            .ok_or(Error::InvalidExtentTree)?,
                        image.bytes(),
                    )?;
                }
            }
            assert_eq!(header_entries(&root)?, 0);
            assert_eq!(le_u16(&root, disk_offset(6))?, 0);
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }
}

/// One decoded node whose local ordering and ancestor interval have been validated.
#[derive(Debug)]
struct MappingNode {
    /// None denotes the inode root; external identities reject path cycles.
    block: Option<BlockAddress>,
    /// Remaining on-disk tree depth, checked against the parent.
    depth: u16,
    /// Exclusive ancestor bound in logical-block coordinates.
    upper: u64,
    /// Entries have already passed local and ancestor interval validation.
    entries: MappingEntries,
}
#[derive(Debug)]
/// Leaf and routing payloads cannot be interpreted interchangeably.
enum MappingEntries {
    /// Ordered logical lower bounds and corresponding physical child blocks.
    Branch(Vec<(u32, BlockAddress)>),
    /// One validated lower bound and external child stored in the node itself.
    SingleBranch((u32, BlockAddress)),
    /// Ordered non-overlapping extents for direct binary selection.
    Leaf(Vec<Extent>),
    /// Exactly one validated, inline extent.
    SingleLeaf(Extent),
}

impl MappingEntries {
    /// Borrows leaf entries without exposing their storage representation.
    fn leaf_slice(&self) -> Option<&[Extent]> {
        match self {
            Self::Leaf(extents) => Some(extents.as_slice()),
            Self::SingleLeaf(extent) => Some(core::slice::from_ref(extent)),
            Self::Branch(_) | Self::SingleBranch(_) => None,
        }
    }
}

impl MappingNode {
    /// A failed capacity hint falls through to ordinary checked growth.
    fn reserve_entry_hint<T>(entries: &mut Vec<T>, count: usize) {
        let _hint = entries.try_reserve_exact(count);
    }

    /// Hints at the validated count only after the first complete entry is decoded.
    /// # Errors
    /// Returns header or ordinary fallible insertion errors.
    fn push_entry<T>(bytes: &[u8], entries: &mut Vec<T>, entry: T) -> Result<()> {
        if entries.is_empty() {
            Self::reserve_entry_hint(entries, header_entries(bytes)?);
        }
        entries.try_push(entry)
    }

    /// Validates a borrowed image and retains only its decoded mapping entries.
    /// # Errors
    /// Returns malformed-node, parent-range, or allocation failures.
    fn decode(
        bytes: &[u8],
        block: Option<BlockAddress>,
        route: NodeRoute,
        expected_depth: Option<u16>,
    ) -> Result<Self> {
        let mut entries = MappingEntries::Leaf(Vec::new());
        let depth = parse_node(bytes, expected_depth, route, |extent| {
            let MappingEntries::Leaf(leaves) = &mut entries else {
                return Err(Error::InvalidExtentTree);
            };
            if leaves.is_empty() {
                let count = header_entries(bytes)?;
                if count == 1 {
                    entries = MappingEntries::SingleLeaf(extent);
                    return Ok(());
                }
                Self::reserve_entry_hint(leaves, count);
            }
            leaves.try_push(extent)
        })?;
        if depth != 0 {
            let count = header_entries(bytes)?;
            if count == 1 {
                let key = le_u32(bytes, disk_offset(entry_offset(0)?))?;
                entries = MappingEntries::SingleBranch((key, index_child(bytes, 0)?));
            } else {
                let mut branches = Vec::new();
                for index in 0..count {
                    let key = le_u32(bytes, disk_offset(entry_offset(index)?))?;
                    Self::push_entry(bytes, &mut branches, (key, index_child(bytes, index)?))?;
                }
                entries = MappingEntries::Branch(branches);
            }
        }
        Ok(Self {
            block,
            depth,
            upper: route.end(),
            entries,
        })
    }
}

/// Decoded root-to-leaf mapping retained across storage suspension.
/// Raw buffers are released as soon as each node is validated and decoded.
#[derive(Debug)]
pub(crate) struct ExtentMappingCursor {
    /// The decoded root and active descendants; empty only for a validated empty root leaf.
    path: Vec<MappingNode>,
    /// Volume geometry for external node reads.
    block_size: BlockSize,
    /// Inode identity and checksum seed for external blocks.
    context: ExtentTreeContext,
}
impl ExtentMappingCursor {
    /// Validates the inode root and retains its nonempty route without loading external nodes.
    /// # Errors
    /// Rejects a malformed root and propagates allocation failures when decoding or
    /// retaining a nonempty root.
    pub(crate) fn new(
        root: &InodeExtentRoot,
        block_size: BlockSize,
        context: ExtentTreeContext,
    ) -> Result<Self> {
        let root = MappingNode::decode(root.bytes(), None, NodeRoute::ROOT, None)?;
        let mut path = Vec::new();
        if root.depth != 0
            || !matches!(&root.entries, MappingEntries::Leaf(extents) if extents.is_empty())
        {
            path.try_push(root)?;
        }
        Ok(Self {
            path,
            block_size,
            context,
        })
    }

    /// Uses the already decoded inode root to prove an initialized whole-block window.
    pub(crate) fn retained_initialized_root_window_origin(
        &self,
        first: LogicalBlock,
        blocks: u64,
    ) -> Option<BlockAddress> {
        let [
            MappingNode {
                depth: 0,
                entries: MappingEntries::SingleLeaf(extent),
                ..
            },
        ] = self.path.as_slice()
        else {
            return None;
        };
        if extent.initialization() != ExtentInitialization::Initialized {
            return None;
        }
        let start = first.as_u64();
        Some(
            extent
                .subrange(start, start.checked_add(blocks)?)
                .ok()?
                .physical_start(),
        )
    }

    /// Finds the physical block for logical zero in a fully validated singleton inode leaf.
    /// An inconclusive probe leaves the caller's normal mapping and error path in place.
    pub(crate) fn single_initialized_root_origin(root: &InodeExtentRoot) -> Option<BlockAddress> {
        Self::single_initialized_root_prefix_origin(root, NonZeroU64::MIN)
    }

    /// Finds the physical origin when one fully decoded initialized root extent covers the prefix.
    /// A shorter extent, a nonzero logical start, or an inconclusive root keeps normal mapping.
    pub(crate) fn single_initialized_root_prefix_origin(
        root: &InodeExtentRoot,
        blocks: NonZeroU64,
    ) -> Option<BlockAddress> {
        let bytes = root.bytes();
        if header_entries(bytes).ok()? != 1 {
            return None;
        }
        // A depth-zero singleton decodes without allocating a route or an entry vector.
        let node = MappingNode::decode(bytes, None, NodeRoute::ROOT, Some(0)).ok()?;
        let MappingEntries::SingleLeaf(extent) = node.entries else {
            return None;
        };
        (extent.logical_start().as_u64() == 0
            && extent.initialization() == ExtentInitialization::Initialized
            && extent.len().as_u64() >= blocks.get())
        .then_some(extent.physical_start())
    }

    /// Finds the first physical block of a window wholly in a singleton initialized inode
    /// leaf whose logical origin is nonzero. Inconclusive windows keep normal mapping.
    pub(crate) fn single_sparse_initialized_root_window_origin(
        root: &InodeExtentRoot,
        first: LogicalBlock,
        end: NonZeroU64,
    ) -> Option<BlockAddress> {
        let bytes = root.bytes();
        if first.as_u64() >= end.get()
            || header_entries(bytes).ok()? != 1
            || le_u32(bytes, disk_offset(entry_offset(0).ok()?)).ok()? == 0
        {
            return None;
        }
        let node = MappingNode::decode(bytes, None, NodeRoute::ROOT, Some(0)).ok()?;
        let MappingEntries::SingleLeaf(extent) = node.entries else {
            return None;
        };
        if extent.initialization() != ExtentInitialization::Initialized
            || end.get() > extent.end_logical()
        {
            return None;
        }
        let delta = first
            .as_u64()
            .checked_sub(extent.logical_start().as_u64())?;
        Some(BlockAddress::new(
            extent.physical_start().get().checked_add(delta)?,
        ))
    }

    /// Proves a whole block window lies in a single prefix or suffix hole of an initialized
    /// singleton inode leaf. Partial or inconclusive runs keep the ordinary cursor path.
    pub(crate) fn single_initialized_root_hole_window(
        root: &InodeExtentRoot,
        first: LogicalBlock,
        exclusive_end: NonZeroU64,
    ) -> Option<ExtentBlockRun> {
        let requested = NonZeroU64::new(exclusive_end.get().checked_sub(first.as_u64())?)?;
        let bytes = root.bytes();
        if header_entries(bytes).ok()? != 1 {
            return None;
        }
        let node = MappingNode::decode(bytes, None, NodeRoute::ROOT, Some(0)).ok()?;
        let MappingEntries::SingleLeaf(extent) = node.entries else {
            return None;
        };
        if extent.initialization() != ExtentInitialization::Initialized {
            return None;
        }

        let boundary = if first.as_u64() < extent.logical_start().as_u64() {
            extent.logical_start().as_u64()
        } else if first.as_u64() >= extent.end_logical() {
            node.upper
        } else {
            return None;
        };
        let run = Self::hole_until(boundary, first, requested).ok()?;
        (run.blocks() == requested).then_some(run)
    }

    /// Proves a whole window is within one initialized row or gap of a small inode leaf.
    /// Every row must validate and be initialized; crossing or inconclusive windows keep the cursor.
    pub(crate) fn initialized_multi_root_window(
        root: &InodeExtentRoot,
        first: LogicalBlock,
        end: NonZeroU64,
    ) -> Option<ExtentBlockRun> {
        let requested = NonZeroU64::new(end.get().checked_sub(first.as_u64())?)?;
        let bytes = root.bytes();
        if !(2..=4).contains(&header_entries(bytes).ok()?) {
            return None;
        }

        // These scalars give the same predecessor and next boundary as map_run's partition.
        let mut previous = None;
        let mut boundary = NodeRoute::ROOT.end();
        let mut all_initialized = true;
        parse_node(bytes, Some(0), NodeRoute::ROOT, |extent| {
            if extent.initialization() != ExtentInitialization::Initialized {
                all_initialized = false;
            }
            let start = extent.logical_start().as_u64();
            if start <= first.as_u64() {
                previous = Some(extent);
            } else {
                boundary = boundary.min(start);
            }
            Ok(())
        })
        .ok()?;
        if !all_initialized {
            return None;
        }

        if let Some(extent) = previous.filter(|extent| first.as_u64() < extent.end_logical()) {
            if end.get() > extent.end_logical() {
                return None;
            }
            let delta = first
                .as_u64()
                .checked_sub(extent.logical_start().as_u64())?;
            return Some(ExtentBlockRun::Initialized {
                physical_start: BlockAddress::new(
                    extent.physical_start().get().checked_add(delta)?,
                ),
                blocks: requested,
            });
        }
        let run = Self::hole_until(boundary, first, requested).ok()?;
        (run.blocks() == requested).then_some(run)
    }

    /// Reads the rightmost validated route to find the exclusive payload allocation boundary.
    /// # Errors
    /// Returns malformed ancestor intervals, checksum, allocation, or backing-read failures.
    pub(crate) fn allocation_end(&mut self, reader: &mut impl ExtentNodeReader) -> Result<u64> {
        let _rightmost = self.map_run(
            LogicalBlock::try_from(
                LOGICAL_BLOCK_EXCLUSIVE_END
                    .checked_sub(1)
                    .ok_or(Error::InvalidExtentTree)?,
            )?,
            NonZeroU64::MIN,
            reader,
        )?;
        let Some(node) = self.path.last() else {
            return Ok(0);
        };
        let extents = node.entries.leaf_slice().ok_or(Error::InvalidExtentTree)?;
        Ok(extents.last().map_or(0, |extent| extent.end_logical()))
    }

    /// Maps one block through the same allocation traversal used for bounded runs.
    /// # Errors
    /// Propagates the traversal and storage errors of `map_run`. A hole or uninitialized
    /// block is a successful mapping, not an error.
    pub(crate) fn map(
        &mut self,
        logical: LogicalBlock,
        reader: &mut impl ExtentNodeReader,
    ) -> Result<BlockMapping> {
        Ok(match self.map_run(logical, NonZeroU64::MIN, reader)? {
            ExtentBlockRun::Initialized { physical_start, .. } => {
                BlockMapping::Physical(physical_start)
            }
            ExtentBlockRun::Uninitialized { .. } => BlockMapping::Uninitialized,
            ExtentBlockRun::Hole { .. } => BlockMapping::Hole,
        })
    }
    /// Clips a hole to the original routing boundary and the caller's maximum.
    /// # Errors
    /// Rejects a logical coordinate at or beyond the exclusive boundary.
    fn hole_until(end: u64, logical: LogicalBlock, maximum: NonZeroU64) -> Result<ExtentBlockRun> {
        let blocks = NonZeroU64::new(
            end.checked_sub(logical.as_u64())
                .ok_or(Error::InvalidExtentTree)?
                .min(maximum.get()),
        )
        .ok_or(Error::InvalidExtentTree)?;
        Ok(ExtentBlockRun::Hole { blocks })
    }

    /// Clips an initialized run, unwritten range or intervening hole to this request.
    /// # Errors
    /// Rejects overflow, backwards routing or a zero-length run.
    fn leaf_run(
        extent: Option<Extent>,
        end: u64,
        logical: LogicalBlock,
        maximum: NonZeroU64,
    ) -> Result<ExtentBlockRun> {
        if let Some(extent) = extent.filter(|extent| logical.as_u64() < extent.end_logical()) {
            let offset = logical
                .as_u64()
                .checked_sub(extent.logical_start().as_u64())
                .ok_or(Error::InvalidExtentTree)?;
            let physical_start = BlockAddress::new(
                extent
                    .physical_start()
                    .get()
                    .checked_add(offset)
                    .ok_or(Error::InvalidExtentTree)?,
            );
            let blocks = NonZeroU64::new(
                extent
                    .end_logical()
                    .checked_sub(logical.as_u64())
                    .ok_or(Error::InvalidExtentTree)?
                    .min(maximum.get()),
            )
            .ok_or(Error::InvalidExtentTree)?;
            return Ok(match extent.initialization() {
                ExtentInitialization::Initialized => ExtentBlockRun::Initialized {
                    physical_start,
                    blocks,
                },
                ExtentInitialization::Uninitialized => ExtentBlockRun::Uninitialized {
                    physical_start,
                    blocks,
                },
            });
        }
        Self::hole_until(end, logical, maximum)
    }

    /// Reads only the missing descendants of the selected coordinate.
    /// # Errors
    /// Rejects invalid routing, cyclic paths and inconsistent run bounds. Loading a missing
    /// descendant can require allocation, suspend on a read or fail checksum verification.
    pub(crate) fn map_run(
        &mut self,
        logical: LogicalBlock,
        maximum: NonZeroU64,
        reader: &mut impl ExtentNodeReader,
    ) -> Result<ExtentBlockRun> {
        self.map_read_run(logical, maximum, reader, None)
    }

    /// A data read can finish directly from a resident external leaf. Allocation
    /// walks retain their complete path because they also inspect its last extent.
    /// # Errors
    /// Propagates malformed paths, failed checksums, suspension and storage errors.
    pub(crate) fn map_read_run(
        &mut self,
        logical: LogicalBlock,
        maximum: NonZeroU64,
        reader: &mut impl ExtentNodeReader,
        mut leaves: Option<&mut LeafCache>,
    ) -> Result<ExtentBlockRun> {
        if self.path.is_empty() {
            return Self::hole_until(NodeRoute::ROOT.end(), logical, maximum);
        }
        let mut level = 0_usize;
        loop {
            let node = self.path.get(level).ok_or(Error::InvalidExtentTree)?;
            let branches = match &node.entries {
                MappingEntries::Branch(branches) => branches.as_slice(),
                MappingEntries::SingleBranch(branch) => core::slice::from_ref(branch),
                entries => {
                    let extents = entries.leaf_slice().ok_or(Error::InvalidExtentTree)?;
                    let index = extents.partition_point(|extent| {
                        extent.logical_start().as_u32() <= logical.as_u32()
                    });
                    let extent = index.checked_sub(1).and_then(|index| extents.get(index));
                    let end = extents
                        .get(index)
                        .map_or(node.upper, |extent| extent.logical_start().as_u64());
                    return Self::leaf_run(extent.copied(), end, logical, maximum);
                }
            };
            let index = branches.partition_point(|(key, _)| *key <= logical.as_u32());
            let Some(selected) = index.checked_sub(1) else {
                let end = branches
                    .first()
                    .map_or(node.upper, |(key, _)| u64::from(*key));
                return Self::hole_until(end, logical, maximum);
            };
            let (lower, block) = branches
                .get(selected)
                .copied()
                .ok_or(Error::InvalidExtentTree)?;
            let upper = branches
                .get(index)
                .map_or(node.upper, |(key, _)| u64::from(*key));
            let depth = node.depth.checked_sub(1).ok_or(Error::InvalidExtentTree)?;
            let child_level = level.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
            if self
                .path
                .get(child_level)
                .is_none_or(|child| child.block != Some(block))
            {
                self.path.truncate(child_level);
                if self.path.iter().any(|node| node.block == Some(block)) {
                    return Err(Error::InvalidExtentTree);
                }
                let owned;
                let bytes =
                    if let Some(resident) = reader.resident_extent_block(block, self.block_size) {
                        if depth == 0
                            && let Some(cache) = leaves.as_deref_mut()
                        {
                            let (extent, end) = cache.select(
                                block,
                                resident,
                                self.context,
                                NodeRoute::indexed(lower, upper),
                                logical,
                            )?;
                            return Self::leaf_run(extent, end, logical, maximum);
                        }
                        resident
                    } else {
                        let length = usize::try_from(self.block_size.bytes())
                            .map_err(|_| Error::ArithmeticOverflow)?;
                        let mut image = memory::repeated_vec(0, length)?;
                        reader.read_extent_bytes(self.block_size.offset_of(block)?, &mut image)?;
                        owned = image;
                        owned.as_slice()
                    };
                verify_external_extent_block_checksum(self.context, bytes)?;
                let child = MappingNode::decode(
                    bytes,
                    Some(block),
                    NodeRoute::indexed(lower, upper),
                    Some(depth),
                )?;
                self.path.try_push(child)?;
            }
            level = child_level;
        }
    }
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
mod mapping_tests {
    use super::*;

    /// Reader whose unselected node is deliberately unreadable.
    struct SelectedNode {
        /// Count of selected metadata transfers.
        reads: usize,
        /// Independently encoded ext4 leaf bytes.
        leaf: [u8; 1024],
    }

    impl ExtentNodeReader for SelectedNode {
        fn read_extent_bytes(&mut self, offset: ByteOffset, out: &mut [u8]) -> Result<()> {
            if offset != ByteOffset::new(7168) {
                return Err(Error::DeviceIo);
            }
            self.reads = self.reads.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
            memory::copy_exact(out, &self.leaf)
        }
    }

    #[test]
    fn resident_leaf_requires_current_bytes_route_and_checksum_context() -> Result<()> {
        let size = BlockSize::from_superblock_log(0)?;
        assert!(LeafCache::within(size, 1024).is_none());
        let mut cache = LeafCache::within(size, 2048).ok_or(Error::OutOfMemory)?;
        let mut leaf = [0_u8; 1024];
        put_le_u16(&mut leaf, disk_offset(0), 0xf30a)?;
        put_le_u16(&mut leaf, disk_offset(2), 2)?;
        put_le_u16(&mut leaf, disk_offset(4), 84)?;
        put_le_u16(&mut leaf, disk_offset(16), 3)?;
        put_le_u32(&mut leaf, disk_offset(20), 40)?;
        put_le_u32(&mut leaf, disk_offset(24), 8)?;
        put_le_u16(&mut leaf, disk_offset(28), 0x8002)?;
        put_le_u32(&mut leaf, disk_offset(32), 70)?;
        let inode = InodeId::try_from(14)?;
        let context = ExtentTreeContext::metadata_csum(1, inode, 5);
        refresh_external_extent_block_checksum(context, &mut leaf)?;
        let block = BlockAddress::new(7);
        let route = NodeRoute::indexed(0, 20);
        let mut read = |bytes: &[u8], context, route, position: u64| {
            let logical = LogicalBlock::try_from(position)?;
            let (selected, boundary) = cache.select(block, bytes, context, route, logical)?;
            ExtentMappingCursor::leaf_run(selected, boundary, logical, NonZeroU64::MAX)
        };
        assert!(
            matches!(read(&leaf, context, route, 1)?, ExtentBlockRun::Initialized {physical_start,blocks} if physical_start.get()==41 && blocks.get()==2)
        );
        assert!(
            matches!(read(&leaf, context, route, 4)?, ExtentBlockRun::Hole {blocks} if blocks.get()==4)
        );
        assert!(
            matches!(read(&leaf, context, route, 9)?, ExtentBlockRun::Uninitialized {physical_start,blocks} if physical_start.get()==71 && blocks.get()==1)
        );
        assert_eq!(
            read(&leaf, context, NodeRoute::indexed(0, 9), 1),
            Err(Error::InvalidExtentTree)
        );
        assert_eq!(
            read(
                &leaf,
                ExtentTreeContext::metadata_csum(1, inode, 6),
                route,
                1
            ),
            Err(Error::ChecksumMismatch)
        );
        put_le_u32(&mut leaf, disk_offset(20), 60)?;
        assert_eq!(read(&leaf, context, route, 1), Err(Error::ChecksumMismatch));
        refresh_external_extent_block_checksum(context, &mut leaf)?;
        assert!(
            matches!(read(&leaf,context,route,1)?,ExtentBlockRun::Initialized {physical_start,..} if physical_start.get()==61)
        );
        // The selected entry is valid, but the second extent now overlaps it.
        put_le_u32(&mut leaf, disk_offset(24), 2)?;
        refresh_external_extent_block_checksum(context, &mut leaf)?;
        assert_eq!(
            read(&leaf, context, route, 1),
            Err(Error::InvalidExtentTree)
        );
        Ok(())
    }

    /// Only the selected route is needed; resident descendants serve adjacent coordinates.
    #[test]
    fn selected_route_preserves_parent_interval_and_reuses_its_leaf() -> Result<()> {
        let mut root = [0_u8; 60];
        put_le_u16(&mut root, disk_offset(0), 0xf30a)?;
        put_le_u16(&mut root, disk_offset(2), 2)?;
        put_le_u16(&mut root, disk_offset(4), 4)?;
        put_le_u16(&mut root, disk_offset(6), 1)?;
        put_le_u32(&mut root, disk_offset(16), 7)?;
        put_le_u32(&mut root, disk_offset(24), 100)?;
        put_le_u32(&mut root, disk_offset(28), 8)?;
        let mut reader = SelectedNode {
            reads: 0,
            leaf: [0; 1024],
        };
        put_le_u16(&mut reader.leaf, disk_offset(0), 0xf30a)?;
        put_le_u16(&mut reader.leaf, disk_offset(2), 1)?;
        put_le_u16(&mut reader.leaf, disk_offset(4), 84)?;
        put_le_u16(&mut reader.leaf, disk_offset(16), 8)?;
        put_le_u32(&mut reader.leaf, disk_offset(20), 40)?;
        let block_size = BlockSize::from_superblock_log(0)?;
        let mut cursor = ExtentMappingCursor::new(
            &InodeExtentRoot::from_bytes(root),
            block_size,
            ExtentTreeContext::none(),
        )?;
        assert_eq!(
            cursor.map(LogicalBlock::try_from(1_u64)?, &mut reader)?,
            BlockMapping::Physical(BlockAddress::new(41))
        );
        assert_eq!(
            cursor.map(LogicalBlock::try_from(2_u64)?, &mut reader)?,
            BlockMapping::Physical(BlockAddress::new(42))
        );
        assert_eq!(reader.reads, 1);
        assert_eq!(
            cursor.map(LogicalBlock::try_from(100_u64)?, &mut reader),
            Err(Error::DeviceIo)
        );
        put_le_u16(&mut reader.leaf, disk_offset(16), 101)?;
        let mut malformed = ExtentMappingCursor::new(
            &InodeExtentRoot::from_bytes(root),
            block_size,
            ExtentTreeContext::none(),
        )?;
        assert_eq!(
            malformed.map(LogicalBlock::try_from(1_u64)?, &mut reader),
            Err(Error::InvalidExtentTree)
        );
        Ok(())
    }
}
