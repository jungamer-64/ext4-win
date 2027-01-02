//! File-information query planning and Windows record projection.

use super::*;
use crate::request::OpenedInode;

/// Owned query-file work selected before the first suspension point.
enum QueryFilePlan<'pass> {
    /// Assemble ext4 metadata with the I/O Manager's handle-specific fields.
    All {
        /// Caller output capacity.
        length: IrpBufferLength,
        /// Target inode.
        node: OpenedInode<'pass>,
        /// Selected namespace link.
        location: OpenedLocation,
        /// Components to report by the short names that opened them.
        aliases: OpenedAliases,
        /// Selected-link deletion and inode pending-link count captured before metadata I/O.
        deletion: LinkDeletionInformation,
        /// Native stream size authority.
        stream_sizes: crate::kernel::stream::StreamSizes,
        /// FILE_OBJECT position, including asynchronous opens.
        position: i64,
    },
    /// Resolve a root-relative name entirely within one committed namespace epoch.
    Name {
        /// Caller output capacity.
        length: IrpBufferLength,
        /// Target identity, including opens made by file id.
        node: OpenedInode<'pass>,
        /// Exact selected hard link, when create supplied one.
        location: OpenedLocation,
        /// Components to report by the short names that opened them. A normalized name has none.
        aliases: OpenedAliases,
        /// Selects the stored per-link alias rather than a volume-relative long name.
        alternate: bool,
    },
    /// FILE_OBJECT position packed into a fixed-size record before output access.
    Position {
        /// Caller output capacity.
        length: IrpBufferLength,
        /// Fully initialized position record.
        record: [u8; POSITION_INFORMATION_SIZE],
        /// Information length produced by the selected packer.
        completion: IrpCompletion,
    },
    /// Load ext4 metadata and pack the selected information class afterwards.
    Metadata {
        /// Caller output capacity.
        length: IrpBufferLength,
        /// Information layout selected by the stack.
        information_class: QueryFileInformationClass,
        /// Target ext4 node.
        node: OpenedInode<'pass>,
        /// Selected-link deletion and inode pending-link count captured before metadata I/O.
        deletion: LinkDeletionInformation,
        /// Coherent Windows size authority, not a projection from ext4 query metadata.
        stream_sizes: crate::kernel::stream::StreamSizes,
    },
    /// Observe one directory's Windows comparison.
    CaseSensitive {
        /// Caller output capacity.
        length: IrpBufferLength,
        /// Directory whose marker applies to the query, if the handle opened a directory.
        directory: Option<DirectoryNodeId>,
    },
    /// Traverse the ext4 namespace for every name of one hard-linkable inode.
    HardLinks {
        /// Caller output capacity.
        length: IrpBufferLength,
        /// Non-directory target identity.
        target: OpenedInode<'pass>,
    },
}

#[cfg(test)]
#[path = "tests/query_fixed.rs"]
mod query_fixed_tests;

#[cfg(test)]
#[path = "tests/query_records.rs"]
mod query_record_tests;

#[cfg(test)]
#[path = "tests/query_links.rs"]
mod query_link_tests;

#[cfg(test)]
#[path = "tests/query_names.rs"]
mod query_name_tests;

#[cfg(test)]
#[path = "tests/query_all.rs"]
mod query_all_tests;

/// Packs one supported file information class.
/// # Errors
///
/// Propagates request and handle decoding, access, lookup, allocation and packing failures.
/// Name and All queries reject a buffer below their fixed minimum; once that minimum fits,
/// a truncated name instead reports overflow in the completion.
pub(super) fn query_file_information(
    mut request: PendingIrpLease<'_>,
    read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
    volume: &MountedVolumeAccess<'_>,
    serial: crate::state::VolumeSerialNumber,
    device_information: impl FnOnce() -> wdk_sys::FILE_FS_DEVICE_INFORMATION,
) -> DriverResult<IrpCompletion> {
    let plan = request.with_active(|active| {
        let current = active.current_stack()?;
        let file_object = current.file_object()?;
        let stack = current.query_file()?;
        let opened_file = OpenedObject::decode(file_object)?;
        let length = stack.length();
        let information_class = stack.information_class();
        match information_class {
            QueryFileInformationClass::All => {
                if length.as_usize() < ALL_INFORMATION_MIN_SIZE {
                    return Err(DriverError::InfoLengthMismatch);
                }
                return Ok(QueryFilePlan::All {
                    length,
                    node: OpenedInode::select(&opened_file, volume)?,
                    location: opened_file.location().try_to_owned_location()?,
                    aliases: opened_file.opened_aliases().try_copy()?,
                    deletion: opened_file.link_deletion_information(),
                    stream_sizes: opened_file.file_control_block().stream_sizes()?,
                    position: information_position(file_object),
                });
            }
            QueryFileInformationClass::Position => {
                let (record, completion) = prepare_position_information(
                    length.as_usize(),
                    information_position(file_object),
                )?;
                return Ok(QueryFilePlan::Position {
                    length,
                    record,
                    completion,
                });
            }
            QueryFileInformationClass::Name
            | QueryFileInformationClass::NormalizedName
            | QueryFileInformationClass::AlternateName => {
                if information_class == QueryFileInformationClass::NormalizedName {
                    opened_file.require_normalized_name_access()?;
                }
                if length.as_usize() < FILE_NAME_INFORMATION_MIN_SIZE {
                    return Err(DriverError::InfoLengthMismatch);
                }
                return Ok::<_, DriverError>(QueryFilePlan::Name {
                    length,
                    node: OpenedInode::select(&opened_file, volume)?,
                    location: opened_file.location().try_to_owned_location()?,
                    aliases: if information_class == QueryFileInformationClass::Name {
                        opened_file.opened_aliases().try_copy()?
                    } else {
                        OpenedAliases::new()
                    },
                    alternate: information_class == QueryFileInformationClass::AlternateName,
                });
            }
            QueryFileInformationClass::HardLink => {
                let target = OpenedInode::select(&opened_file, volume)?;
                return Ok(QueryFilePlan::HardLinks { length, target });
            }
            QueryFileInformationClass::CaseSensitive => {
                let directory = match opened_file.node() {
                    NodeId::Directory(_) => {
                        opened_file.require_linked()?;
                        Some(OpenedDirectory::decode(file_object)?.id())
                    }
                    NodeId::File(_) | NodeId::Symlink(_) => None,
                };
                return Ok(QueryFilePlan::CaseSensitive { length, directory });
            }
            QueryFileInformationClass::Stat | QueryFileInformationClass::StatLx => {
                return Err(DriverError::InternalInvariantViolation);
            }
            QueryFileInformationClass::Compression
            | QueryFileInformationClass::Basic
            | QueryFileInformationClass::Stream
            | QueryFileInformationClass::KnownFolder
            | QueryFileInformationClass::Ea
            | QueryFileInformationClass::Standard
            | QueryFileInformationClass::StandardLink
            | QueryFileInformationClass::Internal
            | QueryFileInformationClass::NetworkOpen
            | QueryFileInformationClass::AttributeTag
            | QueryFileInformationClass::Id
            | QueryFileInformationClass::StatBasic => {}
        }
        Ok(QueryFilePlan::Metadata {
            length,
            information_class,
            node: OpenedInode::select(&opened_file, volume)?,
            deletion: opened_file.link_deletion_information(),
            stream_sizes: opened_file.file_control_block().stream_sizes()?,
        })
    })?;
    let (length, information_class, node, deletion, stream_sizes) = match plan {
        QueryFilePlan::Metadata {
            length,
            information_class,
            node,
            deletion,
            stream_sizes,
        } => (length, information_class, node, deletion, stream_sizes),
        QueryFilePlan::Position {
            length,
            record,
            completion,
        } => {
            request.with_active(|active| {
                // Initialize the full authorized output as before, but copy only the record.
                let prefix = active
                    .buffered_output(length)?
                    .get_mut(..POSITION_INFORMATION_SIZE)
                    .ok_or(DriverError::InternalInvariantViolation)?;
                memory::copy_exact(prefix, &record)
            })?;
            return Ok(completion);
        }
        QueryFilePlan::HardLinks { length, target } => {
            return query_hard_link_information(request, length, target, read);
        }
        QueryFilePlan::CaseSensitive { length, directory } => {
            let comparison = directory
                .map(|id| crate::metadata::DirectoryNameComparison::load(read, id))
                .transpose()?;
            return request.with_active(|active| {
                pack_case_sensitive_information(active.buffered_output(length)?, comparison)
            });
        }
        QueryFilePlan::Name {
            length,
            node,
            location,
            aliases,
            alternate,
        } => {
            if alternate {
                let OpenedInode::Linked(node) = node else {
                    return Err(DriverError::ObjectNameNotFound);
                };
                let OpenedLocation::DirectoryEntry { parent, name } = location else {
                    return Err(DriverError::ObjectNameNotFound);
                };
                let live = read.lookup_child(parent, &name)?;
                if !matches!(live, ext4_core::ChildLookup::Found(child) if *child.node() == node) {
                    return Err(DriverError::ObjectNameNotFound);
                }
                let alias =
                    crate::short_name::visible_alias(read, parent, &name, node, volume.names())?
                        .ok_or(DriverError::ObjectNameNotFound)?;
                let mut storage = [0_u16; 12];
                let units = directory::short_name_units(alias, &mut storage)?;
                return request.with_active(|active| {
                    pack_alternate_name(active.buffered_output(length)?, units)
                });
            }
            let name = volume_relative_name(read, volume.names(), &node, &location, &aliases)?;
            return request.with_active(|active| {
                let buffer = active.buffered_output(length)?;
                pack_name_information(buffer, name.as_slice())?.completion()
            });
        }
        QueryFilePlan::All {
            length,
            node,
            location,
            aliases,
            deletion,
            stream_sizes,
            position,
        } => {
            let (metadata, ea_size) = {
                let (inode, xattrs) = node.observe(read)?.into_parts();
                let metadata =
                    WindowsNodeMetadata::from_ext4(inode, &xattrs, volume.attribute_source())?
                        .into();
                let ea_size = crate::request::ea::information_size_from_xattrs(&xattrs)?;
                (metadata, ea_size)
            };
            let name = volume_relative_name(read, volume.names(), &node, &location, &aliases)?;
            let snapshot = AllFileInformation {
                metadata,
                deletion,
                stream_sizes,
                position,
                ea_size,
            };
            let (output, packed) =
                stage_all_information(length.as_usize(), &snapshot, name.as_slice())?;
            request.with_active(|active| {
                let source = output
                    .as_slice()
                    .get(..packed.information())
                    .ok_or(DriverError::InternalInvariantViolation)?;
                active.publish_all_file_information(source)
            })?;
            return packed.completion();
        }
    };
    if information_class == QueryFileInformationClass::KnownFolder {
        let folder = match &node {
            OpenedInode::Linked(node) => crate::metadata::KnownFolder::load(read, *node)?,
            // Only directories store a classification; other nodes decode its absence.
            OpenedInode::Retained(_) => {
                crate::metadata::KnownFolder::from_xattrs(node.observe(read)?.parts().1)?
            }
        };
        return request.with_active(|active| {
            fixed_record_writer(active.buffered_output(length)?, 4)?
                .write_u32(WireOffset::new(0), folder.raw())?;
            IrpCompletion::from_usize(4)
        });
    }
    if information_class == QueryFileInformationClass::Ea {
        let size =
            crate::request::ea::information_size_from_xattrs(&node.observe(read)?.into_parts().1)?;
        return request.with_active(|active| {
            let buffer = active.buffered_output(length)?;
            pack_ea_information(buffer, size)
        });
    }
    let metadata = {
        let (inode, xattrs) = node.observe(read)?.into_parts();
        WindowsNodeMetadata::from_ext4(inode, &xattrs, volume.attribute_source())?.into()
    };
    if information_class == QueryFileInformationClass::Compression {
        let bytes = compression_size(read, &node, metadata, stream_sizes.file_size())?;
        return request
            .with_active(|active| pack_compression(active.buffered_output(length)?, bytes));
    }
    request.with_active(|active| {
        let buffer = active.buffered_output(length)?;
        match information_class {
            QueryFileInformationClass::Stream => {
                pack_stream_information(buffer, metadata.kind, stream_sizes)
            }
            QueryFileInformationClass::Basic => pack_basic_information(buffer, metadata),
            QueryFileInformationClass::Standard => {
                pack_standard_information(buffer, metadata, deletion, stream_sizes)
            }
            QueryFileInformationClass::StandardLink => {
                pack_standard_link_information(buffer, metadata, deletion)
            }
            QueryFileInformationClass::Internal => pack_internal_information(buffer, metadata),
            QueryFileInformationClass::NetworkOpen => {
                pack_network_open_information(buffer, metadata, stream_sizes)
            }
            QueryFileInformationClass::AttributeTag => {
                pack_attribute_tag_information(buffer, metadata)
            }
            QueryFileInformationClass::Id => pack_id_information(buffer, serial, metadata),
            QueryFileInformationClass::StatBasic => pack_stat_basic_information(
                buffer,
                serial,
                metadata,
                deletion,
                stream_sizes,
                device_information(),
            ),
            QueryFileInformationClass::Stat
            | QueryFileInformationClass::StatLx
            | QueryFileInformationClass::Compression
            | QueryFileInformationClass::Position
            | QueryFileInformationClass::All
            | QueryFileInformationClass::KnownFolder
            | QueryFileInformationClass::Ea
            | QueryFileInformationClass::Name
            | QueryFileInformationClass::NormalizedName
            | QueryFileInformationClass::AlternateName
            | QueryFileInformationClass::HardLink
            | QueryFileInformationClass::CaseSensitive => {
                Err(DriverError::InternalInvariantViolation)
            }
        }
    })
}

/// Enumerates the unnamed data stream. Directories have no data streams; ext4 xattrs are EAs,
/// not alternate streams. Sizes come from the same committed stream authority as standard info.
/// # Errors
/// Returns buffer-too-small without publishing an incomplete stream record.
fn pack_stream_information(
    output: &mut [u8],
    kind: FileMetadataKind,
    sizes: crate::kernel::stream::StreamSizes,
) -> DriverResult<IrpCompletion> {
    if output.len() < size_of::<wdk_sys::FILE_STREAM_INFORMATION>() {
        return Err(DriverError::BufferTooSmall);
    }
    if kind == FileMetadataKind::Directory {
        return Ok(IrpCompletion::EMPTY);
    }
    const NAME: [u16; 7] = [58, 58, 36, 68, 65, 84, 65];
    const NAME_OFFSET: usize = core::mem::offset_of!(wdk_sys::FILE_STREAM_INFORMATION, StreamName);
    const LENGTH: usize = NAME_OFFSET + NAME.len() * size_of::<u16>();
    let name_offset = NAME_OFFSET;
    let length = LENGTH;
    let bytes = output
        .get_mut(..length)
        .ok_or(DriverError::BufferTooSmall)?;
    bytes.fill(0);
    let mut writer = LittleEndianOutput::new(bytes);
    writer.write_u32(WireOffset::new(4), 14)?;
    writer.write_i64(WireOffset::new(8), sizes.file_size())?;
    writer.write_i64(WireOffset::new(16), sizes.allocation_charge())?;
    write_utf16(bytes, name_offset, &NAME)?;
    IrpCompletion::from_usize(length)
}

/// Packs the persisted Windows EA byte charge.
/// # Errors
///
/// Returns buffer-too-small without writing a partial fixed record.
fn pack_ea_information(output: &mut [u8], ea_size: u32) -> DriverResult<IrpCompletion> {
    let size = core::mem::size_of::<wdk_sys::FILE_EA_INFORMATION>();
    fixed_record_writer(output, size)?.write_u32(WireOffset::new(0), ea_size)?;
    IrpCompletion::from_usize(size)
}

/// Projects the full Windows-visible link set, then copies only the header and complete
/// entries that fit. The caller's output is borrowed after all restartable reads finish.
/// # Errors
///
/// Returns an error when namespace traversal, name projection, allocation, packing, or caller
/// output capture fails.
fn query_hard_link_information(
    mut request: PendingIrpLease<'_>,
    length: IrpBufferLength,
    target: OpenedInode<'_>,
    read: &mut impl CommittedReadPass,
) -> DriverResult<IrpCompletion> {
    let links = match target {
        OpenedInode::Retained(loan) if matches!(loan.owner().node(), NodeId::Directory(_)) => {
            return Err(DriverError::FileIsDirectory);
        }
        OpenedInode::Retained(_) => WindowsHardLinks {
            entries: DriverVec::new(),
        },
        OpenedInode::Linked(id) => {
            let target = HardLinkNodeId::try_from(id).map_err(|_| DriverError::FileIsDirectory)?;
            // The projected names own their UTF-16 storage; free the ext4 names before packing.
            let ext4_links = read.read_hard_links(target)?;
            WindowsHardLinks::try_from_ext4(&ext4_links, read)?
        }
    };
    let (packed, result) = stage_hard_link_information(length.as_usize(), &links)?;
    drop(links);
    request.with_active(|active| {
        let output = active.buffered_output(length)?;
        let destination = output
            .get_mut(..result.information())
            .ok_or(DriverError::InternalInvariantViolation)?;
        let source = packed
            .as_slice()
            .get(..result.information())
            .ok_or(DriverError::InternalInvariantViolation)?;
        memory::copy_exact(destination, source)?;
        Ok::<_, DriverError>(())
    })?;
    result.completion()
}

/// Windows-representable projection of one complete ext4 hard-link set.
#[derive(Debug, Eq, PartialEq)]
struct WindowsHardLinks {
    /// Names that can cross the Windows UTF-16 namespace boundary.
    entries: DriverVec<WindowsHardLinkEntry>,
}

impl WindowsHardLinks {
    /// Projects ext4 names without allowing an unrepresentable component to contaminate the
    /// Windows domain. Parent references come from the same committed pass as the names.
    /// # Errors
    ///
    /// Returns an error when allocation or a parent inode read fails, or no ext4 link can be
    /// represented by Windows.
    fn try_from_ext4(links: &HardLinks, read: &mut impl CommittedReadPass) -> DriverResult<Self> {
        let mut entries = DriverVec::try_with_capacity(links.entries().len())?;
        let mut last_parent = None;
        for link in links.entries() {
            let name = match WindowsName::from_ext4(link.name()) {
                Ok(name) => name,
                Err(DriverError::InvalidName) => continue,
                Err(error) => return Err(error),
            };
            let parent = link.parent();
            let parent_file_id = match last_parent {
                Some((previous, file_id)) if previous == parent => file_id,
                _ => {
                    let metadata = read.load_node_metadata(NodeId::Directory(parent))?;
                    let file_id = crate::metadata::WindowsFileId::of(metadata).as_u64();
                    last_parent = Some((parent, file_id));
                    file_id
                }
            };
            let entry = WindowsHardLinkEntry {
                parent_file_id,
                name,
            };
            entries
                .try_push_owned(entry)
                .map_err(|error| error.into_parts().0)?;
        }
        if entries.is_empty() {
            return Err(DriverError::NotSupported);
        }
        Ok(Self { entries })
    }

    /// Windows-visible entries in namespace traversal order.
    fn entries(&self) -> &[WindowsHardLinkEntry] {
        self.entries.as_slice()
    }
}

/// One FILE_LINK_ENTRY_INFORMATION domain value before wire packing.
#[derive(Debug, Eq, PartialEq)]
struct WindowsHardLinkEntry {
    /// Stable file id of the parent directory.
    parent_file_id: u64,
    /// Link name as a Windows component.
    name: WindowsName,
}

/// Variable layout of one FILE_LINK_ENTRY_INFORMATION record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HardLinkRecordLayout {
    /// Required fixed fields and UTF-16 name bytes.
    unpadded_size: usize,
    /// Offset to a following record on its required eight-byte boundary.
    padded_size: usize,
}

impl HardLinkRecordLayout {
    /// Computes one checked record layout.
    /// # Errors
    ///
    /// Returns an error when the UTF-16 name size or aligned record size overflows.
    fn new(name: &WindowsName) -> DriverResult<Self> {
        let name_bytes = utf16_byte_len(name.utf16())?;
        let unpadded_size = HARD_LINK_ENTRY_NAME_OFFSET
            .checked_add(name_bytes)
            .ok_or(DriverError::InvalidBufferSize)?;
        Ok(Self {
            unpadded_size,
            padded_size: align_to_eight(unpadded_size)?,
        })
    }
}

/// Result of packing as many complete hard-link entries as fit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HardLinkInformationPacking {
    /// Bytes initialized in the caller-visible prefix.
    information: usize,
    /// Whether every projected entry was returned.
    all_entries_returned: bool,
}

impl HardLinkInformationPacking {
    /// Caller-visible initialized prefix length.
    const fn information(self) -> usize {
        self.information
    }

    /// Converts packing state to the exact Windows completion contract.
    /// # Errors
    ///
    /// Returns an error when the information length does not fit the IRP status block.
    fn completion(self) -> DriverResult<IrpCompletion> {
        if self.all_entries_returned {
            IrpCompletion::from_usize(self.information)
        } else {
            IrpCompletion::buffer_overflow(self.information)
        }
    }
}

/// Bytes before the first FILE_LINK_ENTRY_INFORMATION record.
const HARD_LINKS_HEADER_SIZE: usize = 8;
/// Offset of BytesNeeded in FILE_LINKS_INFORMATION.
const HARD_LINKS_BYTES_NEEDED_OFFSET: usize = 0;
/// Offset of EntriesReturned in FILE_LINKS_INFORMATION.
const HARD_LINKS_ENTRIES_RETURNED_OFFSET: usize = 4;
/// Offset of NextEntryOffset in FILE_LINK_ENTRY_INFORMATION.
const HARD_LINK_ENTRY_NEXT_OFFSET: usize = 0;
/// Offset of ParentFileId in FILE_LINK_ENTRY_INFORMATION.
const HARD_LINK_ENTRY_PARENT_ID_OFFSET: usize = 8;
/// Offset of FileNameLength in FILE_LINK_ENTRY_INFORMATION.
const HARD_LINK_ENTRY_NAME_LENGTH_OFFSET: usize = 16;
/// Offset of FileName in FILE_LINK_ENTRY_INFORMATION.
const HARD_LINK_ENTRY_NAME_OFFSET: usize = 20;

/// Stages `FILE_LINKS_INFORMATION` in the smaller of the caller's capacity and the full
/// reply size. `BytesNeeded` covers every projected entry; `information` ends at the header
/// or the last complete name, excluding any unused tail.
/// # Errors
///
/// Returns an error when the header is truncated, no entries were supplied, record arithmetic
/// overflows, allocation fails, or a field cannot be written inside the output buffer.
fn stage_hard_link_information(
    capacity: usize,
    links: &WindowsHardLinks,
) -> DriverResult<(DriverVec<u8>, HardLinkInformationPacking)> {
    let entries = links.entries();
    if capacity < HARD_LINKS_HEADER_SIZE {
        return Err(DriverError::InfoLengthMismatch);
    }

    let mut bytes_needed = HARD_LINKS_HEADER_SIZE;
    for (index, entry) in entries.iter().enumerate() {
        let layout = HardLinkRecordLayout::new(&entry.name)?;
        let size = if index.checked_add(1) == Some(entries.len()) {
            layout.unpadded_size
        } else {
            layout.padded_size
        };
        bytes_needed = bytes_needed
            .checked_add(size)
            .ok_or(DriverError::InvalidBufferSize)?;
    }
    let needed_wire = u32::try_from(bytes_needed).map_err(|_| DriverError::InvalidBufferSize)?;
    let mut packed = DriverVec::try_zeroed(capacity.min(bytes_needed))?;
    let output = packed.as_mut_slice();

    clear_record(output, 0, HARD_LINKS_HEADER_SIZE)?;
    LittleEndianOutput::new(output)
        .write_u32(wire_offset(HARD_LINKS_BYTES_NEEDED_OFFSET), needed_wire)?;
    let mut written = HARD_LINKS_HEADER_SIZE;
    let mut information = HARD_LINKS_HEADER_SIZE;
    let mut entries_returned = 0_usize;
    let mut previous_start = None;

    for entry in entries {
        let layout = HardLinkRecordLayout::new(&entry.name)?;
        let required = written
            .checked_add(layout.unpadded_size)
            .ok_or(DriverError::InvalidBufferSize)?;
        if required > output.len() {
            break;
        }
        if let Some(previous_start) = previous_start {
            let alignment_bytes = written
                .checked_sub(information)
                .ok_or(DriverError::InternalInvariantViolation)?;
            clear_record(output, information, alignment_bytes)?;
            let next = written
                .checked_sub(previous_start)
                .ok_or(DriverError::InternalInvariantViolation)?;
            LittleEndianOutput::new(output).write_u32(
                record_field_offset(previous_start, HARD_LINK_ENTRY_NEXT_OFFSET)?,
                u32::try_from(next).map_err(|_| DriverError::InvalidBufferSize)?,
            )?;
        }
        pack_hard_link_record(output, written, entry, layout)?;
        previous_start = Some(written);
        information = required;
        entries_returned = entries_returned
            .checked_add(1)
            .ok_or(DriverError::InvalidBufferSize)?;
        written = written
            .checked_add(layout.padded_size)
            .ok_or(DriverError::InvalidBufferSize)?;
    }

    LittleEndianOutput::new(output).write_u32(
        wire_offset(HARD_LINKS_ENTRIES_RETURNED_OFFSET),
        u32::try_from(entries_returned).map_err(|_| DriverError::InvalidBufferSize)?,
    )?;
    Ok((
        packed,
        HardLinkInformationPacking {
            information,
            all_entries_returned: entries_returned == entries.len(),
        },
    ))
}

/// Packs one FILE_LINK_ENTRY_INFORMATION record.
/// # Errors
///
/// Returns an error when a fixed field or the UTF-16 link name falls outside the output buffer.
fn pack_hard_link_record(
    output: &mut [u8],
    start: usize,
    entry: &WindowsHardLinkEntry,
    layout: HardLinkRecordLayout,
) -> DriverResult<()> {
    clear_record(output, start, layout.unpadded_size)?;
    let mut writer = LittleEndianOutput::new(output);
    writer.write_u32(record_field_offset(start, HARD_LINK_ENTRY_NEXT_OFFSET)?, 0)?;
    writer.write_u64(
        record_field_offset(start, HARD_LINK_ENTRY_PARENT_ID_OFFSET)?,
        entry.parent_file_id,
    )?;
    writer.write_u32(
        record_field_offset(start, HARD_LINK_ENTRY_NAME_LENGTH_OFFSET)?,
        u32::try_from(entry.name.utf16().len()).map_err(|_| DriverError::InvalidBufferSize)?,
    )?;
    write_utf16(
        output,
        field_offset(start, HARD_LINK_ENTRY_NAME_OFFSET)?,
        entry.name.utf16(),
    )
}
/// File metadata needed by fixed-size Windows information classes.
#[derive(Clone, Copy, Debug)]
pub(super) struct FileMetadata {
    /// Windows reference to the observed inode allocation.
    pub(super) file_id: crate::metadata::WindowsFileId,
    /// Open node kind.
    pub(super) kind: FileMetadataKind,
    /// Payload size in bytes.
    pub(super) size: FileSize,
    /// Physical allocation of the payload in bytes.
    pub(super) allocation_size: FileAllocationSize,
    /// Physical allocation charged for extended attributes, which only Linux reports.
    pub(super) attribute_allocation: FileAllocationSize,
    /// POSIX security metadata retained for metadata mutations.
    pub(super) security: Ext4Security,
    /// ext4 inode timestamps.
    pub(super) times: Ext4Times,
    /// ext4 inode link count.
    pub(super) links_count: Ext4LinkCount,
    /// Windows-specific overlay bits retained for metadata mutations.
    pub(super) overlay_attributes: u32,
    /// Authority of the read-only attribute.
    pub(super) attribute_source: crate::metadata::AttributeSource,
    /// Complete Windows file attributes derived by the coherent core snapshot.
    pub(super) file_attributes: u32,
    /// Windows reparse metadata projected from a native symlink or private xattr.
    pub(super) reparse_point: FileMetadataReparsePoint,
}

impl FileMetadata {
    /// POSIX type, special and permission bits.
    fn linux_mode(&self) -> u16 {
        let kind = match self.kind {
            FileMetadataKind::File => 0o100_000,
            FileMetadataKind::Directory => 0o040_000,
            FileMetadataKind::Symlink => 0o120_000,
        };
        kind | self.security.permissions().as_u16()
    }

    /// Only a file's stream can be ahead of its inode; other payload sizes are the inode's own.
    /// # Errors
    /// Returns invalid buffer size for a stream length outside the unsigned byte range.
    pub(super) fn linux_stat(
        &self,
        streams: crate::kernel::stream::StreamSizes,
    ) -> DriverResult<ext4_control::stat::PosixStat> {
        let bytes = |value| u64::try_from(value).map_err(|_| DriverError::InvalidBufferSize);
        let (size, payload) = match self.kind {
            FileMetadataKind::File => (
                bytes(streams.file_size())?,
                bytes(streams.allocation_charge())?,
            ),
            FileMetadataKind::Directory | FileMetadataKind::Symlink => {
                (self.size.bytes(), self.allocation_size.bytes())
            }
        };
        let owner = self.security.owner();
        Ok(ext4_control::stat::PosixStat {
            inode: self.file_id.inode().as_u32(),
            mode: self.linux_mode(),
            uid: owner.uid().as_u32(),
            gid: owner.gid().as_u32(),
            links: self.links_count.on_disk_count(),
            size,
            allocation: payload
                .checked_add(self.attribute_allocation.bytes())
                .ok_or(DriverError::InvalidBufferSize)?,
            accessed: self.times.accessed().seconds(),
            modified: self.times.modified().seconds(),
            changed: self.times.changed().seconds(),
            created: self
                .times
                .created()
                .map_or(0, ext4_core::Ext4Timestamp::seconds),
        })
    }
}

/// Node kind projected to Windows information flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FileMetadataKind {
    /// File-like stream with allocation, EOF and an unnamed data stream.
    File,
    /// Projects one namespace link and no data streams, regardless of the directory link count.
    Directory,
    /// Native symbolic link, distinct from a regular node with a stored reparse attribute.
    Symlink,
}

/// Windows-visible link state derived from one ext4 inode and its FCB lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WindowsLinkInformation {
    /// Links whose deletion has not been requested.
    accessible_links: wdk_sys::ULONG,
    /// One link for a directory; otherwise the on-disk count including pending deletions.
    total_links: wdk_sys::ULONG,
    /// True for a selected pending link or when no accessible links remain.
    deletion: bool,
    /// Whether the inode is a directory rather than a file-like node.
    directory: bool,
}

impl WindowsLinkInformation {
    /// Subtracts pending deletions after projecting directories as a single Windows link.
    ///
    /// # Errors
    ///
    /// Returns an error when accepted pending deletions exceed the committed namespace link count.
    fn from_metadata(
        metadata: FileMetadata,
        deletion: LinkDeletionInformation,
    ) -> DriverResult<Self> {
        let directory = metadata.kind == FileMetadataKind::Directory;
        let total_links = if directory {
            1
        } else {
            wdk_sys::ULONG::from(metadata.links_count.on_disk_count())
        };
        let pending_links = deletion.pending_links;
        let accessible_links = total_links
            .checked_sub(pending_links)
            .ok_or(DriverError::InternalInvariantViolation)?;
        Ok(Self {
            accessible_links,
            total_links,
            deletion: deletion.selected_pending || accessible_links == 0,
            directory,
        })
    }
}

/// Reparse metadata projected to Windows file-information records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FileMetadataReparsePoint {
    /// The node has no Windows reparse metadata.
    None,
    /// The node represents a symbolic-link reparse point.
    SymbolicLink,
}

impl From<WindowsNodeMetadata> for FileMetadata {
    /// Projects the coherent core observation to the Windows packing boundary.
    fn from(snapshot: WindowsNodeMetadata) -> Self {
        let kind = match snapshot.node() {
            NodeId::File(_) => FileMetadataKind::File,
            NodeId::Directory(_) => FileMetadataKind::Directory,
            NodeId::Symlink(_) => FileMetadataKind::Symlink,
        };
        let reparse_point = match snapshot.reparse_point() {
            WindowsReparsePoint::None => FileMetadataReparsePoint::None,
            WindowsReparsePoint::SymbolicLink => FileMetadataReparsePoint::SymbolicLink,
        };
        Self {
            file_id: snapshot.file_id(),
            kind,
            size: snapshot.size(),
            allocation_size: snapshot.allocation_size(),
            attribute_allocation: snapshot.attribute_allocation(),
            security: snapshot.security(),
            times: snapshot.times(),
            links_count: snapshot.links_count(),
            overlay_attributes: snapshot.windows_attributes().bits(),
            attribute_source: snapshot.attribute_source(),
            file_attributes: snapshot.windows_file_attributes(),
            reparse_point,
        }
    }
}

/// Builds Windows-facing metadata from a loaded ext4 node.
/// # Errors
///
/// Returns an error when `node_id` cannot be loaded as its typed ext4 node or its Windows overlay
/// xattr is malformed.
pub(super) fn metadata_from_node(
    read: &mut impl CommittedReadPass,
    node_id: NodeId,
    source: crate::metadata::AttributeSource,
) -> DriverResult<FileMetadata> {
    Ok(crate::metadata::load_node_metadata(read, node_id, source)?.into())
}

/// Writes the four basic timestamps and attributes. Inodes without a creation time
/// use their change time for the creation field.
/// # Errors
///
/// Returns an error when the output buffer is too small for `FILE_BASIC_INFORMATION`.
fn pack_basic_information(
    output: &mut [u8],
    metadata: FileMetadata,
) -> DriverResult<IrpCompletion> {
    IrpCompletion::from_usize(
        crate::kernel::file_information::BasicInformation {
            times: [
                windows_time_quad(metadata.times.created().unwrap_or(metadata.times.changed())),
                windows_time_quad(metadata.times.accessed()),
                windows_time_quad(metadata.times.modified()),
                windows_time_quad(metadata.times.changed()),
            ],
            attributes: metadata.file_attributes,
        }
        .write_basic(output)?,
    )
}

/// Combines live stream allocation and EOF with the link count visible after pending deletions.
/// # Errors
///
/// Returns an error when link accounting is inconsistent or the output buffer is too small.
fn pack_standard_information(
    output: &mut [u8],
    metadata: FileMetadata,
    deletion: LinkDeletionInformation,
    stream_sizes: crate::kernel::stream::StreamSizes,
) -> DriverResult<IrpCompletion> {
    let links = WindowsLinkInformation::from_metadata(metadata, deletion)?;
    let record = crate::kernel::file_information::StandardInformation {
        allocation: stream_sizes.allocation_charge(),
        eof: stream_sizes.file_size(),
        links: links.accessible_links,
        delete_pending: links.deletion,
        directory: links.directory,
    };
    IrpCompletion::from_usize(record.write(output)?)
}

/// Reports accessible and total link counts separately, together with delete-pending state.
/// # Errors
///
/// Returns an error when delete-pending state contradicts the selected link accounting or the
/// output buffer is too small for `FILE_STANDARD_LINK_INFORMATION`.
fn pack_standard_link_information(
    output: &mut [u8],
    metadata: FileMetadata,
    deletion: LinkDeletionInformation,
) -> DriverResult<IrpCompletion> {
    let links = WindowsLinkInformation::from_metadata(metadata, deletion)?;
    let size = core::mem::size_of::<wdk_sys::FILE_STANDARD_LINK_INFORMATION>();
    let mut writer = fixed_record_writer(output, size)?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(
            wdk_sys::FILE_STANDARD_LINK_INFORMATION,
            NumberOfAccessibleLinks
        )),
        links.accessible_links,
    )?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(
            wdk_sys::FILE_STANDARD_LINK_INFORMATION,
            TotalNumberOfLinks
        )),
        links.total_links,
    )?;
    writer.write_u8(
        WireOffset::new(core::mem::offset_of!(
            wdk_sys::FILE_STANDARD_LINK_INFORMATION,
            DeletePending
        )),
        boolean(links.deletion),
    )?;
    writer.write_u8(
        WireOffset::new(core::mem::offset_of!(
            wdk_sys::FILE_STANDARD_LINK_INFORMATION,
            Directory
        )),
        boolean(links.directory),
    )?;
    IrpCompletion::from_usize(size)
}

/// Writes the 64-bit file reference as `IndexNumber` without a volume serial.
/// # Errors
///
/// Returns an error when the output buffer is too small for `FILE_INTERNAL_INFORMATION`.
fn pack_internal_information(
    output: &mut [u8],
    metadata: FileMetadata,
) -> DriverResult<IrpCompletion> {
    let size = core::mem::size_of::<wdk_sys::FILE_INTERNAL_INFORMATION>();
    let mut writer = fixed_record_writer(output, size)?;
    writer.write_u64(
        WireOffset::new(core::mem::offset_of!(
            wdk_sys::FILE_INTERNAL_INFORMATION,
            IndexNumber
        )),
        metadata.file_id.as_u64(),
    )?;
    IrpCompletion::from_usize(size)
}

/// Packs FILE_ID_INFORMATION. The volume serial is the zero-extended value published by
/// `FileFsVolumeInformation`, so both queries identify the volume identically.
/// # Errors
///
/// Returns an error when the output buffer is too small for `FILE_ID_INFORMATION`.
fn pack_id_information(
    output: &mut [u8],
    serial: crate::state::VolumeSerialNumber,
    metadata: FileMetadata,
) -> DriverResult<IrpCompletion> {
    let size = core::mem::size_of::<wdk_sys::FILE_ID_INFORMATION>();
    let mut writer = fixed_record_writer(output, size)?;
    writer.write_u64(
        WireOffset::new(core::mem::offset_of!(
            wdk_sys::FILE_ID_INFORMATION,
            VolumeSerialNumber
        )),
        u64::from(serial.as_u32()),
    )?;
    writer.write_bytes(
        WireOffset::new(core::mem::offset_of!(wdk_sys::FILE_ID_INFORMATION, FileId)),
        &metadata.file_id.to_file_id_128(),
    )?;
    IrpCompletion::from_usize(size)
}

/// Uncompressed files report EOF. Sparse storage excludes holes and inode metadata,
/// while unwritten reservations still consume data blocks.
/// # Errors
/// Reports invalid extent progress, allocation charge overflow or a failed mapping read.
fn compression_size(
    read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
    node: &OpenedInode<'_>,
    metadata: FileMetadata,
    eof: i64,
) -> DriverResult<i64> {
    if metadata.kind == FileMetadataKind::Directory {
        return Ok(0);
    }
    if metadata.file_attributes & wdk_sys::FILE_ATTRIBUTE_SPARSE_FILE == 0 {
        return Ok(eof);
    }
    let mut offset = FileOffset::ZERO;
    let mut charge = 0_u64;
    while let Some(run) = match node {
        OpenedInode::Linked(node) => read.node_data_allocation(*node, offset)?,
        OpenedInode::Retained(loan) => read.retained_data_allocation(loan.owner(), offset)?,
    } {
        let length = run
            .end()
            .bytes()
            .checked_sub(offset.bytes())
            .filter(|n| *n > 0)
            .ok_or(ext4_core::Error::InvalidExtentTree)?;
        if run.physical().is_some() {
            charge = charge
                .checked_add(length)
                .ok_or(DriverError::InvalidBufferSize)?;
        }
        offset = run.end();
    }
    i64::try_from(charge).map_err(|_| DriverError::InvalidBufferSize)
}

/// Writes the byte count into a zeroed 16-byte record, leaving all compression fields clear.
/// # Errors
/// Returns `BufferTooSmall` before clearing the record if it will not fit. Propagates any
/// field-write or completion-length error.
fn pack_compression(output: &mut [u8], bytes: i64) -> DriverResult<IrpCompletion> {
    let size = 16;
    fixed_record_writer(output, size)?.write_i64(WireOffset::new(0), bytes)?;
    IrpCompletion::from_usize(size)
}

/// Resolves identity, effective access and stat metadata in one read epoch.
/// # Errors
/// Propagates token, descriptor, identity, metadata and output capacity failures.
pub(crate) fn query_stat(
    mut request: PendingIrpLease<'_>,
    read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
    volume: &MountedVolumeAccess<'_>,
    authority: crate::access_authority::AccessAuthority<'_>,
) -> DriverResult<IrpCompletion> {
    let (length, lx, node, parent, deletion, sizes) = request.with_active(|active| {
        let current = active.current_stack()?;
        let query = current.query_file()?;
        let opened = OpenedObject::decode(current.file_object()?)?;
        let lx = match query.information_class() {
            QueryFileInformationClass::Stat => false,
            QueryFileInformationClass::StatLx => true,
            _ => return Err(DriverError::InternalInvariantViolation),
        };
        Ok((
            query.length(),
            lx,
            OpenedInode::select(&opened, volume)?,
            match &*opened.location() {
                OpenedLocation::DirectoryEntry { parent, .. } if !opened.delete_pending() => {
                    Some(*parent)
                }
                _ => None,
            },
            opened.link_deletion_information(),
            opened.file_control_block().stream_sizes()?,
        ))
    })?;
    let observed = node.observe(read)?;
    let (inode, xattrs) = observed.parts();
    let metadata = WindowsNodeMetadata::from_ext4(inode, xattrs, volume.attribute_source())?.into();
    let descriptor = crate::request::security::CreateSecurityDescriptor::for_observed(
        read, &observed, parent, authority,
    )?;
    let node = node.id();
    let parent = parent
        .map(|id| {
            crate::request::security::CreateSecurityDescriptor::for_directory(read, id, authority)
        })
        .transpose()?;
    let rights = request.stat_access(
        descriptor.as_native(),
        parent
            .as_ref()
            .map(crate::request::security::CreateSecurityDescriptor::as_native),
    )?;
    let linux = if lx {
        let case_sensitive = if let NodeId::Directory(directory) = node {
            crate::metadata::DirectoryNameComparison::load(read, directory)?
                == crate::metadata::DirectoryNameComparison::CaseSensitive
        } else {
            false
        };
        Some(LinuxStat::from_metadata(metadata, case_sensitive))
    } else {
        None
    };
    request.with_active(|active| {
        pack_stat(
            active.buffered_output(length)?,
            metadata,
            deletion,
            sizes,
            rights,
            linux,
        )
    })
}

/// Reports the inode as Linux `stat` does, from one read epoch. The descriptor of every inode
/// already exposes its owner and permissions, so numeric fields need no particular grant.
/// Raw target bytes require a linked symlink handle with FILE_READ_ATTRIBUTES.
/// # Errors
/// Rejects malformed buffers and propagates metadata or output admission failures.
pub(crate) fn query_posix_stat(
    mut request: PendingIrpLease<'_>,
    read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
    volume: &MountedVolumeAccess<'_>,
) -> DriverResult<IrpCompletion> {
    use ext4_control::stat::StatQuery;
    let (query, node, streams) = request.with_active(|active| {
        let current = active.current_stack()?;
        let stack = current.file_system_control()?;
        let query = StatQuery::decode(active.buffered_input(stack.input_buffer_length())?)
            .map_err(|_| DriverError::InvalidParameter)?;
        let opened = OpenedObject::decode(current.file_object()?)?;
        if query == StatQuery::LinkTarget {
            opened.require_linked()?;
            opened.require_attribute_access(crate::state::AttributeAccess::ReadLinkTarget)?;
        }
        Ok::<_, DriverError>((
            query,
            OpenedInode::select(&opened, volume)?,
            opened.file_control_block().stream_sizes()?,
        ))
    })?;
    if query == StatQuery::LinkTarget {
        let OpenedInode::Linked(NodeId::Symlink(id)) = node else {
            return Err(DriverError::InvalidParameter);
        };
        let size = read.load_symlink(id)?.size().to_usize()?;
        if size > ext4_control::stat::MAX_LINK_TARGET_BYTES {
            return Err(DriverError::InvalidBufferSize);
        }
        let length = request.with_active(|active| {
            active
                .current_stack()?
                .file_system_control()?
                .output_buffer_length()
                .prefix(size)
        })?;
        let target = read.read_symlink(id)?;
        if target.len() != size {
            return Err(DriverError::InvalidBufferSize);
        }
        return request.with_active(|active| {
            memory::copy_exact(active.buffered_output(length)?, &target)?;
            IrpCompletion::from_usize(size)
        });
    }
    let metadata: FileMetadata = {
        let (inode, xattrs) = node.observe(read)?.into_parts();
        WindowsNodeMetadata::from_ext4(inode, &xattrs, volume.attribute_source())?.into()
    };
    let stat = metadata.linux_stat(streams)?;
    request.with_active(|active| {
        let output = active.buffered_output(
            active
                .current_stack()?
                .file_system_control()?
                .output_buffer_length()
                .prefix(ext4_control::stat::POSIX_STAT_BYTES)?,
        )?;
        memory::copy_exact(output, &stat.encode())?;
        IrpCompletion::from_usize(ext4_control::stat::POSIX_STAT_BYTES)
    })
}

/// Linux identity and type bits share the same inode snapshot as the common stat fields.
struct LinuxStat {
    /// Presence flags and directory comparison mode.
    flags: u32,
    /// Original numeric ext4 owner.
    uid: u32,
    /// Original numeric ext4 group.
    gid: u32,
    /// POSIX type, permission and special bits.
    mode: u32,
}

impl LinuxStat {
    /// Device numbers are absent for all supported handle kinds.
    fn from_metadata(metadata: FileMetadata, case_sensitive: bool) -> Self {
        let owner = metadata.security.owner();
        Self {
            flags: if case_sensitive { 0x17 } else { 7 },
            uid: owner.uid().as_u32(),
            gid: owner.gid().as_u32(),
            mode: u32::from(metadata.linux_mode()),
        }
    }
}

/// Writes effective access after the common stat prefix and appends Linux identities and
/// mode only for the extended record. The complete record must fit before any fields are written.
///
/// # Errors
/// Rejects a short output buffer, inconsistent link accounting or a field that cannot be encoded.
fn pack_stat(
    output: &mut [u8],
    metadata: FileMetadata,
    deletion: LinkDeletionInformation,
    sizes: crate::kernel::stream::StreamSizes,
    rights: u32,
    linux: Option<LinuxStat>,
) -> DriverResult<IrpCompletion> {
    let size = if linux.is_some() { 96 } else { 72 };
    let mut writer = fixed_record_writer(output, size)?;
    write_stat_prefix(&mut writer, metadata, deletion, sizes)?;
    writer.write_u32(WireOffset::new(68), rights)?;
    if let Some(lx) = linux {
        for (offset, value) in [(72, lx.flags), (76, lx.uid), (80, lx.gid), (84, lx.mode)] {
            writer.write_u32(WireOffset::new(offset), value)?;
        }
    }
    IrpCompletion::from_usize(size)
}

/// Writes the shared prefix through NumberOfLinks without touching the class-specific tail.
/// # Errors
/// Returns inconsistent live-link accounting or an undersized native field.
fn write_stat_prefix(
    writer: &mut LittleEndianOutput<'_>,
    metadata: FileMetadata,
    deletion: LinkDeletionInformation,
    stream_sizes: crate::kernel::stream::StreamSizes,
) -> DriverResult<()> {
    use wdk_sys::FILE_STAT_BASIC_INFORMATION as Stat;
    let links = WindowsLinkInformation::from_metadata(metadata, deletion)?;
    for (offset, value) in [
        (
            core::mem::offset_of!(Stat, CreationTime),
            windows_time_quad(metadata.times.created().unwrap_or(metadata.times.changed())),
        ),
        (
            core::mem::offset_of!(Stat, LastAccessTime),
            windows_time_quad(metadata.times.accessed()),
        ),
        (
            core::mem::offset_of!(Stat, LastWriteTime),
            windows_time_quad(metadata.times.modified()),
        ),
        (
            core::mem::offset_of!(Stat, ChangeTime),
            windows_time_quad(metadata.times.changed()),
        ),
        (
            core::mem::offset_of!(Stat, AllocationSize),
            stream_sizes.allocation_charge(),
        ),
        (
            core::mem::offset_of!(Stat, EndOfFile),
            stream_sizes.file_size(),
        ),
    ] {
        writer.write_i64(WireOffset::new(offset), value)?;
    }
    for (offset, value) in [
        (
            core::mem::offset_of!(Stat, FileAttributes),
            metadata.file_attributes,
        ),
        (
            core::mem::offset_of!(Stat, ReparseTag),
            reparse_tag(metadata.reparse_point),
        ),
        (
            core::mem::offset_of!(Stat, NumberOfLinks),
            links.accessible_links,
        ),
    ] {
        writer.write_u32(WireOffset::new(offset), value)?;
    }
    writer.write_u64(
        WireOffset::new(core::mem::offset_of!(Stat, FileId)),
        metadata.file_id.as_u64(),
    )?;
    Ok(())
}

/// Packs the handle's stream and namespace observations with the mounted volume identity.
/// # Errors
/// Returns inconsistent link accounting or a short output buffer.
fn pack_stat_basic_information(
    output: &mut [u8],
    serial: crate::state::VolumeSerialNumber,
    metadata: FileMetadata,
    deletion: LinkDeletionInformation,
    stream_sizes: crate::kernel::stream::StreamSizes,
    device: wdk_sys::FILE_FS_DEVICE_INFORMATION,
) -> DriverResult<IrpCompletion> {
    use wdk_sys::FILE_STAT_BASIC_INFORMATION as Stat;

    let size = core::mem::size_of::<Stat>();
    let mut writer = fixed_record_writer(output, size)?;
    write_stat_prefix(&mut writer, metadata, deletion, stream_sizes)?;
    for (offset, value) in [
        (core::mem::offset_of!(Stat, DeviceType), device.DeviceType),
        (
            core::mem::offset_of!(Stat, DeviceCharacteristics),
            device.Characteristics,
        ),
    ] {
        writer.write_u32(WireOffset::new(offset), value)?;
    }
    writer.write_u64(
        WireOffset::new(core::mem::offset_of!(Stat, VolumeSerialNumber)),
        u64::from(serial.as_u32()),
    )?;
    writer.write_bytes(
        WireOffset::new(core::mem::offset_of!(Stat, FileId128)),
        &metadata.file_id.to_file_id_128(),
    )?;
    IrpCompletion::from_usize(size)
}

/// Sets the case-sensitive flag only for a directory with that policy. Other handles report zero.
/// # Errors
///
/// Returns an error when the output buffer is too small for `FILE_CASE_SENSITIVE_INFORMATION`.
fn pack_case_sensitive_information(
    output: &mut [u8],
    comparison: Option<crate::metadata::DirectoryNameComparison>,
) -> DriverResult<IrpCompletion> {
    let size = core::mem::size_of::<wdk_sys::FILE_CASE_SENSITIVE_INFORMATION>();
    let flags = if comparison == Some(crate::metadata::DirectoryNameComparison::CaseSensitive) {
        wdk_sys::FILE_CS_FLAG_CASE_SENSITIVE_DIR
    } else {
        0
    };
    fixed_record_writer(output, size)?.write_u32(
        WireOffset::new(core::mem::offset_of!(
            wdk_sys::FILE_CASE_SENSITIVE_INFORMATION,
            Flags
        )),
        flags,
    )?;
    IrpCompletion::from_usize(size)
}

/// Fixed size of the WDK FILE_POSITION_INFORMATION record.
const POSITION_INFORMATION_SIZE: usize = core::mem::size_of::<wdk_sys::FILE_POSITION_INFORMATION>();

/// Prepares the position record without borrowing or initializing the caller's output.
/// # Errors
/// Returns buffer-too-small when the caller cannot receive the complete record.
fn prepare_position_information(
    capacity: usize,
    position: i64,
) -> DriverResult<([u8; POSITION_INFORMATION_SIZE], IrpCompletion)> {
    if capacity < POSITION_INFORMATION_SIZE {
        return Err(DriverError::BufferTooSmall);
    }
    let mut record = [0; POSITION_INFORMATION_SIZE];
    let completion = pack_position_information(&mut record, position)?;
    Ok((record, completion))
}

/// Writes the captured signed `CurrentByteOffset` without reading or advancing the handle.
/// # Errors
///
/// Returns an error when the output buffer is too small for `FILE_POSITION_INFORMATION`.
fn pack_position_information(output: &mut [u8], position: i64) -> DriverResult<IrpCompletion> {
    let mut writer = fixed_record_writer(output, POSITION_INFORMATION_SIZE)?;
    writer.write_i64(
        WireOffset::new(core::mem::offset_of!(
            wdk_sys::FILE_POSITION_INFORMATION,
            CurrentByteOffset
        )),
        position,
    )?;
    IrpCompletion::from_usize(POSITION_INFORMATION_SIZE)
}

/// Observes the Windows position field without granting synchronous read/write cursor authority.
fn information_position(file_object: ActiveFileObject<'_>) -> i64 {
    file_object.current_byte_offset()
}

/// Uses the basic timestamps and attributes but gets allocation and EOF from the stream.
/// # Errors
///
/// Returns an error when the output buffer is too small for `FILE_NETWORK_OPEN_INFORMATION`.
fn pack_network_open_information(
    output: &mut [u8],
    metadata: FileMetadata,
    stream_sizes: crate::kernel::stream::StreamSizes,
) -> DriverResult<IrpCompletion> {
    IrpCompletion::from_usize(
        crate::kernel::file_information::BasicInformation {
            times: [
                windows_time_quad(metadata.times.created().unwrap_or(metadata.times.changed())),
                windows_time_quad(metadata.times.accessed()),
                windows_time_quad(metadata.times.modified()),
                windows_time_quad(metadata.times.changed()),
            ],
            attributes: metadata.file_attributes,
        }
        .write_network(
            output,
            stream_sizes.allocation_charge(),
            stream_sizes.file_size(),
        )?,
    )
}

/// Encodes the network-open record for a node that has no handle.
/// # Errors
///
/// Returns an error when the output buffer is too small for `FILE_NETWORK_OPEN_INFORMATION`.
pub(crate) fn pack_open_query(
    output: &mut [u8],
    metadata: WindowsNodeMetadata,
    stream_sizes: crate::kernel::stream::StreamSizes,
) -> DriverResult<IrpCompletion> {
    pack_network_open_information(output, metadata.into(), stream_sizes)
}

/// Pairs the projected attributes with a symlink tag, or zero for an ordinary node.
/// # Errors
///
/// Returns an error when the output buffer is too small for `FILE_ATTRIBUTE_TAG_INFORMATION`.
fn pack_attribute_tag_information(
    output: &mut [u8],
    metadata: FileMetadata,
) -> DriverResult<IrpCompletion> {
    let size = core::mem::size_of::<wdk_sys::FILE_ATTRIBUTE_TAG_INFORMATION>();
    let mut writer = fixed_record_writer(output, size)?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(
            wdk_sys::FILE_ATTRIBUTE_TAG_INFORMATION,
            FileAttributes
        )),
        metadata.file_attributes,
    )?;
    writer.write_u32(
        WireOffset::new(core::mem::offset_of!(
            wdk_sys::FILE_ATTRIBUTE_TAG_INFORMATION,
            ReparseTag
        )),
        reparse_tag(metadata.reparse_point),
    )?;
    IrpCompletion::from_usize(size)
}

/// Resolves names against the current committed epoch; ancestor renames do not leave a stale
/// path cache. A named open uses its selected link while that link still names the inode. If a
/// different handle renamed it, or create used a file id, a reachable link supplies the name.
/// Components in `aliases` keep the short spelling of the open while their entry still has it.
/// # Errors
/// Returns namespace corruption, storage, projection, or allocation errors. An inode without a
/// reachable Windows name cannot supply a path.
fn volume_relative_name(
    read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
    names: &crate::namespace::NameIndex,
    source: &OpenedInode<'_>,
    location: &OpenedLocation,
    aliases: &OpenedAliases,
) -> DriverResult<DriverVec<u16>> {
    let node = source.id();
    match location {
        OpenedLocation::Root => DriverVec::try_copied_from_slice(&[UTF16_BACKSLASH]),
        OpenedLocation::DirectoryEntry { parent, name } => {
            if matches!(source, OpenedInode::Retained(_)) {
                // The saved component belongs to this open. A recreated name may identify
                // an unrelated allocation and must never supply its spelling or alias.
                let mut components = DriverVec::new();
                components
                    .try_push_owned(WindowsName::from_ext4(name)?)
                    .map_err(|error| error.into_parts().0)?;
                return directory_relative_name(read, names, aliases, *parent, components);
            }
            // Admit the parent before name projection without retaining its parsed storage.
            let parent_id = read.load_directory(*parent)?.id();
            let visible_name = WindowsName::from_ext4(name)?;
            let child = match read.lookup_child(parent_id, name)? {
                ChildLookup::Found(child) if *child.node() == node => child,
                ChildLookup::Found(_) | ChildLookup::Special(_) | ChildLookup::NotFound => {
                    return node_relative_name(read, names, aliases, node);
                }
            };
            let child_name = if child.name() == name {
                visible_name
            } else {
                WindowsName::from_ext4(child.name())?
            };
            let child_name = aliases.spell(read, names, *parent, node, child_name)?;
            if *parent == DirectoryNodeId::ROOT {
                return assemble_relative_name(core::slice::from_ref(&child_name));
            }
            let mut components = DriverVec::new();
            components
                .try_push_owned(child_name)
                .map_err(|error| error.into_parts().0)?;
            directory_relative_name(read, names, aliases, *parent, components)
        }
        OpenedLocation::FileReference(_) => node_relative_name(read, names, aliases, node),
    }
}

/// Resolves an inode without a surviving selected link to one reachable Windows name.
/// # Errors
/// Returns namespace, storage, projection, or allocation errors, or not-supported when no link
/// has a Windows-representable path.
fn node_relative_name(
    read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
    names: &crate::namespace::NameIndex,
    aliases: &OpenedAliases,
    node: NodeId,
) -> DriverResult<DriverVec<u16>> {
    match node {
        NodeId::Directory(directory) => {
            directory_relative_name(read, names, aliases, directory, DriverVec::new())
        }
        NodeId::File(_) | NodeId::Symlink(_) => {
            let target = HardLinkNodeId::try_from(node)
                .map_err(|_| DriverError::InternalInvariantViolation)?;
            let links = read.read_hard_links(target)?;
            first_reachable_link(
                links
                    .entries()
                    .iter()
                    .map(|link| (link.parent(), link.name())),
                |parent, components| {
                    directory_relative_name(read, names, aliases, parent, components)
                },
            )
        }
    }
}

/// Tries one inode's links in traversal order, projecting the leaf before its ancestors.
/// # Errors
/// Propagates non-name failures immediately and returns not-supported if no path projects.
fn first_reachable_link<'a, Parent>(
    links: impl IntoIterator<Item = (Parent, &'a Ext4Name)>,
    mut resolve_parent: impl FnMut(Parent, DriverVec<WindowsName>) -> DriverResult<DriverVec<u16>>,
) -> DriverResult<DriverVec<u16>> {
    for (parent, name) in links {
        let projected = match WindowsName::from_ext4(name) {
            Ok(name) => name,
            Err(DriverError::InvalidName) => continue,
            Err(error) => return Err(error),
        };
        let mut components = DriverVec::new();
        components
            .try_push_owned(projected)
            .map_err(|error| error.into_parts().0)?;
        match resolve_parent(parent, components) {
            Err(DriverError::InvalidName | DriverError::Core(ext4_core::Error::InvalidName)) => {
                continue;
            }
            result => return result,
        }
    }
    Err(DriverError::NotSupported)
}

/// Ascends ext4's unique directory ancestry and collects components from leaf to root.
/// # Errors
/// Returns an error for cyclic ancestry, a malformed parent relation, unavailable storage,
/// unrepresentable names, or allocation failure.
fn directory_relative_name(
    read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
    names: &crate::namespace::NameIndex,
    aliases: &OpenedAliases,
    mut directory: DirectoryNodeId,
    mut components: DriverVec<WindowsName>,
) -> DriverResult<DriverVec<u16>> {
    let mut visited = DriverVec::new();
    while directory != DirectoryNodeId::ROOT {
        if visited.as_slice().contains(&directory) {
            return Err(ext4_core::Error::InvalidDirectoryEntry.into());
        }
        visited.try_push(directory)?;
        let parent = names.query_parent(read, directory)?;
        let name = aliases.spell(
            read,
            names,
            parent.directory,
            NodeId::Directory(directory),
            parent.name,
        )?;
        components
            .try_push_owned(name)
            .map_err(|error| error.into_parts().0)?;
        directory = parent.directory;
    }
    assemble_relative_name(components.as_slice())
}

/// Encodes leaf-to-root components as a root-relative Windows path.
/// # Errors
/// Returns an error when the path length overflows or cannot be allocated.
fn assemble_relative_name(components: &[WindowsName]) -> DriverResult<DriverVec<u16>> {
    if components.is_empty() {
        return DriverVec::try_copied_from_slice(&[UTF16_BACKSLASH]);
    }
    let unit_count = components
        .iter()
        .try_fold(components.len(), |count, component| {
            count.checked_add(component.utf16().len())
        })
        .ok_or(DriverError::InvalidBufferSize)?;
    let mut units = DriverVec::try_with_capacity(unit_count)?;
    for component in components.iter().rev() {
        for unit in core::iter::once(UTF16_BACKSLASH).chain(component.utf16().iter().copied()) {
            units
                .push_reserved_owned(unit)
                .map_err(|error| error.into_parts().0)?;
        }
    }
    Ok(units)
}

/// Packs the full name length and the whole UTF-16 units that fit. BUFFER_OVERFLOW carries the
/// initialized prefix length, allowing the caller to resize without losing the required length.
/// # Errors
/// Returns info-length-mismatch without writes below the Windows minimum, or a size-conversion
/// error before publication.
fn pack_name_information(output: &mut [u8], units: &[u16]) -> DriverResult<FileInformationPacking> {
    if output.len() < FILE_NAME_INFORMATION_MIN_SIZE {
        return Err(DriverError::InfoLengthMismatch);
    }
    let name_bytes = utf16_byte_len(units)?;
    let name_length = u32::try_from(name_bytes).map_err(|_| DriverError::InvalidBufferSize)?;
    let available_units = output
        .len()
        .checked_sub(FILE_NAME_INFORMATION_NAME_OFFSET)
        .ok_or(DriverError::InternalInvariantViolation)?
        / 2;
    let copied = units.len().min(available_units);
    let copied_units = units
        .get(..copied)
        .ok_or(DriverError::InternalInvariantViolation)?;
    let information = FILE_NAME_INFORMATION_NAME_OFFSET
        .checked_add(utf16_byte_len(copied_units)?)
        .ok_or(DriverError::InvalidBufferSize)?;
    let completion = if copied == units.len() {
        FileInformationPacking::Complete { information }
    } else {
        FileInformationPacking::Truncated { information }
    };
    LittleEndianOutput::new(output).write_u32(
        WireOffset::new(FILE_NAME_INFORMATION_NAME_LENGTH_OFFSET),
        name_length,
    )?;
    write_utf16(output, FILE_NAME_INFORMATION_NAME_OFFSET, copied_units)?;
    Ok(completion)
}

/// FileAlternateNameInformation counts bytes actually returned, including an odd final byte.
/// # Errors
/// Returns a fixed-header or length failure before exposing the prefix.
fn pack_alternate_name(output: &mut [u8], units: &[u16]) -> DriverResult<IrpCompletion> {
    if output.len() < FILE_NAME_INFORMATION_MIN_SIZE {
        return Err(DriverError::InfoLengthMismatch);
    }
    let length = utf16_byte_len(units)?;
    let tail = output
        .get_mut(FILE_NAME_INFORMATION_NAME_OFFSET..)
        .ok_or(DriverError::InfoLengthMismatch)?;
    let copied = length.min(tail.len());
    for (byte, value) in tail
        .iter_mut()
        .zip(units.iter().flat_map(|unit| unit.to_le_bytes()))
    {
        *byte = value;
    }
    LittleEndianOutput::new(output).write_u32(
        WireOffset::new(FILE_NAME_INFORMATION_NAME_LENGTH_OFFSET),
        u32::try_from(copied).map_err(|_| DriverError::InvalidBufferSize)?,
    )?;
    let total = FILE_NAME_INFORMATION_NAME_OFFSET
        .checked_add(copied)
        .ok_or(DriverError::InvalidBufferSize)?;
    if copied == length {
        IrpCompletion::from_usize(total)
    } else {
        IrpCompletion::buffer_overflow(total)
    }
}

/// Initialized variable-information output and its terminal query status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FileInformationPacking {
    /// The full record is present.
    Complete {
        /// Initialized output prefix length.
        information: usize,
    },
    /// The fixed fields and a whole-WCHAR prefix of the name are present.
    Truncated {
        /// Initialized output prefix length.
        information: usize,
    },
}

impl FileInformationPacking {
    /// Returns the exact prefix to publish to the caller.
    const fn information(self) -> usize {
        match self {
            Self::Complete { information } | Self::Truncated { information } => information,
        }
    }

    /// Includes an enclosing fixed record in the initialized byte count.
    /// # Errors
    /// Returns an error when the combined information length overflows.
    fn with_prefix(self, prefix: usize) -> DriverResult<Self> {
        let information = self
            .information()
            .checked_add(prefix)
            .ok_or(DriverError::InvalidBufferSize)?;
        Ok(match self {
            Self::Complete { .. } => Self::Complete { information },
            Self::Truncated { .. } => Self::Truncated { information },
        })
    }

    /// Preserves partial progress when completing a truncated record.
    /// # Errors
    /// Returns an error when the byte count does not fit the IRP status block.
    fn completion(self) -> DriverResult<IrpCompletion> {
        match self {
            Self::Complete { information } => IrpCompletion::from_usize(information),
            Self::Truncated { information } => IrpCompletion::buffer_overflow(information),
        }
    }
}

/// Coherent filesystem and handle observations used to construct one aggregate query.
struct AllFileInformation {
    /// Metadata from the selected committed epoch.
    metadata: FileMetadata,
    /// Native deletion state observed when the query starts.
    deletion: LinkDeletionInformation,
    /// Authoritative Windows stream sizes.
    stream_sizes: crate::kernel::stream::StreamSizes,
    /// Current position of the FILE_OBJECT.
    position: i64,
    /// Packed Windows EA charge from the same epoch as metadata.
    ea_size: u32,
}

/// Stages only the aggregate record the caller can receive, keeping the Windows minimum.
/// # Errors
/// Returns a layout, allocation, or packing error before caller output is published.
fn stage_all_information(
    capacity: usize,
    snapshot: &AllFileInformation,
    name: &[u16],
) -> DriverResult<(DriverVec<u8>, FileInformationPacking)> {
    let required = ALL_INFORMATION_NAME_OFFSET
        .checked_add(FILE_NAME_INFORMATION_NAME_OFFSET)
        .and_then(|prefix| prefix.checked_add(core::mem::size_of_val(name)))
        .ok_or(DriverError::InvalidBufferSize)?
        .max(ALL_INFORMATION_MIN_SIZE);
    let mut output = DriverVec::try_zeroed(capacity.min(required))?;
    let packing = pack_all_information(output.as_mut_slice(), snapshot, name)?;
    Ok((output, packing))
}

/// Packs FILE_ALL_INFORMATION without deriving handle rights or stream sizes from inode data.
/// # Errors
/// Returns info-length-mismatch below the Windows minimum, inconsistent link accounting,
/// conversion errors, or malformed output ranges.
fn pack_all_information(
    output: &mut [u8],
    snapshot: &AllFileInformation,
    name: &[u16],
) -> DriverResult<FileInformationPacking> {
    if output.len() < ALL_INFORMATION_MIN_SIZE {
        return Err(DriverError::InfoLengthMismatch);
    }
    pack_basic_information(
        all_field(
            output,
            core::mem::offset_of!(wdk_sys::FILE_ALL_INFORMATION, BasicInformation),
        )?,
        snapshot.metadata,
    )?;
    pack_standard_information(
        all_field(
            output,
            core::mem::offset_of!(wdk_sys::FILE_ALL_INFORMATION, StandardInformation),
        )?,
        snapshot.metadata,
        snapshot.deletion,
        snapshot.stream_sizes,
    )?;
    pack_internal_information(
        all_field(
            output,
            core::mem::offset_of!(wdk_sys::FILE_ALL_INFORMATION, InternalInformation),
        )?,
        snapshot.metadata,
    )?;
    pack_ea_information(
        all_field(
            output,
            core::mem::offset_of!(wdk_sys::FILE_ALL_INFORMATION, EaInformation),
        )?,
        snapshot.ea_size,
    )?;
    pack_position_information(
        all_field(
            output,
            core::mem::offset_of!(wdk_sys::FILE_ALL_INFORMATION, PositionInformation),
        )?,
        snapshot.position,
    )?;
    pack_name_information(all_field(output, ALL_INFORMATION_NAME_OFFSET)?, name)?
        .with_prefix(ALL_INFORMATION_NAME_OFFSET)
}

/// Selects a WDK-defined field suffix for a packer that owns only its fixed record prefix.
/// # Errors
/// Returns an internal invariant error when the enclosing layout is smaller than its field.
fn all_field(output: &mut [u8], offset: usize) -> DriverResult<&mut [u8]> {
    output
        .get_mut(offset..)
        .ok_or(DriverError::InternalInvariantViolation)
}

/// Offset of NameInformation within the WDK aggregate layout.
const ALL_INFORMATION_NAME_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ALL_INFORMATION, NameInformation);
/// Minimum fixed aggregate and WCHAR capacity accepted by the query protocol.
const ALL_INFORMATION_MIN_SIZE: usize =
    ALL_INFORMATION_NAME_OFFSET + FILE_NAME_INFORMATION_MIN_SIZE;

/// Returns the reparse tag associated with file metadata.
pub(super) const fn reparse_tag(reparse_point: FileMetadataReparsePoint) -> wdk_sys::ULONG {
    match reparse_point {
        FileMetadataReparsePoint::None => 0,
        FileMetadataReparsePoint::SymbolicLink => wdk_sys::IO_REPARSE_TAG_SYMLINK,
    }
}

/// Offset of the byte count: required length for a path, copied length for a DOS alias.
const FILE_NAME_INFORMATION_NAME_LENGTH_OFFSET: usize = 0;
/// The name starts immediately after the four-byte length, before any trailing ABI padding.
const FILE_NAME_INFORMATION_NAME_OFFSET: usize = 4;
/// Four-byte aligned header plus at least one WCHAR, as required by the query protocol.
const FILE_NAME_INFORMATION_MIN_SIZE: usize = 8;

/// Clears one fixed-size information record before its fields are encoded.
/// # Errors
///
/// Returns `BufferTooSmall` before clearing any bytes if the fixed file record will not fit.
fn fixed_record_writer(output: &mut [u8], size: usize) -> DriverResult<LittleEndianOutput<'_>> {
    let record = output.get_mut(..size).ok_or(DriverError::BufferTooSmall)?;
    record.fill(0);
    Ok(LittleEndianOutput::new(record))
}

/// Projects the shared Windows timestamp into this information record's ABI field.
pub(super) fn windows_time(timestamp: Ext4Timestamp) -> LARGE_INTEGER {
    LARGE_INTEGER {
        QuadPart: crate::kernel::time::windows_timestamp(timestamp),
    }
}

/// Converts a Rust boolean to WDK BOOLEAN.
fn boolean(value: bool) -> wdk_sys::BOOLEAN {
    u8::from(value)
}
