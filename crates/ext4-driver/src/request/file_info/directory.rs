//! Directory query planning, wildcard matching, and record packing.

use ext4_shared::Shared;

use super::*;
use crate::irp::PreparedDirectoryPattern;
use crate::kernel::name_expression::NameCase;

#[cfg(test)]
#[path = "tests/directory.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/directory_records.rs"]
mod record_tests;

impl DirectoryInformationClass {
    /// Returns the byte offset where the UTF-16 file name starts.
    const fn name_offset(self) -> usize {
        match self {
            Self::Directory => DIRECTORY_INFORMATION_NAME_OFFSET,
            Self::Full => FULL_DIRECTORY_INFORMATION_NAME_OFFSET,
            Self::Both => BOTH_DIRECTORY_INFORMATION_NAME_OFFSET,
            Self::Names => NAMES_INFORMATION_NAME_OFFSET,
            Self::IdFull => ID_FULL_DIRECTORY_INFORMATION_NAME_OFFSET,
            Self::IdBoth => ID_BOTH_DIRECTORY_INFORMATION_NAME_OFFSET,
            Self::IdExtd => ID_EXTD_DIRECTORY_INFORMATION_NAME_OFFSET,
            Self::IdExtdBoth => ID_EXTD_BOTH_DIRECTORY_INFORMATION_NAME_OFFSET,
            Self::Id64Extd => ID_64_EXTD_DIRECTORY_INFORMATION_NAME_OFFSET,
            Self::Id64ExtdBoth => ID_64_EXTD_BOTH_DIRECTORY_INFORMATION_NAME_OFFSET,
            Self::IdAllExtd => {
                core::mem::offset_of!(wdk_sys::FILE_ID_ALL_EXTD_DIR_INFORMATION, FileName)
            }
            Self::IdAllExtdBoth => {
                core::mem::offset_of!(wdk_sys::FILE_ID_ALL_EXTD_BOTH_DIR_INFORMATION, FileName)
            }
        }
    }

    /// Selects the EA slot. For a reparse point without a dedicated tag field, this slot
    /// carries the tag instead of the EA byte count.
    const fn ea_size_offset(self) -> Option<usize> {
        match self {
            Self::Directory | Self::Names => None,
            Self::Full
            | Self::Both
            | Self::IdFull
            | Self::IdBoth
            | Self::IdExtd
            | Self::IdExtdBoth
            | Self::Id64Extd
            | Self::Id64ExtdBoth
            | Self::IdAllExtd
            | Self::IdAllExtdBoth => Some(DIRECTORY_EA_SIZE_OFFSET),
        }
    }

    /// Returns the byte offset of the short-name-length field when the class carries one.
    const fn short_name_length_offset(self) -> Option<usize> {
        match self {
            Self::Both => Some(BOTH_DIRECTORY_SHORT_NAME_LENGTH_OFFSET),
            Self::IdBoth => Some(ID_BOTH_DIRECTORY_SHORT_NAME_LENGTH_OFFSET),
            Self::IdExtdBoth => Some(ID_EXTD_BOTH_DIRECTORY_SHORT_NAME_LENGTH_OFFSET),
            Self::Id64ExtdBoth => Some(ID_64_EXTD_BOTH_DIRECTORY_SHORT_NAME_LENGTH_OFFSET),
            Self::IdAllExtdBoth => Some(core::mem::offset_of!(
                wdk_sys::FILE_ID_ALL_EXTD_BOTH_DIR_INFORMATION,
                ShortNameLength
            )),
            Self::Directory
            | Self::Full
            | Self::Names
            | Self::IdFull
            | Self::IdExtd
            | Self::Id64Extd
            | Self::IdAllExtd => None,
        }
    }

    /// Selects the separate tag slot used by the extended ID classes, leaving EA size intact.
    const fn reparse_tag_offset(self) -> Option<usize> {
        match self {
            Self::IdExtd
            | Self::IdExtdBoth
            | Self::Id64Extd
            | Self::Id64ExtdBoth
            | Self::IdAllExtd
            | Self::IdAllExtdBoth => Some(DIRECTORY_REPARSE_TAG_OFFSET),
            Self::Directory
            | Self::Full
            | Self::Both
            | Self::Names
            | Self::IdFull
            | Self::IdBoth => None,
        }
    }

    /// Selects the 64-bit reference, its 128-bit encoding or both for the same file.
    const fn file_id_layout(self) -> Option<DirectoryFileIdLayout> {
        match self {
            Self::IdFull => Some(DirectoryFileIdLayout::U64(ID_FULL_DIRECTORY_FILE_ID_OFFSET)),
            Self::IdBoth => Some(DirectoryFileIdLayout::U64(ID_BOTH_DIRECTORY_FILE_ID_OFFSET)),
            Self::IdExtd => Some(DirectoryFileIdLayout::U128(
                ID_EXTD_DIRECTORY_FILE_ID_OFFSET,
            )),
            Self::IdExtdBoth => Some(DirectoryFileIdLayout::U128(
                ID_EXTD_BOTH_DIRECTORY_FILE_ID_OFFSET,
            )),
            Self::Id64Extd => Some(DirectoryFileIdLayout::U64(
                ID_64_EXTD_DIRECTORY_FILE_ID_OFFSET,
            )),
            Self::Id64ExtdBoth => Some(DirectoryFileIdLayout::U64(
                ID_64_EXTD_BOTH_DIRECTORY_FILE_ID_OFFSET,
            )),
            Self::IdAllExtd => Some(DirectoryFileIdLayout::Both {
                id64: core::mem::offset_of!(wdk_sys::FILE_ID_ALL_EXTD_DIR_INFORMATION, FileId),
                id128: core::mem::offset_of!(wdk_sys::FILE_ID_ALL_EXTD_DIR_INFORMATION, FileId128),
            }),
            Self::IdAllExtdBoth => Some(DirectoryFileIdLayout::Both {
                id64: core::mem::offset_of!(wdk_sys::FILE_ID_ALL_EXTD_BOTH_DIR_INFORMATION, FileId),
                id128: core::mem::offset_of!(
                    wdk_sys::FILE_ID_ALL_EXTD_BOTH_DIR_INFORMATION,
                    FileId128
                ),
            }),
            Self::Directory | Self::Full | Self::Both | Self::Names => None,
        }
    }
}

/// Layout of the file references in a directory record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DirectoryFileIdLayout {
    /// Eight-byte `LARGE_INTEGER` identity.
    U64(usize),
    /// Sixteen-byte `FILE_ID_128` identity.
    U128(usize),
    /// Two representations of the same file reference.
    Both {
        /// Offset of the eight-byte reference.
        id64: usize,
        /// Offset of the sixteen-byte reference.
        id128: usize,
    },
}

/// Variable directory record layout for one emitted entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct DirectoryRecordLayout {
    /// Byte offset where the file name starts.
    name_offset: usize,
    /// Byte count occupied by required fields and file-name bytes.
    unpadded_size: usize,
    /// Byte count rounded to the next Windows directory-entry alignment.
    padded_size: usize,
}

impl DirectoryRecordLayout {
    /// Computes the class-specific layout for the supplied Windows name.
    /// # Errors
    ///
    /// Returns an error when the UTF-16 file-name byte length or padded record size overflows.
    pub(super) fn new(class: DirectoryInformationClass, name: &WindowsName) -> DriverResult<Self> {
        Self::from_name_bytes(class, utf16_byte_len(name.utf16())?)
    }

    /// Computes the layout from an already checked UTF-16 byte count.
    /// # Errors
    /// Returns an error when the required or aligned size overflows.
    fn from_name_bytes(class: DirectoryInformationClass, name_bytes: usize) -> DriverResult<Self> {
        let name_offset = class.name_offset();
        let unpadded_size = name_offset
            .checked_add(name_bytes)
            .ok_or(DriverError::InvalidParameter)?;
        Ok(Self {
            name_offset,
            unpadded_size,
            padded_size: align_to_eight(unpadded_size)?,
        })
    }
}

/// Capacity admission distinguishes a complete record from an unconsumed name prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DirectoryRecordExtent {
    /// All required fields and name bytes fit.
    Complete,
    /// Only this first record prefix fits; its cursor remains unconsumed.
    Prefix(usize),
}
impl DirectoryRecordLayout {
    /// Reserves space before the caller requests additional inode metadata.
    /// # Errors
    /// Returns an error for arithmetic overflow or an undersized fixed header.
    fn admit(
        self,
        start: usize,
        capacity: usize,
        first_record: bool,
    ) -> DriverResult<Option<DirectoryRecordExtent>> {
        if start
            .checked_add(self.unpadded_size)
            .ok_or(DriverError::InvalidParameter)?
            <= capacity
        {
            return Ok(Some(DirectoryRecordExtent::Complete));
        }
        if !first_record {
            return Ok(None);
        }
        if capacity < self.name_offset {
            return Err(DriverError::BufferTooSmall);
        }
        Ok(Some(DirectoryRecordExtent::Prefix(capacity)))
    }
}

/// End of the basic metadata header; this class omits the EA size and file ID.
const DIRECTORY_INFORMATION_NAME_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_DIRECTORY_INFORMATION, FileName);
/// Long-name start after the extra EA or reparse-tag slot in a Full record.
const FULL_DIRECTORY_INFORMATION_NAME_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_FULL_DIR_INFORMATION, FileName);
/// Long-name start after the reserved short name in a Both record.
const BOTH_DIRECTORY_INFORMATION_NAME_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_BOTH_DIR_INFORMATION, FileName);
/// Names-only header ends after the link offset, file index and UTF-16 byte count.
const NAMES_INFORMATION_NAME_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_NAMES_INFORMATION, FileName);
/// Long-name start in a Full record with a 64-bit file reference.
const ID_FULL_DIRECTORY_INFORMATION_NAME_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ID_FULL_DIR_INFORMATION, FileName);
/// Long-name start in a Both record with short-name space and a 64-bit file reference.
const ID_BOTH_DIRECTORY_INFORMATION_NAME_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ID_BOTH_DIR_INFORMATION, FileName);
/// Long-name start after the extended tag and 128-bit reference fields.
const ID_EXTD_DIRECTORY_INFORMATION_NAME_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ID_EXTD_DIR_INFORMATION, FileName);
/// Long-name start in an extended record with a 128-bit reference and short-name space.
const ID_EXTD_BOTH_DIRECTORY_INFORMATION_NAME_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ID_EXTD_BOTH_DIR_INFORMATION, FileName);
/// Long-name start after the extended tag and 64-bit reference fields.
const ID_64_EXTD_DIRECTORY_INFORMATION_NAME_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ID_64_EXTD_DIR_INFORMATION, FileName);
/// Long-name start in an extended record with a 64-bit reference and short-name space.
const ID_64_EXTD_BOTH_DIRECTORY_INFORMATION_NAME_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ID_64_EXTD_BOTH_DIR_INFORMATION, FileName);
/// Distance to the next packed record. The last record keeps zero until a successor fits.
pub(super) const DIRECTORY_NEXT_ENTRY_OFFSET: usize = 0;
/// Live-scan ordinal, written as zero if it cannot be represented in 32 bits.
pub(super) const DIRECTORY_FILE_INDEX_OFFSET: usize = 4;
/// Creation time in metadata records, falling back to the change time if absent.
const DIRECTORY_CREATION_TIME_OFFSET: usize = 8;
/// Last access timestamp in the metadata header, absent from names-only records.
const DIRECTORY_LAST_ACCESS_TIME_OFFSET: usize = 16;
/// Content modification time, distinct from the metadata change time that follows.
const DIRECTORY_LAST_WRITE_TIME_OFFSET: usize = 24;
/// Inode change time, also used as the fallback for a missing creation time.
const DIRECTORY_CHANGE_TIME_OFFSET: usize = 32;
/// Logical length in bytes, encoded as a checked signed 64-bit value.
pub(super) const DIRECTORY_END_OF_FILE_OFFSET: usize = 40;
/// Allocated bytes reported separately from the logical end of file.
pub(super) const DIRECTORY_ALLOCATION_SIZE_OFFSET: usize = 48;
/// Projected Windows attribute mask in records that include file metadata.
const DIRECTORY_FILE_ATTRIBUTES_OFFSET: usize = 56;
/// Long-name length in bytes for metadata records, excluding alignment padding.
const DIRECTORY_FILE_NAME_LENGTH_OFFSET: usize = 60;
/// Names-only byte count at the position where metadata records store creation time.
const NAMES_INFORMATION_FILE_NAME_LENGTH_OFFSET: usize = 8;
/// Shared by Full, Both and all ID classes. A reparse tag replaces EA size here only
/// when the record lacks a separate tag field.
const DIRECTORY_EA_SIZE_OFFSET: usize = 64;
/// Short-name byte count in Both records without a file ID. The UTF-16 units start two
/// bytes later, past the count and reserved byte.
const BOTH_DIRECTORY_SHORT_NAME_LENGTH_OFFSET: usize = 68;
/// Short-name byte count in the non-extended Both layout with a 64-bit file ID.
const ID_BOTH_DIRECTORY_SHORT_NAME_LENGTH_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ID_BOTH_DIR_INFORMATION, ShortNameLength);
/// Short-name byte count in the extended Both layout with a 128-bit file ID.
const ID_EXTD_BOTH_DIRECTORY_SHORT_NAME_LENGTH_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ID_EXTD_BOTH_DIR_INFORMATION, ShortNameLength);
/// Short-name byte count in the extended Both layout with a 64-bit file ID.
const ID_64_EXTD_BOTH_DIRECTORY_SHORT_NAME_LENGTH_OFFSET: usize = core::mem::offset_of!(
    wdk_sys::FILE_ID_64_EXTD_BOTH_DIR_INFORMATION,
    ShortNameLength
);
/// Separate reparse tag shared by extended records with either or both ID widths.
const DIRECTORY_REPARSE_TAG_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ID_EXTD_DIR_INFORMATION, ReparsePointTag);
/// Eight-byte reference in an IdFull record, which has no short-name field.
const ID_FULL_DIRECTORY_FILE_ID_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ID_FULL_DIR_INFORMATION, FileId);
/// Eight-byte reference in an IdBoth record, which reserves short-name space.
const ID_BOTH_DIRECTORY_FILE_ID_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ID_BOTH_DIR_INFORMATION, FileId);
/// Sixteen-byte file ID in an extended record without a short name.
const ID_EXTD_DIRECTORY_FILE_ID_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ID_EXTD_DIR_INFORMATION, FileId);
/// Sixteen-byte file ID in an extended record with a short-name field.
const ID_EXTD_BOTH_DIRECTORY_FILE_ID_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ID_EXTD_BOTH_DIR_INFORMATION, FileId);
/// Eight-byte file ID in an extended record without a short name.
const ID_64_EXTD_DIRECTORY_FILE_ID_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ID_64_EXTD_DIR_INFORMATION, FileId);
/// Eight-byte file ID in an extended record with a short-name field.
const ID_64_EXTD_BOTH_DIRECTORY_FILE_ID_OFFSET: usize =
    core::mem::offset_of!(wdk_sys::FILE_ID_64_EXTD_BOTH_DIR_INFORMATION, FileId);
/// Spacing between record starts; final alignment padding does not count as output bytes.
const DIRECTORY_ENTRY_ALIGNMENT: usize = 8;
/// Projects the 64-bit live-scan ordinal into the legacy index, using zero on overflow.
fn directory_file_index(ordinal: u64) -> u32 {
    u32::try_from(ordinal).unwrap_or(0)
}

/// Metadata and EA charge observed together from the query's retained epoch.
#[derive(Clone, Copy, Debug)]
struct DirectoryMetadata {
    /// Coherent inode and Windows attribute projection.
    file: DirectoryFileMetadata,
    /// Windows EA byte charge, without copying EA values into the wire record.
    ea_size: u32,
    /// Alias observed from the same current directory relation.
    short_name: Option<crate::short_name::ShortName>,
}

/// Windows fields shared by directory information records.
#[derive(Clone, Copy, Debug)]
struct DirectoryFileMetadata {
    /// File reference encoded from the observed inode allocation.
    file_id: crate::metadata::WindowsFileId,
    /// Visible length of the file stream.
    size: FileSize,
    /// Ext4 allocation charged to the inode.
    allocation_size: FileAllocationSize,
    /// Persisted inode timestamps.
    times: Ext4Times,
    /// Windows attributes for this entry.
    file_attributes: u32,
    /// Whether the entry has a Windows reparse interpretation.
    reparse_point: FileMetadataReparsePoint,
}

impl From<FileMetadata> for DirectoryFileMetadata {
    fn from(file: FileMetadata) -> Self {
        Self {
            file_id: file.file_id,
            size: file.size,
            allocation_size: file.allocation_size,
            times: file.times,
            file_attributes: file.file_attributes,
            reparse_point: file.reparse_point,
        }
    }
}

impl DirectoryFileMetadata {
    /// Describes an inode without Windows access. It cannot be opened, so no attribute overlay
    /// can mark it read-only.
    fn from_special(
        inode: ext4_core::SpecialInode,
        source: crate::metadata::AttributeSource,
    ) -> Self {
        let mut file_attributes = wdk_sys::FILE_ATTRIBUTE_SYSTEM;
        if source == crate::metadata::AttributeSource::Mode
            && inode.permissions().as_u16() & 0o222 == 0
        {
            file_attributes |= wdk_sys::FILE_ATTRIBUTE_READONLY;
        }
        Self {
            file_id: crate::metadata::WindowsFileId::from_inode(inode.inode(), inode.generation()),
            size: FileSize::from_bytes(0),
            allocation_size: inode.allocation_size(),
            times: inode.times(),
            file_attributes,
            reparse_point: FileMetadataReparsePoint::None,
        }
    }
}

/// A checked name ready to encode into a metadata-bearing directory record.
enum DirectoryWireName<'a> {
    /// The Windows projection already needed for expression matching.
    Projected(&'a WindowsName),
    /// The unchanged ext4 component admitted for match-all at this record's exact width.
    Scanned(&'a ext4_core::Ext4Name),
}

/// Packs one variable-length directory information record.
/// # Errors
///
/// Returns an error when any fixed field or UTF-16 name range falls outside the output buffer.
fn pack_directory_record(
    buffer: &mut [u8],
    start: usize,
    class: DirectoryInformationClass,
    file_index: u32,
    name: DirectoryWireName<'_>,
    metadata: DirectoryMetadata,
    layout: DirectoryRecordLayout,
) -> DriverResult<()> {
    let DirectoryMetadata {
        file: metadata,
        ea_size,
        short_name,
    } = metadata;
    clear_record(buffer, start, layout.unpadded_size)?;
    LittleEndianOutput::new(buffer)
        .write_u32(record_field_offset(start, DIRECTORY_NEXT_ENTRY_OFFSET)?, 0)?;
    LittleEndianOutput::new(buffer).write_u32(
        record_field_offset(start, DIRECTORY_FILE_INDEX_OFFSET)?,
        file_index,
    )?;
    LittleEndianOutput::new(buffer).write_bytes(
        record_field_offset(start, DIRECTORY_CREATION_TIME_OFFSET)?,
        &windows_time_quad(metadata.times.created().unwrap_or(metadata.times.changed()))
            .to_le_bytes(),
    )?;
    LittleEndianOutput::new(buffer).write_bytes(
        record_field_offset(start, DIRECTORY_LAST_ACCESS_TIME_OFFSET)?,
        &windows_time_quad(metadata.times.accessed()).to_le_bytes(),
    )?;
    LittleEndianOutput::new(buffer).write_bytes(
        record_field_offset(start, DIRECTORY_LAST_WRITE_TIME_OFFSET)?,
        &windows_time_quad(metadata.times.modified()).to_le_bytes(),
    )?;
    LittleEndianOutput::new(buffer).write_bytes(
        record_field_offset(start, DIRECTORY_CHANGE_TIME_OFFSET)?,
        &windows_time_quad(metadata.times.changed()).to_le_bytes(),
    )?;
    LittleEndianOutput::new(buffer).write_bytes(
        record_field_offset(start, DIRECTORY_END_OF_FILE_OFFSET)?,
        &signed_i64(metadata.size.bytes())?.to_le_bytes(),
    )?;
    LittleEndianOutput::new(buffer).write_bytes(
        record_field_offset(start, DIRECTORY_ALLOCATION_SIZE_OFFSET)?,
        &signed_i64(metadata.allocation_size.bytes())?.to_le_bytes(),
    )?;
    LittleEndianOutput::new(buffer).write_u32(
        record_field_offset(start, DIRECTORY_FILE_ATTRIBUTES_OFFSET)?,
        metadata.file_attributes,
    )?;
    let name_bytes = match name {
        DirectoryWireName::Projected(name) => utf16_byte_len(name.utf16())?,
        DirectoryWireName::Scanned(_) => layout
            .unpadded_size
            .checked_sub(layout.name_offset)
            .ok_or(DriverError::InternalInvariantViolation)?,
    };
    LittleEndianOutput::new(buffer).write_u32(
        record_field_offset(start, DIRECTORY_FILE_NAME_LENGTH_OFFSET)?,
        u32::try_from(name_bytes).map_err(|_| DriverError::InvalidParameter)?,
    )?;
    if let Some(offset) = class.ea_size_offset() {
        let value = if class.reparse_tag_offset().is_none()
            && metadata.reparse_point != FileMetadataReparsePoint::None
        {
            reparse_tag(metadata.reparse_point)
        } else {
            ea_size
        };
        LittleEndianOutput::new(buffer).write_u32(record_field_offset(start, offset)?, value)?;
    }
    if let Some(offset) = class.short_name_length_offset()
        && let Some(short_name) = short_name
    {
        let mut storage = [0_u16; 12];
        let units = short_name_units(short_name, &mut storage)?;
        LittleEndianOutput::new(buffer).write_u8(
            record_field_offset(start, offset)?,
            u8::try_from(utf16_byte_len(units)?).map_err(|_| DriverError::InvalidParameter)?,
        )?;
        write_utf16(
            buffer,
            field_offset(
                start,
                offset.checked_add(2).ok_or(DriverError::InvalidParameter)?,
            )?,
            units,
        )?;
    }
    if let Some(offset) = class.reparse_tag_offset() {
        LittleEndianOutput::new(buffer).write_u32(
            record_field_offset(start, offset)?,
            reparse_tag(metadata.reparse_point),
        )?;
    }
    if let Some(layout) = class.file_id_layout() {
        match layout {
            DirectoryFileIdLayout::U64(offset) => {
                LittleEndianOutput::new(buffer).write_u64(
                    record_field_offset(start, offset)?,
                    metadata.file_id.as_u64(),
                )?;
            }
            DirectoryFileIdLayout::U128(offset) => {
                LittleEndianOutput::new(buffer).write_bytes(
                    record_field_offset(start, offset)?,
                    &metadata.file_id.to_file_id_128(),
                )?;
            }
            DirectoryFileIdLayout::Both { id64, id128 } => {
                let mut output = LittleEndianOutput::new(buffer);
                output.write_u64(record_field_offset(start, id64)?, metadata.file_id.as_u64())?;
                output.write_bytes(
                    record_field_offset(start, id128)?,
                    &metadata.file_id.to_file_id_128(),
                )?;
            }
        }
    }
    let offset = field_offset(start, layout.name_offset)?;
    match name {
        DirectoryWireName::Projected(name) => write_utf16(buffer, offset, name.utf16()),
        DirectoryWireName::Scanned(name) => {
            let text = core::str::from_utf8(name.bytes())
                .map_err(|_| DriverError::InternalInvariantViolation)?;
            write_scanned_name_units(buffer, offset, name_bytes, text)
        }
    }
}

/// Clears a record before individual fields are written.
/// # Errors
///
/// Returns an error when the target record range falls outside `buffer`.
pub(super) fn clear_record(buffer: &mut [u8], start: usize, length: usize) -> DriverResult<()> {
    let record = mutable_bytes(buffer, start, length)?;
    record.fill(0);
    Ok(())
}

/// Borrows just the initialized alias for matching or wire output. ShortName
/// already guarantees a nonempty ASCII DOS component; copy_utf16 counts bytes.
/// # Errors
/// Rejects a length outside the fixed short-name field.
pub(super) fn short_name_units(
    alias: crate::short_name::ShortName,
    storage: &mut [u16; 12],
) -> DriverResult<&[u16]> {
    let bytes = alias.copy_utf16(storage);
    storage
        .get(..usize::from(bytes / 2))
        .ok_or(DriverError::InvalidWindowsMetadata)
}

/// Writes UTF-16 code units as Windows little-endian bytes.
/// # Errors
///
/// Returns an error when the UTF-16 output range overflows or extends beyond `buffer`.
pub(super) fn write_utf16(buffer: &mut [u8], offset: usize, units: &[u16]) -> DriverResult<()> {
    let mut cursor = offset;
    for unit in units {
        LittleEndianOutput::new(buffer).write_u16(wire_offset(cursor), *unit)?;
        cursor = cursor.checked_add(2).ok_or(DriverError::InvalidParameter)?;
    }
    Ok(())
}

/// Returns a checked mutable byte range.
/// # Errors
///
/// Returns an error when `offset..offset + length` overflows or is outside `buffer`.
fn mutable_bytes(buffer: &mut [u8], offset: usize, length: usize) -> DriverResult<&mut [u8]> {
    wire_range(offset, length)?
        .write_to(buffer)
        .map_err(|_| DriverError::BufferOverflow)
}

/// Builds a wire offset after the caller has checked domain arithmetic.
pub(super) const fn wire_offset(offset: usize) -> WireOffset {
    WireOffset::new(offset)
}

/// Builds a checked wire byte range from raw FILE_INFORMATION_CLASS fields.
/// # Errors
///
/// Returns an error when a file-information `offset + length` cannot be represented as a wire
/// range.
pub(super) fn wire_range(offset: usize, length: usize) -> DriverResult<WireRange> {
    WireRange::new(wire_offset(offset), WireByteLen::new(length))
}

/// Computes an absolute field offset from a record start.
/// # Errors
///
/// Returns an error when the raw directory-record `start + offset` overflows.
pub(super) fn field_offset(start: usize, offset: usize) -> DriverResult<usize> {
    start
        .checked_add(offset)
        .ok_or(DriverError::InvalidParameter)
}

/// Computes an absolute directory record field offset for wire output.
/// # Errors
///
/// Returns an error when the directory-record field offset cannot be represented as a wire offset.
pub(super) fn record_field_offset(start: usize, offset: usize) -> DriverResult<WireOffset> {
    field_offset(start, offset).map(wire_offset)
}

/// Returns the byte count for UTF-16 code units.
/// # Errors
///
/// Returns an error when a file-information UTF-16 code-unit count cannot be doubled without
/// overflow.
pub(super) fn utf16_byte_len(units: &[u16]) -> DriverResult<usize> {
    units
        .len()
        .checked_mul(core::mem::size_of::<u16>())
        .ok_or(DriverError::InvalidParameter)
}

/// Aligns a directory record size to an eight-byte boundary.
/// # Errors
///
/// Returns an error when the padding addition or aligned-size multiplication overflows.
pub(super) fn align_to_eight(value: usize) -> DriverResult<usize> {
    let adjustment = DIRECTORY_ENTRY_ALIGNMENT
        .checked_sub(1)
        .ok_or(DriverError::InvalidParameter)?;
    let adjusted = value
        .checked_add(adjustment)
        .ok_or(DriverError::InvalidParameter)?;
    let units = adjusted
        .checked_div(DIRECTORY_ENTRY_ALIGNMENT)
        .ok_or(DriverError::InvalidParameter)?;
    units
        .checked_mul(DIRECTORY_ENTRY_ALIGNMENT)
        .ok_or(DriverError::InvalidParameter)
}

/// Converts an unsigned byte count to a signed Windows large-integer payload.
/// # Errors
///
/// Returns an error when a file-information byte count exceeds the signed LARGE_INTEGER range.
pub(super) fn signed_i64(value: u64) -> DriverResult<i64> {
    i64::try_from(value).map_err(|_| DriverError::InvalidParameter)
}

/// Converts an ext4 timestamp to a Windows time QuadPart.
#[expect(
    unsafe_code,
    reason = "LARGE_INTEGER exposes its signed payload through the generated WDK union field"
)]
pub(super) fn windows_time_quad(timestamp: Ext4Timestamp) -> i64 {
    let time = windows_time(timestamp);
    unsafe {
        // SAFETY: `QuadPart` is the active LARGE_INTEGER representation used
        // by this driver for Windows time values.
        time.QuadPart
    }
}
/// Packs names without requesting any Windows metadata.
/// # Errors
/// Returns a name-length or output-range error.
fn pack_name_record(
    buffer: &mut [u8],
    start: usize,
    file_index: u32,
    name: &WindowsName,
) -> DriverResult<()> {
    let name_bytes = utf16_byte_len(name.utf16())?;
    let layout =
        DirectoryRecordLayout::from_name_bytes(DirectoryInformationClass::Names, name_bytes)?;
    let offset = pack_name_header(buffer, start, file_index, layout, name_bytes)?;
    write_utf16(buffer, offset, name.utf16())
}

/// Clears the exact names-only record and writes its common fixed fields.
/// # Errors
/// Returns a name-length or output-range error.
fn pack_name_header(
    buffer: &mut [u8],
    start: usize,
    file_index: u32,
    layout: DirectoryRecordLayout,
    name_bytes: usize,
) -> DriverResult<usize> {
    clear_record(buffer, start, layout.unpadded_size)?;
    LittleEndianOutput::new(buffer).write_u32(
        record_field_offset(start, DIRECTORY_FILE_INDEX_OFFSET)?,
        file_index,
    )?;
    LittleEndianOutput::new(buffer).write_u32(
        record_field_offset(start, NAMES_INFORMATION_FILE_NAME_LENGTH_OFFSET)?,
        u32::try_from(name_bytes).map_err(|_| DriverError::InvalidParameter)?,
    )?;
    field_offset(start, layout.name_offset)
}

/// Streams an admitted name directly into its exact private UTF-16 field.
/// # Errors
/// Returns a name-length, output-range, or inconsistent unit-count error.
fn pack_scanned_name_record(
    buffer: &mut [u8],
    start: usize,
    file_index: u32,
    layout: DirectoryRecordLayout,
    name_bytes: usize,
    text: &str,
) -> DriverResult<()> {
    let offset = pack_name_header(buffer, start, file_index, layout, name_bytes)?;
    write_scanned_name_units(buffer, offset, name_bytes, text)
}

/// Encodes every admitted UTF-16 unit into its exact private name range.
/// # Errors
/// Returns an output-range or inconsistent unit-count error.
fn write_scanned_name_units(
    buffer: &mut [u8],
    offset: usize,
    name_bytes: usize,
    text: &str,
) -> DriverResult<()> {
    let (units, remainder) = mutable_bytes(buffer, offset, name_bytes)?.as_chunks_mut::<2>();
    let mut encoded = text.encode_utf16();
    for unit in units {
        *unit = encoded
            .next()
            .ok_or(DriverError::InternalInvariantViolation)?
            .to_le_bytes();
    }
    if !remainder.is_empty() || encoded.next().is_some() {
        return Err(DriverError::InternalInvariantViolation);
    }
    Ok(())
}

/// Packing progress belongs to the admitted request, including across metadata I/O.
#[derive(Debug)]
pub(crate) struct DirectoryQuery {
    /// Exact directory retained by the enumeration handle.
    directory: DirectoryNodeId,
    /// Retains the handle-selected expression independently of later IRP captures.
    pattern: Shared<DirectoryPattern>,
    /// Requested Windows wire layout.
    class: DirectoryInformationClass,
    /// Caller capacity retained through deferred copy.
    length: IrpBufferLength,
    /// Stops packing immediately after the first match for a single-entry request.
    emission: DirectoryEntryEmission,
    /// Completion semantics and publication authority for this scan.
    kind: DirectoryScanKind,
    /// Private progress; publishing it requires successful output copy.
    cursor: DirectoryCursor,
    /// Output grown only for admitted matches and kept private through publication.
    packed: DriverVec<u8>,
    /// Aligned start of the next complete record.
    written: usize,
    /// Valid output prefix, excluding final alignment padding.
    information: usize,
    /// Last complete record whose forward link may be updated.
    previous: Option<usize>,
}

/// A matching record whose alias and output capacity belong to one committed entry observation.
#[derive(Debug)]
pub(crate) struct DirectoryRecord {
    /// Alias from the same committed entry observation, if it remains visible.
    short_name: Option<crate::short_name::ShortName>,
    /// Validated identity and opaque continuation for this reserved record.
    entry: ext4_core::ScannedDirectoryEntry,
    /// Owned projection needed for matching; metadata match-all uses the admitted entry name.
    name: Option<WindowsName>,
    /// Capacity-checked layout selected before metadata I/O.
    layout: DirectoryRecordLayout,
    /// Partial leading record reports overflow and does not consume the entry.
    extent: DirectoryRecordExtent,
}

/// Filtering either consumes a skipped name, reserves one record, or leaves it for the next call.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "the reserved record carries an inline cursor without allocating on each name match"
)]
pub(crate) enum DirectorySelection {
    /// The name does not match or cannot be represented on Windows.
    Skip,
    /// Matching and output capacity are admitted for serialization.
    Record(DirectoryRecord),
    /// No further complete record fits; the entry remains unpublished.
    Full,
}

/// Consumes a candidate only when it is unrepresentable or fails the search expression.
/// # Errors
/// Propagates projection and matching failures without consuming the candidate.
fn select_directory_name(
    candidate: DriverResult<WindowsName>,
    short_name: Option<crate::short_name::ShortName>,
    pattern: &DirectoryPattern,
    cursor: &mut DirectoryCursor,
    next: &DirectoryCursor,
) -> DriverResult<Option<WindowsName>> {
    match candidate {
        Ok(name) => {
            // Match-all admits this projected name without consulting its alias.
            if matches!(pattern, DirectoryPattern::All) {
                return Ok(Some(name));
            }
            let alias_matches = match short_name {
                Some(alias) => {
                    let mut storage = [0_u16; 12];
                    pattern.matches_alias_units(short_name_units(alias, &mut storage)?)?
                }
                None => false,
            };
            if pattern.matches(&name)? || alias_matches {
                return Ok(Some(name));
            }
        }
        Err(DriverError::InvalidName) => {}
        Err(error) => return Err(error),
    }
    *cursor = *next;
    Ok(None)
}

/// Whether a new expression needs the directory's comparison before traversal.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "the prepared query moves directly into the request allocation without a per-query box"
)]
pub(crate) enum DirectoryQueryStart {
    /// The published expression can be used immediately.
    Prepared(DirectoryQuery),
    /// A new expression requires the directory's current comparison policy.
    ComparisonRequired {
        /// Directory where the scan runs.
        directory: DirectoryNodeId,
        /// Completion semantics of the scan selecting the new expression.
        kind: DirectoryScanKind,
    },
}

/// Grows private staging before packing a record, without publishing earlier matches.
/// # Errors
/// Returns an allocation or record-serialization failure before publication.
fn pack_staged_directory_record(
    packed: &mut DriverVec<u8>,
    start: usize,
    capacity: usize,
    emission: DirectoryEntryEmission,
    extent: DirectoryRecordExtent,
    layout: DirectoryRecordLayout,
    pack: impl FnOnce(&mut [u8], usize) -> DriverResult<()>,
) -> DriverResult<()> {
    const INITIAL_MULTIPLE_BYTES: usize = 4096;
    if matches!(emission, DirectoryEntryEmission::Multiple)
        && matches!(extent, DirectoryRecordExtent::Complete)
    {
        // Admission and the final copy both exclude the last record's alignment padding.
        let required = start
            .checked_add(layout.unpadded_size)
            .ok_or(DriverError::InvalidParameter)?;
        if required > capacity {
            return Err(DriverError::InternalInvariantViolation);
        }
        if packed.len() < required {
            let staging = packed
                .len()
                .checked_mul(2)
                .unwrap_or(capacity)
                .max(INITIAL_MULTIPLE_BYTES)
                .max(required)
                .min(capacity);
            // Preserve prior links and zero every new gap before the next entry is written.
            packed.try_resize_copy(staging, 0)?;
        }
    } else if packed.is_empty() {
        // A leading prefix still needs a complete private record for the bounded final copy.
        *packed = DriverVec::try_zeroed(layout.unpadded_size)?;
    }
    pack(packed.as_mut_slice(), start)
}

impl DirectoryQuery {
    /// Selects the request's search using the continuation published by the last stateful query.
    /// # Errors
    /// Returns invalid handle, allocation, or shared-lease exhaustion errors.
    pub(crate) fn start(mut request: PendingIrpLease<'_>) -> DriverResult<DirectoryQueryStart> {
        let query = request.prepared_query_directory()?;
        let stack = query.stack();
        let expression_supplied = matches!(query.pattern(), PreparedDirectoryPattern::Name(_));
        let (plan, directory) = request.with_active(|active| {
            let file_object = active.current_stack()?.file_object()?;
            let opened = OpenedDirectory::decode(file_object)?;
            OpenedObject::decode(file_object)?.require_linked()?;
            let plan = opened
                .search()
                .plan(stack.cursor_position(), expression_supplied)?;
            Ok::<_, DriverError>((plan, opened.id()))
        })?;
        match plan {
            DirectoryScanPlan::Reuse { pattern, cursor } => {
                Ok(DirectoryQueryStart::Prepared(Self::new(
                    stack,
                    directory,
                    pattern,
                    cursor,
                    DirectoryScanKind::Established,
                )))
            }
            DirectoryScanPlan::Select(kind) => {
                Ok(DirectoryQueryStart::ComparisonRequired { directory, kind })
            }
        }
    }

    /// Prepares a new expression under the observed directory and FILE_OBJECT comparison policy.
    /// # Errors
    /// Returns invalid handle or pattern, or allocation failure.
    pub(crate) fn capture(
        mut request: PendingIrpLease<'_>,
        directory: DirectoryNodeId,
        comparison: crate::metadata::DirectoryNameComparison,
        kind: DirectoryScanKind,
    ) -> DriverResult<Self> {
        let requested = request.with_active(|active| {
            let file = active.current_stack()?.file_object()?;
            Ok::<_, DriverError>(if file.flags() & wdk_sys::FO_OPENED_CASE_SENSITIVE != 0 {
                NameCase::Exact
            } else {
                NameCase::Insensitive
            })
        })?;
        let query = request.prepared_query_directory()?;
        let pattern = Shared::try_new(DirectoryPattern::from_prepared(
            query.pattern(),
            comparison.select(requested),
        )?)?;
        Ok(Self::new(
            query.stack(),
            directory,
            pattern,
            DirectoryCursor::start(),
            kind,
        ))
    }

    /// Preserves the chosen search state without allocating output before a match.
    fn new(
        stack: crate::irp::QueryDirectoryStack,
        directory: DirectoryNodeId,
        pattern: Shared<DirectoryPattern>,
        cursor: DirectoryCursor,
        kind: DirectoryScanKind,
    ) -> Self {
        Self {
            directory,
            pattern,
            class: stack.information_class(),
            length: stack.length(),
            emission: stack.entry_emission(),
            kind,
            cursor,
            packed: DriverVec::new(),
            written: 0,
            information: 0,
            previous: None,
        }
    }

    /// Starts a fresh core walk from this request's private continuation.
    pub(crate) const fn cursor(&self) -> DirectoryCursor {
        self.cursor
    }
    /// Names-only wire records require no timestamps, attributes, or reparse metadata.
    pub(crate) fn needs_metadata(&self) -> bool {
        !matches!(self.class, DirectoryInformationClass::Names)
            || !matches!(self.pattern.get(), DirectoryPattern::All)
    }

    /// Packs a match-all names-only row without retaining a projected name across the scan.
    /// The caller has selected the synchronous path because metadata is not needed.
    /// # Errors
    /// Returns name validation, output capacity, or serialization failures.
    pub(crate) fn append_match_all_name(
        &mut self,
        entry: &ext4_core::ScannedDirectoryEntry,
    ) -> DriverResult<bool> {
        let (text, units) = match WindowsName::ext4_text(entry.entry().name()) {
            Ok(view) => view,
            Err(DriverError::InvalidName) => {
                self.cursor = *entry.next_cursor();
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        let name_bytes = units
            .checked_mul(core::mem::size_of::<u16>())
            .ok_or(DriverError::InvalidParameter)?;
        let layout =
            DirectoryRecordLayout::from_name_bytes(DirectoryInformationClass::Names, name_bytes)?;
        let Some(extent) = layout.admit(
            self.written,
            self.length.as_usize(),
            self.previous.is_none(),
        )?
        else {
            return Ok(true);
        };
        let file_index = directory_file_index(entry.ordinal());
        self.append_reserved(layout, extent, entry.next_cursor(), |buffer, start| {
            pack_scanned_name_record(buffer, start, file_index, layout, name_bytes, text)
        })
    }

    /// Directory identity for entry-bound alias projection in the same read epoch.
    pub(crate) const fn directory(&self) -> DirectoryNodeId {
        self.directory
    }

    /// Applies long-name and alias matching before admitting a wire record's capacity.
    /// # Errors
    /// Returns name projection, search expression, or output capacity errors.
    pub(crate) fn select(
        &mut self,
        entry: ext4_core::ScannedDirectoryEntry,
        short_name: Option<crate::short_name::ShortName>,
    ) -> DriverResult<DirectorySelection> {
        let (name, layout) = if self.class != DirectoryInformationClass::Names
            && matches!(self.pattern.get(), DirectoryPattern::All)
        {
            let units = match WindowsName::ext4_text(entry.entry().name()) {
                Ok((_, units)) => units,
                Err(DriverError::InvalidName) => {
                    self.cursor = *entry.next_cursor();
                    return Ok(DirectorySelection::Skip);
                }
                Err(error) => return Err(error),
            };
            let name_bytes = units
                .checked_mul(core::mem::size_of::<u16>())
                .ok_or(DriverError::InvalidParameter)?;
            (
                None,
                DirectoryRecordLayout::from_name_bytes(self.class, name_bytes)?,
            )
        } else {
            let Some(name) = select_directory_name(
                WindowsName::from_ext4(entry.entry().name()),
                short_name,
                self.pattern.get(),
                &mut self.cursor,
                entry.next_cursor(),
            )?
            else {
                return Ok(DirectorySelection::Skip);
            };
            let layout = DirectoryRecordLayout::new(self.class, &name)?;
            (Some(name), layout)
        };
        let Some(extent) = layout.admit(
            self.written,
            self.length.as_usize(),
            self.previous.is_none(),
        )?
        else {
            return Ok(DirectorySelection::Full);
        };
        Ok(DirectorySelection::Record(DirectoryRecord {
            short_name,
            entry,
            name,
            layout,
            extent,
        }))
    }

    /// Serializes a name-only record or a special inode already observed during traversal.
    /// # Errors
    /// Returns record layout or output range failures.
    pub(crate) fn append_observed(
        &mut self,
        record: DirectoryRecord,
        source: crate::metadata::AttributeSource,
    ) -> DriverResult<bool> {
        let metadata = match (self.class, record.entry.entry().target()) {
            (DirectoryInformationClass::Names, _) => None,
            (_, ext4_core::DirectoryEntryTarget::Special(inode)) => Some(DirectoryMetadata {
                file: DirectoryFileMetadata::from_special(inode, source),
                ea_size: 0,
                short_name: None,
            }),
            (_, ext4_core::DirectoryEntryTarget::Node(_)) => {
                return Err(DriverError::InternalInvariantViolation);
            }
        };
        self.append(record, metadata)
    }
    /// Serializes a reserved record whose traversal dependencies remain validated.
    /// # Errors
    /// Returns record layout or metadata serialization failures.
    pub(crate) fn append_metadata(
        &mut self,
        record: DirectoryRecord,
        metadata: WindowsNodeMetadata,
        ea_size: u32,
    ) -> DriverResult<bool> {
        let short_name = record.short_name;
        self.append(
            record,
            if matches!(self.class, DirectoryInformationClass::Names) {
                None
            } else {
                Some(DirectoryMetadata {
                    file: FileMetadata::from(metadata).into(),
                    ea_size,
                    short_name,
                })
            },
        )
    }

    /// Selects EA observation only when this wire class uses the byte-charge field.
    pub(crate) fn needs_ea_size(&self, metadata: WindowsNodeMetadata) -> bool {
        self.class.ea_size_offset().is_some()
            && (self.class.reparse_tag_offset().is_some()
                || metadata.reparse_point() == WindowsReparsePoint::None)
    }

    /// Commits one packed record locally. A partial leading record preserves its cursor.
    /// # Errors
    /// Returns allocation, arithmetic, or output serialization errors before publication.
    fn append(
        &mut self,
        record: DirectoryRecord,
        metadata: Option<DirectoryMetadata>,
    ) -> DriverResult<bool> {
        let file_index = directory_file_index(record.entry.ordinal());
        let class = self.class;
        let pack = |buffer: &mut [u8], start| match metadata {
            Some(metadata) => pack_directory_record(
                buffer,
                start,
                class,
                file_index,
                record.name.as_ref().map_or(
                    DirectoryWireName::Scanned(record.entry.entry().name()),
                    DirectoryWireName::Projected,
                ),
                metadata,
                record.layout,
            ),
            None => pack_name_record(
                buffer,
                start,
                file_index,
                record
                    .name
                    .as_ref()
                    .ok_or(DriverError::InternalInvariantViolation)?,
            ),
        };
        self.append_reserved(
            record.layout,
            record.extent,
            record.entry.next_cursor(),
            pack,
        )
    }

    /// Applies the same private staging and cursor rules to an admitted record.
    /// # Errors
    /// Returns allocation, arithmetic, or output serialization errors before publication.
    fn append_reserved(
        &mut self,
        layout: DirectoryRecordLayout,
        extent: DirectoryRecordExtent,
        next: &DirectoryCursor,
        pack: impl FnOnce(&mut [u8], usize) -> DriverResult<()>,
    ) -> DriverResult<bool> {
        pack_staged_directory_record(
            &mut self.packed,
            self.written,
            self.length.as_usize(),
            self.emission,
            extent,
            layout,
            pack,
        )?;
        if let DirectoryRecordExtent::Prefix(length) = extent {
            self.information = length;
            return Ok(true);
        }
        if let Some(previous) = self.previous {
            let offset = self
                .written
                .checked_sub(previous)
                .ok_or(DriverError::InvalidParameter)?;
            LittleEndianOutput::new(self.packed.as_mut_slice()).write_u32(
                record_field_offset(previous, DIRECTORY_NEXT_ENTRY_OFFSET)?,
                u32::try_from(offset).map_err(|_| DriverError::InvalidParameter)?,
            )?;
        }
        self.previous = Some(self.written);
        self.information = self
            .written
            .checked_add(layout.unpadded_size)
            .ok_or(DriverError::InvalidParameter)?;
        self.written = self
            .written
            .checked_add(layout.padded_size)
            .ok_or(DriverError::InvalidParameter)?;
        self.cursor = *next;
        Ok(matches!(self.emission, DirectoryEntryEmission::Single))
    }

    /// Copies first, then publishes the opaque cursor while the handle lane remains exclusive.
    /// # Errors
    /// Returns copy failure without publishing progress, or invalid handle/output errors.
    pub(crate) fn finish(
        self,
        mut request: PendingIrpLease<'_>,
        exhausted: Option<DirectoryCursor>,
    ) -> DriverResult<IrpCompletion> {
        let partial = self.information != 0 && self.previous.is_none();
        let completion = if partial {
            IrpCompletion::buffer_overflow(self.information)?
        } else if self.information != 0 || exhausted.is_none() {
            IrpCompletion::from_usize(self.information)?
        } else {
            IrpCompletion::from_error(self.kind.empty_error())
        };
        request.with_active(|active| {
            let cursor = exhausted.unwrap_or(self.cursor);
            if self.information == 0 {
                let opened = OpenedDirectory::decode(active.current_stack()?.file_object()?)?;
                return opened
                    .search()
                    .finish(self.kind, self.pattern, cursor, || Ok(()));
            }
            let (mut output, file_object) =
                active.requestor_output_with_file_object(self.length)?;
            let opened = OpenedDirectory::decode(file_object)?;
            opened.search().finish(self.kind, self.pattern, cursor, || {
                output.copy_from(
                    0,
                    self.packed
                        .as_slice()
                        .get(..self.information)
                        .ok_or(DriverError::InternalInvariantViolation)?,
                )
            })
        })?;
        Ok(completion)
    }
}
