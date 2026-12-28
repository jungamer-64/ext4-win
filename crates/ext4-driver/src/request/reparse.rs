//! Reparse-point FSCTL packing and xattr-backed mutation.

use crate::irp::{IrpCompletion, PendingIrpLease};
use crate::kernel::status::{DriverError, DriverResult};
use crate::memory::DriverVec;
use crate::metadata::WindowsSymlinkReparsePoint;
use crate::state::{OpenedLocation, OpenedObject};
use crate::wire::{LittleEndianInput, LittleEndianOutput, WireByteLen, WireOffset, WireRange};
use ext4_core::{CommittedReadPass, NodeId, SymlinkNodeId, SymlinkTarget};

use super::DriverMutationPass;

/// Reparse buffer header before the tag-specific payload.
const REPARSE_DATA_BUFFER_HEADER_SIZE: usize = 8;
/// GUID-bearing reparse buffer header before the tag-specific payload.
const REPARSE_GUID_DATA_BUFFER_HEADER_SIZE: usize =
    core::mem::offset_of!(wdk_sys::REPARSE_GUID_DATA_BUFFER, GenericReparseBuffer);
/// Tag bit reserved for Microsoft-owned reparse tags.
const MICROSOFT_REPARSE_TAG_BIT: u32 = 0x8000_0000;
/// SymbolicLinkReparseBuffer header before `PathBuffer`.
const SYMLINK_REPARSE_BUFFER_HEADER_SIZE: usize = 12;
/// Offset of `PathBuffer` inside `REPARSE_DATA_BUFFER`.
const SYMLINK_PATH_BUFFER_OFFSET: usize =
    REPARSE_DATA_BUFFER_HEADER_SIZE + SYMLINK_REPARSE_BUFFER_HEADER_SIZE;
/// Maximum byte size accepted by Windows for one complete reparse data buffer.
const MAXIMUM_REPARSE_DATA_BUFFER_SIZE: usize = 16 * 1024;
/// Maximum target length when substitute and print names share one UTF-16 path region.
const MAXIMUM_SYMLINK_PATH_CODE_UNITS: usize =
    (MAXIMUM_REPARSE_DATA_BUFFER_SIZE - SYMLINK_PATH_BUFFER_OFFSET) / core::mem::size_of::<u16>();
/// Minimum output capacity for a partial `FSCTL_GET_REPARSE_POINT` response.
///
/// The partial-return threshold uses the GUID-capable structure size even for a Microsoft tag.
const MINIMUM_REPARSE_QUERY_OUTPUT_SIZE: usize =
    core::mem::size_of::<wdk_sys::REPARSE_GUID_DATA_BUFFER>();

/// Reparse metadata attached to one ext4 node without forcing its target into Windows wire form.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum NodeSymlinkReparsePoint {
    /// Symbolic-link metadata stored in the driver's private Windows xattr.
    WindowsSymlink(WindowsSymlinkReparsePoint),
    /// A native ext4 symbolic-link inode whose target is loaded only when redirection is required.
    NativeSymlink(SymlinkNodeId),
}

impl NodeSymlinkReparsePoint {
    /// Loads the reparse classification for `node` without converting its target to UTF-16.
    /// # Errors
    ///
    /// Returns an error when driver-owned Windows reparse metadata is malformed or cannot be read.
    pub(crate) fn load(
        read: &mut impl CommittedReadPass,
        node: NodeId,
    ) -> DriverResult<Option<Self>> {
        match node {
            NodeId::Symlink(symlink) => Ok(Some(Self::NativeSymlink(symlink))),
            NodeId::File(_) | NodeId::Directory(_) => {
                Ok(crate::metadata::read_symlink(read, node)?.map(Self::WindowsSymlink))
            }
        }
    }

    /// Converts this classified node into the owned symbolic-link data shared by create redirects
    /// and `FSCTL_GET_REPARSE_POINT`.
    /// # Errors
    ///
    /// Returns an error when a native target cannot be read, the target is not UTF-8, allocation
    /// fails, or the resulting Windows reparse buffer would exceed 16 KiB.
    pub(crate) fn into_symlink_data(
        self,
        read: &mut impl CommittedReadPass,
    ) -> DriverResult<SymlinkReparseData> {
        match self {
            Self::WindowsSymlink(reparse_point) => {
                SymlinkReparseData::from_windows_reparse_point(&reparse_point)
            }
            Self::NativeSymlink(symlink) => {
                let target = read.read_symlink(symlink)?;
                SymlinkReparseData::from_native_ext4_target(target.as_slice())
            }
        }
    }
}

/// Owned Windows symbolic-link target ready for either reparse wire boundary.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct SymlinkReparseData {
    /// Target shared by the substitute and print name fields.
    path: DriverVec<u16>,
    /// Whether the symbolic-link target is relative to its containing directory.
    relative: bool,
}

/// Byte length of the create path suffix that Windows has not yet parsed.
///
/// Construction from UTF-16 keeps the wire unit and its `u16` representability out of create
/// request code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct UnparsedPathLength(u16);

impl UnparsedPathLength {
    /// No unparsed UTF-16 suffix remains.
    pub(crate) const ZERO: Self = Self(0);

    /// Creates a checked byte length from an unparsed UTF-16 path suffix.
    /// # Errors
    ///
    /// Returns an error when twice the code-unit count cannot be represented by the Windows
    /// `USHORT` field.
    pub(crate) fn from_utf16_suffix(suffix: &[u16]) -> DriverResult<Self> {
        let bytes = utf16_byte_len(suffix)?;
        Ok(Self(
            u16::try_from(bytes).map_err(|_| DriverError::InvalidParameter)?,
        ))
    }

    /// Returns the validated byte length only at the wire encoder boundary.
    const fn wire_value(self) -> u16 {
        self.0
    }
}

/// `FSCTL_GET_REPARSE_POINT` result selected by the caller's output capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReparseQueryOutput {
    /// The complete reparse buffer of this byte length was written.
    Complete(usize),
    /// Only this many leading bytes of the complete reparse buffer were written.
    Truncated(usize),
    /// The output cannot hold the fixed reparse structure; no data was written.
    TooSmall {
        /// Complete reparse buffer byte length.
        required: usize,
    },
}

/// Derived symbolic-link wire lengths used by all output modes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SymlinkReparseLayout {
    /// Byte length of one UTF-16 target copy.
    path_bytes: u16,
    /// Tag-specific byte length written to `ReparseDataLength`.
    reparse_data_length: u16,
    /// Complete `REPARSE_DATA_BUFFER` byte length.
    total_length: usize,
}

/// Creates a wire offset from a reparse-buffer byte position.
const fn wire_offset(offset: usize) -> WireOffset {
    WireOffset::new(offset)
}

/// Creates a checked reparse-buffer range.
/// # Errors
///
/// Returns an error when `offset + length` cannot be represented as a reparse-buffer wire range.
fn wire_range(offset: usize, length: usize) -> DriverResult<WireRange> {
    WireRange::new(wire_offset(offset), WireByteLen::new(length))
}

/// Handles `FSCTL_GET_REPARSE_POINT` for a driver-owned or native symlink reparse point.
/// # Errors
///
/// Propagates handle, reparse lookup, target conversion and output encoding errors. A short
/// buffer yields an overflow completion for a copied prefix, or a too-small completion with
/// the required length if even the minimum does not fit.
pub(crate) fn get_reparse_point(
    mut request: PendingIrpLease<'_>,
    read: &mut impl CommittedReadPass,
) -> DriverResult<IrpCompletion> {
    let (length, node) = {
        request.with_active(|active| {
            let current = active.current_stack()?;
            let file_object = current.file_object()?;
            let stack = current.file_system_control()?;
            let opened = OpenedObject::decode(file_object)?;
            opened.require_linked()?;
            let node = opened.node();
            Ok::<_, DriverError>((stack.output_buffer_length(), node))
        })?
    };
    let data = load_node_reparse_data(read, node)?;
    let output = request.with_active(|active| {
        let output = active.buffered_output(length)?;
        data.pack_fsctl(output)
    })?;
    match output {
        ReparseQueryOutput::Complete(written) => IrpCompletion::from_usize(written),
        ReparseQueryOutput::Truncated(written) => IrpCompletion::buffer_overflow(written),
        ReparseQueryOutput::TooSmall { required } => IrpCompletion::buffer_too_small(required),
    }
}

/// Existing-tag predicate evaluated against the same epoch as the new xattr.
#[derive(Clone, Copy, Debug)]
enum ExistingTag {
    /// Ordinary set has no compare condition.
    Any,
    /// Exact tag, with zero representing absence.
    Exact(u32),
    /// An absent point also satisfies this nonexclusive update.
    TagOrNone(u32),
}

impl ExistingTag {
    /// Separates the fixed extension from the independently validated reparse body.
    /// # Errors
    /// Rejects short headers, unknown flags, reserved data and invalid third-party identities.
    fn parse(input: &[u8]) -> DriverResult<(Self, &[u8])> {
        let (prefix, body) = input
            .split_at_checked(32)
            .ok_or(DriverError::InvalidReparseData)?;
        let reader = LittleEndianInput::new(prefix);
        let flags = reader.read_u32(wire_offset(0))?;
        let tag = reader.read_u32(wire_offset(4))?;
        if reader.read_u64(wire_offset(24))? != 0 || flags > 1 {
            return Err(DriverError::InvalidParameter);
        }
        if tag == 1 {
            return Err(DriverError::ReparseTagInvalid);
        }
        if tag != 0
            && tag & MICROSOFT_REPARSE_TAG_BIT == 0
            && reader.read_u64(wire_offset(8))? == 0
            && reader.read_u64(wire_offset(16))? == 0
        {
            return Err(DriverError::InvalidReparseData);
        }
        Ok((
            if flags == 1 {
                Self::TagOrNone(tag)
            } else {
                Self::Exact(tag)
            },
            body,
        ))
    }

    /// Only Microsoft symlinks can be resident, so no third-party GUID can match.
    /// # Errors
    /// A stale compare condition fails before any xattr mutation.
    fn check(self, present: bool) -> DriverResult<()> {
        let current = if present {
            wdk_sys::IO_REPARSE_TAG_SYMLINK
        } else {
            0
        };
        match self {
            Self::Any => Ok(()),
            Self::TagOrNone(_) if !present => Ok(()),
            Self::Exact(tag) | Self::TagOrNone(tag) if tag == current => Ok(()),
            _ => Err(DriverError::ReparseTagMismatch),
        }
    }
}

/// Stages Windows symlink metadata for `FSCTL_SET_REPARSE_POINT` or its extended form.
/// # Errors
///
/// Rejects invalid input, unsupported nodes and handles with neither the required data-write
/// right nor attribute-write access. Propagates container, tag, EA and xattr staging failures.
pub(crate) fn set_reparse_point(
    mut request: PendingIrpLease<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
) -> DriverResult<IrpCompletion> {
    let (reparse_point, node, expected) = {
        request.with_active(|active| {
            let current = active.current_stack()?;
            let file_object = current.file_object()?;
            let stack = current.file_system_control()?;
            let input = active.buffered_input(stack.input_buffer_length())?;
            let (expected, body) =
                if stack.fs_control_code() == crate::irp::FsControlCode::SetReparsePointEx {
                    ExistingTag::parse(input)?
                } else {
                    (ExistingTag::Any, input)
                };
            let reparse_point = ReparseInput::new(body)?.into_symlink()?;
            let opened = OpenedObject::decode(file_object)?;
            opened.require_reparse_write_access()?;
            opened.require_linked()?;
            let node = opened.node();
            validate_mutable_reparse_node(&opened.location(), node)?;
            Ok::<_, DriverError>((reparse_point, node, expected))
        })?
    };
    set_node_reparse_point(mutation, node, reparse_point, expected)?;
    Ok(IrpCompletion::EMPTY)
}

/// Stages removal of driver-owned reparse metadata for `FSCTL_DELETE_REPARSE_POINT`.
/// # Errors
///
/// Rejects malformed requests, unsupported nodes or missing write authority. Missing reparse
/// metadata and a mismatched tag are distinct from a failed xattr read or staged removal.
pub(crate) fn delete_reparse_point(
    mut request: PendingIrpLease<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
) -> DriverResult<IrpCompletion> {
    let (tag, node) = {
        request.with_active(|active| {
            let current = active.current_stack()?;
            let file_object = current.file_object()?;
            let stack = current.file_system_control()?;
            let input = active.buffered_input(stack.input_buffer_length())?;
            let tag = parse_delete_reparse_buffer(input)?;
            let opened = OpenedObject::decode(file_object)?;
            opened.require_reparse_write_access()?;
            opened.require_linked()?;
            let node = opened.node();
            validate_mutable_reparse_node(&opened.location(), node)?;
            Ok::<_, DriverError>((tag, node))
        })?
    };
    delete_node_reparse_point(mutation, node, tag)?;
    Ok(IrpCompletion::EMPTY)
}

/// Reparse tag named by an `FSCTL_DELETE_REPARSE_POINT` request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DeletedReparseTag {
    /// The only tag this driver stores.
    Symlink,
    /// A valid tag that no driver-owned reparse point can carry.
    Foreign,
}

/// Loads the symlink target and converts it to reparse data before sizing the caller's output.
/// # Errors
///
/// Returns `NotAReparsePoint` if neither representation is present. Propagates metadata,
/// target read and conversion failures.
fn load_node_reparse_data(
    read: &mut impl CommittedReadPass,
    node: NodeId,
) -> DriverResult<SymlinkReparseData> {
    let reparse_point =
        NodeSymlinkReparsePoint::load(read, node)?.ok_or(DriverError::NotAReparsePoint)?;
    reparse_point.into_symlink_data(read)
}

/// Validates that an opened object can carry driver-owned Windows reparse metadata.
/// # Errors
///
/// Returns an error when the opened object is the volume root or a native symbolic link.
fn validate_mutable_reparse_node(location: &OpenedLocation, node: NodeId) -> DriverResult<()> {
    if matches!(location, OpenedLocation::Root) {
        return Err(DriverError::NotSupported);
    }
    match node {
        NodeId::File(_) | NodeId::Directory(_) => Ok(()),
        NodeId::Symlink(_) => Err(DriverError::NotSupported),
    }
}

/// Checks the mutation view and stages the Windows symlink xattr.
/// # Errors
///
/// Rejects a nonempty file (`InvalidReparseData`), a nonempty directory (`DirectoryNotEmpty`)
/// or a native symlink. The existing tag must satisfy the request; a first reparse point also
/// requires a node without Windows EAs. Metadata reads and xattr staging can fail.
fn set_node_reparse_point(
    transaction: &mut DriverMutationPass<'_, '_, '_>,
    node: NodeId,
    reparse_point: WindowsSymlinkReparsePoint,
    expected: ExistingTag,
) -> DriverResult<()> {
    match node {
        NodeId::File(file) => {
            if transaction
                .staged_node_metadata(NodeId::File(file))?
                .size()
                .bytes()
                != 0
            {
                return Err(DriverError::InvalidReparseData);
            }
        }
        NodeId::Directory(directory) => {
            let mut reader =
                ext4_core::DirectoryReader::new(directory, ext4_core::DirectoryScanCursor::start());
            while let Some(entry) = transaction.next_directory_entry(&mut reader)? {
                if !matches!(entry.entry().name().bytes(), b"." | b"..") {
                    return Err(DriverError::from(ext4_core::Error::DirectoryNotEmpty));
                }
            }
        }
        NodeId::Symlink(_) => return Err(DriverError::NotSupported),
    }
    let existing = crate::metadata::read_symlink(transaction, node)?.is_some();
    expected.check(existing)?;
    if !existing && crate::request::ea::has_eas(transaction, node)? {
        return Err(DriverError::EasNotSupported);
    }
    let node = transaction.node(node)?;
    reparse_point.store(transaction, node)?;
    Ok(())
}

/// Stages removal of Windows reparse metadata from a validated regular file or directory.
/// # Errors
///
/// Returns not-a-reparse-point when the node has no driver-owned reparse metadata, tag mismatch
/// when `tag` differs from the stored symbolic-link tag, or the xattr mutation failure.
fn delete_node_reparse_point(
    transaction: &mut DriverMutationPass<'_, '_, '_>,
    node: NodeId,
    tag: DeletedReparseTag,
) -> DriverResult<()> {
    if tag == DeletedReparseTag::Foreign {
        return Err(
            if crate::metadata::read_symlink(transaction, node)?.is_some() {
                DriverError::ReparseTagMismatch
            } else {
                DriverError::NotAReparsePoint
            },
        );
    }
    let node = transaction.node(node)?;
    if WindowsSymlinkReparsePoint::remove(transaction, node)?.is_none() {
        return Err(DriverError::NotAReparsePoint);
    }
    Ok(())
}

impl SymlinkReparseData {
    /// Converts driver-owned Windows xattr metadata without changing its target path syntax.
    /// # Errors
    ///
    /// Returns an error when the target is not UTF-8, allocation fails, or the symbolic-link
    /// reparse buffer would exceed 16 KiB.
    fn from_windows_reparse_point(
        reparse_point: &WindowsSymlinkReparsePoint,
    ) -> DriverResult<Self> {
        let target = reparse_point.target().bytes();
        let target = core::str::from_utf8(target).map_err(|_| DriverError::NotSupported)?;
        Self::from_windows_path_characters(
            target.chars(),
            target.len(),
            reparse_point.is_relative(),
        )
    }

    /// Converts a native ext4 target into Windows path syntax before encoding it as UTF-16.
    /// # Errors
    ///
    /// Returns an error when the target is not UTF-8, one of its component characters cannot be
    /// represented by the Windows namespace, allocation fails, or the symbolic-link reparse
    /// buffer would exceed 16 KiB.
    fn from_native_ext4_target(target: &[u8]) -> DriverResult<Self> {
        let target = core::str::from_utf8(target).map_err(|_| DriverError::NotSupported)?;
        if target
            .chars()
            .any(native_symlink_character_is_unrepresentable_on_windows)
        {
            return Err(DriverError::NotSupported);
        }
        let mut previous_was_separator = false;
        Self::from_windows_path_characters(
            target.chars().filter_map(|character| {
                if character != '/' {
                    previous_was_separator = false;
                    return Some(character);
                }
                if previous_was_separator {
                    return None;
                }
                previous_was_separator = true;
                Some('\\')
            }),
            target.len(),
            // Every native ext4 target stays on the mounted volume. A leading POSIX `/` becomes
            // Windows root-relative syntax, which is still a relative symbolic-link form.
            true,
        )
    }

    /// Builds owned reparse data from a character stream already expressed in Windows syntax.
    /// # Errors
    ///
    /// Returns an error when allocation fails or the symbolic-link reparse buffer would exceed
    /// 16 KiB.
    fn from_windows_path_characters(
        characters: impl Iterator<Item = char>,
        capacity_hint: usize,
        relative: bool,
    ) -> DriverResult<Self> {
        let capacity = core::cmp::min(capacity_hint, MAXIMUM_SYMLINK_PATH_CODE_UNITS);
        let mut path = DriverVec::try_with_capacity(capacity)?;
        for character in characters {
            let mut encoded = [0_u16; 2];
            for unit in character.encode_utf16(&mut encoded).iter().copied() {
                if path.len() == MAXIMUM_SYMLINK_PATH_CODE_UNITS {
                    return Err(DriverError::NotSupported);
                }
                path.try_push(unit)?;
            }
        }
        let data = Self { path, relative };
        let _layout = data.layout()?;
        Ok(data)
    }

    /// Returns the complete byte length required by either output representation.
    /// # Errors
    ///
    /// Returns an error when a derived length overflows its Windows wire field or the complete
    /// reparse buffer would exceed 16 KiB.
    pub(crate) fn required_length(&self) -> DriverResult<usize> {
        Ok(self.layout()?.total_length)
    }

    /// Packs an `FSCTL_GET_REPARSE_POINT` response with the reserved header field cleared.
    ///
    /// An undersized output receives a prefix only if it can hold the GUID-capable structure.
    /// The prefix retains the full `ReparseDataLength`. A smaller output is left unchanged.
    /// # Errors
    ///
    /// Returns an error when a derived length or header range is not representable.
    pub(crate) fn pack_fsctl(&self, output: &mut [u8]) -> DriverResult<ReparseQueryOutput> {
        let layout = self.layout()?;
        let required = layout.total_length;
        if output.len() >= required {
            return self
                .pack(UnparsedPathLength::ZERO, output)
                .map(ReparseQueryOutput::Complete);
        }
        if output.len() < MINIMUM_REPARSE_QUERY_OUTPUT_SIZE {
            return Ok(ReparseQueryOutput::TooSmall { required });
        }
        let written = output.len();
        let (header, tail) = output
            .split_at_mut_checked(SYMLINK_PATH_BUFFER_OFFSET)
            .ok_or(DriverError::InternalInvariantViolation)?;
        self.pack_header(
            layout,
            UnparsedPathLength::ZERO,
            &mut LittleEndianOutput::new(header),
        )?;
        for (byte, value) in tail.iter_mut().zip(
            self.path
                .as_slice()
                .iter()
                .flat_map(|unit| unit.to_le_bytes()),
        ) {
            *byte = value;
        }
        Ok(ReparseQueryOutput::Truncated(written))
    }

    /// Packs a create redirect carrying the checked byte length of the unparsed UTF-16 suffix.
    /// # Errors
    ///
    /// Returns an error when a derived length is not representable or `output` is too small.
    pub(crate) fn pack_create_redirect(
        &self,
        unparsed_path_length: UnparsedPathLength,
        output: &mut [u8],
    ) -> DriverResult<usize> {
        self.pack(unparsed_path_length, output)
    }

    /// Computes every derived wire length from the single owned UTF-16 target.
    /// # Errors
    ///
    /// Returns an error when a derived length overflows its Windows wire field or the complete
    /// reparse buffer would exceed 16 KiB.
    fn layout(&self) -> DriverResult<SymlinkReparseLayout> {
        let path_bytes = utf16_byte_len(self.path.as_slice())?;
        let reparse_data_length = SYMLINK_REPARSE_BUFFER_HEADER_SIZE
            .checked_add(path_bytes)
            .ok_or(DriverError::InvalidParameter)?;
        let total_length = REPARSE_DATA_BUFFER_HEADER_SIZE
            .checked_add(reparse_data_length)
            .ok_or(DriverError::InvalidParameter)?;
        if total_length > MAXIMUM_REPARSE_DATA_BUFFER_SIZE {
            return Err(DriverError::NotSupported);
        }
        Ok(SymlinkReparseLayout {
            path_bytes: u16::try_from(path_bytes).map_err(|_| DriverError::NotSupported)?,
            reparse_data_length: u16::try_from(reparse_data_length)
                .map_err(|_| DriverError::NotSupported)?,
            total_length,
        })
    }

    /// Writes the common symbolic-link layout with one already-validated reserved-field value.
    /// # Errors
    ///
    /// Returns an error when a derived length is not representable or `output` is too small.
    fn pack(
        &self,
        unparsed_path_length: UnparsedPathLength,
        output: &mut [u8],
    ) -> DriverResult<usize> {
        let layout = self.layout()?;
        if output.len() < layout.total_length {
            return Err(DriverError::BufferTooSmall);
        }
        let mut output = LittleEndianOutput::new(output);
        self.pack_header(layout, unparsed_path_length, &mut output)?;
        write_utf16(
            &mut output,
            SYMLINK_PATH_BUFFER_OFFSET,
            self.path.as_slice(),
        )?;
        Ok(layout.total_length)
    }

    /// Writes the fixed fields of a complete or truncated symbolic-link record.
    /// # Errors
    /// Returns an error if an output field does not fit.
    fn pack_header(
        &self,
        layout: SymlinkReparseLayout,
        unparsed_path_length: UnparsedPathLength,
        output: &mut LittleEndianOutput<'_>,
    ) -> DriverResult<()> {
        let flags = if self.relative {
            wdk_sys::SYMLINK_FLAG_RELATIVE
        } else {
            0
        };

        output.write_u32(wire_offset(0), wdk_sys::IO_REPARSE_TAG_SYMLINK)?;
        output.write_u16(wire_offset(4), layout.reparse_data_length)?;
        output.write_u16(wire_offset(6), unparsed_path_length.wire_value())?;
        output.write_u16(wire_offset(8), 0)?;
        output.write_u16(wire_offset(10), layout.path_bytes)?;
        output.write_u16(wire_offset(12), 0)?;
        output.write_u16(wire_offset(14), layout.path_bytes)?;
        output.write_u32(wire_offset(16), flags)
    }
}

/// Windows-validated reparse snapshot; tag and ext4 target meaning are separate admission.
struct ReparseInput<'a> {
    /// Buffered I/O Manager input retained for validation and interpretation together.
    bytes: &'a [u8],
}
impl<'a> ReparseInput<'a> {
    /// Validates the buffered reparse record once before interpreting its tag and payload.
    ///
    /// # Errors
    /// Returns the exact FsRtl validation failure before filesystem mutation.
    fn new(bytes: &'a [u8]) -> DriverResult<Self> {
        crate::kernel::input_validation::reparse(bytes)?;
        Ok(Self { bytes })
    }
    /// Decodes the substitute name from UTF-16 into the stored UTF-8 target and preserves
    /// whether the symbolic link is relative.
    ///
    /// # Errors
    /// Rejects other tags, unsupported flags, invalid path ranges or UTF-16, targets that do
    /// not satisfy the symlink contract, and allocation failures.
    fn into_symlink(self) -> DriverResult<WindowsSymlinkReparsePoint> {
        let input = LittleEndianInput::new(self.bytes);
        if input.read_u32(wire_offset(0))? != wdk_sys::IO_REPARSE_TAG_SYMLINK {
            return Err(DriverError::ReparseTagNotHandled);
        }
        let flags = input.read_u32(wire_offset(16))?;
        if flags & !wdk_sys::SYMLINK_FLAG_RELATIVE != 0 {
            return Err(DriverError::NotSupported);
        }
        let offset = usize::from(input.read_u16(wire_offset(8))?);
        let length = usize::from(input.read_u16(wire_offset(10))?);
        let start = SYMLINK_PATH_BUFFER_OFFSET
            .checked_add(offset)
            .ok_or(DriverError::InvalidReparseData)?;
        let units = reparse_path_units(input, wire_range(start, length)?)?;
        let target = utf16_to_utf8_bytes(units.as_slice())?;
        Ok(WindowsSymlinkReparsePoint::new(
            SymlinkTarget::new(target.as_slice())?,
            flags & wdk_sys::SYMLINK_FLAG_RELATIVE != 0,
        ))
    }
}

/// Parses the exact header accepted by `FSCTL_DELETE_REPARSE_POINT`.
///
/// The input is either a `REPARSE_DATA_BUFFER` or a `REPARSE_GUID_DATA_BUFFER` header with an
/// empty payload; a non-Microsoft tag requires the GUID-bearing form.
/// # Errors
///
/// Returns invalid reparse data for any other length or a nonempty payload, or an invalid tag for
/// the two reserved tag values.
fn parse_delete_reparse_buffer(input: &[u8]) -> DriverResult<DeletedReparseTag> {
    let guid_header = match input.len() {
        REPARSE_DATA_BUFFER_HEADER_SIZE => false,
        REPARSE_GUID_DATA_BUFFER_HEADER_SIZE => true,
        _ => return Err(DriverError::InvalidReparseData),
    };
    let input = LittleEndianInput::new(input);
    if input.read_u16(wire_offset(4))? != 0 {
        return Err(DriverError::InvalidReparseData);
    }
    let tag = input.read_u32(wire_offset(0))?;
    if matches!(
        tag,
        wdk_sys::IO_REPARSE_TAG_RESERVED_ZERO | wdk_sys::IO_REPARSE_TAG_RESERVED_ONE
    ) {
        return Err(DriverError::ReparseTagInvalid);
    }
    if tag & MICROSOFT_REPARSE_TAG_BIT == 0 && !guid_header {
        return Err(DriverError::InvalidReparseData);
    }
    Ok(if tag == wdk_sys::IO_REPARSE_TAG_SYMLINK {
        DeletedReparseTag::Symlink
    } else {
        DeletedReparseTag::Foreign
    })
}

/// Reads UTF-16 units from a validated symbolic-link path range.
/// # Errors
///
/// Returns an error when the range cannot be read or allocation fails.
fn reparse_path_units(
    input: LittleEndianInput<'_>,
    range: WireRange,
) -> DriverResult<DriverVec<u16>> {
    let bytes = input.range(range)?;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(DriverError::InvalidParameter);
    }
    let mut units = DriverVec::try_with_capacity(chunks.len())?;
    for chunk in chunks {
        units
            .push_reserved_owned(u16::from_le_bytes(*chunk))
            .map_err(|error| error.into_parts().0)?;
    }
    Ok(units)
}

/// Converts UTF-16 units into UTF-8 bytes without using infallible string allocation.
/// # Errors
///
/// Returns an error when the UTF-16 input is malformed or allocation fails.
fn utf16_to_utf8_bytes(units: &[u16]) -> DriverResult<DriverVec<u8>> {
    let capacity = units
        .len()
        .checked_mul(3)
        .ok_or(DriverError::InvalidParameter)?;
    let mut bytes = DriverVec::try_with_capacity(capacity)?;
    for decoded in char::decode_utf16(units.iter().copied()) {
        let character = decoded.map_err(|_| DriverError::InvalidParameter)?;
        let mut encoded = [0_u8; 4];
        bytes.try_extend_from_copy_slice(character.encode_utf8(&mut encoded).as_bytes())?;
    }
    Ok(bytes)
}

/// Returns the byte count for UTF-16 code units.
/// # Errors
///
/// Returns an error when the code-unit count cannot be doubled without overflow.
fn utf16_byte_len(units: &[u16]) -> DriverResult<usize> {
    units
        .len()
        .checked_mul(core::mem::size_of::<u16>())
        .ok_or(DriverError::InvalidParameter)
}

/// Returns whether one native ext4 path character cannot be represented losslessly in a Windows
/// path component.
const fn native_symlink_character_is_unrepresentable_on_windows(character: char) -> bool {
    matches!(
        character,
        '\0'..='\u{1F}' | '"' | '*' | ':' | '<' | '>' | '?' | '\\' | '|'
    )
}

/// Writes UTF-16 code units into the reparse path buffer.
/// # Errors
///
/// Returns an error when a UTF-16 code-unit offset overflows or falls outside the output buffer.
fn write_utf16(
    output: &mut LittleEndianOutput<'_>,
    offset: usize,
    units: &[u16],
) -> DriverResult<()> {
    for (index, unit) in units.iter().enumerate() {
        let unit_offset = index
            .checked_mul(core::mem::size_of::<u16>())
            .and_then(|byte_offset| offset.checked_add(byte_offset))
            .ok_or(DriverError::InvalidParameter)?;
        output.write_u16(wire_offset(unit_offset), *unit)?;
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use crate::kernel::status::DriverError;
    use crate::metadata::WindowsSymlinkReparsePoint;
    use crate::wire::{LittleEndianInput, LittleEndianOutput};
    use ext4_core::SymlinkTarget;

    use super::{
        DeletedReparseTag, MAXIMUM_REPARSE_DATA_BUFFER_SIZE, MAXIMUM_SYMLINK_PATH_CODE_UNITS,
        REPARSE_GUID_DATA_BUFFER_HEADER_SIZE, ReparseInput, ReparseQueryOutput,
        SYMLINK_PATH_BUFFER_OFFSET, SymlinkReparseData, UnparsedPathLength,
        parse_delete_reparse_buffer, wire_offset,
    };

    /// Interprets prepared snapshots without substituting for FsRtl format validation.
    /// # Errors
    /// Returns unsupported tag, flags, target or allocation failure.
    fn decode_symlink_fixture(input: &[u8]) -> super::DriverResult<WindowsSymlinkReparsePoint> {
        ReparseInput { bytes: input }.into_symlink()
    }

    /// Builds Windows-xattr symbolic-link test data through its production conversion path.
    /// # Errors
    ///
    /// Returns an error when the target is not valid xattr metadata or cannot be represented.
    fn windows_symlink_data(
        target: &[u8],
        relative: bool,
    ) -> Result<SymlinkReparseData, DriverError> {
        let reparse_point = WindowsSymlinkReparsePoint::new(SymlinkTarget::new(target)?, relative);
        SymlinkReparseData::from_windows_reparse_point(&reparse_point)
    }

    /// Builds and packs Windows-xattr symbolic-link test data through the production FSCTL path.
    /// # Errors
    ///
    /// Returns an error when the test target or output buffer is not representable.
    fn pack_fsctl_target(
        target: &[u8],
        relative: bool,
        output: &mut [u8],
    ) -> Result<ReparseQueryOutput, DriverError> {
        windows_symlink_data(target, relative)?.pack_fsctl(output)
    }

    #[test]
    fn packs_relative_symlink_reparse_buffer() {
        let mut output = vec![0; 128];
        const WRITTEN_LENGTH: usize = 36;
        const REPARSE_DATA_LENGTH: u16 = 28;

        assert_eq!(
            pack_fsctl_target(br"dir\file", true, output.as_mut_slice()),
            Ok(ReparseQueryOutput::Complete(WRITTEN_LENGTH))
        );
        assert_eq!(
            LittleEndianInput::new(output.as_slice()).read_u32(wire_offset(0)),
            Ok(wdk_sys::IO_REPARSE_TAG_SYMLINK)
        );
        let output = LittleEndianInput::new(output.as_slice());
        assert_eq!(output.read_u16(wire_offset(4)), Ok(REPARSE_DATA_LENGTH));
        assert_eq!(output.read_u16(wire_offset(6)), Ok(0));
        assert_eq!(output.read_u16(wire_offset(8)), Ok(0));
        assert_eq!(output.read_u16(wire_offset(10)), Ok(16));
        assert_eq!(output.read_u16(wire_offset(12)), Ok(0));
        assert_eq!(output.read_u16(wire_offset(14)), Ok(16));
        assert_eq!(
            output.read_u32(wire_offset(16)),
            Ok(wdk_sys::SYMLINK_FLAG_RELATIVE)
        );
        assert_eq!(
            output.read_u16(wire_offset(SYMLINK_PATH_BUFFER_OFFSET)),
            Ok(u16::from(b'd'))
        );
    }

    #[test]
    fn packs_absolute_symlink_without_relative_flag() {
        let mut output = vec![0; 128];
        const WRITTEN_LENGTH: usize = 46;

        assert_eq!(
            pack_fsctl_target(br"\??\C:\target", false, output.as_mut_slice()),
            Ok(ReparseQueryOutput::Complete(WRITTEN_LENGTH))
        );
        assert_eq!(
            LittleEndianInput::new(output.as_slice()).read_u32(wire_offset(16)),
            Ok(0)
        );
    }

    #[test]
    fn native_relative_target_uses_windows_separators_on_wire() {
        let data = SymlinkReparseData::from_native_ext4_target(b"dir/file");
        assert!(data.is_ok());
        let Ok(data) = data else {
            return;
        };
        let mut output = vec![0; 128];
        assert_eq!(
            data.pack_fsctl(output.as_mut_slice()),
            Ok(ReparseQueryOutput::Complete(36))
        );
        assert_eq!(
            LittleEndianInput::new(output.as_slice()).read_u32(wire_offset(16)),
            Ok(wdk_sys::SYMLINK_FLAG_RELATIVE)
        );

        let parsed = decode_symlink_fixture(output.as_slice());
        assert!(parsed.is_ok());
        let Ok(parsed) = parsed else {
            return;
        };
        assert_eq!(parsed.target().bytes(), br"dir\file");
        assert!(parsed.is_relative());
    }

    #[test]
    fn native_rooted_target_becomes_windows_root_relative() {
        let data = SymlinkReparseData::from_native_ext4_target(b"/dir/file");
        assert!(data.is_ok());
        let Ok(data) = data else {
            return;
        };
        let mut output = vec![0; 128];
        assert_eq!(
            data.pack_fsctl(output.as_mut_slice()),
            Ok(ReparseQueryOutput::Complete(38))
        );
        assert_eq!(
            LittleEndianInput::new(output.as_slice()).read_u32(wire_offset(16)),
            Ok(wdk_sys::SYMLINK_FLAG_RELATIVE)
        );

        let parsed = decode_symlink_fixture(output.as_slice());
        assert!(parsed.is_ok());
        let Ok(parsed) = parsed else {
            return;
        };
        assert_eq!(parsed.target().bytes(), br"\dir\file");
        assert!(parsed.is_relative());
    }

    #[test]
    fn native_target_normalization_collapses_separators_and_rejects_windows_metacharacters() {
        let data = SymlinkReparseData::from_native_ext4_target(b"/dir//child/");
        assert!(data.is_ok());
        let Ok(data) = data else {
            return;
        };
        let mut output = vec![0; 128];
        assert_eq!(
            data.pack_fsctl(output.as_mut_slice()),
            Ok(ReparseQueryOutput::Complete(42))
        );
        let parsed = decode_symlink_fixture(output.as_slice());
        assert!(parsed.is_ok());
        if let Ok(parsed) = parsed {
            assert_eq!(parsed.target().bytes(), br"\dir\child\");
            assert!(parsed.is_relative());
        }

        for target in [
            br"dir\child".as_slice(),
            b"drive:name",
            b"wild?card",
            b"control\x1F",
        ] {
            assert_eq!(
                SymlinkReparseData::from_native_ext4_target(target),
                Err(DriverError::NotSupported)
            );
        }
    }

    #[test]
    fn output_at_27_bytes_reports_required_length_without_data() {
        let mut output = [0xA5; 27];

        assert_eq!(
            pack_fsctl_target(b"target", true, &mut output),
            Ok(ReparseQueryOutput::TooSmall { required: 32 })
        );
        assert_eq!(output, [0xA5; 27]);
    }

    #[test]
    fn output_holding_fixed_structure_receives_complete_response_prefix() {
        let mut complete = vec![0; 32];
        assert_eq!(
            pack_fsctl_target(b"target", true, complete.as_mut_slice()),
            Ok(ReparseQueryOutput::Complete(32))
        );
        for length in [28, 31] {
            let mut output = vec![0; length];
            assert_eq!(
                pack_fsctl_target(b"target", true, output.as_mut_slice()),
                Ok(ReparseQueryOutput::Truncated(length))
            );
            assert_eq!(
                output.as_slice(),
                complete.get(..length).unwrap_or_default()
            );
            assert_eq!(
                LittleEndianInput::new(output.as_slice()).read_u16(wire_offset(4)),
                Ok(24)
            );
        }
    }

    #[test]
    fn long_unicode_symlink_truncation_preserves_the_exact_odd_wire_prefix() {
        let mut target = alloc::string::String::from("dir\\é😀\\");
        target.push_str(&"quarterly-".repeat(18));
        target.push_str("report.txt");
        let data = windows_symlink_data(target.as_bytes(), true);
        assert!(data.is_ok());
        let Ok(data) = data else {
            return;
        };
        let required = data.required_length();
        assert!(required.is_ok());
        let Ok(required) = required else {
            return;
        };
        let mut complete = vec![0xA5; required];
        assert_eq!(
            data.pack_fsctl(&mut complete),
            Ok(ReparseQueryOutput::Complete(required))
        );
        let mut partial = [0xA5; 34];
        let prefix = partial.get_mut(..31);
        assert!(prefix.is_some());
        let Some(prefix) = prefix else {
            return;
        };
        assert_eq!(
            data.pack_fsctl(prefix),
            Ok(ReparseQueryOutput::Truncated(31))
        );
        assert_eq!(partial.get(..31), complete.get(..31));
        assert_eq!(partial.get(30), Some(&0x3D));
        assert_eq!(partial.get(31..), Some([0xA5; 3].as_slice()));
    }

    #[test]
    fn create_redirect_packs_checked_unparsed_utf16_byte_length() {
        let mut output = vec![0; 128];
        let suffix = Vec::from([u16::from(b'n'), u16::from(b'e'), u16::from(b'x')]);
        let unparsed_path_length = UnparsedPathLength::from_utf16_suffix(suffix.as_slice());
        assert_eq!(unparsed_path_length, Ok(UnparsedPathLength(6)));
        let Ok(unparsed_path_length) = unparsed_path_length else {
            return;
        };

        assert_eq!(
            windows_symlink_data(b"target", true).and_then(|data| {
                data.pack_create_redirect(unparsed_path_length, output.as_mut_slice())
            }),
            Ok(32)
        );
        assert_eq!(
            LittleEndianInput::new(output.as_slice()).read_u16(wire_offset(6)),
            Ok(6)
        );
    }

    #[test]
    fn unparsed_path_length_checks_utf16_byte_representation() {
        assert_eq!(
            UnparsedPathLength::from_utf16_suffix(&[]),
            Ok(UnparsedPathLength::ZERO)
        );
        let largest_suffix = vec![0_u16; usize::from(u16::MAX) / 2];
        assert_eq!(
            UnparsedPathLength::from_utf16_suffix(largest_suffix.as_slice()),
            Ok(UnparsedPathLength(u16::MAX - 1))
        );
        let oversized_suffix = vec![0_u16; usize::from(u16::MAX) / 2 + 1];
        assert_eq!(
            UnparsedPathLength::from_utf16_suffix(oversized_suffix.as_slice()),
            Err(DriverError::InvalidParameter)
        );
    }

    #[test]
    fn symbolic_link_output_honors_windows_sixteen_kibibyte_limit() {
        let largest_target = vec![b'a'; MAXIMUM_SYMLINK_PATH_CODE_UNITS];
        let largest = windows_symlink_data(largest_target.as_slice(), true);
        assert!(largest.is_ok());
        let Ok(largest) = largest else {
            return;
        };
        assert_eq!(
            largest.required_length(),
            Ok(MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
        );
        let mut output = vec![0; MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
        assert_eq!(
            largest.pack_fsctl(output.as_mut_slice()),
            Ok(ReparseQueryOutput::Complete(
                MAXIMUM_REPARSE_DATA_BUFFER_SIZE
            ))
        );

        let oversized_target = vec![b'a'; MAXIMUM_SYMLINK_PATH_CODE_UNITS + 1];
        assert_eq!(
            windows_symlink_data(oversized_target.as_slice(), true),
            Err(DriverError::NotSupported)
        );
    }

    #[test]
    fn parses_symlink_reparse_buffer_target_and_relative_flag() {
        let mut input = vec![0; 128];
        let expected = Vec::from(&br"dir\file"[..]);
        assert_eq!(
            pack_fsctl_target(expected.as_slice(), true, input.as_mut_slice()),
            Ok(ReparseQueryOutput::Complete(36))
        );

        let parsed = decode_symlink_fixture(input.as_slice());
        assert!(parsed.is_ok());
        let Ok(parsed) = parsed else {
            return;
        };
        assert_eq!(parsed.target().bytes(), expected.as_slice());
        assert!(parsed.is_relative());
    }

    #[test]
    fn long_unicode_relative_symlink_preserves_substitute_path() {
        let mut target = alloc::string::String::from("reports\\");
        target.push_str(&"quarterly-".repeat(18));
        target.push_str("é😀.txt");
        let mut output = [0_u8; 1024];
        let packed = pack_fsctl_target(target.as_bytes(), true, &mut output);
        assert!(matches!(packed, Ok(ReparseQueryOutput::Complete(_))));
        let Ok(ReparseQueryOutput::Complete(length)) = packed else {
            return;
        };
        let input = output.get(..length);
        assert!(input.is_some());
        let Some(input) = input else {
            return;
        };
        let decoded = decode_symlink_fixture(input);
        assert!(decoded.is_ok());
        let Ok(decoded) = decoded else {
            return;
        };
        assert_eq!(decoded.target().bytes(), target.as_bytes());
        assert!(decoded.is_relative());
    }

    #[test]
    fn symlink_interpretation_rejects_other_tags() {
        let mut input = vec![0; 128];
        assert_eq!(
            pack_fsctl_target(b"target", true, input.as_mut_slice()),
            Ok(ReparseQueryOutput::Complete(32))
        );
        assert_eq!(
            LittleEndianOutput::new(input.as_mut_slice()).write_u32(wire_offset(0), 0),
            Ok(())
        );

        assert_eq!(
            decode_symlink_fixture(input.as_slice()),
            Err(DriverError::ReparseTagNotHandled)
        );
    }

    #[test]
    fn rejects_unsupported_symlink_reparse_flags() {
        let mut input = vec![0; 128];
        assert_eq!(
            pack_fsctl_target(b"target", true, input.as_mut_slice()),
            Ok(ReparseQueryOutput::Complete(32))
        );
        assert_eq!(
            LittleEndianOutput::new(input.as_mut_slice()).write_u32(wire_offset(16), 2),
            Ok(())
        );

        assert_eq!(
            decode_symlink_fixture(input.as_slice()),
            Err(DriverError::NotSupported)
        );
    }

    #[test]
    fn delete_reparse_requires_exact_empty_header() {
        /// Builds an empty-payload delete header of `length` bytes naming `tag`.
        ///
        /// # Panics
        ///
        /// Panics when the fixed tag field cannot be written.
        fn header(length: usize, tag: u32) -> Vec<u8> {
            let mut input = vec![0_u8; length];
            assert_eq!(
                LittleEndianOutput::new(input.as_mut_slice()).write_u32(wire_offset(0), tag),
                Ok(())
            );
            input
        }
        const THIRD_PARTY_TAG: u32 = 0x0000_1234;

        let symlink = header(8, wdk_sys::IO_REPARSE_TAG_SYMLINK);
        assert_eq!(
            parse_delete_reparse_buffer(&symlink),
            Ok(DeletedReparseTag::Symlink)
        );
        assert_eq!(
            parse_delete_reparse_buffer(&header(
                REPARSE_GUID_DATA_BUFFER_HEADER_SIZE,
                THIRD_PARTY_TAG
            )),
            Ok(DeletedReparseTag::Foreign)
        );
        assert_eq!(
            parse_delete_reparse_buffer(&header(8, wdk_sys::IO_REPARSE_TAG_MOUNT_POINT)),
            Ok(DeletedReparseTag::Foreign)
        );

        for length in [7, 9, REPARSE_GUID_DATA_BUFFER_HEADER_SIZE + 1] {
            assert_eq!(
                parse_delete_reparse_buffer(&header(length, wdk_sys::IO_REPARSE_TAG_SYMLINK)),
                Err(DriverError::InvalidReparseData)
            );
        }
        assert_eq!(
            parse_delete_reparse_buffer(&header(8, THIRD_PARTY_TAG)),
            Err(DriverError::InvalidReparseData)
        );

        let mut nonempty_payload = symlink;
        assert_eq!(
            LittleEndianOutput::new(nonempty_payload.as_mut_slice()).write_u16(wire_offset(4), 2),
            Ok(())
        );
        assert_eq!(
            parse_delete_reparse_buffer(&nonempty_payload),
            Err(DriverError::InvalidReparseData)
        );

        for reserved in [
            wdk_sys::IO_REPARSE_TAG_RESERVED_ZERO,
            wdk_sys::IO_REPARSE_TAG_RESERVED_ONE,
        ] {
            assert_eq!(
                parse_delete_reparse_buffer(&header(8, reserved)),
                Err(DriverError::ReparseTagInvalid)
            );
        }
    }
    #[test]
    fn extended_set_checks_tag_or_absence_before_replacement() {
        use super::ExistingTag;
        let check = |bytes: &[u8], present| {
            ExistingTag::parse(bytes).and_then(|(expected, _)| expected.check(present))
        };
        assert!(check(&[0; 31], false).is_err());
        assert_eq!(check(&[0; 40], true), Err(DriverError::ReparseTagMismatch));
        let mut bytes = [0_u8; 40];
        for (out, value) in bytes[4..8]
            .iter_mut()
            .zip(wdk_sys::IO_REPARSE_TAG_SYMLINK.to_le_bytes())
        {
            *out = value;
        }
        assert_eq!(check(&bytes, true), Ok(()));
        assert_eq!(check(&bytes, false), Err(DriverError::ReparseTagMismatch));
        bytes[0] = 1;
        assert_eq!(check(&bytes, false), Ok(()));
        bytes[0] = 2;
        assert!(check(&bytes, true).is_err());
    }
}
