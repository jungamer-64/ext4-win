//! Windows extended-attribute IRP handling.

use crate::irp::{
    ActiveIrp, EaCursorPosition, EaEntryEmission, IrpBufferLength, IrpCompletion, PendingIrpLease,
    PreparedEaSelection, SetEaStack,
};
use crate::kernel::status::{DriverError, DriverResult};
use crate::memory::DriverVec;
use crate::metadata::WindowsSymlinkReparsePoint;
use crate::state::{EaCursor, OpenedObject, PendingChildCreation};
use crate::wire::{LittleEndianInput, LittleEndianOutput, WireByteLen, WireOffset, WireRange};
use ext4_core::{CommittedReadPass, XattrName, XattrNamespace, XattrValue};

use super::DriverMutationPass;

/// One atomic Windows EA set; names are payload bytes, independent of xattr naming limits.
const EA_XATTR_NAME: &[u8] = b"ext4win.eas";
/// Bytes before `EaName` in `FILE_FULL_EA_INFORMATION`.
const FILE_FULL_EA_NAME_OFFSET: usize = 8;
/// Bytes before `EaName` in `FILE_GET_EA_INFORMATION`.
const FILE_GET_EA_NAME_OFFSET: usize = 5;
/// EA records are DWORD-aligned when another record follows.
const EA_RECORD_ALIGNMENT: usize = 4;

/// Returns the Windows EA byte charge, excluding alignment between query output records.
/// # Errors
///
/// Returns the persisted EA decoding failure or a size that cannot fit `FILE_EA_INFORMATION`.
pub(crate) fn information_size(
    read: &mut impl CommittedReadPass,
    node: ext4_core::NodeId,
) -> DriverResult<u32> {
    information_size_from_xattrs(&read.read_xattrs(node)?)
}

/// Windows charges one list header and packed attributes without `NextEntryOffset` or padding.
/// Only records in the persisted Windows EA set contribute to this charge.
/// # Errors
///
/// Rejects malformed stored Windows EA names/values or a charge exceeding its 32-bit wire domain.
pub(crate) fn information_size_from_xattrs(xattrs: &ext4_core::XattrSet) -> DriverResult<u32> {
    let entries = stored_eas(xattrs)?;
    let mut payload = 0_usize;
    for entry in entries.iter() {
        let packed = full_ea_record_length(entry.name.len(), entry.value.len())?
            .checked_sub(4)
            .ok_or(DriverError::InternalInvariantViolation)?;
        payload = payload
            .checked_add(packed)
            .ok_or(DriverError::InvalidBufferSize)?;
    }
    let size = if payload == 0 {
        0
    } else {
        payload
            .checked_add(4)
            .ok_or(DriverError::InvalidBufferSize)?
    };
    u32::try_from(size).map_err(|_| DriverError::InvalidBufferSize)
}

/// Creates a wire offset from an EA record-relative byte position.
const fn wire_offset(offset: usize) -> WireOffset {
    WireOffset::new(offset)
}

/// Creates a checked wire range from an EA record-relative byte position.
/// # Errors
///
/// Returns an error when `offset + length` cannot be represented as an EA wire range.
fn wire_range(offset: usize, length: usize) -> DriverResult<WireRange> {
    WireRange::new(wire_offset(offset), WireByteLen::new(length))
}

/// Combines the captured EA query with the opened object's cursor, then selects and
/// publishes the fitting records.
/// # Errors
///
/// Rejects an invalid opened object or missing query capture. Selection, reading the
/// stored list, packing the reply and copying the result can also fail.
pub(crate) fn query(
    mut request_irp: PendingIrpLease<'_>,
    read: &mut impl CommittedReadPass,
) -> DriverResult<IrpCompletion> {
    let (node, current_cursor) = request_irp.with_active(|active| {
        let opened = OpenedObject::decode(active.current_stack()?.file_object()?)?;
        Ok::<_, DriverError>((opened.node(), opened.ea_cursor()))
    })?;
    let prepared = request_irp.prepared_query_ea()?;
    let stack = prepared.stack();
    let prepared_selection = prepared.selection();
    let entry_emission = stack.entry_emission();
    let selection = requested_eas(
        prepared_selection,
        stack.cursor_position(),
        current_cursor,
        entry_emission,
    )?;
    let request = QueryEaRequest {
        request: request_irp,
        length: stack.length(),
        entry_emission,
        selection,
        node,
    };
    query_ea(request, read)
}

/// Decodes the active set-EA request and stages its changes to the Windows EA xattr.
/// # Errors
///
/// Propagates stack, opened-object and input-list errors. Reparse policy can reject
/// the edit; decoding and replacing the stored set can also fail.
pub(crate) fn set(
    mut request_irp: PendingIrpLease<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
) -> DriverResult<IrpCompletion> {
    let request = SetEaRequest::decode(&mut request_irp)?;
    set_ea(request, mutation)
}

/// Decoded query-EA request.
struct QueryEaRequest<'a> {
    /// Pending IRP lease receiving output after the ext4 operation completes.
    request: PendingIrpLease<'a>,
    /// Caller output buffer length.
    length: IrpBufferLength,
    /// EA entry emission cardinality.
    entry_emission: EaEntryEmission,
    /// Owned EA selection decoded before the operation can suspend.
    selection: WindowsEaSelection,
    /// ext4 node selected by the opened FILE_OBJECT.
    node: crate::request::OpenedInode<'a>,
}

/// Decoded set-EA request.
struct SetEaRequest {
    /// Parsed EA records owned independently of the IRP input buffer.
    entries: DriverVec<WindowsEaRecord>,
    /// ext4 node selected by the opened FILE_OBJECT.
    node: ext4_core::NodeId,
}

impl SetEaRequest {
    /// Decodes a set-EA request.
    /// # Errors
    ///
    /// Propagates stack and opened-file failures, along with errors mapping, copying or
    /// decoding the caller's EA list.
    fn decode(request: &mut PendingIrpLease<'_>) -> Result<Self, DriverError> {
        let (entries, node) = request.with_active(|active| {
            let current = active.current_stack()?;
            let file_object = current.file_object()?;
            let stack = current.set_ea()?;
            let opened_file = OpenedObject::decode(file_object)?;
            Ok::<_, DriverError>((parse_set_ea_entries(active, stack)?, opened_file.node()))
        })?;
        Ok(Self { entries, node })
    }
}

/// Parsed create-time EA list.
#[derive(Debug)]
pub(crate) struct CreateEa {
    /// Parsed FILE_FULL_EA_INFORMATION records.
    entries: DriverVec<WindowsEaRecord>,
}

impl CreateEa {
    /// Decodes the create-time EA buffer.
    /// # Errors
    ///
    /// Returns an error when the create EA buffer is unavailable or malformed.
    pub(crate) fn decode(target: &ActiveIrp<'_>, length: IrpBufferLength) -> DriverResult<Self> {
        if length.is_empty() {
            return Ok(Self {
                entries: DriverVec::new(),
            });
        }
        let input = target.buffered_input(length)?;
        let changes = FullEaList::new(input)?.decode()?;
        Ok(Self {
            entries: update_eas(DriverVec::new(), changes)?,
        })
    }

    /// Replaces the Windows EA set atomically with this create-time list.
    /// # Errors
    /// A nonempty list on a reparse point returns `EasNotSupported`. Propagates reparse
    /// lookup, storage encoding and xattr mutation failures.
    pub(crate) fn replace_existing(
        &self,
        node: ext4_core::NodeId,
        mutation: &mut DriverMutationPass<'_, '_, '_>,
    ) -> DriverResult<()> {
        if !self.entries.is_empty() {
            reject_reparse_point(mutation, node)?;
        }
        store_eas(mutation, node, self.entries.as_slice())
    }

    /// Rejects creation of a required-EA file for a caller that cannot interpret EAs.
    /// # Errors
    /// Returns access denied when the resulting set requires EA knowledge.
    pub(crate) fn authorize_knowledge(&self, no_ea_knowledge: bool) -> DriverResult<()> {
        authorize_knowledge(self.entries.as_slice(), no_ea_knowledge)
    }

    /// Returns whether this create supplied no extended attributes.
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Encodes a nonempty create-time list as one `user.ext4win.eas` value. Individual
    /// Windows EA names remain inside that value. An empty list leaves the child unchanged.
    /// # Errors
    ///
    /// Propagates size, encoding and allocation failures, invalid storage key or value, and
    /// failure to stage the pending child's xattr.
    pub(crate) fn apply_to_pending_child(
        self,
        creation: &mut PendingChildCreation,
        mutation: &mut DriverMutationPass<'_, '_, '_>,
    ) -> DriverResult<()> {
        if self.entries.is_empty() {
            return Ok(());
        }
        let encoded = encode_owned_ea_bytes(self.entries.as_slice())?;
        drop(self);
        creation.set_xattr(
            mutation,
            ea_storage_name()?,
            XattrValue::from_owned(encoded)?,
        )
    }
}

/// Validated Windows EA name.
#[derive(Debug, Eq, PartialEq)]
struct WindowsEaName {
    /// Windows EA name bytes.
    bytes: DriverVec<u8>,
}

impl WindowsEaName {
    /// Validates a Windows EA name and uppercases its owned copy.
    /// # Errors
    ///
    /// Rejects empty names, prohibited bytes or more than 254 bytes. Allocating the copy
    /// can fail after validation.
    fn new(name: &[u8]) -> DriverResult<Self> {
        Self::validate(name)?;
        let mut bytes = DriverVec::try_copied_from_slice(name)?;
        crate::kernel::name_expression::uppercase_ea(bytes.as_mut_slice());
        Ok(Self { bytes })
    }

    /// Checks stored or caller EA name bytes without copying their payload.
    /// # Errors
    /// Returns invalid-EA-name for prohibited bytes or a wire-length overflow.
    fn validate(name: &[u8]) -> DriverResult<()> {
        if name.is_empty()
            || name.iter().any(|byte| {
                *byte < 0x20
                    || matches!(
                        *byte,
                        b'\\'
                            | b'/'
                            | b':'
                            | b'*'
                            | b'?'
                            | b'"'
                            | b'<'
                            | b'>'
                            | b'|'
                            | b','
                            | b'+'
                            | b'='
                            | b'['
                            | b']'
                            | b';'
                    )
            })
        {
            return Err(DriverError::InvalidEaName);
        }
        if name.len() >= usize::from(u8::MAX) {
            return Err(DriverError::InvalidEaName);
        }
        Ok(())
    }

    /// Returns name bytes for Windows and xattr encoding.
    fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Returns the name length.
    fn len(&self) -> usize {
        self.bytes.len()
    }
}

/// Validated Windows EA value.
#[derive(Debug, Eq, PartialEq)]
struct WindowsEaValue {
    /// Windows EA value bytes.
    bytes: DriverVec<u8>,
}

impl WindowsEaValue {
    /// Stores a Windows EA value representable by FILE_FULL_EA_INFORMATION.
    /// # Errors
    ///
    /// Returns `EaTooLarge` when the length exceeds `u16`, or a storage error if the bytes
    /// cannot be copied.
    fn new(value: &[u8]) -> DriverResult<Self> {
        Self::validate(value)?;
        Ok(Self {
            bytes: DriverVec::try_copied_from_slice(value)?,
        })
    }

    /// Validates borrowed EA value bytes without copying them for size-only queries.
    /// # Errors
    /// Returns EA-too-large when the Windows value-length field cannot represent this payload.
    fn validate(value: &[u8]) -> DriverResult<()> {
        u16::try_from(value.len()).map_err(|_| DriverError::EaTooLarge)?;
        Ok(())
    }

    /// Returns value bytes.
    fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Returns whether this value removes the EA.
    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Returns the value length.
    fn len(&self) -> usize {
        self.bytes.len()
    }
}

/// Windows EA entry after parsing or before packing.
#[derive(Debug, Eq, PartialEq)]
struct WindowsEaRecord {
    /// Whether an opener must understand this EA to interpret the file.
    required: bool,
    /// Windows EA name.
    name: WindowsEaName,
    /// Windows EA value.
    value: WindowsEaValue,
}

impl WindowsEaRecord {
    /// Creates a flagless Windows EA record.
    fn new(name: WindowsEaName, value: WindowsEaValue) -> Self {
        Self {
            name,
            value,
            required: false,
        }
    }

    /// Creates a Windows EA record from wire fields.
    /// # Errors
    ///
    /// Returns an error when the record has unsupported flags or invalid EA name/value fields.
    fn from_wire(flags: u8, name: &[u8], value: &[u8]) -> DriverResult<Self> {
        if flags != 0 && flags != 0x80 {
            return Err(DriverError::InvalidEaName);
        }
        Ok(Self {
            name: WindowsEaName::new(name)?,
            value: WindowsEaValue::new(value)?,
            required: flags == 0x80,
        })
    }
}

/// Query-EA name selection.
#[derive(Debug, Eq, PartialEq)]
enum WindowsEaSelection {
    /// Enumerate persisted EAs from one FILE_OBJECT cursor transition.
    Enumerate {
        /// Zero-based first entry.
        cursor: EaCursor,
        /// Reason this starting point was selected.
        origin: EaEnumerationOrigin,
    },
    /// Return only the requested names.
    Names(DriverVec<WindowsEaName>),
}

/// Semantic origin of an EA enumeration starting point.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EaEnumerationOrigin {
    /// Existing FILE_OBJECT continuation.
    Current,
    /// Explicit restart at the beginning.
    Restart,
    /// Caller supplied a one-based index.
    Index,
}

/// Returns the largest fitting prefix of the selected EAs. A missing requested name
/// produces an empty value. Enumeration advances its cursor only after the copy succeeds.
/// # Errors
///
/// Propagates snapshot, selection, packing and output failures. If no record fits, returns
/// `BufferTooSmall`; a short multi-entry prefix instead completes with buffer overflow.
fn query_ea(
    mut request: QueryEaRequest<'_>,
    read: &mut impl CommittedReadPass,
) -> DriverResult<IrpCompletion> {
    let xattrs = read.read_xattrs(request.node)?;
    let entries = stored_eas(&xattrs)?;
    let (entries, start, cursor) = match request.selection {
        WindowsEaSelection::Names(names) => (collect_named_query_entries(entries, names)?, 0, None),
        WindowsEaSelection::Enumerate { cursor, origin } => {
            let start = validate_enumeration_start(entries.len(), cursor, origin)?;
            (entries, start, Some(cursor))
        }
    };
    let remaining = entries
        .as_slice()
        .get(start..)
        .ok_or(DriverError::InternalInvariantViolation)?;
    if remaining.is_empty() {
        return Err(DriverError::NoEasOnFile);
    }
    let maximum_entries = if matches!(request.entry_emission, EaEntryEmission::Single) {
        1
    } else {
        remaining.len()
    };
    let emitted = fitting_full_ea_prefix(
        remaining
            .get(..maximum_entries)
            .ok_or(DriverError::InternalInvariantViolation)?,
        request.length.as_usize(),
    )?;
    if emitted == 0 {
        return Err(DriverError::BufferTooSmall);
    }
    let output_entries = remaining
        .get(..emitted)
        .ok_or(DriverError::InternalInvariantViolation)?;
    let length = request.length;
    let required = packed_full_ea_length(output_entries)?;
    let packed;
    let (bytes, written) = if let Some(stored) = full_enumeration_bytes(
        &xattrs,
        cursor,
        request.entry_emission,
        emitted,
        entries.len(),
        required,
    ) {
        (stored, required)
    } else {
        let (output, written) = pack_query_ea_page(
            &xattrs,
            cursor,
            request.entry_emission,
            output_entries,
            entries.len(),
            required,
        )?;
        packed = output;
        (packed.as_slice(), written)
    };
    let completion = if matches!(request.entry_emission, EaEntryEmission::Multiple)
        && emitted < remaining.len()
    {
        IrpCompletion::buffer_overflow(written)?
    } else {
        IrpCompletion::from_usize(written)?
    };
    let source = bytes
        .get(..written)
        .ok_or(DriverError::InternalInvariantViolation)?;
    let next_cursor = cursor.map(|cursor| cursor.advanced(emitted)).transpose()?;
    request.request.with_active(|active| {
        let (mut output, file_object) = active.requestor_output_with_file_object(length)?;
        let mut opened = OpenedObject::decode(file_object)?;
        output.copy_from(0, source)?;
        if let Some(next) = next_cursor {
            opened.publish_ea_cursor(next);
        }
        Ok::<_, DriverError>(())
    })?;
    Ok(completion)
}

/// Stages a selected EA page in private storage after canonical enumeration validation.
/// # Errors
/// Propagates allocation and EA encoding failures.
fn pack_query_ea_page(
    xattrs: &ext4_core::XattrSet,
    cursor: Option<EaCursor>,
    emission: EaEntryEmission,
    output_entries: &[WindowsEaRecord],
    entry_count: usize,
    required: usize,
) -> DriverResult<(DriverVec<u8>, usize)> {
    if let Some((prefix, final_record)) = first_partial_ea_bytes(
        xattrs,
        cursor,
        emission,
        output_entries,
        entry_count,
        required,
    ) {
        let mut output = DriverVec::try_copied_from_slice(prefix)?;
        LittleEndianOutput::new(output.as_mut_slice()).write_u32(final_record, 0)?;
        return Ok((output, required));
    }
    let mut output = DriverVec::try_repeated_copy(0_u8, required)?;
    let written = pack_full_ea_entries(output_entries, output.as_mut_slice())?;
    Ok((output, written))
}

/// Selects the exact prefix of a multiple-entry enumeration starting at zero. The
/// `stored_eas` validation already proved the canonical bytes of every record and pad.
/// The output's final record keeps its raw length and needs only a zero successor.
fn first_partial_ea_bytes<'stored>(
    xattrs: &'stored ext4_core::XattrSet,
    cursor: Option<EaCursor>,
    emission: EaEntryEmission,
    entries: &[WindowsEaRecord],
    entry_count: usize,
    required: usize,
) -> Option<(&'stored [u8], WireOffset)> {
    if cursor?.next_entry() != 0
        || emission != EaEntryEmission::Multiple
        || entries.len() >= entry_count
    {
        return None;
    }
    let raw = full_ea_record_stride(entries.last()?, true).ok()?;
    let final_start = required.checked_sub(raw)?;
    if !final_start.is_multiple_of(EA_RECORD_ALIGNMENT) {
        return None;
    }
    let stride = align_to_four(raw).ok()?;
    let successor = final_start.checked_add(stride)?;
    let stored = xattrs
        .get_by_components(XattrNamespace::User, EA_XATTR_NAME)?
        .bytes();
    stored.get(successor..successor.checked_add(FILE_FULL_EA_NAME_OFFSET)?)?;
    let prefix = stored.get(..required)?;
    let final_record = wire_offset(final_start);
    let relative = LittleEndianInput::new(prefix).read_u32(final_record).ok()?;
    if usize::try_from(relative).ok()? != stride {
        return None;
    }
    Some((prefix, final_record))
}

/// Borrows a complete enumerated suffix of the image validated by `stored_eas`. Every next
/// offset is record-relative, and only the original final entry has no padding or successor.
fn full_enumeration_bytes(
    xattrs: &ext4_core::XattrSet,
    cursor: Option<EaCursor>,
    emission: EaEntryEmission,
    emitted: usize,
    entry_count: usize,
    required: usize,
) -> Option<&[u8]> {
    let first = cursor?.next_entry();
    if emitted == 0
        || required == 0
        || first.checked_add(emitted)? != entry_count
        || (emission == EaEntryEmission::Single && emitted != 1)
    {
        return None;
    }
    let bytes = xattrs
        .get_by_components(XattrNamespace::User, EA_XATTR_NAME)?
        .bytes();
    // The sizing pass counted this exact suffix, so no second walk of the prefix is needed.
    let start = bytes.len().checked_sub(required)?;
    if (first == 0) != (start == 0) || !start.is_multiple_of(EA_RECORD_ALIGNMENT) {
        return None;
    }
    bytes.get(start..)
}

/// Applies set-EA records to the Windows-owned EA set.
/// # Errors
///
/// Rejects native symlinks and persisted Windows reparse points. Loading the canonical
/// set, applying decoded changes, encoding its successor or staging the xattr edit can fail.
fn set_ea(
    request: SetEaRequest,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
) -> DriverResult<IrpCompletion> {
    if matches!(request.node, ext4_core::NodeId::Symlink(_)) {
        return Err(DriverError::EasNotSupported);
    }
    let current = {
        let reparse_key = WindowsSymlinkReparsePoint::xattr_name()?;
        let xattrs = mutation.read_xattrs(request.node)?;
        stored_eas_for_set(&xattrs, &reparse_key)?
    };
    let successor = update_eas(current, request.entries)?;
    store_eas_with(mutation, request.node, || encode_ea_successor(successor))?;
    Ok(IrpCompletion::EMPTY)
}

/// Returns whether `node` carries any Windows EA.
///
/// Windows EAs and reparse points are mutually exclusive because directory-enumeration records
/// without a dedicated reparse-tag field report the tag in their EA-size field.
/// # Errors
/// Returns malformed persisted EA metadata or an xattr read failure.
pub(crate) fn has_eas(
    read: &mut impl CommittedReadPass,
    node: ext4_core::NodeId,
) -> DriverResult<bool> {
    Ok(!stored_eas(&read.read_xattrs(node)?)?.is_empty())
}

/// Rejects an EA mutation on a reparse point; see [`has_eas`] for the exclusion.
/// # Errors
/// Returns EAs-not-supported for a reparse point, or the reparse metadata read failure.
fn reject_reparse_point(
    read: &mut impl CommittedReadPass,
    node: ext4_core::NodeId,
) -> DriverResult<()> {
    if crate::request::reparse::NodeSymlinkReparsePoint::load(read, node)?.is_some() {
        return Err(DriverError::EasNotSupported);
    }
    Ok(())
}

/// Appends a complete named-query descriptor, keeping the first two reservations exact.
/// # Errors
/// Returns the required push failure even if a larger reservation was unavailable.
fn push_named_descriptor<T>(entries: &mut DriverVec<T>, value: T) -> DriverResult<()> {
    const MAX_BATCH: usize = 16;
    let used = entries.len();
    if used > 1 && (used.is_power_of_two() || used.is_multiple_of(MAX_BATCH)) {
        // Grow from admitted rows only, with at most 15 spare slots after the push.
        let _hint = entries.try_reserve_exact(used.min(MAX_BATCH));
    }
    entries
        .try_push_owned(value)
        .map_err(|error| error.into_parts().0)
}

/// Appends an owned full EA, reusing storage freed by a prior replacement or deletion.
/// # Errors
/// Returns the required push failure when storage must grow.
fn push_full_descriptor(
    entries: &mut DriverVec<WindowsEaRecord>,
    record: WindowsEaRecord,
) -> DriverResult<()> {
    match entries.push_reserved_owned(record) {
        Ok(()) => Ok(()),
        Err(error) => push_named_descriptor(entries, error.into_parts().1),
    }
}

/// Keeps the first request for each canonical name in caller order. Moves a stored match
/// or pairs a missing name with an empty value.
/// # Errors
///
/// Returns an allocation failure or an invariant failure if a matched entry cannot be removed.
fn collect_named_query_entries(
    mut entries: DriverVec<WindowsEaRecord>,
    names: DriverVec<WindowsEaName>,
) -> DriverResult<DriverVec<WindowsEaRecord>> {
    let mut selected = DriverVec::new();
    for requested in names {
        if selected
            .iter()
            .any(|entry: &WindowsEaRecord| entry.name == requested)
        {
            continue;
        }
        // Only requested order is observable; the remaining stored entries can be reordered.
        let entry = match entries.iter().position(|entry| entry.name == requested) {
            Some(index) => entries
                .swap_remove(index)
                .ok_or(DriverError::InternalInvariantViolation)?,
            None => WindowsEaRecord::new(requested, WindowsEaValue::new(&[])?),
        };
        push_named_descriptor(&mut selected, entry)?;
    }
    Ok(selected)
}

/// Validates an EA enumeration starting point against the current persisted list.
/// # Errors
///
/// Distinguishes an empty EA set, an exhausted continuation, and an explicit nonexistent index.
fn validate_enumeration_start(
    entry_count: usize,
    cursor: EaCursor,
    origin: EaEnumerationOrigin,
) -> DriverResult<usize> {
    let start = cursor.next_entry();
    if entry_count == 0 {
        return match origin {
            EaEnumerationOrigin::Index => Err(DriverError::NonexistentEaEntry),
            EaEnumerationOrigin::Current | EaEnumerationOrigin::Restart => {
                Err(DriverError::NoEasOnFile)
            }
        };
    }
    if start == entry_count {
        return Err(DriverError::NoMoreEas);
    }
    if start > entry_count {
        return match origin {
            EaEnumerationOrigin::Index => Err(DriverError::NonexistentEaEntry),
            EaEnumerationOrigin::Current | EaEnumerationOrigin::Restart => {
                Err(DriverError::NoMoreEas)
            }
        };
    }
    Ok(start)
}

/// Reads the one Windows-owned EA value; unrelated ext4 attributes remain opaque.
/// # Errors
/// Rejects malformed storage, duplicate canonical names, empty stored values, or allocation failure.
fn stored_eas(xattrs: &ext4_core::XattrSet) -> DriverResult<DriverVec<WindowsEaRecord>> {
    let Some(value) = xattrs.get_by_components(XattrNamespace::User, EA_XATTR_NAME) else {
        return Ok(DriverVec::new());
    };
    let entries = FullEaList {
        bytes: value.bytes(),
    }
    .decode()?;
    for (index, entry) in entries.iter().enumerate() {
        if entry.value.is_empty()
            || entries
                .iter()
                .take(index)
                .any(|other| other.name == entry.name)
        {
            return Err(DriverError::InvalidWindowsMetadata);
        }
    }
    if !canonical_ea_bytes_match(entries.as_slice(), value.bytes())? {
        return Err(DriverError::InvalidWindowsMetadata);
    }
    Ok(entries)
}

/// Compares the exact canonical encoding to existing storage without packing another list.
/// # Errors
/// Returns the same size and field representation errors as the stored encoding path.
fn canonical_ea_bytes_match(entries: &[WindowsEaRecord], mut stored: &[u8]) -> DriverResult<bool> {
    if ea_storage_length(entries)? != stored.len() {
        return Ok(false);
    }
    for (index, entry) in entries.iter().enumerate() {
        let is_last = index.checked_add(1) == Some(entries.len());
        let stride = full_ea_record_stride(entry, is_last)?;
        let (next, flags, name_len, value_len) = full_ea_record_fields(entry, is_last, stride)?;
        let [next_a, next_b, next_c, next_d] = next.to_le_bytes();
        let [value_lo, value_hi] = value_len.to_le_bytes();
        let header = [
            next_a, next_b, next_c, next_d, flags, name_len, value_lo, value_hi,
        ];

        let (record, remaining) = stored
            .split_at_checked(stride)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let padding = record
            .strip_prefix(header.as_slice())
            .and_then(|record| record.strip_prefix(entry.name.as_bytes()))
            .and_then(|record| record.strip_prefix(&[0]))
            .and_then(|record| record.strip_prefix(entry.value.as_bytes()));
        if !padding.is_some_and(|bytes| bytes.iter().all(|byte| *byte == 0)) {
            return Ok(false);
        }
        stored = remaining;
    }
    Ok(stored.is_empty())
}

/// Windows-owned storage key, whose size does not depend on an EA name.
/// # Errors
/// Validates the fixed `user.ext4win.eas` key and propagates allocation failure when
/// copying its local name.
fn ea_storage_name() -> DriverResult<XattrName> {
    Ok(XattrName::new(XattrNamespace::User, EA_XATTR_NAME)?)
}

/// Encodes the canonical storage bytes for EA test fixtures.
/// # Errors
/// Returns size, allocation or wire representation failures.
#[cfg(test)]
fn encode_eas(entries: &[WindowsEaRecord]) -> DriverResult<DriverVec<u8>> {
    let mut bytes = DriverVec::try_repeated_copy(0_u8, ea_storage_length(entries)?)?;
    pack_full_ea_entries(entries, bytes.as_mut_slice())?;
    Ok(bytes)
}

/// Encodes the same canonical bytes in one allocation accepted by core's owned xattr value.
/// # Errors
/// Returns size, allocation or wire representation failures.
fn encode_owned_ea_bytes(entries: &[WindowsEaRecord]) -> DriverResult<alloc::vec::Vec<u8>> {
    let mut bytes = crate::memory::try_repeated_vec(0_u8, ea_storage_length(entries)?)?;
    pack_full_ea_entries(entries, bytes.as_mut_slice())?;
    Ok(bytes)
}

/// Checks the Windows storage limit for encoding or canonical comparison.
/// # Errors
/// Returns a packing-length error or EA-too-large.
fn ea_storage_length(entries: &[WindowsEaRecord]) -> DriverResult<usize> {
    let size = packed_full_ea_length(entries)?;
    if size > usize::from(u16::MAX) {
        return Err(DriverError::EaTooLarge);
    }
    Ok(size)
}

/// Borrows a create-time set that must remain available across retries.
/// # Errors
/// Returns encoding, allocation or ext4 mutation failures before transaction publication.
fn store_eas(
    transaction: &mut DriverMutationPass<'_, '_, '_>,
    node: ext4_core::NodeId,
    entries: &[WindowsEaRecord],
) -> DriverResult<()> {
    store_eas_with(transaction, node, || ea_storage_value(entries))
}

/// SET owns its decoded names, values and record capacity, even on final deletion.
/// Release them before staging the independent xattr value or removing the key.
/// # Errors
/// Returns any encoding, allocation or value validation error after dropping the
/// owned successor, just as on success.
fn encode_ea_successor(successor: DriverVec<WindowsEaRecord>) -> DriverResult<Option<XattrValue>> {
    let value = ea_storage_value(successor.as_slice());
    drop(successor);
    value
}

/// Produces independent canonical storage, or no value when removing the last EA.
/// # Errors
/// Returns encoding, allocation or xattr value validation failures.
fn ea_storage_value(entries: &[WindowsEaRecord]) -> DriverResult<Option<XattrValue>> {
    if entries.is_empty() {
        return Ok(None);
    }
    let bytes = encode_owned_ea_bytes(entries)?;
    Ok(Some(XattrValue::from_owned(bytes)?))
}

/// Selects the mutation target before encoding, then stages only the owned result.
/// # Errors
/// Key construction and node selection can fail before `prepare` runs. Propagates its
/// errors, then those of setting the returned value or removing the key for `None`.
fn store_eas_with(
    transaction: &mut DriverMutationPass<'_, '_, '_>,
    node: ext4_core::NodeId,
    prepare: impl FnOnce() -> DriverResult<Option<XattrValue>>,
) -> DriverResult<()> {
    let name = ea_storage_name()?;
    let node = transaction.node(node)?;
    if let Some(value) = prepare()? {
        transaction.set_xattr(node, name, value)?;
    } else {
        transaction.remove_xattr(node, &name)?;
    }
    Ok(())
}

/// Moves ordered EA updates into the canonical set; a zero-length value removes that name.
/// # Errors
/// A matched record must still be removable at the selected index. Appending a nonempty
/// replacement can exhaust descriptor storage.
fn update_eas(
    mut current: DriverVec<WindowsEaRecord>,
    changes: impl IntoIterator<Item = WindowsEaRecord>,
) -> DriverResult<DriverVec<WindowsEaRecord>> {
    for change in changes {
        if let Some(index) = current.iter().position(|entry| entry.name == change.name) {
            current
                .swap_remove(index)
                .ok_or(DriverError::InternalInvariantViolation)?;
        }
        if !change.value.is_empty() {
            push_full_descriptor(&mut current, change)?;
        }
    }
    Ok(current)
}

/// Rejects a Windows reparse point before decoding current EAs from the same snapshot.
/// # Errors
/// Returns EAs-not-supported or a persisted metadata/allocation failure.
fn stored_eas_for_set(
    xattrs: &ext4_core::XattrSet,
    reparse_key: &XattrName,
) -> DriverResult<DriverVec<WindowsEaRecord>> {
    if xattrs
        .get(reparse_key)
        .map(WindowsSymlinkReparsePoint::parse)
        .transpose()?
        .is_some()
    {
        return Err(DriverError::EasNotSupported);
    }
    stored_eas(xattrs)
}

/// Checks FILE_NO_EA_KNOWLEDGE against a validated committed xattr snapshot.
/// # Errors
/// Returns access denied for required EAs, or a persisted EA metadata/allocation failure.
pub(crate) fn authorize_open_from_xattrs(
    xattrs: &ext4_core::XattrSet,
    no_ea_knowledge: bool,
) -> DriverResult<()> {
    authorize_knowledge(stored_eas(xattrs)?.as_slice(), no_ea_knowledge)
}

/// Admission depends on required-EA semantics, independently from name/value validity.
/// # Errors
/// Returns access denied if this caller cannot interpret one of the required attributes.
fn authorize_knowledge(entries: &[WindowsEaRecord], no_ea_knowledge: bool) -> DriverResult<()> {
    if no_ea_knowledge && entries.iter().any(|entry| entry.required) {
        return Err(DriverError::AccessDenied);
    }
    Ok(())
}

/// Snapshots the complete set-EA input before decoding records. An empty request needs no
/// mapping or copy and returns an empty list.
///
/// # Errors
/// Propagates allocation, input mapping, checked copy and EA list decoding failures.
fn parse_set_ea_entries(
    target: &ActiveIrp<'_>,
    stack: SetEaStack,
) -> DriverResult<DriverVec<WindowsEaRecord>> {
    let length = stack.length();
    if length.is_empty() {
        return Ok(DriverVec::new());
    }
    let mut snapshot = DriverVec::try_repeated_copy(0_u8, length.as_usize())?;
    target
        .requestor_input(length)?
        .copy_to(snapshot.as_mut_slice())?;
    FullEaList::new(snapshot.as_slice())?.decode()
}

/// Selects an enumeration cursor or parses the captured name list. An explicit index
/// is one-based; a named query does not use the enumeration position.
/// # Errors
///
/// Rejects index zero with `NonexistentEaEntry` and an unrepresentable index with
/// `InvalidParameter`. Named selection can fail list validation or allocation.
fn requested_eas(
    selection: &PreparedEaSelection,
    position: EaCursorPosition,
    current: EaCursor,
    entry_emission: EaEntryEmission,
) -> DriverResult<WindowsEaSelection> {
    match selection {
        PreparedEaSelection::Enumerate => match position {
            EaCursorPosition::Current => Ok(WindowsEaSelection::Enumerate {
                cursor: current,
                origin: EaEnumerationOrigin::Current,
            }),
            EaCursorPosition::Restart => Ok(WindowsEaSelection::Enumerate {
                cursor: EaCursor::START,
                origin: EaEnumerationOrigin::Restart,
            }),
            EaCursorPosition::Index(index) => {
                let one_based =
                    usize::try_from(index.as_u32()).map_err(|_| DriverError::InvalidParameter)?;
                let zero_based = one_based
                    .checked_sub(1)
                    .ok_or(DriverError::NonexistentEaEntry)?;
                Ok(WindowsEaSelection::Enumerate {
                    cursor: EaCursor::at(zero_based),
                    origin: EaEnumerationOrigin::Index,
                })
            }
        },
        PreparedEaSelection::Names(bytes) => {
            parse_get_ea_list(bytes.as_slice(), entry_emission).map(WindowsEaSelection::Names)
        }
    }
}

/// Immutable full-EA record decoder; request admission and canonical storage have distinct checks.
struct FullEaList<'a> {
    /// Stable snapshot remains immutable through interpretation and any canonical storage check.
    bytes: &'a [u8],
}
impl<'a> FullEaList<'a> {
    /// Borrows a structurally validated EA list for a separate semantic decoding pass.
    ///
    /// # Errors
    /// Preserves the native invalid-entry offset before any xattr mutation.
    fn new(bytes: &'a [u8]) -> DriverResult<Self> {
        crate::kernel::input_validation::full_ea(bytes)?;
        Ok(Self { bytes })
    }
    /// Interprets names, flags and values within the admitted Windows record sequence.
    /// # Errors
    /// Returns unsupported EA semantics, allocation failure or a violated native buffer bound.
    fn decode(self) -> DriverResult<DriverVec<WindowsEaRecord>> {
        let fields = LittleEndianInput::new(self.bytes);
        let mut offset = 0_usize;
        let mut entries = DriverVec::new();
        loop {
            let record = self
                .bytes
                .get(offset..)
                .ok_or(DriverError::EaListInconsistent)?;
            let header = LittleEndianInput::new(record);
            let next = usize::try_from(header.read_u32(wire_offset(0))?)
                .map_err(|_| DriverError::InvalidBufferSize)?;
            let flags = header.read_u8(wire_offset(4))?;
            let name_len = usize::from(header.read_u8(wire_offset(5))?);
            let value_len = usize::from(header.read_u16(wire_offset(6))?);
            let name_end = FILE_FULL_EA_NAME_OFFSET
                .checked_add(name_len)
                .ok_or(DriverError::EaListInconsistent)?;
            let value_start = name_end
                .checked_add(1)
                .ok_or(DriverError::EaListInconsistent)?;
            let value_end = value_start
                .checked_add(value_len)
                .ok_or(DriverError::EaListInconsistent)?;
            let name = record
                .get(FILE_FULL_EA_NAME_OFFSET..name_end)
                .ok_or(DriverError::EaListInconsistent)?;
            let value = record
                .get(value_start..value_end)
                .ok_or(DriverError::EaListInconsistent)?;
            let entry = WindowsEaRecord::from_wire(flags, name, value)?;
            push_full_descriptor(&mut entries, entry)?;
            if next == 0 {
                return Ok(entries);
            }
            offset = offset
                .checked_add(next)
                .ok_or(DriverError::EaListInconsistent)?;
            // This bound protects safe decoding; Windows owns structural admission.
            fields.range(wire_range(offset, FILE_FULL_EA_NAME_OFFSET)?)?;
        }
    }
}

/// Validates the full FILE_GET_EA_INFORMATION list and owns the names needed for emission.
/// # Errors
///
/// Returns an error when record offsets, name terminators, name ranges, or alignment are
/// inconsistent.
fn parse_get_ea_list(
    input: &[u8],
    entry_emission: EaEntryEmission,
) -> DriverResult<DriverVec<WindowsEaName>> {
    let fields = LittleEndianInput::new(input);
    let mut offset = 0;
    let mut names = DriverVec::new();
    loop {
        if offset >= input.len() {
            return Err(DriverError::EaListInconsistent);
        }
        let next = usize::try_from(fields.read_u32(wire_offset(offset))?)
            .map_err(|_| DriverError::EaListInconsistent)?;
        let name_len = usize::from(fields.read_u8(wire_offset(
            offset.checked_add(4).ok_or(DriverError::InvalidParameter)?,
        ))?);
        let name_start = offset
            .checked_add(FILE_GET_EA_NAME_OFFSET)
            .ok_or(DriverError::InvalidParameter)?;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or(DriverError::InvalidParameter)?;
        let name = input
            .get(name_start..name_end)
            .ok_or(DriverError::EaListInconsistent)?;
        if input.get(name_end).copied() != Some(0) {
            return Err(DriverError::EaListInconsistent);
        }
        if entry_emission == EaEntryEmission::Single && !names.is_empty() {
            // A missing first name still produces a record. Later names cannot replace it.
            WindowsEaName::validate(name)?;
        } else {
            push_named_descriptor(&mut names, WindowsEaName::new(name)?)?;
        }

        let raw_len = get_ea_record_length(name.len())?;
        if next == 0 {
            return Ok(names);
        }
        if !next.is_multiple_of(EA_RECORD_ALIGNMENT) || next < align_to_four(raw_len)? {
            return Err(DriverError::EaListInconsistent);
        }
        offset = offset
            .checked_add(next)
            .ok_or(DriverError::EaListInconsistent)?;
    }
}

/// Packs FILE_FULL_EA_INFORMATION records.
/// # Errors
///
/// Returns an error when the output buffer is too small or any packed record field cannot be
/// represented.
fn pack_full_ea_entries(entries: &[WindowsEaRecord], output: &mut [u8]) -> DriverResult<usize> {
    let required = packed_full_ea_length(entries)?;
    if output.len() < required {
        return Err(DriverError::BufferTooSmall);
    }
    if required == 0 {
        return Ok(0);
    }
    let mut output = LittleEndianOutput::new(wire_range(0, required)?.write_to(output)?);

    let last_index = entries
        .len()
        .checked_sub(1)
        .ok_or(DriverError::InvalidParameter)?;
    let mut offset: usize = 0;
    for (index, entry) in entries.iter().enumerate() {
        let is_last = index == last_index;
        let stride = full_ea_record_stride(entry, is_last)?;
        let (next, flags, name_len, value_len) = full_ea_record_fields(entry, is_last, stride)?;
        output.write_u32(wire_offset(offset), next)?;
        output.write_u8(
            wire_offset(offset.checked_add(4).ok_or(DriverError::InvalidParameter)?),
            flags,
        )?;
        output.write_u8(
            wire_offset(offset.checked_add(5).ok_or(DriverError::InvalidParameter)?),
            name_len,
        )?;
        output.write_u16(
            wire_offset(offset.checked_add(6).ok_or(DriverError::InvalidParameter)?),
            value_len,
        )?;
        let name_start = offset
            .checked_add(FILE_FULL_EA_NAME_OFFSET)
            .ok_or(DriverError::InvalidParameter)?;
        output.write_bytes(wire_offset(name_start), entry.name.as_bytes())?;
        let name_end = name_start
            .checked_add(entry.name.len())
            .ok_or(DriverError::InvalidParameter)?;
        output.write_u8(wire_offset(name_end), 0)?;
        let value_start = name_end
            .checked_add(1)
            .ok_or(DriverError::InvalidParameter)?;
        output.write_bytes(wire_offset(value_start), entry.value.as_bytes())?;
        let value_end = value_start
            .checked_add(entry.value.len())
            .ok_or(DriverError::InvalidParameter)?;
        offset = offset
            .checked_add(stride)
            .ok_or(DriverError::InvalidParameter)?;
        // Only the alignment gap is not covered by the fields above. The last
        // record has its raw stride, even when its value is empty.
        let padding = WireRange::span(wire_offset(value_end), wire_offset(offset))?;
        output.range_mut(padding)?.fill(0);
    }
    Ok(offset)
}

/// Returns the canonical stride, padding a record only if another follows.
/// # Errors
/// Returns an error if the record or its padded stride exceeds the EA size domain.
fn full_ea_record_stride(entry: &WindowsEaRecord, is_last: bool) -> DriverResult<usize> {
    let raw = full_ea_record_length(entry.name.len(), entry.value.len())?;
    if is_last { Ok(raw) } else { align_to_four(raw) }
}

/// Returns the canonical header fields shared by the encoder and stored-byte comparison.
/// # Errors
/// Returns an error if a header field exceeds its Windows wire representation.
fn full_ea_record_fields(
    entry: &WindowsEaRecord,
    is_last: bool,
    stride: usize,
) -> DriverResult<(u32, u8, u8, u16)> {
    let next = if is_last {
        0
    } else {
        u32::try_from(stride).map_err(|_| DriverError::EaTooLarge)?
    };
    let flags = if entry.required { 0x80 } else { 0 };
    let name_len = u8::try_from(entry.name.len()).map_err(|_| DriverError::InvalidEaName)?;
    let value_len = u16::try_from(entry.value.len()).map_err(|_| DriverError::EaTooLarge)?;
    Ok((next, flags, name_len, value_len))
}

/// Returns the packed byte count for a full EA list.
/// # Errors
///
/// Returns an error when a record length or total packed list length exceeds the Windows EA size
/// domain.
fn packed_full_ea_length(entries: &[WindowsEaRecord]) -> DriverResult<usize> {
    if entries.is_empty() {
        return Ok(0);
    }
    let last_index = entries
        .len()
        .checked_sub(1)
        .ok_or(DriverError::InvalidParameter)?;
    let mut total = 0usize;
    for (index, entry) in entries.iter().enumerate() {
        let size = full_ea_record_stride(entry, index == last_index)?;
        total = total.checked_add(size).ok_or(DriverError::EaTooLarge)?;
    }
    Ok(total)
}

/// Returns the largest complete EA-record prefix that fits the caller's output capacity.
/// # Errors
///
/// Returns an error when record-size arithmetic exceeds the Windows EA domain.
fn fitting_full_ea_prefix(entries: &[WindowsEaRecord], capacity: usize) -> DriverResult<usize> {
    let mut fitted = 0usize;
    let mut packed = 0usize;
    let mut previous_raw = 0usize;
    for entry in entries {
        let raw = full_ea_record_length(entry.name.len(), entry.value.len())?;
        let candidate = if fitted == 0 {
            raw
        } else {
            packed
                .checked_add(
                    align_to_four(previous_raw)?
                        .checked_sub(previous_raw)
                        .ok_or(DriverError::InternalInvariantViolation)?,
                )
                .and_then(|length| length.checked_add(raw))
                .ok_or(DriverError::EaTooLarge)?
        };
        if candidate > capacity {
            break;
        }
        fitted = fitted
            .checked_add(1)
            .ok_or(DriverError::InternalInvariantViolation)?;
        packed = candidate;
        previous_raw = raw;
    }
    Ok(fitted)
}

/// Returns the unaligned FILE_FULL_EA_INFORMATION record length.
/// # Errors
///
/// Returns an error when name/value lengths overflow the full-EA record size.
fn full_ea_record_length(name_len: usize, value_len: usize) -> DriverResult<usize> {
    FILE_FULL_EA_NAME_OFFSET
        .checked_add(name_len)
        .and_then(|length| length.checked_add(1))
        .and_then(|length| length.checked_add(value_len))
        .ok_or(DriverError::EaTooLarge)
}

/// Returns the unaligned FILE_GET_EA_INFORMATION record length.
/// # Errors
///
/// Returns an error when the name length overflows the get-EA record size.
fn get_ea_record_length(name_len: usize) -> DriverResult<usize> {
    FILE_GET_EA_NAME_OFFSET
        .checked_add(name_len)
        .and_then(|length| length.checked_add(1))
        .ok_or(DriverError::EaListInconsistent)
}

/// Aligns a byte count to a four-byte boundary.
/// # Errors
///
/// Returns an error when padding arithmetic overflows.
fn align_to_four(value: usize) -> DriverResult<usize> {
    let adjustment = EA_RECORD_ALIGNMENT
        .checked_sub(1)
        .ok_or(DriverError::InvalidParameter)?;
    let adjusted = value
        .checked_add(adjustment)
        .ok_or(DriverError::EaTooLarge)?;
    let units = adjusted
        .checked_div(EA_RECORD_ALIGNMENT)
        .ok_or(DriverError::InvalidParameter)?;
    units
        .checked_mul(EA_RECORD_ALIGNMENT)
        .ok_or(DriverError::EaTooLarge)
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    /// Decodes independently prepared records without claiming kernel format admission.
    /// # Errors
    /// Returns semantic or allocation failure.
    fn decode_full_ea_fixture(
        input: &[u8],
    ) -> super::DriverResult<super::DriverVec<WindowsEaRecord>> {
        FullEaList { bytes: input }.decode()
    }

    #[test]
    fn ea_information_charges_one_header_and_packed_attribute_payloads() {
        let result = (|| -> Result<(), DriverError> {
            let mut xattrs = ext4_core::XattrSet::empty();
            assert_eq!(super::information_size_from_xattrs(&xattrs), Ok(0));
            let entries = sample_ea_records();
            let bytes = super::encode_eas(
                entries
                    .as_slice()
                    .get(..2)
                    .ok_or(DriverError::InternalInvariantViolation)?,
            )?;
            xattrs.insert(
                super::ea_storage_name()?,
                ext4_core::XattrValue::new(bytes.as_slice())?,
            )?;
            assert_eq!(super::information_size_from_xattrs(&xattrs), Ok(29));
            xattrs.insert(
                ext4_core::XattrName::new(ext4_core::XattrNamespace::User, b"unrelated")?,
                ext4_core::XattrValue::new(b"ignored")?,
            )?;
            assert_eq!(super::information_size_from_xattrs(&xattrs), Ok(29));
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }
    use alloc::vec;
    use core::ffi::c_void;

    use crate::{
        irp::{EaEntryEmission, ReceivedIrp},
        kernel::status::DriverError,
        memory::DriverVec,
        state::EaCursor,
        wire::{LittleEndianInput, LittleEndianOutput},
    };

    use super::{
        CreateEa, EaEnumerationOrigin, FullEaList, WindowsEaName, WindowsEaRecord, WindowsEaValue,
        fitting_full_ea_prefix, pack_full_ea_entries, parse_get_ea_list,
        validate_enumeration_start, wire_offset,
    };

    /// Builds a create dispatch target carrying one EA system buffer.
    /// # Errors
    ///
    /// Returns an error when the local target pointers cannot be decoded.
    #[expect(
        unsafe_code,
        reason = "the borrowed WDK fixtures outlive the returned received-IRP owner"
    )]
    fn create_target_with_ea(
        system_buffer: *mut c_void,
        ea_length: wdk_sys::ULONG,
        file_object: &mut wdk_sys::FILE_OBJECT,
        security_context: &mut wdk_sys::IO_SECURITY_CONTEXT,
        stack: &mut wdk_sys::IO_STACK_LOCATION,
        irp: &mut wdk_sys::IRP,
        device: &mut wdk_sys::DEVICE_OBJECT,
    ) -> Result<ReceivedIrp, DriverError> {
        stack.FileObject = core::ptr::addr_of_mut!(*file_object);
        stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
            SecurityContext: core::ptr::addr_of_mut!(*security_context),
            Options: 1 << 24,
            FileAttributes: 0,
            ShareAccess: 0,
            EaLength: ea_length,
            ..Default::default()
        };
        irp.AssociatedIrp.SystemBuffer = system_buffer;
        irp.Tail
            .Overlay
            .__bindgen_anon_2
            .__bindgen_anon_1
            .CurrentStackLocation = core::ptr::addr_of_mut!(*stack);

        unsafe {
            // SAFETY: Both borrowed fixtures remain live for the returned received IRP.
            ReceivedIrp::decode(
                core::ptr::addr_of_mut!(*device),
                core::ptr::addr_of_mut!(*irp),
            )
        }
    }

    /// Builds `alpha`, `beta` and `gamma` in that order for EA size and prefix tests.
    /// # Panics
    ///
    /// Panics if a name or value cannot be constructed or a record cannot be appended
    /// to the driver-owned list.
    fn sample_ea_records() -> DriverVec<WindowsEaRecord> {
        let alpha = WindowsEaName::new(b"alpha");
        let beta = WindowsEaName::new(b"beta");
        let gamma = WindowsEaName::new(b"gamma");
        let one = WindowsEaValue::new(b"one");
        let two = WindowsEaValue::new(b"two");
        let three = WindowsEaValue::new(b"three");
        assert!(alpha.is_ok());
        assert!(beta.is_ok());
        assert!(gamma.is_ok());
        assert!(one.is_ok());
        assert!(two.is_ok());
        assert!(three.is_ok());
        let (Ok(alpha), Ok(beta), Ok(gamma), Ok(one), Ok(two), Ok(three)) =
            (alpha, beta, gamma, one, two, three)
        else {
            return DriverVec::new();
        };
        let mut entries = DriverVec::new();
        assert!(
            entries
                .try_push_owned(WindowsEaRecord::new(alpha, one))
                .is_ok()
        );
        assert!(
            entries
                .try_push_owned(WindowsEaRecord::new(beta, two))
                .is_ok()
        );
        assert!(
            entries
                .try_push_owned(WindowsEaRecord::new(gamma, three))
                .is_ok()
        );
        entries
    }

    #[test]
    fn many_full_ea_records_round_trip_from_an_empty_set() {
        let result = (|| -> Result<(), DriverError> {
            let mut expected = DriverVec::new();
            for suffix in b'a'..=b't' {
                expected
                    .try_push_owned(WindowsEaRecord::from_wire(0, &[b'e', suffix], b"value")?)
                    .map_err(|error| error.into_parts().0)?;
            }
            let wire = super::encode_eas(expected.as_slice())?;
            let parsed = decode_full_ea_fixture(wire.as_slice())?;
            assert_eq!(parsed.len(), 20);
            assert_eq!(parsed.as_slice(), expected.as_slice());

            let updated = super::update_eas(DriverVec::new(), parsed)?;
            assert_eq!(updated.as_slice(), expected.as_slice());
            assert_eq!(super::encode_eas(updated.as_slice())?, wire);
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn dirty_full_ea_buffer_packs_exact_bytes_and_preserves_tail() {
        let result = (|| -> Result<(), DriverError> {
            let entries = [
                WindowsEaRecord::from_wire(0, b"a", b"x")?,
                WindowsEaRecord::from_wire(0, b"b", b"xy")?,
                WindowsEaRecord::from_wire(0x80, b"c", b"xyz")?,
                WindowsEaRecord::from_wire(0, b"d", b"wxyz")?,
                WindowsEaRecord::from_wire(0, b"e", b"")?,
            ];
            // The first four records have 1, 0, 3 and 2 bytes of padding. The
            // empty value of the last (missing) name ends at its name terminator.
            let expected = b"\x0c\0\0\0\0\x01\x01\0A\0x\0\
                             \x0c\0\0\0\0\x01\x02\0B\0xy\
                             \x10\0\0\0\x80\x01\x03\0C\0xyz\0\0\0\
                             \x10\0\0\0\0\x01\x04\0D\0wxyz\0\0\
                             \0\0\0\0\0\x01\0\0E\0";
            let mut output = [0xa5; 68];
            assert_eq!(pack_full_ea_entries(&[], &mut output), Ok(0));
            assert_eq!(output, [0xa5; 68]);
            let mut short = [0xa5; 65];
            assert_eq!(
                pack_full_ea_entries(&entries, &mut short),
                Err(DriverError::BufferTooSmall)
            );
            assert_eq!(short, [0xa5; 65]);
            let written = pack_full_ea_entries(&entries, &mut output)?;
            assert_eq!(written, expected.len());
            assert_eq!(output.get(..written), Some(expected.as_slice()));
            assert_eq!(output.get(written..), Some([0xa5; 2].as_slice()));
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn full_ea_records_round_trip() {
        let alpha = WindowsEaName::new(b"alpha");
        let beta = WindowsEaName::new(b"beta");
        let one = WindowsEaValue::new(b"one");
        let two = WindowsEaValue::new(b"two");
        assert!(alpha.is_ok());
        assert!(beta.is_ok());
        assert!(one.is_ok());
        assert!(two.is_ok());
        let (Ok(alpha), Ok(beta), Ok(one), Ok(two)) = (alpha, beta, one, two) else {
            return;
        };
        let entries = vec![
            WindowsEaRecord::new(alpha, one),
            WindowsEaRecord::new(beta, two),
        ];
        let mut output = vec![0; 64];

        assert_eq!(
            pack_full_ea_entries(entries.as_slice(), output.as_mut_slice()),
            Ok(36)
        );
        let fields = LittleEndianInput::new(output.as_slice());
        assert_eq!(fields.read_u32(wire_offset(0)), Ok(20));
        assert_eq!(fields.read_u16(wire_offset(6)), Ok(3));
        let parsed = decode_full_ea_fixture(output.get(..36).unwrap_or(&[]));
        assert!(parsed.is_ok());
        if let Ok(parsed) = parsed {
            assert_eq!(parsed.as_slice(), entries.as_slice());
        }
    }

    #[test]
    fn enumeration_cursor_selects_zero_based_continuation() {
        assert_eq!(
            validate_enumeration_start(3, EaCursor::at(1), EaEnumerationOrigin::Index),
            Ok(1)
        );
        assert_eq!(
            super::requested_eas(
                &crate::irp::PreparedEaSelection::Enumerate,
                crate::irp::EaCursorPosition::Current,
                EaCursor::at(2),
                EaEntryEmission::Single,
            ),
            Ok(super::WindowsEaSelection::Enumerate {
                cursor: EaCursor::at(2),
                origin: EaEnumerationOrigin::Current,
            })
        );
        assert_eq!(
            super::requested_eas(
                &crate::irp::PreparedEaSelection::Enumerate,
                crate::irp::EaCursorPosition::Restart,
                EaCursor::at(2),
                EaEntryEmission::Multiple,
            ),
            Ok(super::WindowsEaSelection::Enumerate {
                cursor: EaCursor::START,
                origin: EaEnumerationOrigin::Restart,
            })
        );
    }

    #[test]
    fn enumeration_cursor_rejects_non_entry_indexes() {
        assert_eq!(
            super::requested_eas(
                &crate::irp::PreparedEaSelection::Enumerate,
                crate::irp::EaCursorPosition::Index(crate::irp::EaEntryIndex::from_u32(0)),
                EaCursor::START,
                EaEntryEmission::Multiple,
            ),
            Err(DriverError::NonexistentEaEntry)
        );
        assert_eq!(
            validate_enumeration_start(3, EaCursor::at(3), EaEnumerationOrigin::Index),
            Err(DriverError::NoMoreEas)
        );
        assert_eq!(
            validate_enumeration_start(3, EaCursor::at(4), EaEnumerationOrigin::Index),
            Err(DriverError::NonexistentEaEntry)
        );
    }

    #[test]
    fn fitting_prefix_stops_before_the_first_incomplete_record() {
        let entries = sample_ea_records();
        // WDK wire sizes: 8-byte header + name + NUL + value. Only nonfinal records are
        // four-byte aligned, yielding prefix lengths 17, 20 + 16, and 20 + 16 + 19.
        for (capacity, emitted) in [(16, 0), (17, 1), (35, 1), (36, 2), (54, 2), (55, 3)] {
            assert_eq!(
                fitting_full_ea_prefix(entries.as_slice(), capacity),
                Ok(emitted)
            );
        }
    }

    #[test]
    fn create_ea_empty_length_does_not_require_system_buffer() {
        let mut file_object = wdk_sys::FILE_OBJECT::default();
        let mut security_context = wdk_sys::IO_SECURITY_CONTEXT::default();
        let mut stack = wdk_sys::IO_STACK_LOCATION::default();
        let mut irp = wdk_sys::IRP::default();
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let target = create_target_with_ea(
            core::ptr::null_mut(),
            0,
            &mut file_object,
            &mut security_context,
            &mut stack,
            &mut irp,
            &mut device,
        );
        assert!(target.is_ok());
        let Ok(mut target) = target else {
            return;
        };
        let parsed = target.with_active(|active| {
            let create = active.current_stack()?.create()?;
            CreateEa::decode(active, create.parameters().ea_length())
        });
        assert!(parsed.is_ok());
        if let Ok(parsed) = parsed {
            assert!(parsed.entries.is_empty());
        }
    }

    #[test]
    fn get_ea_records_parse_names() {
        let mut input = vec![0; 32];
        {
            let mut output = LittleEndianOutput::new(input.as_mut_slice());
            assert_eq!(output.write_u32(wire_offset(0), 12), Ok(()));
            assert_eq!(output.write_u8(wire_offset(4), 5), Ok(()));
            assert_eq!(output.write_bytes(wire_offset(5), b"alpha"), Ok(()));
            assert_eq!(output.write_u8(wire_offset(10), 0), Ok(()));
            assert_eq!(output.write_u8(wire_offset(16), 4), Ok(()));
            assert_eq!(output.write_bytes(wire_offset(17), b"beta"), Ok(()));
            assert_eq!(output.write_u8(wire_offset(21), 0), Ok(()));
        }
        let alpha = WindowsEaName::new(b"alpha");
        let beta = WindowsEaName::new(b"beta");
        assert!(alpha.is_ok());
        assert!(beta.is_ok());
        let (Ok(alpha), Ok(beta)) = (alpha, beta) else {
            return;
        };

        let parsed = parse_get_ea_list(input.get(..22).unwrap_or(&[]), EaEntryEmission::Multiple);
        assert!(parsed.is_ok());
        if let Ok(parsed) = parsed {
            let expected = [alpha, beta];
            assert_eq!(parsed.as_slice(), expected.as_slice());
        }
    }

    #[test]
    fn invalid_ea_names_are_rejected() {
        for byte in (0..0x20).chain(b"\\/:*?\"<>|,+=[];".iter().copied()) {
            assert_eq!(
                WindowsEaName::new(&[b'a', byte, b'b']),
                Err(DriverError::InvalidEaName)
            );
        }
        assert_eq!(WindowsEaName::new(b""), Err(DriverError::InvalidEaName));
        assert_eq!(
            WindowsEaName::new(b"has\0nul"),
            Err(DriverError::InvalidEaName)
        );
        assert!(WindowsEaName::new(b"ext4win.attributes").is_ok());
        assert!(WindowsEaName::new(b"ext4win.eas").is_ok());
    }

    #[test]
    fn invalid_ea_flags_are_rejected() {
        let mut input = vec![0; 16];
        {
            let mut output = LittleEndianOutput::new(input.as_mut_slice());
            assert_eq!(output.write_u8(wire_offset(4), 1), Ok(()));
            assert_eq!(output.write_u8(wire_offset(5), 3), Ok(()));
            assert_eq!(output.write_bytes(wire_offset(8), b"abc"), Ok(()));
            assert_eq!(output.write_u8(wire_offset(11), 0), Ok(()));
        }

        assert_eq!(
            decode_full_ea_fixture(input.as_slice()),
            Err(DriverError::InvalidEaName)
        );
    }

    #[test]
    fn ea_value_rejects_lengths_outside_windows_wire_field() {
        let Some(length) = usize::from(u16::MAX).checked_add(1) else {
            return;
        };
        let value = vec![0; length];
        assert_eq!(
            WindowsEaValue::new(value.as_slice()),
            Err(DriverError::EaTooLarge)
        );
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod contracts {
    use super::*;

    #[test]
    fn ea_query_pages_stage_exact_prefixes_without_native_transforms() {
        use EaEntryEmission::{Multiple, Single};

        let result = (|| -> DriverResult<()> {
            let fixture =
                |name: &[u8], required: bool, value: &[u8]| -> DriverResult<WindowsEaRecord> {
                    WindowsEaName::validate(name)?;
                    assert!(name.iter().all(u8::is_ascii_uppercase));
                    Ok(WindowsEaRecord {
                        required,
                        name: WindowsEaName {
                            bytes: DriverVec::try_copied_from_slice(name)?,
                        },
                        value: WindowsEaValue::new(value)?,
                    })
                };
            let records = [
                fixture(b"A", true, &[0, 0x81])?,
                fixture(b"B", false, b"one")?,
                fixture(b"C", true, b"four")?,
                fixture(b"D", false, b"fives")?,
                fixture(b"E", true, b"z")?,
            ];
            let mut xattrs = ext4_core::XattrSet::empty();
            let stored = encode_owned_ea_bytes(&records)?;
            assert!(canonical_ea_bytes_match(&records, &stored)?);
            xattrs.insert(ea_storage_name()?, XattrValue::from_owned(stored)?)?;
            let persisted = xattrs
                .get_by_components(XattrNamespace::User, EA_XATTR_NAME)
                .ok_or(DriverError::InternalInvariantViolation)?
                .bytes();
            let WindowsEaSelection::Enumerate { cursor, origin } = requested_eas(
                &PreparedEaSelection::Enumerate,
                EaCursorPosition::Restart,
                EaCursor::at(4),
                Multiple,
            )?
            else {
                return Err(DriverError::InternalInvariantViolation);
            };
            assert_eq!(cursor, EaCursor::START);
            assert_eq!(origin, EaEnumerationOrigin::Restart);
            assert_eq!(
                validate_enumeration_start(records.len(), cursor, origin)?,
                0
            );
            assert_eq!(fitting_full_ea_prefix(&records, 11)?, 0);

            // The terminal records lose 0, 3, 2 and 1 padding bytes, respectively.
            for (previous, (length, final_offset)) in [(12, 0), (25, 12), (42, 28), (59, 44)]
                .into_iter()
                .enumerate()
            {
                let emitted = fitting_full_ea_prefix(&records, length)?;
                assert_eq!(emitted, previous + 1);
                assert_eq!(fitting_full_ea_prefix(&records, length - 1)?, previous);
                let entries = records
                    .get(..emitted)
                    .ok_or(DriverError::InternalInvariantViolation)?;
                let (prefix, final_record) = first_partial_ea_bytes(
                    &xattrs,
                    Some(cursor),
                    Multiple,
                    entries,
                    records.len(),
                    length,
                )
                .ok_or(DriverError::InternalInvariantViolation)?;
                assert!(core::ptr::eq(
                    prefix,
                    persisted
                        .get(..length)
                        .ok_or(DriverError::InternalInvariantViolation)?
                ));
                assert_eq!(final_record, wire_offset(final_offset));
                let (output, written) = pack_query_ea_page(
                    &xattrs,
                    Some(cursor),
                    Multiple,
                    entries,
                    records.len(),
                    length,
                )?;
                assert_eq!(written, length);
                assert_eq!(output.as_slice(), encode_eas(entries)?.as_slice());
                assert_eq!(
                    LittleEndianInput::new(output.as_slice()).read_u32(wire_offset(final_offset)),
                    Ok(0)
                );
                assert_eq!(cursor.advanced(emitted)?, EaCursor::at(emitted));
            }

            for (cursor, emission, selected, capacity, borrowed_offset) in [
                (Some(EaCursor::START), Single, 0..1, 12, None),
                (Some(EaCursor::at(1)), Multiple, 1..2, 13, None),
                (None, Multiple, 1..3, 30, None),
                (Some(EaCursor::START), Multiple, 0..5, 71, Some(0)),
                (Some(EaCursor::at(3)), Multiple, 3..5, 27, Some(44)),
            ] {
                let expected_next = cursor.map(|_| selected.end);
                let entries = records
                    .get(selected)
                    .ok_or(DriverError::InternalInvariantViolation)?;
                let required = packed_full_ea_length(entries)?;
                assert_eq!(required, capacity);
                assert!(
                    first_partial_ea_bytes(
                        &xattrs,
                        cursor,
                        emission,
                        entries,
                        records.len(),
                        required,
                    )
                    .is_none()
                );
                let borrowed = full_enumeration_bytes(
                    &xattrs,
                    cursor,
                    emission,
                    entries.len(),
                    records.len(),
                    required,
                );
                let packed;
                let (actual, written) = if let Some(offset) = borrowed_offset {
                    let actual = borrowed.ok_or(DriverError::InternalInvariantViolation)?;
                    let source = persisted
                        .get(offset..)
                        .ok_or(DriverError::InternalInvariantViolation)?;
                    assert_eq!(actual.as_ptr(), source.as_ptr());
                    (actual, actual.len())
                } else {
                    assert!(borrowed.is_none());
                    let (output, written) = pack_query_ea_page(
                        &xattrs,
                        cursor,
                        emission,
                        entries,
                        records.len(),
                        required,
                    )?;
                    packed = output;
                    (packed.as_slice(), written)
                };
                assert_eq!(written, required);
                assert_eq!(actual, encode_eas(entries)?.as_slice());
                let next = cursor
                    .map(|cursor| cursor.advanced(entries.len()))
                    .transpose()?;
                assert_eq!(next.map(EaCursor::next_entry), expected_next);
            }
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn named_query_keeps_order_and_short_prefixes_across_growth_boundaries() {
        let result = (|| -> DriverResult<()> {
            for count in [1_usize, 2, 3, 4, 5, 8, 9, 16, 17, 32, 33, 48, 49, 64, 81] {
                // Request 64 distinct names in lowercase, then repeat them in uppercase.
                let unique = (b'A'..=b'D').flat_map(|a| (b'A'..=b'P').map(move |b| [a, b]));
                let lowercase = unique
                    .clone()
                    .map(|name| name.map(|byte| byte.to_ascii_lowercase()));
                let mut input = DriverVec::new();
                for (index, [a, b]) in (1..=count).zip(lowercase.chain(unique.clone())) {
                    let next = if index == count { 0 } else { 8 };
                    input.try_extend_from_copy_slice(&[next, 0, 0, 0, 2, a, b, 0])?;
                }
                let names = parse_get_ea_list(input.as_slice(), EaEntryEmission::Multiple)?;
                assert_eq!(names.len(), count);
                let selected = collect_named_query_entries(DriverVec::new(), names)?;
                assert_eq!(selected.len(), count.min(64));
                for (entry, expected) in selected.iter().zip(unique) {
                    assert_eq!(entry.name.as_bytes(), expected);
                    assert!(entry.value.is_empty());
                }
                // Two-byte names with no value occupy 11 bytes, 12 if another record follows.
                for (capacity, fitted) in [(10, 0), (11, 1), (22, 1), (23, 2)] {
                    assert_eq!(
                        fitting_full_ea_prefix(selected.as_slice(), capacity)?,
                        count.min(fitted)
                    );
                }
            }
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn single_named_query_retains_the_first_name_even_when_missing() {
        let result = (|| -> DriverResult<()> {
            let present = WindowsEaRecord::from_wire(0x80, b"AB", b"v")?;
            let missing = WindowsEaRecord::from_wire(0, b"XX", b"")?;
            let stored = encode_eas(core::slice::from_ref(&present))?;
            let mut xattrs = ext4_core::XattrSet::empty();
            xattrs.insert(ea_storage_name()?, XattrValue::new(stored.as_slice())?)?;

            for (query, first, second, short, exact) in [
                ([*b"xX", *b"aB", *b"XX"], &missing, &present, 10, 11),
                ([*b"aB", *b"xX", *b"AB"], &present, &missing, 11, 12),
            ] {
                let mut bytes = DriverVec::new();
                for (next, [a, b]) in [8, 8, 0].into_iter().zip(query) {
                    bytes.try_extend_from_copy_slice(&[next, 0, 0, 0, 2, a, b, 0])?;
                }
                let prepared = PreparedEaSelection::Names(bytes);
                for emission in [EaEntryEmission::Single, EaEntryEmission::Multiple] {
                    let selection = requested_eas(
                        &prepared,
                        EaCursorPosition::Current,
                        EaCursor::at(2),
                        emission,
                    )?;
                    let WindowsEaSelection::Names(names) = selection else {
                        return Err(DriverError::InternalInvariantViolation);
                    };
                    let single = emission == EaEntryEmission::Single;
                    assert_eq!(names.len(), if single { 1 } else { 3 });
                    let selected = collect_named_query_entries(stored_eas(&xattrs)?, names)?;
                    let entries = selected.as_slice();
                    assert_eq!(entries.len(), if single { 1 } else { 2 });
                    assert_eq!(entries.first(), Some(first));
                    assert_eq!(entries.get(1), (!single).then_some(second));
                    assert_eq!(fitting_full_ea_prefix(entries, short)?, 0);
                    assert_eq!(fitting_full_ea_prefix(entries, exact)?, 1);
                    if single {
                        assert_eq!(encode_eas(entries)?.len(), exact);
                    }
                }
            }
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn named_query_matches_windows_case_missing_and_duplicate_results() {
        let result = (|| -> DriverResult<()> {
            let records = [
                WindowsEaRecord::from_wire(0x80, b"alpha", b"one")?,
                WindowsEaRecord::from_wire(0, b"bravo", b"two")?,
                WindowsEaRecord::from_wire(0, b"charlie", b"three")?,
            ];
            let stored_bytes = encode_eas(&records)?;
            let mut xattrs = ext4_core::XattrSet::empty();
            xattrs.insert(
                ea_storage_name()?,
                XattrValue::new(stored_bytes.as_slice())?,
            )?;
            let entries = stored_eas(&xattrs)?;
            let mut names = DriverVec::new();
            for name in [
                b"BRAVO".as_slice(),
                b"missing".as_slice(),
                b"AlPhA".as_slice(),
                b"bravo".as_slice(),
                b"CHARLIE".as_slice(),
                b"MISSING".as_slice(),
            ] {
                names
                    .try_push_owned(WindowsEaName::new(name)?)
                    .map_err(|error| error.into_parts().0)?;
            }
            let selected = collect_named_query_entries(entries, names)?;
            let expected = [
                WindowsEaRecord::from_wire(0, b"BRAVO", b"two")?,
                WindowsEaRecord::from_wire(0, b"MISSING", b"")?,
                WindowsEaRecord::from_wire(0x80, b"ALPHA", b"one")?,
                WindowsEaRecord::from_wire(0, b"CHARLIE", b"three")?,
            ];
            assert_eq!(selected.as_slice(), expected.as_slice());
            let packed = encode_eas(selected.as_slice())?;
            let decoded = FullEaList {
                bytes: packed.as_slice(),
            }
            .decode()?;
            assert_eq!(decoded.as_slice(), expected.as_slice());
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn canonical_name_updates_and_deletes_one_attribute() {
        let result = (|| -> DriverResult<()> {
            let first = WindowsEaRecord::from_wire(0, b"alpha", b"one")?;
            let replacement = WindowsEaRecord::from_wire(0x80, b"ALPHA", b"two")?;
            let deletion = WindowsEaRecord::from_wire(0, b"AlPhA", b"")?;
            let current = update_eas(DriverVec::new(), [first])?;
            let current = update_eas(current, [replacement])?;
            assert_eq!(current.len(), 1);
            let record = current
                .as_slice()
                .first()
                .ok_or(DriverError::InternalInvariantViolation)?;
            assert_eq!(record.value.as_bytes(), b"two");
            assert!(record.required);
            assert!(update_eas(current, [deletion])?.is_empty());
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn set_ea_stages_independent_values_until_the_last_name_is_removed() {
        let result = (|| -> DriverResult<()> {
            let mut xattrs = ext4_core::XattrSet::empty();
            let reparse = WindowsSymlinkReparsePoint::xattr_name()?;
            for (flags, spelling, payload) in [(0, b"alpha", b"one"), (0x80, b"AlPhA", b"two")] {
                let current = stored_eas_for_set(&xattrs, &reparse)?;
                let change = WindowsEaRecord::from_wire(flags, spelling, payload)?;
                let successor = update_eas(current, [change])?;
                let value = encode_ea_successor(successor)?
                    .ok_or(DriverError::InternalInvariantViolation)?;
                let expected = [WindowsEaRecord::from_wire(flags, b"ALPHA", payload)?];
                assert_eq!(value.bytes(), encode_eas(&expected)?.as_slice());
                xattrs.insert(ea_storage_name()?, value)?;
                assert_eq!(stored_eas(&xattrs)?.as_slice(), expected.as_slice());
            }
            let current = stored_eas_for_set(&xattrs, &reparse)?;
            let deletion = WindowsEaRecord::from_wire(0, b"Alpha", b"")?;
            let successor = update_eas(current, [deletion])?;
            assert_eq!(encode_ea_successor(successor)?, None);
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn set_ea_uses_the_same_snapshot_for_reparse_exclusion_and_current_eas() {
        let result = (|| -> DriverResult<()> {
            let records = [WindowsEaRecord::from_wire(0x80, b"note", b"required")?];
            let mut xattrs = ext4_core::XattrSet::empty();
            xattrs.insert(
                ea_storage_name()?,
                XattrValue::from_owned(encode_owned_ea_bytes(&records)?)?,
            )?;
            let reparse_key = WindowsSymlinkReparsePoint::xattr_name()?;
            assert_eq!(
                stored_eas_for_set(&xattrs, &reparse_key)?.as_slice(),
                records.as_slice()
            );

            let symlink = WindowsSymlinkReparsePoint::new(
                ext4_core::SymlinkTarget::new(b"dir\\target")?,
                true,
            );
            xattrs.insert(
                WindowsSymlinkReparsePoint::xattr_name()?,
                symlink.to_xattr_value()?,
            )?;
            assert_eq!(
                stored_eas_for_set(&xattrs, &reparse_key),
                Err(DriverError::EasNotSupported)
            );
            assert_eq!(stored_eas(&xattrs)?.as_slice(), records.as_slice());
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn ordered_ea_updates_keep_the_last_payload_without_copying() {
        let result = (|| -> DriverResult<()> {
            let current = update_eas(
                DriverVec::new(),
                [
                    WindowsEaRecord::from_wire(0, b"alpha", b"one")?,
                    WindowsEaRecord::from_wire(0, b"beta", b"two")?,
                    WindowsEaRecord::from_wire(0, b"gamma", b"three")?,
                ],
            )?;
            let final_alpha = WindowsEaRecord::from_wire(0x80, b"AlPhA", &[0xAB; 1024])?;
            let name_address = final_alpha.name.as_bytes().as_ptr();
            let value_address = final_alpha.value.as_bytes().as_ptr();
            let mut changes = DriverVec::new();
            for change in [
                WindowsEaRecord::from_wire(0, b"ALPHA", b"intermediate")?,
                WindowsEaRecord::from_wire(0, b"Beta", b"")?,
                WindowsEaRecord::from_wire(0x80, b"delta", b"four")?,
                final_alpha,
            ] {
                changes
                    .try_push_owned(change)
                    .map_err(|error| error.into_parts().0)?;
            }
            let updated = update_eas(current, changes)?;
            let mut records = updated.iter();
            let gamma = records
                .next()
                .ok_or(DriverError::InternalInvariantViolation)?;
            let delta = records
                .next()
                .ok_or(DriverError::InternalInvariantViolation)?;
            let alpha = records
                .next()
                .ok_or(DriverError::InternalInvariantViolation)?;
            assert!(records.next().is_none());
            assert_eq!(gamma.name.as_bytes(), b"GAMMA");
            assert!(!gamma.required);
            assert_eq!(delta.name.as_bytes(), b"DELTA");
            assert_eq!(delta.value.as_bytes(), b"four");
            assert!(delta.required);
            assert_eq!(alpha.name.as_bytes(), b"ALPHA");
            assert_eq!(alpha.value.as_bytes(), &[0xAB; 1024]);
            assert!(alpha.required);
            assert_eq!(alpha.name.as_bytes().as_ptr(), name_address);
            assert_eq!(alpha.value.as_bytes().as_ptr(), value_address);
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn canonical_ea_comparison_accepts_a_full_sized_padded_list() {
        let result = (|| -> DriverResult<()> {
            // 13-byte first record rounded to 16, then a final 10-byte overhead with no padding.
            let payload = crate::memory::try_repeated_vec(0xA5, 65_509)?;
            let records = [
                WindowsEaRecord::from_wire(0x80, b"a", b"one")?,
                WindowsEaRecord::from_wire(0, b"b", payload.as_slice())?,
            ];
            let bytes = encode_owned_ea_bytes(&records)?;
            let address = bytes.as_ptr();
            assert_eq!(bytes.len(), 65_535);
            assert_eq!(bytes.get(13..16), Some([0; 3].as_slice()));
            let fields = LittleEndianInput::new(bytes.as_slice());
            assert_eq!(fields.read_u32(wire_offset(0)), Ok(16));
            assert_eq!(fields.read_u32(wire_offset(16)), Ok(0));
            let mut xattrs = ext4_core::XattrSet::empty();
            xattrs.insert(ea_storage_name()?, XattrValue::from_owned(bytes)?)?;
            let decoded = stored_eas(&xattrs)?;
            assert_eq!(decoded.as_slice(), records.as_slice());
            let emitted = fitting_full_ea_prefix(decoded.as_slice(), 65_535)?;
            let stored = super::full_enumeration_bytes(
                &xattrs,
                Some(EaCursor::START),
                EaEntryEmission::Multiple,
                emitted,
                decoded.len(),
                65_535,
            )
            .ok_or(DriverError::InternalInvariantViolation)?;
            assert_eq!(emitted, 2);
            assert_eq!(stored.as_ptr(), address);
            assert_eq!(stored, encode_eas(decoded.as_slice())?.as_slice());
            assert_eq!(information_size_from_xattrs(&xattrs), Ok(65_528));
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn complete_ea_suffixes_borrow_storage_and_other_selections_repack() {
        use EaEntryEmission::{Multiple, Single};

        let result = (|| -> DriverResult<()> {
            let mut xattrs = ext4_core::XattrSet::empty();
            let records = [
                WindowsEaRecord::from_wire(0, b"alpha", b"one")?,
                WindowsEaRecord::from_wire(0, b"beta", b"two")?,
                WindowsEaRecord::from_wire(0x80, b"gamma", b"three")?,
            ];
            let storage = encode_owned_ea_bytes(&records)?;
            xattrs.insert(ea_storage_name()?, XattrValue::from_owned(storage)?)?;
            let decoded = stored_eas(&xattrs)?;
            let entries = decoded.as_slice();
            let image = xattrs
                .get_by_components(XattrNamespace::User, EA_XATTR_NAME)
                .ok_or(DriverError::InternalInvariantViolation)?
                .bytes();
            // The first two records have strides 20 and 16; the final record is 19 bytes.
            for (cursor, emission, selection, capacity, offset) in [
                (Some(EaCursor::START), Multiple, 0..2, 36, None),
                (Some(EaCursor::at(1)), Multiple, 1..3, 35, Some(20)),
                (Some(EaCursor::at(1)), Multiple, 1..2, 16, None),
                (Some(EaCursor::START), Single, 0..1, 17, None),
                (Some(EaCursor::at(2)), Single, 2..3, 19, Some(36)),
                (None, Multiple, 0..3, 55, None),
            ] {
                let remaining = entries
                    .get(cursor.map_or(0, EaCursor::next_entry)..)
                    .ok_or(DriverError::InternalInvariantViolation)?;
                let candidates = if emission == Single {
                    remaining
                        .get(..1)
                        .ok_or(DriverError::InternalInvariantViolation)?
                } else {
                    remaining
                };
                let selected = entries
                    .get(selection)
                    .ok_or(DriverError::InternalInvariantViolation)?;
                let emitted = fitting_full_ea_prefix(candidates, capacity)?;
                assert_eq!(emitted, selected.len());
                let packed = encode_eas(selected)?;
                assert_eq!(packed.len(), capacity);
                let borrowed = super::full_enumeration_bytes(
                    &xattrs,
                    cursor,
                    emission,
                    emitted,
                    entries.len(),
                    packed.len(),
                );
                if let Some(offset) = offset {
                    let suffix = image
                        .get(offset..)
                        .ok_or(DriverError::InternalInvariantViolation)?;
                    let actual = borrowed.ok_or(DriverError::InternalInvariantViolation)?;
                    assert_eq!(actual.as_ptr(), suffix.as_ptr());
                    assert_eq!(actual, packed.as_slice());
                } else {
                    assert!(borrowed.is_none());
                }
                assert_eq!(
                    (FullEaList {
                        bytes: packed.as_slice()
                    })
                    .decode()?
                    .as_slice(),
                    selected
                );
            }
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn owned_ea_encoding_preserves_canonical_long_records() {
        let result = (|| -> DriverResult<()> {
            let records = [
                WindowsEaRecord::from_wire(0x80, b"NOTE", &[0x5A; 1024])?,
                WindowsEaRecord::from_wire(0, b"Author", b"Windows")?,
            ];
            let canonical = encode_eas(&records)?;
            let bytes = encode_owned_ea_bytes(&records)?;
            let address = bytes.as_ptr();
            let value = XattrValue::from_owned(bytes)?;
            assert_eq!(value.bytes().as_ptr(), address);
            assert_eq!(value.bytes(), canonical.as_slice());
            let mut xattrs = ext4_core::XattrSet::empty();
            xattrs.insert(ea_storage_name()?, value)?;
            assert_eq!(stored_eas(&xattrs)?.as_slice(), records.as_slice());
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn full_length_names_and_required_flags_survive_atomic_storage() {
        let result = (|| -> DriverResult<()> {
            let name = [b'a'; 254];
            let records = [WindowsEaRecord::from_wire(0x80, &name, b"value")?];
            let bytes = encode_eas(&records)?;
            let mut xattrs = ext4_core::XattrSet::empty();
            xattrs.insert(ea_storage_name()?, XattrValue::new(bytes.as_slice())?)?;
            let attributes =
                crate::metadata::WindowsAttributes::new(wdk_sys::FILE_ATTRIBUTE_HIDDEN)?;
            let overlay = crate::metadata::WindowsOverlay::new(attributes);
            let overlay_key = crate::metadata::WindowsOverlay::attributes_xattr_name()?;
            xattrs.insert(
                crate::metadata::WindowsOverlay::attributes_xattr_name()?,
                overlay.to_xattr_value()?,
            )?;
            let stored = stored_eas(&xattrs)?;
            assert_eq!(stored.as_slice(), records.as_slice());
            assert_eq!(
                authorize_open_from_xattrs(&xattrs, true),
                Err(DriverError::AccessDenied)
            );
            authorize_open_from_xattrs(&xattrs, false)?;
            assert_eq!(
                xattrs
                    .get(&overlay_key)
                    .map(crate::metadata::WindowsOverlay::parse),
                Some(Ok(overlay))
            );
            assert_eq!(information_size_from_xattrs(&xattrs)?, 268);
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn persisted_ea_set_requires_canonical_record_bytes() {
        let result = (|| -> DriverResult<()> {
            let record = WindowsEaRecord::from_wire(0, b"ALPHA", b"one")?;
            let bytes = encode_eas(&[record])?;
            for (offset, replacement) in [(8, b'a'), (13, b'x')] {
                let mut changed = DriverVec::try_copied_from_slice(bytes.as_slice())?;
                *changed
                    .as_mut_slice()
                    .get_mut(offset)
                    .ok_or(DriverError::InternalInvariantViolation)? = replacement;
                let mut xattrs = ext4_core::XattrSet::empty();
                xattrs.insert(ea_storage_name()?, XattrValue::new(changed.as_slice())?)?;
                assert_eq!(
                    stored_eas(&xattrs),
                    Err(DriverError::InvalidWindowsMetadata)
                );
            }
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }
}
