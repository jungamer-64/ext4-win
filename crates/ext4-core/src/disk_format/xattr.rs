//! Extended-attribute domain and ext4 xattr block encoding.

use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::disk::block::BlockAddress;
use crate::disk::endian::{DiskOffset, le_u16, le_u32, put_le_u16, put_le_u32};
use crate::disk_format::inode::{FileAllocationSize, InodeId};
use crate::disk_format::superblock::{MetadataChecksum, Superblock};
use crate::error::{Error, Result};
use crate::memory::{self, FallibleVec};
use ext4_checksum::crc32c;

/// ext4 xattr header magic.
const EXT4_XATTR_MAGIC: u32 = 0xEA02_0000;
/// Inodes that may reference one external block, as other ext4 implementations enforce.
pub(crate) const MAXIMUM_BLOCK_REFERENCES: u32 = 1024;
/// Bytes occupied by an external xattr block header.
const EXT4_XATTR_BLOCK_HEADER_BYTES: usize = 32;
/// Bytes occupied by an in-inode xattr body header.
const EXT4_XATTR_INODE_HEADER_BYTES: usize = 4;
/// Bytes occupied by one serialized xattr entry before the name bytes.
const EXT4_XATTR_ENTRY_BYTES: usize = 16;
/// Bytes required for the zero terminator checked by ext4 entry iteration.
const EXT4_XATTR_TERMINATOR_BYTES: usize = 4;
/// Serialized index for `user.*`.
const EXT4_XATTR_INDEX_USER: u8 = 1;
/// Serialized index for `system.posix_acl_access`.
const EXT4_XATTR_INDEX_POSIX_ACL_ACCESS: u8 = 2;
/// Serialized index for `system.posix_acl_default`.
const EXT4_XATTR_INDEX_POSIX_ACL_DEFAULT: u8 = 3;
/// Serialized index for `trusted.*`.
const EXT4_XATTR_INDEX_TRUSTED: u8 = 4;
/// Serialized index for `security.*`.
const EXT4_XATTR_INDEX_SECURITY: u8 = 6;
/// Serialized index for generic `system.*`.
const EXT4_XATTR_INDEX_SYSTEM: u8 = 7;
/// Serialized index for ext4's private fscrypt context xattr.
const EXT4_XATTR_INDEX_ENCRYPTION: u8 = 9;

/// Builds an xattr structure field offset.
const fn disk_offset(offset: usize) -> DiskOffset {
    DiskOffset::new(offset)
}
/// Local name exposed for access ACLs at the public xattr boundary.
pub(crate) const POSIX_ACL_ACCESS_NAME: &[u8] = b"posix_acl_access";
/// Local name exposed for default ACLs at the public xattr boundary.
pub(crate) const POSIX_ACL_DEFAULT_NAME: &[u8] = b"posix_acl_default";
/// On-disk local name for ext4's private fscrypt context xattr.
const ENCRYPTION_CONTEXT_NAME: &[u8] = b"c";
/// On-disk local name for the private inode-body payload tail.
const INLINE_DATA_NAME: &[u8] = b"data";

/// External ext4 xattr namespace selected by the name prefix.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum XattrNamespace {
    /// `user.*` namespace.
    User,
    /// `system.*` namespace.
    System,
    /// `trusted.*` namespace.
    Trusted,
    /// `security.*` namespace.
    Security,
}

impl XattrNamespace {
    /// Returns the namespace prefix without the trailing dot.
    #[must_use]
    pub const fn prefix(self) -> &'static [u8] {
        match self {
            Self::User => b"user",
            Self::System => b"system",
            Self::Trusted => b"trusted",
            Self::Security => b"security",
        }
    }
}

/// Validated ext4 xattr name split into namespace and local name.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct XattrName {
    /// Namespace that owns the local name.
    namespace: XattrNamespace,
    /// Local name without the namespace prefix.
    local: Vec<u8>,
}

/// A checked public name, borrowed from the entry or a canonical ACL spelling.
#[derive(Debug, Eq, PartialEq)]
struct ValidatedXattrName<'a> {
    /// Logical namespace after decoding private disk indices.
    namespace: XattrNamespace,
    /// Validated local bytes without the namespace prefix.
    local: &'a [u8],
}

impl<'a> ValidatedXattrName<'a> {
    /// Validates the public name even for callers that only enumerate references.
    /// # Errors
    /// Rejects an empty, reserved, NUL-containing or oversized name.
    fn new(namespace: XattrNamespace, local: &'a [u8]) -> Result<Self> {
        let full_len = namespace
            .prefix()
            .len()
            .checked_add(1)
            .and_then(|len| len.checked_add(local.len()))
            .ok_or(Error::ArithmeticOverflow)?;
        if local.is_empty()
            || local.contains(&0)
            || full_len > 255
            || (namespace == XattrNamespace::System && local == INLINE_DATA_NAME)
        {
            return Err(Error::InvalidXattr);
        }
        Ok(Self { namespace, local })
    }

    /// Materializes the name when an owned public attribute is required.
    /// # Errors
    /// Propagates allocation failure.
    fn into_owned(self) -> Result<XattrName> {
        Ok(XattrName {
            namespace: self.namespace,
            local: memory::copied_slice(self.local)?,
        })
    }
}

impl XattrName {
    /// Validates a public xattr name and copies its local part into owned storage.
    ///
    /// # Errors
    /// Rejects empty or NUL-containing local names, the reserved `system.data` slot and
    /// qualified names longer than 255 bytes. Length arithmetic and allocation can fail.
    pub fn new(namespace: XattrNamespace, local: &[u8]) -> Result<Self> {
        ValidatedXattrName::new(namespace, local)?.into_owned()
    }

    /// Namespace component.
    #[must_use]
    pub const fn namespace(&self) -> XattrNamespace {
        self.namespace
    }

    /// Local name component.
    #[must_use]
    pub fn local(&self) -> &[u8] {
        &self.local
    }

    /// Fully qualified xattr name with namespace prefix.
    /// # Errors
    ///
    /// Returns an error when the qualified name allocation fails.
    pub fn qualified(&self) -> Result<Vec<u8>> {
        let full_len = self
            .namespace
            .prefix()
            .len()
            .checked_add(1)
            .and_then(|len| len.checked_add(self.local.len()))
            .ok_or(Error::ArithmeticOverflow)?;
        let mut qualified = Vec::new();
        qualified
            .try_reserve_exact(full_len)
            .map_err(|_| Error::OutOfMemory)?;
        qualified.try_extend_from_slice(self.namespace.prefix())?;
        qualified.try_push(b'.')?;
        qualified.try_extend_from_slice(&self.local)?;
        Ok(qualified)
    }

    /// Copies this xattr name without using infallible allocation.
    /// # Errors
    ///
    /// Returns an error when copying the local xattr name bytes cannot allocate.
    pub(crate) fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            namespace: self.namespace,
            local: memory::copied_slice(&self.local)?,
        })
    }
}

/// Validated xattr value bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XattrValue {
    /// Raw value bytes.
    bytes: Vec<u8>,
}

impl XattrValue {
    /// Maximum value length accepted by this domain.
    pub const MAX_BYTES: usize = 65_536;

    /// Copies a value into owned storage after checking its length.
    ///
    /// # Errors
    /// Returns `InvalidXattr` above `Self::MAX_BYTES`. An accepted value still requires
    /// storage for the copy.
    pub fn new(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > Self::MAX_BYTES {
            return Err(Error::InvalidXattr);
        }
        Ok(Self {
            bytes: memory::copied_slice(bytes)?,
        })
    }

    /// Adopts an already-owned value without reallocating or copying its bytes.
    /// # Errors
    /// Returns `InvalidXattr` above `Self::MAX_BYTES`; adopting an accepted buffer is infallible.
    pub fn from_owned(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() > Self::MAX_BYTES {
            return Err(Error::InvalidXattr);
        }
        Ok(Self { bytes })
    }

    /// Returns raw value bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Sorted unique xattr set for one inode.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XattrSet {
    /// Entries sorted by name.
    entries: Vec<XattrEntry>,
}

impl XattrSet {
    /// Creates a sorted unique set from entries.
    ///
    /// # Errors
    /// Rejects duplicate names. Converting the pairs into rows can exhaust memory, and
    /// sorting checks its index arithmetic.
    pub fn from_entries(entries: Vec<(XattrName, XattrValue)>) -> Result<Self> {
        let mut converted = Vec::new();
        converted
            .try_reserve_exact(entries.len())
            .map_err(|_| Error::OutOfMemory)?;
        for (name, value) in entries {
            converted.try_push(XattrEntry { name, value })?;
        }
        Self::from_owned_entries(converted)
    }

    /// Sorts prepared rows and admits only unique names without copying the row allocation.
    /// # Errors
    /// Returns an error for duplicate names or checked sort arithmetic failure.
    fn from_owned_entries(mut entries: Vec<XattrEntry>) -> Result<Self> {
        crate::order::heap_sort_by(&mut entries, |left, right| left.name.cmp(&right.name))?;
        if entries
            .iter()
            .zip(entries.iter().skip(1))
            .any(|(left, right)| left.name == right.name)
        {
            return Err(Error::InvalidXattr);
        }
        Ok(Self { entries })
    }

    /// Creates an empty set.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Returns true when this set has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up a value by name.
    #[must_use]
    pub fn get(&self, name: &XattrName) -> Option<&XattrValue> {
        self.entries
            .binary_search_by(|entry| entry.name.cmp(name))
            .ok()
            .and_then(|index| self.entries.get(index))
            .map(|entry| &entry.value)
    }

    /// Looks up a value by namespace and exact local name without allocating an owned key.
    ///
    /// Only existing names in this set can match; this does not construct a validated name.
    #[must_use]
    pub fn get_by_components(
        &self,
        namespace: XattrNamespace,
        local: &[u8],
    ) -> Option<&XattrValue> {
        self.entries
            .binary_search_by(|entry| {
                entry
                    .name
                    .namespace()
                    .cmp(&namespace)
                    .then_with(|| entry.name.local().cmp(local))
            })
            .ok()
            .and_then(|index| self.entries.get(index))
            .map(|entry| &entry.value)
    }

    /// Inserts or replaces one value.
    /// # Errors
    ///
    /// Returns an error when inserting a new xattr requires allocation and that allocation fails.
    pub fn insert(&mut self, name: XattrName, value: XattrValue) -> Result<()> {
        match self.entries.binary_search_by(|entry| entry.name.cmp(&name)) {
            Ok(index) => {
                if let Some(entry) = self.entries.get_mut(index) {
                    entry.value = value;
                }
            }
            Err(index) => {
                self.entries.try_insert(index, XattrEntry { name, value })?;
            }
        }
        Ok(())
    }

    /// Removes one value with checked vector compaction.
    ///
    /// # Errors
    ///
    /// Returns an error if the located vector position cannot be removed.
    pub fn remove(&mut self, name: &XattrName) -> Result<Option<XattrValue>> {
        let Ok(index) = self.entries.binary_search_by(|entry| entry.name.cmp(name)) else {
            return Ok(None);
        };
        Ok(Some(self.entries.try_remove_at(index)?.value))
    }

    /// Returns entries in stable xattr name order.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = (&XattrName, &XattrValue)> {
        self.entries.iter().map(|entry| (&entry.name, &entry.value))
    }
}

/// Complete ext4 xattr set for one inode, including private filesystem slots.
///
/// Public xattr APIs expose only `public`; filesystem-private slots are kept in
/// the same set so public xattr mutation cannot silently discard them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct InodeXattrSet {
    /// User-visible xattrs.
    public: XattrSet,
    /// ext4 private fscrypt context stored at index 9, name "c".
    encryption_context: Option<XattrValue>,
    /// Inode-body payload tail; never exposed as a public system attribute.
    inline_data: Option<XattrValue>,
}

impl InodeXattrSet {
    /// Creates an empty inode xattr set.
    #[must_use]
    pub(crate) fn empty() -> Self {
        Self {
            public: XattrSet::empty(),
            encryption_context: None,
            inline_data: None,
        }
    }

    /// Creates a complete inode xattr set from separated domains.
    #[must_use]
    pub(crate) const fn from_parts(
        public: XattrSet,
        encryption_context: Option<XattrValue>,
    ) -> Self {
        Self {
            public,
            encryption_context,
            inline_data: None,
        }
    }

    /// Public xattrs attached to the inode.
    #[must_use]
    pub(crate) const fn public(&self) -> &XattrSet {
        &self.public
    }

    /// Moves out the public set and drops the private fscrypt context and inline-data tail.
    pub(crate) fn into_public(self) -> XattrSet {
        self.public
    }

    /// Mutable public xattrs attached to the inode.
    pub(crate) const fn public_mut(&mut self) -> &mut XattrSet {
        &mut self.public
    }

    /// Raw fscrypt context xattr value, when the inode is encrypted.
    #[must_use]
    pub(crate) fn encryption_context(&self) -> Option<&XattrValue> {
        self.encryption_context.as_ref()
    }

    /// Replaces the private fscrypt context stored on this inode.
    pub(crate) fn set_encryption_context(&mut self, context: XattrValue) {
        self.encryption_context = Some(context);
    }

    /// Installs the private inode-body tail after validating inline storage.
    pub(crate) fn set_inline_data(&mut self, value: XattrValue) {
        self.inline_data = Some(value);
    }

    /// Replaces the private inode-body tail, reusing equal-length nonempty storage.
    /// # Errors
    /// Returns invalid value size, allocation, or checked-copy errors.
    pub(crate) fn replace_inline_data_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        if !bytes.is_empty()
            && let Some(tail) = &mut self.inline_data
            && tail.bytes.len() == bytes.len()
        {
            return memory::copy_exact(tail.bytes.as_mut_slice(), bytes);
        }
        self.set_inline_data(XattrValue::new(bytes)?);
        Ok(())
    }

    /// Removes inode-body payload ownership during conversion to extent storage.
    pub(crate) fn remove_inline_data(&mut self) {
        self.inline_data = None;
    }
    /// Returns true when no public or private xattrs are present.
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.public.is_empty() && self.encryption_context.is_none() && self.inline_data.is_none()
    }
}

/// One xattr entry stored by `XattrSet`.
#[derive(Clone, Debug, Eq, PartialEq)]
struct XattrEntry {
    /// Entry name.
    name: XattrName,
    /// Entry value.
    value: XattrValue,
}

/// Parses in-inode xattrs from the inode body region after `i_extra_isize`.
/// # Errors
///
/// Returns an error when a non-empty inline region has the wrong magic or malformed xattr entries.
pub(crate) fn parse_inline_xattrs(region: &[u8]) -> Result<ParsedXattrs<'_>> {
    if region.len() < EXT4_XATTR_INODE_HEADER_BYTES || region.iter().all(|byte| *byte == 0) {
        return Ok(ParsedXattrs {
            entries: Vec::new(),
        });
    }
    if le_u32(region, disk_offset(0))? != EXT4_XATTR_MAGIC {
        return Err(Error::InvalidXattr);
    }
    parse_xattr_entries(
        region,
        EXT4_XATTR_INODE_HEADER_BYTES,
        EXT4_XATTR_INODE_HEADER_BYTES,
        XattrValuePlacement::InInode,
    )
}

/// Builds a zero-filled inode region. An empty set needs no header; otherwise the header,
/// entries and values share the supplied capacity.
/// # Errors
///
/// Propagates region allocation and entry encoding failures. A nonempty set that cannot
/// fit the header or its payload returns `NoSpace`.
pub(crate) fn serialize_inline_xattrs(set: &InodeXattrSet, capacity: usize) -> Result<Vec<u8>> {
    let mut bytes = memory::repeated_vec(0_u8, capacity)?;
    if set.is_empty() {
        return Ok(bytes);
    }
    if capacity < EXT4_XATTR_INODE_HEADER_BYTES {
        return Err(Error::NoSpace);
    }
    put_le_u32(&mut bytes, disk_offset(0), EXT4_XATTR_MAGIC)?;
    serialize_xattr_entries(
        set,
        &mut bytes,
        EXT4_XATTR_INODE_HEADER_BYTES,
        EXT4_XATTR_INODE_HEADER_BYTES,
        XattrValuePlacement::InInode,
    )?;
    Ok(bytes)
}

/// Lays out the attributes of an inode body again in a body of `capacity` bytes, without the inline
/// payload. Entries keep their order, hashes and external value inodes, so no ownership changes.
/// # Errors
///
/// Returns malformed entries, allocation failure, or `NoSpace` when the attributes do not fit.
pub(crate) fn repack_inline_attributes(region: &[u8], capacity: usize) -> Result<Vec<u8>> {
    let parsed = parse_inline_xattrs(region)?;
    // Each kept entry with its name, and the value words that its hash covers.
    let mut kept: Vec<(&[u8], &[u8])> = Vec::new();
    let mut cursor = EXT4_XATTR_INODE_HEADER_BYTES;
    for attribute in &parsed.entries {
        let name_len = usize::from(*region.get(cursor).ok_or(Error::InvalidXattr)?);
        let end = cursor
            .checked_add(EXT4_XATTR_ENTRY_BYTES)
            .and_then(|end| end.checked_add(name_len))
            .ok_or(Error::ArithmeticOverflow)?;
        let entry = region.get(cursor..end).ok_or(Error::InvalidXattr)?;
        cursor = align_up(end)?;
        if matches!(attribute.slot, ParsedDiskXattrSlot::InlineData) {
            continue;
        }
        let words = match attribute.value {
            ParsedValue::Local(value) if !value.is_empty() => {
                let start = EXT4_XATTR_INODE_HEADER_BYTES
                    .checked_add(usize::from(le_u16(entry, disk_offset(2))?))
                    .ok_or(Error::ArithmeticOverflow)?;
                let end = align_up(
                    start
                        .checked_add(value.len())
                        .ok_or(Error::ArithmeticOverflow)?,
                )?;
                region
                    .get(start..end.min(region.len()))
                    .ok_or(Error::InvalidXattr)?
            }
            ParsedValue::Local(_) | ParsedValue::Inode(_) => &[],
        };
        kept.try_push((entry, words))?;
    }
    let mut bytes = memory::repeated_vec(0_u8, capacity)?;
    if kept.is_empty() {
        return Ok(bytes);
    }
    let mut entries_end = EXT4_XATTR_INODE_HEADER_BYTES
        .checked_add(EXT4_XATTR_TERMINATOR_BYTES)
        .ok_or(Error::ArithmeticOverflow)?;
    for (entry, _) in &kept {
        entries_end = entries_end
            .checked_add(align_up(entry.len())?)
            .ok_or(Error::ArithmeticOverflow)?;
    }
    if entries_end > capacity {
        return Err(Error::NoSpace);
    }
    put_le_u32(&mut bytes, disk_offset(0), EXT4_XATTR_MAGIC)?;
    let mut cursor = EXT4_XATTR_INODE_HEADER_BYTES;
    let mut value_end = align_down(capacity);
    for (entry, words) in kept {
        let end = cursor
            .checked_add(entry.len())
            .ok_or(Error::ArithmeticOverflow)?;
        memory::copy_exact(bytes.get_mut(cursor..end).ok_or(Error::NoSpace)?, entry)?;
        if !words.is_empty() {
            let start = value_end
                .checked_sub(align_up(words.len())?)
                .filter(|start| *start >= entries_end)
                .ok_or(Error::NoSpace)?;
            let words_end = start
                .checked_add(words.len())
                .ok_or(Error::ArithmeticOverflow)?;
            memory::copy_exact(
                bytes.get_mut(start..words_end).ok_or(Error::NoSpace)?,
                words,
            )?;
            let offset = start
                .checked_sub(EXT4_XATTR_INODE_HEADER_BYTES)
                .ok_or(Error::ArithmeticOverflow)?;
            put_le_u16(
                &mut bytes,
                disk_offset(cursor).checked_add_bytes(2)?,
                u16::try_from(offset).map_err(|_| Error::NoSpace)?,
            )?;
            value_end = start;
        }
        cursor = align_up(end)?;
    }
    Ok(bytes)
}

/// Parses an external xattr block and verifies its checksum when metadata
/// checksums are active.
/// # Errors
///
/// Returns an error when the block header or checksum is invalid, or the contained xattr entries are
/// malformed.
pub(crate) fn parse_external_xattr_block<'a>(
    bytes: &'a [u8],
    block: BlockAddress,
    superblock: &Superblock,
) -> Result<ParsedXattrs<'a>> {
    validate_external_xattr_block(bytes, block, superblock)?;
    parse_xattr_entries(
        bytes,
        EXT4_XATTR_BLOCK_HEADER_BYTES,
        0,
        XattrValuePlacement::ExternalBlock,
    )
}
/// Authenticates the block's recorded sharing against its recovered inode owners.
/// # Errors
///
/// Returns an error for an invalid header, checksum mismatch, or inconsistent owner count.
pub(crate) fn validate_external_xattr_ownership(
    bytes: &[u8],
    block: BlockAddress,
    superblock: &Superblock,
    owners: u32,
) -> Result<()> {
    validate_external_xattr_block(bytes, block, superblock)?;
    if external_xattr_refcount(bytes)? != owners {
        return Err(Error::InvalidXattr);
    }
    Ok(())
}

/// Reads the external xattr block reference count.
/// # Errors
///
/// Returns an error when the block magic is invalid, the reference-count field is truncated, or the
/// reference count is zero.
pub(crate) fn external_xattr_refcount(bytes: &[u8]) -> Result<u32> {
    if le_u32(bytes, disk_offset(0))? != EXT4_XATTR_MAGIC {
        return Err(Error::InvalidXattr);
    }
    let refcount = le_u32(bytes, disk_offset(4))?;
    if refcount == 0 {
        return Err(Error::InvalidXattr);
    }
    Ok(refcount)
}

/// Rewrites the external xattr block reference count and checksum.
/// # Errors
///
/// Returns an error when `refcount` is zero, the block magic is invalid, or the refcount/checksum
/// fields cannot be written.
pub(crate) fn set_external_xattr_refcount(
    bytes: &mut [u8],
    block: BlockAddress,
    superblock: &Superblock,
    refcount: u32,
) -> Result<()> {
    if refcount == 0 {
        return Err(Error::InvalidXattr);
    }
    if le_u32(bytes, disk_offset(0))? != EXT4_XATTR_MAGIC {
        return Err(Error::InvalidXattr);
    }
    put_le_u32(bytes, disk_offset(4), refcount)?;
    refresh_external_xattr_checksum(bytes, block, superblock)
}

/// Merges inline and external xattr sets while rejecting duplicate logical and
/// private slots.
/// # Errors
///
/// Rejects duplicate public names, two fscrypt contexts or two inline-data tails. Growing
/// and sorting the combined public rows can also fail.
pub(crate) fn merge_xattr_sets(left: InodeXattrSet, right: InodeXattrSet) -> Result<InodeXattrSet> {
    let mut entries = left.public.entries;
    let mut right_entries = right.public.entries;
    if entries.is_empty() {
        entries = right_entries;
    } else {
        if entries
            .len()
            .checked_add(right_entries.len())
            .is_some_and(|total| total > entries.capacity() && total <= right_entries.capacity())
        {
            core::mem::swap(&mut entries, &mut right_entries);
        }
        entries
            .try_reserve_exact(right_entries.len())
            .map_err(|_| Error::OutOfMemory)?;
        for entry in right_entries {
            entries.try_push(entry)?;
        }
    }
    let public = XattrSet::from_owned_entries(entries)?;
    let encryption_context = match (left.encryption_context, right.encryption_context) {
        (None, None) => None,
        (Some(value), None) | (None, Some(value)) => Some(value),
        (Some(_), Some(_)) => return Err(Error::InvalidXattr),
    };
    let inline_data = match (left.inline_data, right.inline_data) {
        (None, None) => None,
        (Some(value), None) | (None, Some(value)) => Some(value),
        (Some(_), Some(_)) => return Err(Error::InvalidXattr),
    };
    let mut set = InodeXattrSet::from_parts(public, encryption_context);
    set.inline_data = inline_data;
    Ok(set)
}

/// Placement rules for serialized xattr values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum XattrValuePlacement {
    /// Value offsets are relative to the first in-inode entry.
    InInode,
    /// Value offsets are absolute within the external block.
    ExternalBlock,
}

/// A structurally validated external value reference; content is admitted by the value reader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AttributeValueReference {
    /// Inode identity in the same filesystem.
    pub(crate) inode: InodeId,
    /// Exact positive value length from its owning entry.
    pub(crate) size: usize,
    /// Stored entry fingerprint authenticating name and value checksum.
    fingerprint: EntryFingerprint,
}

/// Stored `e_hash` together with both name-byte interpretations that existing writers used.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EntryFingerprint {
    /// Value recorded in the entry.
    stored: u32,
    /// Name contribution with unsigned bytes.
    name: u32,
    /// Historical signed-byte name contribution, accepted for existing attributes.
    signed_name: u32,
}

impl EntryFingerprint {
    /// Captures the stored value and both name contributions of one entry.
    fn new(stored: u32, local: &[u8]) -> Self {
        Self {
            stored,
            name: local
                .iter()
                .fold(0_u32, |state, byte| state.rotate_left(5) ^ u32::from(*byte)),
            signed_name: local.iter().fold(0_u32, |state, byte| {
                state.rotate_left(5)
                    ^ u32::from_le_bytes(i32::from(i8::from_le_bytes([*byte])).to_le_bytes())
            }),
        }
    }

    /// True when the stored value is `complete` applied to either name contribution.
    fn admits(self, complete: impl Fn(u32) -> u32) -> bool {
        self.stored == complete(self.name) || self.stored == complete(self.signed_name)
    }
}
impl AttributeValueReference {
    /// Takes ownership of complete value bytes only after validating the inode size, value CRC
    /// and entry relation.
    /// # Errors
    /// Rejects malformed length or either checksum mismatch.
    pub(crate) fn admit_value(
        self,
        header: &crate::disk_format::inode::AttributeInode,
        bytes: Vec<u8>,
        seed: u32,
    ) -> Result<XattrValue> {
        if header.data().size().to_usize()? != self.size || bytes.len() != self.size {
            return Err(Error::InvalidXattr);
        }
        let checksum = crc32c(seed, &bytes);
        if checksum != header.value_checksum() {
            return Err(Error::ChecksumMismatch);
        }
        self.verify_checksum(checksum)?;
        if bytes.len() > XattrValue::MAX_BYTES {
            return Err(Error::InvalidXattr);
        }
        Ok(XattrValue { bytes })
    }
    /// Checks the entry's name/value relation after validating the complete value checksum.
    /// # Errors
    /// Rejects a reference to another value with a different checksum.
    pub(crate) fn verify_checksum(self, checksum: u32) -> Result<()> {
        if self
            .fingerprint
            .admits(|name| name.rotate_left(16) ^ checksum)
        {
            Ok(())
        } else {
            Err(Error::InvalidXattr)
        }
    }
}
/// Storage-dependent value with local bounds already established.
#[derive(Debug, Eq, PartialEq)]
enum ParsedValue<'a> {
    /// Borrowed from a validated non-overlapping local value region.
    Local(&'a [u8]),
    /// Resolution must validate a separate allocated value inode.
    Inode(AttributeValueReference),
}
/// One structural entry before external value resolution.
#[derive(Debug, Eq, PartialEq)]
struct ParsedAttribute<'a> {
    /// Logical namespace or filesystem-private slot.
    slot: ParsedDiskXattrSlot<'a>,
    /// Local bytes or a typed reference requiring I/O validation.
    value: ParsedValue<'a>,
}
/// Validated entry storage, independent of external value admission.
#[derive(Debug)]
pub(crate) struct ParsedXattrs<'a> {
    /// Entry identities and local bounds are immutable until consumed by resolution.
    entries: Vec<ParsedAttribute<'a>>,
}
impl<'a> ParsedXattrs<'a> {
    /// Owner allocation charged for each value reference, even when its storage is shared.
    /// Value lengths round independently to complete mounted allocation clusters; the value
    /// inode's extent metadata belongs to that inode and does not increase this owner charge.
    /// # Errors
    /// Returns arithmetic overflow while rounding or summing validated value lengths.
    pub(crate) fn attribute_value_allocation(
        &self,
        superblock: Superblock,
    ) -> Result<FileAllocationSize> {
        let cluster_bytes = u64::from(superblock.cluster_size().bytes());
        let mut bytes = 0_u64;
        for reference in self.attribute_references() {
            let size = u64::try_from(reference.size).map_err(|_| Error::ArithmeticOverflow)?;
            let charge = size
                .div_ceil(cluster_bytes)
                .checked_mul(cluster_bytes)
                .ok_or(Error::ArithmeticOverflow)?;
            bytes = bytes.checked_add(charge).ok_or(Error::ArithmeticOverflow)?;
        }
        Ok(FileAllocationSize::from_bytes(bytes))
    }

    /// External references are physical entries, independent of shared-block owner count.
    pub(crate) fn attribute_references(
        &self,
    ) -> impl Iterator<Item = AttributeValueReference> + '_ {
        self.entries.iter().filter_map(|entry| match entry.value {
            ParsedValue::Inode(reference) => Some(reference),
            ParsedValue::Local(_) => None,
        })
    }
    /// Borrows the private payload from the original inode body without resolving other values.
    pub(crate) fn inline_data(&self) -> Option<&'a [u8]> {
        self.entries
            .iter()
            .find_map(|entry| match (&entry.slot, &entry.value) {
                (ParsedDiskXattrSlot::InlineData, ParsedValue::Local(bytes)) => Some(*bytes),
                _ => None,
            })
    }
    /// Payload replacement cannot change any other attribute value or external-inode binding.
    /// Parsed tables have unique slots; physical entry order does not define attribute identity.
    pub(crate) fn same_non_payload_bindings(&self, other: &Self) -> bool {
        let attributes =
            |entry: &&ParsedAttribute<'_>| !matches!(entry.slot, ParsedDiskXattrSlot::InlineData);
        self.entries.iter().filter(attributes).count()
            == other.entries.iter().filter(attributes).count()
            && self
                .entries
                .iter()
                .filter(attributes)
                .all(|entry| other.entries.iter().any(|candidate| candidate == entry))
    }

    /// Resolves external storage before publishing a complete opaque attribute set.
    /// # Errors
    /// Propagates value admission, allocation and duplicate-slot failures.
    pub(crate) fn resolve(
        self,
        mut resolve: impl FnMut(AttributeValueReference) -> Result<XattrValue>,
    ) -> Result<InodeXattrSet> {
        let mut public = Vec::new();
        let mut encryption_context = None;
        let mut inline_data = None;
        for entry in self.entries {
            let value = match entry.value {
                ParsedValue::Local(bytes) => XattrValue::new(bytes)?,
                ParsedValue::Inode(reference) => {
                    let value = resolve(reference)?;
                    if value.bytes().len() != reference.size {
                        return Err(Error::InvalidXattr);
                    }
                    value
                }
            };
            match entry.slot {
                ParsedDiskXattrSlot::Public(name) => public.try_push(XattrEntry {
                    name: name.into_owned()?,
                    value,
                })?,
                ParsedDiskXattrSlot::EncryptionContext => {
                    if encryption_context.replace(value).is_some() {
                        return Err(Error::InvalidXattr);
                    }
                }
                ParsedDiskXattrSlot::InlineData => {
                    if inline_data.replace(value).is_some() {
                        return Err(Error::InvalidXattr);
                    }
                }
            }
        }
        let mut set =
            InodeXattrSet::from_parts(XattrSet::from_owned_entries(public)?, encryption_context);
        set.inline_data = inline_data;
        Ok(set)
    }
}
/// Temporary entry coordinates, not exposed until the complete table boundary is known.
#[derive(Debug)]
struct ParsedDiskXattr<'a> {
    /// Validated logical slot.
    slot: ParsedDiskXattrSlot<'a>,
    /// Local value position or an external inode identity.
    value: ParsedDiskValue,
}

/// Value placement recorded by one entry before the table boundary admits local bytes.
#[derive(Debug)]
enum ParsedDiskValue {
    /// Bytes inside the same storage, authenticated by a nonzero in-inode hash.
    Local {
        /// Offset relative to the selected value base.
        offset: usize,
        /// Value length.
        size: usize,
        /// Stored entry hash and its name contributions.
        fingerprint: EntryFingerprint,
    },
    /// Value held by an EA inode.
    Inode(AttributeValueReference),
}

/// Parsed xattr slot before values have been copied into owned sets.
#[derive(Debug, Eq, PartialEq)]
enum ParsedDiskXattrSlot<'a> {
    /// User-visible xattr, validated before any value resolution.
    Public(ValidatedXattrName<'a>),
    /// ext4 private fscrypt context.
    EncryptionContext,
    /// Payload tail required by the inline-data flag.
    InlineData,
}

/// ext4 entry sort key.
#[derive(Clone, Debug, Eq, PartialEq)]
struct DiskXattrKey<'name> {
    /// On-disk xattr namespace index.
    index: u8,
    /// Borrowed public name or a static private/ACL spelling.
    local: &'name [u8],
}

impl DiskXattrKey<'_> {
    /// Returns the ext4 disk order for xattr entries.
    fn cmp_disk(&self, other: &Self) -> Ordering {
        cmp_disk_xattr_keys((self.index, self.local), (other.index, other.local))
    }
}

/// Compares on-disk keys by namespace index, then name length, then name bytes.
fn cmp_disk_xattr_keys(
    (left_index, left): (u8, &[u8]),
    (right_index, right): (u8, &[u8]),
) -> Ordering {
    left_index
        .cmp(&right_index)
        .then_with(|| left.len().cmp(&right.len()))
        .then_with(|| left.cmp(right))
}

/// Parses xattr entries from a complete in-inode region or external block.
/// # Errors
///
/// Returns an error when entry headers are truncated, disk keys are unsorted or unsupported, value
/// ranges overlap entries or leave storage, or logical slots collide.
fn parse_xattr_entries<'a>(
    storage: &'a [u8],
    entry_offset: usize,
    value_base: usize,
    placement: XattrValuePlacement,
) -> Result<ParsedXattrs<'a>> {
    let mut cursor = entry_offset;
    let mut parsed: Vec<ParsedDiskXattr<'a>> = Vec::new();
    let mut previous_key = None;

    let (mut entry, entries_end, mut remaining) = loop {
        if cursor
            .checked_add(EXT4_XATTR_TERMINATOR_BYTES)
            .ok_or(Error::ArithmeticOverflow)?
            > storage.len()
        {
            return Err(Error::InvalidXattr);
        }
        if le_u32(storage, disk_offset(cursor))? == 0 {
            let entries_end = align_up(
                cursor
                    .checked_add(EXT4_XATTR_TERMINATOR_BYTES)
                    .ok_or(Error::ArithmeticOverflow)?,
            )?;
            let mut remaining = parsed.into_iter();
            let Some(entry) = remaining.next() else {
                return Ok(ParsedXattrs {
                    entries: Vec::new(),
                });
            };
            break (entry, entries_end, remaining);
        }

        let header_end = cursor
            .checked_add(EXT4_XATTR_ENTRY_BYTES)
            .ok_or(Error::ArithmeticOverflow)?;
        if header_end > storage.len() {
            return Err(Error::InvalidXattr);
        }
        let name_len = usize::from(*storage.get(cursor).ok_or(Error::InvalidXattr)?);
        let index = *storage
            .get(cursor.checked_add(1).ok_or(Error::ArithmeticOverflow)?)
            .ok_or(Error::InvalidXattr)?;
        let value_offset = usize::from(le_u16(storage, disk_offset(cursor).checked_add_bytes(2)?)?);
        let value_inum = le_u32(storage, disk_offset(cursor).checked_add_bytes(4)?)?;
        let value_size =
            usize::try_from(le_u32(storage, disk_offset(cursor).checked_add_bytes(8)?)?)
                .map_err(|_| Error::ArithmeticOverflow)?;
        let entry_hash = le_u32(storage, disk_offset(cursor).checked_add_bytes(12)?)?;
        if value_inum != 0
            && (value_offset != 0 || value_size == 0 || value_size > XattrValue::MAX_BYTES)
        {
            return Err(Error::InvalidXattr);
        }

        let name_start = header_end;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or(Error::ArithmeticOverflow)?;
        let local = storage
            .get(name_start..name_end)
            .ok_or(Error::InvalidXattr)?;
        let key = (index, local);
        if placement == XattrValuePlacement::ExternalBlock
            && let Some(previous) = previous_key
            && cmp_disk_xattr_keys(previous, key) != Ordering::Less
        {
            return Err(Error::InvalidXattr);
        }
        let fingerprint = EntryFingerprint::new(entry_hash, local);
        let value = if value_inum == 0 {
            ParsedDiskValue::Local {
                offset: value_offset,
                size: value_size,
                fingerprint,
            }
        } else {
            ParsedDiskValue::Inode(AttributeValueReference {
                inode: InodeId::try_from(value_inum)?,
                size: value_size,
                fingerprint,
            })
        };
        previous_key = Some(key);
        let slot = logical_slot(index, local)?;
        if parsed.iter().any(|entry| {
            matches!(
                (&slot, &entry.slot),
                (
                    ParsedDiskXattrSlot::EncryptionContext,
                    ParsedDiskXattrSlot::EncryptionContext
                ) | (
                    ParsedDiskXattrSlot::InlineData,
                    ParsedDiskXattrSlot::InlineData
                )
            )
        }) {
            return Err(Error::InvalidXattr);
        }

        if matches!(slot, ParsedDiskXattrSlot::InlineData)
            && (placement != XattrValuePlacement::InInode
                || matches!(value, ParsedDiskValue::Inode(_)))
        {
            return Err(Error::InvalidXattr);
        }
        let entry = ParsedDiskXattr { slot, value };
        // A complete terminator proves this first header is the entire table.
        // Otherwise preserve the original push and the next header's error order.
        if parsed.is_empty()
            && let Ok(next) = align_up(name_end)
            && let Some(end) = next.checked_add(EXT4_XATTR_TERMINATOR_BYTES)
            && storage.get(next..end) == Some(&[0; EXT4_XATTR_TERMINATOR_BYTES])
        {
            break (entry, align_up(end)?, parsed.into_iter());
        }
        parsed.try_push(entry)?;
        cursor = align_up(name_end)?;
    };

    let mut entries = Vec::new();
    loop {
        let value = match entry.value {
            ParsedDiskValue::Inode(reference) => ParsedValue::Inode(reference),
            ParsedDiskValue::Local {
                offset,
                size,
                fingerprint,
            } => {
                let (value, words): (&[u8], &[u8]) = if size == 0 {
                    (&[], &[])
                } else {
                    let start = value_base
                        .checked_add(offset)
                        .ok_or(Error::ArithmeticOverflow)?;
                    let end = start.checked_add(size).ok_or(Error::ArithmeticOverflow)?;
                    if start % 4 != 0 || start < entries_end {
                        return Err(Error::InvalidXattr);
                    }
                    let value = storage.get(start..end).ok_or(Error::InvalidXattr)?;
                    let padded_end = core::cmp::min(align_up(end)?, storage.len());
                    (
                        value,
                        storage.get(start..padded_end).ok_or(Error::InvalidXattr)?,
                    )
                };
                // In-inode writers may leave e_hash zero; a recorded hash must still identify the
                // entry. External-block hashes serve block sharing and are not admission evidence.
                if placement == XattrValuePlacement::InInode
                    && fingerprint.stored != 0
                    && !fingerprint.admits(|name| value_fingerprint(name, words))
                {
                    return Err(Error::InvalidXattr);
                }
                ParsedValue::Local(value)
            }
        };
        entries.try_push(ParsedAttribute {
            slot: entry.slot,
            value,
        })?;
        let Some(next) = remaining.next() else {
            break;
        };
        entry = next;
    }
    Ok(ParsedXattrs { entries })
}

/// Builds local plan rows in disk order before checking their fit in the region.
/// # Errors
/// Propagates allocation or checked ordering failure, or rejects private inline data
/// in an external block.
fn planned_disk_entries(
    set: &InodeXattrSet,
    placement: XattrValuePlacement,
) -> Result<Vec<PlannedAttribute<'_>>> {
    let accepts_inline = placement == XattrValuePlacement::InInode;
    let count = set
        .public
        .entries
        .len()
        .checked_add(usize::from(set.encryption_context.is_some()))
        .and_then(|count| {
            count.checked_add(usize::from(accepts_inline && set.inline_data.is_some()))
        })
        .ok_or(Error::ArithmeticOverflow)?;
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(count)
        .map_err(|_| Error::OutOfMemory)?;
    for entry in &set.public.entries {
        entries.try_push(PlannedAttribute::local(disk_key(&entry.name), &entry.value))?;
    }
    if let Some(value) = &set.encryption_context {
        entries.try_push(PlannedAttribute::local(
            DiskXattrKey {
                index: EXT4_XATTR_INDEX_ENCRYPTION,
                local: ENCRYPTION_CONTEXT_NAME,
            },
            value,
        ))?;
    }
    if let Some(value) = &set.inline_data {
        if !accepts_inline {
            return Err(Error::NoSpace);
        }
        entries.try_push(PlannedAttribute::local(
            DiskXattrKey {
                index: EXT4_XATTR_INDEX_SYSTEM,
                local: INLINE_DATA_NAME,
            },
            value,
        ))?;
    }
    crate::order::heap_sort_by(&mut entries, |left, right| left.key.cmp_disk(&right.key))?;
    Ok(entries)
}

/// Maximum inode-body payload tail while keeping every other attribute in the same body.
/// # Errors
/// Returns `NoSpace` when the entries and other values will not fit, or
/// `ArithmeticOverflow` when checking their aligned sizes overflows.
pub(crate) fn inline_data_capacity(
    set: &InodeXattrSet,
    capacity: usize,
    values: AttributeValueStorage,
) -> Result<usize> {
    // Each aligned entry contributes the same size regardless of disk order.
    let name_lengths = set
        .public
        .entries()
        .map(|(name, _)| disk_key(name).local.len())
        .chain(
            set.encryption_context
                .is_some()
                .then_some(ENCRYPTION_CONTEXT_NAME.len()),
        )
        .chain(set.inline_data.is_some().then_some(INLINE_DATA_NAME.len()));
    let mut occupied = serialized_entries_end(EXT4_XATTR_INODE_HEADER_BYTES, name_lengths)?;
    if values == AttributeValueStorage::LocalOnly {
        // The private payload's header counts, but its old bytes will be replaced.
        let other_values = set
            .public
            .entries()
            .map(|(_, value)| value)
            .chain(set.encryption_context.iter());
        for value in other_values {
            occupied = occupied
                .checked_add(align_up(value.bytes().len())?)
                .ok_or(Error::ArithmeticOverflow)?;
        }
    }
    align_down(capacity)
        .checked_sub(occupied)
        .ok_or(Error::NoSpace)
}

/// Media-format capability for out-of-line attribute values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AttributeValueStorage {
    /// Every value must fit inside the selected attribute region.
    LocalOnly,
    /// Values may be stored in separate allocated value inodes.
    Inodes,
}
/// Location of a completely staged, checksummed external value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AttributeValueLocation {
    /// Separate value inode, never a namespace object.
    pub(crate) inode: InodeId,
    /// Exact opaque value length.
    pub(crate) size: usize,
    /// Whole-value CRC using the filesystem seed.
    pub(crate) checksum: u32,
}
/// Selected value placement before inode allocations are admitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PlannedValueStorage {
    /// Payload remains in the entry's physical region.
    Local,
    /// A new value inode must be completely staged before encoding this entry.
    Inode,
}
/// One prepared immutable value and its selected physical representation.
#[derive(Debug)]
struct PlannedAttribute<'value> {
    /// The exact format key to encode.
    key: DiskXattrKey<'value>,
    /// The original value, borrowed until it is encoded or staged.
    value: &'value XattrValue,
    /// Selected by the pure layout admission pass.
    storage: PlannedValueStorage,
}
impl<'value> PlannedAttribute<'value> {
    /// Starts with local storage; layout may promote eligible values to value inodes.
    const fn local(key: DiskXattrKey<'value>, value: &'value XattrValue) -> Self {
        Self {
            key,
            value,
            storage: PlannedValueStorage::Local,
        }
    }
}
/// Complete layout admission, consumed before any allocation-bearing value preparation.
#[derive(Debug)]
pub(crate) struct XattrStoragePlan<'value> {
    /// Entry identities and placement have one owner and cannot change during binding.
    entries: Vec<PlannedAttribute<'value>>,
    /// Local offset origin selected by the containing format.
    placement: XattrValuePlacement,
    /// Exact region capacity that layout admission proved sufficient.
    capacity: usize,
}
/// Admitted division of one inode's attributes between its body and one external block.
#[derive(Debug)]
pub(crate) struct XattrLayout<'value> {
    /// Rows stored in the inode body, possibly none.
    pub(crate) body: XattrStoragePlan<'value>,
    /// Rows that the body cannot hold.
    pub(crate) block: Option<XattrStoragePlan<'value>>,
}

impl<'value> XattrLayout<'value> {
    /// Selects every row's region before allocating any external value.
    ///
    /// Small per-inode rows stay in the body, so a large value that many inodes repeat is alone
    /// in its block and that block can be shared.
    /// # Errors
    /// Tries a different region or storage policy only after `NoSpace`. Other planning
    /// failures propagate immediately.
    pub(crate) fn for_inode(
        set: &'value InodeXattrSet,
        body: usize,
        block: usize,
        values: AttributeValueStorage,
    ) -> Result<Self> {
        use XattrValuePlacement::{ExternalBlock, InInode};
        let local = AttributeValueStorage::LocalOnly;
        match XattrStoragePlan::prepare(set, body, InInode, local) {
            Ok(body) => return Ok(Self { body, block: None }),
            Err(Error::NoSpace) => {}
            Err(error) => return Err(error),
        }
        match Self::divided(set, body, block) {
            Ok(layout) => return Ok(layout),
            Err(Error::NoSpace) => {}
            Err(error) => return Err(error),
        }
        if values == local {
            return Err(Error::NoSpace);
        }
        match XattrStoragePlan::prepare(set, body, InInode, values) {
            Ok(body) => return Ok(Self { body, block: None }),
            Err(Error::NoSpace) => {}
            Err(error) => return Err(error),
        }
        Ok(Self {
            body: XattrStoragePlan {
                entries: Vec::new(),
                placement: InInode,
                capacity: body,
            },
            block: Some(XattrStoragePlan::prepare(
                set,
                block,
                ExternalBlock,
                values,
            )?),
        })
    }

    /// Moves the largest rows out of the body until the rest fits. Inline file data cannot
    /// leave the body, and the per-inode encryption context leaves it only as a last resort.
    /// # Errors
    /// Returns `NoSpace` if neither region can hold its part. Row preparation, checked sizing
    /// and allocation can also fail.
    fn divided(set: &'value InodeXattrSet, body: usize, block: usize) -> Result<Self> {
        use XattrValuePlacement::{ExternalBlock, InInode};
        let mut kept = planned_disk_entries(set, InInode)?;
        let mut moved = Vec::new();
        moved
            .try_reserve_exact(kept.len())
            .map_err(|_| Error::OutOfMemory)?;
        while !kept.is_empty() && XattrStoragePlan::local_charge(&kept, InInode)? > align_down(body)
        {
            let (index, _) = kept
                .iter()
                .enumerate()
                .filter(|(_, entry)| {
                    !(entry.key.index == EXT4_XATTR_INDEX_SYSTEM
                        && entry.key.local == INLINE_DATA_NAME)
                })
                .max_by_key(|(_, entry)| {
                    (
                        entry.key.index != EXT4_XATTR_INDEX_ENCRYPTION,
                        entry.value.bytes().len(),
                    )
                })
                .ok_or(Error::NoSpace)?;
            moved.try_push(kept.try_remove_at(index)?)?;
        }
        crate::order::heap_sort_by(&mut moved, |left, right| left.key.cmp_disk(&right.key))?;
        if XattrStoragePlan::local_charge(&moved, ExternalBlock)? > align_down(block) {
            return Err(Error::NoSpace);
        }
        Ok(Self {
            body: XattrStoragePlan {
                entries: kept,
                placement: InInode,
                capacity: body,
            },
            block: Some(XattrStoragePlan {
                entries: moved,
                placement: ExternalBlock,
                capacity: block,
            }),
        })
    }
}

/// Resolved wire value whose representation no longer includes pending allocation.
#[derive(Debug)]
enum EncodedValue<'value> {
    /// Complete local value, borrowed until copied into the owned output region.
    Local(&'value XattrValue),
    /// Complete staged external-value identity and checksum.
    Inode(AttributeValueLocation),
}
/// Borrowed form of either kind of fully resolved wire value.
#[derive(Clone, Copy)]
enum EncodedValueView<'row> {
    /// The planned or resolved row points to the same original local bytes.
    Local(&'row XattrValue),
    /// Already allocated, staged value-inode information.
    Inode(&'row AttributeValueLocation),
}
impl<'row> EncodedValueView<'row> {
    /// Local bytes participate in the containing region's offset allocation.
    fn local(self) -> Option<&'row [u8]> {
        match self {
            Self::Local(value) => Some(value.bytes()),
            Self::Inode(_) => None,
        }
    }
    /// Value length is independent of its physical representation.
    fn size(self) -> usize {
        match self {
            Self::Local(value) => value.bytes().len(),
            Self::Inode(value) => value.size,
        }
    }
    /// Zero selects local storage on disk.
    fn inode(self) -> u32 {
        match self {
            Self::Local(_) => 0,
            Self::Inode(value) => value.inode.as_u32(),
        }
    }
}
/// One fully resolved entry available to the format encoder.
#[derive(Debug)]
struct EncodedAttribute<'value> {
    /// Complete key.
    key: DiskXattrKey<'value>,
    /// Complete local payload or external location.
    value: EncodedValue<'value>,
}
/// Borrowed row shared by both on-disk placement encoders.
struct EncodedAttributeView<'row> {
    /// Disk key from the already sorted row.
    key: &'row DiskXattrKey<'row>,
    /// Complete local payload or bound inode location.
    value: EncodedValueView<'row>,
}
impl<'row> EncodedAttributeView<'row> {
    /// Projects a row from a table already proved to contain only local values.
    fn local(entry: &'row PlannedAttribute<'row>) -> Self {
        Self {
            key: &entry.key,
            value: EncodedValueView::Local(entry.value),
        }
    }

    /// Projects a row whose placement and any value-inode binding are complete.
    fn resolved(entry: &'row EncodedAttribute<'row>) -> Self {
        Self {
            key: &entry.key,
            value: match &entry.value {
                EncodedValue::Local(value) => EncodedValueView::Local(value),
                EncodedValue::Inode(location) => EncodedValueView::Inode(location),
            },
        }
    }
}

/// Borrows one bound table without allocating a different row collection.
enum BoundEntryIter<'row> {
    /// Layout-admitted table containing only local rows.
    Local(core::slice::Iter<'row, PlannedAttribute<'row>>),
    /// Separately bound table containing value-inode rows as well as any local rows.
    Resolved(core::slice::Iter<'row, EncodedAttribute<'row>>),
}
impl<'row> Iterator for BoundEntryIter<'row> {
    type Item = EncodedAttributeView<'row>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Local(entries) => entries.next().map(EncodedAttributeView::local),
            Self::Resolved(entries) => entries.next().map(EncodedAttributeView::resolved),
        }
    }
}
impl DoubleEndedIterator for BoundEntryIter<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Local(entries) => entries.next_back().map(EncodedAttributeView::local),
            Self::Resolved(entries) => entries.next_back().map(EncodedAttributeView::resolved),
        }
    }
}

/// Sorted bound rows, with placement in the same tag as the table representation.
#[derive(Debug)]
enum BoundEntries<'value> {
    /// Admitted inode body with no pending value-inode allocations.
    LocalInInode(Vec<PlannedAttribute<'value>>),
    /// Admitted external block with no pending value-inode allocations.
    LocalInBlock(Vec<PlannedAttribute<'value>>),
    /// Inode-body rows with every value-inode location resolved.
    ResolvedInInode(Vec<EncodedAttribute<'value>>),
    /// External-block rows with every value-inode location resolved.
    ResolvedInBlock(Vec<EncodedAttribute<'value>>),
}
impl BoundEntries<'_> {
    /// Returns the region's assignment without needing a second stored discriminant.
    const fn placement(&self) -> XattrValuePlacement {
        match self {
            Self::LocalInInode(_) | Self::ResolvedInInode(_) => XattrValuePlacement::InInode,
            Self::LocalInBlock(_) | Self::ResolvedInBlock(_) => XattrValuePlacement::ExternalBlock,
        }
    }

    /// Reports whether the admitted table contains any rows.
    fn is_empty(&self) -> bool {
        match self {
            Self::LocalInInode(entries) | Self::LocalInBlock(entries) => entries.is_empty(),
            Self::ResolvedInInode(entries) | Self::ResolvedInBlock(entries) => entries.is_empty(),
        }
    }

    /// Projects the same row representation in forward or reverse disk order.
    fn iter(&self) -> BoundEntryIter<'_> {
        match self {
            Self::LocalInInode(entries) | Self::LocalInBlock(entries) => {
                BoundEntryIter::Local(entries.iter())
            }
            Self::ResolvedInInode(entries) | Self::ResolvedInBlock(entries) => {
                BoundEntryIter::Resolved(entries.iter())
            }
        }
    }
}

/// Every external value has been staged; encoding cannot start another value allocation.
#[derive(Debug)]
pub(crate) struct BoundXattrs<'value> {
    /// The admitted placement and its disk-order entries with no pending allocations.
    entries: BoundEntries<'value>,
    /// Admitted local region size.
    capacity: usize,
}
impl<'value> XattrStoragePlan<'value> {
    /// Returns a region's aligned charge before any local row is promoted to a value inode.
    /// # Errors
    /// Propagates overflow in the entry table, terminator or aligned value lengths.
    fn local_charge(
        entries: &[PlannedAttribute<'_>],
        placement: XattrValuePlacement,
    ) -> Result<usize> {
        let offset = match placement {
            XattrValuePlacement::InInode => EXT4_XATTR_INODE_HEADER_BYTES,
            XattrValuePlacement::ExternalBlock => EXT4_XATTR_BLOCK_HEADER_BYTES,
        };
        let mut charge =
            serialized_entries_end(offset, entries.iter().map(|entry| entry.key.local.len()))?;
        for entry in entries {
            charge = charge
                .checked_add(align_up(entry.value.bytes().len())?)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        Ok(charge)
    }

    /// Fits an aligned region without staging writes. If value inodes are allowed, moves the
    /// largest eligible local values out first; `system.data` must remain in the region.
    /// # Errors
    /// An overfull region yields `NoSpace` if local storage is mandatory or no eligible value
    /// remains. Entry preparation, checked sizing and allocation can also fail.
    fn prepare(
        set: &'value InodeXattrSet,
        capacity: usize,
        placement: XattrValuePlacement,
        values: AttributeValueStorage,
    ) -> Result<Self> {
        let mut entries = planned_disk_entries(set, placement)?;
        let mut charge = Self::local_charge(&entries, placement)?;
        while charge > align_down(capacity) {
            if values == AttributeValueStorage::LocalOnly {
                return Err(Error::NoSpace);
            }
            let candidate = entries
                .iter_mut()
                .filter(|entry| {
                    entry.storage == PlannedValueStorage::Local
                        && !entry.value.bytes().is_empty()
                        && !(entry.key.index == EXT4_XATTR_INDEX_SYSTEM
                            && entry.key.local == INLINE_DATA_NAME)
                })
                .max_by_key(|entry| entry.value.bytes().len())
                .ok_or(Error::NoSpace)?;
            charge = charge
                .checked_sub(align_up(candidate.value.bytes().len())?)
                .ok_or(Error::ArithmeticOverflow)?;
            candidate.storage = PlannedValueStorage::Inode;
        }
        Ok(Self {
            entries,
            placement,
            capacity,
        })
    }
    /// Consumes layout admission and prepares exactly the external values that layout requires.
    /// # Errors
    /// Propagates value preparation, allocation or mismatched prepared-size failure.
    pub(crate) fn bind(
        self,
        mut allocate: impl FnMut(&[u8]) -> Result<AttributeValueLocation>,
    ) -> Result<BoundXattrs<'value>> {
        let Self {
            entries: planned,
            placement,
            capacity,
        } = self;
        if planned
            .iter()
            .all(|entry| entry.storage == PlannedValueStorage::Local)
        {
            let entries = match placement {
                XattrValuePlacement::InInode => BoundEntries::LocalInInode(planned),
                XattrValuePlacement::ExternalBlock => BoundEntries::LocalInBlock(planned),
            };
            return Ok(BoundXattrs { entries, capacity });
        }

        let mut entries = Vec::new();
        entries
            .try_reserve_exact(planned.len())
            .map_err(|_| Error::OutOfMemory)?;
        for entry in planned {
            let value = match entry.storage {
                PlannedValueStorage::Local => EncodedValue::Local(entry.value),
                PlannedValueStorage::Inode => {
                    let location = allocate(entry.value.bytes())?;
                    if location.size != entry.value.bytes().len() {
                        return Err(Error::InvalidXattr);
                    }
                    EncodedValue::Inode(location)
                }
            };
            entries.try_push(EncodedAttribute {
                key: entry.key,
                value,
            })?;
        }
        let entries = match placement {
            XattrValuePlacement::InInode => BoundEntries::ResolvedInInode(entries),
            XattrValuePlacement::ExternalBlock => BoundEntries::ResolvedInBlock(entries),
        };
        Ok(BoundXattrs { entries, capacity })
    }
}
impl BoundXattrs<'_> {
    /// The containing region fixed by layout admission.
    pub(crate) const fn placement(&self) -> XattrValuePlacement {
        self.entries.placement()
    }
    /// Encodes the complete admitted inode body.
    /// # Errors
    /// Rejects wrong placement or physical allocation/encoding failure.
    pub(crate) fn inline_bytes(&self) -> Result<Vec<u8>> {
        if self.placement() != XattrValuePlacement::InInode {
            return Err(Error::InvalidXattr);
        }
        let mut bytes = memory::repeated_vec(0, self.capacity)?;
        self.write_zeroed_inline_body(&mut bytes)?;
        Ok(bytes)
    }

    /// Rebuilds an exact, detached User-local inode body without allocating a second image.
    /// Other layouts or widths return false before writing; the caller retains its old path.
    /// # Errors
    /// Propagates destination and encoding failures without publishing the private working copy.
    pub(crate) fn try_write_user_inline<'region>(
        &self,
        destination: impl FnOnce() -> Result<&'region mut [u8]>,
    ) -> Result<bool> {
        let BoundEntries::LocalInInode(entries) = &self.entries else {
            return Ok(false);
        };
        if entries.is_empty()
            || !self.capacity.is_multiple_of(4)
            || u16::try_from(self.capacity).is_err()
            || !entries.iter().all(|entry| {
                entry.key.index == EXT4_XATTR_INDEX_USER
                    && u8::try_from(entry.key.local.len()).is_ok()
            })
        {
            return Ok(false);
        }
        let bytes = destination()?;
        if bytes.len() != self.capacity {
            return Ok(false);
        }
        // LocalInInode already fits the combined aligned entry, terminator and value charge.
        // This complete region also bounds every serialized name, size and offset.
        bytes.fill(0);
        self.write_zeroed_inline_body(bytes)?;
        Ok(true)
    }

    /// Serializes the admitted body over known zero padding and a zero terminator.
    /// # Errors
    /// Propagates a header, bound or field-width failure.
    fn write_zeroed_inline_body(&self, bytes: &mut [u8]) -> Result<()> {
        if self.entries.is_empty() {
            return Ok(());
        }
        put_le_u32(bytes, disk_offset(0), EXT4_XATTR_MAGIC)?;
        self.write_into(
            bytes,
            EXT4_XATTR_INODE_HEADER_BYTES,
            EXT4_XATTR_INODE_HEADER_BYTES,
        )
    }

    /// Whether every value is stored beside its entry, so equal tables have equal bytes.
    pub(crate) const fn is_local(&self) -> bool {
        matches!(
            self.entries,
            BoundEntries::LocalInInode(_) | BoundEntries::LocalInBlock(_)
        )
    }

    /// Whether an existing external block holds exactly this table. The reference count, block
    /// checksum and other header fields belong to the block and take no part.
    /// # Errors
    /// Rejects wrong placement or physical allocation/encoding failure.
    pub(crate) fn matches_external(
        &self,
        existing: &[u8],
        block: BlockAddress,
        superblock: &Superblock,
    ) -> Result<bool> {
        let encoded = self.external_bytes(block, superblock)?;
        Ok(encoded.get(EXT4_XATTR_BLOCK_HEADER_BYTES..)
            == existing.get(EXT4_XATTR_BLOCK_HEADER_BYTES..))
    }

    /// Encodes one complete external block with its physical checksum domain.
    /// # Errors
    /// Rejects wrong placement, empty block or physical allocation/encoding failure.
    pub(crate) fn external_bytes(
        &self,
        block: BlockAddress,
        superblock: &Superblock,
    ) -> Result<Vec<u8>> {
        if self.placement() != XattrValuePlacement::ExternalBlock || self.entries.is_empty() {
            return Err(Error::InvalidXattr);
        }
        let mut bytes = memory::repeated_vec(0, self.capacity)?;
        put_le_u32(&mut bytes, disk_offset(0), EXT4_XATTR_MAGIC)?;
        put_le_u32(&mut bytes, disk_offset(4), 1)?;
        put_le_u32(&mut bytes, disk_offset(8), 1)?;
        self.write_into(&mut bytes, EXT4_XATTR_BLOCK_HEADER_BYTES, 0)?;
        refresh_external_xattr_checksum(&mut bytes, block, superblock)?;
        Ok(bytes)
    }
    /// Writes already bound entries; allocation choices cannot change at this phase.
    /// # Errors
    /// Rejects inconsistent region capacity, offsets or field widths.
    fn write_into(&self, storage: &mut [u8], entry_offset: usize, value_base: usize) -> Result<()> {
        if storage.len() != self.capacity {
            return Err(Error::InvalidXattr);
        }
        let entries = &self.entries;
        let placement = self.placement();
        let entries_end = serialized_entries_end(
            entry_offset,
            entries.iter().map(|entry| entry.key.local.len()),
        )?;
        if entries_end > storage.len() {
            return Err(Error::NoSpace);
        }

        let mut value_cursor = storage.len();
        for entry in entries.iter().rev() {
            let Some(value) = entry.value.local() else {
                continue;
            };
            if value.is_empty() {
                continue;
            }
            let raw_start = value_cursor
                .checked_sub(value.len())
                .ok_or(Error::NoSpace)?;
            let value_start = align_down(raw_start);
            if value_start < entries_end || value_start < value_base {
                return Err(Error::NoSpace);
            }
            let value_end = value_start
                .checked_add(value.len())
                .ok_or(Error::ArithmeticOverflow)?;
            memory::copy_exact(
                storage
                    .get_mut(value_start..value_end)
                    .ok_or(Error::NoSpace)?,
                value,
            )?;
            value_cursor = value_start;
        }

        let mut cursor = entry_offset;
        let mut previous_local_len = 0;
        let mut block_hash = Some(0_u32);
        for entry in entries.iter() {
            let name_len = entry.key.local.len();
            if name_len > usize::from(u8::MAX) {
                return Err(Error::InvalidXattr);
            }
            *storage.get_mut(cursor).ok_or(Error::NoSpace)? =
                u8::try_from(name_len).map_err(|_| Error::ArithmeticOverflow)?;
            *storage
                .get_mut(cursor.checked_add(1).ok_or(Error::ArithmeticOverflow)?)
                .ok_or(Error::NoSpace)? = entry.key.index;
            let offset_field = disk_offset(cursor).checked_add_bytes(2)?;
            let value_offset =
                if let Some(value) = entry.value.local().filter(|value| !value.is_empty()) {
                    // The reverse pass found the lowest local start. Each following start is one
                    // aligned previous value away; do not advance past the final, possibly unaligned tail.
                    value_cursor = value_cursor
                        .checked_add(align_up(previous_local_len)?)
                        .ok_or(Error::ArithmeticOverflow)?;
                    previous_local_len = value.len();
                    value_cursor
                        .checked_sub(value_base)
                        .ok_or(Error::ArithmeticOverflow)?
                } else {
                    0
                };
            put_le_u16(
                storage,
                offset_field,
                u16::try_from(value_offset).map_err(|_| Error::NoSpace)?,
            )?;
            put_le_u32(
                storage,
                disk_offset(cursor).checked_add_bytes(4)?,
                entry.value.inode(),
            )?;
            put_le_u32(
                storage,
                disk_offset(cursor).checked_add_bytes(8)?,
                u32::try_from(entry.value.size()).map_err(|_| Error::ArithmeticOverflow)?,
            )?;
            let entry_hash = match entry.value {
                EncodedValueView::Local(value) => match placement {
                    XattrValuePlacement::InInode => 0,
                    XattrValuePlacement::ExternalBlock => {
                        external_entry_fingerprint(entry.key.local, value.bytes())
                    }
                },
                EncodedValueView::Inode(location) => {
                    EntryFingerprint::new(0, entry.key.local)
                        .name
                        .rotate_left(16)
                        ^ location.checksum
                }
            };
            put_le_u32(
                storage,
                disk_offset(cursor).checked_add_bytes(12)?,
                entry_hash,
            )?;
            // One entry without a hash makes the whole block unshareable.
            block_hash = block_hash
                .filter(|_| entry_hash != 0)
                .map(|hash| hash.rotate_left(16) ^ entry_hash);
            let name_start = cursor
                .checked_add(EXT4_XATTR_ENTRY_BYTES)
                .ok_or(Error::ArithmeticOverflow)?;
            let name_end = name_start
                .checked_add(name_len)
                .ok_or(Error::ArithmeticOverflow)?;
            memory::copy_exact(
                storage
                    .get_mut(name_start..name_end)
                    .ok_or(Error::NoSpace)?,
                entry.key.local,
            )?;
            cursor = align_up(name_end)?;
        }

        if placement == XattrValuePlacement::ExternalBlock {
            // Other ext4 implementations find shareable blocks through this hash.
            put_le_u32(storage, disk_offset(12), block_hash.unwrap_or(0))?;
        }
        Ok(())
    }
}

/// Encodes local-only values through the same admitted layout and resolved-entry path.
/// # Errors
/// Returns layout, allocation or encoding failure before changing persistent storage.
fn serialize_xattr_entries(
    set: &InodeXattrSet,
    storage: &mut [u8],
    entry_offset: usize,
    value_base: usize,
    placement: XattrValuePlacement,
) -> Result<()> {
    let plan = XattrStoragePlan::prepare(
        set,
        storage.len(),
        placement,
        AttributeValueStorage::LocalOnly,
    )?;
    plan.bind(|_| Err(Error::InvalidXattr))?
        .write_into(storage, entry_offset, value_base)
}

/// External entry identity mixes unsigned name octets with five-bit rotations, then
/// zero-padded little-endian value words with sixteen-bit rotations. In-inode entries are
/// written with zero.
fn external_entry_fingerprint(name: &[u8], value: &[u8]) -> u32 {
    value_fingerprint(EntryFingerprint::new(0, name).name, value)
}

/// Continues a name contribution with zero-padded little-endian value words.
fn value_fingerprint(named: u32, value: &[u8]) -> u32 {
    let (words, tail) = value.as_chunks::<4>();
    let aligned = words.iter().fold(named, |state, word| {
        state.rotate_left(16) ^ u32::from_le_bytes(*word)
    });
    if tail.is_empty() {
        return aligned;
    }
    let mut padded = [0_u8; 4];
    for (target, byte) in padded.iter_mut().zip(tail) {
        *target = *byte;
    }
    aligned.rotate_left(16) ^ u32::from_le_bytes(padded)
}

/// Returns the end of the serialized entry table including terminator padding.
/// # Errors
///
/// Returns an error when entry-header, name-length, terminator, or alignment arithmetic overflows.
fn serialized_entries_end(
    entry_offset: usize,
    name_lengths: impl Iterator<Item = usize>,
) -> Result<usize> {
    let mut cursor = entry_offset;
    for name_len in name_lengths {
        cursor = align_up(
            cursor
                .checked_add(EXT4_XATTR_ENTRY_BYTES)
                .and_then(|value| value.checked_add(name_len))
                .ok_or(Error::ArithmeticOverflow)?,
        )?;
    }
    align_up(
        cursor
            .checked_add(EXT4_XATTR_TERMINATOR_BYTES)
            .ok_or(Error::ArithmeticOverflow)?,
    )
}

/// Borrows a validated logical name, using empty disk names for the two ACL slots.
fn disk_key(name: &XattrName) -> DiskXattrKey<'_> {
    let (index, local) = match name.namespace() {
        XattrNamespace::User => (EXT4_XATTR_INDEX_USER, name.local()),
        XattrNamespace::Trusted => (EXT4_XATTR_INDEX_TRUSTED, name.local()),
        XattrNamespace::Security => (EXT4_XATTR_INDEX_SECURITY, name.local()),
        XattrNamespace::System if name.local() == POSIX_ACL_ACCESS_NAME => {
            (EXT4_XATTR_INDEX_POSIX_ACL_ACCESS, &[][..])
        }
        XattrNamespace::System if name.local() == POSIX_ACL_DEFAULT_NAME => {
            (EXT4_XATTR_INDEX_POSIX_ACL_DEFAULT, &[][..])
        }
        XattrNamespace::System => (EXT4_XATTR_INDEX_SYSTEM, name.local()),
    };
    DiskXattrKey { index, local }
}

/// Converts an on-disk xattr key to the logical inode xattr slot.
/// # Errors
///
/// Returns an error when the namespace/local-name pair is not part of the supported public or
/// private xattr slots.
fn logical_slot(index: u8, local: &[u8]) -> Result<ParsedDiskXattrSlot<'_>> {
    let (namespace, local) = match index {
        EXT4_XATTR_INDEX_SYSTEM if local == INLINE_DATA_NAME => {
            return Ok(ParsedDiskXattrSlot::InlineData);
        }
        EXT4_XATTR_INDEX_USER => (XattrNamespace::User, local),
        EXT4_XATTR_INDEX_TRUSTED => (XattrNamespace::Trusted, local),
        EXT4_XATTR_INDEX_SECURITY => (XattrNamespace::Security, local),
        EXT4_XATTR_INDEX_SYSTEM => (XattrNamespace::System, local),
        EXT4_XATTR_INDEX_POSIX_ACL_ACCESS if local.is_empty() => {
            (XattrNamespace::System, POSIX_ACL_ACCESS_NAME)
        }
        EXT4_XATTR_INDEX_POSIX_ACL_DEFAULT if local.is_empty() => {
            (XattrNamespace::System, POSIX_ACL_DEFAULT_NAME)
        }
        EXT4_XATTR_INDEX_ENCRYPTION if local == ENCRYPTION_CONTEXT_NAME => {
            return Ok(ParsedDiskXattrSlot::EncryptionContext);
        }
        _ => return Err(Error::InvalidXattr),
    };
    Ok(ParsedDiskXattrSlot::Public(ValidatedXattrName::new(
        namespace, local,
    )?))
}

/// Validates the external xattr block header and checksum.
/// # Errors
///
/// Returns an error when the header is too small, magic/refcount/block-count fields are invalid, or
/// the metadata checksum does not match.
fn validate_external_xattr_block(
    bytes: &[u8],
    block: BlockAddress,
    superblock: &Superblock,
) -> Result<()> {
    if bytes.len() < EXT4_XATTR_BLOCK_HEADER_BYTES
        || le_u32(bytes, disk_offset(0))? != EXT4_XATTR_MAGIC
        || le_u32(bytes, disk_offset(4))? == 0
        || le_u32(bytes, disk_offset(8))? != 1
    {
        return Err(Error::InvalidXattr);
    }
    if superblock.metadata_checksum() == MetadataChecksum::Crc32c {
        let expected = le_u32(bytes, disk_offset(16))?;
        let prefix = bytes.get(..16).ok_or(Error::InvalidXattr)?;
        let suffix = bytes.get(20..).ok_or(Error::InvalidXattr)?;
        let seed = crc32c(
            superblock.checksum_seed().as_u32(),
            &block.get().to_le_bytes(),
        );
        let checksum = crc32c(seed, prefix);
        let checksum = crc32c(checksum, &[0; 4]);
        if crc32c(checksum, suffix) != expected {
            return Err(Error::ChecksumMismatch);
        }
    }
    Ok(())
}

/// Refreshes the external xattr block checksum.
/// # Errors
///
/// Returns an error when the external xattr checksum field cannot be zeroed or rewritten.
fn refresh_external_xattr_checksum(
    bytes: &mut [u8],
    block: BlockAddress,
    superblock: &Superblock,
) -> Result<()> {
    put_le_u32(bytes, disk_offset(16), 0)?;
    if superblock.metadata_checksum() == MetadataChecksum::Crc32c {
        let seed = crc32c(
            superblock.checksum_seed().as_u32(),
            &block.get().to_le_bytes(),
        );
        let checksum = crc32c(seed, bytes);
        put_le_u32(bytes, disk_offset(16), checksum)?;
    }
    Ok(())
}

/// Aligns a byte offset upward to an ext4 xattr 4-byte boundary.
/// # Errors
///
/// Returns an error when adding the alignment padding would overflow `usize`.
fn align_up(value: usize) -> Result<usize> {
    value
        .checked_add(3)
        .map(|value| value & !3)
        .ok_or(Error::ArithmeticOverflow)
}

/// Aligns a byte offset downward to an ext4 xattr 4-byte boundary.
const fn align_down(value: usize) -> usize {
    value & !3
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
    use alloc::vec;

    use super::{
        EXT4_XATTR_MAGIC, InodeXattrSet, XattrName, XattrNamespace, XattrSet, XattrValue,
        disk_offset, merge_xattr_sets, parse_inline_xattrs, serialize_inline_xattrs,
    };
    use crate::disk::endian::{put_le_u16, put_le_u32};
    use crate::memory;

    #[test]
    fn inline_tail_capacity_uses_disk_keys_and_only_charges_local_values() -> crate::Result<()> {
        use super::{
            AttributeValueStorage, POSIX_ACL_ACCESS_NAME, POSIX_ACL_DEFAULT_NAME, XattrStoragePlan,
            XattrValuePlacement, inline_data_capacity,
        };

        let acl = [1, 0, 0, 0, 1, 0, 7, 0, 4, 0, 5, 0, 32, 0, 5, 0];
        let public = XattrSet::from_entries(vec![
            (
                XattrName::new(XattrNamespace::System, POSIX_ACL_DEFAULT_NAME)?,
                XattrValue::new(&acl)?,
            ),
            (
                XattrName::new(XattrNamespace::User, "監査".as_bytes())?,
                XattrValue::new(b"tag")?,
            ),
            (
                XattrName::new(XattrNamespace::System, POSIX_ACL_ACCESS_NAME)?,
                XattrValue::new(&acl)?,
            ),
            (
                XattrName::new(XattrNamespace::User, b"data")?,
                XattrValue::new(b"public")?,
            ),
        ])?;
        let mut set = InodeXattrSet::from_parts(public, None);

        // Header and terminator: 8 bytes. The five entries take 16 + 24 + 16 + 20 + 20,
        // including the empty ACL disk names and the private system.data key.
        let placement = XattrValuePlacement::InInode;
        for (storage, occupied) in [
            (AttributeValueStorage::LocalOnly, 148),
            (AttributeValueStorage::Inodes, 104),
        ] {
            set.set_inline_data(XattrValue::new(b"")?);
            assert_eq!(inline_data_capacity(&set, occupied, storage)?, 0);
            set.replace_inline_data_bytes(b"old tail")?;
            assert_eq!(inline_data_capacity(&set, occupied + 7, storage)?, 4);
            assert_eq!(
                inline_data_capacity(&set, occupied - 1, storage),
                Err(crate::Error::NoSpace),
            );
            // The real writer still charges the eight bytes of the replacement tail.
            XattrStoragePlan::prepare(&set, occupied + 8, placement, storage)?;
            assert!(matches!(
                XattrStoragePlan::prepare(&set, occupied + 7, placement, storage),
                Err(crate::Error::NoSpace),
            ));
        }

        // At this layer the context value is opaque. Its private key takes the same
        // padded space as system.data, but its value occupies space in LocalOnly.
        set.remove_inline_data();
        set.set_encryption_context(XattrValue::new(&[0xa5; 40])?);
        assert_eq!(
            inline_data_capacity(&set, 196, AttributeValueStorage::LocalOnly)?,
            8,
        );
        assert_eq!(
            inline_data_capacity(&set, 112, AttributeValueStorage::Inodes)?,
            8,
        );
        Ok(())
    }

    #[test]
    fn same_length_inline_tail_reuses_the_owned_value() -> crate::Result<()> {
        let mut set = InodeXattrSet::empty();
        set.replace_inline_data_bytes(b"before")?;
        let initial = set.inline_data.as_ref().ok_or(crate::Error::InvalidXattr)?;
        let storage = initial.bytes().as_ptr();

        set.replace_inline_data_bytes(b"after!")?;
        let updated = set.inline_data.as_ref().ok_or(crate::Error::InvalidXattr)?;
        assert_eq!(updated.bytes().as_ptr(), storage);
        assert_eq!(updated.bytes(), b"after!");

        set.replace_inline_data_bytes(b"longer!")?;
        assert_eq!(
            set.inline_data.as_ref().map(XattrValue::bytes),
            Some(&b"longer!"[..])
        );
        set.replace_inline_data_bytes(b"")?;
        assert_eq!(
            set.inline_data.as_ref().map(XattrValue::bytes),
            Some(&[][..])
        );
        Ok(())
    }

    #[test]
    fn borrowed_xattr_lookup_matches_owned_namespace_and_exact_name() -> crate::Result<()> {
        assert_eq!(
            XattrSet::empty().get_by_components(XattrNamespace::User, b"tag"),
            None
        );
        let set = XattrSet::from_entries(vec![
            (
                XattrName::new(XattrNamespace::Trusted, b"tag")?,
                XattrValue::new(b"trusted")?,
            ),
            (
                XattrName::new(XattrNamespace::User, b"tag")?,
                XattrValue::new(b"user")?,
            ),
            (
                XattrName::new(XattrNamespace::Security, b"alpha")?,
                XattrValue::new(b"security")?,
            ),
            (
                XattrName::new(XattrNamespace::User, b"Tag")?,
                XattrValue::new(b"uppercase")?,
            ),
        ])?;
        for (name, value) in set.entries() {
            assert_eq!(
                set.get_by_components(name.namespace(), name.local()),
                Some(value)
            );
            assert_eq!(
                set.get_by_components(name.namespace(), name.local()),
                set.get(name)
            );
        }
        assert_eq!(
            set.get_by_components(XattrNamespace::User, b"tag")
                .map(XattrValue::bytes),
            Some(b"user".as_slice())
        );
        assert_eq!(set.get_by_components(XattrNamespace::User, b"TAG"), None);
        assert_eq!(set.get_by_components(XattrNamespace::System, b"tag"), None);
        Ok(())
    }

    #[test]
    fn single_inline_entries_preserve_slots_and_borrow_the_same_value_bytes() -> crate::Result<()> {
        use super::{POSIX_ACL_ACCESS_NAME, ParsedValue};
        use crate::Error;

        let acl = [1, 0, 0, 0, 1, 0, 7, 0, 4, 0, 5, 0, 32, 0, 5, 0];
        // Each value starts at byte 48, or 44 bytes after the inode-body header.
        for (key, disk_name, value, hash, public) in [
            (0x002c_0704, b"data".as_slice(), b"tail".as_slice(), 0, None),
            (
                0x002c_0200,
                b"".as_slice(),
                acl.as_slice(),
                0,
                Some((XattrNamespace::System, POSIX_ACL_ACCESS_NAME)),
            ),
            (
                0x002c_0101,
                b"a".as_slice(),
                b"123".as_slice(),
                0x0052_3231,
                Some((XattrNamespace::User, b"a".as_slice())),
            ),
        ] {
            let mut body = [0_u8; 64];
            put_le_u32(&mut body, disk_offset(0), EXT4_XATTR_MAGIC)?;
            put_le_u32(&mut body, disk_offset(4), key)?;
            put_le_u32(
                &mut body,
                disk_offset(12),
                u32::try_from(value.len()).map_err(|_| Error::ArithmeticOverflow)?,
            )?;
            put_le_u32(&mut body, disk_offset(16), hash)?;
            let (name_storage, value_storage) =
                body.split_at_mut_checked(48).ok_or(Error::InvalidXattr)?;
            memory::copy_exact(
                name_storage
                    .get_mut(20..)
                    .and_then(|storage| storage.get_mut(..disk_name.len()))
                    .ok_or(Error::InvalidXattr)?,
                disk_name,
            )?;
            memory::copy_exact(
                value_storage
                    .get_mut(..value.len())
                    .ok_or(Error::InvalidXattr)?,
                value,
            )?;
            let borrowed = value_storage
                .get(..value.len())
                .ok_or(Error::InvalidXattr)?;
            let expected_pointer = borrowed.as_ptr();

            let parsed = parse_inline_xattrs(&body)?;
            assert_eq!(parsed.entries.len(), 1);
            let ParsedValue::Local(bytes) =
                parsed.entries.first().ok_or(Error::InvalidXattr)?.value
            else {
                return Err(Error::InvalidXattr);
            };
            assert_eq!(bytes.as_ptr(), expected_pointer);
            assert_eq!(bytes, value);
            assert_eq!(parsed.attribute_references().count(), 0);

            let mut expected = InodeXattrSet::empty();
            if let Some((namespace, name)) = public {
                expected
                    .public_mut()
                    .insert(XattrName::new(namespace, name)?, XattrValue::new(value)?)?;
            } else {
                assert_eq!(parsed.inline_data(), Some(value));
                expected.set_inline_data(XattrValue::new(value)?);
            }
            assert_eq!(parsed.resolve(|_| Err(Error::InvalidXattr))?, expected);
        }
        Ok(())
    }

    #[test]
    fn mixed_xattr_wire_offsets_match_fixed_inline_and_external_images() -> crate::Result<()> {
        use super::{
            AttributeValueLocation, AttributeValueStorage, XattrStoragePlan, XattrValuePlacement,
            parse_xattr_entries,
        };
        use crate::{Error, InodeId};

        let set = InodeXattrSet::from_parts(
            XattrSet::from_entries(vec![
                (
                    XattrName::new(XattrNamespace::User, b"a")?,
                    XattrValue::new(b"abcde")?,
                ),
                (
                    XattrName::new(XattrNamespace::User, b"b")?,
                    XattrValue::new(b"")?,
                ),
                (
                    XattrName::new(XattrNamespace::User, b"c")?,
                    XattrValue::new(&[0xcc; 8192])?,
                ),
                (
                    XattrName::new(XattrNamespace::User, b"d")?,
                    XattrValue::new(b"XYZ")?,
                ),
                (
                    XattrName::new(XattrNamespace::User, b"e")?,
                    XattrValue::new(b"!")?,
                ),
            ])?,
            None,
        );
        for (placement, capacity, offsets) in [
            (XattrValuePlacement::InInode, 128, [108_u16, 0, 0, 116, 120]),
            (XattrValuePlacement::InInode, 129, [112, 0, 0, 120, 124]),
            (
                XattrValuePlacement::ExternalBlock,
                4096,
                [4080, 0, 0, 4088, 4092],
            ),
        ] {
            let bound = XattrStoragePlan::prepare(
                &set,
                capacity,
                placement,
                AttributeValueStorage::Inodes,
            )?
            .bind(|value| {
                assert_eq!(value, &[0xcc; 8192]);
                Ok(AttributeValueLocation {
                    inode: InodeId::try_from(42)?,
                    size: 8192,
                    checksum: 0x1122_3344,
                })
            })?;
            let (entry_offset, base, hashes) = match placement {
                XattrValuePlacement::InInode => (4_usize, 4_usize, [0, 0, 0x1141_3344, 0, 0]),
                XattrValuePlacement::ExternalBlock => (
                    32,
                    0,
                    [0x6261_6467, 0x62, 0x1141_3344, 0x003e_5958, 0x0065_0021],
                ),
            };
            let mut expected = memory::repeated_vec(0_u8, capacity)?;
            put_le_u32(&mut expected, disk_offset(0), EXT4_XATTR_MAGIC)?;
            if placement == XattrValuePlacement::ExternalBlock {
                put_le_u32(&mut expected, disk_offset(4), 1)?;
                put_le_u32(&mut expected, disk_offset(8), 1)?;
                put_le_u32(&mut expected, disk_offset(12), 0x2a7f_573c)?;
            }
            let actual = match placement {
                XattrValuePlacement::InInode => bound.inline_bytes()?,
                XattrValuePlacement::ExternalBlock => {
                    let mut image = memory::copied_slice(&expected)?;
                    bound.write_into(&mut image, entry_offset, base)?;
                    image
                }
            };
            let mut cursor = entry_offset;
            let contents = [b"abcde".as_slice(), b"", b"", b"XYZ", b"!"];
            for (((name, inode, size), (offset, hash)), value) in [
                (b'a', 0, 5),
                (b'b', 0, 0),
                (b'c', 42, 8192),
                (b'd', 0, 3),
                (b'e', 0, 1),
            ]
            .into_iter()
            .zip(offsets.into_iter().zip(hashes))
            .zip(contents)
            {
                let mut entry = [0_u8; 20];
                *entry.first_mut().ok_or(Error::InvalidXattr)? = 1;
                *entry.get_mut(1).ok_or(Error::InvalidXattr)? = 1;
                put_le_u16(&mut entry, disk_offset(2), offset)?;
                put_le_u32(&mut entry, disk_offset(4), inode)?;
                put_le_u32(&mut entry, disk_offset(8), size)?;
                put_le_u32(&mut entry, disk_offset(12), hash)?;
                *entry.get_mut(16).ok_or(Error::InvalidXattr)? = name;
                let end = cursor
                    .checked_add(entry.len())
                    .ok_or(Error::ArithmeticOverflow)?;
                memory::copy_exact(
                    expected.get_mut(cursor..end).ok_or(Error::InvalidXattr)?,
                    &entry,
                )?;
                cursor = end;
                if !value.is_empty() {
                    let start = base
                        .checked_add(usize::from(offset))
                        .ok_or(Error::ArithmeticOverflow)?;
                    let end = start
                        .checked_add(value.len())
                        .ok_or(Error::ArithmeticOverflow)?;
                    memory::copy_exact(
                        expected.get_mut(start..end).ok_or(Error::InvalidXattr)?,
                        value,
                    )?;
                }
            }
            assert_eq!(actual, expected);
            let parsed = parse_xattr_entries(&expected, entry_offset, base, placement)?;
            assert_eq!(parsed.attribute_references().count(), 1);
            let mut called = false;
            let actual = parsed.resolve(|reference| {
                assert!(!core::mem::replace(&mut called, true));
                assert_eq!(reference.inode, InodeId::try_from(42)?);
                assert_eq!(reference.size, 8192);
                reference.verify_checksum(0x1122_3344)?;
                XattrValue::new(
                    set.public()
                        .get_by_components(XattrNamespace::User, b"c")
                        .ok_or(Error::InvalidXattr)?
                        .bytes(),
                )
            })?;
            assert!(called);
            assert_eq!(actual, set);
        }
        Ok(())
    }

    #[test]
    fn single_external_entry_preserves_its_value_inode_and_fingerprint() -> crate::Result<()> {
        use super::{XattrValuePlacement, parse_xattr_entries};
        use crate::{Error, InodeId};

        let mut block = [0_u8; 64];
        for (offset, word) in [
            (0, EXT4_XATTR_MAGIC),
            (4, 1),
            (8, 1),
            (32, 0x0000_0101),
            (36, 42),
            (40, 8192),
            (44, 0x1141_3344),
            (48, u32::from(b'c')),
        ] {
            put_le_u32(&mut block, disk_offset(offset), word)?;
        }
        let parsed = parse_xattr_entries(&block, 32, 0, XattrValuePlacement::ExternalBlock)?;
        assert_eq!(parsed.entries.len(), 1);
        let reference = parsed
            .attribute_references()
            .next()
            .ok_or(Error::InvalidXattr)?;
        assert_eq!(reference.inode, InodeId::try_from(42)?);
        assert_eq!(reference.size, 8192);
        reference.verify_checksum(0x1122_3344)?;
        Ok(())
    }

    #[test]
    fn a_layout_moves_the_largest_rows_out_of_a_full_body() -> crate::Result<()> {
        use super::AttributeValueStorage::LocalOnly;
        use super::{XattrLayout, XattrStoragePlan};
        use crate::Error;

        let mut set = InodeXattrSet::empty();
        for (name, bytes) in [
            (b"long".as_slice(), b"12345".as_slice()),
            (b"m", b""),
            (b"bb", b"odd"),
        ] {
            set.public_mut().insert(
                XattrName::new(XattrNamespace::User, name)?,
                XattrValue::new(bytes)?,
            )?;
        }
        let names = |plan: &XattrStoragePlan<'_>| {
            plan.entries
                .iter()
                .map(|entry| entry.key.local.to_vec())
                .collect::<alloc::vec::Vec<_>>()
        };
        let divide = |set: &InodeXattrSet, body, block| {
            XattrLayout::for_inode(set, body, block, LocalOnly).map(|layout| {
                (
                    names(&layout.body),
                    layout.block.as_ref().map(names).unwrap_or_default(),
                )
            })
        };
        let rows = |rows: &[&str]| {
            rows.iter()
                .map(|row| row.as_bytes().to_vec())
                .collect::<alloc::vec::Vec<_>>()
        };

        // Three 20-byte rows, the header and a terminator precede 12 aligned value bytes.
        assert_eq!(
            divide(&set, 80, 108)?,
            (rows(&["m", "bb", "long"]), rows(&[]))
        );
        assert_eq!(
            divide(&set, 79, 108)?,
            (rows(&["m", "bb"]), rows(&["long"]))
        );
        assert_eq!(
            divide(&set, 51, 108)?,
            (rows(&["m"]), rows(&["bb", "long"]))
        );
        // A body without attribute space still leaves the block available.
        assert_eq!(
            divide(&set, 0, 108)?,
            (rows(&[]), rows(&["m", "bb", "long"]))
        );
        // The moved row needs the block header, its entry, a terminator and its value.
        assert!(divide(&set, 79, 64).is_ok());
        assert!(matches!(divide(&set, 79, 63), Err(Error::NoSpace)));

        // Inline file data never leaves the body, whatever else must.
        set.set_inline_data(XattrValue::new(b"private tail")?);
        assert_eq!(
            divide(&set, 40, 4096)?,
            (rows(&["data"]), rows(&["m", "bb", "long"]))
        );
        assert!(matches!(divide(&set, 39, 4096), Err(Error::NoSpace)));
        Ok(())
    }

    #[test]
    fn a_repeated_value_is_alone_in_its_block() -> crate::Result<()> {
        use super::AttributeValueStorage::LocalOnly;
        use super::{XattrLayout, XattrValuePlacement, parse_xattr_entries};
        use crate::Error;

        let policy = XattrName::new(XattrNamespace::Security, b"policy")?;
        let note = XattrName::new(XattrNamespace::User, b"note")?;
        let encode = |note_value: &[u8]| {
            let mut set = InodeXattrSet::empty();
            set.public_mut()
                .insert(policy.clone(), XattrValue::new(&[7; 190])?)?;
            set.public_mut()
                .insert(note.clone(), XattrValue::new(note_value)?)?;
            set.set_encryption_context(XattrValue::new(&[3; 28])?);
            let layout = XattrLayout::for_inode(&set, 96, 4096, LocalOnly)?;
            // The per-inode encryption context would make every block different.
            assert!(
                layout
                    .body
                    .entries
                    .iter()
                    .any(|entry| entry.key.index == super::EXT4_XATTR_INDEX_ENCRYPTION)
            );
            let mut block = vec![0_u8; 4096];
            layout
                .block
                .ok_or(Error::InvalidXattr)?
                .bind(|_| Err(Error::InvalidXattr))?
                .write_into(&mut block, 32, 0)?;
            Ok::<_, Error>(block)
        };
        let first = encode(b"one")?;
        assert_eq!(first, encode(b"two")?);
        let parsed = parse_xattr_entries(&first, 32, 0, XattrValuePlacement::ExternalBlock)?;
        assert_eq!(parsed.entries.len(), 1);
        // One entry's hash, folded into an empty block hash, is unchanged.
        assert_eq!(first.get(12..16), first.get(44..48));
        assert_ne!(first.get(12..16), Some([0; 4].as_slice()));
        Ok(())
    }

    #[test]
    fn xattr_layout_tries_local_regions_before_value_inodes() -> crate::Result<()> {
        use super::AttributeValueStorage::{Inodes, LocalOnly};
        use super::PlannedValueStorage::{Inode, Local};
        use super::XattrLayout;
        use crate::Error;

        let mut set = InodeXattrSet::empty();
        let name = XattrName::new(XattrNamespace::User, b"a")?;
        set.public_mut()
            .insert(name.clone(), XattrValue::new(b"note")?)?;
        let only = |layout: &XattrLayout<'_>| {
            let (inside, plan) = match &layout.block {
                Some(block) => (false, block),
                None => (true, &layout.body),
            };
            Ok::<_, Error>((
                inside,
                plan.entries.first().ok_or(Error::InvalidXattr)?.storage,
            ))
        };
        // The entry and terminator need 28 body bytes, plus four for the local value.
        for (body, policy, inside) in [
            (32, LocalOnly, true),
            (28, LocalOnly, false),
            (28, Inodes, false),
        ] {
            let layout = XattrLayout::for_inode(&set, body, 1024, policy)?;
            assert_eq!(only(&layout)?, (inside, Local));
        }

        // The larger value no longer fits either region without a separate value inode.
        set.public_mut()
            .insert(name, XattrValue::new(&[0x5a; 1024])?)?;
        assert!(matches!(
            XattrLayout::for_inode(&set, 28, 1024, LocalOnly),
            Err(Error::NoSpace)
        ));
        for (body, inside) in [(28, true), (24, false)] {
            let layout = XattrLayout::for_inode(&set, body, 1024, Inodes)?;
            assert_eq!(only(&layout)?, (inside, Inode));
        }
        Ok(())
    }

    #[test]
    fn xattr_layout_binds_equal_sized_values_in_disk_order() -> crate::Result<()> {
        use super::AttributeValueStorage::{Inodes, LocalOnly};
        use super::XattrValuePlacement::{ExternalBlock, InInode};
        use super::{AttributeValueLocation, POSIX_ACL_ACCESS_NAME, XattrStoragePlan};
        use crate::Error;
        use crate::disk_format::inode::InodeId;
        use ext4_checksum::crc32c;

        let first = [0x35; 20];
        let unicode = [0xa6; 20];
        let tail = [0x77; 24];
        let acl = [1, 0, 0, 0, 1, 0, 7, 0, 4, 0, 5, 0, 32, 0, 5, 0];
        let mut set = InodeXattrSet::empty();
        for (namespace, name, value) in [
            (XattrNamespace::User, "監査".as_bytes(), unicode.as_slice()),
            (
                XattrNamespace::System,
                POSIX_ACL_ACCESS_NAME,
                acl.as_slice(),
            ),
            (XattrNamespace::User, b"aa", &[]),
            (XattrNamespace::User, b"z", first.as_slice()),
        ] {
            set.public_mut()
                .insert(XattrName::new(namespace, name)?, XattrValue::new(value)?)?;
        }
        set.set_inline_data(XattrValue::new(&tail)?);

        // All five headers and the terminator use 108 bytes. The 24-byte private tail
        // cannot be moved; among the two 20-byte values the later disk key moves first.
        assert!(matches!(
            XattrStoragePlan::prepare(&set, 187, InInode, LocalOnly),
            Err(Error::NoSpace)
        ));
        assert!(matches!(
            XattrStoragePlan::prepare(&set, 1024, ExternalBlock, Inodes),
            Err(Error::NoSpace)
        ));
        for (capacity, storage, indirect) in [
            (188, LocalOnly, &[][..]),
            (168, Inodes, &[unicode.as_slice()][..]),
            (164, Inodes, &[first.as_slice(), unicode.as_slice()][..]),
        ] {
            let mut to_bind = (21_u32..).zip(indirect.iter().copied());
            let bound =
                XattrStoragePlan::prepare(&set, capacity, InInode, storage)?.bind(|value| {
                    let (id, expected) = to_bind.next().ok_or(Error::InvalidXattr)?;
                    assert_eq!(value, expected);
                    Ok(AttributeValueLocation {
                        inode: InodeId::try_from(id)?,
                        size: value.len(),
                        checksum: crc32c(0x1234, value),
                    })
                })?;
            assert_eq!(to_bind.next(), None);
            let bytes = bound.inline_bytes()?;
            let parsed = parse_inline_xattrs(&bytes)?;
            assert_eq!(parsed.inline_data(), Some(tail.as_slice()));
            let mut to_resolve = (21_u32..).zip(indirect.iter().copied());
            assert_eq!(
                parsed.resolve(|reference| {
                    let (id, expected) = to_resolve.next().ok_or(Error::InvalidXattr)?;
                    assert_eq!(reference.inode.as_u32(), id);
                    assert_eq!(reference.size, expected.len());
                    reference.verify_checksum(crc32c(0x1234, expected))?;
                    XattrValue::new(expected)
                })?,
                set
            );
            assert_eq!(to_resolve.next(), None);
        }
        Ok(())
    }

    #[test]
    fn acl_and_private_keys_match_fixed_body_and_block_images() -> crate::Result<()> {
        use super::{AttributeValueStorage, XattrStoragePlan, XattrValuePlacement};
        use crate::Error;

        let acl = [1, 0, 0, 0, 1, 0, 7, 0, 4, 0, 5, 0, 32, 0, 5, 0];
        let mut set = InodeXattrSet::empty();
        for name in [b"posix_acl_default".as_slice(), b"posix_acl_access"] {
            set.public_mut().insert(
                XattrName::new(XattrNamespace::System, name)?,
                XattrValue::new(&acl)?,
            )?;
        }
        set.set_inline_data(XattrValue::new(b"tail")?);

        // The first entry word packs name length, namespace and little-endian value offset.
        // Both ACLs use empty disk names. Body offsets exclude the four-byte header.
        let mut body = [0_u8; 128];
        for (at, word) in [
            (0, EXT4_XATTR_MAGIC),
            (4, 0x0058_0200),
            (12, 16),
            (20, 0x0068_0300),
            (28, 16),
            (36, 0x0078_0704),
            (44, 4),
            (52, u32::from_le_bytes(*b"data")),
            (124, u32::from_le_bytes(*b"tail")),
        ] {
            put_le_u32(&mut body, disk_offset(at), word)?;
        }
        for range in [92..108, 108..124] {
            memory::copy_exact(body.get_mut(range).ok_or(Error::InvalidXattr)?, &acl)?;
        }
        assert_eq!(serialize_inline_xattrs(&set, body.len())?, body);
        let parsed = parse_inline_xattrs(&body)?;
        let payload = parsed.inline_data().ok_or(Error::InvalidXattr)?;
        assert_eq!(parsed.attribute_references().count(), 0);
        assert_eq!(parsed.resolve(|_| Err(Error::InvalidXattr))?, set);
        assert_eq!(payload, b"tail");
        assert!(core::ptr::eq(
            payload,
            body.get(124..).ok_or(Error::InvalidXattr)?
        ));

        // An undersized body falls back to a block with absolute offsets and entry hashes.
        set.remove_inline_data();
        set.set_encryption_context(XattrValue::new(&[0xa5; 40])?);
        let bound = XattrStoragePlan::prepare(
            &set,
            1024,
            XattrValuePlacement::ExternalBlock,
            AttributeValueStorage::LocalOnly,
        )?
        .bind(|_| Err(Error::InvalidXattr))?;
        assert_eq!(bound.placement(), XattrValuePlacement::ExternalBlock);
        let mut expected = memory::repeated_vec(0_u8, 1024)?;
        put_le_u32(&mut expected, disk_offset(0), EXT4_XATTR_MAGIC)?;
        put_le_u32(&mut expected, disk_offset(4), 1)?;
        put_le_u32(&mut expected, disk_offset(8), 1)?;
        let mut actual = memory::copied_slice(&expected)?;
        bound.write_into(&mut actual, 32, 0)?;
        for (at, word) in [
            // Each entry hash is folded in after a 16-bit rotation.
            (12, 0x0023_0040),
            (32, 0x03b8_0200),
            (40, 16),
            (44, 0x0007_0024),
            (48, 0x03c8_0300),
            (56, 16),
            (60, 0x0007_0024),
            (64, 0x03d8_0901),
            (72, 40),
            (76, 0x63),
            (80, u32::from(b'c')),
        ] {
            put_le_u32(&mut expected, disk_offset(at), word)?;
        }
        for range in [952..968, 968..984] {
            memory::copy_exact(expected.get_mut(range).ok_or(Error::InvalidXattr)?, &acl)?;
        }
        expected
            .get_mut(984..)
            .ok_or(Error::InvalidXattr)?
            .fill(0xa5);
        assert_eq!(actual, expected);
        let parsed =
            super::parse_xattr_entries(&actual, 32, 0, XattrValuePlacement::ExternalBlock)?;
        assert_eq!(parsed.attribute_references().count(), 0);
        assert_eq!(parsed.resolve(|_| Err(Error::InvalidXattr))?, set);
        Ok(())
    }

    #[test]
    fn owned_xattr_value_retains_its_buffer_at_the_value_limit() -> crate::Result<()> {
        let bytes = memory::repeated_vec(0xA5_u8, XattrValue::MAX_BYTES)?;
        let address = bytes.as_ptr();
        let attr = XattrValue::from_owned(bytes)?;
        assert_eq!(attr.bytes().as_ptr(), address);
        assert_eq!(attr.bytes().len(), XattrValue::MAX_BYTES);
        assert!(attr.bytes().iter().all(|byte| *byte == 0xA5));
        Ok(())
    }

    #[test]
    fn external_xattr_names_follow_namespace_length_and_byte_order() -> crate::Result<()> {
        use super::{
            EXT4_XATTR_BLOCK_HEADER_BYTES, EXT4_XATTR_ENTRY_BYTES, EXT4_XATTR_INDEX_TRUSTED,
            EXT4_XATTR_INDEX_USER, XattrValuePlacement, align_up, parse_xattr_entries,
            serialize_xattr_entries,
        };
        use crate::Error;

        let mut set = InodeXattrSet::empty();
        for (namespace, name) in [
            (XattrNamespace::User, b"zz".as_slice()),
            (XattrNamespace::Trusted, b"x".as_slice()),
            (XattrNamespace::User, b"aa".as_slice()),
            (XattrNamespace::User, b"z".as_slice()),
        ] {
            set.public_mut()
                .insert(XattrName::new(namespace, name)?, XattrValue::new(name)?)?;
        }
        let mut storage = [0_u8; 256];
        let placement = XattrValuePlacement::ExternalBlock;
        serialize_xattr_entries(
            &set,
            &mut storage,
            EXT4_XATTR_BLOCK_HEADER_BYTES,
            0,
            placement,
        )?;

        let mut cursor = EXT4_XATTR_BLOCK_HEADER_BYTES;
        for (index, name) in [
            (EXT4_XATTR_INDEX_USER, b"z".as_slice()),
            (EXT4_XATTR_INDEX_USER, b"aa".as_slice()),
            (EXT4_XATTR_INDEX_USER, b"zz".as_slice()),
            (EXT4_XATTR_INDEX_TRUSTED, b"x".as_slice()),
        ] {
            let (fields, tail) = storage
                .get(cursor..)
                .and_then(|entry| entry.split_at_checked(EXT4_XATTR_ENTRY_BYTES))
                .ok_or(Error::InvalidXattr)?;
            assert_eq!(fields.first().copied().map(usize::from), Some(name.len()));
            assert_eq!(fields.get(1).copied(), Some(index));
            assert_eq!(tail.get(..name.len()), Some(name));
            cursor = align_up(
                cursor
                    .checked_add(EXT4_XATTR_ENTRY_BYTES)
                    .and_then(|offset| offset.checked_add(name.len()))
                    .ok_or(Error::ArithmeticOverflow)?,
            )?;
        }

        let parsed = parse_xattr_entries(&storage, EXT4_XATTR_BLOCK_HEADER_BYTES, 0, placement)?
            .resolve(|_| Err(Error::InvalidXattr))?;
        assert_eq!(parsed.public(), set.public());
        Ok(())
    }

    #[test]
    fn merge_reuses_rows_preserving_order_and_private_slots() -> crate::Result<()> {
        let mut left = InodeXattrSet::from_parts(
            XattrSet::from_entries(vec![(
                XattrName::new(XattrNamespace::User, b"z")?,
                XattrValue::new(b"last")?,
            )])?,
            Some(XattrValue::new(&[0xA5; 40])?),
        );
        let mut right = InodeXattrSet::from_parts(
            XattrSet::from_entries(vec![(
                XattrName::new(XattrNamespace::User, b"a")?,
                XattrValue::new(b"first")?,
            )])?,
            None,
        );
        right.set_inline_data(XattrValue::new(b"tail")?);
        left.public
            .entries
            .try_reserve_exact(1)
            .map_err(|_| crate::Error::OutOfMemory)?;
        let rows = left.public.entries.as_ptr();

        let merged = merge_xattr_sets(left, right)?;
        assert_eq!(merged.public.entries.as_ptr(), rows);
        let merged = merge_xattr_sets(InodeXattrSet::empty(), merged)?;
        assert_eq!(merged.public.entries.as_ptr(), rows);
        assert!(
            merged
                .public()
                .entries()
                .map(|(name, value)| (name.local(), value.bytes()))
                .eq([
                    (b"a".as_slice(), b"first".as_slice()),
                    (b"z".as_slice(), b"last".as_slice()),
                ])
        );
        assert_eq!(
            merged.encryption_context().map(XattrValue::bytes),
            Some([0xA5; 40].as_slice())
        );
        assert_eq!(
            merged.inline_data.as_ref().map(XattrValue::bytes),
            Some(b"tail".as_slice())
        );
        Ok(())
    }

    #[test]
    fn merge_uses_right_spare_rows_only_when_left_cannot_fit() -> crate::Result<()> {
        for left_has_room in [false, true] {
            let mut left = InodeXattrSet::from_parts(
                XattrSet::from_entries(vec![(
                    XattrName::new(XattrNamespace::User, b"m")?,
                    XattrValue::new(b"middle")?,
                )])?,
                Some(XattrValue::new(&[0xA5; 40])?),
            );
            let mut right = InodeXattrSet::from_parts(
                XattrSet::from_entries(vec![
                    (
                        XattrName::new(XattrNamespace::User, b"z")?,
                        XattrValue::new(b"last")?,
                    ),
                    (
                        XattrName::new(XattrNamespace::User, b"a")?,
                        XattrValue::new(b"first")?,
                    ),
                ])?,
                None,
            );
            right.set_inline_data(XattrValue::new(b"tail")?);
            right
                .public
                .entries
                .try_reserve_exact(1)
                .map_err(|_| crate::Error::OutOfMemory)?;
            if left_has_room {
                left.public
                    .entries
                    .try_reserve_exact(2)
                    .map_err(|_| crate::Error::OutOfMemory)?;
            }
            assert_eq!(left.public.entries.capacity() >= 3, left_has_room);
            let storage = if left_has_room {
                left.public.entries.as_ptr()
            } else {
                right.public.entries.as_ptr()
            };
            let merged = merge_xattr_sets(left, right)?;
            assert_eq!(merged.public.entries.as_ptr(), storage);
            assert!(
                merged
                    .public()
                    .entries()
                    .map(|(name, value)| (name.local(), value.bytes()))
                    .eq([
                        (b"a".as_slice(), b"first".as_slice()),
                        (b"m".as_slice(), b"middle".as_slice()),
                        (b"z".as_slice(), b"last".as_slice()),
                    ])
            );
            assert_eq!(
                merged.encryption_context().map(XattrValue::bytes),
                Some([0xA5; 40].as_slice())
            );
            assert_eq!(
                merged.inline_data.as_ref().map(XattrValue::bytes),
                Some(b"tail".as_slice())
            );
        }
        Ok(())
    }

    #[test]
    fn all_local_xattr_binding_keeps_the_admitted_row_allocation() -> crate::Result<()> {
        use super::{
            AttributeValueStorage, BoundEntries, BoundEntryIter, BoundXattrs, EncodedAttributeView,
            XattrStoragePlan, XattrValuePlacement,
        };
        use crate::Error;
        use core::mem::size_of;

        assert!(size_of::<BoundXattrs<'_>>() <= size_of::<XattrStoragePlan<'_>>());
        assert!(size_of::<BoundEntryIter<'_>>() <= size_of::<[usize; 3]>());
        assert!(size_of::<EncodedAttributeView<'_>>() <= size_of::<[usize; 3]>());

        let mut set = InodeXattrSet::empty();
        for (name, bytes) in [
            (b"zzz".as_slice(), b"five!".as_slice()),
            (b"a", b""),
            (b"bb", b"few"),
        ] {
            set.public_mut().insert(
                XattrName::new(XattrNamespace::User, name)?,
                XattrValue::new(bytes)?,
            )?;
        }

        for (placement, capacity) in [
            (XattrValuePlacement::InInode, 128),
            (XattrValuePlacement::ExternalBlock, 1024),
        ] {
            let plan = XattrStoragePlan::prepare(
                &set,
                capacity,
                placement,
                AttributeValueStorage::Inodes,
            )?;
            let table = plan.entries.as_ptr();
            let reserved = plan.entries.capacity();
            let bound = plan.bind(|_| Err(Error::InvalidXattr))?;
            assert_eq!(bound.placement(), placement);
            let rows = match &bound.entries {
                BoundEntries::LocalInInode(rows) | BoundEntries::LocalInBlock(rows) => rows,
                _ => return Err(Error::InvalidXattr),
            };
            assert_eq!(rows.as_ptr(), table);
            assert_eq!(rows.capacity(), reserved);
            assert_eq!(rows.len(), 3);
            let mut projected = bound.entries.iter();
            assert_eq!(
                projected.next().map(|row| row.key.local),
                Some(b"a".as_slice())
            );
            assert_eq!(
                projected.next_back().map(|row| row.key.local),
                Some(b"zzz".as_slice())
            );
            assert_eq!(
                projected.next().and_then(|row| row.value.local()),
                Some(b"few".as_slice())
            );
            assert!(projected.next().is_none());
        }

        let empty = InodeXattrSet::empty();
        let bound = XattrStoragePlan::prepare(
            &empty,
            16,
            XattrValuePlacement::InInode,
            AttributeValueStorage::LocalOnly,
        )?
        .bind(|_| Err(Error::InvalidXattr))?;
        assert_eq!(bound.inline_bytes()?, [0_u8; 16]);
        Ok(())
    }

    /// Exact User rows reuse the destination while ineligible regions remain untouched.
    #[test]
    fn direct_user_body_matches_the_owned_zeroed_image() -> crate::Result<()> {
        use super::{AttributeValueStorage, XattrLayout};
        use crate::Error;

        let mut set = InodeXattrSet::empty();
        set.public_mut().insert(
            XattrName::new(XattrNamespace::User, b"z")?,
            XattrValue::new(b"three")?,
        )?;
        set.public_mut().insert(
            XattrName::new(XattrNamespace::User, b"empty")?,
            XattrValue::new(b"")?,
        )?;
        let bound = XattrLayout::for_inode(&set, 96, 4096, AttributeValueStorage::LocalOnly)?
            .body
            .bind(|_| Err(Error::InvalidXattr))?;
        let expected = bound.inline_bytes()?;
        let mut body = [0xa5; 96];
        assert!(bound.try_write_user_inline(|| Ok(&mut body))?);
        assert_eq!(body.as_slice(), expected.as_slice());

        let mut shorter = [0x5a; 92];
        assert!(!bound.try_write_user_inline(|| Ok(&mut shorter))?);
        assert_eq!(shorter, [0x5a; 92]);

        let external = XattrLayout::for_inode(&set, 32, 4096, AttributeValueStorage::LocalOnly)?
            .block
            .ok_or(Error::InvalidXattr)?
            .bind(|_| Err(Error::InvalidXattr))?;
        assert!(!external.try_write_user_inline(|| Err(Error::InvalidXattr))?);
        Ok(())
    }

    #[test]
    fn xattr_layout_and_binding_borrow_values_until_encoding() -> crate::Result<()> {
        use super::{
            AttributeValueLocation, AttributeValueStorage, XattrStoragePlan, XattrValuePlacement,
        };
        use crate::{Error, InodeId};

        let large_name = XattrName::new(XattrNamespace::User, b"large")?;
        let small_name = XattrName::new(XattrNamespace::User, b"small")?;
        let set = InodeXattrSet::from_parts(
            XattrSet::from_entries(vec![
                (
                    large_name.clone(),
                    XattrValue {
                        bytes: memory::repeated_vec(0x7d_u8, 16_385)?,
                    },
                ),
                (small_name.clone(), XattrValue::new(b"note")?),
            ])?,
            None,
        );
        let large = set
            .public()
            .get(&large_name)
            .ok_or(Error::InvalidXattr)?
            .bytes();
        let small = set
            .public()
            .get(&small_name)
            .ok_or(Error::InvalidXattr)?
            .bytes();
        let location = AttributeValueLocation {
            inode: InodeId::try_from(42)?,
            size: large.len(),
            checksum: super::crc32c(0, large),
        };

        let plan = XattrStoragePlan::prepare(
            &set,
            128,
            XattrValuePlacement::InInode,
            AttributeValueStorage::Inodes,
        )?;
        // Equal-length user names have the same order in this set and on disk.
        for (entry, (name, _)) in plan.entries.iter().zip(set.public().entries()) {
            assert!(core::ptr::eq(entry.key.local, name.local()));
        }
        let bound = plan.bind(|bytes| {
            assert!(core::ptr::eq(bytes, large));
            Ok(location)
        })?;
        assert_eq!(bound.placement(), XattrValuePlacement::InInode);
        for (entry, (name, _)) in bound.entries.iter().zip(set.public().entries()) {
            assert!(core::ptr::eq(entry.key.local, name.local()));
        }
        let local = bound
            .entries
            .iter()
            .find_map(|entry| entry.value.local())
            .ok_or(Error::InvalidXattr)?;
        assert!(core::ptr::eq(local, small));

        let encoded = bound.inline_bytes()?;
        let census = parse_inline_xattrs(&encoded)?;
        assert_eq!(census.entries.len(), 2);
        for (entry, range) in census.entries.iter().zip([20..25, 44..49]) {
            let super::ParsedDiskXattrSlot::Public(name) = &entry.slot else {
                return Err(Error::InvalidXattr);
            };
            assert!(core::ptr::eq(
                name.local,
                encoded.get(range).ok_or(Error::InvalidXattr)?
            ));
        }
        {
            let mut references = census.attribute_references();
            let reference = references.next().ok_or(Error::InvalidXattr)?;
            assert_eq!(reference.inode, location.inode);
            assert_eq!(reference.size, location.size);
            assert!(references.next().is_none());
        }
        let parsed = census.resolve(|entry| {
            assert_eq!(entry.inode, location.inode);
            assert_eq!(entry.size, location.size);
            entry.verify_checksum(location.checksum)?;
            XattrValue::new(large)
        })?;
        drop(encoded);
        assert_eq!(parsed.public(), set.public());
        Ok(())
    }

    /// Fixed vectors from an independent ext4 encoder include unsigned names and padded values.
    #[test]
    fn external_entry_hash_vectors() {
        for (name, value, expected) in [
            (b"a".as_slice(), b"123".as_slice(), 0x0052_3231),
            (b"a".as_slice(), b"ABCD".as_slice(), 0x4422_4241),
            (b"probe".as_slice(), b"evidence".as_slice(), 0x143e_ba29),
            ([0x80, 0xff].as_slice(), b"12345".as_slice(), 0x3231_24f9),
            (
                b"".as_slice(),
                [
                    1, 0, 0, 0, 1, 0, 6, 0, 2, 0, 6, 0, 233, 3, 0, 0, 4, 0, 6, 0, 16, 0, 4, 0, 32,
                    0, 0, 0,
                ]
                .as_slice(),
                0x03f8_0025,
            ),
        ] {
            assert_eq!(super::external_entry_fingerprint(name, value), expected);
        }
    }

    /// The expected hashes were read from blocks that Linux 6.18 wrote for the same attributes.
    /// Linux finds a block to share by this value.
    #[test]
    fn external_block_hash_vectors() -> crate::Result<()> {
        use super::AttributeValueStorage::LocalOnly;
        use crate::Error;
        use XattrNamespace::{Security, User};

        let counting: [u8; 190] = core::array::from_fn(|index| index.to_le_bytes()[0]);
        let single = [(Security, b"policy".as_slice(), [0x51; 190].as_slice())];
        let several = [
            (Security, b"policy".as_slice(), counting.as_slice()),
            (User, b"note".as_slice(), [0x9f; 201].as_slice()),
        ];
        let high = [(User, "caf\u{e9}".as_bytes(), [0x80; 190].as_slice())];
        for (rows, expected) in [
            (single.as_slice(), 0xb796_a819_u32),
            (several.as_slice(), 0x59d0_1afc),
            (high.as_slice(), 0x8681_00c9),
        ] {
            let mut set = InodeXattrSet::empty();
            for (namespace, name, value) in rows {
                set.public_mut()
                    .insert(XattrName::new(*namespace, name)?, XattrValue::new(value)?)?;
            }
            let mut block = vec![0_u8; 4096];
            super::XattrLayout::for_inode(&set, 32, 4096, LocalOnly)?
                .block
                .ok_or(Error::InvalidXattr)?
                .bind(|_| Err(Error::InvalidXattr))?
                .write_into(&mut block, 32, 0)?;
            assert_eq!(
                block.get(12..16),
                Some(expected.to_le_bytes().as_slice()),
                "{rows:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn inode_attributes_accept_unsorted_disk_entries() -> crate::Result<()> {
        // A 96-byte inode region: user.z was inserted before user.a. Offsets are relative to
        // the first entry, immediately after the four-byte header.
        let region: [u8; 96] = core::array::from_fn(|offset| match offset {
            2 => 2,
            3 => 0xea,
            4 | 5 | 12 | 24 | 25 | 32 => 1,
            6 => 88,
            20 => b'z',
            26 => 84,
            40 => b'a',
            88 => b'A',
            92 => b'Z',
            _ => 0,
        });
        let parsed = parse_inline_xattrs(&region)?.resolve(|_| Err(crate::Error::InvalidXattr))?;
        for (name, value) in [(b"a", b"A"), (b"z", b"Z")] {
            let name = XattrName::new(XattrNamespace::User, name)?;
            assert_eq!(
                parsed.public().get(&name).map(XattrValue::bytes),
                Some(value.as_slice())
            );
        }
        assert_eq!(
            super::parse_xattr_entries(&region, 4, 4, super::XattrValuePlacement::ExternalBlock)
                .err(),
            Some(crate::Error::InvalidXattr)
        );
        Ok(())
    }

    #[test]
    fn inode_attribute_hash_is_optional_but_authenticated_when_recorded() -> crate::Result<()> {
        // Hashes follow the independent external-entry vectors; 0x3231_3be6 is the
        // signed-byte name contribution for the 0x80, 0xff name over the same value.
        for (name, value, stored, admitted) in [
            (b"a".as_slice(), b"123".as_slice(), 0, true),
            (b"a".as_slice(), b"123".as_slice(), 0x0052_3231, true),
            (b"a".as_slice(), b"123".as_slice(), 0x0052_3232, false),
            (
                [0x80, 0xff].as_slice(),
                b"12345".as_slice(),
                0x3231_24f9,
                true,
            ),
            (
                [0x80, 0xff].as_slice(),
                b"12345".as_slice(),
                0x3231_3be6,
                true,
            ),
            (
                [0x80, 0xff].as_slice(),
                b"12345".as_slice(),
                0x3231_3be7,
                false,
            ),
        ] {
            let mut region = [0_u8; 60];
            put_le_u32(&mut region, disk_offset(0), EXT4_XATTR_MAGIC)?;
            *region.get_mut(4).ok_or(crate::Error::InvalidXattr)? =
                u8::try_from(name.len()).map_err(|_| crate::Error::ArithmeticOverflow)?;
            *region.get_mut(5).ok_or(crate::Error::InvalidXattr)? = 1;
            // Values are addressed from the first entry, four bytes into the region.
            put_le_u16(&mut region, disk_offset(6), 48)?;
            put_le_u32(
                &mut region,
                disk_offset(12),
                u32::try_from(value.len()).map_err(|_| crate::Error::ArithmeticOverflow)?,
            )?;
            put_le_u32(&mut region, disk_offset(16), stored)?;
            memory::copy_exact(
                region
                    .get_mut(20..20 + name.len())
                    .ok_or(crate::Error::InvalidXattr)?,
                name,
            )?;
            memory::copy_exact(
                region
                    .get_mut(52..52 + value.len())
                    .ok_or(crate::Error::InvalidXattr)?,
                value,
            )?;
            let parsed = parse_inline_xattrs(&region)
                .and_then(|parsed| parsed.resolve(|_| Err(crate::Error::InvalidXattr)));
            if admitted {
                let name = XattrName::new(XattrNamespace::User, name)?;
                assert_eq!(
                    parsed?.public().get(&name).map(XattrValue::bytes),
                    Some(value)
                );
            } else {
                assert_eq!(parsed.err(), Some(crate::Error::InvalidXattr));
            }
        }
        Ok(())
    }

    #[test]
    fn xattr_name_is_split_from_namespace() {
        let name = XattrName::new(XattrNamespace::User, b"ext4win").ok();
        assert_eq!(
            name.as_ref()
                .map(XattrName::qualified)
                .transpose()
                .ok()
                .flatten(),
            Some(b"user.ext4win".to_vec())
        );
    }

    #[test]
    fn xattr_set_rejects_duplicate_names() {
        let name = XattrName::new(XattrNamespace::System, b"posix_acl_access");
        let value = XattrValue::new(b"acl");
        if let (Ok(name), Ok(value)) = (name, value) {
            assert!(
                XattrSet::from_entries(vec![(name.clone(), value.clone()), (name, value),])
                    .is_err()
            );
        }
    }

    #[test]
    fn fscrypt_context_is_private_inode_xattr() {
        let name = XattrName::new(XattrNamespace::User, b"visible");
        assert!(name.is_ok());
        let Ok(name) = name else {
            return;
        };
        let value = XattrValue::new(b"public");
        assert!(value.is_ok());
        let Ok(value) = value else {
            return;
        };
        let public = XattrSet::from_entries(vec![(name, value)]);
        assert!(public.is_ok());
        let Ok(public) = public else {
            return;
        };
        let context = XattrValue::new(&[0xA5; 40]);
        assert!(context.is_ok());
        let Ok(context) = context else {
            return;
        };
        let set = InodeXattrSet::from_parts(public.clone(), Some(context.clone()));

        let image = serialize_inline_xattrs(&set, 256);
        assert!(image.is_ok());
        let Ok(image) = image else {
            return;
        };
        let parsed = parse_inline_xattrs(&image)
            .and_then(|parsed| parsed.resolve(|_| Err(crate::Error::InvalidXattr)));
        assert!(parsed.is_ok());
        let Ok(parsed) = parsed else {
            return;
        };

        assert_eq!(parsed.public(), &public);
        assert_eq!(parsed.encryption_context(), Some(&context));
    }

    #[test]
    fn duplicate_private_fscrypt_context_is_rejected() {
        let left_context = XattrValue::new(b"a");
        assert!(left_context.is_ok());
        let Ok(left_context) = left_context else {
            return;
        };
        let right_context = XattrValue::new(b"b");
        assert!(right_context.is_ok());
        let Ok(right_context) = right_context else {
            return;
        };
        let left = InodeXattrSet::from_parts(XattrSet::empty(), Some(left_context));
        let right = InodeXattrSet::from_parts(XattrSet::empty(), Some(right_context));

        assert!(merge_xattr_sets(left, right).is_err());
    }
}
