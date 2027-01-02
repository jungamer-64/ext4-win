//! Persisted Windows aliases belong to exact directory links, never to an inode alone.
//!
//! The ext4 directory remains namespace authority. Each inode's private xattr is a bounded
//! projection keyed by parent allocation incarnation and exact name. External namespace edits
//! leave harmless unused records; readers require the current directory relation before using
//! one. The record of a single link fits in the inode beside the Windows attributes, because a
//! per-link value in the external attribute block would make that block unshareable. Encrypted
//! directories never publish or persist plaintext aliases. Layout exhaustion admits a link
//! without an alias; failures after storage admission abort the whole mutation.

use crate::kernel::name_expression::{NameCase, upcase};
use crate::kernel::status::{DriverError, DriverResult};
use crate::memory::DriverVec;
use crate::namespace::{
    Link, LinkChange, NameIndex, WindowsName, insensitive_visible_ext4_matcher, literal_dos,
};
use crate::request::DriverMutationPass;
use ext4_core::{
    ChildLookup, CommittedReadPass, DirectoryEntry, DirectoryEntryTarget, DirectoryNodeId,
    DirectoryReader, DirectoryScanCursor, Ext4Name, NodeId, XattrName, XattrNamespace, XattrSet,
    XattrValue,
};

/// Bounded projection budget per inode, independent from the ext4 hard-link limit.
const LINKSET_BYTES: usize = 4096;
/// Link key bytes at the start of a record.
const KEY_BYTES: usize = 5;
/// Space-padded base and extension of an alias, without the dot.
const PADDED_BYTES: usize = 11;
/// Complete record: link key, then padded alias.
const RECORD_BYTES: usize = 16;
/// Local name of the private per-inode link alias set.
const SHORT_NAMES_LOCAL: &[u8] = b"ext4win.dos";

/// An admitted ASCII DOS component, with no allocation or platform encoding ambiguity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ShortName {
    /// Initialized bytes, excluding zero padding.
    bytes: [u8; 12],
    /// Meaningful byte count.
    length: u8,
}

impl ShortName {
    /// Validates the ASCII component returned through FsRtl's UTF-16 boundary.
    /// # Errors
    /// Rejects non-ASCII, overlong or malformed DOS components.
    pub(crate) fn from_utf16(units: &[u16]) -> DriverResult<Self> {
        let mut bytes = [0_u8; 12];
        if units.len() > bytes.len() {
            return Err(DriverError::InvalidWindowsMetadata);
        }
        for (target, unit) in bytes.iter_mut().zip(units) {
            *target = u8::try_from(*unit).map_err(|_| DriverError::InvalidWindowsMetadata)?;
        }
        Self::parse(
            bytes
                .get(..units.len())
                .ok_or(DriverError::InvalidWindowsMetadata)?,
        )
    }

    /// Folds ASCII case as Windows does when it compares an alias, or returns `None` for a name
    /// that cannot be one.
    pub(crate) fn from_any_case(units: &[u16]) -> Option<Self> {
        let mut folded = [0_u16; 12];
        let target = folded.get_mut(..units.len())?;
        for (target, unit) in target.iter_mut().zip(units) {
            *target = u16::from(u8::try_from(*unit).ok()?.to_ascii_uppercase());
        }
        Self::from_utf16(target).ok()
    }

    /// Copies into a complete native short-name output and returns its byte length.
    pub(crate) fn copy_utf16(self, units: &mut [u16; 12]) -> u16 {
        for (target, byte) in units.iter_mut().zip(self.bytes()) {
            *target = u16::from(*byte);
        }
        u16::from(self.length).saturating_mul(2)
    }
    /// Validates the persisted DOS representation.
    /// # Errors
    /// Rejects invalid DOS characters, base length or extension framing.
    fn parse(bytes: &[u8]) -> DriverResult<Self> {
        let mut parts = bytes.split(|byte| *byte == b'.');
        let base = parts.next().ok_or(DriverError::InvalidWindowsMetadata)?;
        let extension = parts.next();
        if base.is_empty()
            || base.len() > 8
            || extension.is_some_and(|part| part.is_empty() || part.len() > 3)
            || parts.next().is_some()
            || bytes.len() > 12
            || bytes
                .iter()
                .any(|byte| *byte != b'.' && !dos_character(*byte))
        {
            return Err(DriverError::InvalidWindowsMetadata);
        }
        let mut result = Self {
            bytes: [0; 12],
            length: u8::try_from(bytes.len()).map_err(|_| DriverError::InvalidWindowsMetadata)?,
        };
        crate::memory::copy_exact(
            result
                .bytes
                .get_mut(..bytes.len())
                .ok_or(DriverError::InvalidWindowsMetadata)?,
            bytes,
        )?;
        Ok(result)
    }

    /// Encodes the base and the extension as two space-padded fields.
    fn padded(&self) -> [u8; PADDED_BYTES] {
        let mut parts = self.bytes().split(|byte| *byte == b'.');
        let mut field = |width| {
            let part = parts.next().unwrap_or_default();
            part.iter().chain(core::iter::repeat(&b' ')).take(width)
        };
        let (base, extension) = (field(8), field(3));
        let mut padded = [b' '; PADDED_BYTES];
        for (target, source) in padded.iter_mut().zip(base.chain(extension)) {
            *target = *source;
        }
        padded
    }

    /// Decodes two space-padded fields.
    /// # Errors
    /// Rejects an empty base, inner padding and characters outside the DOS alphabet.
    fn from_padded(fields: &[u8]) -> DriverResult<Self> {
        let (base, extension) = fields
            .split_at_checked(8)
            .filter(|(_, extension)| extension.len() == 3)
            .ok_or(DriverError::InvalidWindowsMetadata)?;
        let (base, extension) = (base.trim_ascii_end(), extension.trim_ascii_end());
        let mut text = [0_u8; 12];
        let mut used = 0_usize;
        let dot: &[u8] = if extension.is_empty() { b"" } else { b"." };
        for byte in base.iter().chain(dot).chain(extension) {
            append_candidate(&mut text, &mut used, *byte)?;
        }
        Self::parse(
            text.get(..used)
                .ok_or(DriverError::InvalidWindowsMetadata)?,
        )
    }

    /// Borrows initialized ASCII bytes.
    pub(crate) fn bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.length)).unwrap_or(&[])
    }

    /// Projects the ASCII alias into the Windows component boundary.
    /// # Errors
    /// Returns Windows component allocation or encoding failure.
    pub(crate) fn windows_name(self) -> DriverResult<WindowsName> {
        let mut units = [0_u16; 12];
        for (target, source) in units.iter_mut().zip(self.bytes()) {
            *target = u16::from(*source);
        }
        WindowsName::from_utf16(
            units
                .get(..usize::from(self.length))
                .ok_or(DriverError::InvalidWindowsMetadata)?,
        )
    }
}

/// Conservative ASCII subset of the DOS OEM filename alphabet.
const fn dos_character(byte: u8) -> bool {
    byte.is_ascii_uppercase()
        || byte.is_ascii_digit()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'-'
                | b'@'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'}'
                | b'~'
        )
}

/// Produces one bounded candidate; collision selection remains committed namespace policy.
/// # Errors
/// Rejects an exhausted decimal suffix or a candidate outside its fixed component capacity.
fn candidate(name: &Ext4Name, sequence: u32) -> DriverResult<ShortName> {
    let bytes = name.bytes();
    let dot = bytes.iter().rposition(|byte| *byte == b'.');
    let (base, extension) = match dot {
        Some(index) if index != 0 => (
            bytes.get(..index).ok_or(DriverError::InvalidName)?,
            bytes
                .get(index.checked_add(1).ok_or(DriverError::InvalidName)?..)
                .ok_or(DriverError::InvalidName)?,
        ),
        _ => (bytes, &[][..]),
    };
    let mut digits = [0_u8; 6];
    let mut digit_count = 0_usize;
    let mut remaining = sequence;
    loop {
        digit_count = digit_count
            .checked_add(1)
            .ok_or(DriverError::InvalidParameter)?;
        let slot = digits
            .len()
            .checked_sub(digit_count)
            .ok_or(DriverError::InvalidParameter)?;
        *digits.get_mut(slot).ok_or(DriverError::InvalidParameter)? = b'0'
            .checked_add(u8::try_from(remaining % 10).map_err(|_| DriverError::InvalidParameter)?)
            .ok_or(DriverError::InvalidParameter)?;
        remaining /= 10;
        if remaining == 0 {
            break;
        }
    }
    let prefix_limit = 7_usize
        .checked_sub(digit_count)
        .ok_or(DriverError::InvalidParameter)?;
    let mut result = [0_u8; 12];
    let mut used = 0_usize;
    for byte in base
        .iter()
        .filter(|byte| !matches!(**byte, b' ' | b'.'))
        .take(prefix_limit)
    {
        let upper = byte.to_ascii_uppercase();
        append_candidate(
            &mut result,
            &mut used,
            if dos_character(upper) { upper } else { b'_' },
        )?;
    }
    if used == 0 {
        append_candidate(&mut result, &mut used, b'_')?;
    }
    append_candidate(&mut result, &mut used, b'~')?;
    for byte in digits.iter().skip(
        digits
            .len()
            .checked_sub(digit_count)
            .ok_or(DriverError::InvalidParameter)?,
    ) {
        append_candidate(&mut result, &mut used, *byte)?;
    }
    let mut extension_bytes = extension
        .iter()
        .filter(|byte| !matches!(**byte, b' ' | b'.'))
        .take(3)
        .peekable();
    if extension_bytes.peek().is_some() {
        append_candidate(&mut result, &mut used, b'.')?;
        for byte in extension_bytes {
            let upper = byte.to_ascii_uppercase();
            append_candidate(
                &mut result,
                &mut used,
                if dos_character(upper) { upper } else { b'_' },
            )?;
        }
    }
    ShortName::parse(result.get(..used).ok_or(DriverError::InvalidParameter)?)
}

/// Capacity-checks every byte before advancing the bounded candidate cursor.
/// # Errors
/// Rejects a cursor outside the fixed DOS component capacity.
fn append_candidate(buffer: &mut [u8; 12], used: &mut usize, byte: u8) -> DriverResult<()> {
    *buffer.get_mut(*used).ok_or(DriverError::InvalidParameter)? = byte;
    *used = used.checked_add(1).ok_or(DriverError::InvalidParameter)?;
    Ok(())
}

/// Creates the private attribute key outside the Windows EA namespace.
/// # Errors
/// Returns attribute-name allocation failure.
fn xattr_name() -> DriverResult<XattrName> {
    Ok(XattrName::new(XattrNamespace::User, SHORT_NAMES_LOCAL)?)
}

/// Identifies one link of an inode: the parent's inode number and allocation generation, and the
/// exact ext4 name. Two links of one inode collide with negligible probability, and a collision
/// can only show one link's alias for the other.
fn link_key(parent: DirectoryNodeId, generation: u32, name: &Ext4Name) -> [u8; KEY_BYTES] {
    let parent = NodeId::Directory(parent).inode().as_u32().to_le_bytes();
    let hash = parent
        .iter()
        .chain(&generation.to_le_bytes())
        .chain(name.bytes())
        .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
        });
    let [a, b, c, d, e, ..] = (hash ^ (hash >> 40)).to_le_bytes();
    [a, b, c, d, e]
}

/// One borrowed linkset record.
struct LinkRecord<'a> {
    /// Whole encoded record, for lossless retention of unrelated hard links.
    encoded: &'a [u8; RECORD_BYTES],
    /// Link that the alias belongs to. Links below encrypted parents never have a record.
    key: [u8; KEY_BYTES],
    /// Validated alias.
    alias: ShortName,
}

/// Decodes complete records; no partially validated persisted value reaches lookup.
/// # Errors
/// Returns malformed framing, aliases or the visitor's failure.
fn records(
    bytes: &[u8],
    mut visit: impl FnMut(LinkRecord<'_>) -> DriverResult<()>,
) -> DriverResult<()> {
    let (complete, partial) = bytes.as_chunks::<RECORD_BYTES>();
    if bytes.len() > LINKSET_BYTES || !partial.is_empty() {
        return Err(DriverError::InvalidWindowsMetadata);
    }
    for encoded in complete {
        let (key, alias) = encoded
            .split_first_chunk::<KEY_BYTES>()
            .ok_or(DriverError::InvalidWindowsMetadata)?;
        visit(LinkRecord {
            encoded,
            key: *key,
            alias: ShortName::from_padded(alias)?,
        })?;
    }
    Ok(())
}

/// Reads a projection only for a current live namespace relation supplied by traversal.
/// # Errors
/// Returns inode/xattr reads, malformed stored metadata or duplicate link records.
pub(crate) fn read_alias(
    read: &mut impl CommittedReadPass,
    parent: DirectoryNodeId,
    name: &Ext4Name,
    node: NodeId,
) -> DriverResult<Option<ShortName>> {
    let Some(generation) = unencrypted_alias_parent(read, parent)? else {
        return Ok(None);
    };
    let xattrs = read.read_xattrs(node)?;
    let value = xattrs.get_by_components(XattrNamespace::User, SHORT_NAMES_LOCAL);
    alias_in_value(value, parent, generation, name)
}

/// Observes the parent whose incarnation authorizes aliases; encrypted parents expose none.
/// # Errors
/// Returns failure to observe the parent inode.
pub(crate) fn unencrypted_alias_parent(
    read: &mut impl CommittedReadPass,
    parent: DirectoryNodeId,
) -> DriverResult<Option<u32>> {
    let metadata = read.load_node_metadata(NodeId::Directory(parent))?;
    Ok((!metadata.is_encrypted()).then_some(metadata.generation().as_u32()))
}

/// Borrows the linkset from a child whose parent dependency is already retained by the walk.
/// # Errors
/// Returns a parent observation failure or malformed persisted alias data when a linkset exists.
fn alias_in_xattrs(
    xattrs: &XattrSet,
    parent: DirectoryNodeId,
    name: &Ext4Name,
    parent_generation: impl FnOnce() -> DriverResult<Option<u32>>,
) -> DriverResult<Option<ShortName>> {
    let Some(value) = xattrs.get_by_components(XattrNamespace::User, SHORT_NAMES_LOCAL) else {
        return Ok(None);
    };
    let Some(generation) = parent_generation()? else {
        return Ok(None);
    };
    alias_in_value(Some(value), parent, generation, name)
}

/// Interprets one optional value after its parent has been observed.
/// # Errors
/// Returns malformed persisted alias data.
fn alias_in_value(
    value: Option<&XattrValue>,
    parent: DirectoryNodeId,
    generation: u32,
    name: &Ext4Name,
) -> DriverResult<Option<ShortName>> {
    let Some(value) = value else {
        return Ok(None);
    };
    stored_alias(value.bytes(), link_key(parent, generation, name))
}

/// Requires an exact parent incarnation and spelling within a complete validated linkset.
/// # Errors
/// Returns malformed framing or more than one projection for the same link.
fn stored_alias(bytes: &[u8], key: [u8; KEY_BYTES]) -> DriverResult<Option<ShortName>> {
    let mut found = None;
    records(bytes, |record| {
        if record.key == key && found.replace(record.alias).is_some() {
            return Err(DriverError::InvalidWindowsMetadata);
        }
        Ok(())
    })?;
    Ok(found)
}

/// Describes the committed link that a staged removal, rename or replacement takes away.
/// Malformed alias metadata leaves the link uncounted; it does not block the removal.
/// # Errors
/// Returns failures reading the parent or the inode's xattrs.
pub(crate) fn removed_link(
    read: &mut impl CommittedReadPass,
    parent: DirectoryNodeId,
    name: &Ext4Name,
    node: NodeId,
) -> DriverResult<LinkChange> {
    let link = match read_alias(read, parent, name, node) {
        Ok(alias) => Link::project(name, alias),
        Err(DriverError::InvalidWindowsMetadata) => None,
        Err(error) => return Err(error),
    };
    Ok(LinkChange::removed(parent, link, node))
}

/// Suppresses aliases shadowed by a real name introduced through the ext4 namespace.
/// # Errors
/// Returns alias metadata, namespace traversal or Windows encoding failures.
pub(crate) fn visible_alias(
    read: &mut impl CommittedReadPass,
    parent: DirectoryNodeId,
    name: &Ext4Name,
    node: NodeId,
    names: &NameIndex,
) -> DriverResult<Option<ShortName>> {
    let alias = read_alias(read, parent, name, node)?;
    if let Some(alias) = alias
        && names.unshadowed(parent, alias)
    {
        return Ok(Some(alias));
    }
    visible_alias_candidate(read, parent, name, alias, upcase)
}

/// Visible DOS-shaped names of one directory, collected once for a whole listing.
///
/// The owning listing already depends on the directory's version. It must discard this set
/// whenever it restarts from a newly observed directory.
#[derive(Debug)]
pub(crate) struct VisibleDosNames {
    /// Position after the last collected entry.
    cursor: DirectoryScanCursor,
    /// Sorted once the walk is complete, with one element for every spelling.
    names: DriverVec<ShortName>,
    /// Whether the walk reached the directory end.
    complete: bool,
}

impl VisibleDosNames {
    /// Starts an empty set. The first alias that needs it pays for the walk.
    pub(crate) fn new() -> Self {
        Self {
            cursor: DirectoryScanCursor::start(),
            names: DriverVec::new(),
            complete: false,
        }
    }

    /// Reports whether a link other than `name` spells this alias.
    /// # Errors
    /// Returns directory reads or allocation failure. A suspended walk keeps its progress.
    fn shadows(
        &mut self,
        read: &mut impl CommittedReadPass,
        parent: DirectoryNodeId,
        name: &Ext4Name,
        alias: ShortName,
    ) -> DriverResult<bool> {
        if !self.complete {
            let mut reader = DirectoryReader::new(parent, self.cursor);
            while let Some(scanned) = read.next_directory_entry(&mut reader)? {
                if let Some(literal) = literal_dos(scanned.entry().name()) {
                    self.names.try_push(literal)?;
                }
                self.cursor = *scanned.next_cursor();
            }
            ext4_core::heap_sort_by(self.names.as_mut_slice(), Ord::cmp)?;
            self.complete = true;
        }
        let names = self.names.as_slice();
        let spelled = names
            .partition_point(|other| *other <= alias)
            .saturating_sub(names.partition_point(|other| *other < alias));
        Ok(spelled > usize::from(literal_dos(name) == Some(alias)))
    }
}

/// Resolves visibility using the directory walk's retained parent and child observations.
/// # Errors
/// Returns parent, alias metadata, namespace traversal or Windows encoding failures.
pub(crate) fn visible_alias_from_xattrs(
    read: &mut impl CommittedReadPass,
    parent: DirectoryNodeId,
    name: &Ext4Name,
    xattrs: &XattrSet,
    names: &NameIndex,
    literals: &mut VisibleDosNames,
) -> DriverResult<Option<ShortName>> {
    let alias = alias_in_xattrs(xattrs, parent, name, || {
        unencrypted_alias_parent(read, parent)
    })?;
    let Some(alias) = alias else {
        return Ok(None);
    };
    let visible =
        names.unshadowed(parent, alias) || !literals.shadows(read, parent, name, alias)?;
    Ok(visible.then_some(alias))
}

/// Checks a projected alias against all other visible long names under the same parent.
/// # Errors
/// Returns visibility traversal or Windows encoding failures.
fn visible_alias_candidate(
    read: &mut impl CommittedReadPass,
    parent: DirectoryNodeId,
    name: &Ext4Name,
    alias: Option<ShortName>,
    upcase: fn(u16) -> u16,
) -> DriverResult<Option<ShortName>> {
    let Some(alias) = alias else {
        return Ok(None);
    };
    let mut storage = [0_u16; 12];
    let bytes = alias.copy_utf16(&mut storage);
    let units = storage
        .get(..usize::from(bytes / 2))
        .ok_or(DriverError::InvalidWindowsMetadata)?;
    let matches = insensitive_visible_ext4_matcher(units, upcase)?;
    let mut reader = DirectoryReader::new(parent, DirectoryScanCursor::start());
    while let Some(entry) = read.next_directory_entry(&mut reader)? {
        if entry.entry().name() == name {
            continue;
        }
        if matches(entry.entry().name())? {
            return Ok(None);
        }
    }
    Ok(Some(alias))
}

/// A chosen alias and parent incarnation retained only within one resolve pass.
pub(crate) struct PreparedAlias {
    /// Parent allocation incarnation, not merely its reusable inode number.
    generation: u32,
    /// Automatic generation may omit the alias when the xattr cannot fit.
    storage: AliasStorage,
    /// Alias proved unused in the committed namespace.
    alias: ShortName,
}

/// Explicit changes must be durable on successful completion.
#[derive(Clone, Copy, Debug)]
enum AliasStorage {
    /// Skip a generated alias if the link set or xattr layout is full. Other errors propagate.
    Optional,
    /// The alias is itself the requested mutation.
    Required,
}

impl AliasStorage {
    /// Allows automatic alias generation to give up without losing the long name.
    ///
    /// # Errors
    /// Returns `NoSpace` when the caller explicitly requested the alias.
    fn exhausted(self) -> DriverResult<Option<ShortName>> {
        match self {
            Self::Optional => Ok(None),
            Self::Required => Err(ext4_core::Error::NoSpace.into()),
        }
    }
}

/// Tests the DOS component against sibling long names and aliases regardless of case mode.
/// # Errors
/// Returns directory traversal, conversion or alias metadata failures.
fn available<R: CommittedReadPass>(
    read: &mut R,
    parent: DirectoryNodeId,
    name: &Ext4Name,
    alias: ShortName,
    mut sibling_alias: impl FnMut(&mut R, &DirectoryEntry) -> DriverResult<Option<ShortName>>,
) -> DriverResult<bool> {
    let windows = alias.windows_name()?;
    let lookup = NameCase::Insensitive.lookup(&windows);
    let mut reader = DirectoryReader::new(parent, DirectoryScanCursor::start());
    while let Some(entry) = read.next_directory_entry(&mut reader)? {
        let sibling = entry.entry().name();
        if sibling == name {
            continue;
        }
        if lookup.matches_visible_ext4(sibling)? {
            return Ok(false);
        }
        if sibling_alias(read, entry.entry())? == Some(alias) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Sets the requested alias, or removes it for `None`, after checking the opened link
/// still identifies this node and the parent is not encrypted. Returns the link before and
/// after the change for publication.
/// # Errors
/// Rejects stale links, encrypted parents, collisions and insufficient xattr capacity.
pub(crate) fn assign(
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    parent: DirectoryNodeId,
    name: &Ext4Name,
    node: NodeId,
    alias: Option<ShortName>,
) -> DriverResult<[LinkChange; 2]> {
    if !matches!(mutation.lookup_child(parent, name)?, ext4_core::ChildLookup::Found(child) if *child.node() == node)
    {
        return Err(DriverError::ObjectNameNotFound);
    }
    let metadata = mutation.load_node_metadata(NodeId::Directory(parent))?;
    if metadata.is_encrypted() {
        return Err(DriverError::NotSupported);
    }
    let previous = removed_link(mutation, parent, name, node)?;
    let Some(alias) = alias else {
        forget(mutation, parent, name, node)?;
        return Ok([previous, LinkChange::added(parent, name, None)]);
    };
    let generation = metadata.generation().as_u32();
    let mut key = None;
    if !available(mutation, parent, name, alias, |read, entry| {
        entry_alias(read, &mut key, parent, generation, entry)
    })? {
        return Err(DriverError::ObjectNameCollision);
    }
    drop(key);
    let stored = store(
        mutation,
        parent,
        name,
        node,
        Some(PreparedAlias {
            generation,
            storage: AliasStorage::Required,
            alias,
        }),
    )?;
    Ok([previous, LinkChange::added(parent, name, stored)])
}

/// Tries the preferred alias before generated candidates. Returns `None` for an
/// encrypted parent, an unrepresentable Windows name or no available candidate.
/// # Errors
/// Propagates namespace reads, alias metadata errors and failures allocating or
/// encoding candidates. A collision advances the search rather than failing it.
pub(crate) fn prepare(
    read: &mut impl CommittedReadPass,
    parent: DirectoryNodeId,
    name: &Ext4Name,
    preferred: Option<ShortName>,
    names: &crate::namespace::NameIndex,
) -> DriverResult<Option<PreparedAlias>> {
    let metadata = read.load_node_metadata(NodeId::Directory(parent))?;
    if metadata.is_encrypted() {
        return Ok(None);
    }
    // Candidates use the original ext4 bytes, so only check Windows representability.
    match WindowsName::ext4_text(name) {
        Ok(_) => {}
        Err(DriverError::InvalidName) => return Ok(None),
        Err(error) => return Err(error),
    }
    let generation = metadata.generation().as_u32();
    names.complete(read, parent, generation)?;
    let alias = if let Some(siblings) = names.siblings(parent) {
        let replaced = if siblings.may_contain(name) {
            exact_link(read, parent, name)?
        } else {
            None
        };
        siblings.select(name, preferred, replaced)?
    } else {
        scan_candidates(read, parent, generation, name, preferred)?
    };
    Ok(alias.map(|alias| PreparedAlias {
        generation,
        storage: AliasStorage::Optional,
        alias,
    }))
}

/// Finds the link that a creation under this exact spelling would replace.
/// # Errors
/// Returns directory lookup or alias metadata failures.
fn exact_link(
    read: &mut impl CommittedReadPass,
    parent: DirectoryNodeId,
    name: &Ext4Name,
) -> DriverResult<Option<Link>> {
    match read.lookup_child(parent, name)? {
        ChildLookup::Found(child) if child.name() == name => {
            let alias = read_alias(read, parent, name, *child.node())?;
            Ok(Link::project(name, alias))
        }
        ChildLookup::Found(_) | ChildLookup::Special(_) | ChildLookup::NotFound => Ok(None),
    }
}

/// The DOS base must leave room for one stem byte and a tilde.
const MAX_SUFFIX: u32 = 999_999;

/// For matching first candidates, later stems are the same prefixes shortened to fit the
/// decimal digits, with the same extension. The first gap is rechecked even after a
/// successful proposal: the xattr may not fit, or the entire mutation may have been abandoned.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SuffixSearch {
    /// First candidate identifies the family. Every smaller suffix is occupied.
    first_gap: Option<(ShortName, u32)>,
}

impl SuffixSearch {
    /// Restarts no later than a freed alias. Another family's alias only costs extra probes.
    pub(crate) fn release(&mut self, alias: ShortName) {
        if let Some((_, gap)) = &mut self.first_gap
            && let Some(suffix) = decimal_suffix(alias)
        {
            *gap = suffix.min(*gap);
        }
    }

    /// Advances only over collisions with committed aliases or literal spellings.
    /// # Errors
    /// Propagates a failure to encode a DOS candidate.
    pub(crate) fn choose(
        &mut self,
        name: &Ext4Name,
        preferred: Option<ShortName>,
        mut occupied: impl FnMut(ShortName) -> bool,
    ) -> DriverResult<Option<ShortName>> {
        if let Some(alias) = preferred.filter(|alias| !occupied(*alias)) {
            return Ok(Some(alias));
        }
        let first = candidate(name, 1)?;
        let start = self
            .first_gap
            .filter(|(family, _)| *family == first)
            .map_or(1, |(_, gap)| gap);
        for sequence in start..=MAX_SUFFIX {
            let proposed = if sequence == 1 {
                first
            } else {
                candidate(name, sequence)?
            };
            if !occupied(proposed) {
                self.first_gap = Some((first, sequence));
                return Ok(Some(proposed));
            }
        }
        Ok(None)
    }
}

/// Reads the decimal digits after the last tilde of the DOS base.
fn decimal_suffix(alias: ShortName) -> Option<u32> {
    let base = alias.bytes().split(|byte| *byte == b'.').next()?;
    let tilde = base.iter().rposition(|byte| *byte == b'~')?;
    let digits = base.get(tilde.saturating_add(1)..)?;
    core::str::from_utf8(digits)
        .ok()?
        .parse()
        .ok()
        .filter(|suffix| *suffix <= MAX_SUFFIX)
}

/// A fixed-size bitmap bounds the kernel stack even when the sibling set exceeds the mount budget.
struct SuffixPage {
    /// First candidate in this walk, inclusive.
    first: u32,
    /// Occupied decimal suffixes, relative to the first candidate.
    words: [u64; 32],
}

impl SuffixPage {
    /// Decimal tails alone are insufficient: the stem shrinks at each power of ten.
    /// # Errors
    /// Propagates a failure to construct the candidate for the observed suffix.
    fn observe(&mut self, name: &Ext4Name, alias: ShortName) -> DriverResult<()> {
        let Some(suffix) = decimal_suffix(alias) else {
            return Ok(());
        };
        let Some(bit) = suffix.checked_sub(self.first) else {
            return Ok(());
        };
        if let Some(slot) = usize::try_from(bit / u64::BITS)
            .ok()
            .and_then(|i| self.words.get_mut(i))
            && candidate(name, suffix)? == alias
        {
            *slot |= 1_u64 << (bit % u64::BITS);
        }
        Ok(())
    }

    /// Reports the first gap, or advances past an entirely occupied page.
    /// # Errors
    /// Rejects a page outside the decimal search range's integer representation.
    fn advance(&self) -> DriverResult<core::ops::ControlFlow<u32, u32>> {
        let mut start = self.first;
        for word in self.words {
            if word != u64::MAX {
                return Ok(core::ops::ControlFlow::Break(
                    start
                        .checked_add(word.trailing_ones())
                        .ok_or(DriverError::InvalidParameter)?,
                ));
            }
            start = start
                .checked_add(u64::BITS)
                .ok_or(DriverError::InvalidParameter)?;
        }
        Ok(core::ops::ControlFlow::Continue(start))
    }
}

/// One complete walk covers the preferred alias and a page of generated alternatives.
/// Exact destination spelling is excluded for a replacement or alias change.
/// # Errors
/// Propagates traversal, alias decoding and candidate construction failures.
fn scan_candidates(
    read: &mut impl CommittedReadPass,
    parent: DirectoryNodeId,
    generation: u32,
    name: &Ext4Name,
    mut preferred: Option<ShortName>,
) -> DriverResult<Option<ShortName>> {
    let mut key = None;
    let mut first = 1;
    while first <= MAX_SUFFIX {
        let mut page = SuffixPage {
            first,
            words: [0; 32],
        };
        let mut reader = DirectoryReader::new(parent, DirectoryScanCursor::start());
        while let Some(entry) = read.next_directory_entry(&mut reader)? {
            let sibling = entry.entry().name();
            if sibling == name {
                continue;
            }
            let stored = entry_alias(read, &mut key, parent, generation, entry.entry())?;
            for occupied in literal_dos(sibling).into_iter().chain(stored) {
                if preferred == Some(occupied) {
                    preferred = None;
                }
                page.observe(name, occupied)?;
            }
        }
        if preferred.is_some() {
            return Ok(preferred);
        }
        match page.advance()? {
            core::ops::ControlFlow::Break(n) if n <= MAX_SUFFIX => {
                return candidate(name, n).map(Some);
            }
            core::ops::ControlFlow::Break(_) => break,
            core::ops::ControlFlow::Continue(next) => first = next,
        }
    }
    Ok(None)
}

/// Reads one entry's stored alias. Special inodes never carry one.
/// # Errors
/// Returns key allocation, xattr read or persisted alias errors.
pub(crate) fn entry_alias(
    read: &mut impl CommittedReadPass,
    key: &mut Option<XattrName>,
    parent: DirectoryNodeId,
    generation: u32,
    entry: &DirectoryEntry,
) -> DriverResult<Option<ShortName>> {
    let DirectoryEntryTarget::Node(node) = entry.target() else {
        return Ok(None);
    };
    prepared_sibling_alias(key, parent, generation, entry.name(), |key| {
        Ok(read.read_xattr(node, key)?)
    })
}

/// Reads one sibling alias using the already authenticated parent incarnation.
/// # Errors
/// Returns key allocation, xattr read or persisted alias errors.
fn prepared_sibling_alias(
    key: &mut Option<XattrName>,
    parent: DirectoryNodeId,
    generation: u32,
    name: &Ext4Name,
    read_value: impl FnOnce(&XattrName) -> DriverResult<Option<XattrValue>>,
) -> DriverResult<Option<ShortName>> {
    let key = match key {
        Some(key) => key,
        empty @ None => empty.insert(xattr_name()?),
    };
    let value = read_value(key)?;
    alias_in_value(value.as_ref(), parent, generation, name)
}

/// Returns only the alias included in the staged link mutation. A proposed alias may not fit.
/// # Errors
/// Malformed existing records, allocation and xattr staging can fail. If the link set
/// or xattr layout has no room, an optional alias is skipped and a required alias
/// returns `NoSpace`.
pub(crate) fn store(
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    parent: DirectoryNodeId,
    name: &Ext4Name,
    node: NodeId,
    prepared: Option<PreparedAlias>,
) -> DriverResult<Option<ShortName>> {
    let Some(prepared) = prepared else {
        return Ok(None);
    };
    let xattrs = mutation.staged_xattrs(node)?;
    let key = xattr_name()?;
    let link = link_key(parent, prepared.generation, name);
    let mut bytes = DriverVec::new();
    if let Some(value) = xattrs.get(&key) {
        records(value.bytes(), |record| {
            if record.key != link {
                bytes.try_extend_from_copy_slice(record.encoded)?;
            }
            Ok(())
        })?;
    }
    drop(xattrs);
    if bytes
        .len()
        .checked_add(RECORD_BYTES)
        .is_none_or(|length| length > LINKSET_BYTES)
    {
        return prepared.storage.exhausted();
    }
    bytes.try_extend_from_copy_slice(&link)?;
    bytes.try_extend_from_copy_slice(&prepared.alias.padded())?;
    if mutation.xattr_fits(node, xattr_name()?, XattrValue::new(bytes.as_slice())?)? {
        let selected = mutation.node(node)?;
        mutation.set_xattr(selected, key, XattrValue::new(bytes.as_slice())?)?;
    } else {
        return prepared.storage.exhausted();
    }
    Ok(Some(prepared.alias))
}

/// Checks for any stored linkset without interpreting alias visibility or link identity.
pub(crate) fn has_stored_linkset(xattrs: &XattrSet) -> bool {
    xattrs
        .get_by_components(XattrNamespace::User, SHORT_NAMES_LOCAL)
        .is_some()
}

/// The checked update needed after forgetting an exact link.
#[derive(Debug)]
enum LinksetRemoval {
    /// No entry matched; keep the original stored bytes.
    Unchanged,
    /// Every entry matched; remove the entire attribute.
    RemoveAttribute,
    /// Matching entries were discarded, preserving each survivor verbatim.
    Survivors(DriverVec<u8>),
}

/// Validates a whole linkset before retaining any encoded records.
/// # Errors
/// Returns malformed linkset data or a failed allocation for a mixed set of survivors.
fn linkset_without(bytes: &[u8], key: [u8; KEY_BYTES]) -> DriverResult<LinksetRemoval> {
    let mut survivors = DriverVec::new();
    records(bytes, |record| {
        if record.key != key {
            survivors.try_extend_from_copy_slice(record.encoded)?;
        }
        Ok(())
    })?;
    Ok(if survivors.len() == bytes.len() {
        LinksetRemoval::Unchanged
    } else if survivors.is_empty() {
        LinksetRemoval::RemoveAttribute
    } else {
        LinksetRemoval::Survivors(survivors)
    })
}

/// Removes only this link's projection while the inode is still staged and live.
/// # Errors
/// Returns malformed records, inode policy, allocation or xattr staging failures.
pub(crate) fn forget(
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    parent: DirectoryNodeId,
    name: &Ext4Name,
    node: NodeId,
) -> DriverResult<()> {
    let key = xattr_name()?;
    let xattrs = mutation.staged_xattrs(node)?;
    let Some(value) = xattrs.get(&key) else {
        return Ok(());
    };
    let generation = mutation
        .load_node_metadata(NodeId::Directory(parent))?
        .generation()
        .as_u32();
    let change = linkset_without(value.bytes(), link_key(parent, generation, name))?;
    drop(xattrs);
    match change {
        LinksetRemoval::Unchanged => {}
        LinksetRemoval::RemoveAttribute => {
            let selected = mutation.node(node)?;
            mutation.remove_xattr(selected, &key)?;
        }
        LinksetRemoval::Survivors(bytes) => {
            let selected = mutation.node(node)?;
            mutation.set_xattr(selected, key, XattrValue::new(bytes.as_slice())?)?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::*;

    /// One complete record of a link below `parent`.
    /// # Errors
    /// Returns an invalid fixture name or alias.
    fn record(
        parent: DirectoryNodeId,
        generation: u32,
        name: &[u8],
        alias: &[u8],
    ) -> DriverResult<[u8; RECORD_BYTES]> {
        let mut bytes = [0; RECORD_BYTES];
        let key = link_key(parent, generation, &Ext4Name::new(name)?);
        for (target, source) in bytes
            .iter_mut()
            .zip(key.into_iter().chain(ShortName::parse(alias)?.padded()))
        {
            *target = source;
        }
        Ok(bytes)
    }

    #[test]
    fn forgetting_a_link_checks_the_full_set_and_preserves_only_exact_survivors() {
        let result = (|| -> DriverResult<()> {
            let parent = DirectoryNodeId::ROOT;
            let key = |name: &[u8]| DriverResult::Ok(link_key(parent, 7, &Ext4Name::new(name)?));
            let current = record(parent, 7, b"one", b"ONE~1")?;
            // Another incarnation of the directory number names a different link.
            let stale = record(parent, 6, b"one", b"OLD~1")?;
            let other = record(parent, 7, b"two", b"TWO~1.TXT")?;

            assert!(matches!(
                linkset_without(&[], key(b"one")?)?,
                LinksetRemoval::Unchanged
            ));
            assert!(matches!(
                linkset_without(&current, key(b"ONE")?)?,
                LinksetRemoval::Unchanged
            ));
            assert!(matches!(
                linkset_without(&current, key(b"one")?)?,
                LinksetRemoval::RemoveAttribute
            ));
            let all = [stale, current, other];
            let LinksetRemoval::Survivors(survivors) =
                linkset_without(all.as_flattened(), key(b"one")?)?
            else {
                return Err(DriverError::InternalInvariantViolation);
            };
            assert_eq!(survivors.as_slice(), [stale, other].as_flattened());

            let truncated = all
                .as_flattened()
                .split_last()
                .ok_or(DriverError::InvalidWindowsMetadata)?
                .1;
            assert!(matches!(
                linkset_without(truncated, key(b"absent")?),
                Err(DriverError::InvalidWindowsMetadata)
            ));
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn repeated_stems_probe_the_gap_again_until_the_alias_is_really_stored() {
        let result = (|| -> DriverResult<()> {
            let mut search = SuffixSearch::default();
            let mut committed = alloc::collections::BTreeSet::new();
            let mut probes = 0_usize;
            for sequence in 1..=256 {
                let name = Ext4Name::new(alloc::format!("libfoo-{sequence}.rmeta").as_bytes())?;
                let selected = search
                    .choose(&name, None, |alias| {
                        probes = probes.saturating_add(1);
                        committed.contains(alias.bytes())
                    })?
                    .ok_or(DriverError::InvalidName)?;
                assert_eq!(selected, candidate(&name, sequence)?);
                if sequence == 100 {
                    let retried =
                        search.choose(&name, None, |alias| committed.contains(alias.bytes()))?;
                    assert_eq!(retried, Some(selected));
                    assert_eq!(selected.bytes(), b"LIBF~100.RME");
                }
                committed.insert(selected.bytes().to_vec());
            }
            assert!(probes <= 512);
            let distinct = Ext4Name::new(b"libfoo-17.rlib")?;
            let fresh = search
                .choose(&distinct, None, |alias| committed.contains(alias.bytes()))?
                .ok_or(DriverError::InvalidName)?;
            assert_eq!(fresh.bytes(), b"LIBFOO~1.RLI");
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn suffix_pages_distinguish_stem_extension_and_decimal_boundaries() {
        let result = (|| -> DriverResult<()> {
            use core::ops::ControlFlow::{Break, Continue};
            let name = Ext4Name::new(b"libfoo-9ee88.rmeta")?;
            let mut page = SuffixPage {
                first: 1,
                words: [0; 32],
            };
            for n in 1..=9 {
                page.observe(&name, candidate(&name, n)?)?;
            }
            for unrelated in [b"LIBFX~10.RME", b"LIBFO~10.RLI", b"LIBFO~01.RME"] {
                page.observe(&name, ShortName::parse(unrelated)?)?;
            }
            assert_eq!(page.advance()?, Break(10));
            page.observe(&name, ShortName::parse(b"LIBFO~10.RME")?)?;
            assert_eq!(page.advance()?, Break(11));
            for n in 11..=2048 {
                page.observe(&name, candidate(&name, n)?)?;
            }
            assert_eq!(page.advance()?, Continue(2049));
            let mut last = SuffixPage {
                first: MAX_SUFFIX,
                words: [0; 32],
            };
            last.observe(&name, ShortName::parse(b"L~999999.RME")?)?;
            assert_eq!(last.advance()?, Break(1_000_000));
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn candidates_are_dos_components_with_sequence_and_extension() {
        let result = (|| -> DriverResult<()> {
            let name = Ext4Name::new(b"long document.filename")?;
            assert_eq!(candidate(&name, 1)?.bytes(), b"LONGDO~1.FIL");
            assert_eq!(candidate(&name, 12)?.bytes(), b"LONGD~12.FIL");
            let alias = candidate(&name, 1)?;
            let mut utf16 = [0_u16; 12];
            let length = alias.copy_utf16(&mut utf16);
            assert_eq!(
                ShortName::from_utf16(
                    utf16
                        .get(..usize::from(length / 2))
                        .ok_or(DriverError::InvalidParameter)?
                )?,
                alias
            );
            Ok(())
        })();
        assert_eq!(result, Ok(()));
        assert!(ShortName::parse(b"BAD NAME.TXT").is_err());
        assert!(ShortName::parse(b"123456789.X").is_err());
        assert!(records(&[1, 0, 0, 0, 5], |_| Ok(())).is_err());
        for alias in [b"A".as_slice(), b"LONGDO~1.FIL", b"NOEXT~12", b"X.Y"] {
            let parsed = ShortName::parse(alias);
            assert_eq!(
                parsed.and_then(|alias| ShortName::from_padded(&alias.padded())),
                parsed
            );
        }
        for malformed in [
            b"        TXT".as_slice(),
            b"A B     TXT",
            b"short",
            b"lower   TXT",
        ] {
            assert!(ShortName::from_padded(malformed).is_err());
        }
    }

    #[test]
    fn loaded_child_xattrs_supply_the_exact_link_alias_without_consuming_the_set() {
        let result = (|| -> DriverResult<()> {
            let mut xattrs = XattrSet::empty();
            let parent = DirectoryNodeId::ROOT;
            let name = Ext4Name::new(b"long-one")?;
            let unavailable = || Err(DriverError::Core(ext4_core::Error::DeviceIo));
            assert!(!has_stored_linkset(&xattrs));
            assert_eq!(alias_in_xattrs(&xattrs, parent, &name, unavailable)?, None);

            let bytes = record(parent, 7, b"long-one", b"ONE~1")?;
            xattrs.insert(
                XattrName::new(XattrNamespace::Trusted, SHORT_NAMES_LOCAL)?,
                XattrValue::new(&bytes)?,
            )?;
            assert!(!has_stored_linkset(&xattrs));
            assert_eq!(alias_in_xattrs(&xattrs, parent, &name, unavailable)?, None);

            xattrs.insert(xattr_name()?, XattrValue::new(&bytes)?)?;
            assert!(has_stored_linkset(&xattrs));
            assert_eq!(
                alias_in_xattrs(&xattrs, parent, &name, unavailable),
                Err(DriverError::Core(ext4_core::Error::DeviceIo))
            );
            assert_eq!(alias_in_xattrs(&xattrs, parent, &name, || Ok(None))?, None);
            assert_eq!(
                alias_in_xattrs(&xattrs, parent, &name, || Ok(Some(7)))?,
                Some(ShortName::parse(b"ONE~1")?)
            );
            assert_eq!(
                alias_in_xattrs(&xattrs, parent, &name, || Ok(Some(8)))?,
                None
            );
            assert_eq!(
                alias_in_xattrs(&xattrs, parent, &Ext4Name::new(b"LONG-ONE")?, || Ok(Some(
                    7
                )))?,
                None
            );
            assert_eq!(
                xattrs.get(&xattr_name()?).map(XattrValue::bytes),
                Some(bytes.as_slice())
            );
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn prepared_sibling_alias_reuses_key_and_checks_each_link() {
        let result = (|| -> DriverResult<()> {
            let parent = DirectoryNodeId::ROOT;
            let name = Ext4Name::new(b"long-one")?;
            let different_spelling = Ext4Name::new(b"LONG-ONE")?;
            let value = record(parent, 7, b"long-one", b"ONE~1")?;
            let mut key = None;
            let mut key_addresses = alloc::vec::Vec::new();
            let mut read_value = |key: &XattrName| {
                assert_eq!(key.namespace(), XattrNamespace::User);
                assert_eq!(key.local(), SHORT_NAMES_LOCAL);
                key_addresses.push(key.local().as_ptr());
                Ok(Some(XattrValue::new(&value)?))
            };
            assert_eq!(
                prepared_sibling_alias(&mut key, parent, 7, &name, &mut read_value)?,
                Some(ShortName::parse(b"ONE~1")?)
            );
            assert_eq!(
                prepared_sibling_alias(&mut key, parent, 8, &name, &mut read_value)?,
                None
            );
            assert_eq!(
                prepared_sibling_alias(&mut key, parent, 7, &different_spelling, &mut read_value)?,
                None
            );
            assert_eq!(key_addresses.len(), 3);
            let saved_key = key
                .as_ref()
                .ok_or(DriverError::InternalInvariantViolation)?;
            assert!(
                key_addresses
                    .iter()
                    .all(|address| *address == saved_key.local().as_ptr())
            );
            assert_eq!(
                prepared_sibling_alias(&mut key, parent, 7, &name, |_| Ok(None))?,
                None
            );
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn persisted_aliases_are_scoped_to_exact_links_and_parent_incarnations() {
        let result = (|| -> DriverResult<()> {
            let parent = DirectoryNodeId::ROOT;
            let longest = [b'y'; 255];
            let records = [
                record(parent, 7, b"long-one", b"ONE~1")?,
                record(parent, 7, &longest, b"TWO~2.RS")?,
            ];
            let find = |generation, name: &[u8]| {
                stored_alias(
                    records.as_flattened(),
                    link_key(parent, generation, &Ext4Name::new(name)?),
                )
            };
            assert_eq!(find(7, b"long-one")?, Some(ShortName::parse(b"ONE~1")?));
            assert_eq!(find(7, &longest)?, Some(ShortName::parse(b"TWO~2.RS")?));
            assert_eq!(find(8, b"long-one")?, None);
            assert_eq!(find(7, b"LONG-ONE")?, None);
            let duplicate = [records[0], records[0]];
            assert_eq!(
                stored_alias(
                    duplicate.as_flattened(),
                    link_key(parent, 7, &Ext4Name::new(b"long-one")?)
                ),
                Err(DriverError::InvalidWindowsMetadata)
            );
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }
}
