//! Windows component representation and namespace comparison policy.

mod index;
pub(crate) use index::{NameChange, NameIndex};

use crate::kernel::name_expression::NameCase;
use crate::kernel::status::{DriverError, DriverResult};
use crate::memory::DriverVec;
use crate::short_name::ShortName;
use core::{char, str};
use ext4_core::{
    ChildLookup, CommittedReadPass, DirectoryEntryTarget, DirectoryNodeId, DirectoryReader,
    DirectoryScanCursor, Ext4Name, NodeId,
};

/// One link as sibling comparison sees it, without retaining a kernel string.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Link {
    /// Folded visible spelling.
    name: NameKey,
    /// Alias stored for this exact link.
    alias: Option<ShortName>,
}

impl Link {
    /// Returns nothing for a spelling Windows cannot represent.
    pub(crate) fn project(name: &Ext4Name, alias: Option<ShortName>) -> Option<Self> {
        Some(Self {
            name: NameKey::from_link(name)?,
            alias,
        })
    }
}

/// Direction of one link change.
#[derive(Clone, Copy, Debug)]
enum LinkEdge {
    /// The link now exists.
    Added,
    /// The link no longer names this node, whose own projections depend on its place.
    Removed(NodeId),
}

/// One staged link change, without permission to publish it. A move is a removal followed by
/// an addition.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LinkChange {
    /// Directory containing the link.
    parent: DirectoryNodeId,
    /// Absent when the link cannot be counted, which leaves the parent unknown.
    link: Option<Link>,
    /// Whether the link appears or disappears.
    edge: LinkEdge,
}

impl LinkChange {
    /// Describes a new link with the alias that fit the final xattr layout.
    pub(crate) fn added(
        parent: DirectoryNodeId,
        name: &Ext4Name,
        alias: Option<ShortName>,
    ) -> Self {
        Self {
            parent,
            link: Link::project(name, alias),
            edge: LinkEdge::Added,
        }
    }

    /// Describes the committed link that this change removes.
    pub(crate) const fn removed(parent: DirectoryNodeId, link: Option<Link>, node: NodeId) -> Self {
        Self {
            parent,
            link,
            edge: LinkEdge::Removed(node),
        }
    }
}

/// Short components require exact membership. A fingerprint hit for a longer name
/// merely forces a normal scan, so a collision never authorizes a match.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NameKey {
    /// Valid DOS spelling after the Windows uppercase mapping.
    Dos(ShortName),
    /// A negative lookup filter only.
    Other(u64),
}

/// Folds a visible sibling into the exact comparison domain of generated aliases.
pub(crate) fn literal_dos(name: &Ext4Name) -> Option<ShortName> {
    let (text, units) = WindowsName::ext4_text(name).ok()?;
    if units > 12 {
        return None;
    }
    match NameKey::fold(text.encode_utf16()) {
        NameKey::Dos(alias) => Some(alias),
        NameKey::Other(_) => None,
    }
}

/// A single Windows spelling and its validated ext4 encoding. The requested bytes
/// remain available for insertion even when an insensitive search misses.
pub(crate) struct ComponentLookup<'name> {
    /// Comparison policy bound to the unmodified Windows name.
    windows: WindowsNameLookup<'name>,
    /// Exact bytes derived from that same name.
    exact: Ext4Name,
}

impl ComponentLookup<'_> {
    /// Bytes to use for a new link, independent of any matched directory entry.
    pub(crate) const fn requested(&self) -> &Ext4Name {
        &self.exact
    }

    /// Transfers the requested spelling to the mutation without re-encoding it.
    pub(crate) fn into_requested(self) -> Ext4Name {
        self.exact
    }
}

/// Tries the parent's ext4 lookup first, including its own casefold rules. Only an allowed
/// insensitive fallback scans visible names, then short aliases if no visible name matched.
/// Each scan and final lookup use the same restart-local read pass.
/// # Errors
/// Returns encoding, ext4 traversal, allocation or ambiguous-name failures.
pub(crate) fn lookup_child(
    read: &mut impl CommittedReadPass,
    parent: DirectoryNodeId,
    component: &ComponentLookup<'_>,
    names: &NameIndex,
) -> DriverResult<ChildLookup> {
    let lookup = component.windows;
    let exact = read.lookup_child(parent, &component.exact)?;
    if !matches!(exact, ChildLookup::NotFound) || matches!(lookup, WindowsNameLookup::Exact(_)) {
        return Ok(exact);
    }
    if crate::metadata::DirectoryNameComparison::load(read, parent)?.select(NameCase::Insensitive)
        == NameCase::Exact
    {
        return Ok(exact);
    }
    let generation = crate::short_name::unencrypted_alias_parent(read, parent)?;
    // An unfinished walk means the visible names already failed to answer an earlier pass.
    if let Some(generation) = generation
        && names.walking(parent)
    {
        names.complete(read, parent, generation)?;
    }
    if names.excludes(parent, lookup.name()) {
        return Ok(ChildLookup::NotFound);
    }
    let mut found = None;
    let mut reader = DirectoryReader::new(parent, DirectoryScanCursor::start());
    while let Some(scanned) = read.next_directory_entry(&mut reader)? {
        if lookup.matches_visible_ext4(scanned.entry().name())? {
            if found.is_some() {
                return Err(DriverError::AmbiguousName);
            }
            found = Some(scanned.into_entry());
        }
    }
    if let Some(found) = found {
        return Ok(read.lookup_child(parent, found.name())?);
    }
    let Some(generation) = generation else {
        return Ok(ChildLookup::NotFound);
    };
    names.complete(read, parent, generation)?;
    if names.excludes(parent, lookup.name()) {
        return Ok(ChildLookup::NotFound);
    }
    let mut reader = DirectoryReader::new(parent, DirectoryScanCursor::start());
    let mut key = None;
    while let Some(scanned) = read.next_directory_entry(&mut reader)? {
        let alias =
            crate::short_name::entry_alias(read, &mut key, parent, generation, scanned.entry())?;
        if let Some(alias) = alias
            && lookup.matches_short_name(alias)?
        {
            if found.is_some() {
                return Err(DriverError::AmbiguousName);
            }
            found = Some(scanned.into_entry());
        }
    }
    match found {
        Some(entry) => Ok(read.lookup_child(parent, entry.name())?),
        None => Ok(ChildLookup::NotFound),
    }
}

/// UTF-16 `.`.
const UTF16_DOT: u16 = 0x002E;

/// Name that can be losslessly exposed through the Windows UTF-16 namespace.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct WindowsName {
    /// Validated Windows component encoded as UTF-16.
    utf16: DriverVec<u16>,
}

impl WindowsName {
    /// Checks Windows component syntax and retains a copy of the UTF-16 units. Unicode
    /// decoding and the ext4 byte limit are deferred to conversion.
    ///
    /// # Errors
    /// Rejects an empty component or a forbidden Windows code unit and propagates allocation
    /// failure when storing the validated units.
    pub(crate) fn from_utf16(utf16: &[u16]) -> DriverResult<Self> {
        Self::validate_units(utf16.iter().copied())?;
        Ok(Self {
            utf16: DriverVec::try_copied_from_slice(utf16)?,
        })
    }

    /// Checks Windows component syntax and stores the little-endian units.
    /// Unicode decoding and the ext4 byte limit are deferred to conversion.
    /// # Errors
    /// Rejects an empty component or a forbidden Windows code unit. Allocating
    /// and filling the owned component can also fail.
    pub(crate) fn from_utf16_le(component: &[[u8; 2]]) -> DriverResult<Self> {
        let units = component.iter().copied().map(u16::from_le_bytes);
        Self::validate_units(units.clone())?;
        let mut utf16 = DriverVec::try_with_capacity(units.len())?;
        for unit in units {
            utf16
                .push_reserved_owned(unit)
                .map_err(|error| error.into_parts().0)?;
        }
        Ok(Self { utf16 })
    }

    /// Checks Windows component syntax before any Unicode decoding.
    ///
    /// Win32 removes dot components before a name reaches a filesystem. ext4 stores both as real
    /// entries, so looking one up would give its directory a second link identity.
    /// # Errors
    /// Rejects empty components, `.`, `..` and forbidden Windows code units.
    fn validate_units(mut units: impl ExactSizeIterator<Item = u16>) -> DriverResult<()> {
        let mut dots = units.len() <= 2;
        if units.len() == 0
            || units.any(|unit| {
                dots &= unit == UTF16_DOT;
                matches!(
                    unit,
                    0x0000
                        | 0x0022
                        | 0x002A
                        | 0x002F
                        | 0x003A
                        | 0x003C
                        | 0x003E
                        | 0x003F
                        | 0x005C
                        | 0x007C
                )
            })
            || dots
        {
            return Err(DriverError::InvalidName);
        }
        Ok(())
    }

    /// Borrows a representable component and counts its Windows code units.
    /// # Errors
    /// Rejects invalid UTF-8, forbidden characters and unit count overflow.
    pub(crate) fn ext4_text(name: &Ext4Name) -> DriverResult<(&str, usize)> {
        let text = str::from_utf8(name.bytes()).map_err(|_| DriverError::InvalidName)?;
        let mut units = 0_usize;
        for ch in text.chars() {
            if matches!(
                ch,
                '\0' | '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
            ) {
                return Err(DriverError::InvalidName);
            }
            units = units
                .checked_add(ch.len_utf16())
                .ok_or(DriverError::InvalidBufferSize)?;
        }
        Ok((text, units))
    }

    /// Converts a raw ext4 name if Windows can represent it without escaping.
    ///
    /// # Errors
    /// Returns `InvalidName` for invalid UTF-8 or characters outside the Windows namespace.
    /// Allocation can fail for an otherwise representable name.
    pub(crate) fn from_ext4(name: &Ext4Name) -> DriverResult<Self> {
        let (text, units) = Self::ext4_text(name)?;
        let mut utf16 = DriverVec::try_with_capacity(units)?;
        for unit in text.encode_utf16() {
            utf16
                .push_reserved_owned(unit)
                .map_err(|error| error.into_parts().0)?;
        }
        Ok(Self { utf16 })
    }

    /// # Errors
    /// Decode the entire name before enforcing the byte limit so a trailing
    /// unpaired surrogate is reported even after an overlong prefix.
    fn ext4_len(units: impl Iterator<Item = u16>) -> DriverResult<usize> {
        let mut length = 0_usize;
        for item in char::decode_utf16(units) {
            let ch = item.map_err(|_| DriverError::InvalidName)?;
            length = length
                .checked_add(ch.len_utf8())
                .ok_or(DriverError::InvalidBufferSize)?;
        }
        u8::try_from(length).map_err(|_| ext4_core::Error::InvalidName)?;
        Ok(length)
    }

    /// Checks a borrowed little-endian component without materializing either encoding.
    /// # Errors
    /// Returns the same Windows syntax, Unicode and ext4 length errors as conversion.
    pub(crate) fn validate_le_component(component: &[[u8; 2]]) -> DriverResult<()> {
        let units = component.iter().copied().map(u16::from_le_bytes);
        Self::validate_units(units.clone())?;
        Self::ext4_len(units)?;
        Ok(())
    }

    /// Converts this Windows name to the ext4 UTF-8 name stored on disk.
    ///
    /// # Errors
    /// Reports unpaired surrogates and length overflow during the first pass. Reserving the
    /// encoded bytes, writing them and transferring them to the validated ext4 owner can fail.
    pub(crate) fn to_ext4(&self) -> DriverResult<Ext4Name> {
        let units = self.utf16();
        if units.iter().all(|&unit| unit <= 0x7f) {
            // Every unit is its own UTF-8 byte. Reject overlong names before
            // reserving nonpaged storage, just as for multi-byte components.
            u8::try_from(units.len()).map_err(|_| ext4_core::Error::InvalidName)?;
            let mut bytes = DriverVec::try_zeroed(units.len())?;
            for (byte, unit) in bytes.as_mut_slice().iter_mut().zip(units) {
                let [low, _] = unit.to_le_bytes();
                *byte = low;
            }
            return bytes.into_ext4_name();
        }

        let length = Self::ext4_len(units.iter().copied())?;
        let mut bytes = DriverVec::try_with_capacity(length)?;
        for item in char::decode_utf16(units.iter().copied()) {
            let ch = item.map_err(|_| DriverError::InvalidName)?;
            let mut encoded = [0_u8; 4];
            for &byte in ch.encode_utf8(&mut encoded).as_bytes() {
                bytes
                    .push_reserved_owned(byte)
                    .map_err(|error| error.into_parts().0)?;
            }
        }
        bytes.into_ext4_name()
    }

    /// Returns the UTF-16 Windows name.
    #[must_use]
    pub(crate) fn utf16(&self) -> &[u16] {
        self.utf16.as_slice()
    }
}

/// Compares validated units with the same Windows mapping on each side.
fn matches_upcased(
    name: &[u16],
    units: usize,
    candidate: impl Iterator<Item = u16>,
    upcase: fn(u16) -> u16,
) -> bool {
    units == name.len()
        && candidate
            .zip(name)
            .all(|(left, right)| upcase(left) == upcase(*right))
}

/// Requested Windows-visible spelling and the caller's comparison authority.
///
/// Lookup first searches the exact ext4 spelling. An insensitive fallback uses the supplied
/// UTF-16 uppercase mapping without Unicode normalization and rejects multiple matching entries.
/// The mapping must remain deterministic throughout a restartable operation.
#[derive(Clone, Copy, Debug)]
pub(crate) enum WindowsNameLookup<'name> {
    /// Accept only the supplied spelling.
    Exact(&'name WindowsName),
    /// Permit an insensitive fallback using the namespace owner's uppercase table.
    CaseInsensitive {
        /// Requested spelling, retained unchanged for the indexed exact lookup.
        name: &'name WindowsName,
        /// Uppercase mapping for one UTF-16 code unit.
        upcase: fn(u16) -> u16,
    },
}

impl<'name> WindowsNameLookup<'name> {
    /// # Errors
    /// Reports malformed UTF-16, an invalid ext4 byte length or allocation failure.
    pub(crate) fn encode(self) -> DriverResult<ComponentLookup<'name>> {
        Ok(ComponentLookup {
            windows: self,
            exact: self.name().to_ext4()?,
        })
    }

    /// Borrows the original spelling independently of fallback comparison policy.
    pub(crate) const fn name(self) -> &'name WindowsName {
        match self {
            Self::Exact(name) | Self::CaseInsensitive { name, .. } => name,
        }
    }

    /// Compares validated units using only the supplied namespace authority.
    fn matches_units(self, units: usize, candidate: impl Iterator<Item = u16>) -> bool {
        match self {
            Self::Exact(name) => candidate.eq(name.utf16.iter().copied()),
            Self::CaseInsensitive { name, upcase } => {
                matches_upcased(name.utf16(), units, candidate, upcase)
            }
        }
    }

    /// Compares a DOS alias without owning a second copy of its component.
    /// # Errors
    /// Reports an out-of-range alias or a component rejected by Windows name syntax.
    fn matches_short_name(self, alias: ShortName) -> DriverResult<bool> {
        let mut storage = [0_u16; 12];
        // copy_utf16 reports bytes; only the populated code units belong to the name.
        let bytes = alias.copy_utf16(&mut storage);
        let units = storage
            .get(..usize::from(bytes / 2))
            .ok_or(DriverError::InvalidWindowsMetadata)?;
        let candidate = units.iter().copied();
        WindowsName::validate_units(candidate.clone())?;
        Ok(self.matches_units(units.len(), candidate))
    }

    /// Tests a sibling spelling without allocating a Windows name. Unrepresentable
    /// siblings are invisible and cannot shadow a DOS alias.
    /// # Errors
    /// Propagates failures other than an unrepresentable spelling.
    pub(crate) fn matches_visible_ext4(self, candidate: &Ext4Name) -> DriverResult<bool> {
        compare_visible_ext4(candidate, |text, units| {
            self.matches_units(units, text.encode_utf16())
        })
    }
}

/// Borrows a Windows component for repeated insensitive visibility checks.
/// # Errors
/// Rejects an empty component or forbidden unit before constructing the matcher.
pub(crate) fn insensitive_visible_ext4_matcher(
    name: &[u16],
    upcase: fn(u16) -> u16,
) -> DriverResult<impl Fn(&Ext4Name) -> DriverResult<bool> + '_> {
    WindowsName::validate_units(name.iter().copied())?;
    Ok(move |candidate: &Ext4Name| {
        compare_visible_ext4(candidate, |text, units| {
            matches_upcased(name, units, text.encode_utf16(), upcase)
        })
    })
}

/// Checks the complete sibling spelling before applying the caller's comparison policy.
/// # Errors
/// Treats unrepresentable spellings as invisible; other projection failures propagate.
fn compare_visible_ext4(
    candidate: &Ext4Name,
    compare: impl FnOnce(&str, usize) -> bool,
) -> DriverResult<bool> {
    match WindowsName::ext4_text(candidate) {
        Ok((text, units)) => Ok(compare(text, units)),
        Err(DriverError::InvalidName) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Unique parent relation resolved from the same committed directory graph as the caller.
#[derive(Debug)]
pub(crate) struct DirectoryParent {
    /// Parent directory selected by the child's dot-dot relation.
    pub(crate) directory: DirectoryNodeId,
    /// Exact Windows-representable spelling linking parent to child.
    pub(crate) name: WindowsName,
}

/// Resolves a non-root directory's parent from its dot-dot entry.
/// # Errors
/// Rejects a missing or self-referential dot-dot entry and propagates storage failure.
pub(crate) fn directory_parent_id(
    read: &mut impl CommittedReadPass,
    directory: DirectoryNodeId,
) -> DriverResult<DirectoryNodeId> {
    match read.lookup_child(directory, &Ext4Name::new(b"..")?)? {
        ChildLookup::Found(child) => match *child.node() {
            ext4_core::NodeId::Directory(parent) if parent != directory => Ok(parent),
            _ => Err(ext4_core::Error::InvalidDirectoryEntry.into()),
        },
        ChildLookup::Special(_) | ChildLookup::NotFound => {
            Err(ext4_core::Error::InvalidDirectoryEntry.into())
        }
    }
}

/// Reports whether `directory` is `ancestor` or lies below it in the committed directory tree.
/// # Errors
/// Rejects cyclic or malformed ancestry and propagates storage or allocation failure.
pub(crate) fn directory_is_within(
    read: &mut impl CommittedReadPass,
    ancestor: DirectoryNodeId,
    mut directory: DirectoryNodeId,
) -> DriverResult<bool> {
    let mut visited = DriverVec::new();
    loop {
        if directory == ancestor {
            return Ok(true);
        }
        if directory == DirectoryNodeId::ROOT {
            return Ok(false);
        }
        if visited.as_slice().contains(&directory) {
            return Err(ext4_core::Error::InvalidDirectoryEntry.into());
        }
        visited.try_push(directory)?;
        directory = directory_parent_id(read, directory)?;
    }
}

/// Resolves a non-root directory's unique containing link.
/// # Errors
/// Rejects malformed/ambiguous parent relations, unavailable names, or storage/allocation failure.
pub(crate) fn directory_parent(
    read: &mut impl CommittedReadPass,
    directory: DirectoryNodeId,
) -> DriverResult<DirectoryParent> {
    let parent = directory_parent_id(read, directory)?;
    let mut reader = DirectoryReader::new(parent, DirectoryScanCursor::start());
    let mut name = None;
    while let Some(scanned) = read.next_directory_entry(&mut reader)? {
        let entry = scanned.into_entry();
        if entry.name().bytes() == b"." || entry.name().bytes() == b".." {
            continue;
        }
        if entry.target() == DirectoryEntryTarget::Node(NodeId::Directory(directory)) {
            if name.is_some() {
                return Err(ext4_core::Error::InvalidDirectoryEntry.into());
            }
            name = Some(WindowsName::from_ext4(entry.name())?);
        }
    }
    Ok(DirectoryParent {
        directory: parent,
        name: name.ok_or(ext4_core::Error::InvalidDirectoryEntry)?,
    })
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
    use super::WindowsName;

    #[test]
    fn borrowed_dos_visibility_matches_the_owned_windows_component() -> super::DriverResult<()> {
        use super::{Ext4Name, WindowsNameLookup, insensitive_visible_ext4_matcher};
        use crate::kernel::status::DriverError;
        use crate::short_name::ShortName;

        let upcase = |unit| match unit {
            0x0061..=0x007a => unit ^ 0x0020,
            0x017f => 0x0053,
            _ => unit,
        };
        let long = "界".repeat(85);
        for (alias, sibling, shadows) in [
            ("LONGDO~1.FIL", b"longdo~1.fil".as_slice(), true),
            ("LONGDO~1.FIL", b"longdo~1.fi", false),
            ("LONGDO~1.FIL", b"longdo~1.file", false),
            ("REPORT.S", "report.\u{017f}".as_bytes(), true),
            ("REPORT.S", b"report:s", false),
            ("REPORT.S", b"report.\xff", false),
            ("A", "a\u{1f4c1}".as_bytes(), false),
            ("A", long.as_bytes(), false),
            ("A", b"a", true),
        ] {
            let old = WindowsName::from_ext4(&Ext4Name::new(alias.as_bytes())?)?;
            let short = ShortName::from_utf16(old.utf16())?;
            let mut storage = [u16::MAX; 12];
            let bytes = short.copy_utf16(&mut storage);
            let units = storage
                .get(..usize::from(bytes / 2))
                .ok_or(DriverError::InvalidWindowsMetadata)?;
            let matches = insensitive_visible_ext4_matcher(units, upcase)?;
            let sibling = Ext4Name::new(sibling)?;
            assert_eq!(matches(&sibling)?, shadows);
            assert_eq!(
                WindowsNameLookup::CaseInsensitive { name: &old, upcase }
                    .matches_visible_ext4(&sibling)?,
                shadows,
            );
        }
        assert!(matches!(
            insensitive_visible_ext4_matcher(&[], upcase),
            Err(DriverError::InvalidName)
        ));
        Ok(())
    }

    #[test]
    fn lookup_policy_uses_the_supplied_mapping_without_normalization() -> super::DriverResult<()> {
        let upper = WindowsName::from_utf16(&[0x00c9, 0x0041])?;
        let lower = WindowsName::from_utf16(&[0x00e9, 0x0061])?;
        let decomposed = WindowsName::from_utf16(&[0x0045, 0x0301, 0x0041])?;
        let lookup = super::WindowsNameLookup::CaseInsensitive {
            name: &upper,
            upcase: |unit| match unit {
                0x00e9 => 0x00c9,
                0x0061 => 0x0041,
                _ => unit,
            },
        };
        for (name, expected) in [(&upper, true), (&lower, true), (&decomposed, false)] {
            let units = name.utf16();
            assert_eq!(
                lookup.matches_units(units.len(), units.iter().copied()),
                expected
            );
        }
        let units = lower.utf16();
        assert!(
            !super::WindowsNameLookup::Exact(&upper)
                .matches_units(units.len(), units.iter().copied())
        );
        assert!(WindowsName::from_ext4(&ext4_core::Ext4Name::new(b"a:b")?).is_err());
        Ok(())
    }

    #[test]
    fn dos_alias_matching_uses_the_complete_component_and_the_supplied_table()
    -> super::DriverResult<()> {
        use super::{Ext4Name, WindowsNameLookup};
        use crate::short_name::ShortName;

        for (alias, query, exact, insensitive) in [
            ("LONGDO~1.FIL", "LONGDO~1.FIL", true, true),
            ("LONGDO~1.FIL", "longdo~1.fil", false, true),
            ("LONGDO~2.FIL", "longdo~1.fil", false, false),
            ("LONGDO~1.FIL", "longdo~1.fi", false, false),
            ("LONGDO~1.FIL", "longdo~1.file", false, false),
            ("A", "a", false, true),
            ("REPORT.S", "report.\u{017f}", false, true),
        ] {
            let alias = WindowsName::from_ext4(&Ext4Name::new(alias.as_bytes())?)?;
            let alias = ShortName::from_utf16(alias.utf16())?;
            let requested = WindowsName::from_ext4(&Ext4Name::new(query.as_bytes())?)?;
            let folded = WindowsNameLookup::CaseInsensitive {
                name: &requested,
                upcase: |unit| match unit {
                    0x0061..=0x007a => unit ^ 0x0020,
                    0x017f => 0x0053,
                    _ => unit,
                },
            };
            assert_eq!(
                WindowsNameLookup::Exact(&requested).matches_short_name(alias)?,
                exact
            );
            assert_eq!(folded.matches_short_name(alias)?, insensitive);
        }
        Ok(())
    }

    #[test]
    fn borrowed_sibling_projection_preserves_alias_shadowing() -> super::DriverResult<()> {
        use super::{Ext4Name, WindowsNameLookup};

        let omitted = Ext4Name::new(b"File:1.Txt")?;
        for (requested, sibling, shadows) in [
            ("FILE~1.TXT", "FILE~1.TXT", true),
            ("FILE~1.TXT", "File~1.Txt", true),
            ("FILE~1.TXT", "File~2.Txt", false),
            ("FILE~1.TXT", "File~1.TxtX", false),
            ("A\u{65e5}\u{1f4c1}", "a\u{65e5}\u{1f4c1}", true),
            ("A\u{65e5}\u{1f4c1}", "a\u{65e5}\u{1f4c2}", false),
            ("\u{00c9}A\u{1f4c1}", "\u{00e9}a\u{1f4c1}", true),
            ("E\u{0301}A\u{1f4c1}", "\u{00e9}a\u{1f4c1}", false),
        ] {
            let name = WindowsName::from_ext4(&Ext4Name::new(requested.as_bytes())?)?;
            let lookup = WindowsNameLookup::CaseInsensitive {
                name: &name,
                upcase: |unit| match unit {
                    0x61..=0x7a => unit ^ 0x20,
                    0x00e9 => 0x00c9,
                    _ => unit,
                },
            };
            let sibling = Ext4Name::new(sibling.as_bytes())?;
            let owned = WindowsName::from_ext4(&sibling)?;
            assert_eq!(lookup.matches_visible_ext4(&sibling)?, shadows);
            let units = owned.utf16();
            assert_eq!(
                lookup.matches_units(units.len(), units.iter().copied()),
                shadows
            );
            let exact = WindowsNameLookup::Exact(&name);
            assert_eq!(
                exact.matches_visible_ext4(&sibling)?,
                exact.matches_units(units.len(), units.iter().copied())
            );
            assert!(!lookup.matches_visible_ext4(&omitted)?);
        }
        Ok(())
    }

    #[test]
    fn windows_name_converts_to_ext4_utf8_name() {
        let name = WindowsName::from_utf16(&[0x0063, 0x0061, 0x0066, 0x00E9]);
        assert!(name.is_ok());
        if let Ok(name) = name {
            let ext4 = name.to_ext4();
            assert!(ext4.is_ok());
            if let Ok(ext4) = ext4 {
                assert_eq!(ext4.bytes(), b"caf\xC3\xA9");
            }
        }
    }

    #[test]
    fn windows_name_round_trips_unicode_and_255_byte_names() -> super::DriverResult<()> {
        let mixed = ext4_core::Ext4Name::new("a\u{65e5}\u{672c}\u{1f4c1}".as_bytes())?;
        let name = WindowsName::from_ext4(&mixed)?;
        assert_eq!(name.utf16(), &[0x0061, 0x65e5, 0x672c, 0xd83d, 0xdcc1]);
        assert_eq!(name.to_ext4()?, mixed);

        let units = super::DriverVec::try_repeated_copy(0x754c_u16, 85)?;
        let full = WindowsName::from_utf16(units.as_slice())?;
        let wire = full.to_ext4()?;
        assert_eq!(wire.bytes().len(), 255);
        assert_eq!(WindowsName::from_ext4(&wire)?, full);
        Ok(())
    }

    #[test]
    fn windows_name_preserves_ext4_length_and_unicode_error_order() -> super::DriverResult<()> {
        let ascii = WindowsName::from_utf16(&[0x0041, 0x002d, 0x0031])?;
        assert_eq!(ascii.to_ext4()?.bytes(), b"A-1");

        let mut units = super::DriverVec::try_repeated_copy(0x754c_u16, 86)?;
        let too_long = WindowsName::from_utf16(units.as_slice())?;
        assert_eq!(
            too_long.to_ext4(),
            Err(super::DriverError::Core(ext4_core::Error::InvalidName))
        );
        units.try_push(0xd800)?;
        let unpaired = WindowsName::from_utf16(units.as_slice())?;
        assert_eq!(unpaired.to_ext4(), Err(super::DriverError::InvalidName));
        Ok(())
    }

    #[test]
    fn ext4_byte_limit_preserves_complete_scalars() -> super::DriverResult<()> {
        for (count, suffix) in [(255, ""), (253, "\u{80}"), (251, "\u{10000}")] {
            let text = std::format!("{}{suffix}", "a".repeat(count));
            let mut units = text.encode_utf16().collect::<alloc::vec::Vec<_>>();
            assert_eq!(
                WindowsName::from_utf16(&units)?.to_ext4()?.bytes(),
                text.as_bytes()
            );
            units.push(0x7f);
            assert_eq!(
                WindowsName::from_utf16(&units)?.to_ext4(),
                Err(super::DriverError::Core(ext4_core::Error::InvalidName))
            );
            units.push(0xdfff);
            assert_eq!(
                WindowsName::from_utf16(&units)?.to_ext4(),
                Err(super::DriverError::InvalidName)
            );
        }
        Ok(())
    }

    #[test]
    fn caller_names_exclude_dot_components_but_listings_keep_them() -> super::DriverResult<()> {
        for name in [".", ".."] {
            let units: alloc::vec::Vec<_> = name.encode_utf16().collect();
            assert_eq!(
                WindowsName::from_utf16(&units),
                Err(super::DriverError::InvalidName)
            );
            assert_eq!(
                WindowsName::from_ext4(&ext4_core::Ext4Name::new(name.as_bytes())?)?.utf16(),
                units.as_slice()
            );
        }
        for name in ["...", ".a", "a."] {
            let units: alloc::vec::Vec<_> = name.encode_utf16().collect();
            assert_eq!(WindowsName::from_utf16(&units)?.utf16(), units.as_slice());
        }
        Ok(())
    }

    #[test]
    fn windows_name_rejects_unpaired_surrogate_for_ext4_creation() {
        let name = WindowsName::from_utf16(&[0xD800]);
        assert!(name.is_ok());
        if let Ok(name) = name {
            assert!(name.to_ext4().is_err());
        }
    }
}
