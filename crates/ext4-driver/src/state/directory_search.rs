//! Search expression and published continuation owned by one directory handle.

use ext4_shared::Shared;

use crate::irp::PreparedDirectoryPattern;
use crate::kernel::name_expression::NameCase;
use crate::kernel::status::{DriverError, DriverResult};
use crate::memory::DriverVec;
use crate::namespace::WindowsName;
use core::cell::RefCell;
use ext4_core::DirectoryScanCursor;

/// Search expression and continuation published together for a directory FILE_OBJECT.
#[derive(Debug)]
pub(crate) struct DirectorySearch {
    /// The exclusive handle lane serializes planning and publication.
    continuation: RefCell<Option<DirectoryContinuation>>,
}

/// Position and expression retained for the next stateful query.
#[derive(Debug)]
struct DirectoryContinuation {
    /// Cursor following the last published result.
    cursor: DirectoryScanCursor,
    /// The matching policy that selected the entries leading to this cursor.
    pattern: Shared<DirectoryPattern>,
}

impl DirectorySearch {
    /// Creates a handle without a published search.
    pub(crate) const fn new() -> Self {
        Self {
            continuation: RefCell::new(None),
        }
    }
}

/// Filename expression captured once together with the directory handle's comparison policy.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum DirectoryPattern {
    /// Every Windows-representable entry.
    All,
    /// A complete Windows name expression, with or without wildcard characters.
    Expression(DirectoryNameExpression),
}

impl DirectoryPattern {
    /// Captures the original expression and open-time case policy before enumeration.
    /// # Errors
    /// Returns malformed UTF-16/name, counted-string overflow, or allocation failure.
    pub(crate) fn from_prepared(
        pattern: &PreparedDirectoryPattern,
        matching: NameCase,
    ) -> DriverResult<Self> {
        let PreparedDirectoryPattern::Name(units) = pattern else {
            return Ok(Self::All);
        };
        if is_all_directory_pattern(units.as_slice()) {
            return Ok(Self::All);
        }
        DirectoryNameExpression::from_utf16(units.as_slice(), matching).map(Self::Expression)
    }

    /// Matches through the same Windows expression contract for literal and wildcard names.
    /// # Errors
    /// Returns native evaluation failure before cursor publication.
    pub(crate) fn matches(&self, name: &WindowsName) -> DriverResult<bool> {
        match self {
            Self::All => Ok(true),
            Self::Expression(expression) => expression.matches(name),
        }
    }

    /// POSIX exact searches retain their long-name namespace; Windows searches also match aliases.
    /// # Errors
    /// Returns native expression failure before enumeration progress is published.
    pub(crate) fn matches_alias(&self, name: &WindowsName) -> DriverResult<bool> {
        match self {
            Self::All => Ok(true),
            Self::Expression(expression) if expression.matching == NameCase::Insensitive => {
                expression.matches(name)
            }
            Self::Expression(_) => Ok(false),
        }
    }
}

/// Owned expression normalized once for the Windows comparison table selected at open.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct DirectoryNameExpression {
    /// UTF-16 expression; insensitive expressions are uppercase as required by FsRtl.
    units: DriverVec<u16>,
    /// Immutable comparison mode from the directory FILE_OBJECT.
    matching: NameCase,
}

impl DirectoryNameExpression {
    /// Captures a well-formed expression while preserving DOS wildcard syntax.
    /// # Errors
    /// Returns invalid-name for separators, NUL or malformed UTF-16, or preparation failure.
    fn from_utf16(units: &[u16], matching: NameCase) -> DriverResult<Self> {
        if units
            .iter()
            .any(|unit| matches!(*unit, 0 | 0x002F | 0x003A | 0x005C | 0x007C))
            || core::char::decode_utf16(units.iter().copied()).any(|item| item.is_err())
        {
            return Err(DriverError::from(ext4_core::Error::InvalidName));
        }
        let mut units = DriverVec::try_copied_from_slice(units)?;
        if matching == NameCase::Insensitive {
            crate::kernel::name_expression::uppercase(units.as_mut_slice())?;
        }
        Ok(Self { units, matching })
    }

    /// Evaluates a normalized Windows expression at the native boundary.
    /// # Errors
    /// Returns native expression evaluation failure.
    fn matches(&self, name: &WindowsName) -> DriverResult<bool> {
        crate::kernel::name_expression::matches(
            self.units.as_slice(),
            name.utf16(),
            self.matching == NameCase::Insensitive,
        )
    }
}
/// UTF-16 `*`.
const UTF16_ASTERISK: u16 = 0x002A;
/// UTF-16 `.`.
const UTF16_DOT: u16 = 0x002E;

/// Returns true for the all-entries patterns accepted without wildcard matching.
fn is_all_directory_pattern(units: &[u16]) -> bool {
    units.is_empty()
        || units == [UTF16_ASTERISK]
        || units == [UTF16_ASTERISK, UTF16_DOT, UTF16_ASTERISK]
}

#[cfg(test)]
#[path = "tests/directory_search.rs"]
mod tests;
