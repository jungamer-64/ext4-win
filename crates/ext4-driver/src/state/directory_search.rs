//! Search expression and published continuation owned by one directory handle.

use ext4_shared::Shared;

use crate::irp::{DirectoryCursorPosition, PreparedDirectoryPattern};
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

/// How one query classifies an empty result and whether it can publish a continuation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirectoryScanKind {
    /// First stateful query on the handle.
    Initial,
    /// Stateful query on a handle with a published search, including explicit restart.
    Established,
    /// A request-local scan that leaves the handle search untouched.
    Independent,
}

impl DirectoryScanKind {
    /// Selects the native status for an exhausted scan that returned no entries.
    pub(crate) const fn empty_error(self) -> DriverError {
        match self {
            Self::Initial | Self::Independent => DriverError::NoSuchFile,
            Self::Established => DriverError::NoMoreFiles,
        }
    }
}

/// A query either selects a new search expression or carries a lease on the published one.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "the inline core cursor moves into the request without an extra allocation on every continuation"
)]
pub(crate) enum DirectoryScanPlan {
    /// Evaluate this request's expression and start at the beginning of the directory.
    Select(DirectoryScanKind),
    /// Reuse the established expression at the requested cursor position.
    Reuse {
        /// Expression and comparison policy selected for the ongoing scan.
        pattern: Shared<DirectoryPattern>,
        /// Starting position for this query.
        cursor: DirectoryScanCursor,
    },
}

impl DirectorySearch {
    /// Creates a handle without a published search.
    pub(crate) const fn new() -> Self {
        Self {
            continuation: RefCell::new(None),
        }
    }

    /// Plans one scan while the handle lane excludes another stateful query.
    /// # Errors
    /// Rejects overlap with publication or reference-budget exhaustion when leasing the pattern.
    pub(crate) fn plan(
        &self,
        position: DirectoryCursorPosition,
        expression_supplied: bool,
    ) -> DriverResult<DirectoryScanPlan> {
        use DirectoryCursorPosition::{Current, Independent, Index, Restart};

        let state = self
            .continuation
            .try_borrow()
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        let (continuation, cursor) = match (position, state.as_ref()) {
            (Independent, _) => {
                return Ok(DirectoryScanPlan::Select(DirectoryScanKind::Independent));
            }
            (_, None) => return Ok(DirectoryScanPlan::Select(DirectoryScanKind::Initial)),
            (Restart, Some(_)) if expression_supplied => {
                return Ok(DirectoryScanPlan::Select(DirectoryScanKind::Established));
            }
            (Current, Some(search)) => (search, search.cursor),
            (Restart, Some(search)) => (search, DirectoryScanCursor::start()),
            (Index(index), Some(search)) => {
                let mut cursor = search.cursor;
                cursor.seek_ordinal(u64::from(index.as_u32()));
                (search, cursor)
            }
        };
        Ok(DirectoryScanPlan::Reuse {
            pattern: continuation.pattern.try_acquire()?,
            cursor,
        })
    }

    /// Commits a stateful query's expression and cursor after copying its result.
    /// # Errors
    /// Rejects overlapping publication before writing any output. A failed or cancelled
    /// copy leaves the previous search intact.
    pub(crate) fn finish(
        &self,
        kind: DirectoryScanKind,
        pattern: Shared<DirectoryPattern>,
        cursor: DirectoryScanCursor,
        copy: impl FnOnce() -> DriverResult<()>,
    ) -> DriverResult<()> {
        if kind == DirectoryScanKind::Independent {
            return copy();
        }
        let mut state = self
            .continuation
            .try_borrow_mut()
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        copy()?;
        *state = Some(DirectoryContinuation { cursor, pattern });
        Ok(())
    }
}

/// Filename expression selected together with the directory's comparison policy.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum DirectoryPattern {
    /// Every Windows-representable entry.
    All,
    /// A complete Windows name expression, with or without wildcard characters.
    Expression(DirectoryNameExpression),
}

impl DirectoryPattern {
    /// Captures a new expression using the selected case policy before enumeration.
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

    /// POSIX exact searches retain their long-name namespace; Windows searches also match validated aliases.
    /// # Errors
    /// Returns native expression failure before enumeration progress is published.
    pub(crate) fn matches_alias_units(&self, units: &[u16]) -> DriverResult<bool> {
        match self {
            Self::All => Ok(true),
            Self::Expression(expression) if expression.matching == NameCase::Insensitive => {
                expression.matches_units(units)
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
        self.matches_units(name.utf16())
    }

    /// Applies this expression to already validated UTF-16 units for the duration of the call.
    /// # Errors
    /// Returns counted-string overflow or native expression evaluation failure.
    fn matches_units(&self, units: &[u16]) -> DriverResult<bool> {
        crate::kernel::name_expression::matches(
            self.units.as_slice(),
            units,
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
