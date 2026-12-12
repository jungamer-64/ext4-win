#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

use super::*;

#[test]
fn directory_search_uses_opened_case_policy_for_literal_and_wildcard_names() {
    let result = (|| -> DriverResult<()> {
        for (expression, name) in [
            ("*.TXT", "report.txt"),
            ("REPORT.TXT", "report.txt"),
            ("ä*.txt", "Ärger.TXT"),
        ] {
            let units = expression.encode_utf16().collect::<alloc::vec::Vec<_>>();
            let name =
                WindowsName::from_utf16(&name.encode_utf16().collect::<alloc::vec::Vec<_>>())?;
            let insensitive = DirectoryNameExpression::from_utf16(
                &units,
                crate::kernel::name_expression::NameCase::Insensitive,
            )?;
            let sensitive = DirectoryNameExpression::from_utf16(
                &units,
                crate::kernel::name_expression::NameCase::Exact,
            )?;
            assert_eq!(insensitive.matches(&name), Ok(true));
            assert_eq!(sensitive.matches(&name), Ok(false));
        }
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn directory_wildcard_pattern_matches_long_windows_names() {
    let pattern = super::DirectoryNameExpression::from_utf16(
        &[
            u16::from(b'f'),
            super::UTF16_ASTERISK,
            u16::from(b'.'),
            u16::from(b't'),
            u16::from(b'?'),
            u16::from(b't'),
        ],
        crate::kernel::name_expression::NameCase::Exact,
    );
    assert!(pattern.is_ok());
    let Ok(pattern) = pattern else {
        return;
    };
    let matched = WindowsName::from_utf16(&[
        u16::from(b'f'),
        u16::from(b'i'),
        u16::from(b'l'),
        u16::from(b'e'),
        u16::from(b'.'),
        u16::from(b't'),
        u16::from(b'x'),
        u16::from(b't'),
    ]);
    assert!(matched.is_ok());
    let Ok(matched) = matched else {
        return;
    };
    let rejected = WindowsName::from_utf16(&[
        u16::from(b'f'),
        u16::from(b'i'),
        u16::from(b'l'),
        u16::from(b'e'),
        u16::from(b'.'),
        u16::from(b't'),
        u16::from(b'x'),
    ]);
    assert!(rejected.is_ok());
    let Ok(rejected) = rejected else {
        return;
    };

    assert_eq!(pattern.matches(&matched), Ok(true));
    assert_eq!(pattern.matches(&rejected), Ok(false));
}

#[test]
fn directory_wildcard_pattern_rejects_non_name_units() {
    assert_eq!(
        super::DirectoryNameExpression::from_utf16(
            &[u16::from(b'a'), 0x005C, super::UTF16_ASTERISK,],
            crate::kernel::name_expression::NameCase::Exact
        ),
        Err(DriverError::from(ext4_core::Error::InvalidName))
    );
    assert_eq!(
        super::DirectoryNameExpression::from_utf16(
            &[0xD800, super::UTF16_ASTERISK],
            crate::kernel::name_expression::NameCase::Exact
        ),
        Err(DriverError::from(ext4_core::Error::InvalidName))
    );
}

#[test]
fn prepared_directory_pattern_uses_owned_utf16_units() {
    let mut units = crate::memory::DriverVec::new();
    assert!(
        units
            .try_extend_from_copy_slice(&[
                u16::from(b'f'),
                super::UTF16_ASTERISK,
                u16::from(b'.'),
                u16::from(b't'),
                u16::from(b'x'),
                u16::from(b't'),
            ])
            .is_ok()
    );
    let pattern = super::DirectoryPattern::from_prepared(
        &crate::irp::PreparedDirectoryPattern::Name(units),
        crate::kernel::name_expression::NameCase::Exact,
    );
    assert!(matches!(
        pattern,
        Ok(super::DirectoryPattern::Expression(_))
    ));
}

#[test]
fn restart_can_replace_an_expression_and_independent_queries_preserve_it() {
    use super::{DirectoryScanKind, DirectoryScanPlan};
    use crate::irp::DirectoryCursorPosition::{Current, Independent, Restart};

    let result = (|| -> DriverResult<()> {
        let search = DirectorySearch::new();
        let alpha = WindowsName::from_utf16(&[u16::from(b'a')])?;
        let beta = WindowsName::from_utf16(&[u16::from(b'b')])?;
        let expression = |name: &WindowsName| {
            Shared::try_new(DirectoryPattern::Expression(
                DirectoryNameExpression::from_utf16(name.utf16(), NameCase::Exact)?,
            ))
            .map_err(DriverError::from)
        };
        let mut cursor = DirectoryScanCursor::start();
        cursor.seek_ordinal(37);

        assert!(matches!(
            search.plan(Independent, true)?,
            DirectoryScanPlan::Select(DirectoryScanKind::Independent)
        ));
        search.finish(
            DirectoryScanKind::Independent,
            expression(&beta)?,
            cursor,
            || Ok(()),
        )?;
        assert!(matches!(
            search.plan(Current, true)?,
            DirectoryScanPlan::Select(DirectoryScanKind::Initial)
        ));
        search.finish(
            DirectoryScanKind::Initial,
            expression(&alpha)?,
            cursor,
            || Ok(()),
        )?;

        assert!(matches!(
            search.plan(Independent, false)?,
            DirectoryScanPlan::Select(DirectoryScanKind::Independent)
        ));
        search.finish(
            DirectoryScanKind::Independent,
            expression(&beta)?,
            DirectoryScanCursor::start(),
            || Ok(()),
        )?;
        let DirectoryScanPlan::Reuse {
            pattern,
            cursor: saved,
        } = search.plan(Current, true)?
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        assert_eq!(saved, cursor);
        assert!(pattern.get().matches(&alpha)?);
        assert!(!pattern.get().matches(&beta)?);
        assert!(matches!(
            search.plan(Restart, false)?,
            DirectoryScanPlan::Reuse { cursor, .. } if cursor == DirectoryScanCursor::start()
        ));
        assert!(matches!(
            search.plan(Restart, true)?,
            DirectoryScanPlan::Select(DirectoryScanKind::Established)
        ));

        assert_eq!(
            search.finish(
                DirectoryScanKind::Established,
                expression(&beta)?,
                DirectoryScanCursor::start(),
                || Err(DriverError::BufferOverflow),
            ),
            Err(DriverError::BufferOverflow)
        );
        assert!(matches!(
            search.plan(Current, false)?,
            DirectoryScanPlan::Reuse { cursor: saved, pattern }
                if saved == cursor && pattern.get().matches(&alpha) == Ok(true)
        ));

        let restart = DirectoryScanCursor::start();
        search.finish(
            DirectoryScanKind::Established,
            expression(&beta)?,
            restart,
            || Ok(()),
        )?;
        let DirectoryScanPlan::Reuse { pattern, cursor } = search.plan(Current, false)? else {
            return Err(DriverError::InternalInvariantViolation);
        };
        assert_eq!(cursor, restart);
        assert!(pattern.get().matches(&beta)?);
        assert!(!pattern.get().matches(&alpha)?);

        assert_eq!(
            DirectoryScanKind::Initial.empty_error(),
            DriverError::NoSuchFile
        );
        assert_eq!(
            DirectoryScanKind::Independent.empty_error(),
            DriverError::NoSuchFile
        );
        assert_eq!(
            DirectoryScanKind::Established.empty_error(),
            DriverError::NoMoreFiles
        );
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn stateful_copy_excludes_overlapping_search_and_output() {
    use crate::irp::DirectoryCursorPosition::Current;

    let result = (|| -> DriverResult<()> {
        let search = DirectorySearch::new();
        let mut cursor = DirectoryScanCursor::start();
        cursor.seek_ordinal(7);
        let first = Shared::try_new(DirectoryPattern::All)?;
        let nested = first.try_acquire()?;
        search.finish(DirectoryScanKind::Initial, first, cursor, || {
            assert!(matches!(
                search.plan(Current, false),
                Err(DriverError::InternalInvariantViolation)
            ));
            let mut copied = false;
            let overlap = search.finish(
                DirectoryScanKind::Initial,
                nested,
                DirectoryScanCursor::start(),
                || {
                    copied = true;
                    Ok(())
                },
            );
            assert_eq!(overlap, Err(DriverError::InternalInvariantViolation));
            assert!(!copied);
            Ok(())
        })?;
        assert!(matches!(
            search.plan(Current, false)?,
            DirectoryScanPlan::Reuse { cursor: saved, .. } if saved == cursor
        ));
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn directory_dos_expressions_match_native_vectors() {
    let result = (|| -> DriverResult<()> {
        for (expression, name, expected) in [
            ("a>.txt", "a.txt", true),
            ("a>.txt", "ab.txt", true),
            ("a>.txt", "abc.txt", false),
            ("a\"", "a", true),
            ("a\"", "a.", true),
            ("<.txt", "a.b.txt", true),
            ("<.txt", "a.b.dat", false),
        ] {
            let mut units = DriverVec::new();
            for unit in expression.encode_utf16() {
                units
                    .try_push_owned(unit)
                    .map_err(|failure| failure.into_parts().0)?;
            }
            let pattern = DirectoryPattern::from_prepared(
                &PreparedDirectoryPattern::Name(units),
                crate::kernel::name_expression::NameCase::Exact,
            )?;
            let name = name.encode_utf16().collect::<alloc::vec::Vec<_>>();
            assert_eq!(
                pattern.matches(&WindowsName::from_utf16(&name)?),
                Ok(expected)
            );
        }
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}
