//! Parse chmod operands completely before opening a path. Windows has no POSIX process
//! umask for this operation, so omitted classes select all three.
use core::str::FromStr;

/// A program of ordered edits, including an octal replacement as one assignment.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct Change(Vec<Edit>);

/// One operator within a comma-separated clause.
#[derive(Debug, Eq, PartialEq)]
struct Edit {
    /// Class mask, applied after reading any source class.
    classes: u16,
    /// Effect on the selected bits.
    action: Action,
    /// Source of the new permissions.
    source: Source,
}

/// Assignment clears selected classes even when the right hand side is empty.
#[derive(Debug, Eq, PartialEq)]
enum Action {
    /// Union with selected permissions.
    Add,
    /// Subtract selected permissions.
    Remove,
    /// Replace the selected classes.
    Assign,
}

/// A copy observes the current mode after all preceding edits.
#[derive(Debug, Eq, PartialEq)]
enum Source {
    /// Explicit octal bits or symbolic permissions repeated across the classes.
    Bits {
        /// Unconditional rwx bits.
        mask: u16,
        /// X selects execute for directories or already executable files.
        conditional_execute: bool,
    },
    /// Shift of the class supplying rwx.
    Copy(u32),
}

impl FromStr for Change {
    type Err = String;

    fn from_str(mode: &str) -> Result<Self, Self::Err> {
        let invalid = || format!("invalid chmod mode '{mode}' (expected 000-777 or symbolic rwxX)");
        if mode.starts_with(|c: char| c.is_ascii_digit()) {
            let digits = match mode.len() {
                1..=3 => mode,
                4 => mode.strip_prefix('0').ok_or_else(invalid)?,
                _ => return Err(invalid()),
            };
            if !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            let mask = u16::from_str_radix(digits, 8).map_err(|_| invalid())?;
            return Ok(Self(vec![Edit {
                classes: 0o777,
                action: Action::Assign,
                source: Source::Bits {
                    mask,
                    conditional_execute: false,
                },
            }]));
        }
        let mut edits = Vec::new();
        for clause in mode.split(',') {
            let mut input = clause.chars().peekable();
            let mut classes = 0;
            while let Some(who) = input.next_if(|c| matches!(c, 'u' | 'g' | 'o' | 'a')) {
                classes |= match who {
                    'u' => 0o700,
                    'g' => 0o070,
                    'o' => 0o007,
                    _ => 0o777,
                };
            }
            if classes == 0 {
                classes = 0o777;
            }
            if input.peek().is_none() {
                return Err(invalid());
            }
            parse_actions(&mut input, classes, &mut edits).ok_or_else(invalid)?;
        }
        Ok(Self(edits))
    }
}

/// Consumes a complete sequence such as +rw-x with the same target classes.
/// Copy operands must name exactly one source class.
fn parse_actions(
    input: &mut core::iter::Peekable<core::str::Chars<'_>>,
    classes: u16,
    edits: &mut Vec<Edit>,
) -> Option<()> {
    while let Some(operator) = input.next() {
        let action = match operator {
            '+' => Action::Add,
            '-' => Action::Remove,
            '=' => Action::Assign,
            _ => return None,
        };
        let source = if let Some(who) = input.next_if(|c| matches!(c, 'u' | 'g' | 'o')) {
            Source::Copy(match who {
                'u' => 6,
                'g' => 3,
                _ => 0,
            })
        } else {
            let mut mask = 0;
            let mut conditional_execute = false;
            while let Some(bit) = input.next_if(|c| !matches!(c, '+' | '-' | '=')) {
                match bit {
                    'r' => mask |= 0o444,
                    'w' => mask |= 0o222,
                    'x' => mask |= 0o111,
                    'X' => conditional_execute = true,
                    _ => return None,
                }
            }
            if mask == 0 && !conditional_execute && action != Action::Assign {
                return None;
            }
            Source::Bits {
                mask,
                conditional_execute,
            }
        };
        edits.push(Edit {
            classes,
            action,
            source,
        });
    }
    Some(())
}

impl Change {
    /// Evaluates against only the rwx bits of the object that will receive the DACL.
    #[cfg(any(windows, test))]
    pub(super) fn apply(&self, mut bits: u16, directory: bool) -> u16 {
        for edit in &self.0 {
            let selected = edit.classes
                & match edit.source {
                    Source::Bits {
                        mask,
                        conditional_execute,
                    } => {
                        if conditional_execute && (directory || bits & 0o111 != 0) {
                            mask | 0o111
                        } else {
                            mask
                        }
                    }
                    Source::Copy(shift) => {
                        let class = (bits >> shift) & 7;
                        (class << 6) | (class << 3) | class
                    }
                };
            match edit.action {
                Action::Add => bits |= selected,
                Action::Remove => bits &= !selected,
                Action::Assign => bits = (bits & !edit.classes) | selected,
            }
        }
        bits
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "the chmod vectors assert parser rejection and computed rwx bits only in the test harness"
)]
mod tests {
    use super::Change;

    #[test]
    fn edits_follow_class_selection_and_order() {
        for (mode, start, directory, expected) in [
            ("755", 0o600, false, 0o755),
            ("0000", 0o777, false, 0),
            ("0644", 0o777, true, 0o644),
            ("u+x", 0o644, false, 0o744),
            ("+x", 0o644, false, 0o755),
            ("-x", 0o755, false, 0o644),
            ("u=rw,g=u,o=", 0o777, false, 0o660),
            ("ug+rw-x,o-rwx", 0o715, false, 0o660),
            ("a+X", 0o644, false, 0o644),
            ("a+X", 0o644, true, 0o755),
            ("a+X", 0o744, false, 0o755),
        ] {
            assert_eq!(
                mode.parse::<Change>().map(|c| c.apply(start, directory)),
                Ok(expected),
                "{mode}"
            );
        }
    }

    #[test]
    fn reject_incomplete_edits_and_non_rwx_bits() {
        for mode in [
            "", "8", "4755", "0+77", "u", "u+", "x", "g+ur", "u+s", "o+t", "u+x,", "g+r,,o-r",
            "07550",
        ] {
            assert!(mode.parse::<Change>().is_err(), "{mode}");
        }
    }
}
