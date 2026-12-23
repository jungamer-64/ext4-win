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
    /// Numeric assignment, retaining unmentioned directory setid bits for short octal operands.
    Octal {
        /// Bits after stripping any operator.
        bits: u16,
        /// A five-digit operand or explicit operator names the special bits too.
        explicit: bool,
    },
    /// Symbolic permissions repeated across the classes.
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
        let invalid =
            || format!("invalid chmod mode '{mode}' (expected 0000-7777 or symbolic rwxXst)");
        let (action, digits) = match mode.as_bytes().first() {
            Some(b'+') => (Action::Add, mode.get(1..).ok_or_else(invalid)?),
            Some(b'-') => (Action::Remove, mode.get(1..).ok_or_else(invalid)?),
            Some(b'=') => (Action::Assign, mode.get(1..).ok_or_else(invalid)?),
            _ => (Action::Assign, mode),
        };
        if digits.starts_with(|c: char| c.is_ascii_digit()) {
            if !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            let bits = u16::from_str_radix(digits, 8).map_err(|_| invalid())?;
            if bits > 0o7777 {
                return Err(invalid());
            }
            return Ok(Self(vec![Edit {
                classes: 0o7777,
                action,
                source: Source::Octal {
                    bits,
                    explicit: mode != digits || digits.len() >= 5,
                },
            }]));
        }
        let mut edits = Vec::new();
        for clause in mode.split(',') {
            let mut input = clause.chars().peekable();
            let mut classes = 0;
            while let Some(who) = input.next_if(|c| matches!(c, 'u' | 'g' | 'o' | 'a')) {
                classes |= match who {
                    'u' => 0o4700,
                    'g' => 0o2070,
                    'o' => 0o1007,
                    _ => 0o7777,
                };
            }
            if classes == 0 {
                classes = 0o7777;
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
                    's' => mask |= 0o6000,
                    't' => mask |= 0o1000,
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
    /// Evaluates successive edits against the security state bound to the pending request.
    #[cfg(any(windows, test))]
    pub(super) fn apply(&self, mut bits: u16, directory: bool) -> u16 {
        for edit in &self.0 {
            let selected = edit.classes
                & match edit.source {
                    Source::Octal { bits, .. } => bits,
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
                Action::Assign => {
                    let preserve = if directory
                        && !matches!(edit.source, Source::Octal { explicit: true, .. })
                    {
                        0o6000
                    } else {
                        0
                    };
                    bits = (bits & (!edit.classes | preserve)) | selected;
                }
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
            ("u+s,g+s,o+t", 0o755, false, 0o7755),
            ("0755", 0o6750, true, 0o6755),
            ("00755", 0o6750, true, 0o755),
            ("=755", 0o6750, true, 0o755),
            ("g-s", 0o2750, true, 0o750),
            ("u=rx", 0o4755, false, 0o555),
            ("4755", 0o2750, false, 0o4755),
            ("-4000", 0o4750, false, 0o750),
            ("+111", 0o644, false, 0o755),
        ] {
            assert_eq!(
                mode.parse::<Change>().map(|c| c.apply(start, directory)),
                Ok(expected),
                "{mode}"
            );
        }
    }

    #[test]
    fn reject_incomplete_edits_and_file_type_bits() {
        for mode in [
            "", "8", "17777", "0+77", "u", "u+", "x", "g+ur", "u+p", "o+z", "u+x,", "g+r,,o-r",
            "007558",
        ] {
            assert!(mode.parse::<Change>().is_err(), "{mode}");
        }
    }
}
