//! Unicode scalar mapping and ordering over authenticated, generated filesystem data.
//!
//! The table's source data and its derivatives are covered by LICENSE-UNICODE,
//! emitted alongside the table in the build output and retained in distributions.
//! The build generator owns its layout and verifies authenticated normalization vectors.

#[path = "../../../../../tools/unicode-gen/src/layout.rs"]
mod layout;

use super::NameKey;
use crate::{Error, Result, memory::FallibleVec as _};
use alloc::vec::Vec;

/// Runtime artifact generated in Cargo's target-specific output directory.
const DATA: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/casefold.bin"));
/// Minimum output byte lower bound that warrants a second scalar pass for reservation.
const MIN_EXACT_OUTPUT_BYTES: usize = 32;

/// A temporary scalar and its canonical ordering class in one word.
#[derive(Clone, Copy)]
#[repr(transparent)]
struct OrderedScalar(u32);

impl OrderedScalar {
    /// The valid scalar fits below bit 24, leaving the high byte for the class.
    fn new(scalar: char, class: u8) -> Self {
        Self(u32::from(scalar) | (u32::from(class) << 24))
    }

    /// Reads the stored combining class without decoding the scalar.
    const fn class(self) -> u8 {
        let [_, _, _, class] = self.0.to_le_bytes();
        class
    }

    /// Recovers the admitted scalar through checked Unicode decoding.
    const fn scalar(self) -> Option<char> {
        char::from_u32(self.0 & 0x00ff_ffff)
    }
}

/// Borrowed immutable table sections; offsets never escape their originating byte domain.
#[derive(Clone, Copy, Debug)]
struct Table {
    /// Sorted scalar records with closed casefold and canonical-decomposition mappings.
    records: &'static [layout::Row<{ layout::RECORD_WORDS }>],
    /// Sorted inclusive ranges of assigned scalars.
    assigned: &'static [layout::Row<{ layout::RANGE_WORDS }>],
    /// UTF-8 mapping payload, addressed only by record offsets.
    payload: &'static [u8],
}
impl Table {
    /// Establishes section boundaries for the generated artifact.
    /// # Errors
    /// Rejects stale layout markers, truncated sections or overflow.
    fn load() -> Result<Self> {
        let (header, sections) = DATA
            .split_first_chunk::<{ layout::HEADER_BYTES }>()
            .ok_or(Error::InvalidName)?;
        let (magic, counts) = header
            .split_first_chunk::<{ layout::MAGIC.len() }>()
            .ok_or(Error::InvalidName)?;
        if magic != layout::MAGIC {
            return Err(Error::InvalidName);
        }
        let [records, ranges] = counts.as_chunks::<4>().0 else {
            return Err(Error::InvalidName);
        };
        let (records, sections) = section::<{ layout::RECORD_WORDS }>(sections, *records)?;
        let (assigned, payload) = section::<{ layout::RANGE_WORDS }>(sections, *ranges)?;
        Ok(Self {
            records,
            assigned,
            payload,
        })
    }

    /// Looks up the scalar without comparing the offset and class fields.
    fn record(self, cp: u32) -> Option<&'static layout::Row<{ layout::RECORD_WORDS }>> {
        let index = self
            .records
            .binary_search_by_key(&cp, |row| {
                let [scalar, ..] = *row;
                u32::from_le_bytes(scalar)
            })
            .ok()?;
        self.records.get(index)
    }

    /// Checks the closed ranges for the filesystem's declared Unicode age.
    fn admits(self, cp: u32) -> bool {
        self.assigned
            .binary_search_by(|&[first, last]| {
                if cp < u32::from_le_bytes(first) {
                    core::cmp::Ordering::Greater
                } else if cp > u32::from_le_bytes(last) {
                    core::cmp::Ordering::Less
                } else {
                    core::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }
    /// Omitted identity mappings are starters.
    fn class(self, cp: char) -> u8 {
        self.record(u32::from(cp))
            .map_or(0, |&[_, _, _, [class, ..]]| class)
    }
    /// Expands each closed scalar mapping, then stably orders the resulting non-starters.
    /// # Errors
    /// Preserves allocation, malformed artifact and invalid Unicode errors.
    fn apply(self, input: &str) -> Result<NameKey<'_>> {
        let mut output = Vec::<OrderedScalar>::new();
        let mut segment_start = 0_usize;
        let mut first_record = None;
        for (offset, cp) in input.char_indices() {
            let mut identity = [0; 4];
            let mapping = match self.record(u32::from(cp)) {
                // U121CF03 omits only identity mappings of class zero. No later mark
                // can reorder across this prefix of starters, so keep it as UTF-8.
                None if first_record.is_none() => continue,
                None => cp.encode_utf8(&mut identity),
                Some(record) => {
                    first_record.get_or_insert(offset);
                    let [_, start, size, _] = *record;
                    let start = usize::try_from(u32::from_le_bytes(start))
                        .map_err(|_| Error::ArithmeticOverflow)?;
                    let size = usize::try_from(u32::from_le_bytes(size))
                        .map_err(|_| Error::ArithmeticOverflow)?;
                    let end = start.checked_add(size).ok_or(Error::ArithmeticOverflow)?;
                    core::str::from_utf8(self.payload.get(start..end).ok_or(Error::InvalidName)?)
                        .map_err(|_| Error::InvalidName)?
                }
            };
            // An omitted scalar still separates canonical ordering segments in the filesystem
            // encoding. Removing that boundary would move marks across an invisible starter.
            if mapping.is_empty() {
                segment_start = output.len();
            }
            for mapped in mapping.chars() {
                let class = self.class(mapped);
                let mut at = output.len();
                if class != 0 {
                    while at > segment_start {
                        let prior = output
                            .get(at.checked_sub(1).ok_or(Error::ArithmeticOverflow)?)
                            .ok_or(Error::InvalidName)?
                            .class();
                        if prior == 0 || prior <= class {
                            break;
                        }
                        at = at.checked_sub(1).ok_or(Error::ArithmeticOverflow)?;
                    }
                }
                output.try_insert(at, OrderedScalar::new(mapped, class))?;
                if class == 0 {
                    segment_start = output.len();
                }
            }
        }
        let Some(start) = first_record else {
            return Ok(NameKey::Identity(input.as_bytes()));
        };
        let prefix = input.as_bytes().get(..start).ok_or(Error::InvalidName)?;
        // With no emitted scalar after the prefix, there is nothing to encode.
        if output.is_empty() {
            return Ok(NameKey::BorrowedPrefix(prefix));
        }
        encode(prefix, output).map(NameKey::Unicode)
    }
}
/// Validates the original input, expands closed scalar mappings, then orders their results.
/// ext4 hashes this observable ordering. A mapping that changes a combining class participates
/// using its result class; reordering the original scalar sequence first produces different keys.
/// # Errors
/// Returns invalid UTF-8, unsupported-age scalars, allocation or malformed generated data errors.
pub(super) fn fold(bytes: &[u8]) -> Result<NameKey<'_>> {
    let input = core::str::from_utf8(bytes).map_err(|_| Error::InvalidName)?;
    let table = Table::load()?;
    for cp in input.chars() {
        if !table.admits(u32::from(cp)) {
            return Err(Error::InvalidName);
        }
    }
    table.apply(input)
}
/// Appends the ordered suffix to the unchanged prefix through fallible byte growth.
/// # Errors
/// Returns allocation failure or an invalid scalar in the scratch buffer.
fn encode(prefix: &[u8], scalars: Vec<OrderedScalar>) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    // Short keys do not need another scalar pass. A failed reservation leaves
    // the unchanged fallible appends to decide the result.
    if !scalars.is_empty()
        && prefix.len().saturating_add(scalars.len()) >= MIN_EXACT_OUTPUT_BYTES
        && let Some(length) = scalars.iter().try_fold(prefix.len(), |length, row| {
            length.checked_add(row.scalar()?.len_utf8())
        })
    {
        output.try_reserve_exact(length).unwrap_or_default();
    }
    output.try_extend_from_slice(prefix)?;
    for row in scalars {
        let cp = row.scalar().ok_or(Error::InvalidName)?;
        let mut bytes = [0; 4];
        output.try_extend_from_slice(cp.encode_utf8(&mut bytes).as_bytes())?;
    }
    Ok(output)
}
/// Splits a checked record count from the following table sections.
/// # Errors
/// Rejects a count whose byte extent overflows or exceeds the generated table.
fn section<const N: usize>(data: &[u8], count: [u8; 4]) -> Result<(&[layout::Row<N>], &[u8])> {
    let length = usize::try_from(u32::from_le_bytes(count))
        .map_err(|_| Error::ArithmeticOverflow)?
        .checked_mul(size_of::<layout::Row<N>>())
        .ok_or(Error::ArithmeticOverflow)?;
    let (rows, rest) = data.split_at_checked(length).ok_or(Error::InvalidName)?;
    Ok((rows.as_chunks::<4>().0.as_chunks::<N>().0, rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_format::{
        directory_hash::DirectoryHashScheme,
        name::{Ext4Name, NameSemantics},
        superblock::{DirectoryHashSeed, DirectoryHashSignedness, DirectoryHashVersion},
    };

    /// # Panics
    /// Fails if a scratch row exceeds four bytes or unpacking changes either field.
    #[test]
    fn ordered_scalar_round_trips_in_one_word() {
        assert_eq!(core::mem::size_of::<OrderedScalar>(), 4);
        for (scalar, class) in [('\0', 0), ('\u{0301}', 230), ('\u{10ffff}', u8::MAX)] {
            let row = OrderedScalar::new(scalar, class);
            assert_eq!(row.scalar(), Some(scalar));
            assert_eq!(row.class(), class);
        }
    }

    /// Checks normalized key bytes and hashes without changing the stored spelling.
    ///
    /// # Errors
    /// Returns a name admission, normalization or allocation failure.
    ///
    /// # Panics
    /// Fails if a key is not Unicode, its bytes or hash differ from the expected expansion,
    /// or the submitted spelling changes.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the harness must distinguish a key or hash mismatch from a normalization error"
    )]
    fn long_normalized_keys_preserve_order_expansion_and_hash_bytes() -> Result<()> {
        let names = NameSemantics::from_encoding(1, 1)?;
        let scheme = DirectoryHashScheme::from_metadata(
            DirectoryHashSeed::from_words([0; 4]),
            DirectoryHashVersion::HalfMd4,
            DirectoryHashSignedness::Unsigned,
        );
        let prefix = "p".repeat(48);
        for (input, expected) in [
            (
                alloc::format!("{prefix}\u{6771}\u{301}\u{200d}\u{323}A\u{df}"),
                alloc::format!("{prefix}\u{6771}\u{301}\u{323}ass"),
            ),
            ("\u{0390}".repeat(85), "\u{03b9}\u{0308}\u{0301}".repeat(85)),
            (
                "A\u{0301}\u{0308}\u{0323}".into(),
                "a\u{0323}\u{0301}\u{0308}".into(),
            ),
        ] {
            let name = Ext4Name::new(input.as_bytes())?;
            let key = names.key(name.bytes())?;
            assert!(matches!(key, NameKey::Unicode(_)));
            assert_eq!(key.bytes(), expected.as_bytes());
            assert_eq!(names.hash(&name, scheme)?, scheme.hash(expected.as_bytes()));
            assert_eq!(name.bytes(), input.as_bytes());
        }
        Ok(())
    }
}
