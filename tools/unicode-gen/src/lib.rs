//! Reproducible casefold data from the fixed Unicode Character Database inputs.
//!
//! Inputs are from the [Unicode Character Database](https://www.unicode.org/Public/12.1.0/ucd/).
//! The source data and generated table are covered by LICENSE-UNICODE, authenticated
//! from <https://www.unicode.org/license.txt> and emitted alongside the table.
//! This generator interprets Unicode properties; it does not incorporate another
//! filesystem's normalization code.

extern crate alloc;

use alloc::boxed::Box;
use alloc::{collections::BTreeMap, vec::Vec};
use core::error::Error;
use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

mod layout;
/// Acquires pinned, authenticated UCD inputs outside the repository.
mod source;

/// Filesystem encoding version, fixing both upstream inputs and the cache namespace.
pub const UNICODE_VERSION: &str = "12.1.0";

/// SPDX license expression for the upstream data and generated table, excluding generator code.
pub const DATA_LICENSE: &str = "Unicode-3.0";

/// Environment inputs affecting source-cache selection or curl discovery.
/// Cargo callers must track these with `rerun-if-env-changed`.
pub const ENVIRONMENT_INPUTS: &[&str] = &[
    "EXT4_UCD_CACHE",
    "TMPDIR",
    "TMP",
    "TEMP",
    "USERPROFILE",
    "PATH",
];

pub use source::license;

/// Terminal host-generation failures retain their underlying diagnostics.
type GenerationResult<T> = Result<T, Box<dyn Error>>;

/// Selects an external cache shared by build generation and distribution notice sealing.
/// # Errors
/// Rejects a relative cache override, whose meaning would depend on the caller's directory.
pub fn cache_directory() -> GenerationResult<PathBuf> {
    let cache = env::var_os("EXT4_UCD_CACHE")
        .map(PathBuf::from)
        .unwrap_or_else(|| env::temp_dir().join(format!("ext4-win-ucd-{UNICODE_VERSION}")));
    if !cache.is_absolute() {
        return Err("EXT4_UCD_CACHE must be an absolute path".into());
    }
    Ok(cache)
}

/// Writes the runtime table with its verbatim notice, returning source-file dependencies.
///
/// `cache` holds pinned upstream inputs; missing entries require HTTPS-capable curl.
/// The caller owns the output directory and must discard its contents on failure.
/// Successful builds can track the returned paths for regeneration.
///
/// # Errors
/// Returns source acquisition, invalid Unicode properties, conformance or write failure.
pub fn generate(output: &Path, cache: &Path) -> GenerationResult<Vec<PathBuf>> {
    let table = build(cache)?;
    let notice = license(cache)?;
    fs::write(output.join("casefold.bin"), table)?;
    fs::write(output.join("LICENSE-UNICODE"), notice)?;
    Ok(source::paths(cache).collect())
}
/// Parsed properties; the UCD is the sole authority for every field.
#[derive(Debug, Default)]
struct Properties {
    /// Canonical decompositions, excluding tagged compatibility mappings.
    decomposition: BTreeMap<u32, Vec<u32>>,
    /// Locale-independent full common/fold mappings.
    folding: BTreeMap<u32, Vec<u32>>,
    /// Nonzero canonical combining classes.
    combining: BTreeMap<u32, u8>,
    /// Default-ignorable scalar ranges.
    ignored: Vec<(u32, u32)>,
    /// Assigned-age ranges supported by this fixed database.
    assigned: Vec<(u32, u32)>,
}

/// Serialized scalar mappings retained until the conformance checks are complete.
struct GeneratedMappings {
    /// The table header followed by fixed-width records for changed mappings and combining classes.
    header_and_records: Vec<u8>,
    /// UTF-8 mapping payload addressed by the records.
    payload: Vec<u8>,
    /// Number of records following the table header.
    count: u32,
}

/// Authenticates sources, derives closed scalar mappings and tests canonical equivalence.
/// # Errors
/// Returns source, parser, conversion or normalization-conformance failure.
fn build(cache: &Path) -> GenerationResult<Vec<u8>> {
    let (assigned, mappings) = {
        let mut sources = source::load(cache)?;
        let properties = parse_properties(&sources)?;
        // The parsed properties own their scalars; only conformance still needs source text.
        sources.retain(|name, _| *name == "NormalizationTest.txt");
        let mappings = generate_mappings(&properties)?;
        validate_normalization(
            &properties,
            required_source(&sources, "NormalizationTest.txt")?,
        )?;
        (properties.assigned, mappings)
    };
    encode_table(&assigned, mappings)
}

/// Returns one authenticated UCD source by its fixed name.
/// # Errors
/// Returns an error when the authenticated source set is incomplete.
fn required_source<'a>(
    sources: &'a BTreeMap<&'static str, String>,
    name: &'static str,
) -> GenerationResult<&'a str> {
    sources
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| io::Error::other("missing Unicode source").into())
}

/// Parses the UCD property files that define the runtime mapping.
/// # Errors
/// Rejects missing sources or columns, invalid numeric fields and reversed property ranges.
fn parse_properties(sources: &BTreeMap<&'static str, String>) -> GenerationResult<Properties> {
    let mut properties = Properties::default();
    for line in required_source(sources, "UnicodeData.txt")?.lines() {
        let fields: Vec<_> = line.split(';').collect();
        let cp = hex(field(&fields, 0)?)?;
        let class = field(&fields, 3)?.parse()?;
        if class != 0 {
            properties.combining.insert(cp, class);
        }
        let decomposition = field(&fields, 5)?;
        if !decomposition.is_empty() && !decomposition.starts_with('<') {
            properties
                .decomposition
                .insert(cp, sequence(decomposition)?);
        }
    }
    for line in required_source(sources, "CaseFolding.txt")?.lines() {
        let fields = property_fields(line);
        if fields.is_empty() {
            continue;
        }
        if matches!(field(&fields, 1)?, "C" | "F") {
            properties
                .folding
                .insert(hex(field(&fields, 0)?)?, sequence(field(&fields, 2)?)?);
        }
    }
    for line in required_source(sources, "DerivedCoreProperties.txt")?.lines() {
        let fields = property_fields(line);
        if fields.is_empty() {
            continue;
        }
        if field(&fields, 1)? == "Default_Ignorable_Code_Point" {
            properties.ignored.push(range(field(&fields, 0)?)?);
        }
    }
    for line in required_source(sources, "DerivedAge.txt")?.lines() {
        let fields = property_fields(line);
        if fields.is_empty() {
            continue;
        }
        properties.assigned.push(range(field(&fields, 0)?)?);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "task-owned scalar ranges use a total tuple comparator and no user callback"
    )]
    properties.assigned.sort_unstable();
    Ok(properties)
}

/// Emits a record when a scalar's folded bytes change or its combining class is nonzero.
/// # Errors
/// Propagates normalization errors and rejects invalid mapped scalars or a payload offset,
/// mapping length or record count that does not fit the table's `u32` fields.
fn generate_mappings(properties: &Properties) -> GenerationResult<GeneratedMappings> {
    let mut header_and_records = Vec::from([0_u8; layout::HEADER_BYTES]);
    let mut payload = Vec::new();
    let mut count = 0_u32;
    let mut scratch = NormalizationScratch::default();
    let mut mapping = String::new();
    for cp in 1..=0x10ffff {
        let Some(scalar) = char::from_u32(cp) else {
            continue;
        };
        let normalized =
            properties.normalize_stage(&[cp], NormalizationStage::Folded, &mut scratch)?;
        mapping.clear();
        for &cp in normalized {
            mapping
                .push(char::from_u32(cp).ok_or_else(|| io::Error::other("invalid mapped scalar"))?);
        }
        let combining = properties.combining.get(&cp).copied().unwrap_or(0);
        let mut identity = [0; 4];
        if mapping.as_bytes() == scalar.encode_utf8(&mut identity).as_bytes() && combining == 0 {
            continue;
        }
        let record: layout::Row<{ layout::RECORD_WORDS }> = [
            cp.to_le_bytes(),
            u32::try_from(payload.len())?.to_le_bytes(),
            u32::try_from(mapping.len())?.to_le_bytes(),
            [combining, 0, 0, 0],
        ];
        header_and_records.extend_from_slice(record.as_flattened());
        payload.extend_from_slice(mapping.as_bytes());
        count = count
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Unicode record count overflow"))?;
    }
    Ok(GeneratedMappings {
        header_and_records,
        payload,
        count,
    })
}

/// Checks the independent normalization corpus against the parsed properties.
/// # Errors
/// Rejects missing or malformed columns and failed expansion. Canonical decomposition must
/// map columns 1-3 to column 3 and columns 4-5 to column 5, including each target itself.
fn validate_normalization(properties: &Properties, source: &str) -> GenerationResult<()> {
    let mut scratch = NormalizationScratch::default();
    let mut expected = Vec::new();
    let mut input = Vec::new();
    for line in source.lines() {
        let fields = property_fields(line);
        if fields.is_empty() || field(&fields, 0)?.starts_with('@') {
            continue;
        }
        refill_sequence(field(&fields, 2)?, &mut expected)?;
        if properties.normalize_stage(&expected, NormalizationStage::Canonical, &mut scratch)?
            != expected
        {
            return Err(
                io::Error::other("canonical normalization column is not idempotent").into(),
            );
        }
        for index in [0, 1] {
            refill_sequence(field(&fields, index)?, &mut input)?;
            if properties.normalize_stage(&input, NormalizationStage::Canonical, &mut scratch)?
                != expected
            {
                return Err(io::Error::other(format!(
                    "Unicode canonical equivalence failed: {line}"
                ))
                .into());
            }
        }
        // The canonical comparisons are finished; only the compatibility result is needed now.
        refill_sequence(field(&fields, 4)?, &mut expected)?;
        for index in [3, 4] {
            refill_sequence(field(&fields, index)?, &mut input)?;
            if properties.normalize_stage(&input, NormalizationStage::Canonical, &mut scratch)?
                != expected
            {
                return Err(io::Error::other(
                    "Unicode compatibility-column canonical decomposition failed",
                )
                .into());
            }
        }
    }
    Ok(())
}

/// Fills the existing header and appends assigned ranges and the mapping payload.
/// # Errors
/// Rejects an incomplete header or an assigned-range count that does not fit its `u32` field.
fn encode_table(assigned: &[(u32, u32)], mappings: GeneratedMappings) -> GenerationResult<Vec<u8>> {
    let GeneratedMappings {
        header_and_records: mut output,
        payload,
        count,
    } = mappings;
    let Some((header, _)) = output.split_first_chunk_mut::<{ layout::HEADER_BYTES }>() else {
        return Err(io::Error::other("missing Unicode table header").into());
    };
    let Some((magic, counts)) = header.split_first_chunk_mut::<{ layout::MAGIC.len() }>() else {
        return Err(io::Error::other("missing Unicode magic").into());
    };
    *magic = *layout::MAGIC;
    let [record_count, assigned_count] = counts.as_chunks_mut::<4>().0 else {
        return Err(io::Error::other("invalid Unicode count fields").into());
    };
    *record_count = count.to_le_bytes();
    *assigned_count = u32::try_from(assigned.len())?.to_le_bytes();
    for &(start, end) in assigned {
        let range: layout::Row<{ layout::RANGE_WORDS }> = [start.to_le_bytes(), end.to_le_bytes()];
        output.extend_from_slice(range.as_flattened());
    }
    output.extend_from_slice(&payload);
    Ok(output)
}
/// Ordered normalization phases with distinct mapping authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NormalizationStage {
    /// Validates canonical decomposition against the independent Unicode normalization corpus.
    Canonical,
    /// Closes scalar casefold/decomposition mappings before ordering the complete name.
    Folded,
}

/// Reusable storage for the per-scalar and conformance-corpus normalization loops.
#[derive(Default)]
struct NormalizationScratch {
    /// Recursively expanded scalars before canonical ordering.
    expanded: Vec<u32>,
    /// Ordered output, borrowed until the next normalization.
    ordered: Vec<u32>,
}

impl Properties {
    /// Applies one phase and canonical ordering without crossing its mapping boundary.
    /// # Errors
    /// Propagates expansion failures and reports underflow while finding the insertion point
    /// for a combining mark.
    fn normalize_stage<'a>(
        &self,
        input: &[u32],
        stage: NormalizationStage,
        scratch: &'a mut NormalizationScratch,
    ) -> GenerationResult<&'a [u32]> {
        let NormalizationScratch { expanded, ordered } = scratch;
        expanded.clear();
        ordered.clear();
        for cp in input {
            self.expand(*cp, stage, 0, expanded)?;
        }
        for &cp in expanded.iter() {
            let class = self.combining.get(&cp).copied().unwrap_or(0);
            let mut index = ordered.len();
            if class != 0 {
                while let Some(prior) = index.checked_sub(1).and_then(|at| ordered.get(at)) {
                    let previous = self.combining.get(prior).copied().unwrap_or(0);
                    if previous == 0 || previous <= class {
                        break;
                    }
                    index = index
                        .checked_sub(1)
                        .ok_or_else(|| io::Error::other("combining index underflow"))?;
                }
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "the insertion index starts at length and only decreases; host generator allocation failure terminates the task"
            )]
            ordered.insert(index, cp);
        }
        Ok(ordered.as_slice())
    }
    /// Appends a canonical decomposition, including algorithmic Hangul expansion. Only the
    /// folded phase skips default-ignorables and prefers folding mappings over decomposition.
    /// # Errors
    /// Rejects a recursion depth of 32 or more, Hangul arithmetic overflow or an unmapped
    /// leaf that is not a Unicode scalar. The depth limit does not prove a cycle.
    fn expand(
        &self,
        cp: u32,
        stage: NormalizationStage,
        depth: u8,
        output: &mut Vec<u32>,
    ) -> GenerationResult<()> {
        if depth >= 32 {
            return Err(io::Error::other("recursive Unicode mapping").into());
        }
        if stage == NormalizationStage::Folded
            && self
                .ignored
                .iter()
                .any(|(start, end)| *start <= cp && cp <= *end)
        {
            return Ok(());
        }
        let folding = match stage {
            NormalizationStage::Canonical => None,
            NormalizationStage::Folded => self.folding.get(&cp),
        };
        if let Some(mapping) = folding.or_else(|| self.decomposition.get(&cp)) {
            for mapped in mapping {
                self.expand(*mapped, stage, depth.saturating_add(1), output)?;
            }
        } else if let Some(index) = cp.checked_sub(0xac00).filter(|index| *index < 11_172) {
            output.push(
                0x1100_u32
                    .checked_add(index / 588)
                    .ok_or_else(|| io::Error::other("Hangul leading overflow"))?,
            );
            output.push(
                0x1161_u32
                    .checked_add((index % 588) / 28)
                    .ok_or_else(|| io::Error::other("Hangul vowel overflow"))?,
            );
            let trailing = index % 28;
            if trailing != 0 {
                output.push(
                    0x11a7_u32
                        .checked_add(trailing)
                        .ok_or_else(|| io::Error::other("Hangul trailing overflow"))?,
                );
            }
        } else {
            char::from_u32(cp).ok_or_else(|| io::Error::other("invalid Unicode scalar"))?;
            output.push(cp);
        }
        Ok(())
    }
}
/// Discards UCD comments and splits exact semicolon fields.
fn property_fields(line: &str) -> Vec<&str> {
    let data = line.split('#').next().unwrap_or("").trim();
    if data.is_empty() {
        Vec::new()
    } else {
        data.split(';').map(str::trim).collect()
    }
}
/// Acquires one required data column.
/// # Errors
/// Rejects a missing column. An empty but present column is left for the caller to parse.
fn field<'a>(fields: &[&'a str], index: usize) -> GenerationResult<&'a str> {
    fields
        .get(index)
        .copied()
        .ok_or_else(|| io::Error::other("missing Unicode data column").into())
}
/// Parses one standard hexadecimal code-point field.
/// # Errors
/// Fails if the hexadecimal field cannot be parsed as a `u32`. This does not test whether
/// the result is a Unicode scalar.
fn hex(value: &str) -> GenerationResult<u32> {
    Ok(u32::from_str_radix(value, 16)?)
}
/// Parses a whitespace-separated mapping into a fresh vector.
/// # Errors
/// Stops at the first token that cannot be parsed by [`hex`].
fn sequence(value: &str) -> GenerationResult<Vec<u32>> {
    value.split_whitespace().map(hex).collect()
}

/// Refills temporary conformance input without allocating a fresh sequence for every column.
/// # Errors
/// Stops at the first invalid hexadecimal token. `output` then holds only the prefix
/// parsed from this column, not the previous column's contents.
fn refill_sequence(value: &str, output: &mut Vec<u32>) -> GenerationResult<()> {
    output.clear();
    for scalar in value.split_whitespace() {
        output.push(hex(scalar)?);
    }
    Ok(())
}
/// Parses one inclusive Unicode property range.
/// # Errors
/// Rejects a non-hexadecimal or overflowing endpoint, or an end below the start.
fn range(value: &str) -> GenerationResult<(u32, u32)> {
    let (start, end) = value.split_once("..").unwrap_or((value, value));
    let range = (hex(start)?, hex(end)?);
    if range.0 > range.1 {
        return Err(io::Error::other("reversed Unicode range").into());
    }
    Ok(range)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks the binary layout while allowing the record buffer to hold the whole table.
    /// # Errors
    /// Returns fixture reservation or table-header encoding failures.
    /// # Panics
    /// Panics when bytes, section boundaries, or the existing buffer change.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "layout or allocation identity mismatches should report the changed section"
    )]
    fn table_fills_its_record_buffer_header_and_keeps_the_wire_layout() -> GenerationResult<()> {
        let records = b"A\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\
                        \x15\x03\0\0\x01\0\0\0\x02\0\0\0\xe8\0\0\0";
        let payload = b"a\xcc\x95";
        let mut header_and_records = Vec::from([0_u8; layout::HEADER_BYTES]);
        header_and_records.try_reserve_exact(64)?;
        header_and_records.extend_from_slice(records);
        let original = header_and_records.as_ptr();
        let table = encode_table(
            &[(0x41, 0x5a), (0x61, 0x7a), (0x315, 0x315)],
            GeneratedMappings {
                header_and_records,
                payload: payload.to_vec(),
                count: 2,
            },
        )?;
        assert_eq!(table.as_ptr(), original);
        assert_eq!(
            table.get(..16),
            Some(b"U121CF03\x02\0\0\0\x03\0\0\0".as_slice())
        );
        assert_eq!(table.get(16..48), Some(records.as_slice()));
        assert_eq!(
            table.get(48..72),
            Some(b"A\0\0\0Z\0\0\0a\0\0\0z\0\0\0\x15\x03\0\0\x15\x03\0\0".as_slice())
        );
        assert_eq!(table.get(72..), Some(payload.as_slice()));
        Ok(())
    }

    /// Scratch storage retains capacity but does not leak earlier mappings into later inputs.
    /// # Errors
    /// Returns any error encountered while applying the fixture's normalization properties.
    /// # Panics
    /// Panics if normalization or scratch reuse differs from the expected result.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "assertion failures belong to the test harness while normalization errors propagate through `?`"
    )]
    fn reused_scratch_separates_mappings_and_normalization_stages() -> GenerationResult<()> {
        let mut properties = Properties::default();
        properties.folding.insert(0xdf, vec![0x73, 0x73]);
        properties.ignored.push((0xad, 0xad));
        properties.combining.insert(0x315, 232);
        properties.combining.insert(0x300, 230);
        let mut scratch = NormalizationScratch::default();
        assert_eq!(
            properties.normalize_stage(
                &[0xdf, 0x315, 0x300],
                NormalizationStage::Folded,
                &mut scratch
            )?,
            &[0x73, 0x73, 0x300, 0x315]
        );
        let capacity = (scratch.expanded.capacity(), scratch.ordered.capacity());
        assert!(
            properties
                .normalize_stage(&[0xad], NormalizationStage::Folded, &mut scratch)?
                .is_empty()
        );
        assert_eq!(
            properties.normalize_stage(
                &[0xdf, 0xad],
                NormalizationStage::Canonical,
                &mut scratch
            )?,
            &[0xdf, 0xad]
        );
        assert_eq!(
            (scratch.expanded.capacity(), scratch.ordered.capacity()),
            capacity
        );
        Ok(())
    }

    /// Conformance columns change length across comparisons and rows.
    /// # Errors
    /// Returns a conformance failure if any of the valid rows is rejected.
    #[test]
    fn conformance_accepts_rows_with_different_sequence_lengths() -> GenerationResult<()> {
        let source = concat!(
            "@Part0 # Normalization examples\n",
            "AC01;AC01;1100 1161 11A8;AC01;1100 1161 11A8; # Hangul with trailing Jamo\n",
            "FB01;FB01;FB01;0066 0069;0066 0069; # fi ligature\n",
            "0061;0061;0061;0061;0061;\n",
            "AC00;AC00;1100 1161;AC00;1100 1161; # Hangul without trailing Jamo\n",
        );
        validate_normalization(&Properties::default(), source)
    }
}
