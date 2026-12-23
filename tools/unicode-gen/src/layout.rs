//! Byte layout shared by the casefold table generator and its no_std reader.

/// Identifies the scalar mappings, age ranges and trailing UTF-8 payload.
pub(super) const MAGIC: &[u8; 8] = b"U121CF03";
/// The two little-endian counts follow the magic in section order.
pub(super) const HEADER_BYTES: usize = MAGIC.len() + 2 * size_of::<u32>();
/// A row borrows little-endian words without imposing machine-word alignment.
pub(super) type Row<const N: usize> = [[u8; 4]; N];

/// Scalar, payload position, payload length and padded canonical class.
pub(super) const RECORD_WORDS: usize = 4;
/// Inclusive first and last assigned scalars.
pub(super) const RANGE_WORDS: usize = 2;
