//! Checksum algorithms and verification helpers used at on-disk boundaries.
//!
//! The rest of the domain should call these helpers with already-selected seeds
//! and byte ranges. Feature-specific seed construction stays with the parser that
//! understands that structure.

#![no_std]
#![deny(unsafe_code)]

#[cfg(test)]
extern crate alloc;

#[cfg(all(target_arch = "x86_64", not(target_env = "sgx"), not(miri)))]
mod x86_64;

/// Reversed Castagnoli polynomial used by ext4 metadata checksums.
const CRC32C_POLY_REVERSED: u32 = 0x82F6_3B78;
/// Reversed CRC16 polynomial used by legacy group descriptor checksums.
const CRC16_POLY_REVERSED: u16 = 0xA001;

/// Bytes folded by one slice-by-8 step.
const CRC32C_STRIDE: usize = 8;

/// Byte-position lookup tables for slice-by-8 CRC32C.
///
/// Row `k` advances the state over one byte followed by `k` zero bytes, so eight rows fold one
/// eight-byte stride with independent lookups instead of 64 dependent shift/XOR steps.
#[derive(Debug)]
struct Crc32cTables([[u32; 256]; CRC32C_STRIDE]);

/// Tables evaluated at compile time from the reversed Castagnoli polynomial.
static CRC32C_TABLES: Crc32cTables = Crc32cTables::new();

impl Crc32cTables {
    /// Derives every row from the bitwise definition of the reflected polynomial.
    #[expect(
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        reason = "evaluated only for the static initializer, where an out-of-range index or overflow is a compile-time error rather than a runtime edge"
    )]
    const fn new() -> Self {
        let mut rows = [[0_u32; 256]; CRC32C_STRIDE];
        let mut byte = 0_usize;
        while byte < 256 {
            let mut crc = byte as u32;
            let mut bit = 0;
            while bit < 8 {
                let mask = 0_u32.wrapping_sub(crc & 1);
                crc = (crc >> 1) ^ (CRC32C_POLY_REVERSED & mask);
                bit += 1;
            }
            rows[0][byte] = crc;
            byte += 1;
        }
        let mut row = 1;
        while row < CRC32C_STRIDE {
            let mut byte = 0_usize;
            while byte < 256 {
                let previous = rows[row - 1][byte];
                rows[row][byte] = (previous >> 8) ^ rows[0][(previous & 0xff) as usize];
                byte += 1;
            }
            row += 1;
        }
        Self(rows)
    }

    /// Looks up one row entry. Every `u8` selects one of the row's 256 entries, so the
    /// absent arm is not reachable; it exists only to keep the lookup total without indexing.
    fn entry(&self, row: usize, byte: u8) -> u32 {
        self.0
            .get(row)
            .and_then(|entries| entries.get(usize::from(byte)))
            .copied()
            .unwrap_or_default()
    }

    /// Advances the state over one byte.
    fn byte(&self, crc: u32, byte: u8) -> u32 {
        let [low, ..] = crc.to_le_bytes();
        (crc >> 8) ^ self.entry(0, low ^ byte)
    }

    /// Advances the state over one eight-byte stride.
    fn stride(&self, crc: u32, bytes: [u8; CRC32C_STRIDE]) -> u32 {
        let [b0, b1, b2, b3, b4, b5, b6, b7] = bytes;
        let [s0, s1, s2, s3] = (crc ^ u32::from_le_bytes([b0, b1, b2, b3])).to_le_bytes();
        self.entry(7, s0)
            ^ self.entry(6, s1)
            ^ self.entry(5, s2)
            ^ self.entry(4, s3)
            ^ self.entry(3, b4)
            ^ self.entry(2, b5)
            ^ self.entry(1, b6)
            ^ self.entry(0, b7)
    }
}

/// Advances ext4's on-disk CRC32C state over `bytes`.
///
/// Linux's CRC32C interface and ext4 checksum fields carry the uncomplemented running state.
/// Callers select the domain's initial state explicitly and may feed the result into the next
/// segment without an inversion at either boundary.
pub fn crc32c(seed: u32, bytes: &[u8]) -> u32 {
    #[cfg(all(target_arch = "x86_64", not(target_env = "sgx"), not(miri)))]
    {
        x86_64::update(seed, bytes)
    }
    #[cfg(not(all(target_arch = "x86_64", not(target_env = "sgx"), not(miri))))]
    {
        portable(seed, bytes)
    }
}

/// Folds arbitrary byte ranges without requiring any optional processor feature.
fn portable(seed: u32, bytes: &[u8]) -> u32 {
    let tables = &CRC32C_TABLES;
    let (strides, tail) = bytes.as_chunks::<CRC32C_STRIDE>();
    let crc = strides
        .iter()
        .fold(seed, |crc, stride| tables.stride(crc, *stride));
    tail.iter().fold(crc, |crc, byte| tables.byte(crc, *byte))
}

/// Computes ext4's legacy CRC16 value with the supplied seed.
pub fn crc16(seed: u16, bytes: &[u8]) -> u16 {
    let mut crc = seed;
    for byte in bytes {
        crc ^= u16::from(*byte);
        for _bit in 0..8 {
            let mask = 0_u16.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (CRC16_POLY_REVERSED & mask);
        }
    }
    crc
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::{CRC32C_POLY_REVERSED, crc16, crc32c, portable};
    use alloc::vec::Vec;

    /// Bit-serial definition independent of both optimized backends.
    fn bitwise(seed: u32, bytes: &[u8]) -> u32 {
        let mut crc = seed;
        for byte in bytes {
            crc ^= u32::from(*byte);
            for _bit in 0..8 {
                let mask = 0_u32.wrapping_sub(crc & 1);
                crc = (crc >> 1) ^ (CRC32C_POLY_REVERSED & mask);
            }
        }
        crc
    }

    #[test]
    fn standard_check_values() {
        assert_eq!(crc16(0, b"123456789"), 0xBB3D);
        assert_eq!(portable(u32::MAX, b"123456789") ^ u32::MAX, 0xE306_9283);
        assert_eq!(crc32c(u32::MAX, b"123456789") ^ u32::MAX, 0xE306_9283);
    }

    #[test]
    fn crc32c_matches_bitwise_for_unaligned_chunks_and_all_tails() {
        let mut state = 0x9E37_79B9_u32;
        let bytes: Vec<u8> = (0..4133)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state.to_le_bytes()[0]
            })
            .collect();
        for start in 0..9 {
            for end in [
                start,
                start + 1,
                start + 2,
                start + 3,
                start + 4,
                start + 5,
                start + 6,
                start + 7,
                start + 8,
                start + 63,
                1024,
                4096,
                4133,
            ] {
                let range = bytes.get(start..end).unwrap_or_default();
                for seed in [0, u32::MAX, 0x1234_5678] {
                    let expected = bitwise(seed, range);
                    assert_eq!(portable(seed, range), expected);
                    assert_eq!(crc32c(seed, range), expected);
                    let (chunks, last) = range.as_chunks::<13>();
                    let prefix = chunks.iter().fold(seed, |crc, bytes| crc32c(crc, bytes));
                    assert_eq!(crc32c(prefix, last), expected);
                }
            }
        }
    }
}
