//! x86-64 CRC32 uses integer registers. The target feature stays local to the
//! loop so the rest of the driver still runs on machines without SSE4.2.

use core::arch::x86_64::{__cpuid, _mm_crc32_u8, _mm_crc32_u16, _mm_crc32_u32, _mm_crc32_u64};
use core::sync::atomic::{AtomicU8, Ordering};

/// Like other runtime instruction dispatch, this assumes the processor feature
/// set advertised to the image is stable across threads and migrations. The
/// byte publishes no other data, so concurrent first calls may probe independently.
fn supported() -> bool {
    const UNKNOWN: u8 = 0;
    const SOFTWARE: u8 = 1;
    const HARDWARE: u8 = 2;
    static BACKEND: AtomicU8 = AtomicU8::new(UNKNOWN);
    match BACKEND.load(Ordering::Relaxed) {
        UNKNOWN => {
            let available = __cpuid(1).ecx & (1 << 20) != 0;
            BACKEND.store(
                if available { HARDWARE } else { SOFTWARE },
                Ordering::Relaxed,
            );
            available
        }
        selected => selected == HARDWARE,
    }
}

/// Selects the integer instruction only on processors that advertise it.
#[expect(
    unsafe_code,
    reason = "the baseline caller must establish SSE4.2 at runtime before entering the specialized loop"
)]
pub(super) fn update(seed: u32, bytes: &[u8]) -> u32 {
    if supported() {
        // SAFETY: CPUID leaf 1 ECX bit 20 establishes the loop's SSE4.2 precondition.
        unsafe { hardware(seed, bytes) }
    } else {
        super::portable(seed, bytes)
    }
}

/// Unaligned little-endian loads stay inside the supplied range, including the tail.
#[target_feature(enable = "sse4.2")]
fn hardware(seed: u32, bytes: &[u8]) -> u32 {
    let (words, tail) = bytes.as_chunks::<8>();
    let mut wide = u64::from(seed);
    for word in words {
        wide = _mm_crc32_u64(wide, u64::from_le_bytes(*word));
    }
    let [a, b, c, d, ..] = wide.to_le_bytes();
    let mut crc = u32::from_le_bytes([a, b, c, d]);
    let mut rest = tail;
    if let Some((word, remaining)) = rest.split_first_chunk() {
        crc = _mm_crc32_u32(crc, u32::from_le_bytes(*word));
        rest = remaining;
    }
    if let Some((word, remaining)) = rest.split_first_chunk() {
        crc = _mm_crc32_u16(crc, u16::from_le_bytes(*word));
        rest = remaining;
    }
    if let Some(byte) = rest.first() {
        crc = _mm_crc32_u8(crc, *byte);
    }
    crc
}

#[cfg(test)]
mod tests {
    extern crate std;

    /// # Panics
    /// Detects a mismatch between the kernel-compatible CPUID probe and the host runtime.
    #[test]
    fn dispatch_matches_host_feature_detection() {
        assert_eq!(super::supported(), std::is_x86_feature_detected!("sse4.2"));
    }
}
