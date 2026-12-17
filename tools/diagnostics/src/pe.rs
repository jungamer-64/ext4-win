//! Link-map attribution of AMD64 fixed prolog frames, independent of the load address.
use crate::invalid;
use serde_json::{Value, json};
use std::io;

/// A function range and its fixed prolog usage, excluding dynamic and descendant frames.
#[derive(Debug)]
pub(crate) struct Frame {
    /// Inclusive image-relative function start.
    pub(crate) begin: u64,
    /// Exclusive image-relative function end.
    pub(crate) end: u64,
    /// Fixed allocation decoded from unwind records.
    stack: u64,
    /// Link-map symbols at the function start.
    symbols: Vec<String>,
}
impl Frame {
    /// Produces the diagnostic report without asserting live stack occupancy.
    pub(crate) fn report(&self) -> Value {
        json!({"begin_rva": self.begin, "end_rva": self.end, "fixed_stack_bytes": self.stack, "symbols": self.symbols})
    }
}

/// Ranks fixed frames and resolves symbols using the image's preferred base.
/// # Errors
/// Returns invalid runtime function tables, PE records, or unwind data.
pub(crate) fn frames(bytes: &[u8], map: &str) -> io::Result<Vec<Frame>> {
    let pe_unwind::FrameTable { image_base, frames } =
        pe_unwind::decode(bytes).map_err(|error| invalid(error.to_string()))?;
    // Decoding admits non-overlapping ranges in strictly increasing start order.
    let mut frames: Vec<Frame> = frames
        .into_iter()
        .map(|frame| Frame {
            begin: frame.begin,
            end: frame.end,
            stack: frame.fixed_bytes,
            symbols: Vec::new(),
        })
        .collect();
    for line in map.lines() {
        let mut fields = line.split_whitespace();
        if !fields.next().is_some_and(|value| value.contains(':')) {
            continue;
        }
        if let (Some(name), Some(address)) = (fields.next(), fields.next())
            && address.len() == 16
            && address.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            let absolute = u64::from_str_radix(address, 16).map_err(io::Error::other)?;
            if let Some(rva) = absolute.checked_sub(image_base)
                && let Ok(index) = frames.binary_search_by_key(&rva, |frame| frame.begin)
                && let Some(frame) = frames.get_mut(index)
            {
                frame.symbols.push(name.into());
            }
        }
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "`Reverse<u64>` keys order totally, so comparison cannot panic; the stable sort keeps tied frames in runtime-function table order"
    )]
    frames.sort_by_key(|frame| core::cmp::Reverse(frame.stack));
    Ok(frames)
}
