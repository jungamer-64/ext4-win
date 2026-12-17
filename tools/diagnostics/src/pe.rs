//! Link-map attribution of AMD64 fixed prolog frames, independent of the load address.
use crate::invalid;
use serde_json::{Value, json};
use std::io;

/// A function range and its fixed prolog usage, excluding dynamic and descendant frames.
#[derive(Debug)]
pub(crate) struct Frame<'map> {
    /// Inclusive image-relative function start.
    pub(crate) begin: u64,
    /// Exclusive image-relative function end.
    pub(crate) end: u64,
    /// Fixed allocation decoded from unwind records.
    stack: u64,
    /// Symbols borrowed from the verified link map at the function start.
    symbols: Vec<&'map str>,
}
impl Frame<'_> {
    /// Produces the diagnostic report without asserting live stack occupancy.
    pub(crate) fn report(&self) -> Value {
        json!({"begin_rva": self.begin, "end_rva": self.end, "fixed_stack_bytes": self.stack, "symbols": self.symbols})
    }
}

/// Ranks fixed frames and borrows matching symbols using the image's preferred base.
/// Releases the PE image after decoding its owned frame table; rows borrow only the map.
/// # Errors
/// Returns invalid runtime function tables, PE records, or unwind data.
pub(crate) fn frames<'map>(bytes: Vec<u8>, map: &'map str) -> io::Result<Vec<Frame<'map>>> {
    let pe_unwind::FrameTable { image_base, frames } =
        pe_unwind::decode(&bytes).map_err(|error| invalid(error.to_string()))?;
    drop(bytes);
    // Decoding admits non-overlapping ranges in strictly increasing start order.
    let mut frames: Vec<Frame<'map>> = frames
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
                frame.symbols.push(name);
            }
        }
    }
    rank_frames(&mut frames);
    Ok(frames)
}

/// Ranks frames in place; decoded starts are unique and increasing before the sort.
fn rank_frames(frames: &mut [Frame<'_>]) {
    #[expect(
        clippy::disallowed_methods,
        reason = "Reverse<u64> and u64 compare without panicking; unique decoded starts retain the prior tie order without allocating heap scratch"
    )]
    frames.sort_unstable_by_key(|frame| (core::cmp::Reverse(frame.stack), frame.begin));
}

#[cfg(test)]
mod tests {
    use super::{Frame, rank_frames};
    use core::cmp::Reverse;

    /// Checks the full ranking when thousands of rows have tied stack depths.
    ///
    /// # Panics
    /// Fails if any frame range, stack depth or alias differs from the old stable order.
    #[test]
    fn frame_ranking_matches_the_stable_order_across_many_ties() {
        let depth = |index: u64| ((index & 7) ^ ((index >> 4) & 14)) << 3;
        let names: Vec<_> = (0..4096).map(|index| format!("frame-{index}")).collect();
        let entries = || (0..4096).zip(names.iter().map(String::as_str));
        let mut rows: Vec<_> = entries()
            .map(|(index, name)| Frame {
                begin: index << 5,
                end: (index << 5) | 16,
                stack: depth(index),
                symbols: vec![name],
            })
            .collect();
        let mut old_order: Vec<_> = entries().collect();
        #[expect(
            clippy::disallowed_methods,
            reason = "the integer key cannot panic, and this pure oracle checks the previous stable ranking"
        )]
        old_order.sort_by_key(|(index, _)| Reverse(depth(*index)));

        rank_frames(&mut rows);

        assert_eq!(rows.len(), old_order.len());
        for (row, (index, name)) in rows.iter().zip(old_order) {
            assert_eq!(row.begin, index << 5);
            assert_eq!(row.end, (index << 5) | 16);
            assert_eq!(row.stack, depth(index));
            assert!(matches!(row.symbols.as_slice(), [alias] if core::ptr::eq(*alias, name)));
        }
    }
}
