//! Allocation-free checked operations on initialized slices.

use crate::{Error, Result};
use core::cmp::Ordering;

/// Reverses a slice through checked pair access only.
///
/// # Errors
///
/// Returns [`Error::ArithmeticOverflow`] when index arithmetic overflows, or
/// [`Error::InvalidWriteRange`] if a checked position is unexpectedly absent.
pub(crate) fn reverse_checked<T>(values: &mut [T]) -> Result<()> {
    let mut lower = 0_usize;
    let mut upper = values.len();
    while lower < upper {
        upper = upper.checked_sub(1).ok_or(Error::ArithmeticOverflow)?;
        if lower >= upper {
            break;
        }
        swap_checked(values, lower, upper)?;
        lower = lower.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
    }
    Ok(())
}

/// Sorts a slice in place with a non-allocating binary heap and checked access.
///
/// The ordering is intentionally unstable. Callers must provide a complete
/// deterministic comparison key when equal-key order matters to serialization.
/// An already ordered slice costs one comparison per adjacent pair and keeps its order.
///
/// # Errors
///
/// Returns [`Error::ArithmeticOverflow`] when heap index arithmetic overflows,
/// or [`Error::InvalidWriteRange`] if the checked slice partition is invalid.
pub fn heap_sort_by<T>(
    values: &mut [T],
    mut compare: impl FnMut(&T, &T) -> Ordering,
) -> Result<()> {
    if values.is_sorted_by(|left, right| compare(left, right) != Ordering::Greater) {
        return Ok(());
    }
    let mut root = values
        .len()
        .checked_div(2)
        .ok_or(Error::ArithmeticOverflow)?;
    while root > 0 {
        root = root.checked_sub(1).ok_or(Error::ArithmeticOverflow)?;
        sift_heap(values, root, values.len(), &mut compare)?;
    }

    let mut end = values.len();
    while end > 1 {
        end = end.checked_sub(1).ok_or(Error::ArithmeticOverflow)?;
        swap_checked(values, 0, end)?;
        sift_heap(values, 0, end, &mut compare)?;
    }
    Ok(())
}

/// Restores the max-heap invariant below one root.
///
/// # Errors
///
/// Returns [`Error::ArithmeticOverflow`] when child-index arithmetic overflows,
/// or [`Error::InvalidWriteRange`] if a heap position is outside `values`.
fn sift_heap<T>(
    values: &mut [T],
    mut root: usize,
    end: usize,
    compare: &mut impl FnMut(&T, &T) -> Ordering,
) -> Result<()> {
    loop {
        let left = root
            .checked_mul(2)
            .and_then(|value| value.checked_add(1))
            .ok_or(Error::ArithmeticOverflow)?;
        if left >= end {
            return Ok(());
        }
        let right = left.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        let child = if right < end {
            let left_value = values.get(left).ok_or(Error::InvalidWriteRange)?;
            let right_value = values.get(right).ok_or(Error::InvalidWriteRange)?;
            if compare(left_value, right_value) == Ordering::Less {
                right
            } else {
                left
            }
        } else {
            left
        };
        let root_value = values.get(root).ok_or(Error::InvalidWriteRange)?;
        let child_value = values.get(child).ok_or(Error::InvalidWriteRange)?;
        if compare(root_value, child_value) != Ordering::Less {
            return Ok(());
        }
        swap_checked(values, root, child)?;
        root = child;
    }
}

/// Swaps two checked slice positions without the panicking slice swap primitive.
///
/// # Errors
///
/// Returns [`Error::InvalidWriteRange`] when either position is outside
/// `values`.
fn swap_checked<T>(values: &mut [T], first: usize, second: usize) -> Result<()> {
    if first == second {
        return Ok(());
    }
    let (lower_index, upper_index) = if first < second {
        (first, second)
    } else {
        (second, first)
    };
    let (lower, upper) = values
        .split_at_mut_checked(upper_index)
        .ok_or(Error::InvalidWriteRange)?;
    let lower_value = lower.get_mut(lower_index).ok_or(Error::InvalidWriteRange)?;
    let upper_value = upper.first_mut().ok_or(Error::InvalidWriteRange)?;
    core::mem::swap(lower_value, upper_value);
    Ok(())
}
