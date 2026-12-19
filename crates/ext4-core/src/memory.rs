//! Fallible allocation helpers for the ext4 domain.

use crate::order::reverse_checked;
use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::{Error, Result};

/// Converts allocation reservation failure into the ext4 error domain.
fn allocation_failed(_: alloc::collections::TryReserveError) -> Error {
    Error::OutOfMemory
}

/// Preserves allocation failure separately from reference-count representability.
pub(crate) fn shared_failure(error: ext4_shared::Error) -> Error {
    match error {
        ext4_shared::Error::AllocationFailed => Error::OutOfMemory,
        ext4_shared::Error::ReferenceLimit => Error::ReferenceLimitExceeded,
    }
}

/// Moves one value into independently owned heap storage through a fallible allocation boundary.
/// # Errors
///
/// Returns [`Error::OutOfMemory`] when the box storage cannot be allocated.
pub(crate) fn try_box<T>(value: T) -> Result<Box<T>> {
    Box::try_new(value).map_err(|_| Error::OutOfMemory)
}

/// Builds a vector filled with `len` copies after reserving its allocation.
/// # Errors
///
/// Reservation failure, including a byte capacity the vector cannot represent, maps to
/// [`Error::OutOfMemory`]. The checked pushes grow from zero to the given `usize` length.
pub(crate) fn repeated_vec<T: Copy>(value: T, len: usize) -> Result<Vec<T>> {
    let mut output = Vec::new();
    output.try_reserve_exact(len).map_err(allocation_failed)?;
    for _index in 0..len {
        output
            .push_within_capacity(value)
            .map_err(|_value| Error::OutOfMemory)?;
    }
    Ok(output)
}

/// Copies one slice into a newly allocated vector.
/// # Errors
///
/// Returns [`Error::OutOfMemory`] if the destination cannot reserve `source.len()`
/// elements. No push extends the vector beyond that length.
pub(crate) fn copied_slice<T: Copy>(source: &[T]) -> Result<Vec<T>> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(source.len())
        .map_err(allocation_failed)?;
    for value in source.iter().copied() {
        output.try_push(value)?;
    }
    Ok(output)
}

/// Copies between equal-length slices without calling the panicking slice copy intrinsic.
/// # Errors
///
/// Returns [`Error::InvalidWriteRange`] when the lengths differ.
pub(crate) fn copy_exact<T: Copy>(destination: &mut [T], source: &[T]) -> Result<()> {
    if destination.len() != source.len() {
        return Err(Error::InvalidWriteRange);
    }
    for (destination, source) in destination.iter_mut().zip(source.iter().copied()) {
        *destination = source;
    }
    Ok(())
}

/// Fallible growth operations for vectors in production code paths.
pub(crate) trait FallibleVec<T> {
    /// Pushes one value after reserving capacity for it.
    /// # Errors
    ///
    /// Returns [`Error::OutOfMemory`] when reserving room for the new element
    /// fails, or [`Error::ArithmeticOverflow`] at the maximum vector length.
    fn try_push(&mut self, value: T) -> Result<()>;

    /// Inserts one value after reserving capacity for it.
    /// # Errors
    ///
    /// Returns [`Error::OutOfMemory`] when reserving room for the new element
    /// fails, [`Error::ArithmeticOverflow`] at the maximum vector length, or
    /// [`Error::InvalidWriteRange`] when `index` is past the end.
    fn try_insert(&mut self, index: usize, value: T) -> Result<()>;

    /// Removes and returns one value after validating its position.
    /// # Errors
    ///
    /// Returns [`Error::InvalidWriteRange`] when `index` is outside the vector.
    fn try_remove_at(&mut self, index: usize) -> Result<T>;

    /// Extends from a copyable slice after reserving the exact additional length.
    /// # Errors
    ///
    /// Returns [`Error::ArithmeticOverflow`] if the combined length exceeds `usize`, or
    /// [`Error::OutOfMemory`] if reserving the additional elements fails.
    fn try_extend_from_slice(&mut self, source: &[T]) -> Result<()>
    where
        T: Copy;
}

impl<T> FallibleVec<T> for Vec<T> {
    fn try_push(&mut self, value: T) -> Result<()> {
        let _updated_len = self.len().checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        self.try_reserve(1).map_err(allocation_failed)?;
        self.push_within_capacity(value)
            .map(|_inserted| ())
            .map_err(|_value| Error::OutOfMemory)
    }

    fn try_insert(&mut self, index: usize, value: T) -> Result<()> {
        let current_len = self.len();
        if index > current_len {
            return Err(Error::InvalidWriteRange);
        }
        let _updated_len = current_len
            .checked_add(1)
            .ok_or(Error::ArithmeticOverflow)?;
        self.try_reserve(1).map_err(allocation_failed)?;
        self.push_within_capacity(value)
            .map_err(|_value| Error::OutOfMemory)?;

        let inserted_tail = self.get_mut(index..).ok_or(Error::InvalidWriteRange)?;
        reverse_checked(inserted_tail)?;
        let preserved_tail = inserted_tail.get_mut(1..).ok_or(Error::InvalidWriteRange)?;
        reverse_checked(preserved_tail)?;
        Ok(())
    }

    fn try_remove_at(&mut self, index: usize) -> Result<T> {
        let current_len = self.len();
        if index >= current_len {
            return Err(Error::InvalidWriteRange);
        }
        let tail_len = current_len
            .checked_sub(index)
            .ok_or(Error::InvalidWriteRange)?;
        let preserved_len = tail_len.checked_sub(1).ok_or(Error::InvalidWriteRange)?;
        let removal_tail = self.get_mut(index..).ok_or(Error::InvalidWriteRange)?;
        reverse_checked(removal_tail)?;
        let preserved_tail = removal_tail
            .get_mut(..preserved_len)
            .ok_or(Error::InvalidWriteRange)?;
        reverse_checked(preserved_tail)?;
        self.pop().ok_or(Error::InvalidWriteRange)
    }

    fn try_extend_from_slice(&mut self, source: &[T]) -> Result<()>
    where
        T: Copy,
    {
        let _updated_len = self
            .len()
            .checked_add(source.len())
            .ok_or(Error::ArithmeticOverflow)?;
        self.try_reserve(source.len()).map_err(allocation_failed)?;
        for value in source.iter().copied() {
            self.try_push(value)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use alloc::vec;

    use super::FallibleVec;
    use crate::order::{heap_sort_by, reverse_checked};

    #[test]
    fn checked_insert_preserves_order_at_every_boundary() {
        let mut values = vec![2_u8, 4];
        assert_eq!(values.try_insert(0, 1), Ok(()));
        assert_eq!(values.try_insert(2, 3), Ok(()));
        assert_eq!(values.try_insert(4, 5), Ok(()));
        assert_eq!(values, [1, 2, 3, 4, 5]);
        assert!(values.try_insert(6, 9).is_err());
    }

    #[test]
    fn checked_remove_preserves_remaining_order() {
        let mut values = vec![1_u8, 2, 3, 4, 5];
        assert_eq!(values.try_remove_at(2), Ok(3));
        assert_eq!(values, [1, 2, 4, 5]);
        assert_eq!(values.try_remove_at(0), Ok(1));
        assert_eq!(values.try_remove_at(1), Ok(4));
        assert_eq!(values, [2, 5]);
        assert!(values.try_remove_at(2).is_err());
    }

    #[test]
    fn checked_heap_sort_orders_empty_singleton_and_duplicate_values() {
        let mut empty: [i32; 0] = [];
        assert_eq!(heap_sort_by(&mut empty, i32::cmp), Ok(()));

        let mut singleton = [7_i32];
        assert_eq!(heap_sort_by(&mut singleton, i32::cmp), Ok(()));
        assert_eq!(singleton, [7]);

        let mut values = [5_i32, -1, 4, 4, 0, 9, -3, 2];
        assert_eq!(heap_sort_by(&mut values, i32::cmp), Ok(()));
        assert_eq!(values, [-3, -1, 0, 2, 4, 4, 5, 9]);
    }

    #[test]
    fn checked_reverse_handles_every_parity() {
        let mut empty: [u8; 0] = [];
        assert_eq!(reverse_checked(&mut empty), Ok(()));

        let mut odd = [1_u8, 2, 3, 4, 5];
        assert_eq!(reverse_checked(&mut odd), Ok(()));
        assert_eq!(odd, [5, 4, 3, 2, 1]);

        let mut even = [1_u8, 2, 3, 4];
        assert_eq!(reverse_checked(&mut even), Ok(()));
        assert_eq!(even, [4, 3, 2, 1]);
    }
}
