//! Positive exact directory bindings for one mounted metadata cache.
//!
//! The parent was authenticated in this publication. The child still needs
//! its own live inode observation and all caller-specific authorization.

use super::CacheReadStamp;
use crate::disk_format::inode::InodeId;
use crate::disk_format::name::Ext4Name;
use crate::volume::node::DirectoryNodeId;
use alloc::vec::Vec;
use core::mem::size_of;

/// A small bounded probe keeps collisions from extending a lookup indefinitely.
const PROBES: usize = 4;

/// Only unencrypted bytewise names enter these slots. Padding never participates
/// in equality and a hash collision alone cannot select a child.
#[derive(Clone, Copy)]
struct Link {
    /// Provenance of the directory walk.
    stamp: CacheReadStamp,
    /// Directory containing the on-disk name.
    parent: DirectoryNodeId,
    /// Selected inode number, without a cached kind or access decision.
    child: InodeId,
    /// Initialized component length.
    length: u8,
}

/// Retains the name buffer across replacements to keep it off the lookup stack.
#[derive(Clone, Copy)]
struct Slot {
    /// Installed after the complete key has been copied.
    link: Option<Link>,
    /// Full capacity of an ext4 component.
    bytes: [u8; 255],
}

/// Preallocated slots have no external lifetime beyond their metadata cache.
pub(super) struct LinkStorage(Vec<Slot>);

impl core::fmt::Debug for LinkStorage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LinkStorage")
            .field("slots", &self.0.len())
            .finish()
    }
}

impl LinkStorage {
    /// Failure to reserve an index leaves the budget available to raw blocks.
    pub(super) fn within(budget: usize) -> Option<Self> {
        let count = budget.checked_div(size_of::<Slot>())?;
        if count < PROBES {
            return None;
        }
        let storage = Self(
            crate::memory::repeated_vec(
                Slot {
                    link: None,
                    bytes: [0; 255],
                },
                count,
            )
            .ok()?,
        );
        (storage.allocated() <= budget).then_some(storage)
    }

    /// A vector allocation cannot exceed the addressable object size.
    pub(super) fn allocated(&self) -> usize {
        self.0.capacity().saturating_mul(size_of::<Slot>())
    }

    /// Only a registered block cache may issue this borrow.
    pub(super) fn access(&mut self, stamp: CacheReadStamp) -> ExactLinks<'_> {
        ExactLinks {
            stamp,
            storage: self,
        }
    }
}

/// An older publication can neither use nor overwrite these slots.
#[derive(Debug)]
pub(in crate::volume) struct ExactLinks<'a> {
    /// Fixed throughout the synchronous pass.
    stamp: CacheReadStamp,
    /// Shared volume budget, exclusively borrowed by the pass.
    storage: &'a mut LinkStorage,
}

impl ExactLinks<'_> {
    /// Hashes only choose candidates. Stale slots are immediately replaceable.
    fn candidates(
        &self,
        parent: DirectoryNodeId,
        name: &Ext4Name,
    ) -> Option<core::ops::Range<usize>> {
        let hash = name
            .bytes()
            .iter()
            .fold(parent.inode().as_u32(), |hash, byte| {
                (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
            });
        let slots = self.storage.0.len().checked_sub(PROBES)?.checked_add(1)?;
        let start = usize::try_from(hash).ok()?.checked_rem(slots)?;
        Some(start..start.checked_add(PROBES)?)
    }

    /// No negative result is authoritative. A miss requires a directory walk.
    pub(in crate::volume) fn find(
        &self,
        parent: DirectoryNodeId,
        name: &Ext4Name,
    ) -> Option<InodeId> {
        let slots = self.storage.0.get(self.candidates(parent, name)?)?;
        slots.iter().find_map(|slot| {
            let entry = slot.link?;
            (entry.stamp == self.stamp
                && entry.parent == parent
                && slot.bytes.get(..usize::from(entry.length)) == Some(name.bytes()))
            .then_some(entry.child)
        })
    }

    /// Called on a miss after selecting a bytewise link. Prefer unused or
    /// expired candidates, otherwise replace the home slot.
    pub(in crate::volume) fn remember(
        &mut self,
        parent: DirectoryNodeId,
        name: &Ext4Name,
        child: InodeId,
    ) {
        let Some(range) = self.candidates(parent, name) else {
            return;
        };
        let Some(slots) = self.storage.0.get_mut(range) else {
            return;
        };
        let index = slots
            .iter()
            .position(|slot| slot.link.is_none_or(|link| link.stamp != self.stamp))
            .unwrap_or(0);
        let Ok(length) = u8::try_from(name.bytes().len()) else {
            return;
        };
        if let Some(slot) = slots.get_mut(index)
            && let Some(target) = slot.bytes.get_mut(..usize::from(length))
            && crate::memory::copy_exact(target, name.bytes()).is_ok()
        {
            slot.link = Some(Link {
                stamp: self.stamp,
                parent,
                child,
                length,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Error, Result};

    /// Force every candidate to collide, including names that differ only in
    /// their final byte. Eviction may cause misses, never a different binding.
    /// # Errors
    /// Returns fixture allocation or component and inode construction errors.
    /// # Panics
    /// Fails if a collision aliases a sibling or carries a binding across publication.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "a false hit violates link identity and must fail the test independently of fixture allocation errors"
    )]
    fn collisions_preserve_component_and_publication_identity() -> Result<()> {
        let budget = size_of::<Slot>() * PROBES;
        assert!(LinkStorage::within(0).is_none());
        let mut cache = LinkStorage::within(budget).ok_or(Error::OutOfMemory)?;
        let parent = DirectoryNodeId::ROOT;
        let other = DirectoryNodeId::new(InodeId::try_from(12)?);
        let first = InodeId::try_from(13)?;
        let second = InodeId::try_from(14)?;
        let mut bytes = [b'x'; 255];
        let name = Ext4Name::new(&bytes)?;
        *bytes.last_mut().ok_or(Error::InvalidName)? = b'X';
        let case = Ext4Name::new(&bytes)?;
        let short = Ext4Name::new(b"x")?;
        let mut current = cache.access(CacheReadStamp::new(1, 1));
        current.remember(parent, &name, first);
        assert_eq!(current.find(other, &name), None);
        assert_eq!(current.find(parent, &case), None);
        assert_eq!(current.find(parent, &short), None);
        current.remember(parent, &case, second);
        assert_eq!(current.find(parent, &case), Some(second));
        assert_eq!(current.find(parent, &name), Some(first));
        let mut published = cache.access(CacheReadStamp::new(1, 2));
        assert_eq!(published.find(parent, &name), None);
        published.remember(parent, &short, second);
        assert_eq!(published.find(parent, &short), Some(second));
        assert_eq!(published.find(parent, &name), None);
        Ok(())
    }
}
