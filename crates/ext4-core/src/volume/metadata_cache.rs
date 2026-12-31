//! Bounded raw metadata reuse under the volume's serialized resolve/publication authority.

mod links;

use core::mem::size_of;
pub(super) use links::ExactLinks;
use links::LinkStorage;

use super::session::{CommittedEpoch, EpochSequence, MountIdentity};
use crate::disk::block::BlockSize;
use crate::disk::block_cache::{BlockCacheAccess, CacheReadStamp, CacheReuse, CacheStorage};
use crate::disk_format::extent::LeafCache;
use crate::disk_format::journal::Postimage;
use crate::{Error, Result, StorageRequest, StorageTarget};

/// Total cache allocation budget, including its owning and indexing representations.
const BUDGET: usize = 8 * 1024 * 1024;
/// Volume-owned metadata cache. A default value disables reuse without disabling storage I/O.
///
/// The driver serializes access with its existing volume reactor. No internal lock is acquired.
/// Raw blocks, checked leaves, directory bindings and index overhead stay below 8 MiB.
/// User payload and decrypted names are excluded. Allocation failure may be handled by retaining the default value.
#[derive(Debug, Default)]
pub struct MetadataCache {
    /// Optional fixed storage; absence represents unavailable cache memory.
    storage: Option<CacheStorage>,
    /// Optional checked metadata images. A hit requires a byte-identical current block.
    leaves: Option<LeafCache>,
    /// Exact unencrypted directory bindings, scoped by publication.
    links: Option<LinkStorage>,
    /// Sole current logical snapshot whose metadata may be reused.
    epoch: Option<(MountIdentity, EpochSequence)>,
}

/// Ephemeral cache authority bound to the caller's immutable committed epoch.
///
/// It borrows the owner only for a synchronous resolve pass. Lower envelopes retain a stamp,
/// not this borrow. Old epochs can read their overlay/transcript but cannot hit or populate the
/// current cache.
#[derive(Debug)]
pub struct MetadataCacheAccess<'cache> {
    /// Authoritative immutable snapshot; callers cannot supply a different overlay alongside it.
    epoch: &'cache CommittedEpoch,
    /// Unique owner borrow supplied by the volume runtime.
    cache: &'cache mut MetadataCache,
    /// Read provenance selected at the pass boundary.
    stamp: CacheReadStamp,
    /// Geometry of the epoch whose stream is being read.
    block_size: BlockSize,
}

impl MetadataCache {
    /// Preallocates all cache storage for a mounted volume.
    /// # Errors
    /// Returns allocation or geometry failures; callers may continue with a default cache.
    pub fn try_new(epoch: &CommittedEpoch) -> Result<Self> {
        let budget = BUDGET
            .checked_sub(size_of::<Self>())
            .and_then(|value| value.checked_sub(256))
            .ok_or(Error::ArithmeticOverflow)?;
        let size = epoch.superblock.block_size();
        let leaves = LeafCache::within(size, budget / 64);
        let links = LinkStorage::within(budget / 64);
        let available = budget
            .checked_sub(leaves.as_ref().map_or(0, LeafCache::allocated))
            .and_then(|remaining| {
                remaining.checked_sub(links.as_ref().map_or(0, LinkStorage::allocated))
            })
            .ok_or(Error::ArithmeticOverflow)?;
        let storage = CacheStorage::try_new(size, available)?;
        Ok(Self {
            storage: Some(storage),
            leaves,
            links,
            epoch: Some((epoch.mount, epoch.sequence())),
        })
    }

    /// Binds synchronous metadata access to exactly the supplied immutable snapshot.
    pub fn access<'pass>(
        &'pass mut self,
        epoch: &'pass CommittedEpoch,
    ) -> MetadataCacheAccess<'pass> {
        let stamp = CacheReadStamp::new(epoch.mount.serial(), epoch.sequence().get());
        MetadataCacheAccess {
            epoch,
            cache: self,
            stamp,
            block_size: epoch.superblock.block_size(),
        }
    }

    /// Drops every block that ordered writes are about to replace. Metadata never aliases such a
    /// range at the current epoch, and a read admitted while the range still held metadata loses
    /// its provenance when the checkpoint that released the range settles.
    /// # Errors
    /// Returns range arithmetic failure before any lower effect can occur.
    pub(super) fn retire_written<'write>(
        &mut self,
        writes: impl Iterator<Item = &'write StorageRequest>,
    ) -> Result<()> {
        let Some(storage) = &mut self.storage else {
            return Ok(());
        };
        for request in writes {
            if let StorageRequest::Write {
                target: StorageTarget::Filesystem,
                offset,
                buffer,
            } = request
            {
                storage.invalidate(*offset, buffer.len())?;
            }
        }
        Ok(())
    }

    /// Publishes logical metadata, including checkpoint epochs, without allocation.
    ///
    /// The images an epoch installs enter the cache at the same serialized boundary as the epoch
    /// swap. A checkpoint changes the epoch identity but preserves every raw logical image.
    pub fn publish(&mut self, epoch: &CommittedEpoch) {
        // Skipping the overlay epoch would carry predecessor home bytes across
        // the checkpoint. A discontinuous publication cannot reuse this storage.
        if self.epoch.is_some_and(|(mount, sequence)| {
            mount != epoch.mount
                || (sequence != epoch.sequence() && sequence.next() != Ok(epoch.sequence()))
        }) {
            self.storage = None;
        }
        self.epoch = Some((epoch.mount, epoch.sequence()));
        if let Some(storage) = &mut self.storage {
            for block in &epoch.installed {
                storage.invalidate_block(*block);
                if let Some(image) = epoch.homes.get(*block) {
                    storage.insert(*block, image.bytes());
                }
            }
        }
    }
}

/// One admission controls all reuse for this view.
pub(super) struct ReadCache<'cache> {
    /// Supplies the current authenticated metadata source.
    pub(super) blocks: BlockCacheAccess<'cache>,
    /// Equality witnesses for external leaf validation.
    pub(super) leaves: Option<&'cache mut LeafCache>,
    /// Links valid only under this mount and epoch.
    pub(super) links: Option<ExactLinks<'cache>>,
}

impl<'cache> MetadataCacheAccess<'cache> {
    /// Sole immutable snapshot associated with this cache capability.
    pub(crate) const fn epoch(&self) -> &'cache CommittedEpoch {
        self.epoch
    }
    /// Attenuates the borrow for an individual bounded directory stage.
    pub(crate) fn reborrow(&mut self) -> MetadataCacheAccess<'_> {
        MetadataCacheAccess {
            epoch: self.epoch,
            cache: self.cache,
            stamp: self.stamp,
            block_size: self.block_size,
        }
    }
    /// Preserves request creation provenance through suspension.
    pub(crate) const fn stamp(&self) -> CacheReadStamp {
        self.stamp
    }

    /// Attenuates the mounted epoch and cache policy to raw block reuse for this pass.
    pub(crate) fn into_block_access(self) -> BlockCacheAccess<'cache> {
        self.into_read_access().blocks
    }

    /// Detached epochs and disabled caches cannot publish or borrow checked metadata.
    pub(super) fn into_read_access(self) -> ReadCache<'cache> {
        let epoch = (self.epoch.mount, self.epoch.sequence());
        let reuse = match self.cache.storage.as_mut() {
            None => CacheReuse::Disabled,
            Some(_) if self.cache.epoch != Some(epoch) => CacheReuse::Detached,
            Some(storage) => CacheReuse::Register(storage),
        };
        let (leaves, links) = if matches!(reuse, CacheReuse::Register(_)) {
            (
                self.cache.leaves.as_mut(),
                self.cache
                    .links
                    .as_mut()
                    .map(|storage| storage.access(self.stamp)),
            )
        } else {
            (None, None)
        };
        ReadCache {
            blocks: BlockCacheAccess::new(reuse, self.stamp, self.block_size),
            leaves,
            links,
        }
    }
}
