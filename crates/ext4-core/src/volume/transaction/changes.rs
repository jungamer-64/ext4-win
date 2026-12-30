//! Derive replayable effects before the directory and inode edits become block images.

use super::*;
use crate::disk_format::inode::FileDataPersistence;
use crate::disk_format::journal::fast_commit::{DeltaBatch, NamespaceChange};
use crate::volume::inode_record::StagedInodeRecord;

/// A binding records the stored component, including the spelling selected by lookup.
pub(super) struct Binding {
    /// A creation initializes a new allocation, unlike a link to an existing file.
    change: NamespaceChange,
    /// Directory containing this name.
    parent: InodeId,
    /// Object being linked or removed.
    child: InodeId,
    /// Original disk spelling, independent of directory packing.
    name: Ext4Name,
}

impl MetadataMutation<'_, '_> {
    /// # Errors
    /// Returns allocation failure before the containing edit can be accepted.
    pub(super) fn track_binding(
        &mut self,
        change: NamespaceChange,
        parent: InodeId,
        child: InodeId,
        name: &Ext4Name,
    ) -> Result<()> {
        if self
            .volume
            .superblock
            .features()
            .contains(crate::FilesystemFeature::FastCommit)
        {
            self.bindings.try_push(Binding {
                change,
                parent,
                child,
                name: Ext4Name::from_disk(name.bytes())?,
            })?;
        }
        Ok(())
    }

    /// A LINK followed by UNLINK cannot rename a folded alias. Replay can
    /// resolve the removal to the very entry that the link just installed.
    /// # Errors
    /// Propagates an invalid directory encoding or failed Unicode comparison.
    fn aliases_unlink(&self, directory: &Inode) -> Result<bool> {
        if !directory.flags().has_casefold() {
            return Ok(false);
        }
        let names = self.volume.superblock.name_semantics(directory)?;
        for (index, link) in self.bindings.iter().enumerate() {
            if link.parent != directory.id() || link.change != NamespaceChange::Link {
                continue;
            }
            for removal in self.bindings.iter().skip(index) {
                if removal.change == NamespaceChange::Unlink
                    && removal.parent == link.parent
                    && removal.child == link.child
                    && names.equivalent(&link.name, &removal.name)?
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// A transaction either describes every effect or uses its complete images.
    /// The original extent tree comes from the committed epoch, never the staged overlay.
    /// # Errors
    /// Original metadata reads can suspend, and corrupt trees or allocation failure abort resolution.
    pub(super) fn commit_changes(&mut self, now: Ext4Timestamp) -> Result<DeltaBatch> {
        let sb = self.volume.superblock;
        if !sb.features().contains(crate::FilesystemFeature::FastCommit)
            || self.inode_updates.len() == 0
            || self.primary.orphan_head.is_some()
            || self.primary.label.is_some()
            || self.primary.mark_error
            || self.retained_node.is_some()
            || !self.xattr_updates.images().is_empty()
            || self.completion_durability == MutationCompletionDurability::HomeCheckpoint
            || self
                .file_writes
                .iter()
                .any(|write| write.persistence == FileDataPersistence::Journaled)
            || (!self.directory_updates.images().is_empty() && self.bindings.is_empty())
        {
            return Ok(DeltaBatch::Full);
        }
        let mut batch = DeltaBatch::empty();
        // A parent image must precede its name changes. Only the timestamps
        // may differ, so the image cannot undo a replayed layout change.
        for record in self.inode_updates.records() {
            let id = record.id();
            if !self.bindings.iter().any(|entry| entry.parent == id) {
                continue;
            }
            if self
                .bindings
                .iter()
                .any(|entry| entry.child == id && entry.change == NamespaceChange::Create)
            {
                return Ok(DeltaBatch::Full);
            }
            let StagedInodeRecord::Live(live) = record else {
                return Ok(DeltaBatch::Full);
            };
            let mut prior = self.volume.read_live_inode_record(id)?;
            if prior.raw().bytes() == live.raw().bytes() {
                continue;
            }
            // The root is a reserved inode. A Linux replay rejects an INODE
            // operand for it, even though a binding can name it as parent.
            if id == InodeId::ROOT {
                return Ok(DeltaBatch::Full);
            }
            prior.touch_contents(now)?;
            if prior.raw().bytes() != live.raw().bytes() {
                return Ok(DeltaBatch::Full);
            }
            batch.inode(id, prefix(live)?)?;
        }
        for binding in &self.bindings {
            if binding.change == NamespaceChange::Create {
                let Some(StagedInodeRecord::Live(inode)) = self.inode_updates.find(binding.child)
                else {
                    return Ok(DeltaBatch::Full);
                };
                // Replay needs the child's kind and generation before inserting the name.
                batch.inode(binding.child, prefix(inode)?)?;
                let created = inode.parse()?;
                if created.kind() == InodeKind::File && created.flags().has_extent_tree() {
                    // The name can be linked only once the new inode has its mapping.
                    let tree = self.extent_updates.load_tree(&mut self.volume, &created)?;
                    mappings(&mut batch, binding.child, &[], tree.extents())?;
                }
            }
            batch.binding(
                binding.change,
                binding.parent,
                binding.child,
                binding.name.bytes(),
            )?;
        }
        for index in 0..self.inode_updates.len() {
            let record = self
                .inode_updates
                .record_at(index)
                .ok_or(Error::InvalidInode)?;
            let id = record.id();
            if sb.is_quota_inode(id) {
                return Ok(DeltaBatch::Full);
            }
            let created = self
                .bindings
                .iter()
                .any(|b| b.child == id && b.change == NamespaceChange::Create);
            let removed = self
                .bindings
                .iter()
                .any(|b| b.child == id && b.change == NamespaceChange::Unlink);
            // UNLINK records the removal of a name. It cannot require every replay
            // engine to free the last reference, its inode bitmap bit and its blocks.
            let StagedInodeRecord::Live(live) = record else {
                return Ok(DeltaBatch::Full);
            };
            let inode = live.parse()?;
            if inode.protection().is_encrypted()
                || inode.protection().is_verity()
                || inode.data_persistence() == FileDataPersistence::Journaled
                || inode.flags().has_inline_data()
                || inode.kind() == InodeKind::Symlink
                || (inode.kind() == InodeKind::Directory && removed)
            {
                return Ok(DeltaBatch::Full);
            }
            let base = if created {
                if live.xattr_block()?.is_some()
                    || live.inline_xattr_region()?.iter().any(|byte| *byte != 0)
                {
                    return Ok(DeltaBatch::Full);
                }
                None
            } else {
                if inode.kind() == InodeKind::Directory {
                    if self.bindings.iter().any(|entry| entry.parent == id)
                        && !self.aliases_unlink(&inode)?
                    {
                        continue;
                    }
                    return Ok(DeltaBatch::Full);
                }
                let prior = self.volume.read_live_inode_record(id)?;
                let before = prior.parse()?;
                if before.flags() != inode.flags()
                    || before.kind() != inode.kind()
                    || prior.raw().generation()? != live.raw().generation()?
                    || prior.xattr_block()? != live.xattr_block()?
                    || prior.inline_xattr_region()? != live.inline_xattr_region()?
                {
                    return Ok(DeltaBatch::Full);
                }
                Some(before)
            };
            if inode.kind() == InodeKind::File {
                if !inode.flags().has_extent_tree() {
                    return Ok(DeltaBatch::Full);
                }
                if let Some(before) = base
                    && (before.storage() != inode.storage()
                        || !self.extent_updates.images().is_empty())
                {
                    let context = self.volume.extent_tree_context(&before);
                    let prior = MutableExtentTree::load_inode_tree(
                        before.extent_root()?,
                        sb.block_size(),
                        &mut self.volume.device,
                        context,
                    )?;
                    let next = self.extent_updates.load_tree(&mut self.volume, &inode)?;
                    mappings(&mut batch, id, prior.extents(), next.extents())?;
                }
            }
            batch.inode(id, prefix(live)?)?;
        }
        Ok(batch)
    }
}

/// # Errors
/// Returns an invalid extra-inode boundary before any partial record can be logged.
fn prefix(inode: &LiveInodeRecord) -> Result<&[u8]> {
    let raw = inode.raw();
    raw.bytes()
        .get(..raw.inline_xattr_offset()?)
        .ok_or(Error::InvalidInode)
}

/// Compare sorted logical runs, splitting only where coverage or initialization changes.
/// # Errors
/// Returns unrepresentable extent coordinates or fallible record growth.
fn mappings(
    batch: &mut DeltaBatch,
    id: InodeId,
    before: &[Extent],
    after: &[Extent],
) -> Result<()> {
    let mut old = before.iter().copied();
    let mut new = after.iter().copied();
    let mut left = old.next();
    let mut right = new.next();
    while let Some(first) = left.or(right) {
        let start = |extent: Extent| extent.logical_start().as_u64();
        let at = left
            .map_or(start(first), start)
            .min(right.map_or(start(first), start));
        let boundary = |extent: Extent| {
            if start(extent) == at {
                extent.end_logical()
            } else {
                start(extent)
            }
        };
        let end = left
            .map_or(u64::MAX, boundary)
            .min(right.map_or(u64::MAX, boundary));
        let take = |run: &mut Option<Extent>,
                    source: &mut core::iter::Copied<core::slice::Iter<'_, Extent>>|
         -> Result<Option<Extent>> {
            let Some(extent) = run.filter(|e| start(*e) == at) else {
                return Ok(None);
            };
            let part = extent.subrange(at, end)?;
            *run = if end == extent.end_logical() {
                source.next()
            } else {
                Some(extent.subrange(end, extent.end_logical())?)
            };
            Ok(Some(part))
        };
        let prior = take(&mut left, &mut old)?;
        let successor = take(&mut right, &mut new)?;
        if prior != successor {
            if let Some(extent) = successor {
                batch.assign(id, extent)?;
            } else if let Some(extent) = prior {
                batch.remove(id, extent)?;
            }
        }
    }
    Ok(())
}
