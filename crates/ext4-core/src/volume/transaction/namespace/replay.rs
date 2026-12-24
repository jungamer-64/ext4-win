//! Reconcile logged namespace postconditions with staged directory images.

use super::*;

/// A logged binding supplies a postcondition; link-count arithmetic is not part of leaf editing.
enum LoggedBinding<'a> {
    /// The exact recorded spelling and inode must be present after replay.
    Present(RawDirectoryEntry),
    /// Only a binding to the recorded inode may be removed.
    AbsentIf {
        /// A replacement inode with the same name must remain untouched.
        inode: InodeId,
        /// Interpretation belongs to the admitted parent, not a global comparison policy.
        name: &'a Ext4Name,
    },
}
/// A prospective insertion is retained until every hash-collision leaf has been searched.
enum LoggedLeafResult {
    /// The existing binding already meets its postcondition or belongs to a different unlink target.
    FoundUnchanged,
    /// An observed binding was replaced or removed in this private block image.
    FoundChanged,
    /// A replacement removed the old binding but needs another leaf or layout growth.
    FoundRemoved,
    /// No equivalent name exists here; this private block can hold a future insertion.
    VacantInserted,
    /// This leaf lacks the binding and cannot supply an insertion image.
    Vacant,
}
impl LoggedBinding<'_> {
    /// Borrows the recorded component under the parent's actual plaintext comparison contract.
    fn name(&self) -> &Ext4Name {
        match self {
            Self::Present(entry) => entry.name(),
            Self::AbsentIf { name, .. } => name,
        }
    }
    /// Enforces an observed binding without changing any inode or accounting state.
    /// # Errors
    /// Rejects malformed directory data, normalization failure or an unrepresentable replacement.
    fn apply(
        &self,
        block: &mut DirectoryBlock,
        names: crate::disk_format::name::NameSemantics,
    ) -> Result<LoggedLeafResult> {
        let entries = block.entries()?;
        self.apply_entries(block, names, entries)
    }

    /// Edits the same leaf image whose complete entries the caller already owns.
    /// # Errors
    /// Returns comparison, leaf mutation or serialization failure.
    fn apply_entries(
        &self,
        block: &mut DirectoryBlock,
        names: crate::disk_format::name::NameSemantics,
        entries: Vec<RawDirectoryEntry>,
    ) -> Result<LoggedLeafResult> {
        for existing in entries {
            if !names.equivalent(existing.name(), self.name())? {
                continue;
            }
            match self {
                Self::Present(wanted) => {
                    if existing.inode() == wanted.inode()
                        && existing.name() == wanted.name()
                        && existing.kind() == wanted.kind()
                    {
                        return Ok(LoggedLeafResult::FoundUnchanged);
                    }
                    block
                        .remove(existing.name())?
                        .ok_or(Error::InvalidDirectoryEntry)?;
                    if !block.insert(wanted)? {
                        return Ok(LoggedLeafResult::FoundRemoved);
                    }
                }
                Self::AbsentIf { inode, .. } => {
                    if existing.inode() != *inode {
                        return Ok(LoggedLeafResult::FoundUnchanged);
                    }
                    block
                        .remove(existing.name())?
                        .ok_or(Error::InvalidDirectoryEntry)?;
                }
            }
            return Ok(LoggedLeafResult::FoundChanged);
        }
        match self {
            Self::Present(entry) if block.insert(entry)? => Ok(LoggedLeafResult::VacantInserted),
            _ => Ok(LoggedLeafResult::Vacant),
        }
    }
    /// Searches both resident regions before inserting, so a later-region binding cannot duplicate.
    /// NoSpace leaves only temporary region copies changed; the caller can convert the original body.
    /// # Errors
    /// Returns malformed entries, comparison failures or insufficient combined region capacity.
    fn apply_inline(
        &self,
        first: &mut DirectoryBlock,
        second: &mut DirectoryBlock,
        names: crate::disk_format::name::NameSemantics,
    ) -> Result<()> {
        let contains = |block: &DirectoryBlock| -> Result<bool> {
            for entry in block.entries()? {
                if names.equivalent(entry.name(), self.name())? {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        let observed = if contains(first)? {
            Some(self.apply(first, names)?)
        } else if contains(second)? {
            Some(self.apply(second, names)?)
        } else {
            None
        };
        match observed {
            Some(LoggedLeafResult::FoundUnchanged | LoggedLeafResult::FoundChanged) => {
                return Ok(());
            }
            Some(LoggedLeafResult::FoundRemoved) | None => {}
            Some(LoggedLeafResult::Vacant | LoggedLeafResult::VacantInserted) => {
                return Err(Error::InvalidDirectoryEntry);
            }
        }
        match self {
            Self::AbsentIf { .. } => Ok(()),
            Self::Present(entry) if first.insert(entry)? || second.insert(entry)? => Ok(()),
            Self::Present(_) => Err(Error::NoSpace),
        }
    }
}

impl MetadataMutation<'_, '_> {
    /// Replays plaintext bindings using staged leaves and final inode counts.
    /// # Errors
    /// Rejects encrypted parents, directory hard links, or malformed routes and identities.
    pub(in crate::volume::transaction) fn replay_directory_binding(
        &mut self,
        parent: InodeId,
        target: InodeId,
        name: &Ext4Name,
        change: crate::disk_format::journal::fast_commit::NamespaceChange,
    ) -> Result<()> {
        use crate::disk_format::journal::fast_commit::NamespaceChange;
        reject_reserved_directory_name(name)?;
        self.volume.superblock.require_namespace_inode(parent)?;
        self.volume.superblock.require_namespace_inode(target)?;
        if self.replay_inode_bit(parent)? == BitmapBitState::Free {
            return if change == NamespaceChange::Unlink {
                Ok(())
            } else {
                Err(Error::UnsupportedJournal)
            };
        }
        let mut parent = self.inode_for_policy(parent)?;
        if parent.kind() != InodeKind::Directory || parent.protection().is_encrypted() {
            return Err(Error::UnsupportedJournal);
        }
        let binding = match change {
            NamespaceChange::Create | NamespaceChange::Link => {
                let child = self.inode_for_policy(target)?;
                if child.kind() == InodeKind::Directory && change == NamespaceChange::Link {
                    return Err(Error::UnsupportedJournal);
                }
                LoggedBinding::Present(RawDirectoryEntry::new(
                    target,
                    name,
                    directory_entry_kind(child.kind()),
                )?)
            }
            NamespaceChange::Unlink => LoggedBinding::AbsentIf {
                inode: target,
                name,
            },
        };
        if parent.flags().has_inline_data() {
            let (edit, mut raw) = self.edit_live_inode(parent.id())?;
            let names = self.volume.superblock.name_semantics(&parent)?;
            if self
                .edit_inline_directory(&mut raw, |_, first, second| {
                    binding.apply_inline(first, second, names)
                })?
                .is_some()
            {
                return self.inode_updates.finish_edit(edit, raw.into());
            }
            let mut attributes = self.xattr_set_for_raw_inode(&raw)?;
            self.convert_inline_data(&mut raw, &mut attributes)?;
            self.store_xattr_set(&mut raw, attributes, None)?;
            parent = raw.parse()?;
            self.inode_updates.finish_edit(edit, raw.into())?;
        }
        let names = self.volume.superblock.name_semantics(&parent)?;
        let tree = self.mutable_extent_tree(&parent)?;
        if tree.contains_uninitialized() {
            return Err(Error::InvalidDirectoryEntry);
        }
        let mut insertion = None;
        match parent.directory_storage_kind()? {
            DirectoryStorageKind::Linear => {
                let count = round_up_div(
                    parent.size().bytes(),
                    u64::from(self.volume.superblock.block_size().bytes()),
                )?;
                for logical in 0..count {
                    let (physical, mut block) = self.read_mutation_directory_block(
                        &parent,
                        &tree,
                        LogicalBlock::try_from(logical)?,
                    )?;
                    match binding.apply(&mut block, names)? {
                        LoggedLeafResult::FoundUnchanged => return Ok(()),
                        LoggedLeafResult::FoundChanged => {
                            return self.directory_updates.stage(physical, block.into_bytes());
                        }
                        LoggedLeafResult::FoundRemoved => {
                            self.directory_updates.stage(physical, block.into_bytes())?;
                            return self.finish_logged_binding(parent.id(), binding);
                        }
                        LoggedLeafResult::VacantInserted if insertion.is_none() => {
                            insertion = Some((physical, block))
                        }
                        LoggedLeafResult::Vacant | LoggedLeafResult::VacantInserted => {}
                    }
                }
            }
            DirectoryStorageKind::HTree => {
                let query = DirectoryLookup::Name(binding.name());
                let mut context = self.mutation_htree_context(
                    &parent,
                    &tree,
                    HtreePathTarget::Query(query),
                    drop,
                )?;
                let major = context.initial_major;
                loop {
                    let logical = context.path.leaf()?;
                    let (physical, mut block) =
                        self.read_mutation_directory_block(&parent, &tree, logical)?;
                    let range = context.path.hash_range()?;
                    let entries = block.entries()?;
                    range.validate_leaf(&entries, context.hash, names)?;
                    match binding.apply_entries(&mut block, names, entries)? {
                        LoggedLeafResult::FoundUnchanged => return Ok(()),
                        LoggedLeafResult::FoundChanged => {
                            return self.directory_updates.stage(physical, block.into_bytes());
                        }
                        LoggedLeafResult::FoundRemoved => {
                            self.directory_updates.stage(physical, block.into_bytes())?;
                            return self.finish_logged_binding(parent.id(), binding);
                        }
                        LoggedLeafResult::VacantInserted if insertion.is_none() => {
                            insertion = Some((physical, block))
                        }
                        LoggedLeafResult::Vacant | LoggedLeafResult::VacantInserted => {}
                    }
                    if !self.advance_mutation_htree_path(&parent, &tree, &mut context.path)?
                        || context.path.boundary()? & !1 != major
                    {
                        break;
                    }
                }
            }
        }
        if let Some((physical, block)) = insertion {
            self.directory_updates.stage(physical, block.into_bytes())
        } else {
            self.finish_logged_binding(parent.id(), binding)
        }
    }

    /// Establishes mandatory directory entries before a fresh inode can enter namespace staging.
    /// # Errors
    /// Returns allocation, coordinate or directory checksum/serialization failure.
    pub(in crate::volume::transaction) fn initialize_delta_directory(
        &mut self,
        raw: &mut LiveInodeRecord,
        tree: &mut MutableExtentTree,
        parent: InodeId,
    ) -> Result<()> {
        if raw.parse()?.flags().has_inline_data() {
            self.edit_inline_directory(raw, |dot_parent, first, second| {
                *dot_parent = parent;
                first.initialize_free_space()?;
                if !second.bytes().is_empty() {
                    second.initialize_free_space()?;
                }
                Ok(())
            })?
            .ok_or(Error::NoSpace)?;
            return Ok(());
        }
        let logical = LogicalBlock::from_u32(0);
        let physical = self.allocate_extent_block(tree, logical, 1)?;
        tree.insert_or_extend_initialized(logical, physical)?;
        let inode = raw.parse()?;
        let mut block = DirectoryBlock::empty(
            usize::try_from(self.volume.superblock.block_size().bytes())
                .map_err(|_| Error::ArithmeticOverflow)?,
            self.volume.directory_checksum(&inode),
            DirectoryEntryEncoding::for_inode(&inode),
        )?;
        block.initialize_dot_entries(raw.id(), parent)?;
        self.directory_updates.stage(physical, block.into_bytes())
    }

    /// A searched, absent name can require layout growth while preserving recorded inode timestamps.
    /// # Errors
    /// Returns allocation, layout or inode staging failure before persistence.
    fn finish_logged_binding(&mut self, parent: InodeId, binding: LoggedBinding<'_>) -> Result<()> {
        match binding {
            LoggedBinding::AbsentIf { .. } => Ok(()),
            LoggedBinding::Present(entry) => {
                let (edit, mut raw) = self.edit_live_inode(parent)?;
                self.insert_encoded_directory_entry(&mut raw, entry)?;
                self.inode_updates.finish_edit(edit, raw.into())
            }
        }
    }
}
