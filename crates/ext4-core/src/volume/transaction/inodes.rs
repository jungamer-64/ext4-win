//! Exclusive ownership of inode postimages within a restartable mutation pass.

use crate::disk_format::inode::InodeId;
use crate::error::{Error, Result};
use crate::memory::FallibleVec;
use crate::volume::inode_record::{
    DeletedInodeRecord, LiveInodeRecord, SpecialInodeRecord, StagedInodeRecord,
};
use alloc::vec::Vec;

use crate::volume::inode_record::AttributeInodeRecord;

/// Insertion-ordered postimages with one slot per inode, including retired inode identities.
#[derive(Debug, Default)]
pub(super) struct StagedInodes {
    /// The stable ordinal is private. Only this owner can issue edits or retire a record.
    records: Vec<InodeStage>,
}

/// An edit keeps the prior record visible to policy and allocation reads until the successor lands.
#[derive(Debug)]
struct InodeStage {
    /// Most recent accepted inode image.
    record: StagedInodeRecord,
    /// Edit registration is owned by the same slot as its predecessor.
    admission: InodeEditAdmission,
}

/// At most one working copy can produce a successor to a staged predecessor.
#[derive(Debug)]
enum InodeEditAdmission {
    /// The staged image is available for editing or serialization.
    Available,
    /// Only the issued edit can replace the staged image.
    Editing,
}

/// Unique edit of one record in this pass. Failure abandons the pass and its unfinished edits.
#[derive(Debug)]
#[must_use = "finish the inode edit before resolving the mutation"]
pub(super) struct InodeEdit {
    /// Stable private position in the originating pass.
    position: usize,
    /// Identity the successor must preserve.
    id: InodeId,
}

impl StagedInodes {
    /// Finds the staged predecessor by inode identity.
    pub(super) fn find(&self, id: InodeId) -> Option<&StagedInodeRecord> {
        self.records
            .iter()
            .map(|slot| &slot.record)
            .find(|record| record.id() == id)
    }

    /// Number of staged records, including records that retired in this pass.
    pub(super) fn len(&self) -> usize {
        self.records.len()
    }

    /// Borrows a record by enumeration order without granting edit authority.
    pub(super) fn record_at(&self, position: usize) -> Option<&StagedInodeRecord> {
        self.records.get(position).map(|slot| &slot.record)
    }

    /// Borrows records in insertion order without changing their edit admission.
    pub(super) fn records(&self) -> impl Iterator<Item = &StagedInodeRecord> {
        self.records.iter().map(|slot| &slot.record)
    }

    /// Iterates postimages for serialization once no private edit remains.
    /// # Errors
    /// Rejects finalization with an outstanding inode edit.
    pub(super) fn resolved(&self) -> Result<impl Iterator<Item = &StagedInodeRecord>> {
        if self
            .records
            .iter()
            .any(|entry| matches!(entry.admission, InodeEditAdmission::Editing))
        {
            return Err(Error::InvalidInode);
        }
        Ok(self.records())
    }

    /// Registers a new staged identity, including initial orphan recovery records.
    /// # Errors
    /// Rejects an existing identity or fallible vector growth.
    pub(super) fn insert(&mut self, record: StagedInodeRecord) -> Result<()> {
        if self.find(record.id()).is_some() {
            return Err(Error::InvalidInode);
        }
        self.records.try_push(InodeStage {
            record,
            admission: InodeEditAdmission::Available,
        })
    }

    /// Starts a live edit while keeping its predecessor available for independent reads.
    /// # Errors
    /// Rejects an absent, non-live or already edited identity and propagates allocation failure.
    pub(super) fn edit_live(&mut self, id: InodeId) -> Result<(InodeEdit, LiveInodeRecord)> {
        let (position, slot) = self
            .records
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.record.id() == id)
            .ok_or(Error::InvalidInode)?;
        if !matches!(slot.admission, InodeEditAdmission::Available) {
            return Err(Error::InvalidInode);
        }
        let working = slot.record.clone_live()?;
        slot.admission = InodeEditAdmission::Editing;
        Ok((InodeEdit { position, id }, working))
    }

    /// Starts an edit of a staged pipe, socket or device node, which only log replay stages.
    /// # Errors
    /// Rejects an absent identity, another role or an already edited record, and propagates
    /// allocation failure.
    pub(super) fn edit_special(&mut self, id: InodeId) -> Result<(InodeEdit, SpecialInodeRecord)> {
        let (position, slot) = self
            .records
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.record.id() == id)
            .ok_or(Error::InvalidInode)?;
        let (StagedInodeRecord::Special(record), InodeEditAdmission::Available) =
            (&slot.record, &slot.admission)
        else {
            return Err(Error::InvalidInode);
        };
        let working = record.try_clone()?;
        slot.admission = InodeEditAdmission::Editing;
        Ok((InodeEdit { position, id }, working))
    }

    /// Each subsequent transfer window starts from the previous window's accepted image.
    /// # Errors
    /// Rejects a different allocation, non-orphan predecessor or overlapping edit.
    pub(super) fn edit_retained(
        &mut self,
        owner: &super::RetainedNode,
    ) -> Result<(InodeEdit, LiveInodeRecord)> {
        let id = owner.node().inode();
        let (position, slot) = self
            .records
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.record.id() == id)
            .ok_or(Error::InvalidInode)?;
        let StagedInodeRecord::Recovering(
            crate::volume::inode_record::RecoverableOrphanInode::Unlinked(raw),
        ) = &slot.record
        else {
            return Err(Error::InvalidInode);
        };
        if !matches!(slot.admission, InodeEditAdmission::Available)
            || !owner
                .origin()
                .matches_allocation(owner.node(), raw.generation()?)
        {
            return Err(Error::InvalidInode);
        }
        let working = LiveInodeRecord::retained(raw.try_clone_record()?)?;
        slot.admission = InodeEditAdmission::Editing;
        Ok((InodeEdit { position, id }, working))
    }

    /// Accepts the linked successor or its terminal retirement.
    /// # Errors
    /// Rejects a successor of a different identity or a token without its active predecessor.
    pub(super) fn finish_edit(
        &mut self,
        edit: InodeEdit,
        successor: StagedInodeRecord,
    ) -> Result<()> {
        if !matches!(
            successor,
            StagedInodeRecord::Live(_)
                | StagedInodeRecord::Special(_)
                | StagedInodeRecord::Deleted(_)
        ) {
            return Err(Error::InvalidInode);
        }
        self.finish_checked_edit(edit, successor)
    }

    /// Finishes a final-link retain transition, never a linked recovery truncation.
    /// # Errors
    /// Rejects a linked recovery inode or an incompatible edit identity.
    pub(super) fn finish_retained_edit(
        &mut self,
        edit: InodeEdit,
        record: crate::volume::inode_record::RecoverableOrphanInode,
    ) -> Result<()> {
        if !matches!(
            record,
            crate::volume::inode_record::RecoverableOrphanInode::Unlinked(_)
        ) {
            return Err(Error::InvalidInode);
        }
        self.finish_checked_edit(edit, StagedInodeRecord::Recovering(record))
    }

    /// Completes an edit whose caller has established the allowed successor category.
    /// # Errors
    /// Rejects a token that does not name the successor and an active staged record.
    fn finish_checked_edit(&mut self, edit: InodeEdit, successor: StagedInodeRecord) -> Result<()> {
        let slot = self
            .records
            .get_mut(edit.position)
            .ok_or(Error::InvalidInode)?;
        if edit.id != successor.id()
            || slot.record.id() != edit.id
            || !matches!(slot.admission, InodeEditAdmission::Editing)
        {
            return Err(Error::InvalidInode);
        }
        slot.record = successor;
        slot.admission = InodeEditAdmission::Available;
        Ok(())
    }

    /// Updates the separate attribute-value inode role.
    /// # Errors
    /// Rejects another staged role or allocation failure.
    pub(super) fn update_attribute(&mut self, record: AttributeInodeRecord) -> Result<()> {
        self.attribute_successor(record.into())
    }

    /// Retires an attribute-value inode after its last reference was removed.
    /// # Errors
    /// Rejects another staged role or allocation failure.
    pub(super) fn retire_attribute(&mut self, record: DeletedInodeRecord) -> Result<()> {
        self.attribute_successor(record.into())
    }

    /// Replaces an attribute record or records its first update.
    /// # Errors
    /// Returns an inode-role conflict or fallible vector growth.
    fn attribute_successor(&mut self, record: StagedInodeRecord) -> Result<()> {
        if let Some(slot) = self
            .records
            .iter_mut()
            .find(|slot| slot.record.id() == record.id())
        {
            if !matches!(slot.record, StagedInodeRecord::Attribute(_))
                || !matches!(slot.admission, InodeEditAdmission::Available)
            {
                return Err(Error::InvalidXattr);
            }
            slot.record = record;
            Ok(())
        } else {
            self.records.try_push(InodeStage {
                record,
                admission: InodeEditAdmission::Available,
            })
        }
    }
}
