//! Quota charges and ledger postimages owned by an ordinary metadata transaction.

use crate::disk::block::ByteOffset;
#[cfg(test)]
use crate::disk::endian::DiskOffset;
#[cfg(test)]
use crate::disk::endian::put_le_u32;
use crate::disk_format::extent::{BlockMapping, LogicalBlock, MutableExtentTree};
use crate::disk_format::inode::{Ext4Owner, Ext4Timestamp, FileDataPersistence, FileSize, InodeId};
use crate::disk_format::xattr as xattr_storage;
use crate::error::{Error, Result};
use crate::memory;
use crate::memory::FallibleVec;
use crate::volume::inode_record::{RawInodeRecord, StagedInodeRecord};
use crate::volume::view::EpochReadView;
use alloc::vec::Vec;

use super::*;
mod ledger;
use crate::disk_format::quota::{
    Crossings, QUOTA_PAGE_BYTES, QuotaDelta, QuotaHeader, QuotaPage, QuotaRecordEdit,
};
use crate::volume::quota::QuotaStream;
use crate::{
    Ext4ProjectId, QuotaBytes, QuotaEdit, QuotaGrace, QuotaInodes, QuotaKind, QuotaSubject,
};
use ledger::QuotaFileEdit;

impl<'storage> MutationResolvePass<'storage, '_, '_> {
    /// Collects provisional events for this pass only. Discard them on suspension
    /// or restart. Publish crossings only with the committed mutation and a
    /// denial only with a terminal quota rejection.
    pub fn observe_user_quota(&mut self, observer: &'storage mut dyn FnMut(crate::UserQuotaEvent)) {
        self.mutation.user_observer = Some(observer);
    }

    /// Binds the caller's user-ledger policy to this pass. Supply the same snapshot
    /// on each resumed pass so a single request cannot observe multiple defaults.
    #[must_use]
    pub fn with_user_quota_policy(mut self, policy: crate::QuotaPolicy) -> Self {
        self.mutation.user_quota = policy;
        self
    }

    /// Changes one subject's policy without altering its usage. An explicitly lowered limit
    /// can be smaller than current usage. Edits apply in call order after the transaction's
    /// own charges.
    /// # Errors
    /// Returns an unsupported feature for a missing ledger or a failure to retain the update.
    pub fn edit_quota(&mut self, subject: QuotaSubject, edit: QuotaEdit) -> Result<()> {
        self.edit(|pass| {
            pass.mutation.require_quota_ledger(subject.kind())?;
            pass.mutation.quota_edits.try_push((subject, edit))
        })
    }

    /// Replaces the grace periods of one accounting domain. Deadlines already started keep
    /// their value.
    /// # Errors
    /// Returns an unsupported feature for a missing ledger or a failure to retain the update.
    pub fn set_quota_grace(&mut self, kind: QuotaKind, grace: QuotaGrace) -> Result<()> {
        self.edit(|pass| {
            pass.mutation.require_quota_ledger(kind)?;
            pass.mutation.quota_graces.try_push((kind, grace))
        })
    }
}

/// Charge belonging to one namespace inode, including its shared attribute references.
struct InodeCharge {
    /// Identity in the user and group ledgers.
    owner: Ext4Owner,
    /// Identity in the project ledger.
    project: Ext4ProjectId,
    /// Charged allocation and inode units.
    usage: (QuotaBytes, QuotaInodes),
}

impl InodeCharge {
    /// Projects the inode owner into the specified accounting domain.
    const fn subject(&self, kind: QuotaKind) -> QuotaSubject {
        match kind {
            QuotaKind::User => QuotaSubject::User(self.owner.uid()),
            QuotaKind::Group => QuotaSubject::Group(self.owner.gid()),
            QuotaKind::Project => QuotaSubject::Project(self.project),
        }
    }
}

/// Changes for one domain, grouped by the ext4 radix key.
#[derive(Default)]
struct DomainChanges(Vec<(u32, QuotaDelta)>);

impl DomainChanges {
    /// Folds all inode contributions to a subject before the limit check.
    /// # Errors
    /// Returns counter overflow or fallible growth of the local change set.
    fn add(&mut self, subject: QuotaSubject, delta: QuotaDelta) -> Result<()> {
        if delta.is_zero() {
            return Ok(());
        }
        let key = subject.id();
        if let Some((_, current)) = self.0.iter_mut().find(|(id, _)| *id == key) {
            *current = current.combine(delta)?;
        } else {
            self.0.try_push((key, delta))?;
        }
        Ok(())
    }

    /// Applies one inode's changes, charging the destination for its full ownership on transfer.
    /// # Errors
    /// Returns arithmetic overflow or inability to stage a subject's change.
    fn transition(
        &mut self,
        kind: QuotaKind,
        before: Option<&InodeCharge>,
        after: Option<&InodeCharge>,
    ) -> Result<()> {
        const ZERO: (QuotaBytes, QuotaInodes) =
            (QuotaBytes::from_bytes(0), QuotaInodes::from_count(0));
        if let (Some(before), Some(after)) = (before, after)
            && before.subject(kind) == after.subject(kind)
        {
            return self.add(
                after.subject(kind),
                QuotaDelta::between(before.usage, after.usage),
            );
        }
        if let Some(before) = before {
            self.add(
                before.subject(kind),
                QuotaDelta::between(before.usage, ZERO),
            )?;
        }
        if let Some(after) = after {
            self.add(after.subject(kind), QuotaDelta::between(ZERO, after.usage))?;
        }
        Ok(())
    }
}

impl MetadataMutation<'_, '_> {
    /// # Errors
    /// Rejects an accounting domain without an internal ledger.
    fn require_quota_ledger(&self, kind: QuotaKind) -> Result<()> {
        self.volume
            .superblock
            .quota_inode(kind)
            .map(|_| ())
            .ok_or(Error::UnsupportedWriteFeature)
    }

    /// Stages the release for one partial or terminal orphan batch.
    /// # Errors
    /// An absent or undersized charge makes the recovery update invalid.
    pub(super) fn stage_orphan_quota_release(
        &mut self,
        owner: Ext4Owner,
        project: Ext4ProjectId,
        space: QuotaBytes,
        inodes: QuotaInodes,
    ) -> Result<()> {
        let charge = InodeCharge {
            owner,
            project,
            usage: (space, inodes),
        };
        let delta = QuotaDelta::between(
            charge.usage,
            (QuotaBytes::from_bytes(0), QuotaInodes::from_count(0)),
        );
        if delta.is_zero() {
            return Ok(());
        }
        for kind in [QuotaKind::User, QuotaKind::Group, QuotaKind::Project] {
            if let Some(id) = self.volume.superblock.quota_inode(kind) {
                let mut ledger = QuotaFileEdit::open(&mut self.volume, id, kind)?;
                ledger.edit(
                    &mut self.volume,
                    charge.subject(kind).id(),
                    QuotaRecordEdit::Usage(delta, crate::QuotaPolicy::default()),
                    0,
                )?;
                ledger.stage(self, id)?;
            }
        }
        Ok(())
    }

    /// Derives owner transitions from the committed and staged inode records.
    /// # Errors
    /// Returns quota admission, malformed predecessor or staged metadata, and allocation errors.
    #[inline(never)]
    pub(super) fn stage_quota_usage(&mut self, now: Ext4Timestamp) -> Result<()> {
        let superblock = self.volume.superblock;
        if !superblock.has_internal_quotas() {
            return Ok(());
        }
        let mut changes = [
            (QuotaKind::User, DomainChanges::default()),
            (QuotaKind::Group, DomainChanges::default()),
            (QuotaKind::Project, DomainChanges::default()),
        ];
        for position in 0..self.inode_updates.len() {
            let staged = self
                .inode_updates
                .record_at(position)
                .ok_or(Error::InvalidInode)?;
            let id = staged.id();
            if superblock.is_quota_inode(id) {
                continue;
            }
            let after = match staged {
                StagedInodeRecord::Live(raw) => Some(InodeCharge::read(
                    raw.raw(),
                    &mut self.volume,
                    &self.xattr_updates,
                )?),
                StagedInodeRecord::Special(record) => Some(InodeCharge::read(
                    record.raw(),
                    &mut self.volume,
                    &self.xattr_updates,
                )?),
                StagedInodeRecord::Deleted(_) => None,
                StagedInodeRecord::Recovering(record) => Some(InodeCharge::read(
                    record.raw(),
                    &mut self.volume,
                    &self.xattr_updates,
                )?),
                StagedInodeRecord::ChainLink(_) | StagedInodeRecord::Attribute(_) => continue,
            };
            let predecessor = self.volume.read_allocated_inode_record(id)?;
            let before = match predecessor {
                Some(raw) if !raw.flags()?.is_attribute_value() => Some(InodeCharge::read(
                    &raw,
                    &mut self.volume,
                    &StagedBlocks::default(),
                )?),
                _ => None,
            };
            for (kind, ledger) in &mut changes {
                if superblock.quota_inode(*kind).is_some() {
                    ledger.transition(*kind, before.as_ref(), after.as_ref())?;
                }
            }
        }
        let now = u64::try_from(now.seconds()).unwrap_or(0);
        let edits = core::mem::take(&mut self.quota_edits);
        let graces = core::mem::take(&mut self.quota_graces);
        for (kind, changes) in changes {
            let Some(id) = superblock.quota_inode(kind) else {
                continue;
            };
            let mut subjects = changes
                .0
                .into_iter()
                .filter(|(_, delta)| !delta.is_zero())
                .peekable();
            let mut policies = edits
                .iter()
                .filter(|(subject, _)| subject.kind() == kind)
                .peekable();
            let grace = graces
                .iter()
                .rev()
                .find_map(|(domain, grace)| (*domain == kind).then_some(*grace));
            if subjects.peek().is_none() && policies.peek().is_none() && grace.is_none() {
                continue;
            }
            let mut ledger = QuotaFileEdit::open(&mut self.volume, id, kind)?;
            if let Some(grace) = grace {
                ledger.set_grace(grace);
            }
            let policy = match kind {
                QuotaKind::User => self.user_quota,
                QuotaKind::Group | QuotaKind::Project => crate::QuotaPolicy::default(),
            };
            for (key, delta) in subjects {
                let charge = ledger.edit(
                    &mut self.volume,
                    key,
                    QuotaRecordEdit::Usage(delta, policy),
                    now,
                );
                if kind == QuotaKind::User
                    && let Some(observe) = &mut self.user_observer
                {
                    let uid = crate::Ext4Uid::from_u32(key);
                    match charge {
                        Ok(crossings) => {
                            if crossings.soft {
                                observe(crate::UserQuotaEvent::Threshold(uid));
                            }
                            if crossings.hard {
                                observe(crate::UserQuotaEvent::Limit(uid));
                            }
                        }
                        Err(Error::DiskQuotaExceeded) => {
                            observe(crate::UserQuotaEvent::Denied(uid))
                        }
                        Err(_) => {}
                    }
                }
                charge?;
            }
            for (subject, edit) in policies {
                ledger.edit(
                    &mut self.volume,
                    subject.id(),
                    QuotaRecordEdit::Policy(*edit),
                    now,
                )?;
            }
            ledger.stage(self, id)?;
        }
        Ok(())
    }
}

impl InodeCharge {
    /// Reads the physical byte charge and any per-reference EA inode charges.
    /// # Errors
    /// Returns malformed ownership, inode or attribute metadata and suspended storage reads.
    fn read(
        raw: &RawInodeRecord<Vec<u8>>,
        volume: &mut EpochReadView<'_, '_>,
        xattrs: &StagedBlocks,
    ) -> Result<Self> {
        let superblock = volume.superblock;
        let inode =
            crate::disk_format::inode::InodeData::parse(raw.id(), raw.bytes(), raw.encoding)?;
        let mut inodes = 1_usize;
        if superblock.attribute_value_storage() == xattr_storage::AttributeValueStorage::Inodes {
            let body = xattr_storage::parse_inline_xattrs(raw.inline_xattr_region()?)?;
            inodes = inodes.saturating_add(body.attribute_references().count());
            if let Some(block) = raw.xattr_block()? {
                let references = super::xattr::with_xattr_image(volume, xattrs, block, |bytes| {
                    Ok(
                        xattr_storage::parse_external_xattr_block(bytes, block, &superblock)?
                            .attribute_references()
                            .count(),
                    )
                })?;
                inodes = inodes.saturating_add(references);
            }
        }
        Ok(InodeCharge {
            owner: Ext4Owner::from_disk(raw.bytes())?,
            project: raw.project_id()?,
            usage: (
                QuotaBytes::from_bytes(inode.allocation_size().bytes()),
                QuotaInodes::from_count(
                    u64::try_from(inodes).map_err(|_| Error::ArithmeticOverflow)?,
                ),
            ),
        })
    }
}
