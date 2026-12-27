//! Reactor-owned namespace links. Location, deletion, delete sharing and active opens have one
//! authority.
//!
//! Stable slots retain handles and commit publications. Coalescence redirects a source slot
//! to the surviving link, including existing handles. Native callbacks never access this table.
//! Pending removal survives zero handle references until cleanup establishes its outcome.

use ext4_shared::Shared;

use super::{
    DeleteSharing, DriverError, DriverResult, DriverVec, FileCleanupDisposition, FileDeleteTarget,
    KernelFileObject, KernelWideInconsistency, OpenedLocation, PendingFileDeletion,
};
use core::{
    cell::{Cell, Ref, RefCell, RefMut},
    ptr::NonNull,
};
use ext4_core::DirectoryNodeId;
use wdk_sys::LINK_SHARE_ACCESS;

/// One inode's selected links, allocated on its first namespace handle.
pub(super) struct OpenedLocations {
    /// Slot ownership survives its final handle while deletion is still pending.
    table: Option<Shared<RefCell<LinkTable>>>,
}
/// Slots are reused only after references and deletion obligations retire.
#[derive(Debug)]
struct LinkTable {
    /// Redirects own one reference to their destination.
    slots: DriverVec<Option<LinkSlot>>,
}
/// Zero references are retained only while an accepted deletion still needs an outcome.
#[derive(Debug)]
struct LinkSlot {
    /// Handles, publications and incoming redirects retaining this slot.
    references: u32,
    /// A namespace authority or its surviving destination.
    identity: LinkIdentity,
}
/// Namespace authority survives coalescence through a retained acyclic redirect.
#[derive(Debug)]
enum LinkIdentity {
    /// Sole authority for one current namespace link.
    Link(OpenedLink),
    /// A coalesced source retains its surviving slot.
    Redirect(usize),
}
/// Active handles and deletion share the same committed namespace identity.
#[derive(Debug)]
struct OpenedLink {
    /// Committed parent and spelling.
    location: OpenedLocation,
    /// Handle opens not yet consumed by cleanup or rollback.
    active_handles: u32,
    /// Native delete-sharing constraints of the opens that selected this link.
    sharing: LINK_SHARE_ACCESS,
    /// Admission and removal ownership for this link.
    deletion: LinkDeletion,
}
impl OpenedLink {
    /// Selects the delete-sharing participation fixed by how this identity was opened. A file
    /// reference never acquires a directory entry, because renaming through it is refused.
    fn delete_sharing(&mut self) -> DeleteSharing<'_> {
        match self.location {
            OpenedLocation::Root | OpenedLocation::DirectoryEntry { .. } => {
                DeleteSharing::Link(&mut self.sharing)
            }
            OpenedLocation::FileReference(_) => DeleteSharing::Unlinked,
        }
    }
}
/// Combines the constraints of two links whose handles now share one namespace entry.
fn coalesced_sharing(source: LINK_SHARE_ACCESS, target: LINK_SHARE_ACCESS) -> LINK_SHARE_ACCESS {
    let sum = |left: u32, right: u32| left.checked_add(right).unwrap_or_else(corruption);
    LINK_SHARE_ACCESS {
        OpenCount: sum(source.OpenCount, target.OpenCount),
        Deleters: sum(source.Deleters, target.Deleters),
        SharedDelete: sum(source.SharedDelete, target.SharedDelete),
    }
}
/// Removing grants one cleanup exclusive finalization; a failed result does not imply rollback.
#[derive(Debug)]
enum LinkDeletion {
    /// May admit another handle.
    Live,
    /// Validated removal waits for its legacy-idle or exact issuing-object trigger.
    Pending(PendingFileDeletion),
    /// One cleanup owns the stable target through its external outcome.
    Removing(PendingFileDeletion),
    /// Legacy removal committed after the link's active handle count reached zero.
    Deleted,
    /// Early unlink; surviving handles keep the stream but not the old namespace entry.
    DeletedRetained,
}
/// How the unclosed handles opened through one directory entry constrain taking that entry away.
///
/// Opens through another hard link or by file reference do not hold the entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LinkHandleUse {
    /// No unclosed handle selected this entry.
    Unopened,
    /// Handles remain, and every one that takes part in delete sharing permits deletion.
    DeletionShared,
    /// At least one handle withholds delete sharing from the entry.
    DeletionRestricted,
}
/// Completion policy for an exclusively claimed link deletion.
pub(super) enum LinkDeletionOutcome {
    /// The selected namespace entry was removed.
    Removed,
    /// A known pre-effect failure restores the link.
    Aborted,
    /// Another inode handle prevents final-link reclamation.
    Deferred,
}
impl LinkDeletion {
    /// Removed identities still report deletion through retained cleaned handles.
    fn is_pending(&self) -> bool {
        !matches!(self, Self::Live)
    }
    /// Keep both kinds of committed removal outside fresh name and parent projections.
    fn is_deleted(&self) -> bool {
        matches!(self, Self::Deleted | Self::DeletedRetained)
    }

    /// Checks whether this handle still controls ordinary disposition on the original name.
    /// # Errors
    /// Returns DeletePending if an early unlink owns the original name or already removed it.
    fn require_disposition_authority(&self, issuer: KernelFileObject) -> DriverResult<()> {
        let blocked = match self {
            Self::Pending(pending) => pending
                .target_ref()
                .retained_issuer()
                .is_some_and(|owner| owner != issuer),
            Self::Removing(pending) => pending.target_ref().retained_issuer().is_some(),
            Self::DeletedRetained => true,
            Self::Live | Self::Deleted => false,
        };
        if blocked {
            Err(DriverError::DeletePending)
        } else {
            Ok(())
        }
    }

    /// A committed removal no longer subtracts from the inode's remaining link count.
    fn counts_as_pending_link(&self) -> bool {
        matches!(self, Self::Pending(_) | Self::Removing(_))
    }
}
impl LinkTable {
    /// Only retained references may select occupied slots; absence is terminal corruption.
    fn slot(&self, index: usize) -> &LinkSlot {
        self.slots
            .as_slice()
            .get(index)
            .and_then(Option::as_ref)
            .unwrap_or_else(corruption)
    }
    /// Mutation remains within the reactor's exclusive table borrow.
    fn slot_mut(&mut self, index: usize) -> &mut LinkSlot {
        self.slots
            .as_mut_slice()
            .get_mut(index)
            .and_then(Option::as_mut)
            .unwrap_or_else(corruption)
    }
    /// Joining distinct roots preserves an acyclic redirect graph.
    fn root(&self, mut index: usize) -> usize {
        for _ in 0..self.slots.len() {
            match &self.slot(index).identity {
                LinkIdentity::Link(_) => return index,
                LinkIdentity::Redirect(target) => index = *target,
            }
        }
        corruption()
    }
    /// Resolves a retained identity without changing its original slot ownership.
    fn link(&self, index: usize) -> &OpenedLink {
        match &self.slot(self.root(index)).identity {
            LinkIdentity::Link(link) => link,
            LinkIdentity::Redirect(_) => corruption(),
        }
    }
    /// Writes only the root authority, so aliases cannot diverge from surviving handles.
    fn link_mut(&mut self, index: usize) -> &mut OpenedLink {
        let root = self.root(index);
        match &mut self.slot_mut(root).identity {
            LinkIdentity::Link(link) => link,
            LinkIdentity::Redirect(_) => corruption(),
        }
    }
    /// Removed identities cannot capture a new entry with the same spelling.
    fn find(&self, location: &OpenedLocation) -> Option<usize> {
        self.slots.iter().enumerate().find_map(|(index, slot)| {
            let LinkIdentity::Link(link) = &slot.as_ref()?.identity else {
                return None;
            };
            (link.location == *location && !link.deletion.is_deleted()).then_some(index)
        })
    }
    /// Pins an occupied slot without counting another active handle.
    ///
    /// # Errors
    /// Returns `InsufficientResources` if the reference count cannot grow; the count is unchanged.
    fn retain(&mut self, index: usize) -> DriverResult<()> {
        let slot = self.slot_mut(index);
        slot.references = slot
            .references
            .checked_add(1)
            .ok_or(DriverError::InsufficientResources)?;
        Ok(())
    }
    /// Consumes one handle obligation independently of its retained Close reference.
    fn deactivate(&mut self, index: usize) {
        let link = self.link_mut(index);
        link.active_handles = link
            .active_handles
            .checked_sub(1)
            .unwrap_or_else(corruption);
    }
    /// Releases redirects iteratively; pending zero-reference links retain their cleanup obligation.
    fn release(&mut self, mut index: usize) {
        loop {
            let slot = self.slot_mut(index);
            slot.references = slot.references.checked_sub(1).unwrap_or_else(corruption);
            if slot.references != 0 {
                return;
            }
            let redirect = match &slot.identity {
                LinkIdentity::Redirect(target) => Some(*target),
                LinkIdentity::Link(link) if link.deletion.counts_as_pending_link() => return,
                LinkIdentity::Link(_) => None,
            };
            *self
                .slots
                .as_mut_slice()
                .get_mut(index)
                .unwrap_or_else(corruption) = None;
            match redirect {
                Some(target) => index = target,
                None => return,
            }
        }
    }
    /// Reclaims one intermediate redirect only when the table would otherwise need to grow.
    fn reclaim_redirect_slot(&mut self) -> Option<usize> {
        let (predecessor, intermediate, successor) =
            self.slots
                .iter()
                .enumerate()
                .find_map(|(predecessor, slot)| {
                    let LinkIdentity::Redirect(intermediate) = &slot.as_ref()?.identity else {
                        return None;
                    };
                    let slot = self.slot(*intermediate);
                    let LinkIdentity::Redirect(successor) = &slot.identity else {
                        return None;
                    };
                    // The witnessed edge accounts for the sole reference to the intermediate.
                    // In particular no handle or prepared publication can still name its slot.
                    (slot.references == 1).then_some((predecessor, *intermediate, *successor))
                })?;
        // Transfer the intermediate's outgoing reference, leaving the successor count intact.
        self.slot_mut(predecessor).identity = LinkIdentity::Redirect(successor);
        *self
            .slots
            .as_mut_slice()
            .get_mut(intermediate)
            .unwrap_or_else(corruption) = None;
        Some(intermediate)
    }

    /// Acquires both a slot reference and an active handle for this spelling.
    /// A deleted identity does not prevent a new live entry from using the same name.
    ///
    /// # Errors
    /// Rejects pending deletion, exhausted counters or failure to copy a new name or grow the
    /// slot table.
    fn open(&mut self, location: &OpenedLocation) -> DriverResult<usize> {
        if let Some(index) = self.find(location) {
            let link = self.link(index);
            if link.deletion.is_pending() {
                return Err(DriverError::DeletePending);
            }
            let next = link
                .active_handles
                .checked_add(1)
                .ok_or(DriverError::InsufficientResources)?;
            self.retain(index)?;
            self.link_mut(index).active_handles = next;
            return Ok(index);
        }
        let slot = Some(LinkSlot {
            references: 1,
            identity: LinkIdentity::Link(OpenedLink {
                location: location.try_to_owned_location()?,
                active_handles: 1,
                sharing: LINK_SHARE_ACCESS::default(),
                deletion: LinkDeletion::Live,
            }),
        });
        let vacant = self.slots.iter().position(Option::is_none);
        if let Some(index) = vacant.or_else(|| self.reclaim_redirect_slot()) {
            *self
                .slots
                .as_mut_slice()
                .get_mut(index)
                .unwrap_or_else(corruption) = slot;
            Ok(index)
        } else {
            // Keep the first slots exact, then bound extra space retained by this inode.
            const MAX_SLOT_SPARE: usize = 8;
            let index = self.slots.len();
            let extra = index.min(MAX_SLOT_SPARE);
            if extra > 1 && (index.is_power_of_two() || index.is_multiple_of(MAX_SLOT_SPARE)) {
                // A failed hint must not replace the required single-slot reservation.
                let _hint = self.slots.try_reserve_exact(extra);
            }
            self.slots
                .try_push_owned(slot)
                .map_err(|failure| failure.into_parts().0)?;
            Ok(index)
        }
    }
    /// Publication binds the prevalidated parent/name to its live link authority.
    fn find_target(&self, target: &FileDeleteTarget) -> Option<usize> {
        self.slots.iter().enumerate().find_map(|(index, slot)| {
            let LinkIdentity::Link(link) = &slot.as_ref()?.identity else {
                return None;
            };
            if link.deletion.is_deleted() {
                return None;
            }
            match &link.location {
                OpenedLocation::DirectoryEntry { parent, name }
                    if *parent == target.parent() && name == target.name() =>
                {
                    Some(index)
                }
                _ => None,
            }
        })
    }

    /// The legacy publication caller already validated a live link in this actor turn.
    fn target(&self, target: &FileDeleteTarget) -> usize {
        self.find_target(target).unwrap_or_else(corruption)
    }
    /// Moves a preallocated removal into link-wide admission only when its owner publishes it.
    fn set_pending(&mut self, pending: PendingFileDeletion) {
        if pending.target_ref().retained_issuer().is_some() {
            corruption::<()>();
        }
        let index = self.target(pending.target_ref());
        let link = self.link_mut(index);
        if matches!(&link.deletion, LinkDeletion::Pending(existing)
            if existing.cause() == super::FileDeletionCause::DeleteOnClose
                || existing.target_ref().retained_issuer().is_some())
            || matches!(&link.deletion, LinkDeletion::Removing(existing)
                if existing.target_ref().retained_issuer().is_some())
        {
            return;
        }
        if !matches!(link.deletion, LinkDeletion::Live | LinkDeletion::Pending(_)) {
            corruption::<()>();
        }
        link.deletion = LinkDeletion::Pending(pending);
    }
    /// Finalization must match the exact claimed allocation, rather than a reusable name.
    fn removing(&self, target: NonNull<FileDeleteTarget>) -> usize {
        self.slots
            .iter()
            .enumerate()
            .find_map(|(index, slot)| {
                let LinkIdentity::Link(link) = &slot.as_ref()?.identity else {
                    return None;
                };
                match &link.deletion {
                    LinkDeletion::Removing(pending) if pending.target() == target => Some(index),
                    _ => None,
                }
            })
            .unwrap_or_else(corruption)
    }
}
impl OpenedLocations {
    /// Leaves namespace storage unallocated until a create claim acquires its first link.
    pub(super) const fn new() -> Self {
        Self { table: None }
    }
    /// Opens the link in a lazily allocated table and returns its active handle lease.
    ///
    /// # Errors
    /// Rejects pending deletion or failure to allocate or retain the table, slot or handle.
    pub(super) fn acquire(
        &mut self,
        location: &OpenedLocation,
    ) -> DriverResult<OpenedLocationLease> {
        if self.table.is_none() {
            self.table = Some(Shared::try_new(RefCell::new(LinkTable {
                slots: DriverVec::new(),
            }))?);
        }
        let table = self
            .table
            .as_ref()
            .unwrap_or_else(corruption)
            .try_acquire()?;
        let index = borrow_mut(table.get()).open(location)?;
        Ok(OpenedLocationLease {
            identity: LinkLease {
                table,
                reference: SlotReference::Retained(index),
            },
            active: Cell::new(true),
            paging_cleanup: RefCell::new(None),
        })
    }
    /// Lends the delete-sharing record that an open of `location` would join, without admitting
    /// it. A link that no handle has selected constrains nothing.
    pub(super) fn with_prospective_sharing<R>(
        &self,
        location: &OpenedLocation,
        observe: impl FnOnce(DeleteSharing<'_>) -> R,
    ) -> R {
        if let Some(table) = &self.table {
            let mut table = borrow_mut(table.get());
            if let Some(index) = table.find(location) {
                return observe(table.link_mut(index).delete_sharing());
            }
        }
        match location {
            OpenedLocation::Root | OpenedLocation::DirectoryEntry { .. } => {
                observe(DeleteSharing::Link(&mut LINK_SHARE_ACCESS::default()))
            }
            OpenedLocation::FileReference(_) => observe(DeleteSharing::Unlinked),
        }
    }
    /// Classifies the handles that selected `location` and have not reached cleanup.
    pub(super) fn handle_use(&self, location: &OpenedLocation) -> LinkHandleUse {
        let Some(table) = &self.table else {
            return LinkHandleUse::Unopened;
        };
        let table = borrow(table.get());
        let Some(link) = table.find(location).map(|index| table.link(index)) else {
            return LinkHandleUse::Unopened;
        };
        if link.active_handles == 0 {
            LinkHandleUse::Unopened
        } else if link.sharing.SharedDelete < link.sharing.OpenCount {
            LinkHandleUse::DeletionRestricted
        } else {
            LinkHandleUse::DeletionShared
        }
    }
    /// Pins just the displaced spelling so other links retain their handles and rights.
    /// # Errors
    /// Rejects a pending deletion or reference exhaustion before replacement.
    pub(super) fn prepare_removal(
        &self,
        location: &OpenedLocation,
    ) -> DriverResult<Option<PreparedLinkRemoval>> {
        let Some(table) = &self.table else {
            return Ok(None);
        };
        let Some(index) = borrow(table.get()).find(location) else {
            return Ok(None);
        };
        if borrow(table.get()).link(index).deletion.is_pending() {
            return Err(DriverError::DeletePending);
        }
        Ok(Some(PreparedLinkRemoval(LinkLease::retain(
            table.try_acquire()?,
            index,
        )?)))
    }

    /// Prepares a path-based rename only when the source already has a tracked link.
    /// Returns `None` for an untracked source; this does not create a new link record.
    ///
    /// # Errors
    /// Returns reference exhaustion while retaining the source or an existing destination.
    pub(super) fn prepare_rename(
        &self,
        source: &OpenedLocation,
        destination: OpenedLocation,
    ) -> DriverResult<Option<PreparedLinkRename>> {
        let Some(table) = &self.table else {
            return Ok(None);
        };
        let Some(index) = borrow(table.get()).find(source) else {
            return Ok(None);
        };
        LinkLease::retain(table.try_acquire()?, index)?
            .prepare_rename(destination, None)
            .map(Some)
    }
    /// Reports the parent of each link that has an active handle and still occupies the namespace.
    /// # Errors
    /// Propagates the first failure returned by `report`.
    pub(super) fn report_active_link_parents(
        &self,
        mut report: impl FnMut(DirectoryNodeId) -> DriverResult<()>,
    ) -> DriverResult<()> {
        let Some(table) = &self.table else {
            return Ok(());
        };
        for slot in borrow(table.get()).slots.iter().flatten() {
            let LinkIdentity::Link(link) = &slot.identity else {
                continue;
            };
            if link.active_handles == 0 || link.deletion.is_deleted() {
                continue;
            }
            if let OpenedLocation::DirectoryEntry { parent, .. } = &link.location {
                report(*parent)?;
            }
        }
        Ok(())
    }
    /// Copies each named link that an unclosed handle still retains and no deletion has removed.
    ///
    /// A cleaned handle stays listed until Close, because its cached data may still reach the media.
    /// # Errors
    /// Returns name or list allocation failure.
    pub(super) fn retained_names(&self) -> DriverResult<DriverVec<OpenedLocation>> {
        let mut names = DriverVec::new();
        let Some(table) = &self.table else {
            return Ok(names);
        };
        for slot in borrow(table.get()).slots.iter().flatten() {
            if let LinkIdentity::Link(link) = &slot.identity
                && !link.deletion.is_deleted()
                && matches!(link.location, OpenedLocation::DirectoryEntry { .. })
            {
                names
                    .try_push_owned(link.location.try_to_owned_location()?)
                    .map_err(|failure| failure.into_parts().0)?;
            }
        }
        Ok(names)
    }
    /// Checks deletion status without opening a handle. A named lookup considers only the
    /// matching namespace entry; a node-only lookup considers every tracked link.
    ///
    /// # Errors
    /// Returns `DeletePending` if a selected link is not live.
    pub(super) fn ensure_openable(&self, location: Option<&OpenedLocation>) -> DriverResult<()> {
        let Some(table) = &self.table else {
            return Ok(());
        };
        let table = borrow(table.get());
        let pending = match location {
            Some(OpenedLocation::FileReference(_)) if self.retained_unlink_armed() => true,
            Some(location) => table.find(location).is_some_and(|index| table.link(index).deletion.is_pending()),
            None => table.slots.iter().flatten().any(|slot| matches!(&slot.identity, LinkIdentity::Link(link) if link.deletion.is_pending())),
        };
        if pending {
            Err(DriverError::DeletePending)
        } else {
            Ok(())
        }
    }
    /// Mandatory on-close deletion cannot be displaced by a mutable disposition.
    pub(super) fn set_pending(&self, pending: PendingFileDeletion) {
        borrow_mut(self.table.as_ref().unwrap_or_else(corruption).get()).set_pending(pending);
    }
    /// Publishes the one holder's preallocated retained intent on an unclaimed named link.
    /// # Errors
    /// A different issuer cannot revoke the selected link's pending disposition.
    pub(super) fn arm_retained_delete(&self, pending: PendingFileDeletion) -> DriverResult<()> {
        let table = self.table.as_ref().ok_or(DriverError::CannotDelete)?;
        let mut table = borrow_mut(table.get());
        let index = table
            .find_target(pending.target_ref())
            .ok_or(DriverError::CannotDelete)?;
        let link = table.link_mut(index);
        let issuer = pending
            .target_ref()
            .retained_issuer()
            .ok_or(DriverError::InternalInvariantViolation)?;
        link.deletion.require_disposition_authority(issuer)?;
        if !matches!(link.deletion, LinkDeletion::Live | LinkDeletion::Pending(_)) {
            return Err(DriverError::DeletePending);
        }
        link.deletion = LinkDeletion::Pending(pending);
        Ok(())
    }

    /// While cleanup is resolving the last link, even a provisional share could
    /// invalidate its stream cohort. Pending dispositions only block their own names.
    pub(super) fn removing_retained_link(&self) -> bool {
        self.table.as_ref().is_some_and(|table| {
            borrow(table.get()).slots.iter().flatten().any(|slot| {
                matches!(&slot.identity, LinkIdentity::Link(OpenedLink {
                deletion: LinkDeletion::Removing(pending), ..
            }) if pending.target_ref().retained_issuer().is_some())
            })
        })
    }

    /// Oplocks cover the entire stream. File-ID admission has no separate link to validate.
    pub(super) fn retained_unlink_armed(&self) -> bool {
        let Some(table) = &self.table else {
            return false;
        };
        borrow(table.get()).slots.iter().any(|slot| {
            matches!(
                slot.as_ref().map(|slot| &slot.identity),
                Some(LinkIdentity::Link(OpenedLink {
                    deletion: LinkDeletion::Pending(pending) | LinkDeletion::Removing(pending),
                    ..
                })) if pending.target_ref().retained_issuer().is_some()
            )
        })
    }

    /// Finishes this exact link's active accounting, then uses only the releasing object's trigger
    /// before any generic legacy deferred-link scan.
    pub(super) fn cleanup_link(
        &self,
        location: &OpenedLocationLease,
        issuer: KernelFileObject,
    ) -> FileCleanupDisposition {
        let table = self.table.as_ref().unwrap_or_else(corruption);
        if !core::ptr::eq(table.get(), location.identity.table.get()) {
            corruption::<()>();
        }
        if let Some(target) = location.cleanup(Some(issuer)) {
            return FileCleanupDisposition::Delete(target);
        }
        self.claim_deletion()
    }

    /// Any finalizing inode handle can claim a deferred legacy link, never another FILE_OBJECT's
    /// retained unlink. Each selected target has one cleanup owner.
    pub(super) fn claim_deletion(&self) -> FileCleanupDisposition {
        let Some(table) = &self.table else {
            return FileCleanupDisposition::Retained;
        };
        let mut table = borrow_mut(table.get());
        for slot in table.slots.as_mut_slice().iter_mut().flatten() {
            let LinkIdentity::Link(link) = &mut slot.identity else {
                continue;
            };
            if link.active_handles == 0
                && matches!(&link.deletion, LinkDeletion::Pending(pending)
                    if pending.target_ref().retained_issuer().is_none())
            {
                return FileCleanupDisposition::Delete(Self::claim(link));
            }
        }
        FileCleanupDisposition::Retained
    }
    fn claim(link: &mut OpenedLink) -> NonNull<FileDeleteTarget> {
        let LinkDeletion::Pending(pending) =
            core::mem::replace(&mut link.deletion, LinkDeletion::Live)
        else {
            corruption()
        };
        let target = pending.target();
        link.deletion = LinkDeletion::Removing(pending);
        target
    }

    /// Completes the exact claimed target without allocating or repeating an uncertain effect.
    pub(super) fn finish_deletion(
        &self,
        target: NonNull<FileDeleteTarget>,
        outcome: LinkDeletionOutcome,
    ) {
        let mut table = borrow_mut(self.table.as_ref().unwrap_or_else(corruption).get());
        let index = table.removing(target);
        let link = table.link_mut(index);
        let LinkDeletion::Removing(pending) =
            core::mem::replace(&mut link.deletion, LinkDeletion::Live)
        else {
            corruption()
        };
        link.deletion = match outcome {
            LinkDeletionOutcome::Removed => {
                if pending.target_ref().retained_issuer().is_some() {
                    LinkDeletion::DeletedRetained
                } else {
                    LinkDeletion::Deleted
                }
            }
            LinkDeletionOutcome::Aborted => LinkDeletion::Live,
            LinkDeletionOutcome::Deferred => {
                if pending.target_ref().retained_issuer().is_some() {
                    // The issuing Cleanup has already released its ownership. A later handle
                    // cannot inherit the retained unlink's once-only trigger.
                    corruption::<()>();
                }
                LinkDeletion::Pending(pending)
            }
        };
        if table.slot(index).references == 0 && !table.link(index).deletion.counts_as_pending_link()
        {
            *table
                .slots
                .as_mut_slice()
                .get_mut(index)
                .unwrap_or_else(corruption) = None;
        }
    }
    /// Fast metadata queries defer to the reactor whenever retained links have deletion state.
    pub(super) fn requires_query_fallback(&self) -> bool {
        self.table.as_ref().is_some_and(|table| {
            borrow(table.get()).slots.iter().flatten().any(|slot| {
            matches!(&slot.identity, LinkIdentity::Link(link) if link.deletion.is_pending())
        })
        })
    }
    /// Unremoved links whose deletion has been accepted.
    pub(super) fn pending_links(&self) -> u32 {
        self.table.as_ref().map_or(0, |table| {
            u32::try_from(borrow(table.get()).slots.iter().flatten().filter(|slot| matches!(&slot.identity, LinkIdentity::Link(link) if link.deletion.counts_as_pending_link())).count()).unwrap_or_else(|_| corruption())
        })
    }
}
/// Stable slot reference, independent of handle cleanup authority.
#[derive(Debug)]
pub(crate) struct LinkLease {
    /// Registry allocation retained through this slot's final reference.
    table: Shared<RefCell<LinkTable>>,
    /// Private, stable slot index.
    reference: SlotReference,
}
/// Slot ownership can transfer to a redirect without increasing its reference count.
#[derive(Debug)]
enum SlotReference {
    /// This lease must release the retained slot.
    Retained(usize),
    /// A published redirect owns the slot reference.
    Transferred,
}
impl LinkLease {
    /// Lends the delete-sharing record of the selected or surviving link to one native operation.
    pub(super) fn with_delete_sharing<R>(
        &self,
        operation: impl FnOnce(DeleteSharing<'_>) -> R,
    ) -> R {
        operation(
            borrow_mut(self.table.get())
                .link_mut(self.index())
                .delete_sharing(),
        )
    }
    /// Transferred ownership cannot be reused as a preparation lease.
    fn index(&self) -> usize {
        match self.reference {
            SlotReference::Retained(index) => index,
            SlotReference::Transferred => corruption(),
        }
    }
    /// Transfers the already reserved reference to a redirect before the preparation lease drops.
    fn transfer(&mut self) -> usize {
        match core::mem::replace(&mut self.reference, SlotReference::Transferred) {
            SlotReference::Retained(index) => index,
            SlotReference::Transferred => corruption(),
        }
    }
    /// Pairs a shared table reference with a slot reference released on drop unless transferred.
    ///
    /// # Errors
    /// Returns `InsufficientResources` if the slot reference count cannot grow.
    fn retain(table: Shared<RefCell<LinkTable>>, index: usize) -> DriverResult<Self> {
        borrow_mut(table.get()).retain(index)?;
        Ok(Self {
            table,
            reference: SlotReference::Retained(index),
        })
    }
    /// Holds the source and any tracked target until publication or rollback. An explicit
    /// merge target selects the surviving identity independently of the final spelling.
    ///
    /// # Errors
    /// Returns reference exhaustion if the existing target cannot be retained.
    fn prepare_rename(
        self,
        destination: OpenedLocation,
        merge: Option<&OpenedLocation>,
    ) -> DriverResult<PreparedLinkRename> {
        let target = borrow(self.table.get()).find(merge.unwrap_or(&destination));
        let target = target
            .map(|index| Self::retain(self.table.try_acquire()?, index))
            .transpose()?;
        Ok(PreparedLinkRename {
            source: self,
            target,
            destination,
        })
    }
}
impl Drop for LinkLease {
    fn drop(&mut self) {
        if let SlotReference::Retained(index) = self.reference {
            borrow_mut(self.table.get()).release(index);
        }
    }
}
/// Selected link and the unique active-open obligation of one handle.
#[derive(Debug)]
pub(crate) struct OpenedLocationLease {
    /// Survives cleanup so query and Close retain the same namespace identity.
    identity: LinkLease,
    /// Cleanup consumes this obligation; Drop handles cancelled-create rollback.
    active: Cell<bool>,
    /// Only the kernel paging owner retains this mandatory cleanup target. The live link remains
    /// reopenable until that owner's cleanup; another control handle cannot consume this value.
    paging_cleanup: RefCell<Option<PendingFileDeletion>>,
}
impl OpenedLocationLease {
    /// Binds a preallocated target to this retained link and its unique handle-cleanup obligation.
    pub(super) fn arm_paging_cleanup(&self, pending: PendingFileDeletion) {
        if pending.cause() != super::FileDeletionCause::DeleteOnClose
            || !self.active.get()
            || borrow(self.identity.table.get()).target(pending.target_ref())
                != self.identity.index()
            || borrow_mut(&self.paging_cleanup).replace(pending).is_some()
        {
            corruption::<()>();
        }
    }
    /// The slot whose record counts this handle's delete sharing until its share is removed.
    pub(crate) const fn link(&self) -> &LinkLease {
        &self.identity
    }
    /// Retains the selected slot for a rollback that can outlive this handle's own lease.
    /// # Errors
    /// Returns reference exhaustion without changing the slot.
    pub(super) fn pin_link(&self) -> DriverResult<LinkLease> {
        LinkLease::retain(self.identity.table.try_acquire()?, self.identity.index())
    }
    /// The returned guard must retire before any namespace publication or suspension.
    pub(crate) fn location(&self) -> Ref<'_, OpenedLocation> {
        Ref::map(borrow(self.identity.table.get()), |table| {
            &table.link(self.identity.index()).location
        })
    }
    /// A redirect keeps existing data handles usable after coalescence. The surviving
    /// entry was a distinct link and was never the subject of the original parent grant.
    pub(super) fn controls_original_link(&self) -> bool {
        let table = borrow(self.identity.table.get());
        let index = self.identity.index();
        table.root(index) == index && !table.link(index).deletion.is_deleted()
    }

    /// Reads only this selected link; unrelated hard links retain ordinary admission.
    pub(crate) fn delete_pending(&self) -> bool {
        borrow(self.identity.table.get())
            .link(self.identity.index())
            .deletion
            .is_pending()
    }
    /// Consumes the link-open obligation, retaining its Close reference. Only a matching
    /// issuing object can move its private disposition to Removing before link-idle.
    pub(super) fn cleanup(
        &self,
        issuer: Option<KernelFileObject>,
    ) -> Option<NonNull<FileDeleteTarget>> {
        if !self.active.replace(false) {
            corruption::<()>();
        }
        let mut table = borrow_mut(self.identity.table.get());
        if let Some(pending) = borrow_mut(&self.paging_cleanup).take() {
            table.set_pending(pending);
        }
        let index = self.identity.index();
        table.deactivate(index);
        let link = table.link_mut(index);
        if let Some(issuer) = issuer
            && matches!(&link.deletion, LinkDeletion::Pending(pending)
                if pending.target_ref().retained_issuer() == Some(issuer))
        {
            return Some(OpenedLocations::claim(link));
        }
        None
    }
    /// Refuses change to a claimed or removed early-unlink name through a surviving open.
    /// # Errors
    /// Returns DeletePending while the exact issuer has exclusive disposition authority.
    pub(super) fn require_disposition_authority(
        &self,
        issuer: KernelFileObject,
    ) -> DriverResult<()> {
        borrow(self.identity.table.get())
            .link(self.identity.index())
            .deletion
            .require_disposition_authority(issuer)
    }
    /// Normal disposition cancellation cannot revoke mandatory or another object's early unlink.
    pub(super) fn clear_pending(
        &self,
        authority: Option<(KernelFileObject, crate::irp::CreateDeletion)>,
    ) {
        let issuer = authority.map(|(object, _)| object);
        let may_clear_on_close = matches!(
            authority,
            Some((_, crate::irp::CreateDeletion::DeleteOnClose))
        );
        let mut table = borrow_mut(self.identity.table.get());
        let link = table.link_mut(self.identity.index());
        if matches!(&link.deletion, LinkDeletion::Pending(pending)
            if (pending.cause() == super::FileDeletionCause::DeleteOnClose && !may_clear_on_close)
                || pending.target_ref().retained_issuer().is_some_and(|owner| Some(owner) != issuer))
            || matches!(&link.deletion, LinkDeletion::Removing(pending)
                if pending.target_ref().retained_issuer().is_some())
            || matches!(link.deletion, LinkDeletion::DeletedRetained)
        {
            return;
        }
        if !matches!(link.deletion, LinkDeletion::Live | LinkDeletion::Pending(_)) {
            corruption::<()>();
        }
        link.deletion = LinkDeletion::Live;
    }
    /// Prepares a rename from this handle, using the new spelling to look up a target.
    ///
    /// # Errors
    /// Returns reference exhaustion while pinning the source or an existing destination.
    pub(crate) fn prepare_rename(
        &self,
        destination: OpenedLocation,
    ) -> DriverResult<PreparedLinkRename> {
        LinkLease::retain(self.identity.table.try_acquire()?, self.identity.index())?
            .prepare_rename(destination, None)
    }
    /// Looks up the surviving identity by `target` but publishes the spelling in `destination`.
    ///
    /// # Errors
    /// Returns reference exhaustion while retaining either identity for publication.
    pub(crate) fn prepare_merge(
        &self,
        target: &OpenedLocation,
        destination: OpenedLocation,
    ) -> DriverResult<PreparedLinkRename> {
        LinkLease::retain(self.identity.table.try_acquire()?, self.identity.index())?
            .prepare_rename(destination, Some(target))
    }
}
impl Drop for OpenedLocationLease {
    fn drop(&mut self) {
        if self.active.get() {
            borrow_mut(self.identity.table.get()).deactivate(self.identity.index());
        }
    }
}
/// Publication is infallible while the actor owns the destination's mutation reservation.
#[derive(Debug)]
pub(super) struct PreparedLinkRemoval(LinkLease);

impl PreparedLinkRemoval {
    /// Existing handles keep their link identity but cannot target a recreated name.
    pub(super) fn publish(self) {
        let mut table = borrow_mut(self.0.table.get());
        table.link_mut(self.0.index()).deletion = LinkDeletion::DeletedRetained;
    }
}

/// Allocation-free publication of a committed movement or link coalescence.
#[derive(Debug)]
pub(crate) struct PreparedLinkRename {
    /// Retains every source handle's selected identity.
    source: LinkLease,
    /// Existing destination of a coalescence.
    target: Option<LinkLease>,
    /// Final committed spelling.
    destination: OpenedLocation,
}
impl PreparedLinkRename {
    /// Transfers prepared references and handle counts without allocation after acceptance.
    pub(crate) fn publish(mut self) {
        let mut table = borrow_mut(self.source.table.get());
        let source = table.root(self.source.index());
        if let Some(target) = &mut self.target {
            let root = table.root(target.index());
            if source != root {
                let handles = table
                    .link(source)
                    .active_handles
                    .checked_add(table.link(root).active_handles)
                    .unwrap_or_else(corruption);
                let sharing =
                    coalesced_sharing(table.link(source).sharing, table.link(root).sharing);
                let redirect = target.transfer();
                let survivor = table.link_mut(root);
                survivor.active_handles = handles;
                survivor.sharing = sharing;
                table.slot_mut(source).identity = LinkIdentity::Redirect(redirect);
            }
        }
        table.link_mut(source).location = self.destination;
    }
}
/// A missing retained slot or cyclic redirect is a terminal reactor defect.
fn corruption<T>() -> T {
    KernelWideInconsistency::file_object_lifecycle_corruption().bugcheck()
}

/// The sole reactor cannot overlap a table mutation with an outstanding location observation.
fn borrow(table: &RefCell<LinkTable>) -> Ref<'_, LinkTable> {
    table.try_borrow().unwrap_or_else(|_| corruption())
}
/// Every mutation finishes within one actor step before publication or deferred execution.
fn borrow_mut<T>(table: &RefCell<T>) -> RefMut<'_, T> {
    table.try_borrow_mut().unwrap_or_else(|_| corruption())
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
mod tests {
    use super::*;
    use ext4_core::{DirectoryNodeId, Ext4Name};

    /// Builds a test link relative to the root directory.
    ///
    /// # Errors
    /// Propagates name validation and link-name allocation failures.
    fn location(name: &[u8]) -> DriverResult<OpenedLocation> {
        OpenedLocation::try_directory_entry(DirectoryNodeId::ROOT, &Ext4Name::new(name)?)
    }

    #[test]
    fn replacement_detaches_only_the_committed_link() -> DriverResult<()> {
        let mut links = OpenedLocations::new();
        let victim = links.acquire(&location(b"victim")?)?;
        let other = links.acquire(&location(b"other")?)?;
        drop(links.prepare_removal(&location(b"victim")?)?);
        assert!(victim.controls_original_link());
        let removal = links
            .prepare_removal(&location(b"victim")?)?
            .ok_or(DriverError::InvalidParameter)?;
        assert!(!victim.delete_pending());
        removal.publish();
        assert!(victim.delete_pending());
        assert!(!victim.controls_original_link());
        assert!(other.controls_original_link());
        let fresh = links.acquire(&location(b"victim")?)?;
        assert!(fresh.controls_original_link());
        assert!(!fresh.delete_pending());
        assert!(victim.delete_pending());
        Ok(())
    }

    /// Copies the record an open of `location` would be checked against.
    fn prospective(links: &OpenedLocations, location: &OpenedLocation) -> Option<[u32; 3]> {
        links.with_prospective_sharing(location, counts)
    }

    /// Projects a link record to comparable open, deleter and shared-delete counts.
    fn counts(sharing: DeleteSharing<'_>) -> Option<[u32; 3]> {
        match sharing {
            DeleteSharing::Link(record) => {
                Some([record.OpenCount, record.Deleters, record.SharedDelete])
            }
            DeleteSharing::Unlinked | DeleteSharing::Stream => None,
        }
    }

    /// Replaces a link's open, deleter and shared-delete counts below the native check.
    fn record(link: &LinkLease, [opens, deleters, shared]: [u32; 3]) {
        link.with_delete_sharing(|sharing| {
            if let DeleteSharing::Link(record) = sharing {
                *record = LINK_SHARE_ACCESS {
                    OpenCount: opens,
                    Deleters: deleters,
                    SharedDelete: shared,
                };
            }
        });
    }

    #[test]
    fn delete_sharing_belongs_to_the_selected_link() -> DriverResult<()> {
        let mut links = OpenedLocations::new();
        let reference =
            OpenedLocation::FileReference(crate::metadata::WindowsFileId::from_u64(16)?);
        assert_eq!(prospective(&links, &location(b"a")?), Some([0; 3]));
        assert_eq!(prospective(&links, &reference), None);

        let a = links.acquire(&location(b"a")?)?;
        let b = links.acquire(&location(b"b")?)?;
        let by_id = links.acquire(&reference)?;
        record(a.link(), [1, 0, 0]);
        record(b.link(), [1, 1, 1]);
        assert_eq!(prospective(&links, &location(b"a")?), Some([1, 0, 0]));
        assert_eq!(prospective(&links, &location(b"b")?), Some([1, 1, 1]));
        assert_eq!(by_id.link().with_delete_sharing(counts), None);
        assert_eq!(prospective(&links, &reference), None);

        // The record follows its link through a rename instead of staying with the old name.
        a.prepare_rename(location(b"moved")?)?.publish();
        assert_eq!(prospective(&links, &location(b"moved")?), Some([1, 0, 0]));
        assert_eq!(prospective(&links, &location(b"a")?), Some([0; 3]));

        // A replaced name keeps constraining only the handles that opened the displaced link.
        links
            .prepare_removal(&location(b"moved")?)?
            .ok_or(DriverError::InvalidParameter)?
            .publish();
        assert_eq!(prospective(&links, &location(b"moved")?), Some([0; 3]));
        assert_eq!(a.link().with_delete_sharing(counts), Some([1, 0, 0]));
        Ok(())
    }

    /// Only unclosed handles of the entry itself hold it, and an attribute-only open, which
    /// takes no part in sharing, holds it without restricting deletion.
    #[test]
    fn only_handles_of_the_selected_entry_hold_it() -> DriverResult<()> {
        let mut links = OpenedLocations::new();
        assert_eq!(links.handle_use(&location(b"b")?), LinkHandleUse::Unopened);
        let other = links.acquire(&location(b"c")?)?;
        record(other.link(), [1, 0, 0]);
        let by_id = links.acquire(&OpenedLocation::FileReference(
            crate::metadata::WindowsFileId::from_u64(16)?,
        ))?;
        assert_eq!(links.handle_use(&location(b"b")?), LinkHandleUse::Unopened);

        let attributes = links.acquire(&location(b"b")?)?;
        assert_eq!(
            links.handle_use(&location(b"b")?),
            LinkHandleUse::DeletionShared
        );
        for (counts, expected) in [
            ([1, 0, 1], LinkHandleUse::DeletionShared),
            ([2, 1, 1], LinkHandleUse::DeletionRestricted),
            ([1, 0, 0], LinkHandleUse::DeletionRestricted),
        ] {
            record(attributes.link(), counts);
            assert_eq!(links.handle_use(&location(b"b")?), expected);
        }

        // A closed handle whose FILE_OBJECT is still referenced no longer holds the entry.
        record(attributes.link(), [0; 3]);
        assert_eq!(attributes.cleanup(None), None);
        assert_eq!(links.handle_use(&location(b"b")?), LinkHandleUse::Unopened);
        drop(by_id);
        Ok(())
    }

    #[test]
    fn coalesced_links_constrain_deletion_together_until_each_share_retires() -> DriverResult<()> {
        let mut links = OpenedLocations::new();
        let a = links.acquire(&location(b"a")?)?;
        let b = links.acquire(&location(b"b")?)?;
        record(a.link(), [1, 1, 1]);
        record(b.link(), [1, 0, 1]);
        let rollback = a.pin_link()?;
        a.prepare_merge(&location(b"b")?, location(b"b")?)?
            .publish();
        assert_eq!(prospective(&links, &location(b"b")?), Some([2, 1, 2]));
        assert_eq!(a.link().with_delete_sharing(counts), Some([2, 1, 2]));

        // A create abandoned after its handle still finds the surviving record.
        drop(a);
        record(&rollback, [1, 0, 1]);
        drop(rollback);
        assert_eq!(b.link().with_delete_sharing(counts), Some([1, 0, 1]));
        Ok(())
    }

    #[test]
    fn distinct_link_growth_preserves_leases_and_reuses_released_slots() -> DriverResult<()> {
        let mut links = OpenedLocations::new();
        let first = links.acquire(&location(b"link-00")?)?;
        let duplicate = links.acquire(&location(b"link-00")?)?;
        assert_eq!(first.identity.index(), 0);
        assert_eq!(duplicate.identity.index(), first.identity.index());

        let mut to_release = None;
        let mut survivors = alloc::vec::Vec::new();
        for index in 1..25 {
            let name = alloc::format!("link-{index:02}");
            let handle = links.acquire(&location(name.as_bytes())?)?;
            assert_eq!(handle.identity.index(), index);
            if index == 3 {
                to_release = Some(handle);
            } else {
                survivors.push(handle);
            }
        }
        let to_release = to_release.ok_or(DriverError::InternalInvariantViolation)?;
        let vacant = to_release.identity.index();
        drop(to_release);
        let replacement = links.acquire(&location(b"replacement")?)?;
        assert_eq!(replacement.identity.index(), vacant);
        assert_eq!(*replacement.location(), location(b"replacement")?);

        assert_eq!(*first.location(), location(b"link-00")?);
        assert_eq!(*duplicate.location(), *first.location());
        for handle in survivors {
            let name = alloc::format!("link-{:02}", handle.identity.index());
            assert_eq!(*handle.location(), location(name.as_bytes())?);
        }
        Ok(())
    }

    #[test]
    fn independent_links_keep_both_deletions_and_wait_only_for_their_own_handles()
    -> DriverResult<()> {
        let mut links = OpenedLocations::new();
        let a = links.acquire(&location(b"a")?)?;
        let same_a = links.acquire(&location(b"a")?)?;
        let b = links.acquire(&location(b"b")?)?;
        let first = PendingFileDeletion::try_from_disposition(&a.location())?;
        let first_target = first.target();
        links.set_pending(first);
        assert!(a.delete_pending());
        assert!(same_a.delete_pending());
        assert!(!b.delete_pending());
        assert!(matches!(
            links.acquire(&location(b"a")?),
            Err(DriverError::DeletePending)
        ));
        let other_b = links.acquire(&location(b"b")?)?;
        let pending = PendingFileDeletion::try_from_disposition(&b.location())?;
        links.set_pending(pending);
        b.clear_pending(None);
        assert!(a.delete_pending());
        assert!(!b.delete_pending());
        let second = PendingFileDeletion::try_from_disposition(&b.location())?;
        let second_target = second.target();
        links.set_pending(second);
        assert_eq!(links.pending_links(), 2);
        assert!(a.cleanup(None).is_none());
        assert_eq!(links.claim_deletion(), FileCleanupDisposition::Retained);
        assert!(same_a.cleanup(None).is_none());
        assert_eq!(
            links.claim_deletion(),
            FileCleanupDisposition::Delete(first_target)
        );
        links.finish_deletion(first_target, LinkDeletionOutcome::Removed);
        assert!(b.cleanup(None).is_none());
        assert_eq!(links.claim_deletion(), FileCleanupDisposition::Retained);
        assert!(other_b.cleanup(None).is_none());
        assert_eq!(
            links.claim_deletion(),
            FileCleanupDisposition::Delete(second_target)
        );
        links.finish_deletion(second_target, LinkDeletionOutcome::Removed);
        assert_eq!(links.pending_links(), 0);
        // A later entry with the same spelling must have a fresh live identity.
        let fresh_a = links.acquire(&location(b"a")?)?;
        assert!(!fresh_a.delete_pending());
        assert!(a.delete_pending());
        let pending = PendingFileDeletion::try_from_disposition(&fresh_a.location())?;
        let target = pending.target();
        links.set_pending(pending);
        assert!(fresh_a.cleanup(None).is_none());
        assert_eq!(
            links.claim_deletion(),
            FileCleanupDisposition::Delete(target)
        );
        links.finish_deletion(target, LinkDeletionOutcome::Removed);
        Ok(())
    }

    #[test]
    fn directory_watcher_admission_follows_delete_and_cancel_across_open_kinds() -> DriverResult<()>
    {
        let mut links = OpenedLocations::new();
        let name = b"watched-directory";
        let named = links.acquire(&location(name)?)?;
        let reference =
            OpenedLocation::FileReference(crate::metadata::WindowsFileId::from_u64(16)?);
        let by_id = links.acquire(&reference)?;

        // The directory check selects its sole namespace link even if the
        // current watch was opened by ID and has no selected name.
        assert_eq!(links.ensure_openable(None), Ok(()));
        let disposition = PendingFileDeletion::try_from_disposition(&named.location())?;
        links.set_pending(disposition);
        assert!(!by_id.delete_pending());
        assert_eq!(links.ensure_openable(None), Err(DriverError::DeletePending));
        named.clear_pending(None);
        assert_eq!(links.ensure_openable(None), Ok(()));

        // Create-time deletion is not cancelled by ordinary disposition.
        let delete_on_close = PendingFileDeletion::try_from_delete_on_close(&named.location())?;
        links.set_pending(delete_on_close);
        named.clear_pending(None);
        assert_eq!(links.ensure_openable(None), Err(DriverError::DeletePending));
        Ok(())
    }

    #[test]
    fn mandatory_deletion_retains_its_target_through_defer_and_pre_effect_abort() -> DriverResult<()>
    {
        let mut links = OpenedLocations::new();
        let a = links.acquire(&location(b"a")?)?;
        let pending = PendingFileDeletion::try_from_delete_on_close(&a.location())?;
        let target = pending.target();
        links.set_pending(pending);
        a.clear_pending(None);
        let replacement = PendingFileDeletion::try_from_disposition(&a.location())?;
        links.set_pending(replacement);
        assert!(a.cleanup(None).is_none());
        assert_eq!(
            links.claim_deletion(),
            FileCleanupDisposition::Delete(target)
        );
        assert_eq!(links.claim_deletion(), FileCleanupDisposition::Retained);
        links.finish_deletion(target, LinkDeletionOutcome::Deferred);
        drop(a);
        assert_eq!(links.pending_links(), 1);
        assert_eq!(
            links.claim_deletion(),
            FileCleanupDisposition::Delete(target)
        );
        links.finish_deletion(target, LinkDeletionOutcome::Aborted);
        assert!(links.acquire(&location(b"a")?).is_ok());
        Ok(())
    }

    #[test]
    fn paging_owner_deletion_waits_for_its_cleanup_and_remaining_control_handles()
    -> DriverResult<()> {
        let mut links = OpenedLocations::new();
        let owner = links.acquire(&location(b"paging")?)?;
        let deletion = PendingFileDeletion::try_from_delete_on_close(&owner.location())?;
        let target = deletion.target();
        owner.arm_paging_cleanup(deletion);
        let control = links.acquire(&location(b"paging")?)?;
        assert_eq!(links.ensure_openable(Some(&location(b"paging")?)), Ok(()));
        assert!(!owner.delete_pending());
        assert!(control.cleanup(None).is_none());
        assert_eq!(links.claim_deletion(), FileCleanupDisposition::Retained);
        let remaining = links.acquire(&location(b"paging")?)?;
        assert!(owner.cleanup(None).is_none());
        assert_eq!(
            links.ensure_openable(Some(&location(b"paging")?)),
            Err(DriverError::DeletePending)
        );
        assert_eq!(links.claim_deletion(), FileCleanupDisposition::Retained);
        assert!(remaining.cleanup(None).is_none());
        assert_eq!(
            links.claim_deletion(),
            FileCleanupDisposition::Delete(target)
        );
        links.finish_deletion(target, LinkDeletionOutcome::Removed);
        Ok(())
    }

    #[test]
    fn deferred_links_survive_named_handle_close_until_the_inode_cleanup_collects_them()
    -> DriverResult<()> {
        let mut links = OpenedLocations::new();
        let inode = links.acquire(&OpenedLocation::FileReference(
            crate::metadata::WindowsFileId::from_u64(16)?,
        ))?;
        let handles = [
            links.acquire(&location(b"a")?)?,
            links.acquire(&location(b"b")?)?,
        ];
        for handle in &handles {
            let pending = PendingFileDeletion::try_from_disposition(&handle.location())?;
            links.set_pending(pending);
            assert!(handle.cleanup(None).is_none());
        }
        let FileCleanupDisposition::Delete(first) = links.claim_deletion() else {
            return Err(DriverError::InternalInvariantViolation);
        };
        let FileCleanupDisposition::Delete(second) = links.claim_deletion() else {
            return Err(DriverError::InternalInvariantViolation);
        };
        links.finish_deletion(first, LinkDeletionOutcome::Deferred);
        links.finish_deletion(second, LinkDeletionOutcome::Deferred);
        drop(handles);
        assert_eq!(links.pending_links(), 2);
        assert!(inode.cleanup(None).is_none());
        let FileCleanupDisposition::Delete(first) = links.claim_deletion() else {
            return Err(DriverError::InternalInvariantViolation);
        };
        let FileCleanupDisposition::Delete(second) = links.claim_deletion() else {
            return Err(DriverError::InternalInvariantViolation);
        };
        assert_ne!(first, second);
        assert_eq!(links.claim_deletion(), FileCleanupDisposition::Retained);
        links.finish_deletion(first, LinkDeletionOutcome::Removed);
        links.finish_deletion(second, LinkDeletionOutcome::Removed);
        assert_eq!(links.pending_links(), 0);
        Ok(())
    }

    #[test]
    fn repeated_coalescence_reuses_redirect_slots_with_the_first_handle_open() -> DriverResult<()> {
        let mut links = OpenedLocations::new();
        let first = links.acquire(&location(b"first")?)?;
        let mut current = links.acquire(&location(b"initial")?)?;
        first
            .prepare_merge(&location(b"initial")?, location(b"initial")?)?
            .publish();
        for index in 0..64_u8 {
            let name = [b'n', b'A' + index / 16, b'A' + index % 16];
            let next = links.acquire(&location(&name)?)?;
            current
                .prepare_merge(&location(&name)?, location(&name)?)?
                .publish();
            current = next;
            assert_eq!(*first.location(), location(&name)?);
        }
        assert_eq!(
            borrow(links.table.as_ref().unwrap_or_else(corruption).get())
                .slots
                .len(),
            3
        );

        let reopened = links.acquire(&location(b"first")?)?;
        let pending = PendingFileDeletion::try_from_disposition(&first.location())?;
        let target = pending.target();
        links.set_pending(pending);
        assert!(current.delete_pending());
        assert!(!reopened.delete_pending());
        assert!(first.cleanup(None).is_none());
        assert_eq!(links.claim_deletion(), FileCleanupDisposition::Retained);
        assert!(current.cleanup(None).is_none());
        assert_eq!(
            links.claim_deletion(),
            FileCleanupDisposition::Delete(target)
        );
        links.finish_deletion(target, LinkDeletionOutcome::Removed);
        assert_eq!(*reopened.location(), location(b"first")?);
        Ok(())
    }

    #[test]
    fn prepared_rename_keeps_its_intermediate_slot_until_abort() -> DriverResult<()> {
        let mut links = OpenedLocations::new();
        let first = links.acquire(&location(b"first")?)?;
        let middle = links.acquire(&location(b"middle")?)?;
        let successor = links.acquire(&location(b"successor")?)?;
        let index = middle.identity.index();
        first
            .prepare_merge(&location(b"middle")?, location(b"middle")?)?
            .publish();
        let aborted = middle.prepare_rename(location(b"never published")?)?;
        middle
            .prepare_merge(&location(b"successor")?, location(b"successor")?)?
            .publish();
        drop(middle);

        let filler = links.acquire(&location(b"filler")?)?;
        assert_ne!(filler.identity.index(), index);
        assert_eq!(*first.location(), location(b"successor")?);
        assert_eq!(aborted.source.index(), index);
        drop(aborted);

        let reused = links.acquire(&location(b"middle")?)?;
        assert_eq!(reused.identity.index(), index);
        assert_eq!(*reused.location(), location(b"middle")?);
        assert_eq!(*first.location(), location(b"successor")?);
        assert_eq!(*successor.location(), location(b"successor")?);
        assert_eq!(*filler.location(), location(b"filler")?);
        Ok(())
    }

    #[test]
    fn coalesced_handles_follow_chained_renames_and_share_one_deletion() -> DriverResult<()> {
        let mut links = OpenedLocations::new();
        let a = links.acquire(&location(b"a")?)?;
        let same_a = links.acquire(&location(b"a")?)?;
        let b = links.acquire(&location(b"b")?)?;
        let c = links.acquire(&location(b"c")?)?;
        let b_location = b.location().try_to_owned_location()?;
        let aborted = a.prepare_merge(&b_location, location(b"b")?)?;
        drop(aborted);
        assert_eq!(*a.location(), location(b"a")?);
        a.prepare_merge(&b_location, location(b"b")?)?.publish();
        b.prepare_rename(location(b"renamed")?)?.publish();
        assert_eq!(*same_a.location(), location(b"renamed")?);
        let c_location = c.location().try_to_owned_location()?;
        b.prepare_merge(&c_location, location(b"c")?)?.publish();
        assert_eq!(*a.location(), location(b"c")?);
        assert!(!a.controls_original_link());
        assert!(!b.controls_original_link());
        assert!(c.controls_original_link());
        let reopened = links.acquire(&location(b"c")?)?;
        let reused_a = links.acquire(&location(b"a")?)?;
        let pending = PendingFileDeletion::try_from_disposition(&a.location())?;
        let target = pending.target();
        links.set_pending(pending);
        assert!(c.delete_pending());
        assert!(reopened.delete_pending());
        assert!(!reused_a.delete_pending());
        for handle in [&a, &same_a, &b, &c] {
            assert!(handle.cleanup(None).is_none());
            assert_eq!(links.claim_deletion(), FileCleanupDisposition::Retained);
        }
        assert!(reopened.cleanup(None).is_none());
        assert_eq!(
            links.claim_deletion(),
            FileCleanupDisposition::Delete(target)
        );
        links.finish_deletion(target, LinkDeletionOutcome::Removed);
        drop((a, same_a, b, c, reopened, reused_a));
        // Retired aliases release their destination references; slots remain reusable.
        for _ in 0..128 {
            drop(links.acquire(&location(b"fresh")?)?);
        }
        assert!(
            borrow(links.table.as_ref().unwrap_or_else(corruption).get())
                .slots
                .len()
                <= 4
        );
        Ok(())
    }
}
