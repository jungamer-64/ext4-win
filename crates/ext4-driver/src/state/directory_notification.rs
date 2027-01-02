//! Directory-change registration, encoding, publication, and cleanup.

use super::*;
use crate::access_authority::AccessAuthority;
use core::cell::Cell;
use ext4_shared::Shared;

/// One validated directory-notification registration owned by a FILE_OBJECT.
#[derive(Debug)]
pub(crate) struct DirectoryNotificationRegistration {
    /// Exact notification identity retained until delegation to the volume notifier.
    owner: DirectoryWatchOwner,
    /// Recursive observation is owned by this individual registration.
    subtree: bool,
    /// Supported Windows completion-filter bits.
    completion_filter: wdk_sys::ULONG,
}

impl DirectoryNotificationRegistration {
    /// Builds one registration after the request boundary has rejected unsupported semantics.
    pub(crate) const fn new(
        owner: DirectoryWatchOwner,
        completion_filter: wdk_sys::ULONG,
        subtree: bool,
    ) -> Self {
        Self {
            owner,
            completion_filter,
            subtree,
        }
    }
}

/// Per-open notify admission, separate from the namespace link's cancellable disposition.
/// Closing the open ends this state; canceling deletion does not reset it.
#[derive(Debug)]
pub(super) struct DirectoryWatchAdmission {
    /// This open has already marked its directory for deletion through SetInformation.
    disposition_deleted: Cell<bool>,
}

impl DirectoryWatchAdmission {
    /// Starts before this open has issued any delete disposition.
    pub(super) const fn new() -> Self {
        Self {
            disposition_deleted: Cell::new(false),
        }
    }

    /// Closes notify admission for this open only, without changing the namespace link.
    pub(super) fn mark_disposition_deleted(&self) {
        self.disposition_deleted.set(true);
    }

    /// Applies the sticky disposition mark and the open's existing create-time policy.
    /// Independent opens still follow the namespace admission gate while a link is pending.
    /// # Errors
    /// Returns delete-pending if this open itself marked the directory for deletion.
    pub(super) fn require(&self, create: CreateDeletion) -> DriverResult<()> {
        if self.disposition_deleted.get() || create != CreateDeletion::Retain {
            Err(DriverError::DeletePending)
        } else {
            Ok(())
        }
    }
}

/// Owning reference to one open's distinct FsRtl key and retained name descriptor.
/// The key is the pinned descriptor's address; its contents encode the watched directory.
#[derive(Debug)]
pub(crate) struct DirectoryWatchOwner {
    /// Shared pin keeps the same descriptor live in the handle, register call and notifier.
    name: Shared<Pin<Box<DirectoryNotificationDirectoryName>>>,
}

impl DirectoryWatchOwner {
    /// Allocates a distinct watch identity for an open, reusing the existing synthetic encoding.
    /// # Errors
    /// Returns a name or shared allocation failure before any native registration.
    pub(super) fn try_new(directory: DirectoryNodeId) -> DriverResult<Self> {
        let name = Shared::try_new(DirectoryNotificationDirectoryName::try_new(directory)?)?;
        Ok(Self { name })
    }

    /// Acquires one more owner without copying its pinned name storage.
    /// # Errors
    /// Returns reference exhaustion before native handoff.
    pub(super) fn try_acquire(&self) -> DriverResult<Self> {
        Ok(Self {
            name: self.name.try_acquire()?,
        })
    }

    /// Directory selected by the opened handle, independent of its namespace spelling.
    fn directory(&self) -> DirectoryNodeId {
        self.name.get().as_ref().get_ref().directory
    }

    /// Borrows the exact descriptor while at least this owner retains the pin.
    pub(super) fn descriptor(&self) -> &UNICODE_STRING {
        self.name.get().descriptor()
    }

    /// FsRtl compares this unique key but does not dereference it as a CCB.
    fn key(&self) -> NonNull<c_void> {
        NonNull::from(self.descriptor()).cast()
    }
}

/// Conservative rundown index. FsRtl remains the authority for individual pending IRPs.
/// An owner may stay indexed after the native watch completes on its own.
struct DirectoryWatchOwners {
    /// Dense live prefix followed by spare slots; no row owns another row.
    slots: DriverVec<Option<DirectoryWatchOwner>>,
}

impl DirectoryWatchOwners {
    /// Starts with no native owners and no allocated slots.
    const fn new() -> Self {
        Self {
            slots: DriverVec::new(),
        }
    }

    /// Allocates empty slots while the current index is still published.
    /// # Errors
    /// Returns a capacity or allocation failure without taking the current owners.
    fn try_with_slots(count: usize) -> DriverResult<Self> {
        let mut slots = DriverVec::try_with_capacity(count)?;
        while slots.len() < count {
            slots
                .push_reserved_owned(None)
                .map_err(|error| error.into_parts().0)?;
        }
        Ok(Self { slots })
    }

    /// Finds an already retained exact key without allocation.
    fn contains(&self, owner: &DirectoryWatchOwner) -> bool {
        self.iter().any(|entry| entry.key() == owner.key())
    }

    /// Returns the next capacity only when there is no spare slot.
    /// # Errors
    /// Returns resource exhaustion when a full index cannot double its slot count.
    fn growth_capacity(&self) -> DriverResult<Option<usize>> {
        if self.slots.iter().any(Option::is_none) {
            return Ok(None);
        }
        let count = self
            .slots
            .len()
            .checked_mul(2)
            .ok_or(DriverError::InsufficientResources)?;
        Ok(Some(count.max(4)))
    }

    /// Borrows the owners only for the duration of the local index operation.
    fn iter(&self) -> impl Iterator<Item = &DirectoryWatchOwner> {
        self.slots.iter().filter_map(Option::as_ref)
    }

    /// Retains one prepared owner, leaving duplicate and retired storage with the caller.
    /// # Errors
    /// Missing preparation for a new key leaves the published owner set unchanged.
    fn remember(
        &mut self,
        prepared: &mut Option<DirectoryWatchOwner>,
        growth: &mut Option<Self>,
    ) -> DriverResult<()> {
        let owner = prepared
            .as_ref()
            .ok_or(DriverError::InternalInvariantViolation)?;
        if self.contains(owner) {
            return Ok(());
        }
        if let Some(spare) = self
            .slots
            .as_mut_slice()
            .iter_mut()
            .find(|slot| slot.is_none())
        {
            core::mem::swap(spare, prepared);
            return Ok(());
        }

        let growth = growth
            .as_mut()
            .ok_or(DriverError::InternalInvariantViolation)?;
        let (prefix, [spare, ..]) = growth
            .slots
            .as_mut_slice()
            .split_at_mut_checked(self.slots.len())
            .ok_or(DriverError::InternalInvariantViolation)?
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        // The prepared replacement is empty. Validate that before any ownership transfer.
        if spare.is_some() || prefix.iter().any(Option::is_some) {
            return Err(DriverError::InternalInvariantViolation);
        }
        core::mem::swap(spare, prepared);
        for (old, new) in self.slots.as_mut_slice().iter_mut().zip(prefix) {
            core::mem::swap(old, new);
        }
        core::mem::swap(self, growth);
        Ok(())
    }

    /// Removes an open's exact native key without releasing its pin.
    fn forget(&mut self, owner: &DirectoryWatchOwner) -> Option<DirectoryWatchOwner> {
        self.extract(|entry| entry.key() == owner.key())
    }

    /// Moves one existing owner out before native completion.
    fn take_from_directory(&mut self, directory: DirectoryNodeId) -> Option<DirectoryWatchOwner> {
        self.extract(|entry| entry.directory() == directory)
    }

    /// Moves the last live owner into the vacated slot without allocating or releasing a pin.
    fn extract(
        &mut self,
        matches: impl Fn(&DirectoryWatchOwner) -> bool,
    ) -> Option<DirectoryWatchOwner> {
        let index = self
            .slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(&matches))?;
        let last = self.slots.iter().rposition(Option::is_some)?;
        let (earlier, [tail, ..]) = self.slots.as_mut_slice().split_at_mut_checked(last)? else {
            return None;
        };
        if index != last {
            core::mem::swap(earlier.get_mut(index)?, tail);
        }
        tail.take()
    }
}

/// Namespace name-change action exposed through directory notifications.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirectoryChangeAction {
    /// A child was created.
    Added,
    /// A child was removed.
    Removed,
    /// An existing name now resolves to different file metadata.
    Modified,
    /// A child is being reported under its former name.
    RenamedOldName,
    /// A child is being reported under its replacement name.
    RenamedNewName,
}

impl DirectoryChangeAction {
    /// Returns the WDK FILE_ACTION payload for this namespace mutation.
    pub(super) const fn as_ulong(self) -> wdk_sys::ULONG {
        match self {
            Self::Added => wdk_sys::FILE_ACTION_ADDED,
            Self::Removed => wdk_sys::FILE_ACTION_REMOVED,
            Self::Modified => wdk_sys::FILE_ACTION_MODIFIED,
            Self::RenamedOldName => wdk_sys::FILE_ACTION_RENAMED_OLD_NAME,
            Self::RenamedNewName => wdk_sys::FILE_ACTION_RENAMED_NEW_NAME,
        }
    }
}

/// Committed namespace mutation prepared before its ext4 transaction is published.
#[derive(Debug)]
pub(crate) struct DirectoryChange {
    /// Removing-link data admitted before staging and cached only after publication.
    pub(super) tunnel: Option<Box<crate::kernel::name_tunnel::TunnelRemoval>>,
    /// Anchored names and crossed-directory access projections prepared together.
    path: DirectoryNotificationPath,
    /// FILE_NOTIFY_CHANGE_FILE_NAME or FILE_NOTIFY_CHANGE_DIR_NAME.
    pub(super) completion_filter: wdk_sys::ULONG,
    /// FILE_ACTION_* payload written to matching watcher buffers.
    pub(super) action: DirectoryChangeAction,
}

impl DirectoryChange {
    /// Selects an enumeration change whose parent still needs a checked grant exclusion.
    pub(crate) fn uncovered_parent(
        changes: &[Self],
        exclusions: &[OplockMutationLease],
    ) -> Option<DirectoryNodeId> {
        changes
            .iter()
            .map(|change| match change.path.steps.as_slice().first() {
                Some(DirectoryNotificationStep::Direct { parent, .. }) => *parent,
                _ => KernelWideInconsistency::completion_reactor_state_corruption().bugcheck(),
            })
            .find(|parent| {
                !exclusions
                    .iter()
                    .any(|held| held.covers_node(NodeId::Directory(*parent)))
            })
    }

    /// Captures cache data before mutation; publication remains tied to this event.
    /// # Errors
    /// Returns namespace metadata, encoding or allocation failures before staging writes.
    pub(crate) fn with_tunnel(
        mut self,
        read: &mut impl ext4_core::CommittedReadPass,
        parent: DirectoryNodeId,
        name: &Ext4Name,
        node: NodeId,
        names: &crate::namespace::NameIndex,
    ) -> DriverResult<Self> {
        let removal = if let NodeId::Directory(directory) = node {
            if self.action == DirectoryChangeAction::Removed {
                Some(crate::kernel::name_tunnel::TunnelRemoval::directory(
                    read, directory,
                )?)
            } else {
                None
            }
        } else {
            crate::kernel::name_tunnel::TunnelRemoval::prepare(read, parent, name, node, names)?
        };
        self.tunnel = match removal {
            Some(removal) => Some(memory::boxed_try_with(|| Ok(removal))?),
            None => None,
        };
        Ok(self)
    }
    /// Builds a namespace change event for one parent/name/node tuple.
    /// # Errors
    ///
    /// Returns an encoding, length, or allocation error while preparing the notification payload.
    pub(crate) fn new(
        read: &mut impl ext4_core::CommittedReadPass,
        authority: AccessAuthority<'_>,
        parent: DirectoryNodeId,
        name: &Ext4Name,
        node: NodeId,
        action: DirectoryChangeAction,
    ) -> DriverResult<Self> {
        let completion_filter = if matches!(node, NodeId::Directory(_)) {
            wdk_sys::FILE_NOTIFY_CHANGE_DIR_NAME
        } else {
            wdk_sys::FILE_NOTIFY_CHANGE_FILE_NAME
        };
        Ok(Self {
            path: DirectoryNotificationPath::prepare(read, authority, parent, name)?,
            tunnel: None,
            completion_filter,
            action,
        })
    }

    /// Prepares an actual metadata transition for one reachable link.
    /// # Errors
    /// Returns ancestry, encoding or allocation failure before any media write.
    pub(crate) fn modified(
        read: &mut impl ext4_core::CommittedReadPass,
        authority: AccessAuthority<'_>,
        parent: DirectoryNodeId,
        name: &Ext4Name,
        filter: u32,
    ) -> DriverResult<Self> {
        Ok(Self::modified_path(
            DirectoryNotificationPath::prepare(read, authority, parent, name)?,
            filter,
        ))
    }

    /// Observes a non-root directory's containing link and moves its projected name into the event.
    /// # Errors
    /// Returns parent-link, ancestry, encoding, or allocation failure before publication.
    pub(crate) fn modified_directory(
        read: &mut impl ext4_core::CommittedReadPass,
        authority: AccessAuthority<'_>,
        directory: DirectoryNodeId,
        filter: u32,
    ) -> DriverResult<Self> {
        let link = crate::namespace::directory_parent(read, directory)?;
        // The projected name came from a valid ext4 component. Encoding it back to
        // UTF-8 and decoding again would reproduce exactly the same UTF-16 units.
        Ok(Self::modified_path(
            DirectoryNotificationPath::prepare_projected(
                read,
                authority,
                link.directory,
                link.name,
            )?,
            filter,
        ))
    }

    /// Binds the metadata filter and action to a complete notification path.
    fn modified_path(path: DirectoryNotificationPath, filter: u32) -> Self {
        Self {
            path,
            tunnel: None,
            completion_filter: filter,
            action: DirectoryChangeAction::Modified,
        }
    }

    /// Builds the metadata-change event required when one exact file link is replaced in place.
    /// # Errors
    ///
    /// Returns an encoding, length, or allocation error while preparing the notification payload.
    pub(crate) fn hard_link_replaced(
        read: &mut impl ext4_core::CommittedReadPass,
        authority: AccessAuthority<'_>,
        parent: DirectoryNodeId,
        name: &Ext4Name,
    ) -> DriverResult<Self> {
        const FILTER: wdk_sys::ULONG = wdk_sys::FILE_NOTIFY_CHANGE_ATTRIBUTES
            | wdk_sys::FILE_NOTIFY_CHANGE_SIZE
            | wdk_sys::FILE_NOTIFY_CHANGE_LAST_WRITE
            | wdk_sys::FILE_NOTIFY_CHANGE_LAST_ACCESS
            | wdk_sys::FILE_NOTIFY_CHANGE_CREATION
            | wdk_sys::FILE_NOTIFY_CHANGE_SECURITY
            | wdk_sys::FILE_NOTIFY_CHANGE_EA;
        Ok(Self {
            path: DirectoryNotificationPath::prepare(read, authority, parent, name)?,
            tunnel: None,
            completion_filter: FILTER,
            action: DirectoryChangeAction::Modified,
        })
    }
}

/// Why the actor extracted a watch owner from the native-registration index.
enum WatchRundown {
    /// The open's terminal cleanup consumes its native watch.
    HandleCleanup,
    /// A SetInformation accepted directory deletion before removing the name.
    DeletePending,
}

/// Opaque FsRtl notification list owned by one mounted VCB.
pub(crate) struct DirectoryChangeNotifier {
    /// Sole actor's owners, released before synchronous native completion.
    watch_owners: Cell<DirectoryWatchOwners>,
    /// Native list and synchronization object, initialized only after the VCB has a stable Box
    /// allocation. FsRtl synchronizes access to the opaque list internally.
    #[cfg(not(test))]
    native: UnsafeCell<NativeDirectoryChangeNotifier>,
    /// Whether `native` has been initialized and can be passed to FsRtl.
    #[cfg(not(test))]
    initialized: bool,
}

/// Native FsRtl notification storage whose list links must point at its final address.
#[cfg(not(test))]
struct NativeDirectoryChangeNotifier {
    /// Opaque volume-wide synchronization state allocated by FsRtl.
    sync: PNOTIFY_SYNC,
    /// Head of the FsRtl-owned notification list.
    list_head: LIST_ENTRY,
}

impl DirectoryChangeNotifier {
    /// Creates uninitialized notifier storage before the VCB reaches a stable heap address.
    pub(super) const fn uninitialized() -> Self {
        #[cfg(not(test))]
        {
            Self {
                watch_owners: Cell::new(DirectoryWatchOwners::new()),
                native: UnsafeCell::new(NativeDirectoryChangeNotifier {
                    sync: core::ptr::null_mut(),
                    list_head: LIST_ENTRY {
                        Flink: core::ptr::null_mut(),
                        Blink: core::ptr::null_mut(),
                    },
                }),
                initialized: false,
            }
        }
        #[cfg(test)]
        {
            Self {
                watch_owners: Cell::new(DirectoryWatchOwners::new()),
            }
        }
    }

    /// Initializes FsRtl notification state at the VCB's final address.
    /// # Errors
    ///
    /// Returns an error when FsRtl cannot allocate the volume synchronization object or this
    /// lifecycle transition is attempted twice.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "FsRtl notification needs an address-stable LIST_ENTRY and synchronization pointer that are initialized in place inside the VCB"
        )
    )]
    pub(super) fn initialize(&mut self) -> DriverResult<()> {
        #[cfg(not(test))]
        {
            if self.initialized {
                return Err(DriverError::InternalInvariantViolation);
            }
            let native = self.native.get();
            let list_head = unsafe {
                // SAFETY: `self` is the VCB's final Box allocation, so this
                // embedded LIST_ENTRY has a stable address for its lifetime.
                core::ptr::addr_of_mut!((*native).list_head)
            };
            unsafe {
                // SAFETY: The head points to its own empty-list links before
                // FsRtl receives the list for the first time.
                (*list_head).Flink = list_head;
            }
            unsafe {
                // SAFETY: The same initialized list head owns both links.
                (*list_head).Blink = list_head;
            }
            let sync = unsafe {
                // SAFETY: `sync` is writable VCB-owned storage that has not
                // yet been initialized by FsRtl.
                core::ptr::addr_of_mut!((*native).sync)
            };
            let status = unsafe {
                // SAFETY: Mount initialization runs at PASSIVE_LEVEL with exclusive
                // ownership of the unpublished VCB's writable synchronization storage.
                // The native boundary catches FsRtl's allocation exception.
                ffi::ext4win_notify_initialize_sync(sync)
            };
            if status != STATUS_SUCCESS {
                return Err(DriverError::InsufficientResources);
            }
            self.initialized = true;
            Ok(())
        }
        #[cfg(test)]
        {
            Ok(())
        }
    }

    /// Verifies that this mounted-volume notifier can accept one IRP transfer.
    /// # Errors
    ///
    /// Returns an error when the mounted VCB notifier was not initialized.
    pub(crate) fn ensure_registration_ready(&self) -> DriverResult<()> {
        #[cfg(not(test))]
        if !self.initialized {
            return Err(DriverError::InternalInvariantViolation);
        }
        Ok(())
    }

    /// Keeps the exact native owner after registration may transfer the IRP.
    /// # Errors
    /// Returns allocation or reference exhaustion before the caller transfers the IRP.
    pub(crate) fn retain_registration(
        &self,
        registration: &DirectoryNotificationRegistration,
    ) -> DriverResult<()> {
        let growth_capacity = self.edit_watch_owners(|owners| {
            (!owners.contains(&registration.owner)).then(|| owners.growth_capacity())
        });
        let Some(growth_capacity) = growth_capacity else {
            return Ok(());
        };
        let mut growth = growth_capacity?
            .map(DirectoryWatchOwners::try_with_slots)
            .transpose()?;
        let mut prepared = Some(registration.owner.try_acquire()?);
        self.edit_watch_owners(|owners| owners.remember(&mut prepared, &mut growth))
    }

    /// Restores the actor's local index before returning detached ownership.
    /// The callback only inspects or swaps prepared slots. It never allocates, frees storage,
    /// invokes native code or lends a mutable reference outside this operation.
    fn edit_watch_owners<R>(&self, edit: impl FnOnce(&mut DirectoryWatchOwners) -> R) -> R {
        let mut owners = self.watch_owners.replace(DirectoryWatchOwners::new());
        let result = edit(&mut owners);
        let empty = self.watch_owners.replace(owners);
        drop(empty);
        result
    }

    /// Gives one queued directory-change IRP to FsRtl for pending completion.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "registration transfers the raw IRP and pinned per-open descriptor to FsRtl with the VCB's native synchronization state"
        )
    )]
    pub(crate) fn register(
        &self,
        target: DispatchTarget,
        registration: DirectoryNotificationRegistration,
        subject: crate::kernel::requestor_subject::NotificationSubject,
    ) -> wdk_sys::NTSTATUS {
        #[cfg(not(test))]
        {
            let native = self.native.get();
            let sync = unsafe {
                // SAFETY: `initialized` guarantees FsRtl populated this
                // mounted VCB's synchronization pointer.
                (*native).sync
            };
            let list_head = unsafe {
                // SAFETY: The native storage stays pinned inside the mounted
                // VCB and FsRtl synchronizes access to the list links.
                core::ptr::addr_of_mut!((*native).list_head)
            };
            unsafe {
                // SAFETY: The IRP was removed from the driver queue and its
                // unique completion owner is intentionally transferring it to
                // FsRtl. The retained watch owner keeps both key and descriptor pinned.
                ffi::ext4win_notify_register(
                    sync,
                    list_head,
                    registration.owner.key().as_ptr(),
                    NonNull::from(registration.owner.descriptor())
                        .as_ptr()
                        .cast(),
                    registration.completion_filter,
                    u8::from(registration.subtree),
                    target.into_raw_irp(),
                    subject.into_fsrtl(),
                );
            }
            STATUS_PENDING
        }
        #[cfg(test)]
        {
            let DirectoryNotificationRegistration {
                owner,
                completion_filter,
                subtree,
            } = registration;
            core::hint::black_box((target, owner, completion_filter, subtree, subject));
            STATUS_SUCCESS
        }
    }

    /// Reports one committed namespace name change to matching watcher IRPs.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "change reports pass the VCB's native list and synchronization pointer to FsRtl"
        )
    )]
    pub(super) fn report(&self, change: DirectoryChange) {
        #[cfg(not(test))]
        {
            if !self.initialized {
                return;
            }
            change.path.for_each(|target, traversal| {
                let mut full_target_name = target.unicode_string();
                let native = self.native.get();
                let sync = unsafe {
                    // SAFETY: `initialized` guarantees FsRtl populated this
                    // mounted VCB's synchronization pointer.
                    (*native).sync
                };
                let list_head = unsafe {
                    // SAFETY: The native storage stays pinned inside the mounted
                    // VCB and FsRtl synchronizes access to the list links.
                    core::ptr::addr_of_mut!((*native).list_head)
                };
                unsafe {
                    // SAFETY: This runs after the namespace transaction commits
                    // at PASSIVE_LEVEL. FsRtl consumes the event synchronously.
                    wdk_sys::file_system::notify_report_change(
                        sync,
                        list_head,
                        core::ptr::from_mut(&mut full_target_name).cast(),
                        target.name_offset_bytes,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        change.completion_filter,
                        change.action.as_ulong(),
                        core::ptr::from_ref(&traversal).cast_mut().cast(),
                    );
                }
            });
        }
        #[cfg(test)]
        {
            change.path.for_each(|target, traversal| {
                core::hint::black_box((
                    target.unicode_string(),
                    target.name_offset_bytes,
                    change.completion_filter,
                    change.action.as_ulong(),
                    traversal,
                ));
            });
        }
    }

    /// Completes the accepted directory deletion's existing watches with delete-pending.
    /// The ledger already published the namespace state; this does not own or repeat deletion.
    pub(super) fn directory_delete_pending(&self, directory: DirectoryNodeId) {
        loop {
            let row = self.edit_watch_owners(|owners| owners.take_from_directory(directory));
            let Some(owner) = row else { return };
            self.finish_native_watch(&owner, WatchRundown::DeletePending);
        }
    }

    /// Ends one open's rundown obligation, if still held by this notifier.
    pub(crate) fn cleanup(&self, owner: &DirectoryWatchOwner) {
        let retained = self.edit_watch_owners(|owners| owners.forget(owner));
        if let Some(owner) = retained {
            self.finish_native_watch(&owner, WatchRundown::HandleCleanup);
        }
    }

    /// Completes or clears the exact native key after extracting its owning index entry.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the extracted owner pins the key and the mounted actor retains the native notify list through synchronous completion"
        )
    )]
    fn finish_native_watch(&self, owner: &DirectoryWatchOwner, rundown: WatchRundown) {
        #[cfg(not(test))]
        if self.initialized {
            let native = self.native.get();
            let sync = unsafe {
                // SAFETY: Initialization populated the mounted notifier's retained sync pointer.
                (*native).sync
            };
            let list = unsafe {
                // SAFETY: The pinned notifier owns this list head for the actor's lifetime.
                core::ptr::addr_of_mut!((*native).list_head)
            };
            let key = owner.key().as_ptr();
            if let WatchRundown::DeletePending = rundown {
                unsafe {
                    // SAFETY: Owner pins this exact FsRtl key and no index or ledger borrow
                    // survives extraction. The documented NULL-IRP path completes the watches.
                    ffi::ext4win_notify_delete_pending(sync, list, key);
                }
            }
            unsafe {
                // SAFETY: The same owner and initialized list remain live. Clearing the old
                // native state also allows other opens to register after disposition cancellation.
                wdk_sys::file_system::notify_cleanup(sync, list, key);
            }
        }
        #[cfg(test)]
        core::hint::black_box((owner, rundown));
    }

    /// Completes all watches when the volume stops admitting work, retaining the native state.
    /// The actor-owned index is empty before native completion and each detached key stays pinned.
    pub(super) fn cleanup_all(&self) {
        let owners = self.watch_owners.replace(DirectoryWatchOwners::new());
        self.withdraw_native_list();
        drop(owners);
    }

    /// Detaches all owners through exclusive VCB teardown without runtime borrows.
    fn take_watch_owners_exclusively(&mut self) -> DirectoryWatchOwners {
        core::mem::replace(self.watch_owners.get_mut(), DirectoryWatchOwners::new())
    }

    /// Withdraws the native list only after its caller has detached and retained the owner index.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the pinned VCB retains the native synchronization through withdrawal with no index borrow"
        )
    )]
    fn withdraw_native_list(&self) {
        #[cfg(not(test))]
        {
            if !self.initialized {
                return;
            }
            let native = self.native.get();
            let sync = unsafe {
                // SAFETY: Initialization populated the VCB-owned synchronization object.
                (*native).sync
            };
            let list_head = unsafe {
                // SAFETY: The pinned VCB owns this list; FsRtl synchronizes native links.
                core::ptr::addr_of_mut!((*native).list_head)
            };
            unsafe {
                // SAFETY: No actor-owned registration can race this volume-wide withdrawal.
                wdk_sys::file_system::notify_cleanup_all(sync, list_head);
            }
        }
        #[cfg(test)]
        core::hint::black_box(self);
    }
}

impl Drop for DirectoryChangeNotifier {
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the VCB's FsRtl notification synchronization is uninitialized through its native routine exactly once"
        )
    )]
    fn drop(&mut self) {
        let owners = self.take_watch_owners_exclusively();
        self.withdraw_native_list();
        #[cfg(not(test))]
        if self.initialized {
            let native = self.native.get();
            let sync_slot = unsafe {
                // SAFETY: The initialized sync pointer is stored in this
                // unique mutable VCB teardown path.
                core::ptr::addr_of_mut!((*native).sync)
            };
            unsafe {
                // SAFETY: The list has been cleaned up and this is the unique
                // FsRtl uninitialization for the mounted VCB.
                ffi::FsRtlNotifyUninitializeSync(sync_slot);
            }
            self.initialized = false;
        }
        drop(owners);
    }
}

impl fmt::Debug for DirectoryChangeNotifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DirectoryChangeNotifier(..)")
    }
}

/// Stable synthetic directory name used only for FsRtl's lexical watcher matching.
#[derive(Debug)]
pub(super) struct DirectoryNotificationDirectoryName {
    /// Directory authenticated for this watch at open admission.
    directory: DirectoryNodeId,
    /// UTF-16 `\\` followed by four private inode-identity code units.
    units: [u16; DIRECTORY_NOTIFICATION_DIRECTORY_UNITS],
    /// FsRtl retains this descriptor pointer until the CCB cleanup transition.
    string: UNICODE_STRING,
    /// Prevents moving the self-referential descriptor after `Buffer` is initialized.
    _pin: PhantomPinned,
}

impl DirectoryNotificationDirectoryName {
    /// Allocates one stable synthetic name for a directory CCB.
    /// # Errors
    ///
    /// The byte length must fit `UNICODE_STRING` before allocation. The fixed encoding fits
    /// that field; allocating the pinned descriptor can still fail.
    pub(super) fn try_new(directory: DirectoryNodeId) -> DriverResult<Pin<Box<Self>>> {
        let units = Self::encode(directory);
        let byte_length = u16::try_from(core::mem::size_of_val(&units))
            .map_err(|_| DriverError::InvalidBufferSize)?;
        let mut name = memory::boxed_try_with(|| {
            Ok(Self {
                directory,
                units,
                string: UNICODE_STRING {
                    Length: byte_length,
                    MaximumLength: byte_length,
                    Buffer: core::ptr::null_mut(),
                },
                _pin: PhantomPinned,
            })
        })?;
        name.string.Buffer = name.units.as_mut_ptr();
        Ok(Box::into_pin(name))
    }

    /// Encodes one directory identity without allocating storage.
    fn encode(directory: DirectoryNodeId) -> [u16; DIRECTORY_NOTIFICATION_DIRECTORY_UNITS] {
        let mut units = [0_u16; DIRECTORY_NOTIFICATION_DIRECTORY_UNITS];
        let mut slots = units.iter_mut();
        if let Some(first) = slots.next() {
            *first = DIRECTORY_NOTIFICATION_SEPARATOR;
        }
        for (slot, byte) in slots.zip(NodeId::Directory(directory).inode().as_u32().to_be_bytes()) {
            *slot = DIRECTORY_NOTIFICATION_INODE_MARKER | u16::from(byte);
        }
        units
    }

    /// Returns the stable descriptor address retained by FsRtl.
    fn descriptor(&self) -> &UNICODE_STRING {
        &self.string
    }
}

impl PartialEq for DirectoryNotificationDirectoryName {
    fn eq(&self, other: &Self) -> bool {
        self.units == other.units
    }
}

impl Eq for DirectoryNotificationDirectoryName {}

/// Full synthetic target path reported to the FsRtl notification package.
#[derive(Debug)]
pub(super) struct DirectoryNotificationTarget {
    /// Complete UTF-16 target, allocated before acceptance and retained through synchronous
    /// reporting.
    pub(super) units: DriverVec<u16>,
    /// UTF-16 byte count of the populated target path.
    pub(super) byte_length: u16,
    /// Byte offset of the final child component inside `units`.
    pub(super) name_offset_bytes: u16,
}

/// Each enclosing watch anchor adds the directory crossed below it. Descriptors and names
/// are built under one committed read pass and identity snapshot before publication.
#[derive(Debug)]
struct DirectoryNotificationPath {
    /// Immediate parent followed by outward traversal; each prefix ends at one watch anchor.
    steps: DriverVec<DirectoryNotificationStep>,
}

/// Direct-child visibility and traversal into another directory have different authority.
#[derive(Debug)]
enum DirectoryNotificationStep {
    /// No traversal beyond the directory whose open handle owns the watch.
    Direct {
        /// Identity from which the immutable direct-child name projection derives.
        parent: DirectoryNodeId,
        /// Synthetic path rooted at this exact parent.
        target: DirectoryNotificationTarget,
    },
    /// Reaching the change from this enclosing anchor crosses another directory.
    Crossed {
        /// Synthetic name for this exact watched-directory identity.
        target: DirectoryNotificationTarget,
        /// Complete aligned projection of the crossed directory's access policy.
        descriptor: TraversalDescriptor,
    },
}

/// Owned access policy of one crossed directory under the volume's selected authority.
#[derive(Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code,
        reason = "the native traversal callback that reads the image is unavailable in host tests"
    )
)]
enum TraversalDescriptor {
    /// Projection prepared for the traverse right alone.
    Posix(ext4_security::Descriptor),
    /// Stored or inherited Windows descriptor.
    Nt(ext4_security::NtDescriptor),
}

impl TraversalDescriptor {
    /// Complete aligned self-relative image.
    #[cfg(not(test))]
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Posix(descriptor) => descriptor.bytes(),
            Self::Nt(descriptor) => descriptor.bytes(),
        }
    }
}

/// Policies of every directory crossed by one path, the deepest directory last.
enum CrossedPolicies {
    /// Projections prepared for the traverse right alone.
    Posix(DriverVec<ext4_security::Descriptor>),
    /// Stored or inherited Windows descriptors.
    Nt(DriverVec<ext4_security::NtDescriptor>),
}

impl CrossedPolicies {
    /// Resolves the current policies before publication. `crossed` starts at the deepest
    /// directory.
    /// # Errors
    /// Propagates metadata, projection and allocation failures.
    fn resolve(
        read: &mut impl ext4_core::CommittedReadPass,
        crossed: &[DirectoryNodeId],
        authority: AccessAuthority<'_>,
    ) -> DriverResult<Self> {
        let map = match authority {
            AccessAuthority::Posix(map) => map,
            AccessAuthority::Nt(volume) => {
                return volume.resolve_ancestors(read, crossed).map(Self::Nt);
            }
        };
        let mut projected = DriverVec::try_with_capacity(crossed.len())?;
        for directory in crossed.iter().rev() {
            let access = read.load_access(NodeId::Directory(*directory))?;
            projected
                .push_reserved_owned(ext4_security::Descriptor::for_request(
                    &access,
                    map,
                    wdk_sys::FILE_TRAVERSE,
                )?)
                .map_err(|error| error.into_parts().0)?;
        }
        Ok(Self::Posix(projected))
    }

    /// Takes the policy of the deepest remaining directory.
    fn pop(&mut self) -> Option<TraversalDescriptor> {
        match self {
            Self::Posix(projected) => projected.pop().map(TraversalDescriptor::Posix),
            Self::Nt(resolved) => resolved.pop().map(TraversalDescriptor::Nt),
        }
    }
}

impl DirectoryNotificationStep {
    /// Borrows the anchored name without granting traversal authority.
    fn target(&self) -> &DirectoryNotificationTarget {
        match self {
            Self::Direct { target, .. } | Self::Crossed { target, .. } => target,
        }
    }
}

impl DirectoryNotificationPath {
    /// Prepares one anchored path for each ancestor before mutation publication.
    /// Synthetic roots identify watched directories by inode, so moving a directory never
    /// invalidates an outstanding watch. Each suffix is the actual relative Windows path.
    /// # Errors
    /// Returns cyclic/malformed ancestry, encoding, length or allocation failures.
    fn prepare(
        read: &mut impl ext4_core::CommittedReadPass,
        authority: AccessAuthority<'_>,
        parent: DirectoryNodeId,
        name: &Ext4Name,
    ) -> DriverResult<Self> {
        Self::prepare_projected(read, authority, parent, WindowsName::from_ext4(name)?)
    }

    /// Moves an ext4-projected component into the ancestor walk.
    /// # Errors
    /// Returns invalid ancestry, encoding, length or allocation failures.
    fn prepare_projected(
        read: &mut impl ext4_core::CommittedReadPass,
        authority: AccessAuthority<'_>,
        mut parent: DirectoryNodeId,
        name: WindowsName,
    ) -> DriverResult<Self> {
        let mut components = DriverVec::new();
        components
            .try_push_owned(name)
            .map_err(|error| error.into_parts().0)?;
        let mut crossed = DriverVec::new();
        let mut targets = DriverVec::new();
        let mut steps = DriverVec::new();
        steps
            .try_push_owned(DirectoryNotificationStep::Direct {
                parent,
                target: DirectoryNotificationTarget::from_components(
                    parent,
                    components.as_slice(),
                )?,
            })
            .map_err(|error| error.into_parts().0)?;
        while parent != DirectoryNodeId::ROOT {
            if crossed.as_slice().contains(&parent) {
                return Err(ext4_core::Error::InvalidDirectoryEntry.into());
            }
            crossed.try_push(parent)?;
            let link = crate::namespace::directory_parent(read, parent)?;
            components
                .try_push_owned(link.name)
                .map_err(|error| error.into_parts().0)?;
            parent = link.directory;
            targets
                .try_push_owned(DirectoryNotificationTarget::from_components(
                    parent,
                    components.as_slice(),
                )?)
                .map_err(|error| error.into_parts().0)?;
        }
        let mut policies = CrossedPolicies::resolve(read, crossed.as_slice(), authority)?;
        // Both start at the deepest crossed directory.
        for target in targets {
            steps
                .try_push_owned(DirectoryNotificationStep::Crossed {
                    target,
                    descriptor: policies
                        .pop()
                        .ok_or(DriverError::InternalInvariantViolation)?,
                })
                .map_err(|error| error.into_parts().0)?;
        }
        Ok(Self { steps })
    }

    /// Lends only complete path prefixes for synchronous native reporting.
    fn for_each(
        &self,
        mut report: impl FnMut(&DirectoryNotificationTarget, NotificationTraversal<'_>),
    ) {
        let mut prefix = self.steps.as_slice();
        while let Some((last, preceding)) = prefix.split_last() {
            report(last.target(), NotificationTraversal { steps: prefix });
            prefix = preceding;
        }
    }
}

/// Immutable descriptors for the exact synthetic watch anchor currently being reported.
#[derive(Debug)]
struct NotificationTraversal<'a> {
    /// Crossed directories, excluding the directory whose handle owns the watch.
    steps: &'a [DirectoryNotificationStep],
}

impl NotificationTraversal<'_> {
    /// Every crossed directory must grant traversal to the same captured subject.
    fn permits(&self, mut check: impl FnMut(&TraversalDescriptor) -> bool) -> bool {
        self.steps.iter().all(|step| match step {
            DirectoryNotificationStep::Direct { .. } => true,
            DirectoryNotificationStep::Crossed { descriptor, .. } => check(descriptor),
        })
    }
}

/// Evaluates prepared access projections while C holds the original token lock.
/// # Safety
/// C lends the live report-local traversal and an already-locked FsRtl-owned subject.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "FsRtl invokes this callback synchronously while both borrowed inputs remain live"
)]
#[unsafe(no_mangle)]
unsafe extern "system" fn ext4win_notification_traverse(
    target: *const NotificationTraversal<'_>,
    subject: *mut wdk_sys::SECURITY_SUBJECT_CONTEXT,
) -> u8 {
    let traversal = unsafe {
        // SAFETY: C passes the borrowed report-local traversal unchanged.
        &*target
    };
    u8::from(traversal.permits(|descriptor| unsafe {
        // SAFETY: RTL built this aligned immutable image; C retains and locks subject.
        ffi::ext4win_notification_check_traverse(
            subject,
            descriptor.bytes().as_ptr().cast_mut().cast(),
        ) != 0
    }))
}

impl DirectoryNotificationTarget {
    /// Encodes an inode anchor followed by leaf-to-root input components in path order.
    /// # Errors
    /// Rejects empty paths, counted-string overflow or allocation failure.
    fn from_components(anchor: DirectoryNodeId, components: &[WindowsName]) -> DriverResult<Self> {
        if components.is_empty() {
            return Err(DriverError::InvalidParameter);
        }
        let prefix = DirectoryNotificationDirectoryName::encode(anchor);
        let unit_count = components
            .iter()
            .try_fold(prefix.len(), |count, component| {
                count
                    .checked_add(1)
                    .and_then(|count| count.checked_add(component.utf16().len()))
                    .ok_or(DriverError::InvalidBufferSize)
            })?;
        let byte_length = unit_count
            .checked_mul(core::mem::size_of::<u16>())
            .and_then(|count| u16::try_from(count).ok())
            .ok_or(DriverError::InvalidBufferSize)?;
        let mut units = DriverVec::try_with_capacity(unit_count)?;
        units.try_extend_from_copy_slice(&prefix)?;
        let mut name_offset_bytes = 0;
        for component in components.iter().rev() {
            units.try_push(DIRECTORY_NOTIFICATION_SEPARATOR)?;
            name_offset_bytes = u16::try_from(core::mem::size_of_val(units.as_slice()))
                .map_err(|_| DriverError::InvalidBufferSize)?;
            units.try_extend_from_copy_slice(component.utf16())?;
        }
        Ok(Self {
            units,
            byte_length,
            name_offset_bytes,
        })
    }

    /// Views this complete target as the layout accepted by FsRtl's PSTRING ABI.
    pub(super) fn unicode_string(&self) -> UNICODE_STRING {
        UNICODE_STRING {
            Length: self.byte_length,
            MaximumLength: self.byte_length,
            Buffer: self.units.as_slice().as_ptr().cast_mut(),
        }
    }
}

/// UTF-16 backslash separator used in FsRtl synthetic paths.
const DIRECTORY_NOTIFICATION_SEPARATOR: u16 = 0x005C;
/// High-byte marker separating encoded inode bytes from Windows path separators.
const DIRECTORY_NOTIFICATION_INODE_MARKER: u16 = 0x0100;
/// `\\` plus four lossless inode-identity units.
pub(super) const DIRECTORY_NOTIFICATION_DIRECTORY_UNITS: usize = 5;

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

    #[test]
    fn metadata_events_require_parent_exclusion_until_publication() -> DriverResult<()> {
        let ledger = FileControlBlockLedger::try_new()?;
        let mut changes = DriverVec::new();
        for name in [97, 98] {
            let mut steps = DriverVec::new();
            steps
                .try_push_owned(DirectoryNotificationStep::Direct {
                    parent: DirectoryNodeId::ROOT,
                    target: DirectoryNotificationTarget::from_components(
                        DirectoryNodeId::ROOT,
                        &[WindowsName::from_utf16(&[name])?],
                    )?,
                })
                .map_err(|error| error.into_parts().0)?;
            changes
                .try_push_owned(DirectoryChange {
                    path: DirectoryNotificationPath { steps },
                    tunnel: None,
                    completion_filter: wdk_sys::FILE_NOTIFY_CHANGE_LAST_WRITE,
                    action: DirectoryChangeAction::Modified,
                })
                .map_err(|error| error.into_parts().0)?;
        }
        assert_eq!(
            DirectoryChange::uncovered_parent(changes.as_slice(), &[]),
            Some(DirectoryNodeId::ROOT)
        );
        let (exclusion, stream) =
            ledger.acquire_node_oplock_mutation(NodeId::Directory(DirectoryNodeId::ROOT))?;
        assert!(stream.is_none());
        let exclusions = [exclusion];
        assert_eq!(
            DirectoryChange::uncovered_parent(changes.as_slice(), &exclusions),
            None
        );
        drop(exclusions);
        assert_eq!(
            DirectoryChange::uncovered_parent(changes.as_slice(), &[]),
            Some(DirectoryNodeId::ROOT)
        );
        Ok(())
    }

    /// Produces distinct valid native policy images for independent traversal decisions.
    /// # Errors
    /// Returns fixture permission or native descriptor construction failure.
    fn traversal_descriptor(mode: u16) -> DriverResult<TraversalDescriptor> {
        let access = ext4_core::Ext4Access::from_mode(ext4_core::Ext4Security::new(
            ext4_core::Ext4Owner::new(
                ext4_core::Ext4Uid::from_u32(1000),
                ext4_core::Ext4Gid::from_u32(100),
            ),
            ext4_core::Ext4Permissions::new(mode)?,
        ));
        Ok(TraversalDescriptor::Posix(
            ext4_security::Descriptor::for_request(
                &access,
                &ext4_security::IdentityMap::empty(),
                wdk_sys::FILE_TRAVERSE,
            )?,
        ))
    }

    #[test]
    fn notify_delete_mark_is_per_open_and_survives_disposition_cancellation() {
        let deleting = DirectoryWatchAdmission::new();
        let independent = DirectoryWatchAdmission::new();
        assert_eq!(deleting.require(CreateDeletion::Retain), Ok(()));
        assert_eq!(
            deleting.require(CreateDeletion::DeleteOnClose),
            Err(DriverError::DeletePending)
        );

        deleting.mark_disposition_deleted();
        // This condition has no mutable link bit to clear on disposition cancellation.
        assert_eq!(
            deleting.require(CreateDeletion::Retain),
            Err(DriverError::DeletePending)
        );
        assert_eq!(independent.require(CreateDeletion::Retain), Ok(()));
    }

    #[test]
    fn notification_rundown_keeps_distinct_open_owners_and_allows_reregistration()
    -> DriverResult<()> {
        let notifier = DirectoryChangeNotifier::uninitialized();
        let first = DirectoryWatchOwner::try_new(DirectoryNodeId::ROOT)?;
        let second = DirectoryWatchOwner::try_new(DirectoryNodeId::ROOT)?;
        assert_ne!(first.key(), second.key());
        let first_registration = DirectoryNotificationRegistration::new(
            first.try_acquire()?,
            wdk_sys::FILE_NOTIFY_CHANGE_FILE_NAME,
            false,
        );
        let second_registration = DirectoryNotificationRegistration::new(
            second.try_acquire()?,
            wdk_sys::FILE_NOTIFY_CHANGE_DIR_NAME,
            true,
        );
        notifier.retain_registration(&first_registration)?;
        notifier.retain_registration(&first_registration)?;
        notifier.retain_registration(&second_registration)?;
        assert_eq!(
            notifier.edit_watch_owners(|owners| owners.iter().count()),
            2
        );

        notifier.cleanup(&second);
        assert_eq!(
            notifier.edit_watch_owners(|owners| owners.iter().count()),
            1
        );
        notifier.directory_delete_pending(DirectoryNodeId::ROOT);
        notifier.directory_delete_pending(DirectoryNodeId::ROOT);
        assert!(notifier.edit_watch_owners(|owners| owners.iter().next().is_none()));

        // After a mutable deletion is canceled, an independent open can reuse its key.
        notifier.retain_registration(&first_registration)?;
        assert_eq!(
            notifier.edit_watch_owners(|owners| owners.iter().count()),
            1
        );
        notifier.cleanup_all();
        notifier.cleanup(&first);
        assert!(notifier.edit_watch_owners(|owners| owners.iter().next().is_none()));
        Ok(())
    }

    #[test]
    fn withdrawn_notification_owner_retains_the_exact_descriptor() -> DriverResult<()> {
        let mut owners = DirectoryWatchOwners::new();
        let registered = DirectoryWatchOwner::try_new(DirectoryNodeId::ROOT)?;
        let key = registered.key();
        let mut prepared = Some(registered.try_acquire()?);
        let mut growth = Some(DirectoryWatchOwners::try_with_slots(4)?);
        owners.remember(&mut prepared, &mut growth)?;
        let pending = owners
            .take_from_directory(DirectoryNodeId::ROOT)
            .ok_or(DriverError::InternalInvariantViolation)?;
        drop(registered);
        assert_eq!(pending.key(), key);
        assert!(owners.take_from_directory(DirectoryNodeId::ROOT).is_none());
        Ok(())
    }

    #[test]
    fn notification_exclusive_rundown_keeps_exact_swap_order_and_drop_ownership() -> DriverResult<()>
    {
        let mut notifier = DirectoryChangeNotifier::uninitialized();
        let first = DirectoryWatchOwner::try_new(DirectoryNodeId::ROOT)?;
        let second = DirectoryWatchOwner::try_new(DirectoryNodeId::ROOT)?;
        let third = DirectoryWatchOwner::try_new(DirectoryNodeId::ROOT)?;
        let fourth = DirectoryWatchOwner::try_new(DirectoryNodeId::ROOT)?;
        for owner in [&first, &second, &third, &fourth] {
            notifier.retain_registration(&DirectoryNotificationRegistration::new(
                owner.try_acquire()?,
                wdk_sys::FILE_NOTIFY_CHANGE_FILE_NAME,
                false,
            ))?;
        }
        notifier.cleanup(&second);
        let remaining = notifier.take_watch_owners_exclusively();
        assert!(notifier.edit_watch_owners(|owners| owners.iter().next().is_none()));
        let expected = [first.key(), fourth.key(), third.key()];
        drop((first, second, third, fourth));
        drop(notifier);
        let mut actual = remaining.iter().map(DirectoryWatchOwner::key);
        for key in expected {
            assert_eq!(actual.next(), Some(key));
        }
        assert_eq!(actual.next(), None);
        Ok(())
    }

    #[test]
    fn flat_notification_index_preserves_live_pins_on_growth_and_refusal() -> DriverResult<()> {
        let notifier = DirectoryChangeNotifier::uninitialized();
        let open = [
            DirectoryWatchOwner::try_new(DirectoryNodeId::ROOT)?,
            DirectoryWatchOwner::try_new(DirectoryNodeId::ROOT)?,
            DirectoryWatchOwner::try_new(DirectoryNodeId::ROOT)?,
            DirectoryWatchOwner::try_new(DirectoryNodeId::ROOT)?,
            DirectoryWatchOwner::try_new(DirectoryNodeId::ROOT)?,
        ];
        let [first, second, third, fourth, fifth] = &open;
        let register = |owner: &DirectoryWatchOwner| {
            notifier.retain_registration(&DirectoryNotificationRegistration::new(
                owner.try_acquire()?,
                wdk_sys::FILE_NOTIFY_CHANGE_FILE_NAME,
                false,
            ))
        };
        for owner in [first, second, third, fourth] {
            register(owner)?;
        }
        register(first)?;
        let check = |expected: &[&DirectoryWatchOwner], capacity| {
            notifier.edit_watch_owners(|owners| {
                assert_eq!(owners.slots.len(), capacity);
                assert!(
                    owners
                        .iter()
                        .map(DirectoryWatchOwner::key)
                        .eq(expected.iter().map(|owner| owner.key()))
                );
            });
        };
        check(&[first, second, third, fourth], 4);

        // A full index without a prepared replacement must return the owner and old index intact.
        let mut prepared = Some(fifth.try_acquire()?);
        assert_eq!(
            notifier.edit_watch_owners(|owners| owners.remember(&mut prepared, &mut None)),
            Err(DriverError::InternalInvariantViolation)
        );
        assert_eq!(
            prepared.as_ref().map(DirectoryWatchOwner::key),
            Some(fifth.key())
        );
        check(&[first, second, third, fourth], 4);
        drop(prepared);

        register(fifth)?;
        check(&[first, second, third, fourth, fifth], 8);
        notifier.cleanup(second);
        check(&[first, fifth, third, fourth], 8);
        register(second)?;
        check(&[first, fifth, third, fourth, second], 8);
        notifier.cleanup_all();
        check(&[], 0);
        Ok(())
    }

    #[test]
    fn recursive_notification_checks_only_the_intervening_directory_prefix() -> DriverResult<()> {
        let name = WindowsName::from_utf16(&[102])?;
        let mut steps = DriverVec::new();
        steps
            .try_push_owned(DirectoryNotificationStep::Direct {
                parent: DirectoryNodeId::ROOT,
                target: DirectoryNotificationTarget::from_components(
                    DirectoryNodeId::ROOT,
                    &[name],
                )?,
            })
            .map_err(|error| error.into_parts().0)?;
        for mode in [0o700, 0o711] {
            steps
                .try_push_owned(DirectoryNotificationStep::Crossed {
                    target: DirectoryNotificationTarget::from_components(
                        DirectoryNodeId::ROOT,
                        &[WindowsName::from_utf16(&[102])?],
                    )?,
                    descriptor: traversal_descriptor(mode)?,
                })
                .map_err(|error| error.into_parts().0)?;
        }
        let path = DirectoryNotificationPath { steps };
        for denied in 1..=2 {
            let DirectoryNotificationStep::Crossed {
                descriptor: blocked,
                ..
            } = path
                .steps
                .as_slice()
                .get(denied)
                .ok_or(DriverError::InternalInvariantViolation)?
            else {
                return Err(DriverError::InternalInvariantViolation);
            };
            let mut decisions = alloc::vec::Vec::new();
            path.for_each(|_, traversal| {
                let allowed = traversal.permits(|descriptor| !core::ptr::eq(descriptor, blocked));
                decisions.push((traversal.steps.len(), allowed));
            });
            assert!(decisions.contains(&(1, true)));
            assert!(decisions.contains(&(2, denied != 1)));
            assert!(decisions.contains(&(3, false)));
        }
        path.for_each(|_, traversal| assert!(traversal.permits(|_| true)));
        Ok(())
    }

    #[test]
    fn ancestor_notification_contains_relative_path_in_component_order() {
        let result = (|| -> DriverResult<()> {
            let components = [
                WindowsName::from_utf16(&[99, 104, 105, 108, 100])?,
                WindowsName::from_utf16(&[115, 117, 98])?,
                WindowsName::from_utf16(&[233, 0xd83d, 0xde00])?,
            ];
            let target =
                DirectoryNotificationTarget::from_components(DirectoryNodeId::ROOT, &components)?;
            assert_eq!(
                target.units.as_slice().get(5..),
                Some(
                    [
                        92_u16, 233, 0xd83d, 0xde00, 92, 115, 117, 98, 92, 99, 104, 105, 108, 100
                    ]
                    .as_slice()
                )
            );
            assert_eq!(target.name_offset_bytes, 28);
            assert_eq!(target.unicode_string().Length, 38);
            assert_eq!(target.unicode_string().MaximumLength, 38);
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn notification_preserves_unicode_and_maximum_component() {
        let result = (|| -> DriverResult<()> {
            let unicode = "\u{e9}\u{1f600}".as_bytes();
            let ascii = [b'a'; 255];
            let mut mixed = ascii;
            crate::memory::copy_exact(
                mixed
                    .get_mut(..unicode.len())
                    .ok_or(DriverError::InternalInvariantViolation)?,
                unicode,
            )?;
            for name in [unicode, ascii.as_slice(), mixed.as_slice()] {
                let component = WindowsName::from_ext4(&Ext4Name::new(name)?)?;
                let roundtrip = WindowsName::from_ext4(&component.to_ext4()?)?;
                let expected: alloc::vec::Vec<u16> = core::str::from_utf8(name)
                    .map_err(|_| DriverError::InvalidName)?
                    .encode_utf16()
                    .collect();
                let target = DirectoryNotificationTarget::from_components(
                    DirectoryNodeId::ROOT,
                    &[component],
                )?;
                let reference = DirectoryNotificationTarget::from_components(
                    DirectoryNodeId::ROOT,
                    &[roundtrip],
                )?;
                assert_eq!(target.units, reference.units);
                assert_eq!(target.byte_length, reference.byte_length);
                assert_eq!(target.name_offset_bytes, reference.name_offset_bytes);
                assert_eq!(target.name_offset_bytes, 12);
                assert_eq!(target.units.as_slice().get(6..), Some(expected.as_slice()));
            }
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }
}
