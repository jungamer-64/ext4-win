//! UUID-scoped immutable identity publication; metadata requests pin one snapshot at admission.

use crate::kernel::configuration_registry::{
    ConfigurationDomain, RegistryStore, SaveOutcome, key_text,
};
use crate::kernel::status::{DriverError, DriverResult};
use crate::memory::{DriverVec, ShortLock};
use alloc::vec::Vec;
use core::cell::RefCell;
use core::sync::atomic::{AtomicPtr, Ordering};
use ext4_core::FilesystemUuid;
use ext4_security::{IdentityMap, MappingReply, MappingSnapshot, PublicationOutcome, Replacement};
use ext4_shared::Shared;
/// Whole identity record and the native query header.
const READ_CAPACITY: usize =
    ext4_security::MAX_MAPPING_BYTES + crate::kernel::configuration_registry::QUERY_HEADER_BYTES;

/// Operation-owned table; acquired access remains independent of later slot publication.
pub(crate) type IdentitySnapshot = Shared<MappingSnapshot>;

/// Inode ownership eligibility fixed before the first path lookup.
#[derive(Clone, Copy, Debug)]
pub(crate) enum CreationIdentity {
    /// This request cannot create a child, so it carries no token principal snapshot.
    ExistingOnly,
    /// Both token principals are explicitly mapped.
    Mapped(ext4_core::Ext4Owner),
    /// The token has no numeric identity. Existing-object opens remain possible.
    Unmapped,
}
impl CreationIdentity {
    /// Requires explicit identity before a child inode can be constructed.
    /// # Errors
    /// Rejects unmapped principals and detects an existing-only request reaching child creation.
    pub(crate) const fn require(self) -> DriverResult<ext4_core::Ext4Owner> {
        match self {
            Self::ExistingOnly => Err(DriverError::InternalInvariantViolation),
            Self::Mapped(owner) => Ok(owner),
            Self::Unmapped => Err(DriverError::AccessDenied),
        }
    }

    /// Selects an inode owner when ownership takes no part in access decisions. An unmapped
    /// creator's file belongs to the owner of its containing directory.
    /// # Errors
    /// Detects an existing-only request reaching child creation.
    pub(crate) const fn or_directory(
        self,
        directory: ext4_core::Ext4Owner,
    ) -> DriverResult<ext4_core::Ext4Owner> {
        match self {
            Self::ExistingOnly => Err(DriverError::InternalInvariantViolation),
            Self::Mapped(owner) => Ok(owner),
            Self::Unmapped => Ok(directory),
        }
    }
}

/// Identity inputs pinned together for one logical create, including restartable resolution.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CreationContext<'a> {
    /// The same authority decides traversal, existing opens and child creation.
    pub(crate) authority: crate::access_authority::AccessAuthority<'a>,
    /// Effective token principals for requests that can create an inode.
    pub(crate) creator: CreationIdentity,
}

/// Mutable publication facts protected by the slot's short native lock.
#[derive(Debug)]
struct SlotState {
    /// One authoritative current table owner.
    active: Shared<MappingSnapshot>,
    /// Known durable generation, independent of applied generation.
    saved: u64,
    /// Persistence/publication phase retained after acknowledgement loss.
    outcome: PublicationOutcome,
    /// Last native failure, or zero.
    status: i32,
    /// One retained worker owns reconciliation or replacement admission.
    busy: bool,
}

/// Shared UUID slot whose critical sections never allocate or perform registry I/O.
#[derive(Debug)]
struct IdentitySlot {
    /// Shared immutable ownership and commit facts protected by one short native lock.
    state: ShortLock<SlotState>,
    /// Equality witness for mount-owned pins. Never dereferenced or used to acquire ownership.
    published: AtomicPtr<MappingSnapshot>,
}
impl IdentitySlot {
    /// Allocates all snapshot storage before a mount or replacement can publish it.
    /// # Errors
    /// Returns a recoverable pool allocation failure.
    fn new(snapshot: MappingSnapshot) -> DriverResult<Self> {
        let saved = snapshot.generation;
        let active = Shared::try_new(snapshot)?;
        Ok(Self {
            published: AtomicPtr::new(core::ptr::from_ref(active.get()).cast_mut()),
            state: ShortLock::new(SlotState {
                active,
                saved,
                outcome: PublicationOutcome::Applied,
                status: 0,
                busy: false,
            }),
        })
    }

    /// Captures independent persistence and application facts together with immutable ownership.
    /// # Errors
    /// Returns finite reference-budget exhaustion.
    fn observe(&self) -> DriverResult<IdentityObservation> {
        self.state.with(|state| {
            Ok(IdentityObservation {
                active: state.active.try_acquire()?,
                saved: state.saved,
                outcome: state.outcome,
                status: state.status,
            })
        })
    }
    /// Publishes a preallocated durable successor; old owners drop outside the critical section.
    fn publish(&self, next: Shared<MappingSnapshot>) {
        let old = self.state.with(|state| {
            state.saved = next.get().generation;
            state.outcome = PublicationOutcome::Applied;
            state.status = 0;
            let old = core::mem::replace(&mut state.active, next);
            // Publish while holding the slot lock so a refresh cannot observe the
            // successor before fast readers can identify it.
            self.published.store(
                core::ptr::from_ref(state.active.get()).cast_mut(),
                Ordering::Release,
            );
            old
        });
        drop(old);
    }
    /// Retains a failed effect phase for reconciliation through the control endpoint.
    fn record_failure(&self, outcome: PublicationOutcome, status: i32) {
        self.state.with(|state| {
            state.outcome = outcome;
            state.status = status;
        });
    }
}
/// An encoded mode is meaningful only within the exact mapping that resolved
/// its principals. Replacing this pin retires both together, even at equal generation.
struct PinnedMapping {
    /// The mount owns this reference independently of admitted operations.
    snapshot: IdentitySnapshot,
    /// Only a complete, ACL-free projection can be identified by inode security alone.
    mode: Option<(ext4_core::Ext4Security, ext4_security::Descriptor)>,
}

/// One immutable table retained by the sole mounted actor between admissions.
/// Control workers publish independently and never access this actor's local pin.
pub(crate) struct MountedIdentity {
    /// The UUID slot outlives all captures from this mount.
    slot: Shared<IdentitySlot>,
    /// The projection can be borrowed without acquiring a fresh identity snapshot.
    pub(crate) descriptors: OpenDescriptors,
}

/// Actor-local descriptor storage. Only the mount's capture path replaces the binding.
pub(crate) struct OpenDescriptors {
    /// Empty until the first request needs a mapping.
    pinned: RefCell<Option<PinnedMapping>>,
}

impl core::fmt::Debug for MountedIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MountedIdentity").finish_non_exhaustive()
    }
}

impl MountedIdentity {
    /// A hit linearizes at the acquire load. The local owner prevents address reuse
    /// throughout comparison and retention, even if a concurrent replacement retires
    /// the table. Reconciliation can replace a table without advancing its generation.
    /// # Errors
    /// Returns reference-budget exhaustion before admitting the operation.
    pub(crate) fn capture(&self) -> DriverResult<IdentitySnapshot> {
        let slot = self.slot.get();
        let Ok(mut pinned) = self.descriptors.pinned.try_borrow_mut() else {
            // A nested capture must not displace a native check's borrowed image.
            return Ok(slot.state.with(|state| state.active.try_acquire())?);
        };
        if let Some(current) = pinned.as_ref()
            && core::ptr::eq(
                slot.published.load(Ordering::Acquire),
                current.snapshot.get(),
            )
        {
            return Ok(current.snapshot.try_acquire()?);
        }
        let snapshot = slot.state.with(|state| state.active.try_acquire())?;
        let operation = snapshot.try_acquire()?;
        *pinned = Some(PinnedMapping {
            snapshot,
            mode: None,
        });
        Ok(operation)
    }
}

impl OpenDescriptors {
    /// Only an ACL-free target under the current pin can share the last complete
    /// descriptor. A suspended request may still hold a different mapping, even
    /// with the same generation number. A miss leaves it free to encode privately.
    /// # Errors
    /// Propagates native projection failures without replacing a valid entry.
    pub(crate) fn open_mode(
        &self,
        map: &IdentityMap,
        access: &ext4_core::Ext4Access,
    ) -> DriverResult<Option<core::cell::Ref<'_, ext4_security::Descriptor>>> {
        if access.acl().is_some() {
            return Ok(None);
        }
        let Ok(mut pinned) = self.pinned.try_borrow_mut() else {
            return Ok(None);
        };
        let Some(current) = pinned.as_mut() else {
            return Ok(None);
        };
        if !core::ptr::eq(&current.snapshot.get().map, map) {
            return Ok(None);
        }
        let key = access.security();
        if current.mode.as_ref().is_none_or(|(mode, _)| *mode != key) {
            let descriptor =
                ext4_security::Descriptor::encode(access, map, ext4_security::Components::ALL)?;
            current.mode = Some((key, descriptor));
        }
        drop(pinned);
        // Only the actor can access this cell. No callback or suspension
        // separates publication from this immutable borrow.
        let Ok(pin) = self.pinned.try_borrow() else {
            return Ok(None);
        };
        Ok(core::cell::Ref::filter_map(pin, |pin| {
            pin.as_ref()?
                .mode
                .as_ref()
                .map(|(_, descriptor)| descriptor)
        })
        .ok())
    }
}

/// Consistent query observation, owned independently of subsequent publication.
#[derive(Debug)]
pub(crate) struct IdentityObservation {
    /// Applied snapshot.
    pub(crate) active: IdentitySnapshot,
    /// Known saved generation.
    pub(crate) saved: u64,
    /// Last effect phase.
    pub(crate) outcome: PublicationOutcome,
    /// Native status retained for administrator reconciliation.
    pub(crate) status: i32,
}

/// One UUID's catalog owner; mounts obtain only a lease to this slot.
#[derive(Debug)]
struct CatalogEntry {
    /// Core UUID, independent of Windows volume-path identity.
    uuid: FilesystemUuid,
    /// Shared publication slot retained through mounted-device and worker drain.
    slot: Shared<IdentitySlot>,
}
/// UUID slot registration authority; mounts can acquire snapshots without registry or replacement authority.
#[derive(Debug)]
pub(crate) struct IdentityDirectory {
    /// Control-actor-owned unique membership.
    entries: DriverVec<CatalogEntry>,
}
/// Administrator control authority owns persistence independently of mount registration.
#[derive(Debug)]
pub(crate) struct IdentityCatalog {
    /// Registration can be borrowed without exposing the service's registry authority.
    directory: IdentityDirectory,
    /// Narrow service registry authority retained by catalog and submitted workers.
    registry: Option<Shared<RegistryStore>>,
}
impl IdentityCatalog {
    /// Constructs the unpublished empty catalog.
    pub(crate) const fn empty() -> Self {
        Self {
            directory: IdentityDirectory {
                entries: DriverVec::new(),
            },
            registry: None,
        }
    }
    /// Narrows a control actor borrow to UUID registration alone.
    pub(crate) const fn directory_mut(&mut self) -> &mut IdentityDirectory {
        &mut self.directory
    }
}
impl IdentityDirectory {
    /// Installs a validated startup record before any mount can observe it.
    /// # Errors
    /// Rejects duplicate UUIDs and physical allocation failure.
    fn restore(&mut self, snapshot: MappingSnapshot) -> DriverResult<()> {
        if self.entries.iter().any(|entry| entry.uuid == snapshot.uuid) {
            return Err(DriverError::InvalidParameter);
        }
        let uuid = snapshot.uuid;
        let slot = Shared::try_new(IdentitySlot::new(snapshot)?)?;
        self.entries
            .try_push_owned(CatalogEntry { uuid, slot })
            .map_err(|error| error.into_parts().0)
    }
    /// # Errors
    /// Registration can exhaust catalog storage or the UUID slot's reference limit.
    pub(crate) fn mount(&mut self, uuid: FilesystemUuid) -> DriverResult<MountedIdentity> {
        Ok(MountedIdentity {
            slot: self.binding(uuid)?,
            descriptors: OpenDescriptors {
                pinned: RefCell::new(None),
            },
        })
    }

    /// Acquires the unique publication slot, creating an unconfigured slot if absent.
    /// # Errors
    /// Allocating a default slot or acquiring a reference can fail. An inserted slot must
    /// be discoverable before its binding can be returned.
    fn binding(&mut self, uuid: FilesystemUuid) -> DriverResult<Shared<IdentitySlot>> {
        if let Some(entry) = self.entries.iter().find(|entry| entry.uuid == uuid) {
            return entry.slot.try_acquire().map_err(Into::into);
        }
        self.restore(MappingSnapshot {
            uuid,
            generation: 0,
            map: IdentityMap::empty(),
        })?;
        self.entries
            .iter()
            .find(|entry| entry.uuid == uuid)
            .ok_or(DriverError::InternalInvariantViolation)?
            .slot
            .try_acquire()
            .map_err(Into::into)
    }
}

/// Captured control command owning its validated input.
#[derive(Debug)]
pub(crate) enum IdentityCommand {
    /// Observes state and reconciles an uncertain persistence effect.
    Query(FilesystemUuid),
    /// Replaces the entire validated table with a CAS successor.
    Replace(Replacement),
}
impl IdentityCommand {
    /// Returns the sole UUID the command authorizes.
    pub(crate) fn uuid(&self) -> FilesystemUuid {
        match self {
            Self::Query(uuid) => *uuid,
            Self::Replace(replacement) => replacement.next().uuid,
        }
    }
}
impl IdentityCatalog {
    /// Restores validated durable tables before the first mount or administrative request.
    /// # Safety
    /// The counted loader service path is valid through this synchronous initialization.
    /// # Errors
    /// Rejects mismatched UUIDs, zero saved generations and duplicates. Registry access,
    /// record decoding, enumeration counters and retaining the tables can also fail.
    #[expect(
        unsafe_code,
        reason = "the service path is consumed only by the synchronous registry constructor"
    )]
    pub(crate) unsafe fn load(path: wdk_sys::PCUNICODE_STRING) -> DriverResult<Self> {
        let registry = unsafe {
            // SAFETY: The caller retains the loader-owned path throughout initialization.
            RegistryStore::open(path, ConfigurationDomain::Identity)
        }?;
        let mut catalog = Self::empty();
        let mut buffer = DriverVec::try_repeated_copy(0, READ_CAPACITY)?;
        let mut index = 0_u32;
        while let Some(uuid) = registry.enumerate(index)? {
            let key = key_text(uuid);
            if let Some(length) = registry.read(&key, &mut buffer)? {
                let snapshot = MappingSnapshot::decode(
                    buffer
                        .as_slice()
                        .get(..length)
                        .ok_or(DriverError::InvalidBufferSize)?,
                )?;
                if snapshot.uuid != uuid || snapshot.generation == 0 {
                    return Err(DriverError::InvalidParameter);
                }
                catalog.directory.restore(snapshot)?;
            }
            index = index.checked_add(1).ok_or(DriverError::InvalidBufferSize)?;
        }
        catalog.registry = Some(Shared::try_new(registry)?);
        Ok(catalog)
    }
    /// Prepares a reply, a replacement or reconciliation. A query on a busy UUID returns
    /// the current observation without starting another worker.
    /// # Errors
    /// A busy replacement fails with `DeviceBusy`; a stale generation or an unknown prior
    /// outcome yields a conflict reply instead. Buffer sizing, encoding, allocation or
    /// acquiring a registry reference can fail before any write.
    pub(crate) fn prepare(
        &mut self,
        command: IdentityCommand,
        capacity: usize,
    ) -> DriverResult<PreparedIdentityAction> {
        let uuid = command.uuid();
        let binding = self.directory.binding(uuid)?;
        let reservation = match UpdateReservation::acquire(binding) {
            Ok(reservation) => reservation,
            Err(DriverError::DeviceBusy) if matches!(command, IdentityCommand::Query(_)) => {
                let observation = self.directory.binding(uuid)?.get().observe()?;
                let reply = MappingReply::prepare(observation.active.get())?;
                if capacity < reply.required_length() {
                    return Err(DriverError::BufferTooSmall);
                }
                return Ok(PreparedIdentityAction::Reply(reply.complete(
                    observation.outcome,
                    observation.status,
                    observation.saved,
                )));
            }
            Err(error) => return Err(error),
        };
        let observation = reservation.binding.get().observe()?;
        let old_reply = MappingReply::prepare(observation.active.get())?;
        if capacity < old_reply.required_length() {
            return Err(DriverError::BufferTooSmall);
        }
        match command {
            IdentityCommand::Query(_) if observation.outcome != PublicationOutcome::Unknown => {
                Ok(PreparedIdentityAction::Reply(old_reply.complete(
                    observation.outcome,
                    observation.status,
                    observation.saved,
                )))
            }
            IdentityCommand::Replace(replacement)
                if replacement.expected_generation() != observation.active.get().generation
                    || observation.outcome == PublicationOutcome::Unknown =>
            {
                Ok(PreparedIdentityAction::Reply(old_reply.complete(
                    PublicationOutcome::Conflict,
                    DriverError::DeviceBusy.ntstatus(),
                    observation.saved,
                )))
            }
            IdentityCommand::Replace(replacement) => {
                let record = replacement.encode()?;
                if capacity
                    < record
                        .len()
                        .checked_add(ext4_security::CONTROL_REPLY_BYTES)
                        .ok_or(DriverError::InvalidBufferSize)?
                {
                    return Err(DriverError::BufferTooSmall);
                }
                let next_reply = MappingReply::prepare(replacement.next())?;
                let next = Shared::try_new(replacement.into_next())?;
                let registry = self
                    .registry
                    .as_ref()
                    .ok_or(DriverError::NotSupported)?
                    .try_acquire()?;
                Ok(PreparedIdentityAction::Work(crate::memory::boxed_try_with(
                    || {
                        Ok(IdentityWork {
                            registry,
                            reservation,
                            key: key_text(next.get().uuid),
                            kind: IdentityWorkKind::Replace {
                                next,
                                record,
                                old_reply,
                                next_reply,
                                saved: observation.saved,
                            },
                        })
                    },
                )?))
            }
            IdentityCommand::Query(uuid) => {
                // Reconciliation may discover the larger unacknowledged successor.
                if capacity < ext4_security::MAX_MAPPING_BYTES + ext4_security::CONTROL_REPLY_BYTES
                {
                    return Err(DriverError::BufferTooSmall);
                }
                let buffer = DriverVec::try_repeated_copy(0, READ_CAPACITY)?;
                let registry = self
                    .registry
                    .as_ref()
                    .ok_or(DriverError::NotSupported)?
                    .try_acquire()?;
                Ok(PreparedIdentityAction::Work(crate::memory::boxed_try_with(
                    || {
                        Ok(IdentityWork {
                            registry,
                            reservation,
                            key: key_text(uuid),
                            kind: IdentityWorkKind::Reconcile {
                                buffer,
                                old_reply,
                                saved: observation.saved,
                                generation: observation.active.get().generation,
                                uuid,
                            },
                        })
                    },
                )?))
            }
        }
    }
}
/// Exactly one pre-effect reply or retained worker is produced at control admission.
#[derive(Debug)]
pub(crate) enum PreparedIdentityAction {
    /// No registry operation is required.
    Reply(Vec<u8>),
    /// A fully prepared owned operation enters the existing passive worker protocol.
    Work(alloc::boxed::Box<IdentityWork>),
}
/// Unique UUID mutation admission, released when prepared work fails or its effect completes.
#[derive(Debug)]
struct UpdateReservation {
    /// Keeps the same slot alive through completion and acknowledgement loss.
    binding: Shared<IdentitySlot>,
}
impl UpdateReservation {
    /// Acquires one worker's authority without holding a spin lock across I/O.
    /// # Errors
    /// Rejects concurrent replacement or reconciliation on this UUID.
    fn acquire(binding: Shared<IdentitySlot>) -> DriverResult<Self> {
        binding.get().state.with(|state| {
            if state.busy {
                return Err(DriverError::DeviceBusy);
            }
            state.busy = true;
            Ok(())
        })?;
        Ok(Self { binding })
    }
}
impl Drop for UpdateReservation {
    fn drop(&mut self) {
        self.binding.get().state.with(|state| state.busy = false);
    }
}
/// Different effects retain precisely the prepared values needed for their completion.
#[derive(Debug)]
enum IdentityWorkKind {
    /// Save and flush one complete validated successor.
    Replace {
        /// Infallible publication owner prepared before persistence.
        next: Shared<MappingSnapshot>,
        /// One complete registry value.
        record: Vec<u8>,
        /// Active-table reply for pre-effect or uncertain failure.
        old_reply: MappingReply,
        /// Successor reply prepared before persistence.
        next_reply: MappingReply,
        /// Previously known durable generation.
        saved: u64,
    },
    /// Read and flush authoritative storage after an uncertain write.
    Reconcile {
        /// Entire native query buffer allocated before worker submission.
        buffer: DriverVec<u8>,
        /// Active-table reply if uncertainty remains.
        old_reply: MappingReply,
        /// Prior durable generation.
        saved: u64,
        /// Prior applied generation bounds the possible successor.
        generation: u64,
        /// Ext4 UUID must match the stored whole-table record.
        uuid: FilesystemUuid,
    },
}
/// Worker-owned registry and UUID admission. Cancellation cannot release either before completion.
#[derive(Debug)]
pub(crate) struct IdentityWork {
    /// Root authority outlives the native call even during control-device drain.
    registry: Shared<RegistryStore>,
    /// Unique update/reconciliation authority.
    reservation: UpdateReservation,
    /// Fixed native subkey name prepared before persistence.
    key: [u16; 36],
    /// Fully captured effect and acknowledgement storage.
    kind: IdentityWorkKind,
}
impl IdentityWork {
    /// Executes at PASSIVE_LEVEL; after successful flush publication and reply completion cannot fail.
    pub(crate) fn execute(self) -> Vec<u8> {
        let slot = self.reservation.binding.get();
        match self.kind {
            IdentityWorkKind::Replace {
                next,
                record,
                old_reply,
                next_reply,
                saved,
            } => {
                slot.record_failure(PublicationOutcome::Unknown, wdk_sys::STATUS_PENDING);
                let (phase, status) = match self.registry.get().save(&self.key, &record) {
                    SaveOutcome::NotSaved(status) => (PublicationOutcome::NotSaved, status),
                    SaveOutcome::Unknown(status) => (PublicationOutcome::Unknown, status),
                    SaveOutcome::Durable => {
                        let generation = next.get().generation;
                        slot.state.with(|state| {
                            state.saved = generation;
                            state.outcome = PublicationOutcome::SavedNotApplied;
                            state.status = 0;
                        });
                        slot.publish(next);
                        return next_reply.complete(PublicationOutcome::Applied, 0, generation);
                    }
                };
                slot.record_failure(phase, status);
                old_reply.complete(phase, status, saved)
            }
            IdentityWorkKind::Reconcile {
                mut buffer,
                old_reply,
                saved,
                generation,
                uuid,
            } => {
                let result = (|| {
                    let Some(length) = self.registry.get().read(&self.key, &mut buffer)? else {
                        return if saved == 0 {
                            Ok(None)
                        } else {
                            Err(DriverError::InvalidParameter)
                        };
                    };
                    let snapshot = MappingSnapshot::decode(
                        buffer
                            .as_slice()
                            .get(..length)
                            .ok_or(DriverError::InvalidBufferSize)?,
                    )?;
                    if snapshot.uuid != uuid
                        || snapshot.generation < generation
                        || snapshot.generation > generation.saturating_add(1)
                    {
                        return Err(DriverError::InvalidParameter);
                    }
                    let reply = MappingReply::prepare(&snapshot)?;
                    let next = Shared::try_new(snapshot)?;
                    self.registry.get().flush(&self.key)?;
                    Ok(Some((next, reply)))
                })();
                match result {
                    Ok(Some((next, reply))) => {
                        let generation = next.get().generation;
                        slot.publish(next);
                        reply.complete(PublicationOutcome::Applied, 0, generation)
                    }
                    Ok(None) => {
                        slot.record_failure(PublicationOutcome::NotSaved, 0);
                        old_reply.complete(PublicationOutcome::NotSaved, 0, saved)
                    }
                    Err(error) => {
                        let status = error.ntstatus();
                        slot.record_failure(PublicationOutcome::Unknown, status);
                        old_reply.complete(PublicationOutcome::Unknown, status, saved)
                    }
                }
            }
        }
    }
    /// Worker queue failure occurs before an effect; uncertainty from a prior attempt is preserved.
    pub(crate) fn failed(self, error: DriverError) -> Vec<u8> {
        let (reply, saved, outcome) = match self.kind {
            IdentityWorkKind::Replace {
                old_reply, saved, ..
            } => (old_reply, saved, PublicationOutcome::NotSaved),
            IdentityWorkKind::Reconcile {
                old_reply, saved, ..
            } => (old_reply, saved, PublicationOutcome::Unknown),
        };
        self.reservation
            .binding
            .get()
            .record_failure(outcome, error.ntstatus());
        reply.complete(outcome, error.ntstatus(), saved)
    }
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
    #[test]
    fn registry_work_admission_is_independent_of_mounted_storage() -> DriverResult<()> {
        use crate::irp::PassiveWork;
        use crate::irp::reactor::ReactorTarget;
        use ext4_security::{Sid, UserMapping};

        let uuid = FilesystemUuid::from_bytes([9; 16]);
        let sid: Sid = "S-1-5-21-1-2-3-1001".parse()?;
        let mut users = Vec::new();
        users
            .try_reserve_exact(1)
            .map_err(|_| DriverError::InsufficientResources)?;
        users.push(UserMapping {
            sid,
            uid: ext4_core::Ext4Uid::from_u32(1000),
        });
        let mut catalog = IdentityCatalog::empty();
        catalog.registry = Some(Shared::try_new(RegistryStore {})?);
        let command = IdentityCommand::Replace(Replacement::new(
            0,
            MappingSnapshot {
                uuid,
                generation: 1,
                map: IdentityMap::new(users, Vec::new())?,
            },
        )?);
        let PreparedIdentityAction::Work(work) = catalog.prepare(
            command,
            ext4_security::MAX_MAPPING_BYTES + ext4_security::CONTROL_REPLY_BYTES,
        )?
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        let mut target = ReactorTarget::ControlDevice(crate::administration::ControlCatalog {
            identities: catalog,
            ..crate::administration::ControlCatalog::empty()
        });
        let work = PassiveWork::Identity(work);
        work.authorize_storage(|| target.with_mounted_access(|access| access.authorize_storage()))?;
        let error = DriverError::from(ext4_core::Error::OperationCancelled);
        let PassiveWork::Identity(work) = work else {
            return Err(DriverError::InternalInvariantViolation);
        };
        let bytes = work.failed(error);
        let state = ext4_security::MappingState::decode(&bytes)?;
        assert_eq!(state.outcome, PublicationOutcome::NotSaved);
        assert_eq!(state.status, error.ntstatus());
        assert_eq!(state.saved_generation, 0);
        assert_eq!(state.active.generation, 0);
        let catalog = &mut target.control_catalog().identities;
        let binding = catalog.directory.binding(uuid)?;
        assert_eq!(
            catalog.directory.mount(uuid)?.capture()?.get().generation,
            0
        );

        binding
            .get()
            .record_failure(PublicationOutcome::Unknown, -123);
        let PreparedIdentityAction::Work(work) = catalog.prepare(
            IdentityCommand::Query(uuid),
            ext4_security::MAX_MAPPING_BYTES + ext4_security::CONTROL_REPLY_BYTES,
        )?
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        let work = PassiveWork::Identity(work);
        work.authorize_storage(|| target.with_mounted_access(|access| access.authorize_storage()))?;
        let PassiveWork::Identity(work) = work else {
            return Err(DriverError::InternalInvariantViolation);
        };
        let bytes = work.failed(error);
        assert_eq!(
            ext4_security::MappingState::decode(&bytes)?.outcome,
            PublicationOutcome::Unknown
        );
        Ok(())
    }

    #[test]
    fn publication_pins_old_generations_and_preserves_commit_facts() -> DriverResult<()> {
        let uuid = FilesystemUuid::from_bytes([7; 16]);
        let mut catalog = IdentityCatalog::empty();
        let binding = catalog.directory.binding(uuid)?;
        let mounted = catalog.directory.mount(uuid)?;
        let old = mounted.capture()?;
        let reservation = UpdateReservation::acquire(binding)?;
        assert!(matches!(
            UpdateReservation::acquire(catalog.directory.binding(uuid)?),
            Err(DriverError::DeviceBusy)
        ));
        let next = Shared::try_new(MappingSnapshot {
            uuid,
            generation: 1,
            map: IdentityMap::empty(),
        })?;
        reservation.binding.get().publish(next);
        assert_eq!(old.get().generation, 0);
        assert_eq!(mounted.capture()?.get().generation, 1);
        drop(reservation);
        let binding = catalog.directory.binding(uuid)?;
        binding.get().record_failure(
            PublicationOutcome::Unknown,
            DriverError::RegistryFailure(-123).ntstatus(),
        );
        let observed = binding.get().observe()?;
        assert_eq!(observed.saved, 1);
        assert_eq!(observed.active.get().generation, 1);
        assert_eq!(observed.outcome, PublicationOutcome::Unknown);
        assert_eq!(observed.status, -123);
        let command = IdentityCommand::Replace(Replacement::new(
            1,
            MappingSnapshot {
                uuid,
                generation: 2,
                map: IdentityMap::empty(),
            },
        )?);
        let PreparedIdentityAction::Reply(bytes) = catalog.prepare(command, 65568)? else {
            return Err(DriverError::InternalInvariantViolation);
        };
        assert_eq!(
            ext4_security::MappingState::decode(&bytes)?.outcome,
            PublicationOutcome::Conflict
        );
        Ok(())
    }
    #[test]
    fn open_images_follow_policy_and_exact_mapping_even_at_equal_generation() -> DriverResult<()> {
        use ext4_core::{Ext4Access, Ext4Gid, Ext4Owner, Ext4Permissions, Ext4Security, Ext4Uid};
        use ext4_security::{Components, Descriptor, UserMapping};

        let uuid = FilesystemUuid::from_bytes([4; 16]);
        let mut catalog = IdentityCatalog::empty();
        let mount = catalog.directory.mount(uuid)?;
        let reservation = UpdateReservation::acquire(catalog.directory.binding(uuid)?)?;
        let uid = Ext4Uid::from_u32(1001);
        let publish = |sid: &str| -> DriverResult<()> {
            let users = alloc::vec![UserMapping {
                sid: sid.parse()?,
                uid
            }];
            reservation
                .binding
                .get()
                .publish(Shared::try_new(MappingSnapshot {
                    uuid,
                    generation: 1,
                    map: IdentityMap::new(users, Vec::new())?,
                })?);
            Ok(())
        };
        publish("S-1-5-21-1-2-3-1001")?;
        let admitted = mount.capture()?;
        let policy = |group, mode| -> DriverResult<_> {
            Ok(Ext4Access::from_mode(Ext4Security::new(
                Ext4Owner::new(uid, Ext4Gid::from_u32(group)),
                Ext4Permissions::new(mode)?,
            )))
        };
        let access = policy(42, 0o640)?;
        let current = &admitted.get().map;
        let descriptors = &mount.descriptors;
        for expected in [&access, &access, &policy(42, 0o600)?, &policy(43, 0o600)?] {
            let image = descriptors
                .open_mode(current, expected)?
                .ok_or(DriverError::InternalInvariantViolation)?;
            assert_eq!(
                Descriptor::decode(image.bytes(), current, Components::ALL, expected)?,
                expected.security()
            );
        }
        let acl = Ext4Access::new(
            access.security(),
            Some(ext4_core::PosixAcl::from_mode(
                access.security().permissions(),
            )),
        )?;
        assert!(descriptors.open_mode(current, &acl)?.is_none());

        let held = descriptors
            .open_mode(current, &access)?
            .ok_or(DriverError::InternalInvariantViolation)?;
        publish("S-1-5-21-1-2-3-2002")?;
        let nested = mount.capture()?;
        assert_ne!(nested.get().map.user_sid(uid)?, current.user_sid(uid)?);
        assert!(descriptors.open_mode(&nested.get().map, &access)?.is_none());
        assert_eq!(
            Descriptor::decode(held.bytes(), current, Components::ALL, &access)?,
            access.security()
        );
        drop(held);
        let replacement = mount.capture()?;
        assert!(descriptors.open_mode(current, &access)?.is_none());
        let map = &replacement.get().map;
        let fresh = descriptors
            .open_mode(map, &access)?
            .ok_or(DriverError::InternalInvariantViolation)?;
        assert_eq!(
            Descriptor::decode(fresh.bytes(), map, Components::ALL, &access)?,
            access.security()
        );
        Ok(())
    }

    #[test]
    fn reconciliation_refreshes_each_mount_without_revoking_admitted_requests() -> DriverResult<()>
    {
        use ext4_security::{Sid, UserMapping};

        let uuid = FilesystemUuid::from_bytes([3; 16]);
        let sid: Sid = "S-1-5-21-1-2-3-1002".parse()?;
        let mut catalog = IdentityCatalog::empty();
        let first = catalog.directory.mount(uuid)?;
        let second = catalog.directory.mount(uuid)?;
        let reservation = UpdateReservation::acquire(catalog.directory.binding(uuid)?)?;
        let table = |id| -> DriverResult<_> {
            let users = alloc::vec![UserMapping {
                sid,
                uid: ext4_core::Ext4Uid::from_u32(id),
            }];
            Ok(Shared::try_new(MappingSnapshot {
                uuid,
                generation: 1,
                map: IdentityMap::new(users, Vec::new())?,
            })?)
        };
        reservation.binding.get().publish(table(1001)?);
        let admitted = first.capture()?;
        let other = second.capture()?;
        let successor = table(1002)?;
        std::thread::scope(|scope| {
            scope.spawn(|| reservation.binding.get().publish(successor));
        });
        for pin in [first.capture()?, second.capture()?, first.capture()?] {
            assert_eq!(pin.get().map.uid(sid)?, ext4_core::Ext4Uid::from_u32(1002));
        }
        for pin in [admitted, other] {
            assert_eq!(pin.get().map.uid(sid)?, ext4_core::Ext4Uid::from_u32(1001));
        }
        Ok(())
    }

    #[test]
    fn pre_effect_failure_and_cancellation_keep_the_active_table() -> DriverResult<()> {
        let mut catalog = IdentityCatalog::empty();
        catalog.registry = Some(Shared::try_new(RegistryStore {})?);
        let uuid = FilesystemUuid::from_bytes([9; 16]);
        assert!(matches!(
            catalog.prepare(IdentityCommand::Query(uuid), 1),
            Err(DriverError::BufferTooSmall)
        ));
        let replace = || {
            Replacement::new(
                0,
                MappingSnapshot {
                    uuid,
                    generation: 1,
                    map: IdentityMap::empty(),
                },
            )
        };
        let PreparedIdentityAction::Work(work) =
            catalog.prepare(IdentityCommand::Replace(replace()?), 65568)?
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        let reply =
            ext4_security::MappingState::decode(&work.failed(DriverError::InsufficientResources))?;
        assert_eq!(reply.outcome, PublicationOutcome::NotSaved);
        assert_eq!(reply.active.generation, 0);
        assert_eq!(reply.saved_generation, 0);
        let PreparedIdentityAction::Work(work) =
            catalog.prepare(IdentityCommand::Replace(replace()?), 65568)?
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        drop(work);
        let binding = catalog.directory.binding(uuid)?;
        let reservation = UpdateReservation::acquire(binding)?;
        let mounted = catalog.directory.mount(uuid)?;
        assert_eq!(mounted.capture()?.get().generation, 0);
        reservation.binding.get().state.with(|state| {
            state.saved = 1;
            state.outcome = PublicationOutcome::SavedNotApplied;
        });
        let PreparedIdentityAction::Reply(bytes) =
            catalog.prepare(IdentityCommand::Query(uuid), 65568)?
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        let observed = ext4_security::MappingState::decode(&bytes)?;
        assert_eq!(observed.outcome, PublicationOutcome::SavedNotApplied);
        assert_eq!(observed.saved_generation, 1);
        assert_eq!(mounted.capture()?.get().generation, 0);
        assert_eq!(observed.active.generation, 0);
        Ok(())
    }
}
