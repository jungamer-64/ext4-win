//! Mounted-volume lifecycle, handle admission, and durable mutation coordination.

use super::*;
use crate::kernel::operational_trace::{OperationalOutcome, OperationalPath};

#[derive(Debug)]
/// Shared mounted-volume stream owner at a pinned heap address.
/// Native owner pointers borrow this allocation through shared references. Epoch and lifecycle
/// mutation belongs to the separate reactor-owned fields of [`MountedVolumeBinding`].
pub(crate) struct VolumeControlBlock {
    /// FsRtl's advisory per-volume filename tunneling owner.
    pub(super) name_tunnel: crate::kernel::name_tunnel::NameTunnel,
    /// Write-only operational event capability inherited from the driver registration owner.
    pub(super) trace: OperationalTrace,
    /// Volume-wide opaque FsRtl notification state. This field drops before filesystem state so
    /// pending notify IRPs cannot outlive the mounted namespace they observe.
    pub(super) directory_change_notifier: DirectoryChangeNotifier,
    /// Synchronized VCB-owned FCB identities and Windows share ledger. This field drops before
    /// the mounted volume because every FCB retains that volume as its data-plane owner.
    pub(super) file_control_blocks: FileControlBlockLedger,
    /// Header-based stream identity used by every direct volume FILE_OBJECT.
    pub(super) stream_context: VolumeStream,
    /// Prevents the native direct-volume owner address from being invalidated by a safe move.
    pub(super) _pin: PhantomPinned,
}

/// Outcome of joining the running transaction.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "a mutation refused for lack of room must be returned whole, and boxing it could itself run out of memory"
)]
pub(crate) enum MutationAcceptance {
    /// The successor epoch is visible.
    Accepted(StreamProjectionOutcome),
    /// Another commit has to start before the transaction has room.
    Full {
        /// Unchanged mutation.
        mutation: ext4_core::WrittenMutation,
        /// Permission that the finished data writes still hold.
        lease: ext4_core::DataWriteLease,
        /// Unused epoch storage.
        slot: EpochPublicationSlot,
    },
}

/// Actor-owned mounted-volume lifecycle and direct-open ledger.
#[derive(Debug)]
pub(super) struct VolumeControlPlane {
    /// Current mount/lock state.
    pub(super) state: MountedVolumeState,
    /// Share claims for direct user volume opens.
    handles: FileObjectShares,
    /// A single retained-file dismount waiter leaves the ordinary slots available to reclaim.
    retained_dismount: Option<ext4_shared::Shared<AtomicBool>>,
    /// Direct-volume FILE_OBJECT allocations retained until Close.
    volume_file_objects: u32,
}

impl VolumeControlPlane {
    /// PnP can prepare a reversible removal only while no direct FILE_OBJECT remains.
    /// # Errors
    /// Returns device busy for locks, terminal transitions, or an outstanding direct open.
    fn authorize_query_removal(&self) -> DriverResult<()> {
        if self.state != MountedVolumeState::Mounted || self.volume_file_objects != 0 {
            return Err(DriverError::DeviceBusy);
        }
        Ok(())
    }
    /// Creates the control plane for a newly mounted volume.
    pub(super) const fn mounted() -> Self {
        Self {
            state: MountedVolumeState::Mounted,
            handles: FileObjectShares::new(),
            retained_dismount: None,
            volume_file_objects: 0,
        }
    }
}

/// Shared by the FSCTL and its independent native operation. Last drop reopens the mount gate.
#[derive(Debug)]
pub(crate) struct RetainedDismountPermit {
    /// Excludes duplicate section teardown after caller cancellation or timeout.
    gate: ext4_shared::Shared<AtomicBool>,
    /// Pending until the native completion rejoins the actor; never a durable retirement proof.
    result: crate::memory::ShortLock<Option<DriverResult<()>>>,
}

impl RetainedDismountPermit {
    /// Publishes the result once after the worker drops its native stream leases.
    pub(crate) fn complete_native(&self, result: DriverResult<()>) {
        self.result.with(|slot| *slot = Some(result));
    }

    /// Copies the native result without retaining the lock across a scheduler or ledger call.
    pub(crate) fn native_result(&self) -> Option<DriverResult<()>> {
        self.result.with(|result| *result)
    }
}

impl Drop for RetainedDismountPermit {
    fn drop(&mut self) {
        self.gate.get().store(false, Ordering::Release);
    }
}

/// Native routing projection after filesystem session termination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SessionEndRouting {
    /// The direct-access owner retains both raw access and remount exclusion.
    DirectAccess,
    /// Failed finalization retains an existing lock without granting media writes.
    Retain,
    /// No old direct owner remains; a fresh mount may recover media.
    Remount,
}

/// Exclusive direct access retained after the filesystem session ends.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DismountedAccess {
    /// No old handle may access media; a fresh mount may recover it.
    Released,
    /// The issuing direct-volume handle owns access until cleanup.
    DismountOwner(KernelFileObject),
    /// Explicit unlock or cleanup releases both direct access and remount exclusion.
    Locked(KernelFileObject),
}

impl DismountedAccess {
    /// Requires the exact retained direct-volume FILE_OBJECT.
    /// # Errors
    /// Returns access denied after release or for another handle.
    fn authorize(self, owner: KernelFileObject) -> DriverResult<()> {
        match self {
            Self::DismountOwner(current) | Self::Locked(current) if current == owner => Ok(()),
            _ => Err(DriverError::AccessDenied),
        }
    }
}

/// Mounted-volume state serialized by the device actor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MountedVolumeState {
    /// Namespace and direct-volume opens are admitted.
    Mounted,
    /// Namespace admission is closed while a reversible lock attempt drains.
    Locking {
        /// FILE_OBJECT owning the lock attempt.
        owner: KernelFileObject,
    },
    /// The exact lock owner may inspect the live filesystem or begin direct writes.
    Locked {
        /// FILE_OBJECT owning the clean volume lock.
        owner: KernelFileObject,
    },
    /// The first raw write ended the ext4 session; unlock requires a fresh mount.
    RawLocked {
        /// FILE_OBJECT retaining exclusive direct access.
        owner: KernelFileObject,
    },
    /// Ordinary admission is excluded while reversible cache writeback drains.
    PreparingClose {
        /// Exact operation selecting the session's terminal state.
        target: VolumeCloseTarget,
        /// Independent explicit lock retained through preparation.
        lock_owner: Option<KernelFileObject>,
    },
    /// Paging is sealed and the completion owner must finish termination.
    Closing {
        /// Exact target whose prepared authority was consumed by sealing.
        target: VolumeCloseTarget,
        /// Independent explicit lock retained through finalization.
        lock_owner: Option<KernelFileObject>,
    },
    /// Filesystem admission is terminal; direct access has its own lifetime.
    Dismounted {
        /// Direct access and remount exclusion retained by the issuing volume handle.
        access: DismountedAccess,
    },
    /// System shutdown observed a fully durable clean marker.
    ShutdownComplete {
        /// Prior lock retained only for late cleanup accounting.
        lock_owner: Option<KernelFileObject>,
    },
    /// Logical termination completed without claiming clean media durability.
    CloseFailed {
        /// Explicit lock remains excluded until its owner releases it.
        lock_owner: Option<KernelFileObject>,
        /// Exact failure returned by the termination owner.
        error: DriverError,
    },
    /// Removal or media replacement revoked data authority; only handle release remains legal.
    StorageRevoked(crate::kernel::stream::storage::StorageRevocation),
    /// The unique retirement worker owns physical teardown.
    Retiring,
}

/// An admitted requester selects one terminal state without duplicating its identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VolumeCloseTarget {
    /// The original IRP retains the dismounting direct-volume FILE_OBJECT.
    Dismount(KernelFileObject),
    /// The first raw write consumes a locked ext4 session before lower submission.
    RawWrite(KernelFileObject),
    /// System shutdown carries no user handle authority.
    Shutdown,
}

/// Retained issuer identity; each physical submission revalidates its permission.
#[derive(Clone, Copy, Debug)]
pub(crate) enum StorageSubmissionSource {
    /// The live ext4 session, including its ownership deadline, owns this transfer.
    Filesystem,
    /// The original IRP retains direct access; raw failures cannot authorize ext4 replay.
    RawVolume {
        /// Exact direct-volume handle retained through physical completion.
        target: RawVolumeTarget,
        /// Flush consumes the same permission as a raw write.
        kind: RawVolumeOperationKind,
    },
}

impl MountedVolumeState {
    /// Closes namespace admission before a reversible lock attempt suspends.
    /// # Errors
    /// Returns removal, competing exclusion, or terminal dismount.
    pub(super) fn begin_lock(self, owner: KernelFileObject) -> DriverResult<Self> {
        match self {
            Self::Mounted => Ok(Self::Locking { owner }),
            Self::StorageRevoked(revocation) => Err(revocation.error()),
            Self::Locking { .. } | Self::Locked { .. } => Err(DriverError::AccessDenied),
            _ => Err(DriverError::VolumeDismounted),
        }
    }

    /// Only the matching durability barrier may publish the lock.
    pub(super) fn finish_lock(self, owner: KernelFileObject) -> Option<Self> {
        match self {
            Self::Locking { owner: current } if current == owner => Some(Self::Locked { owner }),
            _ => None,
        }
    }

    /// An uncommitted lock attempt may restore ordinary admission.
    pub(super) fn abort_lock(self, owner: KernelFileObject) -> Option<Self> {
        match self {
            Self::Locking { owner: current } if current == owner => Some(Self::Mounted),
            _ => None,
        }
    }

    /// Releases a lock without reconstructing an ended filesystem session.
    /// # Errors
    /// Returns removal or not-locked for a non-owner.
    pub(super) fn unlock(self, owner: KernelFileObject) -> DriverResult<Self> {
        match self {
            Self::StorageRevoked(revocation) => Err(revocation.error()),
            Self::Locked { owner: current } if current == owner => Ok(Self::Mounted),
            Self::RawLocked { owner: current } if current == owner => Ok(Self::Dismounted {
                access: DismountedAccess::Released,
            }),
            Self::Dismounted {
                access: DismountedAccess::Locked(current),
            } if current == owner => Ok(Self::Dismounted {
                access: DismountedAccess::Released,
            }),
            Self::PreparingClose {
                target,
                lock_owner: Some(current),
            } if current == owner => Ok(Self::PreparingClose {
                target,
                lock_owner: None,
            }),
            Self::Closing {
                target,
                lock_owner: Some(current),
            } if current == owner => Ok(Self::Closing {
                target,
                lock_owner: None,
            }),
            Self::CloseFailed {
                error,
                lock_owner: Some(current),
            } if current == owner => Ok(Self::CloseFailed {
                error,
                lock_owner: None,
            }),
            Self::ShutdownComplete {
                lock_owner: Some(current),
            } if current == owner => Ok(Self::ShutdownComplete { lock_owner: None }),
            _ => Err(DriverError::NotLocked),
        }
    }

    /// Selects reversible preparation independently of media health.
    /// # Errors
    /// Returns removal, competing lock exclusion or terminal dismount.
    pub(super) fn prepare_close(self, target: VolumeCloseTarget) -> DriverResult<Self> {
        let lock_owner = match (self, target) {
            (Self::StorageRevoked(revocation), _) => return Err(revocation.error()),
            (Self::Mounted, VolumeCloseTarget::Dismount(_) | VolumeCloseTarget::Shutdown) => None,
            (
                Self::Locked { owner },
                VolumeCloseTarget::Dismount(current) | VolumeCloseTarget::RawWrite(current),
            ) if current == owner => Some(owner),
            (Self::Locked { owner }, VolumeCloseTarget::Shutdown) => Some(owner),
            (Self::Mounted | Self::Locking { .. } | Self::Locked { .. }, _) => {
                return Err(DriverError::AccessDenied);
            }
            _ => return Err(DriverError::VolumeDismounted),
        };
        Ok(Self::PreparingClose { target, lock_owner })
    }

    /// Consumes preparation before paging admission is sealed.
    pub(super) fn seal_close(self, expected: VolumeCloseTarget) -> Option<Self> {
        match self {
            Self::PreparingClose { target, lock_owner } if target == expected => {
                Some(Self::Closing { target, lock_owner })
            }
            _ => None,
        }
    }

    /// Only unsealed preparation can restore the retained live session.
    pub(super) fn abort_close(self, expected: VolumeCloseTarget) -> Option<Self> {
        match self {
            Self::PreparingClose { target, lock_owner } if target == expected => {
                Some(match lock_owner {
                    Some(owner) => Self::Locked { owner },
                    None => Self::Mounted,
                })
            }
            _ => None,
        }
    }

    /// Publishes direct access only after the session's clean-close obligations ended.
    pub(super) fn finish_close(self, expected: VolumeCloseTarget) -> Option<Self> {
        let Self::Closing { target, lock_owner } = self else {
            return None;
        };
        if target != expected {
            return None;
        }
        Some(match target {
            VolumeCloseTarget::Dismount(owner) => Self::Dismounted {
                access: match lock_owner {
                    Some(current) if current == owner => DismountedAccess::Locked(owner),
                    None => DismountedAccess::DismountOwner(owner),
                    Some(_) => return None,
                },
            },
            VolumeCloseTarget::RawWrite(owner) if lock_owner == Some(owner) => {
                Self::RawLocked { owner }
            }
            VolumeCloseTarget::RawWrite(_) => return None,
            VolumeCloseTarget::Shutdown => Self::ShutdownComplete { lock_owner },
        })
    }

    /// Failure never restores session authority or claims clean durability.
    pub(super) fn fail_close(
        self,
        expected: VolumeCloseTarget,
        error: DriverError,
    ) -> Option<Self> {
        match self {
            Self::Closing { target, lock_owner } if target == expected => {
                Some(Self::CloseFailed { lock_owner, error })
            }
            _ => None,
        }
    }

    /// Explicit dismount can invalidate a session already ended by a raw write.
    pub(super) fn dismount_raw(self, owner: KernelFileObject) -> Option<Self> {
        match self {
            Self::RawLocked { owner: current } if current == owner => Some(Self::Dismounted {
                access: DismountedAccess::Locked(owner),
            }),
            _ => None,
        }
    }

    /// Handle cleanup releases any lock or direct access owned by that FILE_OBJECT.
    pub(super) fn cleanup(self, owner: KernelFileObject) -> (Self, VolumeHandleCleanup) {
        match self {
            Self::Locking { owner: current } if current == owner => {
                (Self::Mounted, VolumeHandleCleanup::Released)
            }
            Self::Dismounted {
                access: DismountedAccess::DismountOwner(current),
            } if current == owner => (
                Self::Dismounted {
                    access: DismountedAccess::Released,
                },
                VolumeHandleCleanup::ExclusionReleased,
            ),
            Self::Locked { owner: current } | Self::RawLocked { owner: current }
                if current == owner =>
            {
                (
                    self.unlock(owner).unwrap_or_else(|_| {
                        KernelWideInconsistency::mounted_volume_state_corruption().bugcheck()
                    }),
                    VolumeHandleCleanup::ExclusionReleased,
                )
            }
            Self::Dismounted {
                access: DismountedAccess::Locked(current),
            }
            | Self::PreparingClose {
                lock_owner: Some(current),
                ..
            }
            | Self::Closing {
                lock_owner: Some(current),
                ..
            }
            | Self::CloseFailed {
                lock_owner: Some(current),
                ..
            }
            | Self::ShutdownComplete {
                lock_owner: Some(current),
            } if current == owner => (
                self.unlock(owner).unwrap_or_else(|_| {
                    KernelWideInconsistency::mounted_volume_state_corruption().bugcheck()
                }),
                VolumeHandleCleanup::ExclusionReleased,
            ),
            Self::Retiring => KernelWideInconsistency::mounted_volume_state_corruption().bugcheck(),
            _ => (self, VolumeHandleCleanup::Released),
        }
    }

    /// Selects physical retirement only after every retained FILE_OBJECT and stream ends.
    pub(super) fn retire_if_unreferenced(
        self,
        namespace_empty: bool,
        volume_file_objects: u32,
    ) -> (Self, VolumeRetirement) {
        if self.permits_retirement() && namespace_empty && volume_file_objects == 0 {
            (Self::Retiring, VolumeRetirement::Start)
        } else {
            (self, VolumeRetirement::Retained)
        }
    }

    /// A failed close can retire without establishing healthy media authority.
    fn permits_retirement(self) -> bool {
        matches!(
            self,
            Self::StorageRevoked(_)
                | Self::Dismounted {
                    access: DismountedAccess::Released
                }
                | Self::CloseFailed {
                    lock_owner: None,
                    ..
                }
        )
    }

    /// Reports whether the filesystem remains logically mounted.
    /// # Errors
    /// Preserves the storage revocation cause. An ended or failed ext4 session returns
    /// `VolumeDismounted`, even if its direct-volume access is still live.
    pub(super) fn ensure_mounted(self) -> DriverResult<()> {
        match self {
            Self::StorageRevoked(revocation) => Err(revocation.error()),
            Self::Mounted
            | Self::Locking { .. }
            | Self::Locked { .. }
            | Self::PreparingClose { .. }
            | Self::Closing { .. } => Ok(()),
            _ => Err(DriverError::VolumeDismounted),
        }
    }

    /// Applies namespace admission independently of media-write permission.
    /// # Errors
    /// Only `Mounted` admits a create. Lock and close transitions and a held lock deny access;
    /// revocation preserves its cause, and an ended session reports `VolumeDismounted`.
    pub(super) fn authorize_create(self) -> DriverResult<()> {
        match self {
            Self::Mounted => Ok(()),
            Self::StorageRevoked(revocation) => Err(revocation.error()),
            Self::Locking { .. }
            | Self::Locked { .. }
            | Self::PreparingClose { .. }
            | Self::Closing { .. } => Err(DriverError::AccessDenied),
            _ => Err(DriverError::VolumeDismounted),
        }
    }

    /// Applies ordinary handle admission without granting direct media access.
    /// # Errors
    /// A completed live-session lock admits only its owner. Lock and close transitions deny
    /// access; revocation preserves its cause, and an ended session reports `VolumeDismounted`.
    pub(super) fn authorize_handle(self, owner: KernelFileObject) -> DriverResult<()> {
        match self {
            Self::Mounted => Ok(()),
            Self::Locked { owner: current } if current == owner => Ok(()),
            Self::StorageRevoked(revocation) => Err(revocation.error()),
            Self::Locking { .. }
            | Self::Locked { .. }
            | Self::PreparingClose { .. }
            | Self::Closing { .. } => Err(DriverError::AccessDenied),
            _ => Err(DriverError::VolumeDismounted),
        }
    }

    /// Requires a completed lock whose ext4 session is still live.
    /// # Errors
    /// Returns not-locked for another owner or an ended session.
    pub(super) fn authorize_key_removal(self, owner: KernelFileObject) -> DriverResult<()> {
        match self {
            Self::Locked { owner: current } if current == owner => Ok(()),
            _ => Err(DriverError::NotLocked),
        }
    }

    /// Preparation may reserve a locked write before its session termination runs.
    /// # Errors
    /// Returns the same lifecycle exclusion as physical submission for all other requests.
    fn prepare_raw(
        self,
        owner: KernelFileObject,
        kind: RawVolumeOperationKind,
    ) -> DriverResult<()> {
        if matches!(self, Self::Locked { owner: current } if current == owner) {
            return Ok(());
        }
        self.authorize_raw(owner, kind)
    }

    /// Media writes require an ended session, independently of the handle's data rights.
    ///
    /// A mounted session admits reads by any direct handle whose open granted data access. They
    /// bypass the cache and the journal, so they can observe metadata of different ages.
    /// # Errors
    /// A lock admits only its owner's reads, and a lock or close transition admits none. An ended session checks the retained
    /// direct owner. Revocation preserves its cause, retirement reports `VolumeDismounted`,
    /// and other missing authority reports `AccessDenied`.
    pub(super) fn authorize_raw(
        self,
        owner: KernelFileObject,
        kind: RawVolumeOperationKind,
    ) -> DriverResult<()> {
        match self {
            Self::StorageRevoked(revocation) => Err(revocation.error()),
            Self::Mounted if kind == RawVolumeOperationKind::Read => Ok(()),
            Self::Locked { owner: current }
                if current == owner && kind == RawVolumeOperationKind::Read =>
            {
                Ok(())
            }
            Self::RawLocked { owner: current } if current == owner => Ok(()),
            Self::Dismounted { access } => access.authorize(owner),
            Self::Retiring => Err(DriverError::VolumeDismounted),
            _ => Err(DriverError::AccessDenied),
        }
    }

    /// An ended session cannot participate in ext4 submission or raw flush interpretation.
    const fn raw_session(self) -> bool {
        matches!(self, Self::RawLocked { .. } | Self::Dismounted { .. })
    }

    /// Extent selection changes no data authority.
    /// # Errors
    /// Outside `Mounted`, only the retained lock or dismount owner can change the extent.
    /// An unrelated raw lock reports `VolumeDismounted`; a live lock held by another file,
    /// a transition or a failed dismount-owner check reports `AccessDenied`. Revocation
    /// preserves its cause. Other terminal states report `VolumeDismounted`.
    pub(super) fn authorize_raw_extent_change(self, owner: KernelFileObject) -> DriverResult<()> {
        match self {
            Self::Mounted => Ok(()),
            Self::Locked { owner: current } | Self::RawLocked { owner: current }
                if current == owner =>
            {
                Ok(())
            }
            Self::Dismounted { access } => access.authorize(owner),
            Self::StorageRevoked(revocation) => Err(revocation.error()),
            Self::Locking { .. }
            | Self::Locked { .. }
            | Self::PreparingClose { .. }
            | Self::Closing { .. } => Err(DriverError::AccessDenied),
            _ => Err(DriverError::VolumeDismounted),
        }
    }
}

/// Stable identity of one mounted VCB without granting a reference to its control-plane fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct MountedVolumeRef {
    /// Heap-stable mounted VCB.
    volume: NonNull<VolumeControlBlock>,
}

impl MountedVolumeRef {
    /// Wraps a heap-stable mounted VCB identity.
    const fn new(volume: NonNull<VolumeControlBlock>) -> Self {
        Self { volume }
    }

    /// Returns the raw typed identity for existing FCB ownership boundaries.
    pub(super) const fn as_non_null(self) -> NonNull<VolumeControlBlock> {
        self.volume
    }

    /// Attenuates the stable mounted identity to its write-only trace capability.
    #[expect(
        unsafe_code,
        reason = "the FCB construction lease retains the heap-stable VCB while copying one scalar capability"
    )]
    pub(super) fn trace(self) -> OperationalTrace {
        unsafe {
            // SAFETY: The ledger creates FCBs only while this mounted VCB is actor-owned and live.
            self.volume.as_ref().trace
        }
    }
}

/// Non-cloneable mounted-volume authority owned only by the WDK reactor shell.
#[derive(Debug)]
pub(crate) struct MountedVolumeBinding {
    /// Shared heap-stable stream, notification and FCB ownership; destroyed before runtime storage.
    volume: Pin<Box<VolumeControlBlock>>,
    /// Exclusive state allocation, independent of the native shared-owner pointer graph.
    pub(super) actor: Box<MountedVolumeActorState>,
}

/// Mutable volume authority carried only by the owning reactor, never by native stream pointers.
#[derive(Debug)]
pub(super) struct MountedVolumeActorState {
    /// Actor-owned volume lifecycle and direct-open share accounting.
    pub(super) volume_control: VolumeControlPlane,
    /// Actor-owned epochs, mutation coordination and retained lower storage.
    pub(super) runtime: VolumeRuntime,
}

impl MountedVolumeBinding {
    /// Builds the shared stream owner and the reactor's independent mutable state after recovery.
    /// # Errors
    /// Returns allocation, provider, notification or native stream initialization failure before publication.
    pub(crate) fn from_completed_mount(
        mount: CompletedMount,
        security: ext4_control::SecurityModel,
        storage: MountedStorage,
        trace: OperationalTrace,
        catalog: &mut crate::administration::MountDirectory<'_>,
    ) -> DriverResult<Self> {
        let runtime = VolumeRuntime::try_new(mount, security, storage, catalog)?;
        let actor = memory::boxed_try_with(|| {
            Ok(MountedVolumeActorState {
                volume_control: VolumeControlPlane::mounted(),
                runtime,
            })
        })?;
        let mut volume = memory::boxed_try_with(|| {
            Ok(VolumeControlBlock {
                name_tunnel: crate::kernel::name_tunnel::NameTunnel::try_new()?,
                trace,
                directory_change_notifier: DirectoryChangeNotifier::uninitialized(),
                file_control_blocks: FileControlBlockLedger::try_new()?,
                stream_context: VolumeStream::try_new_volume(
                    StreamSizes::EMPTY,
                    trace,
                    actor.runtime.observe_reliability()?,
                )?,
                _pin: PhantomPinned,
            })
        })?;
        volume.initialize_directory_change_notifier()?;
        let volume = Box::into_pin(volume);
        volume
            .as_ref()
            .bind_stream_owner(actor.runtime.storage().filesystem_control_device())?;
        Ok(Self { volume, actor })
    }

    /// Shares the independently allocated wake signal before the reactor starts.
    /// # Errors
    /// Returns reference exhaustion before publishing the device or starting its actor.
    pub(crate) fn acquire_reactor_wake(
        &self,
    ) -> DriverResult<ext4_shared::Shared<crate::irp::reactor::ReactorWake>> {
        self.volume.file_control_blocks.acquire_reactor_wake()
    }

    /// Borrows the shared stream owner without granting actor-state mutation.
    pub(super) fn volume(&self) -> &VolumeControlBlock {
        self.volume.as_ref().get_ref()
    }

    /// Runs one non-suspending reactor transition with lifetime-bound mounted access.
    pub(crate) fn with_access<R>(
        &mut self,
        transition: impl FnOnce(&mut MountedVolumeAccess<'_>) -> R,
    ) -> R {
        self.actor.runtime.observe_media_ownership();
        transition(&mut MountedVolumeAccess {
            volume: self.volume.as_ref().get_ref(),
            volume_control: &mut self.actor.volume_control,
            runtime: &mut self.actor.runtime,
        })
    }
}

#[expect(
    unsafe_code,
    reason = "the binding holds raw runtime pointers, so moving it once into the device reactor needs an explicit Send assertion"
)]
// SAFETY: The binding moves once into the device reactor. Only that reactor's sole actor thread
// calls `with_access`, and teardown releases shared resources before runtime storage after all
// actor operations and callbacks drain.
unsafe impl Send for MountedVolumeBinding {}

/// Lifetime-bound mounted VCB access available only inside one reactor callback.
pub(crate) struct MountedVolumeAccess<'volume> {
    /// Shared stream identity and independently synchronized native resources.
    volume: &'volume VolumeControlBlock,
    /// Exclusive lifecycle authority for this actor transition.
    volume_control: &'volume mut VolumeControlPlane,
    /// Exclusive epoch and mutation authority for this actor transition.
    runtime: &'volume mut VolumeRuntime,
}

impl MountedVolumeAccess<'_> {
    /// Acquires unique paging initialization authority without borrowing the VCB across I/O.
    /// # Errors
    /// Returns stale stream identity, competing setup, native residency or lease exhaustion.
    pub(crate) fn acquire_paging_file_setup(
        &self,
        fcb: NonNull<FileControlBlock>,
        file: KernelFileObject,
        extension: bool,
    ) -> DriverResult<PagingFileSetupLease> {
        self.volume
            .file_control_blocks
            .acquire_paging_file_setup(fcb, file, extension)
    }
    /// Borrows the current name projection without granting publication authority.
    pub(crate) fn names(&self) -> &crate::namespace::NameIndex {
        &self.runtime.names
    }
    /// Borrows advisory tunneling without granting ext4 namespace mutation authority.
    pub(crate) fn name_tunnel(&self) -> &crate::kernel::name_tunnel::NameTunnel {
        &self.volume.name_tunnel
    }
    /// Writes through the provider retained by this actor for the mounted ledger.
    pub(crate) fn report_user_quota(&self, event: ext4_core::UserQuotaEvent) {
        if let Some(binding) = &self.runtime.quotas {
            binding.get().report(self.operational_trace(), event);
        }
    }

    /// Reads the last confirmed user quota policy, or `None` when no ledger is bound.
    ///
    /// # Errors
    /// Returns `DeviceBusy` if the outcome of a previous save is still uncertain.
    pub(crate) fn quota_control(&self) -> DriverResult<Option<crate::quota_control::QuotaControl>> {
        self.runtime
            .quotas
            .as_ref()
            .map(|binding| binding.get().snapshot())
            .transpose()
    }

    /// Checks write authority and reserves the bound ledger for a passive policy save.
    /// No registry write occurs during preparation.
    ///
    /// # Errors
    /// Rejects revoked, failed or read-only storage, an absent ledger, unencodable policy,
    /// resource exhaustion or a save already in progress for this UUID.
    pub(crate) fn prepare_quota_control(
        &self,
        next: crate::quota_control::QuotaControl,
    ) -> DriverResult<alloc::boxed::Box<crate::quota_control::Save>> {
        self.authorize_storage()?;
        self.runtime.authorize_media_write()?;
        let binding = self
            .runtime
            .quotas
            .as_ref()
            .ok_or(DriverError::InvalidDeviceRequest)?;
        crate::quota_control::Save::prepare(binding, next)
    }

    /// Pins the UUID identity table only for metadata/security operation admission.
    /// # Errors
    /// Returns finite reference-budget exhaustion.
    pub(crate) fn identity_snapshot(&self) -> DriverResult<crate::identity::IdentitySnapshot> {
        self.runtime.identity.capture()
    }

    /// Pins the access authority and the identity table for one operation.
    /// # Errors
    /// Returns finite reference-budget exhaustion.
    pub(crate) fn access_snapshot(&self) -> DriverResult<crate::access_authority::AccessSnapshot> {
        Ok(crate::access_authority::AccessSnapshot::new(
            self.runtime.identity.capture()?,
            self.runtime.security.try_acquire()?,
        ))
    }

    /// Access authority selected for this mounted session.
    pub(crate) fn security(&self) -> &crate::access_authority::VolumeSecurity {
        self.runtime.security.get()
    }

    /// Authority of the Windows read-only attribute on this volume.
    pub(crate) fn attribute_source(&self) -> crate::metadata::AttributeSource {
        self.security().attribute_source()
    }

    /// Lends only projection storage. Each IRP supplies its own admitted mapping.
    pub(crate) fn open_descriptors(&self) -> &crate::identity::OpenDescriptors {
        &self.runtime.identity.descriptors
    }

    /// Lends the cache to one synchronous pass while retaining independent driver authorities.
    /// The sole reactor actor cannot admit another pass while this closure runs. The owner is
    /// restored before any returned scheduler transition is acted upon; no cache borrow can
    /// enter a lower envelope. Temporary absence is an ordinary disabled cache representation.
    pub(crate) fn with_metadata_cache<T>(
        &mut self,
        operation: impl FnOnce(&mut ext4_core::MetadataCache, &mut Self) -> T,
    ) -> T {
        let mut cache = core::mem::take(&mut self.runtime.metadata_cache);
        let result = operation(&mut cache, self);
        self.runtime.metadata_cache = cache;
        result
    }
    /// Closes new-create admission before waiting for already admitted mutations to drain.
    /// # Errors
    /// Returns device busy for a direct open or competing lifecycle, terminal media failure,
    /// or another query-remove reservation. No durable marker is changed by this operation.
    #[expect(
        unsafe_code,
        reason = "the sole mounted actor retains its pinned volume through the preparation"
    )]
    pub(crate) fn prepare_query_removal(
        &self,
    ) -> DriverResult<crate::kernel::stream::storage::QueryRemovalPreparation> {
        self.authorize_durability()?;
        self.volume_control.authorize_query_removal()?;
        unsafe {
            // SAFETY: The suspended operation and reactor rundown retain this VCB and native gate.
            self.volume.stream_context.prepare_query_removal()
        }
    }

    /// Revalidates direct opens and lifecycle after previously admitted work has finished.
    /// # Errors
    /// Propagates storage revocation, ownership or durability failure. A state other than
    /// `Mounted` or any direct volume open at the end of the drain reports `DeviceBusy`.
    pub(crate) fn authorize_query_removal(&self) -> DriverResult<()> {
        self.authorize_durability()?;
        self.volume_control.authorize_query_removal()
    }

    /// Retains every cache stream after pre-query mutations have drained.
    /// # Errors
    /// Rechecks removal admission first. A namespace handle that would deny a volume lock
    /// reports `DeviceBusy` here. Allocation and stream lease failures propagate unchanged.
    pub(crate) fn prepare_query_removal_cache_drain(
        &self,
    ) -> DriverResult<PreparedStreamCacheDrain> {
        self.authorize_query_removal()?;
        self.volume
            .file_control_blocks
            .prepare_volume_lock_cache_drain()
            .map_err(|error| {
                if error == DriverError::AccessDenied {
                    DriverError::DeviceBusy
                } else {
                    error
                }
            })
    }
    /// Captures volume-scoped native authority for the current actor's retained VCB.
    #[expect(
        unsafe_code,
        reason = "the actor and its device rundown retain the pinned VCB and native header"
    )]
    pub(crate) fn storage_access(&self) -> crate::kernel::stream::storage::VolumeStorageAccess {
        unsafe {
            // SAFETY: The mounted actor owns the pinned VCB until terminal reactor join.
            self.volume.stream_context.storage_access()
        }
    }

    /// Checks for device removal or replacement of the mounted medium.
    /// # Errors
    ///
    /// Returns `DeviceRemoved` or `MediaReplaced` even if the requested data is cached.
    pub(crate) fn authorize_storage(&self) -> DriverResult<()> {
        self.storage_access().authorize()
    }

    /// Revalidates the issuing authority while holding the lower submission exclusion.
    /// A completed dismount retains raw lock authority independently of the ended ext4 session.
    /// # Errors
    /// Propagates authority failures on either side of acquisition, including lost ownership,
    /// raw lock or access. Acquisition can fail natively or observe a storage revocation.
    pub(crate) fn authorize_storage_submission(
        &mut self,
        authority: StorageSubmissionSource,
    ) -> DriverResult<crate::kernel::stream::storage::StorageSubmissionLease> {
        self.authorize_submission_authority(authority)?;
        let permit = self.storage_access().acquire_submission()?;
        self.authorize_submission_authority(authority)?;
        Ok(permit)
    }

    /// Observes only the authority named by the retained operation; raw identity grants no ext4 I/O.
    /// # Errors
    /// Returns revocation, lock loss, write protection or per-handle access failure.
    fn authorize_submission_authority(
        &mut self,
        authority: StorageSubmissionSource,
    ) -> DriverResult<()> {
        match authority {
            StorageSubmissionSource::Filesystem => self.runtime.require_media_ownership(),
            StorageSubmissionSource::RawVolume { target, kind } => {
                self.authorize_raw_volume_io(target, kind)?;
                if !self.volume_control.state.raw_session() {
                    self.runtime.require_media_ownership()?;
                }
                Ok(())
            }
        }
    }

    /// Revalidates a retained cached transfer's independent reliability after media verification.
    /// # Errors
    /// Rejects removal or revoked read/write health without restoring any authority.
    #[cfg(not(test))]
    pub(crate) fn authorize_cache_resumption(&self, write: bool) -> DriverResult<()> {
        self.authorize_storage()?;
        if write {
            self.runtime.authorize_durability()
        } else {
            self.runtime.authorize_media_read()
        }
    }

    /// Revalidates the original operation's current reliability after same-media verification.
    /// # Errors
    /// Removal, revoked ownership or a failed runtime prevents reissuing even a zero-progress I/O.
    #[cfg(not(test))]
    pub(crate) fn authorize_storage_resumption(
        &self,
        requirement: crate::kernel::storage::StorageRequirement,
    ) -> DriverResult<()> {
        use crate::kernel::storage::StorageRequirement;
        self.authorize_storage()?;
        match requirement {
            StorageRequirement::MediaRead => self.runtime.authorize_media_read(),
            StorageRequirement::Durability => self.runtime.authorize_durability(),
        }
    }

    /// Reconciles a published storage revocation on the sole actor. Surprise removal retains
    /// the device even without handles until final REMOVE arrives; media replacement does not.
    /// Existing sections and lower completions retain their owners; no flush or clean-marker
    /// write is attempted here.
    #[cfg(not(test))]
    pub(crate) fn observe_storage_revocation(&mut self) -> Option<VolumeRetirement> {
        let revocation = self.storage_access().revocation()?;
        if self.volume_control.state == MountedVolumeState::Retiring {
            return None;
        }
        if !matches!(
            self.volume_control.state,
            MountedVolumeState::StorageRevoked(_)
        ) {
            self.runtime.record_durability_unknown();
            self.runtime.record_read_unreliable();
            self.volume.directory_change_notifier.cleanup_all();
        }
        // Final removal may supersede replacement; the latest cause selects caller failures.
        self.volume_control.state = MountedVolumeState::StorageRevoked(revocation);
        Some(self.begin_retirement())
    }

    /// Revokes this mount before acknowledging replacement of its verified medium.
    /// # Errors
    /// Returns a stale association or storage revocation before publishing a replacement.
    pub(crate) fn publish_media_replacement(
        &mut self,
        association: super::MediaVerificationAssociation,
    ) -> DriverResult<()> {
        #[expect(
            unsafe_code,
            reason = "the mounted actor retains the pinned VCB and native header through publication"
        )]
        unsafe {
            // SAFETY: The sole actor owns this pinned VCB until terminal reactor join.
            self.volume
                .stream_context
                .with_media_replacement(|replacement| association.publish_replacement(replacement))
        }?;
        self.runtime.record_media_changed();
        Ok(())
    }

    /// Returns the write-only operational event capability for this mounted volume.
    pub(crate) const fn operational_trace(&self) -> OperationalTrace {
        self.volume.trace
    }
}

/// VPB-visible effect produced when a direct-volume handle is cleaned up.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VolumeHandleCleanup {
    /// Only the direct-volume share claim was released.
    Released,
    /// The cleaned-up FILE_OBJECT also excluded new opens through a lock or direct access.
    ExclusionReleased,
}

/// Physical-retirement decision of the volume actor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VolumeRetirement {
    /// At least one FILE_OBJECT remains or the volume has not logically dismounted.
    Retained,
    /// The last FILE_OBJECT closed after dismount and teardown must be queued exactly once.
    Start,
}

/// An admitted lock may finish or reopen only for the exact initiating FILE_OBJECT.
#[derive(Debug)]
pub(crate) struct VolumeLockTransition {
    /// Mount that excluded new namespace work.
    volume: MountedVolumeRef,
    /// Direct-volume handle that requested the lock.
    owner: KernelFileObject,
}

/// Terminal close authority after paging has been sealed.
#[derive(Debug)]
pub(crate) struct SealedVolumeClose {
    /// Mount that sealed paging and drained session work.
    volume: MountedVolumeRef,
    /// Dismount, raw-write handoff, or shutdown selected before seal.
    target: VolumeCloseTarget,
}

/// Completion status and the native routing update still owed by logical close.
pub(crate) struct SessionEndPublication {
    /// The original close result, including a terminal durability failure.
    pub(crate) result: DriverResult<()>,
    /// A revoked device or shutdown has no session-end routing update.
    pub(crate) routing: Option<SessionEndRouting>,
}

/// Unique reversible exclusion; sealing consumes it into terminal close authority.
#[derive(Debug)]
pub(crate) struct PreparedVolumeClose {
    /// Exact mounted owner retaining the reversible exclusion.
    volume: MountedVolumeRef,
    /// Exact close target selected while the filesystem still owns its mounted session.
    target: VolumeCloseTarget,
}

/// Reversible volume-lock transition paired with every stream cache lease it must drain.
#[derive(Debug)]
pub(crate) struct PreparedVolumeLock {
    /// State publication retained until journal and lower-device durability complete.
    transition: VolumeLockTransition,
    /// Preallocated shared-stream cache drain.
    cache_drain: PreparedStreamCacheDrain,
}

impl PreparedVolumeLock {
    /// Separates the state publication from the sequential cache-work plan.
    pub(crate) fn into_parts(self) -> (VolumeLockTransition, PreparedStreamCacheDrain) {
        (self.transition, self.cache_drain)
    }
}

impl MountedVolumeAccess<'_> {
    /// Returns the stable raw identity stored in FCB and open-handle lifetime records.
    pub(crate) fn file_object_owner(&self) -> NonNull<VolumeControlBlock> {
        NonNull::from(self.volume)
    }

    /// Checks that a lifetime record belongs to this device-local mounted binding.
    pub(crate) fn owns_volume(&self, candidate: NonNull<VolumeControlBlock>) -> bool {
        NonNull::from(self.volume) == candidate
    }

    /// Records one direct-volume FILE_OBJECT share claim.
    /// # Errors
    ///
    /// Propagates create admission, file-object count, handle capacity and sharing failures. The
    /// volume's file-object count advances only after the share claim succeeds.
    pub(crate) fn open_volume_handle(
        &mut self,
        file_object: KernelFileObject,
        desired_access: GrantedAccess,
        share_access: ShareAccess,
    ) -> DriverResult<()> {
        let control = &mut self.volume_control;
        control.state.authorize_create()?;
        let next_count = control
            .volume_file_objects
            .checked_add(1)
            .ok_or(DriverError::InsufficientResources)?;
        control.handles.open(
            file_object,
            desired_access,
            share_access,
            DeleteSharing::Stream,
        )?;
        control.volume_file_objects = next_count;
        Ok(())
    }

    /// Removes one direct-volume FILE_OBJECT share claim.
    pub(crate) fn cleanup_volume_handle(
        &mut self,
        file_object: KernelFileObject,
    ) -> VolumeHandleCleanup {
        let control = &mut self.volume_control;
        control
            .handles
            .cleanup(file_object, HandleRelease::Retained, DeleteSharing::Stream);
        let (state, effect) = control.state.cleanup(file_object);
        control.state = state;
        effect
    }

    /// Stops counting one direct-volume FILE_OBJECT whose share claim is already gone.
    pub(crate) fn close_volume_file_object(&mut self) {
        let control = &mut self.volume_control;
        control.volume_file_objects =
            control
                .volume_file_objects
                .checked_sub(1)
                .unwrap_or_else(|| {
                    KernelWideInconsistency::file_object_lifecycle_corruption().bugcheck()
                });
    }

    /// Selects retirement after any actor progress, because the last Close and the last terminal
    /// operation can finish in either order. Ordinary mounted operation does not acquire the
    /// stream ledger for this check.
    pub(crate) fn recheck_terminal_retirement(&mut self) -> VolumeRetirement {
        if self.volume_control.state.permits_retirement() {
            self.begin_retirement()
        } else {
            VolumeRetirement::Retained
        }
    }

    /// Returns whether one or more handle-free streams still have native cache/section residents.
    #[cfg(not(test))]
    pub(crate) fn delayed_close_pending(&self) -> bool {
        self.volume
            .file_control_blocks
            .native_residency_recheck_pending()
    }

    /// Consumes one shared delayed-close timer event and rechecks every resident stream once.
    ///
    /// Native Cc/MM inspection occurs outside the ledger resource. If this pass drains the final
    /// namespace stream after logical dismount, it also owns the unique physical-retirement
    /// transition.
    #[cfg(not(test))]
    pub(crate) fn expire_delayed_close_timer(&mut self) -> VolumeRetirement {
        self.volume
            .file_control_blocks
            .mark_native_residency_rechecks_due();
        self.volume
            .file_control_blocks
            .recheck_due_native_residency();
        self.begin_retirement()
    }

    /// Atomically moves the actor-owned volume into its one physical-retirement transition.
    fn begin_retirement(&mut self) -> VolumeRetirement {
        if self.authorize_storage().is_err()
            && !self.storage_access().revocation_permits_retirement()
        {
            return VolumeRetirement::Retained;
        }
        let ledger = &self.volume.file_control_blocks;
        if self.volume_control.state.permits_retirement() && self.runtime.session_work_drained() {
            // A terminated session cannot reuse any retained authority. Only quiescent rows
            // are relinquished; the durable orphan tracker owns replay on the next mount.
            while let Some(owner) = ledger.take_ready_retained() {
                let _recovery_owner = owner;
            }
            ledger.relinquish_retained_dispatches();
        }
        let namespace_empty = ledger.is_empty();
        let control = &mut self.volume_control;
        if control.state.permits_retirement() {
            // Terminal observations distinguish retained FILE_OBJECTs from cache/worker streams.
            // They carry no identity or count and grant no retirement authority.
            for (path, drained) in [
                (
                    OperationalPath::VolumeHandlesDrain,
                    control.volume_file_objects == 0,
                ),
                (OperationalPath::VolumeStreamsDrain, namespace_empty),
            ] {
                self.volume.trace.record_status(
                    path,
                    if drained {
                        STATUS_SUCCESS
                    } else {
                        wdk_sys::STATUS_PENDING
                    },
                );
            }
        }
        let (state, retirement) = control
            .state
            .retire_if_unreferenced(namespace_empty, control.volume_file_objects);
        control.state = state;
        if retirement == VolumeRetirement::Start {
            self.volume.trace.record(
                OperationalPath::VolumeRetirement,
                STATUS_SUCCESS,
                OperationalOutcome::Selected,
            );
        }
        retirement
    }

    /// Validates a volume lock and prepares its post-durability publication.
    /// # Errors
    ///
    /// Propagates durability and lifecycle failures. Requires exactly one active direct handle and
    /// no active namespace handles. Allocating the drain plan or retaining streams can still fail
    /// before the volume enters the locking state.
    pub(crate) fn prepare_lock_volume(
        &mut self,
        owner: KernelFileObject,
    ) -> DriverResult<PreparedVolumeLock> {
        self.authorize_durability()?;
        let next_state = self.volume_control.state.begin_lock(owner)?;
        if self.volume_control.handles.active_handle_count() != 1 {
            return Err(DriverError::AccessDenied);
        }
        if self.volume.file_control_blocks.has_retained_owners() {
            return Err(DriverError::DeviceBusy);
        }
        let cache_drain = self
            .volume
            .file_control_blocks
            .prepare_volume_lock_cache_drain()?;
        self.volume_control.state = next_state;
        Ok(PreparedVolumeLock {
            transition: VolumeLockTransition {
                volume: MountedVolumeRef::new(NonNull::from(self.volume)),
                owner,
            },
            cache_drain,
        })
    }

    /// Requires the prepared cache drain to have removed every non-handle stream resident.
    /// # Errors
    ///
    /// Rejects a drain from another ledger, a remaining handle or deferred operation, or a stream
    /// still awaiting a native residency recheck.
    pub(crate) fn finish_volume_lock_cache_drain(
        &self,
        completed: crate::state::CompletedStreamCacheDrain,
    ) -> DriverResult<()> {
        self.volume
            .file_control_blocks
            .finish_volume_lock_cache_drain(completed)
    }

    /// Releases a volume lock owned by the supplied direct-volume FILE_OBJECT.
    /// # Errors
    ///
    /// Returns `DeviceBusy` during key removal. Otherwise preserves storage revocation or returns
    /// `NotLocked` if this file object has no lock to release.
    pub(crate) fn unlock_volume(&mut self, owner: KernelFileObject) -> DriverResult<()> {
        if self.storage_access().key_removal_active() {
            return Err(DriverError::DeviceBusy);
        }
        let control = &mut self.volume_control;
        control.state = control.state.unlock(owner)?;
        Ok(())
    }

    /// Before dismount excludes new work, let the mounted actor drain old unlinked files.
    /// Linked FILE_OBJECTs may outlive forced dismount and are not selected here.
    /// # Errors
    /// Preserves mount/paging exclusions and rejects still-open detached files.
    pub(crate) fn prepare_retained_dismount(
        &mut self,
        owner: KernelFileObject,
    ) -> DriverResult<
        Option<(
            ext4_shared::Shared<RetainedDismountPermit>,
            DriverVec<StreamCacheLease>,
        )>,
    > {
        self.authorize_storage()?;
        if !self.volume.file_control_blocks.has_retained_owners()
            || self.runtime.authorize_durability().is_err()
        {
            return Ok(None);
        }
        self.volume_control
            .state
            .prepare_close(VolumeCloseTarget::Dismount(owner))?;
        self.volume.file_control_blocks.authorize_dismount()?;
        if !self.retained_reclaim_may_prepare() {
            return Err(DriverError::DeviceBusy);
        }
        let gate = match &mut self.volume_control.retained_dismount {
            Some(gate) => gate,
            slot @ None => slot.insert(ext4_shared::Shared::try_new(AtomicBool::new(false))?),
        };
        let gate = gate.try_acquire()?;
        if gate.get().swap(true, Ordering::AcqRel) {
            return Err(DriverError::DeviceBusy);
        }
        let permit = ext4_shared::Shared::try_new(RetainedDismountPermit {
            gate,
            result: crate::memory::ShortLock::new(None),
        })?;
        let streams = self
            .volume
            .file_control_blocks
            .prepare_retained_dismount()?;
        if streams.is_empty() {
            permit.get().complete_native(Ok(()));
        }
        Ok(Some((permit, streams)))
    }

    /// Joins a handle-independent native drain to the existing session barrier.
    /// # Errors
    /// Refuses unhealthy session ownership or a full activity counter.
    pub(crate) fn retain_dismount_work(&self) -> DriverResult<MutationActivityLease> {
        self.runtime.retain_dismount_work()
    }

    /// A native section close is not retirement: final Close, other users and durable reclaim still own
    /// the old inode. Recheck the live mount, not a stale snapshot of its original row count.
    /// # Errors
    /// Returns a competing mount transition or storage failure before further waiting.
    pub(crate) fn retained_dismount_drained(&self) -> DriverResult<bool> {
        self.authorize_storage()?;
        self.authorize_durability()?;
        if self.volume_control.state != MountedVolumeState::Mounted {
            return Err(DriverError::DeviceBusy);
        }
        Ok(!self.volume.file_control_blocks.has_retained_owners())
    }

    /// Excludes ordinary operations while leaving paging and session ownership intact.
    /// # Errors
    /// Returns storage, lifecycle or paging-file exclusion before changing admission.
    pub(crate) fn prepare_volume_close(
        &mut self,
        target: VolumeCloseTarget,
    ) -> DriverResult<PreparedVolumeClose> {
        self.authorize_storage()?;
        if !matches!(target, VolumeCloseTarget::Shutdown) {
            self.volume.file_control_blocks.authorize_dismount()?;
            if self.runtime.authorize_durability().is_ok()
                && self.volume.file_control_blocks.has_retained_owners()
            {
                return Err(DriverError::DeviceBusy);
            }
        }
        let state = self.volume_control.state.prepare_close(target)?;
        self.storage_access().begin_close_writeback()?;
        self.volume_control.state = state;
        Ok(PreparedVolumeClose {
            volume: MountedVolumeRef::new(NonNull::from(self.volume)),
            target,
        })
    }

    /// Rechecks paging-file setup and retained owners from work admitted before preparation.
    /// # Errors
    /// Returns outstanding close obligations or a cache snapshot capacity failure.
    pub(crate) fn prepare_close_writeback(
        &self,
        preparation: &PreparedVolumeClose,
    ) -> DriverResult<DriverVec<StreamCacheLease>> {
        self.require_close_preparation(preparation);
        if !matches!(preparation.target, VolumeCloseTarget::Shutdown) {
            self.volume.file_control_blocks.authorize_dismount()?;
            if self.runtime.authorize_durability().is_ok()
                && self.volume.file_control_blocks.has_retained_owners()
            {
                return Err(DriverError::DeviceBusy);
            }
        }
        self.prepare_cache_writeback()
    }

    /// Healthy preparation can reopen; an unhealthy session returns sealed termination authority.
    /// Physical removal owns its independent teardown and returns no session continuation.
    pub(crate) fn abort_or_seal_close(
        &mut self,
        preparation: PreparedVolumeClose,
    ) -> Option<SealedVolumeClose> {
        self.require_close_preparation(&preparation);
        if self.authorize_storage().is_err() {
            return None;
        }
        if self.runtime.authorize_durability().is_err() {
            return Some(self.seal_volume_close(preparation).unwrap_or_else(|_| {
                KernelWideInconsistency::mounted_volume_state_corruption().bugcheck()
            }));
        }
        self.storage_access().abort_close_writeback();
        self.volume_control.state = self
            .volume_control
            .state
            .abort_close(preparation.target)
            .unwrap_or_else(|| {
                KernelWideInconsistency::mounted_volume_state_corruption().bugcheck()
            });
        None
    }

    /// Consumes reversible preparation before sealing paging and issuing any clean-marker effect.
    /// # Errors
    /// Returns removal if native revocation won while cache writeback was outside the actor.
    pub(crate) fn seal_volume_close(
        &mut self,
        preparation: PreparedVolumeClose,
    ) -> DriverResult<SealedVolumeClose> {
        self.require_close_preparation(&preparation);
        self.authorize_storage()?;
        self.volume_control.state = self
            .volume_control
            .state
            .seal_close(preparation.target)
            .unwrap_or_else(|| {
                KernelWideInconsistency::mounted_volume_state_corruption().bugcheck()
            });
        self.storage_access().seal_close_writeback();
        Ok(SealedVolumeClose {
            volume: preparation.volume,
            target: preparation.target,
        })
    }

    /// A continuation may resolve only the exclusion acquired from this mounted owner.
    fn require_close_preparation(&self, preparation: &PreparedVolumeClose) {
        if !self.owns_volume(preparation.volume.as_non_null()) {
            KernelWideInconsistency::mounted_volume_state_corruption().bugcheck();
        }
    }

    /// Captures every resident inode stream after admission has excluded new cache owners.
    /// # Errors
    /// Returns snapshot allocation or retained-stream capacity failure.
    pub(crate) fn prepare_cache_writeback(&self) -> DriverResult<DriverVec<StreamCacheLease>> {
        self.volume.file_control_blocks.prepare_cache_writeback()
    }

    /// Publishes an admitted lock after all required writes are durable.
    /// # Errors
    /// Returns a storage revocation that won while the lock attempt was suspended.
    pub(crate) fn finish_volume_lock(
        &mut self,
        transition: VolumeLockTransition,
    ) -> DriverResult<()> {
        if !self.owns_volume(transition.volume.as_non_null()) {
            KernelWideInconsistency::mounted_volume_state_corruption().bugcheck();
        }
        self.authorize_storage()?;
        self.volume_control.state = self
            .volume_control
            .state
            .finish_lock(transition.owner)
            .unwrap_or_else(|| {
                KernelWideInconsistency::mounted_volume_state_corruption().bugcheck()
            });
        Ok(())
    }

    /// Reopens admission after a reversible lock attempt, unless media revocation won.
    pub(crate) fn abort_volume_lock(&mut self, transition: VolumeLockTransition) {
        if !self.owns_volume(transition.volume.as_non_null()) {
            KernelWideInconsistency::mounted_volume_state_corruption().bugcheck();
        }
        if self.authorize_storage().is_ok() {
            self.volume_control.state = self
                .volume_control
                .state
                .abort_lock(transition.owner)
                .unwrap_or_else(|| {
                    KernelWideInconsistency::mounted_volume_state_corruption().bugcheck()
                });
        }
    }

    /// Consumes close authority after the journal and lower I/O have been joined.
    /// Even a failed clean close is terminal; native routing depends on the retained raw owner.
    pub(crate) fn finish_volume_close(
        &mut self,
        transition: SealedVolumeClose,
        outcome: DriverResult<()>,
    ) -> SessionEndPublication {
        let target = transition.target;
        let result = self.end_volume_session(transition, outcome);
        let routing = if target != VolumeCloseTarget::Shutdown && self.authorize_storage().is_ok() {
            Some(self.session_end_routing())
        } else {
            None
        };
        SessionEndPublication { result, routing }
    }

    /// Ends the session while keeping a journal handle whose release failed.
    /// The retained exclusion still owns native routing until retirement.
    /// # Errors
    /// Returns the original close failure after recording it on the session.
    pub(crate) fn fail_volume_close_retaining_journal(
        &mut self,
        transition: SealedVolumeClose,
        error: DriverError,
        exclusion: crate::kernel::storage::ExternalJournalExclusion,
    ) -> DriverResult<()> {
        self.runtime.retain_external_journal_exclusion(exclusion);
        self.end_volume_session(transition, Err(error))
    }

    /// Publishes the close outcome while storage remains authorized. A failed close seals
    /// writeback before recording failure; revocation skips both state transitions.
    ///
    /// # Errors
    /// Preserves a close error even if authority was revoked. After a successful close,
    /// reports revocation instead of publishing success.
    fn end_volume_session(
        &mut self,
        transition: SealedVolumeClose,
        outcome: DriverResult<()>,
    ) -> DriverResult<()> {
        if !self.owns_volume(transition.volume.as_non_null()) {
            KernelWideInconsistency::mounted_volume_state_corruption().bugcheck();
        }
        if let Err(revoked) = self.authorize_storage() {
            return outcome.and(Err(revoked));
        }
        let state = self.volume_control.state;
        let next = match outcome {
            Ok(()) => state.finish_close(transition.target),
            Err(error) => {
                self.storage_access().seal_close_writeback();
                self.volume.directory_change_notifier.cleanup_all();
                state.fail_close(transition.target, error)
            }
        };
        self.volume_control.state = next.unwrap_or_else(|| {
            KernelWideInconsistency::mounted_volume_state_corruption().bugcheck()
        });
        if outcome.is_ok() {
            self.volume.directory_change_notifier.cleanup_all();
        }
        outcome
    }

    /// Checks storage authority before consulting the mount state. Locking or closing
    /// alone does not end the mounted session.
    ///
    /// # Errors
    /// Propagates revocation or returns `VolumeDismounted` for a terminal dismount.
    pub(crate) fn ensure_mounted(&self) -> DriverResult<()> {
        self.authorize_storage()?;
        self.volume_control.state.ensure_mounted()
    }

    /// Checks whether a new file object may enter the mounted namespace.
    ///
    /// # Errors
    /// Propagates storage admission failure, returns `AccessDenied` during lock or close,
    /// and returns `VolumeDismounted` after terminal dismount.
    pub(crate) fn authorize_create(&self) -> DriverResult<()> {
        self.storage_access().authorize_create()?;
        self.volume_control.state.authorize_create()
    }

    /// Admits ordinary handle operations on a mounted volume or for its completed lock owner.
    ///
    /// # Errors
    /// Propagates revocation, rejects other handles while locked and all handles while locking
    /// or closing, and returns `VolumeDismounted` after terminal dismount.
    pub(crate) fn authorize_handle(&self, file_object: KernelFileObject) -> DriverResult<()> {
        self.authorize_storage()?;
        self.volume_control.state.authorize_handle(file_object)
    }

    /// Requires the completed cache and mapping drain owned by this exact volume file object.
    ///
    /// # Errors
    /// Propagates storage and durability failures before checking the lock. Returns `NotLocked`
    /// when this handle does not own the completed lock.
    pub(crate) fn authorize_key_removal(&self, owner: KernelFileObject) -> DriverResult<()> {
        self.authorize_storage()?;
        self.runtime.authorize_durability()?;
        self.volume_control.state.authorize_key_removal(owner)
    }

    /// Retains create exclusion through a key mutation, even if its lock owner is cleaned up.
    /// # Errors
    /// Returns lock-owner, reliability, media or competing-removal failure before exclusion.
    pub(crate) fn begin_key_removal(
        &self,
        owner: KernelFileObject,
    ) -> DriverResult<crate::kernel::stream::storage::KeyRemovalLease> {
        self.authorize_key_removal(owner)?;
        self.storage_access().begin_key_removal()
    }

    /// Rechecks stream identity and mount authority before a POSIX link removal.
    /// # Errors
    /// Refuses reversible close/freeze or unhealthy media, a foreign/replaced stream or a paging file.
    /// Final-link admission rechecks shares when reserving the recipient.
    pub(crate) fn require_retained_cleanup(
        &self,
        stream: &FileControlBlock,
        origin: &ext4_core::RetainedLinkIdentity,
    ) -> DriverResult<()> {
        self.authorize_durability()?;
        if self.volume_control.state != MountedVolumeState::Mounted
            || self.storage_access().snapshot_phase()
                != crate::kernel::stream::storage::SnapshotPhase::Open
        {
            return Err(DriverError::DeviceBusy);
        }
        if stream.volume() != NonNull::from(self.volume) {
            return Err(DriverError::InvalidDeviceRequest);
        }
        if !origin.matches_allocation(stream.node(), stream.allocation_generation()) {
            return Err(DriverError::CannotDelete);
        }
        if stream.is_paging_file() {
            return Err(DriverError::NotSupported);
        }
        Ok(())
    }

    /// Selects exact regular-file backing for one synchronous actor pass.
    /// # Errors
    ///
    /// Preserves mount and lifetime refusal, and refuses unsupported native states or concurrent
    /// owner loans without falling back to ordinary inode I/O.
    pub(crate) fn regular_file_backing(
        &self,
        stream: &FileControlBlock,
    ) -> DriverResult<RegularFileBacking<'_>> {
        if stream.volume() != NonNull::from(self.volume) {
            return Err(DriverError::InvalidDeviceRequest);
        }
        self.volume.file_control_blocks.loan_file_backing(stream)
    }

    /// Lends the owner of an unlinked node for one synchronous actor pass, or returns nothing
    /// while the node still has a name.
    /// # Errors
    ///
    /// Preserves mount and lifetime refusal and refuses concurrent owner loans.
    pub(crate) fn retained_node(
        &self,
        stream: &FileControlBlock,
    ) -> DriverResult<Option<RetainedStreamLoan<'_>>> {
        if stream.volume() != NonNull::from(self.volume) {
            return Err(DriverError::InvalidDeviceRequest);
        }
        self.volume.file_control_blocks.loan_retained_node(stream)
    }

    /// Retains one regular-file stream for paging I/O without consulting handle-local CCB state.
    /// # Errors
    ///
    /// Paging admission can fail before the ledger is consulted. The file object must identify a
    /// regular stream on this volume with a deferred lease available.
    pub(crate) fn acquire_paging_stream_lease(
        &self,
        file_object: ActiveFileObject<'_>,
    ) -> DriverResult<PagingStreamLease> {
        self.storage_access().authorize_paging()?;
        self.volume
            .file_control_blocks
            .acquire_paging_stream_lease(file_object, NonNull::from(self.volume))
    }

    /// Retains one node stream while FsRtl owns a pending oplock-break IRP.
    /// # Errors
    ///
    /// Returns an error when the FILE_OBJECT stream identity is malformed, belongs to another
    /// mounted volume, or the finite deferred-lease count is exhausted.
    pub(crate) fn acquire_oplock_stream_lease(
        &self,
        file_object: ActiveFileObject<'_>,
    ) -> DriverResult<OplockStreamLease> {
        self.volume
            .file_control_blocks
            .acquire_oplock_stream_lease(file_object, NonNull::from(self.volume))
    }

    /// Acquires the mutation grant barrier and FsRtl check lease for one node FILE_OBJECT.
    /// # Errors
    ///
    /// Returns an identity, retention, or finite-counter failure before the break check begins.
    pub(crate) fn acquire_oplock_mutation(
        &self,
        file_object: ActiveFileObject<'_>,
    ) -> DriverResult<(OplockMutationLease, OplockStreamLease)> {
        self.volume
            .file_control_blocks
            .acquire_oplock_mutation(file_object, NonNull::from(self.volume))
    }

    /// Reserves one node and retains its resident stream for an FsRtl check.
    /// # Errors
    ///
    /// Returns a finite reservation or deferred-lease failure before any FsRtl call. The optional
    /// check lease is absent only when no FCB is currently resident; the node reservation
    /// remains active in either case.
    pub(crate) fn acquire_node_oplock_mutation(
        &self,
        node: NodeId,
    ) -> DriverResult<(OplockMutationLease, Option<OplockStreamLease>)> {
        self.volume
            .file_control_blocks
            .acquire_node_oplock_mutation(node)
    }

    /// Probes existing opens before choosing the create oplock protocol; no share claim is made.
    /// # Errors
    /// Returns the current sharing conflict for protocol selection, or DeletePending before any
    /// native preflight if a private retained unlink has sealed the stream.
    pub(crate) fn check_existing_create_sharing(
        &self,
        node: NodeId,
        location: &OpenedLocation,
        file: KernelFileObject,
        access: crate::irp::ExistingOperationAccess,
        sharing: crate::irp::ShareAccess,
    ) -> DriverResult<()> {
        self.volume
            .file_control_blocks
            .check_existing_create_sharing(node, location, file, access, sharing)
    }

    /// Retains the exact stream already owned by a provisional create claim.
    /// # Errors
    ///
    /// Returns an ownership invariant or finite deferred-lease failure before FsRtl delegation.
    pub(crate) fn acquire_claimed_oplock_stream_lease(
        &self,
        fcb: NonNull<FileControlBlock>,
    ) -> DriverResult<OplockStreamLease> {
        self.volume
            .file_control_blocks
            .acquire_claimed_oplock_stream_lease(fcb)
    }

    /// Reports whether the exact stream currently permits a new oplock grant.
    pub(crate) fn oplock_grant_available(&self, fcb: NonNull<FileControlBlock>) -> bool {
        self.volume.file_control_blocks.oplock_grant_available(fcb)
    }

    /// Resolves direct I/O coherency under the active handle before deferring any work.
    /// # Errors
    /// Rejects foreign streams, revoked storage and failed retention for a required purge.
    pub(crate) fn prepare_direct_purge(
        &self,
        opened: &OpenedRegularFile<'_>,
    ) -> DriverResult<Option<StreamCacheLease>> {
        let (object, stream) = opened.cache_identity();
        self.volume.file_control_blocks.prepare_direct_purge(
            object,
            stream,
            NonNull::from(self.volume),
        )
    }

    /// Retains one node stream while a PASSIVE_LEVEL worker executes Cache Manager work.
    /// # Errors
    ///
    /// Returns an error when the FILE_OBJECT stream identity is malformed, belongs to another
    /// mounted volume, or the finite deferred-lease count is exhausted.
    pub(crate) fn acquire_file_object_cache_lease(
        &self,
        file_object: ActiveFileObject<'_>,
    ) -> DriverResult<FileObjectCacheLease> {
        self.volume
            .file_control_blocks
            .acquire_file_object_cache_lease(file_object, NonNull::from(self.volume))
    }

    /// Prepares or revalidates native stream gates for this mount's single commit projection.
    /// The synchronous paging requester can cover its own growth without passive work.
    /// # Errors
    /// Returns allocation, stream-retention, or size observation failure before acceptance.
    pub(crate) fn prepare_stream_publication(
        &self,
        updates: StreamMetadataUpdates,
        sizes: Option<PreparedStreamSizeChanges>,
        deletion: Option<PreparedStreamDeletion>,
        intent: StreamSizeIntent,
        retained_origin: Option<ext4_core::RetainedLinkIdentity>,
        requester: impl FnOnce() -> DriverResult<Option<NodeId>>,
    ) -> DriverResult<StreamPublicationPreparation> {
        // Close may still admit ordinary cleanup/paging work during writeback. A new
        // durable orphan obligation, unlike that work, cannot enter after close starts.
        if retained_origin.is_some()
            && !matches!(self.volume_control.state, MountedVolumeState::Mounted)
        {
            return Err(DriverError::DeviceBusy);
        }
        self.volume.file_control_blocks.prepare_stream_publication(
            updates,
            sizes,
            deletion,
            intent,
            retained_origin,
            requester,
        )
    }

    /// Retains one exact cleanup FCB for native stream-deletion preparation.
    /// # Errors
    ///
    /// Returns an ownership or deferred-lease failure before any Cc/MM call is submitted.
    pub(crate) fn prepare_stream_deletion(
        &self,
        fcb: NonNull<FileControlBlock>,
        node: NodeId,
        check: crate::kernel::section::DeletionCheck,
    ) -> DriverResult<Option<StreamDeletionLease>> {
        self.volume
            .file_control_blocks
            .prepare_stream_deletion(fcb, node, check)
    }

    /// Retains a resident regular-file stream for an existing write-open image check.
    /// # Errors
    ///
    /// Rejects a non-file node or an FCB that no longer matches it. The lease count can also be
    /// exhausted before the image check runs.
    pub(crate) fn prepare_stream_write_open(
        &self,
        fcb: NonNull<FileControlBlock>,
        node: NodeId,
    ) -> DriverResult<StreamWriteOpenLease> {
        self.volume
            .file_control_blocks
            .prepare_stream_write_open(fcb, node)
    }

    /// Retains the exact file for the native stream freeze boundary.
    /// # Errors
    /// Rejects a file that no longer matches the resident stream or an exhausted lease count. No
    /// cache flush or section exclusion is attempted here.
    pub(crate) fn prepare_stream_freeze(
        &self,
        fcb: NonNull<FileControlBlock>,
        file: ext4_core::FileNodeId,
    ) -> DriverResult<StreamFreezeLease> {
        self.volume
            .file_control_blocks
            .prepare_stream_freeze(fcb, file)
    }

    /// Grants exclusive physical-map mutation over the exact retained stream.
    /// # Errors
    /// Returns protected/stale stream or reference admission failure.
    pub(crate) fn prepare_stream_relocation(
        &self,
        fcb: NonNull<FileControlBlock>,
        file: ext4_core::FileNodeId,
    ) -> DriverResult<StreamRelocationLease> {
        self.volume
            .file_control_blocks
            .prepare_stream_relocation(fcb, file)
    }

    /// Installs FILE_OBJECT-owned protection while no relocation is active.
    /// # Errors
    /// Returns movement conflict or allocation failure before acquiring protection.
    pub(crate) fn protect_file_clusters(
        &self,
        fcb: NonNull<FileControlBlock>,
        file: KernelFileObject,
    ) -> DriverResult<()> {
        self.volume
            .file_control_blocks
            .protect_file_clusters(fcb, file)
    }

    /// Produces one bounded raw transfer authority from lifecycle, access, and extent state.
    /// # Errors
    ///
    /// Rejects revoked storage, a foreign volume, or insufficient owner or handle authority. Writes
    /// require an ended filesystem session, writable media and a retryable target. Sector-size
    /// conversion can also fail.
    pub(crate) fn authorize_raw_volume_io(
        &self,
        target: RawVolumeTarget,
        kind: RawVolumeOperationKind,
    ) -> DriverResult<RawVolumeIoPermit> {
        self.authorize_storage()?;
        if !self.owns_volume(target.volume()) {
            return Err(DriverError::InvalidDeviceRequest);
        }
        self.volume_control
            .state
            .authorize_raw(target.owner(), kind)?;
        self.raw_volume_bounds(target, kind)
    }

    /// Validates a raw request before any session-close or media effect.
    /// # Errors
    /// Returns lifecycle, retained data access, media policy or geometry failure.
    pub(crate) fn prepare_raw_volume_io(
        &self,
        target: RawVolumeTarget,
        kind: RawVolumeOperationKind,
    ) -> DriverResult<RawVolumeIoPermit> {
        self.authorize_storage()?;
        if !self.owns_volume(target.volume()) {
            return Err(DriverError::InvalidDeviceRequest);
        }
        self.volume_control
            .state
            .prepare_raw(target.owner(), kind)?;
        self.raw_volume_bounds(target, kind)
    }

    /// Selects the required session handoff without granting lower-write permission.
    pub(crate) fn raw_write_requires_close(&self, owner: KernelFileObject) -> bool {
        matches!(self.volume_control.state, MountedVolumeState::Locked { owner: current } if current == owner)
    }

    /// A raw-locked session already completed every filesystem and ownership obligation.
    pub(crate) fn raw_locked_by(&self, owner: KernelFileObject) -> bool {
        matches!(self.volume_control.state, MountedVolumeState::RawLocked { owner: current } if current == owner)
    }

    /// Completes explicit dismount without reusing the journal cursor consumed by a raw write.
    pub(crate) fn dismount_raw_session(&mut self, owner: KernelFileObject) {
        self.volume_control.state = self
            .volume_control
            .state
            .dismount_raw(owner)
            .unwrap_or_else(|| {
                KernelWideInconsistency::mounted_volume_state_corruption().bugcheck()
            });
    }

    /// Reuses immutable geometry and retained handle rights without conflating session authority.
    /// # Errors
    /// Returns data-right, write-policy, uncertain-write or coordinate conversion failure.
    fn raw_volume_bounds(
        &self,
        target: RawVolumeTarget,
        kind: RawVolumeOperationKind,
    ) -> DriverResult<RawVolumeIoPermit> {
        let (access, extent) = target.authority();
        access.require(kind)?;
        if kind == RawVolumeOperationKind::Write {
            self.runtime.authorize_media_write()?;
            target.ensure_write_retryable()?;
        }
        let route = self.storage_route();
        let bound = match extent {
            RawExtentPolicy::FilesystemExtent => self.mounted_profile().filesystem_length(),
            RawExtentPolicy::PartitionExtent => route.filesystem_device_length(),
        };
        Ok(RawVolumeIoPermit {
            bound,
            sector_size: usize::try_from(route.filesystem_sector_size().as_u32())
                .map_err(|_| DriverError::InvalidParameter)?,
        })
    }

    /// Authorizes changing only this direct-volume handle's selected raw bound.
    /// # Errors
    ///
    /// Returns an ownership or lifecycle error when the handle cannot control its raw extent.
    pub(crate) fn authorize_raw_extent_change(&self, owner: KernelFileObject) -> DriverResult<()> {
        self.volume_control.state.authorize_raw_extent_change(owner)
    }

    /// Selects a direct-volume flush without reusing a logically dismounted ext4 epoch.
    /// # Errors
    ///
    /// Returns an ownership, access, lifecycle, or consumed raw-write authority error.
    pub(crate) fn volume_flush_scope(
        &self,
        target: RawVolumeTarget,
    ) -> DriverResult<VolumeFlushScope> {
        if !self.owns_volume(target.volume()) {
            return Err(DriverError::InvalidDeviceRequest);
        }
        let state = self.volume_control.state;
        if state.raw_session() {
            state.authorize_raw(target.owner(), RawVolumeOperationKind::Read)?;
            target
                .authority()
                .0
                .require(RawVolumeOperationKind::Write)?;
            target.ensure_write_retryable()?;
            Ok(VolumeFlushScope::RawDevice(target))
        } else {
            state.authorize_handle(target.owner())?;
            self.authorize_durability()?;
            Ok(VolumeFlushScope::Filesystem)
        }
    }

    /// Requires the mounted journal's authoritative health before promising a durable flush.
    /// # Errors
    ///
    /// Returns the same terminal failure status as future mutation attempts.
    pub(crate) fn authorize_durability(&self) -> DriverResult<()> {
        self.authorize_storage()?;
        self.runtime.authorize_durability()
    }

    /// Checks the unique directory link before traversal or registering a change watch.
    /// # Errors
    /// Returns delete-pending for a directory whose removal has been accepted.
    pub(crate) fn ensure_directory_openable(&self, directory: DirectoryNodeId) -> DriverResult<()> {
        self.volume
            .file_control_blocks
            .ensure_location_openable(NodeId::Directory(directory), None)
    }
    /// Checks an exact selected link without restricting the inode's other hard links.
    /// # Errors
    /// Returns delete-pending only for the selected namespace identity.
    pub(crate) fn ensure_location_openable(
        &self,
        node: NodeId,
        location: &OpenedLocation,
    ) -> DriverResult<()> {
        self.volume
            .file_control_blocks
            .ensure_location_openable(node, Some(location))
    }
    /// Sizes published by the node's live stream, which every handle of the node reports.
    /// # Errors
    /// Returns delete-pending for an unlinked stream or a failed native size observation.
    pub(crate) fn resident_stream_sizes(
        &self,
        node: NodeId,
    ) -> DriverResult<Option<crate::kernel::stream::StreamSizes>> {
        self.volume.file_control_blocks.resident_stream_sizes(node)
    }
    /// Ends cached appends to the node's live stream and observes the bytes that they added
    /// since the published epoch.
    /// # Errors
    /// Returns a failed native size observation.
    pub(crate) fn stop_cached_appends(
        &self,
        node: NodeId,
    ) -> DriverResult<Option<crate::request::file_info::AppendedData>> {
        self.volume.file_control_blocks.stop_cached_appends(node)
    }
    /// Whether another active inode handle prevents reclaiming its final link.
    pub(crate) fn has_active_inode_handles(&self, fcb: NonNull<FileControlBlock>) -> bool {
        self.volume.file_control_blocks.stream_open_count(fcb) != 0
    }
    /// Claims another inactive namespace link while this cleanup retains the inode stream.
    pub(crate) fn claim_file_delete(
        &self,
        fcb: NonNull<FileControlBlock>,
    ) -> FileCleanupDisposition {
        self.volume.file_control_blocks.claim_file_delete(fcb)
    }
    /// Defers one claimed deletion until the remaining inode handles have cleaned up.
    pub(crate) fn defer_file_delete(
        &self,
        fcb: NonNull<FileControlBlock>,
        target: NonNull<FileDeleteTarget>,
    ) {
        self.volume
            .file_control_blocks
            .defer_cleanup_delete(fcb, target);
    }

    /// Snapshots every namespace link through which a handle is still active.
    /// # Errors
    /// Propagates link-count overflow or failure to append an entry to the ledger snapshot.
    pub(crate) fn open_namespace_links(&self) -> DriverResult<DriverVec<OpenNamespaceLink>> {
        self.volume.file_control_blocks.open_namespace_links()
    }

    /// Copies the link names through which unclosed handles reached one inode.
    /// # Errors
    /// Returns name or list allocation failure.
    pub(crate) fn retained_link_names(
        &self,
        node: NodeId,
    ) -> DriverResult<DriverVec<OpenedLocation>> {
        self.volume.file_control_blocks.retained_link_names(node)
    }

    /// Classifies the admitted handles of an inode that a namespace change would orphan or move.
    pub(crate) fn node_handle_occupancy(&self, node: NodeId) -> NodeHandleOccupancy {
        self.volume.file_control_blocks.node_handle_occupancy(node)
    }

    /// Returns the generation that advances whenever a releasing handle removes its share claim.
    pub(crate) fn handle_release_generation(&self) -> HandleReleaseGeneration {
        self.volume.file_control_blocks.handle_release_generation()
    }

    /// Classifies the unclosed handles that hold one directory entry of `node`.
    pub(crate) fn link_handle_use(&self, node: NodeId, location: &OpenedLocation) -> LinkHandleUse {
        self.volume
            .file_control_blocks
            .link_handle_use(node, location)
    }

    /// Pins a tracked entry whose replacement leaves the inode with another hard link. Returns
    /// `None` when no retained handle selected the entry.
    /// # Errors
    /// Rejects a pending deletion of the entry or an unavailable stream pin.
    pub(crate) fn prepare_link_replacement(
        &self,
        node: NodeId,
        location: &OpenedLocation,
    ) -> DriverResult<Option<PreparedFileReplacement>> {
        self.volume
            .file_control_blocks
            .prepare_link_replacement(node, location)
    }

    /// Pins the displaced stream before creating an orphan obligation.
    /// # Errors
    /// Rejects a closing volume, stale identity, conflicting share or unavailable stream pin.
    pub(crate) fn prepare_file_replacement(
        &self,
        origin: &ext4_core::RetainedLinkIdentity,
        location: &OpenedLocation,
    ) -> DriverResult<Option<PreparedFileReplacement>> {
        self.authorize_durability()?;
        if self.volume_control.state != MountedVolumeState::Mounted {
            return Err(DriverError::DeviceBusy);
        }
        self.volume
            .file_control_blocks
            .prepare_file_replacement(origin, location)
    }

    /// Prepares an opened destination link's spelling change during hard-link replacement.
    /// # Errors
    /// Returns reference exhaustion before any namespace write.
    pub(crate) fn prepare_link_rename(
        &self,
        node: NodeId,
        source: &OpenedLocation,
        destination: OpenedLocation,
    ) -> DriverResult<Option<PreparedLinkRename>> {
        self.volume
            .file_control_blocks
            .prepare_link_rename(node, source, destination)
    }

    /// Publishes successful removal of the exact claimed link deletion target.
    pub(crate) fn complete_file_delete(
        &mut self,
        fcb: NonNull<FileControlBlock>,
        target: NonNull<FileDeleteTarget>,
    ) {
        self.volume.file_control_blocks.complete_delete(fcb, target);
    }

    /// Arms the selected link while the issuing SET_INFORMATION still excludes new oplock grants.
    /// # Errors
    /// Rejects a grant barrier for another volume or node, an unsupported stream/cohort, or a
    /// conflicting disposition before making the selected link delete-pending.
    #[expect(
        unsafe_code,
        reason = "the disposition request pins the exact acquiring FCB"
    )]
    pub(crate) fn arm_retained_delete(
        &mut self,
        fcb: NonNull<FileControlBlock>,
        pending: PendingFileDeletion,
        exclusion: &OplockMutationLease,
    ) -> DriverResult<()> {
        let origin = pending
            .target_ref()
            .retained_origin()
            .ok_or(DriverError::InternalInvariantViolation)?;
        // SAFETY: The exact disposition request or its host fixture holds this FCB through arming.
        let stream = unsafe { fcb.as_ref() };
        self.require_retained_cleanup(stream, origin)?;
        if !exclusion.covers_stream(&self.volume.file_control_blocks, stream.node()) {
            return Err(DriverError::InternalInvariantViolation);
        }
        self.volume
            .file_control_blocks
            .arm_retained_delete(fcb, pending)
    }

    /// Publishes a validated ordinary delete-pending target into one live FCB.
    pub(crate) fn set_file_delete_pending(
        &mut self,
        fcb: NonNull<FileControlBlock>,
        pending: PendingFileDeletion,
    ) {
        self.volume
            .file_control_blocks
            .set_delete_pending(fcb, pending);
    }

    /// Withdraws existing watches after accepting a directory SetInformation disposition.
    /// No FCB ledger resource is held when the native completion can reenter the driver.
    pub(crate) fn directory_disposition_accepted(&self, directory: DirectoryNodeId) {
        self.volume
            .directory_change_notifier
            .directory_delete_pending(directory);
    }

    /// Reports one committed namespace mutation through the mounted VCB notifier.
    pub(crate) fn report_directory_change(&self, change: DirectoryChange) {
        self.volume.report_directory_change(change);
    }

    /// Immutable mounted profile required to construct core operation state machines.
    pub(crate) fn mounted_profile(&self) -> &MountedProfile {
        self.runtime.profile()
    }

    /// Pins the final drained journal cursor under the host's terminal durability barrier.
    pub(crate) fn start_clean_close(
        &self,
        close: alloc::boxed::Box<ext4_core::CleanCloseOperation>,
        now: ext4_core::Ext4Timestamp,
    ) -> ext4_core::CleanCloseTransition {
        if self.volume.file_control_blocks.has_retained_owners() {
            // Reservations can have been admitted before the close barrier. Do not write a
            // clean marker until the actor has consumed every retained orphan obligation.
            return ext4_core::CleanCloseTransition::Complete(Err(
                ext4_core::Error::ClusterReferenceConflict,
            ));
        }
        close.start(self.runtime.coordinator(), now)
    }

    /// Validated lower-device route for one core storage request.
    pub(crate) fn storage_route(&self) -> MountedStorageRoute {
        self.runtime.storage()
    }

    /// Retains the mounted algorithms across operation suspension.
    /// # Errors
    ///
    /// Returns a resource failure if the provider reference count is exhausted.
    pub(crate) fn new_crypto_operation(&self) -> DriverResult<CngOperation> {
        self.runtime.crypto().try_new_operation()
    }

    /// Acquires one immutable committed epoch lease.
    /// # Errors
    ///
    /// Propagates storage, ownership and read-reliability failures or exhaustion of the current
    /// epoch's shared-reference count.
    pub(crate) fn acquire_epoch(&mut self) -> DriverResult<EpochLease> {
        self.authorize_storage()?;
        self.runtime.acquire_epoch()
    }

    /// Admits current metadata and committed dependency versions for one synchronous read pass.
    /// # Errors
    /// Returns storage removal or a mismatched coordinator publication before read interpretation.
    pub(crate) fn committed_read<'state>(
        &'state self,
        cache: &'state mut ext4_core::MetadataCache,
    ) -> DriverResult<ext4_core::CommittedReadContext<'state>> {
        self.authorize_storage()?;
        self.runtime.committed_read(cache)
    }

    /// Keeps the coordinator borrowed until the read-only preparation pass returns.
    /// # Errors
    /// Rejects revoked storage and stale, foreign or writable epochs.
    pub(crate) fn committed_open_context<'cache>(
        &'cache self,
        cache: ext4_core::MetadataCacheAccess<'cache>,
    ) -> DriverResult<ext4_core::CommittedOpenContext<'cache>> {
        self.authorize_storage()?;
        self.runtime.committed_open_context(cache)
    }

    /// Admits a staging snapshot while retaining independent native per-handle preparation.
    /// # Errors
    /// Returns storage removal, media revocation or a stale/foreign snapshot before staging.
    pub(crate) fn mutation_context<'cache>(
        &self,
        cache: ext4_core::MetadataCacheAccess<'cache>,
    ) -> DriverResult<ext4_core::MutationResolveContext<'cache, '_>> {
        self.authorize_storage()?;
        self.runtime.mutation_context(cache)
    }

    /// Observes current checkpointed discard admission without granting it.
    /// # Errors
    /// Returns storage removal, revoked ownership or write-policy failure.
    pub(crate) fn trim_ready(&self) -> DriverResult<bool> {
        self.authorize_storage()?;
        self.runtime.trim_ready()
    }
    /// Admits only a current free-space selection; no global allocation or journal authority escapes.
    /// # Errors
    /// Returns media removal, revocation, stale metadata or pre-effect allocation failure.
    pub(crate) fn reserve_trim(
        &mut self,
        selection: ext4_core::TrimSelection,
    ) -> DriverResult<ext4_core::TrimAdmission> {
        self.authorize_storage()?;
        self.runtime.reserve_trim(selection)
    }
    /// Returns a unique ended lower request even after independent media authority was revoked.
    /// # Errors
    /// A foreign completion retains both owners and changes no allocation exclusion.
    pub(crate) fn complete_trim(
        &mut self,
        pending: ext4_core::PendingTrim,
        completion: ext4_core::TrimCompletion,
    ) -> Result<ext4_core::TrimBatchResult, ext4_core::TrimCompletionMismatch> {
        self.runtime.complete_trim(pending, completion)
    }

    /// Observes quiescent work only in a healthy, ordinary mounted admission phase.
    /// Snapshot preparation that wins first can carry the already durable orphan without edits.
    pub(crate) fn retained_reclaim_ready(&self) -> bool {
        self.volume.file_control_blocks.retained_reclaim_ready()
            && self.storage_access().snapshot_phase()
                == crate::kernel::stream::storage::SnapshotPhase::Open
            && self.storage_access().authorize_create().is_ok()
            && self.retained_reclaim_may_prepare()
    }

    /// Allows already admitted pre-effect work to drain through a snapshot, not to start another
    /// reclaim while shutdown prepares close or after loss of the mounted durability authority.
    pub(crate) fn retained_reclaim_may_prepare(&self) -> bool {
        self.volume_control.state == MountedVolumeState::Mounted
            && self.authorize_durability().is_ok()
    }

    /// Surrenders one exact Ready owner after the reactor reserves capacity, ticket, and activity.
    /// # Errors
    /// Returns removed storage or stale runtime authority without making any new disk effect.
    /// Once dispatched, an unsuccessful conversion keeps the inode fenced until session replay.
    pub(crate) fn take_retained_reclaim(&self) -> DriverResult<ext4_core::RetainedNodeReclaim> {
        self.authorize_storage()?;
        let owner = self
            .volume
            .file_control_blocks
            .take_ready_retained()
            .ok_or(DriverError::InternalInvariantViolation)?;
        owner.dispatch(self.runtime.coordinator())
    }

    /// Only a published tail removal is eligible for another dispatch.
    pub(crate) fn resume_retained_reclaim(&self, next: ext4_core::RetainedNodeReclaim) {
        self.volume.file_control_blocks.resume_reclaim(next);
    }

    /// Orders a conflicting handle read with the writers of this file only.
    /// # Errors
    /// Propagates loss of volume access, ticket exhaustion and claim allocation failure.
    pub(crate) fn read_retry_intent(
        &mut self,
        file: ext4_core::FileNodeId,
    ) -> DriverResult<crate::irp::reactor::IntentRequest> {
        self.authorize_storage()?;
        Ok(crate::irp::reactor::IntentRequest::read_retry(
            self.runtime.read_retry_ticket()?,
            file,
        )?)
    }

    /// Allocates one mutation ticket and active-mutation lifetime lease.
    /// # Errors
    ///
    /// Returns an error when mutation is no longer authorized or bounded accounting overflows.
    pub(crate) fn admit_mutation(&mut self) -> DriverResult<(u64, MutationActivityLease)> {
        self.authorize_storage()?;
        self.storage_access().authorize_paging()?;
        self.runtime.admit_mutation()
    }

    /// Admits a non-staging open with the usual storage and close-drain lifetime.
    /// # Errors
    /// Rejects storage exclusion, invalid media policy or operation-accounting failure.
    pub(crate) fn admit_read_only_open(&mut self) -> DriverResult<(u64, MutationActivityLease)> {
        self.authorize_storage()?;
        self.storage_access().authorize_paging()?;
        self.runtime.admit_read_only_open()
    }

    /// Admits mount-local key publication while retaining volume-close drain ownership.
    /// # Errors
    /// Returns storage lifecycle or operation-accounting failure without granting media writes.
    pub(crate) fn admit_key_change(&mut self) -> DriverResult<(u64, MutationActivityLease)> {
        self.authorize_storage()?;
        self.storage_access().authorize_paging()?;
        self.runtime.admit_key_change()
    }

    /// Resolves one ephemeral core pass against the current mutation coordinator snapshot.
    /// # Errors
    ///
    /// Returns a core mutation error when the pass cannot resolve against the current snapshot.
    pub(crate) fn resolve_mutation(
        &self,
        pass: MutationResolvePass<'_, '_, '_>,
        ticket: u64,
    ) -> Result<ext4_core::MutationResolution, ext4_core::Error> {
        pass.resolve(ticket, self.runtime.coordinator())
    }

    /// Resolves a validated key insertion against the current mounted key snapshot.
    /// # Errors
    /// Propagates storage, ownership and mutation admission failures. A stale epoch, duplicate
    /// identifier or allocation failure prevents the proposed key snapshot from being prepared.
    pub(crate) fn resolve_key_addition(
        &self,
        ticket: u64,
        key: ext4_core::FscryptMasterKey,
    ) -> DriverResult<ext4_core::ResolvedKeyChange> {
        self.authorize_storage()?;
        self.runtime.resolve_key_addition(ticket, key)
    }

    /// Resolves a key removal while its native namespace exclusion remains held.
    /// # Errors
    /// Propagates storage, ownership, mutation admission and snapshot failures. An already absent
    /// identifier is not itself a removal error.
    pub(crate) fn resolve_key_removal(
        &self,
        ticket: u64,
        identifier: FscryptKeyIdentifier,
    ) -> DriverResult<ext4_core::ResolvedKeyChange> {
        self.authorize_storage()?;
        self.runtime.resolve_key_removal(ticket, identifier)
    }

    /// Revalidates the key snapshot after the scheduler acquired its exclusive intent.
    /// # Errors
    /// Rejects a mismatched intent or ticket, or a key set changed since resolution.
    pub(crate) fn reserve_key_change(
        &self,
        change: ext4_core::ResolvedKeyChange,
        intent: MutationLease,
    ) -> DriverResult<ext4_core::ReservedKeyChange> {
        Ok(change.reserve(intent, self.runtime.coordinator())?)
    }

    /// Makes one mount-local key change visible while its exclusive intent is held.
    /// # Errors
    /// Rejects removed storage, lost ownership, an unreliable volume, a changed key set or
    /// exhausted memory without changing the visible keys.
    pub(crate) fn publish_keys(
        &mut self,
        change: ext4_core::ReservedKeyChange,
        slot: EpochPublicationSlot,
    ) -> DriverResult<()> {
        self.authorize_storage()?;
        self.runtime.publish_keys(change, slot)
    }

    /// Revalidates one resolved mutation under its granted resource intent.
    /// # Errors
    ///
    /// Returns a core mutation error when revalidation no longer matches the granted intent.
    pub(crate) fn reserve_mutation(
        &self,
        resolved: ResolvedMutation,
        intent: MutationLease,
    ) -> Result<ReservedMutation, ext4_core::Error> {
        resolved.reserve(intent, self.runtime.coordinator())
    }

    /// Prepares the ordered data writes of a mutation whose stream guards are held.
    /// # Errors
    /// Rejects removed storage, lost ownership, an unreliable volume, a superseded plan, a
    /// foreign retained receiver or exhausted memory before the first write.
    pub(crate) fn prepare_mutation_writes(
        &mut self,
        reserved: ReservedMutation,
        streams: &PreparedStreamPublication,
    ) -> DriverResult<ext4_core::WriteAdmission> {
        self.authorize_storage()?;
        self.runtime
            .prepare_mutation_writes(reserved, streams.retained_origin())
    }

    /// Ends data writes whose mutation will not be accepted. Every write must have returned.
    pub(crate) fn abandon_writes(&mut self, lease: ext4_core::DataWriteLease) {
        self.runtime.abandon_writes(lease);
    }

    /// Reserves storage for one future epoch before the first effect that needs it.
    /// # Errors
    /// Ownership, mutation admission and allocation must succeed before a slot is returned.
    pub(crate) fn reserve_epoch_publication(&self) -> DriverResult<EpochPublicationSlot> {
        self.runtime.reserve_epoch_publication()
    }

    /// Issues the session-bound intent after the reactor scheduler acquired the resource set.
    pub(crate) fn grant_intent(&mut self, ticket: u64) -> MutationLease {
        self.runtime.grant_intent(ticket)
    }

    /// Whether some free clusters become reusable only after a checkpoint.
    pub(crate) fn has_pending_releases(&self) -> bool {
        self.runtime.current_epoch().has_pending_releases()
    }

    /// Whether accepted changes already got as far as a caller asked for.
    pub(crate) fn has_reached(&self, goal: ext4_core::JournalGoal) -> bool {
        self.runtime.has_reached(goal)
    }

    /// Whether no accepted change can still move towards storage.
    pub(crate) fn journal_settled(&self) -> bool {
        self.runtime.journal_settled()
    }

    /// Chooses what the idle journal writer has to work towards now. `draining` requests a
    /// checkpoint of everything because the volume is about to stop.
    pub(crate) fn next_journal_goal(
        &mut self,
        waits: impl Iterator<Item = ext4_core::JournalGoal>,
        draining: bool,
    ) -> Option<ext4_core::JournalGoal> {
        self.runtime.next_journal_goal(waits, draining)
    }

    /// Takes the journal lane for the next step towards a goal.
    /// # Errors
    /// Exhausted memory leaves the lane available. Removed storage, lost ownership and every
    /// other failure do not permit another step.
    pub(crate) fn advance_journal(
        &mut self,
        goal: ext4_core::JournalGoal,
    ) -> DriverResult<ext4_core::JournalWork> {
        self.authorize_storage()?;
        self.runtime.advance_journal(goal)
    }

    /// Pauses the journal writer after memory was exhausted.
    pub(crate) fn defer_journal(&mut self) {
        self.runtime.defer_journal();
    }

    /// Milliseconds until the idle journal writer has to choose a step again.
    #[cfg(not(test))]
    pub(crate) fn journal_wait(&self) -> Option<u64> {
        self.runtime.journal_wait()
    }

    /// Lets waiting callers rely on a durable commit record. The transaction can no longer be
    /// withdrawn, so nothing here may allocate.
    /// # Errors
    /// Returns lost ownership; recovery still finds the transaction.
    #[inline(never)]
    pub(crate) fn publish_commit(
        &mut self,
        transaction: ext4_core::CommittedTransaction,
    ) -> DriverResult<()> {
        self.runtime.publish_commit(transaction)
    }

    /// Observes the next due MMP action or its completion watchdog deadline.
    #[cfg(not(test))]
    pub(crate) fn mmp_wakeup(&self) -> Option<ext4_core::MmpDeadline> {
        self.runtime.mmp_wakeup()
    }
    /// Transfers only a due renewal or a filesystem-close-authorized record release.
    /// # Errors
    /// Revokes the session if no continuous acknowledgement remains.
    #[cfg(not(test))]
    pub(crate) fn start_mmp_action(&mut self) -> DriverResult<Option<ext4_core::MmpOperation>> {
        self.runtime.start_mmp_action()
    }
    /// Accepts an exact child postcondition before publishing a successor deadline.
    /// # Errors
    /// Returns lost ownership for stale, foreign or revoked completions.
    pub(crate) fn complete_mmp_action(
        &mut self,
        completion: ext4_core::MmpCompletion,
    ) -> DriverResult<()> {
        self.runtime.complete_mmp_action(completion)
    }
    /// Transfers completed filesystem durability to the independent ownership-release protocol.
    /// # Errors
    /// Returns a retired ownership chain or a duplicate close request.
    pub(crate) fn request_mmp_close(
        &mut self,
        durability: ext4_core::CleanCloseDurability,
    ) -> DriverResult<()> {
        self.runtime.request_mmp_close(durability)
    }
    /// Checks whether ownership release has finished without restoring journal or mutation
    /// authority. `Ok(false)` leaves the close waiting.
    /// # Errors
    /// Rejects unavailable storage before querying the ownership state. Otherwise returns the
    /// first terminal ownership failure rather than waiting indefinitely.
    pub(crate) fn mmp_close_ready(&self) -> DriverResult<bool> {
        self.authorize_storage()?;
        self.runtime.mmp_close_ready()
    }
    /// Transfers journal sharing after combined filesystem and ownership durability.
    /// # Errors
    /// Rejects a premature or repeated acknowledgment.
    pub(crate) fn finish_mmp_close(
        &mut self,
    ) -> DriverResult<Option<crate::kernel::storage::ExternalJournalExclusion>> {
        self.runtime.finish_mmp_close()
    }
    /// Irreversibly retires the session while retaining all outstanding completion owners.
    pub(crate) fn fail_mmp(&mut self, reason: ext4_core::Error) {
        self.runtime.fail_mmp(reason);
    }

    /// Observes physical session work without requiring clean journal state or live ownership.
    pub(crate) fn session_work_drained(&self) -> bool {
        self.runtime.session_work_drained()
    }

    /// Revokes an unclean session without writing recovery or MMP clean markers.
    pub(crate) fn abandon_session(&mut self) {
        self.runtime.abandon_session();
    }

    /// Transfers journal sharing only after an abandoned session's physical work drained.
    pub(crate) fn finish_abandoned_session(
        &mut self,
    ) -> Option<crate::kernel::storage::ExternalJournalExclusion> {
        self.runtime.finish_abandoned_session()
    }

    /// Projects direct access and remount exclusion from the terminal session state.
    ///
    /// Must follow publication or failure of a session-end transition on still-authorized storage.
    fn session_end_routing(&self) -> SessionEndRouting {
        match self.volume_control.state {
            MountedVolumeState::Dismounted {
                access: DismountedAccess::DismountOwner(_) | DismountedAccess::Locked(_),
            }
            | MountedVolumeState::RawLocked { .. } => SessionEndRouting::DirectAccess,
            MountedVolumeState::CloseFailed {
                lock_owner: Some(_),
                ..
            } => SessionEndRouting::Retain,
            MountedVolumeState::Dismounted {
                access: DismountedAccess::Released,
            }
            | MountedVolumeState::CloseFailed {
                lock_owner: None, ..
            } => SessionEndRouting::Remount,
            _ => KernelWideInconsistency::mounted_volume_state_corruption().bugcheck(),
        }
    }

    /// Whether an admitted mutation is neither accepted nor abandoned.
    pub(crate) fn has_active_mutations(&self) -> bool {
        self.runtime.has_active_mutations()
    }

    /// Whether no mutation, accepted change, journal step or discard is outstanding.
    pub(crate) fn publication_is_idle(&self) -> bool {
        self.runtime.publication_is_idle()
    }

    /// Accepts a mutation and publishes its epoch, names and native stream projection in one
    /// actor turn. A full transaction leaves all of them unchanged.
    /// # Errors
    /// Every error leaves the current epoch in place while the caller still holds its native
    /// guards. Once the epoch is visible, incomplete stream projection is part of the returned
    /// outcome instead.
    pub(crate) fn accept_mutation(
        &mut self,
        mutation: ext4_core::WrittenMutation,
        lease: ext4_core::DataWriteLease,
        slot: EpochPublicationSlot,
        streams: &mut PreparedStreamPublication,
        names: crate::namespace::NameChange<'_>,
    ) -> DriverResult<MutationAcceptance> {
        if let Err(error) = self.authorize_storage() {
            self.runtime.abandon_writes(lease);
            return Err(error);
        }
        Ok(match self.runtime.accept_mutation(mutation, lease)? {
            ext4_core::Acceptance::Accepted(accepted) => {
                MutationAcceptance::Accepted(self.publish_accepted(accepted, slot, streams, names))
            }
            ext4_core::Acceptance::Full { mutation, lease } => MutationAcceptance::Full {
                mutation,
                lease,
                slot,
            },
        })
    }

    /// Shows one accepted mutation to every observer. The running transaction already holds it,
    /// so nothing here may allocate: a failure could no longer be reported as a refused change.
    #[inline(never)]
    fn publish_accepted(
        &mut self,
        accepted: ext4_core::AcceptedMutation,
        slot: EpochPublicationSlot,
        streams: &mut PreparedStreamPublication,
        names: crate::namespace::NameChange<'_>,
    ) -> StreamProjectionOutcome {
        self.runtime.publish_accepted(slot, accepted.epoch);
        match (accepted.retained, streams.take_retained_recipient()) {
            (Some(owner), Some(recipient)) => recipient.install(owner),
            (None, None) => {}
            // Preparation has already compared the receiver with the emitted ownership.
            (Some(_), None) | (None, Some(_)) => {
                KernelWideInconsistency::mounted_volume_state_corruption().bugcheck()
            }
        }
        self.runtime.names.publish(names);
        let epoch = self.current_epoch_sequence();
        self.volume
            .file_control_blocks
            .publish_stream_metadata(streams, epoch)
    }

    /// Installs the epoch of a finished checkpoint. Exhausted memory returns the checkpoint for
    /// another attempt.
    /// # Errors
    /// Returns lost ownership without retiring any logged image.
    pub(crate) fn publish_checkpoint(
        &mut self,
        checkpoint: CheckpointPublication,
    ) -> DriverResult<Option<CheckpointPublication>> {
        self.runtime.publish_checkpoint(checkpoint)
    }

    /// Refuses new mutations after an orphan inode could not be reclaimed.
    pub(crate) fn record_abandoned_reclaim(&mut self) {
        self.runtime.record_abandoned_reclaim();
    }

    /// Records a confirmed durable abort as a read-only transition.
    pub(crate) fn record_durable_abort(&mut self) {
        self.runtime.record_durable_abort();
    }

    /// Records an unknown write or flush outcome requiring replay.
    pub(crate) fn record_durability_unknown(&mut self) {
        self.runtime.record_durability_unknown();
    }

    /// Records that committed reads can no longer be trusted.
    pub(crate) fn record_read_unreliable(&mut self) {
        self.runtime.record_read_unreliable();
    }

    /// Records an exact post-acceptance Cc/MM publication failure and its aggregate stream progress.
    pub(crate) fn record_publication_failure(
        &mut self,
        status: wdk_sys::NTSTATUS,
        published_streams: usize,
        unexamined_updates: usize,
    ) {
        self.runtime
            .record_publication_failure(status, published_streams, unexamined_updates);
    }

    /// Records an exact Cache Manager dirty-page writeback failure.
    pub(crate) fn record_cache_writeback_failure(&mut self, status: wdk_sys::NTSTATUS) {
        self.runtime.record_cache_writeback_failure(status);
    }

    /// Current committed volume identity.
    pub(crate) fn volume_identity(&self) -> VolumeIdentity {
        self.runtime.identity()
    }

    /// Current committed allocation geometry.
    pub(crate) fn volume_geometry(&self) -> VolumeGeometry {
        self.runtime.current_epoch().geometry()
    }

    /// Persistent check requirement from the exact currently published superblock authority.
    pub(crate) fn volume_requires_check(&self) -> bool {
        self.runtime.current_epoch().requires_check()
    }

    /// Returns the committed epoch that owns non-suspending metadata observations.
    pub(crate) fn current_epoch_sequence(&self) -> ext4_core::EpochSequence {
        self.runtime.current_epoch().sequence()
    }

    /// Checks whether resolve still observes the epoch paired with the current coordinator.
    ///
    /// Mutations must not pair old inode/allocation observations with newer resource versions, and
    /// creates can attach a FILE_OBJECT without mutation intents. Every non-suspending resolve
    /// pass therefore runs against the current epoch.
    pub(crate) fn is_current_epoch(&self, epoch: &EpochLease) -> bool {
        epoch.epoch().sequence() == self.runtime.current_epoch().sequence()
    }

    /// Current committed fscrypt key presence.
    pub(crate) fn fscrypt_key_presence(
        &self,
        identifier: FscryptKeyIdentifier,
    ) -> FscryptKeyPresence {
        self.runtime.fscrypt_key_presence(identifier)
    }

    /// Stages a missing child in the current ephemeral mutation resolve pass.
    /// # Errors
    ///
    /// Returns an error when the parent cannot be loaded or child creation cannot be staged.
    pub(crate) fn begin_child_creation(
        &self,
        transaction: &mut MutationResolvePass<'_, '_, '_>,
        parent: DirectoryNodeId,
        name: &Ext4Name,
        target: ChildCreationTarget,
    ) -> DriverResult<PendingChildCreation> {
        let owner = MountedVolumeRef::new(NonNull::from(self.volume));
        let file_control_blocks = &self.volume.file_control_blocks;
        let parent = transaction.directory(parent)?;
        let node = match target {
            ChildCreationTarget::File(metadata) => {
                NodeId::File(transaction.create_file(parent, name, metadata)?.id())
            }
            ChildCreationTarget::Directory(metadata) => {
                NodeId::Directory(transaction.create_directory(parent, name, metadata)?.id())
            }
        };
        Ok(PendingChildCreation {
            file_control_blocks: NonNull::from(file_control_blocks),
            volume: owner,
            node,
        })
    }
}

impl VolumeControlBlock {
    /// Binds the volume stream header after the VCB has been pinned at its final heap address.
    /// # Errors
    ///
    /// Returns an invariant error if mount publication attempts to bind this VCB more than once.
    #[expect(
        unsafe_code,
        reason = "Pin and private construction establish the native VCB owner lifetime"
    )]
    pub(super) fn bind_stream_owner(
        self: Pin<&Self>,
        control_device: KernelDevice,
    ) -> DriverResult<()> {
        let vcb = self.get_ref();
        unsafe {
            // SAFETY: `PhantomPinned` prevents safe relocation and the stream is destroyed before
            // the enclosing pinned VCB allocation is released.
            vcb.stream_context
                .bind_volume_owner(NonNull::from(vcb), control_device)
        }
    }

    /// Returns the advanced-header address published through direct volume FILE_OBJECTs.
    pub(crate) fn stream_header(&self) -> NonNull<c_void> {
        self.stream_context.header()
    }

    /// Returns the direct-volume stream's shared section-object set.
    /// # Errors
    ///
    /// Returns an invariant error if the volume's native header is malformed.
    pub(crate) fn stream_section_objects(
        &self,
    ) -> DriverResult<NonNull<wdk_sys::SECTION_OBJECT_POINTERS>> {
        self.stream_context.section_objects()
    }

    /// Initializes the volume-wide FsRtl notification state after this VCB reaches stable storage.
    /// # Errors
    ///
    /// Returns an error when FsRtl cannot allocate the notifier synchronization state.
    pub(super) fn initialize_directory_change_notifier(&mut self) -> DriverResult<()> {
        self.directory_change_notifier.initialize()
    }

    /// Returns the volume-wide directory notification state.
    pub(crate) const fn directory_change_notifier(&self) -> &DirectoryChangeNotifier {
        &self.directory_change_notifier
    }

    /// Reports one committed namespace name change to pending directory watchers.
    pub(crate) fn report_directory_change(&self, mut change: DirectoryChange) {
        if let Some(removal) = change.tunnel.take() {
            self.name_tunnel.removed(*removal);
        }
        self.directory_change_notifier.report(change);
    }
}

#[derive(Debug)]
/// Missing-child node kind selected before an ext4 namespace create transaction starts.
pub(crate) enum ChildCreationTarget {
    /// Create a regular file with prebuilt metadata.
    File(NewFileMetadata),
    /// Create a directory with prebuilt metadata.
    Directory(NewDirectoryMetadata),
}

/// Driver publication values prepared for a child staged in an ephemeral mutation pass.
#[derive(Debug)]
pub(crate) struct PendingChildCreation {
    /// Stable synchronized FCB ledger owned by the mounted VCB.
    file_control_blocks: NonNull<FileControlBlockLedger>,
    /// VCB that owns any FCB opened for the staged node.
    volume: MountedVolumeRef,
    /// Node identity allocated by the staged transaction.
    node: NodeId,
}

impl PendingChildCreation {
    /// Returns the node identity allocated by the staged create transaction.
    pub(crate) const fn node(&self) -> NodeId {
        self.node
    }

    /// Opens the staged node's FCB and records its share claim atomically.
    /// # Errors
    ///
    /// A node mismatch or a preexisting ledger entry violates staged-node identity. Building
    /// and inserting the FCB or recording its first share claim can also fail.
    #[expect(
        unsafe_code,
        reason = "opening reaches the mounted VCB and its FCB ledger through raw pointers that admitted operations keep live"
    )]
    pub(crate) fn open_file_control_block(
        &self,
        claim: ShareClaim<'_>,
        stream_metadata: StagedNodeStreamMetadata,
    ) -> DriverResult<NewFileControlBlockAdmission> {
        if stream_metadata.node() != self.node {
            return Err(DriverError::InternalInvariantViolation);
        }
        unsafe {
            // SAFETY: The mounted VCB outlives all admitted operations and FILE_OBJECT contexts.
            self.file_control_blocks.as_ref()
        }
        .open_new(
            self.volume.as_non_null(),
            stream_metadata,
            self.volume.trace(),
            claim,
        )
    }

    /// Sets or replaces one xattr on the staged child in this create transaction.
    /// # Errors
    ///
    /// Rejects an unreadable child, a kind mismatch or a disallowed metadata change. Checking
    /// and storing the attributes can fail, as can updating permissions and accounting.
    pub(crate) fn set_xattr(
        &mut self,
        transaction: &mut MutationResolvePass<'_, '_, '_>,
        name: XattrName,
        value: XattrValue,
    ) -> DriverResult<()> {
        let node = transaction.node(self.node)?;
        transaction.set_xattr(node, name, value)?;
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod query_removal_tests {
    use super::{DriverError, MountedVolumeState, VolumeControlPlane};

    #[test]
    fn query_removal_requires_an_unlocked_volume_without_direct_file_objects() {
        let mut control = VolumeControlPlane::mounted();
        assert_eq!(control.authorize_query_removal(), Ok(()));
        control.volume_file_objects = 1;
        assert_eq!(
            control.authorize_query_removal(),
            Err(DriverError::DeviceBusy)
        );
        control.volume_file_objects = 0;
        control.state = MountedVolumeState::ShutdownComplete { lock_owner: None };
        assert_eq!(
            control.authorize_query_removal(),
            Err(DriverError::DeviceBusy)
        );
    }
}

#[cfg(test)]
mod retained_host;
#[cfg(test)]
pub(crate) use retained_host::{
    closed_volume_handle, require_writeback_after_replacement, with_released_clusters,
};
