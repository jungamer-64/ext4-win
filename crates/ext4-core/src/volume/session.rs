//! Mounted metadata epochs, resource versions, and serialized publication.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::block_group::ClusterReferenceIndex;
use super::node::{DirectoryNodeId, NodeId};
use super::ordered_tail::OrderedTail;
use super::pending_home::{PendingHomeOverlay, PendingHomes};
use crate::disk::block::{BlockAddress, BlockSize, ByteOffset, DeviceLength};
use crate::disk::storage::{StorageReadOverlay, StorageTarget};
use crate::disk_format::inode::InodeId;
use crate::disk_format::journal::{Checkpointed, Journal};
use crate::disk_format::superblock::{
    BlockGroupId, Ext4VolumeLabel, FilesystemUuid, FreeClusterCount, Superblock,
};
use crate::memory::{self, FallibleVec};
use crate::protection::fscrypt::{FscryptKeyIdentifier, FscryptKeyPresence, FscryptKeySet};
use crate::{Error, Result};

mod grant;
pub use grant::{CheckpointLease, CommitAcquisition, CommitLease, MutationLease, VisibilityLease};

/// Process-local origin of one mount attempt, independent of UUIDs and allocation lifetimes.
/// Copying this identity grants no access to mounted state and performs no allocation or counting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct MountIdentity(usize);

/// Sole issuer for all mount attempts in this loaded core image. Issued values are never recycled.
static MOUNT_IDENTITIES: MountIdentitySequence = MountIdentitySequence(AtomicUsize::new(0));

/// Monotonic identity issuance; `usize::MAX` permanently seals the exhausted sequence.
#[derive(Debug)]
struct MountIdentitySequence(AtomicUsize);

impl MountIdentitySequence {
    /// Reserves one distinct origin without publishing or retaining any mounted resource.
    /// # Errors
    /// Returns [`Error::MountIdentityExhausted`] once this image's identity space is exhausted.
    fn issue(&self) -> Result<MountIdentity> {
        // Only uniqueness is shared here; no mounted data is published through this counter.
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                next.checked_add(1)
            })
            .map(MountIdentity)
            .map_err(|_| Error::MountIdentityExhausted)
    }
}

impl MountIdentity {
    /// Opaque mount serial for tagging deferred raw metadata reads.
    pub(super) const fn serial(self) -> usize {
        self.0
    }

    /// Reserves a fresh origin before any mount publication write.
    /// # Errors
    /// Returns [`Error::MountIdentityExhausted`] without publishing a mount.
    pub(super) fn new() -> Result<Self> {
        MOUNT_IDENTITIES.issue()
    }
}

/// Opaque resource identity used by scheduler intent arbitration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MutationResource {
    /// Resource domain kept private from the scheduler.
    domain: MutationResourceDomain,
    /// Domain-local stable identity.
    identity: u64,
}

/// Internal domain of a mutation resource.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MutationResourceDomain {
    /// One inode record and its node-visible metadata.
    Inode,
    /// One block group whose descriptor or allocation bitmap is staged.
    BlockGroup,
    /// Primary superblock counters or label.
    VolumeMetadata,
    /// Mount-scoped fscrypt key snapshot.
    KeySet,
    /// One complete filesystem block image written through the journal.
    JournalBlock,
}

impl MutationResource {
    /// Names the physical unit preserved by a journal block image.
    pub(crate) const fn journal_block(block: BlockAddress) -> Self {
        Self {
            domain: MutationResourceDomain::JournalBlock,
            identity: block.get(),
        }
    }
    /// Builds an inode resource identity.
    pub(crate) fn inode(inode: InodeId) -> Self {
        Self {
            domain: MutationResourceDomain::Inode,
            identity: u64::from(inode.as_u32()),
        }
    }

    /// Builds a block-group resource identity.
    pub(crate) fn block_group(group: BlockGroupId) -> Self {
        Self {
            domain: MutationResourceDomain::BlockGroup,
            identity: u64::from(group.as_u32()),
        }
    }

    /// Resource identity for primary volume metadata.
    pub const VOLUME_METADATA: Self = Self {
        domain: MutationResourceDomain::VolumeMetadata,
        identity: 0,
    };

    /// Resource identity for the mount-scoped key snapshot.
    pub const KEY_SET: Self = Self {
        domain: MutationResourceDomain::KeySet,
        identity: 0,
    };
}

/// Monotonic version of one mutation resource.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceVersion(u64);

impl ResourceVersion {
    /// Initial version for a resource not yet changed after mount.
    const INITIAL: Self = Self(0);

    /// Computes the next committed version before the first lower write.
    /// # Errors
    ///
    /// Returns [`Error::ArithmeticOverflow`] when the version space is exhausted.
    pub(super) fn next(self) -> Result<Self> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(Error::ArithmeticOverflow)
    }
}

/// One resource/version pair observed by mutation resolution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ObservedResourceVersion {
    /// Resource selected by the resolved plan.
    resource: MutationResource,
    /// Version observed while resolving.
    version: ResourceVersion,
}

/// Resource set and versions recorded by one resolved mutation.
#[derive(Debug)]
pub struct ObservedResourceVersionSet {
    /// Origin retained independently of on-disk UUID and local sequence numbers.
    pub(super) mount: MountIdentity,
    /// FIFO ticket retained across version-mismatch re-resolution.
    ticket: u64,
    /// Unique resources in discovery order.
    entries: Vec<ObservedResourceVersion>,
}

impl ObservedResourceVersionSet {
    /// Starts an empty observed set for one stable FIFO ticket.
    pub(super) fn new(ticket: u64, mount: &MountIdentity) -> Self {
        Self {
            mount: *mount,
            ticket,
            entries: Vec::new(),
        }
    }

    /// Adds one unique resource and its current version without infallible growth.
    /// # Errors
    ///
    /// Returns an allocation or capacity error when the observed set cannot retain the resource.
    pub(crate) fn include(
        &mut self,
        resource: MutationResource,
        version: ResourceVersion,
    ) -> Result<()> {
        if self.entries.iter().any(|entry| entry.resource == resource) {
            return Ok(());
        }
        self.entries
            .try_push(ObservedResourceVersion { resource, version })
    }

    /// FIFO ticket preserved when a stale plan returns to resolution.
    #[must_use]
    pub const fn ticket(&self) -> u64 {
        self.ticket
    }

    /// Returns true when both sets describe the same resources, independent of discovery order.
    pub fn has_same_resources(&self, other: &Self) -> bool {
        self.mount == other.mount
            && self.entries.len() == other.entries.len()
            && self.entries.iter().all(|left| {
                other
                    .entries
                    .iter()
                    .any(|right| right.resource == left.resource)
            })
    }

    /// Iterates opaque resources for scheduler intent acquisition.
    pub fn resources(&self) -> impl ExactSizeIterator<Item = MutationResource> + '_ {
        self.entries.iter().map(|entry| entry.resource)
    }
}

/// One populated entry in the fixed resource-version table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ResourceVersionEntry {
    /// Tracked resource.
    resource: MutationResource,
    /// Current committed version.
    version: ResourceVersion,
    /// Epoch that published this version.
    changed: EpochSequence,
}

/// Fallibly expanding index of committed resource versions.
#[derive(Debug)]
pub(super) struct ResourceVersionTable {
    /// Open-addressed slots, with growth admitted before lower I/O.
    slots: Vec<Option<ResourceVersionEntry>>,
    /// Number of populated resource identities.
    occupied: usize,
}

impl ResourceVersionTable {
    /// Starts without allocation; capacity is admitted by commit preparation.
    const fn empty() -> Self {
        Self {
            slots: Vec::new(),
            occupied: 0,
        }
    }

    /// Finds an existing resource or its first empty slot in a power-of-two table.
    fn slot(&self, resource: MutationResource) -> Option<usize> {
        let domain = match resource.domain {
            MutationResourceDomain::Inode => 1_u64,
            MutationResourceDomain::BlockGroup => 2,
            MutationResourceDomain::VolumeMetadata => 3,
            MutationResourceDomain::KeySet => 4,
            MutationResourceDomain::JournalBlock => 5,
        };
        let mut hash = resource.identity ^ domain.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        hash ^= hash >> 31;
        let mask = self.slots.len().checked_sub(1)?;
        let mut position = usize::try_from(hash & u64::try_from(mask).ok()?).ok()?;
        for _ in 0..self.slots.len() {
            match self.slots.get(position)? {
                None => return Some(position),
                Some(entry) if entry.resource == resource => return Some(position),
                Some(_) => position = position.wrapping_add(1) & mask,
            }
        }
        None
    }

    /// Borrows an occupied slot, including identities installed at the initial version.
    fn entry(&self, resource: MutationResource) -> Option<&ResourceVersionEntry> {
        self.slot(resource)
            .and_then(|slot| self.slots.get(slot))
            .and_then(Option::as_ref)
    }

    /// Treats a resource that has never changed as the initial version.
    pub(super) fn version(&self, resource: MutationResource) -> ResourceVersion {
        self.entry(resource)
            .map_or(ResourceVersion::INITIAL, |entry| entry.version)
    }

    /// Reserves just the space needed to prepare the unique observed identities.
    /// # Errors
    /// Returns capacity arithmetic or allocation failure before lower I/O.
    fn reserve_observed(&mut self, observed: &[ObservedResourceVersion]) -> Result<()> {
        let spare = self
            .slots
            .len()
            .checked_div(2)
            .ok_or(Error::ArithmeticOverflow)?
            .saturating_sub(self.occupied);
        let additional = if observed.len() > spare && !self.slots.is_empty() {
            observed
                .iter()
                .filter(|entry| self.entry(entry.resource).is_none())
                .count()
        } else {
            observed.len()
        };
        self.reserve(additional)
    }

    /// Reserves index space without changing any committed version.
    /// # Errors
    /// Returns capacity arithmetic or allocation failure before lower I/O.
    fn reserve(&mut self, additional: usize) -> Result<()> {
        let required = self
            .occupied
            .checked_add(additional)
            .and_then(|count| count.checked_mul(2))
            .ok_or(Error::ArithmeticOverflow)?
            .max(16)
            .checked_next_power_of_two()
            .ok_or(Error::ArithmeticOverflow)?;
        if required <= self.slots.len() {
            return Ok(());
        }
        let mut next = Self {
            slots: memory::repeated_vec(None, required)?,
            occupied: self.occupied,
        };
        for entry in self.slots.iter().flatten().copied() {
            let slot = next.slot(entry.resource).ok_or(Error::ArithmeticOverflow)?;
            *next.slots.get_mut(slot).ok_or(Error::ArithmeticOverflow)? = Some(entry);
        }
        *self = next;
        Ok(())
    }

    /// Installs identity at version zero and computes its durable increment.
    /// # Errors
    /// Returns version overflow or a violated pre-reservation boundary.
    fn prepare_increment(
        &mut self,
        resource: MutationResource,
    ) -> Result<(usize, ResourceVersion)> {
        let slot = self.slot(resource).ok_or(Error::ArithmeticOverflow)?;
        let cell = self.slots.get_mut(slot).ok_or(Error::ArithmeticOverflow)?;
        let version = cell
            .as_ref()
            .map_or(ResourceVersion::INITIAL, |entry| entry.version)
            .next()?;
        if cell.is_none() {
            self.occupied = self
                .occupied
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?;
            *cell = Some(ResourceVersionEntry {
                resource,
                version: ResourceVersion::INITIAL,
                changed: EpochSequence::INITIAL,
            });
        }
        Ok((slot, version))
    }

    /// Consumes slot increments prepared under the serialized commit grant.
    fn publish(&mut self, publication: ResourceVersionPublication) {
        for (slot, version) in publication.delta {
            if let Some(Some(entry)) = self.slots.get_mut(slot) {
                entry.version = version;
                entry.changed = publication.epoch;
            }
        }
    }
}

/// Version increments of one epoch, prepared before that epoch can become visible.
#[derive(Debug)]
pub(crate) struct ResourceVersionPublication {
    /// Changed slots in the reserved index; publication cannot grow the index.
    delta: Vec<(usize, ResourceVersion)>,
    /// Epoch that makes the increments current.
    epoch: EpochSequence,
}

/// Stable filesystem identity exposed outside the raw superblock domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VolumeIdentity {
    /// Filesystem UUID.
    uuid: crate::disk_format::superblock::FilesystemUuid,
    /// Filesystem volume label from the selected committed epoch.
    label: Ext4VolumeLabel,
}

impl VolumeIdentity {
    /// Filesystem UUID.
    #[must_use]
    pub const fn uuid(self) -> crate::disk_format::superblock::FilesystemUuid {
        self.uuid
    }

    /// Filesystem volume label.
    #[must_use]
    pub const fn label(self) -> Ext4VolumeLabel {
        self.label
    }
}

/// Allocation geometry projected from one committed epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VolumeGeometry {
    /// Allocation-cluster coordinate zero in physical filesystem block space.
    first_data_block: BlockAddress,
    /// Filesystem block size.
    block_size: BlockSize,
    /// Allocation cluster size.
    cluster_size: crate::disk_format::superblock::ClusterSize,
    /// Total allocation cluster count.
    cluster_count: crate::disk_format::superblock::ClusterCount,
    /// Free allocation clusters in the selected committed epoch.
    free_cluster_count: FreeClusterCount,
    /// Whole free clusters outside the filesystem's reserved-block pool.
    available_cluster_count: FreeClusterCount,
}

impl VolumeGeometry {
    /// Physical byte origin for allocation-cluster coordinates.
    /// # Errors
    /// Returns coordinate overflow before exposing an invalid physical address.
    pub fn allocation_start(self) -> Result<crate::ByteOffset> {
        self.block_size.offset_of(self.first_data_block)
    }
    /// Filesystem block size.
    #[must_use]
    pub const fn block_size(self) -> BlockSize {
        self.block_size
    }

    /// Allocation cluster size.
    #[must_use]
    pub const fn cluster_size(self) -> crate::disk_format::superblock::ClusterSize {
        self.cluster_size
    }

    /// Total allocation cluster count.
    #[must_use]
    pub const fn cluster_count(self) -> crate::disk_format::superblock::ClusterCount {
        self.cluster_count
    }

    /// Free allocation clusters in the selected committed epoch.
    #[must_use]
    pub const fn free_cluster_count(self) -> FreeClusterCount {
        self.free_cluster_count
    }

    /// Whole free clusters available to ordinary allocation, excluding reserved blocks.
    #[must_use]
    pub const fn available_cluster_count(self) -> FreeClusterCount {
        self.available_cluster_count
    }
}

/// Monotonic identity of one immutable committed filesystem epoch.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EpochSequence(u64);

impl EpochSequence {
    /// Initial epoch published by a successful fresh mount.
    pub(crate) const INITIAL: Self = Self(0);

    /// Returns the next sequence, or an invariant error on exhaustion.
    /// # Errors
    ///
    /// Returns [`Error::ArithmeticOverflow`] when the epoch sequence is exhausted.
    pub(crate) fn next(self) -> Result<Self> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(Error::ArithmeticOverflow)
    }

    /// Raw sequence value for bounded registry bookkeeping.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Origin, sequence, and filesystem of a published metadata view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PublishedEpochId {
    /// Origin of the filesystem view.
    pub(super) mount: MountIdentity,
    /// Current sequence within this mount.
    pub(super) sequence: EpochSequence,
    /// Validated filesystem UUID paired with the published view.
    filesystem: FilesystemUuid,
}

/// Immutable feature, geometry, device, and journal identity established at mount.
#[derive(Debug)]
pub struct MountedProfile {
    /// Media operations fixed when this session was constructed.
    access: super::MediaAccess,
    /// Origin retained independently of on-disk UUID and local sequence numbers.
    pub(super) mount: MountIdentity,
    /// Validated feature and fixed geometry fields.
    superblock: Superblock,
    /// Filesystem device length validated at the storage boundary.
    filesystem_length: DeviceLength,
    /// Device that stores the JBD2 log.
    journal_target: Option<StorageTarget>,
}

impl MountedProfile {
    /// Whether any of the inode ownership domains requires transactional allocation accounting.
    #[must_use]
    pub const fn has_internal_quotas(&self) -> bool {
        self.superblock.has_internal_quotas()
    }

    /// Whether the admitted filesystem declares an internal user quota stream.
    #[must_use]
    pub const fn has_user_quotas(&self) -> bool {
        self.superblock
            .quota_inode(crate::QuotaKind::User)
            .is_some()
    }
    /// Starts a fresh physical primary observation using this mount's immutable interpretation.
    /// No mounted cache, epoch overlay, recovery state or media-write authority is borrowed.
    #[must_use]
    pub fn verify_media(&self) -> super::MediaVerificationOperation {
        super::MediaVerificationOperation::new(self.superblock, self.access, self.filesystem_length)
    }
    /// Media authority fixed before recovery; failure state cannot widen it.
    #[must_use]
    pub const fn access(&self) -> super::MediaAccess {
        self.access
    }

    /// Builds the immutable profile after the selected mount protocol admits its view.
    pub(super) fn new(
        mount: &MountIdentity,
        superblock: Superblock,
        filesystem_length: DeviceLength,
        journal_target: Option<StorageTarget>,
        access: super::MediaAccess,
    ) -> Self {
        Self {
            access,
            mount: *mount,
            superblock,
            filesystem_length,
            journal_target,
        }
    }

    /// Validated filesystem device length.
    #[must_use]
    pub const fn filesystem_length(&self) -> DeviceLength {
        self.filesystem_length
    }

    /// Filesystem block size fixed for the lifetime of the mount.
    #[must_use]
    pub const fn block_size(&self) -> BlockSize {
        self.superblock.block_size()
    }

    /// Device that stores journal records for this mount.
    #[must_use]
    pub const fn journal_target(&self) -> Option<StorageTarget> {
        self.journal_target
    }
}

/// Immutable state visible to readers after one commit publication.
#[derive(Debug)]
pub struct CommittedEpoch {
    /// Immutable media authority inherited by each successor.
    access: super::MediaAccess,
    /// Read authority derived from the recovery mode admitted at mount.
    pub(super) quota_visibility: super::quota::QuotaVisibility,
    /// Origin retained independently of on-disk UUID and local sequence numbers.
    pub(super) mount: MountIdentity,
    /// Monotonic registry identity.
    sequence: EpochSequence,
    /// Current counters, label, and checksum policy source.
    pub(super) superblock: Superblock,
    /// Mount-scoped fscrypt key snapshot.
    pub(super) fscrypt_keys: FscryptKeySet,
    /// Allocation ownership when metadata updates are admitted; read-only observations need none.
    pub(super) clusters: Option<ext4_shared::Shared<ClusterReferenceIndex>>,
    /// Committed images that home blocks do not hold yet.
    pub(super) homes: PendingHomes,
    /// Blocks whose image this epoch installed, for reuse layers that already hold the rest.
    pub(super) installed: Vec<BlockAddress>,
    /// Immutable virtual recovery bytes; absent for writable mounts.
    recovery: Option<ext4_shared::Shared<super::recovery::RecoveryOverlay>>,
}

impl CommittedEpoch {
    /// Persistent filesystem health from this exact committed metadata view.
    #[must_use]
    pub const fn requires_check(&self) -> bool {
        self.superblock.requires_check()
    }
    /// Declared format of this committed view, including recovered metadata on read-only mounts.
    #[must_use]
    pub const fn features(&self) -> crate::FilesystemFeatures {
        self.superblock.features()
    }
    /// Rejects media mutation independently of mount-local key publication.
    /// # Errors
    /// Returns write protection for sessions admitted without media authority.
    pub(super) fn require_writable(&self) -> Result<()> {
        match self.access {
            super::MediaAccess::ReadWrite => Ok(()),
            super::MediaAccess::ReadOnly => Err(Error::ReadOnlyFilesystem),
        }
    }

    /// Builds the initial visible epoch after the selected recovery and mount validation.
    /// The admitted origin was reserved before the first ownership or recovery effect.
    pub(super) fn initial(
        superblock: Superblock,
        fscrypt_keys: FscryptKeySet,
        clusters: Option<ext4_shared::Shared<ClusterReferenceIndex>>,
        access: super::MountAccess,
        mount: MountIdentity,
        recovery: Option<ext4_shared::Shared<super::recovery::RecoveryOverlay>>,
    ) -> Self {
        Self {
            mount,
            access: access.media_access(),
            quota_visibility: super::quota::QuotaVisibility::for_mount(access, superblock),
            sequence: EpochSequence::INITIAL,
            superblock,
            fscrypt_keys,
            clusters,
            homes: PendingHomes::settled(EpochSequence::INITIAL),
            installed: Vec::new(),
            recovery,
        }
    }

    /// Builds a post-commit epoch from values allocated before the first lower write.
    /// # Errors
    /// Returns reference exhaustion before any effect or publication when retaining recovery data.
    pub(super) fn prepared(
        current: &Self,
        sequence: EpochSequence,
        superblock: Superblock,
        fscrypt_keys: FscryptKeySet,
        clusters: Option<ext4_shared::Shared<ClusterReferenceIndex>>,
        homes: PendingHomes,
        installed: Vec<BlockAddress>,
    ) -> Result<Self> {
        Ok(Self {
            mount: current.mount,
            access: current.access,
            quota_visibility: current.quota_visibility,
            sequence,
            superblock,
            fscrypt_keys,
            clusters,
            homes,
            installed,
            recovery: current
                .recovery
                .as_ref()
                .map(|overlay| overlay.try_acquire().map_err(crate::memory::shared_failure))
                .transpose()?,
        })
    }

    /// Publication identity used to match a view with its coordinator.
    pub(super) const fn publication_id(&self) -> PublishedEpochId {
        PublishedEpochId {
            mount: self.mount,
            sequence: self.sequence,
            filesystem: self.superblock.uuid(),
        }
    }

    /// This epoch's monotonic identity.
    #[must_use]
    pub const fn sequence(&self) -> EpochSequence {
        self.sequence
    }

    /// Stable identity with the label from this epoch.
    #[must_use]
    pub const fn identity(&self) -> VolumeIdentity {
        VolumeIdentity {
            uuid: self.superblock.uuid(),
            label: self.superblock.volume_label(),
        }
    }

    /// Allocation geometry and current free count from this epoch.
    #[must_use]
    pub const fn geometry(&self) -> VolumeGeometry {
        VolumeGeometry {
            first_data_block: self.superblock.first_data_block(),
            block_size: self.superblock.block_size(),
            cluster_size: self.superblock.cluster_size(),
            cluster_count: self.superblock.cluster_count(),
            free_cluster_count: self.superblock.free_cluster_count(),
            available_cluster_count: self.superblock.available_cluster_count(),
        }
    }

    /// Returns this epoch's fscrypt key presence for one identifier.
    #[must_use]
    pub fn fscrypt_key_presence(&self, identifier: FscryptKeyIdentifier) -> FscryptKeyPresence {
        if self.fscrypt_keys.contains(identifier) {
            FscryptKeyPresence::Present
        } else {
            FscryptKeyPresence::Absent
        }
    }
}

impl CommittedEpoch {
    /// Committed images as an overlay on the filesystem device.
    const fn home_overlay(&self) -> PendingHomeOverlay<'_> {
        PendingHomeOverlay {
            size: self.superblock.block_size(),
            homes: &self.homes,
        }
    }

    /// Whether raw metadata bytes admitted under an earlier stamp are still current here.
    pub(super) fn preserves(
        &self,
        stamp: crate::disk::block_cache::CacheReadStamp,
        offset: ByteOffset,
        length: usize,
    ) -> bool {
        stamp.mount() == self.mount.serial()
            && self
                .homes
                .preserves(
                    EpochSequence(stamp.epoch()),
                    self.superblock.block_size(),
                    offset,
                    length,
                )
                .unwrap_or_default()
    }
}

impl StorageReadOverlay for CommittedEpoch {
    fn is_passthrough(&self) -> bool {
        // A clean read-only memory mount still seals its empty recovery sink.
        self.homes.is_empty()
            && self
                .recovery
                .as_ref()
                .is_none_or(|recovery| recovery.get().is_empty())
    }

    fn intersects(&self, target: StorageTarget, offset: ByteOffset, length: usize) -> Result<bool> {
        // Recovery images carry no index, so a nonempty set always takes the checked path.
        Ok(self
            .recovery
            .as_ref()
            .is_some_and(|recovery| !recovery.get().is_empty())
            || self.home_overlay().intersects(target, offset, length)?)
    }

    fn read(&self, target: StorageTarget, offset: ByteOffset, out: &mut [u8]) -> Result<bool> {
        let homes = self.home_overlay();
        if homes.read(target, offset, out)? {
            return Ok(true);
        }
        if let Some(recovery) = &self.recovery
            && recovery.get().read(target, offset, out)?
        {
            homes.apply(target, offset, out)?;
            return Ok(true);
        }
        Ok(false)
    }
    fn apply(&self, target: StorageTarget, offset: ByteOffset, out: &mut [u8]) -> Result<()> {
        if let Some(recovery) = &self.recovery {
            recovery.get().apply(target, offset, out)?;
        }
        self.home_overlay().apply(target, offset, out)
    }
}

/// Serialized publication authority, independent of journal presence and durability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CommitAdmission {
    /// No journal or mount-key operation owns the commit lane.
    Available,
    /// One unprepared lease can be consumed or explicitly revoked.
    Granted(CommitAcquisition),
    /// The preparation owns all subsequent commit/publication authority.
    Prepared(CommitAcquisition),
    /// One visibility lease has been issued for that preparation.
    Publishing(CommitAcquisition),
}

/// The current checkpoint and a successor preparation are mutually exclusive.
#[derive(Debug)]
enum CheckpointAdmission {
    /// The overlay is visible and may still be extended before home I/O.
    Waiting {
        /// Only an internal log with protected free space can be extended.
        window: Option<alloc::boxed::Box<crate::disk_format::journal::AppendWindow>>,
        /// One ordered block from the same publication, discarded on checkpoint admission.
        ordered_tail: Option<OrderedTail>,
        /// At most one new transaction can claim that space.
        commit: CommitAdmission,
    },
    /// The home images are frozen until the barrier publishes the new cursor.
    Granted,
}

/// Publication serialization and optional media journal. Key publication needs no journal.
#[derive(Debug)]
enum PublicationState {
    /// Media ownership has been revoked; neither issued grants nor cached reads can restore it.
    Fenced {
        /// Last published identity retained for recovery diagnostics and stale-grant checks.
        epoch: PublishedEpochId,
    },
    /// Serialized publication lane, including mount-local key changes without a journal.
    Ready {
        /// Checkpointed log available for media mutation; absent for read-only published sessions.
        journal: Option<Journal<Checkpointed>>,
        /// Sole acquisition and consumption state for this checkpointed journal.
        admission: CommitAdmission,
        /// Published identity paired with the version table while no checkpoint is pending.
        epoch: PublishedEpochId,
    },
    /// Commit is visible, while an independent checkpoint still owns the dirty journal state.
    CheckpointPending {
        /// Sole checkpoint acquisition state.
        admission: CheckpointAdmission,
        /// Durable overlay identity paired with versions until home-block durability completes.
        epoch: PublishedEpochId,
    },
}

impl PublicationState {
    /// A granted home checkpoint and an append never share admission.
    fn lane(&mut self) -> Option<&mut CommitAdmission> {
        match self {
            Self::Ready { admission, .. }
            | Self::CheckpointPending {
                admission:
                    CheckpointAdmission::Waiting {
                        commit: admission, ..
                    },
                ..
            } => Some(admission),
            Self::Fenced { .. }
            | Self::CheckpointPending {
                admission: CheckpointAdmission::Granted,
                ..
            } => None,
        }
    }

    fn holds(&self, expected: CommitAdmission) -> bool {
        match self {
            Self::Ready { admission, .. }
            | Self::CheckpointPending {
                admission:
                    CheckpointAdmission::Waiting {
                        commit: admission, ..
                    },
                ..
            } => *admission == expected,
            Self::Fenced { .. }
            | Self::CheckpointPending {
                admission: CheckpointAdmission::Granted,
                ..
            } => false,
        }
    }

    /// Identity published by the transition that owns this journal phase.
    const fn epoch(&self) -> PublishedEpochId {
        match self {
            Self::Ready { epoch, .. }
            | Self::CheckpointPending { epoch, .. }
            | Self::Fenced { epoch } => *epoch,
        }
    }
}

/// Current committed metadata and its resource-version observation authority.
///
/// Constructed by the coordinator at each synchronous pass. An epoch retains journal payloads and
/// keys, without snapshotting unrelated backing sectors; suspended reads must revalidate their
/// inode dependencies before interpreting a returned buffer. Unrelated publications do not
/// invalidate a read.
#[derive(Debug)]
pub struct CommittedReadContext<'state> {
    /// Current metadata and cache borrow.
    pub(super) cache: crate::MetadataCacheAccess<'state>,
    /// Sole committed resource-version authority.
    pub(super) versions: &'state ResourceVersionTable,
}

/// A single current read-only epoch for an open that can publish a native handle.
/// The caller pins the exact epoch across lower reads and must renew this proof on
/// every pass. No resource-version or staging authority is lent to the open.
#[derive(Debug)]
pub struct CommittedOpenContext<'state> {
    /// Cache access tied to both the immutable epoch lease and the live coordinator borrow.
    pub(super) cache: crate::MetadataCacheAccess<'state>,
}

/// Coordinator-admitted snapshot for one synchronous mutation pass.
/// Its constructor checks the session and selected epoch. Staging remains provisional; sealing
/// and commit preparation revalidate against the current coordinator before any effect.
#[derive(Debug)]
pub struct MutationResolveContext<'state, 'versions> {
    /// Committed resource versions that decide which payload reads of a suspended pass survive.
    /// Consulted only when a pass begins, so the pass itself does not borrow the coordinator.
    pub(super) versions: &'versions ResourceVersionTable,
    /// Immutable exclusions captured without borrowing unrelated native preparation state.
    pub(super) exclusions: super::trim::AllocationExclusions,
    /// Current immutable metadata and cache borrow; no journal publication capability is exposed.
    pub(super) cache: crate::MetadataCacheAccess<'state>,
}

/// Dependencies retained by one completion-driven read.
#[derive(Debug, Default)]
pub(super) struct ReadObservations {
    /// Ordinary file reads and directory/entry projections need no dependency allocation.
    inline: [Option<ObservedResourceVersion>; 2],
    /// Traversals that interpret additional independent inodes admit their storage fallibly.
    additional: Vec<ObservedResourceVersion>,
}

impl ReadObservations {
    /// Starts a read without any interpreted storage dependency.
    pub(super) const fn new() -> Self {
        Self {
            inline: [None; 2],
            additional: Vec::new(),
        }
    }
    /// All dependencies, independent of their storage representation.
    fn entries(&self) -> impl Iterator<Item = &ObservedResourceVersion> {
        self.inline.iter().flatten().chain(&self.additional)
    }
    /// Records each dependency once, before a lower read can suspend the pass.
    /// # Errors
    /// Returns allocation failure before consuming dependent storage bytes.
    pub(super) fn include(
        &mut self,
        resource: MutationResource,
        version: ResourceVersion,
    ) -> Result<()> {
        if self.entries().any(|entry| entry.resource == resource) {
            return Ok(());
        }
        let entry = ObservedResourceVersion { resource, version };
        if let Some(slot) = self.inline.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(entry);
        } else {
            self.additional.try_push(entry)?;
        }
        Ok(())
    }

    /// Retains the namespace and inode identity of a directory record through its metadata read.
    /// # Errors
    /// Rejects a target inode not observed by this walk. Copying the directory, target and
    /// key-set dependencies that were observed can fail allocation.
    pub(super) fn entry(&self, directory: DirectoryNodeId, node: NodeId) -> Result<Self> {
        if !self
            .entries()
            .any(|entry| entry.resource == MutationResource::inode(node.inode()))
        {
            return Err(Error::InvalidInode);
        }
        let mut observed = Self::new();
        for entry in self.entries().filter(|entry| {
            entry.resource == MutationResource::inode(directory.inode())
                || entry.resource == MutationResource::inode(node.inode())
                || entry.resource == MutationResource::KEY_SET
        }) {
            observed.include(entry.resource, entry.version)?;
        }
        Ok(observed)
    }

    /// Keeps only directory and key dependencies after an entry's projection is consumed.
    pub(super) fn retain_directory(&mut self, directory: DirectoryNodeId) {
        let retained = |entry: &ObservedResourceVersion| {
            entry.resource == MutationResource::inode(directory.inode())
                || entry.resource == MutationResource::KEY_SET
        };
        for slot in &mut self.inline {
            if slot.is_some_and(|entry| !retained(&entry)) {
                *slot = None;
            }
        }
        self.additional.retain(retained);
    }
}

impl ResourceVersionTable {
    /// Whether all bytes decoded by a suspended reader still belong to its observed inodes.
    pub(super) fn revalidate_read(&self, read: &ReadObservations) -> bool {
        read.entries()
            .all(|entry| self.version(entry.resource) == entry.version)
    }

    /// Whether no listed resource changed after the supplied epoch.
    pub(super) fn unchanged_since(
        &self,
        resources: &[MutationResource],
        epoch: EpochSequence,
    ) -> bool {
        resources.iter().all(|resource| {
            self.entry(*resource)
                .is_none_or(|entry| entry.changed <= epoch)
        })
    }
}

/// Mutable journal cursor, resource versions, and allocation reservations.
///
/// The scheduler selects candidates; this coordinator acquires and consumes journal authority.
/// Each grant belongs to this mount session and is consumed even when a transition rejects it.
#[derive(Debug)]
pub struct MutationCoordinatorState {
    /// Allocation admission reservations remain independent of committed ownership.
    pub(super) trims: super::trim::TrimReservations,
    /// Fixed media authority; key-publication grants do not widen it.
    access: super::MediaAccess,
    /// Current journal phase.
    journal: PublicationState,
    /// Monotonic FIFO ticket assigned to the next mutation admission.
    next_ticket: u64,
    /// Next non-reusable commit acquisition identity.
    next_claim: grant::CommitGeneration,
    /// Indexed committed resource versions, expanded before commit I/O.
    resource_versions: ResourceVersionTable,
}

impl MutationCoordinatorState {
    /// Irreversibly revokes this session after loss of media ownership. A fresh mount must observe
    /// ownership and recover storage; issued intent, commit, visibility and checkpoint grants do not
    /// reconstruct the retired journal cursor or authorize another publication.
    pub fn revoke_media_ownership(&mut self) {
        let epoch = self.journal.epoch();
        self.journal = PublicationState::Fenced { epoch };
    }

    /// Requires the mounted session's independently revocable media ownership.
    /// # Errors
    /// Returns ownership loss after the one-way fence transition.
    pub(super) const fn require_session_authority(&self) -> Result<()> {
        if matches!(self.journal, PublicationState::Fenced { .. }) {
            return Err(Error::MmpOwnershipLost);
        }
        Ok(())
    }

    /// Fixed media authority of this coordinator session.
    pub(super) const fn mount_access(&self) -> super::MediaAccess {
        self.access
    }

    /// Published identity paired with the committed resource-version authority.
    pub(super) const fn published_epoch(&self) -> PublishedEpochId {
        self.journal.epoch()
    }

    /// Identity of this session, including after its authority has been fenced.
    pub(super) const fn mount(&self) -> MountIdentity {
        self.published_epoch().mount
    }

    /// Pairs publication authority with the admitted media journal, when one exists.
    pub(super) fn new(journal: Option<Journal<Checkpointed>>, current: &CommittedEpoch) -> Self {
        Self {
            trims: super::trim::TrimReservations::new(),
            access: current.access,
            journal: PublicationState::Ready {
                admission: CommitAdmission::Available,
                journal,
                epoch: current.publication_id(),
            },
            next_ticket: 0,
            next_claim: Default::default(),
            resource_versions: ResourceVersionTable::empty(),
        }
    }

    /// Admits a read pass against the coordinator's currently published epoch.
    /// # Errors
    /// Checks session authority first. Returns [`Error::StaleReadContext`] when the cache
    /// does not belong to the currently published epoch.
    pub fn read_context<'state>(
        &'state self,
        cache: crate::MetadataCacheAccess<'state>,
    ) -> Result<CommittedReadContext<'state>> {
        self.require_session_authority()?;
        let epoch = cache.epoch();
        if self.published_epoch() != epoch.publication_id() {
            return Err(Error::StaleReadContext);
        }
        Ok(CommittedReadContext {
            cache,
            versions: &self.resource_versions,
        })
    }

    /// Admits a non-staging open on a read-only mount, tied to the exact current epoch.
    /// Unlike a general read this cannot span even an unrelated key publication.
    /// # Errors
    /// Returns revoked ownership, a foreign or stale epoch, or a writable session.
    pub fn committed_open_context<'state>(
        &'state self,
        cache: crate::MetadataCacheAccess<'state>,
    ) -> Result<CommittedOpenContext<'state>> {
        self.require_session_authority()?;
        let epoch = cache.epoch();
        if epoch.access != super::MediaAccess::ReadOnly
            || self.published_epoch() != epoch.publication_id()
        {
            return Err(Error::StaleReadContext);
        }
        Ok(CommittedOpenContext { cache })
    }

    /// Admits staging against this session's current writable epoch.
    /// # Errors
    /// Returns write protection, revoked ownership, a foreign/superseded metadata snapshot, or
    /// reference exhaustion while retaining active discard exclusions.
    pub fn mutation_context<'state>(
        &self,
        cache: crate::MetadataCacheAccess<'state>,
    ) -> Result<MutationResolveContext<'state, '_>> {
        self.require_session_authority()?;
        let epoch = cache.epoch();
        epoch.require_writable()?;
        if self.published_epoch() != epoch.publication_id() {
            return Err(Error::StaleReadContext);
        }
        Ok(MutationResolveContext {
            cache,
            versions: &self.resource_versions,
            exclusions: self.trims.observe()?,
        })
    }

    /// Allocates one stable FIFO ticket without wrapping.
    /// # Errors
    ///
    /// Rejects revoked session authority or, if the ticket cannot advance,
    /// [`Error::ArithmeticOverflow`]. Neither failure issues a ticket.
    pub fn admit_mutation(&mut self) -> Result<u64> {
        self.require_session_authority()?;
        let ticket = self.next_ticket;
        self.next_ticket = self
            .next_ticket
            .checked_add(1)
            .ok_or(Error::ArithmeticOverflow)?;
        Ok(ticket)
    }

    /// Issues a mount-scoped intent grant after the owning scheduler acquires its gate.
    /// The scheduler retains arbitration and release responsibility; observation alone grants no gate.
    #[must_use]
    pub fn grant_intent(&mut self, ticket: u64) -> MutationLease {
        MutationLease::new(self.mount(), ticket)
    }

    /// Consumes the grant for the complete resource intent acquired by the scheduler.
    /// # Errors
    /// Returns a conflict for a grant issued by another mount or for another mutation.
    pub(super) fn consume_intent(&self, intent: MutationLease, ticket: u64) -> Result<()> {
        if intent.consume(&self.mount())? != ticket {
            return Err(Error::ClusterReferenceConflict);
        }
        Ok(())
    }

    /// Acquires the clean lane for work that cannot extend a visible journal.
    /// `Ok(None)` denotes contention and leaves the existing owner unchanged.
    /// # Errors
    /// Rejects revoked session authority or an exhausted acquisition counter. Contention
    /// is not an error and does not consume a generation.
    pub fn acquire_commit(&mut self, ticket: u64) -> Result<Option<CommitLease>> {
        self.require_session_authority()?;
        if !matches!(self.journal, PublicationState::Ready { .. }) {
            return Ok(None);
        }
        self.issue_commit(ticket)
    }

    /// Claims the serialized lane after the caller has selected a journal protocol.
    /// # Errors
    /// A fenced mount or exhausted identity cannot grant another preparation.
    pub(super) fn issue_commit(&mut self, ticket: u64) -> Result<Option<CommitLease>> {
        self.require_session_authority()?;
        let mount = self.mount();
        let Some(admission) = self.journal.lane() else {
            return Ok(None);
        };
        if *admission != CommitAdmission::Available {
            return Ok(None);
        }
        let claim = self.next_claim.issue(mount, ticket)?;
        *admission = CommitAdmission::Granted(claim);
        Ok(Some(CommitLease::new(claim)))
    }

    /// The pending cursor is usable exclusively against its published overlay.
    pub(super) fn append_window(
        &self,
        current: &CommittedEpoch,
    ) -> Option<&crate::disk_format::journal::AppendWindow> {
        match &self.journal {
            PublicationState::CheckpointPending {
                epoch,
                admission: CheckpointAdmission::Waiting { window, .. },
            } if *epoch == current.publication_id() => window.as_deref(),
            _ => None,
        }
    }

    /// Only the current append can reuse the preceding ordered block. Checkpoint
    /// admission, a replacement commit or a mount change revokes that opportunity.
    pub(super) fn ordered_tail(&self, current: &CommittedEpoch) -> Option<&OrderedTail> {
        match &self.journal {
            PublicationState::CheckpointPending {
                epoch,
                admission:
                    CheckpointAdmission::Waiting {
                        window: Some(_),
                        ordered_tail,
                        ..
                    },
            } if *epoch == current.publication_id() => ordered_tail.as_ref(),
            _ => None,
        }
    }

    /// Whether this visible checkpoint can remain pending for another commit.
    #[must_use]
    pub fn checkpoint_can_extend(&self, current: &CommittedEpoch) -> bool {
        self.append_window(current).is_some()
    }

    /// Revokes an unprepared grant; a stale lease stays invalid after reacquisition.
    /// Prepared, durable, and checkpoint authority can only be retired by their owning values.
    pub fn revoke_unprepared_commit(&mut self, acquisition: CommitAcquisition) {
        if let Some(admission) = self.journal.lane()
            && matches!(admission, CommitAdmission::Granted(claim) if *claim == acquisition)
        {
            *admission = CommitAdmission::Available;
        }
    }

    /// Issues visibility authority only once for the current completed preparation.
    /// A dropped or consumed lease is never reissued; an unstarted preparation can be explicitly
    /// aborted through its owning value, while a started commit requires mount recovery.
    #[must_use]
    pub fn acquire_visibility(&mut self, ticket: u64) -> Option<VisibilityLease> {
        let admission = self.journal.lane()?;
        let CommitAdmission::Prepared(claim) = *admission else {
            return None;
        };
        if claim.ticket() != ticket {
            return None;
        }
        *admission = CommitAdmission::Publishing(claim);
        Some(VisibilityLease::new(claim))
    }

    /// Acquires checkpoint authority exactly once for the currently visible dirty epoch.
    /// A dropped or consumed lease is never reissued; its owner must complete or recover the mount.
    #[must_use]
    pub fn acquire_checkpoint(&mut self, requested: EpochSequence) -> Option<CheckpointLease> {
        let PublicationState::CheckpointPending { epoch, admission } = &mut self.journal else {
            return None;
        };
        if epoch.sequence != requested
            || !matches!(
                admission,
                CheckpointAdmission::Waiting {
                    commit: CommitAdmission::Available,
                    ..
                }
            )
        {
            return None;
        }
        *admission = CheckpointAdmission::Granted;
        Some(CheckpointLease::new(epoch.mount, requested))
    }

    /// Whether no publication or checkpoint owns this session's serialized lane.
    #[must_use]
    pub fn publication_is_idle(&self) -> bool {
        matches!(
            self.journal,
            PublicationState::Ready {
                admission: CommitAdmission::Available,
                ..
            }
        )
    }

    /// Consumes only the acquisition currently reserved for this preparation.
    /// # Errors
    /// Returns a revoked, foreign or mismatched lease; no unrelated authority is released.
    fn accept_commit(&self, lease: CommitLease, ticket: u64) -> Result<CommitAcquisition> {
        self.require_session_authority()?;
        let claim = lease.consume(&self.mount())?;
        if claim.ticket() != ticket || !self.journal.holds(CommitAdmission::Granted(claim)) {
            return Err(Error::ClusterReferenceConflict);
        }
        Ok(claim)
    }

    /// Owns grant consumption, fallible preparation and pre-effect failure recovery together.
    /// # Errors
    /// Returns a rejected grant or preparation failure; accepted failures release the acquisition.
    pub(super) fn prepare_publication<T>(
        &mut self,
        lease: CommitLease,
        ticket: u64,
        prepare: impl FnOnce(&mut Self, CommitAcquisition) -> Result<T>,
    ) -> Result<T> {
        let claim = self.accept_commit(lease, ticket)?;
        let result = prepare(self, claim);
        if let Some(admission) = self.journal.lane() {
            *admission = match &result {
                Ok(_) => CommitAdmission::Prepared(claim),
                Err(_) => CommitAdmission::Available,
            };
        }
        result
    }

    /// Consumes one visibility lease against its session, preparation and acquisition.
    /// # Errors
    /// Distinguishes revoked media ownership from foreign or superseded grants.
    fn validate_visibility(&self, lease: VisibilityLease, claim: CommitAcquisition) -> Result<()> {
        self.require_session_authority()?;
        if lease.consume(&self.mount())? != claim
            || !self.journal.holds(CommitAdmission::Publishing(claim))
        {
            return Err(Error::ClusterReferenceConflict);
        }
        Ok(())
    }

    /// Retires an unpublished preparation only when its owning value is being consumed.
    /// # Errors
    /// Returns a foreign or superseded preparation without changing current authority.
    pub(super) fn abort_prepared(
        &mut self,
        mount: MountIdentity,
        claim: CommitAcquisition,
    ) -> Result<()> {
        self.require_session_authority()?;
        if self.mount() != mount {
            return Err(Error::ClusterReferenceConflict);
        }
        let Some(admission) = self.journal.lane() else {
            return Err(Error::ClusterReferenceConflict);
        };
        if !matches!(admission, CommitAdmission::Prepared(current) | CommitAdmission::Publishing(current) if *current == claim)
        {
            return Err(Error::ClusterReferenceConflict);
        }
        *admission = CommitAdmission::Available;
        Ok(())
    }

    /// Current committed version of one resource.
    pub(crate) fn resource_version(&self, resource: MutationResource) -> ResourceVersion {
        self.resource_versions.version(resource)
    }

    /// Revalidates every resource observed by a resolved mutation.
    pub(crate) fn revalidate(&self, observed: &ObservedResourceVersionSet) -> bool {
        self.require_session_authority().is_ok()
            && self.mount() == observed.mount
            && observed
                .entries
                .iter()
                .all(|entry| self.resource_versions.version(entry.resource) == entry.version)
    }

    /// Reserves index capacity and computes one version increment per observed resource
    /// without publishing any of them.
    /// # Errors
    ///
    /// Returns an error when observed versions are stale, index allocation fails, or a
    /// resource version or the epoch sequence cannot advance.
    pub(super) fn prepare_version_publication(
        &mut self,
        observed: &ObservedResourceVersionSet,
    ) -> Result<ResourceVersionPublication> {
        if !self.revalidate(observed) {
            return Err(Error::ClusterReferenceConflict);
        }
        self.resource_versions.reserve_observed(&observed.entries)?;
        let mut delta = Vec::new();
        delta
            .try_reserve_exact(observed.entries.len())
            .map_err(|_| Error::OutOfMemory)?;
        for entry in &observed.entries {
            delta.try_push(self.resource_versions.prepare_increment(entry.resource)?)?;
        }
        Ok(ResourceVersionPublication {
            delta,
            epoch: self.published_epoch().sequence.next()?,
        })
    }

    /// Supplies the checkpointed journal under a commit acquisition during effect-free preparation.
    /// # Errors
    /// Returns `JournalCorrupt` if there is no checkpointed journal in the ready state and
    /// `ClusterReferenceConflict` if the supplied epoch is not the published one.
    pub(super) fn journal_for_commit(
        &self,
        current: &CommittedEpoch,
    ) -> Result<&Journal<Checkpointed>> {
        let PublicationState::Ready {
            journal: Some(journal),
            epoch,
            ..
        } = &self.journal
        else {
            return Err(Error::JournalCorrupt);
        };
        if *epoch != current.publication_id() {
            return Err(Error::ClusterReferenceConflict);
        }
        Ok(journal)
    }

    /// Snapshots the idle journal for an operation whose host has drained the session.
    /// # Errors
    /// Returns revoked ownership, a busy or absent journal, or snapshot allocation failure.
    pub(super) fn drained_journal(&self) -> Result<Journal<Checkpointed>> {
        self.require_session_authority()?;
        let PublicationState::Ready {
            journal: Some(journal),
            admission: CommitAdmission::Available,
            ..
        } = &self.journal
        else {
            return Err(Error::ClusterReferenceConflict);
        };
        journal.try_clone()
    }

    /// Captures the current predecessor for a key change under commit acquisition.
    /// # Errors
    /// Returns a stale context when the epoch no longer owns the publication lane.
    pub(super) fn key_change_predecessor(
        &self,
        current: &CommittedEpoch,
    ) -> Result<PublishedEpochId> {
        let expected = current.publication_id();
        if !matches!(self.journal, PublicationState::Ready { epoch, .. } if epoch == expected) {
            return Err(Error::StaleReadContext);
        }
        Ok(expected)
    }

    /// Consumes visibility authority and atomically advances the keys and their dependency version.
    /// # Errors
    /// Rejects an invalid visibility lease, a successor from another mount or a predecessor
    /// that is no longer ready and current. Returns the unpublished version delta with the
    /// error so the caller retains the prepared successor.
    pub(super) fn publish_keys(
        &mut self,
        visibility: VisibilityLease,
        claim: CommitAcquisition,
        predecessor: PublishedEpochId,
        successor: &CommittedEpoch,
        versions: ResourceVersionPublication,
    ) -> core::result::Result<(), (Error, ResourceVersionPublication)> {
        if let Err(error) = self.validate_visibility(visibility, claim) {
            return Err((error, versions));
        }
        if self.mount() != successor.mount {
            return Err((Error::ClusterReferenceConflict, versions));
        }
        let PublicationState::Ready {
            epoch, admission, ..
        } = &mut self.journal
        else {
            return Err((Error::StaleReadContext, versions));
        };
        if *epoch != predecessor {
            return Err((Error::StaleReadContext, versions));
        }
        *epoch = successor.publication_id();
        *admission = CommitAdmission::Available;
        self.resource_versions.publish(versions);
        Ok(())
    }

    /// Consumes visibility authority and transfers the durable epoch to checkpoint ownership.
    /// # Errors
    /// Returns the unpublished version delta with the grant or predecessor conflict.
    pub(super) fn publish_durable(
        &mut self,
        visibility: VisibilityLease,
        claim: CommitAcquisition,
        successor: &CommittedEpoch,
        versions: ResourceVersionPublication,
        window: &mut Option<alloc::boxed::Box<crate::disk_format::journal::AppendWindow>>,
        ordered_tail: &mut Option<OrderedTail>,
    ) -> core::result::Result<(), (Error, ResourceVersionPublication)> {
        if let Err(error) = self.validate_visibility(visibility, claim) {
            return Err((error, versions));
        }
        if !self.is_next_epoch(successor) {
            return Err((Error::ClusterReferenceConflict, versions));
        }
        self.journal = PublicationState::CheckpointPending {
            admission: CheckpointAdmission::Waiting {
                window: window.take(),
                ordered_tail: ordered_tail.take(),
                commit: CommitAdmission::Available,
            },
            epoch: successor.publication_id(),
        };
        self.resource_versions.publish(versions);
        Ok(())
    }

    /// Consumes the checkpoint lease before its first home-block write.
    /// # Errors
    /// Returns revoked ownership or a foreign, unacquired, or superseded checkpoint.
    pub(super) fn authorize_checkpoint(
        &self,
        lease: CheckpointLease,
        successor: &CommittedEpoch,
    ) -> Result<()> {
        self.require_session_authority()?;
        if !self.is_next_epoch(successor)
            || self.published_epoch().filesystem != successor.identity().uuid()
            || !self.checkpoint_is_granted()
            || lease
                .consume(&successor.mount)
                .and_then(EpochSequence::next)
                != Ok(successor.sequence())
        {
            return Err(Error::ClusterReferenceConflict);
        }
        Ok(())
    }

    /// Installs only the checkpoint successor whose home writes and required retirement are durable.
    /// # Errors
    /// When ownership was revoked or the checkpoint no longer matches, returns the checkpointed journal
    /// so the caller retains its completion.
    #[expect(
        clippy::result_large_err,
        reason = "a rejected checkpoint returns its checkpointed cursor without allocating"
    )]
    pub(super) fn publish_checkpoint(
        &mut self,
        successor: &CommittedEpoch,
        journal: Journal<Checkpointed>,
    ) -> core::result::Result<(), (Error, Journal<Checkpointed>)> {
        if let Err(error) = self.require_session_authority() {
            return Err((error, journal));
        }
        if !self.is_next_epoch(successor) || !self.checkpoint_is_granted() {
            return Err((Error::ClusterReferenceConflict, journal));
        }
        self.journal = PublicationState::Ready {
            admission: CommitAdmission::Available,
            journal: Some(journal),
            epoch: successor.publication_id(),
        };
        Ok(())
    }

    /// Whether the supplied epoch immediately succeeds this mount's published view.
    fn is_next_epoch(&self, successor: &CommittedEpoch) -> bool {
        let current = self.published_epoch();
        current.mount == successor.mount && current.sequence.next() == Ok(successor.sequence())
    }

    /// Whether the current dirty epoch has handed out its one checkpoint lease.
    fn checkpoint_is_granted(&self) -> bool {
        matches!(
            self.journal,
            PublicationState::CheckpointPending {
                admission: CheckpointAdmission::Granted,
                ..
            }
        )
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {

    use super::{
        CommitAdmission, EpochSequence, FilesystemUuid, InodeId, MountIdentity,
        MutationCoordinatorState, MutationResource, ObservedResourceVersionSet, PublicationState,
        PublishedEpochId, ReadObservations, ResourceVersion, ResourceVersionPublication,
        ResourceVersionTable,
    };
    use crate::{Error, Result};

    #[test]
    fn mount_identity_exhaustion_is_permanent() {
        let sequence = super::MountIdentitySequence(super::AtomicUsize::new(usize::MAX - 1));
        let last = sequence.issue();
        assert_eq!(last, Ok(super::MountIdentity(usize::MAX - 1)));
        for _ in 0..2 {
            assert_eq!(sequence.issue(), Err(Error::MountIdentityExhausted));
        }
    }

    #[test]
    fn concurrent_mounts_receive_distinct_origins() {
        std::thread::scope(|scope| {
            let background = scope.spawn(super::MountIdentity::new);
            let foreground = super::MountIdentity::new();
            assert!(matches!(
                (background.join(), foreground),
                (Ok(Ok(left)), Ok(right)) if left != right
            ));
        });
    }

    #[test]
    fn resource_versions_publish_more_than_eight_thousand_distinct_inodes() {
        let result = (|| -> Result<()> {
            let mut table = super::ResourceVersionTable::empty();
            for inode in 1..=8192 {
                let resource = super::MutationResource::inode(super::InodeId::try_from(inode)?);
                table.reserve(1)?;
                let increment = table.prepare_increment(resource)?;
                assert_eq!(table.version(resource), super::ResourceVersion::INITIAL);
                table.publish(super::ResourceVersionPublication {
                    delta: crate::memory::copied_slice(&[increment])?,
                    epoch: EpochSequence::INITIAL,
                });
                assert_eq!(table.version(resource), super::ResourceVersion(1));
            }
            for inode in 1..=8192 {
                let resource = super::MutationResource::inode(super::InodeId::try_from(inode)?);
                assert_eq!(table.version(resource), super::ResourceVersion(1));
            }
            let resource = super::MutationResource::inode(super::InodeId::try_from(4000)?);
            table.reserve(1)?;
            let increment = table.prepare_increment(resource)?;
            let capacity = table.slots.capacity();
            table.publish(super::ResourceVersionPublication {
                delta: crate::memory::copied_slice(&[increment])?,
                epoch: EpochSequence::INITIAL,
            });
            assert_eq!(table.slots.capacity(), capacity);
            assert_eq!(table.version(resource), super::ResourceVersion(2));
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    /// Builds a table whose last admitted inode is resident but has not yet published a version.
    /// # Errors
    /// Returns fixture allocation, mount identity, or inode conversion failures.
    fn coordinator_with_version_slots(count: u32) -> Result<MutationCoordinatorState> {
        let mut resource_versions = ResourceVersionTable::empty();
        resource_versions
            .reserve(usize::try_from(count).map_err(|_| Error::ArithmeticOverflow)?)?;
        for inode in 1..=count {
            let resource = MutationResource::inode(InodeId::try_from(inode)?);
            let increment = resource_versions.prepare_increment(resource)?;
            if inode != count {
                resource_versions.publish(ResourceVersionPublication {
                    delta: crate::memory::copied_slice(&[increment])?,
                    epoch: EpochSequence::INITIAL,
                });
            }
        }
        Ok(MutationCoordinatorState {
            trims: super::super::trim::TrimReservations::new(),
            access: super::super::MediaAccess::ReadWrite,
            journal: PublicationState::Ready {
                journal: None,
                admission: CommitAdmission::Available,
                epoch: PublishedEpochId {
                    mount: MountIdentity::new()?,
                    sequence: EpochSequence::INITIAL,
                    filesystem: FilesystemUuid::from_bytes([0x37; 16]),
                },
            },
            next_ticket: 0,
            next_claim: Default::default(),
            resource_versions,
        })
    }

    #[test]
    fn existing_version_publication_does_not_grow_a_half_full_table() {
        let result = (|| -> Result<()> {
            let mut coordinator = coordinator_with_version_slots(8192)?;
            assert_eq!(coordinator.resource_versions.slots.len(), 16384);
            let committed = MutationResource::inode(InodeId::try_from(4000)?);
            let initial = MutationResource::inode(InodeId::try_from(8192)?);
            let unrelated = MutationResource::inode(InodeId::try_from(4001)?);
            let mut observed = ObservedResourceVersionSet::new(0, &coordinator.mount());
            observed.include(committed, ResourceVersion(1))?;
            observed.include(initial, ResourceVersion::INITIAL)?;
            let mut affected_read = ReadObservations::new();
            affected_read.include(committed, ResourceVersion(1))?;
            let mut unrelated_read = ReadObservations::new();
            unrelated_read.include(unrelated, ResourceVersion(1))?;
            let publication = coordinator.prepare_version_publication(&observed)?;
            assert_eq!(coordinator.resource_versions.slots.len(), 16384);
            assert_eq!(coordinator.resource_versions.occupied, 8192);
            assert_eq!(
                coordinator.resource_version(initial),
                ResourceVersion::INITIAL
            );
            assert!(
                coordinator
                    .resource_versions
                    .revalidate_read(&affected_read)
            );
            coordinator.resource_versions.publish(publication);
            assert_eq!(coordinator.resource_version(committed), ResourceVersion(2));
            assert_eq!(coordinator.resource_version(initial), ResourceVersion(1));
            assert!(
                !coordinator
                    .resource_versions
                    .revalidate_read(&affected_read)
            );
            assert!(
                coordinator
                    .resource_versions
                    .revalidate_read(&unrelated_read)
            );
            assert!(matches!(
                coordinator.prepare_version_publication(&observed),
                Err(Error::ClusterReferenceConflict)
            ));
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn mixed_version_publication_reserves_only_absent_identities_before_rehash() {
        let result = (|| -> Result<()> {
            let mut coordinator = coordinator_with_version_slots(7)?;
            let committed = MutationResource::inode(InodeId::try_from(2)?);
            let initial = MutationResource::inode(InodeId::try_from(7)?);
            let new = MutationResource::inode(InodeId::try_from(8)?);
            let next = MutationResource::inode(InodeId::try_from(9)?);
            assert_eq!(coordinator.resource_versions.slots.len(), 16);
            let mut observed = ObservedResourceVersionSet::new(0, &coordinator.mount());
            observed.include(committed, ResourceVersion(1))?;
            observed.include(initial, ResourceVersion::INITIAL)?;
            observed.include(new, ResourceVersion::INITIAL)?;
            let publication = coordinator.prepare_version_publication(&observed)?;
            assert_eq!(coordinator.resource_versions.slots.len(), 16);
            assert_eq!(coordinator.resource_versions.occupied, 8);
            coordinator.resource_versions.publish(publication);
            assert_eq!(coordinator.resource_version(committed), ResourceVersion(2));
            assert_eq!(coordinator.resource_version(initial), ResourceVersion(1));
            assert_eq!(coordinator.resource_version(new), ResourceVersion(1));

            let mut observed = ObservedResourceVersionSet::new(1, &coordinator.mount());
            observed.include(committed, ResourceVersion(2))?;
            observed.include(next, ResourceVersion::INITIAL)?;
            let publication = coordinator.prepare_version_publication(&observed)?;
            assert_eq!(coordinator.resource_versions.slots.len(), 32);
            assert_eq!(coordinator.resource_versions.occupied, 9);
            assert_eq!(coordinator.resource_version(committed), ResourceVersion(2));
            assert_eq!(coordinator.resource_version(next), ResourceVersion::INITIAL);
            coordinator.resource_versions.publish(publication);
            assert_eq!(coordinator.resource_version(committed), ResourceVersion(3));
            assert_eq!(coordinator.resource_version(next), ResourceVersion(1));
            assert_eq!(coordinator.resource_version(new), ResourceVersion(1));
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }
}
