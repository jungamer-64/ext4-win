//! Mounted metadata epochs, resource versions, and publication.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::block_group::ClusterReferenceIndex;
use super::node::{DirectoryNodeId, NodeId};
use super::ordered_tail::OrderedTail;
use super::pending_home::{PendingHomeOverlay, PendingHomes};
use super::pending_release::PendingReleases;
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
mod journal;
pub use grant::{DataWriteLease, MutationLease};
use journal::JournalState;
pub use journal::{JournalGoal, JournalWork};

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
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct MutationResource {
    /// Resource domain kept private from the scheduler.
    domain: MutationResourceDomain,
    /// Domain-local stable identity.
    identity: u64,
}

/// Internal domain of a mutation resource.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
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

/// Dependency retained through reservation. Only updates publish a new version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MutationIntent {
    /// Keep the observed value stable until this mutation finishes.
    Observe(MutationResource),
    /// Replace the value under exclusive ownership.
    Update(MutationResource),
}

impl MutationIntent {
    /// Ordering and deduplication use the identity independently of permission.
    const fn resource(self) -> MutationResource {
        match self {
            Self::Observe(resource) | Self::Update(resource) => resource,
        }
    }
}

/// Scheduler-owned claims in identity order, without borrowing a pending mutation.
#[derive(Debug, Eq, PartialEq)]
pub struct MutationIntents(Vec<MutationIntent>);

impl MutationIntents {
    /// Shared claim for retrying a file read invalidated by a concurrent publication.
    /// The scheduler must order it with updates of the same inode. This neither pins
    /// a storage image nor replaces epoch validation when an I/O completes.
    /// # Errors
    /// Returns [`Error::OutOfMemory`] if the claim cannot be retained.
    pub fn observe_file(file: super::node::FileNodeId) -> Result<Self> {
        Self::collect(core::iter::once(MutationIntent::Observe(
            MutationResource::inode(file.inode()),
        )))
    }

    /// Combines observations and updates of one identity into a single exclusive claim.
    /// # Errors
    /// Returns capacity or allocation failure before any claim can be granted.
    pub fn collect(intents: impl ExactSizeIterator<Item = MutationIntent>) -> Result<Self> {
        let mut claims = Vec::new();
        claims
            .try_reserve_exact(intents.len())
            .map_err(|_| Error::OutOfMemory)?;
        for intent in intents {
            let resource = intent.resource();
            if claims
                .last()
                .is_none_or(|last: &MutationIntent| last.resource() < resource)
            {
                claims.try_push(intent)?;
                continue;
            }
            match claims.binary_search_by_key(&resource, |claim| claim.resource()) {
                Ok(index) => {
                    if matches!(intent, MutationIntent::Update(_)) {
                        *claims.get_mut(index).ok_or(Error::InvalidWriteRange)? = intent;
                    }
                }
                Err(index) => claims.try_insert(index, intent)?,
            }
        }
        Ok(Self(claims))
    }

    /// Shared observations may pass one another, but never a queued or held update.
    #[must_use]
    pub fn conflicts_with(&self, other: &Self) -> bool {
        let mut left = self.0.iter().copied().peekable();
        let mut right = other.0.iter().copied().peekable();
        while let (Some(&a), Some(&b)) = (left.peek(), right.peek()) {
            match a.resource().cmp(&b.resource()) {
                core::cmp::Ordering::Less => {
                    left.next();
                }
                core::cmp::Ordering::Greater => {
                    right.next();
                }
                core::cmp::Ordering::Equal => {
                    if !matches!(
                        (a, b),
                        (MutationIntent::Observe(_), MutationIntent::Observe(_))
                    ) {
                        return true;
                    }
                    left.next();
                    right.next();
                }
            }
        }
        false
    }
}

/// Dependency recorded at resolution, before scheduler admission.
#[derive(Clone, Copy, Debug)]
struct ObservedIntent {
    /// Strongest claim on this identity.
    intent: MutationIntent,
    /// First observed version, including dependencies that will not advance.
    version: ResourceVersion,
}

/// Resource set and versions recorded by one resolved mutation.
#[derive(Debug)]
pub struct ObservedResourceVersionSet {
    /// Origin retained independently of on-disk UUID and local sequence numbers.
    pub(super) mount: MountIdentity,
    /// FIFO ticket retained across version-mismatch re-resolution.
    ticket: u64,
    /// Unique claims ordered by resource identity.
    entries: Vec<ObservedIntent>,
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
        self.record(MutationIntent::Update(resource), version)
    }

    /// A later update upgrades a shared dependency without replacing its freshness witness.
    /// # Errors
    /// Propagates insertion failure before any disk effect.
    pub(crate) fn record(
        &mut self,
        intent: MutationIntent,
        version: ResourceVersion,
    ) -> Result<()> {
        let resource = intent.resource();
        let entry = ObservedIntent { intent, version };
        if self
            .entries
            .last()
            .is_none_or(|last| last.intent.resource() < resource)
        {
            return self.entries.try_push(entry);
        }
        match self
            .entries
            .binary_search_by_key(&resource, |item| item.intent.resource())
        {
            Ok(index) => {
                if matches!(intent, MutationIntent::Update(_)) {
                    self.entries
                        .get_mut(index)
                        .ok_or(Error::InvalidWriteRange)?
                        .intent = intent;
                }
                Ok(())
            }
            Err(index) => self.entries.try_insert(index, entry),
        }
    }

    /// Detaches just the claims while keeping versions with the mutation for revalidation.
    /// # Errors
    /// Returns allocation failure before scheduling.
    pub fn intents(&self) -> Result<MutationIntents> {
        MutationIntents::collect(self.entries.iter().map(|entry| entry.intent))
    }

    /// FIFO ticket preserved when a stale plan returns to resolution.
    #[must_use]
    pub const fn ticket(&self) -> u64 {
        self.ticket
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
    fn reserve_observed(&mut self, observed: &[ObservedIntent]) -> Result<()> {
        let spare = self
            .slots
            .len()
            .checked_div(2)
            .ok_or(Error::ArithmeticOverflow)?
            .saturating_sub(self.occupied);
        let updates = observed.iter().filter_map(|entry| match entry.intent {
            MutationIntent::Update(resource) => Some(resource),
            MutationIntent::Observe(_) => None,
        });
        let additional = if observed.len() > spare && !self.slots.is_empty() {
            updates
                .filter(|resource| self.entry(*resource).is_none())
                .count()
        } else {
            updates.count()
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

    /// Consumes slot increments prepared in the same step.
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
    /// Free clusters that cannot be reused yet.
    pub(super) releases: PendingReleases,
    /// Immutable virtual recovery bytes; absent for writable mounts.
    recovery: Option<ext4_shared::Shared<super::recovery::RecoveryOverlay>>,
}

/// Values in which a successor epoch can differ from its predecessor.
pub(super) struct EpochSuccessor {
    /// Identity that follows the predecessor.
    pub(super) sequence: EpochSequence,
    /// Counters, label and checksum policy.
    pub(super) superblock: Superblock,
    /// Mount-scoped keys.
    pub(super) fscrypt_keys: FscryptKeySet,
    /// Allocation ownership.
    pub(super) clusters: Option<ext4_shared::Shared<ClusterReferenceIndex>>,
    /// Images that home blocks do not hold yet.
    pub(super) homes: PendingHomes,
    /// Free clusters that cannot be reused yet.
    pub(super) releases: PendingReleases,
    /// Blocks whose image is new in this epoch.
    pub(super) installed: Vec<BlockAddress>,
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
            releases: PendingReleases::none(),
            recovery,
        }
    }

    /// Combines successor values with the identity and authority of this mount.
    /// # Errors
    /// Returns reference exhaustion before any publication when retaining recovery data.
    pub(super) fn prepared(current: &Self, successor: EpochSuccessor) -> Result<Self> {
        let EpochSuccessor {
            sequence,
            superblock,
            fscrypt_keys,
            clusters,
            homes,
            releases,
            installed,
        } = successor;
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
            releases,
            recovery: current
                .recovery
                .as_ref()
                .map(|overlay| overlay.try_acquire().map_err(crate::memory::shared_failure))
                .transpose()?,
        })
    }

    /// Prepares a successor with the same contents and other keys.
    /// # Errors
    /// Returns allocation or reference exhaustion, or an exhausted epoch sequence.
    pub(super) fn with_keys(&self, fscrypt_keys: FscryptKeySet) -> Result<Self> {
        Self::prepared(
            self,
            EpochSuccessor {
                sequence: self.sequence.next()?,
                superblock: self.superblock,
                fscrypt_keys,
                clusters: self.shared_clusters()?,
                homes: self.homes.with_installed(Vec::new())?,
                releases: self.releases.try_acquire()?,
                installed: Vec::new(),
            },
        )
    }

    /// Prepares a successor with the same contents after a checkpoint made the homes and the
    /// freed clusters of earlier epochs current.
    /// # Errors
    /// Returns allocation or reference exhaustion, or an exhausted epoch sequence.
    pub(super) fn checkpointed(&self, through: EpochSequence) -> Result<Self> {
        let sequence = self.sequence.next()?;
        Self::prepared(
            self,
            EpochSuccessor {
                sequence,
                superblock: self.superblock,
                fscrypt_keys: self.fscrypt_keys.try_clone()?,
                clusters: self.shared_clusters()?,
                homes: self.homes.checkpointed(through, sequence)?,
                releases: self.releases.checkpointed(through)?,
                installed: Vec::new(),
            },
        )
    }

    /// Shares the allocation ownership of this epoch.
    /// # Errors
    /// Returns reference exhaustion.
    fn shared_clusters(&self) -> Result<Option<ext4_shared::Shared<ClusterReferenceIndex>>> {
        self.clusters
            .as_ref()
            .map(|clusters| clusters.try_acquire().map_err(memory::shared_failure))
            .transpose()
    }

    /// Whether some free clusters become reusable only after a checkpoint. An allocation that
    /// runs out of space can then succeed on a later attempt.
    #[must_use]
    pub const fn has_pending_releases(&self) -> bool {
        !self.releases.is_empty()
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
        version: impl FnOnce() -> ResourceVersion,
    ) -> Result<()> {
        if self.entries().any(|entry| entry.resource == resource) {
            return Ok(());
        }
        let entry = ObservedResourceVersion {
            resource,
            version: version(),
        };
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
            observed.include(entry.resource, || entry.version)?;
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
/// The scheduler selects candidates; this coordinator validates and publishes them.
/// Each grant belongs to this mount session and is consumed even when a transition rejects it.
#[derive(Debug)]
pub struct MutationCoordinatorState {
    /// Allocation admission reservations remain independent of committed ownership.
    pub(super) trims: super::trim::TrimReservations,
    /// Fixed media authority; key-publication grants do not widen it.
    access: super::MediaAccess,
    /// Current published epoch.
    epoch: PublishedEpochId,
    /// Log owner and the progress of accepted epochs.
    journal: JournalState,
    /// Mutations whose data writes may be in flight.
    writers: usize,
    /// Last data block of the newest accepted write. Its owner can extend it without a read
    /// until another write or a checkpoint could give the block different contents.
    ordered_tail: Option<OrderedTail>,
    /// Monotonic FIFO ticket assigned to the next mutation admission.
    next_ticket: u64,
    /// Indexed committed resource versions, expanded before publication.
    resource_versions: ResourceVersionTable,
}

impl MutationCoordinatorState {
    /// Irreversibly revokes this session after loss of media ownership. A fresh mount must observe
    /// ownership and recover storage; issued grants and unfinished journal steps do not
    /// reconstruct the retired journal cursor or authorize another publication.
    pub fn revoke_media_ownership(&mut self) {
        self.journal.fence();
        self.ordered_tail = None;
    }

    /// Requires the mounted session's independently revocable media ownership.
    /// # Errors
    /// Returns ownership loss after the one-way fence transition.
    pub(super) const fn require_session_authority(&self) -> Result<()> {
        if self.journal.is_fenced() {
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
        self.epoch
    }

    /// Identity of this session, including after its authority has been fenced.
    pub(super) const fn mount(&self) -> MountIdentity {
        self.published_epoch().mount
    }

    /// Pairs publication authority with the admitted media journal, when one exists.
    /// # Errors
    /// Returns a journal whose geometry cannot hold any transaction.
    pub(super) fn new(
        journal: Option<Journal<Checkpointed>>,
        current: &CommittedEpoch,
    ) -> Result<Self> {
        Ok(Self {
            trims: super::trim::TrimReservations::new(),
            access: current.access,
            epoch: current.publication_id(),
            journal: JournalState::new(journal, current.sequence)?,
            writers: 0,
            ordered_tail: None,
            next_ticket: 0,
            resource_versions: ResourceVersionTable::empty(),
        })
    }

    /// Requires the exact epoch that a publication would succeed.
    /// # Errors
    /// Rejects lost media ownership and a foreign or superseded epoch.
    pub(super) fn require_current(&self, current: &CommittedEpoch) -> Result<()> {
        self.require_session_authority()?;
        if self.epoch != current.publication_id() {
            return Err(Error::StaleReadContext);
        }
        Ok(())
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
    /// reference exhaustion while retaining discard and release exclusions.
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
            exclusions: super::trim::AllocationExclusions::observe(&self.trims, &epoch.releases)?,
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

    /// Transaction limits of this session's log.
    /// # Errors
    /// Returns write protection for a session without a journal.
    pub(super) fn journal_capacity(&self) -> Result<crate::disk_format::journal::JournalCapacity> {
        self.journal.capacity()
    }

    /// Last epoch that belongs to a sealed transaction.
    pub(super) const fn sealed_epoch(&self) -> EpochSequence {
        self.journal.sealed()
    }

    /// Counts a mutation whose data writes are about to start, and lets its first write continue
    /// the block that the preceding write left incomplete.
    /// # Errors
    /// Returns an exhausted writer count or an inconsistent write list.
    pub(super) fn admit_writes(
        &mut self,
        requests: &mut Vec<crate::StorageRequest>,
    ) -> Result<DataWriteLease> {
        let writers = self
            .writers
            .checked_add(1)
            .ok_or(Error::ArithmeticOverflow)?;
        if !requests.is_empty()
            && let Some(tail) = self.ordered_tail.take()
        {
            tail.join_next_run(requests)?;
        }
        self.writers = writers;
        Ok(DataWriteLease {
            mount: self.mount(),
        })
    }

    /// Ends the data writes of a mutation that is not going to be accepted. Every request that
    /// was submitted must have completed.
    /// # Errors
    /// Rejects a lease of another mount.
    pub fn abandon_writes(&mut self, lease: DataWriteLease) -> Result<()> {
        if lease.mount != self.mount() {
            return Err(Error::ClusterReferenceConflict);
        }
        self.writers = self
            .writers
            .checked_sub(1)
            .ok_or(Error::ClusterReferenceConflict)?;
        Ok(())
    }

    /// Size of the running transaction with the supplied blocks, or `None` if it has no room.
    /// # Errors
    /// Rejects lost ownership, a superseded epoch and a mutation that no transaction can hold.
    pub(super) fn join_running(
        &self,
        current: &CommittedEpoch,
        blocks: impl ExactSizeIterator<Item = BlockAddress>,
    ) -> Result<Option<usize>> {
        self.require_current(current)?;
        self.journal.joined_size(current, blocks)
    }

    /// Makes a prepared successor current. The caller prepared every part in the same step.
    pub(super) fn publish_accepted(
        &mut self,
        successor: &CommittedEpoch,
        versions: ResourceVersionPublication,
        running: usize,
        deltas: crate::disk_format::journal::fast_commit::DeltaBatch,
        ordered_tail: Option<OrderedTail>,
    ) {
        self.epoch = successor.publication_id();
        self.journal.accept(successor.sequence, running, deltas);
        self.ordered_tail = ordered_tail;
        self.resource_versions.publish(versions);
    }

    /// Makes a successor current that differs only in its mount-local keys.
    pub(super) fn publish_keys(
        &mut self,
        successor: &CommittedEpoch,
        versions: ResourceVersionPublication,
    ) {
        self.epoch = successor.publication_id();
        self.resource_versions.publish(versions);
    }

    /// Current committed version of one resource.
    pub(crate) fn resource_version(&self, resource: MutationResource) -> ResourceVersion {
        self.resource_versions.version(resource)
    }

    /// Revalidates every resource observed by a resolved mutation.
    pub(crate) fn revalidate(&self, observed: &ObservedResourceVersionSet) -> bool {
        self.require_session_authority().is_ok()
            && self.mount() == observed.mount
            && observed.entries.iter().all(|entry| {
                self.resource_versions.version(entry.intent.resource()) == entry.version
            })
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
            if let MutationIntent::Update(resource) = entry.intent {
                delta.try_push(self.resource_versions.prepare_increment(resource)?)?;
            }
        }
        Ok(ResourceVersionPublication {
            delta,
            epoch: self.published_epoch().sequence.next()?,
        })
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {

    use super::{
        EpochSequence, FilesystemUuid, InodeId, JournalState, MountIdentity,
        MutationCoordinatorState, MutationResource, ObservedResourceVersionSet, PublishedEpochId,
        ReadObservations, ResourceVersion, ResourceVersionPublication, ResourceVersionTable,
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
            epoch: PublishedEpochId {
                mount: MountIdentity::new()?,
                sequence: EpochSequence::INITIAL,
                filesystem: FilesystemUuid::from_bytes([0x37; 16]),
            },
            journal: JournalState::new(None, EpochSequence::INITIAL)?,
            writers: 0,
            ordered_tail: None,
            next_ticket: 0,
            resource_versions,
        })
    }

    #[test]
    fn shared_dependencies_keep_their_version_until_an_update_wins() {
        let result = (|| -> Result<()> {
            let mut coordinator = coordinator_with_version_slots(4)?;
            let ancestor = MutationResource::inode(InodeId::try_from(40)?);
            let leaf = MutationResource::inode(InodeId::try_from(41)?);
            let mut observed = ObservedResourceVersionSet::new(0, &coordinator.mount());
            observed.record(
                super::MutationIntent::Observe(leaf),
                ResourceVersion::INITIAL,
            )?;
            observed.record(
                super::MutationIntent::Observe(ancestor),
                ResourceVersion::INITIAL,
            )?;
            observed.include(leaf, ResourceVersion::INITIAL)?;
            observed.record(
                super::MutationIntent::Observe(leaf),
                ResourceVersion::INITIAL,
            )?;
            let mut sibling = ObservedResourceVersionSet::new(1, &coordinator.mount());
            sibling.record(
                super::MutationIntent::Observe(ancestor),
                ResourceVersion::INITIAL,
            )?;
            assert!(!observed.intents()?.conflicts_with(&sibling.intents()?));
            let publication = coordinator.prepare_version_publication(&observed)?;
            coordinator.resource_versions.publish(publication);
            assert!(coordinator.revalidate(&sibling));
            assert_eq!(coordinator.resource_version(leaf), ResourceVersion(1));
            sibling.include(ancestor, ResourceVersion::INITIAL)?;
            assert!(observed.intents()?.conflicts_with(&sibling.intents()?));
            let publication = coordinator.prepare_version_publication(&sibling)?;
            coordinator.resource_versions.publish(publication);
            assert!(!coordinator.revalidate(&sibling));
            Ok(())
        })();
        assert_eq!(result, Ok(()));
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
            affected_read.include(committed, || ResourceVersion(1))?;
            let mut unrelated_read = ReadObservations::new();
            unrelated_read.include(unrelated, || ResourceVersion(1))?;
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
