//! Pass-local metadata views for recovery and mounted operations.

use super::block_group::ClusterReferenceIndex;
use super::session::{
    CommittedEpoch, MutationResource, PublishedEpochId, ReadObservations, ResourceVersion,
    ResourceVersionTable,
};
use crate::disk::storage::{OperationDevice, StorageTranscript};
use crate::disk_format::inode::InodeId;
use crate::disk_format::superblock::Superblock;
use crate::memory::FallibleVec;
use crate::protection::fscrypt::FscryptKeySet;
use crate::{Error, Result};
use alloc::vec::Vec;

/// A pass-local read dependency recorder; no mutation or publication authority is exposed.
#[derive(Debug)]
struct ReadObservation<'pass, 'state> {
    /// Dependencies owned by the suspended read operation.
    observed: &'pass mut ReadObservations,
    /// Current committed versions for this pass.
    versions: &'state ResourceVersionTable,
}

/// Whether a pass has consumed mount-key authority while building its result.
#[derive(Clone, Copy, Debug)]
enum KeySetDependency {
    /// No operation in this pass has depended on a master key.
    Independent,
    /// Mutation reservation and serialized commit preparation must revalidate the key version.
    Required,
}

/// Recovery has no publication, an observing reader cannot claim allocation
/// ownership, and only a resolving operation borrows the epoch's allocation state.
#[derive(Debug)]
enum ViewOrigin<'pass, 'state> {
    /// Mount-private ownership is available after allocation validation.
    Recovery(Option<&'state ClusterReferenceIndex>),
    /// Publication selected for native preflight or one mutation resolution pass. A mutation
    /// records its payload dependencies, because a later pass may run at another epoch.
    Resolving(
        &'state CommittedEpoch,
        Option<&'pass mut Vec<MutationResource>>,
    ),
    /// Reusable transcript checked against resource versions at each resumption.
    Reading(PublishedEpochId, ReadObservation<'pass, 'state>),
}

/// Ephemeral read facade reconstructed for each completion-driven resolve pass.
///
/// It borrows immutable epoch state and an operation-owned storage transcript; it is never stored
/// in a lower completion context.
#[derive(Debug)]
pub(super) struct EpochReadView<'storage, 'epoch> {
    /// Current plain directory bindings. Detached views must walk the directory.
    pub(super) links: Option<super::metadata_cache::ExactLinks<'storage>>,
    /// Only observing passes with current raw cache access can reuse checked leaves.
    pub(super) leaves: Option<&'storage mut crate::disk_format::extent::LeafCache>,
    /// Last successful lookup, never carried into a resumed pass or a different epoch.
    pub(super) lookup: Option<super::operation::LookupInode>,
    /// Retains key usage across the remainder of mutation resolution, including plaintext staging.
    key_dependency: KeySetDependency,
    /// Only a live observing pass can record resource versions.
    origin: ViewOrigin<'storage, 'epoch>,
    /// Concrete operation storage view.
    pub(super) device: OperationDevice<'storage>,
    /// Current validated superblock snapshot.
    pub(super) superblock: Superblock,
    /// Immutable key snapshot selected by the epoch lease.
    pub(super) fscrypt_keys: &'epoch FscryptKeySet,
}

impl<'storage, 'epoch> EpochReadView<'storage, 'epoch> {
    /// Builds a view of an already committed epoch.
    pub(super) fn committed(
        device: OperationDevice<'storage>,
        epoch: &'epoch CommittedEpoch,
    ) -> Self {
        Self {
            lookup: None,
            leaves: None,
            links: None,
            key_dependency: KeySetDependency::Independent,
            device,
            superblock: epoch.superblock,
            fscrypt_keys: &epoch.fscrypt_keys,
            origin: ViewOrigin::Resolving(epoch, None),
        }
    }

    /// Uses the same publication for the overlay and the binding index.
    pub(super) fn cached(
        transcript: &'storage mut StorageTranscript,
        access: super::metadata_cache::MetadataCacheAccess<'storage>,
    ) -> Self
    where
        'storage: 'epoch,
    {
        let epoch = access.epoch();
        let cache = access.into_read_access();
        let device = OperationDevice::with_overlay(transcript, epoch, Some(cache.blocks));
        Self {
            links: cache.links,
            ..Self::committed(device, epoch)
        }
    }

    /// Retains every dependency used to interpret payloads across a resolver restart.
    pub(super) fn resolving(
        transcript: &'storage mut StorageTranscript,
        access: super::metadata_cache::MetadataCacheAccess<'storage>,
        dependencies: &'storage mut Vec<MutationResource>,
    ) -> Self
    where
        'storage: 'epoch,
    {
        Self {
            origin: ViewOrigin::Resolving(access.epoch(), Some(dependencies)),
            ..Self::cached(transcript, access)
        }
    }

    /// Borrows validated mount-private metadata before the first live epoch exists.
    pub(super) const fn recovery(
        device: OperationDevice<'storage>,
        superblock: Superblock,
        fscrypt_keys: &'epoch FscryptKeySet,
        clusters: Option<&'epoch ClusterReferenceIndex>,
    ) -> Self {
        Self {
            lookup: None,
            leaves: None,
            links: None,
            key_dependency: KeySetDependency::Independent,
            device,
            superblock,
            fscrypt_keys,
            origin: ViewOrigin::Recovery(clusters),
        }
    }

    /// Returns the publication that authorized this view, when already mounted.
    pub(super) const fn published_epoch(&self) -> Option<PublishedEpochId> {
        match &self.origin {
            ViewOrigin::Reading(id, _) => Some(*id),
            ViewOrigin::Resolving(epoch, _) => Some(epoch.publication_id()),
            ViewOrigin::Recovery(_) => None,
        }
    }

    /// Constructs a read view whose lower bytes are checked against committed inode versions.
    pub(super) fn observing(
        transcript: &'storage mut StorageTranscript,
        access: super::metadata_cache::MetadataCacheAccess<'storage>,
        versions: &'epoch ResourceVersionTable,
        observed: &'storage mut ReadObservations,
    ) -> Self
    where
        'storage: 'epoch,
    {
        let epoch = access.epoch();
        let cache = access.into_read_access();
        let device = OperationDevice::with_overlay(transcript, epoch, Some(cache.blocks));
        Self {
            origin: ViewOrigin::Reading(
                epoch.publication_id(),
                ReadObservation { observed, versions },
            ),
            device,
            superblock: epoch.superblock,
            fscrypt_keys: &epoch.fscrypt_keys,
            lookup: None,
            leaves: cache.leaves,
            links: cache.links,
            key_dependency: KeySetDependency::Independent,
        }
    }

    /// Distinguishes a committed reader from the mount and mutation views.
    pub(super) const fn tracks_read_observations(&self) -> bool {
        matches!(self.origin, ViewOrigin::Reading(..))
    }

    /// Records an inode dependency before mapping or reading its disk representation.
    /// # Errors
    /// Returns allocation failure before issuing an inode-dependent lower read.
    pub(super) fn observe_inode(&mut self, inode: InodeId) -> Result<()> {
        self.observe_resource(MutationResource::inode(inode))
    }

    /// Records a resource version when the view tracks observations. Observing the key set
    /// also marks it as required, even without a version tracker.
    /// # Errors
    /// The observation set can fail to retain the resource. On failure this call does not
    /// mark a new key dependency.
    pub(super) fn observe_resource(&mut self, resource: MutationResource) -> Result<()> {
        match &mut self.origin {
            ViewOrigin::Reading(_, observation) => observation
                .observed
                .include(resource, || observation.versions.version(resource))?,
            ViewOrigin::Resolving(_, Some(dependencies)) => {
                if !dependencies.contains(&resource) {
                    dependencies.try_push(resource)?;
                }
            }
            ViewOrigin::Resolving(_, None) | ViewOrigin::Recovery(_) => {}
        }
        if resource == MutationResource::KEY_SET {
            self.key_dependency = KeySetDependency::Required;
        }
        Ok(())
    }

    /// Key snapshot dependency checked before a mutation enters its serialized commit.
    pub(super) const fn key_dependency(&self) -> Option<MutationResource> {
        match self.key_dependency {
            KeySetDependency::Independent => None,
            KeySetDependency::Required => Some(MutationResource::KEY_SET),
        }
    }

    /// Current inode version for decoded directory progress, absent during mount or resolution.
    pub(super) fn inode_version(&self, inode: InodeId) -> Option<ResourceVersion> {
        let ViewOrigin::Reading(_, observation) = &self.origin else {
            return None;
        };
        Some(observation.versions.version(MutationResource::inode(inode)))
    }

    /// Returns the committed allocation ownership required by mutation resolution.
    /// # Errors
    ///
    /// Returns [`Error::ClusterReferenceConflict`] whenever this view has no cluster index.
    pub(super) fn committed_clusters(&self) -> Result<&'epoch ClusterReferenceIndex> {
        match &self.origin {
            ViewOrigin::Recovery(clusters) => *clusters,
            ViewOrigin::Resolving(epoch, _) => {
                epoch.clusters.as_ref().map(ext4_shared::Shared::get)
            }
            ViewOrigin::Reading(..) => None,
        }
        .ok_or(Error::ClusterReferenceConflict)
    }
}
