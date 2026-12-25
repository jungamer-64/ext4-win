//! Mount-local key publication, serialized with filesystem commits but issuing no storage I/O.

use crate::error::{Error, Result};
use crate::memory;
use crate::protection::fscrypt::{FscryptKeyIdentifier, FscryptKeySet, FscryptMasterKey};
use crate::volume::session::{
    CommitAcquisition, CommittedEpoch, MutationCoordinatorState, MutationResource,
    ObservedResourceVersionSet, ResourceVersionPublication,
};
use alloc::vec::Vec;

use super::session::PublishedEpochId;
use super::{CommitLease, MutationLease, VisibilityLease};

/// Replacement key snapshot resolved against one committed key-set version.
///
/// Key material is mount-local. Publishing this change does not journal or persist it, and
/// unmounting discards it. Removing an absent identifier succeeds without granting data access.
#[derive(Debug)]
pub struct ResolvedKeyChange {
    /// Exclusive intent and freshness requirements for the key snapshot.
    observed: ObservedResourceVersionSet,
    /// Complete successor, erased if preparation is abandoned.
    keys: FscryptKeySet,
}

impl ResolvedKeyChange {
    /// Resolves insertion of an already validated master key.
    /// # Errors
    /// Returns stale epoch, duplicate identifier, or allocation failures before publication.
    pub fn add(
        epoch: &CommittedEpoch,
        coordinator: &MutationCoordinatorState,
        ticket: u64,
        key: FscryptMasterKey,
    ) -> Result<Self> {
        let mut change = Self::snapshot(epoch, coordinator, ticket)?;
        change.keys.insert(key)?;
        Ok(change)
    }

    /// Resolves removal of one identifier, including an identifier already absent.
    /// # Errors
    /// Returns stale epoch or allocation failures before publication.
    pub fn remove(
        epoch: &CommittedEpoch,
        coordinator: &MutationCoordinatorState,
        ticket: u64,
        identifier: FscryptKeyIdentifier,
    ) -> Result<Self> {
        let mut change = Self::snapshot(epoch, coordinator, ticket)?;
        drop(change.keys.remove(identifier)?);
        Ok(change)
    }

    /// Captures the sole authoritative key snapshot and its resource version together.
    /// # Errors
    /// Returns a stale epoch or allocation failure.
    fn snapshot(
        epoch: &CommittedEpoch,
        coordinator: &MutationCoordinatorState,
        ticket: u64,
    ) -> Result<Self> {
        if coordinator.published_epoch() != epoch.publication_id() {
            return Err(Error::StaleReadContext);
        }
        let mut observed = ObservedResourceVersionSet::new(ticket, &coordinator.mount());
        observed.include(
            MutationResource::KEY_SET,
            coordinator.resource_version(MutationResource::KEY_SET),
        )?;
        Ok(Self {
            observed,
            keys: epoch.fscrypt_keys.try_clone()?,
        })
    }

    /// Resource/version snapshot used to acquire the exclusive key-set intent.
    #[must_use]
    pub const fn observed_resources(&self) -> &ObservedResourceVersionSet {
        &self.observed
    }

    /// Consumes a matching key-set intent after revalidating its observed version.
    /// # Errors
    /// Returns a mismatched ticket or a changed key set before reserving publication authority.
    pub fn reserve(
        self,
        intent: MutationLease,
        coordinator: &MutationCoordinatorState,
    ) -> Result<ReservedKeyChange> {
        coordinator.consume_intent(intent, self.observed.ticket())?;
        if !coordinator.revalidate(&self.observed) {
            return Err(Error::ClusterReferenceConflict);
        }
        Ok(ReservedKeyChange { resolved: self })
    }
}

/// Key successor protected by its exclusive key-set resource intent.
#[derive(Debug)]
pub struct ReservedKeyChange {
    /// Version-revalidated successor owned until commit preparation or abandonment.
    resolved: ResolvedKeyChange,
}

impl ReservedKeyChange {
    /// Preallocates one successor epoch under the matching serialized commit grant.
    ///
    /// The serialized commit lane keeps checkpoint completion from replacing this successor.
    /// It grants ordering authority only; a key change does not make a journal transaction.
    /// # Errors
    /// Returns mismatched grants, stale keys/epoch, a pending checkpoint, or allocation failure.
    pub fn prepare(
        self,
        commit: CommitLease,
        coordinator: &mut MutationCoordinatorState,
        current: &CommittedEpoch,
    ) -> Result<PreparedKeyChange> {
        coordinator.prepare_publication(
            commit,
            self.resolved.observed.ticket(),
            |coordinator, claim| self.prepare_under_claim(coordinator, current, claim),
        )
    }

    /// Builds the version delta and successor epoch under the claim so that publication
    /// itself needs no allocation.
    /// # Errors
    /// Rejects changed observations or a predecessor that is no longer ready and current.
    /// Preparing versions, advancing the sequence and retaining shared state can also fail.
    fn prepare_under_claim(
        self,
        coordinator: &mut MutationCoordinatorState,
        current: &CommittedEpoch,
        claim: CommitAcquisition,
    ) -> Result<PreparedKeyChange> {
        if !coordinator.revalidate(&self.resolved.observed) {
            return Err(Error::ClusterReferenceConflict);
        }
        let expected_epoch = coordinator.key_change_predecessor(current)?;
        let versions = coordinator.prepare_version_publication(&self.resolved.observed)?;
        let epoch = CommittedEpoch::prepared(
            current,
            current.sequence().next()?,
            current.superblock,
            self.resolved.keys,
            current
                .clusters
                .as_ref()
                .map(|clusters| clusters.try_acquire().map_err(memory::shared_failure))
                .transpose()?,
            current.homes.with_installed(Vec::new())?,
            Vec::new(),
        )?;
        Ok(PreparedKeyChange {
            claim,
            expected_epoch,
            epoch,
            versions,
        })
    }
}

/// Fully prepared mount-key publication; dropping it leaves keys unchanged and retains the
/// acquisition. Explicit abort consumes the successor before another operation can be admitted.
#[derive(Debug)]
pub struct PreparedKeyChange {
    /// Mutation whose exclusive grants protect this publication.
    claim: CommitAcquisition,
    /// Published epoch that must still be current at the consuming transition.
    expected_epoch: PublishedEpochId,
    /// Complete successor requiring no allocation during the swap.
    epoch: CommittedEpoch,
    /// Key-resource freshness publication, prepared under commit serialization.
    versions: ResourceVersionPublication,
}

impl PreparedKeyChange {
    /// Consumes an unpublished key successor and revokes its preparation and visibility authority.
    /// # Errors
    /// Returns the error and reusable successor for a foreign or superseded coordinator.
    #[expect(
        clippy::result_large_err,
        reason = "rejected abort retains secret-owned preparation without allocating"
    )]
    pub fn abort(
        self,
        coordinator: &mut MutationCoordinatorState,
    ) -> core::result::Result<(), (Error, Self)> {
        if let Err(error) = coordinator.abort_prepared(self.epoch.mount, self.claim) {
            return Err((error, self));
        }
        Ok(())
    }

    /// Publishes keys and their dependency version without allocation or storage I/O.
    /// # Errors
    /// Consumes the visibility grant on either outcome. Rejection returns the unpublished key
    /// successor, which can be explicitly aborted against its owning coordinator.
    #[expect(
        clippy::result_large_err,
        reason = "publication rejection returns the secret-owned successor without allocating"
    )]
    pub fn publish(
        self,
        visibility: VisibilityLease,
        coordinator: &mut MutationCoordinatorState,
    ) -> core::result::Result<CommittedEpoch, (Error, Self)> {
        if let Err((error, versions)) = coordinator.publish_keys(
            visibility,
            self.claim,
            self.expected_epoch,
            &self.epoch,
            self.versions,
        ) {
            return Err((error, Self { versions, ..self }));
        }
        Ok(self.epoch)
    }
}
