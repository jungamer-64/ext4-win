//! Mount-local key publication. It issues no storage I/O and joins no journal transaction.

use crate::error::{Error, Result};
use crate::protection::fscrypt::{FscryptKeyIdentifier, FscryptKeySet, FscryptMasterKey};
use crate::volume::session::{
    CommittedEpoch, MutationCoordinatorState, MutationResource, ObservedResourceVersionSet,
};

use super::MutationLease;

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
    /// Version-revalidated successor owned until publication or abandonment.
    resolved: ResolvedKeyChange,
}

impl ReservedKeyChange {
    /// Publishes the keys and their dependency version in one step. Accepted changes that still
    /// await the journal stay where they are.
    /// # Errors
    /// Rejects lost session authority, a superseded epoch or a changed key set. Version and
    /// epoch preparation can also fail. No failure changes the visible keys.
    pub fn publish(
        self,
        coordinator: &mut MutationCoordinatorState,
        current: &CommittedEpoch,
    ) -> Result<CommittedEpoch> {
        coordinator.require_current(current)?;
        let versions = coordinator.prepare_version_publication(&self.resolved.observed)?;
        let successor = current.with_keys(self.resolved.keys)?;
        coordinator.publish_keys(&successor, versions);
        Ok(successor)
    }
}
