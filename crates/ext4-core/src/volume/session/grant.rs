//! Single-use capabilities issued by the mounted session coordinator.

use super::{EpochSequence, MountIdentity};

/// Exclusive ownership of every resource intent requested by one resolved mutation.
#[derive(Debug)]
pub struct MutationLease {
    /// Mount whose coordinator issued this authority.
    mount: MountIdentity,
    /// FIFO mutation ticket retained across stale-plan re-resolution.
    ticket: u64,
}

impl MutationLease {
    /// Constructed only by the owning coordinator after external gate arbitration.
    pub(super) fn new(mount: MountIdentity, ticket: u64) -> Self {
        Self { mount, ticket }
    }
    /// Checks the issuing session; either outcome consumes this lease.
    /// # Errors
    /// Returns a conflict if the grant belongs to another mount.
    pub(super) fn consume(self, mount: &MountIdentity) -> crate::Result<u64> {
        if &self.mount != mount {
            return Err(crate::Error::ClusterReferenceConflict);
        }
        Ok(self.ticket)
    }

    /// Observes the scheduler ticket without duplicating the one-shot lease.
    #[must_use]
    pub const fn ticket(&self) -> u64 {
        self.ticket
    }
}

/// The identity of one commit acquisition. A scheduler can cancel precisely
/// this acquisition while it is unprepared, even after delivering its lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitAcquisition {
    /// Issuing filesystem session.
    mount: MountIdentity,
    /// Operation retaining the resource reservation.
    ticket: u64,
    /// Unique within the issuing session.
    generation: CommitGeneration,
}

impl CommitAcquisition {
    /// Scheduler identity for FIFO arbitration. Multiple acquisitions may
    /// correspond to one operation after re-resolution.
    #[must_use]
    pub const fn ticket(self) -> u64 {
        self.ticket
    }
}

/// Monotonic acquisition sequence private to one coordinator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct CommitGeneration(u64);

impl CommitGeneration {
    /// Never issue an identity that could alias a prior grant after wraparound.
    /// # Errors
    /// Exhaustion leaves the generation and the available commit slot untouched.
    pub(super) fn issue(
        &mut self,
        mount: MountIdentity,
        ticket: u64,
    ) -> crate::Result<CommitAcquisition> {
        let generation = *self;
        self.0 = self
            .0
            .checked_add(1)
            .ok_or(crate::Error::ArithmeticOverflow)?;
        Ok(CommitAcquisition {
            mount,
            ticket,
            generation,
        })
    }
}

/// Exclusive authority to occupy the current journal commit slot.
#[derive(Debug)]
pub struct CommitLease {
    /// FIFO mutation ticket selected by commit arbitration.
    claim: CommitAcquisition,
}

impl CommitLease {
    /// Identifies the grant to withdraw if the scheduler cancels before preparation.
    #[must_use]
    pub const fn acquisition(&self) -> CommitAcquisition {
        self.claim
    }

    /// Constructed only by the coordinator after reserving the matching state transition.
    pub(super) fn new(claim: CommitAcquisition) -> Self {
        Self { claim }
    }
    /// Checks the issuing session; either outcome consumes this lease.
    /// # Errors
    /// Returns a conflict if the grant belongs to another mount.
    pub(super) fn consume(self, mount: &MountIdentity) -> crate::Result<CommitAcquisition> {
        if &self.claim.mount != mount {
            return Err(crate::Error::ClusterReferenceConflict);
        }
        Ok(self.claim)
    }

    /// Observes the scheduler ticket without duplicating the one-shot lease.
    #[must_use]
    pub const fn ticket(&self) -> u64 {
        self.claim.ticket
    }
}

/// Short exclusive authority to swap one durable epoch into reader visibility.
#[derive(Debug)]
pub struct VisibilityLease {
    /// FIFO mutation ticket whose durable values may be published.
    claim: CommitAcquisition,
}

impl VisibilityLease {
    /// Constructed only by the coordinator after reserving the matching state transition.
    pub(super) fn new(claim: CommitAcquisition) -> Self {
        Self { claim }
    }
    /// Checks the issuing session; either outcome consumes this lease.
    /// # Errors
    /// Returns a conflict if the grant belongs to another mount.
    pub(super) fn consume(self, mount: &MountIdentity) -> crate::Result<CommitAcquisition> {
        if &self.claim.mount != mount {
            return Err(crate::Error::ClusterReferenceConflict);
        }
        Ok(self.claim)
    }

    /// Observes the scheduler ticket without duplicating the one-shot lease.
    #[must_use]
    pub const fn ticket(&self) -> u64 {
        self.claim.ticket
    }
}

/// Exclusive authority to use the journal checkpoint slot independently of visibility.
#[derive(Debug)]
pub struct CheckpointLease {
    /// Mount whose coordinator issued this authority.
    mount: MountIdentity,
    /// Sequence of the visible epoch whose overlay is being checkpointed.
    epoch: EpochSequence,
}

impl CheckpointLease {
    /// Constructed only after the coordinator acquires its pending checkpoint.
    pub(super) fn new(mount: MountIdentity, epoch: EpochSequence) -> Self {
        Self { mount, epoch }
    }
    /// Checks the issuing session; either outcome consumes this lease.
    /// # Errors
    /// Returns a conflict if the grant belongs to another mount.
    pub(super) fn consume(self, mount: &MountIdentity) -> crate::Result<EpochSequence> {
        if &self.mount != mount {
            return Err(crate::Error::ClusterReferenceConflict);
        }
        Ok(self.epoch)
    }
}
