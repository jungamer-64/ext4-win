//! Single-use capabilities issued by the mounted session coordinator.

use super::MountIdentity;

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

/// Permission to write file data into clusters that no accepted epoch describes yet.
/// Discard and session close stay excluded until the mutation is accepted or
/// [`super::MutationCoordinatorState::abandon_writes`] returns the lease.
#[derive(Debug)]
#[must_use = "a lost lease keeps discard and session close excluded for the rest of the mount"]
pub struct DataWriteLease {
    /// Mount whose coordinator counts this writer.
    pub(super) mount: MountIdentity,
}
