//! Windows request dispatch implementations.

/// Concrete driver mutation pass borrowing one operation-owned CNG execution context.
pub(crate) type DriverMutationPass<'storage, 'epoch, 'crypto> =
    ext4_core::MutationResolvePass<'storage, 'epoch, 'crypto>;

pub(crate) mod admission;
pub(crate) mod create;
pub(crate) mod dispatch;
pub(crate) mod ea;
pub(crate) mod file_info;
pub(crate) mod file_system_control;
pub(crate) mod fsctl;
pub(crate) mod operation;
pub(crate) mod paging_file;
pub(crate) mod quota;
pub(crate) mod reparse;
pub(crate) mod security;
pub(crate) mod volume_info;

mod cluster_control;
mod retrieval;
mod volume_health;

mod administration_control;

/// Metadata reads use the same stream allocation as data I/O for this actor pass.
pub(crate) enum OpenedInode<'pass> {
    /// Requires the normal namespace and link-count checks.
    Linked(ext4_core::NodeId),
    /// Lends the exact displaced file until the operation returns or suspends.
    Retained(crate::state::RetainedStreamLoan<'pass>),
}
