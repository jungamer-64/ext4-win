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

impl<'pass> OpenedInode<'pass> {
    /// Borrows the owner only for this resolution pass, before any lower I/O suspension.
    /// # Errors
    /// Refuses a stale stream, unavailable loan or exhausted stream reference.
    fn select(
        opened: &crate::state::OpenedObject<'_>,
        volume: &'pass crate::state::MountedVolumeAccess<'_>,
    ) -> crate::kernel::status::DriverResult<Self> {
        use crate::state::RegularFileBacking;
        if let ext4_core::NodeId::File(_) = opened.node()
            && let RegularFileBacking::Retained(loan) =
                volume.regular_file_backing(opened.file_control_block())?
        {
            return Ok(Self::Retained(loan));
        }
        Ok(Self::Linked(opened.node()))
    }

    fn id(&self) -> ext4_core::NodeId {
        match self {
            Self::Linked(node) => *node,
            Self::Retained(loan) => ext4_core::NodeId::File(loan.owner().file()),
        }
    }

    /// # Errors
    /// Propagates allocation identity, inode decoding and xattr failures.
    fn metadata(
        &self,
        read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
    ) -> ext4_core::Result<(ext4_core::NodeMetadataSnapshot, ext4_core::XattrSet)> {
        match self {
            Self::Linked(node) => read.load_node_metadata_and_xattrs(*node),
            Self::Retained(loan) => read.load_retained_metadata_and_xattrs(loan.owner()),
        }
    }

    /// # Errors
    /// Returns invalid ACL, stale stream or metadata I/O failure.
    fn access(
        &self,
        read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
    ) -> ext4_core::Result<ext4_core::Ext4Access> {
        use ext4_core::CommittedReadPass;
        match self {
            Self::Linked(node) => read.load_access(*node),
            Self::Retained(loan) => read.load_retained_access(loan.owner()),
        }
    }
}
