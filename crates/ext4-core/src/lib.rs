//! `no_std` ext4 domain for the Windows kernel driver.
//!
//! This crate owns ext4 on-disk validation, traversal, and journaled mutation.
//! It does not expose Windows types, NTSTATUS values, IRPs, or driver lifetime
//! state.

#![no_std]
#![forbid(unsafe_code)]
#![feature(allocator_ext)]
#![feature(try_with_capacity)]
#![feature(vec_push_within_capacity)]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod disk;
mod disk_format;
mod error;
mod memory;
mod order;
mod protection;
mod volume;

pub use disk::block::{BlockSize, ByteOffset, DeviceLength};
pub use disk::storage::{
    CompletedStorageTransfer, MAX_GROUP_TRANSFERS, PendingStorageTransfer, StorageCompletion,
    StorageReadScope, StorageRequest, StorageRequestIdentity, StorageTarget, TransferGroup,
    TransferPeer,
};
pub use disk_format::acl::{AclGroup, AclKind, AclPermissions, AclUser, Ext4Access, PosixAcl};
pub use disk_format::group::DescriptorChecksumSeed;
pub use disk_format::inode::{
    Ext4Gid, Ext4LinkCount, Ext4Owner, Ext4Permissions, Ext4Security, Ext4Times, Ext4Timestamp,
    Ext4Uid, FileAllocationSize, FileOffset, FileSize, InodeGeneration, InodeId,
    NewDirectoryMetadata, NewFileMetadata, NewSymlinkMetadata, ReadBytes, SpecialInode,
    SpecialInodeKind, SymlinkTarget,
};
pub use disk_format::name::{DirectoryCasefold, Ext4Name};
pub use disk_format::quota::{
    Ext4ProjectId, ProjectAttributes, ProjectEdit, QuotaBlocks, QuotaBytes, QuotaEdit, QuotaGrace,
    QuotaInodeLimits, QuotaInodes, QuotaKind, QuotaMode, QuotaPolicy, QuotaRecord,
    QuotaSpaceLimits, QuotaSubject, UserQuotaEvent,
};
pub use disk_format::superblock::{
    BlockGroupId, ClusterAddress, ClusterCount, ClusterSize, CompatibleFeatures, Ext4VolumeLabel,
    ExtVolumeSignature, FilesystemFeature, FilesystemFeatures, FilesystemUuid, FreeClusterCount,
    IncompatibleFeatures, JournalUuid, ReadOnlyCompatibleFeatures,
};
pub use disk_format::xattr::{XattrName, XattrNamespace, XattrSet, XattrValue};
pub use error::{Error, Result};
pub use order::heap_sort_by;
pub use protection::crypto::CryptographicOperation;
pub use protection::fscrypt::{
    FscryptFileNonce, FscryptKeyIdentifier, FscryptKeyPresence, FscryptKeySet, FscryptMasterKey,
};
pub use protection::verity::{
    FsverityBlockSize, FsverityEnable, FsverityHashAlgorithm, FsveritySalt, FsveritySignature,
};
pub use volume::{
    Acceptance, AcceptedMutation, AttributeSpace, CheckpointPublication, ChildLookup,
    CleanCloseDurability, CleanCloseOperation, CleanCloseTransition, CleanJournalDurability,
    CleanJournalRecordPhase, CommitDurability, CommitRecordPhase, CommittedEpoch,
    CommittedOpenContext, CommittedReadContext, CommittedReadPass, CommittedTransaction,
    CompletedMount, ContiguousFileStorage, DataAllocationRun, DataWriteLease, DeviceWriteAccess,
    DirectoryChild, DirectoryEntry, DirectoryEntryTarget, DirectoryNode, DirectoryNodeId,
    DirectoryReadOperation, DirectoryReadTransition, DirectoryReader, DirectoryScanCursor,
    EpochReadOperation, EpochReadPass, EpochSequence, ExternalJournalProbeOperation,
    ExternalJournalProbeOutcome, ExternalJournalProbeTransition, ExternalJournalRequirement,
    FileNode, FileNodeId, HardLinkEntry, HardLinkNodeId, HardLinks, HomeBlockCompletion,
    HomeBlockDurability, InodeAttributes, JournalGoal, JournalPayloadDurability, JournalWork,
    MediaAccess, MediaVerificationOperation, MediaVerificationOutcome, MediaVerificationTransition,
    MetadataCache, MetadataCacheAccess, MmpChange, MmpCompletion, MmpDeadline, MmpEffect, MmpEvent,
    MmpFailure, MmpLease, MmpOperation, MmpOwner, MmpRenewal, MmpRenewingLease, MmpTime,
    MmpTransition, MountAccess, MountEvent, MountFailure, MountMediaOutcome, MountOperation,
    MountProbeOperation, MountProbeTransition, MountTransition, MountedProfile,
    MutationCompletionDurability, MutationCoordinatorState, MutationIntent, MutationIntents,
    MutationLease, MutationResolution, MutationResolveContext, MutationResolveOperation,
    MutationResolvePass, MutationResolveReady, MutationResolveTransition, MutationResource,
    NamespaceDestination, NodeDataPolicy, NodeId, NodeMetadataSnapshot, NodeMetadataUpdate,
    NodeObservation, ObservedResourceVersionSet, PayloadExtension, PendingCleanJournalDurability,
    PendingCommitDurability, PendingTrim, PendingWrites, PreparedTrim, ProbedMount,
    ReadOnlyRecovery, ReadTransition, RecoveryMemoryLimit, ReservedKeyChange, ReservedMutation,
    ResolvedKeyChange, ResolvedMutation, ResourceVersion, RetainedLinkIdentity, RetainedNode,
    RetainedNodeReclaim, RetainedTimeUpdate, RetainedWriteAttribute, RetainedWriteTimes,
    ScannedDirectoryEntry, StorageEvent, StorageRequestSequence, StorageRequestSequenceStep,
    SymlinkNode, SymlinkNodeId, TRIM_BATCH_BYTES, TRIM_BATCH_RANGES, TransactionDirectory,
    TransactionFile, TransactionHardLinkSource, TransactionNode, TransactionSymlink, TrimAdmission,
    TrimAlignment, TrimBatchResult, TrimCompletion, TrimCompletionMismatch, TrimCursor,
    TrimFailure, TrimIoOutcome, TrimRange, TrimRequest, TrimScanOperation, TrimScanTransition,
    TrimSelection, ValidatedExternalJournal, VolumeGeometry, VolumeIdentity, WriteAdmission,
    WrittenMutation, ZeroRangeAllocation,
};
