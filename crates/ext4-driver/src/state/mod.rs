//! Driver-local lifecycle and open-object state.

use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::fmt;
use core::marker::{PhantomData, PhantomPinned};
use core::mem::MaybeUninit;
use core::num::NonZeroU32;
use core::pin::Pin;
use core::ptr::NonNull;
#[cfg(test)]
use core::sync::atomic::AtomicUsize;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
#[cfg(test)]
use std::sync::{Mutex, MutexGuard};

use crate::metadata::WindowsNodeMetadata;
use crate::namespace::WindowsName;
use ext4_core::{
    ByteOffset, CheckpointPublication, ClusterSize, CompletedMount, DeviceLength, DirectoryNodeId,
    DirectoryScanCursor, Ext4Name, FileNodeId, FileOffset, FscryptKeyIdentifier,
    FscryptKeyPresence, InodeId, MountedProfile, MutationLease, MutationResolvePass,
    NewDirectoryMetadata, NewFileMetadata, NodeId, ReservedMutation, ResolvedMutation,
    VolumeGeometry, VolumeIdentity, XattrName, XattrValue,
};
use wdk_sys::{
    DO_DEVICE_INITIALIZING, DO_DIRECT_IO, FILE_OBJECT, LARGE_INTEGER, LINK_SHARE_ACCESS,
    PDEVICE_OBJECT, PDRIVER_OBJECT, SHARE_ACCESS, STATUS_SUCCESS, UNICODE_STRING,
};
#[cfg(not(test))]
use wdk_sys::{LIST_ENTRY, PNOTIFY_SYNC, STATUS_PENDING};

use crate::irp::reactor::ReactorTarget;
use crate::irp::{
    ActiveFileObject, ByteRangeLockKey, CompletionReactor, CreateDeletion, DataIoKind,
    DeleteAccess, DispatchTarget, ExistingOperationAccess, FileAttributesWriteAccess,
    GrantedAccess, NamespaceReplacementAccess, OplockCreatePolicy, ReceivedIrp,
    RegularFileWriteAccess, RequestEntry, RequestorProcess, ShareAccess, ValidDataLengthAccess,
};
use crate::kernel::cng::CngOperation;
use crate::kernel::fatal::KernelWideInconsistency;
use crate::kernel::ffi;
use crate::kernel::operational_trace::OperationalTrace;
use crate::kernel::status::{DriverError, DriverResult};
use crate::kernel::storage::{MountedStorage, MountedStorageRoute};
use crate::kernel::stream::{NodeStream, StreamContext, StreamSizes, VolumeStream};
use crate::memory::{self, DriverVec, InPlaceInitialization};

mod control_device;
mod directory_notification;
mod directory_search;
pub(crate) use directory_search::{
    DirectoryPattern, DirectoryScanKind, DirectoryScanPlan, DirectorySearch,
};
mod closed_handle;
pub(crate) use closed_handle::{ClosedHandle, ClosedHandles};
mod cluster_mobility;
mod file_control_block;
mod file_control_block_ledger;
mod file_object_shares;
use cluster_mobility::ClusterMobility;
mod handle_times;
use handle_times::HandleTimestampState;
pub(crate) use handle_times::{AutomaticTimeUpdate, HandleTimestampPolicy};
mod kernel_object;
mod mounted_volume_device;
mod open_object;
mod opened_aliases;
pub(crate) use opened_aliases::OpenedAliases;
mod opened_location;
use opened_location::{LinkDeletionOutcome, OpenedLocations};
pub(crate) use opened_location::{
    LinkHandleUse, LinkLease, OpenedLocationLease, PreparedLinkRename,
};
mod volume;
mod volume_runtime;

use control_device::DeviceExtensionHeader;
pub(crate) use control_device::*;
#[cfg(test)]
use control_device::{ControlDeviceLifecycle, ControlDevicePhase, RetirementAdmission};
pub(crate) use directory_notification::*;
#[cfg(test)]
use file_control_block::NativeFileByteRange;
pub(crate) use file_control_block::*;
pub(crate) use file_control_block_ledger::{
    CompletedStreamCacheDrain, CompletedVolumeLockStreamDrain, ExistingNodeOpenPolicy,
    ExistingStreamResidency, FileObjectCacheLease, FrozenStream, NewFileControlBlockAdmission,
    OpenNamespaceLink, OplockMutationLease, OplockStreamLease, PagingFileSetupLease,
    PagingStreamLease, PreparedFileReplacement, PreparedStreamCacheDrain, PreparedStreamDeletion,
    PreparedStreamPublication, PreparedStreamRelocation, PreparedStreamSizeChange,
    PreparedStreamSizeChanges, PreparedStreamWriteOpen, RegularFileBacking, RetainedStreamLoan,
    StreamCacheLease, StreamDeletionLease, StreamFreezeLease, StreamGrowthCopy,
    StreamPublicationPreparation, StreamRelocationLease, StreamSizeChangeLease,
    StreamSizeChangePlan, StreamSizeIntent, StreamWriteOpenLease, VolumeLockStreamDrainLease,
};
use file_control_block_ledger::{FileControlBlockLedger, FileControlBlockShareCheck};
use file_object_shares::{DeleteSharing, FileObjectShares, HandleRelease};
pub(crate) use file_object_shares::{HandleReleaseGeneration, NodeHandleOccupancy, ShareClaim};
pub(crate) use kernel_object::*;
#[cfg(test)]
use mounted_volume_device::shutdown_registration_status;
pub(crate) use mounted_volume_device::*;
use open_object::FileDeletionCause;
pub(crate) use open_object::*;
#[cfg(test)]
use open_object::{OpenedHandleKind, OpenedHandleState, select_close_release_plan};
#[cfg(test)]
use volume::MountedVolumeState;
pub(crate) use volume::*;
pub(crate) use volume_runtime::{
    EpochLease, EpochPublicationSlot, MutationActivityLease, VolumeRuntime,
};

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::with_test_directory;
#[cfg(test)]
pub(crate) use volume_runtime::host_mount_fixture::with_mounted_volume;
