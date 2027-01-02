//! File object IRP handlers and file information packing boundary.

use alloc::boxed::Box;
use core::{num::NonZeroUsize, ptr::NonNull};

use crate::metadata::{
    WindowsAttributes, WindowsNodeMetadata, WindowsOverlay, WindowsReparsePoint,
};
use crate::namespace::{LinkChange, WindowsName};
use ext4_core::{
    ChildLookup, CommittedReadPass, DirectoryNodeId, Ext4LinkCount, Ext4Name, Ext4Permissions,
    Ext4Security, Ext4Times, Ext4Timestamp, FileAllocationSize, FileNodeId, FileOffset, FileSize,
    HardLinkNodeId, HardLinks, NamespaceDestination, NodeId, StorageRequest, StorageTarget,
};
use wdk_sys::LARGE_INTEGER;

use crate::irp::{
    ActiveFileObject, ActiveIrp, CreateDeletion, DataIoKind, DirectoryChangeFilter,
    DirectoryEntryEmission, DirectoryInformationClass, DirectoryWatchScope,
    FileAttributesWriteAccess, IrpBufferLength, IrpCompletion, NamespaceOplockPlan,
    NamespaceParent, NamespaceParentOplockEffect, NamespaceReplacementAccess, OwnedIrp,
    PendingIrpLease, QueryFileInformationClass, ReadStartingPoint, RegularFileWriteAccess,
    SetFileOperation, SetFileStack, WriteStartingPoint,
};
use crate::kernel::status::{DriverError, DriverResult};
use crate::memory::{self, DriverVec};
use crate::state::{
    AutomaticTimeUpdate, CleanupStart, ClosedHandle, DeleteReadonlyPolicy, DirectoryChange,
    DirectoryChangeAction, DirectoryCursor, DirectoryNotificationRegistration, DirectoryPattern,
    DirectoryScanKind, DirectoryScanPlan, FileCleanupDisposition, FileControlBlock,
    FileDeleteTarget, HandleReleaseGeneration, HandleTimestampPolicy, LinkDeletionInformation,
    LinkHandleUse, MountedVolumeAccess, MountedVolumeDevice, NodeHandleOccupancy, OpenedAliases,
    OpenedDirectory, OpenedFileObject, OpenedLocation, OpenedObject, OpenedRegularFile,
    PagingStreamLease, PendingFileDeletion, PreparedFilePositionPublication, PreparedLinkRename,
    PreparedStreamDeletion, RawVolumeOperationKind, RawVolumeTarget, VolumeHandleCleanup,
    release_cancelled_file_control_block, release_file_control_block,
};
use crate::wire::{LittleEndianInput, LittleEndianOutput, WireByteLen, WireOffset, WireRange};

use super::DriverMutationPass;
use directory::{
    align_to_eight, clear_record, field_offset, record_field_offset, utf16_byte_len,
    windows_time_quad, wire_offset, wire_range, write_utf16,
};
use query::{
    FileMetadata, FileMetadataKind, FileMetadataReparsePoint, metadata_from_node,
    query_file_information, reparse_tag, windows_time,
};
use set::{UTF16_BACKSLASH, regular_file_size, set_file_information};
pub(crate) use set::{advance_valid_data_length, set_valid_data_length};

mod data;
mod directory;
mod dispatch;
mod lifecycle;
mod query;
mod set;

pub(crate) use data::*;
pub(crate) use directory::*;
pub(crate) use dispatch::*;
pub(crate) use lifecycle::*;
pub(crate) use query::{pack_open_query, query_posix_stat, query_stat};
pub(crate) use set::*;

#[cfg(test)]
mod test_support;
