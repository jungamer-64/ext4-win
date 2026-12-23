//! Filesystem-control and information-class decoding.

use super::*;

/// PnP minor contracts that affect mounted-storage lifetime. Unknown minors retain the lower
/// stack's existing status and payload; these notifications carry no file-handle authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PnpMinor {
    /// Prepare a drained durable endpoint and close new-create admission.
    QueryRemove,
    /// Undo reversible removal preparation after lower cancellation completes.
    CancelRemove,
    /// Storage is no longer accessible; final deletion follows separately.
    SurpriseRemoval,
    /// Lower-stack removal permits physical retirement after all stream leases close.
    Remove,
    /// Payload and status belong exclusively to lower drivers.
    Other,
}

impl PnpMinor {
    /// Decodes WDM PnP minors without interpreting an unknown minor's parameters.
    pub(crate) const fn decode(raw: u8) -> Self {
        match raw {
            1 => Self::QueryRemove,
            2 => Self::Remove,
            3 => Self::CancelRemove,
            0x17 => Self::SurpriseRemoval,
            _ => Self::Other,
        }
    }

    /// Minors requiring this filesystem to seed STATUS_SUCCESS before lower delegation.
    pub(crate) const fn initializes_success(self) -> bool {
        matches!(
            self,
            Self::QueryRemove | Self::CancelRemove | Self::SurpriseRemoval | Self::Remove
        )
    }
}

/// Cache Manager MDL acquisition and release are distinct consuming operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub(crate) enum MdlAction {
    /// Acquire cached read pages.
    Read = 0,
    /// Return read pages to Cache Manager.
    ReadComplete = 1,
    /// Acquire writable cached pages.
    Write = 2,
    /// Commit dirty pages and return the write MDL chain.
    WriteComplete = 3,
}

/// Only page acquisition may enter the cancellable device mailbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MdlTransfer {
    /// Acquire readable cache pages.
    Read,
    /// Acquire writable cache pages within committed EOF.
    Write,
}

/// Immutable MDL acquisition captured before native execution, independently of mutable IRP unions.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MdlTransferRequest {
    /// Read-page or write-page acquisition protocol.
    action: MdlTransfer,
    /// Absolute logical offset whose conversion is checked before Cc sees it.
    start: FileOffset,
    /// Windows-representable request size.
    length: u32,
}
impl MdlTransferRequest {
    /// Establishes the complete captured range before any page ownership changes.
    /// # Errors
    /// Returns offset arithmetic or Windows count representation failure.
    pub(crate) fn try_new(
        action: MdlTransfer,
        start: FileOffset,
        length: usize,
    ) -> DriverResult<Self> {
        start.checked_add_len(length)?;
        i64::try_from(start.bytes()).map_err(|_| DriverError::InvalidParameter)?;
        Ok(Self {
            action,
            start,
            length: u32::try_from(length).map_err(|_| DriverError::InvalidBufferSize)?,
        })
    }
    /// Captured page acquisition protocol.
    pub(crate) const fn action(self) -> MdlTransfer {
        self.action
    }
    /// Absolute logical start captured at admission.
    pub(crate) const fn start(self) -> FileOffset {
        self.start
    }
    /// Windows byte count captured at admission.
    pub(crate) const fn length(self) -> u32 {
        self.length
    }
}

/// Allocation-free chain release runs before any cancellable queue admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MdlCompletion {
    /// Consume a read chain.
    Read,
    /// Consume a writable chain and mark its cache pages dirty.
    Write,
}

impl MdlAction {
    /// Decodes the Windows read/write minor-function bit contract.
    /// # Errors
    ///
    /// Returns invalid-parameter for unknown minor bits.
    pub(crate) fn decode(minor: u8, write: bool) -> DriverResult<Option<Self>> {
        const DPC: u8 = 1;
        const MDL: u8 = 2;
        const COMPLETE: u8 = 4;
        if minor & !(DPC | MDL | COMPLETE) != 0 {
            return Err(DriverError::InvalidParameter);
        }
        Ok(if minor & COMPLETE != 0 {
            Some(if write {
                Self::WriteComplete
            } else {
                Self::ReadComplete
            })
        } else if minor & MDL != 0 {
            Some(if write { Self::Write } else { Self::Read })
        } else {
            None
        })
    }
}

/// Decoded file-system-control minor function.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FileSystemControlMinorFunction {
    /// I/O Manager mount request.
    MountVolume,
    /// Kernel I/O Manager verification of an already mounted volume.
    VerifyVolume,
    /// User FSCTL request.
    UserFsRequest,
    /// Unsupported file-system-control minor function.
    Unsupported,
}

/// Decoded directory-control minor function.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirectoryControlMinorFunction {
    /// Directory enumeration request.
    QueryDirectory,
    /// Directory change notification request.
    NotifyChangeDirectory,
    /// Extended directory change notification request.
    NotifyChangeDirectoryEx,
    /// Unsupported directory-control minor function.
    Unsupported,
}

/// IRP_MN_MOUNT_VOLUME as a stack-location minor function byte.
pub(super) const MOUNT_VOLUME_MINOR_FUNCTION: u32 = 1;

/// Decoded user FSCTL code selected by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FsControlCode {
    /// Returns the mounted ext4 filesystem UUID.
    QueryVolumeIdentity,
    /// Observes declared format bits without granting mutation or feature-enable authority.
    QueryFeatures,
    /// Privileged mounted-volume free-space discard.
    TrimVolume,
    /// Query flags, generation and project for the opened inode.
    QueryInodeAttributes,
    /// Query Linux stat fields without read permission on the opened inode.
    QueryPosixStat,
    /// Conditional mode or ownership change with component-specific rights.
    SetPosixSecurity,
    /// List public user names or fetch a single value.
    QueryUserXattr,
    /// Apply a public user attribute edit.
    SetUserXattr,
    /// Interpret a Windows SID through the mounted identity mapping.
    ResolvePrincipal,
    /// Read one page of numeric quota records.
    ListQuota,
    /// Read the quota record of a SID held by the requestor.
    QueryOwnQuota,
    /// Change numeric quota policy.
    SetQuotaPolicy,
    /// Change the opened inode's project assignment.
    SetProject,
    /// Read ACLs with the exact projected security state.
    QueryPosixAcl,
    /// Apply a conditional ACL edit.
    SetPosixAcl,
    /// Change comparison state on an empty opened directory.
    SetDirectoryCasefold,
    /// Requests a legacy level-1 grant, which conflicts with an active stream mutation.
    RequestOplockLevel1,
    /// Requests a level-2 grant, distinct from accepting a downgrade during a break.
    RequestOplockLevel2,
    /// Starts a batch oplock rather than acknowledging a pending close.
    RequestBatchOplock,
    /// Acknowledges an existing break without waiting for new-grant admission.
    OplockBreakAcknowledge,
    /// Reports that the batch holder is closing in response to a break.
    OplockBatchAckClosePending,
    /// Observes break completion without asking for another grant.
    OplockBreakNotify,
    /// Acknowledges the break without accepting a level-2 oplock.
    OplockBreakAckNoLevel2,
    /// Requests a filter oplock through the same mutation gate as other new grants.
    RequestFilterOplock,
    /// The buffered request flags distinguish a new oplock from a break acknowledgment.
    RequestOplock,
    /// Starts volume-lock notification and drain for the requesting handle.
    LockVolume,
    /// Releases the volume lock and reports the unlock on success.
    UnlockVolume,
    /// Starts the volume-close protocol rather than simply releasing the lock.
    DismountVolume,
    /// Checks the mounted session without changing lock ownership.
    IsVolumeMounted,
    /// Validates a counted Windows path against the mounted namespace codec.
    IsPathnameValid,
    /// Enables extended raw I/O for one direct-volume handle; the request has no payload.
    AllowExtendedDasdIo,
    /// Maps virtual cluster numbers to retrieval runs, including holes.
    GetRetrievalPointers,
    /// Number of retrieval runs including sparse runs.
    GetRetrievalPointerCount,
    /// Potentially nonzero logical byte intervals.
    QueryAllocatedRanges,
    /// Valid data usage independent of the physical allocation map.
    QueryFileRegions,
    /// Windows allocation bitmap, in volume allocation-cluster coordinates.
    GetVolumeBitmap,
    /// Physical sector offset of allocation-cluster zero.
    GetRetrievalPointerBase,
    /// Exact physical relocation authorized through a direct volume handle.
    MoveFile,
    /// Per-FILE_OBJECT cluster-movement protection.
    MarkHandle,
    /// Query persistent filesystem-check health through a direct volume handle.
    IsVolumeDirty,
    /// Privileged persistent filesystem-check request.
    MarkVolumeDirty,
    /// Persistent zeroing of retired file allocation.
    SetZeroOnDeallocation,
    /// Persist sparse allocation policy.
    SetSparse,
    /// Clear a bounded file interval.
    SetZeroData,
    /// Kernel Filter Manager data-scan section lifetime.
    SetPurgeFailureMode,
    /// Reads reparse data for the opened node.
    GetReparsePoint,
    /// Sets reparse data after checking symbolic-link authority at dispatch.
    SetReparsePoint,
    /// Uses the same admission as a plain set but checks the existing tag in the transaction.
    SetReparsePointEx,
    /// Removes reparse data as a metadata mutation, not a link deletion.
    DeleteReparsePoint,
    /// Adds a key to the mounted filesystem after a requestor-context privilege check.
    AddEncryptionKey,
    /// Removes a key through the serialized key-set publication path.
    RemoveEncryptionKey,
    /// Reports key presence without publishing a new key set.
    GetEncryptionKeyStatus,
    /// Requests a verity tree for the selected file using a buffered enable argument.
    EnableVerity,
}

/// Oplock-control effect relevant to serialization with an admitted stream mutation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OplockControlAction {
    /// Requests a new oplock grant and must not cross an active stream mutation.
    Grant,
    /// Advances or observes an already established break and must remain available to drain it.
    BreakContinuation,
}

impl FsControlCode {
    /// Decodes the raw WDK control code at the IRP boundary.
    /// # Errors
    ///
    /// Returns invalid device request when `value` is not one of the supported Windows or ext4win
    /// FSCTL codes, the status MS-FSCC 2.2 assigns to a request this filesystem does not support.
    pub(super) fn from_raw(value: wdk_sys::ULONG) -> Result<Self, DriverError> {
        match value {
            ext4_security::QUERY_VOLUME_IDENTITY_FSCTL => Ok(Self::QueryVolumeIdentity),
            ext4_security::RESOLVE_PRINCIPAL_FSCTL => Ok(Self::ResolvePrincipal),
            ext4_control::TRIM_VOLUME_FSCTL => Ok(Self::TrimVolume),
            ext4_control::QUERY_FEATURES_FSCTL => Ok(Self::QueryFeatures),
            ext4_control::attributes::QUERY_USER_XATTR_FSCTL => Ok(Self::QueryUserXattr),
            ext4_control::attributes::SET_USER_XATTR_FSCTL => Ok(Self::SetUserXattr),
            ext4_control::quota::LIST_QUOTA_FSCTL => Ok(Self::ListQuota),
            ext4_control::quota::QUERY_OWN_QUOTA_FSCTL => Ok(Self::QueryOwnQuota),
            ext4_control::quota::SET_QUOTA_FSCTL => Ok(Self::SetQuotaPolicy),
            ext4_control::quota::SET_PROJECT_FSCTL => Ok(Self::SetProject),
            ext4_control::attributes::QUERY_POSIX_ACL_FSCTL => Ok(Self::QueryPosixAcl),
            ext4_control::attributes::SET_POSIX_ACL_FSCTL => Ok(Self::SetPosixAcl),
            ext4_security::SET_POSIX_SECURITY_FSCTL => Ok(Self::SetPosixSecurity),
            ext4_control::QUERY_INODE_ATTRIBUTES_FSCTL => Ok(Self::QueryInodeAttributes),
            ext4_control::stat::QUERY_POSIX_STAT_FSCTL => Ok(Self::QueryPosixStat),
            ext4_control::SET_DIRECTORY_CASEFOLD_FSCTL => Ok(Self::SetDirectoryCasefold),
            FSCTL_REQUEST_OPLOCK_LEVEL_1 => Ok(Self::RequestOplockLevel1),
            FSCTL_REQUEST_OPLOCK_LEVEL_2 => Ok(Self::RequestOplockLevel2),
            FSCTL_REQUEST_BATCH_OPLOCK => Ok(Self::RequestBatchOplock),
            FSCTL_OPLOCK_BREAK_ACKNOWLEDGE => Ok(Self::OplockBreakAcknowledge),
            FSCTL_OPBATCH_ACK_CLOSE_PENDING => Ok(Self::OplockBatchAckClosePending),
            FSCTL_OPLOCK_BREAK_NOTIFY => Ok(Self::OplockBreakNotify),
            FSCTL_OPLOCK_BREAK_ACK_NO_2 => Ok(Self::OplockBreakAckNoLevel2),
            FSCTL_REQUEST_FILTER_OPLOCK => Ok(Self::RequestFilterOplock),
            FSCTL_REQUEST_OPLOCK => Ok(Self::RequestOplock),
            FSCTL_LOCK_VOLUME => Ok(Self::LockVolume),
            FSCTL_UNLOCK_VOLUME => Ok(Self::UnlockVolume),
            FSCTL_DISMOUNT_VOLUME => Ok(Self::DismountVolume),
            FSCTL_IS_VOLUME_MOUNTED => Ok(Self::IsVolumeMounted),
            FSCTL_IS_PATHNAME_VALID => Ok(Self::IsPathnameValid),
            FSCTL_ALLOW_EXTENDED_DASD_IO => Ok(Self::AllowExtendedDasdIo),
            FSCTL_GET_RETRIEVAL_POINTERS => Ok(Self::GetRetrievalPointers),
            FSCTL_GET_RETRIEVAL_POINTER_COUNT => Ok(Self::GetRetrievalPointerCount),
            FSCTL_QUERY_ALLOCATED_RANGES => Ok(Self::QueryAllocatedRanges),
            FSCTL_QUERY_FILE_REGIONS => Ok(Self::QueryFileRegions),
            FSCTL_GET_VOLUME_BITMAP => Ok(Self::GetVolumeBitmap),
            FSCTL_GET_RETRIEVAL_POINTER_BASE => Ok(Self::GetRetrievalPointerBase),
            FSCTL_MOVE_FILE => Ok(Self::MoveFile),
            FSCTL_MARK_HANDLE => Ok(Self::MarkHandle),
            FSCTL_IS_VOLUME_DIRTY => Ok(Self::IsVolumeDirty),
            FSCTL_MARK_VOLUME_DIRTY => Ok(Self::MarkVolumeDirty),
            FSCTL_SET_SPARSE => Ok(Self::SetSparse),
            FSCTL_SET_ZERO_DATA => Ok(Self::SetZeroData),
            FSCTL_SET_ZERO_ON_DEALLOCATION => Ok(Self::SetZeroOnDeallocation),
            FSCTL_SET_PURGE_FAILURE_MODE => Ok(Self::SetPurgeFailureMode),
            FSCTL_GET_REPARSE_POINT => Ok(Self::GetReparsePoint),
            FSCTL_SET_REPARSE_POINT_EX => Ok(Self::SetReparsePointEx),
            FSCTL_SET_REPARSE_POINT => Ok(Self::SetReparsePoint),
            FSCTL_DELETE_REPARSE_POINT => Ok(Self::DeleteReparsePoint),
            FSCTL_EXT4WIN_ADD_ENCRYPTION_KEY => Ok(Self::AddEncryptionKey),
            FSCTL_EXT4WIN_REMOVE_ENCRYPTION_KEY => Ok(Self::RemoveEncryptionKey),
            FSCTL_EXT4WIN_GET_ENCRYPTION_KEY_STATUS => Ok(Self::GetEncryptionKeyStatus),
            FSCTL_EXT4WIN_ENABLE_VERITY => Ok(Self::EnableVerity),
            _ => Err(DriverError::InvalidDeviceRequest),
        }
    }

    /// Classifies an oplock FSCTL without duplicating FsRtl's complete payload validation.
    ///
    /// Only a complete flags field with ACK set and REQUEST clear selects the continuation
    /// lane. All other flag combinations use grant admission. FsRtl validates the full request.
    /// # Errors
    ///
    /// Returns invalid-device-request for a non-oplock control code.
    pub(crate) fn oplock_action(
        self,
        structured_input: &[u8],
    ) -> DriverResult<OplockControlAction> {
        match self {
            Self::RequestOplockLevel1
            | Self::RequestOplockLevel2
            | Self::RequestBatchOplock
            | Self::RequestFilterOplock => Ok(OplockControlAction::Grant),
            Self::OplockBreakAcknowledge
            | Self::OplockBatchAckClosePending
            | Self::OplockBreakNotify
            | Self::OplockBreakAckNoLevel2 => Ok(OplockControlAction::BreakContinuation),
            Self::RequestOplock => Ok(structured_oplock_action(structured_input)),
            Self::QueryVolumeIdentity
            | Self::QueryFeatures
            | Self::TrimVolume
            | Self::QueryUserXattr
            | Self::SetUserXattr
            | Self::ResolvePrincipal
            | Self::ListQuota
            | Self::QueryOwnQuota
            | Self::SetQuotaPolicy
            | Self::SetProject
            | Self::QueryPosixAcl
            | Self::SetPosixAcl
            | Self::SetPosixSecurity
            | Self::QueryInodeAttributes
            | Self::QueryPosixStat
            | Self::SetDirectoryCasefold
            | Self::LockVolume
            | Self::UnlockVolume
            | Self::DismountVolume
            | Self::IsVolumeMounted
            | Self::IsPathnameValid
            | Self::AllowExtendedDasdIo
            | Self::GetRetrievalPointers
            | Self::GetRetrievalPointerCount
            | Self::QueryAllocatedRanges
            | Self::QueryFileRegions
            | Self::GetVolumeBitmap
            | Self::GetRetrievalPointerBase
            | Self::MoveFile
            | Self::MarkHandle
            | Self::IsVolumeDirty
            | Self::MarkVolumeDirty
            | Self::SetSparse
            | Self::SetZeroData
            | Self::SetZeroOnDeallocation
            | Self::SetPurgeFailureMode
            | Self::GetReparsePoint
            | Self::SetReparsePointEx
            | Self::SetReparsePoint
            | Self::DeleteReparsePoint
            | Self::AddEncryptionKey
            | Self::RemoveEncryptionKey
            | Self::GetEncryptionKeyStatus
            | Self::EnableVerity => Err(DriverError::InvalidDeviceRequest),
        }
    }
}

/// Byte offset of `REQUEST_OPLOCK_INPUT_BUFFER::Flags` in the documented buffered ABI.
const REQUEST_OPLOCK_FLAGS_OFFSET: usize = 8;
/// Complete prefix required to inspect `REQUEST_OPLOCK_INPUT_BUFFER::Flags`.
const REQUEST_OPLOCK_FLAGS_END: usize = 12;
/// Selects a new grant, even when the acknowledgment bit is also present.
const REQUEST_OPLOCK_INPUT_FLAG_REQUEST: u32 = 0x0000_0001;
/// Selects a break acknowledgment only when the request bit is clear.
const REQUEST_OPLOCK_INPUT_FLAG_ACK: u32 = 0x0000_0002;

/// Selects the break-continuation lane only for an unambiguous structured ACK.
fn structured_oplock_action(input: &[u8]) -> OplockControlAction {
    let Some(bytes) = input.get(REQUEST_OPLOCK_FLAGS_OFFSET..REQUEST_OPLOCK_FLAGS_END) else {
        return OplockControlAction::Grant;
    };
    let Ok(flags) = <&[u8; 4]>::try_from(bytes) else {
        return OplockControlAction::Grant;
    };
    let flags = u32::from_le_bytes(*flags);
    if flags & REQUEST_OPLOCK_INPUT_FLAG_ACK != 0 && flags & REQUEST_OPLOCK_INPUT_FLAG_REQUEST == 0
    {
        OplockControlAction::BreakContinuation
    } else {
        OplockControlAction::Grant
    }
}

/// Legacy level-1 grant, carried by a buffered control rather than the structured request.
const FSCTL_REQUEST_OPLOCK_LEVEL_1: wdk_sys::ULONG = buffered_file_system_control(0);
/// Legacy level-2 grant. Break acknowledgments use separate control codes.
const FSCTL_REQUEST_OPLOCK_LEVEL_2: wdk_sys::ULONG = buffered_file_system_control(1);
/// Batch grant sent to FsRtl, distinct from the close-pending acknowledgment.
const FSCTL_REQUEST_BATCH_OPLOCK: wdk_sys::ULONG = buffered_file_system_control(2);
/// Continues a pending break without asking the scheduler for a new grant.
const FSCTL_OPLOCK_BREAK_ACKNOWLEDGE: wdk_sys::ULONG = buffered_file_system_control(3);
/// Batch acknowledgment that reports a close in progress.
const FSCTL_OPBATCH_ACK_CLOSE_PENDING: wdk_sys::ULONG = buffered_file_system_control(4);
/// Routes a break observer without reading a structured request buffer.
const FSCTL_OPLOCK_BREAK_NOTIFY: wdk_sys::ULONG = buffered_file_system_control(5);
/// Break acknowledgment that declines conversion to level 2.
const FSCTL_OPLOCK_BREAK_ACK_NO_2: wdk_sys::ULONG = buffered_file_system_control(20);
/// Legacy filter grant, classified before the stream mutation check.
const FSCTL_REQUEST_FILTER_OPLOCK: wdk_sys::ULONG = buffered_file_system_control(23);
/// Buffered grant or acknowledgment selected by `REQUEST_OPLOCK_INPUT_BUFFER::Flags`.
const FSCTL_REQUEST_OPLOCK: wdk_sys::ULONG = buffered_file_system_control(144);

/// `FSCTL_LOCK_VOLUME`, from `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 6, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
const FSCTL_LOCK_VOLUME: wdk_sys::ULONG = buffered_file_system_control(6);
/// `FSCTL_UNLOCK_VOLUME`, from `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 7, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
const FSCTL_UNLOCK_VOLUME: wdk_sys::ULONG = buffered_file_system_control(7);
/// `FSCTL_DISMOUNT_VOLUME`, from `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 8, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
const FSCTL_DISMOUNT_VOLUME: wdk_sys::ULONG = buffered_file_system_control(8);
/// `FSCTL_IS_VOLUME_MOUNTED`, from `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 10, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
const FSCTL_IS_VOLUME_MOUNTED: wdk_sys::ULONG = buffered_file_system_control(10);
/// `FSCTL_IS_PATHNAME_VALID`, whose input is `PATHNAME_BUFFER`.
const FSCTL_IS_PATHNAME_VALID: wdk_sys::ULONG = buffered_file_system_control(11);
/// `FSCTL_ALLOW_EXTENDED_DASD_IO`, from
/// `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 32, METHOD_NEITHER, FILE_ANY_ACCESS)`.
const FSCTL_ALLOW_EXTENDED_DASD_IO: wdk_sys::ULONG = neither_file_system_control(32);
/// `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 28, METHOD_NEITHER, FILE_ANY_ACCESS)`.
const FSCTL_GET_RETRIEVAL_POINTERS: wdk_sys::ULONG = neither_file_system_control(28);
/// STARTING_VCN_INPUT_BUFFER with a fixed ULONG reply.
const FSCTL_GET_RETRIEVAL_POINTER_COUNT: u32 = neither_file_system_control(266);
/// Both FILE_ALLOCATED_RANGE_BUFFER arrays are in requestor memory.
const FSCTL_QUERY_ALLOCATED_RANGES: u32 =
    neither_file_system_control(51) | (FILE_READ_ACCESS << 14);
/// Optional FILE_REGION_INPUT and buffered FILE_REGION_OUTPUT.
const FSCTL_QUERY_FILE_REGIONS: u32 = buffered_file_system_control(161);
/// The allocation bitmap uses requestor memory, not a buffered reply.
const FSCTL_GET_VOLUME_BITMAP: wdk_sys::ULONG = neither_file_system_control(27);
/// Returns the physical sector offset of allocation cluster zero in a buffered reply.
const FSCTL_GET_RETRIEVAL_POINTER_BASE: wdk_sys::ULONG = buffered_file_system_control(141);
/// Carries the source handle and target cluster range for a privileged relocation.
const FSCTL_MOVE_FILE: wdk_sys::ULONG = buffered_file_system_control(29);
/// Marks the current file object, optionally protecting its clusters from relocation.
const FSCTL_MARK_HANDLE: wdk_sys::ULONG = buffered_file_system_control(63);
/// Reads the persistent check status without requesting a change.
const FSCTL_IS_VOLUME_DIRTY: wdk_sys::ULONG = buffered_file_system_control(30);
/// Requests a persistent check marker after volume-management authorization.
const FSCTL_MARK_VOLUME_DIRTY: wdk_sys::ULONG = buffered_file_system_control(12);
/// Requests zeroing when the file releases allocated space.
const FSCTL_SET_ZERO_ON_DEALLOCATION: wdk_sys::ULONG = buffered_file_system_control(101);
/// Buffered sparse marker, with access checked against the open.
const FSCTL_SET_SPARSE: wdk_sys::ULONG = buffered_file_system_control(49);
/// Zeroing also requires FILE_WRITE_DATA in the control code.
const FSCTL_SET_ZERO_DATA: wdk_sys::ULONG =
    buffered_file_system_control(50) | (wdk_sys::FILE_WRITE_DATA << 14);
/// Mounted dispatch handles this synchronously, before ordinary FSCTL queueing.
const FSCTL_SET_PURGE_FAILURE_MODE: wdk_sys::ULONG = buffered_file_system_control(156);
/// `FSCTL_GET_REPARSE_POINT`, from `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 42, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
const FSCTL_GET_REPARSE_POINT: wdk_sys::ULONG = 589_992;
/// `FSCTL_SET_REPARSE_POINT`, from `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 41, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
const FSCTL_SET_REPARSE_POINT: wdk_sys::ULONG = 589_988;
/// Extended set with an existing-tag precondition.
const FSCTL_SET_REPARSE_POINT_EX: wdk_sys::ULONG = buffered_file_system_control(259);
/// `FSCTL_DELETE_REPARSE_POINT`, from `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 43, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
const FSCTL_DELETE_REPARSE_POINT: wdk_sys::ULONG = 589_996;

/// Device type placed in the upper 16 bits of a filesystem control code.
const FILE_DEVICE_FILE_SYSTEM: wdk_sys::ULONG = 0x0000_0009;
/// Transfer method for controls that use the shared system buffer.
const METHOD_BUFFERED: wdk_sys::ULONG = 0;
/// Transfer method for requestor addresses without an I/O Manager system buffer.
const METHOD_NEITHER: wdk_sys::ULONG = 3;
/// No access bits in the control code; individual operations can still require privilege.
const FILE_ANY_ACCESS: wdk_sys::ULONG = 0;
/// Access field used for controls requiring a data read, such as verity enablement.
const FILE_READ_ACCESS: wdk_sys::ULONG = 1;
/// Access field required by key-set changes and zero-data requests.
const FILE_WRITE_ACCESS: wdk_sys::ULONG = 2;
/// ext4win private function code for adding an fscrypt key.
const EXT4WIN_ADD_ENCRYPTION_KEY_FUNCTION: wdk_sys::ULONG = 0x900;
/// ext4win private function code for removing an fscrypt key.
const EXT4WIN_REMOVE_ENCRYPTION_KEY_FUNCTION: wdk_sys::ULONG = 0x901;
/// ext4win private function code for fscrypt key status.
const EXT4WIN_GET_ENCRYPTION_KEY_STATUS_FUNCTION: wdk_sys::ULONG = 0x902;
/// ext4win private function code for enabling fs-verity.
const EXT4WIN_ENABLE_VERITY_FUNCTION: wdk_sys::ULONG = 0x903;

/// Builds a buffered control code with the access field clear for callers to specialize.
const fn buffered_file_system_control(function: wdk_sys::ULONG) -> wdk_sys::ULONG {
    (FILE_DEVICE_FILE_SYSTEM << 16) | (FILE_ANY_ACCESS << 14) | (function << 2) | METHOD_BUFFERED
}

/// Builds a `METHOD_NEITHER` code; callers add any required access bits separately.
const fn neither_file_system_control(function: wdk_sys::ULONG) -> wdk_sys::ULONG {
    (FILE_DEVICE_FILE_SYSTEM << 16) | (FILE_ANY_ACCESS << 14) | (function << 2) | METHOD_NEITHER
}

/// ext4win FSCTL carrying Linux `struct fscrypt_add_key_arg`.
const FSCTL_EXT4WIN_ADD_ENCRYPTION_KEY: wdk_sys::ULONG =
    buffered_file_system_control(EXT4WIN_ADD_ENCRYPTION_KEY_FUNCTION) | (FILE_WRITE_ACCESS << 14);
/// ext4win FSCTL carrying Linux `struct fscrypt_remove_key_arg`.
const FSCTL_EXT4WIN_REMOVE_ENCRYPTION_KEY: wdk_sys::ULONG =
    buffered_file_system_control(EXT4WIN_REMOVE_ENCRYPTION_KEY_FUNCTION)
        | (FILE_WRITE_ACCESS << 14);
/// ext4win FSCTL carrying Linux `struct fscrypt_get_key_status_arg`.
const FSCTL_EXT4WIN_GET_ENCRYPTION_KEY_STATUS: wdk_sys::ULONG =
    buffered_file_system_control(EXT4WIN_GET_ENCRYPTION_KEY_STATUS_FUNCTION);
/// ext4win FSCTL carrying Linux `struct fsverity_enable_arg`.
const FSCTL_EXT4WIN_ENABLE_VERITY: wdk_sys::ULONG =
    buffered_file_system_control(EXT4WIN_ENABLE_VERITY_FUNCTION) | (FILE_READ_ACCESS << 14);

/// Decoded query-volume filesystem information class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum QueryVolumeInformationClass {
    /// Volume serial derived from the mounted UUID and a counted UTF-16 label.
    Volume,
    /// Total and available allocation units visible to this caller.
    Size,
    /// Device type and characteristics of the underlying medium.
    Device,
    /// Filesystem capabilities, component length limit and filesystem name.
    Attribute,
    /// Number of maintained data copies. This driver reports one.
    DataCopy,
    /// Caller-limited capacity alongside the volume's full free cluster count.
    FullSize,
    /// Separates used and reserved clusters from physical and caller availability.
    FullSizeEx,
    /// Sector sizes and alignment obtained through a passive storage query.
    SectorSize,
    /// Quota defaults and tracking or enforcement flags for this mount.
    Control,
}

impl QueryVolumeInformationClass {
    /// Decodes a raw WDK filesystem information class for volume queries.
    /// # Errors
    ///
    /// Returns an error when the filesystem information class is not supported for volume queries.
    pub(super) fn from_raw(value: wdk_sys::FS_INFORMATION_CLASS) -> Result<Self, DriverError> {
        match value {
            FILE_FS_VOLUME_INFORMATION_CLASS => Ok(Self::Volume),
            FILE_FS_SIZE_INFORMATION_CLASS => Ok(Self::Size),
            FILE_FS_DEVICE_INFORMATION_CLASS => Ok(Self::Device),
            FILE_FS_ATTRIBUTE_INFORMATION_CLASS => Ok(Self::Attribute),
            12 => Ok(Self::DataCopy),
            FILE_FS_FULL_SIZE_INFORMATION_CLASS => Ok(Self::FullSize),
            wdk_sys::_FSINFOCLASS::FileFsFullSizeInformationEx => Ok(Self::FullSizeEx),
            FILE_FS_SECTOR_SIZE_INFORMATION_CLASS => Ok(Self::SectorSize),
            wdk_sys::_FSINFOCLASS::FileFsControlInformation => Ok(Self::Control),
            _ => Err(DriverError::InvalidInfoClass),
        }
    }
}

/// Decoded set-volume filesystem information class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SetVolumeInformationClass {
    /// Updates the UTF-16 label through the ordinary metadata transaction.
    Label,
    /// Updates quota policy after a volume-management check on the issuing thread.
    Control,
}

impl SetVolumeInformationClass {
    /// Decodes a raw WDK filesystem information class for volume mutations.
    /// # Errors
    ///
    /// Rejects unsupported set-volume classes before accessing the input buffer.
    pub(super) fn from_raw(value: wdk_sys::FS_INFORMATION_CLASS) -> Result<Self, DriverError> {
        match value {
            FILE_FS_LABEL_INFORMATION_CLASS => Ok(Self::Label),
            wdk_sys::_FSINFOCLASS::FileFsControlInformation => Ok(Self::Control),
            _ => Err(DriverError::InvalidInfoClass),
        }
    }
}

/// `FileFsVolumeInformation` selects the serial number and volume label reply.
const FILE_FS_VOLUME_INFORMATION_CLASS: wdk_sys::FS_INFORMATION_CLASS = 1;
/// `FileFsLabelInformation` is accepted by the setter, not the volume query decoder.
const FILE_FS_LABEL_INFORMATION_CLASS: wdk_sys::FS_INFORMATION_CLASS = 2;
/// `FileFsSizeInformation` reports the allocation units visible to the caller.
const FILE_FS_SIZE_INFORMATION_CLASS: wdk_sys::FS_INFORMATION_CLASS = 3;
/// `FileFsDeviceInformation` forwards the underlying device characteristics.
const FILE_FS_DEVICE_INFORMATION_CLASS: wdk_sys::FS_INFORMATION_CLASS = 4;
/// `FileFsAttributeInformation` reports the mounted filesystem's capabilities.
const FILE_FS_ATTRIBUTE_INFORMATION_CLASS: wdk_sys::FS_INFORMATION_CLASS = 5;
/// `FileFsFullSizeInformation` also reports the physical free cluster count.
const FILE_FS_FULL_SIZE_INFORMATION_CLASS: wdk_sys::FS_INFORMATION_CLASS = 7;
/// `FileFsSectorSizeInformation` requires the sector and alignment record.
const FILE_FS_SECTOR_SIZE_INFORMATION_CLASS: wdk_sys::FS_INFORMATION_CLASS = 11;

/// File query shape, including variable-length names, streams and hard-link lists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum QueryFileInformationClass {
    /// Enumerates the unnamed data stream without advertising named-stream support.
    Stream,
    /// Four Windows timestamps and the projected file attributes.
    Basic,
    /// Combines metadata, stream sizes, handle position and the volume-relative name.
    All,
    /// Allocation, EOF, accessible link count and deletion state.
    Standard,
    /// Lists Windows-visible names and parent identities for a non-directory target.
    HardLink,
    /// Distinguishes accessible links from the total, including deletion state.
    StandardLink,
    /// The file reference as a 64-bit index, without the volume serial.
    Internal,
    /// Current byte offset of the open file object, read without advancing it.
    Position,
    /// Byte charge for persisted Windows extended attributes, not their values.
    Ea,
    /// Timestamps and attributes combined with the stream allocation and EOF.
    NetworkOpen,
    /// Current volume-relative path, preferring the link selected at open.
    Name,
    /// Uses the same path resolver as `Name` after the normalized-name access check.
    NormalizedName,
    /// Visible DOS alias of the selected link, with no fallback to a different link.
    AlternateName,
    /// Attributes paired with the symbolic-link reparse tag or zero.
    AttributeTag,
    /// Volume serial paired with the 128-bit file reference.
    Id,
    /// Stat prefix plus device characteristics, volume serial and 128-bit identity.
    StatBasic,
    /// Basic stat fields plus requestor effective access.
    Stat,
    /// Stat fields including Linux metadata.
    StatLx,
    /// File compression format and storage consumed.
    Compression,
    /// Directory classification inherited on child creation.
    KnownFolder,
    /// Reports the case-sensitive flag only for directories with that comparison policy.
    CaseSensitive,
}

impl QueryFileInformationClass {
    /// Maps the WDK query class to its file-information plan.
    /// # Errors
    /// Returns `InvalidInfoClass` for a class without a supported file query.
    pub(super) fn from_raw(value: wdk_sys::FILE_INFORMATION_CLASS) -> Result<Self, DriverError> {
        match value {
            wdk_sys::_FILE_INFORMATION_CLASS::FileStreamInformation => Ok(Self::Stream),
            wdk_sys::_FILE_INFORMATION_CLASS::FileBasicInformation => Ok(Self::Basic),
            wdk_sys::_FILE_INFORMATION_CLASS::FileAllInformation => Ok(Self::All),
            wdk_sys::_FILE_INFORMATION_CLASS::FileStandardInformation => Ok(Self::Standard),
            wdk_sys::_FILE_INFORMATION_CLASS::FileHardLinkInformation => Ok(Self::HardLink),
            wdk_sys::_FILE_INFORMATION_CLASS::FileStandardLinkInformation => Ok(Self::StandardLink),
            wdk_sys::_FILE_INFORMATION_CLASS::FileInternalInformation => Ok(Self::Internal),
            wdk_sys::_FILE_INFORMATION_CLASS::FilePositionInformation => Ok(Self::Position),
            wdk_sys::_FILE_INFORMATION_CLASS::FileEaInformation => Ok(Self::Ea),
            wdk_sys::_FILE_INFORMATION_CLASS::FileNetworkOpenInformation => Ok(Self::NetworkOpen),
            wdk_sys::_FILE_INFORMATION_CLASS::FileNameInformation => Ok(Self::Name),
            wdk_sys::_FILE_INFORMATION_CLASS::FileAlternateNameInformation => {
                Ok(Self::AlternateName)
            }
            wdk_sys::_FILE_INFORMATION_CLASS::FileNormalizedNameInformation => {
                Ok(Self::NormalizedName)
            }
            wdk_sys::_FILE_INFORMATION_CLASS::FileAttributeTagInformation => Ok(Self::AttributeTag),
            wdk_sys::_FILE_INFORMATION_CLASS::FileIdInformation => Ok(Self::Id),
            28 => Ok(Self::Compression),
            68 => Ok(Self::Stat),
            70 => Ok(Self::StatLx),
            76 => Ok(Self::KnownFolder),
            wdk_sys::_FILE_INFORMATION_CLASS::FileStatBasicInformation => Ok(Self::StatBasic),
            wdk_sys::_FILE_INFORMATION_CLASS::FileCaseSensitiveInformation => {
                Ok(Self::CaseSensitive)
            }
            _ => Err(DriverError::InvalidInfoClass),
        }
    }
}

/// Directory record shape. Extended layouts have a separate reparse tag; `Both`
/// variants also reserve a DOS short-name field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirectoryInformationClass {
    /// Basic entry metadata and a name, without an EA size or file ID.
    Directory,
    /// Adds the EA-size field to the basic directory entry.
    Full,
    /// Full entry with space for a short name but no file ID.
    Both,
    /// Names and enumeration fields only; no timestamps, sizes or attributes are packed.
    Names,
    /// Full entry with a 64-bit file reference and no short name.
    IdFull,
    /// Full entry with a 64-bit reference and short-name fields.
    IdBoth,
    /// Extended entry with a 128-bit identity and a separate reparse tag.
    IdExtd,
    /// Short-name variant of the 128-bit extended entry.
    IdExtdBoth,
    /// Extended entry with a 64-bit reference instead of a 128-bit identity.
    Id64Extd,
    /// Short-name variant of the 64-bit extended entry.
    Id64ExtdBoth,
    /// Carries both 64-bit and 128-bit representations of the same file reference.
    IdAllExtd,
    /// Combines both reference widths with the short-name fields.
    IdAllExtdBoth,
}

impl DirectoryInformationClass {
    /// Decodes a raw WDK file information class for directory enumeration.
    /// # Errors
    ///
    /// Returns an error when the file information class is not a supported directory enumeration
    /// class.
    pub(super) fn from_raw(value: wdk_sys::FILE_INFORMATION_CLASS) -> Result<Self, DriverError> {
        match value {
            wdk_sys::_FILE_INFORMATION_CLASS::FileDirectoryInformation => Ok(Self::Directory),
            wdk_sys::_FILE_INFORMATION_CLASS::FileFullDirectoryInformation => Ok(Self::Full),
            wdk_sys::_FILE_INFORMATION_CLASS::FileBothDirectoryInformation => Ok(Self::Both),
            wdk_sys::_FILE_INFORMATION_CLASS::FileNamesInformation => Ok(Self::Names),
            wdk_sys::_FILE_INFORMATION_CLASS::FileIdFullDirectoryInformation => Ok(Self::IdFull),
            wdk_sys::_FILE_INFORMATION_CLASS::FileIdBothDirectoryInformation => Ok(Self::IdBoth),
            wdk_sys::_FILE_INFORMATION_CLASS::FileIdExtdDirectoryInformation => Ok(Self::IdExtd),
            wdk_sys::_FILE_INFORMATION_CLASS::FileIdExtdBothDirectoryInformation => {
                Ok(Self::IdExtdBoth)
            }
            wdk_sys::_FILE_INFORMATION_CLASS::FileId64ExtdDirectoryInformation => {
                Ok(Self::Id64Extd)
            }
            wdk_sys::_FILE_INFORMATION_CLASS::FileId64ExtdBothDirectoryInformation => {
                Ok(Self::Id64ExtdBoth)
            }
            wdk_sys::_FILE_INFORMATION_CLASS::FileIdAllExtdDirectoryInformation => {
                Ok(Self::IdAllExtd)
            }
            wdk_sys::_FILE_INFORMATION_CLASS::FileIdAllExtdBothDirectoryInformation => {
                Ok(Self::IdAllExtdBoth)
            }
            _ => Err(DriverError::InvalidInfoClass),
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod mdl_tests {
    use super::*;

    #[test]
    fn standard_cluster_and_health_codes_match_the_windows_abi() {
        for (code, expected) in [
            (0x0009_0030, FsControlCode::MarkVolumeDirty),
            (0x0009_0074, FsControlCode::MoveFile),
            (0x0009_0078, FsControlCode::IsVolumeDirty),
            (0x0009_00fc, FsControlCode::MarkHandle),
            (0x0009_00c4, FsControlCode::SetSparse),
            (0x0009_80c8, FsControlCode::SetZeroData),
            (0x0009_040c, FsControlCode::SetReparsePointEx),
            (0x0009_0194, FsControlCode::SetZeroOnDeallocation),
        ] {
            assert_eq!(FsControlCode::from_raw(code), Ok(expected));
        }
        assert_eq!(
            FsControlCode::from_raw(0x0009_007b),
            Err(DriverError::InvalidDeviceRequest)
        );
    }

    #[test]
    fn windows_minor_bits_select_acquisition_and_consuming_completion() {
        assert_eq!(MdlAction::decode(0, false), Ok(None));
        assert_eq!(MdlAction::decode(1, true), Ok(None));
        assert_eq!(MdlAction::decode(2, false), Ok(Some(MdlAction::Read)));
        assert_eq!(MdlAction::decode(3, true), Ok(Some(MdlAction::Write)));
        assert_eq!(
            MdlAction::decode(4, false),
            Ok(Some(MdlAction::ReadComplete))
        );
        assert_eq!(
            MdlAction::decode(6, true),
            Ok(Some(MdlAction::WriteComplete))
        );
        assert_eq!(
            MdlAction::decode(7, false),
            Ok(Some(MdlAction::ReadComplete))
        );
        assert_eq!(
            MdlAction::decode(8, true),
            Err(DriverError::InvalidParameter)
        );
    }
}
