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
    /// Query the opened directory's comparison state.
    QueryDirectoryCasefold,
    /// Change comparison state on an empty opened directory.
    SetDirectoryCasefold,
    /// Windows `FSCTL_REQUEST_OPLOCK_LEVEL_1`.
    RequestOplockLevel1,
    /// Windows `FSCTL_REQUEST_OPLOCK_LEVEL_2`.
    RequestOplockLevel2,
    /// Windows `FSCTL_REQUEST_BATCH_OPLOCK`.
    RequestBatchOplock,
    /// Windows `FSCTL_OPLOCK_BREAK_ACKNOWLEDGE`.
    OplockBreakAcknowledge,
    /// Windows `FSCTL_OPBATCH_ACK_CLOSE_PENDING`.
    OplockBatchAckClosePending,
    /// Windows `FSCTL_OPLOCK_BREAK_NOTIFY`.
    OplockBreakNotify,
    /// Windows `FSCTL_OPLOCK_BREAK_ACK_NO_2`.
    OplockBreakAckNoLevel2,
    /// Windows `FSCTL_REQUEST_FILTER_OPLOCK`.
    RequestFilterOplock,
    /// Windows `FSCTL_REQUEST_OPLOCK` structured request.
    RequestOplock,
    /// Windows `FSCTL_LOCK_VOLUME`.
    LockVolume,
    /// Windows `FSCTL_UNLOCK_VOLUME`.
    UnlockVolume,
    /// Windows `FSCTL_DISMOUNT_VOLUME`.
    DismountVolume,
    /// Windows `FSCTL_IS_VOLUME_MOUNTED`.
    IsVolumeMounted,
    /// Validates a counted Windows path against the mounted namespace codec.
    IsPathnameValid,
    /// Windows `FSCTL_ALLOW_EXTENDED_DASD_IO`.
    AllowExtendedDasdIo,
    /// Windows `FSCTL_GET_RETRIEVAL_POINTERS`.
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
    /// Windows `FSCTL_GET_REPARSE_POINT`.
    GetReparsePoint,
    /// Windows `FSCTL_SET_REPARSE_POINT`.
    SetReparsePoint,
    /// Compare the existing reparse tag within the set transaction.
    SetReparsePointEx,
    /// Windows `FSCTL_DELETE_REPARSE_POINT`.
    DeleteReparsePoint,
    /// ext4win private fscrypt add-key control.
    AddEncryptionKey,
    /// ext4win private fscrypt remove-key control.
    RemoveEncryptionKey,
    /// ext4win private fscrypt key-status control.
    GetEncryptionKeyStatus,
    /// ext4win private fs-verity enable control.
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
            ext4_control::TRIM_VOLUME_FSCTL => Ok(Self::TrimVolume),
            ext4_control::QUERY_FEATURES_FSCTL => Ok(Self::QueryFeatures),
            ext4_control::QUERY_DIRECTORY_CASEFOLD_FSCTL => Ok(Self::QueryDirectoryCasefold),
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
    /// Malformed or truncated structured input is classified as a grant. FsRtl remains the
    /// validation authority when no mutation barrier exists, while ambiguous input can never use
    /// the break-continuation lane to bypass that barrier.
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
            | Self::QueryDirectoryCasefold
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
/// WDK `REQUEST_OPLOCK_INPUT_FLAG_REQUEST`.
const REQUEST_OPLOCK_INPUT_FLAG_REQUEST: u32 = 0x0000_0001;
/// WDK `REQUEST_OPLOCK_INPUT_FLAG_ACK`.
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

/// `FSCTL_REQUEST_OPLOCK_LEVEL_1`.
const FSCTL_REQUEST_OPLOCK_LEVEL_1: wdk_sys::ULONG = buffered_file_system_control(0);
/// `FSCTL_REQUEST_OPLOCK_LEVEL_2`.
const FSCTL_REQUEST_OPLOCK_LEVEL_2: wdk_sys::ULONG = buffered_file_system_control(1);
/// `FSCTL_REQUEST_BATCH_OPLOCK`.
const FSCTL_REQUEST_BATCH_OPLOCK: wdk_sys::ULONG = buffered_file_system_control(2);
/// `FSCTL_OPLOCK_BREAK_ACKNOWLEDGE`.
const FSCTL_OPLOCK_BREAK_ACKNOWLEDGE: wdk_sys::ULONG = buffered_file_system_control(3);
/// `FSCTL_OPBATCH_ACK_CLOSE_PENDING`.
const FSCTL_OPBATCH_ACK_CLOSE_PENDING: wdk_sys::ULONG = buffered_file_system_control(4);
/// `FSCTL_OPLOCK_BREAK_NOTIFY`.
const FSCTL_OPLOCK_BREAK_NOTIFY: wdk_sys::ULONG = buffered_file_system_control(5);
/// `FSCTL_OPLOCK_BREAK_ACK_NO_2`.
const FSCTL_OPLOCK_BREAK_ACK_NO_2: wdk_sys::ULONG = buffered_file_system_control(20);
/// `FSCTL_REQUEST_FILTER_OPLOCK`.
const FSCTL_REQUEST_FILTER_OPLOCK: wdk_sys::ULONG = buffered_file_system_control(23);
/// `FSCTL_REQUEST_OPLOCK`.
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
/// `FSCTL_GET_VOLUME_BITMAP`.
const FSCTL_GET_VOLUME_BITMAP: wdk_sys::ULONG = neither_file_system_control(27);
/// `FSCTL_GET_RETRIEVAL_POINTER_BASE`.
const FSCTL_GET_RETRIEVAL_POINTER_BASE: wdk_sys::ULONG = buffered_file_system_control(141);
/// Standard buffered cluster-management controls.
const FSCTL_MOVE_FILE: wdk_sys::ULONG = buffered_file_system_control(29);
/// Standard buffered handle marking control.
const FSCTL_MARK_HANDLE: wdk_sys::ULONG = buffered_file_system_control(63);
/// `FSCTL_IS_VOLUME_DIRTY`.
const FSCTL_IS_VOLUME_DIRTY: wdk_sys::ULONG = buffered_file_system_control(30);
/// `FSCTL_MARK_VOLUME_DIRTY`.
const FSCTL_MARK_VOLUME_DIRTY: wdk_sys::ULONG = buffered_file_system_control(12);
/// Standard buffered physical zero-retirement control.
const FSCTL_SET_ZERO_ON_DEALLOCATION: wdk_sys::ULONG = buffered_file_system_control(101);
/// Buffered sparse marker, with access checked against the open.
const FSCTL_SET_SPARSE: wdk_sys::ULONG = buffered_file_system_control(49);
/// Zeroing also requires FILE_WRITE_DATA in the control code.
const FSCTL_SET_ZERO_DATA: wdk_sys::ULONG =
    buffered_file_system_control(50) | (wdk_sys::FILE_WRITE_DATA << 14);
/// `FSCTL_SET_PURGE_FAILURE_MODE`.
const FSCTL_SET_PURGE_FAILURE_MODE: wdk_sys::ULONG = buffered_file_system_control(156);
/// `FSCTL_GET_REPARSE_POINT`, from `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 42, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
const FSCTL_GET_REPARSE_POINT: wdk_sys::ULONG = 589_992;
/// `FSCTL_SET_REPARSE_POINT`, from `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 41, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
const FSCTL_SET_REPARSE_POINT: wdk_sys::ULONG = 589_988;
/// Extended set with an existing-tag precondition.
const FSCTL_SET_REPARSE_POINT_EX: wdk_sys::ULONG = buffered_file_system_control(259);
/// `FSCTL_DELETE_REPARSE_POINT`, from `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 43, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
const FSCTL_DELETE_REPARSE_POINT: wdk_sys::ULONG = 589_996;

/// Windows `FILE_DEVICE_FILE_SYSTEM`.
const FILE_DEVICE_FILE_SYSTEM: wdk_sys::ULONG = 0x0000_0009;
/// Windows `METHOD_BUFFERED`.
const METHOD_BUFFERED: wdk_sys::ULONG = 0;
/// Windows `METHOD_NEITHER`.
const METHOD_NEITHER: wdk_sys::ULONG = 3;
/// Windows `FILE_ANY_ACCESS`.
const FILE_ANY_ACCESS: wdk_sys::ULONG = 0;
/// Windows CTL_CODE data-read admission.
const FILE_READ_ACCESS: wdk_sys::ULONG = 1;
/// Windows CTL_CODE data-write admission.
const FILE_WRITE_ACCESS: wdk_sys::ULONG = 2;
/// ext4win private function code for adding an fscrypt key.
const EXT4WIN_ADD_ENCRYPTION_KEY_FUNCTION: wdk_sys::ULONG = 0x900;
/// ext4win private function code for removing an fscrypt key.
const EXT4WIN_REMOVE_ENCRYPTION_KEY_FUNCTION: wdk_sys::ULONG = 0x901;
/// ext4win private function code for fscrypt key status.
const EXT4WIN_GET_ENCRYPTION_KEY_STATUS_FUNCTION: wdk_sys::ULONG = 0x902;
/// ext4win private function code for enabling fs-verity.
const EXT4WIN_ENABLE_VERITY_FUNCTION: wdk_sys::ULONG = 0x903;

/// Builds a buffered, unrestricted Windows filesystem control code.
const fn buffered_file_system_control(function: wdk_sys::ULONG) -> wdk_sys::ULONG {
    (FILE_DEVICE_FILE_SYSTEM << 16) | (FILE_ANY_ACCESS << 14) | (function << 2) | METHOD_BUFFERED
}

/// Builds an unrestricted Windows filesystem control code with no transfer buffer.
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
    /// Windows `FileFsVolumeInformation`.
    Volume,
    /// Windows `FileFsSizeInformation`.
    Size,
    /// Windows `FileFsDeviceInformation`.
    Device,
    /// Windows `FileFsAttributeInformation`.
    Attribute,
    /// Number of data copies maintained by the filesystem.
    DataCopy,
    /// Windows `FileFsFullSizeInformation`.
    FullSize,
    /// Windows `FileFsFullSizeInformationEx`.
    FullSizeEx,
    /// Windows `FileFsSectorSizeInformation`.
    SectorSize,
    /// Windows `FileFsControlInformation` quota state.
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
    /// Windows volume label.
    Label,
    /// Windows user quota settings.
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

/// `FileFsVolumeInformation`.
const FILE_FS_VOLUME_INFORMATION_CLASS: wdk_sys::FS_INFORMATION_CLASS = 1;
/// `FileFsLabelInformation`.
const FILE_FS_LABEL_INFORMATION_CLASS: wdk_sys::FS_INFORMATION_CLASS = 2;
/// `FileFsSizeInformation`.
const FILE_FS_SIZE_INFORMATION_CLASS: wdk_sys::FS_INFORMATION_CLASS = 3;
/// `FileFsDeviceInformation`.
const FILE_FS_DEVICE_INFORMATION_CLASS: wdk_sys::FS_INFORMATION_CLASS = 4;
/// `FileFsAttributeInformation`.
const FILE_FS_ATTRIBUTE_INFORMATION_CLASS: wdk_sys::FS_INFORMATION_CLASS = 5;
/// `FileFsFullSizeInformation`.
const FILE_FS_FULL_SIZE_INFORMATION_CLASS: wdk_sys::FS_INFORMATION_CLASS = 7;
/// `FileFsSectorSizeInformation`.
const FILE_FS_SECTOR_SIZE_INFORMATION_CLASS: wdk_sys::FS_INFORMATION_CLASS = 11;

/// Decoded query-file information class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum QueryFileInformationClass {
    /// Enumerates the unnamed data stream without advertising named-stream support.
    Stream,
    /// Windows `FileBasicInformation`.
    Basic,
    /// Windows `FileAllInformation`.
    All,
    /// Windows `FileStandardInformation`.
    Standard,
    /// Windows `FileHardLinkInformation`.
    HardLink,
    /// Windows `FileStandardLinkInformation`.
    StandardLink,
    /// Windows `FileInternalInformation`.
    Internal,
    /// Windows `FilePositionInformation`.
    Position,
    /// Windows `FileEaInformation`.
    Ea,
    /// Windows `FileNetworkOpenInformation`.
    NetworkOpen,
    /// Windows `FileNameInformation`.
    Name,
    /// Windows `FileNormalizedNameInformation`.
    NormalizedName,
    /// Windows `FileAlternateNameInformation`, for the selected directory link.
    AlternateName,
    /// Windows `FileAttributeTagInformation`.
    AttributeTag,
    /// Windows `FileIdInformation`.
    Id,
    /// Windows `FileStatBasicInformation`.
    StatBasic,
    /// Basic stat fields plus requestor effective access.
    Stat,
    /// Stat fields including Linux metadata.
    StatLx,
    /// File compression format and storage consumed.
    Compression,
    /// Directory classification inherited on child creation.
    KnownFolder,
    /// Windows `FileCaseSensitiveInformation`, for directory handles.
    CaseSensitive,
}

impl QueryFileInformationClass {
    /// Decodes a raw WDK file information class for fixed file queries.
    /// # Errors
    ///
    /// Returns an error when the file information class is not implemented for fixed file queries.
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

/// Decoded query-directory information class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirectoryInformationClass {
    /// Windows `FileDirectoryInformation`.
    Directory,
    /// Windows `FileFullDirectoryInformation`.
    Full,
    /// Windows `FileBothDirectoryInformation`.
    Both,
    /// Windows `FileNamesInformation`.
    Names,
    /// Windows `FileIdFullDirectoryInformation`.
    IdFull,
    /// Windows `FileIdBothDirectoryInformation`.
    IdBoth,
    /// Windows `FileIdExtdDirectoryInformation`.
    IdExtd,
    /// Windows `FileIdExtdBothDirectoryInformation`.
    IdExtdBoth,
    /// Windows `FileId64ExtdDirectoryInformation`.
    Id64Extd,
    /// Windows `FileId64ExtdBothDirectoryInformation`.
    Id64ExtdBoth,
    /// Windows `FileIdAllExtdDirectoryInformation`.
    IdAllExtd,
    /// Windows `FileIdAllExtdBothDirectoryInformation`.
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
