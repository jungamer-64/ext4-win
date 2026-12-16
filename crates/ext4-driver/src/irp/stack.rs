//! Typed WDK stack projections for supported IRP operations.

use super::*;

/// The mount IRP pins both native identities until completion.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MountVolumeStack {
    /// Volume association supplied by the I/O Manager.
    pub(super) vpb: KernelVpb,
    /// Storage side of the association.
    pub(super) target_device: KernelDevice,
    /// Capacity from the mount stack.
    pub(super) output_buffer_length: IrpBufferLength,
}

/// Kernel-origin verify tuple whose I/O Manager ownership lasts through the original IRP.
#[derive(Clone, Copy, Debug)]
pub(crate) struct VerifyVolumeTarget {
    /// Mounted filesystem volume device, rather than a requestor-supplied file handle.
    pub(crate) device: KernelDevice,
    /// Original mounted association retained by the I/O Manager.
    pub(crate) vpb: KernelVpb,
}

#[expect(
    unsafe_code,
    reason = "kernel-origin capture and the original pending verify IRP retain both nonpaged I/O Manager identities"
)]
// SAFETY: The I/O Manager retains the mounted device and VPB until verify completion; moving
// these opaque observations exposes no references or mutation outside the mounted actor.
unsafe impl Send for VerifyVolumeTarget {}

/// Lengths and decoded code from `FileSystemControl`. Allocation queries can use captured
/// requestor memory instead of a system buffer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FileSystemControlStack {
    /// Declared input length, before any code-specific minimum is checked.
    pub(super) input_buffer_length: IrpBufferLength,
    /// Requestor-supplied upper bound on output.
    pub(super) output_buffer_length: IrpBufferLength,
    /// Validated against the supported filesystem controls.
    pub(super) fs_control_code: FsControlCode,
}

/// Raw IOCTL code and declared lengths. Decoding this stack does not establish that the
/// request uses buffered I/O.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DeviceControlStack {
    /// Input byte count from `DeviceIoControl.InputBufferLength`.
    pub(super) input_buffer_length: IrpBufferLength,
    /// Output byte count from `DeviceIoControl.OutputBufferLength`.
    pub(super) output_buffer_length: IrpBufferLength,
    /// Unclassified control code.
    pub(super) io_control_code: wdk_sys::ULONG,
}

impl MountVolumeStack {
    /// VPB to bind when the mounted volume is published.
    pub(crate) const fn vpb(self) -> KernelVpb {
        self.vpb
    }

    /// Target for the primary device probe.
    pub(crate) const fn target_device(self) -> KernelDevice {
        self.target_device
    }

    /// Preserved across asynchronous mount admission.
    pub(crate) const fn output_buffer_length(self) -> IrpBufferLength {
        self.output_buffer_length
    }
}

impl FileSystemControlStack {
    /// Bounds the payload independently of reply capacity.
    pub(crate) const fn input_buffer_length(self) -> IrpBufferLength {
        self.input_buffer_length
    }

    /// The captured writable prefix may be shorter.
    pub(crate) const fn output_buffer_length(self) -> IrpBufferLength {
        self.output_buffer_length
    }

    /// Selects any required requestor-context capture.
    pub(crate) const fn fs_control_code(self) -> FsControlCode {
        self.fs_control_code
    }
}

impl DeviceControlStack {
    /// Valid even before the transfer method is checked.
    pub(crate) const fn input_buffer_length(self) -> IrpBufferLength {
        self.input_buffer_length
    }
    /// A nonzero capacity alone cannot establish a system buffer.
    pub(crate) const fn output_buffer_length(self) -> IrpBufferLength {
        self.output_buffer_length
    }

    /// Tests whether both declared lengths are zero, irrespective of the transfer method.
    pub(crate) const fn is_payload_free(self) -> bool {
        self.input_buffer_length.is_empty() && self.output_buffer_length.is_empty()
    }

    /// Includes method bits even for a payload-free request.
    pub(crate) const fn io_control_code(self) -> wdk_sys::ULONG {
        self.io_control_code
    }
}

/// Initial attributes travel separately from open policy.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CreateStack {
    /// Raw `Create.FileAttributes` mask.
    pub(super) file_attributes: u32,
    /// Access, sharing, disposition and options validated together.
    pub(super) parameters: CreateParameters,
}

impl CreateStack {
    /// Requested open policy before resolving the target.
    pub(crate) const fn parameters(self) -> CreateParameters {
        self.parameters
    }
    /// Only creation and replacement can apply these attributes.
    pub(crate) const fn file_attributes(self) -> u32 {
        self.file_attributes
    }
}

/// Volume reply layout and bounds before device access.
#[derive(Clone, Copy, Debug)]
pub(crate) struct QueryVolumeStack {
    /// Volume reply bytes.
    pub(super) length: IrpBufferLength,
    /// Supported `FsInformationClass` selected at dispatch.
    pub(super) information_class: QueryVolumeInformationClass,
}

/// Volume changes require separate authorization on a direct-volume handle.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SetVolumeStack {
    /// Declared payload bytes.
    pub(super) length: IrpBufferLength,
    /// Decoded without reading the payload.
    pub(super) information_class: SetVolumeInformationClass,
}

/// A valid file query still requires handle authorization.
#[derive(Clone, Copy, Debug)]
pub(crate) struct QueryFileStack {
    /// Total file reply budget in bytes.
    pub(super) length: IrpBufferLength,
    /// Supported native `FileInformationClass`.
    pub(super) information_class: QueryFileInformationClass,
}

/// Set-information input with an IRP-scoped parent borrow.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SetFileStack<'owner> {
    /// Byte count supplied by the I/O Manager.
    pub(super) length: IrpBufferLength,
    /// Includes the native target only for rename and link operations.
    pub(super) operation: SetFileOperation<'owner>,
}

/// Parent selected by the I/O Manager for a rename or hard-link request.
/// The pending set-information IRP retains a supplied target FILE_OBJECT until completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NamespaceParent<'owner> {
    /// A simple new name uses the source link's directory.
    SourceDirectory,
    /// The I/O Manager has opened the exact destination parent on this volume.
    TargetDirectory(ActiveFileObject<'owner>),
}

/// Complete semantic operation decoded from a Windows set-information stack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SetFileOperation<'owner> {
    /// Explicit metadata and handle-local timestamp policy.
    Basic,
    /// Handle position assignment.
    Position,
    /// Explicit logical EOF change.
    Resize,
    /// Cache Manager notification that only advances on-disk valid-data length.
    AdvanceValidDataLength,
    /// Explicit privileged valid-data-length assignment.
    ValidDataLength,
    /// Physical allocation and optional EOF reduction.
    Allocation,
    /// Boolean namespace deletion state.
    Disposition,
    /// Flag-based namespace deletion state.
    DispositionEx,
    /// Boolean hard-link replacement with resolved parent authority.
    Link(NamespaceParent<'owner>),
    /// Flag-based hard-link replacement with resolved parent authority.
    LinkEx(NamespaceParent<'owner>),
    /// Boolean rename replacement with resolved parent authority.
    Rename(NamespaceParent<'owner>),
    /// Flag-based rename replacement with resolved parent authority.
    RenameEx(NamespaceParent<'owner>),
    /// Directory case-sensitivity marker change.
    CaseSensitive,
    /// Set a directory's inheritable shell classification.
    KnownFolder,
    /// Replace the DOS component of one selected link.
    ShortName,
}

/// Directory scan options independent of the captured pattern.
#[derive(Clone, Copy, Debug)]
pub(crate) struct QueryDirectoryStack {
    /// Cursor flags before consulting the handle.
    pub(super) cursor_position: DirectoryCursorPosition,
    /// Derived from `SL_RETURN_SINGLE_ENTRY`.
    pub(super) entry_emission: DirectoryEntryEmission,
    /// Capacity for one enumeration page.
    pub(super) length: IrpBufferLength,
    /// Native layout validated before the scan starts.
    pub(super) information_class: DirectoryInformationClass,
}

/// Decoded directory-change-notification stack parameters.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NotifyDirectoryStack {
    /// Changes that complete this notification request.
    pub(super) completion_filter: DirectoryChangeFilter,
    /// Directory depth covered by the notification request.
    pub(super) watch_scope: DirectoryWatchScope,
}

/// Output record format selected by `IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirectoryNotifyInformationClass {
    /// `FILE_NOTIFY_INFORMATION` records.
    Standard,
    /// `FILE_NOTIFY_EXTENDED_INFORMATION` records.
    Extended,
    /// `FILE_NOTIFY_FULL_INFORMATION` records.
    Full,
}

impl DirectoryNotifyInformationClass {
    /// Decodes the WDK information-class enum.
    /// # Errors
    ///
    /// Returns invalid-info-class when the value does not identify a defined notification layout.
    pub(super) fn from_raw(
        value: wdk_sys::DIRECTORY_NOTIFY_INFORMATION_CLASS,
    ) -> DriverResult<Self> {
        match value {
            wdk_sys::_DIRECTORY_NOTIFY_INFORMATION_CLASS::DirectoryNotifyInformation => {
                Ok(Self::Standard)
            }
            wdk_sys::_DIRECTORY_NOTIFY_INFORMATION_CLASS::DirectoryNotifyExtendedInformation => {
                Ok(Self::Extended)
            }
            wdk_sys::_DIRECTORY_NOTIFY_INFORMATION_CLASS::DirectoryNotifyFullInformation => {
                Ok(Self::Full)
            }
            _ => Err(DriverError::InvalidInfoClass),
        }
    }
}

/// Enumeration parameters independent of the optional name list.
#[derive(Clone, Copy, Debug)]
pub(crate) struct QueryEaStack {
    /// An explicit EA index is one-based.
    pub(super) cursor_position: EaCursorPosition,
    /// Single-entry flag from the request stack.
    pub(super) entry_emission: EaEntryEmission,
    /// Reply bytes, independent of the input name list length.
    pub(super) length: IrpBufferLength,
}

/// Set-EA input can contain multiple linked records.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SetEaStack {
    /// Declared bytes before validating individual offsets.
    pub(super) length: IrpBufferLength,
}

/// The descriptor selection precedes output capture.
#[derive(Clone, Copy, Debug)]
pub(crate) struct QuerySecurityStack {
    /// Validated security information mask.
    pub(super) selection: SecuritySelection,
    /// Uncapped requestor capacity.
    pub(super) length: IrpBufferLength,
}

/// Set-security input must be captured before queueing.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SetSecurityStack {
    /// Mask validated independently of descriptor contents.
    pub(super) selection: SecuritySelection,
    /// Caller-supplied security descriptor, valid only during requestor-context capture.
    pub(super) security_descriptor: NonNull<c_void>,
}

/// Starting point selected by a Windows read request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReadStartingPoint {
    /// Read from an explicit non-negative file offset.
    Absolute(FileOffset),
    /// Read from the synchronous FILE_OBJECT's current position.
    CurrentFilePosition,
}

impl ReadStartingPoint {
    /// Decodes a signed Windows read offset into its semantic form.
    /// # Errors
    ///
    /// Returns an error for end-of-file or unknown negative sentinel values.
    pub(super) fn from_quad(value: i64) -> DriverResult<Self> {
        if value == signed_special_offset(wdk_sys::FILE_USE_FILE_POINTER_POSITION) {
            return Ok(Self::CurrentFilePosition);
        }
        let offset = u64::try_from(value).map_err(|_| DriverError::InvalidParameter)?;
        Ok(Self::Absolute(FileOffset::from_bytes(offset)))
    }
}

/// Starting point selected by a Windows write request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WriteStartingPoint {
    /// Write from an explicit non-negative file offset.
    Absolute(FileOffset),
    /// Write from the synchronous FILE_OBJECT's current position.
    CurrentFilePosition,
    /// Resolve the starting point from the latest committed end of file.
    EndOfFile,
}

impl WriteStartingPoint {
    /// Decodes a signed Windows write offset into its semantic form.
    /// # Errors
    ///
    /// Returns an error for unknown negative sentinel values.
    pub(super) fn from_quad(value: i64) -> DriverResult<Self> {
        if value == signed_special_offset(wdk_sys::FILE_USE_FILE_POINTER_POSITION) {
            return Ok(Self::CurrentFilePosition);
        }
        if value == signed_special_offset(wdk_sys::FILE_WRITE_TO_END_OF_FILE) {
            return Ok(Self::EndOfFile);
        }
        let offset = u64::try_from(value).map_err(|_| DriverError::InvalidParameter)?;
        Ok(Self::Absolute(FileOffset::from_bytes(offset)))
    }
}

/// Byte-range lock key carried by one read or write request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ByteRangeLockKey(wdk_sys::ULONG);

impl ByteRangeLockKey {
    /// Filesystem controls have no caller-supplied byte lock key.
    pub(crate) const UNKEYED: Self = Self(0);

    /// Wraps the key decoded from an IRP stack location.
    pub(super) const fn from_ulong(value: wdk_sys::ULONG) -> Self {
        Self(value)
    }

    /// Returns the native key for FsRtl range checks.
    #[cfg(not(test))]
    pub(crate) const fn as_ulong(self) -> wdk_sys::ULONG {
        self.0
    }
}

/// Interprets a Windows low-part sentinel as its sign-extended 64-bit offset.
pub(super) fn signed_special_offset(value: u32) -> i64 {
    i64::from(i32::from_ne_bytes(value.to_ne_bytes()))
}

/// Decoded read stack parameters.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReadStack {
    /// Declared output bytes.
    pub(super) length: IrpBufferLength,
    /// Absolute offset or unresolved handle position.
    pub(super) starting_point: ReadStartingPoint,
    /// Caller-supplied `Read.Key`.
    pub(super) key: ByteRangeLockKey,
}

impl ReadStack {
    /// Upper bound before accounting for EOF.
    pub(crate) const fn length(self) -> IrpBufferLength {
        self.length
    }

    /// Current-position reads still need the synchronized handle cursor.
    pub(crate) const fn starting_point(self) -> ReadStartingPoint {
        self.starting_point
    }

    /// Used with the file object and process for lock checks.
    pub(crate) const fn key(self) -> ByteRangeLockKey {
        self.key
    }
}

/// Decoded write stack parameters.
#[derive(Clone, Copy, Debug)]
pub(crate) struct WriteStack {
    /// Declared input bytes.
    pub(super) length: IrpBufferLength,
    /// Only writes admit the end-of-file sentinel.
    pub(super) starting_point: WriteStartingPoint,
    /// Caller-supplied `Write.Key`.
    pub(super) key: ByteRangeLockKey,
}

impl WriteStack {
    /// Bounds the input mapping retained by the IRP.
    pub(crate) const fn length(self) -> IrpBufferLength {
        self.length
    }

    /// Append resolves against the committed EOF when the write runs.
    pub(crate) const fn starting_point(self) -> WriteStartingPoint {
        self.starting_point
    }

    /// Used to check conflicting byte-range locks.
    pub(crate) const fn key(self) -> ByteRangeLockKey {
        self.key
    }
}

impl QueryVolumeStack {
    /// Capacity before class-specific minimum checks.
    pub(crate) const fn length(self) -> IrpBufferLength {
        self.length
    }

    /// Selects the reply layout and any quota-specific requestor capture.
    pub(crate) const fn information_class(self) -> QueryVolumeInformationClass {
        self.information_class
    }
}

impl SetVolumeStack {
    /// Bounds the buffered input for both fixed controls and variable-length labels.
    pub(crate) const fn length(self) -> IrpBufferLength {
        self.length
    }

    /// Distinguishes a privileged quota-control request from a label mutation.
    pub(crate) const fn information_class(self) -> SetVolumeInformationClass {
        self.information_class
    }
}

impl QueryFileStack {
    /// Name queries may return a partial name.
    pub(crate) const fn length(self) -> IrpBufferLength {
        self.length
    }

    /// Stat queries require a subject captured in the issuing thread.
    pub(crate) const fn information_class(self) -> QueryFileInformationClass {
        self.information_class
    }
}

impl<'owner> SetFileStack<'owner> {
    /// Bounds record decoding independently of any embedded name length.
    pub(crate) const fn length(self) -> IrpBufferLength {
        self.length
    }

    /// Distinguishes Cache Manager advances from explicit size changes.
    pub(crate) const fn operation(self) -> SetFileOperation<'owner> {
        self.operation
    }
}

impl QueryDirectoryStack {
    /// An independent scan preserves the handle cursor.
    pub(crate) const fn cursor_position(self) -> DirectoryCursorPosition {
        self.cursor_position
    }

    /// Single-entry mode stops after the first matching entry.
    pub(crate) const fn entry_emission(self) -> DirectoryEntryEmission {
        self.entry_emission
    }

    /// Budget shared by packed records and inter-record padding.
    pub(crate) const fn length(self) -> IrpBufferLength {
        self.length
    }

    /// Determines which metadata each matching name needs.
    pub(crate) const fn information_class(self) -> DirectoryInformationClass {
        self.information_class
    }
}

impl NotifyDirectoryStack {
    /// Returns the validated completion-filter set.
    pub(crate) const fn completion_filter(self) -> DirectoryChangeFilter {
        self.completion_filter
    }

    /// Returns the directory depth covered by this request.
    pub(crate) const fn watch_scope(self) -> DirectoryWatchScope {
        self.watch_scope
    }
}

impl QueryEaStack {
    /// A named EA selection ignores the enumeration position.
    pub(crate) const fn cursor_position(self) -> EaCursorPosition {
        self.cursor_position
    }

    /// Single-entry mode also limits selection from a supplied name list.
    pub(crate) const fn entry_emission(self) -> EaEntryEmission {
        self.entry_emission
    }

    /// Only complete EA records can contribute to the returned byte count.
    pub(crate) const fn length(self) -> IrpBufferLength {
        self.length
    }
}

impl SetEaStack {
    /// Bounds the entire EA chain, including padding between records.
    pub(crate) const fn length(self) -> IrpBufferLength {
        self.length
    }
}

impl QuerySecurityStack {
    /// Components to include in the projected descriptor.
    pub(crate) const fn selection(self) -> SecuritySelection {
        self.selection
    }

    /// Capture bounds the mapping by the descriptor size limit.
    pub(crate) const fn length(self) -> IrpBufferLength {
        self.length
    }
}

impl SetSecurityStack {
    /// Identifies the descriptor components the caller intends to change.
    pub(crate) const fn selection(self) -> SecuritySelection {
        self.selection
    }

    /// Returns the caller-supplied descriptor only to requestor-context capture.
    pub(super) const fn security_descriptor_source(self) -> NonNull<c_void> {
        self.security_descriptor
    }
}
