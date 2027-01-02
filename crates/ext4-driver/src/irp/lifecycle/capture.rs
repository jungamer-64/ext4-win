//! Requestor-context capture for requests that cross the PASSIVE_LEVEL device queue.

mod quota;
pub(crate) use quota::{
    PreparedQueryQuota, PreparedSetQuota, QuotaQueryAuthority, QuotaQueryStack, QuotaSelection,
};

use alloc::boxed::Box;
use core::{ffi::c_void, num::NonZeroUsize, ptr::NonNull};

use wdk_sys::{NTSTATUS, PVOID, STATUS_SUCCESS};

#[cfg(not(test))]
use crate::kernel::ffi;
use crate::{
    kernel::status::{DriverError, DriverResult},
    memory,
    memory::DriverVec,
    security_descriptor::{SecuritySelection, SetSecurityInput},
    state::{KernelDevice, KernelFileObject, KernelVpb},
};

use super::{
    ActiveIrp, DataIoKind, DirectoryControlMinorFunction, DispatchMajor,
    FileSystemControlMinorFunction, FsControlCode, IrpBufferLength, IrpCompletion,
    OplockControlAction, QueryDirectoryStack, QueryEaStack, ReadStack, RequestEntry, WriteStack,
};

mod cluster_control;
pub(crate) use cluster_control::{MarkHandleEffect, PreparedClusterControl};
#[cfg(not(test))]
mod requestor_io;
#[cfg(not(test))]
pub(crate) use requestor_io::RequestorIo;
mod disk_origin;

/// Maximum owned snapshot of an I/O Manager-captured self-relative descriptor.
#[cfg(not(test))]
const SET_SECURITY_DESCRIPTOR_MAXIMUM: wdk_sys::ULONG = 128 * 1024;

/// Maximum pinned allocation-query output; partial results retain their resume coordinates.
const ALLOCATION_OUTPUT_MAXIMUM: usize = 128 * 1024;

/// Captured allocation indices retain their file-space or volume-space origin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AllocationStart {
    /// Return a bounded page of VCN/LCN pairs.
    Pointers(u64),
    /// Count the same runs from the supplied VCN through the end of allocation.
    Count(u64),
    /// Requested half-open logical byte range, validated before queue publication.
    Ranges {
        /// Inclusive position within the data stream.
        start: ext4_core::FileOffset,
        /// Exclusive position, representable in the signed Windows file domain.
        end: ext4_core::FileOffset,
    },
    /// Volume allocation coordinate relative to the mounted allocation origin.
    VolumeCluster(ext4_core::ClusterAddress),
}

/// Owned directory pattern captured before queue insertion.
#[derive(Debug)]
pub(crate) enum PreparedDirectoryPattern {
    /// No nonempty filename filter was supplied.
    Unspecified,
    /// Supplied filename filter; empty units select all entries and still count as supplied.
    Name(DriverVec<u16>),
}

/// Owned query-EA selection captured before queue insertion.
#[derive(Debug)]
pub(crate) enum PreparedEaSelection {
    /// Enumerate from the scalar cursor position captured in `QueryEaStack`.
    Enumerate,
    /// Private copy of the caller's `FILE_GET_EA_INFORMATION` chain.
    Names(DriverVec<u8>),
}

/// Directory-control request whose meaningful auxiliary inputs are sealed before queue insertion.
#[derive(Debug)]
pub(crate) enum PreparedDirectoryControl {
    /// Query-directory request with an owned filename pattern.
    QueryDirectory(PreparedQueryDirectory),
    /// Standard change notification retaining the original subject's traversal authority.
    NotifyChangeDirectory(crate::kernel::requestor_subject::NotificationSubject),
}

/// Directory query with its pattern captured before queueing.
#[derive(Debug)]
pub(crate) struct PreparedQueryDirectory {
    stack: QueryDirectoryStack,
    pattern: PreparedDirectoryPattern,
}

impl PreparedQueryDirectory {
    /// Returns the immutable scalar stack payload.
    pub(crate) const fn stack(&self) -> QueryDirectoryStack {
        self.stack
    }

    /// Borrows the captured filename pattern.
    pub(crate) fn pattern(&self) -> &PreparedDirectoryPattern {
        &self.pattern
    }
}

/// EA selection and enumeration state sealed at queue entry.
#[derive(Debug)]
pub(crate) struct PreparedQueryEa {
    stack: QueryEaStack,
    selection: PreparedEaSelection,
}

/// Read parameters and system mapping captured before queue insertion.
#[derive(Debug)]
pub(crate) struct PreparedRead {
    kind: DataIoKind,
    cache_policy: super::DataCachePolicy,
    stack: ReadStack,
    /// Exact system-mapped output range kept live by the pending IRP.
    output: CapturedReadOutput,
}

impl PreparedRead {
    /// Captures a read stack and its system-addressable output range.
    /// # Errors
    ///
    /// Returns a completion error when stack decoding or output mapping fails.
    fn capture(
        target: &ActiveIrp<'_>,
        stack: super::CurrentIrpStackLocation<'_>,
    ) -> Result<Self, IrpCompletion> {
        let kind = target.data_io_kind();
        let cache_policy = target.data_cache_policy();
        let stack = stack.read().map_err(IrpCompletion::from_error)?;
        let output = CapturedReadOutput::capture(target, stack.length())?;
        Ok(Self {
            kind,
            cache_policy,
            stack,
            output,
        })
    }

    /// Returns the request origin sealed at capture.
    pub(crate) const fn kind(&self) -> DataIoKind {
        self.kind
    }

    /// Returns the request's sealed intermediate-buffering policy.
    pub(crate) const fn cache_policy(&self) -> super::DataCachePolicy {
        self.cache_policy
    }

    /// Returns the immutable scalar read parameters.
    pub(crate) const fn stack(&self) -> ReadStack {
        self.stack
    }

    /// Returns the first output byte for transfer-alignment validation.
    pub(crate) const fn output_address(&self) -> Option<NonNull<u8>> {
        self.output.address()
    }

    /// Publishes one output window into the mapping retained by this read.
    ///
    /// # Errors
    /// Returns an invariant error for an invalid range or unusable nonempty mapping before
    /// calling the native copy routine, which returns no status.
    pub(crate) fn copy_window(&mut self, offset: usize, source: &[u8]) -> DriverResult<()> {
        self.output.copy_window(offset, source)
    }
}

/// Non-empty system mapping retained by one pending data-transfer IRP.
#[derive(Debug)]
struct CapturedDataMapping {
    /// First mapped byte.
    address: NonNull<u8>,
    /// Exact non-zero mapped byte count.
    length: NonZeroUsize,
}

#[expect(
    unsafe_code,
    reason = "the mapping is an opaque raw system-buffer or MDL address, so moving it with its owning IRP across threads needs an explicit Send assertion"
)]
// SAFETY: The I/O Manager keeps the system buffer or locked MDL mapping valid until the owning IRP
// completes. The mapping remains opaque and is consumed only through checked native copies.
unsafe impl Send for CapturedDataMapping {}

impl CapturedDataMapping {
    /// Binds one validated address to a non-empty IRP range.
    const fn new(address: NonNull<u8>, length: NonZeroUsize) -> Self {
        Self { address, length }
    }

    /// Returns the first mapped byte.
    const fn address(&self) -> NonNull<u8> {
        self.address
    }

    /// Returns the exact mapped byte count.
    const fn len(&self) -> usize {
        self.length.get()
    }
}

/// System-addressable read output whose validity is owned by the containing pending IRP.
#[derive(Debug)]
enum CapturedReadOutput {
    /// A zero-byte read has no output mapping.
    Empty,
    /// Non-empty I/O Manager buffer or MDL system mapping.
    Mapped(CapturedDataMapping),
}

impl CapturedReadOutput {
    /// Captures the output mapping without allowing a Rust reference to cross queue publication.
    /// # Errors
    ///
    /// Returns a completion error when a non-empty request has no valid system mapping.
    fn capture(target: &ActiveIrp<'_>, length: IrpBufferLength) -> Result<Self, IrpCompletion> {
        let Some(mapped_length) = NonZeroUsize::new(length.as_usize()) else {
            return Ok(Self::Empty);
        };
        let address = target
            .data_output_address(length)
            .map_err(IrpCompletion::from_error)?;
        Ok(Self::Mapped(CapturedDataMapping::new(
            address,
            mapped_length,
        )))
    }

    /// Returns the first mapped byte when this is a non-empty output.
    const fn address(&self) -> Option<NonNull<u8>> {
        match self {
            Self::Empty => None,
            Self::Mapped(mapping) => Some(mapping.address()),
        }
    }

    /// Copies driver-owned bytes into one checked range without admitting requestor memory into
    /// Rust's aliasing model.
    /// # Errors
    ///
    /// Rejects overflow or a range beyond the captured capacity. A nonempty copy also
    /// requires a usable address and representable mapping length.
    #[expect(
        unsafe_code,
        reason = "the pending IRP retains the opaque mapped output through this checked copy"
    )]
    fn copy_window(&mut self, offset: usize, source: &[u8]) -> DriverResult<()> {
        match self {
            Self::Empty => unsafe {
                // SAFETY: The empty representation permits only a zero-length checked copy.
                super::copy_requestor_output_window(None, 0, offset, source)
            },
            Self::Mapped(mapping) => unsafe {
                // SAFETY: The pending IRP keeps the system mapping writable, and safe callers
                // cannot construct `source` as an alias of this opaque requestor range.
                super::copy_requestor_output_window(
                    Some(mapping.address()),
                    mapping.len(),
                    offset,
                    source,
                )
            },
        }
    }
}

/// Write parameters and system mapping captured before queue insertion.
#[derive(Debug)]
pub(crate) struct PreparedWrite {
    kind: DataIoKind,
    cache_policy: super::DataCachePolicy,
    stack: WriteStack,
    /// Exact system-mapped input range kept live by the pending IRP.
    input: CapturedWriteInput,
}

impl PreparedWrite {
    /// Captures a write stack and its system-addressable input range.
    /// # Errors
    ///
    /// Returns a completion error when stack decoding or input mapping fails.
    fn capture(
        target: &ActiveIrp<'_>,
        stack: super::CurrentIrpStackLocation<'_>,
    ) -> Result<Self, IrpCompletion> {
        let kind = target.data_io_kind();
        let cache_policy = target.data_cache_policy();
        let stack = stack.write().map_err(IrpCompletion::from_error)?;
        let input = CapturedWriteInput::capture(target, stack.length())?;
        Ok(Self {
            kind,
            cache_policy,
            stack,
            input,
        })
    }

    /// Returns the request origin sealed at capture.
    pub(crate) const fn kind(&self) -> DataIoKind {
        self.kind
    }

    /// Returns the request's sealed intermediate-buffering policy.
    pub(crate) const fn cache_policy(&self) -> super::DataCachePolicy {
        self.cache_policy
    }

    /// Returns the immutable scalar write parameters.
    pub(crate) const fn stack(&self) -> WriteStack {
        self.stack
    }

    /// Returns the first input byte for transfer-alignment validation.
    pub(crate) const fn input_address(&self) -> Option<NonNull<u8>> {
        self.input.address()
    }

    /// Copies a window from the captured write mapping into private driver storage.
    ///
    /// # Errors
    /// Rejects overflow or a range beyond the original input before invoking the native copy.
    /// The copy itself reports no status.
    pub(crate) fn copy_window(&self, offset: usize, destination: &mut [u8]) -> DriverResult<()> {
        self.input.copy_window(offset, destination)
    }
}

/// System-addressable write input whose validity is owned by the containing pending IRP.
#[derive(Debug)]
enum CapturedWriteInput {
    /// A zero-byte write has no input mapping.
    Empty,
    /// Non-empty I/O Manager buffer or MDL system mapping.
    Mapped(CapturedDataMapping),
}

impl CapturedWriteInput {
    /// Captures the input mapping without allowing a Rust reference to cross queue publication.
    /// # Errors
    ///
    /// Returns a completion error when a non-empty request has no valid system mapping.
    fn capture(target: &ActiveIrp<'_>, length: IrpBufferLength) -> Result<Self, IrpCompletion> {
        let Some(mapped_length) = NonZeroUsize::new(length.as_usize()) else {
            return Ok(Self::Empty);
        };
        let address = target
            .data_input_address(length)
            .map_err(IrpCompletion::from_error)?;
        Ok(Self::Mapped(CapturedDataMapping::new(
            address,
            mapped_length,
        )))
    }

    /// Returns the first mapped byte when this is a non-empty input.
    const fn address(&self) -> Option<NonNull<u8>> {
        match self {
            Self::Empty => None,
            Self::Mapped(mapping) => Some(mapping.address()),
        }
    }

    /// Snapshots one checked range without admitting requestor memory into Rust's aliasing model.
    /// # Errors
    ///
    /// Rejects overflow or a range beyond the captured input. A nonempty copy also
    /// requires a usable address and representable mapping length.
    #[expect(
        unsafe_code,
        reason = "the pending IRP retains the opaque mapped input through this checked copy"
    )]
    fn copy_window(&self, offset: usize, destination: &mut [u8]) -> DriverResult<()> {
        match self {
            Self::Empty if offset == 0 && destination.is_empty() => Ok(()),
            Self::Empty => Err(DriverError::InternalInvariantViolation),
            Self::Mapped(mapping) => {
                let end = offset
                    .checked_add(destination.len())
                    .ok_or(DriverError::InternalInvariantViolation)?;
                if end > mapping.len() {
                    return Err(DriverError::InternalInvariantViolation);
                }
                if destination.is_empty() {
                    return Ok(());
                }
                unsafe {
                    // SAFETY: The pending IRP keeps the system mapping readable, and safe callers
                    // cannot construct `destination` as an alias of this opaque requestor range.
                    super::copy_requestor_input_window(
                        Some(mapping.address()),
                        mapping.len(),
                        offset,
                        destination,
                    )
                }
            }
        }
    }
}

impl PreparedQueryEa {
    /// Returns the immutable scalar stack payload.
    pub(crate) const fn stack(&self) -> QueryEaStack {
        self.stack
    }

    /// Borrows the captured EA selection.
    pub(crate) fn selection(&self) -> &PreparedEaSelection {
        &self.selection
    }
}

/// I/O Manager auxiliary input copied into owned nonpaged native memory.
#[derive(Debug)]
struct CapturedAuxiliaryInput {
    /// First byte of the native allocation.
    address: NonNull<u8>,
    /// Exact copied byte count.
    length: NonZeroUsize,
}

#[expect(
    unsafe_code,
    reason = "the captured input owns a raw nonpaged allocation, so moving it inside the device-mailbox payload needs an explicit Send assertion"
)]
// SAFETY: The immutable nonpaged allocation is uniquely owned and crosses threads only inside the
// typed device-mailbox payload whose publication requires `Send`.
unsafe impl Send for CapturedAuxiliaryInput {}

impl CapturedAuxiliaryInput {
    /// Captures a bounded EA name list before an IRP is queued.
    /// # Errors
    ///
    /// Rejects an unrepresentable request length or a failed native capture. Success must
    /// supply a non-null snapshot of exactly the requested nonzero length. The host stub
    /// returns `InvalidDeviceRequest`.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the EA name list is copied by the native SEH-protected capture boundary into a raw allocation whose ownership the constructor takes over"
        )
    )]
    fn capture_ea_name_list(
        source: NonNull<c_void>,
        length: super::IrpBufferLength,
    ) -> Result<Self, IrpCompletion> {
        #[cfg(not(test))]
        {
            let length = wdk_sys::ULONG::try_from(length.as_usize())
                .map_err(|_| IrpCompletion::from_error(DriverError::InvalidParameter))?;
            let mut snapshot = core::ptr::null_mut();
            let mut captured_length = 0;
            let status = unsafe {
                // SAFETY: The active IRP retains this I/O Manager-captured list. The native
                // boundary copies its bounded range into an independently owned allocation.
                ffi::ext4win_capture_io_manager_ea_name_list(
                    source.as_ptr(),
                    length,
                    core::ptr::addr_of_mut!(snapshot),
                    core::ptr::addr_of_mut!(captured_length),
                )
            };
            ensure_native_success(status)?;
            if captured_length != length {
                if !snapshot.is_null() {
                    unsafe {
                        // SAFETY: Native capture transferred this allocation to the constructor.
                        ffi::ext4win_release_captured_auxiliary_input(snapshot);
                    }
                }
                return Err(IrpCompletion::from_error(
                    DriverError::InternalInvariantViolation,
                ));
            }
            let Some(address) = NonNull::new(snapshot.cast::<u8>()) else {
                return Err(IrpCompletion::from_error(
                    DriverError::InternalInvariantViolation,
                ));
            };
            let Some(length) =
                NonZeroUsize::new(usize::try_from(captured_length).map_err(|_| {
                    IrpCompletion::from_error(DriverError::InternalInvariantViolation)
                })?)
            else {
                unsafe {
                    // SAFETY: Native capture returned a null-length violation with ownership
                    // transferred to this failed constructor.
                    ffi::ext4win_release_captured_auxiliary_input(address.as_ptr().cast());
                }
                return Err(IrpCompletion::from_error(
                    DriverError::InternalInvariantViolation,
                ));
            };
            Ok(Self { address, length })
        }
        #[cfg(test)]
        {
            let _: NonNull<c_void> = source;
            let _: super::IrpBufferLength = length;
            Err(IrpCompletion::from_error(DriverError::InvalidDeviceRequest))
        }
    }

    /// Captures a query-directory filename pattern, returning `None` for an empty string.
    /// # Errors
    ///
    /// Preserves native capture failures. A successful empty result must have no allocation;
    /// a nonempty pattern requires both a pointer and a representable length. The host stub
    /// returns `InvalidDeviceRequest`.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the search pattern is copied by the native SEH-protected capture boundary into a raw allocation whose ownership the constructor takes over"
        )
    )]
    fn capture_directory_pattern(
        source: NonNull<wdk_sys::UNICODE_STRING>,
    ) -> Result<Option<Self>, IrpCompletion> {
        #[cfg(not(test))]
        {
            let mut snapshot = core::ptr::null_mut();
            let mut captured_length = 0;
            let status = unsafe {
                // SAFETY: The native boundary captures and validates the I/O-manager-owned string
                // header and payload under SEH protection.
                ffi::ext4win_capture_io_manager_directory_pattern(
                    source.as_ptr(),
                    core::ptr::addr_of_mut!(snapshot),
                    core::ptr::addr_of_mut!(captured_length),
                )
            };
            ensure_native_success(status)?;
            if captured_length == 0 {
                if !snapshot.is_null() {
                    unsafe {
                        // SAFETY: Native capture transferred this unexpected allocation to the
                        // constructor, which releases it before reporting the invariant failure.
                        ffi::ext4win_release_captured_auxiliary_input(snapshot);
                    }
                    return Err(IrpCompletion::from_error(
                        DriverError::InternalInvariantViolation,
                    ));
                }
                return Ok(None);
            }
            let Some(address) = NonNull::new(snapshot.cast::<u8>()) else {
                return Err(IrpCompletion::from_error(
                    DriverError::InternalInvariantViolation,
                ));
            };
            let Some(length) =
                NonZeroUsize::new(usize::try_from(captured_length).map_err(|_| {
                    IrpCompletion::from_error(DriverError::InternalInvariantViolation)
                })?)
            else {
                unsafe {
                    // SAFETY: Native capture transferred this allocation to the constructor.
                    ffi::ext4win_release_captured_auxiliary_input(address.as_ptr().cast());
                }
                return Err(IrpCompletion::from_error(
                    DriverError::InternalInvariantViolation,
                ));
            };
            Ok(Some(Self { address, length }))
        }
        #[cfg(test)]
        {
            let _: NonNull<wdk_sys::UNICODE_STRING> = source;
            Err(IrpCompletion::from_error(DriverError::InvalidDeviceRequest))
        }
    }

    /// Borrows the exact captured bytes.
    #[expect(
        unsafe_code,
        reason = "the snapshot is a raw native allocation, so its initialized bytes are borrowed by rebuilding a slice from the owned pointer and length"
    )]
    fn as_slice(&self) -> &[u8] {
        unsafe {
            // SAFETY: Native capture initialized exactly `length` bytes in this owned allocation.
            core::slice::from_raw_parts(self.address.as_ptr(), self.length.get())
        }
    }
}

impl Drop for CapturedAuxiliaryInput {
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the snapshot's raw native allocation is released through the native free routine that matches its capture"
        )
    )]
    fn drop(&mut self) {
        #[cfg(not(test))]
        unsafe {
            // SAFETY: This value uniquely owns the native snapshot allocation.
            ffi::ext4win_release_captured_auxiliary_input(self.address.as_ptr().cast());
        }
    }
}

/// Request identity captured before the IRP enters the pending queue.
#[derive(Debug)]
pub(super) struct QueueContext {
    /// One physical verify attempt per original captured request, independent from read retries.
    verification: VerificationBudget,
    /// Original-thread charge and urgency, consumed once by the operation's fixed reactor slot.
    #[cfg(not(test))]
    requestor_io: Option<RequestorIo>,
    /// Complete typed request classification plus any requestor-context capture.
    prepared: PreparedRequest,
    /// Progress responsibility captured before the IRP enters the queue.
    execution: super::scheduler::ExecutionClass,
    /// Stable cleanup cancellation identity; no queued stack re-decode is required.
    cancellation_key: QueueCancellationKey,
}

/// A repeated physical verify condition must become an error rather than an unbounded loop.
#[derive(Debug)]
enum VerificationBudget {
    /// No I/O Manager verify has been requested for this capture.
    Available,
    /// One worker has consumed this request's sole verify attempt.
    Spent,
}

/// Queue metadata ownership after dispatch selects allocation-free lifecycle requests or captured
/// requestor state.
#[derive(Debug)]
pub(super) enum QueueContextOwnership {
    /// Heap-owned request classification and requestor-context capture.
    Captured(Box<QueueContext>),
    /// Allocation-free handle barrier retained in the queue marker.
    Finalize(crate::irp::FinalizationRequest),
}

impl QueueContextOwnership {
    /// Consumes captured notification authority while releasing every other queue resource.
    /// # Errors
    /// Rejects a request that did not capture an original notification subject.
    pub(super) fn into_notification_subject(
        self,
    ) -> DriverResult<crate::kernel::requestor_subject::NotificationSubject> {
        let Self::Captured(context) = self else {
            return Err(DriverError::InternalInvariantViolation);
        };
        match context.prepared {
            PreparedRequest::DirectoryControl(PreparedDirectoryControl::NotifyChangeDirectory(
                subject,
            )) => Ok(subject),
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }
    /// Consumes this original request's finite verify admission before worker publication.
    /// # Errors
    /// Returns verify-required after the sole attempt, or invalid-device-request for finalization.
    pub(super) fn claim_media_verification(&mut self) -> DriverResult<()> {
        let Self::Captured(context) = self else {
            return Err(DriverError::InvalidDeviceRequest);
        };
        match context.verification {
            VerificationBudget::Available => {
                context.verification = VerificationBudget::Spent;
                Ok(())
            }
            VerificationBudget::Spent => Err(DriverError::VerifyRequired),
        }
    }
    /// Transfers the captured charge and urgency without consulting the actor thread.
    #[cfg(not(test))]
    pub(super) fn take_requestor_io(&mut self, target: &ActiveIrp<'_>) -> RequestorIo {
        match self {
            Self::Captured(context) => context.requestor_io.take().unwrap_or_else(|| {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            }),
            Self::Finalize(_) => RequestorIo::capture_lifecycle(target),
        }
    }
    /// Derives the independent progress lane from the immutable captured request.
    pub(super) fn execution_class(&self) -> super::scheduler::ExecutionClass {
        match self {
            Self::Finalize(_) => super::scheduler::ExecutionClass::Finalization,
            Self::Captured(context) => context.execution_class(),
        }
    }

    /// Moves the sealed command to its sole control operation.
    /// # Errors
    /// Rejects another request kind or a command already consumed.
    pub(super) fn take_administration(
        &mut self,
    ) -> DriverResult<crate::administration::AdministrationCommand> {
        let Self::Captured(context) = self else {
            return Err(DriverError::InternalInvariantViolation);
        };
        match &mut context.prepared {
            PreparedRequest::Administration(command) => command
                .take()
                .ok_or(DriverError::InternalInvariantViolation),
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }
    /// Returns only key authority captured from the original requestor thread.
    /// # Errors
    /// Returns access denied when the queued request has no privileged key capability.
    pub(super) fn key_control(&self) -> DriverResult<PreparedKeyControl> {
        match self {
            Self::Captured(context) => match &context.prepared {
                PreparedRequest::KeyControl(control) => Ok(*control),
                _ => Err(DriverError::AccessDenied),
            },
            Self::Finalize(_) => Err(DriverError::AccessDenied),
        }
    }

    /// Borrows only the original subject captured for a namespace mutation.
    /// # Errors
    /// Rejects attempts to obtain target authorization from an ordinary request.
    pub(super) fn namespace_subject(
        &self,
    ) -> DriverResult<&crate::kernel::requestor_subject::RequestorSubject> {
        match self {
            Self::Captured(context) => match &context.prepared {
                PreparedRequest::NamespaceInformation(subject) => Ok(subject),
                _ => Err(DriverError::AccessDenied),
            },
            Self::Finalize(_) => Err(DriverError::AccessDenied),
        }
    }

    /// Borrows the read contract captured before queue insertion.
    /// # Errors
    ///
    /// Returns an invariant error when this is not a captured read request.
    pub(super) fn read(&self) -> DriverResult<&PreparedRead> {
        match self {
            Self::Captured(context) => context.read(),
            Self::Finalize(_) => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Mutably borrows the read contract captured before queue insertion.
    /// # Errors
    ///
    /// Returns an invariant error when this is not a captured read request.
    pub(super) fn read_mut(&mut self) -> DriverResult<&mut PreparedRead> {
        match self {
            Self::Captured(context) => context.read_mut(),
            Self::Finalize(_) => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Borrows the write contract captured before queue insertion.
    /// # Errors
    ///
    /// Returns an invariant error when this is not a captured write request.
    pub(super) fn write(&self) -> DriverResult<&PreparedWrite> {
        match self {
            Self::Captured(context) => context.write(),
            Self::Finalize(_) => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Borrows the opaque query-security output target.
    /// # Errors
    ///
    /// Returns an invariant error when this is not captured query-security metadata.
    pub(super) fn query_security_parts(
        &mut self,
    ) -> DriverResult<(SecuritySelection, &mut CapturedRequestorOutput)> {
        match self {
            Self::Captured(context) => context.query_security_parts(),
            Self::Finalize(_) => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Borrows the issuer's open-query record.
    /// # Errors
    /// Returns an invariant error for a different prepared request.
    pub(super) fn open_query_output(&mut self) -> DriverResult<&mut OpenQueryOutput> {
        match self {
            Self::Captured(context) => context.open_query_output(),
            Self::Finalize(_) => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Borrows the origin-qualified allocation payload through its completion owner's unique lease.
    /// # Errors
    /// Returns an invariant error for a different prepared request.
    pub(super) fn allocation_parts(
        &mut self,
    ) -> DriverResult<(AllocationStart, &mut CapturedRequestorOutput)> {
        match self {
            Self::Captured(context) => context.allocation_parts(),
            Self::Finalize(_) => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Borrows the immutable set-security snapshot.
    /// # Errors
    ///
    /// Returns an invariant error when this is not captured set-security metadata.
    pub(super) fn set_security_parts(&self) -> DriverResult<SetSecurityInput<'_>> {
        match self {
            Self::Captured(context) => context.set_security_parts(),
            Self::Finalize(_) => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Borrows the complete QueryDirectory payload.
    /// # Errors
    ///
    /// Returns an invariant error when this is not captured query-directory metadata.
    pub(super) fn query_directory(&self) -> DriverResult<&PreparedQueryDirectory> {
        match self {
            Self::Captured(context) => context.query_directory(),
            Self::Finalize(_) => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Borrows the complete QueryEa payload.
    /// # Errors
    ///
    /// Returns an invariant error when this is not captured query-EA metadata.
    pub(super) fn query_ea(&self) -> DriverResult<&PreparedQueryEa> {
        match self {
            Self::Captured(context) => context.query_ea(),
            Self::Finalize(_) => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Borrows the retained subject and output of a quota query.
    ///
    /// # Errors
    /// Requests without quota authority have no captured query or output.
    pub(super) fn quota_query(&mut self) -> DriverResult<&mut PreparedQueryQuota> {
        match self {
            Self::Captured(context) => context.quota_query(),
            Self::Finalize(_) => Err(DriverError::InternalInvariantViolation),
        }
    }
}

impl QueueContext {
    /// Returns the retained selectors and output for a quota IRP.
    ///
    /// # Errors
    /// A different request variant cannot authorize quota access.
    pub(super) fn quota_query(&mut self) -> DriverResult<&mut PreparedQueryQuota> {
        match &mut self.prepared {
            PreparedRequest::QueryQuota(query) => Ok(query),
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }
    /// Paging must progress even while ordinary Cache Manager work owns its execution slots.
    pub(super) fn execution_class(&self) -> super::scheduler::ExecutionClass {
        self.execution
    }

    /// Captures one queued request while dispatch still runs in the requestor's context.
    /// # Errors
    ///
    /// Returns a completion payload when stack classification, requestor-memory capture, or
    /// queue-context allocation fails.
    pub(super) fn capture(
        target: &ActiveIrp<'_>,
        entry: RequestEntry,
    ) -> Result<QueueContextOwnership, IrpCompletion> {
        let stack = target.current_stack().map_err(IrpCompletion::from_error)?;
        match entry {
            RequestEntry::Dispatch(DispatchMajor::Cleanup) => {
                stack.file_object().map_err(IrpCompletion::from_error)?;
                return Ok(QueueContextOwnership::Finalize(
                    crate::irp::FinalizationRequest::Cleanup,
                ));
            }
            RequestEntry::Dispatch(DispatchMajor::Close) => {
                stack.file_object().map_err(IrpCompletion::from_error)?;
                return Ok(QueueContextOwnership::Finalize(
                    crate::irp::FinalizationRequest::Close,
                ));
            }
            _ => {}
        }
        let (prepared, cancellation_key) = match entry {
            RequestEntry::Dispatch(major) => PreparedRequest::capture(target, stack, major)?,
            // The FILE_OBJECT belongs to the issuer's stack frame and never reaches CLEANUP.
            RequestEntry::OpenQuery => (
                PreparedRequest::QueryOpen(
                    OpenQueryOutput::capture(target).map_err(IrpCompletion::from_error)?,
                ),
                QueueCancellationKey::Device,
            ),
        };
        let execution = prepared.execution_class(stack);
        memory::boxed_try_with(|| {
            Ok(Self {
                prepared,
                execution,
                cancellation_key,
                #[cfg(not(test))]
                requestor_io: Some(RequestorIo::capture(target)),
                verification: VerificationBudget::Available,
            })
        })
        .map(QueueContextOwnership::Captured)
        .map_err(IrpCompletion::from_error)
    }

    /// Builds a create context for tests of terminal ownership independent of native capture.
    /// # Errors
    ///
    /// Returns an allocation error when the context cannot be boxed.
    #[cfg(test)]
    pub(super) fn for_test_create() -> DriverResult<Box<Self>> {
        memory::boxed_try_with(|| {
            Ok(Self {
                execution: super::scheduler::ExecutionClass::Ordinary,
                prepared: PreparedRequest::Create,
                cancellation_key: QueueCancellationKey::Device,
                verification: VerificationBudget::Available,
            })
        })
    }

    /// Returns whether this queued request belongs to a cleanup cancellation identity.
    pub(super) fn matches_cancellation_context(&self, context: PVOID) -> bool {
        context.is_null() || self.cancellation_key.matches(context)
    }

    /// Opaque identity for preserving ordering during a locked writeback selection.
    pub(super) fn queued_handle(&self) -> Option<super::scheduler::HandleId> {
        match self.cancellation_key {
            QueueCancellationKey::File(file) => {
                Some(super::scheduler::HandleId::from_address(file.0.get()))
            }
            QueueCancellationKey::Device => None,
        }
    }

    /// Returns whether CLEANUP may cancel this not-yet-started ordinary request.
    pub(super) fn cleanup_cancel_eligible(&self) -> bool {
        !self.prepared.is_paging() && !matches!(&self.prepared, PreparedRequest::FlushBuffers)
    }

    /// Returns the request variant sealed before the IRP entered the queue.
    pub(super) const fn prepared(&self) -> &PreparedRequest {
        &self.prepared
    }

    /// Borrows the read contract captured before queue insertion.
    /// # Errors
    ///
    /// Returns an invariant error when this context is not a read request.
    pub(super) fn read(&self) -> DriverResult<&PreparedRead> {
        match &self.prepared {
            PreparedRequest::Read(request) => Ok(request),
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Mutably borrows the read contract captured before queue insertion.
    /// # Errors
    ///
    /// Returns an invariant error when this context is not a read request.
    pub(super) fn read_mut(&mut self) -> DriverResult<&mut PreparedRead> {
        match &mut self.prepared {
            PreparedRequest::Read(request) => Ok(request),
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Borrows the write contract captured before queue insertion.
    /// # Errors
    ///
    /// Returns an invariant error when this context is not a write request.
    pub(super) fn write(&self) -> DriverResult<&PreparedWrite> {
        match &self.prepared {
            PreparedRequest::Write(request) => Ok(request),
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Borrows the complete QueryDirectory payload sealed before queue insertion.
    /// # Errors
    ///
    /// Returns an invariant error when this context is not a query-directory request.
    pub(super) fn query_directory(&self) -> DriverResult<&PreparedQueryDirectory> {
        match &self.prepared {
            PreparedRequest::DirectoryControl(PreparedDirectoryControl::QueryDirectory(
                request,
            )) => Ok(request),
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Borrows the complete QueryEa payload sealed before queue insertion.
    /// # Errors
    ///
    /// Returns an invariant error when this context is not a query-EA request.
    pub(super) fn query_ea(&self) -> DriverResult<&PreparedQueryEa> {
        match &self.prepared {
            PreparedRequest::QueryEa(request) => Ok(request),
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Borrows the opaque query-security output target.
    /// # Errors
    ///
    /// Returns an invariant error when this context is not a file-scoped query-security request.
    pub(super) fn query_security_parts(
        &mut self,
    ) -> DriverResult<(SecuritySelection, &mut CapturedRequestorOutput)> {
        match &mut self.prepared {
            PreparedRequest::QuerySecurity { selection, output } => Ok((*selection, output)),
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Borrows the issuer's open-query record.
    /// # Errors
    /// Returns an invariant error for a different prepared request.
    pub(super) fn open_query_output(&mut self) -> DriverResult<&mut OpenQueryOutput> {
        match &mut self.prepared {
            PreparedRequest::QueryOpen(output) => Ok(output),
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Borrows the captured allocation coordinate and native output owner.
    /// # Errors
    /// Returns an invariant error for a different prepared request.
    pub(super) fn allocation_parts(
        &mut self,
    ) -> DriverResult<(AllocationStart, &mut CapturedRequestorOutput)> {
        match &mut self.prepared {
            PreparedRequest::AllocationQuery { start, output } => Ok((*start, output)),
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }

    /// Borrows the immutable set-security snapshot owned by this queued request.
    /// # Errors
    ///
    /// Returns an invariant error when this context is not a file-scoped set-security request.
    pub(super) fn set_security_parts(&self) -> DriverResult<SetSecurityInput<'_>> {
        match &self.prepared {
            PreparedRequest::SetSecurity {
                selection,
                descriptor,
                requestor,
            } => Ok(SetSecurityInput {
                selection: *selection,
                descriptor: descriptor.as_slice(),
                requestor: *requestor,
            }),
            _ => Err(DriverError::InternalInvariantViolation),
        }
    }
}

/// Whether the issuing token holds the volume-management privilege.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VolumeManagement {
    /// The privilege is enabled, or the requestor is the kernel.
    Held,
    /// The token lacks the privilege or has not enabled it.
    Absent,
}

impl VolumeManagement {
    /// Observes the issuing token without refusing the request.
    /// # Errors
    /// Returns a failed token capture.
    fn observe(target: &ActiveIrp<'_>) -> Result<Self, IrpCompletion> {
        let status = requestor_privilege_status(target, wdk_sys::SE_MANAGE_VOLUME_PRIVILEGE);
        if status == wdk_sys::STATUS_PRIVILEGE_NOT_HELD {
            return Ok(Self::Absent);
        }
        ensure_native_success(status)?;
        Ok(Self::Held)
    }
}

/// Checks the active IRP's effective requestor token before queue publication.
/// # Errors
/// Returns the capture failure or access denied for a missing volume-management privilege.
fn authorize_volume_management(target: &ActiveIrp<'_>) -> Result<(), IrpCompletion> {
    match VolumeManagement::observe(target)? {
        VolumeManagement::Held => Ok(()),
        VolumeManagement::Absent => Err(IrpCompletion::from_error(DriverError::AccessDenied)),
    }
}

/// Checks symbolic-link authority from the active IRP before queue publication.
/// # Errors
/// Returns the capture failure or privilege-not-held for a missing symbolic-link privilege.
fn authorize_symbolic_link(target: &ActiveIrp<'_>) -> Result<(), IrpCompletion> {
    ensure_native_success(requestor_privilege_status(
        target,
        wdk_sys::SE_CREATE_SYMBOLIC_LINK_PRIVILEGE,
    ))
}

/// Takes the issuing token's decision about a captured security change. Only the Windows access
/// model consults it.
#[cfg_attr(
    not(test),
    expect(
        unsafe_code,
        reason = "dispatch retains the IRP and the owned descriptor while native code checks the issuing token"
    )
)]
fn requestor_modification_status(
    _target: &ActiveIrp<'_>,
    _selection: SecuritySelection,
    _descriptor: &CapturedSetSecurityDescriptor,
) -> NTSTATUS {
    #[cfg(not(test))]
    unsafe {
        // SAFETY: The active dispatch retains the IRP, and capture validated the descriptor.
        ffi::ext4win_require_permitted_modification(
            _target.irp.as_ptr(),
            _selection.information(),
            _descriptor.address.as_ptr().cast(),
        )
    }
    #[cfg(test)]
    wdk_sys::STATUS_NOT_SUPPORTED
}

/// Performs the native privilege check on the active issuing context.
#[cfg_attr(
    not(test),
    expect(
        unsafe_code,
        reason = "dispatch retains the IRP while native code validates its issuing context"
    )
)]
fn requestor_privilege_status(_target: &ActiveIrp<'_>, _privilege: u32) -> NTSTATUS {
    #[cfg(not(test))]
    unsafe {
        // SAFETY: The active dispatch retains the IRP throughout the check.
        ffi::ext4win_require_requestor_privilege(_target.irp.as_ptr(), _privilege)
    }
    #[cfg(test)]
    wdk_sys::STATUS_PRIVILEGE_NOT_HELD
}

/// Captured mount-key operation authority of the active IRP's requestor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PreparedKeyControl {
    /// Adds a key with enabled volume-management privilege.
    Add,
    /// Removes a key with enabled volume-management privilege.
    Remove,
}

/// Pointer-free mount scalars plus stable kernel object identities.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MountAdmission {
    file_system_device: KernelDevice,
    vpb: KernelVpb,
    target_device: KernelDevice,
    output_buffer_length: IrpBufferLength,
}

#[expect(
    unsafe_code,
    reason = "the captured mount identities cross the queue with their owning mount IRP"
)]
// SAFETY: The mount IRP pins the VPB and both device identities through capture and completion.
// Accessing mutable native VPB fields still requires the native VPB synchronization protocol.
unsafe impl Send for MountAdmission {}

impl MountAdmission {
    /// Filesystem control device that owns completion code.
    pub(crate) const fn file_system_device(self) -> KernelDevice {
        self.file_system_device
    }

    /// I/O Manager VPB retained by the mount IRP.
    pub(crate) const fn vpb(self) -> KernelVpb {
        self.vpb
    }

    /// Lower filesystem device selected for mount.
    pub(crate) const fn target_device(self) -> KernelDevice {
        self.target_device
    }

    /// Mount output capacity supplied by the I/O Manager.
    pub(crate) const fn output_buffer_length(self) -> IrpBufferLength {
        self.output_buffer_length
    }
}

/// Controls routed by the actor after requestor-context checks. Retained handle references,
/// locked allocation output and dedicated scheduling lanes use other `PreparedRequest` variants.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(
    not(test),
    expect(
        clippy::missing_docs_in_private_items,
        reason = "ordinary unit variants mirror FsControlCode; capture_user_control handles privilege checks and special routes before queueing"
    )
)]
pub(crate) enum PreparedFsControl {
    QueryVolumeIdentity,
    QueryFeatures,
    QueryInodeAttributes,
    QueryPosixStat,
    QueryUserXattr,
    SetUserXattr,
    ResolvePrincipal,
    ListQuota,
    QueryOwnQuota,
    SetQuotaPolicy,
    SetProject,
    QueryPosixAcl,
    SetPosixAcl,
    /// Inode mode or numeric ownership.
    SetPosixSecurity {
        /// Whether the issuing token manages volumes.
        management: VolumeManagement,
    },
    /// Buffered logical data usage.
    QueryFileRegions,
    SetDirectoryCasefold,
    IsVolumeDirty,
    SetZeroOnDeallocation,
    /// Persist sparse allocation policy.
    SetSparse,
    /// Clear a bounded file interval.
    SetZeroData,
    GetReparsePoint,
    /// Both set formats reach this route after the same symbolic-link privilege check.
    SetReparsePoint,
    DeleteReparsePoint,
    EnableVerity,
    GetEncryptionKeyStatus,
    LockVolume,
    UnlockVolume,
    DismountVolume,
    IsVolumeMounted,
    IsPathnameValid,
    AllowExtendedDasdIo,
    /// Purge-mode changes belong to synchronous dispatch, never to the queued actor.
    Unsupported,
}

/// Set-information admission that requires a different operation or an actor-time error.
#[derive(Clone, Copy, Debug)]
pub(crate) enum PreparedSetInformation {
    /// Ordinary filesystem metadata change.
    Mutation,
    /// Cache Manager notification that can bypass handle ordering.
    AdvanceValidDataLength,
    /// Explicit user request subject to handle ordering and access checks.
    ValidDataLength,
    /// Report this error after the usual device preflight.
    Rejected(DriverError),
}

/// Oplock routing is sealed together with the separate right to occupy a release slot.
#[derive(Clone, Copy, Debug)]
pub(crate) enum PreparedOplockControl {
    /// Takes the ordinary lane and checks for an active grant exclusion.
    Grant,
    /// Can wait for a break, so it uses ordinary capacity.
    ObserveBreak,
    /// Allows the break to advance while ordinary admission is blocked.
    ReleaseBreak,
}

impl PreparedOplockControl {
    /// Only a new grant conflicts with the actor's oplock mutation exclusion.
    pub(crate) const fn action(self) -> OplockControlAction {
        match self {
            Self::Grant => OplockControlAction::Grant,
            Self::ObserveBreak | Self::ReleaseBreak => OplockControlAction::BreakContinuation,
        }
    }
}

/// Requests admitted to an asynchronous device lane after synchronous dispatch work.
#[derive(Debug)]
pub(crate) enum PreparedRequest {
    /// Owned validated administrator identity command.
    Administration(Option<crate::administration::AdministrationCommand>),
    /// Cache Manager page acquisition; release notifications bypass this cancellable lane.
    Mdl(super::MdlTransfer),
    /// A mounted open or create; the control endpoint completes its opens in dispatch.
    Create,
    /// Attributes of a create name, answered without attaching a handle.
    QueryOpen(OpenQueryOutput),
    /// Read request with its complete output contract captured.
    Read(PreparedRead),
    /// Write request with scalar parameters and input mapping captured.
    Write(PreparedWrite),
    /// File information query. A paging query is a Memory Manager size query whose
    /// synchronous requester may own the stream's section synchronization.
    QueryInformation(DataIoKind),
    /// Effective access depends on the token at dispatch, including impersonation.
    StatInformation {
        /// Original paging classification for queue ordering.
        kind: DataIoKind,
        /// Retained independently of the actor thread.
        subject: crate::kernel::requestor_subject::RequestorSubject,
    },
    /// Captures the ordinary, valid-data-length or deferred-error route for a set request.
    SetInformation(PreparedSetInformation),
    /// Memory Manager end-of-file extension from a synchronous paging requester, with the
    /// section synchronization that requester owned when it dispatched this IRP.
    SectionEndOfFile(crate::kernel::stream::RequesterSectionExclusion),
    /// Namespace mutations retain the original requestor for replacement checks.
    NamespaceInformation(crate::kernel::requestor_subject::RequestorSubject),
    /// Capacity queries may carry the requestor SID for a quota-limited projection.
    QueryVolumeInformation(Option<ext4_security::Sid>),
    /// A volume-label update. Control-policy changes use `SetQuotaControl` instead.
    SetVolumeInformation,
    /// Management privilege checked on the issuing thread before passive persistence.
    SetQuotaControl,
    /// Directory request with all requestor-owned auxiliary input captured.
    DirectoryControl(PreparedDirectoryControl),
    /// Mount parameters decoded while the kernel still owns the original request stack.
    /// An invalid mount retains its ordinary actor-time completion order.
    Mount(Result<MountAdmission, DriverError>),
    /// User control authorized and classified in requestor context.
    FileSystemControl(PreparedFsControl),
    /// Sealed scheduling and FsRtl delegation semantics.
    OplockControl(PreparedOplockControl),
    /// Kernel-captured mounted association for a physical verification read.
    VerifyVolume(super::VerifyVolumeTarget),
    /// Embedded handle reference and immutable cluster-control scalars captured before deferral.
    ClusterControl(PreparedClusterControl),
    /// SeManageVolumePrivilege admitted on the original thread for one persistent dirty marker.
    MarkVolumeDirty,
    /// Requestor privilege checked before queue handoff; ordinary FSCTL cannot grant it.
    KeyControl(PreparedKeyControl),
    /// Volume-management privilege captured on the original thread for one free-space discard.
    Trim,
    /// Manage-volume privilege admitted in requestor context for a physical-origin query.
    RetrievalPointerBase,
    /// Allocation query with an origin-qualified index and uniquely owned locked output pages.
    AllocationQuery {
        /// Origin-qualified starting coordinate sealed in requestor context.
        start: AllocationStart,
        /// Bounded native output capacity retained until publication or cancellation.
        output: CapturedRequestorOutput,
    },
    /// Byte-range lock or unlock request whose live lock parameters remain IRP-owned.
    LockControl {
        /// Unlock requests have independent capacity so a wait cannot starve them.
        releases: bool,
    },
    /// File flushes can use writeback capacity; volume opens stay on the ordinary lane.
    FlushBuffers,
    /// Extended-attribute query with an owned selection list.
    QueryEa(PreparedQueryEa),
    /// User quota scope, selection, and reply destination captured at dispatch.
    QueryQuota(PreparedQueryQuota),
    /// Native quota limit change for which the issuing subject held volume management privilege.
    SetQuota(PreparedSetQuota),
    /// Changes Windows EAs as a metadata mutation; no selection list is needed for a set.
    SetEa,
    /// Query-security request with locked output pages and a system mapping.
    QuerySecurity {
        /// Security components selected in requestor context.
        selection: SecuritySelection,
        /// Opaque native target that never exposes requestor memory to Rust.
        output: CapturedRequestorOutput,
    },
    /// Set-security request with an owned, bounded descriptor snapshot.
    SetSecurity {
        /// Security components selected in requestor context.
        selection: SecuritySelection,
        /// Owned descriptor snapshot.
        descriptor: CapturedSetSecurityDescriptor,
        /// Decision of the issuing token about this change.
        requestor: NTSTATUS,
    },
    /// Volume shadow-copy consistency barrier; no requestor buffer is deferred.
    Snapshot,
    /// Starts a device-scoped close, not a per-handle flush.
    Shutdown,
    /// Device-scoped reversible removal preparation; no FILE_OBJECT is required.
    QueryRemove,
}

impl PreparedRequest {
    /// Cache and Memory Manager requests whose synchronous requester may own stream resources
    /// that ordinary work waits for. They need independent execution capacity, bypass handle
    /// ordering, and are never cancelled by CLEANUP.
    pub(crate) fn is_paging(&self) -> bool {
        match self {
            Self::Read(read) => read.kind() == DataIoKind::Paging,
            Self::Write(write) => write.kind() == DataIoKind::Paging,
            Self::QueryInformation(kind) | Self::StatInformation { kind, .. } => {
                *kind == DataIoKind::Paging
            }
            Self::SectionEndOfFile(_) => true,
            _ => false,
        }
    }

    /// Resolves privilege checks, embedded handles and requestor-owned buffers before the actor
    /// can lose the issuing thread's context.
    ///
    /// # Errors
    /// Rejects requestor privilege, handle, or buffer capture failures before queueing.
    fn capture_user_control(
        target: &ActiveIrp<'_>,
        control: super::FileSystemControlStack,
        key: QueueCancellationKey,
    ) -> Result<(Self, QueueCancellationKey), IrpCompletion> {
        let code = control.fs_control_code();
        let ordinary = match code {
            FsControlCode::MarkVolumeDirty => {
                authorize_volume_management(target)?;
                return Ok((Self::MarkVolumeDirty, key));
            }
            FsControlCode::MoveFile | FsControlCode::MarkHandle => {
                if code == FsControlCode::MoveFile {
                    authorize_volume_management(target)?;
                }
                let captured = PreparedClusterControl::capture(target, code)
                    .map_err(IrpCompletion::from_error)?;
                if captured.requires_volume_management() {
                    authorize_volume_management(target)?;
                }
                return Ok((Self::ClusterControl(captured), key));
            }
            FsControlCode::QueryFileRegions => PreparedFsControl::QueryFileRegions,
            FsControlCode::GetRetrievalPointers
            | FsControlCode::GetRetrievalPointerCount
            | FsControlCode::QueryAllocatedRanges
            | FsControlCode::GetVolumeBitmap => {
                return capture_allocation_query(target, control, key);
            }
            FsControlCode::TrimVolume => {
                authorize_volume_management(target)?;
                return Ok((Self::Trim, key));
            }
            FsControlCode::GetRetrievalPointerBase => {
                authorize_volume_management(target)?;
                return Ok((Self::RetrievalPointerBase, key));
            }
            FsControlCode::AddEncryptionKey | FsControlCode::RemoveEncryptionKey => {
                authorize_volume_management(target)?;
                let control = if code == FsControlCode::AddEncryptionKey {
                    PreparedKeyControl::Add
                } else {
                    PreparedKeyControl::Remove
                };
                return Ok((Self::KeyControl(control), key));
            }
            FsControlCode::OplockBreakNotify => {
                return Ok((
                    Self::OplockControl(PreparedOplockControl::ObserveBreak),
                    key,
                ));
            }
            FsControlCode::RequestOplockLevel1
            | FsControlCode::RequestOplockLevel2
            | FsControlCode::RequestBatchOplock
            | FsControlCode::OplockBreakAcknowledge
            | FsControlCode::OplockBatchAckClosePending
            | FsControlCode::OplockBreakAckNoLevel2
            | FsControlCode::RequestFilterOplock
            | FsControlCode::RequestOplock => {
                let input = target
                    .buffered_input(control.input_buffer_length())
                    .map_err(IrpCompletion::from_error)?;
                let route = match code
                    .oplock_action(input)
                    .map_err(IrpCompletion::from_error)?
                {
                    OplockControlAction::Grant => PreparedOplockControl::Grant,
                    OplockControlAction::BreakContinuation => PreparedOplockControl::ReleaseBreak,
                };
                return Ok((Self::OplockControl(route), key));
            }
            FsControlCode::SetReparsePoint | FsControlCode::SetReparsePointEx => {
                authorize_symbolic_link(target)?;
                PreparedFsControl::SetReparsePoint
            }
            FsControlCode::QueryVolumeIdentity => PreparedFsControl::QueryVolumeIdentity,
            FsControlCode::QueryFeatures => PreparedFsControl::QueryFeatures,
            FsControlCode::QueryUserXattr => PreparedFsControl::QueryUserXattr,
            FsControlCode::SetUserXattr => PreparedFsControl::SetUserXattr,
            FsControlCode::ResolvePrincipal => PreparedFsControl::ResolvePrincipal,
            FsControlCode::ListQuota => {
                authorize_volume_management(target)?;
                PreparedFsControl::ListQuota
            }
            FsControlCode::SetQuotaPolicy => {
                authorize_volume_management(target)?;
                PreparedFsControl::SetQuotaPolicy
            }
            FsControlCode::QueryOwnQuota => {
                let bytes = target
                    .buffered_input(control.input_buffer_length())
                    .map_err(IrpCompletion::from_error)?;
                let query = ext4_security::QuotaPrincipal::decode(bytes)
                    .map_err(|error| IrpCompletion::from_error(error.into()))?;
                quota::authorize_own_principal(target, query.account)?;
                PreparedFsControl::QueryOwnQuota
            }
            FsControlCode::SetProject => PreparedFsControl::SetProject,
            FsControlCode::QueryPosixAcl => PreparedFsControl::QueryPosixAcl,
            FsControlCode::SetPosixAcl => {
                let bytes = target
                    .buffered_input(control.input_buffer_length())
                    .map_err(IrpCompletion::from_error)?;
                if crate::request::attributes::acl_requires_management(bytes)
                    .map_err(IrpCompletion::from_error)?
                {
                    authorize_volume_management(target)?;
                }
                PreparedFsControl::SetPosixAcl
            }
            FsControlCode::SetPosixSecurity => {
                if !control.output_buffer_length().is_empty() {
                    return Err(IrpCompletion::from_error(DriverError::InvalidBufferSize));
                }
                let bytes = target
                    .buffered_input(control.input_buffer_length())
                    .map_err(IrpCompletion::from_error)?;
                let edit = ext4_security::SecurityEdit::decode(bytes)
                    .map_err(|error| IrpCompletion::from_error(error.into()))?;
                let management = if edit.requires_management() {
                    authorize_volume_management(target)?;
                    VolumeManagement::Held
                } else {
                    VolumeManagement::observe(target)?
                };
                PreparedFsControl::SetPosixSecurity { management }
            }
            FsControlCode::QueryInodeAttributes => PreparedFsControl::QueryInodeAttributes,
            FsControlCode::QueryPosixStat => PreparedFsControl::QueryPosixStat,
            FsControlCode::SetDirectoryCasefold => PreparedFsControl::SetDirectoryCasefold,
            FsControlCode::IsVolumeDirty => PreparedFsControl::IsVolumeDirty,
            FsControlCode::SetSparse => PreparedFsControl::SetSparse,
            FsControlCode::SetZeroData => PreparedFsControl::SetZeroData,
            FsControlCode::SetZeroOnDeallocation => PreparedFsControl::SetZeroOnDeallocation,
            FsControlCode::GetReparsePoint => PreparedFsControl::GetReparsePoint,
            FsControlCode::DeleteReparsePoint => PreparedFsControl::DeleteReparsePoint,
            FsControlCode::EnableVerity => PreparedFsControl::EnableVerity,
            FsControlCode::GetEncryptionKeyStatus => PreparedFsControl::GetEncryptionKeyStatus,
            FsControlCode::LockVolume => PreparedFsControl::LockVolume,
            FsControlCode::UnlockVolume => PreparedFsControl::UnlockVolume,
            FsControlCode::DismountVolume => PreparedFsControl::DismountVolume,
            FsControlCode::IsVolumeMounted => PreparedFsControl::IsVolumeMounted,
            FsControlCode::IsPathnameValid => PreparedFsControl::IsPathnameValid,
            FsControlCode::AllowExtendedDasdIo => PreparedFsControl::AllowExtendedDasdIo,
            FsControlCode::SetPurgeFailureMode => PreparedFsControl::Unsupported,
        };
        Ok((Self::FileSystemControl(ordinary), key))
    }

    /// Derives queue capacity from the sealed request.
    fn execution_class(
        &self,
        stack: super::CurrentIrpStackLocation<'_>,
    ) -> super::scheduler::ExecutionClass {
        use super::scheduler::ExecutionClass;
        match self {
            Self::VerifyVolume(_) => ExecutionClass::Verification,
            Self::LockControl { releases: true }
            | Self::OplockControl(PreparedOplockControl::ReleaseBreak) => ExecutionClass::Release,
            request if request.is_paging() => ExecutionClass::Paging,
            Self::Write(_) | Self::FlushBuffers
                if stack
                    .file_object()
                    .is_ok_and(|file| file.flags() & wdk_sys::FO_VOLUME_OPEN == 0) =>
            {
                ExecutionClass::Writeback
            }
            _ => ExecutionClass::Ordinary,
        }
    }

    /// Captures one queued request and its stable cancellation identity.
    /// # Errors
    ///
    /// Returns the immediate completion for a nonqueueable major or a dispatch-time failure
    /// such as a rejected MDL action, invalid selector, privilege denial or failed capture of
    /// requestor buffers or credentials. Errors carried by a prepared request remain queued.
    fn capture(
        target: &ActiveIrp<'_>,
        stack: super::CurrentIrpStackLocation<'_>,
        major: DispatchMajor,
    ) -> Result<(Self, QueueCancellationKey), IrpCompletion> {
        let generic_key = || QueueCancellationKey::from_stack(stack);
        match major {
            DispatchMajor::DeviceControl => Self::capture_device_control(target, stack),
            DispatchMajor::Create => Ok((Self::Create, generic_key())),
            DispatchMajor::Read => Ok((
                match stack.mdl_action(false).map_err(IrpCompletion::from_error)? {
                    Some(super::MdlAction::Read) => Self::Mdl(super::MdlTransfer::Read),
                    Some(
                        super::MdlAction::ReadComplete
                        | super::MdlAction::WriteComplete
                        | super::MdlAction::Write,
                    ) => return Err(IrpCompletion::from_error(DriverError::InvalidParameter)),
                    None => Self::Read(PreparedRead::capture(target, stack)?),
                },
                generic_key(),
            )),
            DispatchMajor::Write => Ok((
                match stack.mdl_action(true).map_err(IrpCompletion::from_error)? {
                    Some(super::MdlAction::Write) => Self::Mdl(super::MdlTransfer::Write),
                    Some(
                        super::MdlAction::ReadComplete
                        | super::MdlAction::WriteComplete
                        | super::MdlAction::Read,
                    ) => return Err(IrpCompletion::from_error(DriverError::InvalidParameter)),
                    None => Self::Write(PreparedWrite::capture(target, stack)?),
                },
                generic_key(),
            )),
            DispatchMajor::QueryInformation => {
                use crate::irp::QueryFileInformationClass as Class;
                let kind = target.data_io_kind();
                if matches!(
                    stack.query_file().map(|query| query.information_class()),
                    Ok(Class::Stat | Class::StatLx)
                ) {
                    #[expect(
                        unsafe_code,
                        reason = "stat captures the effective token while the issuing IRP and its device are still active"
                    )]
                    let subject = unsafe {
                        // SAFETY: The dispatch view borrows both objects through synchronous capture.
                        crate::kernel::requestor_subject::RequestorSubject::capture(
                            target.device(),
                            target.irp,
                        )
                    }
                    .map_err(IrpCompletion::from_error)?;
                    Ok((Self::StatInformation { kind, subject }, generic_key()))
                } else {
                    Ok((Self::QueryInformation(kind), generic_key()))
                }
            }
            DispatchMajor::SetInformation => Self::capture_set_information(target, stack),
            DispatchMajor::QueryVolumeInformation => quota::capacity_subject(target)
                .map(|subject| (Self::QueryVolumeInformation(subject), generic_key())),
            DispatchMajor::SetVolumeInformation => {
                let class = stack
                    .set_volume()
                    .map_err(IrpCompletion::from_error)?
                    .information_class();
                let prepared = match class {
                    crate::irp::SetVolumeInformationClass::Control => {
                        authorize_volume_management(target)?;
                        Self::SetQuotaControl
                    }
                    crate::irp::SetVolumeInformationClass::Label => Self::SetVolumeInformation,
                };
                Ok((prepared, generic_key()))
            }
            DispatchMajor::DirectoryControl => Ok((
                match stack.directory_control_minor() {
                    DirectoryControlMinorFunction::QueryDirectory => {
                        let query = stack.query_directory().map_err(IrpCompletion::from_error)?;
                        let pattern = capture_directory_pattern(stack)?;
                        Self::DirectoryControl(PreparedDirectoryControl::QueryDirectory(
                            PreparedQueryDirectory {
                                stack: query,
                                pattern,
                            },
                        ))
                    }
                    DirectoryControlMinorFunction::NotifyChangeDirectory => {
                        stack
                            .notify_directory()
                            .map_err(IrpCompletion::from_error)?;
                        #[expect(
                            unsafe_code,
                            reason = "the notification subject is captured from the live device and IRP before the issuing thread yields to the actor"
                        )]
                        let subject = unsafe {
                            // SAFETY: The active request view retains both native objects during capture.
                            crate::kernel::requestor_subject::NotificationSubject::capture(
                                target.device(),
                                target.irp,
                            )
                        }
                        .map_err(IrpCompletion::from_error)?;
                        Self::DirectoryControl(PreparedDirectoryControl::NotifyChangeDirectory(
                            subject,
                        ))
                    }
                    DirectoryControlMinorFunction::NotifyChangeDirectoryEx => {
                        let information_class = stack
                            .notify_directory_ex()
                            .map_err(IrpCompletion::from_error)?;
                        // The FsRtl registration path implements only the standard minor-function
                        // contract. Do not submit EX requests with an incompatible output layout.
                        return Err(IrpCompletion::from_error(match information_class {
                            super::DirectoryNotifyInformationClass::Standard
                            | super::DirectoryNotifyInformationClass::Extended
                            | super::DirectoryNotifyInformationClass::Full => {
                                DriverError::NotSupported
                            }
                        }));
                    }
                    DirectoryControlMinorFunction::Unsupported => {
                        return Err(IrpCompletion::from_error(DriverError::InvalidDeviceRequest));
                    }
                },
                generic_key(),
            )),
            DispatchMajor::FileSystemControl => match stack.file_system_control_minor() {
                FileSystemControlMinorFunction::MountVolume => {
                    if target.requestor_mode() != 0 {
                        return Err(IrpCompletion::from_error(DriverError::AccessDenied));
                    }
                    let mount = stack.mount_volume().map(|mount| MountAdmission {
                        file_system_device: target.device(),
                        vpb: mount.vpb(),
                        target_device: mount.target_device(),
                        output_buffer_length: mount.output_buffer_length(),
                    });
                    Ok((Self::Mount(mount), QueueCancellationKey::Device))
                }
                FileSystemControlMinorFunction::VerifyVolume => {
                    if target.requestor_mode() != 0 {
                        return Err(IrpCompletion::from_error(DriverError::AccessDenied));
                    }
                    let verify = stack.verify_volume().map_err(IrpCompletion::from_error)?;
                    if verify.device != target.device() {
                        return Err(IrpCompletion::from_error(DriverError::InvalidParameter));
                    }
                    Ok((Self::VerifyVolume(verify), QueueCancellationKey::Device))
                }
                FileSystemControlMinorFunction::UserFsRequest => {
                    let control = stack
                        .file_system_control()
                        .map_err(IrpCompletion::from_error)?;
                    Self::capture_user_control(target, control, generic_key())
                }
                FileSystemControlMinorFunction::Unsupported => {
                    Err(IrpCompletion::from_error(DriverError::InvalidDeviceRequest))
                }
            },
            DispatchMajor::LockControl => Ok((
                Self::LockControl {
                    releases: stack.releases_byte_range_lock(),
                },
                generic_key(),
            )),
            DispatchMajor::FlushBuffers => Ok((Self::FlushBuffers, generic_key())),
            DispatchMajor::QueryEa => {
                let query = stack.query_ea().map_err(IrpCompletion::from_error)?;
                let selection = capture_ea_selection(stack)?;
                Ok((
                    Self::QueryEa(PreparedQueryEa {
                        stack: query,
                        selection,
                    }),
                    generic_key(),
                ))
            }
            DispatchMajor::SetEa => Ok((Self::SetEa, generic_key())),
            DispatchMajor::QueryQuota => PreparedQueryQuota::capture(target)
                .map(|quota| (Self::QueryQuota(quota), generic_key())),
            DispatchMajor::SetQuota => PreparedSetQuota::capture(target)
                .map(|quota| (Self::SetQuota(quota), generic_key())),
            DispatchMajor::QuerySecurity => {
                let query = stack.query_security().map_err(IrpCompletion::from_error)?;
                let capacity = query
                    .length()
                    .as_usize()
                    .min(ext4_security::MAX_DESCRIPTOR_BYTES);
                let output = CapturedRequestorOutput::capture(target, capacity)?;
                Ok((
                    Self::QuerySecurity {
                        selection: query.selection(),
                        output,
                    },
                    QueueCancellationKey::File(
                        stack
                            .file_object()
                            .map_err(IrpCompletion::from_error)?
                            .address()
                            .into(),
                    ),
                ))
            }
            DispatchMajor::SetSecurity => {
                let set = stack.set_security().map_err(IrpCompletion::from_error)?;
                let descriptor = CapturedSetSecurityDescriptor::capture(
                    set.security_descriptor_source(),
                    set.selection(),
                )?;
                let requestor = requestor_modification_status(target, set.selection(), &descriptor);
                Ok((
                    Self::SetSecurity {
                        selection: set.selection(),
                        descriptor,
                        requestor,
                    },
                    QueueCancellationKey::File(
                        stack
                            .file_object()
                            .map_err(IrpCompletion::from_error)?
                            .address()
                            .into(),
                    ),
                ))
            }
            DispatchMajor::Shutdown => Ok((Self::Shutdown, QueueCancellationKey::Device)),
            DispatchMajor::PlugAndPlay if stack.pnp_minor() == super::PnpMinor::QueryRemove => {
                Ok((Self::QueryRemove, QueueCancellationKey::Device))
            }
            DispatchMajor::Close | DispatchMajor::Cleanup | DispatchMajor::PlugAndPlay => {
                Err(IrpCompletion::from_error(DriverError::InvalidDeviceRequest))
            }
        }
    }

    /// Captures snapshot and administration controls in their issuing context.
    /// # Errors
    /// Rejects an unreadable stack or input buffer, oversized administration input, unsupported
    /// control, malformed query UUID or invalid replacement. Snapshot holds need no admin payload.
    fn capture_device_control(
        target: &ActiveIrp<'_>,
        stack: super::CurrentIrpStackLocation<'_>,
    ) -> Result<(Self, QueueCancellationKey), IrpCompletion> {
        let control = stack.device_control().map_err(IrpCompletion::from_error)?;
        if control.io_control_code() == super::super::IOCTL_VOLSNAP_FLUSH_AND_HOLD_WRITES {
            return Ok((Self::Snapshot, QueueCancellationKey::Device));
        }
        let length = control.input_buffer_length().as_usize();
        if length > ext4_security::MAX_MAPPING_BYTES {
            return Err(IrpCompletion::from_error(DriverError::InvalidBufferSize));
        }
        let input = target
            .buffered_input(control.input_buffer_length())
            .map_err(IrpCompletion::from_error)?;
        use crate::administration::AdministrationCommand;
        let command = match control.io_control_code() {
            ext4_security::QUERY_IDENTITY_IOCTL => AdministrationCommand::Identity(
                crate::identity::IdentityCommand::Query(ext4_core::FilesystemUuid::from_bytes(
                    input
                        .try_into()
                        .map_err(|_| IrpCompletion::from_error(DriverError::InvalidParameter))?,
                )),
            ),
            ext4_security::REPLACE_IDENTITY_IOCTL => {
                AdministrationCommand::Identity(crate::identity::IdentityCommand::Replace(
                    ext4_security::Replacement::decode(input)
                        .map_err(|error| IrpCompletion::from_error(error.into()))?,
                ))
            }
            ext4_control::QUERY_POLICY_IOCTL => AdministrationCommand::Policy(
                crate::policy::PolicyCommand::Query(ext4_core::FilesystemUuid::from_bytes(
                    input
                        .try_into()
                        .map_err(|_| IrpCompletion::from_error(DriverError::InvalidParameter))?,
                )),
            ),
            ext4_control::REPLACE_POLICY_IOCTL => {
                AdministrationCommand::Policy(crate::policy::PolicyCommand::Replace(
                    ext4_control::PolicyReplacement::decode(input)
                        .map_err(|error| IrpCompletion::from_error(error.into()))?,
                ))
            }
            _ => return Err(IrpCompletion::from_error(DriverError::InvalidDeviceRequest)),
        };
        Ok((
            Self::Administration(Some(command)),
            QueueCancellationKey::Device,
        ))
    }

    /// Observes paging resize exclusion or captures the subject for rename/link operations.
    /// # Errors
    /// Fails here if a paging resize lacks a file object or subject capture fails. A set-file
    /// decoding error travels in `PreparedSetInformation::Rejected` for the actor to handle.
    #[expect(
        unsafe_code,
        reason = "paging resize must observe the requesting thread's exclusion through the live stream header before queueing"
    )]
    fn capture_set_information(
        target: &ActiveIrp<'_>,
        stack: super::CurrentIrpStackLocation<'_>,
    ) -> Result<(Self, QueueCancellationKey), IrpCompletion> {
        let operation = stack.set_file().map(|set| set.operation());
        if target.data_io_kind() == DataIoKind::Paging
            && matches!(operation, Ok(super::SetFileOperation::Resize))
        {
            let header = stack
                .file_object()
                .map_err(IrpCompletion::from_error)?
                .stream_header();
            // Dispatch runs on the requesting thread; ownership observed here persists
            // until this synchronous request completes.
            let exclusion = unsafe {
                // SAFETY: The active request retains this FILE_OBJECT's FsContext.
                crate::kernel::stream::RequesterSectionExclusion::observe(header)
            };
            Ok((
                Self::SectionEndOfFile(exclusion),
                QueueCancellationKey::from_stack(stack),
            ))
        } else if matches!(
            operation,
            Ok(super::SetFileOperation::Rename(_)
                | super::SetFileOperation::RenameEx(_)
                | super::SetFileOperation::Link(_)
                | super::SetFileOperation::LinkEx(_))
        ) {
            #[expect(
                unsafe_code,
                reason = "rename and link borrow the native device and IRP to retain the requestor subject before leaving dispatch"
            )]
            let subject = unsafe {
                // SAFETY: The active request view retains both native objects during capture.
                crate::kernel::requestor_subject::RequestorSubject::capture(
                    target.device(),
                    target.irp,
                )
            }
            .map_err(IrpCompletion::from_error)?;
            Ok((
                Self::NamespaceInformation(subject),
                QueueCancellationKey::from_stack(stack),
            ))
        } else {
            let kind = match operation {
                Ok(super::SetFileOperation::AdvanceValidDataLength) => {
                    PreparedSetInformation::AdvanceValidDataLength
                }
                Ok(super::SetFileOperation::ValidDataLength) => {
                    PreparedSetInformation::ValidDataLength
                }
                Ok(_) => PreparedSetInformation::Mutation,
                Err(error) => PreparedSetInformation::Rejected(error),
            };
            Ok((
                Self::SetInformation(kind),
                QueueCancellationKey::from_stack(stack),
            ))
        }
    }
}

/// Captures and validates a QueryDirectory filename pattern.
/// # Errors
///
/// Returns a completion when the descriptor cannot be captured or its payload is malformed.
fn capture_directory_pattern(
    stack: super::CurrentIrpStackLocation<'_>,
) -> Result<PreparedDirectoryPattern, IrpCompletion> {
    let Some(source) = stack
        .query_directory_file_name()
        .map_err(IrpCompletion::from_error)?
    else {
        return Ok(PreparedDirectoryPattern::Unspecified);
    };
    let Some(captured) = CapturedAuxiliaryInput::capture_directory_pattern(source)? else {
        return Ok(PreparedDirectoryPattern::Unspecified);
    };
    decode_directory_pattern(captured.as_slice())
}

/// Converts a captured little-endian UTF-16 payload into its driver-owned representation.
/// # Errors
///
/// Returns an invalid-parameter completion for a truncated UTF-16 code unit or an allocation
/// completion when the owned vector cannot be constructed.
fn decode_directory_pattern(bytes: &[u8]) -> Result<PreparedDirectoryPattern, IrpCompletion> {
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(IrpCompletion::from_error(DriverError::InvalidParameter));
    }
    if matches!(pairs, [[b'*', 0]] | [[b'*', 0], [b'.', 0], [b'*', 0]]) {
        return Ok(PreparedDirectoryPattern::Name(DriverVec::new()));
    }
    let mut units = DriverVec::try_with_capacity(pairs.len()).map_err(IrpCompletion::from_error)?;
    for pair in pairs {
        let unit = u16::from_le_bytes(*pair);
        units.try_push(unit).map_err(IrpCompletion::from_error)?;
    }
    Ok(PreparedDirectoryPattern::Name(units))
}

/// Copies the I/O Manager-captured QueryEa name list or seals its scalar selection.
/// # Errors
///
/// Returns a completion when the name list cannot be captured or an owned copy cannot be
/// allocated.
fn capture_ea_selection(
    stack: super::CurrentIrpStackLocation<'_>,
) -> Result<PreparedEaSelection, IrpCompletion> {
    if let Some((source, length)) = stack
        .query_ea_name_list()
        .map_err(IrpCompletion::from_error)?
    {
        let captured = CapturedAuxiliaryInput::capture_ea_name_list(source, length)?;
        let mut bytes = DriverVec::try_with_capacity(captured.as_slice().len())
            .map_err(IrpCompletion::from_error)?;
        bytes
            .try_extend_from_copy_slice(captured.as_slice())
            .map_err(IrpCompletion::from_error)?;
        return Ok(PreparedEaSelection::Names(bytes));
    }

    Ok(PreparedEaSelection::Enumerate)
}

/// Stable FILE_OBJECT identity used by cleanup while the IRP is queue-owned.
#[derive(Clone, Copy, Debug)]
enum QueueCancellationKey {
    /// Request is scoped to one FILE_OBJECT.
    File(QueueFileObjectAddress),
    /// Request is device-wide and never selected by FILE_OBJECT cleanup.
    Device,
}

impl QueueCancellationKey {
    /// Captures the stack FILE_OBJECT when present without retaining the stack itself.
    fn from_stack(stack: super::CurrentIrpStackLocation<'_>) -> Self {
        stack.file_object().map_or(Self::Device, |file_object| {
            Self::File(file_object.address().into())
        })
    }

    /// Compares this captured identity with the pending selection key.
    fn matches(self, context: PVOID) -> bool {
        match self {
            Self::File(file_object) => file_object.matches(context),
            Self::Device => false,
        }
    }
}

/// Exposed-provenance address of the FILE_OBJECT kept live by a pending IRP.
#[derive(Clone, Copy, Debug)]
struct QueueFileObjectAddress(NonZeroUsize);

impl From<KernelFileObject> for QueueFileObjectAddress {
    fn from(file_object: KernelFileObject) -> Self {
        let Some(address) = NonZeroUsize::new(file_object.as_ptr().expose_provenance()) else {
            crate::kernel::fatal::KernelWideInconsistency::async_executor_state_corruption()
                .bugcheck();
        };
        Self(address)
    }
}

impl QueueFileObjectAddress {
    /// Returns whether a pending cleanup selection names this captured FILE_OBJECT.
    fn matches(self, context: PVOID) -> bool {
        NonZeroUsize::new(context.expose_provenance()) == Some(self.0)
    }
}

/// Captures the requested byte interval. An empty range succeeds without locking output pages.
/// # Errors
/// Rejects a short input, a failed copy or an invalid signed interval. A nonempty range also
/// needs room for one 16-byte record and a successful lock of the bounded output prefix.
fn capture_ranges(
    target: &ActiveIrp<'_>,
    stack: super::FileSystemControlStack,
    key: QueueCancellationKey,
) -> Result<(PreparedRequest, QueueCancellationKey), IrpCompletion> {
    if stack.input_buffer_length().as_usize() < 16 {
        return Err(IrpCompletion::from_error(DriverError::InvalidParameter));
    }
    #[cfg(not(test))]
    let pair = {
        let mut pair = [0_i64; 2];
        #[expect(
            unsafe_code,
            reason = "Type3 input is copied into an aligned local pair by the SEH boundary in the issuing process"
        )]
        let status = unsafe {
            // SAFETY: The active dispatch owns this IRP and the native copy writes exactly two signed values.
            ffi::ext4win_capture_allocated_range(target.irp.as_ptr(), pair.as_mut_ptr())
        };
        ensure_native_success(status)?;
        pair
    };
    #[cfg(test)]
    let pair = [0_i64; 2];
    let [offset, length] = pair;
    let bad = || IrpCompletion::from_error(DriverError::InvalidParameter);
    let start = u64::try_from(offset).map_err(|_| bad())?;
    let end = offset
        .checked_add(length)
        .filter(|end| *end >= offset)
        .and_then(|end| u64::try_from(end).ok())
        .ok_or_else(bad)?;
    let capacity = if end == start {
        0
    } else {
        let capacity = stack
            .output_buffer_length()
            .as_usize()
            .min(ALLOCATION_OUTPUT_MAXIMUM);
        if capacity < 16 {
            return Err(IrpCompletion::from_error(DriverError::BufferTooSmall));
        }
        capacity
    };
    let output = CapturedRequestorOutput::capture(target, capacity)?;
    let start = AllocationStart::Ranges {
        start: ext4_core::FileOffset::from_bytes(start),
        end: ext4_core::FileOffset::from_bytes(end),
    };
    Ok((PreparedRequest::AllocationQuery { start, output }, key))
}

/// Captures a range, retrieval start or bitmap start before leaving requestor context.
/// The pointer-count reply locks exactly four bytes. Variable replies lock at most
/// `ALLOCATION_OUTPUT_MAXIMUM`; an empty range needs no output. Extended volume-bitmap
/// input may supply flags, but this implementation accepts only zero.
/// # Errors
/// Rejects unsupported controls, invalid coordinates or flags, a short required prefix,
/// or a failed input copy or output capture.
#[cfg_attr(
    not(test),
    expect(
        unsafe_code,
        reason = "the native boundary copies Type3 input under SEH before the request can leave its process"
    )
)]
fn capture_allocation_query(
    target: &ActiveIrp<'_>,
    stack: super::FileSystemControlStack,
    key: QueueCancellationKey,
) -> Result<(PreparedRequest, QueueCancellationKey), IrpCompletion> {
    if stack.fs_control_code() == FsControlCode::QueryAllocatedRanges {
        return capture_ranges(target, stack, key);
    }
    if stack.input_buffer_length().as_usize() < 8 {
        return Err(IrpCompletion::from_error(DriverError::InvalidParameter));
    }
    let minimum = match stack.fs_control_code() {
        super::FsControlCode::GetRetrievalPointers => 32,
        FsControlCode::GetRetrievalPointerCount => 4,
        super::FsControlCode::GetVolumeBitmap => 17,
        _ => return Err(IrpCompletion::from_error(DriverError::InvalidDeviceRequest)),
    };
    if stack.output_buffer_length().as_usize() < minimum {
        return Err(IrpCompletion::from_error(DriverError::BufferTooSmall));
    }
    #[cfg(not(test))]
    let (starting, flags) = {
        let (mut value, mut flags) = (0_i64, 0_u32);
        let status = unsafe {
            // SAFETY: Dispatch owns the live FSCTL IRP. Native code checks the process and
            // probes and copies only the fixed prefix without forming a Rust reference.
            ffi::ext4win_capture_allocation_start(
                target.irp.as_ptr(),
                core::ptr::addr_of_mut!(value),
                core::ptr::addr_of_mut!(flags),
            )
        };
        ensure_native_success(status)?;
        (
            u64::try_from(value)
                .map_err(|_| IrpCompletion::from_error(DriverError::InvalidParameter))?,
            flags,
        )
    };
    #[cfg(test)]
    let (starting, flags) = (0_u64, 0_u32);
    let start = match stack.fs_control_code() {
        super::FsControlCode::GetRetrievalPointers => AllocationStart::Pointers(starting),
        FsControlCode::GetRetrievalPointerCount => AllocationStart::Count(starting),
        super::FsControlCode::GetVolumeBitmap if flags == 0 => {
            AllocationStart::VolumeCluster(ext4_core::ClusterAddress::new(starting))
        }
        super::FsControlCode::GetVolumeBitmap => {
            return Err(IrpCompletion::from_error(DriverError::InvalidParameter));
        }
        _ => return Err(IrpCompletion::from_error(DriverError::InvalidDeviceRequest)),
    };
    let capacity = stack.output_buffer_length().as_usize().min(
        if matches!(start, AllocationStart::Count(_)) {
            4
        } else {
            ALLOCATION_OUTPUT_MAXIMUM
        },
    );
    let output = CapturedRequestorOutput::capture(target, capacity)?;
    Ok((PreparedRequest::AllocationQuery { start, output }, key))
}

/// Driver-owned record in which the issuer of an open query waits for the attributes.
#[derive(Debug)]
pub(crate) struct OpenQueryOutput(NonNull<wdk_sys::FILE_NETWORK_OPEN_INFORMATION>);

#[expect(
    unsafe_code,
    reason = "the record address moves from the issuing thread to the actor with its unique IRP"
)]
// SAFETY: The issuer reads this nonpaged record only after the IRP has completed, and the queued
// request holds the only other pointer to it.
unsafe impl Send for OpenQueryOutput {}

impl OpenQueryOutput {
    /// Takes the record address that the native issuer stored in its own IRP.
    /// # Errors
    /// Returns an invariant error when the issuer supplied no record.
    #[expect(
        unsafe_code,
        reason = "UserBuffer is read from the live IRP that the issuer has just handed over"
    )]
    fn capture(target: &ActiveIrp<'_>) -> DriverResult<Self> {
        let address = unsafe {
            // SAFETY: The active view retains the IRP, whose UserBuffer the issuer initialized.
            (*target.irp.as_ptr()).UserBuffer
        };
        NonNull::new(address.cast())
            .map(Self)
            .ok_or(DriverError::InternalInvariantViolation)
    }

    /// Lets `encode` fill the record. A failed encoding leaves a value the issuer never reads.
    /// # Errors
    /// Returns the encoding failure.
    #[expect(
        unsafe_code,
        reason = "the native record is initialized and then lent as bytes for one encoding"
    )]
    pub(crate) fn publish(
        &mut self,
        encode: impl FnOnce(&mut [u8]) -> DriverResult<IrpCompletion>,
    ) -> DriverResult<IrpCompletion> {
        let bytes = self.0.cast::<u8>();
        let length = size_of::<wdk_sys::FILE_NETWORK_OPEN_INFORMATION>();
        unsafe {
            // SAFETY: The issuer keeps the whole record allocated until this IRP completes.
            bytes.write_bytes(0, length);
        }
        encode(unsafe {
            // SAFETY: Every byte was initialized above, and `&mut self` excludes other slices of
            // the record until the encoding returns.
            core::slice::from_raw_parts_mut(bytes.as_ptr(), length)
        })
    }
}

/// Locked requestor pages retained across actor suspension without a Rust memory view.
/// Capture fixes capacity; one owned prefix publication consumes the pages, and Drop releases
/// an unpublished target. The pending IRP owns this value until completion or cancellation.
#[derive(Debug)]
pub(crate) struct CapturedRequestorOutput {
    /// Exact writable prefix fixed in requestor context.
    capacity: usize,
    /// Unique native ownership; no pointer is exposed to consumers.
    #[cfg(not(test))]
    state: RequestorOutputState,
}

/// Publication consumes native ownership even when the native copy rejects an invalid source.
#[cfg(not(test))]
#[derive(Debug)]
enum RequestorOutputState {
    /// Zero capacity: no pages to publish or release.
    Empty,
    /// Native owner of locked pages and their system mapping.
    Pending(wdk::file_system::LockedRequestorOutput),
    /// Publication has released the native owner.
    Consumed,
}

impl CapturedRequestorOutput {
    /// Retains a writable prefix across queueing. Zero capacity acquires no native owner.
    /// # Errors
    /// A nonzero prefix must fit `ULONG`, pass requestor address checks and lock successfully.
    /// The host stub rejects nonempty captures with `InvalidDeviceRequest`.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the native boundary checks the dispatch process before the output is probed and locked"
        )
    )]
    fn capture(target: &ActiveIrp<'_>, capacity: usize) -> Result<Self, IrpCompletion> {
        if capacity == 0 {
            return Ok(Self {
                capacity,
                #[cfg(not(test))]
                state: RequestorOutputState::Empty,
            });
        }
        #[cfg(not(test))]
        {
            let length = wdk_sys::ULONG::try_from(capacity)
                .map_err(|_| IrpCompletion::from_error(DriverError::InvalidParameter))?;
            let mut user_buffer = core::ptr::null_mut();
            let status = unsafe {
                // SAFETY: Dispatch retains the IRP and exclusively owns this local output slot.
                ffi::ext4win_requestor_output_address(target.irp.as_ptr(), &raw mut user_buffer)
            };
            ensure_native_success(status)?;
            let native = unsafe {
                // SAFETY: The address was checked in this same dispatch context. Capture locks
                // at most the bounded prefix without creating Rust references to requestor memory.
                wdk::file_system::LockedRequestorOutput::capture(
                    user_buffer,
                    length,
                    target.requestor_mode(),
                )
            }
            .map_err(IrpCompletion::from_native_failure)?;
            Ok(Self {
                capacity,
                state: RequestorOutputState::Pending(native),
            })
        }
        #[cfg(test)]
        {
            let _retained = (target, capacity);
            Err(IrpCompletion::from_error(DriverError::InvalidDeviceRequest))
        }
    }

    /// Capacity of the locked prefix, independent of the requestor's larger declared buffer.
    pub(crate) const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Publishes at most the retained capacity. Starting the native copy consumes the target.
    /// # Errors
    /// An oversized source fails before consuming a pending target. Empty or already consumed
    /// targets and a failed native copy also report an invariant violation. The host stub never
    /// publishes and returns `InvalidDeviceRequest` for an in-bounds source.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the consuming copy requires initialized driver bytes disjoint from the locked requestor output"
        )
    )]
    pub(crate) fn copy_from_owned(&mut self, source: &[u8]) -> DriverResult<()> {
        if source.len() > self.capacity {
            return Err(DriverError::InternalInvariantViolation);
        }
        #[cfg(not(test))]
        {
            let RequestorOutputState::Pending(native) =
                core::mem::replace(&mut self.state, RequestorOutputState::Consumed)
            else {
                return Err(DriverError::InternalInvariantViolation);
            };
            let status = unsafe {
                // SAFETY: The passive owner publishes disjoint driver bytes exactly once.
                native.copy_from(source)
            };
            if status.is_err() {
                return Err(DriverError::InternalInvariantViolation);
            }
            Ok(())
        }
        #[cfg(test)]
        {
            Err(DriverError::InvalidDeviceRequest)
        }
    }
}

/// Naturally aligned, C-owned set-security snapshot validated after its bounded copy.
#[derive(Debug)]
pub(crate) struct CapturedSetSecurityDescriptor {
    /// First byte of the native nonpaged allocation.
    address: NonNull<u8>,
    /// Validated byte bound containing all selected relative components.
    length: NonZeroUsize,
}

#[expect(
    unsafe_code,
    reason = "the captured descriptor owns a raw nonpaged allocation, so moving it inside the device-mailbox payload needs an explicit Send assertion"
)]
// SAFETY: Capture returns an immutable nonpaged allocation without requestor aliases. Unique
// ownership crosses threads only inside the typed device-mailbox payload and Drop frees it once.
unsafe impl Send for CapturedSetSecurityDescriptor {}

impl CapturedSetSecurityDescriptor {
    /// Copies and validates one I/O Manager-captured descriptor into owned native memory.
    /// # Errors
    ///
    /// Returns a native boundary failure or an invariant error when successful output ownership is
    /// incomplete.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the security descriptor is copied and validated by the native capture boundary into a raw aligned allocation owned by the result"
        )
    )]
    fn capture(
        source: NonNull<c_void>,
        selection: SecuritySelection,
    ) -> Result<Self, IrpCompletion> {
        #[cfg(not(test))]
        {
            let mut snapshot = core::ptr::null_mut();
            let mut captured_length = 0;
            let status = unsafe {
                // SAFETY: The active IRP retains the I/O Manager-captured descriptor. The native
                // boundary copies bounded input into aligned owned memory, then validates it.
                ffi::ext4win_capture_io_manager_security_descriptor(
                    source.as_ptr().cast(),
                    selection.required_information(),
                    SET_SECURITY_DESCRIPTOR_MAXIMUM,
                    core::ptr::addr_of_mut!(snapshot),
                    core::ptr::addr_of_mut!(captured_length),
                )
            };
            ensure_native_success(status)?;
            let Some(address) = NonNull::new(snapshot.cast::<u8>()) else {
                return Err(IrpCompletion::from_error(
                    DriverError::InternalInvariantViolation,
                ));
            };
            let length = usize::try_from(captured_length)
                .ok()
                .and_then(NonZeroUsize::new);
            let Some(length) = length else {
                unsafe {
                    // SAFETY: Capture transferred the non-null allocation to this failed
                    // constructor, which must release it exactly once.
                    ffi::ext4win_release_set_security_descriptor(address.as_ptr().cast());
                }
                return Err(IrpCompletion::from_error(
                    DriverError::InternalInvariantViolation,
                ));
            };
            Ok(Self { address, length })
        }
        #[cfg(test)]
        {
            let _: NonNull<c_void> = source;
            let _: SecuritySelection = selection;
            Err(IrpCompletion::from_error(DriverError::InvalidDeviceRequest))
        }
    }

    /// Borrows the immutable descriptor snapshot.
    #[expect(
        unsafe_code,
        reason = "the descriptor snapshot is a raw native allocation, so its bytes are borrowed by rebuilding a slice from the owned pointer and length"
    )]
    fn as_slice(&self) -> &[u8] {
        unsafe {
            // SAFETY: Native capture allocated and initialized exactly `length` bytes, and the
            // borrow cannot outlive the owning value.
            core::slice::from_raw_parts(self.address.as_ptr(), self.length.get())
        }
    }
}

impl Drop for CapturedSetSecurityDescriptor {
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the descriptor snapshot's raw native allocation is released through the native free routine that matches its capture"
        )
    )]
    fn drop(&mut self) {
        #[cfg(not(test))]
        unsafe {
            // SAFETY: This value uniquely owns the native snapshot allocation.
            ffi::ext4win_release_set_security_descriptor(self.address.as_ptr().cast());
        }
    }
}

/// Preserves an NTSTATUS raised by the native requestor-memory boundary.
/// # Errors
///
/// Returns a completion preserving `status` when it is a failed NTSTATUS.
fn ensure_native_success(status: NTSTATUS) -> Result<(), IrpCompletion> {
    if status >= STATUS_SUCCESS {
        Ok(())
    } else {
        Err(IrpCompletion::from_native_failure(status))
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
mod tests {
    use core::ffi::c_void;

    use super::{
        PreparedDirectoryPattern, PreparedRequest, QueueCancellationKey, QueueContext,
        QueueContextOwnership, decode_directory_pattern,
    };
    use crate::irp::{
        DispatchMajor, IrpCompletion, KernelIrp, PendingIrp, PreparedDirectoryControl, ReceivedIrp,
    };

    #[test]
    #[expect(
        unsafe_code,
        reason = "scoped native device, VPB, IRP and stack allocations survive consuming capture and rejection"
    )]
    fn media_verification_capture_requires_kernel_origin_and_the_dispatch_device()
    -> crate::kernel::status::DriverResult<()> {
        use crate::kernel::status::DriverError;
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut foreign = wdk_sys::DEVICE_OBJECT::default();
        let mut vpb = wdk_sys::VPB::default();
        for (mode, other, expected) in [
            (0_i8, false, wdk_sys::STATUS_SUCCESS),
            (1, false, wdk_sys::STATUS_ACCESS_DENIED),
            (0, true, wdk_sys::STATUS_INVALID_PARAMETER),
        ] {
            let mut irp = wdk_sys::IRP {
                RequestorMode: mode,
                ..Default::default()
            };
            let mut stack = wdk_sys::IO_STACK_LOCATION {
                MajorFunction: 0x0d,
                MinorFunction: 2,
                ..Default::default()
            };
            stack.Parameters.VerifyVolume.Vpb = &raw mut vpb;
            stack.Parameters.VerifyVolume.DeviceObject = if other {
                &raw mut foreign
            } else {
                &raw mut device
            };
            // SAFETY: The original local allocations outlive capture and consuming rejection.
            let received = unsafe { build_target(&raw mut device, &raw mut irp, &raw mut stack) }
                .ok_or(DriverError::InvalidParameter)?;
            let captured = PendingIrp::capture(received, DispatchMajor::FileSystemControl);
            match captured {
                Ok(captured) => {
                    assert_eq!(expected, wdk_sys::STATUS_SUCCESS);
                    assert_eq!(
                        captured.execution_class(),
                        super::super::scheduler::ExecutionClass::Verification
                    );
                    assert!(
                        matches!(&captured.context, QueueContextOwnership::Captured(context) if matches!(context.prepared, PreparedRequest::VerifyVolume(_)))
                    );
                    let device = captured.target.device;
                    let irp = captured.publish();
                    let owned = unsafe {
                        // SAFETY: Queue publication transferred this fixture's unique IRP;
                        // its original stack, VPB and devices remain live through completion.
                        super::super::OwnedIrp::from_queued_raw(device, irp)
                    };
                    for phase in [
                        crate::kernel::stream::storage::SnapshotPhase::Open,
                        crate::kernel::stream::storage::SnapshotPhase::Draining,
                        crate::kernel::stream::storage::SnapshotPhase::Frozen,
                    ] {
                        assert!(
                            !crate::request::operation::snapshot_should_wait(&owned, phase),
                            "kernel verification must resume frozen lower I/O during {phase:?}"
                        );
                    }
                    let _status = owned.prepare_result(Ok(IrpCompletion::EMPTY)).notify();
                }
                Err(status) => assert_eq!(status, expected),
            }
        }
        let mut context = QueueContextOwnership::Captured(QueueContext::for_test_create()?);
        assert_eq!(context.claim_media_verification(), Ok(()));
        assert_eq!(
            context.claim_media_verification(),
            Err(DriverError::VerifyRequired)
        );
        Ok(())
    }

    /// Builds a typed target without reborrowing the native fixture allocations.
    /// # Safety
    /// The initialized device, IRP, stack and their referenced buffers must remain live at these
    /// addresses through every use of the returned request. Fixture mutation must not overlap
    /// request borrows or invalidate the published pointers with exclusive reborrows.
    #[expect(
        unsafe_code,
        reason = "the test target publishes a fixture IRP stack location through raw pointers, as the I/O Manager would before dispatch"
    )]
    unsafe fn build_target(
        device: *mut wdk_sys::DEVICE_OBJECT,
        irp: *mut wdk_sys::IRP,
        stack: *mut wdk_sys::IO_STACK_LOCATION,
    ) -> Option<ReceivedIrp> {
        let location = unsafe {
            // SAFETY: The caller retains the initialized IRP and uniquely owns this stack slot.
            core::ptr::addr_of_mut!(
                (*irp)
                    .Tail
                    .Overlay
                    .__bindgen_anon_2
                    .__bindgen_anon_1
                    .CurrentStackLocation
            )
        };
        unsafe {
            // SAFETY: This fixture publishes its retained stack before any request borrows it.
            location.write(stack);
        }
        unsafe {
            // SAFETY: The caller retains these original allocation pointers through request use.
            ReceivedIrp::decode(device, irp).ok()
        }
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the fixture retains device, IRP and stack through consuming completion"
    )]
    fn failed_capture_completes_without_publication()
    -> Result<(), crate::kernel::status::DriverError> {
        use crate::kernel::status::DriverError;
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut file = wdk_sys::FILE_OBJECT::default();
        let mut irp = wdk_sys::IRP {
            Flags: wdk_sys::IRP_BUFFERED_IO,
            ..Default::default()
        };
        irp.AssociatedIrp.SystemBuffer = core::ptr::null_mut();
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            MajorFunction: u8::try_from(wdk_sys::IRP_MJ_READ)
                .map_err(|_| DriverError::InvalidParameter)?,
            FileObject: &raw mut file,
            ..Default::default()
        };
        stack.Parameters.Read.Length = 1;
        let received = unsafe {
            // SAFETY: Every published fixture allocation remains live through completion.
            build_target(&raw mut device, &raw mut irp, &raw mut stack)
        }
        .ok_or(DriverError::InvalidParameter)?;
        let expected = DriverError::InvalidParameter.ntstatus();
        assert_eq!(
            PendingIrp::capture(received, DispatchMajor::Read).err(),
            Some(expected)
        );
        assert_eq!(
            unsafe {
                // SAFETY: Consuming completion initialized the status arm of this retained IRP.
                irp.IoStatus.__bindgen_anon_1.Status
            },
            expected
        );
        assert_eq!(irp.IoStatus.Information, 0);
        assert_eq!(stack.Control, 0);
        Ok(())
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "initialized stack fixtures remain live through requestor capture"
    )]
    fn privileged_controls_cannot_queue_without_requestor_privilege() {
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut file = wdk_sys::FILE_OBJECT::default();
        for (code, expected) in [
            (0x0009_0030, wdk_sys::STATUS_ACCESS_DENIED),
            (0x0009_0074, wdk_sys::STATUS_ACCESS_DENIED),
            (0x0009_a400, wdk_sys::STATUS_ACCESS_DENIED),
            (0x0009_a404, wdk_sys::STATUS_ACCESS_DENIED),
            (0x0009_00a4, wdk_sys::STATUS_PRIVILEGE_NOT_HELD),
        ] {
            let mut irp = wdk_sys::IRP::default();
            let mut stack = wdk_sys::IO_STACK_LOCATION {
                FileObject: core::ptr::from_mut(&mut file),
                ..wdk_sys::IO_STACK_LOCATION::default()
            };
            stack.Parameters.FileSystemControl.FsControlCode = code;
            let target = unsafe {
                // SAFETY: Original device, IRP and stack allocations remain live until capture ends.
                build_target(
                    core::ptr::from_mut(&mut device),
                    core::ptr::from_mut(&mut irp),
                    core::ptr::from_mut(&mut stack),
                )
            };
            assert!(target.is_some());
            if let Some(target) = target {
                assert_eq!(
                    PendingIrp::capture(target, DispatchMajor::FileSystemControl).err(),
                    Some(expected)
                );
            }
        }
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "exclusive stack fixtures retain the device, FILE_OBJECT and IRP through completion"
    )]
    fn mdl_requests_are_captured_before_ordinary_byte_buffer_mapping()
    -> Result<(), crate::kernel::status::DriverError> {
        use crate::irp::{MdlTransfer, MdlTransferRequest, OwnedIrp};
        use crate::kernel::status::DriverError;
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut file_object = wdk_sys::FILE_OBJECT::default();
        for (major, minor, expected) in [
            (DispatchMajor::Read, 2, MdlTransfer::Read),
            (DispatchMajor::Write, 2, MdlTransfer::Write),
        ] {
            let mut irp = wdk_sys::IRP::default();
            let mut stack = wdk_sys::IO_STACK_LOCATION {
                MinorFunction: minor,
                FileObject: core::ptr::addr_of_mut!(file_object),
                ..wdk_sys::IO_STACK_LOCATION::default()
            };
            stack.Parameters.Read.Length = 8192;
            let target = unsafe {
                // SAFETY: The local file, IRP and stack stay fixed through MDL completion.
                build_target(&raw mut device, &raw mut irp, &raw mut stack)
            }
            .ok_or(DriverError::InvalidParameter)?;
            let device = target.device();
            let captured =
                PendingIrp::capture(target, major).map_err(DriverError::CacheManagerFailure)?;
            assert!(matches!(
                &captured.context,
                QueueContextOwnership::Captured(context)
                    if matches!(context.prepared, PreparedRequest::Mdl(action) if action == expected)
            ));
            let raw = captured.publish();
            let mut owned = unsafe {
                // SAFETY: The fixture exclusively removes its published IRP and retains all native
                // backing objects until this owner is completed below.
                OwnedIrp::from_queued_raw(device, raw)
            };
            let other = match expected {
                MdlTransfer::Read => MdlTransfer::Write,
                MdlTransfer::Write => MdlTransfer::Read,
            };
            assert_eq!(
                owned
                    .request()
                    .cache_mdl_transfer(MdlTransferRequest::try_new(
                        other,
                        ext4_core::FileOffset::ZERO,
                        8192,
                    )?)
                    .err(),
                Some(DriverError::InternalInvariantViolation)
            );
            {
                let transfer = owned
                    .request()
                    .cache_mdl_transfer(MdlTransferRequest::try_new(
                        expected,
                        ext4_core::FileOffset::ZERO,
                        8192,
                    )?)?;
                assert_eq!(
                    transfer.file_object().as_ptr(),
                    core::ptr::addr_of_mut!(file_object)
                );
                assert_eq!(transfer.irp().as_ptr(), core::ptr::addr_of_mut!(irp));
                assert_eq!(transfer.request().action(), expected);
                assert_eq!(transfer.request().length(), 8192);
            }
            assert_eq!(
                owned.prepare_result(Ok(IrpCompletion::EMPTY)).notify(),
                wdk_sys::STATUS_SUCCESS
            );
        }
        Ok(())
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "each cleanup or close target borrows local device, file and IRP identities through capture"
    )]
    fn lifecycle_requests_capture_allocation_free_identities() {
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut file_object = wdk_sys::FILE_OBJECT::default();

        for (major, expected) in [
            (
                DispatchMajor::Cleanup,
                crate::irp::FinalizationRequest::Cleanup,
            ),
            (DispatchMajor::Close, crate::irp::FinalizationRequest::Close),
        ] {
            let mut irp = wdk_sys::IRP::default();
            let mut stack = wdk_sys::IO_STACK_LOCATION {
                FileObject: core::ptr::addr_of_mut!(file_object),
                ..wdk_sys::IO_STACK_LOCATION::default()
            };
            let target = unsafe {
                // SAFETY: The file and each local IRP stack outlive cleanup or close capture.
                build_target(&raw mut device, &raw mut irp, &raw mut stack)
            };
            assert!(target.is_some());
            if let Some(target) = target {
                let context = PendingIrp::capture(target, major);
                assert!(context.is_ok());
                assert!(matches!(
                    context.as_ref().map(|pending| &pending.context),
                    Ok(QueueContextOwnership::Finalize(kind)) if *kind == expected
                ));
            }
        }
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the captured lock key compares raw file addresses kept live by this fixture"
    )]
    fn lock_control_capture_is_file_scoped() {
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut file_object = wdk_sys::FILE_OBJECT::default();
        let mut other_file = wdk_sys::FILE_OBJECT::default();
        let mut irp = wdk_sys::IRP::default();
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            MajorFunction: u8::try_from(wdk_sys::IRP_MJ_LOCK_CONTROL).unwrap_or_default(),
            FileObject: core::ptr::addr_of_mut!(file_object),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        let target = unsafe {
            // SAFETY: The local lock stack and its file remain live through key comparison.
            build_target(&raw mut device, &raw mut irp, &raw mut stack)
        };
        assert!(target.is_some());
        if let Some(target) = target {
            let context = PendingIrp::capture(target, DispatchMajor::LockControl);
            assert!(context.is_ok());
            if let Ok(PendingIrp {
                context: QueueContextOwnership::Captured(ref context),
                ..
            }) = context
            {
                assert!(matches!(
                    context.prepared(),
                    PreparedRequest::LockControl { releases: false }
                ));
                assert!(context.matches_cancellation_context(
                    core::ptr::addr_of_mut!(file_object).cast::<c_void>()
                ));
                assert!(!context.matches_cancellation_context(
                    core::ptr::addr_of_mut!(other_file).cast::<c_void>()
                ));
            }
        }
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the fixture keeps each published stack live while comparing captured and later dispatch codes"
    )]
    fn prepared_major_and_minor_classification_is_sealed() {
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut file_object = wdk_sys::FILE_OBJECT::default();

        let mut irp = wdk_sys::IRP::default();
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            MajorFunction: u8::try_from(wdk_sys::IRP_MJ_READ).unwrap_or_default(),
            FileObject: core::ptr::addr_of_mut!(file_object),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        let target = unsafe {
            // SAFETY: The read stack stays in place; its major changes only after capture.
            build_target(&raw mut device, &raw mut irp, &raw mut stack)
        };
        assert!(target.is_some());
        if let Some(target) = target {
            let context = PendingIrp::capture(target, DispatchMajor::Read);
            assert!(context.is_ok());
            if let Ok(context) = context {
                let context = &context.context;
                stack.MajorFunction = u8::try_from(wdk_sys::IRP_MJ_WRITE).unwrap_or_default();
                assert_eq!(u32::from(stack.MajorFunction), wdk_sys::IRP_MJ_WRITE);
                assert!(matches!(
                    context,
                    QueueContextOwnership::Captured(context)
                        if matches!(context.prepared(), PreparedRequest::Read(_))
                ));
            }
        }

        let mut irp = wdk_sys::IRP::default();
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            MajorFunction: u8::try_from(wdk_sys::IRP_MJ_DIRECTORY_CONTROL).unwrap_or_default(),
            MinorFunction: u8::try_from(wdk_sys::IRP_MN_QUERY_DIRECTORY).unwrap_or_default(),
            FileObject: core::ptr::addr_of_mut!(file_object),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        stack.Parameters.QueryDirectory = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_6 {
            Length: 128,
            FileName: core::ptr::null_mut(),
            FileInformationClass: wdk_sys::_FILE_INFORMATION_CLASS::FileDirectoryInformation,
            FileIndex: 0,
            ..Default::default()
        };
        let target = unsafe {
            // SAFETY: The query arm is initialized and the stack outlives both minor checks.
            build_target(&raw mut device, &raw mut irp, &raw mut stack)
        };
        assert!(target.is_some());
        if let Some(target) = target {
            let context = PendingIrp::capture(target, DispatchMajor::DirectoryControl);
            assert!(context.is_ok());
            if let Ok(context) = context {
                let context = &context.context;
                stack.MinorFunction = u8::MAX;
                assert_eq!(stack.MinorFunction, u8::MAX);
                assert!(matches!(
                    context,
                    QueueContextOwnership::Captured(context)
                        if matches!(
                            context.prepared(),
                            PreparedRequest::DirectoryControl(
                                PreparedDirectoryControl::QueryDirectory(_)
                            )
                        )
                ));
            }
        }

        let mut irp = wdk_sys::IRP::default();
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            MajorFunction: u8::try_from(wdk_sys::IRP_MJ_FILE_SYSTEM_CONTROL).unwrap_or_default(),
            MinorFunction: 1,
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        let target = unsafe {
            // SAFETY: The mount stack remains live; only the later minor value is changed.
            build_target(&raw mut device, &raw mut irp, &raw mut stack)
        };
        assert!(target.is_some());
        if let Some(target) = target {
            let context = PendingIrp::capture(target, DispatchMajor::FileSystemControl);
            assert!(context.is_ok());
            if let Ok(context) = context {
                let context = &context.context;
                stack.MinorFunction = u8::MAX;
                assert_eq!(stack.MinorFunction, u8::MAX);
                assert!(matches!(
                    context,
                    QueueContextOwnership::Captured(context)
                        if matches!(
                            context.prepared(),
                            PreparedRequest::Mount(Err(crate::kernel::status::DriverError::InvalidParameter))
                        )
                ));
            }
        }
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "exclusive stack fixtures retain every device, FILE_OBJECT, IRP and mapped byte through completion"
    )]
    fn cache_transfers_borrow_the_captured_prefix_and_file_object()
    -> Result<(), crate::kernel::status::DriverError> {
        use crate::irp::{OwnedIrp, PendingIrp};
        use crate::kernel::status::DriverError;
        for major in [DispatchMajor::Read, DispatchMajor::Write] {
            for capacity in [0_u32, 8] {
                let mut device = wdk_sys::DEVICE_OBJECT::default();
                let mut file = wdk_sys::FILE_OBJECT::default();
                let mut bytes = [0_u8; 8];
                let address = core::ptr::NonNull::new(core::ptr::addr_of_mut!(bytes).cast::<u8>());
                let mut irp = wdk_sys::IRP {
                    Flags: wdk_sys::IRP_BUFFERED_IO,
                    ..wdk_sys::IRP::default()
                };
                irp.AssociatedIrp.SystemBuffer = core::ptr::addr_of_mut!(bytes).cast::<u8>().cast();
                let mut stack = wdk_sys::IO_STACK_LOCATION {
                    FileObject: core::ptr::addr_of_mut!(file),
                    MajorFunction: u8::try_from(major.table_index())
                        .map_err(|_| DriverError::InvalidParameter)?,
                    ..Default::default()
                };
                match major {
                    DispatchMajor::Read => {
                        stack.Parameters.Read =
                            wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_4 {
                                Length: capacity,
                                ..Default::default()
                            }
                    }
                    DispatchMajor::Write => {
                        stack.Parameters.Write =
                            wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_5 {
                                Length: capacity,
                                ..Default::default()
                            }
                    }
                    _ => return Err(DriverError::InternalInvariantViolation),
                }
                let stack_address = &raw mut stack;
                let received = unsafe {
                    // SAFETY: The file and buffered prefix outlive all transfer borrows.
                    build_target(&raw mut device, &raw mut irp, stack_address)
                }
                .ok_or(DriverError::InvalidParameter)?;
                let device = received.device();
                let context = PendingIrp::capture(received, major)
                    .map_err(DriverError::CacheManagerFailure)?;
                let raw = context.publish();
                let mut owned = unsafe {
                    // SAFETY: The fixture exclusively removes the just-published IRP and retains
                    // all of its backing objects until the returned owner is completed below.
                    OwnedIrp::from_queued_raw(device, raw)
                };
                let capacity =
                    usize::try_from(capacity).map_err(|_| DriverError::InvalidParameter)?;
                if major == DispatchMajor::Read {
                    assert_eq!(
                        owned.request().cache_write_transfer(0).err(),
                        Some(DriverError::InternalInvariantViolation)
                    );
                    assert_eq!(
                        owned
                            .request()
                            .cache_read_transfer(capacity.saturating_add(1))
                            .err(),
                        Some(DriverError::BufferTooSmall)
                    );
                    let transfer = owned.request().cache_read_transfer(capacity)?;
                    assert_eq!(transfer.length(), capacity);
                    assert_eq!(
                        transfer.file_object().as_ptr(),
                        core::ptr::addr_of_mut!(file)
                    );
                    assert_eq!(
                        transfer.address(),
                        if capacity == 0 { None } else { address }
                    );
                } else {
                    assert_eq!(
                        owned.request().cache_read_transfer(0).err(),
                        Some(DriverError::InternalInvariantViolation)
                    );
                    assert_eq!(
                        owned
                            .request()
                            .cache_write_transfer(capacity.saturating_add(1))
                            .err(),
                        Some(DriverError::BufferTooSmall)
                    );
                    let transfer = owned.request().cache_write_transfer(capacity)?;
                    assert_eq!(transfer.length(), capacity);
                    assert_eq!(
                        transfer.file_object().as_ptr(),
                        core::ptr::addr_of_mut!(file)
                    );
                    assert_eq!(
                        transfer.address(),
                        if capacity == 0 { None } else { address }
                    );
                }
                unsafe {
                    // SAFETY: Capture and transfer borrows ended; use the published stack pointer
                    // to change this fixture's FILE_OBJECT field before the next request borrow.
                    (*stack_address).FileObject = core::ptr::null_mut();
                }
                let error = if major == DispatchMajor::Read {
                    owned.request().cache_read_transfer(0).err()
                } else {
                    owned.request().cache_write_transfer(0).err()
                };
                assert_eq!(error, Some(DriverError::InvalidParameter));
                let completion = owned.prepare_result(Ok(IrpCompletion::EMPTY));
                assert_eq!(completion.notify(), wdk_sys::STATUS_SUCCESS);
            }
        }
        Ok(())
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the test drives capture against fixture IRP buffers and reads the sealed Read union arm through raw pointers"
    )]
    fn prepared_read_seals_stack_and_borrows_the_original_output_mapping() {
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut file_object = wdk_sys::FILE_OBJECT::default();
        let mut output = [0xAA_u8; 32];
        let mut irp = wdk_sys::IRP {
            Flags: wdk_sys::IRP_NOCACHE | wdk_sys::IRP_BUFFERED_IO,
            ..wdk_sys::IRP::default()
        };
        irp.AssociatedIrp.SystemBuffer = core::ptr::addr_of_mut!(output)
            .cast::<u8>()
            .cast::<c_void>();
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            MajorFunction: u8::try_from(wdk_sys::IRP_MJ_READ).unwrap_or_default(),
            FileObject: core::ptr::addr_of_mut!(file_object),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        stack.Parameters.Read = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_4 {
            Length: u32::try_from(output.len()).unwrap_or_default(),
            Key: 41,
            Flags: 0,
            ByteOffset: wdk_sys::LARGE_INTEGER { QuadPart: 8192 },
            ..Default::default()
        };
        let irp_address = &raw mut irp;
        let stack_address = &raw mut stack;
        let target = unsafe {
            // SAFETY: The saved IRP and stack addresses and the output stay live through the read.
            build_target(&raw mut device, irp_address, stack_address)
        };
        assert!(target.is_some());
        if let Some(target) = target {
            let context = PendingIrp::capture(target, DispatchMajor::Read);
            assert!(context.is_ok());
            if let Ok(mut context) = context {
                let context = &mut context.context;
                let read = unsafe {
                    // SAFETY: No request borrow remains; project the fixture's published Read arm.
                    core::ptr::addr_of_mut!((*stack_address).Parameters.Read)
                };
                unsafe {
                    // SAFETY: Only this test accesses the stack between capture and sealed reads.
                    read.write(wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_4 {
                        Length: 1,
                        Key: 0,
                        Flags: 0,
                        ByteOffset: wdk_sys::LARGE_INTEGER { QuadPart: 0 },
                        ..Default::default()
                    });
                }
                unsafe {
                    // SAFETY: Capture ended; mutate through the same published IRP pointer.
                    (*irp_address).Flags = 0;
                }
                let prepared = context.read_mut();
                assert!(prepared.is_ok());
                if let Ok(prepared) = prepared {
                    assert_eq!(
                        prepared.cache_policy(),
                        crate::irp::DataCachePolicy::NonCached
                    );
                    assert_eq!(prepared.stack().length().as_usize(), output.len());
                    assert_eq!(
                        prepared.stack().key(),
                        crate::irp::ByteRangeLockKey::from_ulong(41)
                    );
                    assert_eq!(prepared.copy_window(0, &[0x55; 32]), Ok(()));
                }
            }
        }
        assert_eq!(output, [0x55; 32]);
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the test mutates the retained requestor input through its raw pointer to model foreign writes and reads the sealed Write union arm"
    )]
    fn prepared_write_seals_stack_and_borrows_the_original_input_mapping() {
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut file_object = wdk_sys::FILE_OBJECT::default();
        let mut input = [0xAA_u8; 32];
        let input_address = core::ptr::addr_of_mut!(input).cast::<u8>();
        let mut irp = wdk_sys::IRP {
            Flags: wdk_sys::IRP_NOCACHE | wdk_sys::IRP_BUFFERED_IO,
            ..wdk_sys::IRP::default()
        };
        irp.AssociatedIrp.SystemBuffer = input_address.cast::<c_void>();
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            MajorFunction: u8::try_from(wdk_sys::IRP_MJ_WRITE).unwrap_or_default(),
            FileObject: core::ptr::addr_of_mut!(file_object),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        stack.Parameters.Write = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_5 {
            Length: u32::try_from(input.len()).unwrap_or_default(),
            Key: 73,
            Flags: 0,
            ByteOffset: wdk_sys::LARGE_INTEGER { QuadPart: 16_384 },
            ..Default::default()
        };
        let irp_address = &raw mut irp;
        let stack_address = &raw mut stack;
        let target = unsafe {
            // SAFETY: The input and raw stack pointers stay live; no copy overlaps a fixture write.
            build_target(&raw mut device, irp_address, stack_address)
        };
        assert!(target.is_some());
        if let Some(target) = target {
            let context = PendingIrp::capture(target, DispatchMajor::Write);
            assert!(context.is_ok());
            if let Ok(context) = context {
                assert_eq!(
                    context.execution_class(),
                    crate::irp::ExecutionClass::Writeback
                );
                let context = &context.context;
                let write = unsafe {
                    // SAFETY: No request borrow remains; project the fixture's published Write arm.
                    core::ptr::addr_of_mut!((*stack_address).Parameters.Write)
                };
                unsafe {
                    // SAFETY: Only this test accesses the stack between capture and sealed reads.
                    write.write(wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_5 {
                        Length: 1,
                        Key: 0,
                        Flags: 0,
                        ByteOffset: wdk_sys::LARGE_INTEGER { QuadPart: 0 },
                        ..Default::default()
                    });
                }
                unsafe {
                    // SAFETY: No copy is active; mutate the retained input through its published
                    // pointer to model foreign requestor writes without exclusive Rust reborrows.
                    input_address.write(0x55);
                }
                unsafe {
                    // SAFETY: Capture ended; mutate through the same published IRP pointer.
                    (*irp_address).Flags = 0;
                }
                let prepared = context.write();
                assert!(prepared.is_ok());
                if let Ok(prepared) = prepared {
                    assert_eq!(
                        prepared.cache_policy(),
                        crate::irp::DataCachePolicy::NonCached
                    );
                    assert_eq!(prepared.stack().length().as_usize(), input.len());
                    assert_eq!(
                        prepared.stack().starting_point(),
                        crate::irp::WriteStartingPoint::Absolute(
                            ext4_core::FileOffset::from_bytes(16_384)
                        )
                    );
                    assert_eq!(
                        prepared.stack().key(),
                        crate::irp::ByteRangeLockKey::from_ulong(73)
                    );
                    let mut snapshot = [0_u8; 32];
                    assert_eq!(prepared.copy_window(0, &mut snapshot), Ok(()));
                    assert_eq!(snapshot.first().copied(), Some(0x55));
                    assert_eq!(snapshot.len(), input.len());
                    let mut middle = [0_u8; 5];
                    assert_eq!(prepared.copy_window(7, &mut middle), Ok(()));
                    assert_eq!(middle.as_slice(), &input[7..12]);
                    assert_eq!(prepared.copy_window(input.len(), &mut []), Ok(()));
                    let mut outside = [0_u8; 1];
                    assert_eq!(
                        prepared.copy_window(input.len(), &mut outside),
                        Err(crate::kernel::status::DriverError::InternalInvariantViolation)
                    );
                }
            }
        }
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "each local MDL points into the retained input array for the entire write-window copy"
    )]
    fn prepared_write_requires_an_exactly_covering_mdl_mapping() {
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut file_object = wdk_sys::FILE_OBJECT::default();
        let mut input = [0x3C_u8; 16];

        for (byte_count, expected_status) in [
            (
                u32::try_from(input.len().saturating_sub(1)).unwrap_or_default(),
                Some(wdk_sys::STATUS_INVALID_PARAMETER),
            ),
            (u32::try_from(input.len()).unwrap_or_default(), None),
        ] {
            let mut mdl = wdk_sys::MDL {
                MappedSystemVa: core::ptr::addr_of_mut!(input).cast::<u8>().cast::<c_void>(),
                ByteCount: byte_count,
                MdlFlags: i16::try_from(wdk_sys::MDL_MAPPED_TO_SYSTEM_VA).unwrap_or_default(),
                ..wdk_sys::MDL::default()
            };
            let mut irp = wdk_sys::IRP {
                MdlAddress: core::ptr::addr_of_mut!(mdl),
                ..wdk_sys::IRP::default()
            };
            let mut stack = wdk_sys::IO_STACK_LOCATION {
                MajorFunction: u8::try_from(wdk_sys::IRP_MJ_WRITE).unwrap_or_default(),
                FileObject: core::ptr::addr_of_mut!(file_object),
                ..wdk_sys::IO_STACK_LOCATION::default()
            };
            stack.Parameters.Write = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_5 {
                Length: u32::try_from(input.len()).unwrap_or_default(),
                Key: 0,
                Flags: 0,
                ByteOffset: wdk_sys::LARGE_INTEGER { QuadPart: 0 },
                ..Default::default()
            };
            let target = unsafe {
                // SAFETY: The local IRP, MDL and its input array remain live through the copy.
                build_target(&raw mut device, &raw mut irp, &raw mut stack)
            };
            assert!(target.is_some());
            if let Some(target) = target {
                let context = PendingIrp::capture(target, DispatchMajor::Write);
                match expected_status {
                    Some(expected_status) => {
                        assert!(context.is_err());
                        if let Err(completion) = context {
                            assert_eq!(completion, expected_status);
                        }
                    }
                    None => {
                        assert!(context.is_ok());
                        if let Ok(context) = context {
                            let context = &context.context;
                            let prepared = context.write();
                            assert!(prepared.is_ok());
                            if let Ok(prepared) = prepared {
                                let mut snapshot = [0_u8; 4];
                                assert_eq!(prepared.copy_window(6, &mut snapshot), Ok(()));
                                assert_eq!(snapshot, [0x3C; 4]);
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the fixture retains the write stack and IRP through capture without supplying a data mapping"
    )]
    fn prepared_write_mapping_is_required_exactly_for_nonempty_input() {
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut file_object = wdk_sys::FILE_OBJECT::default();

        for (length, expected_status) in [(0, None), (1, Some(wdk_sys::STATUS_INVALID_PARAMETER))] {
            let mut irp = wdk_sys::IRP::default();
            let mut stack = wdk_sys::IO_STACK_LOCATION {
                MajorFunction: u8::try_from(wdk_sys::IRP_MJ_WRITE).unwrap_or_default(),
                FileObject: core::ptr::addr_of_mut!(file_object),
                ..wdk_sys::IO_STACK_LOCATION::default()
            };
            stack.Parameters.Write = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_5 {
                Length: length,
                Key: 0,
                Flags: 0,
                ByteOffset: wdk_sys::LARGE_INTEGER { QuadPart: 0 },
                ..Default::default()
            };
            let target = unsafe {
                // SAFETY: This stack stays live; capture receives no MDL or system buffer.
                build_target(&raw mut device, &raw mut irp, &raw mut stack)
            };
            assert!(target.is_some());
            if let Some(target) = target {
                let context = PendingIrp::capture(target, DispatchMajor::Write);
                match expected_status {
                    None => {
                        assert!(context.is_ok());
                        if let Ok(context) = context {
                            let context = &context.context;
                            let prepared = context.write();
                            assert!(prepared.is_ok());
                            if let Ok(prepared) = prepared {
                                assert_eq!(prepared.copy_window(0, &mut []), Ok(()));
                            }
                        }
                    }
                    Some(expected_status) => {
                        assert!(context.is_err());
                        if let Err(completion) = context {
                            assert_eq!(completion, expected_status);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn captured_directory_pattern_becomes_owned_utf16() {
        let pattern = decode_directory_pattern(&[b'a', 0, 0x42, 0x30]);
        assert!(pattern.is_ok());
        assert!(matches!(pattern, Ok(PreparedDirectoryPattern::Name(_))));
        if let Ok(PreparedDirectoryPattern::Name(units)) = pattern {
            assert_eq!(units.as_slice(), &[u16::from(b'a'), 0x3042]);
        }
    }

    #[test]
    fn captured_directory_pattern_rejects_truncated_code_unit() {
        let pattern = decode_directory_pattern(b"a");
        assert!(pattern.is_err());
        if let Err(completion) = pattern {
            assert_eq!(completion.status(), wdk_sys::STATUS_INVALID_PARAMETER);
        }
    }

    #[test]
    fn captured_match_all_normalizes_only_the_exact_complete_spellings() -> Result<(), IrpCompletion>
    {
        use crate::kernel::name_expression::NameCase;
        use crate::kernel::status::DriverError;
        use crate::state::DirectoryPattern;

        for bytes in [b"*\0".as_slice(), b"*\0.\0*\0"] {
            assert!(matches!(
                decode_directory_pattern(bytes)?,
                PreparedDirectoryPattern::Name(units) if units.is_empty()
            ));
        }
        let ordinary: [(&[u8], &[u16], bool); 6] = [
            (b"*\x01", &[0x012A], true),
            (b"\0*", &[0x2A00], true),
            (b"*\0.\0*\0x\0", &[0x2A, 0x2E, 0x2A, 0x78], true),
            (
                &[0x3D, 0xD8, 0, 0xDE, b'*', 0],
                &[0xD83D, 0xDE00, 0x2A],
                true,
            ),
            (b"*\0\0\0", &[0x2A, 0], false),
            (&[0, 0xD8, b'*', 0], &[0xD800, 0x2A], false),
        ];
        for (bytes, expected_units, valid) in ordinary {
            let filter = decode_directory_pattern(bytes)?;
            assert!(matches!(
                &filter, PreparedDirectoryPattern::Name(units) if units.as_slice() == expected_units
            ));
            let prepared = DirectoryPattern::from_prepared(&filter, NameCase::Exact);
            if valid {
                assert!(matches!(prepared, Ok(DirectoryPattern::Expression(_))));
            } else {
                assert_eq!(
                    prepared,
                    Err(DriverError::Core(ext4_core::Error::InvalidName))
                );
            }
        }
        assert!(matches!(
            decode_directory_pattern(b"*\0.\0*"),
            Err(completion) if completion.status() == wdk_sys::STATUS_INVALID_PARAMETER
        ));
        Ok(())
    }

    #[test]
    fn captured_supplied_match_all_differs_from_an_omitted_restart_filter() {
        use crate::irp::DirectoryCursorPosition::{Current, Independent, Restart};
        use crate::kernel::name_expression::NameCase;
        use crate::kernel::status::{DriverError, DriverResult};
        use crate::state::{
            DirectoryPattern, DirectoryScanKind, DirectoryScanPlan, DirectorySearch,
        };
        use ext4_core::DirectoryScanCursor;
        use ext4_shared::Shared;

        let result = (|| -> DriverResult<()> {
            let decode = |bytes| {
                decode_directory_pattern(bytes).map_err(|_| DriverError::InternalInvariantViolation)
            };
            let supplied = |pattern: &PreparedDirectoryPattern| {
                matches!(pattern, PreparedDirectoryPattern::Name(_))
            };
            let previous = DirectoryPattern::from_prepared(&decode(b"a\0")?, NameCase::Exact)?;
            let search = DirectorySearch::new();
            let mut cursor = DirectoryScanCursor::start();
            cursor.seek_ordinal(17);
            search.finish(
                DirectoryScanKind::Initial,
                Shared::try_new(previous)?,
                cursor,
                || Ok(()),
            )?;
            let omitted = PreparedDirectoryPattern::Unspecified;
            assert!(!supplied(&omitted));
            assert_eq!(
                DirectoryPattern::from_prepared(&omitted, NameCase::Exact)?,
                DirectoryPattern::All
            );
            assert!(matches!(
                search.plan(Restart, supplied(&omitted))?,
                DirectoryScanPlan::Reuse { pattern, cursor }
                    if cursor == DirectoryScanCursor::start()
                        && matches!(pattern.get(), DirectoryPattern::Expression(_))
            ));
            for bytes in [b"*\0".as_slice(), b"*\0.\0*\0"] {
                let filter = decode(bytes)?;
                assert!(supplied(&filter));
                for matching in [NameCase::Exact, NameCase::Insensitive] {
                    assert_eq!(
                        DirectoryPattern::from_prepared(&filter, matching)?,
                        DirectoryPattern::All
                    );
                }
                assert!(matches!(
                    search.plan(Restart, supplied(&filter))?,
                    DirectoryScanPlan::Select(DirectoryScanKind::Established)
                ));
                assert!(matches!(
                    search.plan(Current, supplied(&filter))?,
                    DirectoryScanPlan::Reuse { cursor: saved, .. } if saved == cursor
                ));
                assert!(matches!(
                    search.plan(Independent, supplied(&filter))?,
                    DirectoryScanPlan::Select(DirectoryScanKind::Independent)
                ));
            }
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the fixture keeps both file addresses distinct and live when checking file and device cancellation keys"
    )]
    fn cancellation_key_filters_file_and_device_requests() {
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut file_object = wdk_sys::FILE_OBJECT::default();
        let mut other_file = wdk_sys::FILE_OBJECT::default();
        let mut irp = wdk_sys::IRP::default();
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            MajorFunction: u8::try_from(wdk_sys::IRP_MJ_CREATE).unwrap_or_default(),
            FileObject: core::ptr::addr_of_mut!(file_object),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        let target = unsafe {
            // SAFETY: The create stack retains the local file address through both key checks.
            build_target(&raw mut device, &raw mut irp, &raw mut stack)
        };
        assert!(target.is_some());
        if let Some(target) = target {
            let context = PendingIrp::capture(target, DispatchMajor::Create);
            assert!(context.is_ok());
            if let Ok(PendingIrp {
                context: QueueContextOwnership::Captured(ref context),
                ..
            }) = context
            {
                assert!(context.matches_cancellation_context(
                    core::ptr::addr_of_mut!(file_object).cast::<c_void>()
                ));
                assert!(!context.matches_cancellation_context(
                    core::ptr::addr_of_mut!(other_file).cast::<c_void>()
                ));
            }
        }

        for (major, minor) in [
            (DispatchMajor::Shutdown, 0),
            (DispatchMajor::PlugAndPlay, 1),
        ] {
            let mut irp = wdk_sys::IRP::default();
            let mut stack = wdk_sys::IO_STACK_LOCATION {
                MajorFunction: u8::try_from(major.table_index()).unwrap_or_default(),
                MinorFunction: minor,
                ..wdk_sys::IO_STACK_LOCATION::default()
            };
            let target = unsafe {
                // SAFETY: The device and local stack outlive the request; no file is supplied.
                build_target(&raw mut device, &raw mut irp, &raw mut stack)
            };
            assert!(target.is_some());
            if let Some(target) = target {
                let context = PendingIrp::capture(target, major);
                assert!(context.is_ok());
                if let Ok(PendingIrp {
                    context: QueueContextOwnership::Captured(ref context),
                    ..
                }) = context
                {
                    assert!(!context.matches_cancellation_context(
                        core::ptr::addr_of_mut!(file_object).cast::<c_void>()
                    ));
                    if major == DispatchMajor::PlugAndPlay {
                        assert!(matches!(context.prepared(), PreparedRequest::QueryRemove));
                    }
                }
            }
        }
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "native stack and buffer fixtures outlive capture and owner drop"
    )]
    fn release_admission_excludes_waiting_requests() {
        use super::super::scheduler::ExecutionClass;
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut file = wdk_sys::FILE_OBJECT::default();
        for (major, minor, code, flags, expected) in [
            (
                DispatchMajor::LockControl,
                1,
                0,
                0,
                ExecutionClass::Ordinary,
            ),
            (DispatchMajor::LockControl, 2, 0, 0, ExecutionClass::Release),
            (DispatchMajor::LockControl, 3, 0, 0, ExecutionClass::Release),
            (DispatchMajor::LockControl, 4, 0, 0, ExecutionClass::Release),
            (
                DispatchMajor::FileSystemControl,
                0,
                0x9000c,
                0,
                ExecutionClass::Release,
            ),
            (
                DispatchMajor::FileSystemControl,
                0,
                0x90014,
                0,
                ExecutionClass::Ordinary,
            ),
            (
                DispatchMajor::FileSystemControl,
                0,
                0x90240,
                2,
                ExecutionClass::Release,
            ),
            (
                DispatchMajor::FileSystemControl,
                0,
                0x90240,
                1,
                ExecutionClass::Ordinary,
            ),
        ] {
            let mut input = [0_u8; 12];
            input[8] = flags;
            let mut irp = wdk_sys::IRP::default();
            irp.AssociatedIrp.SystemBuffer = input.as_mut_ptr().cast();
            let mut stack = wdk_sys::IO_STACK_LOCATION {
                MajorFunction: if major == DispatchMajor::LockControl {
                    0x11
                } else {
                    0x0d
                },
                MinorFunction: minor,
                FileObject: &raw mut file,
                ..wdk_sys::IO_STACK_LOCATION::default()
            };
            stack.Parameters.FileSystemControl.FsControlCode = code;
            stack.Parameters.FileSystemControl.InputBufferLength = 12;
            let target = unsafe {
                // SAFETY: These local allocations retain every native identity and input byte.
                build_target(&raw mut device, &raw mut irp, &raw mut stack)
            };
            assert!(target.is_some());
            if let Some(target) = target {
                let captured = PendingIrp::capture(target, major);
                assert!(
                    captured.is_ok(),
                    "{major:?} minor={minor} code={code:x} error={:?}",
                    captured.as_ref().err()
                );
                if let Ok(captured) = captured {
                    assert_eq!(captured.execution_class(), expected);
                    if major == DispatchMajor::FileSystemControl {
                        // The reactor selects the request using sealed semantics.
                        stack.MinorFunction = u8::MAX;
                        assert_eq!(stack.MinorFunction, u8::MAX);
                    }
                    let device = captured.target.device;
                    let irp = captured.publish();
                    let owned = unsafe {
                        // SAFETY: Publication transfers this fixture's sole queued ownership;
                        // local IRP, stack, file and input remain live until completion below.
                        super::super::OwnedIrp::from_queued_raw(device, irp)
                    };
                    for phase in [
                        crate::kernel::stream::storage::SnapshotPhase::Draining,
                        crate::kernel::stream::storage::SnapshotPhase::Frozen,
                    ] {
                        assert_eq!(
                            crate::request::operation::snapshot_should_wait(&owned, phase),
                            major == DispatchMajor::LockControl
                                && expected == ExecutionClass::Ordinary,
                            "{major:?} minor={minor} must preserve release progress during {phase:?}"
                        );
                    }
                    let _status = owned
                        .prepare_result(Ok(super::super::IrpCompletion::EMPTY))
                        .notify();
                }
            }
        }
    }

    #[test]
    fn cleanup_preserves_queued_flushes() {
        let flush = QueueContext {
            verification: super::VerificationBudget::Available,
            execution: super::super::scheduler::ExecutionClass::Ordinary,
            prepared: PreparedRequest::FlushBuffers,
            cancellation_key: QueueCancellationKey::Device,
        };
        assert!(!flush.cleanup_cancel_eligible());

        let ordinary = QueueContext {
            verification: super::VerificationBudget::Available,
            execution: super::super::scheduler::ExecutionClass::Ordinary,
            prepared: PreparedRequest::QueryInformation(super::DataIoKind::Handle),
            cancellation_key: QueueCancellationKey::Device,
        };
        assert!(ordinary.cleanup_cancel_eligible());

        for prepared in [
            PreparedRequest::QueryInformation(super::DataIoKind::Paging),
            PreparedRequest::SectionEndOfFile(
                crate::kernel::stream::RequesterSectionExclusion::Held,
            ),
        ] {
            let memory_manager = QueueContext {
                verification: super::VerificationBudget::Available,
                execution: super::super::scheduler::ExecutionClass::Paging,
                prepared,
                cancellation_key: QueueCancellationKey::Device,
            };
            assert!(!memory_manager.cleanup_cancel_eligible());
        }
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "native stack and file fixtures outlive capture and owner drop"
    )]
    fn memory_manager_size_requests_progress_on_the_paging_lane() {
        use super::super::scheduler::ExecutionClass;
        use crate::kernel::stream::storage::SnapshotPhase;
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut file = wdk_sys::FILE_OBJECT::default();
        for (major, flags, expected, waits_draining, waits_frozen) in [
            (
                DispatchMajor::QueryInformation,
                0,
                ExecutionClass::Ordinary,
                true,
                true,
            ),
            (
                DispatchMajor::QueryInformation,
                wdk_sys::IRP_PAGING_IO,
                ExecutionClass::Paging,
                false,
                false,
            ),
            (
                DispatchMajor::SetInformation,
                0,
                ExecutionClass::Ordinary,
                true,
                true,
            ),
            (
                DispatchMajor::SetInformation,
                wdk_sys::IRP_PAGING_IO,
                ExecutionClass::Paging,
                false,
                true,
            ),
        ] {
            let query = major == DispatchMajor::QueryInformation;
            let mut irp = wdk_sys::IRP {
                Flags: flags,
                ..wdk_sys::IRP::default()
            };
            let mut stack = wdk_sys::IO_STACK_LOCATION {
                MajorFunction: if query { 0x05 } else { 0x06 },
                FileObject: &raw mut file,
                ..wdk_sys::IO_STACK_LOCATION::default()
            };
            if query {
                stack.Parameters.QueryFile.FileInformationClass =
                    wdk_sys::_FILE_INFORMATION_CLASS::FileStandardInformation;
                stack.Parameters.QueryFile.Length = 24;
            } else {
                stack.Parameters.SetFile.FileInformationClass =
                    wdk_sys::_FILE_INFORMATION_CLASS::FileEndOfFileInformation;
                stack.Parameters.SetFile.Length = 8;
            }
            let target = unsafe {
                // SAFETY: These local allocations retain every native identity.
                build_target(&raw mut device, &raw mut irp, &raw mut stack)
            };
            assert!(target.is_some());
            let Some(target) = target else {
                continue;
            };
            let captured = PendingIrp::capture(target, major);
            assert!(captured.is_ok(), "{major:?} flags={flags:x}");
            let Ok(captured) = captured else {
                continue;
            };
            assert_eq!(
                captured.execution_class(),
                expected,
                "{major:?} flags={flags:x}"
            );
            let device = captured.target.device;
            let irp = captured.publish();
            let owned = unsafe {
                // SAFETY: Publication transfers this fixture's sole queued ownership; the local
                // IRP, stack and file remain live until completion below.
                super::super::OwnedIrp::from_queued_raw(device, irp)
            };
            for (phase, waits) in [
                (SnapshotPhase::Draining, waits_draining),
                (SnapshotPhase::Frozen, waits_frozen),
            ] {
                assert_eq!(
                    crate::request::operation::snapshot_should_wait(&owned, phase),
                    waits,
                    "{major:?} flags={flags:x} during {phase:?}"
                );
            }
            let _status = owned
                .prepare_result(Ok(super::super::IrpCompletion::EMPTY))
                .notify();
        }
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the live create stack and IRP survive capture and removal; the fixture then inspects the active driver-context slot after taking its owner"
    )]
    fn queue_context_publish_peek_take_clears_slot_zero() {
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut irp = wdk_sys::IRP::default();
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            MajorFunction: u8::try_from(wdk_sys::IRP_MJ_CREATE).unwrap_or_default(),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        let target = unsafe {
            // SAFETY: The local create stack and IRP remain fixed until queue context removal.
            build_target(&raw mut device, &raw mut irp, &raw mut stack)
        };
        let kernel_irp = unsafe {
            // SAFETY: The stack-local fixture remains live throughout this test.
            KernelIrp::from_raw(core::ptr::addr_of_mut!(irp))
        };
        assert!(kernel_irp.is_some());
        let context = target.map(|target| PendingIrp::capture(target, DispatchMajor::Create));
        let context = context.transpose();
        assert!(context.is_ok());
        if let (Some(kernel_irp), Ok(Some(context))) = (kernel_irp, context) {
            let _raw = context.publish();
            let queued = kernel_irp.take_queue_context();
            assert!(matches!(
                queued,
                QueueContextOwnership::Captured(ref context)
                    if matches!(context.prepared(), PreparedRequest::Create)
            ));
            drop(queued);

            let overlay = unsafe {
                // SAFETY: The test reads the tail overlay after the unique queue-context take.
                irp.Tail.Overlay
            };
            let driver_storage = unsafe {
                // SAFETY: Queue publication selected this nested driver-context union arm.
                overlay.__bindgen_anon_1.__bindgen_anon_1
            };
            assert!(driver_storage.DriverContext[0].is_null());
        }
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the fixture keeps one IRP live across cleanup and close marker transfers, then reads the driver-context union arm after both takes"
    )]
    fn lifecycle_queue_context_markers_remain_distinct() {
        let mut irp = wdk_sys::IRP::default();
        let Some(kernel_irp) = (unsafe {
            // SAFETY: The stack-local fixture remains live throughout this test.
            KernelIrp::from_raw(core::ptr::addr_of_mut!(irp))
        }) else {
            return;
        };

        kernel_irp.publish_queue_context(QueueContextOwnership::Finalize(
            crate::irp::FinalizationRequest::Cleanup,
        ));
        let cleanup = kernel_irp.take_queue_context();
        assert!(matches!(
            cleanup,
            QueueContextOwnership::Finalize(crate::irp::FinalizationRequest::Cleanup)
        ));

        kernel_irp.publish_queue_context(QueueContextOwnership::Finalize(
            crate::irp::FinalizationRequest::Close,
        ));
        let close = kernel_irp.take_queue_context();
        assert!(matches!(
            close,
            QueueContextOwnership::Finalize(crate::irp::FinalizationRequest::Close)
        ));

        let overlay = unsafe {
            // SAFETY: The test reads the tail overlay after both unique queue-context takes.
            irp.Tail.Overlay
        };
        let driver_storage = unsafe {
            // SAFETY: Queue publication selected this nested driver-context union arm.
            overlay.__bindgen_anon_1.__bindgen_anon_1
        };
        assert!(driver_storage.DriverContext[0].is_null());
    }

    #[test]
    fn security_completion_statuses_preserve_required_information() {
        let overflow = IrpCompletion::buffer_overflow(321);
        assert!(overflow.is_ok());
        if let Ok(overflow) = overflow {
            assert_eq!(overflow.status(), wdk_sys::STATUS_BUFFER_OVERFLOW);
            assert_eq!(overflow.information().as_ulong_ptr(), 321);
        }

        let native = IrpCompletion::from_native_failure(wdk_sys::STATUS_ACCESS_VIOLATION);
        assert_eq!(native.status(), wdk_sys::STATUS_ACCESS_VIOLATION);
        assert_eq!(native.information().as_ulong_ptr(), 0);
    }
}
