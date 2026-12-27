//! Driver-created lower IRPs with completion-owned lifetime and no future/waker state.

use ext4_shared::{Shared, SharedSlot};

use alloc::alloc::{alloc_zeroed, dealloc};
use alloc::boxed::Box;
use core::alloc::Layout;
use core::cell::Cell;
#[cfg(not(test))]
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::fmt;
#[cfg(not(test))]
use core::mem::MaybeUninit;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicI32, AtomicU8, AtomicUsize, Ordering};

#[cfg(not(test))]
use ext4_core::ByteOffset;
use wdk_sys::{IRP_MJ_DEVICE_CONTROL, IRP_MJ_FLUSH_BUFFERS, IRP_MJ_READ, IRP_MJ_WRITE, NTSTATUS};
#[cfg(not(test))]
use wdk_sys::{LARGE_INTEGER, PIRP};

#[cfg(not(test))]
use super::priority::IoPriority;
use crate::kernel::fatal::KernelWideInconsistency;
#[cfg(not(test))]
use crate::kernel::ffi;
use crate::kernel::status::{DriverError, DriverResult};
#[cfg(not(test))]
use crate::memory;
use crate::memory::NativeAllocation;
#[cfg(not(test))]
use crate::state::KernelDevice;

/// `TRUE` represented as a WDK `BOOLEAN`.
#[cfg(not(test))]
const BOOLEAN_TRUE: wdk_sys::BOOLEAN = 1;
/// `IOCTL_DISK_GET_LENGTH_INFO` from `ntdddisk.h`.
const IOCTL_DISK_GET_LENGTH_INFO: wdk_sys::ULONG = 0x0007_405C;
/// Stops every later I/O Manager completion step for an ext4win-created private IRP.
pub const STATUS_MORE_PROCESSING_REQUIRED: NTSTATUS =
    i32::from_ne_bytes(0xC000_0016_u32.to_ne_bytes());

/// Initial state. Cancellation may claim it only once submission has returned successfully.
const LOWER_SUBMITTED: u8 = 0;
/// The cancel caller borrows the IRP across `IoCancelIrp`; completion must defer publication.
const LOWER_CANCEL_CALLING: u8 = 1;
/// Completion has claimed the right to publish the entire envelope.
const LOWER_COMPLETED_QUEUED: u8 = 2;
/// Completion handed publication to the cancel caller until IoCancelIrp returns.
const LOWER_COMPLETED_DURING_CANCEL: u8 = 3;
/// After `IoCancelIrp` returned, the cancel caller committed to deferred publication.
const LOWER_DEFERRED_QUEUED: u8 = 4;

/// Publication owner selected by the lower completion/cancel state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LowerCompletionClaim {
    /// Completion owns immediate inbox publication.
    PublishNow,
    /// The active cancel caller owns publication after `IoCancelIrp` returns.
    DeferToCancel,
}

/// Result of attempting to hand publication to a cancel call previously observed in progress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CompletionDuringCancelClaim {
    /// Completion atomically handed publication to the cancel caller.
    Deferred,
    /// Cancel returned the lifecycle to submitted before the handoff was committed.
    RetrySubmitted,
    /// The lifecycle left every valid completion/cancel state.
    Corrupt,
}

/// Atomically hands a completed request to the cancel caller that was observed in progress.
fn claim_completion_during_cancel(lifecycle: &AtomicU8) -> CompletionDuringCancelClaim {
    match lifecycle.compare_exchange(
        LOWER_CANCEL_CALLING,
        LOWER_COMPLETED_DURING_CANCEL,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => CompletionDuringCancelClaim::Deferred,
        Err(LOWER_SUBMITTED) => CompletionDuringCancelClaim::RetrySubmitted,
        Err(_) => CompletionDuringCancelClaim::Corrupt,
    }
}

/// Selects the sole inbox-publication owner without overwriting a concurrent cancel transition.
fn claim_lower_completion(lifecycle: &AtomicU8) -> Option<LowerCompletionClaim> {
    loop {
        match lifecycle.compare_exchange(
            LOWER_SUBMITTED,
            LOWER_COMPLETED_QUEUED,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(LowerCompletionClaim::PublishNow),
            Err(LOWER_CANCEL_CALLING) => match claim_completion_during_cancel(lifecycle) {
                CompletionDuringCancelClaim::Deferred => {
                    return Some(LowerCompletionClaim::DeferToCancel);
                }
                CompletionDuringCancelClaim::RetrySubmitted => {}
                CompletionDuringCancelClaim::Corrupt => return None,
            },
            Err(_) => return None,
        }
    }
}

/// Test rundown high bit marking terminal closure.
#[cfg(test)]
const TEST_RUNDOWN_CLOSED: usize = 1_usize << (usize::BITS - 1);

/// Lower storage operation with one exact I/O stack contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LowerOperation {
    /// Read device bytes into the nonpaged transfer buffer.
    Read,
    /// Read physical media while its verify-required flag blocks ordinary requests.
    VerifyRead,
    /// Mount/recovery write authorized only by the new mount's validated effect protocol.
    MountWrite,
    /// Write nonpaged transfer-buffer bytes to the device.
    Write,
    /// Persist all previously submitted writes.
    Flush,
    /// Query `GET_LENGTH_INFORMATION` during mount admission.
    QueryLength,
    /// Observe write protection during mount admission; status is the entire output.
    QueryWriteAccess,
    /// Hold a consistent filesystem image until lower snapshot completion.
    SnapshotHold,
    /// Release filesystem-admitted free device ranges through buffered DSM input.
    Trim,
}

impl LowerOperation {
    /// Encodes the WDM major function.
    /// # Errors
    ///
    /// Returns an error if the WDK constant cannot fit its ABI field.
    fn major_function(self) -> DriverResult<u8> {
        let major = match self {
            Self::Read | Self::VerifyRead => IRP_MJ_READ,
            Self::Write | Self::MountWrite => IRP_MJ_WRITE,
            Self::Flush => IRP_MJ_FLUSH_BUFFERS,
            Self::QueryLength | Self::QueryWriteAccess | Self::SnapshotHold | Self::Trim => {
                IRP_MJ_DEVICE_CONTROL
            }
        };
        u8::try_from(major).map_err(|_| DriverError::InvalidParameter)
    }

    /// I/O Manager operation flags for this private IRP.
    const fn irp_flags(self) -> wdk_sys::ULONG {
        match self {
            Self::Read | Self::VerifyRead => wdk_sys::IRP_READ_OPERATION,
            Self::Write | Self::MountWrite => wdk_sys::IRP_WRITE_OPERATION,
            Self::Flush => 0,
            Self::QueryLength | Self::QueryWriteAccess | Self::SnapshotHold | Self::Trim => 0,
        }
    }

    /// Verify override belongs only to physical verification or fresh mount/recovery.
    /// # Errors
    /// Returns an ABI width mismatch before initializing a private lower stack.
    fn stack_flags(self) -> DriverResult<u8> {
        if matches!(
            self,
            Self::VerifyRead | Self::MountWrite | Self::QueryLength | Self::QueryWriteAccess
        ) {
            u8::try_from(wdk_sys::SL_OVERRIDE_VERIFY_VOLUME)
                .map_err(|_| DriverError::InvalidParameter)
        } else {
            Ok(0)
        }
    }

    /// Whether the operation exposes a transfer buffer to the lower stack.
    const fn transfers_bytes(self) -> bool {
        matches!(
            self,
            Self::Read
                | Self::VerifyRead
                | Self::Write
                | Self::MountWrite
                | Self::QueryLength
                | Self::Trim
        )
    }
}

/// Physical bytes sealed with the private IRP, independent of logical file completion counts.
#[cfg(not(test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PhysicalIo {
    /// One physical read, including sector coverage or a read-modify-write preparation.
    Read(u32),
    /// One physical write, including journal and checkpoint payloads.
    Write(u32),
    /// A physical durability command.
    Flush,
    /// Device controls have no read/write byte charge.
    Control,
}

#[cfg(not(test))]
impl PhysicalIo {
    /// Projects the same operation and checked transfer length used to construct the IRP stack.
    #[cfg(not(test))]
    fn from_major(major: u8, bytes: u32) -> Self {
        match u32::from(major) {
            IRP_MJ_READ => Self::Read(bytes),
            IRP_MJ_WRITE => Self::Write(bytes),
            IRP_MJ_FLUSH_BUFFERS => Self::Flush,
            _ => Self::Control,
        }
    }
}

/// Buffer representation required by one lower device stack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LowerTransferMethod {
    /// `IRP.AssociatedIrp.SystemBuffer` points at the driver-owned buffer.
    Buffered,
    /// A driver-owned MDL describes the nonpaged buffer.
    Direct,
    /// `IRP.UserBuffer` points at the driver-owned kernel address.
    Neither,
}

impl LowerTransferMethod {
    /// Decodes the target device flags.
    /// # Errors
    ///
    /// Returns an error when mutually exclusive buffered and direct modes are both advertised.
    pub fn from_device_flags(flags: wdk_sys::ULONG) -> DriverResult<Self> {
        match flags & (wdk_sys::DO_BUFFERED_IO | wdk_sys::DO_DIRECT_IO) {
            0 => Ok(Self::Neither),
            wdk_sys::DO_BUFFERED_IO => Ok(Self::Buffered),
            wdk_sys::DO_DIRECT_IO => Ok(Self::Direct),
            _ => Err(DriverError::InvalidParameter),
        }
    }
}

/// Dynamically aligned nonpaged transfer allocation.
pub struct AlignedTransferBuffer {
    /// Allocation base, dangling only for a zero-length flush buffer.
    bytes: NonNull<u8>,
    /// Exact allocation layout retained for release.
    layout: Layout,
}

impl AlignedTransferBuffer {
    /// Allocates a zero-filled nonpaged transfer buffer.
    /// # Errors
    ///
    /// Returns an error when layout validation or allocation fails.
    #[expect(
        unsafe_code,
        reason = "lower transfers need nonpaged storage with the target device's alignment, which only a raw layout allocation from the driver allocator provides"
    )]
    pub fn try_zeroed(len: usize, alignment: usize) -> DriverResult<Self> {
        let layout =
            Layout::from_size_align(len, alignment).map_err(|_| DriverError::InvalidBufferSize)?;
        if len == 0 {
            return Ok(Self {
                bytes: NonNull::dangling(),
                layout,
            });
        }
        let allocation = unsafe {
            // SAFETY: `layout` was validated above. The driver global allocator is nonpaged.
            alloc_zeroed(layout)
        };
        let bytes = NonNull::new(allocation).ok_or(DriverError::InsufficientResources)?;
        Ok(Self { bytes, layout })
    }

    /// Allocation byte length.
    pub const fn len(&self) -> usize {
        self.layout.size()
    }

    /// Whether this is the zero-length flush buffer.
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Stable kernel address supplied to the lower stack.
    const fn as_void_ptr(&self) -> *mut c_void {
        if self.is_empty() {
            core::ptr::null_mut()
        } else {
            self.bytes.as_ptr().cast()
        }
    }

    /// Immutable initialized bytes after lower-buffer release.
    #[expect(
        unsafe_code,
        reason = "the aligned transfer is a raw allocation, so its initialized bytes are borrowed by rebuilding a slice from the owned pointer and length"
    )]
    pub fn as_slice(&self) -> &[u8] {
        unsafe {
            // SAFETY: This allocation owns `len` initialized bytes until `Drop`.
            core::slice::from_raw_parts(self.bytes.as_ptr(), self.len())
        }
    }

    /// Mutable initialized bytes before submission or after lower-buffer release.
    #[expect(
        unsafe_code,
        reason = "the exclusive borrow of the raw aligned allocation is the only path that rebuilds a mutable slice over its bytes"
    )]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe {
            // SAFETY: The caller's mutable borrow excludes every Rust access to this allocation.
            core::slice::from_raw_parts_mut(self.bytes.as_ptr(), self.len())
        }
    }
}

impl fmt::Debug for AlignedTransferBuffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AlignedTransferBuffer")
            .field("len", &self.len())
            .field("alignment", &self.layout.align())
            .finish_non_exhaustive()
    }
}

impl Drop for AlignedTransferBuffer {
    #[expect(
        unsafe_code,
        reason = "the raw aligned allocation must be returned with its original layout, which Box ownership cannot express for a caller-chosen alignment"
    )]
    fn drop(&mut self) {
        if self.is_empty() {
            return;
        }
        unsafe {
            // SAFETY: This value owns the allocation made with this exact layout.
            dealloc(self.bytes.as_ptr(), self.layout);
        }
    }
}

#[expect(
    unsafe_code,
    reason = "the transfer owns its allocation through a raw pointer, so moving it between the reactor and the lower stack needs an explicit Send assertion"
)]
// SAFETY: Ownership moves the allocation; it never grants concurrent Rust access.
unsafe impl Send for AlignedTransferBuffer {}

/// Reference-counted rundown state retained by every lower-completion lease.
struct CompletionRundownState {
    /// Native executive rundown storage.
    #[cfg(not(test))]
    native: UnsafeCell<MaybeUninit<wdk_sys::EX_RUNDOWN_REF>>,
    /// Deterministic closed bit and lease count in unit tests.
    #[cfg(test)]
    state: AtomicUsize,
}

impl CompletionRundownState {
    /// Initializes native rundown in its final reference-counted allocation.
    /// # Errors
    ///
    /// Returns insufficient resources when the stable shared allocation cannot be created.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the native rundown slot must be initialized in place at its final shared address before any lease can observe it"
        )
    )]
    fn try_new() -> DriverResult<Shared<Self>> {
        let slot = SharedSlot::try_new()?;
        let state = slot.initialize(Self {
            #[cfg(not(test))]
            native: UnsafeCell::new(MaybeUninit::uninit()),
            #[cfg(test)]
            state: AtomicUsize::new(0),
        });
        #[cfg(not(test))]
        unsafe {
            // SAFETY: Shared placed the state at its final address, and this is the unique
            // initialization before the owner is exposed.
            ffi::ExInitializeRundownProtection(state.get().native.get().cast());
        }
        Ok(state)
    }

    /// Acquires one completion lifetime lease unless teardown has closed the gate.
    /// # Errors
    ///
    /// Returns insufficient resources when the finite shared-reference budget is exhausted.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "lease acquisition calls executive rundown protection on the address-stable native slot owned by the shared state"
        )
    )]
    fn acquire(owner: &Shared<Self>) -> DriverResult<Option<CompletionRundownLease>> {
        let lease = owner.try_acquire()?;
        #[cfg(not(test))]
        {
            let acquired = unsafe {
                // SAFETY: Native storage was initialized and remains stable by the owner contract.
                ffi::ExAcquireRundownProtection(lease.get().native.get().cast())
            };
            if acquired == 0 {
                return Ok(None);
            }
        }
        #[cfg(test)]
        {
            if lease
                .get()
                .state
                .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                    if state & TEST_RUNDOWN_CLOSED != 0 {
                        None
                    } else {
                        state
                            .checked_add(1)
                            .filter(|next| next & TEST_RUNDOWN_CLOSED == 0)
                    }
                })
                .is_err()
            {
                return Ok(None);
            }
        }
        Ok(Some(CompletionRundownLease { owner: lease }))
    }

    /// Closes acquisition and waits for envelopes and completion publishers to release their leases.
    /// # Safety
    ///
    /// The caller must first guarantee that every in-flight completion can still reach and wake
    /// its reactor so retained leases can drain.
    #[expect(
        unsafe_code,
        reason = "closing waits on native rundown protection, which needs PASSIVE_LEVEL and a live completion destination that only the caller can guarantee"
    )]
    pub unsafe fn close_and_wait(&self) {
        #[cfg(not(test))]
        unsafe {
            // SAFETY: The caller satisfies PASSIVE_LEVEL and live-destination requirements.
            ffi::ExWaitForRundownProtectionRelease(self.native.get().cast());
        }
        #[cfg(test)]
        {
            let previous = self.state.fetch_or(TEST_RUNDOWN_CLOSED, Ordering::AcqRel);
            if previous & TEST_RUNDOWN_CLOSED != 0 {
                KernelWideInconsistency::lower_completion_ownership_corruption().bugcheck();
            }
            while self.state.load(Ordering::Acquire) != TEST_RUNDOWN_CLOSED {
                core::hint::spin_loop();
            }
        }
    }

    /// Releases one successful acquisition.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "each lease releases the executive rundown protection it acquired exactly once"
        )
    )]
    fn release(&self) {
        #[cfg(not(test))]
        unsafe {
            // SAFETY: Each lease is created by exactly one successful native acquisition.
            ffi::ExReleaseRundownProtection(self.native.get().cast());
        }
        #[cfg(test)]
        {
            let previous = self.state.fetch_sub(1, Ordering::AcqRel);
            if previous == 0 || previous == TEST_RUNDOWN_CLOSED {
                KernelWideInconsistency::lower_completion_ownership_corruption().bugcheck();
            }
        }
    }
}

/// Stable rundown gate protecting completion destinations beyond completion-routine invocation.
pub struct CompletionRundown {
    /// Shared owner retained by the reactor and every successful acquisition.
    owner: Shared<CompletionRundownState>,
}

impl CompletionRundown {
    /// Allocates and initializes an open rundown gate.
    /// # Errors
    ///
    /// Returns insufficient resources when the stable owner allocation fails.
    pub fn try_new() -> DriverResult<Self> {
        Ok(Self {
            owner: CompletionRundownState::try_new()?,
        })
    }

    /// Acquires one completion lifetime lease unless teardown has closed the gate.
    /// # Errors
    ///
    /// Returns insufficient resources when the finite shared-reference budget is exhausted.
    pub fn acquire(&self) -> DriverResult<Option<CompletionRundownLease>> {
        CompletionRundownState::acquire(&self.owner)
    }

    /// Closes acquisition and waits for envelopes and completion publishers to release their leases.
    /// # Safety
    ///
    /// The caller must first guarantee that every in-flight completion can still reach and wake
    /// its reactor so retained leases can drain.
    #[expect(
        unsafe_code,
        reason = "the shared wrapper forwards the caller's drain guarantee to the native rundown wait, so it keeps the same unsafe contract"
    )]
    pub unsafe fn close_and_wait(&self) {
        unsafe {
            // SAFETY: The caller supplies the shutdown protocol required by the shared state.
            self.owner.get().close_and_wait();
        }
    }
}

impl fmt::Debug for CompletionRundown {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CompletionRundown(..)")
    }
}

/// One successful acquisition that structurally retains its release destination.
pub struct CompletionRundownLease {
    /// Shared release owner; forgetting the lease delays teardown but cannot dangle.
    owner: Shared<CompletionRundownState>,
}

impl fmt::Debug for CompletionRundownLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CompletionRundownLease(..)")
    }
}

impl Drop for CompletionRundownLease {
    fn drop(&mut self) {
        self.owner.get().release();
    }
}

#[expect(
    unsafe_code,
    reason = "the state embeds a native rundown slot without Rust auto traits; executive rundown routines synchronize every transfer of it"
)]
// SAFETY: Executive rundown functions or the test atomic synchronize all interior state, and the
// native slot never moves after its driver-shared allocation.
unsafe impl Send for CompletionRundownState {}
#[expect(
    unsafe_code,
    reason = "concurrent completions share the native rundown slot, which executive rundown routines serialize instead of a Rust lock"
)]
// SAFETY: The same native/atomic protocol serializes every shared access to interior state.
unsafe impl Sync for CompletionRundownState {}

/// Statically dispatched, allocation-free destination for one lower completion envelope type.
///
/// # Safety
///
/// Either the lower completion callback or the cancel caller after `IoCancelIrp` may publish.
/// The selected publisher must enqueue the exact envelope once without allocating or blocking.
/// The route is copied before publication. Keep its destination alive independently of the
/// envelope through the final access: a consumer can reclaim the envelope as soon as it is queued.
#[expect(
    unsafe_code,
    reason = "the route must outlive its final inbox access even if the consumer immediately reclaims the raw envelope"
)]
pub(crate) unsafe trait LowerCompletionRoute<O>:
    Copy + Send + Sync + Sized + 'static
{
    /// Transfers the completed envelope from the selected publisher to its inbox.
    /// # Safety
    ///
    /// `envelope` must belong to this route and must not have been published before.
    #[expect(
        unsafe_code,
        reason = "only the winner of the completion/cancel handoff may transfer this raw pointer into the inbox"
    )]
    unsafe fn publish(self, envelope: NonNull<LowerCompletionEnvelope<O, Self>>);
}

/// A reactor retains enough idle stacks for one full group of independent storage transfers.
/// Only the actor takes and returns them. Control requests never enter this reserve.
#[derive(Default)]
pub(crate) struct StorageIrps {
    /// Exclusive owners, with no transfer buffers, MDLs or cancellation registrations.
    idle: [Cell<Option<PrivateIrp>>; ext4_core::MAX_GROUP_TRANSFERS],
}

impl StorageIrps {
    /// Retire spare stacks with obsolete geometry before allocating for a changed target.
    fn take(&self, depth: i8) -> Option<PrivateIrp> {
        self.idle
            .iter()
            .filter_map(Cell::take)
            .find(|irp| irp.depth == depth)
    }
}

/// One driver-allocated IRP. The allocation depth belongs to the owner even while
/// the lower driver controls the contents of the native stack.
struct PrivateIrp {
    /// Same-depth requests can reuse the entire private stack.
    depth: i8,
    /// Obtained only from IoAllocateIrp, with no thread or quota association.
    #[cfg(not(test))]
    irp: NonNull<wdk_sys::IRP>,
    /// A host allocation models the lifetime of the opaque WDM allocation.
    #[cfg(test)]
    irp: NativeAllocation<wdk_sys::IRP>,
}

impl PrivateIrp {
    /// # Errors
    /// Rejects an unusable stack depth or a failed allocation on a reserve miss.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "IoAllocateIrp supplies a driver-owned stack for the selected lower device"
        )
    )]
    fn acquire(depth: i8, reserve: Option<&StorageIrps>) -> DriverResult<Self> {
        if depth <= 0 {
            return Err(DriverError::InvalidParameter);
        }
        if let Some(idle) = reserve.and_then(|reserve| reserve.take(depth)) {
            return Ok(idle);
        }
        #[cfg(not(test))]
        let irp = unsafe {
            // SAFETY: The target supplied a positive stack depth. We retain the
            // sole destruction authority whether registration succeeds or fails.
            ffi::IoAllocateIrp(depth, 0)
        };
        #[cfg(not(test))]
        let irp = NonNull::new(irp).ok_or(DriverError::InsufficientResources)?;
        #[cfg(test)]
        let irp = NativeAllocation::from_box(crate::memory::boxed_try_with(|| {
            Ok(wdk_sys::IRP::default())
        })?);
        Ok(Self { irp, depth })
    }

    /// Only the registered completion and serialized cancel caller can observe this
    /// address after submission. The reserve never owns a published request.
    fn address(&self) -> NonNull<wdk_sys::IRP> {
        #[cfg(not(test))]
        {
            self.irp
        }
        #[cfg(test)]
        {
            self.irp.address()
        }
    }

    /// WDM borrows this address only while the envelope has exclusive release authority.
    #[cfg(not(test))]
    fn as_ptr(&self) -> PIRP {
        self.address().as_ptr()
    }

    /// Consumes the retired owner before its command releases the transfer allocation.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "resetting the private WDM stack requires exclusive ownership after slot detachment"
        )
    )]
    fn recycle(self, reserve: &StorageIrps) {
        #[cfg(not(test))]
        unsafe {
            // SAFETY: Retirement has excluded both the lower stack and IoCancelIrp.
            // The command still owns the referenced nonpaged image.
            detach_transfer(self.as_ptr());
        }
        #[cfg(not(test))]
        unsafe {
            // SAFETY: Only IoAllocateIrp-created requests reach this point. No MDL,
            // buffer alias or active cancellation identity may survive into the reserve.
            ffi::IoReuseIrp(self.as_ptr(), wdk_sys::STATUS_PENDING);
        }
        let mut returned = Some(self);
        for slot in &reserve.idle {
            returned = slot.replace(returned);
            if returned.is_none() {
                break;
            }
        }
    }
}

#[cfg(not(test))]
impl Drop for PrivateIrp {
    #[expect(
        unsafe_code,
        reason = "retirement, excess idle capacity and failed construction all release a uniquely owned WDM stack"
    )]
    fn drop(&mut self) {
        unsafe {
            // SAFETY: Either the stack was never submitted, or the slot was detached
            // before reclaim. A reset idle stack has no remaining transfer aliases.
            detach_transfer(self.as_ptr());
        }
        unsafe {
            // SAFETY: This is the last owner of this IoAllocateIrp allocation.
            ffi::IoFreeIrp(self.as_ptr());
        }
    }
}

/// Nonpaged, address-stable context passed as the sole lower completion context.
#[repr(C)]
pub struct LowerCompletionEnvelope<O, R: LowerCompletionRoute<O>> {
    /// Fields drop in order. The private stack and MDL must lose every alias before
    /// the command can release its buffer, including on registration failure.
    irp: PrivateIrp,
    /// Command owns the nonpaged allocation through terminal slot detachment.
    suspended: O,
    /// Reactor destination retained by value.
    destination: R,
    /// Protects the inbox until the reactor takes back the command.
    rundown: CompletionRundownLease,
    /// Cancel/completion/release protocol.
    lifecycle: AtomicU8,
    /// Terminal lower NTSTATUS staged before inbox publication.
    status: AtomicI32,
    /// Terminal lower information byte count staged before inbox publication.
    information: AtomicUsize,
}

impl<O, R: LowerCompletionRoute<O>> LowerCompletionEnvelope<O, R> {
    /// Binds the private stack to its buffer owner before registration can expose either.
    fn new(irp: PrivateIrp, suspended: O, destination: R, rundown: CompletionRundownLease) -> Self {
        Self {
            irp,
            suspended,
            destination,
            rundown,
            lifecycle: AtomicU8::new(LOWER_SUBMITTED),
            status: AtomicI32::new(wdk_sys::STATUS_PENDING),
            information: AtomicUsize::new(0),
        }
    }

    /// Only the inbox consumer can recover the command after removing the
    /// matching cancellation identity and waiting out any active cancel call.
    pub(crate) fn retire(self, reserve: Option<&StorageIrps>) -> CompletedLowerIrp<O> {
        let lifecycle = self.lifecycle.load(Ordering::Acquire);
        if !matches!(lifecycle, LOWER_COMPLETED_QUEUED | LOWER_DEFERRED_QUEUED) {
            KernelWideInconsistency::lower_completion_ownership_corruption().bugcheck();
        }
        let status = self.status.load(Ordering::Relaxed);
        let information = self.information.load(Ordering::Relaxed);
        if let Some(reserve) = reserve
            && lifecycle == LOWER_COMPLETED_QUEUED
            && status == wdk_sys::STATUS_SUCCESS
        {
            self.irp.recycle(reserve);
        } else {
            drop(self.irp);
        }
        drop(self.rundown);
        CompletedLowerIrp {
            suspended: self.suspended,
            status,
            information,
        }
    }

    /// Returns the unsubmitted command after removing all native transfer aliases.
    #[expect(
        unsafe_code,
        reason = "the original allocation pointer remains ours on admission or registration failure"
    )]
    fn reclaim_unsubmitted(envelope: NativeAllocation<Self>) -> O {
        let envelope = unsafe {
            // SAFETY: No callback can run on either rejection path. This returns
            // the original Box owner exactly once before any lower submission.
            Box::from_raw(envelope.into_raw().as_ptr())
        };
        drop(envelope.irp);
        envelope.suspended
    }
}

impl<O, R: LowerCompletionRoute<O>> fmt::Debug for LowerCompletionEnvelope<O, R> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LowerCompletionEnvelope")
            .field("lifecycle", &self.lifecycle.load(Ordering::Relaxed))
            .field("status", &self.status.load(Ordering::Relaxed))
            .field("information", &self.information.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

#[expect(
    unsafe_code,
    reason = "the completion inbox transfers exclusive ownership after all access by the lower stack and cancel caller ends"
)]
// SAFETY: `O` moves only between the reactor and envelope; callbacks never access it.
unsafe impl<O: Send, R: LowerCompletionRoute<O>> Send for LowerCompletionEnvelope<O, R> {}
#[expect(
    unsafe_code,
    reason = "the completion routine and the reactor share the envelope through raw pointers; atomics and inbox ownership serialize its fields"
)]
// SAFETY: The IRP address is immutable. Completion reads terminal status while
// the cancel protocol protects the native stack. Only the actor accesses the
// command, before submission and after detaching its published identity.
unsafe impl<O: Send, R: LowerCompletionRoute<O>> Sync for LowerCompletionEnvelope<O, R> {}

/// Reactor-owned values recovered after lower completion and private-IRP release.
#[derive(Debug)]
pub struct CompletedLowerIrp<O> {
    /// Suspended operation resumed by the concrete completion event.
    pub suspended: O,
    /// Raw terminal NTSTATUS for retry/failure classification.
    pub status: NTSTATUS,
    /// Raw terminal information byte count.
    pub information: usize,
}

/// Stable cancellation identity for an envelope already returned from `IoCallDriver`.
pub struct PublishedLowerRequest<O, R: LowerCompletionRoute<O>> {
    /// Envelope head; never a pointer into suspended operation state.
    envelope: NonNull<LowerCompletionEnvelope<O, R>>,
}

impl<O, R: LowerCompletionRoute<O>> PublishedLowerRequest<O, R> {
    /// Returns whether this cancellation identity names the supplied envelope head.
    ///
    /// This compares only stable envelope addresses; it never searches for or dereferences an
    /// operation generation.
    pub fn identifies(&self, envelope: NonNull<LowerCompletionEnvelope<O, R>>) -> bool {
        self.envelope.as_ptr() == envelope.as_ptr()
    }

    /// Cancels one published lower request without taking IRP release authority.
    /// # Safety
    ///
    /// The reactor's active-operation lock must prove this envelope is still live and that
    /// `IoCallDriver` has returned. The lock must remain held until this call returns.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "cancellation calls IoCancelIrp on a private IRP whose lifetime the envelope atomics coordinate with the native completion routine"
    )]
    pub unsafe fn cancel(&self) {
        let envelope = unsafe {
            // SAFETY: The caller proves the envelope remains live under the reactor lock.
            self.envelope.as_ref()
        };
        match envelope.lifecycle.compare_exchange(
            LOWER_SUBMITTED,
            LOWER_CANCEL_CALLING,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {}
            Err(LOWER_COMPLETED_QUEUED | LOWER_DEFERRED_QUEUED) => return,
            Err(_) => {
                KernelWideInconsistency::lower_completion_ownership_corruption().bugcheck();
            }
        }
        let irp = envelope.irp.as_ptr();
        let _cancel_was_observed = unsafe {
            // SAFETY: The caller invokes this only after the private IRP was submitted and while
            // CANCEL_CALLING keeps its release authority live.
            ffi::IoCancelIrp(irp)
        };
        match envelope.lifecycle.compare_exchange(
            LOWER_CANCEL_CALLING,
            LOWER_SUBMITTED,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {}
            Err(LOWER_COMPLETED_DURING_CANCEL) => {
                envelope
                    .lifecycle
                    .store(LOWER_DEFERRED_QUEUED, Ordering::Release);
                unsafe {
                    // SAFETY: The completion routine delegated this one publication to the cancel
                    // caller after `IoCancelIrp` returned.
                    envelope.destination.publish(self.envelope);
                }
            }
            Err(_) => {
                KernelWideInconsistency::lower_completion_ownership_corruption().bugcheck();
            }
        }
    }
}

impl<O, R: LowerCompletionRoute<O>> fmt::Debug for PublishedLowerRequest<O, R> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PublishedLowerRequest(..)")
    }
}

#[expect(
    unsafe_code,
    reason = "the published request holds the raw envelope pointer that the reactor lock and lifecycle atomics serialize across threads"
)]
// SAFETY: The reactor lock and envelope lifecycle atomics serialize use of the stable pointer.
unsafe impl<O: Send, R: LowerCompletionRoute<O>> Send for PublishedLowerRequest<O, R> {}

/// Lower-IRP construction failure that preserves the suspended operation.
#[derive(Debug)]
pub struct LowerBuildError<O> {
    /// Driver-domain construction error.
    error: DriverError,
    /// Operation that was never exposed to a lower driver.
    suspended: O,
}

impl<O> LowerBuildError<O> {
    /// Builds an error before any lower resource has observed the suspended operation.
    pub fn from_unsubmitted(error: DriverError, suspended: O) -> Self {
        Self { error, suspended }
    }

    /// Separates the normal error from the still-owned suspended operation.
    pub fn into_parts(self) -> (DriverError, O) {
        (self.error, self.suspended)
    }
}

/// Unsubmitted admission or completion-registration failure retaining the suspended operation.
#[derive(Debug)]
pub struct LowerSubmissionError<O> {
    /// Admission denial or failure to register the completion callback.
    error: DriverError,
    /// Operation that was never submitted to a lower driver.
    suspended: O,
}

impl<O> LowerSubmissionError<O> {
    /// Separates the normal error from the still-owned suspended operation.
    pub fn into_parts(self) -> (DriverError, O) {
        (self.error, self.suspended)
    }
}

/// Classifies native registration failure before the lower driver can observe the request.
/// Completion-registration pool exhaustion is independent from backing-device reliability.
fn completion_registration_error(status: NTSTATUS) -> DriverError {
    match status {
        wdk_sys::STATUS_INSUFFICIENT_RESOURCES => DriverError::InsufficientResources,
        _ => DriverError::Core(ext4_core::Error::DeviceIo),
    }
}

/// A private IRP can refer only to an independently allocated nonpaged image.
/// Moving the command into the envelope never moves the bytes behind these owners.
pub(crate) enum LowerBuffer<'a> {
    /// Empty flush or control.
    Empty,
    /// A complete device-aligned allocation supplied by the core.
    Direct(&'a mut alloc::vec::Vec<u8>),
    /// Device-aligned sector image or control input/output.
    Aligned(&'a mut AlignedTransferBuffer),
}

impl<'a> LowerBuffer<'a> {
    /// The retry owner can clear a failed read only after all native aliases are gone.
    pub(crate) fn into_bytes(self) -> &'a mut [u8] {
        match self {
            Self::Empty => &mut [],
            Self::Direct(bytes) => bytes.as_mut_slice(),
            Self::Aligned(bytes) => bytes.as_mut_slice(),
        }
    }

    /// No reference to the allocation contents survives publication to the lower stack.
    #[cfg(not(test))]
    fn parts(self) -> (*mut c_void, usize) {
        match self {
            Self::Empty => (core::ptr::null_mut(), 0),
            Self::Direct(bytes) => (bytes.as_mut_ptr().cast(), bytes.len()),
            Self::Aligned(bytes) => (bytes.as_void_ptr(), bytes.len()),
        }
    }
}

/// Only the registered command owns the backing allocation. A failed registration
/// returns that same command after freeing any MDL and detaching native aliases.
/// # Safety
/// The returned image must have a stable, nonpaged allocation held exclusively
/// by this command. Moving the command or inspecting submission authority must
/// neither invalidate the allocation nor borrow its bytes before IRP release.
#[expect(
    unsafe_code,
    reason = "the private IRP and its MDL retain the allocation across command moves"
)]
pub(crate) unsafe trait LowerPayload {
    /// Selects the image for this physical operation before publication.
    fn lower_buffer(&mut self) -> LowerBuffer<'_>;
}

/// Physical stack parameters independent of command-owned buffer storage.
#[cfg(not(test))]
#[derive(Debug)]
pub struct LowerIrpTransfer {
    /// Target lower device.
    target: KernelDevice,
    /// Major operation and stack-union interpretation.
    operation: LowerOperation,
    /// Buffer representation required by the target stack.
    method: LowerTransferMethod,
    /// Starting byte offset for transfers, zero for non-range operations.
    offset: ByteOffset,
    /// Urgency the storage stack applies when it orders this request.
    priority: IoPriority,
}

#[cfg(not(test))]
impl LowerIrpTransfer {
    /// Seals the complete lower-stack transfer contract before IRP construction.
    pub const fn new(
        target: KernelDevice,
        operation: LowerOperation,
        method: LowerTransferMethod,
        offset: ByteOffset,
        priority: IoPriority,
    ) -> Self {
        Self {
            target,
            operation,
            method,
            offset,
            priority,
        }
    }
}

/// Fully prepared pre-registration private IRP and stable completion envelope.
#[cfg(not(test))]
pub struct PreparedLowerIrp<O, R: LowerCompletionRoute<O>> {
    /// Infallible accounting projection of this exact private stack's physical transfer.
    physical_io: PhysicalIo,
    /// Driver-owned device whose image owns the registered completion routine.
    completion_owner: KernelDevice,
    /// Target lower storage device.
    target: KernelDevice,
    /// Sole allocation owner; cancellation and completion retain its original raw pointer.
    envelope: NativeAllocation<LowerCompletionEnvelope<O, R>>,
}

#[cfg(not(test))]
impl<O, R: LowerCompletionRoute<O>> fmt::Debug for PreparedLowerIrp<O, R> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PreparedLowerIrp(..)")
    }
}

#[cfg(not(test))]
impl<O: Send + 'static, R: LowerCompletionRoute<O>> PreparedLowerIrp<O, R> {
    /// Prepares the IRP and packs the supplied transfer and rundown lease into its envelope.
    /// # Errors
    ///
    /// On conversion, stack setup or allocation failure, returns the suspended operation in
    /// `LowerBuildError` with its original buffer. The lease and any IRP or MDL are released locally.
    pub fn try_new(
        completion_owner: KernelDevice,
        lower: LowerIrpTransfer,
        mut suspended: O,
        destination: R,
        rundown: CompletionRundownLease,
        reserve: Option<&StorageIrps>,
    ) -> Result<Self, LowerBuildError<O>>
    where
        O: LowerPayload,
    {
        let target = lower.target;
        let (irp, physical_io) = match prepare_private_irp(lower, suspended.lower_buffer(), reserve)
        {
            Ok(prepared) => prepared,
            Err(error) => return Err(LowerBuildError { error, suspended }),
        };
        // On allocation failure boxed_try_map drops the closure (including the
        // IRP and its MDL) before returning the command to the caller.
        let envelope = memory::boxed_try_map(suspended, move |command| {
            LowerCompletionEnvelope::new(irp, command, destination, rundown)
        })
        .map_err(|failure| {
            let (error, suspended) = failure.into_parts();
            LowerBuildError { error, suspended }
        })?;
        Ok(Self {
            physical_io,
            completion_owner,
            target,
            envelope: NativeAllocation::from_box(envelope),
        })
    }

    /// Returns the envelope-head cancellation identity before registration.
    ///
    /// The scheduler may reserve this identity in an unpublished active slot. It must remove the
    /// slot if [`Self::register_and_submit`] returns an error and may expose cancellation only
    /// after that method returns success.
    pub fn cancellation_identity(&self) -> PublishedLowerRequest<O, R> {
        PublishedLowerRequest {
            envelope: self.envelope.address(),
        }
    }

    /// Registers and immediately submits the private IRP.
    /// # Errors
    ///
    /// Admission is checked after private-request allocation and retained through IoCallDriver's return.
    /// Admission or registration failure releases the IRP, MDL and envelope locally and returns the
    /// still-owned operation. No request has reached a lower driver on either failure.
    #[expect(
        unsafe_code,
        reason = "registers the native completion routine with the stable envelope as context and submits the private IRP to the lower driver"
    )]
    pub(crate) fn register_and_submit<P>(
        self,
        authorize: impl FnOnce(&O) -> Result<P, DriverError>,
        observe: impl FnOnce(PhysicalIo),
    ) -> Result<(), LowerSubmissionError<O>> {
        let _submission = match authorize(&self.envelope.get().suspended) {
            Ok(permit) => permit,
            Err(error) => return Err(self.reject_unsubmitted(error)),
        };
        let envelope = self.envelope.address();
        let status = unsafe {
            // SAFETY: The envelope is nonpaged and address-stable, and every callback outcome is
            // requested. Its original allocation pointer remains valid through owner transfers;
            // the context is exactly the envelope head, never an operation field.
            ffi::IoSetCompletionRoutineEx(
                self.completion_owner.as_ptr(),
                self.envelope.get().irp.as_ptr(),
                Some(lower_request_completed::<O, R>),
                envelope.as_ptr().cast::<c_void>(),
                BOOLEAN_TRUE,
                BOOLEAN_TRUE,
                BOOLEAN_TRUE,
            )
        };
        if status < wdk_sys::STATUS_SUCCESS {
            return Err(self.reject_unsubmitted(completion_registration_error(status)));
        }

        observe(self.physical_io);

        let registered = RegisteredLowerRequest {
            target: self.target,
            irp: self.envelope.get().irp.address(),
        };
        // Successful registration requires one unconditional lower call. Inbox
        // removal will reconstitute the Box, even for synchronous completion.
        let _completion_owned_envelope = self.envelope.into_raw();
        registered.call_driver();
        Ok(())
    }

    /// Retires an unsubmitted private IRP while preserving the caller's unique completion owner.
    fn reject_unsubmitted(self, error: DriverError) -> LowerSubmissionError<O> {
        LowerSubmissionError {
            error,
            suspended: LowerCompletionEnvelope::reclaim_unsubmitted(self.envelope),
        }
    }
}

/// Registered request whose only operation is the unconditional lower call.
#[cfg(not(test))]
struct RegisteredLowerRequest {
    /// Lower device receiving the request.
    target: KernelDevice,
    /// Private IRP now owned by its completion envelope.
    irp: NonNull<wdk_sys::IRP>,
}

#[cfg(not(test))]
impl RegisteredLowerRequest {
    /// Calls the lower driver exactly once and never touches IRP/envelope state afterward.
    #[expect(
        unsafe_code,
        reason = "IofCallDriver hands the registered private IRP to the lower stack, which may publish completion before the call returns"
    )]
    fn call_driver(self) {
        unsafe {
            // SAFETY: This registered private IRP has not reached lower storage; its next stack is live.
            ffi::ext4win_account_lower_io(self.irp.as_ptr());
        }
        unsafe {
            // SAFETY: Successful completion registration transferred all lifetime authority to
            // the inbox. Synchronous completion can publish before this call returns.
            let _call_status = ffi::IofCallDriver(self.target.as_ptr(), self.irp.as_ptr());
        }
    }
}

#[cfg(not(test))]
/// Builds the private IRP and optional MDL against the command-owned transfer allocation.
/// # Errors
///
/// Returns an error when the transfer contract is inconsistent, target geometry is invalid, an
/// IRP or MDL cannot be allocated, or an ABI field cannot represent the request.
#[expect(
    unsafe_code,
    reason = "a private IRP and its stack location, buffers and MDL are kernel structures that only raw field writes can initialize before submission"
)]
fn prepare_private_irp(
    lower: LowerIrpTransfer,
    transfer: LowerBuffer<'_>,
    reserve: Option<&StorageIrps>,
) -> DriverResult<(PrivateIrp, PhysicalIo)> {
    let LowerIrpTransfer {
        target,
        operation,
        method: transfer_method,
        offset,
        priority,
    } = lower;
    let (address, length) = transfer.parts();
    let transfer_length =
        wdk_sys::ULONG::try_from(length).map_err(|_| DriverError::InvalidBufferSize)?;
    if operation.transfers_bytes() == (transfer_length == 0)
        || address.is_null() != (transfer_length == 0)
    {
        return Err(DriverError::InvalidBufferSize);
    }
    let starting_offset = LARGE_INTEGER {
        QuadPart: i64::try_from(offset.get()).map_err(|_| DriverError::InvalidParameter)?,
    };
    let major = operation.major_function()?;
    let kernel_mode = wdk_sys::KPROCESSOR_MODE::try_from(wdk_sys::_MODE::KernelMode)
        .map_err(|_| DriverError::InternalInvariantViolation)?;
    let authority = PrivateIrp::acquire(
        target.stack_size().ok_or(DriverError::InvalidParameter)?,
        reserve,
    )?;
    unsafe {
        // SAFETY: The private pre-submit owner initializes this requestor-mode field.
        (*authority.as_ptr()).RequestorMode = kernel_mode;
    }
    unsafe {
        // SAFETY: The private pre-submit owner initializes these request flags.
        (*authority.as_ptr()).Flags = operation.irp_flags();
    }
    // A reserved IRP still carries the previous request's hint, and initializing the flags above
    // must not discard this one.
    let prioritized = unsafe {
        // SAFETY: The private IRP is exclusively owned and has not been submitted.
        ffi::IoSetIoPriorityHint(authority.as_ptr(), priority.as_native())
    };
    if prioritized < wdk_sys::STATUS_SUCCESS {
        return Err(DriverError::InternalInvariantViolation);
    }
    unsafe {
        // SAFETY: No lower stack owns this private IRP's MDL slot before submission.
        (*authority.as_ptr()).MdlAddress = core::ptr::null_mut();
    }
    unsafe {
        // SAFETY: The private pre-submit owner initializes this buffer slot.
        (*authority.as_ptr()).UserBuffer = core::ptr::null_mut();
    }
    let associated = unsafe {
        // SAFETY: The private pre-submit owner initializes only this associated-buffer union.
        &mut (*authority.as_ptr()).AssociatedIrp
    };
    associated.SystemBuffer = core::ptr::null_mut();
    let status = unsafe {
        // SAFETY: The private pre-submit owner exclusively initializes only this status block.
        &mut (*authority.as_ptr()).IoStatus
    };
    status.__bindgen_anon_1.Status = wdk_sys::STATUS_PENDING;
    status.Information = 0;
    let stack = unsafe {
        // SAFETY: Positive target stack depth provides one unused private stack location.
        ffi::IoGetNextIrpStackLocation(authority.as_ptr())
    };
    unsafe {
        // SAFETY: The unused stack slot is exclusively owned before submission.
        core::ptr::write(stack, wdk_sys::IO_STACK_LOCATION::default());
    }
    let stack = unsafe {
        // SAFETY: The initialized stack location remains exclusively owned here.
        &mut *stack
    };
    stack.MajorFunction = major;
    stack.Flags = operation.stack_flags()?;
    stack.FileObject = core::ptr::null_mut();
    match operation {
        LowerOperation::Read | LowerOperation::VerifyRead => {
            let parameters = unsafe {
                // SAFETY: The entire private stack was zero-initialized; this selects the read arm.
                &mut stack.Parameters.Read
            };
            parameters.Length = transfer_length;
            parameters.ByteOffset = starting_offset;
        }
        LowerOperation::Write | LowerOperation::MountWrite => {
            let parameters = unsafe {
                // SAFETY: This exclusive private stack selects the initialized write representation.
                &mut stack.Parameters.Write
            };
            parameters.Length = transfer_length;
            parameters.ByteOffset = starting_offset;
        }
        LowerOperation::Flush => {}
        LowerOperation::Trim
        | LowerOperation::QueryWriteAccess
        | LowerOperation::SnapshotHold
        | LowerOperation::QueryLength => {
            let parameters = unsafe {
                // SAFETY: The zero-initialized private stack selects its device-control arm.
                &mut stack.Parameters.DeviceIoControl
            };
            parameters.OutputBufferLength = if operation == LowerOperation::QueryLength {
                transfer_length
            } else {
                0
            };
            parameters.InputBufferLength = if operation == LowerOperation::Trim {
                transfer_length
            } else {
                0
            };
            parameters.IoControlCode = match operation {
                LowerOperation::Trim => 0x002d_9404, // IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES.
                LowerOperation::SnapshotHold => crate::irp::IOCTL_VOLSNAP_FLUSH_AND_HOLD_WRITES,
                LowerOperation::QueryLength => IOCTL_DISK_GET_LENGTH_INFO,
                _ => 0x0007_0024, // IOCTL_DISK_IS_WRITABLE.
            };
        }
    }
    if operation.transfers_bytes() {
        match if matches!(
            operation,
            LowerOperation::QueryLength | LowerOperation::Trim
        ) {
            LowerTransferMethod::Buffered
        } else {
            transfer_method
        } {
            LowerTransferMethod::Buffered => {
                let associated = unsafe {
                    // SAFETY: This pre-submit owner exclusively publishes its associated buffer.
                    &mut (*authority.as_ptr()).AssociatedIrp
                };
                associated.SystemBuffer = address;
            }
            LowerTransferMethod::Direct => {
                let mdl = unsafe {
                    // SAFETY: The nonpaged transfer will move into a stable envelope before
                    // registration, and the private IRP remains uniquely pre-submit owned.
                    ffi::IoAllocateMdl(address, transfer_length, 0, 0, authority.as_ptr())
                };
                let mdl = NonNull::new(mdl).ok_or(DriverError::InsufficientResources)?;
                unsafe {
                    // SAFETY: The MDL describes driver-owned nonpaged pool.
                    ffi::MmBuildMdlForNonPagedPool(mdl.as_ptr());
                }
            }
            LowerTransferMethod::Neither => {
                unsafe {
                    // SAFETY: This pre-submit owner publishes its retained neither-I/O transfer.
                    (*authority.as_ptr()).UserBuffer = address;
                }
            }
        }
    }
    Ok((authority, PhysicalIo::from_major(major, transfer_length)))
}

#[cfg(not(test))]
/// Detaches all MDLs and buffer aliases before the command releases the transfer.
/// # Safety
///
/// `irp` must be uniquely release-owned; neither a lower stack nor cancellation may still use it.
#[expect(
    unsafe_code,
    reason = "the sole release owner walks and frees the native MDL chain, clears borrowed transfer pointers"
)]
unsafe fn detach_transfer(irp: PIRP) {
    let mut mdl = unsafe {
        // SAFETY: Sole release authority detaches this MDL slot after lower and cancel use ended.
        core::mem::replace(&mut (*irp).MdlAddress, core::ptr::null_mut())
    };
    while let Some(current) = NonNull::new(mdl) {
        let current_ref = unsafe {
            // SAFETY: The MDL remains linked to the uniquely owned private IRP.
            &mut *current.as_ptr()
        };
        let next = current_ref.Next;
        let flags = u32::from(u16::from_ne_bytes(current_ref.MdlFlags.to_ne_bytes()));
        if flags & wdk_sys::MDL_PAGES_LOCKED != 0 {
            unsafe {
                // SAFETY: Only lower-added locked MDLs carry this bit; driver nonpaged MDLs do not.
                ffi::MmUnlockPages(current.as_ptr());
            }
        }
        unsafe {
            // SAFETY: This detached MDL is released once.
            ffi::IoFreeMdl(current.as_ptr());
        }
        mdl = next;
    }
    let associated = unsafe {
        // SAFETY: Sole IRP ownership lets us clear the slot, not free its pointee.
        &mut (*irp).AssociatedIrp
    };
    associated.SystemBuffer = core::ptr::null_mut();
    unsafe {
        // SAFETY: Sole release authority clears this driver-owned user-buffer slot.
        (*irp).UserBuffer = core::ptr::null_mut();
    }
}

#[cfg(not(test))]
/// Captures lower read, write, flush and control results for normal or deferred publication.
/// # Safety
///
/// The I/O Manager must supply the private IRP and exact envelope-head context registered by
/// `PreparedLowerIrp`.
#[expect(
    unsafe_code,
    reason = "the I/O Manager invokes this completion routine with a raw IRP and the envelope context registered for it"
)]
unsafe extern "C" fn lower_request_completed<O: Send + 'static, R: LowerCompletionRoute<O>>(
    _device: wdk_sys::PDEVICE_OBJECT,
    irp: PIRP,
    context: *mut c_void,
) -> NTSTATUS {
    let Some(envelope_address) = NonNull::new(context.cast::<LowerCompletionEnvelope<O, R>>())
    else {
        return STATUS_MORE_PROCESSING_REQUIRED;
    };
    let envelope = unsafe {
        // SAFETY: Registration supplied the live envelope head as its sole context.
        envelope_address.as_ref()
    };
    let Some(irp_address) = NonNull::new(irp) else {
        KernelWideInconsistency::lower_completion_ownership_corruption().bugcheck();
    };
    if envelope.irp.as_ptr() != irp {
        KernelWideInconsistency::lower_completion_ownership_corruption().bugcheck();
    }
    let status_block = unsafe {
        // SAFETY: The retained lower IRP's terminal status block is stable during this callback;
        // concurrent IoCancelIrp accesses only fields outside this narrow borrow.
        &(*irp_address.as_ptr()).IoStatus
    };
    let status = unsafe {
        // SAFETY: NTSTATUS is the active terminal IoStatus union arm.
        status_block.__bindgen_anon_1.Status
    };
    let information = match usize::try_from(status_block.Information) {
        Ok(information) => information,
        Err(_) => usize::MAX,
    };
    envelope.status.store(status, Ordering::Relaxed);
    envelope.information.store(information, Ordering::Relaxed);
    match claim_lower_completion(&envelope.lifecycle) {
        Some(LowerCompletionClaim::PublishNow) => {
            unsafe {
                // SAFETY: Completion won publication. The consumer detaches the
                // cancel identity before taking the still-owned private stack.
                envelope.destination.publish(envelope_address);
            }
        }
        Some(LowerCompletionClaim::DeferToCancel) => {}
        None => {
            KernelWideInconsistency::lower_completion_ownership_corruption().bugcheck();
        }
    }
    STATUS_MORE_PROCESSING_REQUIRED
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
    use alloc::boxed::Box;
    use core::ptr::NonNull;
    use core::sync::atomic::Ordering;

    use crate::kernel::status::DriverError;
    use crate::memory;

    use super::{
        AlignedTransferBuffer, CompletionDuringCancelClaim, CompletionRundown,
        IOCTL_DISK_GET_LENGTH_INFO, LOWER_CANCEL_CALLING, LOWER_COMPLETED_DURING_CANCEL,
        LOWER_COMPLETED_QUEUED, LOWER_DEFERRED_QUEUED, LOWER_SUBMITTED, LowerBuildError,
        LowerCompletionClaim, LowerCompletionEnvelope, LowerCompletionRoute, LowerOperation,
        LowerSubmissionError, LowerTransferMethod, PublishedLowerRequest,
        STATUS_MORE_PROCESSING_REQUIRED, claim_completion_during_cancel, claim_lower_completion,
        completion_registration_error,
    };

    /// Concrete test route proving completion publication needs no function pointer.
    #[derive(Clone, Copy)]
    struct TestCompletionRoute {
        /// Address-stable synchronous inbox.
        inbox: NonNull<Option<NonNull<TestEnvelope>>>,
    }

    /// Exact envelope type accepted by the synchronous test route.
    type TestEnvelope = LowerCompletionEnvelope<(u64, AlignedTransferBuffer), TestCompletionRoute>;

    #[expect(
        unsafe_code,
        reason = "the test route holds a raw pointer to a stack-local inbox, which the synchronous test never shares across threads"
    )]
    // SAFETY: Tests publish synchronously while the stack-local inbox remains live.
    unsafe impl Send for TestCompletionRoute {}
    #[expect(
        unsafe_code,
        reason = "the test route's raw inbox pointer is never accessed concurrently by the synchronous test"
    )]
    // SAFETY: Tests never access the inbox concurrently.
    unsafe impl Sync for TestCompletionRoute {}

    #[expect(
        unsafe_code,
        reason = "the test route implements the unsafe publication contract by writing into a live stack-local inbox"
    )]
    // SAFETY: Publication writes exactly one matching envelope into a live synchronous inbox.
    unsafe impl LowerCompletionRoute<(u64, AlignedTransferBuffer)> for TestCompletionRoute {
        #[expect(
            unsafe_code,
            reason = "publication receives the raw envelope pointer handed over by the completion contract"
        )]
        unsafe fn publish(self, envelope: NonNull<TestEnvelope>) {
            let inbox = unsafe {
                // SAFETY: Each test keeps the uniquely writable inbox live through publication.
                &mut *self.inbox.as_ptr()
            };
            *inbox = Some(envelope);
        }
    }

    #[test]
    fn lower_operations_have_exact_transfer_contracts() {
        assert!(LowerOperation::Trim.transfers_bytes());
        assert_eq!(
            LowerOperation::Trim.major_function(),
            u8::try_from(wdk_sys::IRP_MJ_DEVICE_CONTROL).map_err(|_| DriverError::InvalidParameter)
        );
        assert!(LowerOperation::Read.transfers_bytes());
        assert!(LowerOperation::VerifyRead.transfers_bytes());
        let verify_override = u8::try_from(wdk_sys::SL_OVERRIDE_VERIFY_VOLUME)
            .map_err(|_| DriverError::InvalidParameter);
        for operation in [
            LowerOperation::VerifyRead,
            LowerOperation::MountWrite,
            LowerOperation::QueryLength,
            LowerOperation::QueryWriteAccess,
        ] {
            assert_eq!(operation.stack_flags(), verify_override);
        }
        for operation in [
            LowerOperation::Read,
            LowerOperation::Write,
            LowerOperation::SnapshotHold,
            LowerOperation::Trim,
        ] {
            assert_eq!(operation.stack_flags(), Ok(0));
        }
        assert_eq!(
            LowerOperation::VerifyRead.major_function(),
            LowerOperation::Read.major_function()
        );
        assert!(LowerOperation::Write.transfers_bytes());
        assert!(!LowerOperation::Flush.transfers_bytes());
        assert!(LowerOperation::QueryLength.transfers_bytes());
        assert!(!LowerOperation::QueryWriteAccess.transfers_bytes());
        assert!(!LowerOperation::SnapshotHold.transfers_bytes());
        assert_eq!(LowerOperation::SnapshotHold.major_function(), Ok(0x0e));
        assert_eq!(
            LowerOperation::QueryWriteAccess.major_function(),
            LowerOperation::QueryLength.major_function()
        );
        assert_ne!(
            LowerOperation::Read.major_function(),
            LowerOperation::Write.major_function()
        );
        assert_eq!(
            LowerOperation::Read.irp_flags(),
            wdk_sys::IRP_READ_OPERATION
        );
        assert_eq!(
            LowerOperation::Write.irp_flags(),
            wdk_sys::IRP_WRITE_OPERATION
        );
        assert_eq!(LowerOperation::Flush.irp_flags(), 0);
        assert_eq!(IOCTL_DISK_GET_LENGTH_INFO, 0x0007_405C);
        assert_eq!(
            STATUS_MORE_PROCESSING_REQUIRED,
            i32::from_ne_bytes(0xC000_0016_u32.to_ne_bytes())
        );
        let lifecycle = [
            LOWER_SUBMITTED,
            LOWER_CANCEL_CALLING,
            LOWER_COMPLETED_QUEUED,
            LOWER_COMPLETED_DURING_CANCEL,
            LOWER_DEFERRED_QUEUED,
        ];
        for (index, state) in lifecycle.iter().enumerate() {
            assert!(lifecycle.iter().skip(index + 1).all(|other| other != state));
        }
    }

    #[test]
    fn completion_retries_when_cancel_returns_before_deferred_handoff() {
        let lifecycle = core::sync::atomic::AtomicU8::new(LOWER_CANCEL_CALLING);

        assert_eq!(
            lifecycle.compare_exchange(
                LOWER_CANCEL_CALLING,
                LOWER_SUBMITTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            ),
            Ok(LOWER_CANCEL_CALLING)
        );
        assert_eq!(
            claim_completion_during_cancel(&lifecycle),
            CompletionDuringCancelClaim::RetrySubmitted
        );
        assert_eq!(
            claim_lower_completion(&lifecycle),
            Some(LowerCompletionClaim::PublishNow)
        );
        assert_eq!(lifecycle.load(Ordering::Acquire), LOWER_COMPLETED_QUEUED);
    }

    #[test]
    fn transfer_method_rejects_conflicting_device_flags() {
        assert_eq!(
            LowerTransferMethod::from_device_flags(0),
            Ok(LowerTransferMethod::Neither)
        );
        assert_eq!(
            LowerTransferMethod::from_device_flags(wdk_sys::DO_DIRECT_IO),
            Ok(LowerTransferMethod::Direct)
        );
        assert!(
            LowerTransferMethod::from_device_flags(wdk_sys::DO_DIRECT_IO | wdk_sys::DO_BUFFERED_IO)
                .is_err()
        );
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the test closes native rundown protection directly to observe acquisition after teardown"
    )]
    fn completion_rundown_rejects_post_teardown_acquisition() {
        let Ok(rundown) = CompletionRundown::try_new() else {
            return;
        };
        let Ok(Some(lease)) = rundown.acquire() else {
            return;
        };
        drop(lease);
        unsafe {
            // SAFETY: No acquired lease remains in this isolated test gate.
            rundown.close_and_wait();
        }
        assert!(matches!(rundown.acquire(), Ok(None)));
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the isolated gate is closed concurrently while both lease owners remain tracked"
    )]
    fn rundown_waits_for_publisher_after_envelope_release() {
        let Ok(rundown) = CompletionRundown::try_new() else {
            return;
        };
        let Ok(Some(envelope)) = rundown.acquire() else {
            return;
        };
        let Ok(Some(publication)) = rundown.acquire() else {
            return;
        };
        let finished = core::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                unsafe {
                    // SAFETY: This test closes a standalone gate; the publisher needs no actor
                    // work to release its retained lease.
                    rundown.close_and_wait();
                }
                finished.store(true, Ordering::Release);
            });
            drop(envelope);
            while rundown.owner.get().state.load(Ordering::Acquire) & super::TEST_RUNDOWN_CLOSED
                == 0
            {
                std::thread::yield_now();
            }
            let finished_before_publication = finished.load(Ordering::Acquire);
            drop(publication);
            assert!(waiter.join().is_ok());
            assert!(!finished_before_publication);
            assert!(finished.load(Ordering::Acquire));
        });
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the test reproduces the completion routine's raw envelope publication and reclaim against a local inbox"
    )]
    fn completion_route_transfers_owned_payload_once() -> Result<(), DriverError> {
        let rundown = CompletionRundown::try_new()?;
        let lease = rundown
            .acquire()?
            .ok_or(DriverError::InternalInvariantViolation)?;
        let transfer = AlignedTransferBuffer::try_zeroed(16, 16)?;
        let reserve = super::StorageIrps::default();
        let irp = super::PrivateIrp::acquire(2, Some(&reserve))?;
        let original = irp.address();
        assert!(!transfer.as_void_ptr().is_null());
        let mut inbox: Option<NonNull<TestEnvelope>> = None;
        let destination = TestCompletionRoute {
            inbox: NonNull::from(&mut inbox),
        };
        let envelope = memory::boxed_try_with(move || {
            Ok(LowerCompletionEnvelope::new(
                irp,
                (0x5A_u64, transfer),
                destination,
                lease,
            ))
        })?;
        let envelope = super::NativeAllocation::from_box(envelope);
        let address = envelope.address();
        envelope
            .get()
            .status
            .store(wdk_sys::STATUS_SUCCESS, Ordering::Relaxed);
        envelope.get().information.store(16, Ordering::Relaxed);
        envelope
            .get()
            .lifecycle
            .store(LOWER_COMPLETED_QUEUED, Ordering::Release);
        let completion_owned = envelope.into_raw();
        unsafe {
            // SAFETY: This publishes the one live envelope to the type-matched local inbox.
            destination.publish(completion_owned);
        }
        let published = inbox
            .take()
            .ok_or(DriverError::InternalInvariantViolation)?;
        let cancellation = PublishedLowerRequest {
            envelope: published,
        };
        assert!(cancellation.identifies(address));

        let reclaimed = unsafe {
            // SAFETY: Publication transferred the sole allocation owner; the local inbox removed
            // this completed envelope exactly once and no cancellation access remains.
            Box::from_raw(published.as_ptr())
        };
        assert!(reserve.take(2).is_none());
        let completed = reclaimed.retire(Some(&reserve));
        let reused = super::PrivateIrp::acquire(2, Some(&reserve))?;
        assert_eq!(reused.address(), original);
        assert!(reserve.take(2).is_none());
        assert_eq!(completed.suspended.0, 0x5A);
        assert_eq!(completed.suspended.1.len(), 16);
        assert_eq!(completed.status, wdk_sys::STATUS_SUCCESS);
        assert_eq!(completed.information, 16);
        unsafe {
            // SAFETY: Reclaim released the envelope's sole lease.
            rundown.close_and_wait();
        }
        Ok(())
    }

    #[test]
    fn storage_reserve_bounds_idle_depth_matched_stacks() -> Result<(), DriverError> {
        let reserve = super::StorageIrps::default();
        let mut stacks = crate::memory::DriverVec::new();
        for _ in 0..=ext4_core::MAX_GROUP_TRANSFERS {
            stacks
                .try_push_owned(super::PrivateIrp::acquire(3, Some(&reserve))?)
                .map_err(|error| error.into_parts().0)?;
        }
        while let Some(stack) = stacks.pop() {
            stack.recycle(&reserve);
        }
        for _ in 0..ext4_core::MAX_GROUP_TRANSFERS {
            let stack = reserve
                .take(3)
                .ok_or(DriverError::InternalInvariantViolation)?;
            assert!(
                stacks
                    .iter()
                    .all(|held: &super::PrivateIrp| held.address() != stack.address())
            );
            stacks
                .try_push_owned(stack)
                .map_err(|error| error.into_parts().0)?;
        }
        assert!(reserve.take(3).is_none());
        let a = stacks
            .pop()
            .ok_or(DriverError::InternalInvariantViolation)?;
        a.recycle(&reserve);
        assert!(matches!(
            super::PrivateIrp::acquire(0, Some(&reserve)),
            Err(DriverError::InvalidParameter)
        ));
        assert!(reserve.take(4).is_none());
        assert!(reserve.take(3).is_none());
        Ok(())
    }

    #[test]
    fn failed_or_cancel_deferred_completions_retire_without_reuse() -> Result<(), DriverError> {
        let rundown = CompletionRundown::try_new()?;
        let reserve = super::StorageIrps::default();
        for (phase, status) in [
            (LOWER_COMPLETED_QUEUED, wdk_sys::STATUS_IO_DEVICE_ERROR),
            (LOWER_DEFERRED_QUEUED, wdk_sys::STATUS_SUCCESS),
        ] {
            let mut inbox = None;
            let envelope = LowerCompletionEnvelope::new(
                super::PrivateIrp::acquire(2, Some(&reserve))?,
                (19_u64, AlignedTransferBuffer::try_zeroed(16, 16)?),
                TestCompletionRoute {
                    inbox: NonNull::from(&mut inbox),
                },
                rundown
                    .acquire()?
                    .ok_or(DriverError::InternalInvariantViolation)?,
            );
            envelope.status.store(status, Ordering::Relaxed);
            envelope.lifecycle.store(phase, Ordering::Release);
            let completed = envelope.retire(Some(&reserve));
            assert_eq!((completed.suspended.0, completed.status), (19, status));
            assert!(reserve.take(2).is_none());
        }
        Ok(())
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the test reclaims unsubmitted envelopes through the raw lease path to observe ownership preservation"
    )]
    fn unsubmitted_failures_preserve_operation_ownership() -> Result<(), DriverError> {
        let rundown = CompletionRundown::try_new()?;
        let lease = rundown
            .acquire()?
            .ok_or(DriverError::InternalInvariantViolation)?;
        let transfer = AlignedTransferBuffer::try_zeroed(0, 1)?;
        assert!(transfer.as_void_ptr().is_null());
        let mut inbox: Option<NonNull<TestEnvelope>> = None;
        let destination = TestCompletionRoute {
            inbox: NonNull::from(&mut inbox),
        };
        let envelope = memory::boxed_try_with(move || {
            Ok(LowerCompletionEnvelope::new(
                super::PrivateIrp::acquire(2, None)?,
                (41_u64, transfer),
                destination,
                lease,
            ))
        })?;
        let registration = LowerSubmissionError {
            error: completion_registration_error(wdk_sys::STATUS_INSUFFICIENT_RESOURCES),
            suspended: LowerCompletionEnvelope::reclaim_unsubmitted(
                super::NativeAllocation::from_box(envelope),
            ),
        };
        let (error, suspended) = registration.into_parts();
        assert_eq!(
            (error, suspended.0),
            (DriverError::InsufficientResources, 41)
        );
        assert!(suspended.1.is_empty());
        assert_eq!(error.ntstatus(), wdk_sys::STATUS_INSUFFICIENT_RESOURCES);
        assert!(inbox.is_none());

        let build = LowerBuildError::from_unsubmitted(DriverError::InvalidParameter, 42_u64);
        assert_eq!(build.into_parts(), (DriverError::InvalidParameter, 42));
        unsafe {
            // SAFETY: Reclaim released the envelope's sole lease.
            rundown.close_and_wait();
        }
        Ok(())
    }
}
