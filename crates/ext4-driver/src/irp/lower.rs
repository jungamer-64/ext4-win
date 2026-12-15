//! Driver-created lower IRPs with completion-owned lifetime and no future/waker state.

use ext4_shared::{Shared, SharedSlot};

use alloc::alloc::{alloc_zeroed, dealloc};
use alloc::boxed::Box;
use core::alloc::Layout;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::fmt;
use core::mem::ManuallyDrop;
#[cfg(not(test))]
use core::mem::MaybeUninit;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicUsize, Ordering};

#[cfg(not(test))]
use ext4_core::ByteOffset;
use wdk_sys::{IRP_MJ_DEVICE_CONTROL, IRP_MJ_FLUSH_BUFFERS, IRP_MJ_READ, IRP_MJ_WRITE, NTSTATUS};
#[cfg(not(test))]
use wdk_sys::{LARGE_INTEGER, PIRP};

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
/// The cancel caller owns the IRP across `IoCancelIrp`; completion must defer release.
const LOWER_CANCEL_CALLING: u8 = 1;
/// Completion has claimed the right to release the IRP and publish the envelope.
const LOWER_COMPLETED_QUEUED: u8 = 2;
/// Completion handed publication to the cancel caller; inbox reclaim must release the IRP.
const LOWER_COMPLETED_DURING_CANCEL: u8 = 3;
/// After `IoCancelIrp` returned, the cancel caller committed to deferred publication.
const LOWER_DEFERRED_QUEUED: u8 = 4;

/// Publication owner selected by the lower completion/cancel state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LowerCompletionClaim {
    /// Completion owns immediate private-IRP release and inbox publication.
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

/// Sole release authority for one ext4win-created private lower IRP and its attached MDLs.
#[cfg(not(test))]
struct LowerIrpReleaseAuthority {
    /// Live private IRP released exactly once by this value's destructor.
    irp: NonNull<wdk_sys::IRP>,
}

#[cfg(not(test))]
impl LowerIrpReleaseAuthority {
    /// Takes pre-submit release ownership of a freshly allocated private IRP.
    const fn new(irp: NonNull<wdk_sys::IRP>) -> Self {
        Self { irp }
    }

    /// Raw IRP address for registration, submission, or a serialized cancel call.
    const fn as_ptr(&self) -> PIRP {
        self.irp.as_ptr()
    }
}

#[cfg(not(test))]
impl Drop for LowerIrpReleaseAuthority {
    #[expect(
        unsafe_code,
        reason = "the unique release authority frees the private IRP through the native release path once lower ownership has ended"
    )]
    fn drop(&mut self) {
        unsafe {
            // SAFETY: This value is the unique release authority and lower ownership has ended.
            release_private_irp(self.irp.as_ptr());
        }
    }
}

/// Nonpaged, address-stable context passed as the sole lower completion context.
#[repr(C)]
pub struct LowerCompletionEnvelope<O, R: LowerCompletionRoute<O>> {
    /// Intrusive completion-inbox node. The envelope address is also this first field's address.
    node: UnsafeCell<wdk_sys::LIST_ENTRY>,
    /// Suspended scheduler operation; no raw pointer into it is ever created.
    suspended: ManuallyDrop<O>,
    /// Stable lower transfer buffer/MDL backing storage.
    transfer: ManuallyDrop<AlignedTransferBuffer>,
    /// Reactor destination retained by value.
    destination: R,
    /// Ext4win rundown lease independent of `IoSetCompletionRoutineEx` image protection.
    rundown: ManuallyDrop<CompletionRundownLease>,
    /// Completion-owned private-IRP release authority installed only after registration succeeds.
    #[cfg(not(test))]
    release_authority: UnsafeCell<MaybeUninit<LowerIrpReleaseAuthority>>,
    /// Publication bit for the release-authority slot.
    release_authority_ready: AtomicBool,
    /// Cancel/completion/release protocol.
    lifecycle: AtomicU8,
    /// Terminal lower NTSTATUS staged before inbox publication.
    status: AtomicI32,
    /// Terminal lower information byte count staged before inbox publication.
    information: AtomicUsize,
    /// Ensures payload destructors run once whether registration fails or completion is reclaimed.
    payload_taken: bool,
}

impl<O, R: LowerCompletionRoute<O>> LowerCompletionEnvelope<O, R> {
    /// Packs the operation, buffer and lease; IRP authority awaits successful registration.
    fn new(
        suspended: O,
        transfer: AlignedTransferBuffer,
        destination: R,
        rundown: CompletionRundownLease,
    ) -> Self {
        Self {
            node: UnsafeCell::new(wdk_sys::LIST_ENTRY::default()),
            suspended: ManuallyDrop::new(suspended),
            transfer: ManuallyDrop::new(transfer),
            destination,
            rundown: ManuallyDrop::new(rundown),
            #[cfg(not(test))]
            release_authority: UnsafeCell::new(MaybeUninit::uninit()),
            release_authority_ready: AtomicBool::new(false),
            lifecycle: AtomicU8::new(LOWER_SUBMITTED),
            status: AtomicI32::new(wdk_sys::STATUS_PENDING),
            information: AtomicUsize::new(0),
            payload_taken: false,
        }
    }

    /// Projects the first-field inbox node without narrowing allocation provenance to that field.
    pub const fn node_ptr(envelope: NonNull<Self>) -> *mut wdk_sys::LIST_ENTRY {
        envelope.as_ptr().cast()
    }

    /// Recovers the envelope from its first-field intrusive node.
    /// # Safety
    ///
    /// `node` must be the node of a live `LowerCompletionEnvelope<O, R>` allocated by this module
    /// and retain access to its complete allocation, as established by [`Self::node_ptr`].
    #[expect(
        unsafe_code,
        reason = "the completion inbox is intrusive, so the envelope is recovered from its embedded LIST_ENTRY head by pointer conversion"
    )]
    pub unsafe fn from_node(node: NonNull<wdk_sys::LIST_ENTRY>) -> NonNull<Self> {
        node.cast()
    }

    /// Installs completion-side IRP release authority after successful registration.
    /// # Safety
    ///
    /// The slot must be uninitialized, completion registration must have succeeded, and the
    /// caller must proceed directly to `IoCallDriver` without exposing the envelope elsewhere.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the release-authority slot is written before IoCallDriver and read by the native completion routine, so it lives outside Rust borrowing"
    )]
    unsafe fn install_release_authority(&self, authority: LowerIrpReleaseAuthority) {
        unsafe {
            // SAFETY: Registration success is the sole writer and completion cannot run before
            // the immediately following `IoCallDriver`.
            (*self.release_authority.get()).write(authority);
        }
        self.release_authority_ready.store(true, Ordering::Release);
    }

    /// Borrows the IRP address before cancellation or deferred release.
    /// # Safety
    ///
    /// Only the cancel caller in `LOWER_CANCEL_CALLING` or the unique inbox owner reclaiming
    /// `LOWER_DEFERRED_QUEUED` may borrow the slot. The former must keep release excluded through
    /// `IoCancelIrp`; the latter must have excluded cancellation before taking release authority.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the ready bit proves initialization, but the cancel or deferred-reclaim owner must also exclude concurrent extraction"
    )]
    unsafe fn irp_for_cancel(&self) -> PIRP {
        if !self.release_authority_ready.load(Ordering::Acquire) {
            KernelWideInconsistency::lower_completion_ownership_corruption().bugcheck();
        }
        let authority_slot = unsafe {
            // SAFETY: The cancel or deferred-reclaim owner keeps the envelope live.
            &*self.release_authority.get()
        };
        let authority = unsafe {
            // SAFETY: The bit publishes the value; lifecycle ownership excludes removal.
            authority_slot.assume_init_ref()
        };
        authority.as_ptr()
    }

    /// Consumes and drops completion-side IRP release authority.
    /// # Safety
    ///
    /// Lower completion must uniquely own release for `completed_irp`, or deferred reclaim must
    /// own the lifecycle state published after the cancel caller returned.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "normal completion or deferred reclaim must own release before swapping the ready bit and taking the initialized authority"
    )]
    unsafe fn release_private_irp(&self, completed_irp: PIRP) {
        if !self.release_authority_ready.swap(false, Ordering::AcqRel) {
            KernelWideInconsistency::lower_completion_ownership_corruption().bugcheck();
        }
        let authority_slot = unsafe {
            // SAFETY: The envelope remains live while the successful swap grants unique access.
            &*self.release_authority.get()
        };
        let authority = unsafe {
            // SAFETY: The successful ready-bit swap grants unique extraction of this initialized
            // authority slot.
            authority_slot.assume_init_read()
        };
        if authority.as_ptr() != completed_irp {
            KernelWideInconsistency::lower_completion_ownership_corruption().bugcheck();
        }
        drop(authority);
    }

    /// Recovers the operation and buffer at `PASSIVE_LEVEL`, releasing any deferred IRP first.
    /// # Safety
    ///
    /// The caller must have removed this exact envelope once from its completion inbox and must
    /// exclude every cancellation caller.
    #[expect(
        unsafe_code,
        reason = "unique inbox removal permits taking the ManuallyDrop payload and dropping its lease; only a deferred IRP still needs release"
    )]
    pub unsafe fn reclaim(mut envelope: Box<Self>) -> CompletedLowerIrp<O> {
        let lifecycle = envelope.lifecycle.load(Ordering::Acquire);
        if lifecycle == LOWER_DEFERRED_QUEUED {
            #[cfg(not(test))]
            {
                let irp = unsafe {
                    // SAFETY: Deferred publication occurs only after `IoCancelIrp` returned.
                    envelope.irp_for_cancel()
                };
                unsafe {
                    // SAFETY: Inbox reclaim now uniquely owns the deferred release authority.
                    envelope.release_private_irp(irp);
                }
            }
        } else if lifecycle != LOWER_COMPLETED_QUEUED {
            KernelWideInconsistency::lower_completion_ownership_corruption().bugcheck();
        }
        let status = envelope.status.load(Ordering::Relaxed);
        let information = envelope.information.load(Ordering::Relaxed);
        let suspended = unsafe {
            // SAFETY: Inbox ownership is unique and callback code never touches this field.
            ManuallyDrop::take(&mut envelope.suspended)
        };
        let transfer = unsafe {
            // SAFETY: Normal or deferred release has ended all lower use of this buffer.
            ManuallyDrop::take(&mut envelope.transfer)
        };
        unsafe {
            // SAFETY: This unique reclaim consumes the envelope's sole rundown lease.
            ManuallyDrop::drop(&mut envelope.rundown);
        }
        envelope.payload_taken = true;
        drop(envelope);
        CompletedLowerIrp {
            suspended,
            transfer,
            status,
            information,
        }
    }

    /// Returns the operation and drops its buffer and lease after admission or registration failed.
    #[expect(
        unsafe_code,
        reason = "without successful registration the raw allocation is still ours to rebox and its ManuallyDrop payload has not been taken"
    )]
    fn reclaim_unsubmitted(envelope: NativeAllocation<Self>) -> O {
        let mut envelope = unsafe {
            // SAFETY: Neither rejection path leaves a registered completion callback.
            // Consuming its owner restores the sole matching Box destruction authority.
            Box::from_raw(envelope.into_raw().as_ptr())
        };
        let suspended = unsafe {
            // SAFETY: No callback or lower driver acquired the suspended operation.
            ManuallyDrop::take(&mut envelope.suspended)
        };
        unsafe {
            // SAFETY: The transfer never reached a lower stack and remains locally owned.
            ManuallyDrop::drop(&mut envelope.transfer);
        }
        unsafe {
            // SAFETY: Admission or registration failed before any transfer of this lease.
            ManuallyDrop::drop(&mut envelope.rundown);
        }
        envelope.payload_taken = true;
        drop(envelope);
        suspended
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

impl<O, R: LowerCompletionRoute<O>> Drop for LowerCompletionEnvelope<O, R> {
    #[expect(
        unsafe_code,
        reason = "the ready bit guards the optional IRP authority; payload_taken separately guards the operation, transfer and lease"
    )]
    fn drop(&mut self) {
        #[cfg(not(test))]
        if self.release_authority_ready.swap(false, Ordering::AcqRel) {
            let authority_slot = unsafe {
                // SAFETY: Unique envelope drop owns the unpublished authority slot.
                &*self.release_authority.get()
            };
            let authority = unsafe {
                // SAFETY: The ready bit proves this uniquely owned slot is initialized.
                authority_slot.assume_init_read()
            };
            drop(authority);
        }
        if !self.payload_taken {
            unsafe {
                // SAFETY: No extraction occurred, so suspended remains initialized.
                ManuallyDrop::drop(&mut self.suspended);
            }
            unsafe {
                // SAFETY: No extraction occurred, so transfer remains initialized.
                ManuallyDrop::drop(&mut self.transfer);
            }
            unsafe {
                // SAFETY: No extraction occurred, so rundown remains initialized.
                ManuallyDrop::drop(&mut self.rundown);
            }
        }
    }
}

#[expect(
    unsafe_code,
    reason = "the envelope is reached by the native completion routine through raw pointers, so moving its payload between reactor threads needs an explicit Send assertion"
)]
// SAFETY: `O` moves only between the reactor and envelope; callbacks never access it.
unsafe impl<O: Send, R: LowerCompletionRoute<O>> Send for LowerCompletionEnvelope<O, R> {}
#[expect(
    unsafe_code,
    reason = "the completion routine and the reactor share the envelope through raw pointers; atomics and inbox ownership serialize its fields"
)]
// SAFETY: Callback-visible fields are atomic or callback-exclusive; payload fields are not read
// until completion inbox ownership is acquired.
unsafe impl<O: Send, R: LowerCompletionRoute<O>> Sync for LowerCompletionEnvelope<O, R> {}

/// Reactor-owned values recovered after lower completion and private-IRP release.
#[derive(Debug)]
pub struct CompletedLowerIrp<O> {
    /// Suspended operation resumed by the concrete completion event.
    pub suspended: O,
    /// Transfer buffer no longer visible to any lower stack.
    pub transfer: AlignedTransferBuffer,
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
        let irp = unsafe {
            // SAFETY: CANCEL_CALLING prevents completion from releasing the IRP during this call.
            envelope.irp_for_cancel()
        };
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

/// Envelope payload retained intact until every fallible IRP construction step succeeds.
#[cfg(not(test))]
struct UnregisteredEnvelope<O, R: LowerCompletionRoute<O>> {
    /// Suspended scheduler operation.
    suspended: O,
    /// Stable lower transfer allocation.
    transfer: AlignedTransferBuffer,
    /// Completion destination.
    destination: R,
    /// Completion rundown lease.
    rundown: CompletionRundownLease,
}

/// One concrete lower-stack transfer contract with its owned stable buffer.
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
    /// Stable nonpaged bytes retained through lower completion.
    transfer: AlignedTransferBuffer,
}

#[cfg(not(test))]
impl LowerIrpTransfer {
    /// Seals the complete lower-stack transfer contract before IRP construction.
    pub const fn new(
        target: KernelDevice,
        operation: LowerOperation,
        method: LowerTransferMethod,
        offset: ByteOffset,
        transfer: AlignedTransferBuffer,
    ) -> Self {
        Self {
            target,
            operation,
            method,
            offset,
            transfer,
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
    /// Pre-submit IRP release authority.
    irp: LowerIrpReleaseAuthority,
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
    /// `LowerBuildError`. The transfer, lease and any private IRP or MDL are released locally.
    pub fn try_new(
        completion_owner: KernelDevice,
        lower: LowerIrpTransfer,
        suspended: O,
        destination: R,
        rundown: CompletionRundownLease,
    ) -> Result<Self, LowerBuildError<O>> {
        let LowerIrpTransfer {
            target,
            operation,
            method,
            offset,
            transfer,
        } = lower;
        let source = UnregisteredEnvelope {
            suspended,
            transfer,
            destination,
            rundown,
        };
        let transfer_length = match wdk_sys::ULONG::try_from(source.transfer.len()) {
            Ok(length) => length,
            Err(_) => {
                return Err(LowerBuildError {
                    error: DriverError::InvalidBufferSize,
                    suspended: source.suspended,
                });
            }
        };
        let (authority, physical_io) = match prepare_private_irp(
            target,
            operation,
            method,
            offset,
            &source.transfer,
            transfer_length,
        ) {
            Ok(authority) => authority,
            Err(error) => {
                return Err(LowerBuildError {
                    error,
                    suspended: source.suspended,
                });
            }
        };
        let envelope = match memory::boxed_try_map(source, |source| {
            LowerCompletionEnvelope::new(
                source.suspended,
                source.transfer,
                source.destination,
                source.rundown,
            )
        }) {
            Ok(envelope) => envelope,
            Err(error) => {
                let (error, source) = error.into_parts();
                return Err(LowerBuildError {
                    error,
                    suspended: source.suspended,
                });
            }
        };
        Ok(Self {
            physical_io,
            completion_owner,
            target,
            irp: authority,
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
                self.irp.as_ptr(),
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

        // From this point the release authority moves irreversibly into the completion envelope.
        // This infallible move is followed immediately by the sole legal action: IoCallDriver.
        let registered = unsafe {
            // SAFETY: Registration succeeded and completion cannot run until IoCallDriver below.
            self.into_registered()
        };
        registered.call_driver();
        Ok(())
    }

    /// Retires an unsubmitted private IRP while preserving the caller's unique completion owner.
    fn reject_unsubmitted(self, error: DriverError) -> LowerSubmissionError<O> {
        let Self {
            physical_io: _,
            completion_owner: _,
            target: _,
            irp,
            envelope,
        } = self;
        drop(irp);
        LowerSubmissionError {
            error,
            suspended: LowerCompletionEnvelope::reclaim_unsubmitted(envelope),
        }
    }

    /// Irreversibly transfers envelope and IRP release ownership to completion.
    /// # Safety
    ///
    /// Completion registration must have succeeded for this envelope; the caller must invoke
    /// the returned request immediately and exactly once.
    #[expect(
        unsafe_code,
        reason = "consuming the registration hands lifetime authority to the native completion routine, so the caller must submit with no intervening work"
    )]
    unsafe fn into_registered(self) -> RegisteredLowerRequest {
        let Self {
            physical_io: _,
            completion_owner: _,
            target,
            irp,
            envelope,
        } = self;
        let irp_address = irp.irp;
        unsafe {
            // SAFETY: Registration succeeded and the caller submits without intervening work.
            envelope.get().install_release_authority(irp);
        }
        let raw_envelope = envelope.into_raw();
        let _completion_owned_envelope = raw_envelope;
        RegisteredLowerRequest {
            target,
            irp: irp_address,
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
        reason = "IofCallDriver hands the registered private IRP to the lower stack, which may complete and free it before the call returns"
    )]
    fn call_driver(self) {
        unsafe {
            // SAFETY: This registered private IRP has not reached lower storage; its next stack is live.
            ffi::ext4win_account_lower_io(self.irp.as_ptr());
        }
        unsafe {
            // SAFETY: Successful completion registration transferred all lifetime authority to
            // the callback. Synchronous completion may free the IRP inside this call.
            let _call_status = ffi::IofCallDriver(self.target.as_ptr(), self.irp.as_ptr());
        }
    }
}

#[cfg(not(test))]
/// Builds the private IRP and optional MDL while the ownership-bearing envelope source remains
/// untouched.
/// # Errors
///
/// Returns an error when the transfer contract is inconsistent, target geometry is invalid, an
/// IRP or MDL cannot be allocated, or an ABI field cannot represent the request.
#[expect(
    unsafe_code,
    reason = "a private IRP and its stack location, buffers and MDL are kernel structures that only raw field writes can initialize before submission"
)]
fn prepare_private_irp(
    target: KernelDevice,
    operation: LowerOperation,
    transfer_method: LowerTransferMethod,
    offset: ByteOffset,
    transfer: &AlignedTransferBuffer,
    transfer_length: wdk_sys::ULONG,
) -> DriverResult<(LowerIrpReleaseAuthority, PhysicalIo)> {
    if operation.transfers_bytes() == transfer.is_empty() {
        return Err(DriverError::InvalidBufferSize);
    }
    let starting_offset = LARGE_INTEGER {
        QuadPart: i64::try_from(offset.get()).map_err(|_| DriverError::InvalidParameter)?,
    };
    let major = operation.major_function()?;
    let kernel_mode = wdk_sys::KPROCESSOR_MODE::try_from(wdk_sys::_MODE::KernelMode)
        .map_err(|_| DriverError::InternalInvariantViolation)?;
    let stack_size = target
        .stack_size()
        .filter(|stack_size| *stack_size > 0)
        .ok_or(DriverError::InvalidParameter)?;
    let irp = unsafe {
        // SAFETY: The validated target stack depth supplies every lower stack slot.
        ffi::IoAllocateIrp(stack_size, 0)
    };
    let irp = NonNull::new(irp).ok_or(DriverError::InsufficientResources)?;
    let authority = LowerIrpReleaseAuthority::new(irp);
    unsafe {
        // SAFETY: The private pre-submit owner initializes this requestor-mode field.
        (*authority.as_ptr()).RequestorMode = kernel_mode;
    }
    unsafe {
        // SAFETY: The private pre-submit owner initializes these request flags.
        (*authority.as_ptr()).Flags = operation.irp_flags();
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
                associated.SystemBuffer = transfer.as_void_ptr();
            }
            LowerTransferMethod::Direct => {
                let mdl = unsafe {
                    // SAFETY: The nonpaged transfer will move into a stable envelope before
                    // registration, and the private IRP remains uniquely pre-submit owned.
                    ffi::IoAllocateMdl(
                        transfer.as_void_ptr(),
                        transfer_length,
                        0,
                        0,
                        authority.as_ptr(),
                    )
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
                    (*authority.as_ptr()).UserBuffer = transfer.as_void_ptr();
                }
            }
        }
    }
    Ok((authority, PhysicalIo::from_major(major, transfer_length)))
}

#[cfg(not(test))]
/// Releases the private IRP and attached MDLs, clearing aliases without freeing the transfer.
/// # Safety
///
/// `irp` must be uniquely release-owned; neither a lower stack nor cancellation may still use it.
#[expect(
    unsafe_code,
    reason = "the sole release owner walks and frees the native MDL chain, clears borrowed buffer pointers and frees the IRP"
)]
unsafe fn release_private_irp(irp: PIRP) {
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
    unsafe {
        // SAFETY: Completion processing is stopped or submission never occurred.
        ffi::IoFreeIrp(irp);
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
                // SAFETY: Normal completion owns release authority and no cancel call is active.
                envelope.release_private_irp(irp);
            }
            unsafe {
                // SAFETY: IRP/MDL/buffer use ended before this release-published inbox insertion.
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
    type TestEnvelope = LowerCompletionEnvelope<u64, TestCompletionRoute>;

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
    unsafe impl LowerCompletionRoute<u64> for TestCompletionRoute {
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
    fn stable_envelope_head_round_trips_owned_payload_once() {
        let Ok(rundown) = CompletionRundown::try_new() else {
            return;
        };
        let Ok(Some(lease)) = rundown.acquire() else {
            return;
        };
        let Ok(transfer) = AlignedTransferBuffer::try_zeroed(16, 16) else {
            return;
        };
        assert!(!transfer.as_void_ptr().is_null());
        let mut inbox: Option<NonNull<TestEnvelope>> = None;
        let destination = TestCompletionRoute {
            inbox: NonNull::from(&mut inbox),
        };
        let Ok(envelope) = memory::boxed_try_with(move || {
            Ok(LowerCompletionEnvelope::new(
                0x5A_u64,
                transfer,
                destination,
                lease,
            ))
        }) else {
            return;
        };
        let envelope = super::NativeAllocation::from_box(envelope);
        let address = envelope.address();
        let Some(node) = NonNull::new(TestEnvelope::node_ptr(address)) else {
            return;
        };
        let recovered = unsafe {
            // SAFETY: `node` is the live first field of this exact envelope.
            TestEnvelope::from_node(node)
        };
        assert_eq!(address, recovered);

        envelope
            .get()
            .status
            .store(wdk_sys::STATUS_SUCCESS, Ordering::Relaxed);
        envelope.get().information.store(16, Ordering::Relaxed);
        envelope
            .get()
            .lifecycle
            .store(LOWER_COMPLETED_QUEUED, Ordering::Release);
        let _completion_owned = envelope.into_raw();
        unsafe {
            // SAFETY: This publishes the one live envelope to the type-matched local inbox.
            destination.publish(recovered);
        }
        let Some(published) = inbox.take() else {
            return;
        };
        let cancellation = PublishedLowerRequest {
            envelope: published,
        };
        assert!(cancellation.identifies(address));

        let reclaimed = unsafe {
            // SAFETY: Publication transferred the sole allocation owner; the local inbox removed
            // this completed envelope exactly once and no cancellation access remains.
            Box::from_raw(published.as_ptr())
        };
        let completed = unsafe {
            // SAFETY: Inbox removal ended callback access and restored sole envelope ownership.
            LowerCompletionEnvelope::reclaim(reclaimed)
        };
        assert_eq!(completed.suspended, 0x5A);
        assert_eq!(completed.transfer.len(), 16);
        assert_eq!(completed.status, wdk_sys::STATUS_SUCCESS);
        assert_eq!(completed.information, 16);
        unsafe {
            // SAFETY: Reclaim released the envelope's sole lease.
            rundown.close_and_wait();
        }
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
                41_u64,
                transfer,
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
        assert_eq!((error, suspended), (DriverError::InsufficientResources, 41));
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
