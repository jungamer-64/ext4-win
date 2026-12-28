//! Stream mutation ownership and callback admission. C only borrows the native resources.
//!
//! Preparation permits paging needed by Cc/MM. Sealing drains both main and paging resources and
//! excludes further paging until the unique permit is released. Kernel section exclusion grants
//! no paging or creation authority. From a thread that does not yet own the main resource it
//! waits only for a sealed permit: the reactor publishes a sealed size change under that
//! resource, and an exclusion owner may be awaiting the same reactor. Reentry by an owning
//! thread never waits. Ordinary admission can remain blocked across successive preparations
//! even when paging may proceed, so each class requires an independent wakeup.

use ext4_shared::Shared;

use super::notification::AdmissionNotification;
use super::status::{DriverError, DriverResult};
use crate::memory::ShortLock;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU32, Ordering};
#[cfg(not(test))]
use wdk::file_system::{ResourceGuard, ResourceRef};

/// Independent native callback admission during one stream mutation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SectionPhase {
    /// New ordinary acquisitions and mutation preparations are admitted.
    Idle,
    /// Cc/MM paging reentry may drain while ordinary acquisition is excluded.
    Preparing,
    /// Neither ordinary acquisition nor new paging may cross the mutation boundary.
    Sealed,
}

impl SectionPhase {
    /// The idle word never carries a wakeup. Only a rejected admission can arm one.
    const IDLE: u8 = 0;
    /// Exclusive preparation before main and paging resources have drained.
    const PREPARING: u8 = 1;
    /// Exclusive publication with further paging excluded.
    const SEALED: u8 = 2;
    /// Set by the first blocked callback and consumed only by the owner's release.
    const WAKE: u8 = 4;

    /// A wakeup obligation does not change callback eligibility.
    fn decode(word: u8) -> Self {
        match word & !Self::WAKE {
            Self::IDLE => Self::Idle,
            Self::PREPARING => Self::Preparing,
            Self::SEALED => Self::Sealed,
            _ => super::fatal::KernelWideInconsistency::file_control_block_ownership_corruption()
                .bugcheck(),
        }
    }
}

/// Filter Manager brackets each data-scan section independently from stream mutation admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ScanSectionChange {
    /// Admit another outstanding data-scan section.
    Enable,
    /// Release one balanced section observation.
    Disable,
}

/// Only the Windows-specified request classes may return purge conflicts to Filter Manager.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PurgeFailurePolicy {
    /// Unbuffered writes and explicit set-information requests use STATUS_PURGE_FAILED.
    FilterRetry,
    /// Destructive create uses STATUS_USER_MAPPED_FILE.
    DestructiveCreate,
    /// Other operations must wait outside all actor/native resources and retry after scans drain.
    WaitForScans,
}

/// Sole state authority retained by the stream and its unique mutation permit.
pub(super) struct SectionSynchronization {
    /// Sole outstanding scan-section authority; event state is only its locked projection.
    scans: AtomicU32,
    /// Signaled exactly while no Filter Manager scan section remains.
    scans_released: AdmissionNotification,
    /// Mutation phase and pending wakeup are changed together by one atomic operation.
    admission: AtomicU8,
    /// Serializes event reset and notification, including the separate scan lifetime.
    notifications: ShortLock<()>,
    /// Armed by an ordinary waiter during preparation or sealed publication.
    ordinary: AdmissionNotification,
    /// Armed by a paging or kernel exclusion waiter during sealed publication.
    paging: AdmissionNotification,
    /// Windows time of the latest cached write whose pages can still be dirty; zero means none.
    cached_write: AtomicI64,
    /// Set for the stream's lifetime once a writable section or MDL was admitted. Its holder
    /// changes cached pages without a request that could date the change.
    page_writer: AtomicBool,
}

impl core::fmt::Debug for SectionSynchronization {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SectionSynchronization")
            .field("phase", &self.phase())
            .finish()
    }
}

impl SectionSynchronization {
    /// Allocates before stream publication and initializes the notification at its final address.
    /// # Errors
    /// Returns nonpaged allocation failure before any native callback can observe the state.
    pub(super) fn try_new() -> DriverResult<Shared<Self>> {
        let owner = Shared::try_new(Self {
            scans: AtomicU32::new(0),
            scans_released: AdmissionNotification::new(),
            admission: AtomicU8::new(SectionPhase::IDLE),
            notifications: ShortLock::new(()),
            ordinary: AdmissionNotification::new(),
            paging: AdmissionNotification::new(),
            cached_write: AtomicI64::new(0),
            page_writer: AtomicBool::new(false),
        })?;
        owner.get().ordinary.initialize();
        owner.get().paging.initialize();
        owner.get().scans_released.initialize();
        Ok(owner)
    }

    /// Changes the paired reference count without acquiring MainResource, a handle lane or any
    /// mutation authority. Disable must progress while an operation waits for its scan section.
    /// # Errors
    /// Rejects unmatched release or reference-budget exhaustion before changing either fact.
    pub(super) fn change_scan(&self, change: ScanSectionChange) -> DriverResult<()> {
        const MAX_SCAN_SECTIONS: u32 = 0x7fff_ffff;
        self.notifications.with(|()| {
            let current = self.scans.load(Ordering::Relaxed);
            let next = match change {
                ScanSectionChange::Enable if current == MAX_SCAN_SECTIONS => {
                    return Err(DriverError::TooManyOpenReferences);
                }
                ScanSectionChange::Enable => current
                    .checked_add(1)
                    .ok_or(DriverError::InternalInvariantViolation)?,
                ScanSectionChange::Disable => current
                    .checked_sub(1)
                    .ok_or(DriverError::InvalidParameter)?,
            };
            self.scans_released.publish(next == 0);
            self.scans.store(next, Ordering::Release);
            Ok(())
        })
    }

    /// Observes scan lifetime without granting mutation authority.
    pub(super) fn scans_active(&self) -> bool {
        self.scans.load(Ordering::Acquire) != 0
    }

    /// Waits only on the scan reference projection; callers must release all stream/actor locks.
    pub(super) fn wait_for_scans(&self) {
        self.scans_released.wait();
    }

    /// Dates a cached write under shared MainResource, before Cc can dirty its first page. Any
    /// writeback of those pages then observes this time or a later one.
    pub(super) fn accept_cached_write(&self, ticks: i64) {
        self.cached_write.store(ticks, Ordering::Release);
    }

    /// Records that pages can change at moments this driver does not observe. This precedes the
    /// section or MDL, so writeback of its first change already observes the record.
    pub(super) fn admit_page_writer(&self) {
        self.page_writer.store(true, Ordering::Release);
    }

    /// Whether a page of this stream can hold bytes that no request described to this driver.
    pub(super) fn page_writer_admitted(&self) -> bool {
        self.page_writer.load(Ordering::Acquire)
    }

    /// The caller holds MainResource exclusively and has completed every dirty page's writeback,
    /// so the recorded time no longer describes data that can still reach the disk.
    pub(super) fn retire_cached_write(&self) {
        self.cached_write.store(0, Ordering::Release);
    }

    /// Time at which the data of a paging write was modified, or `None` when only the writeback
    /// itself can date it.
    pub(super) fn cached_write_time(&self) -> Option<i64> {
        let ticks = self.cached_write.load(Ordering::Acquire);
        (ticks != 0 && !self.page_writer_admitted()).then_some(ticks)
    }

    /// Native resource acquisition checks this on both sides of a potentially blocking call.
    fn phase(&self) -> SectionPhase {
        SectionPhase::decode(self.admission.load(Ordering::Acquire))
    }

    /// Acquires the publication of the previous owner, including an abandoned preparation.
    fn try_begin(&self) -> bool {
        self.admission
            .compare_exchange(
                SectionPhase::IDLE,
                SectionPhase::PREPARING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// A racing ordinary waiter stays registered while the owner excludes paging.
    fn try_seal(&self) -> bool {
        self.admission
            .try_update(Ordering::AcqRel, Ordering::Acquire, |word| {
                (SectionPhase::decode(word) == SectionPhase::Preparing)
                    .then_some(SectionPhase::SEALED | (word & SectionPhase::WAKE))
            })
            .is_ok()
    }

    /// Admits paging again after a sealed publication while ordinary owners stay excluded. A
    /// registered ordinary waiter wakes with the paging waiters, finds the phase still closed and
    /// registers again.
    fn try_unseal(&self) -> bool {
        let Ok(previous) = self
            .admission
            .try_update(Ordering::AcqRel, Ordering::Acquire, |word| {
                (SectionPhase::decode(word) == SectionPhase::Sealed)
                    .then_some(SectionPhase::PREPARING)
            })
        else {
            return false;
        };
        self.notify_registered(previous);
        true
    }

    /// The swap either consumes a registration or precedes its predicate recheck. In the
    /// former case the notification lock orders the wake after the registering callback's
    /// reset, even if the callback hasn't entered the native wait yet.
    fn release(&self) {
        self.notify_registered(self.admission.swap(SectionPhase::IDLE, Ordering::AcqRel));
    }

    /// Wakes every waiter whose registration the caller's transition consumed from `previous`.
    fn notify_registered(&self, previous: u8) {
        if previous & SectionPhase::WAKE != 0 {
            self.notifications.with(|()| {
                self.ordinary.publish(true);
                self.paging.publish(true);
            });
        }
    }

    /// Register only against a still-closed phase. Even a second waiter must synchronize
    /// its reset with release, so a successful update always participates in atomic order.
    fn register_wait(&self, admission: SectionAdmission) -> Option<&AdmissionNotification> {
        let event = match admission {
            SectionAdmission::Ordinary => &self.ordinary,
            SectionAdmission::Paging | SectionAdmission::KernelExclusion => &self.paging,
            SectionAdmission::Reentry => return None,
        };
        self.notifications.with(|()| {
            self.admission
                .try_update(Ordering::AcqRel, Ordering::Acquire, |word| {
                    (!admission.accepts(SectionPhase::decode(word)))
                        .then_some(word | SectionPhase::WAKE)
                })
                .ok()?;
            event.publish(false);
            Some(event)
        })
    }

    /// An earlier owner's wake can arrive during a successor. Recheck outside all locks
    /// before proceeding or registering against the new owner.
    fn wait(&self, admission: SectionAdmission) {
        while !admission.accepts(self.phase()) {
            let Some(event) = self.register_wait(admission) else {
                return;
            };
            event.wait();
        }
    }

    /// Waits outside the volume reactor until the preceding mutation has published.
    /// # Errors
    /// Returns finite shared-reference exhaustion before claiming the preparation.
    pub(super) fn begin(owner: &Shared<Self>) -> DriverResult<SectionPreparation> {
        loop {
            if let Some(preparation) = Self::try_prepare(owner)? {
                return Ok(preparation);
            }
            owner.get().wait(SectionAdmission::Ordinary);
        }
    }

    /// Contention leaves the existing owner's phase and notifications untouched.
    /// # Errors
    /// Returns finite shared-reference exhaustion before admission changes.
    pub(super) fn try_prepare(owner: &Shared<Self>) -> DriverResult<Option<SectionPreparation>> {
        let state = owner.try_acquire()?;
        if !state.get().try_begin() {
            return Ok(None);
        }
        Ok(Some(SectionPreparation {
            ownership: MutationOwnership { state },
        }))
    }

    /// Native destruction may retire only a stream without active mutation authority.
    pub(super) fn idle(&self) -> bool {
        self.phase() == SectionPhase::Idle
    }
}

#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "shared native state is address-stable and all interior access is atomic or spin-lock synchronized"
)]
// SAFETY: Owners move without moving native storage; teardown follows all waiter/permit leases.
unsafe impl Send for SectionSynchronization {}
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the notification lock protects event mutation and phase transitions are atomic"
)]
// SAFETY: No mutable Rust reference to event/lock storage is exposed; native wait/signal supports sharing.
unsafe impl Sync for SectionSynchronization {}

/// Callback classes differ while preparation permits Cc/MM paging to drain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SectionAdmission {
    /// Requires the mutation owner to have released its complete publication scope.
    Ordinary,
    /// May reenter preparation until paging exclusion is sealed.
    Paging,
    /// Kernel exclusion acquires only the resource; it neither creates sections nor admits I/O.
    /// A sealed permit's publication needs that resource, so a new owner waits for its release.
    KernelExclusion,
    /// The calling thread already owns the resource exclusively, including Cc/MM reentry from a
    /// sealed publication. Waiting would wait for this thread itself.
    Reentry,
}
impl SectionAdmission {
    /// Selects admission from the Windows synchronization type and current-thread ownership.
    fn for_section_sync(sync_type: wdk_sys::FS_FILTER_SECTION_SYNC_TYPE, reentrant: bool) -> Self {
        if reentrant {
            Self::Reentry
        } else if sync_type == wdk_sys::_FS_FILTER_SECTION_SYNC_TYPE::SyncTypeOther {
            Self::KernelExclusion
        } else {
            Self::Ordinary
        }
    }

    /// Tests the shared phase without owning any transition.
    fn accepts(self, phase: SectionPhase) -> bool {
        match self {
            Self::Ordinary => phase == SectionPhase::Idle,
            Self::Paging | Self::KernelExclusion => phase != SectionPhase::Sealed,
            Self::Reentry => true,
        }
    }
}

/// One unique release authority retained through preparation and committed publication.
#[derive(Debug)]
struct MutationOwnership {
    /// Retains notification storage independently until this sole release authority is consumed.
    state: Shared<SectionSynchronization>,
}
impl Drop for MutationOwnership {
    fn drop(&mut self) {
        self.state.get().release();
    }
}

/// Paging remains admissible while its owner runs native Cc/MM work, either to prepare a
/// mutation or to complete a published one.
#[derive(Debug)]
pub(crate) struct SectionPreparation {
    /// Unique release authority moves across sealing without being duplicated.
    ownership: MutationOwnership,
}
impl SectionPreparation {
    /// Whether this authority keeps ordinary owners out of the stream that `state` synchronizes.
    pub(super) fn excludes(&self, state: &SectionSynchronization) -> bool {
        core::ptr::eq(self.ownership.state.get(), state)
    }

    /// Seals admission while the native caller retains both main and paging exclusion.
    /// # Errors
    /// Returns an invariant violation if this unique preparation lost its phase.
    pub(super) fn seal(self) -> DriverResult<SealedSectionMutation> {
        if !self.ownership.state.get().try_seal() {
            return Err(DriverError::InternalInvariantViolation);
        }
        Ok(SealedSectionMutation {
            ownership: self.ownership,
        })
    }
}

/// The image-only gate leaves data mappings and cached sizes intact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeletionCheck {
    /// Ordinary deletion requires image removal and truncation consent.
    Full,
    /// Forced image check on a POSIX disposition.
    Image,
}

/// Operation whose Windows section contract must be accepted before publication.
#[derive(Clone, Copy, Debug)]
pub(crate) enum SectionMutationOperation {
    /// Exact validated final cache dimensions select truncation and purge requirements.
    Resize(super::stream::StreamSizes),
    /// Growth whose new bytes enter the cache only after publication, so cached pages stay valid.
    Extend,
    /// An existing-file reset combines write-open image exclusion with final EOF/cache preparation.
    Reset(super::stream::StreamSizes),
    /// MM preflight for the selected deletion protocol.
    Delete(DeletionCheck),
    /// Executable image residency must admit a writable handle.
    WriteOpen,
    /// Dirty data must reach disk and all data mappings must drain before accessing file data.
    Freeze,
    /// Raw block copies require the same frozen logical data while its physical map changes.
    Relocate,
}

/// Paging and ordinary acquisition remain excluded until this unique permit is dropped.
pub(crate) struct SealedSectionMutation {
    /// Unique release authority moves across sealing without being duplicated.
    ownership: MutationOwnership,
}
impl SealedSectionMutation {
    /// Ends the paging exclusion once the sealed change is published, and keeps every ordinary
    /// owner out until the returned authority is dropped.
    /// # Errors
    /// Returns an invariant violation if this unique permit lost its phase.
    pub(crate) fn unseal(self) -> DriverResult<SectionPreparation> {
        if !self.ownership.state.get().try_unseal() {
            return Err(DriverError::InternalInvariantViolation);
        }
        Ok(SectionPreparation {
            ownership: self.ownership,
        })
    }
}
impl core::fmt::Debug for SealedSectionMutation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("SealedSectionMutation")
            .field(&self.ownership)
            .finish()
    }
}

/// Checks admission before and after acquiring the resource. The flag tracks a phase wait or
/// retry, not time spent acquiring the native resource itself.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the enclosing stream or callback retains the resource and establishes same-thread acquisition at or below APC_LEVEL"
)]
fn acquire_callback<'a>(
    state: &SectionSynchronization,
    resource: ResourceRef<'a>,
    exclusive: bool,
    wait: bool,
    admission: SectionAdmission,
) -> (Option<ResourceGuard<'a>>, bool) {
    let mut waited = false;
    loop {
        if !admission.accepts(state.phase()) {
            if !wait {
                return (None, waited);
            }
            waited = true;
            state.wait(admission);
        }
        let acquisition = match (exclusive, wait) {
            // SAFETY: The enclosing stream/callback establishes resource order, storage and IRQL.
            (false, true) => unsafe { resource.acquire_shared() },
            // SAFETY: This callback retains storage and does not upgrade a shared acquisition.
            (true, true) => unsafe { resource.acquire_exclusive() },
            // SAFETY: The same retained storage and execution contract covers a nonblocking try.
            (false, false) => unsafe { resource.try_acquire_shared() },
            // SAFETY: The same retained storage and exclusive acquisition contract applies.
            (true, false) => unsafe { resource.try_acquire_exclusive() },
        };
        let Ok(guard) = acquisition else {
            return (None, waited);
        };
        if admission.accepts(state.phase()) {
            return (Some(guard), waited);
        }
        drop(guard);
        if !wait {
            return (None, waited);
        }
        waited = true;
    }
}

/// Retains ordinary stream access after checking admission under the native resource.
#[cfg(not(test))]
pub(super) fn ordinary_shared<'a>(
    resource: ResourceRef<'a>,
    state: &SectionSynchronization,
) -> ResourceGuard<'a> {
    acquire_callback(state, resource, false, true, SectionAdmission::Ordinary)
        .0
        .unwrap_or_else(|| {
            super::fatal::KernelWideInconsistency::file_control_block_ownership_corruption()
                .bugcheck()
        })
}

/// The reactor cannot wait on section publication or on a native callback that may need it.
/// Use the callback's phase checks on both sides of the nonblocking acquisition.
#[cfg(not(test))]
pub(super) fn try_ordinary_exclusive<'a>(
    resource: ResourceRef<'a>,
    state: &SectionSynchronization,
) -> Option<ResourceGuard<'a>> {
    acquire_callback(state, resource, true, false, SectionAdmission::Ordinary).0
}

/// Retains exclusive ordinary stream access once no section mutation is in progress.
///
/// The returned flag reports whether admission had to wait for a mutation owner. Such an owner may
/// have published state that a caller's earlier plan did not observe.
#[cfg(not(test))]
pub(super) fn ordinary_exclusive<'a>(
    resource: ResourceRef<'a>,
    state: &SectionSynchronization,
) -> (ResourceGuard<'a>, bool) {
    let (guard, waited) = acquire_callback(state, resource, true, true, SectionAdmission::Ordinary);
    let guard = guard.unwrap_or_else(|| {
        super::fatal::KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
    });
    (guard, waited)
}

/// Transfers a successful resource/APC scope to the native paired release callback.
#[cfg(not(test))]
fn transfer_callback_scope(guard: Option<ResourceGuard<'_>>) -> u8 {
    if let Some(guard) = guard {
        let _native_resource = guard.into_raw();
        1
    } else {
        0
    }
}

/// Native callbacks only observe the Rust-owned phase.
/// # Safety
/// `state` is retained by the live stream until all native callbacks retire.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the native stream borrows only retained synchronized state"
)]
#[unsafe(no_mangle)]
unsafe extern "system" fn ext4win_section_phase(state: *const SectionSynchronization) -> u8 {
    let state = unsafe {
        // SAFETY: The native stream retains this initialized state.
        &*state
    };
    match state.phase() {
        SectionPhase::Idle => 0,
        SectionPhase::Preparing => 1,
        SectionPhase::Sealed => 2,
    }
}

/// Dates a Fast I/O cached write before native code enters the Cache Manager.
/// # Safety
/// `state` is retained by the live stream, and the caller holds its MainResource.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "native Fast I/O lends the retained state for one atomic publication"
)]
#[unsafe(no_mangle)]
unsafe extern "system" fn ext4win_section_accept_cached_write(
    state: *const SectionSynchronization,
) {
    let state = unsafe {
        // SAFETY: The native stream retains this initialized state through its Fast I/O call.
        &*state
    };
    state.accept_cached_write(super::time::current_windows_ticks());
}

/// Whether a page can hold bytes beyond the end of file that no request described.
/// # Safety
/// `state` is retained by the live stream until all native callbacks retire.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the Fast I/O observation borrows the retained state for one atomic read"
)]
#[unsafe(no_mangle)]
unsafe extern "system" fn ext4win_section_page_writer(state: *const SectionSynchronization) -> u8 {
    let state = unsafe {
        // SAFETY: The native stream retains this initialized state through its Fast I/O call.
        &*state
    };
    u8::from(state.page_writer_admitted())
}

/// Records a writable section or MDL before its holder can change a page.
/// # Safety
/// `state` is retained by the live stream, and the caller holds its MainResource.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the native callback lends the retained state for one atomic publication"
)]
#[unsafe(no_mangle)]
unsafe extern "system" fn ext4win_section_admit_page_writer(state: *const SectionSynchronization) {
    let state = unsafe {
        // SAFETY: The native stream retains this initialized state through the callback.
        &*state
    };
    state.admit_page_writer();
}

/// Acquires section synchronization under the admission selected for its type and caller.
/// # Safety
/// The native callback retains state and resource through its paired same-thread release,
/// supplies the Windows synchronization type and the calling thread's exclusive ownership of
/// `resource`, and runs at <= APC_LEVEL.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the callback lends the state and resource for exclusive acquisition and later same-thread release under the selected sync policy"
)]
#[unsafe(no_mangle)]
unsafe extern "system" fn ext4win_section_acquire_sync(
    state: *const SectionSynchronization,
    resource: *mut wdk_sys::ERESOURCE,
    sync_type: wdk_sys::FS_FILTER_SECTION_SYNC_TYPE,
    reentrant: u8,
) -> u8 {
    let state = unsafe {
        // SAFETY: The native callback retains initialized state until paired release.
        &*state
    };
    let resource = unsafe {
        // SAFETY: The native callback retains resource through its paired same-thread release.
        ResourceRef::from_raw(resource)
    }
    .unwrap_or_else(|_| {
        super::fatal::KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
    });
    transfer_callback_scope(
        acquire_callback(
            state,
            resource,
            true,
            true,
            SectionAdmission::for_section_sync(sync_type, reentrant != 0),
        )
        .0,
    )
}

/// Acquires ordinary stream admission and reports a phase wait or retry if requested.
/// The native release callback owns the successful resource and APC scope.
/// # Safety
/// The callback retains `state` and `resource`, runs at <= APC_LEVEL, and pairs successful release
/// on the same thread. Supplied `waited` storage is exclusive for this call.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the callback retains the resource through same-thread release and optionally lends a writable wait flag"
)]
#[unsafe(no_mangle)]
unsafe extern "system" fn ext4win_section_acquire_main(
    state: *const SectionSynchronization,
    resource: *mut wdk_sys::ERESOURCE,
    exclusive: u8,
    wait: u8,
    waited: *mut u8,
) -> u8 {
    let state = unsafe {
        // SAFETY: Native callback retention covers initialized state.
        &*state
    };
    let resource = unsafe {
        // SAFETY: Native callback retention covers its resource/release pair.
        ResourceRef::from_raw(resource)
    }
    .unwrap_or_else(|_| {
        super::fatal::KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
    });
    let (acquired, did_wait) = acquire_callback(
        state,
        resource,
        exclusive != 0,
        wait != 0,
        SectionAdmission::Ordinary,
    );
    if !waited.is_null() {
        unsafe {
            // SAFETY: Non-null output is exclusive native local storage.
            waited.write(u8::from(did_wait));
        }
    }
    transfer_callback_scope(acquired)
}

/// Acquires paging or flush admission, permitting preparation-driven Cc/MM reentry.
/// # Safety
/// Native callback retention and same-thread release obey the main-resource callback contract.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "paging may enter during preparation but must transfer a successful resource guard to the paired native release callback"
)]
#[unsafe(no_mangle)]
unsafe extern "system" fn ext4win_section_acquire_paging(
    state: *const SectionSynchronization,
    resource: *mut wdk_sys::ERESOURCE,
    exclusive: u8,
    wait: u8,
) -> u8 {
    let state = unsafe {
        // SAFETY: The native callback retains the initialized shared state.
        &*state
    };
    let resource = unsafe {
        // SAFETY: The native callback retains resource through paired release.
        ResourceRef::from_raw(resource)
    }
    .unwrap_or_else(|_| {
        super::fatal::KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
    });
    transfer_callback_scope(
        acquire_callback(
            state,
            resource,
            exclusive != 0,
            wait != 0,
            SectionAdmission::Paging,
        )
        .0,
    )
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
    use super::*;

    #[test]
    fn balanced_scan_sections_release_only_the_last_waiter() -> DriverResult<()> {
        let owner = SectionSynchronization::try_new()?;
        owner.get().change_scan(ScanSectionChange::Enable)?;
        owner.get().change_scan(ScanSectionChange::Enable)?;
        let waiter = owner.try_acquire()?;
        std::thread::scope(|scope| {
            let (done, result) = std::sync::mpsc::channel();
            let worker = scope.spawn(move || {
                waiter.get().wait_for_scans();
                done.send(())
            });
            owner.get().change_scan(ScanSectionChange::Disable)?;
            let still_active = owner.get().scans_active();
            let blocked = result.try_recv();
            owner.get().change_scan(ScanSectionChange::Disable)?;
            worker
                .join()
                .map_err(|_| DriverError::InternalInvariantViolation)?
                .map_err(|_| DriverError::InternalInvariantViolation)?;
            assert!(still_active);
            assert_eq!(blocked, Err(std::sync::mpsc::TryRecvError::Empty));
            assert_eq!(result.recv(), Ok(()));
            assert_eq!(
                owner.get().change_scan(ScanSectionChange::Disable),
                Err(DriverError::InvalidParameter)
            );
            assert!(!owner.get().scans_active());
            Ok(())
        })
    }

    #[test]
    fn writeback_is_dated_by_its_cached_write_until_drained_or_unobservable() -> DriverResult<()> {
        let owner = SectionSynchronization::try_new()?;
        let state = owner.get();
        assert_eq!(state.cached_write_time(), None);
        state.accept_cached_write(5);
        state.accept_cached_write(9);
        assert_eq!(state.cached_write_time(), Some(9));
        state.retire_cached_write();
        assert_eq!(state.cached_write_time(), None);
        state.accept_cached_write(12);
        state.admit_page_writer();
        assert_eq!(state.cached_write_time(), None);
        Ok(())
    }

    #[test]
    fn successor_preparation_preserves_paging_notification() -> DriverResult<()> {
        let owner = SectionSynchronization::try_new()?;
        let sealed = SectionSynchronization::begin(&owner)?.seal()?;
        // Delay entry into the native wait across release and an ordinary registration
        // on the successor. Only the ordinary event may have been reset.
        let paging = owner
            .get()
            .register_wait(SectionAdmission::Paging)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let ordinary = owner
            .get()
            .register_wait(SectionAdmission::Ordinary)
            .ok_or(DriverError::InternalInvariantViolation)?;
        drop(sealed);
        let successor = SectionSynchronization::begin(&owner)?;
        let pending = owner.get().register_wait(SectionAdmission::Ordinary);
        assert!(pending.is_some());
        assert!(
            owner
                .get()
                .register_wait(SectionAdmission::Paging)
                .is_none()
        );
        std::thread::scope(|scope| {
            let (paging_done, paging_result) = std::sync::mpsc::channel();
            let (ordinary_done, ordinary_result) = std::sync::mpsc::channel();
            let paging_worker = scope.spawn(move || {
                paging.wait();
                paging_done.send(())
            });
            let ordinary_worker = scope.spawn(move || {
                ordinary.wait();
                ordinary_done.send(())
            });
            let paging_resumed = paging_result.recv_timeout(core::time::Duration::from_secs(2));
            let ordinary_blocked = ordinary_result.try_recv();
            // Even on assertion failure, release and join before reporting it.
            drop(successor);
            for worker in [paging_worker, ordinary_worker] {
                worker
                    .join()
                    .map_err(|_| DriverError::InternalInvariantViolation)?
                    .map_err(|_| DriverError::InternalInvariantViolation)?;
            }
            assert_eq!(paging_resumed, Ok(()));
            assert_eq!(ordinary_blocked, Err(std::sync::mpsc::TryRecvError::Empty));
            assert_eq!(ordinary_result.recv(), Ok(()));
            Ok(())
        })
    }

    #[test]
    fn preparation_wait_survives_sealing_and_abandonment() -> DriverResult<()> {
        let owner = SectionSynchronization::try_new()?;
        let preparation = SectionSynchronization::begin(&owner)?;
        let ordinary = owner
            .get()
            .register_wait(SectionAdmission::Ordinary)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let sealed = preparation.seal()?;
        assert!(SectionSynchronization::try_prepare(&owner)?.is_none());
        drop(sealed);
        // A missed notification must be observable even if the waiter starts late.
        ordinary.wait();
        let abandoned = SectionSynchronization::begin(&owner)?;
        let retry = owner
            .get()
            .register_wait(SectionAdmission::Ordinary)
            .ok_or(DriverError::InternalInvariantViolation)?;
        drop(abandoned);
        retry.wait();
        assert!(owner.get().idle());
        Ok(())
    }

    #[test]
    fn concurrent_preparations_exclude_other_owners_across_release() -> DriverResult<()> {
        let owner = SectionSynchronization::try_new()?;
        let start = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            let contender = || -> DriverResult<()> {
                start.wait();
                for attempt in 0..128 {
                    let preparation = SectionSynchronization::begin(&owner)?;
                    std::thread::yield_now();
                    assert_eq!(owner.get().phase(), SectionPhase::Preparing);
                    assert!(SectionSynchronization::try_prepare(&owner)?.is_none());
                    if attempt % 2 == 0 {
                        let _permit = preparation.seal()?;
                        std::thread::yield_now();
                        assert_eq!(owner.get().phase(), SectionPhase::Sealed);
                    }
                }
                Ok(())
            };
            let workers = core::array::from_fn::<_, 4, _>(|_| scope.spawn(contender));
            for worker in workers {
                worker
                    .join()
                    .map_err(|_| DriverError::InternalInvariantViolation)??;
            }
            assert!(owner.get().idle());
            Ok(())
        })
    }

    #[test]
    fn releasing_a_sealed_permit_resumes_retained_waiters() -> DriverResult<()> {
        let owner = SectionSynchronization::try_new()?;
        let sealed = SectionSynchronization::begin(&owner)?.seal()?;
        let waiter = owner.try_acquire()?;
        let (started, received) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                started.send(())?;
                waiter.get().wait(SectionAdmission::Paging);
                Ok::<_, std::sync::mpsc::SendError<()>>(waiter.get().phase())
            });
            received
                .recv()
                .map_err(|_| DriverError::InternalInvariantViolation)?;
            assert!(!owner.get().idle());
            drop(sealed);
            let phase = worker
                .join()
                .map_err(|_| DriverError::InternalInvariantViolation)?
                .map_err(|_| DriverError::InternalInvariantViolation)?;
            assert_eq!(phase, SectionPhase::Idle);
            Ok::<_, DriverError>(())
        })
    }

    #[test]
    fn unsealing_admits_paging_and_keeps_ordinary_waiters_until_release() -> DriverResult<()> {
        let owner = SectionSynchronization::try_new()?;
        let sealed = SectionSynchronization::begin(&owner)?.seal()?;
        let (paging, ordinary) = (owner.try_acquire()?, owner.try_acquire()?);
        std::thread::scope(|scope| {
            let (paging_done, paging_result) = std::sync::mpsc::channel();
            let (ordinary_done, ordinary_result) = std::sync::mpsc::channel();
            let paging_worker = scope.spawn(move || {
                paging.get().wait(SectionAdmission::Paging);
                paging_done.send(())
            });
            let ordinary_worker = scope.spawn(move || {
                ordinary.get().wait(SectionAdmission::Ordinary);
                ordinary_done.send(())
            });
            let blocked = paging_result.recv_timeout(core::time::Duration::from_millis(50));
            let reopened = sealed.unseal();
            let resumed = paging_result.recv_timeout(core::time::Duration::from_secs(2));
            let excluded = ordinary_result.recv_timeout(core::time::Duration::from_millis(50));
            // Even on assertion failure, release and join before reporting it.
            drop(reopened?);
            for worker in [paging_worker, ordinary_worker] {
                worker
                    .join()
                    .map_err(|_| DriverError::InternalInvariantViolation)?
                    .map_err(|_| DriverError::InternalInvariantViolation)?;
            }
            assert_eq!(blocked, Err(std::sync::mpsc::RecvTimeoutError::Timeout));
            assert_eq!(resumed, Ok(()));
            assert_eq!(excluded, Err(std::sync::mpsc::RecvTimeoutError::Timeout));
            assert_eq!(ordinary_result.recv(), Ok(()));
            assert!(owner.get().idle());
            Ok(())
        })
    }

    #[test]
    fn mutation_permit_controls_callback_admission_and_release() -> DriverResult<()> {
        let owner = SectionSynchronization::try_new()?;
        let preparation = SectionSynchronization::begin(&owner)?;
        assert!(SectionAdmission::Paging.accepts(owner.get().phase()));
        assert!(!SectionAdmission::Ordinary.accepts(owner.get().phase()));
        let sealed = preparation.seal()?;
        assert!(!SectionAdmission::Paging.accepts(owner.get().phase()));
        drop(sealed);
        assert!(owner.get().idle());
        let failed_preparation = SectionSynchronization::begin(&owner)?;
        drop(failed_preparation);
        assert!(owner.get().idle());
        Ok(())
    }

    #[test]
    fn kernel_section_exclusion_waits_only_for_a_sealed_publication() {
        use wdk_sys::_FS_FILTER_SECTION_SYNC_TYPE::{SyncTypeCreateSection, SyncTypeOther};
        for sync_type in [SyncTypeOther, SyncTypeCreateSection] {
            let reentry = SectionAdmission::for_section_sync(sync_type, true);
            assert_eq!(reentry, SectionAdmission::Reentry);
            assert!(reentry.accepts(SectionPhase::Preparing));
            assert!(reentry.accepts(SectionPhase::Sealed));
        }
        let exclusion = SectionAdmission::for_section_sync(SyncTypeOther, false);
        assert!(exclusion.accepts(SectionPhase::Idle));
        assert!(exclusion.accepts(SectionPhase::Preparing));
        assert!(!exclusion.accepts(SectionPhase::Sealed));
        let creation = SectionAdmission::for_section_sync(SyncTypeCreateSection, false);
        assert!(!creation.accepts(SectionPhase::Preparing));
        assert!(!creation.accepts(SectionPhase::Sealed));
    }

    #[test]
    fn kernel_exclusion_resumes_when_the_sealed_permit_is_released() -> DriverResult<()> {
        let owner = SectionSynchronization::try_new()?;
        let sealed = SectionSynchronization::begin(&owner)?.seal()?;
        let waiter = owner.try_acquire()?;
        std::thread::scope(|scope| {
            let (done, result) = std::sync::mpsc::channel();
            let worker = scope.spawn(move || {
                waiter.get().wait(SectionAdmission::KernelExclusion);
                done.send(waiter.get().phase())
            });
            let blocked = result.recv_timeout(core::time::Duration::from_millis(50));
            drop(sealed);
            let successor = SectionSynchronization::begin(&owner)?;
            let resumed = result.recv_timeout(core::time::Duration::from_secs(2));
            drop(successor);
            worker
                .join()
                .map_err(|_| DriverError::InternalInvariantViolation)?
                .map_err(|_| DriverError::InternalInvariantViolation)?;
            assert_eq!(blocked, Err(std::sync::mpsc::RecvTimeoutError::Timeout));
            assert!(matches!(
                resumed,
                Ok(SectionPhase::Idle | SectionPhase::Preparing)
            ));
            Ok(())
        })
    }
}
