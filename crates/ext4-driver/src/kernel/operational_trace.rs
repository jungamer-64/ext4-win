//! Driver-lifetime operational ETW ownership and payload-free event capability.

use core::num::NonZeroU64;
use core::sync::atomic::{AtomicU64, Ordering};

use wdk_sys::{NTSTATUS, STATUS_PENDING, STATUS_SUCCESS};

use crate::kernel::fatal::KernelWideInconsistency;

/// Generated scalar projection of the checked-in operational trace schema.
mod contract {
    include!(concat!(env!("OUT_DIR"), "/operational-trace-v1.rs"));
}

/// Driver-owned path identity recorded without file names, offsets, lengths, or payload bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OperationalPath {
    /// Cached buffer transfer selected under stream admission.
    #[cfg_attr(
        test,
        expect(
            dead_code,
            reason = "host stream builds omit native Cache Manager transfers"
        )
    )]
    CachedRead,
    /// Cached write after independent Cc backpressure admission.
    #[cfg_attr(
        test,
        expect(
            dead_code,
            reason = "host stream builds omit native Cache Manager transfers"
        )
    )]
    CachedWrite,
    /// Image/cache preparation through section-mutation sealing.
    MappedSection,
    /// Durability flush of one stream's dirty cached pages under stream exclusion.
    #[cfg_attr(
        test,
        expect(
            dead_code,
            reason = "host stream builds omit native Cache Manager flushes"
        )
    )]
    CacheFlush,
    /// Cache coherency flush and purge, including the volume-lock section drain.
    #[cfg_attr(
        test,
        expect(
            dead_code,
            reason = "host stream builds omit native Cache Manager purges"
        )
    )]
    CacheCoherency,
    /// Terminal-close writeback that retains mapped views.
    #[cfg_attr(
        test,
        expect(
            dead_code,
            reason = "host stream builds omit native Cache Manager writeback"
        )
    )]
    CacheCloseWriteback,
    /// DriverEntry after provider registration through successful device publication.
    DriverInitialization,
    /// Secure control device allocation before extension initialization.
    ControlDeviceCreation,
    /// Final-address reactor initialization, including its joined worker.
    ReactorInitialization,
    /// PnP subscription, including synchronous existing-interface callbacks.
    DiscoverySubscription,
    /// Dormant discovery system-thread creation.
    DiscoveryWorker,
    /// Filesystem registration and its synchronous filter notifications.
    FilesystemRegistration,
    /// One hidden-volume enumeration and probe pass.
    DiscoveryScan,
    /// Referenced lower-volume open before recognition.
    DiscoveryOpen,
    /// Read-only GPT identity and attribute query.
    DiscoveryPartition,
    /// Logical sector geometry query.
    DiscoveryGeometry,
    /// Aligned ext superblock prefix read.
    DiscoveryRead,
    /// Mount Manager arrival and registration reconciliation.
    DiscoveryAnnouncement,
    /// Paging read admitted independently from handle cleanup.
    PagingRead,
    /// Paging write or lazy writeback.
    PagingWrite,
    /// Raw lower-volume read.
    RawRead,
    /// Raw lower-volume write.
    RawWrite,
    /// Raw write-through lower-device flush.
    RawFlush,
    /// Actor join and completion rundown after one device's dispatch admission has closed.
    ReactorRetirement,
    /// Terminal volume retirement's direct FILE_OBJECT drain observation.
    VolumeHandlesDrain,
    /// Terminal volume retirement's namespace stream drain observation.
    VolumeStreamsDrain,
    /// Mounted-device retirement from admission through release of extension-owned resources.
    VolumeRetirement,
    /// Original VPB reference drain and deallocation after the reactor has joined.
    VpbRetirement,
    /// DriverUnload reached its final provider-unregister boundary; no later event is guaranteed.
    DriverUnload,
    /// Terminal filesystem close from reversible preparation through state publication.
    VolumeClose,
    /// Clean-marker durability after paging and admitted mutation drain.
    VolumeCloseDurability,
    /// Filesystem volume information from admission through bounded output publication.
    VolumeQuery,
    /// Passive native sector query against the mounted VPB's retained real device.
    VolumeSectorQuery,
    /// Mount IRP entered the completion-driven execution path.
    MountQueued,
    /// Primary device and mount policy have been selected.
    MountProbe,
    /// Mount IRP begins storage admission on the control actor.
    MountRequest,
    /// Post-recovery publication of the new device and its VPB.
    MountPublication,
    /// Native completion of the mount IRP outside the control actor.
    MountCompletion,
    /// Independent mount notification from stream acquisition through release.
    MountNotification,
}

impl OperationalPath {
    /// Returns the stable event identifier generated from the repository-owned trace contract.
    const fn event_id(self) -> u16 {
        match self {
            Self::CachedRead => contract::TRACE_EVENT_CACHED_READ,
            Self::CachedWrite => contract::TRACE_EVENT_CACHED_WRITE,
            Self::MappedSection => contract::TRACE_EVENT_MAPPED_SECTION,
            Self::CacheFlush => contract::TRACE_EVENT_CACHE_FLUSH,
            Self::CacheCoherency => contract::TRACE_EVENT_CACHE_COHERENCY,
            Self::CacheCloseWriteback => contract::TRACE_EVENT_CACHE_CLOSE_WRITEBACK,
            Self::DriverInitialization => contract::TRACE_EVENT_DRIVER_INITIALIZATION,
            Self::ControlDeviceCreation => contract::TRACE_EVENT_CONTROL_DEVICE_CREATION,
            Self::ReactorInitialization => contract::TRACE_EVENT_REACTOR_INITIALIZATION,
            Self::DiscoverySubscription => contract::TRACE_EVENT_DISCOVERY_SUBSCRIPTION,
            Self::DiscoveryWorker => contract::TRACE_EVENT_DISCOVERY_WORKER,
            Self::FilesystemRegistration => contract::TRACE_EVENT_FILESYSTEM_REGISTRATION,
            Self::DiscoveryScan => contract::TRACE_EVENT_DISCOVERY_SCAN,
            Self::DiscoveryOpen => contract::TRACE_EVENT_DISCOVERY_OPEN,
            Self::DiscoveryPartition => contract::TRACE_EVENT_DISCOVERY_PARTITION,
            Self::DiscoveryGeometry => contract::TRACE_EVENT_DISCOVERY_GEOMETRY,
            Self::DiscoveryRead => contract::TRACE_EVENT_DISCOVERY_READ,
            Self::DiscoveryAnnouncement => contract::TRACE_EVENT_DISCOVERY_ANNOUNCEMENT,
            Self::PagingRead => contract::TRACE_EVENT_PAGING_READ,
            Self::PagingWrite => contract::TRACE_EVENT_PAGING_WRITE,
            Self::RawRead => contract::TRACE_EVENT_RAW_READ,
            Self::RawWrite => contract::TRACE_EVENT_RAW_WRITE,
            Self::RawFlush => contract::TRACE_EVENT_RAW_FLUSH,
            Self::ReactorRetirement => contract::TRACE_EVENT_REACTOR_RETIREMENT,
            Self::VolumeHandlesDrain => contract::TRACE_EVENT_VOLUME_HANDLES_DRAIN,
            Self::VolumeStreamsDrain => contract::TRACE_EVENT_VOLUME_STREAMS_DRAIN,
            Self::VolumeRetirement => contract::TRACE_EVENT_VOLUME_RETIREMENT,
            Self::VpbRetirement => contract::TRACE_EVENT_VPB_RETIREMENT,
            Self::DriverUnload => contract::TRACE_EVENT_DRIVER_UNLOAD,
            Self::VolumeClose => contract::TRACE_EVENT_VOLUME_CLOSE,
            Self::VolumeCloseDurability => contract::TRACE_EVENT_VOLUME_CLOSE_DURABILITY,
            Self::VolumeQuery => contract::TRACE_EVENT_VOLUME_QUERY,
            Self::VolumeSectorQuery => contract::TRACE_EVENT_VOLUME_SECTOR_QUERY,
            Self::MountQueued => contract::TRACE_EVENT_MOUNT_QUEUED,
            Self::MountProbe => contract::TRACE_EVENT_MOUNT_PROBE,
            Self::MountRequest => contract::TRACE_EVENT_MOUNT_REQUEST,
            Self::MountPublication => contract::TRACE_EVENT_MOUNT_PUBLICATION,
            Self::MountCompletion => contract::TRACE_EVENT_MOUNT_COMPLETION,
            Self::MountNotification => contract::TRACE_EVENT_MOUNT_NOTIFICATION,
        }
    }
}

/// Path-selection outcome kept independent from the operation's machine-readable `NTSTATUS`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OperationalOutcome {
    /// The path was selected before its effect or asynchronous continuation.
    Selected,
    /// The selected path reached its normal completion boundary.
    Completed,
    /// The selected path completed with a non-success operation status.
    Failed,
    /// The selected path transferred completion authority to an asynchronous continuation.
    Pending,
}

impl OperationalOutcome {
    /// Returns the stable payload value generated from the trace contract.
    const fn value(self) -> u32 {
        match self {
            Self::Selected => contract::TRACE_OUTCOME_SELECTED,
            Self::Completed => contract::TRACE_OUTCOME_COMPLETED,
            Self::Failed => contract::TRACE_OUTCOME_FAILED,
            Self::Pending => contract::TRACE_OUTCOME_PENDING,
        }
    }
}

/// Application event IDs from quota.man; pass data, not a callback, to the native writer.
const fn quota_payload(event: ext4_core::UserQuotaEvent) -> (u16, u32) {
    use ext4_core::UserQuotaEvent;
    match event {
        UserQuotaEvent::Threshold(uid) => (1, uid.as_u32()),
        UserQuotaEvent::Limit(uid) => (2, uid.as_u32()),
        UserQuotaEvent::Denied(uid) => (3, uid.as_u32()),
    }
}

/// Copyable, write-only capability attenuated from the unique provider registration owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub(crate) struct OperationalTrace {
    /// Nonzero ETW registration identity owned by the driver-lifetime registration.
    handle: NonZeroU64,
}

impl OperationalTrace {
    /// The Application provider shares registration lifetime with operational tracing.
    /// Logging is best effort and never changes a completed allocation or denial.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "synchronous manifest event writes borrow the UUID for one call"
        )
    )]
    pub(crate) fn record_quota(
        self,
        uuid: ext4_core::FilesystemUuid,
        event: ext4_core::UserQuotaEvent,
    ) {
        #[cfg(not(test))]
        {
            let text = crate::kernel::configuration_registry::key_text(uuid);
            let (event_id, uid) = quota_payload(event);
            // SAFETY: The mounted actor retains registration through this call. The
            // native writer copies exactly the 36 initialized UTF-16 code units.
            unsafe { ext4win_quota_write(text.as_ptr(), uid, event_id) }
        }
        #[cfg(test)]
        let _notification = (uuid, event);
    }

    /// Samples one native VPB count without file identities or kernel addresses.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the provider capability writes only the lock-observed scalar reference count"
    )]
    pub(crate) fn record_vpb_references(self, references: u32) {
        unsafe {
            // SAFETY: The driver-lifetime registration retains this handle; the native writer
            // emits the schema-defined count alone and retains no Rust storage.
            ext4win_trace_vpb_references(self.handle.get(), references);
        }
    }

    /// Returns the scalar registration identity for native stream construction.
    #[cfg(not(test))]
    pub(super) const fn handle(self) -> u64 {
        self.handle.get()
    }

    /// Records one data-free path observation without affecting filesystem completion semantics.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the ETW capability passes only driver-owned scalar payloads to native code"
        )
    )]
    pub(crate) fn record(
        self,
        path: OperationalPath,
        status: NTSTATUS,
        outcome: OperationalOutcome,
    ) {
        #[cfg(not(test))]
        unsafe {
            // SAFETY: Registration outlives every copied capability; event id, status, and outcome
            // are scalar values whose schema cannot carry user data or kernel pointers.
            ext4win_trace_write(self.handle.get(), path.event_id(), status, outcome.value());
        }
        #[cfg(test)]
        let _event = (self, path.event_id(), status, outcome.value());
    }

    /// Records the operation result while preserving its machine-readable driver status.
    pub(crate) fn record_result<T>(
        self,
        path: OperationalPath,
        result: &Result<T, crate::kernel::status::DriverError>,
    ) {
        match result {
            Ok(_) => self.record(path, STATUS_SUCCESS, OperationalOutcome::Completed),
            Err(error) => self.record(path, error.ntstatus(), OperationalOutcome::Failed),
        }
    }

    /// Records an explicit terminal status when the IRP result also carries committed progress.
    pub(crate) fn record_status(self, path: OperationalPath, status: NTSTATUS) {
        self.record(
            path,
            status,
            if status == STATUS_PENDING {
                OperationalOutcome::Pending
            } else if status >= STATUS_SUCCESS {
                OperationalOutcome::Completed
            } else {
                OperationalOutcome::Failed
            },
        );
    }

    /// Creates the inert host-test capability without exposing a production construction path.
    #[cfg(test)]
    pub(crate) const fn host_test() -> Self {
        Self {
            handle: NonZeroU64::MIN,
        }
    }
}

/// Correlates the same mount on dispatch, the control actor, and the notification worker.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MountTrace {
    /// Provider capability also transferred into the mounted volume.
    provider: OperationalTrace,
    /// ETW-generated identity, present only when the mount was admitted under capture.
    #[cfg(not(test))]
    activity: Option<wdk_sys::GUID>,
}

impl MountTrace {
    /// Captures an opaque identity without changing thread-local ETW state.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the native ETW helper initializes one writable GUID"
        )
    )]
    pub(crate) fn new(provider: OperationalTrace) -> Self {
        #[cfg(not(test))]
        let activity = {
            let mut activity = wdk_sys::GUID::default();
            // SAFETY: The provider remains registered and the output is a live native GUID.
            let status = unsafe { ext4win_trace_mount_activity(provider.handle(), &mut activity) };
            (status == STATUS_SUCCESS).then_some(activity)
        };
        Self {
            provider,
            #[cfg(not(test))]
            activity,
        }
    }

    /// Provides the driver-lifetime event capability for the published volume.
    pub(crate) const fn provider(self) -> OperationalTrace {
        self.provider
    }

    /// Emits one fixed-scalar event on this mount's activity.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the ETW writer borrows a native GUID and scalar values"
        )
    )]
    pub(crate) fn record(
        self,
        path: OperationalPath,
        status: NTSTATUS,
        outcome: OperationalOutcome,
    ) {
        #[cfg(not(test))]
        if let Some(activity) = &self.activity {
            // SAFETY: This mount retains both the live provider and the GUID through the call.
            unsafe {
                ext4win_trace_mount_write(
                    self.provider.handle(),
                    path.event_id(),
                    status,
                    outcome.value(),
                    activity,
                );
            }
        }
        #[cfg(test)]
        let _event = (self, path.event_id(), status, outcome.value());
    }

    /// Preserves the actual mount-path result independently of trace publication.
    pub(crate) fn record_status(self, path: OperationalPath, status: NTSTATUS) {
        self.record(
            path,
            status,
            if status >= STATUS_SUCCESS {
                OperationalOutcome::Completed
            } else {
                OperationalOutcome::Failed
            },
        );
    }
}

/// Unique DriverEntry-owned provider registration before it is published for DriverUnload.
pub(crate) struct OperationalTraceRegistration {
    /// Unique unregister authority until publication transfers it to DriverUnload.
    handle: Option<NonZeroU64>,
}

impl OperationalTraceRegistration {
    /// Registers the operational provider first, then quota reporting, before publishing devices.
    /// # Errors
    ///
    /// Returns either registration failure, or `STATUS_INTERNAL_ERROR` if operational registration
    /// succeeds without a handle. A failed quota registration drops the operational handle.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "DriverEntry receives the operational handle through a raw output slot and owns cleanup if quota registration then fails"
        )
    )]
    pub(crate) fn register() -> Result<Self, NTSTATUS> {
        #[cfg(not(test))]
        {
            let mut handle = 0_u64;
            let status = unsafe {
                // SAFETY: This writable scalar out parameter remains live for the synchronous call.
                ext4win_trace_register(core::ptr::addr_of_mut!(handle))
            };
            if status < STATUS_SUCCESS {
                return Err(status);
            }
            let handle = NonZeroU64::new(handle).ok_or(wdk_sys::STATUS_INTERNAL_ERROR)?;
            let registration = Self {
                handle: Some(handle),
            };
            // SAFETY: DriverEntry owns both providers. Drop unwinds both on any later error.
            let quota = unsafe { ext4win_quota_register() };
            if quota < STATUS_SUCCESS {
                return Err(quota);
            }
            Ok(registration)
        }
        #[cfg(test)]
        {
            Ok(Self {
                handle: Some(NonZeroU64::MIN),
            })
        }
    }

    /// Attenuates the registration into a copyable event-write capability.
    pub(crate) fn trace(&self) -> OperationalTrace {
        OperationalTrace {
            handle: self.handle.unwrap_or_else(|| {
                KernelWideInconsistency::driver_device_teardown_corruption().bugcheck()
            }),
        }
    }

    /// Publishes sole unregister authority only after device creation has succeeded.
    pub(crate) fn publish(mut self) {
        let handle = self.handle.take().unwrap_or_else(|| {
            KernelWideInconsistency::driver_device_teardown_corruption().bugcheck()
        });
        if PUBLISHED_OPERATIONAL_TRACE
            .compare_exchange(0, handle.get(), Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
        }
    }
}

impl Drop for OperationalTraceRegistration {
    fn drop(&mut self) {
        let Some(handle) = self.handle.take() else {
            return;
        };
        unregister(handle);
    }
}

/// Sole driver-lifetime unregister authority; copied trace capabilities cannot reach this state.
static PUBLISHED_OPERATIONAL_TRACE: AtomicU64 = AtomicU64::new(0);

/// After device and stream retirement, takes the published handle once for both providers.
pub(crate) fn unregister_published() {
    let handle = PUBLISHED_OPERATIONAL_TRACE.swap(0, Ordering::AcqRel);
    let handle = NonZeroU64::new(handle)
        .unwrap_or_else(|| KernelWideInconsistency::driver_device_teardown_corruption().bugcheck());
    OperationalTrace { handle }.record(
        OperationalPath::DriverUnload,
        STATUS_SUCCESS,
        OperationalOutcome::Selected,
    );
    unregister(handle);
}

/// Unregisters quota reporting, if present, and the operational provider. Any native cleanup
/// failure is a terminal teardown inconsistency.
#[cfg_attr(
    not(test),
    expect(
        unsafe_code,
        reason = "the native adapter consumes the operational handle and retires the associated quota registration if present"
    )
)]
fn unregister(handle: NonZeroU64) {
    #[cfg(not(test))]
    {
        let status = unsafe {
            // SAFETY: The caller uniquely consumed the still-registered nonzero handle.
            ext4win_trace_unregister(handle.get())
        };
        if status < STATUS_SUCCESS {
            KernelWideInconsistency::driver_device_teardown_corruption().bugcheck();
        }
    }
    #[cfg(test)]
    let _handle = handle;
}

#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "these declarations expose the native ETW registration and scalar event boundary"
)]
unsafe extern "system" {
    fn ext4win_quota_register() -> NTSTATUS;
    fn ext4win_quota_write(uuid: *const u16, uid: u32, event_id: u16);
    fn ext4win_trace_register(registration_handle_out: *mut u64) -> NTSTATUS;
    fn ext4win_trace_unregister(registration_handle: u64) -> NTSTATUS;
    fn ext4win_trace_write(registration_handle: u64, event_id: u16, status: NTSTATUS, outcome: u32);
    fn ext4win_trace_mount_activity(
        registration_handle: u64,
        activity: *mut wdk_sys::GUID,
    ) -> NTSTATUS;
    fn ext4win_trace_mount_write(
        registration_handle: u64,
        event_id: u16,
        status: NTSTATUS,
        outcome: u32,
        activity: *const wdk_sys::GUID,
    );
    fn ext4win_trace_vpb_references(registration_handle: u64, references: u32);
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::{OperationalOutcome, OperationalPath, OperationalTrace};

    #[test]
    fn quota_events_preserve_manifest_ids_and_uid() {
        use ext4_core::UserQuotaEvent::{Denied, Limit, Threshold};
        let uid = ext4_core::Ext4Uid::from_u32(42);
        assert_eq!(super::quota_payload(Threshold(uid)), (1, 42));
        assert_eq!(super::quota_payload(Limit(uid)), (2, 42));
        assert_eq!(super::quota_payload(Denied(uid)), (3, 42));
    }

    #[test]
    fn event_schema_has_unique_nonzero_domains() {
        let events = [
            OperationalPath::DriverInitialization,
            OperationalPath::ControlDeviceCreation,
            OperationalPath::ReactorInitialization,
            OperationalPath::DiscoverySubscription,
            OperationalPath::DiscoveryWorker,
            OperationalPath::FilesystemRegistration,
            OperationalPath::DiscoveryScan,
            OperationalPath::DiscoveryOpen,
            OperationalPath::DiscoveryPartition,
            OperationalPath::DiscoveryGeometry,
            OperationalPath::DiscoveryRead,
            OperationalPath::DiscoveryAnnouncement,
            OperationalPath::PagingRead,
            OperationalPath::PagingWrite,
            OperationalPath::RawRead,
            OperationalPath::RawWrite,
            OperationalPath::RawFlush,
            OperationalPath::ReactorRetirement,
            OperationalPath::VolumeHandlesDrain,
            OperationalPath::VolumeStreamsDrain,
            OperationalPath::VolumeRetirement,
            OperationalPath::VpbRetirement,
            OperationalPath::DriverUnload,
            OperationalPath::VolumeClose,
            OperationalPath::VolumeCloseDurability,
            OperationalPath::VolumeQuery,
            OperationalPath::VolumeSectorQuery,
            OperationalPath::MountQueued,
            OperationalPath::MountProbe,
            OperationalPath::MountRequest,
            OperationalPath::MountPublication,
            OperationalPath::MountCompletion,
            OperationalPath::MountNotification,
        ];
        for (index, event) in events.iter().enumerate() {
            assert_ne!(event.event_id(), 0);
            assert!(
                !events
                    .iter()
                    .take(index)
                    .any(|prior| prior.event_id() == event.event_id())
            );
        }
        let outcomes = [
            OperationalOutcome::Selected,
            OperationalOutcome::Completed,
            OperationalOutcome::Failed,
            OperationalOutcome::Pending,
        ];
        for (index, outcome) in outcomes.iter().enumerate() {
            assert_ne!(outcome.value(), 0);
            assert!(
                !outcomes
                    .iter()
                    .take(index)
                    .any(|prior| prior.value() == outcome.value())
            );
        }
        OperationalTrace::host_test().record(
            OperationalPath::PagingRead,
            STATUS_SUCCESS,
            OperationalOutcome::Completed,
        );
    }

    use wdk_sys::STATUS_SUCCESS;
}
