//! User quota controls shared by all mounts of a filesystem UUID.
use crate::kernel::configuration_registry::{
    ConfigurationDomain, QUERY_HEADER_BYTES, RegistryStore, SaveOutcome, key_text,
};
use crate::kernel::status::{DriverError, DriverResult};
use crate::memory::{DriverVec, ShortLock};
use crate::wire::{LittleEndianInput, LittleEndianOutput, WireOffset};
use core::num::NonZeroU64;
use ext4_core::{FilesystemUuid, QuotaBlocks, QuotaMode, QuotaPolicy, QuotaSpaceLimits};
use ext4_shared::Shared;

/// Converts a signed byte limit to quota blocks, mapping `-1` to an unbounded limit.
///
/// # Errors
/// A finite Windows limit must be positive and exactly representable in 1 KiB units.
pub(crate) fn decode_limit(native: i64) -> DriverResult<Option<QuotaBlocks>> {
    if native == -1 {
        return Ok(None);
    }
    u64::try_from(native)
        .ok()
        .filter(|bytes| bytes.is_multiple_of(1024))
        .and_then(|bytes| NonZeroU64::new(bytes >> 10))
        .map(|blocks| Some(QuotaBlocks::from_nonzero_kib(blocks)))
        .ok_or(DriverError::InvalidParameter)
}

/// Native limits use signed bytes and reserve -1 for unbounded use.
///
/// # Errors
/// An ext4 value outside signed native byte range cannot be projected.
pub(crate) fn byte_limit(limit: Option<QuotaBlocks>) -> DriverResult<i64> {
    match limit {
        None => Ok(-1),
        Some(blocks) => blocks
            .as_u64()
            .checked_mul(1024)
            .and_then(|bytes| i64::try_from(bytes).ok())
            .ok_or(DriverError::InvalidBufferSize),
    }
}

/// A complete Windows quota control record. Only user accounting is configurable.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct QuotaControl {
    /// Passed to the ext4 mutation and caller-capacity paths.
    pub(crate) policy: QuotaPolicy,
    /// Enabled notifications from the native quota flags.
    log_flags: u32,
}

/// Only crossings in the pass that reaches durable publication are visible.
/// A terminal denial excludes every earlier provisional charge in the batch.
#[derive(Default, Debug)]
pub(crate) struct Notifications {
    /// Collected only for enabled thresholds. Logging cannot veto an otherwise valid mutation.
    pub(crate) crossings: DriverVec<ext4_core::UserQuotaEvent>,
    /// Only one user can terminate the pass.
    pub(crate) denial: Option<ext4_core::Ext4Uid>,
}

impl QuotaControl {
    /// A disabled notification policy requires no observation or allocation.
    pub(crate) const fn logging(self) -> bool {
        self.log_flags != 0
    }

    /// Collect best-effort messages without making ETW resources an allocation prerequisite.
    pub(crate) fn observe(self, pending: &mut Notifications, event: ext4_core::UserQuotaEvent) {
        use ext4_core::UserQuotaEvent;
        let enabled = match event {
            UserQuotaEvent::Threshold(_) => wdk_sys::FILE_VC_LOG_QUOTA_THRESHOLD,
            UserQuotaEvent::Limit(_) | UserQuotaEvent::Denied(_) => {
                wdk_sys::FILE_VC_LOG_QUOTA_LIMIT
            }
        };
        if self.log_flags & enabled == 0 {
            return;
        }
        if let UserQuotaEvent::Denied(uid) = event {
            pending.denial = Some(uid);
        } else {
            // Pool pressure may drop diagnostics, just as a full ETW buffer can.
            let _delivery = pending.crossings.try_push(event);
        }
    }
}

/// Stored as signed byte limits followed by the validated native flags, without ABI padding.
const RECORD_BYTES: usize = 20;

impl QuotaControl {
    /// Splits the native policy flags into accounting mode and logging choices, then converts
    /// both default byte limits to whole quota blocks.
    ///
    /// # Errors
    /// Rejects disabled or unsupported modes, unknown logging bits and inexact finite limits.
    pub(crate) fn decode(threshold: i64, limit: i64, flags: u32) -> DriverResult<Self> {
        let mode = match flags & wdk_sys::FILE_VC_QUOTA_MASK {
            wdk_sys::FILE_VC_QUOTA_ENFORCE => QuotaMode::Enforce,
            wdk_sys::FILE_VC_QUOTA_TRACK => QuotaMode::Track,
            _ => return Err(DriverError::InvalidParameter),
        };
        let log_flags = flags & !wdk_sys::FILE_VC_QUOTA_MASK;
        if log_flags & !(wdk_sys::FILE_VC_LOG_QUOTA_THRESHOLD | wdk_sys::FILE_VC_LOG_QUOTA_LIMIT)
            != 0
        {
            return Err(DriverError::InvalidParameter);
        }
        Ok(Self {
            policy: QuotaPolicy {
                mode,
                defaults: QuotaSpaceLimits {
                    soft: decode_limit(threshold)?,
                    hard: decode_limit(limit)?,
                },
            },
            log_flags,
        })
    }

    /// Restores only a complete and valid UUID record.
    /// # Errors
    /// Rejects a malformed length or invalid policy before publication.
    fn restore(bytes: &[u8]) -> DriverResult<Self> {
        if bytes.len() != RECORD_BYTES {
            return Err(DriverError::InvalidBufferSize);
        }
        let input = LittleEndianInput::new(bytes);
        Self::decode(
            input.read_i64(WireOffset::new(0))?,
            input.read_i64(WireOffset::new(8))?,
            input.read_u32(WireOffset::new(16))?,
        )
    }

    /// Serializes both signed byte limits followed by the control flags, with no ABI padding.
    ///
    /// # Errors
    /// Rejects limits exceeding the signed native byte range before registry submission.
    fn record(self) -> DriverResult<[u8; RECORD_BYTES]> {
        let mut bytes = [0; RECORD_BYTES];
        let mut output = LittleEndianOutput::new(&mut bytes);
        output.write_i64(WireOffset::new(0), byte_limit(self.policy.defaults.soft)?)?;
        output.write_i64(WireOffset::new(8), byte_limit(self.policy.defaults.hard)?)?;
        output.write_u32(WireOffset::new(16), self.flags())?;
        Ok(bytes)
    }

    /// Recombines the selected accounting mode and enabled notification bits.
    pub(crate) const fn flags(self) -> u32 {
        self.log_flags
            | match self.policy.mode {
                QuotaMode::Track => wdk_sys::FILE_VC_QUOTA_TRACK,
                QuotaMode::Enforce => wdk_sys::FILE_VC_QUOTA_ENFORCE,
            }
    }
}

/// A failed set/flush can leave the persistent value uncertain. Only a confirmed
/// whole record can authorize new charges. A fresh explicit set can repair uncertainty.
#[derive(Debug)]
struct Publication {
    /// Last durable policy, absent if reconciliation failed.
    current: Option<QuotaControl>,
    /// Exclusive write reservation. Existing admissions keep their snapshot during the save.
    saving: bool,
}

/// Registry lifetime and publication are shared across remount and worker rundown.
#[derive(Debug)]
pub(crate) struct Binding {
    /// Sole key this binding can update.
    uuid: FilesystemUuid,
    /// Retained service namespace.
    registry: Shared<RegistryStore>,
    /// No native call occurs under the lock.
    publication: ShortLock<Publication>,
}

/// Control-actor membership, bound only for mounts declaring a user ledger.
#[derive(Debug)]
pub(crate) struct Catalog {
    /// Absent during unpublished construction.
    registry: Option<Shared<RegistryStore>>,
    /// One publication owner per configured or mounted UUID.
    entries: DriverVec<Shared<Binding>>,
}

impl Catalog {
    /// Unpublished catalog before driver initialization.
    pub(crate) const fn empty() -> Self {
        Self {
            registry: None,
            entries: DriverVec::new(),
        }
    }

    /// Opens the service quota store and builds the UUID catalog from complete, validated records.
    ///
    /// # Safety
    /// The loader retains the service path for the synchronous root open.
    /// # Errors
    /// Registry access, invalid or duplicate records, count overflow and resource exhaustion
    /// abort initialization before the catalog is published.
    #[expect(
        unsafe_code,
        reason = "the counted service path is valid only for this synchronous registry open"
    )]
    pub(crate) unsafe fn load(path: wdk_sys::PCUNICODE_STRING) -> DriverResult<Self> {
        // SAFETY: The loader retains the counted path until this call returns.
        let registry = unsafe { RegistryStore::open(path, ConfigurationDomain::UserQuota) }?;
        let registry = Shared::try_new(registry)?;
        let mut catalog = Self::empty();
        catalog.registry = Some(registry.try_acquire()?);
        let mut buffer = DriverVec::try_repeated_copy(0, RECORD_BYTES + QUERY_HEADER_BYTES)?;
        let mut index = 0_u32;
        while let Some(uuid) = registry.get().enumerate(index)? {
            if let Some(length) = registry.get().read(&key_text(uuid), &mut buffer)? {
                let current = QuotaControl::restore(
                    buffer
                        .as_slice()
                        .get(..length)
                        .ok_or(DriverError::InvalidBufferSize)?,
                )?;
                catalog.insert(uuid, current)?;
            }
            index = index.checked_add(1).ok_or(DriverError::InvalidBufferSize)?;
        }
        Ok(catalog)
    }

    /// Installs a new UUID binding with a retained registry root and no save in flight.
    ///
    /// # Errors
    /// Rejects duplicate UUIDs, an unopened store, or allocation and reference exhaustion.
    fn insert(&mut self, uuid: FilesystemUuid, current: QuotaControl) -> DriverResult<()> {
        if self.entries.iter().any(|entry| entry.get().uuid == uuid) {
            return Err(DriverError::InvalidParameter);
        }
        let binding = Shared::try_new(Binding {
            uuid,
            registry: self
                .registry
                .as_ref()
                .ok_or(DriverError::NotSupported)?
                .try_acquire()?,
            publication: ShortLock::new(Publication {
                current: Some(current),
                saving: false,
            }),
        })?;
        self.entries
            .try_push_owned(binding)
            .map_err(|error| error.into_parts().0)
    }

    /// Shares the UUID's existing policy across mounts or inserts defaults for a new UUID.
    ///
    /// # Errors
    /// Returns catalog insertion or reference acquisition failures before exposing a binding.
    pub(crate) fn bind(&mut self, uuid: FilesystemUuid) -> DriverResult<Shared<Binding>> {
        if let Some(entry) = self.entries.iter().find(|entry| entry.get().uuid == uuid) {
            return Ok(entry.try_acquire()?);
        }
        self.insert(uuid, QuotaControl::default())?;
        Ok(self
            .entries
            .as_slice()
            .last()
            .ok_or(DriverError::InternalInvariantViolation)?
            .try_acquire()?)
    }
}

impl Binding {
    /// Associates the user-ledger event with the registry identity of this mounted volume.
    pub(crate) fn report(
        &self,
        trace: crate::kernel::operational_trace::OperationalTrace,
        event: ext4_core::UserQuotaEvent,
    ) {
        trace.record_quota(self.uuid, event);
    }

    /// Reads the last confirmed policy, including while a replacement is pending.
    ///
    /// # Errors
    /// Returns `DeviceBusy` if an ambiguous save could not be reconciled.
    pub(crate) fn snapshot(&self) -> DriverResult<QuotaControl> {
        self.publication
            .with(|state| state.current.ok_or(DriverError::DeviceBusy))
    }
}

/// Exclusive UUID replacement. Dropping unsubmitted work releases the reservation.
#[derive(Debug)]
pub(crate) struct Save {
    /// Pins the UUID slot and its registry handle through passive completion.
    binding: Shared<Binding>,
    /// Prevalidated successor.
    next: QuotaControl,
    /// Whole value prepared before reservation.
    record: [u8; RECORD_BYTES],
    /// Preallocated reconciliation storage for ambiguous native failures.
    buffer: DriverVec<u8>,
}

impl Save {
    /// Encodes the next policy and reserves the UUID's single save slot. Dropping the work
    /// also releases that reservation if it never reaches the passive worker.
    ///
    /// # Errors
    /// Rejects unrepresentable limits, a concurrent save or resource exhaustion.
    pub(crate) fn prepare(
        binding: &Shared<Binding>,
        next: QuotaControl,
    ) -> DriverResult<alloc::boxed::Box<Self>> {
        let record = next.record()?;
        let buffer = DriverVec::try_repeated_copy(0, RECORD_BYTES + QUERY_HEADER_BYTES)?;
        let binding = binding.try_acquire()?;
        binding.get().publication.with(|state| {
            if state.saving {
                return Err(DriverError::DeviceBusy);
            }
            state.saving = true;
            Ok(())
        })?;
        let work = Self {
            binding,
            next,
            record,
            buffer,
        };
        crate::memory::boxed_try_with(|| Ok(work))
    }

    /// Publishes the policy after a durable save. A definite failure leaves the last policy
    /// intact. An uncertain outcome requires a successful read and flush even if the IRP was
    /// cancelled; otherwise new snapshots stay unavailable until a confirmed replacement.
    ///
    /// # Errors
    /// Returns the original registry failure for either unsuccessful outcome, even if the
    /// readback and flush established a usable policy.
    pub(crate) fn execute(mut self) -> DriverResult<()> {
        let binding = self.binding.get();
        let registry = binding.registry.get();
        let key = key_text(binding.uuid);
        let (outcome, status) = registry.save(&key, &self.record);
        let current = match outcome {
            SaveOutcome::Durable => Some(self.next),
            SaveOutcome::NotSaved => return Err(DriverError::RegistryFailure(status)),
            SaveOutcome::Unknown => {
                let observed = registry.read(&key, &mut self.buffer).and_then(|length| {
                    let value = match length {
                        Some(length) => QuotaControl::restore(
                            self.buffer
                                .as_slice()
                                .get(..length)
                                .ok_or(DriverError::InvalidBufferSize)?,
                        )?,
                        None => QuotaControl::default(),
                    };
                    registry.flush(&key)?;
                    Ok(value)
                });
                // Unknown remains closed to new admissions until an explicit durable replacement.
                observed.ok()
            }
        };
        binding.publication.with(|state| state.current = current);
        if outcome == SaveOutcome::Durable {
            Ok(())
        } else {
            Err(DriverError::RegistryFailure(status))
        }
    }
}

impl Drop for Save {
    fn drop(&mut self) {
        self.binding
            .get()
            .publication
            .with(|state| state.saving = false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Fails if either logging bit selects the other category or a denial enters the commit list.
    #[test]
    fn native_flags_select_committed_crossings_and_terminal_denials() {
        use ext4_core::UserQuotaEvent::{Denied, Limit, Threshold};
        let uid = ext4_core::Ext4Uid::from_u32(42);
        for (flag, expected, refused) in [
            (wdk_sys::FILE_VC_LOG_QUOTA_THRESHOLD, Threshold(uid), None),
            (wdk_sys::FILE_VC_LOG_QUOTA_LIMIT, Limit(uid), Some(uid)),
        ] {
            let control = QuotaControl {
                log_flags: flag,
                ..QuotaControl::default()
            };
            let mut pending = Notifications::default();
            for event in [Threshold(uid), Limit(uid), Denied(uid)] {
                control.observe(&mut pending, event);
            }
            assert_eq!(pending.crossings.as_slice(), &[expected]);
            assert_eq!(pending.denial, refused);
        }
        assert!(!QuotaControl::default().logging());
    }

    /// # Errors
    /// Returns record encoding or kernel allocation failures.
    /// # Panics
    /// Fails if UUID isolation, restoration or reservation cancellation is lost.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "UUID aliasing and reservation failures are assertion failures independent of pool setup"
    )]
    fn remount_observes_one_policy_and_failed_work_releases_the_uuid() -> DriverResult<()> {
        let mut catalog = Catalog::empty();
        catalog.registry = Some(Shared::try_new(RegistryStore {})?);
        let uuid = FilesystemUuid::from_bytes([7; 16]);
        let flags = wdk_sys::FILE_VC_QUOTA_TRACK | wdk_sys::FILE_VC_LOG_QUOTA_THRESHOLD;
        let current = QuotaControl::decode(2048, -1, flags)?;
        let bytes = current.record()?;
        assert_eq!(QuotaControl::restore(&bytes)?, current);
        assert_eq!(
            QuotaControl::restore(&[]),
            Err(DriverError::InvalidBufferSize)
        );
        catalog.insert(uuid, QuotaControl::restore(&bytes)?)?;
        let first = catalog.bind(uuid)?;
        let second = catalog.bind(uuid)?;
        let other = catalog.bind(FilesystemUuid::from_bytes([8; 16]))?;
        let next = QuotaControl::default();
        let pending = Save::prepare(&first, next)?;
        assert_eq!(second.get().snapshot()?, current);
        assert_eq!(other.get().snapshot()?, next);
        assert_eq!(
            Save::prepare(&second, next).err(),
            Some(DriverError::DeviceBusy)
        );
        drop(pending);
        let failed = Save::prepare(&second, next)?;
        assert_eq!(
            failed.execute(),
            Err(DriverError::RegistryFailure(
                DriverError::NotSupported.ntstatus()
            ))
        );
        assert_eq!(first.get().snapshot()?, current);
        let _retry = Save::prepare(&first, next)?;
        Ok(())
    }
}
