//! Mount-policy and directory-comparison controls shared by the driver and administrator tools.
//!
//! A saved policy selects future mounts. Existing sessions retain the authority fixed before
//! recovery; a successful save never changes the media authority of an existing session.
#![no_std]
#![forbid(unsafe_code)]
pub mod attributes;
pub mod quota;
pub mod stat;
use ext4_core::{FilesystemUuid, MountAccess, ReadOnlyRecovery, RecoveryMemoryLimit};

/// Committed ext4 flags, inode generation and project on the opened object.
pub const QUERY_INODE_ATTRIBUTES_FSCTL: u32 = 0x0009_2428;
/// Empty-directory comparison transition; the driver requires retained attribute-write access.
pub const SET_DIRECTORY_CASEFOLD_FSCTL: u32 = 0x0009_2418;
/// Committed flags, generation, project presence tag and project number.
pub const INODE_ATTRIBUTES_BYTES: usize = 16;

/// Serializes the four words independently of host layout.
pub fn encode_inode_attributes(value: ext4_core::InodeAttributes) -> [u8; INODE_ATTRIBUTES_BYTES] {
    let mut bytes = [0; INODE_ATTRIBUTES_BYTES];
    let fields = [
        value.flags,
        value.generation.as_u32(),
        u32::from(value.project_id.is_some()),
        value.project_id.map_or(0, ext4_core::Ext4ProjectId::as_u32),
    ];
    for (out, byte) in bytes
        .iter_mut()
        .zip(fields.into_iter().flat_map(u32::to_le_bytes))
    {
        *out = byte;
    }
    bytes
}

/// Decodes an observation without treating project zero as a feature probe.
/// # Errors
/// Rejects invalid lengths, unknown tags and nonzero payloads for absent projects.
pub fn decode_inode_attributes(bytes: &[u8]) -> Result<ext4_core::InodeAttributes, Error> {
    if bytes.len() != INODE_ATTRIBUTES_BYTES {
        return Err(Error::MalformedEncoding);
    }
    let project_id = match (
        u32::from_le_bytes(field(bytes, 8)?),
        u32::from_le_bytes(field(bytes, 12)?),
    ) {
        (0, 0) => None,
        (1, id) => Some(ext4_core::Ext4ProjectId::from_u32(id)),
        _ => return Err(Error::MalformedEncoding),
    };
    Ok(ext4_core::InodeAttributes {
        flags: u32::from_le_bytes(field(bytes, 0)?),
        generation: ext4_core::InodeGeneration::from_u32(u32::from_le_bytes(field(bytes, 4)?)),
        project_id,
    })
}

/// Complete directory comparison transition input.
pub const CASEFOLD_STATE_BYTES: usize = 4;

/// Buffered mounted-volume discard requiring a writable volume handle and management privilege.
pub const TRIM_VOLUME_FSCTL: u32 = 0x0009_a420;
/// Complete progress observation, including a stopped or uncertain physical batch.
pub const TRIM_REPLY_BYTES: usize = 64;

/// Buffered observation of declared ext4 features through a mounted filesystem handle.
pub const QUERY_FEATURES_FSCTL: u32 = 0x0009_2424;
/// Complete declared-feature observation; no native structure layout crosses the boundary.
pub const FEATURES_REPLY_BYTES: usize = 48;

/// Format declarations and admitted session access do not grant current mutation permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FeaturesState {
    /// Filesystem UUID in ext4 byte order.
    pub uuid: FilesystemUuid,
    /// Media access fixed before recovery, independent of later reliability or ownership loss.
    pub admitted_access: AccessMode,
    /// Complete on-disk masks from one committed metadata view.
    pub declared: ext4_core::FilesystemFeatures,
}
impl FeaturesState {
    /// Produces a fixed-size observation with reserved bytes initialized to zero.
    pub fn encode(self) -> [u8; FEATURES_REPLY_BYTES] {
        let mut bytes = [0; FEATURES_REPLY_BYTES];
        let access: u32 = match self.admitted_access {
            AccessMode::ReadWrite => 0,
            AccessMode::ReadOnly => 1,
        };
        let fields = b"E4VF\x01\0\0\0"
            .iter()
            .copied()
            .chain(self.uuid.bytes())
            .chain(access.to_le_bytes())
            .chain(self.declared.compatible.bits().to_le_bytes())
            .chain(self.declared.incompatible.bits().to_le_bytes())
            .chain(self.declared.read_only_compatible.bits().to_le_bytes());
        for (destination, source) in bytes.iter_mut().zip(fields) {
            *destination = source;
        }
        bytes
    }
    /// Preserves unknown feature bits as observations without using them for mount admission.
    /// # Errors
    /// Rejects malformed length, unsupported protocol version, access tags and reserved fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != FEATURES_REPLY_BYTES
            || bytes.get(..8) != Some(b"E4VF\x01\0\0\0")
            || bytes
                .get(40..)
                .is_none_or(|reserved| reserved.iter().any(|byte| *byte != 0))
        {
            return Err(Error::MalformedEncoding);
        }
        let admitted_access = match u32::from_le_bytes(field(bytes, 24)?) {
            0 => AccessMode::ReadWrite,
            1 => AccessMode::ReadOnly,
            _ => return Err(Error::MalformedEncoding),
        };
        Ok(Self {
            uuid: FilesystemUuid::from_bytes(field(bytes, 8)?),
            admitted_access,
            declared: ext4_core::FilesystemFeatures {
                compatible: ext4_core::CompatibleFeatures::from_bits(u32::from_le_bytes(field(
                    bytes, 28,
                )?)),
                incompatible: ext4_core::IncompatibleFeatures::from_bits(u32::from_le_bytes(
                    field(bytes, 32)?,
                )),
                read_only_compatible: ext4_core::ReadOnlyCompatibleFeatures::from_bits(
                    u32::from_le_bytes(field(bytes, 36)?),
                ),
            },
        })
    }
}

/// One validated, half-open filesystem byte window for a discard scan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrimBounds {
    /// First byte eligible for discard.
    offset: ext4_core::ByteOffset,
    /// Exclusive upper limit before clipping to the mounted filesystem.
    end: ext4_core::ByteOffset,
    /// Shorter aligned free runs are skipped.
    minimum: u64,
}

impl TrimBounds {
    /// Omitted length selects through the end of the filesystem.
    /// # Errors
    /// Returns malformed encoding for empty, overflowing or unrepresentable windows.
    pub fn new(offset: u64, length: Option<u64>, minimum: u64) -> Result<Self, Error> {
        let end = match length {
            Some(bytes) => offset.checked_add(bytes).ok_or(Error::MalformedEncoding)?,
            None => u64::MAX,
        };
        let bounds = Self {
            offset: ext4_core::ByteOffset::new(offset),
            end: ext4_core::ByteOffset::new(end),
            minimum,
        };
        bounds.cursor()?;
        Ok(bounds)
    }

    /// # Errors
    /// The free-space scanner must be able to admit a run at the requested minimum.
    pub fn cursor(self) -> Result<ext4_core::TrimCursor, Error> {
        ext4_core::TrimCursor::bounded(self.offset, self.end, self.minimum)
            .map_err(|_| Error::MalformedEncoding)
    }

    /// Fixed-width byte coordinates have the same meaning for 32-bit and native callers.
    pub fn encode(self) -> [u8; 24] {
        let mut bytes = [0; 24];
        for (out, byte) in bytes.iter_mut().zip(
            self.offset
                .get()
                .to_le_bytes()
                .into_iter()
                .chain(self.end.get().to_le_bytes())
                .chain(self.minimum.to_le_bytes()),
        ) {
            *out = byte;
        }
        bytes
    }

    /// # Errors
    /// Rejects truncated, extended, reversed or empty ranges before issuing any discard.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 24 {
            return Err(Error::MalformedEncoding);
        }
        let offset = u64::from_le_bytes(field(bytes, 0)?);
        let end = u64::from_le_bytes(field(bytes, 8)?);
        let length = end.checked_sub(offset).ok_or(Error::MalformedEncoding)?;
        Self::new(offset, Some(length), u64::from_le_bytes(field(bytes, 16)?))
    }
}

/// Terminal reason is separate from acknowledged or uncertain physical byte counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrimOutcome {
    /// The scan reached the filesystem end; device acknowledgment does not imply zero-read behavior.
    Complete,
    /// Discard is not supported by the lower stack.
    Unsupported,
    /// Cancellation stopped this scan, possibly after acknowledged or uncertain batches.
    Cancelled,
    /// A native, metadata, ownership or resource failure stopped the scan.
    Failed,
}
/// Physical progress remains observable even when an administrative operation stops with failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrimReport {
    /// Mounted filesystem identity in ext4 byte order.
    pub uuid: FilesystemUuid,
    /// Terminal reason; it never implies zero progress by itself.
    pub outcome: TrimOutcome,
    /// Native or protocol failure status, zero after a completed scan.
    pub status: i32,
    /// Prefix of physical bytes acknowledged by completed lower commands.
    pub acknowledged_bytes: u64,
    /// Last batch whose lower execution ended without a reliable acknowledgment.
    pub uncertain_bytes: u64,
}
impl TrimReport {
    /// Preallocated fixed reply; an effect-bearing operation needs no final allocation.
    pub fn encode(self) -> [u8; TRIM_REPLY_BYTES] {
        let mut bytes = [0; TRIM_REPLY_BYTES];
        let outcome: u32 = match self.outcome {
            TrimOutcome::Complete => 0,
            TrimOutcome::Unsupported => 1,
            TrimOutcome::Cancelled => 2,
            TrimOutcome::Failed => 3,
        };
        let fields = b"E4TR\x01\0\0\0"
            .iter()
            .copied()
            .chain(self.uuid.bytes())
            .chain(outcome.to_le_bytes())
            .chain(self.status.to_le_bytes())
            .chain(self.acknowledged_bytes.to_le_bytes())
            .chain(self.uncertain_bytes.to_le_bytes());
        for (destination, source) in bytes.iter_mut().zip(fields) {
            *destination = source;
        }
        bytes
    }
    /// Validates a complete reply before exposing progress or deciding whether to start another scan.
    /// # Errors
    /// Rejects unknown tags, invalid reserved fields, impossible successful uncertainty and overflow.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != TRIM_REPLY_BYTES
            || bytes.get(..8) != Some(b"E4TR\x01\0\0\0")
            || bytes
                .get(48..)
                .is_none_or(|reserved| reserved.iter().any(|byte| *byte != 0))
        {
            return Err(Error::MalformedEncoding);
        }
        let outcome = match u32::from_le_bytes(field(bytes, 24)?) {
            0 => TrimOutcome::Complete,
            1 => TrimOutcome::Unsupported,
            2 => TrimOutcome::Cancelled,
            3 => TrimOutcome::Failed,
            _ => return Err(Error::MalformedEncoding),
        };
        let status = i32::from_le_bytes(field(bytes, 28)?);
        let acknowledged_bytes = u64::from_le_bytes(field(bytes, 32)?);
        let uncertain_bytes = u64::from_le_bytes(field(bytes, 40)?);
        if (outcome == TrimOutcome::Complete && (status != 0 || uncertain_bytes != 0))
            || acknowledged_bytes.checked_add(uncertain_bytes).is_none()
        {
            return Err(Error::MalformedEncoding);
        }
        Ok(Self {
            uuid: FilesystemUuid::from_bytes(field(bytes, 8)?),
            outcome,
            status,
            acknowledged_bytes,
            uncertain_bytes,
        })
    }
}

/// Encodes a directory comparison selection independently of native structure layout.
pub const fn encode_casefold(state: ext4_core::DirectoryCasefold) -> [u8; CASEFOLD_STATE_BYTES] {
    match state {
        ext4_core::DirectoryCasefold::Disabled => 0_u32.to_le_bytes(),
        ext4_core::DirectoryCasefold::Enabled => 1_u32.to_le_bytes(),
    }
}
/// Decodes exactly one supported comparison selection before mutation admission.
/// # Errors
/// Rejects truncated, extended or unknown state tags.
pub fn decode_casefold(bytes: &[u8]) -> Result<ext4_core::DirectoryCasefold, Error> {
    let tag = u32::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_error| Error::MalformedEncoding)?,
    );
    match tag {
        0 => Ok(ext4_core::DirectoryCasefold::Disabled),
        1 => Ok(ext4_core::DirectoryCasefold::Enabled),
        _ => Err(Error::MalformedEncoding),
    }
}

/// Buffered query requiring readable administrator control access.
pub const QUERY_POLICY_IOCTL: u32 = 0x0008_6014;
/// Buffered generation-checked save requiring writable administrator control access.
pub const REPLACE_POLICY_IOCTL: u32 = 0x0008_a018;
/// Complete persistent record size.
pub const POLICY_RECORD_BYTES: usize = 56;
/// Complete persistence observation size.
pub const POLICY_REPLY_BYTES: usize = 72;

/// Validation failure before persistence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed encoding, unsupported tag or nonzero reserved field.
    MalformedEncoding,
    /// A successor cannot have a zero or exhausted generation.
    InvalidGeneration,
    /// Recovery budget is zero or cannot be represented on the target.
    RecoveryBudget,
}
/// Media authority selected for a future mount.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessMode {
    /// Journaled writes after successful admission.
    ReadWrite,
    /// Filesystem mutations are denied after mount recovery.
    ReadOnly,
}
/// Sole authority for access decisions on one mounted volume.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityModel {
    /// Stored or inherited Windows security descriptors. Inode owner, mode and POSIX ACL
    /// take no part in a decision.
    Nt,
    /// Inode owner, mode and POSIX ACL projected through the identity mapping. Stored
    /// Windows descriptors are retained but never consulted.
    Posix,
}
/// Authoritative policy and durable-selection generation for one ext4 UUID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicySnapshot {
    /// UUID in ext4 byte order.
    pub uuid: FilesystemUuid,
    /// Zero denotes unsaved defaults; persisted records have positive generations.
    pub generation: u64,
    /// Policy copied into each admitted session.
    pub policy: MountAccess,
    /// Access authority copied into each admitted session.
    pub security: SecurityModel,
}
impl PolicySnapshot {
    /// Unsaved defaults for one filesystem identity.
    pub const fn defaults(uuid: FilesystemUuid) -> Self {
        Self {
            uuid,
            generation: 0,
            policy: MountAccess::ReadWrite,
            security: SecurityModel::Nt,
        }
    }
    /// Encodes the entire persistent value without allocation or native-layout dependence.
    pub fn encode(self) -> [u8; POLICY_RECORD_BYTES] {
        let mut bytes = [0; POLICY_RECORD_BYTES];
        let (access, recovery, budget): (u32, u32, u64) = match self.policy {
            MountAccess::ReadWrite => (0, 0, 0),
            MountAccess::ReadOnly {
                recovery: ReadOnlyRecovery::Replay,
            } => (1, 0, 0),
            MountAccess::ReadOnly {
                recovery: ReadOnlyRecovery::NoLoad,
            } => (1, 1, 0),
            MountAccess::ReadOnly {
                recovery: ReadOnlyRecovery::Memory { limit },
            } => (1, 2, u64::try_from(limit.bytes()).unwrap_or(u64::MAX)),
        };
        let security: u32 = match self.security {
            SecurityModel::Nt => 0,
            SecurityModel::Posix => 1,
        };
        let fields = b"E4MP\x01\0\0\0"
            .iter()
            .copied()
            .chain(self.uuid.bytes())
            .chain(self.generation.to_le_bytes())
            .chain(access.to_le_bytes())
            .chain(recovery.to_le_bytes())
            .chain(budget.to_le_bytes())
            .chain(security.to_le_bytes());
        for (target, value) in bytes.iter_mut().zip(fields) {
            *target = value;
        }
        bytes
    }
    /// Decodes an exact complete record and establishes policy invariants.
    /// # Errors
    /// Rejects unsupported versions, reserved fields, unknown tags and invalid budgets.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != POLICY_RECORD_BYTES
            || bytes.get(..8) != Some(b"E4MP\x01\0\0\0")
            || bytes
                .get(52..)
                .is_none_or(|reserved| reserved.iter().any(|v| *v != 0))
        {
            return Err(Error::MalformedEncoding);
        }
        let budget = u64::from_le_bytes(field(bytes, 40)?);
        // A zero recovery tag selects ordinary replay regardless of a dormant stored budget.
        let policy = match (
            u32::from_le_bytes(field(bytes, 32)?),
            u32::from_le_bytes(field(bytes, 36)?),
        ) {
            (0, 0) => MountAccess::ReadWrite,
            (1, 0) => MountAccess::ReadOnly {
                recovery: ReadOnlyRecovery::Replay,
            },
            (1, 1) if budget == 0 => MountAccess::ReadOnly {
                recovery: ReadOnlyRecovery::NoLoad,
            },
            (1, 2) => MountAccess::ReadOnly {
                recovery: ReadOnlyRecovery::Memory {
                    limit: RecoveryMemoryLimit::new(
                        usize::try_from(budget).map_err(|_| Error::RecoveryBudget)?,
                    )
                    .map_err(|_| Error::RecoveryBudget)?,
                },
            },
            _ => return Err(Error::MalformedEncoding),
        };
        let security = match u32::from_le_bytes(field(bytes, 48)?) {
            0 => SecurityModel::Nt,
            1 => SecurityModel::Posix,
            _ => return Err(Error::MalformedEncoding),
        };
        Ok(Self {
            uuid: FilesystemUuid::from_bytes(field(bytes, 8)?),
            generation: u64::from_le_bytes(field(bytes, 24)?),
            policy,
            security,
        })
    }
}
/// Save result independent of transport acknowledgement and existing session authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyOutcome {
    /// No record effect was accepted.
    NotSaved,
    /// The reported snapshot is durable and selectable by subsequent mounts.
    Saved,
    /// A persistent effect may exist; mount selection requires reconciliation.
    Unknown,
    /// The expected predecessor no longer holds.
    Conflict,
}
/// Complete observed persistence facts; mounted sessions remain independent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyState {
    /// Last authoritative outcome.
    pub outcome: PolicyOutcome,
    /// Native failure status or zero.
    pub status: i32,
    /// Last known durable snapshot, or unsaved defaults.
    pub selected: PolicySnapshot,
}
impl PolicyState {
    /// Completes a fixed-size reply without post-effect allocation.
    pub fn encode(self) -> [u8; POLICY_REPLY_BYTES] {
        let mut bytes = [0; POLICY_REPLY_BYTES];
        let outcome: u32 = match self.outcome {
            PolicyOutcome::NotSaved => 0,
            PolicyOutcome::Saved => 1,
            PolicyOutcome::Unknown => 2,
            PolicyOutcome::Conflict => 3,
        };
        let fields = b"E4PS\x01\0\0\0"
            .iter()
            .copied()
            .chain(outcome.to_le_bytes())
            .chain(self.status.to_le_bytes())
            .chain(self.selected.encode());
        for (target, value) in bytes.iter_mut().zip(fields) {
            *target = value;
        }
        bytes
    }
    /// Decodes a complete observation.
    /// # Errors
    /// Rejects malformed headers, outcome tags or policy records.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != POLICY_REPLY_BYTES || bytes.get(..8) != Some(b"E4PS\x01\0\0\0") {
            return Err(Error::MalformedEncoding);
        }
        let outcome = match u32::from_le_bytes(field(bytes, 8)?) {
            0 => PolicyOutcome::NotSaved,
            1 => PolicyOutcome::Saved,
            2 => PolicyOutcome::Unknown,
            3 => PolicyOutcome::Conflict,
            _ => return Err(Error::MalformedEncoding),
        };
        Ok(Self {
            outcome,
            status: i32::from_le_bytes(field(bytes, 12)?),
            selected: PolicySnapshot::decode(bytes.get(16..).ok_or(Error::MalformedEncoding)?)?,
        })
    }
}
/// Validated CAS successor; the encoded generation uniquely defines its predecessor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyReplacement {
    /// Positive generation established before admission.
    next: PolicySnapshot,
}
impl PolicyReplacement {
    /// Prepares a whole replacement before any persistent effect.
    /// # Errors
    /// Rejects generation exhaustion.
    pub fn new(
        previous: u64,
        uuid: FilesystemUuid,
        policy: MountAccess,
        security: SecurityModel,
    ) -> Result<Self, Error> {
        Ok(Self {
            next: PolicySnapshot {
                uuid,
                generation: previous.checked_add(1).ok_or(Error::InvalidGeneration)?,
                policy,
                security,
            },
        })
    }
    /// Expected predecessor checked under exclusive UUID update admission.
    pub const fn expected_generation(self) -> u64 {
        self.next.generation.saturating_sub(1)
    }
    /// Complete validated successor.
    pub const fn next(self) -> PolicySnapshot {
        self.next
    }
    /// Binds a save acknowledgement to the requested UUID and exact successor.
    /// # Errors
    /// A malformed or unrelated reply leaves the submitted replacement unacknowledged.
    pub fn decode_reply(self, bytes: &[u8]) -> Result<PolicyState, Error> {
        let state = PolicyState::decode(bytes)?;
        if state.selected.uuid != self.next.uuid
            || (state.outcome == PolicyOutcome::Saved
                && (state.status != 0 || state.selected != self.next))
        {
            return Err(Error::MalformedEncoding);
        }
        Ok(state)
    }
    /// Encodes a whole-record replacement.
    pub fn encode(self) -> [u8; POLICY_RECORD_BYTES] {
        self.next.encode()
    }
    /// Establishes an immediate predecessor for a decoded successor.
    /// # Errors
    /// Rejects malformed records and generation zero.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let next = PolicySnapshot::decode(bytes)?;
        if next.generation == 0 {
            return Err(Error::InvalidGeneration);
        }
        Ok(Self { next })
    }
}
/// Copies a checked fixed-width wire field.
/// # Errors
/// Rejects truncation and invalid offsets.
fn field<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], Error> {
    let end = offset.checked_add(N).ok_or(Error::MalformedEncoding)?;
    bytes
        .get(offset..end)
        .ok_or(Error::MalformedEncoding)?
        .try_into()
        .map_err(|_| Error::MalformedEncoding)
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    #[test]
    fn recovery_selection_is_explicit_and_persistent() {
        use ext4_core::{MountAccess, ReadOnlyRecovery, RecoveryMemoryLimit};
        let mut snapshot =
            super::PolicySnapshot::defaults(ext4_core::FilesystemUuid::from_bytes([7; 16]));
        for recovery in [
            ReadOnlyRecovery::Replay,
            ReadOnlyRecovery::NoLoad,
            ReadOnlyRecovery::Memory {
                limit: RecoveryMemoryLimit::DEFAULT,
            },
        ] {
            snapshot.policy = MountAccess::ReadOnly { recovery };
            assert_eq!(
                super::PolicySnapshot::decode(&snapshot.encode()),
                Ok(snapshot)
            );
        }
        let mut stored = snapshot.encode();
        if let Some(tag) = stored.get_mut(36..40) {
            tag.fill(0);
        }
        snapshot.policy = MountAccess::ReadOnly {
            recovery: ReadOnlyRecovery::Replay,
        };
        assert_eq!(super::PolicySnapshot::decode(&stored), Ok(snapshot));
        if let Some(tag) = stored.get_mut(36) {
            *tag = 2;
        }
        if let Some(budget) = stored.get_mut(40..48) {
            budget.fill(0);
        }
        assert_eq!(
            super::PolicySnapshot::decode(&stored),
            Err(super::Error::RecoveryBudget)
        );
    }
    use super::*;
    #[test]
    fn declared_features_have_independent_wire_domains() {
        let vector = [
            b'E', b'4', b'V', b'F', 1, 0, 0, 0, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 1,
            0, 0, 0, 0, 4, 0, 128, 0, 4, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let state = FeaturesState {
            uuid: FilesystemUuid::from_bytes([7; 16]),
            admitted_access: AccessMode::ReadOnly,
            declared: ext4_core::FilesystemFeatures {
                compatible: ext4_core::CompatibleFeatures::from_bits(0x8000_0400),
                incompatible: ext4_core::IncompatibleFeatures::from_bits(0x0400),
                read_only_compatible: ext4_core::ReadOnlyCompatibleFeatures::from_bits(0x0400),
            },
        };
        assert_eq!(state.encode(), vector);
        assert_eq!(FeaturesState::decode(&vector), Ok(state));
        for feature in [
            ext4_core::FilesystemFeature::FastCommit,
            ext4_core::FilesystemFeature::AttributeValueInodes,
            ext4_core::FilesystemFeature::MetadataChecksums,
        ] {
            assert!(state.declared.contains(feature));
        }
        assert!(
            !state
                .declared
                .contains(ext4_core::FilesystemFeature::Casefold)
        );
        for offset in [0, 4, 24, 40] {
            let mut invalid = vector;
            if let Some(value) = invalid.get_mut(offset) {
                *value = 9;
            }
            assert_eq!(
                FeaturesState::decode(&invalid),
                Err(Error::MalformedEncoding)
            );
        }
        assert_eq!(
            FeaturesState::decode(&vector[..47]),
            Err(Error::MalformedEncoding)
        );
    }
    #[test]
    fn discard_windows_use_exclusive_byte_limits() {
        let bytes = [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0,
        ];
        let range = TrimBounds::new(1, Some(65535), 4096);
        assert_eq!(range.map(TrimBounds::encode), Ok(bytes));
        assert_eq!(TrimBounds::decode(&bytes), range);
        assert!(TrimBounds::decode(&[]).is_err());
        assert!(TrimBounds::decode(&[0; 24]).is_err());
        assert!(TrimBounds::new(1, Some(u64::MAX), 0).is_err());
        assert!(TrimBounds::new(0, None, ext4_core::TRIM_BATCH_BYTES.saturating_add(1)).is_err());
    }
    #[test]
    fn trim_progress_wire_contract() {
        let report = TrimReport {
            uuid: FilesystemUuid::from_bytes([7; 16]),
            outcome: TrimOutcome::Cancelled,
            status: -1,
            acknowledged_bytes: 4096,
            uncertain_bytes: 512,
        };
        let mut vector = [0; TRIM_REPLY_BYTES];
        for (destination, source) in vector.iter_mut().zip(b"E4TR\x01\0\0\0") {
            *destination = *source;
        }
        vector[8..24].fill(7);
        vector[24] = 2;
        vector[28..32].fill(0xff);
        vector[33] = 0x10;
        vector[41] = 2;
        assert_eq!(report.encode(), vector);
        assert_eq!(TrimReport::decode(&vector), Ok(report));
        for bytes in [&vector[..63], &[0; 65][..]] {
            assert_eq!(TrimReport::decode(bytes), Err(Error::MalformedEncoding));
        }
        for position in [0, 4, 24, 48] {
            let mut invalid = vector;
            if let Some(value) = invalid.get_mut(position) {
                *value = 9;
            }
            assert_eq!(TrimReport::decode(&invalid), Err(Error::MalformedEncoding));
        }
        let mut invalid = vector;
        invalid[24] = 0;
        assert_eq!(TrimReport::decode(&invalid), Err(Error::MalformedEncoding));
        invalid[28..32].fill(0);
        assert_eq!(TrimReport::decode(&invalid), Err(Error::MalformedEncoding));
        invalid[40..48].fill(0);
        assert!(TrimReport::decode(&invalid).is_ok());
        invalid = vector;
        invalid[32..40].fill(0xff);
        assert_eq!(TrimReport::decode(&invalid), Err(Error::MalformedEncoding));
    }
    #[test]
    fn inode_attribute_reply_distinguishes_absence_from_project_zero() {
        let wire = [0, 0, 0, 32, 1, 2, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        let value = ext4_core::InodeAttributes {
            flags: 0x2000_0000,
            generation: ext4_core::InodeGeneration::from_u32(513),
            project_id: Some(ext4_core::Ext4ProjectId::DEFAULT_PROJECT),
        };
        assert_eq!(super::encode_inode_attributes(value), wire);
        assert_eq!(super::decode_inode_attributes(&wire), Ok(value));
        assert_eq!(
            super::decode_inode_attributes(&[0; 16]).map(|a| a.project_id),
            Ok(None)
        );
        assert_eq!(
            super::decode_inode_attributes(&[0; 15]),
            Err(Error::MalformedEncoding)
        );
        assert_eq!(
            super::decode_inode_attributes(&[1; 16]),
            Err(Error::MalformedEncoding)
        );
    }

    #[test]
    fn directory_casefold_wire_contract() {
        assert_eq!(
            encode_casefold(ext4_core::DirectoryCasefold::Enabled),
            [1, 0, 0, 0]
        );
        assert_eq!(
            decode_casefold(&[0; 4]),
            Ok(ext4_core::DirectoryCasefold::Disabled)
        );
        for bytes in [&[2, 0, 0, 0][..], &[1, 0, 0][..], &[1, 0, 0, 0, 0][..]] {
            assert_eq!(decode_casefold(bytes), Err(Error::MalformedEncoding));
        }
    }

    #[test]
    fn only_the_requested_policy_can_acknowledge_a_save() {
        let uuid = FilesystemUuid::from_bytes([8; 16]);
        let request = PolicyReplacement {
            next: PolicySnapshot {
                generation: 8,
                uuid,
                policy: MountAccess::ReadWrite,
                security: SecurityModel::Posix,
            },
        };
        let mut reply = PolicyState {
            selected: request.next(),
            status: 0,
            outcome: PolicyOutcome::Saved,
        };
        assert_eq!(request.decode_reply(&reply.encode()), Ok(reply));
        reply.selected.generation = 7;
        assert_eq!(
            request.decode_reply(&reply.encode()),
            Err(Error::MalformedEncoding)
        );
        reply.outcome = PolicyOutcome::NotSaved;
        reply.status = -1;
        assert_eq!(request.decode_reply(&reply.encode()), Ok(reply));
        reply.selected.uuid = FilesystemUuid::from_bytes([9; 16]);
        assert_eq!(
            request.decode_reply(&reply.encode()),
            Err(Error::MalformedEncoding)
        );
    }

    #[test]
    fn known_answer_and_invalid_boundaries() {
        let snapshot = PolicySnapshot::defaults(FilesystemUuid::from_bytes([7; 16]));
        let bytes = snapshot.encode();
        assert_eq!(
            bytes.get(24..),
            Some([0; POLICY_RECORD_BYTES - 24].as_slice())
        );
        assert_eq!(snapshot.security, SecurityModel::Nt);
        assert_eq!(PolicySnapshot::decode(&bytes), Ok(snapshot));
        let posix = PolicySnapshot {
            security: SecurityModel::Posix,
            ..snapshot
        };
        assert_eq!(
            posix.encode().get(48..),
            Some([1, 0, 0, 0, 0, 0, 0, 0].as_slice())
        );
        assert_eq!(PolicySnapshot::decode(&posix.encode()), Ok(posix));
        let state = PolicyState {
            outcome: PolicyOutcome::Unknown,
            status: -123,
            selected: snapshot,
        };
        assert_eq!(PolicyState::decode(&state.encode()), Ok(state));
        for length in 0..POLICY_RECORD_BYTES {
            assert!(PolicySnapshot::decode(bytes.get(..length).unwrap_or_default()).is_err());
        }
        for (offset, invalid) in [(36, 1), (48, 2), (52, 1)] {
            let mut reserved = bytes;
            if let Some(value) = reserved.get_mut(offset) {
                *value = invalid;
            }
            assert_eq!(
                PolicySnapshot::decode(&reserved),
                Err(Error::MalformedEncoding)
            );
        }
        assert_eq!(
            PolicyReplacement::decode(&bytes),
            Err(Error::InvalidGeneration)
        );
        assert_eq!(
            PolicyReplacement::new(u64::MAX, snapshot.uuid, snapshot.policy, snapshot.security),
            Err(Error::InvalidGeneration)
        );
    }
}
