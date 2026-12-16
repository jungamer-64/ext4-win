//! Recovery authority before the first publication. An observation of a
//! writable device alone never authorizes a writable filesystem session.

use crate::volume::recovery::RecoveryOverlay;
use crate::{DeviceWriteAccess, Error, MountAccess, ReadOnlyRecovery, RecoveryMemoryLimit, Result};

/// Writable bootstrap must authenticate a journal replacement before MMP
/// acquisition. Its bytes cannot become a read-only session overlay.
#[derive(Debug)]
pub(super) enum MountPolicy {
    /// Ordinary recovery on writable media, subject to MMP admission.
    Writable,
    /// Provisional replay before re-reading the primary under ownership.
    Authenticating(RecoveryOverlay),
    /// Recovery may checkpoint before publishing a read-only epoch.
    Replay(DeviceWriteAccess),
    /// Bypass journal loading. Orphan cleanup has separate media admission.
    NoLoad(DeviceWriteAccess),
    /// All recovery effects stay in bounded private memory.
    Memory(RecoveryOverlay),
}

impl MountPolicy {
    /// Fixes the recovery destination before the primary is interpreted.
    /// # Errors
    /// A write-protected filesystem cannot enter writable recovery.
    pub(super) fn admit(access: MountAccess, device: DeviceWriteAccess) -> Result<Self> {
        match access {
            MountAccess::ReadWrite if device == DeviceWriteAccess::ReadOnly => {
                Err(Error::ReadOnlyFilesystem)
            }
            MountAccess::ReadWrite => Ok(Self::Writable),
            MountAccess::ReadOnly { recovery } => Ok(match recovery {
                ReadOnlyRecovery::Replay => Self::Replay(device),
                ReadOnlyRecovery::NoLoad => Self::NoLoad(device),
                ReadOnlyRecovery::Memory { limit } => Self::Memory(RecoveryOverlay::new(limit)),
            }),
        }
    }

    /// Superblock validation always follows the final mount policy, including during bootstrap.
    pub(super) const fn access(&self) -> MountAccess {
        let recovery = match self {
            Self::Writable | Self::Authenticating(_) => return MountAccess::ReadWrite,
            Self::Replay(_) => ReadOnlyRecovery::Replay,
            Self::NoLoad(_) => ReadOnlyRecovery::NoLoad,
            Self::Memory(overlay) => ReadOnlyRecovery::Memory {
                limit: overlay.limit(),
            },
        };
        MountAccess::ReadOnly { recovery }
    }

    /// Availability of physical writes in this recovery phase.
    pub(super) const fn physical_writes(&self) -> DeviceWriteAccess {
        match self {
            Self::Writable => DeviceWriteAccess::Writable,
            Self::Replay(device) | Self::NoLoad(device) => *device,
            Self::Authenticating(_) | Self::Memory(_) => DeviceWriteAccess::ReadOnly,
        }
    }

    /// Both private modes must intercept reads, writes and flushes.
    pub(super) fn overlay(&mut self) -> Option<&mut RecoveryOverlay> {
        match self {
            Self::Authenticating(overlay) | Self::Memory(overlay) => Some(overlay),
            Self::Writable | Self::Replay(_) | Self::NoLoad(_) => None,
        }
    }

    /// Select a bounded, discard-only replay while the primary is provisional.
    /// # Errors
    /// A read-only policy or an existing verification cannot acquire write authority.
    pub(super) fn authenticate(&mut self) -> Result<()> {
        if !matches!(self, Self::Writable) {
            return Err(Error::DeviceIo);
        }
        *self = Self::Authenticating(RecoveryOverlay::new(RecoveryMemoryLimit::DEFAULT));
        Ok(())
    }

    /// Discard provisional images before replay under the exclusive lease.
    /// # Errors
    /// Read-only session overlays cannot be consumed by an MMP claim.
    pub(super) fn begin_claim(&mut self) -> Result<()> {
        match self {
            Self::Writable | Self::Authenticating(_) => {
                *self = Self::Writable;
                Ok(())
            }
            _ => Err(Error::DeviceIo),
        }
    }
}
