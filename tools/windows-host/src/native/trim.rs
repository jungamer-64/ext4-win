//! Requested discard preserves physical progress independently of transport and native release.
use super::{FileHandle, control, identity, volume::VolumeTarget};
use ext4_control::TrimReport;
use std::{io, path::Path};
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_DATA;

/// Observable effect classification survives failures of transport or explicit native cleanup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrimSubmission {
    /// No discard request was submitted.
    NotSubmitted,
    /// A request may have executed, but no trustworthy progress reply arrived; do not retry it.
    Unacknowledged,
    /// The driver's physical progress remains authoritative despite a subsequent release failure.
    Acknowledged(TrimReport),
}

/// Administrative failure retains effect knowledge and independent cleanup failures.
#[derive(Debug)]
pub struct TrimError {
    /// Physical outcome knowledge, independent of the native error.
    pub submission: TrimSubmission,
    /// Primary transport, admission or release diagnostic.
    pub source: io::Error,
    /// Additional handle release failure after the primary error.
    pub handle_release: Option<io::Error>,
    /// Additional impersonation reversion failure after the primary error.
    pub privilege_release: Option<io::Error>,
}
impl TrimError {
    /// Establishes a primary failure without discarding any effect classification.
    fn new(submission: TrimSubmission, source: io::Error) -> Self {
        Self {
            submission,
            source,
            handle_release: None,
            privilege_release: None,
        }
    }
}
impl core::fmt::Display for TrimError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let outcome = match self.submission {
            TrimSubmission::NotSubmitted => "TRIM was not submitted",
            TrimSubmission::Unacknowledged => "TRIM outcome is unknown; do not retry automatically",
            TrimSubmission::Acknowledged(_) => "TRIM progress acknowledged before cleanup failed",
        };
        write!(f, "{outcome}: {}", self.source)?;
        if let Some(error) = &self.handle_release {
            write!(f, "; handle release also failed: {error}")?;
        }
        if let Some(error) = &self.privilege_release {
            write!(f, "; privilege reversion also failed: {error}")?;
        }
        Ok(())
    }
}
impl core::error::Error for TrimError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Submits once through a writable volume handle bound to the requested filesystem identity.
/// # Errors
/// Discovery or same-handle UUID verification fails before submission. Transport/release failure
/// retains acknowledged progress or an unacknowledged submission independently of native cleanup.
fn request(
    target: &VolumeTarget,
    bounds: ext4_control::TrimBounds,
) -> Result<TrimReport, TrimError> {
    let file = FileHandle::open(
        Path::new(target.device().trim_end_matches('\\')),
        FILE_WRITE_DATA,
        0,
    )
    .map_err(|error| TrimError::new(TrimSubmission::NotSubmitted, error))?;
    if let Err(source) = target.verify(&file) {
        return Err(TrimError {
            handle_release: file.close().err(),
            ..TrimError::new(TrimSubmission::NotSubmitted, source)
        });
    }
    let mut output = [0; ext4_control::TRIM_REPLY_BYTES];
    let result = control::exchange(
        &file,
        ext4_control::TRIM_VOLUME_FSCTL,
        &bounds.encode(),
        &mut output,
    )
    .and_then(|length| {
        TrimReport::decode(
            output
                .get(..length)
                .ok_or_else(|| io::Error::other("invalid TRIM reply length"))?,
        )
        .map_err(|error| io::Error::other(format!("invalid TRIM reply: {error:?}")))
    });
    let close = file.close();
    match result {
        Ok(report) => close
            .map(|()| report)
            .map_err(|error| TrimError::new(TrimSubmission::Acknowledged(report), error)),
        Err(source) => Err(TrimError {
            handle_release: close.err(),
            ..TrimError::new(TrimSubmission::Unacknowledged, source)
        }),
    }
}

/// Discards mounted ext4 free space with private SeManageVolumePrivilege admission and no retry.
/// The target is an ext4 UUID or a drive root, mounted folder or Windows volume GUID. A UUID must
/// name exactly one mounted filesystem. The writable handle is checked against that UUID before
/// submission. Stopped scans return progress; transport success does not imply every batch succeeded.
/// # Errors
/// Preserves no-submission, unknown outcome and acknowledged progress after release failure.
pub fn trim_volume(
    volume: &VolumeTarget,
    bounds: ext4_control::TrimBounds,
) -> Result<TrimReport, TrimError> {
    let (result, reversion) = identity::with_volume_management(|| request(volume, bounds))
        .map_err(|error| match error {
            identity::ManagementFailure::Preparation(source) => {
                TrimError::new(TrimSubmission::NotSubmitted, source)
            }
            identity::ManagementFailure::Unacknowledged(source) => {
                TrimError::new(TrimSubmission::Unacknowledged, source)
            }
        })?;
    match reversion {
        Ok(()) => result,
        Err(source) => Err(match result {
            Ok(report) => TrimError::new(TrimSubmission::Acknowledged(report), source),
            Err(mut error) => {
                error.privilege_release = Some(source);
                error
            }
        }),
    }
}
