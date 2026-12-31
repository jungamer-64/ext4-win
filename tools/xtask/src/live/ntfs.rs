//! NTFS controls run outside the ext4 driver lifetime. The control disk is never
//! passed to the Linux partition or driver activation paths.

use super::{LiveState, vhdx};
use crate::{
    TaskResult,
    session::{Operation, Phase, Session},
    windows,
};
use core::time::Duration;
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

/// A fresh, session-local path is reserved before creation. Only a recorded VHD
/// identifier authorizes partitioning, detachment or removal after a restart.
#[derive(Debug, Serialize, Deserialize)]
pub(super) enum Control {
    /// Creation may have completed without the management process returning.
    Creating,
    /// No drive letter is needed for recovery; disk numbers and letters can be reused.
    Disk(String),
    /// Volume identity captured before a measured workload can use the drive.
    Mounted {
        /// VHDX identifier independent of its guest partition table.
        disk: String,
        /// Windows volume GUID path.
        volume: String,
    },
}

/// The control path never aliases the ext4 image or a user-supplied drive.
fn image(session: &Session<LiveState>) -> PathBuf {
    session.directory().join("control.vhdx")
}

/// # Errors
/// Rejects a missing, malformed or changed virtual disk identity before any disk operation.
fn bound(path: &Path, id: &str) -> io::Result<String> {
    if windows_host::guid_bytes(id)? == [0; 16] {
        return Err(io::Error::other("empty VHD identifier"));
    }
    let id = windows::literal(std::ffi::OsStr::new(id))?;
    let path = windows::literal(path.as_os_str())?;
    Ok(format!(
        r"
        $v = Get-VHD -Path {path}
        if ($v.DiskIdentifier -ne [guid]{id} -or $v.VhdType -ne 'Fixed') {{ throw 'NTFS VHD identity changed' }}
    "
    ))
}

/// # Errors
/// A missing image after removal is already reconciled. Unknown ownership requires inspection.
pub(super) fn cleanup(session: &mut Session<LiveState>) -> TaskResult<()> {
    let path = image(session);
    let Some(state) = &session.state().control else {
        return Ok(());
    };
    if path.try_exists()? {
        let id =
            match state {
                Control::Creating => return Err(io::Error::other(
                    "NTFS control disk creation unconfirmed; cannot identify the image for removal",
                )
                .into()),
                Control::Disk(id) | Control::Mounted { disk: id, .. } => id,
            };
        let check = bound(&path, id)?;
        session.publish(Phase::Intent(Operation::RemoveControl))?;
        windows::management(
            &format!(
                r"
            {check}
            if ($v.Attached) {{ Dismount-VHD -Path $v.Path }}
            {check}
            if ($v.Attached) {{ throw 'NTFS control disk remains attached' }}
        "
            ),
            Duration::from_secs(90),
        )?;
        fs::remove_file(path)?;
    }
    session.state_mut().control = None;
    session.publish(Phase::Observed(Operation::RemoveControl))
}

/// # Errors
/// Creates a fresh fixed-size control with the ext4 virtual geometry. The enclosing
/// session owns cleanup even if the operation or its final identity check fails.
pub(super) fn measure<T>(
    session: &mut Session<LiveState>,
    run: impl FnOnce(&Path, &str) -> TaskResult<T>,
) -> TaskResult<T> {
    let inactive = matches!(session.state().driver, super::DriverStage::Cleaned)
        || matches!(
            (session.state().driver, session.state().workload),
            (super::DriverStage::Absent, super::LiveWorkload::Build(_))
        );
    if session.state().control.is_some()
        || !inactive
        || windows_host::driver_image_loaded("ext4win.sys")?
    {
        return Err(io::Error::other(
            "NTFS comparison requires an unloaded driver and unused control slot",
        )
        .into());
    }
    let partition = session
        .state()
        .partition()
        .ok_or_else(|| io::Error::other("missing comparison geometry"))?;
    let (offset, length) = (partition.offset, partition.length);
    let source = windows::literal(vhdx(session).as_os_str())?;
    let path = image(session);
    if path.try_exists()? {
        return Err(io::Error::other("control path already exists").into());
    }
    let destination = windows::literal(path.as_os_str())?;
    session.state_mut().control = Some(Control::Creating);
    session.publish(Phase::Intent(Operation::CreateControl))?;
    let id: String = serde_json::from_value(windows::management(
        &format!(
            r"
        $base = Get-VHD -Path {source}
        if ($base.Attached -or $base.VhdType -ne 'Fixed') {{ throw 'ext4 virtual disk is not withdrawn' }}
        $hostVolume = Get-Volume -FilePath $base.Path
        if ($hostVolume.FileSystem -ne 'NTFS' -or $hostVolume.SizeRemaining -le $base.Size) {{ throw 'insufficient NTFS storage for fixed control' }}
        $v = New-VHD -Path {destination} -Fixed -SizeBytes $base.Size -LogicalSectorSizeBytes $base.LogicalSectorSize -PhysicalSectorSizeBytes $base.PhysicalSectorSize
        ([guid]$v.DiskIdentifier).ToString('D')
    "
        ),
        Duration::from_secs(300),
    )?)?;
    let check = bound(&path, &id)?;
    session.state_mut().control = Some(Control::Disk(id.clone()));
    session.publish(Phase::Observed(Operation::CreateControl))?;
    session.publish(Phase::Intent(Operation::FormatControl))?;
    let observed = windows::management(
        &format!(
            r"
        {check}
        if ($v.Attached) {{ throw 'unexpected control disk attachment' }}
        $d = Mount-VHD -Path $v.Path -NoDriveLetter -Passthru | Get-Disk
        {check}
        if (!$v.Attached -or $d.Number -ne $v.DiskNumber -or $d.IsBoot -or $d.IsSystem -or $d.PartitionStyle -ne 'RAW') {{ throw 'unexpected control disk' }}
        $d | Set-Disk -IsOffline $false
        $d | Set-Disk -IsReadOnly $false
        Initialize-Disk -Number $d.Number -PartitionStyle GPT | Out-Null
        $p = New-Partition -DiskNumber $d.Number -Offset {offset} -Size {length} -AssignDriveLetter
        if ($p.DiskNumber -ne $v.DiskNumber -or $p.Size -ne {length} -or $p.Offset -ne {offset}) {{ throw 'geometry mismatch' }}
        $vol = $p | Format-Volume -FileSystem NTFS -AllocationUnitSize 4096 -Confirm:$false
        if ($vol.FileSystem -ne 'NTFS' -or $vol.AllocationUnitSize -ne 4096 -or !$vol.DriveLetter) {{ throw 'NTFS format mismatch' }}
        [pscustomobject]@{{disk=$v.DiskIdentifier.ToString();volume=$vol.Path;letter=[string]$vol.DriveLetter;partition=$p.Guid;offset=$p.Offset;length=$p.Size;sector=$v.LogicalSectorSize;physical=$v.PhysicalSectorSize;unit=$vol.AllocationUnitSize}}
    "
        ),
        Duration::from_secs(180),
    )?;
    let field = |key: &str| {
        observed
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| io::Error::other("missing NTFS identity"))
    };
    let volume = field("volume")?;
    let letter = field("letter")?;
    if letter.len() != 1 || !letter.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(io::Error::other("invalid control drive").into());
    }
    let drive = PathBuf::from(format!("{letter}:\\"));
    session.state_mut().control = Some(Control::Mounted {
        disk: id,
        volume: volume.to_owned(),
    });
    session.publish(Phase::Observed(Operation::FormatControl))?;
    fs::write(
        session.directory().join("ntfs-geometry.json"),
        serde_json::to_vec(&observed)?,
    )?;
    let validate = || -> TaskResult<()> {
        if !windows_host::volume_at_mount(&drive)?.eq_ignore_ascii_case(volume) {
            return Err(io::Error::other("control drive changed").into());
        }
        Ok(())
    };
    validate()?;
    session.publish(Phase::Intent(Operation::FilesystemIo))?;
    let result = run(&drive, volume)?;
    validate()?;
    session.publish(Phase::Observed(Operation::FilesystemIo))?;
    cleanup(session)?;
    Ok(result)
}
