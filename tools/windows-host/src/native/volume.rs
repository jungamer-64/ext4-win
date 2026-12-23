//! Mounted filesystems selected once and rechecked on the handle that submits a request.
use super::{FileHandle, completed, identity, volume_at_mount};
use ext4_core::FilesystemUuid;
use std::{io, path::Path};

/// Resolves a filesystem identity without choosing between mounted copies of the same UUID.
/// # Errors
/// Returns not-found for an unmounted UUID and ambiguity for multiple mounted copies.
fn select_volume(
    uuid: FilesystemUuid,
    volumes: Vec<(String, FilesystemUuid)>,
) -> io::Result<String> {
    let mut matching = volumes
        .into_iter()
        .filter(|(_, identity)| *identity == uuid);
    let (volume, _) = matching.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "ext4 filesystem UUID is not mounted",
        )
    })?;
    if matching.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "multiple mounted volumes have this ext4 UUID; select a volume path",
        ));
    }
    Ok(volume)
}

/// Discovery binds a device name to the filesystem that must still be present at submission.
#[derive(Debug)]
pub struct VolumeTarget {
    /// Mount Manager device selected before enabling volume management.
    device: String,
    /// Rechecked on the same handle that submits the scan.
    expected: FilesystemUuid,
}
impl VolumeTarget {
    /// # Errors
    /// Refuses an unmounted UUID, multiple mounted copies or an inaccessible mount point.
    pub fn resolve(target: &str) -> io::Result<Self> {
        let (device, expected) = match ext4_security::parse_uuid(target) {
            Ok(uuid) => (select_volume(uuid, identity::identity_volumes()?)?, uuid),
            Err(_) => {
                let expected = identity::volume_identity(target)?;
                let root = format!("{}\\", target.trim_end_matches('\\'));
                (volume_at_mount(Path::new(&root))?, expected)
            }
        };
        Ok(Self { device, expected })
    }

    /// # Errors
    /// Fails if the volume enumeration cannot complete. Unavailable volumes are omitted.
    pub fn mounted() -> io::Result<Vec<Self>> {
        Ok(identity::identity_volumes()?
            .into_iter()
            .map(|(device, expected)| Self { device, expected })
            .collect())
    }

    /// Opens the filesystem root with attribute access, which every requestor can hold.
    /// # Errors
    /// Fails without a request when the device no longer holds the discovered filesystem.
    pub(super) fn open_root(&self) -> io::Result<FileHandle> {
        let file = FileHandle::open_volume_root(&self.device)?;
        match self.verify(&file) {
            Ok(()) => Ok(file),
            Err(error) => completed(Err(error), file.close()),
        }
    }

    /// Compares the opened filesystem with the one selected during discovery.
    /// # Errors
    /// Reports a replaced filesystem and native query failures.
    pub(super) fn verify(&self, file: &FileHandle) -> io::Result<()> {
        let mut bytes = [0; 16];
        let length = file.control(ext4_security::QUERY_VOLUME_IDENTITY_FSCTL, &mut bytes)?;
        if length == bytes.len() && FilesystemUuid::from_bytes(bytes) == self.expected {
            Ok(())
        } else {
            Err(io::Error::other(
                "opened volume does not match the requested ext4 UUID",
            ))
        }
    }

    /// Identifies the individual device even when mounted copies share a UUID.
    pub fn device(&self) -> &str {
        &self.device
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::*;

    #[test]
    fn filesystem_uuid_selects_exactly_one_mounted_volume() {
        let target = FilesystemUuid::from_bytes([1; 16]);
        let other = FilesystemUuid::from_bytes([2; 16]);
        assert_eq!(
            select_volume(
                target,
                vec![("other".into(), other), ("target".into(), target)]
            )
            .map_err(|error| error.kind()),
            Ok("target".to_owned())
        );
        assert_eq!(
            select_volume(target, vec![("other".into(), other)]).map_err(|e| e.kind()),
            Err(io::ErrorKind::NotFound)
        );
        assert_eq!(
            select_volume(
                target,
                vec![("first".into(), target), ("copy".into(), target)]
            )
            .map_err(|e| e.kind()),
            Err(io::ErrorKind::AlreadyExists)
        );
    }
}
