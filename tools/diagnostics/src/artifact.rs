//! Immutable, digest-checked historical artifact snapshots; integrity is distinct from trust.
use crate::invalid;
use alloc::collections::BTreeMap;
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Component, Path},
};

/// Verified artifact identity and retained inputs for one diagnostic.
#[derive(Debug)]
pub(crate) struct Snapshot {
    /// Recorded build identity; this does not authorize loading a driver.
    pub(crate) identity: artifact_identity::ArtifactIdentity,
    /// Source digest recorded at build time, without a current-checkout claim.
    pub(crate) source: String,
    /// Verified digests of every selected input.
    pub(crate) digests: BTreeMap<String, String>,
    /// Bytes retained for parsing, independent of subsequent file replacement.
    contents: BTreeMap<String, Vec<u8>>,
}

impl Snapshot {
    /// Reads selected artifacts once and checks their manifest identity and path confinement.
    /// # Errors
    /// Returns malformed manifests, path escape, I/O, or digest mismatch errors.
    pub(crate) fn read(root: &Path, kinds: &[&str]) -> io::Result<Self> {
        Self::read_with_digest_only(root, kinds, &[])
    }

    /// Verifies SYS, MAP and IR in bundle order, retaining only the IR for analysis.
    /// # Errors
    /// Returns malformed manifests, path escape, I/O, or digest mismatch errors.
    pub(crate) fn read_completion(root: &Path) -> io::Result<Self> {
        Self::read_with_digest_only(root, &["sys", "map", "ir"], &["sys", "map"])
    }

    /// Verifies every selected input, retaining bytes only for inputs that will be parsed.
    /// # Errors
    /// Returns the first manifest, confinement, I/O, or digest error in read order.
    fn read_with_digest_only(
        root: &Path,
        kinds: &[&str],
        digest_only: &[&str],
    ) -> io::Result<Self> {
        let root = root.canonicalize()?;
        let mut records = BTreeMap::new();
        for line in fs::read_to_string(root.join("manifest-v1.txt"))?.lines() {
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| invalid("malformed manifest record"))?;
            if records.insert(key.to_owned(), value.to_owned()).is_some() {
                return Err(invalid("duplicate manifest record"));
            }
        }
        let record = |name: &str| {
            records
                .get(name)
                .map(String::as_str)
                .ok_or_else(|| invalid(format!("missing manifest record {name}")))
        };
        if record("manifest_version")? != "1" {
            return Err(invalid("unsupported production manifest version"));
        }
        let identity =
            artifact_identity::ArtifactIdentity::parse(record("artifact_id")?.as_bytes())
                .map_err(|error| invalid(error.to_string()))?;
        let source = record("source_snapshot_sha256")?;
        if source.len() != 64 || !source.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid("invalid source snapshot digest"));
        }
        let mut contents = BTreeMap::new();
        let mut digests = BTreeMap::new();
        for kind in kinds {
            let name = record(&format!("artifact.{kind}.path"))?;
            if name.is_empty()
                || name.contains(['\\', ':'])
                || Path::new(name)
                    .components()
                    .any(|part| !matches!(part, Component::Normal(_)))
            {
                return Err(invalid("invalid bundle-relative artifact path"));
            }
            let path = root.join(name).canonicalize()?;
            if !path.starts_with(&root) {
                return Err(invalid("artifact path escapes bundle"));
            }
            let (hash, bytes) = if digest_only.contains(kind) {
                (digest_file(&path)?, None)
            } else {
                let bytes = fs::read(path)?;
                (digest(&bytes), Some(bytes))
            };
            if !hash.eq_ignore_ascii_case(record(&format!("artifact.{kind}.sha256"))?) {
                return Err(invalid(format!("{kind} identity mismatch")));
            }
            if let Some(bytes) = bytes {
                contents.insert((*kind).to_owned(), bytes);
            }
            digests.insert((*kind).to_owned(), hash);
        }
        Ok(Self {
            identity,
            source: source.to_ascii_lowercase(),
            contents,
            digests,
        })
    }

    /// Borrows a selected immutable input.
    /// # Errors
    /// Returns an error when this snapshot did not retain the input bytes.
    pub(crate) fn bytes(&self, kind: &str) -> io::Result<&[u8]> {
        self.contents
            .get(kind)
            .map(Vec::as_slice)
            .ok_or_else(|| invalid("artifact not in analysis snapshot"))
    }

    /// Moves a selected input's original allocation without removing its verified digest.
    /// # Errors
    /// Returns an error if the input is no longer owned by the snapshot.
    pub(crate) fn take_bytes(&mut self, kind: &str) -> io::Result<Vec<u8>> {
        self.contents
            .remove(kind)
            .ok_or_else(|| invalid("artifact not in analysis snapshot"))
    }
}

/// Formats a byte sequence as two lowercase ASCII digits per byte.
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut output = String::new();
    if let Some(length) = bytes.len().checked_mul(2) {
        output.try_reserve_exact(length).unwrap_or_default();
    }
    let digit = |nibble: u8| match nibble {
        0..=9 => b'0'.saturating_add(nibble),
        _ => b'a'.saturating_add(nibble.saturating_sub(10)),
    };
    for &byte in bytes {
        output.push(char::from(digit(byte >> 4)));
        output.push(char::from(digit(byte & 0x0f)));
    }
    output
}
/// Computes the digest of the actual bytes inspected.
pub(crate) fn digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Hashes one resolved file without retaining its contents.
/// # Errors
/// Returns open or read errors, or the original byte-vector size limit error.
pub(crate) fn digest_file(path: &Path) -> io::Result<String> {
    let file = fs::File::open(path)?;
    let max_length = isize::MAX.unsigned_abs();
    // As with fs::read, metadata is optional. A known length too large for a Vec
    // still fails before the first read.
    if let Ok(metadata) = file.metadata()
        && !usize::try_from(metadata.len()).is_ok_and(|length| length <= max_length)
    {
        return Err(io::ErrorKind::OutOfMemory.into());
    }
    digest_reader(file, max_length)
}

/// Hashes through EOF with a fixed scratch buffer. Interrupted reads are retried.
/// # Errors
/// Returns a read error or exhaustion of the original admissible byte count.
fn digest_reader(mut reader: impl io::Read, mut remaining: usize) -> io::Result<String> {
    let mut digest = Sha256::new();
    let mut scratch = [0_u8; 8192];
    loop {
        let length = match reader.read(&mut scratch) {
            Ok(0) => return Ok(hex(&digest.finalize())),
            Ok(length) => length,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let chunk = scratch
            .get(..length)
            .ok_or_else(|| invalid("image read exceeded its buffer"))?;
        remaining = remaining
            .checked_sub(length)
            .ok_or(io::ErrorKind::OutOfMemory)?;
        digest.update(chunk);
    }
}

/// Reads a fixed-size little-endian field from a checked byte boundary.
/// # Errors
/// Returns an error for overflowing offsets or truncated bytes.
pub(crate) fn field<const N: usize>(bytes: &[u8], offset: usize) -> io::Result<[u8; N]> {
    let end = offset
        .checked_add(N)
        .ok_or_else(|| invalid("byte offset overflow"))?;
    bytes
        .get(offset..end)
        .ok_or_else(|| invalid("truncated data"))?
        .try_into()
        .map_err(io::Error::other)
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

    /// Simulates interrupted and partial reads without using a native diagnostic.
    struct ShortReads<'a> {
        /// Regular payload bytes, not including the delayed error if there is one.
        bytes: &'a [u8],
        /// Whether the synthetic initial interruption has already been returned.
        interrupted: bool,
        /// Whether reading beyond the supplied bytes should fail instead of signaling EOF.
        fail_at_end: bool,
    }

    impl io::Read for ShortReads<'_> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            let max = output.len().min(3);
            let output = output
                .get_mut(..max)
                .ok_or_else(|| invalid("invalid fixture output length"))?;
            let count = io::Read::read(&mut self.bytes, output)?;
            if count == 0 && self.fail_at_end {
                return Err(io::Error::other("synthetic late read error"));
            }
            Ok(count)
        }
    }

    /// A shortened read or an interrupt cannot change the digest, and late errors are not EOF.
    #[test]
    fn bounded_digest_keeps_read_errors_and_byte_limit() -> io::Result<()> {
        let bytes = b"a\x00\xffb\x80\n";
        assert_eq!(
            digest_reader(
                ShortReads {
                    bytes,
                    interrupted: false,
                    fail_at_end: false,
                },
                bytes.len(),
            )?,
            digest(bytes)
        );
        assert_eq!(
            digest_reader(
                ShortReads {
                    bytes,
                    interrupted: false,
                    fail_at_end: true,
                },
                bytes.len(),
            )
            .err()
            .map(|error| error.to_string())
            .as_deref(),
            Some("synthetic late read error")
        );

        let too_large = Vec::<u8>::new()
            .try_reserve_exact(usize::MAX)
            .err()
            .map(io::Error::from)
            .ok_or_else(|| invalid("oversized vector unexpectedly fits"))?;
        let error = digest_reader(io::Cursor::new(bytes), 4)
            .err()
            .ok_or_else(|| invalid("oversized stream unexpectedly fits"))?;
        assert_eq!(error.kind(), too_large.kind());
        assert_eq!(error.to_string(), too_large.to_string());
        Ok(())
    }

    /// Verified bytes move out of the snapshot without copying or losing either digest.
    #[test]
    fn snapshot_moves_analysis_inputs_without_copying() -> io::Result<()> {
        let sys = b"synthetic image".to_vec();
        let map = b"synthetic link map".to_vec();
        let sys_pointer = sys.as_ptr();
        let map_pointer = map.as_ptr();
        let digests = BTreeMap::from([
            (String::from("sys"), digest(&sys)),
            (String::from("map"), digest(&map)),
        ]);
        let mut snapshot = Snapshot {
            identity: artifact_identity::ArtifactIdentity::from_bits([0x11; 16])
                .map_err(io::Error::other)?,
            source: "2".repeat(64),
            digests: digests.clone(),
            contents: BTreeMap::from([(String::from("sys"), sys), (String::from("map"), map)]),
        };

        let map = snapshot.take_bytes("map")?;
        assert_eq!(map.as_ptr(), map_pointer);
        assert_eq!(snapshot.bytes("sys")?.as_ptr(), sys_pointer);
        let sys = snapshot.take_bytes("sys")?;
        assert_eq!(sys.as_ptr(), sys_pointer);
        assert_eq!(sys, b"synthetic image");
        drop(sys);

        assert!(snapshot.contents.is_empty());
        assert_eq!(snapshot.digests, digests);
        assert_eq!(map, b"synthetic link map");
        Ok(())
    }

    /// Keeps the fixed width and exact digest spelling at the display boundary.
    #[test]
    fn lowercase_hex_preserves_padding_and_hash_spelling() {
        assert_eq!(hex(&[]), "");
        assert_eq!(hex(&[0x00, 0x0f, 0x10, 0xff]), "000f10ff");
        assert_eq!(
            digest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// Completion keeps verified SYS/MAP digests but only owns the LLVM IR bytes it analyzes.
    #[test]
    fn completion_snapshot_retains_only_ir() -> io::Result<()> {
        let instant = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "ext4win-completion-snapshot-{}-{instant}",
            std::process::id()
        ));
        fs::create_dir(&root)?;
        let operation = (|| {
            let sys = b"synthetic SYS";
            let map = b"";
            let ir = b"synthetic LLVM IR";
            fs::write(root.join("inert.sys"), sys)?;
            fs::write(root.join("inert.map"), map)?;
            fs::write(root.join("synthetic.ll"), ir)?;
            fs::write(
                root.join("manifest-v1.txt"),
                format!(
                    "manifest_version=1\nartifact_id={}\nsource_snapshot_sha256={}\nartifact.sys.path=inert.sys\nartifact.sys.sha256={}\nartifact.map.path=inert.map\nartifact.map.sha256={}\nartifact.ir.path=synthetic.ll\nartifact.ir.sha256={}\n",
                    "1".repeat(32),
                    "2".repeat(64),
                    digest(sys),
                    digest(map),
                    digest(ir)
                ),
            )?;

            let all_owned = Snapshot::read(&root, &["sys", "map", "ir"])?;
            let completion = Snapshot::read_completion(&root)?;
            fs::write(root.join("inert.sys"), b"replacement")?;
            fs::write(root.join("synthetic.ll"), b"replacement")?;

            assert_eq!(completion.digests, all_owned.digests);
            assert!(completion.bytes("sys").is_err());
            assert!(completion.bytes("map").is_err());
            assert_eq!(completion.bytes("ir")?, ir);
            assert_eq!(all_owned.bytes("sys")?, sys);
            assert_eq!(all_owned.bytes("map")?, map);
            assert_eq!(
                Snapshot::read_completion(&root)
                    .err()
                    .map(|error| error.to_string())
                    .as_deref(),
                Some("sys identity mismatch")
            );
            Ok(())
        })();
        match (operation, fs::remove_dir_all(&root)) {
            (Err(error), Err(cleanup)) => Err(invalid(format!("{error}; cleanup: {cleanup}"))),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    /// Immutable analysis bytes remain stable after replacement; damaged or ambiguous identities fail.
    #[test]
    fn immutable_artifact_boundary() -> io::Result<()> {
        let instant = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("ext4win-snapshot-{}-{instant}", std::process::id()));
        fs::create_dir(&root)?;
        let operation = (|| {
            fs::write(root.join("driver.ir"), b"initial")?;
            let manifest = format!(
                "manifest_version=1\nartifact_id={}\nsource_snapshot_sha256={}\nartifact.ir.path=driver.ir\nartifact.ir.sha256={}\n",
                "1".repeat(32),
                "2".repeat(64),
                digest(b"initial")
            );
            for invalid_id in ["0".repeat(32), "F".repeat(32)] {
                fs::write(
                    root.join("manifest-v1.txt"),
                    manifest.replace(&"1".repeat(32), &invalid_id),
                )?;
                assert!(Snapshot::read(&root, &["ir"]).is_err());
            }
            fs::write(root.join("manifest-v1.txt"), &manifest)?;
            let snapshot = Snapshot::read(&root, &["ir"])?;
            fs::write(root.join("driver.ir"), b"replacement")?;
            assert_eq!(snapshot.bytes("ir")?, b"initial");
            assert!(Snapshot::read(&root, &["ir"]).is_err());
            fs::write(root.join("driver.ir"), b"initial")?;
            fs::write(
                root.join("manifest-v1.txt"),
                format!("{manifest}artifact_id={}\n", "3".repeat(32)),
            )?;
            assert!(Snapshot::read(&root, &["ir"]).is_err());
            fs::write(
                root.join("manifest-v1.txt"),
                manifest.replace("path=driver.ir", "path=../driver.ir"),
            )?;
            assert!(Snapshot::read(&root, &["ir"]).is_err());
            Ok(())
        })();
        let cleanup = fs::remove_file(root.join("driver.ir"))
            .and_then(|()| fs::remove_file(root.join("manifest-v1.txt")))
            .and_then(|()| fs::remove_dir(&root));
        match (operation, cleanup) {
            (Err(error), Err(cleanup)) => Err(invalid(format!("{error}; cleanup: {cleanup}"))),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    }
}
