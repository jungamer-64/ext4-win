//! Construction and provenance checks for tracked external-journal fixture pairs.

use super::*;

#[cfg(test)]
mod tests;

use super::debugfs::debugfs_first_free_block;
use super::image::write_pattern_block;
use super::journal_image::{
    DebugfsCommitTimestamp, JournalImageLayout, normalize_debugfs_descriptors,
};

/// One tracked filesystem/external-journal pair and its independent provenance.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct ExternalJournalFixture {
    /// Stable fixture stem and diagnostics identity.
    pub(super) name: String,
    /// Filesystem and journal block size.
    pub(super) block_size: u32,
    /// Debugfs JBD2 checksum version.
    pub(super) checksum_version: u8,
    /// Whether ext4 and JBD2 carry 64-bit block addresses.
    pub(super) block_numbers_64bit: bool,
    /// Free primary block overwritten by the committed fixture transaction.
    pub(super) replay_block: u64,
    /// Fixed primary-filesystem UUID.
    pub(super) filesystem_uuid: String,
    /// Fixed external-journal UUID.
    pub(super) journal_uuid: String,
    /// Tracked filesystem image name relative to the manifest.
    pub(super) filesystem_file: String,
    /// SHA-256 of the expanded raw filesystem image.
    pub(super) filesystem_sha256: String,
    /// Tracked external-journal image name relative to the manifest.
    pub(super) journal_file: String,
    /// SHA-256 of the expanded raw external-journal image.
    pub(super) journal_sha256: String,
}

/// Parsed authority for deterministic external-journal fixture reproduction.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct JournalFixtureManifest {
    /// Exact e2fsprogs release required by every interoperability oracle.
    pub(super) e2fsprogs_version: String,
    /// Stable fake Unix timestamp supplied to every mutating e2fsprogs process.
    fake_time: u64,
    /// The three supported external-journal profiles.
    pub(super) fixtures: Vec<ExternalJournalFixture>,
}

/// Two explicitly finalized loop-device leases used by fixture reproduction.
#[derive(Debug)]
struct FixtureLoopDevices {
    /// Loop device presenting the external journal as a block device.
    journal: String,
    /// Loop device presenting the primary filesystem as a block device.
    filesystem: String,
}

impl FixtureLoopDevices {
    /// Attaches the journal first and filesystem second, rolling back the first attachment if the
    /// second cannot be established.
    ///
    /// # Errors
    ///
    /// Returns an error when either loop device cannot be attached or rollback cannot detach the
    /// already attached journal device.
    fn attach(
        linux: LinuxEnvironment,
        journal_image: &str,
        filesystem_image: &str,
    ) -> TaskResult<Self> {
        let journal = attach_loop_device(linux, journal_image)?;
        match attach_loop_device(linux, filesystem_image) {
            Ok(filesystem) => Ok(Self {
                journal,
                filesystem,
            }),
            Err(attach_error) => {
                let detach = detach_loop_device(linux, &journal);
                match detach {
                    Ok(()) => Err(attach_error),
                    Err(detach_error) => Err(io::Error::other(format!(
                        "filesystem loop attach failed ({attach_error}); journal rollback also failed ({detach_error})"
                    ))
                    .into()),
                }
            }
        }
    }

    /// Explicitly detaches both block-device leases while preserving both failure diagnostics.
    ///
    /// # Errors
    ///
    /// Returns an error when either `losetup --detach` operation fails.
    fn detach(self, linux: LinuxEnvironment) -> TaskResult<()> {
        let filesystem = detach_loop_device(linux, &self.filesystem);
        let journal = detach_loop_device(linux, &self.journal);
        combine_verification_and_cleanup(filesystem, journal)
    }
}

/// Returns the tracked external-journal fixture directory.
pub(super) fn journal_fixture_directory(repository_root: &Path) -> PathBuf {
    repository_root
        .join("tools")
        .join("xtask")
        .join("fixtures")
        .join("journal")
}

/// Parses the strict, versioned external-journal provenance manifest.
///
/// # Errors
///
/// Returns an error for file I/O, malformed fields, duplicate identities, unsafe relative paths,
/// unsupported profiles, invalid UUIDs or digests, or a fixture count other than three.
pub(super) fn parse_journal_fixture_manifest(path: &Path) -> TaskResult<JournalFixtureManifest> {
    let text = fs::read_to_string(path)?;
    parse_journal_fixture_manifest_text(&text)
}

/// Parses manifest records after the file-system boundary has supplied UTF-8 text.
///
/// # Errors
///
/// Returns an error for malformed fields, duplicate identities, unsafe relative paths,
/// unsupported profiles, invalid UUIDs or digests, or a fixture count other than three.
fn parse_journal_fixture_manifest_text(text: &str) -> TaskResult<JournalFixtureManifest> {
    let mut e2fsprogs_version = None;
    let mut fake_time = None;
    let mut fixtures = Vec::new();
    let mut names = BTreeSet::new();
    let mut files = BTreeSet::new();
    for (line_index, raw_line) in text.lines().enumerate() {
        let line_number = line_index
            .checked_add(1)
            .ok_or_else(|| io::Error::other("manifest line number overflow"))?;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        match fields.as_slice() {
            ["e2fsprogs", version] if e2fsprogs_version.is_none() => {
                e2fsprogs_version = Some((*version).to_owned());
            }
            ["fake-time", seconds] if fake_time.is_none() => {
                fake_time = Some(seconds.parse::<u64>()?);
            }
            [
                "fixture",
                name,
                block_size,
                checksum_version,
                bitness,
                replay_block,
                filesystem_uuid,
                filesystem_file,
                filesystem_sha256,
                journal_uuid,
                journal_file,
                journal_sha256,
            ] => {
                let block_size = block_size.parse::<u32>()?;
                let checksum_version = checksum_version.parse::<u8>()?;
                let block_numbers_64bit = match *bitness {
                    "32" => false,
                    "64" => true,
                    _ => return Err(manifest_line_error(line_number, "bitness must be 32 or 64")),
                };
                let replay_block = replay_block.parse::<u64>()?;
                if replay_block == 0 {
                    return Err(manifest_line_error(
                        line_number,
                        "replay block must be nonzero",
                    ));
                }
                for file in [*filesystem_file, *journal_file] {
                    let path = Path::new(file);
                    if path.components().count() != 1 || path.file_name() != Some(OsStr::new(file))
                    {
                        return Err(manifest_line_error(
                            line_number,
                            "fixture paths must be single relative file names",
                        ));
                    }
                    if !files.insert(file.to_owned()) {
                        return Err(manifest_line_error(line_number, "duplicate fixture file"));
                    }
                }
                if !names.insert((*name).to_owned()) {
                    return Err(manifest_line_error(line_number, "duplicate fixture name"));
                }
                for uuid in [*filesystem_uuid, *journal_uuid] {
                    if !is_canonical_uuid(uuid) {
                        return Err(manifest_line_error(line_number, "invalid canonical UUID"));
                    }
                }
                for digest in [*filesystem_sha256, *journal_sha256] {
                    if !is_sha256_hex(digest) {
                        return Err(manifest_line_error(line_number, "invalid SHA-256 digest"));
                    }
                }
                fixtures.push(ExternalJournalFixture {
                    name: (*name).to_owned(),
                    block_size,
                    checksum_version,
                    block_numbers_64bit,
                    replay_block,
                    filesystem_uuid: (*filesystem_uuid).to_owned(),
                    journal_uuid: (*journal_uuid).to_owned(),
                    filesystem_file: (*filesystem_file).to_owned(),
                    filesystem_sha256: filesystem_sha256.to_ascii_uppercase(),
                    journal_file: (*journal_file).to_owned(),
                    journal_sha256: journal_sha256.to_ascii_uppercase(),
                });
            }
            _ => {
                return Err(manifest_line_error(
                    line_number,
                    "unrecognized manifest record",
                ));
            }
        }
    }
    let manifest = JournalFixtureManifest {
        e2fsprogs_version: e2fsprogs_version
            .ok_or_else(|| io::Error::other("manifest omits e2fsprogs version"))?,
        fake_time: fake_time.ok_or_else(|| io::Error::other("manifest omits fake time"))?,
        fixtures,
    };
    validate_fixture_profiles(&manifest)?;
    Ok(manifest)
}

/// Constructs one manifest diagnostic bound to its source line.
fn manifest_line_error(line: usize, message: &str) -> Box<dyn Error> {
    io::Error::other(format!("journal fixture manifest line {line}: {message}")).into()
}

/// Validates the exact three external-journal profiles promised by the repository gate.
///
/// # Errors
///
/// Returns an error when a profile is missing, duplicated, or carries unexpected geometry.
fn validate_fixture_profiles(manifest: &JournalFixtureManifest) -> TaskResult<()> {
    let expected = [
        ("external-1k-v2-32", 1024_u32, 2_u8, false),
        ("external-2k-v3-64", 2048_u32, 3_u8, true),
        ("external-4k-v3-64", 4096_u32, 3_u8, true),
    ];
    if manifest.fixtures.len() != expected.len() {
        return Err(io::Error::other("manifest must contain exactly three fixtures").into());
    }
    for (name, block_size, checksum_version, block_numbers_64bit) in expected {
        let matches = manifest
            .fixtures
            .iter()
            .filter(|fixture| {
                fixture.name == name
                    && fixture.block_size == block_size
                    && fixture.checksum_version == checksum_version
                    && fixture.block_numbers_64bit == block_numbers_64bit
            })
            .count();
        if matches != 1 {
            return Err(io::Error::other(format!(
                "manifest does not define the exact required profile {name}"
            ))
            .into());
        }
    }
    Ok(())
}

/// Whether one string is a canonical lowercase-or-uppercase UUID spelling.
fn is_canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

/// Whether one string carries exactly 32 SHA-256 bytes in hexadecimal.
fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Regenerates external-journal fixtures under the pinned e2fsprogs/loop-device authority.
///
/// # Errors
///
/// Returns an error unless the host provides the manifest-pinned e2fsprogs release and root loop
/// authority, or when regenerated raw bytes/digests differ from the tracked fixtures.
pub(crate) fn verify_journal_fixture_provenance(repository_root: &Path) -> TaskResult<()> {
    let fixture_directory = journal_fixture_directory(repository_root);
    let manifest_path = fixture_directory.join("provenance.manifest");
    let manifest = parse_journal_fixture_manifest(&manifest_path)?;
    let linux = LinuxEnvironment::require(&manifest.e2fsprogs_version)?;
    linux.require_loop_device_authority()?;

    let temporary_root = create_task_directory(repository_root, "journal-fixture-provenance")?;
    let verification = (|| -> TaskResult<()> {
        for fixture in &manifest.fixtures {
            verify_reproduced_external_fixture(
                linux,
                &fixture_directory,
                &temporary_root,
                fixture,
                manifest.fake_time,
            )?;
        }
        Ok(())
    })();
    let cleanup = remove_task_directory(
        repository_root,
        &temporary_root,
        "journal-fixture-provenance",
    );
    combine_verification_and_cleanup(verification, cleanup)?;
    println!(
        "external JBD2 fixture provenance (e2fsprogs {}): PASS",
        manifest.e2fsprogs_version
    );
    Ok(())
}

/// Regenerates and byte-compares one external-journal fixture pair.
///
/// # Errors
///
/// Returns an error for tracked digest drift, image generation/finalization failure, regenerated
/// digest drift, or any byte difference.
fn verify_reproduced_external_fixture(
    linux: LinuxEnvironment,
    fixture_directory: &Path,
    temporary_root: &Path,
    fixture: &ExternalJournalFixture,
    fake_time: u64,
) -> TaskResult<()> {
    let tracked_filesystem = fixture_directory.join(&fixture.filesystem_file);
    let tracked_journal = fixture_directory.join(&fixture.journal_file);
    require_fixture_digest(
        &tracked_filesystem,
        &fixture.filesystem_sha256,
        &format!("{} tracked filesystem", fixture.name),
    )?;
    require_fixture_digest(
        &tracked_journal,
        &fixture.journal_sha256,
        &format!("{} tracked external journal", fixture.name),
    )?;

    let case_root = temporary_root.join(&fixture.name);
    fs::create_dir(&case_root)?;
    let generated_filesystem = case_root.join("filesystem.img");
    let generated_journal = case_root.join("external-journal.img");
    generate_external_journal_fixture(
        linux,
        &case_root,
        &generated_filesystem,
        &generated_journal,
        fixture,
        fake_time,
    )?;
    require_fixture_digest(
        &generated_filesystem,
        &fixture.filesystem_sha256,
        &format!("{} regenerated filesystem", fixture.name),
    )?;
    require_fixture_digest(
        &generated_journal,
        &fixture.journal_sha256,
        &format!("{} regenerated external journal", fixture.name),
    )?;
    require_identical_files(
        &tracked_filesystem,
        &generated_filesystem,
        &format!("{} filesystem", fixture.name),
    )?;
    require_identical_files(
        &tracked_journal,
        &generated_journal,
        &format!("{} external journal", fixture.name),
    )?;
    Ok(())
}

/// Produces one deterministic dirty external-journal pair using only the pinned external oracle.
///
/// # Errors
///
/// Returns an error for host file I/O, path conversion, loop attachment/finalization, e2fsprogs
/// failure, an unexpected free replay block, or command-file construction.
fn generate_external_journal_fixture(
    linux: LinuxEnvironment,
    case_root: &Path,
    filesystem: &Path,
    journal: &Path,
    fixture: &ExternalJournalFixture,
    fake_time: u64,
) -> TaskResult<()> {
    const FILESYSTEM_BYTES: u64 = 16 * 1024 * 1024;
    const JOURNAL_BYTES: u64 = 4 * 1024 * 1024;

    File::create(filesystem)?.set_len(FILESYSTEM_BYTES)?;
    File::create(journal)?.set_len(JOURNAL_BYTES)?;
    let filesystem_path = linux.tool_path(filesystem)?;
    let journal_path = linux.tool_path(journal)?;
    let loops = FixtureLoopDevices::attach(linux, &journal_path, &filesystem_path)?;
    let generation = (|| -> TaskResult<()> {
        let fake_time = fake_time.to_string();
        let block_size = fixture.block_size.to_string();
        let journal_extended = format!("hash_seed={}", fixture.journal_uuid);
        let mut journal_format =
            linux.command_with_environment("mke2fs", "E2FSPROGS_FAKE_TIME", &fake_time);
        journal_format.args([
            "-q",
            "-F",
            "-O",
            "journal_dev",
            "-b",
            &block_size,
            "-E",
            &journal_extended,
            "-U",
            &fixture.journal_uuid,
            &loops.journal,
        ]);
        run_checked(
            journal_format,
            &format!("external journal format for {}", fixture.name),
        )?;

        let features = if fixture.block_numbers_64bit {
            "metadata_csum,64bit,^metadata_csum_seed,^orphan_file"
        } else {
            "metadata_csum,^64bit,^metadata_csum_seed,^orphan_file"
        };
        let extended = format!(
            "lazy_itable_init=0,lazy_journal_init=0,hash_seed={}",
            fixture.filesystem_uuid
        );
        let journal_option = format!("device={}", loops.journal);
        let mut filesystem_format =
            linux.command_with_environment("mke2fs", "E2FSPROGS_FAKE_TIME", &fake_time);
        filesystem_format.args([
            "-q",
            "-F",
            "-t",
            "ext4",
            "-b",
            &block_size,
            "-O",
            features,
            "-E",
            &extended,
            "-U",
            &fixture.filesystem_uuid,
            "-J",
            &journal_option,
            &loops.filesystem,
        ]);
        run_checked(
            filesystem_format,
            &format!("external filesystem format for {}", fixture.name),
        )?;

        // Journal discovery uses the UUID. Keep its serialized device hint independent of
        // the host's allocated loop number, including every backup superblock.
        let canonical_device = case_root.join("journal-device.commands");
        fs::write(
            &canonical_device,
            "set_super_value journal_dev 1792\nclose -a\n",
        )?;
        let canonical_device_path = linux.tool_path(&canonical_device)?;
        let mut canonicalize =
            linux.command_with_environment("debugfs", "E2FSPROGS_FAKE_TIME", &fake_time);
        canonicalize.args(["-w", "-f", &canonical_device_path, &loops.filesystem]);
        run_checked(
            canonicalize,
            "external journal device-hint canonicalization",
        )?;

        let free_block = debugfs_first_free_block(linux, &loops.filesystem)?;
        if free_block != fixture.replay_block {
            return Err(io::Error::other(format!(
                "{} replay block drift: manifest={} generated={free_block}",
                fixture.name, fixture.replay_block
            ))
            .into());
        }
        let payload = case_root.join("committed-payload.bin");
        write_pattern_block(&payload, fixture.block_size, 0xD4)?;
        let payload_path = linux.tool_path(&payload)?;
        let commands = case_root.join("journal.commands");
        let command_body = format!(
            "journal_open -c -v {checksum} -f {journal}\n\
             journal_write -b {block} {payload}\n\
             journal_close\n",
            checksum = fixture.checksum_version,
            journal = loops.journal,
            block = fixture.replay_block,
            payload = payload_path,
        );
        fs::write(&commands, command_body)?;
        let commands_path = linux.tool_path(&commands)?;
        let mut debugfs =
            linux.command_with_environment("debugfs", "E2FSPROGS_FAKE_TIME", &fake_time);
        debugfs.args(["-w", "-f", &commands_path, &loops.filesystem]);
        run_checked(
            debugfs,
            &format!("external journal transaction for {}", fixture.name),
        )?;
        let sync = linux.command("sync");
        run_checked(sync, "external fixture pre-detach sync")?;
        Ok(())
    })();
    let detach = loops.detach(linux);
    combine_verification_and_cleanup(generation, detach)?;
    normalize_external_debugfs_descriptors(journal, fixture, fake_time)
}

/// Attaches one raw ordinary file to the next free Linux loop device.
///
/// # Errors
///
/// Returns an error when losetup fails or emits an invalid loop-device path.
fn attach_loop_device(linux: LinuxEnvironment, image: &str) -> TaskResult<String> {
    let mut command = linux.command("losetup");
    command.args(["--find", "--show", image]);
    let output = run_checked_output(command, "loop-device attach")?;
    let path = String::from_utf8(output.stdout)?.trim().to_owned();
    if !is_loop_device_path(&path) {
        return Err(io::Error::other(format!(
            "losetup emitted an invalid loop-device path: {path}"
        ))
        .into());
    }
    Ok(path)
}

/// Explicitly releases one loop-device attachment.
///
/// # Errors
///
/// Returns an error when losetup rejects the exact validated device path.
pub(super) fn detach_loop_device(linux: LinuxEnvironment, device: &str) -> TaskResult<()> {
    if !is_loop_device_path(device) {
        return Err(io::Error::other("refusing to detach an invalid loop-device path").into());
    }
    let mut command = linux.command("losetup");
    command.args(["--detach", device]);
    run_checked(command, &format!("loop-device detach for {device}"))
}

/// Whether one child result names exactly `/dev/loop` followed by decimal digits.
pub(super) fn is_loop_device_path(path: &str) -> bool {
    path.strip_prefix("/dev/loop").is_some_and(|suffix| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// Verifies one tracked or regenerated file against its manifest digest.
///
/// # Errors
///
/// Returns an error when the file is missing/unreadable or its SHA-256 differs.
pub(super) fn require_fixture_digest(
    path: &Path,
    expected: &str,
    description: &str,
) -> TaskResult<()> {
    require_file(path, description)?;
    let actual = sha256_file(path)?;
    if actual == expected {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{description} SHA-256 mismatch: expected {expected}, found {actual}"
        ))
        .into())
    }
}

/// Byte-compares two raw fixture files without retaining either image in memory.
///
/// # Errors
///
/// Returns an error for file I/O, differing lengths, or the first differing byte window.
fn require_identical_files(expected: &Path, actual: &Path, description: &str) -> TaskResult<()> {
    if expected.metadata()?.len() != actual.metadata()?.len() {
        return Err(io::Error::other(format!("{description} raw lengths differ")).into());
    }
    let mut expected_file = File::open(expected)?;
    let mut actual_file = File::open(actual)?;
    let mut expected_buffer = vec![0_u8; 64 * 1024];
    let mut actual_buffer = vec![0_u8; 64 * 1024];
    loop {
        let expected_read = expected_file.read(&mut expected_buffer)?;
        let actual_read = actual_file.read(&mut actual_buffer)?;
        if expected_read != actual_read {
            return Err(io::Error::other(format!("{description} raw read lengths differ")).into());
        }
        if expected_read == 0 {
            return Ok(());
        }
        let expected_bytes = expected_buffer
            .get(..expected_read)
            .ok_or_else(|| io::Error::other("expected fixture read range is invalid"))?;
        let actual_bytes = actual_buffer
            .get(..actual_read)
            .ok_or_else(|| io::Error::other("actual fixture read range is invalid"))?;
        if expected_bytes != actual_bytes {
            return Err(io::Error::other(format!("{description} raw bytes differ")).into());
        }
    }
}

/// Canonicalizes descriptors in one dedicated external-journal image.
///
/// # Errors
///
/// Returns an error for fractional device blocks, unsupported device length, invalid JBD2
/// placement/profile, an absent committed transaction, unrecognized debugfs bytes, or file I/O.
fn normalize_external_debugfs_descriptors(
    journal: &Path,
    fixture: &ExternalJournalFixture,
    fake_time: u64,
) -> TaskResult<()> {
    const EXT_SUPERBLOCK_END: u64 = 2048;

    let block_size = u64::from(fixture.block_size);
    let device_bytes = journal.metadata()?.len();
    if device_bytes
        .checked_rem(block_size)
        .ok_or_else(|| io::Error::other("external journal block size is zero"))?
        != 0
    {
        return Err(
            io::Error::other("external journal length is not divisible by its block size").into(),
        );
    }
    let capacity_blocks = u32::try_from(
        device_bytes
            .checked_div(block_size)
            .ok_or_else(|| io::Error::other("external journal block size is zero"))?,
    )?;
    let superblock_block = u32::try_from(EXT_SUPERBLOCK_END.div_ceil(block_size))?;
    let evidence = normalize_debugfs_descriptors(
        journal,
        JournalImageLayout::ExternalIdentity {
            capacity_blocks,
            superblock_block,
        },
        JournalInteropCase {
            block_size: fixture.block_size,
            checksum_version: fixture.checksum_version,
            block_numbers_64bit: fixture.block_numbers_64bit,
            revokes: false,
        },
        DebugfsCommitTimestamp::Canonical(fake_time),
    )?;
    if evidence.first_committed_descriptors.is_none() {
        return Err(io::Error::other(format!(
            "debugfs did not emit a committed external-journal transaction: {evidence:?}"
        ))
        .into());
    }
    Ok(())
}
