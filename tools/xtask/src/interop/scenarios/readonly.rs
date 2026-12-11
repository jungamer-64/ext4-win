//! Observable RO recovery is compared with native kernel mounts of independent image copies.

use super::image::read_image_block;
use super::journal_fixtures::{
    detach_loop_device, is_loop_device_path, journal_fixture_directory,
    parse_journal_fixture_manifest,
};
use super::*;
use ext4_core::{
    DeviceWriteAccess, Ext4Gid, Ext4ProjectId, Ext4Uid, MountAccess, QuotaSubject, ReadOnlyRecovery,
};

/// Stable file bytes used for both native and core namespace observations.
const PAYLOAD: &[u8] = b"ro-mount-payload\n";

/// Current-source storage execution with explicit physical protection and effect observation.
struct ObservedStorage {
    /// Only disposable images owned by this verifier can be accessed.
    inner: FileStorageAdapter,
    /// Physical protection is independent of RO filesystem access.
    access: DeviceWriteAccess,
    /// Submitted writes and flushes, including rejected effects.
    effects: usize,
}

impl HostStorage for ObservedStorage {
    fn length(&self, target: ext4_core::StorageTarget) -> TaskResult<u64> {
        self.inner.length(target)
    }
    fn read_exact(
        &mut self,
        target: ext4_core::StorageTarget,
        offset: u64,
        output: &mut [u8],
    ) -> TaskResult<()> {
        self.inner.read_exact(target, offset, output)
    }
    fn write_all(
        &mut self,
        target: ext4_core::StorageTarget,
        offset: u64,
        input: &[u8],
    ) -> TaskResult<()> {
        self.effects = self
            .effects
            .checked_add(1)
            .ok_or_else(|| io::Error::other("effect count exhausted"))?;
        if self.access == DeviceWriteAccess::ReadOnly {
            return Err(io::Error::other("write to protected image").into());
        }
        self.inner.write_all(target, offset, input)
    }
    fn flush(&mut self, target: ext4_core::StorageTarget) -> TaskResult<()> {
        self.effects = self
            .effects
            .checked_add(1)
            .ok_or_else(|| io::Error::other("effect count exhausted"))?;
        if self.access == DeviceWriteAccess::ReadOnly {
            return Err(io::Error::other("flush of protected image").into());
        }
        self.inner.flush(target)
    }
}

/// Fields whose observable values identify recovery without comparing unrelated kernel clocks.
#[derive(Debug, Eq, PartialEq)]
struct Observation {
    /// The named file must exist and retain all bytes while its orphan peer is absent.
    payload: Vec<u8>,
    /// Label distinguishes uncheckpointed committed metadata from home metadata.
    label: Vec<u8>,
    /// Independent raw recovery and orphan tracking fields after native/core completion.
    metadata: [u32; 3],
    /// The fixture seeds slots only in the first independently located orphan-file block.
    orphan_entries: Vec<u32>,
}

/// Reads only independently located primary fields, without mounting through the implementation.
/// # Errors
/// Returns truncated primary bytes or image I/O failure.
fn observation(
    linux: LinuxEnvironment,
    image: &Path,
    payload: Vec<u8>,
    label: Vec<u8>,
) -> TaskResult<Observation> {
    let mut file = File::open(image)?;
    let raw = read_image_block(&mut file, 1, 1024)?;
    Ok(Observation {
        payload,
        label,
        metadata: [
            le_u32_at(&raw, 96)? & 4,
            le_u32_at(&raw, 100)? & 0x10000,
            le_u32_at(&raw, 0xe8)?,
        ],
        orphan_entries: orphan::ro_orphan_entries(linux, image)?,
    })
}

/// Decodes fixture bytes independently of production superblock parsing.
/// # Errors
/// Returns a truncated field error.
fn le_u32_at(bytes: &[u8], offset: usize) -> TaskResult<u32> {
    let field = bytes
        .get(
            offset
                ..offset
                    .checked_add(4)
                    .ok_or_else(|| io::Error::other("field overflow"))?,
        )
        .ok_or_else(|| io::Error::other("missing primary field"))?;
    Ok(u32::from_le_bytes(field.try_into()?))
}

/// Native mount acceptance and namespace/content on a verifier-owned loop device.
/// # Errors
/// Preserves loop, mount observation and mandatory unmount/detach failures.
fn native_observation(
    linux: LinuxEnvironment,
    image: &Path,
    directory: &Path,
    recovery: ReadOnlyRecovery,
    access: DeviceWriteAccess,
) -> TaskResult<Option<Observation>> {
    fs::create_dir(directory)?;
    let mut attach = linux.command("losetup");
    attach.args(["--find", "--show"]);
    if access == DeviceWriteAccess::ReadOnly {
        attach.arg("--read-only");
    }
    attach.arg(linux.tool_path(image)?);
    let device = String::from_utf8(run_checked_output(attach, "RO oracle loop attach")?.stdout)?
        .trim()
        .to_owned();
    if !is_loop_device_path(&device) {
        return Err(io::Error::other("invalid owned loop identity").into());
    }
    let directory_path = linux.tool_path(directory)?;
    let mut mount = linux.command("mount");
    mount.args([
        "-t",
        "ext4",
        "-o",
        if recovery == ReadOnlyRecovery::NoLoad {
            "ro,noload"
        } else {
            "ro"
        },
        &device,
        &directory_path,
    ]);
    let accepted = match mount.output() {
        Ok(output) => output.status.success(),
        Err(error) => {
            let cleanup = detach_loop_device(linux, &device);
            return combine_verification_and_cleanup(Err(error.into()), cleanup);
        }
    };
    let result = if accepted {
        let read = (|| -> TaskResult<Vec<u8>> {
            let mut cat = linux.command("cat");
            cat.arg(format!("{directory_path}/payload"));
            let payload = run_checked_output(cat, "RO kernel payload")?.stdout;
            let mut absent = linux.command("test");
            absent.args(["!", "-e", &format!("{directory_path}/victim")]);
            run_checked(absent, "RO kernel orphan namespace")?;
            Ok(payload)
        })();
        let mut unmount = linux.command("umount");
        unmount.arg(&directory_path);
        // A failed unmount retains the image and exact loop identity in the diagnostic.
        run_checked(
            unmount,
            &format!("RO oracle unmount; retained device {device}"),
        )?;
        read.map(Some)
    } else {
        Ok(None)
    };
    let payload = combine_verification_and_cleanup(result, detach_loop_device(linux, &device))?;
    fs::remove_dir(directory)?;
    payload
        .map(|payload| {
            let mut file = File::open(image)?;
            let raw = read_image_block(&mut file, 1, 1024)?;
            let label = raw
                .get(120..136)
                .ok_or_else(|| io::Error::other("missing label"))?;
            observation(
                linux,
                image,
                payload,
                label
                    .iter()
                    .copied()
                    .take_while(|byte| *byte != 0)
                    .collect(),
            )
        })
        .transpose()
}

/// Observes the mounted core epoch and proves that close cannot emit extra RO effects.
/// # Errors
/// Returns mount/read failure or a violation of namespace, authority or write-free close.
fn core_observation(
    linux: LinuxEnvironment,
    image: &Path,
    recovery: ReadOnlyRecovery,
    access: DeviceWriteAccess,
) -> TaskResult<(Option<Observation>, usize)> {
    let mut storage = ObservedStorage {
        inner: FileStorageAdapter::open_internal(image)?,
        access,
        effects: 0,
    };
    let completed =
        match mount_internal_core(&mut storage, MountAccess::ReadOnly { recovery }, access) {
            Ok(completed) => completed,
            Err(error) if storage.effects == 0 => {
                // Mount rejection is compared with the kernel; transport or setup errors still fail.
                if matches!(
                    error.downcast_ref::<ext4_core::MountFailure>(),
                    Some(ext4_core::MountFailure {
                        reason: ext4_core::Error::ChecksumMismatch
                            | ext4_core::Error::ReadOnlyFilesystem,
                        media: ext4_core::MountMediaOutcome::Unchanged,
                    })
                ) {
                    return Ok((None, 0));
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        };
    let (profile, epoch, coordinator, _ownership) = (*completed).into_parts();
    let mut cache = ext4_core::MetadataCache::try_new(&epoch).map_err(core_task_error)?;
    if !matches!(
        coordinator.mutation_context(cache.access(&epoch)),
        Err(ext4_core::Error::ReadOnlyFilesystem)
    ) {
        return Err(io::Error::other("RO epoch admitted media mutation").into());
    }
    let mut operation = ext4_core::EpochReadOperation::new(&profile);
    let mut event = ext4_core::OperationEvent::Admitted;
    let payload = loop {
        let mut crypto = UnkeyedCryptographicOperation;
        match operation.run(
            event,
            coordinator
                .read_context(cache.access(&epoch))
                .map_err(core_task_error)?,
            &mut crypto,
            |pass| {
                let ext4_core::ChildLookup::Found(child) = pass.lookup_child(
                    ext4_core::DirectoryNodeId::ROOT,
                    &ext4_core::Ext4Name::new(b"payload")?,
                )?
                else {
                    return Err(ext4_core::Error::DirectoryEntryNotFound);
                };
                let ext4_core::NodeId::File(file) = *child.node() else {
                    return Err(ext4_core::Error::WrongInodeKind);
                };
                let mut bytes = [0; PAYLOAD.len()];
                let _read = pass.read_file(file, ext4_core::FileOffset::ZERO, &mut bytes)?;
                if !matches!(
                    pass.lookup_child(
                        ext4_core::DirectoryNodeId::ROOT,
                        &ext4_core::Ext4Name::new(b"victim")?
                    )?,
                    ext4_core::ChildLookup::NotFound
                ) {
                    return Err(ext4_core::Error::InvalidOrphanTracking);
                }
                Ok(bytes)
            },
        ) {
            ext4_core::ReadTransition::SubmitLower { request, suspended } => {
                event = ext4_core::OperationEvent::StorageCompleted(complete_file_request(
                    &mut storage,
                    request,
                )?);
                operation = suspended;
            }
            ext4_core::ReadTransition::Complete(result) => {
                break result.map_err(core_task_error)?;
            }
        }
    };
    let effects = storage.effects;
    complete_core_clean_close(&mut storage, &profile, &coordinator)?;
    if storage.effects != effects {
        return Err(io::Error::other("RO close submitted a media effect").into());
    }
    Ok((
        Some(observation(
            linux,
            image,
            payload.to_vec(),
            epoch.identity().label().bytes().to_vec(),
        )?),
        effects,
    ))
}

/// Compares quota records from production mounts with the independently generated image and
/// the debugfs quota reader. A read-only mount must leave the image byte-for-byte intact.
///
/// # Errors
/// Propagates filesystem construction, oracle parsing, read-only mount and observation errors.
fn verify_quota_observation(linux: LinuxEnvironment, root: &Path) -> TaskResult<()> {
    let subjects = [
        ("user", QuotaSubject::User(Ext4Uid::from_u32(0))),
        ("group", QuotaSubject::Group(Ext4Gid::from_u32(0))),
        ("project", QuotaSubject::Project(Ext4ProjectId::from_u32(0))),
    ];
    for block_size in ["1024", "4096"] {
        let image = root.join(format!("quota-{block_size}.img"));
        File::create(&image)?.set_len(64 * 1024 * 1024)?;
        let path = linux.tool_path(&image)?;
        let mut format = linux.command("mke2fs");
        format.args([
            "-q",
            "-F",
            "-t",
            "ext4",
            "-b",
            block_size,
            "-O",
            "quota,project",
            "-E",
            "quotatype=usrquota:grpquota:prjquota,root_owner=65536:0",
            &path,
        ]);
        run_checked(format, "RO quota fixture format")?;
        let checksum = sha256_file(&image)?;
        let mut storage = ObservedStorage {
            inner: FileStorageAdapter::open_internal(&image)?,
            access: DeviceWriteAccess::ReadOnly,
            effects: 0,
        };
        let completed = mount_internal_core(
            &mut storage,
            MountAccess::ReadOnly {
                recovery: ReadOnlyRecovery::Replay,
            },
            DeviceWriteAccess::ReadOnly,
        )?;
        let ((records, first, sparse, exhausted), _) =
            drive_core_read_observed(&mut storage, *completed, |pass| {
                let [(_, user), (_, group), (_, project)] = subjects;
                Ok((
                    [
                        pass.quota_record(user)?,
                        pass.quota_record(group)?,
                        pass.quota_record(project)?,
                    ],
                    pass.next_user_quota(Ext4Uid::from_u32(0))?,
                    pass.next_user_quota(Ext4Uid::from_u32(1))?,
                    pass.next_user_quota(Ext4Uid::from_u32(65_537))?,
                ))
            })?;
        if first.map(|(uid, _)| uid.as_u32()) != Some(0)
            || sparse.map(|(uid, _)| uid.as_u32()) != Some(65_536)
            || exhausted.is_some()
        {
            return Err(
                io::Error::other("user quota enumeration lost a sparse UID or its end").into(),
            );
        }
        let mut usage = [(0, 0); 3];
        for ((name, record), expected) in subjects
            .map(|(name, _)| name)
            .into_iter()
            .zip(records)
            .zip(&mut usage)
        {
            let record =
                record.ok_or_else(|| io::Error::other(format!("missing {name} quota record")))?;
            *expected = quota_usage_oracle(linux, &image, name)?;
            if (record.space_used.as_u64(), record.inodes_used.as_u64()) != *expected {
                return Err(io::Error::other(format!(
                    "{name} quota disagrees with debugfs: {record:?}, expected {expected:?}"
                ))
                .into());
            }
        }
        if storage.effects != 0 || sha256_file(&image)? != checksum {
            return Err(io::Error::other("quota observation changed its read-only image").into());
        }
        if block_size == "4096" {
            verify_quota_orphan(linux, root, &image, subjects, usage)?;
        }
    }
    Ok(())
}

/// Reads the usage for ID 0 from e2fsprogs without using the production quota parser.
/// # Errors
/// Returns command errors or a missing/malformed usage record.
fn quota_usage_oracle(linux: LinuxEnvironment, image: &Path, kind: &str) -> TaskResult<(u64, u64)> {
    let oracle = debugfs::debugfs_request_output(linux, image, &format!("list_quota {kind}"))?;
    oracle
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != "0" {
                return None;
            }
            let space = fields.next()?.parse::<u64>().ok()?;
            let inodes = fields.nth(2)?.parse::<u64>().ok()?;
            Some((space, inodes))
        })
        .ok_or_else(|| io::Error::other(format!("missing debugfs {kind} quota: {oracle}")).into())
}

/// Checks each quota domain when recovering an independently charged orphan.
///
/// # Errors
/// Propagates fixture, orphan recovery and independent usage or allocation mismatches.
fn verify_quota_orphan(
    linux: LinuxEnvironment,
    root: &Path,
    image: &Path,
    subjects: [(&str, QuotaSubject); 3],
    initial: [(u64, u64); 3],
) -> TaskResult<()> {
    let payload = root.join("quota-orphan-payload.bin");
    fs::write(&payload, PAYLOAD)?;
    let path = linux.tool_path(image)?;
    let victim = orphan::create_file(linux, &path, &linux.tool_path(&payload)?, "/victim")?;
    let mut e2fsck = linux.command("e2fsck");
    let repair = e2fsck.args(["-f", "-y", &path]).output()?;
    if !matches!(repair.status.code(), Some(0 | 1)) {
        return Err(
            io::Error::other(format!("charging quota fixture with e2fsck: {repair:?}")).into(),
        );
    }
    for ((name, _), before) in subjects.into_iter().zip(initial) {
        let charged = quota_usage_oracle(linux, image, name)?;
        if charged.0.checked_sub(before.0) != Some(4096)
            || charged.1.checked_sub(before.1) != Some(1)
        {
            return Err(io::Error::other(format!(
                "unexpected {name} orphan charge: {charged:?}, initial {before:?}"
            ))
            .into());
        }
    }
    let orphan = orphan::track_ro_orphan(linux, image, victim, orphan::RoOrphanTracker::Chain)?;
    let digest = sha256_file(image)?;
    let replay_access = MountAccess::ReadOnly {
        recovery: ReadOnlyRecovery::Replay,
    };
    let probe = root.join("quota-orphan-probe.img");
    fs::copy(image, &probe)?;
    let effects = super::crash::require_completed_effect_probe(
        "quota orphan recovery",
        run_internal_mount_until_boundary(&probe, replay_access, None)?,
    )?;
    fs::remove_file(&probe)?;
    for (index, effect) in effects.iter().enumerate() {
        if !matches!(effect, StorageEffect::Flush { .. }) {
            continue;
        }
        let cut = EffectCut {
            effect: index
                .checked_add(1)
                .ok_or_else(|| io::Error::other("effect index exhausted"))?,
            persistence: CrashPersistence::DurableOnly,
        };
        let interrupted = root.join(format!("quota-orphan-cut-{}.img", cut.effect));
        fs::copy(image, &interrupted)?;
        super::crash::require_stopped_effect(
            "quota orphan recovery",
            cut,
            run_internal_mount_until_boundary(&interrupted, replay_access, Some(cut))?,
        )?;
        if !run_internal_mount_until_boundary(&interrupted, replay_access, None)?.completed {
            return Err(io::Error::other("quota orphan restart stopped before publication").into());
        }
        orphan.require_allocation(linux, &interrupted, false)?;
        require_quota_usage_on_media(linux, &interrupted, subjects, initial)?;
        fs::remove_file(interrupted)?;
    }
    let mut storage = ObservedStorage {
        inner: FileStorageAdapter::open_internal(image)?,
        access: DeviceWriteAccess::Writable,
        effects: 0,
    };
    let noload = mount_internal_core(
        &mut storage,
        MountAccess::ReadOnly {
            recovery: ReadOnlyRecovery::NoLoad,
        },
        DeviceWriteAccess::Writable,
    )?;
    let (record, _) = drive_core_read_observed(&mut storage, *noload, |pass| {
        Ok(pass.quota_record(QuotaSubject::User(Ext4Uid::from_u32(0))))
    })?;
    if record != Err(ext4_core::Error::QuotaRecoveryRequired) || storage.effects != 0 {
        return Err(
            io::Error::other("noload quota admitted stale accounting or wrote media").into(),
        );
    }
    for (access, recovery) in [
        (
            DeviceWriteAccess::ReadOnly,
            ReadOnlyRecovery::Memory {
                limit: ext4_core::RecoveryMemoryLimit::DEFAULT,
            },
        ),
        (DeviceWriteAccess::Writable, ReadOnlyRecovery::Replay),
    ] {
        storage.access = access;
        let completed =
            mount_internal_core(&mut storage, MountAccess::ReadOnly { recovery }, access).map_err(
                |error| io::Error::other(format!("quota orphan mount with {recovery:?}: {error}")),
            )?;
        let (usage, _) = drive_core_read_observed(&mut storage, *completed, |pass| {
            let mut usage = [(0, 0); 3];
            for ((_, subject), used) in subjects.into_iter().zip(&mut usage) {
                let record = pass
                    .quota_record(subject)?
                    .ok_or(ext4_core::Error::InvalidQuota)?;
                *used = (record.space_used.as_u64(), record.inodes_used.as_u64());
            }
            Ok(usage)
        })?;
        if usage != initial {
            return Err(io::Error::other(format!(
                "incorrect quota after {recovery:?}: {usage:?}, expected {initial:?}"
            ))
            .into());
        }
        if access == DeviceWriteAccess::ReadOnly {
            if storage.effects != 0 || sha256_file(image)? != digest {
                return Err(io::Error::other("private quota recovery modified the image").into());
            }
            orphan.require_allocation(linux, image, true)?;
        }
    }
    orphan.require_allocation(linux, image, false)?;
    require_quota_usage_on_media(linux, image, subjects, initial)
}

/// # Errors
/// Reports a failed oracle or a persisted usage that diverges from the expected endpoint.
fn require_quota_usage_on_media(
    linux: LinuxEnvironment,
    image: &Path,
    subjects: [(&str, QuotaSubject); 3],
    initial: [(u64, u64); 3],
) -> TaskResult<()> {
    for ((name, _), before) in subjects.into_iter().zip(initial) {
        let recovered = quota_usage_oracle(linux, image, name)?;
        if recovered != before {
            return Err(io::Error::other(format!(
                "debugfs {name} quota after reclaim: {recovered:?}, expected {before:?}"
            ))
            .into());
        }
    }
    debugfs::verify_internal_e2fsck_clean(linux, image, "quota orphan recovery")
}

/// Compares native-kernel and production-core RO recovery on disposable image pairs.
/// # Errors
/// Requires Linux root/loop authority and pinned tools; rejects any mount or observable mismatch.
pub(crate) fn verify_ro_interop(repository_root: &Path) -> TaskResult<()> {
    let manifest = parse_journal_fixture_manifest(
        &journal_fixture_directory(repository_root).join("provenance.manifest"),
    )?;
    let linux = LinuxEnvironment::require(&manifest.e2fsprogs_version)?;
    linux.require_loop_device_authority()?;
    let root = create_task_directory(repository_root, "ro-interop")?;
    let verification = (|| -> TaskResult<()> {
        verify_quota_observation(linux, &root)?;
        let payload = root.join("payload.bin");
        fs::write(&payload, PAYLOAD)?;
        for state in ["clean", "journal", "chain", "orphan-file", "bad-checksum"] {
            let source = root.join(format!("{state}.img"));
            File::create(&source)?.set_len(64 * 1024 * 1024)?;
            let path = linux.tool_path(&source)?;
            let mut format = linux.command("mke2fs");
            format.args([
                "-q",
                "-F",
                "-t",
                "ext4",
                "-b",
                "4096",
                "-O",
                "orphan_file,metadata_csum,64bit,^metadata_csum_seed",
                "-E",
                "lazy_itable_init=0,lazy_journal_init=0",
                "-J",
                "size=4",
                "-L",
                "ro-home",
                &path,
            ]);
            run_checked(format, "RO fixture format")?;
            let mut populate = linux.command("debugfs");
            populate.args([
                "-w",
                "-R",
                &format!("write {} /payload", linux.tool_path(&payload)?),
                &path,
            ]);
            run_checked(populate, "RO independent namespace")?;
            let orphan = match state {
                "journal" => {
                    drive_core_commit_without_checkpoint(&source, b"ro-replayed")?;
                    None
                }
                "chain" | "orphan-file" => Some(orphan::seed_ro_orphan(
                    linux,
                    &source,
                    &payload,
                    if state == "chain" {
                        orphan::RoOrphanTracker::Chain
                    } else {
                        orphan::RoOrphanTracker::File
                    },
                )?),
                "bad-checksum" => {
                    let mut file = OpenOptions::new().read(true).write(true).open(&source)?;
                    file.seek(io::SeekFrom::Start(2044))?;
                    let mut byte = [0];
                    file.read_exact(&mut byte)?;
                    let checksum = byte
                        .first_mut()
                        .ok_or_else(|| io::Error::other("missing checksum byte"))?;
                    *checksum ^= 1;
                    file.seek(io::SeekFrom::Start(2044))?;
                    file.write_all(&byte)?;
                    file.sync_all()?;
                    None
                }
                _ => None,
            };
            let original = sha256_file(&source)?;
            for recovery in [ReadOnlyRecovery::Replay, ReadOnlyRecovery::NoLoad] {
                for access in [DeviceWriteAccess::Writable, DeviceWriteAccess::ReadOnly] {
                    let name = format!("{state}-{recovery:?}-{access:?}");
                    let native = root.join(format!("{name}-kernel.img"));
                    let core = root.join(format!("{name}-core.img"));
                    fs::copy(&source, &native)?;
                    fs::copy(&source, &core)?;
                    let expected = native_observation(
                        linux,
                        &native,
                        &root.join(format!("{name}-mount")),
                        recovery,
                        access,
                    )?;
                    let (actual, effects) = core_observation(linux, &core, recovery, access)?;
                    let native_changed = sha256_file(&native)? != original;
                    let core_changed = sha256_file(&core)? != original;
                    if actual != expected
                        || native_changed != core_changed
                        || (access == DeviceWriteAccess::ReadOnly && effects != 0)
                    {
                        return Err(io::Error::other(format!("RO kernel mismatch {name}: core {actual:?}, kernel {expected:?}, effects {effects}, media changed core {core_changed}, kernel {native_changed}")).into());
                    }
                    if let Some(orphan) = &orphan {
                        let protected = access == DeviceWriteAccess::ReadOnly;
                        if !protected && expected.is_none() {
                            return Err(io::Error::other(format!(
                                "{name}: the RO orphan fixture must mount and reclaim allocations"
                            ))
                            .into());
                        }
                        orphan.require_allocation(linux, &native, protected)?;
                        orphan.require_allocation(linux, &core, protected)?;
                    }
                    if recovery == ReadOnlyRecovery::Replay
                        && access == DeviceWriteAccess::Writable
                        && state != "bad-checksum"
                    {
                        let memory = root.join(format!("{state}-memory.img"));
                        fs::copy(&source, &memory)?;
                        let before = sha256_file(&memory)?;
                        let (private, effects) = core_observation(
                            linux,
                            &memory,
                            ReadOnlyRecovery::Memory {
                                limit: ext4_core::RecoveryMemoryLimit::DEFAULT,
                            },
                            DeviceWriteAccess::ReadOnly,
                        )?;
                        if effects != 0
                            || sha256_file(&memory)? != before
                            || private.as_ref().map(|view| (&view.payload, &view.label))
                                != actual.as_ref().map(|view| (&view.payload, &view.label))
                        {
                            return Err(io::Error::other(format!(
                                "private RO recovery mismatch: {state}"
                            ))
                            .into());
                        }
                        fs::remove_file(memory)?;
                    }
                    fs::remove_file(native)?;
                    fs::remove_file(core)?;
                }
            }
            fs::remove_file(source)?;
        }
        Ok(())
    })();
    // Keep diagnostics and any still-owned loop image after failure; never traverse a live mount.
    verification?;
    remove_task_directory(repository_root, &root, "ro-interop")?;
    println!("native Linux RO mount interoperability: PASS");
    Ok(())
}
