//! Opt-in retained-file lifecycle on internally journaled images.

use super::{
    CoreMutationReceiver, FileStorageAdapter, LinuxEnvironment, TaskResult,
    complete_core_clean_close, complete_prepared_mutation, complete_published_checkpoint,
    core_task_error, create_task_directory, drive_internal_core_read, finish_core_commit,
    journal_fixture_directory, mount_internal_core, parse_journal_fixture_manifest,
    prepare_core_mutation, prepare_core_mutation_with_receiver, read_core_epoch,
    remove_task_directory, run_checked,
};
use ext4_core::{
    ChildLookup, CommittedEpoch, CommittedReadPass, DeviceWriteAccess, DirectoryNodeId,
    EpochReadPass, Ext4Name, FileNodeId, FileOffset, MountAccess, MountedProfile,
    MutationCoordinatorState, MutationResolvePass, NodeId, PublishedMutation, ReadBytes,
    RetainedFile, RetainedLinkIdentity, RetainedTimeUpdate, RetainedWriteAttribute,
    RetainedWriteTimes, XattrName, XattrNamespace, XattrValue,
};
use std::{
    fs::{self, File},
    io,
    path::Path,
};

use super::{
    debugfs::{
        debugfs_free_space, debugfs_path_exists, debugfs_request_output, debugfs_require_file,
        debugfs_require_xattr_absent, require_free_space_delta, verify_internal_e2fsck_clean,
    },
    mutation::mutation_file_metadata,
};

const TASK: &str = "retained-internal-interop";
const NAME: &[u8] = b"retained.bin";
const PATH: &str = "/retained.bin";
const OLD: &[u8; 15] = b"old stream data";
const NEW: &[u8; 15] = b"new stream data";
const OVERWRITTEN: &[u8; 15] = b"retained writes";
/// Independent expected bytes for the Windows v1 archive-only metadata encoding.
const ARCHIVE_BYTES: &[u8; 8] = &[1, 0, 0, 0, 0x20, 0, 0, 0];
const ARCHIVE_LOCAL: &[u8] = b"ext4win.attributes";
const ARCHIVE_NAME: &[u8] = b"user.ext4win.attributes";

/// Allocation and accounting policies to check during live unlink and final release.
#[derive(Clone, Copy)]
enum RetainedProfile {
    /// Block allocation with an independent orphan tracker.
    OrphanFile,
    /// Four-block clusters charged to user, group and project ledgers.
    BigallocQuota,
}

/// Generates and verifies internal-JBD2 retained-file lifecycles without mounting a device.
/// # Errors
/// Fails on a missing Linux/tool prerequisite, any production transition failure, or an independent
/// namespace, data, allocation or e2fsck mismatch. An unsupported lane cannot pass.
pub(crate) fn verify_retained_internal_interop(repository_root: &Path) -> TaskResult<()> {
    if !cfg!(target_os = "linux") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "retained internal interoperability requires Linux with manifest-pinned e2fsprogs",
        )
        .into());
    }
    let directory = journal_fixture_directory(repository_root);
    let manifest = parse_journal_fixture_manifest(&directory.join("provenance.manifest"))?;
    let linux = LinuxEnvironment::require(&manifest.e2fsprogs_version)?;
    let temporary_root = create_task_directory(repository_root, TASK)?;
    let restart = temporary_root.join("restart.img");
    let result = [
        ("ordinary", RetainedProfile::OrphanFile),
        ("bigalloc-quota", RetainedProfile::BigallocQuota),
    ]
    .into_iter()
    .try_for_each(|(folder, profile)| {
        let scratch = temporary_root.join(folder);
        fs::create_dir(&scratch)?;
        verify_image(linux, &scratch, &scratch.join("filesystem.img"), profile)
    })
    .and_then(|()| verify_retained_restart(linux, &restart))
    .and_then(|()| verify_archive_replay(linux, &temporary_root));
    if result.is_err() {
        eprintln!(
            "retained internal interoperability images retained: {}",
            temporary_root.display()
        );
    }
    result?;
    remove_task_directory(repository_root, &temporary_root, TASK)?;
    println!(
        "internal JBD2 retained unlink, independent I/O, atomic archive overwrite, reclamation and restart replay: PASS"
    );
    Ok(())
}

/// Creates each fixture exclusively so a stale image cannot substitute for an empty volume.
/// # Errors
/// Propagates regular-file creation, tool path translation and formatter failure.
fn format_image(linux: LinuxEnvironment, image: &Path, profile: RetainedProfile) -> TaskResult<()> {
    const IMAGE_BYTES: u64 = 64 * 1024 * 1024;
    File::create_new(image)?.set_len(IMAGE_BYTES)?;
    let path = linux.tool_path(image)?;
    let mut command = linux.command("mke2fs");
    command.args(["-q", "-F", "-t", "ext4", "-b", "4096", "-J", "size=4"]);
    match profile {
        RetainedProfile::OrphanFile => command.args([
            "-O", "has_journal,orphan_file,metadata_csum,metadata_csum_seed,64bit,^bigalloc,^quota,^inline_data",
            "-E", "lazy_itable_init=0,lazy_journal_init=0",
        ]),
        RetainedProfile::BigallocQuota => command.args([
            "-O", "has_journal,orphan_file,metadata_csum,metadata_csum_seed,64bit,bigalloc,quota,project,^inline_data",
            "-C", "16384", "-N", "256",
            "-E", "quotatype=usrquota:grpquota:prjquota,lazy_itable_init=0,lazy_journal_init=0",
        ]),
    };
    command.arg(path);
    run_checked(command, "internal retained-file fixture format")
}

/// Verifies the old allocation survives same-name recreation and is reclaimed only when returned.
/// # Errors
/// Returns a production or independent-observation failure at the first mismatch.
fn verify_image(
    linux: LinuxEnvironment,
    scratch: &Path,
    image: &Path,
    profile: RetainedProfile,
) -> TaskResult<()> {
    format_image(linux, image, profile)?;
    verify_internal_e2fsck_clean(linux, image, "fresh retained-file fixture")?;
    let name = Ext4Name::new(NAME).map_err(core_task_error)?;
    let mut mounted = RetainedImageMount::open(image)?;
    let original = mounted.write_new_file(&name, OLD)?;
    let origin =
        mounted.read(|pass| pass.open_retained_link_identity(DirectoryNodeId::ROOT, &name))?;
    let free_with_one_file = mounted.epoch.geometry().free_cluster_count();
    let owner = mounted.retain(&name, &origin, false)?;
    let after_unlink = mounted.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &name))?;
    if !matches!(after_unlink, ChildLookup::NotFound)
        || mounted.epoch.geometry().free_cluster_count() != free_with_one_file
    {
        return Err(io::Error::other(
            "retained unlink did not hide exactly one name and keep its data allocation",
        )
        .into());
    }
    mounted.require_retained_payload(&owner, FileOffset::ZERO, OLD)?;

    let replacement = mounted.write_new_file(&name, NEW)?;
    if replacement == original {
        return Err(io::Error::other("same-name recreation reused a still-retained inode").into());
    }
    mounted.change(|pass| {
        pass.write_retained_file(
            &owner,
            FileOffset::ZERO,
            OVERWRITTEN,
            ext4_core::RetainedWriteTimes::AUTOMATIC,
        )
    })?;
    mounted.require_retained_payload(&owner, FileOffset::ZERO, OVERWRITTEN)?;
    // Cross the cluster boundary from a hole in the original allocation into a new cluster.
    let offset = FileOffset::from_bytes(16_382);
    mounted.change(|pass| {
        pass.write_retained_file(&owner, offset, b"tail", RetainedWriteTimes::AUTOMATIC)
    })?;
    mounted.require_retained_payload(&owner, FileOffset::from_bytes(16_380), b"\0\0tail")?;
    mounted.read(|pass| require_named_payload(pass, &name, replacement, NEW))?;

    let reclaim = owner
        .into_reclaim(&mounted.coordinator)
        .map_err(|(error, _owner)| core_task_error(error))?;
    let mut next = Some(reclaim);
    while let Some(batch) = next {
        next = mounted.change(|pass| pass.reclaim_retained_file(&batch))?;
    }
    if mounted.epoch.geometry().free_cluster_count() != free_with_one_file {
        return Err(io::Error::other("retained allocation was not fully reclaimed").into());
    }
    mounted.close()?;
    drive_internal_core_read(image, |pass| {
        require_named_payload(pass, &name, replacement, NEW)
    })?;
    debugfs_require_file(linux, scratch, image, PATH, NEW, 1, "same-name replacement")?;
    if matches!(profile, RetainedProfile::BigallocQuota) {
        let owner = mutation_file_metadata().map_err(core_task_error)?.owner();
        for subject in [
            ("user", owner.uid().as_u32()),
            ("group", owner.gid().as_u32()),
        ] {
            super::quota::require_usage(linux, image, subject, (16_384, 1))?;
        }
    }
    verify_internal_e2fsck_clean(linux, image, "reclaimed internal retained file")
}

/// Stops after commit durability and visibility, but before checkpoint home writes.
/// # Errors
/// Propagates an inability to publish, replay, reclaim or independently verify the fresh image.
fn verify_retained_restart(linux: LinuxEnvironment, image: &Path) -> TaskResult<()> {
    format_image(linux, image, RetainedProfile::OrphanFile)?;
    verify_internal_e2fsck_clean(linux, image, "fresh retained restart fixture")?;
    let independent_before = debugfs_free_space(linux, image)?;
    let name = Ext4Name::new(NAME).map_err(core_task_error)?;
    let mut mounted = RetainedImageMount::open(image)?;
    let free_before_create = mounted.epoch.geometry().free_cluster_count();
    let _original = mounted.write_new_file(&name, OLD)?;
    let origin =
        mounted.read(|pass| pass.open_retained_link_identity(DirectoryNodeId::ROOT, &name))?;
    let (published, owner) = mounted.publish_retention(&name, &origin, false)?;
    let (epoch, not_started) = published.into_parts();
    mounted.epoch = epoch;
    if !matches!(
        mounted.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &name))?,
        ChildLookup::NotFound
    ) {
        return Err(
            io::Error::other("durable journal overlay did not hide the retained name").into(),
        );
    }
    mounted.require_retained_payload(&owner, FileOffset::ZERO, OLD)?;

    // The commit is durable; abandon the host owner and drop the unstarted home checkpoint.
    // Reopening this ordinary image now has to replay JBD2 and reclaim the tracked inode.
    drop((owner, not_started, mounted));
    let mut reopened = RetainedImageMount::open(image)?;
    if reopened.epoch.geometry().free_cluster_count() != free_before_create
        || !matches!(
            reopened.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &name))?,
            ChildLookup::NotFound
        )
    {
        return Err(io::Error::other(
            "restart did not replay removal and reclaim the retained allocation",
        )
        .into());
    }
    reopened.close()?;
    if debugfs_path_exists(linux, image, PATH)? {
        return Err(io::Error::other("independent restart check still sees the old name").into());
    }
    require_free_space_delta(
        independent_before,
        debugfs_free_space(linux, image)?,
        0,
        0,
        "retained restart",
    )?;
    verify_internal_e2fsck_clean(linux, image, "retained same-device replay and reclaim")
}

/// Sees both sides of the archive overwrite through an independent parser before orphan cleanup.
/// # Errors
/// Propagates valid image, commit or replay errors, or contradictory data, archive and timestamp evidence.
fn verify_archive_replay(linux: LinuxEnvironment, scratch: &Path) -> TaskResult<()> {
    let image = scratch.join("archive-source.img");
    let replay = scratch.join("archive-oracle-replay.img");
    format_image(linux, &image, RetainedProfile::OrphanFile)?;
    verify_internal_e2fsck_clean(linux, &image, "fresh retained archive fixture")?;
    let baseline = debugfs_free_space(linux, &image)?;
    let name = Ext4Name::new(NAME).map_err(core_task_error)?;
    let mut mounted = RetainedImageMount::open(&image)?;
    let original = mounted.write_new_file(&name, OLD)?;
    let inode = format!("<{}>", NodeId::File(original).inode().as_u32());
    mounted.change(|pass| {
        let node = pass.node(NodeId::File(original))?;
        let old = ext4_core::Ext4Timestamp::from_seconds(2);
        pass.set_times(node, ext4_core::Ext4Times::new(old, old, old, Some(old)))
    })?;
    let origin =
        mounted.read(|pass| pass.open_retained_link_identity(DirectoryNodeId::ROOT, &name))?;
    let owner = mounted.retain(&name, &origin, true)?;
    let no_bytes_epoch = mounted.epoch.sequence();
    mounted.change(|pass| {
        pass.write_retained_file(&owner, FileOffset::ZERO, b"", RetainedWriteTimes::AUTOMATIC)
    })?;
    if mounted.epoch.sequence() != no_bytes_epoch {
        return Err(io::Error::other("empty retained write published an inode change").into());
    }

    let before = debugfs_request_output(linux, &image, &format!("stat {inode}"))?;
    let published = mounted.publish_archive_overwrite(&owner)?;
    let (epoch, not_started) = published.into_parts();
    mounted.epoch = epoch;
    mounted.require_retained_payload(&owner, FileOffset::ZERO, OVERWRITTEN)?;
    debugfs_require_file(
        linux,
        scratch,
        &image,
        &inode,
        OLD,
        0,
        "before-archive-home",
    )?;
    debugfs_require_xattr_absent(linux, &image, &inode, ARCHIVE_NAME)?;

    // Only a disposable copy is passed to a writable debugfs. journal_run intentionally does
    // not reclaim orphans, unlike e2fsck's journal-only boot path.
    fs::copy(&image, &replay)?;
    let replay_path = linux.tool_path(&replay)?;
    let mut journal = linux.command("debugfs");
    journal.args(["-w", "-R", "journal_run", &replay_path]);
    run_checked(
        journal,
        "retained archive journal replay on independent copy",
    )?;
    debugfs_require_file(
        linux,
        scratch,
        &replay,
        &inode,
        OVERWRITTEN,
        0,
        "archive-replayed",
    )?;
    let attribute = scratch.join("archive-replayed-xattr.bin");
    let attribute_path = linux.tool_path(&attribute)?;
    let mut dump = linux.command("debugfs");
    dump.args([
        "-R",
        &format!("ea_get -f \"{attribute_path}\" {inode} user.ext4win.attributes"),
        &replay_path,
    ]);
    run_checked(
        dump,
        "extract user.ext4win.attributes from zero-link replayed inode",
    )?;
    if fs::read(attribute)? != ARCHIVE_BYTES {
        return Err(io::Error::other("replayed ARCHIVE does not have the exact v1 payload").into());
    }
    let after = debugfs_request_output(linux, &replay, &format!("stat {inode}"))?;
    if timestamp(&before, "ctime:")? != timestamp(&after, "ctime:")?
        || timestamp(&before, "mtime:")? == timestamp(&after, "mtime:")?
        || timestamp(&before, "atime:")? != timestamp(&after, "atime:")?
        || timestamp(&before, "crtime:")? != timestamp(&after, "crtime:")?
        || debugfs_free_space(linux, &image)? != debugfs_free_space(linux, &replay)?
    {
        return Err(io::Error::other(
            "archive replay did not preserve suppressed ctime, atime, creation time, and allocation",
        ).into());
    }

    drop((owner, not_started, mounted));
    let mut recovered = RetainedImageMount::open(&image)?;
    if !matches!(
        recovered.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &name))?,
        ChildLookup::NotFound
    ) {
        return Err(io::Error::other("archive recovery restored the deleted name").into());
    }
    recovered.close()?;
    require_free_space_delta(
        baseline,
        debugfs_free_space(linux, &image)?,
        0,
        0,
        "archive recovery",
    )?;
    verify_internal_e2fsck_clean(
        linux,
        &image,
        "archive overwrite replay and orphan reclamation",
    )
}

/// Returns the independent base-seconds and extra-time field, not its locale calendar display.
/// # Errors
/// Rejects a missing or unrecognized timestamp observation.
fn timestamp<'a>(stat: &'a str, label: &str) -> TaskResult<&'a str> {
    stat.lines()
        .find_map(|line| line.trim().strip_prefix(label))
        .and_then(|after| after.split_whitespace().next())
        .filter(|value| value.starts_with("0x"))
        .ok_or_else(|| io::Error::other(format!("debugfs omitted {label}")).into())
}

/// Compares the final named allocation and payload using a fresh core observation.
/// # Errors
/// Rejects a missing, different or unreadable replacement or payload mismatch.
fn require_named_payload(
    pass: &mut EpochReadPass<'_, '_, '_>,
    name: &Ext4Name,
    expected: FileNodeId,
    data: &[u8; 15],
) -> ext4_core::Result<()> {
    let lookup = pass.lookup_child(DirectoryNodeId::ROOT, name)?;
    if !matches!(lookup, ChildLookup::Found(child) if *child.node() == NodeId::File(expected)) {
        return Err(ext4_core::Error::DirectoryEntryNotFound);
    }
    let mut bytes = [0; 15];
    let count = pass.read_file(expected, FileOffset::ZERO, &mut bytes)?;
    if count != ReadBytes::from_usize(bytes.len()) || &bytes != data {
        return Err(ext4_core::Error::DeviceIo);
    }
    Ok(())
}

/// One mounted regular image whose coordinator owns the exact retained stream until reclaim.
struct RetainedImageMount {
    /// Internal journal and home writes share this exact regular file.
    storage: FileStorageAdapter,
    /// Trusted mounted read/write policy and geometry.
    profile: MountedProfile,
    /// Latest checkpointed committed snapshot.
    epoch: CommittedEpoch,
    /// Same session across unlink, old I/O, filename reuse and retirement.
    coordinator: MutationCoordinatorState,
}

impl RetainedImageMount {
    /// Starts the ordinary internal-journal runtime without an external adapter.
    /// # Errors
    /// Propagates mount and regular-file adapter failures.
    fn open(image: &Path) -> TaskResult<Self> {
        let mut storage = FileStorageAdapter::open_internal(image)?;
        let completed = mount_internal_core(
            &mut storage,
            MountAccess::ReadWrite,
            DeviceWriteAccess::Writable,
        )?;
        let (profile, epoch, coordinator, _mmp) = (*completed).into_parts();
        Ok(Self {
            storage,
            profile,
            epoch,
            coordinator,
        })
    }

    /// Reads the latest committed view while leaving the session and owner alive.
    /// # Errors
    /// Propagates core storage and observation failures.
    fn read<F, R>(&mut self, read: F) -> TaskResult<R>
    where
        F: for<'storage, 'epoch> FnMut(
            &mut EpochReadPass<'_, 'storage, 'epoch>,
        ) -> ext4_core::Result<R>,
    {
        read_core_epoch(
            &mut self.storage,
            &self.profile,
            &self.epoch,
            &self.coordinator,
            read,
        )
        .map(|(output, _lower_reads)| output)
    }

    /// Commits and checkpoints a change that never has a retained-owner result.
    /// # Errors
    /// Propagates admission, staging, commit and checkpoint failures.
    fn change<F, R>(&mut self, mutate: F) -> TaskResult<R>
    where
        F: for<'storage, 'epoch, 'crypto> FnMut(
            &mut MutationResolvePass<'storage, 'epoch, 'crypto>,
        ) -> ext4_core::Result<R>,
    {
        let ticket = self.coordinator.admit_mutation().map_err(core_task_error)?;
        let (prepared, output) = prepare_core_mutation(
            &mut self.storage,
            &self.profile,
            &self.epoch,
            &mut self.coordinator,
            ticket,
            mutate,
        )?;
        if let Some(prepared) = prepared {
            self.epoch = complete_prepared_mutation(
                &mut self.storage,
                &mut self.coordinator,
                ticket,
                prepared,
            )?;
        }
        Ok(output)
    }

    /// Creates a plain regular file and fills one ordinarily allocated block.
    /// # Errors
    /// Propagates namespace, data or durability failures without retrying writes.
    fn write_new_file(&mut self, name: &Ext4Name, data: &[u8]) -> TaskResult<FileNodeId> {
        self.change(|pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            let file = pass.create_file(root, name, mutation_file_metadata()?)?;
            pass.write_file_range(file, FileOffset::ZERO, data)?;
            Ok(file.id())
        })
    }

    /// Publishes the retained unlink and finishes its home checkpoint for live I/O.
    /// # Errors
    /// Returns a failed publish or home checkpoint without retrying persistent effects.
    fn retain(
        &mut self,
        name: &Ext4Name,
        origin: &RetainedLinkIdentity,
        archive: bool,
    ) -> TaskResult<RetainedFile> {
        let (published, owner) = self.publish_retention(name, origin, archive)?;
        self.epoch =
            complete_published_checkpoint(&mut self.storage, &mut self.coordinator, published)?;
        Ok(owner)
    }

    /// Takes the retained owner and independent journal checkpoint at durable visibility.
    /// # Errors
    /// Returns actual admission, persistent effects, visibility or absent owner failures.
    fn publish_retention(
        &mut self,
        name: &Ext4Name,
        origin: &RetainedLinkIdentity,
        archive: bool,
    ) -> TaskResult<(PublishedMutation, RetainedFile)> {
        let ticket = self.coordinator.admit_mutation().map_err(core_task_error)?;
        let (prepared, ()) = prepare_core_mutation_with_receiver(
            &mut self.storage,
            &self.profile,
            &self.epoch,
            &mut self.coordinator,
            ticket,
            CoreMutationReceiver::Retaining(origin),
            |pass| {
                let root = pass.directory(DirectoryNodeId::ROOT)?;
                let attribute = archive
                    .then(|| {
                        RetainedWriteAttribute::new(
                            XattrName::new(XattrNamespace::User, ARCHIVE_LOCAL)?,
                            XattrValue::new(ARCHIVE_BYTES)?,
                        )
                    })
                    .transpose()?;
                pass.retain_final_file_link(root, name, origin, attribute)
            },
        )?;
        let prepared = prepared
            .ok_or_else(|| io::Error::other("retained unlink prepared no journal transaction"))?;
        let durable = finish_core_commit(&mut self.storage, prepared)?
            .bind_retained_receiver(origin)
            .map_err(|(error, _durable)| core_task_error(error))?;
        let visibility = self
            .coordinator
            .acquire_visibility(ticket)
            .ok_or_else(|| core_task_error(ext4_core::Error::ClusterReferenceConflict))?;
        Ok(durable
            .publish(visibility, &mut self.coordinator)
            .map_err(|(error, _durable)| core_task_error(error))?)
    }

    /// Returns the durable overwrite before the connector can run any home I/O.
    /// # Errors
    /// Propagates exact owner, staging, commit or visibility failure.
    fn publish_archive_overwrite(&mut self, owner: &RetainedFile) -> TaskResult<PublishedMutation> {
        let ticket = self.coordinator.admit_mutation().map_err(core_task_error)?;
        let (plan, ()) = prepare_core_mutation(
            &mut self.storage,
            &self.profile,
            &self.epoch,
            &mut self.coordinator,
            ticket,
            |pass| {
                pass.write_retained_file(
                    owner,
                    FileOffset::ZERO,
                    OVERWRITTEN,
                    RetainedWriteTimes {
                        modified: RetainedTimeUpdate::Automatic,
                        changed: RetainedTimeUpdate::Preserve,
                    },
                )
            },
        )?;
        let plan =
            plan.ok_or_else(|| io::Error::other("archive overwrite did not prepare a change"))?;
        let durable = finish_core_commit(&mut self.storage, plan)?;
        let visibility = self
            .coordinator
            .acquire_visibility(ticket)
            .ok_or_else(|| core_task_error(ext4_core::Error::ClusterReferenceConflict))?;
        Ok(durable
            .publish(visibility, &mut self.coordinator)
            .map_err(|(error, _durable)| core_task_error(error))?)
    }

    /// Reads using retained authority, independently of the current namespace.
    /// # Errors
    /// Propagates retained or adapter failures, unexpected EOF and wrong file bytes.
    fn require_retained_payload<const N: usize>(
        &mut self,
        owner: &RetainedFile,
        offset: FileOffset,
        expected: &[u8; N],
    ) -> TaskResult<()> {
        let (count, bytes) = self.read(|pass| {
            let mut bytes = [0; N];
            let count = pass.read_retained_file(owner, offset, &mut bytes)?;
            Ok((count, bytes))
        })?;
        if count != ReadBytes::from_usize(bytes.len()) || &bytes != expected {
            return Err(io::Error::other("retained file returned unexpected data or EOF").into());
        }
        Ok(())
    }

    /// Clears the mounted state only after the authenticated orphan tracker is drained.
    /// # Errors
    /// Returns the real tracker, close-protocol or flush failure.
    fn close(mut self) -> TaskResult<()> {
        complete_core_clean_close(&mut self.storage, &self.profile, &self.coordinator)
    }
}
