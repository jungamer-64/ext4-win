use super::debugfs::{
    debugfs_request_output, debugfs_require_file, debugfs_require_xattr,
    debugfs_require_xattr_absent, debugfs_stat_count, request, timestamp,
    verify_internal_e2fsck_clean,
};
use super::mutation::mutation_file_metadata;
use super::*;

const PAYLOAD: &[u8] = b"ordered file data";
const CLUSTER_BYTES: u32 = 16_384;

/// # Errors
/// Propagates creation and formatting failures for the internal journal image.
fn format_image(
    linux: LinuxEnvironment,
    image: &Path,
    cluster_bytes: Option<u32>,
) -> TaskResult<()> {
    File::create(image)?.set_len(64 * 1024 * 1024)?;
    let mut command = linux.command("mke2fs");
    let mut features = String::from("fast_commit,metadata_csum,64bit,^metadata_csum_seed");
    if let Some(bytes) = cluster_bytes {
        command.args(["-C", &bytes.to_string()]);
        features.push_str(",bigalloc");
    }
    command.args([
        "-q",
        "-F",
        "-t",
        "ext4",
        "-b",
        "4096",
        "-O",
        &features,
        "-E",
        "lazy_itable_init=0,lazy_journal_init=0",
        "-J",
        "size=4",
        &linux.tool_path(image)?,
    ]);
    run_checked(command, "format fast commit filesystem")
}

/// # Errors
/// Rejects a successful file observation with no independent evidence of a delta.
fn require_log(linux: LinuxEnvironment, image: &Path) -> TaskResult<String> {
    let dump = debugfs_request_output(linux, image, "logdump -a")?;
    for tag in ["HEAD", "CREAT_DENTRY", "ADD_RANGE", "INODE", "TAIL"] {
        if !dump.contains(&format!("tag {tag},")) {
            return Err(io::Error::other(format!("missing fast commit {tag} in {dump}")).into());
        }
    }
    Ok(dump)
}

/// Commits one synchronous edit while leaving its journal available to replay.
/// # Errors
/// Rejects an empty edit or a failure to admit, prepare, publish or commit it.
fn commit<R>(
    storage: &mut FileStorageAdapter,
    profile: &ext4_core::MountedProfile,
    epoch: &mut ext4_core::CommittedEpoch,
    coordinator: &mut ext4_core::MutationCoordinatorState,
    edit: impl FnMut(&mut ext4_core::MutationResolvePass<'_, '_, '_>) -> ext4_core::Result<R>,
) -> TaskResult<R> {
    let ticket = coordinator.admit_mutation().map_err(core_task_error)?;
    let (prepared, output) =
        prepare_core_mutation(storage, profile, epoch, coordinator, ticket, edit)?;
    let prepared =
        prepared.ok_or_else(|| io::Error::other("missing fast commit fixture mutation"))?;
    let accepted = accept_prepared_mutation(storage, coordinator, epoch, prepared)?.epoch;
    let goal = ext4_core::JournalGoal::Committed(accepted.sequence());
    *epoch = reach_journal_goal(storage, coordinator, &accepted, goal)?.unwrap_or(accepted);
    Ok(output)
}

/// Leaves a full base and two synchronous changes without clean close.
/// # Errors
/// Propagates mount, mutation, ordered data and transaction failures.
fn stage_core_log(image: &Path, before_unlink: Option<&Path>) -> TaskResult<()> {
    let mut storage = FileStorageAdapter::open_internal(image)?;
    let mounted = mount_internal_core(
        &mut storage,
        ext4_core::MountAccess::ReadWrite,
        ext4_core::DeviceWriteAccess::Writable,
    )?;
    let (profile, mut epoch, mut coordinator, _mmp) = (*mounted).into_parts();
    // Use the same mounted session across all cuts. The parent starts with a
    // deliberately distinct mtime, independent of the resolution of the host clock.
    let parent = commit(
        &mut storage,
        &profile,
        &mut epoch,
        &mut coordinator,
        |pass| {
            let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
            let directory = pass.create_directory(
                root,
                &ext4_core::Ext4Name::new(b"dir")?,
                ext4_core::NewDirectoryMetadata::new(
                    mutation_file_metadata()?.owner(),
                    ext4_core::Ext4Permissions::new(0o755)?,
                ),
            )?;
            let anchor = pass.create_file(
                directory,
                &ext4_core::Ext4Name::new(b"anchor")?,
                mutation_file_metadata()?,
            )?;
            pass.write_file_range(anchor, ext4_core::FileOffset::ZERO, b"seed")?;
            let earlier = ext4_core::Ext4Timestamp::from_seconds(1);
            let node = pass.node(ext4_core::NodeId::Directory(directory.id()))?;
            pass.set_times(
                node,
                ext4_core::Ext4Times::new(earlier, earlier, earlier, None),
            )?;
            Ok(directory.id())
        },
    )?;
    let draft = commit(
        &mut storage,
        &profile,
        &mut epoch,
        &mut coordinator,
        |pass| {
            let directory = pass.directory(parent)?;
            // Make the first CRC span more than one 4 KiB block.
            for byte in b'a'..=b'l' {
                pass.create_file(
                    directory,
                    &ext4_core::Ext4Name::new(&[byte])?,
                    mutation_file_metadata()?,
                )?;
            }
            let file = pass.create_file(
                directory,
                &ext4_core::Ext4Name::new(b"draft")?,
                mutation_file_metadata()?,
            )?;
            pass.write_file_range(file, ext4_core::FileOffset::ZERO, b"seed")?;
            Ok(file.id())
        },
    )?;
    commit(
        &mut storage,
        &profile,
        &mut epoch,
        &mut coordinator,
        |pass| {
            let directory = pass.directory(parent)?;
            pass.rename_child(
                directory,
                &ext4_core::Ext4Name::new(b"draft")?,
                directory,
                &ext4_core::Ext4Name::new(b"payload")?,
                ext4_core::NamespaceDestination::Vacant,
            )?;
            let file = pass.file(draft)?;
            pass.write_file_range(file, ext4_core::FileOffset::ZERO, PAYLOAD)
        },
    )?;
    if let Some(snapshot) = before_unlink {
        fs::copy(image, snapshot)?;
        commit(
            &mut storage,
            &profile,
            &mut epoch,
            &mut coordinator,
            |pass| {
                let directory = pass.directory(parent)?;
                pass.unlink_file(directory, &ext4_core::Ext4Name::new(b"anchor")?)
            },
        )?;
    }
    Ok(())
}

/// # Errors
/// Fails on missing tails, divergent file bytes or inconsistent allocation after replay.
pub(super) fn verify_recovery(linux: LinuxEnvironment, root: &Path) -> TaskResult<()> {
    verify_reused_slot(linux, root)?;
    let clustered = root.join("fast-commit-bigalloc");
    fs::create_dir(&clustered)?;
    let image = clustered.join("filesystem.img");
    format_image(linux, &image, Some(CLUSTER_BYTES))?;
    stage_core_log(&image, None)?;
    verify_snapshot(linux, &clustered, &image, Anchor::Linked)?;

    let image = root.join("fast-commit.img");
    let retired = root.join("fast-commit-unlink.img");
    format_image(linux, &retired, None)?;
    stage_core_log(&retired, Some(&image))?;
    let dump = require_log(linux, &image)?;
    if dump.matches("tag TAIL,").count() != 2
        || !dump.contains("tag ADD_ENTRY,")
        || !dump.contains("tag DEL_ENTRY,")
        || !dump.contains("tag PAD")
    {
        return Err(io::Error::other(format!(
            "expected a multi-block creation and a rename in {dump}"
        ))
        .into());
    }
    verify_snapshot(linux, root, &image, Anchor::Linked)?;
    verify_snapshot(linux, root, &retired, Anchor::Retired)
}

/// The first two allocations form the base directory and its anchor. The first
/// child of the next commit must not inherit a mapping or resident attribute.
/// # Errors
/// Requires evidence of the old value, reuse of that slot and a clean recovered file.
fn verify_reused_slot(linux: LinuxEnvironment, root: &Path) -> TaskResult<()> {
    let image = root.join("fast-commit-reuse.img");
    format_image(linux, &image, None)?;
    for name in ["one", "two"] {
        request(linux, &image, &format!("write /dev/null /{name}"))?;
    }
    let payload = root.join("retired.bin");
    fs::write(&payload, b"retired data")?;
    request(
        linux,
        &image,
        &format!("write \"{}\" /old", linux.tool_path(&payload)?),
    )?;
    request(linux, &image, "ea_set /old user.ext4win.interop retired")?;
    let slot = debugfs_stat_count(&request(linux, &image, "stat /old")?, "Inode:")?;
    for name in ["one", "two", "old"] {
        request(linux, &image, &format!("rm /{name}"))?;
    }
    debugfs_require_xattr(
        linux,
        root,
        &image,
        &format!("<{slot}>"),
        b"retired",
        "free-slot",
    )?;
    stage_core_log(&image, None)?;
    replay_journal(linux, &image)?;
    let stat = debugfs_request_output(linux, &image, "stat /dir/a")?;
    if debugfs_stat_count(&stat, "Inode:")? != slot {
        return Err(io::Error::other(format!("expected inode {slot} to be reused: {stat}")).into());
    }
    debugfs_require_xattr_absent(linux, &image, "/dir/a", b"user.ext4win.interop")?;
    if debugfs_stat_count(&stat, "Blockcount:")? != 0 {
        return Err(io::Error::other(format!("empty file retained storage: {stat}")).into());
    }
    verify_internal_e2fsck_clean(linux, &image, "reused inode after replay")
}

/// # Errors
/// Fails if e2fsck cannot replay the journal without running its repair passes.
fn replay_journal(linux: LinuxEnvironment, image: &Path) -> TaskResult<()> {
    let mut checker = linux.command("e2fsck");
    checker.args(["-E", "journal_only", "-y", &linux.tool_path(image)?]);
    run_checked(checker, "independent fast commit recovery")
}

/// The rename and data write share one mutation timestamp. Compare all
/// encoded time bits to distinguish that clock from the replay clock.
/// # Errors
/// Rejects missing observations and parent timestamps changed during recovery.
fn verify_rename_times(linux: LinuxEnvironment, image: &Path, engine: &str) -> TaskResult<()> {
    let parent = debugfs_request_output(linux, image, "stat /dir")?;
    let payload = debugfs_request_output(linux, image, "stat /dir/payload")?;
    for field in ["mtime:", "ctime:"] {
        if timestamp(&parent, field)? != timestamp(&payload, field)? {
            return Err(io::Error::other(format!(
                "{engine} replay changed parent {field} {parent} {payload}"
            ))
            .into());
        }
    }
    Ok(())
}

/// The last-link removal must also release the inode's storage during recovery.
#[derive(Clone, Copy, Debug)]
enum Anchor {
    /// The base file is still reachable while both tails are active.
    Linked,
    /// Recovery must account for the inode and block bitmap changes.
    Retired,
}

/// # Errors
/// Both replay engines must leave clean allocation maps and exactly the expected names.
fn verify_snapshot(
    linux: LinuxEnvironment,
    root: &Path,
    image: &Path,
    state: Anchor,
) -> TaskResult<()> {
    let replay = root.join(format!("fast-commit-{state:?}-replay.img"));
    fs::copy(image, &replay)?;
    replay_journal(linux, &replay)?;
    drive_core_mount_and_clean_close(image)?;
    for (path, engine) in [(image, "core"), (replay.as_path(), "e2fsck")] {
        let label = format!("{engine}-fast-commit-{state:?}");
        let parent = debugfs_request_output(linux, path, "stat /dir")?;
        let modified = timestamp(&parent, "mtime:")?;
        if modified == timestamp(&parent, "atime:")?
            || modified != timestamp(&parent, "ctime:")?
            || timestamp(&parent, "atime:")? != "0x00000001:00000000"
        {
            return Err(
                io::Error::other(format!("{label} unexpected parent timestamps {parent}")).into(),
            );
        }
        super::debugfs::debugfs_require_absent(linux, path, "/dir/draft")?;
        if matches!(state, Anchor::Retired) {
            super::debugfs::debugfs_require_absent(linux, path, "/dir/anchor")?;
        } else {
            verify_rename_times(linux, path, &label)?;
            debugfs_require_file(
                linux,
                root,
                path,
                "/dir/anchor",
                b"seed",
                1,
                &format!("{label}-anchor"),
            )?;
        }
        debugfs_require_file(linux, root, path, "/dir/payload", PAYLOAD, 1, &label)?;
        verify_internal_e2fsck_clean(linux, path, &label)?;
    }
    Ok(())
}

/// # Errors
/// Requires a Linux mount of the core log and a recoverable snapshot taken
/// between file fsync and unmount of the kernel-produced log.
pub(super) fn verify_kernel(linux: LinuxEnvironment, root: &Path) -> TaskResult<()> {
    use super::readonly::with_loop_mount;
    use ext4_core::DeviceWriteAccess::Writable;

    let image = root.join("kernel-fast.img");
    let snapshot = root.join("kernel-snapshot.img");
    let directory = root.join("fast-mount");
    let payload = root.join("fast-data");
    fs::write(&payload, PAYLOAD)?;
    for cluster_bytes in [None, Some(CLUSTER_BYTES)] {
        format_image(linux, &image, cluster_bytes)?;
        stage_core_log(&image, None)?;
        if cluster_bytes.is_none() {
            require_log(linux, &image)?;
        }
        let recovered = with_loop_mount(linux, &image, &directory, Writable, "rw", |mount| {
            let mut cat = linux.command("cat");
            cat.arg(format!("{mount}/dir/payload"));
            Ok(run_checked_output(cat, "kernel fast commit recovery")?.stdout)
        })?;
        if recovered.as_deref() != Some(PAYLOAD) {
            return Err(io::Error::other("kernel failed to recover the committed file").into());
        }
        verify_rename_times(linux, &image, "kernel")?;
        verify_internal_e2fsck_clean(linux, &image, "kernel recovery of fast commit")?;
    }

    format_image(linux, &image, None)?;
    with_loop_mount(
        linux,
        &image,
        &directory,
        Writable,
        "rw,commit=600",
        |mount| {
            let mut seed = linux.command("touch");
            seed.arg(format!("{mount}/anchor"));
            run_checked(seed, "create kernel transaction")?;
            let mut sync = linux.command("sync");
            sync.args(["-f", mount]);
            run_checked(sync, "commit kernel transaction")?;
            let mut write = linux.command("dd");
            write.args([
                format!("if={}", linux.tool_path(&payload)?),
                format!("of={mount}/payload"),
                "conv=fsync".to_owned(),
            ]);
            run_checked(write, "synchronous kernel file creation")?;
            let mut copy = linux.command("cp");
            copy.args([linux.tool_path(&image)?, linux.tool_path(&snapshot)?]);
            run_checked(copy, "capture mounted fast commit image")
        },
    )?
    .ok_or_else(|| io::Error::other("kernel rejected fast commit fixture"))?;
    require_log(linux, &snapshot)?;
    drive_core_mount_and_clean_close(&snapshot)?;
    debugfs_require_file(
        linux,
        root,
        &snapshot,
        "/payload",
        PAYLOAD,
        1,
        "linux-fast-commit",
    )?;
    verify_internal_e2fsck_clean(linux, &snapshot, "core recovery of kernel fast commit")
}
