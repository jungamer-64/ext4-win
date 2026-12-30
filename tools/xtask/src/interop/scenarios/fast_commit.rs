use super::debugfs::{debugfs_request_output, debugfs_require_file, verify_internal_e2fsck_clean};
use super::mutation::mutation_file_metadata;
use super::*;

const PAYLOAD: &[u8] = b"ordered file data";

/// # Errors
/// Propagates creation and formatting failures for the internal journal image.
fn format_image(linux: LinuxEnvironment, image: &Path) -> TaskResult<()> {
    File::create(image)?.set_len(64 * 1024 * 1024)?;
    let mut command = linux.command("mke2fs");
    command.args([
        "-q",
        "-F",
        "-t",
        "ext4",
        "-b",
        "4096",
        "-O",
        "fast_commit,metadata_csum,64bit,^metadata_csum_seed",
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
    for name in [Some(b"anchor".as_slice()), Some(b"draft"), None] {
        let ticket = coordinator.admit_mutation().map_err(core_task_error)?;
        let (prepared, ()) = prepare_core_mutation(
            &mut storage,
            &profile,
            &epoch,
            &mut coordinator,
            ticket,
            |pass| {
                let Some(name) = name else {
                    let source = ext4_core::Ext4Name::new(b"draft")?;
                    let (root, id) = super::mutation::mutation_root_file(pass, &source)?;
                    pass.rename_child(
                        root,
                        &source,
                        root,
                        &ext4_core::Ext4Name::new(b"payload")?,
                        ext4_core::NamespaceDestination::Vacant,
                    )?;
                    let file = pass.file(id)?;
                    return pass.write_file_range(file, ext4_core::FileOffset::ZERO, PAYLOAD);
                };
                let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
                if name == b"draft" {
                    // Make the first CRC span more than one 4 KiB block.
                    for byte in b'a'..=b'l' {
                        pass.create_file(
                            root,
                            &ext4_core::Ext4Name::new(&[byte])?,
                            mutation_file_metadata()?,
                        )?;
                    }
                }
                let node = pass.create_file(
                    root,
                    &ext4_core::Ext4Name::new(name)?,
                    mutation_file_metadata()?,
                )?;
                let file = pass.file(node.id())?;
                pass.write_file_range(file, ext4_core::FileOffset::ZERO, b"seed")
            },
        )?;
        let prepared =
            prepared.ok_or_else(|| io::Error::other("missing fast commit fixture mutation"))?;
        epoch = accept_prepared_mutation(&mut storage, &mut coordinator, &epoch, prepared)?.epoch;
        commit_core_epoch(&mut storage, &mut coordinator, &epoch)?;
    }
    if let Some(snapshot) = before_unlink {
        fs::copy(image, snapshot)?;
        let ticket = coordinator.admit_mutation().map_err(core_task_error)?;
        let (prepared, ()) = prepare_core_mutation(
            &mut storage,
            &profile,
            &epoch,
            &mut coordinator,
            ticket,
            |pass| {
                let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
                pass.unlink_file(root, &ext4_core::Ext4Name::new(b"anchor")?)
            },
        )?;
        let prepared = prepared.ok_or_else(|| io::Error::other("missing unlink mutation"))?;
        epoch = accept_prepared_mutation(&mut storage, &mut coordinator, &epoch, prepared)?.epoch;
        commit_core_epoch(&mut storage, &mut coordinator, &epoch)?;
    }
    Ok(())
}

/// # Errors
/// Fails on missing tails, divergent file bytes or inconsistent allocation after replay.
pub(super) fn verify_recovery(linux: LinuxEnvironment, root: &Path) -> TaskResult<()> {
    let image = root.join("fast-commit.img");
    let retired = root.join("fast-commit-unlink.img");
    format_image(linux, &retired)?;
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
    let mut checker = linux.command("e2fsck");
    checker.args(["-E", "journal_only", "-y", &linux.tool_path(&replay)?]);
    run_checked(checker, "independent fast commit recovery")?;
    drive_core_mount_and_clean_close(image)?;
    for (path, engine) in [(image, "core"), (replay.as_path(), "e2fsck")] {
        let label = format!("{engine}-fast-commit-{state:?}");
        super::debugfs::debugfs_require_absent(linux, path, "/draft")?;
        if matches!(state, Anchor::Retired) {
            super::debugfs::debugfs_require_absent(linux, path, "/anchor")?;
        } else {
            debugfs_require_file(
                linux,
                root,
                path,
                "/anchor",
                b"seed",
                1,
                &format!("{label}-anchor"),
            )?;
        }
        debugfs_require_file(linux, root, path, "/payload", PAYLOAD, 1, &label)?;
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
    format_image(linux, &image)?;
    stage_core_log(&image, None)?;
    require_log(linux, &image)?;
    let recovered = with_loop_mount(linux, &image, &directory, Writable, "rw", |mount| {
        let mut cat = linux.command("cat");
        cat.arg(format!("{mount}/payload"));
        Ok(run_checked_output(cat, "kernel fast commit recovery")?.stdout)
    })?;
    if recovered.as_deref() != Some(PAYLOAD) {
        return Err(io::Error::other("kernel failed to recover the committed file").into());
    }
    verify_internal_e2fsck_clean(linux, &image, "kernel recovery of fast commit")?;

    format_image(linux, &image)?;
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
