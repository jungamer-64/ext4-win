//! Independent checks of quota records produced by mounted metadata transactions.

use super::debugfs::{debugfs_request_output, verify_internal_e2fsck_clean};
use super::mutation::mutation_root_file;
use super::*;
use ext4_core::{
    DirectoryNodeId, Ext4Gid, Ext4Name, Ext4Owner, Ext4Permissions, Ext4ProjectId, Ext4Security,
    Ext4Uid, FileAllocationSize, FileOffset, FileSize, HardLinkNodeId, NamespaceDestination,
    NewFileMetadata, NodeId, ProjectAttributes,
};

/// Reads byte and inode usage from e2fsprogs independently of the production quota parser.
/// # Errors
/// Returns command errors or a missing/malformed usage record.
pub(super) fn quota_usage_oracle(
    linux: LinuxEnvironment,
    image: &Path,
    kind: &str,
    id: u32,
) -> TaskResult<(u64, u64)> {
    let oracle = debugfs_request_output(linux, image, &format!("list_quota {kind}"))?;
    oracle
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()?.parse::<u32>().ok()? != id {
                return None;
            }
            let space = fields.next()?.parse::<u64>().ok()?;
            let inodes = fields.nth(2)?.parse::<u64>().ok()?;
            Some((space, inodes))
        })
        .ok_or_else(|| {
            io::Error::other(format!("missing debugfs {kind} quota {id}: {oracle}")).into()
        })
}

/// # Errors
/// Reports a disagreeing byte or inode counter from the independent reader.
fn require_usage(
    linux: LinuxEnvironment,
    image: &Path,
    subject: (&str, u32),
    expected: (u64, u64),
) -> TaskResult<()> {
    let observed = quota_usage_oracle(linux, image, subject.0, subject.1)?;
    if observed != expected {
        return Err(io::Error::other(format!(
            "quota {subject:?}: debugfs reported {observed:?}, expected {expected:?}"
        ))
        .into());
    }
    Ok(())
}

/// Exercises tree growth, cluster charging and ownership transfer through journaled mounts.
/// # Errors
/// Propagates fixture failures, a failed production transaction or disagreement with e2fsprogs.
pub(super) fn verify_quota_mutation(linux: LinuxEnvironment, directory: &Path) -> TaskResult<()> {
    for (block, cluster) in [("1024", 1024_u64), ("4096", 16_384)] {
        let image = directory.join(format!("quota-rw-{block}.img"));
        File::create(&image)?.set_len(64 * 1024 * 1024)?;
        let mut format = linux.command("mke2fs");
        let features = if cluster == 16_384 {
            "quota,project,bigalloc"
        } else {
            "quota,project"
        };
        format.args([
            "-q",
            "-F",
            "-t",
            "ext4",
            "-b",
            block,
            "-N",
            "256",
            "-O",
            features,
            "-E",
            "quotatype=usrquota:grpquota:prjquota,lazy_itable_init=0,lazy_journal_init=0",
        ]);
        if cluster == 16_384 {
            format.args(["-C", "16384"]);
        }
        format.arg(linux.tool_path(&image)?);
        run_checked(format, "journaled quota fixture format")?;
        verify_charges(linux, &image, cluster)?;
        fs::remove_file(image)?;
    }
    println!("ext4 quota allocation and ownership transactions: PASS");
    Ok(())
}

/// # Errors
/// Rejects an incomplete charge, double-charged hard link, or an invalid quota tree after growth.
fn verify_charges(linux: LinuxEnvironment, image: &Path, cluster: u64) -> TaskResult<()> {
    const UID: u32 = 0x1020_3040;
    const GID: u32 = 0x2010_4050;
    const PROJECT: u32 = 23;
    let original = [("user", UID), ("group", GID), ("project", PROJECT)];
    let transferred = [("user", 86), ("group", 87), ("project", 88)];
    let name = Ext4Name::new(b"charge").map_err(core_task_error)?;
    let link = Ext4Name::new(b"alias").map_err(core_task_error)?;
    let permissions = Ext4Permissions::new(0o644).map_err(core_task_error)?;
    drive_internal_core_mutation(image, |pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let owner = Ext4Owner::new(Ext4Uid::from_u32(UID), Ext4Gid::from_u32(GID));
        let created = pass.create_file(root, &name, NewFileMetadata::new(owner, permissions))?;
        let node = pass.node(NodeId::File(created.id()))?;
        pass.set_project_attributes(
            node,
            ProjectAttributes {
                id: Ext4ProjectId::from_u32(PROJECT),
                inherit: false,
            },
        )?;
        let file = pass.file(created.id())?;
        pass.reserve_file_allocation(
            file,
            FileAllocationSize::from_bytes(cluster.saturating_mul(2)),
        )?;
        pass.write_file_range(
            file,
            FileOffset::from_bytes(cluster.saturating_mul(3)),
            b"tail",
        )?;
        for sequence in 1_u32..=15 {
            let label = format!("user-{sequence}");
            let owner = Ext4Owner::new(
                Ext4Uid::from_u32(UID.saturating_add(sequence)),
                Ext4Gid::from_u32(0),
            );
            let _ = pass.create_file(
                root,
                &Ext4Name::new(label.as_bytes())?,
                NewFileMetadata::new(owner, permissions),
            )?;
        }
        Ok(())
    })?;
    for subject in original {
        require_usage(linux, image, subject, (cluster.saturating_mul(3), 1))?;
    }
    require_usage(linux, image, ("user", UID.saturating_add(15)), (0, 1))?;
    verify_internal_e2fsck_clean(linux, image, "grown internal quota trees")?;

    drive_internal_core_mutation(image, |pass| {
        let (root, id) = mutation_root_file(pass, &name)?;
        let source = pass.hard_link_source(HardLinkNodeId::File(id))?;
        pass.create_hard_link(source, root, &link, NamespaceDestination::Vacant)?;
        let node = pass.node(NodeId::File(id))?;
        pass.set_posix_security(
            node,
            Ext4Security::new(
                Ext4Owner::new(Ext4Uid::from_u32(86), Ext4Gid::from_u32(87)),
                permissions,
            ),
        )?;
        pass.set_project_attributes(
            node,
            ProjectAttributes {
                id: Ext4ProjectId::from_u32(88),
                inherit: false,
            },
        )
    })?;
    for (old, new) in original.into_iter().zip(transferred) {
        require_usage(linux, image, old, (0, 0))?;
        require_usage(linux, image, new, (cluster.saturating_mul(3), 1))?;
    }
    drive_internal_core_mutation(image, |pass| {
        let (root, id) = mutation_root_file(pass, &name)?;
        let file = pass.file(id)?;
        pass.truncate_file(file, FileSize::from_bytes(0))?;
        pass.unlink_file(root, &name)
    })?;
    for subject in transferred {
        require_usage(linux, image, subject, (0, 1))?;
    }
    drive_internal_core_mutation(image, |pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.unlink_file(root, &link)
    })?;
    for subject in transferred {
        require_usage(linux, image, subject, (0, 0))?;
    }
    verify_internal_e2fsck_clean(linux, image, "quota ownership transfer and release")
}
