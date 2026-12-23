//! Independent checks of quota records produced by mounted metadata transactions.

use super::crash::{require_completed_effect_probe, require_stopped_effect};
use super::debugfs::{
    debugfs_request_output, debugfs_require_absent, verify_internal_e2fsck_clean,
};
use super::mutation::mutation_root_file;
use super::*;
use core::num::NonZeroU64;
use ext4_core::CommittedReadPass;
use ext4_core::{
    DirectoryNodeId, Ext4Gid, Ext4Name, Ext4Owner, Ext4Permissions, Ext4ProjectId, Ext4Security,
    Ext4Uid, FileAllocationSize, FileOffset, FileSize, HardLinkNodeId, NamespaceDestination,
    NewFileMetadata, NodeId, ProjectEdit, QuotaBlocks, QuotaEdit, QuotaSpaceLimits, QuotaSubject,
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

/// Compares one subject's byte and inode charges against the independent `debugfs` view.
///
/// # Errors
/// Propagates command or record parsing failures and reports which counter pair disagrees.
pub(super) fn require_usage(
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
        if block == "1024" {
            verify_quota_growth_cuts(linux, &image)?;
        }
        verify_charges(linux, &image, cluster)?;
        fs::remove_file(image)?;
    }
    println!("ext4 quota allocation and ownership transactions: PASS");
    Ok(())
}

/// UID outside the fresh ledger's existing radix prefix, forcing quota inode growth.
const GROWTH_UID: u32 = 0x3456_789a;

/// Runs one file allocation with new quota pages through the native mutation state machine.
/// # Errors
/// Returns mount, admission, commit preparation or crash-storage failures.
fn quota_growth_until_boundary(
    image: &Path,
    cut: Option<EffectCut>,
) -> TaskResult<EffectBoundaryRun> {
    let mut storage = CrashStorageAdapter::open_internal(image)?;
    let completed = mount_internal_core(
        &mut storage,
        ext4_core::MountAccess::ReadWrite,
        ext4_core::DeviceWriteAccess::Writable,
    )?;
    let (profile, epoch, mut coordinator, _ownership) = completed.into_parts();
    let ticket = coordinator.admit_mutation().map_err(core_task_error)?;
    let (prepared, ()) = prepare_core_mutation(
        &mut storage,
        &profile,
        &epoch,
        &mut coordinator,
        ticket,
        |pass| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            let owner = Ext4Owner::new(Ext4Uid::from_u32(GROWTH_UID), Ext4Gid::from_u32(0));
            let created = pass.create_file(
                root,
                &Ext4Name::new(b"growth")?,
                NewFileMetadata::new(owner, Ext4Permissions::new(0o600)?),
            )?;
            let file = pass.file(created.id())?;
            pass.write_file_range(file, FileOffset::ZERO, b"quota-growth")
        },
    )?;
    let prepared = prepared.ok_or_else(|| std::io::Error::other("crash cut requires a commit"))?;
    run_prepared_mutation_until_boundary(&mut storage, &mut coordinator, ticket, prepared, cut)
}

/// Checks both authoritative endpoints at every flush through quota tree allocation and checkpoint.
/// # Errors
/// Returns a lost durable transaction, mixed namespace or charge, or oracle failure.
fn verify_quota_growth_cuts(linux: LinuxEnvironment, baseline: &Path) -> TaskResult<()> {
    let image = baseline.with_file_name("quota-growth-cut.img");
    fs::copy(baseline, &image)?;
    let effects = require_completed_effect_probe(
        "quota tree growth",
        quota_growth_until_boundary(&image, None)?,
    )?;
    let mut checked = 0_usize;
    for (position, effect) in effects.iter().enumerate() {
        if !matches!(effect, StorageEffect::Flush { .. }) {
            continue;
        }
        let cut = EffectCut {
            effect: position
                .checked_add(1)
                .ok_or_else(|| io::Error::other("quota cut index overflow"))?,
            persistence: CrashPersistence::DurableOnly,
        };
        fs::copy(baseline, &image)?;
        let commit = require_stopped_effect(
            "quota tree growth",
            &effects,
            cut,
            quota_growth_until_boundary(&image, Some(cut))?,
        )?;
        let subject = QuotaSubject::User(Ext4Uid::from_u32(GROWTH_UID));
        let (exists, charged) = drive_internal_core_read(&image, |pass| {
            let exists = matches!(
                pass.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"growth")?)?,
                ext4_core::ChildLookup::Found(_),
            );
            Ok((exists, pass.quota_record(subject)?))
        })?;
        if exists {
            require_usage(linux, &image, ("user", GROWTH_UID), (1024, 1))?;
            commit.require_endpoint(MutationEndpoint::New)?;
        } else {
            debugfs_require_absent(linux, &image, "/growth")?;
            if charged.is_some() {
                return Err(io::Error::other("a recovered charge outlived its allocation").into());
            }
            commit.require_endpoint(MutationEndpoint::Old)?;
        }
        verify_internal_e2fsck_clean(linux, &image, "interrupted quota tree allocation")?;
        checked = checked.saturating_add(1);
    }
    fs::remove_file(image)?;
    println!("ext4 quota tree growth recovery: PASS ({checked} flush boundaries)");
    Ok(())
}

/// Tracks one sparse file across quota tree growth, a hard link and ownership transfer.
/// Truncation releases its blocks; deleting the final name releases the inode charge.
///
/// # Errors
/// Propagates transaction and tool failures, unexpected space-limit behavior, and mismatches
/// in user, group or project charges at each checked endpoint.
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
        pass.edit_project(
            node,
            ProjectEdit {
                id: Some(Ext4ProjectId::from_u32(PROJECT)),
                inherit: Some(false),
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
            let _created = pass.create_file(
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
    require_space_limit(linux, image, &name, Ext4Gid::from_u32(GID), cluster)?;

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
        pass.edit_project(
            node,
            ProjectEdit {
                id: Some(Ext4ProjectId::from_u32(88)),
                inherit: Some(false),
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

/// Checks an exact hard boundary, a durable administrative update, and an unchanged
/// allocation after denial. The already charged tail remains writable.
/// # Errors
/// Returns incorrect limits, usage, error classification or filesystem consistency.
fn require_space_limit(
    linux: LinuxEnvironment,
    image: &Path,
    name: &Ext4Name,
    group: Ext4Gid,
    cluster: u64,
) -> TaskResult<()> {
    let subject = QuotaSubject::Group(group);
    let hard = NonZeroU64::new(cluster.saturating_mul(3) >> 10).map(QuotaBlocks::from_nonzero_kib);
    let soft = NonZeroU64::new(cluster.saturating_mul(2) >> 10).map(QuotaBlocks::from_nonzero_kib);
    drive_internal_core_mutation(image, |pass| {
        pass.edit_quota(subject, QuotaEdit::Space(QuotaSpaceLimits { soft, hard }))
    })?;
    drive_internal_core_mutation(image, |pass| {
        let (_, id) = mutation_root_file(pass, name)?;
        let file = pass.file(id)?;
        pass.write_file_range(
            file,
            FileOffset::from_bytes(cluster.saturating_mul(3)),
            b"same",
        )
    })?;
    let rejected = drive_internal_core_mutation(image, |pass| {
        let (_, id) = mutation_root_file(pass, name)?;
        let file = pass.file(id)?;
        pass.write_file_range(
            file,
            FileOffset::from_bytes(cluster.saturating_mul(4)),
            b"deny",
        )
    });
    match rejected {
        Err(error)
            if error.downcast_ref::<ext4_core::Error>()
                == Some(&ext4_core::Error::DiskQuotaExceeded) => {}
        Err(error) => return Err(error),
        Ok(()) => {
            return Err(
                io::Error::other("quota hard limit allowed an additional allocation").into(),
            );
        }
    }
    let record = drive_internal_core_read(image, |pass| pass.quota_record(subject))?
        .ok_or_else(|| io::Error::other("updated group quota missing after remount"))?;
    if record.space_soft_limit != soft
        || record.space_hard_limit != hard
        || record.space_deadline.is_none()
    {
        return Err(
            io::Error::other(format!("remounted quota policy disagrees: {record:?}")).into(),
        );
    }
    require_usage(
        linux,
        image,
        ("group", group.as_u32()),
        (cluster.saturating_mul(3), 1),
    )?;
    verify_internal_e2fsck_clean(linux, image, "quota admission before allocation")
}
