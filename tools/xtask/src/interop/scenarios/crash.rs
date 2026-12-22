//! Durability cut enumeration and independent endpoint checks for interrupted mutations.

use super::*;

#[cfg(test)]
mod tests;

use super::debugfs::{debugfs_path_exists, debugfs_require_file, debugfs_require_xattr};
use super::image::{read_image_block, write_image_block};
use super::journal_fixtures::ExternalJournalFixture;
use super::journal_image::verify_primary_recovery_marker;
use super::mutation::{mutation_file_metadata, mutation_root_file, mutation_xattr_name};

/// Interrupt file creation after a checkpoint or a series of label updates in
/// the internal log. Both replayers must preserve the last label and can only
/// expose the new name with its complete ordered data.
/// # Errors
/// Propagates image, commit, crash selection, recovery and independent oracle failures.
pub(super) fn verify_internal_checkpoint_cuts(
    linux: LinuxEnvironment,
    root: &Path,
    source: &Path,
) -> TaskResult<()> {
    for predecessor in [Predecessor::AtHome, Predecessor::InLog] {
        checkpoint_cuts(linux, root, source, predecessor)?;
    }
    Ok(())
}

/// Whether the label must still be recovered from a preceding transaction.
#[derive(Clone, Copy, Debug)]
enum Predecessor {
    /// The replay origin can move to the file transaction.
    AtHome,
    /// The whole chain shares a replay origin until the combined checkpoint.
    InLog,
}

/// # Errors
/// Propagates failure to retain the original transaction or to recover either endpoint.
fn checkpoint_cuts(
    linux: LinuxEnvironment,
    root: &Path,
    source: &Path,
    predecessor: Predecessor,
) -> TaskResult<()> {
    let image = root.join("checkpoint-cut.img");
    let reference = root.join("checkpoint-replay.img");
    let prior = b"prior-home";
    let data = [0x5a; 1024];
    let name = ext4_core::Ext4Name::new(b"ordered.bin").map_err(core_task_error)?;
    // On the 1 KiB internal journal fixture the second transaction starts one
    // byte into a sector. Recovery must retain that byte even after a torn write.
    let chain = ext4_core::Ext4Name::new(b"chain.bin").map_err(core_task_error)?;
    let original = [0x37; 1537];
    let mut extended = original.to_vec();
    extended.extend_from_slice(&[0x92; 1535]);
    let execute = |cut| -> TaskResult<(EffectBoundaryRun, CrashDeviceImage)> {
        fs::copy(source, &image)?;
        let mut storage = CrashStorageAdapter::open_internal(&image)?;
        let mounted = mount_internal_core(
            &mut storage,
            ext4_core::MountAccess::ReadWrite,
            ext4_core::DeviceWriteAccess::Writable,
        )?;
        let (profile, mut epoch, mut coordinator, _mmp) = (*mounted).into_parts();
        let count = match predecessor {
            Predecessor::AtHome => 1,
            Predecessor::InLog => 16,
        };
        for remaining in (0..count).rev() {
            let next = format!("revision-{remaining}");
            let bytes = if remaining == 0 {
                prior.as_slice()
            } else {
                next.as_bytes()
            };
            let ticket = coordinator.admit_mutation().map_err(core_task_error)?;
            let (label, ()) = prepare_core_mutation(
                &mut storage,
                &profile,
                &epoch,
                &mut coordinator,
                ticket,
                |pass| pass.set_volume_label(ext4_core::Ext4VolumeLabel::new(bytes)?),
            )?;
            let label =
                label.ok_or_else(|| io::Error::other("missing predecessor label update"))?;
            epoch = match predecessor {
                Predecessor::AtHome => {
                    complete_prepared_mutation(&mut storage, &mut coordinator, ticket, label)?
                }
                Predecessor::InLog => {
                    let durable = finish_core_commit(&mut storage, label)?;
                    let grant = coordinator
                        .acquire_visibility(ticket)
                        .ok_or_else(|| io::Error::other("label visibility denied"))?;
                    let (epoch, _pending) = durable
                        .publish(grant, &mut coordinator)
                        .map_err(|(error, _)| core_task_error(error))?
                        .into_parts();
                    if !coordinator.checkpoint_can_extend(&epoch) {
                        return Err(
                            io::Error::other("label has no protected append interval").into()
                        );
                    }
                    epoch
                }
            };
        }
        if matches!(predecessor, Predecessor::InLog) {
            let ticket = coordinator.admit_mutation().map_err(core_task_error)?;
            let (create, ()) = prepare_core_mutation(
                &mut storage,
                &profile,
                &epoch,
                &mut coordinator,
                ticket,
                |pass| {
                    let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
                    let inode = pass.create_file(root, &chain, mutation_file_metadata()?)?;
                    pass.write_file_range(inode, ext4_core::FileOffset::ZERO, &original)
                },
            )?;
            let durable = finish_core_commit(
                &mut storage,
                create.ok_or_else(|| io::Error::other("missing ordered predecessor"))?,
            )?;
            let grant = coordinator
                .acquire_visibility(ticket)
                .ok_or_else(|| io::Error::other("predecessor visibility denied"))?;
            (epoch, _) = durable
                .publish(grant, &mut coordinator)
                .map_err(|(error, _)| core_task_error(error))?
                .into_parts();
        }
        let ticket = coordinator.admit_mutation().map_err(core_task_error)?;
        let (file, ()) = prepare_core_mutation(
            &mut storage,
            &profile,
            &epoch,
            &mut coordinator,
            ticket,
            |pass| {
                if matches!(predecessor, Predecessor::InLog) {
                    let (_, id) = mutation_root_file(pass, &chain)?;
                    let file = pass.file(id)?;
                    pass.write_file_range(
                        file,
                        ext4_core::FileOffset::from_bytes(1537),
                        &[0x92; 1535],
                    )?;
                }
                let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
                let file = pass.create_file(root, &name, mutation_file_metadata()?)?;
                pass.write_file_range(file, ext4_core::FileOffset::ZERO, &data)
            },
        )?;
        let file = file.ok_or_else(|| io::Error::other("missing ordered file creation"))?;
        let run = run_prepared_mutation_until_boundary(
            &mut storage,
            &mut coordinator,
            ticket,
            file,
            cut,
        )?;
        Ok((run, storage.filesystem))
    };
    let (probe, _) = execute(None)?;
    let effects = require_completed_effect_probe("internal checkpoint", probe)?;
    if matches!(predecessor, Predecessor::InLog)
        && !matches!(
            effects.first(),
            Some(StorageEffect::Write {
                target: ext4_core::StorageTarget::Filesystem,
                bytes
            }) if *bytes >= 2048 && bytes.is_multiple_of(1024)
        )
    {
        return Err(io::Error::other(format!(
            "expected the first write to cover both append blocks, got {:?}",
            effects.first()
        ))
        .into());
    }
    let fences = effects
        .iter()
        .filter(|effect| matches!(effect, StorageEffect::Flush { .. }))
        .count();
    if fences != 3 {
        return Err(
            io::Error::other(format!("internal transaction used {fences} barriers")).into(),
        );
    }
    let cuts = enumerate_effect_cuts(&effects)?;
    let mut torn = 0_usize;
    for cut in &cuts {
        let stem = format!("checkpoint-{predecessor:?}-{}", effect_cut_stem(*cut));
        let result = (|| -> TaskResult<()> {
            let (run, device) = execute(Some(*cut))?;
            fs::copy(&image, &reference)?;
            let commit = require_stopped_effect("internal checkpoint", *cut, run)?;
            drive_core_mount_and_clean_close(&image)?;
            if prepare_checkpoint_replay(&reference, &device, commit)? {
                torn = torn
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("cut count overflow"))?;
            }
            let path = linux.tool_path(&reference)?;
            let mut replay = linux.command("e2fsck");
            replay.args(["-E", "journal_only", "-y", &path]);
            run_checked(replay, &format!("internal log replay for {stem}"))?;
            let mut endpoint = None;
            for recovered in [&image, &reference] {
                verify_volume_label(recovered, prior)?;
                verify_primary_recovery_marker(recovered, false)?;
                debugfs::verify_internal_e2fsck_clean(linux, recovered, &stem)?;
                let observed = if debugfs_path_exists(linux, recovered, "/ordered.bin")? {
                    debugfs_require_file(linux, root, recovered, "/ordered.bin", &data, 1, &stem)?;
                    MutationEndpoint::New
                } else {
                    MutationEndpoint::Old
                };
                if matches!(predecessor, Predecessor::InLog) {
                    let expected = match observed {
                        MutationEndpoint::Old => original.as_slice(),
                        MutationEndpoint::New => extended.as_slice(),
                    };
                    debugfs_require_file(linux, root, recovered, "/chain.bin", expected, 1, &stem)?;
                }
                commit.require_endpoint(observed)?;
                if endpoint
                    .replace(observed)
                    .is_some_and(|other| other != observed)
                {
                    return Err(io::Error::other("checkpoint replayers disagree").into());
                }
            }
            Ok(())
        })();
        preserve_failed_cut(result, root, &stem, &[&image, &reference])?;
    }
    if torn == 0 {
        return Err(io::Error::other("checkpoint matrix did not tear the primary").into());
    }
    fs::remove_file(image)?;
    fs::remove_file(reference)?;
    println!(
        "internal checkpoint recovery ({predecessor:?}): {} sector and barrier cuts, {torn} torn primaries",
        cuts.len()
    );
    Ok(())
}

/// e2fsck falls back to stale backup metadata on a torn primary, even with
/// journal_only. For this cut only, give the independent replayer the last
/// durable primary and leave the log and all other homes untouched. The core
/// always receives the exact crash image, including the torn sector.
/// # Errors
/// Rejects any other mixture, any tear before commit, and image I/O failures.
fn prepare_checkpoint_replay(
    reference: &Path,
    device: &CrashDeviceImage,
    commit: MutationCommit,
) -> TaskResult<bool> {
    // Each run samples its own mount and mutation times. Compare sectors
    // against this device's last flush and its actual pending writes.
    let before = device
        .durable
        .get(1024..2048)
        .ok_or_else(|| io::Error::other("short durable primary"))?;
    let mut file = OpenOptions::new().read(true).write(true).open(reference)?;
    let primary = read_image_block(&mut file, 1, 1024)?;
    if primary == before {
        return Ok(false);
    }
    if commit != MutationCommit::Durable {
        return Err(io::Error::other("primary changed before durable commit").into());
    }
    let after = device
        .pending
        .iter()
        .rev()
        .find_map(|write| {
            let start = usize::try_from(1024_u64.checked_sub(write.offset)?).ok()?;
            write.bytes.get(start..start.checked_add(1024)?)
        })
        .ok_or_else(|| io::Error::other("primary changed without a pending home write"))?;
    if primary == after {
        return Ok(false);
    }
    require_old_new_or_sector_prefix_bytes("checkpoint primary", &primary, before, after)?;
    write_image_block(&mut file, 1, 1024, before)?;
    Ok(true)
}

/// Captures only the failed cut's images and error for CI collection.
/// # Errors
/// Preserves the original verification failure and reports any evidence-copy failure alongside it.
pub(super) fn preserve_failed_cut<T>(
    result: TaskResult<T>,
    directory: &Path,
    label: &str,
    images: &[&Path],
) -> TaskResult<T> {
    let Err(error) = &result else {
        return result;
    };
    let evidence = (|| -> TaskResult<()> {
        let evidence = directory.join("fault-evidence").join(label);
        fs::create_dir_all(&evidence)?;
        fs::write(evidence.join("failure.txt"), format!("{label}\n{error}\n"))?;
        for image in images {
            let name = image
                .file_name()
                .ok_or_else(|| io::Error::other("fault image has no filename"))?;
            fs::copy(image, evidence.join(name))?;
        }
        Ok(())
    })();
    combine_verification_and_cleanup(result, evidence)
}

/// Requires an external-journal recovery result to be one complete namespace/data/xattr endpoint.
///
/// # Errors
///
/// Returns an error when old/new namespace states are mixed or the selected endpoint's content,
/// link count, or xattr value differs.
fn verify_external_mutation_endpoint(
    linux: LinuxEnvironment,
    case_root: &Path,
    image: &Path,
    old_content: &[u8],
    new_content: &[u8],
    commit: MutationCommit,
    label: &str,
) -> TaskResult<()> {
    let old_exists = debugfs_path_exists(linux, image, "/external-old.bin")?;
    let new_exists = debugfs_path_exists(linux, image, "/external-new.bin")?;
    match (old_exists, new_exists) {
        (true, false) => {
            commit.require_endpoint(MutationEndpoint::Old)?;
            let endpoint = format!("{label}-old");
            debugfs_require_file(
                linux,
                case_root,
                image,
                "/external-old.bin",
                old_content,
                1,
                &endpoint,
            )?;
            debugfs_require_xattr(
                linux,
                case_root,
                image,
                "/external-old.bin",
                b"external-old",
                &endpoint,
            )
        }
        (false, true) => {
            commit.require_endpoint(MutationEndpoint::New)?;
            let endpoint = format!("{label}-new");
            debugfs_require_file(
                linux,
                case_root,
                image,
                "/external-new.bin",
                new_content,
                1,
                &endpoint,
            )?;
            debugfs_require_xattr(
                linux,
                case_root,
                image,
                "/external-new.bin",
                b"external-new",
                &endpoint,
            )
        }
        (false, false) | (true, true) => Err(io::Error::other(format!(
            "{label} external mutation has mixed namespace state: old={old_exists} new={new_exists}"
        ))
        .into()),
    }
}

/// Drives recovery, commit/checkpoint, and clean close through every production write/flush
/// boundary, abandons the in-memory typestate, and proves that a fresh mount reaches a clean
/// old-or-new state.
///
/// The 4 KiB external-journal fixture is the mutation/crash profile; the ordinary interoperability
/// loop independently covers every supported block-size/checksum/address-width pair.
///
/// # Errors
///
/// Returns an error for image copying, production state-machine failure, a partial semantic
/// result, a remount that cannot clean the image, or independent e2fsck rejection.
pub(super) fn verify_external_journal_fault_matrix(
    linux: LinuxEnvironment,
    case_root: &Path,
    dirty_filesystem: &Path,
    dirty_journal: &Path,
    fixture: &ExternalJournalFixture,
) -> TaskResult<()> {
    let matrix_root = case_root.join("fault-matrix");
    fs::create_dir(&matrix_root)?;
    let old_replay_block = {
        let mut image = File::open(dirty_filesystem)?;
        read_image_block(&mut image, fixture.replay_block, fixture.block_size)?
    };
    let new_replay_block = vec![0xD4; usize::try_from(fixture.block_size)?];

    let (probe_filesystem, probe_journal) = copy_fault_pair(
        &matrix_root,
        "recovery-probe",
        dirty_filesystem,
        dirty_journal,
    )?;
    let recovery_probe =
        run_external_mount_until_boundary(&probe_filesystem, &probe_journal, None)?;
    let recovery_effects = require_completed_effect_probe("recovery", recovery_probe)?;
    let recovery_cuts = enumerate_effect_cuts(&recovery_effects)?;
    remove_fault_pair(&probe_filesystem, &probe_journal)?;

    for cut in recovery_cuts.iter().copied() {
        let stem = format!("recovery-{}", effect_cut_stem(cut));
        let (filesystem, journal) =
            copy_fault_pair(&matrix_root, &stem, dirty_filesystem, dirty_journal)?;
        let result = (|| -> TaskResult<()> {
            let run = run_external_mount_until_boundary(&filesystem, &journal, Some(cut))?;
            require_stopped_effect("recovery", cut, run)?;
            let observed = {
                let mut image = File::open(&filesystem)?;
                read_image_block(&mut image, fixture.replay_block, fixture.block_size)?
            };
            require_old_new_or_sector_prefix_bytes(
                "recovery home block",
                &observed,
                &old_replay_block,
                &new_replay_block,
            )?;
            drive_external_core_mount_and_clean_close(&filesystem, &journal)?;
            verify_pattern_block(&filesystem, fixture.block_size, fixture.replay_block, 0xD4)?;
            verify_primary_recovery_marker(&filesystem, false)?;
            verify_external_e2fsck_clean(linux, &filesystem, &journal, &stem)
        })();
        preserve_failed_cut(result, &matrix_root, &stem, &[&filesystem, &journal])?;
        remove_fault_pair(&filesystem, &journal)?;
    }

    let (clean_filesystem, clean_journal) =
        copy_fault_pair(&matrix_root, "clean-base", dirty_filesystem, dirty_journal)?;
    drive_external_core_mount_and_clean_close(&clean_filesystem, &clean_journal)?;
    verify_primary_recovery_marker(&clean_filesystem, false)?;

    let (probe_filesystem, probe_journal) = copy_fault_pair(
        &matrix_root,
        "close-probe",
        &clean_filesystem,
        &clean_journal,
    )?;
    let close_probe =
        run_external_clean_close_until_boundary(&probe_filesystem, &probe_journal, None)?;
    let close_effects = require_completed_effect_probe("clean close", close_probe)?;
    let close_cuts = enumerate_effect_cuts(&close_effects)?;
    remove_fault_pair(&probe_filesystem, &probe_journal)?;

    for cut in close_cuts.iter().copied() {
        let stem = format!("close-{}", effect_cut_stem(cut));
        let (filesystem, journal) =
            copy_fault_pair(&matrix_root, &stem, &clean_filesystem, &clean_journal)?;
        let result = (|| -> TaskResult<()> {
            let run = run_external_clean_close_until_boundary(&filesystem, &journal, Some(cut))?;
            require_stopped_effect("clean close", cut, run)?;
            drive_external_core_mount_and_clean_close(&filesystem, &journal)?;
            verify_primary_recovery_marker(&filesystem, false)?;
            verify_external_e2fsck_clean(linux, &filesystem, &journal, &stem)
        })();
        preserve_failed_cut(result, &matrix_root, &stem, &[&filesystem, &journal])?;
        remove_fault_pair(&filesystem, &journal)?;
    }

    let source_name = ext4_core::Ext4Name::new(b"external-old.bin").map_err(core_task_error)?;
    let target_name = ext4_core::Ext4Name::new(b"external-new.bin").map_err(core_task_error)?;
    let old_content = vec![0x31_u8; 1024];
    let appended = vec![0x42_u8; 2048];
    let mut new_content = old_content.clone();
    new_content.resize(4096, 0);
    new_content.extend_from_slice(&appended);
    drive_external_core_mutation(&clean_filesystem, &clean_journal, |pass| {
        let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
        let file = pass.create_file(root, &source_name, mutation_file_metadata()?)?;
        pass.write_file_range(file, ext4_core::FileOffset::ZERO, &old_content)
    })?;
    drive_external_core_mutation(&clean_filesystem, &clean_journal, |pass| {
        let (_root, file_id) = mutation_root_file(pass, &source_name)?;
        let node = pass.node(ext4_core::NodeId::File(file_id))?;
        pass.set_xattr(
            node,
            mutation_xattr_name()?,
            ext4_core::XattrValue::new(b"external-old")?,
        )
    })?;
    debugfs_require_file(
        linux,
        &matrix_root,
        &clean_filesystem,
        "/external-old.bin",
        &old_content,
        1,
        "external-baseline",
    )?;
    let (probe_filesystem, probe_journal) = copy_fault_pair(
        &matrix_root,
        "mutation-probe",
        &clean_filesystem,
        &clean_journal,
    )?;
    let mutation_probe = run_external_file_mutation_until_boundary(
        &probe_filesystem,
        &probe_journal,
        &source_name,
        &target_name,
        &appended,
        None,
    )?;
    let mutation_effects = require_completed_effect_probe("commit/checkpoint", mutation_probe)?;
    let mutation_cuts = enumerate_effect_cuts(&mutation_effects)?;
    remove_fault_pair(&probe_filesystem, &probe_journal)?;

    let mut independent_replay_cut = None;
    for cut in mutation_cuts.iter().copied() {
        let stem = format!("mutation-{}", effect_cut_stem(cut));
        let (filesystem, journal) =
            copy_fault_pair(&matrix_root, &stem, &clean_filesystem, &clean_journal)?;
        let result = (|| -> TaskResult<()> {
            let run = run_external_file_mutation_until_boundary(
                &filesystem,
                &journal,
                &source_name,
                &target_name,
                &appended,
                Some(cut),
            )?;
            let commit = require_stopped_effect("commit/checkpoint", cut, run)?;
            let verify_recovered_pair =
                |filesystem: &Path, journal: &Path, label: &str| -> TaskResult<()> {
                    verify_external_mutation_endpoint(
                        linux,
                        &matrix_root,
                        filesystem,
                        &old_content,
                        &new_content,
                        commit,
                        label,
                    )?;
                    verify_primary_recovery_marker(filesystem, false)?;
                    verify_external_e2fsck_clean(linux, filesystem, journal, label)
                };

            // Cuts are ordered by effect. The first durable-only cut with a durable
            // commit retains the completed journal flush before any checkpoint effect.
            if independent_replay_cut.is_none()
                && commit == MutationCommit::Durable
                && cut.persistence == CrashPersistence::DurableOnly
            {
                verify_primary_recovery_marker(&filesystem, true)?;
                let reference = format!("{stem}-e2fsck");
                let (reference_filesystem, reference_journal) =
                    copy_fault_pair(&matrix_root, &reference, &filesystem, &journal)?;
                let verification = (|| {
                    replay_external_journal(linux, &reference_filesystem, &reference_journal)?;
                    verify_recovered_pair(&reference_filesystem, &reference_journal, &reference)
                })();
                let cleanup = remove_fault_pair(&reference_filesystem, &reference_journal);
                combine_verification_and_cleanup(verification, cleanup)?;
                independent_replay_cut = Some(cut);
            }

            drive_external_core_mount_and_clean_close(&filesystem, &journal)?;
            verify_recovered_pair(&filesystem, &journal, &stem)
        })();
        preserve_failed_cut(result, &matrix_root, &stem, &[&filesystem, &journal])?;
        remove_fault_pair(&filesystem, &journal)?;
    }
    let independent_replay_cut = independent_replay_cut.ok_or_else(|| {
        io::Error::other("fault matrix did not observe a durable commit to replay")
    })?;

    remove_fault_pair(&clean_filesystem, &clean_journal)?;
    fs::remove_dir(&matrix_root)?;
    let total_effects = recovery_effects
        .len()
        .checked_add(mutation_effects.len())
        .and_then(|count| count.checked_add(close_effects.len()))
        .ok_or_else(|| io::Error::other("fault-matrix effect count overflow"))?;
    println!(
        "JBD2 production fault matrix: PASS ({} recovery, {} commit/checkpoint, \
         {} clean-close sector/flush cuts across {} effects; e2fsck replay at {})",
        recovery_cuts.len(),
        mutation_cuts.len(),
        close_cuts.len(),
        total_effects,
        effect_cut_stem(independent_replay_cut),
    );
    Ok(())
}

/// Copies one primary/external-journal pair under a unique matrix stem.
///
/// # Errors
///
/// Propagates either copy failure. If the journal copy fails, removal of the filesystem copy is
/// attempted; a failed rollback is reported alongside the original error.
fn copy_fault_pair(
    matrix_root: &Path,
    stem: &str,
    filesystem_source: &Path,
    journal_source: &Path,
) -> TaskResult<(PathBuf, PathBuf)> {
    let filesystem = matrix_root.join(format!("{stem}.filesystem.img"));
    let journal = matrix_root.join(format!("{stem}.journal.img"));
    fs::copy(filesystem_source, &filesystem)?;
    match fs::copy(journal_source, &journal) {
        Ok(_bytes) => Ok((filesystem, journal)),
        Err(error) => {
            let rollback = fs::remove_file(&filesystem);
            match rollback {
                Ok(()) => Err(error.into()),
                Err(rollback_error) => Err(io::Error::other(format!(
                    "journal copy failed ({error}); filesystem rollback also failed ({rollback_error})"
                ))
                .into()),
            }
        }
    }
}

/// Removes one temporary primary/external-journal pair while retaining both failure diagnostics.
///
/// # Errors
///
/// Returns an error when either image cannot be removed.
fn remove_fault_pair(filesystem: &Path, journal: &Path) -> TaskResult<()> {
    let filesystem_result = fs::remove_file(filesystem).map_err(Into::into);
    let journal_result = fs::remove_file(journal).map_err(Into::into);
    combine_verification_and_cleanup(filesystem_result, journal_result)
}

/// Requires a non-empty full probe and returns its exact ordered effect trace.
///
/// # Errors
///
/// Returns an error when the workflow stopped unexpectedly or exposed no write/flush boundary.
pub(super) fn require_completed_effect_probe(
    label: &str,
    run: EffectBoundaryRun,
) -> TaskResult<Vec<StorageEffect>> {
    if !run.completed {
        return Err(io::Error::other(format!("{label} effect probe stopped unexpectedly")).into());
    }
    if run.completed_effects == 0 {
        return Err(io::Error::other(format!("{label} effect probe found no boundary")).into());
    }
    if run.completed_effects != run.effects.len() {
        return Err(io::Error::other(format!(
            "{label} effect probe counted {} effects but recorded {}",
            run.completed_effects,
            run.effects.len()
        ))
        .into());
    }
    Ok(run.effects)
}

/// Enumerates bounded sector-prefix and independent pending-write persistence cases.
/// Each write is tested in isolation and with all other pending writes retained. A flush
/// always retains its target; pending writes on the other device are still independently
/// selectable. This matrix does not enumerate the exponential set of all write subsets.
/// # Errors
/// Returns a non-sector write or effect-coordinate overflow.
pub(super) fn enumerate_effect_cuts(effects: &[StorageEffect]) -> TaskResult<Vec<EffectCut>> {
    let mut cuts = Vec::new();
    let mut pending = Vec::new();
    for (index, observed) in effects.iter().copied().enumerate() {
        let effect = index
            .checked_add(1)
            .ok_or_else(|| io::Error::other("effect index overflow"))?;
        cuts.push(EffectCut {
            effect,
            persistence: CrashPersistence::DurableOnly,
        });
        let candidates = match observed {
            StorageEffect::Write { target, bytes } => {
                if bytes == 0 || bytes % 512 != 0 {
                    return Err(
                        io::Error::other("crash write is not a positive sector multiple").into(),
                    );
                }
                pending.push((target, bytes));
                vec![(target, 0, bytes)]
            }
            StorageEffect::Flush { target } => {
                pending.retain(|(device, _)| *device != target);
                pending
                    .iter()
                    .rev()
                    .enumerate()
                    .map(|(from_end, (target, bytes))| (*target, from_end, *bytes))
                    .collect()
            }
        };
        for (target, from_end, bytes) in candidates {
            for prefix in (0..=bytes).step_by(512) {
                for others in [PendingPersistence::Lost, PendingPersistence::Complete] {
                    if (others == PendingPersistence::Lost && prefix == 0)
                        || (others == PendingPersistence::Complete && pending.len() == 1)
                    {
                        continue;
                    }
                    cuts.push(EffectCut {
                        effect,
                        persistence: CrashPersistence::Write {
                            target,
                            from_end,
                            prefix,
                            others,
                        },
                    });
                }
            }
        }
    }
    Ok(cuts)
}

/// Produces one filesystem-safe identity for the stop point and physical persistence choice.
pub(super) fn effect_cut_stem(cut: EffectCut) -> String {
    match cut.persistence {
        CrashPersistence::DurableOnly => format!("{:03}-durable", cut.effect),
        CrashPersistence::Write {
            target,
            from_end,
            prefix,
            others,
        } => format!(
            "{:03}-{target:?}-{from_end}-{prefix:08}-{others:?}",
            cut.effect
        ),
    }
}

/// Requires the exact simulated stop point and retains its recovery obligation.
/// # Errors
/// Returns premature completion or a different storage-effect count.
pub(super) fn require_stopped_effect(
    label: &str,
    expected: EffectCut,
    run: EffectBoundaryRun,
) -> TaskResult<MutationCommit> {
    if run.completed
        || run.completed_effects != expected.effect
        || run.effects.len() != expected.effect
    {
        return Err(io::Error::other(format!(
            "{label} boundary {} produced completed={} effects={} trace={}",
            effect_cut_stem(expected),
            run.completed,
            run.completed_effects,
            run.effects.len()
        ))
        .into());
    }
    Ok(run.commit)
}
/// Requires an interrupted recovery write to equal a sector-prefix transition from old to new.
///
/// The dirty journal remains authoritative until replayed home blocks and the journal-clean marker
/// are durable. A device may therefore expose complete old/new bytes or a prefix of newly persisted
/// sectors followed by the old suffix before the next mount replays the transaction again.
/// # Errors
///
/// Returns an error when the representations differ in length, are not sector-sized, or contain a
/// mixture that no single ordered 512-byte write prefix can produce.
fn require_old_new_or_sector_prefix_bytes(
    label: &str,
    observed: &[u8],
    old: &[u8],
    new: &[u8],
) -> TaskResult<()> {
    const SECTOR_BYTES: usize = 512;

    if observed.len() != old.len()
        || observed.len() != new.len()
        || !observed.len().is_multiple_of(SECTOR_BYTES)
    {
        return Err(io::Error::other(format!(
            "{label} does not share one sector-aligned representation"
        ))
        .into());
    }
    for prefix in (0..=observed.len()).step_by(SECTOR_BYTES) {
        if observed.get(..prefix) == new.get(..prefix)
            && observed.get(prefix..) == old.get(prefix..)
        {
            return Ok(());
        }
    }
    Err(io::Error::other(format!(
        "{label} is not an ordered sector-prefix transition"
    ))
    .into())
}

/// Recovers a disposable crash pair through e2fsck's journal replay stage.
/// # Errors
/// Returns path conversion, process launch, or journal replay failure.
fn replay_external_journal(
    linux: LinuxEnvironment,
    filesystem: &Path,
    journal: &Path,
) -> TaskResult<()> {
    let filesystem_path = linux.tool_path(filesystem)?;
    let journal_path = linux.tool_path(journal)?;
    let mut e2fsck = linux.command("e2fsck");
    e2fsck.args([
        "-E",
        "journal_only",
        "-y",
        "-j",
        &journal_path,
        &filesystem_path,
    ]);
    run_checked(
        e2fsck,
        "independent external-journal replay at the commit flush",
    )
}

/// Uses e2fsck as an independent oracle for one external-journal crash outcome.
///
/// # Errors
///
/// Returns an error for path conversion, process launch, or non-clean e2fsck status.
fn verify_external_e2fsck_clean(
    linux: LinuxEnvironment,
    filesystem: &Path,
    journal: &Path,
    label: &str,
) -> TaskResult<()> {
    let filesystem_path = linux.tool_path(filesystem)?;
    let journal_path = linux.tool_path(journal)?;
    let mut e2fsck = linux.command("e2fsck");
    e2fsck.args(["-f", "-n", "-j", &journal_path, &filesystem_path]);
    run_checked(e2fsck, &format!("fault-matrix e2fsck for {label}"))
}

/// Mounts a clean external-journal pair and runs one rename/write/xattr commit through checkpoint.
///
/// # Errors
///
/// Returns an error for mount/resolve/commit/checkpoint failure or host storage I/O.
fn run_external_file_mutation_until_boundary(
    filesystem: &Path,
    journal: &Path,
    source_name: &ext4_core::Ext4Name,
    target_name: &ext4_core::Ext4Name,
    appended: &[u8],
    cut: Option<EffectCut>,
) -> TaskResult<EffectBoundaryRun> {
    let mut storage = CrashStorageAdapter::open_external(filesystem, journal)?;
    let completed = mount_external_core(&mut storage)?;
    let (profile, epoch, mut coordinator, _mmp) = (*completed).into_parts();
    let ticket = coordinator.admit_mutation().map_err(core_task_error)?;
    let (prepared, ()) = prepare_core_mutation(
        &mut storage,
        &profile,
        &epoch,
        &mut coordinator,
        ticket,
        |pass| {
            let (root, file_id) = mutation_root_file(pass, source_name)?;
            let file = pass.file(file_id)?;
            pass.write_file_range(file, ext4_core::FileOffset::from_bytes(4096), appended)?;
            pass.rename_child(
                root,
                source_name,
                root,
                target_name,
                ext4_core::NamespaceDestination::Vacant,
            )?;
            let node = pass.node(ext4_core::NodeId::File(file_id))?;
            pass.set_xattr(
                node,
                mutation_xattr_name()?,
                ext4_core::XattrValue::new(b"external-new")?,
            )
        },
    )?;
    let prepared = prepared.ok_or_else(|| std::io::Error::other("crash cut requires a commit"))?;
    run_prepared_mutation_until_boundary(&mut storage, &mut coordinator, ticket, prepared, cut)
}
