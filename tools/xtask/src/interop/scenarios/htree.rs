//! Indexed directory interoperability, durability cuts and enumeration workloads.

use super::*;
use ext4_core::CommittedReadPass;

#[cfg(test)]
mod tests;

use super::crash::{
    effect_cut_stem, enumerate_effect_cuts, preserve_failed_cut, require_completed_effect_probe,
    require_stopped_effect,
};
use super::debugfs::{
    debugfs_block_sequence, debugfs_directory_names, debugfs_path_exists, debugfs_request_output,
    debugfs_require_absent, require_no_declined_repair, verify_internal_e2fsck_clean,
};
use super::image::read_image_block;
use super::journal_fixtures::{journal_fixture_directory, parse_journal_fixture_manifest};
use super::mutation::mutation_file_metadata;

/// Exercises the HTree read and mutation contract against independently formatted images.
///
/// # Errors
///
/// Returns an error when the manifest-pinned Linux filesystem tools are unavailable, a profile
/// fails, or temporary artifact cleanup cannot complete.
pub(crate) fn verify_htree_interop(repository_root: &Path) -> TaskResult<()> {
    let fixture_directory = journal_fixture_directory(repository_root);
    let manifest = parse_journal_fixture_manifest(&fixture_directory.join("provenance.manifest"))?;
    let linux = LinuxEnvironment::require(&manifest.e2fsprogs_version)?;
    let temporary_root = create_task_directory(repository_root, "htree-interop")?;
    let verification = (|| -> TaskResult<()> {
        verify_locked_directory_enumeration(linux, &temporary_root)?;
        verify_unsigned_htree(linux, &temporary_root)?;
        verify_large_directory_depth_two(linux, &temporary_root)?;
        verify_directory_enumeration_scaling(linux, &temporary_root)?;
        for block_size in [1_024_u32, 4_096] {
            for metadata_checksum in [false, true] {
                for large_directory in [false, true] {
                    verify_htree_mutation_profile(
                        linux,
                        &temporary_root,
                        block_size,
                        metadata_checksum,
                        large_directory,
                    )?;
                }
            }
        }
        verify_htree_fault_matrix(linux, &temporary_root)?;
        Ok(())
    })();
    if verification.is_err() {
        eprintln!(
            "HTree interoperability work retained: {}",
            temporary_root.display()
        );
    }
    verification?;
    remove_task_directory(repository_root, &temporary_root, "htree-interop")?;
    println!("ext4-core HTree interoperability profiles: PASS");
    Ok(())
}

/// Checks unsigned routing, enumeration and mutation on an independently indexed UTF-8 namespace.
/// # Errors
/// Returns formatting, oracle, lookup, enumeration or mutation failures.
fn verify_unsigned_htree(linux: LinuxEnvironment, temporary_root: &Path) -> TaskResult<()> {
    let root = temporary_root.join("unsigned-hash");
    fs::create_dir(&root)?;
    let image = root.join("filesystem.img");
    format_htree_image(linux, &image, 32 * 1024 * 1024, 4096, true, false, 4)?;
    let requests = root.join("namespace.requests");
    let mut text = String::from("set_super_value flags 2\n");
    for index in 0..800 {
        writeln!(&mut text, "write /dev/null /日本語{index:04}")?;
    }
    fs::write(&requests, text)?;
    let mut populate = linux.command("debugfs");
    populate.args([
        "-w",
        "-f",
        &linux.tool_path(&requests)?,
        &linux.tool_path(&image)?,
    ]);
    run_checked(populate, "unsigned directory population")?;
    let mut optimize = linux.command("e2fsck");
    optimize.args(["-f", "-y", "-D", &linux.tool_path(&image)?]);
    let output = optimize.output()?;
    if !matches!(output.status.code(), Some(0 | 1)) {
        return Err(io::Error::other("unsigned directory indexing failed").into());
    }
    verify_internal_e2fsck_clean(linux, &image, "unsigned directory baseline")?;
    let source = ext4_core::Ext4Name::new("日本語0000".as_bytes()).map_err(core_task_error)?;
    let destination = ext4_core::Ext4Name::new("移動先".as_bytes()).map_err(core_task_error)?;
    drive_internal_core_mutation(&image, |pass| {
        let root = ext4_core::DirectoryNodeId::ROOT;
        for index in [0, 423, 799] {
            let name = format!("日本語{index:04}");
            let name = ext4_core::Ext4Name::new(name.as_bytes())?;
            if !matches!(
                ext4_core::CommittedReadPass::lookup_child(pass, root, &name)?,
                ext4_core::ChildLookup::Found(_)
            ) {
                return Err(ext4_core::Error::DirectoryEntryNotFound);
            }
        }
        let mut reader =
            ext4_core::DirectoryReader::new(root, ext4_core::DirectoryScanCursor::start());
        let mut count = 0_usize;
        while ext4_core::CommittedReadPass::next_directory_entry(pass, &mut reader)?.is_some() {
            count = count
                .checked_add(1)
                .ok_or(ext4_core::Error::ArithmeticOverflow)?;
        }
        // Eight hundred created names, lost+found and the two dot entries.
        if count != 803 {
            return Err(ext4_core::Error::InvalidDirectoryEntry);
        }
        let root = pass.directory(root)?;
        pass.rename_child(
            root,
            &source,
            root,
            &destination,
            ext4_core::NamespaceDestination::Vacant,
        )
    })?;
    if !debugfs_path_exists(linux, &image, "/移動先")? {
        return Err(io::Error::other("unsigned directory rename is absent from the oracle").into());
    }
    debugfs_require_absent(linux, &image, "/日本語0000")?;
    verify_internal_e2fsck_clean(linux, &image, "unsigned directory mutation")
}

/// Number of maximum-length names committed atomically by the HTree fault workflow.
const HTREE_FAULT_ENTRY_COUNT: usize = 5;
/// Maximum recovered images checked by one external-oracle process.
const HTREE_FAULT_ORACLE_BATCH: usize = 8;

/// One recovered HTree crash image awaiting independent black-box validation.
#[derive(Debug)]
struct HtreeFaultOracleCase {
    /// Stable cut label used in diagnostics.
    label: String,
    /// Recovered and cleanly closed filesystem image.
    image: PathBuf,
    /// Endpoint obligation established before this crash.
    commit: MutationCommit,
}

/// Exercises every sector/flush crash cut of a transaction that converts and splits a directory.
///
/// # Errors
///
/// Returns an error when probe/cut execution, crash recovery, namespace endpoint validation,
/// independent filesystem validation, or task-owned artifact handling fails.
fn verify_htree_fault_matrix(linux: LinuxEnvironment, temporary_root: &Path) -> TaskResult<()> {
    const BLOCK_SIZE: u32 = 1_024;

    let matrix_root = temporary_root.join("fault-matrix");
    fs::create_dir(&matrix_root)?;
    let baseline = matrix_root.join("baseline.img");
    format_htree_image(
        linux,
        &baseline,
        16 * 1024 * 1024,
        BLOCK_SIZE,
        true,
        false,
        1,
    )?;

    let probe = matrix_root.join("probe.img");
    fs::copy(&baseline, &probe)?;
    let probe_run = run_internal_htree_mutation_until_boundary(&probe, None)?;
    let effects = require_completed_effect_probe("HTree commit/checkpoint", probe_run)?;
    let cuts = enumerate_effect_cuts(&effects)?;
    fs::remove_file(&probe)?;

    let mut batch_start = 0_usize;
    while batch_start < cuts.len() {
        let batch_end = core::cmp::min(
            batch_start
                .checked_add(HTREE_FAULT_ORACLE_BATCH)
                .ok_or_else(|| io::Error::other("HTree fault-oracle batch boundary overflow"))?,
            cuts.len(),
        );
        let cut_batch = cuts
            .get(batch_start..batch_end)
            .ok_or_else(|| io::Error::other("invalid HTree fault-oracle batch range"))?;
        let mut cases = Vec::new();
        cases
            .try_reserve_exact(cut_batch.len())
            .map_err(|_| io::Error::other("HTree fault-oracle batch allocation failed"))?;
        for cut in cut_batch.iter().copied() {
            let label = format!("htree-{}", effect_cut_stem(cut));
            let image = matrix_root.join(format!("{label}.img"));
            fs::copy(&baseline, &image)?;
            let result = (|| -> TaskResult<MutationCommit> {
                let run = run_internal_htree_mutation_until_boundary(&image, Some(cut))?;
                let commit = require_stopped_effect("HTree commit/checkpoint", &effects, cut, run)?;
                drive_core_mount_and_clean_close(&image)?;
                Ok(commit)
            })();
            let commit = preserve_failed_cut(result, &matrix_root, &label, &[&image])?;
            cases.push(HtreeFaultOracleCase {
                label,
                image,
                commit,
            });
        }
        verify_htree_fault_oracle_batch(linux, &matrix_root, &cases)?;
        for case in cases {
            fs::remove_file(case.image)?;
        }
        batch_start = batch_end;
    }

    println!(
        "HTree production fault matrix: PASS ({} sector/flush cuts across {} effects)",
        cuts.len(),
        effects.len()
    );
    Ok(())
}

/// Builds the fixed maximum-length name set used by every HTree fault run and endpoint check.
///
/// # Errors
///
/// Returns an error when name generation, ext4 validation, or bounded vector allocation fails.
fn htree_fault_names() -> TaskResult<Vec<ext4_core::Ext4Name>> {
    let mut names = Vec::new();
    names
        .try_reserve_exact(HTREE_FAULT_ENTRY_COUNT)
        .map_err(|_| io::Error::other("HTree fault-name allocation failed"))?;
    for index in 0..HTREE_FAULT_ENTRY_COUNT {
        let raw = depth_two_profile_name(index)?;
        names.push(ext4_core::Ext4Name::new(raw.as_bytes()).map_err(core_task_error)?);
    }
    Ok(names)
}

/// Requires one recovered fault image to expose the complete old or complete new namespace.
///
/// # Errors
///
/// Returns an error when black-box directory inspection fails, the transaction is partially
/// visible, or the complete new endpoint is not represented as a readable HTree.
fn verify_htree_fault_endpoint(
    listing: &str,
    tree_dump: &str,
    commit: MutationCommit,
    label: &str,
) -> TaskResult<()> {
    let observed = debugfs_directory_names(listing)?;
    let names = htree_fault_names()?;
    let present = names
        .iter()
        .filter(|name| observed.contains(String::from_utf8_lossy(name.bytes()).as_ref()))
        .count();
    let baseline = BTreeSet::from([".".to_owned(), "..".to_owned(), "lost+found".to_owned()]);
    if !baseline.is_subset(&observed) || observed.len().checked_sub(baseline.len()) != Some(present)
    {
        return Err(io::Error::other(format!("{label} has an unexpected root namespace")).into());
    }
    match present {
        0 => commit.require_endpoint(MutationEndpoint::Old),
        HTREE_FAULT_ENTRY_COUNT if tree_dump.contains("Root node dump") => Ok(()),
        HTREE_FAULT_ENTRY_COUNT => Err(io::Error::other(format!(
            "{label} exposes the new namespace without a readable HTree root"
        ))
        .into()),
        partial => Err(io::Error::other(format!(
            "{label} exposes a partial HTree transaction ({partial}/{HTREE_FAULT_ENTRY_COUNT})"
        ))
        .into()),
    }
}

/// Runs namespace inspection and read-only fsck for a bounded set of recovered images in one
/// external process, then validates each delimited result independently.
///
/// # Errors
///
/// Returns an error when path conversion, an oracle command, output decoding/delimiting, fsck, or
/// an endpoint invariant fails.
fn verify_htree_fault_oracle_batch(
    linux: LinuxEnvironment,
    matrix_root: &Path,
    cases: &[HtreeFaultOracleCase],
) -> TaskResult<()> {
    if cases.is_empty() || cases.len() > HTREE_FAULT_ORACLE_BATCH {
        return Err(io::Error::other("invalid HTree fault-oracle batch size").into());
    }
    let script = r#"set -eu
i=0
for image do
    status=0
    printf '\n__EXT4WIN_HTREE_CASE_%s_LISTING__\n' "$i"
    debugfs -R 'ls -p /' "$image" 2>&1 || status=$?
    printf '\n__EXT4WIN_HTREE_CASE_%s_TREE__\n' "$i"
    debugfs -R 'htree_dump /' "$image" 2>&1 || status=$?
    printf '\n__EXT4WIN_HTREE_CASE_%s_FSCK__\n' "$i"
    e2fsck -f -n "$image" 2>&1 || status=$?
    printf '\n__EXT4WIN_HTREE_CASE_%s_STATUS__\n%s\n' "$i" "$status"
    printf '\n__EXT4WIN_HTREE_CASE_%s_END__\n' "$i"
    i=$((i + 1))
done
"#;
    let mut command = linux.command_with_environment("sh", "LC_ALL", "C");
    command.args(["-c", script, "ext4win-htree-oracle"]);
    for case in cases {
        command.arg(linux.tool_path(&case.image)?);
    }
    let output = run_checked_output(command, "batched HTree debugfs/e2fsck oracle")?;
    let output = String::from_utf8(output.stdout)?;
    for (index, case) in cases.iter().enumerate() {
        let result = (|| -> TaskResult<()> {
            let listing_marker = format!("__EXT4WIN_HTREE_CASE_{index}_LISTING__");
            let tree_marker = format!("__EXT4WIN_HTREE_CASE_{index}_TREE__");
            let fsck_marker = format!("__EXT4WIN_HTREE_CASE_{index}_FSCK__");
            let status_marker = format!("__EXT4WIN_HTREE_CASE_{index}_STATUS__");
            let end_marker = format!("__EXT4WIN_HTREE_CASE_{index}_END__");
            let section = |start, end| delimited_oracle_section(&output, start, end, &case.label);
            let listing = section(&listing_marker, &tree_marker)?;
            let tree_dump = section(&tree_marker, &fsck_marker)?;
            let fsck = section(&fsck_marker, &status_marker)?;
            let status = section(&status_marker, &end_marker)?.trim().parse::<u8>()?;
            if status != 0 {
                return Err(io::Error::other(format!(
                    "{} oracle failed with status {status}: {listing}{tree_dump}{fsck}",
                    case.label
                ))
                .into());
            }
            require_no_declined_repair(fsck, &case.label)?;
            verify_htree_fault_endpoint(listing, tree_dump, case.commit, &case.label)
        })();
        preserve_failed_cut(result, matrix_root, &case.label, &[&case.image])?;
    }
    Ok(())
}

/// Returns one uniquely delimited oracle section.
///
/// # Errors
///
/// Returns an error when either delimiter is missing or reversed.
fn delimited_oracle_section<'output>(
    output: &'output str,
    start: &str,
    end: &str,
    label: &str,
) -> TaskResult<&'output str> {
    let after_start = output
        .split_once(start)
        .map(|(_, suffix)| suffix)
        .ok_or_else(|| io::Error::other(format!("{label} oracle omitted {start}")))?;
    after_start
        .split_once(end)
        .map(|(section, _)| section)
        .ok_or_else(|| io::Error::other(format!("{label} oracle omitted {end}")).into())
}

/// Generates one indexed-directory profile, drives local HTree updates, and validates the result
/// through black-box filesystem tools.
///
/// # Errors
///
/// Returns an error when formatting, batched mutation, bounded enumeration, exact lookup,
/// rename, debugfs inspection, or e2fsck validation fails.
fn verify_htree_mutation_profile(
    linux: LinuxEnvironment,
    temporary_root: &Path,
    block_size: u32,
    metadata_checksum: bool,
    large_directory: bool,
) -> TaskResult<()> {
    const ENTRY_COUNT: usize = 48;
    const MUTATION_BATCH: usize = 24;

    let checksum_label = if metadata_checksum { "csum" } else { "nocsum" };
    let size_label = if large_directory { "large" } else { "standard" };
    let label = format!("htree-{block_size}-{checksum_label}-{size_label}");
    println!("HTree interoperability profile: {label}");
    let case_root = temporary_root.join(&label);
    fs::create_dir(&case_root)?;
    let image = case_root.join("filesystem.img");
    format_htree_image(
        linux,
        &image,
        32 * 1024 * 1024,
        block_size,
        metadata_checksum,
        large_directory,
        8,
    )?;

    for first in (0..ENTRY_COUNT).step_by(MUTATION_BATCH) {
        let end = core::cmp::min(
            first
                .checked_add(MUTATION_BATCH)
                .ok_or_else(|| io::Error::other("HTree mutation batch boundary overflow"))?,
            ENTRY_COUNT,
        );
        drive_internal_core_mutation(&image, |pass| {
            let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
            for index in first..end {
                let name = htree_profile_name(block_size, "entry", index)?;
                pass.create_file(root, &name, mutation_file_metadata()?)?;
            }
            Ok(())
        })?;
    }

    if block_size == 4096 && metadata_checksum && !large_directory {
        let stats = debugfs_request_output(linux, &image, "stats")?;
        if !stats.contains("signed_directory_hash") {
            return Err(io::Error::other(
                "directory mutation did not persist its hash interpretation",
            )
            .into());
        }
        verify_directory_read_faults(&image, ext4_core::DirectoryNodeId::ROOT)?;
    }
    let (mut published_names, mut published_cursor) = read_directory_request(
        &image,
        ext4_core::DirectoryNodeId::ROOT,
        ext4_core::DirectoryScanCursor::start(),
        5,
    )?;
    let source =
        htree_profile_name(block_size, "entry", ENTRY_COUNT - 1).map_err(core_task_error)?;
    if published_names
        .last()
        .is_some_and(|name| name == source.bytes())
    {
        (published_names, published_cursor) = read_directory_request(
            &image,
            ext4_core::DirectoryNodeId::ROOT,
            ext4_core::DirectoryScanCursor::start(),
            6,
        )?;
    }
    let renamed =
        htree_profile_name(block_size, "renamed", ENTRY_COUNT - 1).map_err(core_task_error)?;
    drive_internal_core_mutation(&image, |pass| {
        let root =
            ext4_core::CommittedReadPass::load_directory(pass, ext4_core::DirectoryNodeId::ROOT)?;
        let mut reader =
            ext4_core::DirectoryReader::new(root.id(), ext4_core::DirectoryScanCursor::start());
        let mut count = 0_usize;
        let mut saw_source = false;
        while let Some(scanned) =
            ext4_core::CommittedReadPass::next_directory_entry(pass, &mut reader)?
        {
            count = count
                .checked_add(1)
                .ok_or(ext4_core::Error::ArithmeticOverflow)?;
            if scanned.entry().name() == &source {
                saw_source = true;
            }
        }
        if count != ENTRY_COUNT + 3 || !saw_source {
            return Err(ext4_core::Error::InvalidDirectoryEntry);
        }
        if !matches!(
            ext4_core::CommittedReadPass::lookup_child(pass, root.id(), &source)?,
            ext4_core::ChildLookup::Found(_)
        ) {
            return Err(ext4_core::Error::DirectoryEntryNotFound);
        }
        let transaction_root = pass.directory(root.id())?;
        pass.rename_child(
            transaction_root,
            &source,
            transaction_root,
            &renamed,
            ext4_core::NamespaceDestination::Vacant,
        )
    })?;

    let (current_names, _) = read_directory_request(
        &image,
        ext4_core::DirectoryNodeId::ROOT,
        ext4_core::DirectoryScanCursor::start(),
        usize::MAX,
    )?;
    let anchor = published_names
        .last()
        .ok_or_else(|| io::Error::other("empty directory prefix"))?;
    if anchor != source.bytes() {
        let boundary = current_names
            .iter()
            .position(|name| name == anchor)
            .and_then(|index| index.checked_add(1))
            .ok_or_else(|| io::Error::other("published anchor missing"))?;
        let (resumed, _) = read_directory_request(
            &image,
            ext4_core::DirectoryNodeId::ROOT,
            published_cursor,
            usize::MAX,
        )?;
        if current_names.get(boundary..) != Some(resumed.as_slice()) {
            return Err(
                io::Error::other("directory continuation did not use the updated epoch").into(),
            );
        }
    } else {
        return Err(
            io::Error::other("fixture selected the renamed entry as continuation anchor").into(),
        );
    }

    let dump = debugfs_request_output(linux, &image, "htree_dump /")?;
    if !dump.contains("Root node dump") {
        return Err(io::Error::other(format!(
            "{label} did not produce a debugfs-readable HTree root"
        ))
        .into());
    }
    let renamed_path = format!("/{}", String::from_utf8_lossy(renamed.bytes()));
    let source_path = format!("/{}", String::from_utf8_lossy(source.bytes()));
    if !debugfs_path_exists(linux, &image, &renamed_path)? {
        return Err(io::Error::other(format!(
            "{label} renamed HTree entry is absent from debugfs"
        ))
        .into());
    }
    debugfs_require_absent(linux, &image, &source_path)?;
    verify_internal_e2fsck_clean(linux, &image, &label)
}

/// Formats a temporary HTree interoperability image with explicit block/checksum/large-directory
/// features.
///
/// # Errors
///
/// Returns an error when image allocation, host path conversion, or mke2fs execution fails.
pub(super) fn format_htree_image(
    linux: LinuxEnvironment,
    image: &Path,
    image_bytes: u64,
    block_size: u32,
    metadata_checksum: bool,
    large_directory: bool,
    journal_megabytes: u32,
) -> TaskResult<()> {
    File::create(image)?.set_len(image_bytes)?;
    let image_path = linux.tool_path(image)?;
    let checksum = if metadata_checksum {
        "metadata_csum,^uninit_bg"
    } else {
        "^metadata_csum,uninit_bg"
    };
    let large = if large_directory {
        "large_dir"
    } else {
        "^large_dir"
    };
    let features = format!("64bit,dir_index,{checksum},{large},^metadata_csum_seed");
    let journal_size = format!("size={journal_megabytes}");
    let mut mke2fs = linux.command("mke2fs");
    mke2fs.args([
        "-q",
        "-F",
        "-t",
        "ext4",
        "-b",
        &block_size.to_string(),
        "-O",
        &features,
        "-E",
        "lazy_itable_init=0,lazy_journal_init=0",
        "-J",
        &journal_size,
        &image_path,
    ]);
    run_checked(mke2fs, "HTree mutation image format")
}

/// Builds and validates one real two-level LARGEDIR tree through external directory optimization.
///
/// The external tool sees only an ordinary directory stream. Its optimizer chooses the HTree
/// representation, while ext4-core subsequently proves that the resulting depth-two root is
/// readable through the production lookup and paging paths.
///
/// # Errors
///
/// Returns an error when image formatting, external population/optimization, raw depth
/// verification, production lookup/paging, or final filesystem validation fails.
fn verify_large_directory_depth_two(
    linux: LinuxEnvironment,
    temporary_root: &Path,
) -> TaskResult<()> {
    const ENTRY_COUNT: usize = 64_000;
    const BLOCK_SIZE: u32 = 1_024;
    const MINIMUM_DIRECTORY_BYTES: usize = 16 * 1024 * 1024;
    const DX_ROOT_INDIRECT_LEVELS_OFFSET: usize = 30;

    let label = "htree-1024-csum-large-depth2";
    println!("HTree interoperability profile: {label}");
    let case_root = temporary_root.join(label);
    fs::create_dir(&case_root)?;
    let image = case_root.join("filesystem.img");
    format_htree_image(linux, &image, 64 * 1024 * 1024, BLOCK_SIZE, true, true, 8)?;
    let image_path = linux.tool_path(&image)?;
    populate_directory_image(linux, &image_path, ENTRY_COUNT, 255)?;

    let blocks = debugfs_block_sequence(linux, &image_path, "blocks /depth2")?;
    let directory_bytes = blocks
        .len()
        .checked_mul(usize::try_from(BLOCK_SIZE)?)
        .ok_or_else(|| io::Error::other("depth-two directory byte size overflow"))?;
    if directory_bytes <= MINIMUM_DIRECTORY_BYTES {
        return Err(io::Error::other(format!(
            "{label} directory is only {directory_bytes} bytes; expected more than 16 MiB"
        ))
        .into());
    }
    let first = blocks
        .first()
        .copied()
        .ok_or_else(|| io::Error::other("depth-two directory has no root block"))?;
    let mut file = File::open(&image)?;
    let root = read_image_block(&mut file, first, BLOCK_SIZE)?;
    if root.get(DX_ROOT_INDIRECT_LEVELS_OFFSET).copied() != Some(2) {
        return Err(io::Error::other(format!(
            "{label} optimizer did not produce a depth-two HTree root"
        ))
        .into());
    }

    let directory_name = ext4_core::Ext4Name::new(b"depth2").map_err(core_task_error)?;
    let target_name = ext4_core::Ext4Name::new(
        depth_two_profile_name(
            ENTRY_COUNT
                .checked_sub(1)
                .ok_or_else(|| io::Error::other("depth-two entry count underflow"))?,
        )?
        .as_bytes(),
    )
    .map_err(core_task_error)?;
    let ((), exact_lower_reads) = drive_internal_core_read_observed(&image, |pass| {
        let root =
            ext4_core::CommittedReadPass::load_directory(pass, ext4_core::DirectoryNodeId::ROOT)?;
        let child = ext4_core::CommittedReadPass::lookup_child(pass, root.id(), &directory_name)?;
        let directory_id = match child {
            ext4_core::ChildLookup::Found(child) => match *child.node() {
                ext4_core::NodeId::Directory(directory) => directory,
                ext4_core::NodeId::File(_) | ext4_core::NodeId::Symlink(_) => {
                    return Err(ext4_core::Error::WrongInodeKind);
                }
            },
            ext4_core::ChildLookup::Special(_) => return Err(ext4_core::Error::WrongInodeKind),
            ext4_core::ChildLookup::NotFound => {
                return Err(ext4_core::Error::DirectoryEntryNotFound);
            }
        };
        let directory = ext4_core::CommittedReadPass::load_directory(pass, directory_id)?;
        if !matches!(
            ext4_core::CommittedReadPass::lookup_child(pass, directory.id(), &target_name)?,
            ext4_core::ChildLookup::Found(_)
        ) {
            return Err(ext4_core::Error::DirectoryEntryNotFound);
        }
        Ok(())
    })?;
    if exact_lower_reads >= blocks.len() {
        return Err(io::Error::other(format!(
            "{label} exact lookup issued {exact_lower_reads} lower reads for {} directory blocks",
            blocks.len()
        ))
        .into());
    }

    let directory_id = drive_internal_core_read(&image, |pass| {
        let root =
            ext4_core::CommittedReadPass::load_directory(pass, ext4_core::DirectoryNodeId::ROOT)?;
        let child = ext4_core::CommittedReadPass::lookup_child(pass, root.id(), &directory_name)?;
        let directory_id = match child {
            ext4_core::ChildLookup::Found(child) => match *child.node() {
                ext4_core::NodeId::Directory(directory) => directory,
                ext4_core::NodeId::File(_) | ext4_core::NodeId::Symlink(_) => {
                    return Err(ext4_core::Error::WrongInodeKind);
                }
            },
            ext4_core::ChildLookup::Special(_) => return Err(ext4_core::Error::WrongInodeKind),
            ext4_core::ChildLookup::NotFound => {
                return Err(ext4_core::Error::DirectoryEntryNotFound);
            }
        };
        Ok(directory_id)
    })?;
    let mut expected = alloc::collections::BTreeSet::new();
    expected.insert(b".".to_vec());
    expected.insert(b"..".to_vec());
    for index in 0..ENTRY_COUNT {
        expected.insert(depth_two_profile_name(index)?.into_bytes());
    }
    drive_directory_enumeration(&image, directory_id, &mut expected)?;
    println!(
        "depth-two >16 MiB lookup/paging: PASS ({exact_lower_reads} exact lower reads, {} directory blocks)",
        blocks.len()
    );
    verify_internal_e2fsck_clean(linux, &image, label)
}

/// Populates a mounted ext4 image through the kernel's public filesystem behavior.
///
/// # Errors
///
/// Returns an error when mount-directory creation, loop mounting, hard-link population, sync,
/// unmount, or mandatory mount-directory cleanup fails.
fn populate_directory_image(
    linux: LinuxEnvironment,
    image_path: &str,
    entry_count: usize,
    name_bytes: usize,
) -> TaskResult<()> {
    const PREFIX: &str = "/tmp/ext4win-htree-mount.";

    let mut temporary = linux.command("mktemp");
    temporary.args(["-d", "/tmp/ext4win-htree-mount.XXXXXXXX"]);
    let output = run_checked_output(temporary, "depth-two mount directory creation")?;
    let mount_directory = String::from_utf8(output.stdout)?.trim().to_owned();
    if !mount_directory.starts_with(PREFIX)
        || mount_directory.len() <= PREFIX.len()
        || mount_directory.contains(char::is_whitespace)
    {
        return Err(io::Error::other("mktemp returned an unsafe depth-two mount path").into());
    }

    let mut mount = linux.command("mount");
    mount.args(["-o", "loop", image_path, &mount_directory]);
    if let Err(error) = run_checked(mount, "depth-two loop mount") {
        let cleanup = remove_depth_two_mount_directory(linux, &mount_directory);
        return combine_verification_and_cleanup(Err(error), cleanup);
    }

    let workload = (|| -> TaskResult<()> {
        let executable = crate::fixture::executable(&crate::process::repository_root()?)?;
        let mut populate = linux.command(&linux.tool_path(&executable)?);
        populate
            .args([
                "populate-mounted",
                &mount_directory,
                &entry_count.to_string(),
                &name_bytes.to_string(),
            ])
            .stdout(Stdio::null());
        run_checked(populate, "depth-two mounted directory population")?;
        let mut sync = linux.command("sync");
        sync.args(["-f", &mount_directory]);
        run_checked(sync, "depth-two mounted image sync")
    })();
    let mut unmount = linux.command("umount");
    unmount.arg(&mount_directory);
    let unmounted =
        combine_verification_and_cleanup(workload, run_checked(unmount, "depth-two loop unmount"));
    let removed = remove_depth_two_mount_directory(linux, &mount_directory);
    combine_verification_and_cleanup(unmounted, removed)
}

/// Removes one empty, validated Linux-local mount directory.
///
/// # Errors
///
/// Returns an error when the path is outside the dedicated prefix or removal fails.
fn remove_depth_two_mount_directory(
    linux: LinuxEnvironment,
    mount_directory: &str,
) -> TaskResult<()> {
    const PREFIX: &str = "/tmp/ext4win-htree-mount.";

    if !mount_directory.starts_with(PREFIX)
        || mount_directory.len() <= PREFIX.len()
        || mount_directory.contains(char::is_whitespace)
    {
        return Err(io::Error::other("refusing unsafe depth-two mount cleanup path").into());
    }
    let mut remove = linux.command("rmdir");
    remove.args(["--", mount_directory]);
    run_checked(remove, "depth-two mount directory cleanup")
}

/// Builds one unique maximum-length directory component for the depth-two profile.
///
/// # Errors
///
/// Returns an error when the fixed prefix exceeds the ext4 name limit or padding allocation fails.
fn depth_two_profile_name(index: usize) -> TaskResult<String> {
    const NAME_BYTES: usize = 255;

    let mut name = format!("depth-{index:05}-");
    let padding = NAME_BYTES
        .checked_sub(name.len())
        .ok_or_else(|| io::Error::other("depth-two name prefix exceeds ext4 limit"))?;
    name.try_reserve_exact(padding)
        .map_err(|_| io::Error::other("depth-two name allocation failed"))?;
    name.extend(core::iter::repeat_n('x', padding));
    Ok(name)
}

/// Builds a deterministic long name that forces local leaf splits at the selected block size.
///
/// # Errors
///
/// Only the 1 KiB and 4 KiB profiles define a target length. Rejects an oversized prefix and
/// index, failure to reserve the padding or an invalid ext4 component.
fn htree_profile_name(
    block_size: u32,
    prefix: &str,
    index: usize,
) -> ext4_core::Result<ext4_core::Ext4Name> {
    let total_bytes: usize = match block_size {
        1_024 => 103,
        4_096 => 115,
        _ => return Err(ext4_core::Error::UnsupportedBlockSize),
    };
    let mut name = format!("{prefix}-{index:04}-");
    let padding = total_bytes
        .checked_sub(name.len())
        .ok_or(ext4_core::Error::InvalidName)?;
    name.try_reserve_exact(padding)
        .map_err(|_| ext4_core::Error::OutOfMemory)?;
    name.extend(core::iter::repeat_n('x', padding));
    ext4_core::Ext4Name::new(name.as_bytes())
}

/// Runs the fixed HTree conversion/split transaction until completion or one durability cut.
///
/// # Errors
///
/// Returns an error for name construction, internal mount/resolve/reservation, or commit/checkpoint
/// boundary execution failure.
fn run_internal_htree_mutation_until_boundary(
    filesystem: &Path,
    cut: Option<EffectCut>,
) -> TaskResult<EffectBoundaryRun> {
    let names = htree_fault_names()?;
    let mut storage = CrashStorageAdapter::open_internal(filesystem)?;
    let completed = mount_internal_core(
        &mut storage,
        ext4_core::MountAccess::ReadWrite,
        ext4_core::DeviceWriteAccess::Writable,
    )?;
    let (profile, epoch, mut coordinator, _mmp) = (*completed).into_parts();
    let ticket = coordinator.admit_mutation().map_err(core_task_error)?;
    let (prepared, ()) = prepare_core_mutation(
        &mut storage,
        &profile,
        &epoch,
        &mut coordinator,
        ticket,
        |pass| {
            let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
            for name in &names {
                pass.create_file(root, name, mutation_file_metadata()?)?;
            }
            Ok(())
        },
    )?;
    let prepared = prepared.ok_or_else(|| std::io::Error::other("crash cut requires a commit"))?;
    run_prepared_mutation_until_boundary(&mut storage, &mut coordinator, ticket, prepared, cut)
}

/// Full-set oracle and read-count scaling for ordinary names, separate from the maximum-name fixture.
/// # Errors
/// Returns fixture, enumeration, or external filesystem consistency failures.
fn verify_directory_enumeration_scaling(
    linux: LinuxEnvironment,
    temporary_root: &Path,
) -> TaskResult<()> {
    for count in [10_000, 100_000] {
        let label = format!("directory-{count}");
        let case_root = temporary_root.join(&label);
        fs::create_dir(&case_root)?;
        let image = case_root.join("filesystem.img");
        format_htree_image(linux, &image, 64 * 1024 * 1024, 4096, true, true, 8)?;
        let image_path = linux.tool_path(&image)?;
        populate_directory_image(linux, &image_path, count, 0)?;
        let directory = drive_internal_core_read(&image, |pass| {
            let root = ext4_core::CommittedReadPass::load_directory(
                pass,
                ext4_core::DirectoryNodeId::ROOT,
            )?;
            match ext4_core::CommittedReadPass::lookup_child(
                pass,
                root.id(),
                &ext4_core::Ext4Name::new(b"depth2")?,
            )? {
                ext4_core::ChildLookup::Found(child) => match *child.node() {
                    ext4_core::NodeId::Directory(directory) => Ok(directory),
                    _ => Err(ext4_core::Error::WrongInodeKind),
                },
                _ => Err(ext4_core::Error::DirectoryEntryNotFound),
            }
        })?;
        let mut expected = alloc::collections::BTreeSet::new();
        expected.insert(b".".to_vec());
        expected.insert(b"..".to_vec());
        for index in 0..count {
            expected.insert(format!("depth-{index:05}-").into_bytes());
        }
        drive_directory_enumeration(&image, directory, &mut expected)?;
        verify_internal_e2fsck_clean(linux, &image, &label)?;
    }
    Ok(())
}

/// Verifies raw encrypted-name ordering, no-key projection, and I/O retry against a disk fixture.
/// # Errors
/// Returns external fixture, directory enumeration, or integrity-check failures.
fn verify_locked_directory_enumeration(
    linux: LinuxEnvironment,
    temporary_root: &Path,
) -> TaskResult<()> {
    let case_root = temporary_root.join("locked-directory");
    fs::create_dir(&case_root)?;
    let image = case_root.join("filesystem.img");
    format_htree_image(linux, &image, 32 * 1024 * 1024, 4096, false, false, 4)?;
    let context = case_root.join("context.bin");
    let mut context_bytes = [1_u8; 40];
    for (target, value) in context_bytes.iter_mut().zip([2, 1, 4, 0, 0, 0, 0, 0]) {
        *target = value;
    }
    fs::write(&context, context_bytes)?;
    let context_path = linux.tool_path(&context)?;
    let image_path = linux.tool_path(&image)?;
    let commands = case_root.join("populate.debugfs");
    let mut script = String::from("feature encrypt\nmkdir /locked\n");
    let mut raw_names = vec![
        String::from("abcdefghijklmnop"),
        String::from("ponmlkjihgfedcba"),
    ];
    for index in 0..50 {
        raw_names.push(format!("{index:03}{}", "x".repeat(252)));
    }
    for name in &raw_names {
        script.push_str(&format!("write /dev/null /locked/{name}\nea_set -f {context_path} /locked/{name} c\nset_inode_field /locked/{name} flags 0x80800\n"));
    }
    script.push_str(&format!(
        "ea_set -f {context_path} /locked c\nset_inode_field /locked flags 0x80800\n"
    ));
    fs::write(&commands, script)?;
    let mut populate = linux.command("debugfs");
    populate.args(["-w", "-f", &linux.tool_path(&commands)?, &image_path]);
    run_checked(populate, "encrypted directory fixture")?;
    // The oracle CLI has no encryption-namespace spelling. Encode only the on-disk namespace
    // byte in its otherwise generated inline attribute; this fixture has no metadata checksum.
    let executable = crate::fixture::executable(&crate::process::repository_root()?)?;
    let mut namespace = linux.command(&linux.tool_path(&executable)?);
    namespace.args(["encryption-namespace", &image_path, "/locked"]);
    for name in &raw_names {
        namespace.arg(format!("/locked/{name}"));
    }
    run_checked(namespace, "encryption context namespace encoding")?;
    let mut optimize = linux.command("e2fsck");
    optimize.args(["-fyD", &image_path]);
    let output = optimize.output()?;
    if !matches!(output.status.code(), Some(0 | 1)) {
        return Err(io::Error::other("locked HTree optimization failed").into());
    }
    let tree = debugfs_request_output(linux, &image, "htree_dump /locked")?;
    if !tree.contains("Hash Version:") {
        return Err(io::Error::other("locked directory lacks the required HTree fixture").into());
    }
    verify_internal_e2fsck_clean(linux, &image, "encrypted directory fixture")?;
    let directory = drive_internal_core_read_observed(&image, |pass| {
        let root =
            ext4_core::CommittedReadPass::load_directory(pass, ext4_core::DirectoryNodeId::ROOT)?;
        match ext4_core::CommittedReadPass::lookup_child(
            pass,
            root.id(),
            &ext4_core::Ext4Name::new(b"locked")?,
        )? {
            ext4_core::ChildLookup::Found(child) => match *child.node() {
                ext4_core::NodeId::Directory(id) => Ok(id),
                _ => Err(ext4_core::Error::WrongInodeKind),
            },
            _ => Err(ext4_core::Error::DirectoryEntryNotFound),
        }
    })?
    .0;
    let mut expected = alloc::collections::BTreeSet::new();
    let mut cursor = ext4_core::DirectoryScanCursor::start();
    while let Some(entry) = drive_internal_core_read(&image, |pass| {
        let mut reader = ext4_core::DirectoryReader::new(directory, cursor);
        pass.next_directory_entry(&mut reader)
    })? {
        cursor = *entry.next_cursor();
        let entry = entry.into_entry();
        if !matches!(entry.name().bytes(), b"." | b"..") {
            let found = drive_internal_core_read(&image, |pass| {
                pass.lookup_child(directory, entry.name())
            })?;
            let target = match found {
                ext4_core::ChildLookup::Found(child) => {
                    Some(ext4_core::DirectoryEntryTarget::Node(*child.node()))
                }
                ext4_core::ChildLookup::Special(special) => {
                    Some(ext4_core::DirectoryEntryTarget::Special(special))
                }
                ext4_core::ChildLookup::NotFound => None,
            };
            if target != Some(entry.target()) {
                return Err(
                    io::Error::other("locked name reverse lookup changed its inode").into(),
                );
            }
        }
        expected.insert(entry.name().bytes().to_vec());
    }
    if expected.len().checked_sub(2) != Some(raw_names.len()) {
        return Err(io::Error::other("locked HTree enumeration lost a ciphertext identity").into());
    }
    let visible_names: Vec<_> = expected
        .iter()
        .filter(|name| !matches!(name.as_slice(), b"." | b".."))
        .map(|name| ext4_core::Ext4Name::new(name).map_err(core_task_error))
        .collect::<Result<_, _>>()?;
    drive_directory_enumeration(&image, directory, &mut expected)?;
    verify_directory_read_faults(&image, directory)?;
    drive_internal_core_mutation(&image, |pass| {
        let parent = pass.directory(directory)?;
        for name in &visible_names {
            pass.unlink_file(parent, name)?;
        }
        Ok(())
    })?;
    let listing = debugfs_request_output(linux, &image, "ls -p /locked")?;
    let mut live = alloc::collections::BTreeSet::new();
    for line in listing.lines().filter(|line| line.starts_with('/')) {
        let mut fields = line.split('/').skip(1);
        let inode = fields
            .next()
            .ok_or_else(|| io::Error::other("missing oracle inode"))?
            .parse::<u32>()?;
        if inode != 0 {
            let name = fields
                .nth(3)
                .ok_or_else(|| io::Error::other("missing oracle name"))?;
            live.insert(name);
        }
    }
    if live != alloc::collections::BTreeSet::from([".", ".."]) {
        return Err(io::Error::other(format!(
            "keyless unlink left unexpected live entries: {listing}"
        ))
        .into());
    }
    verify_internal_e2fsck_clean(linux, &image, "locked HTree unlink")?;

    Ok(())
}
