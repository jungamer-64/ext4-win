//! Generates and checks the journal recovery cases.

use super::*;

use super::crash::verify_external_journal_fault_matrix;
use super::debugfs::{comma_separated_blocks, debugfs_block_sequence, debugfs_first_free_block};
use super::image::write_pattern_block;
use super::journal_fixtures::{ExternalJournalFixture, require_fixture_digest};
use super::journal_image::{
    normalize_internal_debugfs_descriptors, verify_primary_recovery_marker,
};

/// Expands one tracked raw pair, drives core external recovery/close, and asks e2fsck to validate
/// the clean result with the ordinary-file journal path.
///
/// # Errors
///
/// Returns an error for missing or drifted tracked input, copy/file I/O, core validation/recovery,
/// payload mismatch, or e2fsck failure.
pub(super) fn verify_external_journal_fixture(
    linux: LinuxEnvironment,
    fixture_directory: &Path,
    temporary_root: &Path,
    fixture: &ExternalJournalFixture,
) -> TaskResult<()> {
    let tracked_filesystem = fixture_directory.join(&fixture.filesystem_file);
    let tracked_journal = fixture_directory.join(&fixture.journal_file);
    require_fixture_digest(
        &tracked_filesystem,
        &fixture.filesystem_sha256,
        &format!("{} filesystem", fixture.name),
    )?;
    require_fixture_digest(
        &tracked_journal,
        &fixture.journal_sha256,
        &format!("{} external journal", fixture.name),
    )?;

    let case_root = temporary_root.join(&fixture.name);
    fs::create_dir(&case_root)?;
    let filesystem = case_root.join("filesystem.img");
    let journal = case_root.join("external-journal.img");
    fs::copy(&tracked_filesystem, &filesystem)?;
    fs::copy(&tracked_journal, &journal)?;
    if fixture.name == "external-4k-v3-64" {
        verify_external_journal_fault_matrix(linux, &case_root, &filesystem, &journal, fixture)?;
    }
    drive_external_core_mount_and_clean_close(&filesystem, &journal)?;
    verify_pattern_block(&filesystem, fixture.block_size, fixture.replay_block, 0xD4)?;

    let filesystem_path = linux.tool_path(&filesystem)?;
    let journal_path = linux.tool_path(&journal)?;
    let mut e2fsck = linux.command("e2fsck");
    e2fsck.args(["-f", "-n", "-j", &journal_path, &filesystem_path]);
    run_checked(
        e2fsck,
        &format!("external-journal e2fsck for {}", fixture.name),
    )?;
    Ok(())
}

/// Generates one committed/revoked/multi-descriptor transaction stream and validates core replay.
///
/// # Errors
///
/// Returns an error for child-tool, parsing, image I/O, core protocol, replay, or e2fsck failure.
pub(super) fn verify_linux_generated_journal_case(
    linux: LinuxEnvironment,
    temporary_root: &Path,
    case: JournalInteropCase,
) -> TaskResult<()> {
    const IMAGE_BYTES: u64 = 128 * 1024 * 1024;

    let case_root = temporary_root.join(case.name());
    fs::create_dir(&case_root)?;
    let image = case_root.join("filesystem.img");
    File::create(&image)?.set_len(IMAGE_BYTES)?;
    let image_tool_path = linux.tool_path(&image)?;
    let features = if case.block_numbers_64bit {
        "metadata_csum,64bit,^metadata_csum_seed"
    } else {
        "metadata_csum,^64bit,^metadata_csum_seed"
    };
    let mut mke2fs = linux.command("mke2fs");
    mke2fs.args([
        "-q",
        "-F",
        "-t",
        "ext4",
        "-b",
        &case.block_size.to_string(),
        "-O",
        features,
        "-E",
        "lazy_itable_init=0,lazy_journal_init=0",
        "-J",
        "size=8",
        &image_tool_path,
    ]);
    run_checked(mke2fs, &format!("mke2fs for {}", case.name()))?;

    let journal_block_sequence = debugfs_block_sequence(linux, &image_tool_path, "blocks <8>")?;
    if journal_block_sequence.is_empty() {
        return Err(io::Error::other("internal journal has no allocated blocks").into());
    }
    let journal_blocks = journal_block_sequence
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    if journal_blocks.len() != journal_block_sequence.len() {
        return Err(io::Error::other("debugfs returned duplicate journal blocks").into());
    }
    let free_block = debugfs_first_free_block(linux, &image_tool_path)?;
    if journal_blocks.contains(&free_block) {
        return Err(io::Error::other("debugfs returned a journal-owned free block").into());
    }
    let total_blocks = IMAGE_BYTES
        .checked_div(u64::from(case.block_size))
        .ok_or_else(|| io::Error::other("zero block size in journal interop case"))?;
    let home_blocks = select_replay_blocks(
        total_blocks,
        free_block,
        &journal_blocks,
        multi_descriptor_payload_count(case)?,
    )?;

    let first_payload = case_root.join("transaction-one.bin");
    copy_home_payloads(
        &image,
        &first_payload,
        case.block_size,
        &home_blocks,
        Some((free_block, 0xA1)),
    )?;
    let second_payload = case_root.join("transaction-two.bin");
    write_pattern_block(&second_payload, case.block_size, 0xB2)?;
    let torn_payload = case_root.join("uncommitted-tail.bin");
    write_pattern_block(&torn_payload, case.block_size, 0xC3)?;
    let commands = case_root.join("journal.commands");
    let block_list = comma_separated_blocks(&home_blocks)?;
    let first_payload_tool_path = linux.tool_path(&first_payload)?;
    let second_payload_tool_path = linux.tool_path(&second_payload)?;
    let torn_payload_tool_path = linux.tool_path(&torn_payload)?;
    let command_body = format!(
        "journal_open -c -v {checksum}\n\
         journal_write -b {blocks} {first}\n\
         journal_write -r {free_block}\n\
         journal_write -b {free_block} {second}\n\
         journal_write -c -b {free_block} {torn}\n\
         journal_close\n",
        checksum = case.checksum_version,
        blocks = block_list,
        first = first_payload_tool_path,
        second = second_payload_tool_path,
        torn = torn_payload_tool_path,
    );
    fs::write(&commands, command_body)?;
    let commands_tool_path = linux.tool_path(&commands)?;
    let mut debugfs = linux.command("debugfs");
    debugfs.args(["-w", "-f", &commands_tool_path, &image_tool_path]);
    run_checked(
        debugfs,
        &format!("debugfs journal construction for {}", case.name()),
    )?;
    normalize_internal_debugfs_descriptors(&image, &journal_block_sequence, case)?;

    verify_primary_recovery_marker(&image, true)?;
    let reference_image = case_root.join("e2fsck-reference.img");
    fs::copy(&image, &reference_image)?;
    let reference_path = linux.tool_path(&reference_image)?;
    let mut reference_replay = linux.command("e2fsck");
    reference_replay.args(["-E", "journal_only", "-y", &reference_path]);
    run_checked(
        reference_replay,
        &format!("reference journal replay for {}", case.name()),
    )?;
    verify_pattern_block(&reference_image, case.block_size, free_block, 0xB2)?;
    verify_primary_recovery_marker(&image, true)?;
    drive_core_mount_and_clean_close(&image)?;
    verify_pattern_block(&image, case.block_size, free_block, 0xB2)?;

    if case.block_size == 1024 && case.checksum_version == 3 {
        super::crash::verify_internal_checkpoint_cuts(linux, &case_root, &image)?;
    }

    let core_label = b"CORE-JBD2";
    drive_core_commit_without_checkpoint(&image, core_label)?;
    let mut journal_only = linux.command("e2fsck");
    journal_only.args(["-E", "journal_only", "-y", &image_tool_path]);
    run_checked(
        journal_only,
        &format!("e2fsck journal-only replay for {}", case.name()),
    )?;
    verify_volume_label(&image, core_label)?;

    let mut e2fsck = linux.command("e2fsck");
    e2fsck.args(["-f", "-n", &image_tool_path]);
    run_checked(e2fsck, &format!("e2fsck clean check for {}", case.name()))?;
    Ok(())
}

/// Chooses enough payload blocks to require a second descriptor both on disk and in the `debugfs`
/// reservation estimate, which uses a different allowance for descriptor overhead.
///
/// # Errors
///
/// Rejects a block that cannot hold the first tag and its UUID, or an arithmetic failure sizing
/// the tags, usable space or either boundary.
fn multi_descriptor_payload_count(case: JournalInteropCase) -> TaskResult<usize> {
    let tag_bytes = if case.checksum_version == 3 {
        16_usize
    } else {
        8_usize
            .checked_add(if case.block_numbers_64bit { 4 } else { 0 })
            .and_then(|value| value.checked_add(2))
            .ok_or_else(|| io::Error::other("JBD2 v2 tag-size overflow"))?
    };
    let usable = usize::try_from(case.block_size)?
        .checked_sub(12)
        .and_then(|value| value.checked_sub(4))
        .ok_or_else(|| io::Error::other("JBD2 descriptor payload underflow"))?;
    let first_tag = tag_bytes
        .checked_add(16)
        .ok_or_else(|| io::Error::other("JBD2 first-tag size overflow"))?;
    let remaining = usable
        .checked_sub(first_tag)
        .ok_or_else(|| io::Error::other("JBD2 descriptor cannot hold a first tag"))?;
    let capacity_crossing = remaining
        .checked_div(tag_bytes)
        .and_then(|value| value.checked_add(2))
        .ok_or_else(|| io::Error::other("JBD2 descriptor capacity overflow"))?;
    // debugfs reserves descriptor blocks with `data_blocks * tag_bytes / (block_size - 20)`.
    // Cross that estimator's first quotient as well, otherwise its transaction boundary omits the
    // commit block even though the writer already emitted a second descriptor.
    let estimate_denominator = usize::try_from(case.block_size)?
        .checked_sub(20)
        .ok_or_else(|| io::Error::other("debugfs descriptor estimate underflow"))?;
    let estimator_crossing =
        estimate_denominator
            .checked_add(tag_bytes.checked_sub(1).ok_or_else(|| {
                io::Error::other("debugfs descriptor tag width is unexpectedly zero")
            })?)
            .and_then(|value| value.checked_div(tag_bytes))
            .ok_or_else(|| io::Error::other("debugfs descriptor estimate overflow"))?;
    Ok(capacity_crossing.max(estimator_crossing))
}

/// Selects unique in-range replay targets while excluding every internal-journal extent block.
///
/// # Errors
///
/// Returns an error when the requested count cannot be selected from the image geometry.
fn select_replay_blocks(
    total_blocks: u64,
    free_block: u64,
    journal_blocks: &BTreeSet<u64>,
    count: usize,
) -> TaskResult<Vec<u64>> {
    let mut selected = Vec::new();
    selected.try_reserve_exact(count)?;
    selected.push(free_block);
    let mut candidate = 100_u64;
    while selected.len() < count && candidate < total_blocks {
        if candidate != free_block && !journal_blocks.contains(&candidate) {
            selected.push(candidate);
        }
        candidate = candidate
            .checked_add(1)
            .ok_or_else(|| io::Error::other("replay block candidate overflow"))?;
    }
    if selected.len() == count {
        Ok(selected)
    } else {
        Err(io::Error::other("image has too few non-journal replay targets").into())
    }
}

/// Writes concatenated home-block images, replacing one selected block with a known pattern.
///
/// # Errors
///
/// Returns an error for offset arithmetic or source/destination file I/O failure.
fn copy_home_payloads(
    image: &Path,
    output: &Path,
    block_size: u32,
    blocks: &[u64],
    replacement: Option<(u64, u8)>,
) -> TaskResult<()> {
    let mut source = File::open(image)?;
    let mut destination = File::create(output)?;
    let block_bytes = usize::try_from(block_size)?;
    let mut buffer = vec![0_u8; block_bytes];
    for block in blocks {
        if replacement.is_some_and(|(replacement_block, _pattern)| replacement_block == *block) {
            let (_replacement_block, pattern) =
                replacement.ok_or_else(|| io::Error::other("replacement disappeared"))?;
            buffer.fill(pattern);
        } else {
            let offset = block
                .checked_mul(u64::from(block_size))
                .ok_or_else(|| io::Error::other("home payload offset overflow"))?;
            source.seek(io::SeekFrom::Start(offset))?;
            source.read_exact(&mut buffer)?;
        }
        destination.write_all(&buffer)?;
    }
    destination.sync_all()?;
    Ok(())
}
