//! Strict parsing and validation of independent filesystem observations.

use super::*;

#[cfg(test)]
mod tests;

/// Executes one independent debugfs request against a task-owned image.
/// # Errors
/// Returns process execution failure or a rejected debugfs request.
pub(super) fn request(linux: LinuxEnvironment, image: &Path, text: &str) -> TaskResult<String> {
    let mut command = linux.command("debugfs");
    command.args(["-w", "-R", text, &linux.tool_path(image)?]);
    let output = run_checked_output(command, "inode fixture oracle")?;
    let errors = String::from_utf8(output.stderr)?;
    if errors
        .lines()
        .any(|line| !line.is_empty() && !line.starts_with("debugfs "))
    {
        return Err(
            io::Error::other(format!("debugfs rejected inode fixture request: {errors}")).into(),
        );
    }
    Ok(String::from_utf8(output.stdout)?)
}

/// Returns the independent base-seconds and extra-time field, not its locale calendar display.
/// # Errors
/// Rejects a missing or unrecognized timestamp observation.
pub(super) fn timestamp<'a>(stat: &'a str, label: &str) -> TaskResult<&'a str> {
    stat.lines()
        .find_map(|line| line.trim().strip_prefix(label))
        .and_then(|after| after.split_whitespace().next())
        .filter(|value| value.starts_with("0x"))
        .ok_or_else(|| io::Error::other(format!("debugfs omitted {label}")).into())
}

/// Independently observed free-space counters from a debugfs superblock projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct DebugfsFreeSpace {
    /// Free filesystem blocks, in filesystem block units.
    pub(super) blocks: u64,
    /// Free inode records.
    pub(super) inodes: u64,
}

/// Parses complete C-locale `ls -p` records, rejecting partial listings and command diagnostics.
/// Dot entries establish that a directory was actually read; a banner alone proves no absence.
/// # Errors
/// Returns unknown output, malformed metadata, duplicate names or missing dot records.
pub(super) fn debugfs_directory_names(output: &str) -> TaskResult<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    let mut banner = false;
    for line in output.lines().filter(|line| !line.is_empty()) {
        if line.starts_with("debugfs ") && !banner {
            banner = true;
            continue;
        }
        let fields: Vec<_> = line.split('/').collect();
        let ["", inode, mode, uid, gid, name, size, ""] = fields.as_slice() else {
            return Err(
                io::Error::other(format!("invalid debugfs directory observation: {line}")).into(),
            );
        };
        let inode = inode.parse::<u32>()?;
        let mode = u16::from_str_radix(mode, 8)?;
        uid.parse::<i32>()?;
        gid.parse::<i32>()?;
        if !size.is_empty() {
            size.parse::<u64>()?;
        }
        if inode == 0 {
            continue;
        }
        if name.is_empty()
            || (matches!(*name, "." | "..") && mode & 0xf000 != 0x4000)
            || !names.insert((*name).to_owned())
        {
            return Err(io::Error::other("invalid or repeated live directory name").into());
        }
    }
    if !banner || !names.contains(".") || !names.contains("..") {
        return Err(
            io::Error::other("debugfs did not establish a complete directory listing").into(),
        );
    }
    Ok(names)
}

/// Captures one debugfs request's UTF-8 stdout and diagnostics.
///
/// # Errors
///
/// Returns an error for path conversion, process failure, or non-UTF-8 output.
pub(super) fn debugfs_request_output(
    linux: LinuxEnvironment,
    image: &Path,
    request: &str,
) -> TaskResult<String> {
    let image_path = linux.tool_path(image)?;
    let mut command = linux.command("debugfs");
    command.args(["-R", request, &image_path]);
    let output = run_checked_output(command, &format!("debugfs request `{request}`"))?;
    let mut text = String::from_utf8(output.stdout)?;
    text.push_str(&String::from_utf8(output.stderr)?);
    Ok(text)
}

/// Reads free block and inode counters through the independent debugfs parser.
///
/// # Errors
///
/// Returns an error when debugfs fails or omits either numeric field.
pub(super) fn debugfs_free_space(
    linux: LinuxEnvironment,
    image: &Path,
) -> TaskResult<DebugfsFreeSpace> {
    let output = debugfs_request_output(linux, image, "stats")?;
    Ok(DebugfsFreeSpace {
        blocks: debugfs_numeric_field(&output, "Free blocks:")?,
        inodes: debugfs_numeric_field(&output, "Free inodes:")?,
    })
}

/// Parses one exact numeric field from debugfs output.
///
/// # Errors
///
/// Returns an error when the field is absent, empty, or not an unsigned integer.
fn debugfs_numeric_field(output: &str, field: &str) -> TaskResult<u64> {
    let value = output
        .lines()
        .find_map(|line| line.trim_start().strip_prefix(field))
        .ok_or_else(|| io::Error::other(format!("debugfs omitted `{field}`")))?;
    Ok(value.trim().parse()?)
}

/// Requires exact block/inode consumption relative to a fresh-image baseline.
///
/// # Errors
///
/// Returns an error for counter growth, arithmetic failure, or a mismatching allocation charge.
pub(super) fn require_free_space_delta(
    baseline: DebugfsFreeSpace,
    observed: DebugfsFreeSpace,
    expected_blocks: u64,
    expected_inodes: u64,
    label: &str,
) -> TaskResult<()> {
    let consumed_blocks = baseline
        .blocks
        .checked_sub(observed.blocks)
        .ok_or_else(|| io::Error::other(format!("{label} free-block count grew unexpectedly")))?;
    let consumed_inodes = baseline
        .inodes
        .checked_sub(observed.inodes)
        .ok_or_else(|| io::Error::other(format!("{label} free-inode count grew unexpectedly")))?;
    if consumed_blocks != expected_blocks || consumed_inodes != expected_inodes {
        return Err(io::Error::other(format!(
            "{label} accounting mismatch: blocks={consumed_blocks}/{expected_blocks} \
             inodes={consumed_inodes}/{expected_inodes}"
        ))
        .into());
    }
    Ok(())
}

/// Interprets dump bytes against the independent inode size and storage observation.
///
/// The pinned debugfs emits the complete inline storage area, including bytes beyond EOF.
/// Only that explicitly reported capacity may extend a dump beyond its logical file size.
/// # Errors
/// Returns malformed stat fields, a truncated dump, or an unreported dump length.
fn debugfs_file_content<'data>(stat: &str, dump: &'data [u8]) -> TaskResult<&'data [u8]> {
    let size = debugfs_stat_count(stat, "Size:")?;
    let inline_capacity = stat
        .lines()
        .find_map(|line| line.trim().strip_prefix("Size of inline data:"))
        .map(|value| value.trim().parse::<usize>())
        .transpose()?;
    if inline_capacity.is_some_and(|capacity| capacity < size)
        || (dump.len() != size && inline_capacity != Some(dump.len()))
    {
        return Err(io::Error::other(format!(
            "debugfs dump length {} does not match EOF {size} or inline capacity {inline_capacity:?}",
            dump.len()
        ))
        .into());
    }
    dump.get(..size)
        .ok_or_else(|| io::Error::other("debugfs dump is shorter than EOF").into())
}

/// Reads one decimal inode-stat field using complete tokens rather than numeric prefixes.
/// # Errors
/// Returns a missing, incomplete, malformed or out-of-range field.
pub(super) fn debugfs_stat_count(stat: &str, field: &str) -> TaskResult<usize> {
    let mut words = stat.split_whitespace();
    let value = words
        .find(|word| *word == field)
        .and_then(|_| words.next())
        .ok_or_else(|| io::Error::other(format!("debugfs stat omits {field}")))?;
    Ok(value.parse()?)
}

/// Requires one debugfs-visible regular file to have exact content, size, and link count.
///
/// # Errors
///
/// Returns an error when stat/dump fails or any observable differs.
pub(super) fn debugfs_require_file(
    linux: LinuxEnvironment,
    case_root: &Path,
    image: &Path,
    path: &str,
    expected: &[u8],
    links: u16,
    label: &str,
) -> TaskResult<()> {
    let stat = debugfs_request_output(linux, image, &format!("stat \"{path}\""))?;
    if debugfs_stat_count(&stat, "Inode:")? == 0
        || debugfs_stat_count(&stat, "Size:")? != expected.len()
        || debugfs_stat_count(&stat, "Links:")? != usize::from(links)
    {
        return Err(
            io::Error::other(format!("{label} stat mismatch for {path}: {}", stat.trim())).into(),
        );
    }
    let dump = case_root.join(format!("{label}-dump.bin"));
    let dump_path = linux.tool_path(&dump)?;
    let image_path = linux.tool_path(image)?;
    let mut command = linux.command("debugfs");
    command.args([
        "-R",
        &format!("dump \"{path}\" \"{dump_path}\""),
        &image_path,
    ]);
    run_checked(command, &format!("debugfs dump for {label}"))?;
    let observed = fs::read(&dump)?;
    fs::remove_file(&dump)?;
    if debugfs_file_content(&stat, &observed)? != expected {
        return Err(io::Error::other(format!("{label} content mismatch for {path}")).into());
    }
    Ok(())
}

/// Requires debugfs not to resolve one path to an inode.
///
/// # Errors
///
/// Rejects an existing inode or any failure to establish absence, including an inconclusive
/// `debugfs` response.
pub(super) fn debugfs_require_absent(
    linux: LinuxEnvironment,
    image: &Path,
    path: &str,
) -> TaskResult<()> {
    if debugfs_path_exists(linux, image, path)? {
        Err(io::Error::other(format!("debugfs unexpectedly resolved {path}")).into())
    } else {
        Ok(())
    }
}

/// Returns whether debugfs resolves one path to an inode.
///
/// # Errors
///
/// Propagates path conversion and command failures. Only an explicit missing-path response
/// means `false`; silent, partial or conflicting output is an error.
pub(super) fn debugfs_path_exists(
    linux: LinuxEnvironment,
    image: &Path,
    path: &str,
) -> TaskResult<bool> {
    let image_path = linux.tool_path(image)?;
    let mut command = linux.command_with_environment("debugfs", "LC_ALL", "C");
    command.args(["-R", &format!("stat \"{path}\""), &image_path]);
    let output = run_checked_output(command, "debugfs namespace observation")?;
    debugfs_stat_exists(path, &output.stdout, &output.stderr)
}

/// Recognizes a completed inode observation or the requested path's explicit missing result.
/// # Errors
/// Rejects silent, partial, conflicting and unrecognized oracle observations.
fn debugfs_stat_exists(path: &str, stdout: &[u8], stderr: &[u8]) -> TaskResult<bool> {
    let mut diagnostics = core::str::from_utf8(stderr)?.lines();
    if !diagnostics
        .next()
        .is_some_and(|line| line.starts_with("debugfs "))
    {
        return Err(io::Error::other("debugfs namespace observation has no banner").into());
    }
    let diagnostic = diagnostics.next();
    if diagnostics.next().is_some() {
        return Err(io::Error::other("debugfs namespace observation has extra diagnostics").into());
    }
    // The error/detail separator remains at the end when the diagnostic has no detail.
    if stdout.is_empty()
        && diagnostic == Some(format!("{path}: File not found by ext2_lookup ").as_str())
    {
        return Ok(false);
    }
    let stat = core::str::from_utf8(stdout)?;
    if diagnostic.is_none()
        && stat.starts_with("Inode:")
        && debugfs_stat_count(stat, "Inode:")? != 0
    {
        return Ok(true);
    }
    Err(io::Error::other("debugfs did not establish inode presence or absence").into())
}

/// Requires one exact xattr value through debugfs's independent xattr decoder.
///
/// # Errors
///
/// Returns an error when extraction fails or the value differs.
pub(super) fn debugfs_require_xattr(
    linux: LinuxEnvironment,
    case_root: &Path,
    image: &Path,
    path: &str,
    expected: &[u8],
    label: &str,
) -> TaskResult<()> {
    let output = case_root.join(format!("{label}-xattr.bin"));
    let output_path = linux.tool_path(&output)?;
    let image_path = linux.tool_path(image)?;
    let request = format!("ea_get -f \"{output_path}\" \"{path}\" user.ext4win.interop");
    let mut command = linux.command("debugfs");
    command.args(["-R", &request, &image_path]);
    run_checked(command, &format!("debugfs xattr extraction for {label}"))?;
    let observed = fs::read(&output)?;
    fs::remove_file(&output)?;
    if observed != expected {
        return Err(io::Error::other(format!("{label} xattr mismatch for {path}")).into());
    }
    Ok(())
}

/// Requires debugfs to explicitly report that one xattr key does not exist.
///
/// # Errors
///
/// Returns an error for command failure, a present key, or any unrecognized oracle result.
pub(super) fn debugfs_require_xattr_absent(
    linux: LinuxEnvironment,
    image: &Path,
    path: &str,
    qualified_name: &[u8],
) -> TaskResult<()> {
    let qualified_name = core::str::from_utf8(qualified_name)?;
    let image_path = linux.tool_path(image)?;
    let request = format!("ea_get \"{path}\" \"{qualified_name}\"");
    let mut command = linux.command_with_environment("debugfs", "LC_ALL", "C");
    command.args(["-R", &request, &image_path]);
    let output = run_checked_output(command, &format!("debugfs xattr absence for {path}"))?;
    require_debugfs_xattr_missing(&output.stdout, &output.stderr)
}

/// Interprets only the oracle's missing-key result as evidence of xattr absence.
///
/// `ea_get` can exit successfully after an internal read failure. Its C-locale
/// missing-key diagnostic distinguishes that failure from a completed negative lookup.
///
/// # Errors
///
/// Rejects value output, silent failures, other diagnostics, and additional error lines.
fn require_debugfs_xattr_missing(stdout: &[u8], stderr: &[u8]) -> TaskResult<()> {
    let diagnostics = core::str::from_utf8(stderr)?;
    let mut lines = diagnostics.lines();
    let banner = lines
        .next()
        .is_some_and(|line| line.starts_with("debugfs "));
    let missing = lines.next()
        == Some("ea_get: Extended attribute key not found while getting extended attribute");
    if !stdout.is_empty() || !banner || !missing || lines.next().is_some() {
        return Err(io::Error::other(format!(
            "debugfs did not establish xattr absence: stdout={:?}; stderr={diagnostics}",
            String::from_utf8_lossy(stdout)
        ))
        .into());
    }
    Ok(())
}

/// Requires e2fsck to accept one internal-journal mutation image without modification.
///
/// # Errors
///
/// Returns an error for path conversion, process launch, or any reported inconsistency.
pub(super) fn verify_internal_e2fsck_clean(
    linux: LinuxEnvironment,
    image: &Path,
    label: &str,
) -> TaskResult<()> {
    let image_path = linux.tool_path(image)?;
    require_clean_e2fsck(linux, &[&image_path], label)
}

/// Runs a forced read-only check and requires that it had nothing to repair.
/// # Errors
/// Returns process launch failure, a non-clean status or a declined repair.
pub(super) fn require_clean_e2fsck(
    linux: LinuxEnvironment,
    operands: &[&str],
    label: &str,
) -> TaskResult<()> {
    let mut e2fsck = linux.command_with_environment("e2fsck", "LC_ALL", "C");
    e2fsck.args(["-f", "-n"]).args(operands);
    let output = run_checked_output(e2fsck, &format!("e2fsck for {label}"))?;
    require_no_declined_repair(core::str::from_utf8(&output.stdout)?, label)
}

/// Rejects a report in which e2fsck found something to repair. Some inconsistencies, such as wrong
/// free counts, do not change its exit status; only the declined prompt reveals them. Suggestions to
/// optimize a valid extent tree are not defects.
/// # Errors
/// Returns the complete report when any repair was declined.
pub(super) fn require_no_declined_repair(report: &str, label: &str) -> TaskResult<()> {
    if report
        .lines()
        .map(str::trim_end)
        .any(|line| line.ends_with("? no") && !line.ends_with("Optimize? no"))
    {
        return Err(
            io::Error::other(format!("e2fsck declined repairs for {label}: {report}")).into(),
        );
    }
    Ok(())
}

/// Returns the ordered block sequence printed by one read-only debugfs command.
///
/// # Errors
///
/// Returns an error when debugfs fails, reports a diagnostic, or emits malformed block numbers.
/// Empty files can have no allocated blocks; callers enforce any required allocation bound.
pub(super) fn debugfs_block_sequence(
    linux: LinuxEnvironment,
    image: &str,
    request: &str,
) -> TaskResult<Vec<u64>> {
    let mut command = linux.command_with_environment("debugfs", "LC_ALL", "C");
    command.args(["-R", request, image]);
    let output = linux.oracle_output(command, &format!("debugfs block query `{request}`"))?;
    decode_debugfs_block_sequence(&output.stdout, &output.stderr)
}

/// An empty block list is an allocation observation only after a diagnostic-free query.
/// # Errors
/// Rejects missing startup evidence, tool diagnostics, non-UTF-8 output, and nonnumeric tokens.
fn decode_debugfs_block_sequence(stdout: &[u8], stderr: &[u8]) -> TaskResult<Vec<u64>> {
    let diagnostic_text = core::str::from_utf8(stderr)?;
    let mut diagnostics = diagnostic_text.lines();
    if !diagnostics
        .next()
        .is_some_and(|line| line.starts_with("debugfs "))
        || diagnostics.next().is_some()
    {
        return Err(io::Error::other(format!(
            "debugfs block query did not complete without diagnostics: {diagnostic_text}"
        ))
        .into());
    }
    core::str::from_utf8(stdout)?
        .split_ascii_whitespace()
        .map(|token| token.parse::<u64>().map_err(Into::into))
        .collect()
}

/// Finds one unallocated filesystem block through the independent debugfs allocator.
///
/// # Errors
///
/// Returns an error when debugfs fails or its stable `Free blocks found:` output cannot be parsed.
pub(super) fn debugfs_first_free_block(linux: LinuxEnvironment, image: &str) -> TaskResult<u64> {
    let mut command = linux.command("debugfs");
    command.args(["-R", "find_free_block 1 10000", image]);
    let output = run_checked_output(command, "debugfs free-block query")?;
    let stdout = String::from_utf8(output.stdout)?;
    let marker = "Free blocks found:";
    let suffix = stdout
        .split_once(marker)
        .map(|(_prefix, suffix)| suffix)
        .ok_or_else(|| io::Error::other("debugfs free-block marker is absent"))?;
    suffix
        .split_ascii_whitespace()
        .next()
        .ok_or_else(|| io::Error::other("debugfs returned no free block"))?
        .parse::<u64>()
        .map_err(Into::into)
}

/// Serializes an ordered block sequence in compact debugfs comma/range syntax.
///
/// # Errors
///
/// Returns an error when string formatting fails or the list is empty.
pub(super) fn comma_separated_blocks(blocks: &[u64]) -> TaskResult<String> {
    let Some(first) = blocks.first().copied() else {
        return Err(io::Error::other("journal block list is empty").into());
    };
    let mut serialized = String::new();
    let mut range_start = first;
    let mut range_end = first;
    for block in blocks.iter().copied().skip(1) {
        if range_end.checked_add(1) == Some(block) {
            range_end = block;
        } else {
            append_debugfs_block_range(&mut serialized, range_start, range_end)?;
            range_start = block;
            range_end = block;
        }
    }
    append_debugfs_block_range(&mut serialized, range_start, range_end)?;
    Ok(serialized)
}

/// Appends one inclusive debugfs block range to an existing comma list.
///
/// # Errors
///
/// Returns an error when formatting into the owned string fails.
fn append_debugfs_block_range(output: &mut String, start: u64, end: u64) -> TaskResult<()> {
    if !output.is_empty() {
        output.push(',');
    }
    if start == end {
        write!(output, "{start}")?;
    } else {
        write!(output, "{start}-{end}")?;
    }
    Ok(())
}
