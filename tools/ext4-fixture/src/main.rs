//! Native Linux fixture operations using filesystem syscalls and independent e2fsprogs output.
#![forbid(unsafe_code)]
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    process::{Command, ExitCode},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

/// Executes one explicit fixture operation and reports its terminal outcome.
fn main() -> ExitCode {
    match execute(env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("fixture operation failed: {error}");
            ExitCode::FAILURE
        }
    }
}
/// Dispatches supported Linux-local fixture capabilities.
/// # Errors
/// Returns malformed arguments, I/O, oracle, or mutation failures.
fn execute(arguments: Vec<String>) -> io::Result<()> {
    match arguments.as_slice() {
        [command, root, count, width] if command == "populate-mounted" => populate(
            Path::new(root),
            count.parse().map_err(io::Error::other)?,
            width.parse().map_err(io::Error::other)?,
        ),
        [command, image, names @ ..] if command == "encryption-namespace" && !names.is_empty() => {
            namespace(Path::new(image), names)
        }
        [command, root] if command == "live-directory" => live_directory(Path::new(root)),
        [command, program, arguments @ ..] if command == "timed-command" => {
            timed_command(program, arguments)
        }
        [command, image] if command == "live-random-files" => random_files(Path::new(image)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ext4-fixture <populate-mounted ROOT COUNT NAME_BYTES|encryption-namespace IMAGE PATH...|live-directory MOUNT_ROOT|live-random-files IMAGE|timed-command PROGRAM ARGUMENT...>",
        )),
    }
}

/// Runs one program and appends its wall time to its standard output as a JSON line, so a
/// Windows caller can exclude the cost of entering Linux.
/// # Errors
/// Returns spawn, output or unsuccessful exit failures without reporting a time.
fn timed_command(program: &str, arguments: &[String]) -> io::Result<()> {
    let start = Instant::now();
    let status = Command::new(program).args(arguments).status()?;
    let elapsed = start.elapsed();
    if !status.success() {
        return Err(io::Error::other(format!("{program} failed: {status}")));
    }
    println!("{{\"elapsed_ns\":{}}}", elapsed.as_nanos());
    Ok(())
}

/// Creates distinct inodes and sparse multi-leaf extent trees using the independent disk oracle.
/// # Errors
/// Returns host file, debugfs, filesystem-check or temporary-file cleanup failures.
fn random_files(image: &Path) -> io::Result<()> {
    let instant = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let directory =
        env::temp_dir().join(format!("ext4win-random-{}-{instant}", std::process::id()));
    fs::create_dir(&directory)?;
    let result = (|| {
        let regular = directory.join("regular");
        let single = directory.join("single");
        let fragmented = directory.join("fragmented");
        let requests = directory.join("requests");
        let payload: Vec<_> = (0_usize..4096)
            .map(|position| u8::try_from(position % 251).map_err(io::Error::other))
            .collect::<io::Result<_>>()?;
        let mut file = File::create(&regular)?;
        for _ in 0..16 {
            file.write_all(&payload)?;
        }
        file.sync_all()?;
        let mut file = File::create(&single)?;
        for _ in 0..512 {
            file.write_all(&payload)?;
        }
        file.sync_all()?;
        let mut file = File::create(&fragmented)?;
        for block in 0_u64..512 {
            file.seek(SeekFrom::Start(
                block
                    .checked_mul(8192)
                    .ok_or_else(|| io::Error::other("fixture offset overflow"))?,
            ))?;
            file.write_all(&payload)?;
        }
        file.set_len(4_194_304)?;
        file.sync_all()?;
        let mut writer = io::BufWriter::new(File::create(&requests)?);
        writeln!(writer, "mkdir /live-ci/random-io")?;
        writeln!(writer, "set_inode_field /live-ci/random-io mode 040755")?;
        writeln!(writer, "set_inode_field /live-ci/random-io uid 1000")?;
        writeln!(writer, "set_inode_field /live-ci/random-io gid 100")?;
        for (name, count, source) in [
            ("files", 8192, &regular),
            ("single", 1, &single),
            ("fragmented", 64, &fragmented),
        ] {
            writeln!(writer, "mkdir /live-ci/random-io/{name}")?;
            writeln!(
                writer,
                "set_inode_field /live-ci/random-io/{name} mode 040755"
            )?;
            writeln!(writer, "set_inode_field /live-ci/random-io/{name} uid 1000")?;
            writeln!(writer, "set_inode_field /live-ci/random-io/{name} gid 100")?;
            let source = source
                .to_str()
                .ok_or_else(|| io::Error::other("non-UTF-8 fixture path"))?;
            if source.contains(['"', '\n', '\r']) {
                return Err(io::Error::other("unsafe debugfs source path"));
            }
            for index in 0..count {
                writeln!(
                    writer,
                    "write \"{source}\" /live-ci/random-io/{name}/file-{index:05}"
                )?;
                writeln!(
                    writer,
                    "set_inode_field /live-ci/random-io/{name}/file-{index:05} mode 0100644"
                )?;
                writeln!(
                    writer,
                    "set_inode_field /live-ci/random-io/{name}/file-{index:05} uid 1000"
                )?;
                writeln!(
                    writer,
                    "set_inode_field /live-ci/random-io/{name}/file-{index:05} gid 100"
                )?;
            }
        }
        writer.flush()?;
        drop(writer);
        let output = Command::new("debugfs")
            .args(["-w", "-f"])
            .arg(&requests)
            .arg(image)
            .output()?;
        if !output.status.success()
            || String::from_utf8_lossy(&output.stderr)
                .lines()
                .any(|line| !line.is_empty() && !line.starts_with("debugfs "))
        {
            return Err(io::Error::other(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ));
        }
        let status = Command::new("e2fsck").arg("-fyD").arg(image).status()?;
        if !matches!(status.code(), Some(0 | 1)) {
            return Err(io::Error::other(format!(
                "random fixture check failed: {status}"
            )));
        }
        Ok(())
    })();
    let cleanup = fs::remove_dir_all(&directory);
    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(operation), Err(cleanup)) => Err(io::Error::other(format!(
            "fixture: {operation}; cleanup: {cleanup}"
        ))),
    }
}
/// Creates a mounted directory through Linux native hard-link operations, preserving kernel HTree construction.
/// Width is a minimum byte length; zero keeps generated names without padding.
/// # Errors
/// Returns invalid profile geometry or filesystem mutation failures.
fn populate(root: &Path, count: usize, width: usize) -> io::Result<()> {
    if count == 0 || width > 255 {
        return Err(io::Error::other("invalid directory profile geometry"));
    }
    let directory = root.join("depth2");
    fs::create_dir(&directory)?;
    let mut target = root.join("target-0");
    for index in 0..count {
        if index % 50000 == 0 {
            target = root.join(format!("target-{index}"));
            File::create(&target)?;
        }
        let mut name = format!("depth-{index:05}-");
        name.extend(core::iter::repeat_n('x', width.saturating_sub(name.len())));
        fs::hard_link(&target, directory.join(name))?;
    }
    Ok(())
}

/// Encodes only the ext4 encryption namespace byte that debugfs cannot spell.
/// # Errors
/// Returns oracle parsing, unexpected inline attribute, or image-write failures.
fn namespace(image: &Path, names: &[String]) -> io::Result<()> {
    for name in names {
        let output = Command::new("debugfs")
            .args(["-R", &format!("imap {name}")])
            .arg(image)
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ));
        }
        let text = String::from_utf8(output.stdout).map_err(io::Error::other)?;
        let (_, location) = text
            .split_once("located at block ")
            .ok_or_else(|| io::Error::other("imap omitted inode location"))?;
        let (block, offset) = location
            .split_once(", offset ")
            .ok_or_else(|| io::Error::other("imap omitted byte offset"))?;
        let block: u64 = block.parse().map_err(io::Error::other)?;
        let offset = offset
            .split_whitespace()
            .next()
            .and_then(|value| value.strip_prefix("0x"))
            .ok_or_else(|| io::Error::other("invalid imap byte offset"))?;
        let offset = u64::from_str_radix(offset, 16).map_err(io::Error::other)?;
        let base = block
            .checked_mul(4096)
            .and_then(|base| base.checked_add(offset))
            .and_then(|base| base.checked_add(128))
            .ok_or_else(|| io::Error::other("inode byte offset overflow"))?;
        let mut disk = OpenOptions::new().read(true).write(true).open(image)?;
        disk.seek(SeekFrom::Start(base))?;
        let mut extra = [0_u8; 2];
        disk.read_exact(&mut extra)?;
        let attribute = base
            .checked_add(u64::from(u16::from_le_bytes(extra)))
            .ok_or_else(|| io::Error::other("attribute offset overflow"))?;
        disk.seek(SeekFrom::Start(attribute))?;
        let mut header = [0_u8; 24];
        disk.read_exact(&mut header)?;
        if header.get(..6) != Some(&[0, 0, 2, 234, 1, 0]) || header.get(20) != Some(&b'c') {
            return Err(io::Error::other(
                "unexpected oracle inline attribute layout",
            ));
        }
        disk.seek(SeekFrom::Start(
            attribute
                .checked_add(5)
                .ok_or_else(|| io::Error::other("namespace offset overflow"))?,
        ))?;
        disk.write_all(&[9])?;
        disk.sync_all()?;
    }
    Ok(())
}

/// Populates the live volume through the Linux filesystem so ext4 maintains the index and link counts.
/// # Errors
/// Returns creation or link errors. The caller discards the image after partial population.
fn live_directory(root: &Path) -> io::Result<()> {
    let root = root.join("live-ci");
    let directory = root.join("large-directory");
    fs::create_dir(&directory)?;
    for (group, range) in [(0, 0..50_000), (1, 50_000..100_000)] {
        let target = root.join(format!("large-target-{group}"));
        File::create_new(&target)?;
        for index in range {
            fs::hard_link(&target, directory.join(format!("entry-{index:06}")))?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
mod tests {
    use super::*;
    /// Mounted profiles preserve native generated names and independently requested padding.
    #[test]
    fn mounted_name_profiles() -> io::Result<()> {
        let instant = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let root =
            env::temp_dir().join(format!("ext4win-populate-{}-{instant}", std::process::id()));
        fs::create_dir(&root)?;
        let operation = (|| -> io::Result<()> {
            for width in [0, 255] {
                let directory = root.join(format!("profile-{width}"));
                fs::create_dir(&directory)?;
                populate(&directory, 2, width)?;
                let mut name = "depth-00000-".to_owned();
                name.extend(core::iter::repeat_n('x', width.saturating_sub(name.len())));
                fs::write(directory.join("target-0"), b"independent link content")?;
                assert_eq!(
                    fs::read(directory.join("depth2").join(name))?,
                    b"independent link content"
                );
                assert_eq!(
                    fs::read_dir(directory.join("depth2"))?
                        .collect::<io::Result<Vec<_>>>()?
                        .len(),
                    2
                );
            }
            Ok(())
        })();
        let cleanup = (|| -> io::Result<()> {
            for entry in fs::read_dir(&root)? {
                let directory = entry?.path();
                let children = directory.join("depth2");
                for child in fs::read_dir(&children)? {
                    fs::remove_file(child?.path())?;
                }
                fs::remove_dir(&children)?;
                fs::remove_file(directory.join("target-0"))?;
                fs::remove_dir(&directory)?;
            }
            fs::remove_dir(&root)
        })();
        match (operation, cleanup) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Err(error), Err(cleanup)) => Err(io::Error::other(format!(
                "{error}; fixture cleanup: {cleanup}"
            ))),
        }
    }
}
