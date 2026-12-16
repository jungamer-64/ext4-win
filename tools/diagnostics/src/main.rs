//! Explicit, read-only diagnostics for recorded driver artifacts and host state.
#![forbid(unsafe_code)]

extern crate alloc;

mod artifact;
mod completion;
mod extent;
mod pe;

use alloc::collections::{BTreeMap, BTreeSet};
use serde_json::{Value, json};
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::ExitCode,
};

/// Reports terminal CLI failures without hiding a checksum mismatch in a success exit status.
fn main() -> ExitCode {
    match execute(env::args().skip(1).collect()) {
        Ok(report) => {
            let success = report
                .get("success")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            println!("{report:#}");
            if success {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            eprintln!("{}", json!({"success": false, "error": error.to_string()}));
            ExitCode::FAILURE
        }
    }
}

/// Executes one diagnostic against explicit inputs; no lifecycle or storage mutation is issued.
///
/// # Errors
/// Returns input, artifact, parse, or native query failures.
fn execute(arguments: Vec<String>) -> io::Result<Value> {
    let mut arguments = arguments.into_iter();
    let command = arguments.next().ok_or_else(usage)?;
    if matches!(command.as_str(), "--help" | "help" | "-h") {
        return Ok(json!({"usage": usage().to_string(), "success": true}));
    }
    let arguments: Vec<_> = arguments.collect();
    if arguments
        .iter()
        .any(|item| item == "--help" || item == "-h")
    {
        return Ok(json!({"usage": usage().to_string(), "success": true}));
    }
    let parsed = parse_arguments(&command, arguments)?;
    match command.as_str() {
        "host" => Ok(host_tools()),
        "service" => service(parsed.option("--name").unwrap_or("ext4win")),
        "volume" => volume(parsed.required_input()?),
        "stack" => execute_stack(&parsed),
        "completion" => execute_completion(&parsed),
        "extent" => execute_extent(&parsed),
        "waits" => execute_waits(&parsed),
        _ => Err(usage()),
    }
}

/// Parsed command arguments after generic grammar and option-count validation.
#[derive(Debug)]
struct ParsedArguments {
    /// The selected command's single positional operand, if supplied.
    input: Option<String>,
    /// Values in command-line order, including repeatable address and match options.
    options: BTreeMap<String, Vec<String>>,
}

impl ParsedArguments {
    /// Returns the one positional input required by the selected diagnostic.
    /// # Errors
    /// Returns the command usage when the positional input is missing.
    fn required_input(&self) -> io::Result<&str> {
        self.input.as_deref().ok_or_else(usage)
    }

    /// Returns the first value supplied for an option.
    fn option(&self, name: &str) -> Option<&str> {
        self.options
            .get(name)
            .and_then(|values| values.first())
            .map(String::as_str)
    }
}

/// Parses one command's positional input and options.
/// # Errors
/// Returns malformed, repeated, or command-incompatible arguments.
fn parse_arguments(
    command: &str,
    arguments: impl IntoIterator<Item = String>,
) -> io::Result<ParsedArguments> {
    let permitted: &[&str] = match command {
        "host" | "volume" => &[],
        "service" => &["--name"],
        "stack" => &["--limit", "--rva"],
        "completion" => &["--max-blocks"],
        "extent" => &["--superblock", "--block", "--inode", "--generation"],
        "waits" => &["--limit", "--match", "--encoding"],
        _ => return Err(usage()),
    };
    let mut input = None;
    let mut options = BTreeMap::<String, Vec<String>>::new();
    let mut words = arguments.into_iter();
    while let Some(word) = words.next() {
        if word.starts_with("--") {
            let value = words.next().ok_or_else(usage)?;
            options.entry(word).or_default().push(value);
        } else if input.replace(word).is_some() {
            return Err(usage());
        }
    }
    if options.keys().any(|key| !permitted.contains(&key.as_str()))
        || options
            .iter()
            .any(|(key, values)| values.len() != 1 && key != "--match" && key != "--rva")
        || matches!(command, "host" | "service" | "extent") && input.is_some()
    {
        return Err(usage());
    }
    Ok(ParsedArguments { input, options })
}

/// Executes the recorded stack-frame diagnostic.
/// # Errors
/// Returns artifact, parsing, or numeric-input failures.
fn execute_stack(arguments: &ParsedArguments) -> io::Result<Value> {
    let snapshot =
        artifact::Snapshot::read(Path::new(arguments.required_input()?), &["sys", "map"])?;
    let map = text(snapshot.bytes("map")?)?;
    let frames = pe::frames(snapshot.bytes("sys")?, map)?;
    let limit = positive(arguments.option("--limit").unwrap_or("20"))?;
    let mut addresses = Vec::new();
    for rva in arguments.options.get("--rva").into_iter().flatten() {
        let rva = number(rva)?;
        let frame = frames
            .iter()
            .find(|frame| frame.begin <= rva && rva < frame.end);
        addresses.push(json!({"rva": rva, "frame": frame.map(pe::Frame::report),
            "offset_in_function": frame.and_then(|frame| rva.checked_sub(frame.begin))}));
    }
    let report = json!({"function_count": frames.len(), "largest_frames": frames.iter().take(limit).map(pe::Frame::report).collect::<Vec<_>>(), "addresses": addresses,
        "scope": "Fixed prolog frames only; excludes return addresses, callees, dynamic allocation and interrupts."});
    decorate_snapshot_report(snapshot, report)
}

/// Executes the recorded completion-reactor diagnostic.
/// # Errors
/// Propagates artifact, text and budget errors. The completion check also rejects missing
/// coverage, unsupported control flow or traversal beyond the requested block budget.
fn execute_completion(arguments: &ParsedArguments) -> io::Result<Value> {
    let mut snapshot = artifact::Snapshot::read(
        Path::new(arguments.required_input()?),
        &["sys", "map", "ir"],
    )?;
    snapshot.discard_bytes("sys");
    snapshot.discard_bytes("map");
    let report = completion::check(
        text(snapshot.bytes("ir")?)?,
        positive(arguments.option("--max-blocks").unwrap_or("64"))?,
    )?;
    decorate_snapshot_report(snapshot, report)
}

/// Adds the immutable artifact identity to one analysis report.
/// # Errors
/// Returns an error when a diagnostic does not produce an object report.
fn decorate_snapshot_report(snapshot: artifact::Snapshot, mut report: Value) -> io::Result<Value> {
    let object = report
        .as_object_mut()
        .ok_or_else(|| invalid("non-object analysis report"))?;
    object.insert("artifact_id".into(), json!(snapshot.identity));
    object.insert("recorded_source_sha256".into(), json!(snapshot.source));
    object.insert("artifact_sha256".into(), json!(snapshot.digests));
    object.insert("success".into(), json!(true));
    Ok(report)
}

/// Reports stored and computed extent checksums. A mismatch produces a report with
/// `matches` and `success` set to false, not an I/O error.
/// # Errors
/// Rejects missing or malformed numeric inputs, unreadable files, invalid extent metadata
/// or a non-object report.
fn execute_extent(arguments: &ParsedArguments) -> io::Result<Value> {
    let superblock = fs::read(arguments.option("--superblock").ok_or_else(usage)?)?;
    let block = fs::read(arguments.option("--block").ok_or_else(usage)?)?;
    let inode = number(arguments.option("--inode").ok_or_else(usage)?)?;
    let generation = number(arguments.option("--generation").ok_or_else(usage)?)?;
    let mut report = extent::check(&superblock, inode, generation, &block)?;
    let fields = report
        .as_object_mut()
        .ok_or_else(|| invalid("non-object checksum report"))?;
    fields.insert(
        "superblock_sha256".into(),
        json!(artifact::digest(&superblock)),
    );
    fields.insert("block_sha256".into(), json!(artifact::digest(&block)));
    Ok(report)
}

/// Executes the bounded thread-section diagnostic.
/// # Errors
/// Requires a readable log in a supported encoding, nonempty search terms and a positive
/// section limit. File, decoding and section-boundary errors propagate.
fn execute_waits(arguments: &ParsedArguments) -> io::Result<Value> {
    let encoding = arguments.option("--encoding").unwrap_or("utf-8");
    if !matches!(encoding, "utf-8" | "utf8" | "utf-16" | "utf-16le" | "ascii") {
        return Err(invalid(
            "supported encodings: utf-8, utf-16, utf-16le, ascii",
        ));
    }
    let content = decode_log(fs::read(arguments.required_input()?)?, encoding)?;
    let defaults = vec![
        "ext4win!".to_owned(),
        "FltpPerformPost".to_owned(),
        "FltpQueryInformation".to_owned(),
        "CcCopyRead".to_owned(),
        "CcWaitFor".to_owned(),
        "FsRtlCheckOplock".to_owned(),
    ];
    waits(
        &content,
        arguments.options.get("--match").unwrap_or(&defaults),
        positive(arguments.option("--limit").unwrap_or("20"))?,
    )
}

/// Decodes a log in the encoding selected by `waits`. `utf-16` consumes a byte-order
/// mark to choose endianness; `utf-16le` decodes the entire file as little-endian.
/// # Errors
/// Rejects a missing or unrecognized mark for `utf-16`, truncated or invalid UTF-16,
/// non-ASCII bytes in `ascii` mode and invalid UTF-8 in the remaining text modes.
fn decode_log(bytes: Vec<u8>, encoding: &str) -> io::Result<String> {
    if encoding.starts_with("utf-16") {
        if bytes.len() % 2 != 0 {
            return Err(invalid("truncated UTF-16 log"));
        }
        let (bytes, big_endian) = if encoding == "utf-16" {
            match bytes.split_at_checked(2) {
                Some(([0xff, 0xfe], tail)) => (tail, false),
                Some(([0xfe, 0xff], tail)) => (tail, true),
                _ => return Err(invalid("UTF-16 log requires a byte-order mark")),
            }
        } else {
            (bytes.as_slice(), false)
        };
        let decoded = if big_endian {
            String::from_utf16be(bytes)
        } else {
            String::from_utf16le(bytes)
        };
        decoded.map_err(io::Error::other)
    } else {
        if encoding == "ascii" && !bytes.is_ascii() {
            return Err(invalid("non-ASCII byte in ASCII log"));
        }
        String::from_utf8(bytes).map_err(io::Error::other)
    }
}

/// Returns the explicit command surface.
fn usage() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "cargo diagnose <host|service [--name NAME]|volume PATH|stack BUNDLE [--limit N] [--rva RVA]|completion BUNDLE [--max-blocks N]|extent --superblock FILE --block FILE --inode N --generation N|waits LOG [--match TEXT] [--limit N] [--encoding utf-8]>",
    )
}

/// Constructs a terminal malformed-input diagnostic.
fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Decodes a decimal or hexadecimal unsigned input.
/// # Errors
/// Returns an error for malformed or overflowing input.
fn number(value: &str) -> io::Result<u64> {
    let result = if let Some(hex) = value.strip_prefix("0x") {
        u64::from_str_radix(hex, 16)
    } else {
        value.parse()
    };
    result.map_err(io::Error::other)
}

/// Decodes a positive resource budget.
/// # Errors
/// Rejects malformed decimal or `0x` values, zero, or a count that cannot fit `usize`.
fn positive(value: &str) -> io::Result<usize> {
    let value = usize::try_from(number(value)?).map_err(io::Error::other)?;
    if value == 0 {
        Err(invalid("expected a positive integer"))
    } else {
        Ok(value)
    }
}

/// Decodes strict UTF-8 artifact text.
/// # Errors
/// Returns an error when bytes are not UTF-8.
fn text(bytes: &[u8]) -> io::Result<&str> {
    core::str::from_utf8(bytes).map_err(io::Error::other)
}

/// Counts all `THREAD` sections and all matches, returning only the first `limit`
/// matching sections. A match can span lines within one section.
/// # Errors
/// Rejects an empty term list, an empty term, a zero limit or an invalid byte boundary.
/// A log with no matching sections succeeds with a zero match count.
fn waits(content: &str, terms: &[String], limit: usize) -> io::Result<Value> {
    if limit == 0 || terms.is_empty() || terms.iter().any(String::is_empty) {
        return Err(invalid(
            "positive section limit and nonempty match terms are required",
        ));
    }
    // Borrow whole sections so a match may span lines without copying the decoded log.
    let mut offset = 0_usize;
    let headers = content.split_inclusive('\n').filter_map(|line| {
        let start = offset;
        offset = offset.saturating_add(line.len());
        let trimmed = line.trim_start();
        (trimmed.starts_with("THREAD ") || trimmed.starts_with("THREAD\t")).then_some(start)
    });
    let mut section_start = None;
    let mut thread_sections = 0_usize;
    let mut matching_sections = 0_usize;
    let mut sections = Vec::new();
    // The first header skips the preamble; EOF closes the last section.
    for end in headers.chain(core::iter::once(content.len())) {
        let Some(start) = section_start.replace(end) else {
            continue;
        };
        let section = content
            .get(start..end)
            .ok_or_else(|| invalid("invalid thread section boundary"))?;
        thread_sections = thread_sections.saturating_add(1);
        if terms.iter().any(|term| section.contains(term)) {
            matching_sections = matching_sections.saturating_add(1);
            if sections.len() < limit {
                sections.push(section);
            }
        }
    }
    Ok(json!({
        "success": true,
        "thread_sections": thread_sections,
        "matching_sections": matching_sections,
        "truncated": matching_sections > limit,
        "sections": sections,
        "debugger_quit_observed": content.contains("quit:"),
    }))
}

/// Inventories executables without launching them or changing the environment.
fn host_tools() -> Value {
    let variables = [
        "CC",
        "CXX",
        "RUSTFLAGS",
        "RUSTC_LINKER",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER",
        "LIBCLANG_PATH",
        "WDKContentRoot",
    ];
    let environment: BTreeMap<_, _> = variables
        .into_iter()
        .map(|name| (name, env::var(name).ok()))
        .collect();
    let names = [
        "cargo",
        "rustc",
        "cl",
        "clang-cl",
        "link",
        "lld-link",
        "llvm-readobj",
        "llvm-objdump",
        "llvm-symbolizer",
        "cdb",
        "kd",
        "wsl",
    ];
    let paths: Vec<PathBuf> = env::var_os("PATH")
        .map(|path| env::split_paths(&path).collect())
        .unwrap_or_default();
    let tools: BTreeMap<_, _> = names
        .into_iter()
        .map(|name| {
            let executable = if cfg!(windows) {
                format!("{name}.exe")
            } else {
                name.to_owned()
            };
            (
                name,
                paths
                    .iter()
                    .map(|path| path.join(&executable))
                    .find(|path| path.is_file()),
            )
        })
        .collect();
    let mut installed = BTreeSet::new();
    for variable in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(base) = env::var_os(variable) {
            let base = PathBuf::from(base);
            for name in names {
                let executable = base.join("LLVM/bin").join(format!("{name}.exe"));
                if executable.is_file() {
                    installed.insert(executable);
                }
            }
            if let Ok(architectures) = fs::read_dir(base.join("Windows Kits/10/Debuggers")) {
                for directory in architectures.flatten() {
                    for name in ["cdb.exe", "kd.exe"] {
                        let executable = directory.path().join(name);
                        if executable.is_file() {
                            installed.insert(executable);
                        }
                    }
                }
            }
        }
    }
    json!({"success": true, "platform": env::consts::OS, "build_environment": environment, "path_tools": tools, "installed_tools": installed})
}

/// Queries the configured service image, without asserting what Windows loaded.
/// # Errors
/// Returns registry, image, or unsupported-host failures.
fn service(name: &str) -> io::Result<Value> {
    #[cfg(windows)]
    {
        let configuration = windows_host::service_configuration(name)?;
        if !matches!(configuration.kind, 1 | 2) {
            return Err(invalid("expected a kernel or filesystem driver"));
        }
        let path = windows_host::driver_path(&configuration.image)?;
        configured_image_report(name, path)
    }
    #[cfg(not(windows))]
    {
        let _name = name;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "service diagnostic requires Windows",
        ))
    }
}

/// Reports the digest of the resolved image on disk, not the identity of a loaded driver.
/// # Errors
/// Returns image open or read failures.
#[cfg(any(windows, test))]
fn configured_image_report(name: &str, path: PathBuf) -> io::Result<Value> {
    let sha256 = artifact::digest_file(&path)?;
    Ok(
        json!({"success": true, "service": name, "configured_image": path, "sha256": sha256, "scope": "Configured service image on disk; loaded kernel image is unverified."}),
    )
}

/// Reads volume information synchronously. A negative class status stays in the report
/// and clears its overall `success` flag; a query may wait inside the driver.
/// # Errors
/// Requires Windows. Opening or closing the handle, obtaining its raw value or validating
/// a returned byte count can fail before a report is available.
fn volume(path: &str) -> io::Result<Value> {
    #[cfg(windows)]
    {
        let queries = windows_host::volume_information(Path::new(path))?;
        let success = queries.iter().all(|query| query.status >= 0);
        let queries: Vec<_> = queries.into_iter().map(|query| json!({"class": query.name, "class_number": query.number,
            "ntstatus": format!("0x{:08x}", query.status.cast_unsigned()), "success": query.status >= 0,
            "returned_bytes": query.data.len(), "data_hex": artifact::hex(&query.data), "milliseconds": query.milliseconds})).collect();
        Ok(json!({"success": success, "path": path, "queries": queries}))
    }
    #[cfg(not(windows))]
    {
        let _path = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "volume diagnostic requires Windows",
        ))
    }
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

    /// Compares the configured-image JSON to a full-byte digest without querying any service.
    #[test]
    fn configured_image_report_keeps_exact_digest_and_json() -> io::Result<()> {
        let instant = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let root = env::temp_dir().join(format!("ext4win-digest-{}-{instant}", std::process::id()));
        fs::create_dir(&root)?;
        let path = root.join("fixture.sys");
        let operation = (|| {
            assert_eq!(
                configured_image_report("fixture-driver", path.clone())
                    .err()
                    .map(|error| error.kind()),
                Some(io::ErrorKind::NotFound)
            );
            let multi_chunk = (0_u8..=u8::MAX).cycle().take(24_583).collect::<Vec<_>>();
            for data in [b"".as_slice(), b"\x00\xffabc\r\n", multi_chunk.as_slice()] {
                fs::write(&path, data)?;
                let expected = json!({
                    "success": true,
                    "service": "fixture-driver",
                    "configured_image": path,
                    "sha256": artifact::digest(data),
                    "scope": "Configured service image on disk; loaded kernel image is unverified."
                });
                let report = configured_image_report("fixture-driver", path.clone())?;
                assert_eq!(format!("{report:#}\n"), format!("{expected:#}\n"));
            }
            Ok(())
        })();
        let cleanup = match fs::remove_file(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
        .and_then(|()| fs::remove_dir(&root));
        match (operation, cleanup) {
            (Err(error), Err(cleanup)) => Err(invalid(format!("{error}; cleanup: {cleanup}"))),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    /// A bounded extraction reports omitted matches and keeps complete thread records.
    #[test]
    fn bounded_waits_and_inputs() -> io::Result<()> {
        let report = waits(
            "header\n THREAD a\n ext4win!one\n THREAD b\n other\n THREAD c\n ext4win!two\nquit:\n",
            &["ext4win!".into()],
            1,
        )?;
        assert_eq!(report.get("matching_sections"), Some(&json!(2)));
        assert_eq!(report.get("thread_sections"), Some(&json!(3)));
        assert_eq!(report.get("truncated"), Some(&json!(true)));
        assert_eq!(
            report.get("sections"),
            Some(&json!([" THREAD a\n ext4win!one\n"]))
        );
        assert_eq!(report.get("debugger_quit_observed"), Some(&json!(true)));
        assert!(
            execute(vec![
                "stack".into(),
                "bundle".into(),
                "--limit".into(),
                "0".into()
            ])
            .is_err()
        );
        assert!(execute(vec!["volume".into()]).is_err());
        Ok(())
    }

    /// Section boundaries retain the original bytes, including a final unterminated line.
    #[test]
    fn waits_preserves_complete_multiline_matches() -> io::Result<()> {
        let content = "前文 hit\r\nTHREAD a\r\nother\r\n \tTHREAD\tb\r\nα\r\nβ\r\nTHREAD c\r\nhit";
        let report = waits(content, &["α\r\nβ".into(), "hit".into()], usize::MAX)?;
        assert_eq!(
            report,
            json!({
                "success": true,
                "thread_sections": 3,
                "matching_sections": 2,
                "truncated": false,
                "sections": [" \tTHREAD\tb\r\nα\r\nβ\r\n", "THREAD c\r\nhit"],
                "debugger_quit_observed": false,
            })
        );
        Ok(())
    }

    /// UTF-16 logging preserves byte order, CRLF, supplementary characters and section limits.
    #[test]
    fn utf16_wait_logs_preserve_bom_policy_and_section_limits() -> io::Result<()> {
        let first = " \tTHREAD\tfirst\r\n 日本語𠮷 ext4win!open\r\n";
        let content = format!(
            "Debugger session\r\n{first}THREAD second\r\n other\r\nTHREAD third\r\n 日本語𠮷 ext4win!read\r\nquit:"
        );
        let terms = ["日本語𠮷".to_owned()];
        for (encoding, big_endian, with_bom) in [
            ("utf-16", false, true),
            ("utf-16", true, true),
            ("utf-16le", false, false),
            ("utf-16le", false, true),
        ] {
            let bytes: Vec<_> = with_bom
                .then_some(0xfeff_u16)
                .into_iter()
                .chain(content.encode_utf16())
                .flat_map(|unit| {
                    if big_endian {
                        unit.to_be_bytes()
                    } else {
                        unit.to_le_bytes()
                    }
                })
                .collect();
            let decoded = decode_log(bytes, encoding)?;
            let expected = if with_bom && encoding == "utf-16le" {
                format!("\u{feff}{content}")
            } else {
                content.clone()
            };
            assert_eq!(decoded, expected);
            assert_eq!(
                waits(&decoded, &terms, 1)?,
                json!({
                    "success": true,
                    "thread_sections": 3,
                    "matching_sections": 2,
                    "truncated": true,
                    "sections": [first],
                    "debugger_quit_observed": true,
                })
            );
        }
        Ok(())
    }

    /// A debugger preamble alone is not a thread section, even if it matches.
    #[test]
    fn waits_ignores_preamble_without_threads() -> io::Result<()> {
        let report = waits("hit\nquit:\n", &["hit".into()], 1)?;
        assert_eq!(report.get("sections"), Some(&json!([])));
        assert_eq!(report.get("thread_sections"), Some(&json!(0)));
        assert_eq!(report.get("matching_sections"), Some(&json!(0)));
        assert_eq!(report.get("debugger_quit_observed"), Some(&json!(true)));
        Ok(())
    }
}
