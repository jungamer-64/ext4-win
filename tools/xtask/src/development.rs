#[cfg(windows)]
use crate::process::require_file;
use crate::{
    TaskResult,
    cargo::RepositoryCargo,
    process::{run_checked, run_checked_output},
};
use alloc::collections::BTreeSet;
#[cfg(windows)]
use std::{env, io::Write as _, process::Command};
use std::{fs, io, io::Read as _, path::Path};

/// Input limits belong to the same source compiled into the fuzz harness.
#[path = "../../../fuzz/limits.rs"]
mod fuzz_limits;
#[path = "../../../fuzz/journal_seed.rs"]
mod journal_seed;

/// Fetches locked source inputs and runs formatting, checking, tests, Clippy, and rustdoc over
/// every default workspace member without compiling the WDK crate. Source-notice verification
/// also reads the driver's dependencies.
///
/// # Errors
///
/// Returns an error when external Cargo configuration selects build behavior or a portable Cargo
/// gate cannot start or exits unsuccessfully.
pub(crate) fn verify_portable(repository_root: &Path) -> TaskResult<()> {
    let cargo = RepositoryCargo::admit(repository_root)?;
    run_checked(
        cargo.command(&["fmt", "--all", "--", "--check"]),
        "portable formatting gate",
    )?;
    run_checked(
        cargo.command(&["fetch", "--locked"]),
        "locked dependency source fetch",
    )?;
    run_checked(
        cargo.command(&["check", "--locked", "--all-targets"]),
        "portable check gate",
    )?;
    run_checked(cargo.command(&["test", "--locked"]), "portable test gate")?;
    run_checked(
        cargo.command(&["clippy", "--locked", "--all-targets"]),
        "portable Clippy gate",
    )?;
    run_checked(
        cargo.command(&["doc", "--locked", "--no-deps"]),
        "portable rustdoc gate",
    )?;
    #[cfg(windows)]
    run_checked(
        trim_schedule_command(repository_root),
        "native Windows TRIM task definition contract",
    )?;
    println!("portable development gates: PASS");
    Ok(())
}

/// Runs native host contracts that require an elevated Windows token.
/// # Errors
/// Returns unsupported hosts, missing elevation, external Cargo build configuration or native test
/// failures.
pub(crate) fn verify_windows_host(root: &Path) -> TaskResult<()> {
    #[cfg(windows)]
    {
        windows_host::require_administrator()?;
        let cargo = RepositoryCargo::admit(root)?;
        let mut trim_schedule = trim_schedule_command(root);
        trim_schedule.arg("-Registration");
        run_checked(
            trim_schedule,
            "native Windows TRIM task registration and cleanup",
        )?;
        let output = run_checked_output(
            cargo.command(&[
                "test",
                "--locked",
                "-p",
                "windows-host",
                "--lib",
                "--",
                "--ignored",
                "-Z",
                "unstable-options",
                "--format",
                "json",
            ]),
            "elevated Windows test suite",
        )?;
        io::stdout().write_all(&output.stdout)?;
        io::stderr().write_all(&output.stderr)?;
        require_elevated_test_completion(&String::from_utf8(output.stdout)?)?;
        println!("native Windows host contracts: PASS");
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _source_root = root;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native ETW validation requires elevated Windows",
        )
        .into())
    }
}

/// Checks the result of the test harness itself, since Cargo succeeds on an empty selection.
/// # Errors
/// Returns malformed output or the absence of one successful nonempty suite.
#[cfg(any(windows, test))]
fn require_elevated_test_completion(report: &str) -> TaskResult<()> {
    let mut completion = None;
    for line in report.lines() {
        let event: serde_json::Value = serde_json::from_str(line)?;
        if event.get("type").and_then(serde_json::Value::as_str) == Some("suite")
            && event.get("event").and_then(serde_json::Value::as_str) == Some("ok")
        {
            let passed = event
                .get("passed")
                .and_then(serde_json::Value::as_u64)
                .filter(|passed| *passed > 0);
            if completion.is_some() || passed.is_none() {
                return Err(io::Error::other("invalid elevated Windows suite completion").into());
            }
            completion = passed;
        }
    }
    completion
        .map(|_| ())
        .ok_or_else(|| io::Error::other("elevated Windows suite completion is missing").into())
}

/// Invokes the current Task Scheduler contract harness without loading a filesystem driver.
#[cfg(windows)]
fn trim_schedule_command(root: &Path) -> Command {
    let mut command = Command::new("powershell.exe");
    command
        .args(["-NoProfile", "-NonInteractive", "-File"])
        .arg(root.join("tools/ext4ctl/trim-schedule.tests.ps1"));
    command
}

/// Checks, tests, lints, and documents the Windows kernel driver crate.
///
/// # Errors
///
/// Returns an error when external Cargo configuration selects build behavior or any driver gate
/// cannot start or exits unsuccessfully.
pub(crate) fn verify_driver(repository_root: &Path) -> TaskResult<()> {
    let cargo = RepositoryCargo::admit(repository_root)?;
    #[cfg(windows)]
    {
        verify_native_oracles(repository_root)?;
    }
    run_checked(
        cargo.command(&["check", "-p", "ext4win", "--locked"]),
        "driver check gate",
    )?;
    run_checked(
        cargo.command(&["test", "-p", "ext4win", "--locked"]),
        "driver unit-test gate",
    )?;
    run_checked(
        cargo.command(&["clippy", "-p", "ext4win", "--all-targets", "--locked"]),
        "driver Clippy gate",
    )?;
    run_checked(
        cargo.command(&["doc", "-p", "ext4win", "--no-deps", "--locked"]),
        "driver rustdoc gate",
    )?;
    println!("driver development gates: PASS");
    Ok(())
}

/// Repository directory holding native driver sources and their host-executable oracles.
#[cfg(any(windows, test))]
const NATIVE_DIRECTORY: &str = "crates/ext4-driver/native";

/// File-name suffix that marks a native source as a host-executable oracle.
#[cfg(any(windows, test))]
const NATIVE_ORACLE_SUFFIX: &str = ".tests.c";

/// Contract established by each native oracle, keyed by its source below [`NATIVE_DIRECTORY`].
#[cfg(any(windows, test))]
const NATIVE_ORACLES: &[(&str, &str)] = &[
    (
        "cache_close.tests.c",
        "native cache flush mapping retention and residency observation contract",
    ),
    (
        "cache_initialization.tests.c",
        "native pending size projection before Cache Manager entry and post-entry status",
    ),
    (
        "cluster_control_capture.tests.c",
        "native cluster-control WOW64 ABI and requestor handle-reference ownership contract",
    ),
    (
        "device_object_flags.tests.c",
        "native atomic device flag observation without lifecycle mutation",
    ),
    (
        "directory_notification.tests.c",
        "native directory notification allocation exception contract",
    ),
    (
        "discovery_io.tests.c",
        "native bounded discovery completion and cancellation ownership contract",
    ),
    (
        "disk_accounting.tests.c",
        "issued physical bytes and original-requestor direct I/O accounting",
    ),
    (
        "fast_io_append.tests.c",
        "native cached append claim, size publication order and refusal contract",
    ),
    (
        "fast_io_lock.tests.c",
        "native Fast I/O lock oplock admission and resource ownership contract",
    ),
    (
        "fast_io_query.tests.c",
        "native Fast I/O query resource release before requestor publication",
    ),
    (
        "fast_io_transfer.tests.c",
        "native Fast I/O transfer admission contract",
    ),
    (
        "file_lock_completion.tests.c",
        "native FsRtl file-lock completion delegation contract",
    ),
    (
        "fs_filter_callbacks.tests.c",
        "native filesystem callback completion-context contract",
    ),
    (
        "input_validation.tests.c",
        "native EA and reparse validation delegation and failure propagation",
    ),
    (
        "io_manager_input.tests.c",
        "native captured-input bounds, descriptor validity, and SEH ownership contract",
    ),
    (
        "io_priority.tests.c",
        "original-requestor I/O priority resolution without an uninitialized create file",
    ),
    (
        "mount_manager.tests.c",
        "native Mount Manager request framing and uninterpreted reply contract",
    ),
    (
        "notification_access.tests.c",
        "native requestor subject locking and traversal authorization contract",
    ),
    (
        "open_query.tests.c",
        "native attribute query by name on a private IRP without original create side effects",
    ),
    (
        "oplock_control.tests.c",
        "native shared oplock byte-lock observation and exclusive open-count contract",
    ),
    (
        "paging_file.tests.c",
        "native fixed paging map, allocation-free original IRP delegation, and kernel mapping ownership contract",
    ),
    (
        "requestor_access.tests.c",
        "native requestor-memory fault containment and status contract",
    ),
    (
        "requestor_subject.tests.c",
        "native requestor token retention and cancellation contract",
    ),
    (
        "storage_submission.tests.c",
        "native lower call rundown, media publication and critical region balance",
    ),
    (
        "stream_metadata.tests.c",
        "native conditional header publication and pending Cc size projection contract",
    ),
    (
        "tunnel_cache.tests.c",
        "native tunnel lifetime, counted-name, opaque creation-time and miss contracts",
    ),
    (
        "volume_event.tests.c",
        "native mount event failure and temporary stream ownership contract",
    ),
    (
        "volume_publication.tests.c",
        "native PnP volume interface publication and ownership contract",
    ),
    (
        "volume_verify.tests.c",
        "native verify delegation, exact status and isolated atomic flag acknowledgment",
    ),
];

/// Returns every declared native oracle after requiring the declarations to name exactly the
/// oracle sources present in the repository, so a new oracle cannot be silently omitted.
///
/// # Errors
///
/// Returns directory-read failures, a duplicate declaration, or the oracle sources that are
/// undeclared or declared without a file.
#[cfg(any(windows, test))]
fn native_oracles(root: &Path) -> TaskResult<&'static [(&'static str, &'static str)]> {
    let mut present = BTreeSet::new();
    for entry in fs::read_dir(root.join(NATIVE_DIRECTORY))? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && name.ends_with(NATIVE_ORACLE_SUFFIX)
            && entry.file_type()?.is_file()
        {
            present.insert(name.to_owned());
        }
    }
    let mut declared = BTreeSet::new();
    for (source, _contract) in NATIVE_ORACLES {
        if !declared.insert((*source).to_owned()) {
            return Err(io::Error::other(format!("native oracle declared twice: {source}")).into());
        }
    }
    if present != declared {
        return Err(io::Error::other(format!(
            "native oracle declarations differ from sources; undeclared={:?} missing={:?}",
            present.difference(&declared).collect::<Vec<_>>(),
            declared.difference(&present).collect::<Vec<_>>()
        ))
        .into());
    }
    Ok(NATIVE_ORACLES)
}

/// Compiles and executes every native oracle against SDK imports, without WDK or CRT
/// initialization, so real SEH and the repository-owned native contracts run on the host.
///
/// # Errors
///
/// Returns declaration mismatches, compiler or execution failures, or mandatory task-directory
/// cleanup failures.
#[cfg(windows)]
fn verify_native_oracles(root: &Path) -> TaskResult<()> {
    for (source, contract) in native_oracles(root)? {
        let task = source
            .strip_suffix(NATIVE_ORACLE_SUFFIX)
            .ok_or_else(|| io::Error::other(format!("native oracle lacks its suffix: {source}")))?;
        let directory = crate::process::create_task_directory(root, task)?;
        let executable = directory.join("native-oracle.exe");
        let operation = (|| {
            let mut compiler = Command::new("clang.exe");
            compiler
                .args([
                    "--target=x86_64-pc-windows-msvc",
                    "-std=c11",
                    "-fasync-exceptions",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-nostdlib",
                    "-fuse-ld=lld",
                    "-Xlinker",
                    "/entry:main",
                    "-Xlinker",
                    "/subsystem:console",
                ])
                .arg(root.join(NATIVE_DIRECTORY).join(source))
                .args(["-lkernel32", "-lntdllp"])
                .arg("-o")
                .arg(&executable);
            run_checked(compiler, &format!("{source} native oracle compilation"))?;
            run_checked(Command::new(&executable), contract)
        })();
        let cleanup = crate::process::remove_task_directory(root, &directory, task);
        crate::process::combine_verification_and_cleanup(operation, cleanup)?;
    }
    Ok(())
}

/// Replays every declared fuzz target against independently generated image seeds.
///
/// The target list comes from `cargo fuzz list`; adding a target therefore cannot silently omit
/// it from the deterministic pull-request gate. The separately pinned cargo-fuzz version remains
/// a build-tool input rather than a duplicated workflow constant.
///
/// # Errors
///
/// Returns an error when the version pin is malformed, the installed cargo-fuzz version differs,
/// target discovery fails, a target name is unsafe as one corpus path component, a corpus is
/// missing, contains an input outside the shared byte policy, or a replay exits unsuccessfully.
pub(crate) fn verify_fuzz_replay(repository_root: &Path) -> TaskResult<()> {
    run_fuzz(repository_root, FuzzMode::Replay)
}

/// Runs every discovered target for one bounded mutation campaign.
/// # Errors
/// Returns dependency, target discovery, seed construction or fuzz execution failures.
pub(crate) fn fuzz_campaign(repository_root: &Path) -> TaskResult<()> {
    run_fuzz(repository_root, FuzzMode::Campaign)
}

/// Distinct stopping policies for deterministic replay and coverage-guided mutation.
#[derive(Clone, Copy)]
enum FuzzMode {
    /// Execute every initial corpus entry without a mutation campaign.
    Replay,
    /// Mutate each target's seeded corpus for five minutes.
    Campaign,
}

/// Checks the locked dependency graph before cargo-fuzz can invoke an unlocked child Cargo.
/// # Errors
/// Returns external Cargo build configuration, an inconsistent lockfile, an unavailable dependency
/// source or a rejected seed/test result.
fn run_fuzz(repository_root: &Path, mode: FuzzMode) -> TaskResult<()> {
    let cargo = RepositoryCargo::admit(repository_root)?;
    let mut format = cargo.command(&["fmt", "--manifest-path"]);
    format
        .arg(repository_root.join("fuzz/Cargo.toml"))
        .args(["--", "--check"]);
    run_checked(format, "fuzz formatting gate")?;
    let mut fetch = cargo.command(&["fetch", "--locked", "--manifest-path"]);
    fetch.arg(repository_root.join("fuzz/Cargo.toml"));
    run_checked(fetch, "locked fuzz dependency source fetch")?;
    let mut tests = cargo.command(&["test", "--locked", "--lib", "--manifest-path"]);
    tests.arg(repository_root.join("fuzz/Cargo.toml"));
    run_checked(tests, "independent fuzz seed acceptance")?;
    let required_version = required_cargo_fuzz_version(repository_root)?;
    let version_command = cargo.command(&["fuzz", "--version"]);
    let version_output = run_checked_output(version_command, "cargo-fuzz version query")?;
    let installed_version = String::from_utf8(version_output.stdout)?;
    require_cargo_fuzz_version(&installed_version, &required_version)?;

    let list_command = cargo.command(&["fuzz", "list"]);
    let list_output = run_checked_output(list_command, "fuzz target discovery")?;
    let targets = parse_fuzz_targets(&String::from_utf8(list_output.stdout)?)?;
    #[cfg(windows)]
    let windows_runtime = WindowsFuzzRuntime::discover()?;
    // Corpus discoveries and crash inputs are evidence retained for CI artifact collection.
    let corpus_root = crate::process::create_task_directory(repository_root, "fuzz-corpus")?;
    for target in targets {
        let corpus = corpus_root.join(&target);
        prepare_fuzz_corpus(repository_root, &target, &corpus)?;

        let mut command = cargo.command(&["fuzz", "run"]);
        command
            .env("CARGO_NET_OFFLINE", "true")
            .arg(&target)
            .arg(&corpus)
            .arg("--")
            .arg(format!("-max_len={}", fuzz_limits::MAX_INPUT_BYTES));
        match mode {
            FuzzMode::Replay => command.arg("-runs=1"),
            FuzzMode::Campaign => command.arg("-max_total_time=300"),
        };
        #[cfg(windows)]
        windows_runtime.apply(&mut command);
        run_checked(command, &format!("{target} seeded fuzz execution"))?;
    }
    println!(
        "seeded fuzz execution: PASS; corpus={}",
        corpus_root.display()
    );
    Ok(())
}

/// Copies the tracked inputs and assembles the external-journal pair for its target.
/// # Errors
/// Returns missing inputs, an unknown encoding, empty or oversized seeds, conflicting seed names
/// or file I/O failures.
fn prepare_fuzz_corpus(root: &Path, target: &str, destination: &Path) -> TaskResult<()> {
    let tracked = root.join("fuzz/corpus").join(target);
    fs::create_dir(destination)?;
    let limit = u64::try_from(fuzz_limits::MAX_INPUT_BYTES.saturating_add(1))?;
    let mut has_tracked_seed = false;
    for entry in fs::read_dir(tracked)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            let path = entry.path();
            let mut bytes = Vec::new();
            fs::File::open(&path)?.take(limit).read_to_end(&mut bytes)?;
            require_fuzz_seed_length(bytes.len()).map_err(|error| {
                io::Error::new(error.kind(), format!("{}: {error}", path.display()))
            })?;
            fs::write(destination.join(entry.file_name()), &bytes)?;
            has_tracked_seed = true;
        }
    }
    if !has_tracked_seed {
        return Err(io::Error::other(format!("tracked fuzz corpus is empty: {target}")).into());
    }
    match target {
        "mount_image" => {}
        "journal_recovery" => {
            let fixtures = root.join("tools/xtask/fixtures/journal");
            let filesystem = fs::read(fixtures.join("external-4k-v3-64.filesystem.img"))?;
            let journal = fs::read(fixtures.join("external-4k-v3-64.journal.img"))?;
            let length = filesystem
                .len()
                .checked_add(journal.len())
                .and_then(|length| length.checked_add(4))
                .ok_or_else(|| io::Error::other("fuzz seed length overflow"))?;
            require_fuzz_seed_length(length)?;
            let seed = fs::File::create_new(destination.join("external-journal-image"))?;
            journal_seed::write_pair(seed, &filesystem, &journal)?;
        }
        _ => {
            return Err(
                io::Error::other(format!("no independent seed encoding for {target}")).into(),
            );
        }
    }
    Ok(())
}

/// Rejects a seed which the harness would discard before observing storage.
/// # Errors
/// Returns an error when a seed is empty or exceeds the shared encoded-input budget.
fn require_fuzz_seed_length(length: usize) -> io::Result<()> {
    if length == 0 || length > fuzz_limits::MAX_INPUT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "fuzz seed length must be in 1..={} bytes",
                fuzz_limits::MAX_INPUT_BYTES
            ),
        ));
    }
    Ok(())
}

/// MSVC AddressSanitizer runtime that sanitizer-enabled fuzz binaries load.
///
/// rustc links MSVC targets with `/INFERASANLIBS`, so the import libraries and `stl_asan.lib`
/// come from the MSVC toolset selected for linking. The loader must resolve the DLL from that
/// same toolset; another ASan runtime, such as LLVM compiler-rt, lacks exports the MSVC import
/// libraries require and fails with `STATUS_ENTRYPOINT_NOT_FOUND`.
#[cfg(windows)]
struct WindowsFuzzRuntime {
    /// Child executable search path whose first entry holds the toolset's ASan DLL.
    executable_path: std::ffi::OsString,
}

#[cfg(windows)]
impl WindowsFuzzRuntime {
    /// Resolves the ASan runtime of the MSVC toolset that links the fuzz targets.
    ///
    /// # Errors
    ///
    /// Returns an error when no MSVC toolset can be identified, its AddressSanitizer component is
    /// absent, or the child search path cannot be constructed.
    fn discover() -> TaskResult<Self> {
        let toolset = msvc_toolset_directory()?;
        require_file(
            &toolset.join("lib").join("x64").join("stl_asan.lib"),
            "MSVC AddressSanitizer STL library",
        )?;
        let runtime_directory = toolset.join("bin").join("Hostx64").join("x64");
        require_file(
            &runtime_directory.join("clang_rt.asan_dynamic-x86_64.dll"),
            "MSVC AddressSanitizer loader runtime",
        )?;
        Ok(Self {
            executable_path: prepend_environment_path("PATH", &runtime_directory)?,
        })
    }

    /// Applies the discovered runtime only to the fuzz child process and its descendants.
    fn apply(&self, command: &mut Command) {
        command.env("PATH", &self.executable_path);
    }
}

/// Identifies the MSVC toolset that Rust's MSVC linker discovery selects.
///
/// A Visual Studio developer environment names its toolset in `VCToolsInstallDir`, and the
/// linker then comes from that environment. Otherwise the linker uses the newest installation
/// with the x64 C++ tools and that installation's default toolset version.
///
/// # Errors
///
/// Returns an error when the installer query fails, reports no installation, or the default
/// toolset version cannot be read.
#[cfg(windows)]
fn msvc_toolset_directory() -> TaskResult<std::path::PathBuf> {
    if let Some(directory) = env::var_os("VCToolsInstallDir") {
        return Ok(directory.into());
    }
    let program_files = env::var_os("ProgramFiles(x86)").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "ProgramFiles(x86) is unavailable while locating the Visual Studio installer",
        )
    })?;
    let mut query = Command::new(
        Path::new(&program_files)
            .join("Microsoft Visual Studio")
            .join("Installer")
            .join("vswhere.exe"),
    );
    query.args([
        "-latest",
        "-products",
        "*",
        "-requires",
        "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
        "-property",
        "installationPath",
    ]);
    let output = run_checked_output(query, "Visual Studio C++ toolset query")?;
    let report = String::from_utf8(output.stdout)?;
    let installation = Path::new(report.trim());
    if installation.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no Visual Studio installation provides the x64 C++ toolset",
        )
        .into());
    }
    let version = fs::read_to_string(
        installation
            .join("VC")
            .join("Auxiliary")
            .join("Build")
            .join("Microsoft.VCToolsVersion.default.txt"),
    )?;
    Ok(installation
        .join("VC")
        .join("Tools")
        .join("MSVC")
        .join(version.trim()))
}

/// Prepends one exact directory to a child process search path without mutating global state.
///
/// # Errors
///
/// Returns an error when the existing path contains a value that cannot be joined safely.
#[cfg(windows)]
fn prepend_environment_path(variable: &str, directory: &Path) -> TaskResult<std::ffi::OsString> {
    let mut paths = vec![directory.to_path_buf()];
    if let Some(existing) = env::var_os(variable) {
        paths.extend(env::split_paths(&existing));
    }
    Ok(env::join_paths(paths)?)
}

/// Reads and validates the repository-owned cargo-fuzz version pin.
///
/// # Errors
///
/// Returns an error when the pin cannot be read or is not one ASCII semantic-version token.
fn required_cargo_fuzz_version(repository_root: &Path) -> TaskResult<String> {
    let path = repository_root.join("fuzz").join("cargo-fuzz.version");
    let contents = fs::read_to_string(path)?;
    let version = contents.trim();
    if version.is_empty()
        || !version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'))
    {
        return Err(
            io::Error::other("cargo-fuzz version pin is not one ASCII version token").into(),
        );
    }
    Ok(version.to_owned())
}

/// Requires the installed cargo-fuzz report to match the repository pin exactly.
///
/// # Errors
///
/// Returns an error for a different version or any noncanonical version output.
fn require_cargo_fuzz_version(report: &str, required: &str) -> TaskResult<()> {
    let expected = format!("cargo-fuzz {required}");
    if report.trim() == expected {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "cargo-fuzz version mismatch: required={required} installed={}",
            report.trim()
        ))
        .into())
    }
}

/// Parses the canonical cargo-fuzz target list into unique path-safe target names.
///
/// # Errors
///
/// Returns an error when no target exists, a name is duplicated, or a name cannot be used as one
/// corpus-directory component.
fn parse_fuzz_targets(report: &str) -> TaskResult<Vec<String>> {
    let mut targets = BTreeSet::new();
    for line in report.lines() {
        let target = line.trim();
        if target.is_empty() {
            continue;
        }
        if !target
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(io::Error::other(format!(
                "fuzz target is not one safe path component: {target}"
            ))
            .into());
        }
        if !targets.insert(target.to_owned()) {
            return Err(io::Error::other(format!("duplicate fuzz target: {target}")).into());
        }
    }
    if targets.is_empty() {
        return Err(io::Error::other("cargo fuzz list returned no targets").into());
    }
    Ok(targets.into_iter().collect())
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::{
        TaskResult, fs, fuzz_limits, io, native_oracles, parse_fuzz_targets, prepare_fuzz_corpus,
        require_cargo_fuzz_version, require_fuzz_seed_length,
    };

    /// Every native oracle source in the repository has exactly one declared contract.
    /// # Errors
    /// Returns repository read failures or the undeclared and missing oracle sources.
    #[test]
    fn native_oracles_are_declared() -> TaskResult<()> {
        native_oracles(&crate::process::repository_root()?).map(|_oracles| ())
    }

    #[test]
    fn elevated_test_gate_requires_observed_tests() {
        use super::require_elevated_test_completion;

        let empty = r#"{"type":"suite","event":"ok","passed":0}"#;
        let nonempty = r#"{"type":"suite","event":"ok","passed":5}"#;
        assert!(require_elevated_test_completion(empty).is_err());
        assert!(require_elevated_test_completion("").is_err());
        assert!(require_elevated_test_completion(nonempty).is_ok());
        assert!(require_elevated_test_completion(&format!("{nonempty}\n{nonempty}")).is_err());
    }

    /// Corpus admission and harness rejection use the same encoded-input byte limit.
    #[test]
    fn fuzz_seed_length_uses_the_harness_budget() {
        assert!(require_fuzz_seed_length(0).is_err());
        assert!(require_fuzz_seed_length(fuzz_limits::MAX_INPUT_BYTES).is_ok());
        assert!(require_fuzz_seed_length(fuzz_limits::MAX_INPUT_BYTES.saturating_add(1)).is_err());
    }

    /// Replay staging validates every tracked file before libFuzzer applies its own input limit.
    /// # Errors
    /// Returns fixture I/O failures or a mismatch between the input and its staged outcome.
    #[test]
    fn tracked_corpus_rejects_empty_and_oversized_inputs() -> TaskResult<()> {
        let root = crate::process::repository_root()?;
        let task = "fuzz-corpus-admission";
        let directory = crate::process::create_task_directory(&root, task)?;
        let operation = (|| -> TaskResult<()> {
            let tracked = directory.join("fuzz/corpus/mount_image");
            fs::create_dir_all(&tracked)?;
            fs::write(tracked.join("valid"), b"fixture")?;
            let candidate = tracked.join("candidate");
            let oversized = u64::try_from(fuzz_limits::MAX_INPUT_BYTES.saturating_add(1))?;
            for length in [0, oversized] {
                fs::File::create(&candidate)?.set_len(length)?;
                let result = prepare_fuzz_corpus(
                    &directory,
                    "mount_image",
                    &directory.join(length.to_string()),
                );
                match result {
                    Err(error)
                        if error
                            .downcast_ref::<io::Error>()
                            .is_some_and(|error| error.kind() == io::ErrorKind::InvalidData) => {}
                    Err(error) => return Err(error),
                    Ok(()) => {
                        return Err(io::Error::other(format!(
                            "tracked seed with {length} bytes was admitted"
                        ))
                        .into());
                    }
                }
            }
            fs::write(&candidate, b"full contents")?;
            let staged = directory.join("accepted");
            prepare_fuzz_corpus(&directory, "mount_image", &staged)?;
            if fs::read(staged.join("candidate"))? != b"full contents" {
                return Err(io::Error::other("staged seed differs from the tracked bytes").into());
            }
            Ok(())
        })();
        let cleanup = crate::process::remove_task_directory(&root, &directory, task);
        crate::process::combine_verification_and_cleanup(operation, cleanup)
    }

    /// Version reports match only the exact pinned cargo-fuzz executable identity.
    #[test]
    fn cargo_fuzz_version_requires_exact_identity() {
        assert!(require_cargo_fuzz_version("cargo-fuzz 0.13.2\n", "0.13.2").is_ok());
        assert!(require_cargo_fuzz_version("cargo-fuzz 0.13.3", "0.13.2").is_err());
        assert!(require_cargo_fuzz_version("cargo fuzz 0.13.2", "0.13.2").is_err());
    }

    /// Target discovery is deterministic and rejects names that could escape a corpus directory.
    #[test]
    fn fuzz_targets_are_unique_safe_path_components() {
        assert_eq!(
            parse_fuzz_targets("mount_image\njournal_recovery\n").ok(),
            Some(vec![
                "journal_recovery".to_owned(),
                "mount_image".to_owned()
            ])
        );
        assert!(parse_fuzz_targets("mount_image\nmount_image\n").is_err());
        assert!(parse_fuzz_targets("../mount_image\n").is_err());
        assert!(parse_fuzz_targets("\n").is_err());
    }
}
