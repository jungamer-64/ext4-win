#[cfg(windows)]
use crate::process::require_file;
use crate::{
    TaskResult,
    process::{cargo_command, run_checked, run_checked_output},
};
use alloc::collections::BTreeSet;
#[cfg(windows)]
use std::{env, process::Command};
use std::{
    fs, io,
    io::{Read as _, Write as _},
    path::Path,
};

/// Input limits belong to the same source compiled into the fuzz harness.
#[path = "../../../fuzz/limits.rs"]
mod fuzz_limits;

/// Fetches locked source inputs and runs formatting, checking, tests, and Clippy without
/// compiling the WDK crate. Source-notice verification also reads the driver's dependencies.
///
/// # Errors
///
/// Returns an error when a portable Cargo gate cannot start or exits unsuccessfully.
pub(crate) fn verify_portable(repository_root: &Path) -> TaskResult<()> {
    run_checked(
        cargo_command(repository_root, &["fmt", "--all", "--", "--check"]),
        "portable formatting gate",
    )?;
    run_checked(
        cargo_command(repository_root, &["fetch", "--locked"]),
        "locked dependency source fetch",
    )?;
    run_checked(
        cargo_command(repository_root, &["check", "--locked", "--all-targets"]),
        "portable check gate",
    )?;
    run_checked(
        cargo_command(repository_root, &["test", "--locked"]),
        "portable test gate",
    )?;
    run_checked(
        cargo_command(repository_root, &["clippy", "--locked", "--all-targets"]),
        "portable Clippy gate",
    )?;
    run_checked(
        cargo_command(
            repository_root,
            &[
                "doc",
                "--locked",
                "-p",
                "windows-host",
                "-p",
                "ext4-shared",
                "--no-deps",
            ],
        ),
        "shared ownership and host boundary rustdoc gate",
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
/// Returns unsupported hosts, missing elevation or native test failures.
pub(crate) fn verify_windows_host(root: &Path) -> TaskResult<()> {
    #[cfg(windows)]
    {
        windows_host::require_administrator()?;
        let mut trim_schedule = trim_schedule_command(root);
        trim_schedule.arg("-Registration");
        run_checked(
            trim_schedule,
            "native Windows TRIM task registration and cleanup",
        )?;
        let output = run_checked_output(
            cargo_command(
                root,
                &[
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
                ],
            ),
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
/// Returns an error when any driver Cargo gate cannot start or exits unsuccessfully.
pub(crate) fn verify_driver(repository_root: &Path) -> TaskResult<()> {
    #[cfg(windows)]
    {
        verify_native_synchronization(repository_root)?;
        verify_cache_manager(repository_root)?;
    }
    run_checked(
        cargo_command(repository_root, &["check", "-p", "ext4win", "--locked"]),
        "driver check gate",
    )?;
    run_checked(
        cargo_command(repository_root, &["test", "-p", "ext4win", "--locked"]),
        "driver unit-test gate",
    )?;
    run_checked(
        cargo_command(
            repository_root,
            &["clippy", "-p", "ext4win", "--all-targets", "--locked"],
        ),
        "driver Clippy gate",
    )?;
    run_checked(
        cargo_command(
            repository_root,
            &["doc", "-p", "ext4win", "--no-deps", "--locked"],
        ),
        "driver rustdoc gate",
    )?;
    println!("driver development gates: PASS");
    Ok(())
}

/// Executes native input, APC, and filesystem callback oracles without WDK imports.
/// # Errors
/// Returns compiler, execution or mandatory generated-directory cleanup failures.
#[cfg(windows)]
fn verify_native_synchronization(root: &Path) -> TaskResult<()> {
    for (name, source, contract) in [
        (
            "device-object-flags",
            "device_object_flags.tests.c",
            "native atomic device flag observation without lifecycle mutation",
        ),
        (
            "disk-accounting",
            "disk_accounting.tests.c",
            "issued physical bytes and original-requestor direct I/O accounting",
        ),
        (
            "input-validation",
            "input_validation.tests.c",
            "native EA and reparse validation delegation and failure propagation",
        ),
        (
            "configuration-persistence",
            "configuration_persistence.tests.c",
            "native configuration persistence failure contract",
        ),
        (
            "requestor-subject",
            "requestor_subject.tests.c",
            "native requestor token retention and cancellation contract",
        ),
        (
            "io-manager-input",
            "io_manager_input.tests.c",
            "native captured-input bounds, descriptor validity, and SEH ownership contract",
        ),
        (
            "cluster-control-capture",
            "cluster_control_capture.tests.c",
            "native cluster-control WOW64 ABI and requestor handle-reference ownership contract",
        ),
        (
            "discovery-io",
            "discovery_io.tests.c",
            "native bounded discovery completion and cancellation ownership contract",
        ),
        (
            "volume-publication",
            "volume_publication.tests.c",
            "native PnP volume interface publication and ownership contract",
        ),
        (
            "volume-event",
            "volume_event.tests.c",
            "native mount event failure and temporary stream ownership contract",
        ),
        (
            "volume-verify",
            "volume_verify.tests.c",
            "native verify delegation, exact status and isolated atomic flag acknowledgment",
        ),
        (
            "tunnel-cache",
            "tunnel_cache.tests.c",
            "native tunnel lifetime, counted-name, opaque creation-time and miss contracts",
        ),
        (
            "requestor-access",
            "requestor_access.tests.c",
            "native requestor-memory fault containment and status contract",
        ),
        (
            "fast-io-transfer",
            "fast_io_transfer.tests.c",
            "native Fast I/O transfer admission contract",
        ),
        (
            "fast-io-query",
            "fast_io_query.tests.c",
            "native Fast I/O query resource release before requestor publication",
        ),
        (
            "fast-io-lock",
            "fast_io_lock.tests.c",
            "native Fast I/O lock oplock admission and resource ownership contract",
        ),
        (
            "file-lock-completion",
            "file_lock_completion.tests.c",
            "native FsRtl file-lock completion delegation contract",
        ),
        (
            "oplock-control",
            "oplock_control.tests.c",
            "native shared oplock byte-lock observation and exclusive open-count contract",
        ),
        (
            "paging-file",
            "paging_file.tests.c",
            "native fixed paging map, allocation-free original IRP delegation, and kernel mapping ownership contract",
        ),
        (
            "fs-filter-callbacks",
            "fs_filter_callbacks.tests.c",
            "native filesystem callback completion-context contract",
        ),
        (
            "directory-notification",
            "directory_notification.tests.c",
            "native directory notification allocation exception contract",
        ),
        (
            "notification-access",
            "notification_access.tests.c",
            "native requestor subject locking and traversal authorization contract",
        ),
    ] {
        let directory = crate::process::create_task_directory(root, name)?;
        let executable = directory.join("synchronization-tests.exe");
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
                .arg(root.join("crates/ext4-driver/native").join(source))
                // SDK imports exercise real SEH without CRT initialization.
                .args(["-lkernel32", "-lntdllp"])
                .arg("-o")
                .arg(&executable);
            run_checked(compiler, "native synchronization oracle compilation")?;
            run_checked(Command::new(&executable), contract)
        })();
        let cleanup = crate::process::remove_task_directory(root, &directory, name);
        crate::process::combine_verification_and_cleanup(operation, cleanup)?;
    }
    Ok(())
}

/// Executes production Cc ownership, metadata progress and post-commit failure oracles.
/// # Errors
///
/// Returns compiler, execution, or task-directory cleanup failures.
#[cfg(windows)]
fn verify_cache_manager(root: &Path) -> TaskResult<()> {
    for (name, source, contract) in [
        (
            "cache-close",
            "cache_close.tests.c",
            "native cache flush mapping retention and residency observation contract",
        ),
        (
            "cache-initialization",
            "cache_initialization.tests.c",
            "native pending size projection before Cache Manager entry and post-entry status",
        ),
        (
            "stream-metadata",
            "stream_metadata.tests.c",
            "native conditional header publication and pending Cc size projection contract",
        ),
    ] {
        let directory = crate::process::create_task_directory(root, name)?;
        let executable = directory.join("cache-tests.exe");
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
                .arg(root.join("crates/ext4-driver/native").join(source))
                // SDK imports keep the oracle free of CRT initialization while exercising real SEH.
                .args(["-lkernel32", "-lntdllp"])
                .arg("-o")
                .arg(&executable);
            run_checked(compiler, "Cache Manager oracle compilation")?;
            run_checked(Command::new(&executable), contract)
        })();
        let cleanup = crate::process::remove_task_directory(root, &directory, name);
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
/// Returns an inconsistent lockfile, unavailable dependency source or rejected seed/test result.
fn run_fuzz(repository_root: &Path, mode: FuzzMode) -> TaskResult<()> {
    let mut format = cargo_command(repository_root, &["fmt", "--manifest-path"]);
    format
        .arg(repository_root.join("fuzz/Cargo.toml"))
        .args(["--", "--check"]);
    run_checked(format, "fuzz formatting gate")?;
    let mut fetch = cargo_command(repository_root, &["fetch", "--locked", "--manifest-path"]);
    fetch.arg(repository_root.join("fuzz/Cargo.toml"));
    run_checked(fetch, "locked fuzz dependency source fetch")?;
    let mut tests = cargo_command(
        repository_root,
        &["test", "--locked", "--lib", "--manifest-path"],
    );
    tests.arg(repository_root.join("fuzz/Cargo.toml"));
    run_checked(tests, "independent fuzz seed acceptance")?;
    let required_version = required_cargo_fuzz_version(repository_root)?;
    let version_command = cargo_command(repository_root, &["fuzz", "--version"]);
    let version_output = run_checked_output(version_command, "cargo-fuzz version query")?;
    let installed_version = String::from_utf8(version_output.stdout)?;
    require_cargo_fuzz_version(&installed_version, &required_version)?;

    let list_command = cargo_command(repository_root, &["fuzz", "list"]);
    let list_output = run_checked_output(list_command, "fuzz target discovery")?;
    let targets = parse_fuzz_targets(&String::from_utf8(list_output.stdout)?)?;
    #[cfg(windows)]
    let windows_runtime = WindowsFuzzRuntime::discover(repository_root)?;
    // Corpus discoveries and crash inputs are evidence retained for CI artifact collection.
    let corpus_root = crate::process::create_task_directory(repository_root, "fuzz-corpus")?;
    for target in targets {
        let corpus = corpus_root.join(&target);
        prepare_fuzz_corpus(repository_root, &target, &corpus)?;

        let mut command = cargo_command(repository_root, &["fuzz", "run"]);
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
            let mut seed = fs::File::create_new(destination.join("external-journal-image"))?;
            seed.write_all(&u32::try_from(filesystem.len())?.to_le_bytes())?;
            seed.write_all(&filesystem)?;
            seed.write_all(&journal)?;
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

/// Host paths needed by the MSVC linker and loader for sanitizer-enabled fuzz binaries.
#[cfg(windows)]
struct WindowsFuzzRuntime {
    /// Complete MSVC linker search path containing compiler-rt.
    library_path: std::ffi::OsString,
    /// Complete executable search path containing the sanitizer runtime DLL.
    executable_path: std::ffi::OsString,
}

#[cfg(windows)]
impl WindowsFuzzRuntime {
    /// Resolves compiler-rt from the active Clang installation instead of encoding its versioned
    /// installation path in repository configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when Clang cannot report a usable resource directory, the required
    /// compiler-rt artifacts are absent, or a child search path cannot be constructed.
    fn discover(repository_root: &Path) -> TaskResult<Self> {
        let mut command = Command::new("clang");
        command
            .current_dir(repository_root)
            .arg("--print-resource-dir");
        let output = run_checked_output(command, "Clang resource-directory query")?;
        let report = String::from_utf8(output.stdout)?;
        let resource_directory = report.trim();
        if resource_directory.is_empty() {
            return Err(io::Error::other("Clang returned an empty resource directory").into());
        }

        let runtime_directory = Path::new(resource_directory).join("lib").join("windows");
        require_file(
            &runtime_directory.join("clang_rt.asan_dynamic_runtime_thunk-x86_64.lib"),
            "MSVC AddressSanitizer linker runtime",
        )?;
        require_file(
            &runtime_directory.join("clang_rt.asan_dynamic-x86_64.dll"),
            "MSVC AddressSanitizer loader runtime",
        )?;

        Ok(Self {
            library_path: prepend_environment_path("LIB", &runtime_directory)?,
            executable_path: prepend_environment_path("PATH", &runtime_directory)?,
        })
    }

    /// Applies the discovered runtime only to the fuzz child process and its descendants.
    fn apply(&self, command: &mut Command) {
        command
            .env("LIB", &self.library_path)
            .env("PATH", &self.executable_path);
    }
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
        TaskResult, fs, fuzz_limits, io, parse_fuzz_targets, prepare_fuzz_corpus,
        require_cargo_fuzz_version, require_fuzz_seed_length,
    };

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
