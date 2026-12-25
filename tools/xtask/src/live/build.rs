//! Compare the NTFS checkout with its verified copies on ext4, reached through
//! ext4win and through the WSL file share of a Linux mount.
//! Redirect Cargo's target triple to ext4 so host tools (build scripts and proc
//! macros) execute from NTFS in every Windows run. New ext4win files have mode 0644.
//!
//! The driver needs Windows build tools, so a second product with the same Linux target
//! everywhere extends the comparison to Cargo running inside Linux.
use super::{
    LiveState, LiveWorkload, VerifierObservation, VerifierPlan, activate_driver,
    attach_wsl_partition, attachment, check_live_driver_host, cleanup_bound_driver,
    cleanup_live_vhdx_session, configure_identity, dismount_filesystem, finish_wsl, linux_path,
    mount_namespace, observe_verifier, prepare_bound_session, remove_namespace,
    require_clean_superblock, require_drive_letter, scope, wait_removed, wsl, wsl_words,
};
use crate::{
    TaskResult,
    cargo::RepositoryCargo,
    driver_load, fixture,
    process::{combine_verification_and_cleanup, run_checked_output, sha256_file},
    production::{SourceSnapshot, build_verified_production_bundle},
    session::{Operation, Phase, Session, SessionId},
    storage, windows,
};
use core::time::Duration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    fs,
    io::{self, Write},
    os::windows::fs::symlink_dir,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};

/// Shared by the mount binding and Cargo's host/target split.
pub(super) const TARGET: &str = "x86_64-pc-windows-msvc";
/// Target of the product that Windows and Linux Cargo can both build.
const LINUX_TARGET: &str = "x86_64-unknown-linux-musl";
/// Directory on the ext4 partition that holds the portable product's target outputs.
const PORTABLE: &str = "portable";
/// Cargo target directory of the build inside Linux, on the same partition.
const DIRECT: &str = "direct";
/// Every sample uses the toolchain's COFF linker to write the image and its
/// debug database directly, independently of the host's MSVC PDB writer.
const DRIVER_LINKER: &str = "rust-lld";
/// Separate host and target outputs prevent reuse across filesystems.
const NTFS_OUTPUTS: &str = "ntfs";
/// Host outputs of the WSL run; its target triple links to the Linux mount.
const WSL_OUTPUTS: &str = "wsl";
/// Host outputs of the portable product for each Windows run, separate from the driver's
/// so a clean build cannot reuse them.
const PORTABLE_EXT4_OUTPUTS: &str = "portable-ext4";
/// See [`PORTABLE_EXT4_OUTPUTS`].
const PORTABLE_NTFS_OUTPUTS: &str = "portable-ntfs";
/// See [`PORTABLE_EXT4_OUTPUTS`].
const PORTABLE_WSL_OUTPUTS: &str = "portable-wsl";

/// Linked output whose development build is timed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Product {
    /// Windows driver library, which only Windows tools can build.
    Driver,
    /// This task runner for Linux, linked by the toolchain's own linker on either host.
    Portable,
}
impl Product {
    /// Target triple and Cargo's output directory for it.
    const fn target(self) -> &'static str {
        match self {
            Self::Driver => TARGET,
            Self::Portable => LINUX_TARGET,
        }
    }
    /// Linked image relative to the target triple directory.
    const fn image(self) -> &'static str {
        match self {
            Self::Driver => "debug/ext4win.dll",
            Self::Portable => "debug/xtask",
        }
    }
    /// Cargo target name and kind of the linked image, and its package manifest.
    const fn unit(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Driver => ("ext4win", "cdylib", "crates/ext4-driver/Cargo.toml"),
            Self::Portable => ("xtask", "bin", "tools/xtask/Cargo.toml"),
        }
    }
    /// Cargo arguments that select the image, before the common options.
    const fn selection(self) -> &'static [&'static str] {
        match self {
            // Cargo passes trailing flags only to the measured driver library.
            Self::Driver => &["rustc", "--package", "ext4win", "--lib"],
            Self::Portable => &["build", "--package", "xtask", "--bin", "xtask"],
        }
    }
}

/// # Errors
/// Returns WSL attachment, formatting or detachment failures.
fn format_volume(session: &mut Session<LiveState>) -> TaskResult<()> {
    let partition = attach_wsl_partition(session)?;
    format_partition(session, &partition)?;
    finish_wsl(session, wsl)
}

/// Gives both ext4 access paths the same empty filesystem.
/// # Errors
/// Only a clean, writable root owned by the fixture creator can host both trees.
fn format_partition(session: &mut Session<LiveState>, partition: &str) -> TaskResult<()> {
    session.publish(Phase::Intent(Operation::Format))?;
    wsl_words(&[
        "--exec",
        "mke2fs",
        "-t",
        "ext4",
        "-F",
        "-b",
        "4096",
        "-O",
        "metadata_csum,64bit,dir_index",
        "-E",
        "root_owner=1000:100",
        partition,
    ])?;
    require_clean_superblock(&wsl_words(&[
        "--exec", "debugfs", "-R", "stats -h", partition,
    ])?)?;
    session.publish(Phase::Observed(Operation::Format))
}

/// # Errors
/// Retains cleanup responsibility on a locked host build directory or metadata file.
pub(super) fn remove_host_outputs(directory: &Path) -> io::Result<()> {
    for result in [
        fs::remove_dir_all(directory.join(NTFS_OUTPUTS)),
        fs::remove_dir_all(directory.join(WSL_OUTPUTS)),
        fs::remove_dir_all(directory.join(PORTABLE_EXT4_OUTPUTS)),
        fs::remove_dir_all(directory.join(PORTABLE_NTFS_OUTPUTS)),
        fs::remove_dir_all(directory.join(PORTABLE_WSL_OUTPUTS)),
        fs::remove_dir_all(directory.join("debug")),
        fs::remove_file(directory.join(".rustc_info.json")),
    ] {
        if let Err(error) = result
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error);
        }
    }
    Ok(())
}

/// # Errors
/// Returns preflight, session, measurement, readback or cleanup errors. Only
/// completed sessions publish a timing report outside the disposable volume.
pub(crate) fn benchmark_build(root: &Path, id: &OsStr) -> TaskResult<()> {
    let session_id = SessionId::parse(id)?;
    check_live_driver_host(root)?;
    let linux = LinuxCargo::admit(root)?;
    let bundle = build_verified_production_bundle(root)?;
    prepare_bound_session(
        root,
        LiveWorkload::DriverBuild,
        session_id.clone(),
        &bundle,
        format_volume,
    )?;
    let operation = (|| -> TaskResult<_> {
        let mut session: Session<LiveState> =
            Session::load(root, "live-vhdx-sessions", &session_id)?;
        let report = measure(root, &mut session, bundle.source, linux)?;
        Ok((session.directory().join("build-timing.json"), report))
    })();
    let (path, report) =
        combine_verification_and_cleanup(operation, cleanup_live_vhdx_session(root, id))?;
    fs::File::create_new(path)?.write_all(&serde_json::to_vec_pretty(&report)?)?;
    println!("ext4win build benchmark: {report}");
    Ok(())
}

/// # Errors
/// Rejects a changed disk, drive letter, directory mount, image or filesystem.
fn measure(
    root: &Path,
    session: &mut Session<LiveState>,
    source: SourceSnapshot,
    linux: LinuxCargo,
) -> TaskResult<Value> {
    let verifier = VerifierPlan::Inactive;
    let artifact = activate_driver(root, session, verifier)?;
    let mount = mount_namespace(session)?;
    let volume = session
        .state()
        .volume()
        .ok_or_else(|| io::Error::other("missing build volume"))?
        .to_owned();
    let drive = require_drive_letter(&volume, Instant::now())?;
    let check_mounts = || -> TaskResult<()> {
        let mut target = mount.as_os_str().to_owned();
        target.push("\\");
        for path in [drive.as_path(), Path::new(&target)] {
            if !windows_host::volume_at_mount(path)?.eq_ignore_ascii_case(&volume) {
                return Err(
                    io::Error::other("Cargo path no longer targets the session volume").into(),
                );
            }
        }
        Ok(())
    };
    check_mounts()?;
    configure_identity(session)?;
    session.publish(Phase::Intent(Operation::FilesystemIo))?;
    let workspace = drive.join("src");
    source.stage(root, &workspace)?;
    let ext4 = measure_builds(
        &Tools::windows(&workspace)?,
        Product::Driver,
        &workspace,
        session.directory(),
        &volume,
    )?;
    let portable_ext4 = measure_portable(
        &workspace,
        &session.directory().join(PORTABLE_EXT4_OUTPUTS),
        &drive.join(PORTABLE),
        &volume,
    )?;
    check_mounts()?;
    storage::validate(&scope(session)?)?;
    session.publish(Phase::Observed(Operation::FilesystemIo))?;
    observe_verifier(session, VerifierObservation::BeforeAttachedUnload, verifier)?;
    let mut driver = driver_load::quiesce_session(root, session.id())?;
    dismount_filesystem(session)?;
    remove_namespace(session)?;
    attachment(session, false)?;
    wait_removed(session)?;
    driver.prepare_unload()?;
    cleanup_bound_driver(root, session)?;
    verify_images(
        session,
        &[
            (Product::Driver.image().to_owned(), &ext4.image_sha256),
            (
                format!("{PORTABLE}/{}", Product::Portable.image()),
                &portable_ext4.image_sha256,
            ),
        ],
    )?;

    // Keep the baseline's compiler processes and outputs outside the mounted
    // driver workload. The checkout must still match the signed source snapshot.
    source.require_unchanged(root)?;
    let ntfs = measure_ntfs(
        root,
        Product::Driver,
        &session.directory().join(NTFS_OUTPUTS),
    )?;
    let portable_ntfs = measure_ntfs(
        root,
        Product::Portable,
        &session.directory().join(PORTABLE_NTFS_OUTPUTS),
    )?;
    source.require_unchanged(root)?;
    // Start the WSL virtual machine's competing memory and CPU use after both native runs.
    let WslMeasurements {
        driver: wsl,
        portable: portable_wsl,
        direct,
    } = measure_wsl(root, session, &source, linux)?;
    let compiler = release(&ext4.cargo)?;
    for run in [
        &ntfs,
        &wsl,
        &portable_ext4,
        &portable_ntfs,
        &portable_wsl,
        &direct,
    ] {
        if release(&run.cargo)? != compiler {
            return Err(io::Error::other("comparison requires one Cargo release").into());
        }
    }
    if ntfs.volume.eq_ignore_ascii_case(&volume) {
        return Err(io::Error::other("comparison requires distinct volumes").into());
    }
    Ok(json!({
        "session_id": session.id().as_str(), "artifact_id": artifact,
        "source_snapshot_sha256": source.hex_digest()?,
        "driver_verifier": verifier, "profile": "dev",
        "driver": {
            "target": TARGET, "image": Product::Driver.image(), "linker": DRIVER_LINKER,
            "ext4": ext4, "ntfs": ntfs, "wsl": wsl,
        },
        "portable": {
            "target": LINUX_TARGET, "image": Product::Portable.image(),
            "ext4": portable_ext4, "ntfs": portable_ntfs, "wsl": portable_wsl,
            "direct": direct,
        },
    }))
}

/// # Errors
/// Rejects a redirected checkout or output, including a switch to another NTFS volume.
fn measure_ntfs(root: &Path, product: Product, directory: &Path) -> TaskResult<Measurements> {
    fs::create_dir(directory)?;
    let volume = ntfs_volume(root, directory)?;
    let result = measure_builds(&Tools::windows(root)?, product, root, directory, &volume)?;
    let observed = ntfs_volume(root, &result.target_directory.join(product.image()))?;
    if !observed.eq_ignore_ascii_case(&volume) {
        return Err(io::Error::other("NTFS build volume changed during measurement").into());
    }
    Ok(result)
}

/// Keeps host tools in a new NTFS directory and target outputs in a new directory on the
/// measured filesystem.
/// # Errors
/// Rejects existing output directories or an unproven build.
fn measure_portable(
    workspace: &Path,
    directory: &Path,
    outputs: &Path,
    volume: &str,
) -> TaskResult<Measurements> {
    fs::create_dir(directory)?;
    fs::create_dir(outputs)?;
    symlink_dir(outputs, directory.join(LINUX_TARGET))?;
    measure_builds(
        &Tools::windows(workspace)?,
        Product::Portable,
        workspace,
        directory,
        volume,
    )
}

/// Query resolved paths since a directory mount can change filesystems under a drive letter.
/// # Errors
/// Requires Windows to identify the same NTFS volume for both locations.
fn ntfs_volume(workspace: &Path, output: &Path) -> TaskResult<String> {
    let manifest = workspace
        .join("crates/ext4-driver/Cargo.toml")
        .canonicalize()?;
    let manifest = windows::literal(manifest.as_os_str())?;
    let output = windows::literal(output.canonicalize()?.as_os_str())?;
    let volumes = windows::management(
        &format!(
            "foreach ($path in @({manifest}, {output})) {{
                $volume = Get-Volume -FilePath $path
                if ($volume.FileSystem -ne 'NTFS') {{ throw \"Expected NTFS at $path\" }}
                $volume.Path
            }}"
        ),
        Duration::from_secs(60),
    )?;
    let [source, target]: [String; 2] = serde_json::from_value(volumes)?;
    if source.is_empty() || !source.eq_ignore_ascii_case(&target) {
        return Err(io::Error::other("NTFS checkout and output volumes differ").into());
    }
    Ok(source)
}

/// Runs that share one Linux mount of the session partition.
struct WslMeasurements {
    /// Driver built by Windows tools through the file share.
    driver: Measurements,
    /// Portable product built by Windows tools through the file share.
    portable: Measurements,
    /// Portable product built by Linux tools on the mount itself.
    direct: Measurements,
}

/// Builds on the reformatted session partition, mounted by Linux: with the same Windows tools
/// through the distribution's file share, then with Linux tools on the mount.
///
/// The disk stays attached to WSL. Session cleanup ends Linux before detaching it, since
/// Windows may keep share files open after Cargo exits.
/// # Errors
/// Returns WSL, share, staging or build failures, or an image absent from the session partition.
fn measure_wsl(
    root: &Path,
    session: &mut Session<LiveState>,
    source: &SourceSnapshot,
    linux: LinuxCargo,
) -> TaskResult<WslMeasurements> {
    let partition = attach_wsl_partition(session)?;
    // Share access alone does not keep an idle distribution, and thus its mount, running.
    let mut instance = Command::new("wsl.exe")
        .args(["--user", "root", "--exec", "/bin/cat"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    let result = (|| -> TaskResult<WslMeasurements> {
        format_partition(session, &partition)?;
        session.publish(Phase::Intent(Operation::FilesystemIo))?;
        // WSL shares mounts below this directory with the server behind the Windows share.
        let mount = format!("/mnt/wsl/ext4win-build-{}", session.id().as_str());
        wsl_words(&["--exec", "mkdir", &mount])?;
        wsl_words(&["--exec", "mount", "-t", "ext4", &partition, &mount])?;
        let share = wsl_words(&["--exec", "wslpath", "-w", &mount])?;
        let share = Path::new(share.trim_end());
        if !share.join("lost+found").is_dir() {
            return Err(io::Error::other("Windows cannot see the Linux ext4 mount").into());
        }
        let directory = session.directory().join(WSL_OUTPUTS);
        fs::create_dir(&directory)?;
        symlink_dir(share, directory.join(TARGET))?;
        let workspace = share.join("src");
        source.stage(root, &workspace)?;
        let volume = share.to_string_lossy();
        let driver = measure_builds(
            &Tools::windows(&workspace)?,
            Product::Driver,
            &workspace,
            &directory,
            &volume,
        )?;
        let portable = measure_portable(
            &workspace,
            &session.directory().join(PORTABLE_WSL_OUTPUTS),
            &share.join(PORTABLE),
            &volume,
        )?;
        let direct = measure_direct(linux, &mount, share, &workspace)?;
        for (path, run) in [
            (Product::Driver.image().to_owned(), &driver),
            (
                format!("{PORTABLE}/{}", Product::Portable.image()),
                &portable,
            ),
            (
                format!("{DIRECT}/{LINUX_TARGET}/{}", Product::Portable.image()),
                &direct,
            ),
        ] {
            // Linux wrote the direct image itself; only the others passed through the share.
            if !path.starts_with(DIRECT) {
                fs::File::options()
                    .write(true)
                    .open(share.join(&path))?
                    .sync_all()?;
            }
            let digest = wsl_words(&["--exec", "sha256sum", &format!("{mount}/{path}")])?;
            require_image_digest(&digest, &run.image_sha256)?;
        }
        session.publish(Phase::Observed(Operation::FilesystemIo))?;
        Ok(WslMeasurements {
            driver,
            portable,
            direct,
        })
    })();
    let ended = instance.kill().and_then(|()| instance.wait());
    combine_verification_and_cleanup(result, ended.map(|_status| ()).map_err(Into::into))
}

/// Builds inside Linux with sources, host tools and target outputs on the ext4 mount.
///
/// Windows tools have already run on this host, so an untimed Linux build first loads the
/// compiler and the generator inputs that the build script otherwise downloads.
/// # Errors
/// Returns dependency download, build or receipt failures.
fn measure_direct(
    linux: LinuxCargo,
    mount: &str,
    share: &Path,
    workspace: &Path,
) -> TaskResult<Measurements> {
    let linux = linux.on_mount(mount, share);
    run_checked_output(
        linux.command(&["cargo", "fetch", "--locked"]),
        "Linux dependency fetch",
    )?;
    let tools = Tools::Linux(linux);
    let warmup = share.join("warmup");
    fs::create_dir(&warmup)?;
    time_build(&tools, Product::Portable, &warmup, workspace, Build::Clean)?;
    let directory = share.join(DIRECT);
    fs::create_dir(&directory)?;
    // Finish writing staged sources and the warm-up outputs outside the clock.
    wsl_words(&["--exec", "sync"])?;
    measure_builds(&tools, Product::Portable, workspace, &directory, mount)
}

/// Linux Cargo admitted before the session acquires storage.
struct LinuxCargo {
    /// Linux path of the static helper that times a command inside Linux.
    helper: String,
}
impl LinuxCargo {
    /// Requires Cargo and the C linker for host tools before any storage or driver effect.
    /// # Errors
    /// Returns a helper build failure or missing Linux tools.
    fn admit(root: &Path) -> TaskResult<Self> {
        wsl_words(&["--exec", "cargo", "--version"])?;
        wsl_words(&["--exec", "cc", "--version"])?;
        Ok(Self {
            helper: linux_path(&fixture::executable(root)?)?,
        })
    }
    /// Binds the tools to the measured mount and its Windows view.
    fn on_mount(self, mount: &str, share: &Path) -> MountedLinuxCargo {
        MountedLinuxCargo {
            helper: self.helper,
            mount: mount.to_owned(),
            share: share.to_owned(),
        }
    }
}

/// Linux Cargo whose workspace is the source copy on the measured mount.
struct MountedLinuxCargo {
    /// See [`LinuxCargo::helper`].
    helper: String,
    /// Linux mount point of the session partition.
    mount: String,
    /// The same directory through the Windows file share.
    share: PathBuf,
}
impl MountedLinuxCargo {
    /// Runs a program in the workspace without inheriting any Windows or profile environment.
    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new("wsl.exe");
        command
            .args(["--user", "root", "--cd", &format!("{}/src", self.mount)])
            .args(["--exec", "/usr/bin/env", "-i", "HOME=/root", "LC_ALL=C"])
            .arg("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
            .args(arguments)
            .stdin(Stdio::null());
        command
    }
    /// Translates a path below the share into the Linux mount.
    /// # Errors
    /// Rejects paths outside the measured mount.
    fn linux(&self, path: &Path) -> TaskResult<String> {
        let relative = path
            .strip_prefix(&self.share)?
            .to_str()
            .ok_or_else(|| io::Error::other("Linux build path is not Unicode"))?;
        Ok(format!("{}/{}", self.mount, relative.replace('\\', "/")))
    }
    /// Translates a path reported by Linux Cargo; other paths stay unresolvable on Windows.
    fn windows(&self, path: PathBuf) -> PathBuf {
        path.strip_prefix(&self.mount)
            .map(|relative| self.share.join(relative))
            .unwrap_or(path)
    }
}

/// Operating system whose Cargo performs a run.
enum Tools {
    /// Repository-configured Cargo of the Windows host.
    Windows(RepositoryCargo),
    /// Cargo inside the WSL distribution.
    Linux(MountedLinuxCargo),
}
impl Tools {
    /// # Errors
    /// Returns rejected Cargo configuration for the workspace.
    fn windows(workspace: &Path) -> TaskResult<Self> {
        Ok(Self::Windows(RepositoryCargo::admit(workspace)?))
    }
    /// # Errors
    /// Returns a Cargo start or output encoding failure.
    fn version(&self) -> TaskResult<String> {
        let command = match self {
            Self::Windows(cargo) => cargo.command(&["-Vv"]),
            Self::Linux(linux) => linux.command(&["cargo", "-Vv"]),
        };
        let output = run_checked_output(command, "benchmark Cargo version")?;
        Ok(String::from_utf8(output.stdout)?)
    }
    /// Runs one build and returns Cargo's messages and its wall time in milliseconds.
    /// # Errors
    /// Returns an unusable target path, failed compilation or a missing Linux time.
    fn build(&self, product: Product, directory: &Path) -> TaskResult<(Vec<u8>, f64)> {
        let options = [
            "--frozen",
            "--target",
            product.target(),
            "--message-format=json-render-diagnostics",
            "--target-dir",
        ];
        // rustc's incremental cache fails without file locks, which the WSL share cannot promise.
        let environment = [("CARGO_NET_OFFLINE", "true"), ("CARGO_INCREMENTAL", "0")];
        match self {
            Self::Windows(cargo) => {
                let target_dir = windows::tool_path(directory.as_os_str())?;
                if Path::new(&target_dir).canonicalize()? != directory {
                    return Err(
                        io::Error::other("MSVC target path changed the session directory").into(),
                    );
                }
                let mut command = cargo.command(product.selection());
                command.args(options).arg(target_dir);
                if product == Product::Driver {
                    command.arg("--").arg(format!("-Clinker={DRIVER_LINKER}"));
                }
                command
                    .env_remove(artifact_identity::ENVIRONMENT)
                    .envs(environment)
                    .stderr(Stdio::inherit());
                println!("{product:?} build: {command:?}");
                let start = Instant::now();
                let output = run_checked_output(command, "Windows development build")?;
                Ok((output.stdout, start.elapsed().as_secs_f64() * 1000.0))
            }
            Self::Linux(linux) => {
                let environment = environment.map(|(name, value)| format!("{name}={value}"));
                let target_dir = linux.linux(directory)?;
                let mut arguments: Vec<&str> = environment.iter().map(String::as_str).collect();
                arguments.extend([linux.helper.as_str(), "timed-command", "cargo"]);
                arguments.extend(product.selection());
                arguments.extend(options);
                arguments.push(&target_dir);
                let mut command = linux.command(&arguments);
                command.stderr(Stdio::inherit());
                println!("{product:?} build: {command:?}");
                let output = run_checked_output(command, "Linux development build")?;
                timed_output(output.stdout)
            }
        }
    }
    /// Maps a path in Cargo's messages to the path Windows uses for the same file.
    fn local(&self, path: PathBuf) -> PathBuf {
        match self {
            Self::Windows(_) => path,
            Self::Linux(linux) => linux.windows(path),
        }
    }
}

/// Splits the helper's final line from the output of the command it timed.
/// # Errors
/// Rejects output without a positive elapsed time.
fn timed_output(mut stdout: Vec<u8>) -> TaskResult<(Vec<u8>, f64)> {
    #[derive(Deserialize)]
    struct Elapsed {
        elapsed_ns: u64,
    }
    let trimmed = stdout.trim_ascii_end();
    let last = trimmed
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |end| end.saturating_add(1));
    let Elapsed { elapsed_ns } = serde_json::from_slice(trimmed.get(last..).unwrap_or_default())?;
    if elapsed_ns == 0 {
        return Err(io::Error::other("Linux build reported no elapsed time").into());
    }
    stdout.truncate(last);
    Ok((
        stdout,
        Duration::from_nanos(elapsed_ns).as_secs_f64() * 1000.0,
    ))
}

/// Selects the lines of `cargo -Vv` that do not depend on the host.
/// # Errors
/// Rejects output without a release and commit.
fn release(version: &str) -> TaskResult<[&str; 2]> {
    let field = |name: &str| {
        version
            .lines()
            .find(|line| line.starts_with(name))
            .ok_or_else(|| io::Error::other("Cargo version lacks its release identity"))
    };
    Ok([field("release: ")?, field("commit-hash: ")?])
}

/// All samples use the same sources, compiler and previously empty Cargo directories.
#[derive(Serialize)]
struct Measurements {
    volume: String,
    workspace: PathBuf,
    target_directory: PathBuf,
    cargo: String,
    clean: Sample,
    unchanged: Sample,
    image_bytes: u64,
    image_sha256: String,
}

/// # Errors
/// Propagates Cargo configuration, build, receipt or linked image readback failures.
fn measure_builds(
    tools: &Tools,
    product: Product,
    workspace: &Path,
    directory: &Path,
    volume: &str,
) -> TaskResult<Measurements> {
    let cargo = tools.version()?;
    let clean = time_build(tools, product, directory, workspace, Build::Clean)?;
    let unchanged = time_build(tools, product, directory, workspace, Build::Unchanged)?;
    let target_directory = directory.join(product.target());
    let image = target_directory.join(product.image());
    Ok(Measurements {
        volume: volume.to_owned(),
        workspace: workspace.to_owned(),
        target_directory,
        cargo,
        clean,
        unchanged,
        image_bytes: fs::metadata(&image)?.len(),
        image_sha256: sha256_file(&image)?,
    })
}

/// Hash inside Linux so the linked images do not pass through the bounded diagnostic pipe.
/// # Errors
/// Rejects unclean metadata or any difference from the images read through ext4win.
fn verify_images(session: &mut Session<LiveState>, images: &[(String, &String)]) -> TaskResult<()> {
    let partition = attach_wsl_partition(session)?;
    session.publish(Phase::Intent(Operation::InspectFilesystem))?;
    require_clean_superblock(&wsl_words(&[
        "--exec", "debugfs", "-R", "stats -h", &partition,
    ])?)?;
    wsl_words(&["--exec", "e2fsck", "-f", "-n", &partition])?;
    for (path, expected) in images {
        let digest = wsl_words(&[
            "--exec",
            "bash",
            "-o",
            "pipefail",
            "-ec",
            r#"debugfs -R "cat /$1" "$2" | sha256sum"#,
            "build-readback",
            path,
            &partition,
        ])?;
        require_image_digest(&digest, expected)?;
    }
    session.publish(Phase::Observed(Operation::InspectFilesystem))?;
    finish_wsl(session, wsl)
}

/// # Errors
/// Rejects `sha256sum` output that does not name the image hashed through Windows.
fn require_image_digest(output: &str, expected: &str) -> TaskResult<()> {
    if !output
        .split_whitespace()
        .next()
        .is_some_and(|hash| hash.eq_ignore_ascii_case(expected))
    {
        return Err(io::Error::other("Linux readback differs from the linked image").into());
    }
    Ok(())
}

/// Expected Cargo reuse on the same source and target paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Build {
    /// No prior target tree is permitted.
    Clean,
    /// Observe any unexpected recompilation without modifying an input.
    Unchanged,
}

/// Cargo units include both target libraries and host tools.
#[derive(Debug, Serialize)]
struct Sample {
    /// Wall time from process launch through exit, excluding evidence checks.
    elapsed_ms: f64,
    /// Actual work reported by the compiler, including dependencies.
    rebuilt_units: usize,
    /// Whether Cargo linked the image during this invocation.
    image_rebuilt: bool,
    /// Debug database reported alongside the driver, checked outside the timer.
    pdb_bytes: Option<u64>,
}

/// # Errors
/// Rejects pre-existing clean outputs, failed compilation or an unproven link.
fn time_build(
    tools: &Tools,
    product: Product,
    directory: &Path,
    workspace: &Path,
    phase: Build,
) -> TaskResult<Sample> {
    let target = directory.join(product.target());
    let image = target.join(product.image());
    if phase == Build::Clean
        && (target.join("debug").try_exists()? || directory.join("debug").try_exists()?)
    {
        return Err(io::Error::other("clean build requires empty host and target outputs").into());
    }
    let (messages, elapsed_ms) = tools.build(product, directory)?;
    let sample = receipt(tools, product, &messages, workspace, &image, elapsed_ms)?;
    if phase == Build::Clean && !sample.image_rebuilt {
        return Err(io::Error::other("Cargo reused the image during a clean build").into());
    }
    println!("{product:?} {phase:?}: {sample:?}");
    Ok(sample)
}

/// Build scripts and the linked library can share a manifest.
#[derive(Deserialize)]
struct CargoTarget {
    name: String,
    kind: Vec<String>,
}

/// Only completed Cargo streams can establish which target was rebuilt.
#[derive(Deserialize)]
#[serde(tag = "reason", rename_all = "kebab-case")]
enum Message {
    CompilerArtifact {
        manifest_path: PathBuf,
        target: CargoTarget,
        filenames: Vec<PathBuf>,
        fresh: bool,
    },
    BuildFinished {
        success: bool,
    },
    #[serde(other)]
    Other,
}

/// # Errors
/// Requires the artifact at the expected path to belong to this Cargo unit.
fn output_size(filenames: &[PathBuf], expected: &Path) -> TaskResult<u64> {
    let resolved = expected.canonicalize()?;
    let metadata = fs::metadata(&resolved)?;
    if !metadata.is_file()
        || metadata.len() == 0
        || !filenames.iter().any(|file| {
            file.file_name() == expected.file_name()
                && file.canonicalize().is_ok_and(|path| path == resolved)
        })
    {
        return Err(
            io::Error::other(format!("missing build output {}", expected.display())).into(),
        );
    }
    Ok(metadata.len())
}

/// # Errors
/// Requires one linked image, with the driver's PDB from the same Cargo unit, on
/// the measured volume and successful completion of Cargo's stream.
fn receipt(
    tools: &Tools,
    product: Product,
    stdout: &[u8],
    workspace: &Path,
    image: &Path,
    elapsed_ms: f64,
) -> TaskResult<Sample> {
    let (name, kind, manifest) = product.unit();
    let manifest = workspace.join(manifest).canonicalize()?;
    let mut linked = None;
    let mut rebuilt_units = 0_usize;
    let mut finished = false;
    for line in core::str::from_utf8(stdout)?.lines() {
        if finished {
            return Err(io::Error::other("unexpected data after Cargo completion").into());
        }
        let row: Message = serde_json::from_str(line)?;
        let Message::CompilerArtifact {
            manifest_path,
            target,
            filenames,
            fresh,
        } = row
        else {
            if let Message::BuildFinished { success } = row {
                if !success {
                    return Err(io::Error::other("Cargo reported an unsuccessful build").into());
                }
                finished = true;
            }
            continue;
        };
        if !fresh {
            rebuilt_units = rebuilt_units
                .checked_add(1)
                .ok_or_else(|| io::Error::other("Cargo unit count overflow"))?;
        }
        if target.name != name || target.kind != [kind] {
            continue;
        }
        if tools.local(manifest_path).canonicalize()? != manifest || linked.is_some() {
            return Err(io::Error::other("unexpected or duplicate build artifact").into());
        }
        let filenames: Vec<_> = filenames
            .into_iter()
            .map(|path| tools.local(path))
            .collect();
        output_size(&filenames, image)?;
        let pdb_bytes = match product {
            Product::Driver => Some(output_size(&filenames, &image.with_extension("pdb"))?),
            Product::Portable => None,
        };
        linked = Some((!fresh, pdb_bytes));
    }
    if !finished {
        return Err(io::Error::other("incomplete Cargo build").into());
    }
    let (image_rebuilt, pdb_bytes) =
        linked.ok_or_else(|| io::Error::other("Cargo omitted the linked image"))?;
    Ok(Sample {
        elapsed_ms,
        rebuilt_units,
        image_rebuilt,
        pdb_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Linux Cargo reports paths and time in its own terms; both must bind to the Windows view.
    /// # Errors
    /// Reports an unbound path, a lost Cargo message or an accepted missing time.
    #[test]
    fn linux_output_maps_to_the_share() -> TaskResult<()> {
        let share = Path::new(r"\\wsl.localhost\Ubuntu\mnt\wsl\volume");
        let linux = LinuxCargo {
            helper: "/helper".into(),
        }
        .on_mount("/mnt/wsl/volume", share);
        let image = share.join("direct").join("debug/xtask");
        let translated = linux.linux(&image)?;
        if translated != "/mnt/wsl/volume/direct/debug/xtask"
            || linux.windows(translated.into()) != image
            || linux
                .windows("/mnt/wsl/volume2/xtask".into())
                .starts_with(share)
            || linux.linux(Path::new(r"C:\other")).is_ok()
        {
            return Err(io::Error::other("incorrect Linux path translation").into());
        }
        let (messages, elapsed) = timed_output(b"{}\n{\"elapsed_ns\":2500000}\n".to_vec())?;
        if messages != b"{}\n"
            || elapsed != 2.5
            || timed_output(b"{\"reason\":\"build-finished\",\"success\":true}\n".to_vec()).is_ok()
        {
            return Err(io::Error::other("incorrect Linux build time").into());
        }
        let windows = "cargo 1\nrelease: 1\ncommit-hash: a\nhost: windows\n";
        if release(windows)? != release("cargo 1\nrelease: 1\ncommit-hash: a\nhost: linux\n")?
            || release(windows)? == release("release: 1\ncommit-hash: b\n")?
        {
            return Err(io::Error::other("incorrect Cargo release comparison").into());
        }
        Ok(())
    }

    use crate::process::{create_task_directory, remove_task_directory};

    /// Use a dependency-free cdylib so the portable Windows gate can exercise
    /// real Cargo output placement and freshness without requiring a WDK.
    /// # Errors
    /// Reports an incorrect rebuild, a reused clean directory or an unbound receipt.
    #[test]
    fn build_evidence_tracks_the_staged_driver() -> TaskResult<()> {
        let temp = std::env::temp_dir();
        let dir = create_task_directory(&temp, "ext4win-build")?;
        let result = (|| -> TaskResult<()> {
            let workspace = dir.join("src");
            let package = workspace.join("crates/ext4-driver");
            fs::create_dir_all(package.join("src"))?;
            fs::write(
                workspace.join("Cargo.toml"),
                "[workspace]\nmembers=['crates/ext4-driver']\nresolver='3'\n",
            )?;
            fs::write(
                package.join("Cargo.toml"),
                "[package]\nname='ext4win'\nversion='0.0.0'\nedition='2024'\n[lib]\ncrate-type=['cdylib']\n",
            )?;
            fs::write(package.join("src/lib.rs"), "")?;
            let cargo = RepositoryCargo::admit(&workspace)?;
            let tools = Tools::windows(&workspace)?;
            let product = Product::Driver;
            run_checked_output(
                cargo.command(&["generate-lockfile", "--offline"]),
                "fixture lockfile",
            )?;
            let target = dir.canonicalize()?;
            let baseline = target.join(NTFS_OUTPUTS);
            fs::create_dir(&baseline)?;
            for directory in [&target, &baseline] {
                let run = measure_builds(&tools, product, &workspace, directory, "fixture")?;
                if !run.clean.image_rebuilt
                    || run.clean.rebuilt_units != 1
                    || run.unchanged.image_rebuilt
                    || run.unchanged.rebuilt_units != 0
                    || run.clean.pdb_bytes != run.unchanged.pdb_bytes
                    || run.image_sha256
                        != sha256_file(&directory.join(TARGET).join(product.image()))?
                    || time_build(&tools, product, directory, &workspace, Build::Clean).is_ok()
                {
                    return Err(io::Error::other("incorrect Cargo rebuild evidence").into());
                }
            }
            let image = target.join(TARGET).join(product.image());
            let other = dir.join("ext4win.dll");
            fs::write(&other, b"unrelated output")?;
            for filenames in [
                vec![other, image.with_extension("pdb")],
                vec![image.clone()],
            ] {
                let incomplete = json!({
                    "reason":"compiler-artifact","target":{"name":"ext4win","kind":["cdylib"]},
                    "manifest_path":package.join("Cargo.toml"),"filenames":filenames,"fresh":false,
                });
                let stream = format!(
                    "{incomplete}\n{}",
                    json!({"reason":"build-finished","success":true})
                );
                if receipt(&tools, product, stream.as_bytes(), &workspace, &image, 1.0).is_ok() {
                    return Err(io::Error::other("incomplete driver outputs accepted").into());
                }
            }
            let share = target.join(WSL_OUTPUTS);
            fs::create_dir(&share)?;
            let portable = target.join(PORTABLE_EXT4_OUTPUTS);
            fs::create_dir(&portable)?;
            remove_host_outputs(&target)?;
            if baseline.try_exists()?
                || share.try_exists()?
                || portable.try_exists()?
                || !image.try_exists()?
            {
                return Err(
                    io::Error::other("host cleanup crossed the target mount boundary").into(),
                );
            }
            Ok(())
        })();
        combine_verification_and_cleanup(
            result,
            remove_task_directory(&temp, &dir, "ext4win-build"),
        )
    }
}
