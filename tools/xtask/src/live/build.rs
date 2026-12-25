//! Compare the NTFS checkout with its verified copies on ext4, reached through
//! ext4win and through the WSL file share of a Linux mount.
//! Redirect Cargo's target triple to ext4 so host tools (build scripts and proc
//! macros) execute from NTFS in every run. New ext4win files have mode 0644.
use super::{
    LiveState, LiveWorkload, VerifierObservation, VerifierPlan, activate_driver,
    attach_wsl_partition, attachment, check_live_driver_host, cleanup_bound_driver,
    cleanup_live_vhdx_session, configure_identity, dismount_filesystem, finish_wsl,
    mount_namespace, observe_verifier, prepare_bound_session, remove_namespace,
    require_clean_superblock, require_drive_letter, scope, wait_removed, wsl, wsl_words,
};
use crate::{
    TaskResult,
    cargo::RepositoryCargo,
    driver_load,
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
/// Path relative to the root of the partition, also used for the offline readback.
const IMAGE: &str = "debug/ext4win.dll";
/// Every sample uses the toolchain's COFF linker to write the image and its
/// debug database directly, independently of the host's MSVC PDB writer.
const DRIVER_LINKER: &str = "rust-lld";
/// Separate host and target outputs prevent reuse across filesystems.
const NTFS_OUTPUTS: &str = "ntfs";
/// Host outputs of the WSL run; its target triple links to the Linux mount.
const WSL_OUTPUTS: &str = "wsl";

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
        let report = measure(root, &mut session, bundle.source)?;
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
    let ext4 = measure_builds(&workspace, session.directory(), &volume)?;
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
    verify_image(session, &ext4.image_sha256)?;

    // Keep the baseline's compiler processes and outputs outside the mounted
    // driver workload. The checkout must still match the signed source snapshot.
    source.require_unchanged(root)?;
    let ntfs = measure_ntfs(root, session.directory())?;
    source.require_unchanged(root)?;
    // Start the WSL virtual machine's competing memory and CPU use after both native runs.
    let wsl = measure_wsl(root, session, &source)?;
    if ntfs.cargo != ext4.cargo
        || wsl.cargo != ext4.cargo
        || ntfs.volume.eq_ignore_ascii_case(&volume)
    {
        return Err(
            io::Error::other("comparison requires one Cargo version and distinct volumes").into(),
        );
    }
    Ok(json!({
        "session_id": session.id().as_str(), "artifact_id": artifact,
        "source_snapshot_sha256": source.hex_digest()?,
        "target": TARGET, "profile": "dev", "image": IMAGE, "driver_linker": DRIVER_LINKER,
        "ext4": ext4, "ntfs": ntfs, "wsl": wsl,
    }))
}

/// # Errors
/// Rejects a redirected checkout or output, including a switch to another NTFS volume.
fn measure_ntfs(root: &Path, session: &Path) -> TaskResult<Measurements> {
    let directory = session.join(NTFS_OUTPUTS);
    fs::create_dir(&directory)?;
    let volume = ntfs_volume(root, &directory)?;
    let result = measure_builds(root, &directory, &volume)?;
    let observed = ntfs_volume(root, &result.target_directory.join(IMAGE))?;
    if !observed.eq_ignore_ascii_case(&volume) {
        return Err(io::Error::other("NTFS build volume changed during measurement").into());
    }
    Ok(result)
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

/// Builds with the same Windows tools on the reformatted session partition, mounted by Linux
/// and opened through the distribution's Windows file share.
///
/// The disk stays attached to WSL. Session cleanup ends Linux before detaching it, since
/// Windows may keep share files open after Cargo exits.
/// # Errors
/// Returns WSL, share, staging or build failures, or an image absent from the session partition.
fn measure_wsl(
    root: &Path,
    session: &mut Session<LiveState>,
    source: &SourceSnapshot,
) -> TaskResult<Measurements> {
    let partition = attach_wsl_partition(session)?;
    // Share access alone does not keep an idle distribution, and thus its mount, running.
    let mut instance = Command::new("wsl.exe")
        .args(["--user", "root", "--exec", "/bin/cat"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    let result = (|| -> TaskResult<Measurements> {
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
        let result = measure_builds(&workspace, &directory, &share.to_string_lossy())?;
        fs::File::options()
            .write(true)
            .open(share.join(IMAGE))?
            .sync_all()?;
        let digest = wsl_words(&["--exec", "sha256sum", &format!("{mount}/{IMAGE}")])?;
        require_image_digest(&digest, &result.image_sha256)?;
        session.publish(Phase::Observed(Operation::FilesystemIo))?;
        Ok(result)
    })();
    let ended = instance.kill().and_then(|()| instance.wait());
    combine_verification_and_cleanup(result, ended.map(|_status| ()).map_err(Into::into))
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
fn measure_builds(workspace: &Path, directory: &Path, volume: &str) -> TaskResult<Measurements> {
    let cargo = RepositoryCargo::admit(workspace)?;
    let version = run_checked_output(cargo.command(&["-Vv"]), "benchmark Cargo version")?;
    let clean = time_build(&cargo, directory, workspace, Build::Clean)?;
    let unchanged = time_build(&cargo, directory, workspace, Build::Unchanged)?;
    let target_directory = directory.join(TARGET);
    let image = target_directory.join(IMAGE);
    Ok(Measurements {
        volume: volume.to_owned(),
        workspace: workspace.to_owned(),
        target_directory,
        cargo: String::from_utf8(version.stdout)?,
        clean,
        unchanged,
        image_bytes: fs::metadata(&image)?.len(),
        image_sha256: sha256_file(&image)?,
    })
}

/// Hash inside Linux so the linked image does not pass through the bounded diagnostic pipe.
/// # Errors
/// Rejects unclean metadata or any difference from the image read through ext4win.
fn verify_image(session: &mut Session<LiveState>, expected: &str) -> TaskResult<()> {
    let partition = attach_wsl_partition(session)?;
    session.publish(Phase::Intent(Operation::InspectFilesystem))?;
    require_clean_superblock(&wsl_words(&[
        "--exec", "debugfs", "-R", "stats -h", &partition,
    ])?)?;
    wsl_words(&["--exec", "e2fsck", "-f", "-n", &partition])?;
    let digest = wsl_words(&[
        "--exec",
        "bash",
        "-o",
        "pipefail",
        "-ec",
        r#"debugfs -R "cat /$1" "$2" | sha256sum"#,
        "build-readback",
        IMAGE,
        &partition,
    ])?;
    require_image_digest(&digest, expected)?;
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
        return Err(io::Error::other("Linux readback differs from the linked driver").into());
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
    /// Whether Cargo linked the driver during this invocation.
    driver_rebuilt: bool,
    /// Debug database reported alongside the driver, checked outside the timer.
    pdb_bytes: u64,
}

/// # Errors
/// Rejects pre-existing clean outputs, failed compilation or an unproven link.
fn time_build(
    cargo: &RepositoryCargo,
    directory: &Path,
    workspace: &Path,
    phase: Build,
) -> TaskResult<Sample> {
    let target = directory.join(TARGET);
    let image = target.join(IMAGE);
    if phase == Build::Clean
        && (target.join("debug").try_exists()? || directory.join("debug").try_exists()?)
    {
        return Err(io::Error::other("clean build requires empty host and target outputs").into());
    }
    // Cargo passes the trailing flags only to the measured driver library.
    let mut command = cargo.command(&[
        "rustc",
        "--frozen",
        "--package",
        "ext4win",
        "--lib",
        "--target",
        TARGET,
        "--message-format=json-render-diagnostics",
        "--target-dir",
    ]);
    let target_dir = windows::tool_path(directory.as_os_str())?;
    if Path::new(&target_dir).canonicalize()? != directory {
        return Err(io::Error::other("MSVC target path changed the session directory").into());
    }
    command
        .arg(target_dir)
        .arg("--")
        .arg(format!("-Clinker={DRIVER_LINKER}"))
        .env_remove(artifact_identity::ENVIRONMENT)
        .env("CARGO_NET_OFFLINE", "true")
        // rustc's incremental cache fails without file locks, which the WSL share cannot promise.
        .env("CARGO_INCREMENTAL", "0")
        .stderr(Stdio::inherit());
    println!("ext4win {phase:?} build: {command:?}");
    let start = Instant::now();
    let output = run_checked_output(command, "ext4win development build")?;
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let sample = receipt(&output.stdout, workspace, &image, elapsed_ms)?;
    if phase == Build::Clean && !sample.driver_rebuilt {
        return Err(io::Error::other("Cargo reused the driver during a clean build").into());
    }
    println!("{phase:?}: {sample:?}");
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
/// Requires one development cdylib and its PDB from the same Cargo unit on
/// the measured volume and successful completion of Cargo's stream.
fn receipt(stdout: &[u8], workspace: &Path, image: &Path, elapsed_ms: f64) -> TaskResult<Sample> {
    let manifest = workspace
        .join("crates/ext4-driver/Cargo.toml")
        .canonicalize()?;
    let mut driver = None;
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
        if target.name != "ext4win" || target.kind != ["cdylib"] {
            continue;
        }
        if manifest_path.canonicalize()? != manifest || driver.is_some() {
            return Err(io::Error::other("unexpected or duplicate ext4win build artifact").into());
        }
        output_size(&filenames, image)?;
        let pdb_bytes = output_size(&filenames, &image.with_extension("pdb"))?;
        driver = Some((!fresh, pdb_bytes));
    }
    if !finished {
        return Err(io::Error::other("incomplete Cargo build").into());
    }
    let (driver_rebuilt, pdb_bytes) =
        driver.ok_or_else(|| io::Error::other("Cargo omitted the driver"))?;
    Ok(Sample {
        elapsed_ms,
        rebuilt_units,
        driver_rebuilt,
        pdb_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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
            run_checked_output(
                cargo.command(&["generate-lockfile", "--offline"]),
                "fixture lockfile",
            )?;
            let target = dir.canonicalize()?;
            let baseline = target.join(NTFS_OUTPUTS);
            fs::create_dir(&baseline)?;
            for directory in [&target, &baseline] {
                let run = measure_builds(&workspace, directory, "fixture")?;
                if !run.clean.driver_rebuilt
                    || run.clean.rebuilt_units != 1
                    || run.unchanged.driver_rebuilt
                    || run.unchanged.rebuilt_units != 0
                    || run.clean.pdb_bytes != run.unchanged.pdb_bytes
                    || run.image_sha256 != sha256_file(&directory.join(TARGET).join(IMAGE))?
                    || time_build(&cargo, directory, &workspace, Build::Clean).is_ok()
                {
                    return Err(io::Error::other("incorrect Cargo rebuild evidence").into());
                }
            }
            let image = target.join(TARGET).join(IMAGE);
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
                if receipt(stream.as_bytes(), &workspace, &image, 1.0).is_ok() {
                    return Err(io::Error::other("incomplete driver outputs accepted").into());
                }
            }
            let share = target.join(WSL_OUTPUTS);
            fs::create_dir(&share)?;
            remove_host_outputs(&target)?;
            if baseline.try_exists()? || share.try_exists()? || !image.try_exists()? {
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
