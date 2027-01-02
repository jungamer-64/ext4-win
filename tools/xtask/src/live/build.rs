//! Compare development builds on NTFS with builds of the same files on ext4, reached through
//! ext4win, through the WSL file share of a Linux mount, and by tools inside Linux.
//!
//! Windows runs redirect only Cargo's target triple to ext4. Host tools (build scripts and proc
//! macros) execute from NTFS, so every filesystem under test receives the same kind of work.
use super::{
    LiveState, LiveWorkload, VerifierObservation, VerifierPlan, activate_driver,
    attach_wsl_partition, attachment, check_live_driver_host, cleanup_bound_driver,
    cleanup_live_vhdx_session, configure_identity, dismount_filesystem, finish_wsl, linux_path,
    mount_namespace, named, observe_verifier, prepare_bound_session, remove_namespace,
    require_clean_superblock, require_drive_letter, scope, wait_removed, wsl, wsl_words,
};
use crate::{
    TaskResult, driver_load,
    process::{combine_verification_and_cleanup, run_checked},
    production::build_verified_production_bundle,
    session::{Operation, Phase, Session, SessionId},
    storage, windows,
};
use core::time::Duration;
use serde_json::{Map, Value, json};
use std::{
    ffi::OsStr,
    fs,
    io::{self, Write},
    os::windows::fs::symlink_dir,
    path::Path,
    process::{Command, Stdio},
    time::Instant,
};

#[path = "build_tools.rs"]
mod build_tools;
#[path = "project.rs"]
mod project;
#[path = "system_counters.rs"]
mod system_counters;
use build_tools::{LinuxTools, Measurements, Run, Tools};
pub(in crate::live::owner) use project::Project;
use project::{Sources, staging_directory};

/// Session directory for everything that Windows runs keep on NTFS.
const HOST_OUTPUTS: &str = "outputs";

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
/// Retains cleanup responsibility on a locked host build directory or staged source file.
pub(super) fn remove_host_files(root: &Path, session: &Session<LiveState>) -> io::Result<()> {
    for directory in [
        session.directory().join(HOST_OUTPUTS),
        staging_directory(root, session.id())?,
    ] {
        if let Err(error) = fs::remove_dir_all(directory)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error);
        }
    }
    Ok(())
}

/// # Errors
/// Returns an unknown project, or preflight, download, session, measurement, readback or
/// cleanup errors. Only completed sessions publish a timing report outside the disposable volume.
pub(crate) fn benchmark_build(root: &Path, project: &OsStr) -> TaskResult<()> {
    let project = Project::parse(project)?;
    let controls_first = match std::env::var_os("EXT4_BENCHMARK_BUILD_ORDER").as_deref() {
        None => false,
        Some(order) if order == "driver-first" => false,
        Some(order) if order == "controls-first" => true,
        Some(_) => return Err(io::Error::other("expected driver-first or controls-first").into()),
    };
    check_live_driver_host(root)?;
    let linux = LinuxTools::admit(root, project)?;
    let bundle = build_verified_production_bundle(root)?;
    let sources = Sources::acquire(root, project, bundle.source)?;
    let id = SessionId::create(root)?;
    let mut early = None;
    prepare_bound_session(
        root,
        LiveWorkload::Build(project),
        id.clone(),
        &bundle,
        |session| {
            format_volume(session)?;
            let outputs = session.directory().join(HOST_OUTPUTS);
            fs::create_dir(&outputs)?;
            let staging = staging_directory(root, session.id())?;
            fs::create_dir(&staging)?;
            let staged = staging.join("src");
            sources.stage(root, &staged)?;
            prepare_tools(
                &Tools::Windows,
                project,
                &staged,
                &outputs.join("warm-up"),
                true,
            )?;

            if controls_first {
                early = Some(measure_controls(root, session, project, &sources)?);
            }
            Ok(())
        },
    )?;
    let operation = (|| -> TaskResult<_> {
        let mut session: Session<LiveState> = Session::load(root, "live-vhdx-sessions", &id)?;
        let report = measure(root, &mut session, project, &sources, linux, early)?;
        Ok((session.directory().join("build-timing.json"), report))
    })();
    let (path, report) = combine_verification_and_cleanup(
        operation,
        cleanup_live_vhdx_session(root, OsStr::new(id.as_str())),
    )?;
    fs::File::create_new(path)?.write_all(&serde_json::to_vec_pretty(&report)?)?;
    println!("ext4win build benchmark: {report}");
    Ok(())
}

/// Results of one location in product order; `None` where its tools cannot build a product.
type Results = Vec<Option<Measurements>>;

/// Directory that a location's outputs replace, apart from host tools.
#[derive(Clone, Copy)]
struct Location<'a> {
    /// Staged sources, or this repository.
    workspace: &'a Path,
    /// Holds one new Cargo target directory per product.
    outputs: &'a Path,
    /// Volume root that receives the target outputs instead of `outputs`.
    redirect: Option<&'a Path>,
    /// Identity of the measured volume for the report.
    volume: &'a str,
}

/// Builds every product of the project into new outputs. Windows builds leave system counters
/// next to them.
/// # Errors
/// Rejects existing output directories or an unproven build.
fn measure_location(
    tools: &Tools,
    project: Project,
    location: Location<'_>,
) -> TaskResult<Results> {
    fs::create_dir_all(location.outputs)?;
    match tools {
        Tools::Windows => {
            system_counters::record(&location.outputs.join("system-counters.csv"), || {
                build_products(tools, project, location)
            })
        }
        // Linux tools work in the virtual machine, whose limits these counters do not show.
        Tools::Linux(_) => build_products(tools, project, location),
    }
}

/// Times each product of the project in order.
/// # Errors
/// Rejects existing output directories or an unproven build.
fn build_products(tools: &Tools, project: Project, location: Location<'_>) -> TaskResult<Results> {
    project
        .products()
        .iter()
        .map(|product| {
            let directory = location.outputs.join(product.name());
            let Some(run) = Run::new(tools, *product, location.workspace, &directory) else {
                return Ok(None);
            };
            fs::create_dir(&directory)?;
            if let (Some(volume), Some(target)) = (location.redirect, run.target()) {
                let outputs = volume.join(product.name());
                fs::create_dir(&outputs)?;
                symlink_dir(outputs, target)?;
            }
            run.measure(location.volume).map(Some)
        })
        .collect()
}

/// Downloads build inputs and loads the tools of short builds outside any measurement.
/// # Errors
/// Returns download or build failures.
fn prepare_tools(
    tools: &Tools,
    project: Project,
    workspace: &Path,
    outputs: &Path,
    warm_up: bool,
) -> TaskResult<()> {
    for product in project.products() {
        let directory = outputs.join(product.name());
        let Some(run) = Run::new(tools, *product, workspace, &directory) else {
            continue;
        };
        run.provision()?;
        if warm_up && product.needs_warm_up() {
            fs::create_dir_all(&directory)?;
            run.warm_up()?;
        }
    }
    Ok(())
}

/// # Errors
/// Rejects a changed disk, drive letter, image or filesystem.
fn measure(
    root: &Path,
    session: &mut Session<LiveState>,
    project: Project,
    sources: &Sources,
    linux: LinuxTools,
    early: Option<(String, Results, Results)>,
) -> TaskResult<Value> {
    let outputs = session.directory().join(HOST_OUTPUTS);
    let verifier = VerifierPlan::Inactive;
    let artifact = activate_driver(root, session, verifier)?;
    let (volume, ext4win, images) = measure_ext4win(root, session, project, sources, &outputs)?;
    observe_verifier(session, VerifierObservation::BeforeAttachedUnload, verifier)?;
    let mut driver = driver_load::quiesce_session(root, session.id())?;
    dismount_filesystem(session)?;
    remove_namespace(session)?;
    attachment(session, false)?;
    wait_removed(session)?;
    driver.prepare_unload()?;
    cleanup_bound_driver(root, session)?;
    verify_images(session, &images)?;

    let order = if early.is_some() {
        "controls-first"
    } else {
        "driver-first"
    };
    let (ntfs_volume, ntfs, virtual_ntfs) = match early {
        Some(controls) => controls,
        None => measure_controls(root, session, project, sources)?,
    };
    if ntfs_volume.eq_ignore_ascii_case(&volume) {
        return Err(io::Error::other("comparison requires distinct volumes").into());
    }
    // Start the WSL virtual machine's competing memory and CPU use after both native runs.
    let (share, inside) = measure_wsl(root, session, project, sources, linux, &outputs)?;
    Ok(json!({
        "session_id": session.id().as_str(), "artifact_id": artifact,
        "native_order": order, "driver_verifier": verifier, "project": project, "sources": sources.describe()?,
        "products": compare(
            project,
            [("ntfs", ntfs), ("ext4win", ext4win), ("ntfs_vhdx",virtual_ntfs), ("wsl_share", share), ("inside_wsl", inside)],
        )?,
    }))
}

/// Both native controls run outside the driver lifetime, with a separate host tool tree.
/// # Errors
/// Rejects an active driver, Verifier, changed inputs or an unverified target.
fn measure_controls(
    root: &Path,
    session: &mut Session<LiveState>,
    project: Project,
    sources: &Sources,
) -> TaskResult<(String, Results, Results)> {
    super::require_idle_verifier()?;
    if windows_host::driver_image_loaded("ext4win.sys")? {
        return Err(io::Error::other("NTFS controls require an unloaded driver").into());
    }
    let outputs = session.directory().join(HOST_OUTPUTS);
    let staged = staging_directory(root, session.id())?.join("src");
    sources.require_unchanged(root)?;
    let (ntfs_volume, ntfs) = measure_ntfs(project, &staged, &outputs.join("ntfs"))?;
    sources.require_unchanged(root)?;
    let virtual_ntfs = super::ntfs::measure(session, |drive, control| {
        if control.eq_ignore_ascii_case(&ntfs_volume) {
            return Err(io::Error::other("NTFS control resolves to host").into());
        }
        let workspace = drive.join("src");
        sources.stage(root, &workspace)?;
        let results = measure_location(
            &Tools::Windows,
            project,
            Location {
                workspace: &workspace,
                outputs: &outputs.join("ntfs-vhdx"),
                redirect: Some(drive),
                volume: control,
            },
        )?;
        LinkedImage::locate(drive, &results)?;
        Ok(results)
    })?;
    sources.require_unchanged(root)?;

    Ok((ntfs_volume, ntfs, virtual_ntfs))
}

/// Groups the results of each product by location.
/// # Errors
/// Rejects locations that used different releases of a build tool, or a missing location.
fn compare(project: Project, locations: [(&str, Results); 5]) -> TaskResult<Value> {
    let mut locations = locations.map(|(name, results)| (name, results.into_iter()));
    let mut products = Map::new();
    for product in project.products() {
        let mut runs = Map::new();
        let mut release: Option<Vec<String>> = None;
        for (name, results) in &mut locations {
            let Some(run) = results
                .next()
                .ok_or_else(|| io::Error::other("a location lacks a product"))?
            else {
                continue;
            };
            let observed: Vec<_> = run.release()?.into_iter().map(str::to_owned).collect();
            if release.get_or_insert_with(|| observed.clone()) != &observed {
                return Err(io::Error::other("comparison requires one build tool release").into());
            }
            runs.insert((*name).to_owned(), serde_json::to_value(run)?);
        }
        products.insert(product.name().to_owned(), Value::Object(runs));
    }
    Ok(Value::Object(products))
}

/// Linked image on an ext4 volume and the digest that Windows read there.
struct LinkedImage {
    /// Slash-separated path from the volume root.
    path: String,
    /// See [`Measurements::image_sha256`].
    sha256: String,
}
impl LinkedImage {
    /// Resolves redirected outputs to the volume that holds them.
    /// # Errors
    /// Rejects an image outside the measured volume.
    fn locate(volume: &Path, results: &Results) -> TaskResult<Vec<Self>> {
        let volume = volume.canonicalize()?;
        results
            .iter()
            .flatten()
            .map(|run| {
                let image = run.image.canonicalize()?;
                let path = image
                    .strip_prefix(&volume)?
                    .to_str()
                    .ok_or_else(|| io::Error::other("linked image path is not Unicode"))?;
                Ok(Self {
                    path: path.replace('\\', "/"),
                    sha256: run.image_sha256.clone(),
                })
            })
            .collect()
    }
}

/// Builds on the session partition through the active driver.
/// # Errors
/// Rejects a drive letter that leaves the session volume, or returns staging or build failures.
fn measure_ext4win(
    root: &Path,
    session: &mut Session<LiveState>,
    project: Project,
    sources: &Sources,
    outputs: &Path,
) -> TaskResult<(String, Results, Vec<LinkedImage>)> {
    mount_namespace(session)?;
    let volume = session
        .state()
        .volume()
        .ok_or_else(|| io::Error::other("missing build volume"))?
        .to_owned();
    let drive = require_drive_letter(&volume, Instant::now())?;
    let check_drive = || -> TaskResult<()> {
        if !windows_host::volume_at_mount(&drive)?.eq_ignore_ascii_case(&volume) {
            return Err(
                io::Error::other("build drive no longer targets the session volume").into(),
            );
        }
        Ok(())
    };
    configure_identity(session)?;
    session.publish(Phase::Intent(Operation::FilesystemIo))?;
    let workspace = drive.join("src");
    sources.stage(root, &workspace)?;
    let results = measure_location(
        &Tools::Windows,
        project,
        Location {
            workspace: &workspace,
            outputs: &outputs.join("ext4win"),
            redirect: Some(&drive),
            volume: &volume,
        },
    )?;
    let images = LinkedImage::locate(&drive, &results)?;
    check_drive()?;
    storage::validate(&scope(session)?)?;
    session.publish(Phase::Observed(Operation::FilesystemIo))?;
    Ok((volume, results, images))
}

/// # Errors
/// Rejects a redirected checkout or output, including a switch to another NTFS volume.
fn measure_ntfs(
    project: Project,
    workspace: &Path,
    outputs: &Path,
) -> TaskResult<(String, Results)> {
    fs::create_dir(outputs)?;
    let volume = ntfs_volume(workspace, outputs)?;
    let results = measure_location(
        &Tools::Windows,
        project,
        Location {
            workspace,
            outputs,
            redirect: None,
            volume: &volume,
        },
    )?;
    for run in results.iter().flatten() {
        if !ntfs_volume(workspace, &run.image)?.eq_ignore_ascii_case(&volume) {
            return Err(io::Error::other("NTFS build volume changed during measurement").into());
        }
    }
    Ok((volume, results))
}

/// Query resolved paths since a directory mount can change filesystems under a drive letter.
/// # Errors
/// Requires Windows to identify the same NTFS volume for both locations.
pub(super) fn ntfs_volume(workspace: &Path, output: &Path) -> TaskResult<String> {
    let workspace = windows::literal(workspace.canonicalize()?.as_os_str())?;
    let output = windows::literal(output.canonicalize()?.as_os_str())?;
    let volumes = windows::management(
        &format!(
            "foreach ($path in @({workspace}, {output})) {{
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

/// Drive letter for a directory of the file share. `SCons` starts compilers through `cmd.exe`,
/// which cannot use a network path as its current directory.
struct ShareDrive {
    /// Letter and colon.
    name: String,
}
impl ShareDrive {
    /// # Errors
    /// Returns an exhausted alphabet or a failed substitution.
    fn map(share: &Path) -> TaskResult<Self> {
        let name = ('G'..='Z')
            .rev()
            .map(|letter| format!("{letter}:"))
            .find(|name| {
                fs::metadata(format!("{name}\\"))
                    .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            })
            .ok_or_else(|| io::Error::other("no free drive letter for the WSL share"))?;
        let mut command = Command::new("subst.exe");
        command.arg(&name).arg(share);
        run_checked(command, "WSL share drive assignment")?;
        Ok(Self { name })
    }
    /// # Errors
    /// Returns a failure to withdraw the letter.
    fn release(self) -> TaskResult<()> {
        let mut command = Command::new("subst.exe");
        command.args([&self.name, "/D"]);
        run_checked(command, "WSL share drive removal")
    }
}

/// Builds on the reformatted session partition, mounted by Linux: with the same Windows tools
/// through the distribution's file share, then with Linux tools on the mount.
///
/// The disk stays attached to WSL. Session cleanup ends Linux before detaching it, since
/// Windows may keep share files open after a build exits.
/// # Errors
/// Returns WSL, share, staging or build failures, or an image absent from the session partition.
fn measure_wsl(
    root: &Path,
    session: &mut Session<LiveState>,
    project: Project,
    sources: &Sources,
    linux: LinuxTools,
    outputs: &Path,
) -> TaskResult<(Results, Results)> {
    let partition = attach_wsl_partition(session)?;
    // Share access alone does not keep an idle distribution, and thus its mount, running.
    let mut instance = Command::new("wsl.exe")
        .args(["--user", "root", "--exec", "/bin/cat"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    let result = (|| -> TaskResult<_> {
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
        let (through_share, images) =
            measure_share(root, project, sources, share, &outputs.join("wsl-share"))?;
        for image in &images {
            fs::File::options()
                .write(true)
                .open(share.join(&image.path))?
                .sync_all()?;
        }
        verify_mounted_images(&mount, &images)?;
        // The partition has room for one location. Remove only what this function placed there.
        let mut finished = vec![format!("{mount}/src")];
        for product in project.products() {
            finished.push(format!("{mount}/{}", product.name()));
        }
        let mut remove = vec![
            "--user",
            "root",
            "--exec",
            "rm",
            "-rf",
            "--one-file-system",
            "--",
        ];
        remove.extend(finished.iter().map(String::as_str));
        wsl_words(&remove)?;
        let inside = measure_inside_wsl(root, project, sources, linux, &mount, share)?;
        verify_mounted_images(&mount, &LinkedImage::locate(share, &inside)?)?;
        session.publish(Phase::Observed(Operation::FilesystemIo))?;
        Ok((through_share, inside))
    })();
    let ended = instance.kill().and_then(|()| instance.wait());
    combine_verification_and_cleanup(result, ended.map(|_status| ()).map_err(Into::into))
}

/// # Errors
/// Rejects images whose contents differ between Linux and Windows.
fn verify_mounted_images(mount: &str, images: &[LinkedImage]) -> TaskResult<()> {
    for image in images {
        let path = format!("{mount}/{}", image.path);
        require_image_digest(&wsl_words(&["--exec", "sha256sum", &path])?, &image.sha256)?;
    }
    Ok(())
}

/// Builds through the share and locates the images while the paths of the build still resolve:
/// `SCons` places its image below a drive letter that this function withdraws.
/// # Errors
/// Returns staging, drive assignment or build failures, or an image outside the share.
fn measure_share(
    root: &Path,
    project: Project,
    sources: &Sources,
    share: &Path,
    outputs: &Path,
) -> TaskResult<(Results, Vec<LinkedImage>)> {
    sources.stage(root, &share.join("src"))?;
    let volume = share.to_string_lossy();
    let measure = |workspace: &Path| -> TaskResult<_> {
        let results = measure_location(
            &Tools::Windows,
            project,
            Location {
                workspace,
                outputs,
                redirect: Some(share),
                volume: &volume,
            },
        )?;
        let images = LinkedImage::locate(share, &results)?;
        Ok((results, images))
    };
    if project != Project::Godot {
        return measure(&share.join("src"));
    }
    let drive = ShareDrive::map(share)?;
    let result = measure(Path::new(&format!("{}\\src", drive.name)));
    combine_verification_and_cleanup(result, drive.release())
}

/// Builds inside Linux with sources, host tools and target outputs on the ext4 mount.
///
/// Windows tools have already run on this host, so a short build first runs untimed to load
/// the Linux compiler and the inputs that build scripts otherwise download.
/// # Errors
/// Returns staging, dependency download, build or receipt failures.
fn measure_inside_wsl(
    root: &Path,
    project: Project,
    sources: &Sources,
    linux: LinuxTools,
    mount: &str,
    share: &Path,
) -> TaskResult<Results> {
    let tools = Tools::Linux(linux.on_mount(mount, share));
    let directory = share.join("inside");
    fs::create_dir(&directory)?;
    let workspace = directory.join("src");
    sources.stage(root, &workspace)?;
    prepare_tools(
        &tools,
        project,
        &workspace,
        &directory.join("warm-up"),
        true,
    )?;
    // Finish writing staged sources and the warm-up outputs outside the clock.
    wsl_words(&["--exec", "sync"])?;
    measure_location(
        &tools,
        project,
        Location {
            workspace: &workspace,
            outputs: &directory,
            redirect: None,
            volume: mount,
        },
    )
}

/// Hash inside Linux so the linked images do not pass through the bounded diagnostic pipe.
/// # Errors
/// Rejects unclean metadata or any difference from the images read through ext4win.
fn verify_images(session: &mut Session<LiveState>, images: &[LinkedImage]) -> TaskResult<()> {
    let partition = attach_wsl_partition(session)?;
    session.publish(Phase::Intent(Operation::InspectFilesystem))?;
    require_clean_superblock(&wsl_words(&[
        "--exec", "debugfs", "-R", "stats -h", &partition,
    ])?)?;
    wsl_words(&["--exec", "e2fsck", "-f", "-n", &partition])?;
    for image in images {
        let digest = wsl_words(&[
            "--exec",
            "bash",
            "-o",
            "pipefail",
            "-ec",
            r#"debugfs -R "cat /$1" "$2" | sha256sum"#,
            "build-readback",
            &image.path,
            &partition,
        ])?;
        require_image_digest(&digest, &image.sha256)?;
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
