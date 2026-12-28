//! Runs one product's build tool on either system and proves what it built.
use super::{
    linux_path,
    project::{CargoRecipe, Product, Project, Recipe, System},
    wsl_words,
};
use crate::{
    TaskResult,
    cargo::RepositoryCargo,
    fixture,
    process::{run_checked, run_checked_output, sha256_file},
    windows,
};
use core::time::Duration;
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Instant,
};

/// Linux tools admitted before the session acquires storage.
pub(super) struct LinuxTools {
    /// Linux path of the static helper that times a command inside Linux.
    helper: String,
}
impl LinuxTools {
    /// # Errors
    /// Returns a helper build failure or missing Linux tools.
    pub(super) fn admit(root: &Path, project: Project) -> TaskResult<Self> {
        for program in match project {
            Project::Ext4win => ["cargo", "cc"].as_slice(),
            Project::Ripgrep | Project::Nushell => &["rustup", "cc"],
            Project::Godot => &["scons", "c++", "pkg-config", "wayland-scanner"],
        } {
            wsl_words(&["--user", "root", "--exec", program, "--version"])?;
        }
        Ok(Self {
            helper: linux_path(&fixture::executable(root)?)?,
        })
    }
    /// Binds the tools to the measured mount and its Windows view.
    pub(super) fn on_mount(self, mount: &str, share: &Path) -> MountedLinuxTools {
        MountedLinuxTools {
            helper: self.helper,
            mount: mount.to_owned(),
            share: share.to_owned(),
        }
    }
}

/// Linux tools whose sources and outputs are on the measured mount.
pub(super) struct MountedLinuxTools {
    /// See [`LinuxTools::helper`].
    helper: String,
    /// Linux mount point of the session partition.
    mount: String,
    /// The same directory through the Windows file share.
    share: PathBuf,
}
impl MountedLinuxTools {
    /// Starts `env` in the workspace without any inherited Windows or profile variable. The
    /// caller appends further assignments and then the program.
    /// # Errors
    /// Rejects a workspace outside the measured mount.
    fn environment(&self, workspace: &Path) -> TaskResult<Command> {
        let mut command = Command::new("wsl.exe");
        command
            .args(["--user", "root", "--cd", &self.linux(workspace)?])
            .args(["--exec", "/usr/bin/env", "-i", "HOME=/root", "LC_ALL=C"])
            .arg("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::null());
        Ok(command)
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

/// Whether a command is one measured build.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Launch {
    /// Preparation or a version query.
    Plain,
    /// Offline build; inside Linux the helper appends its wall time to the standard output.
    Timed,
}

/// Settings of every measured build. rustc's incremental cache fails without file locks, which
/// the WSL share cannot promise. Godot colors the progress lines that become the receipt when
/// the host sets `CI`, even into a pipe.
const BUILD_ENVIRONMENT: [(&str, &str); 3] = [
    ("CARGO_NET_OFFLINE", "true"),
    ("CARGO_INCREMENTAL", "0"),
    ("NO_COLOR", "1"),
];

/// Operating system whose build tools perform a run.
pub(super) enum Tools {
    /// Tools of the Windows host.
    Windows,
    /// Tools inside the WSL distribution.
    Linux(MountedLinuxTools),
}
impl Tools {
    /// Lets recipes differ by system.
    const fn system(&self) -> System {
        match self {
            Self::Windows => System::Windows,
            Self::Linux(_) => System::Linux,
        }
    }
    /// Maps a path in Cargo's messages to the path Windows uses for the same file.
    fn local(&self, path: PathBuf) -> PathBuf {
        match self {
            Self::Windows => path,
            Self::Linux(linux) => linux.windows(path),
        }
    }
    /// Prepares one program in the workspace. Cargo on Windows accepts only the workspace's
    /// own build configuration.
    /// # Errors
    /// Rejects external Cargo configuration or a Linux workspace outside the measured mount.
    fn command(
        &self,
        workspace: &Path,
        toolchain: Option<&str>,
        launch: Launch,
        program: &str,
        arguments: &[&str],
    ) -> TaskResult<Command> {
        match self {
            Self::Windows => {
                let mut command = if program == "cargo" {
                    RepositoryCargo::admit(workspace)?.command(arguments)
                } else {
                    let mut command = Command::new(program);
                    command.current_dir(workspace).args(arguments);
                    command
                };
                if let Some(toolchain) = toolchain {
                    command.env("RUSTUP_TOOLCHAIN", toolchain);
                }
                if launch == Launch::Timed {
                    command
                        .env_remove(artifact_identity::ENVIRONMENT)
                        .envs(BUILD_ENVIRONMENT);
                }
                Ok(command)
            }
            Self::Linux(linux) => {
                let mut command = linux.environment(workspace)?;
                if let Some(toolchain) = toolchain {
                    command.arg(format!("RUSTUP_TOOLCHAIN={toolchain}"));
                }
                if launch == Launch::Timed {
                    command
                        .args(BUILD_ENVIRONMENT.map(|(name, value)| format!("{name}={value}")))
                        .args([linux.helper.as_str(), "timed-command"]);
                }
                command.arg(program).args(arguments);
                Ok(command)
            }
        }
    }
}

/// Sources and outputs of one product at one location.
#[derive(Clone, Copy)]
pub(super) struct Run<'a> {
    /// Tools that build it.
    tools: &'a Tools,
    /// Measured output.
    product: Product,
    /// How these tools build it.
    recipe: Recipe,
    /// Directory that holds the sources.
    workspace: &'a Path,
    /// Cargo target directory. `SCons` writes into the sources instead.
    directory: &'a Path,
}
impl<'a> Run<'a> {
    /// Binds a product to its tools and paths, or returns `None` when they cannot build it.
    pub(super) fn new(
        tools: &'a Tools,
        product: Product,
        workspace: &'a Path,
        directory: &'a Path,
    ) -> Option<Self> {
        Some(Self {
            tools,
            product,
            recipe: product.recipe(tools.system())?,
            workspace,
            directory,
        })
    }
    /// Target directory that can be redirected to another filesystem, apart from host tools.
    pub(super) fn target(&self) -> Option<PathBuf> {
        match self.recipe {
            Recipe::Cargo(cargo) => Some(self.directory.join(cargo.target)),
            Recipe::Scons(_) => None,
        }
    }
    /// Path that Windows uses for the linked image.
    fn image(&self) -> PathBuf {
        match self.recipe {
            Recipe::Cargo(cargo) => self.directory.join(cargo.target).join(cargo.image),
            Recipe::Scons(scons) => self.workspace.join(scons.image),
        }
    }
    /// Downloads everything that a frozen build needs, outside any measurement.
    /// # Errors
    /// Returns toolchain or dependency download failures.
    pub(super) fn provision(&self) -> TaskResult<()> {
        let Recipe::Cargo(recipe) = self.recipe else {
            return Ok(());
        };
        if let Some(toolchain) = recipe.toolchain {
            run_checked(
                self.tools.command(
                    self.workspace,
                    None,
                    Launch::Plain,
                    "rustup",
                    &[
                        "toolchain",
                        "install",
                        "--profile",
                        "minimal",
                        "--no-self-update",
                        toolchain,
                    ],
                )?,
                "Rust toolchain installation",
            )?;
        }
        run_checked(
            self.tools.command(
                self.workspace,
                recipe.toolchain,
                Launch::Plain,
                "cargo",
                &["fetch", "--locked"],
            )?,
            "dependency fetch",
        )
    }
    /// Identifies the tool that performs the build.
    /// # Errors
    /// Returns a start failure, invalid text or another release than the recipe names.
    fn version(&self) -> TaskResult<String> {
        let (program, argument, toolchain) = match self.recipe {
            Recipe::Cargo(recipe) => ("cargo", "-Vv", recipe.toolchain),
            Recipe::Scons(_) => ("scons", "--version", None),
        };
        let command = self.tools.command(
            self.workspace,
            toolchain,
            Launch::Plain,
            program,
            &[argument],
        )?;
        let output = run_checked_output(command, "build tool version")?;
        let version = String::from_utf8(output.stdout)?;
        if let Some(toolchain) = toolchain
            && !version
                .lines()
                .any(|line| line.strip_prefix("release: ") == Some(toolchain))
        {
            return Err(io::Error::other("Cargo is not the required release").into());
        }
        Ok(version)
    }
    /// Selects the image and its options for one build.
    /// # Errors
    /// Returns an unusable target path or an unknown processor count.
    fn build_arguments(&self) -> TaskResult<(&'static str, Option<&'static str>, Vec<String>)> {
        match self.recipe {
            Recipe::Cargo(recipe) => {
                let directory = match self.tools {
                    Tools::Windows => {
                        let path = windows::tool_path(self.directory.as_os_str())?;
                        if Path::new(&path).canonicalize()? != self.directory {
                            return Err(io::Error::other(
                                "MSVC target path changed the session directory",
                            )
                            .into());
                        }
                        path
                    }
                    Tools::Linux(linux) => linux.linux(self.directory)?,
                };
                let mut arguments: Vec<String> = recipe
                    .selection
                    .iter()
                    .copied()
                    .chain([
                        "--frozen",
                        "--target",
                        recipe.target,
                        "--message-format=json-render-diagnostics",
                        "--target-dir",
                        &directory,
                    ])
                    .map(str::to_owned)
                    .collect();
                if !recipe.compiler_flags.is_empty() {
                    arguments.push("--".to_owned());
                    arguments.extend(recipe.compiler_flags.iter().copied().map(str::to_owned));
                }
                Ok(("cargo", recipe.toolchain, arguments))
            }
            Recipe::Scons(recipe) => {
                let mut arguments: Vec<String> =
                    recipe.options.iter().copied().map(str::to_owned).collect();
                // Cargo's default. The engine's own default leaves one processor unused.
                arguments.push(format!("--jobs={}", thread::available_parallelism()?));
                Ok(("scons", None, arguments))
            }
        }
    }
    /// Runs one build and returns the tool's standard output and wall time in milliseconds.
    /// # Errors
    /// Returns failed compilation or a missing Linux time.
    fn build(&self) -> TaskResult<(Vec<u8>, f64)> {
        let (program, toolchain, arguments) = self.build_arguments()?;
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let mut command = self.tools.command(
            self.workspace,
            toolchain,
            Launch::Timed,
            program,
            &arguments,
        )?;
        command.stderr(Stdio::inherit());
        println!("{:?} build: {command:?}", self.product);
        let start = Instant::now();
        let output = run_checked_output(command, "development build")?;
        let elapsed = start.elapsed();
        match self.tools {
            Tools::Windows => Ok((output.stdout, elapsed.as_secs_f64() * 1000.0)),
            Tools::Linux(_) => timed_output(output.stdout),
        }
    }
    /// Builds once into new outputs without reporting it, so later builds of the product find
    /// the compiler and generator inputs already loaded.
    /// # Errors
    /// See [`Self::measure`].
    pub(super) fn warm_up(&self) -> TaskResult<()> {
        self.time(Build::Clean).map(|_sample| ())
    }
    /// Times a clean build and an unchanged rebuild.
    /// # Errors
    /// Propagates tool configuration, build, receipt or linked image readback failures.
    pub(super) fn measure(&self, volume: &str) -> TaskResult<Measurements> {
        let tool = self.version()?;
        let clean = self.time(Build::Clean)?;
        let unchanged = self.time(Build::Unchanged)?;
        let image = self.image();
        Ok(Measurements {
            volume: volume.to_owned(),
            workspace: self.workspace.to_owned(),
            tool,
            clean,
            unchanged,
            image_bytes: fs::metadata(&image)?.len(),
            image_sha256: sha256_file(&image)?,
            image,
        })
    }
    /// # Errors
    /// Rejects pre-existing clean outputs, failed compilation or an unproven link.
    fn time(&self, phase: Build) -> TaskResult<Sample> {
        if phase == Build::Clean {
            let outputs = match self.recipe {
                Recipe::Cargo(cargo) => [
                    self.directory.join("debug"),
                    self.directory.join(cargo.target).join("debug"),
                ],
                Recipe::Scons(_) => [
                    self.workspace.join("bin"),
                    self.workspace.join(".sconsign.dblite"),
                ],
            };
            for output in outputs {
                if output.try_exists()? {
                    return Err(io::Error::other("clean build requires empty outputs").into());
                }
            }
        }
        let (stdout, elapsed_ms) = self.build()?;
        let receipt = match self.recipe {
            Recipe::Cargo(recipe) => self.cargo_receipt(&recipe, &stdout)?,
            Recipe::Scons(_) => scons_receipt(&stdout, &self.image())?,
        };
        if phase == Build::Clean && !receipt.image_rebuilt {
            return Err(io::Error::other("the clean build did not link the image").into());
        }
        let sample = Sample {
            elapsed_ms,
            receipt,
        };
        println!("{:?} {phase:?}: {sample:?}", self.product);
        Ok(sample)
    }
    /// # Errors
    /// Requires one linked image, with its debug database from the same Cargo unit, at the
    /// expected path and successful completion of Cargo's stream.
    fn cargo_receipt(&self, recipe: &CargoRecipe, stdout: &[u8]) -> TaskResult<Receipt> {
        let (name, kind, manifest) = recipe.unit;
        let manifest = self.workspace.join(manifest).canonicalize()?;
        let image = self.image();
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
            if self.tools.local(manifest_path).canonicalize()? != manifest || linked.is_some() {
                return Err(io::Error::other("unexpected or duplicate build artifact").into());
            }
            let filenames: Vec<_> = filenames
                .into_iter()
                .map(|path| self.tools.local(path))
                .collect();
            output_size(&filenames, &image)?;
            let pdb_bytes = if recipe.pdb {
                Some(output_size(&filenames, &image.with_extension("pdb"))?)
            } else {
                None
            };
            linked = Some((!fresh, pdb_bytes));
        }
        if !finished {
            return Err(io::Error::other("incomplete Cargo build").into());
        }
        let (image_rebuilt, pdb_bytes) =
            linked.ok_or_else(|| io::Error::other("Cargo omitted the linked image"))?;
        Ok(Receipt {
            rebuilt_units,
            image_rebuilt,
            pdb_bytes,
        })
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

/// One location's results. Every location of a comparison builds the same sources with the same
/// release of the build tool, starting without outputs.
#[derive(Serialize)]
pub(super) struct Measurements {
    /// Volume or mount that held the target outputs.
    volume: String,
    /// Sources as the build tool opened them, or their Windows view for Linux tools.
    workspace: PathBuf,
    /// Complete version output of the build tool.
    tool: String,
    /// Build without any outputs.
    clean: Sample,
    /// Immediate repetition without a change.
    unchanged: Sample,
    /// Linked image as Windows opens it.
    pub(super) image: PathBuf,
    /// Its length.
    image_bytes: u64,
    /// Its digest as Windows reads it.
    pub(super) image_sha256: String,
}
impl Measurements {
    /// Selects the lines of the version that do not depend on the host.
    /// # Errors
    /// Rejects output without a release identity.
    pub(super) fn release(&self) -> TaskResult<Vec<&str>> {
        release(&self.tool)
    }
}

/// Cargo prints a release and commit; `SCons` prints one line per installed component.
/// # Errors
/// Rejects output without either form.
fn release(version: &str) -> TaskResult<Vec<&str>> {
    let lines: Vec<_> = version
        .lines()
        .map(str::trim)
        .filter(|line| {
            ["release: ", "commit-hash: ", "SCons: v"]
                .iter()
                .any(|name| line.starts_with(name))
        })
        .collect();
    if lines.is_empty() {
        return Err(io::Error::other("build tool version lacks its release identity").into());
    }
    Ok(lines)
}

/// Expected reuse of outputs on the same source and target paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Build {
    /// No prior outputs are permitted.
    Clean,
    /// Observe any unexpected recompilation without modifying an input.
    Unchanged,
}

/// One timed build.
#[derive(Debug, Serialize)]
struct Sample {
    /// Wall time from process launch through exit, excluding evidence checks.
    elapsed_ms: f64,
    /// Work that the build tool reported.
    #[serde(flatten)]
    receipt: Receipt,
}

/// Work that a build tool reports for one invocation.
#[derive(Debug, Eq, PartialEq, Serialize)]
struct Receipt {
    /// Cargo units, including dependencies and host tools, or compiled `SCons` objects.
    rebuilt_units: usize,
    /// Whether this invocation linked the image.
    image_rebuilt: bool,
    /// Debug database that Cargo reported alongside the image.
    pdb_bytes: Option<u64>,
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

/// Reads the engine's progress lines, which name each object and linked program.
/// # Errors
/// Requires completed targets and a nonempty image.
fn scons_receipt(stdout: &[u8], image: &Path) -> TaskResult<Receipt> {
    let metadata = fs::metadata(image)?;
    let name = image
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("SCons image has no Unicode name"))?;
    let stdout = String::from_utf8_lossy(stdout);
    if !metadata.is_file()
        || metadata.len() == 0
        || !stdout
            .lines()
            .any(|line| line == "scons: done building targets.")
    {
        return Err(io::Error::other("incomplete SCons build").into());
    }
    Ok(Receipt {
        rebuilt_units: stdout
            .lines()
            .filter(|line| line.starts_with("Compiling "))
            .count(),
        image_rebuilt: stdout.lines().any(|line| {
            line.strip_prefix("Linking Program ")
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|path| path.rsplit(['/', '\\']).next())
                == Some(name)
        }),
        pdb_bytes: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::{
        combine_verification_and_cleanup, create_task_directory, remove_task_directory,
    };
    use serde_json::json;

    /// Linux tools report paths and time in their own terms; both must bind to the Windows view.
    /// # Errors
    /// Reports an unbound path, a lost Cargo message or an accepted missing time.
    #[test]
    fn linux_output_maps_to_the_share() -> TaskResult<()> {
        let share = Path::new(r"\\wsl.localhost\Ubuntu\mnt\wsl\volume");
        let linux = LinuxTools {
            helper: "/helper".into(),
        }
        .on_mount("/mnt/wsl/volume", share);
        let image = share.join("inside").join("debug/xtask");
        let translated = linux.linux(&image)?;
        if translated != "/mnt/wsl/volume/inside/debug/xtask"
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
        Ok(())
    }

    /// Hosts and installation paths differ between locations; the release may not.
    /// # Errors
    /// Reports a host-dependent identity or an accepted unknown tool.
    #[test]
    fn tool_release_ignores_the_host() -> TaskResult<()> {
        let windows = "cargo 1\nrelease: 1\ncommit-hash: a\nhost: windows\n";
        if release(windows)? != release("cargo 1\nrelease: 1\ncommit-hash: a\nhost: linux\n")?
            || release(windows)? == release("release: 1\ncommit-hash: b\n")?
            || release(
                "SCons by S. Knight\r\n\tSCons: v4.11.1.b9, 2026\r\n\tSCons path: C:\\a\r\n",
            )? != release("\tSCons: v4.11.1.b9, 2026\n\tSCons path: /opt/a\n")?
            || release("unknown\n").is_ok()
        {
            return Err(io::Error::other("incorrect build tool release comparison").into());
        }
        Ok(())
    }

    /// The Windows template links a console wrapper whose name extends the measured image's.
    /// # Errors
    /// Reports a miscounted object, a confused program or an accepted incomplete build.
    #[test]
    fn scons_evidence_names_the_measured_image() -> TaskResult<()> {
        let temp = std::env::temp_dir();
        let dir = create_task_directory(&temp, "ext4win-scons")?;
        let result = (|| -> TaskResult<()> {
            let image = dir.join("engine.x86_64.exe");
            let done = "scons: done building targets.\r\n";
            let linked = format!(
                "Compiling a.cpp ...\r\nCompiling b.c ...\r\nLinking Program bin\\engine.x86_64.exe ...\r\n{done}"
            );
            if scons_receipt(linked.as_bytes(), &image).is_ok() {
                return Err(io::Error::other("missing SCons image accepted").into());
            }
            fs::write(&image, b"image")?;
            let wrapper = format!("Linking Program bin\\engine.x86_64.console.exe ...\r\n{done}");
            let expected = |rebuilt_units, image_rebuilt| Receipt {
                rebuilt_units,
                image_rebuilt,
                pdb_bytes: None,
            };
            if scons_receipt(linked.as_bytes(), &image)? != expected(2, true)
                || scons_receipt(wrapper.as_bytes(), &image)? != expected(0, false)
                || scons_receipt(b"Compiling a.cpp ...\n", &image).is_ok()
            {
                return Err(io::Error::other("incorrect SCons build evidence").into());
            }
            Ok(())
        })();
        combine_verification_and_cleanup(
            result,
            remove_task_directory(&temp, &dir, "ext4win-scons"),
        )
    }

    /// Use a dependency-free cdylib so the portable Windows gate can exercise
    /// real Cargo output placement and freshness without requiring a WDK.
    /// # Errors
    /// Reports an incorrect rebuild, a reused clean directory or an unbound receipt.
    #[test]
    fn cargo_evidence_tracks_the_staged_driver() -> TaskResult<()> {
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
            run_checked_output(
                RepositoryCargo::admit(&workspace)?.command(&["generate-lockfile", "--offline"]),
                "fixture lockfile",
            )?;
            let directory = dir.canonicalize()?.join("outputs");
            fs::create_dir(&directory)?;
            let run = Run::new(&Tools::Windows, Product::Driver, &workspace, &directory)
                .ok_or_else(|| io::Error::other("Windows cannot build the driver"))?;
            let Recipe::Cargo(recipe) = run.recipe else {
                return Err(io::Error::other("the driver is not a Cargo product").into());
            };
            let measured = run.measure("fixture")?;
            let image = run.image();
            if !measured.clean.receipt.image_rebuilt
                || measured.clean.receipt.rebuilt_units != 1
                || measured.unchanged.receipt.image_rebuilt
                || measured.unchanged.receipt.rebuilt_units != 0
                || measured.clean.receipt.pdb_bytes != measured.unchanged.receipt.pdb_bytes
                || measured.image_sha256 != sha256_file(&image)?
                || run.time(Build::Clean).is_ok()
            {
                return Err(io::Error::other("incorrect Cargo rebuild evidence").into());
            }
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
                if run.cargo_receipt(&recipe, stream.as_bytes()).is_ok() {
                    return Err(io::Error::other("incomplete driver outputs accepted").into());
                }
            }
            Ok(())
        })();
        combine_verification_and_cleanup(
            result,
            remove_task_directory(&temp, &dir, "ext4win-build"),
        )
    }
}
