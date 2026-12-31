//! Projects whose development builds are timed, and how each system builds them.
use crate::{TaskResult, process::run_checked, production::SourceSnapshot, session::SessionId};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsStr,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

/// Every COFF link uses the Rust toolchain's own linker to write the image and its debug
/// database directly, independently of the host's MSVC PDB writer.
const LINKER_CONFIGURATION: &str = "target.x86_64-pc-windows-msvc.linker='rust-lld'";
/// Release that builds the pinned upstream Rust projects on both systems. Nushell names it in
/// its own toolchain file.
const UPSTREAM_RUST: &str = "1.98.1";

/// Independently schedulable project. Hosted jobs have a time and disk limit that all projects
/// together exceed, so each one owns its session.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(in crate::live::owner) enum Project {
    /// This repository's driver and Linux task runner.
    Ext4win,
    /// Small Cargo workspace.
    Ripgrep,
    /// Large Cargo workspace with native dependencies.
    Nushell,
    /// C and C++ sources built by `SCons`, with outputs inside the source tree.
    Godot,
}
impl Project {
    /// Every project under its command-line name.
    const NAMES: [(&'static str, Self); 4] = [
        ("ext4win", Self::Ext4win),
        ("ripgrep", Self::Ripgrep),
        ("nushell", Self::Nushell),
        ("godot", Self::Godot),
    ];
    /// # Errors
    /// Rejects any other spelling and lists the accepted names.
    pub(super) fn parse(name: &OsStr) -> io::Result<Self> {
        super::named("build benchmark project", &Self::NAMES, name)
    }
    /// Linked outputs, each timed separately.
    pub(super) const fn products(self) -> &'static [Product] {
        match self {
            Self::Ext4win => &[Product::Driver, Product::Portable],
            Self::Ripgrep => &[Product::Ripgrep],
            Self::Nushell => &[Product::Nushell],
            Self::Godot => &[Product::Godot],
        }
    }
    /// Capacity for the sources and all outputs of one location. Tools inside Linux also keep
    /// host outputs and a warm-up build there.
    pub(in crate::live::owner) const fn disk_bytes(self) -> u64 {
        match self {
            Self::Ext4win | Self::Ripgrep | Self::Godot => 4 << 30,
            Self::Nushell => 16 << 30,
        }
    }
    /// Pinned release of a project that this repository does not own.
    const fn upstream(self) -> Option<Upstream> {
        match self {
            Self::Ext4win => None,
            Self::Ripgrep => Some(Upstream {
                repository: "https://github.com/BurntSushi/ripgrep",
                release: "16.0.0",
                commit: "669cb4c755db20b26c3af3d923c042ae224c7496",
            }),
            Self::Nushell => Some(Upstream {
                repository: "https://github.com/nushell/nushell",
                release: "0.118.0",
                commit: "9d9b5bd62f818f160df11c0e6cea6482fb7459d0",
            }),
            Self::Godot => Some(Upstream {
                repository: "https://github.com/godotengine/godot",
                release: "4.8-stable",
                commit: "6b1d9928daae3867beddb1110a99468b4b09cf34",
            }),
        }
    }
}

/// Operating system whose tools perform a run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum System {
    /// Tools of the Windows host, on any volume it can open.
    Windows,
    /// Tools inside the WSL distribution.
    Linux,
}

/// Linked output whose development build is timed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Product {
    /// Windows driver library, which only Windows tools can build.
    Driver,
    /// This task runner for Linux, linked by the toolchain's own linker on either system.
    Portable,
    /// Command-line search tool, native to each system.
    Ripgrep,
    /// Shell, native to each system.
    Nushell,
    /// Debug export template of the engine, native to each system.
    Godot,
}
impl Product {
    /// Name in reports and of the directories that hold the outputs.
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Driver => "driver",
            Self::Portable => "xtask-linux",
            Self::Ripgrep => "ripgrep",
            Self::Nushell => "nushell",
            Self::Godot => "godot",
        }
    }
    /// Whether loading the compiler for the first time would be a visible part of one build.
    pub(super) const fn needs_warm_up(self) -> bool {
        match self {
            Self::Driver | Self::Portable | Self::Ripgrep => true,
            Self::Nushell | Self::Godot => false,
        }
    }
    /// How the system's tools build this output, or `None` when they cannot.
    pub(super) const fn recipe(self, system: System) -> Option<Recipe> {
        Some(match (self, system) {
            (Self::Driver, System::Windows) => Recipe::Cargo(CargoRecipe {
                target: "x86_64-pc-windows-msvc",
                image: "debug/ext4win.dll",
                pdb: true,
                unit: ("ext4win", "cdylib", "crates/ext4-driver/Cargo.toml"),
                // Cargo passes trailing flags only to the measured driver library.
                selection: &["rustc", "--package", "ext4win", "--lib"],
                compiler_flags: &["-Clinker=rust-lld"],
                toolchain: None,
            }),
            (Self::Driver, System::Linux) => return None,
            (Self::Portable, _) => Recipe::Cargo(CargoRecipe {
                target: "x86_64-unknown-linux-musl",
                image: "debug/xtask",
                pdb: false,
                unit: ("xtask", "bin", "tools/xtask/Cargo.toml"),
                selection: &["build", "--package", "xtask", "--bin", "xtask"],
                compiler_flags: &[],
                toolchain: None,
            }),
            (Self::Ripgrep, System::Windows) => Recipe::Cargo(CargoRecipe {
                target: "x86_64-pc-windows-msvc",
                image: "debug/rg.exe",
                pdb: true,
                unit: ("rg", "bin", "Cargo.toml"),
                selection: &[
                    "build",
                    "--package",
                    "ripgrep",
                    "--bin",
                    "rg",
                    "--config",
                    LINKER_CONFIGURATION,
                ],
                compiler_flags: &[],
                toolchain: Some(UPSTREAM_RUST),
            }),
            (Self::Ripgrep, System::Linux) => Recipe::Cargo(CargoRecipe {
                target: "x86_64-unknown-linux-gnu",
                image: "debug/rg",
                pdb: false,
                unit: ("rg", "bin", "Cargo.toml"),
                selection: &["build", "--package", "ripgrep", "--bin", "rg"],
                compiler_flags: &[],
                toolchain: Some(UPSTREAM_RUST),
            }),
            (Self::Nushell, System::Windows) => Recipe::Cargo(CargoRecipe {
                target: "x86_64-pc-windows-msvc",
                image: "debug/nu.exe",
                pdb: true,
                unit: ("nu", "bin", "Cargo.toml"),
                selection: &[
                    "build",
                    "--package",
                    "nu",
                    "--bin",
                    "nu",
                    "--config",
                    LINKER_CONFIGURATION,
                ],
                compiler_flags: &[],
                toolchain: Some(UPSTREAM_RUST),
            }),
            (Self::Nushell, System::Linux) => Recipe::Cargo(CargoRecipe {
                target: "x86_64-unknown-linux-gnu",
                image: "debug/nu",
                pdb: false,
                unit: ("nu", "bin", "Cargo.toml"),
                selection: &["build", "--package", "nu", "--bin", "nu"],
                compiler_flags: &[],
                toolchain: Some(UPSTREAM_RUST),
            }),
            // The disabled drivers need SDK archives that the sources do not contain.
            (Self::Godot, System::Windows) => Recipe::Scons(SconsRecipe {
                image: "bin/godot.windows.template_debug.x86_64.exe",
                options: &[
                    "platform=windows",
                    "target=template_debug",
                    "accesskit=no",
                    "angle=no",
                    "d3d12=no",
                    "progress=no",
                ],
            }),
            (Self::Godot, System::Linux) => Recipe::Scons(SconsRecipe {
                image: "bin/godot.linuxbsd.template_debug.x86_64",
                options: &[
                    "platform=linuxbsd",
                    "target=template_debug",
                    "accesskit=no",
                    "progress=no",
                ],
            }),
        })
    }
}

/// Build tool of one output on one system.
#[derive(Clone, Copy, Debug)]
pub(super) enum Recipe {
    /// Outputs go to a chosen Cargo target directory.
    Cargo(CargoRecipe),
    /// Outputs go into the source tree.
    Scons(SconsRecipe),
}

/// Frozen Cargo development build of one image.
#[derive(Clone, Copy, Debug)]
pub(super) struct CargoRecipe {
    /// Target triple and Cargo's output directory for it.
    pub(super) target: &'static str,
    /// Linked image relative to the target triple directory.
    pub(super) image: &'static str,
    /// Whether the linker writes a debug database next to the image.
    pub(super) pdb: bool,
    /// Cargo target name and kind of the linked image, and its package manifest.
    pub(super) unit: (&'static str, &'static str, &'static str),
    /// Cargo arguments that select the image, before the common options.
    pub(super) selection: &'static [&'static str],
    /// Trailing flags for the compiler of the selected target.
    pub(super) compiler_flags: &'static [&'static str],
    /// Toolchain release, or `None` for the one this repository pins.
    pub(super) toolchain: Option<&'static str>,
}

/// `SCons` build of one image.
#[derive(Clone, Copy, Debug)]
pub(super) struct SconsRecipe {
    /// Linked image relative to the source tree.
    pub(super) image: &'static str,
    /// Command-line variables that select the image.
    pub(super) options: &'static [&'static str],
}

/// Release of an external repository, identified by its commit.
#[derive(Clone, Copy, Debug, Serialize)]
pub(super) struct Upstream {
    /// Clone address.
    repository: &'static str,
    /// Name of the release for readers of the report.
    release: &'static str,
    /// Commit that the release tag names.
    commit: &'static str,
}
impl Upstream {
    /// Fetches the release once and restores its exact files in the reusable checkout.
    /// # Errors
    /// Returns Git failures, including an unreachable commit.
    fn checkout(self, root: &Path) -> TaskResult<PathBuf> {
        let directory = root.join("target/benchmark-sources").join(self.commit);
        fs::create_dir_all(&directory)?;
        let git = |arguments: &[&str]| {
            let mut command = Command::new("git");
            command.arg("-C").arg(&directory).args(arguments);
            command
        };
        run_checked(git(&["init", "--quiet"]), "upstream source initialization")?;
        // Both systems build one set of bytes, and Windows may not permit symbolic links.
        for (name, value) in [
            ("core.autocrlf", "false"),
            ("core.symlinks", "false"),
            ("core.longpaths", "true"),
        ] {
            run_checked(git(&["config", name, value]), "upstream source settings")?;
        }
        let object = format!("{}^{{commit}}", self.commit);
        if !git(&["cat-file", "-e", &object]).output()?.status.success() {
            run_checked(
                git(&[
                    "fetch",
                    "--quiet",
                    "--depth",
                    "1",
                    self.repository,
                    self.commit,
                ]),
                "upstream source fetch",
            )?;
        }
        run_checked(
            git(&["checkout", "--quiet", "--detach", "--force", self.commit]),
            "upstream source checkout",
        )?;
        Ok(directory)
    }
}

/// Directory beside the repository that holds one session's staged upstream sources on NTFS.
/// Cargo would apply this repository's configuration to a workspace inside it.
/// # Errors
/// Rejects a repository at a volume root.
pub(super) fn staging_directory(root: &Path, id: &SessionId) -> io::Result<PathBuf> {
    Ok(root
        .parent()
        .ok_or_else(|| io::Error::other("repository has no parent directory"))?
        .join(format!("ext4win-build-{}", id.as_str())))
}

/// All locations build one fixed checkout independently of the measured driver.
pub(super) struct Sources {
    /// Workload revision shared by baseline and candidate measurements.
    upstream: Upstream,
    /// Session-independent, detached input directory.
    checkout: PathBuf,
    /// Verified tracked files to copy onto each filesystem.
    snapshot: SourceSnapshot,
    /// Separate digest of the driver under test.
    driver: SourceSnapshot,
}
impl Sources {
    /// Prepares sources before the session acquires storage.
    /// # Errors
    /// Returns download or file read failures.
    pub(super) fn acquire(
        root: &Path,
        project: Project,
        repository: SourceSnapshot,
    ) -> TaskResult<Self> {
        let Some(upstream) = project.upstream() else {
            return Ok(Self::Repository(repository));
        };
        let checkout = upstream.checkout(root)?;
        Ok(Self::Upstream {
            upstream,
            snapshot: SourceSnapshot::of_checkout(&checkout)?,
            checkout,
        })
    }
    /// Copies the files into a new directory and reads them back.
    /// # Errors
    /// Returns copy failures or different contents.
    pub(super) fn stage(&self, root: &Path, destination: &Path) -> TaskResult<()> {
        match self {
            Self::Repository(snapshot) => snapshot.stage(root, destination),
            Self::Upstream {
                checkout, snapshot, ..
            } => snapshot.stage_checkout(checkout, destination),
        }
    }
    /// # Errors
    /// Rejects repository sources that no longer match the signed driver.
    pub(super) fn require_unchanged(&self, root: &Path) -> TaskResult<()> {
        match self {
            Self::Repository(snapshot) => snapshot.require_unchanged(root),
            Self::Upstream { .. } => Ok(()),
        }
    }
    /// Release and digest for the report.
    /// # Errors
    /// Returns digest formatting or serialization failures.
    pub(super) fn describe(&self) -> TaskResult<serde_json::Value> {
        let (upstream, snapshot) = match self {
            Self::Repository(snapshot) => (None, snapshot),
            Self::Upstream {
                upstream, snapshot, ..
            } => (Some(upstream), snapshot),
        };
        Ok(serde_json::json!({
            "upstream": upstream, "snapshot_sha256": snapshot.hex_digest()?,
        }))
    }
}
