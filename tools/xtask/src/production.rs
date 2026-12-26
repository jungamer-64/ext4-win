use crate::{
    TaskResult,
    cargo::RepositoryCargo,
    development::{verify_driver, verify_portable},
    interop::{
        verify_htree_interop, verify_journal_fixture_provenance, verify_journal_interop,
        verify_ro_interop,
    },
    process::{
        combine_verification_and_cleanup, create_task_directory, remove_task_directory,
        require_file, run_checked, run_checked_output, sha256_bytes, sha256_file,
    },
};
use alloc::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use artifact_identity::{ArtifactIdentity, BuildIdentity};
use core::fmt::Write as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::OsStr,
    fs::{self, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::{self as host_process, Command},
    time::{SystemTime, UNIX_EPOCH},
};

/// Cargo encoded-rustflags field separator.
const ENCODED_RUSTFLAGS_SEPARATOR: &str = "\u{1f}";

/// Complete compiler flags of the production build, recorded verbatim in its manifest.
///
/// `CARGO_ENCODED_RUSTFLAGS` replaces every configured rustflags source, so this list also
/// carries the static CRT selection of the repository's MSVC target configuration.
const PRODUCTION_RUSTFLAGS: [&str; 3] = ["-C", "target-feature=+crt-static", "--emit=llvm-ir,link"];

/// Four-component Windows SDK/WDK directory version used to order installed toolsets.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct WindowsKitVersion([u32; 4]);

impl WindowsKitVersion {
    /// Parses the exact numeric directory form used below `Windows Kits\\10\\bin`.
    fn parse(value: &str) -> Option<Self> {
        let mut components = value.split('.');
        let mut parsed = [0_u32; 4];
        for component in &mut parsed {
            *component = components.next()?.parse().ok()?;
        }
        if components.next().is_some() {
            return None;
        }
        Some(Self(parsed))
    }
}

/// Creates a process- and instant-bound identity for one production build.
///
/// # Errors
///
/// Returns an error when the system clock predates the Unix epoch or the digest encodes the
/// developer-build sentinel.
fn create_artifact_identity(repository_root: &Path) -> TaskResult<ArtifactIdentity> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let mut hasher = Sha256::new();
    hasher.update(elapsed.as_nanos().to_le_bytes());
    hasher.update(host_process::id().to_le_bytes());
    hasher.update(repository_root.as_os_str().to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let bits = digest
        .get(..16)
        .ok_or_else(|| io::Error::other("SHA-256 digest is shorter than an artifact identity"))?;
    Ok(ArtifactIdentity::from_bits(<[u8; 16]>::try_from(bits)?)?)
}

/// Returns the exact record text that the production build embeds for `identity`.
///
/// # Errors
///
/// Returns an error only if the record is not UTF-8, which its ASCII encoding excludes.
fn identity_record(identity: BuildIdentity) -> TaskResult<String> {
    Ok(String::from_utf8(identity.record().to_vec())?)
}

/// Digest of all version-controlled and untracked source inputs to a production build.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct SourceSnapshot([u8; 32]);

impl SourceSnapshot {
    /// Binds completed verification work to the source digest observed before its first gate.
    ///
    /// # Errors
    ///
    /// Returns snapshot or verification failures, or rejects source changes during verification.
    /// The caller must recheck the returned digest before publishing later build artifacts.
    fn verify<T>(
        repository_root: &Path,
        verification: impl FnOnce() -> TaskResult<T>,
    ) -> TaskResult<(Self, T)> {
        let snapshot = source_snapshot(repository_root)?;
        let result = verification()?;
        snapshot.require_unchanged(repository_root)?;
        Ok((snapshot, result))
    }

    /// Requires later build or publication work to retain this verification's source identity.
    ///
    /// # Errors
    ///
    /// Returns snapshot failures or rejects any source digest different from this observation.
    pub(crate) fn require_unchanged(&self, repository_root: &Path) -> TaskResult<()> {
        if *self != source_snapshot(repository_root)? {
            return Err(io::Error::other(
                "source inputs changed while the production artifact gate was running",
            )
            .into());
        }
        Ok(())
    }

    /// Copies just the signed build's inputs into a fresh workspace. Reopen the
    /// destination through its filesystem before trusting it as a build source.
    /// # Errors
    /// Rejects path escapes, an existing workspace, copy failures or a different digest.
    #[cfg(any(windows, test))]
    pub(crate) fn stage(&self, repository: &Path, destination: &Path) -> TaskResult<()> {
        self.stage_listing(&source_listing(repository)?, repository, destination)
    }

    /// Records every tracked file of a checkout that this repository does not own.
    /// # Errors
    /// Returns Git or file read failures.
    #[cfg(windows)]
    pub(crate) fn of_checkout(checkout: &Path) -> TaskResult<Self> {
        let listing = tracked_listing(checkout)?;
        snapshot_tree(checkout, source_snapshot_paths(&listing)?)
    }

    /// Copies every tracked file of the recorded checkout, with the guarantees of [`Self::stage`].
    /// # Errors
    /// See [`Self::stage`].
    #[cfg(windows)]
    pub(crate) fn stage_checkout(&self, checkout: &Path, destination: &Path) -> TaskResult<()> {
        self.stage_listing(&tracked_listing(checkout)?, checkout, destination)
    }

    /// # Errors
    /// See [`Self::stage`].
    #[cfg(any(windows, test))]
    fn stage_listing(&self, listing: &[u8], source: &Path, destination: &Path) -> TaskResult<()> {
        let paths = source_snapshot_paths(listing)?;
        fs::create_dir(destination)?;
        for relative in &paths {
            let path = Path::new(relative);
            if !path
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)))
            {
                return Err(io::Error::other("invalid relative source path").into());
            }
            let source = source.join(path);
            if !source.is_file() {
                continue;
            }
            let copy = destination.join(path);
            fs::create_dir_all(
                copy.parent()
                    .ok_or_else(|| io::Error::other("missing source parent"))?,
            )?;
            fs::File::create_new(copy)?.write_all(&fs::read(source)?)?;
        }
        if snapshot_tree(destination, paths)? != *self {
            return Err(
                io::Error::other("staged sources differ from the recorded snapshot").into(),
            );
        }
        Ok(())
    }

    /// Formats the exact source digest recorded in a production manifest.
    ///
    /// # Errors
    ///
    /// Returns an error only when hexadecimal formatting fails.
    pub(crate) fn hex_digest(&self) -> TaskResult<String> {
        let mut output = String::with_capacity(64);
        for byte in self.0 {
            write!(&mut output, "{byte:02X}")?;
        }
        Ok(output)
    }
}

/// Exact output paths belonging to one production build.
#[derive(Debug)]
struct ProductionArtifacts {
    /// Release LLVM IR emitted by rustc.
    ir: PathBuf,
    /// Final-image link map emitted by the driver linker.
    link_map: PathBuf,
    /// Signed driver image copied into the cargo-wdk package.
    driver: PathBuf,
    /// Signed catalog copied into the cargo-wdk package.
    catalog: PathBuf,
    /// Installation metadata copied into the cargo-wdk package.
    inf: PathBuf,
}

/// Immutable analyzer inputs copied from one cryptographically re-verified production bundle.
#[derive(Debug)]
struct SealedProductionArtifacts {
    /// Private copies consumed by the reachability analyzer.
    artifacts: ProductionArtifacts,
    /// SHA-256 of the LLVM IR copy before analyzer execution.
    ir_hash: String,
    /// SHA-256 of the map copy before analyzer execution.
    map_hash: String,
    /// SHA-256 of the signed driver copy before analyzer execution.
    driver_hash: String,
    /// SHA-256 of the signed catalog copy before analyzer execution.
    catalog_hash: String,
    /// SHA-256 of the installation metadata copy before analyzer execution.
    inf_hash: String,
    /// Complete, unchanged license documents carried by this exact bundle.
    licenses: Vec<SealedLicenseDocument>,
}

/// One source license document with its bundle-relative name and admitted digest.
#[derive(Debug)]
struct SealedLicenseDocument {
    /// Portable path recorded in the production manifest.
    name: String,
    /// Private snapshot that accompanies the signed package.
    path: PathBuf,
    /// SHA-256 of the verbatim source document.
    hash: String,
}

/// Cargo's resolved package and dependency evidence for the production target.
#[derive(Deserialize)]
struct LicenseMetadata {
    /// Packages identified by Cargo rather than a separately maintained dependency list.
    packages: Vec<LicensePackage>,
    /// Dependency edges after target selection and feature unification.
    resolve: LicenseResolution,
}

/// Source location and declared license belonging to one Cargo package.
#[derive(Deserialize)]
struct LicensePackage {
    /// Cargo's unambiguous package identity.
    id: String,
    /// Published package name.
    name: String,
    /// Resolved package version.
    version: String,
    /// Registry or Git provenance; absent for repository-owned packages.
    source: Option<String>,
    /// SPDX expression declared by the source package.
    license: Option<String>,
    /// Explicit document selected by the package manifest, if any.
    license_file: Option<PathBuf>,
    /// Manifest whose directory owns the source package.
    manifest_path: PathBuf,
}

/// Resolved nodes used to find the driver's normal dependency closure.
#[derive(Deserialize)]
struct LicenseResolution {
    /// Each resolved package's dependency edges.
    nodes: Vec<LicenseNode>,
}

/// Cargo package node and its dependency classifications.
#[derive(Deserialize)]
struct LicenseNode {
    /// Identity shared with the package table.
    id: String,
    /// Dependencies selected for this package.
    deps: Vec<LicenseDependency>,
}

/// One package dependency, possibly participating in more than one Cargo kind.
#[derive(Deserialize)]
struct LicenseDependency {
    /// Target package identity.
    pkg: String,
    /// Normal, build, and development edge classifications.
    dep_kinds: Vec<LicenseDependencyKind>,
}

/// Cargo uses a null kind for a normal dependency edge.
#[derive(Deserialize)]
struct LicenseDependencyKind {
    /// Named build/development kind or absent normal kind.
    kind: Option<String>,
}

/// Atomically published production bundle whose signed artifacts passed the artifact gate.
#[derive(Debug)]
pub(crate) struct VerifiedProductionBundle {
    /// Source identity the artifacts were built from, retained across installation/activation.
    pub(crate) source: SourceSnapshot,
    /// Exact atomically published bundle directory.
    directory: PathBuf,
    /// Build-generated identity embedded in the signed driver and directory name.
    artifact_id: ArtifactIdentity,
    /// Hash of the exact signed SYS admitted by the production gate.
    driver_hash: String,
    /// Hash of the exact signed catalog admitted by the production gate.
    catalog_hash: String,
    /// Hash of the exact installation metadata admitted by the production gate.
    inf_hash: String,
}

impl VerifiedProductionBundle {
    /// Returns the exact published directory passed to downstream artifact consumers.
    pub(crate) fn as_path(&self) -> &Path {
        &self.directory
    }

    /// Returns the exact embedded artifact identity established during production verification.
    pub(crate) fn artifact_id(&self) -> ArtifactIdentity {
        self.artifact_id
    }

    /// Returns the admitted signed-driver digest without reparsing the published manifest.
    pub(crate) fn driver_hash(&self) -> &str {
        &self.driver_hash
    }

    /// Returns the admitted signed-catalog digest without reparsing the published manifest.
    pub(crate) fn catalog_hash(&self) -> &str {
        &self.catalog_hash
    }

    /// Returns the admitted installation-metadata digest without reparsing the published manifest.
    pub(crate) fn inf_hash(&self) -> &str {
        &self.inf_hash
    }
}

impl SealedProductionArtifacts {
    /// Rechecks the sealed analyzer inputs, signed package, installation metadata and licenses.
    ///
    /// # Errors
    ///
    /// Returns the first read, hashing or digest mismatch error across the IR, link map, driver,
    /// catalog, INF and every sealed license document.
    fn verify_unchanged(&self) -> TaskResult<()> {
        verify_sha256(&self.artifacts.ir, &self.ir_hash, "sealed LLVM IR")?;
        verify_sha256(&self.artifacts.link_map, &self.map_hash, "sealed link map")?;
        verify_sha256(
            &self.artifacts.driver,
            &self.driver_hash,
            "sealed signed driver",
        )?;
        verify_sha256(
            &self.artifacts.catalog,
            &self.catalog_hash,
            "sealed signed catalog",
        )?;
        verify_sha256(
            &self.artifacts.inf,
            &self.inf_hash,
            "sealed driver installation metadata",
        )?;
        for document in &self.licenses {
            verify_sha256(&document.path, &document.hash, "sealed license document")?;
        }
        Ok(())
    }
}

/// Rejects hosts that cannot build and sign the production driver package.
///
/// # Errors
///
/// Returns `Unsupported` on non-Windows hosts.
fn require_production_host() -> TaskResult<()> {
    if !cfg!(target_os = "windows") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "production driver verification requires a Windows host with MSVC and the WDK",
        )
        .into());
    }
    Ok(())
}

/// Accepts the signed bundle only if its source matches the snapshot checked by the
/// local release gates. CI assembles its evidence separately for a single commit.
/// # Errors
///
/// Returns an error on non-Windows hosts, any portable, driver or interoperability gate failure,
/// any bundle failure, or a source change between the gates and the bundle build.
pub(crate) fn verify_production_driver(repository_root: &Path) -> TaskResult<()> {
    require_production_host()?;
    let (gated_source, ()) = SourceSnapshot::verify(repository_root, || {
        verify_portable(repository_root)?;
        verify_driver(repository_root)?;
        verify_journal_fixture_provenance(repository_root)?;
        verify_journal_interop(repository_root)?;
        verify_htree_interop(repository_root)?;
        verify_ro_interop(repository_root)
    })?;
    let bundle = build_verified_production_bundle(repository_root)?;
    if bundle.source != gated_source {
        return Err(io::Error::other(
            "source inputs changed between the release gates and the production bundle build",
        )
        .into());
    }
    println!("production release gates: PASS");
    Ok(())
}

/// Builds, signs and analyzes one production package and returns its published evidence bundle.
///
/// The bundle establishes artifact properties only: Authenticode and catalog membership,
/// production-root reachability, and the source snapshot it was built from. Source gates are not
/// run here; `verify_production_driver` binds them locally, and CI binds them through the
/// aggregate verification job for the same commit.
///
/// # Errors
///
/// Returns an error on non-Windows hosts, external Cargo configuration, WDK, signing,
/// reachability, identity, source-drift, or publication failure.
pub(crate) fn build_verified_production_bundle(
    repository_root: &Path,
) -> TaskResult<VerifiedProductionBundle> {
    require_production_host()?;
    let source_before = source_snapshot(repository_root)?;
    let cargo = RepositoryCargo::admit(repository_root)?;
    let identity = create_artifact_identity(repository_root)?;
    build_production_driver(&cargo, &identity)?;
    let artifacts = locate_production_artifacts(repository_root, &identity)?;
    let signed_driver_hash = verify_final_signed_artifact(&artifacts.driver, "production driver")?;
    let signed_catalog_hash =
        verify_final_signed_artifact(&artifacts.catalog, "production catalog")?;
    let cataloged_driver_hash = verify_catalog_member(
        &artifacts.catalog,
        &signed_catalog_hash,
        &artifacts.driver,
        "production driver",
    )?;
    if cataloged_driver_hash != signed_driver_hash {
        return Err(io::Error::other(
            "signed driver changed between Authenticode and catalog membership verification",
        )
        .into());
    }
    let cataloged_inf_hash = verify_catalog_member(
        &artifacts.catalog,
        &signed_catalog_hash,
        &artifacts.inf,
        "installation metadata",
    )?;
    let snapshot_directory =
        create_task_directory(repository_root, "production-artifact-snapshot")?;
    let verification = (|| -> TaskResult<SealedProductionArtifacts> {
        let sealed = seal_production_artifacts(
            &cargo,
            &artifacts,
            &snapshot_directory,
            &signed_driver_hash,
        )?;
        if sealed.catalog_hash != signed_catalog_hash {
            return Err(io::Error::other(
                "signed catalog changed after final Authenticode verification and before analyzer sealing",
            )
            .into());
        }
        if sealed.inf_hash != cataloged_inf_hash {
            return Err(io::Error::other(
                "installation metadata changed after catalog membership verification and before analyzer sealing",
            )
            .into());
        }
        run_production_reachability(&cargo, &sealed.artifacts)?;
        sealed.verify_unchanged()?;
        verify_sha256(
            &artifacts.driver,
            &signed_driver_hash,
            "final signed production driver",
        )?;
        verify_sha256(
            &artifacts.catalog,
            &signed_catalog_hash,
            "final signed production catalog",
        )?;
        verify_sha256(
            &artifacts.inf,
            &sealed.inf_hash,
            "final production installation metadata",
        )?;
        Ok(sealed)
    })();
    let sealed = match verification {
        Ok(sealed) => sealed,
        Err(verification_error) => {
            let cleanup = remove_task_directory(
                repository_root,
                &snapshot_directory,
                "production-artifact-snapshot",
            );
            return combine_verification_and_cleanup(Err(verification_error), cleanup);
        }
    };
    let publication = (|| -> TaskResult<PathBuf> {
        source_before.require_unchanged(repository_root)?;
        write_production_manifest(
            &cargo,
            &snapshot_directory,
            &identity,
            &source_before,
            &sealed,
        )?;
        publish_verified_bundle(repository_root, &snapshot_directory, &identity)
    })();
    let bundle_directory = match publication {
        Ok(bundle_directory) => bundle_directory,
        Err(publication_error) => {
            let cleanup = remove_task_directory(
                repository_root,
                &snapshot_directory,
                "production-artifact-snapshot",
            );
            return combine_verification_and_cleanup(Err(publication_error), cleanup);
        }
    };

    let bundle = VerifiedProductionBundle {
        source: source_before,
        directory: bundle_directory,
        artifact_id: identity,
        driver_hash: sealed.driver_hash,
        catalog_hash: sealed.catalog_hash,
        inf_hash: sealed.inf_hash,
    };
    println!("production artifact bundle: PASS");
    println!("identity: {}", bundle.artifact_id());
    println!("bundle: {}", bundle.as_path().display());
    println!("LLVM IR: ext4win.ll ({})", sealed.ir_hash);
    println!("link map: ext4win.map ({})", sealed.map_hash,);
    println!("signed driver: ext4win.sys ({})", bundle.driver_hash());
    println!("signed catalog: ext4win.cat ({})", bundle.catalog_hash());
    println!("installation metadata: ext4win.inf ({})", bundle.inf_hash());
    Ok(bundle)
}

/// Invokes cargo-wdk from the sole driver package with child-local build identity and flags.
///
/// # Errors
///
/// Returns an error when cargo-wdk cannot start or exits unsuccessfully.
fn build_production_driver(cargo: &RepositoryCargo, identity: &ArtifactIdentity) -> TaskResult<()> {
    let encoded_rustflags = PRODUCTION_RUSTFLAGS.join(ENCODED_RUSTFLAGS_SEPARATOR);
    let mut command = cargo.package_command(
        &Path::new("crates").join("ext4-driver"),
        &[
            "wdk",
            "build",
            "--profile",
            "release",
            "--locked",
            "--verify-signature",
        ],
    );
    command
        .env(artifact_identity::ENVIRONMENT, identity.to_string())
        .env("CARGO_ENCODED_RUSTFLAGS", encoded_rustflags)
        .env_remove("RUSTFLAGS");
    run_checked(command, "signed production driver build")?;
    Ok(())
}

/// Finds the fixed linker and package outputs and the only LLVM IR carrying this build's identity.
///
/// # Errors
///
/// Returns an error when a fixed artifact is missing, traversal fails, or the identity does not
/// select exactly one LLVM IR file.
fn locate_production_artifacts(
    repository_root: &Path,
    identity: &ArtifactIdentity,
) -> TaskResult<ProductionArtifacts> {
    let release_root = repository_root.join("target").join("release");
    let package_root = release_root.join("ext4win_package");
    let link_map = release_root.join("deps").join("ext4win.map");
    let driver = package_root.join("ext4win.sys");
    let catalog = package_root.join("ext4win.cat");
    let inf = package_root.join("ext4win.inf");
    require_file(&link_map, "driver linker map")?;
    require_file(&driver, "cargo-wdk signed package driver")?;
    require_file(&catalog, "cargo-wdk signed package catalog")?;
    require_file(&inf, "cargo-wdk package installation metadata")?;

    let marker = identity_record(BuildIdentity::Production(*identity))?;
    let mut matching_ir = Vec::new();
    collect_identity_ir(&release_root, &marker, &mut matching_ir)?;
    if matching_ir.len() != 1 {
        return Err(io::Error::other(format!(
            "expected exactly one release ext4win.ll with identity {identity}; found {}",
            matching_ir.len()
        ))
        .into());
    }
    let ir = matching_ir
        .pop()
        .ok_or_else(|| io::Error::other("identity-bearing LLVM IR disappeared"))?;
    Ok(ProductionArtifacts {
        ir,
        link_map,
        driver,
        catalog,
        inf,
    })
}

/// Recursively collects exact-name LLVM IR files containing one artifact marker.
///
/// # Errors
///
/// Returns an error when a directory entry or candidate LLVM IR file cannot be read.
fn collect_identity_ir(
    directory: &Path,
    marker: &str,
    matching: &mut Vec<PathBuf>,
) -> Result<(), io::Error> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            collect_identity_ir(&entry.path(), marker, matching)?;
        } else if file_type.is_file() && entry.file_name() == "ext4win.ll" {
            let contents = fs::read_to_string(entry.path())?;
            if contents.contains(marker) {
                matching.push(entry.path());
            }
        }
    }
    Ok(())
}

/// Authenticode-verifies one final package artifact and proves it was stable during verification.
///
/// cargo-wdk separately validates the driver/catalog package under its WDK signing workflow.
/// This final readback uses Authenticode policy so a locally trusted test-signed bundle remains
/// verifiable; it does not claim a Microsoft production-root deployment chain.
///
/// # Errors
///
/// Returns an error when `signtool` rejects the artifact or its SHA-256 changes before or after
/// the verification command.
fn verify_final_signed_artifact(path: &Path, description: &str) -> TaskResult<String> {
    let before = sha256_file(path)?;
    let signtool = locate_signtool()?;
    let mut command = Command::new(signtool);
    command.args(["verify", "/pa", "/v"]).arg(path);
    run_checked(
        command,
        &format!("final {description} Authenticode signature verification"),
    )?;
    verify_sha256(
        path,
        &before,
        &format!("{description} during final Authenticode verification"),
    )?;
    Ok(before)
}

/// Verifies catalog membership for the selected bytes and returns the member's SHA-256.
///
/// Embedded and catalog signatures are verified independently; only this lookup binds the driver
/// and installation metadata to the catalog that PnP installation will trust for the package.
///
/// # Errors
///
/// Propagates tool discovery, verification and hashing failures. The member must still match its
/// pre-lookup digest and the catalog must match the supplied digest.
fn verify_catalog_member(
    catalog: &Path,
    catalog_hash: &str,
    member: &Path,
    description: &str,
) -> TaskResult<String> {
    let before = sha256_file(member)?;
    let mut command = Command::new(locate_signtool()?);
    command
        .args(["verify", "/pa", "/v", "/c"])
        .arg(catalog)
        .arg(member);
    run_checked(
        command,
        &format!("{description} production catalog membership verification"),
    )?;
    verify_sha256(
        member,
        &before,
        &format!("{description} during catalog membership verification"),
    )?;
    verify_sha256(
        catalog,
        catalog_hash,
        "production catalog during membership verification",
    )?;
    Ok(before)
}

/// Locates the x64 Authenticode verifier from PATH or the newest installed numeric Windows Kit.
///
/// cargo-wdk establishes its own WDK tool environment internally, so the parent process is not
/// required to expose `signtool.exe` on PATH. Final artifact verification therefore owns an
/// explicit host-tool discovery boundary instead of relying on ambient child-process setup.
///
/// # Errors
///
/// Returns `NotFound` when neither PATH nor a validated Windows Kits installation contains the
/// executable, or returns directory-enumeration errors from an existing kit root.
fn locate_signtool() -> TaskResult<PathBuf> {
    if let Some(path) = env::var_os("PATH") {
        for directory in env::split_paths(&path) {
            let candidate = directory.join("signtool.exe");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    let program_files = env::var_os("ProgramFiles(x86)").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "ProgramFiles(x86) is unavailable while locating signtool.exe",
        )
    })?;
    let kit_root = PathBuf::from(program_files)
        .join("Windows Kits")
        .join("10")
        .join("bin");
    if !kit_root.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Windows Kits tool root is absent: {}", kit_root.display()),
        )
        .into());
    }

    let mut selected: Option<(WindowsKitVersion, PathBuf)> = None;
    for entry in fs::read_dir(&kit_root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(version) = WindowsKitVersion::parse(&name) else {
            continue;
        };
        let candidate = entry.path().join("x64").join("signtool.exe");
        if !candidate.is_file() {
            continue;
        }
        if selected
            .as_ref()
            .is_none_or(|(current, _path)| version > *current)
        {
            selected = Some((version, candidate));
        }
    }
    selected.map(|(_version, path)| path).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "no numeric x64 Windows Kit contains signtool.exe below {}",
                kit_root.display()
            ),
        )
        .into()
    })
}

/// Copies every analyzer input only after proving the source file remained one exact byte sequence.
///
/// # Errors
///
/// Returns an error for source mutation, I/O failure, a duplicate snapshot destination, or a
/// signed-driver digest that differs from the cryptographically verified final SYS.
fn seal_production_artifacts(
    cargo: &RepositoryCargo,
    source: &ProductionArtifacts,
    directory: &Path,
    signed_driver_hash: &str,
) -> TaskResult<SealedProductionArtifacts> {
    let ir = directory.join("ext4win.ll");
    let link_map = directory.join("ext4win.map");
    let driver = directory.join("ext4win.sys");
    let catalog = directory.join("ext4win.cat");
    let inf = directory.join("ext4win.inf");
    let ir_hash = copy_stable_artifact(&source.ir, &ir, "release LLVM IR")?;
    let map_hash = copy_stable_artifact(&source.link_map, &link_map, "release link map")?;
    let driver_hash = copy_stable_artifact(&source.driver, &driver, "signed driver")?;
    let catalog_hash = copy_stable_artifact(&source.catalog, &catalog, "signed catalog")?;
    let inf_hash = copy_stable_artifact(&source.inf, &inf, "driver installation metadata")?;
    if driver_hash != signed_driver_hash {
        return Err(io::Error::other(
            "signed driver changed after final Authenticode verification and before analyzer sealing",
        )
        .into());
    }
    Ok(SealedProductionArtifacts {
        artifacts: ProductionArtifacts {
            ir,
            link_map,
            driver,
            catalog,
            inf,
        },
        ir_hash,
        map_hash,
        driver_hash,
        catalog_hash,
        inf_hash,
        licenses: seal_license_documents(cargo, directory)?,
    })
}

/// Seals notices for target-resolved source packages, generated data and Rust libraries.
///
/// The package index records source-package and generated-data licenses separately; collecting
/// a dependency's documents does not change the project's license. Normal edges retain proc-macro source
/// notices, even when those packages contribute only generated code to the driver.
///
/// # Errors
///
/// Returns an error on unresolved Cargo evidence, missing source notices, unavailable toolchain
/// documents, source mutation, or snapshot I/O failure.
fn seal_license_documents(
    cargo: &RepositoryCargo,
    directory: &Path,
) -> TaskResult<Vec<SealedLicenseDocument>> {
    let metadata_output = run_checked_output(
        cargo.command(&[
            "metadata",
            "--locked",
            "--offline",
            "--format-version",
            "1",
            "--filter-platform",
            "x86_64-pc-windows-msvc",
        ]),
        "production dependency license metadata",
    )?;
    let metadata: LicenseMetadata = serde_json::from_slice(&metadata_output.stdout)?;
    drop(metadata_output);
    let packages = driver_license_packages(&metadata)?;
    let mut documents = Vec::new();
    let mut index = String::from(
        "License expressions apply to their named source packages or generated data.\n\n",
    );
    for package in packages {
        writeln!(&mut index, "{} {}", package.name, package.version)?;
        writeln!(
            &mut index,
            "source={}",
            package.source.as_deref().unwrap_or("this repository")
        )?;
        writeln!(
            &mut index,
            "license={}",
            package.license.as_deref().unwrap_or("see source document")
        )?;
        for source in package_license_documents(package)? {
            let filename = source
                .file_name()
                .ok_or_else(|| io::Error::other("license document has no filename"))?;
            let name = format!(
                "licenses/{}-{}/{}",
                package.name,
                package.version,
                filename.to_string_lossy()
            );
            let destination = directory.join(&name);
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)?;
            }
            let hash = copy_stable_artifact(&source, &destination, "dependency license document")?;
            writeln!(&mut index, "document={name}")?;
            documents.push(SealedLicenseDocument {
                name,
                path: destination,
                hash,
            });
        }
        writeln!(&mut index)?;
        if package.name == "ext4-core" && package.source.is_none() {
            let notice = ext4_unicode_gen::license(&ext4_unicode_gen::cache_directory()?)?;
            let name = format!(
                "licenses/unicode-{}/LICENSE-UNICODE",
                ext4_unicode_gen::UNICODE_VERSION
            );
            let document = seal_license_bytes(directory, name, notice.as_bytes())?;
            writeln!(
                &mut index,
                "Unicode Character Database {}",
                ext4_unicode_gen::UNICODE_VERSION
            )?;
            writeln!(&mut index, "material=generated filesystem casefold table")?;
            writeln!(&mut index, "license={}", ext4_unicode_gen::DATA_LICENSE)?;
            writeln!(&mut index, "document={}", document.name)?;
            writeln!(&mut index)?;
            documents.push(document);
        }
    }
    let sysroot = run_checked_output(
        command_with_arguments("rustc", &["--print", "sysroot"]),
        "Rust library license source",
    )?;
    let sysroot = String::from_utf8(sysroot.stdout)?;
    let rust_documents = Path::new(sysroot.trim()).join("share/doc/rust");
    let library_notice = rust_documents.join("COPYRIGHT-library.html");
    require_file(&library_notice, "Rust standard library copyright document")?;
    let mut sources = BTreeSet::from([library_notice]);
    for entry in fs::read_dir(rust_documents.join("licenses"))? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            sources.insert(entry.path());
        }
    }
    for source in sources {
        let relative = source.strip_prefix(&rust_documents)?;
        let name = format!(
            "licenses/rust/{}",
            relative.to_string_lossy().replace('\\', "/")
        );
        let destination = directory.join(&name);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        let hash = copy_stable_artifact(&source, &destination, "Rust library license document")?;
        documents.push(SealedLicenseDocument {
            name,
            path: destination,
            hash,
        });
    }
    documents.push(seal_license_bytes(
        directory,
        "licenses/packages.txt".to_owned(),
        index.as_bytes(),
    )?);
    Ok(documents)
}

/// Seals authenticated notice bytes or their package index into an unpublished bundle.
/// # Errors
/// Returns path creation, exclusive file creation, write, flush or hashing failure.
fn seal_license_bytes(
    directory: &Path,
    name: String,
    bytes: &[u8],
) -> TaskResult<SealedLicenseDocument> {
    let path = directory.join(&name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    output.write_all(bytes)?;
    output.sync_all()?;
    let hash = sha256_bytes(bytes)?;
    Ok(SealedLicenseDocument { name, path, hash })
}

/// Selects the driver's normal dependency closure from Cargo's resolved graph.
///
/// # Errors
///
/// Returns an error if the driver, a reachable dependency, or a resolved node is missing.
fn driver_license_packages(metadata: &LicenseMetadata) -> TaskResult<Vec<&LicensePackage>> {
    let driver = metadata
        .packages
        .iter()
        .find(|package| package.name == "ext4win" && package.source.is_none())
        .ok_or_else(|| io::Error::other("production metadata has no repository driver"))?;
    let mut pending = vec![driver.id.as_str()];
    let mut packages = BTreeMap::new();
    while let Some(id) = pending.pop() {
        // A failed lookup exits before the next pop, so resolved packages also mark visits.
        let Entry::Vacant(entry) = packages.entry(id) else {
            continue;
        };
        let package = metadata
            .packages
            .iter()
            .find(|package| package.id == id)
            .ok_or_else(|| io::Error::other(format!("missing license package: {id}")))?;
        let node = metadata
            .resolve
            .nodes
            .iter()
            .find(|node| node.id == id)
            .ok_or_else(|| io::Error::other(format!("missing license dependency node: {id}")))?;
        entry.insert(package);
        pending.extend(
            node.deps
                .iter()
                .filter(|dependency| dependency.dep_kinds.iter().any(|kind| kind.kind.is_none()))
                .map(|dependency| dependency.pkg.as_str()),
        );
    }
    Ok(packages.into_values().collect())
}

/// Finds verbatim package notices, including workspace-level notices for Git dependencies.
///
/// # Errors
///
/// Returns an error on unreadable source directories, a missing explicitly declared license
/// file, or a package for which no license document can be found.
fn package_license_documents(package: &LicensePackage) -> TaskResult<BTreeSet<PathBuf>> {
    let root = package
        .manifest_path
        .parent()
        .ok_or_else(|| io::Error::other("package manifest has no directory"))?;
    let mut documents = BTreeSet::new();
    if let Some(file) = &package.license_file {
        let file = root.join(file);
        require_file(&file, "package license-file")?;
        documents.insert(file.canonicalize()?);
    }
    for directory in root.ancestors() {
        let mut found = BTreeSet::new();
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_ascii_uppercase();
            if entry.file_type()?.is_file()
                && ["LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE"]
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
            {
                found.insert(entry.path().canonicalize()?);
            }
        }
        if !found.is_empty() {
            documents.extend(found);
            if package.source.is_some() {
                break;
            }
        }
        // A registry package's root is its source boundary. Git packages may inherit notices
        // from the enclosing checkout, bounded by that checkout's own Git metadata.
        if directory.join(".git").exists()
            || package
                .source
                .as_deref()
                .is_some_and(|source| source.starts_with("registry+"))
        {
            break;
        }
    }
    if documents.is_empty() {
        return Err(io::Error::other(format!(
            "no source license document for {} {}",
            package.name, package.version
        ))
        .into());
    }
    Ok(documents)
}

/// Writes the versioned evidence manifest into an unpublished verified bundle.
///
/// # Errors
///
/// Returns an error when tool identity cannot be captured or the manifest cannot be created and
/// durably written.
fn write_production_manifest(
    cargo: &RepositoryCargo,
    directory: &Path,
    identity: &ArtifactIdentity,
    source_snapshot: &SourceSnapshot,
    sealed: &SealedProductionArtifacts,
) -> TaskResult<()> {
    let rustc_verbose = command_version(
        command_with_arguments("rustc", &["--version", "--verbose"]),
        "rustc version query",
    )?;
    let rustc = required_version_line(&rustc_verbose, "release:")?;
    let llvm = required_version_line(&rustc_verbose, "LLVM version:")?;
    let cargo_wdk = command_version(
        cargo.package_command(
            &Path::new("crates").join("ext4-driver"),
            &["wdk", "--version"],
        ),
        "cargo-wdk version query",
    )?;
    let cargo_version = command_version(cargo.command(&["--version"]), "Cargo version query")?;
    let wdk = production_wdk_version()?;
    let source_hash = source_snapshot.hex_digest()?;
    let rustflags = PRODUCTION_RUSTFLAGS.join(ENCODED_RUSTFLAGS_SEPARATOR);

    let mut manifest = String::new();
    writeln!(&mut manifest, "manifest_version=1")?;
    writeln!(&mut manifest, "artifact_id={identity}")?;
    writeln!(&mut manifest, "source_snapshot_sha256={source_hash}")?;
    writeln!(&mut manifest, "target=x86_64-pc-windows-msvc")?;
    writeln!(&mut manifest, "profile=release")?;
    writeln!(
        &mut manifest,
        "rustflags={}",
        normalized_manifest_value(&rustflags)
    )?;
    writeln!(&mut manifest, "rustc={}", normalized_manifest_value(rustc))?;
    writeln!(&mut manifest, "llvm={}", normalized_manifest_value(llvm))?;
    writeln!(
        &mut manifest,
        "cargo={}",
        normalized_manifest_value(&cargo_version)
    )?;
    writeln!(
        &mut manifest,
        "cargo_wdk={}",
        normalized_manifest_value(&cargo_wdk)
    )?;
    writeln!(&mut manifest, "wdk={}", normalized_manifest_value(&wdk))?;
    write_manifest_artifact(&mut manifest, "ir", "ext4win.ll", &sealed.ir_hash)?;
    write_manifest_artifact(&mut manifest, "map", "ext4win.map", &sealed.map_hash)?;
    write_manifest_artifact(&mut manifest, "sys", "ext4win.sys", &sealed.driver_hash)?;
    write_manifest_artifact(&mut manifest, "cat", "ext4win.cat", &sealed.catalog_hash)?;
    write_manifest_artifact(&mut manifest, "inf", "ext4win.inf", &sealed.inf_hash)?;
    for (index, document) in sealed.licenses.iter().enumerate() {
        write_manifest_artifact(
            &mut manifest,
            &format!("license_{index}"),
            &document.name,
            &document.hash,
        )?;
    }

    let manifest_path = directory.join("manifest-v1.txt");
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(manifest_path)?;
    output.write_all(manifest.as_bytes())?;
    output.sync_all()?;
    Ok(())
}

/// Appends one artifact path and digest pair to the production manifest.
///
/// # Errors
///
/// Returns a formatting error when the in-memory manifest cannot accept the record.
fn write_manifest_artifact(
    manifest: &mut String,
    name: &str,
    path: &str,
    hash: &str,
) -> Result<(), core::fmt::Error> {
    writeln!(manifest, "artifact.{name}.path={path}")?;
    writeln!(manifest, "artifact.{name}.sha256={hash}")
}

/// Replaces line-breaking or field-separator bytes before recording tool output.
fn normalized_manifest_value(value: &str) -> String {
    value
        .trim()
        .replace('\r', "")
        .replace('\n', " | ")
        .replace(ENCODED_RUSTFLAGS_SEPARATOR, "<US>")
}

/// Extracts one required field from rustc's verbose version report.
///
/// # Errors
///
/// Returns an error when the report omits the named nonempty field.
fn required_version_line<'a>(report: &'a str, prefix: &str) -> TaskResult<&'a str> {
    report
        .lines()
        .find_map(|line| line.strip_prefix(prefix).map(str::trim))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            io::Error::other(format!(
                "tool version report omitted required field {prefix}"
            ))
            .into()
        })
}

/// Runs one version command and returns nonempty UTF-8 stdout.
///
/// # Errors
///
/// Returns an error when the command fails, emits non-UTF-8 output, or emits no version text.
fn command_version(command: Command, description: &str) -> TaskResult<String> {
    let output = run_checked_output(command, description)?;
    let value = String::from_utf8(output.stdout)?;
    if value.trim().is_empty() {
        Err(io::Error::other(format!("{description} returned empty stdout")).into())
    } else {
        Ok(value)
    }
}

/// Constructs one child command without inheriting a task-specific working directory.
fn command_with_arguments(program: &str, arguments: &[&str]) -> Command {
    let mut command = Command::new(program);
    command.args(arguments);
    command
}

/// Resolves the numeric WDK/SDK version containing the exact final signature verifier.
///
/// # Errors
///
/// Returns an error when the selected tool path is not contained in a numeric Windows Kit.
fn production_wdk_version() -> TaskResult<String> {
    let signtool = locate_signtool()?;
    signtool
        .ancestors()
        .filter_map(Path::file_name)
        .filter_map(OsStr::to_str)
        .find(|name| WindowsKitVersion::parse(name).is_some())
        .map(str::to_owned)
        .ok_or_else(|| {
            io::Error::other(format!(
                "selected signtool is not below a numeric Windows Kit: {}",
                signtool.display()
            ))
            .into()
        })
}

/// Atomically publishes a fully verified staging directory under its artifact identity.
///
/// # Errors
///
/// Returns an error when the staging boundary is invalid, the identity already exists, or the
/// final directory cannot be created or renamed.
fn publish_verified_bundle(
    repository_root: &Path,
    staging_directory: &Path,
    identity: &ArtifactIdentity,
) -> TaskResult<PathBuf> {
    let expected_staging_parent = repository_root
        .join("target")
        .join("production-artifact-snapshot");
    if staging_directory.parent() != Some(expected_staging_parent.as_path()) {
        return Err(io::Error::other("refusing to publish an unowned staging directory").into());
    }
    let verified_parent = repository_root.join("target").join("verified-production");
    fs::create_dir_all(&verified_parent)?;
    let destination = verified_parent.join(identity.to_string());
    if destination.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "verified artifact identity already exists: {}",
                destination.display()
            ),
        )
        .into());
    }
    fs::rename(staging_directory, &destination)?;
    Ok(destination)
}

/// Copies one source artifact into a new private file while rejecting any source-byte race.
///
/// # Errors
///
/// Returns an error when the source changes while read, the new snapshot cannot be created, or its
/// digest does not exactly equal the stable source digest.
fn copy_stable_artifact(
    source: &Path,
    destination: &Path,
    description: &str,
) -> TaskResult<String> {
    let before = sha256_file(source)?;
    let bytes = fs::read(source)?;
    let copied_hash = sha256_bytes(&bytes)?;
    verify_sha256(source, &before, description)?;
    if copied_hash != before {
        return Err(io::Error::other(format!(
            "{description} changed while its analyzer snapshot was being read"
        ))
        .into());
    }
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    output.write_all(&bytes)?;
    drop(bytes);
    output.sync_all()?;
    verify_sha256(destination, &before, "sealed production artifact")?;
    Ok(before)
}

/// Requires one file to retain an expected uppercase SHA-256 digest.
///
/// # Errors
///
/// Returns an error when the file cannot be hashed or its bytes differ from `expected`.
fn verify_sha256(path: &Path, expected: &str, description: &str) -> TaskResult<()> {
    let actual = sha256_file(path)?;
    if actual == expected {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{description} changed: expected SHA-256 {expected}, found {actual}"
        ))
        .into())
    }
}

/// Runs the reachability analyzer against the exact production artifact bundle.
///
/// # Errors
///
/// Returns an error when the analyzer cannot start or exits unsuccessfully.
fn run_production_reachability(
    cargo: &RepositoryCargo,
    artifacts: &ProductionArtifacts,
) -> TaskResult<()> {
    let mut command = cargo.command(&[
        "run",
        "--locked",
        "-p",
        "production-reachability",
        "--release",
        "--",
    ]);
    command
        .arg(&artifacts.ir)
        .arg(&artifacts.link_map)
        .arg(&artifacts.driver);
    run_checked(command, "production reachability gate")?;
    Ok(())
}

/// Hashes selected tracked and nonignored untracked paths in sorted order using their worktree
/// bytes. A listed path without a regular file contributes an absent-content record.
///
/// # Errors
///
/// Propagates Git and path decoding errors or a failed read of a selected regular file.
fn source_snapshot(repository_root: &Path) -> TaskResult<SourceSnapshot> {
    let listing = source_listing(repository_root)?;
    snapshot_tree(repository_root, source_snapshot_paths(&listing)?)
}

/// Includes worktree additions while retaining tracked deletions in the digest.
/// # Errors
/// Returns a failed Git invocation before any paths can be consumed.
fn source_listing(repository_root: &Path) -> TaskResult<Vec<u8>> {
    git_listing(
        repository_root,
        &[
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
            "crates",
            "tools",
            // xtask compiles the input limits and journal seed of the fuzz harness.
            "fuzz",
            ".cargo",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "clippy.toml",
            "LICENSE-MIT",
            "LICENSE-APACHE",
        ],
    )
}

/// # Errors
/// Returns a failed Git invocation before any paths can be consumed.
#[cfg(windows)]
fn tracked_listing(checkout: &Path) -> TaskResult<Vec<u8>> {
    git_listing(checkout, &["--cached", "-z"])
}

/// # Errors
/// Returns a Git start failure or unsuccessful exit.
fn git_listing(root: &Path, arguments: &[&str]) -> TaskResult<Vec<u8>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("ls-files")
        .args(arguments)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!("git ls-files failed with {}", output.status)).into());
    }
    Ok(output.stdout)
}

/// # Errors
/// Propagates read failures for any selected regular file.
fn snapshot_tree(
    repository_root: &Path,
    relative_paths: BTreeSet<&str>,
) -> TaskResult<SourceSnapshot> {
    let mut hasher = Sha256::new();
    for relative_path in relative_paths {
        let absolute_path = repository_root.join(Path::new(relative_path));
        let contents = if absolute_path.is_file() {
            Some(hash_source_contents(fs::File::open(&absolute_path)?)?)
        } else {
            None
        };
        hash_source_record(&mut hasher, relative_path, contents);
    }
    Ok(SourceSnapshot(hasher.finalize().into()))
}

/// Orders and deduplicates nonempty NUL-delimited paths borrowed from Git's stdout.
/// # Errors
/// Returns the owned UTF-8 decoding error for the first invalid path in Git's order.
fn source_snapshot_paths(stdout: &[u8]) -> TaskResult<BTreeSet<&str>> {
    stdout
        .split(|byte| *byte == 0)
        .filter(|bytes| !bytes.is_empty())
        .map(|bytes| -> TaskResult<_> {
            core::str::from_utf8(bytes).map_err(|borrowed_error| {
                // Invalid paths keep the original error type, including the offending bytes.
                match String::from_utf8(bytes.to_vec()) {
                    Err(owned_error) => owned_error.into(),
                    Ok(_) => borrowed_error.into(),
                }
            })
        })
        .collect()
}

/// Hashes the observed bytes of one opened source to EOF and counts those same bytes.
///
/// # Errors
/// Returns a terminal read failure or an unrepresentable byte count.
fn hash_source_contents(mut reader: impl io::Read) -> io::Result<(usize, [u8; 32])> {
    let mut hasher = Sha256::new();
    let mut len = 0_usize;
    let mut buffer = [0_u8; 8192];
    loop {
        let count = match reader.read(&mut buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            return Ok((len, hasher.finalize().into()));
        }
        let bytes = buffer
            .get(..count)
            .ok_or_else(|| io::Error::other("source read exceeded its buffer"))?;
        len = len
            .checked_add(bytes.len())
            .ok_or_else(|| io::Error::other("source snapshot byte count overflow"))?;
        hasher.update(bytes);
    }
}

/// Adds one unambiguous path and file-state record to a source snapshot.
fn hash_source_record(
    hasher: &mut Sha256,
    relative_path: &str,
    contents: Option<(usize, [u8; 32])>,
) {
    hasher.update(relative_path.len().to_le_bytes());
    hasher.update(relative_path.as_bytes());
    match contents {
        Some((len, digest)) => {
            hasher.update([1]);
            hasher.update(len.to_le_bytes());
            hasher.update(digest);
        }
        None => hasher.update([0]),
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
mod tests {
    use super::*;
    use std::path::Path;

    /// A stable plain-text snapshot preserves its digest and cannot replace an existing file.
    #[test]
    fn stable_copy_preserves_plain_text_and_exclusive_destination() -> TaskResult<()> {
        let elapsed = SystemTime::now().duration_since(UNIX_EPOCH)?;
        let directory = env::temp_dir().join(format!(
            "ext4win-stable-copy-{}-{}",
            host_process::id(),
            elapsed.as_nanos()
        ));
        fs::create_dir(&directory)?;
        let verification = (|| -> TaskResult<()> {
            let source = directory.join("source.txt");
            let destination = directory.join("destination.txt");
            let text = b"ordinary plain text line\r\n".repeat(513);
            let expected = "859EE07C13358C29D8FFDF764D3ED762D3279B3DC856949A3D18A97EEEF2C115";
            fs::write(&source, &text)?;
            let digest = copy_stable_artifact(&source, &destination, "plain text snapshot")?;
            if digest != expected || fs::read(&source)? != text || fs::read(&destination)? != text {
                return Err(io::Error::other("plain-text copy changed bytes or digest").into());
            }

            fs::write(&source, b"replacement plain text\r\n")?;
            let duplicate =
                copy_stable_artifact(&source, &destination, "plain text snapshot").err();
            let conflict = duplicate
                .as_deref()
                .and_then(|error| error.downcast_ref::<io::Error>())
                .map(io::Error::kind);
            if conflict != Some(io::ErrorKind::AlreadyExists) || fs::read(&destination)? != text {
                return Err(io::Error::other("exclusive copy changed its destination").into());
            }
            Ok(())
        })();
        let cleanup = fs::remove_dir_all(&directory).map_err(Into::into);
        combine_verification_and_cleanup(verification, cleanup)
    }

    /// Verification and later publication reject source changes inside their observation window.
    #[test]
    fn verification_snapshot_brackets_gate_work_and_publication() -> TaskResult<()> {
        let repository_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()?;
        let directory = create_task_directory(&repository_root, "source-snapshot-test")?;
        let verification = (|| -> TaskResult<()> {
            let mut initialize = Command::new("git");
            initialize.current_dir(&directory).args(["init", "--quiet"]);
            run_checked(initialize, "source snapshot fixture initialization")?;
            let input = directory.join("Cargo.toml");
            fs::write(&input, b"initial input")?;
            let (snapshot, value) = SourceSnapshot::verify(&directory, || Ok(7))?;
            let snapshot: SourceSnapshot = serde_json::from_slice(&serde_json::to_vec(&snapshot)?)?;
            snapshot.require_unchanged(&directory)?;
            if value != 7 || snapshot != source_snapshot(&directory)? {
                return Err(
                    io::Error::other("unchanged verification lost its source identity").into(),
                );
            }

            let changed = SourceSnapshot::verify(&directory, || {
                fs::write(&input, b"changed during verification")?;
                Ok(())
            });
            if changed.is_ok() || fs::read(&input)? != b"changed during verification" {
                return Err(
                    io::Error::other("source change inside verification was accepted").into(),
                );
            }
            if snapshot.require_unchanged(&directory).is_ok() {
                return Err(
                    io::Error::other("publication accepted a different source identity").into(),
                );
            }
            let (current, ()) = SourceSnapshot::verify(&directory, || Ok(()))?;
            current.require_unchanged(&directory)?;
            Ok(())
        })();
        let cleanup = remove_task_directory(&repository_root, &directory, "source-snapshot-test");
        combine_verification_and_cleanup(verification, cleanup)
    }

    /// Artifact discovery requires all linker/package outputs and exactly one current-identity IR.
    #[test]
    fn production_artifact_discovery_requires_complete_unique_evidence() -> TaskResult<()> {
        let repository_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()?;
        let directory = create_task_directory(&repository_root, "artifact-discovery-test")?;
        let verification = (|| -> TaskResult<()> {
            let identity = create_artifact_identity(&directory)?;
            let record = identity_record(BuildIdentity::Production(identity))?;
            let release_root = directory.join("target").join("release");
            let dependencies = release_root.join("deps");
            let package = release_root.join("ext4win_package");
            let stale = release_root.join("build").join("stale").join("out");
            fs::create_dir_all(&dependencies)?;
            fs::create_dir_all(&package)?;
            fs::create_dir_all(&stale)?;
            let link_map = dependencies.join("ext4win.map");
            let ir = dependencies.join("ext4win.ll");
            fs::write(&link_map, b"linker map")?;
            fs::write(&ir, &record)?;
            fs::write(
                stale.join("ext4win.ll"),
                identity_record(BuildIdentity::Unverified)?,
            )?;
            for name in ["ext4win.sys", "ext4win.cat", "ext4win.inf"] {
                fs::write(package.join(name), b"package artifact")?;
            }

            let artifacts = locate_production_artifacts(&directory, &identity)?;
            if artifacts.link_map != link_map
                || artifacts.ir != ir
                || artifacts.driver != package.join("ext4win.sys")
                || artifacts.catalog != package.join("ext4win.cat")
                || artifacts.inf != package.join("ext4win.inf")
            {
                return Err(io::Error::other("incorrect production artifact selection").into());
            }

            fs::remove_file(&link_map)?;
            if locate_production_artifacts(&directory, &identity).is_ok() {
                return Err(io::Error::other("missing linker map was accepted").into());
            }
            fs::write(&link_map, b"linker map")?;
            fs::write(stale.join("ext4win.ll"), &record)?;
            if locate_production_artifacts(&directory, &identity).is_ok() {
                return Err(io::Error::other("ambiguous current-identity IR was accepted").into());
            }
            Ok(())
        })();
        let cleanup =
            remove_task_directory(&repository_root, &directory, "artifact-discovery-test");
        combine_verification_and_cleanup(verification, cleanup)
    }

    /// License closure selection excludes build/development edges and rejects incomplete evidence.
    #[test]
    fn license_closure_preserves_normal_dependency_responsibility() -> TaskResult<()> {
        let mut metadata: LicenseMetadata = serde_json::from_str(
            r#"{
            "packages": [
                {"id":"driver","name":"ext4win","version":"1","manifest_path":"driver/Cargo.toml"},
                {"id":"runtime","name":"runtime","version":"1","manifest_path":"runtime/Cargo.toml"},
                {"id":"build","name":"build","version":"1","manifest_path":"build/Cargo.toml"}
            ],
            "resolve":{"nodes":[
                {"id":"driver","deps":[
                    {"pkg":"runtime","dep_kinds":[{"kind":null}]},
                    {"pkg":"build","dep_kinds":[{"kind":"build"},{"kind":"dev"}]}
                ]},
                {"id":"runtime","deps":[]}
            ]}
        }"#,
        )?;
        let selected = driver_license_packages(&metadata)?;
        if selected
            .iter()
            .map(|package| package.name.as_str())
            .collect::<Vec<_>>()
            != ["ext4win", "runtime"]
        {
            return Err(io::Error::other("normal dependency notice responsibility changed").into());
        }
        metadata.resolve.nodes.retain(|node| node.id != "runtime");
        if driver_license_packages(&metadata).is_ok() {
            return Err(io::Error::other("incomplete dependency evidence was accepted").into());
        }
        Ok(())
    }

    /// Shared and cyclic routes still publish sorted package identities and the first lookup error.
    #[test]
    fn license_closure_preserves_diamonds_cycles_and_error_order() -> TaskResult<()> {
        let mut metadata: LicenseMetadata = serde_json::from_str(
            r#"{
            "packages": [
                {"id":"shared","name":"base","version":"1","manifest_path":"base/Cargo.toml"},
                {"id":"right","name":"extra","version":"1","manifest_path":"extra/Cargo.toml"},
                {"id":"driver","name":"ext4win","version":"1","manifest_path":"driver/Cargo.toml"},
                {"id":"left","name":"zeta","version":"1","manifest_path":"zeta/Cargo.toml"},
                {"id":"tools","name":"tools","version":"1","manifest_path":"tools/Cargo.toml"}
            ],
            "resolve":{"nodes":[
                {"id":"left","deps":[{"pkg":"shared","dep_kinds":[{"kind":null}]}]},
                {"id":"right","deps":[{"pkg":"shared","dep_kinds":[{"kind":null}]}]},
                {"id":"driver","deps":[
                    {"pkg":"left","dep_kinds":[{"kind":null}]},
                    {"pkg":"right","dep_kinds":[{"kind":"dev"},{"kind":null}]},
                    {"pkg":"tools","dep_kinds":[{"kind":"build"},{"kind":"dev"}]}
                ]},
                {"id":"shared","deps":[]},
                {"id":"tools","deps":[]}
            ]}
        }"#,
        )?;
        for cyclic in [false, true] {
            if cyclic {
                let shared = metadata
                    .resolve
                    .nodes
                    .iter_mut()
                    .find(|node| node.id == "shared")
                    .ok_or_else(|| io::Error::other("synthetic shared node missing"))?;
                shared.deps.push(LicenseDependency {
                    pkg: "driver".to_owned(),
                    dep_kinds: vec![LicenseDependencyKind { kind: None }],
                });
            }
            let selected = driver_license_packages(&metadata)?;
            if selected
                .iter()
                .map(|package| (package.id.as_str(), package.name.as_str()))
                .collect::<Vec<_>>()
                != [
                    ("driver", "ext4win"),
                    ("left", "zeta"),
                    ("right", "extra"),
                    ("shared", "base"),
                ]
            {
                return Err(io::Error::other("shared dependency set or ID order changed").into());
            }
        }

        let require_error = |metadata: &LicenseMetadata, expected: &str| -> TaskResult<()> {
            match driver_license_packages(metadata) {
                Err(error) if error.to_string() == expected => Ok(()),
                Err(error) => {
                    Err(io::Error::other(format!("expected {expected}, got {error}")).into())
                }
                Ok(_) => {
                    Err(io::Error::other(format!("expected {expected}, got a closure")).into())
                }
            }
        };
        // The newer edge is visited first, even when the older edge's package is missing.
        metadata.resolve.nodes.retain(|node| node.id != "right");
        metadata.packages.retain(|package| package.id != "left");
        require_error(&metadata, "missing license dependency node: right")?;
        metadata.packages.retain(|package| package.id != "right");
        require_error(&metadata, "missing license package: right")?;
        metadata.packages.retain(|package| package.id != "driver");
        require_error(&metadata, "production metadata has no repository driver")
    }

    /// Sealing carries actual upstream and project notices unchanged and detects later alteration.
    #[test]
    fn sealed_license_documents_preserve_source_and_reject_mutation() -> TaskResult<()> {
        let repository_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()?;
        let directory = create_task_directory(&repository_root, "license-notice-test")?;
        let verification = (|| -> TaskResult<()> {
            let cargo = RepositoryCargo::admit(&repository_root)?;
            let documents = seal_license_documents(&cargo, &directory)?;
            let own = documents
                .iter()
                .find(|document| document.name == "licenses/ext4-core-0.1.0/LICENSE-MIT")
                .ok_or_else(|| io::Error::other("project license was not sealed"))?;
            if fs::read(&own.path)? != fs::read(repository_root.join("LICENSE-MIT"))? {
                return Err(io::Error::other("project license text changed during sealing").into());
            }
            if !documents.iter().any(|document| {
                document.name.starts_with("licenses/wdk-alloc-")
                    && fs::read_to_string(&document.path)
                        .is_ok_and(|text| text.contains("Copyright (c) Microsoft Corporation"))
            }) {
                return Err(
                    io::Error::other("Microsoft allocator copyright was not preserved").into(),
                );
            }
            let unicode = documents
                .iter()
                .find(|document| document.name == "licenses/unicode-12.1.0/LICENSE-UNICODE")
                .ok_or_else(|| io::Error::other("Unicode data notice was not sealed"))?;
            if fs::read(&unicode.path)?
                != ext4_unicode_gen::license(&ext4_unicode_gen::cache_directory()?)?.as_bytes()
            {
                return Err(io::Error::other("Unicode data notice changed during sealing").into());
            }
            let index = documents
                .iter()
                .find(|document| document.name == "licenses/packages.txt")
                .ok_or_else(|| io::Error::other("license index was not sealed"))?;
            let index = fs::read_to_string(&index.path)?;
            let records: Vec<_> = index.split("\n\n").collect();
            let source = records
                .iter()
                .find(|record| record.starts_with("ext4-core "))
                .ok_or_else(|| io::Error::other("core source license record was not sealed"))?;
            if !source
                .lines()
                .any(|line| line == "license=MIT OR Apache-2.0")
            {
                return Err(
                    io::Error::other("core source license differs from project terms").into(),
                );
            }
            let data = records
                .iter()
                .find(|record| record.starts_with("Unicode Character Database 12.1.0\n"))
                .ok_or_else(|| io::Error::other("Unicode data license record was not sealed"))?;
            if !data.lines().any(|line| line == "license=Unicode-3.0")
                || !data
                    .lines()
                    .any(|line| line == "document=licenses/unicode-12.1.0/LICENSE-UNICODE")
            {
                return Err(io::Error::other("Unicode data license has no matching notice").into());
            }
            for document in &documents {
                verify_sha256(&document.path, &document.hash, "license document")?;
            }
            fs::write(&own.path, b"changed notice")?;
            if verify_sha256(&own.path, &own.hash, "license document").is_ok() {
                return Err(io::Error::other("license mutation was not rejected").into());
            }
            Ok(())
        })();
        let cleanup = remove_task_directory(&repository_root, &directory, "license-notice-test");
        combine_verification_and_cleanup(verification, cleanup)
    }

    /// Durable recovery evidence is projected directly from the verified production identity.
    #[test]
    #[cfg(windows)]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "JSON fixture errors propagate to the harness while assertions identify which production binding changed during recovery"
    )]
    fn verified_bundle_recovery_identity() -> TaskResult<()> {
        let bundle = VerifiedProductionBundle {
            source: SourceSnapshot([7; 32]),
            directory: PathBuf::from("bundle with spaces/0123456789abcdef0123456789abcdef"),
            artifact_id: ArtifactIdentity::parse(b"0123456789abcdef0123456789abcdef")?,
            driver_hash: "A".repeat(64),
            catalog_hash: "B".repeat(64),
            inf_hash: "C".repeat(64),
        };
        let identity = crate::session::BundleIdentity::from_verified(&bundle);
        assert_eq!(identity.directory, bundle.directory);
        assert_eq!(identity.artifact, bundle.artifact_id);
        assert_eq!(identity.sys, bundle.driver_hash);
        assert_eq!(identity.cat, bundle.catalog_hash);
        assert_eq!(identity.inf, bundle.inf_hash);
        assert_eq!(identity.source, bundle.source);
        let mut record = serde_json::to_value(&identity)?;
        assert_eq!(
            record.get("artifact").and_then(serde_json::Value::as_str),
            Some("0123456789abcdef0123456789abcdef")
        );
        let restored: crate::session::BundleIdentity = serde_json::from_value(record.clone())?;
        assert_eq!(restored.artifact, identity.artifact);
        *record
            .get_mut("artifact")
            .ok_or_else(|| io::Error::other("missing production identity"))? =
            serde_json::Value::String("0".repeat(32));
        assert!(serde_json::from_value::<crate::session::BundleIdentity>(record).is_err());
        Ok(())
    }

    /// Windows Kit ordering is numeric and rejects noncanonical or partial directory names.
    #[test]
    fn windows_kit_version_parsing_preserves_numeric_tool_order() {
        let older = WindowsKitVersion::parse("10.0.9999.0");
        let newer = WindowsKitVersion::parse("10.0.10000.0");
        assert!(older.is_some());
        assert!(newer.is_some());
        assert!(newer > older);
        assert_eq!(WindowsKitVersion::parse("10.0.28000"), None);
        assert_eq!(WindowsKitVersion::parse("10.0.28000.0.preview"), None);
        assert_eq!(WindowsKitVersion::parse("10.0.x.0"), None);
    }
    /// Production manifest fields preserve tool identity without admitting record injection.
    #[test]
    fn production_manifest_values_have_one_record_boundary() {
        assert_eq!(normalized_manifest_value("one\r\ntwo\n"), "one | two");
        let report = "release: 1.91.0-nightly\nLLVM version: 21.1.0\n";
        assert_eq!(
            required_version_line(report, "release:").ok(),
            Some("1.91.0-nightly")
        );
        assert_eq!(
            required_version_line(report, "LLVM version:").ok(),
            Some("21.1.0")
        );
        assert!(required_version_line(report, "host:").is_err());
    }

    /// A staged tree compiles only when every module that a source names by path is staged too.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "an unreadable source tree propagates to the harness while assertions name the source whose module is missing from the listing"
    )]
    fn source_listing_covers_modules_named_by_path() -> TaskResult<()> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()?;
        let listing = source_listing(&root)?;
        let paths = source_snapshot_paths(&listing)?;
        let listed: BTreeSet<_> = paths
            .iter()
            .filter_map(|path| root.join(path).canonicalize().ok())
            .collect();
        let mut modules = 0_usize;
        for source in &listed {
            if source.extension().is_none_or(|extension| extension != "rs") {
                continue;
            }
            let directory = source
                .parent()
                .ok_or_else(|| io::Error::other("source has no directory"))?;
            for line in fs::read_to_string(source)?.lines() {
                let Some(path) = line
                    .trim_start()
                    .strip_prefix("#[path = \"")
                    .and_then(|rest| rest.strip_suffix("\"]"))
                else {
                    continue;
                };
                let module = directory.join(path).canonicalize()?;
                assert!(
                    listed.contains(&module),
                    "{} names the unlisted module {}",
                    source.display(),
                    module.display()
                );
                modules = modules.saturating_add(1);
            }
        }
        assert_ne!(modules, 0, "no source names a module by path");
        Ok(())
    }

    /// Compares the selected Git inputs to the original buffered record framing.
    #[test]
    fn source_snapshot_matches_whole_file_framing() -> TaskResult<()> {
        let repository_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()?;
        let directory = create_task_directory(&repository_root, "source-stream-test")?;
        let verification = (|| -> TaskResult<()> {
            let mut initialize = Command::new("git");
            initialize.current_dir(&directory).args(["init", "--quiet"]);
            run_checked(initialize, "streaming source fixture initialization")?;

            fs::create_dir(directory.join("crates"))?;
            fs::write(directory.join("Cargo.toml"), b"")?;
            fs::write(directory.join(".gitignore"), b"/crates/ignored.rs\n")?;
            fs::write(directory.join("crates/ignored.rs"), b"ignored bytes")?;
            fs::write(directory.join("crates/Z case.rs"), b"space and case")?;
            fs::create_dir(directory.join("tools"))?;
            let unicode_path = "tools/\u{96ea} source.rs";
            fs::write(directory.join(unicode_path), b"unicode path")?;
            let large: Vec<_> = (0_u32..6200)
                .flat_map(u32::to_le_bytes)
                .take(24_613)
                .collect();
            fs::write(directory.join("crates/large.rs"), &large)?;
            let missing = directory.join("crates/missing.rs");
            fs::write(&missing, b"staged then removed")?;
            let mut add = Command::new("git");
            add.current_dir(&directory)
                .args(["add", "--", "crates/missing.rs"]);
            run_checked(add, "streaming source fixture staging")?;
            fs::remove_file(&missing)?;

            let mut buffered = Sha256::new();
            for (path, bytes) in [
                ("Cargo.toml", Some(b"".as_slice())),
                ("crates/Z case.rs", Some(b"space and case")),
                ("crates/large.rs", Some(large.as_slice())),
                ("crates/missing.rs", None),
                (unicode_path, Some(b"unicode path")),
            ] {
                buffered.update(path.len().to_le_bytes());
                buffered.update(path.as_bytes());
                if let Some(bytes) = bytes {
                    buffered.update([1]);
                    buffered.update(bytes.len().to_le_bytes());
                    buffered.update(Sha256::digest(bytes));
                } else {
                    buffered.update([0]);
                }
            }
            let expected = SourceSnapshot(buffered.finalize().into());
            let actual = source_snapshot(&directory)?;
            if actual != expected {
                return Err(
                    io::Error::other("source records differ from the buffered snapshot").into(),
                );
            }
            let staged = directory.join("staged");
            actual.stage(&directory, &staged)?;
            if fs::read(staged.join("crates/large.rs"))? != large
                || staged.join("crates/missing.rs").exists()
                || actual.stage(&directory, &staged).is_ok()
            {
                return Err(io::Error::other("invalid or reused staged source tree").into());
            }
            fs::create_dir(&missing)?;
            let with_directory = source_snapshot(&directory)?;
            if with_directory != expected {
                return Err(io::Error::other(
                    "a tracked directory must remain an absent-content record",
                )
                .into());
            }
            fs::write(directory.join("crates/large.rs"), b"changed")?;
            if actual.stage(&directory, &directory.join("changed")).is_ok() {
                return Err(io::Error::other("staged source drift was accepted").into());
            }
            Ok(())
        })();
        let cleanup = remove_task_directory(&repository_root, &directory, "source-stream-test");
        combine_verification_and_cleanup(verification, cleanup)
    }

    /// Sorting and deduplication preserve spelling without making an owned path copy.
    #[test]
    fn source_snapshot_paths_borrow_sorted_unique_git_records() -> TaskResult<()> {
        let stdout = concat!(
            "\0tools/\u{96ea} source.rs\0crates/z case.rs\0\0",
            "crates/Z case.rs\0tools/\u{96ea} source.rs\0crates/z case.rs"
        );
        let paths = source_snapshot_paths(stdout.as_bytes())?;
        if !paths.iter().copied().eq([
            "crates/Z case.rs",
            "crates/z case.rs",
            "tools/\u{96ea} source.rs",
        ]) {
            return Err(
                io::Error::other("Git source paths changed their sorted unique spelling").into(),
            );
        }
        for path in paths {
            if !stdout.split('\0').any(|field| core::ptr::eq(field, path)) {
                return Err(
                    io::Error::other(format!("Git source path was not borrowed: {path}")).into(),
                );
            }
        }
        Ok(())
    }

    /// An invalid path retains the original Git-order error and offending bytes.
    #[test]
    fn source_snapshot_paths_keep_first_owned_utf8_error() -> TaskResult<()> {
        let first = b"crates/a\xff.rs";
        let expected = String::from_utf8(first.to_vec())
            .err()
            .ok_or_else(|| io::Error::other("source fixture unexpectedly valid"))?;
        let actual = source_snapshot_paths(b"tools/a.rs\0crates/a\xff.rs\0tools/\xe2\0")
            .err()
            .ok_or_else(|| io::Error::other("invalid Git source path accepted"))?
            .downcast::<alloc::string::FromUtf8Error>()?;
        if actual.as_bytes() != expected.as_bytes() {
            return Err(io::Error::other(
                "Git source path error lost the first invalid record's bytes",
            )
            .into());
        }
        if actual.utf8_error() != expected.utf8_error() {
            return Err(
                io::Error::other("Git source path UTF-8 error position or width changed").into(),
            );
        }
        if actual.to_string() != expected.to_string() {
            return Err(io::Error::other("Git source path UTF-8 error text changed").into());
        }
        Ok(())
    }

    /// Alternates interruptions and short reads and can fail instead of returning EOF.
    struct SourceReadFixture<'a> {
        /// Bytes not yet returned to the reader.
        remaining: &'a [u8],
        /// Whether to interrupt the next read.
        interrupt: bool,
        /// Whether the completed prefix is followed by a terminal I/O error.
        fail: bool,
    }

    impl io::Read for SourceReadFixture<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if core::mem::take(&mut self.interrupt) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let target = buffer
                .get_mut(..buffer.len().min(3))
                .ok_or_else(|| io::Error::other("source test buffer range"))?;
            let count = io::Read::read(&mut self.remaining, target)?;
            if count != 0 {
                self.interrupt = true;
            } else if self.fail {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "synthetic source read failure",
                ));
            }
            Ok(count)
        }
    }

    /// Retries interrupted short reads and never publishes a partial record after a hard error.
    #[test]
    fn source_stream_retries_interruptions_and_returns_terminal_read_errors() {
        let bytes = b"streamed source bytes";
        let expected: (usize, [u8; 32]) = (bytes.len(), Sha256::digest(bytes).into());
        let stream = |fail| SourceReadFixture {
            remaining: bytes,
            interrupt: true,
            fail,
        };
        assert_eq!(hash_source_contents(stream(false)).ok(), Some(expected));
        assert_eq!(
            hash_source_contents(stream(true))
                .err()
                .map(|error| (error.kind(), error.to_string())),
            Some((
                io::ErrorKind::PermissionDenied,
                "synthetic source read failure".to_owned(),
            ))
        );
    }

    /// Snapshot records distinguish content changes, missing files, and path changes.
    #[test]
    fn source_records_bind_path_state_and_content() {
        let baseline = record_digest("crates/a.rs", Some(b"one"));
        assert_ne!(baseline, record_digest("crates/a.rs", Some(b"two")));
        assert_ne!(baseline, record_digest("crates/b.rs", Some(b"one")));
        assert_ne!(baseline, record_digest("crates/a.rs", None));
    }
    /// Returns the digest of one normalized source record.
    fn record_digest(path: &str, contents: Option<&[u8]>) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hash_source_record(
            &mut hasher,
            path,
            contents.map(|bytes| (bytes.len(), Sha256::digest(bytes).into())),
        );
        hasher.finalize().into()
    }
}
