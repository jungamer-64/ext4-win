use crate::{
    TaskResult,
    process::{run_checked, run_checked_output},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Seek as _, Write as _},
    path::Path,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

/// Owns independent JBD2, HTree, crash-cut, and fixture-provenance scenarios.
mod scenarios;

#[cfg(windows)]
pub(crate) use scenarios::{
    LIVE_RECOVERY_PATH, LIVE_RECOVERY_PAYLOAD, stage_live_journal_recovery,
};
pub(crate) use scenarios::{
    verify_htree_interop, verify_journal_fixture_provenance, verify_journal_interop,
    verify_retained_internal_interop, verify_ro_interop,
};

/// Native Linux tools or the same tools reached through one installed WSL distribution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LinuxEnvironment {
    /// Host commands execute directly.
    Native,
    /// Host commands execute through `wsl.exe --exec`.
    Wsl,
}

/// Deterministic Linux executable search path used for direct WSL execution.
///
/// `wsl.exe --exec` does not execute through an interactive/login shell and
/// therefore must not rely on the distribution's shell initialization to add
/// administrative directories such as `/usr/sbin`.
///
/// e2fsprogs utilities including `mke2fs`, `debugfs`, and `e2fsck` are normally
/// installed below `/usr/sbin` on Ubuntu.
const WSL_TOOL_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

impl LinuxEnvironment {
    /// Discovers and verifies the manifest-pinned e2fsprogs toolset.
    ///
    /// # Errors
    ///
    /// Returns an error instead of skipping when Linux, WSL, or any required executable is absent,
    /// or when the installed e2fsprogs release differs from the repository authority.
    fn require(expected_e2fsprogs_version: &str) -> TaskResult<Self> {
        let environment = if cfg!(target_os = "linux") {
            Self::Native
        } else if cfg!(target_os = "windows") {
            Self::Wsl
        } else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "ext4 interoperability requires Linux or an installed WSL distribution",
            )
            .into());
        };

        let actual_e2fsprogs_version = environment.e2fsprogs_version()?;
        require_e2fsprogs_version(&actual_e2fsprogs_version, expected_e2fsprogs_version)?;

        for tool in ["debugfs", "e2fsck"] {
            let mut command = environment.command(tool);
            command.arg("-V");

            environment.oracle_output(command, &format!("required {tool} availability"))?;
        }

        Ok(environment)
    }

    /// Builds one direct or WSL-routed child command.
    ///
    /// WSL execution uses `/usr/bin/env` with one deterministic Linux PATH
    /// rather than relying on the non-login environment inherited by
    /// `wsl.exe --exec`.
    fn command(self, program: &str) -> Command {
        match self {
            Self::Native => Command::new(program),

            Self::Wsl => {
                let mut command = Command::new("wsl.exe");

                command
                    .args(["--exec", "/usr/bin/env"])
                    .arg(format!("PATH={WSL_TOOL_PATH}"))
                    .arg(program);

                command
            }
        }
    }

    /// Builds one Linux command with an environment variable visible in the Linux process.
    ///
    /// A Windows environment override on `wsl.exe` is not forwarded into the distribution unless
    /// `WSLENV` is configured. Routing through `/usr/bin/env` keeps fixture generation independent
    /// of the caller's global WSL configuration while avoiding shell interpretation.
    ///
    /// The deterministic PATH also ensures programs located in `/usr/sbin` can be executed when
    /// WSL is entered through `wsl.exe --exec`.
    fn command_with_environment(self, program: &str, key: &str, value: &str) -> Command {
        match self {
            Self::Native => {
                let mut command = Command::new(program);
                command.env(key, value);
                command
            }

            Self::Wsl => {
                let mut command = Command::new("wsl.exe");

                command
                    .args(["--exec", "/usr/bin/env"])
                    .arg(format!("PATH={WSL_TOOL_PATH}"))
                    .arg(format!("{key}={value}"))
                    .arg(program);

                command
            }
        }
    }

    /// Executes one Linux oracle carrying operation-specific diagnostics.
    /// # Errors
    /// Returns native command failure or an uncertain WSL timeout.
    fn oracle_output(self, command: Command, operation: &str) -> TaskResult<std::process::Output> {
        match self {
            #[cfg(windows)]
            Self::Wsl => crate::windows::wsl_request(
                command,
                operation,
                core::time::Duration::from_secs(120),
            ),
            _ => run_checked_output(command, operation),
        }
    }

    /// Converts one host path into the namespace used by the selected Linux tools.
    ///
    /// # Errors
    ///
    /// Returns an error for non-UTF-8 native paths or failed/empty WSL conversion output.
    fn tool_path(self, path: &Path) -> TaskResult<String> {
        match self {
            Self::Native => path
                .to_str()
                .map(str::to_owned)
                .ok_or_else(|| io::Error::other("ext4 gate path is not UTF-8").into()),

            Self::Wsl => {
                let mut command = Command::new("wsl.exe");

                //
                // Use an absolute path here as well so path conversion does
                // not depend on the environment supplied by wsl.exe.
                //
                command.args(["--exec", "/usr/bin/wslpath", "-a"]).arg(path);

                let output = self.oracle_output(command, "path conversion")?;

                let converted = String::from_utf8(output.stdout)?;

                let converted = converted.trim();

                if converted.is_empty() {
                    Err(io::Error::other("WSL returned an empty converted path").into())
                } else {
                    Ok(converted.to_owned())
                }
            }
        }
    }

    /// Returns the exact mke2fs release token used as the e2fsprogs authority.
    ///
    /// # Errors
    ///
    /// Returns an error when mke2fs fails or its WSL completion is uncertain, emits non-UTF-8
    /// diagnostics, or omits its version token.
    fn e2fsprogs_version(self) -> TaskResult<String> {
        let mut command = self.command("mke2fs");
        command.arg("-V");

        let output = self.oracle_output(command, "e2fsprogs version query")?;

        let mut bytes = output.stdout;
        bytes.extend_from_slice(&output.stderr);

        let version_output = String::from_utf8(bytes)?;

        version_output
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix("mke2fs ")
                    .and_then(|suffix| suffix.split_ascii_whitespace().next())
            })
            .map(ToOwned::to_owned)
            .ok_or_else(|| io::Error::other("mke2fs omitted its version token").into())
    }

    /// Requires root authority and usable loop-device tooling for provenance reproduction.
    ///
    /// # Errors
    ///
    /// Returns an error when `id`, `losetup`, or loop-device allocation is unavailable, or the
    /// selected Linux environment does not run as root.
    fn require_loop_device_authority(self) -> TaskResult<()> {
        let mut identity = self.command("id");

        identity.arg("-u");

        let output = run_checked_output(identity, "Linux effective-user query")?;

        if String::from_utf8(output.stdout)?.trim() != "0" {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "external journal fixture provenance requires Linux root authority",
            )
            .into());
        }

        let mut version = self.command("losetup");

        version.arg("--version");

        run_checked(version, "required loop-device tooling")?;

        let mut free = self.command("losetup");

        free.arg("--find");

        run_checked_output(free, "free loop-device query")?;

        Ok(())
    }
}

/// Enforces the repository's exact e2fsprogs release authority.
///
/// # Errors
///
/// Returns an error when the discovered release differs from the manifest-pinned release.
fn require_e2fsprogs_version(actual: &str, expected: &str) -> TaskResult<()> {
    if actual == expected {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "ext4 interoperability requires manifest-pinned e2fsprogs {expected}, found {actual}"
        ))
        .into())
    }
}

/// Host-side storage behavior required by the production core state machines.
trait HostStorage {
    /// Returns the selected device length.
    ///
    /// # Errors
    ///
    /// Returns an error when the target is unavailable or its metadata cannot be read.
    fn length(&self, target: ext4_core::StorageTarget) -> TaskResult<u64>;
    /// Reads one exact range from the selected volatile image.
    ///
    /// # Errors
    ///
    /// Returns an error when the target is unavailable or the exact range cannot be read.
    fn read_exact(
        &mut self,
        target: ext4_core::StorageTarget,
        offset: u64,
        output: &mut [u8],
    ) -> TaskResult<()>;
    /// Applies one complete write to the selected volatile image.
    ///
    /// # Errors
    ///
    /// Returns an error when the target is unavailable or the complete range cannot be written.
    fn write_all(
        &mut self,
        target: ext4_core::StorageTarget,
        offset: u64,
        input: &[u8],
    ) -> TaskResult<()>;
    /// Makes only the selected device's volatile image durable.
    ///
    /// # Errors
    ///
    /// Returns an error when the target is unavailable or cannot reach host durability.
    fn flush(&mut self, target: ext4_core::StorageTarget) -> TaskResult<()>;
}

/// Direct host-file implementation used by ordinary interoperability execution.
#[derive(Debug)]
struct FileStorageAdapter {
    /// Primary filesystem image.
    filesystem: File,
    /// External journal image when the mounted profile requires one.
    external_journal: Option<File>,
}

/// One write completed against a volatile crash-model device since its last flush.
#[derive(Debug)]
struct PendingCrashWrite {
    /// Device-relative byte offset.
    offset: u64,
    /// Complete write payload retained for sector-prefix materialization.
    bytes: Vec<u8>,
}

/// Independent volatile/durable state for one crash-model device.
#[derive(Debug)]
struct CrashDeviceImage {
    /// Caller-visible image used by core reads and volatile writes.
    volatile: File,
    /// Last state made durable by a successful flush.
    durable: Vec<u8>,
    /// Ordered writes accepted after the last successful device-local flush.
    pending: Vec<PendingCrashWrite>,
}

/// Fault adapter keeping filesystem and external journal durability independent.
#[derive(Debug)]
struct CrashStorageAdapter {
    /// Primary filesystem device state.
    filesystem: CrashDeviceImage,
    /// Dedicated external journal device state when selected by the mounted profile.
    external_journal: Option<CrashDeviceImage>,
}

/// Shape of one completed write or flush in a production workflow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StorageEffect {
    /// One volatile write whose crash persistence is selectable at 512-byte boundaries.
    Write {
        /// Device receiving the write.
        target: ext4_core::StorageTarget,
        /// Complete write byte length.
        bytes: usize,
    },
    /// One successful flush affecting only its selected device.
    Flush {
        /// Device made durable.
        target: ext4_core::StorageTarget,
    },
}

/// Exact crash boundary selected from a previously probed storage-effect trace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EffectCut {
    /// One-based effect index.
    effect: usize,
    /// Volatile bytes selected independently of request completion order.
    persistence: CrashPersistence,
}

/// Crash persistence of writes not covered by a successful device-local flush.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CrashPersistence {
    /// Lose every unflushed write on both devices.
    DurableOnly,
    /// Persist a prefix of one pending write without imposing order on the other writes.
    Write {
        /// Device containing the selected pending write.
        target: ext4_core::StorageTarget,
        /// Zero selects the newest pending write on this device.
        from_end: usize,
        /// Sector-aligned bytes retained from the selected write.
        prefix: usize,
        /// Persistence of every other unflushed write, including the other device.
        others: PendingPersistence,
    },
}

/// Independent persistence choice for unselected pending writes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PendingPersistence {
    /// None of their bytes survive.
    Lost,
    /// All of their bytes survive.
    Complete,
}

/// Recovery obligations established by this mutation's completed journal barrier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MutationCommit {
    /// No successful commit barrier has been observed; either atomic endpoint is permitted.
    Pending,
    /// The commit barrier succeeded, so recovery must retain the new endpoint.
    Durable,
}

/// Independently observed atomic endpoint after crash recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MutationEndpoint {
    /// Complete predecessor state.
    Old,
    /// Complete successor state.
    New,
}

impl MutationCommit {
    /// Checks atomicity without allowing a durable successor to disappear.
    /// # Errors
    /// Rejects the predecessor endpoint after a successful commit barrier.
    fn require_endpoint(self, endpoint: MutationEndpoint) -> TaskResult<()> {
        if self == Self::Durable && endpoint == MutationEndpoint::Old {
            return Err(io::Error::other("crash recovery lost a durable mutation").into());
        }
        Ok(())
    }
}

/// Progress of one production workflow stopped only after a selected write or flush effect.
#[derive(Debug, Eq, PartialEq)]
struct EffectBoundaryRun {
    /// Whether the workflow reached its semantic terminal state instead of simulating a crash.
    completed: bool,
    /// Exact ordered effect shapes observed before termination.
    effects: Vec<StorageEffect>,
    /// Recovery obligation at the selected physical persistence boundary.
    commit: MutationCommit,
}

/// Counts production durability effects and withholds the completion that crosses a selected
/// crash boundary.
#[derive(Debug)]
struct EffectBoundaryController {
    /// Selected write-prefix or completed-flush crash boundary.
    cut: Option<EffectCut>,
    /// Ordered effect trace used to enumerate every subsequent crash run.
    effects: Vec<StorageEffect>,
    /// Becomes durable only at the mutation's journal commit flush.
    commit: MutationCommit,
}

impl EffectBoundaryController {
    /// Creates one full execution or a crash execution stopped after an exact effect count.
    ///
    /// # Errors
    ///
    /// Returns an error when zero is supplied even though effect boundaries are one-based.
    fn new(cut: Option<EffectCut>) -> TaskResult<Self> {
        if cut.is_some_and(|cut| cut.effect == 0) {
            return Err(io::Error::other("effect boundary zero is invalid").into());
        }
        Ok(Self {
            cut,
            effects: Vec::new(),
            commit: MutationCommit::Pending,
        })
    }

    /// Executes one request and returns no completion when its durable effect is the selected
    /// simulated-crash boundary.
    ///
    /// A cut chooses pending-write persistence independently of submission order on both devices.
    /// Successful flushes always retain all earlier writes on their target device.
    ///
    /// # Errors
    ///
    /// Returns an error for request I/O or host durability failure.
    fn complete(
        &mut self,
        storage: &mut CrashStorageAdapter,
        request: ext4_core::StorageRequest,
    ) -> TaskResult<Option<ext4_core::StorageCompletion>> {
        let effect = match &request {
            ext4_core::StorageRequest::Read { .. } => None,
            ext4_core::StorageRequest::Write { target, buffer, .. } => Some(StorageEffect::Write {
                target: *target,
                bytes: buffer.len(),
            }),
            ext4_core::StorageRequest::Flush { target } => {
                Some(StorageEffect::Flush { target: *target })
            }
        };
        let completion = complete_file_request(storage, request)?;
        if let Some(effect) = effect {
            self.effects.push(effect);
            if let Some(cut) = self.cut.filter(|cut| cut.effect == self.effects.len()) {
                storage.materialize(cut.persistence)?;
                return Ok(None);
            }
        }
        Ok(Some(completion))
    }

    /// Observes the exact journal flush that establishes this mutation's durability.
    /// A crash after the flush effect retains the obligation even without its acknowledgement.
    /// # Errors
    /// Rejects a non-journal barrier, I/O failure or invalid completion identity.
    fn complete_commit(
        &mut self,
        storage: &mut CrashStorageAdapter,
        (request, pending): (
            ext4_core::StorageRequest,
            ext4_core::PendingCommitDurability,
        ),
    ) -> TaskResult<Option<ext4_core::CommittedTransaction>> {
        let journal_target = if storage.external_journal.is_some() {
            ext4_core::StorageTarget::ExternalJournal
        } else {
            ext4_core::StorageTarget::Filesystem
        };
        if !matches!(&request, ext4_core::StorageRequest::Flush { target } if *target == journal_target)
        {
            return Err(
                io::Error::other("commit durability requires its journal device flush").into(),
            );
        }
        let completion = self.complete(storage, request)?;
        self.commit = MutationCommit::Durable;
        completion
            .map(|completion| pending.complete(completion).map_err(core_task_error))
            .transpose()
            .map_err(Into::into)
    }

    /// Reports a simulated crash after the selected completion.
    fn stopped(self) -> EffectBoundaryRun {
        EffectBoundaryRun {
            completed: false,
            effects: self.effects,
            commit: self.commit,
        }
    }

    /// Reports normal completion of the production workflow.
    fn completed(self) -> EffectBoundaryRun {
        EffectBoundaryRun {
            completed: true,
            effects: self.effects,
            commit: self.commit,
        }
    }
}

/// Result of consuming a preallocated request sequence through one crash-boundary controller.
#[derive(Debug)]
enum BoundarySequence<Next> {
    /// The operation state was deliberately abandoned after an applied storage effect.
    Stopped,
    /// Every request completed and the production continuation is available.
    Finished(Next),
}

impl FileStorageAdapter {
    /// Opens one internal-journal filesystem for production state-machine execution.
    ///
    /// # Errors
    ///
    /// Returns an error when the image cannot be opened read/write.
    fn open_internal(filesystem: &Path) -> TaskResult<Self> {
        Ok(Self {
            filesystem: OpenOptions::new().read(true).write(true).open(filesystem)?,
            external_journal: None,
        })
    }

    /// Opens a primary filesystem and its external journal as two distinct storage targets.
    ///
    /// # Errors
    ///
    /// Returns an error when either image cannot be opened read/write.
    fn open_external(filesystem: &Path, external_journal: &Path) -> TaskResult<Self> {
        Ok(Self {
            filesystem: OpenOptions::new().read(true).write(true).open(filesystem)?,
            external_journal: Some(
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(external_journal)?,
            ),
        })
    }

    /// Returns one routed host file or rejects an unavailable external target.
    ///
    /// # Errors
    ///
    /// Returns an error when an internal-only adapter receives an external-journal request.
    fn target_mut(&mut self, target: ext4_core::StorageTarget) -> TaskResult<&mut File> {
        match target {
            ext4_core::StorageTarget::Filesystem => Ok(&mut self.filesystem),
            ext4_core::StorageTarget::ExternalJournal => self
                .external_journal
                .as_mut()
                .ok_or_else(|| io::Error::other("unexpected external-journal request").into()),
        }
    }

    /// Returns one routed immutable host file or rejects an unavailable external target.
    /// # Errors
    ///
    /// Returns an error when an internal-only adapter receives an external-journal request.
    fn target(&self, target: ext4_core::StorageTarget) -> TaskResult<&File> {
        match target {
            ext4_core::StorageTarget::Filesystem => Ok(&self.filesystem),
            ext4_core::StorageTarget::ExternalJournal => self
                .external_journal
                .as_ref()
                .ok_or_else(|| io::Error::other("unexpected external-journal request").into()),
        }
    }
}

impl HostStorage for FileStorageAdapter {
    fn length(&self, target: ext4_core::StorageTarget) -> TaskResult<u64> {
        Ok(self.target(target)?.metadata()?.len())
    }

    fn read_exact(
        &mut self,
        target: ext4_core::StorageTarget,
        offset: u64,
        output: &mut [u8],
    ) -> TaskResult<()> {
        let file = self.target_mut(target)?;
        file.seek(io::SeekFrom::Start(offset))?;
        file.read_exact(output)?;
        Ok(())
    }

    fn write_all(
        &mut self,
        target: ext4_core::StorageTarget,
        offset: u64,
        input: &[u8],
    ) -> TaskResult<()> {
        let file = self.target_mut(target)?;
        file.seek(io::SeekFrom::Start(offset))?;
        file.write_all(input)?;
        Ok(())
    }

    fn flush(&mut self, target: ext4_core::StorageTarget) -> TaskResult<()> {
        self.target_mut(target)?.sync_all()?;
        Ok(())
    }
}

impl CrashDeviceImage {
    /// Opens one volatile image and snapshots its initial durable bytes.
    /// # Errors
    ///
    /// Returns an error when the image cannot be read or opened read/write.
    fn open(path: &Path) -> TaskResult<Self> {
        Ok(Self {
            volatile: OpenOptions::new().read(true).write(true).open(path)?,
            durable: fs::read(path)?,
            pending: Vec::new(),
        })
    }

    /// Copies the volatile device state into its durable image after a successful flush.
    /// # Errors
    ///
    /// Returns an error when host synchronization or image reading fails.
    fn flush(&mut self) -> TaskResult<()> {
        self.volatile.sync_all()?;
        self.volatile.seek(io::SeekFrom::Start(0))?;
        self.durable.clear();
        self.volatile.read_to_end(&mut self.durable)?;
        self.pending.clear();
        Ok(())
    }

    /// Materializes one device from its checkpoint and the selected pending-write outcome.
    /// # Errors
    /// Returns an invalid pending-write selection, non-sector prefix or host I/O failure.
    fn materialize(
        &mut self,
        target: ext4_core::StorageTarget,
        persistence: CrashPersistence,
    ) -> TaskResult<()> {
        let (selected, others) = match persistence {
            CrashPersistence::DurableOnly => (None, PendingPersistence::Lost),
            CrashPersistence::Write {
                target: selected_target,
                from_end,
                prefix,
                others,
            } => {
                let selected = if selected_target == target {
                    let write =
                        self.pending.iter().rev().nth(from_end).ok_or_else(|| {
                            io::Error::other("crash selection has no pending write")
                        })?;
                    if prefix > write.bytes.len() || prefix % 512 != 0 {
                        return Err(
                            io::Error::other("crash prefix is not a bounded sector range").into(),
                        );
                    }
                    Some((from_end, prefix))
                } else {
                    None
                };
                (selected, others)
            }
        };
        self.volatile.set_len(u64::try_from(self.durable.len())?)?;
        self.volatile.seek(io::SeekFrom::Start(0))?;
        self.volatile.write_all(&self.durable)?;
        for (index, write) in self.pending.iter().enumerate() {
            let from_end = self
                .pending
                .len()
                .checked_sub(index)
                .and_then(|value| value.checked_sub(1))
                .ok_or_else(|| io::Error::other("pending-write coordinate overflow"))?;
            let length = match selected {
                Some((selected, prefix)) if selected == from_end => prefix,
                _ if others == PendingPersistence::Complete => write.bytes.len(),
                _ => 0,
            };
            let bytes = write
                .bytes
                .get(..length)
                .ok_or_else(|| io::Error::other("pending-write prefix exceeds payload"))?;
            write_host_range(&mut self.volatile, write.offset, bytes)?;
        }
        self.volatile.sync_all()?;
        Ok(())
    }
}

impl CrashStorageAdapter {
    /// Opens one internally journaled device image for a fault run.
    /// # Errors
    ///
    /// Returns an error when the filesystem image cannot be opened or snapshotted.
    fn open_internal(filesystem: &Path) -> TaskResult<Self> {
        Ok(Self {
            filesystem: CrashDeviceImage::open(filesystem)?,
            external_journal: None,
        })
    }

    /// Opens two independently durable device images for one external-journal fault run.
    /// # Errors
    ///
    /// Returns an error when either image cannot be opened or snapshotted.
    fn open_external(filesystem: &Path, external_journal: &Path) -> TaskResult<Self> {
        Ok(Self {
            filesystem: CrashDeviceImage::open(filesystem)?,
            external_journal: Some(CrashDeviceImage::open(external_journal)?),
        })
    }

    /// Returns the selected crash-model device.
    /// # Errors
    ///
    /// Returns an error when an internal-journal run receives an external-journal request.
    fn target(&self, target: ext4_core::StorageTarget) -> TaskResult<&CrashDeviceImage> {
        match target {
            ext4_core::StorageTarget::Filesystem => Ok(&self.filesystem),
            ext4_core::StorageTarget::ExternalJournal => self
                .external_journal
                .as_ref()
                .ok_or_else(|| io::Error::other("unexpected external-journal request").into()),
        }
    }

    /// Returns the uniquely borrowed selected crash-model device.
    /// # Errors
    ///
    /// Returns an error when an internal-journal run receives an external-journal request.
    fn target_mut(
        &mut self,
        target: ext4_core::StorageTarget,
    ) -> TaskResult<&mut CrashDeviceImage> {
        match target {
            ext4_core::StorageTarget::Filesystem => Ok(&mut self.filesystem),
            ext4_core::StorageTarget::ExternalJournal => self
                .external_journal
                .as_mut()
                .ok_or_else(|| io::Error::other("unexpected external-journal request").into()),
        }
    }

    /// Applies one crash outcome to both independently durable devices.
    /// # Errors
    /// Returns an unavailable selected device, invalid prefix or host materialization failure.
    fn materialize(&mut self, persistence: CrashPersistence) -> TaskResult<()> {
        if let CrashPersistence::Write { target, .. } = persistence {
            self.target(target)?;
        }
        self.filesystem
            .materialize(ext4_core::StorageTarget::Filesystem, persistence)?;
        if let Some(journal) = self.external_journal.as_mut() {
            journal.materialize(ext4_core::StorageTarget::ExternalJournal, persistence)?;
        }
        Ok(())
    }
}

impl HostStorage for CrashStorageAdapter {
    fn length(&self, target: ext4_core::StorageTarget) -> TaskResult<u64> {
        Ok(self.target(target)?.volatile.metadata()?.len())
    }

    fn read_exact(
        &mut self,
        target: ext4_core::StorageTarget,
        offset: u64,
        output: &mut [u8],
    ) -> TaskResult<()> {
        let file = &mut self.target_mut(target)?.volatile;
        file.seek(io::SeekFrom::Start(offset))?;
        file.read_exact(output)?;
        Ok(())
    }

    fn write_all(
        &mut self,
        target: ext4_core::StorageTarget,
        offset: u64,
        input: &[u8],
    ) -> TaskResult<()> {
        let device = self.target_mut(target)?;
        write_host_range(&mut device.volatile, offset, input)?;
        device.pending.push(PendingCrashWrite {
            offset,
            bytes: input.to_vec(),
        });
        Ok(())
    }

    fn flush(&mut self, target: ext4_core::StorageTarget) -> TaskResult<()> {
        self.target_mut(target)?.flush()
    }
}

/// Writes one exact host-file range without changing bytes outside the supplied slice.
/// # Errors
///
/// Returns an error when seeking or writing the selected range fails.
fn write_host_range(file: &mut File, offset: u64, bytes: &[u8]) -> TaskResult<()> {
    file.seek(io::SeekFrom::Start(offset))?;
    file.write_all(bytes)?;
    Ok(())
}

/// Resolves UUID admission before selecting media authority.
/// # Errors
/// Propagates storage, allocation, or primary validation failure.
fn probe_core_mount<S: HostStorage>(
    storage: &mut S,
    length: ext4_core::DeviceLength,
) -> TaskResult<ext4_core::ProbedMount> {
    let mut probe = Box::try_new(ext4_core::MountProbeOperation::new(length))?
        .advance(ext4_core::StorageEvent::Admitted);
    loop {
        probe = match probe {
            ext4_core::MountProbeTransition::SubmitLower { request, suspended } => suspended
                .advance(ext4_core::StorageEvent::StorageCompleted(
                    complete_file_request(storage, request)?,
                )),
            ext4_core::MountProbeTransition::Complete(result) => {
                return result.map_err(|error| core_task_error(error).into());
            }
        };
    }
}

/// One immutable process clock origin; it owns no configuration, resource or shutdown work.
static MMP_CLOCK_ORIGIN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// Samples both domains from host clocks, retaining one monotonic origin across mount operations.
/// # Errors
/// Returns an unrepresentable clock or pre-epoch wall time.
fn mmp_time() -> TaskResult<ext4_core::MmpTime> {
    let origin = MMP_CLOCK_ORIGIN.get_or_init(std::time::Instant::now);
    Ok(ext4_core::MmpTime::new(
        u64::try_from(origin.elapsed().as_millis())?,
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    ))
}
/// Requests a new owner identity from the host RNG; fixture names and wall clocks are not entropy.
/// # Errors
/// Propagates host entropy failures or exhaustion of core mount identities before media I/O.
fn mmp_owner() -> TaskResult<ext4_core::MmpOwner> {
    let mut entropy = [0; 16];
    #[cfg(windows)]
    windows_host::secure_random(&mut entropy)?;
    #[cfg(not(windows))]
    File::open("/dev/urandom")?.read_exact(&mut entropy)?;
    Ok(ext4_core::MmpOwner::new(entropy).map_err(core_task_error)?)
}

/// Opens and fully mounts one internal-journal image through the public production protocol.
///
/// # Errors
///
/// Returns an error for device geometry, host I/O, unexpected external discovery, or core mount
/// rejection.
fn mount_internal_core<S: HostStorage>(
    storage: &mut S,
    access: ext4_core::MountAccess,
    device_access: ext4_core::DeviceWriteAccess,
) -> TaskResult<Box<ext4_core::CompletedMount>> {
    let filesystem_length =
        ext4_core::DeviceLength::from_bytes(storage.length(ext4_core::StorageTarget::Filesystem)?);
    let mut transition = Box::try_new(
        probe_core_mount(storage, filesystem_length)?
            .start(
                ext4_core::FscryptKeySet::empty(),
                access,
                device_access,
                mmp_owner()?,
                mmp_time()?,
            )
            .map_err(|reason| ext4_core::MountFailure {
                reason,
                media: ext4_core::MountMediaOutcome::Unchanged,
            })?,
    )?
    .advance(ext4_core::MountEvent::Admitted, mmp_time()?);
    loop {
        match transition {
            ext4_core::MountTransition::SubmitLower { request, suspended }
            | ext4_core::MountTransition::SubmitOwnership { request, suspended } => {
                let completion = complete_file_request(storage, request)?;
                transition = suspended.advance(
                    ext4_core::MountEvent::StorageCompleted(completion),
                    mmp_time()?,
                );
            }
            ext4_core::MountTransition::DiscoverExternalJournal { .. } => {
                return Err(io::Error::other(
                    "internal-journal interoperability image requested external discovery",
                )
                .into());
            }
            ext4_core::MountTransition::WaitForTimer { seconds, suspended } => {
                std::thread::sleep(core::time::Duration::from_secs(u64::from(seconds)));
                transition = suspended.advance(ext4_core::MountEvent::TimerElapsed, mmp_time()?);
            }
            ext4_core::MountTransition::Complete(result) => {
                return result.map_err(Into::into);
            }
        }
    }
}

/// Opens and fully mounts one external-journal image pair through the public production protocol.
///
/// # Errors
///
/// Returns an error for device geometry, host I/O, probe mismatch, or core mount rejection.
fn mount_external_core<S: HostStorage>(
    storage: &mut S,
) -> TaskResult<Box<ext4_core::CompletedMount>> {
    let filesystem_length =
        ext4_core::DeviceLength::from_bytes(storage.length(ext4_core::StorageTarget::Filesystem)?);
    let external_length = ext4_core::DeviceLength::from_bytes(
        storage.length(ext4_core::StorageTarget::ExternalJournal)?,
    );
    let mut transition = Box::try_new(
        probe_core_mount(storage, filesystem_length)?
            .start(
                ext4_core::FscryptKeySet::empty(),
                ext4_core::MountAccess::ReadWrite,
                ext4_core::DeviceWriteAccess::Writable,
                mmp_owner()?,
                mmp_time()?,
            )
            .map_err(core_task_error)?,
    )?
    .advance(ext4_core::MountEvent::Admitted, mmp_time()?);
    loop {
        match transition {
            ext4_core::MountTransition::SubmitLower { request, suspended }
            | ext4_core::MountTransition::SubmitOwnership { request, suspended } => {
                let completion = complete_file_request(storage, request)?;
                transition = suspended.advance(
                    ext4_core::MountEvent::StorageCompleted(completion),
                    mmp_time()?,
                );
            }
            ext4_core::MountTransition::DiscoverExternalJournal {
                requirement,
                suspended,
            } => {
                let validated = drive_external_probe(storage, requirement, external_length)?;
                transition = suspended.attach_external_journal(
                    validated,
                    ext4_core::DeviceWriteAccess::Writable,
                    mmp_time()?,
                );
            }
            ext4_core::MountTransition::WaitForTimer { seconds, suspended } => {
                std::thread::sleep(core::time::Duration::from_secs(u64::from(seconds)));
                transition = suspended.advance(ext4_core::MountEvent::TimerElapsed, mmp_time()?);
            }
            ext4_core::MountTransition::Complete(result) => {
                return result.map_err(|error| core_task_error(error).into());
            }
        }
    }
}

/// Runs an internal-journal mount until normal completion or one selected storage effect.
/// # Errors
/// Returns an error for invalid boundary selection, host I/O, external discovery, or core rejection.
fn run_internal_mount_until_boundary(
    filesystem: &Path,
    access: ext4_core::MountAccess,
    cut: Option<EffectCut>,
) -> TaskResult<EffectBoundaryRun> {
    let mut storage = CrashStorageAdapter::open_internal(filesystem)?;
    let filesystem_length =
        ext4_core::DeviceLength::from_bytes(storage.length(ext4_core::StorageTarget::Filesystem)?);
    let mut controller = EffectBoundaryController::new(cut)?;
    let mut transition = Box::try_new(
        probe_core_mount(&mut storage, filesystem_length)?
            .start(
                ext4_core::FscryptKeySet::empty(),
                access,
                ext4_core::DeviceWriteAccess::Writable,
                mmp_owner()?,
                mmp_time()?,
            )
            .map_err(core_task_error)?,
    )?
    .advance(ext4_core::MountEvent::Admitted, mmp_time()?);
    loop {
        match transition {
            ext4_core::MountTransition::SubmitLower { request, suspended }
            | ext4_core::MountTransition::SubmitOwnership { request, suspended } => {
                let Some(completion) = controller.complete(&mut storage, request)? else {
                    return Ok(controller.stopped());
                };
                transition = suspended.advance(
                    ext4_core::MountEvent::StorageCompleted(completion),
                    mmp_time()?,
                );
            }
            ext4_core::MountTransition::DiscoverExternalJournal { .. } => {
                return Err(io::Error::other(
                    "internal-journal fault image requested external discovery",
                )
                .into());
            }
            ext4_core::MountTransition::WaitForTimer { seconds, suspended } => {
                std::thread::sleep(core::time::Duration::from_secs(u64::from(seconds)));
                transition = suspended.advance(ext4_core::MountEvent::TimerElapsed, mmp_time()?);
            }
            ext4_core::MountTransition::Complete(result) => {
                result.map_err(core_task_error)?;
                storage.materialize(CrashPersistence::DurableOnly)?;
                return Ok(controller.completed());
            }
        }
    }
}

/// Samples the host wall clock at the close boundary.
/// # Errors
/// Returns an unavailable or unrepresentable Unix timestamp.
fn current_ext4_time() -> TaskResult<ext4_core::Ext4Timestamp> {
    Ok(ext4_core::Ext4Timestamp::new(
        i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?,
        0,
    )
    .map_err(core_task_error)?)
}

/// Runs a clean close for one mounted profile through the same storage boundary.
///
/// # Errors
///
/// Propagates allocation, timestamp, storage and terminal clean-close failures. A suspended close
/// resumes with the corresponding storage completion.
fn complete_core_clean_close<S: HostStorage>(
    storage: &mut S,
    profile: &ext4_core::MountedProfile,
    coordinator: &ext4_core::MutationCoordinatorState,
) -> TaskResult<()> {
    let mut close = Box::try_new(ext4_core::CleanCloseOperation::new(profile))?
        .start(coordinator, current_ext4_time()?);
    loop {
        match close {
            ext4_core::CleanCloseTransition::SubmitLower { request, suspended } => {
                let completion = complete_file_request(storage, request)?;
                close = suspended.advance(completion);
            }
            ext4_core::CleanCloseTransition::Complete(result) => {
                result.map_err(core_task_error)?;
                return Ok(());
            }
        }
    }
}

/// Runs external-journal mount/recovery until normal completion or one selected storage effect.
///
/// # Errors
///
/// Returns an error for invalid boundary selection, host I/O, probe failure, or core rejection.
fn run_external_mount_until_boundary(
    filesystem: &Path,
    journal: &Path,
    cut: Option<EffectCut>,
) -> TaskResult<EffectBoundaryRun> {
    let mut storage = CrashStorageAdapter::open_external(filesystem, journal)?;
    let filesystem_length =
        ext4_core::DeviceLength::from_bytes(storage.length(ext4_core::StorageTarget::Filesystem)?);
    let external_length = ext4_core::DeviceLength::from_bytes(
        storage.length(ext4_core::StorageTarget::ExternalJournal)?,
    );
    let mut controller = EffectBoundaryController::new(cut)?;
    let mut transition = Box::try_new(
        probe_core_mount(&mut storage, filesystem_length)?
            .start(
                ext4_core::FscryptKeySet::empty(),
                ext4_core::MountAccess::ReadWrite,
                ext4_core::DeviceWriteAccess::Writable,
                mmp_owner()?,
                mmp_time()?,
            )
            .map_err(core_task_error)?,
    )?
    .advance(ext4_core::MountEvent::Admitted, mmp_time()?);
    loop {
        match transition {
            ext4_core::MountTransition::SubmitLower { request, suspended }
            | ext4_core::MountTransition::SubmitOwnership { request, suspended } => {
                let Some(completion) = controller.complete(&mut storage, request)? else {
                    return Ok(controller.stopped());
                };
                transition = suspended.advance(
                    ext4_core::MountEvent::StorageCompleted(completion),
                    mmp_time()?,
                );
            }
            ext4_core::MountTransition::DiscoverExternalJournal {
                requirement,
                suspended,
            } => {
                let validated = drive_external_probe(&mut storage, requirement, external_length)?;
                transition = suspended.attach_external_journal(
                    validated,
                    ext4_core::DeviceWriteAccess::Writable,
                    mmp_time()?,
                );
            }
            ext4_core::MountTransition::WaitForTimer { seconds, suspended } => {
                std::thread::sleep(core::time::Duration::from_secs(u64::from(seconds)));
                transition = suspended.advance(ext4_core::MountEvent::TimerElapsed, mmp_time()?);
            }
            ext4_core::MountTransition::Complete(result) => {
                result.map_err(core_task_error)?;
                storage.materialize(CrashPersistence::DurableOnly)?;
                return Ok(controller.completed());
            }
        }
    }
}

/// Mounts a clean external-journal pair and runs clean close until one selected effect boundary.
///
/// # Errors
///
/// Returns an error for mount/close protocol failure or host storage I/O.
fn run_external_clean_close_until_boundary(
    filesystem: &Path,
    journal: &Path,
    cut: Option<EffectCut>,
) -> TaskResult<EffectBoundaryRun> {
    let mut storage = CrashStorageAdapter::open_external(filesystem, journal)?;
    let completed = mount_external_core(&mut storage)?;
    let (profile, _epoch, coordinator, _mmp) = completed.into_parts();
    let mut controller = EffectBoundaryController::new(cut)?;
    let mut close = Box::try_new(ext4_core::CleanCloseOperation::new(&profile))?
        .start(&coordinator, current_ext4_time()?);
    loop {
        match close {
            ext4_core::CleanCloseTransition::SubmitLower { request, suspended } => {
                let Some(completion) = controller.complete(&mut storage, request)? else {
                    return Ok(controller.stopped());
                };
                close = suspended.advance(completion);
            }
            ext4_core::CleanCloseTransition::Complete(result) => {
                result.map_err(core_task_error)?;
                storage.materialize(CrashPersistence::DurableOnly)?;
                return Ok(controller.completed());
            }
        }
    }
}

/// Drives one prepared mutation, its commit and its checkpoint through every durability boundary
/// or one exact cut.
///
/// # Errors
///
/// Returns an error for controller construction, host storage effects, completion identity,
/// acceptance, publication, checkpoint, or final durable materialization failure.
fn run_prepared_mutation_until_boundary(
    storage: &mut CrashStorageAdapter,
    coordinator: &mut ext4_core::MutationCoordinatorState,
    current: ext4_core::CommittedEpoch,
    prepared: PreparedCoreMutation,
    cut: Option<EffectCut>,
) -> TaskResult<EffectBoundaryRun> {
    let mut controller = EffectBoundaryController::new(cut)?;

    let PreparedCoreMutation { writes, lease } = prepared;
    let written = match complete_boundary_sequence(storage, &mut controller, writes)? {
        BoundarySequence::Stopped => return Ok(controller.stopped()),
        BoundarySequence::Finished(written) => written,
    };
    let epoch = accept_written_mutation(coordinator, &current, written, lease)?.epoch;
    let ext4_core::JournalWork::Commit(payload) = coordinator
        .advance_journal(ext4_core::JournalGoal::Committed(epoch.sequence()), &epoch)
        .map_err(core_task_error)?
    else {
        return Err(io::Error::other("accepted mutation did not start a commit").into());
    };
    let payloads = match complete_boundary_sequence(storage, &mut controller, payload)? {
        BoundarySequence::Stopped => return Ok(controller.stopped()),
        BoundarySequence::Finished(payloads) => payloads,
    };
    let Some(commit_record) =
        complete_boundary_transfer(storage, &mut controller, payloads.submit())?
    else {
        return Ok(controller.stopped());
    };
    let Some(commit_durability) =
        complete_boundary_transfer(storage, &mut controller, commit_record.submit())?
    else {
        return Ok(controller.stopped());
    };
    let Some(committed) = controller.complete_commit(storage, commit_durability.submit())? else {
        return Ok(controller.stopped());
    };
    committed.publish(coordinator).map_err(core_task_error)?;
    let ext4_core::JournalWork::Checkpoint(sequence) = coordinator
        .advance_journal(
            ext4_core::JournalGoal::Checkpointed(epoch.sequence()),
            &epoch,
        )
        .map_err(core_task_error)?
    else {
        return Err(io::Error::other("committed mutation did not start a checkpoint").into());
    };
    let home = match complete_boundary_sequence(storage, &mut controller, sequence)? {
        BoundarySequence::Stopped => return Ok(controller.stopped()),
        BoundarySequence::Finished(home) => home,
    };
    let Some(home_completion) =
        complete_boundary_transfer(storage, &mut controller, home.submit())?
    else {
        return Ok(controller.stopped());
    };
    let publication = match home_completion {
        ext4_core::HomeBlockCompletion::Checkpointed(publication) => publication,
        ext4_core::HomeBlockCompletion::Retire(clean_record) => {
            let Some(clean_durability) =
                complete_boundary_transfer(storage, &mut controller, clean_record.submit())?
            else {
                return Ok(controller.stopped());
            };
            let (request, pending) = clean_durability.submit();
            let Some(completion) = controller.complete(storage, request)? else {
                return Ok(controller.stopped());
            };
            pending.complete(completion).map_err(core_task_error)?
        }
    };

    let _checkpointed_epoch = publication
        .publish(coordinator, &epoch)
        .map_err(|(error, _publication)| core_task_error(error))?;
    storage.materialize(CrashPersistence::DurableOnly)?;
    Ok(controller.completed())
}

/// Consumes one production request sequence until completion or the selected crash boundary.
///
/// # Errors
///
/// Propagates host I/O, effect accounting and completion identity failures. Reaching the selected
/// cut returns `BoundarySequence::Stopped` rather than an error.
fn complete_boundary_sequence<Next>(
    storage: &mut CrashStorageAdapter,
    controller: &mut EffectBoundaryController,
    mut sequence: ext4_core::StorageRequestSequence<Next>,
) -> TaskResult<BoundarySequence<Next>> {
    loop {
        match sequence.advance() {
            ext4_core::StorageRequestSequenceStep::Submit { request, suspended } => {
                let Some(next) =
                    complete_boundary_transfer(storage, controller, (request, suspended))?
                else {
                    return Ok(BoundarySequence::Stopped);
                };
                sequence = next;
            }
            ext4_core::StorageRequestSequenceStep::Finished(next) => {
                return Ok(BoundarySequence::Finished(next));
            }
        }
    }
}

/// Executes one typestate-owned request and validates its completion unless a crash is selected.
///
/// # Errors
///
/// Propagates host I/O, effect accounting and completion identity failures. The chosen cut returns
/// `Ok(None)` instead of fabricating a completion.
fn complete_boundary_transfer<Next>(
    storage: &mut CrashStorageAdapter,
    controller: &mut EffectBoundaryController,
    (request, pending): (
        ext4_core::StorageRequest,
        ext4_core::PendingStorageTransfer<Next>,
    ),
) -> TaskResult<Option<Next>> {
    let Some(completion) = controller.complete(storage, request)? else {
        return Ok(None);
    };
    Ok(pending
        .complete(completion)
        .map(Some)
        .map_err(core_task_error)?)
}

/// Executes the public production mount/recovery and clean-close protocols against one image file.
///
/// # Errors
///
/// Returns an error for host file I/O, unexpected external discovery, or any core terminal error.
fn drive_core_mount_and_clean_close(image: &Path) -> TaskResult<()> {
    let mut storage = FileStorageAdapter::open_internal(image)?;
    let completed = mount_internal_core(
        &mut storage,
        ext4_core::MountAccess::ReadWrite,
        ext4_core::DeviceWriteAccess::Writable,
    )?;
    let (profile, _epoch, coordinator, _mmp) = completed.into_parts();
    complete_core_clean_close(&mut storage, &profile, &coordinator)
}

/// Executes production external discovery, validation, recovery, and clean close against two
/// ordinary host files.
///
/// # Errors
///
/// Returns an error for file I/O, UUID/profile mismatch, unexpected probe outcome, or any core
/// mount/close protocol failure.
fn drive_external_core_mount_and_clean_close(
    filesystem: &Path,
    external_journal: &Path,
) -> TaskResult<()> {
    let mut storage = FileStorageAdapter::open_external(filesystem, external_journal)?;
    let completed = mount_external_core(&mut storage)?;
    let (profile, _epoch, coordinator, _mmp) = completed.into_parts();
    complete_core_clean_close(&mut storage, &profile, &coordinator)
}

/// Runs the public core validator for one exclusively selected external-journal file.
///
/// # Errors
///
/// Returns an error for file I/O, core corruption, or a UUID mismatch after exclusive selection.
fn drive_external_probe<S: HostStorage>(
    storage: &mut S,
    requirement: ext4_core::ExternalJournalRequirement,
    external_length: ext4_core::DeviceLength,
) -> TaskResult<Box<ext4_core::ValidatedExternalJournal>> {
    let mut transition = Box::try_new(ext4_core::ExternalJournalProbeOperation::new(
        requirement,
        external_length,
    ))?
    .advance(ext4_core::StorageEvent::Admitted);
    loop {
        match transition {
            ext4_core::ExternalJournalProbeTransition::SubmitLower { request, suspended } => {
                let completion = complete_file_request(storage, request)?;
                transition =
                    suspended.advance(ext4_core::StorageEvent::StorageCompleted(completion));
            }
            ext4_core::ExternalJournalProbeTransition::Complete(Ok(
                ext4_core::ExternalJournalProbeOutcome::Match(validated),
            )) => return Ok(validated),
            ext4_core::ExternalJournalProbeTransition::Complete(Ok(
                ext4_core::ExternalJournalProbeOutcome::Mismatch,
            )) => {
                return Err(io::Error::other(
                    "exclusive external journal did not match the filesystem UUID",
                )
                .into());
            }
            ext4_core::ExternalJournalProbeTransition::Complete(Err(error)) => {
                return Err(core_task_error(error).into());
            }
        }
    }
}

/// Mutation whose ordered data writes have not started.
#[derive(Debug)]
struct PreparedCoreMutation {
    /// File data that must reach the filesystem before acceptance.
    writes: ext4_core::StorageRequestSequence<ext4_core::WrittenMutation>,
    /// Permission that these writes hold until acceptance.
    lease: ext4_core::DataWriteLease,
}

/// Resolves and fully preallocates one production mutation against an explicit committed epoch.
///
/// The mutation closure is restarted after lower reads exactly as it is in the driver. Its owned
/// output becomes observable only when resolve reaches a terminal success.
///
/// # Errors
///
/// Returns an error for resolve I/O, mutation rejection, reservation conflict, or fallible
/// preallocation before the first data write.
fn prepare_core_mutation<S, F, R>(
    storage: &mut S,
    profile: &ext4_core::MountedProfile,
    epoch: &ext4_core::CommittedEpoch,
    coordinator: &mut ext4_core::MutationCoordinatorState,
    ticket: u64,
    mutate: F,
) -> TaskResult<(Option<PreparedCoreMutation>, R)>
where
    S: HostStorage,
    F: for<'storage, 'epoch, 'crypto> FnMut(
        &mut ext4_core::MutationResolvePass<'storage, 'epoch, 'crypto>,
    ) -> ext4_core::Result<R>,
{
    prepare_core_mutation_with_receiver(storage, profile, epoch, coordinator, ticket, None, mutate)
}

/// Resolves and preallocates a mutation. `receiver` names the retained stream that the caller
/// takes over at acceptance; ordinary verifiers have no place to keep one.
/// # Errors
/// Propagates preparation and admission errors, a receiver that the mutation does not match, and
/// data writes that would first need a checkpoint.
fn prepare_core_mutation_with_receiver<S, F, R>(
    storage: &mut S,
    profile: &ext4_core::MountedProfile,
    epoch: &ext4_core::CommittedEpoch,
    coordinator: &mut ext4_core::MutationCoordinatorState,
    ticket: u64,
    receiver: Option<&ext4_core::RetainedLinkIdentity>,
    mut mutate: F,
) -> TaskResult<(Option<PreparedCoreMutation>, R)>
where
    S: HostStorage,
    F: for<'storage, 'epoch, 'crypto> FnMut(
        &mut ext4_core::MutationResolvePass<'storage, 'epoch, 'crypto>,
    ) -> ext4_core::Result<R>,
{
    // Match the host-clock epoch used by the independent filesystem tools. Capture it once so
    // suspended resolve passes serialize the same mutation time, including inode deletion time.
    let now = ext4_core::Ext4Timestamp::from_seconds(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .try_into()?,
    );
    let mut cache = ext4_core::MetadataCache::try_new(epoch).unwrap_or_default();
    let mut operation = ext4_core::MutationResolveOperation::new(profile);
    let mut event = ext4_core::StorageEvent::Admitted;
    let (resolved, output) = loop {
        let mut ready = operation.accept(event).map_err(core_task_error)?;
        let mut pass_output = None;
        let result = {
            let mut crypto = UnkeyedCryptographicOperation;
            let mut pass = ready
                .begin_pass(
                    coordinator
                        .mutation_context(cache.access(epoch))
                        .map_err(core_task_error)?,
                    now,
                    &mut crypto,
                )
                .map_err(core_task_error)?;
            match mutate(&mut pass) {
                Ok(output) => {
                    pass_output = Some(output);
                    pass.resolve(ticket, coordinator)
                }
                Err(error) => Err(error),
            }
        };
        match ready.finish(result) {
            ext4_core::MutationResolveTransition::SubmitLower { request, suspended } => {
                event = ext4_core::StorageEvent::StorageCompleted(complete_file_request(
                    storage, request,
                )?);
                operation = suspended;
            }
            ext4_core::MutationResolveTransition::Complete(result) => {
                let resolved = result?;
                let output = pass_output.ok_or_else(|| {
                    io::Error::other("successful mutation resolve lost its owned output")
                })?;
                break (resolved, output);
            }
        }
    };
    let ext4_core::MutationResolution::Changed(resolved) = resolved else {
        return Ok((None, output));
    };
    let reserved = resolved
        .reserve(coordinator.grant_intent(ticket), coordinator)
        .map_err(core_task_error)?;
    match reserved
        .prepare_writes(receiver, coordinator, epoch, &mut cache)
        .map_err(core_task_error)?
    {
        ext4_core::WriteAdmission::Prepared { sequence, lease } => Ok((
            Some(PreparedCoreMutation {
                writes: sequence,
                lease,
            }),
            output,
        )),
        ext4_core::WriteAdmission::AwaitCheckpoint(_) => {
            Err(io::Error::other("verifier wrote over a block that awaits its home write").into())
        }
    }
}

/// Resolves and fully preallocates one volume-label commit from an owned completed mount.
///
/// This is the shared semantic boundary used by ordinary interoperability and the bounded
/// crash matrix; neither path substitutes a test-only commit constructor.
///
/// # Errors
///
/// Returns an error for mutation admission, resolve I/O, reservation conflict, invalid label, or
/// fallible preallocation before the first commit write.
fn prepare_volume_label_commit<S: HostStorage>(
    storage: &mut S,
    completed: Box<ext4_core::CompletedMount>,
    label: &[u8],
) -> TaskResult<(
    PreparedCoreMutation,
    ext4_core::MutationCoordinatorState,
    ext4_core::CommittedEpoch,
)> {
    let (profile, epoch, mut coordinator, _mmp) = (*completed).into_parts();
    let ticket = coordinator.admit_mutation().map_err(core_task_error)?;
    let (prepared, ()) = prepare_core_mutation(
        storage,
        &profile,
        &epoch,
        &mut coordinator,
        ticket,
        |pass| {
            pass.set_volume_label(ext4_core::Ext4VolumeLabel::new(label)?)?;
            Ok(())
        },
    )?;
    let prepared = prepared.ok_or_else(|| io::Error::other("label scenario requires a commit"))?;
    Ok((prepared, coordinator, epoch))
}

/// Completes a prepared mutation up to its home checkpoint.
///
/// # Errors
///
/// Returns an error for refused acceptance, any lower write/flush failure or completion identity
/// mismatch.
fn complete_prepared_mutation<S: HostStorage>(
    storage: &mut S,
    coordinator: &mut ext4_core::MutationCoordinatorState,
    current: &ext4_core::CommittedEpoch,
    prepared: PreparedCoreMutation,
) -> TaskResult<ext4_core::CommittedEpoch> {
    let epoch = accept_prepared_mutation(storage, coordinator, current, prepared)?.epoch;
    checkpoint_core_epoch(storage, coordinator, &epoch)
}

/// Writes the ordered data of a mutation and makes it part of the running transaction.
/// # Errors
/// Propagates a failed data write or refused acceptance.
fn accept_prepared_mutation<S: HostStorage>(
    storage: &mut S,
    coordinator: &mut ext4_core::MutationCoordinatorState,
    current: &ext4_core::CommittedEpoch,
    prepared: PreparedCoreMutation,
) -> TaskResult<ext4_core::AcceptedMutation> {
    let written = complete_storage_sequence(storage, prepared.writes)?;
    accept_written_mutation(coordinator, current, written, prepared.lease)
}

/// Makes a mutation visible after its data writes returned.
/// # Errors
/// Rejects changed dependencies, exhausted memory and a transaction without room.
fn accept_written_mutation(
    coordinator: &mut ext4_core::MutationCoordinatorState,
    current: &ext4_core::CommittedEpoch,
    written: ext4_core::WrittenMutation,
    lease: ext4_core::DataWriteLease,
) -> TaskResult<ext4_core::AcceptedMutation> {
    match written
        .accept(lease, coordinator, current)
        .map_err(core_task_error)?
    {
        ext4_core::Acceptance::Accepted(accepted) => Ok(accepted),
        ext4_core::Acceptance::Full { .. } => {
            Err(io::Error::other("verifier mutation did not fit the running transaction").into())
        }
    }
}

/// Commits every accepted mutation but leaves the images in the log.
/// # Errors
/// Propagates lower I/O and publication failures, or a log that needed a checkpoint first.
fn commit_core_epoch<S: HostStorage>(
    storage: &mut S,
    coordinator: &mut ext4_core::MutationCoordinatorState,
    epoch: &ext4_core::CommittedEpoch,
) -> TaskResult<()> {
    let ext4_core::JournalWork::Commit(payload) = coordinator
        .advance_journal(ext4_core::JournalGoal::Committed(epoch.sequence()), epoch)
        .map_err(core_task_error)?
    else {
        return Err(io::Error::other("accepted mutations did not start a commit").into());
    };
    publish_log(storage, coordinator, payload)
}

/// # Errors
/// A failed commit transfer or barrier leaves the coordinator unpublished.
fn publish_log<S: HostStorage>(
    storage: &mut S,
    coordinator: &mut ext4_core::MutationCoordinatorState,
    payload: ext4_core::StorageRequestSequence<ext4_core::JournalPayloadDurability>,
) -> TaskResult<()> {
    let payloads = complete_storage_sequence(storage, payload)?;
    let commit_record = complete_file_transfer(storage, payloads.submit())?;
    let commit_durability = complete_file_transfer(storage, commit_record.submit())?;
    let (request, pending) = commit_durability.submit();
    pending
        .complete(complete_file_request(storage, request)?)
        .map_err(core_task_error)?
        .publish(coordinator)
        .map_err(core_task_error)?;
    Ok(())
}

/// Commits and checkpoints every accepted mutation, and returns the overlay-free successor.
/// # Errors
/// Propagates commit, storage and clean-publication failures.
fn checkpoint_core_epoch<S: HostStorage>(
    storage: &mut S,
    coordinator: &mut ext4_core::MutationCoordinatorState,
    epoch: &ext4_core::CommittedEpoch,
) -> TaskResult<ext4_core::CommittedEpoch> {
    let goal = ext4_core::JournalGoal::Checkpointed(epoch.sequence());
    reach_journal_goal(storage, coordinator, epoch, goal)?
        .ok_or_else(|| io::Error::other("expected a pending checkpoint").into())
}

/// A full transaction can require checkpointing its predecessor before it can
/// commit. Only a checkpoint replaces the caller's view of pending home blocks.
/// # Errors
/// Propagates preparation, I/O and publication failures or unexpected concurrent work.
fn reach_journal_goal<S: HostStorage>(
    storage: &mut S,
    coordinator: &mut ext4_core::MutationCoordinatorState,
    epoch: &ext4_core::CommittedEpoch,
    goal: ext4_core::JournalGoal,
) -> TaskResult<Option<ext4_core::CommittedEpoch>> {
    let mut published = None;
    loop {
        let current = published.as_ref().unwrap_or(epoch);
        let sequence = match coordinator
            .advance_journal(goal, current)
            .map_err(core_task_error)?
        {
            ext4_core::JournalWork::Commit(payload) => {
                publish_log(storage, coordinator, payload)?;
                continue;
            }
            ext4_core::JournalWork::Checkpoint(sequence) => sequence,
            ext4_core::JournalWork::Reached => return Ok(published),
            ext4_core::JournalWork::Busy => {
                return Err(io::Error::other("unexpected concurrent journal work").into());
            }
        };
        let home = complete_storage_sequence(storage, sequence)?;
        let publication = match complete_file_transfer(storage, home.submit())? {
            ext4_core::HomeBlockCompletion::Checkpointed(publication) => publication,
            ext4_core::HomeBlockCompletion::Retire(clean_record) => {
                let clean_durability = complete_file_transfer(storage, clean_record.submit())?;
                let (request, pending) = clean_durability.submit();
                pending
                    .complete(complete_file_request(storage, request)?)
                    .map_err(core_task_error)?
            }
        };
        published = Some(
            publication
                .publish(coordinator, current)
                .map_err(|(error, _publication)| core_task_error(error))?,
        );
    }
}

/// Executes one typed mutation against a mounted image and cleanly closes the volume.
///
/// # Errors
///
/// Returns an error for admission, resolve, commit, checkpoint, clean-close, or host I/O failure.
fn drive_core_mutation<S, F, R>(
    storage: &mut S,
    completed: Box<ext4_core::CompletedMount>,
    mutate: F,
) -> TaskResult<R>
where
    S: HostStorage,
    F: for<'storage, 'epoch, 'crypto> FnMut(
        &mut ext4_core::MutationResolvePass<'storage, 'epoch, 'crypto>,
    ) -> ext4_core::Result<R>,
{
    let (profile, epoch, mut coordinator, _mmp) = (*completed).into_parts();
    let ticket = coordinator.admit_mutation().map_err(core_task_error)?;
    let (prepared, output) =
        prepare_core_mutation(storage, &profile, &epoch, &mut coordinator, ticket, mutate)?;
    if let Some(prepared) = prepared {
        let _checkpointed_epoch =
            complete_prepared_mutation(storage, &mut coordinator, &epoch, prepared)?;
    }
    complete_core_clean_close(storage, &profile, &coordinator)?;
    Ok(output)
}

/// Mounts one internal-journal image, executes a typed mutation, and cleanly closes it.
///
/// # Errors
///
/// Returns an error for image I/O or any production mount/mutation/close transition.
fn drive_internal_core_mutation<F, R>(image: &Path, mutate: F) -> TaskResult<R>
where
    F: for<'storage, 'epoch, 'crypto> FnMut(
        &mut ext4_core::MutationResolvePass<'storage, 'epoch, 'crypto>,
    ) -> ext4_core::Result<R>,
{
    let mut storage = FileStorageAdapter::open_internal(image)?;
    let completed = mount_internal_core(
        &mut storage,
        ext4_core::MountAccess::ReadWrite,
        ext4_core::DeviceWriteAccess::Writable,
    )?;
    drive_core_mutation(&mut storage, completed, mutate)
}

/// Mounts one internal-journal image, executes a restartable committed-epoch read, and cleanly
/// closes it without manufacturing an empty mutation.
///
/// # Errors
///
/// Propagates image, mount, observed-read and clean-close failures. Suspended reads resume after
/// storage completion; only the successful read count is discarded.
fn drive_internal_core_read<F, R>(image: &Path, read: F) -> TaskResult<R>
where
    F: for<'storage, 'epoch> FnMut(
        &mut ext4_core::EpochReadPass<'_, 'storage, 'epoch>,
    ) -> ext4_core::Result<R>,
{
    drive_internal_core_read_observed(image, read).map(|(output, _lower_reads)| output)
}

/// Mounts one internal-journal image, executes a restartable committed-epoch read, and reports
/// how many lower reads the production operation submitted after mounting.
///
/// # Errors
///
/// Propagates image, mount, read and clean-close errors. A non-read request during the observed
/// read or an overflowing count fails the run; a suspended read is normal.
fn drive_internal_core_read_observed<F, R>(image: &Path, read: F) -> TaskResult<(R, usize)>
where
    F: for<'storage, 'epoch> FnMut(
        &mut ext4_core::EpochReadPass<'_, 'storage, 'epoch>,
    ) -> ext4_core::Result<R>,
{
    let mut storage = FileStorageAdapter::open_internal(image)?;
    let completed = mount_internal_core(
        &mut storage,
        ext4_core::MountAccess::ReadWrite,
        ext4_core::DeviceWriteAccess::Writable,
    )?;
    drive_core_read_observed(&mut storage, *completed, read)
}

/// Drives a read and close in the admitted mounted view, including RO recovery views.
///
/// # Errors
/// Propagates read-context, storage, terminal read and close failures. Rejects non-read requests
/// from the operation or overflow of its lower-read count.
fn drive_core_read_observed<F, R, S>(
    storage: &mut S,
    completed: ext4_core::CompletedMount,
    read: F,
) -> TaskResult<(R, usize)>
where
    S: HostStorage,
    F: for<'storage, 'epoch> FnMut(
        &mut ext4_core::EpochReadPass<'_, 'storage, 'epoch>,
    ) -> ext4_core::Result<R>,
{
    let (profile, epoch, coordinator, _mmp) = completed.into_parts();
    let output = read_core_epoch(storage, &profile, &epoch, &coordinator, read)?;
    complete_core_clean_close(storage, &profile, &coordinator)?;
    Ok(output)
}

/// Resolves reads in an explicitly retained mounted epoch without closing the image.
/// # Errors
/// Fails on context, I/O, terminal read errors or any non-read request.
fn read_core_epoch<F, R, S>(
    storage: &mut S,
    profile: &ext4_core::MountedProfile,
    epoch: &ext4_core::CommittedEpoch,
    coordinator: &ext4_core::MutationCoordinatorState,
    mut read: F,
) -> TaskResult<(R, usize)>
where
    S: HostStorage,
    F: for<'storage, 'epoch> FnMut(
        &mut ext4_core::EpochReadPass<'_, 'storage, 'epoch>,
    ) -> ext4_core::Result<R>,
{
    let mut cache = ext4_core::MetadataCache::try_new(epoch).unwrap_or_default();
    let mut operation = ext4_core::EpochReadOperation::new(profile);
    let mut event = ext4_core::StorageEvent::Admitted;
    let mut lower_reads = 0_usize;
    let output = loop {
        let mut crypto = UnkeyedCryptographicOperation;
        match operation.run(
            event,
            coordinator
                .read_context(cache.access(epoch))
                .map_err(core_task_error)?,
            &mut crypto,
            |pass| read(pass),
        ) {
            ext4_core::ReadTransition::SubmitLower { request, suspended } => {
                if !matches!(&request, ext4_core::StorageRequest::Read { .. }) {
                    return Err(io::Error::other(
                        "committed read operation submitted non-read storage I/O",
                    )
                    .into());
                }
                lower_reads = lower_reads
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("lower read count overflow"))?;
                event = ext4_core::StorageEvent::StorageCompleted(complete_file_request(
                    storage, request,
                )?);
                operation = suspended;
            }
            ext4_core::ReadTransition::Complete(result) => {
                break result.map_err(core_task_error)?;
            }
        }
    };
    Ok((output, lower_reads))
}

/// Mounts one external-journal image pair, executes a typed mutation, and cleanly closes it.
///
/// # Errors
///
/// Returns an error for image I/O or any production mount/mutation/close transition.
fn drive_external_core_mutation<F, R>(
    filesystem: &Path,
    external_journal: &Path,
    mutate: F,
) -> TaskResult<R>
where
    F: for<'storage, 'epoch, 'crypto> FnMut(
        &mut ext4_core::MutationResolvePass<'storage, 'epoch, 'crypto>,
    ) -> ext4_core::Result<R>,
{
    let mut storage = FileStorageAdapter::open_external(filesystem, external_journal)?;
    let completed = mount_external_core(&mut storage)?;
    drive_core_mutation(&mut storage, completed, mutate)
}

/// Mounts a clean image, commits a core-generated metadata transaction, and intentionally stops
/// before checkpoint so e2fsck becomes the independent replay implementation.
///
/// # Errors
///
/// Returns an error for mount/resolve/commit typestate failure or host image I/O failure.
fn drive_core_commit_without_checkpoint(image: &Path, label: &[u8]) -> TaskResult<()> {
    use ext4_core::TransferGroup as _;

    let mut storage = FileStorageAdapter::open_internal(image)?;
    let completed = mount_internal_core(
        &mut storage,
        ext4_core::MountAccess::ReadWrite,
        ext4_core::DeviceWriteAccess::Writable,
    )?;
    let (prepared, mut coordinator, current) =
        prepare_volume_label_commit(&mut storage, completed, label)?;
    let epoch = accept_prepared_mutation(&mut storage, &mut coordinator, &current, prepared)?.epoch;
    let ext4_core::JournalWork::Commit(mut sequence) = coordinator
        .advance_journal(ext4_core::JournalGoal::Committed(epoch.sequence()), &epoch)
        .map_err(core_task_error)?
    else {
        return Err(io::Error::other("accepted label did not start a commit").into());
    };
    // On this fresh internal log all writes preceding the commit share one
    // persistence domain. Fail the fixture on either an early or a missing fence.
    let mut reversed_group = false;
    let payloads = loop {
        match sequence.advance() {
            ext4_core::StorageRequestSequenceStep::Submit { request, suspended } => {
                if !matches!(
                    request,
                    ext4_core::StorageRequest::Write {
                        target: ext4_core::StorageTarget::Filesystem,
                        ..
                    }
                ) {
                    return Err(io::Error::other(
                        "unexpected internal log transfer before payload flush",
                    )
                    .into());
                }
                // Exercise a real dirty superblock and log payload in reverse completion
                // order. Independent replay must still find the committed label.
                let mut group = ext4_core::PendingWrites::from(suspended);
                let mut peers = Vec::new();
                while let Some(peer) = group.issue_peer(512) {
                    peers.push(peer);
                }
                for (peer, transfer) in peers.into_iter().rev() {
                    group.join_peer(peer, complete_file_request(&mut storage, transfer)?);
                    reversed_group = true;
                }
                sequence = group
                    .complete(complete_file_request(&mut storage, request)?)
                    .map_err(core_task_error)?;
            }
            ext4_core::StorageRequestSequenceStep::Finished(payloads) => break payloads,
        }
    };
    if !reversed_group {
        return Err(io::Error::other("fresh internal log has no disjoint writes").into());
    }
    let barrier = payloads.submit();
    if !matches!(
        barrier.0,
        ext4_core::StorageRequest::Flush {
            target: ext4_core::StorageTarget::Filesystem
        }
    ) {
        return Err(io::Error::other("internal commit record lacks a filesystem barrier").into());
    }
    let commit_record = complete_file_transfer(&mut storage, barrier)?;
    let commit_durability = complete_file_transfer(&mut storage, commit_record.submit())?;
    let (request, pending) = commit_durability.submit();
    let _durable_uncheckpointed = pending
        .complete(complete_file_request(&mut storage, request)?)
        .map_err(core_task_error)?;
    Ok(())
}

/// Runs one preallocated production storage sequence and validates every exact completion.
///
/// # Errors
///
/// Returns an error for request I/O or completion identity mismatch.
fn complete_storage_sequence<S: HostStorage, Next>(
    storage: &mut S,
    mut sequence: ext4_core::StorageRequestSequence<Next>,
) -> TaskResult<Next> {
    loop {
        match sequence.advance() {
            ext4_core::StorageRequestSequenceStep::Submit { request, suspended } => {
                sequence = complete_file_transfer(storage, (request, suspended))?;
            }
            ext4_core::StorageRequestSequenceStep::Finished(next) => return Ok(next),
        }
    }
}

/// Executes and validates one exact storage request outside a core operation wrapper.
///
/// # Errors
///
/// Returns an error for host I/O or a mismatched completion identity.
fn complete_file_transfer<Next>(
    storage: &mut impl HostStorage,
    (request, pending): (
        ext4_core::StorageRequest,
        ext4_core::PendingStorageTransfer<Next>,
    ),
) -> TaskResult<Next> {
    let completion = complete_file_request(storage, request)?;
    Ok(pending.complete(completion).map_err(core_task_error)?)
}

/// Hash-capable boundary for unencrypted and locked-namespace interoperability passes.
#[derive(Debug)]
struct UnkeyedCryptographicOperation;

impl ext4_core::CryptographicOperation for UnkeyedCryptographicOperation {
    fn fill_random(&mut self, _output: &mut [u8]) -> ext4_core::Result<()> {
        Err(ext4_core::Error::CryptographicFailure)
    }

    fn hkdf_sha512(
        &mut self,
        _key: &[u8],
        _info: &[u8],
        _output: &mut [u8],
    ) -> ext4_core::Result<()> {
        Err(ext4_core::Error::CryptographicFailure)
    }

    fn encrypt_aes_256_xts(
        &mut self,
        _key: &[u8; 64],
        _data_unit: u64,
        _buffer: &mut [u8],
    ) -> ext4_core::Result<()> {
        Err(ext4_core::Error::CryptographicFailure)
    }

    fn decrypt_aes_256_xts(
        &mut self,
        _key: &[u8; 64],
        _data_unit: u64,
        _buffer: &mut [u8],
    ) -> ext4_core::Result<()> {
        Err(ext4_core::Error::CryptographicFailure)
    }

    fn encrypt_aes_256_cbc_cs3(
        &mut self,
        _key: &[u8; 32],
        _buffer: &mut [u8],
    ) -> ext4_core::Result<()> {
        Err(ext4_core::Error::CryptographicFailure)
    }

    fn decrypt_aes_256_cbc_cs3(
        &mut self,
        _key: &[u8; 32],
        _buffer: &mut [u8],
    ) -> ext4_core::Result<()> {
        Err(ext4_core::Error::CryptographicFailure)
    }

    fn sha256(&mut self, input: &[u8]) -> ext4_core::Result<[u8; 32]> {
        use sha2::Digest as _;
        Ok(sha2::Sha256::digest(input).into())
    }

    fn sha512(&mut self, input: &[u8]) -> ext4_core::Result<[u8; 64]> {
        use sha2::Digest as _;
        Ok(sha2::Sha512::digest(input).into())
    }
}

/// Executes a core request on its selected host-storage target and returns the original transfer.
///
/// # Errors
///
/// Required I/O propagates the host diagnostic. A failed covering read must first
/// return its buffer to the resolver for isolation.
fn complete_file_request<S: HostStorage>(
    storage: &mut S,
    request: ext4_core::StorageRequest,
) -> TaskResult<ext4_core::StorageCompletion> {
    let transfer = match request {
        ext4_core::StorageRequest::Read {
            scope,
            target,
            offset,
            mut buffer,
        } => {
            let result = storage.read_exact(target, offset.get(), &mut buffer);
            let transfer = ext4_core::CompletedStorageTransfer::Read {
                scope,
                target,
                offset,
                buffer,
            };
            if result.is_err() && scope == ext4_core::StorageReadScope::WithGaps {
                return Ok(ext4_core::StorageCompletion::failure(
                    transfer,
                    ext4_core::Error::DeviceIo,
                ));
            }
            result?;
            transfer
        }
        ext4_core::StorageRequest::Write {
            target,
            offset,
            buffer,
        } => {
            storage.write_all(target, offset.get(), &buffer)?;
            ext4_core::CompletedStorageTransfer::Write {
                target,
                offset,
                buffer,
            }
        }
        ext4_core::StorageRequest::Flush { target } => {
            storage.flush(target)?;
            ext4_core::CompletedStorageTransfer::Flush { target }
        }
    };
    let information = transfer.byte_count();
    Ok(ext4_core::StorageCompletion::success(transfer, information))
}

/// Converts one no-std core error into the host task error boundary.
fn core_task_error(error: impl core::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

/// Verifies that one replay target contains the latest committed pattern, not the torn tail.
///
/// # Errors
///
/// Returns an error for range/file I/O failure or a mismatching byte.
fn verify_pattern_block(image: &Path, block_size: u32, block: u64, expected: u8) -> TaskResult<()> {
    let mut file = File::open(image)?;
    let offset = block
        .checked_mul(u64::from(block_size))
        .ok_or_else(|| io::Error::other("replay verification offset overflow"))?;
    file.seek(io::SeekFrom::Start(offset))?;
    let mut bytes = vec![0_u8; usize::try_from(block_size)?];
    file.read_exact(&mut bytes)?;
    if bytes.iter().all(|byte| *byte == expected) {
        Ok(())
    } else {
        let first = bytes.first().copied().unwrap_or_default();
        Err(io::Error::other(format!(
            "journal replay did not publish pattern {expected:#04X}; first byte is {first:#04X}"
        ))
        .into())
    }
}

/// Verifies the primary-superblock label after e2fsck replays a core-generated transaction.
///
/// # Errors
///
/// Returns an error for file I/O, invalid label length, or mismatching on-disk bytes.
fn verify_volume_label(image: &Path, expected: &[u8]) -> TaskResult<()> {
    if expected.len() > ext4_core::Ext4VolumeLabel::MAX_BYTES {
        return Err(io::Error::other("expected volume label is too long").into());
    }
    let mut file = File::open(image)?;
    let offset = 1024_u64
        .checked_add(0x78)
        .ok_or_else(|| io::Error::other("volume label offset overflow"))?;
    file.seek(io::SeekFrom::Start(offset))?;
    let mut raw = [0_u8; ext4_core::Ext4VolumeLabel::MAX_BYTES];
    file.read_exact(&mut raw)?;
    let actual = raw
        .get(..expected.len())
        .ok_or_else(|| io::Error::other("volume label comparison range is invalid"))?;
    if actual == expected {
        Ok(())
    } else {
        Err(io::Error::other("e2fsck did not replay the core-generated metadata label").into())
    }
}

/// Executes the production consuming walk, checking an independently populated name set.
/// The expectation belongs to the oracle; it is not storage retained by the walk.
/// # Errors
/// Returns I/O, unexpected name/ordinal, missing name, or clean-close failures.
fn drive_directory_enumeration(
    image: &Path,
    directory: ext4_core::DirectoryNodeId,
    expected: &mut alloc::collections::BTreeSet<Vec<u8>>,
) -> TaskResult<()> {
    let mut storage = FileStorageAdapter::open_internal(image)?;
    let (profile, epoch, coordinator, _mmp) = (*mount_internal_core(
        &mut storage,
        ext4_core::MountAccess::ReadWrite,
        ext4_core::DeviceWriteAccess::Writable,
    )?)
    .into_parts();
    let mut operation = ext4_core::DirectoryReadOperation::new(
        &profile,
        directory,
        ext4_core::DirectoryScanCursor::start(),
    );
    let mut event = ext4_core::StorageEvent::Admitted;
    let mut reads = 0_usize;
    let mut count = 0_usize;
    let started = std::time::Instant::now();
    let mut first = None;
    let cursor = loop {
        match operation.advance(
            event,
            coordinator
                .read_context(ext4_core::MetadataCache::default().access(&epoch))
                .map_err(core_task_error)?,
            &mut UnkeyedCryptographicOperation,
        ) {
            ext4_core::DirectoryReadTransition::SubmitLower { request, suspended } => {
                reads = reads
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("enumeration count overflow"))?;
                event = ext4_core::StorageEvent::StorageCompleted(complete_file_request(
                    &mut storage,
                    request,
                )?);
                operation = suspended;
            }
            ext4_core::DirectoryReadTransition::Entry {
                entry,
                continuation,
            } => {
                first.get_or_insert_with(|| started.elapsed());
                if !expected.remove(entry.entry().name().bytes()) {
                    return Err(io::Error::other("unexpected or duplicate directory name").into());
                }
                count = count
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("enumeration count overflow"))?;
                if entry.ordinal()
                    != u64::try_from(
                        count
                            .checked_sub(1)
                            .ok_or_else(|| io::Error::other("enumeration ordinal underflow"))?,
                    )?
                {
                    return Err(io::Error::other("directory ordinal discontinuity").into());
                }
                operation = continuation;
                event = ext4_core::StorageEvent::Admitted;
            }
            ext4_core::DirectoryReadTransition::Complete(result) => {
                break result.map_err(core_task_error)?;
            }
        }
    };
    if !expected.is_empty() {
        return Err(io::Error::other(format!("{} directory names missing", expected.len())).into());
    }
    match ext4_core::DirectoryReadOperation::new(&profile, directory, cursor).advance(
        ext4_core::StorageEvent::Admitted,
        coordinator
            .read_context(ext4_core::MetadataCache::default().access(&epoch))
            .map_err(core_task_error)?,
        &mut UnkeyedCryptographicOperation,
    ) {
        ext4_core::DirectoryReadTransition::Complete(Ok(end)) if end == cursor => {}
        _ => return Err(io::Error::other("directory end cursor did not remain exhausted").into()),
    }
    println!(
        "directory enumeration: {count} entries, first {:?}, total {:?}, {reads} lower reads",
        first,
        started.elapsed()
    );
    complete_core_clean_close(&mut storage, &profile, &coordinator)?;
    Ok(())
}

/// Injects cancellation and failed completions at every lower read of a small real directory.
/// # Errors
/// Returns I/O, unexpected continuation, failure masking, or clean-close errors.
fn verify_directory_read_faults(
    image: &Path,
    directory: ext4_core::DirectoryNodeId,
) -> TaskResult<()> {
    let mut storage = FileStorageAdapter::open_internal(image)?;
    let (profile, epoch, coordinator, _mmp) = (*mount_internal_core(
        &mut storage,
        ext4_core::MountAccess::ReadWrite,
        ext4_core::DeviceWriteAccess::Writable,
    )?)
    .into_parts();
    let mut baseline = Vec::new();
    let mut read_count = 0_usize;
    let mut operation = ext4_core::DirectoryReadOperation::new(
        &profile,
        directory,
        ext4_core::DirectoryScanCursor::start(),
    );
    let mut event = ext4_core::StorageEvent::Admitted;
    loop {
        match operation.advance(
            event,
            coordinator
                .read_context(ext4_core::MetadataCache::default().access(&epoch))
                .map_err(core_task_error)?,
            &mut UnkeyedCryptographicOperation,
        ) {
            ext4_core::DirectoryReadTransition::SubmitLower { request, suspended } => {
                read_count = read_count
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("enumeration count overflow"))?;
                operation = suspended;
                event = ext4_core::StorageEvent::StorageCompleted(complete_file_request(
                    &mut storage,
                    request,
                )?);
            }
            ext4_core::DirectoryReadTransition::Entry {
                entry,
                continuation,
            } => {
                baseline.push(entry.entry().name().bytes().to_vec());
                operation = continuation;
                event = ext4_core::StorageEvent::Admitted;
            }
            ext4_core::DirectoryReadTransition::Complete(result) => {
                result.map_err(core_task_error)?;
                break;
            }
        }
    }
    for failure in [
        ext4_core::Error::OperationCancelled,
        ext4_core::Error::DeviceIo,
    ] {
        for fault in 0..read_count {
            let mut published = ext4_core::DirectoryScanCursor::start();
            let mut operation =
                ext4_core::DirectoryReadOperation::new(&profile, directory, published);
            let mut event = ext4_core::StorageEvent::Admitted;
            let mut reads = 0_usize;
            let mut emitted = 0_usize;
            let mut injected = false;
            loop {
                match operation.advance(
                    event,
                    coordinator
                        .read_context(ext4_core::MetadataCache::default().access(&epoch))
                        .map_err(core_task_error)?,
                    &mut UnkeyedCryptographicOperation,
                ) {
                    ext4_core::DirectoryReadTransition::SubmitLower { request, suspended } => {
                        if !injected && reads == fault {
                            event = if failure == ext4_core::Error::OperationCancelled {
                                drop(request);
                                ext4_core::StorageEvent::CancelRequested
                            } else {
                                ext4_core::StorageEvent::StorageCompleted(
                                    ext4_core::StorageCompletion::failure(
                                        ext4_core::CompletedStorageTransfer::from_request(request),
                                        failure,
                                    ),
                                )
                            };
                            match suspended.advance(
                                event,
                                coordinator
                                    .read_context(
                                        ext4_core::MetadataCache::default().access(&epoch),
                                    )
                                    .map_err(core_task_error)?,
                                &mut UnkeyedCryptographicOperation,
                            ) {
                                ext4_core::DirectoryReadTransition::Complete(Err(error))
                                    if error == failure => {}
                                _ => {
                                    return Err(io::Error::other(
                                        "directory failure was masked or consumed an entry",
                                    )
                                    .into());
                                }
                            }
                            injected = true;
                            operation = ext4_core::DirectoryReadOperation::new(
                                &profile, directory, published,
                            );
                            event = ext4_core::StorageEvent::Admitted;
                        } else {
                            event = ext4_core::StorageEvent::StorageCompleted(
                                complete_file_request(&mut storage, request)?,
                            );
                            operation = suspended;
                        }
                        reads = reads
                            .checked_add(1)
                            .ok_or_else(|| io::Error::other("enumeration count overflow"))?;
                    }
                    ext4_core::DirectoryReadTransition::Entry {
                        entry,
                        continuation,
                    } => {
                        if baseline.get(emitted).map(Vec::as_slice)
                            != Some(entry.entry().name().bytes())
                        {
                            return Err(io::Error::other(
                                "directory resume duplicated or skipped a name",
                            )
                            .into());
                        }
                        emitted = emitted
                            .checked_add(1)
                            .ok_or_else(|| io::Error::other("enumeration count overflow"))?;
                        published = *entry.next_cursor();
                        operation = continuation;
                        event = ext4_core::StorageEvent::Admitted;
                    }
                    ext4_core::DirectoryReadTransition::Complete(result) => {
                        result.map_err(core_task_error)?;
                        if !injected || emitted != baseline.len() {
                            return Err(io::Error::other(
                                "directory fault matrix failed to reach the complete name set",
                            )
                            .into());
                        }
                        break;
                    }
                }
            }
        }
    }
    println!(
        "directory cancellation/read failure boundaries: PASS ({read_count} lower reads each)"
    );
    complete_core_clean_close(&mut storage, &profile, &coordinator)
}

/// Captures one request's names and publishable cursor, then releases its mounted epoch.
/// # Errors
/// Returns lower I/O, directory validation, or clean-close errors.
fn read_directory_request(
    image: &Path,
    directory: ext4_core::DirectoryNodeId,
    cursor: ext4_core::DirectoryScanCursor,
    limit: usize,
) -> TaskResult<(Vec<Vec<u8>>, ext4_core::DirectoryScanCursor)> {
    let mut storage = FileStorageAdapter::open_internal(image)?;
    let (profile, epoch, coordinator, _mmp) = (*mount_internal_core(
        &mut storage,
        ext4_core::MountAccess::ReadWrite,
        ext4_core::DeviceWriteAccess::Writable,
    )?)
    .into_parts();
    let mut operation = ext4_core::DirectoryReadOperation::new(&profile, directory, cursor);
    let mut event = ext4_core::StorageEvent::Admitted;
    let mut names = Vec::new();
    let cursor = loop {
        match operation.advance(
            event,
            coordinator
                .read_context(ext4_core::MetadataCache::default().access(&epoch))
                .map_err(core_task_error)?,
            &mut UnkeyedCryptographicOperation,
        ) {
            ext4_core::DirectoryReadTransition::SubmitLower { request, suspended } => {
                event = ext4_core::StorageEvent::StorageCompleted(complete_file_request(
                    &mut storage,
                    request,
                )?);
                operation = suspended;
            }
            ext4_core::DirectoryReadTransition::Entry {
                entry,
                continuation,
            } => {
                names.push(entry.entry().name().bytes().to_vec());
                if names.len() == limit {
                    break *entry.next_cursor();
                }
                operation = continuation;
                event = ext4_core::StorageEvent::Admitted;
            }
            ext4_core::DirectoryReadTransition::Complete(result) => {
                break result.map_err(core_task_error)?;
            }
        }
    };
    complete_core_clean_close(&mut storage, &profile, &coordinator)?;
    Ok((names, cursor))
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod environment_tests {
    use super::require_e2fsprogs_version;

    /// The environment contract accepts only the exact manifest release token.
    #[test]
    fn e2fsprogs_release_must_match_manifest_exactly() {
        assert!(require_e2fsprogs_version("1.47.2", "1.47.2").is_ok());
        assert!(require_e2fsprogs_version("1.47.0", "1.47.2").is_err());
    }
}
