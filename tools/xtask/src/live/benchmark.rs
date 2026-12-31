//! Deterministic offset I/O against the disposable session's independently populated files.

#[path = "benchmark/layout.rs"]
mod layout;

use crate::process::combine_verification_and_cleanup;
use core::time::Duration;
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{self, Seek, SeekFrom, Write},
    os::windows::fs::{FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Barrier, mpsc},
    thread,
    time::Instant,
};

/// One filesystem transfer, also the required direct-I/O buffer alignment.
const TRANSFER: usize = 4096;
/// Each repetition performs this many operations per worker after warming the metadata.
const OPERATIONS: usize = 4096;

/// Whether FILE_OBJECT lifetime is part of each measured operation.
#[derive(Clone, Copy, Debug, Serialize)]
enum Handles {
    /// Retain each worker's disjoint file collection.
    Retained,
    /// Include open and explicit close in each operation.
    Reopened,
}
/// Independently populated file set exercised by one trace.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) enum Dataset {
    /// One contiguous inode shared by every worker.
    Single,
    /// One inode with the same sixteen hot blocks for every worker.
    Overlap,
    /// 1,024 contiguous inodes.
    Files1024,
    /// 8,192 contiguous inodes.
    Files8192,
    /// 64 sparse inodes with external extent nodes.
    Fragmented,
}
impl Dataset {
    /// Directory containing the independent seed files for this dataset.
    const fn directory(self) -> &'static str {
        match self {
            Self::Single | Self::Overlap => "single",
            Self::Fragmented => "fragmented",
            Self::Files1024 | Self::Files8192 => "files",
        }
    }

    /// Materializes the same logical blocks as the Linux seed outside the timed window.
    /// # Errors
    /// Propagates sparse marking, writes, synchronization and handle cleanup failures.
    fn populate(self, root: &Path) -> crate::TaskResult<()> {
        let (count, sparse) = self.geometry();
        let folder = root.join(self.directory());
        fs::create_dir(&folder)?;
        let mut payload = vec![0_u8; TRANSFER];
        seed(&mut payload)?;
        let blocks = if sparse || count == 1 { 512_u64 } else { 16 };
        let stride = if sparse { 8192_u64 } else { 4096 };
        for index in 0..count {
            let path = folder.join(format!("file-{index:05}"));
            let mut file = File::create_new(&path)?;
            let fill = (|| -> crate::TaskResult<()> {
                if sparse {
                    let mut mark = std::process::Command::new("fsutil.exe");
                    mark.args(["sparse", "setflag"]).arg(&path);
                    crate::process::run_checked(mark, "mark sparse control")?;
                }
                for block in 0..blocks {
                    if sparse {
                        file.seek(SeekFrom::Start(
                            block
                                .checked_mul(stride)
                                .ok_or_else(|| io::Error::other("control offset overflow"))?,
                        ))?;
                    }
                    file.write_all(&payload)?;
                }
                file.set_len(
                    blocks
                        .checked_mul(stride)
                        .ok_or_else(|| io::Error::other("control length overflow"))?,
                )?;
                file.sync_all()?;
                Ok(())
            })();
            combine_verification_and_cleanup(
                fill,
                windows_host::close_file(file).map_err(Into::into),
            )?;
        }
        Ok(())
    }

    /// File count and presence of an unwritten gap between initialized blocks.
    const fn geometry(self) -> (usize, bool) {
        match self {
            Self::Single | Self::Overlap => (1, false),
            Self::Files1024 => (1024, false),
            Self::Files8192 => (8192, false),
            Self::Fragmented => (64, true),
        }
    }
}
/// Independently schedulable part of the file I/O measurements. Hosted jobs have a time
/// limit that the complete matrix can exceed, so each part owns its session.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) enum Case {
    /// Namespace churn and offline Cargo builds.
    Development,
    /// Verified dense files with sequential or dispersed physical allocation.
    Layout,
    /// Random transfers against one dataset with one completion policy.
    Random(Dataset, TransferMode),
}
impl Case {
    /// Selects the independent Linux population before any Windows handles are opened.
    pub(super) const fn population(self) -> &'static str {
        match self {
            Self::Layout | Self::Development => "empty",
            Self::Random(Dataset::Single | Dataset::Overlap, _) => "single",
            Self::Random(Dataset::Files1024, _) => "files-1024",
            Self::Random(Dataset::Files8192, _) => "files-8192",
            Self::Random(Dataset::Fragmented, _) => "fragmented",
        }
    }

    /// Replays identical workers and verification for each filesystem.
    /// # Errors
    /// Rejects duplicate reports or incomplete workload execution.
    pub(super) fn measure(
        self,
        repository: &Path,
        files: &Path,
        reports: &Path,
        location: &str,
        artifact: &str,
    ) -> crate::TaskResult<()> {
        let output = reports.join(format!("io-{location}.jsonl"));
        match self {
            Self::Layout => layout::run(files, &output, artifact),
            Self::Development => super::workloads::run(repository, files, &output, artifact),
            Self::Random(dataset, mode) => Ok(run(files, &output, artifact, dataset, mode)?),
        }
    }

    /// # Errors
    /// Setup failures on either NTFS control disqualify the comparison.
    pub(super) fn control(
        self,
        repository: &Path,
        files: &Path,
        reports: &Path,
        location: &str,
        artifact: &str,
    ) -> crate::TaskResult<()> {
        if let Self::Random(dataset, _) = self {
            dataset.populate(files)?;
        }
        self.measure(repository, files, reports, location, artifact)
    }

    /// Every part under its command-line name.
    const NAMES: [(&'static str, Self); 14] = [
        ("layout", Self::Layout),
        ("development", Self::Development),
        (
            "overlap-unbuffered",
            Self::Random(Dataset::Overlap, TransferMode::Unbuffered),
        ),
        (
            "overlap-direct",
            Self::Random(Dataset::Overlap, TransferMode::Direct),
        ),
        (
            "single-unbuffered",
            Self::Random(Dataset::Single, TransferMode::Unbuffered),
        ),
        (
            "files-1024-unbuffered",
            Self::Random(Dataset::Files1024, TransferMode::Unbuffered),
        ),
        (
            "single-cached",
            Self::Random(Dataset::Single, TransferMode::Cached),
        ),
        (
            "single-direct",
            Self::Random(Dataset::Single, TransferMode::Direct),
        ),
        (
            "files-1024-cached",
            Self::Random(Dataset::Files1024, TransferMode::Cached),
        ),
        (
            "files-1024-direct",
            Self::Random(Dataset::Files1024, TransferMode::Direct),
        ),
        (
            "files-8192-cached",
            Self::Random(Dataset::Files8192, TransferMode::Cached),
        ),
        (
            "files-8192-direct",
            Self::Random(Dataset::Files8192, TransferMode::Direct),
        ),
        (
            "fragmented-cached",
            Self::Random(Dataset::Fragmented, TransferMode::Cached),
        ),
        (
            "fragmented-direct",
            Self::Random(Dataset::Fragmented, TransferMode::Direct),
        ),
    ];
    /// Binds the completed report to its requested workload.
    pub(super) fn name(self) -> Option<&'static str> {
        Self::NAMES
            .iter()
            .find_map(|(name, case)| (*case == self).then_some(*name))
    }
    /// Selects one part by its exact name.
    /// # Errors
    /// Rejects any other spelling and lists the accepted names.
    pub(super) fn parse(name: &OsStr) -> io::Result<Self> {
        super::named("file I/O benchmark case", &Self::NAMES, name)
    }
}
/// Cache admission and acknowledgement semantics selected at native open.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) enum TransferMode {
    /// Completion acknowledges Cache Manager acceptance; flush is measured separately.
    Cached,
    /// Bypass the system cache while keeping synchronization in the separate flush phase.
    Unbuffered,
    /// Bypass the cache and request write-through completion.
    Direct,
}
/// Required read/write ratio of a deterministic trace.
#[derive(Clone, Copy, Debug, Serialize)]
enum Workload {
    /// Only read operations.
    Read,
    /// Only overwrite operations.
    Write,
    /// Seven reads followed by three writes per ten operations.
    Mixed,
}
/// One repeatable performance case with explicit block sharing and handle lifetimes.
#[derive(Clone, Copy, Debug, Serialize)]
struct Profile {
    /// Distinct inodes in the active set.
    files: usize,
    /// Maximum simultaneously active offset operations.
    workers: usize,
    /// File-object lifetime policy.
    handles: Handles,
    /// Native cache/write-through policy.
    mode: TransferMode,
    /// Read/write selection.
    workload: Workload,
    /// Fixture layout shared with the NTFS preparation path.
    dataset: Dataset,
}
/// One repetition; latency includes open/close only for the reopened profile.
#[derive(Debug, Serialize)]
struct Measurement {
    /// Exact case parameters.
    profile: Profile,
    /// Repeat ordinal.
    repetition: usize,
    /// Completed operations divided by the span between the first start and last completion.
    iops: f64,
    /// Native-operation latency median in microseconds.
    p50_us: f64,
    /// Native-operation 95th percentile in microseconds.
    p95_us: f64,
    /// Native-operation 99th percentile in microseconds.
    p99_us: f64,
    /// Read latency tail in mixed and pure read traces.
    read_p99_us: Option<f64>,
    /// Write latency tail in mixed and pure write traces.
    write_p99_us: Option<f64>,
    /// Tail across the individual synchronization calls.
    sync_p99_us: f64,
    /// Wall duration of the synchronized flush phase, outside operation timing.
    flush_ms: f64,
    /// Trace start through durable flush completion, including cached-write acceptance.
    durability_ms: f64,
}
/// Raw timestamps and CPU charges for the client thread. Thread lifetime can be
/// shorter than a repetition, so use the interval as well as the native identity.
#[derive(Serialize)]
pub(super) struct ClientSpan {
    /// Process hosting this trace.
    pid: u32,
    /// ETW thread ID.
    tid: u32,
    /// First tick after admission.
    start_qpc: i64,
    /// Tick following the last operation.
    end_qpc: i64,
    /// Time charged to this thread in user mode, with Windows accounting granularity.
    user_100ns: u64,
    /// Kernel time charged to this thread only.
    kernel_100ns: u64,
}

impl ClientSpan {
    /// # Errors
    /// Rejects different threads or clocks that moved backwards.
    pub(super) fn finish(start: windows_host::ThreadSample) -> io::Result<Self> {
        let end = windows_host::ThreadSample::current()?;
        let invalid = || io::Error::other("inconsistent worker clock samples");
        if start.id != end.id || start.qpc > end.qpc {
            return Err(invalid());
        }
        Ok(Self {
            pid: std::process::id(),
            tid: start.id,
            start_qpc: start.qpc,
            end_qpc: end.qpc,
            user_100ns: end
                .user_100ns
                .checked_sub(start.user_100ns)
                .ok_or_else(invalid)?,
            kernel_100ns: end
                .kernel_100ns
                .checked_sub(start.kernel_100ns)
                .ok_or_else(invalid)?,
        })
    }
}

/// Worker-owned completion evidence, collected even when another worker fails.
struct WorkerMeasurement {
    /// Native client timing for operations and synchronization respectively.
    operations: ClientSpan,
    /// Synchronization includes handle acquisition and close.
    flush: ClientSpan,
    /// Bounds of the operation window, excluding setup, flush and readback.
    window: (Instant, Instant),
    /// Native operation timings in nanoseconds.
    latencies: Vec<(bool, u64)>,
    /// Time in sync_all alone, excluding the surrounding open and close.
    sync: Vec<u64>,
    /// Bounds of the flush phase, excluding readback and fixture restoration.
    flush_window: (Instant, Instant),
}

/// Opens one session-owned file with the exact selected completion semantics.
/// # Errors
/// Returns native open or share failures.
fn open(path: &Path, mode: TransferMode) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    options.custom_flags(match mode {
        TransferMode::Cached => 0,
        TransferMode::Unbuffered => 0x2000_0000,
        TransferMode::Direct => 0x2000_0000 | 0x8000_0000,
    });
    options.open(path)
}

/// Seeds the independently generated fixture's fixed block body.
/// # Errors
/// Propagates the checked byte conversion. Reducing each position modulo 251 bounds it to
/// `0..=250`, even when the host index itself exceeds a byte.
fn seed(bytes: &mut [u8]) -> io::Result<()> {
    for (position, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::try_from(position % 251).map_err(io::Error::other)?;
    }
    Ok(())
}

/// Encodes a trace identity without regenerating the 4 KiB body inside the measured loop.
/// # Errors
/// Returns an unrepresentable file identity or a short payload.
fn stamp_header(bytes: &mut [u8], file: usize, stamp: u64) -> io::Result<()> {
    let header = bytes
        .get_mut(..16)
        .ok_or_else(|| io::Error::other("short trace payload"))?;
    if stamp == 0 {
        return seed(header);
    }
    let identity = u64::try_from(file).map_err(io::Error::other)?.to_le_bytes();
    for (target, byte) in header
        .iter_mut()
        .zip(stamp.to_le_bytes().into_iter().chain(identity))
    {
        *target = byte;
    }
    Ok(())
}

/// Phase barriers exclude warmup, readback and restoration from other workers' measurement.
struct TraceBarriers {
    /// Every worker has finished warming its entire active inode set.
    start: Barrier,
    /// Every measured operation has completed before the first explicit flush.
    finish: Barrier,
    /// Every explicit flush has completed before the first readback or restoration.
    flushed: Barrier,
}

/// A failed participant still joins all remaining barriers so the owner can join every worker.
enum Phase {
    /// Warmup has not joined the trace admission barrier.
    Warming,
    /// Measured operations may execute.
    Running,
    /// Explicit flushes may execute.
    Flushing,
    /// No remaining synchronization obligation.
    Finished,
}

/// Owns barrier participation through failure and panic unwinding.
struct Participant<'trace> {
    /// Barriers live until all scoped workers have joined.
    barriers: &'trace TraceBarriers,
    /// The next synchronization obligation.
    phase: Phase,
}

impl Participant<'_> {
    /// Admits the measured phase after every worker's warmup.
    fn begin(&mut self) {
        if matches!(self.phase, Phase::Warming) {
            self.barriers.start.wait();
            self.phase = Phase::Running;
        }
    }
    /// Admits explicit flush only after all measured operations have completed.
    fn finish(&mut self) {
        self.begin();
        if matches!(self.phase, Phase::Running) {
            self.barriers.finish.wait();
            self.phase = Phase::Flushing;
        }
    }
    /// Admits readback only after all durability acknowledgements have completed.
    fn flushed(&mut self) {
        self.finish();
        if matches!(self.phase, Phase::Flushing) {
            self.barriers.flushed.wait();
            self.phase = Phase::Finished;
        }
    }
}

impl Drop for Participant<'_> {
    fn drop(&mut self) {
        self.flushed();
    }
}

/// Executes a complete native transfer without treating a short success as completion.
/// # Errors
/// Returns native I/O failures or a short transfer.
fn transfer(file: &File, bytes: &mut [u8], offset: u64, write: bool) -> io::Result<()> {
    let count = if write {
        file.seek_write(bytes, offset)?
    } else {
        file.seek_read(bytes, offset)?
    };
    if count != bytes.len() {
        return Err(io::Error::other("random I/O returned a short transfer"));
    }
    Ok(())
}

/// Interleaves the single-inode control while keeping shared hot blocks at identical offsets.
/// # Errors
/// Returns trace-coordinate overflow.
fn trace_offset(profile: Profile, worker: usize, block: usize) -> io::Result<u64> {
    let logical = if matches!(profile.dataset, Dataset::Single) {
        block
            .checked_mul(profile.workers)
            .and_then(|block| block.checked_add(worker))
    } else {
        Some(block)
    }
    .ok_or_else(|| io::Error::other("trace block overflow"))?;
    u64::try_from(logical)
        .map_err(io::Error::other)?
        .checked_mul(if matches!(profile.dataset, Dataset::Fragmented) {
            8192
        } else {
            4096
        })
        .ok_or_else(|| io::Error::other("offset overflow"))
}

/// Verifies observed data and restores the fixture once all participants have flushed.
/// # Errors
/// Returns allocation, native operation, data mismatch, flush or explicit close failures.
fn worker(
    root: &Path,
    profile: Profile,
    worker: usize,
    barriers: &TraceBarriers,
) -> io::Result<WorkerMeasurement> {
    let mut participant = Participant {
        barriers,
        phase: Phase::Warming,
    };
    let ids: Vec<_> = if profile.files == 1 {
        vec![0]
    } else {
        (worker..profile.files).step_by(profile.workers).collect()
    };
    let blocks = if matches!(profile.dataset, Dataset::Fragmented) {
        512_usize
    } else {
        16_usize
    };
    let overlap = matches!(profile.dataset, Dataset::Overlap);
    let directory = profile.dataset.directory();
    let paths: Vec<PathBuf> = ids
        .iter()
        .map(|id| root.join(directory).join(format!("file-{id:05}")))
        .collect();
    let mut retained = Vec::new();
    let setup: io::Result<()> = (|| {
        if matches!(profile.handles, Handles::Retained) {
            for path in &paths {
                retained.push(open(path, profile.mode)?);
            }
        }
        Ok(())
    })();
    if let Err(error) = setup {
        let mut cleanup = Ok(());
        for file in retained {
            if let Err(error) = windows_host::close_file(file) {
                cleanup = Err(error);
            }
        }
        return combine_verification_and_cleanup::<WorkerMeasurement>(
            Err(error.into()),
            cleanup.map_err(Into::into),
        )
        .map_err(|error| io::Error::other(error.to_string()));
    }
    let operation = (|| {
        let mut stamps = vec![
            0_u64;
            ids.len()
                .checked_mul(blocks)
                .ok_or_else(|| io::Error::other("trace geometry overflow"))?
        ];
        let mut backing = vec![
            0_u8;
            TRANSFER
                .checked_mul(2)
                .ok_or_else(|| io::Error::other("buffer geometry overflow"))?
        ];
        let start = (TRANSFER
            .checked_sub(backing.as_ptr().addr() % TRANSFER)
            .ok_or_else(|| io::Error::other("buffer alignment overflow"))?)
            % TRANSFER;
        let end = start
            .checked_add(TRANSFER)
            .ok_or_else(|| io::Error::other("buffer range overflow"))?;
        let buffer = backing
            .get_mut(start..end)
            .ok_or_else(|| io::Error::other("buffer range"))?;
        let mut expected = vec![0_u8; TRANSFER];
        let mut latencies = Vec::new();
        latencies
            .try_reserve_exact(OPERATIONS)
            .map_err(io::Error::other)?;
        let mut random = u64::try_from(worker)
            .map_err(io::Error::other)?
            .wrapping_add(1);
        seed(&mut expected)?;
        for (selected, path) in paths.iter().enumerate() {
            let warm = |file: &File, buffer: &mut [u8]| -> io::Result<()> {
                for block in 0..blocks {
                    transfer(file, buffer, trace_offset(profile, worker, block)?, false)?;
                    if buffer != expected {
                        return Err(io::Error::other("warmup differs from independent fixture"));
                    }
                }
                // Exercise every inode's update resource, including the complete 8,192-file set.
                if !matches!(profile.workload, Workload::Read) {
                    transfer(file, buffer, trace_offset(profile, worker, 0)?, true)?;
                    file.sync_all()?;
                }
                Ok(())
            };
            if let Some(file) = retained.get(selected) {
                warm(file, buffer)?;
            } else {
                let file = open(path, profile.mode)?;
                combine_verification_and_cleanup(
                    warm(&file, buffer).map_err(Into::into),
                    windows_host::close_file(file).map_err(Into::into),
                )
                .map_err(|error| io::Error::other(error.to_string()))?;
            }
        }
        participant.begin();
        let client = windows_host::ThreadSample::current()?;
        let started = Instant::now();
        for operation in 0_usize..OPERATIONS {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let selected = usize::try_from(
                random
                    .checked_rem(u64::try_from(ids.len()).map_err(io::Error::other)?)
                    .ok_or_else(|| io::Error::other("empty worker file set"))?,
            )
            .map_err(io::Error::other)?;
            let block = usize::try_from(
                (random >> 32)
                    .checked_rem(u64::try_from(blocks).map_err(io::Error::other)?)
                    .ok_or_else(|| io::Error::other("empty worker block set"))?,
            )
            .map_err(io::Error::other)?;
            let index = selected
                .checked_mul(blocks)
                .and_then(|base| base.checked_add(block))
                .ok_or_else(|| io::Error::other("trace index overflow"))?;
            let stamp = stamps
                .get_mut(index)
                .ok_or_else(|| io::Error::other("trace index"))?;
            let write = match profile.workload {
                Workload::Read => false,
                Workload::Write => true,
                Workload::Mixed => operation % 10 >= 7,
            };
            // Concurrent writers agree on one payload per block. A reader may see
            // the seed until it first observes or completes a write to that block.
            let next = u64::try_from(if overlap { block } else { operation })
                .map_err(io::Error::other)?
                .checked_add(1)
                .ok_or_else(|| io::Error::other("stamp overflow"))?;
            let id = *ids
                .get(selected)
                .ok_or_else(|| io::Error::other("file index"))?;
            stamp_header(&mut expected, id, if write { next } else { *stamp })?;
            if write {
                stamp_header(buffer, id, next)?;
            }
            let offset = trace_offset(profile, worker, block)?;
            let begun = Instant::now();
            if let Some(file) = retained.get(selected) {
                transfer(file, buffer, offset, write)?;
            } else {
                let file = open(
                    paths
                        .get(selected)
                        .ok_or_else(|| io::Error::other("file path"))?,
                    profile.mode,
                )?;
                let result = transfer(&file, buffer, offset, write).map_err(Into::into);
                combine_verification_and_cleanup(
                    result,
                    windows_host::close_file(file).map_err(Into::into),
                )
                .map_err(|error| io::Error::other(error.to_string()))?;
            }
            latencies.push((
                write,
                u64::try_from(begun.elapsed().as_nanos()).map_err(io::Error::other)?,
            ));
            if write {
                *stamp = next;
            } else if buffer != expected {
                if overlap && *stamp == 0 && matches!(profile.workload, Workload::Mixed) {
                    stamp_header(&mut expected, id, next)?;
                    *stamp = next;
                }
                if buffer != expected {
                    return Err(io::Error::other(
                        "random read differs from independent trace",
                    ));
                }
            }
        }
        let completed = Instant::now();
        let operations = ClientSpan::finish(client)?;
        participant.finish();
        let mut sync = Vec::new();
        sync.try_reserve_exact(paths.len())
            .map_err(io::Error::other)?;
        let client = windows_host::ThreadSample::current()?;
        let flush_started = Instant::now();
        for path in &paths {
            let file = open(path, profile.mode)?;
            let start = Instant::now();
            let result = file.sync_all();
            let elapsed = start.elapsed();
            combine_verification_and_cleanup(
                result.map_err(Into::into),
                windows_host::close_file(file).map_err(Into::into),
            )
            .map_err(|error| io::Error::other(error.to_string()))?;
            sync.push(u64::try_from(elapsed.as_nanos()).map_err(io::Error::other)?);
        }
        let flushed = Instant::now();
        let flush = ClientSpan::finish(client)?;
        participant.flushed();
        // Only one participant may restore shared blocks. Require full coverage
        // before doing so instead of silently skipping an unobserved block.
        if overlap
            && worker == 0
            && !matches!(profile.workload, Workload::Read)
            && stamps.contains(&0)
        {
            return Err(io::Error::other("incomplete shared write trace"));
        }
        for (selected, path) in paths.iter().enumerate().filter(|_| !overlap || worker == 0) {
            let file = open(path, profile.mode)?;
            let validation = (|| {
                for block in 0..blocks {
                    let index = selected
                        .checked_mul(blocks)
                        .and_then(|base| base.checked_add(block))
                        .ok_or_else(|| io::Error::other("trace index overflow"))?;
                    let stamp = *stamps
                        .get(index)
                        .ok_or_else(|| io::Error::other("trace index"))?;
                    if stamp == 0 {
                        continue;
                    }
                    let offset = trace_offset(profile, worker, block)?;
                    stamp_header(
                        &mut expected,
                        *ids.get(selected)
                            .ok_or_else(|| io::Error::other("file index"))?,
                        stamp,
                    )?;
                    transfer(&file, buffer, offset, false)?;
                    if buffer != expected {
                        return Err(io::Error::other(
                            "random write readback differs from independent trace",
                        ));
                    }
                    stamp_header(buffer, 0, 0)?;
                    transfer(&file, buffer, offset, true)?;
                }
                file.sync_all()
            })();
            combine_verification_and_cleanup(
                validation.map_err(Into::into),
                windows_host::close_file(file).map_err(Into::into),
            )
            .map_err(|error| io::Error::other(error.to_string()))?;
        }
        Ok(WorkerMeasurement {
            operations,
            flush,
            window: (started, completed),
            latencies,
            sync,
            flush_window: (flush_started, flushed),
        })
    })();
    let mut cleanup = Ok(());
    for file in retained {
        if let Err(error) = windows_host::close_file(file) {
            cleanup = Err(error);
        }
    }
    combine_verification_and_cleanup(operation.map_err(Into::into), cleanup.map_err(Into::into))
        .map_err(|error| io::Error::other(error.to_string()))
}

/// Selects a percentile from an ordered, nonempty latency sample.
/// # Errors
/// Returns empty samples or range arithmetic failures.
pub(super) fn percentile(samples: &[u64], percent: usize) -> io::Result<f64> {
    let index = samples
        .len()
        .checked_sub(1)
        .and_then(|last| last.checked_mul(percent))
        .and_then(|value| value.checked_div(100))
        .ok_or_else(|| io::Error::other("latency sample range"))?;
    Ok(Duration::from_nanos(
        *samples
            .get(index)
            .ok_or_else(|| io::Error::other("latency sample index"))?,
    )
    .as_secs_f64()
        * 1_000_000.0)
}

/// Runs every profile of one dataset and completion policy, persisting each successful
/// repetition before starting the next one.
/// # Errors
/// Returns worker, data integrity, report serialization or report publication failures.
pub(super) fn run(
    root: &Path,
    output: &Path,
    artifact: &str,
    dataset: Dataset,
    mode: TransferMode,
) -> io::Result<()> {
    let (files, _) = dataset.geometry();
    let mut report = File::create_new(output)?;
    for workers in [1_usize, 8, 32] {
        for handles in [Handles::Retained, Handles::Reopened] {
            for workload in [Workload::Read, Workload::Write, Workload::Mixed] {
                let profile = Profile {
                    files,
                    workers,
                    handles,
                    mode,
                    workload,
                    dataset,
                };
                for repetition in 0..5 {
                    let barriers = TraceBarriers {
                        start: Barrier::new(workers),
                        finish: Barrier::new(workers),
                        flushed: Barrier::new(workers),
                    };
                    let results = thread::scope(|scope| {
                        let mut tasks = Vec::new();
                        tasks.try_reserve_exact(workers).map_err(io::Error::other)?;
                        let mut failure = None;
                        for id in 0..workers {
                            let (admit, admission) = mpsc::sync_channel(1);
                            let barriers = &barriers;
                            match thread::Builder::new().spawn_scoped(scope, move || {
                                if admission.recv().map_err(io::Error::other)? {
                                    worker(root, profile, id, barriers)
                                } else {
                                    Err(io::Error::other("trace admission failed"))
                                }
                            }) {
                                Ok(task) => tasks.push((admit, task)),
                                Err(error) => {
                                    failure = Some(error);
                                    break;
                                }
                            }
                        }
                        // A partial spawn never admits any barrier participant. Every
                        // successfully created thread is signalled and joined on failure.
                        for (admit, _) in &tasks {
                            if let Err(error) = admit.send(failure.is_none()) {
                                failure = Some(io::Error::other(error));
                            }
                        }
                        let results = tasks
                            .into_iter()
                            .map(|(_, task)| {
                                task.join()
                                    .map_err(|_| io::Error::other("random I/O worker panicked"))
                                    .and_then(|result| result)
                            })
                            .collect::<Vec<_>>();
                        failure.map_or(Ok(results), Err)
                    })?;
                    let mut first = None;
                    let mut last = None;
                    let mut samples = Vec::new();
                    let mut sync = Vec::new();
                    let mut clients = Vec::new();
                    clients
                        .try_reserve_exact(workers)
                        .map_err(io::Error::other)?;
                    let mut flush_first = None;
                    let mut flush_last = None;
                    for result in results {
                        let result = result?;
                        first =
                            Some(first.map_or(result.window.0, |value: Instant| {
                                value.min(result.window.0)
                            }));
                        last =
                            Some(last.map_or(result.window.1, |value: Instant| {
                                value.max(result.window.1)
                            }));
                        clients.push(serde_json::json!({"operations":result.operations, "flush":result.flush}));
                        samples.extend(result.latencies);
                        sync.extend(result.sync);
                        flush_first =
                            Some(flush_first.map_or(result.flush_window.0, |value: Instant| {
                                value.min(result.flush_window.0)
                            }));
                        flush_last =
                            Some(flush_last.map_or(result.flush_window.1, |value: Instant| {
                                value.max(result.flush_window.1)
                            }));
                    }
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "`u64` latencies order totally, so comparison cannot panic; the in-place unstable sort adds no allocation"
                    )]
                    samples.sort_unstable_by_key(|(_, time)| *time);
                    let tail = |write| -> io::Result<Option<f64>> {
                        let subset = samples
                            .iter()
                            .filter_map(|(kind, value)| (*kind == write).then_some(*value))
                            .collect::<Vec<_>>();
                        (!subset.is_empty())
                            .then(|| percentile(&subset, 99))
                            .transpose()
                    };
                    let read_p99_us = tail(false)?;
                    let write_p99_us = tail(true)?;
                    let samples = samples
                        .into_iter()
                        .map(|(_, time)| time)
                        .collect::<Vec<_>>();
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "synchronization timings are integer nanoseconds sorted in place after the workers have joined"
                    )]
                    sync.sort_unstable();
                    let elapsed = last
                        .zip(first)
                        .map(|(last, first)| last.duration_since(first).as_secs_f64())
                        .ok_or_else(|| io::Error::other("empty worker set"))?;
                    let measurement = Measurement {
                        profile,
                        repetition,
                        iops: f64::from(u32::try_from(samples.len()).map_err(io::Error::other)?)
                            / elapsed,
                        p50_us: percentile(&samples, 50)?,
                        p95_us: percentile(&samples, 95)?,
                        p99_us: percentile(&samples, 99)?,
                        read_p99_us,
                        write_p99_us,
                        sync_p99_us: percentile(&sync, 99)?,
                        flush_ms: flush_last
                            .zip(flush_first)
                            .map(|(last, first)| last.duration_since(first).as_secs_f64() * 1000.0)
                            .ok_or_else(|| io::Error::other("empty flush window"))?,
                        durability_ms: flush_last
                            .zip(first)
                            .map(|(last, first)| last.duration_since(first).as_secs_f64() * 1000.0)
                            .ok_or_else(|| io::Error::other("empty durability window"))?,
                    };
                    let row = serde_json::json!({ "artifact_id": artifact, "transfer_bytes": TRANSFER, "operations_per_worker": OPERATIONS, "measurement": measurement, "qpc_hz": windows_host::performance_frequency()?, "clients": clients });
                    writeln!(report, "{row}")?;
                    println!(
                        "random I/O files={files} workers={workers} repetition={repetition}: complete"
                    );
                }
            }
        }
    }
    report.sync_all()?;
    windows_host::close_file(report)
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

    #[test]
    fn ntfs_seed_round_trips_a_mixed_trace() -> crate::TaskResult<()> {
        let root = crate::process::repository_root()?;
        let dir = crate::process::create_task_directory(&root, "trace")?;
        let result = (|| -> crate::TaskResult<()> {
            Dataset::Single.populate(&dir)?;
            let barriers = TraceBarriers {
                start: Barrier::new(1),
                finish: Barrier::new(1),
                flushed: Barrier::new(1),
            };
            let profile = Profile {
                files: 1,
                workers: 1,
                handles: Handles::Retained,
                mode: TransferMode::Cached,
                workload: Workload::Mixed,
                dataset: Dataset::Single,
            };
            let measurement = worker(&dir, profile, 0, &barriers)?;
            assert_eq!(measurement.sync.len(), 1);
            assert_eq!(measurement.operations.tid, measurement.flush.tid);
            assert!(measurement.operations.end_qpc <= measurement.flush.start_qpc);
            assert_eq!(
                measurement
                    .latencies
                    .iter()
                    .filter(|(write, _)| *write)
                    .count(),
                1227
            );
            let shared = Profile {
                dataset: Dataset::Overlap,
                workers: 2,
                ..profile
            };
            let barriers = TraceBarriers {
                start: Barrier::new(2),
                finish: Barrier::new(2),
                flushed: Barrier::new(2),
            };
            std::thread::scope(|scope| -> io::Result<()> {
                let peer = scope.spawn(|| worker(&dir, shared, 1, &barriers));
                worker(&dir, shared, 0, &barriers)?;
                peer.join()
                    .map_err(|_| io::Error::other("shared trace panicked"))??;
                Ok(())
            })?;
            let mut block = vec![0; TRANSFER];
            seed(&mut block)?;
            let restored = fs::read(dir.join("single/file-00000"))?;
            assert_eq!(restored.len(), 2_097_152);
            assert!(
                restored
                    .iter()
                    .eq(block.iter().cycle().take(restored.len()))
            );
            Ok(())
        })();
        combine_verification_and_cleanup(
            result,
            crate::process::remove_task_directory(&root, &dir, "trace"),
        )
    }

    #[test]
    fn case_names_select_distinct_parts() -> io::Result<()> {
        for (index, (name, case)) in Case::NAMES.iter().enumerate() {
            assert_eq!(Case::parse(OsStr::new(name))?, *case);
            assert_eq!(case.name(), Some(*name));
            assert!(
                Case::NAMES
                    .iter()
                    .skip(index.saturating_add(1))
                    .all(|(other, part)| other != name && part != case)
            );
        }
        assert!(Case::parse(OsStr::new("single")).is_err());
        Ok(())
    }

    #[test]
    fn single_inode_control_has_disjoint_ranges_at_every_concurrency() -> io::Result<()> {
        for workers in [1, 8, 32] {
            let profile = Profile {
                files: 1,
                workers,
                handles: Handles::Reopened,
                mode: TransferMode::Cached,
                workload: Workload::Mixed,
                dataset: Dataset::Single,
            };
            let mut offsets = alloc::collections::BTreeSet::new();
            for worker in 0..workers {
                for block in 0..16 {
                    let offset = trace_offset(profile, worker, block)?;
                    assert!(offsets.insert(offset));
                    assert!(offset < 2_097_152 && offset.is_multiple_of(4096));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn trace_identity_and_latency_units_are_independent() -> io::Result<()> {
        let mut bytes = [0_u8; TRANSFER];
        seed(&mut bytes)?;
        let baseline = bytes;
        stamp_header(&mut bytes, 8191, 31)?;
        assert_eq!(bytes.get(..8), Some(31_u64.to_le_bytes().as_slice()));
        assert_eq!(bytes.get(8..16), Some(8191_u64.to_le_bytes().as_slice()));
        assert_eq!(bytes.get(16..), baseline.get(16..));
        stamp_header(&mut bytes, 0, 0)?;
        assert_eq!(bytes, baseline);
        assert!(stamp_header(&mut [0; 15], 0, 1).is_err());
        assert_eq!(percentile(&[1000, 2000, 3000], 50)?, 2.0);
        assert!(percentile(&[], 50).is_err());
        Ok(())
    }

    #[test]
    fn early_failure_joins_every_remaining_trace_phase() {
        for phase in [Phase::Warming, Phase::Running, Phase::Flushing] {
            let barriers = TraceBarriers {
                start: Barrier::new(2),
                finish: Barrier::new(2),
                flushed: Barrier::new(2),
            };
            thread::scope(|scope| {
                let task = scope.spawn(|| {
                    let mut participant = Participant {
                        barriers: &barriers,
                        phase: Phase::Warming,
                    };
                    participant.begin();
                    participant.finish();
                    participant.flushed();
                });
                let mut failed = Participant {
                    barriers: &barriers,
                    phase: Phase::Warming,
                };
                if matches!(phase, Phase::Running | Phase::Flushing) {
                    failed.begin();
                }
                if matches!(phase, Phase::Flushing) {
                    failed.finish();
                }
                drop(failed);
                assert!(task.join().is_ok());
            });
        }
    }
}
