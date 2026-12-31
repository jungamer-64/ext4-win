//! Timings for namespace churn and a fixed offline build on the session's scratch volume.

use super::benchmark::{ClientSpan, percentile};
use crate::{
    TaskResult,
    cargo::RepositoryCargo,
    process::{combine_verification_and_cleanup, run_checked_output},
};
use alloc::collections::{BTreeMap, BTreeSet};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, Write},
    os::windows::fs::FileExt,
    path::{Path, PathBuf},
    sync::{Barrier, mpsc},
    thread,
    time::Instant,
};

/// All reports live outside the measured volume. An interrupted run leaves complete lines
/// for finished phases, never a success record for an unchecked build.
struct Report<'a> {
    /// Signed driver that the session observed at load time.
    artifact: &'a str,
    /// One newly created stream per session.
    output: File,
}

impl Report<'_> {
    /// # Errors
    /// Propagates encoding and output errors before starting another phase.
    fn record(&mut self, mut row: Value) -> TaskResult<()> {
        row.as_object_mut()
            .ok_or_else(|| io::Error::other("expected workload fields"))?
            .insert("artifact_id".into(), self.artifact.into());
        writeln!(self.output, "{row}")?;
        Ok(())
    }
}

/// A summary requires every repetition of the same profile. Per-run tail latencies
/// remain separate samples, so a slow run is not diluted by pooling individual operations.
const REPETITIONS: usize = 5;

/// Preserves the report shape while combining only matching numerical observations.
/// # Errors
/// Rejects an incomplete series, inconsistent phases and non-finite metrics.
fn medians(rows: &[&Value]) -> io::Result<Value> {
    let invalid = || io::Error::other("inconsistent development workload samples");
    if rows.len() != REPETITIONS {
        return Err(invalid());
    }
    if let Some(fields) = rows.first().and_then(|row| row.as_object()) {
        if rows
            .iter()
            .any(|row| row.as_object().is_none_or(|map| map.len() != fields.len()))
        {
            return Err(invalid());
        }
        let mut summary = serde_json::Map::new();
        for field in fields.keys() {
            let values = rows
                .iter()
                .map(|row| row.get(field).ok_or_else(invalid))
                .collect::<io::Result<Vec<_>>>()?;
            // Thread IDs and absolute QPC ticks only identify the raw execution.
            if field != "clients" {
                summary.insert(field.clone(), medians(&values)?);
            }
        }
        return Ok(Value::Object(summary));
    }
    let mut values = rows
        .iter()
        .map(|row| {
            row.as_f64()
                .filter(|value| value.is_finite())
                .ok_or_else(invalid)
        })
        .collect::<io::Result<Vec<_>>>()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the five checked finite timing values have a total order and the in-place host sort cannot allocate"
    )]
    values.sort_unstable_by(f64::total_cmp);
    Ok(json!(values.get(REPETITIONS / 2).ok_or_else(invalid)?))
}

/// Concurrent workers partition a fixed population. Spawn failures close all unopened
/// start channels, and scoped joins precede every subsequent mutation of the fixture.
/// # Errors
/// Rejects worker or sampling failures, including an empty measurement interval.
fn measure<T: Sync>(
    items: &[T],
    workers: usize,
    operation: impl Fn(&T) -> io::Result<()> + Sync,
) -> io::Result<Value> {
    timed(items, workers, [], |item| {
        operation(item)?;
        Ok([])
    })
}

/// Phase durations stay separate from throughput: parallel requests can overlap.
/// # Errors
/// Propagates failed operations, worker startup and missing or overflowing samples.
fn timed<T: Sync, const N: usize>(
    items: &[T],
    workers: usize,
    phases: [&str; N],
    operation: impl Fn(&T) -> io::Result<[core::time::Duration; N]> + Sync,
) -> io::Result<Value> {
    if workers == 0 || workers > items.len() {
        return Err(io::Error::other("each worker needs at least one operation"));
    }
    let barrier = Barrier::new(workers);
    let results = thread::scope(|scope| -> io::Result<_> {
        let mut tasks = Vec::new();
        let mut starts = Vec::new();
        let operation = &operation;
        for worker in 0..workers {
            let barrier = &barrier;
            let mut samples = Vec::new();
            samples
                .try_reserve_exact(items.len().div_ceil(workers))
                .map_err(io::Error::other)?;
            let (start, admitted) = mpsc::sync_channel(1);
            starts.push(start);
            tasks.push(
                thread::Builder::new().spawn_scoped(scope, move || -> io::Result<_> {
                    admitted.recv().map_err(io::Error::other)?;
                    barrier.wait();
                    let client = windows_host::ThreadSample::current()?;
                    let begin = Instant::now();
                    for item in items.iter().skip(worker).step_by(workers) {
                        let before = Instant::now();
                        let parts = operation(item)?;
                        let total = before.elapsed();
                        samples.push((total, parts));
                    }
                    Ok((begin, Instant::now(), samples, ClientSpan::finish(client)?))
                })?,
            );
        }
        for start in starts {
            start.send(()).map_err(io::Error::other)?;
        }
        tasks
            .into_iter()
            .map(|task| {
                task.join()
                    .map_err(|_| io::Error::other("namespace worker panicked"))?
            })
            .collect::<io::Result<Vec<_>>>()
    })?;
    let first = results.iter().map(|r| r.0).min();
    let last = results.iter().map(|r| r.1).max();
    let elapsed = first
        .zip(last)
        .map(|(a, b)| b.duration_since(a))
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::other("no elapsed namespace workload"))?;
    let clients = results.iter().map(|r| &r.3).collect::<Vec<_>>();
    let clients = json!(clients);
    let all: Vec<_> = results.into_iter().flat_map(|r| r.2).collect();
    let count = u32::try_from(all.len()).map_err(io::Error::other)?;
    let mut fields = serde_json::Map::new();
    fields.insert("clients".into(), clients);
    fields.insert("operations".into(), json!(count));
    fields.insert("workers".into(), json!(workers));
    fields.insert(
        "iops".into(),
        json!(f64::from(count) / elapsed.as_secs_f64()),
    );
    fields.insert("elapsed_ms".into(), json!(elapsed.as_secs_f64() * 1000.0));
    latency(&mut fields, all.iter().map(|(total, _)| *total))?;
    for (index, phase) in phases.into_iter().enumerate() {
        let mut detail = serde_json::Map::new();
        latency(
            &mut detail,
            all.iter()
                .filter_map(|(_, parts)| parts.get(index).copied()),
        )?;
        fields.insert(phase.into(), Value::Object(detail));
    }
    let summary = Value::Object(fields);
    Ok(summary)
}

/// # Errors
/// Rejects empty or unrepresentable nanosecond samples.
fn latency(
    fields: &mut serde_json::Map<String, Value>,
    values: impl Iterator<Item = core::time::Duration>,
) -> io::Result<()> {
    let mut samples = values
        .map(|duration| u64::try_from(duration.as_nanos()).map_err(io::Error::other))
        .collect::<io::Result<Vec<_>>>()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "host timestamps are totally ordered u64 values and the slice is sorted in place before computing quantiles"
    )]
    samples.sort_unstable();
    for percent in [50, 95, 99] {
        fields.insert(
            format!("p{percent}_us"),
            json!(percentile(&samples, percent)?),
        );
    }
    Ok(())
}

/// Three distinct names so negative lookup never races another worker's creation.
struct Entry {
    /// Stable final path, including the directory selected by the layout.
    path: PathBuf,
    /// Rename source in the same directory.
    staging: PathBuf,
    /// Guaranteed absent under either naming scheme.
    absent: PathBuf,
    /// Per-file bytes distinguish cross-file writes.
    payload: [u8; 8],
}

/// Rejects silent short or displaced writes even if all operations reported success.
/// # Errors
/// Returns short transfer, data mismatch, close or synchronization failures.
fn update(
    entries: &[Entry],
    workers: usize,
    timings: &mut serde_json::Map<String, Value>,
) -> TaskResult<()> {
    let mut opened = Vec::new();
    let operation = (|| -> TaskResult<()> {
        for entry in entries {
            opened.push((File::options().write(true).open(&entry.path)?, entry));
        }
        for (name, offset) in [("overwrite", 0), ("extend", 8)] {
            timings.insert(
                name.into(),
                measure(&opened, workers, |(file, entry)| {
                    if file.seek_write(&entry.payload, offset)? != entry.payload.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "short namespace write",
                        ));
                    }
                    Ok(())
                })?,
            );
        }
        timings.insert(
            "flush".into(),
            measure(&opened, workers, |(file, _)| file.sync_all())?,
        );
        Ok(())
    })();
    let mut closed = Ok(());
    for (file, _) in opened {
        if let Err(error) = windows_host::close_file(file) {
            closed = Err(error.into());
        }
    }
    combine_verification_and_cleanup(operation, closed)
}

/// Runs one isolated set of name and content operations. Readbacks outside timed
/// phases verify the complete namespace before it is reused.
/// # Errors
/// Reports setup, worker, readback, namespace or teardown errors.
fn namespace(
    root: &Path,
    count: usize,
    workers: usize,
    directories: usize,
    colliding: bool,
) -> TaskResult<Value> {
    fs::create_dir(root)?;
    let mut expected = Vec::new();
    let mut entries = BTreeMap::new();
    for group in 0..directories {
        let dir = root.join(format!("d{group}"));
        fs::create_dir(&dir)?;
        let mut names = BTreeSet::new();
        for id in (group..count).step_by(directories) {
            let prefix = if colliding {
                format!("libfoo-{id:06}")
            } else {
                format!("{id:06}-item")
            };
            let name = format!("{prefix}.rmeta");
            entries.insert(
                id,
                Entry {
                    path: dir.join(&name),
                    staging: dir.join(format!("{prefix}.tmp")),
                    absent: dir.join(format!("{prefix}.missing")),
                    payload: u64::try_from(id)?.to_le_bytes(),
                },
            );
            names.insert(std::ffi::OsString::from(name));
        }
        expected.push((dir, names));
    }
    // Striding by worker count keeps each worker on its own parent when the counts
    // agree. Grouping the input by directory would start all workers in d0.
    let entries: Vec<_> = entries.into_values().collect();
    let mut times = serde_json::Map::new();
    times.insert(
        "create".into(),
        timed(&entries, workers, ["open", "write", "close"], |entry| {
            let start = Instant::now();
            let mut file = File::create_new(&entry.path)?;
            let opened = Instant::now();
            let written = file.write_all(&[0xff; 8]);
            let finish = Instant::now();
            let closed = windows_host::close_file(file);
            written.and(closed)?;
            Ok([
                opened.duration_since(start),
                finish.duration_since(opened),
                finish.elapsed(),
            ])
        })?,
    );
    let open = |write| {
        timed(&entries, workers, ["acquire", "close"], |entry| {
            let start = Instant::now();
            let file = File::options().read(true).write(write).open(&entry.path)?;
            let acquired = Instant::now();
            windows_host::close_file(file)?;
            Ok([acquired.duration_since(start), acquired.elapsed()])
        })
    };
    for phase in ["first", "repeat"] {
        times.insert(
            phase.into(),
            json!({
                "open": open(false)?,
                "writable": open(true)?,
                "attributes": measure(&entries, workers, |entry| {
                    if fs::metadata(&entry.path)?.len() != 8 {
                        return Err(io::Error::other("unexpected initial file size"));
                    }
                    Ok(())
                })?,
                "missing": measure(&entries, workers, |entry| {
                    match fs::metadata(&entry.absent) {
                        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                        Err(e) => Err(e),
                        Ok(_) => Err(io::Error::other("negative lookup found a file")),
                    }
                })?
            }),
        );
    }
    update(&entries, workers, &mut times)?;
    times.insert(
        "append".into(),
        measure(&entries, workers, |entry| {
            let mut file = File::options().append(true).open(&entry.path)?;
            let written = file.write_all(b"tail");
            written.and(windows_host::close_file(file))
        })?,
    );
    for entry in &entries {
        let mut extended = entry.payload.repeat(2);
        extended.extend_from_slice(b"tail");
        if fs::read(&entry.path)? != extended {
            return Err(io::Error::other("overwrite, extension or append data differs").into());
        }
        fs::write(&entry.staging, entry.payload)?;
    }
    times.insert(
        "replace".into(),
        measure(&entries, workers, |entry| {
            fs::rename(&entry.staging, &entry.path)
        })?,
    );
    let scans: Vec<_> = expected
        .iter()
        .cycle()
        .take(workers.max(directories))
        .collect();
    times.insert(
        "enumerate".into(),
        measure(&scans, workers, |(dir, names)| {
            let mut seen = BTreeSet::new();
            for entry in fs::read_dir(dir)? {
                if !seen.insert(entry?.file_name()) {
                    return Err(io::Error::other("duplicate enumerated file"));
                }
            }
            if &seen != names {
                return Err(io::Error::other("enumeration differs after replacement"));
            }
            Ok(())
        })?,
    );
    for entry in &entries {
        if fs::read(&entry.path)? != entry.payload {
            return Err(io::Error::other("replacement content mismatch").into());
        }
    }
    times.insert(
        "delete".into(),
        measure(&entries, workers, |entry| fs::remove_file(&entry.path))?,
    );
    for (dir, _) in expected {
        fs::remove_dir(dir)?;
    }
    fs::remove_dir(root)?;
    Ok(Value::Object(times))
}

/// Compiles local library crates only. The lockfile is generated once outside the
/// clock, and Cargo's machine report must prove exactly which crates were rebuilt.
/// # Errors
/// Rejects an existing fixture, failed child, missing artifact or stale build.
fn builds(cargo: &RepositoryCargo, root: &Path) -> TaskResult<Value> {
    fs::create_dir(root)?;
    let manifest = "[workspace]\nresolver = \"3\"\nmembers = [\"lib*\"]\n";
    let mut crates = BTreeSet::new();
    for id in 0..8 {
        let name = format!("lib{id}");
        let dir = root.join(&name);
        fs::create_dir(&dir)?;
        fs::create_dir(dir.join("src"))?;
        fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname=\"{name}\"\nversion=\"0.0.0\"\nedition=\"2024\"\n"),
        )?;
        let mut source = String::new();
        for module in 0..16 {
            source.push_str(&format!("pub mod part{module};\n"));
            fs::write(
                dir.join(format!("src/part{module}.rs")),
                format!("pub const VALUE: usize = {module};\n"),
            )?;
        }
        fs::write(dir.join("src/lib.rs"), source)?;
        crates.insert(name);
    }
    let path = root.join("Cargo.toml");
    fs::write(&path, manifest)?;
    let mut lock = cargo.command(&["generate-lockfile", "--offline", "--manifest-path"]);
    lock.arg(&path);
    run_checked_output(lock, "offline workload lockfile")?;
    let mut times = serde_json::Map::new();
    let target = root.join("target");
    for phase in ["clean", "unchanged", "incremental"] {
        if phase == "incremental" {
            fs::write(
                root.join("lib0/src/part0.rs"),
                "pub const VALUE: usize = 12345;\n",
            )?;
        }
        let mut command = cargo.command(&[
            "build",
            "--offline",
            "--locked",
            "--workspace",
            "--jobs",
            "8",
            "--message-format=json",
            "--manifest-path",
        ]);
        command.arg(&path).arg("--target-dir").arg(&target);
        let before = Instant::now();
        let output = run_checked_output(command, "offline development build")?;
        let ms = before.elapsed().as_secs_f64() * 1000.0;
        let mut seen = BTreeSet::new();
        let mut rebuilt = BTreeSet::new();
        for line in core::str::from_utf8(&output.stdout)?.lines() {
            let row: Value = serde_json::from_str(line)?;
            if row.get("reason").and_then(Value::as_str) != Some("compiler-artifact") {
                continue;
            }
            let name = row
                .pointer("/target/name")
                .and_then(Value::as_str)
                .ok_or_else(|| io::Error::other("missing crate name"))?;
            let library = row
                .get("filenames")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(Path::new)
                .find(|path| path.extension().is_some_and(|ext| ext == "rlib"))
                .ok_or_else(|| io::Error::other("missing workload library"))?;
            if !seen.insert(name.to_owned()) || fs::metadata(library)?.len() == 0 {
                return Err(io::Error::other("duplicate or empty development artifact").into());
            }
            if !row
                .get("fresh")
                .and_then(Value::as_bool)
                .ok_or_else(|| io::Error::other("missing freshness"))?
            {
                rebuilt.insert(name.to_owned());
            }
        }
        let correct = match phase {
            "clean" => rebuilt == crates,
            "unchanged" => rebuilt.is_empty(),
            _ => rebuilt.len() == 1 && rebuilt.contains("lib0"),
        };
        if seen != crates || !correct {
            return Err(io::Error::other(format!("{phase} build returned unexpected crate set or freshness: {seen:?}, rebuilt {rebuilt:?}")).into());
        }
        times.insert(
            phase.into(),
            json!({"elapsed_ms":ms,"crates":seen.len(),"rebuilt":rebuilt.len()}),
        );
    }
    Ok(Value::Object(times))
}

/// Each build starts with an unused directory on the disposable disk. The owning
/// live session reclaims the disk even if the run stops during a build.
/// # Errors
/// Propagates Cargo admission, fixture creation, verification and report failures.
pub(super) fn run(repository: &Path, root: &Path, output: &Path, artifact: &str) -> TaskResult<()> {
    let cargo = RepositoryCargo::admit(repository)?;
    let mut report = Report {
        artifact,
        output: File::create_new(output)?,
    };
    let version = run_checked_output(cargo.command(&["-Vv"]), "workload cargo version")?;
    report.record(json!({"cargo": core::str::from_utf8(&version.stdout)?, "jobs":8, "qpc_hz":windows_host::performance_frequency()?}))?;
    let mut namespace_runs = BTreeMap::new();
    let mut build_runs = Vec::new();
    let files = 256;
    for repetition in 0..REPETITIONS {
        for workers in [1, 8, 32] {
            for directories in [1, 8, 32] {
                if directories == 32 && workers != 32 {
                    continue;
                }
                for colliding in [false, true] {
                    let timings =
                        namespace(&root.join("churn"), files, workers, directories, colliding)?;
                    report.record(json!({
                        "repetition": repetition, "workers": workers, "files": files,
                        "directories": directories, "shared_prefix": colliding, "namespace": timings
                    }))?;
                    namespace_runs
                        .entry((workers, directories, colliding))
                        .or_insert_with(Vec::new)
                        .push(timings);
                }
            }
        }
        let timings = builds(&cargo, &root.join(format!("build{repetition}")))?;
        report.record(json!({"repetition":repetition, "build":timings}))?;
        build_runs.push(timings);
    }
    for ((workers, directories, colliding), samples) in namespace_runs {
        report.record(json!({
            "statistic": "median", "runs": REPETITIONS, "workers": workers, "files": files,
            "directories": directories, "shared_prefix": colliding,
            "namespace": medians(&samples.iter().collect::<Vec<_>>())?
        }))?;
    }
    report.record(json!({
        "statistic": "median", "runs": REPETITIONS,
        "build": medians(&build_runs.iter().collect::<Vec<_>>())?
    }))?;
    report.output.sync_all()?;
    windows_host::close_file(report.output)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::{create_task_directory, remove_task_directory, repository_root};

    /// # Errors
    /// Reports aggregation failure for complete timings or acceptance of mixed build phases.
    #[test]
    fn summaries_require_complete_matching_runs() -> io::Result<()> {
        let samples = [9, 3, 8, 1, 5].map(|ms| json!({"clean":{"elapsed_ms":ms}}));
        let mut rows: Vec<_> = samples.iter().collect();
        if medians(&rows)? != json!({"clean":{"elapsed_ms":5.0}}) {
            return Err(io::Error::other("incorrect per-phase median"));
        }
        rows.pop();
        if medians(&rows).is_ok() {
            return Err(io::Error::other(
                "partial measurement reported as a full run",
            ));
        }
        let different = json!({"unchanged":{"elapsed_ms":5}});
        rows.push(&different);
        if medians(&rows).is_ok() {
            return Err(io::Error::other("different workload phases merged"));
        }
        Ok(())
    }

    /// Verifies the measurement protocol on the host, independent of live driver timing.
    /// # Errors
    /// Returns fixture, Cargo, readback, admission or cleanup failures.
    #[test]
    fn development_workloads_check_contents_and_cargo_freshness() -> TaskResult<()> {
        let root = repository_root()?;
        let dir = create_task_directory(&root, "workload")?;
        let result = (|| -> TaskResult<()> {
            for (workers, groups, shared) in
                [(1, 1, false), (8, 1, true), (32, 8, true), (32, 32, false)]
            {
                let times = namespace(&dir.join("data"), 64, workers, groups, shared)?;
                if times
                    .pointer("/create/clients")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    != Some(workers)
                    || times.pointer("/create/write/p99_us").is_none()
                    || times.pointer("/first/writable/close/p50_us").is_none()
                    || times.pointer("/create/operations") != Some(&json!(64))
                    || times.pointer("/delete/operations") != Some(&json!(64))
                {
                    return Err(io::Error::other("incomplete namespace sample").into());
                }
            }
            let cargo = RepositoryCargo::admit(&root)?;
            builds(&cargo, &dir.join("project"))?;
            if builds(&cargo, &dir.join("project")).is_ok() {
                return Err(io::Error::other("clean build reused an existing directory").into());
            }
            Ok(())
        })();
        combine_verification_and_cleanup(result, remove_task_directory(&root, &dir, "workload"))
    }
}
