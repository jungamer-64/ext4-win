//! Whole-system counters during a Windows build. Build messages only date the start of each
//! unit; the counters tell a processor, memory, cache or device limit apart between them.
use crate::{TaskResult, process::combine_verification_and_cleanup};
use std::{
    path::Path,
    process::{Command, Stdio},
};

/// Seconds between two samples. A build stalls for minutes, and one sample costs less than the
/// start of a compiler.
const INTERVAL_SECONDS: &str = "5";

/// English counter paths, which Windows accepts under every display language.
///
/// The disk totals of a build on a virtual disk contain its transfers twice, because the disk
/// that stores the image reports them again.
const COUNTERS: [&str; 24] = [
    r"\Cache\Dirty Pages",
    r"\Cache\Dirty Page Threshold",
    r"\Cache\Lazy Write Pages/sec",
    r"\Cache\Data Flush Pages/sec",
    r"\Memory\Available MBytes",
    r"\Memory\Modified Page List Bytes",
    r"\Memory\System Cache Resident Bytes",
    r"\Memory\Pool Nonpaged Bytes",
    r"\Memory\Pool Paged Bytes",
    r"\Memory\Page Reads/sec",
    r"\Memory\Pages Input/sec",
    r"\Memory\Page Writes/sec",
    r"\Processor(_Total)\% User Time",
    r"\Processor(_Total)\% Privileged Time",
    r"\Process(System)\% Processor Time",
    r"\Process(_Total)\IO Read Operations/sec",
    r"\Process(_Total)\IO Write Operations/sec",
    r"\Process(_Total)\IO Write Bytes/sec",
    r"\PhysicalDisk(_Total)\Disk Reads/sec",
    r"\PhysicalDisk(_Total)\Disk Writes/sec",
    r"\PhysicalDisk(_Total)\Disk Read Bytes/sec",
    r"\PhysicalDisk(_Total)\Disk Write Bytes/sec",
    r"\PhysicalDisk(_Total)\Current Disk Queue Length",
    r"\System\Context Switches/sec",
];

/// Runs `operation` while Windows appends samples to the CSV file at `path`.
///
/// A recorder that ends early leaves a shorter file and a log line. It cannot change what the
/// operation measured, so it does not discard hours of builds.
/// # Errors
/// Returns the operation's failure, or a recorder that cannot start or be stopped.
pub(super) fn record<T>(path: &Path, operation: impl FnOnce() -> TaskResult<T>) -> TaskResult<T> {
    let mut recorder = Command::new("typeperf.exe")
        .args(COUNTERS)
        .args(["-si", INTERVAL_SECONDS, "-f", "CSV", "-y", "-o"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()?;
    let result = operation();
    let stopped = match recorder.try_wait() {
        Ok(Some(status)) => {
            eprintln!("system counters ended before the builds: {status}");
            Ok(())
        }
        Ok(None) => recorder
            .kill()
            .and_then(|()| recorder.wait())
            .map(|_status| ()),
        Err(error) => Err(error),
    };
    combine_verification_and_cleanup(result, stopped.map_err(Into::into))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::{create_task_directory, remove_task_directory};
    use core::time::Duration;
    use std::{fs, io, thread, time::Instant};

    /// Stopping the recorder must leave the samples taken so far, one column per counter.
    /// # Errors
    /// Reports an absent sample or a counter that this system does not provide.
    #[test]
    fn samples_survive_the_end_of_the_recording() -> TaskResult<()> {
        let temp = std::env::temp_dir();
        let directory = create_task_directory(&temp, "ext4win-system-counters")?;
        let path = directory.join("system-counters.csv");
        let result = record(&path, || {
            let start = Instant::now();
            while fs::read_to_string(&path).map_or(0, |samples| samples.lines().count()) < 2 {
                if start.elapsed() > Duration::from_secs(60) {
                    return Err(io::Error::other("no system counter sample").into());
                }
                thread::sleep(Duration::from_millis(100));
            }
            Ok(())
        })
        .and_then(|()| {
            let samples = fs::read_to_string(&path)?;
            // The first column holds the local time.
            if samples
                .lines()
                .take(2)
                .any(|line| line.split("\",\"").count() != COUNTERS.len().saturating_add(1))
            {
                return Err(io::Error::other("incomplete system counter sample").into());
            }
            Ok(())
        });
        combine_verification_and_cleanup(
            result,
            remove_task_directory(&temp, &directory, "ext4win-system-counters"),
        )
    }
}
