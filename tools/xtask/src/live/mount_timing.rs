//! Correlates mount phases across native workers and attributes them to a controlled requester.
use super::VerifierPlan;
use alloc::collections::BTreeMap;
use serde::Serialize;
use std::{fs, io, path::Path};
use windows_host::TraceEvent;

/// Distinguishes storage preconditions that change the mount's I/O and durability work.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Workload {
    /// Fresh attachment after the previous session left a clean journal.
    InitialClean,
    /// Fresh attachment with a known committed transaction awaiting replay.
    InitialRecovery,
    /// New mount while the predecessor's file object still exists.
    RetainedHandleRemount,
}

/// Absolute QPC timestamps bracketing the synchronous open, before any payload read.
#[derive(Clone, Copy, Debug, Serialize)]
pub(super) struct OpenSpan {
    /// Timestamp before invoking the synchronous Windows open.
    pub(super) start: i64,
    /// Timestamp immediately after the file handle is returned.
    pub(super) end: i64,
}

/// Samples only the synchronous open on the same QPC clock as the ETW session.
/// # Errors
/// Propagates a sample failure at either boundary or the native file-open failure.
pub(super) fn open(path: &Path) -> io::Result<(fs::File, OpenSpan)> {
    let start = windows_host::performance_counter()?;
    let file = fs::File::open(path)?;
    let end = windows_host::performance_counter()?;
    Ok((file, OpenSpan { start, end }))
}

/// Requester evidence retained before binding it to any kernel activity.
#[derive(Debug, Serialize)]
pub(super) struct Observation {
    /// Volume and predecessor conditions established before the probe.
    pub(super) workload: Workload,
    /// Starts before an earlier stage could trigger the exact session partition's mount.
    pub(super) trigger_qpc: i64,
    /// Bounds of the open from the process that issued it.
    pub(super) open: OpenSpan,
}

/// Workload evidence from one loaded driver and trace session.
#[derive(Debug, Default)]
pub(super) struct Capture {
    /// Signed bundle identity observed when the session activates its driver.
    pub(super) artifact: Option<String>,
    /// Driver Verifier state required while the driver ran, since checking adds latency.
    pub(super) verifier: Option<VerifierPlan>,
    /// Digest of the reusable input image when the run participates in a comparison.
    pub(super) fixture_sha256: Option<String>,
    /// Intervals of successful payload probes, before validating their native correlations.
    pub(super) observations: Vec<Observation>,
}

/// Phase durations from one successful and complete kernel activity.
#[derive(Debug, Serialize)]
struct KernelTiming {
    /// Opaque identity used to find the source events in the retained ETL.
    activity_id: [u8; 16],
    /// Request allocation through the control actor's first storage admission.
    queue_ticks: i64,
    /// Lower device queries, ext4 recognition, and mount-policy selection.
    probe_ticks: i64,
    /// Core admission and recovery, including time suspended on lower transfers.
    core_ticks: i64,
    /// Driver device and VPB publication after core recovery.
    publication_ticks: i64,
    /// Includes completion worker admission and mount notification preparation.
    before_completion_ticks: i64,
    /// Duration of the native completion call and any synchronous upper callbacks.
    completion_call_ticks: i64,
    /// Advisory delivery and release after the completion call returned.
    notification_after_completion_ticks: i64,
    /// Ends at the call that releases the mount IRP to the I/O Manager.
    total_ticks: i64,
    /// Advisory notification result, which does not determine the mount IRP result.
    notification_status: u32,
}

/// Why a successful payload probe lacks attributable performance evidence.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum Rejection {
    /// The trigger and open timestamps cannot establish a monotonic interval.
    InvalidWindow,
    /// An event in the interval has no native activity identity.
    Uncorrelated,
    /// No completed mount was observed during the workload.
    NoSuccessfulMount,
    /// At least one candidate has missing, repeated, or out-of-order boundaries.
    IncompleteOrDuplicate,
    /// Multiple complete activities could explain the same successful open.
    Ambiguous,
}

/// Preserves both accepted samples and the denominator of attempted correlations.
#[derive(Debug, Serialize)]
struct Trial<'a> {
    /// Workload and raw requester bounds used for the correlation.
    observation: &'a Observation,
    /// Unique confirmed activity or the reason it could not be established.
    timing: Result<KernelTiming, Rejection>,
    /// Terminal native failures for other mount attempts in the interval.
    failed_request_statuses: Vec<u32>,
}

/// Resolves one distinct boundary of the correlated activity.
/// # Errors
/// Rejects a missing or repeated event with the selected outcome.
fn event<'a>(
    records: &[&'a TraceEvent],
    name: &str,
    outcome: &str,
) -> Result<&'a TraceEvent, Rejection> {
    let mut matches = records
        .iter()
        .copied()
        .filter(|item| item.event == name && item.outcome == outcome);
    match (matches.next(), matches.next()) {
        (Some(first), None) => Ok(first),
        _ => Err(Rejection::IncompleteOrDuplicate),
    }
}

/// Measures one interval in the trace session's clock domain.
/// # Errors
/// Rejects reversed timestamps and signed differences outside the counter domain.
fn elapsed(start: i64, end: i64) -> Result<i64, Rejection> {
    end.checked_sub(start)
        .filter(|ticks| *ticks >= 0)
        .ok_or(Rejection::IncompleteOrDuplicate)
}

/// Authenticates the event sequence before deriving the latency of any phase.
/// # Errors
/// Rejects incomplete or duplicated spans, phase failures, and unobserved completion.
fn interpret(
    activity_id: [u8; 16],
    records: &[&TraceEvent],
    observation: &Observation,
) -> Result<KernelTiming, Rejection> {
    let queued = event(records, "mount_queued", "selected")?;
    let request = event(records, "mount_request", "selected")?;
    let probe = event(records, "mount_probe", "completed")?;
    let publish = event(records, "mount_publication", "selected")?;
    let published = event(records, "mount_publication", "completed")?;
    let prepare = event(records, "mount_notification", "selected")?;
    let complete = event(records, "mount_completion", "selected")?;
    let completed = event(records, "mount_completion", "completed")?;
    let notification = records
        .iter()
        .copied()
        .filter(|item| item.event == "mount_notification" && item.outcome != "selected")
        .collect::<Vec<_>>();
    let [notification] = notification.as_slice() else {
        return Err(Rejection::IncompleteOrDuplicate);
    };
    if records.len() != 9
        || records
            .iter()
            .any(|item| item.event != "mount_notification" && item.status != 0)
        || !matches!(notification.outcome.as_str(), "completed" | "failed")
        || complete.qpc > observation.open.end
        || prepare.qpc < published.qpc
        || prepare.qpc > complete.qpc
    {
        return Err(Rejection::IncompleteOrDuplicate);
    }
    Ok(KernelTiming {
        activity_id,
        queue_ticks: elapsed(queued.qpc, request.qpc)?,
        probe_ticks: elapsed(request.qpc, probe.qpc)?,
        core_ticks: elapsed(probe.qpc, publish.qpc)?,
        publication_ticks: elapsed(publish.qpc, published.qpc)?,
        before_completion_ticks: elapsed(published.qpc, complete.qpc)?,
        completion_call_ticks: elapsed(complete.qpc, completed.qpc)?,
        notification_after_completion_ticks: elapsed(completed.qpc, notification.qpc)?,
        total_ticks: elapsed(queued.qpc, complete.qpc)?,
        notification_status: notification.status,
    })
}

/// Matches an isolated workload window to exactly one complete kernel activity.
fn trial<'a>(observation: &'a Observation, records: &[TraceEvent]) -> Trial<'a> {
    let mut failed = Vec::new();
    let timing = (|| {
        if observation.trigger_qpc > observation.open.start
            || observation.open.start > observation.open.end
        {
            return Err(Rejection::InvalidWindow);
        }
        let in_window = |qpc: i64| (observation.trigger_qpc..=observation.open.end).contains(&qpc);
        let mut activities: BTreeMap<[u8; 16], Vec<&TraceEvent>> = BTreeMap::new();
        for item in records {
            activities.entry(item.activity_id).or_default().push(item);
        }
        let mut matching = None;
        let mut incomplete = false;
        for (id, events) in activities {
            if !events.iter().any(|item| in_window(item.qpc)) {
                continue;
            }
            if id == [0; 16] {
                return Err(Rejection::Uncorrelated);
            }
            if !events
                .iter()
                .any(|item| item.event == "mount_queued" && in_window(item.qpc))
            {
                // Only accept prior activities whose completion was already released.
                if !events.iter().any(|item| {
                    item.qpc < observation.trigger_qpc
                        && ((item.event == "mount_completion" && item.outcome == "selected")
                            || (item.event == "mount_request" && item.outcome == "failed"))
                }) {
                    incomplete = true;
                }
                continue;
            }
            if let Ok(failure) = event(&events, "mount_request", "failed") {
                failed.push(failure.status);
                if events.iter().any(|item| item.event == "mount_completion") {
                    incomplete = true;
                }
                continue;
            }
            if let Ok(sample) = interpret(id, &events, observation) {
                if matching.replace(sample).is_some() {
                    return Err(Rejection::Ambiguous);
                }
            } else {
                incomplete = true;
            }
        }
        if incomplete {
            return Err(Rejection::IncompleteOrDuplicate);
        }
        matching.ok_or(Rejection::NoSuccessfulMount)
    })();
    Trial {
        observation,
        timing,
        failed_request_statuses: failed,
    }
}

/// Median and nearest-rank 95th percentile in the report's QPC units.
fn percentiles(ticks: impl Iterator<Item = i64>) -> Option<[i64; 2]> {
    let mut counts = BTreeMap::new();
    let mut len = 0_usize;
    for tick in ticks {
        let count = counts.entry(tick).or_insert(0_usize);
        *count = count.checked_add(1)?;
        len = len.checked_add(1)?;
    }
    let select = |percent: usize| {
        let rank = len.checked_mul(percent)?.div_ceil(100);
        let mut below = 0_usize;
        for (tick, count) in &counts {
            below = below.checked_add(*count)?;
            if below >= rank {
                return Some(*tick);
            }
        }
        None
    };
    Some([select(50)?, select(95)?])
}

/// Persists raw correlation boundaries, per-phase durations, and any rejected observations.
/// # Errors
/// Returns a QPC frequency query, report serialization or output failure.
pub(super) fn write_report(
    path: &Path,
    capture: &Capture,
    events: &[TraceEvent],
) -> io::Result<usize> {
    let trials: Vec<_> = capture
        .observations
        .iter()
        .map(|observation| trial(observation, events))
        .collect();
    let samples = trials.iter().filter(|trial| trial.timing.is_ok()).count();
    let mut workloads: BTreeMap<Workload, Vec<&Trial<'_>>> = BTreeMap::new();
    for trial in &trials {
        workloads
            .entry(trial.observation.workload)
            .or_default()
            .push(trial);
    }
    let summaries: Vec<_> = workloads
        .into_iter()
        .map(|(workload, trials)| {
            let valid = trials.iter().filter(|trial| trial.timing.is_ok()).count();
            let kernel =
                percentiles(trials.iter().filter_map(|trial| {
                    trial.timing.as_ref().ok().map(|timing| timing.total_ticks)
                }));
            let open = percentiles(
                trials
                    .iter()
                    .filter(|trial| trial.timing.is_ok())
                    .filter_map(|trial| {
                        trial
                            .observation
                            .open
                            .end
                            .checked_sub(trial.observation.open.start)
                    }),
            );
            serde_json::json!({
                "workload": workload,
                "valid_samples": valid,
                "rejected_samples": trials.iter().filter(|trial| trial.timing.is_err()).count(),
                "kernel_ticks_p50_p95": kernel,
                "open_ticks_p50_p95": open,
            })
        })
        .collect();
    let report = serde_json::json!({
        "artifact_id": capture.artifact,
        "driver_verifier": capture.verifier,
        "fixture_sha256": capture.fixture_sha256,
        "qpc_ticks_per_second": windows_host::performance_frequency()?,
        "valid_samples": samples,
        "rejected_samples": trials.iter().filter(|trial| trial.timing.is_err()).count(),
        "summaries": summaries,
        "trials": trials,
    });
    fs::write(path, serde_json::to_vec_pretty(&report)?)?;
    Ok(samples)
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "sample assertions fail only the owning test case"
)]
mod tests {
    use super::*;

    fn events(id: [u8; 16], start: i64) -> Vec<TraceEvent> {
        [
            ("mount_queued", "selected"),
            ("mount_request", "selected"),
            ("mount_probe", "completed"),
            ("mount_publication", "selected"),
            ("mount_publication", "completed"),
            ("mount_notification", "selected"),
            ("mount_completion", "selected"),
            ("mount_completion", "completed"),
            ("mount_notification", "completed"),
        ]
        .into_iter()
        .zip(start..)
        .map(|((event, outcome), qpc)| TraceEvent {
            event: event.to_owned(),
            outcome: outcome.to_owned(),
            status: 0,
            activity_id: id,
            qpc,
        })
        .collect()
    }

    const OBSERVATION: Observation = Observation {
        workload: Workload::RetainedHandleRemount,
        trigger_qpc: 10,
        open: OpenSpan { start: 11, end: 18 },
    };

    #[test]
    fn mount_completion_can_return_after_the_waiting_open() {
        let records: Vec<_> = events([1; 16], 12).into_iter().rev().collect();
        let observation = trial(&OBSERVATION, &records);
        assert!(observation.timing.is_ok_and(|sample| {
            sample.total_ticks == 6
                && sample.before_completion_ticks == 2
                && sample.notification_after_completion_ticks == 1
        }));
    }

    #[test]
    fn percentile_ranks_use_valid_samples_and_keep_repeated_values() {
        assert_eq!(percentiles([1, 1, 2, 3, 9].into_iter()), Some([2, 9]));
        assert_eq!(percentiles(1..=30), Some([15, 29]));
        assert_eq!(percentiles(None.into_iter()), None);
    }

    #[test]
    fn duplicate_missing_and_concurrent_mounts_do_not_produce_samples() {
        let mut records = events([1; 16], 12);
        records.extend(events([2; 16], 12));
        assert!(matches!(
            trial(&OBSERVATION, &records).timing,
            Err(Rejection::Ambiguous)
        ));

        let mut records = events([1; 16], 12);
        records.extend(events([1; 16], 12));
        assert!(matches!(
            trial(&OBSERVATION, &records).timing,
            Err(Rejection::IncompleteOrDuplicate)
        ));
        records.truncate(7);
        assert!(matches!(
            trial(&OBSERVATION, &records).timing,
            Err(Rejection::IncompleteOrDuplicate)
        ));
    }
}
