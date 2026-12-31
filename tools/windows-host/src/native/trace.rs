//! ETW session ownership: native stop, consumer close, worker join, loss checks, then completion.
use super::{guid_bytes, wide, win32};
use alloc::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};
use core::ptr;
use core::time::Duration;
use std::{
    ffi::OsStr,
    fs,
    io::{self, Write as _},
    path::Path,
    sync::Mutex,
    thread::{self, JoinHandle},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::{
    Win32::System::{
        Diagnostics::Etw::*,
        Performance::{QueryPerformanceCounter, QueryPerformanceFrequency},
        Threading::{GetCurrentThread, GetCurrentThreadId, GetThreadTimes},
    },
    core::GUID,
};

/// One fixed-scalar event projected from the checked-in provider schema.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceEvent {
    /// Contract event name, never a filesystem path.
    pub event: String,
    /// Native status bits.
    pub status: u32,
    /// Contract outcome name.
    pub outcome: String,
    /// Native activity identity in canonical GUID byte order.
    pub activity_id: [u8; 16],
    /// Raw event timestamp in the machine's QPC clock domain.
    pub qpc: i64,
}

/// Status/outcome observations and native reference samples have distinct payload layouts.
#[derive(Debug, Eq, PartialEq)]
enum TraceRecord {
    /// One completed decode of an operational path.
    Operation(TraceEvent),
    /// Native VPB reference count, without a filesystem identity or address.
    VpbReferences(u32),
}

/// Schema-selected layout, established before native trace consumption begins.
#[derive(Debug)]
enum TraceKind {
    /// The named path carries status and outcome scalars.
    Operation(String),
    /// A reference sample carries one count scalar.
    VpbReferences,
}

/// Decodes the fixed scalar layout selected by the current schema record kind.
/// # Errors
/// Rejects truncated/extra payload bytes and unknown operation outcomes.
fn decode_record(
    kind: &TraceKind,
    bytes: &[u8],
    outcomes: &BTreeMap<u32, String>,
    header: &EVENT_HEADER,
) -> io::Result<TraceRecord> {
    match kind {
        TraceKind::VpbReferences => {
            let bytes = bytes
                .try_into()
                .map_err(|_| io::Error::other("ETW reference sample length mismatch"))?;
            Ok(TraceRecord::VpbReferences(u32::from_le_bytes(bytes)))
        }
        TraceKind::Operation(event) => {
            if bytes.len() != 8 {
                return Err(io::Error::other("ETW scalar payload length mismatch"));
            }
            let status = u32::from_le_bytes(super::field(bytes, 0)?);
            let outcome = u32::from_le_bytes(super::field(bytes, 4)?);
            let outcome = outcomes
                .get(&outcome)
                .ok_or_else(|| io::Error::other("unknown trace outcome"))?
                .clone();
            Ok(TraceRecord::Operation(TraceEvent {
                event: event.clone(),
                status,
                outcome,
                activity_id: activity_bytes(header.ActivityId),
                qpc: header.TimeStamp,
            }))
        }
    }
}
/// Encodes a native GUID in the same byte order as its conventional text form.
fn activity_bytes(activity: GUID) -> [u8; 16] {
    let upper = (u128::from(activity.data1) << 96)
        | (u128::from(activity.data2) << 80)
        | (u128::from(activity.data3) << 64);
    (upper | u128::from(u64::from_be_bytes(activity.data4))).to_be_bytes()
}

/// Bounded recent-event projection and first consumer failure; ETL remains the trace artifact.
#[derive(Debug, Default)]
struct Records {
    /// Last 1024 events, not an independent full trace authority.
    recent: VecDeque<TraceEvent>,
    /// Complete mount event projection within the configured capture budget.
    mounts: Vec<TraceEvent>,
    /// First malformed record or output error.
    failure: Option<String>,
}

impl Records {
    /// Observes a successful terminal event of the requested operation.
    fn completed(&self, name: &str) -> bool {
        self.recent
            .iter()
            .any(|event| event.event == name && event.status == 0 && event.outcome == "completed")
    }
}

/// ETW header identity for a synchronous requester.
struct TraceThread {
    /// Process containing the requester.
    process_id: u32,
    /// Thread issuing the measured operations.
    thread_id: u32,
}

/// Selects which provider events reach one capture.
enum CaptureScope {
    /// Every event that the provider writes.
    Provider,
    /// Mount events only, selected before the provider writes them.
    Mounts,
    /// Every event, of which only those written by one thread are recorded.
    Thread(TraceThread),
}

impl TraceThread {
    /// Matches the emitting thread, independently of any provider payload.
    fn matches(&self, header: &EVENT_HEADER) -> bool {
        header.ProcessId == self.process_id && header.ThreadId == self.thread_id
    }
}

/// Stable callback storage retained by the owner and by the native consumer worker.
struct Context {
    /// Selected provider identity.
    provider: GUID,
    /// Schema-selected layouts keyed by native ID.
    events: BTreeMap<u16, TraceKind>,
    /// Schema outcome names keyed by native value.
    outcomes: BTreeMap<u32, String>,
    /// When present, only the synchronous requester's events enter the recent-event projection.
    thread: Option<TraceThread>,
    /// Consumer-owned output projection.
    records: Mutex<Records>,
}
/// Properly aligned native property storage, including the two trailing terminated strings.
#[repr(C)]
struct Properties {
    /// Native property structure at offset zero.
    header: EVENT_TRACE_PROPERTIES,
    /// Session name storage.
    name: [u16; 128],
    /// ETL filename storage.
    file: [u16; 1024],
}

impl Properties {
    /// Exposes the complete control buffer, including both trailing string regions.
    fn as_mut_ptr(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        ptr::from_mut(self).cast()
    }
}

/// Owned native ETW session and its observed consumer worker.
pub struct TraceSession {
    /// Storage borrowed only during synchronous control calls.
    properties: Box<Properties>,
    /// Independent immutable session name retained through consumer close and worker join.
    name: Vec<u16>,
    /// Native controller authority while the session is live.
    session: Option<CONTROLTRACE_HANDLE>,
    /// Native consumer authority until explicit close.
    consumer: Option<PROCESSTRACE_HANDLE>,
    /// Completion observer; no worker is detached.
    worker: Option<JoinHandle<u32>>,
    /// Shared stable callback storage, also retained by worker.
    context: Arc<Context>,
}
impl core::fmt::Debug for TraceSession {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("TraceSession")
            .field("controller_active", &self.session.is_some())
            .field("consumer_active", &self.consumer.is_some())
            .field("worker_active", &self.worker.is_some())
            .finish_non_exhaustive()
    }
}

/// Copies a terminated native boundary string into fixed aligned property storage.
/// # Errors
/// Returns an error for excessive string lengths.
fn store(destination: &mut [u16], source: &[u16]) -> io::Result<()> {
    let destination = destination
        .get_mut(..source.len())
        .ok_or_else(|| io::Error::other("ETW property string exceeds capacity"))?;
    for (destination, source) in destination.iter_mut().zip(source) {
        *destination = *source;
    }
    Ok(())
}
/// Converts Windows native GUID bytes into the canonical binding value.
/// # Errors
/// Returns invalid GUID fields.
fn guid(value: &str) -> io::Result<GUID> {
    let bytes = guid_bytes(value)?;
    let d1 = u32::from_le_bytes(
        bytes
            .get(..4)
            .ok_or_else(|| io::Error::other("GUID field"))?
            .try_into()
            .map_err(io::Error::other)?,
    );
    let d2 = u16::from_le_bytes(
        bytes
            .get(4..6)
            .ok_or_else(|| io::Error::other("GUID field"))?
            .try_into()
            .map_err(io::Error::other)?,
    );
    let d3 = u16::from_le_bytes(
        bytes
            .get(6..8)
            .ok_or_else(|| io::Error::other("GUID field"))?
            .try_into()
            .map_err(io::Error::other)?,
    );
    Ok(GUID {
        data1: d1,
        data2: d2,
        data3: d3,
        data4: bytes
            .get(8..)
            .ok_or_else(|| io::Error::other("GUID field"))?
            .try_into()
            .map_err(io::Error::other)?,
    })
}

impl TraceSession {
    /// Starts one fixed-scalar provider session before the driver/provider is registered.
    /// # Errors
    /// Propagates schema, session-name, output-path, allocation, native setup and worker
    /// startup failures from the shared capture setup.
    pub fn start(contract: &Path, directory: &Path) -> io::Result<Self> {
        Self::start_capture(contract, directory, CaptureScope::Provider)
    }

    /// Starts a capture that enables only mount events. The driver writes nothing for its other
    /// paths, so a transfer benchmark neither pays for them nor overruns the session buffers.
    /// # Errors
    /// Uses the same fallible setup as `start`, and rejects a schema without a mount keyword.
    pub fn start_mounts(contract: &Path, directory: &Path) -> io::Result<Self> {
        Self::start_capture(contract, directory, CaptureScope::Mounts)
    }

    /// Starts a capture whose live event projection observes the calling thread.
    ///
    /// Issue the synchronous operations being measured after this call and on this same thread.
    /// # Errors
    /// Uses the same fallible setup as `start`: schema, name, output path, allocation,
    /// native trace setup and worker startup must all succeed.
    pub fn start_for_current_thread(contract: &Path, directory: &Path) -> io::Result<Self> {
        let thread = TraceThread {
            process_id: std::process::id(),
            // SAFETY: This native query has no parameters and reads the calling thread's ID.
            thread_id: unsafe { GetCurrentThreadId() },
        };
        Self::start_capture(contract, directory, CaptureScope::Thread(thread))
    }

    /// Starts the provider session and retains the observation scope in the callback context.
    /// # Errors
    /// Rejects malformed or conflicting schema entries. Clock, output-path and properties
    /// preparation, starting the session or consumer, and spawning its worker can fail.
    fn start_capture(contract: &Path, directory: &Path, scope: CaptureScope) -> io::Result<Self> {
        let mut records = BTreeMap::new();
        for line in fs::read_to_string(contract)?.lines() {
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| io::Error::other("malformed trace schema"))?;
            if records.insert(key.to_owned(), value.to_owned()).is_some() {
                return Err(io::Error::other("duplicate trace schema key"));
            }
        }
        if records.get("contract_version").map(String::as_str) != Some("1") {
            return Err(io::Error::other("unsupported trace schema"));
        }
        let provider = guid(
            records
                .get("provider_guid")
                .ok_or_else(|| io::Error::other("provider identity absent"))?,
        )?;
        let (keywords, thread) = match scope {
            // A zero mask admits every keyword.
            CaptureScope::Provider => (0, None),
            CaptureScope::Mounts => {
                let keyword = records
                    .get("keyword_mount")
                    .ok_or_else(|| io::Error::other("mount keyword absent"))?
                    .parse::<u64>()
                    .map_err(io::Error::other)?;
                if keyword == 0 {
                    return Err(io::Error::other("mount keyword would admit every event"));
                }
                (keyword, None)
            }
            CaptureScope::Thread(thread) => (0, Some(thread)),
        };
        let mut events = BTreeMap::new();
        let mut outcomes = BTreeMap::new();
        for (key, value) in &records {
            let kind = if let Some(name) = key.strip_prefix("event_") {
                Some(TraceKind::Operation(name.to_owned()))
            } else if let Some(name) = key.strip_prefix("sample_") {
                match name {
                    "vpb_references" => Some(TraceKind::VpbReferences),
                    _ => return Err(io::Error::other("unsupported trace sample")),
                }
            } else {
                None
            };
            if let Some(kind) = kind {
                let id = value.parse::<u16>().map_err(io::Error::other)?;
                if events.insert(id, kind).is_some() {
                    return Err(io::Error::other("duplicate trace event ID"));
                }
            }
            if let Some(name) = key.strip_prefix("outcome_")
                && outcomes
                    .insert(
                        value.parse::<u32>().map_err(io::Error::other)?,
                        name.to_owned(),
                    )
                    .is_some()
            {
                return Err(io::Error::other("duplicate trace outcome"));
            }
        }
        let context = Arc::new(Context {
            provider,
            events,
            outcomes,
            thread,
            records: Mutex::new(Records::default()),
        });
        let instant = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let name = format!("ext4win-live-{}-{instant}", std::process::id());
        fs::create_dir_all(directory)?;
        let filename = directory.canonicalize()?.join(format!("{name}.etl"));
        let session_name = wide(OsStr::new(&name))?;
        let mut properties = Box::try_new(Properties {
            header: EVENT_TRACE_PROPERTIES::default(),
            name: [0; 128],
            file: [0; 1024],
        })
        .map_err(io::Error::other)?;
        store(&mut properties.name, &session_name)?;
        store(&mut properties.file, &wide(filename.as_os_str())?)?;
        properties.header.Wnode.BufferSize =
            u32::try_from(core::mem::size_of::<Properties>()).map_err(io::Error::other)?;
        properties.header.Wnode.Guid = GUID::from_u128(instant);
        properties.header.Wnode.ClientContext = 1;
        properties.header.Wnode.Flags = 0x0002_0000;
        properties.header.BufferSize = 16;
        properties.header.MinimumBuffers = 4;
        properties.header.MaximumBuffers = 16;
        properties.header.MaximumFileSize = 16;
        properties.header.LogFileMode = 0x102;
        properties.header.FlushTimer = 1;
        properties.header.LoggerNameOffset =
            u32::try_from(core::mem::offset_of!(Properties, name)).map_err(io::Error::other)?;
        properties.header.LogFileNameOffset =
            u32::try_from(core::mem::offset_of!(Properties, file)).map_err(io::Error::other)?;
        let mut session = CONTROLTRACE_HANDLE::default();
        let status = unsafe {
            // SAFETY: The property pointer covers the complete aligned allocation, including
            // writable trailing strings. The separate terminated name remains readable throughout.
            StartTraceW(&mut session, session_name.as_ptr(), properties.as_mut_ptr())
        };
        win32(status)?;
        let mut owner = Self {
            properties,
            name: session_name,
            session: Some(session),
            consumer: None,
            worker: None,
            context,
        };
        let status = unsafe {
            // SAFETY: the controller handle is live and provider identity remains valid; no callback parameters are borrowed.
            EnableTraceEx2(
                session,
                &owner.context.provider,
                1,
                5,
                keywords,
                0,
                0,
                ptr::null(),
            )
        };
        win32(status)?;
        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: owner.name.as_mut_ptr(),
            Context: Arc::as_ptr(&owner.context).cast_mut().cast(),
            ..Default::default()
        };
        logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD
            | PROCESS_TRACE_MODE_REAL_TIME
            | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
        logfile.Anonymous2.EventRecordCallback = Some(event);
        let consumer = unsafe {
            // SAFETY: logfile points to initialized schema context retained by the owner and, before processing, the worker.
            OpenTraceW(&mut logfile)
        };
        if consumer.Value == u64::MAX {
            return Err(io::Error::last_os_error());
        }
        owner.consumer = Some(consumer);
        let retained = Arc::clone(&owner.context);
        owner.worker = Some(thread::Builder::new().name("ext4win-etw".into()).spawn(
            move || {
                let status = unsafe {
                    // SAFETY: the worker's Arc retains callback context through ProcessTrace and consumer authority is closed only by its owner.
                    ProcessTrace(&consumer, 1, ptr::null(), ptr::null())
                };
                drop(retained);
                status
            },
        )?);
        eprintln!("operational ETW capture: {}", filename.display());
        Ok(owner)
    }

    /// Waits for successful completions in the bounded recent-event projection of a short capture.
    ///
    /// Waiting before finalization allows the real-time consumer to receive buffered events.
    /// # Errors
    /// Returns a capture failure or the names of operations still unobserved at the deadline.
    pub fn wait_for_completions(&self, expected: &[&str], timeout: Duration) -> io::Result<()> {
        let start = Instant::now();
        loop {
            let remaining = timeout.saturating_sub(start.elapsed());
            {
                let records = self
                    .context
                    .records
                    .lock()
                    .map_err(|_| io::Error::other("ETW output lock poisoned"))?;
                if let Some(failure) = &records.failure {
                    return Err(io::Error::other(failure.clone()));
                }
                if expected.iter().all(|name| records.completed(name)) {
                    return Ok(());
                }
                if remaining.is_zero() {
                    let missing: Vec<_> = expected
                        .iter()
                        .copied()
                        .filter(|name| !records.completed(name))
                        .collect();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "ETW did not observe successful completions for {}",
                            missing.join(", ")
                        ),
                    ));
                }
            }
            thread::sleep(remaining.min(Duration::from_millis(25)));
        }
    }

    /// Stops capture and joins the worker, then copies the bounded recent-event list. Use
    /// `finish_mounts` for the separate mount history.
    /// # Errors
    /// Returns controller, consumer, callback, worker or lost-event failures. Completion is
    /// synchronous; worker termination is observed before callback storage can be released.
    pub fn finish(mut self) -> io::Result<Vec<TraceEvent>> {
        self.stop()?;
        self.context
            .records
            .lock()
            .map_err(|_| io::Error::other("ETW output lock poisoned"))
            .map(|records| records.recent.iter().cloned().collect())
    }

    /// Finishes the capture and returns the evidence for all mount activities.
    /// Other operational paths cannot evict mount events from this projection.
    /// # Errors
    /// Propagates shutdown and loss detection failures, including callback, worker or record
    /// lock errors; a failed capture does not return partial mount history.
    pub fn finish_mounts(mut self) -> io::Result<Vec<TraceEvent>> {
        self.stop()?;
        let mut records = self
            .context
            .records
            .lock()
            .map_err(|_| io::Error::other("ETW output lock poisoned"))?;
        Ok(core::mem::take(&mut records.mounts))
    }

    /// Consumes every live native/worker authority even when one completion boundary fails.
    /// # Errors
    /// Returns all collected teardown errors after the worker has been joined.
    fn stop(&mut self) -> io::Result<()> {
        let mut failures = Vec::new();
        if let Some(session) = self.session.take() {
            let status = unsafe {
                // SAFETY: This owner consumes the live controller by handle. The pointer covers
                // the full writable property buffer, disjoint from the consumer's retained name.
                ControlTraceW(session, ptr::null(), self.properties.as_mut_ptr(), 1)
            };
            if let Err(error) = win32(status) {
                failures.push(error.to_string());
            }
        }
        // A stopped controller lets ProcessTrace consume the final buffers. Force the
        // consumer closed before joining only when the controller failed to stop.
        if !failures.is_empty() {
            self.close_consumer(&mut failures);
        }
        if let Some(worker) = self.worker.take() {
            match worker.join() {
                Ok(0 | 1223) => {}
                Ok(status) => failures.push(format!("ProcessTrace failed with {status}")),
                Err(_) => failures.push("ETW consumer worker panicked".into()),
            }
        }
        self.close_consumer(&mut failures);
        let properties = &self.properties.header;
        if properties.EventsLost != 0
            || properties.LogBuffersLost != 0
            || properties.RealTimeBuffersLost != 0
        {
            failures.push("ETW capture lost events or buffers".into());
        }
        match self.context.records.lock() {
            Ok(records) => {
                if let Some(failure) = &records.failure {
                    failures.push(failure.clone());
                }
            }
            Err(_) => failures.push("ETW output lock poisoned".into()),
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(failures.join("; ")))
        }
    }

    /// Consumes the native handle once, even after a controller stop failure.
    fn close_consumer(&mut self, failures: &mut Vec<String>) {
        if let Some(consumer) = self.consumer.take() {
            // SAFETY: Callback context is retained until the worker has joined.
            let status = unsafe { CloseTrace(consumer) };
            if status != 7007
                && let Err(error) = win32(status)
            {
                failures.push(error.to_string());
            }
        }
    }
}
impl Drop for TraceSession {
    /// Reclaims an abandoned session without detaching the native consumer worker.
    fn drop(&mut self) {
        if (self.session.is_some() || self.consumer.is_some() || self.worker.is_some())
            && let Err(error) = self.stop()
        {
            eprintln!("ETW fallback completion failed: {error}");
        }
    }
}

/// Cumulative CPU charges on the calling thread, timestamped for matching ETW samples.
/// Kernel charges exclude work delegated to other threads, including driver workers.
#[derive(Debug)]
pub struct ThreadSample {
    /// Native identifier scoped to the thread's lifetime.
    pub id: u32,
    /// Machine performance counter ticks.
    pub qpc: i64,
    /// User-mode execution in FILETIME units.
    pub user_100ns: u64,
    /// Kernel-mode execution in FILETIME units.
    pub kernel_100ns: u64,
}

impl ThreadSample {
    /// # Errors
    /// Propagates failure to read execution charges or the machine timestamp.
    pub fn current() -> io::Result<Self> {
        use windows_sys::Win32::Foundation::FILETIME;
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: this pseudo-handle is consumed on the calling thread and never closed.
        let thread = unsafe { GetCurrentThread() };
        // SAFETY: all four distinct FILETIMEs stay writable throughout this synchronous query.
        if unsafe { GetThreadTimes(thread, &mut creation, &mut exit, &mut kernel, &mut user) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let ticks =
            |time: FILETIME| u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime);
        Ok(Self {
            // SAFETY: the identifier is queried without arguments on this live thread.
            id: unsafe { GetCurrentThreadId() },
            qpc: performance_counter()?,
            user_100ns: ticks(user),
            kernel_100ns: ticks(kernel),
        })
    }
}

/// Reads the same machine QPC clock used to timestamp native trace events.
/// # Errors
/// Returns an error if Windows cannot sample the counter.
pub fn performance_counter() -> io::Result<i64> {
    let mut counter = 0;
    // SAFETY: Windows synchronously fills the provided stack scalar.
    if unsafe { QueryPerformanceCounter(&mut counter) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(counter)
}

/// Reads the hardware performance counter's ticks per second.
/// # Errors
/// Returns an error if Windows cannot provide the counter frequency.
pub fn performance_frequency() -> io::Result<i64> {
    let mut frequency = 0;
    // SAFETY: Windows synchronously fills the provided stack scalar.
    if unsafe { QueryPerformanceFrequency(&mut frequency) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if frequency <= 0 {
        return Err(io::Error::other("invalid QPC frequency"));
    }
    Ok(frequency)
}

/// Decodes the schema-selected scalar payload while Windows owns the event record.
/// # Safety
/// ETW must supply a live EVENT_RECORD with the registered Context pointer retained by the
/// owner/worker Arc and readable UserData for UserDataLength bytes for this callback only.
unsafe extern "system" fn event(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let record = unsafe {
        // SAFETY: ETW's callback contract guarantees the record lifetime for this invocation.
        &*record
    };
    if record.UserContext.is_null() {
        return;
    }
    let context = unsafe {
        // SAFETY: the owner installed this stable Arc allocation and the worker retains it through native processing.
        &*record.UserContext.cast::<Context>()
    };
    let provider = &record.EventHeader.ProviderId;
    if provider.data1 != context.provider.data1
        || provider.data2 != context.provider.data2
        || provider.data3 != context.provider.data3
        || provider.data4 != context.provider.data4
        || context
            .thread
            .as_ref()
            .is_some_and(|thread| !thread.matches(&record.EventHeader))
    {
        return;
    }
    let result = (|| -> io::Result<TraceRecord> {
        if !matches!(record.UserDataLength, 4 | 8) || record.UserData.is_null() {
            return Err(io::Error::other("ETW scalar payload length mismatch"));
        }
        let bytes = unsafe {
            // SAFETY: ETW retains the non-null payload for its declared bounded byte length
            // throughout this callback. Decoding copies scalars without retaining this view.
            core::slice::from_raw_parts(
                record.UserData.cast::<u8>(),
                usize::from(record.UserDataLength),
            )
        };
        let event = context
            .events
            .get(&record.EventHeader.EventDescriptor.Id)
            .ok_or_else(|| io::Error::other("unknown trace event ID"))?;
        decode_record(event, bytes, &context.outcomes, &record.EventHeader)
    })();
    if let Ok(mut records) = context.records.lock() {
        // The native worker bypasses harness output capture. Keep diagnostics off protocol stdout.
        match result {
            Ok(TraceRecord::Operation(event)) => {
                if let Err(error) = writeln!(
                    io::stderr().lock(),
                    "kernel {}: {} NTSTATUS=0x{:08X}",
                    event.event,
                    event.outcome,
                    event.status
                ) {
                    records.failure.get_or_insert_with(|| error.to_string());
                }
                if records.recent.len() == 1024 {
                    records.recent.pop_front();
                }
                if event.event.starts_with("mount_") {
                    if records.mounts.len() == 4096 {
                        records.failure.get_or_insert_with(|| {
                            "mount ETW projection exhausted its event budget".into()
                        });
                    } else {
                        records.mounts.push(event.clone());
                    }
                }
                records.recent.push_back(event);
            }
            Ok(TraceRecord::VpbReferences(references)) => {
                if let Err(error) =
                    writeln!(io::stderr().lock(), "kernel vpb_references: {references}")
                {
                    records.failure.get_or_insert_with(|| error.to_string());
                }
            }
            Err(error) => {
                records.failure.get_or_insert_with(|| error.to_string());
            }
        }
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
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
mod tests {
    use super::*;

    #[test]
    fn trace_thread_requires_both_native_identifiers() {
        let thread = TraceThread {
            process_id: 17,
            thread_id: 42,
        };
        let mut header = EVENT_HEADER {
            ProcessId: 17,
            ThreadId: 42,
            ..Default::default()
        };
        assert!(thread.matches(&header));
        header.ThreadId = 41;
        assert!(!thread.matches(&header));
        header.ThreadId = 42;
        header.ProcessId = 18;
        assert!(!thread.matches(&header));
    }

    #[test]
    fn only_a_successful_terminal_event_counts_as_completion() {
        let event = |name: &str, outcome: &str, status| TraceEvent {
            event: name.to_owned(),
            outcome: outcome.to_owned(),
            status,
            activity_id: [0; 16],
            qpc: 0,
        };
        let mut records = Records {
            recent: VecDeque::from([
                event("fast_io_read", "selected", 0),
                event("fast_io_read", "completed", 0xc000_000d),
                event("fast_io_read", "fallback", 0xc000_00bb),
                event("fast_io_write", "completed", 0),
            ]),
            ..Records::default()
        };
        assert!(!records.completed("fast_io_read"));
        assert!(records.completed("fast_io_write"));
        records
            .recent
            .push_back(event("fast_io_read", "completed", 0));
        assert!(records.completed("fast_io_read"));
    }

    #[test]
    fn reference_samples_are_distinct_from_operation_statuses() {
        let outcomes = BTreeMap::from([(2, "completed".to_owned())]);
        for count in [0_u32, 1, 3, u32::MAX] {
            assert!(matches!(
                decode_record(&TraceKind::VpbReferences, &count.to_le_bytes(), &outcomes, &EVENT_HEADER::default()),
                Ok(TraceRecord::VpbReferences(decoded)) if decoded == count
            ));
        }
        let operation = TraceKind::Operation("vpb_retirement".to_owned());
        let payload = [0, 0, 0, 0, 2, 0, 0, 0];
        assert!(matches!(
            decode_record(&operation, &payload, &outcomes, &EVENT_HEADER::default()),
            Ok(TraceRecord::Operation(event))
                if event.status == 0 && event.outcome == "completed"
        ));
        assert!(
            decode_record(
                &TraceKind::VpbReferences,
                &payload,
                &outcomes,
                &EVENT_HEADER::default()
            )
            .is_err()
        );
        assert!(
            decode_record(
                &TraceKind::VpbReferences,
                &[1, 2, 3],
                &outcomes,
                &EVENT_HEADER::default()
            )
            .is_err()
        );
        assert!(
            decode_record(
                &operation,
                &3_u32.to_le_bytes(),
                &outcomes,
                &EVENT_HEADER::default()
            )
            .is_err()
        );
        assert!(decode_record(&operation, &[0; 8], &outcomes, &EVENT_HEADER::default()).is_err());
    }

    /// Checks writable native string regions through the production control-buffer pointer.
    #[test]
    fn property_pointer_covers_native_string_regions() -> io::Result<()> {
        let mut properties = Box::try_new(Properties {
            header: EVENT_TRACE_PROPERTIES::default(),
            name: [0; 128],
            file: [0; 1024],
        })
        .map_err(io::Error::other)?;
        properties.header.Wnode.BufferSize =
            u32::try_from(core::mem::size_of::<Properties>()).map_err(io::Error::other)?;
        properties.header.LoggerNameOffset =
            u32::try_from(core::mem::offset_of!(Properties, name)).map_err(io::Error::other)?;
        properties.header.LogFileNameOffset =
            u32::try_from(core::mem::offset_of!(Properties, file)).map_err(io::Error::other)?;
        let name_offset =
            usize::try_from(properties.header.LoggerNameOffset).map_err(io::Error::other)?;
        let file_offset =
            usize::try_from(properties.header.LogFileNameOffset).map_err(io::Error::other)?;
        let native = properties.as_mut_ptr().cast::<u8>();
        let name = unsafe {
            // SAFETY: The complete property allocation includes this aligned name region.
            native.add(name_offset).cast::<[u16; 128]>()
        };
        let file = unsafe {
            // SAFETY: The complete property allocation includes this aligned filename region.
            native.add(file_offset).cast::<[u16; 1024]>()
        };
        let mut name_image = [u16::from(b'n'); 128];
        let mut file_image = [u16::from(b'f'); 1024];
        if let Some(last) = name_image.last_mut() {
            *last = 0;
        }
        if let Some(last) = file_image.last_mut() {
            *last = 0;
        }
        unsafe {
            // SAFETY: Native output owns every initialized name byte; its input is disjoint.
            name.write(name_image);
        }
        unsafe {
            // SAFETY: Native output owns every initialized filename byte; its input is disjoint.
            file.write(file_image);
        }
        assert_eq!(properties.name, name_image);
        assert_eq!(properties.file, file_image);
        assert_eq!(
            usize::try_from(properties.header.Wnode.BufferSize).map_err(io::Error::other)?,
            core::mem::size_of::<Properties>()
        );
        Ok(())
    }

    /// Writes one fixture record while its provider registration remains alive.
    /// # Errors
    /// Returns a scalar layout conversion or native ETW write failure.
    fn write_fixture_event(registration: REGHANDLE, id: u16, payload: &[u32]) -> io::Result<()> {
        let data = EVENT_DATA_DESCRIPTOR {
            Ptr: u64::try_from(payload.as_ptr().addr()).map_err(io::Error::other)?,
            Size: u32::try_from(core::mem::size_of_val(payload)).map_err(io::Error::other)?,
            ..Default::default()
        };
        let descriptor = EVENT_DESCRIPTOR {
            Id: id,
            Level: 4,
            Keyword: if (42..=47).contains(&id) { 3 } else { 1 },
            ..Default::default()
        };
        let status = unsafe {
            // SAFETY: The test retains the registered provider and the scalar payload
            // throughout this synchronous call.
            EventWrite(registration, &descriptor, 1, &data)
        };
        win32(status)
    }

    /// Exercises live scalar delivery, requester isolation and joined shutdown.
    #[test]
    #[ignore = "requires an elevated Windows ETW host; cargo xtask verify-windows-host runs this required platform gate"]
    fn native_etw_contract() -> io::Result<()> {
        super::super::require_administrator()?;
        let instant = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("ext4win-etw-test-{}-{instant}", std::process::id()));
        fs::create_dir(&directory)?;
        let operation = (|| -> io::Result<()> {
            let provider_name = format!(
                "01234567-89ab-cdef-0123-{:012x}",
                instant & 0xffff_ffff_ffff
            );
            let provider = guid(&provider_name)?;
            let contract = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../crates/ext4-driver/operational-trace-v1.txt");
            let schema = fs::read_to_string(contract)?
                .lines()
                .map(|line| {
                    if line.starts_with("provider_guid=") {
                        format!("provider_guid={provider_name}\n")
                    } else {
                        format!("{line}\n")
                    }
                })
                .collect::<String>();
            let contract = directory.join("contract.txt");
            fs::write(&contract, schema)?;
            let capture = TraceSession::start(&contract, &directory)?;
            let mut registration = 0;
            let status = unsafe {
                // SAFETY: provider/output storage is valid for this synchronous registration;
                // no callback or borrowed context is registered.
                EventRegister(&provider, None, ptr::null(), &mut registration)
            };
            let result = (|| -> io::Result<()> {
                win32(status)?;
                for (id, payload) in [
                    (36, &[3_u32][..]),
                    (18, &[0, 1][..]),
                    (18, &[0xc000_000d, 4][..]),
                    (18, &[0, 2][..]),
                ] {
                    write_fixture_event(registration, id, payload)?;
                }
                let start = Instant::now();
                loop {
                    let count = capture
                        .context
                        .records
                        .lock()
                        .map_err(|_| io::Error::other("ETW test observation poisoned"))?
                        .recent
                        .len();
                    if count == 3 {
                        break;
                    }
                    if start.elapsed() > Duration::from_secs(10) {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "independent ETW records were not delivered",
                        ));
                    }
                    thread::sleep(Duration::from_millis(25));
                }

                // Attach a narrow capture while the registered provider also feeds the full one.
                let requester = TraceSession::start_for_current_thread(&contract, &directory)?;
                thread::Builder::new()
                    .spawn(move || write_fixture_event(registration, 10, &[0, 2]))?
                    .join()
                    .map_err(|_| io::Error::other("independent ETW writer panicked"))??;
                write_fixture_event(registration, 11, &[0, 2])?;
                capture.wait_for_completions(
                    &["fast_io_read", "fast_io_write"],
                    Duration::from_secs(10),
                )?;
                requester.wait_for_completions(&["fast_io_write"], Duration::from_secs(10))?;
                let scoped = requester.finish()?;
                assert_eq!(
                    scoped
                        .iter()
                        .map(|event| event.event.as_str())
                        .collect::<Vec<_>>(),
                    ["fast_io_write"]
                );

                // The full capture still receives the transfer that a mount capture leaves out.
                let mounts = TraceSession::start_mounts(&contract, &directory)?;
                write_fixture_event(registration, 1, &[0, 2])?;
                write_fixture_event(registration, 44, &[0, 2])?;
                capture.wait_for_completions(
                    &["cached_read", "mount_completion"],
                    Duration::from_secs(10),
                )?;
                mounts.wait_for_completions(&["mount_completion"], Duration::from_secs(10))?;
                assert_eq!(
                    mounts
                        .finish()?
                        .iter()
                        .map(|event| event.event.as_str())
                        .collect::<Vec<_>>(),
                    ["mount_completion"]
                );
                Ok(())
            })();
            let unregister = if registration != 0 {
                let status = unsafe {
                    // SAFETY: this test uniquely consumes its successfully registered provider.
                    EventUnregister(registration)
                };
                win32(status)
            } else {
                Ok(())
            };
            let completion = capture.finish();
            result?;
            unregister?;
            let records = completion?;
            assert_eq!(
                records
                    .iter()
                    .filter(|event| event.event == "driver_initialization")
                    .map(|event| (event.event.as_str(), event.status, event.outcome.as_str()))
                    .collect::<Vec<_>>(),
                [
                    ("driver_initialization", 0, "selected"),
                    ("driver_initialization", 0xc000_000d, "failed"),
                    ("driver_initialization", 0, "completed")
                ]
            );
            assert_eq!(
                fs::read_dir(&directory)?
                    .collect::<io::Result<Vec<_>>>()?
                    .into_iter()
                    .filter(|entry| entry.path().extension() == Some(OsStr::new("etl")))
                    .count(),
                3
            );
            Ok(())
        })();
        let cleanup = (|| -> io::Result<()> {
            for entry in fs::read_dir(&directory)? {
                fs::remove_file(entry?.path())?;
            }
            fs::remove_dir(&directory)
        })();
        match (operation, cleanup) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Err(error), Err(cleanup)) => Err(io::Error::other(format!(
                "{error}; ETW test cleanup: {cleanup}"
            ))),
        }
    }
}
